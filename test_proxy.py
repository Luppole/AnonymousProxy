"""End-to-end tests: real clients, the real proxy and local servers."""

import dataclasses
import http.client
import json
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar

import proxy
import status


class EchoHandler(BaseHTTPRequestHandler):
    """Records each request and answers with its body, or its path."""

    seen: ClassVar[list[tuple[str, dict[str, str]]]] = []

    def _answer(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        headers = {name.lower(): value for name, value in self.headers.items()}
        self.seen.append((self.path, headers))
        answer = body or self.path.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    do_GET = do_POST = _answer

    def log_message(self, *args: object) -> None:
        pass


def start_server() -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), EchoHandler)
    return server


def make_config(**changes: object) -> proxy.Config:
    config = proxy.Config(
        host="127.0.0.1", port=0, buffer_size=4096, log_file="", log_level="INFO",
        user_agent="TestBrowser/1.0", blocked=frozenset({"ads.test"}),
    )
    return dataclasses.replace(config, **changes)


class FakeSocks(threading.Thread):
    """A SOCKS5 server for one client. It sends every request to one local address."""

    def __init__(self, target: tuple[str, int] | None) -> None:
        super().__init__(daemon=True)
        self.target = target
        self.asked_for: tuple[bytes, int] | None = None
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.address = self.listener.getsockname()

    def run(self) -> None:
        client, _ = self.listener.accept()
        with client:
            proxy.read_exactly(client, 3)
            client.sendall(b"\x05\x00")
            size = proxy.read_exactly(client, 5)[4]
            host, port = proxy.read_exactly(client, size), proxy.read_exactly(client, 2)
            self.asked_for = (host, int.from_bytes(port, "big"))
            if self.target is None:
                client.sendall(b"\x05\x05\x00\x01" + bytes(6))
                return
            client.sendall(b"\x05\x00\x00\x01" + bytes(6))
            with socket.create_connection(self.target) as server:
                proxy.relay(client, server, 4096)


class ProxyTest(unittest.TestCase):
    config = make_config()

    def setUp(self) -> None:
        EchoHandler.seen.clear()
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(
            target=proxy.serve, args=(self.listener, self.config), daemon=True
        ).start()
        self.addCleanup(self._stop_proxy)
        self.server = start_server()

    def _stop_proxy(self) -> None:
        # Closing alone does not wake accept() on Linux.
        try:
            self.listener.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.listener.close()

    def _start(self) -> str:
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        return f"127.0.0.1:{self.server.server_port}"

    def _client(self) -> http.client.HTTPConnection:
        client = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(client.close)
        return client

    def test_http_hides_identifying_headers(self) -> None:
        address = self._start()
        client = self._client()
        client.request(
            "GET",
            f"http://{address}/page?q=1",
            headers={
                "User-Agent": "MyBrowser/1.0",
                "X-Forwarded-For": "10.0.0.5",
                "Via": "1.1 office",
                "Proxy-Authorization": "Basic c2VjcmV0",
                "Accept": "text/plain",
            },
        )
        response = client.getresponse()
        self.assertEqual((response.status, response.read()), (200, b"/page?q=1"))
        path, headers = EchoHandler.seen[0]
        self.assertEqual(path, "/page?q=1")
        self.assertEqual(headers["user-agent"], "TestBrowser/1.0")
        self.assertEqual(headers["accept"], "text/plain")
        for name in ("x-forwarded-for", "via", "proxy-authorization"):
            self.assertNotIn(name, headers)

    def test_large_body_is_forwarded_whole(self) -> None:
        address = self._start()
        body = b"0123456789" * 50_000
        client = self._client()
        client.request("POST", f"http://{address}/upload", body=body)
        self.assertEqual(client.getresponse().read(), body)

    def test_https_is_tunnelled_and_verified(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            cert, key = Path(folder, "cert.pem"), Path(folder, "key.pem")
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-days", "1", "-subj", "/CN=localhost",
                 "-addext", "subjectAltName=DNS:localhost",
                 "-keyout", key, "-out", cert],
                check=True,
                capture_output=True,
            )
            server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_tls.load_cert_chain(cert, key)
            self.server.socket = server_tls.wrap_socket(
                self.server.socket, server_side=True
            )
            self._start()
            trusting = ssl.create_default_context(cafile=str(cert))
            client = http.client.HTTPSConnection(
                "127.0.0.1", self.port, context=trusting, timeout=5
            )
            self.addCleanup(client.close)
            client.set_tunnel("localhost", self.server.server_port)
            client.request("GET", "/secret")
            self.assertEqual(client.getresponse().read(), b"/secret")

    def test_unreachable_server_gives_502(self) -> None:
        with socket.create_server(("127.0.0.1", 0)) as unused:
            port = unused.getsockname()[1]
        self.server.server_close()
        client = self._client()
        client.request("GET", f"http://127.0.0.1:{port}/")
        self.assertEqual(client.getresponse().status, 502)

    def test_blocked_hosts_give_403(self) -> None:
        self.server.server_close()
        client = self._client()
        client.request("GET", "http://x.ads.test/")
        self.assertEqual(client.getresponse().status, 403)

    def test_garbage_gives_400(self) -> None:
        self.server.server_close()
        with socket.create_connection(("127.0.0.1", self.port), 5) as client:
            client.sendall(b"nonsense\r\n\r\n")
            self.assertIn(b"400 Bad Request", client.recv(1024))


    def _stats(self) -> dict:
        client = self._client()
        client.request("GET", "/stats.json")  # straight to the proxy, as a browser would
        response = client.getresponse()
        self.assertEqual(response.status, 200)
        return json.loads(response.read())

    def test_the_status_page_counts_what_happened(self) -> None:
        address = self._start()
        for url, headers in (
            (f"http://{address}/private-page", {"User-Agent": "Mine", "Via": "office"}),
            (f"http://{address}/", {"User-Agent": "Mine"}),
            ("http://x.ADS.test/", {}),
        ):
            client = self._client()
            client.request("GET", url, headers=headers)
            client.getresponse().read()
        stats = self._stats()
        self.assertEqual((stats["http"], stats["blocked"], stats["tunnels"]), (2, 1, 0))
        self.assertEqual(stats["hidden_headers"], [["user-agent", 2], ["via", 1]])
        self.assertEqual(stats["blocked_domains"], [["x.ads.test", 1]])
        self.assertGreater(stats["received"], 0)
        self.assertEqual(stats["block_list"], 1)
        self.assertNotIn("private-page", json.dumps(stats))
        self.assertNotIn(address, json.dumps(stats))

    def test_the_page_itself(self) -> None:
        self.server.server_close()
        for path, expected in (("/", 200), ("/?x=1", 200), ("/nothing", 404)):
            client = self._client()
            client.request("GET", path)
            response = client.getresponse()
            self.assertEqual(response.status, expected)
            self.assertEqual(response.headers["X-Frame-Options"], "DENY")
            response.read()

    def test_another_name_for_the_proxy_does_not_loop(self) -> None:
        self.server.server_close()
        client = self._client()
        # 127.1 is the same address in a form that no list of names would catch.
        client.request("GET", f"http://127.1:{self.port}/")
        self.assertEqual(client.getresponse().status, 508)


class StatsTest(unittest.TestCase):
    def test_endless_names_do_not_fill_the_memory(self) -> None:
        stats = status.Stats()
        for i in range(status.MAX_BLOCKED_NAMES + 50):
            stats.block(f"{i}.ads.test")
        self.assertEqual(stats.snapshot()["blocked"], status.MAX_BLOCKED_NAMES + 50)
        self.assertEqual(len(stats._blocked), status.MAX_BLOCKED_NAMES)


class SocksTest(unittest.TestCase):
    def test_the_socks_proxy_gets_the_name_and_passes_the_data(self) -> None:
        with socket.create_server(("127.0.0.1", 0)) as listener:
            socks = FakeSocks(listener.getsockname())
            socks.start()
            with proxy.connect("hidden.test", 443, socks.address) as client:
                server, _ = listener.accept()
                with server:
                    client.sendall(b"hello")
                    self.assertEqual(proxy.read_exactly(server, 5), b"hello")
                    server.sendall(b"back")
                    self.assertEqual(proxy.read_exactly(client, 4), b"back")
        socks.listener.close()
        self.assertEqual(socks.asked_for, (b"hidden.test", 443))

    def test_a_refusal_is_an_error(self) -> None:
        socks = FakeSocks(None)
        socks.start()
        with self.assertRaisesRegex(OSError, "code 5"):
            proxy.connect("hidden.test", 443, socks.address)
        socks.listener.close()


class ConfigTest(unittest.TestCase):
    def test_settings_and_block_list(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "block.txt").write_text(
                "# trackers\nads.test\n0.0.0.0 Track.test www.track.test\n127.0.0.1 localhost\n"
            )
            path = Path(folder, "config.ini")
            path.write_text(
                "[proxy]\nlocal_host=127.0.0.1\nlocal_port=1\nbuffer_size=1\n"
                "socks5=127.0.0.1:9050\nblock_file=block.txt\n"
            )
            config = proxy.load_config(path)
        self.assertEqual(config.upstream, ("127.0.0.1", 9050))
        self.assertEqual(config.user_agent, proxy.DEFAULT_USER_AGENT)
        self.assertEqual(config.blocked, {"ads.test", "track.test", "www.track.test"})

    def test_the_settings_in_the_repository_load(self) -> None:
        self.assertEqual(proxy.load_config().port, 8888)

    def test_blocking_covers_subdomains_only(self) -> None:
        blocked = frozenset({"ads.test"})
        self.assertTrue(proxy.is_blocked("x.ADS.test.", blocked))
        self.assertFalse(proxy.is_blocked("myads.test", blocked))


class ParseAddressTest(unittest.TestCase):
    def test_addresses(self) -> None:
        self.assertEqual(proxy.parse_address("example.com", 80), ("example.com", 80))
        self.assertEqual(proxy.parse_address("example.com:81", 80), ("example.com", 81))
        self.assertEqual(proxy.parse_address("[::1]:443", 80), ("::1", 443))
        with self.assertRaises(proxy.BadRequestError):
            proxy.parse_address("example.com:port", 80)


if __name__ == "__main__":
    unittest.main()
