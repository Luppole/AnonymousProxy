"""End-to-end tests: real clients, the real proxy and local servers."""

import http.client
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import proxy


class EchoHandler(BaseHTTPRequestHandler):
    """Records each request and answers with its body, or its path."""

    seen: list[tuple[str, dict[str, str]]] = []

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


class ProxyTest(unittest.TestCase):
    def setUp(self) -> None:
        EchoHandler.seen.clear()
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(
            target=proxy.serve, args=(self.listener, 4096), daemon=True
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
        self.assertEqual(headers["user-agent"], proxy.USER_AGENT)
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

    def test_garbage_gives_400(self) -> None:
        self.server.server_close()
        with socket.create_connection(("127.0.0.1", self.port), 5) as client:
            client.sendall(b"nonsense\r\n\r\n")
            self.assertIn(b"400 Bad Request", client.recv(1024))


class ParseAddressTest(unittest.TestCase):
    def test_addresses(self) -> None:
        self.assertEqual(proxy.parse_address("example.com", 80), ("example.com", 80))
        self.assertEqual(proxy.parse_address("example.com:81", 80), ("example.com", 81))
        self.assertEqual(proxy.parse_address("[::1]:443", 80), ("::1", 443))
        with self.assertRaises(proxy.BadRequestError):
            proxy.parse_address("example.com:port", 80)


if __name__ == "__main__":
    unittest.main()
