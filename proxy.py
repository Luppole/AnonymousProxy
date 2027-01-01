"""Local HTTP/HTTPS proxy that removes or replaces identifying request headers."""

import argparse
import configparser
import logging
import selectors
import socket
import struct
import threading
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from urllib.parse import urlsplit

from status import Stats, answer

CONFIG_PATH = Path(__file__).with_name("config.ini")
# A common browser, because a name of our own would make every request stand out.
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
)
MAX_HEAD_SIZE = 64 * 1024
CONNECT_TIMEOUT = 10
IDLE_TIMEOUT = 60
SOCKS_PORT = 1080

# Headers that reveal the client or that it is using a proxy.
STRIPPED_HEADERS = frozenset(
    {
        "client-ip",
        "connection",
        "forwarded",
        "proxy-authorization",
        "proxy-connection",
        "true-client-ip",
        "user-agent",
        "via",
        "x-client-ip",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-real-ip",
    }
)

logger = logging.getLogger("proxy")


class BadRequestError(Exception):
    """The client sent something that is not a usable proxy request."""


@dataclass(frozen=True)
class Config:
    host: str
    port: int
    buffer_size: int
    log_file: str
    log_level: str
    user_agent: str = DEFAULT_USER_AGENT
    upstream: tuple[str, int] | None = None
    blocked: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True)
class RequestHead:
    method: str
    target: str
    version: str
    headers: tuple[tuple[str, str], ...]


def load_config(path: Path = CONFIG_PATH) -> Config:
    """
    Read the proxy settings.

    :param path: Location of the ini file.
    :return: The parsed settings.
    """
    parser = configparser.ConfigParser()
    with path.open(encoding="utf-8") as file:
        parser.read_file(file)
    section = parser["proxy"]
    upstream = section.get("socks5", "").strip()
    block_file = section.get("block_file", "").strip()
    return Config(
        host=section["local_host"],
        port=section.getint("local_port"),
        buffer_size=section.getint("buffer_size"),
        log_file=section.get("log_file", ""),
        log_level=section.get("log_level", "INFO"),
        user_agent=section.get("user_agent", "").strip() or DEFAULT_USER_AGENT,
        upstream=parse_address(upstream, SOCKS_PORT) if upstream else None,
        blocked=load_block_list(path.parent / block_file) if block_file else frozenset(),
    )


def load_block_list(path: Path) -> frozenset[str]:
    """
    Read the domains to refuse.

    :param path: A file with one domain on each line, or in the format of a hosts file.
    :return: The domains, in lower case.
    """
    domains = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        words = line.partition("#")[0].split()
        # A hosts file puts an address first: "0.0.0.0 ads.example.com".
        domains.update(w.lower().strip(".") for w in (words[1:] or words))
    return frozenset(domains - {"", "localhost"})


def is_blocked(host: str, blocked: frozenset[str]) -> bool:
    """
    Check a host against the block list. Blocking a domain blocks its subdomains too.

    :param host: The host a client asked for.
    :param blocked: Domains to refuse.
    :return: Whether to refuse the request.
    """
    labels = host.lower().rstrip(".").split(".")
    return any(".".join(labels[i:]) in blocked for i in range(len(labels)))


def read_head(client: socket.socket, buffer_size: int) -> tuple[bytes, bytes]:
    """
    Read from the client until the end of the request headers.

    :param client: Connected client socket.
    :param buffer_size: Bytes to read at a time.
    :return: The raw headers, and any body bytes that arrived with them.
    """
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = client.recv(buffer_size)
        if not chunk:
            raise BadRequestError("connection closed before the headers ended")
        data += chunk
        if len(data) > MAX_HEAD_SIZE:
            raise BadRequestError("headers are too large")
    head, _, rest = data.partition(b"\r\n\r\n")
    return head, rest


def parse_head(raw: bytes) -> RequestHead:
    """
    Parse a request line and its headers.

    :param raw: Header bytes, without the blank line that ends them.
    :return: The parsed request head.
    """
    request_line, *header_lines = raw.decode("latin-1").split("\r\n")
    try:
        method, target, version = request_line.split(" ")
        headers = []
        for line in header_lines:
            name, value = line.split(":", 1)
            headers.append((name, value.strip()))
    except ValueError as exc:
        raise BadRequestError("malformed request") from exc
    return RequestHead(method, target, version, tuple(headers))


def parse_address(authority: str, default_port: int) -> tuple[str, int]:
    """
    Split ``host:port``, including bracketed IPv6 addresses.

    :param authority: The host, with an optional port.
    :param default_port: Port to use when none is given.
    :return: Host and port.
    """
    try:
        parts = urlsplit(f"//{authority}")
        host, port = parts.hostname, parts.port
    except ValueError as exc:
        raise BadRequestError(f"invalid address: {authority}") from exc
    if not host:
        raise BadRequestError("missing host")
    return host, default_port if port is None else port


def resolve_target(head: RequestHead) -> tuple[str, int, str]:
    """
    Work out where a plain HTTP request should go.

    :param head: The parsed request head.
    :return: Host, port and the path to request from that host.
    """
    if head.target.lower().startswith("http://"):
        parts = urlsplit(head.target)
        path = parts.path or "/"
        if parts.query:
            path += f"?{parts.query}"
        host, port = parse_address(parts.netloc.rpartition("@")[2], 80)
        return host, port, path
    host_header = next((v for n, v in head.headers if n.lower() == "host"), "")
    host, port = parse_address(host_header, 80)
    return host, port, head.target


def build_request(
    head: RequestHead, path: str, user_agent: str = DEFAULT_USER_AGENT
) -> bytes:
    """
    Rebuild a request without its identifying headers.

    :param head: The parsed request head.
    :param path: Path to put in the request line.
    :param user_agent: The browser to claim to be.
    :return: Header bytes to send to the server.
    """
    lines = [f"{head.method} {path} {head.version}"]
    lines += [
        f"{name}: {value}"
        for name, value in head.headers
        if name.strip().lower() not in STRIPPED_HEADERS
    ]
    lines += [f"User-Agent: {user_agent}", "Connection: close"]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")


def hidden_headers(head: RequestHead) -> list[str]:
    """
    List the headers that ``build_request`` leaves out because they identify the client.

    :param head: The parsed request head.
    :return: Their names, in lower case.
    """
    names = [name.strip().lower() for name, _ in head.headers]
    return [n for n in names if n in STRIPPED_HEADERS and n != "connection"]


def is_own_address(client: socket.socket, host: str, port: int) -> bool:
    """
    Check whether a request is for the proxy itself. Forwarding it would never end.

    :param client: Connected client socket.
    :param host: Host the client asked for.
    :param port: Port the client asked for.
    :return: Whether the proxy should answer on its own.
    """
    own_host, own_port = client.getsockname()[:2]
    return port == own_port and host in {own_host, "127.0.0.1", "::1", "localhost"}


def relay(
    client: socket.socket,
    server: socket.socket,
    buffer_size: int,
    count: Callable[[str, int], None] = lambda name, amount: None,
) -> None:
    """
    Copy bytes both ways until both sides finish or the connection goes idle.

    :param client: Connected client socket.
    :param server: Connected server socket.
    :param buffer_size: Bytes to read at a time.
    :param count: Told about every piece, as ``sent`` or ``received`` and its size.
    """
    with selectors.DefaultSelector() as selector:
        selector.register(client, selectors.EVENT_READ, server)
        selector.register(server, selectors.EVENT_READ, client)
        while selector.get_map():
            events = selector.select(IDLE_TIMEOUT)
            if not events:
                return
            for key, _ in events:
                source, destination = key.fileobj, key.data
                data = source.recv(buffer_size)
                if data:
                    count("sent" if source is client else "received", len(data))
                    destination.sendall(data)
                    continue
                selector.unregister(source)
                destination.shutdown(socket.SHUT_WR)


def connect(
    host: str, port: int, upstream: tuple[str, int] | None = None
) -> socket.socket:
    """
    Connect to a server, directly or through a SOCKS5 proxy such as Tor.

    The SOCKS5 proxy also looks up the host name, so your own DNS server never sees it.

    :param host: Host to reach.
    :param port: Port to reach.
    :param upstream: Address of the SOCKS5 proxy, if there is one.
    :return: A socket connected to the server.
    """
    if upstream is None:
        return socket.create_connection((host, port), CONNECT_TIMEOUT)
    name = host.encode("idna")
    if len(name) > 255:
        raise OSError("host name is too long")
    server = socket.create_connection(upstream, CONNECT_TIMEOUT)
    try:
        server.sendall(b"\x05\x01\x00")  # version 5, one method: no password
        if read_exactly(server, 2) != b"\x05\x00":
            raise OSError("the SOCKS5 proxy wants a password")
        server.sendall(
            b"\x05\x01\x00\x03" + bytes([len(name)]) + name + struct.pack(">H", port)
        )
        _, status, _, kind = read_exactly(server, 4)
        if status != 0:
            raise OSError(f"the SOCKS5 proxy could not connect (code {status})")
        # The reply repeats an address that we don't need, but have to read past.
        length = {1: 4, 4: 16}.get(kind) or read_exactly(server, 1)[0]
        read_exactly(server, length + 2)
    except BaseException:
        server.close()
        raise
    return server


def read_exactly(source: socket.socket, size: int) -> bytes:
    """
    Read a fixed number of bytes.

    :param source: Connected socket.
    :param size: How many bytes to read.
    :return: The bytes.
    """
    data = b""
    while len(data) < size:
        chunk = source.recv(size - len(data))
        if not chunk:
            raise OSError("connection closed too early")
        data += chunk
    return data


def send_error(client: socket.socket, status: str) -> None:
    """
    Tell the client that its request failed.

    :param client: Connected client socket.
    :param status: Status code and reason, such as ``502 Bad Gateway``.
    """
    try:
        client.sendall(
            f"HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode()
        )
    except OSError:
        logger.debug("Client left before the error could be sent")


def handle_client(client: socket.socket, config: Config, stats: Stats) -> None:
    """
    Serve one client connection.

    :param client: Connected client socket.
    :param config: The proxy settings.
    :param stats: Counters for the status page.
    """
    with client:
        client.settimeout(IDLE_TIMEOUT)
        try:
            raw, body = read_head(client, config.buffer_size)
            head = parse_head(raw)
            is_tunnel = head.method.upper() == "CONNECT"
            if is_tunnel:
                host, port = parse_address(head.target, 443)
                first_bytes = body
            else:
                host, port, path = resolve_target(head)
                first_bytes = build_request(head, path, config.user_agent) + body
        except BadRequestError as exc:
            logger.warning("Rejected request: %s", exc)
            send_error(client, "400 Bad Request")
            return
        except OSError as exc:
            logger.warning("Client connection failed: %s", exc)
            return

        if not is_tunnel and is_own_address(client, host, port):
            settings = {
                "upstream": "{}:{}".format(*config.upstream) if config.upstream else None,
                "block_list": len(config.blocked),
            }
            try:
                client.sendall(answer(path, stats, settings))
            except OSError:
                logger.debug("Client left before the status page was sent")
            return

        if is_blocked(host, config.blocked):
            stats.block(host.lower().rstrip("."))
            logger.info("Blocked %s", host)
            send_error(client, "403 Forbidden")
            return

        try:
            server = connect(host, port, config.upstream)
        except (OSError, UnicodeError) as exc:
            stats.count("failed")
            logger.warning("Could not reach %s:%s: %s", host, port, exc)
            send_error(client, "502 Bad Gateway")
            return

        if not is_tunnel and server.getpeername()[:2] == client.getsockname()[:2]:
            # Another name for our own address.
            server.close()
            logger.warning("Refused %s:%s, which leads back to this proxy", host, port)
            send_error(client, "508 Loop Detected")
            return

        stats.count("tunnels" if is_tunnel else "http")
        if not is_tunnel:
            stats.hide(hidden_headers(head))

        with server:
            server.settimeout(IDLE_TIMEOUT)
            try:
                if is_tunnel:
                    client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                if first_bytes:
                    server.sendall(first_bytes)
                relay(client, server, config.buffer_size, stats.count)
            except OSError as exc:
                logger.info("Connection to %s:%s ended early: %s", host, port, exc)
                return
        logger.info("Finished %s %s:%s", head.method, host, port)


def serve(
    listener: socket.socket, config: Config, stats: Stats | None = None
) -> None:
    """
    Accept clients until the listening socket is closed.

    :param listener: Bound, listening socket.
    :param config: The proxy settings.
    :param stats: Counters for the status page. New ones when left out.
    """
    stats = stats or Stats()
    while True:
        try:
            client, _ = listener.accept()
        except OSError:
            return
        threading.Thread(
            target=handle_client, args=(client, config, stats), daemon=True
        ).start()


def _run() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=CONFIG_PATH, help="settings file")
    parser.add_argument("--port", type=int, help="port to listen on")
    parser.add_argument(
        "--socks5", metavar="HOST:PORT", help="send traffic through this proxy, such as Tor"
    )
    args = parser.parse_args()
    config = load_config(args.config)
    if args.port is not None:
        config = replace(config, port=args.port)
    if args.socks5:
        config = replace(config, upstream=parse_address(args.socks5, SOCKS_PORT))
    handlers: list[logging.Handler] = [logging.StreamHandler()]
    if config.log_file:
        handlers.append(logging.FileHandler(config.log_file, encoding="utf-8"))
    logging.basicConfig(
        level=config.log_level,
        format="%(asctime)s - %(levelname)s - %(message)s",
        handlers=handlers,
    )
    with socket.create_server((config.host, config.port)) as listener:
        logger.info("Listening on %s:%s", config.host, config.port)
        logger.info("Status page: http://%s:%s/", config.host, config.port)
        if config.upstream:
            logger.info("Sending traffic through %s:%s", *config.upstream)
        if config.blocked:
            logger.info("Blocking %s domains", len(config.blocked))
        try:
            serve(listener, config)
        except KeyboardInterrupt:
            logger.info("Stopped")


if __name__ == "__main__":
    _run()
