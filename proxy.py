"""Local HTTP/HTTPS proxy that removes or replaces identifying request headers."""

import configparser
import logging
import selectors
import socket
import threading
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

CONFIG_PATH = Path(__file__).with_name("config.ini")
USER_AGENT = "AnonymizedProxy"
MAX_HEAD_SIZE = 64 * 1024
CONNECT_TIMEOUT = 10
IDLE_TIMEOUT = 60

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
    return Config(
        host=section["local_host"],
        port=section.getint("local_port"),
        buffer_size=section.getint("buffer_size"),
        log_file=section.get("log_file", ""),
        log_level=section.get("log_level", "INFO"),
    )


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


def build_request(head: RequestHead, path: str) -> bytes:
    """
    Rebuild a request without its identifying headers.

    :param head: The parsed request head.
    :param path: Path to put in the request line.
    :return: Header bytes to send to the server.
    """
    lines = [f"{head.method} {path} {head.version}"]
    lines += [
        f"{name}: {value}"
        for name, value in head.headers
        if name.strip().lower() not in STRIPPED_HEADERS
    ]
    lines += [f"User-Agent: {USER_AGENT}", "Connection: close"]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")


def relay(client: socket.socket, server: socket.socket, buffer_size: int) -> None:
    """
    Copy bytes both ways until both sides finish or the connection goes idle.

    :param client: Connected client socket.
    :param server: Connected server socket.
    :param buffer_size: Bytes to read at a time.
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
                    destination.sendall(data)
                    continue
                selector.unregister(source)
                destination.shutdown(socket.SHUT_WR)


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


def handle_client(client: socket.socket, buffer_size: int) -> None:
    """
    Serve one client connection.

    :param client: Connected client socket.
    :param buffer_size: Bytes to read at a time.
    """
    with client:
        client.settimeout(IDLE_TIMEOUT)
        try:
            raw, body = read_head(client, buffer_size)
            head = parse_head(raw)
            is_tunnel = head.method.upper() == "CONNECT"
            if is_tunnel:
                host, port = parse_address(head.target, 443)
                first_bytes = body
            else:
                host, port, path = resolve_target(head)
                first_bytes = build_request(head, path) + body
        except BadRequestError as exc:
            logger.warning("Rejected request: %s", exc)
            send_error(client, "400 Bad Request")
            return
        except OSError as exc:
            logger.warning("Client connection failed: %s", exc)
            return

        try:
            server = socket.create_connection((host, port), CONNECT_TIMEOUT)
        except (OSError, UnicodeError) as exc:
            logger.warning("Could not reach %s:%s: %s", host, port, exc)
            send_error(client, "502 Bad Gateway")
            return

        with server:
            server.settimeout(IDLE_TIMEOUT)
            try:
                if is_tunnel:
                    client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                if first_bytes:
                    server.sendall(first_bytes)
                relay(client, server, buffer_size)
            except OSError as exc:
                logger.info("Connection to %s:%s ended early: %s", host, port, exc)
                return
        logger.info("Finished %s %s:%s", head.method, host, port)


def serve(listener: socket.socket, buffer_size: int) -> None:
    """
    Accept clients until the listening socket is closed.

    :param listener: Bound, listening socket.
    :param buffer_size: Bytes to read at a time.
    """
    while True:
        try:
            client, _ = listener.accept()
        except OSError:
            return
        threading.Thread(
            target=handle_client, args=(client, buffer_size), daemon=True
        ).start()


def _run() -> None:
    config = load_config()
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
        try:
            serve(listener, config.buffer_size)
        except KeyboardInterrupt:
            logger.info("Stopped")


if __name__ == "__main__":
    _run()
