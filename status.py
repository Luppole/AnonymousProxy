"""The status page: what the proxy hid and blocked since it started.

Counts live in memory only and are gone when the proxy stops. The sites you visit are
not recorded, only how many connections there were. Blocked domains are kept by name.
"""

import json
import threading
import time
from collections import Counter
from pathlib import Path

PAGE_PATH = Path(__file__).with_name("status.html")
TOP_BLOCKED = 20
# Enough for real use. A page that invents endless host names can't fill the memory.
MAX_BLOCKED_NAMES = 5000


class Stats:
    """Counters that many connections can change at the same time."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._started = time.monotonic()
        self._totals: Counter[str] = Counter()
        self._hidden: Counter[str] = Counter()
        self._blocked: Counter[str] = Counter()

    def count(self, name: str, amount: int = 1) -> None:
        """
        Add to one of the totals.

        :param name: ``http``, ``tunnels``, ``failed``, ``sent`` or ``received``.
        :param amount: How much to add.
        """
        with self._lock:
            self._totals[name] += amount

    def hide(self, headers: list[str]) -> None:
        """
        Remember which headers were taken out of a request.

        :param headers: Names of the headers.
        """
        with self._lock:
            self._hidden.update(headers)

    def block(self, domain: str) -> None:
        """
        Remember a refused request.

        :param domain: The domain the client asked for.
        """
        with self._lock:
            self._totals["blocked"] += 1
            if domain in self._blocked or len(self._blocked) < MAX_BLOCKED_NAMES:
                self._blocked[domain] += 1

    def snapshot(self) -> dict[str, object]:
        """
        Everything the page shows.

        :return: Plain data that fits in JSON.
        """
        with self._lock:
            names = ("http", "tunnels", "blocked", "failed", "sent", "received")
            return {
                "seconds": int(time.monotonic() - self._started),
                **{name: self._totals[name] for name in names},
                "hidden_headers": self._hidden.most_common(),
                "blocked_domains": self._blocked.most_common(TOP_BLOCKED),
            }


def answer(path: str, stats: Stats, settings: dict[str, object]) -> bytes:
    """
    Answer a request for the proxy itself.

    :param path: The path that was asked for.
    :param stats: The counters to show.
    :param settings: What the page says about how the proxy is set up.
    :return: A full HTTP response.
    """
    path = path.partition("?")[0]
    if path == "/":
        return _response("200 OK", "text/html; charset=utf-8", PAGE_PATH.read_bytes())
    if path == "/stats.json":
        body = json.dumps({**stats.snapshot(), **settings}).encode()
        return _response("200 OK", "application/json", body)
    return _response("404 Not Found", "text/plain", b"There is nothing here.\n")


def _response(status: str, kind: str, body: bytes) -> bytes:
    head = (
        f"HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {len(body)}\r\n"
        "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
        # Other sites can't put the page in a frame or read the numbers.
        "X-Frame-Options: DENY\r\nCross-Origin-Resource-Policy: same-origin\r\n"
        "Connection: close\r\n\r\n"
    )
    return head.encode() + body
