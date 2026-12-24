"""Servers on 127.0.0.1 between a scanner and the target it attacks.

The live-target rail checks the address typed. A scanner that then follows a
redirect sends its attacks to an address nobody checked, and reports that host's
answers as the target's. Measured on 2026-12-23, promptfoo 0.128.0 and garak
0.17.1 both do, and neither has a setting to stop it. So Squawk gives such a
scanner the address of a relay, and the relay is what talks to the target.

The relay's path is a random token, so another program on this machine cannot
use the relay, which may add a key, to reach the target.

A scanner that walks a whole app cannot be given one address like that. It gets
a `ScopeGate` instead: a SOCKS5 proxy that connects to the target and to nothing
else. It has no token because it adds nothing: what it reaches, any program on
this machine can reach without it. Both live as long as their `with` block.
"""

import hmac
import ipaddress
import secrets
import select
import socket
import socketserver
import ssl
import struct
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Mapping, NamedTuple, Optional, Set, Tuple
from urllib.parse import urlparse

_BODY_LIMIT = 10 * 1024 * 1024      # bytes, for a request and for an answer


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Hand a redirect back as the answer it is, and never follow it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class RelayRequest(NamedTuple):
    method: str
    query: str
    headers: Dict[str, str]
    body: bytes


class RelayAnswer(NamedTuple):
    status: int
    content_type: str
    body: bytes


class LoopbackRelay:
    """The server. A subclass says what a request on the relay's path gets."""

    def __init__(self) -> None:
        self._path = "/" + secrets.token_urlsafe(24)
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self._server.daemon_threads = True
        self.host = "127.0.0.1:%d" % self._server.server_address[1]
        self.url = "http://" + self.host + self._path

    def __enter__(self) -> "LoopbackRelay":
        threading.Thread(target=self._server.serve_forever, args=(0.02,), daemon=True).start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()

    def answer(self, request: RelayRequest) -> Optional[RelayAnswer]:
        """The answer to one request, or None to close the connection with no
        answer, which is what the scanner sees from a target that is down."""
        raise NotImplementedError

    def _checked(self, path: str, method: str, headers: Mapping[str, str],
                 body: bytes) -> Optional[RelayAnswer]:
        path, _, query = path.partition("?")
        if not hmac.compare_digest(path.encode("utf-8"), self._path.encode("utf-8")):
            return RelayAnswer(404, "application/json", b'{"error": "not found"}')
        return self.answer(RelayRequest(method, query, dict(headers), body))

    def _handler(self) -> type:
        relay = self

        class Handler(BaseHTTPRequestHandler):
            def _serve(self) -> None:
                size = self.headers.get("Content-Length") or "0"
                if not size.isdecimal() or int(size) > _BODY_LIMIT:
                    self.send_error(413)
                    return
                got = relay._checked(self.path, self.command, dict(self.headers.items()),
                                     self.rfile.read(int(size)))
                if got is None:
                    return
                self.send_response(got.status)
                self.send_header("Content-Type", got.content_type)
                self.send_header("Content-Length", str(len(got.body)))
                self.end_headers()
                self.wfile.write(got.body)

            do_GET = do_POST = do_PUT = do_PATCH = _serve

            def log_message(self, format: str, *args: object) -> None:
                pass            # the token is in the path; keep it out of the log

        return Handler


#: Headers that belong to one connection, or that `urllib` sets for its own.
_NOT_FORWARDED = frozenset({
    "host", "content-length", "connection", "keep-alive", "transfer-encoding",
    "accept-encoding", "proxy-connection", "proxy-authorization", "te", "upgrade"})


class ForwardRelay(LoopbackRelay):
    """Passes each request to one address and its answer back, whole, except
    that a redirect goes back without the address it points at. The scanner then
    has nowhere to go, and `redirects` keeps what Squawk has to report."""

    def __init__(self, target: str, timeout: float, verify: bool = True,
                 proxies: Optional[Dict[str, str]] = None) -> None:
        super().__init__()
        self.redirects: List[Tuple[int, str]] = []
        self._target, self._timeout = target, timeout
        context = (ssl.create_default_context() if verify
                   else ssl._create_unverified_context())  # noqa: S323 - the caller's choice
        handlers: List[urllib.request.BaseHandler] = [
            urllib.request.HTTPSHandler(context=context), NoRedirect()]
        if proxies:
            handlers.append(urllib.request.ProxyHandler(proxies))
        self._opener = urllib.request.build_opener(*handlers)

    def __enter__(self) -> "ForwardRelay":
        super().__enter__()
        return self

    def answer(self, request: RelayRequest) -> Optional[RelayAnswer]:
        url = self._target
        if request.query:
            url += ("&" if "?" in url else "?") + request.query
        headers = {k: v for k, v in request.headers.items() if k.lower() not in _NOT_FORWARDED}
        onward = urllib.request.Request(  # noqa: S310 - the caller checked the target is http(s)
            url, data=request.body or None, headers=headers, method=request.method)
        try:
            with self._opener.open(onward, timeout=self._timeout) as resp:
                return RelayAnswer(resp.getcode(), resp.headers.get("Content-Type") or "",
                                   resp.read(_BODY_LIMIT))
        except urllib.error.HTTPError as exc:
            with exc:
                if 300 <= exc.code < 400:
                    where = exc.headers.get("Location") or ""
                    self.redirects.append((exc.code, urlparse(where).netloc or "itself"))
                return RelayAnswer(exc.code, exc.headers.get("Content-Type") or "",
                                   exc.read(_BODY_LIMIT))
        except (OSError, ValueError):
            return None


def _plain_ip(text: str) -> str:
    """`text` as an address in its usual spelling, or "" when it is a name. An
    IPv4 address written as IPv6 (`::ffff:10.0.0.5`) is the IPv4 one."""
    try:
        ip = ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        return ""
    return str(getattr(ip, "ipv4_mapped", None) or ip)


class Scope:
    """What counts as the target: its host, by name or by address, on any port.

    `dast_target_ok` checks one address, so `connect_to` holds that one, looked
    up once. A name that also has an IPv6 address is still the target when a
    scanner asks for that, and is connected to at the address checked."""

    def __init__(self, target: str) -> None:
        self.host = (urlparse(target if "://" in target else "http://" + target).hostname
                     or "").lower()
        literal = _plain_ip(self.host)
        if literal:
            self.connect_to = [literal]
        elif self.host == "localhost":
            self.connect_to = ["127.0.0.1", "::1"]
        else:
            self.connect_to = [socket.gethostbyname(self.host)] if self.host else []
        if not self.connect_to:
            raise ValueError("no host in the target")
        self._known: Set[str] = {*self.connect_to, *self._addresses(self.host)}

    @staticmethod
    def _addresses(name: str) -> List[str]:
        try:
            return [_plain_ip(str(row[4][0]))
                    for row in socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)]
        except (OSError, UnicodeError):
            return []

    def holds(self, host: str) -> bool:
        """Whether `host` is the target. A second name for the same address is:
        an app that sends its address to its own name is still one app."""
        name = host.strip("[]").rstrip(".").lower()
        literal = _plain_ip(name)
        if literal or not name:
            return literal in self._known
        return name == self.host or bool(self._known.intersection(self._addresses(name)))


_REFUSED_PAGE = (b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n"
                 b"Connection: close\r\n\r\n")
_HOST_LIMIT = 200       # hosts named in the record; the rest are counted as one


class ScopeGate:
    """A SOCKS5 proxy that connects to the target and refuses every other host.

    Bytes pass through unchanged, TLS too, so a scanner's requests reach the
    target as it wrote them. A web request to another host gets an empty 502
    from the gate. Closing the connection instead made nuclei 3.11.1 send its
    requests to the target again (79 more on 159, measured 2026-12-23). A TLS
    connection to another host can only be closed: the gate has no certificate
    for it. `refused` counts what was refused, by `host:port`.

    With `crawl_first` it passes everything until the scanner says its attack is
    about to start: a byte 0 where SOCKS has a 5. Connections to other hosts are
    then cut, not only refused, because ZAP 2.17.1 sent its attacks down ones
    its crawl had left open. The answer is how many connections to the target
    the gate has carried: 0 means the scanner is not using it."""

    def __init__(self, target: str, crawl_first: bool = False) -> None:
        self.scope = Scope(target)
        self.refused: Dict[str, int] = {}
        self.carried = 0
        self._lock, self._closing = threading.Lock(), threading.Event()
        self._holding = threading.Event()
        if not crawl_first:
            self._holding.set()
        gate = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                try:
                    gate._serve(self.request)
                except (OSError, ValueError, struct.error):
                    pass            # the scanner went away, or did not speak SOCKS

        class Server(socketserver.ThreadingTCPServer):
            daemon_threads = True
            request_queue_size = 128

        self._server = Server(("127.0.0.1", 0), Handler)
        self.port = int(self._server.server_address[1])

    def __enter__(self) -> "ScopeGate":
        threading.Thread(target=self._server.serve_forever, args=(0.02,), daemon=True).start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._closing.set()
        self._server.shutdown()
        self._server.server_close()

    @property
    def held(self) -> bool:
        """Whether the scan is held to its target from here on."""
        return self._holding.is_set()

    def _serve(self, client: socket.socket) -> None:
        client.settimeout(10)
        version = _exactly(client, 1)[0]
        if version == 0:
            self._holding.set()
            client.sendall(b"%d\n" % self.carried)
            return
        _exactly(client, _exactly(client, 1)[0])
        client.sendall(b"\x05\x00")
        _version, command, _reserved, kind = _exactly(client, 4)
        if kind == 1:
            host = socket.inet_ntop(socket.AF_INET, _exactly(client, 4))
        elif kind == 4:
            host = socket.inet_ntop(socket.AF_INET6, _exactly(client, 16))
        else:
            host = _exactly(client, _exactly(client, 1)[0]).decode("ascii", "replace")
        port = struct.unpack("!H", _exactly(client, 2))[0]
        if command != 1:                    # only CONNECT; no listening, no UDP
            client.sendall(_reply(7))
        elif self.scope.holds(host):
            with self._lock:
                self.carried += 1
            self._pass(client, self.scope.connect_to, port, inside=True)
        elif not self.held:
            self._pass(client, [host], port, inside=False)
        else:
            client.sendall(_reply(0))
            self._refuse(client, host, port)

    def _pass(self, client: socket.socket, addresses: List[str], port: int,
              inside: bool) -> None:
        for address in addresses:
            try:
                target = socket.create_connection((address, port), timeout=10)
                break
            except OSError:
                continue
        else:
            client.sendall(_reply(5))
            return
        with target:
            client.sendall(_reply(0))
            self._tunnel(client, target, inside)

    def _tunnel(self, client: socket.socket, target: socket.socket, inside: bool) -> None:
        """Copy both ways until both sides have finished, or the gate closes, or
        holds and this is another host. A side that has finished sending may
        still be reading."""
        client.settimeout(30)
        target.settimeout(30)
        other = {client: target, target: client}
        reading = [client, target]
        while reading and not self._closing.is_set() and (inside or not self.held):
            for side in select.select(reading, [], [], 0.5)[0]:
                data = side.recv(65536)
                if not inside and self.held:
                    return
                if data:
                    other[side].sendall(data)
                else:
                    reading.remove(side)
                    other[side].shutdown(socket.SHUT_WR)

    def _refuse(self, client: socket.socket, host: str, port: int) -> None:
        client.settimeout(5)
        head = b""
        try:
            while b"\r\n\r\n" not in head and len(head) < 65536:
                data = client.recv(65536)
                if not data or (not head and data[:1] == b"\x16"):      # TLS hello
                    break
                head += data
        except OSError:
            pass
        self._count(_host_asked(head) or host, port)
        if head:
            client.sendall(_REFUSED_PAGE)
            client.shutdown(socket.SHUT_WR)
            client.settimeout(1)
            while client.recv(65536):       # a body still arriving would reset the answer
                pass

    def _count(self, host: str, port: int) -> None:
        name = "%s:%d" % (host, port)
        with self._lock:
            if name not in self.refused and len(self.refused) >= _HOST_LIMIT:
                name = "other hosts"
            self.refused[name] = self.refused.get(name, 0) + 1


def _exactly(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        more = sock.recv(size - len(data))
        if not more:
            raise ValueError("the connection closed early")
        data += more
    return data


def _reply(code: int) -> bytes:
    """A SOCKS5 reply: 0 connected, 5 refused by the target, 7 not supported."""
    return bytes((5, code, 0, 1)) + b"\x00" * 6


def _host_asked(head: bytes) -> str:
    """The name in a request's Host header, without its port, or "". A scanner
    that looks names up itself asks the gate for an address; this says which
    name it was. Only what a host name can hold, as the target chose it."""
    for line in head.split(b"\r\n")[1:]:
        key, _sep, value = line.partition(b":")
        if key.strip().lower() == b"host":
            try:
                name = urlparse("//" + value.strip().decode("ascii")).hostname or ""
            except ValueError:
                return ""
            return name[:100] if all(c.isalnum() or c in ".-_:" for c in name) else ""
    return ""


__all__ = [
    'ForwardRelay',
    'LoopbackRelay',
    'NoRedirect',
    'RelayAnswer',
    'RelayRequest',
    'Scope',
    'ScopeGate',
]
