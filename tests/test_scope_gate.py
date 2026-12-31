"""The gate that holds a scanner to its target: what it connects to, what it
refuses, and that each scanner that leaves a target is run through it."""

import ast
import os
import socket
import struct
import sys
import threading
import types

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk.engine as E
from squawk import core, probes, stages, zap_hook
from squawk import relay as R

from support import package_files


class Listener:
    """A TCP server on a loopback address that keeps every byte it was sent and
    answers each connection with `answer`, after the sender has finished or, for
    a request, at the end of its head."""

    def __init__(self, address="127.0.0.1", answer=b"HTTP/1.1 200 OK\r\n\r\nhello", hold=False):
        self.got, self.answer, self.hold = [], answer, hold
        self.sock = socket.create_server((address, 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                conn, _a = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(conn,), daemon=True).start()

    def _one(self, conn):
        with conn:
            data = b""
            while True:
                more = conn.recv(65536)
                data += more
                if not more or (not self.hold and b"\r\n\r\n" in data):
                    break
            self.got.append(data)
            conn.sendall(self.answer)

    def close(self):
        self.sock.close()


@pytest.fixture
def listen():
    made = []

    def make(*args, **kw):
        made.append(Listener(*args, **kw))
        return made[-1]
    yield make
    for one in made:
        one.close()


def ask(gate, host, port, command=1):
    """Speak SOCKS5 to the gate; return (its reply code, the open socket)."""
    s = socket.create_connection(("127.0.0.1", gate.port), timeout=5)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    try:
        where = b"\x01" + socket.inet_aton(host)
    except OSError:
        where = (b"\x04" + socket.inet_pton(socket.AF_INET6, host) if ":" in host
                 else b"\x03" + bytes([len(host)]) + host.encode())
    s.sendall(bytes((5, command, 0)) + where + struct.pack("!H", port))
    return s.recv(10)[1], s


def rest(s):
    out = b""
    while True:
        more = s.recv(65536)
        if not more:
            return out
        out += more


def names(monkeypatch, table):
    """Look names up in `table` instead of DNS."""
    def every(name, _port, **_kw):
        if name not in table:
            raise OSError("no such name")
        return [(0, 0, 0, "", (a, 0)) for a in table[name]]
    monkeypatch.setattr(R.socket, "getaddrinfo", every)


class TestWhatCountsAsTheTarget:
    @pytest.mark.parametrize("target,host,inside", [
        ("http://10.0.0.5:3000/app", "10.0.0.5", True),
        ("10.0.0.5:3000", "10.0.0.5", True),
        ("http://10.0.0.5", "::ffff:10.0.0.5", True),
        ("http://10.0.0.5", "10.0.0.6", False),
        ("http://10.0.0.5", "", False),
        ("http://[fd00::5]:80", "fd00:0::5", True),
        ("http://[fd00::5]:80", "[fd00::5]", True),
        ("http://127.0.0.1", "127.0.0.2", False),
        ("http://app.example", "APP.example.", True),
        ("http://app.example", "192.0.2.10", True),
        ("http://app.example", "2001:db8::10", True),
        ("http://app.example", "www.app.example", True),
        ("http://192.0.2.10", "app.example", True),
        ("http://app.example", "other.example", False),
        ("http://app.example", "unknown.example", False),
    ])
    def test_by_name_or_by_address(self, monkeypatch, target, host, inside):
        names(monkeypatch, {"app.example": ["192.0.2.10", "2001:db8::10"],
                            "www.app.example": ["192.0.2.10"],
                            "other.example": ["198.51.100.7"]})
        assert R.Scope(target).holds(host) is inside

    def test_another_port_of_this_machine_is_another_program(self, monkeypatch):
        """A real host is one target on every port."""
        names(monkeypatch, {"app.example": ["192.0.2.10"], "here.example": ["127.0.0.1"]})
        for target, port, inside in (
                ("http://127.0.0.1:3000", 3000, True), ("http://127.0.0.1:3000", 8080, False),
                ("http://127.0.0.1", 80, True), ("https://localhost", 443, True),
                ("https://localhost", 80, False), ("http://here.example:81", 82, False),
                ("http://[::1]:81", 82, False), ("http://app.example:81", 82, True)):
            scope = R.Scope(target)
            assert scope.holds(scope.host, port) is inside, (target, port)

    def test_it_connects_to_the_address_that_was_checked(self, monkeypatch):
        """One of the target's addresses, looked up once: IPv4 when there is one."""
        names(monkeypatch, {"app.example": ["2001:db8::10", "203.0.113.7"],
                            "six.example": ["2001:db8::10"]})
        assert R.Scope("http://app.example").connect_to == ["203.0.113.7"]
        assert R.Scope("http://six.example").connect_to == ["2001:db8::10"]

    @pytest.mark.parametrize("target", ["http://", "", "http://unknown.example"])
    def test_a_target_with_no_address_is_an_error(self, monkeypatch, target):
        names(monkeypatch, {})
        with pytest.raises((OSError, ValueError)):
            R.Scope(target)


class TestEveryAddressIsChecked:
    """A name can have a private IPv4 address and a public IPv6 one, and a
    scanner tries IPv6 first. The check read only the first."""

    @pytest.fixture(autouse=True)
    def no_ack(self, monkeypatch):
        monkeypatch.delenv("SQUAWK_DAST_ACK", raising=False)

    @pytest.mark.parametrize("addresses, ok", [
        (["10.0.0.5"], True), (["10.0.0.5", "fd00::5"], True), (["fd00::5"], True),
        (["10.0.0.5", "2606:4700::1111"], False), (["10.0.0.5", "10.0.0.6", "8.8.8.8"], False),
        (["2606:4700::1111"], False), ([], False)])
    def test_one_public_address_is_enough_to_refuse(self, monkeypatch, addresses, ok):
        names(monkeypatch, {"app.example": addresses})
        assert stages.dast_target_ok("http://app.example/")[0] is ok

    def test_the_refusal_names_the_public_one(self, monkeypatch):
        names(monkeypatch, {"app.example": ["10.0.0.5", "2606:4700::1111"]})
        assert "2606:4700::1111 is a public address" in \
            stages.dast_target_ok("http://app.example/")[1]
        monkeypatch.setenv("SQUAWK_DAST_ACK", "1")
        ok, why = stages.dast_target_ok("http://app.example/")
        assert ok and "2606:4700::1111 is public" in why

    @pytest.mark.parametrize("address, private", [
        ("::ffff:8.8.8.8", False), ("::ffff:10.0.0.5", True), ("2002:808:808::1", False),
        ("2002:a00:5::1", True), ("::1", True), ("fe80::1", True), ("2606:4700::1111", False)])
    def test_an_ipv4_address_inside_an_ipv6_one_is_judged_as_itself(self, address, private):
        assert stages.dast_target_ok("http://[%s]/" % address)[0] is private


class TestTheGate:
    def test_bytes_reach_the_target_as_they_were_sent(self, listen):
        app = listen()
        odd = b"GET /../..//etc/passwd?a=%00 HTTP/1.1\r\nhOsT:  x\r\nX: \xff\r\n\r\n"
        with R.ScopeGate("http://127.0.0.1:%d" % app.port) as gate:
            code, s = ask(gate, "127.0.0.1", app.port)
            s.sendall(odd)
            assert code == 0 and rest(s) == app.answer
        assert app.got == [odd] and gate.refused == {}

    def test_a_long_body_both_ways_after_the_sender_has_finished(self, listen):
        app = listen(answer=b"z" * 3_000_000, hold=True)
        with R.ScopeGate("http://127.0.0.1:%d" % app.port) as gate:
            _code, s = ask(gate, "127.0.0.1", app.port)
            s.sendall(b"y" * 3_000_000)
            s.shutdown(socket.SHUT_WR)
            assert len(rest(s)) == 3_000_000
        assert len(app.got[0]) == 3_000_000

    def test_another_host_gets_nothing_and_the_scanner_an_empty_page(self, listen):
        other = listen("127.0.0.2")
        with R.ScopeGate("http://127.0.0.1") as gate:
            for _ in range(2):
                code, s = ask(gate, "127.0.0.2", other.port)
                s.sendall(b"POST /x HTTP/1.1\r\nHost: evil.example:%d\r\n"
                          b"Content-Length: 5\r\n\r\nstole" % other.port)
                assert code == 0, "a refusal here makes nuclei send again"
                assert rest(s) == (b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n"
                                   b"Connection: close\r\n\r\n")
        assert other.got == [] and gate.refused == {"evil.example:%d" % other.port: 2}

    def test_another_program_on_this_machine_gets_nothing(self, listen):
        """An app under test sent nuclei to `/shutdown` of the program beside it."""
        app, beside = listen(), listen()
        with R.ScopeGate("http://127.0.0.1:%d" % app.port) as gate:
            _code, s = ask(gate, "127.0.0.1", beside.port)
            s.sendall(b"GET /shutdown?confirm=1 HTTP/1.1\r\nHost: x\r\n\r\n")
            assert rest(s).startswith(b"HTTP/1.1 502")
        assert beside.got == [] and gate.refused == {"x:%d" % beside.port: 1}

    def test_a_tls_connection_to_another_host_is_closed(self, listen):
        other = listen("127.0.0.2")
        with R.ScopeGate("http://127.0.0.1") as gate:
            _code, s = ask(gate, "127.0.0.2", other.port)
            s.sendall(b"\x16\x03\x01\x00\x05hello")
            assert rest(s) == b""
        assert other.got == [] and gate.refused == {"127.0.0.2:%d" % other.port: 1}

    @pytest.mark.parametrize("host", ["evil.invalid", "2001:db8::9"])
    def test_a_name_and_an_ipv6_address_are_held_to_the_same_rule(self, host):
        with R.ScopeGate("http://127.0.0.1") as gate:
            _code, s = ask(gate, host, 80)
            s.sendall(b"GET / HTTP/1.1\r\n\r\n")
            assert rest(s).startswith(b"HTTP/1.1 502")
        assert gate.refused == {"%s:80" % host: 1}

    @pytest.mark.parametrize("command", [2, 3])
    def test_it_only_connects(self, listen, command):
        app = listen()
        with R.ScopeGate("http://127.0.0.1:%d" % app.port) as gate:
            assert ask(gate, "127.0.0.1", app.port, command)[0] == 7

    def test_a_target_that_is_down_looks_down(self):
        with socket.socket() as gone:
            gone.bind(("127.0.0.1", 0))
            port = gone.getsockname()[1]
        # Closed, not held: macOS never answers for a port that is held and not
        # listening, so there the gate would still be waiting.
        with R.ScopeGate("http://127.0.0.1:%d" % port) as gate:
            assert ask(gate, "127.0.0.1", port)[0] == 5

    def test_it_listens_on_loopback_and_stops_with_its_block(self, listen):
        app = listen(hold=True)
        with R.ScopeGate("http://127.0.0.1:%d" % app.port) as gate:
            assert gate._server.server_address[0] == "127.0.0.1"
            _code, s = ask(gate, "127.0.0.1", app.port)
        assert s.recv(10) == b"", "an open tunnel ends with the gate"
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", gate.port), timeout=1)

    def test_a_host_header_cannot_write_the_record(self):
        for value in (b"<b>x</b>", b"a b", b"\xff", b"[", b""):
            assert R._host_asked(b"GET / HTTP/1.1\r\nHost: " + value + b"\r\n\r\n") == ""
        assert len(R._host_asked(b"GET / HTTP/1.1\r\nHost: " + b"a" * 500)) == 100

    def test_many_hosts_are_counted_and_not_all_named(self):
        gate = R.ScopeGate("http://127.0.0.1")
        for i in range(R._HOST_LIMIT + 50):
            gate._count("h%d.example" % i, 80)
        gate._server.server_close()
        assert len(gate.refused) == R._HOST_LIMIT + 1
        assert gate.refused["other hosts"] == 50


def hold(gate):
    """What the hook in ZAP sends just before the attack, and the answer."""
    with socket.create_connection(("127.0.0.1", gate.port), timeout=5) as s:
        s.sendall(b"\x00")
        return int(s.recv(32))


class TestAScannerThatCrawlsFirst:
    def test_the_crawl_may_go_elsewhere_and_the_attack_may_not(self, listen):
        app, cdn = listen(), listen("127.0.0.2")
        with R.ScopeGate("http://127.0.0.1:%d" % app.port, crawl_first=True) as gate:
            for host, server in (("127.0.0.1", app), ("127.0.0.2", cdn)):
                code, s = ask(gate, host, server.port)
                s.sendall(b"GET / HTTP/1.1\r\n\r\n")
                assert code == 0 and rest(s) == server.answer
            assert not gate.held and gate.refused == {}
            assert hold(gate) == 1, "one connection to the target; the CDN's is not one"
            assert gate.held
            _code, s = ask(gate, "127.0.0.2", cdn.port)
            s.sendall(b"GET /attack HTTP/1.1\r\n\r\n")
            assert rest(s).startswith(b"HTTP/1.1 502")
        assert len(cdn.got) == 1 and gate.refused == {"127.0.0.2:%d" % cdn.port: 1}

    def test_a_connection_the_crawl_left_open_is_cut(self, listen):
        """ZAP 2.17.1 sent its attacks down these."""
        app, cdn = listen(hold=True), listen("127.0.0.2", hold=True)
        with R.ScopeGate("http://127.0.0.1:%d" % app.port, crawl_first=True) as gate:
            _code, home = ask(gate, "127.0.0.1", app.port)
            _code, away = ask(gate, "127.0.0.2", cdn.port)
            _code, idle = ask(gate, "127.0.0.2", cdn.port)
            hold(gate)
            away.sendall(b"attack")
            assert idle.recv(10) == b"", "cut without waiting for it to be used"
            assert away.recv(10) == b"", "cut, and nothing passed on"
            home.sendall(b"attack")
            home.shutdown(socket.SHUT_WR)
            assert rest(home) == app.answer
        assert app.got == [b"attack"] and cdn.got == [b"", b""]

    def test_a_scanner_that_does_not_use_it_is_told_so(self):
        with R.ScopeGate("http://127.0.0.1", crawl_first=True) as gate:
            assert hold(gate) == 0


class TestEachScannerIsHeld:
    #: Outside scanners aimed at a URL that run without the gate, and why.
    WITHOUT: dict = {  # noqa: RUF012 - read only
        "nuclei-network": "its templates make no web request, and it runs with "
                          "redirects off",
        "nmap": "connects to one address, and speaks no HTTP of its own",
        "zap-baseline": "crawls with a browser and does not attack; the run names "
                        "each other host it loaded from",
        "schemathesis": "follows no redirect while testing; its schema is checked first",
    }

    #: Squawk's own probes of a URL, and why none is sent elsewhere.
    OWN: dict = {  # noqa: RUF012 - read only
        "recon": "`_http_probe` follows a redirect on the same host only",
        "authz": "`_authz_req` follows a redirect on the same host only",
        "webauth": "`_webauth_opener` follows a redirect on the same host only",
        "ai-garak": "garak talks to `ForwardRelay`, which follows none",
        "ai-cases": "Squawk sends each case with `NoRedirect`",
    }

    def test_every_probe_of_our_own_is_named_here(self):
        """This test once asked only about outside programs, and `authprobe`
        sent its bearer tokens to whatever host the target redirected to."""
        own = {key for svc in stages.SERVICES.values() for key in svc.stages
               if svc.scope == "url" and stages.STAGES[key].internal is not None}
        assert own == set(self.OWN), "a new probe: does it follow a redirect?"

    #: Modules that call urllib's own `urlopen`, and why no target is behind it.
    URLOPEN: dict = {  # noqa: RUF012 - read only
        "feeds": "reads public advisory feeds, https only",
        "service": "asks this machine's own server whether it is up",
    }

    def test_no_request_is_sent_with_urllibs_own_redirects(self):
        """`urlopen`, and an opener with no redirect handler of ours, both
        follow a redirect to any host. An opener that says nothing of proxies
        takes one from the environment, which is another host too."""
        plain, openers = set(), 0
        for name, path in package_files().items():
            with open(path, encoding="utf-8") as fh:
                tree = ast.parse(fh.read())
            for fn in (n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)):
                calls = {getattr(c.func, "attr", getattr(c.func, "id", ""))
                         for c in ast.walk(fn) if isinstance(c, ast.Call)}
                if "urlopen" in calls:
                    plain.add(name)
                if "build_opener" in calls:
                    openers += 1
                    names = {getattr(n, "id", "") for n in ast.walk(fn)}
                    assert names & {"NoRedirect", "_SameHostRedirect"}, "%s.%s" % (name, fn.name)
                    assert "ProxyHandler" in calls, "%s.%s" % (name, fn.name)
        assert plain == set(self.URLOPEN) and openers == 3

    def test_every_outside_scanner_of_a_url_is_gated_or_named_here(self):
        keys = {key for svc in stages.SERVICES.values() for key in svc.stages
                if svc.scope == "url" and stages.STAGES[key].internal is None}
        ungated = {key for key in keys if stages.STAGES[key].gated is None}
        assert ungated == set(self.WITHOUT), "a new scanner: does it follow a redirect?"
        assert keys - ungated == {"nuclei", "zap-active"}

    def test_nuclei_is_sent_through_it(self):
        assert stages.STAGES["nuclei"].gated == stages.Gated(stages.gate_nuclei)
        assert stages.gate_nuclei(["nuclei", "-u", "x"], 4321, "") == [
            "nuclei", "-u", "x", "-proxy", "socks5://127.0.0.1:4321"]

    def test_the_templates_a_proxy_would_silence_run_outside_it(self, tmp_path):
        """nuclei sends no UDP through a SOCKS proxy. Four templates of 5,279
        need it, and behind the gate three stopped without an error."""
        ctx = types.SimpleNamespace(target="http://10.0.0.5:3000",
                                    raw_path=str(tmp_path / "n.jsonl"))
        web, _t = stages.STAGES["nuclei"].build(ctx)
        rest, _t = stages.STAGES["nuclei-network"].build(ctx)
        assert web[3:5] == ["-pt", "http"]
        assert rest[3:6] == ["-ept", "http", "-dr"], "every template not in the first"
        assert web[5:-1] == rest[6:-1], "and the same rules for both"
        assert stages.SERVICES["cveprobe"].stages == ("nuclei", "nuclei-network")

    @pytest.mark.parametrize("arg", ["-proxy", "-p", "--proxy", "-proxy=http://x"])
    def test_a_proxy_of_your_own_would_go_round_it(self, arg):
        with pytest.raises(ValueError, match="extra_args"):
            stages.gate_nuclei(["nuclei", arg], 1, "")

    def test_a_proxy_in_nucleis_own_config_is_refused(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        (tmp_path / "nuclei").mkdir()
        conf = tmp_path / "nuclei" / "config.yaml"
        conf.write_text("proxy: [http://127.0.0.1:8080]\n")
        assert "proxy" in core.nuclei_config_refusal()

    def test_its_own_redirect_settings(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        (tmp_path / "nuclei").mkdir()
        conf = tmp_path / "nuclei" / "config.yaml"
        for key in ("follow-redirects", "follow-host-redirects"):
            conf.write_text("%s: true\n" % key)
            assert key in core.nuclei_config_refusal(), "nuclei exits on it beside -dr"
            conf.write_text("%s: false\n" % key)
            assert core.nuclei_config_refusal() == ""
        conf.write_text("disable-redirects: true\n")
        assert core.nuclei_config_refusal() == ""
        assert core.nuclei_config_narrowing() == ["config.yaml sets disable-redirects"]

    @pytest.fixture
    def port(self, monkeypatch):
        monkeypatch.setattr(zap_hook, "free_port", lambda: 20001)

    def test_zap_in_its_image_reads_the_hook_from_the_mounted_directory(self, tmp_path, port):
        assert stages.STAGES["zap-active"].gated == stages.Gated(stages.gate_zap, True)
        cmd = stages.gate_zap(["docker", "run", "--rm", "--name", "n", "img", "zap-full-scan.py"],
                              4321, str(tmp_path / "zap-active.json"))
        assert cmd == ["docker", "run", "-e",
                       "JAVA_TOOL_OPTIONS=-Djava.awt.headless=true -DsocksNonProxyHosts=",
                       "-e", "PYTHONDONTWRITEBYTECODE=1", "--rm", "--name", "n", "img",
                       "zap-full-scan.py", "-P", "20001", "--hook", "/zap/wrk/zap-active.hook.py"]
        assert (tmp_path / "zap-active.hook.py").exists()

    def test_zap_on_the_path_reads_it_where_it_was_written(self, tmp_path, port):
        cmd = stages.gate_zap(["zap-full-scan.py", "-t", "x"], 1, str(tmp_path / "z.json"))
        assert cmd == ["env", "JAVA_TOOL_OPTIONS=-Djava.awt.headless=true -DsocksNonProxyHosts=",
                       "PYTHONDONTWRITEBYTECODE=1", "zap-full-scan.py", "-t", "x",
                       "-P", "20001", "--hook", str(tmp_path / "z.hook.py")]

    def test_zap_gets_a_port_nothing_holds(self, monkeypatch):
        with socket.socket() as taken, socket.socket() as other:
            for one in (taken, other):
                one.bind(("0.0.0.0", 0))  # noqa: S104 - a port to find taken
            held, free = taken.getsockname()[1], other.getsockname()[1]
            other.close()
            monkeypatch.setattr(zap_hook.random, "sample", lambda _ports, _n: [held, free])
            assert zap_hook.free_port() == free
            monkeypatch.setattr(zap_hook.random, "sample", lambda _ports, _n: [held])
            assert zap_hook.free_port() == 0

    @pytest.mark.skipif(sys.platform == "darwin", reason="macOS has 127.0.0.1 alone")
    def test_a_port_is_looked_for_where_zap_listens(self, monkeypatch):
        """The script holds ZAP's API to 127.0.0.1. A program on another address is not in
        its way, and to try them all is what a scanner of this code warns of."""
        with socket.socket() as other, socket.socket() as same:
            other.bind(("127.0.0.2", 0))
            same.bind(("127.0.0.1", 0))
            free, held = other.getsockname()[1], same.getsockname()[1]
            monkeypatch.setattr(zap_hook.random, "sample", lambda _ports, _n: [held, free])
            assert zap_hook.free_port() == free

    def test_a_hook_of_your_own_would_replace_it(self, tmp_path):
        with pytest.raises(ValueError, match="--hook"):
            stages.gate_zap(["zap-full-scan.py", "--hook=mine.py"], 1, str(tmp_path / "z.json"))

    @staticmethod
    def _hook(port):
        hook: dict = {}
        hook["safely"] = lambda _step, _zap: None
        hook["before_the_attack"] = hook["name_the_attacks"] = None
        exec(zap_hook.ZAP_GATE_HOOK % port, hook)  # noqa: S102 - our own text, as ZAP loads it
        return hook

    def test_zap_uses_the_gate_from_its_first_request(self):
        said = []
        zap = types.SimpleNamespace(network=types.SimpleNamespace(
            set_socks_proxy=lambda *a: said.append(a),
            set_socks_proxy_enabled=lambda on: said.append(on)))
        assert self._hook(4321)["zap_started"](zap, "t") is None, "ZAP keeps its arguments"
        assert said == [("127.0.0.1", "4321", "5", "true"), "true"]

    def test_the_attack_starts_only_when_the_gate_carried_the_crawl(self, listen):
        app = listen()
        with R.ScopeGate("http://127.0.0.1:%d" % app.port, crawl_first=True) as gate:
            attack = self._hook(gate.port)["zap_active_scan"]
            with pytest.raises(RuntimeError, match="no attack was sent"):
                attack(None, "t", "p")
            ask(gate, "127.0.0.1", app.port)
            assert attack(None, "t", "p") is None and gate.held

    def test_no_gate_means_no_attack(self):
        with socket.socket() as taken:
            taken.bind(("127.0.0.1", 0))
            with pytest.raises(OSError):
                self._hook(taken.getsockname()[1])["zap_active_scan"](None, "t", "p")


class TestASchemaFromAnotherHost:
    @pytest.mark.parametrize("location,refused", [
        ("", False),
        ("http://127.0.0.1:8000/v2/openapi.json", False),
        ("http://127.0.0.1:9000/v2/openapi.json", True),        # another program
        ("http://198.51.100.7/openapi.json", True),
    ])
    def test_it_is_refused_before_anything_is_sent(self, monkeypatch, location, refused):
        asked = []
        monkeypatch.setattr(stages, "_http_probe",
                            lambda url, _wait: asked.append(url) or {"location": location})
        assert stages.STAGES["schemathesis"].check is stages.schema_off_target
        why = stages.schema_off_target(types.SimpleNamespace(target="http://127.0.0.1:8000"))
        assert asked == ["http://127.0.0.1:8000/openapi.json"]
        assert bool(why) is refused
        assert not refused or ("redirects to %s" % location.split("/")[2].split(":")[0]) in why

    def test_no_answer_is_not_taken_for_no_redirect(self, monkeypatch):
        """A target that answered after the probe gave up had its redirect
        followed, and the other host's schema used."""
        monkeypatch.setattr(stages, "_http_probe", lambda _url, _wait: None)
        why = stages.schema_off_target(types.SimpleNamespace(target="http://127.0.0.1"))
        assert "could not be checked" in why and "No test was sent" in why

    def test_an_address_cut_inside_its_host_is_refused(self, monkeypatch):
        """`http://127.0.0.1.aaaa...@other/` cut at the limit reads as a host."""
        long = "http://127.0.0.1:" + "a" * 300 + "@198.51.100.7/s.json"
        monkeypatch.setattr(stages, "_http_probe",
                            lambda _url, _wait: {"location": long[:stages.LOCATION_LIMIT]})
        why = stages.schema_off_target(types.SimpleNamespace(target="http://127.0.0.1"))
        assert "too long to read" in why
        own = "http://127.0.0.1/" + "a" * 300
        monkeypatch.setattr(stages, "_http_probe",
                            lambda _url, _wait: {"location": own[:stages.LOCATION_LIMIT]})
        assert stages.schema_off_target(types.SimpleNamespace(target="http://127.0.0.1")) == ""

    def test_the_probe_hands_back_a_redirect_to_another_host(self, listen):
        app = listen(answer=b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.2:1/s.json\r\n"
                            b"Content-Length: 0\r\n\r\n")
        got = probes._http_probe("http://127.0.0.1:%d/openapi.json" % app.port)
        assert got["location"] == "http://127.0.0.2:1/s.json"


# A scanner of one line: through the proxy it is given, one request to each
# host:port named, then a report of nothing.
SCANNER = """
import socket, struct, sys
port = int(sys.argv[sys.argv.index("-proxy") + 1].rsplit(":", 1)[1])
for where in sys.argv[1].split(","):
    host, _, to = where.partition(":")
    s = socket.create_connection(("127.0.0.1", port), 5)
    s.sendall(bytes([5, 1, 0])); s.recv(2)
    s.sendall(bytes([5, 1, 0, 1]) + socket.inet_aton(host) + struct.pack("!H", int(to)))
    s.recv(10); s.sendall(b"GET / HTTP/1.1\\r\\n\\r\\n"); s.recv(100)
print("done")
"""


class TestTheStageRunsThroughIt:
    @pytest.fixture
    def run(self, tmp_path):
        script = tmp_path / "scan.py"
        script.write_text(SCANNER)

        def go(target, hosts, crawl_first=False, extra=()):
            spec = types.SimpleNamespace(tool="nuclei", gated=stages.Gated(
                stages.gate_nuclei, crawl_first), cwd_raw=False,
                                         writes_report=False)
            ran: dict = {"command": []}
            got = E._run_scanner([sys.executable, str(script), hosts, *extra], spec,
                                 str(tmp_path / "n.jsonl"), 20, target, ran)
            return got, ran
        return go

    def test_the_target_is_reached_and_another_host_is_not(self, run, listen):
        app, other = listen(), listen("127.0.0.2")
        (code, out, err), ran = run("http://127.0.0.1:%d" % app.port,
                                    "127.0.0.1:%d,127.0.0.2:%d" % (app.port, other.port))
        assert (code, out.strip()) == (0, "done"), err
        assert len(app.got) == 1 and other.got == []
        assert ran["off_target"] == {"127.0.0.2:%d" % other.port: 1}
        assert ran["command"][-2] == "-proxy", "the record is the command as it was run"

    def test_a_scan_that_stays_home_records_nothing(self, run, listen):
        app = listen()
        _got, ran = run("http://127.0.0.1:%d" % app.port, "127.0.0.1:%d" % app.port)
        assert "off_target" not in ran and "not_held" not in ran

    def test_a_scan_that_never_said_it_was_attacking_is_a_gap(self, run, listen):
        app = listen()
        _got, ran = run("http://127.0.0.1", "127.0.0.1:%d" % app.port, crawl_first=True)
        assert ran["not_held"] is True
        status, line = E._with_off_target("ok", "3 finding(s)", ran)
        assert status == "gap" and line.startswith("3 finding(s)  ·  the scan never told")
        assert E._with_off_target("error", "zap failed", ran) == ("error", "zap failed")

    @pytest.mark.parametrize("target,extra", [
        ("http://no-such-host.invalid", ()), ("http://127.0.0.1", ("-proxy", "http://x"))])
    def test_a_scan_that_cannot_be_held_does_not_start(self, run, listen, target, extra):
        app = listen()
        (code, _out, err), _ran = run(target, "127.0.0.1:%d" % app.port, extra=extra)
        assert code == 1 and err.startswith("not started:") and app.got == []

    def test_the_whole_stage_with_a_nuclei_that_leaves(self, tmp_path, listen, monkeypatch):
        app, other = listen(), listen("127.0.0.2")
        fake = tmp_path / "bin" / "nuclei"
        fake.parent.mkdir()
        fake.write_text("#!%s\n%s" % (sys.executable, SCANNER.replace(
            "sys.argv[1]", "'127.0.0.1:%d,127.0.0.2:%d'" % (app.port, other.port)).replace(
            'print("done")', """print('{"templates": "7", "requests": "2"}', file=sys.stderr)""")))
        fake.chmod(0o755)
        monkeypatch.setenv("PATH", str(fake.parent))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        (tmp_path / "raw").mkdir()
        ctx = core.RunContext("http://127.0.0.1:%d" % app.port, "url", str(tmp_path), "")
        got = E._run_one_stage(stages.STAGES["nuclei"], ctx,
                               str(tmp_path / "raw" / "nuclei.jsonl"), "", str(tmp_path))
        assert got.status == "ok" and got.detail.startswith("0 finding(s) across 7 templates")
        assert got.detail.endswith("1 connection(s) to a host outside the target refused, "
                                   "not scanned: 127.0.0.2:%d (1)" % other.port)
        assert len(app.got) == 1 and other.got == []

    def test_the_stage_line_names_what_was_refused(self):
        status, line = E._with_off_target("ok", "0 finding(s)", {"off_target": {
            "a.example:80": 2, "b.example:443": 70, "c:1": 1, "d:1": 1, "e:1": 1, "f:1": 1}})
        assert status == "ok"
        assert line == ("0 finding(s)  ·  76 connection(s) to a host outside the target "
                        "refused, not scanned: b.example:443 (70), a.example:80 (2), c:1 (1), "
                        "d:1 (1), e:1 (1), and 1 more host(s), all in the manifest")
        assert E._with_off_target("ok", "0 finding(s)", {}) == ("ok", "0 finding(s)")
