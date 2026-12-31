"""A ZAP finding is fixed when ZAP looked at its page again and did not list it. ZAP lists a
sample, and crawls other pages on each scan, so a finding that was only missing read as fixed.

The scans here go through the real engine and run the real script text. ZAP is a stand-in with
the limits ZAP 2.17.1 was measured to have (2026-12-29): a passive rule stops after ten hits,
repeats counted, and a report shows five examples of a rule."""

import importlib.util
import json
import os
import shutil
import sys
import types
from urllib.parse import parse_qsl, urlsplit

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk
from squawk import asked, core, evidence, relay, zap_hook

HEADER, FRAME, ATTACK, OTHER_ATTACK, STORAGE = "10021", "10020", "40018", "40012", "120000"
SESSION = "10112"       # compares several requests, so it lists nothing for one page by itself
FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "zap")


#: What the script writes when it finished and had nothing to say.
WHOLE = {"requests": [], "stopped": [], "attack": {}, "attacked": [], "by_rule": [],
         "unnamed": [], "again": {}, "as_crawled": {}, "listed": [], "plain": [], "alone": [],
         "api": "127.0.0.1",
         "done": ["list_requests", "what_ran", "ask_again"]}


def said(**what):
    """What a scan wrote down, as `asked` reads it. The crawl got one page."""
    nothing = {"requests": [{"method": "GET", "path": "/", "status": 200, "fields": frozenset(),
                             "browser": False}],
               "stopped": frozenset(), "attack": {}, "attacked": {}, "again": {},
               "by_rule": frozenset({(ATTACK, "GET", "/find")}), "unnamed": frozenset(),
               "as_crawled": {}, "listed": frozenset(), "plain": frozenset(),
               "alone": frozenset()}
    return asked.Asked(**{**nothing, **what})


class App:
    """An app: what each page answers, and which faults it has. A fault is (rule, parameter)."""

    def __init__(self, url):
        self.url = url
        self.pages = {}                 # {(method, path): {status, faults}}
        self.crawl = []                 # (method, path with query, by the browser)
        self.off_target = []            # alerts of other hosts, as (url, rule)
        self.not_crawled = []           # (method, path, type): in ZAP's list, and not the crawl's
        self.stranger = {}              # {path: status} for whoever is not the crawl
        self.behind_cookie = set()      # paths that give a stranger another page, with 200
        self.only = {}                  # {path: queries}: the fault shows for these alone
        self.wall = 0                   # what a firewall answers an attack, if there is one
        self.attack_ended = "Complete"
        self.unreachable_for = set()    # rules during which the app dropped every connection
        self.unnamed = set()            # rules whose requests carry no name

    def page(self, path, *faults, method="GET", crawled=True, status=200, query="", browser=False):
        self.pages[(method, path)] = {"status": status, "faults": set(faults)}
        if crawled:
            self.crawl.append((method, path + query, browser))
        return self

    def drop(self, path):
        """The crawl does not come by this page any more."""
        self.crawl = [c for c in self.crawl if c[1].partition("?")[0] != path]

    def mend(self, path, *faults, method="GET"):
        self.pages[(method, path)]["faults"] -= set(faults)


class StandIn:
    """As much of ZAP's API as the script uses."""

    def __init__(self, app, active):
        self.app, self.active, self.log, self.found, self.hits = app, active, [], [], {}
        self.every = []                 # every request, the emptied sessions' too
        self.limit, self.off, self.attacked, self.sent = 10, set(), set(), 0
        self.network = types.SimpleNamespace(
            set_socks_proxy=lambda *_a: None, set_socks_proxy_enabled=lambda _on: None)
        self.core = types.SimpleNamespace(
            messages=lambda start, count: self.log[start:start + count],
            alerts=lambda start, count: self.found[start:start + count],
            new_session=self._new, access_url=self._access, send_request=self._send)
        self.pscan = types.SimpleNamespace(
            enable_all_scanners=self.off.clear, records_to_scan="0",
            set_max_alerts_per_rule=lambda n: setattr(self, "limit", int(n)))
        self.named = False
        self.ascan = types.SimpleNamespace(
            set_option_inject_plugin_id_in_header=lambda on: setattr(
                self, "named", on == "true"),
            scans=[{"id": "0"}] if active else [],
            scan_progress=lambda _id: ["host", {"HostProcess": [
                {"Plugin": [name, rule, "release", ended, "1", str(self.asked_by[rule]), "0"]}
                for name, rule, ended in (("SQL Injection", ATTACK, app.attack_ended),
                                          ("XSS", OTHER_ATTACK, "Complete"))]}])
        self.asked_by = {ATTACK: 0, OTHER_ATTACK: 0}    # ZAP counts what was answered

    @property
    def rules(self):
        return [{"id": r, "enabled": "false" if r in self.off else "true"}
                for r in (HEADER, FRAME)]

    def _new(self, overwrite):
        assert overwrite == "true"
        self.log, self.found, self.hits = [], [], {}
        self.sent += 1

    def _hit(self, rule, url, method, param, attack=""):
        if not attack and rule != STORAGE:
            if rule in self.off:
                return
            self.hits[rule] = self.hits.get(rule, 0) + 1
            if self.limit and self.hits[rule] > self.limit:
                self.off.add(rule)
                return
        self.found.append({"pluginId": rule, "url": url, "method": method, "param": param,
                           "attack": attack})

    def ask(self, method, url, kind, headers=""):
        at = urlsplit(url)
        page = self.app.pages.get((method, at.path or "/"), {"status": 404, "faults": set()})
        status = page["status"]
        if "Cookie" not in headers and kind == "15":
            status = self.app.stranger.get(at.path, status)
        message = {"type": kind, "requestBody": "", "responseHeader": "HTTP/1.1 %d X" % status,
                   "requestHeader": "%s %s HTTP/1.1\r\nHost: %s\r\n%s\r\n" % (
                       method, url, at.netloc, headers)}
        self.log.append(message)
        self.every.append("%s %s" % (method, url))
        stranger = at.path in self.app.behind_cookie and "Cookie" not in headers
        sound = stranger or at.query not in self.app.only.get(at.path, [at.query])
        for rule, param in sorted(page["faults"]) if status == page["status"] and not sound else ():
            if (rule in (HEADER, FRAME) or (rule == STORAGE and kind == "24")
                    or (rule == SESSION and kind != "15")):
                self._hit(rule, url, method, param)
        return message

    def _access(self, url, follow):
        assert follow == "false"
        return [self.ask("GET", url, "15")]

    def _send(self, raw, follow):
        assert follow == "false" and raw.endswith("\r\n\r\n")
        line, _, headers = raw[:-2].partition("\r\n")
        method, url, _http = line.split(" ")
        if urlsplit(url).path in self.app.stranger and self.app.stranger[
                urlsplit(url).path] == 0:
            return "internal_error"
        return [self.ask(method, url, "15", headers)]

    def attack(self):
        for message in [m for m in self.log if m["type"] != "0"]:
            method, url = message["requestHeader"].split(" ")[:2]
            at = urlsplit(url)
            page = self.app.pages.get((method, at.path or "/"),
                                      {"faults": set(), "status": 404})
            names = {n for n, _ in parse_qsl(at.query)}
            if names or method != "GET":
                self._probe(method, url, page, names)
            for rule, param in sorted(page["faults"]):
                key = (rule, method, at.path, param)
                if rule in self.app.unreachable_for:
                    continue
                if rule in (ATTACK, OTHER_ATTACK) and key not in self.attacked and (
                        param in names or not param or method != "GET") and not self.app.wall:
                    self.attacked.add(key)
                    self._hit(rule, url, method, param, "'(")

    def _probe(self, method, url, page, names):
        """One harmless request, which a firewall lets by, and one attack. ZAP keeps no
        request that got no answer."""
        for rule, value, status in ((OTHER_ATTACK, "zap", 0), (ATTACK, "%27(", self.app.wall)):
            if rule in self.app.unreachable_for:
                continue
            self.asked_by[rule] += 1
            where = url + value if names else url       # a form has it in its body
            name = "" if rule in self.app.unnamed or not self.named else (
                "X-ZAP-Scan-ID: %s\r\n" % rule)
            self.log.append({"type": "14", "requestBody": "", "requestHeader":
                             "%s %s HTTP/1.1\r\nHost: h\r\n%s\r\n" % (method, where, name),
                             "responseHeader": "HTTP/1.1 %d X" % (status or page["status"])})

    def report(self):
        rows = {}
        for a in self.found:
            rows.setdefault(a["pluginId"], {})[(a["url"], a["param"])] = a
        alerts = [{"pluginid": rule, "alertRef": rule, "alert": "rule " + rule, "riskcode": "2",
                   "confidence": "2", "instances": [
                       {"uri": a["url"], "method": a["method"], "param": a["param"],
                        "attack": a["attack"], "evidence": ""} for a in list(held.values())[:5]]}
                  for rule, held in rows.items()]
        sites = [{"@name": self.app.url, "@host": "127.0.0.1", "alerts": alerts}]
        for url, rule in self.app.off_target:
            sites.append({"@name": url, "@host": urlsplit(url).hostname, "alerts": [
                {"pluginid": rule, "alertRef": rule, "alert": "elsewhere", "riskcode": "3",
                 "confidence": "2", "instances": [{"uri": url, "method": "GET", "param": ""}]}]})
        return json.dumps({"@version": "2.17.1", "site": sites})


def load(path):
    """The script as ZAP loads it."""
    spec = importlib.util.spec_from_file_location("zap_hooks", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Lab:
    """Scans of one app by one service, through the engine, and what they say."""

    def __init__(self, app, root, monkeypatch, service):
        self.app, self.root, self.service, self.zap = app, root, service, None
        self.elsewhere = []             # alerts ZAP has of other hosts
        self.command, self.broken, self.code = [], False, 0
        self.api, self.started = "0.0.0.0", []      # noqa: S104 - as ZAP's script has it
        monkeypatch.setattr(squawk.engine, "_run_and_keep", self._zap)
        monkeypatch.setattr(squawk.engine, "ScopeGate", lambda *_a: Carried())

    def _zap(self, cmd, _spec, raw_file, _timeout, _target, _ran):
        self.command = cmd
        active = self.service == "activeprobe"
        self.zap = zap = StandIn(self.app, active)
        # A property on the class of `pscan` would hide the call; the script reads a list.
        zap.pscan = types.SimpleNamespace(**vars(zap.pscan), scanners=zap.rules)
        sys.modules["zap_common"] = common = types.ModuleType("zap_common")
        common.create_start_options = lambda port, extra: [
            "zap.sh", "-port", port, "-host", self.api, *extra]
        hook = load(cmd[cmd.index("--hook") + 1]) if "--hook" in cmd else types.SimpleNamespace()
        self.started = common.create_start_options("81", ["-x"])
        del sys.modules["zap_common"]
        hook.wait_for_rules = lambda _zap: None
        for method, where, browser in self.app.crawl:
            zap.ask(method, self.app.url + where, "24" if browser else "2", "Cookie: a=1\r\n")
        for method, where, kind in self.app.not_crawled:
            zap.ask(method, self.app.url + where, kind)
        if self.broken:
            zap.core.messages = None
        zap.found += self.elsewhere
        if active:
            hook.socket = types.SimpleNamespace(create_connection=lambda *_a, **_k: Carried())
            hook.zap_active_scan(zap, "t", "p")
            zap.attack()
        zap.pscan.scanners = zap.rules
        if hasattr(hook, "zap_get_alerts"):
            hook.zap_get_alerts(zap, "", [], {})
        with open(raw_file, "w", encoding="utf-8") as fh:
            fh.write(zap.report())
        if hasattr(hook, "zap_pre_shutdown"):
            hook.zap_pre_shutdown(zap)
        return self.code, "Total of %d URLs" % len(self.app.crawl), ""

    def scan(self):
        squawk.execute_service(squawk.SERVICES[self.service], self.app.url, self.root, self.app.url)
        return self

    man = property(lambda self: evidence.list_runs(self.root)[0])
    row = property(lambda self: self.man["ledger"][0])
    said = property(lambda self: self.row["ran"]["asked_again"])
    raw = property(lambda self: os.path.join(self.man["_dir"], "raw"))

    def status(self):
        line = evidence.remediation_timeline(self.root, self.man)
        return {ident: h["status"] for (_tool, ident), h in line.items()}

    def why(self, ident):
        assert self.status()[ident] == "open"
        return self.said["not_seen"][ident]


class Carried:
    """A gate that has carried the crawl (`test_scope_gate` has the real one), and its
    answer when the script asks."""

    port, refused, held = 4321, None, True

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False

    def sendall(self, _data):
        pass

    def recv(self, _n):
        return b"7\n"


@pytest.fixture
def make(tmp_path, monkeypatch, app):
    numbers = iter(range(1, 60))
    monkeypatch.setattr(squawk.engine, "run_id",
                        lambda scope: "20260101T0000%02dZ" % next(numbers))
    bins = tmp_path / "bin"
    bins.mkdir()
    # The stage starts only where there is a docker, and a machine that runs tests may have none.
    for name in ("docker", "zap-baseline.py", "zap-full-scan.py"):
        (bins / name).write_text("#!/bin/sh\n")
        (bins / name).chmod(0o755)
    monkeypatch.setenv("PATH", "%s%s%s" % (bins, os.pathsep, os.environ["PATH"]))
    live = app("127.0.0.1", lambda *_a: (200, {}, b"ok"))
    return lambda service: Lab(App(live.url), str(tmp_path / "ev"), monkeypatch, service)


@pytest.fixture
def passive(make):
    return make("liveprobe")


@pytest.fixture
def active(make):
    return make("activeprobe")


def ident(rule, path, param=""):
    return "%s:%s:%s" % (rule, path, param)


class TestTheSample:
    def test_what_the_report_leaves_out_is_still_open(self, passive):
        """Fourteen pages with one fault: each report shows five, and which five changes."""
        for n in range(14):
            passive.app.page("/p%d" % n, (HEADER, "x"))
        first = set(passive.scan().status())
        assert len(first) == 5
        passive.app.crawl.reverse()
        now = passive.scan().status()
        assert set(now.values()) == {"open"} and len(now) == 10
        assert set(passive.said["listed_again"]) == first and not passive.said["fixed"]
        assert "5 of them not in ZAP's report, and there when the page was asked for again" in (
            passive.row["detail"])

    def test_one_page_put_right_is_fixed_while_its_rule_is_at_the_limit(self, passive):
        for n in range(14):
            passive.app.page("/p%d" % n, (HEADER, "x"))
        passive.scan().app.mend("/p4", (HEADER, "x"))
        now = passive.scan().status()
        assert [i for i, s in now.items() if s == "resolved"] == [ident(HEADER, "/p4", "x")]
        assert passive.said["fixed"] == [ident(HEADER, "/p4", "x")]

    def test_more_pages_than_one_answer_of_zap_holds(self, passive):
        for n in range(120):
            passive.app.page("/p%d" % n)
        passive.app.page("/last", (HEADER, "x"), method="POST")
        passive.scan().scan().app.mend("/last", (HEADER, "x"), method="POST")
        assert passive.scan().status() == {ident(HEADER, "/last", "x"): "resolved"}


class TestAPage:
    def one(self, lab, *faults, **how):
        lab.app.page("/").page("/a", *(faults or [(HEADER, "x")]), **how)
        return lab.scan()

    def test_the_crawl_did_not_come_by(self, passive):
        self.one(passive).app.drop("/a")
        assert passive.scan().status() == {ident(HEADER, "/a", "x"): "open"}
        assert passive.said["listed_again"] == [ident(HEADER, "/a", "x")]

    def test_put_right_where_the_crawl_did_not_come_by(self, passive):
        self.one(passive).app.drop("/a")
        passive.app.mend("/a", (HEADER, "x"))
        assert passive.scan().status() == {ident(HEADER, "/a", "x"): "resolved"}

    @pytest.mark.parametrize("status", [302, 400, 401, 403, 429, 500, 503])
    def test_it_answers_something_else_now(self, passive, status):
        self.one(passive).app.pages[("GET", "/a")] = {"status": status, "faults": set()}
        assert "HTTP %d" % status in passive.scan().why(ident(HEADER, "/a", "x"))

    def test_it_answers_and_the_fault_is_gone(self, passive):
        self.one(passive).app.mend("/a", (HEADER, "x"))
        assert passive.scan().status() == {ident(HEADER, "/a", "x"): "resolved"}

    @pytest.mark.parametrize("status", [404, 410])
    def test_a_page_is_gone_when_two_scans_in_a_row_say_so(self, passive, status):
        name = ident(HEADER, "/a", "x")
        self.one(passive).app.pages[("GET", "/a")] = {"status": status, "faults": set()}
        assert passive.scan().why(name) == asked.GONE_NOW % status
        assert passive.scan().status() == {name: "resolved"}

    def test_a_page_that_came_back_between_is_not_gone(self, passive):
        """Two scans say it is gone, and one between them says that it refuses."""
        name = ident(HEADER, "/a", "x")
        self.one(passive)
        for status in (404, 500, 404):
            passive.app.pages[("GET", "/a")] = {"status": status, "faults": set()}
            passive.scan()
        assert passive.why(name) == asked.GONE_NOW % 404

    def test_an_error_page_that_was_the_page_all_along_is_not_gone(self, passive):
        """ZAP finds headers missing from a 404 page too."""
        self.one(passive, status=404).app.mend("/a", (HEADER, "x"))
        assert passive.scan().status() == {ident(HEADER, "/a", "x"): "resolved"}

    def test_one_address_of_two_is_gone(self):
        held = {"identity": ident(HEADER, "/a", "x"), "path": "/a", "detail": {
            "repeats": True, "alone": True, "answered": [200],
            "seen_at": ["http://127.0.0.1/a", "http://127.0.0.1/a?n=1"]}}
        now = said(again={"http://127.0.0.1/a": [200], "http://127.0.0.1/a?n=1": [404]})
        target = asked._Target("http://127.0.0.1")
        assert asked._why_open(held, 1, now, target) == asked.GONE_NOW % 404
        held["detail"]["gone"] = True
        assert asked._why_open(held, 1, now, target) == ""
        for status, why in ((500, "HTTP 500"), (0, asked.NO_ANSWER)):
            now.again["http://127.0.0.1/a"][:] = [status]
            assert why in asked._why_open(held, 1, now, target)

    def test_a_refusal_that_was_the_page_all_along(self, passive):
        """A header can be missing from an error page. Put right there, it is fixed."""
        self.one(passive, status=403).app.mend("/a", (HEADER, "x"))
        assert passive.scan().status() == {ident(HEADER, "/a", "x"): "resolved"}

    def test_a_refusal_beside_the_page_is_not_the_page(self, passive):
        """The crawl got the page and, once, an error. Now only the error comes."""
        self.one(passive)
        [kept] = [f for f in evidence.load_findings(passive.man["_dir"]) if f["path"] == "/a"]
        assert kept["detail"]["answered"] == [200]
        kept["detail"]["answered"] = [200, 400]
        assert "HTTP 400" in asked._turned_away([400], kept)
        assert not asked._turned_away([200, 400], kept)

    def test_every_address_of_a_finding_has_to_answer(self, passive):
        """One finding on two addresses, and one of them now wants a login."""
        self.one(passive)
        held = {"identity": ident(HEADER, "/a", "x"), "path": "/a",
                "detail": {"repeats": True, "alone": True, "seen_at": [
                    "http://127.0.0.1/a", "http://127.0.0.1/a?n=1"]}}
        now = said(again={"http://127.0.0.1/a": [200], "http://127.0.0.1/a?n=1": [401]})
        target = asked._Target("http://127.0.0.1")
        assert "HTTP 401" in asked._why_open(held, 1, now, target)
        now.again["http://127.0.0.1/a?n=1"][:] = [200]
        assert asked._why_open(held, 1, now, target) == ""

    def test_one_of_the_two_who_saw_it_is_enough(self):
        """A stranger and the crawl were both shown the fault. The stranger is refused now, and
        the crawl gets the page without it."""
        url = "http://127.0.0.1/a"
        held = {"identity": ident(HEADER, "/a", "x"), "path": "/a",
                "detail": {"repeats": True, "alone": True, "seen_at": [url]}}
        target = asked._Target("http://127.0.0.1")
        assert asked._why_open(held, 1, said(again={url: [401]}, as_crawled={url: [200]}),
                               target) == ""
        assert "HTTP 401" in asked._why_open(
            held, 1, said(again={url: [401]}, as_crawled={url: [401]}), target)

    def test_a_rule_does_not_stop_while_the_pages_are_asked_for(self, passive):
        """Fourteen open findings of one rule, and the crawl comes by none of them. ZAP's
        limit is ten."""
        names = ["/p%d" % n for n in range(14)]
        for name in names:
            passive.app.page(name, (HEADER, "x"))
        passive.app.page("/")
        for turn in range(3):
            passive.app.crawl = [("GET", n, False) for n in names[turn * 5:] + names[:turn * 5]]
            passive.scan()
        assert len(passive.status()) == 14
        passive.app.crawl = [("GET", "/", False)]
        assert set(passive.scan().status().values()) == {"open"}
        assert len(passive.said["listed_again"]) == 14

    def test_there_is_no_limit_on_the_addresses(self, passive):
        """Five of eight were put right, and a list cut at five called that fixed."""
        name, every = ident(HEADER, "/view", "x"), ["doc=%d" % n for n in range(1, 9)]
        passive.app.page("/").page("/view", (HEADER, "x"), crawled=False)
        passive.app.crawl += [("GET", "/view?" + q, False) for q in every]
        passive.scan()
        [f] = [f for f in evidence.load_findings(passive.man["_dir"]) if f["path"] == "/view"]
        f["detail"]["seen_at"] = [passive.app.url + "/view?" + q for q in every]
        held = os.path.join(passive.man["_dir"], "findings.json")
        os.chmod(held, 0o600)
        with open(held, "w", encoding="utf-8") as fh:
            json.dump([f], fh)
        passive.app.only["/view"] = every[5:]
        passive.app.crawl = [("GET", "/", False)]
        assert passive.scan().status() == {name: "open"}
        assert passive.said["listed_again"] == [name] and passive.said["pages"] == 8

    def view(self, lab, *queries, faulty=()):
        """The crawl comes by `/view` with these queries, and the fault is there for some."""
        lab.app.pages[("GET", "/view")] = {"status": 200, "faults": {(HEADER, "x")}}
        lab.app.only["/view"] = list(faulty)
        lab.app.crawl = [("GET", "/", False)] + [("GET", "/view?" + q, False) for q in queries]
        return lab.scan()

    def place(self, lab, key="also_at"):
        [f] = [f for f in evidence.load_findings(lab.man["_dir"]) if f["path"] == "/view"]
        held = f["detail"].get(key, [])
        return held if key == asked.LEFT else [u.partition("?")[2] for u in held]

    def test_the_addresses_a_scan_did_not_list_are_not_forgotten(self, passive):
        """The second scan came by one of two. Put right there, the other read as fixed too."""
        name = ident(HEADER, "/view", "x")
        passive.app.page("/")
        self.view(passive, "doc=1", "doc=2", faulty=["doc=1", "doc=2"])
        self.view(passive, "doc=1", faulty=["doc=1", "doc=2"])
        assert self.place(passive, "seen_at") == ["doc=1"] and self.place(passive) == ["doc=2"]
        self.view(passive, faulty=["doc=2"])
        assert passive.status()[name] == "open" and passive.said["listed_again"] == [name]
        assert self.place(passive) == ["doc=2"]
        self.view(passive, faulty=[])
        assert passive.status()[name] == "resolved"

    def test_one_that_no_longer_gives_the_page_is_dropped(self):
        """A session that is over answers 400. Kept, it would hold the finding open for good."""
        held, root = {"identity": ident(HEADER, "/s", "x"), "path": "/s"}, "http://127.0.0.1/s?"
        was = {**held, "detail": {"answered": [200], "seen_at": [root + "sid=1", root + "sid=2"],
                                  "also_at": [root + "sid=3", "http://192.0.2.10/s?sid=4"]}}
        now = {**held, "detail": {"seen_at": [root + "sid=5"]}}
        target = asked._Target("http://127.0.0.1")
        answers = said(again={root + "sid=1": [400], root + "sid=2": [200]})
        assert asked._still_there(now, was, answers, target) == (
            [root + "sid=2", root + "sid=3"], 0)        # the third was not asked for in time
        assert asked._still_there(now, was, None, target)[0] == [
            root + "sid=1", root + "sid=2", root + "sid=3"]

    @pytest.mark.parametrize("got", [[400], [400, 200], [404], [0], [], [500], [302], [401], [429]])
    def test_only_an_address_whose_session_is_over_is_dropped(self, got):
        """One slow answer took an address off, and the next scan closed the finding there."""
        root = "http://127.0.0.1/s?a="
        held = {"identity": ident(HEADER, "/s", "x"), "path": "/s"}
        was = {**held, "detail": {"answered": [200], "seen_at": [root + "1", root + "2"]}}
        now = {**held, "detail": {"seen_at": [root + "1"]}}
        there, _left = asked._still_there(now, was, said(again={root + "2": got}),
                                          asked._Target("http://127.0.0.1"))
        assert there == ([] if got == [400] else [root + "2"])

    def test_a_page_that_answered_400_all_along_is_kept(self):
        root = "http://127.0.0.1/s?a="
        held = {"identity": ident(HEADER, "/s", "x"), "path": "/s"}
        was = {**held, "detail": {"answered": [400], "seen_at": [root + "1", root + "2"]}}
        there, _left = asked._still_there(
            {**held, "detail": {"seen_at": [root + "1"]}}, was, said(again={root + "2": [400]}),
            asked._Target("http://127.0.0.1"))
        assert there == [root + "2"]

    def test_an_address_that_timed_out_once_is_asked_for_again(self, passive, monkeypatch):
        name, both = ident(HEADER, "/view", "x"), ["doc=1", "doc=2"]
        passive.app.page("/")
        self.view(passive, *both, faulty=both)
        real = StandIn._send
        with monkeypatch.context() as patch:
            patch.setattr(StandIn, "_send", lambda zap, raw, follow: (
                "internal_error" if "doc=2 " in raw.split("\r\n")[0] else real(zap, raw, follow)))
            self.view(passive, "doc=1", faulty=both)
        assert self.place(passive) == ["doc=2"]
        self.view(passive, faulty=["doc=2"])
        assert passive.status()[name] == "open"
        self.view(passive, faulty=[])
        assert passive.status()[name] == "resolved"

    def test_a_finding_at_more_addresses_than_are_kept_is_closed_by_a_person(self, passive):
        name, many = ident(HEADER, "/view", "x"), ["t=%d" % n for n in range(8)]
        passive.app.page("/")
        self.view(passive, *many[:5], faulty=many)
        self.view(passive, *many[5:], faulty=many)
        self.view(passive, "t=7", faulty=many)
        assert self.place(passive, asked.LEFT) >= 1
        self.view(passive, faulty=[])
        assert passive.status()[name] == "open"
        assert "more address(es) than are kept" in passive.why(name)

    def test_there_is_a_limit_and_the_finding_says_so(self, passive):
        passive.app.page("/")
        many = ["t=%d" % n for n in range(8)]
        for came_by in (many[:5], many[5:], ["u=1"], ["u=1"]):      # ZAP lists five of each
            self.view(passive, *came_by, faulty=[*many, "u=1"])
        assert self.place(passive) == [*many[5:], *many[:2]]
        assert self.place(passive, asked.LEFT) == 3
        was = {"identity": "1:/", "path": "/", "detail": {
            "seen_at": ["http://127.0.0.1/?p%d=1" % n for n in range(30)]}}
        now = {"identity": "1:/", "path": "/", "detail": {"seen_at": ["http://127.0.0.1/"]}}
        kept, left = asked._still_there(now, was, None, asked._Target("http://127.0.0.1"))
        assert (len(kept), left) == (20, 10)
        was["detail"]["seen_at"] = ["http://127.0.0.1/?p=1"] * 9 + ["http://127.0.0.1/?p=2"]
        kept, left = asked._still_there(now, was, None, asked._Target("http://127.0.0.1"))
        assert (len(kept), left) == (2, 0)

    def test_what_the_next_scan_is_told_of_them(self, monkeypatch):
        """The names of the target they are under, and nothing once none is left."""
        monkeypatch.setattr(asked._Target, "has",
                            lambda _self, host: host in ("app.example", "b.example"))
        target = asked._Target("http://app.example")
        was = {"detail": {"seen_at": ["http://b.example/s?a=1"], "answered": [200]}}
        f = core.Finding("zap", "low", "t", "1:/s", "/s", detail={
            "seen_at": ["http://app.example/s"], "also_at": ["http://b.example/s?a=1"]})
        told = asked._for_the_next(f, was, said(), target).detail
        assert told["also_at"] == ["http://b.example/s?a=1"]
        assert told["hosts"] == ["app.example", "b.example"]
        over = said(again={"http://b.example/s?a=1": [400]})
        told = asked._for_the_next(f, was, over, target).detail
        assert "also_at" not in told and told["hosts"] == ["app.example"]

    @pytest.mark.parametrize("what", [{"attack": "'("}, {"method": "POST"}])
    def test_an_attack_and_a_form_keep_none(self, what):
        """An attack is judged by its page and parameter, and a form is not sent again."""
        now = {"identity": "1:/", "path": "/", "detail": {"seen_at": [], **what}}
        was = {"detail": {"seen_at": ["http://127.0.0.1/?a=1"]}}
        assert asked._still_there(now, was, None, asked._Target("http://127.0.0.1")) == ([], 0)

    def test_each_finding_has_its_first_address_asked_before_any_has_its_second(
            self, passive, monkeypatch):
        held = {"b%d" % n: asked.Open({"identity": "1:/%d" % n, "path": "/%d" % n, "detail": {
            "seen_at": ["%s/%d?%d" % (passive.app.url, n, i) for i in range(3 - n)]}}, "r", [], 1)
            for n in range(3)}
        monkeypatch.setattr(asked, "_open_findings", lambda _ctx: held)
        ctx = core.RunContext(passive.app.url, "url", passive.root, "")
        asked.write_open(ctx, passive.root + ".json")
        with open(passive.root + ".open.json", encoding="utf-8") as fh:
            urls = [p["url"].rpartition("/")[2] for p in json.load(fh)["pages"]]
        assert urls == ["0?0", "1?0", "2?0", "0?1", "1?1", "0?2"]

    def test_it_is_asked_the_way_the_crawl_asked_it(self, passive):
        """The page is there for the crawl's cookie, and a login for everybody else."""
        self.one(passive).app.stranger["/a"] = 302
        passive.app.crawl.extend([("GET", "/x%d" % n, False) for n in range(3)])
        assert passive.scan().status()[ident(HEADER, "/a", "x")] == "open"
        passive.app.mend("/a", (HEADER, "x"))
        assert passive.scan().status()[ident(HEADER, "/a", "x")] == "resolved"

    def test_a_stranger_gets_another_page_with_the_same_200(self, passive):
        """The crawl got the account with its cookie. When it does not come by, the page is
        asked for without one, and that is a login form."""
        name = ident(HEADER, "/a", "x")
        self.one(passive).app.behind_cookie = {"/a"}
        passive.scan()
        kept = list(passive.app.crawl)
        passive.app.drop("/a")
        assert passive.scan().why(name) == asked.STRANGER
        passive.app.mend("/a", (HEADER, "x"))
        assert passive.scan().why(name) == asked.STRANGER, "nothing shows that it was put right"
        passive.app.crawl = kept
        assert passive.scan().status() == {name: "resolved"}

    def test_a_stranger_who_is_refused_does_not_hold_the_crawl_back(self, passive):
        """The crawl gets the page put right. The stranger never saw it."""
        self.one(passive).app.stranger["/a"] = 401
        passive.scan().app.mend("/a", (HEADER, "x"))
        assert passive.scan().status() == {ident(HEADER, "/a", "x"): "resolved"}

    def test_it_does_not_answer(self, passive):
        self.one(passive).app.drop("/a")
        passive.app.mend("/a", (HEADER, "x"))
        passive.app.stranger["/a"] = 0
        assert passive.scan().why(ident(HEADER, "/a", "x")) == asked.NO_ANSWER

    def test_no_time_was_left_for_it(self, passive, monkeypatch):
        self.one(passive).app.mend("/a", (HEADER, "x"))
        monkeypatch.setattr(zap_hook, "ZAP_ASK_HOOK", zap_hook.ZAP_ASK_HOOK.replace(
            "ASK_SECONDS = 300", "ASK_SECONDS = -1"))
        assert passive.scan().why(ident(HEADER, "/a", "x")) == asked.NOT_ASKED

    def test_a_condition_of_the_crawls_request_is_not_sent_again(self):
        hook: dict = {}
        exec(zap_hook.ZAP_ASK_HOOK % "x", hook)  # noqa: S102 - our own text, as ZAP loads it
        hook["AS_CRAWLED"]["http://h/a"] = ["GET http://h/a HTTP/1.1\r\nIf-None-Match: 1\r\n"
                                            "Cookie: a\r\n\r\n"]
        assert hook["ways_of_the_crawl"]("http://h/a") == [
            "GET http://h/a HTTP/1.1\r\nCookie: a\r\n\r\n"]


class TestARuleThatComparesRequests:
    """ZAP's rule 10112 lists a page for what came before it. Asked for by itself, the page
    gives nothing, and that closed a finding of an unchanged Juice Shop (2026-12-29)."""

    NAME = ident(SESSION, "/code", "token")

    def test_its_silence_closes_nothing(self, passive):
        passive.app.page("/").page("/code", (SESSION, "token"))
        passive.scan().app.drop("/code")
        assert passive.scan().why(self.NAME) == asked.NOT_ALONE

    def test_a_page_that_is_gone_is_gone(self, passive):
        passive.app.page("/").page("/code", (SESSION, "token"))
        passive.scan().app.pages[("GET", "/code")] = {"status": 404, "faults": set()}
        passive.scan()
        assert passive.scan().status() == {self.NAME: "resolved"}

    def test_what_an_earlier_scan_found_out_is_kept(self, passive, monkeypatch):
        """No time was left to ask in the scan that listed it last."""
        passive.app.page("/a", (HEADER, "x"))
        passive.scan()
        with monkeypatch.context() as hurried:
            hurried.setattr(zap_hook, "ZAP_ASK_HOOK", zap_hook.ZAP_ASK_HOOK.replace(
                "ASK_SECONDS = 300", "ASK_SECONDS = -1"))
            passive.scan()
        passive.app.mend("/a", (HEADER, "x"))
        assert passive.scan().status() == {ident(HEADER, "/a", "x"): "resolved"}

    def test_a_finding_that_stops_repeating_loses_the_mark(self, passive):
        passive.app.page("/").page("/a", (HEADER, "x"))
        passive.scan().app.stranger["/a"] = 500
        passive.zap = None
        passive.scan()
        [f] = [f for f in evidence.load_findings(passive.man["_dir"]) if f["path"] == "/a"]
        assert "repeats" in f["detail"], "the crawl's own way of asking still lists it"
        f["detail"]["repeats"] = True
        now = asked._for_the_next(core.Finding("zap", f["identity"], "low", "t", "/a", f["detail"]),
                                  f, said(again={f["detail"]["seen_at"][0]: [500]}),
                                  asked._Target(passive.app.url))
        assert "repeats" not in now.detail


class TestAForm:
    NAME = ident(HEADER, "/send", "x")

    def test_it_is_not_sent_again_and_waits_for_the_crawl(self, passive):
        passive.app.page("/").page("/send", (HEADER, "x"), method="POST")
        passive.scan().scan().app.mend("/send", (HEADER, "x"), method="POST")
        kept = list(passive.app.crawl)
        passive.app.drop("/send")
        assert passive.scan().why(self.NAME) == asked.NOT_SENT % "POST"
        assert not [m for m in passive.zap.every if "/send" in m], "nor by GET"
        passive.app.crawl = kept
        assert passive.scan().status() == {self.NAME: "resolved"}

    def test_only_one_scan_ever_saw_it(self, passive):
        """What a form answers depends on what the crawl typed in."""
        passive.app.page("/send", (HEADER, "x"), method="POST")
        passive.scan().app.mend("/send", (HEADER, "x"), method="POST")
        assert passive.scan().why(self.NAME) == asked.SEEN_BY_ONE

    @pytest.mark.parametrize("kind", ["0", "3", "14", "15"])
    def test_what_zap_lists_besides_the_crawl_is_not_the_crawl(self, passive, kind):
        passive.app.page("/").page("/send", (HEADER, "x"), method="POST")
        passive.scan().scan().app.mend("/send", (HEADER, "x"), method="POST")
        passive.app.drop("/send")
        passive.app.not_crawled = [("POST", "/send", kind)]
        assert passive.scan().why(self.NAME) == asked.NOT_SENT % "POST"

    def test_one_the_report_left_out_is_still_there(self, passive):
        """ZAP had the alert and its report shows five of a rule. The crawl sent the form."""
        passive.app.page("/send", (HEADER, "x"), method="POST")
        for n in range(6):
            passive.app.page("/p%d" % n, (HEADER, "x"))
        passive.scan().app.crawl.reverse()
        assert passive.scan().status()[self.NAME] == "open"
        assert self.NAME in passive.said["listed_again"]

    def test_its_rule_had_stopped(self, passive):
        passive.app.page("/send", (HEADER, "x"), method="POST")
        for n in range(14):
            passive.app.page("/p%d" % n, (HEADER, "x"))
        passive.scan().app.mend("/send", (HEADER, "x"), method="POST")
        assert passive.scan().why(self.NAME) == asked.RULE_STOPPED

    def test_it_is_never_asked_for_as_a_page(self, passive):
        passive.app.page("/send", (HEADER, "x"), method="POST")
        assert {m.split(" ")[0] for m in passive.scan().zap.every if "/send" in m} == {"POST"}

    def test_a_form_that_is_gone_is_gone(self, passive):
        passive.app.page("/send", (HEADER, "x"), method="POST")
        passive.app.page("/")
        passive.scan().scan().app.pages[("POST", "/send")] = {"status": 404, "faults": set()}
        assert passive.scan().why(self.NAME) == asked.GONE_NOW % 404
        assert passive.scan().status() == {self.NAME: "resolved"}

    def test_a_refusal(self, passive):
        passive.app.page("/send", (HEADER, "x"), method="POST")
        passive.scan().app.pages[("POST", "/send")] = {"status": 401, "faults": set()}
        assert "HTTP 401" in passive.scan().why(self.NAME)


class TestWhatOnlyABrowserShows:
    NAME = ident(STORAGE, "/", "token")

    def test_the_browser_opened_the_page(self, passive):
        passive.app.page("/", (STORAGE, "token"), browser=True)
        passive.scan().scan().app.mend("/", (STORAGE, "token"))
        assert passive.scan().status() == {self.NAME: "resolved"}

    def test_only_one_scan_ever_saw_it(self, passive):
        passive.app.page("/", (STORAGE, "token"), browser=True)
        passive.scan().app.mend("/", (STORAGE, "token"))
        assert passive.scan().why(self.NAME) == asked.SEEN_BY_ONE

    def test_the_browser_got_a_login(self, passive):
        passive.app.page("/", (STORAGE, "token"), browser=True)
        passive.scan().scan().app.pages[("GET", "/")] = {"status": 401, "faults": set()}
        assert "HTTP 401" in passive.scan().why(self.NAME)

    def test_only_the_plain_crawl_did(self, passive):
        passive.app.page("/", (STORAGE, "token"), browser=True)
        passive.scan().app.mend("/", (STORAGE, "token"))
        passive.app.crawl = [("GET", "/", False)]
        assert passive.scan().why(self.NAME) == asked.ONLY_A_BROWSER

    def test_a_view_behind_a_hash_is_in_no_request(self, passive):
        """`/#/basket` is asked for as `/`, so nothing says that view was opened."""
        passive.app.page("/", (STORAGE, "token"), browser=True)
        passive.app.crawl = [("GET", "/#/basket", True)]
        passive.scan().app.mend("/", (STORAGE, "token"))
        passive.app.crawl = [("GET", "/", True)]
        assert passive.scan().why(self.NAME) == asked.ONLY_A_BROWSER


class TestAnAttack:
    NAME = ident(ATTACK, "/find", "q")

    def found(self, lab, **how):
        lab.app.page("/").page("/find", (ATTACK, "q"), query="?q=x&n=2", **how)
        assert lab.scan().status() == {self.NAME: "open"}
        return lab.app

    def test_put_right_is_fixed(self, active):
        self.found(active).mend("/find", (ATTACK, "q"))
        assert active.scan().status() == {self.NAME: "resolved"}
        assert not [m for m in active.zap.every if "?q=1&" in m], "the crawl had it already"

    def test_a_page_the_crawl_missed_is_attacked_again(self, active):
        self.found(active).drop("/find")
        assert active.scan().status() == {self.NAME: "open"} and not active.said["not_seen"]
        active.app.mend("/find", (ATTACK, "q"))
        assert active.scan().status() == {self.NAME: "resolved"}

    def test_the_attack_itself_is_not_sent_by_squawk(self, active):
        """The page is asked for with a harmless value where the attack was."""
        f = {"path": "/find", "detail": {"attack": "'(", "param": "q", "method": "GET"}}
        assert asked._to_attack(f, "http://h/find?q=%27%28&n=2") == "http://h/find?q=1&n=2"

    def test_an_address_the_attack_made_up_is_not_attacked_again(self, active):
        """ZAP guesses at backup files. From a guess that is asked for it makes new ones."""
        made_up = "http://h/ftp/a.bak"
        f = {"path": "/ftp/a.bak", "detail": {"attack": made_up, "param": "", "method": "GET"}}
        assert asked._to_attack(f, made_up) == ""

    @pytest.mark.parametrize("ended", ["Skipped, by user", "", "Running"])
    def test_the_rule_did_not_finish(self, active, ended):
        self.found(active).mend("/find", (ATTACK, "q"))
        active.app.attack_ended = ended
        assert "did not finish the attack" in active.scan().why(self.NAME)

    def test_the_crawl_sent_the_page_without_the_field(self, active, monkeypatch):
        self.found(active).mend("/find", (ATTACK, "q"))
        active.app.crawl = [("GET", "/find", False)]
        monkeypatch.setattr(asked, "_to_attack", lambda _f, _url: "")
        assert active.scan().why(self.NAME) == asked.NOT_ATTACKED

    def test_the_page_now_wants_a_login(self, active):
        self.found(active).pages[("GET", "/find")] = {"status": 401, "faults": set()}
        assert "HTTP 401" in active.scan().why(self.NAME)

    def test_a_page_that_is_gone_cannot_be_attacked(self, active, monkeypatch):
        self.found(active).drop("/find")
        active.app.pages[("GET", "/find")] = {"status": 404, "faults": set()}
        monkeypatch.setattr(asked, "_to_attack", lambda _f, _url: "")
        assert active.scan().why(self.NAME) == asked.GONE_NOW % 404
        assert active.scan().status() == {self.NAME: "resolved"}

    @pytest.mark.parametrize("status", [302, 401, 403, 406, 429, 502, 503, 504])
    def test_a_firewall_that_refuses_the_attacks_fixes_nothing(self, active, status):
        """The page answers 200 to the crawl and to a harmless value, and ZAP says that its
        rule is complete. It said so with real ZAP too."""
        self.found(active).wall = status
        assert active.scan().why(self.NAME) == asked.REFUSED_NOW % (1, 2, status)
        active.app.wall = 0
        assert active.scan().status() == {self.NAME: "open"} and not active.said["not_seen"]

    @pytest.mark.parametrize("status", [200, 400, 404, 422, 500])
    def test_an_app_that_answers_the_attack_itself(self, active, status):
        """Put right by looking at what comes in."""
        self.found(active).mend("/find", (ATTACK, "q"))
        active.app.wall = status
        assert active.scan().status() == {self.NAME: "resolved"}

    @pytest.mark.parametrize("status,why", [(403, ""), (429, asked.REFUSED_NOW % (3, 4, 429))])
    def test_a_firewall_the_attack_once_came_through(self, status, why):
        """It is the same firewall. A rate limit refuses other requests each time."""
        page = {"method": "GET", "path": "/find", "status": 200, "fields": frozenset({"q"}),
                "browser": False}
        now = said(requests=[page], attack={ATTACK: "Complete"},
                   attacked={("GET", "/find"): {200: 1, status: 3}})
        found = core.Finding("zap", self.NAME, "high", "t", "/find", {
            "param": "q", "attack": "'(", "seen_at": ["http://127.0.0.1/find?q=x"]})
        target = asked._Target("http://127.0.0.1")
        kept = asked._for_the_next(found, {}, now, target)._asdict()
        assert kept["detail"]["attack_refused"] == [status]
        assert asked._why_open(kept, 1, now, target) == why
        now.attacked[("GET", "/find")][401] = 1
        assert "HTTP 401" in asked._why_open(kept, 1, now, target), "and this one is new"

    @pytest.mark.parametrize("answers,why", [
        ({200: 292}, ""), ({200: 216}, ""), ({200: 130}, asked.CUT_OFF % (130, 287)),
        ({200: 130, 0: 157}, asked.CUT_OFF % (130, 287))])
    def test_a_firewall_that_cuts_the_connection(self, answers, why):
        """ZAP keeps no request that got no answer. The numbers are of real scans: found,
        put right and cut off."""
        page = {"method": "GET", "path": "/find", "status": 200, "fields": frozenset({"q"}),
                "browser": False}
        now = said(requests=[page], attack={ATTACK: "Complete"},
                   attacked={("GET", "/find"): {200: 287}})
        found = core.Finding("zap", self.NAME, "high", "t", "/find", {
            "param": "q", "attack": "'(", "seen_at": ["http://127.0.0.1/find?q=x"]})
        target = asked._Target("http://127.0.0.1")
        kept = asked._for_the_next(found, {}, now, target)._asdict()
        assert kept["detail"]["attack_answers"] == 287
        now.attacked[("GET", "/find")] = answers
        assert asked._why_open(kept, 1, now, target) == why

    def test_the_app_dropped_the_connections_of_its_rule(self, active):
        """The other rules got their answers, and ZAP calls this one complete too. With real
        ZAP, four findings of an unchanged Juice Shop read as fixed."""
        self.found(active).unreachable_for = {ATTACK}
        assert active.scan().why(self.NAME) == asked.UNANSWERED
        active.app.unreachable_for = set()
        assert active.scan().status() == {self.NAME: "open"} and not active.said["not_seen"]

    def test_the_answers_to_another_rule_do_not_count(self):
        page = {"method": "GET", "path": "/find", "status": 200, "fields": frozenset({"q"}),
                "browser": False}
        held = {"identity": self.NAME, "path": "/find", "detail": {"param": "q", "attack": "'("}}
        now = said(requests=[page], attack={ATTACK: "Complete"},
                   attacked={("GET", "/find"): {200: 90}},
                   by_rule=frozenset({(OTHER_ATTACK, "GET", "/find"), (ATTACK, "GET", "/")}))
        assert asked._why_open(held, 1, now, asked._Target("http://127.0.0.1")) == asked.UNANSWERED

    def test_a_rule_that_opens_its_own_connection_is_not_named(self, active):
        self.found(active).mend("/find", (ATTACK, "q"))
        active.app.unnamed = {ATTACK}
        assert active.scan().status() == {self.NAME: "resolved"}

    def test_when_zap_names_no_rule_nothing_is_fixed(self, active, monkeypatch):
        self.found(active).mend("/find", (ATTACK, "q"))
        monkeypatch.setattr(zap_hook, "ZAP_ASK_HOOK", zap_hook.ZAP_ASK_HOOK.replace(
            'in_header("true")', 'in_header("false")'))
        assert active.scan().why(self.NAME) == asked.UNANSWERED

    def test_no_attack_went_to_its_page(self, active, monkeypatch):
        self.found(active).mend("/find", (ATTACK, "q"))
        monkeypatch.setattr(StandIn, "_probe", lambda *_a: None)
        assert active.scan().why(self.NAME) == asked.NOT_ATTACKED

    def test_a_form_that_was_attacked_is_judged_by_its_own_answers(self, active):
        active.app.page("/").page("/send", (ATTACK, ""), method="POST")
        active.scan().app.wall = 403
        name = ident(ATTACK, "/send")
        assert "HTTP 403" in active.scan().why(name)

    def test_what_the_page_gave_everybody_is_not_the_firewall_coming_through(self):
        """Found on a page that answered 403 to all. Then it answers 200, and the 403 that
        the attacks get is a firewall's."""
        page = {"method": "GET", "path": "/find", "status": 403, "fields": frozenset({"q"}),
                "browser": False}
        then = said(requests=[page], attack={ATTACK: "Complete"},
                    attacked={("GET", "/find"): {403: 4}})
        found = core.Finding("zap", self.NAME, "high", "t", "/find", {
            "param": "q", "attack": "'(", "seen_at": ["http://127.0.0.1/find?q=x"]})
        target = asked._Target("http://127.0.0.1")
        kept = asked._for_the_next(found, {}, then, target)._asdict()
        assert "attack_refused" not in kept["detail"]
        now = then._replace(requests=[{**page, "status": 200}])
        assert asked._why_open(kept, 1, now, target) == asked.REFUSED_NOW % (4, 4, 403)

    def test_an_attack_on_a_page_the_crawl_did_not_get_shows_nothing(self):
        now = said(attack={ATTACK: "Complete"}, attacked={("GET", "/find"): {200: 4}})
        held = {"identity": self.NAME, "path": "/find", "detail": {"param": "q", "attack": "'("}}
        assert asked._why_open(held, 1, now, asked._Target("http://127.0.0.1")) == (
            asked.NOT_ATTACKED)

    def test_what_the_crawl_asked_leaves_the_attack_out(self, active):
        self.found(active)
        with open(os.path.join(active.raw, "zap-active.asked.json"), encoding="utf-8") as fh:
            held = json.load(fh)
        assert held["attacked"] == [
            ["GET", active.app.url.partition("//")[2], "/find", {"200": 2}]]
        assert [(r["path"], r["fields"]) for r in held["requests"]] == [("/", []),
                                                                        ("/find", ["n", "q"])]
        assert held["attack"] == {ATTACK: "Complete", OTHER_ATTACK: "Complete"}


class TestOtherHosts:
    AWAY = "http://192.0.2.10/lib"

    def test_an_alert_there_is_no_finding_here(self, passive):
        passive.app.page("/a", (HEADER, "x")).off_target = [(self.AWAY, "10035")]
        assert passive.scan().status() == {ident(HEADER, "/a", "x"): "open"}
        assert "1 on other hosts left out, and kept in the report" in passive.row["detail"]
        assert "1 finding(s) across 1 URLs — 1 alert(s) across them" in passive.row["detail"]
        with open(os.path.join(passive.raw, "zap-baseline.json"), encoding="utf-8") as fh:
            assert self.AWAY in fh.read()

    def test_one_from_before_is_not_asked_for_and_leaves_the_list(self, passive, monkeypatch):
        passive.app.page("/a", (HEADER, "x")).off_target = [(self.AWAY, "10035")]
        with monkeypatch.context() as before:
            before.setattr(squawk.engine, "on_target", lambda found, _ctx: found)
            assert ident("10035", "/lib") in passive.scan().status()
        passive.app.off_target = []
        passive.scan()
        assert passive.said["other_host"] == [ident("10035", "/lib")]
        assert not [m for m in passive.zap.every if "/lib" in m]

    @pytest.mark.parametrize("report,gone", [("kept", True), ("pruned", False), ("cut", False)])
    def test_an_early_run_kept_no_address(self, passive, monkeypatch, report, gone):
        """ZAP's own report has it. Without that nothing says the finding is elsewhere."""
        passive.app.page("/lib", crawled=False).page("/a", (HEADER, "x"))
        passive.app.off_target = [(self.AWAY, "10035")]
        with monkeypatch.context() as before:
            before.setattr(squawk.engine, "on_target", lambda found, _ctx: found)
            passive.scan()
        held = os.path.join(passive.man["_dir"], "findings.json")
        found = evidence.load_findings(passive.man["_dir"])
        for f in found:
            del f["detail"]["seen_at"]
        os.chmod(held, 0o600)
        with open(held, "w", encoding="utf-8") as fh:
            json.dump(found, fh)
        raw = os.path.join(passive.raw, "zap-baseline.json")
        os.chmod(passive.raw, 0o700)
        os.chmod(raw, 0o600)
        if report == "pruned":
            os.remove(raw)
        elif report == "cut":
            with open(raw, "w", encoding="utf-8") as fh:
                fh.write("{")
        passive.app.off_target = []
        for judged in ("other_host", "nothing"):
            passive.scan()
            with open(os.path.join(passive.raw, "zap-baseline.open.json"), encoding="utf-8") as fh:
                asked_for = [p["url"] for p in json.load(fh)["pages"]]
            assert any(u.endswith("/lib") for u in asked_for) is not gone
            assert (ident("10035", "/lib") in passive.said["not_seen"]) is not gone
            assert passive.said.get(judged, []) == (
                [ident("10035", "/lib")] if gone and judged == "other_host" else [])

    def test_a_target_whose_name_cannot_be_looked_up_is_still_itself(self, monkeypatch):
        def no_such_host(_target):
            raise ValueError("it does not resolve")
        monkeypatch.setattr(asked, "Scope", no_such_host)
        target = asked._Target("app.example")
        assert target.holds("http://APP.example:81/x") and not target.holds(self.AWAY)

    def test_another_program_on_this_machine_is_not_the_target(self):
        """A real host is one target on every port. This machine is not."""
        here, there = asked._Target("http://127.0.0.1:3000"), asked._Target("http://192.0.2.10:81")
        assert here.holds("http://127.0.0.1:3000/a") and not here.holds("http://127.0.0.1:81/a")
        assert here.at("127.0.0.1:3000") and not here.at("127.0.0.1:81")
        assert there.holds("http://192.0.2.10:3000/a") and there.at("192.0.2.10:3000")

    def test_what_zap_says_of_another_host_is_not_said_of_the_target(self, passive):
        """Both have a page `/`. ZAP lists the rule for the other one."""
        passive.app.page("/", (HEADER, "x"))
        passive.scan().app.mend("/", (HEADER, "x"))
        elsewhere = {"pluginId": HEADER, "url": "http://192.0.2.10/", "method": "GET", "param": "x",
                     "attack": ""}
        passive.elsewhere = [elsewhere]
        assert passive.scan().status() == {ident(HEADER, "/", "x"): "resolved"}
        assert not [m for m in passive.zap.every if "192.0.2.10" in m], "nor is it asked"

    ALIAS = "www.app.example"

    def alias(self, lab, monkeypatch):
        """The app under a second name for the same address, and what its lookup gives."""
        real, says = relay.resolved_addresses, {self.ALIAS: ["127.0.0.1"]}
        for module in (relay, asked):
            monkeypatch.setattr(module, "resolved_addresses",
                                lambda host: says[host] if host in says else real(host))
        lab.app.page("/", (HEADER, "x")).off_target = [
            ("http://%s:%d/cart" % (self.ALIAS, urlsplit(lab.app.url).port), "10035")]
        return says

    @pytest.mark.parametrize("now", [[], ["192.0.2.10"]])
    def test_a_name_that_stops_being_the_target_closes_nothing(self, passive, monkeypatch, now):
        """A lookup that failed once, or another address of a pool, read as fixed."""
        name, says = ident("10035", "/cart"), self.alias(passive, monkeypatch)
        assert name in passive.scan().status()
        says[self.ALIAS] = now
        for _ in range(2):
            assert passive.scan().why(name) == asked.HOST_UNKNOWN % self.ALIAS
            assert passive.said["other_host"] == []
            assert not [m for m in passive.zap.every if self.ALIAS in m], "nor is it asked"
        says[self.ALIAS] = ["127.0.0.1"]
        assert passive.scan().status()[name] == "open" and not passive.said["not_seen"]

    def test_one_from_before_the_names_were_kept(self, passive, monkeypatch):
        name, says = ident("10035", "/cart"), self.alias(passive, monkeypatch)
        passive.scan()
        [was] = [o for i, o in asked._open_findings(self.ctx(passive)).items() if i == name]
        del was.finding["detail"]["hosts"]
        monkeypatch.setattr(asked, "_open_findings", lambda _ctx: {name: was})
        passive.app.off_target, says[self.ALIAS] = [], []
        assert passive.scan().said["not_seen"][name] == asked.HOST_UNKNOWN % self.ALIAS
        says[self.ALIAS] = ["192.0.2.10"]
        assert passive.scan().said["other_host"] == [name]

    @staticmethod
    def ctx(lab):
        ctx = core.RunContext(lab.app.url, "url", lab.root + "/next", "")
        ctx.service, ctx.evidence_root = lab.service, lab.root
        return ctx

    def test_an_old_finding_with_no_address_is_asked_for_on_the_target(self):
        old = {"path": "/a b", "detail": {"method": "GET"}}
        assert asked._addresses(old, asked._Target("http://u:p@127.0.0.1:81/x")) == [
            "http://127.0.0.1:81/a%20b"]

    def test_a_view_behind_a_hash_is_asked_for_without_it(self):
        held = {"path": "/", "detail": {"seen_at": ["http://127.0.0.1/#/a", "http://127.0.0.1/"]}}
        assert asked._addresses(held, asked._Target("http://127.0.0.1")) == ["http://127.0.0.1/"]


class TestTheWholeAppIsGone:
    """An app that was not deployed. What stands in front of it answers everything."""

    def gone(self, lab, status):
        for path in ("/", "/a", "/b"):
            lab.app.page(path, (HEADER, "x"))
        lab.scan()
        for page in lab.app.pages.values():
            page.update(status=status, faults=set())
        return lab

    @pytest.mark.parametrize("status", [301, 403, 404, 502])
    def test_nothing_is_fixed_and_the_stage_says_so(self, passive, status):
        self.gone(passive, status)
        for _ in range(3):
            assert set(passive.scan().status().values()) == {"open"}
            assert passive.row["status"] == "gap" and not passive.said["fixed"]
            assert "gives no page any more: all it answered was HTTP %d" % status in (
                passive.row["detail"])

    def test_it_came_back(self, passive):
        self.gone(passive, 404).scan()
        for page in passive.app.pages.values():
            page["status"] = 200
        assert set(passive.scan().status().values()) == {"resolved"}
        assert passive.row["status"] == "ok"

    def test_a_target_that_never_gave_a_page_is_no_gap(self, passive):
        passive.app.page("/", (HEADER, "x"), status=404)
        assert passive.scan().scan().row["status"] == "ok"

    def test_a_first_scan_is_no_gap(self, passive):
        passive.app.page("/", status=404)
        assert passive.scan().row["status"] == "ok"


class TestTheRecord:
    def test_a_run_from_before_this_fixed_nothing(self):
        def untested(ran):
            return evidence._tested_again([{"tool": "zap", "ran": ran}])
        assert untested({}) == (frozenset({"zap"}), {})
        assert untested({"asked_again": {"not_seen": {"a": "b"}}}) == (
            frozenset(), {"zap": {"a": "b"}})

    def test_a_finding_an_old_run_closed_opens_again(self, passive, monkeypatch):
        passive.app.page("/").page("/a", (HEADER, "x"))
        passive.scan().app.drop("/a")
        with monkeypatch.context() as before:
            before.setattr(squawk.engine, "ASKING_SCANNERS", frozenset())
            assert passive.scan().status() == {ident(HEADER, "/a", "x"): "open"}

    def test_the_script_could_not_ask(self, passive):
        passive.app.page("/a", (HEADER, "x"))
        passive.scan().app.mend("/a", (HEADER, "x"))
        passive.broken = True
        assert passive.scan().why(ident(HEADER, "/a", "x")) == asked.NOT_WRITTEN
        assert passive.row["status"] == "ok", "it must not fail the scan"

    @pytest.mark.parametrize("held", [
        None, "", "[]", "{}", json.dumps({**WHOLE, "listed": 4}),
        *(json.dumps({**WHOLE, "done": WHOLE["done"][:n]}) for n in range(3))])
    def test_what_it_wrote_is_missing_or_cut(self, tmp_path, held):
        target = asked._Target("http://127.0.0.1")
        (tmp_path / "zap.asked.json").write_text(json.dumps(WHOLE))
        assert asked.read_asked(str(tmp_path / "zap.json"), target)
        (tmp_path / "zap.asked.json").unlink()
        if held is not None:
            (tmp_path / "zap.asked.json").write_text(held)
        assert asked.read_asked(str(tmp_path / "zap.json"), target) is None

    def test_only_what_was_asked_of_the_target_counts(self, tmp_path):
        rows = [{"method": "POST", "host": host, "path": "/send", "fields": [], "browser": False,
                 "status": 200} for host in ("127.0.0.1:80", "127.0.0.1:9000", "192.0.2.10:80")]
        (tmp_path / "zap.asked.json").write_text(json.dumps({**WHOLE, "requests": rows}))
        held = asked.read_asked(str(tmp_path / "zap.json"), asked._Target("http://127.0.0.1"))
        assert [r["host"] for r in held.requests] == ["127.0.0.1:80"]

    def test_only_attacks_on_the_target_count(self, tmp_path):
        rows = [["GET", "127.0.0.1:80", "/a", {"200": 1}],
                ["GET", "192.0.2.10:80", "/a", {"403": 1}]]
        (tmp_path / "zap.asked.json").write_text(json.dumps({
            **WHOLE, "attacked": rows,
            "by_rule": [["1", *r[:3], 1] for r in rows] + [["2", *rows[1][:3], 1]]}))
        held = asked.read_asked(str(tmp_path / "zap.json"), asked._Target("http://127.0.0.1"))
        assert held.attacked == {("GET", "/a"): {200: 1}}
        assert held.by_rule == {("1", "GET", "/a")}

    def test_the_script_is_told_of_no_other_host(self, passive, monkeypatch):
        away = "http://192.0.2.10/a"
        found = {"identity": "1:/a", "path": "/a", "detail": {
            "seen_at": [away, passive.app.url + "/a"], "method": "GET"}}
        monkeypatch.setattr(asked, "_open_findings",
                            lambda _ctx: {"a": asked.Open(found, "r", [], 1)})
        asked.write_open(core.RunContext(passive.app.url, "url", passive.root, ""),
                         passive.root + ".json")
        with open(passive.root + ".open.json", encoding="utf-8") as fh:
            held = json.load(fh)
        assert [f["url"] for f in held["found"]] == [passive.app.url + "/a"]
        assert away not in json.dumps(held)

    def test_a_scan_that_did_not_finish_judges_nothing(self, passive):
        passive.app.page("/a", (HEADER, "x")).page("/b", (HEADER, "x"))
        passive.scan().app.mend("/a", (HEADER, "x"))
        passive.code = 3
        assert passive.scan().status()[ident(HEADER, "/a", "x")] == "open"
        assert passive.row["status"] == "gap" and "asked_again" not in passive.row["ran"]

    def test_a_script_of_your_own_runs_and_nothing_closes(self, tmp_path):
        cmd = squawk.stages.hook_zap(["zap-baseline.py", "--hook=mine.py"],
                                     str(tmp_path / "zap.json"))
        assert cmd[-2:] == ["zap-baseline.py", "--hook=mine.py"] and not list(tmp_path.iterdir())

    def test_both_scans_start_zap_without_a_screen(self, passive, tmp_path):
        passive.app.page("/a")
        assert "JAVA_TOOL_OPTIONS=-Djava.awt.headless=true" in passive.scan().command
        held = squawk.stages.gate_zap(["zap-full-scan.py"], 1, str(tmp_path / "z.json"))
        assert "-Djava.awt.headless=true" in held[1]

    def test_zaps_api_is_held_to_this_machine(self, passive):
        """ZAP's script opens it on every address with no key. Anybody on the network could
        drive ZAP for as long as the scan ran."""
        passive.app.page("/a")
        passive.scan()
        assert passive.started == ["zap.sh", "-port", "81", "-host", "127.0.0.1", "-x"]
        assert asked.API_OPEN not in passive.row["detail"]
        passive.api = "::"                      # a later ZAP that says it another way
        assert asked.API_OPEN in passive.scan().row["detail"]

    def test_the_open_pages_could_not_be_written(self, passive, monkeypatch):
        def full(_ctx, _raw):
            raise OSError("no space left")
        passive.app.page("/a", (HEADER, "x"))
        passive.scan().app.mend("/a", (HEADER, "x"))
        monkeypatch.setattr(squawk.engine, "write_open", full)
        assert passive.scan().why(ident(HEADER, "/a", "x")) == asked.NOT_WRITTEN


class TestThePartsOfTheScript:
    """What the stand-in answers too kindly to show."""

    @pytest.fixture
    def hook(self, tmp_path):
        held: dict = {}
        exec(zap_hook.ZAP_ASK_HOOK % str(tmp_path / "z"), held)  # noqa: S102 - as ZAP loads it
        return held

    @staticmethod
    def told(tmp_path, **what):
        (tmp_path / "z.open.json").write_text(json.dumps(
            {"hosts": ["h"], "port": 0, "found": [], "pages": [], **what}))

    def test_only_the_target_is_asked(self, hook, tmp_path):
        self.told(tmp_path, port=81)
        asks = [hook["is_target"](u) for u in (
            "http://h:81/a", "http://h:82/a", "http://192.0.2.10:81/a")]
        assert asks == [True, False, False]
        self.told(tmp_path)
        assert hook["is_target"]("http://h:82/a") and not hook["is_target"]("http://x:82/a")

    def test_every_answer_to_an_attack_is_counted(self, hook, tmp_path):
        """ZAP gives an attack's request type 3 when it carries an alert, and 14 when not. A
        rule can list a page with no word of what it sent."""
        def message(kind, status, path="/a", rule=OTHER_ATTACK):
            return {"type": kind, "requestHeader":
                    "GET http://h%s?q=1 HTTP/1.1\r\nX-ZAP-Scan-ID: %s\r\n\r\n" % (path, rule),
                    "responseHeader": "HTTP/1.1 %d X" % status}
        log = ([message("14", 200)] * hook["PAGE"] + [message("3", 200), message("14", 403),
               message("2", 200), message("14", 200, "/quiet"),
               message("14", 403, rule=ATTACK), message("14", 0, rule=STORAGE)])
        self.told(tmp_path)
        hook["SAID"]["attack"] = {ATTACK: "Complete"}
        hook["count_attacks"](types.SimpleNamespace(core=types.SimpleNamespace(
            messages=lambda start, count: log[start:start + count],
            alerts=lambda start, count: [{"pluginId": rule, "attack": "", "method": "GET",
                                          "url": "http://h/a"} for rule in (ATTACK, STORAGE)])))
        assert hook["SAID"]["attacked"] == [
            ["GET", "h:80", "/a", {"0": 1, "200": hook["PAGE"] + 1, "403": 2}]]
        assert hook["SAID"]["by_rule"] == [[ATTACK, "GET", "h:80", "/a", 1]], (
            "a request with no answer is none, and nor is that of another rule")

    def test_a_stranger_asks_twice_and_once_as_a_browser(self, hook):
        """Some apps give a page only to who asks for HTML."""
        plain, browser = hook["ways_to_ask"]("http://h/a")
        assert "Accept" not in plain and "\r\nAccept: text/html," in browser
        assert plain.endswith("\r\n\r\n") and browser.endswith("\r\n\r\n")

    def test_it_waits_until_zap_has_read_the_pages(self, hook):
        left, clock = ["2", "0", "1", "0", "0", "0", "never asked"], [0.0]

        class Scanner:
            records_to_scan = property(lambda _self: left.pop(0) if len(left) > 1 else "1")
        hook["time"] = types.SimpleNamespace(
            time=lambda: clock[0], sleep=lambda s: clock.__setitem__(0, clock[0] + s))
        zap = types.SimpleNamespace(pscan=Scanner())
        hook["wait_for_rules"](zap)
        assert left == ["never asked"]
        with pytest.raises(RuntimeError, match="did not finish reading"):
            hook["wait_for_rules"](zap)


class TestWhatZapItselfWrote:
    """Two scans of a small app by ZAP 2.17.1, kept as it wrote them (2026-12-29). Between
    them the header was added to `/p3`, and nothing else was put right."""

    URL = "http://127.0.0.1:8099"

    def scan(self, root, name, run):
        """What Squawk makes of one kept scan, on top of the runs already under `root`."""
        at = root / run
        (at / "raw").mkdir(parents=True)
        shutil.copy(os.path.join(FIXTURES, name + ".asked.json"), at / "raw" / "zap.asked.json")
        with open(os.path.join(FIXTURES, name + ".json"), encoding="utf-8") as fh:
            found = squawk.scanners.norm_zap(fh.read(), "")
        ctx = core.RunContext(self.URL, "url", str(at), "")
        ctx.service, ctx.evidence_root = "liveprobe", str(root)
        looked = asked.settle_unlisted(found, ctx, str(at / "raw" / "zap.json"))
        (at / "manifest.json").write_text(json.dumps({
            "run_id": run, "service": "liveprobe", "scope": "url", "target": self.URL,
            "schema_version": evidence.SCHEMA_VERSION, "ledger": [
                {"tool": "zap", "mode": "baseline", "status": "ok",
                 "ran": {"asked_again": looked.record}}]}))
        (at / "findings.json").write_text(json.dumps([f._asdict() for f in looked.findings]))
        (at / "identities.json").write_text(json.dumps(
            {"zap": sorted(f.identity for f in looked.findings)}))
        return found, looked

    def test_the_one_page_put_right_is_the_one_finding_closed(self, tmp_path):
        first, _ = self.scan(tmp_path, "again-1", "20260101T000001Z-url")
        second, looked = self.scan(tmp_path, "again-2", "20260101T000002Z-url")
        gone = {f.identity for f in first} - {f.identity for f in second}
        assert len(gone) == 9, "what read as fixed before"
        assert looked.record["fixed"] == ["10021:/p3:x-content-type-options"]
        assert looked.record["not_seen"] == {} and len(looked.record["listed_again"]) == 8

    def test_the_limits_are_the_ones_the_stand_in_has(self):
        """The rule stopped, the report has five of it, and one with two examples stopped as
        well: the report says nothing of that."""
        with open(os.path.join(FIXTURES, "again-1.json"), encoding="utf-8") as fh:
            shown = {a["pluginid"]: len(a["instances"]) for site in json.load(fh)["site"]
                     for a in site["alerts"]}
        with open(os.path.join(FIXTURES, "again-1.asked.json"), encoding="utf-8") as fh:
            stopped = json.load(fh)["stopped"]
        assert max(shown.values()) == shown["10021"] == 5 and "10021" in stopped
        assert shown["10202"] == 2 and "10202" in stopped
