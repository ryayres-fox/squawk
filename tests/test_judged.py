"""A finding of a probe that logs in is fixed only when the probe looked for it again. What it
checks comes from the environment and from what the app lets it do, and a check that did not
run read as a fix."""

import json
import os
import sys
import urllib.parse
from typing import ClassVar

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk
from squawk import evidence, probes, replays, scanners
from squawk.relay import TURNED_AWAY


class Site:
    """An app with a login, two pages, and faults that can be put right one at a time."""

    def __init__(self):
        self.open_pages = {"/admin"}        # served to anybody
        self.trusts = {"/ops"}              # served to anybody who sends X-Real-IP
        self.shut = set()                   # served to nobody
        self.names_users = True
        self.turned_away = {}               # {what: status}: what it answers

    def __call__(self, method, path, headers, body):
        form = dict(urllib.parse.parse_qsl(body.decode()))
        if method == "POST":
            if form.get("password") == "right":
                return 200, {"Set-Cookie": "sid=1; HttpOnly; SameSite=Lax; Path=/"}, b"welcome"
            if "nobody" in self.turned_away and form.get("username") != "ann":
                return self.turned_away["nobody"], {}, b"slow down"
            if "login" in self.turned_away and form["password"] == "squawk-wrong-x9":
                return self.turned_away["login"], {}, b"slow down"
            told = b"wrong password for that user, try again" if self.names_users else b"no"
            return 401, {}, told if form.get("username") == "ann" else b"no"
        if path in self.turned_away:
            return self.turned_away[path], {}, b""
        if path == "/login":
            return 200, {}, b"<form>"
        if path in self.shut:
            return 403, {}, b""
        if "anonymous" in self.turned_away and not headers.get("Cookie"):
            return self.turned_away["anonymous"], {}, b""
        if "sid=1" in (headers.get("Cookie") or "") or path in self.open_pages:
            return 200, {}, b"page " * 40
        if headers.get("X-Real-IP") and "spoofed" in self.turned_away:
            return self.turned_away["spoofed"], {}, b""
        if headers.get("X-Real-IP") and path in self.trusts:
            return 200, {}, b"page " * 40
        return 403, {}, b""


class Runs:
    """Runs of one service on one app, and what they say."""

    def __init__(self, service, url, root):
        self.service, self.url, self.root = service, url, root

    def scan(self):
        squawk.execute_service(squawk.SERVICES[self.service], self.url, self.root, self.url)
        return self

    man = property(lambda self: evidence.list_runs(self.root)[0])
    row = property(lambda self: self.man["ledger"][0])
    why = property(lambda self: self.row["ran"]["judged"]["not_seen"])

    def status(self):
        """{identity: status} over every run so far."""
        line = evidence.remediation_timeline(self.root, self.man)
        return {ident: h["status"] for (_tool, ident), h in line.items()}


@pytest.fixture
def ticks(monkeypatch):
    numbers = iter(range(1, 60))
    monkeypatch.setattr(squawk.engine, "run_id",
                        lambda scope: "20260101T0000%02dZ" % next(numbers))


@pytest.fixture
def login(app, tmp_path, monkeypatch, ticks):
    site = Site()
    for name, value in {"A": "ann:right", "PATHS": "/admin,/ops"}.items():
        monkeypatch.setenv("SQUAWK_WEBAUTH_" + name, value)
    runs = Runs("authdast", app("127.0.0.1", site).url, str(tmp_path / "ev"))
    runs.site = site
    return runs


OPEN_PAGE = "unauthenticated-access:/admin"
TRUSTS = "header-trust-authz:/ops"
NAMES = "login-user-enumeration:login"
COOKIE = "session-cookie-flags:login"


class TestAuthdast:
    def test_the_app_has_the_faults(self, login):
        assert set(login.scan().status()) == {OPEN_PAGE, TRUSTS, NAMES, COOKIE}
        assert login.why == {}

    def test_what_was_put_right_is_fixed(self, login):
        login.scan()
        login.site.open_pages, login.site.trusts, login.site.names_users = {}, {}, False
        assert login.scan().status() == {OPEN_PAGE: "resolved", TRUSTS: "resolved",
                                         NAMES: "resolved", COOKIE: "open"}

    def test_the_pages_were_not_named(self, login, monkeypatch):
        login.scan()
        monkeypatch.delenv("SQUAWK_WEBAUTH_PATHS")
        login.scan()
        assert set(login.status().values()) == {"open"}
        assert set(login.why) == {OPEN_PAGE, TRUSTS}
        assert "no SQUAWK_WEBAUTH_PATHS set" in login.why[TRUSTS]
        assert login.row["detail"].startswith("4 finding(s)")
        assert "2 of them not looked for this time and still open" in login.row["detail"]
        held = {f["identity"]: f["detail"] for f in evidence.load_findings(login.man["_dir"])}
        assert held[TRUSTS]["not_seen"] == login.why[TRUSTS]
        assert held[TRUSTS]["last_seen_run"] == "20260101T000001Z"

    def test_other_pages_were_named(self, login, monkeypatch):
        login.scan()
        monkeypatch.setenv("SQUAWK_WEBAUTH_PATHS", "/ops,/more")
        login.scan()
        assert set(login.why) == {OPEN_PAGE} and login.status()[OPEN_PAGE] == "open"
        assert login.why[OPEN_PAGE] == "this run did not check /admin for it"

    def test_the_run_left_the_check_out(self, login, monkeypatch):
        login.scan()
        monkeypatch.setenv("SQUAWK_WEBAUTH_CHECKS", "session-cookie-flags")
        login.scan()
        assert set(login.why) == {OPEN_PAGE, TRUSTS, NAMES}
        assert set(login.status().values()) == {"open"}

    def test_a_page_nobody_is_turned_away_from_was_not_tested_for_trust(self, login):
        """It is open to all now, which is the other finding and no fix of this one."""
        login.scan()
        login.site.open_pages = {"/admin", "/ops"}
        login.scan()
        assert set(login.why) == {TRUSTS}
        assert login.status()[TRUSTS] == "open"
        assert login.status()["unauthenticated-access:/ops"] == "open"

    def test_a_rate_limit_on_the_anonymous_side_alone_is_a_gap(self, login, monkeypatch):
        monkeypatch.setenv("SQUAWK_WEBAUTH_CHECKS", "unauthenticated-access")
        login.scan()
        login.site.turned_away = {"anonymous": 429}
        login.scan()
        assert login.row["status"] == "gap" and login.status() == {OPEN_PAGE: "open"}

    def test_a_page_the_login_cannot_open_was_not_compared(self, login):
        login.scan()
        login.site.shut = {"/admin"}
        login.scan()
        assert login.why == {OPEN_PAGE: "this run did not check /admin for it"}

    def test_the_run_says_whether_it_was_given_keys(self, login, tmp_path, monkeypatch):
        def given():
            row = login.scan().row
            with open("%s/%s" % (login.man["_dir"], row["evidence"])) as fh:
                return json.load(fh)["operator_keys"]
        assert given() is False
        (tmp_path / "keys").write_text("theirs\n")
        monkeypatch.setenv("SQUAWK_WEBAUTH_SECRET_FILE", str(tmp_path / "keys"))
        assert given() is True

    @pytest.mark.parametrize("status", sorted(TURNED_AWAY))
    @pytest.mark.parametrize("what", ["login", "nobody", "/admin", "anonymous", "spoofed"])
    def test_a_rate_limit_or_a_dead_gateway_is_a_gap(self, login, what, status):
        login.scan()
        login.site.turned_away = {what: status}
        login.site.open_pages, login.site.trusts, login.site.names_users = {}, {}, False
        login.scan()
        assert login.row["status"] == "gap"
        assert "answered HTTP %d" % status in login.row["detail"]
        assert "judged" not in login.row["ran"], "a gap closes nothing, so it holds nothing open"
        assert set(login.status().values()) == {"open"}


class TestAKeyThatCameWithTheRun:
    WAS: ClassVar[dict] = {"detail": {"description": "validates under %s" % probes.OPERATOR_KEY}}
    IDENT = "weak-session-key:login"

    def test_is_needed_again(self):
        report = {"judged": [self.IDENT], "operator_keys": False}
        assert "this one was given none" in replays._why_unjudged(self.IDENT, self.WAS, report)
        assert not replays._why_unjudged(self.IDENT, self.WAS, dict(report, operator_keys=True))
        assert not replays._why_unjudged(self.IDENT, {"detail": None}, report)

    def test_the_check_says_so(self):
        """The words the finding is recognised by are the check's own."""
        import base64
        import hashlib
        import hmac
        held = "eyJ1IjoxfQ.aaaaaa"
        derived = hmac.new(b"theirs", b"cookie-session", hashlib.sha1).digest()
        sig = base64.urlsafe_b64encode(hmac.new(derived, held.encode(), hashlib.sha1).digest())

        class Cookie:
            name, value = "session", held + "." + sig.decode().rstrip("=")
        cfg = {"secrets": ["theirs"], "operator_secrets": ["theirs"]}
        found, places = probes._check_weak_session_key({"A": {"jar": [Cookie]}}, cfg)
        assert probes.OPERATOR_KEY in found[0]["detail"] and places == ["login"]


SCHEMA = {"openapi": "3.0.0", "paths": {
    path: {"post": {"requestBody": {"content": {"application/json": {
        "schema": {"properties": {"name": {"type": "string"}}}}}}}, "get": {}}
    for path in ("/notes", "/files")}}
SCHEMA["paths"].update({p + "/{id}": {"get": {}} for p in ("/notes", "/files")})


@pytest.fixture
def objects(app, tmp_path, monkeypatch, ticks):
    """An API that keeps objects, and shows them to all in `leaks`."""
    held, state = {}, {"leaks": {"/notes", "/files"}, "away": {}}

    def reply(method, path, headers, body):
        who = headers.get("Authorization") or ""
        if path == "/openapi.json":
            return 200, {}, json.dumps(SCHEMA).encode()
        kind = "/" + path.split("/")[1]
        if method == "POST":
            if kind in state["away"]:
                return state["away"][kind], {}, b""
            oid = str(len(held) + 1)
            held[kind, oid] = (who, json.loads(body)["name"])
            return 201, {}, json.dumps({"id": oid}).encode()
        mine = {k: name for k, (owner, name) in held.items()
                if k[0] == kind and (owner == who or kind in state["leaks"])}
        if path == kind:
            return 200, {}, json.dumps(sorted(mine.values())).encode()
        name = mine.get((kind, path.split("/")[2]))
        return (200, {}, json.dumps({"name": name}).encode()) if name else (404, {}, b"")
    for name in "AB":
        monkeypatch.setenv("SQUAWK_AUTHZ_" + name, "Authorization: Bearer " + name)
    runs = Runs("authprobe", app("127.0.0.1", reply).url, str(tmp_path / "ev"))
    runs.state = state
    return runs


READ_FILES, LIST_FILES = "cross-object-read:/files/{id}", "cross-object-list:/files"


class TestAuthprobe:
    def test_what_was_put_right_is_fixed(self, objects):
        assert len(objects.scan().status()) == 4
        objects.state["leaks"] = {"/notes"}
        objects.scan()
        assert {i for i, s in objects.status().items() if s == "resolved"} == {
            READ_FILES, LIST_FILES}

    @pytest.mark.parametrize("status", [429, 401, 503])
    def test_an_object_that_could_not_be_made_was_not_read(self, objects, status):
        objects.scan()
        objects.state.update(leaks=set(), away={"/files": status})
        objects.scan()
        assert objects.row["status"] == "ok" and set(objects.why) == {READ_FILES, LIST_FILES}
        assert {i for i, s in objects.status().items() if s == "open"} == {
            READ_FILES, LIST_FILES}

    def test_what_nobody_could_read_is_not_fixed_by_a_login(self, objects, monkeypatch):
        for name in "AB":
            monkeypatch.delenv("SQUAWK_AUTHZ_" + name)
        objects.scan()
        assert len(objects.status()) == 4
        for name in "AB":
            monkeypatch.setenv("SQUAWK_AUTHZ_" + name, "Authorization: Bearer " + name)
        objects.state["leaks"] = set()
        objects.scan()
        assert set(objects.status().values()) == {"open"}
        assert set(objects.why.values()) == {
            "it was found with no login, and this run used one"}

    def test_a_read_that_met_a_rate_limit_was_not_judged(self):
        assert probes._authz_unanswered(429) == "HTTP 429"
        assert probes._authz_unanswered(403) == probes._authz_unanswered(404) == ""


class TestTheRecord:
    @pytest.mark.parametrize("which", ["login", "objects"])
    def test_each_finding_is_among_what_was_judged(self, request, which):
        """One that was not would never close."""
        runs = request.getfixturevalue(which).scan()
        with open("%s/%s" % (runs.man["_dir"], runs.row["evidence"])) as fh:
            report = json.load(fh)
        found = {f["identity"] for f in evidence.load_findings(runs.man["_dir"])}
        assert found and found <= set(report["judged"])

    @pytest.mark.parametrize("tool", sorted(evidence.JUDGING_PROBES))
    def test_a_run_from_before_this_fixed_nothing(self, tool):
        def untested(ran):
            return evidence._tested_again([{"tool": tool, "ran": ran}])
        assert untested({"internal": True}) == (frozenset({tool}), {})
        assert untested({"judged": {"not_seen": {}}}) == (frozenset(), {})
        assert untested({"judged": {"not_seen": {"a": "b"}}}) == (frozenset(), {tool: {"a": "b"}})

    def test_a_report_that_cannot_be_read_judged_nothing(self, login):
        login.scan()
        ctx = squawk.RunContext(login.url, "url", login.root + "/next", login.url)
        ctx.service, ctx.evidence_root = "authdast", login.root
        kept, why = replays.keep_unjudged([], "webauth", ctx, login.root + "/none.json")
        assert len(kept) == len(why) == 4

    def test_the_words_are_the_normalizers(self):
        raw = {"configured": False, "findings": [
            {"kind": "cross-object-read", "endpoint": "GET /a/{id}", "reader": "A"}]}
        [f] = scanners.norm_authz(json.dumps(raw), "")
        assert scanners.AS_NOBODY in f.detail["description"]
