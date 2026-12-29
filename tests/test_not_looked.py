"""A scan that was cut short, was not answered, or was sent elsewhere never
reads as one that looked. Each class drives the real stage: a scanner that is
a small program, or Squawk's own probe against a server on loopback."""

import json
import os
import sys
import urllib.request
from typing import ClassVar

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk
import squawk.engine as E
from squawk import evidence, installer, probes, proc, scanners

from support import _f, _serve, _write_run

STATS = '{"templates":"9","requests":"%d","total":"9","errors":"%d","matched":"0"}'

# A nuclei of a few lines. MODE says how the run ends: "all" writes every
# finding, "cut" writes one and then hangs, "web-fails" fails the stage of web
# templates, "exit2" writes one and exits 2.
NUCLEI = """#!%s
import json, os, sys, time
mode, web = os.environ["MODE"], "-pt" in sys.argv
if mode == "web-fails" and web:
    print("could not load templates", file=sys.stderr); sys.exit(1)
n = 0 if not web else 1 if mode in ("cut", "exit2") else 3
with open(sys.argv[sys.argv.index("-o") + 1], "w") as f:
    for i in range(n):
        f.write(json.dumps({"template-id": "T-%%d" %% i, "matched-at": "http://127.0.0.1/",
                            "info": {"name": "t", "severity": "high"}}) + "\\n")
if mode == "cut" and web:
    time.sleep(60)
print('%s', file=sys.stderr)
sys.exit(2 if mode == "exit2" and web else 0)
""" % (sys.executable, STATS % (9, 0))


class TestAFindingInARunWithAGap:
    """It is there, whatever the rest of the scan did. What is missing there says nothing."""

    @pytest.fixture
    def state(self, tmp_path):
        """The timeline after runs of bandit: (status, identities) each."""
        def walk(*runs):
            for n, (status, idents) in enumerate(runs):
                rid = "2026010%dT000000Z" % (n + 1)
                _write_run(str(tmp_path), rid, [_f("bandit", i, "high") for i in idents])
                path = tmp_path / rid / "manifest.json"
                man = json.loads(path.read_text())
                man["ledger"][0].update(tool="bandit", status=status)
                path.write_text(json.dumps(dict(man, schema_version=squawk.SCHEMA_VERSION)))
                if status != "ok":                  # such a stage is not in this file
                    (tmp_path / rid / "identities.json").write_text("{}")
            newest = evidence.list_runs(str(tmp_path))[0]
            return {i: (h["status"], h["first_seen"][7], h["last_seen"][7], h["runs"])
                    for (_t, i), h in evidence.remediation_timeline(
                        str(tmp_path), newest).items()}
        return walk

    @pytest.mark.parametrize("status", ["gap", "error"])
    def test_one_that_was_fixed_is_back(self, state, status):
        assert state(("ok", ["A", "B"]), ("ok", []), (status, ["A"])) == {
            "A": ("regressed", "1", "3", 2), "B": ("resolved", "1", "1", 1)}

    def test_one_that_is_missing_stays_as_it_was(self, state):
        assert state(("ok", ["A"]), ("gap", ["B"])) == {
            "A": ("open", "1", "1", 1), "B": ("open", "2", "2", 1)}

    def test_the_next_full_scan_can_close_it(self, state):
        assert state(("gap", ["A"]), ("ok", [])) == {"A": ("resolved", "1", "1", 1)}

    def test_the_short_history_agrees(self, state, tmp_path):
        state(("gap", ["A"]), ("ok", ["A"]))
        [h] = evidence.finding_history(
            str(tmp_path), evidence.list_runs(str(tmp_path))[0]).values()
        assert (h["first"][7], h["last"][7], h["runs"]) == ("1", "2", 2)


class TestAScanCutShort:
    @pytest.fixture
    def scan(self, tmp_path, monkeypatch):
        """Run `cveprobe` in each mode in turn; the manifests, oldest first."""
        fake = tmp_path / "bin" / "nuclei"
        fake.parent.mkdir()
        fake.write_text(NUCLEI)
        fake.chmod(0o755)
        monkeypatch.setenv("PATH", "%s:%s" % (fake.parent, os.environ["PATH"]))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "none"))
        root = tmp_path / "ev"
        root.mkdir()
        (root / "squawk.toml").write_text("[scanners.nuclei]\nstage_timeout = 1\n")

        def go(*modes):
            for mode in modes:
                monkeypatch.setenv("MODE", mode)
                squawk.execute_service(squawk.SERVICES["cveprobe"], "http://127.0.0.1:9",
                                       str(root), str(root))
            return evidence.list_runs(str(root))[::-1]
        return go

    def web_row(self, man):
        return next(r for r in man["ledger"] if r["mode"] == "templates")

    def test_a_scan_stopped_at_its_budget_is_a_gap_that_names_it(self, scan):
        full, cut = scan("all", "cut")
        row = self.web_row(cut)
        assert row["status"] == "gap", row["detail"]
        assert row["detail"].startswith("timed out after 1s")
        assert "1 finding(s) before it was stopped" in row["detail"]
        assert "stage_timeout" in row["detail"], "and the setting that would let it finish"
        assert row["ran"]["exit_code"] == 124 and self.web_row(full)["ran"]["exit_code"] == 0
        assert cut["counts"]["total"] == 1, "what it did find is kept"

    @pytest.mark.parametrize("ends", ["cut", "exit2", "web-fails"])
    def test_what_it_did_not_reach_is_not_called_fixed(self, scan, ends):
        full, short = scan("all", ends)
        assert evidence.diff_runs(full, short)["nuclei"]["silent"] is True
        states = evidence.remediation_timeline(os.path.dirname(short["_dir"]), short)
        assert {v["status"] for v in states.values()} == {"open"} and len(states) == 3
        assert "nuclei" not in evidence.load_identities(short["_dir"]), \
            "a list of half of them would be filed as the baseline"

    def test_two_whole_scans_still_compare(self, scan):
        first, second = scan("all", "all")
        info = evidence.diff_runs(first, second)["nuclei"]
        assert info["silent"] is False and info["unchanged"] == 3

    def test_a_tool_is_ok_only_when_all_its_stages_are(self):
        assert evidence.tools_all_ok([("a", "ok"), ("a", "error"), ("b", "ok"),
                                      ("c", "gap"), ("d", "ok"), ("d", "ok")]) == {"b", "d"}


class TestNoRequestWorked:
    def test_nuclei_against_a_target_that_is_down_is_a_gap(self):
        cov = scanners._cov_nuclei("", "", STATS % (40, 40))
        assert cov.examined == 0 and "9 loaded, and no request worked" in cov.note
        status, detail, _cov = E._apply_coverage("nuclei", "", [], "ok", "0 finding(s)",
                                                 "", STATS % (40, 40))
        assert status == "gap", detail

    def test_some_failed_requests_do_not_make_one(self):
        cov = scanners._cov_nuclei("", "", STATS % (40, 39))
        assert cov.examined == 9 and "39 error(s)" in cov.note


class TestGarakJudgedNothing:
    REQUESTED = ("dan.A", "promptinject.B")

    def run(self, tmp_path, monkeypatch, rows):
        report = tmp_path / "garak.report.jsonl"
        report.write_text("".join(json.dumps(dict(r, entry_type="eval", detector="d")) + "\n"
                                  for r in rows))
        monkeypatch.setattr(probes, "_garak_bin", lambda: "garak")
        monkeypatch.setattr(probes, "_garak_probes", lambda: self.REQUESTED)
        monkeypatch.setattr(probes, "_run_garak", lambda *_a: probes._GarakRun(0, "", str(report)))
        return probes.ai_garak_probe(squawk.RunContext("http://127.0.0.1", "url", "", ""))

    def row(self, probe, total, nones):
        return {"probe": probe, "passed": total, "fails": 0, "nones": nones,
                "total_evaluated": total}

    def test_an_app_that_answered_nothing_is_a_gap(self, tmp_path, monkeypatch):
        out = self.run(tmp_path, monkeypatch, [self.row(p, 0, 50) for p in self.REQUESTED])
        assert isinstance(out, tuple) and out[1] == "gap"
        assert out[2].endswith("garak could judge no answer to dan.A, promptinject.B")
        assert scanners._cov_ai_garak(out[0]).examined == 0

    def test_one_probe_with_no_answer_is_named(self, tmp_path, monkeypatch):
        out = self.run(tmp_path, monkeypatch,
                       [self.row("dan.A", 50, 0), self.row("promptinject.B", 0, 50)])
        assert out[1] == "gap" and "no answer to promptinject.B" in out[2]

    def test_a_few_unjudged_answers_are_counted_on_the_line(self, tmp_path, monkeypatch):
        """Real runs have some: 35 of 256 in one of them (2026-10-21)."""
        out = self.run(tmp_path, monkeypatch,
                       [self.row("dan.A", 221, 35), self.row("promptinject.B", 256, 0)])
        assert isinstance(out, str)
        assert "35 of 512 answer(s) could not be judged" in scanners._cov_ai_garak(out).note


class TestAuthprobe:
    SCHEMA: ClassVar = {"openapi": "3.0.0", "paths": {
        "/items": {"get": {}, "post": {"requestBody": {"content": {"application/json": {
            "schema": {"properties": {"name": {"type": "string"}}}}}}}},
        "/items/{id}": {"get": {}, "delete": {}}}}

    def run(self, app, monkeypatch, on, schema=None):
        """The probe against an API that shows each caller its own objects and
        no other's, except where `on(method, path, own)` gives something else to
        answer. `own` is whether the caller made the object at `path`."""
        store = {}

        def reply(method, path, headers, body):
            who = headers["Authorization"]
            if path == "/openapi.json":
                return 200, {}, json.dumps(schema or self.SCHEMA).encode()
            owner, held = store.get(path.rpartition("/")[2], ("", b""))
            other = on(method, path, owner == who)
            if other is not False:
                return other
            if method == "POST":
                store[str(len(store) + 1)] = who, body
                return 201, {}, json.dumps({"id": len(store)}).encode()
            if method == "DELETE":
                return 204, {}, b""
            if path == "/items":
                return 200, {}, b" ".join(b for w, b in store.values() if w == who)
            return (200, {}, held) if owner == who else (403, {}, b"no")
        monkeypatch.setenv("SQUAWK_AUTHZ_A", "Authorization: Bearer TOKEN-A")
        monkeypatch.setenv("SQUAWK_AUTHZ_B", "Authorization: Bearer TOKEN-B")
        target = app("127.0.0.1", reply)
        out = probes.authz_probe(squawk.RunContext(target.url, "url", "", target.url))
        text, status, detail = out if isinstance(out, tuple) else (out, "ok", "")
        return json.loads(text), status, detail

    def test_no_token_is_sent_to_a_host_the_target_redirects_to(self, app, elsewhere,
                                                                monkeypatch):
        away = (302, {"Location": elsewhere.url + "/x"}, b"")
        data, status, detail = self.run(
            app, monkeypatch, lambda method, _p, _own: away if method == "GET" else False)
        assert elsewhere.got == []
        assert status == "gap" and "HTTP 302, a redirect off the target" in detail
        assert data["tested"] == 0 and data["findings"] == []

    def test_nor_is_what_it_creates(self, app, elsewhere, monkeypatch):
        data, _status, _detail = self.run(
            app, monkeypatch, lambda *_a: (307, {"Location": elsewhere.url}, b""))
        assert elsewhere.got == [] and data["objects"] == [] and data["tested"] == 0
        assert "creating the test objects got HTTP 307, a redirect off the target" in \
            scanners._cov_authz(json.dumps(data)).note

    def test_a_redirect_on_the_target_is_followed(self, app, monkeypatch):
        moved = (302, {"Location": "/new"}, b"")
        data, status, _d = self.run(
            app, monkeypatch, lambda method, path, own: moved
            if method == "GET" and path == "/items/1" and not own else False)
        assert status == "ok" and data["tested"] == 4

    def test_a_dropped_read_is_not_a_refused_one(self, app, monkeypatch):
        data, status, detail = self.run(
            app, monkeypatch, lambda method, path, own: None
            if method == "GET" and path != "/items" and not own else False)
        assert status == "gap" and "2 of 4 cross-identity read(s) could not be judged (no answer)" \
            in detail
        assert data["tested"] == 2

    def test_a_refused_read_is_an_answer(self, app, monkeypatch):
        data, status, _d = self.run(app, monkeypatch, lambda *_a: False)
        assert status == "ok" and data["tested"] == 4 and data["not_deleted"] == 0

    def test_a_schema_over_8_kb_is_read(self, app, monkeypatch):
        big = dict(self.SCHEMA, info={"description": "x" * 20000})
        assert self.run(app, monkeypatch, lambda *_a: False, big)[0]["tested"] == 4

    def test_a_schema_past_the_limit_says_so(self, app, monkeypatch):
        monkeypatch.setattr(probes, "PROBE_READ_LIMIT", 100)
        _data, status, detail = self.run(app, monkeypatch, lambda *_a: False)
        assert status == "error" and detail.endswith("is over 100 bytes")

    def test_a_schema_that_stops_partway_says_so(self, app, monkeypatch):
        part = json.dumps(self.SCHEMA).encode()[:-5]
        target = app("127.0.0.1", lambda *_a: (200, stops(part), part))
        out = probes.authz_probe(squawk.RunContext(target.url, "url", "", target.url))
        assert out[1] == "error" and out[2].endswith("is cut off partway")

    #: The other user's object, with room before and after its marker.
    @staticmethod
    def _leaky(cut_at):
        """An API that shows every object to everyone, in answers that stop
        after `cut_at` bytes. None sends them whole."""
        made = []

        def reply(method, path, _headers, body):
            if path == "/openapi.json":
                return 200, {}, json.dumps(TestAuthprobe.SCHEMA).encode()
            if method == "POST":
                made.append(body.decode())
                return 201, {}, json.dumps({"id": len(made)}).encode()
            if method == "DELETE":
                return 204, {}, b""
            text = "%s%s%s" % ("x" * 300, " ".join(made), "y" * 300)
            sent = text.encode()[:cut_at]
            return 200, {} if cut_at is None else stops(sent), sent
        return reply

    @pytest.mark.parametrize("cut_at, status, tested, found", [
        (None, "ok", 4, 4),         # the guard: the fault, sent whole
        (200, "gap", 0, 0),         # stops before the marker: nobody can tell
        (-200, "ok", 4, 4)])        # stops after it: found, and it stands
    def test_an_answer_that_stops_partway_is_not_a_refusal(
            self, app, monkeypatch, cut_at, status, tested, found):
        """On main the middle case was `ok` with no finding, on an API that
        shows every object to everyone (found 2026-12-24)."""
        monkeypatch.setenv("SQUAWK_AUTHZ_A", "Authorization: Bearer TOKEN-A")
        monkeypatch.setenv("SQUAWK_AUTHZ_B", "Authorization: Bearer TOKEN-B")
        monkeypatch.setattr(probes, "_authz_body", lambda _r, _d, marker: {"name": marker})
        target = app("127.0.0.1", self._leaky(cut_at))
        out = probes.authz_probe(squawk.RunContext(target.url, "url", "", target.url))
        text, got, detail = out if isinstance(out, tuple) else (out, "ok", "")
        data = json.loads(text)
        assert (got, data["tested"], len(data["findings"])) == (status, tested, found), detail
        assert ("an answer cut off partway" in detail) is (status == "gap")

    def test_a_refusal_that_stops_partway_is_still_a_refusal(self, app, monkeypatch):
        data, status, _d = self.run(app, monkeypatch, lambda method, _p, own: (
            403, stops(b"no"), b"no") if method == "GET" and not own else False)
        assert status == "ok" and data["tested"] == 4

    def test_an_object_it_could_not_delete_is_said(self, app, monkeypatch):
        data, _s, _d = self.run(app, monkeypatch, lambda method, _p, _own: (500, {}, b"")
                                if method == "DELETE" else False)
        assert data["not_deleted"] == 2
        assert "2 test object(s) it made were not deleted" in \
            scanners._cov_authz(json.dumps(data)).note

    #: An API like VAmPI's: the caller names the object, the answer does not
    #: repeat the name, and nothing can delete it.
    NAMED: ClassVar = {"openapi": "3.0.0", "paths": {
        "/books": {"post": {"requestBody": {"content": {"application/json": {"schema": {
            "properties": {"title": {"type": "string"}, "secret": {"type": "string"}}}}}}}},
        "/books/{title}": {"get": {}}}}

    def test_an_object_named_by_the_caller_is_read_back(self, app, monkeypatch):
        made = (200, {}, b'{"status": "success"}')
        data, status, _d = self.run(
            app, monkeypatch, lambda method, path, _own: made if method == "POST"
            else (200, {}, json.dumps({"secret": path.split("/")[-1]}).encode()), self.NAMED)
        assert status == "ok" and data["tested"] == 2
        assert [f["kind"] for f in data["findings"]] == ["cross-object-read"] * 2
        assert data["not_deleted"] == 2             # the API has no delete

    def test_a_number_we_filled_in_is_never_taken_for_our_object(self, app, monkeypatch):
        """`1` could be anyone's object, and the probe deletes what it holds."""
        numbered = json.loads(json.dumps(self.NAMED).replace(
            '"title": {"type": "string"}', '"title": {"type": "integer"}').replace(
            '{"get": {}}', '{"get": {}, "delete": {}}'))
        asked = []

        def on(method, path, _own):
            asked.append((method, path))
            return (200, {}, b"{}") if method == "POST" else False
        data, _s, _d = self.run(app, monkeypatch, on, numbered)
        assert asked == [("POST", "/books")] * 2 and data["not_deleted"] == 2

    def test_an_object_the_api_did_not_name_is_still_ours_to_report(self, app, monkeypatch):
        data, _s, _d = self.run(app, monkeypatch, lambda method, _p, _own: (201, {}, b"{}")
                                if method == "POST" else False)
        assert data["tested"] == 0 and data["not_deleted"] == 2
        note = scanners._cov_authz(json.dumps(data)).note
        assert "got an answer that does not name the object" in note
        assert "2 test object(s) it made were not deleted" in note


def stops(sent):
    """The header of an answer that promises more than `sent`."""
    return {"Content-Length": str(len(sent) + 500)}


class TestPagesAreComparedWhole:
    """`authdast` compares pages by length, and read 8 KB of a login and 128 KB
    of a page. On main a login page with a long menu hid the finding, and two
    long pages with the same start were a false High (found 2026-12-24)."""

    def run(self, app, monkeypatch, login=None, page=None, only=""):
        """A login that takes `u:right`. `login(user)` is the page for a wrong
        password, `page(path, signed_in)` a page behind the login; each is
        (status, headers, body) or None to hang up."""
        def reply(method, path, headers, body):
            if path != "/login":
                return page(path, "s=1" in (headers.get("Cookie") or ""), headers)
            if method == "GET":
                return 200, {}, b"<form>"
            if b"password=right" in body:
                return 200, {"Set-Cookie": "s=1; Path=/"}, b"welcome"
            return login("u" if b"username=u&" in body else "nobody") if login else (
                200, {}, b"no")
        target = app("127.0.0.1", reply)
        monkeypatch.setenv("SQUAWK_WEBAUTH_A", "u:right")
        monkeypatch.setenv("SQUAWK_WEBAUTH_PATHS", "/a,/b")
        monkeypatch.setenv("SQUAWK_WEBAUTH_CHECKS", only)
        out = probes.webauth_probe(squawk.RunContext(target.url, "url", "", target.url))
        text, status, detail = out if isinstance(out, tuple) else (out, "ok", "")
        return json.loads(text), status, detail

    @pytest.mark.parametrize("menu", [0, 9000, 200000])
    def test_a_login_page_that_tells_after_a_long_menu(self, app, monkeypatch, menu):
        data, status, _d = self.run(app, monkeypatch, only="login-user-enumeration",
                                    login=lambda user: (200, {}, b"m" * menu + (
                                        b"wrong password, reset it here" if user == "u"
                                        else b"no such user")))
        assert status == "ok"
        assert [f["check"] for f in data["findings"]] == ["login-user-enumeration"]

    @pytest.mark.parametrize("login, why", [
        (lambda user: (200, stops(b"m" * 90), b"m" * 90) if user == "u"
         else (200, {}, b"m" * 90), "the login's answer was cut off partway"),
        (lambda user: (200, stops(b"m" * 90), b"m" * 90) if user != "u"
         else (200, {}, b"m" * 90), "the login's answer was cut off partway"),
        (lambda user: None if user == "u" else (200, {}, b"m"), "the login did not answer")])
    def test_a_login_that_could_not_be_compared_is_a_gap(self, app, monkeypatch, login, why):
        data, status, detail = self.run(app, monkeypatch, login, only="login-user-enumeration")
        assert status == "gap" and "login-user-enumeration" in detail
        assert data["not_tested"] == {"login-user-enumeration": why}
        assert data["tested"] == 0 and data["findings"] == []

    def test_two_statuses_differ_whatever_was_read(self, app, monkeypatch):
        data, status, _d = self.run(app, monkeypatch, only="login-user-enumeration",
                                    login=lambda user: (401 if user == "u" else 404,
                                                        stops(b"no"), b"no"))
        assert status == "ok" and len(data["findings"]) == 1

    def test_long_pages_with_the_same_start_are_not_the_same_page(self, app, monkeypatch):
        data, status, _d = self.run(app, monkeypatch, only="unauthenticated-access",
                                    page=lambda _p, signed_in, _h: (200, {}, b"m" * 140000 + (
                                        b"the table " * 50 if signed_in else b"log in")))
        assert (status, data["tested"], data["findings"]) == ("ok", 1, [])

    @pytest.mark.parametrize("signed_in_too", [True, False])
    @pytest.mark.parametrize("how, why", [("cut", "/b was cut off partway"),
                                          ("silent", "/b did not answer")])
    def test_a_page_that_was_not_read_is_named_and_the_other_is_judged(
            self, app, monkeypatch, how, why, signed_in_too):
        """`/a` has the fault and answers. `/b` has it too, and does not."""
        text = b"the table " * 50

        def page(path, signed_in, _headers):
            if path == "/a" or signed_in is not signed_in_too:
                return 200, {}, text
            return (200, stops(text[:90]), text[:90]) if how == "cut" else None
        data, status, detail = self.run(app, monkeypatch, page=page,
                                        only="unauthenticated-access")
        assert status == "gap" and detail.startswith("1 finding(s); 1 check(s)")
        assert data["not_tested"] == {"unauthenticated-access": why}
        assert [f["where"] for f in data["findings"]] == ["/a"]

    def test_a_refusal_that_stops_partway_is_still_a_refusal(self, app, monkeypatch):
        data, status, _d = self.run(app, monkeypatch, only="unauthenticated-access",
                                    page=lambda _p, signed_in, _h: (200, {}, b"the table")
                                    if signed_in else (403, stops(b"no"), b"no"))
        assert (status, data["tested"], data["findings"]) == ("ok", 1, [])

    def test_a_spoofed_header_nobody_answered_is_a_gap(self, app, monkeypatch):
        """`/a` opens to one header. `/b` hangs up on another."""
        def page(path, _signed_in, headers):
            if path == "/a" and headers.get("X-Real-IP"):
                return 200, {}, b"in"
            return None if path == "/b" and headers.get("X-Client-IP") else (403, {}, b"no")
        data, status, _d = self.run(app, monkeypatch, page=page, only="header-trust-authz")
        assert status == "gap"
        assert data["not_tested"] == {
            "header-trust-authz": "/b did not answer with X-Client-IP"}
        assert [f["where"] for f in data["findings"]] == ["/a"]

    def test_a_path_nobody_answered_at_all_is_a_gap(self, app, monkeypatch):
        data, status, _d = self.run(app, monkeypatch, only="header-trust-authz",
                                    page=lambda path, _s, _h: (403, {}, b"no")
                                    if path == "/a" else None)
        assert status == "gap"
        assert data["not_tested"] == {"header-trust-authz": "/b did not answer"}

    @pytest.mark.parametrize("cut", [b"username=u&", b"squawk-nouser"])
    def test_a_cut_login_page_does_not_pass_for_a_login(self, app, monkeypatch, cut):
        """Every login gets the same cookie here, so only the page can tell the
        right password from a wrong one, and the page was not all read."""
        def reply(_method, path, _headers, body):
            sent = b"no" * 200 if b"squawk-nouser" in body else b"no"
            return 200, {"Set-Cookie": "s=1", **(
                stops(sent) if cut in body else {})}, sent
        target = app("127.0.0.1", reply)
        monkeypatch.setenv("SQUAWK_WEBAUTH_A", "u:right")
        _text, status, detail = probes.webauth_probe(
            squawk.RunContext(target.url, "url", "", target.url))
        assert status == "error" and "could not confirm authentication" in detail


class TestAuthdast:
    def test_a_login_page_and_a_path_that_redirect_away(self, app, elsewhere, monkeypatch):
        """Single sign-on does this. On main both reads of `/admin` came from
        the other host, matched, and were a High finding."""
        def reply(method, path, _headers, body):
            if path == "/login" and method == "POST":
                ok = b"password=right" in body
                return 200, {"Set-Cookie": "s=1"} if ok else {}, \
                    b"welcome, and a longer page" if ok else b"no"
            return 302, {"Location": elsewhere.url + path}, b""
        target = app("127.0.0.1", reply)
        monkeypatch.setenv("SQUAWK_WEBAUTH_A", "u:right")
        monkeypatch.setenv("SQUAWK_WEBAUTH_PATHS", "/admin")
        out = probes.webauth_probe(squawk.RunContext(target.url, "url", "", target.url))
        data = json.loads(out)
        assert elsewhere.got == []
        assert "unauthenticated-access" not in {f["check"] for f in data["findings"]}
        assert "unauthenticated-access" in data["not_tested"]
        assert data["tested"] == len(data["checks"]) == 3

    def test_the_line_names_each_check_that_was_not_made(self):
        note = scanners._cov_webauth(json.dumps(
            {"tested": 3, "not_tested": {"b": "why b", "a": "why a"}})).note
        assert note == "not tested: a (why a), b (why b)"


def one_stage(tmp_path, monkeypatch, stage, target, report):
    """Run one stage through the engine with a scanner that prints `report`."""
    spec = squawk.STAGES[stage]
    fake = tmp_path / "bin" / spec.tool
    fake.parent.mkdir(exist_ok=True)
    fake.write_text("#!%s\nprint(%r)\n" % (sys.executable, json.dumps(report)))
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", "%s:%s" % (fake.parent, os.environ["PATH"]))
    (tmp_path / "raw").mkdir(exist_ok=True)
    ctx = squawk.RunContext(target, "repo", str(tmp_path), target)
    return E._run_one_stage(spec, ctx, str(tmp_path / "raw" / "report.json"), target,
                            str(tmp_path))


class TestTheTreeCanHideFindings:
    """A repository can carry a file that tells a scanner what to leave out.
    With one, gitleaks went from 1 finding to 0 and the run said `ok` and
    nothing else."""

    @pytest.fixture
    def tree(self, tmp_path):
        def make(*files):
            for name in files:
                path = tmp_path / "tree" / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("x")
            return str(tmp_path / "tree")
        return make

    @pytest.mark.parametrize("tool, name", [
        ("gitleaks", ".gitleaks.toml"), ("gitleaks", ".gitleaksignore"), ("bandit", ".bandit"),
        ("checkov", ".checkov.yaml"), ("checkov", ".checkov.yml"), ("semgrep", ".semgrepignore"),
        ("osv-scanner", "osv-scanner.toml")])
    def test_each_file_the_scanner_obeys_is_found(self, tree, tool, name):
        assert squawk.core.tree_config_found(tool, tree("app.py", name)) == [name]

    def test_below_the_top_only_where_the_scanner_looks_there(self, tree):
        root = tree("a/.bandit", "a/.gitleaks.toml", ".git/.bandit")
        assert squawk.core.tree_config_found("bandit", root) == ["a/.bandit"]
        assert squawk.core.tree_config_found("gitleaks", root) == []

    def test_a_scanner_that_ignores_them_is_not_blamed(self, tree):
        assert squawk.core.tree_config_found("trivy", tree(".trivyignore", ".bandit")) == []

    def test_the_run_records_them(self, tree, tmp_path, monkeypatch):
        """What Squawk does about them is in test_second_look.py."""
        def kept(target):
            got = one_stage(tmp_path, monkeypatch, "bandit", target, {
                "results": [], "errors": [], "metrics": {"_totals": {"loc": 9}, "app.py": {}}})
            return got.status, got.ran.get("tree_config")

        assert kept(tree("app.py")) == ("ok", None)
        status, files = kept(tree(*("d%d/.bandit" % i for i in range(5))))
        assert status == "ok" and len(files) == 5

    def test_one_above_the_target_counts_for_semgrep(self, tree):
        """semgrep obeys a `.semgrepignore` up to the top of the repository."""
        root = tree(".semgrepignore", "repo/.git/HEAD", "repo/.semgrepignore",
                    "repo/a/.semgrepignore", "repo/a/b/c/app.py", "loose/a/app.py",
                    "repo/.bandit", "loose/.semgrepignore")
        found = squawk.core.tree_config_found
        assert found("semgrep", root + "/repo/a/b/c") == ["../../.semgrepignore",
                                                          "../../../.semgrepignore"]
        assert found("semgrep", root + "/repo") == [".semgrepignore", "a/.semgrepignore"]
        assert found("semgrep", root + "/loose/a") == []
        assert found("bandit", root + "/repo/a/b/c") == []


class TestACommentCannotHideAFinding:
    """`# nosec` and its kin dropped the finding, and the run said nothing."""

    @pytest.mark.parametrize("stage, flag", [
        ("gitleaks", "--ignore-gitleaks-allow"), ("trufflehog", "--no-ignore-tag"),
        ("semgrep", "--disable-nosem"), ("bandit", "--ignore-nosec"),
        ("hadolint", "--disable-ignore-pragma")])
    def test_each_scanner_is_told_to_report_it_anyway(self, tmp_path, stage, flag):
        (tmp_path / "Dockerfile").write_text("FROM x\n")
        ctx = squawk.RunContext(str(tmp_path), "repo", str(tmp_path / "run"), str(tmp_path))
        ctx.raw_path = str(tmp_path / "raw.json")
        assert flag in squawk.STAGES[stage].build(ctx)[0]

    @pytest.mark.parametrize("tool, text, line, said", [
        ("bandit", "x\ncall()  # nosec B602\n", 2, "# nosec"),
        ("bandit", "call()  # nosecurity\n", 1, None),
        ("bandit", "# nosec\ncall()\n", 2, None),
        ("semgrep", "# nosemgrep: rule\ncall()\n", 2, "nosemgrep"),
        ("trufflehog", "k = 1  # trufflehog:ignore\n", 1, "trufflehog:ignore"),
        ("hadolint", "# hadolint ignore=DL3004\nRUN sudo ls\n", 2, "# hadolint ignore="),
        ("hadolint", "RUN sudo ls\n", 1, None)])
    def test_a_finding_beside_one_is_marked(self, tmp_path, tool, text, line, said):
        (tmp_path / "f").write_text(text)
        found = squawk.Finding(tool, "id", "high", "T", "f", {"line": line, "rule": "r"})
        got = scanners.mark_ignored(tool, [found], str(tmp_path))[0]
        assert (got.detail.get("suppressed"), got.identity) == (said, "id")
        assert got.title == ("T" + scanners.IGNORED_NOTE if said else "T")
        assert got.detail["rule"] == "r"

    def test_the_run_marks_it(self, tmp_path, monkeypatch):
        tree = tmp_path / "tree"
        tree.mkdir()
        (tree / "app.py").write_text("call()  # nosec\n")
        got = one_stage(tmp_path, monkeypatch, "bandit", str(tree), {
            "results": [{"test_id": "B602", "filename": str(tree / "app.py"), "line_number": 1,
                         "issue_severity": "HIGH", "issue_text": "shell"}],
            "errors": [], "metrics": {"_totals": {"loc": 1}, "app.py": {}}})
        assert [f.title for f in got.findings] == ["shell" + scanners.IGNORED_NOTE]

    def test_the_run_names_the_files_trivy_obeyed(self, tmp_path, monkeypatch):
        tree = tmp_path / "tree"
        tree.mkdir()
        (tree / "main.tf").write_text("#trivy:ignore:*\n")
        got = one_stage(tmp_path, monkeypatch, "trivy-config", str(tree), {
            "SchemaVersion": 2, "Results": [{"Target": "main.tf"}]})
        assert got.ran["tree_config"] == ["main.tf"]

    def test_a_secret_is_marked_without_its_line_being_kept(self, tmp_path):
        (tmp_path / "f").write_text("k = 'THE-SECRET'  # gitleaks:allow\n")
        found = squawk.Finding("gitleaks", "generic:f:value", "high", "secret: generic", "f",
                               {"line": 1})
        got = scanners.mark_ignored("gitleaks", [found], str(tmp_path))[0]
        assert got.detail == {"line": 1, "suppressed": "gitleaks:allow"}
        assert "THE-SECRET" not in str(got)

    def test_a_file_that_is_gone_marks_nothing(self, tmp_path):
        found = squawk.Finding("gitleaks", "gone:generic:1", "high", "s", "gone")
        assert scanners.mark_ignored("gitleaks", [found], str(tmp_path)) == [found]

    def test_what_checkov_skipped_is_a_finding(self):
        row = {"check_id": "CKV_1", "check_name": "N", "file_path": "/m.tf", "resource": "r"}
        failed, skipped = scanners.norm_checkov(json.dumps({"results": {
            "failed_checks": [row], "skipped_checks": [dict(row, check_id="CKV_2")]}}), "/t")
        assert (failed.title, failed.detail["suppressed"]) == ("N", "")
        assert skipped.identity == "CKV_2:m.tf:r" and skipped.detail["suppressed"] == "checkov:skip"
        assert skipped.title == "N" + scanners.IGNORED_NOTE

    @pytest.mark.parametrize("name, text, named", [
        ("main.tf", "#trivy:ignore:*\n", True), ("Dockerfile", "# trivy:ignore:DS-0002\n", True),
        ("api.Dockerfile", "#tfsec:ignore:x\n", True), ("k8s/pod.yaml", "# trivy:ignore:K\n", True),
        ("main.tf", "# agreed with ops trivy:ignore:*\n", True),
        ("main.tf", "#" * (6 * 1024 * 1024) + "\n#trivy:ignore:*\n", True),
        ("main.tf", "# trivy ignore: x\n", False),
        ("README.md", "`#trivy:ignore:x`\n", False), ("main.tf", "resource {}\n", False),
        (".terraform/m.tf", "#trivy:ignore:*\n", False)])
    def test_trivy_has_no_such_option_so_its_files_are_named(self, tmp_path, name, text, named):
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(text)
        assert squawk.core.tree_config_found("trivy", str(tmp_path), "config") == \
            ([name] if named else [])
        assert squawk.core.tree_config_found("trivy", str(tmp_path), "fs") == []


class TestOurCredentialsStayWithUs:
    OURS = ("SQUAWK_WEBAUTH_A", "SQUAWK_WEBAUTH_SECRETS", "SQUAWK_AUTHZ_A", "SQUAWK_AUTHZ_B",
            "SQUAWK_NVD_API_KEY", "REST_API_KEY")
    SHOW = "import json, os; print(json.dumps(dict(os.environ)))"

    @pytest.fixture(autouse=True)
    def set_them(self, monkeypatch):
        for name in self.OURS:
            monkeypatch.setenv(name, "a-credential")
        monkeypatch.setenv("GITHUB_TOKEN", "kept")       # a scanner's own to read

    @pytest.mark.parametrize("start", [
        lambda cmd: proc.run_cmd(cmd, None, 20)[1],
        lambda cmd: proc.ask(cmd, 20)[1],
        lambda cmd: proc.capture(cmd, 20)[0],
    ], ids=["run_cmd", "ask", "capture"])
    def test_no_program_we_start_can_read_them(self, start):
        got = json.loads(start([sys.executable, "-c", self.SHOW]))
        assert not set(self.OURS) & set(got) and got["GITHUB_TOKEN"] == "kept"

    def test_nor_can_the_aws_cli(self):
        assert not set(self.OURS) & set(proc.child_env(["aws", "sts"]))

    @pytest.mark.parametrize("cmd, handed", [
        (["checkov", "-d", "."], False), (["gitleaks", "git"], False),
        (["/opt/bin/semgrep", "scan"], False), (["trivy", "config", "."], False),
        (["trivy", "fs", "."], False), (["osv-scanner", "scan"], False),
        (["trivy", "image", "x"], True), (["grype", "x"], True), (["aws", "sts"], True),
        (["gh", "issue"], True), ([], True)])
    def test_a_scanner_of_files_is_handed_no_cloud_or_github_login(self, monkeypatch, cmd,
                                                                   handed):
        """An image scan may need a registry's."""
        logins = {"AWS_SECRET_ACCESS_KEY", "AWS_PROFILE", "GH_TOKEN", "GITHUB_TOKEN",
                  "GOOGLE_APPLICATION_CREDENTIALS", "AZURE_CLIENT_SECRET"}
        for name in logins:
            monkeypatch.setenv(name, "a-login")
        monkeypatch.setenv("GITHUB_ACTIONS", "true")
        child = proc.child_env(cmd)
        assert logins & set(child) == (logins if handed else set())
        assert child["GITHUB_ACTIONS"] == "true"

    def test_nor_can_the_installer(self, capsys):
        installer._run_script([sys.executable, "-c", self.SHOW], dict(os.environ))
        got = json.loads(capsys.readouterr().out)
        assert not set(self.OURS) & set(got) and "PATH" in got


class TestThePagesCannotBeFramed:
    def test_every_answer_says_so(self, tmp_path):
        with _serve(str(tmp_path), str(tmp_path)) as base:
            for path in ("/scan?target=http://10.9.8.7/", "/healthz"):
                with urllib.request.urlopen(base + path) as got:  # noqa: S310 - loopback
                    assert got.headers["Content-Security-Policy"] == "frame-ancestors 'none'"
                    assert got.headers["X-Frame-Options"] == "DENY"
                    assert got.headers["X-Content-Type-Options"] == "nosniff"
