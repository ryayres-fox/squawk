"""A scan that was cut short, was not answered, or was sent elsewhere never
reads as one that looked. Each class drives the real stage: a scanner that is
a small program, or Squawk's own probe against a server on loopback."""

import http.server
import json
import os
import sys
import threading
import urllib.request
from typing import ClassVar

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk
import squawk.engine as E
from squawk import evidence, installer, probes, proc, scanners

from support import _serve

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
        monkeypatch.setattr(probes, "_run_garak", lambda *_a: (0, "", str(report), []))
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


class App:
    """A server on one loopback address. `reply(method, path, headers, body)`
    gives (status, headers, body), or None to drop the connection."""

    def __init__(self, address, reply):
        self.got = []
        app = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def answer(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                app.got.append((self.command, self.path, dict(self.headers), body))
                got = reply(self.command, self.path, self.headers, body)
                if got is None:
                    self.close_connection = True
                    return
                self.send_response(got[0])
                for key, value in got[1].items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(got[2])))
                self.end_headers()
                self.wfile.write(got[2])
            do_GET = do_POST = do_DELETE = answer

            def log_message(self, *_a):
                pass
        self.server = http.server.ThreadingHTTPServer((address, 0), Handler)
        self.server.daemon_threads = True
        self.url = "http://%s:%d" % (address, self.server.server_address[1])
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


@pytest.fixture
def app():
    made = []

    def start(address, reply):
        made.append(App(address, reply))
        return made[-1]
    yield start
    for one in made:
        one.server.shutdown()
        one.server.server_close()


@pytest.fixture
def elsewhere(app):
    """A host nobody approved. Its log must stay empty."""
    return app("127.0.0.2", lambda *_a: (200, {}, b'{"id": 7}'))


class TestAuthprobe:
    SCHEMA: ClassVar = {"openapi": "3.0.0", "paths": {
        "/items": {"post": {}, "get": {}}, "/items/{id}": {"get": {}, "delete": {}}}}

    def run(self, app, monkeypatch, on, schema=None):
        """The probe against an API that answers as it should, except where
        `on(method, path)` gives something else to answer."""
        store = {}

        def reply(method, path, _headers, body):
            if path == "/openapi.json":
                return 200, {}, json.dumps(schema or self.SCHEMA).encode()
            other = on(method, path)
            if other is not False:
                return other
            if method == "POST":
                store[str(len(store) + 1)] = body
                return 201, {}, json.dumps({"id": len(store)}).encode()
            return (204, {}, b"") if method == "DELETE" else (403, {}, b"no")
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
            app, monkeypatch, lambda method, _p: away if method == "GET" else False)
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
            app, monkeypatch, lambda method, path: moved
            if method == "GET" and path == "/items" else False)
        assert status == "ok" and data["tested"] == 4

    def test_a_dropped_read_is_not_a_refused_one(self, app, monkeypatch):
        data, status, detail = self.run(
            app, monkeypatch, lambda method, path: None
            if method == "GET" and path != "/items" else False)
        assert status == "gap" and "2 of 4 cross-identity read(s) not answered" in detail
        assert data["tested"] == 2

    def test_a_refused_read_is_an_answer(self, app, monkeypatch):
        data, status, _d = self.run(app, monkeypatch, lambda *_a: False)
        assert status == "ok" and data["tested"] == 4 and data["not_deleted"] == 0

    def test_a_schema_over_8_kb_is_read(self, app, monkeypatch):
        big = dict(self.SCHEMA, info={"description": "x" * 20000})
        assert self.run(app, monkeypatch, lambda *_a: False, big)[0]["tested"] == 4

    def test_a_schema_past_the_limit_says_so(self, app, monkeypatch):
        monkeypatch.setattr(probes, "AUTHZ_READ_LIMIT", 100)
        _data, status, detail = self.run(app, monkeypatch, lambda *_a: False)
        assert status == "error" and "all that is read" in detail

    def test_an_object_it_could_not_delete_is_said(self, app, monkeypatch):
        data, _s, _d = self.run(app, monkeypatch, lambda method, _p: (500, {}, b"")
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
            app, monkeypatch, lambda method, path: made if method == "POST"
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

        def on(method, path):
            asked.append((method, path))
            return (200, {}, b"{}") if method == "POST" else False
        data, _s, _d = self.run(app, monkeypatch, on, numbered)
        assert asked == [("POST", "/books")] * 2 and data["not_deleted"] == 2

    def test_an_object_the_api_did_not_name_is_still_ours_to_report(self, app, monkeypatch):
        data, _s, _d = self.run(app, monkeypatch, lambda method, _p: (201, {}, b"{}")
                                if method == "POST" else False)
        assert data["tested"] == 0 and data["not_deleted"] == 2
        note = scanners._cov_authz(json.dumps(data)).note
        assert "got an answer that does not name the object" in note
        assert "2 test object(s) it made were not deleted" in note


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
        assert data["tested"] == len(data["checks"]) == 4

    def test_the_line_names_each_check_that_was_not_made(self):
        note = scanners._cov_webauth(json.dumps(
            {"tested": 3, "not_tested": {"b": "why b", "a": "why a"}})).note
        assert note == "not tested: a (why a), b (why b)"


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
        ("checkov", ".checkov.yaml"), ("checkov", ".checkov.yml"), ("semgrep", ".semgrepignore")])
    def test_each_file_the_scanner_obeys_is_found(self, tree, tool, name):
        assert squawk.core.tree_config_found(tool, tree("app.py", name)) == [name]

    def test_below_the_top_only_where_the_scanner_looks_there(self, tree):
        root = tree("a/.bandit", "a/.gitleaks.toml", ".git/.bandit")
        assert squawk.core.tree_config_found("bandit", root) == ["a/.bandit"]
        assert squawk.core.tree_config_found("gitleaks", root) == []

    def test_a_scanner_that_ignores_them_is_not_blamed(self, tree):
        assert squawk.core.tree_config_found("trivy", tree(".trivyignore", ".bandit")) == []

    def test_the_run_says_so(self, tree, tmp_path, monkeypatch):
        fake = tmp_path / "bin" / "bandit"
        fake.parent.mkdir()
        fake.write_text("#!%s\nprint('%s')\n" % (sys.executable, json.dumps(
            {"results": [], "errors": [], "metrics": {"_totals": {"loc": 9}, "app.py": {}}})))
        fake.chmod(0o755)
        monkeypatch.setenv("PATH", "%s:%s" % (fake.parent, os.environ["PATH"]))
        spec = squawk.STAGES["bandit"]

        def line(target):
            raw = tmp_path / "raw"
            raw.mkdir(exist_ok=True)
            ctx = squawk.RunContext(target, "repo", str(tmp_path), target)
            got = E._run_one_stage(spec, ctx, str(raw / "bandit.json"), target, str(tmp_path))
            return got.status, got.detail, got.ran.get("tree_config")

        status, detail, kept = line(tree("app.py"))
        assert (status, kept) == ("ok", None) and "can hide" not in detail
        status, detail, kept = line(tree(*("d%d/.bandit" % i for i in range(5))))
        assert status == "ok" and len(kept) == 5
        assert detail.endswith("the target's own d0/.bandit, d1/.bandit, d2/.bandit, and 2 more "
                               "can hide findings from this scanner")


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
