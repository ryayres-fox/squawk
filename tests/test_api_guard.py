"""An API's schema cannot make the scan read a file of this machine or ask another host, and
what the API answered is written down."""

import json
import os
import shutil
import socket
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk
import squawk.engine as E
from squawk import api_guard, evidence

REAL = shutil.which("schemathesis")

# A Schemathesis of a few lines: it loads the hook as the real one does, and then does what
# the case tells it to. `sys.modules` stands for the real one's own modules.
SCANNER = """
import json, os, socket, sys, types, urllib.request
case, names, calls = json.loads(sys.argv[1]), ["schemathesis", "core", "jsonschema", "resolver"], []
for n in range(4):
    mod = sys.modules[".".join(names[:n + 1])] = types.ModuleType(names[n])
    if n:
        setattr(sys.modules[".".join(names[:n])], names[n], mod)
sys.modules["schemathesis"].hook = calls.append
if not case.get("moved"):
    mod.load_file_impl = lambda location, opener: open(location).read()
exec(compile(open(os.environ["SCHEMATHESIS_HOOKS"]).read(), "hook", "exec"), {})
for path in case.get("files", []):
    try:
        print("READ", mod.load_file_impl(path, open))
    except OSError as exc:
        print("REFUSED", exc)
for host, port in case.get("hosts", []):
    try:
        socket.create_connection((host, port), 5).close()
        print("CONNECTED")
    except OSError as exc:
        print("REFUSED", exc)
for label, status in case.get("answers", []):
    seen = types.SimpleNamespace(operation=types.SimpleNamespace(label=label))
    for call in calls:
        call(None, seen, types.SimpleNamespace(status_code=status))
"""


@pytest.fixture
def listener():
    made = []

    def start(address="127.0.0.1"):
        made.append(socket.create_server((address, 0)))
        return made[-1].getsockname()[1]
    yield start
    for sock in made:
        sock.close()


def scan(tmp_path, target, **case):
    """(what the scanner printed, the ledger's part) of one stage, through the engine."""
    script, ran = tmp_path / "schemathesis", {}
    script.write_text("#!%s\n%s" % (sys.executable, SCANNER))
    script.chmod(0o755)
    (tmp_path / "raw").mkdir(exist_ok=True)
    spec = squawk.StageSpec("schemathesis", "apifuzz", lambda _c: ([], 0), None, cwd_raw=True)
    code, out, err = E._run_scanner([str(script), json.dumps(case)], spec,
                                    str(tmp_path / "raw" / "s.json"), 30, target, ran)
    return code, out, err, ran


class TestWhatIsRefused:
    def test_a_file_of_this_machine(self, tmp_path):
        state = tmp_path / "state.json"
        state.write_text("SECRET")
        _code, out, _err, ran = scan(tmp_path, "http://127.0.0.1:1/x", files=[str(state)])
        assert "SECRET" not in out and "not the API being scanned" in out
        assert ran["files_refused"] == [str(state)] and "off_target" not in ran

    def test_another_host_and_the_lookup_of_its_name(self, tmp_path, listener):
        port = listener("127.0.0.2")
        _code, out, _err, ran = scan(tmp_path, "http://127.0.0.1:%d" % port, hosts=[
            ("127.0.0.2", port), ("k7.example.test", 80)])
        assert "CONNECTED" not in out
        assert ran["off_target"] == {"127.0.0.2": 1, "k7.example.test": 1}

    def test_another_program_on_this_machine(self, tmp_path, listener):
        api, other = listener(), listener()
        _code, out, _err, ran = scan(tmp_path, "http://localhost:%d" % api,
                                     hosts=[("127.0.0.1", api), ("127.0.0.1", other)])
        assert out.count("CONNECTED") == 1
        assert ran["off_target"] == {"127.0.0.1:%d" % other: 1}

    def test_a_name_is_the_same_name_in_capitals(self, tmp_path, listener):
        port = listener()
        _code, out, _err, ran = scan(tmp_path, "http://localhost:%d" % port,
                                     hosts=[("LocalHost", port)])
        assert "CONNECTED" in out and "off_target" not in ran

    def test_another_port_of_a_real_host_is_the_target(self, tmp_path, monkeypatch):
        def port(target):
            return json.loads(api_guard.guard_env(target, str(tmp_path), "x")["API_GUARD"])["port"]
        assert port("http://192.0.2.10:8080") == 0
        assert (port("127.0.0.1:81"), port("https://127.0.0.1"), port("http://[::1]")) == (
            81, 443, 80)

    def test_a_scanner_that_moved_the_function_does_not_start(self, tmp_path):
        code, out, err, _ran = scan(tmp_path, "http://127.0.0.1", moved=True, files=["/x"])
        assert code != 0 and "load_file_impl" in err and out == ""

    @pytest.mark.parametrize("target", ["", "http://"])
    def test_no_host_no_scan(self, tmp_path, target):
        code, out, err, _ran = scan(tmp_path, target)
        assert code == 1 and "not started" in err and out == ""


class TestWhatIsWrittenDown:
    def test_the_statuses_of_each_operation(self, tmp_path):
        _c, _o, _e, ran = scan(tmp_path, "http://127.0.0.1", answers=[
            ["GET /a", 200], ["GET /a", 302], ["GET /b", 302], ["GET /b", 307]])
        said = api_guard.what_it_said(str(tmp_path / "raw" / "s.said.json"))
        assert said.answers == {"GET /a": {200: 1, 302: 1}, "GET /b": {302: 1, 307: 1}}
        assert ran == {"only_redirects": ["GET /b"]}
        assert os.listdir(str(tmp_path / "raw")) == ["s.said.json"]

    @pytest.mark.parametrize("text", ["", "[]", "{}", '{"answers": {"a": 1}, "refused": {}}',
                                      '{"answers": {"a": {"x": 1}}, "refused": {}}'])
    def test_what_cannot_be_read_is_nothing(self, tmp_path, text):
        (tmp_path / "x").write_text(text)
        assert api_guard.what_it_said(str(tmp_path / "x")) == api_guard.Said({}, {})
        assert api_guard.what_it_said(str(tmp_path / "none")) == api_guard.Said({}, {})

    def test_the_stage_line_says_it(self):
        status, line = E._with_off_target("ok", "0 finding(s)", {
            "files_refused": ["/etc/a"], "only_redirects": ["GET /b"], "off_target": {"h:1": 2}})
        assert status == "ok" and "names 1 file(s) on this machine, which were not read" in line
        assert "1 operation(s) answered only a redirect" in line and "h:1 (2)" in line

    def test_another_scanner_gets_nothing(self, tmp_path):
        with api_guard.held_to_the_api("nuclei", "", "", {}) as env:
            assert env == {}


@pytest.mark.skipif(not REAL, reason="Schemathesis is not installed")
class TestTheRealScanner:
    """A schema that names a file, another host in two ways, and one that names nothing."""

    def schema(self, example):
        return {"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": {"/c": {
            "get": {"parameters": [{"name": "q", "in": "query", "required": True,
                                    "schema": {"type": "string"}, "examples": {"x": example}}],
                    "responses": {"200": {"description": "ok"}, "302": {"description": "x"}}}}}}

    @pytest.fixture
    def run(self, app, elsewhere, tmp_path):
        secret = tmp_path / "state.json"
        secret.write_text('{"out": {"value": "SECRET"}}')

        def go(kind, status=200):
            example = {"file": {"$ref": "file://%s#/out" % secret},
                       "ref": {"$ref": elsewhere.url + "/x#/out"},
                       "externalValue": {"externalValue": elsewhere.url + "/x"},
                       "none": {"value": "fine"}}[kind]

            def reply(_method, path, _headers, _body):
                if path == "/openapi.json":
                    return 200, {"Content-Type": "application/json"}, json.dumps(
                        self.schema(example)).encode()
                return status, {"Content-Type": "application/json"}, b"{}"
            live = app("127.0.0.1", reply)
            root = str(tmp_path / "ev")
            squawk.execute_service(squawk.SERVICES["apiprobe"], live.url, root, live.url)
            row = evidence.list_runs(root)[0]["ledger"][0]
            return live, row
        return go

    def test_a_file(self, run):
        live, row = run("file")
        assert len(row["ran"]["files_refused"]) == 1
        assert live.got and not any("SECRET" in path for _m, path, _h, _b in live.got)

    @pytest.mark.parametrize("kind", ["ref", "externalValue"])
    def test_another_host(self, run, elsewhere, kind):
        _live, row = run(kind)
        assert elsewhere.got == []
        assert list(row["ran"]["off_target"]) == ["127.0.0.2"]

    def test_an_api_that_names_nothing_is_scanned_as_before(self, run):
        live, row = run("none")
        assert any(path == "/c?q=fine" for _m, path, _h, _b in live.got)
        assert not {"off_target", "files_refused", "only_redirects"} & set(row["ran"])

    def test_an_api_that_only_redirects(self, run):
        _live, row = run("none", 302)
        assert "GET /c" in row["ran"]["only_redirects"]
