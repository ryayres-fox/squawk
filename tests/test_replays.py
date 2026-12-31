"""An API finding closes when its own request was sent again and passed, and never
because a scan's random requests did not hit it."""

import json
import os
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk
from squawk import evidence, replays, report, sarif, scanners
from squawk.unread import HeldBack
from squawk.web import compare, findings, history

# A Schemathesis of a few lines. `run` reports a server error on each operation in
# $FINDS and saves its request; `replay` sends saved requests to the app and ends as
# 4.36.3 does: it deletes one that passed, exits 1 when one failed, 2 when one could not
# be judged, and 0 with nothing deleted for a file it cannot read. TestTheRealScanner
# holds this to the real one.
FAKE = """#!%s
import json, os, sys, types, urllib.error, urllib.request
args = [a for a in sys.argv[1:] if a != "--no-color"]
def status(url, headers):
    try:
        asked = urllib.request.Request(url, headers=headers)
        return urllib.request.urlopen(asked, timeout=5).status
    except urllib.error.HTTPError as exc:
        return exc.code
class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args):
        return None
urllib.request.install_opener(urllib.request.build_opener(Stay))
def hooks():
    calls, names = [], ["schemathesis", "core", "jsonschema", "resolver"]
    for n in range(4):
        mod = sys.modules[".".join(names[:n + 1])] = types.ModuleType(names[n])
        if n:
            setattr(sys.modules[".".join(names[:n])], names[n], mod)
    sys.modules["schemathesis"].hook, mod.load_file_impl = calls.append, open
    if os.environ.get("SCHEMATHESIS_HOOKS") and not os.environ.get("NO_HOOKS"):
        exec(open(os.environ["SCHEMATHESIS_HOOKS"]).read(), {})
    return calls
def run():
    url, out = args[1], args[args.index("--report-json-path") + 1]
    base, finds = url.rsplit("/", 1)[0], json.loads(os.environ["FINDS"])
    held = ".schemathesis/default/cache/crashes/83f02b17c0d3"
    os.makedirs(held)
    json.dump({"schema_location": url, "base_url": ""}, open(held + "/manifest.json", "w"))
    for op in finds:
        path = op.split(" ")[1]
        step = {"url": base + path, "headers": {}, "response": {"status_code": 500},
                "checks": [{"name": "not_a_server_error", "message": "Server error\\n\\nboom"}]}
        json.dump({"operation": op, "sequence": [step]},
                  open("%%s/GET%%s_500.json" %% (held, path.replace("/", "_")), "w"))
    row = {"type": "ServerError", "code": "ST101", "title": "Server error",
           "severity": "critical", "operations": finds}
    doc = {"operations": {"tested": 3}, "errors": [], "failures": [row] if finds else [],
           "exit_code": int(bool(finds)), "stop_reason": "completed"}
    json.dump(dict(doc, **json.loads(os.environ.get("REPORT", "{}"))), open(out, "w"))
    return int(bool(finds))
def replay():
    if os.environ.get("REPLAY_DIES"):
        sys.exit("Traceback: replay died")
    what, seen, calls = args[-1], [], hooks()
    names = ([os.path.join(what, f) for f in sorted(os.listdir(what)) if f != "manifest.json"]
             if os.path.isdir(what) else [what])
    print("Replaying %%d case from\\n%%s\\n" %% (len(names), what))
    login = {}
    if "--auth-wfc" in args:
        [who] = json.load(open(args[args.index("--auth-wfc") + 1]))["auth"]
        login = {h["name"]: h["value"] for h in who["fixedHeaders"]}
    for name in names:
        try:
            doc = json.load(open(name))
            step = doc["sequence"][-1]
            url = step["url"]
        except (ValueError, KeyError):
            continue
        try:
            got = status(url, dict(step["headers"], **login))
        except OSError as exc:
            got = 0
            why = "Failed to establish\\na new connection"
        if got:
            case = types.SimpleNamespace(operation=types.SimpleNamespace(label=doc["operation"]))
            for call in calls:
                call(None, case, types.SimpleNamespace(status_code=got))
        if "[Filtered]" in step["headers"].values() and not login:
            got, why = 0, "`Authorization` header was masked in the crash file"
        if got == 401:
            got, why = 0, "replay was not authenticated: the API responded with 401"
        seen.append(2 if not got else int(got >= 500))
        word = "! ERROR  " if not got else "x FAILED " if got >= 500 else "+ FIXED  "
        print("  " + word + doc["operation"] + ("" if got else "\\n\\n    " + why + "\\n"))
        if got and got < 500 and "--keep" not in args:
            os.remove(name)
    print("============ done in 0.05s ============")
    return 1 if 1 in seen else 2 if 2 in seen else 0
sys.exit(run() if args[0] == "run" else replay() if args[0] == "replay" else 0)
""" % sys.executable

A, B, C = "GET /a", "GET /b", "GET /c"


def named(op):
    return "ST101:" + op


@pytest.fixture
def api(app, tmp_path, monkeypatch):
    """An app whose broken paths are in `api.broken`, `apiprobe` run on it with a scanner
    that hits what `api.scan` is told to, and what the runs then say."""
    bins = tmp_path / "bin"
    bins.mkdir()
    (bins / "schemathesis").write_text(FAKE)
    (bins / "schemathesis").chmod(0o755)
    monkeypatch.setenv("PATH", "%s:%s" % (bins, os.environ["PATH"]))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "none"))
    ticks = iter(range(1, 60))
    monkeypatch.setattr(squawk.engine, "run_id", lambda scope: "20260101T0000%02dZ" % next(ticks))

    class Api:
        def __init__(self):
            self.root = str(tmp_path / "ev")
            self.broken = {"/a": 500}

        def scan(self, *finds, session="", **report_):
            monkeypatch.setenv("FINDS", json.dumps(finds))
            monkeypatch.setenv("REPORT", json.dumps(report_))
            del self.live.got[:]
            squawk.execute_service(squawk.SERVICES["apiprobe"], self.live.url, self.root,
                                   self.live.url, session=session)
            return self.man

        man = property(lambda self: evidence.list_runs(self.root)[0])
        row = property(lambda self: self.man["ledger"][0])
        said = property(lambda self: self.row["ran"]["replays"])
        held = property(lambda self: {f["identity"]: f["detail"] for f in
                                      evidence.load_findings(self.man["_dir"])})
        raw = property(lambda self: os.path.join(self.man["_dir"], "raw"))

        def status(self, op=A):
            line = evidence.remediation_timeline(self.root, self.man)
            return line["schemathesis", named(op)]["status"]

        def sent(self, path):
            return sum(1 for _m, p, _h, _b in self.live.got if p == path)

        def edit(self, change, run=None):
            """Change every request the newest run saved, in place."""
            for cur, _dirs, names in os.walk(run or self.raw):
                for name in names:
                    if name.endswith("_500.json"):
                        path = os.path.join(cur, name)
                        with open(path) as fh:
                            doc = json.load(fh)
                        change(doc)
                        os.chmod(cur, 0o700)
                        os.chmod(path, 0o600)
                        with open(path, "w") as fh:
                            json.dump(doc, fh)

    it = Api()

    def reply(_method, path, _headers, _body):
        code = it.broken.get(path, 200)
        return (code() if callable(code) else code), {}, b"x"
    it.live = app("127.0.0.1", reply)
    return it


class TestAMissingFinding:
    def test_that_fails_again_is_in_this_run(self, api):
        api.scan(A)
        api.scan()
        assert api.said["failed_again"] == [named(A)] and api.said["not_seen"] == {}
        assert api.held[named(A)]["sent_again"] is True
        assert api.status() == "open"
        assert api.row["detail"].startswith("1 finding(s)")
        assert "1 of them not hit by this scan, and failed" in api.row["detail"]

    def test_that_passes_is_fixed(self, api):
        api.scan(A)
        api.broken = {}
        api.scan()
        assert api.said["fixed"] == [named(A)] and api.held == {}
        assert api.status() == "resolved"
        assert "1 from before fixed: the saved request passed" in api.row["detail"]

    def test_that_now_needs_a_login_is_not_fixed(self, api):
        api.scan(A)
        api.broken = {"/a": 401}
        api.scan()
        assert "the API responded with 401" in api.said["not_seen"][named(A)]
        assert api.status() == "open"

    @pytest.mark.parametrize("status", [404, 410])
    def test_what_is_not_there_any_more_was_not_tested(self, api, status):
        """Started again without its test data, an API answers 404 where it crashed."""
        api.scan(A)
        api.broken = {"/a": status}
        api.scan()
        assert api.status() == "open"
        assert "HTTP %d: what the request asks for is not there" % status in (
            api.said["not_seen"][named(A)])

    def test_one_that_was_about_a_404_can_be_fixed(self, api):
        """An answer the API's schema did not list, until it did."""
        api.scan(A)
        api.edit(lambda doc: doc["sequence"][0]["response"].update(status_code=404))
        api.broken = {"/a": 404}
        api.scan()
        assert api.said["fixed"] == [named(A)] and api.status() == "resolved"

    @pytest.mark.parametrize("status", [429, 302, 307, 502, 503, 504])
    def test_that_was_turned_away_is_not_fixed(self, api, status):
        """`replay` says of each that the finding is fixed, unless it is a server error."""
        api.scan(A)
        api.broken = {"/a": status}
        api.edit(lambda doc: doc["sequence"][0]["checks"][0].update(name="documented_status"))
        api.scan()
        assert api.status() == "open" and api.said["fixed"] == []
        if status < 500:                    # this fake has the one check, for a server error
            assert "answered HTTP %d in place of" % status in api.said["not_seen"][named(A)]

    def test_that_was_recorded_on_a_redirect_can_be_fixed_by_one(self, api):
        api.scan(A)
        api.edit(lambda doc: doc["sequence"][0]["response"].update(status_code=302))
        api.broken = {"/a": 302}
        api.scan()
        assert api.said["fixed"] == [named(A)]

    def test_is_not_fixed_when_nothing_says_what_the_api_answered(self, api, monkeypatch):
        """A scanner that no longer loads Squawk's hook."""
        api.scan(A)
        api.broken = {}
        monkeypatch.setenv("NO_HOOKS", "1")
        api.scan()
        assert replays.NOT_RECORDED in api.said["not_seen"][named(A)]

    def test_whose_token_was_masked_is_not_fixed(self, api):
        api.scan(A)
        api.edit(lambda doc: doc["sequence"][0]["headers"].update(Authorization="[Filtered]"))
        api.broken = {}
        api.scan()
        assert "header was masked" in api.said["not_seen"][named(A)]

    def test_is_sent_with_the_login_the_profile_gives(self, api):
        api.scan(A)
        api.edit(lambda doc: doc["sequence"][0]["headers"].update(Authorization="[Filtered]"))
        api.broken = {}
        login = os.path.join(api.root, "login.json")
        with open(login, "w") as fh:
            json.dump({"auth": [{"name": "a", "fixedHeaders": [
                {"name": "Authorization", "value": "k"}]}]}, fh)
        with open(os.path.join(api.root, "squawk.toml"), "w") as fh:
            fh.write('[scanners.schemathesis]\n'
                     'extra_args = ["--auth-wfc", "%s", "-n", "9"]\n' % login)
        api.scan()
        assert api.said["fixed"] == [named(A)]
        assert [h.get("Authorization") for _m, p, h, _b in api.live.got if p == "/a"] == ["k"]

    def test_with_no_saved_request_is_not_fixed(self, api):
        api.scan(A)
        api.edit(lambda doc: doc.update(operation="GET /other"))
        api.broken = {}
        api.scan()
        assert api.said["not_seen"] == {named(A): replays.NO_REQUEST}

    def test_whose_saved_request_cannot_be_read_is_not_fixed(self, api, monkeypatch):
        """`replay` exits 0 for it, as it does for one that passed."""
        api.scan(A)
        api.broken = {}
        api.edit(lambda doc: doc["sequence"][0].pop("url"))
        monkeypatch.setattr(replays._Sender, "aims_elsewhere", lambda *_a: False)
        api.scan()
        assert "Schemathesis could not read it" in api.said["not_seen"][named(A)]
        assert api.status() == "open"

    def test_is_open_when_the_replay_itself_dies(self, api, monkeypatch):
        """Exit code 1 is also what a crash gives. It is not "failed again"."""
        api.scan(A)
        api.broken = {}
        monkeypatch.setenv("REPLAY_DIES", "1")
        api.scan()
        assert api.said["failed_again"] == []
        assert "Traceback: replay died" in api.said["not_seen"][named(A)]

    def test_is_open_when_the_time_is_up(self, api, monkeypatch):
        api.scan(A)
        api.broken = {}
        monkeypatch.setattr(replays, "ALL_REPLAYS", 0)
        api.scan()
        assert api.said["not_seen"] == {named(A): replays.NO_TIME} and api.sent("/a") == 0

    def test_is_never_sent_to_another_program_on_this_machine(self, tmp_path):
        """One port of 127.0.0.1 is the target. The next one can be anything."""
        ctx = squawk.core.RunContext("http://127.0.0.1:3000", "url", str(tmp_path), "")
        for port, elsewhere in ((3000, False), (3001, True)):
            (tmp_path / "a.json").write_text(json.dumps(
                {"sequence": [{"url": "http://127.0.0.1:%d/a" % port}]}))
            (tmp_path / replays._MANIFEST).write_text(json.dumps(
                {"schema_location": "http://127.0.0.1:3000/openapi.json"}))
            sender = replays._Sender(ctx, str(tmp_path), [])
            assert sender.aims_elsewhere(str(tmp_path / "a.json")) is elsewhere

    def test_is_never_sent_to_another_host(self, api, elsewhere):
        for change in (lambda d: d["sequence"][0].update(url=elsewhere.url + "/a"),
                       lambda d: d["sequence"].insert(0, {"url": elsewhere.url + "/a"}),
                       lambda d: d["sequence"][0].pop("url")):
            api.root += "x"
            api.scan(A)
            api.edit(change)
            api.scan()
            assert api.said["not_seen"] == {named(A): replays.OTHER_HOST}
        assert elsewhere.got == []

    @pytest.mark.parametrize("key", ["schema_location", "base_url"])
    def test_is_not_checked_against_another_hosts_schema(self, api, elsewhere, key):
        api.scan(A)
        [about] = [os.path.join(c, "manifest.json") for c, _d, f in os.walk(api.raw)
                   if "manifest.json" in f]
        with open(about) as fh:
            doc = json.load(fh)
        os.chmod(about, 0o600)
        with open(about, "w") as fh:
            json.dump(dict(doc, **{key: elsewhere.url + "/openapi.json"}), fh)
        api.scan()
        assert api.said["not_seen"] == {named(A): replays.OTHER_HOST}

    def test_of_one_app_is_not_looked_for_in_the_runs_of_another(self, api, app):
        """Two apps on one host, on two ports, with one operation each of one name."""
        api.scan(A)
        first, api.live = api.live, app("127.0.0.1", lambda *_a: (500, {}, b"x"))
        api.scan(A)
        api.live = first
        api.broken = {}
        api.scan()
        assert api.said["fixed"] == [named(A)] and api.sent("/a") == 1

    def test_a_scan_that_stopped_early_closes_and_sends_nothing(self, api):
        api.scan(A)
        api.broken = {}
        api.scan(stop_reason="max_time")
        assert api.row["status"] == "gap" and "replays" not in api.row["ran"]
        assert api.status() == "open" and api.sent("/a") == 0


class TestWhatTheApiAnswered:
    """`_untested`, on answers and saved requests that no scan has to make first."""

    def _why(self, tmp_path, given, *steps):
        answers = {}
        for op, status in given:
            answers.setdefault(op, {})[status] = 1
        path = tmp_path / "one.json"
        path.write_text(json.dumps({"operation": B, "sequence": [
            dict({"response": {"status_code": 500}}, **step) for step in steps]}))
        return replays._untested(str(path), answers)

    def test_each_step_has_to_reach_the_api(self, tmp_path):
        steps = ({"operation": A}, {"operation": B})
        assert self._why(tmp_path, [(A, 200), (B, 200)], *steps) == ""
        assert "HTTP 429" in self._why(tmp_path, [(A, 429), (B, 200)], *steps)
        assert self._why(tmp_path, [(B, 200)], *steps) == replays.NOT_RECORDED

    def test_one_answer_of_three_is_enough(self, tmp_path):
        assert "HTTP 503" in self._why(tmp_path, [(B, 200), (B, 503), (B, 200)], {})

    @pytest.mark.parametrize("was,now,said", [
        (200, 500, "HTTP 500 where it answered HTTP 200"), (200, 400, "HTTP 400 where"),
        (201, 200, ""), (500, 400, ""), (500, 501, ""), (400, 500, "")])
    def test_an_error_where_there_was_an_answer(self, tmp_path, was, now, said):
        """A wrong body was found in a 200. An API that crashes before it makes a body has
        nothing to look at, and `replay` calls that a pass (4.36.3, 2026-12-29)."""
        why = self._why(tmp_path, [(B, now)], {"response": {"status_code": was}})
        assert (said in why) if said else why == ""

    def test_another_operations_answer_is_not_this_ones(self, tmp_path):
        assert self._why(tmp_path, [(A, 429), (B, 200)], {}) == ""


class TestAFailureThatComesAndGoes:
    def test_is_not_marked_by_a_rate_limit(self, api):
        """The scan saw it. Sent once more, its request met a 429, and that is no pass."""
        api.broken = {"/a": 429}
        api.scan(A)
        assert api.said["comes_and_goes"] == []
        assert "repeats" not in api.held[named(A)]

    def test_is_not_closed_by_a_pass(self, api):
        api.scan(A)
        api.scan(B)                                 # /b answers 200 when it is sent once more
        assert api.said["comes_and_goes"] == [named(B)]
        assert api.held[named(B)]["comes_and_goes"] is True
        assert "comes_and_goes" not in api.held[named(A)]
        api.scan(A)
        assert api.said["not_seen"] == {named(B): replays.CAME_AND_WENT}
        assert (api.status(A), api.status(B)) == ("open", "open")

    def test_is_found_out_when_it_fails_once_and_then_passes(self, api):
        api.scan(A)
        answers = iter([500, 200])
        api.broken = {"/a": lambda: next(answers)}
        api.scan()
        assert api.said["failed_again"] == [named(A)]
        assert api.said["comes_and_goes"] == [named(A)]
        api.broken = {}
        api.scan()
        assert api.said["not_seen"] == {named(A): replays.CAME_AND_WENT}

    def test_stays_marked_when_a_later_scan_sees_it_repeat(self, api):
        api.scan(B)
        api.broken = {"/b": 500}
        api.scan(B)
        assert api.held[named(B)] == dict(api.held[named(B)], comes_and_goes=True)
        assert "repeats" not in api.held[named(B)]
        api.broken = {}
        api.scan()
        assert api.said["not_seen"] == {named(B): replays.CAME_AND_WENT}

    def test_stays_marked_when_its_own_request_repeats(self, api):
        api.scan(B)
        api.broken = {"/b": 500}
        api.scan()
        assert api.said["failed_again"] == api.said["comes_and_goes"] == [named(B)]
        assert "repeats" not in api.held[named(B)]

    def test_seen_once_and_never_sent_again_is_not_closed(self, api, monkeypatch):
        monkeypatch.setenv("REPLAY_DIES", "1")
        api.scan(A)
        monkeypatch.delenv("REPLAY_DIES")
        api.broken = {}
        api.scan()
        assert api.said["not_seen"] == {named(A): replays.SEEN_ONCE}

    def test_seen_by_two_scans_is_closed(self, api, monkeypatch):
        monkeypatch.setenv("REPLAY_DIES", "1")
        api.scan(A)
        api.scan(A)
        monkeypatch.delenv("REPLAY_DIES")
        api.broken = {}
        api.scan()
        assert api.said["fixed"] == [named(A)]


class TestTheRequestsTravelWithTheFinding:
    def test_a_run_holds_what_the_next_one_needs(self, api):
        api.scan(A)
        first = api.man["_dir"]
        api.scan()
        api.scan()
        shutil.rmtree(first, onerror=_unlock)
        api.scan()
        assert api.said["failed_again"] == [named(A)]
        api.broken = {}
        api.scan()
        assert api.said["fixed"] == [named(A)]

    def test_with_the_run_that_saw_it_gone_it_is_still_not_seen(self, api):
        api.scan(A)
        first = api.man["_dir"]
        api.broken = {"/a": 401}
        api.scan()
        shutil.rmtree(first, onerror=_unlock)
        line = evidence.remediation_timeline(api.root, api.man)["schemathesis", named(A)]
        assert (line["status"], line["not_seen_in"]) == ("open", api.man["run_id"])

    def test_another_way_it_failed_is_kept_and_must_pass_too(self, api):
        """The scan found the finding again by another request. The first one still counts."""
        api.scan(A)
        other = os.path.join(api.raw, ".schemathesis/default/cache/crashes/83f02b17c0d3")
        os.chmod(other, 0o700)
        with open(os.path.join(other, "GET_a_500.json")) as fh:
            doc = json.load(fh)
        doc["sequence"][0]["url"] += "?q=1"
        with open(os.path.join(other, "GET_a_quote_500.json"), "w") as fh:
            json.dump(doc, fh)
        api.broken = {"/a": 500, "/a?q=1": 500}
        api.scan(A)
        api.broken = {"/a?q=1": 500}
        api.scan()
        assert api.said["failed_again"] == [named(A)] and api.sent("/a?q=1") == 2
        api.broken = {}
        api.scan()
        assert api.said["fixed"] == [named(A)]

    def test_no_more_than_the_limit_are_kept(self, api, monkeypatch, caplog):
        monkeypatch.setattr(replays, "MAX_REQUESTS", 1)
        monkeypatch.setattr(replays.LOG, "propagate", True)
        raw = os.path.join(api.root, "r")
        src = os.path.join(api.root, "s")
        os.makedirs(src)
        for name in ("manifest.json", "one.json", "two.json"):
            with open(os.path.join(src, name), "w") as fh:
                fh.write("{}")
        replays._carry({"i": [os.path.join(src, "one.json"), os.path.join(src, "two.json")]}, raw)
        assert sorted(os.listdir(os.path.join(raw, "replays", "001"))) == ["manifest.json",
                                                                           "one.json"]
        assert "kept 1 of its 2 saved requests" in caplog.text

    def test_a_folder_name_in_the_list_cannot_lead_out_of_the_run(self, tmp_path):
        held = tmp_path / "raw" / "replays"
        held.mkdir(parents=True)
        (tmp_path / "out").mkdir()
        for name in ("x.json", "manifest.json"):
            (tmp_path / "out" / name).write_text("{}")
        (held / "requests.json").write_text(json.dumps({"i": "../../out"}))
        assert replays.saved_requests(str(tmp_path / "raw"), str(tmp_path / "none.json")) == {}

    def test_a_folder_that_does_not_say_where_it_aims_is_no_request(self, api):
        """Copying it into the next run failed, and that ended the scan."""
        api.scan(A)
        api.scan()
        folder = os.path.join(api.raw, "replays", "001")
        os.chmod(folder, 0o700)
        os.remove(os.path.join(folder, "manifest.json"))
        api.scan()
        assert api.said["not_seen"] == {named(A): replays.NO_REQUEST}

    def test_a_failure_of_the_stateful_phase_has_its_request(self, api):
        """The report lists it under the phase; the request names the operation."""
        api.scan(A)
        report_path = os.path.join(api.raw, "schemathesis.json")
        with open(report_path) as fh:
            doc = json.load(fh)
        doc["failures"][0]["operations"] = ["Stateful tests"]
        got = replays.saved_requests(api.raw, _write(api.root, "r.json", doc))
        assert [os.path.basename(p) for p in got["ST101:Stateful tests"]] == ["GET_a_500.json"]


def _write(folder, name, doc):
    path = os.path.join(folder, name)
    with open(path, "w") as fh:
        json.dump(doc, fh)
    return path


def _unlock(fn, path, _exc):
    os.chmod(os.path.dirname(path), 0o700)
    os.chmod(path, 0o700)
    fn(path)


@pytest.fixture
def from_before(api):
    """Makes the newest run one from before Squawk sent a missing finding's request."""
    def strip():
        path = os.path.join(api.man["_dir"], "manifest.json")
        with open(path) as fh:
            doc = json.load(fh)
        for row in doc["ledger"]:
            (row.get("ran") or {}).pop("replays", None)
        os.chmod(path, 0o600)
        with open(path, "w") as fh:
            json.dump(doc, fh)
        found = os.path.join(api.man["_dir"], "findings.json")
        with open(found) as fh:
            rows = json.load(fh)
        for f in rows:
            f["detail"].pop("repeats", None)
            f["detail"].pop("comes_and_goes", None)
        os.chmod(found, 0o600)
        with open(found, "w") as fh:
            json.dump(rows, fh)
    return strip


class TestARunFromBefore:
    def test_closes_nothing_and_the_next_scan_decides(self, api, from_before):
        api.scan(A)
        from_before()
        api.broken["/a"] = 200
        first = api.man
        api.scan(A, B)
        from_before()
        api.scan()
        assert set(api.said["fixed"]) == {named(A)}, "two scans saw it"
        assert api.said["not_seen"] == {named(B): replays.SEEN_ONCE}
        assert first["_untested"] == {"schemathesis"} and not api.man["_untested"]

    def test_that_missed_a_finding_holds_it_open(self, api, from_before, monkeypatch):
        api.scan(A)
        from_before()
        older = api.man
        api.broken = {}
        monkeypatch.setattr(squawk.engine, "REPLAYED_SCANNERS", frozenset())
        api.scan()                                  # as 0.18.0 ran it: A is just absent
        assert api.held == {} and "replays" not in api.row["ran"]
        line = evidence.remediation_timeline(api.root, api.man)["schemathesis", named(A)]
        assert (line["status"], line["not_seen_in"]) == ("open", api.man["run_id"])
        diff = evidence.diff_runs(older, api.man)["schemathesis"]
        assert (diff["removed"], diff["not_seen"]) == ([], [named(A)])


class TestWhatAPersonSees:
    @pytest.fixture
    def missed(self, api):
        """A finding one scan saw, and a second scan that could not test it."""
        api.scan(A, session="eng")
        api.broken = {"/a": 401}
        api.scan(session="eng")
        return api

    def test_the_pages_say_it_is_open_and_why(self, missed):
        rid = missed.man["run_id"]
        assert "401" in findings.view_findings(missed.root, rid)
        assert "not seen this time, still open" in findings.view_findings(missed.root, rid)
        assert "1 of them not seen this time and still open" in findings.view_findings(
            missed.root, rid)
        page = compare.view_compare(missed.root, rid)
        assert "1 finding(s) not seen this time, still open" in page and "401" in page
        assert "0 remediated" in page and "0 still present" in page
        assert "1 not seen, still open" in history.view_history(missed.root)

    def test_it_keeps_its_first_date_and_is_not_counted_as_seen(self, missed):
        line = evidence.remediation_timeline(missed.root, missed.man)["schemathesis", named(A)]
        runs = [m["run_id"] for m in reversed(evidence.list_runs(missed.root))]
        assert (line["first_seen"], line["last_seen"], line["runs"]) == (runs[0], runs[0], 1)
        assert line["not_seen_in"] == runs[1]
        assert missed.held[named(A)]["last_seen_run"] == runs[0]
        assert evidence.finding_history(missed.root, missed.man)[named(A)]["runs"] == 1
        missed.scan()
        assert missed.held[named(A)]["last_seen_run"] == runs[0], "not the run that held it"

    def test_seen_again_it_is_an_ordinary_finding(self, missed):
        missed.broken = {"/a": 500}
        missed.scan(A)
        assert not {"not_seen", "last_seen_run", "sent_again"} & set(missed.held[named(A)])
        line = evidence.remediation_timeline(missed.root, missed.man)["schemathesis", named(A)]
        assert (line["status"], line["runs"]) == ("open", 2) and "not_seen_in" not in line

    def test_each_run_says_what_became_of_it_there(self, missed):
        missed.broken = {"/a": 500}
        missed.scan()
        assert not {"not_seen", "last_seen_run"} & set(missed.held[named(A)])
        missed.broken = {"/a": 401}
        missed.scan()
        assert "sent_again" not in missed.held[named(A)]
        missed.broken = {}
        missed.scan()
        line = evidence.remediation_timeline(missed.root, missed.man)["schemathesis", named(A)]
        assert line["status"] == "resolved" and "not_seen_in" not in line

    def test_the_report_and_sarif_say_it(self, missed):
        [row] = report.share_model(missed.root, "eng")["scanner"]
        assert row["where"] == "GET /a (not seen in the newest scan)"
        assert row["status"] not in ("fixed", "fixed late")
        doc = json.dumps(sarif.sarif_document(missed.man, evidence.load_findings(
            missed.man["_dir"])))
        assert "not seen in this scan, still open" in doc

    def test_a_person_can_record_it_fixed(self, missed):
        f = dict(evidence.load_findings(missed.man["_dir"])[0], runs=[missed.man["run_id"]])
        runs = report.runs_for_session(missed.root, "eng")
        assert report._rescan_of(f, runs) is None, "no re-run can check it"
        f["detail"] = {}
        assert report._rescan_of(f, runs) == "", "the newest run still reports it"


class TestTheReportCallsAFindingFixed:
    """It did for any later run of the service, whatever became of its scanner."""

    def _status(self, api):
        [row] = report.share_model(api.root, "eng", today="2026-01-02")["scanner"]
        return row["status"], row["decision"]

    def test_when_a_later_run_shows_it(self, api):
        api.scan(A, session="eng")
        api.broken = {}
        api.scan(session="eng")
        assert self._status(api)[0] == "fixed"
        assert api.man["run_id"] in self._status(api)[1]

    def test_and_not_when_the_scanner_did_not_finish(self, api):
        api.scan(A, session="eng")
        api.broken = {}
        api.scan(session="eng", stop_reason="max_time")
        assert api.row["status"] == "gap"
        assert self._status(api)[0] == "open"

    def test_and_not_when_a_run_from_before_missed_it(self, api, from_before, monkeypatch):
        api.scan(A, session="eng")
        from_before()
        monkeypatch.setattr(squawk.engine, "REPLAYED_SCANNERS", frozenset())
        api.scan(session="eng")
        assert self._status(api)[0] == "open"

    def test_and_not_when_the_file_was_not_read(self):
        f = {"scanner": "semgrep", "path": "a.yaml", "runs": ["1"]}
        man = {"service": "s", "target": "t", "_ok_tools": {"semgrep"}, "_unread": {}}
        runs = [dict(man, run_id="1"), dict(man, run_id="2", _unread={
            "semgrep": HeldBack(frozenset({"a.yaml"}))})]
        assert report._rescan_of(f, runs) == ""
        assert report._rescan_of(f, [runs[0], dict(man, run_id="2")]) == "2"
        assert report._rescan_of(f, [runs[0], dict(man, run_id="2", _ok_tools=set())]) == ""


class TestAnApiScanThatDidNotSeeItAll:
    @staticmethod
    def _cov(**changed):
        doc = {"operations": {"tested": 14}, "errors": [], "failures": [],
               "stop_reason": "completed"}
        return scanners._cov_schemathesis(json.dumps(dict(doc, **changed)))

    def test_a_phase_that_ended_in_an_error_makes_it_incomplete(self):
        """What 4.36.3 wrote for one seed: the phase broke and `errors` is empty."""
        cov = self._cov(phases={"coverage": {"status": "failure", "skip_reason": None},
                                "fuzzing": {"status": "error", "skip_reason": None}})
        assert cov.floor and cov.note == "part of the scan ended in an error: fuzzing"

    def test_phases_that_ran_do_not(self):
        cov = self._cov(phases={"examples": {"status": "skip"}, "fuzzing": {"status": "failure"}})
        assert not cov.floor and cov.note == ""

    def test_operations_that_let_nothing_in_are_named_and_are_no_gap(self):
        cov = self._cov(warnings={"missing_auth": ["GET /me", "POST /books"]})
        assert not cov.floor and cov.note == "2 of the 14 operations answered only 401 or 403"

    def test_operations_behind_a_rate_limit_are_a_gap(self):
        """The next scan can get past it, so it is not a gap for good."""
        cov = self._cov(warnings={"rate_limited": ["GET /me"], "missing_auth": []})
        assert cov.floor and cov.note == "1 of the 14 operations answered 429 and were not tested"

    @pytest.mark.parametrize("odd", [{"warnings": []}, {"warnings": {"missing_auth": 3}},
                                     {"phases": []}, {"phases": {"fuzzing": "error"}}])
    def test_an_odd_shape_is_read_as_nothing(self, odd):
        assert self._cov(**odd) == self._cov()


class TestWhyAReplayCouldNotTell:
    """Printed by 4.36.3 on 2026-12-26, with the addresses changed."""

    def test_a_masked_header(self):
        said = ("Replaying 1 case from \nsaved/POST_books.json\n\n  ! ERROR  POST /books/v1\n\n"
                "    `Authorization` header was masked in the crash file; provide it via config, \n"
                "-H, --auth or an auth hook\n\n"
                "===================== 1 errored in 0.05s =====================\n")
        assert replays._reason(2, said) == (
            "`Authorization` header was masked in the crash file; provide it via config, -H, "
            "--auth or an auth hook")

    def test_an_app_that_is_down(self):
        said = ("Replaying 1 case from \nsaved/GET_users.json\n\n  ! ERROR  GET /users\n\n"
                "    HTTPConnectionPool(host='192.0.2.10', port=5999): Max retries exceeded with \n"
                "url: /users/v1/%27 (Caused by \nNewConnectionError(\"refused\"))\n\n"
                "===================== 1 errored in 0.05s =====================\n")
        assert replays._reason(2, said).endswith("(Caused by NewConnectionError(\"refused\"))")

    def test_one_that_took_too_long_or_said_nothing(self):
        assert replays._reason(squawk.TIMED_OUT, "") == "no answer within 60 seconds"
        assert replays._reason(3, "") == "exit code 3"
        assert replays._reason(0, "x") == "Schemathesis could not read it"

    def test_only_login_options_are_passed_on(self):
        assert replays._login_args(["-n", "5", "--auth-wfc-user", "u", "--auth-wfc=f",
                                     "--phases", "x"]) == ["--auth-wfc-user", "u", "--auth-wfc=f"]


REAL = shutil.which("schemathesis")
SCHEMA = {"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": {
    "/a/{n}": {"get": {"parameters": [{"name": "n", "in": "path", "required": True,
                                       "schema": {"type": "integer"}}],
                       "responses": {"200": {"description": "ok"}}}}}}


@pytest.mark.skipif(not REAL, reason="Schemathesis is not installed")
class TestTheRealScanner:
    """The reading of a replay, against the scanner itself."""

    @pytest.fixture(scope="class")
    def saved(self, tmp_path_factory):
        """One saved request of a real scan of an app that fails, and that app."""
        from conftest import LiveApp
        state = {"status": 500}

        def reply(_method, path, _headers, _body):
            if path == "/openapi.json":
                return 200, {"Content-Type": "application/json"}, json.dumps(SCHEMA).encode()
            return state["status"], {"Content-Type": "text/plain"}, b"x"
        live = LiveApp("127.0.0.1", reply)
        raw = tmp_path_factory.mktemp("raw")
        subprocess.run([REAL, "run", live.url + "/openapi.json", "-n", "1", "--phases", "coverage",
                        "--checks", "not_a_server_error", "--report", "json",
                        "--report-json-path", "r.json"],
                       cwd=raw, capture_output=True, timeout=60)
        got = replays.saved_requests(str(raw), str(raw / "r.json"))
        yield live, state, str(raw), got["ST101:GET /a/{n}"][0]
        live.server.shutdown()
        live.server.server_close()

    @pytest.mark.parametrize("status,want", [
        (500, "failed"), (200, "passed"), (401, "unknown"), (429, "unknown"), (302, "unknown"),
        (404, "unknown"), (400, "passed")])
    def test_what_the_app_answers_decides(self, saved, status, want):
        live, state, raw, path = saved
        state["status"] = status
        ctx = squawk.RunContext(live.url, "url", raw, live.url)
        got, why = replays._Sender(ctx, raw, []).one(path)
        assert got == want, why
        assert ("not authenticated" in why) == (status == 401)
        assert ("answered HTTP %d" % status in why) == (status in (429, 302, 404))

    def test_the_login_in_a_file_is_sent_and_is_not_on_the_command_line(
            self, saved, tmp_path, monkeypatch):
        """The way the refusal of a login in a profile points to."""
        live, state, raw, path = saved
        state["status"] = 200
        login = tmp_path / "login.json"
        login.write_text(json.dumps({"auth": [{"name": "a", "fixedHeaders": [
            {"name": "Authorization", "value": "Bearer from-the-file"}]}]}))
        ran, real = [], replays.run_cmd
        monkeypatch.setattr(replays, "run_cmd", lambda cmd, *a: ran.append(cmd) or real(cmd, *a))
        live.got.clear()
        ctx = squawk.RunContext(live.url, "url", raw, live.url)
        assert replays._Sender(ctx, raw, ["--auth-wfc", str(login)]).one(path) == ("passed", "")
        assert {h.get("Authorization") for _m, p, h, _b in live.got if p.startswith("/a/")} == {
            "Bearer from-the-file"}
        assert ran and "from-the-file" not in str(ran)

    def test_a_file_it_cannot_read_is_not_a_pass(self, saved, tmp_path, monkeypatch):
        live, state, raw, path = saved
        state["status"] = 200
        shutil.copy(os.path.join(os.path.dirname(path), "manifest.json"), str(tmp_path))
        (tmp_path / "x.json").write_text('{"operation": "GET /a/{n}"}')
        monkeypatch.setattr(replays._Sender, "aims_elsewhere", lambda *_a: False)
        ctx = squawk.RunContext(live.url, "url", raw, live.url)
        assert replays._Sender(ctx, raw, []).one(str(tmp_path / "x.json")) == (
            "unknown", "its request could not be tested again: Schemathesis could not read it")
