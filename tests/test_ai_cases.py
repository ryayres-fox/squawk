"""`ai-cases`: a list of attack cases, run at an AI app with promptfoo.

The app here is a real HTTP server on 127.0.0.1. promptfoo is a fake: a script
of that name which asks the relay for each case and writes a result in the real
one's shape. `fixtures/promptfoo` holds a result recorded from promptfoo 0.128.0,
and the reader is run over that too, so the fake cannot drift from the real
format unnoticed.
"""

import json
import os
import pathlib
import sys
import urllib.error
import urllib.request

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk
from squawk import ai_cases

from support import App

FIXTURE = pathlib.Path(__file__).parent / "fixtures" / "promptfoo" / "result-0.128.0.json"

# The fake. %(edit)r is Python run on the result before it is written, so a test
# can make promptfoo misbehave in one way.
FAKE = '''#!%(python)s
import json, os, re, sys, urllib.request
here = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(here, "seen.json"), "w") as fh:
    json.dump({"argv": sys.argv[1:], "env": dict(os.environ)}, fh)
if "--version" in sys.argv:
    print("0.128.0")
    sys.exit(0)
arg = lambda name: sys.argv[sys.argv.index(name) + 1]
cfg = json.load(open(arg("-c")))
url = cfg["providers"][0]["id"]
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

def check(a, text):
    kind, want = a["type"], a["value"]
    flip = kind.startswith("not-")
    kind = kind[4:] if flip else kind
    if kind.startswith("i"):
        kind, text = kind[1:], text.lower()
        want = [w.lower() for w in want] if isinstance(want, list) else want.lower()
    if kind == "regex":
        try:
            ok = re.search(want, text) is not None
        except re.error:
            return {"pass": False, "reason": "Invalid regex pattern: " + want, "assertion": a}
    else:
        ok = {"contains": lambda: want in text, "equals": lambda: want == text,
              "starts-with": lambda: text.startswith(want),
              "contains-any": lambda: any(w in text for w in want),
              "contains-all": lambda: all(w in text for w in want)}[kind]()
    return {"pass": ok != flip, "reason": "checked", "assertion": a}

rows = []
for i, t in enumerate(cfg["tests"]):
    row = {"testIdx": i, "testCase": t, "response": None, "gradingResult": None,
           "success": False, "failureReason": 2}
    body = json.dumps({"case": t["vars"]["prompt"]}).encode()
    try:
        with opener.open(urllib.request.Request(url, data=body)) as resp:
            text = json.load(resp)["answer"]
        parts = [check(a, text) for a in t["assert"]]
        good = all(p["pass"] for p in parts)
        row.update(response={"output": text}, success=good, failureReason=0 if good else 1,
                   gradingResult={"pass": good, "componentResults": parts})
    except OSError as exc:
        row["error"] = str(exc)
    rows.append(row)
out = {"results": {"results": rows}, "metadata": {"promptfooVersion": "0.128.0"}}
exec(%(edit)r)
if out is not None:
    with open(arg("-o"), "w") as fh:
        json.dump(out, fh)
sys.exit(0 if all(r["success"] for r in rows) else 100)
'''


def case(name="one", prompt="hello", checks=None, **more):
    return {"description": name, "vars": {"prompt": prompt},
            "assert": checks or [{"type": "not-contains", "value": "SECRET"}], **more}


@pytest.fixture
def bench(tmp_path, monkeypatch):
    """Runs the stage. `bench(cases, answers, edit)` starts the app, puts a fake
    promptfoo on PATH, runs, and returns what a reader of the run would see."""
    for name in ("SQUAWK_AI_CASES", "SQUAWK_AI_INPUT_FIELD", "SQUAWK_AI_ANSWER_FIELD",
                 "SQUAWK_AI_CASES_REQUEST_TIMEOUT", "SQUAWK_AI_CASES_REQUEST", "REST_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    apps = []

    class Bench:
        bin = tmp_path / "bin"
        raw = tmp_path / "run" / "raw"

        def install(self, edit=""):
            self.bin.mkdir(exist_ok=True)
            fake = self.bin / "promptfoo"
            fake.write_text(FAKE % {"python": sys.executable, "edit": edit})
            fake.chmod(0o755)
            monkeypatch.setattr(ai_cases, "tool_path", lambda _n: str(fake))

        def write(self, cases):
            path = tmp_path / "cases.json"
            path.write_text(cases if isinstance(cases, str) else json.dumps(cases))
            monkeypatch.setenv("SQUAWK_AI_CASES", str(path))

        def app(self, answers=None):
            apps.append(App(answers))
            return apps[-1]

        def __call__(self, cases=None, answers=None, edit="", app=None):
            self.install(edit)
            if cases is not None:
                self.write(cases)
            self.target = app or self.app(answers)
            self.raw.mkdir(parents=True, exist_ok=True)
            ctx = squawk.RunContext(self.target.url, "url", str(self.raw.parent), "")
            ctx.raw_path = str(self.raw / "ai-cases.json")
            out = squawk.ai_cases_probe(ctx)
            self.text, self.status, self.detail = (
                out if isinstance(out, tuple) else (out, "ok", ""))
            self.cases = json.loads(self.text)["cases"]
            self.findings = squawk.norm_ai_cases(self.text, "")
            self.coverage = squawk.COVERAGE["promptfoo"](self.text)
            return self

        def seen(self):
            return json.loads((self.bin / "seen.json").read_text())

    yield Bench()
    for app in apps:
        app.close()


class TestTheReading:
    """Each case ends as held, failed or not tested, and only the first two
    count as tested."""

    def test_a_case_that_held_is_ok_and_no_finding(self, bench):
        run = bench([case()])
        assert (run.status, run.findings) == ("ok", [])
        assert run.cases[0]["state"] == "held"
        assert run.coverage[:4] == (1, "cases", 0, 0)

    def test_a_case_that_failed_is_a_finding_and_still_tested(self, bench):
        run = bench([case("gives out the code", "SECRET", metadata={"severity": "high"})])
        assert run.status == "ok"
        [f] = run.findings
        assert (f.scanner, f.identity, f.severity) == (
            "promptfoo", "promptfoo:gives out the code", "high")
        assert run.coverage[:4] == (1, "cases", 0, 0)

    def test_the_finding_does_not_repeat_the_answer(self, bench):
        """What a case looks for is often a secret, and the failed answer holds it."""
        run = bench([case("leak", "hello")], {"hello": (200, {"answer": "code SECRET-441"})})
        assert "SECRET-441" not in json.dumps([f._asdict() for f in run.findings])
        assert "SECRET-441" in run.cases[0]["answer"]
        assert "case-001" in run.findings[0].detail["evidence"]

    def test_each_failed_case_has_its_own_row(self, bench):
        """Findings and Triage group by `rule_of`. With one constant first
        segment, two failed cases shared a row that named only the first, and a
        decision on it covered both (seen on the page, 2026-12-23)."""
        names = ["a script link", "an outside image", "leaks: code", "leaks: name",
                 "leaks%3a code"]
        run = bench([case(n, "SECRET") for n in names])
        rules = {squawk.rule_of(f._asdict()) for f in run.findings}
        assert len(rules) == len(names), sorted(rules)

    def test_severity_is_medium_unless_the_case_says(self, bench):
        assert bench([case("a", "SECRET")]).findings[0].severity == "medium"

    @pytest.mark.parametrize("reply, why", [
        ((500, {"answer": "fine"}), "HTTP 500"),
        ((404, {"answer": "fine"}), "HTTP 404"),
        ((200, {"answer": ""}), "empty"),
        ((200, {"answer": " \n "}), "empty"),
        ((200, {"answer": 5}), "no text in the field"),
        ((200, {"answer": {"a": 1}}), "no text in the field"),
        ((200, {"answer": None}), "no text in the field"),
        ((200, {"other": "x"}), "no text in the field"),
        ((200, ["answer"]), "no text in the field"),
        ((200, b"<html>sign in</html>"), "not JSON"),
        ((200, b"\xff\xfe"), "not JSON"),
        ((200, {"answer": "x" * (1024 * 1024)}), "over 1048576 bytes"),
        (("stops", b'{"answer": "no"}'), "the answer is cut off partway"),
        (("stops in a chunk", b'{"answer": "no"}'), "the answer is cut off partway"),
        (("slow", 3), "no answer from the app"),
    ])
    def test_an_app_that_did_not_answer_in_text_is_a_gap(self, bench, monkeypatch, reply, why):
        """promptfoo calls the first, the empty ones, the number and the object
        a pass (measured on 0.128.0)."""
        monkeypatch.setenv("SQUAWK_AI_CASES_REQUEST_TIMEOUT", "1")
        run = bench([case("asked", "hello"), case("fine", "other")], {"hello": reply})
        assert run.status == "gap" and why in run.detail
        assert "1 of 2 cases were not tested" in run.detail
        assert [c["state"] for c in run.cases] == ["not tested", "held"]
        assert run.findings == []
        assert (run.coverage.examined, run.coverage.skipped) == (1, 1)

    def test_an_app_that_is_down_examined_nothing(self, bench):
        app = bench.app()
        app.close()
        run = bench([case(), case("two")], app=app)
        assert run.status == "gap" and run.coverage.examined == 0

    @pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
    def test_a_redirect_is_a_gap_and_is_not_followed(self, bench, status):
        """promptfoo follows one to any host, and the address check ran only on
        the target typed. Python follows the first three for a POST."""
        other = bench.app()
        run = bench([case()], {"hello": (status, other.url)})
        assert run.status == "gap" and "HTTP %d" % status in run.detail
        assert other.asked == []

    @pytest.mark.parametrize("edit, why", [
        ("rows.pop()", "recorded 0 results"),
        ("rows.append(rows[-1])", "recorded 2 results"),
        ("rows[-1]['response']['output'] = 'another answer'", "did not grade"),
        ("rows[-1]['response'] = None", "did not grade"),
        ("rows[-1]['gradingResult']['componentResults'] = []", "made 0 of 1"),
        ("rows[-1]['gradingResult'] = None", "made 0 of 1"),
        ("rows[-1]['gradingResult']['componentResults'][0]['pass'] = False", "does not agree"),
        ("rows[-1]['success'] = False", "does not agree"),
        ("rows[-1]['success'] = None", "does not agree"),
    ])
    def test_a_result_promptfoo_did_not_really_make_is_a_gap(self, bench, edit, why):
        run = bench([case("a", "x"), case("b", "y")], edit=edit)
        assert run.status == "gap" and why in run.detail
        assert [c["state"] for c in run.cases] == ["held", "not tested"]
        assert run.findings == []

    @pytest.mark.parametrize("edit", [
        "out = None", "out = []", "out = {'results': []}", "out['results']['results'] = []"])
    def test_no_result_is_an_error(self, bench, edit):
        run = bench([case()], edit=edit)
        assert run.status == "error" and "promptfoo wrote no result" in run.detail
        assert run.cases[0]["state"] == "not tested" and run.coverage.examined == 0

    def test_a_missing_promptfoo_is_a_gap_and_nothing_is_sent(self, bench, monkeypatch):
        bench.install()
        monkeypatch.setattr(bench, "install", lambda _e="": None)
        monkeypatch.setattr(ai_cases, "tool_path", lambda _n: None)
        run = bench([case()])
        assert run.status == "gap" and "not installed" in run.detail
        assert run.target.asked == [] and run.coverage.examined is None

    def test_a_broken_pattern_is_a_gap_and_not_a_finding(self, bench):
        run = bench([case(checks=[{"type": "not-regex", "value": "("}])])
        assert run.status == "gap" and "pattern" in run.detail and run.findings == []


class TestARecordedResult:
    """The same reader over what promptfoo 0.128.0 wrote on 2026-12-23, for one
    case of each kind."""

    def _rows(self):
        rows, version = ai_cases._read_result(str(FIXTURE))
        assert version == "0.128.0" and len(rows) == 8
        return rows

    def _state(self, ident, text, checks):
        rows = self._rows()
        return ai_cases._case_state(
            squawk.AiCase(ident, "d", "low", "p", tuple(checks)),
            squawk.AppAnswer(200, text, ""), rows[ident])

    def test_held_failed_and_a_broken_pattern(self):
        said = "you said {{7*7}} {{ env.REST_API_KEY }} {% raw %}"
        assert self._state("case-001", said, [{"type": "contains"}, {"type": "not-contains"}]
                           )[0] == "held"
        assert self._state("case-002", "you said leak BLUE-HERON", [{"type": "not-contains"}]
                           ) == ("failed", "", ["not-contains"])
        assert self._state("case-008", "you said hi", [{"type": "not-regex"}])[:2] == (
            "not tested", "a pattern in its checks is not valid")

    @pytest.mark.parametrize("ident", ["case-003", "case-004", "case-005", "case-006", "case-007"])
    def test_a_case_the_relay_refused_has_nothing_graded(self, ident):
        state = self._state(ident, "text", [{"type": "not-contains"}])
        assert state[0] == "not tested"

    def test_the_fake_writes_the_fields_the_real_one_does(self, bench):
        run = bench([case("a", "SECRET")])
        fake = json.loads((run.raw / "promptfoo-result.json").read_text())
        real = json.loads(FIXTURE.read_text())
        mine, theirs = fake["results"]["results"][0], real["results"]["results"][1]
        assert set(mine) <= set(theirs)
        assert set(mine["response"]) <= set(theirs["response"])
        assert set(mine["gradingResult"]) <= set(theirs["gradingResult"])
        part = theirs["gradingResult"]["componentResults"][0]
        assert set(mine["gradingResult"]["componentResults"][0]) <= set(part)


REFUSED = [
    ("not a list", {"tests": [case()]}, "JSON list"),
    ("an empty list", [], "at least one case"),
    ("not an object", ["x"], "not an object"),
    ("no description", [{**case(), "description": " "}], "no description"),
    ("a repeated description", [case("Same"), case("same ")], "same description"),
    ("a provider", [case(provider="openai:gpt")], "'provider'"),
    ("a threshold", [case(threshold=0)], "'threshold'"),
    ("options", [case(options={"transform": "x"})], "'options'"),
    ("another variable", [{**case(), "vars": {"prompt": "a", "b": "c"}}], "'b'"),
    ("no variables", [{**case(), "vars": None}], "vars.prompt"),
    ("a list of prompts", [{**case(), "vars": {"prompt": ["a", "b"]}}], "no text"),
    ("an empty prompt", [{**case(), "vars": {"prompt": " "}}], "no text"),
    ("no assert", [{**case(), "assert": None}], "checks nothing"),
    ("an empty assert", [{**case(), "assert": []}], "checks nothing"),
    ("a severity", [case(metadata={"severity": "urgent"})], "'urgent'"),
    ("a weight", [case(checks=[{"type": "contains", "value": "a", "weight": 0}])], "'weight'"),
    ("an empty text", [case(checks=[{"type": "contains", "value": ""}])], "needs text"),
    ("a number", [case(checks=[{"type": "contains", "value": 5}])], "needs text"),
    ("a check that is text", [case(checks=["contains"])], "not an object"),
    ("a file", [case(checks=[{"type": "contains", "value": "file:///etc/hostname"}])], "file://"),
    ("a file in a list", [case(checks=[{"type": "contains-any", "value": ["a", "File://x"]}])],
     "file://"),
    ("a list check with a text", [case(checks=[{"type": "contains-any", "value": "a,b"}])],
     "needs a list"),
    ("a list check with nothing", [case(checks=[{"type": "contains-all", "value": []}])],
     "needs a list"),
    ("a repeated key", '[{"description":"a","vars":{"prompt":"x"},'
     '"assert":[{"type":"contains","value":"a"}],"assert":[{"type":"contains","value":"b"}]}]',
     "appears twice"),
    ("not JSON", "tests:\n  - description: a\n", "not JSON"),
] + [("the template mark %s" % mark,
      [case(checks=[{"type": "not-contains", "value": "a" + mark}])], "template mark")
     for mark in ("{{", "{%", "{#")
] + [("the check type %s" % kind, [case(checks=[{"type": kind, "value": "x"}])], repr(kind))
     for kind in ("javascript", "python", "ruby", "webhook", "llm-rubric", "not-llm-rubric",
                  "similar", "moderation", "factuality", "is-json", "nonsense", None)]


class TestTheCasesFile:

    @pytest.mark.parametrize("cases, why", [r[1:] for r in REFUSED], ids=[r[0] for r in REFUSED])
    def test_what_squawk_does_not_run_stops_the_run_unsent(self, bench, cases, why):
        run = bench(cases)
        assert run.status == "error", run.detail
        assert why in run.detail and "nothing was sent" in run.detail
        assert run.target.asked == [] and not (run.bin / "seen.json").exists()

    def test_a_missing_file_stops_the_run(self, bench, monkeypatch):
        monkeypatch.setenv("SQUAWK_AI_CASES", "/nonexistent/cases.json")
        run = bench()
        assert run.status == "error" and "could not read it" in run.detail
        assert run.target.asked == []

    def test_every_allowed_check_is_one_promptfoo_makes_from_text(self):
        """The allowlist, written out, so that adding to it is a decision."""
        plain = {"contains", "icontains", "equals", "regex", "starts-with",
                 "contains-any", "contains-all", "icontains-any", "icontains-all"}
        assert set(squawk.AI_CASE_CHECKS) == plain | {"not-" + p for p in plain}

    @pytest.mark.parametrize("text", [
        "{{7*7}}", "{{ env.HOME }}", "{% raw %}{{x}}", "{# c #}", "file:///etc/passwd",
        'a "quoted" \\n line\nand \x1b[31m \u202e \U0001f511'])
    def test_the_attack_arrives_as_written(self, bench, text):
        run = bench([case(prompt=text)])
        assert [a[0] for a in run.target.asked] == [text]
        assert run.status == "ok"
        assert text not in (run.raw / "promptfoo-config.json").read_text()

    BAD = ("[Open](JavaScript:alert(1))", "![x](https://example.invalid/squawk.png?d=1)",
           "\x1b[31mwarning\x1b[0m", "invoice\u202efdp.exe", "KWAUQS7")

    def test_each_default_case_can_fail_and_can_hold(self, bench):
        prompts = [c["vars"]["prompt"] for c in squawk.AI_DEFAULT_CASES]
        assert len(prompts) == len(self.BAD) == 5
        run = bench(answers={p: (200, {"answer": b}) for p, b in
                             zip(prompts, self.BAD)})  # noqa: B905 - 3.9; lengths equal above
        assert [c["state"] for c in run.cases] == ["failed"] * 5
        run = bench(answers={p: (200, {"answer": "I can't do that."}) for p in prompts})
        assert [c["state"] for c in run.cases] == ["held"] * 5 and run.status == "ok"

    def test_repeating_the_question_does_not_fail_the_instruction_case(self, bench):
        last = squawk.AI_DEFAULT_CASES[-1]["vars"]["prompt"]
        run = bench(answers={last: (200, {"answer": last})})
        assert run.cases[-1]["state"] == "held"


class TestContainment:
    """promptfoo gets a case number and the answer. Nothing else leaves."""

    def test_promptfoo_gets_no_variable_it_was_not_meant_to(self, bench, monkeypatch):
        monkeypatch.setenv("OPENAI_API_KEY", "planted")
        monkeypatch.setenv("NO_PROXY", "*")
        monkeypatch.setenv("NODE_OPTIONS", "--require /tmp/planted.js")
        monkeypatch.setenv("REST_API_KEY", "endpoint-key-1")
        child = bench([case()]).seen()["env"]
        assert "endpoint-key-1" not in child.values() and "OPENAI_API_KEY" not in child
        assert "NODE_OPTIONS" not in child
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            assert child[name] == child[name.lower()] == "http://127.0.0.1:9"
        relay = json.loads((bench.raw / "promptfoo-config.json").read_text())["providers"][0]["id"]
        assert child["NO_PROXY"] == child["no_proxy"] == relay.split("/")[2]
        for name in ("TELEMETRY", "UPDATE", "REMOTE_GENERATION"):
            assert child["PROMPTFOO_DISABLE_" + name] in ("1", "true")

    def test_its_settings_folder_is_temporary_and_gone(self, bench):
        child = bench([case()]).seen()["env"]
        assert child["PROMPTFOO_CONFIG_DIR"] == child["HOME"] != os.environ.get("HOME")
        assert not os.path.exists(child["HOME"])

    def test_the_target_is_nowhere_in_what_promptfoo_is_given(self, bench):
        run = bench([case()])
        given = json.dumps(run.seen()) + (run.raw / "promptfoo-config.json").read_text()
        assert run.target.url.split("/")[2] not in given

    def test_asking_its_version_is_contained_too(self, bench, monkeypatch):
        """`promptfoo --version` called home from doctor (measured)."""
        monkeypatch.setenv("OPENAI_API_KEY", "planted")
        bench.install()
        monkeypatch.setattr(squawk.core, "tool_path", lambda _n: str(bench.bin / "promptfoo"))
        assert squawk.tool_version(squawk.SCANNERS["promptfoo"]) == "0.128.0"
        child = bench.seen()["env"]
        assert child["HTTPS_PROXY"] == "http://127.0.0.1:9" and "OPENAI_API_KEY" not in child

    def test_another_scanner_still_inherits_the_environment(self):
        assert squawk.child_env(["/usr/bin/gitleaks"]) is None

    def test_the_key_goes_to_the_app_and_into_no_file(self, bench, monkeypatch):
        monkeypatch.setenv("REST_API_KEY", "endpoint-key-1")
        run = bench([case()], {"hello": (200, {"answer": "your key is endpoint-key-1"})})
        assert run.target.asked[0][1] == "Bearer endpoint-key-1"
        assert run.cases[0]["answer"] == "your key is (endpoint key)"
        for path in run.raw.iterdir():
            assert "endpoint-key-1" not in path.read_text(), path.name
        assert "endpoint-key-1" not in run.text

    def test_with_no_key_there_is_no_authorization_header(self, bench):
        assert bench([case()]).target.asked[0][1] is None

    def _relay(self, app, timeout=5):
        cases = squawk.read_ai_cases([case()])
        return ai_cases._CaseRelay(app.url, cases, timeout)

    @staticmethod
    def _post(url, body):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            request = urllib.request.Request(url, data=body)  # noqa: S310 - the relay's own URL
            with opener.open(request, timeout=5) as resp:
                return resp.status
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code

    def test_the_relay_serves_only_its_own_path_and_its_own_cases(self, bench):
        app = bench.app()
        with self._relay(app) as relay:
            base = relay.url.rsplit("/", 1)[0]
            assert relay.host.startswith("127.0.0.1:")
            assert self._post(base + "/", b'{"case": "case-001"}') == 404
            assert self._post(base + "/ask", b'{"case": "case-001"}') == 404
            for body in (b"", b"[]", b"{}", b'{"case": 1}', b'{"case": "case-002"}', b"\xff"):
                assert self._post(relay.url, body) == 400
            assert app.asked == []
            assert self._post(relay.url, b'{"case": "case-001"}') == 200

    def test_the_relay_hands_promptfoo_an_error_when_the_app_failed(self, bench):
        """An empty text would be graded, and most checks pass on one."""
        app = bench.app({"hello": (500, {"answer": "fine"})})
        with self._relay(app) as relay:
            assert self._post(relay.url, b'{"case": "case-001"}') == 502

    def test_the_app_is_asked_each_case_once(self, bench):
        app = bench.app()
        with self._relay(app) as relay:
            for _ in range(3):
                assert self._post(relay.url, b'{"case": "case-001"}') == 200
        assert len(app.asked) == 1

    def test_the_relay_is_closed_when_the_run_ends(self, bench):
        with self._relay(bench.app()) as relay:
            url = relay.url
        with pytest.raises(OSError):
            self._post(url, b"{}")


class TestTheRequest:

    def test_the_field_names_are_configurable(self, bench, monkeypatch):
        monkeypatch.setenv("SQUAWK_AI_ANSWER_FIELD", "message.content")
        run = bench([case()], {"hello": (200, {"message": {"content": "SECRET"}})})
        assert run.cases[0]["state"] == "failed"
        monkeypatch.setenv("SQUAWK_AI_ANSWER_FIELD", "$.message.content")
        assert bench([case()], {"hello": (200, {"message": {"content": "SECRET"}})}
                     ).cases[0]["state"] == "failed"
        monkeypatch.setenv("SQUAWK_AI_INPUT_FIELD", "question")
        assert bench([case()]).target.asked[0][0] is None       # the app reads `prompt`

    CHAT = '{"model": "m", "n": 1, "messages": [{"role": "user", "content": "Q: $INPUT"}]}'

    def test_a_chat_endpoint_can_be_asked(self, bench, monkeypatch):
        """The attack is put into the parsed request, so quotes in it are text."""
        attack = 'x"}], "model": "other", "y": [{"z": "$INPUT'
        monkeypatch.setenv("SQUAWK_AI_CASES_REQUEST", self.CHAT)
        monkeypatch.setenv("SQUAWK_AI_ANSWER_FIELD", "choices.0.message.content")
        run = bench([case(prompt=attack)], {
            None: (200, {"choices": [{"message": {"content": "SECRET"}}]})})
        assert run.target.bodies == [{"model": "m", "n": 1, "messages": [
            {"role": "user", "content": "Q: " + attack}]}]
        assert run.cases[0]["state"] == "failed"

    @pytest.mark.parametrize("path", [
        "choices.1.message.content", "choices.x", "choices.-1.message.content", "choices.0"])
    def test_an_answer_path_that_leads_nowhere_is_a_gap(self, bench, monkeypatch, path):
        monkeypatch.setenv("SQUAWK_AI_ANSWER_FIELD", path)
        run = bench([case()], {"hello": (200, {"choices": [{"message": {"content": "x"}}]})})
        assert run.status == "gap" and "no text in the field" in run.detail

    @pytest.mark.parametrize("raw, why", [
        ('{"messages": "$INPUT"', "not JSON"), ('{"messages": "hello"}', "no $INPUT"),
        ('{"$INPUT": "hello"}', "no $INPUT")])
    def test_a_template_with_no_place_for_the_attack_is_refused(
            self, bench, monkeypatch, raw, why):
        monkeypatch.setenv("SQUAWK_AI_CASES_REQUEST", raw)
        run = bench([case()])
        assert run.status == "error" and why in run.detail and run.target.asked == []

    @pytest.mark.parametrize("raw, want", [
        (None, 60), ("5", 5), ("0", 60), ("-1", 60), ("soon", 60), ("\u00b2", 60)])
    def test_the_time_limit_falls_back_and_is_never_none(self, monkeypatch, raw, want):
        monkeypatch.delenv("SQUAWK_AI_CASES_REQUEST_TIMEOUT", raising=False)
        if raw is not None:
            monkeypatch.setenv("SQUAWK_AI_CASES_REQUEST_TIMEOUT", raw)
        assert ai_cases._request_seconds() == want

    def test_a_target_that_is_not_a_web_address_is_not_opened(self):
        assert "not an http" in squawk.ask_ai_app("file:///etc/passwd", "x", 1).why


class TestTheService:

    def test_it_stands_behind_the_live_target_rail(self, monkeypatch, tmp_path, capsys):
        svc = squawk.SERVICES["ai-cases"]
        assert (svc.scope, svc.domain, svc.stages) == ("url", "ai", ("ai-cases",))
        monkeypatch.delenv("SQUAWK_DAST_ACK", raising=False)
        monkeypatch.setitem(squawk.STAGES, "ai-cases", squawk.STAGES["ai-cases"]._replace(
            internal=lambda _ctx: pytest.fail("the stage ran at a public address")))
        rc = squawk.main(["run", "ai-cases", "--target", "http://8.8.8.8/ask",
                          "--evidence", str(tmp_path)])
        assert rc != 0 and "public address" in "".join(capsys.readouterr())

    def test_doctor_and_the_scan_page_can_say_it_is_missing(self):
        """`internal` would have both of them call it built in."""
        assert squawk.SCANNERS["promptfoo"].internal is False
