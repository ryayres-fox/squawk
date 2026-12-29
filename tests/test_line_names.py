"""A finding keeps its name when a line above it moves it, and one flagged text's name is
not given to another. An older run's names are read as today's, from what the run kept.
A decision on a secret holds for the value it was made on."""

import json
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk
from squawk import baselines, decisions, evidence, identities, replays, scanners

from support import _write_run

D1, D2, D3 = "20260101T000000Z", "20260201T000000Z", "20260301T000000Z"
CALL = "subprocess.call(x, shell=True)"


def semgrep(*places, rule="shell", message="A shell"):
    """semgrep's report as it is with no login: (file, first line, last line) each."""
    return json.dumps({"results": [
        {"check_id": rule, "path": path, "start": {"line": first}, "end": {"line": last},
         "extra": {"message": message, "severity": "ERROR", "lines": "requires login"}}
        for path, first, last in places]})


def bandit(source, *places, name="app.py", test="B602", text="A shell", around=1):
    """bandit's report, which prints `around` lines on each side of what it flags."""
    lines, rows = source.split("\n"), []
    for first, last in places:
        shown = range(max(1, first - around), min(len(lines), last + around) + 1)
        rows.append({"test_id": test, "filename": name, "line_number": last,
                     "line_range": list(range(first, last + 1)), "issue_severity": "HIGH",
                     "issue_text": text,
                     "code": "".join("%d %s\n" % (n, lines[n - 1]) for n in shown)})
    return json.dumps({"results": rows})


def named(tool, raw, base):
    return [f.identity for f in scanners.NORMALIZERS[tool](raw, str(base))]


class TestTheName:
    def test_a_line_above_changes_nothing(self, tmp_path):
        for tool, report in (("semgrep", lambda src, n: semgrep(("app.py", n, n))),
                             ("bandit", lambda src, n: bandit(src, (n, n)))):
            got = []
            for source, n in ((CALL, 1), ("# a comment\n" + CALL, 2), ("\n\n   " + CALL, 3)):
                (tmp_path / "app.py").write_text(source)
                got += named(tool, report(source, n), tmp_path)
            assert len(set(got)) == 1 and re.fullmatch(r"\w+:app\.py:[0-9a-f]{12}", got[0])

    def test_other_code_on_the_same_line_is_another_finding(self, tmp_path):
        first, second = 'call("ls", shell=True)', "call(x, shell=True)"
        assert named("bandit", bandit(first, (1, 1)), "") != named(
            "bandit", bandit(second, (1, 1)), "")

    @pytest.mark.parametrize("tool", ["bandit", "semgrep"])
    def test_the_whole_statement_counts(self, tmp_path, tool):
        """`subprocess.call(` starts them both."""
        got = []
        for what in ('"ls"', "x"):
            source = "subprocess.call(\n    %s, shell=True)" % what
            (tmp_path / "app.py").write_text(source)
            got += named(tool, bandit(source, (1, 2)) if tool == "bandit"
                         else semgrep(("app.py", 1, 2)), tmp_path)
        assert got[0] != got[1]

    def test_an_edit_deep_in_a_long_block_renames_nothing(self, tmp_path):
        got = []
        for changed in (9, 10, 11):
            lines = ["line%d" % n for n in range(1, 31)]
            lines[changed - 1] = "other"
            (tmp_path / "app.py").write_text("\n".join(lines))
            got += named("semgrep", semgrep(("app.py", 1, 30)), tmp_path)
        assert len(set(got)) == 3
        lines = ["line%d" % n for n in range(1, 31)]
        (tmp_path / "app.py").write_text("\n".join(lines))
        assert named("semgrep", semgrep(("app.py", 1, 30)), tmp_path) == [got[2]]

    def test_two_alike_are_told_apart_by_their_order_in_the_file(self, tmp_path):
        source = "\n".join([CALL, "", CALL])
        (tmp_path / "app.py").write_text(source)
        for order in ((1, 3), (3, 1)):
            got = named("semgrep", semgrep(*[("app.py", n, n) for n in order]), tmp_path)
            assert [i.endswith(":2") for i in got] == [n == 3 for n in order]

    def test_bandit_prints_part_of_a_long_statement_and_the_file_is_read(self, tmp_path):
        source = "call(\n a,\n b,\n c,\n d, shell=True)"
        (tmp_path / "app.py").write_text(source)
        whole = json.loads(bandit(source, (1, 5)))
        part = json.loads(bandit(source, (1, 5)))
        part["results"][0]["code"] = "4  c,\n5  d, shell=True)\n"
        assert named("bandit", json.dumps(whole), "/none") == named(
            "bandit", json.dumps(part), tmp_path)

    def test_a_file_that_is_gone_leaves_the_line(self, tmp_path):
        assert named("semgrep", semgrep(("app.py", 7, 7)), tmp_path) == ["shell:app.py:line7"]

    def test_a_report_with_no_line_is_named_all_the_same(self, tmp_path):
        raw = json.dumps({"results": [{"check_id": "shell", "path": "app.py"}]})
        assert named("semgrep", raw, tmp_path) == ["shell:app.py:line"]

    def test_a_line_ends_where_python_ends_it(self, tmp_path):
        """bandit counts lines as Python does, and an old Mac file has no newline."""
        (tmp_path / "app.py").write_bytes(b"import os\r" + CALL.encode() + b"\r")
        [printed] = named("bandit", bandit(CALL, (1, 1)), "")
        assert named("semgrep", semgrep(("app.py", 2, 2)), tmp_path) == [
            printed.replace("B602", "shell")]

    def test_a_pipe_in_the_tree_does_not_hang_it(self, tmp_path):
        os.mkfifo(str(tmp_path / "app.py"))
        assert named("semgrep", semgrep(("app.py", 1, 1)), tmp_path) == ["shell:app.py:line1"]


class TestASecret:
    LINE = 'password = "%s"'

    @pytest.mark.parametrize("tool", ["bandit", "semgrep", "gitleaks", "trivy"])
    def test_no_name_depends_on_its_value(self, tmp_path, tool):
        got = []
        for value in ("summer", "winter"):
            source = self.LINE % value
            (tmp_path / "app.py").write_text(source)
            raw = {"bandit": bandit(source, (1, 1), test="B105", text="hardcoded password"),
                   "semgrep": semgrep(("app.py", 1, 1), rule="hardcoded-password"),
                   "gitleaks": json.dumps([{"RuleID": "key", "File": "app.py", "StartLine": 1,
                                            "Match": "REDACTED", "Fingerprint": "app.py:key:1"}]),
                   "trivy": json.dumps({"Results": [{"Target": "app.py", "Secrets": [
                       {"RuleID": "key", "StartLine": 1, "Match": self.LINE % "******"}]}]})}
            got += named(tool, raw[tool], tmp_path)
        assert got[0] == got[1]
        assert got[0].endswith(":" + squawk.names_of([identities.Flagged(
            "r", "p", "1", "password ", "")])[0].rsplit(":", 1)[1])

    @pytest.mark.parametrize("line, used", [
        ('db_password = "summer"', "db_password "),
        ("Authorization: Bearer abc", "Authorization"),
        ("connect(user='a',\n  password='b')", "connect(user"),
        ("c2VjcmV0Cg==", ""),
        ("c2VjcmV0\nnext = 1", ""),
        ("summer", ""),
        ("", ""),
    ])
    def test_what_of_a_line_is_used(self, line, used):
        assert squawk.before_the_secret(line) == used

    def test_two_values_with_nothing_beside_them_are_counted(self, tmp_path):
        (tmp_path / "key").write_text("c2VjcmV0Cg==\nb3RoZXIK\n")
        raw = json.dumps([{"RuleID": "key", "File": "key", "StartLine": n} for n in (1, 2)])
        assert named("gitleaks", raw, tmp_path) == ["key:key:value", "key:key:value:2"]

    def test_in_git_the_commit_names_it(self, tmp_path):
        name = "a" * 40 + ":app.py:key:3"
        (tmp_path / "new.py").write_text("k = 'x'")
        raw = json.dumps([{"RuleID": "key", "File": "app.py", "StartLine": 3,
                           "Commit": "a" * 40, "Fingerprint": name},
                          {"RuleID": "key", "File": "new.py", "StartLine": 1}])
        f, outside = scanners.norm_gitleaks(raw, str(tmp_path))
        assert f.identity == name and f.detail == {"rule": "key", "line": 3}
        assert outside.identity.startswith("key:new.py:")

    @pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes here")
    def test_looking_for_a_comment_beside_one_does_not_hang_on_a_pipe(self, tmp_path):
        os.mkfifo(str(tmp_path / "app.py"))
        found = squawk.Finding("gitleaks", "x", "high", "t", "app.py", {"line": 1})
        assert scanners.mark_ignored("gitleaks", [found], str(tmp_path)) == [found]


def old(tool, rule, line, path="app.py", **detail):
    """A finding as every version up to 0.19.0 recorded it."""
    ident = ("%s:%s:%s" % (path, rule, line) if tool == "gitleaks"
             else "%s:%s:%s" % (rule, path, line))
    if tool in ("gitleaks", "trivy"):
        return {"scanner": tool, "identity": ident, "severity": "high",
                "title": "secret: " + rule, "path": path, "detail": {}}
    return {"scanner": tool, "identity": ident, "severity": "high", "title": "t",
            "path": path, "detail": {"rule": rule, "line": line, **detail}}


def run(root, rid, tool, findings, raw="", schema=2, **ran):
    """A run on disk, with the scanner's report beside it."""
    _write_run(str(root), rid, findings, service="baggage", scope="dir", target="/t")
    where = os.path.join(str(root), rid)
    os.makedirs(os.path.join(where, "raw"), exist_ok=True)
    with open(os.path.join(where, "raw", "r.json"), "w") as fh:
        fh.write(raw)
    with open(os.path.join(where, "manifest.json")) as fh:
        man = json.load(fh)
    man["ledger"][0].update(tool=tool, evidence="raw/r.json", ran=ran, status="ok")
    man["schema_version"] = schema
    with open(os.path.join(where, "manifest.json"), "w") as fh:
        json.dump(man, fh)
    return next(m for m in squawk.list_runs(str(root)) if m["run_id"] == rid)


def new(tool, raw, base):
    return [f._asdict() for f in scanners.NORMALIZERS[tool](raw, str(base))]


def timeline(root):
    return {k[1]: v for k, v in evidence.remediation_timeline(
        str(root), squawk.list_runs(str(root))[0]).items()}


class TestAnOlderRun:
    SOURCE = "import subprocess\n" + CALL
    MOVED = "import subprocess\n# a comment\n" + CALL

    def _two(self, tmp_path):
        """An older bandit run, and one of today after a comment moved the line."""
        ev = tmp_path / "ev"
        first = run(ev, D1, "bandit", [old("bandit", "B602", 2)], bandit(self.SOURCE, (2, 2)))
        second = run(ev, D2, "bandit", new("bandit", bandit(self.MOVED, (3, 3)), ""),
                     schema=squawk.SCHEMA_VERSION)
        return ev, first, second

    def test_bandits_report_names_it_exactly(self, tmp_path):
        ev, first, second = self._two(tmp_path)
        assert squawk.load_identities(first["_dir"]) == squawk.load_identities(second["_dir"])
        [(ident, h)] = timeline(ev).items()
        assert h["status"] == "open" and h["first_seen"] == D1 and h["runs"] == 2
        assert [f["identity"] for f in squawk.load_findings(first["_dir"])] == [ident]
        info = squawk.diff_runs(first, second)["bandit"]
        assert (info["added"], info["removed"], info["unchanged"]) == ([], [], 1)

    def test_each_version_is_brought_up_to_date_from_its_own_names(self, tmp_path):
        """0.18.0 had both kinds of old name, and 0.19.0 one of them."""
        for rid, schema in ((D1, 1), (D2, 2)):
            api = {"scanner": "schemathesis", "identity": "ST105:GET /a", "severity": "low",
                   "title": "t", "path": "", "detail": {}}
            man = run(tmp_path, rid, "bandit", [old("bandit", "B602", 2), api],
                      bandit(self.SOURCE, (2, 2)), schema=schema)
            today = evidence.names_today(man["_dir"])
            assert today["bandit", "B602:app.py:2"] == named(
                "bandit", bandit(self.SOURCE, (2, 2)), "")
            assert len(today) == (2 if schema == 1 else 1)

    def test_nothing_on_disk_changes(self, tmp_path):
        ev, first, _second = self._two(tmp_path)
        def files():
            return {n: open(os.path.join(first["_dir"], n)).read()
                    for n in ("findings.json", "identities.json", "manifest.json")}
        before = files()
        timeline(ev)
        assert files() == before

    def test_a_decision_goes_with_it(self, tmp_path):
        ev, _first, second = self._two(tmp_path)
        event = {"target": "/t", "scanner": "bandit", "rule": "B602", "status": "reviewed",
                 "identities": ["B602:app.py:2"], "run_id": D1, "names": 2, "v": 2,
                 "at": D1, "who": "x", "note": "", "service": "baggage"}
        squawk.append_chained(decisions.ledger_path(str(ev)), event)
        [ident] = squawk.load_identities(second["_dir"])["bandit"]
        assert set(squawk.current_decisions(str(ev), "/t")) == {("bandit", ident)}

    def test_two_calls_on_one_line_are_two_findings(self, tmp_path):
        source = "a(); " + CALL
        found = [old("bandit", "B602", 1), old("bandit", "B602", 1)]
        man = run(tmp_path, D1, "bandit", found, bandit(source, (1, 1), (1, 1)))
        names = [f["identity"] for f in squawk.load_findings(man["_dir"])]
        assert names[1] == names[0] + ":2"
        assert squawk.load_identities(man["_dir"])["bandit"] == names

    def test_what_only_the_second_look_found_is_named_too(self, tmp_path):
        man = run(tmp_path, D1, "bandit", [old("bandit", "B602", 2)], bandit(self.SOURCE),
                  second_look={"evidence": "raw/second.json"})
        with open(os.path.join(man["_dir"], "raw", "second.json"), "w") as fh:
            fh.write(bandit(self.SOURCE, (2, 2)))
        assert squawk.load_identities(man["_dir"])["bandit"] == named(
            "bandit", bandit(self.SOURCE, (2, 2)), "")

    def test_semgrep_on_one_line_is_named_by_the_line_it_kept(self, tmp_path):
        (tmp_path / "app.py").write_text(self.SOURCE)
        raw = semgrep(("app.py", 2, 2))
        man = run(tmp_path / "ev", D1, "semgrep", [old("semgrep", "shell", 2, evidence=CALL)], raw)
        assert squawk.load_identities(man["_dir"])["semgrep"] == named("semgrep", raw, tmp_path)

    def test_the_second_look_can_hold_more_on_a_line(self, tmp_path):
        source = "a(); " + CALL
        man = run(tmp_path, D1, "bandit", [old("bandit", "B602", 1), old("bandit", "B602", 1)],
                  bandit(source, (1, 1)), second_look={"evidence": "raw/second.json"})
        with open(os.path.join(man["_dir"], "raw", "second.json"), "w") as fh:
            fh.write(bandit(source, (1, 1), (1, 1)))
        first, second = [f["identity"] for f in squawk.load_findings(man["_dir"])]
        assert second == first + ":2"

    @pytest.mark.parametrize("tool, raw, detail", [
        ("semgrep", semgrep(("app.py", 2, 2)), {"evidence": "x" * 400}),
        ("semgrep", semgrep(("app.py", 2, 2), rule="shell"),
         {"evidence": scanners.EVIDENCE_WITHHELD}),
        ("semgrep", semgrep(("app.py", 2, 3)), {"evidence": CALL}),
        ("bandit", json.dumps({"results": [{"test_id": "shell", "filename": "app.py",
                                            "line_number": 2}]}), {"evidence": CALL}),
        ("bandit", None, {"evidence": CALL}),
    ])
    def test_text_that_was_cut_or_withheld_or_pruned_names_nothing(self, tmp_path, tool, raw,
                                                                   detail):
        man = run(tmp_path, D1, tool, [old(tool, "shell", 2, **detail)], raw or "")
        if raw is None:
            os.remove(os.path.join(man["_dir"], "raw", "r.json"))
        assert squawk.load_identities(man["_dir"])[tool] == ["shell:app.py:2"]
        assert evidence.names_today(man["_dir"]) == {}

    @pytest.mark.parametrize("tool, ident, path", [
        ("trivy", "CVE-2026-0001:zlib:1", "zlib"),
        ("gitleaks", "a" * 40 + ":app.py:key:3", "app.py"),
        ("checkov", "CKV_1:main.tf:3", "main.tf"),
    ])
    def test_another_name_that_ends_in_a_number_is_left_alone(self, tmp_path, tool, ident, path):
        """Gone from the next run, it is fixed, and is not called renamed."""
        found = {"scanner": tool, "identity": ident, "severity": "low", "title": "t",
                 "path": path, "detail": {}}
        run(tmp_path, D1, tool, [found, old("bandit", "B602", 2)], "{}")
        run(tmp_path, D2, tool, [], "{}", schema=squawk.SCHEMA_VERSION)
        assert timeline(tmp_path)[ident]["status"] == "resolved"

    def test_trivys_secret_is_named_by_its_report(self, tmp_path):
        raw = json.dumps({"Results": [{"Target": "app.py", "Secrets": [
            {"RuleID": "key", "StartLine": 4, "Match": 'k = "***"'}]}]})
        cve = {"scanner": "trivy", "identity": "CVE-2026-0001:zlib:1", "severity": "low",
               "title": "CVE-2026-0001 in zlib 1", "path": "x", "detail": {}}
        man = run(tmp_path, D1, "trivy", [old("trivy", "key", 4), cve], raw)
        assert squawk.load_identities(man["_dir"])["trivy"] == sorted(
            ["CVE-2026-0001:zlib:1", *named("trivy", raw, "")])


class TestWhatNobodyKept:
    """semgrep over several lines, a credential, gitleaks outside git, or a pruned report."""

    def _runs(self, tmp_path, line, rule="shell"):
        """An older finding on line 2, and a new run with the same rule on `line`."""
        ev = tmp_path / "ev"
        first = run(ev, D1, "semgrep", [old("semgrep", "shell", 2, evidence="call(")],
                    semgrep(("app.py", 2, 3)))
        (tmp_path / "app.py").write_text("\n" * (line - 1) + "call(\n  x)")
        second = run(ev, D2, "semgrep", new("semgrep", semgrep(
            ("app.py", line, line + 1), rule=rule), tmp_path), schema=squawk.SCHEMA_VERSION)
        return ev, first, second

    def test_the_same_rule_on_the_same_line_keeps_its_dates(self, tmp_path):
        ev, first, second = self._runs(tmp_path, 2)
        [(ident, h)] = timeline(ev).items()
        assert re.fullmatch("shell:app.py:[0-9a-f]{12}", ident)
        assert h["first_seen"] == D1 and h["status"] == "open"
        assert squawk.load_findings(first["_dir"])[0]["identity"] == ident
        assert squawk.diff_runs(first, second)["semgrep"]["removed"] == []

    def test_its_decision_is_asked_again(self, tmp_path):
        ev, _first, second = self._runs(tmp_path, 2)
        event = {"target": "/t", "scanner": "semgrep", "rule": "shell", "status": "reviewed",
                 "identities": ["shell:app.py:2"], "run_id": D1, "names": 2, "v": 2,
                 "at": D1, "who": "x", "note": "", "service": "baggage"}
        squawk.append_chained(decisions.ledger_path(str(ev)), event)
        [ident] = squawk.load_identities(second["_dir"])["semgrep"]
        assert ("semgrep", ident) not in squawk.current_decisions(str(ev), "/t")

    @pytest.mark.parametrize("line, rule", [(5, "shell"), (2, "other")])
    def test_one_that_cannot_be_matched_is_renamed_and_not_fixed(self, tmp_path, line, rule):
        ev, first, second = self._runs(tmp_path, line, rule)
        assert timeline(ev)["shell:app.py:2"]["resolved_on"] is None
        states = {k: v["status"] for k, v in timeline(ev).items()}
        assert states.pop("shell:app.py:2") == "renamed" and set(states.values()) == {"open"}
        info = squawk.diff_runs(first, second)["semgrep"]
        assert info["removed"] == [] and info["renamed"] == ["shell:app.py:2"]
        page = squawk.web.compare.view_compare(str(ev), None)
        assert "0 remediated" in page and "named by their line in the older run" in page
        assert "1 renamed" in squawk.web.history.view_history(str(ev))

    def test_the_second_of_two_alike_is_matched_by_its_line(self, tmp_path):
        """Its name ends in `:2`, which is no line number, as it was in an older name."""
        run(tmp_path, D1, "semgrep", [old("semgrep", "shell", 9)], semgrep(("app.py", 9, 10)))
        (tmp_path / "app.py").write_text("\n" * 6 + "call(\n  x)\ncall(\n  x)")
        found = new("semgrep", semgrep(("app.py", 7, 8), ("app.py", 9, 10)), tmp_path)
        assert found[1]["identity"] == found[0]["identity"] + ":2"
        run(tmp_path, D2, "semgrep", found, schema=squawk.SCHEMA_VERSION)
        assert {i: h["first_seen"] for i, h in timeline(tmp_path).items()} == {
            found[0]["identity"]: D2, found[1]["identity"]: D1}

    def test_through_two_older_runs(self, tmp_path):
        ev, _first, _second = self._runs(tmp_path, 2)
        run(ev, "20251201T000000Z", "semgrep", [old("semgrep", "shell", 2)],
            semgrep(("app.py", 2, 3)))
        assert [v["first_seen"] for v in timeline(ev).values()] == ["20251201T000000Z"]

    def test_another_target_is_not_asked(self, tmp_path):
        _ev, first, second = self._runs(tmp_path, 2)
        path = os.path.join(second["_dir"], "manifest.json")
        with open(path) as fh:
            man = dict(json.load(fh), target="/other")
        with open(path, "w") as fh:
            json.dump(man, fh)
        assert squawk.load_identities(first["_dir"])["semgrep"] == ["shell:app.py:2"]

    def test_a_scan_that_did_not_look_there_renames_nothing(self, tmp_path):
        ev, _first, _second = self._runs(tmp_path, 5)
        path = str(ev / D2 / "manifest.json")
        with open(path) as fh:
            man = json.load(fh)
        for status, ran in (("ok", {"extra_args": ["--severity", "ERROR"]}),
                            ("gap", {"rest_read": True, "unparsed": ["app.py"]})):
            man["ledger"][0].update(status=status, ran=ran)
            with open(path, "w") as fh:
                json.dump(man, fh)
            assert timeline(ev)["shell:app.py:2"]["status"] == "open"

    def test_what_is_renamed_is_not_open(self, tmp_path):
        ev, _first, second = self._runs(tmp_path, 5)
        me = dict(second, run_id=D3)
        assert set(replays.open_before(str(ev), me, "semgrep")) == {
            i for i in squawk.load_identities(second["_dir"])["semgrep"]}

    def test_between_two_older_runs_it_is_judged_as_it_was(self, tmp_path):
        run(tmp_path, D1, "semgrep", [old("semgrep", "shell", 2)], semgrep(("app.py", 2, 3)))
        run(tmp_path, D2, "semgrep", [], semgrep())
        assert timeline(tmp_path)["shell:app.py:2"]["status"] == "resolved"

    def test_gitleaks_outside_git(self, tmp_path):
        ev = tmp_path / "ev"
        in_git = dict(old("gitleaks", "key", 1), identity="a" * 40 + ":app.py:key:1")
        run(ev, D1, "gitleaks", [old("gitleaks", "key", 1), in_git], "[]")
        (tmp_path / "app.py").write_text('k = "x"')
        raw = json.dumps([{"RuleID": "key", "File": "app.py", "StartLine": 1}])
        run(ev, D2, "gitleaks", [*new("gitleaks", raw, tmp_path), in_git],
            schema=squawk.SCHEMA_VERSION)
        assert {(v["first_seen"], v["status"]) for v in timeline(ev).values()} == {(D1, "open")}
        assert len(timeline(ev)) == 2

    def test_a_run_with_no_answer_in_between_is_passed_over(self, tmp_path):
        ev, _first, _second = self._runs(tmp_path, 2)
        os.rename(str(ev / D2), str(ev / D3))
        for name in ("manifest.json",):
            path = str(ev / D3 / name)
            with open(path) as fh:
                man = dict(json.load(fh), run_id=D3)
            with open(path, "w") as fh:
                json.dump(man, fh)
        run(ev, D2, "trivy", [], "{}", schema=squawk.SCHEMA_VERSION)
        assert [v["first_seen"] for v in timeline(ev).values()] == [D1]


GROUP = 'resource "aws_security_group" "%s" {\n  ingress { cidr_blocks = ["0.0.0.0/0"] }'


def misconfig(*found, rule="AWS-0107", path="main.tf"):
    """trivy's report of one rule: (resource, first line, text of the lines) each."""
    return json.dumps({"Results": [{"Target": path, "Misconfigurations": [
        {"ID": rule, "Title": "Open to all", "Severity": "HIGH", "CauseMetadata": {
            "Resource": resource, "StartLine": line, "Code": {"Lines": [
                {"Content": text, "IsCause": True} for text in cause.split("\n") if cause]
                + [{"Content": "}", "IsCause": False}]}}}
        for resource, line, cause in found]}]})


def group(name, line=1):
    return ("aws_security_group." + name, line, GROUP % name)


def old_misconfig(rule="AWS-0107", path="main.tf"):
    """A misconfiguration as every version up to 0.19.0 recorded it."""
    return {"scanner": "trivy", "identity": "%s:%s" % (rule, path), "severity": "high",
            "title": "Open to all", "path": path, "detail": {"rule": rule}}


def mark(root, rid, tool, ident, status="reviewed"):
    squawk.append_chained(decisions.ledger_path(str(root)), {
        "target": "/t", "scanner": tool, "rule": "r", "status": status, "identities": [ident],
        "run_id": rid, "names": 2, "v": 2, "at": rid, "who": "x", "note": "",
        "service": "baggage"})


def seal(root, rid):
    where = os.path.join(str(root), rid)
    evidence.write_digest(where, {
        "run_id": rid, "schema_version": squawk.SCHEMA_VERSION,
        "files": {rel: squawk.sha256_file(os.path.join(where, rel))
                  for rel in squawk.run_file_names(where) if rel != "digest.json"},
        **evidence.chain_fields(str(root), rid)})


class TestATrim:
    """It removes the reports an older run's names are read from, so it writes them down."""
    SOURCE = "import subprocess\n" + CALL

    @pytest.fixture
    def ev(self, tmp_path):
        """An older run with a decision on both its findings, and one of today."""
        root = tmp_path / "ev"
        run(root, D1, "bandit", [old("bandit", "B602", 2)], bandit(self.SOURCE, (2, 2)))
        seal(root, D1)
        mark(root, D1, "bandit", "B602:app.py:2")
        run(root, D2, "bandit", new("bandit", bandit("# moved\n" + self.SOURCE, (3, 3)), ""),
                   schema=squawk.SCHEMA_VERSION)
        seal(root, D2)
        return root

    def _trim(self, root):
        return squawk.apply_prune(squawk.plan_prune(str(root), 0, 99999), by="t")

    @staticmethod
    def _state(root):
        evidence._line_names.cache_clear()           # as a new process reads it
        evidence._matched.cache_clear()
        return timeline(root), set(decisions.current_decisions(str(root), "/t"))

    @staticmethod
    def _verified(root):
        return next(r for r in squawk.verify_root(str(root))["runs"] if r["run_id"] == D1)

    def test_loses_no_date_and_no_decision(self, ev):
        before = self._state(ev)
        assert len(before[1]) == 1 and [h["first_seen"] for h in before[0].values()] == [D1]
        done = self._trim(ev)
        assert [r["removed"] for r in done["trimmed"]] == [["raw"]] and done["failed"] == []
        assert not (ev / D1 / "raw").exists()
        assert self._state(ev) == before
        assert self._verified(ev)["state"] == "ok"

    def test_a_name_written_into_it_later_is_found(self, ev):
        self._trim(ev)
        path = ev / D1 / "pruned.json"
        kept = path.read_text()
        [[tool, ident, _names]] = json.loads(kept)["names"]
        for forged in (dict(json.loads(kept), names=[[tool, ident, ["B602:other.py:abc"]]]),
                       dict(json.loads(kept), names=[]), {"removed": ["raw"]}, [], {"names": 3}):
            path.write_text(json.dumps(forged))
            assert self._verified(ev)["state"] == "altered", forged
        path.unlink()
        assert self._verified(ev)["altered"] == ["pruned.json"]
        path.write_text(kept)
        assert self._verified(ev)["state"] == "ok"

    def test_names_nothing_recorded_are_found(self, ev):
        """Trimmed by an older version, which wrote none."""
        shutil.rmtree(str(ev / D1 / "raw"))
        squawk.record_prune(str(ev), "trim", D1, "/t", parts=["raw"], by="t")
        assert self._verified(ev)["state"] == "ok"
        (ev / D1 / "pruned.json").write_text(json.dumps(
            {"removed": ["raw"], "names": [["bandit", "B602:app.py:2", ["x"]]]}))
        assert self._verified(ev)["state"] == "altered"

    def test_nothing_goes_when_they_cannot_be_written(self, ev, monkeypatch):
        def full(*_a, **_k):
            raise OSError("no space left")
        for step in ("write_json", "record_prune"):
            with monkeypatch.context() as m:
                m.setattr(squawk.retention, step, full)
                done = self._trim(ev)
            assert done["trimmed"] == [] and "no space left" in done["failed"][0]["error"]
            assert (ev / D1 / "raw" / "r.json").is_file()
            assert self._verified(ev)["state"] == "ok"

    def test_a_removal_that_fails_half_way_is_finished_the_next_time(self, ev, monkeypatch):
        before = self._state(ev)
        def half(path):
            os.remove(os.path.join(path, "r.json"))
            raise OSError("busy")
        with monkeypatch.context() as m:
            m.setattr(squawk.retention.shutil, "rmtree", half)
            assert self._trim(ev)["failed"][0]["part"] == "raw"
        assert self._state(ev) == before
        (ev / D1 / "raw" / "left").write_text("x")
        assert self._trim(ev)["failed"] == []
        assert self._state(ev) == before and self._verified(ev)["state"] == "ok"

    def test_a_run_that_needs_none_keeps_none(self, ev):
        (ev / D2 / "raw" / "r.json").write_text("{}")
        run(ev, D3, "bandit", [], schema=squawk.SCHEMA_VERSION)
        self._trim(ev)
        with open(str(ev / D2 / "pruned.json")) as fh:
            assert json.load(fh)["names"] == []


class TestAMisconfiguration:
    def test_two_resources_in_one_file_are_two(self):
        web, db = named("trivy", misconfig(group("web"), group("db", 9)), "")
        assert web != db and all(re.fullmatch("AWS-0107:main.tf:[0-9a-f]{12}", n)
                                 for n in (web, db))
        assert named("trivy", misconfig(group("db", 1)), "") == [db], "alone, and moved up"

    def test_the_resource_counts_where_the_lines_are_alike(self):
        same = "privileged: true"
        a, b = named("trivy", misconfig(("a", 1, same), ("b", 2, same)), "")
        assert b not in (a, a + ":2"), "alike to the last word, and still told apart"

    def test_a_line_that_trivy_only_shows_beside_it_does_not_count(self):
        raw = misconfig(group("web"))
        assert '"Content": "}"' in raw
        assert named("trivy", raw.replace('"Content": "}"', '"Content": "# note"'), "") == named(
            "trivy", raw, "")

    def test_two_that_are_alike_are_counted(self):
        first, second = named("trivy", misconfig(("", 3, "RUN sudo x"), ("", 1, "RUN sudo x"),
                                                 path="Dockerfile"), "")
        assert first == second + ":2"

    def test_one_with_no_place_is_about_the_file(self):
        """`no USER in the Dockerfile` points at no line."""
        raw = {"Results": [{"Target": "Dockerfile", "Misconfigurations": [{"ID": "DS-0002"}]}]}
        [name] = named("trivy", json.dumps(raw), "")
        raw["Results"][0]["Misconfigurations"][0]["CauseMetadata"] = {"Provider": "Dockerfile"}
        assert named("trivy", json.dumps(raw), "") == [name]
        assert name == identities.names_of([identities.Flagged(
            "DS-0002", "Dockerfile", "", "the whole file", "")])[0]

    def test_only_the_first_lines_of_a_long_one_count(self):
        names = [named("trivy", misconfig(("a", 1, "\n".join(
            "x" if n == changed else "line%d" % n for n in range(30)))), "")[0]
            for changed in (scanners.NAMED_LINES - 1, scanners.NAMED_LINES, 29)]
        assert names[0] != names[1] == names[2]

    def test_a_comment_that_silences_trivy_does_not_rename_it(self):
        """The second look reads a copy in which that comment is broken."""
        comment = "  # trivy:ignore:AWS-0107\n" + GROUP % "web"
        assert named("trivy", misconfig(("web", 1, comment)), "") == named(
            "trivy", misconfig(("web", 1, comment.replace("trivy:ignore:", "trivy-ignore-"))), "")

    def test_the_detail_says_which_line(self):
        [f] = scanners.norm_trivy(misconfig(group("web", 7)), "")
        assert f.detail["line"] == 7 and f.detail["rule"] == "AWS-0107"

    def test_an_accepted_one_does_not_cover_the_next(self, tmp_path):
        first = run(tmp_path, D1, "trivy", new("trivy", misconfig(group("web")), ""),
                    schema=squawk.SCHEMA_VERSION)
        [web] = squawk.load_identities(first["_dir"])["trivy"]
        mark(tmp_path, D1, "trivy", web)
        run(tmp_path, D2, "trivy", new("trivy", misconfig(group("db"), group("web", 9)), ""),
            schema=squawk.SCHEMA_VERSION)
        assert set(decisions.current_decisions(str(tmp_path), "/t")) == {("trivy", web)}
        assert len(timeline(tmp_path)) == 2

    def test_an_older_run_is_named_by_its_report(self, tmp_path):
        """Two were one name there, and a decision on it was on both. It is not on a third."""
        raw = misconfig(group("web"), group("db", 9))
        first = run(tmp_path, D1, "trivy", [old_misconfig(), old_misconfig()], raw)
        both = named("trivy", raw, "")
        assert squawk.load_identities(first["_dir"])["trivy"] == sorted(both)
        assert [f["identity"] for f in squawk.load_findings(first["_dir"])] == both
        mark(tmp_path, D1, "trivy", "AWS-0107:main.tf")
        run(tmp_path, D2, "trivy", new("trivy", misconfig(
            group("new"), group("web", 5), group("db", 13)), ""), schema=squawk.SCHEMA_VERSION)
        assert set(decisions.current_decisions(str(tmp_path), "/t")) == {
            ("trivy", n) for n in both}
        times = timeline(tmp_path)
        assert {times[n]["first_seen"] for n in both} == {D1} and len(times) == 3

    def test_an_older_run_with_no_report_left_is_matched_by_rule_and_file(self, tmp_path):
        first = run(tmp_path, D1, "trivy", [old_misconfig()])
        os.remove(os.path.join(first["_dir"], "raw", "r.json"))
        run(tmp_path, D2, "trivy", new("trivy", misconfig(group("web")), ""),
            schema=squawk.SCHEMA_VERSION)
        [h] = timeline(tmp_path).values()
        assert (h["first_seen"], h["status"], h["runs"]) == (D1, "open", 2)


class TestTheValueOfASecret:
    LINE = 'password = "%s"'

    @pytest.fixture
    def scan(self, tmp_path):
        """`scan(run id, value)` records gitleaks' one finding in app.py, outside git."""
        root = tmp_path / "ev"
        root.mkdir()

        def scan(rid, value, key=None):
            held = scanners.VALUE_KEY.set(evidence.value_key(str(root)) if key is None else key)
            (tmp_path / "app.py").write_text(self.LINE % value)
            raw = json.dumps([{"RuleID": "key", "File": "app.py", "StartLine": 1, "EndLine": 1}])
            found = new("gitleaks", raw, tmp_path)
            scanners.VALUE_KEY.reset(held)
            run(root, rid, "gitleaks", found, schema=squawk.SCHEMA_VERSION)
            return found[0]
        scan.root = root
        return scan

    def test_a_decision_is_asked_again_when_it_changes(self, scan):
        ident = scan(D1, "changeme")["identity"]
        mark(scan.root, D1, "gitleaks", ident)
        assert scan(D2, "changeme")["identity"] == ident
        name = ("gitleaks", ident)
        assert set(decisions.current_decisions(str(scan.root), "/t")) == {name}
        assert scan(D3, "the-real-one")["identity"] == ident, "it is not named by its value"
        assert decisions.current_decisions(str(scan.root), "/t") == {}
        again = decisions.decisions_to_repeat(str(scan.root), "/t")
        assert set(again) == {name} and again[name][decisions.OTHER_VALUE]
        page = squawk.web.triage.view_triage(str(scan.root), D3)
        assert "The secret there is not the one that was decided on." in page
        assert "Up to 0.18.0" not in page
        mark(scan.root, D3, "gitleaks", ident, "flagged")
        [ev] = decisions.current_decisions(str(scan.root), "/t").values()
        assert ev["status"] == "flagged"
        assert decisions.decisions_to_repeat(str(scan.root), "/t") == {}

    def test_an_accepted_risk_ends_when_it_changes(self, scan):
        ident = scan(D1, "changeme")["identity"]
        man = run(scan.root, D2, "operator", [], schema=squawk.SCHEMA_VERSION)
        path = os.path.join(man["_dir"], "manifest.json")
        with open(path, "w") as fh:
            json.dump({k: v for k, v in dict(man, service="disposition", target="eng").items()
                       if not k.startswith("_")}, fh)
        with open(os.path.join(man["_dir"], "dispositions.json"), "w") as fh:
            json.dump({"decisions": [{
                "finding": ident, "state": "risk accepted", "by": "owner", "expires": "2027-01-01",
                "reason": "an example", "compensating_controls": "none needed",
                "recorded_at": D2, "targets": ["/t"], "identities": [ident]}]}, fh)

        def stands():
            runs = sorted(squawk.list_runs(str(scan.root)), key=lambda m: m["run_id"])
            decided, _unreadable = squawk.report.load_dispositions(runs)
            policy = {k: (v, "") for k, v in squawk.report.REMEDIATION_DAYS.items()}
            return squawk.report.remediation_state(
                "high", False, D1, policy, "2026-01-20", decided["/t", ident], "")
        assert stands()["status"] == "risk accepted"
        scan(D3, "the-real-one")
        assert stands()["status"] == "open"
        assert stands()["decision"].startswith(
            "what owner decided (run %s) was about another value of this secret" % D2)

    def test_the_mark_is_keyed_and_says_nothing(self, scan):
        first, second = scan(D1, "changeme"), scan(D2, "changeme", key=b"another folder's")
        tags = [f["detail"][scanners.VALUE_TAG] for f in (first, second)]
        assert tags[0] != tags[1] and all(re.fullmatch("[0-9a-f]{16}", t) for t in tags)
        assert "changeme" not in json.dumps(first)
        where = os.path.join(str(scan.root), "decisions", "value.key")
        assert os.stat(where).st_mode & 0o777 == 0o600 and os.path.getsize(where) == 32
        assert evidence.value_key(str(scan.root)) == evidence.value_key(str(scan.root))

    def test_a_key_that_was_cut_short_is_made_again(self, tmp_path):
        """An empty one would mark nothing, and say nothing."""
        key = evidence.value_key(str(tmp_path))
        where = tmp_path / "decisions" / "value.key"
        for left in (b"", key[:7]):
            where.write_bytes(left)
            again = evidence.value_key(str(tmp_path))
            assert len(again) == 32 and again != key
        assert [p.name for p in where.parent.iterdir()] == ["value.key"]

    def test_a_disk_with_no_hard_links_holds_one_too(self, tmp_path, monkeypatch):
        def no_link(*_a):
            raise PermissionError("not supported")
        monkeypatch.setattr(os, "link", no_link)
        assert evidence.value_key(str(tmp_path)) == evidence.value_key(str(tmp_path))
        assert os.listdir(str(tmp_path / "decisions")) == ["value.key"]

    def test_runs_that_start_together_use_one_key(self, tmp_path):
        with ThreadPoolExecutor(8) as pool:
            assert len(set(pool.map(evidence.value_key, [str(tmp_path)] * 40))) == 1

    def test_a_run_with_no_mark_decides_nothing_anew(self, scan):
        """As every run before 0.20.0."""
        first = scan(D1, "changeme", key=b"")
        assert scanners.VALUE_TAG not in first["detail"]
        mark(scan.root, D1, "gitleaks", first["identity"])
        scan(D2, "the-real-one")
        assert len(decisions.current_decisions(str(scan.root), "/t")) == 1

    @pytest.mark.parametrize("tool", ["bandit", "semgrep", "gitleaks", "trivy"])
    def test_every_scanner_that_names_one_marks_it(self, tmp_path, tool):
        tags = []
        for value in ("summer", "winter", "summer"):
            source = self.LINE % value
            (tmp_path / "app.py").write_text(source)
            row = {"RuleID": "key", "File": "app.py", "StartLine": 1, "EndLine": 1}
            raw = {"bandit": bandit(source, (1, 1), test="B105", text="hardcoded password"),
                   "semgrep": semgrep(("app.py", 1, 1), rule="hardcoded-password"),
                   "gitleaks": json.dumps([row]),
                   "trivy": json.dumps({"Results": [{"Target": "app.py", "Secrets": [
                       dict(row, Match=self.LINE % "******")]}]})}
            held = scanners.VALUE_KEY.set(b"k")
            [found] = new(tool, raw[tool], tmp_path)
            scanners.VALUE_KEY.reset(held)
            tags.append(found["detail"][scanners.VALUE_TAG])
        assert tags[0] == tags[2] != tags[1]

    def test_a_private_key_is_marked_by_all_its_lines(self, tmp_path):
        """The first line of one is the same in each."""
        raw = json.dumps([{"RuleID": "private-key", "File": "k", "StartLine": 1, "EndLine": 3}])
        tags = []
        for body in ("one", "two"):
            (tmp_path / "k").write_text("-----BEGIN KEY-----\n%s\n-----END KEY-----" % body)
            held = scanners.VALUE_KEY.set(b"k")
            [found] = new("gitleaks", raw, tmp_path)
            scanners.VALUE_KEY.reset(held)
            tags.append(found["detail"][scanners.VALUE_TAG])
        assert tags[0] != tags[1]

    def test_what_is_no_secret_has_no_mark(self, tmp_path):
        held = scanners.VALUE_KEY.set(b"k")
        found = [*new("bandit", bandit(CALL, (1, 1)), ""),
                 *new("trivy", misconfig(group("web")), "")]
        scanners.VALUE_KEY.reset(held)
        assert not [f for f in found if scanners.VALUE_TAG in f["detail"]]


class TestABaselineOnGitHub:
    @pytest.mark.parametrize("scanner, ids, usable", [
        ("bandit", ["B602:app.py:2"], False),
        ("semgrep", ["shell:app.py:2"], False),
        ("gitleaks", ["a" * 40 + ":app.py:key:3"], True),
        ("gitleaks", ["app.py:key:3"], False),
        ("trivy", ["CVE-2026-0001:zlib:1", "GHSA-x:org.a:b:1.0"], True),
        ("trivy", ["CVE-2026-0001:zlib:1", "KSV-0021:pod.yaml"], False),
        ("trivy", ["CVE-2026-0001:zlib:1", "github-pat:app.py:3"], False),
        ("checkov", ["CKV_1:main.tf:x"], True),
    ])
    def test_only_names_that_changed_have_to_be_posted_again(self, scanner, ids, usable):
        entry = {"status": "ok", "names": 2, "ids": ids}
        got = baselines._posted_under_old_names(scanner, entry)
        assert (got["status"] == "ok") is usable
        assert usable or "before 0.20.0" in got["reason"]
        assert baselines._posted_under_old_names(scanner, dict(entry, names=3))["status"] == "ok"

    def test_an_older_change_still_names_its_own_version(self):
        got = baselines._posted_under_old_names("schemathesis", {"status": "ok"})
        assert "before 0.19.0" in got["reason"]


class TestTheRealBandit:
    """What the fakes above say bandit prints, against bandit."""

    @pytest.mark.skipif(not squawk.tool_path("bandit"), reason="bandit is not installed")
    @pytest.mark.parametrize("source", [
        "import subprocess\nsubprocess.call(\n    'ls',\n    shell=True)\n",
        "import subprocess\nsubprocess.call('a' +\n  'b' +\n  'c' +\n  'd',\n  shell=True)\n",
    ])
    def test_a_line_above_moves_no_name(self, tmp_path, source):
        got = []
        for n, text in enumerate((source, "# a comment\n" + source)):
            where = tmp_path / str(n)
            where.mkdir()
            (where / "app.py").write_text(text)
            raw = subprocess.run(["bandit", "-q", "-r", str(where), "-f", "json"],
                                 capture_output=True, text=True, check=False).stdout
            got.append(sorted(named("bandit", raw, where)))
        assert got[0] == got[1] and any(i.startswith("B602") for i in got[0])
