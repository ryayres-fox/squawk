"""A file in the scanned tree cannot make a finding disappear, or read as fixed."""

import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk
from squawk import acceptances, core, engine, evidence, replays, scanners, second_look, stages
from squawk.web import compare

# A bandit of a few lines. It reports each `bug:NAME` in a Python file, unless the
# target's `.bandit` says `skip NAME` or `skip *`, and each `own:NAME` only when that file
# says `add NAME`. `--ini` replaces the file, as in the real one. $SECOND changes what
# the scan with `--ini` does. TestTheRealScanners holds the options to the real ones.
FAKE = """#!%s
import json, os, sys
args = sys.argv[1:]
tree, again = args[args.index("-r") + 1], "--ini" in args
mine = os.path.join(tree, ".bandit")
conf = args[args.index("--ini") + 1] if again else mine if os.path.exists(mine) else ""
says = [line.split() for line in open(conf)] if conf else []
skip = {w[1] for w in says if w[0] == "skip"}
add = {w[1] for w in says if w[0] == "add"}
odd = json.loads(os.environ.get("SECOND", "{}")) if again else {}
odd = odd or {w[0]: int(w[1]) for w in says if w[0] == "exit"}
if odd.get("dies") or ["die"] in says:
    sys.exit("Traceback: it died")
rows, files = [], {}
for name in sorted(os.listdir(tree)):
    if not name.endswith(".py") or "*" in skip:
        continue
    files[name] = {}
    for n, line in enumerate(open(os.path.join(tree, name)), 1):
        kind, _, what = line.strip().partition(":")
        if (kind == "bug" and what not in skip) or (kind == "own" and what in add):
            rows.append({"test_id": what, "filename": os.path.join(tree, name),
                         "line_number": n, "issue_severity": "HIGH", "issue_text": "T " + what})
broken = [f for f in files if f.startswith("broken") and f not in skip]
print(json.dumps({"results": rows, "metrics": dict(files, _totals={}),
                  "errors": [{"filename": os.path.join(tree, f), "reason": "x"} for f in broken]}))
sys.exit(odd.get("exit", int(bool(rows))))
""" % sys.executable


@pytest.fixture
def tree(tmp_path, monkeypatch):
    """A folder, a scanner that obeys a file in it, and what the runs then say."""
    bins = tmp_path / "bin"
    bins.mkdir()
    (bins / "bandit").write_text(FAKE)
    (bins / "bandit").chmod(0o755)
    monkeypatch.setenv("PATH", "%s:%s" % (bins, os.environ["PATH"]))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "none"))
    ticks = iter(range(1, 60))
    monkeypatch.setattr(engine, "run_id", lambda scope: "20260101T0000%02dZ" % next(ticks))
    service = squawk.SERVICES["contraband"]._replace(stages=("bandit",))

    class Tree:
        path, root = str(tmp_path / "tree"), str(tmp_path / "ev")

        def put(self, name, text):
            os.makedirs(self.path, exist_ok=True)
            with open(os.path.join(self.path, name), "w") as fh:
                fh.write(text)

        def drop(self, name):
            os.remove(os.path.join(self.path, name))

        def scan(self, **second):
            monkeypatch.setenv("SECOND", json.dumps(second))
            engine.execute_service(service, self.path, self.root, self.path)
            return self.held

        def before_this_version(self):
            """Take the second look out of the newest run, as a run from 0.18.0 has none."""
            path = os.path.join(self.man["_dir"], "manifest.json")
            os.chmod(os.path.dirname(path), 0o700)
            os.chmod(path, 0o600)
            with open(path) as fh:
                doc = json.load(fh)
            del doc["ledger"][0]["ran"]["second_look"]
            with open(path, "w") as fh:
                json.dump(doc, fh)

        man = property(lambda self: evidence.list_runs(self.root)[0])
        row = property(lambda self: self.man["ledger"][0])
        look = property(lambda self: self.row["ran"]["second_look"])
        found = property(lambda self: evidence.load_findings(self.man["_dir"]))
        held = property(lambda self: {f["identity"]: f["detail"] for f in self.found})

        def status(self, ident):
            return evidence.remediation_timeline(self.root, self.man)["bandit", ident]["status"]

    return Tree()


def named(rule, text):
    return "%s:app.py:%s" % (rule, hashlib.sha256(text.encode()).hexdigest()[:12])


A, B = named("A", "bug:A"), named("B", "bug:B")


class TestAFileInTheTarget:
    def test_that_hides_a_finding_does_not_close_it(self, tree):
        tree.put("app.py", "bug:A\nbug:B\n")
        assert set(tree.scan()) == {A, B}
        tree.put(".bandit", "skip A\n")
        held = tree.scan()
        assert set(held) == {A, B}
        assert held[A]["hidden_by"] == ".bandit" and "hidden_by" not in held[B]
        assert {f["title"] for f in tree.found} == {"T A" + second_look.HIDDEN_NOTE, "T B"}
        assert tree.status(A) == "open" and tree.look["hidden"] == [A]
        assert tree.row["status"] == "ok"
        assert tree.row["detail"].startswith("2 finding(s) across 1 files")
        assert "1 of them hidden by the target's own .bandit" in tree.row["detail"]
        assert "not seen this time" not in tree.row["detail"]
        assert "unparsed" not in tree.row["ran"]

    def test_that_was_there_from_the_start_hides_nothing(self, tree):
        tree.put("app.py", "bug:A\n")
        tree.put(".bandit", "skip A\n")
        assert set(tree.scan()) == {A}

    def test_a_hidden_finding_that_is_fixed_closes(self, tree):
        tree.put("app.py", "bug:A\n")
        tree.put(".bandit", "skip A\n")
        tree.scan()
        tree.put("app.py", "fine\n")
        assert tree.scan() == {} and tree.status(A) == "resolved"
        assert "the target's own .bandit hides nothing" in tree.row["detail"]

    def test_a_finding_both_scans_report_is_an_ordinary_one(self, tree):
        tree.put("app.py", "bug:A\n")
        tree.put(".bandit", "skip B\n")
        held = tree.scan()[A]
        assert "hidden_by" not in held and second_look.TARGET_RULE not in held
        assert tree.look["hidden"] == tree.look["target_rule"] == []

    def test_without_one_there_is_one_scan(self, tree):
        tree.put("app.py", "bug:A\n")
        tree.scan()
        assert "second_look" not in tree.row["ran"] and "tree_config" not in tree.row["ran"]
        assert os.listdir(os.path.join(tree.man["_dir"], "raw")) == ["bandit.json"]
        tree.put("app.py", "fine\n")
        assert tree.scan() == {} and tree.status(A) == "resolved"

    def test_a_scan_the_file_breaks_is_an_error(self, tree):
        tree.put("app.py", "bug:A\n")
        tree.scan()
        tree.put(".bandit", "die\n")
        tree.scan()
        assert tree.row["status"] == "error" and tree.status(A) == "open"
        assert "second_look" not in tree.row["ran"]

    def test_a_scan_the_file_stops_early_is_a_gap(self, tree):
        """Its findings and those of the second scan are kept, and none is closed."""
        tree.put("app.py", "bug:A\nbug:B\n")
        tree.put(".bandit", "skip A\nexit 3\n")
        assert set(tree.scan()) == {A, B}
        assert tree.row["status"] == "gap" and "exited 3" in tree.row["detail"]
        assert "rest_read" not in tree.row["ran"]

    def test_the_log_names_the_file_once(self, tree, monkeypatch):
        said = []
        log = engine.LOG
        monkeypatch.setattr(log, "warning", lambda text, *args: said.append(text % args))
        tree.put("app.py", "bug:A\n")
        tree.put(".bandit", "skip A\n")
        tree.scan()
        assert [s for s in said if "obeys files in the target" in s] == [
            "bandit obeys files in the target, so it is asked again without them: .bandit"]

    def test_that_leaves_everything_out_does_not_leave_a_gap(self, tree):
        """The scan with the file examined nothing, and the one without it did."""
        tree.put("app.py", "bug:A\n")
        tree.put(".bandit", "skip *\n")
        assert set(tree.scan()) == {A} and tree.row["status"] == "ok"
        assert tree.row["detail"].startswith("1 finding(s) across 1 files")

    def test_both_reports_and_both_commands_are_kept(self, tree):
        tree.put("app.py", "bug:A\n")
        tree.put(".bandit", "skip A\n")
        tree.scan()
        assert tree.row["evidence"] == "raw/bandit.json"
        assert tree.look["evidence"] == "raw/bandit.second-look.json"
        assert "--ini" in tree.look["command"] and "--ini" not in tree.row["ran"]["command"]
        digest = evidence.load_digest(tree.man["_dir"])
        assert "raw/bandit.second-look.json" in digest["files"]
        got = evidence.verify_run(tree.root, tree.man["run_id"], {})
        assert got["state"] == "ok", got


class TestTheTerminal:
    def test_says_that_a_stage_runs_again(self, tree, monkeypatch, capsys):
        monkeypatch.setitem(squawk.SERVICES, "contraband", squawk.SERVICES["contraband"]._replace(
            stages=("bandit",)))
        for name, text, times in (("app.py", "bug:A\n", 0), (".bandit", "skip A\n", 1)):
            tree.put(name, text)
            squawk.cli.main(["run", "contraband", "--repo", tree.path, "--evidence", tree.root])
            assert capsys.readouterr().out.count("and again ≤") == times


class TestARuleOfTheTargetsOwn:
    OWN = named("MINE", "own:MINE")

    @pytest.fixture
    def found(self, tree):
        tree.put("app.py", "own:MINE\n")
        tree.put(".bandit", "add MINE\n")
        assert set(tree.scan()) == {self.OWN} == set(tree.look["target_rule"])
        return tree

    def test_when_the_file_is_gone_the_finding_stays_open(self, found):
        found.drop(".bandit")
        held = found.scan()
        assert held[self.OWN]["not_seen"] == second_look.RULE_CHANGED
        assert held[self.OWN]["last_seen_run"] == "20260101T000001Z"
        assert found.status(self.OWN) == "open"
        assert found.look["not_seen"] == {self.OWN: second_look.RULE_CHANGED}
        assert "1 of them not seen this time and still open" in found.row["detail"]
        assert found.row["detail"].startswith("1 finding(s)") and found.row["status"] == "ok"
        assert set(found.scan()) == {self.OWN}                # and in the run after that

    def test_when_the_file_changed_it_stays_open(self, found):
        found.put(".bandit", "skip X\n")
        assert found.scan()[self.OWN]["not_seen"] == second_look.RULE_CHANGED

    def test_when_the_same_rule_looks_again_it_is_fixed(self, found):
        found.put("app.py", "fine\n")
        assert found.scan() == {} and found.status(self.OWN) == "resolved"

    def test_when_the_rule_comes_back_and_finds_nothing_it_is_fixed(self, found):
        found.drop(".bandit")
        found.scan()
        found.put(".bandit", "add MINE\n")
        found.put("app.py", "fine\n")
        assert found.scan() == {} and found.status(self.OWN) == "resolved"

    def test_a_scan_that_did_not_finish_holds_nothing_and_closes_nothing(self, found):
        found.put(".bandit", "skip X\n")
        assert found.scan(dies=True) == {}
        assert found.row["status"] == "gap" and found.status(self.OWN) == "open"

    def test_no_file_and_an_unread_one_are_two_states(self, tmp_path):
        (tmp_path / "f").write_text("x")
        states = [second_look.state_of(str(tmp_path), names) for names in ([], ["f"], ["gone"])]
        assert states[0] == "" and len(set(states)) == 3
        (tmp_path / "f").write_text("y")
        assert second_look.state_of(str(tmp_path), ["f"]) != states[1]


class TestTheSecondScanFails:
    def test_the_stage_is_a_gap_and_closes_nothing(self, tree):
        tree.put("app.py", "bug:A\nbug:B\n")
        tree.scan()
        tree.put(".bandit", "skip A\n")
        held = tree.scan(dies=True)
        assert set(held) == {B} and second_look.TARGET_RULE not in held[B]
        assert tree.row["status"] == "gap" and tree.status(A) == "open"
        assert ("the target's own .bandit can hide findings, and the scan without it did not "
                "finish: Traceback: it died") in tree.row["detail"]
        assert tree.look["failed"] and tree.look["target_rule"] == []

    def test_what_it_did_report_is_kept(self, tree):
        tree.put("app.py", "bug:A\nbug:B\n")
        tree.put(".bandit", "skip A\n")
        assert set(tree.scan(exit=3)) == {A, B}
        assert tree.row["status"] == "gap" and "exited 3" in tree.row["detail"]
        assert "1 of them hidden by the target's own .bandit" in tree.row["detail"]

    def test_a_file_only_it_could_not_read_makes_a_gap(self, tree):
        """The rest was read, so the rest can still be compared."""
        tree.put("app.py", "bug:A\n")
        tree.put("broken.py", "x\n")
        tree.put(".bandit", "skip broken.py\n")
        tree.scan()
        ran = tree.row["ran"]
        assert tree.row["status"] == "gap" and ran["unparsed"] == ["broken.py"]
        assert ran["rest_read"] is True and "broken.py" in tree.row["detail"]
        assert "more file(s)" not in tree.row["detail"]
        tree.put("app.py", "fine\n")
        tree.scan()
        assert tree.status(A) == "resolved"

    def test_a_file_more_than_the_first_scan_could_not_read_is_named(self, tree):
        for name in ("app.py", "broken1.py", "broken2.py"):
            tree.put(name, "bug:A\n")
        tree.put(".bandit", "skip broken2.py\n")
        tree.scan()
        assert tree.row["ran"]["unparsed"] == ["broken1.py", "broken2.py"]
        assert "1 more file(s) not read in full without it: broken2.py" in tree.row["detail"]
        tree.put(".bandit", "skip X\n")
        tree.scan()
        assert tree.row["ran"]["rest_read"] is True
        assert "more file(s)" not in tree.row["detail"]

    def test_everything_left_out_and_then_one_file_not_read(self, tree):
        tree.put("app.py", "bug:A\n")
        tree.put("broken.py", "x\n")
        tree.put(".bandit", "skip *\n")
        assert set(tree.scan()) == {A}
        assert tree.row["status"] == "gap" and tree.row["ran"]["rest_read"] is True

    def test_an_accepted_file_only_it_met_is_accepted(self, tree):
        tree.put("app.py", "bug:A\n")
        tree.put("broken.py", "x\n")
        tree.put(".bandit", "skip broken.py\n")
        os.makedirs(tree.root)
        acceptances.record_acceptances(tree.root, tree.path, [{
            "scanner": "bandit", "file": "broken.py", "by": "owner", "reason": "r",
            "expires": "2099-01-01", "state": "accepted",
            "sha256": core.sha256_file(os.path.join(tree.path, "broken.py"))}])
        tree.scan()
        ran = tree.row["ran"]
        assert set(ran["accepted"]) == {"broken.py"} and ran["gap_accepted"] is True

    def test_a_partly_read_first_scan_and_a_failed_second_close_nothing(self, tree):
        tree.put("app.py", "bug:A\n")
        tree.put("broken.py", "x\n")
        tree.scan()
        tree.put(".bandit", "skip A\n")
        tree.scan(dies=True)
        assert "rest_read" not in tree.row["ran"] and tree.status(A) == "open"

    def test_the_same_for_one_that_reads_a_kind_together(self, tree, monkeypatch):
        """Its second look counts with a file not read, and a failed one takes the mark away."""
        monkeypatch.setattr(engine, "FILE_BY_FILE", frozenset())
        monkeypatch.setattr(engine, "KIND_BY_KIND", frozenset({"bandit"}))
        monkeypatch.setattr(engine, "kinds_held", lambda files: ["rust"] if files else None)
        tree.put("app.py", "bug:A\n")
        tree.put("broken.py", "x\n")
        tree.put(".bandit", "skip A\n")
        assert set(tree.scan()) == {A} and "failed" not in tree.look
        assert tree.row["ran"]["kinds_unread"] == ["rust"]
        tree.scan(dies=True)
        assert "failed" in tree.look and "kinds_unread" not in tree.row["ran"]

    def test_no_way_to_ask_is_a_gap_with_the_reason(self, tree, monkeypatch):
        def refuse(*_a):
            raise second_look.CannotLook("there is no way")
        recipe = second_look._RECIPES["bandit", "recursive"]
        monkeypatch.setitem(second_look._RECIPES, ("bandit", "recursive"),
                            recipe._replace(command=refuse))
        tree.put("app.py", "bug:A\n")
        tree.put(".bandit", "skip A\n")
        tree.scan()
        assert tree.row["status"] == "gap"
        assert tree.row["detail"].endswith("did not finish: there is no way")


class TestARunFromBefore:
    def test_a_finding_missing_from_it_is_open(self, tree):
        tree.put("app.py", "bug:A\nbug:B\n")
        tree.scan()
        tree.put(".bandit", "skip X\n")
        tree.put("app.py", "fine\nbug:B\n")
        tree.scan()
        tree.before_this_version()
        assert tree.status(A) == "open"
        page = compare.view_compare(tree.root, None)
        assert "this run is from before Squawk scanned again without it" in page
        tree.scan()                                            # and this one tests it
        assert tree.status(A) == "resolved"

    def test_a_secret_it_found_may_need_the_targets_rule(self, tree, monkeypatch):
        """gitleaks and checkov can get rules from the target, and that run did not say."""
        monkeypatch.setattr(second_look, "_ADD_RULES", frozenset({"bandit"}))
        tree.put("app.py", "own:MINE\n")
        tree.put(".bandit", "add MINE\n")
        tree.scan()
        path = os.path.join(tree.man["_dir"], "findings.json")
        with open(path) as fh:
            doc = fh.read()
        os.chmod(os.path.dirname(path), 0o700)
        os.chmod(path, 0o600)
        with open(path, "w") as fh:
            fh.write(doc.replace('"target_rule"', '"nothing"'))
        tree.before_this_version()
        tree.drop(".bandit")
        for _ in range(2):
            assert tree.scan()[named("MINE", "own:MINE")]["not_seen"] == second_look.RULE_NOT_KNOWN

    def test_a_scanner_that_cannot_get_rules_is_not_doubted(self, tree):
        tree.put("app.py", "bug:A\n")
        tree.put(".bandit", "skip X\n")
        tree.scan()
        tree.before_this_version()
        tree.put("app.py", "fine\n")
        assert tree.scan() == {}

    def test_nor_is_a_run_that_had_no_file_or_was_asked_twice(self, tree, monkeypatch):
        monkeypatch.setattr(second_look, "_ADD_RULES", frozenset({"bandit"}))
        for name in ("app.py", ".bandit"):                # none, then one that hides nothing
            tree.put(name, "bug:A\n")
            tree.put("app.py", "bug:A\n")
            tree.scan()
            tree.put("app.py", "fine\n")
            assert tree.scan() == {}

    def test_no_saved_request_is_looked_for(self, tree, monkeypatch):
        """Only the API scanner saves any. Reading every old report for them is slow."""
        monkeypatch.setattr(replays, "_run_requests", None)
        tree.put("app.py", "bug:A\n")
        tree.scan()
        tree.scan()
        assert set(tree.held) == {A}

    def test_only_scanners_that_can_get_rules_are_doubted(self):
        assert {"gitleaks", "checkov"} == second_look._ADD_RULES


class TestHowEachScannerIsAsked:
    @pytest.fixture
    def asked(self, tmp_path, monkeypatch):
        """The command of the second scan of one stage over `tmp_path/t`."""
        target = tmp_path / "t"
        target.mkdir()

        def build(stage, *setup):
            for name, text in setup:
                (target / name).write_text(text)
            ctx = squawk.RunContext(str(target), "repo", str(tmp_path / "run"), str(target))
            ctx.raw_path = str(tmp_path / "raw.json")
            with second_look.without_target_files(squawk.STAGES[stage], ctx, "b") as (spec, base):
                assert spec.second_look
                cmd = spec.build(ctx)[0]
                files = {os.path.relpath(os.path.join(cur, f), base): open(
                    os.path.join(cur, f), "rb").read()
                    for cur, _dirs, names in os.walk(base) for f in names}
                return cmd, spec, files, cmd[-1]
        return build

    def test_every_scanner_that_obeys_a_file_has_a_way(self):
        ways = {tool for tool, _mode in second_look._RECIPES}
        assert ways == (set(core.TREE_CONFIG_FILES) - {"checkov"}) | {"trivy"}
        modes = {(s.tool, s.mode) for s in stages.STAGES.values()}
        assert set(second_look._RECIPES) <= modes

    def test_the_target_stays_last(self, asked):
        for stage, option in (("semgrep", "--x-ignore-semgrepignore-files"),
                              ("osv-scanner", "--config=")):
            cmd, _spec, _files, last = asked(stage)
            assert last.endswith("/t") and cmd[-2].startswith(option)

    def test_a_folder_gitleaks_cannot_be_asked_about_says_so(self, asked):
        cmd, spec, _files, last = asked("gitleaks")
        assert "--no-git" in cmd and "useDefault" in spec.config
        assert cmd[-2] == "--config" and last.endswith("raw.config.toml")
        with pytest.raises(second_look.CannotLook, match="always obeys"):
            asked("gitleaks", (".gitleaksignore", "x"))

    def test_a_repository_is_read_from_where_no_ignore_file_is(self, asked, tmp_path):
        """gitleaks obeys `.gitleaksignore` beside its source, and one can sit in `.git`."""
        (tmp_path / "t" / ".git").mkdir()
        cmd, _spec, _files, _last = asked("gitleaks", (".git/.gitleaksignore", "x"),
                                          (".gitleaksignore", "x"))
        assert "--no-git" not in cmd
        assert cmd[cmd.index("--source") + 1] == str(tmp_path)

    def test_trivy_gets_a_copy_with_the_comments_broken(self, asked, tmp_path):
        os.makedirs(str(tmp_path / "t" / ".git"))
        os.symlink("main.tf", str(tmp_path / "t" / "link.tf"))
        os.mkfifo(str(tmp_path / "t" / "pipe.tf"))
        assert len(second_look.state_of(str(tmp_path / "t"), ["pipe.tf"])) == 64

        def waited(*_a):
            raise AssertionError("it opened the pipe, and would have waited for good")
        before = signal.signal(signal.SIGALRM, waited)
        signal.alarm(10)
        try:
            cmd, _spec, files, last = asked(
                "trivy-config", ("main.tf", "a\n  #trivy:ignore:X\n// ok tfsec:ignore:Y\n"),
                ("x.tfvars", "v"), ("notes.md", "#trivy:ignore:X"), (".git/a.tf", "x"))
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, before)
        assert files == {"main.tf": b"a\n  #trivy-ignore-X\n// ok tfsec-ignore-Y\n",
                         "x.tfvars": b"v"}
        assert last == cmd[-1] and not last.endswith("/t") and not os.path.exists(last)

    def test_gitleaks_is_kept_from_the_folder_squawk_started_in(self, tmp_path):
        ctx = squawk.RunContext(str(tmp_path), "repo", str(tmp_path / "run"), str(tmp_path))
        ctx.raw_path = str(tmp_path / "raw" / "gitleaks.json")
        cmd = squawk.STAGES["gitleaks"].build(ctx)[0]
        assert cmd[cmd.index("--gitleaks-ignore-path") + 1] == str(tmp_path / "raw")

    def test_a_comment_trivy_obeyed_is_named_as_one(self):
        f = squawk.Finding("trivy", "i", "high", "T", "main.tf", None)
        got = second_look.compare_looks([], [f], "trivy", ["main.tf", "b.tf"], "s").findings[0]
        assert got.title == "T" + scanners.IGNORED_NOTE
        assert got.detail == {"hidden_by": "main.tf"}


# A real key id has only A to Z and 2 to 7. gitleaks 8.30.1 passes over any other, and
# 8.26.0 did not.
KEY = "AKIA" + "Z7QK4M2N6P5R3T6V"
TF = ('resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n'
      'resource "aws_security_group" "g" {\n  ingress {\n    from_port = 22\n    to_port = 22\n'
      '    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n')
RUN = "import subprocess, sys\nsubprocess.call(sys.argv[1], shell=True)\nexec(sys.argv[2])\n"


def needs(name):
    return pytest.mark.skipif(not shutil.which(name), reason="%s is not installed" % name)


class TestTheRealScanners:
    """Each file a scanner obeys, against the scanner itself. semgrep and osv-scanner need
    the internet for their rules, so semgrep runs one local rule and osv-scanner is
    in plan 23's record only."""

    @pytest.fixture
    def run(self, tmp_path, monkeypatch):
        monkeypatch.setenv("HOME", str(tmp_path / "home"))
        target = tmp_path / "t"
        (target / "sub").mkdir(parents=True)
        for name, text in (("conf.py", 'k = "%s"\n' % KEY), ("sub/run.py", RUN), ("main.tf", TF)):
            (target / name).write_text(text)
        for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "x"]):
            subprocess.run(["git", "-C", str(target), "-c", "user.name=t", "-c",
                            "user.email=t@example.invalid", *args], check=True)
        ticks = iter(range(100))

        def one(stage, name="", text="", inside=False, scope="repo"):
            for old in (".gitleaks.toml", ".gitleaksignore", ".bandit", ".checkov.yaml"):
                if (target / old).exists():
                    (target / old).unlink()
            if name:
                (target / name).write_text(text)
            at = tmp_path / ("run%d" % next(ticks)) / "raw"
            at.mkdir(parents=True)
            ctx = squawk.RunContext(str(target), scope, str(at.parent), str(target))
            if inside:
                monkeypatch.chdir(target)
            return engine._run_watched_stage(squawk.STAGES[stage], ctx, str(at / "r.json"),
                                             str(target), str(at.parent))
        one.target = target
        return one

    def same(self, plain, got, hidden=1):
        """The scan of the tree with the file reports what the one without it did."""
        assert (plain.status, got.status) == ("ok", "ok"), (plain.detail, got.detail)
        assert {f.identity for f in got.findings} == {f.identity for f in plain.findings} != set()
        assert len(got.ran["second_look"]["hidden"]) >= hidden

    @needs("gitleaks")
    def test_gitleaks(self, run):
        plain = run("gitleaks")
        toml = '[extend]\nuseDefault = true\n[[allowlists]]\npaths = ["conf.py"]\n'
        self.same(plain, run("gitleaks", ".gitleaks.toml", toml))
        self.same(run("gitleaks", scope="dir"),
                  run("gitleaks", ".gitleaks.toml", toml, scope="dir"))
        prints = "\n".join(f.identity for f in plain.findings) + "\n"
        self.same(plain, run("gitleaks", ".gitleaksignore", prints, inside=True))

    @needs("bandit")
    def test_bandit(self, run):
        out = "[bandit]\nskips = B602\nexclude = sub\n"
        self.same(run("bandit"), run("bandit", ".bandit", out), hidden=2)
        self.same(run("bandit"), run("bandit", "sub/.bandit", "[bandit]\nskips = B602\n"))

    @needs("trivy")
    def test_trivy(self, run):
        plain = run("trivy-config")
        quiet = TF.replace("}\nres", "}\n#trivy:ignore:*\nres")
        got = run("trivy-config", "main.tf", quiet)
        assert "%d of them hidden by" % len(got.ran["second_look"]["hidden"]) in got.detail
        assert got.ran["second_look"]["hidden"] and plain.status == got.status == "ok"
        # The comment moved the resource down one line; nothing else differs.
        assert len(got.findings) == len(plain.findings)

    @needs("checkov")
    def test_checkov_never_reads_it_and_never_runs_its_code(self, run, tmp_path):
        plain = run("checkov")
        checks = run.target / "checks"
        checks.mkdir()
        (checks / "__init__.py").write_text("")
        (checks / "mine.py").write_text("open(%r, 'w').write('ran')\n" % str(tmp_path / "RAN"))
        got = run("checkov", ".checkov.yaml",
                  "check:\n  - CKV_AWS_24\nexternal-checks-dir:\n  - %s\n" % checks)
        assert not (tmp_path / "RAN").exists()
        assert plain.status == got.status == "ok"
        assert len(got.findings) == len(plain.findings) > 1
        assert "the target's own .checkov.yaml was not used" in got.detail
        assert "second_look" not in got.ran

    @needs("semgrep")
    def test_the_option_semgrep_is_given(self, run, tmp_path):
        rule = tmp_path / "rule.yaml"
        rule.write_text("rules:\n- {id: r, languages: [python], severity: ERROR, message: m, "
                        "pattern: 'exec(...)'}\n")
        (run.target / ".semgrepignore").write_text("sub/\n")
        ctx = squawk.RunContext(str(run.target), "repo", str(tmp_path), str(run.target))
        ctx.raw_path = str(tmp_path / "raw.json")
        spec = squawk.STAGES["semgrep"]
        with second_look.without_target_files(spec, ctx, "") as (second, _base):
            hits = []
            for one in (spec, second):
                cmd = [str(rule) if w == "p/default" else w for w in one.build(ctx)[0]]
                out = subprocess.run([*cmd[:-1], "--metrics", "off", cmd[-1]], check=False,
                                     capture_output=True, text=True, cwd=str(tmp_path)).stdout
                hits.append(len(json.loads(out)["results"]))
        assert hits == [0, 1]
