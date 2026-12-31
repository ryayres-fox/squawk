"""A scan with other settings than the one before it cannot close a finding by itself."""

import json
import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk
from squawk import decisions, engine, evidence, narrower, report, settings
from squawk.web import compare, history

# A bandit of a few lines. It reports each `bug:NAME:LEVEL` in a Python file, and with
# `-lll` only the HIGH ones, as the real one does.
FAKE = """#!%s
import json, os, sys
args = sys.argv[1:]
if "--version" in args:
    print("bandit 1.8.0"); sys.exit()
tree = args[args.index("-r") + 1]
rows, files = [], {}
names = [os.path.relpath(os.path.join(d, f), tree) for d, _, fs in os.walk(tree) for f in fs]
for name in sorted(n for n in names if n.endswith(".py") and ".git" not in n):
    files[name] = {}
    for n, line in enumerate(open(os.path.join(tree, name)), 1):
        kind, what, level = (line.strip() + "::").split(":")[:3]
        if kind == "bug" and (level == "HIGH" or "-lll" not in args):
            rows.append({"test_id": what, "filename": os.path.join(tree, name), "line_number": n,
                         "line_range": [n], "code": "%%d %%s" %% (n, line),
                         "issue_severity": level, "issue_text": "T " + what})
if "-c" in args:
    skips = open(args[args.index("-c") + 1]).read().split()
    rows = [r for r in rows if r["test_id"] not in skips]
print(json.dumps({"results": rows, "metrics": dict(files, _totals={}), "errors": []}))
sys.exit(int(bool(rows)))
""" % sys.executable


@pytest.fixture
def tree(tmp_path, monkeypatch, capsys):
    """A folder with a high and a low finding, a profile, and what the runs then say."""
    bins = tmp_path / "bin"
    bins.mkdir()
    (bins / "bandit").write_text(FAKE)
    (bins / "bandit").chmod(0o755)
    monkeypatch.setenv("PATH", "%s:%s" % (bins, os.environ["PATH"]))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "none"))
    ticks = iter(range(1, 60))
    monkeypatch.setattr(engine, "run_id", lambda scope: "20260101T0000%02dZ" % next(ticks))
    monkeypatch.setitem(squawk.SERVICES, "contraband",
                        squawk.SERVICES["contraband"]._replace(stages=("bandit",)))
    (tmp_path / "tree").mkdir()
    (tmp_path / "ev").mkdir()

    class Tree:
        path, root = str(tmp_path / "tree"), str(tmp_path / "ev")

        def code(self, *lines):
            (tmp_path / "tree" / "a.py").write_text("".join(x + "\n" for x in lines))

        def args(self, *extra):
            (tmp_path / "ev" / "squawk.toml").write_text(
                "[scanners.bandit]\nextra_args = %s\n" % json.dumps(list(extra)))

        def is_now(self, version):
            (bins / "bandit").write_text(FAKE.replace("bandit 1.8.0", "bandit " + version))

        def scan(self):
            """One run. {rule: status} for all this target's findings after it."""
            engine.execute_service(squawk.SERVICES["contraband"], self.path, self.root, self.path,
                                   session="S")
            return self.states()

        def states(self):
            return {k[1].split(":")[0]: v["status"] for k, v in
                    evidence.remediation_timeline(self.root, self.newest).items()}

        @property
        def newest(self):
            return evidence.list_runs(self.root)[0]

        @property
        def row(self):
            return self.newest["ledger"][0]

        def found(self):
            return {f["identity"].split(":")[0]: f
                    for f in evidence.load_findings(self.newest["_dir"])}

        def accept(self, *more):
            capsys.readouterr()
            code = squawk.main(["accept-settings", "--target", self.path, "--evidence",
                                self.root, *more])
            said = capsys.readouterr()
            return code, said.out + said.err

        MEANT = ("--scanner", "bandit", "--by", "platform lead", "--reason", "High only.")

    out = Tree()
    out.code("bug:BIG:HIGH", "bug:SMALL:LOW")
    return out


OPEN = {"BIG": "open", "SMALL": "open"}


class TestANarrowerScan:
    def test_what_it_leaves_out_stays_open_and_says_why(self, tree):
        assert tree.scan() == OPEN
        tree.args("-lll")
        assert tree.scan() == OPEN
        assert "1 of them this scan did not look for" in tree.row["detail"]
        small = tree.found()["SMALL"]
        assert small["detail"]["not_seen"] == (
            "bandit ran with other settings: `-lll` was added")
        assert small["detail"]["last_seen_run"] == "20260101T000001Z"
        page = compare.view_compare(tree.root, None)
        assert "0 remediated" in page and "1 coverage change<" in page
        assert "`-lll` was added" in page

    def test_it_stays_open_run_after_run(self, tree):
        tree.scan()
        tree.args("-lll")
        for _ in range(3):
            assert tree.scan() == OPEN

    def test_what_it_still_looks_for_is_fixed(self, tree):
        tree.scan()
        tree.args("-lll")
        tree.code("bug:SMALL:LOW")
        assert tree.scan()["BIG"] == "open", "seen only without the option"
        tree.args()
        assert tree.scan()["BIG"] == "resolved"

    def test_a_finding_the_new_settings_saw_can_be_fixed_under_them(self, tree):
        tree.scan()
        tree.args("-lll")
        tree.scan()
        tree.code("bug:SMALL:LOW")
        assert tree.scan() == {"BIG": "resolved", "SMALL": "open"}

    def test_the_old_settings_answer_again(self, tree):
        tree.scan()
        tree.args("-lll")
        tree.scan()
        tree.args()
        assert tree.scan() == OPEN
        assert "not_seen" not in tree.found()["SMALL"]["detail"]
        tree.args("-lll")
        tree.code("bug:BIG:HIGH")
        assert tree.scan()["SMALL"] == "open"
        tree.args()
        assert tree.scan() == {"BIG": "open", "SMALL": "resolved"}

    def test_the_first_run_can_be_pruned(self, tree):
        """The finding carries the settings it was seen with."""
        tree.scan()
        tree.args("-lll")
        tree.scan()
        first = evidence.list_runs(tree.root)[-1]["_dir"]
        os.rename(first, tree.root + "-gone")
        assert tree.scan() == OPEN
        assert tree.scan() == OPEN

    def test_a_run_sealed_before_this_was_kept_is_judged_too(self, tree):
        """Up to 0.19.0 a run lost what its settings left out."""
        tree.scan()
        tree.args("-lll")
        tree.scan()
        for name in ("findings.json", "identities.json", "manifest.json"):
            path = os.path.join(tree.newest["_dir"], name)
            with open(path) as fh:
                held = json.load(fh)
            if name == "findings.json":
                held = [f for f in held if not f["identity"].startswith("SMALL")]
            elif name == "identities.json":
                held["bandit"] = [i for i in held["bandit"] if not i.startswith("SMALL")]
            else:
                for key in ("other_settings", "limits", "version"):
                    del held["ledger"][0]["ran"][key]
            os.chmod(path, 0o600)
            with open(path, "w") as fh:
                json.dump(held, fh)
        assert tree.states() == OPEN
        page = compare.view_compare(tree.root, None)
        assert "0 remediated" in page and "still open (bandit ran with other settings" in page


class TestAFileOfSettings:
    """The command stays the same, and a file it names does not."""

    @pytest.fixture
    def conf(self, tree, tmp_path):
        path = tmp_path / "bandit.txt"
        path.write_text("")
        tree.args("-c", str(path))
        return path

    def test_a_line_added_to_it_closes_nothing(self, tree, conf):
        assert tree.scan() == OPEN
        conf.write_text("SMALL")
        assert tree.scan() == OPEN and tree.scan() == OPEN
        assert tree.found()["SMALL"]["detail"]["not_seen"] == (
            "bandit ran with other settings: what is in %s changed" % conf)

    def test_the_same_file_closes_what_is_fixed(self, tree, conf):
        tree.scan()
        tree.code("bug:SMALL:LOW")
        assert tree.scan() == {"BIG": "resolved", "SMALL": "open"}

    def test_a_run_from_before_this_was_kept(self, tree, conf, monkeypatch):
        """It cannot say what was in the file. Alone it is taken to be the same file, and
        next to a run that can say, it does not count."""
        with monkeypatch.context() as patch:
            patch.setattr(engine, "files_used", lambda *_a: {})
            tree.scan()
        tree.code("bug:SMALL:LOW")
        assert tree.scan() == {"BIG": "resolved", "SMALL": "open"}
        conf.write_text("SMALL")
        assert tree.scan()["SMALL"] == "open"

    def test_the_change_can_be_accepted_and_the_next_one_cannot(self, tree, conf):
        tree.scan()
        conf.write_text("SMALL")
        tree.scan()
        assert tree.accept(*tree.MEANT)[0] == 0
        assert tree.scan() == {"BIG": "open", "SMALL": "unchecked"}
        conf.write_text("SMALL BIG")
        assert tree.scan()["BIG"] == "open"

    def test_what_was_accepted_before_the_files_were_kept_holds(self):
        """The hash of settings without one is the one 0.21.0 made of them."""
        held = settings.Settings(("-lll",), {}, {}, ())
        assert narrower.settings_digest(held) == (
            "29e62e51604830ca182798ef927a6a92c953af6d304bf78d37d5cd06e15b733b")

    def test_which_files_count(self, tmp_path):
        """Not a cache, an output or a list of what to leave out, and no folder scanned."""
        tree, rules, conf = tmp_path / "tree", tmp_path / "rules", tmp_path / "tree" / "x.toml"
        for folder in (tree, rules):
            folder.mkdir()
            (folder / "a.yml").write_text("a")
        conf.write_text("x")
        other = tmp_path / "other.yaml"
        other.write_text("x")
        args = ["--config", str(rules), "--conf=%s,%s" % (conf, tmp_path / "none"), "relative",
                "--cache-dir", str(other), "--skip-dirs=%s" % other, "-o", str(other),
                "--tree", str(tree), "--severity", "HIGH"]
        got = settings.files_used("trivy", args, str(tree))
        assert set(got) == {str(rules), str(conf)}
        (rules / "b.yml").write_text("b")
        assert settings.files_used("trivy", args, str(tree))[str(rules)] != got[str(rules)]

    def test_the_scanners_own_file_at_home(self, tmp_path, monkeypatch):
        """nuclei writes its ignore file again with every update, and a comment is no change."""
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
        conf = tmp_path / ".checkov.yaml"
        conf.write_text("skip-check:\n- A\n")
        one = settings.files_used("checkov", [], "/x")
        assert set(one) == {"~/.checkov.yaml"}
        conf.write_text("# mine\n\nskip-check: # these\n- A\n")
        assert settings.files_used("checkov", [], "/x") == one
        conf.write_text("skip-check:\n- A\n- B\n")
        assert settings.files_used("checkov", [], "/x") != one
        assert settings.files_used("bandit", [], "/x") == {}
        ignore = tmp_path / ".config" / "nuclei" / ".nuclei-ignore"
        ignore.parent.mkdir(parents=True)
        ignore.write_text("tags: [a]\n")
        assert set(settings.files_used("nuclei", [], "/x")) == {"~/.config/nuclei/.nuclei-ignore"}


class TestAFolderGitStoppedTracking:
    """A `.venv` git tracks is scanned as the project's own code, and an untracked one is
    left out."""

    def git(self, tree, *args):
        subprocess.run(["git", "-C", tree.path, *args], check=True, capture_output=True)

    @pytest.fixture
    def tracked(self, tree):
        folder = os.path.join(tree.path, ".venv-tools")
        os.mkdir(folder)
        with open(os.path.join(folder, "b.py"), "w") as fh:
            fh.write("bug:DEEP:HIGH\n")
        self.git(tree, "init", "-q")
        self.git(tree, "add", "-f", ".")
        assert tree.scan() == dict(OPEN, DEEP="open")
        return os.path.join(folder, "b.py")

    def test_its_findings_stay_open_and_say_why(self, tree, tracked):
        self.git(tree, "rm", "-rq", "--cached", ".venv-tools")
        for _ in range(2):
            assert tree.scan() == dict(OPEN, DEEP="open")
            assert tree.found()["DEEP"]["detail"]["not_seen"] == (
                "no finding is kept in .venv-tools, which git no longer tracks")

    def test_one_whose_file_is_gone_is_fixed(self, tree, tracked):
        self.git(tree, "rm", "-rqf", ".venv-tools")
        assert not os.path.exists(tracked)
        assert tree.scan() == dict(OPEN, DEEP="resolved")

    def test_one_that_was_fixed_while_tracked_is_fixed(self, tree, tracked):
        with open(tracked, "w") as fh:
            fh.write("\n")
        assert tree.scan() == dict(OPEN, DEEP="resolved")

    def test_one_a_scan_of_the_history_still_reports_is_open(self, tree, tracked, tmp_path):
        """Its file is gone, and the scanner found it in a commit."""
        ctx = squawk.RunContext(str(tmp_path / "none"), "repo", str(tmp_path / "r"),
                                str(tmp_path / "none"))
        row = {"scanner": "gitleaks", "identity": "a", "path": ".venv-old/b.py"}
        assert narrower._out_of_sight(row, [], ctx) == ""
        ctx.dropped.add(("gitleaks", "a"))
        assert "no longer tracks" in narrower._out_of_sight(row, [], ctx)

    def test_what_a_run_drops_is_noted(self, tmp_path):
        """In an image there is no file on this machine to tell it by."""
        ctx = squawk.RunContext("x:1", "image", str(tmp_path / "r"), str(tmp_path))
        found = [squawk.Finding("trivy", i, "high", "t", p)
                 for i, p in (("a", ".venv-old/b.py"), ("b", "b.py"))]
        assert [f.identity for f in engine._without_vendored(found, ctx)] == ["b"]
        assert ctx.dropped == {("trivy", "a")}

    def test_one_the_scanner_did_not_report_is_known_by_its_file(self, tmp_path):
        (tmp_path / ".venv-old").mkdir()
        (tmp_path / ".venv-old" / "b.py").write_text("x")
        ctx = squawk.RunContext(str(tmp_path), "repo", str(tmp_path / "r"), str(tmp_path))
        row = {"scanner": "semgrep", "identity": "a", "path": ".venv-old/b.py"}
        assert "no longer tracks" in narrower._out_of_sight(row, [], ctx)


class TestAFileAScannerListsOnlyAtTimes:
    ROWS = ({"tool": "checkov", "ran": {"perhaps_unread": ["play.yml"]}},
            {"tool": "trivy", "ran": {"perhaps_unread": ["play.yml"]}})

    @pytest.mark.parametrize("finding, held", [
        ({"scanner": "checkov", "identity": "CKV_ANSIBLE_1:play.yml:a"}, True),
        ({"scanner": "checkov", "identity": "CKV_SECRET_6:play.yml:a"}, False),
        ({"scanner": "trivy", "identity": "AWS-0086:play.yml", "title": "No block"}, True),
        ({"scanner": "trivy", "identity": "x:play.yml:1", "title": "secret: x"}, False),
        ({"scanner": "bandit", "identity": "B1:play.yml"}, False),
        ({"scanner": "checkov", "identity": "CKV_A:b.yml:a", "path": "b.yml"}, False)])
    def test_its_configuration_findings_stay_open(self, tmp_path, finding, held):
        ctx = squawk.RunContext(str(tmp_path), "repo", str(tmp_path / "r"), str(tmp_path))
        why = narrower._out_of_sight(dict({"path": "play.yml"}, **finding), list(self.ROWS), ctx)
        assert ("did not say whether it read play.yml" in why) is held


class TestAnAcceptedChange:
    def _narrow(self, tree):
        tree.scan()
        tree.args("-lll")
        tree.scan()

    def test_it_is_listed_then_accepted(self, tree):
        assert "No change of settings" in tree.accept()[1]
        self._narrow(tree)
        code, said = tree.accept()
        assert code == 0
        assert "waiting   bandit recursive · 1 finding(s) stay open: `-lll` was added" in said
        assert tree.accept(*tree.MEANT)[0] == 0
        assert tree.states() == OPEN, "a run already made keeps its result"
        assert "accepted  bandit recursive · by platform lead" in tree.accept()[1]
        assert "waiting" not in tree.accept()[1]

    def test_the_finding_is_no_longer_checked_and_never_fixed(self, tree):
        self._narrow(tree)
        tree.accept(*tree.MEANT)
        for _ in range(2):
            assert tree.scan() == {"BIG": "open", "SMALL": "unchecked"}
            assert "SMALL" not in tree.found()
            assert tree.row["ran"]["settings_accepted"]["reason"] == "High only."
        page = history.view_history(tree.root)
        assert "1 no longer checked" in page and "0 resolved" in page
        [small] = [h for k, h in evidence.remediation_timeline(tree.root, tree.newest).items()
                   if k[1].startswith("SMALL")]
        assert small["unchecked_in"] == "20260101T000003Z", "the first run that left it out"
        assert "0 remediated" in compare.view_compare(tree.root, None)

    def test_the_run_that_drops_it_calls_it_no_longer_checked(self, tree):
        self._narrow(tree)
        tree.accept(*tree.MEANT)
        tree.scan()
        newer, older = evidence.list_runs(tree.root)[:2]
        diff = evidence.diff_runs(older, newer)["bandit"]
        assert diff["removed"] == [] and len(diff["unchecked"]) == 1
        assert history.view_history(tree.root).count("1 no longer checked") == 2, (
            "the total, and what this run changed")
        page = compare.view_compare(tree.root, None)
        assert "0 remediated" in page and "no longer checked" in page

    def test_it_opens_again_when_a_scan_reports_it(self, tree):
        self._narrow(tree)
        tree.accept(*tree.MEANT)
        tree.scan()
        tree.args()
        assert tree.scan() == OPEN
        when = evidence.remediation_timeline(tree.root, tree.newest)
        assert {v["first_seen"] for v in when.values()} == {"20260101T000001Z"}

    def test_it_is_fixed_when_the_old_settings_miss_it(self, tree):
        self._narrow(tree)
        tree.accept(*tree.MEANT)
        tree.scan()
        tree.args()
        tree.code("bug:BIG:HIGH")
        assert tree.scan()["SMALL"] == "resolved"

    def test_it_covers_these_settings_and_no_others(self, tree):
        self._narrow(tree)
        tree.accept(*tree.MEANT)
        tree.scan()
        tree.args("-lll", "--quiet")
        assert tree.scan()["SMALL"] == "open"

    def test_it_covers_this_target_and_no_other(self, tree):
        self._narrow(tree)
        tree.accept(*tree.MEANT)
        assert narrower.accepted_settings(tree.root, tree.path)
        assert narrower.accepted_settings(tree.root, tree.path + "2") == {}
        assert tree.accept("--target", tree.path + "2")[1].startswith("No change of settings")

    def test_only_the_newest_run_of_a_service_counts(self, tree):
        self._narrow(tree)
        tree.args()
        tree.scan()
        assert tree.accept()[1].startswith("No change of settings")

    def test_a_folder_can_be_given_the_short_way(self, tree, monkeypatch):
        self._narrow(tree)
        monkeypatch.chdir(os.path.dirname(tree.path))
        assert "1 finding(s) stay open" in tree.accept("--target", "tree")[1]

    def test_it_can_be_withdrawn(self, tree):
        self._narrow(tree)
        tree.accept(*tree.MEANT)
        tree.scan()
        assert tree.accept(*tree.MEANT, "--withdraw")[0] == 0
        assert tree.scan() == OPEN

    @pytest.mark.parametrize("args, says", [
        (["--scanner", "trivy", "--by", "a", "--reason", "b"], "no change of settings"),
        (["--scanner", "bandit", "--reason", "b"], "a role and a reason"),
        (["--scanner", "bandit", "--by", "a"], "a role and a reason"),
        (["--scanner", "bandit", "--by", "a", "--reason", "x" * (decisions.NOTE_CAP + 1)],
         "longer than"),
        (["--scanner", "bandit", "--by", "a", "--reason", "b", "--withdraw"],
         "no accepted settings"),
    ])
    def test_what_is_refused_writes_nothing(self, tree, args, says):
        self._narrow(tree)
        code, said = tree.accept(*args)
        assert code == 2 and says in said
        assert not os.path.exists(narrower.accepted_settings_path(tree.root))

    def test_a_record_that_was_edited_counts_for_nothing(self, tree):
        self._narrow(tree)
        tree.accept(*tree.MEANT)
        tree.accept(*tree.MEANT)
        path = narrower.accepted_settings_path(tree.root)
        with open(path) as fh:
            text = fh.read()
        with open(path, "w") as fh:
            fh.write(text.replace("High only.", "Low only.", 1))
        assert tree.scan() == OPEN
        assert tree.accept(*tree.MEANT)[0] == 1
        checked = squawk.verify_root(tree.root)
        assert checked["settings"]["state"] == "broken" and checked["exit"] == 1

    def test_a_line_that_accepts_nothing_breaks_the_record(self, tree):
        squawk.append_chained(narrower.accepted_settings_path(tree.root),
                              {"v": 2, "target": tree.path, "state": "accepted"})
        assert "accepts no settings" in narrower.verify_accepted_settings(tree.root)["detail"]
        assert narrower.verify_accepted_settings(tree.root)["events"] == []

    @pytest.mark.parametrize("flag", ["--scanner=x", "--by=x", "--withdraw"])
    def test_its_options_go_with_nothing_else(self, flag, capsys):
        assert squawk.main(["services", flag]) == 2
        assert "accept-settings" in capsys.readouterr().err

    def test_the_report_calls_it_no_longer_checked(self, tree):
        """It takes any later run of the service without the finding for a fix."""
        def said():
            [row] = [r for r in report.share_model(tree.root, "S", today="2026-01-02")["scanner"]
                     if r["rule"] == "SMALL"]
            return row["status"], row["decision"]
        tree.scan()
        tree.args("-lll")
        tree.scan()
        assert said()[0] == "open"
        tree.accept(*tree.MEANT)
        tree.scan()
        assert said() == ("no longer checked", "its scan looks for less, accepted by platform "
                          "lead: High only. (run 20260101T000003Z)")
        sla = report.share_model(tree.root, "S", today="2026-01-02")["sla"]
        assert [(r["severity"], r["decided"], r["fixed"]) for r in sla["rows"]][-1] == (
            "low", 1, 0)
        tree.args()
        tree.code("bug:BIG:HIGH")
        tree.scan()
        assert said()[0] == "fixed"

    def test_the_report_calls_a_finding_fixed_that_was_held_open_before(self, tree):
        """The last run to hold it had not looked for it. A later one did."""
        self._narrow(tree)
        tree.args()
        tree.code("bug:BIG:HIGH")
        tree.scan()
        [row] = [r for r in report.share_model(tree.root, "S", today="2026-01-02")["scanner"]
                 if r["rule"] == "SMALL"]
        assert row["status"] == "fixed" and "run 20260101T000003Z" in row["decision"]

    def test_a_prune_keeps_the_last_run_that_saw_it(self, tree):
        self._narrow(tree)
        tree.accept(*tree.MEANT)
        tree.scan()
        kept = squawk.protections(tree.root)
        assert ("the last run to see a finding that is no longer checked", "drop") in (
            kept["20260101T000001Z"])


class TestTheVersion:
    def test_it_is_recorded_and_shown_and_holds_nothing_open(self, tree):
        tree.scan()
        assert tree.row["ran"]["version"] == "bandit 1.8.0"
        tree.is_now("1.9.0")
        tree.code("bug:BIG:HIGH")
        assert tree.scan() == {"BIG": "open", "SMALL": "resolved"}
        page = compare.view_compare(tree.root, None)
        assert "1 remediated" in page
        assert "version bandit 1.8.0, now bandit 1.9.0" in page


def held(args=(), files=None, own=(), **limits):
    return settings.Settings(tuple(args), limits, files or {}, tuple(own))


class TestWhatCounts:
    @pytest.mark.parametrize("was, now, identity, words", [
        (held(nmap_top_ports=1000), held(nmap_top_ports=10), "tcp/8000",
         "nmap_top_ports was 1000, now 10"),
        (held(["-a1"]), held(["-b1"]), "x", "extra arguments were `-a1`, now `-b1`"),
        (held(["-a1"]), held(), "x", "`-a1` was taken away"),
        (held(own=["skips x"]), held(), "x", "its own configuration on this machine changed"),
        (held(files={"a.yaml": "1"}), held(), "own-rules.a:f:1", "the rule file a.yaml is gone"),
        (held(files={"a.yaml": "1"}), held(files={"a.yaml": "2"}), "own-rules.a:f:1",
         "the rule file a.yaml changed"),
    ])
    def test_less_than_before(self, was, now, identity, words):
        assert settings.why_narrowed({"t m": was}, {"t m": now}, identity) == (
            "t ran with other settings: " + words)

    @pytest.mark.parametrize("was, now, identity", [
        (held(nmap_top_ports=10), held(nmap_top_ports=1000), "tcp/80"),
        (held(files={"a.yaml": "1"}), held(files={"a.yaml": "1", "b.yaml": "1"}),
         "own-rules.a:f:1"),
        (held(files={"a.yaml": "1"}), held(), "python.lang.eval:f:1"),
    ])
    def test_as_much_as_before(self, was, now, identity):
        assert settings.narrowed({"t m": was}, {"t m": now}, identity) == []
        assert settings.change_in(was, now), "it is still shown"

    @pytest.mark.parametrize("args, shown", [
        (["-H", "Authorization: Bearer abc", "-x"], ["-H", "Authorization: …", "-x"]),
        (["--header=X-Key: abc"], ["--header=X-Key: …"]),
        (["-a", "user:abc"], ["-a", "…"]),
        (["--auth=user:abc"], ["--auth=…"]),
        (["--severity", "HIGH"], ["--severity", "HIGH"]),
        (["-H"], ["-H"]),
    ])
    def test_a_login_is_not_a_setting_and_is_not_shown(self, args, shown):
        assert settings.without_logins(args) == shown

    def test_every_limit_is_a_knob_and_a_time_is_not_one(self):
        """A new knob that bounds how much a scanner looks at has to be named there."""
        assert settings.REACH_LIMITS | {"zap_startup_wait"} == {
            k for k, knob in squawk.PROFILE_KEYS.items()
            if knob.unit not in ("seconds", "megabytes")}

    def test_the_limits_of_a_new_run_are_the_ones_it_ran_with(self):
        profile = squawk.Profile("p", "--profile", {"scanners": {
            "nmap": {"nmap_top_ports": 10}, "awscli": {"cloud_max_buckets": 7}}})
        def of(tool, mode, held):
            return settings.limits_now(tool, mode, "recon", "t", held)
        assert of("nmap", "services", None) == {"nmap_top_ports": 1000}
        assert of("nmap", "services", profile) == {"nmap_top_ports": 10}
        assert of("cloudstore", "storage", profile) == {"cloud_max_buckets": 7}

    def test_what_a_row_records_is_read_back(self):
        def held(changed=(), **ran):
            return settings.settings_of({"tool": "nmap", "mode": "services", "ran": ran}, changed)
        assert held(limits={"nmap_top_ports": 5}).limits == {"nmap_top_ports": 5}
        assert held([{"key": "stage_timeout", "value": 9}]).limits == {"nmap_top_ports": 1000}
        assert held(tool_config=["skips x"]).own == ("skips x",)
        files = [{"file": f, "sha256": "1"} for f in ("raw/own-rules/a.yaml", "own-rules/b.yaml")]
        assert held(bundled=files).files == {"a.yaml": "1", "b.yaml": "1"}

    def test_a_stage_that_did_not_run_is_not_a_change(self):
        assert settings.narrowed({"t m": held(), "t n": held()}, {"t m": held()}, "x") == []

    def test_a_version_is_compared_when_both_runs_have_one(self):
        def man(**ran):
            return {"ledger": [{"tool": "t", "mode": "m", "ran": ran}]}
        assert settings.changes_between(man(), man(version="2")) == []
        assert settings.changes_between(man(version="1"), man(version="2")) == [
            ("t", "version 1, now 2")]

    def test_every_stage_that_looks_for_less_has_to_be_accepted(self):
        was = {"t m": held(), "t n": held()}
        now = {"t m": held(["-a"]), "t n": held(["-b"])}
        def judged(*accepted):
            return evidence.not_answered([was], {"_settings": {"t": now}, "_accepted": accepted},
                                         "t", "x")[1]
        assert judged("t m", "t n") is True
        assert judged("t m") is judged("u x") is judged() is False

    def test_a_scanner_depends_on_the_one_it_works_from(self):
        assert settings.WORKS_FROM == {"recon": "nmap", "grype": "syft"}


def sealed(root, rid, found, rows, changed=()):
    """A run as 0.19.0 wrote it."""
    where = root / rid
    where.mkdir()
    man = {"schema_version": 2, "run_id": rid, "service": "recon", "scope": "url",
           "target": "192.0.2.10", "profile": {"changed": list(changed)}, "ledger": [
               {"tool": t, "mode": m, "status": "ok", "ran": ran} for t, m, ran in rows]}
    ids = {}
    for tool, ident in found:
        ids.setdefault(tool, []).append(ident)
    for name, doc in (("manifest", man), ("identities", ids), ("findings", [
            {"scanner": t, "identity": i, "severity": "low", "title": i, "detail": {},
             "path": i.split(":")[1] if i.count(":") > 1 else ""}
            for t, i in found])):
        (where / (name + ".json")).write_text(json.dumps(doc))


class TestTheStageThatHoldsThem:
    """`engine._with_settings`: which stage of a run is asked, and what it is told."""

    IDENT = "C1:a.tf:x"

    @pytest.fixture
    def after(self, tmp_path):
        sealed(tmp_path, "20260101T000001Z", [("trivy", self.IDENT)],
               [("trivy", "fs", {"command": "x"}), ("trivy", "config", {"command": "x"})])
        ctx = squawk.RunContext("192.0.2.10", "url", str(tmp_path / "20260101T000009Z"), "",
                                service="recon")

        def judge(mode, before=(), to_come=(), status="ok", **ran):
            res = squawk.StageResult("trivy", mode, status, "", None, [], 0,
                                     ran=dict(ran, command="x"))
            return engine._with_settings(res, list(before), to_come, ctx)
        return judge

    def test_a_scanner_that_runs_twice_is_judged_after_its_last_stage(self, after):
        first = after("fs", to_come=("trivy-config",), extra_args=["--severity", "HIGH"])
        assert first.findings == []
        [f] = after("config", [first]).findings
        assert f.identity == self.IDENT and "trivy ran with other settings" in f.detail["not_seen"]

    def test_one_that_did_not_finish_is_not_judged(self, after):
        assert after("config", status="gap", extra_args=["-x"]).findings == []

    def test_a_finding_in_a_file_it_did_not_read_is_left_to_that_rule(self, after):
        def left(name):
            return after("config", status="gap", rest_read=True, unparsed=[name],
                         extra_args=["-x"]).findings
        assert left("a.tf") == [] and len(left("b.tf")) == 1

    def test_nor_is_one_of_the_kind_it_did_not_read(self, after):
        def left(kind):
            return after("config", status="gap", kinds_unread=[kind], unparsed=["b"],
                         extra_args=["-x"]).findings
        assert left("terraform") == [] and len(left("rust")) == 1


class TestAnOlderRun:
    """0.19.0 kept what the profile changed, the extra arguments and each rule file's hash."""

    def _states(self, root):
        newest = evidence.list_runs(str(root))[0]
        return {k: v["status"] for k, v in
                evidence.remediation_timeline(str(root), newest).items()}

    def test_fewer_ports_close_no_port_and_no_app(self, tmp_path):
        rows = [("nmap", "services", {}), ("recon", "discover", {"internal": True})]
        sealed(tmp_path, "20260101T000001Z", [("nmap", "tcp/8000"), ("recon", "app:8000")], rows)
        sealed(tmp_path, "20260101T000002Z", [], rows,
               [{"tool": "nmap", "key": "nmap_top_ports", "value": 10, "builtin": 1000}])
        assert set(self._states(tmp_path).values()) == {"open"}
        sealed(tmp_path, "20260101T000003Z", [], rows,
               [{"tool": "nmap", "key": "nmap_top_ports", "value": 2000, "builtin": 1000}])
        assert set(self._states(tmp_path).values()) == {"resolved"}

    def test_the_report_quotes_the_acceptance_of_the_scanner_that_found_it(self, tmp_path):
        def rows(**ran):
            return [(t, "m", dict(ran, settings_accepted={"by": t, "reason": "r"}) if ran else {})
                    for t in ("trivy", "bandit")]
        sealed(tmp_path, "20260101T000001Z", [("bandit", "B1:x")], rows())
        sealed(tmp_path, "20260101T000002Z", [], rows(extra_args=["-lll"]))
        runs = evidence.list_runs(str(tmp_path))[::-1]
        found = {"scanner": "bandit", "identity": "B1:x", "runs": [runs[0]["run_id"]]}
        got = report._decision_on(found, runs, {}, [])
        assert (got["by"], got["state"]) == ("bandit", "no longer checked")
        for row in runs[1]["ledger"]:
            del row["ran"]["settings_accepted"]
        runs[1]["_accepted"] = frozenset()
        assert report._decision_on(found, runs, {}, []) is None

    def test_the_reason_names_the_last_settings_that_saw_it(self, tmp_path):
        for n, flag in ((1, "-a"), (2, "-b"), (3, "-c")):
            sealed(tmp_path, "20260101T00000%dZ" % n, [("bandit", "B1:x")] if n < 3 else [],
                   [("bandit", "m", {"extra_args": [flag]})])
        newest = evidence.list_runs(str(tmp_path))[0]
        seen = evidence.sightings(str(tmp_path), newest)["bandit", "B1:x"]
        assert evidence.not_answered(seen, newest, "bandit", "B1:x")[0].endswith("`-b`, now `-c`")

    def test_an_acceptance_ends_with_the_next_change(self, tmp_path):
        """Judged from the runs alone, with nothing carried."""
        for n, ran in enumerate(({}, {"extra_args": ["-a"], "settings_accepted": {"by": "x"}},
                                 {"extra_args": ["-b"]}), 1):
            sealed(tmp_path, "20260101T00000%dZ" % n, [("bandit", "B1:x")] if n == 1 else [],
                   [("bandit", "m", ran)])
            want = "unchecked" if n == 2 else "open"
            assert self._states(tmp_path)["bandit", "B1:x"] == want

    def test_a_rule_file_that_is_gone_closes_nothing_it_found(self, tmp_path):
        mine, theirs = ("semgrep", "own-rules.a:x.py:1"), ("semgrep", "python.eval:x.py:1")
        ran = {"bundled": [{"file": "raw/own-rules/a.yaml", "sha256": "1"}]}
        sealed(tmp_path, "20260101T000001Z", [mine, theirs], [("semgrep", "default", ran)])
        sealed(tmp_path, "20260101T000002Z", [], [("semgrep", "default", {})])
        states = self._states(tmp_path)
        assert states[mine] == "open" and states[theirs] == "resolved"

    def test_a_combined_finding_depends_on_every_scanner(self, tmp_path):
        both = ("correlation", "x")
        sealed(tmp_path, "20260101T000001Z", [both], [("trivy", "config", {}),
                                                      ("correlation", "join", None)])
        sealed(tmp_path, "20260101T000002Z", [], [
            ("trivy", "config", {"extra_args": ["--severity", "CRITICAL"]}),
            ("correlation", "join", None)])
        assert self._states(tmp_path) == {both: "open"}

    def test_the_api_scanner_is_judged_by_its_requests(self, tmp_path):
        """Its login changes from day to day, and a request it sent again is an answer."""
        rows = [("schemathesis", "apifuzz", {"replays": {}, "extra_args": ["--phases", "x"]})]
        sealed(tmp_path, "20260101T000001Z", [("schemathesis", "ST1:GET /")], rows)
        rows[0][2]["extra_args"] = []
        sealed(tmp_path, "20260101T000002Z", [], rows)
        assert set(self._states(tmp_path).values()) == {"resolved"}
