"""A file no scanner will ever parse, accepted by a person: it stops the alarm
and `--strict`, and nothing else. The run still names it, its old findings stay
open, and it ends with its date, with a change to the file, or with a record
that does not verify."""

import datetime
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk
from squawk import acceptances, analysis, web

TODAY = datetime.datetime.now(datetime.timezone.utc).date()
SOON = (TODAY + datetime.timedelta(days=30)).isoformat()


def bandit(hits=(), broken=()):
    """bandit's report: a finding in each of `hits`, and `broken` not parsed."""
    return json.dumps({
        "results": [{"test_id": "B602", "filename": "{t}/%s" % n, "line_number": 1, "code": "x",
                     "issue_severity": "MEDIUM", "issue_text": "shell", "test_name": "s"}
                    for n in hits],
        "errors": [{"filename": "{t}/%s" % n, "reason": "syntax error while parsing AST"}
                   for n in broken],
        "metrics": {"x.py": {}, "y.py": {}, "z.py": {}, "_totals": {}}}), ""


def block(name="x.py", scanner="bandit", expires=SOON, **more):
    lines = {"file": name, "scanner": scanner, "by": "platform lead", "expires": expires, **more}
    return ("".join("%s: %s\n" % kv for kv in lines.items() if kv[0] != "reason")
            + "\n## reason\n" + lines.get("reason", "A fixture that is broken on purpose.") + "\n")


@pytest.fixture
def repo(scan, tree, tmp_path, monkeypatch, capsys):
    """The tree with `accept(blocks)`, which runs the command and gives (exit
    code, output), and `once(...)`, which runs one bandit scan and gives its row
    and its manifest."""
    for name in ("y.py", "z.py"):
        (tree / name).write_text("y = 1\n")
    monkeypatch.setattr(analysis, "_db_age_gaps", list)

    class Repo:
        root = scan.root
        path = tree

        def once(self, **report):
            done = scan(tree, {"bandit": bandit(**report)})
            return done["by"]["bandit"], squawk.list_runs(scan.root)[0]

        def accept(self, *blocks):
            args = ["accept-file", "--target", str(tree), "--evidence", scan.root]
            if blocks:
                (tmp_path / "a.txt").write_text("---\n".join(blocks))
                args += ["--from", str(tmp_path / "a.txt")]
            capsys.readouterr()
            code = squawk.main(args)
            said = capsys.readouterr()
            return code, said.out + said.err

        def complete(self, man):
            """What `--strict` asks."""
            return squawk.cli._print_reading(scan.root, man["run_id"])
    return Repo()


class TestWhatAnAcceptanceDoes:
    def test_the_alarm_stops_and_the_run_still_says_it(self, repo, capsys):
        row, man = repo.once(broken=["x.py"])
        assert row.status == "gap" and not repo.complete(man)
        assert repo.accept(block())[0] == 0
        assert not repo.complete(man), "a run already made keeps its result"
        row, man = repo.once(broken=["x.py"])
        assert row.status == "gap", "it is still a gap in the record"
        assert "which is accepted: x.py (by platform lead until %s)" % SOON in row.detail
        assert "may be missing" not in row.detail
        capsys.readouterr()
        assert repo.complete(man)
        assert "bandit did not read x.py in full: accepted by platform lead until " + SOON \
            in capsys.readouterr().out
        assert not analysis._run_incomplete(man) and squawk.squawk_check(repo.root, man) == []

    def test_strict_exits_0_through_the_command(self, repo, monkeypatch, capsys):
        repo.once(broken=["x.py"])
        svc = squawk.Service("t", "T", "code", "repo", ("bandit",), "instant", "")
        monkeypatch.setitem(squawk.SERVICES, "t", svc)
        run = ["run", "t", "--repo", str(repo.path), "--evidence", repo.root, "--strict"]
        assert squawk.main(run) == 3
        repo.accept(block())
        assert squawk.main(run) == 0

    def test_an_old_finding_in_the_file_stays_open(self, repo):
        repo.once(hits=["x.py", "y.py"])
        repo.once(broken=["x.py"], hits=["y.py"])
        repo.accept(block())
        _row, man = repo.once(broken=["x.py"])
        state = {i: h["status"] for (_t, i), h in
                 squawk.remediation_timeline(repo.root, man).items()}
        assert len(state) == 2
        assert {("x.py" in i, st) for i, st in state.items()} == \
            {(True, "open"), (False, "resolved")}

    def test_the_sealed_run_holds_what_it_relied_on(self, repo):
        repo.once(broken=["x.py"])
        repo.accept(block())
        held = repo.once(broken=["x.py"])[1]["ledger"][0]["ran"]["accepted"]["x.py"]
        assert held["reason"] == "A fixture that is broken on purpose."
        assert held["sha256"] == squawk.core.sha256_file(str(repo.path / "x.py"))

    def test_the_findings_page_names_the_file_beside_the_word_clean(self, repo):
        repo.once(broken=["x.py"])
        repo.accept(block(by="<b>lead</b>"))
        _row, man = repo.once(broken=["x.py"])
        assert "clean, 1 file(s) accepted" in web.view_overview(repo.root)
        page = web.view_findings(repo.root, man["run_id"])
        assert "did not fully look" not in page
        assert "Not read:</b> bandit did not read x.py in full: accepted by &lt;b&gt;lead" in page


class TestWhatItDoesNotCover:
    def test_another_file(self, repo):
        repo.once(broken=["x.py", "y.py"])
        repo.accept(block())
        row, man = repo.once(broken=["x.py", "y.py"])
        assert not repo.complete(man)
        assert "1 file(s) were not read in full, so findings in them may be missing from this " \
            "count: y.py" in row.detail
        assert "1 file(s) were not read in full, which is accepted: x.py" in row.detail

    def test_another_scanner_or_another_target(self, repo, tmp_path):
        repo.once(broken=["x.py"])
        repo.accept(block())
        held = acceptances.current_acceptances(repo.root, str(repo.path))
        assert list(held) == [("bandit", "x.py")]
        assert acceptances.current_acceptances(repo.root, str(tmp_path / "other")) == {}

    @pytest.mark.parametrize("ran, status", [
        ({"unread": ["y.py"]}, "ok"),
        ({"left_out": {"files": 3, "unit": "files"}}, "ok"),
        ({}, "error"),
        ({}, "gap"),
    ])
    def test_a_stage_with_another_gap(self, ran, status):
        ran.update(unparsed=["x.py"], accepted={"x.py": {"by": "a", "expires": SOON}})
        after, line = squawk.engine._with_unread(status, "", ran, "bandit")
        assert "gap_accepted" not in ran and "which is accepted: x.py" in line
        assert after == ("error" if status == "error" else "gap")

    def test_only_a_gap_can_be_accepted(self):
        for status, want in (("gap", True), ("error", False), ("skipped", False)):
            assert analysis.gap_accepted({"status": status, "ran": {"gap_accepted": True}}) is want
        assert not analysis.gap_accepted({"status": "gap", "ran": None})


class TestWhenItEnds:
    def test_when_the_file_changes(self, repo):
        repo.once(broken=["x.py"])
        repo.accept(block())
        (repo.path / "x.py").write_text("x = 2\n")
        row, man = repo.once(broken=["x.py"])
        assert not repo.complete(man)
        assert "the acceptance of x.py no longer holds: the file has changed since" in row.detail
        listed = repo.accept()[1]
        assert "no longer holds: the file has changed since" in listed
        assert "# 1 file(s) not read in full and not accepted" in listed
        assert repo.accept(block())[0] == 0, "and it can be accepted as it is now"
        assert repo.complete(repo.once(broken=["x.py"])[1])

    @pytest.mark.parametrize("days, over", [(29, False), (30, False), (31, True)])
    def test_after_its_last_day(self, repo, monkeypatch, days, over):
        repo.once(broken=["x.py"])
        repo.accept(block())
        monkeypatch.setattr(squawk.engine, "_today",
                            lambda: (TODAY + datetime.timedelta(days=days)).isoformat())
        row, man = repo.once(broken=["x.py"])
        assert repo.complete(man) is not over
        assert ("no longer holds: it ended on " + SOON in row.detail) is over

    def test_when_it_is_withdrawn(self, repo):
        repo.once(broken=["x.py"])
        repo.accept(block())
        code, said = repo.accept(block(expires="", state="withdrawn"))
        assert (code, "withdrawn bandit  x.py" in said) == (0, True)
        row, man = repo.once(broken=["x.py"])
        assert not repo.complete(man) and "accept" not in row.detail
        assert "platform lead" not in repo.accept()[1]

    @pytest.mark.parametrize("make, why", [
        ("gone", "is not there, or is not a regular file"),
        ("folder", "is not there, or is not a regular file"),
        ("shut", "cannot be read: Permission denied")])
    def test_when_the_file_cannot_be_compared(self, repo, make, why):
        if make == "shut" and os.geteuid() == 0:
            pytest.skip("root reads through mode 000")
        repo.once(broken=["x.py"])
        repo.accept(block())
        ev = acceptances.current_acceptances(repo.root, str(repo.path))[("bandit", "x.py")]
        path = repo.path / "x.py"
        assert acceptances.acceptance_ended(ev, str(path), TODAY.isoformat()) == ""
        if make == "shut":
            path.chmod(0)
        else:
            path.unlink()
        if make == "folder":
            path.mkdir()
        assert acceptances.acceptance_ended(ev, str(path), TODAY.isoformat()) == "the file " + why


class TestARecordThatDoesNotVerify:
    def _edit(self, repo, old, new):
        path = acceptances.acceptances_path(repo.root)
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        assert old in text
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text.replace(old, new, 1))

    def _refused(self, repo):
        row, man = repo.once(broken=["x.py"])
        assert not repo.complete(man)
        assert "no acceptance applies, because the record of them does not verify" in row.detail
        code, said = repo.accept(block())
        assert code == 1 and "none applies and none can be added" in said

    def test_an_edited_line_ends_them_all(self, repo):
        repo.once(broken=["x.py", "y.py"])
        repo.accept(block(), block("y.py"))
        self._edit(repo, SOON, "2099-01-01")
        report = squawk.verify_root(repo.root)
        assert (report["exit"], report["accepted"]["state"]) == (1, "broken")
        assert "the record of accepted files broken" in report["summary"]
        self._refused(repo)

    def test_an_edited_last_line_is_caught_after_a_verify(self, repo):
        repo.once(broken=["x.py"])
        repo.accept(block())
        assert squawk.main(["verify", "--evidence", repo.root]) == 0
        self._edit(repo, SOON, "2099-01-01")
        self._refused(repo)

    def test_a_record_deleted_after_a_verify_is_not_an_empty_one(self, repo):
        repo.once(broken=["x.py"])
        repo.accept(block())
        squawk.main(["verify", "--evidence", repo.root])
        os.remove(acceptances.acceptances_path(repo.root))
        report = squawk.verify_root(repo.root)
        assert report["accepted"]["detail"] == "the acceptances verified earlier are gone"
        self._refused(repo)

    @pytest.mark.parametrize("line", [
        {"state": "accepted", "file": "x.py"},
        {"state": "accepted", "file": "x.py", "target": "/t", "scanner": "bandit", "by": "a",
         "sha256": "0", "reason": "it has no end date"},
        {"state": "open", "file": "x.py", "target": "/t", "scanner": "bandit", "by": "a",
         "sha256": "0", "reason": "", "expires": ""},
    ])
    def test_a_chained_line_of_another_kind_ends_them_all(self, repo, line):
        repo.once(broken=["x.py"])
        repo.accept(block())
        squawk.core.append_chained(acceptances.acceptances_path(repo.root),
                                   dict(line, v=2))
        assert "line 2 is chained but is not an acceptance" in \
            acceptances.verify_acceptances(repo.root)["detail"]
        self._refused(repo)

    def test_verify_says_how_many_there_are(self, repo, capsys):
        repo.once(broken=["x.py"])
        capsys.readouterr()
        squawk.main(["verify", "--evidence", repo.root])
        assert "Accepted files: ok — no file accepted" in capsys.readouterr().out
        repo.accept(block())
        report = squawk.verify_root(repo.root)
        assert report["accepted"]["lines"] == 1 and "events" not in report["accepted"]


class TestTheCommand:
    def test_the_listing_is_the_file_to_fill_in(self, repo):
        repo.once(broken=["x.py", "y.py"])
        code, text = repo.accept()
        assert code == 0 and "# 2 file(s) not read in full and not accepted" in text
        filled = text.replace("by:\n", "by: lead\n").replace("expires:\n", "expires: %s\n" % SOON)
        assert repo.accept(filled)[0] == 2, "the reason is still empty"
        code, said = repo.accept(filled.replace("## reason\n", "## reason\nBroken on purpose.\n"))
        assert (code, said.count("accepted  bandit")) == (0, 2)
        text = repo.accept()[1]
        assert "# No file is waiting: every one" in text and "until " + SOON in text
        assert "\nfile:" not in text

    @pytest.mark.parametrize("text, why", [
        (block(by=""), "by is required"),
        (block(reason=""), "reason is required"),
        (block(reason="x" * 2001), "reason is longer than 2000"),
        (block(expires=""), "expires is required"),
        (block(expires="soon"), "is not a date written YYYY-MM-DD"),
        (block(expires="20990101"), "is not a date written YYYY-MM-DD"),
        (block(expires="2099-1-1"), "is not a date written YYYY-MM-DD"),
        (block(expires=TODAY.isoformat()), "is not after today"),
        (block(expires=(TODAY + datetime.timedelta(days=400)).isoformat()),
         "is more than 365 days away"),
        (block(expire=SOON), "'expire' is not a field here"),
        (block(state="ignored"), "state 'ignored' is not one of"),
        (block("y.py"), "do not list y.py as a file bandit did not read in full"),
        (block(scanner="semgrep"), "do not list x.py as a file semgrep"),
        (block("../ev/x.py"), "do not list ../ev/x.py"),
        (block(expires="", state="withdrawn"), "nothing to withdraw"),
        (block(state="withdrawn"), "expires belongs to an acceptance"),
        ("# nothing filled in\n", "no block in it"),
    ])
    def test_a_block_that_is_wrong_is_refused_and_nothing_is_written(self, repo, text, why):
        repo.once(broken=["x.py"])
        code, said = repo.accept(text)
        assert code == 2 and why in said and "Nothing was written" in said
        assert not os.path.exists(acceptances.acceptances_path(repo.root))

    def test_one_wrong_block_refuses_the_right_one_beside_it(self, repo):
        repo.once(broken=["x.py", "y.py"])
        code, said = repo.accept(block(), block("y.py", by=""))
        assert code == 2 and "block 2: by is required" in said
        code, said = repo.accept(block(), block())
        assert code == 2 and "block 2 is about the same file and scanner as block 1" in said
        (repo.path / "y.py").unlink()
        code, said = repo.accept(block(), block("y.py"))
        assert code == 2 and "y.py: the file is not there" in said
        assert not os.path.exists(acceptances.acceptances_path(repo.root))

    def test_a_target_never_scanned_is_refused(self, repo, tmp_path):
        repo.once()
        assert "# The newest runs list no file as not read in full" in repo.accept()[1]
        assert squawk.main(["accept-file", "--target", str(tmp_path / "no"),
                            "--evidence", repo.root]) == 2

    def test_only_the_newest_run_of_a_service_counts(self, repo):
        repo.once(broken=["x.py"])
        repo.once(broken=["y.py"])
        assert acceptances.unread_files(squawk.list_runs(repo.root), str(repo.path)) == \
            [("bandit", "y.py")]

    def test_a_file_that_could_not_be_opened_is_not_offered(self):
        run = {"target": "/t", "service": "s", "ledger": [
            {"tool": "checkov", "ran": {"unread": ["a.tf"], "unparsed": ["a.tf", "b.tf"]}},
            {"tool": "nmap", "ran": None}]}
        assert acceptances.unread_files([run], "/t") == [("checkov", "b.tf")]

    def test_a_name_that_could_add_lines_of_its_own_is_only_a_comment(self):
        text = acceptances.acceptance_blocks([("bandit", "a\nby: me\nx.py"), ("bandit", " b.py")])
        assert all(line.startswith("#") or not line or line == "---"
                   for line in text.splitlines())
        assert text.count("cannot be accepted") == 2
