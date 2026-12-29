"""A secret typed in while merging is in the history, and is found there."""

import contextlib
import hashlib
import os
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk
import squawk.engine as E
import squawk.merges as M

from test_git_view import commit, git, make

SECRET = "ghp_" + hashlib.sha256(b"made up").hexdigest()[:36]
LINE = 'token = "%s"\n' % SECRET


def _merge(repo, files, theirs=("b.txt", "b\n"), ours=("m.txt", "m\n")):
    """Merge a branch, and leave `files` as the result. Its commit."""
    git(repo, "checkout", "-qb", "other")
    commit(repo, *theirs)
    git(repo, "checkout", "-q", "main")
    commit(repo, *ours)
    with contextlib.suppress(subprocess.CalledProcessError):
        git(repo, "merge", "-q", "--no-commit", "other")
    for name, text in files.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text, encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "the merge")
    return git(repo, "rev-parse", "HEAD").strip()


def _read(repo):
    with M.merges_of(str(repo)) as (_folder, found):
        return found


def test_a_file_that_only_the_merge_has(tmp_path):
    repo = make(tmp_path / "repo")
    at = _merge(repo, {"conf/prod.env": "a = 1\n" + LINE})
    assert _read(repo) == [(at, "conf/prod.env", [(1, "a = 1"), (2, LINE.strip())])]


def test_a_line_in_a_resolved_conflict_keeps_its_number(tmp_path):
    repo = make(tmp_path / "repo")
    commit(repo, "app.py", "1\n2\n3\n4\n")
    at = _merge(repo, {"app.py": "1\n2\n" + LINE + "4\n"}, ("app.py", "1\n2\ntheirs\n4\n"),
                ("app.py", "1\n2\nours\n4\n"))
    assert _read(repo) == [(at, "app.py", [(3, LINE.strip())])]


def test_a_line_beside_it_that_one_branch_had_is_left_out(tmp_path):
    repo = make(tmp_path / "repo")
    commit(repo, "app.py", "1\n2\n3\n4\n")
    at = _merge(repo, {"app.py": "1\n2\nours\n" + LINE + "4\n"}, ("app.py", "1\n2\ntheirs\n4\n"),
                ("app.py", "1\n2\nours\n4\n"))
    assert _read(repo) == [(at, "app.py", [(4, LINE.strip())])]


def test_what_a_branch_already_has_is_not_read_twice(tmp_path):
    repo = make(tmp_path / "repo")
    _merge(repo, {}, ("b.txt", LINE), ("m.txt", "mine\n"))
    assert _read(repo) == []


def test_a_merge_of_three_and_a_line_that_starts_with_a_dash(tmp_path):
    repo = make(tmp_path / "repo")
    for name in ("x", "y"):
        git(repo, "checkout", "-qb", name, "main")
        commit(repo, name + ".txt", name)
    git(repo, "checkout", "-q", "main")
    git(repo, "merge", "-q", "--no-commit", "--no-ff", "x", "y")
    (repo / "k.txt").write_text("-----BEGIN\n+x\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "the merge")
    assert len(git(repo, "log", "-1", "--format=%P").split()) == 3, "the plant does not fire"
    assert [f.lines for f in _read(repo)] == [[(1, "-----BEGIN"), (2, "+x")]]


@pytest.mark.parametrize("name", ["with space.env", "ré.env", 'qu"ote.env', "tab\t.env"])
def test_a_path_is_the_one_in_the_repository(tmp_path, name):
    repo = make(tmp_path / "repo")
    _merge(repo, {name: LINE})
    assert [f.path for f in _read(repo)] == [name]


@pytest.mark.parametrize("path", ["../out", "/abs", "a//b", ".git/x", "a/.GIT/x", "x" * 300,
                                  "nul\0", "a/./b"])
def test_no_path_leads_out_of_the_folder(tmp_path, path):
    M._write(str(tmp_path / "in"), [M.MergedFile("c", path, [(1, "x")])])
    assert [str(p.relative_to(tmp_path)) for p in tmp_path.rglob("*") if p.is_file()] == [
        "in/0/file"]


def test_the_target_is_left_as_it_was_and_no_merge_reads_nothing(tmp_path):
    repo = make(tmp_path / "repo")
    assert _read(repo) == []
    _merge(repo, {"prod.env": LINE})
    before = {p: p.stat().st_mtime_ns for p in repo.rglob("*")}
    assert _read(repo)
    assert {p: p.stat().st_mtime_ns for p in repo.rglob("*")} == before


def _stage(repo, tmp_path, scope="repo"):
    raw = tmp_path / "run" / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    ctx = squawk.RunContext(str(repo), scope, str(tmp_path / "run"), str(repo))
    return E._run_watched_stage(squawk.STAGES["gitleaks"], ctx, str(raw / "gitleaks.json"),
                                str(repo), str(tmp_path / "run"))


@pytest.mark.skipif(not shutil.which("gitleaks"), reason="needs gitleaks")
class TestTheScan:
    def test_it_is_a_finding_of_the_merge_and_no_secret_is_kept(self, tmp_path):
        repo = make(tmp_path / "repo")
        at = _merge(repo, {"conf/prod.env": "a = 1\n" + LINE})
        commit(repo, "conf/prod.env", "gone\n")
        res = _stage(repo, tmp_path)
        assert [(f.identity, f.path, f.detail["line"]) for f in res.findings] == [
            ("%s:conf/prod.env:github-pat:2" % at, "conf/prod.env", 2)]
        assert res.status == "ok" and "1 finding(s)" in res.detail, res.detail
        assert "1 of them typed in while merging" in res.detail
        kept = [p.read_text() for p in (tmp_path / "run").rglob("*") if p.is_file()]
        assert kept and not any(SECRET in text for text in kept)

    def test_a_scan_of_the_files_alone_reads_no_merge(self, tmp_path):
        repo = make(tmp_path / "repo")
        _merge(repo, {"prod.env": LINE})
        commit(repo, "prod.env", "gone\n")
        res = _stage(repo, tmp_path, "dir")
        assert res.findings == [] and "merges" not in res.ran

    def test_merges_that_cannot_be_read_are_a_gap(self, tmp_path, monkeypatch):
        repo = make(tmp_path / "repo")
        _merge(repo, {"prod.env": LINE})
        real = M.run_cmd

        def broken(cmd, *rest):
            return (128, "", "fatal: bad object") if "--merges" in cmd else real(cmd, *rest)
        monkeypatch.setattr(M, "run_cmd", broken)
        res = _stage(repo, tmp_path)
        assert res.status == "gap" and "fatal: bad object" in res.detail

    def test_a_second_scan_that_fails_is_a_gap(self, tmp_path, monkeypatch):
        repo = make(tmp_path / "repo")
        _merge(repo, {"prod.env": LINE})
        real = E._run_scanner

        def broken(cmd, *rest):
            return (1, "", "out of disk") if "--no-git" in cmd else real(cmd, *rest)
        monkeypatch.setattr(E, "_run_scanner", broken)
        res = _stage(repo, tmp_path)
        assert res.status == "gap" and "the merges themselves changed was not" in res.detail
