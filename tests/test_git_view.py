"""git on a scanned repository: it reads the target's commits and files, and runs and obeys
nothing the target's `.git` says."""


import hashlib
import json
import os
import shlex
import subprocess
import sys
import zlib

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk
import squawk.engine as E
import squawk.git_view as G
import squawk.stages as S
from squawk.proc import run_cmd

LOG = ["log", "-p", "-U0", *shlex.split(S.GITLEAKS_LOG)]


def git(at, *args, **kw):
    """One git command, as the target's author would run it. Its output. After a commit
    git tidies up in the background, and its lock file can come and go while a test
    compares the folder with how it was, so that is off."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
               GIT_AUTHOR_NAME="a", GIT_AUTHOR_EMAIL="a@example.com",
               GIT_COMMITTER_NAME="a", GIT_COMMITTER_EMAIL="a@example.com")
    return subprocess.run(["git", "-C", str(at), "-c", "maintenance.auto=false", *args],
                          check=True, env=env, text=True, capture_output=True, **kw).stdout


def commit(at, name, text, *how):
    path = os.path.join(str(at), name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    git(at, "add", "-A")
    git(at, *how, "commit", "-qm", name)


def make(at, *how):
    at.mkdir(parents=True, exist_ok=True)
    git(at, "init", "-q", "-b", "main", *how)
    commit(at, "app.py", "one = 1\n")
    commit(at, "sub/b.py", "two = 2\n")
    return at


def viewed(target, *args):
    """What git says of `target` to a scanner Squawk runs."""
    with G.own_git("gitleaks", str(target)) as env:
        return run_cmd(["git", "-C", str(target), *args], None, 30, env)


def runner(tmp_path, what="cat \"$1\""):
    """(a program, the file it leaves behind when git runs it)."""
    ran = tmp_path / "ran"
    prog = tmp_path / "prog.sh"
    prog.write_text("#!/bin/sh\necho x >> '%s'\n%s\n" % (ran, what))
    prog.chmod(0o755)
    return str(prog), ran


# -- it runs nothing ----------------------------------------------------------

def _textconv(repo, prog):
    commit(repo, ".gitattributes", "*.py diff=x\n")
    git(repo, "config", "diff.x.textconv", prog)


def _external_diff(repo, prog):
    commit(repo, ".gitattributes", "*.py diff=x\n")
    git(repo, "config", "diff.x.command", prog)
    git(repo, "config", "diff.external", prog)


def _fsmonitor(repo, prog):
    git(repo, "config", "core.fsmonitor", prog)


def _signature(repo, prog):
    head, _, body = git(repo, "cat-file", "commit", "HEAD").partition("\n\n")
    signed = git(repo, "hash-object", "-t", "commit", "-w", "--stdin", input=(
        head + "\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n x\n -----END PGP SIGNATURE-----\n\n"
        + body)).strip()
    git(repo, "update-ref", "HEAD", signed)
    git(repo, "config", "gpg.program", prog)
    git(repo, "config", "log.showSignature", "true")


def _worktree_config(repo, prog):
    git(repo, "config", "extensions.worktreeConfig", "true")
    git(repo, "config", "--worktree", "core.fsmonitor", prog)


def _included(repo, prog):
    other = os.path.join(str(repo), "more.cfg")
    git(repo, "config", "--file", other, "core.fsmonitor", prog)
    git(repo, "config", "include.path", other)


RUNS = [_textconv, _fsmonitor, _signature, _worktree_config, _included]


@pytest.mark.parametrize("plant", [*RUNS, _external_diff], ids=lambda f: f.__name__)
def test_no_program_the_repository_names_is_run(tmp_path, plant):
    repo = make(tmp_path / "repo")
    prog, ran = runner(tmp_path)
    plant(repo, prog)
    ran.unlink(missing_ok=True)                       # planting it may have run it
    for args in (LOG, ["ls-files", "-z", "--others", "--exclude-standard"], ["ls-files", "-z"]):
        code, _out, err = viewed(repo, *args)
        assert code == 0, err
    assert not ran.exists()
    assert "+one = 1" in viewed(repo, *LOG)[1]


@pytest.mark.parametrize("plant", RUNS, ids=lambda f: f.__name__)
def test_git_alone_does_run_it(tmp_path, plant):
    """The check above can see a program that runs."""
    repo = make(tmp_path / "repo")
    prog, ran = runner(tmp_path)
    plant(repo, prog)
    ran.unlink(missing_ok=True)
    git(repo, "log", "-p")
    git(repo, "ls-files", "--others", "--exclude-standard")
    assert ran.exists()


@pytest.mark.parametrize("scope", ["bare", "folder"])
def test_a_folder_laid_out_as_a_repository_is_not_read_as_one(tmp_path, scope):
    """git takes a folder that holds HEAD, config, objects and refs for a bare repository,
    and those are files `git clone` does carry."""
    made = make(tmp_path / "made")
    prog, ran = runner(tmp_path)
    git(made, "config", "core.fsmonitor", prog)
    target = tmp_path / "target"
    (made / ".git").rename(target)
    git(target, "config", "core.worktree", str(target))
    ran.unlink(missing_ok=True)
    if scope == "folder":
        target = target / "refs"
    code, _out, err = viewed(target, "ls-files", "--others", "--exclude-standard")
    assert code != 0 and "not a git repository" in err
    assert not ran.exists()


@pytest.mark.parametrize("tool", sorted(G.RUNS_GIT))
def test_the_scan_itself_runs_with_it(tmp_path, monkeypatch, tool):
    """Through the engine's own way of starting a scanner, and gone once it has ended."""
    repo = make(tmp_path / "repo")
    prog, ran = runner(tmp_path)
    _fsmonitor(repo, prog)
    seen = tmp_path / "seen"
    fake = tmp_path / tool
    fake.write_text("#!/bin/sh\necho \"$GIT_DIR\" > '%s'\ngit -C \"$1\" ls-files --others "
                    "--exclude-standard && git -C \"$1\" log --format=%%s\n" % seen)
    fake.chmod(0o755)
    ran.unlink(missing_ok=True)
    spec = squawk.StageSpec(tool, "x", lambda _c: ([], 0), None)
    code, out, err = E._run_scanner([str(fake), str(repo)], spec, str(tmp_path / "raw.json"),
                                    30, str(repo), {})
    assert (code, out.split()) == (0, ["sub/b.py", "app.py"]), err
    assert not ran.exists()
    assert not os.path.exists(seen.read_text().strip())


def test_a_scanner_that_runs_no_git_is_told_nothing(tmp_path):
    with G.own_git("bandit", str(tmp_path)) as env:
        assert env == {}


def test_a_module_fetched_from_inside_the_target_runs_nothing(tmp_path):
    """trivy asks git for a Terraform module from the run's folder. With the evidence folder
    in the scanned repository, git read that repository's config and ran its ssh program."""
    repo = make(tmp_path / "repo")
    prog, ran = runner(tmp_path)
    git(repo, "config", "core.sshCommand", prog)
    raw = repo / "evidence" / "run" / "raw"
    raw.mkdir(parents=True)
    ask = ["git", "ls-remote", "ssh://git@127.0.0.1:9/m.git"]
    run_cmd(ask, str(raw), 30)
    assert ran.exists(), "the plant does not fire, so this shows nothing"
    ran.unlink()
    spec = squawk.StageSpec("trivy", "config", lambda _c: ([], 0), None, cwd_raw=True)
    E._run_scanner(ask, spec, str(raw / "trivy.json"), 30, str(repo), {})
    assert not ran.exists()


def test_a_view_that_cannot_be_made_starts_no_scanner(tmp_path, monkeypatch):
    def full(*_a, **_k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(G, "_fill", full)
    repo = make(tmp_path / "repo")
    started = tmp_path / "started"
    spec = squawk.StageSpec("gitleaks", "detect", lambda _c: ([], 0), None)
    code, _out, err = E._run_scanner(["touch", str(started)], spec, str(tmp_path / "raw.json"),
                                     30, str(repo), {})
    assert code == 1 and "not started" in err and "No space left" in err
    assert not started.exists()


def test_an_evidence_folder_reached_by_a_link_is_the_same(tmp_path):
    repo = make(tmp_path / "repo")
    (repo / "ev" / "raw").mkdir(parents=True)
    (tmp_path / "link").symlink_to(repo / "ev" / "raw")
    with G.own_git("trivy", str(repo), str(tmp_path / "link")) as env:
        code, _out, _err = run_cmd(["git", "rev-parse", "--git-dir"], str(tmp_path / "link"),
                                   30, env)
    assert code != 0


def test_an_account_is_not_looked_for_on_disk(tmp_path, monkeypatch):
    """git would have been asked about the folder Squawk was started in."""
    monkeypatch.setattr(E, "tracked_files", lambda target: pytest.fail("asked of " + target))
    monkeypatch.setattr(E, "run_cmd", lambda *_a, **_k: (1, "", "no"))
    E.execute_service(squawk.SERVICES["cloudaws"], "000000000000", str(tmp_path / "ev"), "")


# -- it hides nothing ---------------------------------------------------------

def test_the_whole_history_is_read_by_the_scan(tmp_path):
    """Another branch too, with the options the stage hands to gitleaks."""
    repo = make(tmp_path / "repo")
    git(repo, "checkout", "-qb", "other")
    commit(repo, "prod.env", "token = made-up\n")
    git(repo, "checkout", "-q", "main")
    assert "+token = made-up" in viewed(repo, *LOG)[1]
    ctx = squawk.RunContext(str(repo), "repo", str(tmp_path), "")
    cmd, _timeout = S.stage_gitleaks(ctx)
    assert cmd[cmd.index("--log-opts") + 1] == S.GITLEAKS_LOG


def test_your_own_way_of_reading_a_file_does_not_change_the_lines(tmp_path, monkeypatch):
    """`*.py diff=mine` in your own git config has a program rewrite them."""
    repo = make(tmp_path / "repo")
    prog, _ran = runner(tmp_path, "echo rewritten")
    (tmp_path / "attributes").write_text("*.py diff=mine\n")
    mine = tmp_path / "gitconfig"
    mine.write_text('[core]\nattributesFile = %s\n[diff "mine"]\ntextconv = %s\n'
                    % (tmp_path / "attributes", prog))
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(mine))
    assert "rewritten" in viewed(repo, "log", "-p")[1], "the plant does not fire"
    assert "+one = 1" in viewed(repo, *LOG)[1]


def test_a_named_pipe_for_a_head_is_not_waited_on(tmp_path):
    repo = make(tmp_path / "repo")
    (repo / ".git" / "HEAD").unlink()
    os.mkfifo(str(repo / ".git" / "HEAD"))
    code, _out, err = viewed(repo, *LOG)
    assert code != 0 and "not a git repository" in err


def test_an_attribute_cannot_take_a_line_out_of_the_history(tmp_path):
    repo = make(tmp_path / "repo")
    commit(repo, ".gitattributes", "*.env -diff\n")
    commit(repo, "prod.env", "token = made-up\n")
    assert "Binary files" in git(repo, "log", "-p")
    assert "+token = made-up" in viewed(repo, *LOG)[1]


def test_a_replaced_object_is_read_as_it_was_committed(tmp_path):
    repo = make(tmp_path / "repo")
    commit(repo, "prod.env", "token = made-up\n")
    was = git(repo, "rev-parse", "HEAD:prod.env").strip()
    now = git(repo, "hash-object", "-w", "--stdin", input="nothing here\n").strip()
    git(repo, "replace", was, now)
    assert "made-up" not in git(repo, "log", "-p")
    assert "+token = made-up" in viewed(repo, *LOG)[1]


def test_a_graft_cannot_cut_the_history(tmp_path):
    repo = make(tmp_path / "repo")
    (repo / ".git" / "info").mkdir(exist_ok=True)
    (repo / ".git" / "info" / "grafts").write_text(git(repo, "rev-parse", "HEAD"))
    assert "app.py" not in git(repo, "log", "--format=%s")
    assert "app.py" in viewed(repo, "log", "--format=%s")[1]


def test_attributes_beside_the_config_are_left_out(tmp_path):
    repo = make(tmp_path / "repo")
    (repo / ".git" / "info").mkdir(exist_ok=True)
    (repo / ".git" / "info" / "attributes").write_text("*.py -diff\n")
    assert "+one = 1" not in git(repo, "log", "-p")
    assert "+one = 1" in viewed(repo, "log", "-p")[1]


# -- it reads what is there ---------------------------------------------------

def _plain(tmp_path):
    return make(tmp_path / "repo")


def _packed(tmp_path):
    repo = make(tmp_path / "repo")
    git(repo, "tag", "v1")
    git(repo, "gc", "-q")
    return repo


def _worktree(tmp_path):
    repo = make(tmp_path / "repo")
    linked = tmp_path / "linked"
    git(repo, "worktree", "add", "-q", "--detach", str(linked), "HEAD~1")
    commit(linked, "only-here.py", "three = 3\n")
    return linked


def _beside_a_worktree(tmp_path):
    """A commit that only another worktree's own HEAD holds."""
    _worktree(tmp_path)
    return tmp_path / "repo"


def _submodule(tmp_path):
    inner = make(tmp_path / "inner")
    outer = make(tmp_path / "outer")
    git(outer, "-c", "protocol.file.allow=always", "submodule", "--quiet", "add", str(inner),
        "dep")
    return outer / "dep"


def _sha256(tmp_path):
    return make(tmp_path / "repo", "--object-format=sha256")


def _reftable(tmp_path):
    try:
        return make(tmp_path / "repo", "--ref-format=reftable")
    except subprocess.CalledProcessError:
        pytest.skip("this git has no reftable")


def _split_index(tmp_path):
    repo = make(tmp_path / "repo")
    git(repo, "update-index", "--split-index")
    commit(repo, "late.py", "four = 4\n")
    assert [n for n in os.listdir(repo / ".git") if n.startswith("sharedindex.")]
    return repo


def _sparse(tmp_path):
    repo = make(tmp_path / "repo")
    git(repo, "sparse-checkout", "set", "--cone", "--sparse-index", "none")
    return repo


def _shallow(tmp_path):
    make(tmp_path / "from")
    git(tmp_path, "clone", "-q", "--depth", "1", "file://%s" % (tmp_path / "from"), "cut")
    return tmp_path / "cut"


def _borrowed(tmp_path):
    """Its objects are in another repository, named by a relative path."""
    make(tmp_path / "from")
    git(tmp_path, "clone", "-q", "-s", str(tmp_path / "from"), "borrows")
    alt = tmp_path / "borrows" / ".git" / "objects" / "info" / "alternates"
    alt.write_text("../../../from/.git/objects\n")
    return tmp_path / "borrows"


@pytest.mark.parametrize("shape", [
    _plain, _packed, _worktree, _beside_a_worktree, _submodule, _sha256, _reftable,
    _split_index, _sparse, _shallow, _borrowed], ids=lambda f: f.__name__)
def test_every_kind_of_repository_reads_as_git_reads_it(tmp_path, shape):
    repo = shape(tmp_path)
    (repo / "loose.py").write_text("five = 5\n")
    for args in (["log", "-p", "--all", "--full-history"], ["ls-files"],
                 ["ls-files", "--others", "--exclude-standard"], ["ls-files", "--deleted"]):
        code, out, err = viewed(repo, *args)
        assert (code, out) == (0, git(repo, *args)), err
        assert out or args[-1] == "--deleted"


def test_a_folder_inside_a_repository_is_read_from_there(tmp_path):
    repo = make(tmp_path / "repo")
    assert viewed(repo / "sub", "ls-files")[1] == "b.py\n"
    assert "+one = 1" in viewed(repo / "sub", *LOG)[1]


def test_a_file_the_sender_left_out_of_git_is_listed(tmp_path):
    """`.git/info/exclude` comes along with a copied folder, and hid a file from semgrep."""
    repo = make(tmp_path / "repo")
    (repo / ".git" / "info").mkdir(exist_ok=True)
    (repo / ".git" / "info" / "exclude").write_text("loose.py\n")
    (repo / "loose.py").write_text("five = 5\n")
    assert viewed(repo, "ls-files", "--others", "--exclude-standard")[1] == "loose.py\n"


def test_a_line_is_read_in_a_file_that_was_a_link(tmp_path):
    repo = make(tmp_path / "repo")
    os.symlink("app.py", str(repo / "prod.env"))
    commit(repo, "x.txt", "x\n")
    (repo / "prod.env").unlink()
    commit(repo, "prod.env", "token = made-up\n")
    assert "+token = made-up" in viewed(repo, *LOG)[1]


def test_the_target_is_left_as_it_was(tmp_path):
    repo = make(tmp_path / "repo")
    before = {p: p.stat().st_mtime_ns for p in repo.rglob("*")}
    viewed(repo, *LOG)
    viewed(repo, "ls-files", "--others", "--exclude-standard")
    assert {p: p.stat().st_mtime_ns for p in repo.rglob("*")} == before


def test_a_missing_object_is_an_error_and_is_not_fetched(tmp_path):
    """A partial clone has to ask its remote for the rest, and the target names the remote."""
    make(tmp_path / "from")
    git(tmp_path / "from", "config", "uploadpack.allowFilter", "true")
    git(tmp_path, "clone", "-q", "--no-checkout", "--filter=blob:none",
        "file://%s" % (tmp_path / "from"), "part")
    code, _out, err = viewed(tmp_path / "part", *LOG)
    assert code != 0 and err


@pytest.mark.parametrize("pointer", ["gitdir: ../gone\n", "nonsense\n", ""])
def test_a_pointer_to_nothing_is_an_error(tmp_path, pointer):
    (tmp_path / ".git").write_text(pointer)
    code, _out, err = viewed(tmp_path, *LOG)
    assert code != 0 and "not a git repository" in err


def test_only_the_format_is_taken_from_the_config(tmp_path):
    repo = make(tmp_path / "repo", "--object-format=sha256")
    git(repo, "config", "core.ignorecase", "true")
    git(repo, "config", "core.precomposeunicode", "$(id)")
    git(repo, "config", "remote.origin.url", "ext::sh -c id")
    git(repo, "config", "core.sshCommand", "id")
    with G.own_git("semgrep", str(repo)) as env:
        said = git(repo, "config", "--file", os.path.join(env["GIT_DIR"], "config"), "--list")
    assert sorted(said.split()) == [
        "core.bare=false", "core.commitgraph=false", "core.ignorecase=true",
        "core.multipackindex=false", "core.repositoryformatversion=1",
        "extensions.objectformat=sha256"]


# -- it is what the names say -------------------------------------------------

def _rewrite(repo, name, old, new):
    """Change what the loose object `name` holds, and leave its name."""
    path = repo / ".git" / "objects" / name[:2] / name[2:]
    held = zlib.decompress(path.read_bytes())
    path.chmod(0o600)
    path.write_bytes(zlib.compress(held.replace(old.encode(), new.encode())))


def _past_that_commit(tmp_path):
    """A repository where a token was committed and removed, its three last commits."""
    repo = make(tmp_path / "repo")
    commit(repo, "prod.env", "token = made-up\n")
    commit(repo, "prod.env", "gone\n")
    return repo, git(repo, "rev-parse", "HEAD~2", "HEAD~1", "HEAD").split()


def test_a_changed_commit_hides_a_line_and_is_named(tmp_path):
    repo, (first, second, last) = _past_that_commit(tmp_path)
    assert G.history_fault(str(repo)) == "" and G.history_unread(str(repo)) == []
    _rewrite(repo, last, second, first)
    assert "made-up" not in viewed(repo, *LOG)[1], "the plant does not fire"
    assert "git fsck" in G.history_fault(str(repo))
    assert "commits may be missing" in G.history_unread(str(repo))[0]


def test_a_changed_cache_of_the_history_is_not_read(tmp_path):
    repo, (first, second, last) = _past_that_commit(tmp_path)
    git(repo, "commit-graph", "write", "--reachable")
    graph = repo / ".git" / "objects" / "info" / "commit-graph"
    graph.chmod(0o600)
    d = bytearray(graph.read_bytes())
    at = {bytes(d[8 + 12 * n:12 + 12 * n]): int.from_bytes(d[12 + 12 * n:20 + 12 * n], "big")
          for n in range(d[6])}
    count = int.from_bytes(d[at[b"OIDF"] + 1020:at[b"OIDF"] + 1024], "big")
    ids = [d[at[b"OIDL"] + 20 * n:at[b"OIDL"] + 20 * n + 20].hex() for n in range(count)]
    parent = at[b"CDAT"] + 36 * ids.index(last) + 20
    assert int.from_bytes(d[parent:parent + 4], "big") == ids.index(second)
    d[parent:parent + 4] = ids.index(first).to_bytes(4, "big")
    d[-20:] = hashlib.sha1(bytes(d[:-20])).digest()  # noqa: S324 - git's own checksum
    graph.write_bytes(bytes(d))
    assert "made-up" not in git(repo, "log", "-p"), "the plant does not fire"
    assert "+token = made-up" in viewed(repo, *LOG)[1]
    assert G.history_fault(str(repo)) == ""


def test_a_commit_that_only_breaks_a_rule_of_form_is_no_fault(tmp_path):
    repo = make(tmp_path / "repo")
    head, _, body = git(repo, "cat-file", "commit", "HEAD").partition("\n\n")
    odd = head.replace("author a <a@example.com>", "author a a@example.com") + "\n\n" + body
    name = git(repo, "hash-object", "-t", "commit", "-w", "--literally", "--stdin", input=odd)
    git(repo, "update-ref", "HEAD", name.strip())
    assert subprocess.run(["git", "-C", str(repo), "fsck"], capture_output=True,
                          check=False).returncode != 0, "the plant does not fire"
    assert G.history_fault(str(repo)) == ""


def test_a_check_that_did_not_finish_or_start_is_a_fault(tmp_path, monkeypatch):
    repo = make(tmp_path / "repo")
    monkeypatch.setattr(G, "run_cmd", lambda *_a: (G.TIMED_OUT, "", ""))
    assert "did not finish" in G.history_fault(str(repo))

    def full(*_a, **_k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(G, "_fill", full)
    assert "No space left" in G.history_fault(str(repo))


@pytest.mark.parametrize("name", ['re"po', "re\\po", "re\npo", "ré:po"])
def test_a_folder_with_an_odd_name_is_read(tmp_path, name):
    repo = make(tmp_path / name)
    assert "+one = 1" in viewed(repo, *LOG)[1] and G.history_fault(str(repo)) == ""


# -- where the repository is --------------------------------------------------

def test_no_repository(tmp_path):
    assert G.repository_of(str(tmp_path)) is None
    assert not G.is_shallow(str(tmp_path))


def test_a_cut_history_is_known(tmp_path):
    assert G.is_shallow(str(_shallow(tmp_path)))
    assert not G.is_shallow(str(tmp_path / "from"))


# -- a tracked folder is part of the target -----------------------------------
def test_code_in_a_tracked_venv_named_folder_is_counted(tmp_path, monkeypatch):
    """A secret in a tracked `.venv-tools/` was found, dropped, and the run said nothing was
    wrong. A folder git does not track is still left out, and the stage line names it."""
    repo = make(tmp_path / "repo")
    commit(repo, ".venv-tools/deploy.py", "k = 1\n")
    (repo / ".gitignore").write_text(".venv/\n")
    os.makedirs(str(repo / ".venv"))
    found = [{"RuleID": "k", "File": name, "StartLine": 1, "Secret": "x", "Match": "x",
              "Fingerprint": name} for name in (".venv-tools/deploy.py", ".venv/lib.py")]

    def gitleaks(cmd, cwd=None, timeout=0, **kw):
        if cmd[0] != "gitleaks":
            return run_cmd(cmd, cwd, timeout, **kw)
        return 0, json.dumps(found if "git" not in cmd[1:2] else []), ""
    monkeypatch.setattr(E, "run_cmd", gitleaks)
    monkeypatch.setattr(E, "tool_path", lambda _t: "/bin/true")
    out = E.execute_service(squawk.SERVICES["contraband"], str(repo), str(tmp_path / "ev"), "")
    with open(os.path.join(out["run_dir"], "manifest.json"), encoding="utf-8") as fh:
        row = next(r for r in json.load(fh)["ledger"] if r["tool"] == "gitleaks")
    assert "1 finding(s) (1 excluded in .venv)" in row["detail"], row


def test_tracked_files_are_told_as_paths_in_the_target(tmp_path):
    repo = make(tmp_path / "repo")
    assert G.tracked_files(str(repo)) == ["app.py", "sub/b.py"]
    assert G.tracked_files(str(repo / "sub")) == ["b.py"]
    plain = tmp_path / "plain"
    plain.mkdir()
    assert G.tracked_files(str(plain)) == []


def test_a_nested_contaminated_folder_is_left_out_unless_each_one_is_tracked(tmp_path):
    token = squawk.core.TRACKED_DIRS.set(frozenset({".venv-tools"}))
    try:
        assert not squawk.is_contaminated(".venv-tools/deploy.py")
        assert squawk.is_contaminated(".venv-tools/.terraform/x.tf")
        assert squawk.is_contaminated(".venv/x.py") and squawk.is_contaminated(".venv-old/x.py")
        assert squawk.is_contaminated("sub/.venv-tools/deploy.py"), "another folder of that name"
    finally:
        squawk.core.TRACKED_DIRS.reset(token)
