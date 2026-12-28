"""git reads the scanned repository, and nothing in it that git would run or obey.

A repository's own `.git/config` can name programs: `core.fsmonitor`, `diff.*.textconv`,
`gpg.program` and more. gitleaks runs `git log` and semgrep runs `git ls-files`, and git ran
what that file named, as the person scanning (2026-12-27). `git clone` does not carry the
sender's file. An archive or a copied folder does.

Switching off the keys one by one is not enough: with the known ones off, `gpg.program` still
ran. So a scanner that runs git gets a git directory of Squawk's own, through `GIT_DIR`. It has
Squawk's config, the target's commits and index, and none of the target's config, hooks,
attributes, replaced objects or grafts. The last three hid a secret in the history.

Measured with git 2.53.0, gitleaks 8.30.1 and semgrep 1.189.0. trivy, syft, checkov, bandit,
osv-scanner, trufflehog and zizmor ran no git command on the target. trivy runs git to fetch a
Terraform module the target names (see `own_git`).
"""

import contextlib
import os
import tempfile
from typing import Dict, Iterator, List, NamedTuple, Optional

from squawk.proc import run_cmd

#: The scanners that run git on the target.
RUNS_GIT = frozenset({"gitleaks", "semgrep"})

#: What is taken from the target's config: how to read the repository, and no more. Each
#: with the values it may have.
_FORMAT = {
    "extensions.objectformat": ("sha1", "sha256"),
    "extensions.refstorage": ("files", "reftable"),
    "core.ignorecase": ("true", "false"),
    "core.precomposeunicode": ("true", "false"),
}
#: The parts of a repository that say what is in it. git changes none of them here.
_OF_THE_WORKTREE = ("index",)
_OF_THE_REPOSITORY = ("refs", "packed-refs", "reftable", "shallow", "worktrees")
_POINTER_LIMIT = 4096


class Repository(NamedTuple):
    """Where a repository's parts are."""
    top: str            # the directory that holds `.git`
    git_dir: str        # its HEAD and index
    common: str         # its objects, refs and config: elsewhere for a linked worktree


def _first_line(path: str) -> str:
    """The first line of a small regular file, or "". Never waits on a named pipe."""
    if not os.path.isfile(path):
        return ""
    try:
        with open(path, encoding="utf-8", errors="surrogateescape") as fh:
            return fh.read(_POINTER_LIMIT).partition("\n")[0].rstrip("\r")
    except OSError:
        return ""


def repository_of(path: str) -> Optional[Repository]:
    """The repository `path` is in, or None. In a worktree or a submodule `.git` is a file
    that names the real directory."""
    here = os.path.abspath(path)
    while not os.path.lexists(os.path.join(here, ".git")):
        parent = os.path.dirname(here)
        if parent == here:
            return None
        here = parent
    git_dir = os.path.join(here, ".git")
    if os.path.isfile(git_dir):
        said = _first_line(git_dir)
        if said.startswith("gitdir:"):
            git_dir = os.path.normpath(os.path.join(here, said[len("gitdir:"):].strip()))
    shared = _first_line(os.path.join(git_dir, "commondir"))
    return Repository(here, git_dir, os.path.normpath(os.path.join(git_dir, shared)))


def is_shallow(path: str) -> bool:
    """Whether `path` is in a clone whose history was cut, as `git clone --depth` and most
    CI checkouts make. gitleaks reads what is there and calls it whole."""
    repo = repository_of(path)
    return repo is not None and os.path.isfile(os.path.join(repo.common, "shallow"))


def _format_of(common: str) -> Dict[str, str]:
    """The settings of `_FORMAT` in the target's config. git prints that file and does not
    act on it."""
    _code, out, _err = run_cmd(["git", "config", "--file", os.path.join(common, "config"),
                                "--null", "--list"], None, 10)
    found = {}
    for entry in out.split("\0"):
        key, _, value = entry.partition("\n")
        if value.lower() in _FORMAT.get(key, ()):
            found[key] = value.lower()
    return found


def _config(settings: Dict[str, str]) -> str:
    """Squawk's own config file for a repository of this format."""
    extended = any(k.startswith("extensions.") for k in settings)
    lines: List[str] = ["[core]", "bare = false",
                        "repositoryformatversion = %d" % (1 if extended else 0)]
    for key, value in sorted(settings.items()):
        section, _, name = key.partition(".")
        lines += ["[%s]" % section, "%s = %s" % (name, value)]
    return "\n".join(lines) + "\n"


def _fill(view: str, repo: Repository) -> None:
    """Squawk's git directory for `repo`: its own HEAD and config, and links to the rest.
    A link to a part this repository does not have reads to git as that part missing.
    Left empty when `.git` points at nothing: git then says there is no repository."""
    if not os.path.isdir(repo.git_dir):
        return
    with open(os.path.join(view, "HEAD"), "w", encoding="utf-8",
              errors="surrogateescape") as fh:
        fh.write(_first_line(os.path.join(repo.git_dir, "HEAD")) + "\n")
    with open(os.path.join(view, "config"), "w", encoding="utf-8") as fh:
        fh.write(_config(_format_of(repo.common)))
    names = [n for n in os.listdir(repo.git_dir) if n.startswith("sharedindex.")]
    links = [(repo.git_dir, n) for n in (*_OF_THE_WORKTREE, *names)]
    links += [(repo.common, n) for n in _OF_THE_REPOSITORY]
    # What the owner told git not to list. semgrep leaves the same files out, as before.
    os.mkdir(os.path.join(view, "info"))
    links.append((repo.common, os.path.join("info", "exclude")))
    for where, name in links:
        os.symlink(os.path.join(where, name), os.path.join(view, name))


@contextlib.contextmanager
def own_git(tool: str, target: str, where: Optional[str] = None) -> Iterator[Dict[str, str]]:
    """The environment that gives `tool` Squawk's git directory for `target`, for as long as
    the block runs. A scanner that runs no git on the target can run it for something else:
    trivy asks git for a Terraform module, from `where` it runs. With an evidence folder in
    the scanned repository that git read the target's config, so it may not look above
    `where` for a repository."""
    if tool not in RUNS_GIT:
        above = os.path.dirname(os.path.realpath(where)) if where else ""
        yield {"GIT_CEILING_DIRECTORIES": above} if above else {}
        return
    with view_of(target) as said:
        yield said


@contextlib.contextmanager
def view_of(target: str) -> Iterator[Dict[str, str]]:
    """The environment in which git reads `target` through Squawk's git directory. Outside a
    repository the directory is empty, so git finds none there: a folder can also be laid out
    as a bare repository, config and all."""
    with tempfile.TemporaryDirectory(prefix="squawk-git-") as view:
        repo = repository_of(target)
        said = {"GIT_DIR": view, "GIT_NO_REPLACE_OBJECTS": "1"}
        if repo is not None:
            _fill(view, repo)
            said.update(GIT_WORK_TREE=repo.top,
                        GIT_OBJECT_DIRECTORY=os.path.join(repo.common, "objects"))
        yield said


def tracked_files(target: str) -> List[str]:
    """The files git tracks under `target`, as paths in it, or none when git cannot say."""
    if repository_of(target) is None:
        return []
    try:
        with view_of(target) as said:
            _code, out, _err = run_cmd(["git", "-C", target, "ls-files", "--cached", "-z"],
                                       cwd=None, timeout=60, extra_env=said)
    except OSError:
        return []
    return [name for name in out.split("\0") if name]


def gitignore_hides_tracked(target: str) -> bool:
    """Whether a scanner that obeys `.gitignore` leaves out files that are part of `target`:
    git tracks one the list names, or there is no git here to say which files are."""
    try:
        with view_of(target) as said:
            code, out, _err = run_cmd(["git", "-C", target, "ls-files", "--cached", "--ignored",
                                       "--exclude-standard", "-z"], None, 60, said)
    except OSError:
        return True
    return code != 0 or bool(out)


__all__ = [
    'RUNS_GIT',
    'Repository',
    'gitignore_hides_tracked',
    'is_shallow',
    'own_git',
    'repository_of',
    'tracked_files',
    'view_of',
]
