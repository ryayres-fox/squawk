"""What a merge itself changed, for gitleaks to read.

`git log -p` prints nothing for a merge, and gitleaks reads what it prints. A secret typed in
while merging was in the history and never read (2026-12-28). git can print the merge it
would have made and the difference from the real one (`--remerge-diff`), but it then renews
the time on the repository's own object files, and Squawk writes nothing in a target.

`git log --cc` only reads. It prints the lines of a merge that are in none of its parents,
which is what nobody has scanned yet: the others are in the commits they came from. Its
format is not one gitleaks reads, so those lines are put in files of Squawk's own.
"""

import contextlib
import os
import re
import tempfile
from typing import Dict, Iterator, List, NamedTuple, Tuple

from squawk.git_view import view_of
from squawk.proc import run_cmd

_LOG = ("log", "--all", "--full-history", "--merges", "--cc", "-U0", "--text",
        "--no-textconv", "--no-ext-diff", "--no-color", "--format=%x00%H")
_TIMEOUT = 900
_HUNK = re.compile(r"(@@@+) .*?\+(\d+)(?:,\d+)? \1")
_ESCAPED = re.compile(rb'\\([0-7]{3}|.)')
_LETTERS = {b"n": b"\n", b"t": b"\t", b"r": b"\r", b"a": b"\a", b"b": b"\b", b"f": b"\f",
            b"v": b"\v"}


class MergedFile(NamedTuple):
    """The lines one merge brought into one file."""
    commit: str
    path: str
    lines: List[Tuple[int, str]]        # the number each has in the file, and its text


def _plain(name: str) -> str:
    """A path as git prints it in a header, with git's quoting taken off."""
    if not name.startswith('"'):
        return name
    raw = name.strip().strip('"').encode("utf-8", "surrogateescape")
    return _ESCAPED.sub(
        lambda m: bytes([int(m.group(1), 8) & 255]) if len(m.group(1)) == 3
        else _LETTERS.get(m.group(1), m.group(1)), raw).decode("utf-8", "surrogateescape")


def merged_files(text: str) -> List[MergedFile]:
    """What `git log --cc` printed, as the lines that are in none of a merge's parents."""
    out: List[MergedFile] = []
    for entry in text.split("\0")[1:]:
        commit, _, body = entry.partition("\n")
        parents = number = 0
        for line in body.split("\n"):
            hunk = _HUNK.match(line)
            if line.startswith("diff --cc "):
                out.append(MergedFile(commit, _plain(line[len("diff --cc "):]), []))
                parents = 0
            elif hunk:
                parents, number = len(hunk.group(1)) - 1, int(hunk.group(2))
            elif parents and "-" not in line[:parents] and line[:1] in ("+", " "):
                if line[:parents] == "+" * parents:
                    out[-1].lines.append((number, line[parents:]))
                number += 1
    return [f for f in out if f.lines]


def _own_name(path: str) -> str:
    """The path to give the lines in Squawk's folder: the same one, because some rules
    depend on it, unless it would lead out of there."""
    parts = path.split("/")
    odd = any(p in ("", ".", "..") or p.lower() == ".git" or len(os.fsencode(p)) > 200
              for p in parts)
    return "file" if odd or len(path) > 1000 or "\0" in path else path


def _write(folder: str, found: List[MergedFile]) -> None:
    for n, file in enumerate(found):
        path = os.path.join(folder, str(n), _own_name(file.path))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", errors="surrogateescape", newline="\n") as fh:
            fh.writelines(text + "\n" for _number, text in file.lines)


class MergeError(Exception):
    """git could not print the merges. Says why."""


@contextlib.contextmanager
def merges_of(target: str) -> Iterator[Tuple[str, List[MergedFile]]]:
    """(a folder with one numbered directory per file, what each number is), for as long as
    the block runs."""
    with view_of(target) as said:
        code, out, err = run_cmd(["git", "-C", target, *_LOG], None, _TIMEOUT, said)
    if code != 0:
        raise MergeError("git could not print the merges: %s" % (err.strip()[-200:] or code))
    found = merged_files(out)
    with tempfile.TemporaryDirectory(prefix="squawk-merges-") as folder:
        _write(folder, found)
        yield folder, found


def place_of(path: str, line: object, found: List[MergedFile]) -> Dict[str, object]:
    """Where a finding in Squawk's folder is in the repository: commit, path and line."""
    file = found[int(path.split("/", 1)[0])]
    row = int(str(line)) if str(line).isdigit() else 0
    return {"commit": file.commit, "path": file.path,
            "line": file.lines[row - 1][0] if 0 < row <= len(file.lines) else ""}


__all__ = [
    'MergeError',
    'MergedFile',
    'merged_files',
    'merges_of',
    'place_of',
]
