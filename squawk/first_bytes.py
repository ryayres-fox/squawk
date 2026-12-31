"""Files that a scanner for secrets leaves out because of the first bytes in them.

gitleaks and trufflehog take the kind of a file from its first bytes, and skip what is an
archive, a program or a picture. Neither says so. A shell script whose first line is
`BZh91=1` still runs, and the secret in it was gone from the next scan (gitleaks 8.30.1,
trufflehog 3.100.1, 2026-12-30). `tests/test_first_bytes.py` holds the lists here to both.

A real picture has no text to miss. So only a file that is text after such a start is named.
"""

import os
from typing import Dict, List, Tuple

from squawk.core import is_contaminated, open_regular, walk_tree

_BOTH = (b"BZh", b"\x1f\x8b", b"PK\x03\x04", b"\xfd7zXZ\x00",
         b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"\x28\xb5\x2f\xfd", b"LZIP", b"MZ", b"%PDF",
         b"FWS", b"CWS", b"!<arch>", b"\xca\xfe\xba\xbe")
_SKIPPED: Dict[str, Tuple[bytes, ...]] = {
    "gitleaks": (*_BOTH, b"MSCF", b"Cr24", b"\x1f\x9d", b"\x1f\xa0", b"%!PS", b"{\\rtf",
                 b"SQLi", b"PK\x05\x06", b"PK\x07\x08", b"\x7fELF",
                 b"\x00asm\x01\x00\x00\x00", b"\xcf\xfa\xed\xfe",
                 b"\xfe\xed\xfa\xcf", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", b"\xed\xab\xee\xdb"),
    "trufflehog": (*_BOTH, b"GIF8", b"\x00\x00\x01\x00", b"\xff\xd8\xff", b"\x04\x22\x4d\x18",
                   b"\x89PNG", b"8BPS", b"\xed\xab\xee\xdb", b"\xff\x06\x00\x00sNaPpY", b"II*\x00",
                   b"MM\x00*", b"wOFF", b"wOF2", b"x\x9c", b"x\x01", b"ZWS", b"FLV\x01",
                   b"glTF\x02\x00\x00\x00", b"\xff\x0a", b"\xff\xfb", b"\x00\x00\x01\xba")}
#: (where, what) of the marks that are not at the start.
_FURTHER_IN = {"gitleaks": ((257, b"ustar"), (128, b"DICM")),
               "trufflehog": ((4, b"ftypmp42"), (8, b"WAVE"), (8, b"WEBP"))}
#: Documents whose text is their form. What is in one is not a line somebody runs.
_DOCUMENTS = (".pdf", ".ps", ".eps", ".ai", ".rtf")

_LOOKED_AT = 65536
_NOT_TEXT = "".join(map(chr, sorted(set(range(32)) - set(b"\t\n\r\f\x1b")))) + "\ufffd"


def _start(path: str) -> bytes:
    try:
        with open_regular(path) as fh:
            return fh.read(_LOOKED_AT)
    except OSError:
        return b""


def _is_skipped(tool: str, start: bytes) -> bool:
    return (start.startswith(_SKIPPED.get(tool, ()))
            or any(start[at:at + len(mark)] == mark for at, mark in _FURTHER_IN.get(tool, ())))


def _is_text(start: bytes) -> bool:
    """Whether what follows the mark is text, but for one character in ten: a comment can be
    in an old encoding."""
    rest = (start[16:] or start).decode("utf-8", "replace")
    return sum(map(rest.count, _NOT_TEXT)) * 10 <= len(rest)


def leaves_out(tool: str, path: str) -> bool:
    """Whether this scanner skips the file at `path` for its first bytes."""
    return tool in _SKIPPED and _is_skipped(tool, _start(path))


def text_left_out(tool: str, target: str) -> List[str]:
    """The files under `target` that this scanner skips and that are text all the same."""
    out: List[str] = []
    if tool not in _SKIPPED:
        return out
    for here, dirs, names in walk_tree(target):
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in names:
            path = os.path.join(here, name)
            rel = os.path.relpath(path, target)
            if name.lower().endswith(_DOCUMENTS) or os.path.islink(path) or is_contaminated(rel):
                continue
            start = _start(path)
            if _is_skipped(tool, start) and _is_text(start):
                out.append(rel)
    return out


__all__ = ["leaves_out", "text_left_out"]
