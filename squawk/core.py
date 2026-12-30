"""Constants, logging, the finding model, and the small helpers everything else uses."""

import calendar
import contextvars
import datetime
import errno
import hashlib
import json
import logging
import logging.handlers
import os
import re
import shlex
import shutil
import stat
import sys
import threading
import time
import zipfile
from typing import (
    Any,
    BinaryIO,
    Callable,
    Dict,
    FrozenSet,
    Iterator,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Pattern,
    Set,
    Tuple,
)

# The process code (the scanner subprocess, the children registry, stopping
# them, each child's environment) is `squawk.proc`. Only what
# this module's own code calls is imported here; other modules import from
# `squawk.proc`, and a test patches a name where it is looked up.
from squawk.logins import OTHER_WAY, login_in, login_inside
from squawk.proc import ask, capture, env, run_cmd

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

DEFAULT_EVIDENCE = os.path.expanduser("~/scan-evidence")
LOG_NAME = "squawk.log"
LOG_MAX_BYTES = 5 * 1024 * 1024
LOG_KEEP = 5

# Logging is ON by default and not optional.
#
# Nothing here is "done" because it was asserted to work; it is done when there
# is a record showing it ran. That matters twice over for the refusals — the
# loopback bind guard, the private-target rail, the cross-origin block. A
# control that refuses something and leaves no trace cannot be audited later,
# by anyone, including the person who wrote it. So every refusal is logged at
# WARNING with the reason, alongside the ordinary lifecycle events.
LOG = logging.getLogger("squawk")

# The run this thread is in, "" outside one. Set once when a run starts
# (engine.execute_service), so every line the run logs carries it and no line
# has to remember to: the web server runs jobs on threads, and their GAP and
# DRIFT lines interleaved in one log with nothing to tell them apart (found
# 2026-12-20). A new thread starts with an empty context, so two jobs never
# see each other's run.
RUN_ID: "contextvars.ContextVar[str]" = contextvars.ContextVar("squawk_run", default="")
LOG_FORMAT = "%(asctime)s %(levelname)-7s %(run_tag)s%(message)s"


class _RunTag(logging.Filter):
    """Stamp each record with `run=<id> `, or nothing outside a run."""

    def filter(self, record: logging.LogRecord) -> bool:
        rid = RUN_ID.get()
        record.run_tag = "run=%s " % rid if rid else ""
        return True


LOG.addFilter(_RunTag())


#: The characters that would end a log line, or move a terminal's cursor.
_LINE_BREAKING = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029]")


class _OneLine(logging.Formatter):
    """One record, one line. A request's headers and a scanner's own words
    both reach the log, and a header may be folded over two lines: the second
    was written as a line of its own, dated and worded by whoever sent it.
    Every control character is written as its escape instead."""

    def format(self, record):
        return _LINE_BREAKING.sub(
            lambda m: m.group(0).encode("unicode_escape").decode("ascii"),
            super().format(record))


def setup_logging(evidence_root, verbose=False):
    """Attach a rotating file log under the evidence root. Returns its path, or
    None if the log could not be opened — and says so on stderr rather than
    continuing silently, because a run nobody can audit should not look like a
    normal one."""
    if LOG.handlers:
        return getattr(LOG, "_squawk_path", None)
    LOG.setLevel(logging.DEBUG if verbose else logging.INFO)
    LOG.propagate = False
    path = os.path.join(evidence_root, LOG_NAME)
    try:
        os.makedirs(evidence_root, exist_ok=True)
        handler = logging.handlers.RotatingFileHandler(
            path, maxBytes=LOG_MAX_BYTES, backupCount=LOG_KEEP, encoding="utf-8",
            errors="backslashreplace")
        # Owner-only, both of them. The host self-audit flagged this on its
        # first real run: the evidence root and the log were being created with
        # the default umask, so every finding, target and refusal this tool
        # recorded was readable by any other local user. The log is the more
        # awkward of the two, because it is a list of everything this machine
        # has been pointed at.
        #
        # Best-effort by design. A pre-existing directory owned by someone else
        # cannot be chmod'ed here, and failing the run over it would be worse
        # than continuing — the self-audit reports the condition either way.
        for target_path, mode in ((evidence_root, 0o700), (path, 0o600)):
            try:
                os.chmod(target_path, mode)
            except OSError:
                pass
    except OSError as exc:
        sys.stderr.write("squawk: LOGGING IS OFF — could not open %s (%s). "
                         "Actions will not be recorded and cannot be audited.\n"
                         % (path, exc))
        return None
    fmt = _OneLine(LOG_FORMAT, datefmt="%Y-%m-%dT%H:%M:%SZ")
    fmt.converter = time.gmtime          # UTC, to match run ids
    handler.setFormatter(fmt)
    LOG.addHandler(handler)
    LOG._squawk_path = path  # type: ignore[attr-defined]  # a mark of ours on the logger
    return path
DEFAULT_PORT = 8787
LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")


def host_is_loopback(hostport: str) -> bool:
    """True if an HTTP Host header names this machine's loopback.

    The server binds loopback, but a browser that was DNS-rebound to
    127.0.0.1 sends `Host: evil.example:8787`, and a page from that origin is
    then same-origin with Squawk: it can read every finding and POST a scan.
    Comparing Origin to Host does not catch that, because both are the
    attacker's. Refusing any Host that is not loopback does."""
    h = (hostport or "").strip().lower()
    if h.startswith("["):                     # [::1]:8787
        h = h[1:h.index("]")] if "]" in h else h[1:]
    elif h.count(":") == 1:                   # 127.0.0.1:8787, not a bare IPv6
        h = h.split(":", 1)[0]
    return h in LOOPBACK_HOSTS
BASE_TITLE = "Local scan report"  # baseline-issue title convention (later iteration)

# Directories a lived-in working tree accumulates that no scanner's default
# exclusion knows about. Counting these would turn provider plugin binaries and
# virtualenvs into thousands of phantom "findings". We filter them from every
# count and report the excluded total separately, so the noise is visible, not
# hidden. See the handoff's grype 12 -> 1,270 story.
CONTAMINATION_DIRS = (".terraform", ".terraform.nosync", ".venv", ".local-scans")

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info", "unknown")

# --------------------------------------------------------------------------- #
# Core data model
# --------------------------------------------------------------------------- #


class Finding(NamedTuple):
    scanner: str
    identity: str          # stable key: no timestamps, no absolute paths
    severity: str          # normalized to SEVERITY_ORDER
    title: str
    path: str              # repo-relative where meaningful, else a locator
    # Everything a reader needs to DECIDE, kept rather than discarded: what it
    # is, what proved it, and what to do about it. A finding you cannot act on
    # is a finding you will not act on.
    detail: Optional[dict] = None


class StageResult(NamedTuple):
    tool: str
    mode: str
    status: str            # "ok" | "skipped" | "error" | "gap"
    detail: str
    raw_file: Optional[str]
    findings: List[Finding]
    excluded: int          # findings dropped by the contamination filter
    coverage: "Optional[Coverage]" = None   # what the scanner examined
    ran: Optional[dict] = None              # the command, its timeout and where each came from
    # the scanner produced a recognised document (parsed), not empty/garbage
    document_ok: bool = False


def norm_severity(value: Optional[str]) -> str:
    if not value:
        return "unknown"
    v = str(value).strip().lower()
    aliases = {
        "crit": "critical",
        "important": "high",
        "moderate": "medium",
        "warning": "medium",
        "note": "low",
        "informational": "info",
        "unknown": "unknown",
        "error": "high",
    }
    v = aliases.get(v, v)
    return v if v in SEVERITY_ORDER else "unknown"


# An asset is a thing that EXISTS in a target, recorded apart from what was
# CHECKED about it. A finding is a claim; an asset is the subject the claims
# attach to. Keeping the two separate is what lets a later run say "this
# workflow exists and nothing has examined it" (unknown, I8) rather than
# drawing silence as a clean bill. This is the record only; derivation, the
# per-run inventory, and the operator-supplied tags (environment, criticality,
# owner) are later chunks.
#
# Kinds are closed so the inventory cannot grow a typo'd category that no view
# counts. The closure is enforced, not just asserted: `make_asset` rejects a
# kind outside this tuple. Not every kind is derived yet; the first chunk fills
# `workflow`. Construct an Asset through `make_asset`, never by hand, so the
# identity always matches the name and the I5 rules below always hold.
ASSET_KINDS = (
    "repo", "workflow", "action", "image", "dependency", "pipeline-identity",
    "runner",
)


class Asset(NamedTuple):
    kind: str              # one of ASSET_KINDS (enforced by make_asset)
    identity: str          # stable key (I5): no timestamps, absolute paths or hosts
    name: str              # human locator, repo-relative where meaningful
    detail: Optional[dict] = None


def asset_identity(kind: str, name: str) -> str:
    """A stable, portable key for an asset (I5): the same `kind` and `name`
    give the same key on any machine, next run, from any working directory.

    The rule is enforced here, not merely promised: a name that is empty,
    absolute, or carries a `..` segment would make the key depend on where the
    scan ran, so it raises `ValueError` rather than emit a key that does not
    travel. The name otherwise goes in verbatim — like a role ARN in a
    finding's identity — because it is already the stable key; slugging it
    would truncate and could collide two distinct paths into one.

    The name is not normalised. squawk runs on POSIX, where the path separator
    is `/` and a backslash is an ordinary filename byte: normalising it would
    merge two distinct files into one key. Unicode is left as written for the
    same reason — the NFC and NFD spellings of a name are two different files
    on Linux, so they are two different assets, not one.

    Dangerous bytes are percent-encoded so the key is always one line and
    writable. A filename may legally hold a newline, an ESC, or (through
    `surrogateescape`) a byte that is not valid UTF-8; left in, a newline would
    split the key across two lines so the tail reads as a second forged
    identity, and a lone surrogate would raise on a UTF-8 write. Control bytes
    (`< 0x20`, `0x7f`), surrogate-escaped bytes, and `%` itself encode to
    `%XX`. `%` must encode too, or a literal `%0A` in a name would collide with
    an escaped newline — the encoding has to be injective. A printable name,
    `café.yml` included, is unchanged, so ordinary identities do not move.
    """
    n = str(name)
    if not n or os.path.isabs(n) or ".." in n.split("/"):
        raise ValueError(
            "asset name must be a non-empty repo-relative path, got %r" % (name,))
    return "%s:%s" % (kind, "".join(_escape_identity_char(ch) for ch in n))


def _escape_identity_char(ch: str) -> str:
    """One character of an asset name, safe for the identity key (see
    `asset_identity`). Injective: `%` is reserved as the escape introducer, so
    the mapping can never make two distinct names collide."""
    o = ord(ch)
    if ch == "%":
        return "%25"
    if o < 0x20 or o == 0x7f:               # a control byte (newline, ESC, …)
        return "%%%02X" % o
    if 0xd800 <= o <= 0xdfff:               # a non-UTF-8 byte via surrogateescape
        return "%%%02X" % (o & 0xff)
    return ch


def make_asset(kind: str, name: str, detail: Optional[dict] = None) -> Asset:
    """Build an `Asset`, deriving its identity so the two never disagree.

    This is the only supported way to make an Asset. It raises `ValueError` on
    a kind outside `ASSET_KINDS` (so a typo cannot create a category no view
    counts) and, through `asset_identity`, on a name that is not a portable
    repo-relative path.
    """
    if kind not in ASSET_KINDS:
        raise ValueError(
            "asset kind %r is not one of: %s" % (kind, ", ".join(ASSET_KINDS)))
    return Asset(kind, asset_identity(kind, name), name, detail)


# An inventory is a list of assets plus how complete that list is. The
# completeness is the honest part: a reader must be able to tell "this tree
# holds no workflow" from "we could not finish reading it" and from "we stopped
# at a limit" (I1, I8, I12, I15). The state lives here, on the inventory, never
# on an Asset — an Asset is one thing that exists; completeness is a property of
# the search that found them.
#:   complete  — the tree was read in full; absence is real absence.
#:   truncated — a limit was hit; some assets exist that are not listed.
#:   unknown   — part of the tree could not be read; absence proves nothing.
COMPLETENESS = ("complete", "truncated", "unknown")

#: Why a path is listed as skipped rather than counted. Closed, so the
#: vocabulary cannot grow a category a reader does not know to look for.
#:   unreadable   — the directory could not be read (permissions, a bad path).
#:   contaminated — filtered by the contamination rule; it may still hold a real
#:                  workflow, so it is reported, not silently dropped.
#:   irregular    — a path whose name matched but which is not a regular file
#:                  (a dangling symlink, a named pipe): not a workflow to read,
#:                  and not something to hand a scanner, but seen, so reported.
#:   too-large    — a regular file whose size is over the content-read limit, so
#:                  it was not read into memory for the identity scan (I12): seen
#:                  and listed, its identity capabilities unknown.
#:   unresolved   — a workflow whose `permissions:` the identity text scan could
#:                  not read (an anchor, alias, tag, block scalar, explicit key
#:                  or escaped scalar): a grant may be present, so it is listed
#:                  unresolved, never called absent (I8, §21-O).
SKIP_REASONS = ("unreadable", "contaminated", "irregular", "too-large",
                "unresolved")


class Skipped(NamedTuple):
    name: str              # repo-relative path that was not counted
    reason: str            # one of SKIP_REASONS
    # which scan could not resolve it, and why -- e.g. "runner: runs-on",
    # "oidc: permissions-entry", "uses: dynamic-uses". Only `unresolved` carries
    # it, so the record names the actual cause instead of one fixed sentence.
    detail: str = ""


class Inventory(NamedTuple):
    assets: List["Asset"]
    state: str             # one of COMPLETENESS
    skipped: List["Skipped"]   # what was not counted, and why
    note: str              # names the limit or the unread paths (I12); "" when complete


# Where a finding lives decides what question it answers. `assert` in a test is
# what a test is made of; the same line in shipped code is bandit's B101. A real
# first run of this repository reported 2435 findings, 2355 of them in test
# files -- the 80 that were about the product could not be seen past them.
#
# Nothing is dropped for being here. The findings are recorded, counted and
# linked; the page shows the product's findings first and says how many are
# behind the other number (I12: the cap that is printed is not a cap).
# Only the names that mean tests in every ecosystem that uses them.
# `fixtures/`, `testdata/`, `e2e/`, `spec/` and `specs/` were here too, and a
# Terraform module under fixtures/ -- the world-open security group in the
# review's own synthetic repository -- went behind the test-code link while
# the Overview counted it as one of three high findings.
# The safe direction to be wrong in is product code.
TEST_DIRS = ("test", "tests", "testing", "__tests__")
TEST_PREFIXES = ("test_", "conftest")
TEST_SUFFIXES = ("_test", "_spec", ".test", ".spec")


def is_test_code(relpath: str) -> bool:
    """True when a path is test code by the conventions of its ecosystem.

    Deliberately conservative on both sides. `tests/` and `test_x.py` are
    unambiguous; a directory merely CONTAINING the word ("latest", "contest")
    is not, which is why the check is on whole path segments. A project that
    keeps tests somewhere else reads as product code here, which is the safe
    direction to be wrong in: a finding shown that did not need to be is a
    nuisance, and a finding hidden that mattered is this tool's cardinal sin.
    """
    parts = [p for p in str(relpath or "").replace("\\", "/").split("/") if p]
    if not parts:
        return False
    if any(p.lower() in TEST_DIRS for p in parts[:-1]):
        return True
    base = parts[-1].lower()
    stem = base.rsplit(".", 1)[0] if "." in base else base
    return (base.startswith(TEST_PREFIXES)
            or stem.endswith(TEST_SUFFIXES)
            or base in TEST_DIRS)


#: The directories with such a name that git tracks files in, for the run in this
#: thread. They are part of the target: a secret in a tracked `.venv-tools/` was found
#: and then dropped, and the run said nothing was wrong (2026-12-27).
TRACKED_DIRS: "contextvars.ContextVar[FrozenSet[str]]" = contextvars.ContextVar(
    "squawk_tracked_dirs", default=frozenset())


def contaminated_dirs(relpath: str) -> List[str]:
    """Each directory on this path that a working tree gathers and nobody wrote."""
    parts = relpath.replace("\\", "/").split("/")
    return ["/".join(parts[:n]) for n, p in enumerate(parts, 1)
            if p in CONTAMINATION_DIRS or p.startswith(".venv")]


def is_contaminated(relpath: str) -> bool:
    return any(d not in TRACKED_DIRS.get() for d in contaminated_dirs(relpath))


# --------------------------------------------------------------------------- #
# Append-only files whose lines hash the line before them: the decisions ledger
# and the retention record. One discipline, so a line cannot be edited, removed
# or forged into the middle without every later line disagreeing. Shared here
# because both `decisions` and `evidence` need it and neither may import the
# other.
# --------------------------------------------------------------------------- #

_CHAIN_LOCK = threading.Lock()


def line_sha256(line: str) -> str:
    """The hash of one ledger line: its bytes, without the newline."""
    return hashlib.sha256(line.rstrip("\n").encode("utf-8")).hexdigest()


def last_line_sha256(path: str) -> str:
    """The hash of the last line already in the file, or "" for the first
    line ever. Empty is the honest value for "there is nothing before this"."""
    prev = ""
    try:
        with open(path, encoding="utf-8") as fh:
            for raw in fh:
                if raw.strip():
                    prev = line_sha256(raw)
    except (OSError, ValueError):
        return prev
    return prev


def append_chained(path: str, event: dict) -> dict:
    """Append one JSON line carrying `prev_sha256`, the hash of the line before
    it. The read of the previous line and the append happen under one lock —
    a thread lock, and an exclusive file lock where the platform has one — so
    two writers cannot both read the same predecessor and leave the file with
    a fork in its chain. That happened: two triage marks a moment apart, and
    `verify` then reported the ledger as tampered with."""
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        with _CHAIN_LOCK:
            locked = False
            try:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX)
                locked = True
            except (ImportError, OSError):
                locked = False      # no cross-process lock here; the thread lock holds
            try:
                event["prev_sha256"] = last_line_sha256(path)
                line = json.dumps(event, sort_keys=True) + "\n"
                os.write(fd, line.encode("utf-8"))
            finally:
                if locked:
                    fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)
    return event


def walk_chain(path: str, since_head: str = "", min_version: int = 2,
               what: str = "entry") -> dict:
    """Walk a chained file and name the first line that does not hold.

    Returns the line count, the state (`ok`, `broken`, `unverifiable`), why,
    `head` (the hash of the last line, which the caller records so the next
    walk can tell whether the newest line changed), and every parsed event.
    A chain vouches for every line except its own last one; `since_head` is
    what closes that, by carrying the previous walk's head forward. `lost` is
    set when that line is not there any more: the one break a person can accept
    (`squawk verify --accept-lost`). A line older than `min_version` has no
    `prev_sha256` and is `unverifiable`, never `ok`: "I could not tell" is not
    a pass."""
    out: Dict[str, object] = {"path": path, "present": os.path.exists(path),
                              "lines": 0, "state": "ok", "detail": "",
                              "broken_at": 0, "unverifiable": 0, "head": "",
                              "lost": False, "events": []}
    events: List[dict] = []
    if not out["present"]:
        out["detail"] = "nothing recorded"
        if since_head:
            out.update(state="broken", lost=True, detail="the file verified earlier is gone")
        return out
    prev = ""
    seen = set()
    lines = unverifiable = 0
    try:
        with open(path, encoding="utf-8") as fh:
            for n, raw in enumerate(fh, 1):
                if not raw.strip():
                    continue
                lines += 1
                try:
                    ev = json.loads(raw)
                except ValueError:
                    out.update(state="broken", broken_at=n, lines=lines,
                               detail="line %d does not parse" % n)
                    return out
                if not isinstance(ev, dict):
                    out.update(state="broken", broken_at=n, lines=lines,
                               detail="line %d is not a record" % n)
                    return out
                if int(ev.get("v", 1) or 1) < min_version:
                    unverifiable += 1
                elif ev.get("prev_sha256", "") != prev:
                    # The line that changed is the one BEFORE this one: this
                    # line still records what it was told, and what it was
                    # told no longer matches what is there.
                    out.update(state="broken", broken_at=n, lines=lines,
                               detail=("line %d records the line before it as %s, "
                                       "but line %d now hashes to %s — line %d was "
                                       "changed, replaced or removed"
                                       % (n, (ev.get("prev_sha256") or "nothing")[:16],
                                          n - 1, (prev or "nothing")[:16], n - 1)))
                    return out
                prev = line_sha256(raw)
                seen.add(prev)
                events.append(ev)
    except OSError as exc:
        out.update(state="unverifiable", detail="cannot read it: %s" % exc)
        return out
    out.update(lines=lines, unverifiable=unverifiable, head=prev, events=events)
    if since_head and since_head not in seen:
        out.update(state="broken", broken_at=lines, lost=True,
                   detail=("the last line verified on the previous run (%s) is no "
                           "longer there: the newest %s was changed or removed"
                           % (since_head[:16], what)))
        return out
    if unverifiable:
        out.update(state="unverifiable",
                   detail="%d line(s) were written before this file was chained"
                          % unverifiable)
    else:
        out["detail"] = "%d line(s), each linked to the one before it" % lines
    return out


def sha256_file(path: str) -> str:
    """The sha256 of a file, read in blocks so a large raw report does not have
    to fit in memory. Full 64 hex chars: this one is used to prove a file was
    not edited, so it is never truncated the way `fingerprint` is."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


#: The template `squawk note` opens in $EDITOR. Prose in a shell argument gets
#: written badly or not at all, so the capture is an editor buffer with the
#: questions already in it — the same reason `git commit` does not take -m for
#: anything that matters.
NOTE_TEMPLATE = """\
# A finding you found yourself. Lines starting with # are ignored.
#
# `title` and `severity` are required, and so is `how found`: a finding with no
# account of how it was found is not evidence, it is an assertion. Severity is
# one of: critical, high, medium, low, info.

title:
severity:

## how found
# The commands, in the order you ran them. Enough that somebody else gets the
# same result.

## evidence
# What you saw. Paste it verbatim — the response, the output, the error.

## impact
# What it gets an attacker. Say "not established" rather than guessing.

## remediation
# What fixes it, if you know.

## retest
# The steps that show it is fixed: how it was found, run again, and the
# result that means fixed. Left empty, the report says to repeat how it was
# found. Start no line with #: it is read as a comment.

## references
# One per line: the CWE, the OWASP entry, the vendor's guidance.

# Any other `## heading` you add (a control mapping, a ticket) is kept and
# printed in the report after these.
"""

#: The sections the template offers, in the order a report wants them.
NOTE_SECTIONS = ("how found", "evidence", "impact", "remediation")

#: Required, and refused rather than written half-empty: a locker entry that
#: cannot be reproduced is not worth the disk it sits on.
NOTE_REQUIRED = ("title", "severity", "how found")


def slug(text: str, cap: int = 48) -> str:
    """A stable, path-safe fragment of a title, for a finding's identity.

    Lower case, non-alphanumerics collapsed to a dash. The identity has to be
    the same next time the same thing is recorded, or the differential reports
    a new finding every session.
    """
    out = []
    for ch in (text or "").lower():
        out.append(ch if ch.isalnum() else "-")
    joined = "".join(out)
    while "--" in joined:
        joined = joined.replace("--", "-")
    return joined.strip("-")[:cap] or "note"


def parse_note(text: str) -> Dict[str, str]:
    """Read the filled-in template. Returns the fields, lower-cased keys.

    Comment lines go. A `key: value` line before the first section is a field;
    everything under a `## name` heading is that section's body. Unknown
    headings are kept rather than dropped, because silently discarding what
    somebody typed into an evidence locker is the worst possible manners.
    """
    fields: Dict[str, str] = {}
    section = ""
    body: Dict[str, List[str]] = {}
    for raw in (text or "").split("\n"):
        line = raw.rstrip()
        # A heading before a comment: both start with "#", and checking the
        # comment first swallowed every section. The first version did exactly
        # that, and every line of a filled-in note was read as a field.
        if line.startswith("## "):
            section = line[3:].strip().lower()
            body.setdefault(section, [])
            continue
        if line.startswith("#"):
            continue
        if section:
            body[section].append(line)
            continue
        if ":" in line:
            key, _, val = line.partition(":")
            key = key.strip().lower()
            if key:
                fields[key] = val.strip()
    for name, lines in body.items():
        fields[name] = "\n".join(lines).strip()
    return fields


def split_note_blocks(text: str) -> List[str]:
    """The notes in one file, for `note --from`.

    Three shapes, tried in order: fenced code blocks whose first line is a
    `title:` field (how a review hands its notes over, with prose around them);
    blocks separated by a line holding only `---`; otherwise the whole file is
    one note. A fenced block that does not start with `title:` is somebody's
    code sample, not a note, and is left alone."""
    text = (text or "").replace("\r\n", "\n")
    fenced = re.findall(r"^```[^\n]*\n(.*?)^```[ \t]*$", text, re.M | re.S)
    notes = [b for b in fenced if b.lstrip().lower().startswith("title:")]
    if notes:
        return [b.strip("\n") + "\n" for b in notes]
    parts = [p for p in re.split(r"^---[ \t]*$", text, flags=re.M) if p.strip()]
    if len(parts) > 1:
        return [p.strip("\n") + "\n" for p in parts]
    return [text] if text.strip() else []


def note_problems(fields: Dict[str, str]) -> List[str]:
    """Everything wrong with a filled-in note, all of it at once.

    All of it at once because an editor round trip per mistake is how somebody
    ends up writing the note in a text file instead.
    """
    bad: List[str] = []
    for key in NOTE_REQUIRED:
        if not (fields.get(key) or "").strip():
            bad.append("%s is required and is empty" % key)
    sev = (fields.get("severity") or "").strip().lower()
    if sev and sev not in SEVERITY_ORDER:
        bad.append("severity %r is not one of: %s"
                   % (sev, ", ".join(SEVERITY_ORDER)))
    return bad


# --------------------------------------------------------------------------- #
# Remediation deadlines, and the decisions that close a finding.
#
# The HIPAA Security Rule in force sets no deadline: it requires risks be
# reduced "to a reasonable and appropriate level" (45 CFR 164.308(a)(1)(ii)(B))
# and the decisions documented and kept six years (164.316(b)). A deadline is
# policy, so each built-in below says where its number comes from (report.py
# prints the sources), and a profile's [remediation] table can change any of
# them. The clock starts at the first sealed run that reported the finding.
#
# A finding is worked through sealed decisions, one of four states: in progress
# (being fixed; closes nothing), fixed (for a finding a re-run cannot check, the
# retest's evidence), risk accepted (by a role, with the reason, compensating
# controls and an expiry), or false positive (with the reason). A finding with
# none of these closed by its due date is overdue. An auditor reads the
# decision and the evidence for it, not a status somebody typed into a tracker.
# --------------------------------------------------------------------------- #

#: Days from first seen to due, by severity. info and unknown have none.
REMEDIATION_DAYS: Dict[str, int] = {"critical": 15, "high": 30, "medium": 90, "low": 180}
#: A known exploited vulnerability is due in this many days, or by its
#: severity's window if that is sooner.
REMEDIATION_KEV_DAYS = 14
#: The longest a risk acceptance runs before it must be decided again.
ACCEPT_MAX_DAYS = 365
REMEDIATION_KEYS = ("critical", "high", "medium", "low", "kev", "accept_max_days")

#: Where a decision run keeps its decisions; the run digest covers it.
DISPOSITIONS_FILE = "dispositions.json"
DISPOSITION_STATES = ("in progress", "fixed", "risk accepted", "false positive")
DISPOSITION_FIELDS = ("finding", "state", "by", "ticket", "expires")
DISPOSITION_SECTIONS = ("reason", "compensating controls", "evidence", "note")
#: What each state must carry beyond finding, state and by. A risk acceptance
#: with no expiry is a finding nobody will look at again.
DISPOSITION_NEEDS: Dict[str, Tuple[str, ...]] = {
    "in progress": (),
    "fixed": ("evidence",),
    "risk accepted": ("expires", "reason", "compensating controls"),
    "false positive": ("reason",),
}

DISPOSITION_TEMPLATE = """\
# A decision about one finding. Lines starting with # are ignored. Several
# decisions go in one file, separated by a line holding only ---.
#
# finding: the finding's ID, the `id` column of the report's CSV.
# state: in progress, fixed, risk accepted or false positive.
# by: the role that decided, not a person's name.

finding:
state:
by:
# ticket: where the work is tracked (optional)
# expires: YYYY-MM-DD, for a risk acceptance (required for one)

## reason
# Why. Required for risk accepted and false positive.

## compensating controls
# What reduces the risk meanwhile. Required for risk accepted.

## evidence
# For fixed: the retest's output. Start no line with #.

## note
"""


def disposition_problems(fields: Dict[str, str], today: str,
                         accept_max_days: int = ACCEPT_MAX_DAYS) -> List[str]:
    """Everything wrong with one decision, all at once. `today` is YYYY-MM-DD.

    An unknown field is refused by name rather than kept: a misspelt `expires`
    kept as an extra field would be a risk acceptance with no expiry."""
    bad: List[str] = []
    known = DISPOSITION_FIELDS + DISPOSITION_SECTIONS
    for key in sorted(k for k in fields if k not in known):
        bad.append("%r is not a field a decision has; the fields are %s"
                   % (key, ", ".join(known)))
    for key in ("finding", "state", "by"):
        if not (fields.get(key) or "").strip():
            bad.append("%s is required and is empty" % key)
    state = (fields.get("state") or "").strip().lower()
    if state and state not in DISPOSITION_STATES:
        bad.append("state %r is not one of: %s" % (state, ", ".join(DISPOSITION_STATES)))
    for key in DISPOSITION_NEEDS.get(state, ()):
        if not (fields.get(key) or "").strip():
            bad.append("a %s decision needs %s" % (
                state, key if key in DISPOSITION_FIELDS else "a ## %s section" % key))
    expires = (fields.get("expires") or "").strip()
    if expires and state and state != "risk accepted":
        bad.append("expires belongs to a risk acceptance, not to %s" % state)
    elif expires:
        try:
            until = datetime.date.fromisoformat(expires)
        except ValueError:
            bad.append("expires %r is not a date written YYYY-MM-DD" % expires)
        else:
            now = datetime.date.fromisoformat(today)
            if until <= now:
                bad.append("expires %s is not after today, %s" % (expires, today))
            elif (until - now).days > accept_max_days:
                bad.append("expires %s is more than %d days away; a risk acceptance is "
                           "decided again at least that often" % (expires, accept_max_days))
    return bad


def fingerprint(identities: List[str]) -> str:
    """The per-scanner fingerprint the dashboards and baselines both use:
    sha256 over the sorted identity set, first 16 hex chars."""
    joined = "\n".join(sorted(identities))
    return hashlib.sha256(joined.encode("utf-8", "backslashreplace")).hexdigest()[:16]


def writable(held: Any) -> Any:
    """`held` with every text in it one that can be written as UTF-8.

    A file name need not be UTF-8. Python reads the bytes that are not as half
    characters no file, page or hash will take, and one such name used to end
    the run there and lose every finding in it. They are spelled out instead:
    a latin-1 `caf\\xe9.py` is listed as `caf\\udce9.py`."""
    if isinstance(held, str):
        return held.encode("utf-8", "backslashreplace").decode("utf-8")
    if isinstance(held, dict):
        return {writable(k): writable(v) for k, v in held.items()}
    if isinstance(held, tuple) and hasattr(held, "_fields"):
        return type(held)(*map(writable, held))
    if isinstance(held, (list, tuple)):
        return type(held)(map(writable, held))
    return held


# --------------------------------------------------------------------------- #
# Scanner registry — add a scanner by adding an entry + a normalizer.
# --------------------------------------------------------------------------- #


class Scanner(NamedTuple):
    name: str
    binary: str
    kind: str                       # secrets | sast | iac | sca | sbom | dast | recon | cloud
    version_args: Tuple[str, ...]
    network: bool                   # reaches out on first run
    contributes: str
    internal: bool = False          # built into Squawk, no external binary


# One scanner, three stages, two kinds. `trivy config` reads infrastructure as
# code; `trivy fs` and `trivy image` read dependencies. The registry gives a
# SCANNER one kind, so a correlation that needed `iac` reported "cannot
# evaluate: no iac scanner ran" over IaC findings trivy had just produced. A
# correlation states its denominator (I16), and the denominator was wrong.
# Folder names that mean a cloud-sync client owns this path.
#
# Every one of these has an on-demand mode: the file on disk is a placeholder
# and opening it fetches the contents over the network. A scanner that walks a
# tree opens every file to decide whether it is interesting, so the cost is
# thousands of network round-trips and it is paid before a single byte is
# scanned.
#
# On local disk gitleaks reads tens of megabytes of scannable text a second and
# skips binaries itself, so even a large tree is scanned in about a second.
# Inside a synced folder the same tool can run past a fifteen-minute budget,
# and semgrep past twenty, while bandit and `trivy config` finish in seconds.
# Those two filter to `.py` and to IaC files BEFORE reading, so they open a
# fraction of the tree. That split is the signature: the time is in opening
# files, not in reading them.
#
# Matched on a path SEGMENT, so `~/OneDrive - Example/repo` matches on its
# first segment and a source file called `dropbox_client.py` does not.
SYNC_ROOTS = (
    "onedrive", "dropbox", "google drive", "googledrive", "box sync",
    "nextcloud", "owncloud", "pcloud", "sync.com", "mega",
    # iCloud Drive's real path on macOS.
    "mobile documents", "com~apple~clouddocs",
)


def sync_root(path: str) -> str:
    """The cloud-sync folder a path sits under, or "".

    A heuristic on names, and it says only what it saw: this path is inside a
    folder a sync client owns. It does not claim the files are placeholders --
    that depends on a per-folder setting this cannot read -- which is why the
    caller reports it as something to know rather than as a fault."""
    if not path:
        return ""
    for part in os.path.abspath(path).split(os.sep):
        low = part.lower()
        for root in SYNC_ROOTS:
            # Exact, or followed by a SPACE, because a work or school folder is
            # named "OneDrive - <Organisation>". A `root + "-"` prefix was in here
            # too and matched `onedrive-notes.md`, which is a file about a sync
            # client and not a file inside one. This note is advisory, so a
            # false positive costs more than a miss: one that cries wolf trains
            # the reader to skip the line, and then it is worth nothing on the
            # run where it was right. `OneDrive-Personal` is the miss that buys
            # that, and it is worth it.
            if low == root or low.startswith(root + " "):
                return part
    return ""


MODE_KINDS = {("trivy", "config"): "iac"}


def result_kind(tool: str, mode: str) -> str:
    """What a finished stage actually READ, which is not always its scanner's
    kind. Empty for a tool that is not registered."""
    scanner = SCANNERS.get(tool)
    if scanner is None:
        return ""
    return MODE_KINDS.get((tool, mode), scanner.kind)


SCANNERS: Dict[str, Scanner] = {
    "gitleaks": Scanner("gitleaks", "gitleaks", "secrets", ("version",), False,
                        "secrets, including git history"),
    "trufflehog": Scanner("trufflehog", "trufflehog", "secrets", ("--version",),
                          False, "secrets in the files as they stand, matched "
                          "by each provider's credential format; never "
                          "verified, so nothing found leaves this machine"),
    "semgrep": Scanner("semgrep", "semgrep", "sast", ("--version",), True,
                       "code patterns from the registry"),
    "bandit": Scanner("bandit", "bandit", "sast", ("--version",), False,
                      "Python-specific weaknesses"),
    "checkov": Scanner("checkov", "checkov", "iac", ("--version",), False,
                       "Terraform / IaC policy"),
    "dockle": Scanner("dockle", "dockle", "iac", ("--version",), True,
                      "how the built image is configured: the user it runs as, "
                      "files it should not carry, setuid binaries, caches left "
                      "in its layers (it pulls the image when it is not local)"),
    "zizmor": Scanner("zizmor", "zizmor", "iac", ("--version",), False,
                      "GitHub Actions workflows: triggers that run a pull "
                      "request's code with secrets, broad permissions, actions "
                      "not pinned to a commit, credentials left on disk, secrets "
                      "outside a protected environment"),
    "hadolint": Scanner("hadolint", "hadolint", "iac", ("--version",), False,
                        "how each Dockerfile is written: unpinned bases and "
                        "packages, ADD for COPY, a pipe without pipefail, and "
                        "the shell in every RUN line"),
    "trivy": Scanner("trivy", "trivy", "sca", ("--version",), True,
                     "dependencies, misconfig, secrets, image layers"),
    "osv-scanner": Scanner("osv-scanner", "osv-scanner", "sca", ("--version",), True,
                           "known vulnerabilities in the dependencies a lockfile "
                           "or manifest names, matched here against OSV's "
                           "downloaded database; what a manifest pulls in is "
                           "resolved by asking deps.dev about its packages"),
    "syft": Scanner("syft", "syft", "sbom", ("version",), False,
                    "SBOM — the component inventory"),
    "grype": Scanner("grype", "grype", "sca", ("version",), True,
                     "CVEs, read from the SBOM"),
    "schemathesis": Scanner("schemathesis", "schemathesis", "dast", ("--version",), True,
                            "property-based testing of a RUNNING API from its "
                            "OpenAPI schema (Schemathesis): generated requests "
                            "to every operation, checking conformance, "
                            "unhandled 5xx errors, and schema validity"),
    "nmap": Scanner("nmap", "nmap", "recon", ("--version",), False,
                    "the target's open TCP ports and the service and version "
                    "on each (a TCP connect scan: no root, no scripts)"),
    "nuclei": Scanner("nuclei", "nuclei", "dast", ("-version",), True,
                      "known CVEs, misconfigurations and exposures a public "
                      "template can prove on a RUNNING app (ProjectDiscovery "
                      "nuclei; non-intrusive tags only, nothing calls out)"),
    "zap": Scanner("zap", "docker", "dast", ("--version",), True,
                   "dynamic testing of a RUNNING app (OWASP ZAP, via its Docker "
                   "image unless zap-baseline.py / zap-full-scan.py are on PATH)"),
    "garak": Scanner("garak", "garak", "dast", ("--version",), True,
                     "red-teaming a RUNNING LLM app (NVIDIA garak, an external "
                     "scanner squawk orchestrates; found on PATH or named by "
                     "SQUAWK_GARAK_BIN)", internal=True),
    # Not `internal`, though Squawk drives it from its own code: it is a program
    # to install, so doctor and the scan page have to say when it is missing.
    "promptfoo": Scanner("promptfoo", "promptfoo", "dast", ("--version",), True,
                         "attack cases your team wrote, sent to a RUNNING AI app "
                         "and graded on this machine (promptfoo)"),
    "awscli": Scanner("awscli", "aws", "cloud", ("--version",), True,
                      "the findings an AWS account already holds (Security Hub, "
                      "read-only, as the identity in your credential chain)"),
    # Internal, but it is not stdlib-only the way recon is: it drives the AWS
    # CLI as a subprocess, many times, and holds no credential of its own. The
    # binary is named so `doctor` reports it missing instead of the stage
    # failing on a machine without it.
    "cloudinv": Scanner("cloudinv", "aws", "cloud", ("--version",), True,
                        "the account's OWN resources — networking, compute and "
                        "the roles attached to them — read through the provider "
                        "API and joined into the combinations no single check "
                        "reports", internal=True),
    "cloudenable": Scanner("cloudenable", "aws", "cloud", ("--version",), True,
                           "which security services are watching the account, "
                           "per region — and which are not, which is the fact "
                           "every tool that only reads Security Hub cannot see",
                           internal=True),
    "cloudiam": Scanner("cloudiam", "aws", "cloud", ("--version",), True,
                        "the account's whole IAM graph — who exists, what "
                        "reaches them, and which of them can grant themselves "
                        "more than they have", internal=True),
    "cloudedge": Scanner("cloudedge", "aws", "cloud", ("--version",), True,
                         "what the internet can actually talk to — Lambda "
                         "function URLs and load balancers, which is where a "
                         "container-first account's front doors are and where "
                         "no instance-shaped check ever looked", internal=True),
    "cloudstore": Scanner("cloudstore", "aws", "cloud", ("--version",), True,
                          "where the data is — buckets and databases, and "
                          "whether anything but the account's own settings is "
                          "keeping people out of them", internal=True),
    "cloudorg": Scanner("cloudorg", "aws", "cloud", ("--version",), True,
                        "how much of the estate one run covers — the "
                        "organization's account list, and which of those "
                        "accounts this machine can actually reach",
                        internal=True),
    "cloudfront": Scanner("cloudfront", "aws", "cloud", ("--version",), True,
                          "where traffic from the internet actually arrives — "
                          "API Gateway and CloudFront, the doors an account "
                          "with no public instances and no public load "
                          "balancers still has", internal=True),
    "cloudcontain": Scanner("cloudcontain", "aws", "cloud", ("--version",), True,
                            "ECS services and EKS clusters — the compute an "
                            "account has when it has no instances, and the "
                            "Kubernetes control plane, which sits outside "
                            "every network view", internal=True),
    "cloudanalyzer": Scanner("cloudanalyzer", "aws", "cloud", ("--version",), True,
                             "AWS's own external-access analyzer, asked what it "
                             "found rather than only whether it is on. It "
                             "evaluates the policies this tool otherwise reads "
                             "by hand, including the SCPs and condition keys a "
                             "reader cannot see", internal=True),
    "clouddata": Scanner("clouddata", "aws", "cloud", ("--version",), True,
                         "topics, queues, secrets and container repositories — "
                         "reachable by policy alone, with no subnet or "
                         "security group between a caller and them",
                         internal=True),
    "recon": Scanner("recon", "", "recon", (), True,
                     "discovers reachable web apps on a target so the kiosk "
                     "knows what to scan", internal=True),
    "authz": Scanner("authz", "", "dast", (), True,
                     "object-level authorization of a RUNNING API (BOLA, OWASP "
                     "API1): seeds a canary per identity and checks whether one "
                     "identity can read another's object", internal=True),
    "webauth": Scanner("webauth", "", "dast", (), True,
                       "authenticated DAST of a RUNNING web app: logs in with "
                       "credentials from the environment, captures the session, "
                       "and runs the authenticated checks (session cookie flags, "
                       "username enumeration, unauthenticated access to protected "
                       "paths)", internal=True),
    "skillaudit": Scanner("skillaudit", "", "agentic", (), False,
                          "audits agent skills and MCP configs against the "
                          "OWASP Agentic Skills Top 10", internal=True),
    "correlation": Scanner("correlation", "", "correlation", (), False,
                          "joins findings across scanners into toxic "
                          "combinations", internal=True),
    "selfaudit": Scanner("selfaudit", "", "host", (), False,
                         "audits the machine running the scans — logging, "
                         "evidence permissions, clock sync, PATH integrity",
                         internal=True),
}

SUPPORTING = {
    "git": "repo-scope scans (branch, commit, dirty state)",
    "docker": "scanning a local image by name",
    "gh": "pulling per-finding baselines out of GitHub issues",
}


DB_STALE_DAYS = 7          # vulnerability data is published daily
STALE_SCAN_DAYS = 7        # the overview's own words: a week with no scan is a gap
__version__ = "0.22.0"
PID_FILENAME = "squawk.pid"      # under the evidence root; who is serving, where
SERVE_LOG = "squawk-serve.log"   # stdout/stderr of a background (--daemon) server
ABORT_SWEEP_AGE = 3 * 3600       # an unfinished run older than this is recorded aborted
# The code is a package (squawk/) beside the entry point (squawk.py). Paths that
# used to hang off __file__ hang off the entry's directory instead.
APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENTRY_PATH = os.path.join(APP_DIR, "squawk.py")


def entry_file() -> str:
    """The file that runs this copy: `squawk.py` in a checkout, the archive
    itself in a zipapp. From a zipapp, APP_DIR is the `.pyz` and ENTRY_PATH
    names a member inside it (`…/squawk.pyz/squawk.py`), which no
    interpreter can open: a unit written from the release restarted on that
    path every 3 s until stopped by hand (Kali, 2026-10-13, restart 7,281)."""
    if os.path.isfile(APP_DIR) and zipfile.is_zipfile(APP_DIR):
        return APP_DIR
    return ENTRY_PATH


def self_command(args: str) -> str:
    """The command that runs this copy with `args`, to print for a reader.

    It names the file by its absolute path, so it runs as pasted from any
    directory. Doctor said `python3 squawk.py --run selfaudit` on a zipapp
    install, where there is no squawk.py (found 2026-12-20); every command
    Squawk prints for itself comes from here, and a structure test refuses
    one written out by hand."""
    return "python3 %s %s" % (shlex.quote(entry_file()), args)


def app_sources() -> List[str]:
    """Every source file that is the running app: the entry point and the
    package modules. Used where the tool audits its own code."""
    pkg = os.path.dirname(os.path.abspath(__file__))
    out = [ENTRY_PATH] if os.path.isfile(ENTRY_PATH) else []
    try:
        out += sorted(os.path.join(pkg, n) for n in os.listdir(pkg) if n.endswith(".py"))
    except OSError:
        pass
    return out


# Which code this is, beyond the version number. A UI running the 0.14.1
# release and a CLI running main three PRs later both said "0.14.1": nothing
# on the screen or in a run said which build made it. The zipapp carries the
# commit it was built from in this file, written by build-zipapp.sh; a
# checkout asks git. Anything else says it cannot tell.
BUILD_FILE = "BUILD"
_BUILD: List[str] = []    # filled once per process by build_id()


def build_id() -> str:
    """The commit this code was built from, `-modified` when the package had
    uncommitted changes, or `unknown (why)`. Never empty: a build nobody can
    name is said to be unknown, not left blank."""
    if not _BUILD:
        _BUILD.append(_carried_build() or _git_build(os.path.dirname(
            os.path.abspath(__file__))))
    return _BUILD[0]


def version_text() -> str:
    """The version and the build, as `--version`, the UI and a run show it."""
    return "%s (build %s)" % (__version__, build_id())


def _carried_build() -> str:
    """The build the zipapp carries, or "" when there is no such file."""
    import pkgutil
    try:
        blob = pkgutil.get_data("squawk", BUILD_FILE)
    except OSError:
        return ""
    return (blob or b"").decode("utf-8", "replace").strip()[:80]


def _git_build(pkg: str) -> str:
    """The commit of the git checkout this package is in. Only a checkout
    whose git tracks this package's own files counts: a copy that sits inside
    some other repository (a venv in a project, say) is not that commit."""
    if not shutil.which("git"):
        return "unknown (no build record, and no git to ask)"
    code, tracked, _err = ask(["git", "-C", pkg, "ls-files", "--", "core.py"], 10)
    if code != 0 or tracked.strip() != "core.py":
        return "unknown (no build record, and git does not track this copy)"
    code, head, err = ask(["git", "-C", pkg, "rev-parse", "--short=12", "HEAD"], 10)
    changed = ""
    if code == 0:
        code, changed, err = ask(["git", "-C", pkg, "status", "--porcelain", "--", "."], 10)
    if code != 0 or not head.strip():
        LOG.warning("could not ask git which build this is: exit %d %s", code, err.strip())
        return "unknown (git did not answer)"
    return head.strip() + ("-modified" if changed.strip() else "")


# No vulnerability database predates the tools that build them, and none is
# built in the future. A date outside that window is a field nobody set. Go
# renders an unset time.Time as 0001-01-01T00:00:00Z, which is what grype
# prints when its database has never been built. Reading that literally
# reports a database "739855 days old" instead of saying there is none.
DB_DATE_FLOOR_YEAR = 2000
GO_ZERO_TIME = "0001-01-01"


def _age_days(text: str) -> Optional[int]:
    """Days since the first plausible YYYY-MM-DD in a version/status string, or
    None when the string carries no usable date.

    Tolerant on purpose, since each tool prints its date in a different shape
    and the day is all that matters for a staleness call. Bounded on purpose
    too, because an unset field has to read as absent. A number nobody can act
    on is worse than no number: it looks like an answer, so it stops the
    question."""
    for m in re.finditer(r"(\d{4})-(\d{2})-(\d{2})", text or ""):
        year = int(m.group(1))
        if year < DB_DATE_FLOOR_YEAR:
            continue                      # an unset sentinel, not a build date
        try:
            stamp = calendar.timegm((year, int(m.group(2)), int(m.group(3)),
                                     0, 0, 0, 0, 0, 0))
        except (ValueError, OverflowError):
            continue
        age = int((time.time() - stamp) // 86400)
        if age < -1:                      # tolerate a day of clock skew, no more
            continue
        return max(0, age)
    return None


def _db_never_built(text: str) -> bool:
    """True when the tool reported a build date it never set, which means the
    database is missing rather than unreadable. Worth separating: one is fixed
    by running --update, the other by looking at why the tool will not answer."""
    return GO_ZERO_TIME in (text or "")


_DbAges = List[Tuple[str, Optional[int], str]]

# How old a database-age reading the findings pages accept, in seconds. Each
# reading runs `trivy version` and `grype db status`: 823 of the 832 ms a
# /findings render took, on every render. The age is in days, so a reading
# five minutes old is the same answer.
DB_AGES_MAX_AGE = 300.0
_DbToolsKey = Tuple[Tuple[str, str, float], ...]
# The last reading: (tools key, when, ages). Empty until the first read.
_DB_AGES: List[Tuple[_DbToolsKey, float, _DbAges]] = []
_DB_AGES_LOCK = threading.Lock()


def _db_tools_key() -> _DbToolsKey:
    """Which binary each database tool resolves to, and that binary's mtime.
    A reading taken with other binaries (a reinstall, a PATH change) is not
    reused."""
    key = []
    for name in ("trivy", "grype", "osv-scanner"):
        path = tool_path(name) or ""
        try:
            mtime = os.path.getmtime(path) if path else 0.0
        except OSError:
            mtime = -1.0
        key.append((name, path, mtime))
    return tuple(key)


def vuln_db_ages(max_age: float = 0.0) -> _DbAges:
    """(tool, age_in_days, detail) for scanners that carry a vulnerability
    database. This is reported rather than assumed because a tool at the right
    version with a month-old database quietly finds fewer CVEs than exist —
    the same substitution the rest of this tool refuses to make.

    With `max_age` above 0 a reading up to that many seconds old is reused,
    if it was taken with the same tool binaries. The default reads fresh, and
    every fresh read replaces the kept one, so the doctor and the installer
    always see the tools as they are now."""
    key = _db_tools_key()
    with _DB_AGES_LOCK:
        kept = list(_DB_AGES)
    if max_age > 0 and kept:
        kept_key, at, ages = kept[0]
        if kept_key == key and 0 <= time.time() - at <= max_age:
            return list(ages)
    ages = _read_vuln_db_ages()
    with _DB_AGES_LOCK:
        _DB_AGES[:] = [(key, time.time(), list(ages))]
    return ages


def _read_vuln_db_ages() -> _DbAges:
    """Ask each installed database tool how old its database is. Starts a
    process per tool."""
    out: _DbAges = []
    if tool_path("trivy"):
        _c, txt, _e = run_cmd(["trivy", "version", "--format", "json"], None, 30)
        age = _age_days(txt)
        out.append(("trivy", age,
                    "no database downloaded yet" if age is None else ""))
    if tool_path("grype"):
        _c, txt, err = run_cmd(["grype", "db", "status"], None, 60)
        blob = "\n".join(x for x in (txt, err) if x)
        age = _age_days(blob)
        detail = ""
        refused = _grype_refusal(blob)
        if refused:
            # grype's verdict beats this arithmetic. It refuses a database past
            # its own limit (five days by default, shorter than DB_STALE_DAYS),
            # and a refused database matches nothing: reported as unusable, not
            # as "5 day(s) old, ok", which is what the doctor said on 2026-10-22
            # while every grype stage matched nothing.
            age, detail = None, refused
        elif age is None:
            detail = ("no database downloaded yet" if _db_never_built(blob)
                      else "could not read db status")
        out.append(("grype", age, detail))
    if tool_path("osv-scanner"):
        age = _osv_db_age()
        out.append(("osv-scanner", age, "" if age is not None else
                    "no database downloaded yet; each run downloads the "
                    "ecosystems it needs"))
    return out


def _osv_db_dir() -> str:
    """Where osv-scanner keeps its downloaded databases: Go's user cache
    directory, then `osv-scalibr/<ecosystem>/all.zip`."""
    if sys.platform == "darwin":
        root = os.path.expanduser("~/Library/Caches")
    else:
        root = os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache")
    return os.path.join(root, "osv-scalibr")


def _osv_db_age(now: Optional[float] = None) -> Optional[int]:
    """Days since the newest ecosystem database was written, or None."""
    newest = 0.0
    try:
        for eco in os.listdir(_osv_db_dir()):
            try:
                newest = max(newest, os.path.getmtime(
                    os.path.join(_osv_db_dir(), eco, "all.zip")))
            except OSError:
                continue
    except OSError:
        return None
    if not newest:
        return None
    return max(0, int(((now or time.time()) - newest) // 86400))


def _grype_refusal(status_text: str) -> str:
    """Why grype will not use its database, from `grype db status`, or "".

    grype prints `Status: invalid` and an ERROR line naming the reason."""
    if not re.search(r"^Status:\s*invalid\b", status_text or "", re.M):
        return ""
    reason = ""
    for line in (status_text or "").splitlines():
        if "ERROR" in line or "error=" in line:
            reason = re.sub(r"^\[\d+\]\s*(ERROR|WARN)\s*", "", line.strip())
            reason = reason.split("error=", 1)[-1].strip()
            break
    return "grype refuses its database%s" % (": " + reason if reason else "")


# A bare twelve-digit run is an AWS account id, in a target or inside an ARN.
_ACCOUNT_ID = re.compile(r"(?<![0-9])(\d{8})(\d{4})(?![0-9])")

# An SSO session name is the person's work email, and it sits in the middle of
# every assumed-role ARN this tool prints:
#
#   arn:aws:sts::************:assumed-role/AWSReservedSSO_.../First.Last@example.com
#
# The account id beside it was masked from the day it was first printed; the
# address next to it went out in full, on the page people screenshot into
# threads (measured 2026-09-09). Masked to the first character and the domain's
# last label, which is enough to recognise yourself and not enough to be a
# contact detail.
# An access key id is not a secret -- it is the public half, and it shows up in
# CloudTrail -- but it names a specific credential in a specific account, and
# these lines get screenshotted. Masked to the prefix and the last four, which
# is still enough to find the key in the console and rotate it.
_ACCESS_KEY = re.compile(r"\b((?:AKIA|ASIA|AIDA|AROA)[A-Z0-9]{2})([A-Z0-9]{10})([A-Z0-9]{4})\b")

# What follows the @ is not a host when it is a version: `kit@5.3.2`,
# `net@v0.17.0`, `pkg@3` are how npm, Go and a CDN path pin a package, and
# masking them hid the version a reader checks against an advisory (found
# 2026-12-21). A version here is digits with at most two dots, an optional `v`;
# an IPv4 address has three dots, so `root@10.0.0.1` is still masked.
_EMAIL = re.compile(r"\b([A-Za-z0-9._%+-])([A-Za-z0-9._%+-]*)"
                    r"@(?!v?\d+(?:\.\d+){0,2}(?![.\d]))([A-Za-z0-9.-]+)\b")


def as_text(value: object) -> str:
    """Any value read back from persisted JSON, as a display string.

    `manifest.get("target", "")` returns **None**, not `""`, when the key is
    present holding a JSON null -- and a manifest is data on disk that an older
    version of this tool wrote, or that a partial run left behind. One such run
    took the whole Findings page down with a TypeError, because the run picker
    renders every run on disk and one of them had a null target.

    So the boundary between persisted data and display text coerces, once, in a
    named place. Nothing here invents a value: a null becomes the empty string,
    which is what the caller asked for when it passed that default."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, bool)):
        return str(value)
    return ""          # a list or dict is not a label; refuse to render one


def mask_email(text: object) -> str:
    """An address reduced to its first letter and its domain's last label."""
    def sub(m: "re.Match") -> str:
        domain = m.group(3)
        tail = domain.rsplit(".", 1)[-1] if "." in domain else domain
        return "%s%s@%s%s" % (m.group(1), "*" * max(len(m.group(2)), 3),
                              "*" * 3, "." + tail if "." in domain else "")
    return _EMAIL.sub(sub, as_text(text))


def mask_key_id(text: object) -> str:
    """An AWS key id with only its prefix and last four characters shown."""
    return _ACCESS_KEY.sub(lambda m: "%s%s%s" % (m.group(1), "*" * 10, m.group(3)),
                           as_text(text))


def redact_identifiers(text: object) -> str:
    """Everything that must not leave this machine in a paste, removed at once.

    The account id and the SSO session address travel together inside a single
    assumed-role ARN, so anywhere one is masked the other has to be. Two
    separate calls at each site is how the second one gets forgotten, and it
    was."""
    return mask_key_id(mask_email(mask_account(text)))


def mask_account(text: object) -> str:
    """An AWS account id with only its last four digits shown.

    A cloud run's target IS the account number, so it lands in the CLI header,
    the run picker, the Findings heading and every target list — and from
    there into the first paste or screenshot anyone makes. That happened three
    times in one afternoon while the guide asked, in prose, that it not.
    A rule enforced by asking is a claim; this is the control.

    Display only. The evidence keeps the full value, because a run has to be
    attributable to the account it read and has to diff against the last one.
    Four digits are enough to tell two accounts apart at a glance, which is
    what the screen is for."""
    return _ACCOUNT_ID.sub(lambda m: "%s%s" % ("*" * 8, m.group(2)), as_text(text))


def human_seconds(seconds: float) -> str:
    """A duration a person reads at a glance: `42s`, `7m 12s`, `1h 03m`. Used
    wherever elapsed time is shown, so a scan that has been running for a
    while says so in one form rather than three."""
    total = round(seconds)
    if total < 60:
        return "%ds" % total
    if total < 3600:
        return "%dm %02ds" % divmod(total, 60)
    hours, rest = divmod(total, 3600)
    return "%dh %02dm" % (hours, rest // 60)


def tool_path(binary: str) -> Optional[str]:
    return shutil.which(binary)


def version_reported(line: str) -> str:
    """`line` as a tool's version, or a note that it gave none.

    A line with no digit in it is not a version. Debian's gitleaks answers
    `gitleaks version` with "version is set by build process" (found
    2026-12-20), and doctor and the install inventory showed that sentence
    as the version."""
    if re.search(r"\d", line):
        return line
    return "(installed, version not reported: %s)" % (line or "nothing printed")


def tool_version(sc: Scanner) -> Optional[str]:
    path = tool_path(sc.binary)
    if not path:
        return None
    try:
        stdout, stderr = capture([path, *sc.version_args], timeout=30)
        text = (stdout or stderr or "").strip().splitlines()
        if not text:
            return "(installed)"
        # nuclei prints its version as a coloured log line on stderr:
        # "[INF] Nuclei Engine Version: v3.11.1". The colour codes and the
        # level tag are not the version.
        first = re.sub(r"\x1b\[[0-9;]*m", "", text[0]).strip()
        # syft and grype open with a label row, "Application:   syft", and
        # put the number on the `Version:` row below it. The label is not the
        # version (doctor used to show "Application: syft").
        app = re.match(r"Application:\s*(\S+)", first)
        if app:
            row = next((m for m in (re.match(r"Version:\s*(\S+)", ln.strip()) for ln in text) if m),
                       None)
            if row:
                return "%s %s" % (app.group(1), row.group(1))
        return version_reported(re.sub(r"^\[(?:INF|WRN|ERR|DBG)\]\s*", "", first))
    except Exception:
        return "(installed)"


# Keys in nuclei's own config.yaml that change which templates run. `-config`
# with another file does not stop nuclei reading this one (measured: an
# `exclude-templates: [http/cves/]` there took a run from 4,787 templates to
# 1,079 either way), so it cannot be pinned the way hadolint's is; it is named.
NUCLEI_NARROWING_KEYS: Tuple[str, ...] = (
    "exclude-templates", "exclude-tags", "exclude-id", "exclude-severity",
    "exclude-type", "exclude-matchers", "templates", "template-id", "workflows",
    "tags", "severity", "type", "author", "include-tags", "include-templates",
    "template-condition", "template-url", "workflow-url",
    # A template says itself whether it follows a redirect. This overrides that
    # for all of them, and with it what they can find.
    "disable-redirects")

# Keys that would WIDEN a run past what Squawk passes, or send results out.
# Squawk passes `-code=false` and the like, but whether nuclei obeys the flag
# or its config could not be measured without letting a code template run on
# this machine, so a config that sets one of these to anything but false is
# refused, not trusted.
NUCLEI_WIDENING_KEYS: Tuple[str, ...] = (
    "code", "enable-self-contained", "headless", "dast", "fuzz", "dashboard",
    "cloud-upload", "dashboard-upload", "interactsh-server", "interactsh-url",
    "interactsh-token", "enable-pprof", "dast-server",
    # Squawk passes a proxy of its own, which holds the run to its target.
    "proxy",
    # The templates that run outside that proxy run with redirects off, and
    # nuclei exits when its config turns them on (3.11.1).
    "follow-redirects", "follow-host-redirects")


def _nuclei_config_dir(home: Optional[str] = None) -> str:
    """Where nuclei reads its configuration: `$XDG_CONFIG_HOME/nuclei` when that
    is set (measured, 3.11.1), else `~/.config/nuclei`."""
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = xdg or os.path.join(home or os.path.expanduser("~"), ".config")
    return os.path.join(base, "nuclei")


def _nuclei_config_keys(home: Optional[str] = None) -> Dict[str, str]:
    """Top-level keys in nuclei's config.yaml and the value on their line."""
    return _top_level_keys(os.path.join(_nuclei_config_dir(home), "config.yaml"))


def _top_level_keys(path: str) -> Dict[str, str]:
    """The top-level keys of a YAML file and the value on their line, read as
    plain lines so a malformed file is still read; none when it is not there."""
    keys: Dict[str, str] = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not line.strip() or line.lstrip().startswith("#") or line[:1] in " \t-":
                    continue
                key, _sep, value = line.partition(":")
                keys.setdefault(key.strip(), value.split("#", 1)[0].strip().strip("'\""))
    except OSError:
        pass
    return keys


def nuclei_config_refusal(home: Optional[str] = None) -> str:
    """Why Squawk will not run nuclei under this configuration, or "". A key
    that widens the run (code, headless, dast), sends results out (the
    dashboard, an interaction server) or lets it leave the target (a proxy, a
    redirect setting) set to anything but false."""
    keys = _nuclei_config_keys(home)
    on = [k for k in NUCLEI_WIDENING_KEYS
          if k in keys and keys[k].lower() not in ("false", "no", "0", "")]
    if not on:
        return ""
    return ("refused: nuclei's own %s turns on %s, which runs more than Squawk "
            "allows, sends results out or lets it leave the target; remove %s "
            "from it to run this service"
            % (os.path.join(_nuclei_config_dir(home), "config.yaml"), ", ".join(on),
               "those keys" if len(on) > 1 else "that key"))


def nuclei_config_narrowing(home: Optional[str] = None) -> List[str]:
    """What in nuclei's own configuration changes which templates a run loads:
    each narrowing key set in `~/.config/nuclei/config.yaml`, and a
    `.nuclei-ignore` in the same directory (where nuclei reads it from, not the
    templates directory). Empty when nothing narrows. Read as plain lines, not
    YAML, so a malformed file is still reported rather than skipped."""
    cdir = _nuclei_config_dir(home)
    found = ["config.yaml sets %s" % key for key in _nuclei_config_keys(home)
             if key in NUCLEI_NARROWING_KEYS]
    # nuclei writes this file itself and rewrites it when it refreshes its
    # templates, so its being there says nothing: what it excludes is the note.
    tags: List[str] = []
    files: List[str] = []
    section = ""
    try:
        with open(os.path.join(cdir, ".nuclei-ignore"), encoding="utf-8", errors="replace") as fh:
            for line in fh:
                text = line.split("#", 1)[0].rstrip()
                if not text.strip():
                    continue
                if not line[:1].isspace() and text.endswith(":"):
                    section = text[:-1].strip()
                elif text.strip().startswith("- "):
                    item = text.strip()[2:].strip().strip("'\"")
                    if section == "tags":
                        tags.append(item)
                    elif section == "files":
                        files.append(item)
    except OSError:
        return found
    if tags or files:
        cves = sum(1 for f in files if "/cves/" in f)
        found.append(".nuclei-ignore excludes %d tag(s)%s and %d template file(s)%s"
                     % (len(tags), " (%s)" % ", ".join(tags) if tags else "", len(files),
                        ", %d of them a CVE template" % cves if cves else ""))
    return found


def checkov_config_narrowing(home: Optional[str] = None) -> List[str]:
    """The settings in checkov's own file in the home directory. checkov reads
    it whatever `--config-file` names, so it cannot be pinned the way grype's
    is: `check: [CKV_DOCKER_3]` there took a run from 17 findings to 1 either
    way (3.4.15). It is named instead."""
    base = home or os.path.expanduser("~")
    return ["~/%s sets %s" % (name, ", ".join(keys))
            for name in TREE_CONFIG_FILES["checkov"][0]
            for keys in [sorted(_top_level_keys(os.path.join(base, name)))] if keys]


def own_config_files(tool: str, home: Optional[str] = None) -> List[str]:
    """The files in the home folder this scanner takes settings from, whatever it is told."""
    if tool == "nuclei":
        return [os.path.join(_nuclei_config_dir(home), name)
                for name in ("config.yaml", ".nuclei-ignore")]
    if tool == "checkov":
        return [os.path.join(home or os.path.expanduser("~"), name)
                for name in TREE_CONFIG_FILES["checkov"][0]]
    return []


#: Per tool, what its own configuration changes about the run, read when the
#: stage starts and recorded with it.
TOOL_CONFIG_NOTES: Dict[str, Callable[[], List[str]]] = {
    "checkov": checkov_config_narrowing,
    "nuclei": nuclei_config_narrowing,
}

#: Per tool, the files in a scanned tree that it obeys and that can hide a
#: finding (`second_look` asks it again without them, and checkov is kept from
#: its own), and whether it reads one below the top directory. Measured one file
#: at a time, 2026-12-24: gitleaks 8.30.1, bandit, checkov and semgrep each
#: reported less with the file than without it. trivy, hadolint, grype, syft and
#: trufflehog did not. trivy reads its own from the working directory, so it runs
#: from the run's raw directory; hadolint, grype and syft are given one to read
#: (`StageSpec.config`). osv-scanner (2.7.0 and 2.8.0) counts the advisories its
#: file ignores by id, which its coverage line repeats, and says nothing of a
#: package whose advisories the file switches off (2026-12-25).
TREE_CONFIG_FILES: Dict[str, Tuple[Tuple[str, ...], bool]] = {
    "gitleaks": ((".gitleaks.toml", ".gitleaksignore"), False),
    "bandit": ((".bandit",), True),
    "checkov": ((".checkov.yaml", ".checkov.yml"), False),
    "semgrep": ((".semgrepignore",), True),
    "osv-scanner": (("osv-scanner.toml",), True),
}


#: The files `trivy config` reads, and the comment that makes it drop a finding
#: there. It has no option to report one anyway and no count of them: a comment
#: took a Terraform file from 8 findings to 0 with nothing in the report to say
#: so (0.77.0, 2026-12-24).
_TRIVY_READS = re.compile(r"(\.(tf|tofu|ya?ml|json|hcl|tpl)"
                          r"|(^|[./-])(docker|container)file.*)$", re.I)
#: Anywhere in the file, because the order may follow other words of a comment: `# agreed
#: with ops trivy:ignore:*` took 2 findings to 0 (0.77.0, 2026-12-27). One that is no order
#: costs a second scan and hides nothing.
TRIVY_ORDER = re.compile(rb"(trivy|tfsec):ignore:")


def open_regular(path: str) -> BinaryIO:
    """A file of a scanned tree, open to read, or OSError when it is not a regular one. A
    named pipe waits for a writer that never comes, and the run hung on one for good; a link
    to `/dev/zero` never ends."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError(errno.EINVAL, "not a regular file", path)
    return os.fdopen(fd, "rb")


def walk_tree(root: str, onerror: Optional[Callable[[OSError], None]] = None
              ) -> Iterator[Tuple[str, List[str], List[str]]]:
    """`os.walk(root)` with every list sorted, and without its recursion: before
    Python 3.12 `os.walk` calls itself for each level, and a tree 1,500 deep
    raised RecursionError. The caller may prune the directories it is given, and
    `onerror` gets each directory that could not be listed. A linked directory is
    listed and not entered."""
    stack = [root]
    while stack:
        here = stack.pop()
        dirs: List[str] = []
        files: List[str] = []
        links = set()
        try:
            with os.scandir(here) as entries:
                for entry in entries:
                    try:
                        is_dir = entry.is_dir()
                    except OSError:
                        is_dir = False
                    (dirs if is_dir else files).append(entry.name)
                    if entry.is_symlink():
                        links.add(entry.name)
        except OSError as err:
            if onerror is not None:
                onerror(err)
            continue
        dirs.sort()
        files.sort()
        yield here, dirs, files
        stack.extend(os.path.join(here, d) for d in reversed(dirs) if d not in links)


class Unread(NamedTuple):
    """What in a scanned tree this user may not read, as paths in the tree."""
    dirs: Tuple[str, ...] = ()
    files: Tuple[str, ...] = ()


def unread_paths(target: str) -> Unread:
    """The directories and files under `target` that this user may not read, so
    that no scanner Squawk starts can either. `.git`, links and the directories
    whose findings would be excluded anyway are left out."""
    dirs: List[str] = []
    files: List[str] = []

    def refused(err: OSError) -> None:
        dirs.append(os.path.relpath(err.filename or target, target))

    if os.path.isfile(target):
        return Unread((), () if os.access(target, os.R_OK) else (os.path.basename(target),))
    for here, subdirs, names in walk_tree(target, refused):
        rel = os.path.relpath(here, target)
        subdirs[:] = [d for d in subdirs
                      if d != ".git" and not is_contaminated(os.path.join(rel, d))]
        for name in names:
            path = os.path.join(here, name)
            if not os.access(path, os.R_OK) and not os.path.islink(path):
                files.append(os.path.relpath(path, target))
    return Unread(tuple(dirs), tuple(files))


#: The files each scanner of a tree would have read, by name; None is any file.
#: One it would not have opened is no loss to it. A directory that cannot be
#: listed is a loss to all of them. gitleaks is here for `--no-git`: over a
#: repository it reads the history and not the files.
_READS: Dict[str, Optional[Pattern[str]]] = {
    "gitleaks": None, "trufflehog": None, "semgrep": None, "trivy": None,
    "syft": None, "grype": None, "osv-scanner": None,
    # Measured with checkov 3.4.15 (2026-12-25): it reads CloudFormation in
    # `.template`, and a value in `.tfvars` decides what it finds in the `.tf`.
    "checkov": re.compile(r"(\.(tf|tfvars|ya?ml|json|hcl|tpl|bicep|template)"
                          r"|(^|[./-])(docker|container)file.*)$", re.I),
    "bandit": re.compile(r"\.pyw?$", re.I),
    "hadolint": re.compile(r"(^|[./-])(docker|container)file.*$", re.I),
    "zizmor": re.compile(r"(^|/)(\.github/workflows/[^/]+|action)\.ya?ml$", re.I),
}


def unread_by(tool: str, mode: str, cmd: List[str], unread: Unread) -> List[str]:
    """The paths in `unread` that this scanner would have read."""
    if tool not in _READS or (tool == "gitleaks" and "--no-git" not in cmd):
        return []
    reads = _TRIVY_READS if (tool, mode) == ("trivy", "config") else _READS[tool]
    return sorted([d + "/" for d in unread.dirs]
                  + [f for f in unread.files if reads is None or reads.search(f)])


def repositories_inside(target: str) -> List[str]:
    """The git repositories below `target`, by their path in it: a submodule, a checkout in a
    folder of dependencies. gitleaks reads the history of the outer one alone (8.30.1,
    2026-12-29)."""
    found = []
    for here, dirs, files in walk_tree(target):
        rel = os.path.relpath(here, target)
        if rel != "." and (".git" in dirs or ".git" in files):
            found.append(rel)
        dirs[:] = [d for d in dirs if d != ".git"
                   and not is_contaminated(os.path.join(rel, d))]
    return sorted(found)


def _trivy_ignores(target: str) -> List[str]:
    """The files in the tree whose comments tell trivy to drop a finding."""
    found = []
    for here, dirs, files in walk_tree(target):
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in files:
            path = os.path.join(here, name)
            rel = os.path.relpath(path, target)
            if not _TRIVY_READS.search(name) or is_contaminated(rel):
                continue
            try:
                with open_regular(path) as fh:
                    if TRIVY_ORDER.search(fh.read()):
                        found.append(rel)
            except OSError:
                continue
    return found


def trivy_reads(name: str) -> bool:
    """Whether `trivy config` reads a file of this name."""
    return bool(_TRIVY_READS.search(name) or name.endswith(".tfvars"))


def _above_target(target: str, names: Tuple[str, ...]) -> List[str]:
    """The files of these names above `target`, up to the top of its repository.
    semgrep obeys them: a `.semgrepignore` at the top of a repository took a scan of
    one folder in it from 2 findings to 0 (1.189.0, 2026-12-27)."""
    found: List[str] = []
    here = os.path.abspath(target)
    while not os.path.exists(os.path.join(here, ".git")):
        parent = os.path.dirname(here)
        if parent == here:
            return []                            # no repository, so nothing above counts
        here = parent
        found += [os.path.relpath(os.path.join(here, n), target) for n in names
                  if os.path.isfile(os.path.join(here, n))]
    return found


def tree_config_found(tool: str, target: str, mode: str = "") -> List[str]:
    """The files in the scanned tree that change what `tool` reports, by their
    path in the tree. Whoever wrote the tree wrote these too, so a count of
    findings has to be read beside them."""
    if (tool, mode) == ("trivy", "config"):
        return _trivy_ignores(target)
    names, nested = TREE_CONFIG_FILES.get(tool, ((), False))
    if not names:
        return []
    found = _above_target(target, names) if tool == "semgrep" else []
    for here, dirs, files in walk_tree(target):
        dirs[:] = [d for d in dirs if d != ".git"] if nested else []
        found += [os.path.relpath(os.path.join(here, n), target) for n in names if n in files]
    return found


#: Per tool, a check run just before it starts: a reason it must not run under
#: this machine's configuration, or "".
TOOL_PREFLIGHT: Dict[str, Callable[[], str]] = {
    "nuclei": nuclei_config_refusal,
}


def nmap_report(raw: str) -> Optional[dict]:
    """nmap's XML report read into what Squawk uses, or None when it is not
    one. {"scanned": N or None, "up": hosts up, "closed": n, "filtered": n,
    "ports": [{"host", "port", "protocol", "state", "reason", "service",
    "product", "version", "extrainfo", "tunnel", "cpe": [...], "conf"}]}.

    The report comes from nmap on this machine, but it is still read with
    care: a document that declares an entity is refused, never expanded."""
    import xml.etree.ElementTree as ET
    text = raw or ""
    # Entity expansion and external entities need a DTD in the document;
    # nmap writes a bare `<!DOCTYPE nmaprun>`. Any entity, or a DOCTYPE with
    # an internal subset, is refused before the parser sees it.
    if "<nmaprun" not in text or "<!ENTITY" in text or re.search(r"<!DOCTYPE[^>]*\[", text):
        return None
    try:
        root = ET.fromstring(text.encode("utf-8"))  # noqa: S314 - entities refused above
    except ET.ParseError:
        return None
    if root.tag != "nmaprun":
        return None
    info = root.find("scaninfo")
    scanned: Optional[int] = None
    if info is not None and str(info.get("numservices") or "").isdigit():
        scanned = int(str(info.get("numservices")))
    hosts = root.find("runstats/hosts")
    up = int(str(hosts.get("up") or 0)) if hosts is not None else 0
    out: dict = {"scanned": scanned, "up": up, "closed": 0, "filtered": 0, "ports": []}
    for host in root.findall("host"):
        addr = next((a.get("addr") for a in host.findall("address")
                     if a.get("addrtype") in ("ipv4", "ipv6")), "") or ""
        for extra in host.findall("ports/extraports"):
            state = str(extra.get("state") or "")
            if state in ("closed", "filtered"):
                out[state] += int(str(extra.get("count") or 0))
        for port in host.findall("ports/port"):
            st = port.find("state")
            svc = port.find("service")
            sv = svc if svc is not None else ET.Element("service")
            state = str(st.get("state") if st is not None else "")
            if state in ("closed", "filtered"):
                out[state] += 1
                continue
            out["ports"].append({
                "host": addr, "port": int(str(port.get("portid") or 0)),
                "protocol": str(port.get("protocol") or "tcp"), "state": state,
                "reason": str(st.get("reason") if st is not None else ""),
                "service": str(sv.get("name") or ""), "product": str(sv.get("product") or ""),
                "version": str(sv.get("version") or ""),
                "extrainfo": str(sv.get("extrainfo") or ""),
                "tunnel": str(sv.get("tunnel") or ""),
                "method": str(sv.get("method") or ""), "conf": str(sv.get("conf") or ""),
                "cpe": [str(c.text) for c in sv.findall("cpe") if c.text]})
    return out


# --------------------------------------------------------------------------- #
# Normalizers — one per scanner. Each turns raw JSON into Findings with a
# stable identity. Identity keys must never include a timestamp or an absolute
# path, or two identical runs would diff as changed (handoff §8.4).
# --------------------------------------------------------------------------- #


def _rel(path: str, base: str) -> str:
    if not path:
        return ""
    try:
        return os.path.relpath(path, base) if os.path.isabs(path) else path
    except ValueError:
        return path


def _rows(value) -> List[dict]:
    """The dict entries of a parsed list, and nothing else.

    A report is a list of records until a scanner emits a list of something
    else. Iterating that and calling .get() on an int is the same class of
    failure as parsing the wrong shape, one level down."""
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


class Coverage(NamedTuple):
    """What a scanner examined, alongside what it found.

    A finding count is a numerator. On its own it cannot tell a clean scan from
    a scan that looked at nothing, because both print zero. This is the missing
    denominator, taken from what the scanner already reports.

    `examined is None` is the honest third state: this tool does not publish its
    coverage (gitleaks says nothing about it in JSON), so we do not know, and we
    do not invent a zero. `examined == 0` is the finding that matters: the
    scanner ran and looked at nothing."""
    examined: Optional[int]      # units the scanner reported examining, or None
    unit: str                    # "files" | "resources" | "packages" | ...
    skipped: int                 # units it declined to read
    errors: int                  # the tool's own error channel, count
    note: str = ""               # a short human phrase, e.g. "empty ruleset"
    # The exact inputs the scanner reported examining, when it names them (zizmor
    # logs a `completed <path>` line per input). Used only in memory, to join an
    # asset to whether it was examined; these are the scanner's own paths, which
    # may be absolute, so they are never written to the sealed evidence (I5).
    paths: Tuple[str, ...] = ()
    # The inputs the scanner said it did not read in full, by its names for them:
    # it could not parse them, or a rule ran out of time on them. Their old
    # findings may be missing from this run and were not fixed, so any of these
    # makes the stage a gap (engine._with_unread).
    unparsed: Tuple[str, ...] = ()
    # The count is a floor: the scanner stopped before the end of what it set
    # out to read, because of a limit, a time budget, or a target that went
    # away. `note` says which. An old finding in the part it did not reach is
    # missing from this run and was not fixed, so a floor is a gap.
    floor: bool = False


NO_COVERAGE = Coverage(None, "", 0, 0, "tool publishes no coverage")


def _report(raw: str, shape):
    """Parse a scanner report into the shape this normalizer expects, or an
    empty one.

    Scanners change their output between versions, and a normalizer that raises
    on a shape it did not expect turns a parsing problem into a crashed stage.
    Nine of ten normalizers here raised AttributeError on a JSON array, because
    they called .get() on a list — valid JSON, wrong shape, and nothing about
    the code said so. Returning empty keeps the failure where it belongs: the
    stage reports no findings from an unreadable report, which the run then
    treats as the gap it is rather than as a clean result."""
    try:
        data = json.loads(raw) if raw and raw.strip() else shape()
    except (json.JSONDecodeError, ValueError):
        return shape()
    return data if isinstance(data, shape) else shape()


def _mode_of(path: str) -> Optional[int]:
    try:
        return os.stat(path).st_mode & 0o777
    except OSError:
        return None


# --------------------------------------------------------------------------- #
# Stages — one scanner invocation in one mode. A stage knows how to build its
# command for a given target and how to consume/produce run artifacts.
# --------------------------------------------------------------------------- #


class RunContext:
    """Carries per-run state between stages (e.g. the SBOM syft hands to grype)."""

    def __init__(self, target: str, scope: str, run_dir: str, base: str,
                 service: str = "", profile: "Optional[Profile]" = None) -> None:
        self.target = target
        self.scope = scope            # repo | dir | image | url | host | aws
        self.run_dir = run_dir
        self.base = base              # path findings are made relative to
        # Runs live directly under the evidence root, so the parent of the run
        # directory is that root. The host audit needs it: the thing it examines
        # is where evidence is kept, not whatever the run happens to target.
        self.evidence_root = os.path.dirname(os.path.abspath(run_dir))
        self.artifacts: Dict[str, str] = {}
        self.raw_path = ""            # set by the runner before each build
        self.service = service        # the service key, for the profile lookup
        self.profile = profile        # the budgets this run runs under, if any
        # What a builder found and put on the command line, for a scanner whose
        # report never says what it read. hadolint's JSON is a list of findings
        # and nothing else; the files it linted are the ones it was handed. Set
        # by the builder, cleared by the runner before each stage.
        self.handed: "Optional[Coverage]" = None
        # What in the target this user may not read, looked up once per run by
        # the first stage that scans a tree.
        self.unread: "Optional[Unread]" = None
        # (scanner, identity) of what was reported in a folder no run keeps findings of.
        self.dropped: Set[Tuple[str, str]] = set()
        # Whether a web target has answered in this run (engine, after each stage).
        self.target_answered = False


# --------------------------------------------------------------------------- #
# Profiles — timing, budgets and options per service or per target, read from
# squawk.toml. Three rules, each a test: every value a profile changes is
# printed on the run and written into the manifest (I12); a value that is
# parsed is a value that reaches the command (each knob is asserted in argv);
# and a profile never holds a credential (PRODUCT rule 1) or a destructive
# option (I3). A key the table below does not name is refused by name, so a
# typo cannot be read, ignored and still reported as applied.
# --------------------------------------------------------------------------- #

PROFILE_FILE = "squawk.toml"
PROFILE_TABLES = ("defaults", "services", "targets", "scanners", "remediation")


class Knob(NamedTuple):
    builtin: Optional[int]   # None: each stage has its own (stage_timeout)
    unit: str
    what: str


PROFILE_KEYS: Dict[str, Knob] = {
    "stage_timeout": Knob(
        None, "seconds",
        "how long a stage may run before it is killed and recorded as timed "
        "out; each stage has its own built-in"),
    "nmap_top_ports": Knob(
        1000, "ports",
        "--top-ports on recon's nmap scan: how many of the most common TCP "
        "ports; 65535 scans every port (-p-), which takes minutes, not seconds"),
    "zap_spider_minutes": Knob(
        5, "minutes",
        "-m on the live probe: the traditional and AJAX spider budget"),
    "zap_active_spider_minutes": Knob(
        10, "minutes",
        "-m on the active probe: the crawl an active scan is only as good as"),
    "zap_startup_wait": Knob(
        20, "minutes",
        "-T on the active probe: startup and passive-scan wait, not a cap"),
    "schemathesis_examples": Knob(
        50, "examples",
        "-n on the API probe: generated test cases per operation, the bound "
        "on how long the fuzzing runs"),
    # ZAP's launcher takes a quarter of the memory it thinks it has as its
    # heap. In a container under cgroup v2 it reads the HOST's memory — the
    # code that would read the limit looks for a cgroup v1 file that is not
    # there — so a probe on an 8 GB machine asks for -Xmx1983m whatever the
    # container is capped to. Measured 2026-09-08: `Available memory: 7933 MB
    # · Using JVM args: -Xmx1983m`, identical with and without `docker -m`.
    #
    # So the heap is set where ZAP actually reads it, its JVM properties file,
    # and the container is NOT capped: `-m` was measured to break this image's
    # baseline scan outright (rc=3 in 40s at 2048m and at 4096m, with and
    # without a larger /dev/shm, where the same scan with the heap set and no
    # cap passes). Unset by default because only the operator knows the machine.
    # How many findings a cloud read pulls before it stops and says so.
    # Unbounded, `get-findings` paginates a hundred at a time until it has
    # every finding an account holds, which on a large account can run far
    # past any budget and then produce NOTHING, because a stage killed at its
    # budget throws its output away. A bounded read answers in seconds, and the
    # CLI hands back a NextToken when there is more — so the count comes with
    # proof that it is a floor rather than a total. A floor that says it is a
    # floor is a usable answer; an hour of silence is not.
    # How long the whole inventory read may take, across every region.
    # Region count is the denominator for every cloud claim, and an account
    # with seventeen enabled regions is seventeen times the calls of one. The
    # budget is what keeps that from becoming the run that went past its budget again;
    # the regions it did not reach are NAMED, so a bounded read stays a
    # bounded read and never quietly becomes a clean one (I12).
    # How many IAM principals one read pulls before it stops and says so.
    # `get-account-authorization-details` returns the whole graph, which on a
    # large account is large; the read is bounded like every other and reports
    # the count as a floor when the account holds more.
    # How many Lambda functions one region's read pulls before it stops. Each
    # function costs a second call to ask whether it has a public URL, so this
    # is the knob that decides what an edge read costs on a serverless estate.
    # How many buckets one storage read examines. Each costs four calls -- its
    # region, its policy status, its access block and its encryption -- so this
    # is the knob that decides what a storage read costs on an estate with many
    # buckets. The total is always reported, so a bounded read says so.
    # How many topics, queues, secrets or repositories one region's read
    # examines. Each costs a second call to ask what its resource policy
    # admits, so this is what a data-services read costs on a busy account.
    "cloud_max_items": Knob(
        200, "items",
        "how many topics, queues, secrets or repositories one region's read "
        "examines before it stops and reports the count as a floor"),
    "cloud_max_buckets": Knob(
        100, "buckets",
        "how many S3 buckets one storage read examines before it stops and "
        "reports the count as a floor"),
    "cloud_max_functions": Knob(
        500, "functions",
        "how many Lambda functions one region's edge read pulls before it "
        "stops and reports the count as a floor"),
    "cloud_max_principals": Knob(
        1000, "principals",
        "how many IAM users, roles, groups and policies one graph read pulls "
        "before it stops and reports the count as a floor"),
    "cloud_inventory_budget": Knob(
        600, "seconds",
        "how long EACH cloud stage may take across all regions before it "
        "stops. Every one of them is bounded by this, the IAM graph included; "
        "a stage that stops names the regions it never reached and the ones "
        "it entered and did not finish, separately"),
    # One AWS call's own timeout. Small on purpose: a single describe that
    # hangs must not eat the whole inventory budget and take every region
    # after it down with it.
    "cloud_call_timeout": Knob(
        30, "seconds",
        "how long one AWS API call may take before it is recorded as an "
        "error and the read moves on"),
    # Replaces a literal 24 that nothing printed. A cap a reader cannot see is
    # a silent cap, and this one bounds how many of THEIR OWN profiles the run
    # asks about -- which is exactly the number they would want to know.
    "cloud_max_profiles": Knob(
        24, "profiles",
        "how many local AWS CLI profiles the organization stage asks who they "
        "reach, when SQUAWK_CLOUD_PROFILES_ACK=1 permits it at all. Profiles "
        "beyond this are named as not asked, never as unreachable"),
    "cloud_max_findings": Knob(
        1000, "findings",
        "how many findings a cloud read pulls before stopping. It reports "
        "the count as a floor when the account has more"),
    "zap_memory_mb": Knob(
        None, "megabytes",
        "ZAP's Java heap (-Xmx), set in the JVM properties file it reads. "
        "Unset means ZAP takes a quarter of the whole machine"),
}

# Exact tokens, not substrings: `rm` appears inside `--report-format`, which
# made a naive substring check flag gitleaks for deleting things. The charter
# test holds every built command to this list; a profile's extra_args are
# held to it here, at load time, with no exemption at all.
DESTRUCTIVE_TOKENS = frozenset({
    "delete", "destroy", "remove", "rm", "apply", "create", "put",
    "write", "push", "upload", "modify", "terminate", "revoke",
    "attach", "detach", "-delete", "--delete", "--force",
})

# `--rm` removes the *container* Squawk just started, not anything belonging
# to the user. Named here so the exemption is a recorded decision rather than
# a hole in a regex. It applies to Squawk's own commands, never to a profile.
READ_ONLY_EXEMPT = frozenset({"--rm"})

# What a credential looks like when it is pasted where it must not be. A
# profile value that matches is refused with its key named; the value itself
# is never printed and never logged.
SECRET_SHAPES = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"\bgh[oprsu]_[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"),
)
SECRET_KEY_WORDS = ("password", "passwd", "secret", "token", "api_key", "apikey",
                    "credential", "auth")


# Where the semgrep rules a profile adds are copied in a run, beside the raw
# report, and the name semgrep then gives them. semgrep names a local rule by
# the dotted path of its file from the working directory: run from the home
# directory a rule was `Security.semgrep.rules.<id>`, run from /tmp it was
# `home.<user>.Security.semgrep.rules.<id>` (measured 2026-10-23, semgrep
# 1.180.0). An identity that moves with the working directory is not an
# identity, and that one carried the user name. Copied here and run from the
# raw directory, every rule is `own-rules.<id>` on every machine, and the
# rules that ran are sealed with the run.
OWN_RULES_DIR = "own-rules"


def semgrep_rule_files(paths: List[str]) -> List[Tuple[str, str]]:
    """The rule files under each configured path, as (source, file name),
    in a stable order. A directory is walked for .yml and .yaml files,
    hidden directories skipped. Raises ValueError naming the fault: a URL
    (a registry pack belongs in extra_args), a path that is not here, a
    directory with no rule file, or two files of one name, which would land
    on each other in the copy."""
    out: List[Tuple[str, str]] = []
    seen: Dict[str, str] = {}
    for p in paths:
        if "://" in p:
            raise ValueError("%r is a URL; rules names local files, and a registry "
                             "pack goes in extra_args" % p)
        full = os.path.abspath(os.path.expanduser(p))
        if os.path.isfile(full):
            found = [full]
        elif os.path.isdir(full):
            found = []
            for cur, dirs, files in os.walk(full):
                dirs[:] = sorted(d for d in dirs if not d.startswith("."))
                found += [os.path.join(cur, n) for n in sorted(files)]
        else:
            raise ValueError("%r is not a file or a directory on this machine" % p)
        found = [f for f in found if f.lower().endswith((".yml", ".yaml"))]
        if not found:
            raise ValueError("%r holds no .yml or .yaml rule file" % p)
        for f in found:
            name = os.path.basename(f)
            if name in seen:
                if seen[name] == f:
                    continue
                raise ValueError("two rule files are named %s (%s and %s); copied "
                                 "for the run, one would replace the other"
                                 % (name, seen[name], f))
            seen[name] = f
            out.append((f, name))
    return out


class ProfileError(ValueError):
    """A profile that cannot be applied as written. The message names the
    file and the line, key or token at fault — never a value that could be a
    credential."""


# Said once, wherever a profile is refused. A profile is one document: if any
# part of it cannot be applied, none of it is, for every service — otherwise
# the same file would be refused for one run and accepted for the next, and an
# operator would read the acceptance as "the file is fine". The note exists
# because the refusal reads as a non-sequitur without it: a `[scanners.zap]`
# fault stopping a host audit that never runs zap looks like a bug until you
# know the rule.
PROFILE_REFUSED_NOTE = (
    "The whole file is refused, for every service — a profile that cannot be "
    "applied as written is not applied in part. Fix or delete it and run again."
)


class Setting(NamedTuple):
    key: str
    value: object
    builtin: object
    section: str            # "[services.liveprobe]", or "built-in"

    @property
    def changed(self) -> bool:
        return self.section != "built-in"


# --- the TOML subset -------------------------------------------------------- #
# Python 3.9 has no tomllib, and a profile needs a few tables of strings,
# whole numbers, booleans and arrays. This reads exactly that, refuses the
# rest with a line number, and is cross-checked against tomllib where one
# exists (TestProfiles), so the subset and the standard agree on every
# document the subset accepts.

_BARE_KEY = re.compile(r"[A-Za-z0-9_-]+")


def _strip_comment(line: str) -> str:
    """Drop a `#` comment, but not a `#` inside a string."""
    out: List[str] = []
    quote = ""
    i = 0
    while i < len(line):
        c = line[i]
        if quote:
            out.append(c)
            if c == "\\" and quote == '"' and i + 1 < len(line):
                out.append(line[i + 1])
                i += 2
                continue
            if c == quote:
                quote = ""
        elif c in "\"'":
            quote = c
            out.append(c)
        elif c == "#":
            break
        else:
            out.append(c)
        i += 1
    return "".join(out)


def _bracket_depth(text: str) -> int:
    depth = 0
    quote = ""
    i = 0
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\" and quote == '"':
                i += 2
                continue
            if c == quote:
                quote = ""
        elif c in "\"'":
            quote = c
        elif c == "[":
            depth += 1
        elif c == "]":
            depth -= 1
        i += 1
    return depth


def _toml_string(s: str, i: int, line_no: int) -> Tuple[str, int]:
    quote = s[i]
    j = i + 1
    out: List[str] = []
    escapes = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"'}
    while j < len(s):
        c = s[j]
        if c == quote:
            return "".join(out), j + 1
        if quote == '"' and c == "\\":
            j += 1
            if j >= len(s) or s[j] not in escapes:
                raise ProfileError("line %d: unsupported escape in string" % line_no)
            out.append(escapes[s[j]])
        else:
            out.append(c)
        j += 1
    raise ProfileError("line %d: unterminated string" % line_no)


def _toml_value(s: str, i: int, line_no: int) -> Tuple[object, int]:
    """One value at s[i]: a string, a whole number, a boolean or an array of
    those. Returns (value, index after it)."""
    j = i
    while j < len(s) and s[j] in " \t\n":
        j += 1
    if j >= len(s):
        raise ProfileError("line %d: a value is missing" % line_no)
    c = s[j]
    if c in "\"'":
        return _toml_string(s, j, line_no)
    if c == "[":
        items: List[object] = []
        j += 1
        while True:
            while j < len(s) and s[j] in " \t\n":
                j += 1
            if j >= len(s):
                raise ProfileError("line %d: unterminated array" % line_no)
            if s[j] == "]":
                return items, j + 1
            val, j = _toml_value(s, j, line_no)
            if isinstance(val, list):
                raise ProfileError("line %d: nested arrays are not supported" % line_no)
            items.append(val)
            while j < len(s) and s[j] in " \t\n":
                j += 1
            if j < len(s) and s[j] == ",":
                j += 1
                continue
            if j < len(s) and s[j] == "]":
                return items, j + 1
            raise ProfileError("line %d: expected , or ] in the array" % line_no)
    if c == "{":
        raise ProfileError("line %d: inline tables are not supported — use a [table]"
                           % line_no)
    m = re.match(r"(true|false)\b", s[j:])
    if m:
        return m.group(1) == "true", j + m.end()
    m = re.match(r"[+-]?[0-9](?:_?[0-9])*", s[j:])
    if m:
        after = s[j + m.end():j + m.end() + 1]
        if after in (".", "e", "E", ":", "-"):
            raise ProfileError("line %d: only whole numbers are supported — seconds "
                               "or minutes, no fractions" % line_no)
        return int(m.group(0).replace("_", "")), j + m.end()
    raise ProfileError("line %d: cannot read the value" % line_no)


def _table_segments(header: str, line_no: int) -> List[str]:
    """`services.liveprobe` -> [services, liveprobe]; a quoted segment may
    hold anything, which is how a target URL becomes a table name."""
    segs: List[str] = []
    i = 0
    text = header.strip()
    while i < len(text):
        while i < len(text) and text[i] in " \t":
            i += 1
        if i >= len(text):
            break
        if text[i] in "\"'":
            seg, i = _toml_string(text, i, line_no)
        else:
            m = _BARE_KEY.match(text, i)
            if not m:
                raise ProfileError("line %d: bad table name" % line_no)
            seg, i = m.group(0), m.end()
        segs.append(seg)
        while i < len(text) and text[i] in " \t":
            i += 1
        if i < len(text):
            if text[i] != ".":
                raise ProfileError("line %d: bad table name" % line_no)
            i += 1
            if i >= len(text.rstrip()):
                raise ProfileError("line %d: bad table name" % line_no)
    if not segs:
        raise ProfileError("line %d: empty table name" % line_no)
    return segs


def parse_toml(text: str) -> Dict[str, object]:
    """The subset of TOML a profile needs: [tables] with bare or quoted
    segments, `key = value` with strings, whole numbers, booleans and arrays
    of those, and comments. Anything else is refused with its line number
    rather than read as something it is not. Tables come back nested."""
    root: Dict[str, object] = {}
    table = root
    headers_seen: Dict[str, int] = {}
    logical: List[Tuple[int, str]] = []
    buf, start = "", 0
    for n, raw in enumerate(text.splitlines(), 1):
        line = _strip_comment(raw)
        if not buf:
            if not line.strip():
                continue
            start = n
        buf = (buf + "\n" + line) if buf else line
        depth = _bracket_depth(buf)
        if depth < 0:
            raise ProfileError("line %d: unexpected ]" % n)
        if depth == 0:
            logical.append((start, buf))
            buf = ""
    if buf:
        raise ProfileError("line %d: unterminated array" % start)

    for n, line in logical:
        s = line.strip()
        if s.startswith("[["):
            raise ProfileError("line %d: arrays of tables are not supported" % n)
        if s.startswith("["):
            if not s.endswith("]"):
                raise ProfileError("line %d: bad table header" % n)
            segs = _table_segments(s[1:-1], n)
            name = ".".join(segs)
            if name in headers_seen:
                # Both line numbers: the second one alone leaves the reader
                # hunting for the first, which is the whole job of the message.
                # Appending a second copy of a section to a profile that
                # already had one is how this happens (2026-09-07).
                raise ProfileError("line %d: [%s] is defined twice — it is "
                                   "already open at line %d; put the settings "
                                   "under one heading"
                                   % (n, name, headers_seen[name]))
            headers_seen[name] = n
            table = root
            for seg in segs:
                nxt = table.get(seg)
                if nxt is None:
                    nxt = {}
                    table[seg] = nxt
                elif not isinstance(nxt, dict):
                    raise ProfileError("line %d: %s is a value, not a table" % (n, name))
                table = nxt
            continue
        m = re.match(r'\s*("(?:[^"\\]|\\.)*"|\'[^\']*\'|[A-Za-z0-9_-]+)\s*=\s*(.*)$',
                     line, re.DOTALL)
        if not m:
            if re.match(r"\s*[A-Za-z0-9_-]+\.", line):
                raise ProfileError("line %d: dotted keys are not supported — use a "
                                   "[table]" % n)
            raise ProfileError("line %d: expected key = value" % n)
        key = m.group(1)
        if key[0] in "\"'":
            key, _end = _toml_string(key, 0, n)
        value, end = _toml_value(m.group(2), 0, n)
        if m.group(2)[end:].strip():
            raise ProfileError("line %d: text after the value" % n)
        if key in table:
            raise ProfileError("line %d: %s is set twice" % (n, key))
        table[key] = value
    return root


# --- the profile ------------------------------------------------------------ #

def _looks_secret(value: object) -> bool:
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_SHAPES)
    if isinstance(value, list):
        return any(_looks_secret(v) for v in value)
    return False


def _secret_key(key: str) -> bool:
    k = key.lower()
    return any(w in k for w in SECRET_KEY_WORDS)


def _refuse_a_login(where: str, section: str, args: List[str]) -> None:
    """Raise ProfileError when a scanner's extra arguments hold a login."""
    tool = section[len("[scanners."):-1]
    found = login_in(tool, args)
    if found:
        raise ProfileError(
            "%s: %s extra_args: %s looks like a credential — a profile never holds one "
            "(PRODUCT rule 1); the value was not printed. %s"
            % (where, section, found, OTHER_WAY.get(
                tool, "Squawk has no way to give this scanner one yet.")))


class Profile:
    """The budgets and options a run runs under, and where each came from.
    `path` is "" and `source` "built-in" when there is no profile at all —
    which is a profile like any other, so a run always says what it used."""

    def __init__(self, path: str, source: str, data: Dict[str, object]) -> None:
        self.path = path
        self.source = source           # --profile | SQUAWK_PROFILE | evidence root | built-in
        self.data = data

    # -- validation, at load, before any stage runs ------------------------- #

    def validate(self) -> None:
        """Refuse anything that is not a setting the table names, a credential
        shape, or a destructive option. Raises ProfileError naming the fault."""
        where = self.path or PROFILE_FILE
        for name, table in self.data.items():
            if name not in PROFILE_TABLES:
                raise ProfileError("%s: [%s] is not a section a profile has — the "
                                   "sections are %s" % (where, name,
                                                        ", ".join(PROFILE_TABLES)))
            if not isinstance(table, dict):
                raise ProfileError("%s: %s must be a [table], not a value" % (where, name))
            if name == "defaults":
                self._check_keys(where, "[defaults]", table, extra_ok=False)
                continue
            if name == "remediation":
                for key, val in table.items():
                    if key not in REMEDIATION_KEYS:
                        raise ProfileError("%s: [remediation] %s is not a setting — the "
                                           "settings are %s"
                                           % (where, key, ", ".join(REMEDIATION_KEYS)))
                    if isinstance(val, bool) or not isinstance(val, int) or val < 1:
                        raise ProfileError("%s: [remediation] %s must be a whole number "
                                           "of days, at least 1" % (where, key))
                continue
            for sub, inner in table.items():
                if _looks_secret(sub) or login_inside(sub):
                    raise ProfileError("%s: a [%s] section has a credential in its name — a "
                                       "profile never holds one (PRODUCT rule 1); the name "
                                       "was not printed" % (where, name))
                if not isinstance(inner, dict):
                    raise ProfileError("%s: [%s] holds one table per %s — [%s.%s] — "
                                       "not a bare value" % (where, name, name[:-1],
                                                              name, sub))
                shown = ("[%s.%s]" % (name, sub) if _BARE_KEY.fullmatch(sub)
                         else '[%s."%s"]' % (name, sub))
                self._check_keys(where, shown, inner, extra_ok=(name == "scanners"))

    @staticmethod
    def _check_keys(where: str, section: str, table: Dict[str, object],
                    extra_ok: bool) -> None:
        for key, val in table.items():
            if _secret_key(key) or _looks_secret(val):
                raise ProfileError("%s: %s %s looks like a credential — a profile never "
                                   "holds one (PRODUCT rule 1); the value was not "
                                   "printed" % (where, section, key))
            if key == "rules":
                if section != "[scanners.semgrep]":
                    raise ProfileError("%s: %s rules belongs under [scanners.semgrep]"
                                       % (where, section))
                if (not isinstance(val, list) or not val
                        or not all(isinstance(x, str) for x in val)):
                    raise ProfileError("%s: %s rules must be a list of paths to rule "
                                       "files or directories" % (where, section))
                try:
                    semgrep_rule_files([str(x) for x in val])
                except ValueError as exc:
                    raise ProfileError("%s: %s rules: %s" % (where, section, exc)) from None
                continue
            if key == "extra_args":
                if not extra_ok:
                    raise ProfileError("%s: %s extra_args belongs under [scanners.<tool>]"
                                       % (where, section))
                if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
                    raise ProfileError("%s: %s extra_args must be a list of strings"
                                       % (where, section))
                _refuse_a_login(where, section, val)
                for tok in val:
                    t = tok.strip().lower()
                    if t in DESTRUCTIVE_TOKENS or t in READ_ONLY_EXEMPT:
                        raise ProfileError("%s: %s extra_args carries %r, a destructive "
                                           "option — Squawk is read-only (I3)"
                                           % (where, section, tok))
                continue
            knob = PROFILE_KEYS.get(key)
            if knob is None:
                raise ProfileError("%s: %s %s is not a setting — the settings are %s"
                                   % (where, section, key, ", ".join(PROFILE_KEYS)))
            if isinstance(val, bool) or not isinstance(val, int) or val < 1:
                raise ProfileError("%s: %s %s must be a whole number of %s, at least 1"
                                   % (where, section, key, knob.unit))

    def check_names(self, services: Mapping[str, object],
                    scanners: Mapping[str, object]) -> None:
        """A section for a service or a scanner that does not exist is refused
        by name: it would be read, applied to nothing, and reported as applied."""
        where = self.path or PROFILE_FILE
        for name, known, noun in (("services", services, "service"),
                                  ("scanners", scanners, "scanner")):
            table = self.data.get(name)
            for sub in (table if isinstance(table, dict) else {}):
                if sub not in known:
                    raise ProfileError("%s: [%s.%s] names no %s — the %s are %s"
                                       % (where, name, sub, noun, name, ", ".join(known)))

    # -- lookup ------------------------------------------------------------- #

    def _sections(self, service: str, target: str, tool: str
                  ) -> List[Tuple[str, Dict[str, object]]]:
        """Least to most specific: defaults, the service, the target, the tool."""
        out: List[Tuple[str, Dict[str, object]]] = []
        d = self.data.get("defaults")
        if isinstance(d, dict):
            out.append(("[defaults]", d))
        for name, sub, shown in (("services", service, "[services.%s]" % service),
                                 ("targets", target, '[targets."%s"]' % target),
                                 ("scanners", tool, "[scanners.%s]" % tool)):
            table = self.data.get(name)
            inner = table.get(sub) if isinstance(table, dict) and sub else None
            if isinstance(inner, dict):
                out.append((shown, inner))
        return out

    def setting(self, service: str, target: str, tool: str, key: str,
                builtin: object) -> Setting:
        value, section = builtin, "built-in"
        for shown, table in self._sections(service, target, tool):
            if key in table:
                value, section = table[key], shown
        return Setting(key, value, builtin, section)

    def remediation(self) -> Dict[str, Tuple[int, str]]:
        """Each remediation window in days, with where it came from: the
        built-in or this profile's [remediation] table."""
        table = self.data.get("remediation")
        mine = table if isinstance(table, dict) else {}
        builtin = dict(REMEDIATION_DAYS, kev=REMEDIATION_KEV_DAYS,
                       accept_max_days=ACCEPT_MAX_DAYS)
        return {k: ((int(mine[k]), "%s [remediation]" % (self.path or PROFILE_FILE))
                    if k in mine else (builtin[k], "built-in"))
                for k in REMEDIATION_KEYS}

    def semgrep_rules(self) -> List[str]:
        """The rule paths the profile adds to semgrep, as written."""
        table = self.data.get("scanners")
        inner = table.get("semgrep") if isinstance(table, dict) else None
        rules = inner.get("rules") if isinstance(inner, dict) else None
        return [str(r) for r in rules] if isinstance(rules, list) else []

    def extra_args(self, tool: str) -> List[str]:
        table = self.data.get("scanners")
        inner = table.get(tool) if isinstance(table, dict) else None
        if isinstance(inner, dict):
            args = inner.get("extra_args")
            if isinstance(args, list):
                return [str(a) for a in args]
        return []

    # -- what a run ran under, for the CLI, the run page and the manifest ---- #

    def summary(self, service: str, target: str, rows: List[dict]) -> dict:
        """rows: one per stage — {"stage", "tool", "knobs": (keys the stage
        reads besides its timeout,), "timeout_builtin": int or None}. Returns
        every setting with its source, the ones that differ from the
        built-in, the extra_args per tool, and notes a reader should see."""
        settings: List[dict] = []
        extra: Dict[str, List[str]] = {}
        notes: List[str] = []
        for row in rows:
            stage, tool = str(row["stage"]), str(row["tool"])
            if row.get("internal"):
                # No timeout and no arguments of its own. What it reads, it
                # reads as the AWS CLI's: `[scanners.awscli]`.
                tool = "awscli"
            timeout = None
            tb = None if row.get("internal") else row.get("timeout_builtin")
            if tb:
                st = self.setting(service, target, tool, "stage_timeout", tb)
                timeout = st.value if isinstance(st.value, int) else int(tb)
                settings.append({"stage": stage, "tool": tool, "key": st.key,
                                 "value": st.value, "builtin": st.builtin,
                                 "section": st.section})
            for key in row.get("knobs") or ():
                knob = PROFILE_KEYS[key]
                st = self.setting(service, target, tool, key, knob.builtin)
                settings.append({"stage": stage, "tool": tool, "key": st.key,
                                 "value": st.value, "builtin": st.builtin,
                                 "section": st.section})
                minutes = st.value if isinstance(st.value, int) else 0
                if key.endswith("_minutes") and timeout and minutes * 60 >= timeout:
                    notes.append("%s: %s is %s min but stage_timeout is %d s, so the "
                                 "timeout would end the crawl first — raise "
                                 "stage_timeout or lower %s"
                                 % (stage, key, st.value, timeout, key))
            args = [] if row.get("internal") else self.extra_args(tool)
            if args and tool not in extra:
                extra[tool] = args
        changed = [s for s in settings if s["section"] != "built-in"]
        rules: List[dict] = []
        if any(str(r.get("tool")) == "semgrep" for r in rows):
            for path in self.semgrep_rules():
                try:
                    n = len(semgrep_rule_files([path]))
                except ValueError:
                    n = 0
                rules.append({"path": path, "files": n})
        return {"path": self.path, "source": self.source, "changed": changed,
                "settings": settings, "extra_args": extra, "notes": notes,
                "semgrep_rules": rules}


def show_setting(value: object) -> str:
    """A profile value as a person reads it. A knob with no built-in — the ZAP
    memory cap — is `no cap`, never the word None, which says nothing about
    what the run will do."""
    return "no cap" if value is None else str(value)


def profile_path(evidence_root: str, explicit: Optional[str] = None) -> Tuple[str, str]:
    """Where the profile comes from, in order: --profile, SQUAWK_PROFILE, then
    squawk.toml in the evidence root. ("", "built-in") when there is none."""
    if explicit:
        return explicit, "--profile"
    from_env = env("PROFILE")
    if from_env:
        return from_env, "SQUAWK_PROFILE"
    candidate = os.path.join(evidence_root, PROFILE_FILE)
    if os.path.isfile(candidate):
        return candidate, "evidence root"
    return "", "built-in"


def load_profile(evidence_root: str, explicit: Optional[str] = None) -> Profile:
    """Read and validate the profile a run would use. A path that was asked
    for and cannot be read is refused, never quietly replaced by the
    built-ins: a config that stops being read without saying so is its own
    silent failure. Raises ProfileError."""
    path, source = profile_path(evidence_root, explicit)
    if not path:
        return Profile("", "built-in", {})
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        raise ProfileError("%s: cannot read the profile (%s) — named by %s"
                           % (path, exc.strerror or exc.__class__.__name__,
                              source)) from None
    try:
        data = parse_toml(text)
    except ProfileError as exc:
        raise ProfileError("%s: %s" % (path, exc)) from None
    prof = Profile(path, source, data)
    prof.validate()
    return prof


# --------------------------------------------------------------------------- #
# Target / evidence resolution
# --------------------------------------------------------------------------- #


def resolve_repo(explicit: Optional[str]) -> Optional[str]:
    """The repository to scan.

    An explicit path is honoured exactly as given. It used to walk up from
    there to the enclosing git root, so `--repo <subdirectory>` in a monorepo
    scanned the whole monorepo -- every sibling project, and whatever else the
    checkout holds -- and said nothing about the substitution. That is I12
    pointed the wrong way: not a cap that went unannounced, but a scope nobody
    asked for. Found in review, 2026-09-18.

    Without one, the working directory's enclosing repository is the sensible
    default, and the run prints the path it settled on.

    The `.git` walk that `stage_gitleaks` does is a different thing and stays:
    it decides whether history is available to read, not what gets scanned.
    """
    if explicit:
        return os.path.abspath(explicit)
    cur = os.path.abspath(os.getcwd())
    while True:
        if os.path.isdir(os.path.join(cur, ".git")):
            return cur
        parent = os.path.dirname(cur)
        if parent == cur:
            return None
        cur = parent


def running_as_root() -> bool:
    """Whether this process runs as root; False where the platform has no
    such idea. Here so the POSIX-only calls stay where the README says."""
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid is not None and geteuid() == 0)


def evidence_writable(root: str) -> bool:
    try:
        os.makedirs(root, exist_ok=True)
        probe = os.path.join(root, ".write-probe")
        with open(probe, "w") as fh:
            fh.write("ok")
        os.remove(probe)
        return True
    except Exception:
        return False


def guard_host(host: str) -> None:
    """Squawk refuses to bind anything but loopback. On a reachable interface it
    is remote code execution as your user (it runs scanners and reads any path).
    """
    if host not in LOOPBACK_HOSTS:
        LOG.warning("REFUSED bind: host=%s not loopback", host)
        sys.stderr.write(
            "REFUSING to bind %r. Squawk runs scanners as subprocesses and reads\n"
            "any path with no authentication; off loopback that is RCE as you.\n"
            "Allowed: %s. If two people need it, run two copies.\n"
            % (host, ", ".join(LOOPBACK_HOSTS)))
        raise SystemExit(2)


# --------------------------------------------------------------------------- #
# Doctor
# --------------------------------------------------------------------------- #


# --------------------------------------------------------------------------- #
# Install and update evidence
#
# The updater was the one operation that changed the machine and left no record
# of having done it. It shelled out to the installer, printed whatever the
# script printed, and returned. Afterwards nothing could answer the ordinary
# administrative questions: what version am I on, what moved, when, who ran it,
# and did any of it actually fail.
#
# So an install or update is now treated like a scan: inventory before,
# transcript during, inventory after, and a written record that survives the
# terminal it was run in. A tool that audits other people's estates should be
# able to account for its own changes.
# --------------------------------------------------------------------------- #

INSTALL_DIRNAME = "installs"

# --------------------------------------------------------------------------- #
# Phase 2b: exploitability. Two public feeds rank a CVE by whether it is being
# exploited (CISA KEV) and how likely it is to be (FIRST EPSS). They are cached
# under the evidence root with provenance, like an install record, and their
# age is reported like a vulnerability database's: a ranking made against a
# missing or stale feed says so, rather than quietly falling back to severity
# and calling that exploitability.
FEEDS_DIRNAME = "feeds"


__all__ = [
    'ABORT_SWEEP_AGE',
    'ACCEPT_MAX_DAYS',
    'APP_DIR',
    'ASSET_KINDS',
    'BASE_TITLE',
    'BUILD_FILE',
    'COMPLETENESS',
    'CONTAMINATION_DIRS',
    'DB_AGES_MAX_AGE',
    'DB_DATE_FLOOR_YEAR',
    'DB_STALE_DAYS',
    'DEFAULT_EVIDENCE',
    'DEFAULT_PORT',
    'DESTRUCTIVE_TOKENS',
    'DISPOSITIONS_FILE',
    'DISPOSITION_FIELDS',
    'DISPOSITION_NEEDS',
    'DISPOSITION_SECTIONS',
    'DISPOSITION_STATES',
    'DISPOSITION_TEMPLATE',
    'ENTRY_PATH',
    'FEEDS_DIRNAME',
    'GO_ZERO_TIME',
    'INSTALL_DIRNAME',
    'LOG',
    'LOG_FORMAT',
    'LOG_KEEP',
    'LOG_MAX_BYTES',
    'LOG_NAME',
    'LOOPBACK_HOSTS',
    'MODE_KINDS',
    'NOTE_REQUIRED',
    'NOTE_SECTIONS',
    'NOTE_TEMPLATE',
    'NO_COVERAGE',
    'NUCLEI_NARROWING_KEYS',
    'NUCLEI_WIDENING_KEYS',
    'OWN_RULES_DIR',
    'PID_FILENAME',
    'PROFILE_FILE',
    'PROFILE_KEYS',
    'PROFILE_REFUSED_NOTE',
    'PROFILE_TABLES',
    'READ_ONLY_EXEMPT',
    'REMEDIATION_DAYS',
    'REMEDIATION_KEV_DAYS',
    'REMEDIATION_KEYS',
    'RUN_ID',
    'SCANNERS',
    'SECRET_KEY_WORDS',
    'SECRET_SHAPES',
    'SERVE_LOG',
    'SEVERITY_ORDER',
    'SKIP_REASONS',
    'STALE_SCAN_DAYS',
    'SUPPORTING',
    'SYNC_ROOTS',
    'TEST_DIRS',
    'TEST_PREFIXES',
    'TEST_SUFFIXES',
    'TOOL_CONFIG_NOTES',
    'TOOL_PREFLIGHT',
    'TRACKED_DIRS',
    'TREE_CONFIG_FILES',
    'TRIVY_ORDER',
    'Asset',
    'Coverage',
    'Finding',
    'Inventory',
    'Knob',
    'Profile',
    'ProfileError',
    'RunContext',
    'Scanner',
    'Setting',
    'Skipped',
    'StageResult',
    'Unread',
    'app_sources',
    'append_chained',
    'as_text',
    'asset_identity',
    'build_id',
    'checkov_config_narrowing',
    'contaminated_dirs',
    'disposition_problems',
    'entry_file',
    'evidence_writable',
    'fingerprint',
    'guard_host',
    'host_is_loopback',
    'human_seconds',
    'is_contaminated',
    'is_test_code',
    'last_line_sha256',
    'line_sha256',
    'load_profile',
    'make_asset',
    'mask_account',
    'mask_email',
    'mask_key_id',
    'nmap_report',
    'norm_severity',
    'note_problems',
    'nuclei_config_narrowing',
    'nuclei_config_refusal',
    'open_regular',
    'own_config_files',
    'parse_note',
    'parse_toml',
    'profile_path',
    'redact_identifiers',
    'repositories_inside',
    'resolve_repo',
    'result_kind',
    'running_as_root',
    'self_command',
    'semgrep_rule_files',
    'setup_logging',
    'sha256_file',
    'show_setting',
    'slug',
    'split_note_blocks',
    'sync_root',
    'tool_path',
    'tool_version',
    'tree_config_found',
    'trivy_reads',
    'unread_by',
    'unread_paths',
    'version_reported',
    'version_text',
    'vuln_db_ages',
    'walk_chain',
    'walk_tree',
    'writable',
]
