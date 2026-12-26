"""Files a scanner does not read in full, accepted as that by a person.

A Helm template or a broken fixture never parses. Each run says so, and
`--strict` exits 3 for it. An alarm that sounds on every run gets ignored, so a
person may accept the file: one file and one scanner, with a reason, the role
that decided and an end date.

An acceptance changes the alarm and nothing else. The stage is still a gap, the
run still names the file, and an old finding in it stays open. It ends on its
date or when the file's content changes, whichever is first.

Kept like a triage decision: one chained line per change in
`<evidence_root>/accepted/files.jsonl`, and the last line for a file and scanner
is the one in force. When the chain does not hold, none of them applies."""

import datetime
import os
import time
from typing import Dict, Iterable, List, Optional, Tuple

from squawk.core import ACCEPT_MAX_DAYS, LOG, append_chained, sha256_file, walk_chain
from squawk.decisions import NOTE_CAP, who
from squawk.evidence import load_verify

ACCEPTANCE_STATES = ("accepted", "withdrawn")
ACCEPTANCE_FIELDS = ("file", "scanner", "state", "by", "expires", "reason")

ACCEPTANCE_HELP = """\
# Files a scanner did not read in full. Lines starting with # are ignored.
# Fill in the blocks you accept and delete the rest. One block per file and
# scanner, separated by a line holding only ---.
#
# by: the role that decided, not a person's name.
# expires: YYYY-MM-DD. It ends sooner if the file changes.
# To end one early, add `state: withdrawn` and leave expires empty.
"""

_BLOCK = """\
file: %s
scanner: %s
by:
expires:

## reason
# Why it is safe that this scanner does not read this file in full.
"""


def acceptances_path(evidence_root: str) -> str:
    """Where the acceptances live in an evidence root."""
    return os.path.join(evidence_root, "accepted", "files.jsonl")


def _is_acceptance(ev: object) -> bool:
    """A parsed line is one this module writes."""
    return (isinstance(ev, dict) and ev.get("state") in ACCEPTANCE_STATES
            and all(isinstance(ev.get(k), str) and ev[k]
                    for k in ("target", "scanner", "file", "by"))
            and all(isinstance(ev.get(k), str) for k in ("sha256", "expires", "reason")))


def verify_acceptances(evidence_root: str, since_head: str = "") -> dict:
    """Walk the chain and name the first line that does not hold: the same walk
    as the decisions ledger, plus the rule that every line is an acceptance."""
    out = walk_chain(acceptances_path(evidence_root), since_head,
                     min_version=2, what="acceptance")
    if not out["present"]:
        out["detail"] = "no file accepted" if not since_head else \
            "the acceptances verified earlier are gone"
    elif out["state"] == "ok":
        bad = [i + 1 for i, ev in enumerate(out["events"]) if not _is_acceptance(ev)]
        if bad:
            out.update(state="broken", broken_at=bad[0],
                       detail="line %d is chained but is not an acceptance" % bad[0])
    if out["state"] != "ok":
        out["events"] = []
    return out


def current_acceptances(evidence_root: str, target: str,
                        problems: Optional[List[str]] = None) -> Dict[Tuple[str, str], dict]:
    """{(scanner, file): the acceptance last recorded} for one target. Empty,
    with the reason in `problems`, when the record does not verify: one that
    was edited must not quiet an alarm. The last recorded `squawk verify`
    vouches for the newest line, which a chain cannot do for itself."""
    last = (load_verify(evidence_root) or {}).get("accepted") or {}
    walk = verify_acceptances(evidence_root, str(last.get("head", "")))
    if walk["state"] != "ok":
        LOG.warning("acceptances: none applies: %s", walk["detail"])
        if problems is not None:
            problems.append(str(walk["detail"]))
    latest = {(ev["scanner"], ev["file"]): ev for ev in walk["events"]
              if ev["target"] == target}
    return {k: ev for k, ev in latest.items() if ev["state"] == "accepted"}


def _today() -> str:
    """Today in UTC, YYYY-MM-DD: what an end date is measured against."""
    return time.strftime("%Y-%m-%d", time.gmtime())


def acceptance_ended(ev: dict, path: str, on: str) -> str:
    """Why this acceptance no longer covers the file at `path`, or ""."""
    if ev["expires"] < on:
        return "it ended on %s" % ev["expires"]
    digest, why = _digest(path)
    if why:
        return why
    return "" if digest == ev["sha256"] else "the file has changed since"


def _digest(path: str) -> Tuple[str, str]:
    """(sha256, "") of a regular file, or ("", why there is none)."""
    if not os.path.isfile(path):
        return "", "the file is not there, or is not a regular file"
    try:
        return sha256_file(path), ""
    except OSError as exc:
        return "", "the file cannot be read: %s" % (exc.strerror or exc)


def unread_files(runs: Iterable[dict], target: str) -> List[Tuple[str, str]]:
    """(scanner, file) for each file the newest runs of `target`, one per
    service, say a scanner did not read in full. `runs` comes newest first."""
    seen, out = set(), set()
    for man in runs:
        kind = (man.get("service"), man.get("scope"))
        if man.get("target") != target or kind in seen:
            continue
        seen.add(kind)
        for row in man.get("ledger") or []:
            ran = row.get("ran") or {}
            out |= {(str(row.get("tool")), str(f)) for f in ran.get("unparsed") or []
                    if f not in (ran.get("unread") or [])}
    return sorted(out)


def acceptance_blocks(files: Iterable[Tuple[str, str]]) -> str:
    """The file to fill in: one block for each (scanner, file). A name that would
    not survive the trip through it is left as a comment."""
    out = []
    for scanner, name in files:
        if name.isprintable() and name == name.strip():
            out.append(_BLOCK % (name, scanner))
        else:
            out.append("# %s: %a cannot be accepted: its name does not fit on one line\n"
                       % (scanner, name))
    return ACCEPTANCE_HELP + "\n" + "\n---\n".join(out)


def acceptance_problems(fields: Dict[str, str], unread: Iterable[Tuple[str, str]],
                        held: Dict[Tuple[str, str], dict], on: str,
                        max_days: int = ACCEPT_MAX_DAYS) -> List[str]:
    """Everything wrong with one block, all at once. `unread` is what the newest
    runs list and `held` what is in force: a file no run listed cannot be
    accepted ahead of time, nor one withdrawn that nobody accepted."""
    given = {k: (v or "").strip() for k, v in fields.items()}
    bad = ["%r is not a field here; the fields are %s" % (k, ", ".join(ACCEPTANCE_FIELDS))
           for k in sorted(given) if k not in ACCEPTANCE_FIELDS]
    bad += ["%s is required and is empty" % k for k in ("file", "scanner", "by", "reason")
            if not given.get(k)]
    if len(given.get("reason", "")) > NOTE_CAP:
        bad.append("reason is longer than %d characters" % NOTE_CAP)
    state = (given.get("state") or "accepted").lower()
    key = (given.get("scanner", ""), given.get("file", ""))
    if state not in ACCEPTANCE_STATES:
        return [*bad, "state %r is not one of: %s" % (state, ", ".join(ACCEPTANCE_STATES))]
    if state == "withdrawn":
        if given.get("expires"):
            bad.append("expires belongs to an acceptance, not to one being withdrawn")
        if all(key) and key not in held:
            bad.append("%s is not accepted for %s, so there is nothing to withdraw" % key[::-1])
        return bad
    if all(key) and key not in set(unread):
        bad.append("the newest runs of this target do not list %s as a file %s did not "
                   "read in full" % key[::-1])
    return bad + _date_problems(given.get("expires", ""), on, max_days)


def _date_problems(expires: str, on: str, max_days: int) -> List[str]:
    """What is wrong with an end date, as a list of one or none."""
    if not expires:
        return ["expires is required and is empty"]
    try:
        until = datetime.datetime.strptime(expires, "%Y-%m-%d").date()
    except ValueError:
        until = None
    if until is None or until.isoformat() != expires:
        return ["expires %r is not a date written YYYY-MM-DD" % expires]
    days = (until - datetime.date.fromisoformat(on)).days
    if days <= 0:
        return ["expires %s is not after today, %s" % (expires, on)]
    if days > max_days:
        return ["expires %s is more than %d days away; it is decided again at least that "
                "often" % (expires, max_days)]
    return []


def record_acceptances(evidence_root: str, target: str,
                       blocks: List[Dict[str, str]]) -> List[dict]:
    """Append one line per block and return them. The caller has checked each
    with `acceptance_problems`. Every file is hashed before the first line is
    written, so a ValueError here leaves nothing behind."""
    at = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    events = []
    for fields in blocks:
        given = {k: (fields.get(k) or "").strip() for k in ACCEPTANCE_FIELDS}
        given["state"] = given["state"].lower() or "accepted"
        digest, why = "", ""
        if given["state"] == "accepted":
            digest, why = _digest(os.path.join(target, given["file"]))
        if why:
            raise ValueError("%s: %s" % (given["file"], why))
        events.append({"v": 2, "at": at, "who": who(), "target": target,
                       "sha256": digest, **given})
    for event in events:
        append_chained(acceptances_path(evidence_root), event)
        LOG.info("acceptance: %s %s for %s by %s", event["state"], event["file"],
                 event["scanner"], event["by"])
    return events


__all__ = [
    'ACCEPTANCE_FIELDS',
    'ACCEPTANCE_HELP',
    'ACCEPTANCE_STATES',
    'acceptance_blocks',
    'acceptance_ended',
    'acceptance_problems',
    'acceptances_path',
    'current_acceptances',
    'record_acceptances',
    'unread_files',
    'verify_acceptances',
]
