"""A scan that looks for less than the ones before it.

What such a scan does not report was not fixed. Each open finding it left out stays in the
run, marked as not seen this time, with the setting that changed.

Some changes are meant. A person can accept one, with a reason and the role that decided.
From the next run on, what the scan no longer looks for leaves the open list as "no longer
checked". It is never counted as fixed, and it opens again when a scan reports it.

An acceptance covers one stage of one target with exactly these settings. Change them again
and it no longer applies. It is kept like the acceptance of a file: one chained line per
change in `<evidence_root>/accepted/settings.jsonl`, and the last line for a stage and its
settings is the one in force. When the chain does not hold, none of them applies."""

import hashlib
import json
import os
import time
from typing import Dict, Iterable, List, NamedTuple, Optional, Set, Tuple

from squawk.core import (
    LOG,
    Finding,
    RunContext,
    append_chained,
    contaminated_dirs,
    is_contaminated,
    walk_chain,
    writable,
)
from squawk.decisions import NOTE_CAP, who
from squawk.evidence import (
    SETTINGS_ACCEPTED,
    load_verify,
    not_answered,
    sightings,
)
from squawk.first_bytes import leaves_out
from squawk.replays import carried, open_before
from squawk.settings import Held, Settings, change_in, narrowed, run_settings
from squawk.unread import HeldBack, is_configuration, places_of

#: In a stage's record: files of a kind its scanner lists only at times, and did not.
PERHAPS_UNREAD = "perhaps_unread"

SETTINGS_STATES = ("accepted", "withdrawn")


def accepted_settings_path(evidence_root: str) -> str:
    """Where the accepted settings live in an evidence root."""
    return os.path.join(evidence_root, "accepted", "settings.jsonl")


def settings_digest(held: Settings) -> str:
    """One hash over a stage's settings. Files that were not hashed are left out of it, so
    that what was accepted before they were still holds."""
    said = {k: v for k, v in held._asdict().items() if k != "given" or v}
    return hashlib.sha256(json.dumps(said, sort_keys=True).encode("utf-8")).hexdigest()


def _is_line(ev: object) -> bool:
    return (isinstance(ev, dict) and ev.get("state") in SETTINGS_STATES
            and all(isinstance(ev.get(k), str) and ev[k]
                    for k in ("target", "stage", "settings", "by", "reason")))


def verify_accepted_settings(evidence_root: str, since_head: str = "") -> dict:
    """Walk the chain and name the first line that does not hold."""
    out = walk_chain(accepted_settings_path(evidence_root), since_head,
                     min_version=2, what="accepted setting")
    if not out["present"]:
        out["detail"] = "no change of settings accepted" if not since_head else \
            "the accepted settings verified earlier are gone"
    elif out["state"] == "ok":
        bad = [i + 1 for i, ev in enumerate(out["events"]) if not _is_line(ev)]
        if bad:
            out.update(state="broken", broken_at=bad[0],
                       detail="line %d is chained but accepts no settings" % bad[0])
    if out["state"] != "ok":
        out["events"] = []
    return out


def accepted_settings(evidence_root: str, target: str,
                      problems: Optional[List[str]] = None) -> Dict[Tuple[str, str], dict]:
    """{(stage, hash of its settings): the line in force} for one target. Empty, with the
    reason in `problems`, when the record does not verify."""
    last = (load_verify(evidence_root) or {}).get("settings") or {}
    walk = verify_accepted_settings(evidence_root, str(last.get("head", "")))
    if walk["state"] != "ok":
        LOG.warning("accepted settings: none applies: %s", walk["detail"])
        if problems is not None:
            problems.append(str(walk["detail"]))
    latest = {(ev["stage"], ev["settings"]): ev for ev in walk["events"]
              if ev["target"] == target}
    return {k: ev for k, ev in latest.items() if ev["state"] == "accepted"}


class LeftOut(NamedTuple):
    """What became of the open findings this scan did not look for."""
    kept: List[Finding]
    not_seen: Dict[str, str]
    seen_with: Dict[str, Held]


def acceptance_of(ctx: RunContext, stage: str, held: Settings) -> Optional[dict]:
    """The line that accepts these settings for this stage of the run's target."""
    ev = accepted_settings(ctx.evidence_root, writable(ctx.target)).get(
        (stage, settings_digest(held)))
    return {k: ev[k] for k in ("by", "reason", "at", "who")} if ev else None


def _out_of_sight(finding: dict, rows: List[dict], ctx: RunContext) -> str:
    """Why this run would not have held an open finding whatever its settings, or ""."""
    places = [p for p in places_of(finding) if p]
    tool = str(finding.get("scanner"))
    for place in places:
        if is_contaminated(place) and ((tool, str(finding.get("identity"))) in ctx.dropped
                                       or os.path.lexists(os.path.join(ctx.base, place))):
            return ("no finding is kept in %s, which git no longer tracks"
                    % contaminated_dirs(place)[0])
        if leaves_out(tool, os.path.join(ctx.base, place)) and not any(
                r["tool"] == tool and "--log-opts" in (r["ran"] or {}).get("command", ())
                for r in rows):
            return "%s now starts like a file %s does not read" % (place, tool)
    if is_configuration(finding):
        for row in rows:
            unsaid = (row["ran"] or {}).get(PERHAPS_UNREAD) or []
            if row["tool"] == tool and set(places) & {*unsaid, *(     # as some checks have it
                    os.path.join(ctx.base, u).lstrip(os.sep) for u in unsaid)}:
                return "%s did not say whether it read %s" % (tool, places[0])
    return ""


def left_out(tool: str, found: Iterable[Finding], rows: List[dict],
             unread: HeldBack, ctx: RunContext) -> LeftOut:
    """The open findings of `tool` that this run's scans do not hold and would not have
    reported, or could not have (`_out_of_sight`). `rows` are the run's stages so far. A
    finding in a file the scanner did not read in full is left to that rule."""
    out = LeftOut([], {}, {})
    me = {"run_id": os.path.basename(os.path.abspath(ctx.run_dir)), "service": ctx.service,
          "scope": ctx.scope, "target": ctx.target}
    now = {"_settings": run_settings({"ledger": rows}), "_accepted": frozenset(
        "%s %s" % (r["tool"], r["mode"]) for r in rows if (r["ran"] or {}).get(SETTINGS_ACCEPTED))}
    seen = sightings(ctx.evidence_root, me)
    here = {f.identity for f in found}
    before = open_before(ctx.evidence_root, me, tool)
    for ident in sorted(set(before) - here):
        was = seen.get((tool, ident), [])
        why, accepted = not_answered(was, now, tool, ident)
        if not why or accepted:
            why = _out_of_sight(before[ident].finding, rows, ctx)
        if not why or unread.holds(before[ident].finding):
            continue
        out.kept.append(carried(before[ident], why))
        out.not_seen[ident] = why
        if was:
            out.seen_with[ident] = was[0]
    return out


class Change(NamedTuple):
    """A change of settings that keeps findings open, for a person to accept."""
    stage: str
    settings: str           # their hash
    words: str
    findings: int


def changes_waiting(runs: Iterable[dict], target: str) -> List[Change]:
    """The changes of settings that keep findings open in the newest runs of `target`, one
    per service. `runs` comes newest first."""
    kinds: Set[Tuple[object, object]] = set()
    open_by: Dict[Tuple[str, str], Set[Tuple[str, str]]] = {}
    words: Dict[Tuple[str, str], str] = {}
    for man in runs:
        kind = (man.get("service"), man.get("scope"))
        if man.get("target") != target or kind in kinds:
            continue
        kinds.add(kind)
        for (tool, ident), was in man["_seen_with"].items():
            now = man["_settings"].get(tool, {})
            for stage in narrowed(was, now, ident):
                key = (stage, settings_digest(now[stage]))
                open_by.setdefault(key, set()).add((tool, ident))
                words[key] = ", ".join(change_in(was[stage], now[stage]))
    return [Change(stage, digest, words[(stage, digest)], len(found))
            for (stage, digest), found in sorted(open_by.items())]


def record_accepted_settings(evidence_root: str, target: str, stages: Iterable[Tuple[str, str]],
                             state: str, by: str, reason: str) -> List[dict]:
    """Append one line for each (stage, hash of its settings) and return them."""
    given = (state, by.strip(), reason.strip())
    if state not in SETTINGS_STATES or not all(given):
        raise ValueError("a role and a reason are needed")
    if len(given[2]) > NOTE_CAP:
        raise ValueError("reason is longer than %d characters" % NOTE_CAP)
    at = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    events = [{"v": 2, "at": at, "who": who(), "target": target, "stage": stage,
               "settings": digest, "state": given[0], "by": given[1], "reason": given[2]}
              for stage, digest in stages]
    for event in events:
        append_chained(accepted_settings_path(evidence_root), event)
        LOG.info("settings %s: %s by %s", event["state"], event["stage"], event["by"])
    return events


__all__ = [
    'PERHAPS_UNREAD',
    'SETTINGS_STATES',
    'Change',
    'LeftOut',
    'acceptance_of',
    'accepted_settings',
    'accepted_settings_path',
    'changes_waiting',
    'left_out',
    'record_accepted_settings',
    'settings_digest',
    'verify_accepted_settings',
]
