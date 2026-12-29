"""Retention: what evidence is kept, what is let go, and what is said about it.

Evidence grows without bound. A run of a working repository is a megabyte or so and
the biggest parts of it are the scanner's original output and, on a target with
history, a copy of that target's whole timeline; sixty runs of one target is a
directory nobody planned. The self-audit already warns when the volume is
filling, which is a report on a problem nothing solves.

Two rules shape everything here.

**Pruned evidence must never look like evidence that never existed.** Deleting a
run's raw output and showing the same blank space a run without raw output
shows is the tool's own cardinal sin wearing a housekeeping hat. Every run this
touches gets a `pruned.json` beside its manifest saying what went and when, and
the pages read it.

**Nothing is edited, only added or removed.** Run files are written once. So the
record of a prune is a new file rather than a field appended to the manifest,
and pruning removes whole files rather than rewriting any.

The policy has two tiers, because the parts of a run are not equally valuable:

  trim  drops `raw/` and the superseded `history.json`, keeping the manifest,
        the findings, the identities and the digest. Every page still renders,
        diffs still work, the timeline still resolves. What is lost is the
        ability to re-parse the scanner's own output or check a finding against
        it. Most of the bytes, little of the meaning.
  drop  removes the run directory entirely. The run stops existing, and the
        target's history gets shorter, which is a real loss and is why it is
        the second tier and never the default. The first run to report a
        finding that a kept run still holds is trimmed instead: the finding's
        deadline is counted from it.

`history.json` is safe to trim from every run but the newest of its target: each
run writes the timeline as of itself, so the newest copy supersedes all the
others, and that is the one a page reads.
"""

import calendar
import os
import shutil
import time
from typing import Dict, List, Optional, Set, Tuple

from squawk.baselines import baseline_identity_set
from squawk.core import LOG
from squawk.decisions import load_decisions
from squawk.evidence import (
    PRUNE_RECORD,
    TRIM_PARTS,
    digest_sha256,
    list_runs,
    load_findings,
    load_identities,
    names_sha256,
    names_to_keep,
    record_prune,
    remediation_timeline,
    target_key,
    write_json,
)

# `PRUNE_RECORD` and `TRIM_PARTS` are defined in `squawk.evidence`, beside the
# digest that has to know a pruned file from a missing one, and imported here.

# Defaults chosen to be boring: a season of full evidence, a year of the record.
DEFAULT_TRIM_DAYS = 90
DEFAULT_DROP_DAYS = 365


def _size(path: str) -> int:
    if os.path.isfile(path):
        try:
            return os.path.getsize(path)
        except OSError:
            return 0
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                pass
    return total


def run_size(run_dir: str) -> Tuple[int, int]:
    """(total bytes, bytes a trim would reclaim) for one run."""
    return _size(run_dir), sum(_size(os.path.join(run_dir, p)) for p in TRIM_PARTS)


def run_age_days(man: dict, now: Optional[float] = None) -> Optional[float]:
    """Age from the run id, which is a UTC timestamp. None when it does not
    parse, and an unparseable id is never pruned: a run whose date cannot be
    read is not a run whose date is old."""
    try:
        t = time.strptime(str(man.get("run_id", ""))[:15], "%Y%m%dT%H%M%S")
    except (ValueError, TypeError):
        return None
    return ((now if now is not None else time.time()) - calendar.timegm(t)) / 86400.0


def protections(root: str) -> Dict[str, List[Tuple[str, str]]]:
    """{run_id: [(reason, what it blocks), ...]} for every run something depends on.

    What a dependency protects against differs, and treating them the same
    protects too much. Dropping a run removes its identities, so a decision
    pointing at it dangles and a baselined finding loses its evidence: those
    block `drop`. Trimming removes the scanner's own output and a superseded
    timeline. What a decision needs from that output, the name an older run's
    finding has today, is written down first (`_trim`), so they do not block
    `trim`. The newest run of a target blocks both, because it is the
    current answer for that target and its raw output is the one you would go
    back to.

    The second value is "drop" or "both"."""
    out: Dict[str, List[Tuple[str, str]]] = {}

    def add(run_id: str, why: str, blocks: str) -> None:
        out.setdefault(run_id, [])
        if (why, blocks) not in out[run_id]:
            out[run_id].append((why, blocks))

    runs = list_runs(root)
    newest: Dict[str, dict] = {}
    for man in runs:                       # list_runs is newest first
        newest.setdefault(target_key(man), man)
    for man in newest.values():
        add(man["run_id"], "newest run of its target", "both")

    # Where a target's newest run did not get an answer from a scanner, what is
    # open on it is what the last run that did get one found. Without that run
    # the findings are gone, and come back as new with a new deadline.
    answered: Set[Tuple[str, str]] = set()
    for man in runs:
        for tool in man.get("_ok_tools", set()):
            if (target_key(man), tool) not in answered:
                answered.add((target_key(man), tool))
                if newest[target_key(man)] is not man:
                    add(man["run_id"], LAST_ANSWER, "drop")

    for man in newest.values():
        for entry in remediation_timeline(root, man).values():
            if entry["status"] == "unchecked":
                add(entry["last_seen"], LAST_SEEN, "drop")

    for ev in load_decisions(root):
        rid = str(ev.get("run_id", ""))
        if rid:
            add(rid, "a triage decision was recorded against it", "drop")

    baseline = baseline_identity_set(root)
    if baseline:
        # Walk oldest first and keep the LAST run that holds each baselined
        # identity, so the newest evidence for a filed finding survives.
        holder: Dict[Tuple[str, str], str] = {}
        for man in sorted(runs, key=lambda m: m["run_id"]):
            for scanner, idents in load_identities(man["_dir"]).items():
                filed = baseline.get(scanner) or set()
                for ident in idents:
                    if ident in filed:
                        holder[(scanner, ident)] = man["run_id"]
        for rid in set(holder.values()):
            add(rid, "holds the newest evidence for a finding filed as a baseline",
                "drop")
    return out


#: Why a run past the drop age is kept: what is open is read from it.
LAST_ANSWER = "the last run in which a scanner answered for its target"
#: And: no newer run holds the finding, and nobody fixed it.
LAST_SEEN = "the last run to see a finding that is no longer checked"
#: And: a deadline is counted from it.
FIRST_REPORT = "the first run to report a finding that a later run still holds"


def _reported(man: dict) -> Set[Tuple[str, ...]]:
    """What this run reported, keyed the two ways a first-seen date is looked up:
    by target for a deadline, by target, service and scanner for the timeline."""
    target = str(man.get("target") or "")
    out: Set[Tuple[str, ...]] = set()
    for f in load_findings(man["_dir"]):
        ident = str(f.get("identity") or "")
        out |= {(target, ident), (target_key(man), str(f.get("scanner")), ident)}
    ok = man.get("_ok_tools", set())
    for tool, idents in load_identities(man["_dir"]).items():
        if tool in ok:
            out |= {(target_key(man), tool, str(i)) for i in idents}
    return out


def _first_reports(newest_first: List[dict], dropping: Set[str]) -> Set[str]:
    """The runs in `dropping` that must stay, because each was the first to
    report a finding that a run being kept still holds. A finding's deadline is
    counted from its first run, so without that run an overdue finding would
    get a new deadline."""
    reported = {m["run_id"]: _reported(m) for m in newest_first}
    first: Dict[Tuple[str, ...], str] = {}
    for man in newest_first:               # the oldest run is the last to write
        first.update(dict.fromkeys(reported[man["run_id"]], man["run_id"]))
    stay: Set[str] = set()
    for man in newest_first:
        rid = man["run_id"]
        if rid not in dropping or rid in stay:
            stay |= {first[key] for key in reported[rid]}
    return stay & dropping


def plan_prune(root: str, trim_days: int = DEFAULT_TRIM_DAYS,
               drop_days: int = DEFAULT_DROP_DAYS,
               now: Optional[float] = None) -> dict:
    """What a prune would do, without doing any of it. The dry run is the
    default everywhere because deleting evidence is the one irreversible thing
    this tool does."""
    runs = list_runs(root)
    runs.sort(key=lambda m: m["run_id"], reverse=True)
    guarded = protections(root)
    ages = {m["run_id"]: run_age_days(m, now) for m in runs}
    dropping = {rid for rid, age in ages.items()
                if age is not None and age >= drop_days and not guarded.get(rid)}
    for rid in _first_reports(runs, dropping) if dropping else ():
        guarded[rid] = [(FIRST_REPORT, "drop")]
    trim, drop, keep = [], [], []
    for man in runs:
        rid = man["run_id"]
        run_dir = man["_dir"]
        age = ages[rid]
        total, reclaim = run_size(run_dir)
        reasons = guarded.get(rid, [])
        row = {"run_id": rid, "dir": run_dir, "target": man.get("target", ""),
               "service": man.get("service", ""), "age_days": age,
               "bytes": total, "reclaim": reclaim,
               "already_pruned": os.path.exists(os.path.join(run_dir, PRUNE_RECORD)),
               "why": [w for w, _b in reasons]}
        no_trim = any(b == "both" for _w, b in reasons)
        if age is None:
            row["why"] = [*row["why"], "its run id does not parse as a date"]
            keep.append(row)
        elif age >= drop_days and not reasons:
            drop.append(row)
        elif age >= trim_days and reclaim > 0 and not no_trim:
            # An old run something still points at is trimmed rather than
            # removed: the identities a decision or a baseline depends on live
            # in identities.json, which trimming keeps.
            trim.append(row)
        else:
            keep.append(row)
    return {"root": root, "trim_days": trim_days, "drop_days": drop_days,
            "trim": trim, "drop": drop, "keep": keep,
            "reclaim": sum(r["reclaim"] for r in trim) + sum(r["bytes"] for r in drop),
            "total": sum(r["bytes"] for r in trim + drop + keep)}


def _trim(root: str, row: dict, stamp: str, by: str, days: int
          ) -> Tuple[List[str], List[Tuple[str, OSError]]]:
    """Trim one run: (what went, [(what could not be done, why)]). Nothing goes before two
    records are on disk.

    `pruned.json` in the run says what the run's findings are called today, where only the
    removed reports can tell (`names_to_keep`). The chained retention file at the root says
    which parts go and the hash of those names. `verify` reads that one to tell a pruned
    file from a missing one, because a record inside the run is exactly the file a forger
    would write. If a removal then fails, it names parts that are still there, which verify
    checks as normal files. An over-claim costs nothing; the reverse would."""
    present = [p for p in TRIM_PARTS if os.path.exists(os.path.join(row["dir"], p))]
    if not present:
        return [], []
    names = names_to_keep(row["dir"])
    # A separate file, not a field added to the manifest: run files are written once, and
    # the record of a prune is an addition, not an edit.
    record = {"schema": 1, "at": stamp, "by": by, "removed": [], "names": names,
              "reason": "retention: older than %d days" % days}
    path = os.path.join(row["dir"], PRUNE_RECORD)
    doing = PRUNE_RECORD
    removed: List[str] = []
    errors: List[Tuple[str, OSError]] = []
    try:
        if names:
            write_json(path, record)
        doing = "retention record"
        if root:
            record_prune(root, "trim", row["run_id"], row.get("target", ""),
                         parts=present, by=by, names=names_sha256(names))
    except OSError as exc:
        return [], [(doing, exc)]
    for part in present:
        there = os.path.join(row["dir"], part)
        try:
            shutil.rmtree(there) if os.path.isdir(there) else os.remove(there)
            removed.append(part)
        except OSError as exc:
            errors.append((part, exc))
    if removed:
        try:
            write_json(path, {**record, "removed": removed})
        except OSError as exc:
            errors.append((PRUNE_RECORD, exc))
    return removed, errors


def apply_prune(plan: dict, by: str = "") -> dict:
    """Carry out a plan. Returns what actually happened, which is not assumed to
    match what was planned: a directory can vanish between the two."""
    trimmed: List[dict] = []
    dropped: List[dict] = []
    failed: List[Dict[str, str]] = []
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    root = plan.get("root") or ""
    for row in plan.get("trim", []):
        removed, errors = _trim(root, row, stamp, by, plan.get("trim_days", 0))
        failed.extend({"run_id": row["run_id"], "part": part, "error": str(exc)}
                      for part, exc in errors)
        if removed:
            LOG.info("PRUNE trim run=%s removed=%s bytes=%d",
                     row["run_id"], ",".join(removed), row["reclaim"])
            trimmed.append({**row, "removed": removed})
    for row in plan.get("drop", []):
        # The record is written BEFORE the directory goes, and carries the
        # run's digest hash. Removing a run is allowed; removing it without a
        # trace is what the chain refuses, so the next run's link still
        # resolves and `verify` lists the removal by name and date.
        sha = digest_sha256(row["dir"])
        try:
            if root:
                record_prune(root, "drop", row["run_id"], row.get("target", ""),
                             digest_sha256=sha, by=by)
        except OSError as exc:
            failed.append({"run_id": row["run_id"], "part": "tombstone",
                           "error": str(exc)})
            continue
        try:
            shutil.rmtree(row["dir"])
            LOG.info("PRUNE drop run=%s bytes=%d", row["run_id"], row["bytes"])
            dropped.append(row)
        except OSError as exc:
            failed.append({"run_id": row["run_id"], "part": "run", "error": str(exc)})
    return {"trimmed": trimmed, "dropped": dropped, "failed": failed,
            "reclaimed": (sum(r["reclaim"] for r in trimmed)
                          + sum(r["bytes"] for r in dropped))}


def prune_record(run_dir: str) -> Optional[dict]:
    """What was pruned from this run, or None. A page that shows a run reads
    this so a trimmed run says so rather than showing the blank a run with no
    raw output would show."""
    import json
    try:
        with open(os.path.join(run_dir, PRUNE_RECORD), encoding="utf-8") as fh:
            rec = json.load(fh)
    except (OSError, ValueError):
        return None
    return rec if isinstance(rec, dict) and rec.get("removed") else None


def human_bytes(n: int) -> str:
    step = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if step < 1024 or unit == "TiB":
            return "%.0f %s" % (step, unit) if unit == "B" else "%.1f %s" % (step, unit)
        step /= 1024.0
    return "%d B" % n


__all__ = [
    'DEFAULT_DROP_DAYS',
    'DEFAULT_TRIM_DAYS',
    'FIRST_REPORT',
    'LAST_ANSWER',
    'LAST_SEEN',
    'apply_prune',
    'human_bytes',
    'plan_prune',
    'protections',
    'prune_record',
    'run_age_days',
    'run_size',
]
