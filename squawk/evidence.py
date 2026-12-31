"""Reading runs back from the evidence root: manifests, findings, identities, history."""

import contextlib
import functools
import json
import os
import tempfile
import time
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    Iterable,
    List,
    NamedTuple,
    Optional,
    Set,
    Tuple,
    Union,
)

from squawk.core import (
    FEEDS_DIRNAME,
    INSTALL_DIRNAME,
    LOG,
    append_chained,
    as_text,
    line_sha256,
    sha256_file,
    walk_chain,
)
from squawk.identities import LINE_NAMED, RENAMED_AT, RENAMED_SCANNERS, findings_today
from squawk.scanners import EVIDENCE_WITHHELD, VALUE_TAG, names_in
from squawk.settings import (
    Held,
    Settings,
    cannot_compare,
    narrowed,
    run_settings,
    why_narrowed,
)
from squawk.unread import HeldBack

# --------------------------------------------------------------------------- #
# Evidence reading — the run directory is the source of truth. Nothing here
# re-runs a scanner; it reads what a run left behind.
# --------------------------------------------------------------------------- #


def schema_problem(doc: dict, name: str) -> str:
    """Why `doc` is in a format this Squawk cannot read, or "".

    Every manifest and digest records `schema_version`, and nothing read it
    (found 2026-12-20): a run written by a later Squawk in a changed format
    was listed and verified as if it were this one's. A newer version, or one
    that is not a whole number, is refused with the reason; a document with no
    version is from before the field and is read as version 1."""
    version = doc.get("schema_version", 1)
    if isinstance(version, bool) or not isinstance(version, int):
        return "%s has schema_version %r, not a whole number" % (name, version)
    if version > SCHEMA_VERSION:
        return ("%s is schema %d, newer than this Squawk reads (%d); read it "
                "with the Squawk that wrote it" % (name, version, SCHEMA_VERSION))
    return ""


def _read_manifest(man_path: str) -> Tuple[Optional[dict], str]:
    """A run's manifest, or None and why it could not be read."""
    try:
        with open(man_path, encoding="utf-8") as fh:
            man = json.load(fh)
    except OSError as exc:
        return None, "cannot open manifest.json: %s" % (exc.strerror or exc)
    except ValueError as exc:
        return None, "manifest.json is not valid JSON: %s" % exc
    if not isinstance(man, dict):
        return None, "manifest.json holds a %s, not an object" % type(man).__name__
    why = schema_problem(man, "manifest.json")
    return (None, why) if why else (man, "")


def _manifest_paths(evidence_root: str) -> List[Tuple[str, str]]:
    """(name, manifest path) for each directory that holds a manifest.json."""
    if not os.path.isdir(evidence_root):
        return []
    out = []
    for name in os.listdir(evidence_root):
        man_path = os.path.join(evidence_root, name, "manifest.json")
        if os.path.isfile(man_path):
            out.append((name, man_path))
    return out


def tools_all_ok(stages: Iterable[Tuple[str, str]]) -> Set[str]:
    """The tools whose every stage ended `ok`, from (tool, status) pairs. A
    service can run one tool twice. When one of the two fails, what it would
    have found is missing, and counting the tool as `ok` on the strength of the
    other read those findings as fixed.

    `correlation` joins what the others found, so it is whole only when they all
    are: a combination that fired before, over a secret in a file gitleaks could
    not read this time, was not fixed."""
    ran, failed = set(), set()
    for tool, status in stages:
        ran.add(tool)
        if status != "ok":
            failed.add(tool)
    return ran - failed - ({"correlation"} if failed else set())


def tools_and_unread(rows: Iterable[Tuple[str, str, Optional[dict]]]
                     ) -> Tuple[Set[str], Dict[str, HeldBack]]:
    """The tools whose findings can be compared, and what each of those did not read
    in full, from (tool, status, ran) rows. A tool that read the rest is one of
    them, and so is one that says which kinds of file it did not read. Without that,
    one Helm template semgrep cannot parse kept every finding it has from ever
    reading as fixed."""
    stages: List[Tuple[str, str]] = []
    unread: Dict[str, HeldBack] = {}
    for tool, status, ran in rows:
        ran = ran or {}
        kinds = ran.get("kinds_unread") or []
        partly = status == "gap" and bool(ran.get("rest_read") or kinds)
        if partly:
            files, held = unread.get(tool, HeldBack())
            unread[tool] = HeldBack(files.union(ran.get("unparsed") or []), held.union(kinds))
        stages.append((tool, "ok" if partly else status))
    ok = tools_all_ok(stages)
    if unread:
        ok.discard("correlation")
    return ok, {t: held for t, held in unread.items() if t in ok}


#: The scanners that send new requests on every run, so that a finding missing from one
#: is not fixed until its own request was sent again and passed (`replays`).
REPLAYED_SCANNERS = frozenset({"schemathesis"})
#: Squawk's own probes that log in. Each says which findings it could have made
#: again (`replays.keep_unjudged`).
JUDGING_PROBES = frozenset({"authz", "webauth"})
#: Scanners that list a sample. A finding one of them does not list is not fixed until its
#: page was asked for again (`asked`).
ASKING_SCANNERS = frozenset({"zap"})
#: These say for each missing finding whether it was fixed, whatever they were run with.
DECIDE_ALONE = REPLAYED_SCANNERS | JUDGING_PROBES


def _tested_again(rows: Iterable[dict]) -> Tuple[FrozenSet[str], Dict[str, Dict[str, str]]]:
    """From a run's ledger: the scanners in it whose missing findings were not tested
    again, and {scanner: {identity: why}} for the findings it holds that it did not see.
    Untested are, in runs from before 0.21.0, ZAP, and in runs from before 0.19.0, the API
    scanner, the probes that log in, and one that obeyed a file in the target and was not
    asked again without it (`second_look`)."""
    untested: Set[str] = set()
    not_seen: Dict[str, Dict[str, str]] = {}
    for row in rows:
        ran = row.get("ran") or {}
        if row["tool"] in REPLAYED_SCANNERS:
            tested = ran.get("replays")
        elif row["tool"] in JUDGING_PROBES:
            tested = ran.get("judged")
        elif row["tool"] in ASKING_SCANNERS:
            tested = ran.get("asked_again")
        else:
            tested = ran.get("second_look", None if ran.get("tree_config") else {})
        if not isinstance(tested, dict):
            untested.add(row["tool"])
        for said in (tested, ran.get(OTHER_SETTINGS)):
            if isinstance(said, dict) and said.get("not_seen"):
                not_seen.setdefault(row["tool"], {}).update(said["not_seen"])
    return frozenset(untested), not_seen


#: In a row of the ledger: the open findings a scan with other settings did not report,
#: why, and the settings each was seen with.
OTHER_SETTINGS = "other_settings"
#: In a row: who accepted that this scan looks for less than one before it did.
SETTINGS_ACCEPTED = "settings_accepted"


def _seen_with(rows: Iterable[dict]) -> Dict[Tuple[str, str], Held]:
    """{(scanner, identity): the settings it was last seen with}, for the findings a run
    holds and did not see. Without it, a finding whose own run was pruned could be closed
    by any scan."""
    out: Dict[Tuple[str, str], Held] = {}
    for row in rows:
        said = (row.get("ran") or {}).get(OTHER_SETTINGS) or {}
        for ident, held in (said.get("seen_with") or {}).items():
            out[(row["tool"], ident)] = {
                name: Settings(tuple(s["args"]), s["limits"], s["files"], tuple(s["own"]),
                               tuple((k, v) for k, v in s.get("given") or ()))
                for name, s in held.items()}
    return out


def not_answered(was: Iterable[Held], run: dict, tool: str, ident: str) -> Tuple[str, bool]:
    """Why `run`, which does not hold a finding, says nothing about it: every scan that saw
    it had settings this one does not match. With whether a person accepted the change.
    `was` comes newest first. ("", False) when the run would have reported it."""
    if tool in DECIDE_ALONE:
        return "", False
    now = run.get("_settings", {}).get(tool, {})
    first: Optional[Tuple[str, bool]] = None
    for held in was:
        if first is not None and cannot_compare(held, now):
            continue
        stages = narrowed(held, now, ident)
        if not stages:
            return "", False
        if first is None:
            first = (why_narrowed(held, now, ident),
                     all(s in run["_accepted"] for s in stages))
    return first or ("", False)


def _by_name(run_dir: str) -> Dict[Tuple[str, str], dict]:
    """{(scanner, identity): finding} for what a run found."""
    return {(f.get("scanner", ""), f.get("identity", "")): f for f in load_findings(run_dir)}


#: The two files that hold what a run found, and the shape of each.
_FOUND_FILES = (("identities.json", dict, "an object"), ("findings.json", list, "a list"))


@functools.lru_cache(maxsize=8192)
def _json_problem(path: str, _mtime_ns: int, _size: int, shape: type, words: str) -> str:
    """Why this file does not hold the JSON it should, or "". Kept by time and
    size, since a sealed run does not change and every page asks."""
    try:
        with open(path, encoding="utf-8") as fh:
            held = json.load(fh)
    except OSError as exc:
        return "cannot be opened: %s" % (exc.strerror or exc)
    except ValueError as exc:
        return "is not valid JSON: %s" % exc
    return "" if isinstance(held, shape) else "does not hold %s" % words


def _found_problem(run_dir: str) -> str:
    """Why what this run found cannot be read, or "". Read as empty, a cut-off
    findings.json was "a clean result", and every finding in the run before it
    was listed as fixed."""
    for name, shape, words in _FOUND_FILES:
        path = os.path.join(run_dir, name)
        try:
            info = os.stat(path)
        except OSError as exc:
            return "%s cannot be opened: %s" % (name, exc.strerror or exc)
        why = _json_problem(path, info.st_mtime_ns, info.st_size, shape, words)
        if why:
            return "%s %s" % (name, why)
    return ""


def _read_run(man_path: str) -> Tuple[Optional[dict], str]:
    """A run's manifest, or None and why the run cannot be read: its manifest,
    or the files that hold what it found."""
    man, why = _read_manifest(man_path)
    why = why or _found_problem(os.path.dirname(man_path))
    return (None, why) if why else (man, "")


def list_runs(evidence_root: str) -> List[dict]:
    """Every readable run's manifest, newest first. A run that is on disk but
    cannot be read is not here: `unreadable_runs` names it, so the pages can say
    so instead of showing fewer runs and no reason.

    A run that never finished has no tool that ended `ok`, whatever its ledger
    says: with a full disk it kept the ledger and lost the findings, and they
    all read as fixed, then as back in the run after."""
    runs: List[dict] = []
    for _name, man_path in _manifest_paths(evidence_root):
        man, _why = _read_run(man_path)
        if man is None:
            continue
        man["_dir"] = os.path.dirname(man_path)
        man["_ok_tools"], man["_unread"] = tools_and_unread(
            (row["tool"], row.get("status", ""), row.get("ran"))
            for row in ([] if man.get("aborted") else man.get("ledger", [])))
        man["_untested"], man["_not_seen"] = _tested_again(man.get("ledger", []))
        man["_settings"] = run_settings(man)
        man["_seen_with"] = _seen_with(man.get("ledger", []))
        man["_accepted"] = frozenset(
            "%s %s" % (row.get("tool"), row.get("mode")) for row in man.get("ledger", [])
            if (row.get("ran") or {}).get(SETTINGS_ACCEPTED))
        runs.append(man)
    runs.sort(key=lambda m: m.get("run_id", ""), reverse=True)
    return runs


def unreadable_runs(evidence_root: str) -> List[Tuple[str, str]]:
    """(run directory name, why) for each run whose manifest.json is on disk
    but which cannot be read: that file, or the ones that hold what it found.
    `count_runs` counts these and `list_runs` cannot show them; a page that
    lists runs names them."""
    out = []
    for name, man_path in _manifest_paths(evidence_root):
        man, why = _read_run(man_path)
        if man is None:
            out.append((name, why))
    return sorted(out)


def count_runs(evidence_root: str) -> int:
    """How many runs are on disk, by looking rather than by reading.

    The top bar shows this on every page, and the job page reloads every few
    seconds while a scan runs, so `len(list_runs(...))` meant parsing every
    manifest in the store several times a minute — dozens of JSON documents,
    for one number."""
    if not os.path.isdir(evidence_root):
        return 0
    n = 0
    for name in os.listdir(evidence_root):
        if os.path.isfile(os.path.join(evidence_root, name, "manifest.json")):
            n += 1
    return n


def _recorded(run_dir: str, name: str, empty: Any) -> Any:
    """What a run's own file says, or `empty` when it cannot be read."""
    try:
        with open(os.path.join(run_dir, name), encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return empty


def _schema_of(run_dir: str) -> int:
    """The schema a run was written with, which says how it names things. A run whose
    manifest cannot be read is taken as it stands."""
    man = _recorded(run_dir, MANIFEST_FILE, None)
    version = man.get("schema_version", 1) if isinstance(man, dict) else NAMES_SCHEMA
    return version if isinstance(version, int) else NAMES_SCHEMA


class _Place(NamedTuple):
    """Where a finding was: all that a name with a line number in it says."""
    tool: str
    rule: str
    path: str
    line: str


def _named_by_line(f: dict) -> Optional[_Place]:
    """What the name of an older run's finding says, if it holds a line number, or is a
    trivy misconfiguration's, which had no more than the rule and the file."""
    tool, ident, path = (str(f.get(k) or "") for k in ("scanner", "identity", "path"))
    head, _, line = ident.rpartition(":")
    rule = str((f.get("detail") or {}).get("rule") or "")
    if tool == "trivy" and rule and ident == "%s:%s" % (rule, path):
        return _Place(tool, rule, path, "")
    if tool not in LINE_NAMED or not line.isdigit():
        return None
    if tool == "gitleaks":                  # in git the commit comes first
        return _Place(tool, head[len(path) + 1:], path, line) if head.startswith(path + ":") \
            else None
    if tool == "trivy" and not str(f.get("title") or "").startswith("secret: "):
        return None
    return _Place(tool, head[:-len(path) - 1], path, line)


def _in_reports(run_dir: str, tool: str, found: List[dict]) -> Dict[str, List[str]]:
    """{a name with a line number: what its findings are named today}, from the reports an
    older run kept. "" where the run did not keep the text."""
    man = _recorded(run_dir, MANIFEST_FILE, {})
    kept = {(str(f.get("path")), str((f.get("detail") or {}).get("line"))):
            str((f.get("detail") or {}).get("evidence") or "") for f in found
            if (f.get("detail") or {}).get("evidence") != EVIDENCE_WITHHELD}

    def read(rel: str, first: int, last: int) -> Optional[str]:
        """The one line the finding kept, which is cut at 400 characters."""
        text = kept.get((rel, str(first)), "") if tool == "semgrep" and first == last else ""
        return text if 0 < len(text) < 400 else None
    out: Dict[str, List[str]] = {}
    for row in man.get("ledger") or []:
        ran = row.get("ran") or {}
        for name in (row.get("evidence"), (ran.get("second_look") or {}).get("evidence")):
            if row.get("tool") != tool or not name:
                continue
            try:
                with open(os.path.join(run_dir, str(name)), encoding="utf-8") as fh:
                    raw = fh.read()
            except (OSError, ValueError):
                continue
            for place, ident in names_in(tool, raw, str(man.get("target") or ""), read):
                names = out.setdefault(place.old, [])
                if ident not in names:
                    names.append(ident)
    return out


class _LineNames(NamedTuple):
    """The names with a line number in an older run: what each is today, and the places of
    those the run did not keep the text of."""
    today: Dict[Tuple[str, str], List[str]]
    unknown: Dict[Tuple[str, str], _Place]


@functools.lru_cache(maxsize=4096)
def _line_names(run_dir: str, _written: int) -> _LineNames:
    """Kept, since a sealed run does not change and reading its reports takes time."""
    out = _LineNames({}, {})
    if _schema_of(run_dir) >= RENAMED_AT["bandit"]:
        return out
    placed = [(f, p) for f in _recorded(run_dir, "findings.json", [])
              for p in [_named_by_line(f)] if p is not None]
    kept = {(tool, ident): today for tool, ident, today in _kept_names(run_dir)}
    for tool in sorted({p.tool for _f, p in placed}):
        names = _in_reports(run_dir, tool, [f for f, p in placed if p.tool == tool])
        for f, place in placed:
            ident = str(f["identity"])
            if place.tool != tool:
                continue
            if names.get(ident) and all(names[ident]):
                out.today[(tool, ident)] = names[ident]
            elif (tool, ident) in kept:
                out.today[(tool, ident)] = kept[(tool, ident)]
            else:
                out.unknown[(tool, ident)] = place
    return out


def _line_names_of(run_dir: str) -> _LineNames:
    return _line_names(run_dir, _written(run_dir))


def _kept_names(run_dir: str) -> List[Tuple[str, str, List[str]]]:
    """The names a trim wrote down (`names_to_keep`), for a run whose reports are gone."""
    try:
        return [(str(tool), str(ident), [str(n) for n in today]) for tool, ident, today
                in _recorded(run_dir, PRUNE_RECORD, {}).get("names") or []]
    except (AttributeError, TypeError, ValueError):     # nothing Squawk wrote
        return []


def names_to_keep(run_dir: str) -> List[Tuple[str, str, List[str]]]:
    """(scanner, identity as recorded, the identities it has today) for what an older run
    can only say through its reports. A trim removes those, so it writes this down first.
    Without it, a decision on the finding would end and its first day would be lost."""
    return [(tool, ident, today) for (tool, ident), today
            in sorted(_line_names_of(run_dir).today.items())]


def names_sha256(names: List[Tuple[str, str, List[str]]]) -> str:
    """What the retention record holds of `names_to_keep`, or "" for none."""
    return line_sha256(json.dumps(names)) if names else ""


def _written(run_dir: str) -> int:
    try:
        return os.stat(os.path.join(run_dir, MANIFEST_FILE)).st_mtime_ns
    except OSError:
        return 0


def _places_in(run_dir: str) -> Dict[_Place, str]:
    """{where a finding was: its identity} for one run."""
    out: Dict[_Place, str] = {}
    old, older = _line_names_of(run_dir), _schema_of(run_dir) < NAMES_SCHEMA
    for f in _recorded(run_dir, "findings.json", []):
        name, detail = (str(f.get("scanner")), str(f.get("identity"))), f.get("detail") or {}
        if name[0] not in LINE_NAMED:
            continue
        place = (_named_by_line(f) if older else None) or _Place(
            name[0], str(detail.get("rule")), str(f.get("path")), str(detail.get("line")))
        today = old.today.get(name, [name[1]])[0]
        out.setdefault(place, today)
        if name[0] == "trivy":              # an older name of a misconfiguration had no line
            out.setdefault(place._replace(line=""), today)
    return out


@functools.lru_cache(maxsize=8)
def _matched(runs: Tuple[Tuple[str, int], ...]) -> Dict[str, Dict[Tuple[str, str], str]]:
    """{run directory: {(scanner, a name with a line number): its name today}} for what no
    run kept the text of, when the next run of the target has the same rule on the same
    line. That is what the old name could tell, and no more."""
    out: Dict[str, Dict[Tuple[str, str], str]] = {}
    later: Dict[str, Dict[str, Dict[_Place, str]]] = {}
    for run_dir, _at in sorted(runs, reverse=True):
        unknown = _line_names_of(run_dir).unknown
        man = _recorded(run_dir, MANIFEST_FILE, {})
        ahead = later.setdefault(target_key(man), {})
        out[run_dir] = {name: ahead[name[0]][place] for name, place in unknown.items()
                        if place in ahead.get(name[0], {})}
        here = _places_in(run_dir)
        here.update((place, out[run_dir][name]) for name, place in unknown.items()
                    if name in out[run_dir])
        for tool in tools_and_unread((r["tool"], r.get("status", ""), r.get("ran"))
                                     for r in man.get("ledger") or [])[0] & LINE_NAMED:
            ahead[tool] = {p: i for p, i in here.items() if p.tool == tool}
    return out


def _matched_in(run_dir: str) -> Dict[Tuple[str, str], str]:
    """`_matched` for one run."""
    if not _line_names_of(run_dir).unknown:
        return {}
    root = os.path.dirname(os.path.abspath(run_dir))
    key = tuple((os.path.join(root, name), _written(os.path.join(root, name)))
                for name, _path in sorted(_manifest_paths(root)))
    return _matched(key).get(os.path.abspath(run_dir), {})


def names_today(run_dir: str) -> Dict[Tuple[str, str], List[str]]:
    """{(scanner, identity as recorded): the identities it has today} for what an older
    run found under a name that has changed. Empty for a run that needs none. A decision
    is read through this, so a name whose text nobody kept is not here."""
    schema = _schema_of(run_dir)
    out: Dict[Tuple[str, str], List[str]] = dict(_line_names_of(run_dir).today)
    for f in _recorded(run_dir, "findings.json", []):
        if schema >= 2 or RENAMED_AT.get(str(f.get("scanner"))) != 2:
            continue
        names = out.setdefault((str(f.get("scanner")), str(f.get("identity"))), [])
        names.extend(str(n.get("identity")) for n in findings_today(f)
                     if n.get("identity") not in names)
    return out


_KEY_BYTES = 32


def value_key(root: str) -> bytes:
    """The secret this evidence folder marks a credential's value with (`scanners.VALUE_TAG`),
    made on first use. Without the file every value reads as changed, and each decision on a
    credential is asked for again."""
    path = os.path.join(root, "decisions", "value.key")
    with contextlib.suppress(FileNotFoundError), open(path, "rb") as fh:
        held = fh.read()
        if len(held) == _KEY_BYTES:
            return held
        os.unlink(path)                     # a machine that stopped left part of one
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd, part = tempfile.mkstemp(prefix="value.key.", dir=os.path.dirname(path))     # 0600
    with os.fdopen(fd, "wb") as out:
        out.write(os.urandom(_KEY_BYTES))
        out.flush()
        os.fsync(out.fileno())
    try:
        os.link(part, path)
        os.unlink(part)
    except FileExistsError:                 # another run was first, and its key is used
        os.unlink(part)
    except OSError:                         # a file system with no hard links
        os.replace(part, path)
    with open(path, "rb") as fh:
        return fh.read()


@functools.lru_cache(maxsize=4096)
def _value_tags(run_dir: str, _written: int) -> Dict[str, str]:
    return {str(f.get("identity")): str(f["detail"][VALUE_TAG])
            for f in _recorded(run_dir, "findings.json", [])
            if (f.get("detail") or {}).get(VALUE_TAG)}


def changed_values(root: str, target: str) -> Callable[[str, str], bool]:
    """(identity, run id) -> whether the credential found there in that run, or in the last
    one before it, has another value in the newest run that holds it. False where one of the
    two did not record it."""
    tags = [(str(m["run_id"]), _value_tags(m["_dir"], _written(m["_dir"])))
            for m in list_runs(root) if m.get("target") == target]

    def changed(identity: str, run_id: str) -> bool:
        held = [(rid, tag[identity]) for rid, tag in tags if identity in tag]
        then = next((tag for rid, tag in held if rid <= run_id), "")
        return bool(then) and held[0][1] != then
    return changed


def names_shown(run_dir: str, identity: str) -> List[str]:
    """What the row a report printed for `identity` is named today, from an older run,
    or nothing when the run does not hold it. A report printed one row per identity, with
    the last place found under it, so of two regions it showed one."""
    for f in reversed(_recorded(run_dir, "findings.json", [])):
        if f.get("identity") == identity:
            by_text = _line_names_of(run_dir).today.get((str(f.get("scanner")), identity))
            return by_text or [str(n.get("identity")) for n in
                               (findings_today(f) if _schema_of(run_dir) < 2 else [f])]
    return []


def load_identities(run_dir: str) -> Dict[str, List[str]]:
    """{scanner: identities} a run recorded, under the names they have today."""
    ids: Dict[str, List[str]] = _recorded(run_dir, "identities.json", {})
    if not RENAMED_SCANNERS.intersection(ids) or _schema_of(run_dir) >= NAMES_SCHEMA:
        return ids
    today = {**names_today(run_dir), **{k: [n] for k, n in _matched_in(run_dir).items()}}
    if not today:
        return ids
    return {tool: sorted({n for i in held for n in today.get((tool, i), [i])})
            for tool, held in ids.items()}


def load_findings(run_dir: str) -> List[dict]:
    """What a run found, under the names in use today. Every page, diff, deadline and
    export reads a run through here or `load_identities`, so an older run is brought up
    to date in one place and its files stay as they were sealed."""
    found: List[dict] = _recorded(run_dir, "findings.json", [])
    schema = _schema_of(run_dir)
    if schema >= NAMES_SCHEMA or not any(f.get("scanner") in RENAMED_SCANNERS for f in found):
        return found
    by_text, matched = _line_names_of(run_dir).today, _matched_in(run_dir)
    given: Dict[Tuple[str, str], int] = {}
    out: List[dict] = []
    for f in found:
        name = (str(f.get("scanner")), str(f.get("identity")))
        names = by_text.get(name) or ([matched[name]] if name in matched else [])
        if names:                           # two on one line had one name, and now have two
            n = given[name] = given.get(name, -1) + 1
            out.append(dict(f, identity=names[min(n, len(names) - 1)]))
        else:
            out.extend(findings_today(f) if schema < 2 else [f])
    return out


def _not_matched(older: dict, newer: dict, tool: str, ident: str) -> bool:
    """Whether a finding of `older` has a name with a line number that no newer name can be
    tied to. Its absence from `newer` then says nothing."""
    return (newer.get("schema_version", 1) >= RENAMED_AT.get(tool, 0) == 3
            and (tool, ident) in _line_names_of(older["_dir"]).unknown)


def target_key(man: dict) -> str:
    """Runs are only comparable if they scanned the same thing the same way.
    The reference you gave is part of the identity: repo:/a and repo:/b differ,
    and an image compared against a repo is nonsense wearing a diff's clothes."""
    return "%s|%s|%s" % (man.get("service"), man.get("scope"), man.get("target"))


def diff_runs(older: dict, newer: dict) -> Dict[str, dict]:
    """Per-scanner identity diff. A scanner that did not run OK in BOTH runs is
    reported as silent, never as resolved — otherwise a one-tool run would read
    as everything else being fixed. A finding in a file the newer run did not
    read in full is under `not_read`, and is not removed. One the newer run did not
    see and could not show fixed is under `not_seen`, and is not removed either. Nor is
    one under `unchecked`: a person accepted that the scan no longer looks for it. One
    under `renamed` had a line number in its name, and nothing ties it to a name of today."""
    old_ids = load_identities(older["_dir"])
    new_ids = load_identities(newer["_dir"])
    seen_with = older.get("_seen_with", {})
    old_ok = older.get("_ok_tools", set())
    new_ok = newer.get("_ok_tools", set())
    out: Dict[str, dict] = {}
    for tool in sorted(set(old_ids) | set(new_ids) | old_ok | new_ok):
        if tool in old_ok and tool in new_ok:
            o, n = set(old_ids.get(tool, [])), set(new_ids.get(tool, []))
            held: Set[str] = set()
            unread = newer.get("_unread", {}).get(tool)
            if unread:
                before = _by_name(older["_dir"])
                held = {i for i in o - n if unread.holds(before.get((tool, i), {}))}
            not_seen = set(newer.get("_not_seen", {}).get(tool, ()))
            if tool in newer.get("_untested", ()):
                not_seen |= o - n
            then = older.get("_settings", {}).get(tool, {})
            other = {i: accepted for i, (why, accepted) in (
                (i, not_answered([seen_with.get((tool, i), then)], newer, tool, i))
                for i in o - n - held - not_seen) if why}
            unchecked = {i for i, accepted in other.items() if accepted}
            renamed = {i for i in o - n - held - not_seen - set(other)
                       if _not_matched(older, newer, tool, i)}
            not_seen |= set(other) - unchecked
            out[tool] = {"silent": False, "added": sorted(n - o - not_seen),
                         "removed": sorted(o - n - held - not_seen - unchecked - renamed),
                         "unchanged": len((o & n) - not_seen)}
            for kind, idents in (("unchecked", unchecked), ("renamed", renamed)):
                if idents:
                    out[tool][kind] = sorted(idents)
            if not_seen:
                out[tool]["not_seen"] = sorted(not_seen)
            if held:
                out[tool]["not_read"] = sorted(held)
        else:
            missing = "new run" if tool not in new_ok else "previous run"
            out[tool] = {"silent": True,
                         "reason": "did not run, or not in full, in the %s" % missing,
                         "added": [], "removed": [], "unchanged": 0}
    return out


def estate_runs(root: str) -> Tuple[Dict[str, dict], Dict[str, dict], Dict[str, List[dict]]]:
    """(live, vanished, by_target) — the newest run of each target, split by
    whether the target is still on disk, plus every run per target.

    A target whose directory is gone (a temp dir from an earlier run) is not
    the estate as it stands. It is kept as evidence and shown, never counted,
    so it cannot pad a total. One function so every page that answers "what do
    I look after" answers it the same way.
    """
    latest: Dict[str, dict] = {}
    by_target: Dict[str, List[dict]] = {}
    for man in list_runs(root):                       # newest first
        latest.setdefault(target_key(man), man)
        by_target.setdefault(target_key(man), []).append(man)
    vanished = {k: m for k, m in latest.items()
                if m.get("scope") in ("repo", "dir")
                and not os.path.isdir(m.get("target", ""))}
    live = {k: m for k, m in latest.items() if k not in vanished}
    return live, vanished, by_target


def iso_week(run_id: str) -> str:
    try:
        t = time.strptime(run_id[:15], "%Y%m%dT%H%M%S")
        y, w, _ = time.strftime("%G-%V-1", t).split("-")
        return "%s-W%s" % (y, w)
    except (ValueError, IndexError):
        return "?"


def finding_history(root: str, man: dict) -> Dict[str, dict]:
    """{identity: {first, last, runs}} across every comparable run of this
    target. Reconstructed from immutable run evidence rather than kept in a
    separate ledger, so it cannot drift from what was actually recorded."""
    key = target_key(man)
    same = sorted((m for m in list_runs(root) if target_key(m) == key),
                  key=lambda m: m["run_id"])
    hist: Dict[str, dict] = {}
    for run in same:
        rid = run["run_id"]
        for tool, ids in _found_by(run).items():
            for ident in ids.difference(run["_not_seen"].get(tool, ())):
                h = hist.setdefault(ident, {"first": rid, "last": rid, "runs": 0})
                h["last"] = rid
                h["runs"] += 1
    return hist


HISTORY_FILE = "history.json"
#: `unchecked`: no scan looks for it any more, and a person accepted that. It is not open,
#: and it was not fixed. `renamed`: its name held a line number, and nothing the run kept
#: ties it to a name of today. If it is still there, it is open under another name.
REMEDIATION_STATES = ("open", "resolved", "regressed", "unchecked", "renamed")


def sightings(root: str, man: dict) -> Dict[Tuple[str, str], List[Held]]:
    """{(scanner, identity): the settings of each scan that saw it, newest first}, from the
    runs of this target up to `man`."""
    return _walk(root, man)[1]


def remediation_timeline(root: str, man: dict) -> Dict[Tuple[str, str], dict]:
    """{(scanner, identity): {first_seen, last_seen, runs, status, resolved_on,
    regressed_on, regressions}} for every finding this target has ever
    recorded, as of the run `man`, walking its comparable runs in order.

    The rule that keeps it honest: a finding in a run is open (or regressed, if it
    had been resolved), and only a run in which its scanner ran OK can say that it
    is gone. Absent from such a run after having been seen is resolved, dated to
    that run. What a scanner did not report in a run where it was a gap, an error
    or skipped changes nothing, so a disabled scanner never reads as a fix. Nor does a
    file the scanner did not read in full, nor a request the API scanner did not happen to
    send: such a finding is open, and `not_seen_in` names the newest run that missed it. A
    scan with other settings than every scan that saw the finding is one of those
    (`settings`). When a person accepted
    the change, the finding is `unchecked`: not open, and not fixed. Reconstructed from the
    immutable run evidence rather than kept in a mutable ledger, so it cannot
    drift from what was recorded."""
    return _walk(root, man)[0]


def _found_by(run: dict) -> Dict[str, Set[str]]:
    """{scanner: what it reported in this run}, for each that answered, and for each that
    found something and then stopped or could not read a file. A finding is there whatever
    the rest of its scan did."""
    ids = load_identities(run["_dir"])
    out = {tool: set(ids.get(tool, [])) for tool in run["_ok_tools"]}
    for f in load_findings(run["_dir"]):
        if f.get("scanner") not in run["_ok_tools"]:
            out.setdefault(str(f.get("scanner")), set()).add(str(f.get("identity")))
    return out


def _walk(root: str, man: dict) -> Tuple[Dict[Tuple[str, str], dict],
                                         Dict[Tuple[str, str], List[Held]]]:
    """`remediation_timeline` and `sightings`, from one pass over the runs."""
    key = target_key(man)
    same = sorted((m for m in list_runs(root)
                   if target_key(m) == key and m["run_id"] <= man["run_id"]),
                  key=lambda m: m["run_id"])
    state: Dict[Tuple[str, str], dict] = {}
    by_id = {m["run_id"]: m for m in same}

    @functools.lru_cache(maxsize=None)
    def found_in(rid: str) -> Dict[Tuple[str, str], dict]:
        return _by_name(by_id[rid]["_dir"])

    sights: Dict[Tuple[str, str], List[Held]] = {}
    for run in same:
        rid = run["run_id"]
        for tool, present in sorted(_found_by(run).items()):
            not_seen = run["_not_seen"].get(tool, {})
            held = run["_settings"].get(tool, {})
            for ident in sorted(present):
                name = (tool, ident)
                state[name] = _present(state.get(name), rid, ident in not_seen)
                seen = sights.setdefault(name, [])
                if ident not in not_seen:       # each once, the newest first
                    seen[:] = [held, *(s for s in seen if s != held)]
                elif not seen and name in run["_seen_with"]:
                    seen.append(run["_seen_with"][name])
            if tool not in run["_ok_tools"]:        # what it did not report says nothing
                continue
            unread = run.get("_unread", {}).get(tool)
            for (t, ident), h in state.items():
                if t != tool or ident in present or h["status"] == "resolved":
                    continue
                if unread and unread.holds(found_in(h["last_seen"]).get((t, ident), {})):
                    continue
                _absent(h, run, tool, ident, sights[(t, ident)])
                if h["status"] == "resolved" and _not_matched(
                        by_id[h["last_seen"]], run, tool, ident):
                    h.update(status="renamed", resolved_on=None)
    return state, sights


def _present(h: Optional[dict], rid: str, not_seen: bool) -> dict:
    """A finding's entry after a run that holds it, seen or `not_seen`."""
    if h is None:
        h = {"first_seen": rid, "last_seen": rid, "runs": 1, "status": "open",
             "resolved_on": None, "regressed_on": None, "regressions": 0}
        if not_seen:                        # the run that saw it is gone
            h["not_seen_in"] = rid
        return h
    if h["status"] == "unchecked":
        h["status"] = "open"
        h.pop("unchecked_in", None)
    if not_seen:
        h["not_seen_in"] = rid
        return h
    h.pop("not_seen_in", None)
    h["runs"] += 1
    h["last_seen"] = rid
    if h["status"] == "resolved":
        h["status"] = "regressed"
        h["regressed_on"] = rid
        h["regressions"] += 1
    return h


def _absent(h: dict, run: dict, tool: str, ident: str, seen: List[Held]) -> None:
    """A finding's entry after a run that does not hold it. It is fixed if that run would
    have reported it."""
    rid = run["run_id"]
    why, accepted = not_answered(seen, run, tool, ident)
    if why and accepted:
        h.pop("not_seen_in", None)
        h.update(status="unchecked", unchecked_in=h.get("unchecked_in") or rid)
        return
    if h["status"] == "unchecked":
        h["status"] = "open"
        h.pop("unchecked_in", None)
    if why or tool in run["_untested"]:
        h["not_seen_in"] = rid
        return
    h.pop("not_seen_in", None)
    h["status"] = "resolved"
    h["resolved_on"] = rid


def history_counts(entries: Dict[Tuple[str, str], dict]) -> Dict[str, int]:
    counts = {st: 0 for st in REMEDIATION_STATES}
    for h in entries.values():
        st = h.get("status", "open")
        counts[st] = counts.get(st, 0) + 1
    return counts


def history_document(run_id: str, entries: Dict[Tuple[str, str], dict]) -> dict:
    """The history.json a run writes: its target's timeline as of that run, so
    what the tool reported on that date is itself part of the evidence."""
    rows = [dict(scanner=t, identity=i, **h) for (t, i), h in sorted(entries.items())]
    return {"schema": 1, "schema_version": SCHEMA_VERSION, "run_id": run_id,
            "counts": history_counts(entries), "entries": rows}


def load_history(run_dir: str) -> Optional[dict]:
    try:
        with open(os.path.join(run_dir, HISTORY_FILE), encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None
    return doc if isinstance(doc, dict) and isinstance(doc.get("entries"), list) else None


def history_entries(root: str, man: dict) -> Tuple[Dict[Tuple[str, str], dict], bool]:
    """The remediation state of every finding this target has recorded, as of
    `man`: the history.json the run wrote when it has one, else reconstructed
    now (runs older than the file). The flag says which, so a page can say
    whether it is reading a record or computing one."""
    doc = load_history(man.get("_dir", ""))
    if doc is None:
        return remediation_timeline(root, man), False
    out: Dict[Tuple[str, str], dict] = {}
    for e in doc["entries"]:
        if isinstance(e, dict):
            out[(str(e.get("scanner", "")), str(e.get("identity", "")))] = e
    old = {k for k in out if RENAMED_AT.get(k[0], 0) > doc.get("schema_version", 1)}
    if not old:
        return out, True
    # Written under names that have changed. Two old names can hold the same finding,
    # so their dates cannot be carried over one by one: they are worked out again. An
    # entry whose run is gone cannot be, and stays as it was recorded.
    here = {m["run_id"] for m in list_runs(root)}
    kept = {k: e for k, e in out.items()
            if k not in old or e.get("last_seen") not in here}
    fresh = remediation_timeline(root, man)
    kept.update((k, e) for k, e in fresh.items()
                if RENAMED_AT.get(k[0], 0) > doc.get("schema_version", 1))
    return kept, False


# --------------------------------------------------------------------------- #
# Tamper-evident evidence — the digest chain.
#
# Every run writes `digest.json` last, holding the sha256 of every other file in
# the run directory, the id of the run that preceded it anywhere in the evidence
# root, and the sha256 of that run's digest. So each run proves its own contents
# and proves the previous run existed at the moment this one was written.
#
# What this proves: nothing was edited or removed after the fact by anyone who
# did not also rewrite every later digest. What it does NOT prove: who wrote it.
# There are no signatures and no keys here, so a person who can write the whole
# evidence root can rebuild a consistent chain. It is tamper *evidence* for the
# person who holds the files, not proof of authorship to a third party.
# --------------------------------------------------------------------------- #

# 2 (2026-12-26): an API check is named by its operation, and a cloud resource with its
# region. The files did not change shape. The number tells a reader which names a run was
# written with, and keeps a Squawk that knows only the old ones from calling every such
# finding fixed and new.
# 3 (2026-12-28): bandit, semgrep, gitleaks outside git and trivy's secrets are named by the
# text they flagged and not by its line. A run also holds the settings of each scanner.
SCHEMA_VERSION = 3
NAMES_SCHEMA = 3
MANIFEST_FILE = "manifest.json"
DIGEST_FILE = "digest.json"
PRUNE_RECORD = "pruned.json"
TRIM_PARTS = ("raw", "history.json")
DROPPED_FILE = "pruned-runs.jsonl"     # the retention record: every trim and drop, chained
RETENTION_VERSION = 2                  # v2 lines carry kind, parts and prev_sha256
STARTED_FILE = "started.json"
VERIFY_FILE = "verify.json"            # the last `squawk verify` result
# Files that may legitimately appear in a run directory after the digest was
# sealed. Everything else that is not in the digest is an addition, and an
# addition to write-once evidence is reported.
LATER_FILES = (DIGEST_FILE, PRUNE_RECORD)

VERIFY_STATES = ("ok", "altered", "missing", "extra", "chain broken", "unverifiable")


def run_file_names(run_dir: str) -> List[str]:
    """Every file in a run directory, relative and sorted, except the digest
    itself — a file cannot hold its own hash."""
    out: List[str] = []
    for cur, _dirs, files in os.walk(run_dir):
        for name in files:
            rel = os.path.relpath(os.path.join(cur, name), run_dir)
            if rel == DIGEST_FILE:
                continue
            out.append(rel.replace(os.sep, "/"))
    return sorted(out)


def hash_run_files(run_dir: str) -> Dict[str, str]:
    """{relative path: sha256} for everything the digest will cover."""
    out: Dict[str, str] = {}
    for rel in run_file_names(run_dir):
        try:
            out[rel] = sha256_file(os.path.join(run_dir, rel.replace("/", os.sep)))
        except OSError as exc:
            LOG.warning("digest: cannot hash %s in %s: %s", rel, run_dir, exc)
    return out


def run_ids(root: str) -> List[str]:
    """Every run id in the evidence root, oldest first, for the chain and for
    `verify`. A run is a directory that was ever a run: it holds a digest, a
    manifest, or the started.json a run writes before anything else. Not only
    a manifest — that definition let a run whose manifest had been deleted
    vanish from `verify` with exit 0, which is the opposite of its job. (The
    pages still read runs through `list_runs`, which needs the manifest to
    have anything to show; a run without one is `verify`'s business.)"""
    out: List[str] = []
    try:
        names = os.listdir(root)
    except OSError:
        return out
    for name in names:
        if name in (INSTALL_DIRNAME, FEEDS_DIRNAME, "decisions"):
            continue
        d = os.path.join(root, name)
        if not os.path.isdir(d):
            continue
        if any(os.path.isfile(os.path.join(d, f))
               for f in (DIGEST_FILE, MANIFEST_FILE, STARTED_FILE)):
            out.append(name)
    return sorted(out)


def retention_records(root: str) -> List[dict]:
    """Every trim and drop retention ever recorded, in order. A line that does
    not parse is skipped and logged, never silently dropped. Lines written
    before the record was chained (no `kind`) are drops: that was all it held."""
    path = os.path.join(root, DROPPED_FILE)
    out: List[dict] = []
    try:
        with open(path, encoding="utf-8") as fh:
            for n, raw in enumerate(fh, 1):
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    rec = json.loads(raw)
                except ValueError:
                    LOG.warning("retention record line %d does not parse", n)
                    continue
                if not isinstance(rec, dict) or not rec.get("run_id"):
                    continue
                rec.setdefault("kind", "drop")
                out.append(rec)
    except FileNotFoundError:
        return out
    except OSError as exc:
        LOG.warning("cannot read %s: %s", DROPPED_FILE, exc)
    return out


def dropped_runs(root: str) -> Dict[str, dict]:
    """Runs retention removed, by run id, each carrying the removed run's
    digest hash so the link before and after it still verifies. A drop with
    no record is a hole in the chain; a drop with one is listed, by name and
    date, every time `verify` runs — a record is only as good as the machine
    that wrote it, so it is shown rather than trusted quietly."""
    return {r["run_id"]: r for r in retention_records(root) if r.get("kind") == "drop"}


def trimmed_parts(root: str) -> Dict[str, List[str]]:
    """{run_id: [part, ...]} that retention recorded trimming. Only the parts
    retention can trim count (`TRIM_PARTS`): a record claiming findings.json
    was trimmed is not a record of a trim, and a file it names stays
    `missing`. This record, not the run's own `pruned.json`, is what `verify`
    reads: `pruned.json` sits inside the run after the digest was sealed, so
    it is exactly the file a forger would write."""
    out: Dict[str, List[str]] = {}
    for r in retention_records(root):
        if r.get("kind") != "trim":
            continue
        parts = [str(p) for p in (r.get("parts") or []) if str(p) in TRIM_PARTS]
        out.setdefault(r["run_id"], [])
        out[r["run_id"]].extend(p for p in parts if p not in out[r["run_id"]])
    return out


def _trimmed_names(root: str) -> Dict[str, str]:
    """{run_id: the hash of the names its last trim wrote down}."""
    return {r["run_id"]: str(r.get("names_sha256") or "")
            for r in retention_records(root) if r.get("kind") == "trim"}


def record_prune(root: str, kind: str, run_id: str, target: str,
                 parts: Optional[List[str]] = None, digest_sha256: str = "",
                 by: str = "", names: str = "") -> dict:
    """Record one retention act before it happens. `kind` is `trim` (with the
    parts, and the hash of the names it wrote down) or `drop` (with the run's
    digest hash). Append-only and chained, the same discipline as the decisions
    ledger, so a record cannot be edited or removed later without the next line
    disagreeing."""
    if kind not in ("trim", "drop"):
        raise ValueError("kind must be trim or drop, not %r" % kind)
    rec = {"v": RETENTION_VERSION, "kind": kind, "run_id": run_id, "target": target,
           "at": time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()), "by": by}
    if kind == "trim":
        rec["parts"] = [p for p in (parts or []) if p in TRIM_PARTS]
        if names:
            rec["names_sha256"] = names
    else:
        rec["digest_sha256"] = digest_sha256
    return append_chained(os.path.join(root, DROPPED_FILE), rec)


def verify_retention(root: str, since_head: str = "") -> dict:
    """The retention record's own chain. `verify` reads what the record says
    only after checking the record itself holds."""
    out = walk_chain(os.path.join(root, DROPPED_FILE), since_head,
                     min_version=RETENTION_VERSION, what="retention record")
    out.pop("events", None)
    if not out["present"]:
        out["detail"] = "nothing pruned" if not since_head else \
            "the retention record verified earlier is gone"
    return out


def previous_run(root: str, run_id: str) -> Optional[str]:
    """The run that precedes this one anywhere in the evidence root — across
    every target, because the chain is over the store, not over one target.
    A run retention removed still counts: its record keeps the link.

    Only a *finished* run can be linked to: one that has written its digest.
    A run still in progress has no digest to hash, and linking to it would
    record either nothing or, worse, the hash of a half-written file — which
    happened when two runs finished within the same second."""
    finished = {rid for rid in run_ids(root)
                if os.path.isfile(os.path.join(root, rid, DIGEST_FILE))}
    candidates = finished | set(dropped_runs(root))
    older = sorted(c for c in candidates if c < run_id)
    return older[-1] if older else None


def write_digest(run_dir: str, digest: dict) -> None:
    """Write digest.json so that no reader ever sees a partial file: to a
    temporary name in the same directory, then one atomic rename. Another run
    finishing at the same moment hashes this file for its own chain link, and
    a hash of half a file is a chain that breaks at the next verify."""
    final = os.path.join(run_dir, DIGEST_FILE)
    tmp = os.path.join(run_dir, ".%s.tmp" % DIGEST_FILE)
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(digest, fh, indent=2, sort_keys=True)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, final)


def load_digest(run_dir: str) -> Optional[dict]:
    try:
        with open(os.path.join(run_dir, DIGEST_FILE), encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def digest_sha256(run_dir: str) -> str:
    """The sha256 of a run's digest.json as written. Empty if it is not there."""
    try:
        return sha256_file(os.path.join(run_dir, DIGEST_FILE))
    except OSError:
        return ""


def _unlinked_runs(root: str, run_id: str) -> Dict[str, str]:
    """{run id: digest hash} for each finished run that no other run links to.

    `previous_run` goes by id, which is when a run started. One that started
    first and finished last is older than the runs that finished before it, so
    none of them links to it and nor does the next: it could be deleted and
    nothing would miss it. Whoever finishes next links to it here."""
    linked, digests = set(), {}
    for rid in run_ids(root):
        doc = load_digest(os.path.join(root, rid)) if rid != run_id else None
        if doc is None:
            continue
        digests[rid] = digest_sha256(os.path.join(root, rid))
        linked.add(str(doc.get("prev_run")))
        linked.update(_also_follows(doc))
    return {rid: sha for rid, sha in digests.items() if sha and rid not in linked}


def _also_follows(doc: dict) -> Dict[str, str]:
    """The links a digest holds besides `prev_run`, {run id: digest hash}."""
    also = doc.get("also_follows")
    return {str(k): str(v) for k, v in also.items()} if isinstance(also, dict) else {}


def chain_fields(root: str, run_id: str) -> Dict[str, Union[str, Dict[str, str], None]]:
    """The fields that link a run to those before it: the newest finished run
    with an older id, and in `also_follows` every other finished run that
    nothing links to yet. Computed at write time."""
    prev = previous_run(root, run_id)
    also = _unlinked_runs(root, run_id)
    also.pop(str(prev), None)
    links: Dict[str, Union[str, Dict[str, str], None]] = {"also_follows": also} if also else {}
    if prev is None:
        return {"prev_run": None, "prev_digest_sha256": None, **links}
    sha: Optional[str] = digest_sha256(os.path.join(root, prev)) or None
    if sha is None:
        drop = dropped_runs(root).get(prev) or {}
        sha = str(drop.get("digest_sha256", "")) or None
    return {"prev_run": prev, "prev_digest_sha256": sha, **links}


def _own_folder(path: str) -> None:
    """chmod one folder of a run to 0700; a failure is logged, never fatal."""
    try:
        os.chmod(path, 0o700)
    except OSError as exc:
        LOG.warning("could not make %s owner-only: %s", path, exc)

def seal_run(run_dir: str) -> int:
    """Make every file in a finished run read-only to its owner (0400), and
    every folder in it, the run's own included, owner-only (0700).

    This is a tripwire, not tamper evidence: anyone who can write the directory
    can chmod it back. What it buys is that no ordinary mistake — a script with
    a stray `>`, an editor saving over a manifest — can change evidence without
    a deliberate act first. The digest is what actually detects a change.

    Folders kept the umask's mode until 2026-12-19: under `umask 002` a note's
    run folder and the cache folders a scanner leaves in raw/ were
    drwxrwxr-x. They stay 0700, not 0500, because retention trims raw/ later.
    Returns how many files were sealed; a failure is logged, never fatal."""
    n = 0
    _own_folder(run_dir)
    for cur, dirs, files in os.walk(run_dir):
        for name in dirs:                   # top-down: set before it is walked
            _own_folder(os.path.join(cur, name))
        for name in files:
            try:
                os.chmod(os.path.join(cur, name), 0o400)
                n += 1
            except OSError as exc:
                LOG.warning("could not seal %s: %s", os.path.join(cur, name), exc)
    return n


def _accounted_for(rel: str, parts: List[str]) -> bool:
    return any(rel == part or rel.startswith(part.rstrip("/") + "/") for part in parts)


def _unverifiable_why(run_dir: str, man: dict, doc: Optional[dict]) -> str:
    """Why a run cannot be checked against its digest at all, or "": no
    digest (unfinished, or missing), or a digest in a newer format."""
    if doc is None:
        if not man and os.path.isfile(os.path.join(run_dir, STARTED_FILE)):
            return ("unfinished: started and never wrote a manifest — "
                    "still running, or waiting to be recorded as aborted")
        return "no digest.json"
    return schema_problem(doc, "digest.json")


def _broken_link(root: str, prev: str, prev_sha: str, dropped: Dict[str, dict],
                 notes: List[str]) -> str:
    """Why a link to an earlier run does not hold, or "". A run retention
    removed still holds its link, through its record, and is noted."""
    have = digest_sha256(os.path.join(root, prev))
    tomb = dropped.get(prev)
    if not have and tomb:
        have = tomb.get("digest_sha256", "")
        notes.append("previous run %s was removed by retention on %s"
                     % (prev, tomb.get("at", "an unrecorded date")))
    if not have:
        return ("expected the run before it to be %s; that run is "
                "gone and nothing records its removal" % prev)
    if prev_sha and have != prev_sha:
        return ("the run before it (%s) does not match what was "
                "recorded here: expected %s, found %s" % (prev, prev_sha[:16], have[:16]))
    return ""


def verify_run(root: str, run_id: str, dropped: Dict[str, dict],
               trimmed: Optional[Dict[str, List[str]]] = None) -> dict:
    """One run against its own digest and against the run before it."""
    run_dir = os.path.join(root, run_id)
    man = {}
    try:
        with open(os.path.join(run_dir, MANIFEST_FILE), encoding="utf-8") as fh:
            man = json.load(fh)
    except (OSError, ValueError):
        man = {}
    out = {"run_id": run_id, "target": man.get("target", ""),
           "service": man.get("service", ""), "state": "ok", "detail": "",
           "altered": [], "missing": [], "pruned": [], "extra": [], "notes": [],
           "digest_sha256": digest_sha256(run_dir)}

    doc = load_digest(run_dir)
    why = _unverifiable_why(run_dir, man, doc)
    if why or doc is None:
        out["state"], out["detail"] = "unverifiable", why
        return out
    files = doc.get("files")
    if not isinstance(files, dict):
        out["state"] = "unverifiable"
        out["detail"] = ("written before digests carried file hashes "
                         "(schema %s)" % doc.get("schema_version", 0))
        return out

    parts = (trimmed or {}).get(run_id, [])
    for rel in sorted(files):
        path = os.path.join(run_dir, rel.replace("/", os.sep))
        if not os.path.exists(path):
            (out["pruned"] if _accounted_for(rel, parts) else out["missing"]).append(rel)
            continue
        try:
            if sha256_file(path) != files[rel]:
                out["altered"].append(rel)
        except OSError as exc:
            out["missing"].append("%s (%s)" % (rel, exc))
    for rel in run_file_names(run_dir):
        if rel not in files and rel not in LATER_FILES:
            out["extra"].append(rel)
    if out["pruned"] and names_sha256(_kept_names(run_dir)) != _trimmed_names(root).get(
            run_id, ""):
        out["altered"].append(PRUNE_RECORD)     # it says what the run's findings are

    # The chain. The strong link is the previous run's digest hash; a run copied
    # in later with an older id is only noted here. `_written_into_the_past`
    # fails it once a verify has seen a later run; before that, nothing can.
    prev = doc.get("prev_run")
    links = [(str(prev), str(doc.get("prev_digest_sha256") or ""))] if prev else []
    for linked, sha in links + sorted(_also_follows(doc).items()):
        out["detail"] = _broken_link(root, linked, sha, dropped, out["notes"])
        if out["detail"]:
            out["state"] = "chain broken"
            return out
    actual = previous_run(root, run_id)
    if actual != (prev or None):
        out["notes"].append("the run before it is now %s, was %s when this was "
                            "written" % (actual or "none", prev or "none"))

    if out["altered"]:
        out["state"] = "altered"
        out["detail"] = ", ".join(out["altered"])
    elif out["missing"]:
        out["state"] = "missing"
        out["detail"] = ", ".join(out["missing"])
    elif out["extra"]:
        out["state"] = "extra"
        out["detail"] = ", ".join(out["extra"])
    elif out["pruned"]:
        out["detail"] = "%d file(s) removed by retention, recorded" % len(out["pruned"])
    return out


def _against_previous(row: dict, sha: Optional[str], verified_at: str) -> None:
    """Amend a run's row with what the previous verify recorded for it.

    A recorded digest that has changed was rewritten. One that is now gone was
    removed: that is not "no digest.json", the words a run that never finished
    gets, because this run did finish and a verify saw its digest. Until
    2026-12-18 it read "unverifiable" and exit 3, not "altered" and exit 1.
    A digest in a newer format is there and has its hash, so a run of a newer
    Squawk stays "unverifiable" here; until 0.22.0 it was called altered."""
    if not sha:
        return
    if row["digest_sha256"] and row["digest_sha256"] != sha:
        what, listed = "rewritten", row["altered"]
    elif not row["digest_sha256"] and row["state"] == "unverifiable":
        what, listed = "removed", row["missing"]
    else:
        return
    if row["state"] in ("ok", "unverifiable"):
        row["state"] = "altered"
        listed.append(DIGEST_FILE)
        row["detail"] = "digest.json was %s after the verify on %s" % (what, verified_at)
    else:
        row["notes"].append("digest.json was also %s after the verify on %s"
                            % (what, verified_at))


def _seen_by(previous: Optional[dict]) -> Tuple[set, str]:
    """Every run id the previous verify saw, in any state, and the newest."""
    prev = previous or {}
    seen = set(prev.get("digests") or {})
    seen.update(str(r.get("run_id", "")) for r in prev.get("runs") or []
                if isinstance(r, dict) and r.get("run_id"))
    return seen, max(seen) if seen else ""


def _written_into_the_past(row: dict, seen: set, newest: str,
                           inserted: Dict[str, str], verified_at: str) -> None:
    """Fail a run that appeared after a verify with an id older than a run
    that verify saw, and keep failing it on every verify after.

    Run ids are the start time, and an unfinished run is listed from the
    moment it starts, so a run Squawk wrote cannot appear behind one a verify
    already saw. A forger can: copy a run, give it an older id, and rebuild a
    digest that links to the run before it. Each digest checks out, and until
    2026-12-18 verify passed it with only a note on the next run, "the run
    before it is now ...". A clock that was behind when a run started looks
    the same, which is why the detail says so. `inserted` is carried from
    verify to verify, so the second verify does not take the run as given."""
    rid = row["run_id"]
    if rid not in inserted:
        if not newest or rid in seen or rid > newest:
            return
        inserted[rid] = newest
    detail = ("not there at the verify on %s, yet older than %s, which that "
              "verify saw: written into the history after it, or run while "
              "the clock was behind" % (verified_at or "an unrecorded date",
                                        inserted[rid]))
    if row["state"] in ("ok", "unverifiable"):
        row["state"] = "chain broken"
        row["detail"] = detail
    else:
        row["notes"].append(detail)


def _recorded_digests(rows: List[dict], seen_before: Dict[str, str],
                      dropped: Dict[str, dict]) -> Dict[str, str]:
    """The digest hashes the next verify compares against.

    The first one recorded for a run stays. Nothing in Squawk rewrites a sealed
    digest (an aborted run gets its first one when it is sealed), so a later
    hash that differs is a change to report on every verify, not a new
    baseline. Every verify is saved, failed or not, and this used to record
    each digest as it stood: a rewritten digest became the baseline, and a
    removed digest or a deleted run left the record, so one verify raised the
    alarm and the next said ok. A run retention removed and recorded leaves."""
    out = {rid: sha for rid, sha in seen_before.items() if rid not in dropped}
    for r in rows:
        if r["digest_sha256"] and r["run_id"] not in out:
            out[r["run_id"]] = r["digest_sha256"]
    return out


def verify_runs(root: str, previous: Optional[dict] = None,
                progress: Optional[Callable[[dict], None]] = None) -> dict:
    """Every run in the evidence root, oldest first, against its digest, the
    chain, and what the previous verify saw. Pure: it prints nothing and writes
    nothing; `progress` is called with each run's row as it is finished, so a
    caller can show movement on a large root.

    `previous` is the last verify's report. It carries `digests`, the hash of
    every run's digest.json as it stood then, which is what a hash chain cannot
    give itself: nothing vouches for the newest run's digest, so a forger could
    alter the newest run and rewrite its digest to match. Once a verify has
    recorded that digest, the next verify sees the rewrite. And a run that was
    there then and is gone now must have a retention record, or it is missing
    — not merely absent from a list that no longer mentions it."""
    dropped = dropped_runs(root)
    trimmed = trimmed_parts(root)
    seen_before = (previous or {}).get("digests") or {}
    verified_at = (previous or {}).get("at", "")
    seen, newest = _seen_by(previous)
    inserted = {rid: str(by) for rid, by in
                ((previous or {}).get("inserted") or {}).items() if rid not in dropped}
    rows: List[dict] = []
    for rid in run_ids(root):
        row = verify_run(root, rid, dropped, trimmed)
        # The comparison with the previous verify happens BEFORE the row is
        # handed to `progress`: the CLI prints each row as it arrives, and a
        # row amended after printing is a row the reader never sees amended.
        _against_previous(row, seen_before.get(rid), verified_at)
        _written_into_the_past(row, seen, newest, inserted, verified_at)
        rows.append(row)
        if progress:
            progress(row)
    now = {r["run_id"] for r in rows}
    for rid in sorted(seen_before):
        if rid in now or rid in dropped:      # present, or removed by retention and listed
            continue
        gone = {"run_id": rid, "target": "", "service": "", "state": "missing",
                "detail": ("verified on %s, now gone, and nothing records its "
                           "removal" % verified_at),
                "altered": [], "missing": ["(the whole run)"], "pruned": [],
                "extra": [], "notes": [], "digest_sha256": ""}
        rows.append(gone)
        if progress:
            progress(gone)
    rows.sort(key=lambda r: r["run_id"])
    counts = {st: sum(1 for r in rows if r["state"] == st) for st in VERIFY_STATES}
    pruned = [{"run_id": r["run_id"], "kind": r.get("kind", "drop"),
               "at": r.get("at", ""), "by": r.get("by", ""),
               "parts": r.get("parts", [])} for r in retention_records(root)]
    return {"runs": rows, "counts": counts, "dropped": len(dropped),
            "pruned_runs": pruned,
            "digests": _recorded_digests(rows, seen_before, dropped),
            "inserted": inserted,
            "failed": sum(counts[st] for st in VERIFY_STATES
                          if st not in ("ok", "unverifiable")),
            "unverifiable": counts["unverifiable"], "total": len(rows)}


def load_verify(root: str) -> Optional[dict]:
    """The last verify result, or None — which the pages must show as `never
    verified`, never as ok."""
    try:
        with open(os.path.join(root, VERIFY_FILE), encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def save_verify(root: str, report: dict) -> str:
    """Record a verify, whole or not at all: it is the only memory of the newest
    line of each ledger, and a write cut off by a full disk lost it."""
    path = os.path.join(root, VERIFY_FILE)
    write_json(path, report, sort_keys=True)
    return path


def _aborted_manifest(name: str, st: dict, reason: str) -> dict:
    """The manifest of a run that stopped before it wrote its own, built from
    the started.json it left behind."""
    made_by = st.get("made_by")
    return {"schema_version": SCHEMA_VERSION,
            "run_id": name, "service": st.get("service", ""),
            "service_label": st.get("service_label", "aborted run"),
            # as_text, not `.get(k, "")`: a started.json holding a null gets
            # that null copied into the manifest, where it outlives the run
            # and breaks whatever renders it later.
            "scope": as_text(st.get("scope")),
            "target": as_text(st.get("target")),
            "not_covered": as_text(st.get("not_covered")),
            "session": as_text(st.get("session")),
            # The build that ran it, which need not be the one sweeping it up
            # A run from before builds were recorded says so.
            "made_by": ({"version": as_text(made_by.get("version")),
                         "build": as_text(made_by.get("build"))}
                        if isinstance(made_by, dict) else
                        {"version": "", "build": "unknown (not recorded when it started)"}),
            "counts": {"total": 0, "excluded": 0}, "severities": {},
            "ledger": [], "aborted": True, "aborted_reason": reason,
            "aborted_at": time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()),
            "started_at": st.get("started_at", "")}


def write_json(path: str, held: object, sort_keys: bool = False) -> None:
    """Write `held` as JSON, whole or not at all: to a temporary name first, then
    moved over `path`. A write that fails (a full disk) leaves what was there."""
    part = path + ".part"
    try:
        with open(part, "w", encoding="utf-8") as fh:
            json.dump(held, fh, indent=2, sort_keys=sort_keys)
        os.replace(part, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(part)
        raise


def record_aborted_run(run_dir: str, reason: str) -> bool:
    """Record a run that never finished as aborted, and seal it, so it reads as
    incomplete everywhere and stays verifiable. True if it recorded one.

    What makes a run *finished* is its digest, not its manifest. Two unfinished
    shapes are recorded here:

    - **No manifest** (started and crashed before writing one): a fresh aborted
      manifest is written from started.json, with an empty ledger, O_EXCL so a
      run finishing at the same instant is never clobbered.
    - **A manifest but no digest** (the evidence write crashed after the
      manifest and before the seal — e.g. an inventory step that ran the process
      out of memory): the existing manifest is marked aborted IN PLACE, keeping
      the ledger of what ran before the crash, then sealed. Without this the run
      sat unsealed yet read as finished with every stage `ok`.

    A digest already present means the run finished (a real scan, or a run
    already recorded aborted): it is left untouched.
    """
    name = os.path.basename(run_dir.rstrip(os.sep))
    manifest_path = os.path.join(run_dir, MANIFEST_FILE)
    if os.path.exists(os.path.join(run_dir, DIGEST_FILE)):
        # A digest means the run finished and was sealed. A manifest missing
        # beside it is evidence that was removed, which is `verify`'s to name;
        # writing an "aborted" manifest over it would paper over the removal,
        # and the digest is 0400 so the write would fail and take the server
        # down with it. Both happened before this line existed.
        if not os.path.exists(manifest_path):
            LOG.warning("run %s has a digest but no manifest: not a run to "
                        "record as aborted; `squawk verify` will name what is "
                        "missing", name)
        return False
    if os.path.exists(manifest_path):
        # A manifest with no digest: the run wrote its manifest and crashed
        # before sealing. Mark it aborted in place, keeping its ledger, then
        # seal it below. The file is still 0600 (seal_run makes a run read-only
        # only at the end), so the rewrite succeeds.
        try:
            with open(manifest_path, encoding="utf-8") as fh:
                man = json.load(fh)
        except (OSError, ValueError):
            man = {}
        man["aborted"] = True
        man["aborted_reason"] = reason
        man["aborted_at"] = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        try:
            write_json(manifest_path, man, sort_keys=True)
        except OSError:
            return False
    else:
        started_path = os.path.join(run_dir, STARTED_FILE)
        if not os.path.exists(started_path):
            return False                   # not a run this tool started
        try:
            with open(started_path, encoding="utf-8") as fh:
                st = json.load(fh)
        except (OSError, ValueError):
            st = {}
        man = _aborted_manifest(name, st, reason)
        try:
            fd = os.open(manifest_path,
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except OSError:
            return False
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(man, fh, indent=2, sort_keys=True)
    for fname, obj in (("findings.json", []), ("identities.json", {})):
        fpath = os.path.join(run_dir, fname)
        if not os.path.exists(fpath):
            write_json(fpath, obj)
    # The digest goes last and covers what actually exists, so a run that never
    # finished is still provably unaltered since it was abandoned. An aborted
    # run is evidence too, and evidence that cannot be verified is a gap.
    root = os.path.dirname(os.path.abspath(run_dir.rstrip(os.sep)))
    digest = {"schema_version": SCHEMA_VERSION, "run_id": name, "aborted": True,
              "files": hash_run_files(run_dir)}
    digest.update(chain_fields(root, name))
    write_digest(run_dir, digest)
    seal_run(run_dir)
    LOG.warning("GAP run %s never finished: recorded as aborted (%s)", name, reason)
    return True


def record_aborted_runs(root: str, reason: str,
                        older_than: Optional[float] = None) -> List[str]:
    """Sweep the evidence root for runs that started and never finished. With
    older_than set, only runs started at least that many seconds ago are
    recorded, so a run in progress in another terminal is left alone."""
    out: List[str] = []
    try:
        names = sorted(os.listdir(root))
    except OSError:
        return out
    now = time.time()
    for name in names:
        d = os.path.join(root, name)
        if not os.path.isdir(d) or name in (INSTALL_DIRNAME, FEEDS_DIRNAME):
            continue
        if older_than is not None:
            try:
                age = now - os.path.getmtime(os.path.join(d, "started.json"))
            except OSError:
                continue
            if age < older_than:
                continue
        try:
            if record_aborted_run(d, reason):
                out.append(name)
        except OSError as exc:
            # One damaged run directory must never stop the sweep, or the
            # server that runs it at start-up.
            LOG.warning("could not record %s as aborted: %s", name, exc)
    return out


__all__ = [
    'ASKING_SCANNERS',
    'DECIDE_ALONE',
    'DIGEST_FILE',
    'DROPPED_FILE',
    'HISTORY_FILE',
    'JUDGING_PROBES',
    'LATER_FILES',
    'MANIFEST_FILE',
    'NAMES_SCHEMA',
    'OTHER_SETTINGS',
    'PRUNE_RECORD',
    'REMEDIATION_STATES',
    'REPLAYED_SCANNERS',
    'RETENTION_VERSION',
    'SCHEMA_VERSION',
    'SETTINGS_ACCEPTED',
    'STARTED_FILE',
    'TRIM_PARTS',
    'VERIFY_FILE',
    'VERIFY_STATES',
    'chain_fields',
    'changed_values',
    'count_runs',
    'diff_runs',
    'digest_sha256',
    'dropped_runs',
    'estate_runs',
    'finding_history',
    'hash_run_files',
    'history_counts',
    'history_document',
    'history_entries',
    'iso_week',
    'list_runs',
    'load_digest',
    'load_findings',
    'load_history',
    'load_identities',
    'load_verify',
    'names_sha256',
    'names_shown',
    'names_to_keep',
    'names_today',
    'not_answered',
    'previous_run',
    'record_aborted_run',
    'record_aborted_runs',
    'record_prune',
    'remediation_timeline',
    'retention_records',
    'run_file_names',
    'run_ids',
    'save_verify',
    'schema_problem',
    'seal_run',
    'sightings',
    'target_key',
    'tools_all_ok',
    'tools_and_unread',
    'trimmed_parts',
    'unreadable_runs',
    'value_key',
    'verify_retention',
    'verify_run',
    'verify_runs',
    'write_digest',
    'write_json',
]
