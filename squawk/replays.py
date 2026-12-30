"""An API finding closes when its own request was sent again and passed.

Schemathesis makes up new requests on every run. A bug its requests do not hit this time
is still there, and "the scanner ran and did not report it" read that as a fix. Of 7
scans of one unchanged API on 2026-12-26, one found its SQL injection.

It saves each failing request in the run's `raw/` folder and can send one again
(`schemathesis replay`). So after a scan, each finding that was open and is missing is
looked at here:

- its request fails again: the finding is in this run;
- its request passes: it is fixed;
- the API turned the request away, with a rate limit, a redirect or a gateway's 503: that
  counts as nothing, because the code with the bug never ran;
- the API says that what the request asks for is not there (404), and it was there when the
  finding was recorded: that counts as nothing too. An API started again without its test data
  closed a crash it still had (2026-12-28);
- the API answers with an error where it gave an answer before: that counts as nothing as
  well. A wrong body cannot be seen in an API that crashes before it makes one;
- anything else: it stays open in this run, marked `not_seen` with the reason.

A failure that depends on what else the scan was doing passes on its own, fixed or not:
one critical of that API failed, passed and failed again with nothing changed. So a
failure is sent once more in the scan that saw it. If it fails, it `repeats`, and a later
pass closes it. If it passes, it is marked `comes_and_goes`, and no pass ever does. One
that was never sent once more needs a second scan that saw it.

The requests of every open finding are copied into the run (`raw/replays/`), so the
next scan needs only this run.
"""

import json
import os
import re
import shutil
import tempfile
import time
from typing import Any, Dict, List, NamedTuple, Optional, Set, Tuple
from urllib.parse import urlparse

from squawk.api_guard import guard_env, what_it_said
from squawk.core import LOG, Finding, RunContext
from squawk.evidence import (
    REPLAYED_SCANNERS,
    list_runs,
    load_findings,
    remediation_timeline,
    target_key,
)
from squawk.identities import operation_identity
from squawk.probes import OPERATOR_KEY
from squawk.proc import TIMED_OUT, run_cmd
from squawk.relay import TURNED_AWAY, Scope, port_of
from squawk.scanners import AS_NOBODY

#: Where a run keeps the requests of its open findings, and the list of them.
REPLAYS_DIR = "replays"
_INDEX = "requests.json"
_MANIFEST = "manifest.json"

#: Seconds for one saved request, which is up to three tries, and for all of them.
ONE_REPLAY = 60
ALL_REPLAYS = 900
#: Saved requests kept for one finding. A finding can fail in more than one way.
MAX_REQUESTS = 20

#: What `replay` prints once it has judged the requests. Exit code 1 without it is a crash.
_JUDGED = "Replaying "

#: Answers that come from in front of the code that had the bug, with any redirect: most
#: are to a login. `replay` calls each of them fixed (4.36.3, 2026-12-27). It looks for 401
#: and 403 itself.
_NOT_THE_API = TURNED_AWAY.union(range(300, 400))
#: Answers that say there is nothing to run the code on.
_NOT_THERE = frozenset({404, 410})

#: The options a profile can give the scanner that a replay needs to log in as it did.
_LOGIN_FLAGS = ("--auth-wfc", "--auth-wfc-user")

NO_REQUEST = "no saved request to send again"
NOT_RECORDED = "what the API answered was not recorded, so a pass cannot be believed"
OTHER_HOST = "its saved request names another host, so it was not sent"
NO_TIME = "there was no time left to send its request again"
CAME_AND_WENT = "its request passed, but it has come and gone before with nothing changed"
SEEN_ONCE = "its request passed, but only one scan ever saw it fail, so that may be chance"


#: The marks a finding carries from run to run.
REPEATS = "repeats"
COMES_AND_GOES = "comes_and_goes"


class Settled(NamedTuple):
    """What became of the findings that were open: this run's findings, the record for
    the ledger, and the words for the stage line."""
    findings: List[Finding]
    record: Dict[str, Any]
    notes: List[str]


class Open(NamedTuple):
    """A finding that was open before this scan, as the newest run to hold it has it."""
    finding: dict
    run_id: str
    requests: List[str]
    scans: int              # how many runs saw it


def _json(path: str) -> Any:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def _one_line(text: object) -> str:
    return " ".join(str(text or "").split())


def _identities_of(report: Any) -> Dict[Tuple[str, str], str]:
    """{(title, operation): identity} for what a report lists as failed."""
    out: Dict[Tuple[str, str], str] = {}
    rows = report.get("failures") if isinstance(report, dict) else None
    for row in rows if isinstance(rows, list) else []:
        if isinstance(row, dict):
            code = str(row.get("code") or row.get("type") or "check")
            for op in row.get("operations") or []:
                out[(_one_line(row.get("title") or code), str(op))] = (
                    operation_identity(code, str(op)))
    return out


def _saved_by_scanner(raw_dir: str) -> List[str]:
    """Every request the scanner itself saved under `raw_dir`."""
    out = []
    for cur, _dirs, files in os.walk(os.path.join(raw_dir, ".schemathesis")):
        if _MANIFEST in files:
            out += [os.path.join(cur, f) for f in files
                    if f.endswith(".json") and f != _MANIFEST]
    return sorted(out)


def _title_and_operation(path: str) -> Tuple[str, str]:
    """The check a saved request failed, by its title, and the operation."""
    doc = _json(path)
    try:
        message = str(doc["sequence"][-1]["checks"][0]["message"])
        return _one_line(message.strip().splitlines()[0]), str(doc["operation"])
    except (KeyError, IndexError, TypeError):
        return "", ""


def saved_requests(raw_dir: str, report_path: str) -> Dict[str, List[str]]:
    """{identity: saved requests} for one run: what the scanner saved, tied to the
    findings of its report, and what the run carried over from the one before."""
    names = _identities_of(_json(report_path))
    out: Dict[str, List[str]] = {}
    loose: Dict[str, List[str]] = {}
    for path in _saved_by_scanner(raw_dir):
        title, operation = _title_and_operation(path)
        ident = names.get((title, operation))
        if ident:
            out.setdefault(ident, []).append(path)
        else:
            loose.setdefault(title, []).append(path)
    # A failure of the stateful phase is listed under the phase, not the operation.
    for (title, operation), ident in names.items():
        if " /" not in operation and title in loose:
            out.setdefault(ident, []).extend(loose[title])
    carried = os.path.join(raw_dir, REPLAYS_DIR)
    index = _json(os.path.join(carried, _INDEX))
    for ident, folder in (index.items() if isinstance(index, dict) else ()):
        held = os.path.join(carried, str(folder))
        if re.fullmatch(r"\d+", str(folder)) and _MANIFEST in _listed(held):
            have = {os.path.basename(p) for p in out.get(ident, [])}
            out.setdefault(ident, []).extend(
                os.path.join(held, f) for f in sorted(_listed(held))
                if f.endswith(".json") and f != _MANIFEST and f not in have)
    return out


def _listed(folder: str) -> List[str]:
    try:
        return os.listdir(folder)
    except OSError:
        return []


def _run_requests(man: dict, tool: str) -> Dict[str, List[str]]:
    """`saved_requests` of an earlier run, from its manifest."""
    out: Dict[str, List[str]] = {}
    for row in man.get("ledger", []):
        if row.get("tool") == tool and row.get("evidence"):
            report = os.path.join(man["_dir"], str(row["evidence"]))
            out.update(saved_requests(os.path.dirname(report), report))
    return out


def open_before(root: str, me: dict, tool: str) -> Dict[str, Open]:
    """{identity: Open} for what was open on this target when this run began."""
    open_now = {i: int(h["runs"]) for (t, i), h in remediation_timeline(root, me).items()
                if t == tool and h["status"] not in ("resolved", "renamed")}
    out: Dict[str, Open] = {}
    for man in list_runs(root):                            # newest first
        if not set(open_now) - set(out):
            break
        if target_key(man) != target_key(me):
            continue
        here = {str(f.get("identity")): f for f in load_findings(man["_dir"])
                if f.get("scanner") == tool}
        wanted = (set(open_now) - set(out)).intersection(here)
        requests = (_run_requests(man, tool) if wanted and tool in REPLAYED_SCANNERS
                    else {})
        for ident in wanted:
            out[ident] = Open(here[ident], man["run_id"], requests.get(ident, []),
                               open_now[ident])
    return out


class _Sent(NamedTuple):
    """What became of requests that were sent again."""
    passed: List[str]
    not_tested: Dict[str, str]      # {request: why its pass says nothing}
    code: int
    said: str


def _untested(request: str, answers: Dict[str, Dict[int, int]]) -> str:
    """Why the pass of a saved request says nothing about its finding, or "". Each step of
    it has to have reached the API, as it did when the finding was recorded."""
    doc = _json(request)
    for step in doc["sequence"]:
        now = set(answers.get(str(step.get("operation") or doc.get("operation")), ()))
        if not now:
            return NOT_RECORDED
        was = (step.get("response") or {}).get("status_code")
        away = sorted(now.intersection(_NOT_THE_API) - {was})
        gone = sorted(now.intersection(_NOT_THERE) - {was})
        if gone:
            return ("the API answered HTTP %d: what the request asks for is not there now, so "
                    "nothing was tested" % gone[0])
        if away:
            return ("the API answered HTTP %d in place of running it, so nothing was tested"
                    % away[0])
        failing = sorted(s for s in now if s >= 400)
        if failing and isinstance(was, int) and was < 400:
            return ("the API answered HTTP %d where it answered HTTP %d before, so nothing was "
                    "tested" % (failing[0], was))
    return ""


class _Sender:
    """Sends saved requests again, to this run's target only, within one budget."""

    def __init__(self, ctx: RunContext, raw_dir: str, extra_args: List[str]) -> None:
        self.raw_dir, self.login = raw_dir, _login_args(extra_args)
        self.ends = time.monotonic() + ALL_REPLAYS
        self.sent = 0
        self._scope, self._target = Scope(ctx.target), ctx.target

    def aims_elsewhere(self, path: str) -> bool:
        """Whether a saved request, or the schema it is checked against, is on another
        host. One that cannot be read is: nothing says where it goes."""
        doc, about = _json(path), _json(os.path.join(os.path.dirname(path), _MANIFEST))
        try:
            urls = [step["url"] for step in doc["sequence"]] + [about["schema_location"]]
            urls += [about["base_url"]] if about.get("base_url") else []
            return not all(self._scope.holds(at.hostname or "", port_of(at))
                           for at in (urlparse(str(u)) for u in urls))
        except (KeyError, TypeError, ValueError, AttributeError):
            return True

    def send(self, paths: List[str]) -> _Sent:
        """Send saved requests again. They are sent from a copy: `replay` deletes a request
        that passed, and that is how it is known. The exit code is 0 as well for a file it
        could not read (4.36.3)."""
        left = min(ONE_REPLAY if len(paths) == 1 else ALL_REPLAYS, self.ends - time.monotonic())
        if left < 1:
            return _Sent([], {}, TIMED_OUT, NO_TIME)
        with tempfile.TemporaryDirectory(prefix="squawk-replay-") as top:
            work, said = os.path.join(top, "saved"), os.path.join(top, "said.json")
            os.mkdir(work)
            shutil.copyfile(os.path.join(os.path.dirname(paths[0]), _MANIFEST),
                            os.path.join(work, _MANIFEST))
            copies = {p: os.path.join(work, os.path.basename(p)) for p in paths}
            for src, copy in copies.items():
                shutil.copyfile(src, copy)
            self.sent += len(paths)
            what = copies[paths[0]] if len(paths) == 1 else work
            code, out, err = run_cmd(["schemathesis", "--no-color", "replay", *self.login, what],
                                     self.raw_dir, int(left), guard_env(self._target, top, said))
            answers = what_it_said(said).answers
            gone = [p for p, copy in copies.items() if not os.path.exists(copy)]
            why = {p: _untested(p, answers) for p in gone}
        return _Sent([p for p in gone if not why[p]], {p: w for p, w in why.items() if w},
                     code, out + err)

    def one(self, path: str) -> Tuple[str, str]:
        """("failed" | "passed" | "unknown", why unknown) for one saved request."""
        if self.aims_elsewhere(path):
            return "unknown", OTHER_HOST
        try:
            sent = self.send([path])
        except OSError as exc:
            return "unknown", "its saved request could not be read: %s" % (exc.strerror or exc)
        if sent.passed and sent.code == 0:
            return "passed", ""
        if sent.code == 1 and _JUDGED in sent.said:
            return "failed", ""
        return "unknown", NO_TIME if sent.said == NO_TIME else (
            "its request could not be tested again: %s"
            % (sent.not_tested.get(path) or _reason(sent.code, sent.said)))


def _reason(code: int, said: str) -> str:
    """Why a replay could not judge a request, in the scanner's own words."""
    if code == TIMED_OUT:
        return "no answer within %d seconds" % ONE_REPLAY
    told = re.search(r"^\s*! ERROR[^\n]*\n(.+?)(?:^=|\Z)", said, re.S | re.M)
    if told:
        return _one_line(told.group(1))[:200]
    if code == 0:
        return "Schemathesis could not read it"
    return _one_line(said.strip().splitlines()[-1] if said.strip() else "exit code %d" % code)[:200]


def _login_args(extra_args: List[str]) -> List[str]:
    """The login options among a profile's extra arguments."""
    out: List[str] = []
    for i, arg in enumerate(extra_args):
        if arg in _LOGIN_FLAGS:
            out += extra_args[i:i + 2]
        elif arg.startswith(tuple(f + "=" for f in _LOGIN_FLAGS)):
            out.append(arg)
    return out


def _judge(before: Open, sender: _Sender) -> Tuple[str, str]:
    """What sending a missing finding's requests again says of it: "failed" with a mark
    for `_marked`, "passed", or "unknown" with the reason. It is fixed only when every
    request passes, and only when a pass means something."""
    if not before.requests:
        return "unknown", NO_REQUEST
    unknown = ""
    for path in before.requests:
        got, why = sender.one(path)
        if got == "failed":
            once_more = sender.one(path)[0]
            return "failed", {"failed": REPEATS, "passed": COMES_AND_GOES}.get(once_more, "")
        unknown = unknown or why
    if unknown:
        return "unknown", unknown
    detail = before.finding.get("detail") or {}
    if detail.get(COMES_AND_GOES):
        return "unknown", CAME_AND_WENT
    if not detail.get(REPEATS) and before.scans < 2:
        return "unknown", SEEN_ONCE
    return "passed", ""


def carried(before: Open, not_seen: str = "") -> Finding:
    """An earlier run's finding, for this run: seen by its own request, or `not_seen`
    with the reason."""
    f = before.finding
    detail = {k: v for k, v in (f.get("detail") or {}).items()
              if k not in ("not_seen", "last_seen_run", "sent_again")}
    if not_seen:
        last = (f.get("detail") or {}).get("last_seen_run") or before.run_id
        detail.update(not_seen=not_seen, last_seen_run=last)
    else:
        detail["sent_again"] = True
    return Finding(str(f.get("scanner")), str(f.get("identity")), str(f.get("severity")),
                   str(f.get("title")), str(f.get("path") or ""), detail)


def _sent_once_more(mine: Dict[str, List[str]], sender: _Sender) -> Tuple[Set[str], Set[str]]:
    """The findings of this scan with a request that passes when it is sent once more, and
    those whose requests were all judged. One process for each folder the scanner saved to, as
    a rule one."""
    folders: Dict[str, List[str]] = {}
    for path in sorted({p for paths in mine.values() for p in paths}):
        if not sender.aims_elsewhere(path):
            folders.setdefault(os.path.dirname(path), []).append(path)
    gone: Set[str] = set()
    judged: Set[str] = set()
    for paths in folders.values():
        try:
            sent = sender.send(paths)
        except OSError as exc:
            sent = _Sent([], {}, 1, str(exc))
        gone.update(sent.passed)
        if _JUDGED in sent.said:
            judged.update(set(paths) - set(sent.not_tested))
        else:
            LOG.warning("could not send the scan's own requests again: %s",
                        _one_line(sent.said)[:200])
    return ({i for i, paths in mine.items() if gone.intersection(paths)},
            {i for i, paths in mine.items() if not set(paths) - judged})


def _marked(f: Finding, mark: str) -> Finding:
    """The finding with what a later pass of its request may be taken to mean. Once it has
    come and gone, it stays marked so for as long as it is open."""
    detail = dict(f.detail or {})
    if mark and not detail.get(COMES_AND_GOES):
        detail.pop(REPEATS, None)
        detail[mark] = True
    return f._replace(detail=detail)


def _carry(requests: Dict[str, List[str]], raw_dir: str) -> None:
    """Copy the requests of the open findings into this run. Those the scanner saved
    here are here already."""
    here = os.path.join(raw_dir, REPLAYS_DIR)
    index: Dict[str, str] = {}
    for ident, paths in sorted(requests.items()):
        if not paths:
            continue
        index[ident] = "%03d" % (len(index) + 1)
        folder = os.path.join(here, index[ident])
        os.makedirs(folder, mode=0o700)
        shutil.copyfile(os.path.join(os.path.dirname(paths[0]), _MANIFEST),
                        os.path.join(folder, _MANIFEST))
        for path in paths[:MAX_REQUESTS]:
            shutil.copyfile(path, os.path.join(folder, os.path.basename(path)))
        if len(paths) > MAX_REQUESTS:
            LOG.warning("%s: kept %d of its %d saved requests", ident, MAX_REQUESTS, len(paths))
    if index:
        with open(os.path.join(here, _INDEX), "w", encoding="utf-8") as fh:
            json.dump(index, fh, indent=2, sort_keys=True)


def _notes(record: Dict[str, Any]) -> List[str]:
    """What the stage line says of the findings that were open."""
    notes = []
    if record["failed_again"]:
        notes.append("%d of them not hit by this scan, and failed when the saved request was "
                     "sent again" % len(record["failed_again"]))
    if record["not_seen"]:
        notes.append("%d of them not seen this time and still open" % len(record["not_seen"]))
    if record["fixed"]:
        notes.append("%d from before fixed: the saved request passed" % len(record["fixed"]))
    return notes


def _why_unjudged(ident: str, was: dict, report: dict) -> str:
    """Why this run of a probe that logs in could not have found `ident` again, or ""."""
    check, _, place = ident.partition(":")
    left_out = report.get("not_tested")
    if ident not in (report.get("judged") or []):
        why = left_out.get(check) if isinstance(left_out, dict) else ""
        return "this run did not check %s for it%s" % (
            place or "the app", " (%s)" % why if why else "")
    said = str((was.get("detail") or {}).get("description") or "")
    if OPERATOR_KEY in said and not report.get("operator_keys"):
        return "it was found with a key given to that run, and this one was given none"
    if AS_NOBODY in said and report.get("configured"):
        return "it was found with no login, and this run used one"
    return ""


def keep_unjudged(found: List[Finding], tool: str, ctx: RunContext, report_path: str
                  ) -> Tuple[List[Finding], Dict[str, str]]:
    """The open findings that a probe that logs in did not look for this time, and
    {identity: why}. What it checks comes from the environment and from what the app lets it
    do, so a check that did not run read as a fix."""
    report = _json(report_path)
    report = report if isinstance(report, dict) else {}
    me = {"run_id": os.path.basename(os.path.abspath(ctx.run_dir)), "service": ctx.service,
          "scope": ctx.scope, "target": ctx.target}
    before = open_before(ctx.evidence_root, me, tool)
    kept, why = [], {}
    for ident in sorted(set(before) - {f.identity for f in found}):
        reason = _why_unjudged(ident, before[ident].finding, report)
        if reason:
            why[ident] = reason
            kept.append(carried(before[ident], reason))
    return kept, why


def settle_missing(found: List[Finding], tool: str, ctx: RunContext, report_path: str,
                   extra_args: Optional[List[str]] = None) -> Settled:
    """Decide each finding that was open on this target and is not in this scan."""
    if tool not in REPLAYED_SCANNERS:
        raise ValueError("%s saves no request to send again" % tool)
    began = time.monotonic()
    raw_dir = os.path.dirname(report_path)
    me = {"run_id": os.path.basename(os.path.abspath(ctx.run_dir)), "service": ctx.service,
          "scope": ctx.scope, "target": ctx.target}
    before = open_before(ctx.evidence_root, me, tool)
    here = {f.identity for f in found}
    sender = _Sender(ctx, raw_dir, extra_args or [])
    record: Dict[str, Any] = {"failed_again": [], "fixed": [], "not_seen": {}}
    kept: List[Finding] = []
    keep: Dict[str, List[str]] = {}
    for ident in sorted(set(before) - here):
        got, why = _judge(before[ident], sender)
        if got == "passed":
            record["fixed"].append(ident)
            continue
        if got == "failed":
            record["failed_again"].append(ident)
            kept.append(_marked(carried(before[ident]), why))
        else:
            record["not_seen"][ident] = why
            kept.append(carried(before[ident], why))
        keep[ident] = before[ident].requests
    mine = saved_requests(raw_dir, report_path)
    passing, judged = _sent_once_more({i: p for i, p in mine.items() if i in here}, sender)
    marks = {**dict.fromkeys(judged, REPEATS), **dict.fromkeys(passing, COMES_AND_GOES)}
    for ident in here.intersection(before):
        # Another way this finding failed before, which this scan did not hit.
        have = {os.path.basename(p) for p in mine.get(ident, [])}
        keep[ident] = [p for p in before[ident].requests if os.path.basename(p) not in have]
        if (before[ident].finding.get("detail") or {}).get(COMES_AND_GOES):
            marks[ident] = COMES_AND_GOES
    _carry(keep, raw_dir)
    own = [_marked(f, marks.get(f.identity, "")) for f in found] + kept
    record.update(comes_and_goes=sorted(f.identity for f in own
                                        if (f.detail or {}).get(COMES_AND_GOES)),
                  requests=sender.sent,
                  seconds=round(time.monotonic() - began, 1))
    return Settled(own, record, _notes(record))


__all__ = [
    'ALL_REPLAYS',
    'CAME_AND_WENT',
    'COMES_AND_GOES',
    'MAX_REQUESTS',
    'NOT_RECORDED',
    'NO_REQUEST',
    'NO_TIME',
    'ONE_REPLAY',
    'OTHER_HOST',
    'REPEATS',
    'REPLAYS_DIR',
    'SEEN_ONCE',
    'Open',
    'Settled',
    'carried',
    'keep_unjudged',
    'open_before',
    'saved_requests',
    'settle_missing',
]
