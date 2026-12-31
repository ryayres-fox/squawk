"""SARIF 2.1.0 for one run.

The format everything else in this category speaks, and the reason to speak it
is not compatibility for its own sake: SARIF already has the vocabulary for the
one thing this tool insists on. A scanner that ran and read nothing is
`invocations[].executionSuccessful = false` with a notification saying what it
examined. A correlation that could not be evaluated is a result with
`kind = "notApplicable"` and `level = "none"` — present, counted, and not a
finding. Both survive the trip into GitHub code scanning, which is where a
reader of this output actually lives.

One SARIF `run` per scanner, not one per Squawk run. A SARIF run has exactly
one `tool.driver`, and collapsing five scanners into one driver is the same
flattening that loses which tool read what — the thing the ledger exists to
keep. `automationDetails.id` says which SARIF run of the last document each one
replaces (`_id`), and ends with the Squawk run id, so they regroup.

Nothing here reaches back into a scanner's raw output: it reads the manifest
and the normalised findings, which are the two things already scrubbed of
matched credentials.
"""
import hashlib
import re
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlparse

from squawk.core import __version__, mask_account, redact_identifiers
from squawk.evidence import remediation_timeline
from squawk.replays import carried, open_before

__all__ = [
    'KIND_NOT_APPLICABLE',
    'LEVEL',
    'NOT_ANSWERED',
    'SARIF_SCHEMA',
    'SARIF_VERSION',
    'sarif_document',
    'still_open',
    'why_no_scan',
]

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

#: SARIF has four levels and this tool has six severities. The mapping is
#: lossy in one direction only: `critical` and `high` both become `error`,
#: because SARIF has nothing above error, and the original severity travels
#: in `properties.severity` so nothing is actually lost.
LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "none",
    "unknown": "none",
}

#: What SARIF calls a rule that was not evaluated. The spec requires `level`
#: to be "none" once `kind` is anything but "fail", which is exactly the shape
#: this tool wants: counted, visible, and not a finding.
KIND_NOT_APPLICABLE = "notApplicable"

#: Why a result of an earlier run is in the document of this one.
NOT_ANSWERED = "its scanner did not finish, or did not read its file"


def _artifact_location(path: str) -> Dict[str, Any]:
    """A finding's location. Relative where the finding is relative, which is
    what a stable identity already guarantees; an absolute path or a URL is
    passed through as a URI so a DAST finding still points somewhere."""
    if "://" in path:
        return {"uri": quote(path, safe="%/:?#[]@!$&'()*+,;=~")}
    return {"uri": quote(path, safe="/@+,=~") or "unknown"}


def _located(man: Dict[str, Any], finding: Dict[str, Any]) -> Dict[str, Any]:
    """The finding with a location a SARIF reader can use. A web finding's
    path (`/metrics`) is read by code-scanning tools as a file in the
    repository; for a url-scope run it becomes the full URL, which is a valid
    absolute URI and says where the finding is."""
    path = str(finding.get("path") or "")
    target = str(man.get("target") or "")
    if man.get("scope") == "url" and path.startswith("/") and "://" in target:
        return dict(finding, path=target.rstrip("/") + path)
    # An open port (`tcp/21`, from nmap) is a place on a host, not a file.
    port = re.fullmatch(r"(tcp|udp)/(\d+)", path)
    if man.get("scope") == "url" and port:
        host = urlparse(target if "://" in target else "http://" + target).hostname or target
        if ":" in host:
            host = "[%s]" % host        # an IPv6 literal, bracketed as in a URL
        return dict(finding, path="%s://%s:%s" % (port.group(1), host, port.group(2)))
    return finding


def _result_for(finding: Dict[str, Any], rule_index: int) -> Dict[str, Any]:
    sev = (finding.get("severity") or "unknown").lower()
    detail = finding.get("detail") or {}
    out: Dict[str, Any] = {
        "ruleId": detail.get("rule") or finding.get("identity") or "squawk",
        "ruleIndex": rule_index,
        "level": LEVEL.get(sev, "none"),
        "kind": "fail",
        "message": {"text": redact_identifiers(finding.get("title") or "")},
        "locations": [{"physicalLocation": {
            "artifactLocation": _artifact_location(finding.get("path") or "")}}],
        "partialFingerprints": _fingerprints(str(finding.get("identity") or "")),
        "properties": {"severity": sev, "scanner": finding.get("scanner") or ""},
    }
    if detail.get("not_seen"):
        out["message"]["text"] += " (not seen in this scan, still open: %s)" % (
            redact_identifiers(str(detail["not_seen"])))
    line = detail.get("line")
    if isinstance(line, int) and line > 0:
        out["locations"][0]["physicalLocation"]["region"] = {"startLine": line}
    return out


def _fingerprints(identity: str) -> Dict[str, str]:
    """What the same result carries in each document. GitHub reads `primaryLocationLineHash`
    and no other name, and without it one finding can become a new alert with each scan."""
    return {"squawkIdentity/v1": identity,
            "primaryLocationLineHash": "%s:1" % hashlib.sha256(
                identity.encode("utf-8", "surrogateescape")).hexdigest()[:16]}


def _id(man: Dict[str, Any], stage: str) -> Dict[str, str]:
    """`squawk/SERVICE/STAGE/RUN`. GitHub takes all before the last slash as the category,
    and a new upload closes the alerts of the last one in its category. The run id used to
    stand first, so each scan had a category of its own and no alert ever closed.

    Two targets of one service must not close each other's alerts, so a target that is not
    a folder is in it, as a hash of what this document already shows of it. A folder is not:
    a checkout may stand somewhere else tomorrow."""
    service = str(man.get("service") or "scan")
    if man.get("scope") not in ("repo", "dir", None):
        shown = redact_identifiers(str(man.get("target") or ""))
        service += "-" + hashlib.sha256(shown.encode("utf-8", "surrogateescape")).hexdigest()[:8]
    return {"id": "squawk/%s/%s/%s" % (service, stage.replace("/", "-"), man.get("run_id") or "")}


def _rules_for(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One descriptor per rule id, in first-seen order, so `ruleIndex` is
    stable within a document."""
    rules: List[Dict[str, Any]] = []
    seen: Dict[str, int] = {}
    for f in findings:
        detail = f.get("detail") or {}
        rid = detail.get("rule") or f.get("identity") or "squawk"
        if rid in seen:
            continue
        seen[rid] = len(rules)
        desc = redact_identifiers(detail.get("description") or f.get("title") or "")
        rule: Dict[str, Any] = {"id": rid, "name": rid,
                                "shortDescription": {"text": redact_identifiers(
                                    f.get("title") or rid)}}
        if desc:
            rule["fullDescription"] = {"text": desc}
        if detail.get("remediation"):
            rule["help"] = {"text": redact_identifiers(detail["remediation"])}
        # One address, which is all the field may hold; a finding can cite several.
        address = re.search(r"https?://[^\s,<>\"]+", str(detail.get("reference") or ""))
        if address:
            rule["helpUri"] = address.group(0)
        rules.append(rule)
    return rules


def _invocation(row: Dict[str, Any]) -> Dict[str, Any]:
    """What this stage did, in SARIF's own words.

    `executionSuccessful` is false for anything but `ok`, which is the point:
    a stage that was skipped, errored, or ran and read nothing must not present
    as a successful scan that found nothing. The denominator rides along as a
    notification rather than being dropped, because SARIF has nowhere else to
    put "examined 0 resources" and dropping it is the defect.
    """
    status = row.get("status") or "skipped"
    cov = row.get("coverage") or {}
    inv: Dict[str, Any] = {
        "executionSuccessful": status == "ok",
        "properties": {"squawkStatus": status},
    }
    text = redact_identifiers(row.get("detail") or "")
    if text:
        inv["toolExecutionNotifications"] = [{
            "level": "note" if status == "ok" else "warning",
            "message": {"text": text},
            "properties": {
                "examined": cov.get("examined"),
                "unit": cov.get("unit"),
                "skipped": cov.get("skipped"),
                "errors": cov.get("errors"),
            },
        }]
    return inv


def _driver(tool: str, rules: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "name": tool,
        "informationUri": "https://github.com/ryayres-fox/squawk",
        "rules": rules,
        "properties": {"orchestratedBy": "squawk", "squawkVersion": __version__},
    }


def _name_of(corr: Dict[str, Any]) -> str:
    """The identity a correlation has as a finding (`analysis.correlation_findings`)."""
    return "correlation:%s:%s" % (corr.get("key"), corr.get("resource") or "")


def _correlation_results(corrs: List[Dict[str, Any]],
                         rule_index: int) -> List[Dict[str, Any]]:
    """A correlation, including the ones that could not be evaluated.

    This is the reason to emit SARIF at all. A rule whose member scanner was
    silent is `kind = notApplicable`, `level = none` — it appears in the
    document, with the sentence saying which leg was not read. Every other
    tool in this category renders the correlations that fired and is silent
    about the ones it could not check, which is the defect one layer up.
    """
    out: List[Dict[str, Any]] = []
    for c in corrs:
        state = c.get("state") or "unknown"
        sev = (c.get("severity") or "unknown").lower()
        evaluated = state not in ("unknown", "not-applicable")
        out.append({
            "ruleId": c.get("key") or "correlation",
            "ruleIndex": rule_index,
            "kind": "fail" if evaluated else KIND_NOT_APPLICABLE,
            "level": LEVEL.get(sev, "none") if evaluated else "none",
            "message": {"text": redact_identifiers(
                "%s — %s" % (c.get("title") or "", c.get("why") or ""))},
            "locations": [{"physicalLocation": {
                "artifactLocation": _artifact_location("correlation")}}],
            "partialFingerprints": _fingerprints(_name_of(c)),
            "properties": {
                "squawkState": state,
                "severity": sev,
                "members": [m for m in (c.get("members") or [])],
            },
        })
    return out


def why_no_scan(man: Dict[str, Any]) -> str:
    """Why a run is no finished scan at all, or "". One whose stages have gaps is: each stage
    says so itself."""
    if man.get("aborted"):
        return "it was stopped (%s)" % (man.get("aborted_reason") or "it never finished")
    if not [row for row in man.get("ledger") or [] if row.get("tool") != "correlation"]:
        return "no stage of it is on record"
    return ""


def _stopped_run(man: Dict[str, Any], why: str) -> Dict[str, Any]:
    """The run of `squawk` itself, for a scan that was stopped. A document with no runs, or
    with only the stages that had finished, reads as a clean scan."""
    return {
        "tool": {"driver": _driver("squawk", [])},
        "invocations": [{
            "executionSuccessful": False,
            "properties": {"squawkStatus": "aborted" if man.get("aborted") else "empty"},
            "toolExecutionNotifications": [{"level": "error", "message": {
                "text": redact_identifiers("This run is not a finished scan: %s." % why)}}]}],
        "results": [],
        "automationDetails": _id(man, "squawk"),
    }


def _scanner_runs(man: Dict[str, Any],
                  findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_tool: Dict[str, List[Dict[str, Any]]] = {}
    for f in findings:
        by_tool.setdefault(f.get("scanner") or "squawk", []).append(f)

    runs: List[Dict[str, Any]] = []
    for row in man.get("ledger") or []:
        tool = row.get("tool") or "unknown"
        if tool == "correlation":
            continue
        mine = by_tool.pop(tool, [])
        rules = _rules_for(mine)
        index = {r["id"]: i for i, r in enumerate(rules)}
        results = []
        for f in mine:
            detail = f.get("detail") or {}
            rid = detail.get("rule") or f.get("identity") or "squawk"
            results.append(_result_for(_located(man, f), index.get(rid, 0)))
        runs.append({
            "tool": {"driver": _driver(tool, rules)},
            "invocations": [_invocation(row)],
            "results": results,
            # A scanner that runs twice in one service has two of these.
            "automationDetails": _id(man, "-".join(filter(None, (tool, row.get("mode"))))),
            "properties": {"squawkService": man.get("service") or "",
                           "squawkScope": man.get("scope") or "",
                           "notCovered": man.get("not_covered") or ""},
        })

    by_tool.pop("correlation", None)        # `_correlation_run` has them
    # Anything the ledger did not name, so a finding cannot vanish because its
    # stage row was missing. Silence is the failure mode this whole tool is
    # about; it would be absurd to reintroduce it in the exporter.
    for tool, mine in sorted(by_tool.items()):
        rules = _rules_for(mine)
        index = {r["id"]: i for i, r in enumerate(rules)}
        runs.append({
            "tool": {"driver": _driver(tool, rules)},
            "invocations": [{"executionSuccessful": not man.get("aborted"),
                             "properties": {"squawkStatus": "unledgered"}}],
            "results": [_result_for(
                f, index.get((f.get("detail") or {}).get("rule")
                             or f.get("identity") or "squawk", 0)) for f in mine],
            "automationDetails": _id(man, tool),
        })
    return runs


def _correlation_run(man: Dict[str, Any], corrs: List[Dict[str, Any]],
                     found: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The correlations of this run, and those of an earlier one that are still open."""
    told = {_name_of(c) for c in corrs}
    earlier = [f for f in found if f.get("identity") not in told]
    rules: List[Dict[str, Any]] = []
    index: Dict[str, int] = {}
    for rule in [*({"id": c.get("key") or "correlation", "name": c.get("key") or "correlation",
                    "shortDescription": {"text": c.get("title") or ""},
                    "help": {"text": c.get("fix") or ""}} for c in corrs), *_rules_for(earlier)]:
        if str(rule["id"]) not in index:
            index[str(rule["id"])] = len(rules)
            rules.append(rule)
    results: List[Dict[str, Any]] = []
    for c in corrs:
        results.extend(_correlation_results([c], index[str(c.get("key") or "correlation")]))
    results.extend(_result_for(f, index[(f.get("detail") or {}).get("rule")
                                        or f.get("identity") or "squawk"]) for f in earlier)
    return {"tool": {"driver": _driver("squawk-correlation", rules)},
            "invocations": [{"executionSuccessful": True}],
            "results": results,
            "automationDetails": _id(man, "correlation")}


def still_open(root: str, man: Dict[str, Any],
               found: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """What earlier runs found and this one says nothing about: its scanner failed, or could
    not read the file. GitHub closes each alert that a new upload does not hold, so without
    these a scan that broke would close them all."""
    here = {(f.get("scanner"), f.get("identity")) for f in found}
    open_now = {name for name, h in remediation_timeline(root, man).items()
                if h["status"] == "open"} - here
    out: List[Dict[str, Any]] = []
    for tool in sorted({str(row.get("tool")) for row in man.get("ledger") or []}):
        mine = sorted(i for t, i in open_now if t == tool)
        before = open_before(root, man, tool) if mine else {}
        out.extend(carried(before[i], NOT_ANSWERED)._asdict() for i in mine if i in before)
    return out


def sarif_document(man: Dict[str, Any],
                   findings: Optional[List[Dict[str, Any]]] = None
                   ) -> Dict[str, Any]:
    """One run as a SARIF 2.1.0 document."""
    findings = list(findings or [])
    runs = _scanner_runs(man, findings)
    stopped = why_no_scan(man)
    if stopped:
        runs.insert(0, _stopped_run(man, stopped))

    corrs = man.get("correlations") or []
    joined = [f for f in findings if f.get("scanner") == "correlation"]
    # Without a result too, or the alert of one that was put right would stay.
    if corrs or joined or "correlation" in {r.get("tool") for r in man.get("ledger") or []}:
        runs.append(_correlation_run(man, corrs, joined))

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": runs,
        "properties": {
            "squawkRun": man.get("run_id") or "",
            "squawkTarget": mask_account(man.get("target") or ""),
            "squawkService": man.get("service") or "",
            "squawkVersion": __version__,
        },
    }
