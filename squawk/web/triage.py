"""`/triage`: decide on each finding; the decision goes to the ledger."""

from typing import Dict, List, Optional, Tuple

from squawk.baselines import baseline_identity_set
from squawk.core import SEVERITY_ORDER
from squawk.decisions import OTHER_VALUE, current_decisions, decisions_to_repeat, summarize
from squawk.evidence import list_runs, load_findings
from squawk.markup import SEV_COLORS, SEV_MARKS, E, empty_state, script_json, static_text
from squawk.scanners import rule_of
from squawk.web.layout import _fmt_run_time, _short_target
from squawk.web.parts import engagement_scope

_TRIAGE_JS = static_text("triage.js")


def _first_of(items: List[dict], keys: Tuple[str, ...], cap: int = 600) -> str:
    """The first non-empty value for any of these keys across a group's
    findings. Grouped rows share an advisory, so its description and its fix
    are the same for every member; the first one that has it speaks for all."""
    for f in items:
        det = f.get("detail") or {}
        for key in keys:
            val = str(det.get(key, "") or "").strip()
            if val:
                return val[:cap]
    return ""


def _triage_payload(ordered: List[dict], cur: Dict[Tuple[str, str], dict]) -> str:
    """The triage page's findings, one entry per scanner and rule, as JSON
    that is safe inside its <script> block."""
    return script_json([
        {"scanner": d["scanner"], "rule": d["rule"], "title": d["title"],
         "severity": d["severity"], "n": len(d["items"]),
         "filed": d["filed"] == len(d["items"]),
         "ids": [f["identity"] for f in d["items"]],
         "state": summarize([cur.get((d["scanner"], f["identity"])) for f in d["items"]]),
         "paths": sorted({f["path"] for f in d["items"] if f["path"]})[:6],
         # What a reader needs to decide, not just where it is. Expanding a row
         # used to show a list of bare paths, which is the finding without the
         # reason for it: a finding with no fix line is a complaint, and one
         # with no evidence is an assertion.
         "what": _first_of(d["items"], ("description", "what")),
         "fix": _first_of(d["items"], ("remediation", "fix", "solution")),
         "evidence": _first_of(d["items"], ("evidence", "attack", "code")),
         "ref": _first_of(d["items"], ("reference", "url"))}
        for d in ordered])


def _repeat_note(findings: List[dict], again: Dict[Tuple[str, str], dict]) -> str:
    """Which findings an older decision no longer covers, and why, or ""."""
    every = [ev for ev in (again.get((f["scanner"], f["identity"])) for f in findings) if ev]
    out = ""
    for held, why in (
            ([ev for ev in every if ev.get(OTHER_VALUE)],
             "The secret there is not the one that was decided on."),
            ([ev for ev in every if not ev.get(OTHER_VALUE)],
             "Up to 0.18.0 this page showed a cloud stage as one row, under the title of its "
             "first rule, and one mark decided every rule in it.")):
        if held:
            newest = max(held, key=lambda ev: str(ev.get("at", "")))
            out += (
                "<div class='banner'><b>%d finding(s) here need deciding again.</b> %s The "
                "newest such mark, <b>%s</b> by %s on %s, does not count. It stays in the "
                "record.</div>"
                % (len(held), why, E(str(newest.get("status", ""))),
                   E(str(newest.get("who", ""))), E(_fmt_run_time(str(newest.get("at", ""))))))
    return out


def view_triage(root: str, run_id: Optional[str],
                engagement: Optional[str] = None,
                target: Optional[str] = None) -> str:
    """Group findings by DECISION, not by row: one advisory affecting four
    packages is one decision showing '4 items'. Anything matching a posted
    baseline is hidden as already filed, with a count and a way to show it."""
    runs = list_runs(root)
    if not runs:
        return ("<h1>Triage</h1><p class='sub'>Decide once per advisory, not "
                "once per row.</p>"
                + empty_state("triage", "Nothing to triage",
                              "Run a scan first — its findings queue up here.",
                              "<a class='btn' href='/scan'>Run a scan</a>"))
    all_runs = runs
    runs, engagement, target, scope_controls = engagement_scope(
        root, runs, engagement, target)
    # An unknown run id is a bad request, not a reason to show a different run.
    # Silently substituting one made the header assert a run nobody asked for.
    # A valid run pushed out of scope by an engagement switch is the exception:
    # show the newest in scope rather than a dead end.
    man = next((m for m in runs if m["run_id"] == run_id), None) if run_id else (
        runs[0] if runs else None)
    if man is None and run_id and any(m["run_id"] == run_id for m in all_runs):
        man = runs[0] if runs else None
    if man is None:
        return ("<h1>No such run</h1>" + empty_state(
            "findings", "That run id is not on record",
            "The id in the address does not match any run in this evidence "
            "root. Nothing was substituted for it.",
            "<a class='btn' href='%s'>Newest run</a>" % '/triage'))
    findings = load_findings(man["_dir"])
    baseline = baseline_identity_set(root)
    # What has been decided about these findings, from the ledger: every mark
    # ever recorded for this target, latest per identity.
    cur = current_decisions(root, man.get("target", ""))

    # decision key: the advisory/rule (first identity segment) per scanner
    decisions: Dict[Tuple[str, str], dict] = {}
    for f in findings:
        key = (f["scanner"], rule_of(f))
        d = decisions.setdefault(key, {
            "scanner": f["scanner"], "rule": key[1], "title": f["title"],
            "severity": f["severity"], "items": [], "filed": 0})
        d["items"].append(f)
        if SEVERITY_ORDER.index(f["severity"]) < SEVERITY_ORDER.index(d["severity"]):
            d["severity"] = f["severity"]
        if f["identity"] in baseline.get(f["scanner"], set()):
            d["filed"] += 1

    ordered = sorted(decisions.values(), key=lambda d: (
        SEVERITY_ORDER.index(d["severity"]), -len(d["items"])))
    filed_hidden = sum(1 for d in ordered if d["filed"] == len(d["items"]))

    picker = "".join(
        "<option value='%s'%s>%s · %s · %s</option>"
        % (E(m["run_id"]), " selected" if m["run_id"] == man["run_id"] else "",
           E(_short_target(m.get("target", ""))), E(m.get("service_label", "")),
           E(_fmt_run_time(m["run_id"])))
        for m in runs)

    payload = _triage_payload(ordered, cur)

    sev_json = script_json({s: SEV_COLORS[s] for s in SEVERITY_ORDER})
    marks_json = script_json(SEV_MARKS)

    filed_banner = (
        "<div class='banner'>%d decision(s) match the posted baseline and are "
        "hidden as <b>already filed</b>. <a href='#' id='showfiled'>Show them "
        "anyway</a>. <span class='muted'>A match means this exact identity was "
        "filed — not necessarily from this target.</span></div>" % filed_hidden
        if filed_hidden else "") + _repeat_note(
            findings, decisions_to_repeat(root, man.get("target", "")))

    return (
        "<h1>Triage</h1>"
        "<p class='sub'>Run: <b>%s</b> &middot; %s &middot; %s</p>"
        "<p class='sub'>One row per decision. <span class='mono'>j/k</span> move · "
        "<span class='mono'>x</span> select · <span class='mono'>a</span> all open · "
        "<span class='mono'>r</span> reviewed · <span class='mono'>f</span> flagged · "
        "<span class='mono'>s</span> skipped · <span class='mono'>o</span> reopen · "
        "<span class='mono'>n</span> note. Every mark is recorded in the evidence "
        "store with who, when and why, and shows on every later run of this "
        "target. The markdown is an export of that record.</p>"
        "<form method='get' action='/triage' class='card tight' "
        "style='margin-bottom:1rem'>"
        "%s<select name='run' onchange='this.form.submit()'>%s</select> "
        "<button type='button' class='btn ghost' id='finish'>Finish → markdown"
        "</button></form>%s"
        "<div class='banner' id='dmsg' style='display:none'></div>"
        "<div class='card tight'><table id='tq'><thead><tr><th></th>"
        "<th>Severity</th><th>Decision</th><th>Items</th><th>Status</th></tr>"
        "</thead><tbody></tbody></table></div>"
        "<div class='card' id='out' style='display:none'><h3>Paste-ready "
        "report</h3><textarea id='md' class='mono' style='width:100%%;"
        "min-height:220px;background:var(--panel-2);color:var(--ink);"
        "border:1px solid var(--line-2);border-radius:8px;padding:.7rem'>"
        "</textarea></div>"
        "<script>\n"
        "var DECISIONS=%s,SEV=%s,MARKS=%s,RUN=%s;\n"
        "%s</script>"
        % (E(_short_target(man.get("target", ""))),
           E(man.get("service_label", "")), E(_fmt_run_time(man["run_id"])),
           scope_controls, picker, filed_banner, payload, sev_json, marks_json,
           script_json(man["run_id"]), _TRIAGE_JS))


__all__ = ["view_triage"]
