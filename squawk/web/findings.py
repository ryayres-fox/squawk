"""`/findings`: one run's findings, grouped, with what was resolved."""

from typing import Dict, List, Optional, Tuple

from squawk.analysis import _run_incomplete, accepted_lines, gap_accepted, squawk_check
from squawk.core import SEVERITY_ORDER, is_test_code, mask_account
from squawk.decisions import current_decisions, summarize
from squawk.evidence import (
    NAMES_SCHEMA,
    finding_history,
    history_entries,
    list_runs,
    load_findings,
)
from squawk.markup import E, empty_state, icon, sev_pill
from squawk.scanners import _real_evidence, rule_of
from squawk.web.layout import _fmt_run_time, _short_target, rescan_form
from squawk.web.parts import _detail_block, coverage_panel, engagement_scope, squawk_banner


def _accepted_note(man: dict) -> str:
    """The files this run did not read and somebody accepted, beside the words
    that call the run clean. It is clean but for these."""
    return "".join("<br><b>Not read:</b> %s." % E(line) for line in accepted_lines(man))


def resolved_block(timeline: Dict[Tuple[str, str], dict], persisted: bool) -> str:
    """What this target had fixed before this run, with the date each one went.

    It is built before the early returns on purpose. A run that found nothing
    because everything was fixed used to render as "this run recorded no
    findings", which is the same page a target with nothing to find shows, and
    it dropped the one thing the reader wanted: the list of what they fixed and
    when. Two different results must not print the same page."""
    resolved = sorted(((k, v) for k, v in timeline.items()
                       if v.get("status") == "resolved"),
                      key=lambda kv: (kv[1].get("resolved_on") or "", kv[0]),
                      reverse=True)
    if not resolved:
        return ""
    rows = "".join(
        "<tr><td class='mono' style='font-size:.75rem'>%s</td>"
        "<td class='mono' style='font-size:.72rem'>%s</td>"
        "<td style='white-space:nowrap'>%s</td>"
        "<td class='muted' style='font-size:.75rem;white-space:nowrap'>"
        "first %s &middot; last %s &middot; %d run%s</td></tr>"
        % (E(t), E(i), E(_fmt_run_time(v.get("resolved_on") or "")),
           E(_fmt_run_time(v.get("first_seen") or "")),
           E(_fmt_run_time(v.get("last_seen") or "")), v.get("runs", 0),
           "" if v.get("runs", 0) == 1 else "s")
        for (t, i), v in resolved[:200])
    return ("<details class='card tight' style='margin-top:.6rem' open><summary "
            "style='cursor:pointer'>Resolved before this run &mdash; %d, with dates"
            "%s</summary><p class='muted' style='font-size:.8rem;margin:.5rem 0'>"
            "Present in an earlier run of this target and absent from a later one "
            "in which the same scanner ran. A scanner that did not run resolves "
            "nothing. Dated to the first run it was missing from.%s</p>"
            "<div style='overflow-x:auto'><table><thead><tr><th>Scanner</th>"
            "<th>Identity</th><th>Resolved on</th><th>Seen</th></tr></thead>"
            "<tbody>%s</tbody></table></div></details>"
            % (len(resolved),
               "" if len(resolved) <= 200 else " (first 200 shown)",
               "" if persisted else " Reconstructed now: this run predates the "
                                    "history file.",
               rows))


def _more_than_recorded(man: dict, findings: List[dict]) -> str:
    """Why this page lists more findings than the run's own count, or ""."""
    recorded = (man.get("counts") or {}).get("total", 0)
    if man.get("schema_version", 1) >= NAMES_SCHEMA or len(findings) <= recorded:
        return ""
    return ("<div class='card tight'>This run recorded <b>%d</b> finding(s), and this page "
            "lists <b>%d</b>. Up to 0.18.0 a failing API check was one finding for every "
            "operation it failed on. It is now one finding per operation. The run on disk "
            "is unchanged.</div>" % (recorded, len(findings)))


def _seen_cell(f: dict, h: Optional[dict], tl: dict) -> str:
    """When a finding was seen: `h` from `finding_history`, `tl` from the timeline. One
    this run holds and did not see says so, and why it is open."""
    detail = f.get("detail") or {}
    if detail.get("not_seen"):
        return ("<span class='silent'>not seen this time, still open &middot; last seen %s"
                "<br>%s</span>" % (E(_fmt_run_time(str(detail.get("last_seen_run") or ""))),
                                   E(str(detail["not_seen"]))))
    if tl.get("status") == "regressed":
        # Loud on purpose: it was gone and it is back. The dates are the evidence.
        return ("<span class='regress'>regressed &middot; resolved %s, back "
                "%s</span>" % (E(_fmt_run_time(tl.get("resolved_on") or "")),
                               E(_fmt_run_time(tl.get("regressed_on") or ""))))
    if not h or h["runs"] <= 1:
        return "<span class='muted'>first seen this run</span>"
    return ("<span class='muted'>seen in %d runs &middot; first %s"
            "</span>" % (h["runs"], E(_fmt_run_time(h["first"]))))


def _not_seen_note(findings: List[dict]) -> str:
    n = sum(1 for f in findings if (f.get("detail") or {}).get("not_seen"))
    return " &middot; %d of them not seen this time and still open" % n if n else ""


def view_findings(root: str, run_id: Optional[str],
                  sev_filter: Optional[str] = None,
                  scanner_filter: Optional[str] = None,
                  where: Optional[str] = None,
                  engagement: Optional[str] = None,
                  target: Optional[str] = None,
                  path_filter: Optional[str] = None) -> str:
    runs = list_runs(root)
    if not runs:
        return ("<h1>Findings</h1><p class='sub'>What a run found, grouped so one "
                "advisory is one row.</p>"
                + empty_state("findings", "No runs yet",
                              "Run a scan and its findings land here.",
                              "<a class='btn' href='/scan'>Run a scan</a>"))
    # Narrow the runs on offer by engagement then target before picking one.
    all_runs = runs
    runs, engagement, target, scope_controls = engagement_scope(
        root, runs, engagement, target)
    # An unknown run id is a bad request; a valid run pushed out of scope by an
    # engagement/target switch falls back to the newest in scope.
    man = next((m for m in runs if m["run_id"] == run_id), None) if run_id else (
        runs[0] if runs else None)
    if man is None and run_id and any(m["run_id"] == run_id for m in all_runs):
        man = runs[0] if runs else None
    if man is None:
        return ("<h1>No such run</h1>" + empty_state(
            "findings", "That run id is not on record",
            "The id in the address does not match any run in this evidence "
            "root. Nothing was substituted for it.",
            "<a class='btn' href='%s'>Newest run</a>" % '/findings'))
    findings = load_findings(man["_dir"])
    hist = finding_history(root, man)
    cur = current_decisions(root, man.get("target", ""))
    timeline, persisted = history_entries(root, man)
    fixed = resolved_block(timeline, persisted)
    n_resolved = sum(1 for v in timeline.values() if v.get("status") == "resolved")

    scanners = sorted({f["scanner"] for f in findings})
    matched = [f for f in findings
               if (not sev_filter or f["severity"] == sev_filter)
               and (not scanner_filter or f["scanner"] == scanner_filter)
               and (not path_filter or f.get("path") == path_filter)]
    # A finding about a test is not a finding about the product. Both are
    # recorded and both are counted; which set this page is showing is in the
    # address, so the number above expands to exactly these rows.
    #
    # Triage deliberately keeps both. Deciding once on a whole advisory is the
    # point of that page -- "skip bandit's assert rule in this target's tests"
    # is one decision, recorded once, and it follows the finding into every
    # later run. Splitting it there would make that decision twice.
    in_tests = [f for f in matched if is_test_code(f.get("path", ""))]
    in_product = [f for f in matched if not is_test_code(f.get("path", ""))]
    looking_at_tests = (where or "").lower() == "tests"
    shown = in_tests if looking_at_tests else in_product
    other = in_tests if not looking_at_tests else in_product

    def sel(name, current, options, label):
        opts = "".join("<option value='%s'%s>%s</option>"
                       % (E(o), " selected" if o == (current or "") else "",
                          E(o or label))
                       for o in ["", *list(options)])
        return ("<select name='%s' onchange='this.form.submit()'>%s</select>"
                % (name, opts))

    controls = (
        "<form method='get' action='/findings' class='card tight' "
        "style='display:flex;gap:.6rem;align-items:center;flex-wrap:wrap;"
        "margin-bottom:1rem'>"
        "%s<select name='run' onchange='this.form.submit()'>%s</select>%s%s"
        "<span class='muted' style='margin-left:auto;font-size:.82rem'>"
        "%s%d shown%s &middot; %d excluded as contamination</span></form>"
        % (scope_controls,
           "".join("<option value='%s'%s>%s &middot; %s &middot; %s</option>"
                   % (E(m["run_id"]),
                      " selected" if m["run_id"] == man["run_id"] else "",
                      E(_short_target(m.get("target", ""))),
                      E(m.get("service_label", "")),
                      E(_fmt_run_time(m["run_id"])))
                   for m in runs),
           sel("sev", sev_filter, list(SEVERITY_ORDER), "All severities"),
           sel("scanner", scanner_filter, scanners, "All scanners"),
           ("<input type='hidden' name='where' value='tests'>"
            if looking_at_tests else ""),
           len(shown),
           # The other set's count beside this one's, so the two numbers a
           # reader sees on this page and on the Overview reconcile at a
           # glance.
           (" &middot; %d in %s" % (len(other), "test code"
                                     if not looking_at_tests else "product code")
            if other else ""),
           man.get("counts", {}).get("excluded", 0)))

    head = ("<div style='display:flex;align-items:flex-start;justify-content:"
            "space-between;gap:1rem'><div><h1>Findings</h1>"
            "<p class='sub'>Run of <span class='mono'>%s</span>"
            " &middot; %s &middot; not covered: %s</p></div>"
            "<div style='display:flex;gap:.4rem;flex-wrap:wrap'>"
            "<a class='btn' href='/priority?run=%s' title='What to act on first, "
            "and why'>%s Priority</a>"
            "<a class='btn ghost' href='/compare?run=%s' title='What changed "
            "since the last run of this target'>%s Compare</a>"
            "<a class='btn ghost' href='/assets?run=%s' title='What exists in "
            "the scanned tree, and what was checked'>%s Assets</a>"
            "%s</div></div>%s"
            % (E(mask_account(man.get("target", ""))),
               E(man.get("service_label", "")),
               E(man.get("not_covered", "")), E(man["run_id"]), icon("priority"),
               E(man["run_id"]), icon("compare"),
               E(man["run_id"]), icon("scan"),
               rescan_form(man.get("service", ""), man.get("target", ""),
                           "Rescan this target"),
               squawk_banner(squawk_check(root, man)) + _more_than_recorded(man, findings)))

    if path_filter:
        # Drilled in from the Assets page to one file. Say so, with the way out.
        head += ("<div class='card tight' style='border-left:4px solid "
                 "var(--accent,var(--high))'>Findings in <code>%s</code> "
                 "&middot; <a href='/findings?run=%s'>all findings</a> &middot; "
                 "<a href='/assets?run=%s'>&larr; Assets</a></div>"
                 % (E(path_filter), E(man["run_id"]), E(man["run_id"])))

    if not shown:
        if man.get("aborted"):
            return head + controls + (
                "<div class='card tight' style='border-left:4px solid var(--gap)'>"
                "<b>This run was aborted</b> <span class='muted'>(%s) and recorded "
                "nothing. It is kept so the gap is visible; rescan the target for a "
                "result.</span></div>" % E(str(man.get("aborted_reason", ""))))
        if not findings:
            # No findings is only a clean result if the run also looked. Show
            # what ran (and a self-audit's passing checks) rather than a blank,
            # and show what was fixed to get here: a target cleared by work and
            # a target that never had anything are different results.
            lede = ("This run recorded no findings. That is a clean result only "
                    "because it looked &mdash; here is what ran.")
            if n_resolved:
                lede = ("This run recorded no findings, and %d were resolved "
                        "before it. That is a clean result only because it "
                        "looked &mdash; what was fixed, and what ran, are both "
                        "below." % n_resolved)
            if _run_incomplete(man):
                # No findings and a stage that could not look is not clean.
                # This said "only because it looked" over a table in which
                # nothing had.
                ledger = man.get("ledger") or []
                bad = [r for r in ledger
                       if (r.get("status") in ("gap", "error", "skipped") and not gap_accepted(r))
                       or ((r.get("coverage") or {}).get("examined") == 0)]
                fixed_part = (" %d were resolved before it, and the fixes are real; "
                              "the clean result is not." % n_resolved) if n_resolved \
                    else " That is a gap, not a clean result."
                lede = ("This run recorded no findings, <b>and it did not fully "
                        "look</b>: %d of %d stage(s) could not run or examined "
                        "nothing.%s Here is what ran and what did not%s."
                        % (len(bad), len(ledger), fixed_part,
                           ", and what was fixed" if n_resolved else ""))
            return (head + controls + "<p class='sub'>%s</p>" % (lede + _accepted_note(man))
                    + fixed + coverage_panel(man))
        other_set = in_tests if not looking_at_tests else in_product
        if other_set:
            side = ("test code" if not looking_at_tests else "product code")
            back = ("&amp;where=tests" if not looking_at_tests else "")
            # The count of THIS side before the filters, not `len(shown)`,
            # which is zero in this branch by construction and printed
            # "None of the 0 in product code".
            mine = sum(1 for f in findings
                       if is_test_code(f.get("path", "")) == looking_at_tests)
            return head + controls + empty_state(
                "findings", "Nothing here matches these filters",
                "This run holds %d finding(s). None of the %d in %s matches "
                "these filters, and %d are in the %s."
                % (len(findings), mine,
                   "product code" if not looking_at_tests else "test code",
                   len(other_set), side),
                "<a class='btn' href='/findings?run=%s%s'>Show the %d in %s</a>"
                % (E(man["run_id"]), back, len(other_set), E(side))) + fixed
        return head + controls + empty_state(
            "findings", "Nothing matches these filters",
            "This run holds %d finding(s); the filters above exclude them all."
            % len(findings)) + fixed

    # Where the other set is, said with its exact count and a link that shows
    # it. A finding moved behind a number is not a finding dropped (I12), and
    # the sentence has to work in both directions: on the test page it points
    # back at the product.
    elsewhere = ""
    if other:
        qs_other = ["run=%s" % man["run_id"]]
        if sev_filter:
            qs_other.append("sev=%s" % sev_filter)
        if scanner_filter:
            qs_other.append("scanner=%s" % scanner_filter)
        if not looking_at_tests:
            qs_other.append("where=tests")
        elsewhere = (
            "<div class='card tight' style='margin-bottom:.8rem'>"
            "<span style='font-size:.88rem'><a href='/findings?%s' "
            "style='color:inherit'><b class='mono'>%d</b></a> more finding(s) "
            "%s. %s</span></div>"
            % (E("&amp;".join(qs_other)).replace("&amp;amp;", "&amp;"),
               len(other),
               "are in this target's test code"
               if not looking_at_tests else "are in the product code",
               "An assert in a test is what a test is made of; the same line "
               "in shipped code is a finding. Both are recorded — this page "
               "shows the product first."
               if not looking_at_tests
               else "This page is showing the test code."))

    # One advisory is one row, grouped by (scanner, rule) — the same key Triage
    # uses, so the two pages never disagree on the count. Grouping by the message
    # text instead split one rule into several rows whenever its wording varied
    # by match (e.g. the mode in a file-permissions finding), and the "3 here / 4
    # in triage" that came from was exactly the confusion this removes.
    groups: Dict[Tuple[str, str], dict] = {}
    for f in shown:
        rule = rule_of(f)
        gk = (f["scanner"], rule)
        g = groups.setdefault(gk, {"scanner": f["scanner"], "rule": rule,
                                   "title": f["title"], "sev": f["severity"],
                                   "items": [], "detail": f.get("detail") or {}})
        g["items"].append(f)
        if SEVERITY_ORDER.index(f["severity"]) < SEVERITY_ORDER.index(g["sev"]):
            g["sev"] = f["severity"]
        if not g["detail"]:
            g["detail"] = f.get("detail") or {}

    # Worst severity first, then volume: the group to open first belongs at the
    # top, and volume alone would put the biggest pile of lows there instead.
    ordered = sorted(groups.values(),
                     key=lambda g: (SEVERITY_ORDER.index(g["sev"]), -len(g["items"])))

    blocks = []
    for g in ordered:
        # Method and Evidence are DAST fields; a SAST group leaves them empty,
        # and an always-blank column reads as broken. Show a column only when
        # some instance in the group has it.
        has_method = any((f.get("detail") or {}).get("method") for f in g["items"])
        has_ev = any(_real_evidence((f.get("detail") or {}).get("evidence"))
                     for f in g["items"])
        inst_rows = []
        for f in sorted(g["items"], key=lambda x: x["path"]):
            h = hist.get(f["identity"])
            seen = _seen_cell(f, h, timeline.get((f["scanner"], f["identity"])) or {})
            det = f.get("detail") or {}
            cells = ["<td class='mono' style='font-size:.78rem'>%s</td>"
                     % E(f["path"] or "/")]
            if has_method:
                cells.append("<td class='mono muted' style='font-size:.72rem'>%s"
                             "</td>" % E(str(det.get("method", ""))))
            if has_ev:
                cells.append("<td class='mono muted' style='font-size:.72rem'>%s"
                             "</td>" % E(_real_evidence(det.get("evidence"))[:80]))
            cells.append("<td style='font-size:.75rem'>%s</td>" % seen)
            cells.append("<td class='mono muted' style='font-size:.68rem'>%s</td>"
                         % E(f["identity"]))
            inst_rows.append("<tr>" + "".join(cells) + "</tr>")
        heads = ["<th>Path</th>"]
        if has_method:
            heads.append("<th>Method</th>")
        if has_ev:
            heads.append("<th>Evidence</th>")
        heads.append("<th>History</th><th>Identity</th>")
        n = len(g["items"])
        # The decision on this group, from the ledger, and any regression in
        # it: both belong on the summary line, because both change what the
        # reader does next.
        dec = summarize([cur.get((f["scanner"], f["identity"])) for f in g["items"]])
        n_reg = sum(1 for f in g["items"]
                    if (timeline.get((f["scanner"], f["identity"])) or {}).get("status")
                    == "regressed")
        chips = ""
        if n_reg:
            chips += "<span class='dchip regress'>%d regressed</span>" % n_reg
        dec_line = ""
        if dec["status"] != "open":
            label = (dec["status"] if dec["status"] != "partial"
                     else "%s %d/%d" % (dec["latest"], dec["decided"], dec["total"]))
            chips += ("<span class='dchip dec'>%s &middot; %s &middot; %s</span>"
                      % (E(label), E(dec["who"]), E(_fmt_run_time(dec["at"]))))
            dec_line = ("<div class='muted' style='font-size:.8rem;margin-bottom:.4rem'>"
                        "Decision: <b>%s</b> by %s, %s%s</div>"
                        % (E(label), E(dec["who"]), E(_fmt_run_time(dec["at"])),
                           (" &mdash; " + E(dec["note"])) if dec["note"] else ""))
        blocks.append(
            "<details class='card tight' style='margin-bottom:.6rem'>"
            "<summary style='cursor:pointer;display:flex;gap:.7rem;"
            "align-items:center;padding:.15rem 0'>%s"
            "<b style='flex:1'>%s</b>"
            "<span class='mono muted' style='font-size:.75rem'>%s &middot; %s</span>"
            "%s<span class='dchip'>%d instance%s</span></summary>"
            "<div style='padding:.6rem 0 .2rem'>%s%s"
            "<div style='overflow-x:auto'><table style='margin-top:.7rem'>"
            "<thead><tr>%s</tr></thead><tbody>%s</tbody>"
            "</table></div></div></details>"
            % (sev_pill(g["sev"]), E(g["title"]), E(g["scanner"]), E(g["rule"]),
               chips, n, "" if n == 1 else "s", dec_line, _detail_block(g["detail"]),
               "".join(heads), "".join(inst_rows)))

    n_reg_total = sum(1 for f in shown
                      if (timeline.get((f["scanner"], f["identity"])) or {}).get("status")
                      == "regressed")
    summary = ("<p class='sub'>%d finding(s) in %d group(s)%s%s%s. Expand a row for "
               "what it is, what proved it, what to do, and whether it has "
               "appeared before.</p>"
               % (len(shown), len(ordered), _not_seen_note(shown),
                  " &middot; <span class='regress'>%d regressed</span>" % n_reg_total
                  if n_reg_total else "",
                  " &middot; %d resolved before this run" % n_resolved
                  if n_resolved else ""))
    ran = (
"<details class='card tight' style='margin-top:.6rem'><summary "
           "style='cursor:pointer'>What ran &mdash; coverage for this run"
           "</summary><div style='padding-top:.5rem'>%s</div></details>"
           % coverage_panel(man))
    return head + controls + elsewhere + summary + "".join(blocks) + fixed + ran


__all__ = ["resolved_block", "view_findings"]
