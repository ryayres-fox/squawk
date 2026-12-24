"""Blocks more than one page shows: a run's coverage, the squawk banner, a
finding's detail, the engagement and run pickers."""

import json
import os
from typing import List, Optional

from squawk.analysis import SQUAWK_CODES
from squawk.core import human_seconds, redact_identifiers, show_setting
from squawk.engagements import (
    engagement_for,
    engagement_names,
    load_engagements,
    resolve_engagement,
)
from squawk.markup import E
from squawk.retention import prune_record
from squawk.scanners import _real_evidence
from squawk.web.layout import _fmt_run_time, _short_target


def _run_stage_raw(man: dict, tool: str) -> Optional[dict]:
    """A stage's own raw output for a run, read back by the path its ledger row
    recorded. Used to show a self-audit's per-check results, which live in the
    raw output but not in the findings — an 'ok' check is not a finding."""
    for row in man.get("ledger", []):
        if row.get("tool") == tool and row.get("evidence"):
            path = os.path.join(man.get("_dir", ""), row["evidence"])
            try:
                with open(path, encoding="utf-8") as fh:
                    return json.load(fh)
            except (OSError, json.JSONDecodeError, ValueError):
                return None
    return None


_STATUS_DOT = {"ok": "var(--ok)", "gap": "var(--gap)", "skipped": "var(--faint)",
               "error": "var(--crit)", "unknown": "var(--unknown)"}


def _pruned_note(man: dict) -> str:
    """Say that a run's raw output was removed by retention.

    A trimmed run and a run whose scanners never wrote anything show the same
    empty space, and that is this tool's cardinal sin doing the housekeeping.
    The ledger above still says what each stage found and examined; what is
    gone is the scanner's own output behind it."""
    rec = prune_record(man.get("_dir", ""))
    if not rec:
        return ""
    return ("<div class='banner' style='margin-top:.7rem'>"
            "<b>Raw scanner output was removed from this run</b> on %s by "
            "retention%s. The ledger above is intact and every count still "
            "comes from this run; what is gone is the scanner's own output "
            "behind it, so a finding here cannot be re-checked against what "
            "the tool printed. Removed: <span class='mono'>%s</span>.</div>"
            % (E(_fmt_run_time(str(rec.get("at", "")))),
               (" (%s)" % E(str(rec["by"]))) if rec.get("by") else "",
               E(", ".join(str(x) for x in rec.get("removed", [])))))


def profile_line(man: dict) -> str:
    """What the run ran under, on the run page (I12): the profile it used and
    every value that differed from the built-in, or that none did — and, for
    a run written before profiles existed, that this was not recorded."""
    prof = man.get("profile")
    if prof is None:
        body = ("<b>Profile:</b> <span class='muted'>not recorded &mdash; this run "
                "predates profiles, so it ran under the built-in budgets of its day</span>")
    elif not prof.get("path"):
        body = "<b>Profile:</b> none &mdash; built-in budgets"
    else:
        parts = ["%s %s = %s <span class='muted'>(built-in %s) %s</span>"
                 % (E(str(c.get("stage", ""))), E(str(c.get("key", ""))),
                    E(show_setting(c.get("value"))), E(show_setting(c.get("builtin"))),
                    E(str(c.get("section", ""))))
                 for c in (prof.get("changed") or [])]
        for tool, args in sorted((prof.get("extra_args") or {}).items()):
            parts.append("%s extra_args + <span class='mono'>%s</span>"
                         % (E(str(tool)), E(" ".join(str(a) for a in args))))
        body = ("<b>Profile:</b> <span class='mono'>%s</span> <span class='muted'>(%s)"
                "</span> &mdash; %s" % (E(str(prof.get("path", ""))),
                                        E(str(prof.get("source", ""))),
                                        "; ".join(parts) if parts
                                        else "no value differs from the built-in"))
        for note in (prof.get("notes") or []):
            body += "<br><b>Note:</b> %s" % E(str(note))
    return "<p style='font-size:.82rem'>%s</p>" % body


def coverage_panel(man: dict) -> str:
    """What the run actually ran and looked at — a clean verdict shown with its
    work. The tool's own rule, turned on itself: a pass that shows nothing is
    indistinguishable from a scan that never happened. Includes a self-audit's
    passing checks, which are dropped from the findings on purpose."""
    ledger = man.get("ledger", [])
    if not ledger:
        return ""
    rows = []
    for row in ledger:
        st = row.get("status", "")
        cov = row.get("coverage")
        if cov and cov.get("examined") is not None:
            looked = "examined %d %s" % (cov["examined"], E(cov.get("unit", "")))
            if cov.get("note"):
                # What the number does not include, beside the number.
                looked += ("<div class='muted' style='font-size:.72rem'>%s</div>"
                           % E(str(cov["note"])))
        elif cov:
            looked = "<span class='muted'>publishes no coverage</span>"
        else:
            looked = "<span class='muted'>&mdash;</span>"
        # The budget the stage ran under, with its source when a profile set
        # it, and the command itself on hover: what ran is the argv.
        ran = row.get("ran") or {}
        if ran.get("timeout"):
            # What it took, against what it was allowed. A stage that finished
            # well inside its budget and one that nearly hit it read the same
            # when only the budget is shown, and the second is the one worth
            # knowing about before the next run.
            # The same wording as the job page while it was running — that
            # said "6m 35s of the 40m 00s budget" and this said "6m 42s of
            # 2400 s", one number in two hands. The raw seconds are what a profile types; a page
            # that reports elapsed against it should read the same both times.
            took = ran.get("elapsed")
            budget = ("%s of %s" % (E(human_seconds(took)),
                                    E(human_seconds(ran["timeout"])))
                      if took is not None else E(human_seconds(ran["timeout"])))
            if ran.get("timeout_from") and ran["timeout_from"] != "built-in":
                budget += " <span class='muted'>%s</span>" % E(str(ran["timeout_from"]))
            budget_title = E(" ".join(str(a) for a in (ran.get("command") or [])))
        elif ran.get("internal") and ran.get("elapsed") is not None:
            # No subprocess, so no bound to show — but the time it took is
            # measured, and saying "—" for a stage that ran hides that.
            budget = ("%s <span class='muted'>in-process</span>"
                      % E(human_seconds(ran["elapsed"])))
            budget_title = "runs in-process; no stage timeout applies"
        else:
            budget, budget_title = "<span class='muted'>&mdash;</span>", ""
        rows.append(
            "<tr><td class='mono'>%s</td>"
            "<td><span class='dot' style='background:%s'></span> %s</td>"
            "<td>%s</td><td class='mono' style='font-size:.8rem' title='%s'>%s</td>"
            "<td class='muted' style='font-size:.8rem'>%s</td></tr>"
            % (E(row.get("tool", "")), _STATUS_DOT.get(st, "var(--faint)"),
               E(st), looked, budget_title, budget,
               # The CLI redacts this same string (`cli.py`, `_line`); this
               # rendered it raw, so a ledger detail built from a role name or
               # an ARN reached the page with the account in it. Found in
               # review, 2026-09-18.
               E(redact_identifiers(row.get("detail", "")))))
    panel = ("<div class='card'><h3>What ran</h3>"
             "<p class='muted' style='font-size:.82rem'>Every stage, its status, "
             "what it examined and the budget it ran under &mdash; a clean result "
             "shown with its work, not asserted.</p>%s"
             "<div style='overflow-x:auto'><table><thead><tr>"
             "<th>Stage</th><th>Status</th><th>Examined</th><th>Budget</th>"
             "<th>Detail</th></tr></thead><tbody>%s</tbody></table></div>%s</div>"
             % (profile_line(man), "".join(rows), _pruned_note(man)))
    audit = _run_stage_raw(man, "selfaudit")
    if isinstance(audit, dict) and audit.get("checks"):
        # The fix is computed for every check and was not rendered, so the
        # panel told you what was wrong and never what to do about it. Each
        # check carries one; a check that passed has nothing to recommend and
        # says so rather than showing an empty cell.
        crows = "".join(
            "<tr><td style='white-space:nowrap'>"
            "<span class='dot' style='background:%s'></span> %s</td>"
            "<td class='mono muted' style='font-size:.75rem'>%s</td>"
            "<td><b>%s</b></td><td class='muted' style='font-size:.8rem'>%s</td>"
            "<td style='font-size:.8rem'>%s</td></tr>"
            % (_STATUS_DOT.get(c.get("status", ""), "var(--faint)"),
               E(c.get("status", "")), E(c.get("area", "")),
               E(c.get("title", "")), E(c.get("detail", "")),
               ("<span class='mono'>%s</span>" % E(str(c.get("fix", ""))))
               if c.get("fix") else
               ("<span class='muted'>nothing to do</span>"
                if c.get("status") == "ok" else
                "<span class='silent'>no fix recorded</span>"))
            for c in audit["checks"])
        panel += ("<div class='card'><h3>Instrument checks</h3>"
                  "<p class='muted' style='font-size:.82rem'>Every host check, "
                  "including the ones that passed, and what to do about each "
                  "one that did not. A self-audit that hides its passes is the "
                  "exact failure it exists to catch; one that reports a gap "
                  "with no fix is a complaint.</p>"
                  "<div style='overflow-x:auto'><table><thead><tr><th>Status</th>"
                  "<th>Area</th><th>Check</th><th>Detail</th><th>Recommendation"
                  "</th></tr></thead><tbody>%s</tbody></table></div></div>" % crows)
    nc = (man.get("not_covered") or "").strip()
    if nc:
        panel += ("<div class='card'><div class='mono muted' style='font-size:"
                  ".66rem;letter-spacing:.09em;text-transform:uppercase'>"
                  "Not covered by this service</div>"
                  "<p class='muted' style='font-size:.85rem;margin:.35rem 0 0;"
                  "max-width:96ch'>%s</p></div>" % E(nc))
    return panel


def squawk_banner(raised: List[dict]) -> str:
    """The same alarm for the web view. Rendered at the top of a run, because a
    code that has to be scrolled to is a code that was not raised."""
    if not raised:
        return ""
    blocks = []
    for r in raised:
        name, meaning = SQUAWK_CODES[r["code"]]
        # A scope-specific strapline, when the alarm carried one. The page and
        # the CLI must not disagree about what an alarm means.
        meaning = r.get("meaning") or meaning
        colour = "var(--crit)" if r["code"] in ("7500", "7700") else "var(--high)"
        # Masked at the point of display, like the CLI: the record keeps the
        # real ARN so the operator can act on it, and the screen shows the
        # form that is safe to screenshot.
        # `_why`, not `mask_account`: an alarm line can carry a denial, and a
        # denial under SSO carries the operator's address as well as the
        # account id. Masking one of the two is masking neither, in practice.
        items = "".join("<li>%s</li>" % _why(d) for d in r["detail"])
        blocks.append(
            "<div class='card tight' style='border-left:4px solid %s;"
            "margin-bottom:.6rem'>"
            "<div style='display:flex;gap:.7rem;align-items:baseline'>"
            "<span class='mono' style='font-size:1.15rem;font-weight:700;"
            "color:%s'>SQUAWK %s</span>"
            "<b>%s</b><span class='muted' style='font-size:.8rem'>%s</span></div>"
            "<div style='margin-top:.35rem;font-size:.88rem'>%s</div>"
            "<ul class='muted' style='font-size:.8rem;margin:.35rem 0 0 1rem'>"
            "%s</ul></div>"
            % (colour, colour, E(r["code"]), E(name), E(meaning),
               _why(r["why"]), items))
    return "".join(blocks)


def _detail_block(det: dict) -> str:
    """What a reader needs to decide: what it is, what proved it, what to do.
    A field the scanner did not supply is left out rather than rendered as an
    empty row that reads like an answer."""
    if not det:
        return ("<p class='muted' style='font-size:.82rem'>This scanner supplied "
                "no description or remediation for the finding.</p>")
    rows = []
    for label, keys in (("What it is", ("description", "what")),
                        ("Remediation", ("remediation",)),
                        ("Evidence", ("evidence", "attack", "other")),
                        ("How to reproduce", ("reproduce",)),
                        ("Reference", ("reference",))):
        vals = [str(det.get(k, "")).strip() for k in keys]
        if label == "Evidence":
            vals = [_real_evidence(v) for v in vals]
        vals = [v for v in vals if v]
        if not vals:
            continue
        body = "<br>".join(E(v).replace(chr(10), "<br>") for v in vals)
        cls = "mono" if label == "Evidence" else ""
        rows.append("<div style='margin:.55rem 0'><div class='mono muted' "
                    "style='font-size:.66rem;letter-spacing:.09em;"
                    "text-transform:uppercase'>%s</div>"
                    "<div class='%s' style='font-size:.85rem;max-width:96ch'>%s"
                    "</div></div>" % (label, cls, body))
    chips = []
    for label, k in (("CWE", "cwe"), ("CVSS", "cvss"), ("CPE", "cpe"), ("WASC", "wasc"),
                     ("confidence", "confidence"), ("risk", "risk"),
                     ("fixed in", "fixed_in"), ("package", "package"),
                     ("installed", "installed"), ("rule", "rule")):
        raw = det.get(k, "")
        # A list (nuclei's CWE ids) reads as text, not as Python's repr of it.
        v = (", ".join(str(x) for x in raw if x) if isinstance(raw, (list, tuple))
             else str(raw)).strip()
        if v:
            chips.append("<span class='dchip'>%s %s</span>" % (E(label), E(v)))
    if chips:
        rows.append("<div class='dchips' style='margin-top:.5rem'>%s</div>"
                    % "".join(chips))
    return "".join(rows)


def _cmp_section(title: str, sub: str, body: str) -> str:
    return ("<div class='card'><h3>%s</h3>"
            "<p class='muted' style='font-size:.82rem'>%s</p>%s</div>"
            % (title, sub, body))


def engagement_scope(root: str, runs: List[dict], requested: Optional[str],
                     target: Optional[str] = None):
    """For a run-based view: narrow the runs by engagement THEN target, and build
    the two dropdowns to switch (meant to sit in the run picker's form, so the
    scope persists when you change runs). Returns (scoped_runs, engagement,
    target, controls_html). An unknown or empty value at either level is "all"."""
    data = load_engagements(root)
    eng_options = engagement_names(runs, data)
    engagement = resolve_engagement(requested, runs, data)
    in_eng = ([m for m in runs if engagement_for(m, data) == engagement]
              if engagement is not None else runs)
    tgt_options = sorted({(m.get("target") or "") for m in in_eng})
    target = (target or "").strip()
    if target not in tgt_options:
        target = ""                        # unknown / out-of-scope target -> all
    scoped = ([m for m in in_eng if (m.get("target") or "") == target]
              if target else in_eng)

    def sel(field: str, label: str, current: str, options: list, short: bool = False) -> str:
        opts = "<option value=''%s>%s</option>" % (" selected" if not current else "", label)
        for o in options:
            opts += ("<option value='%s'%s>%s</option>"
                     % (E(o), " selected" if o == current else "",
                        E(_short_target(o) if short else o)))
        return ("<span class='mono muted' style='font-size:.72rem;letter-spacing:"
                ".09em;text-transform:uppercase'>%s</span>"
                "<select name='%s' onchange='this.form.submit()'>%s</select>"
                % (field, field, opts))

    controls = ""
    if len(eng_options) > 1:
        controls += sel("engagement", "All engagements", engagement or "", eng_options)
    if len(tgt_options) > 1:
        controls += sel("target", "All targets", target, tgt_options, short=True)
    return scoped, engagement, target, controls


def run_picker(runs: List[dict], man: dict, action: str, extra: str = "") -> str:
    """The dropdown that says which run you are looking at and lets you change
    it. Reported from the field as "where is this priority list coming from?" —
    the page named a run in its header and offered no way to see the others or
    to pick one, so the answer was "whichever was newest, chosen for you"."""
    opts = "".join(
        "<option value='%s'%s>%s &middot; %s &middot; %s</option>"
        % (E(m["run_id"]), " selected" if m["run_id"] == man["run_id"] else "",
           E(_short_target(m.get("target", ""))),
           E(m.get("service_label", "")), E(_fmt_run_time(m["run_id"])))
        for m in runs)
    return ("<form method='get' action='%s' class='card tight' "
            "style='display:flex;gap:.6rem;align-items:center;flex-wrap:wrap;"
            "margin-bottom:1rem'>"
            "<span class='mono muted' style='font-size:.72rem;"
            "letter-spacing:.09em;text-transform:uppercase'>Run</span>"
            "<select name='run' onchange='this.form.submit()'>%s</select>%s"
            "<span class='muted' style='margin-left:auto;font-size:.8rem'>"
            "%d run(s) on record &middot; "
            "<a href='/findings?run=%s'>findings</a> &middot; "
            "<a href='/compare?run=%s'>what changed</a></span></form>"
            % (E(action), opts, extra, len(runs), E(man["run_id"]),
               E(man["run_id"])))


def _why(text: object) -> str:
    """One escape for anything a read said about itself.

    `_aws_json` already redacts before the string reaches evidence, so this is
    the belt for those braces: a future read that builds its own error text is
    still masked on screen, and a page can never be the place an address gets
    out. Everything that renders a `why`, a `detail` or an `unreadable` string
    comes through here."""
    return E(redact_identifiers(text))


__all__ = [
    "coverage_panel",
    "engagement_scope",
    "profile_line",
    "run_picker",
    "squawk_banner",
]
