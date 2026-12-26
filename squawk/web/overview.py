"""`/`: where every target stands, and whether the evidence is intact."""

import time
from typing import Dict, List, Optional, Tuple

from squawk.analysis import _run_incomplete, _run_score, accepted_lines, verify_state
from squawk.core import SEVERITY_ORDER, STALE_SCAN_DAYS, mask_account
from squawk.engagements import (
    engagement_for,
    engagement_names,
    group_by_engagement,
    load_engagements,
    resolve_engagement,
)
from squawk.evidence import estate_runs, iso_week, list_runs, load_findings, target_key
from squawk.feeds import cve_of, load_feeds
from squawk.markup import SEV_COLORS, E, empty_state, sev_breakdown, sev_donut, sev_pill
from squawk.web.layout import _fmt_run_time, _short_target, rel_time, rescan_form


def _clean_pill(man: dict) -> str:
    """The mark of a run that looked and found nothing. Files a scanner did not
    read, which somebody accepted, are counted on it."""
    left = len(accepted_lines(man))
    return sev_pill("low", 0).replace(
        "low 0", "clean, %d file(s) accepted" % left if left else "clean")


def sparkline(runs: List[dict]) -> str:
    """A target's severity-weighted score across its runs, oldest to newest,
    as a small inline line. Up is cleaner, matching the compare trend. A run
    that could not fully look ends the line with a hollow point. Fewer than two
    runs has no trend to draw."""
    pts = sorted(runs, key=lambda m: m["run_id"])
    if len(pts) < 2:
        return "<span class='muted'>&mdash;</span>"
    scores = [_run_score(m) for m in pts]
    lo, hi = min(scores), max(scores)
    w, h, pad = 96, 24, 3

    def xat(i):
        return pad + (w - 2 * pad) * i / (len(pts) - 1)

    def yat(sc):
        frac = (sc - lo) / (hi - lo) if hi > lo else 0.5
        return pad + frac * (h - 2 * pad)

    poly = " ".join("%.1f,%.1f" % (xat(i), yat(sc)) for i, sc in enumerate(scores))
    last = ("fill='var(--panel)' stroke='var(--gap)' stroke-width='1.6'"
            if _run_incomplete(pts[-1]) else "fill='var(--accent)'")
    return ("<svg class='spark' viewBox='0 0 %d %d' width='%d' height='%d' role='img' "
            "aria-label='%d runs, score trend'><title>%d runs, oldest to newest; up "
            "is cleaner</title><polyline points='%s' fill='none' stroke='var(--accent)' "
            "stroke-width='1.5' stroke-linejoin='round'/><circle cx='%.1f' cy='%.1f' "
            "r='2.6' %s/></svg>"
            % (w, h, w, h, len(pts), len(pts), poly, xat(len(pts) - 1),
               yat(scores[-1]), last))


def integrity_block(root: str) -> Tuple[str, str]:
    """The evidence-integrity card and, if it needs saying, the attention-strip
    line that points at it. Never verified is shown as never verified: a store
    nobody has checked is not a store that checked out."""
    st = verify_state(root)
    status = st["status"]
    look = {"ok": ("var(--ok)", "verified"),
            "failed": (SEV_COLORS["critical"], "does not verify"),
            "unverifiable": ("var(--gap)", "partly unverifiable"),
            "never": ("var(--gap)", "never verified")}
    color, word = look.get(status, ("var(--gap)", status))
    when = ("checked %s" % _fmt_verify_time(st["at"])) if st["at"] else \
        "no verification has ever been run against this evidence root"
    body = ("Run the command below and this card will say what it found."
            if status == "never" else E(st["summary"]))
    card_html = (
        "<h2 id='integrity'>Evidence integrity</h2>"
        "<div class='card'><p style='margin:0 0 .5rem'>"
        "<b style='color:%s'>Evidence %s</b> <span class='muted'>&middot; %s</span></p>"
        "<p class='muted' style='margin:.2rem 0 .6rem'>%s</p>"
        "<p class='mono' style='font-size:.78rem;margin:0'>squawk verify</p>"
        "<p class='muted' style='font-size:.75rem;margin:.5rem 0 0'>Every run "
        "hashes its own files and the run before it, so a file edited after the "
        "fact is named. This proves the evidence was not changed; it does not "
        "prove who wrote it, because there are no signatures here.</p></div>"
        % (color, E(word), E(when), body))
    attn = ""
    if status == "failed":
        attn = ("<a class='attn-i gap' href='#integrity'>&#9650; the evidence "
                "does not verify</a>")
    elif status == "never":
        attn = ("<a class='attn-i stale' href='#integrity'>evidence never "
                "verified</a>")
    elif status == "unverifiable":
        attn = ("<a class='attn-i stale' href='#integrity'>some evidence cannot "
                "be verified</a>")
    return card_html, attn


def _fmt_verify_time(stamp: str) -> str:
    """20260906T204421Z as something a person reads. The raw stamp if it is not
    the shape this writes, rather than a guess."""
    try:
        t = time.strptime(stamp, "%Y%m%dT%H%M%SZ")
    except (ValueError, TypeError):
        return stamp or "an unrecorded time"
    return time.strftime("%d %b %Y %H:%M UTC", t)


def view_overview(root: str, engagement: Optional[str] = None) -> str:
    """The landing page: estate posture at a glance — the summary before the
    detail. With an `engagement` it scopes the whole page to that engagement's
    targets; without one it groups the targets by engagement."""
    runs = list_runs(root)
    if not runs:
        return (
            "<h1>Overview</h1><p class='sub'>Estate posture at a glance.</p>"
            + empty_state("scan", "No scans yet",
                          "Run your first scan to see posture, findings, and drift here.",
                          "<a class='btn' href='/scan'>Run a scan</a>"))

    # The split lives in evidence.estate_runs so every page that answers "what
    # do I look after" answers it the same way.
    live, vanished, by_target = estate_runs(root)

    # Engagements: a target's engagement is the mapping assignment, else its run
    # tag, else Unassigned. Options come from the FULL estate (so the dropdown can
    # switch away from the current scope); then `live` is narrowed to the pick.
    eng_map = load_engagements(root)
    eng_options = engagement_names(live.values(), eng_map)
    engagement = resolve_engagement(engagement, live.values(), eng_map)
    if engagement is not None:
        live = {k: m for k, m in live.items()
                if engagement_for(m, eng_map) == engagement}
        # Scope the whole page, not just the targets table: the activity strip
        # and recent-runs list narrow to this engagement too.
        runs = [m for m in runs if engagement_for(m, eng_map) == engagement]

    sev_totals: Dict[str, int] = {s: 0 for s in SEVERITY_ORDER}
    for m in live.values():
        for s, n in m.get("severities", {}).items():
            sev_totals[s] = sev_totals.get(s, 0) + n
    open_total = sum(sev_totals.values())
    excluded = sum(m.get("counts", {}).get("excluded", 0) for m in live.values())

    # 12-week activity strip
    weeks_present = {iso_week(m["run_id"]) for m in runs}
    strip = []
    now = time.gmtime()
    for i in range(11, -1, -1):
        wt = time.gmtime(time.mktime(now) - i * 7 * 86400)
        wk = "%s-W%s" % (time.strftime("%G", wt), time.strftime("%V", wt))
        strip.append("<span class='week %s' title='%s'></span>"
                     % ("has" if wk in weeks_present else "none", wk))

    # top targets by risk (critical+high first)
    def risk(m: dict) -> int:
        sv = m.get("severities", {})
        return sv.get("critical", 0) * 1000 + sv.get("high", 0) * 100 + \
            sv.get("medium", 0) * 10 + sv.get("low", 0)

    gap_pill = ("<span class='pill' style='color:var(--gap);background:color-mix("
                "in srgb,var(--gap) 13%,transparent);border-color:color-mix(in "
                "srgb,var(--gap) 42%,transparent)' title='A stage could not fully "
                "scan — this is a gap, not a clean result'>"
                "<span class='mark' style='background:var(--gap)'>&#9650;</span>"
                "gap</span>")
    def target_row(m: dict) -> str:
        sv = m.get("severities", {})
        incomplete = _run_incomplete(m)
        links = " ".join(
            "<a href='/findings?run=%s&amp;sev=%s' style='text-decoration:none' "
            "title='Open %s findings for this target'>%s</a>"
            % (E(m["run_id"]), E(s), E(s), sev_pill(s, sv[s]))
            for s in SEVERITY_ORDER if sv.get(s))
        if links:
            # Findings present; if a stage also could not look, the counts are a
            # floor, so flag the gap alongside them.
            chips = links + (" " + gap_pill if incomplete else "")
        elif incomplete:
            # No findings AND a stage could not look is not clean — it is a gap.
            note = ("aborted: %s" % m.get("aborted_reason", "never finished")
                    if m.get("aborted") else "did not fully scan")
            chips = (gap_pill + " <span class='muted' style='font-size:.75rem'>%s</span>"
                     % E(note))
        else:
            chips = _clean_pill(m)
        ago, stale = rel_time(m["run_id"])
        return (
            "<tr><td><b>%s</b><div class='mono muted' style='font-size:.72rem'>%s</div>"
            "<div class='muted' style='font-size:.7rem'>%s</div></td>"
            "<td>%s</td><td class='sparkcell'>%s</td>"
            "<td class='muted' title='%s'>%s%s</td>"
            "<td>%s "
            "<a href='/findings?run=%s' style='margin-left:.4rem'>view &rarr;</a>"
            "</td></tr>"
            % (E(_short_target(m.get("target", ""))),
               E(mask_account(m.get("target", ""))),
               E(m.get("service_label", "")), chips,
               sparkline(by_target.get(target_key(m), [])),
               E(_fmt_run_time(m["run_id"])), E(ago),
               " <span class='stale'>stale</span>" if stale else "",
               rescan_form(m.get("service", ""), m.get("target", ""), "Rescan"),
               E(m["run_id"])))

    ordered = sorted(live.values(), key=risk, reverse=True)
    thead = ("<thead><tr><th>Target</th><th>Open findings</th><th>Trend</th>"
             "<th>Last scan</th><th></th></tr></thead>")

    def rows_table(members: list) -> str:
        return "<table>%s<tbody>%s</tbody></table>" % (
            thead, "".join(target_row(m) for m in members))

    engagement_view = engagement is None and len(eng_options) > 1
    if engagement_view:
        # The top level is an engagement overview: one row per engagement with its
        # aggregate risk and last scan. No targets are listed here — you drill into
        # them by opening the engagement.
        mapped = {str(a.get("engagement") or "").strip()
                  for a in eng_map.get("assignments", [])}
        erows = []
        for name, members in group_by_engagement(ordered, eng_map).items():
            if not members:
                continue
            tot = {s: sum(m.get("severities", {}).get(s, 0) for m in members)
                   for s in SEVERITY_ORDER}
            pills = (" ".join(sev_pill(s, tot[s]) for s in SEVERITY_ORDER if tot[s])
                     or "<span class='muted'>clean</span>")
            if any(_run_incomplete(m) for m in members):
                pills += " " + gap_pill
            newest = max(members, key=lambda m: m["run_id"])
            ago, stale = rel_time(newest["run_id"])
            # A mapping-defined engagement can be unmapped from here; one defined
            # only by its run tags has no mapping to remove, so no control.
            remove = ("" if name not in mapped else
                      "<form method='post' action='/engagement/remove' "
                      "style='display:inline;margin-left:.6rem' onsubmit=\"return "
                      "confirm('Unmap %s? Its targets fall back to Unassigned; no "
                      "runs are deleted.')\"><input type='hidden' name='engagement' "
                      "value='%s'><button class='btn ghost' style='padding:.05rem "
                      ".45rem;font-size:.72rem'>remove</button></form>"
                      % (E(name), E(name)))
            erows.append(
                "<tr><td><a href='/overview?engagement=%s' style='text-decoration:"
                "none'><b>%s</b></a><div class='muted' style='font-size:.72rem'>%d "
                "target%s</div></td><td>%s</td>"
                "<td class='muted' title='%s'>%s%s</td>"
                "<td><a href='/overview?engagement=%s'>view targets &rarr;</a>%s</td></tr>"
                % (E(name), E(name), len(members), "" if len(members) == 1 else "s",
                   pills, E(_fmt_run_time(newest["run_id"])), E(ago),
                   " <span class='stale'>stale</span>" if stale else "", E(name), remove))
        targets_html = ("<table><thead><tr><th>Engagement</th><th>Open findings</th>"
                        "<th>Last scan</th><th></th></tr></thead><tbody>%s</tbody>"
                        "</table>" % "".join(erows))
    else:
        targets_html = rows_table(ordered)

    recent = "".join(
        "<tr><td class='muted' style='white-space:nowrap'>%s</td>"
        "<td><b>%s</b><div class='mono muted' style='font-size:.72rem'>%s</div>"
        "</td><td class='muted'>%s</td>"
        "<td><b>%d</b> <span class='muted'>findings</span></td>"
        "<td><a href='/findings?run=%s'>open &rarr;</a></td></tr>"
        % (E(_fmt_run_time(m["run_id"])),
           E(_short_target(m.get("target", ""))),
           E(mask_account(m.get("target", ""))),
           E(m.get("service_label", "")),
           m.get("counts", {}).get("total", 0), E(m["run_id"]))
        for m in runs[:6])

    crit_high = sev_totals.get("critical", 0) + sev_totals.get("high", 0)
    # Exploited now, across the newest run of every target. Honest when the
    # feeds are absent: a dash and the reason, never a zero that reads as none.
    feeds = load_feeds(root)
    if feeds.get("present"):
        kev_n = 0
        for m in live.values():
            for f in load_findings(m["_dir"]):
                c = cve_of(f)
                if c and c in feeds["kev"]:
                    kev_n += 1
        exploited_tile = ("<a class='card tight stat' href='/intel' "
                          "style='text-decoration:none' title='Every KEV finding "
                          "across the estate, with its evidence'><span class='n' "
                          "style='color:%s'>%d</span><span class='k'>exploited "
                          "now (KEV) &rarr;</span></a>"
                          % (SEV_COLORS["critical"] if kev_n else "var(--ok)", kev_n))
    else:
        exploited_tile = ("<a class='card tight stat' href='/intel' "
                          "style='text-decoration:none' title='Run squawk feeds "
                          "to fetch CISA KEV and EPSS'><span class='n muted'>"
                          "&mdash;</span><span class='k'>exploited now &middot; "
                          "feeds not fetched &rarr;</span></a>")
    gap_n = sum(1 for m in live.values() if _run_incomplete(m))
    stale_n = sum(1 for m in live.values() if rel_time(m["run_id"])[1])
    attn_items = []
    if gap_n:
        attn_items.append("<a class='attn-i gap' href='#targets'>&#9650; %d target%s "
                          "with a coverage gap</a>"
                          % (gap_n, "" if gap_n == 1 else "s"))
    if stale_n:
        attn_items.append("<a class='attn-i stale' href='#targets'>%d target%s not "
                          "scanned in %d+ days</a>"
                          % (stale_n, "" if stale_n == 1 else "s", STALE_SCAN_DAYS))
    if vanished:
        attn_items.append("<a class='attn-i' href='#vanished'>%d vanished target%s, not "
                          "counted</a>" % (len(vanished), "" if len(vanished) == 1 else "s"))
    integrity_card, integrity_attn = integrity_block(root)
    if integrity_attn:
        attn_items.append(integrity_attn)
    attn = "<div class='attn'>%s</div>" % "".join(attn_items) if attn_items else ""
    vanished_block = ""
    if vanished:
        vrows = "".join(
            "<tr><td><b>%s</b><div class='mono muted' style='font-size:.72rem'>%s</div>"
            "</td><td class='muted'>%s</td><td class='muted'>%s</td>"
            "<td><a href='/findings?run=%s'>view &rarr;</a></td></tr>"
            % (E(_short_target(m.get("target", ""))),
               E(mask_account(m.get("target", ""))),
               E(m.get("service_label", "")), E(_fmt_run_time(m["run_id"])),
               E(m["run_id"]))
            for m in sorted(vanished.values(), key=lambda m: m["run_id"], reverse=True))
        vanished_block = (
            "<details id='vanished' style='margin-top:.8rem'><summary class='muted' "
            "style='cursor:pointer'>%d vanished target%s: directory no longer on disk. "
            "Not counted above; kept as evidence.</summary><table style='margin-top:"
            ".5rem'><tbody>%s</tbody></table></details>"
            % (len(vanished), "" if len(vanished) == 1 else "s", vrows))
    eng_filter = ""
    if len(eng_options) > 1:
        opts = ("<option value=''%s>All engagements</option>"
                % (" selected" if engagement is None else ""))
        opts += "".join(
            "<option value='%s'%s>%s</option>"
            % (E(name), " selected" if name == engagement else "", E(name))
            for name in eng_options)
        eng_filter = (
            "<form method='get' action='/overview' style='margin:0'>"
            "<select name='engagement' onchange='this.form.submit()' "
            "style='font-size:.8rem'>%s</select></form>" % opts)

    scope_note = ("" if engagement is None else
                  " <span class='muted'>&mdash; scoped to <b>%s</b> "
                  "(<a href='/overview'>all engagements</a>)</span>" % E(engagement))
    heading = "Engagements" if engagement_view else "Targets by risk"
    return (
        "<h1>Overview</h1><p class='sub'>Newest run of every target — the estate "
        "as it stands. A week with no scan is a gap, not clean.%s</p>"

        "<div class='grid' style='grid-template-columns:repeat(auto-fit,minmax(170px,1fr))'>"
        "<a class='card tight stat' href='/estate?sev=critical,high' "
        "style='text-decoration:none' title='Every critical and high finding "
        "across the estate — the same count as this tile'>"
        "<span class='n' style='color:%s'>%d</span>"
        "<span class='k'>critical &amp; high &rarr;</span></a>"
        "<a class='card tight stat' href='/estate' style='text-decoration:none' "
        "title='Every open finding across every target'><span class='n'>%d</span>"
        "<span class='k'>open findings &rarr;</span></a>"
        "<a class='card tight stat' href='#targets' style='text-decoration:none'>"
        "<span class='n'>%d</span>"
        "<span class='k'>targets tracked &rarr;</span></a>%s</div>%s"

        "<div class='grid cols-2' style='margin-top:1rem'>"
        "<div class='card' id='targets'><div style='display:flex;justify-content:"
        "space-between;align-items:center;gap:1rem'><h3 style='margin:0'>%s</h3>%s"
        "</div>%s%s</div>"
        "<div class='card' style='display:flex;gap:1.2rem;align-items:center'>"
        "%s<div style='flex:1'>%s"
        "<p class='muted' style='font-size:.75rem;margin:.6rem 0 0'>%d finding(s) "
        "excluded as working-tree contamination</p></div></div></div>"

        "<h2>Scan activity — last 12 weeks</h2>"
        "<div class='card tight'>%s</div>"

        "<details style='margin-top:1rem'><summary style='cursor:pointer'>"
        "<b style='font-size:1.05rem'>Recent runs</b> <span class='muted' "
        "style='font-size:.8rem'>&mdash; the latest scans across all engagements"
        "</span></summary>"
        "<div class='card tight' style='margin-top:.5rem'><table><tbody>%s</tbody>"
        "</table></div></details>%s"
        % (scope_note,
           SEV_COLORS["critical"] if crit_high else SEV_COLORS["low"], crit_high,
           open_total, len(live), exploited_tile, attn, heading, eng_filter,
           targets_html, vanished_block,
           sev_donut(sev_totals), sev_breakdown(sev_totals), excluded,
           "".join(strip), recent, integrity_card))


__all__ = ["integrity_block", "sparkline", "view_overview"]
