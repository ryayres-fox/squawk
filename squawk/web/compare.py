"""`/compare`: what changed between two runs, and a target's trend."""

from typing import Dict, List, Optional, Tuple

from squawk.analysis import _run_incomplete, _run_score
from squawk.core import SEVERITY_ORDER, mask_account
from squawk.evidence import REPLAYED_SCANNERS, diff_runs, list_runs, load_findings, target_key
from squawk.markup import E, empty_state, sev_pill
from squawk.settings import Held, changes_between, narrowed, why_narrowed
from squawk.web.layout import _fmt_run_time, rescan_form
from squawk.web.parts import _cmp_section, _detail_block, run_picker


def risk_trend(runs: List[dict]) -> str:
    """A spike line of every run of one target over time. y is a -5..+5 rating
    with the target's median run at 0; higher is cleaner (fewer, less-severe
    findings). A run that could not fully scan is drawn hollow, so a zero that
    means 'did not look' is never read as a +5."""
    pts = sorted(runs, key=lambda m: m["run_id"])
    if len(pts) < 2:
        return ""
    scores = [_run_score(m) for m in pts]
    # The scale is set by runs that actually looked. An incomplete run's low
    # score is a floor, not a reading, so it must not pull the median or the
    # spread — otherwise a string of gap runs would redefine "median" as "did
    # not scan" and flatter every real run against it.
    complete = [scores[i] for i in range(len(pts)) if not _run_incomplete(pts[i])]
    ref = sorted(complete) if complete else sorted(scores)
    n = len(ref)
    median = ref[n // 2] if n % 2 else (ref[n // 2 - 1] + ref[n // 2]) / 2.0
    spread = max(abs(s - median) for s in ref) or 1

    def rating(s):
        return max(-5.0, min(5.0, (median - s) / spread * 5.0))

    width, height, padx, pady = 720, 150, 34, 18
    x0, x1, ytop, ybot = padx, width - 12, pady, height - pady

    def xat(i):
        return x0 + (x1 - x0) * (i / (len(pts) - 1))

    def yat(r):
        return ybot - (r + 5) / 10.0 * (ybot - ytop)

    poly = " ".join("%.1f,%.1f" % (xat(i), yat(rating(scores[i])))
                    for i in range(len(pts)))
    dots = []
    for i, m in enumerate(pts):
        r = rating(scores[i])
        cx, cy = xat(i), yat(r)
        tip = "%s | %d finding(s) | rating %+.1f%s" % (
            _fmt_run_time(m["run_id"]), m.get("counts", {}).get("total", 0), r,
            " | could not fully scan" if _run_incomplete(m) else "")
        if _run_incomplete(m):
            dots.append("<circle cx='%.1f' cy='%.1f' r='4.5' fill='var(--panel)'"
                        " stroke='var(--gap)' stroke-width='2'><title>%s</title>"
                        "</circle>" % (cx, cy, E(tip)))
        else:
            dots.append("<circle cx='%.1f' cy='%.1f' r='4' fill='var(--accent)'>"
                        "<title>%s</title></circle>" % (cx, cy, E(tip)))
    grid = ("<line x1='%d' y1='%.1f' x2='%d' y2='%.1f' stroke='var(--line)' "
            "stroke-dasharray='3 3'/>" % (x0, yat(5), x1, yat(5))
            + "<line x1='%d' y1='%.1f' x2='%d' y2='%.1f' stroke='var(--line)' "
              "stroke-dasharray='3 3'/>" % (x0, yat(-5), x1, yat(-5)))
    midline = ("<line x1='%d' y1='%.1f' x2='%d' y2='%.1f' stroke='var(--faint)'"
               " stroke-width='1'/>" % (x0, yat(0), x1, yat(0)))
    labels = ("<text x='4' y='%.1f' font-size='9' fill='var(--faint)'>+5</text>"
              "<text x='4' y='%.1f' font-size='9' fill='var(--faint)'>0</text>"
              "<text x='4' y='%.1f' font-size='9' fill='var(--faint)'>-5</text>"
              % (yat(5) + 3, yat(0) + 3, yat(-5) + 3))
    return ("<svg viewBox='0 0 " + str(width) + " " + str(height) + "' "
            "width='100%' role='img' aria-label='findings rating over time' "
            "style='max-width:100%;height:auto;display:block'>"
            + grid + midline + labels
            + "<polyline points='" + poly + "' fill='none' "
              "stroke='var(--accent)' stroke-width='2' stroke-linejoin='round'/>"
            + "".join(dots) + "</svg>")


def _coverage_by_tool(man: dict) -> dict:
    """{tool: (status, coverage)} from a run's ledger."""
    return {row.get("tool"): (row.get("status"), row.get("coverage"))
            for row in man.get("ledger", [])}


def _not_seen_rows(tool: str, info: dict, man: dict, was: Held) -> List[Tuple[str, str]]:
    """The findings from before that this run did not see and holds as open, by reason."""
    why = man.get("_not_seen", {}).get(tool, {})
    before = man.get("_settings", {}).get(tool, {})
    older = ("this run is from before Squawk sent a missing finding's request again"
             if tool in REPLAYED_SCANNERS else
             why_narrowed(was, before, "") if was and narrowed(was, before, "") else
             "a file in the target can hide findings, and this run is from before Squawk "
             "scanned again without it")
    by_reason: Dict[str, List[str]] = {}
    for ident in info.get("not_seen", []):
        by_reason.setdefault(why.get(ident) or older, []).append(ident)
    return [(tool, "%d finding(s) not seen this time, still open (%s): %s"
             % (len(idents), reason, ", ".join(idents)))
            for reason, idents in sorted(by_reason.items())]


def _unchecked_rows(tool: str, info: dict) -> List[Tuple[str, str]]:
    """The findings that are gone from the list and were not fixed."""
    return [(tool, "%d finding(s) %s: %s" % (len(info[kind]), words, ", ".join(info[kind])))
            for kind, words in (
                ("unchecked", "no longer checked, since a change of settings was accepted"),
                ("renamed", "named by their line in the older run, which kept too little to "
                            "find them again. What is still there is listed as new"))
            if info.get(kind)]


def _coverage_rows(prior: dict, man: dict) -> List[str]:
    """A table row for each scanner that examined another number of things than last time,
    ended otherwise, or ran with other settings."""
    oc, nc = _coverage_by_tool(prior), _coverage_by_tool(man)
    cov_rows = ["<tr><td class='mono' style='width:90px'>%s</td><td>%s</td></tr>"
                % (E(tool), E(words)) for tool, words in changes_between(prior, man)]
    for tool in sorted(set(oc) | set(nc)):
        ostat, ocov = oc.get(tool, (None, None))
        nstat, ncov = nc.get(tool, (None, None))
        oe = ocov.get("examined") if ocov else None
        ne = ncov.get("examined") if ncov else None
        if oe == ne and ostat == nstat:
            continue
        unit = (ncov or ocov or {}).get("unit", "targets")
        if oe is not None and oe > 0 and ne == 0:
            note = ("<span class='removed'>examined %d %s &rarr; 0 — stopped "
                    "finding anything to scan</span>" % (oe, E(unit)))
        elif ne is not None and ne > 0 and oe == 0:
            note = ("<span class='added'>examined 0 &rarr; %d %s — coverage "
                    "restored</span>" % (ne, E(unit)))
        elif oe is not None and ne is not None and oe != ne:
            cls = "added" if ne > oe else "removed"
            note = ("<span class='%s'>examined %d &rarr; %d %s</span>"
                    % (cls, oe, ne, E(unit)))
        else:
            note = ("<span class='muted'>%s &rarr; %s</span>"
                    % (E(str(ostat)), E(str(nstat))))
        cov_rows.append("<tr><td class='mono' style='width:90px'>%s</td>"
                        "<td>%s</td></tr>" % (E(tool), note))
    return cov_rows


def view_compare(root: str, run_id: Optional[str]) -> str:
    """What a rescan changed against the previous run of the same target:
    remediated (present before, gone now), new, and coverage that moved. A
    scanner that did not run OK in both runs is silent, never 'resolved' —
    otherwise a rescan that skipped a tool would read as its findings fixed."""
    runs = list_runs(root)
    if not runs:
        return ("<h1>What changed</h1><p class='sub'>What a rescan moved.</p>"
                + empty_state("compare", "No runs yet",
                              "Run a scan, then rescan the same target to see "
                              "what moved.",
                              "<a class='btn' href='/scan'>Run a scan</a>"))
    man = (next((m for m in runs if m["run_id"] == run_id), None)
           if run_id else runs[0])
    if man is None:
        return ("<h1>No such run</h1>" + empty_state(
            "compare", "That run id is not on record",
            "The id in the address matches no run in this evidence root."))
    same = sorted((m for m in runs if target_key(m) == target_key(man)),
                  key=lambda m: m["run_id"])
    ids = [m["run_id"] for m in same]
    prior = same[ids.index(man["run_id"]) - 1] if ids.index(man["run_id"]) else None

    head = ("<div style='display:flex;align-items:flex-start;justify-content:"
            "space-between;gap:1rem'><div><h1>What changed</h1>"
            "<p class='sub'>%s &middot; %s</p></div>%s</div>%s"
            % (E(mask_account(man.get("target", ""))),
               E(man.get("service_label", "")),
               rescan_form(man.get("service", ""), man.get("target", ""),
                           "Rescan again"),
               run_picker(runs, man, "/compare")))

    if prior is None:
        return head + empty_state(
            "compare", "First run of this target",
            "There is nothing earlier to compare against yet. Rescan this "
            "target and this page shows what was remediated, what is new, and "
            "whether coverage held.",
            "<a class='btn' href='/findings?run=%s'>See this run's findings</a>"
            % E(man["run_id"]))

    old_by = dict(((f["scanner"], f["identity"]), f)
                  for f in load_findings(prior["_dir"]))
    new_by = dict(((f["scanner"], f["identity"]), f)
                  for f in load_findings(man["_dir"]))

    remediated, added, persisting, silent = [], [], 0, []
    for tool, info in diff_runs(prior, man).items():
        if info["silent"]:
            silent.append((tool, info["reason"]))
            continue
        if info.get("not_read"):
            silent.append((tool, "%d finding(s) from before are in files it did not read "
                                 "in full this time" % len(info["not_read"])))
        silent += _not_seen_rows(
            tool, info, man, prior.get("_settings", {}).get(tool, {})) + _unchecked_rows(tool, info)
        for ident in info["removed"]:
            if (tool, ident) in old_by:
                remediated.append(old_by[(tool, ident)])
        for ident in info["added"]:
            if (tool, ident) in new_by:
                added.append(new_by[(tool, ident)])
        persisting += info["unchanged"]

    cov_rows = _coverage_rows(prior, man)

    def rows(xs):
        ordered = sorted(xs, key=lambda f: (SEVERITY_ORDER.index(f["severity"]),
                                            f["scanner"], f["path"] or ""))
        return "".join(
            "<details class='card tight' style='margin:.4rem 0'>"
            "<summary style='cursor:pointer;display:flex;gap:.6rem;"
            "align-items:center;padding:.1rem 0'>%s<b style='flex:1'>%s</b>"
            "<span class='mono muted' style='font-size:.72rem'>%s</span>"
            "<span class='mono muted' style='font-size:.68rem'>%s</span>"
            "</summary><div style='padding:.5rem 0 .2rem'>%s"
            "<div class='mono muted' style='font-size:.66rem;margin-top:.4rem'>"
            "%s</div></div></details>"
            % (sev_pill(f["severity"]), E(f["title"]), E(f["scanner"]),
               E(f["path"] or "/"), _detail_block(f.get("detail") or {}),
               E(f["identity"]))
            for f in ordered)

    span = ("<p class='sub'>%s &rarr; %s</p>"
            % (E(_fmt_run_time(prior["run_id"])),
               E(_fmt_run_time(man["run_id"]))))
    chips = ("<div style='display:flex;gap:.5rem;flex-wrap:wrap;"
             "margin:.4rem 0 1rem'><span class='dchip'>%d remediated</span>"
             "<span class='dchip'>%d new</span>"
             "<span class='dchip'>%d still present</span>"
             "<span class='dchip'>%d coverage change%s</span></div>"
             % (len(remediated), len(added), persisting, len(cov_rows),
                "" if len(cov_rows) == 1 else "s"))

    sections = []
    if remediated:
        sections.append(_cmp_section(
            "Remediated since last run",
            "Present in the previous run, gone now — for scanners that ran in "
            "both runs.", rows(remediated)))
    if added:
        sections.append(_cmp_section(
            "New this run", "Not present in the previous run.", rows(added)))
    if cov_rows:
        sections.append(
            "<div class='card'><h3>Coverage changes</h3>"
            "<p class='muted' style='font-size:.82rem'>What each scanner "
            "examined, previous run &rarr; this run, and what it was run with. A drop "
            "to zero is a new gap, not a clean result.</p><table><tbody>%s</tbody></table></div>"
            % "".join(cov_rows))
    if silent:
        srows = "".join("<tr><td class='mono' style='width:90px'>%s</td>"
                        "<td class='silent'>%s</td></tr>" % (E(t), E(r))
                        for t, r in silent)
        sections.append(
            "<div class='card'><h3>Silent scanners, and findings not tested again</h3>"
            "<p class='muted' style='font-size:.82rem'>Nothing listed here can be "
            "called remediated.</p>"
            "<table><tbody>%s</tbody></table></div>" % srows)
    if not (remediated or added or cov_rows):
        sections.append(empty_state(
            "compare", "No change since last run",
            "Same findings and same coverage as the previous run of this "
            "target — %d finding(s) still present." % persisting))

    trend_svg = risk_trend(same)
    trend_card = ""
    if trend_svg:
        trend_card = (
            "<div class='card'><h3>Findings rating over time</h3>"
            "<p class='muted' style='font-size:.82rem'>Every run of this target, "
            "oldest to newest. The line is a &minus;5 to +5 rating with this "
            "target's median run at 0; higher is cleaner — fewer and less-severe "
            "findings. A hollow point is a run that could not fully scan (a gap "
            "or a zero denominator), so a low score there means <i>did not "
            "look</i>, not <i>clean</i>. Hover a point for its run and rating."
            "</p>" + trend_svg + "</div>")
    return head + span + chips + trend_card + "".join(sections)


__all__ = ["risk_trend", "view_compare"]
