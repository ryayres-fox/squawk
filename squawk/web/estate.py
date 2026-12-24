"""`/estate`: every open finding across every target, filtered and sorted."""

from typing import Dict

from squawk.analysis import (
    ESTATE_SORTS,
    ESTATE_STATUSES,
    _run_incomplete,
    apply_estate_query,
    estate_rows,
)
from squawk.core import SEVERITY_ORDER, STALE_SCAN_DAYS
from squawk.engagements import (
    engagement_for,
    engagement_names,
    load_engagements,
    resolve_engagement,
)
from squawk.evidence import estate_runs
from squawk.markup import E, empty_state, sev_pill
from squawk.web.layout import _fmt_run_time, _short_target, rel_time


def _chip_link(label: str, base: dict, drop: str) -> str:
    """An active filter, shown with the way to remove it. A filter you cannot
    see is a filter that silently changes every number under it."""
    rest = {k: v for k, v in base.items() if k != drop and v}
    qs = "&amp;".join("%s=%s" % (E(k), E(str(v))) for k, v in sorted(rest.items()))
    return ("<a class='dchip' href='/estate%s' title='Remove this filter'>%s "
            "&times;</a>" % ("?" + qs if qs else "", E(label)))


def view_estate(root: str, params: Dict[str, str]) -> str:
    """Every open finding across every live target, grouped the way one run's
    Findings page groups, with what each number is out of.

    Until this, every findings view was one run, so the question a security
    engineer actually asks — where is this rule failing across everything I
    look after — had no page, and the Overview's own totals had nowhere to link
    to show their proof."""
    live, vanished, _by = estate_runs(root)
    if not live:
        return ("<h1>Estate</h1><p class='sub'>Every finding across every "
                "target you look after.</p>"
                + empty_state("findings", "No live targets yet",
                              "Scan something and it appears here beside "
                              "everything else you have scanned.",
                              "<a class='btn' href='/scan'>Run a scan</a>"))

    # Engagement scope: narrow the live estate before rows are built, so every
    # count, group and target below reflects the chosen engagement.
    eng_map = load_engagements(root)
    eng_options = engagement_names(live.values(), eng_map)
    engagement = resolve_engagement(params.get("engagement"), live.values(), eng_map)
    if engagement is not None:
        live = {k: m for k, m in live.items()
                if engagement_for(m, eng_map) == engagement}

    rows = estate_rows(root, live)
    q = {k: str(params.get(k, "") or "").strip() for k in
         ("sev", "scanner", "target", "status", "q", "sort")}
    q["engagement"] = engagement or ""     # normalized, so chips/links carry it
    try:
        page_no = int(params.get("page", "1") or 1)
    except ValueError:
        page_no = 1
    res = apply_estate_query(rows, sev=q["sev"] or None, scanner=q["scanner"] or None,
                             target=q["target"] or None, status=q["status"] or None,
                             q=q["q"] or None, sort=q["sort"] or None,
                             page=max(1, page_no))

    stale_n = sum(1 for m in live.values() if rel_time(m["run_id"])[1])
    gap_n = sum(1 for m in live.values() if _run_incomplete(m))
    sub = ("<p class='sub'>%d live target%s &middot; %d scanned in the last %d "
           "days &middot; %d with a coverage gap or an aborted newest run, "
           "counted and flagged &middot; %d vanished, not counted. Grouped the "
           "way one run's <a href='/findings'>Findings</a> page groups, so the "
           "two never disagree about what one advisory is.</p>"
           % (len(live), "" if len(live) == 1 else "s", len(live) - stale_n,
              STALE_SCAN_DAYS, gap_n, len(vanished)))

    scanners = sorted({r["scanner"] for r in rows})
    targets = sorted({t for r in rows for t in r["targets"]})

    def sel(name, current, options, label):
        opts = "".join("<option value='%s'%s>%s</option>"
                       % (E(o), " selected" if o == current else "",
                          E(_short_target(o) if name == "target" and o else (o or label)))
                       for o in ["", *list(options)])
        return ("<select name='%s' onchange='this.form.submit()'>%s</select>"
                % (name, opts))

    eng_select = (sel("engagement", q["engagement"], eng_options, "All engagements")
                  if len(eng_options) > 1 else "")
    controls = (
        "<form method='get' action='/estate' class='card tight' "
        "style='display:flex;gap:.6rem;align-items:center;flex-wrap:wrap;"
        "margin-bottom:.6rem'>"
        "<input type='search' name='q' value='%s' placeholder='search title, "
        "rule, identity or path' style='min-width:260px'>%s%s%s%s%s%s"
        "<button class='btn ghost' type='submit'>Search</button>"
        "<span class='muted' style='margin-left:auto;font-size:.82rem'>"
        "%d row(s) &middot; %d instance(s) &middot; %d target(s)</span></form>"
        % (E(q["q"]), eng_select,
           sel("sev", q["sev"], [*SEVERITY_ORDER, "critical,high"], "All severities"),
           sel("scanner", q["scanner"], scanners, "All scanners"),
           sel("target", q["target"], targets, "All targets"),
           sel("status", q["status"], ESTATE_STATUSES, "Any status"),
           sel("sort", q["sort"], ESTATE_SORTS, "Sort: severity"),
           res["total"], res["instances"], res["targets"]))

    active = [_chip_link("%s: %s" % (k, v), q, k)
              for k, v in sorted(q.items()) if v and k != "sort"]
    chips = ("<div style='display:flex;gap:.4rem;flex-wrap:wrap;margin-bottom:.6rem'>"
             "%s</div>" % "".join(active)) if active else ""

    if not res["rows"]:
        why = ("%d row(s) across the estate; the filters above exclude them all."
               % len(rows))
        if res.get("unknown_filters"):
            # Say which value could never match, or "0 rows" under a chip
            # reads as "nothing critical" rather than "you misspelt it".
            why = ("%s &mdash; nothing can match it, so 0 rows here means the "
                   "value, not the estate." % E("; ".join(res["unknown_filters"])))
        return ("<h1>Estate</h1>" + sub + controls + chips
                + empty_state("findings", "Nothing matches", why))

    blocks = []
    for r in res["rows"]:
        tgt_rows = "".join(
            "<tr><td><b>%s</b><div class='mono muted' style='font-size:.7rem'>%s"
            "</div></td><td>%d instance%s</td><td>%s</td>"
            "<td><a href='/findings?run=%s'>findings &rarr;</a> &middot; "
            "<a href='/triage?run=%s'>triage &rarr;</a></td></tr>"
            % (E(_short_target(t)), E(t), d["instances"],
               "" if d["instances"] == 1 else "s",
               ("<span class='regress'>%d regressed</span>" % d["regressed"])
               if d["regressed"] else
               ("<span class='attn-i gap'>gap</span>" if d["incomplete"]
                else "<span class='muted'>open</span>"),
               E(d["run_id"]), E(d["run_id"]))
            for t, d in sorted(r["targets"].items()))
        dec = r["decision"]
        marks = ""
        if r["regressed"]:
            marks += "<span class='dchip regress'>%d regressed</span>" % r["regressed"]
        if dec["status"] != "open":
            label = (dec["status"] if dec["status"] != "partial"
                     else "%s %d/%d" % (dec["latest"], dec["decided"], dec["total"]))
            marks += ("<span class='dchip dec'>%s &middot; %s</span>"
                      % (E(label), E(dec["who"])))
        seen = ""
        if r["first_seen"]:
            seen = ("<div class='muted' style='font-size:.78rem;margin:.3rem 0'>"
                    "First seen %s &middot; last %s</div>"
                    % (E(_fmt_run_time(r["first_seen"])),
                       E(_fmt_run_time(r["last_seen"] or r["first_seen"]))))
        blocks.append(
            "<details class='card tight' style='margin-bottom:.6rem'>"
            "<summary style='cursor:pointer;display:flex;gap:.7rem;"
            "align-items:center;padding:.15rem 0'>%s<b style='flex:1'>%s</b>"
            "<span class='mono muted' style='font-size:.75rem'>%s &middot; %s</span>"
            "%s<span class='dchip'>%d target%s</span>"
            "<span class='dchip'>%d instance%s</span></summary>"
            "<div style='padding:.6rem 0 .2rem'>%s"
            "<div style='overflow-x:auto'><table><thead><tr><th>Target</th>"
            "<th>Instances</th><th>State</th><th></th></tr></thead>"
            "<tbody>%s</tbody></table></div></div></details>"
            % (sev_pill(r["severity"]), E(r["title"]), E(r["scanner"]), E(r["rule"]),
               marks, len(r["targets"]), "" if len(r["targets"]) == 1 else "s",
               r["instances"], "" if r["instances"] == 1 else "s", seen, tgt_rows))

    def page_link(n, label):
        rest = {k: v for k, v in q.items() if v}
        rest["page"] = n
        return ("<a class='btn ghost' href='/estate?%s'>%s</a>"
                % ("&amp;".join("%s=%s" % (E(k), E(str(v)))
                                for k, v in sorted(rest.items())), E(label)))

    nav = ""
    if res["pages"] > 1:
        bits = []
        if res["page"] > 1:
            bits.append(page_link(res["page"] - 1, "← previous"))
        if res["page"] < res["pages"]:
            bits.append(page_link(res["page"] + 1, "next →"))
        nav = ("<div style='display:flex;gap:.5rem;align-items:center;"
               "margin-top:.8rem'>%s</div>" % "".join(bits))

    count = ("<p class='sub'>Showing %d&ndash;%d of %d row(s), page %d of %d. "
             "%d instance(s) across %d target(s). Sorted by %s.%s%s</p>"
             % (res["first"], res["last"], res["total"], res["page"], res["pages"],
                res["instances"], res["targets"], E(res["sort"]),
                " The sort you asked for is not one this page knows, so it fell "
                "back to severity." if res["sort_fell_back"] else "",
                " There is no page %d, so this is the last one."
                % page_no if res["clamped"] else ""))
    if res.get("unknown_filters"):
        count += ("<p class='sub' style='color:var(--gap)'>&#9650; %s &mdash; nothing "
                  "can match it, so 0 rows here means the value, not the estate.</p>"
                  % E("; ".join(res["unknown_filters"])))
    return ("<h1>Estate</h1>" + sub + controls + chips + count
            + "".join(blocks) + nav)


__all__ = ["view_estate"]
