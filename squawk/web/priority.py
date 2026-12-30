"""`/priority`: findings ranked by known exploitation, EPSS and severity."""

from typing import Optional

from squawk.core import SEVERITY_ORDER, self_command
from squawk.evidence import list_runs, load_findings
from squawk.feeds import FEED_STALE_DAYS, PRIORITY_TIERS, feed_ages, load_feeds, rank_run
from squawk.markup import E, empty_state, sev_pill
from squawk.web.parts import _detail_block, _why, engagement_scope, run_picker


def view_priority(root: str, run_id: Optional[str],
                  engagement: Optional[str] = None,
                  target: Optional[str] = None) -> str:
    """The shortlist: what to act on first, and why each item is there. A run
    with four hundred findings should leave an operator with an hour a list
    they can finish. The feed status is stated up front, every item carries
    its reason, and everything below the line is counted, never hidden."""
    runs = list_runs(root)
    if not runs:
        return ("<h1>Priority</h1><p class='sub'>What to act on first.</p>"
                + empty_state("priority", "No runs yet",
                              "Run a scan and its shortlist lands here.",
                              "<a class='btn' href='/scan'>Run a scan</a>"))
    all_runs = runs
    runs, engagement, target, scope_controls = engagement_scope(
        root, runs, engagement, target)
    # Unknown run id is an error; a valid run pushed out of scope by an
    # engagement/target switch falls back to the newest in scope, not a dead end.
    man = next((m for m in runs if m["run_id"] == run_id), None) if run_id else (
        runs[0] if runs else None)
    if man is None and run_id and any(m["run_id"] == run_id for m in all_runs):
        man = runs[0] if runs else None
    if man is None:
        return ("<h1>No such run</h1>" + empty_state(
            "priority", "That run id is not on record",
            "The id in the address matches no run in this evidence root."))
    findings = load_findings(man["_dir"])
    feeds = load_feeds(root)
    ranked = rank_run(findings, feeds)

    head = ("<h1>Priority</h1><p class='sub'>What to act on first in one run, "
            "and why each item is on the list. This is one run's shortlist; "
            "<a href='/intel'>Intel</a> is the same question across every "
            "target.</p>%s"
            % run_picker(runs, man, "/priority", extra=scope_controls))
    ages = dict((n, (a, d)) for n, a, d in feed_ages(root))
    if not ranked["feeds_present"]:
        feed_line = ("<div class='card tight' style='border-left:4px solid "
                     "var(--gap)'><b>Exploitability feeds not fetched.</b> "
                     "<span class='muted'>Nothing below is ranked by whether it "
                     "is exploited; the tiers fall back to severity and each "
                     "item says so. Run <span class='mono'>%s</span> to fetch "
                     "CISA KEV and EPSS.</span></div>" % E(self_command("--feeds")))
    else:
        stale = [n for n, (a, _d) in ages.items() if a is None or a > FEED_STALE_DAYS]
        kev, epss = ("at a time not on record" if a is None else "%d day(s) ago" % a
                     for a in (ages["kev"][0], ages["epss"][0]))
        feed_line = ("<div class='card tight' style='border-left:4px solid %s'>"
                     "<b>Feeds: CISA KEV %d entries, fetched %s; EPSS %d, fetched %s.</b> "
                     "<span class='muted'>%s</span></div>"
                     % ("var(--gap)" if stale else "var(--ok)",
                        len(feeds["kev"]), kev, len(feeds["epss"]), epss,
                        "STALE: exploitation observed since the fetch is not "
                        "reflected here; run --feeds." if stale else
                        "Reachability is not assessed: no scanner in this run "
                        "reports whether a vulnerable package is on a live path."))

    def rows(items):
        out = []
        for g in items:
            n = len(g["items"])
            paths = sorted({f.get("path") or "/" for f in g["items"]})[:4]
            out.append(
                "<details class='card tight' style='margin:.4rem 0'>"
                "<summary style='cursor:pointer;display:flex;gap:.6rem;"
                "align-items:center;padding:.1rem 0'>%s<b style='flex:1'>%s</b>"
                "<span class='mono muted' style='font-size:.72rem'>%s &middot; %s"
                "</span><span class='dchip'>%d instance%s</span></summary>"
                "<div style='padding:.5rem 0 .2rem'>"
                "<div class='mono muted' style='font-size:.66rem;letter-spacing:"
                ".09em;text-transform:uppercase'>Why it is here</div>"
                "<div style='font-size:.85rem;margin:.2rem 0 .5rem'>%s</div>%s"
                "<div class='mono muted' style='font-size:.7rem;margin-top:.4rem'>"
                "%s</div></div></details>"
                % (sev_pill(g["sev"]), E(g["title"]), E(g["scanner"]),
                   E(g["rule"]), n, "" if n == 1 else "s", _why(g["why"]),
                   _detail_block(g["detail"]), E(" · ".join(paths))))
        return "".join(out)

    sections = []
    shortlisted = 0
    for key, title, desc in PRIORITY_TIERS:
        items = ranked["tiers"][key]
        if not items:
            continue
        shortlisted += sum(len(g["items"]) for g in items)
        sections.append("<div class='card'><h3>%s <span class='dchip'>%d</span>"
                        "</h3><p class='muted' style='font-size:.82rem'>%s</p>%s"
                        "</div>" % (E(title), len(items), E(desc), rows(items)))
    below_n = sum(ranked["below"].values())
    below = " &middot; ".join("%d %s" % (ranked["below"][s], s)
                              for s in SEVERITY_ORDER if ranked["below"].get(s))
    tail = ("<div class='card tight'><b>Below the shortlist: %d finding(s) in "
            "%d group(s).</b> <span class='muted'>%s. They are not hidden; open "
            "<a href='/findings?run=%s'>Findings</a> to see all %d.</span></div>"
            % (below_n, ranked["groups"] - sum(len(v) for v in ranked["tiers"].values()),
               E(below) if below else "nothing", E(man["run_id"]), len(findings)))
    if not sections:
        sections.append(empty_state(
            "priority", "Nothing on the shortlist",
            "No finding in this run is exploited now, likely to be, or of "
            "critical or high severity. %d finding(s) sit below the line."
            % below_n))
    summary = ("<p class='sub'>%d of %d finding(s) shortlisted%s.</p>"
               % (shortlisted, len(findings),
                  " across %d tier(s)" % len(sections) if shortlisted
                  else "; no tier has an entry"))
    return head + feed_line + summary + "".join(sections) + tail


__all__ = ["view_priority"]
