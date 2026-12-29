"""`/history`: every run, and any run that could not be read."""

from typing import Dict, List, Optional, Tuple

from squawk.core import mask_account
from squawk.evidence import (
    diff_runs,
    history_counts,
    history_entries,
    list_runs,
    target_key,
    unreadable_runs,
)
from squawk.markup import E, empty_state, icon
from squawk.web.layout import _fmt_run_time, _short_target
from squawk.web.parts import engagement_scope


def _unreadable_card(bad: List[Tuple[str, str]]) -> str:
    """A banner naming each run whose manifest cannot be read."""
    rows = "".join("<li><span class='mono'>%s</span>: %s</li>" % (E(name), E(why))
                   for name, why in bad)
    return ("<div class='banner'><b>%d run(s) could not be read.</b> Each is on "
            "disk, is counted in the top bar, and is in no page or count "
            "below. Its evidence may be damaged: run verify.<ul>%s</ul></div>"
            % (len(bad), rows))


def view_history(root: str, engagement: Optional[str] = None,
                 target: Optional[str] = None) -> str:
    """History, with any run that could not be read named under the title.
    Before, such a run left the page with no word, and a store holding only
    unreadable runs showed "No history yet"."""
    body = _history_runs(root, engagement, target)
    bad = unreadable_runs(root)
    if not bad:
        return body
    cut = body.find("</p>") + len("</p>") if "</p>" in body else 0
    return body[:cut] + _unreadable_card(bad) + body[cut:]


def _diff_cell(info: dict) -> str:
    """What changed for one scanner, from its `diff_runs` entry."""
    if info["silent"]:
        return "<span class='silent'>silent — %s</span>" % E(info["reason"])
    parts = []
    if info["added"]:
        parts.append("<span class='added'>+%d new</span>" % len(info["added"]))
    if info["removed"]:
        parts.append("<span class='removed'>&minus;%d resolved</span>" % len(info["removed"]))
    if info.get("not_read"):
        parts.append("<span class='silent'>%d in files not read</span>" % len(info["not_read"]))
    if info.get("not_seen"):
        parts.append("<span class='silent'>%d not seen, still open</span>"
                     % len(info["not_seen"]))
    for kind, words in (("unchecked", "no longer checked"), ("renamed", "renamed")):
        if info.get(kind):
            parts.append("<span class='silent'>%d %s</span>" % (len(info[kind]), words))
    if not parts:
        parts.append("<span class='muted'>no change (%d)</span>" % info["unchanged"])
    return " · ".join(parts)


def _history_runs(root: str, engagement: Optional[str] = None,
                  target: Optional[str] = None) -> str:
    runs = list_runs(root)
    if not runs:
        return ("<h1>History</h1><p class='sub'>Run cadence and identity-level "
                "drift.</p>"
                + empty_state("history", "No history yet",
                              "Each run is kept as immutable evidence; once a "
                              "target has two runs, the drift between them shows here.",
                              "<a class='btn' href='/scan'>Run a scan</a>"))
    runs, engagement, target, controls = engagement_scope(root, runs, engagement, target)
    bar = ("<form method='get' action='/history' class='card tight' style='display:"
           "flex;gap:.6rem;align-items:center;margin-bottom:1rem'>%s</form>"
           % controls) if controls else ""
    groups: Dict[str, List[dict]] = {}
    for m in runs:
        groups.setdefault(target_key(m), []).append(m)
    blocks = ["<h1>History</h1><p class='sub'>Diffs only compare runs of the "
              "same target. A scanner that did not run in both is <i>silent</i>, "
              "never <i>resolved</i>.</p>" + bar + "<div class='grid cols-auto'>"]
    for group in groups.values():
        group_sorted = sorted(group, key=lambda m: m["run_id"], reverse=True)
        newest = group_sorted[0]
        head = ("<h3>%s <span class='muted' style='font-weight:400'>· %s</span></h3>"
                "<div class='mono muted' style='font-size:.72rem;margin-bottom:.5rem'>%s</div>"
                % (E(_short_target(newest.get("target", ""))),
                   E(newest.get("service_label", "")),
                   E(mask_account(newest.get("target", "")))))
        # The target's remediation record as of its newest run: what is open,
        # what was resolved and when, what came back. Regressions are loud.
        entries, persisted = history_entries(root, newest)
        counts = history_counts(entries)
        dated = sorted(((k, v) for k, v in entries.items()
                        if v.get("status") in ("resolved", "regressed")),
                       key=lambda kv: (kv[1].get("regressed_on") or kv[1].get("resolved_on")
                                       or "", kv[0]), reverse=True)
        tl_rows = "".join(
            "<tr><td class='mono' style='font-size:.72rem'>%s &middot; %s</td><td>%s</td></tr>"
            % (E(t), E(i),
               ("<span class='regress'>regressed %s</span> <span class='muted'>after "
                "resolved %s</span>" % (E(_fmt_run_time(v.get("regressed_on") or "")),
                                        E(_fmt_run_time(v.get("resolved_on") or ""))))
               if v.get("status") == "regressed" else
               "<span class='removed'>resolved %s</span>"
               % E(_fmt_run_time(v.get("resolved_on") or "")))
            for (t, i), v in dated[:60])
        timeline_html = (
            "<div style='display:flex;gap:.4rem;flex-wrap:wrap;margin:.2rem 0 .5rem'>"
            "<span class='dchip'>%d open</span><span class='dchip'>%d resolved</span>"
            "%s%s</div>%s"
            % (counts.get("open", 0), counts.get("resolved", 0),
               "".join("<span class='dchip'>%d %s</span>" % (counts[k], words) for k, words in (
                   ("unchecked", "no longer checked"), ("renamed", "renamed")) if counts.get(k)),
               "<span class='dchip regress'>%d regressed</span>" % counts["regressed"]
               if counts.get("regressed") else "",
               ("<details><summary class='muted' style='cursor:pointer;font-size:.8rem'>"
                "Resolved and regressed, with dates%s</summary><table><tbody>%s</tbody>"
                "</table></details>"
                % ("" if persisted else " (reconstructed now)", tl_rows))
               if tl_rows else ""))
        if len(group_sorted) < 2:
            body = ("<p class='muted' style='font-size:.85rem'>One run so far "
                    "(%s) — nothing to diff against yet.</p>"
                    % E(_fmt_run_time(newest["run_id"])))
        else:
            d = diff_runs(group_sorted[1], newest)
            rows = []
            for tool, info in d.items():
                rows.append("<tr><td class='mono' style='width:90px'>%s</td>"
                            "<td>%s</td></tr>" % (E(tool), _diff_cell(info)))
            body = ("<div class='muted' style='font-size:.75rem;margin-bottom:.3rem'>"
                    "%s &rarr; %s</div><table><tbody>%s</tbody></table>"
                    "<a class='btn ghost' style='margin-top:.6rem' "
                    "href='/compare?run=%s'>%s What changed</a>"
                    % (E(_fmt_run_time(group_sorted[1]["run_id"])),
                       E(_fmt_run_time(newest["run_id"])), "".join(rows),
                       E(newest["run_id"]), icon("compare")))
        blocks.append("<div class='card'>%s%s%s</div>" % (head, timeline_html, body))
    blocks.append("</div>")
    return "".join(blocks)


__all__ = ["view_history"]
