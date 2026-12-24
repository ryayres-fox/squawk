"""`/checklist`: the manual review an engagement is signed off with."""

import os
from typing import Dict, List, Optional

from squawk.checklist import checklist_items, current_checks, load_checklist, signoff_state
from squawk.engagements import engagement_names, load_engagements, resolve_engagement
from squawk.evidence import estate_runs
from squawk.markup import SEV_COLORS, E
from squawk.web.layout import _fmt_run_time

_CHECK_PILL = {
    "pass": ("&#10003; pass", "var(--ok)"),
    "na": ("N/A", "var(--muted)"),
    "fail": ("&#10007; fail", None),            # None -> critical colour, resolved below
    "open": ("open", "var(--gap)"),
}


def view_checklist(root: str, engagement: Optional[str] = None, msg: str = "") -> str:
    """The pre-handover signoff: a manual-review checklist, per engagement, each
    tick a sealed ledger line. "Ready to hand over" means every item is `pass`
    or `N/A`, none `open` or `fail` — the gate a reviewer clears before results
    go into a report. The list is a general default; a `checklist.md` in the
    evidence root replaces it."""
    live, _van, _bt = estate_runs(root)
    eng_map = load_engagements(root)
    options = engagement_names(live.values(), eng_map)
    engagement = resolve_engagement(engagement, live.values(), eng_map)
    if engagement is None:
        engagement = options[0] if options else "Unassigned"
    if engagement not in options:
        options = [engagement, *options]

    items = checklist_items(root)
    current = current_checks(root, engagement)
    state = signoff_state(root, engagement, items)
    custom = bool(load_checklist(root)) and os.path.isfile(
        os.path.join(root, "checklist.md"))

    opts = "".join(
        "<option value='%s'%s>%s</option>"
        % (E(n), " selected" if n == engagement else "", E(n)) for n in options)
    picker = ("<form method='get' action='/checklist' style='margin:0'>"
              "<span class='mono muted' style='font-size:.72rem;letter-spacing:.09em;"
              "text-transform:uppercase'>Engagement</span> "
              "<select name='engagement' onchange='this.form.submit()'>%s</select>"
              "</form>" % opts)

    if state["ready"]:
        sign = (" &middot; signed off by <b>%s</b> at %s" % (E(state["who"]),
                E(_fmt_run_time(state["at"]))) if state["who"] else "")
        banner = ("<div class='card tight' style='border-left:4px solid var(--ok)'>"
                  "<b style='color:var(--ok)'>&#10003; Ready to hand over.</b> "
                  "All %d item(s) are pass or N/A%s.</div>"
                  % (state["total"], sign))
    else:
        bits = []
        if state["open"]:
            bits.append("%d not reviewed" % state["open"])
        if state["failed"]:
            bits.append("%d failed" % state["failed"])
        banner = ("<div class='card tight' style='border-left:4px solid var(--gap)'>"
                  "<b>Not ready to hand over.</b> <span class='muted'>%s of %d item(s) "
                  "— %s. Clear every item (pass or N/A) before the report goes out."
                  "</span></div>"
                  % (state["passed"] + state["na"], state["total"],
                     ", ".join(bits) or "in progress"))

    crit = SEV_COLORS["critical"]

    def status_pill(st: str) -> str:
        label, colour = _CHECK_PILL[st]
        colour = colour or crit
        return ("<span class='pill' style='color:%s;border-color:color-mix(in srgb,"
                "%s 42%%,transparent);background:color-mix(in srgb,%s 12%%,transparent)'>"
                "%s</span>" % (colour, colour, colour, label))

    def item_form(item: dict) -> str:
        ev = current.get(item["id"])
        st = ev["status"] if ev else "open"
        note_val = ev.get("note", "") if ev else ""
        buttons = "".join(
            "<button name='status' value='%s' class='btn%s' style='padding:.12rem "
            ".5rem;font-size:.78rem'>%s</button>"
            % (val, "" if st == val else " ghost", lbl)
            for val, lbl in (("pass", "&#10003;"), ("na", "N/A"), ("fail", "&#10007;")))
        return (
            "<form method='post' action='/check' style='display:flex;gap:.3rem;"
            "align-items:center;margin:0'>"
            "<input type='hidden' name='engagement' value='%s'>"
            "<input type='hidden' name='item' value='%s'>"
            "<input name='note' value='%s' placeholder='note (optional)' "
            "style='flex:1;min-width:120px;font-size:.8rem'>%s</form>"
            % (E(engagement), E(item["id"]), E(note_val), buttons))

    by_section: Dict[str, List[dict]] = {}
    for item in items:
        by_section.setdefault(item["section"], []).append(item)
    blocks = []
    for section, its in by_section.items():
        rows = "".join(
            "<tr><td style='width:46%%'>%s</td><td>%s</td><td style='width:38%%'>%s</td></tr>"
            % (E(it["text"]), status_pill(current.get(it["id"], {}).get("status", "open")),
               item_form(it))
            for it in its)
        blocks.append(
            "<div class='card tight' style='margin-bottom:.6rem'><h3 style='margin:"
            ".2rem 0 .5rem'>%s</h3><table><tbody>%s</tbody></table></div>"
            % (E(section), rows))

    source = ("<span class='muted'>Using your <span class='mono'>checklist.md</span>."
              "</span>" if custom else
              "<span class='muted'>Built-in default. Drop a <span class='mono'>"
              "checklist.md</span> in the evidence root to use your own.</span>")
    note = ("<div class='banner'>%s</div>" % E(msg)) if msg else ""
    return (
        "<h1>Checklist</h1><p class='sub'>A manual-review signoff before results "
        "go into a report. Per engagement; every tick is a sealed ledger line. "
        "%s<br><span class='muted'>Backup sweep: <span class='mono'>squawk greps "
        "&lt;app-dir&gt;</span> greps the coverage areas beside the scanners &mdash; "
        "a hit is a place to look.</span></p>%s"
        "<div class='card tight' style='display:flex;gap:1rem;align-items:center;"
        "justify-content:space-between;margin-bottom:.6rem'>%s</div>%s%s"
        % (source, note, picker, banner, "".join(blocks)))


__all__ = ["view_checklist"]
