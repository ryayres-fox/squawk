"""What the cloud panels are built from: a reading taken from the ledger, and the
tiles, tables and notices that say what was and was not read."""

import json
import os
from typing import Dict, List, Optional, Sequence, Tuple

from squawk.analysis import CLOUD_DRILL
from squawk.core import as_text
from squawk.evidence import list_runs
from squawk.markup import E
from squawk.web.layout import _fmt_run_time
from squawk.web.parts import _why

# Which evidence file each cloud stage writes, and the tool key its ledger row
# carries. The ledger is the authority on whether that file is a reading.
CLOUD_READINGS = {
    "cloudorg": "cloud-org.json",
    "cloudinv": "cloud-inventory.json",
    "cloudenable": "cloud-enablement.json",
    "cloudiam": "cloud-iam.json",
    "cloudedge": "cloud-edge.json",
    "cloudfront": "cloud-frontdoor.json",
    "cloudstore": "cloud-storage.json",
    "cloudcontain": "cloud-containers.json",
    "clouddata": "cloud-dataservices.json",
    "cloudanalyzer": "cloud-analyzer.json",
}


def _ledger_row(man: dict, tool: str) -> "Optional[dict]":
    for row in (man.get("ledger") or []):
        if isinstance(row, dict) and row.get("tool") == tool:
            return row
    return None


def _cloud_reading(root: str, tool: str) -> "Tuple[Optional[dict], Optional[dict], Optional[dict]]":
    """(payload, ledger row, manifest) for one cloud stage's newest run.

    The payload is returned ONLY when the ledger says that stage is `ok`.

    Every panel used to open the raw file and reason over whatever it held. A
    stage the ledger marks `error` still wrote a payload — `{"users": [],
    "counts": {}}` for IAM, `{"regional": {}}` for edge — and the panel
    rendered it as a reading of an empty account. The review ran exactly that:
    a denied IAM read printed "the devices and keys were read, not assumed".

    It also stops the panels walking back through older runs hunting for a file
    that parses. A number from a reading three days ago, shown without saying
    so, is a worse answer than none."""
    for man in list_runs(root):
        if man.get("service") != "cloudinventory":
            continue
        row = _ledger_row(man, tool)
        if row is None:
            continue                     # this run did not have the stage
        # `gap` covers two different things and the difference is already in
        # the ledger. A stage that read SOME things and had one read fail has a
        # real payload and a non-zero `examined`; refusing to render that hid everything the stage
        # did read because of one thing it did not -- one unused-access analyzer failing could take
        # every finding from the working analyzer off the page, while the ledger went on counting
        # them. A stage that read NOTHING has `examined` zero, and rendering that would repeat the
        # original fault: a denied read printed as an empty account.
        status = row.get("status")
        examined = (row.get("coverage") or {}).get("examined")
        partial = (status == "gap"
                   and isinstance(examined, int) and examined > 0)
        if status != "ok" and not partial:
            return None, row, man
        data = _read_raw(man, CLOUD_READINGS.get(tool, ""))
        if data is None:
            # The ledger says ok and the file will not parse. That is a third
            # thing, and it is not a reading either.
            return None, dict(row, status="error",
                              detail="the ledger recorded this stage as ok and "
                                     "its evidence could not be read"), man
        return data, row, man
    return None, None, None


def _unavailable(title: str, row: "Optional[dict]", man: "Optional[dict]",
                 blurb: str = "") -> str:
    """The card a panel renders instead of a reading it does not have."""
    if row is None:
        return ""                         # the stage has never run: show nothing
    when = _fmt_run_time(as_text((man or {}).get("run_id"))) if man else ""
    detail = as_text(row.get("detail"))
    return ("<h2 style='margin:1.2rem 0 .3rem'>%s</h2>"
            "%s<div class='card tight' style='border-left:4px solid var(--gap)'>"
            "<b>This reading is not available.</b> "
            "<span class='muted'>The %s stage reported <span class='mono'>%s</span> "
            "on the newest run (%s), so there is nothing here to show. What it "
            "said: %s</span>"
            "<p class='muted' style='font-size:.78rem;margin:.45rem 0 0'>"
            "Nothing older is substituted. A number from an earlier reading, "
            "shown without saying so, is a worse answer than none.</p></div>"
            % (E(title),
               ("<p class='muted' style='font-size:.82rem;margin:0 0 .6rem'>%s</p>"
                % blurb) if blurb else "",
               E(as_text(row.get("tool"))), E(as_text(row.get("status"))),
               E(when or "unknown"), _why(detail or "nothing")))


def _unavailable_banner(row: "Optional[dict]", man: "Optional[dict]") -> str:
    """The estate banner when the organization read is not a reading.

    It sits above every number it qualifies, so when it cannot say what
    fraction of the estate this covers it has to say that, not nothing."""
    if row is None:
        return ""
    detail = as_text(row.get("detail"))
    return ("<div class='card tight' style='border-left:4px solid var(--gap);"
            "margin:.6rem 0'><b>How much of the estate this covers is not "
            "available.</b> <span class='muted'>The organization stage "
            "reported <span class='mono'>%s</span> on the newest run. "
            "Everything below is about one account, and whether there are "
            "others is not known here. What it said: %s</span></div>"
            % (E(as_text(row.get("status"))), _why(detail or "nothing")))


def _read_raw(man: dict, name: str) -> "Optional[dict]":
    """One stage's evidence from a run, or None. A file that will not parse is
    None and not {} — an empty reading and an unreadable one are different."""
    path = os.path.join(man.get("_dir", ""), "raw", name)
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def drill_link(key: str, body: str) -> str:
    """Wrap a number in a link to what is behind it.

    A count is a claim, and a claim a reader cannot check is one they have to
    take on trust. Every figure that names a set of resources links to that
    set — from the same saved reading, so the list and the number can never
    disagree. A key with no extractor renders as plain text rather than a dead
    link, because a link that goes nowhere is worse than none."""
    if key not in CLOUD_DRILL:
        return body
    return ("<a href='/cloud/detail?what=%s' style='color:inherit;"
            "text-decoration:none;border-bottom:1px dotted currentColor' "
            "title='Show what is behind this number'>%s</a>" % (E(key), body))


def _num(key: str, value: object, colour: str = "inherit",
         weight: str = "500", size: str = "1rem") -> str:
    """One number on a tile, linked to what is behind it."""
    return drill_link(key, "<span class='mono' style='font-size:%s;"
                           "font-weight:%s;color:%s'>%s</span>"
                      % (size, weight, colour, E(str(value))))


def _unreadable_note(count: object) -> str:
    """The suffix a tile carries when part of what it counts was refused."""
    return (" (%d unreadable)" % count
            if isinstance(count, int) and not isinstance(count, bool) and count
            else "")


def _is_partial(row: "Optional[dict]") -> bool:
    """Whether this stage read some things and had a read fail."""
    return isinstance(row, dict) and row.get("status") == "gap"


def _partial_notice(row: "Optional[dict]") -> str:
    """Said ABOVE the numbers when a stage read some things and not others.

    Not a caveat at the bottom: every count in the section below it is short by
    whatever the failed read held, and a reader who stops at the tiles would
    take them at face value."""
    if not isinstance(row, dict) or not _is_partial(row):
        return ""
    return ("<div class='card tight' style='border-left:4px solid var(--gap);"
            "margin-bottom:.6rem'><b>Part of this reading failed.</b> "
            "<span class='muted'>%s Every count below is short by whatever "
            "that read held — it is a floor, not a total.</span></div>"
            % _why(row.get("detail")))


def _panel(title: str, blurb: str, tiles: str, found: str, caveats: str,
           extra: str = "", row: "Optional[dict]" = None) -> str:
    """The shape every cloud section shares: a blurb, linked tiles, what was
    found, and what the reading does not settle."""
    return ("<h2 style='margin:1.2rem 0 .3rem'>%s</h2>"
            "<p class='muted' style='font-size:.82rem;margin:0 0 .6rem'>%s</p>"
            "%s"
            "<div class='grid cols-3' style='margin-bottom:.7rem'>%s</div>"
            "<div class='card tight'>%s</div>%s"
            "<div class='card tight' style='border-left:4px solid var(--gap);"
            "margin-top:.6rem'><h3 style='margin:0 0 .35rem'>What this does "
            "not tell you</h3><ul class='muted' style='font-size:.82rem;"
            "margin:0 0 0 1rem'>%s</ul></div>"
            % (E(title), blurb, _partial_notice(row), tiles, found,
               extra, caveats))


def _finding_rows(rows: "List[dict]", empty: str,
                  row: "Optional[dict]" = None,
                  collapse: "Sequence[Tuple[str, str, str]]" = ()) -> str:
    """The findings a section names, one block each.

    A rule that fires on dozens of resources is one pattern, not dozens of
    things to read, and printing a paragraph for each of them buries the
    findings that are not a pattern -- the analyzer section can run to pages
    of identical text. `collapse` names those rules, as
    (the finding's key, the number on this page holding the same set, the
    sentence to print). The count is exact and the number links to every
    member, so nothing is hidden: it moves behind the number, which is where
    the rest of this page keeps its detail (I12).
    """
    folded = set(key for key, _drill, _phrase in collapse)
    counted: Dict[str, int] = {}
    body = []
    for found in rows:
        key = as_text(found.get("key"))
        if key in folded:
            counted[key] = counted.get(key, 0) + 1
            continue
        colour = {"critical": "var(--crit)", "high": "var(--high)",
                  "medium": "var(--gap)", "low": "var(--muted)"}.get(
                      found["severity"], "var(--gap)")
        body.append("<div style='border-left:3px solid %s;padding:.35rem 0 "
                    ".35rem .6rem;margin-bottom:.45rem'><b class='mono'>%s</b> "
                    "<span class='muted' style='font-size:.75rem'>%s</span><br>"
                    "<span style='font-size:.85rem'>%s</span></div>"
                    % (colour, E(found["resource"]), E(found.get("region", "")),
                       _why(found["why"])))
    for key, drill, phrase in collapse:
        if not counted.get(key):
            continue
        body.append("<div style='border-left:3px solid var(--muted);"
                    "padding:.35rem 0 .35rem .6rem;margin-bottom:.45rem'>"
                    "<span style='font-size:.85rem'>%s %s</span></div>"
                    % (drill_link(drill, "<b class='mono'>%d</b>"
                                  % counted[key]), E(phrase)))
    if body:
        return "".join(body)
    if _is_partial(row):
        # The clean negative is exactly what must not print over a read that
        # was refused (I1). The counts above are real and the section still
        # renders them; "nothing was found" is not a sentence this reading has
        # earned.
        return ("<p class='muted' style='font-size:.85rem;margin:0'>Nothing "
                "was found in what could be read, and part of this reading "
                "failed — so this is not the same as nothing being there.</p>")
    return "<p class='muted' style='font-size:.85rem;margin:0'>%s</p>" % empty


__all__ = ["CLOUD_READINGS", "drill_link"]
