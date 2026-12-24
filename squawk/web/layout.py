"""The frame every page sits in: the stylesheet and scripts, the header and its
clocks, and the small formatters most pages use."""

import calendar
import datetime
import os
import time
from typing import Optional, Tuple

from squawk.core import STALE_SCAN_DAYS, as_text, mask_account, version_text
from squawk.markup import SEV_COLORS, SEV_MARKS, E, icon, static_text

PAGE_CSS = static_text("page.css")
_THEME_JS = static_text("theme.js")
CLOCK_JS = static_text("clocks.js")


def rescan_form(service_key: str, target: str,
                label: str = "Rescan", cls: str = "btn ghost") -> str:
    """A one-click rescan of a target already scanned: re-runs the same service
    against the same target rather than making the operator re-type it. It POSTs
    to the same /run endpoint the scan form uses, so it inherits the origin
    check, the scope resolution and the DAST private-target rail for free."""
    return ("<form method='post' action='/run' style='display:inline'>"
            "<input type='hidden' name='service' value='%s'>"
            "<input type='hidden' name='target' value='%s'>"
            "<button class='%s' type='submit' title='Re-run this scan and "
            "compare against this run'>%s %s</button></form>"
            % (E(service_key), E(target), cls, icon("rescan"), E(label)))


def page(title: str, body: str, active: str = "",
         ctx: str = "", head_extra: str = "") -> bytes:
    nav_items = [("", "overview", "Overview"), ("scan", "scan", "Scan"),
                 ("findings", "findings", "Findings"),
                 ("estate", "findings", "Estate"),
                 ("priority", "priority", "Priority"),
                 ("intel", "priority", "Intel"), ("triage", "triage", "Triage"),
                 ("checklist", "triage", "Checklist"),
                 ("reports", "reports", "Reports"),
                 ("history", "history", "History"),
                 ("cloud", "cloud", "Cloud"),
                 ("baselines", "baselines", "Baselines")]
    nav = "".join(
        "<a href='/%s' class='%s'>%s<span>%s</span></a>"
        % (route, "on" if key == active else "", icon(key), label)
        for route, key, label in nav_items)
    legend = "".join(
        "<div><span class='mark' style='background:%s'>%s</span>%s</div>"
        % (SEV_COLORS[s], SEV_MARKS[s], s)
        for s in ("critical", "high", "medium", "low"))
    scope = (
        "<svg width='26' height='26' viewBox='0 0 30 30' fill='none'>"
        "<circle cx='15' cy='15' r='13' stroke='#2f5a5c' stroke-width='1.4'/>"
        "<circle cx='15' cy='15' r='7.5' stroke='#2f5a5c' stroke-width='1.2'/>"
        "<circle cx='15' cy='15' r='2' fill='#3fd6cc'/>"
        "<path d='M15 15 L26 8' stroke='#3fd6cc' stroke-width='1.6' stroke-linecap='round'/>"
        "<path d='M15 2 v3 M15 25 v3 M2 15 h3 M25 15 h3' stroke='#2f5a5c' "
        "stroke-width='1.4' stroke-linecap='round'/></svg>")
    toggle = (
        "<div class='themetoggle' role='group' aria-label='Theme'>"
        "<button id='t-light' type='button' onclick=\"sqTheme('light')\">"
        "<svg viewBox='0 0 20 20'><circle cx='10' cy='10' r='4'/>"
        "<path d='M10 1.5v2M10 16.5v2M1.5 10h2M16.5 10h2M4 4l1.4 1.4M14.6 14.6L16 16"
        "M16 4l-1.4 1.4M5.4 14.6L4 16' stroke-linecap='round'/></svg>Light</button>"
        "<button id='t-dark' type='button' onclick=\"sqTheme('dark')\">"
        "<svg viewBox='0 0 20 20'><path d='M16 11a6.5 6.5 0 11-7-7 5 5 0 007 7z' "
        "stroke-linejoin='round'/></svg>Dark</button></div>")
    doc = (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>%s · Squawk</title><style>%s</style>%s</head><body>"
        "<div class='shell'>"
        "<aside class='side'><div class='brand'>%s<div>SQUAWK"
        "<div class='tagline'>covering your six</div>"
        "<div class='build' title='the version and the commit this code was built from'>"
        "%s</div></div></div><nav>%s</nav>%s"
        "<div class='legend'>Severity%s"
        "<div class='loop'><span class='dot'></span>loopback only · read-only</div>"
        "</div></aside>"
        "<div class='content'><div class='topbar'><div class='ctx'>%s</div>"
        "<a class='btn' href='/scan'>%s Run scan</a></div>%s"
        "<main>%s</main></div></div><script>%s</script><script>%s</script></body></html>"
        % (E(title), PAGE_CSS, head_extra, scope, E(version_text()), nav, toggle, legend,
           ctx or "", icon("scan"), clock_wall(), body, _THEME_JS, CLOCK_JS))
    return doc.encode("utf-8")


# The wall an operations room hangs: UTC first, because that is what the
# evidence is stamped in, then the desks the work moves between, west to east.
# Canonical IANA names only — `Europe/Frankfurt` is a link that is absent from
# some tz databases, and a clock that silently vanished would be worse than
# one that was never offered.
WORLD_ZONES = (
    ("UTC", "UTC"),
    # Five: fifteen did not fit one strip and read as noise. The US coasts, the
    # central zone and the main European desk. The server's zone is added when
    # it is not one of these, so the machine that scanned is always on the wall.
    ("America/Los_Angeles", "Los Angeles"),
    ("America/Chicago", "Chicago"),
    ("America/New_York", "New York"),
    ("Europe/London", "London"),
)


# Every spelling of "no offset" the tz database carries. A container whose
# /etc/localtime points at Etc/UTC would otherwise have added an eleventh
# clock beside UTC showing the same time — the duplicate the wall exists to
# avoid, wearing a different name. Seen on python:3.9, 2026-09-07.
UTC_ALIASES = frozenset({
    "UTC", "Etc/UTC", "Etc/GMT", "GMT", "GMT0", "GMT+0", "GMT-0", "Etc/GMT0",
    "Etc/GMT+0", "Etc/GMT-0", "Greenwich", "Etc/Greenwich", "Universal",
    "Etc/Universal", "Zulu", "Etc/Zulu", "UCT", "Etc/UCT",
})


def canonical_zone(zone: str) -> str:
    """The name this wall hangs a zone under. Only the UTC family is folded:
    two zones that merely share an offset today are still two zones and will
    part company at the next daylight-saving change."""
    return "UTC" if zone in UTC_ALIASES else zone


def _zone_now(zone: str, when: float) -> Optional[Tuple[str, str, str, str]]:
    """(HH:MM:SS, `Tue 08 Sep`, abbreviation, `UTC+9`) in a zone, or None when this
    machine's time-zone database does not have it. None is the honest answer:
    the clock is left off the wall and the wall says how many are missing."""
    try:
        from zoneinfo import ZoneInfo
        moment = datetime.datetime.fromtimestamp(when, ZoneInfo(zone))
    except Exception:
        return None
    # The offset comes with it: an operator reading a UTC run id off the page
    # can convert it against any clock on the wall without knowing which zones
    # are on daylight saving today.
    off = moment.strftime("%z")            # +0900
    off = "UTC%s%s" % (off[0], off[1:3].lstrip("0") or "0") + (
        ":%s" % off[3:] if off[3:] != "00" else "")
    return (moment.strftime("%H:%M:%S"), moment.strftime("%a %d %b"),
            moment.tzname() or zone, off)


def clock_wall() -> str:
    """The wall, the way an operations room hangs it: UTC, the US coasts, the
    central zone and London, each once.

    Two of the clocks are also facts about this run: one is badged **server**,
    the machine the scans run on, and one **you**, the browser reading. In
    this tool's lab those are two machines — a Kali VM and a laptop through a
    tunnel — and the evidence is stamped in a third zone, UTC. A run id read
    as local time is an hour's confusion at the wrong moment. Where the server
    or the reader is already on the wall, that clock is badged rather than
    drawn twice; where it is not, it is added.

    Server time is sent once as an epoch and ticked forward by the time spent
    on the page rather than re-read from the browser: a browser whose clock is
    wrong must not make the server's look wrong too."""
    now = time.time()
    local = time.localtime(now)
    offset = -(time.altzone if local.tm_isdst > 0 else time.timezone)
    server_zone = canonical_zone(_server_zone())
    zones = list(WORLD_ZONES)
    if server_zone and server_zone not in [z for z, _l in zones]:
        zones.append((server_zone, server_zone.rsplit("/", 1)[-1].replace("_", " ")))
    cells, missing = [], []
    for zone, label in zones:
        shown = _zone_now(zone, now)
        if shown is None:
            missing.append(zone)
            continue
        hhmmss, day, abbr, off = shown
        # Some zones have no name of their own — the tz database answers `+04`
        # for Dubai — and printing "+04 · UTC+4" says one thing twice.
        tail = off if (abbr == "UTC" or abbr[:1] in "+-") else "%s · %s" % (abbr, off)
        here = zone == server_zone
        # The zone's abbreviation is rendered once, by this machine's own tz
        # database (BST, JST, PDT) — the browser's `timeZoneName:'short'`
        # answers `GMT+1` for some of the same zones, and an operations wall
        # is read by those labels. It only changes at a DST boundary, so the
        # script updates the time and the date beside it and leaves it alone.
        #
        # A clock that is one of *these* machines is marked by the whole cell,
        # not by a chip in the corner: on a wall of ten identical clocks a
        # small badge is easy to miss, which is what the operator found.
        cells.append(
            "<div class='clk%s' data-zone='%s' title='%s · %s'>"
            "<span class='zone'>%s%s</span>"
            "<span class='now'>%s</span>"
            "<span class='day'><span class='dt'>%s</span> %s</span></div>"
            % (" here" if here else "", E(zone), E(zone), E(off),
               E(label if zone != "UTC" else "UTC · evidence"),
               "<span class='who'>server</span>" if here else "",
               E(hhmmss), E(day), E(tail)))
    note = ("<div class='clk miss' title='%s'>%d zone(s) missing from this "
            "machine&#39;s time-zone database</div>"
            % (E(", ".join(missing)), len(missing))) if missing else ""
    return ("<div class='clocks' id='sq-clocks' data-epoch='%.3f' "
            "data-offset='%d' data-server='%s'>%s%s</div>"
            % (now, offset, E(server_zone or ""), "".join(cells), note))


def _server_zone() -> str:
    """This machine's IANA zone name, or "" when it cannot be read as one.
    `time.tzname` gives an abbreviation (`CDT`), which is not a zone and is
    ambiguous across hemispheres, so the zone itself is what the wall needs."""
    try:
        import zoneinfo
        key = getattr(time, "tzname", ("",))[0]
        link = os.path.realpath("/etc/localtime")
        if "/zoneinfo/" in link:
            cand = link.split("/zoneinfo/", 1)[1]
            zoneinfo.ZoneInfo(cand)
            return cand
        env_tz = os.environ.get("TZ", "")
        if env_tz:
            zoneinfo.ZoneInfo(env_tz)
            return env_tz
        del key
    except Exception:
        return ""
    return ""


def _fmt_run_time(run_id_str: str) -> str:
    try:
        t = time.strptime(run_id_str[:16], "%Y%m%dT%H%M%SZ")
        return time.strftime("%b %d, %H:%M", t) + " UTC"
    except ValueError:
        return run_id_str


def _short_target(target: object) -> str:
    """What a target is called on screen. Every list, heading and picker goes
    through here, which is why the account mask lives here too -- and why it
    coerces first: this is fed straight from manifests on disk, and one run
    whose target was a JSON null raised out of here and took the entire
    Findings page down with it."""
    text = as_text(target)
    if "/" in text and not text.startswith(("image:",)):
        return os.path.basename(text.rstrip("/")) or text
    return mask_account(text)


def rel_time(run_id_str: str, now: Optional[float] = None) -> Tuple[str, bool]:
    """A run's age in words, and whether it is past STALE_SCAN_DAYS. Run ids
    are UTC stamps, so the arithmetic is done in UTC."""
    try:
        t = calendar.timegm(time.strptime(run_id_str[:15], "%Y%m%dT%H%M%S"))
    except (ValueError, OverflowError):
        return "", False
    secs = max(0.0, (now if now is not None else time.time()) - t)
    if secs < 90:
        txt = "just now"
    elif secs < 3600:
        txt = "%d min ago" % (secs // 60)
    elif secs < 86400:
        txt = "%d h ago" % (secs // 3600)
    else:
        txt = "%d d ago" % (secs // 86400)
    return txt, secs > STALE_SCAN_DAYS * 86400


def human_hours(hours: float) -> str:
    """An age a person reads without arithmetic: 40m, 3.2h, 4d."""
    if hours < 1:
        return "%dm" % max(1, round(hours * 60))
    if hours < 48:
        return "%.1fh" % hours
    return "%.1fd" % (hours / 24.0)


__all__ = [
    "CLOCK_JS",
    "PAGE_CSS",
    "UTC_ALIASES",
    "WORLD_ZONES",
    "canonical_zone",
    "clock_wall",
    "human_hours",
    "page",
    "rel_time",
    "rescan_form",
]
