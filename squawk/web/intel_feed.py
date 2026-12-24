"""`/intel/feed`: what CISA added lately, and which of it this estate has."""

from typing import Dict, List

from squawk.evidence import estate_runs, load_findings
from squawk.feeds import (
    epss_top,
    estate_cves,
    intel_provenance,
    kev_by_vendor,
    kev_ransomware,
    kev_recent,
    load_feeds,
    load_intel,
)
from squawk.markup import E, empty_state
from squawk.web.intel import _intel_chip
from squawk.web.parts import _cmp_section


def _mine(cve: str, cves: Dict[str, List[dict]]) -> str:
    """Whether a CVE from the wider feed is in the estate.

    "Not in your estate" is a statement about what you have scanned, never
    about what you run. The distinction is the whole reason this column reads
    "not in what you have scanned" rather than "not affected"."""
    if cve in cves:
        n = len(cves[cve])
        return ("<a href='/intel?cve=%s'><b>yours</b> &middot; %d instance%s</a>"
                % (E(cve), n, "" if n == 1 else "s"))
    return "<span class='muted'>not in what you have scanned</span>"


def _cve_vendor(cve: str, feeds: dict) -> str:
    """Vendor and product for a CVE, where anything on disk knows it. KEV names
    them; EPSS does not, so a CVE outside the catalogue has no vendor here
    until its detail is fetched."""
    entry = (feeds.get("kev") or {}).get(cve) or {}
    both = ("%s %s" % (entry.get("vendor", ""), entry.get("product", ""))).strip()
    return both or "—"


def _cve_what(root: str, cve: str, feeds: dict) -> str:
    """One line saying what a CVE is: the catalogue's own name for it, else the
    fetched summary, else a statement that it has not been fetched. Never a
    blank, because a blank in this column reads as "nothing to say" when the
    truth is "nobody asked"."""
    entry = (feeds.get("kev") or {}).get(cve) or {}
    if entry.get("name"):
        return str(entry["name"])[:90]
    detail = load_intel(root, cve)
    if detail and detail.get("summary"):
        return str(detail["summary"])[:90]
    return "not fetched — squawk feeds --intel"


def _feed_table(rows: List[dict], cves: Dict[str, List[dict]]) -> str:
    return ("<div style='overflow-x:auto'><table><thead><tr><th>CVE</th>"
            "<th>Vendor and product</th><th>What it is</th><th>Added</th>"
            "<th>In your estate?</th></tr></thead><tbody>%s</tbody></table></div>"
            % "".join(
                "<tr><td class='mono' style='white-space:nowrap'>"
                "<a href='/intel?cve=%s'>%s</a>%s</td>"
                "<td style='font-size:.82rem'>%s</td>"
                "<td style='font-size:.8rem'>%s</td>"
                "<td class='muted' style='white-space:nowrap;font-size:.78rem'>%s</td>"
                "<td style='font-size:.8rem'>%s</td></tr>"
                % (E(str(r.get("cve", ""))), E(str(r.get("cve", ""))),
                   " <span class='regress'>ransomware</span>"
                   if r.get("ransomware") else "",
                   E("%s %s" % (r.get("vendor", ""), r.get("product", ""))).strip(),
                   E(str(r.get("name") or r.get("summary", ""))[:90]),
                   E(str(r.get("added", ""))),
                   _mine(str(r.get("cve", "")), cves))
                for r in rows))


def view_intel_feed(root: str, days: int = 30) -> str:
    """The other half of intelligence: what is being exploited in the world,
    whether or not you run it.

    The catalogue is already on disk after `squawk feeds` — about 1,700 KEV
    entries and a third of a million EPSS scores — and until now the tool only
    ever asked it about the handful of CVEs in the estate. Everything here is
    that data read straight, with one column added that the raw feed cannot
    give you: whether it is in what you have scanned."""
    feeds = load_feeds(root)
    prov = intel_provenance(root)
    strip = "<div class='attn'>%s</div>" % "".join(_intel_chip(r) for r in prov)
    head = ("<h1>What is being exploited</h1>"
            "<p class='sub'>The catalogue at large, not filtered to your estate. "
            "<a href='/intel'>Your estate &rarr;</a></p>%s" % strip)
    if not feeds.get("present"):
        return head + empty_state(
            "priority", "The feeds have not been fetched",
            "CISA KEV and FIRST EPSS are the source for everything on this "
            "page. Nothing is shown rather than a zero, because a zero here "
            "would be a claim about the world. Run: squawk feeds")

    live, _vanished, _by = estate_runs(root)
    cves = estate_cves(list(live.values()), load_findings) if live else {}
    recent = kev_recent(feeds, days)
    mine_recent = sum(1 for r in recent if r["cve"] in cves)
    ransom = kev_ransomware(feeds)
    hot = epss_top(feeds)
    n_kev, n_epss = len(feeds["kev"]), len(feeds["epss"])

    caveat = ("<div class='banner'><b>The last column is about coverage, not "
              "exposure.</b> <span class='muted'>It says whether a CVE appears "
              "in the newest run of a target you have scanned. It cannot say "
              "whether you run the affected product somewhere this has never "
              "been pointed at, and most estates have more of those than "
              "not.</span></div>")

    body = [head, caveat]
    body.append(_cmp_section(
        "Added to KEV in the last %d days" % days,
        "%d of %d catalogue entries. %s"
        % (len(recent), n_kev,
           "%d of them %s in your estate."
           % (mine_recent, "is" if mine_recent == 1 else "are") if mine_recent
           else "None of them is in what you have scanned."),
        _feed_table(recent, cves) if recent else
        "<p class='muted' style='font-size:.85rem'>Nothing was added in that "
        "window. The feed is %s.</p>"
        % (("%d day(s) old" % prov[0]["age_days"])
           if prov[0].get("age_days") is not None else "present")))

    body.append(_cmp_section(
        "Flagged for use in ransomware",
        "%d of %d catalogue entries carry the flag; the %d most recent are "
        "shown. This is CISA's own marking, not an inference."
        % (sum(1 for e in feeds["kev"].values() if e.get("ransomware")),
           n_kev, len(ransom)),
        _feed_table(ransom, cves)))

    body.append(_cmp_section(
        "Highest EPSS scores overall",
        "The %d highest of %d scored CVEs. EPSS is a probability of "
        "exploitation in the next thirty days, not a severity, and a high "
        "score on something you do not run is not your problem."
        % (len(hot), n_epss),
        "<div style='overflow-x:auto'><table><thead><tr><th>CVE</th>"
        "<th>Vendor and product</th><th>What it is</th><th>EPSS</th>"
        "<th>In your estate?</th></tr></thead><tbody>%s</tbody></table></div>"
        % "".join(
            "<tr><td class='mono' style='white-space:nowrap'>"
            "<a href='/intel?cve=%s'>%s</a>%s</td>"
            "<td style='font-size:.82rem'>%s</td>"
            "<td style='font-size:.8rem'>%s</td>"
            "<td style='white-space:nowrap'>%.4f <span class='muted' "
            "style='font-size:.78rem'>%dth</span></td>"
            "<td style='font-size:.8rem'>%s</td></tr>"
            % (E(cve), E(cve),
               " <span class='regress'>ransomware</span>"
               if (feeds["kev"].get(cve) or {}).get("ransomware") else
               (" <span class='muted' style='font-size:.72rem'>KEV</span>"
                if cve in feeds["kev"] else ""),
               E(_cve_vendor(cve, feeds)), E(_cve_what(root, cve, feeds)),
               score, int(pct * 100), _mine(cve, cves))
            for cve, score, pct in hot)))

    vendors = kev_by_vendor(feeds)
    body.append(
        "<div class='card'><h3>Where exploitation is concentrated</h3>"
        "<p class='muted' style='font-size:.82rem'>KEV entries by vendor, "
        "across the whole catalogue. A crude shape, and useful mainly for "
        "recognising a vendor you run and have never pointed this at.</p>"
        "<div style='display:flex;gap:.4rem;flex-wrap:wrap'>%s</div></div>"
        % "".join("<span class='dchip'>%s &middot; %d</span>" % (E(v), n)
                  for v, n in vendors))
    return "".join(body)


__all__ = ["view_intel_feed"]
