"""`/intel`: the CVEs, weaknesses and techniques behind the findings, and one
CVE's page."""

from typing import Any, Dict, List, Optional, Tuple

from squawk.core import SEVERITY_ORDER
from squawk.decisions import current_watchlist
from squawk.evidence import estate_runs, load_findings, target_key
from squawk.feeds import (
    EPSS_HOT,
    FEED_STALE_DAYS,
    cvss_words,
    cwes_of,
    derive_techniques,
    estate_cves,
    intel_provenance,
    load_attack,
    load_cwe,
    load_feeds,
    load_intel,
)
from squawk.markup import E, empty_state, sev_pill
from squawk.web.layout import _fmt_run_time, _short_target
from squawk.web.parts import _cmp_section, engagement_scope


def _intel_chip(row: dict) -> str:
    """One source's state, age and size. A source that has not been fetched is
    shown saying so, never left out: an absent row reads as a source nobody
    needed rather than one nobody has."""
    if row["state"] != "ok":
        return ("<span class='attn-i gap'>%s &middot; not fetched</span>"
                % E(row["source"]))
    bits = []
    if row.get("entries"):
        bits.append("%d entries" % row["entries"])
    days = row.get("age_days")
    stale = days is not None and days >= row.get("stale_days", FEED_STALE_DAYS)
    if days is not None:
        bits.append("%d day(s) old" % days)
    if row.get("sha256"):
        bits.append("sha256 %s" % str(row["sha256"])[:12])
    return ("<span class='attn-i%s' title='%s'>%s &middot; %s</span>"
            % (" stale" if stale else "", E(str(row.get("url", ""))),
               E(row["source"]), E(" · ".join(bits) or "ok")))


def _cve_rows(cves: Dict[str, List[dict]], keep, feeds: dict, root: str,
              order) -> Tuple[str, int]:
    """A table of CVEs across the estate: where each one is, how bad, and why
    it is on this list. Returns (html, count)."""
    rows = []
    chosen = [c for c in cves if keep(c)]
    for cve in sorted(chosen, key=order):
        finds = cves[cve]
        targets = sorted({str(f.get("_target", "")) for f in finds})
        worst = min((f["severity"] for f in finds),
                    key=lambda s: SEVERITY_ORDER.index(s)
                    if s in SEVERITY_ORDER else len(SEVERITY_ORDER))
        kev = feeds.get("kev", {}).get(cve) or {}
        ep = feeds.get("epss", {}).get(cve)
        why = []
        if kev:
            why.append("KEV %s" % E(str(kev.get("added", "?"))))
            if kev.get("ransomware"):
                why.append("<b>ransomware</b>")
        if ep:
            why.append("EPSS %.2f (%dth)" % (ep[0], int(ep[1] * 100)))
        detail = load_intel(root, cve)
        summary = str((detail or {}).get("summary", ""))[:110]
        rows.append(
            "<tr><td class='mono' style='white-space:nowrap'>"
            "<a href='/intel?cve=%s'>%s</a></td>"
            "<td>%s</td><td style='font-size:.8rem'>%s</td>"
            "<td class='muted' style='font-size:.78rem'>%s</td>"
            "<td class='muted' style='font-size:.75rem'>%s</td></tr>"
            % (E(cve), E(cve), sev_pill(worst), " &middot; ".join(why),
               E(summary) if detail else
               "<span class='silent'>detail not fetched</span>",
               E(", ".join(_short_target(t) for t in targets[:2]))
               + (" and %d more" % (len(targets) - 2) if len(targets) > 2 else "")))
    if not rows:
        return "", 0
    return ("<div style='overflow-x:auto'><table><thead><tr><th>CVE</th>"
            "<th>Worst severity</th><th>Why it is here</th><th>What it is</th>"
            "<th>Where</th></tr></thead><tbody>%s</tbody></table></div>"
            % "".join(rows), len(rows))


def view_intel(root: str, cve: Optional[str] = None,
               engagement: Optional[str] = None, target: Optional[str] = None) -> str:
    """Exploited now, likely soon, and what any one of them actually is.

    Every list on this page states what it is out of, every source states when
    it was fetched, and a source that has not been fetched says so rather than
    contributing a zero. Nothing here reaches the network: fetching is
    `squawk feeds --intel`, which is explicit, logged and recorded."""
    feeds = load_feeds(root)
    prov = intel_provenance(root)
    strip = "<div class='attn'>%s</div>" % "".join(_intel_chip(r) for r in prov)

    live, vanished, _by_target = estate_runs(root)
    scoped, engagement, target, controls = engagement_scope(
        root, list(live.values()), engagement, target)
    live = {target_key(m): m for m in scoped}
    intel_bar = ("<form method='get' action='/intel' class='card tight' style='display:"
                 "flex;gap:.6rem;align-items:center;margin:.6rem 0'>%s</form>"
                 % controls) if controls else ""
    cves = estate_cves(list(live.values()), load_findings) if live else {}
    # A CVE lookup does not depend on having scanned anything. Bailing out here
    # meant a link to /intel?cve=X on a fresh evidence root answered "no live
    # targets yet" instead of what the CVE is, which is the one thing the page
    # can always say.
    if cve:
        return _intel_detail(root, cve.upper(), cves, feeds, strip)
    scoped_view = bool(engagement or target)
    if not live:
        return ("<h1>Threat intel</h1><p class='sub'>What is being exploited, "
                "out of what you actually run.</p>" + strip
                + _watch_section(root, {}, scoped_view)
                + empty_state("priority", "No live targets yet",
                              "Scan something and its CVEs are cross-referenced "
                              "here against CISA KEV and FIRST EPSS. "
                              "<a href='/intel?scope=feed'>What is being "
                              "exploited at large</a> works without one.",
                              "<a class='btn' href='/scan'>Run a scan</a>"))

    n_targets = len(live)
    cached = sum(1 for c in cves if load_intel(root, c))
    head = ("<h1>Threat intel</h1>"
            "<p class='sub'>Across the newest run of %d live target%s"
            "%s. %d distinct CVE(s); detail cached for %d of them. "
            "<a href='/intel?scope=feed'>What is being exploited at large "
            "&rarr;</a></p>%s"
            % (n_targets, "" if n_targets == 1 else "s",
               "; %d vanished target(s) are not counted" % len(vanished)
               if vanished else "", len(cves), cached, strip))
    head += intel_bar
    head += _watch_section(root, cves, scoped_view)
    # Read every live finding once, with its CWEs, for both sections below.
    scanned = [(man, f, cwes_of(f, root)) for man in live.values()
               for f in load_findings(man["_dir"])]
    head += _weakness_section(root, scanned)
    head += _technique_section(root, scanned)

    if not feeds.get("present"):
        return head + empty_state(
            "priority", "The exploitability feeds have not been fetched",
            "Without CISA KEV and FIRST EPSS, nothing here can say whether a "
            "CVE is being exploited. That is unknown, which is not the same as "
            "none, so no count is shown. Run: squawk feeds")

    kev_html, kev_n = _cve_rows(
        cves, lambda c: c in feeds["kev"], feeds, root,
        order=lambda c: (feeds["kev"].get(c, {}).get("added", ""), c))
    hot_html, hot_n = _cve_rows(
        cves, lambda c: (c not in feeds["kev"]
                         and (feeds["epss"].get(c) or (0, 0))[0] >= EPSS_HOT),
        feeds, root,
        order=lambda c: (-(feeds["epss"].get(c) or (0, 0))[0], c))
    rest = len(cves) - kev_n - hot_n

    body = [head]
    body.append(_cmp_section(
        "Exploited now", "In CISA KEV, which means exploitation has been "
        "observed in the wild, not predicted. %d of %d CVE(s) in the estate."
        % (kev_n, len(cves)),
        kev_html or "<p class='muted' style='font-size:.85rem'>None of the "
                    "estate's CVEs is in KEV. The feed is %s.</p>"
                    % (("%d day(s) old" % (prov[0].get("age_days") or 0))
                       if prov[0].get("age_days") is not None else "present")))
    body.append(_cmp_section(
        "Likely to be exploited soon",
        "EPSS at or above %.2f, which is a probability of exploitation in the "
        "next thirty days, not a severity. %d of %d CVE(s), excluding those "
        "already in KEV above." % (EPSS_HOT, hot_n, len(cves)),
        hot_html or "<p class='muted' style='font-size:.85rem'>No CVE outside "
                    "KEV scores at or above %.2f.</p>" % EPSS_HOT))
    body.append(
        "<div class='card tight'><p class='muted' style='font-size:.85rem;"
        "margin:0'><b>%d</b> further CVE(s) are in the estate and on neither "
        "list. They are counted here rather than hidden: not exploited today "
        "is a reading, and it can change with the next feed fetch. "
        "Reachability is not assessed anywhere on this page.</p></div>" % rest)
    return "".join(body)


def _weakness_section(root: str, scanned: List[Tuple[dict, dict, Tuple[List[str], str]]],
                      top: int = 25) -> str:
    """The estate by weakness class: every CWE the live findings name, how many
    findings and targets carry it, and what MITRE calls it.

    The denominator is every finding, not only those with a CWE, so a scanner
    that names none (Checkov, Grype) shows up as the gap it is. A CWE comes from
    the finding itself or, for a CVE, from its cached NVD record; the count of
    each is stated. Names and levels come from the cached catalogue and read
    "name not fetched" without it."""
    total = len(scanned)
    by: Dict[str, Dict[str, Any]] = {}
    origin = {"scanner": 0, "nvd": 0}
    for man, _f, (ids, src) in scanned:
        if not ids:
            continue
        origin[src] += 1
        for cid in ids:
            row = by.setdefault(cid, {"findings": 0, "targets": set()})
            row["findings"] += 1
            row["targets"].add(str(man.get("target", "")))
    named = origin["scanner"] + origin["nvd"]
    cat = (load_cwe(root) or {}).get("weaknesses") or {}
    rows = []
    for cid, row in sorted(by.items(), key=lambda kv: (-kv[1]["findings"], kv[0]))[:top]:
        info = cat.get(cid) or {}
        num = cid.split("-", 1)[1]
        rows.append(
            "<tr><td class='mono' style='white-space:nowrap'>"
            "<a href='https://cwe.mitre.org/data/definitions/%s.html' target='_blank' "
            "rel='noopener noreferrer'>%s</a></td><td style='font-size:.82rem'>%s</td>"
            "<td class='muted' style='font-size:.78rem'>%s</td>"
            "<td style='text-align:right'>%d</td><td style='text-align:right'>%d</td></tr>"
            % (E(num), E(cid),
               E(info["name"]) if info.get("name")
               else ("<span class='muted'>not in MITRE&#39;s weakness list (a category "
                     "or a retired id)</span>" if cat
                     else "<span class='muted'>name not fetched &mdash; squawk feeds</span>"),
               E(info.get("level", "")) or "&mdash;",
               row["findings"], len(row["targets"])))
    more = len(by) - len(rows)
    table = ("<div style='overflow-x:auto'><table><thead><tr><th>CWE</th><th>Weakness</th>"
             "<th>Level</th><th style='text-align:right'>Findings</th>"
             "<th style='text-align:right'>Targets</th></tr></thead><tbody>%s</tbody>"
             "</table></div>%s" % ("".join(rows), "<p class='muted' style='font-size:.8rem'>"
                                   "and %d more CWE(s)</p>" % more if more > 0 else "")
             ) if rows else ("<p class='muted' style='font-size:.85rem'>No finding names "
                             "a CWE.</p>")
    return _cmp_section(
        "By weakness",
        "%d of %d findings name a weakness (CWE): %d by the scanner itself, %d through "
        "the CVE&#39;s NVD record. The rest name none, which is a gap in the scanner&#39;s "
        "output, not a clean result." % (named, total, origin["scanner"], origin["nvd"]),
        table)


def _attack_url(tid: str) -> str:
    """ATT&CK's page for a technique: T1574.010 lives at /techniques/T1574/010/."""
    return "https://attack.mitre.org/techniques/%s/" % tid.replace(".", "/")


def _counted(counter: Dict[str, int], limit: int = 6) -> str:
    """'CWE-693 x25, CWE-345 x5' for the largest entries, and how many more."""
    items = sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))
    text = ", ".join("%s &times;%d" % (E(k), n) for k, n in items[:limit])
    return text + (" and %d more" % (len(items) - limit) if len(items) > limit else "")


def _technique_section(root: str, scanned: List[Tuple[dict, dict, Tuple[List[str], str]]],
                       top: int = 25) -> str:
    """ATT&CK techniques, derived CWE -> CAPEC -> ATT&CK from MITRE's own data.

    No scanner here publishes an ATT&CK id, so every row is derived and says so:
    MITRE's statement that the weakness is used in that technique, never an
    observed attack. Only Base and Variant CWEs derive (a Pillar maps to
    everything); the rest of the estate is accounted for by why it did not
    derive; a technique ATT&CK has retired is named and not counted."""
    title = "Techniques (ATT&amp;CK, derived)"
    attack = load_attack(root)
    if attack is None:
        return _cmp_section(title, "Not fetched. Run <span class='mono'>squawk feeds "
                            "--attack</span> (MITRE&#39;s CAPEC catalogue and Enterprise "
                            "ATT&amp;CK, about 55 MB). Until then nothing is derived, so no "
                            "count is shown.", "")
    levels = (load_cwe(root) or {}).get("weaknesses") or {}
    if not levels:
        return _cmp_section(title, "This table needs the CWE catalogue to tell a specific "
                            "weakness from a broad one. Run <span class='mono'>squawk "
                            "feeds</span>.", "")
    version = ((attack.get("sources") or {}).get("attack") or {}).get("version") or "?"
    techs = attack.get("techniques") or {}
    rows: Dict[str, Dict[str, Any]] = {}
    outcome = {"derived": 0, "no-cwe": 0, "too-broad": 0, "unlisted": 0, "no-route": 0}
    broad: Dict[str, int] = {}
    unrouted: Dict[str, int] = {}
    unlisted: Dict[str, int] = {}
    retired: Dict[str, int] = {}
    missing: Dict[str, int] = {}
    tactic: Dict[str, int] = {}
    total = len(scanned)
    for man, _f, (cwes, _src) in scanned:
        result, found, gone, absent, why = derive_techniques(cwes, levels, attack)
        outcome[result] += 1
        bucket = {"too-broad": broad, "no-route": unrouted, "unlisted": unlisted}.get(result)
        if bucket is not None:
            for c in why:
                bucket[c] = bucket.get(c, 0) + 1
        for tid in gone:
            retired[tid] = retired.get(tid, 0) + 1
        for tid in absent:
            missing[tid] = missing.get(tid, 0) + 1
        for tac in sorted({tc for tid in found for tc in techs[tid].get("tactics") or []}):
            tactic[tac] = tactic.get(tac, 0) + 1
        for tid, via in found.items():
            row = rows.setdefault(tid, {"findings": 0, "targets": set(), "via": set()})
            row["findings"] += 1
            row["targets"].add(str(man.get("target", "")))
            row["via"].update(via)
    body = []
    for tid, row in sorted(rows.items(), key=lambda kv: (-kv[1]["findings"], kv[0]))[:top]:
        info = techs.get(tid) or {}
        body.append(
            "<tr><td class='mono' style='white-space:nowrap'><a href='%s' target='_blank' "
            "rel='noopener noreferrer'>%s</a></td><td style='font-size:.82rem'>%s</td>"
            "<td class='muted' style='font-size:.78rem'>%s</td>"
            "<td style='text-align:right'>%d</td><td style='text-align:right'>%d</td>"
            "<td class='mono muted' style='font-size:.75rem'>%s</td></tr>"
            % (E(_attack_url(tid)), E(tid), E(info.get("name", "")),
               E(", ".join(info.get("tactics") or [])) or "&mdash;", row["findings"],
               len(row["targets"]), E(", ".join(sorted(row["via"])))))
    more = len(rows) - len(body)
    table = ("<div style='overflow-x:auto'><table><thead><tr><th>Technique</th><th>Name</th>"
             "<th>Tactics</th><th style='text-align:right'>Findings</th>"
             "<th style='text-align:right'>Targets</th><th>Through</th></tr></thead>"
             "<tbody>%s</tbody></table></div>%s"
             % ("".join(body), "<p class='muted' style='font-size:.8rem'>and %d more "
                               "technique(s)</p>" % more if more > 0 else "")) if body else ""
    notes = []
    if tactic:
        notes.append("By tactic (findings): %s." % _counted(tactic, 12))
    notes.append("Of the other %d finding(s): %d name no CWE; %d name only CWEs too broad to "
                 "derive from (Pillar or Class)%s; %d name a specific CWE with no route in "
                 "MITRE&#39;s data%s; %d name a CWE the catalogue does not list%s."
                 % (total - outcome["derived"], outcome["no-cwe"], outcome["too-broad"],
                    ": " + _counted(broad) if broad else "", outcome["no-route"],
                    ": " + _counted(unrouted) if unrouted else "", outcome["unlisted"],
                    ": " + _counted(unlisted) if unlisted else ""))
    if retired:
        notes.append("CAPEC also points at %s, which ATT&amp;CK %s marks revoked or "
                     "deprecated; not counted." % (", ".join(E(t) for t in sorted(retired)),
                                                   E(version)))
    if missing:
        notes.append("CAPEC also points at %s, which is not in Enterprise ATT&amp;CK %s "
                     "(another ATT&amp;CK domain, or an id MITRE never published there); "
                     "not counted." % (", ".join(E(t) for t in sorted(missing)), E(version)))
    return _cmp_section(
        title,
        "%d of %d findings reach an ATT&amp;CK technique, derived CWE &rarr; CAPEC &rarr; "
        "ATT&amp;CK from MITRE&#39;s CAPEC catalogue (ATT&amp;CK %s). No scanner asserted "
        "these: each row is MITRE&#39;s statement that the weakness is used in that "
        "technique, not an observed attack. Only Base and Variant CWEs are followed."
        % (outcome["derived"], total, E(version)),
        table + "".join("<p class='muted' style='font-size:.8rem'>%s</p>" % n for n in notes))


def _clip(text: str, cap: int) -> str:
    """`text` cut to `cap` characters, with an ellipsis when anything was cut."""
    return text if len(text) <= cap else text[:cap - 1].rstrip() + "…"


def _watched_since(ev: dict) -> str:
    """'since <when> by <who> · <reason>' for one watchlist line."""
    reason = " · %s" % ev["reason"] if ev.get("reason") else ""
    return "since %s by %s%s" % (ev.get("at", ""), ev.get("who", ""), reason)


def _watch_section(root: str, cves: Dict[str, List[dict]], scoped: bool = False) -> str:
    """The CVEs the operator asked to have flagged, and where each one is now.

    Present means a finding in the newest run of a live target in this scope
    names the CVE; absent is "not in what you have scanned", never "not
    affected". With an engagement or target filter on, it says "in this scope"
    instead: a CVE found outside the filter has been scanned. Empty when nothing
    is watched, so a page without a watchlist is unchanged. A damaged watchlist
    line is named, because a lost line can quietly take a CVE off the list."""
    where_word = "in this scope" if scoped else "in what you have scanned"
    problems: List[str] = []
    watched = current_watchlist(root, problems)
    if not watched and not problems:
        return ""
    present = [c for c in watched if c in cves]
    rows = []
    for cve in sorted(watched, key=lambda c: (c not in cves, c)):
        ev = watched[cve]
        if cve in cves:
            targets = sorted({str(f.get("_target", "")) for f in cves[cve]})
            where = ("<b>present</b> in %d target%s: %s" % (
                len(targets), "" if len(targets) == 1 else "s",
                ", ".join(E(_short_target(x)) for x in targets)))
        else:
            where = "<span class='muted'>not %s</span>" % where_word
        rows.append("<tr><td class='mono' style='white-space:nowrap'>"
                    "<a href='/intel?cve=%s'>%s</a></td><td style='font-size:.82rem'>%s</td>"
                    "<td class='muted' style='font-size:.78rem' title='%s'>%s</td></tr>"
                    % (E(cve), E(cve), where, E(_watched_since(ev)),
                       E(_clip(_watched_since(ev), 160))))
    warn = "".join("<p class='silent' style='font-size:.82rem'>%s</p>" % E(p) for p in problems)
    table = ("<div style='overflow-x:auto'><table><thead><tr><th>CVE</th><th>In the estate?"
             "</th><th>Watched</th></tr></thead><tbody>%s</tbody></table></div>"
             % "".join(rows)) if rows else ""
    return _cmp_section(
        "On your watchlist",
        "%d of %d watched CVE(s) are present %s. Change the list "
        "with <span class='mono'>squawk watch add|remove CVE</span>."
        % (len(present), len(watched), where_word),
        warn + table)


# The authoritative record for a CVE, derived from the id alone. These need no
# fetch and are correct whether or not anything has been cached, which is the
# point: a CVE page with nothing fetched used to be a dead end that told you to
# run a command. Squawk does not follow these; the browser does, in a new tab.
CVE_SOURCES = (
    ("NVD", "https://nvd.nist.gov/vuln/detail/%s"),
    ("MITRE CVE", "https://www.cve.org/CVERecord?id=%s"),
    ("CISA KEV catalogue", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
                           "?search_api_fulltext=%s"),
    ("OSV", "https://osv.dev/vulnerability/%s"),
)


def _cve_source_links(cve: str) -> str:
    """Out to the record itself. Every link opens in a new tab so the page a
    reader is working through is not replaced by a vendor site."""
    return ("<div class='card'><h3>Look it up at the source</h3>"
            "<p class='muted' style='font-size:.82rem'>The authoritative record, "
            "wherever the detail below came from or did not. Squawk does not "
            "follow these; your browser does, in a new tab.</p>"
            "<div style='display:flex;gap:.5rem;flex-wrap:wrap'>%s</div></div>"
            % "".join(
                "<a class='btn ghost' href='%s' target='_blank' "
                "rel='noopener noreferrer'>%s &#8599;</a>"
                % (E(url % cve), E(name)) for name, url in CVE_SOURCES))


def _intel_detail(root: str, cve: str, cves: Dict[str, List[dict]],
                  feeds: dict, strip: str) -> str:
    """One CVE: what it is, how it scores in words, where it is in the estate,
    and which source said each thing and when."""
    head = ("<h1>%s</h1><p class='sub'><a href='/intel'>&larr; all intel</a> "
            "&middot; <a href='/intel?scope=feed'>what is being exploited</a>"
            "</p>%s" % (E(cve), strip))
    finds = cves.get(cve) or []
    detail = load_intel(root, cve)
    cards = [_cve_source_links(cve)]
    damaged: List[str] = []
    watch = current_watchlist(root, damaged).get(cve)
    for msg in damaged:
        cards.insert(0, "<div class='card tight'><p class='silent' style='margin:0;"
                        "font-size:.82rem'>%s</p></div>" % E(msg))
    if watch:
        cards.insert(0, "<div class='card tight'><p style='margin:0;font-size:.85rem'>"
                        "<b>On your watchlist</b> since %s by %s%s.</p></div>"
                     % (E(str(watch.get("at", ""))), E(str(watch.get("who", ""))),
                        " &middot; " + E(str(watch["reason"])) if watch.get("reason") else ""))

    kev = feeds.get("kev", {}).get(cve) or {}
    ep = feeds.get("epss", {}).get(cve)
    ex_rows = []
    if not feeds.get("present"):
        ex_rows.append("<tr><td colspan='2' class='silent'>KEV and EPSS have not "
                       "been fetched, so exploitation is unknown, not absent. "
                       "Run: squawk feeds</td></tr>")
    else:
        ex_rows.append("<tr><td style='width:130px'>CISA KEV</td><td>%s</td></tr>"
                       % ("added %s%s" % (E(str(kev.get("added", "?"))),
                                          ", used in ransomware"
                                          if kev.get("ransomware") else "")
                          if kev else "not listed"))
        ex_rows.append("<tr><td>FIRST EPSS</td><td>%s</td></tr>"
                       % ("%.4f, %dth percentile" % (ep[0], int(ep[1] * 100))
                          if ep else "no score published"))
    cards.append("<div class='card'><h3>Exploitation</h3><table><tbody>%s"
                 "</tbody></table></div>" % "".join(ex_rows))

    if detail is None:
        cards.append(
            "<div class='card'><h3>What it is</h3>"
            "<p class='muted' style='font-size:.85rem'>Not fetched. The summary, "
            "the CVSS vector, the weakness class and the references come from OSV "
            "and NVD, and neither has been fetched for this CVE. That is unknown, "
            "not absent. Run: <span class='mono'>squawk feeds --intel</span></p>"
            "</div>")
    else:
        cvss = detail.get("cvss") or {}
        words = cvss_words(str(cvss.get("vector", "")))
        rows = []
        if detail.get("summary"):
            rows.append("<tr><td style='width:130px'>Summary</td><td>%s</td></tr>"
                        % E(str(detail["summary"])))
        if cvss.get("vector"):
            rows.append("<tr><td>CVSS</td><td><b>%s</b> %s "
                        "<span class='mono muted' style='font-size:.72rem'>%s</span>"
                        "<div class='muted' style='font-size:.82rem;margin-top:.25rem'>"
                        "%s</div></td></tr>"
                        % (E(str(cvss.get("score", "?"))),
                           E(str(cvss.get("severity", ""))), E(str(cvss["vector"])),
                           E("; ".join(words)) if words
                           else "<span class='silent'>the vector did not parse "
                                "into words</span>"))
        if detail.get("cwe"):
            rows.append("<tr><td>Weakness</td><td class='mono'>%s</td></tr>"
                        % E(", ".join(str(c) for c in detail["cwe"])))
        if detail.get("aliases"):
            rows.append("<tr><td>Also known as</td><td class='mono' "
                        "style='font-size:.78rem'>%s</td></tr>"
                        % E(", ".join(str(a) for a in detail["aliases"][:8])))
        if detail.get("published"):
            rows.append("<tr><td>Published</td><td>%s</td></tr>"
                        % E(str(detail["published"])))
        cards.append("<div class='card'><h3>What it is</h3><table><tbody>%s"
                     "</tbody></table></div>" % "".join(rows))

        # Exploit-typed references first: a reader chasing this wants the proof
        # of exploitability before the vendor advisory.
        rank = {"EXPLOIT": 0, "ADVISORY": 1, "REPORT": 2, "FIX": 3}
        refs = sorted(detail.get("references") or [],
                      key=lambda r: (rank.get(str(r.get("type", "")).upper(), 9),
                                     str(r.get("url", ""))))
        if refs:
            cards.append(
                "<div class='card'><h3>References</h3>"
                "<p class='muted' style='font-size:.82rem'>Exploit references "
                "first. These are links the source published; Squawk does not "
                "visit them.</p><table><tbody>%s</tbody></table></div>"
                % "".join("<tr><td class='mono' style='width:90px;font-size:.72rem'>"
                          "%s</td><td class='mono' style='font-size:.74rem'>%s</td>"
                          "</tr>" % (E(str(r.get("type", ""))),
                                     E(str(r.get("url", ""))))
                          for r in refs[:25]))

        src_rows = []
        for name, rec in sorted((detail.get("sources") or {}).items()):
            if rec.get("error"):
                src_rows.append("<tr><td class='mono'>%s</td><td class='silent'>"
                                "fetch failed: %s</td></tr>"
                                % (E(name), E(str(rec["error"])[:120])))
            else:
                src_rows.append("<tr><td class='mono'>%s</td>"
                                "<td class='mono muted' style='font-size:.72rem'>%s"
                                "<br>%d bytes &middot; sha256 %s</td></tr>"
                                % (E(name), E(str(rec.get("url", ""))),
                                   rec.get("bytes", 0),
                                   E(str(rec.get("sha256", ""))[:16])))
        cards.append("<div class='card'><h3>Where this came from</h3>"
                     "<p class='muted' style='font-size:.82rem'>Fetched %s. "
                     "Re-fetch and these hashes change only when the source "
                     "did.</p><table><tbody>%s</tbody></table></div>"
                     % (E(_fmt_run_time(str(detail.get("fetched_at", "")))),
                        "".join(src_rows)))

    if finds:
        find_rows = "".join(
            "<tr><td>%s</td><td class='mono' style='font-size:.75rem'>%s</td>"
            "<td class='mono' style='font-size:.72rem'>%s</td>"
            "<td><a href='/findings?run=%s'>open &rarr;</a></td></tr>"
            % (sev_pill(f["severity"]),
               E(_short_target(str(f.get("_target", "")))),
               E(str(f.get("path", ""))[:60]), E(str(f.get("_run", ""))))
            for f in sorted(finds,
                            key=lambda f: SEVERITY_ORDER.index(f["severity"])
                            if f["severity"] in SEVERITY_ORDER else 9)[:50])
        cards.append("<div class='card'><h3>Where it is, in your estate</h3>"
                     "<p class='muted' style='font-size:.82rem'>%d instance(s) "
                     "across the newest run of each live target.%s</p>"
                     "<table><tbody>%s</tbody></table></div>"
                     % (len(finds),
                        " Showing the first 50." if len(finds) > 50 else "", find_rows))
    else:
        cards.append(empty_state(
            "priority", "Not in the estate",
            "No live target's newest run carries %s. It may have been "
            "remediated, or it may never have been here." % cve))
    return head + "".join(cards)


__all__ = ["CVE_SOURCES", "view_intel"]
