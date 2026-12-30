"""Threat-intel feeds: exploitability, weaknesses, derived techniques, the feed
cache and the watchlist.
"""

import argparse
import gzip
import hashlib
import http.client
import json
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk

from support import (
    _f,
    _get,
    _serve,
    _write_feeds,
    _write_run,
    patch_web,
)


class TestExploitabilityFeeds:
    """The feeds are cached with provenance and read back honestly: a missing
    feed is 'not fetched', never an empty set that reads as 'nothing exploited'."""

    def test_kev_parses_id_date_and_ransomware(self):
        blob = json.dumps({"vulnerabilities": [
            {"cveID": "cve-2024-0001", "dateAdded": "2024-05-01",
             "knownRansomwareCampaignUse": "Known"}]}).encode()
        kev = squawk.feeds._parse_kev(blob)
        entry = kev["CVE-2024-0001"]
        assert entry["added"] == "2024-05-01" and entry["ransomware"] is True
        # The parser keeps the rest of what the catalogue says, so the general
        # intel view can read it. A record with those fields absent still
        # parses, with empties rather than a KeyError later.
        assert entry["vendor"] == "" and entry["product"] == ""
        assert entry["cwes"] == []

    def test_epss_skips_the_comment_line(self):
        text = "#model_version:x\ncve,epss,percentile\nCVE-2024-0002,0.42,0.95\n"
        assert squawk.feeds._parse_epss(text)["CVE-2024-0002"] == (0.42, 0.95)

    def test_missing_feeds_read_as_absent_not_empty(self, tmp_path):
        feeds = squawk.load_feeds(str(tmp_path))
        assert feeds["present"] is False
        assert [a for _n, a, _d in squawk.feed_ages(str(tmp_path))] == [None, None]

    def test_fresh_feeds_read_as_present_and_zero_days_old(self, tmp_path):
        _write_feeds(str(tmp_path), kev=[("CVE-2024-0001", "2024-05-01", "Unknown")],
                     epss=[("CVE-2024-0001", "0.1", "0.5")])
        feeds = squawk.load_feeds(str(tmp_path))
        assert feeds["present"] is True
        assert all(a == 0 for _n, a, _d in squawk.feed_ages(str(tmp_path)))

    def _refresh(self, monkeypatch, root, **answers):
        """`update_feeds` with these answers. A feed that has none does not answer."""
        blobs = {"kev": json.dumps({"vulnerabilities": [{"cveID": "CVE-2026-1"}]}).encode(),
                 "epss": gzip.compress(b"cve,epss,percentile\nCVE-2026-1,0.5,0.9\n")}
        monkeypatch.setattr(squawk.feeds, "_fetch_feed", lambda url, **_k: (
            (blobs[n], "") if (n := "epss" if "epss" in url else "kev") in answers
            else (None, "no network")))
        return squawk.feeds.update_feeds(root)

    def test_a_refresh_that_failed_leaves_the_feeds_as_old_as_they_are(self, tmp_path,
                                                                       monkeypatch):
        root = str(tmp_path)
        old = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(time.time() - 60 * 86400))
        _write_feeds(root, kev=[("CVE-2024-0001", "2024-05-01", "Known")],
                     epss=[("CVE-2024-0001", "0.9", "0.9")], stamp=old)
        ok, _lines = self._refresh(monkeypatch, root)
        assert not ok and [a for _n, a, _d in squawk.feed_ages(root)] == [60, 60]
        rows = {r["source"]: r for r in squawk.feeds.intel_provenance(root)}
        assert rows["CISA KEV"]["entries"] == 1, "the record of the good file is kept"
        ok, _lines = self._refresh(monkeypatch, root, epss=True)
        assert not ok and dict((n, a) for n, a, _d in squawk.feed_ages(root)) == {
            "kev": 60, "epss": 0}
        assert squawk.load_feeds(root)["fetched_at"] == old, "an older Squawk reads this one"
        ok, _lines = self._refresh(monkeypatch, root, kev=True, epss=True)
        assert ok and [a for _n, a, _d in squawk.feed_ages(root)] == [0, 0]
        assert not [f for f in os.listdir(os.path.join(root, "feeds")) if "tmp" in f]

    def test_a_record_with_one_time_for_both_feeds(self, tmp_path, monkeypatch):
        """As 0.20.0 wrote it. One feed is fetched, and the other stays as old as it was."""
        root = str(tmp_path)
        old = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(time.time() - 60 * 86400))
        _write_feeds(root, kev=[("CVE-2024-0001", "2024-05-01", "Known")],
                     epss=[("CVE-2024-0001", "0.9", "0.9")], stamp=old)
        with open(os.path.join(root, "feeds", "feeds.json"), "w", encoding="utf-8") as fh:
            json.dump({"fetched_at": old, "kev": {"entries": 1}, "epss": {"entries": 1}}, fh)
        self._refresh(monkeypatch, root, kev=True)
        assert [a for _n, a, _d in squawk.feed_ages(root)] == [0, 60]

    @pytest.mark.parametrize("blocked,words", [
        ("kev.json", "kev   cannot be written"), ("feeds.json", "cannot write feeds.json")])
    def test_a_file_that_cannot_be_written_is_a_gap(self, tmp_path, monkeypatch, blocked, words):
        (tmp_path / "feeds" / blocked / "x").mkdir(parents=True)
        ok, lines = self._refresh(monkeypatch, str(tmp_path), kev=True, epss=True)
        assert not ok and words in "\n".join(lines)

    @pytest.mark.parametrize("zone", ["UTC", "Pacific/Kiritimati", "Pacific/Honolulu"])
    def test_what_is_recent_does_not_depend_on_the_time_zone(self, monkeypatch, zone):
        monkeypatch.setenv("TZ", zone)
        time.tzset()
        try:
            feeds = {"kev": {"CVE-1": {"added": "2026-01-01"}, "CVE-2": {"added": "2026-01-02"}}}
            noon = 1769860800.0                 # 2026-01-31 12:00 UTC
            assert [e["cve"] for e in squawk.kev_recent(feeds, 30, noon)] == ["CVE-2"]
        finally:
            monkeypatch.undo()
            time.tzset()

    def test_the_time_of_a_failed_refresh_before_this_is_not_believed(self, tmp_path):
        """It wrote today's time and dropped the record of the files it kept."""
        root = str(tmp_path)
        _write_feeds(root, kev=[("CVE-2024-0001", "2024-05-01", "Known")],
                     epss=[("CVE-2024-0001", "0.9", "0.9")])
        with open(os.path.join(root, "feeds", "feeds.json"), "w", encoding="utf-8") as fh:
            json.dump({"fetched_at": time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())}, fh)
        assert [a for _n, a, _d in squawk.feed_ages(root)] == [None, None]
        _write_run(root, "20260101T000000Z-repo", [_f("trivy", "CVE-2024-0001:p", "high")])
        shown = squawk.web.priority.view_priority(root, None)
        assert "fetched at a time not on record" in shown and "STALE" in shown

    def test_a_download_cut_partway_is_a_failure_and_no_crash(self, monkeypatch):
        class Cut:
            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def read(self):
                raise http.client.IncompleteRead(b"x", 100)
        monkeypatch.setattr(squawk.feeds.urllib.request, "urlopen", lambda *_a, **_k: Cut())
        blob, why = squawk.feeds._fetch_feed("https://feed.example/x")
        assert blob is None and "IncompleteRead" in why

    @pytest.mark.parametrize("zone", ["UTC", "Pacific/Kiritimati", "Pacific/Honolulu"])
    def test_an_age_does_not_depend_on_the_time_zone(self, monkeypatch, zone):
        monkeypatch.setenv("TZ", zone)
        time.tzset()
        try:
            at = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(time.time() - 7.5 * 86400))
            assert squawk.feeds._days_since(at) == 7
        finally:
            monkeypatch.undo()
            time.tzset()

    def test_cve_of_reads_the_identity_head_only(self):
        assert squawk.cve_of(_f("trivy", "cve-2024-1234:pkg:1.0", "high")) == "CVE-2024-1234"
        assert squawk.cve_of(_f("bandit", "B101:a.py:1", "low")) is None

    def test_exploitability_states_its_reason(self, tmp_path):
        _write_feeds(str(tmp_path),
                     kev=[("CVE-2024-0001", "2024-05-01", "Known")],
                     epss=[("CVE-2024-0001", "0.9", "0.99"), ("CVE-2024-0002", "0.42", "0.95")])
        feeds = squawk.load_feeds(str(tmp_path))
        x = squawk.exploitability("CVE-2024-0001", feeds)
        assert x["kev"] and "in CISA KEV, added 2024-05-01" in x["reason"]
        assert "ransomware" in x["reason"]
        y = squawk.exploitability("CVE-2024-0002", feeds)
        assert not y["kev"] and "EPSS 0.42 (95th percentile)" in y["reason"]
        z = squawk.exploitability("CVE-2024-9999", feeds)
        assert "not in KEV; no EPSS score published" in z["reason"]

    def test_unknown_when_feeds_absent_and_na_without_a_cve(self, tmp_path):
        absent = squawk.load_feeds(str(tmp_path))
        x = squawk.exploitability("CVE-2024-0001", absent)
        assert x["state"] == "unknown" and "--feeds" in x["reason"]
        assert squawk.exploitability(None, absent)["state"] == "n/a"


class TestRankRun:
    """Tiers with a reason each; the shortlist never claims exploitability it
    cannot back, and nothing below the line is dropped."""

    def _feeds(self, tmp_path):
        return squawk.load_feeds(_write_feeds(
            str(tmp_path), kev=[("CVE-2024-0001", "2024-05-01", "Unknown")],
            epss=[("CVE-2024-0001", "0.9", "0.99"), ("CVE-2024-0002", "0.5", "0.96")]))

    def _findings(self):
        return [_f("trivy", "CVE-2024-0001:libfoo:1.0", "medium", "KEV one"),
                _f("grype", "CVE-2024-0002:libbar:2.0", "low", "EPSS hot"),
                _f("semgrep", "R:a.py:1", "high", "no cve high"),
                _f("bandit", "B101:a.py:5", "low", "assert"),
                _f("bandit", "B101:a.py:9", "low", "assert")]

    def test_tiers_and_reasons(self, tmp_path):
        r = squawk.rank_run(self._findings(), self._feeds(tmp_path))
        by = {k: [g["title"] for g in v] for k, v in r["tiers"].items()}
        assert by["exploited"] == ["KEV one"]
        assert by["likely"] == ["EPSS hot"]
        assert by["severe"] == ["no cve high"]
        why = {g["title"]: g["why"] for v in r["tiers"].values() for g in v}
        assert "in CISA KEV" in why["KEV one"]
        assert "EPSS 0.50" in why["EPSS hot"]
        assert "no CVE id" in why["no cve high"]

    def test_below_counts_findings_not_groups_and_drops_nothing(self, tmp_path):
        r = squawk.rank_run(self._findings(), self._feeds(tmp_path))
        assert r["below"] == {"low": 2}, "two assert instances, one group, counted as two"
        assert r["groups"] == 4

    def test_absent_feeds_never_rank_a_cve_as_exploited(self, tmp_path):
        """The load-bearing honesty rule: with no feed, a KEV CVE must land in
        the severity tier with an 'unknown' reason, never in exploited/likely."""
        absent = squawk.load_feeds(str(tmp_path))
        finds = [_f("trivy", "CVE-2024-0001:libfoo:1.0", "critical", "KEV one")]
        r = squawk.rank_run(finds, absent)
        assert r["tiers"]["exploited"] == [] and r["tiers"]["likely"] == []
        assert [g["title"] for g in r["tiers"]["severe"]] == ["KEV one"]
        assert "unknown" in r["tiers"]["severe"][0]["why"]
        assert r["feeds_present"] is False

    def test_worst_severity_first_within_a_tier(self, tmp_path):
        feeds = squawk.load_feeds(_write_feeds(
            str(tmp_path),
            kev=[("CVE-2024-0001", "2024-01-01", "Unknown"),
                 ("CVE-2024-0002", "2024-01-01", "Unknown")],
            epss=[("CVE-2024-0001", "0.9", "0.9")]))
        assert feeds["present"], "both fixture feeds must be present for this test"
        finds = [_f("trivy", "CVE-2024-0001:a:1", "low", "low kev"),
                 _f("trivy", "CVE-2024-0002:b:1", "critical", "crit kev")]
        r = squawk.rank_run(finds, feeds)
        assert [g["title"] for g in r["tiers"]["exploited"]] == ["crit kev", "low kev"]


class TestThreatIntel:
    """Priority ranks one run. This answers the estate-wide question — what is
    being exploited, out of what I actually run — and adds the context a reader
    needs to argue for a fix. Every list states what it is out of, every source
    states when it was fetched, and a source that has not been fetched says so
    rather than contributing a zero."""

    def _estate(self, tmp_path, cves=("CVE-2021-44228", "CVE-2018-1000656",
                                      "CVE-2020-9999")):
        root = str(tmp_path / "ev")
        target = str(tmp_path / "app")
        os.makedirs(target, exist_ok=True)
        d = os.path.join(root, "20260906T120000Z-dir")
        os.makedirs(os.path.join(d, "raw"), exist_ok=True)
        finds = [{"scanner": "grype", "identity": c, "severity": "high",
                  "title": c, "path": "requirements.txt", "detail": {"cve": c}}
                 for c in cves]
        finds.append({"scanner": "bandit", "identity": "B602:x.py:1",
                      "severity": "high", "title": "shell", "path": "x.py",
                      "detail": {}})
        man = {"run_id": "20260906T120000Z-dir", "service": "baggage",
               "scope": "dir", "target": target, "service_label": "Baggage",
               "not_covered": "", "counts": {"total": len(finds), "excluded": 0},
               "severities": {}, "ledger": []}
        for name, obj in (("manifest.json", man),
                          ("identities.json", {"grype": list(cves)}),
                          ("findings.json", finds), ("digest.json", {})):
            with open(os.path.join(d, name), "w") as fh:
                json.dump(obj, fh)
        return root

    def _feeds(self, root, kev=("CVE-2021-44228",),
               epss=(("CVE-2018-1000656", 0.42, 0.95), ("CVE-2021-44228", 0.97, 0.99),
                     ("CVE-2020-9999", 0.01, 0.20))):
        fdir = os.path.join(root, "feeds")
        os.makedirs(fdir, exist_ok=True)
        with open(os.path.join(fdir, "kev.json"), "w") as fh:
            json.dump({"vulnerabilities": [
                {"cveID": c, "dateAdded": "2021-12-10",
                 "knownRansomwareCampaignUse": "Known"} for c in kev]}, fh)
        with open(os.path.join(fdir, "epss.csv"), "w") as fh:
            fh.write("#model\ncve,epss,percentile\n")
            for c, e, p in epss:
                fh.write("%s,%s,%s\n" % (c, e, p))
        with open(os.path.join(fdir, "feeds.json"), "w") as fh:
            json.dump({"fetched_at": "20260906T000000Z",
                       "kev": {"url": squawk.KEV_URL, "sha256": "a" * 64,
                               "bytes": 10, "entries": len(kev)},
                       "epss": {"url": squawk.EPSS_URL, "sha256": "b" * 64,
                                "bytes": 20, "entries": len(epss)}}, fh)

    def test_the_page_never_opens_a_socket(self, tmp_path, monkeypatch):
        """Fetching is `squawk feeds --intel`, which is explicit, logged and
        recorded with provenance. A page that fetched would make its own
        rendering depend on a third party being up."""
        root = self._estate(tmp_path)
        self._feeds(root)

        def boom(*_a, **_k):
            raise AssertionError("the page reached the network")
        monkeypatch.setattr(squawk.feeds.urllib.request, "urlopen", boom)
        for page in (squawk.view_intel(root),
                     squawk.view_intel(root, "CVE-2021-44228"),
                     squawk.view_intel(root, "CVE-1999-0001")):
            assert "Traceback" not in page

    def test_without_feeds_nothing_reads_as_a_zero(self, tmp_path):
        root = self._estate(tmp_path)
        html = squawk.view_intel(root)
        assert "have not been fetched" in html
        assert "unknown, which is not the same as none" in html
        assert "Exploited now" not in html, \
            "a count was shown for a feed that was never fetched"
        assert "not fetched" in html, "the provenance strip hides an absent source"

    def test_every_list_states_what_it_is_out_of(self, tmp_path):
        root = self._estate(tmp_path)
        self._feeds(root)
        html = squawk.view_intel(root)
        assert "3 distinct CVE(s)" in html
        assert "1 of 3 CVE(s) in the estate" in html, "KEV list has no denominator"
        assert "1 of 3 CVE(s), excluding those already in KEV" in html
        assert "<b>1</b> further CVE(s)" in html, \
            "the CVEs on neither list are hidden rather than counted"
        assert "Reachability is not assessed" in html

    def test_kev_and_epss_split_the_estate_without_double_counting(self, tmp_path):
        root = self._estate(tmp_path)
        self._feeds(root)
        html = squawk.view_intel(root)
        kev_block = html.split("Exploited now")[1].split("Likely to be exploited")[0]
        hot_block = html.split("Likely to be exploited")[1]
        assert "CVE-2021-44228" in kev_block
        assert "CVE-2021-44228" not in hot_block.split("further CVE")[0], \
            "a KEV CVE was counted again under likely-soon"
        assert "CVE-2018-1000656" in hot_block
        assert "ransomware" in kev_block

    def test_a_kev_entry_flagged_for_ransomware_does_not_raise(self, tmp_path):
        """_parse_kev normalises the flag to a bool; reading it as a string
        raised on every ransomware-flagged CVE, which is the loudest half of
        the list."""
        root = self._estate(tmp_path)
        self._feeds(root)
        feeds = squawk.load_feeds(root)
        assert feeds["kev"]["CVE-2021-44228"]["ransomware"] is True
        assert "ransomware" in squawk.view_intel(root, "CVE-2021-44228")

    def test_detail_that_was_not_fetched_says_unknown_not_blank(self, tmp_path):
        root = self._estate(tmp_path)
        self._feeds(root)
        page = squawk.view_intel(root, "CVE-2021-44228")
        assert "That is unknown, not absent" in page
        assert "squawk feeds --intel" in page
        assert "Exploitation" in page, "KEV and EPSS are known and still shown"

    def test_cached_detail_is_rendered_with_its_provenance(self, tmp_path):
        root = self._estate(tmp_path)
        self._feeds(root)
        os.makedirs(squawk.intel_dir(root), exist_ok=True)
        doc = {"cve": "CVE-2021-44228", "fetched_at": "20260906T100000Z",
               "summary": "Remote code execution in a logging library.",
               "aliases": ["CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q"],
               "cvss": {"version": "3.1", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/"
                                                    "S:C/C:H/I:H/A:H",
                        "score": 10.0, "severity": "critical"},
               "cwe": ["CWE-502", "CWE-917"], "published": "2021-12-10",
               "references": [{"type": "ADVISORY", "url": "https://example.invalid/a"},
                              {"type": "EXPLOIT", "url": "https://example.invalid/x"}],
               "sources": {"osv": {"url": "https://api.osv.dev/v1/vulns/CVE-2021-44228",
                                   "bytes": 900, "sha256": "c" * 64},
                           "nvd": {"url": "https://nvd.example/x", "bytes": 700,
                                   "sha256": "d" * 64}}}
        with open(os.path.join(squawk.intel_dir(root), "CVE-2021-44228.json"), "w") as fh:
            json.dump(doc, fh)
        page = squawk.view_intel(root, "CVE-2021-44228")
        assert "Remote code execution in a logging library." in page
        assert "CWE-502" in page
        assert "reachable over the network" in page and "scope changed" in page, \
            "the vector was shown as initials with no words"
        assert page.index("EXPLOIT") < page.index("ADVISORY"), \
            "the exploit reference is not first"
        assert "sha256 cccccccccccccccc" in page and "Fetched" in page
        assert "That is unknown, not absent" not in page

    def test_the_estate_excludes_a_vanished_target(self, tmp_path):
        root = self._estate(tmp_path)
        self._feeds(root)
        gone = os.path.join(str(tmp_path), "gone")
        d = os.path.join(root, "20260906T130000Z-dir")
        os.makedirs(os.path.join(d, "raw"), exist_ok=True)
        finds = [{"scanner": "grype", "identity": "CVE-2099-1111", "severity": "high",
                  "title": "x", "path": "p", "detail": {"cve": "CVE-2099-1111"}}]
        man = {"run_id": "20260906T130000Z-dir", "service": "baggage", "scope": "dir",
               "target": gone, "service_label": "B", "not_covered": "",
               "counts": {"total": 1, "excluded": 0}, "severities": {}, "ledger": []}
        for name, obj in (("manifest.json", man), ("identities.json", {}),
                          ("findings.json", finds), ("digest.json", {})):
            with open(os.path.join(d, name), "w") as fh:
                json.dump(obj, fh)
        html = squawk.view_intel(root)
        assert "CVE-2099-1111" not in html, "a vanished target's CVE was counted"
        assert "1 vanished target(s) are not counted" in html

    def test_both_pages_go_through_the_one_live_vanished_split(self, tmp_path,
                                                               monkeypatch):
        """One function, asserted by replacing it and watching both pages
        change.

        The earlier version searched view_overview's SOURCE for "estate_runs(",
        which a comment satisfies and which says nothing about whether the page
        uses the answer. If the Overview still had its own copy of the split,
        this monkeypatch would not reach it and the count would not move.
        """
        root = self._estate(tmp_path)
        live, vanished, by_target = squawk.estate_runs(root)
        assert len(live) == 1 and vanished == {} and len(by_target) == 1

        calls = []
        # Move the one run from `live` to `vanished` and hand back the same
        # shapes the real reader returns, so the page is reading real records
        # in the wrong bucket rather than something this test invented.
        moved = dict(live)

        def fake(root_arg):
            calls.append(root_arg)
            return {}, moved, by_target

        patch_web(monkeypatch, "estate_runs", fake)
        page = squawk.view_overview(root)
        assert calls, "the Overview never called the shared split"
        assert "1 vanished target" in page, \
            "the Overview did not use the answer it asked for"

    def test_a_cvss_vector_is_rendered_in_words_or_not_at_all(self):
        v3 = squawk.cvss_words("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        assert v3[0] == "reachable over the network" and "no privileges needed" in v3
        v4 = squawk.cvss_words("CVSS:4.0/AV:L/AC:H/AT:N/PR:H/UI:N/VC:N/VI:H/VA:N")
        assert "needs local access" in v4 and "high integrity impact" in v4
        assert "no confidentiality impact" in v4
        assert squawk.cvss_words("garbage") == [], "a vector it cannot read is invented"
        assert squawk.cvss_words("") == []

    def test_fetch_intel_keeps_the_key_out_of_argv_and_the_cache(self, tmp_path,
                                                                 monkeypatch):
        root = str(tmp_path / "ev")
        os.makedirs(root, exist_ok=True)
        seen = {}

        def fake_fetch(url, timeout=90, headers=None):
            seen.setdefault("headers", []).append(headers or {})
            if "osv.dev" in url:
                return (json.dumps({"id": "CVE-1", "summary": "s",
                                    "references": [{"type": "WEB", "url": "u"}]})
                        .encode(), "")
            return json.dumps({"vulnerabilities": [{"cve": {"metrics": {}}}]}).encode(), ""
        monkeypatch.setattr(squawk.feeds, "_fetch_feed", fake_fetch)
        ok, lines = squawk.fetch_intel(root, ["CVE-1"], api_key="SECRETKEY",
                                       sleep=lambda _s: None)
        assert ok, lines
        assert any(h.get("apiKey") == "SECRETKEY" for h in seen["headers"]), \
            "the key never reached a header"
        doc = squawk.load_intel(root, "CVE-1")
        assert doc and "SECRETKEY" not in json.dumps(doc), \
            "the key was written into the cache"
        assert not any("SECRETKEY" in ln for ln in lines), \
            "the key was printed"

    def test_fetch_intel_only_fetches_what_is_missing(self, tmp_path, monkeypatch):
        root = str(tmp_path / "ev")
        os.makedirs(root, exist_ok=True)
        calls = []

        def fake_fetch(url, timeout=90, headers=None):
            calls.append(url)
            return json.dumps({"id": "x"}).encode(), ""
        monkeypatch.setattr(squawk.feeds, "_fetch_feed", fake_fetch)
        squawk.fetch_intel(root, ["CVE-1"], sleep=lambda _s: None)
        first = len(calls)
        ok, lines = squawk.fetch_intel(root, ["CVE-1"], sleep=lambda _s: None)
        assert len(calls) == first, "a cached CVE was fetched again"
        assert ok and any("already cached" in ln for ln in lines)

    @pytest.mark.parametrize("silent,error,again", [
        ("nist", "HTTP Error 503: x", True), ("osv", "timed out", True),
        ("nist", "HTTP Error 404: Not Found", False)])
    def test_a_source_that_did_not_answer_is_asked_again(self, tmp_path, monkeypatch, silent,
                                                         error, again):
        """One 503 was kept as this CVE's detail for good. A 404 is an answer."""
        root, calls = str(tmp_path / "ev"), []
        os.makedirs(root)

        def fake_fetch(url, timeout=90, headers=None):
            calls.append(url)
            return (None, error) if silent in url else (b'{"id": "CVE-1"}', "")
        monkeypatch.setattr(squawk.feeds, "_fetch_feed", fake_fetch)
        _ok, lines = squawk.fetch_intel(root, ["CVE-1"], sleep=lambda _s: None)
        assert lines[-1].startswith("  gap  ") and "did not answer for 1" in lines[-1]
        squawk.fetch_intel(root, ["CVE-1"], sleep=lambda _s: None)
        assert (len(calls) == 4) is again

    def test_the_other_names_of_a_cve_are_read(self):
        """OSV sends them as text."""
        assert squawk.feeds._parse_osv({"id": "CVE-1", "aliases": ["GHSA-x", 4, None]})[
            "aliases"] == ["CVE-1", "GHSA-x"]
        assert squawk.feeds._parse_osv({"aliases": "GHSA-x"})["aliases"] == []

    def test_the_route_and_the_nav_exist(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root)
        with _serve(root, str(tmp_path)) as base:
            code, body = _get(base + "/intel")
            code2, body2 = _get(base + "/intel?scope=feed")
        assert code == 200 and "Traceback" not in body, "the page is unreachable"
        assert code2 == 200 and "Traceback" not in body2, "the feed view has no route"
        assert "href='/intel'" in body and ">Intel<" in body, "not in the nav"


class TestWatchlist:
    """Plan 06, step 6: CVEs the operator wants flagged whenever they appear.
    Human input, so it is kept like a decision: append-only, chained, checked
    by `squawk verify`, and shown on /intel with where each CVE is present."""

    def _estate(self, tmp_path):
        return TestThreatIntel._estate(self, tmp_path)

    def test_the_last_line_for_a_cve_wins_and_nothing_is_edited(self, tmp_path):
        root = str(tmp_path)
        squawk.record_watch(root, "cve-2021-44228", reason="log4shell", by="ana")
        squawk.record_watch(root, "CVE-2021-44228", "unwatch", by="ana")
        assert squawk.current_watchlist(root) == {}, "an unwatch did not take it off"
        squawk.record_watch(root, "CVE-2021-44228", reason="back on", by="bo")
        now = squawk.current_watchlist(root)
        assert list(now) == ["CVE-2021-44228"] and now["CVE-2021-44228"]["reason"] == "back on"
        assert [e["action"] for e in squawk.load_watch_events(root)] == \
            ["watch", "unwatch", "watch"], "the history was not kept line by line"

    @pytest.mark.parametrize("cve,action,reason", [
        ("log4j", "watch", ""), ("CVE-21-1", "watch", ""),
        ("CVE-2021-44228", "ignore", ""), ("CVE-2021-44228", "watch", "x" * 2001)])
    def test_a_bad_entry_raises_and_writes_nothing(self, tmp_path, cve, action, reason):
        root = str(tmp_path)
        with pytest.raises(ValueError):
            squawk.record_watch(root, cve, action, reason=reason)
        assert not os.path.exists(squawk.watch_path(root))

    def test_verify_root_reports_the_watchlist_and_catches_an_edit(self, tmp_path):
        root = str(tmp_path)
        squawk.record_watch(root, "CVE-2021-44228", by="ana")
        squawk.record_watch(root, "CVE-2022-22965", by="ana")
        report = squawk.verify_root(root)
        assert report["watchlist"]["present"] and report["watchlist"]["state"] == "ok"
        path = squawk.watch_path(root)
        with open(path, encoding="utf-8") as fh:
            lines = fh.readlines()
        lines[0] = lines[0].replace("CVE-2021-44228", "CVE-2021-44229")
        with open(path, "w", encoding="utf-8") as fh:
            fh.writelines(lines)
        report = squawk.verify_root(root)
        assert report["watchlist"]["state"] == "broken"
        assert report["status"] == "failed" and report["exit"] != 0
        assert "the watchlist broken" in report["summary"]

    def test_an_edited_last_line_is_caught_by_the_recorded_verify(self, tmp_path):
        # A chain cannot vouch for its own last line; the saved verify's head does.
        root = str(tmp_path)
        squawk.record_watch(root, "CVE-2021-44228", by="ana")
        squawk.evidence.save_verify(root, squawk.verify_root(root))
        path = squawk.watch_path(root)
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text.replace('"watch"', '"unwatch"'))
        assert squawk.current_watchlist(root) == {}, "the edit should have un-watched it"
        assert squawk.verify_root(root)["watchlist"]["state"] == "broken", \
            "a CVE was silently taken off the watchlist and verify said ok"

    def test_the_page_shows_where_each_watched_cve_is(self, tmp_path):
        root = self._estate(tmp_path)
        squawk.record_watch(root, "CVE-2021-44228", reason="log4shell", by="ana")
        squawk.record_watch(root, "CVE-2099-0001", by="ana")
        html = squawk.view_intel(root)            # no feeds: the section still shows
        block = html.split("On your watchlist")[1]
        assert "1 of 2 watched CVE(s) are present" in block
        hit = block.split("CVE-2021-44228")[2].split("</tr>")[0]
        assert "present</b> in 1 target" in hit and "app" in hit, \
            "the target the watched CVE is in is not named"
        miss = block.split("CVE-2099-0001")[2].split("</tr>")[0]
        assert "not in what you have scanned" in miss
        assert "log4shell" in block

    def test_no_watchlist_leaves_the_page_as_it_was(self, tmp_path):
        assert "On your watchlist" not in squawk.view_intel(self._estate(tmp_path))

    def test_a_damaged_line_is_named_on_the_page(self, tmp_path):
        root = self._estate(tmp_path)
        squawk.record_watch(root, "CVE-2021-44228", by="ana")
        with open(squawk.watch_path(root), "a", encoding="utf-8") as fh:
            fh.write("{not json\n")
        html = squawk.view_intel(root)
        assert "watchlist line 2 does not parse" in html

    def test_the_cve_drawer_says_it_is_watched(self, tmp_path):
        root = self._estate(tmp_path)
        assert "On your watchlist" not in squawk.view_intel(root, "CVE-2021-44228")
        squawk.record_watch(root, "CVE-2021-44228", reason="log4shell", by="ana")
        page = squawk.view_intel(root, "CVE-2021-44228")
        assert "On your watchlist</b> since" in page and "log4shell" in page

    def _ns(self, root, *watch, reason=""):
        return argparse.Namespace(evidence=root, watch=list(watch), reason=reason)

    def test_cli_add_list_remove_and_its_exit_codes(self, tmp_path, capsys):
        root = str(tmp_path)
        cmd = squawk.cli.cmd_watch
        assert cmd(self._ns(root)) == 0                                   # empty list
        assert cmd(self._ns(root, "add", "CVE-2021-44228", reason="log4shell")) == 0
        assert cmd(self._ns(root, "add", "CVE-2021-44228")) == 0          # already on
        assert len(squawk.load_watch_events(root)) == 1, "a duplicate add wrote a line"
        capsys.readouterr()
        assert cmd(self._ns(root)) == 0
        out = capsys.readouterr().out
        assert "CVE-2021-44228" in out and "log4shell" in out and "1 change(s)" in out
        assert cmd(self._ns(root, "add", "log4j")) == 2
        assert cmd(self._ns(root, "add")) == 2
        assert cmd(self._ns(root, "frobnicate")) == 2
        assert cmd(self._ns(root, "remove", "CVE-2021-44228")) == 0
        assert squawk.current_watchlist(root) == {}
        assert cmd(self._ns(root, "remove", "CVE-2021-44228")) == 0       # not on: no line
        assert len(squawk.load_watch_events(root)) == 2

    def test_cli_list_exits_1_on_a_damaged_watchlist(self, tmp_path):
        root = str(tmp_path)
        squawk.record_watch(root, "CVE-2021-44228", by="ana")
        with open(squawk.watch_path(root), "a", encoding="utf-8") as fh:
            fh.write("{not json\n")
        assert squawk.cli.cmd_watch(self._ns(root)) == 1

    def test_cli_refuses_a_bad_id_to_remove_too(self, tmp_path):
        """Found in review: `remove log4j` answered "not on the watchlist" and
        exited 0, as if it were a real id. The id is checked first, both ways."""
        root = str(tmp_path)
        assert squawk.cli.cmd_watch(self._ns(root, "remove", "log4j")) == 2
        assert squawk.cli.cmd_watch(self._ns(root, "remove", "CVE-21-1")) == 2
        assert squawk.cli.cmd_watch(self._ns(root, "list", "extra")) == 2
        assert not os.path.exists(squawk.watch_path(root))

    def test_reason_on_any_other_command_is_refused_not_dropped(self, tmp_path):
        assert squawk.cli.main(["verify", "--reason", "why",
                                "--evidence", str(tmp_path)]) == 2

    def test_cli_add_and_remove_report_a_damaged_list(self, tmp_path, capsys):
        root = str(tmp_path)
        squawk.record_watch(root, "CVE-2021-44228", by="ana")
        with open(squawk.watch_path(root), "a", encoding="utf-8") as fh:
            fh.write("{not json\n")
        assert squawk.cli.cmd_watch(self._ns(root)) == 1
        assert "1 readable change(s)" in capsys.readouterr().out
        squawk.cli.cmd_watch(self._ns(root, "remove", "CVE-2021-44228"))
        assert "line 2 does not parse" in capsys.readouterr().err

    def test_the_section_shows_with_no_live_targets(self, tmp_path):
        """Found in review: the page returned its "no live targets" state before
        the watchlist was drawn, so a fresh root hid what was being watched."""
        root = str(tmp_path)
        squawk.record_watch(root, "CVE-2021-44228", by="ana")
        html = squawk.view_intel(root)
        assert "No live targets yet" in html and "On your watchlist" in html
        assert "0 of 1 watched CVE(s) are present in what you have scanned" in html

    def test_a_filtered_page_says_in_this_scope(self, tmp_path):
        """A CVE found outside the filter has been scanned, so "not in what you
        have scanned" would be false there."""
        root = self._estate(tmp_path)
        squawk.record_watch(root, "CVE-2099-0001", by="ana")
        html = squawk.view_intel(root, None, None, str(tmp_path / "app"))
        block = html.split("On your watchlist")[1]
        assert "present in this scope" in block and "not in this scope" in block

    def test_the_drawer_reports_a_damaged_list(self, tmp_path):
        root = self._estate(tmp_path)
        os.makedirs(os.path.dirname(squawk.watch_path(root)))
        with open(squawk.watch_path(root), "w", encoding="utf-8") as fh:
            fh.write("{not json\n")
        assert "watchlist line 1 does not parse" in squawk.view_intel(root, "CVE-2021-44228")

    def test_a_long_reason_is_cut_with_an_ellipsis_and_kept_whole_in_the_title(self, tmp_path):
        root = self._estate(tmp_path)
        squawk.record_watch(root, "CVE-2021-44228", reason="r" * 300, by="ana")
        block = squawk.view_intel(root).split("On your watchlist")[1]
        assert "r…</td>" in block and ("r" * 300) in block.split("title='")[1]

    def test_an_id_with_a_trailing_newline_is_not_a_cve(self):
        assert squawk.is_cve_id("CVE-2021-44228")
        assert not squawk.is_cve_id("CVE-2021-44228\n")
        assert squawk.is_cve_id("CVE-2024-1234567"), "the same shape cve_of reads"
        assert not squawk.decisions._is_watch_line(
            {"action": "watch", "cve": "CVE-2021-44228\n"})

    def test_watch_is_a_subcommand(self):
        assert squawk.cli._translate_argv(["watch", "add", "CVE-2021-44228"]) == \
            ["--watch", "add", "CVE-2021-44228"]
        args = squawk.cli.build_parser().parse_args(
            ["--watch", "add", "CVE-2021-44228", "--reason", "why"])
        assert args.watch == ["add", "CVE-2021-44228"] and args.reason == "why"


class TestWeaknesses:
    """Plan 06: the estate by weakness class. Most scanner findings name a CWE
    (ZAP's cweid, Bandit's issue_cwe); a CVE finding gets one through its cached
    NVD record. The CWE catalogue gives each id its name and abstraction level,
    fetched by `squawk feeds` with provenance like every other source."""

    CSV = ("CWE-ID,Name,Weakness Abstraction,Status,Description\n"
           '79,"Improper Neutralization of Input During Web Page Generation",Base,Stable,x\n'
           "693,Protection Mechanism Failure,Pillar,Draft,x\n"
           "1004,Sensitive Cookie Without 'HttpOnly' Flag,Variant,Incomplete,x\n")

    def _zip(self, text=None):
        import io as _io
        import zipfile
        buf = _io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("1000.csv", text if text is not None else self.CSV)
        return buf.getvalue()

    def _estate(self, tmp_path, extra=()):
        root = TestThreatIntel._estate(self, tmp_path)
        run = os.path.join(root, "20260906T120000Z-dir", "findings.json")
        with open(run) as fh:
            finds = json.load(fh)
        finds = [
            *finds,
            {"scanner": "zap", "identity": "10038:/:", "severity": "medium",
             "title": "CSP not set", "path": "/", "detail": {"cwe": "693"}},
            {"scanner": "zap", "identity": "10010:/:sid", "severity": "low",
             "title": "No HttpOnly", "path": "/", "detail": {"cwe": "1004"}},
            {"scanner": "zap", "identity": "10096:/:", "severity": "info",
             "title": "Timestamp", "path": "/", "detail": {"cwe": "-1"}},
            {"scanner": "bandit", "identity": "B602:y.py:2", "severity": "high",
             "title": "shell", "path": "y.py", "detail": {"cwe": "78"}},
            *extra,
        ]
        with open(run, "w") as fh:
            json.dump(finds, fh)
        return root

    def test_the_catalogue_parses_names_and_levels(self):
        cat = squawk.feeds._parse_cwe_zip(self._zip())
        assert cat["CWE-79"] == {"name": "Improper Neutralization of Input During "
                                         "Web Page Generation", "level": "Base"}
        assert cat["CWE-693"]["level"] == "Pillar" and len(cat) == 3

    @pytest.mark.parametrize("blob", [b"not a zip", b""])
    def test_a_catalogue_that_is_not_a_zip_parses_to_nothing(self, blob):
        assert squawk.feeds._parse_cwe_zip(blob) == {}

    def test_update_cwe_records_url_size_and_sha256(self, tmp_path, monkeypatch):
        blob = self._zip()
        monkeypatch.setattr(squawk.feeds, "_fetch_feed", lambda url, **k: (blob, ""))
        ok, lines = squawk.update_cwe(str(tmp_path))
        assert ok and "3 entries" in lines[0], lines
        doc = squawk.load_cwe(str(tmp_path))
        assert doc["url"] == squawk.CWE_URL and doc["bytes"] == len(blob)
        assert doc["sha256"] == hashlib.sha256(blob).hexdigest()
        assert doc["weaknesses"]["CWE-1004"]["level"] == "Variant"

    def test_a_failed_or_empty_fetch_writes_nothing(self, tmp_path, monkeypatch):
        monkeypatch.setattr(squawk.feeds, "_fetch_feed", lambda url, **k: (None, "timed out"))
        ok, lines = squawk.update_cwe(str(tmp_path))
        assert not ok and "timed out" in lines[0]
        monkeypatch.setattr(squawk.feeds, "_fetch_feed", lambda url, **k: (b"junk", ""))
        ok, lines = squawk.update_cwe(str(tmp_path))
        assert not ok and "0 entries" in lines[0]
        assert squawk.load_cwe(str(tmp_path)) is None

    def test_cwes_of_reads_the_finding_then_the_cves_nvd_record(self, tmp_path):
        root = str(tmp_path)
        assert squawk.cwes_of({"detail": {"cwe": "693"}}, root) == (["CWE-693"], "scanner")
        assert squawk.cwes_of({"detail": {"cwe": 78}}, root) == (["CWE-78"], "scanner")
        assert squawk.cwes_of({"detail": {"cwe": "-1"}}, root) == ([], "")
        assert squawk.cwes_of({"detail": {"cwe": "0"}}, root) == ([], "")
        assert squawk.cwes_of({"detail": {"cwe": ["CWE-79: Improper Neutralization"]}},
                              root) == (["CWE-79"], "scanner"), "Semgrep's form"
        cve_finding = {"identity": "CVE-2021-33503", "detail": {}}
        assert squawk.cwes_of(cve_finding, root) == ([], ""), "no NVD record cached"
        # The cached shape `fetch_intel` writes: `_parse_nvd` already kept only
        # the CWE-n values (NVD-CWE-Other and NVD-CWE-noinfo are dropped there).
        os.makedirs(squawk.intel_dir(root), exist_ok=True)
        with open(os.path.join(squawk.intel_dir(root), "CVE-2021-33503.json"), "w") as fh:
            json.dump({"cwe": ["CWE-400"], "sources": {}}, fh)
        assert squawk.cwes_of(cve_finding, root) == (["CWE-400"], "nvd")

    def test_the_section_counts_out_of_every_finding(self, tmp_path):
        root = self._estate(tmp_path)
        html = squawk.view_intel(root)
        block = html.split("By weakness")[1].split("</div></div>")[0]
        # 3 CVE findings (no NVD cached), 1 bandit with no cwe, 4 new: 3 with a CWE
        assert "3 of 8 findings name a weakness (CWE)" in block, block[:400]
        assert "CWE-693" in block and "CWE-1004" in block and "CWE-78" in block
        assert "name not fetched" in block, "names unknown without the catalogue"
        assert "cwe.mitre.org/data/definitions/693.html" in block

    def test_with_the_catalogue_the_names_and_levels_show(self, tmp_path, monkeypatch):
        root = self._estate(tmp_path)
        monkeypatch.setattr(squawk.feeds, "_fetch_feed",
                            lambda url, **k: (self._zip(), ""))
        squawk.update_cwe(root)
        block = squawk.view_intel(root).split("By weakness")[1]
        assert "Protection Mechanism Failure" in block and "Pillar" in block
        assert "MITRE CWE" in squawk.view_intel(root), "provenance chip missing"

    def test_an_id_missing_from_a_fetched_catalogue_is_not_called_unfetched(
            self, tmp_path, monkeypatch):
        """CWE-16 and CWE-264 are old categories, not weaknesses, so MITRE's
        weakness list does not carry them. With the catalogue fetched, "name not
        fetched, run squawk feeds" sent the reader in a circle (seen rendering
        the live estate)."""
        root = self._estate(tmp_path, extra=[
            {"scanner": "zap", "identity": "10020:/:", "severity": "low",
             "title": "X", "path": "/", "detail": {"cwe": "16"}}])
        monkeypatch.setattr(squawk.feeds, "_fetch_feed",
                            lambda url, **k: (self._zip(), ""))
        squawk.update_cwe(root)
        row = squawk.view_intel(root).split("CWE-16</a>")[1].split("</tr>")[0]
        assert "not in MITRE&#39;s weakness list" in row and "name not fetched" not in row

    def test_the_section_shows_without_the_exploitability_feeds(self, tmp_path):
        html = squawk.view_intel(self._estate(tmp_path))
        assert "have not been fetched" in html and "By weakness" in html

    def test_the_page_never_opens_a_socket(self, tmp_path, monkeypatch):
        root = self._estate(tmp_path)

        def boom(*_a, **_k):
            raise AssertionError("the page reached the network")
        monkeypatch.setattr(squawk.feeds.urllib.request, "urlopen", boom)
        assert "By weakness" in squawk.view_intel(root)

    def test_squawk_feeds_fetches_the_catalogue_too(self, tmp_path, monkeypatch):
        called = []
        monkeypatch.setattr(squawk.cli, "update_feeds", lambda r: (True, ["  ok   kev"]))
        monkeypatch.setattr(squawk.cli, "update_cwe",
                            lambda r: (called.append(r) or True, ["  ok   cwe"]))
        assert squawk.cli.main(["feeds", "--evidence", str(tmp_path)]) == 0
        assert called == [str(tmp_path)]


class TestDerivedTechniques:
    """Plan 06: ATT&CK techniques, derived. No scanner on the lab estate
    publishes an ATT&CK id, so the table is derived through MITRE's own CAPEC
    catalogue (CWE -> CAPEC -> ATT&CK) and says so. Only Base and Variant CWEs
    derive a technique: a Pillar such as CWE-693 maps to everything. A technique
    ATT&CK has revoked or deprecated is named as retired, never counted."""

    CAPEC = ("'ID,Name,Abstraction,Status,Related Weaknesses,Taxonomy Mappings\n"
             '1,Accessing Functionality,Standard,Draft,::276::,'
             '"TAXONOMY NAME:ATTACK:ENTRY ID:1574.010:ENTRY NAME:Services File Permissions::"\n'
             "100,No mapping here,Standard,Draft,::89::,\n"
             '200,Collect Data,Standard,Draft,::359::,'
             '"TAXONOMY NAME:ATTACK:ENTRY ID:1005:ENTRY NAME:Data from Local System::"\n'
             '300,Too Broad,Meta,Draft,::693::,'
             '"TAXONOMY NAME:ATTACK:ENTRY ID:1611:ENTRY NAME:Escape to Host::"\n'
             '400,Steal Cookie,Detailed,Draft,::1004::,'
             '"TAXONOMY NAME:ATTACK:ENTRY ID:1539:ENTRY NAME:Steal Web Session Cookie::"\n'
             '500,Old Mapping,Standard,Draft,::359::,'
             '"TAXONOMY NAME:ATTACK:ENTRY ID:1099:ENTRY NAME:Timestomp::"\n')
    CWE = ("CWE-ID,Name,Weakness Abstraction,Status,Description\n"
           "359,Exposure of Private Personal Information,Base,Incomplete,x\n"
           "693,Protection Mechanism Failure,Pillar,Draft,x\n"
           "1004,Sensitive Cookie Without HttpOnly,Variant,Incomplete,x\n"
           "89,SQL Injection,Base,Stable,x\n")

    @staticmethod
    def _bundle():
        def ap(tid, name, tactics, **extra):
            return dict({"type": "attack-pattern", "name": name,
                         "external_references": [{"source_name": "mitre-attack",
                                                  "external_id": tid}],
                         "kill_chain_phases": [{"kill_chain_name": "mitre-attack",
                                                "phase_name": t} for t in tactics]}, **extra)
        return json.dumps({"type": "bundle", "objects": [
            {"type": "x-mitre-collection", "name": "Enterprise ATT&CK",
             "x_mitre_version": "20.1"},
            ap("T1005", "Data from Local System", ["collection"]),
            ap("T1539", "Steal Web Session Cookie", ["credential-access"]),
            ap("T1611", "Escape to Host", ["privilege-escalation"]),
            ap("T1574.010", "Services File Permissions Weakness", ["persistence"]),
            ap("T1099", "Timestomp", ["defense-evasion"], revoked=True),
            {"type": "relationship"}]}).encode()

    def _zip(self, text):
        import io as _io
        import zipfile
        buf = _io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("1000.csv", text)
        return buf.getvalue()

    def _fetch(self, monkeypatch, fail=""):
        blobs = {squawk.CAPEC_URL: self._zip(self.CAPEC), squawk.ATTACK_URL: self._bundle(),
                 squawk.CWE_URL: self._zip(self.CWE)}

        def fake(url, **_k):
            if url == fail:
                return None, "timed out"
            return blobs[url], ""
        monkeypatch.setattr(squawk.feeds, "_fetch_feed", fake)

    def _estate(self, tmp_path):
        return TestWeaknesses._estate(self, tmp_path, extra=[
            {"scanner": "zap", "identity": "10062:/:", "severity": "low",
             "title": "PII disclosure", "path": "/", "detail": {"cwe": "359"}},
            {"scanner": "zap", "identity": "40018:/:id", "severity": "high",
             "title": "SQL Injection", "path": "/", "detail": {"cwe": "89"}}])

    def test_capec_gives_both_link_directions_and_the_attack_ids(self):
        c2p, p2t = squawk.feeds._parse_capec_zip(self._zip(self.CAPEC))
        assert c2p["CWE-359"] == ["CAPEC-200", "CAPEC-500"]
        assert p2t["CAPEC-1"] == ["T1574.010"] and "CAPEC-100" not in p2t
        assert squawk.feeds._parse_capec_zip(b"junk") == ({}, {})

    def test_the_attack_bundle_gives_names_tactics_status_and_version(self):
        techs, version = squawk.feeds._parse_attack_bundle(self._bundle())
        assert version == "20.1"
        assert techs["T1539"] == {"name": "Steal Web Session Cookie",
                                  "tactics": ["credential-access"], "status": "current"}
        assert techs["T1099"]["status"] == "revoked"
        assert squawk.feeds._parse_attack_bundle(b"{not json") == ({}, "")

    def test_update_attack_records_both_sources(self, tmp_path, monkeypatch):
        self._fetch(monkeypatch)
        ok, lines = squawk.update_attack(str(tmp_path))
        assert ok, lines
        doc = squawk.load_attack(str(tmp_path))
        for key, url in (("capec", squawk.CAPEC_URL), ("attack", squawk.ATTACK_URL)):
            src = doc["sources"][key]
            assert src["url"] == url and src["bytes"] > 0 and len(src["sha256"]) == 64
        assert doc["sources"]["attack"]["version"] == "20.1"
        assert doc["capec_to_tech"]["CAPEC-400"] == ["T1539"]

    @pytest.mark.parametrize("which", ["capec", "attack"])
    def test_either_fetch_failing_writes_nothing(self, tmp_path, monkeypatch, which):
        self._fetch(monkeypatch, fail=squawk.CAPEC_URL if which == "capec" else squawk.ATTACK_URL)
        ok, lines = squawk.update_attack(str(tmp_path))
        assert not ok and any("timed out" in ln for ln in lines)
        assert squawk.load_attack(str(tmp_path)) is None

    def test_without_the_feed_the_section_says_so_and_counts_nothing(self, tmp_path):
        html = squawk.view_intel(self._estate(tmp_path))
        block = html.split("Techniques (ATT&amp;CK, derived)")[1].split("</div></div>")[0]
        assert "squawk feeds --attack" in block
        assert "findings reach" not in block, "a count was shown for a feed never fetched"

    def test_without_the_cwe_catalogue_levels_are_unknown_so_nothing_is_derived(
            self, tmp_path, monkeypatch):
        root = self._estate(tmp_path)
        self._fetch(monkeypatch)
        squawk.update_attack(root)
        block = squawk.view_intel(root).split("Techniques (ATT&amp;CK, derived)")[1]
        block = block.split("</div></div>")[0]
        assert "needs the CWE catalogue" in block and "findings reach" not in block

    def test_the_table_derives_only_from_specific_cwes_and_says_how(self, tmp_path, monkeypatch):
        root = self._estate(tmp_path)
        self._fetch(monkeypatch)
        squawk.update_cwe(root)
        squawk.update_attack(root)
        block = squawk.view_intel(root).split("Techniques (ATT&amp;CK, derived)")[1].split(
            "</div></div>")[0]
        # 10 findings: CWE-1004 (Variant) -> T1539; CWE-359 (Base) -> T1005 (+ T1099 revoked).
        assert "2 of 10 findings reach an ATT&amp;CK technique" in block, block[:500]
        assert "T1539" in block and "T1005" in block
        assert "No scanner asserted" in block
        assert "attack.mitre.org/techniques/T1539/" in block
        assert "credential-access" in block, "the tactic is shown"
        assert ">T1611<" not in block, "a Pillar CWE derived a technique"
        assert "CWE-693" in block and "too broad" in block
        assert "CWE-89" in block and "no route" in block
        assert "CWE-78" in block and "the catalogue does not list" in block, \
            "a CWE the catalogue lacks has an unknown level, not a broad one"
        assert "T1099" in block and "revoked" in block, "a retired technique must be named"
        assert ">T1099</a>" not in block, "and never counted as a row"

    def test_a_technique_missing_from_attack_is_not_called_retired(self, tmp_path, monkeypatch):
        """Found in review: CAPEC can name an id the Enterprise bundle does not
        carry (a Mobile or ICS technique, or a typo). "Revoked or deprecated"
        would be a false statement about MITRE's data."""
        self.CAPEC = self.CAPEC + ('600,Elsewhere,Standard,Draft,::359::,'
                                   '"TAXONOMY NAME:ATTACK:ENTRY ID:1234:ENTRY NAME:Gone::"\n')
        root = self._estate(tmp_path)
        self._fetch(monkeypatch)
        squawk.update_cwe(root)
        squawk.update_attack(root)
        block = squawk.view_intel(root).split("Techniques (ATT&amp;CK, derived)")[1].split(
            "</div></div>")[0]
        assert "T1234" in block and "not in Enterprise ATT&amp;CK" in block
        retired_note = block.split("marks revoked or deprecated")[0].rsplit("<p", 1)[-1]
        assert "T1234" not in retired_note and "T1099" in retired_note

    def test_each_reason_lists_only_the_cwes_that_fit_it(self, tmp_path, monkeypatch):
        """Found in review: a finding naming CWE-693 (Pillar) and CWE-89 (Base,
        no route) put the Pillar under "a specific CWE with no route"."""
        root = TestWeaknesses._estate(self, tmp_path, extra=[
            {"scanner": "zap", "identity": "40018:/:q", "severity": "high",
             "title": "SQLi", "path": "/", "detail": {"cwe": ["693", "89"]}}])
        self._fetch(monkeypatch)
        squawk.update_cwe(root)
        squawk.update_attack(root)
        block = squawk.view_intel(root).split("Techniques (ATT&amp;CK, derived)")[1]
        no_route = block.split("no route in MITRE&#39;s data")[1].split(";")[0]
        assert "CWE-89" in no_route and "CWE-693" not in no_route, no_route

    def test_a_deprecated_capec_pattern_is_not_followed(self):
        text = self.CAPEC + ('700,Withdrawn,Standard,Deprecated,::1004::,'
                             '"TAXONOMY NAME:ATTACK:ENTRY ID:1082:ENTRY NAME:Sys Info::"\n')
        c2p, p2t = squawk.feeds._parse_capec_zip(self._zip(text))
        assert "CAPEC-700" not in c2p.get("CWE-1004", []) and "CAPEC-700" not in p2t

    def test_a_current_entry_beats_a_revoked_duplicate_in_either_order(self):
        def bundle(*objs):
            return json.dumps({"objects": list(objs)}).encode()
        cur = {"type": "attack-pattern", "name": "Now",
               "external_references": [{"source_name": "mitre-attack", "external_id": "T1005"}]}
        old = dict(cur, name="Old", revoked=True)
        for order in ((cur, old), (old, cur)):
            techs, _v = squawk.feeds._parse_attack_bundle(bundle(*order))
            assert techs["T1005"]["status"] == "current", order

    def test_a_failed_write_keeps_the_old_cache_and_reports_a_gap(self, tmp_path, monkeypatch):
        root = str(tmp_path)
        self._fetch(monkeypatch)
        assert squawk.update_attack(root)[0]
        before = squawk.load_attack(root)

        def full(*_a, **_k):
            raise OSError(28, "No space left on device")
        monkeypatch.setattr(squawk.feeds.os, "replace", full)
        ok, lines = squawk.update_attack(root)
        assert not ok and "cannot write" in lines[-1] and "No space" in lines[-1]
        assert squawk.load_attack(root) == before, "a failed write lost the good cache"
        ok, lines = squawk.update_cwe(root)
        assert not ok and "cannot write" in lines[-1]

    def test_feed_flags_outside_feeds_are_refused(self, tmp_path):
        for flag in ("--attack", "--intel", "--refetch"):
            assert squawk.cli.main(["verify", flag, "--evidence", str(tmp_path)]) == 2, flag

    def test_a_dotted_subtechnique_links_with_a_slash(self):
        assert squawk.web.intel._attack_url("T1574.010") == \
            "https://attack.mitre.org/techniques/T1574/010/"

    def test_the_page_never_opens_a_socket(self, tmp_path, monkeypatch):
        root = self._estate(tmp_path)
        self._fetch(monkeypatch)
        squawk.update_cwe(root)
        squawk.update_attack(root)

        def boom(*_a, **_k):
            raise AssertionError("the page reached the network")
        monkeypatch.setattr(squawk.feeds.urllib.request, "urlopen", boom)
        assert "T1539" in squawk.view_intel(root)

    def test_the_provenance_strip_names_both_sources(self, tmp_path, monkeypatch):
        root = self._estate(tmp_path)
        assert "MITRE CAPEC + ATT&amp;CK &middot; not fetched" in squawk.view_intel(root)
        self._fetch(monkeypatch)
        squawk.update_attack(root)
        assert "ATT&amp;CK 20.1" in squawk.view_intel(root)

    def test_feeds_attack_is_opt_in(self, tmp_path, monkeypatch):
        called = []
        monkeypatch.setattr(squawk.cli, "update_feeds", lambda r: (True, []))
        monkeypatch.setattr(squawk.cli, "update_cwe", lambda r: (True, []))
        monkeypatch.setattr(squawk.cli, "update_attack",
                            lambda r: (called.append(r) or True, ["  ok   attack"]))
        assert squawk.cli.main(["feeds", "--evidence", str(tmp_path)]) == 0
        assert called == [], "the 55 MB fetch ran without --attack"
        assert squawk.cli.main(["feeds", "--attack", "--evidence", str(tmp_path)]) == 0
        assert called == [str(tmp_path)]


class TestGeneralIntel:
    """The estate view answers "is what I run being exploited". This answers
    "what is being exploited", which is the half that keeps you informed about
    things you have not scanned yet. The catalogue is already on disk after
    `squawk feeds`; until this, the tool read two fields out of it and asked
    only about the handful of CVEs in the estate."""

    def _feeds(self, root, entries, epss=()):
        fdir = os.path.join(root, "feeds")
        os.makedirs(fdir, exist_ok=True)
        with open(os.path.join(fdir, "kev.json"), "w") as fh:
            json.dump({"vulnerabilities": entries}, fh)
        with open(os.path.join(fdir, "epss.csv"), "w") as fh:
            fh.write("#m\ncve,epss,percentile\n")
            for cve, score, pct in epss:
                fh.write("%s,%s,%s\n" % (cve, score, pct))
        with open(os.path.join(fdir, "feeds.json"), "w") as fh:
            json.dump({"fetched_at": "20260906T000000Z",
                       "kev": {"url": squawk.KEV_URL, "sha256": "a" * 64,
                               "bytes": 1, "entries": len(entries)},
                       "epss": {"url": squawk.EPSS_URL, "sha256": "b" * 64,
                                "bytes": 1, "entries": len(epss)}}, fh)

    def _entry(self, cve, days_ago, ransomware=False, vendor="Acme",
               product="Widget"):
        return {"cveID": cve,
                "dateAdded": time.strftime("%Y-%m-%d",
                                           time.gmtime(time.time() - days_ago * 86400)),
                "knownRansomwareCampaignUse": "Known" if ransomware else "Unknown",
                "vendorProject": vendor, "product": product,
                "vulnerabilityName": "%s flaw" % product,
                "shortDescription": "A thing that is exploited.",
                "requiredAction": "Apply updates.", "dueDate": "2026-10-01",
                "cwes": ["CWE-89"]}

    def _estate(self, root, target, cves):
        os.makedirs(target, exist_ok=True)
        d = os.path.join(root, "20260906T120000Z-dir")
        os.makedirs(os.path.join(d, "raw"), exist_ok=True)
        finds = [{"scanner": "grype", "identity": c, "severity": "high",
                  "title": c, "path": "go.mod", "detail": {"cve": c}} for c in cves]
        man = {"run_id": "20260906T120000Z-dir", "service": "baggage",
               "scope": "dir", "target": target, "service_label": "B",
               "not_covered": "", "counts": {"total": len(finds), "excluded": 0},
               "severities": {}, "ledger": []}
        for name, obj in (("manifest.json", man),
                          ("identities.json", {"grype": list(cves)}),
                          ("findings.json", finds), ("digest.json", {})):
            with open(os.path.join(d, name), "w") as fh:
                json.dump(obj, fh)

    def test_the_parser_keeps_what_the_catalogue_says(self):
        blob = json.dumps({"vulnerabilities": [self._entry("CVE-1", 1, True)]}).encode()
        kev = squawk.feeds._parse_kev(blob)["CVE-1"]
        for field in ("added", "ransomware", "vendor", "product", "name",
                      "summary", "action", "due", "cwes"):
            assert field in kev, field
        assert kev["ransomware"] is True and kev["vendor"] == "Acme"
        assert kev["cwes"] == ["CWE-89"]

    def test_recent_and_ransomware_and_top_scores(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root, exist_ok=True)
        self._feeds(root, [self._entry("CVE-2026-1001", 3),
                           self._entry("CVE-2026-1002", 10, ransomware=True),
                           self._entry("CVE-2019-1003", 400)],
                    epss=[("CVE-2026-1001", 0.90, 0.99), ("CVE-2019-1003", 0.10, 0.50),
                          ("CVE-2026-1004", 0.95, 0.999)])
        feeds = squawk.load_feeds(root)
        recent = [r["cve"] for r in squawk.kev_recent(feeds, 30)]
        assert recent == ["CVE-2026-1001", "CVE-2026-1002"], recent
        assert [r["cve"] for r in squawk.kev_ransomware(feeds)] == ["CVE-2026-1002"]
        top = squawk.epss_top(feeds, 2)
        assert [c for c, _s, _p in top] == ["CVE-2026-1004", "CVE-2026-1001"]
        assert squawk.kev_by_vendor(feeds) == [("Acme", 3)]

    def test_an_undated_entry_is_skipped_not_counted_as_new(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root, exist_ok=True)
        bad = self._entry("CVE-2026-1005", 1)
        bad["dateAdded"] = "not-a-date"
        self._feeds(root, [bad, self._entry("CVE-2026-1006", 1)])
        feeds = squawk.load_feeds(root)
        assert [r["cve"] for r in squawk.kev_recent(feeds, 30)] == ["CVE-2026-1006"]

    def test_the_page_says_whether_each_one_is_yours_and_what_that_means(
            self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root, exist_ok=True)
        self._feeds(root, [self._entry("CVE-2026-2001", 2),
                           self._entry("CVE-2026-2002", 4)],
                    epss=[("CVE-2026-2001", 0.9, 0.99)])
        self._estate(root, str(tmp_path / "app"), ["CVE-2026-2001"])
        html = squawk.view_intel_feed(root)
        assert "2 of 2 catalogue entries" in html
        assert "1 of them is in your estate" in html
        assert "<b>yours</b> &middot; 1 instance" in html
        assert "not in what you have scanned" in html, \
            "a CVE outside the estate is reported as unaffected"
        assert "about coverage, not exposure" in html, \
            "the page claims more than scanning can support"
        assert "Traceback" not in html

    def test_without_feeds_it_shows_nothing_rather_than_zero(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root, exist_ok=True)
        html = squawk.view_intel_feed(root)
        assert "have not been fetched" in html
        assert "a zero here would be a claim about the world" in html.lower()
        assert "Added to KEV" not in html

    def test_it_never_reaches_the_network(self, tmp_path, monkeypatch):
        root = str(tmp_path / "ev")
        os.makedirs(root, exist_ok=True)
        self._feeds(root, [self._entry("CVE-1", 1)], epss=[("CVE-1", 0.5, 0.9)])

        def boom(*_a, **_k):
            raise AssertionError("the page reached the network")
        monkeypatch.setattr(squawk.feeds.urllib.request, "urlopen", boom)
        assert "Traceback" not in squawk.view_intel_feed(root)

    def test_the_two_views_link_to_each_other(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root, exist_ok=True)
        self._feeds(root, [self._entry("CVE-1", 1)], epss=[("CVE-1", 0.5, 0.9)])
        self._estate(root, str(tmp_path / "app"), ["CVE-1"])
        assert "/intel?scope=feed" in squawk.view_intel(root)
        assert "href='/intel'" in squawk.view_intel_feed(root)
        with _serve(root, str(tmp_path)) as base:
            code, body = _get(base + "/intel?scope=feed")
        assert code == 200 and "exploited" in body.lower(), "the feed view has no route"


class TestFeedCacheShapes:
    """A cached feed file that is valid JSON but not an object — `null`, a
    list — used to raise an AttributeError out of load_feeds, and the
    Overview, Intel and Priority pages returned traceback pages while
    `doctor` exited 1. Found by fuzzing the disk cache, not the parser."""

    def _feeds(self, root, feeds_json=b'{"fetched_at": "20260906T000000Z"}'):
        fd = os.path.join(root, "feeds")
        os.makedirs(fd, exist_ok=True)
        with open(os.path.join(fd, "feeds.json"), "wb") as fh:
            fh.write(feeds_json)
        with open(os.path.join(fd, "kev.json"), "wb") as fh:
            fh.write(b'{"vulnerabilities": [{"cveID": "CVE-2024-1000", "vendorProject": '
                     b'"v", "product": "p", "dateAdded": "2024-01-01"}]}')
        with open(os.path.join(fd, "epss.csv"), "w") as fh:
            fh.write("#model\ncve,epss,percentile\nCVE-2024-1000,0.9,0.99\n")

    @pytest.mark.parametrize("blob", [b"null", b"[]", b"42", b'"x"'])
    def test_a_non_object_feed_record_is_absent_not_a_crash(self, tmp_path, blob):
        root = str(tmp_path / "ev")
        self._feeds(root, blob)
        feeds = squawk.load_feeds(root)
        assert feeds["fetched_at"] is None and feeds["kev"], \
            "the catalogue still reads; the record is what could not"
        assert all(isinstance(r, dict) for r in squawk.intel_provenance(root))
        out = squawk.execute_service(squawk.SERVICES["selfaudit"], "host", root,
                                     str(tmp_path))
        with _serve(root, str(tmp_path)) as base:
            for path in ("/", "/intel", "/priority?run=%s" % out["run_id"]):
                code, body = _get(base + path)
                assert code == 200 and "Traceback" not in body, path

    def test_a_good_record_still_reads(self, tmp_path):
        root = str(tmp_path / "ev")
        self._feeds(root)
        feeds = squawk.load_feeds(root)
        assert feeds["present"] and feeds["fetched_at"] == "20260906T000000Z"
