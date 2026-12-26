"""Normalizers in general: drift, coverage extraction, ZAP and the review
findings.
"""

import importlib.util
import inspect
import json
import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk

from support import (
    _patch_all,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENTRY = os.path.join(ROOT, "squawk.py")


def _junk_corpus():
    """Shapes a scanner could emit after a version bump, plus outright garbage.

    Generated rather than listed, because the interesting failures were never
    the ones anybody thought to write down: nine of ten normalizers raised on
    `[]`, which is valid JSON and simply the wrong shape."""
    keys = ["results", "Results", "matches", "site", "alerts", "findings",
            "endpoints", "failed_checks", "Vulnerabilities",
            "Misconfigurations", "Secrets", "artifacts"]
    wrong = ["x", 1, None, [], {}, [1, 2], ["a"], [None], [[]], {"a": 1}, True]
    corpus = ["", "   ", "not json", "null", "123", '"str"', "[]", "{}",
              "[1,2,3]", "[null]", "[[]]", '{"a":{"b":{}}}']
    for k in keys:
        for w in wrong:
            corpus.append(json.dumps({k: w}))
            corpus.append(json.dumps([{k: w}]))
    return corpus


JUNK = _junk_corpus()


class TestNormalizersNeverRaise:
    """A scanner that changes its output between versions must not be able to
    crash a stage. A parse failure has to degrade to 'nothing readable', which
    the run then reports as the gap it is, rather than to an exception."""

    def test_corpus_is_large_enough_to_mean_something(self):
        """A guard that shrank to nothing would still pass every test below."""
        assert len(JUNK) > 200

    def test_every_normalizer_returns_a_list_for_every_input(self):
        failures = []
        for name, fn in sorted(squawk.NORMALIZERS.items()):
            for junk in JUNK:
                try:
                    out = fn(junk, "/base")
                except Exception as exc:
                    failures.append("%s raised %s on %r"
                                    % (name, type(exc).__name__, junk[:36]))
                    continue
                if not isinstance(out, list):
                    failures.append("%s returned %s" % (name, type(out).__name__))
        assert not failures, "%d failure(s): %s" % (len(failures), failures[:5])

    def test_a_json_array_does_not_crash_a_dict_shaped_normalizer(self):
        """The specific case that started this. `[]` is valid JSON and the
        wrong shape, and nine normalizers called .get() straight onto it."""
        for name, fn in squawk.NORMALIZERS.items():
            assert fn("[]", "/base") == [], name

    def test_a_list_of_non_records_does_not_crash_a_list_shaped_normalizer(self):
        """One level down from the shape problem: a list, but not of records."""
        for name, fn in squawk.NORMALIZERS.items():
            assert fn("[1,2,3]", "/base") == [], name


class TestZapNamesHostsOutsideTheTarget:
    """A liveprobe's report can list hosts beside the target (a CDN, the
    browser's own background requests), each with traffic
    and no alerts, and the run's summary gave no sign the crawl had reached
    anywhere else. The fixture is ZAP 2.17.1's own report and stdout from a
    liveprobe of a local page at 127.0.0.1:18081 that loads a script from
    localhost:18082, the same machine by another name: ZAP lists that second
    host as a site, as it listed the CDN."""

    DIR = os.path.join(os.path.dirname(__file__), "fixtures", "zap")
    TARGET = "http://127.0.0.1:18081"

    def _read(self, name):
        with open(os.path.join(self.DIR, name), encoding="utf-8") as fh:
            return fh.read()

    def test_the_coverage_names_each_host_outside_the_target(self):
        cov = squawk.stage_coverage("zap", self._read("offsite-baseline.json"),
                                    self._read("offsite-baseline.log"), "", self.TARGET)
        assert cov.examined == 8, cov
        assert "1 host(s) outside the target" in cov.note, cov.note
        assert "http://localhost:18082 (1 endpoint(s))" in cov.note, cov.note
        assert "12 alert(s) across them" in cov.note, "the alert count is kept"

    def test_a_target_typed_without_a_scheme_is_read_the_same(self):
        cov = squawk.stage_coverage("zap", self._read("offsite-baseline.json"),
                                    "", "", "127.0.0.1:18081")
        assert "http://localhost:18082" in cov.note, cov.note

    def test_the_stage_line_says_it(self):
        """What the operator reads: the stage detail the run prints."""
        raw = self._read("offsite-baseline.json")
        found = squawk.norm_zap(raw, "")
        _status, detail, _cov = squawk.engine._apply_coverage(
            "zap", raw, found, "ok", "%d finding(s)" % len(found),
            self._read("offsite-baseline.log"), "", target=self.TARGET)
        assert detail.endswith("ZAP also has traffic for 1 host(s) outside the target, "
                               "reached by its browser while crawling: "
                               "http://localhost:18082 (1 endpoint(s))"), detail

    def test_a_host_zap_lists_twice_is_counted_once(self):
        """Found 2026-12-21: ZAP's report held two identical site rows for one
        CDN, and the run said "4 host(s) outside the target" over three,
        naming the CDN twice."""
        report = json.dumps({
            "site": [{"@name": self.TARGET, "@host": "127.0.0.1", "alerts": []},
                     {"@name": "https://cdn.example", "@host": "cdn.example", "alerts": []},
                     {"@name": "https://cdn.example", "@host": "cdn.example", "alerts": []},
                     {"@name": "https://fonts.example", "@host": "fonts.example",
                      "alerts": []}],
            "insights": [{"site": "https://cdn.example", "key": "insight.endpoint.total",
                          "statistic": 5}]})
        note = squawk.stage_coverage("zap", report, "", "", self.TARGET).note
        assert "2 host(s) outside the target" in note, note
        assert note.count("https://cdn.example (5 endpoint(s))") == 1, note

    def test_a_report_with_only_the_target_says_nothing_more(self):
        cov = squawk.stage_coverage("zap", self._read("vampi-baseline.json"), "", "",
                                    "http://127.0.0.1:5000")
        assert "outside the target" not in cov.note, cov.note

    def test_both_zap_services_say_what_the_browser_reaches(self):
        for key in ("liveprobe", "activeprobe"):
            text = squawk.SERVICES[key].not_covered
            assert "hosts outside the target" in text, key
            assert "the run names each one ZAP has traffic for" in text, key


class TestZapCountsEachFindingOnce:
    """Three liveprobes of an unchanged VAmPI said 11, 12 and 10 findings.
    Part was Squawk's: ZAP lists one page as both
    `http://host:5000` and `http://host:5000/`, both become identity `…:/:`,
    and each was counted, so the total moved with how ZAP spelled the URL.
    The fixture is ZAP's own report from the second run, the address set to
    127.0.0.1: 12 instances, 8 identities."""

    FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "zap",
                           "vampi-baseline.json")

    def test_one_finding_per_identity(self):
        with open(self.FIXTURE, encoding="utf-8") as fh:
            found = squawk.scanners.norm_zap(fh.read(), "")
        ids = [f.identity for f in found]
        assert len(ids) == len(set(ids)) == 8, sorted(ids)

    def test_the_kept_finding_says_where_zap_saw_it(self):
        with open(self.FIXTURE, encoding="utf-8") as fh:
            found = {f.identity: f for f in squawk.scanners.norm_zap(fh.read(), "")}
        leak = found["10036:/:"]
        assert sorted(leak.detail["seen_at"]) == ["http://127.0.0.1:5000",
                                                  "http://127.0.0.1:5000/"], leak.detail

    @staticmethod
    def _report(instances):
        """A ZAP report with one alert (90003, as ZAP writes it) and these
        (uri, evidence) instances."""
        return json.dumps({"site": [{"@name": "http://127.0.0.1:8080", "alerts": [{
            "pluginid": "90003", "alertRef": "90003", "riskcode": "2",
            "alert": "Sub Resource Integrity Attribute Missing",
            "instances": [{"uri": u, "method": "GET", "param": "", "evidence": e}
                          for u, e in instances]}]}]})

    def test_every_distinct_evidence_on_the_page_is_kept(self):
        """Found 2026-12-21: ZAP found three tags without an integrity
        attribute on one page (five instances, the page spelled two ways), and
        the finding showed the first tag only. A reader fixed one of three."""
        tags = ['<link href="https://cdn.example/npm/icons@1.11.2/icons.css">',
                '<link href="https://cdn.example/npm/kit@5.3.2/kit.css">',
                '<script src="https://cdn.example/npm/kit@5.3.2/kit.js"></script>']
        raw = self._report([("http://127.0.0.1:8080", tags[0]),
                            ("http://127.0.0.1:8080", tags[1]),
                            ("http://127.0.0.1:8080", tags[2]),
                            ("http://127.0.0.1:8080/", tags[0]),
                            ("http://127.0.0.1:8080/", tags[1])])
        found = squawk.scanners.norm_zap(raw, "")
        assert [f.identity for f in found] == ["90003:/:"], "still one finding"
        assert found[0].detail["evidence"].split("\n") == tags, found[0].detail["evidence"]
        assert len(found[0].detail["seen_at"]) == 5

    def test_many_instances_are_counted_past_the_cap(self):
        """A page with a hundred missing headers stays readable: the first
        few are shown and the rest are counted, never dropped in silence."""
        cap = squawk.scanners.ZAP_EVIDENCE_KEPT
        raw = self._report([("http://127.0.0.1:8080/", "<script src=%d.js>" % i)
                            for i in range(cap + 3)])
        lines = squawk.scanners.norm_zap(raw, "")[0].detail["evidence"].split("\n")
        assert lines[:cap] == ["<script src=%d.js>" % i for i in range(cap)]
        assert lines[cap:] == ["(3 more; the run's raw/ has every instance)"], lines

    def test_the_service_says_zap_varies_between_runs(self):
        """What Squawk cannot control: ZAP's third run left out two instances
        the first had (/robots.txt, /sitemap.xml) on the same target. A
        comparison of two runs would call them fixed."""
        text = squawk.SERVICES["liveprobe"].not_covered
        assert "vary" in text and "between runs" in text, text


class TestDastReachesTheApp:
    """From a Juice Shop run: an active probe returned 91
    findings and not one SQL injection or cross-site scripting, on an app built
    to be full of both. Nothing on screen said the crawl had been thin."""

    class _Ctx:
        target = "http://127.0.0.1:3000"
        raw_path = "/scratch/raw/zap.json"
        scope = "url"
        base = "/"
        run_dir = "/scratch"

    def _cmd(self, key):
        return squawk.STAGES[key].build(self._Ctx())

    def test_both_probes_run_the_ajax_spider(self):
        """A single-page app is a shell of static HTML to the traditional
        spider, so the active scanner has no parameter to inject into. -j is
        what makes the crawl reach the REST API behind it."""
        for key in ("zap-baseline", "zap-active"):
            cmd, _timeout = self._cmd(key)
            assert "-j" in cmd, "%s crawls a single-page app blind" % key

    def test_the_active_probe_gets_a_longer_crawl_and_a_survivable_timeout(self):
        base_cmd, base_t = self._cmd("zap-baseline")
        act_cmd, act_t = self._cmd("zap-active")
        base_m = int(base_cmd[base_cmd.index("-m") + 1])
        act_m = int(act_cmd[act_cmd.index("-m") + 1])
        assert act_m >= base_m, "an active scan is only as good as its crawl"
        assert act_t > base_t, "the active stage needs the longer subprocess budget"
        # -T is ZAP's startup and passive-scan wait, not a cap on the scan. The
        # subprocess timeout is the only real bound, so it must sit well above
        # the crawl budget or it kills the container before the report is written.
        assert act_t > act_m * 60 * 2, \
            "the subprocess timeout leaves no room after the crawl budget"

    def test_the_reachable_url_count_separates_a_thin_crawl_from_a_real_one(self):
        import json as _j

        def report(paths):
            return _j.dumps({"site": [{"@name": "http://h", "alerts": [
                {"pluginid": str(1000 + i), "instances": [{"uri": "http://h" + p}]}
                for i, p in enumerate(paths)]}]})
        thin = squawk.COVERAGE["zap"](report(["/", "/robots.txt", "/sitemap.xml"]))
        thick = squawk.COVERAGE["zap"](report(
            ["/rest/products/search", "/rest/user/login", "/api/Feedbacks",
             "/api/Users", "/ftp", "/rest/basket/1"]))
        assert thin.examined == 3 and thick.examined == 6
        assert thin.unit == "URLs"
        # the same endpoint probed with many values is one endpoint, not many
        many = squawk.COVERAGE["zap"](report(["/search?q=%d" % i for i in range(40)]))
        assert many.examined == 1, "query values are not coverage"

    def test_a_report_with_no_alerts_is_unknown_not_a_fabricated_zero(self):
        """The count is derived from where the alerts were seen, not published
        by ZAP, so a report with no alerts is no evidence either way. Calling
        that examined=0 would invent a gap on a target that might be clean,
        which is the rule gitleaks and grype are already held to."""
        import json as _j
        cov = squawk.stage_coverage("zap", _j.dumps({"site": []}))
        assert cov.examined is None, "an empty report fabricated a denominator"
        status, _detail, _c = squawk.engine._apply_coverage(
            "zap", _j.dumps({"site": []}), [], "ok", "0")
        assert status == "ok", "an unknown denominator does not gate the stage"

    def test_zap_is_registered_for_coverage_like_every_other_scanner(self):
        assert "zap" in squawk.COVERAGE, \
            "a probe with no denominator prints the same line for any crawl"


# Reports whose shape changed. Each must parse to nothing, or the fixture is
# not testing what it claims to.
DRIFTED_REPORTS = [
    ("trivy", '{"results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-1"}]}]}'),
    ("semgrep", '{"data":{"results":[{"check_id":"x"}]}}'),
    ("grype", '[{"vulnerability":{"id":"CVE-2"}}]'),
    ("bandit", '{"issues":[{"test_id":"B101"}]}'),
    ("zap", '{"alerts":[{"alert":"x"}]}'),
]

# Real reports from a scan that found nothing. A false alarm on any of these is
# worse than the bug, because it teaches the reader to ignore the warning.
CLEAN_REPORTS = [
    ("trivy", '{"SchemaVersion":2,"ArtifactName":"x","Results":[]}'),
    ("semgrep", '{"results":[],"errors":[],"paths":{"scanned":[]}}'),
    ("gitleaks", "[]"),
    ("grype", '{"matches":[],"source":{"type":"dir"}}'),
    ("bandit", '{"results":[],"metrics":{}}'),
    ("checkov", '[{"check_type":"terraform","results":{"failed_checks":[]}}]'),
    # A tree with nothing checkov parses: the summary IS the document.
    ("checkov", '{"passed":0,"failed":0,"skipped":0,"parsing_errors":0,'
                '"resource_count":0,"checkov_version":"3.3.26"}'),
    ("zap", '{"@version":"2.14","site":[]}'),
    ("syft", '{"artifacts":[],"descriptor":{"name":"syft"}}'),
]


class TestScannerDrift:
    """A scanner changing its output is the likeliest long-term failure here,
    and it used to be silent. Rename a key and the normalizer reads nothing,
    returns no findings, and the stage says "ok, 0 findings" — the scanner ran,
    exited 0, produced data, and we understood none of it."""

    @pytest.mark.parametrize("tool,raw", DRIFTED_REPORTS)
    def test_a_shape_we_cannot_read_is_reported(self, tool, raw):
        reason = squawk.report_unreadable(tool, raw)
        assert reason, "%s drift went undetected" % tool
        assert squawk.NORMALIZERS[tool](raw, "/base") == [], \
            "fixture should parse to nothing, or it is not testing drift"

    @pytest.mark.parametrize("tool,raw", CLEAN_REPORTS)
    def test_a_genuinely_clean_report_is_not_flagged(self, tool, raw):
        """False alarms here are worse than the bug: they teach the reader to
        ignore the warning."""
        assert squawk.report_unreadable(tool, raw) is None, \
            "%s clean report raised a false alarm" % tool

    def test_output_that_is_not_json_is_reported(self):
        assert squawk.report_unreadable("trivy", "<html>502 Bad Gateway</html>")

    def test_empty_output_is_left_to_the_other_checks(self):
        """Emptiness is judged by exit code and stderr, not here. Flagging it
        twice would double-report one condition."""
        assert squawk.report_unreadable("trivy", "") is None
        assert squawk.report_unreadable("trivy", "   ") is None

    def test_internal_stages_are_not_shape_checked(self):
        for name in ("recon", "skillaudit", "selfaudit"):
            assert squawk.report_unreadable(name, '{"anything":1}') is None

    def test_every_external_scanner_has_a_declared_shape(self):
        """A scanner missing from the table is a scanner whose drift is
        invisible, which is the state this replaced."""
        external = {n for n, sc in squawk.SCANNERS.items()
                    if not sc.internal and sc.binary}
        missing = sorted(external - set(squawk.REPORT_SHAPES))
        assert not missing, "no declared report shape for: %s" % missing


COVERAGE_CASES = [
    # tool, raw, expected examined, expected unit
    ("semgrep", '{"paths":{"scanned":["a.py","b.py"],"skipped":[]},"errors":[]}', 2, "files"),
    ("semgrep", '{"paths":{"scanned":[],"skipped":[]},"errors":[]}', 0, "files"),
    ("bandit", '{"metrics":{"a.py":{},"_totals":{"loc":3}},"errors":[]}', 1, "files"),
    ("bandit", '{"metrics":{"_totals":{"loc":0}},"errors":[]}', 0, "files"),
    ("checkov", '{"summary":{"passed":3,"failed":8,"resource_count":2}}', 2, "resources"),
    ("checkov", '{"summary":{"passed":0,"failed":0,"resource_count":0}}', 0, "resources"),
    ("trivy", '{"Results":[{"Target":"requirements.txt"}]}', 1, "scan targets"),
    ("trivy", '{"Results":[]}', 0, "scan targets"),
    ("syft", '{"artifacts":[{"name":"flask"}],"descriptor":{}}', 1, "packages"),
]


class TestCoverageExtraction:
    """The denominator, read from what each scanner already publishes. A zero
    over nothing examined is not a clean result, and this is where that is
    first measurable."""

    @pytest.mark.parametrize("tool,raw,examined,unit", COVERAGE_CASES)
    def test_extractor_reads_the_denominator(self, tool, raw, examined, unit):
        cov = squawk.stage_coverage(tool, raw)
        assert cov.examined == examined, "%s: %r" % (tool, cov)
        assert cov.unit == unit

    def test_a_tool_that_publishes_no_coverage_is_unknown_not_zero(self):
        """gitleaks and grype say nothing about coverage in JSON. Reporting
        that as examined=0 would fabricate a gap; unknown is the honest state."""
        for tool in ("gitleaks", "grype", "zap"):
            cov = squawk.stage_coverage(tool, '{"anything":1}')
            assert cov.examined is None, "%s fabricated a denominator" % tool

    def test_garbage_output_yields_unknown_not_a_crash(self):
        for tool in ("semgrep", "bandit", "checkov", "trivy", "syft"):
            for junk in ("", "not json", "[]", "null", '{"x":1}'):
                cov = squawk.stage_coverage(tool, junk)
                assert isinstance(cov, squawk.Coverage)


class TestSecurityHubSaysWhatAZeroCouldMean:
    """Every other tool's gap message names a unit that differs from its
    findings — "examined 0 packages", "examined 0 scan targets". Security Hub's
    numerator and denominator are the same thing, so the line read "0 findings,
    but examined 0 findings", which is true and says nothing."""

    def test_an_empty_response_explains_itself(self):
        cov = squawk.stage_coverage("awscli", json.dumps({"Findings": []}))
        assert cov.examined == 0, "still a gap — that part was already right"
        assert "off in this region" in cov.note, cov.note
        assert "no standards enabled" in cov.note
        assert "not be allowed to see it" in cov.note

    def test_a_populated_response_does_not_carry_the_caveat(self):
        """It explains a zero. On a response with findings it would be noise on
        every row."""
        cov = squawk.stage_coverage("awscli", json.dumps(
            {"Findings": [{"Id": "x", "Severity": {"Label": "HIGH"}}]}))
        assert cov.examined == 1
        assert "off in this region" not in cov.note


class TestEvidenceRedaction:
    """Semgrep replaces the matched source line with a placeholder when the scan
    is not authenticated. Storing that placeholder makes every finding read
    'evidence: requires login' — a redaction stand-in posing as matched code,
    identical across unrelated findings. It must be dropped, at parse and at
    display, so an old run already carrying it also renders clean."""

    def test_placeholder_is_not_evidence(self):
        assert squawk.scanners._real_evidence("requires login") == ""
        assert squawk.scanners._real_evidence("Requires Login") == ""
        assert squawk.scanners._real_evidence("requires semgrep login") == ""

    def test_real_line_survives(self):
        assert squawk.scanners._real_evidence("  os.chmod(d, 0o700)  ") == "os.chmod(d, 0o700)"

    def test_norm_semgrep_drops_the_placeholder(self):
        raw = json.dumps({"results": [{"check_id": "r", "path": "a.py",
            "start": {"line": 5}, "extra": {"severity": "ERROR",
            "message": "m", "lines": "requires login"}}]})
        assert squawk.norm_semgrep(raw, ".")[0].detail["evidence"] == ""

    def test_norm_semgrep_keeps_a_real_line(self):
        raw = json.dumps({"results": [{"check_id": "r", "path": "a.py",
            "start": {"line": 5}, "extra": {"severity": "ERROR",
            "message": "m", "lines": "os.chmod(d, 0o700)"}}]})
        f = squawk.norm_semgrep(raw, ".")[0]
        assert f.detail["evidence"] == "os.chmod(d, 0o700)"

    def test_detail_block_hides_a_stored_placeholder(self):
        """An old run whose findings.json already holds the placeholder must
        still render clean without a rescan."""
        db = squawk.web.parts._detail_block({"description": "x", "evidence": "requires login"})
        assert "requires login" not in db


class TestEvidenceCapture:
    """Every finding must carry the why its scanner provides — the offending
    code, the description, the reference. The normalizers were dropping it,
    leaving file + rule with no proof (pillar 1: show the work, never assert)."""

    def test_bandit_keeps_code_and_reference(self):
        raw = json.dumps({"results": [{"test_id": "B602", "filename": "a.py",
            "line_number": 2, "issue_severity": "HIGH",
            "issue_text": "subprocess with shell=True",
            "code": "1 import subprocess\n2 subprocess.call(x, shell=True)\n",
            "more_info": "https://bandit.example/b602",
            "issue_cwe": {"id": 78}, "issue_confidence": "HIGH"}]})
        f = squawk.norm_bandit(raw, ".")[0]
        assert "shell=True" in f.detail["evidence"]
        assert f.detail["reference"] == "https://bandit.example/b602"
        assert f.detail["cwe"] == "78"

    def test_checkov_keeps_code_block_and_guideline(self):
        raw = json.dumps({"results": {"failed_checks": [{
            "check_id": "CKV_AZURE_23", "file_path": "/main.tf",
            "resource": "azurerm_mssql_server.mssql1",
            "check_name": "Ensure Auditing is On",
            "guideline": "https://docs.example/ckv_azure_23",
            "code_block": [[1, 'resource "azurerm_mssql_server" "mssql1" {\n'],
                           [2, "  name = \"x\"\n"]]}]}})
        f = squawk.norm_checkov(raw, ".")[0]
        assert "azurerm_mssql_server" in f.detail["evidence"]
        assert f.detail["reference"] == "https://docs.example/ckv_azure_23"

    def test_semgrep_reads_the_source_line_when_redacted(self, tmp_path):
        src = tmp_path / "a.py"
        src.write_text("import os\nos.system(cmd)\nprint(1)\n")
        raw = json.dumps({"results": [{"check_id": "r", "path": "a.py",
            "start": {"line": 2}, "extra": {"severity": "ERROR",
            "message": "m", "lines": "requires login"}}]})
        f = squawk.norm_semgrep(raw, str(tmp_path))[0]
        assert f.detail["evidence"] == "os.system(cmd)"

    def test_source_line_is_best_effort_on_bad_input(self, tmp_path):
        assert squawk.scanners._source_line(str(tmp_path), "nope.py", 5) == ""
        assert squawk.scanners._source_line(str(tmp_path), "a.py", "notanint") == ""
        (tmp_path / "a.py").write_text("one\ntwo\n")
        assert squawk.scanners._source_line(str(tmp_path), "a.py", 99) == ""
        assert squawk.scanners._source_line(str(tmp_path), "a.py", 2) == "two"

    def test_selfaudit_what_is_shown_as_description(self):
        raw = json.dumps({"counts": {"ok": 0, "gap": 1, "unknown": 0}, "checks": [
            {"check": "run-perms", "area": "privilege", "status": "gap",
             "severity": "high", "title": "Run dirs are group-readable",
             "detail": "5 run directories are readable by other local users",
             "fix": "chmod 700"}]})
        f = squawk.norm_selfaudit(raw, ".")[0]
        db = squawk.web.parts._detail_block(f.detail)
        assert "readable by other local users" in db
        assert "chmod 700" in db


class TestZapReportsItsOwnCrawl:
    """ZAP's scan scripts print `Total of N URLs` when the crawl ends — the
    one crawl denominator the tool publishes — and the engine discarded it
    with the rest of stdout, then guessed coverage from where the alerts had
    been seen. On a clean crawl that guess is unknown, so a scan that reached
    three URLs and found nothing read the same as one that reached three
    hundred."""

    def _report(self, uris):
        return json.dumps({"site": [{"@name": "http://127.0.0.1:3000", "alerts": [
            {"name": "x", "instances": [{"uri": u} for u in uris]}]}]}) if uris else \
            json.dumps({"site": [{"@name": "http://127.0.0.1:3000", "alerts": []}]})

    def test_the_crawl_count_on_stdout_is_the_denominator(self):
        clean = self._report([])
        assert squawk.scanners._cov_zap(clean).examined is None, "no alerts, no stdout: unknown"
        cov = squawk.scanners._cov_zap(clean, "…\nTotal of 42 URLs\nPASS: x\n")
        assert cov.examined == 42 and cov.unit == "URLs" and "no alerts" in cov.note
        thin = squawk.scanners._cov_zap(clean, "Total of 0 URLs\n")
        assert thin.examined == 0 and "reached nothing" in thin.note, \
            "a crawl that reached nothing is examined 0, and I15 makes that a gap"
        floor = squawk.scanners._cov_zap(self._report(["/a", "/b?x=1", "/b?x=2"]))
        assert floor.examined == 2 and "floor" in floor.note
        both = squawk.scanners._cov_zap(self._report(["/a"]), "Total of 7 URLs")
        assert both.examined == 7, "the tool's own count wins over the floor"
        assert squawk.stage_coverage("zap", clean, "Total of 5 URLs").examined == 5

    def test_a_writes_report_stage_keeps_its_stdout_beside_the_report(self, tmp_path,
                                                                        monkeypatch):
        """Through the engine: a fake writes_report stage whose command prints
        the crawl line and writes a report. The stdout lands in raw/, is
        hashed into the digest, and reaches the coverage extractor. The
        engine's own binary check is satisfied by the fake, so this runs on a
        machine with no docker — the 3.9 container, say."""
        run_dir = str(tmp_path / "run")
        os.makedirs(os.path.join(run_dir, "raw"))
        script = str(tmp_path / "fakezap.sh")
        with open(script, "w") as fh:
            fh.write("#!/bin/sh\necho 'Total of 9 URLs'\n"
                     "printf '%s' '{\"site\": [{\"@name\": \"h\", \"alerts\": []}]}' > \"$1\"\n")
        os.chmod(script, 0o700)
        _patch_all(monkeypatch, "tool_path", lambda name: script)
        spec = squawk.StageSpec("zap", "baseline",
                                lambda ctx: ([script, ctx.raw_path], 30), writes_report=True)
        ctx = squawk.RunContext("http://127.0.0.1:3000", "url", run_dir, str(tmp_path))
        raw = os.path.join(run_dir, "raw", "zap-baseline.json")
        res = squawk.engine._run_one_stage(spec, ctx, raw, str(tmp_path), run_dir)
        assert res.status == "ok" and res.coverage.examined == 9, (res.status, res.detail)
        assert "across 9 URLs" in res.detail
        kept = open(os.path.join(run_dir, "raw", "zap-baseline.log")).read()
        assert "Total of 9 URLs" in kept
class TestZeroSkillsScannedIsNotACleanAudit:
    """Found by running the service, which nobody had.

    `skillaudit` publishes `scanned` and nothing read it. A run over a
    directory holding no SKILL.md reported `ok` with 0 findings and the page
    printed "No squawk. Nothing critical, nothing under attack." That is a zero
    over an empty denominator (I15) on a service that had never been run
    against a real directory.

    `selfaudit` had no extractor either. Its zero is not vacuous -- it found
    three things -- but it published 17 checks and two that could not tell, and
    the run said "tool publishes no coverage"."""

    def test_no_skills_found_is_a_gap_not_a_clean_audit(self):
        cov = squawk.scanners.stage_coverage(
            "skillaudit", json.dumps({"scanned": 0, "findings": []}))
        assert cov.examined == 0 and cov.unit == "skills"
        assert "nothing was audited" in cov.note
        status, detail, _c = squawk.engine._apply_coverage(
            "skillaudit", json.dumps({"scanned": 0, "findings": []}), [], "ok",
            "0 findings")
        assert status == "gap", "a clean audit of nothing"
        assert "examined 0 skills" in detail

    def test_a_directory_with_skills_is_a_real_answer(self):
        status, _d, cov = squawk.engine._apply_coverage(
            "skillaudit", json.dumps({"scanned": 4, "findings": []}), [], "ok",
            "0 findings")
        assert status == "ok" and cov.examined == 4

    def test_a_reading_it_cannot_parse_is_not_zero(self):
        """I14. A payload without `scanned` is a tool that published no
        coverage, which is different from one that scanned nothing."""
        for junk in ("{}", "not json", '{"scanned": "four"}', "[]"):
            cov = squawk.scanners.stage_coverage("skillaudit", junk)
            assert cov.examined is None, junk

    def test_the_instrument_check_says_how_many_checks_ran(self):
        raw = json.dumps({"counts": {"ok": 14, "gap": 1, "unknown": 2},
                          "checks": [{"id": "c%d" % i} for i in range(17)]})
        cov = squawk.scanners.stage_coverage("selfaudit", raw)
        assert cov.examined == 17 and cov.unit == "checks"
        assert cov.errors == 2, "a check that could not tell is not a pass"
        assert "could not tell" in cov.note

    def test_an_instrument_check_with_no_checks_publishes_nothing(self):
        assert squawk.scanners.stage_coverage(
            "selfaudit", json.dumps({"counts": {}, "checks": []})).examined \
            is None

    def test_both_are_registered(self):
        """A stage with no extractor reports `tool publishes no coverage`,
        which reads as "there is no denominator to have" rather than "nobody
        wrote one"."""
        for tool in ("skillaudit", "selfaudit"):
            assert tool in squawk.COVERAGE, tool


class TestTheReviewFindings:
    """Five defects found by an independent review on 2026-09-18, all of the
    same family: the tool held itself to a rule everywhere except in one
    place, and the exception was the place a reader was most likely to look.
    """

    # --- a finding whose subject is a credential ---------------------------

    def test_bandit_does_not_keep_the_password_it_found(self):
        """`norm_gitleaks` has never kept a matched secret. bandit B105 finds
        the same secret and kept it, so the discipline held for the scanner
        whose name says "secret" and not for the one that reads source."""
        raw = json.dumps({"results": [{
            "test_id": "B105", "filename": "app.py", "line_number": 3,
            "issue_severity": "LOW", "issue_confidence": "MEDIUM",
            "issue_text": "Possible hardcoded password: 'hunter2'",
            "code": "3 PASSWORD = 'hunter2'\n"}]})
        f = squawk.scanners.norm_bandit(raw, "/t")[0]
        assert "hunter2" not in f.detail["evidence"], f.detail["evidence"]
        assert f.detail["evidence"] == squawk.scanners.EVIDENCE_WITHHELD
        assert f.path == "app.py" and f.detail["line"] == 3, \
            "the finding must still say where to look"

    def test_the_password_is_not_in_the_finding_title_either(self):
        """Withholding the evidence was not enough. bandit's B105 message is
        "Possible hardcoded password: '<the password>'", so the title carried
        the secret after its evidence had stopped. Found by planting a password,
        scanning it and grepping the run's own findings.json for the string."""
        raw = json.dumps({"results": [{
            "test_id": "B105", "filename": "app.py", "line_number": 1,
            "issue_severity": "LOW",
            "issue_text": "Possible hardcoded password: 'hunter2'",
            "code": "1 PASSWORD = 'hunter2'\n"}]})
        f = squawk.scanners.norm_bandit(raw, "/t")[0]
        whole = json.dumps([f.title, f.detail])
        assert "hunter2" not in whole, whole
        assert "hardcoded password" in f.title, "the finding still says what it is"

    @pytest.mark.parametrize("value", [
        "plain", "ends-in-a-slash\\", "line one\nline two", "it's mine",
        "x' \"half", "'", "a\\'b", 'say "it"'])
    def test_no_part_of_a_quoted_secret_is_left_in_the_title(self, value):
        """bandit prints the value as it stands, with nothing escaped. The
        words after an inner quote, and the whole of a value over two lines,
        used to stay in the title."""
        assert squawk.scanners.message_for(
            "Possible hardcoded password: '%s'" % value, "B105") == \
            "Possible hardcoded password: '\u2026'"

    def test_a_scanned_file_cannot_hang_the_scan_with_backslashes(self):
        """One half-quoted value of 28 backslash pairs took 41 seconds, and two
        more pairs took four times that. Timed in a child so that a slow pattern
        fails the test and does not hang the suite."""
        code = ("from squawk.scanners import message_for\n"
                "message_for('password: \"' + chr(92) * 2 * 5000 + 'a', 'B105')\n"
                "message_for('password: \"' + (chr(92) + 'a') * 5000, 'B105')\n")
        subprocess.run([sys.executable, "-c", code], check=True, timeout=20,
                       cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

    def test_an_ordinary_message_keeps_its_quoted_text(self):
        """The false-positive half: a quote in a message that is not about a
        credential is part of the explanation."""
        assert squawk.scanners.message_for(
            "subprocess call with shell=True, 'rm -rf' seen", "B602") == \
            "subprocess call with shell=True, 'rm -rf' seen"

    def test_bandit_keeps_the_code_for_a_rule_that_is_not_about_a_secret(self):
        """The false-positive half. A rule that withholds everything teaches a
        reader that the evidence field is never worth opening."""
        raw = json.dumps({"results": [{
            "test_id": "B602", "filename": "app.py", "line_number": 9,
            "issue_severity": "HIGH", "issue_text": "subprocess with shell=True",
            "code": "9 subprocess.run(cmd, shell=True)\n"}]})
        f = squawk.scanners.norm_bandit(raw, "/t")[0]
        assert "shell=True" in f.detail["evidence"]

    def test_semgrep_does_not_undo_its_own_redaction_for_a_credential(self, tmp_path):
        """`_source_line` exists to recover the line semgrep redacts. For a
        credential rule that recovery is the leak, so it must not run -- and
        the file must not be read at all."""
        src = tmp_path / "app.py"
        src.write_text("x = 1\nAPI_KEY = 'sk-live-abcdef'\n", encoding="utf-8")
        raw = json.dumps({"results": [{
            "check_id": "python.lang.security.audit.hardcoded-password",
            "path": str(src), "start": {"line": 2},
            "extra": {"severity": "ERROR", "message": "Hardcoded password",
                      "lines": "requires login"}}]})
        f = squawk.scanners.norm_semgrep(raw, str(tmp_path))[0]
        assert "sk-live-abcdef" not in f.detail["evidence"]
        assert f.detail["evidence"] == squawk.scanners.EVIDENCE_WITHHELD

    def test_semgrep_still_recovers_the_line_for_an_ordinary_rule(self, tmp_path):
        src = tmp_path / "app.py"
        src.write_text("x = 1\neval(user_input)\n", encoding="utf-8")
        raw = json.dumps({"results": [{
            "check_id": "python.lang.security.audit.eval-detected",
            "path": str(src), "start": {"line": 2},
            "extra": {"severity": "ERROR", "message": "eval is dangerous",
                      "lines": "requires login"}}]})
        f = squawk.scanners.norm_semgrep(raw, str(tmp_path))[0]
        assert "eval(user_input)" in f.detail["evidence"]

    def test_the_withheld_sentence_is_not_an_empty_string(self):
        """An absent evidence field and a withheld one read identically, which
        is I1 turned on the tool's own output."""
        assert squawk.scanners.EVIDENCE_WITHHELD.strip()
        assert "credential" in squawk.scanners.EVIDENCE_WITHHELD

    @pytest.mark.parametrize("rule,message", [
        ("B105", "Possible hardcoded password"),
        ("B106", "hardcoded password as a function argument"),
        ("CKV_SECRET_6", "Base64 High Entropy String"),
        ("python.lang.security.audit.hardcoded-password", "x"),
        ("", "AWS Access Key ID found"),
        ("", "Authorization header disclosed"),
    ])
    def test_every_credential_shape_is_recognised(self, rule, message):
        assert squawk.scanners.is_credential_rule(rule, message)

    @pytest.mark.parametrize("rule,message", [
        ("B602", "subprocess call with shell=True"),
        ("CKV_AWS_20", "S3 bucket allows public read"),
        ("python.lang.security.audit.eval-detected", "eval is dangerous"),
    ])
    def test_an_ordinary_rule_keeps_its_evidence(self, rule, message):
        assert not squawk.scanners.is_credential_rule(rule, message)

    # --- the target the operator asked for ---------------------------------

    def test_an_explicit_repo_is_scanned_and_not_its_parent(self, tmp_path):
        """`--repo <subdir>` in a monorepo scanned the whole monorepo -- every
        sibling project in the checkout -- and said nothing about it. Not a cap
        that went unannounced; a scope nobody asked for."""
        (tmp_path / ".git").mkdir()
        sub = tmp_path / "projects" / "one"
        sub.mkdir(parents=True)
        assert squawk.resolve_repo(str(sub)) == str(sub)
        assert squawk.resolve_repo(str(sub)) != str(tmp_path)

    def test_with_no_target_the_enclosing_repository_is_still_the_default(
            self, tmp_path, monkeypatch):
        (tmp_path / ".git").mkdir()
        sub = tmp_path / "a" / "b"
        sub.mkdir(parents=True)
        monkeypatch.chdir(str(sub))
        assert squawk.resolve_repo(None) == str(tmp_path)

    # --- what a transcript carries -----------------------------------------

    def test_the_cli_short_target_masks_the_account(self):
        """Its web sibling `_short_target` has always masked; this one did not,
        so `--verify` and `--prune` printed every run's account in full."""
        out = squawk.cli._short("111111111111")
        assert "111111111111" not in out, out
        assert out == squawk.mask_account("111111111111")[:28]

    # --- the two pages that render a run -----------------------------------

    def test_the_coverage_panel_redacts_a_ledger_detail(self):
        """The CLI redacts this same string; the page rendered it raw, so a
        detail built from a role ARN reached the browser with the account in
        it. Two renderers of one string, one of them masked."""
        man = {"ledger": [{"tool": "cloudiam", "status": "gap",
                           "detail": "AccessDenied for "
                                     "arn:aws:iam::111111111111:role/deploy"}]}
        page = squawk.web.coverage_panel(man)
        assert "111111111111" not in page, page[:400]

    def test_the_dashboard_masks_what_it_renders(self, tmp_path):
        """The one artifact whose own docstring invites you to archive it or
        attach it somewhere, and the only rendered surface with no masking at
        all."""
        dash = self._dashboard()
        run = tmp_path / "20260101T000000Z"
        run.mkdir()
        (run / "manifest.json").write_text(json.dumps({
            "run_id": "20260101T000000Z", "service": "cloudiam",
            "service_label": "Cloud (AWS)", "scope": "aws",
            "target": "111111111111", "not_covered": "",
            "counts": {"total": 0, "excluded": 0},
            "ledger": [{"tool": "cloudiam", "mode": "read", "status": "gap",
                        "detail": "AccessDenied for "
                                  "arn:aws:iam::111111111111:role/deploy"}],
        }), encoding="utf-8")
        (run / "findings.json").write_text("[]", encoding="utf-8")
        (run / "identities.json").write_text("{}", encoding="utf-8")
        html = dash.render(squawk, str(run))
        assert "111111111111" not in html, "the dashboard rendered the account"

    def test_the_dashboard_writes_outside_the_sealed_run(self, tmp_path):
        """A run is sealed and its digest covers every file in it, so a
        dashboard written inside made the tool's own `--verify` report
        `extra - dashboard.html` on every run anybody had rendered."""
        dash = self._dashboard()
        src = inspect.getsource(dash.main)
        assert 'os.path.join(run_dir, "dashboard.html")' not in src
        assert "dashboard-%s.html" in src

    @staticmethod
    def _dashboard():
        path = os.path.join(os.path.dirname(ENTRY), "squawk-dashboard.py")
        spec = importlib.util.spec_from_file_location("squawk_dashboard", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
