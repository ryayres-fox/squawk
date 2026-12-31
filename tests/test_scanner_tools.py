"""One scanner each: nuclei, hadolint, trufflehog, dockle, osv-scanner, zizmor,
schemathesis, semgrep and the rest.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import time
import types

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from typing import ClassVar

import squawk

from support import (
    _f,
    _get,
    _patch_all,
    _serve,
    _write_run,
)


class TestCheckovRealShape:
    """Regression: checkov emits a LIST of blocks on a multi-framework repo, and
    both the normalizer and the coverage extractor assumed a single dict. On
    TerraGoat that meant 477 real findings reported as 0, with coverage unknown
    so the empty-denominator gate could not even fire. Found by dogfooding, not
    by a fixture — which is the lesson."""

    LIST_FORM = json.dumps([
        {"check_type": "terraform",
         "summary": {"passed": 200, "failed": 2, "resource_count": 133},
         "results": {"failed_checks": [
             {"check_id": "CKV_AWS_1", "file_path": "/terraform/s3.tf",
              "resource": "aws_s3_bucket.b", "check_name": "Ensure encryption"},
             {"check_id": "CKV_AWS_2", "file_path": "/terraform/sg.tf",
              "resource": "aws_security_group.w", "check_name": "No open ingress"}]}},
        {"check_type": "secrets",
         "summary": {"passed": 0, "failed": 1, "resource_count": 5},
         "results": {"failed_checks": [
             {"check_id": "CKV_SECRET_6", "file_path": "/app.py",
              "resource": "app.py", "check_name": "Hardcoded secret"}]}},
    ])

    def test_list_form_findings_are_parsed(self):
        out = squawk.norm_checkov(self.LIST_FORM, "/repo")
        assert len(out) == 3, "list-form checkov output must not read as zero"

    def test_list_form_coverage_sums_across_blocks(self):
        cov = squawk.stage_coverage("checkov", self.LIST_FORM)
        assert cov.examined == 138, "coverage must sum resource_count across blocks"

    def test_single_dict_form_still_works(self):
        single = json.dumps({"summary": {"resource_count": 4},
                             "results": {"failed_checks": [
                                 {"check_id": "CKV_X", "file_path": "/a.tf",
                                  "resource": "r", "check_name": "c"}]}})
        assert len(squawk.norm_checkov(single, "/repo")) == 1
        assert squawk.stage_coverage("checkov", single).examined == 4

    def test_checkov_paths_are_repo_relative_not_traversal(self):
        """checkov's '/terraform/x.tf' is relative to the scan root, not
        filesystem-absolute. Left alone it became '../../../terraform/x.tf',
        whose depth depends on the evidence-root location — so the same finding
        got a different identity on a different machine, breaking I5."""
        out = squawk.norm_checkov(self.LIST_FORM, "/repo")
        for f in out:
            assert "../" not in f.identity, "identity carries path traversal: %s" % f.identity
            assert not f.path.startswith("/"), "path is not repo-relative: %s" % f.path


class TestNuclei:
    """Plan 05, item 6: nuclei as its own url service. Measured against OWASP
    Juice Shop, a deliberately vulnerable public test app: one template matched
    its exposed /metrics, and the run's last
    `-sj` stats line carried templates 4996, requests 12092, errors 48."""

    # The shape nuclei 3.11.1 wrote, with the scanning machine's paths and the
    # curl command reduced to placeholders.
    LINE = json.dumps({
        "template": "http/exposures/configs/prometheus-metrics.yaml",
        "template-url": "https://cloud.projectdiscovery.io/public/prometheus-metrics",
        "template-id": "prometheus-metrics",
        "template-path": "/home/someone/.local/nuclei-templates/http/exposures/x.yaml",
        "info": {"name": "Prometheus Metrics - Detect", "author": ["x"],
                 "tags": ["exposure", "prometheus", "config", "vuln"],
                 "reference": ["https://github.com/prometheus/prometheus"],
                 "severity": "medium",
                 "classification": {"cve-id": None, "cwe-id": ["cwe-200"],
                                    "cvss-score": 5.3}},
        "type": "http", "host": "10.0.0.5", "port": "3000", "scheme": "http",
        "url": "http://10.0.0.5:3000", "matched-at": "http://10.0.0.5:3000/metrics",
        "ip": "10.0.0.5", "timestamp": "2026-11-20T10:50:42-06:00",
        "curl-command": "curl -X 'GET' ...", "matcher-status": True})
    STATS = ('{"duration":"0:00:05","errors":"2","matched":"0","requests":"503",'
             '"templates":"4996","total":"12084"}\n'
             "[INF] Scan completed in 3m. 1 matches found.\n"
             '{"duration":"0:03:10","errors":"48","hosts":"1","matched":"1",'
             '"percent":"100","requests":"12092","rps":"63","templates":"4996",'
             '"total":"12084"}\n')

    def test_a_match_becomes_a_finding_keyed_by_template_and_path(self):
        (f,) = squawk.scanners.norm_nuclei(self.LINE, "")
        assert f.scanner == "nuclei" and f.identity == "prometheus-metrics:/metrics"
        assert f.severity == "medium" and f.path == "/metrics"
        assert f.detail["cwe"] == ["CWE-200"] and f.detail["template"] == "prometheus-metrics"
        detail = json.dumps(f.detail)
        assert "template-path" not in detail and "/home/" not in detail, \
            "a path on the scanning machine reached the finding"
        assert squawk.cwes_of(f._asdict(), "/nonexistent") == (["CWE-200"], "scanner")

    def test_the_host_is_not_the_identity(self):
        moved = self.LINE.replace("10.0.0.5", "192.168.1.50")
        assert squawk.scanners.norm_nuclei(moved, "")[0].identity == \
            squawk.scanners.norm_nuclei(self.LINE, "")[0].identity

    def test_a_cve_template_is_read_as_its_cve(self):
        line = json.loads(self.LINE)
        line["template-id"] = "CVE-2021-44228"
        line["info"]["classification"]["cve-id"] = ["cve-2021-44228"]
        (f,) = squawk.scanners.norm_nuclei(json.dumps(line), "")
        assert squawk.cve_of(f._asdict()) == "CVE-2021-44228"
        assert f.detail["cve"] == ["CVE-2021-44228"]

    def test_junk_and_blank_lines_are_skipped(self):
        raw = "\n[INF] banner\n{not json\n" + self.LINE + "\n{\"no\": \"template\"}\n"
        assert len(squawk.scanners.norm_nuclei(raw, "")) == 1
        assert squawk.scanners.norm_nuclei("", "") == []

    def test_the_last_stats_line_is_the_denominator(self):
        cov = squawk.scanners._cov_nuclei("", "", self.STATS)
        assert cov.examined == 4996 and cov.unit == "templates"
        assert "12092 request(s) of 12084 planned, 48 error(s), 1 match(es)" in cov.note

    def test_no_stats_line_is_unknown_not_zero(self):
        assert squawk.scanners._cov_nuclei("", "", "[INF] started\n").examined is None

    @pytest.mark.parametrize("stage", ["nuclei", "nuclei-network"])
    def test_the_command_runs_only_the_safe_tags_and_never_calls_out(self, tmp_path, stage):
        ctx = types.SimpleNamespace(target="http://10.0.0.5:3000",
                                    raw_path=str(tmp_path / "nuclei.jsonl"))
        cmd, timeout = squawk.STAGES[stage].build(ctx)
        def after(flag):
            return cmd[cmd.index(flag) + 1]
        assert cmd[0] == "nuclei" and after("-u") == "http://10.0.0.5:3000"
        assert after("-tags") == "cve,misconfig,exposure"
        assert after("-etags") == "dos,fuzz,intrusive"
        assert after("-severity") == "medium,high,critical"
        for flag in ("-ni", "-duc", "-or", "-stats", "-sj", "-jsonl"):
            assert flag in cmd, flag
        for never in ("-code", "-headless", "-dast", "-iserver", "-interactsh-url",
                      "-cloud-upload", "-dashboard"):
            assert never not in cmd, never
        assert after("-o") == ctx.raw_path and timeout > 0

    def test_cloud_upload_variables_are_set_aside(self, monkeypatch):
        monkeypatch.setenv("PDCP_API_KEY", "x")
        monkeypatch.setenv("ENABLE_CLOUD_UPLOAD", "true")
        assert squawk.env_set_aside(["nuclei", "-u", "x"]) == ["ENABLE_CLOUD_UPLOAD",
                                                               "PDCP_API_KEY"]

    def test_its_own_config_is_named_when_it_narrows_the_run(self, tmp_path, monkeypatch):
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
        home = str(tmp_path)
        assert squawk.nuclei_config_narrowing(home) == []
        cdir = tmp_path / ".config" / "nuclei"
        cdir.mkdir(parents=True)
        (cdir / "config.yaml").write_text("# exclude-templates:\n#  - x\nverbose: true\n")
        assert squawk.nuclei_config_narrowing(home) == [], "comments and other keys narrow nothing"
        (cdir / "config.yaml").write_text("exclude-templates:\n  - http/cves/\n")
        assert squawk.nuclei_config_narrowing(home) == ["config.yaml sets exclude-templates"]
        (cdir / ".nuclei-ignore").write_text(
            "tags:\n  - \"dos\"\n  - \"fuzz\"\nfiles:\n  - http/cves/2019/CVE-2019-14696.yaml\n"
            "  - dns/soa-detect.yaml\n")
        notes = squawk.nuclei_config_narrowing(home)
        assert (".nuclei-ignore excludes 2 tag(s) (dos, fuzz) and 2 template file(s), "
                "1 of them a CVE template") in notes

    def test_the_doctor_reads_a_clean_version(self, monkeypatch):
        class Done:
            stdout = ""
            stderr = "[\x1b[34mINF\x1b[0m] Nuclei Engine Version: v3.11.1\n"
        monkeypatch.setattr(squawk.core, "tool_path", lambda b: "/usr/bin/" + b)
        monkeypatch.setattr(squawk.proc.subprocess, "run", lambda *a, **k: Done())
        assert squawk.tool_version(squawk.SCANNERS["nuclei"]) == "Nuclei Engine Version: v3.11.1"

    # `syft version` and `grype version` as they print, captured from the tools
    # 2026-12-17 (syft 1.58.0, grype 0.124.0): a label row comes first.
    ANCHORE: ClassVar[dict] = {
        "syft": ("Application:   syft\nVersion:       1.58.0\n"
                 "BuildDate:     2026-12-16T19:32:41Z\nGitCommit:     0849d9ac\n", "syft 1.58.0"),
        "grype": ("Application:         grype\nVersion:             0.124.0\n"
                  "BuildDate:           2026-12-17T13:49:00Z\n", "grype 0.124.0"),
    }

    @pytest.mark.parametrize("tool", ["syft", "grype"])
    def test_the_doctor_reads_the_anchore_tools_version_row(self, tool, monkeypatch):
        """Doctor and the update's inventory used to show syft's and grype's
        version as "Application: syft", the label row that comes first. The
        version is the `Version:` row."""
        text, want = self.ANCHORE[tool]

        class Done:
            stdout = text
            stderr = ""
        monkeypatch.setattr(squawk.core, "tool_path", lambda b: "/usr/bin/" + b)
        monkeypatch.setattr(squawk.proc.subprocess, "run", lambda *a, **k: Done())
        assert squawk.tool_version(squawk.SCANNERS[tool]) == want

    @pytest.mark.parametrize("tool", ["syft", "grype"])
    def test_the_installed_anchore_tool_agrees(self, tool):
        """The oracle: where the tool is installed, its own output read by
        `tool_version` gives the number on its `Version:` row."""
        import shutil as _sh
        import subprocess
        path = _sh.which(tool)
        if not path:
            pytest.skip("%s is not installed here; the captured output above still runs" % tool)
        own = subprocess.run([path, "version"], capture_output=True, text=True, timeout=30).stdout
        row = re.search(r"^Version:\s*(\S+)", own, re.M)
        assert row, "%s version printed no Version: row: %r" % (tool, own[:200])
        assert squawk.tool_version(squawk.SCANNERS[tool]) == "%s %s" % (tool, row.group(1))

    def test_a_list_of_cwes_reads_as_text_in_the_finding_detail(self):
        """Seen rendering a Juice Shop run: the chip read "CWE ['CWE-200']", the
        Python list, because ZAP's cwe is a string and nuclei's is a list."""
        (f,) = squawk.scanners.norm_nuclei(self.LINE, "")
        html = squawk.web.parts._detail_block(dict(f.detail, cwe=["CWE-200", "CWE-79"]))
        assert "CWE CWE-200, CWE-79" in html and "[&#x27;" not in html and "['" not in html

    def _cfg(self, tmp_path, text, ignore=None):
        cdir = tmp_path / ".config" / "nuclei"
        cdir.mkdir(parents=True, exist_ok=True)
        (cdir / "config.yaml").write_text(text)
        if ignore is not None:
            (cdir / ".nuclei-ignore").write_text(ignore)
        return str(tmp_path)

    def test_a_config_that_widens_the_run_is_refused(self, tmp_path, monkeypatch):
        """Found in review: leaving -code off the command line does not stop a
        config.yaml that says `code: true`. Squawk refuses rather than guessing
        which of the two nuclei obeys."""
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
        home = self._cfg(tmp_path, "code: true\ndashboard: true\nverbose: true\n")
        reason = squawk.nuclei_config_refusal(home)
        assert "code" in reason and "dashboard" in reason and "verbose" not in reason
        assert squawk.nuclei_config_refusal(self._cfg(tmp_path, "code: false\n")) == ""
        assert squawk.TOOL_PREFLIGHT["nuclei"] is squawk.core.nuclei_config_refusal

    @pytest.mark.parametrize("stage", ["nuclei", "nuclei-network"])
    def test_the_command_switches_the_widening_options_off_explicitly(self, tmp_path, stage):
        ctx = types.SimpleNamespace(target="http://t", raw_path=str(tmp_path / "n.jsonl"))
        cmd, _t = squawk.STAGES[stage].build(ctx)
        for flag in ("-code=false", "-esc=false", "-headless=false", "-dast=false",
                     "-dashboard=false"):
            assert flag in cmd, flag

    def test_xdg_config_home_moves_where_its_config_is_read(self, tmp_path, monkeypatch):
        """nuclei 3.11.1 reads $XDG_CONFIG_HOME/nuclei when it is set (measured)."""
        xdg = tmp_path / "xdg" / "nuclei"
        xdg.mkdir(parents=True)
        (xdg / "config.yaml").write_text("exclude-templates:\n  - http/cves/\n")
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
        assert squawk.nuclei_config_narrowing(str(tmp_path / "home")) == [
            "config.yaml sets exclude-templates"]

    def test_a_repeated_key_is_named_once_and_filter_options_count(self, tmp_path, monkeypatch):
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
        home = self._cfg(tmp_path, "tags:\n  - a\ntags:\n  - b\ntemplate-condition:\n  - x\n")
        assert squawk.nuclei_config_narrowing(home) == [
            "config.yaml sets tags", "config.yaml sets template-condition"]

    def test_a_single_cwe_given_as_a_string_is_not_split_into_letters(self):
        line = json.loads(self.LINE)
        line["info"]["classification"]["cwe-id"] = "cwe-200"
        line["info"]["classification"]["cve-id"] = "cve-2021-44228"
        line["info"]["tags"] = ""
        (f,) = squawk.scanners.norm_nuclei(json.dumps(line), "")
        assert f.detail["cwe"] == ["CWE-200"] and f.detail["cve"] == ["CVE-2021-44228"]
        assert f.detail["tags"] == []

    def test_extracted_values_are_kept_out_of_the_finding_and_the_report(self):
        """An exposure template can extract a secret (an .env value, a key).
        It must not reach the evidence locker or a page."""
        line = json.loads(self.LINE)
        line["extracted-results"] = ["AWS_SECRET_ACCESS_KEY=abc123secretvalue"]
        (f,) = squawk.scanners.norm_nuclei(json.dumps(line), "")
        assert "abc123secretvalue" not in json.dumps(f.detail)
        assert f.detail.get("extracted_count") == 1
        scrubbed = squawk.scanners.SCRUBBERS["nuclei"](json.dumps(line) + "\nnot json\n")
        assert "abc123secretvalue" not in scrubbed
        rows = [json.loads(x) for x in scrubbed.splitlines()]
        assert rows[0]["extracted-results"] == ["<1 value, withheld by squawk>"]
        assert rows[1].get("SquawkUnreadableLine") == 2

    def test_its_report_shape_is_checked(self):
        assert "nuclei" in squawk.scanners.REPORT_SHAPES
        assert squawk.scanners.report_unreadable("nuclei", "plain text output\n")
        assert squawk.scanners.report_unreadable("nuclei", self.LINE + "\n") is None
        assert squawk.scanners.report_unreadable("nuclei", "") is None, "no matches is clean"

    def test_a_note_retest_names_cveprobe(self):
        hint = squawk.report.retest_for({"scanner": "nuclei", "path": "/metrics",
                                         "identity": "prometheus-metrics:/metrics",
                                         "detail": {"rule": "prometheus-metrics"}})
        assert "squawk run cveprobe --target <url>" in hint and "prometheus-metrics" in hint

    def test_the_finding_says_where_how_serious_and_how_to_reproduce(self):
        """A reader acting on the finding needs the exact URL (the identity
        leaves the host out on purpose; the detail must not), the score the
        template gives, and the request that proved it. nuclei supplies all
        three; the first version kept none of them."""
        line = json.loads(self.LINE)
        line["curl-command"] = "curl -X 'GET' -H 'Accept: */*' 'http://10.0.0.5:3000/metrics'"
        line["info"]["classification"]["cvss-metrics"] = \
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
        (f,) = squawk.scanners.norm_nuclei(json.dumps(line), "")
        d = f.detail
        assert d["url"] == "http://10.0.0.5:3000/metrics"
        assert d["evidence"] == ("template prometheus-metrics matched "
                                 "http://10.0.0.5:3000/metrics")
        assert d["cvss"] == "5.3" and d["cvss_vector"].startswith("CVSS:3.1/AV:N")
        assert d["reproduce"].startswith("curl -X 'GET'") and "other" not in d
        assert "https://cloud.projectdiscovery.io/public/prometheus-metrics" in d["reference"]
        html = squawk.web.parts._detail_block(d)
        assert "http://10.0.0.5:3000/metrics" in html and "CVSS 5.3" in html
        assert "curl -X" in html

    def test_the_engineer_report_carries_what_an_engineer_needs_to_verify(self):
        """The report entry had severity, path, evidence and description: no
        reference, no CWE or score, and no way to reproduce, so an engineer
        handed the report could not check the finding without Squawk."""
        line = json.loads(self.LINE)
        line["curl-command"] = "curl -X 'GET' 'http://10.0.0.5:3000/metrics'"
        (f,) = squawk.scanners.norm_nuclei(json.dumps(line), "")
        md = squawk.report._finding_block(f._asdict(), 1)
        assert "| CWE | CWE-200 |" in md and "| CVSS | 5.3 |" in md
        assert "**How to reproduce**" in md and "curl -X 'GET'" in md
        assert "**References**" in md and "github.com/prometheus/prometheus" in md
        plain = squawk.report._finding_block({"scanner": "bandit", "identity": "B602:x.py:1",
                                              "severity": "high", "title": "shell",
                                              "path": "x.py", "detail": {"description": "d"}}, 2)
        assert "| CWE |" not in plain and "How to reproduce" not in plain \
            and "References" not in plain, "a finding without them gains no empty rows"

    def test_a_rescan_does_not_count_the_same_finding_twice_in_the_report(self, tmp_path):
        """Two runs of one target in a session, the same template matching both
        times: the engineer report said "Findings 2" and "medium 2" and listed
        it twice. It is one finding, seen twice; the newest copy is listed."""
        root = str(tmp_path)
        (old,) = squawk.scanners.norm_nuclei(self.LINE, "")
        line = json.loads(self.LINE)
        line["curl-command"] = "curl 'http://10.0.0.5:3000/metrics'"
        (new,) = squawk.scanners.norm_nuclei(json.dumps(line), "")
        for rid, f in (("20261120T100000Z-url", old), ("20261120T110000Z-url", new)):
            d = os.path.join(root, rid)
            os.makedirs(d)
            man = {"run_id": rid, "service": "cveprobe", "scope": "url", "session": "s",
                   "target": "http://10.0.0.5:3000", "service_label": "Known-vulnerability probe",
                   "not_covered": "", "counts": {"total": 1}, "ledger": []}
            for name, obj in (("manifest.json", man), ("findings.json", [f._asdict()]),
                              ("identities.json", {}), ("digest.json", {})):
                with open(os.path.join(d, name), "w") as fh:
                    json.dump(obj, fh)
        md, count = squawk.report.report_markdown(root, "s")
        assert count == 1 and md.count("### ") - md.count("### Targets") == 1, md
        assert ("| Findings | 1 distinct, seen 2 times across 2 runs, of which "
                "**0 recorded by hand** |") in md
        assert "| medium | 1 |" in md
        assert "How to reproduce" in md, "the newest run's copy is the one listed"

    def test_sarif_gives_a_web_finding_its_url_not_a_file_path(self):
        """SARIF's artifact location is read as a file by code-scanning tools.
        `/metrics` there is a file that does not exist in any repository; the
        full URL is a valid absolute URI and says where the finding is."""
        man = {"run_id": "r", "service": "cveprobe", "scope": "url",
               "target": "http://10.0.0.5:3000", "ledger": [
                   {"tool": "nuclei", "mode": "templates", "status": "ok", "detail": ""}]}
        f = {"scanner": "nuclei", "identity": "prometheus-metrics:/metrics",
             "severity": "medium", "title": "x", "path": "/metrics",
             "detail": {"rule": "prometheus-metrics"}}
        doc = squawk.sarif.sarif_document(man, [f])
        loc = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == "http://10.0.0.5:3000/metrics"
        repo = dict(man, scope="repo", target="/src/app")
        g = dict(f, scanner="bandit", path="app/x.py", detail={"rule": "B602", "line": 3})
        repo["ledger"] = [{"tool": "bandit", "mode": "recursive", "status": "ok", "detail": ""}]
        rloc = squawk.sarif.sarif_document(repo, [g])["runs"][0]["results"][0]["locations"][0]
        assert rloc["physicalLocation"]["artifactLocation"]["uri"] == "app/x.py"

    def test_it_is_a_url_service_of_its_own_not_part_of_the_passive_probe(self):
        svc = squawk.SERVICES["cveprobe"]
        assert svc.scope == "url" and svc.stages == ("nuclei", "nuclei-network")
        assert "nuclei" not in squawk.SERVICES["liveprobe"].stages
        assert "fuzz" in svc.not_covered and "out-of-band" in svc.not_covered

    def test_the_run_line_names_what_its_own_config_changes(self):
        """Seen on a Juice Shop run: the note reached the run record and the
        log, not the line the operator reads."""
        assert squawk.TOOL_CONFIG_NOTES["nuclei"] is squawk.core.nuclei_config_narrowing
        ran = {"tool_config": [".nuclei-ignore excludes 5 tag(s)"]}
        line = squawk.engine._with_tool_config("1 finding(s) across 4996 templates", ran)
        assert line == ("1 finding(s) across 4996 templates  ·  its own config: "
                        ".nuclei-ignore excludes 5 tag(s)")
        assert squawk.engine._with_tool_config("ok", {}) == "ok"


class TestCheckovOnATreeWithNoIaC:
    """checkov on a directory with nothing it parses -- no Terraform, no
    Dockerfile, no workflow -- writes a flat summary and nothing else. Measured
    2026-10-22 with checkov 3.3.26 on a repo holding one Python file:

        {"passed": 0, "failed": 0, "skipped": 0, "parsing_errors": 0,
         "resource_count": 0, "checkov_version": "3.3.26"}

    The shape check knew only the per-framework block, so this read as an
    unreadable report, the stage as an error, and the run as SQUAWK 7600 "ran
    and did not finish". What happened is that checkov examined zero
    resources, which is a gap to name, not a failure to explain away."""

    EMPTY = ('{"passed": 0, "failed": 0, "skipped": 0, "parsing_errors": 0, '
             '"resource_count": 0, "checkov_version": "3.3.26"}')

    def test_the_empty_tree_report_is_readable(self):
        assert squawk.report_unreadable("checkov", self.EMPTY) is None

    def test_it_counts_zero_resources_rather_than_unknown(self):
        cov = squawk.stage_coverage("checkov", self.EMPTY)
        assert cov.examined == 0, cov
        assert cov.unit == "resources", cov

    def test_the_stage_is_a_gap_naming_the_zero_not_an_error(self):
        status, detail, _cov = squawk.engine._apply_coverage(
            "checkov", self.EMPTY, [], "ok", "0 finding(s)")
        assert status == "gap", (status, detail)
        assert "examined 0 resources" in detail, detail
        assert "unreadable" not in detail, detail

    def test_a_version_field_alone_is_still_drift(self):
        """The fix must not widen the shape check into accepting anything
        checkov-flavoured. A document with only a version is not a report."""
        assert squawk.report_unreadable("checkov", '{"checkov_version": "9.9.9"}')

    def test_it_yields_no_findings_and_does_not_raise(self):
        assert squawk.NORMALIZERS["checkov"](self.EMPTY, "/base") == []


class TestTrivyCarriesWhatToDo:
    """trivy's report says what fixes each advisory, or why nothing does, and
    the normalizer dropped it: an image's findings table and the CSV had no
    remediation for the scanner that read most of the image."""

    def _report(self, vulns=(), misconfigs=()):
        return json.dumps({"SchemaVersion": 2, "Results": [
            {"Target": "img (debian 13)", "Vulnerabilities": list(vulns),
             "Misconfigurations": list(misconfigs)}]})

    def test_a_fixed_version_is_an_upgrade_and_a_status_says_why_not(self):
        rep = self._report([
            {"VulnerabilityID": "CVE-1", "PkgName": "idna", "InstalledVersion": "2.10",
             "FixedVersion": "3.7", "Status": "fixed", "Severity": "HIGH",
             "Title": "idna DoS", "PrimaryURL": "https://avd.aquasec.com/nvd/cve-1"},
            {"VulnerabilityID": "CVE-2", "PkgName": "apt", "InstalledVersion": "3.0",
             "Status": "will_not_fix", "Severity": "LOW"},
            {"VulnerabilityID": "CVE-3", "PkgName": "zlib", "InstalledVersion": "1",
             "Status": "affected", "Severity": "LOW"},
            {"VulnerabilityID": "CVE-4", "PkgName": "x", "InstalledVersion": "1",
             "Severity": "LOW"}])
        found = {f.identity: f for f in squawk.scanners.norm_trivy(rep, "/b")}
        assert found["CVE-1:idna:2.10"].detail["remediation"] == "Upgrade idna to 3.7"
        assert found["CVE-1:idna:2.10"].detail["reference"].endswith("/cve-1")
        assert found["CVE-2:apt:3.0"].detail["remediation"].startswith(
            "The distribution will not fix this")
        assert found["CVE-3:zlib:1"].detail["remediation"] == "No fixed version released yet"
        assert found["CVE-4:x:1"].detail["remediation"] == "", "no status, no invented fix"
        assert set(found) == {"CVE-1:idna:2.10", "CVE-2:apt:3.0", "CVE-3:zlib:1",
                              "CVE-4:x:1"}, "identities unchanged"

    def test_a_misconfiguration_carries_trivys_resolution(self):
        rep = self._report(misconfigs=[
            {"ID": "DS-0002", "Title": "Image user should not be 'root'",
             "Resolution": "Add 'USER <non root user name>' line to the Dockerfile",
             "PrimaryURL": "https://avd.aquasec.com/misconfig/ds-0002", "Severity": "HIGH",
             "Message": "Specify at least 1 USER command"}])
        [f] = squawk.scanners.norm_trivy(rep, "/b")
        assert f.detail["remediation"].startswith("Add 'USER")
        assert f.detail["rule"] == "DS-0002" and f.detail["reference"].endswith("ds-0002")


class TestGrypesOwnVerdictOnItsDatabase:
    """grype refuses a database past its own limit, five days by default, which
    is shorter than DB_STALE_DAYS. The doctor read only the build date and said
    "5 day(s) old, ok" while every grype stage matched nothing."""

    STATUS = ("Path:      /x/vulnerability.db\nSchema:    v6.1.10\n"
              "Built:     2026-10-17T06:27:09Z\nStatus:    %s\n")

    def _ages(self, monkeypatch, text, code=0):
        monkeypatch.setattr(squawk.core, "tool_path",
                            lambda n: "/usr/bin/grype" if n == "grype" else None)
        monkeypatch.setattr(squawk.core, "run_cmd", lambda argv, *a, **k: (code, text, ""))
        return squawk.core.vuln_db_ages()

    def test_a_refused_database_is_unusable_with_the_reason(self, monkeypatch):
        text = (self.STATUS % "invalid") + ("[0000] ERROR the vulnerability database was "
                                            "built 5 days ago (max allowed age is 5 days)\n")
        [(name, age, detail)] = self._ages(monkeypatch, text, code=1)
        assert (name, age) == ("grype", None), "refused means unusable, not N days old"
        assert detail == ("grype refuses its database: the vulnerability database was "
                          "built 5 days ago (max allowed age is 5 days)"), detail

    def test_a_valid_database_keeps_its_age(self, monkeypatch):
        [(name, age, detail)] = self._ages(monkeypatch, self.STATUS % "valid")
        assert name == "grype" and isinstance(age, int) and detail == "", (age, detail)

    def test_the_seven_six_hundred_check_names_it(self, monkeypatch, tmp_path):
        """The alert that a source went quiet reads the same list, so a refused
        database reaches it with no change of its own."""
        text = (self.STATUS % "invalid") + "[0000] ERROR built too long ago\n"
        monkeypatch.setattr(squawk.core, "tool_path",
                            lambda n: "/usr/bin/grype" if n == "grype" else None)
        monkeypatch.setattr(squawk.core, "run_cmd", lambda argv, *a, **k: (1, text, ""))
        monkeypatch.setattr(squawk.analysis, "vuln_db_ages", squawk.core.vuln_db_ages)
        notes = [n for name, age, n in squawk.analysis.vuln_db_ages() if age is None]
        assert notes == ["grype refuses its database: built too long ago"], notes


class TestTheDatabaseAgeReadingIsKept:
    """Every /findings render asked trivy and grype how old their databases
    are: `trivy version` and `grype db status`, 823 of the 832 ms a render
    took. The age is in days, so the pages reuse a reading up to
    DB_AGES_MAX_AGE seconds old, taken with the same tool binaries. The
    doctor and the installer still read fresh.
    """

    @pytest.fixture
    def tools(self, tmp_path, monkeypatch):
        """Fake trivy and grype binaries on disk, and a count of every
        process the age reading starts."""
        bins = {}
        for name in ("trivy", "grype"):
            path = tmp_path / "bin" / name
            path.parent.mkdir(exist_ok=True)
            path.write_text("#!/bin/sh\n")
            bins[name] = str(path)
        started = []
        monkeypatch.setattr(squawk.core, "tool_path", lambda n: bins.get(n))

        def _run(argv, *a, **k):
            started.append(argv[0])
            if argv[0] == "trivy":
                return 0, '{"VulnerabilityDB": {"UpdatedAt": "%s"}}' % (
                    time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())), ""
            return 0, TestGrypesOwnVerdictOnItsDatabase.STATUS % "valid", ""
        monkeypatch.setattr(squawk.core, "run_cmd", _run)
        return types.SimpleNamespace(bins=bins, started=started)

    def test_a_second_findings_render_starts_no_process(self, tools, tmp_path):
        root = str(tmp_path / "ev")
        _write_run(root, "20260101T000000Z-customs",
                   [_f("trivy", "CVE-2024-0001", "high")])
        with _serve(root, str(tmp_path)) as base:
            assert _get(base + "/findings")[0] == 200
            first = len(tools.started)
            assert _get(base + "/findings")[0] == 200
        assert first == 2, tools.started
        assert len(tools.started) == first, \
            "the second render asked the tools again: %s" % tools.started

    def test_the_doctor_always_reads_fresh(self, tools):
        squawk.core.vuln_db_ages()
        squawk.core.vuln_db_ages()
        assert len(tools.started) == 4, tools.started

    def test_a_fresh_read_replaces_the_kept_one(self, tools):
        """After `install` refreshes a database and reads its age, the pages
        show that reading, not the one from before the install."""
        squawk.core.vuln_db_ages(max_age=300)
        squawk.core.vuln_db_ages()
        squawk.core.vuln_db_ages(max_age=300)
        assert len(tools.started) == 4, tools.started

    def test_a_reinstalled_binary_is_read_again(self, tools):
        squawk.core.vuln_db_ages(max_age=300)
        os.utime(tools.bins["grype"], (1, 1))
        squawk.core.vuln_db_ages(max_age=300)
        assert len(tools.started) == 4, tools.started

    def test_a_reading_past_the_limit_is_taken_again(self, tools):
        squawk.core.vuln_db_ages(max_age=300)
        key, _at, ages = squawk.core._DB_AGES[0]
        squawk.core._DB_AGES[0] = (key, time.time() - 301, ages)
        squawk.core.vuln_db_ages(max_age=300)
        assert len(tools.started) == 4, tools.started

    def test_the_reading_is_the_same_answer(self, tools):
        fresh = squawk.core.vuln_db_ages()
        assert squawk.core.vuln_db_ages(max_age=300) == fresh
        assert [name for name, _age, _d in fresh] == ["trivy", "grype"]


class TestHadolint:
    """hadolint through the registry (plan 05, item 1): how each Dockerfile is
    written. Its report is a bare list of what it flagged and names no file it
    found clean, so what it examined is counted from what it was handed."""

    # The lab corpus's bad Dockerfile, as `lab-targets.py build` writes it.
    BAD = ("# lab corpus: a Dockerfile built badly on purpose — root, :latest, curl | sh,\n"
           "# ADD, port 22, no HEALTHCHECK. Squawk's compliance service must name these.\n"
           "FROM ubuntu:latest\n"
           "RUN apt-get update && apt-get install -y curl\n"
           "RUN curl -sSL https://example.invalid/install.sh | sh\n"
           "ADD . /app\n"
           "WORKDIR /app\n"
           "EXPOSE 22\n"
           'CMD ["python3", "app.py"]\n')
    # hadolint 2.15.1 on that file, 2026-10-22, verbatim but for the path.
    REPORT = json.dumps([
        {"code": "DL3007", "column": 1, "file": "bad/Dockerfile", "level": "warning",
         "line": 3, "message": "Using latest is prone to errors if the image will ever "
         "update. Pin the version explicitly to a release tag"},
        {"code": "DL3008", "column": 1, "file": "bad/Dockerfile", "level": "warning",
         "line": 4, "message": "Pin versions in apt get install. Instead of `apt-get "
         "install <package>` use `apt-get install <package>=<version>`"},
        {"code": "DL3015", "column": 1, "file": "bad/Dockerfile", "level": "info",
         "line": 4, "message": "Avoid additional packages by specifying "
         "`--no-install-recommends`"},
        {"code": "DL3009", "column": 1, "file": "bad/Dockerfile", "level": "info",
         "line": 4, "message": "Delete the apt lists (/var/lib/apt/lists) after "
         "installing something"},
        {"code": "DL4006", "column": 1, "file": "bad/Dockerfile", "level": "warning",
         "line": 5, "message": "Set the SHELL option -o pipefail before RUN with a pipe "
         "in it."},
        {"code": "DL3020", "column": 1, "file": "bad/Dockerfile", "level": "error",
         "line": 6, "message": "Use COPY instead of ADD for files and folders"}])

    def _tree(self, tmp_path, text=None):
        (tmp_path / "bad").mkdir(exist_ok=True)
        (tmp_path / "bad" / "Dockerfile").write_text(text or self.BAD, encoding="utf-8")
        return str(tmp_path)

    # -- reading the report ------------------------------------------------- #

    def test_the_real_report_reads_into_well_formed_findings(self, tmp_path):
        base = self._tree(tmp_path)
        found = squawk.scanners.norm_hadolint(self.REPORT, base)
        assert [f.detail["rule"] for f in found] == [
            "DL3007", "DL3008", "DL3015", "DL3009", "DL4006", "DL3020"]
        sev = {f.detail["rule"]: f.severity for f in found}
        assert sev == {"DL3007": "medium", "DL3008": "medium", "DL3015": "low",
                       "DL3009": "low", "DL4006": "medium", "DL3020": "high"}, sev
        for f in found:
            assert f.scanner == "hadolint" and f.path == "bad/Dockerfile", f
            assert f.severity in squawk.SEVERITY_ORDER
            assert f.detail["reference"] == (
                "https://github.com/hadolint/hadolint/wiki/" + f.detail["rule"])
            assert f.detail["remediation"] == f.detail["description"] != ""
        add = next(f for f in found if f.detail["rule"] == "DL3020")
        assert add.detail["evidence"] == "ADD . /app", "the offending line, read from the file"
        assert squawk.report_unreadable("hadolint", self.REPORT) is None

    def test_a_clean_report_is_readable_and_another_shape_is_not(self):
        assert squawk.report_unreadable("hadolint", "[]") is None
        assert squawk.scanners.norm_hadolint("[]", "/base") == []
        why = squawk.report_unreadable("hadolint", '{"results": []}')
        assert why and "list" in why, why

    def test_a_line_added_above_does_not_make_a_finding_new(self, tmp_path):
        """The identity is the rule, the path and the line's text, not the
        line number (plan 05)."""
        base = self._tree(tmp_path)
        before = {f.identity for f in squawk.scanners.norm_hadolint(self.REPORT, base)}
        self._tree(tmp_path, "# a comment added on top\n" + self.BAD)
        moved = json.loads(self.REPORT)
        for r in moved:
            r["line"] += 1
        after = {f.identity for f in squawk.scanners.norm_hadolint(json.dumps(moved), base)}
        assert before == after
        assert all(":line" not in i for i in before), "anchored on text, not a number"

    def test_a_changed_line_is_a_different_finding(self, tmp_path):
        base = self._tree(tmp_path)
        [old] = [f for f in squawk.scanners.norm_hadolint(self.REPORT, base)
                 if f.detail["rule"] == "DL3007"]
        self._tree(tmp_path, self.BAD.replace("ubuntu:latest", "debian:latest"))
        [new] = [f for f in squawk.scanners.norm_hadolint(self.REPORT, base)
                 if f.detail["rule"] == "DL3007"]
        assert old.identity != new.identity

    def test_two_identical_lines_breaking_one_rule_are_two_findings(self, tmp_path):
        base = self._tree(tmp_path, "FROM a\nADD . /a\nADD . /a\n")
        rep = json.dumps([{"code": "DL3020", "file": "bad/Dockerfile", "level": "error",
                           "line": n, "message": "Use COPY instead of ADD"} for n in (2, 3)])
        ids = [f.identity for f in squawk.scanners.norm_hadolint(rep, base)]
        assert len(ids) == 2 and len(set(ids)) == 2, ids
        assert ids[1] == ids[0] + ":2"

    def test_a_shellcheck_rule_points_at_shellcheck(self, tmp_path):
        base = self._tree(tmp_path, "FROM a\nRUN [\n")
        rep = json.dumps([{"code": "SC1072", "file": "bad/Dockerfile", "level": "error",
                           "line": 2, "message": " Fix any mentioned problems and try again."}])
        [f] = squawk.scanners.norm_hadolint(rep, base)
        assert f.detail["reference"] == "https://www.shellcheck.net/wiki/SC1072"
        assert f.detail["remediation"] == "", "ShellCheck's message is not a fix"
        assert f.title == "Fix any mentioned problems and try again."

    # hadolint 2.15.1 on a Dockerfile with `BOGUS {{` as its last line, whatever else is in it.
    BROKEN: ClassVar[dict] = {"code": "DL1000", "column": 1, "level": "error", "line": 10,
              "message": "unexpected 'B'\nexpecting '#', ADD, ARG, CMD"}

    def _scan_twice(self, tmp_path, monkeypatch, second):
        """Scan with REPORT as the answer, then with `second`; what each stage said, and the
        state of every finding."""
        repo = tmp_path / "repo"
        (repo / "ok").mkdir(parents=True)
        self._tree(repo)
        (repo / "ok" / "Dockerfile").write_text("FROM scratch\n")
        _patch_all(monkeypatch, "tool_path", lambda name: "/usr/bin/" + name)
        stages = []
        for rows in (json.loads(self.REPORT), second):
            rows = [dict(r, file=str(repo / r.get("file", "bad/Dockerfile"))) for r in rows]
            _patch_all(monkeypatch, "run_cmd", lambda *_a, rows=rows, **_k: (
                0, json.dumps(rows), ""))
            out = squawk.execute_service(self._service(), str(repo), str(tmp_path / "ev"),
                                         str(repo))
            stages.append(out["results"][0])
        runs = squawk.evidence.list_runs(str(tmp_path / "ev"))
        line = squawk.evidence.remediation_timeline(str(tmp_path / "ev"), runs[0])
        return stages, {ident.split(":")[0]: row["status"] for (_t, ident), row in line.items()}

    def test_a_dockerfile_it_cannot_parse_closes_nothing(self, tmp_path, monkeypatch):
        """hadolint reports one row for a file it cannot parse and nothing else in it."""
        (_one, two), states = self._scan_twice(tmp_path, monkeypatch, [self.BROKEN])
        assert two.status == "gap", two
        assert "across 1 Dockerfiles" in two.detail and "in full" in two.detail, two.detail
        assert two.ran["unparsed"] == ["bad/Dockerfile"] and two.ran["rest_read"] is True
        assert set(states.values()) == {"open"} and len(states) == 7, states

    def test_a_dockerfile_it_did_parse_closes_what_is_gone(self, tmp_path, monkeypatch):
        """The other direction: the same scan without the broken line."""
        (_one, two), states = self._scan_twice(tmp_path, monkeypatch, [])
        assert two.status == "ok" and set(states.values()) == {"resolved"}, (two, states)

    @pytest.mark.skipif(not shutil.which("hadolint"), reason="hadolint is not installed")
    def test_the_real_one_reports_a_broken_file_like_that(self, tmp_path):
        base = self._tree(tmp_path, self.BAD + "BOGUS {{\n")
        path = os.path.join(base, "bad", "Dockerfile")
        got = subprocess.run(["hadolint", "--no-fail", "-f", "json", path],
                             capture_output=True, text=True, timeout=60)
        assert [r["code"] for r in json.loads(got.stdout)] == ["DL1000"], got.stdout
        assert squawk.scanners._cov_hadolint(got.stdout).unparsed == (path,)

    # -- building the command ----------------------------------------------- #

    def test_the_builder_finds_every_dockerfile_name_and_skips_git_and_vendored(
            self, tmp_path):
        for rel in ("Dockerfile", "api.Dockerfile", "svc/Containerfile",
                    "svc/Dockerfile.prod", "README.md", "Dockerfile.md",
                    "docs/Dockerfile.txt", "Dockerfile.j2",
                    ".git/Dockerfile", "node_modules/pkg/Dockerfile",
                    ".venv/lib/Dockerfile"):
            p = tmp_path / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("FROM scratch\n")
        found = [os.path.relpath(p, str(tmp_path))
                 for p in squawk.stages.dockerfiles_in(str(tmp_path))]
        assert found == ["Dockerfile", "api.Dockerfile",
                         "svc/Containerfile", "svc/Dockerfile.prod"], found
        assert squawk.stages.dockerfiles_in(str(tmp_path / "Dockerfile")) == [
            str(tmp_path / "Dockerfile")]
        assert squawk.stages.dockerfiles_in(str(tmp_path / "README.md")) == []

    def test_the_command_is_read_only_pinned_and_writes_nothing(self, tmp_path):
        """`config show` calls builders to print what would run, so a builder
        that wrote its configuration would write it there too."""
        base = self._tree(tmp_path)
        run = tmp_path / "ev" / "20261022T000000Z"
        ctx = squawk.RunContext(base, "repo", str(run), base)
        ctx.raw_path = str(run / "raw" / "hadolint.json")
        cmd, timeout = squawk.STAGES["hadolint"].build(ctx)
        assert cmd[:2] == ["hadolint", "-c"] and timeout == 120
        assert cmd[2] == str(run / "raw" / "hadolint.config.yaml")
        assert "--no-fail" in cmd and cmd[cmd.index("-f") + 1] == "json"
        assert "-o" not in cmd and "--output" not in cmd, "the report goes to stdout"
        assert cmd[-1] == os.path.join(base, "bad", "Dockerfile")
        assert not (tmp_path / "ev").exists(), "the builder wrote nothing"
        assert ctx.handed == squawk.Coverage(1, "Dockerfiles", 0, 0, "")

    # -- through the engine ------------------------------------------------- #

    def _service(self):
        return squawk.Service("t", "T", "code", "repo", ("hadolint",), "instant", "")

    def test_a_tree_with_no_dockerfile_is_a_gap_that_names_them(self, tmp_path, monkeypatch):
        ran = []
        _patch_all(monkeypatch, "tool_path", lambda name: "/usr/bin/" + name)
        _patch_all(monkeypatch, "run_cmd", lambda *a, **k: ran.append(a) or (0, "[]", ""))
        (tmp_path / "app.py").write_text("print(1)\n")
        root = tmp_path / "ev"
        out = squawk.execute_service(self._service(), str(tmp_path), str(root), str(tmp_path))
        res = out["results"][0]            # then the correlation row
        assert res.status == "gap", res
        assert res.detail == "no Dockerfiles to read — nothing to run against", res.detail
        assert res.coverage.examined == 0 and res.coverage.unit == "Dockerfiles"
        assert ran == [], "nothing was run"

    def test_the_engine_pins_the_config_counts_what_it_handed_and_seals_both(
            self, tmp_path, monkeypatch):
        seen = []

        def fake_run(cmd, cwd, timeout, **_k):
            seen.append(list(cmd))
            return 0, self.REPORT.replace("bad/Dockerfile",
                                          str(tmp_path / "repo" / "bad" / "Dockerfile")), ""
        _patch_all(monkeypatch, "tool_path", lambda name: "/usr/bin/" + name)
        _patch_all(monkeypatch, "run_cmd", fake_run)
        repo = tmp_path / "repo"
        repo.mkdir()
        self._tree(repo)
        (repo / "Containerfile").write_text("FROM scratch\n")
        root = tmp_path / "ev"
        out = squawk.execute_service(self._service(), str(repo), str(root), str(repo))
        res = out["results"][0]            # then the correlation row
        assert res.status == "ok", res
        assert res.detail == "6 finding(s) across 2 Dockerfiles", res.detail
        conf = seen[0][2]
        with open(conf, encoding="utf-8") as fh:
            assert fh.read() == squawk.stages.HADOLINT_CONFIG
        assert res.ran["config"] == os.path.relpath(conf, out["run_dir"])
        assert {os.path.relpath(f.path) if os.path.isabs(f.path) else f.path
                for f in res.findings} == {"bad/Dockerfile"}
        assert squawk.verify_root(str(root))["exit"] == 0, "the config is sealed evidence"

    def test_a_stray_config_in_the_working_directory_cannot_drop_a_rule(
            self, tmp_path, monkeypatch):
        """The measured failure, against the real hadolint where it is
        installed: a `.hadolint.yaml` in the directory Squawk was started from
        ignoring DL3007 removed it from the run."""
        if not squawk.tool_path("hadolint"):
            pytest.skip("hadolint is not installed here; the pinned config is "
                        "checked against the real tool on a machine that has it")
        cwd = tmp_path / "cwd"
        cwd.mkdir()
        (cwd / ".hadolint.yaml").write_text("ignored:\n  - DL3007\n")
        monkeypatch.chdir(cwd)
        repo = tmp_path / "repo"
        repo.mkdir()
        self._tree(repo)
        root = tmp_path / "ev"
        out = squawk.execute_service(self._service(), str(repo), str(root), str(repo))
        res = out["results"][0]            # then the correlation row
        rules = sorted(f.detail["rule"] for f in res.findings)
        assert "DL3007" in rules, rules
        assert res.status == "ok" and "across 1 Dockerfiles" in res.detail, res.detail
        again = squawk.execute_service(self._service(), str(repo), str(root), str(repo))
        assert ({f.identity for f in again["results"][0].findings}
                == {f.identity for f in res.findings}), "a second run diffs to nothing"

    def test_it_is_registered_where_a_dockerfile_is_read(self):
        sc = squawk.SCANNERS["hadolint"]
        assert (sc.binary, sc.kind, sc.network) == ("hadolint", "iac", False)
        for svc in ("preflight", "compliance"):
            assert "hadolint" in squawk.SERVICES[svc].stages, svc
        assert "hadolint" not in squawk.SERVICES["baggage"].stages, \
            "baggage says it reads no IaC"


class TestTrufflehog:
    """trufflehog through the registry (plan 05, item 9). It prints the
    secret it found in `Raw`, `RawV2` and `SecretParts` and has no flag to
    stop it, so the runner scrubs its output before anything is written:
    the secret reaches no file in the locker and no page."""

    @staticmethod
    def _token():
        import secrets as _secrets
        return "ghp_" + _secrets.token_hex(18)      # built here, never in the source

    # The shape trufflehog 3.99.2 printed on 2026-10-22, for a generated token.
    @staticmethod
    def _line(token, file="app/settings.py", line=2):
        return json.dumps({
            "SourceMetadata": {"Data": {"Filesystem": {"file": file, "line": line}}},
            "SourceID": 1, "SourceType": 15, "SourceName": "trufflehog - filesystem",
            "DetectorType": 8, "DetectorName": "Github",
            "DetectorDescription": "GitHub is a platform for version control and "
                                   "collaboration.",
            "DecoderName": "PLAIN", "Verified": False, "VerificationFromCache": False,
            "Raw": token, "RawV2": token + "extra", "Redacted": "",
            "ExtraData": {"rotation_guide": "https://howtorotate.com/docs/tutorials/github/",
                          "token_type": "Personal Access Token (classic)",
                          "account": "an-account-name", "version": "2"},
            "StructuredData": {"key": token}, "SecretParts": {"key": token}})

    STDERR = ('{"level":"info-0","logger":"trufflehog","msg":"running source"}\n'
              '{"level":"info-0","logger":"trufflehog","msg":"finished scanning",'
              '"chunks":2,"bytes":135,"verified_secrets":0,"unverified_secrets":1,'
              '"trufflehog_version":"3.99.2"}\n')

    # -- the scrub ---------------------------------------------------------- #

    def test_the_scrub_keeps_where_and_what_and_drops_every_copy_of_the_secret(self):
        import hashlib
        token = self._token()
        out = squawk.scanners.scrub_trufflehog(self._line(token) + "\n")
        assert token not in out and token[4:20] not in out, out
        [d] = [json.loads(x) for x in out.splitlines()]
        assert d["SecretSHA256"] == hashlib.sha256(token.encode()).hexdigest()[:16]
        assert d["SourceMetadata"] == {"Data": {"Filesystem": {"file": "app/settings.py",
                                                               "line": 2}}}
        assert d["ExtraData"] == {
            "rotation_guide": "https://howtorotate.com/docs/tutorials/github/"}
        assert "an-account-name" not in out, "ExtraData beyond the guide is dropped"
        for gone in ("Raw", "RawV2", "SecretParts", "StructuredData", "Redacted"):
            assert gone not in d, gone

    def test_a_line_that_is_not_json_is_not_passed_through_and_does_not_read_clean(self):
        token = self._token()
        out = squawk.scanners.scrub_trufflehog("found %s somewhere\n" % token)
        assert token not in out
        assert squawk.scanners.norm_trufflehog(out, "/base") == []
        why = squawk.report_unreadable("trufflehog", out)
        assert why, "a report of nothing readable must not pass as clean"

    def test_scrubbing_twice_changes_nothing(self):
        once = squawk.scanners.scrub_trufflehog(self._line(self._token()))
        assert squawk.scanners.scrub_trufflehog(once) == once

    # -- reading the report ------------------------------------------------- #

    def test_findings_are_well_formed_and_carry_no_secret(self, tmp_path):
        token = self._token()
        raw = squawk.scanners.scrub_trufflehog(
            self._line(token, file=str(tmp_path / "app" / "settings.py")))
        [f] = squawk.scanners.norm_trufflehog(raw, str(tmp_path))
        assert f.scanner == "trufflehog" and f.severity == "high"
        assert f.path == os.path.join("app", "settings.py"), "relative to the target"
        assert f.identity == "Github:%s:%s" % (f.path, json.loads(raw)["SecretSHA256"])
        assert f.detail["evidence"] == squawk.scanners.EVIDENCE_WITHHELD
        assert f.detail["reference"].startswith("https://howtorotate.com/")
        assert f.detail["verified"] is False and f.detail["line"] == 2
        assert f.detail["remediation"].startswith("Rotate it")
        assert token not in json.dumps(f._asdict())

    def test_the_identity_follows_the_secret_not_the_line(self):
        token = self._token()
        norm, scrub = squawk.scanners.norm_trufflehog, squawk.scanners.scrub_trufflehog
        [a] = norm(scrub(self._line(token, line=2)), "")
        [b] = norm(scrub(self._line(token, line=40)), "")
        [c] = norm(scrub(self._line(self._token(), line=2)), "")
        assert a.identity == b.identity, "moved, not new"
        assert a.identity != c.identity, "a rotated key in the same place is new"

    def test_json_lines_read_as_one_report(self):
        raw = squawk.scanners.scrub_trufflehog(
            self._line(self._token()) + "\n" + self._line(self._token(), line=3) + "\n")
        assert squawk.report_unreadable("trufflehog", raw) is None
        assert len(squawk.scanners.norm_trufflehog(raw, "")) == 2
        assert squawk.report_unreadable("trufflehog", "") is None, "clean is empty"
        assert squawk.report_unreadable("trufflehog", '{"other": 1}\n')

    def test_coverage_is_what_it_says_it_read(self):
        cov = squawk.stage_coverage("trufflehog", "", "", self.STDERR)
        assert (cov.examined, cov.unit, cov.note) == (135, "bytes", "2 chunk(s)")
        empty = self.STDERR.replace('"chunks":2,"bytes":135', '"chunks":0,"bytes":0')
        status, detail, _c = squawk.engine._apply_coverage(
            "trufflehog", "", [], "ok", "0 finding(s)", "", empty)
        assert status == "gap" and "examined 0 bytes" in detail, detail
        assert squawk.stage_coverage("trufflehog", "", "", "").examined is None, \
            "said nothing: unknown, not zero"

    # -- the command and the engine ----------------------------------------- #

    def test_the_command_never_verifies_and_never_updates_itself(self, tmp_path):
        ctx = squawk.RunContext(str(tmp_path), "repo", str(tmp_path / "run"), str(tmp_path))
        ctx.raw_path = str(tmp_path / "run" / "raw" / "trufflehog.json")
        cmd, timeout = squawk.STAGES["trufflehog"].build(ctx)
        assert cmd[:3] == ["trufflehog", "filesystem", str(tmp_path)] and timeout == 600
        for flag in ("--json", "--no-verification", "--no-update"):
            assert flag in cmd, flag
        assert not [a for a in cmd if a.startswith(("--verifier", "--results", "--fail"))]
        assert cmd[cmd.index("--exclude-paths") + 1] == str(
            tmp_path / "run" / "raw" / "trufflehog.exclude.txt")
        assert not (tmp_path / "run").exists(), "the builder wrote nothing"
        assert squawk.STAGES["trufflehog"].config == "(^|/)\\.git/\n"

    def test_the_secret_reaches_no_file_in_the_run(self, tmp_path, monkeypatch):
        token = self._token()
        app = tmp_path / "repo" / "app"
        app.mkdir(parents=True)
        (app / "settings.py").write_text("TOKEN = %r\n" % token)
        line = self._line(token, file=str(app / "settings.py"), line=1)
        _patch_all(monkeypatch, "tool_path", lambda name: "/usr/bin/" + name)
        _patch_all(monkeypatch, "run_cmd",
                   lambda cmd, cwd, timeout, **_k: (0, line + "\n", self.STDERR))
        root = tmp_path / "ev"
        out = squawk.execute_service(
            squawk.Service("t", "T", "code", "repo", ("trufflehog",), "instant", ""),
            str(tmp_path / "repo"), str(root), str(tmp_path / "repo"))
        res = out["results"][0]
        assert res.status == "ok" and len(res.findings) == 1, res
        assert res.detail == "1 finding(s) across 135 bytes — 2 chunk(s)", res.detail
        held = [os.path.join(d, n) for d, _s, files in os.walk(str(root)) for n in files
                if token in open(os.path.join(d, n), encoding="utf-8",
                                 errors="replace").read()]
        assert held == [], held

    def test_against_the_real_trufflehog_the_secret_is_found_and_kept_nowhere(
            self, tmp_path):
        if not squawk.tool_path("trufflehog"):
            pytest.skip("trufflehog is not installed here; the scrub is checked "
                        "against the real tool on a machine that has it")
        import subprocess
        token = self._token()
        app = tmp_path / "repo" / "app"
        app.mkdir(parents=True)
        (app / "settings.py").write_text('GITHUB_TOKEN = "%s"\n' % token)
        # committed, so the object store holds it too: read without the
        # exclude, trufflehog reported it a second time under .git/objects
        git = ["git", "-C", str(tmp_path / "repo"), "-c", "user.name=t",
               "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
        subprocess.run([*git, "init", "-q"], check=True)
        subprocess.run([*git, "add", "-A"], check=True)
        subprocess.run([*git, "commit", "-q", "-m", "t"], check=True)
        svc = squawk.Service("t", "T", "code", "repo", ("trufflehog",), "instant", "")
        root = tmp_path / "ev"
        first = squawk.execute_service(svc, str(tmp_path / "repo"), str(root),
                                       str(tmp_path / "repo"))["results"][0]
        assert first.status == "ok", first
        assert [(f.detail["rule"], f.path) for f in first.findings] == [
            ("Github", os.path.join("app", "settings.py"))], first.findings
        assert "bytes" in first.detail, first.detail
        held = [os.path.join(d, n) for d, _s, files in os.walk(str(root)) for n in files
                if token in open(os.path.join(d, n), encoding="utf-8",
                                 errors="replace").read()]
        assert held == [], held
        again = squawk.execute_service(svc, str(tmp_path / "repo"), str(root),
                                       str(tmp_path / "repo"))["results"][0]
        assert {f.identity for f in again.findings} == {f.identity for f in first.findings}

    def test_it_is_registered_beside_gitleaks(self):
        sc = squawk.SCANNERS["trufflehog"]
        assert (sc.binary, sc.kind, sc.network) == ("trufflehog", "secrets", False)
        for svc in ("contraband", "preflight", "baggage"):
            stages = squawk.SERVICES[svc].stages
            assert stages.index("trufflehog") == stages.index("gitleaks") + 1, svc
        assert "not tested" in squawk.SERVICES["contraband"].not_covered


class TestDockle:
    """dockle through the registry (plan 05, item 11): how the built image is
    configured. It reads `.dockleignore` from its working directory and its
    options from DOCKLE_* variables, and either one removed a check and
    counted it as passed, so the run is pinned against both."""

    # dockle 0.4.15 on the review image, 2026-10-22; alerts shortened.
    REPORT = json.dumps({
        "image": "beacon-review:local",
        "summary": {"fatal": 1, "warn": 1, "info": 4, "skip": 0, "pass": 10},
        "details": [
            {"code": "DKL-DI-0005", "title": "Clear apt-get caches", "level": "FATAL",
             "alerts": ["Use 'rm -rf /var/lib/apt/lists' after 'apt-get install|update' "
                        ": RUN /bin/sh -c set -eux; \tapt-get update;"]},
            {"code": "CIS-DI-0001", "title": "Create a user for the container",
             "level": "WARN", "alerts": ["Last user should not be root"]},
            {"code": "CIS-DI-0005", "title": "Enable Content trust for Docker",
             "level": "INFO",
             "alerts": ["export DOCKER_CONTENT_TRUST=1 before docker pull/build"]},
            {"code": "CIS-DI-0006",
             "title": "Add HEALTHCHECK instruction to the container image",
             "level": "INFO", "alerts": ["not found HEALTHCHECK statement"]},
            {"code": "CIS-DI-0008", "title": "Confirm safety of setuid/setgid files",
             "level": "INFO", "alerts": ["setuid file: urwxr-xr-x usr/bin/su",
                                         "setuid file: urwxr-xr-x usr/bin/mount"]},
            {"code": "DKL-LI-0003", "title": "Only put necessary files", "level": "INFO",
             "alerts": ["Suspicious directory : app/.git ",
                        "unnecessary file : app/Dockerfile "]}]})

    def test_the_real_report_reads_into_well_formed_findings(self):
        found = squawk.scanners.norm_dockle(self.REPORT, "")
        assert [(f.detail["rule"], f.severity) for f in found] == [
            ("DKL-DI-0005", "high"), ("CIS-DI-0001", "medium"), ("CIS-DI-0005", "low"),
            ("CIS-DI-0006", "low"), ("CIS-DI-0008", "low"), ("DKL-LI-0003", "low")]
        root = found[1]
        assert root.identity == "CIS-DI-0001:beacon-review", "no tag in the identity"
        assert root.path == "beacon-review" and root.title == root.detail["remediation"]
        assert root.detail["evidence"] == "Last user should not be root"
        assert root.detail["reference"].endswith("CHECKPOINT.md#cis-di-0001")
        setuid = found[4]
        assert setuid.detail["alerts"] == 2
        assert setuid.detail["evidence"].splitlines() == [
            "setuid file: urwxr-xr-x usr/bin/su", "setuid file: urwxr-xr-x usr/bin/mount"]
        assert squawk.report_unreadable("dockle", self.REPORT) is None

    def test_skip_and_pass_rows_are_counted_not_reported(self):
        rep = json.loads(self.REPORT)
        rep["details"].append({"code": "DKL-LI-0001", "title": "Avoid empty password",
                               "level": "SKIP", "alerts": ["failed to detect etc/shadow"]})
        rep["summary"]["skip"] = 1
        codes = [f.detail["rule"] for f in squawk.scanners.norm_dockle(json.dumps(rep), "")]
        assert "DKL-LI-0001" not in codes
        cov = squawk.stage_coverage("dockle", json.dumps(rep))
        assert (cov.examined, cov.unit, cov.skipped, cov.note) == (16, "checks", 1, "10 passed")

    def test_a_credential_checkpoint_withholds_its_alerts(self):
        rep = {"image": "x", "summary": {}, "details": [
            {"code": "CIS-DI-0010",
             "title": "Do not store credential in environment variables/files",
             "level": "FATAL", "alerts": ["Suspicious ENV key found : API_TOKEN"]}]}
        [f] = squawk.scanners.norm_dockle(json.dumps(rep), "")
        assert f.detail["evidence"] == squawk.scanners.EVIDENCE_WITHHELD

    def test_the_identity_is_the_image_not_the_build_of_it(self):
        name = squawk.scanners.image_name
        assert name("ghcr.io/zaproxy/zaproxy:stable") == "ghcr.io/zaproxy/zaproxy"
        assert name("localhost:5000/app:1.2") == "localhost:5000/app"
        assert name("registry:5000/app") == "registry:5000/app", "a port is not a tag"
        assert name("app@sha256:" + "a" * 64) == "app"
        assert name("app:1@sha256:" + "a" * 64) == "app"
        assert name("") == ""

    def test_an_empty_report_is_zero_checks_and_a_gap(self):
        cov = squawk.stage_coverage("dockle", "")
        assert (cov.examined, cov.note) == (0, "dockle wrote no report")
        status, detail, _c = squawk.engine._apply_coverage("dockle", "", [], "ok", "0 finding(s)")
        assert status == "gap" and "examined 0 checks" in detail, detail
        assert squawk.stage_coverage("dockle", '{"summary": {"fatal": "1"}}').examined is None

    def test_the_command_is_read_only(self, tmp_path):
        ctx = squawk.RunContext("app:1", "image", str(tmp_path / "run"), str(tmp_path))
        cmd, timeout = squawk.STAGES["dockle"].build(ctx)
        assert cmd == ["dockle", "-f", "json", "--no-color", "--timeout", "10m", "app:1"]
        assert timeout == 900 and squawk.STAGES["dockle"].cwd_raw is True

    # -- the environment and the working directory -------------------------- #

    def test_the_variables_that_change_its_report_are_set_aside(self, monkeypatch):
        monkeypatch.setenv("DOCKLE_IGNORES", "CIS-DI-0001")
        monkeypatch.setenv("DOCKLE_OUTPUT_FILE", "/dev/null")
        monkeypatch.setenv("DOCKLE_HOST", "unix:///var/run/docker.sock")
        assert squawk.proc.env_set_aside(["dockle", "x"]) == [
            "DOCKLE_IGNORES", "DOCKLE_OUTPUT_FILE"]
        env = squawk.proc.child_env(["/usr/local/bin/dockle", "x"])
        assert "DOCKLE_IGNORES" not in env and "DOCKLE_OUTPUT_FILE" not in env
        assert env["DOCKLE_HOST"] == "unix:///var/run/docker.sock", "how to reach docker stays"
        assert squawk.proc.child_env(["syft", "x"]) is None, "others inherit"

    def test_the_engine_runs_it_from_the_raw_directory_and_records_what_it_set_aside(
            self, tmp_path, monkeypatch):
        seen = {}

        def fake_run(cmd, cwd, timeout, **_k):
            seen["cwd"] = cwd
            return 0, self.REPORT, ""
        _patch_all(monkeypatch, "tool_path", lambda name: "/usr/bin/" + name)
        _patch_all(monkeypatch, "run_cmd", fake_run)
        monkeypatch.setenv("DOCKLE_IGNORES", "CIS-DI-0001")
        root = tmp_path / "ev"
        out = squawk.execute_service(
            squawk.Service("t", "T", "code", "image", ("dockle",), "instant", ""),
            "beacon-review:local", str(root), "")
        res = out["results"][0]
        assert seen["cwd"] == os.path.join(out["run_dir"], "raw")
        assert res.ran["env_set_aside"] == ["DOCKLE_IGNORES"]
        assert res.status == "ok" and res.detail == "6 finding(s) across 16 checks — 10 passed"

    def test_against_the_real_dockle_a_stray_ignore_cannot_hide_a_check(
            self, tmp_path, monkeypatch):
        """The measured failure, on a FROM scratch image built here so nothing
        is pulled: a `.dockleignore` in the directory Squawk was started from
        removed CIS-DI-0001 and DOCKLE_IGNORES removed CIS-DI-0006, each
        counted as passed."""
        import shutil as _sh
        import subprocess
        if not (squawk.tool_path("dockle") and _sh.which("docker")) or subprocess.run(
                ["docker", "info"], capture_output=True, timeout=60).returncode != 0:
            pytest.skip("dockle and a docker daemon are needed; checked on a "
                        "machine that has both")
        ctx_dir = tmp_path / "build"
        ctx_dir.mkdir()
        (ctx_dir / "f").write_text("hello\n")
        (ctx_dir / "Dockerfile").write_text("FROM scratch\nCOPY f /f\n")
        tag = "squawk-test-dockle:%d" % os.getpid()
        built = subprocess.run(["docker", "build", "-q", "-t", tag, str(ctx_dir)],
                               capture_output=True, text=True, timeout=120)
        if built.returncode != 0:
            pytest.skip("docker could not build a scratch image here: %s"
                        % built.stderr.strip()[:200])
        try:
            cwd = tmp_path / "cwd"
            cwd.mkdir()
            (cwd / ".dockleignore").write_text("CIS-DI-0001\n")
            monkeypatch.chdir(cwd)
            monkeypatch.setenv("DOCKLE_IGNORES", "CIS-DI-0006")
            svc = squawk.Service("t", "T", "code", "image", ("dockle",), "instant", "")
            res = squawk.execute_service(svc, tag, str(tmp_path / "ev"), "")["results"][0]
            codes = sorted(f.detail["rule"] for f in res.findings)
            assert "CIS-DI-0001" in codes and "CIS-DI-0006" in codes, codes
            assert res.status == "ok" and "checks" in res.detail, res.detail
            again = squawk.execute_service(svc, tag, str(tmp_path / "ev"), "")["results"][0]
            assert {f.identity for f in again.findings} == {f.identity for f in res.findings}
        finally:
            subprocess.run(["docker", "image", "rm", "-f", tag], capture_output=True,
                           timeout=60)

    def test_it_is_registered_in_cargo(self):
        sc = squawk.SCANNERS["dockle"]
        assert (sc.binary, sc.kind, sc.network) == ("dockle", "iac", True)
        assert squawk.SERVICES["cargo"].stages[-1] == "dockle"


class TestAFileGitIgnoresIsRead:
    """Taking a file out of git and naming it in `.gitignore` took its findings away, and
    the next run called them fixed. The file was still there."""

    @pytest.fixture
    def folder(self, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        (repo / "run.py").write_text("import subprocess, sys\n"
                                     "subprocess.call(sys.argv[1], shell=True)\n")
        (repo / "requirements.txt").write_text("jinja2==2.10\n")
        (repo / ".gitignore").write_text("run.py\nrequirements.txt\n")
        return repo

    def _run(self, tool, folder, tmp_path):
        (tmp_path / "raw").mkdir()
        raw = str(tmp_path / "raw" / (tool + ".json"))
        ctx = squawk.RunContext(str(folder), "repo", raw, str(folder))
        return squawk.engine._run_one_stage(squawk.STAGES[tool], ctx, raw, str(folder),
                                            str(tmp_path))

    @pytest.mark.skipif(not shutil.which("semgrep"), reason="needs semgrep")
    def test_by_semgrep(self, folder, tmp_path):
        res = self._run("semgrep", folder, tmp_path)
        assert "run.py" in {f.path for f in res.findings}, res.detail

    @pytest.mark.skipif(not shutil.which("osv-scanner"), reason="needs osv-scanner")
    def test_by_osv_scanner(self, folder, tmp_path):
        res = self._run("osv-scanner", folder, tmp_path)
        assert "requirements.txt" in {f.path for f in res.findings}, res.detail

    def test_the_options_that_do_it(self):
        ctx = squawk.RunContext("/t", "repo", "/r/x", "/t")
        assert "--no-ignore" in squawk.stages.stage_osv_scanner(ctx)[0]
        assert "--no-git-ignore" in squawk.stages.stage_semgrep(ctx)[0]


class TestOsvScanner:
    """osv-scanner through the registry (plan 05, item 3): known advisories in
    what a lockfile or manifest names, and in what a manifest pulls in. Matched
    against a downloaded database, so the package list is not sent to be
    matched."""

    @staticmethod
    def _group(ids, aliases, score):
        return {"ids": ids, "aliases": aliases, "max_severity": score}

    REQUESTS_VULN: ClassVar[dict] = {
        "id": "PYSEC-2023-74", "aliases": ["CVE-2023-32681", "GHSA-j8r2-6x86-q33q"],
        "summary": "Unintended leak of Proxy-Authorization header",
        "affected": [{"package": {"name": "requests", "ecosystem": "PyPI"},
                      "ranges": [{"type": "GIT", "events": [
                          {"introduced": "0"},
                          {"fixed": "74ea7cf7a6a27a4eeb2ae24e162bcc942a6706d5"}]},
                                 {"type": "ECOSYSTEM", "events": [
                                     {"introduced": "2.3.0"}, {"fixed": "2.31.0"}]}]}]}

    def _report(self, base="/t"):
        """The shape osv-scanner 2.7.0 wrote on a review target, 2026-10-23,
        cut down: the manifest, then what it resolved, with `requests` in
        both."""
        req = {"package": {"name": "requests", "version": "2.25.0", "ecosystem": "PyPI"},
               "vulnerabilities": [self.REQUESTS_VULN],
               "groups": [self._group(["PYSEC-2023-74", "GHSA-j8r2-6x86-q33q"],
                                      ["CVE-2023-32681", "GHSA-j8r2-6x86-q33q",
                                       "PYSEC-2023-74"], "6.1")]}
        return json.dumps({"results": [
            {"source": {"path": base + "/requirements.txt", "type": "lockfile"},
             "packages": [{"package": {"name": "fastapi", "version": "0.110.0",
                                       "ecosystem": "PyPI"}}, req]},
            {"source": {"path": base + "/requirements.txt", "type": "unknown"},
             "packages": [req,
                          {"package": {"name": "starlette", "version": "0.36.3",
                                       "ecosystem": "PyPI"},
                           "vulnerabilities": [{"id": "GHSA-f96h-pmfr-66vw",
                                                "summary": "DoS in multipart parsing",
                                                "affected": []}],
                           "groups": [self._group(["GHSA-f96h-pmfr-66vw"],
                                                  ["GHSA-f96h-pmfr-66vw"], "8.7")]},
                          {"package": {"name": "urllib3", "version": "1.26.9",
                                       "ecosystem": "PyPI"}}]}],
            "experimental_config": {"licenses": {"summary": False, "allowlist": None}}})

    def test_the_report_reads_into_one_finding_per_advisory_per_package(self):
        found = squawk.scanners.norm_osv_scanner(self._report(), "/t")
        assert [f.identity for f in found] == [
            "CVE-2023-32681:PyPI:requests:2.25.0",
            "GHSA-f96h-pmfr-66vw:PyPI:starlette:0.36.3"], "requests once, not per source"
        req, star = found
        assert (req.severity, star.severity) == ("medium", "high")
        assert req.title == "CVE-2023-32681 in requests 2.25.0", "the CVE when there is one"
        assert req.path == "requirements.txt"
        assert req.detail["remediation"] == "Upgrade requests to 2.31.0", "not a commit hash"
        assert req.detail["aliases"] == ["CVE-2023-32681", "GHSA-j8r2-6x86-q33q",
                                         "PYSEC-2023-74"]
        assert req.detail["reference"] == "https://osv.dev/vulnerability/PYSEC-2023-74"
        assert "named in requirements.txt" in req.detail["evidence"]
        assert "resolved from requirements.txt" in star.detail["evidence"]
        assert star.detail["remediation"] == "", "no fix named, none invented"
        assert squawk.feeds.cve_of(req._asdict()) == "CVE-2023-32681", "KEV and EPSS find it"
        assert squawk.report_unreadable("osv-scanner", self._report()) is None

    def test_cvss_scores_band_as_cvss_names_them(self):
        band = squawk.scanners._cvss_severity
        assert [band(s) for s in ("9.8", "9.0", "7.0", "6.9", "4.0", "3.9", "0", "",
                                  None, "high")] == [
            "critical", "critical", "high", "medium", "medium", "low", "unknown",
            "unknown", "unknown", "unknown"]

    def test_coverage_is_the_packages_it_resolved(self):
        cov = squawk.stage_coverage("osv-scanner", self._report())
        assert (cov.examined, cov.unit, cov.note) == (4, "packages", "2 source(s)")
        err = ("Loaded filter from: /t/osv-scanner.toml\n"
               "PYSEC-2018-66 and 2 aliases have been filtered out because: test\n"
               "Filtered 2 vulnerabilities from output\n")
        cov = squawk.stage_coverage("osv-scanner", self._report(), "", err)
        assert cov.note == ("2 source(s) · 2 filtered out by the target's own "
                            "osv-scanner.toml"), cov.note

    def test_a_tree_with_no_lockfile_is_a_gap(self):
        empty = '{"results": [], "experimental_config": {}}'
        status, detail, _c = squawk.engine._apply_coverage("osv-scanner", empty, [], "ok",
                                                    "0 finding(s)")
        assert status == "gap", (status, detail)
        assert "examined 0 packages — no lockfile or manifest found" in detail, detail
        assert squawk.stage_coverage("osv-scanner", "[]").examined is None

    def test_the_command_matches_here_and_runs_no_build(self, tmp_path):
        ctx = squawk.RunContext(str(tmp_path), "repo", str(tmp_path / "run"), str(tmp_path))
        cmd, timeout = squawk.STAGES["osv-scanner"].build(ctx)
        assert cmd[:3] == ["osv-scanner", "scan", "source"] and cmd[-1] == str(tmp_path)
        for flag in ("--no-call-analysis=all", "--offline-vulnerabilities",
                     "--download-offline-databases", "--allow-no-lockfiles",
                     "--all-packages", "-r"):
            assert flag in cmd, flag
        assert cmd[cmd.index("--format") + 1] == "json" and timeout == 600
        assert not [a for a in cmd if a.startswith(("--call-analysis", "--serve",
                                                    "--output"))]

    def test_the_doctor_reads_the_database_age(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
        assert squawk.core._osv_db_age() is None
        db = tmp_path / "osv-scalibr" / "PyPI"
        db.mkdir(parents=True)
        (db / "all.zip").write_bytes(b"x")
        three_days = time.time() - 3 * 86400 - 60
        os.utime(str(db / "all.zip"), (three_days, three_days))
        assert squawk.core._osv_db_age() == 3

    def test_against_the_real_osv_scanner_a_pinned_flask_is_found_twice_the_same(
            self, tmp_path):
        if not squawk.tool_path("osv-scanner"):
            pytest.skip("osv-scanner is not installed here; checked against the "
                        "real tool on a machine that has it")
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / "requirements.txt").write_text("flask==0.12.2\n")
        svc = squawk.Service("t", "T", "code", "repo", ("osv-scanner",), "instant", "")
        root = tmp_path / "ev"
        first = squawk.execute_service(svc, str(repo), str(root), str(repo))["results"][0]
        if first.status == "error":
            pytest.skip("osv-scanner could not run here (its database download "
                        "needs the network): %s" % first.detail)
        ids = {f.identity for f in first.findings}
        assert "CVE-2018-1000656:PyPI:flask:0.12.2" in ids, sorted(ids)[:5]
        assert first.coverage.examined and first.coverage.unit == "packages"
        again = squawk.execute_service(svc, str(repo), str(root), str(repo))["results"][0]
        assert {f.identity for f in again.findings} == ids

    def test_it_is_registered_with_the_dependency_scanners(self):
        sc = squawk.SCANNERS["osv-scanner"]
        assert (sc.binary, sc.kind, sc.network) == ("osv-scanner", "sca", True)
        for svc in ("customs", "baggage"):
            assert squawk.SERVICES[svc].stages[-1] == "osv-scanner", svc
        assert "prediction" in squawk.SERVICES["customs"].not_covered


class TestGitleaksIdentityIsPortable:
    """With `--no-git`, gitleaks's Fingerprint starts with the absolute path
    it was handed, so the same tree scanned from two directories gave two
    identities (I5). Found 2026-10-23 beside trufflehog's relative ones."""

    @staticmethod
    def _row(file, fp):
        return {"RuleID": "github-pat", "File": file, "StartLine": 1, "Fingerprint": fp}

    def test_a_no_git_fingerprint_loses_its_absolute_prefix(self, tmp_path):
        f = str(tmp_path / "app" / "settings.py")
        raw = json.dumps([self._row(f, f + ":github-pat:1")])
        [found] = squawk.scanners.norm_gitleaks(raw, str(tmp_path))
        assert found.identity == "github-pat:%s:line1" % os.path.join("app", "settings.py")
        assert found.path == os.path.join("app", "settings.py")

    def test_a_git_fingerprint_is_left_as_it_was(self):
        fp = "33b9be7be0e98fef26836482b972ee7e883c99e3:app/settings.py:github-pat:4"
        raw = json.dumps([dict(self._row("app/settings.py", fp), Commit=fp[:40])])
        [found] = squawk.scanners.norm_gitleaks(raw, "/somewhere")
        assert found.identity == fp, "existing git-mode identities do not move"

    def test_against_the_real_gitleaks_two_directories_give_one_identity(self, tmp_path):
        if not squawk.tool_path("gitleaks"):
            pytest.skip("gitleaks is not installed here; checked against the real "
                        "tool on a machine that has it")
        import secrets as _secrets
        token = "ghp_" + _secrets.token_hex(18)          # built here, never in the source
        svc = squawk.Service("t", "T", "code", "dir", ("gitleaks",), "instant", "")
        ids = []
        for name in ("one", "two"):
            tree = tmp_path / name
            (tree / "app").mkdir(parents=True)
            (tree / "app" / "settings.py").write_text('TOKEN = "%s"\n' % token)
            res = squawk.execute_service(svc, str(tree), str(tmp_path / "ev"),
                                         str(tree))["results"][0]
            assert res.status == "ok" and len(res.findings) == 1, res
            ids.append(res.findings[0].identity)
        assert ids[0] == ids[1], ids
        assert str(tmp_path) not in ids[0], ids[0]


class TestSemgrepOwnRules:
    """`[scanners.semgrep] rules = [...]`: your own semgrep rules in
    every service that runs semgrep. semgrep names a local rule by the dotted
    path of its file from the working directory, so the same rule was
    `Security.semgrep.rules.<id>` from the home directory and
    `home.<user>.Security.semgrep.rules.<id>` from /tmp. The runner copies the
    rules into the run and runs semgrep from there: `own-rules.<id>`
    everywhere, and the rules that ran are sealed with the run."""

    RULE = ("rules:\n"
            "  - id: no-eval\n"
            "    languages: [python]\n"
            "    severity: ERROR\n"
            "    message: eval of input\n"
            "    pattern: eval(...)\n")

    def _rules(self, tmp_path, name="rules"):
        d = tmp_path / name
        (d / "sub").mkdir(parents=True)
        (d / "one.yml").write_text(self.RULE)
        (d / "sub" / "two.yaml").write_text(self.RULE.replace("no-eval", "no-eval-2"))
        (d / "README.md").write_text("not a rule\n")
        (d / ".git").mkdir()
        (d / ".git" / "hidden.yml").write_text(self.RULE)
        return d

    def _profile(self, ev, body):
        ev.mkdir(parents=True, exist_ok=True)
        (ev / "squawk.toml").write_text(body)
        return squawk.core.load_profile(str(ev))

    # -- the setting ------------------------------------------------------- #

    def test_a_directory_is_walked_for_rule_files(self, tmp_path):
        d = self._rules(tmp_path)
        got = squawk.core.semgrep_rule_files([str(d)])
        assert [name for _src, name in got] == ["one.yml", "two.yaml"], got
        prof = self._profile(tmp_path / "ev", '[scanners.semgrep]\nrules = ["%s"]\n' % d)
        assert prof.semgrep_rules() == [str(d)]

    @pytest.mark.parametrize("body,fault", [
        ('[scanners.semgrep]\nrules = ["/nowhere/at/all"]\n', "not a file or a directory"),
        ('[scanners.semgrep]\nrules = ["https://example.invalid/r.yml"]\n', "is a URL"),
        ('[scanners.semgrep]\nrules = "x"\n', "must be a list of paths"),
        ('[scanners.semgrep]\nrules = []\n', "must be a list of paths"),
        ('[scanners.bandit]\nrules = ["/tmp"]\n', "belongs under [scanners.semgrep]"),
        ('[services.preflight]\nrules = ["/tmp"]\n', "belongs under [scanners.semgrep]"),
    ])
    def test_a_rules_setting_that_cannot_be_applied_is_refused(self, tmp_path, body, fault):
        with pytest.raises(squawk.core.ProfileError) as exc:
            self._profile(tmp_path / "ev", body)
        assert fault in str(exc.value), str(exc.value)

    def test_an_empty_directory_and_a_name_clash_are_refused(self, tmp_path):
        empty = tmp_path / "empty"
        empty.mkdir()
        (empty / "notes.txt").write_text("x")
        with pytest.raises(ValueError, match=r"holds no \.yml"):
            squawk.core.semgrep_rule_files([str(empty)])
        a, b = tmp_path / "a", tmp_path / "b"
        for d in (a, b):
            d.mkdir()
            (d / "rules.yml").write_text(self.RULE)
        with pytest.raises(ValueError, match=r"two rule files are named rules\.yml"):
            squawk.core.semgrep_rule_files([str(a), str(b)])

    def test_the_run_prints_the_rules_it_adds(self, tmp_path):
        d = self._rules(tmp_path)
        prof = self._profile(tmp_path / "ev", '[scanners.semgrep]\nrules = ["%s"]\n' % d)
        rows = [{"stage": "semgrep", "tool": "semgrep", "timeout_builtin": 1200}]
        summ = prof.summary("preflight", "/t", rows)
        assert summ["semgrep_rules"] == [{"path": str(d), "files": 2}]
        lines = squawk.cli.profile_lines(summ)
        assert "1 value(s) differ" in lines[0], lines
        assert any("rules" in x and "(2 rule file(s))" in x for x in lines), lines

    # -- the command and the run ------------------------------------------ #

    def test_the_command_adds_the_copy_only_when_rules_are_set(self, tmp_path):
        d = self._rules(tmp_path)
        ctx = squawk.RunContext("/t", "repo", str(tmp_path / "run"), "/t")
        assert squawk.STAGES["semgrep"].build(ctx)[0] == [
            "semgrep", "--config", "p/default", "--json", "--verbose",
            "--max-target-bytes=0", "--no-git-ignore", "--disable-nosem", "/t"]
        ctx.profile = self._profile(tmp_path / "ev", '[scanners.semgrep]\nrules = ["%s"]\n' % d)
        assert squawk.STAGES["semgrep"].build(ctx)[0] == [
            "semgrep", "--config", "p/default", "--config", "own-rules", "--json", "--verbose",
            "--max-target-bytes=0", "--no-git-ignore", "--disable-nosem", "/t"]
        assert squawk.STAGES["semgrep"].cwd_raw is True
        assert not (tmp_path / "run").exists(), "the builder wrote nothing"

    def test_the_engine_copies_the_rules_and_runs_from_beside_them(self, tmp_path, monkeypatch):
        import hashlib
        d = self._rules(tmp_path)
        ev = tmp_path / "ev"
        self._profile(ev, '[scanners.semgrep]\nrules = ["%s"]\n' % d)
        seen = {}

        def fake_run(cmd, cwd, timeout, **_k):
            seen["cwd"], seen["cmd"] = cwd, list(cmd)
            seen["copied"] = sorted(os.listdir(os.path.join(cwd, "own-rules")))
            return 0, json.dumps({"results": [], "errors": [],
                                  "paths": {"scanned": ["a.py"]}}), ""
        _patch_all(monkeypatch, "tool_path", lambda name: "/usr/bin/" + name)
        _patch_all(monkeypatch, "run_cmd", fake_run)
        out = squawk.execute_service(
            squawk.Service("t", "T", "code", "repo", ("semgrep",), "instant", ""),
            str(tmp_path), str(ev), str(tmp_path))
        res = out["results"][0]
        assert seen["cwd"] == os.path.join(out["run_dir"], "raw")
        assert seen["copied"] == ["one.yml", "two.yaml"], "copied before the scan"
        assert [b["file"] for b in res.ran["bundled"]] == [
            os.path.join("raw", "own-rules", "one.yml"),
            os.path.join("raw", "own-rules", "two.yaml")]
        first = res.ran["bundled"][0]
        assert first["sha256"] == hashlib.sha256(
            (d / "one.yml").read_bytes()).hexdigest()
        assert squawk.verify_root(str(ev))["exit"] == 0, "the rules are sealed evidence"

    def test_a_rule_file_gone_by_run_time_is_an_error_not_a_silent_skip(
            self, tmp_path, monkeypatch):
        d = self._rules(tmp_path)
        ev = tmp_path / "ev"
        self._profile(ev, '[scanners.semgrep]\nrules = ["%s"]\n' % d)
        prof = squawk.core.load_profile(str(ev))
        (d / "one.yml").unlink()
        (d / "sub" / "two.yaml").unlink()
        ran = []
        _patch_all(monkeypatch, "tool_path", lambda name: "/usr/bin/" + name)
        _patch_all(monkeypatch, "run_cmd", lambda *a, **k: ran.append(a) or (0, "{}", ""))
        res = squawk.execute_service(
            squawk.Service("t", "T", "code", "repo", ("semgrep",), "instant", ""),
            str(tmp_path), str(ev), str(tmp_path), profile=prof)["results"][0]
        assert res.status == "error" and "could not copy" in res.detail, res
        assert ran == [], "semgrep did not run without the rules it was told to use"

    def test_against_the_real_semgrep_the_name_does_not_move_with_the_directory(
            self, tmp_path):
        """The measured property the design rests on, on the real tool: rules
        copied to `own-rules` and run from beside them are named the same from
        two different places."""
        if not squawk.tool_path("semgrep"):
            pytest.skip("semgrep is not installed here; checked against the real "
                        "tool on a machine that has it")
        import shutil as _sh
        target = tmp_path / "app"
        target.mkdir()
        (target / "x.py").write_text("eval(input())\n")
        ids = []
        for place in ("one", "deeper/two"):
            raw = tmp_path / place / "raw"
            (raw / "own-rules").mkdir(parents=True)
            _sh.copyfile(str(self._rules(tmp_path, "src-" + place.replace("/", "-"))
                             / "one.yml"), str(raw / "own-rules" / "one.yml"))
            code, out, err = squawk.run_cmd(
                ["semgrep", "--config", "own-rules", "--json", "--verbose",
                 "--metrics=off", str(target)], str(raw), 300)
            assert code == 0, err[-300:]
            ids.append(sorted(r["check_id"] for r in json.loads(out)["results"]))
        assert ids[0] == ids[1] == ["own-rules.no-eval"], ids



class TestZizmor:
    """zizmor through the registry: how each GitHub Actions workflow is written.
    Its report is a bare list of what it flagged; what it read is in its log on
    stderr, and the files the stage handed it stand when there is no log."""

    WORKFLOW = ("name: deploy\n\non:\n  push:\n    branches: [main]\n"
                "  pull_request_target:\n    branches: [main]\n\npermissions: write-all\n\n"
                "jobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - uses: actions/checkout@v4\n        with:\n"
                "          ref: ${{ github.event.pull_request.head.sha }}\n"
                "      - uses: aws-actions/configure-aws-credentials@v4\n        with:\n"
                "          aws-access-key-id: ${{ secrets.AWS_ACCESS_KEY_ID }}\n"
                "          aws-secret-access-key: ${{ secrets.AWS_SECRET_ACCESS_KEY }}\n"
                "          aws-region: us-east-1\n"
                "      - run: pip install -r requirements.txt && pytest\n")
    # zizmor 1.31.1 on that workflow, 2026-10-23, three of its ten findings,
    # verbatim but for the path (BASE).
    REPORT = (
        '[{"ident":"artipacked","desc":"credential persistence through GitHub A'
        'ctions artifacts","url":"https://docs.zizmor.sh/audits/#artipacked","d'
        'eterminations":{"confidence":"Low","severity":"Medium","persona":"Regu'
        'lar"},"locations":[{"symbolic":{"key":{"Local":{"verbatim_path":"BASE/'
        '.github/workflows/deploy.yml"}},"annotation":"does not set persist-cre'
        'dentials: false","route":{"route":[{"Key":"jobs"},{"Key":"deploy"},{"K'
        'ey":"steps"},{"Index":0}]},"feature_kind":"Normal","kind":"Primary"},"'
        'concrete":{"location":{"start_point":{"row":14,"column":8},"end_point"'
        ':{"row":16,"column":56},"offset_span":{"start":178,"end":274}},"featur'
        'e":"uses: actions/checkout@v4\\n        with:\\n          ref: ${{ githu'
        'b.event.pull_request.head.sha }}","comments":[]}}],"ignored":false,"fi'
        'xes":[{"title":"set persist-credentials: false","key":{"Local":{"verba'
        'tim_path":"BASE/.github/workflows/deploy.yml"}},"disposition":"unsafe"'
        '}]},{"ident":"excessive-permissions","desc":"overly broad permissions"'
        ',"url":"https://docs.zizmor.sh/audits/#excessive-permissions","determi'
        'nations":{"confidence":"High","severity":"High","persona":"Pedantic"},'
        '"locations":[{"symbolic":{"key":{"Local":{"verbatim_path":"BASE/.githu'
        'b/workflows/deploy.yml"}},"annotation":"uses write-all permissions","r'
        'oute":{"route":[{"Key":"permissions"}]},"feature_kind":"Normal","kind"'
        ':"Primary"},"concrete":{"location":{"start_point":{"row":8,"column":0}'
        ',"end_point":{"row":8,"column":22},"offset_span":{"start":92,"end":114'
        '}},"feature":"permissions: write-all","comments":[]}}],"ignored":false'
        ',"fixes":[]},{"ident":"unpinned-uses","desc":"unpinned action referenc'
        'e","url":"https://docs.zizmor.sh/audits/#unpinned-uses","determination'
        's":{"confidence":"High","severity":"High","persona":"Regular"},"locati'
        'ons":[{"symbolic":{"key":{"Local":{"verbatim_path":"BASE/.github/workf'
        'lows/deploy.yml"}},"annotation":"this step","route":{"route":[{"Key":"'
        'jobs"},{"Key":"deploy"},{"Key":"steps"},{"Index":1}]},"feature_kind":"'
        'Normal","kind":"Hidden"},"concrete":{"location":{"start_point":{"row":'
        '17,"column":8},"end_point":{"row":21,"column":31},"offset_span":{"star'
        't":283,"end":507}},"feature":"uses: aws-actions/configure-aws-credenti'
        'als@v4\\n        with:\\n          aws-access-key-id: ${{ secrets.AWS_AC'
        'CESS_KEY_ID }}\\n          aws-secret-access-key: ${{ secrets.AWS_SECRE'
        'T_ACCESS_KEY }}\\n          aws-region: us-east-1","comments":[]}},{"sy'
        'mbolic":{"key":{"Local":{"verbatim_path":"BASE/.github/workflows/deplo'
        'y.yml"}},"annotation":"action is not pinned to a hash (required by bla'
        'nket policy)","route":{"route":[{"Key":"jobs"},{"Key":"deploy"},{"Key"'
        ':"steps"},{"Index":1},{"Key":"uses"}]},"feature_kind":{"Subfeature":{"'
        'after":0,"fragment":{"Raw":"aws-actions/configure-aws-credentials@v4"}'
        '}},"kind":"Primary"},"concrete":{"location":{"start_point":{"row":17,"'
        'column":14},"end_point":{"row":17,"column":54},"offset_span":{"start":'
        '289,"end":329}},"feature":"aws-actions/configure-aws-credentials@v4","'
        'comments":[]}}],"ignored":false,"fixes":[]}]')

    def _tree(self, tmp_path):
        wf = tmp_path / ".github" / "workflows"
        wf.mkdir(parents=True, exist_ok=True)
        (wf / "deploy.yml").write_text(self.WORKFLOW, encoding="utf-8")
        return str(tmp_path)

    def _report(self, base, ignored=False):
        rows = json.loads(self.REPORT.replace("BASE", base))
        if ignored:
            rows[1]["ignored"] = True
            rows[1]["locations"][0]["concrete"]["comments"] = [
                "# zizmor: ignore[excessive-permissions]"]
        return json.dumps(rows)

    # -- reading the report ------------------------------------------------- #

    def test_the_real_report_reads_into_well_formed_findings(self, tmp_path):
        base = self._tree(tmp_path)
        got = {f.detail["rule"]: f for f in squawk.norm_zizmor(self._report(base), base)}
        assert sorted(got) == ["artipacked", "excessive-permissions", "unpinned-uses"]
        perms = got["excessive-permissions"]
        assert (perms.severity, perms.title, perms.path) == (
            "high", "Overly broad permissions", ".github/workflows/deploy.yml")
        assert perms.detail["line"] == 9 and perms.detail["evidence"] == "permissions: write-all"
        assert perms.detail["description"] == "overly broad permissions; uses write-all permissions"
        assert perms.detail["reference"] == "https://docs.zizmor.sh/audits/#excessive-permissions"
        assert got["artipacked"].detail["remediation"] == "set persist-credentials: false"
        assert got["artipacked"].detail["confidence"] == "Low"
        pin = got["unpinned-uses"]
        assert pin.detail["line"] == 18, "the primary location, not the hidden step before it"
        assert pin.detail["evidence"] == "aws-actions/configure-aws-credentials@v4"
        assert all(":" in f.identity and "/" not in f.identity.split(":")[-1]
                   for f in got.values())

    def test_a_clean_report_is_readable_and_another_shape_is_not(self):
        assert squawk.report_unreadable("zizmor", "[]") is None
        assert squawk.norm_zizmor("[]", "/x") == []
        why = squawk.report_unreadable("zizmor", '{"results": []}')
        assert why and "list" in why, why

    def test_a_step_added_above_does_not_make_a_finding_new(self, tmp_path):
        base = self._tree(tmp_path)
        before = {f.identity for f in squawk.norm_zizmor(self._report(base), base)}
        moved = json.loads(self._report(base))
        for row in moved:
            for loc in row["locations"]:
                loc["concrete"]["location"]["start_point"]["row"] += 3
        after = {f.identity for f in squawk.norm_zizmor(json.dumps(moved), base)}
        assert before == after

    def test_a_finding_the_workflow_suppresses_is_reported_and_marked(self, tmp_path):
        base = self._tree(tmp_path)
        got = {f.detail["rule"]: f for f in squawk.norm_zizmor(
            self._report(base, ignored=True), base)}
        perms = got["excessive-permissions"]
        assert perms.severity == "high", "a suppression does not lower the severity"
        assert perms.title.endswith("(suppressed in the workflow)")
        assert perms.detail["suppressed"] == "# zizmor: ignore[excessive-permissions]"

    def test_what_it_read_comes_from_its_log(self):
        log = (" INFO zizmor: zizmor v1.31.1\n"
               " WARN collect_inputs: zizmor::registry::input: failed to parse input: "
               "did not find expected node content at line 2 column 1\n"
               " INFO audit: zizmor: completed /r/.github/workflows/deploy.yml\n"
               " INFO audit: zizmor: completed /r/.github/workflows/test.yml\n")
        assert squawk.scanners._cov_zizmor("[]", "", log) == squawk.Coverage(
            2, "workflow files", 0, 1, "",
            ("/r/.github/workflows/deploy.yml", "/r/.github/workflows/test.yml"))
        assert squawk.scanners._cov_zizmor("[]", "", "").examined is None, (
            "no log: the files the stage handed it stand")

    # -- the command -------------------------------------------------------- #

    def test_the_builder_finds_workflows_and_actions_and_skips_the_rest(self, tmp_path):
        base = self._tree(tmp_path)
        (tmp_path / ".github" / "workflows" / "ci.yaml").write_text("on: push\n")
        (tmp_path / ".github" / "workflows" / "README.md").write_text("docs\n")
        (tmp_path / ".github" / "dependabot.yml").write_text("version: 2\n")
        (tmp_path / "actions" / "build").mkdir(parents=True)
        (tmp_path / "actions" / "build" / "action.yml").write_text("runs: {}\n")
        (tmp_path / "node_modules" / "x").mkdir(parents=True)
        (tmp_path / "node_modules" / "x" / "action.yml").write_text("runs: {}\n")
        (tmp_path / "config").mkdir()
        (tmp_path / "config" / "app.yml").write_text("a: 1\n")
        got = [os.path.relpath(p, base) for p in squawk.stages.workflow_files_in(base)]
        assert got == [os.path.join(".github", "workflows", "ci.yaml"),
                       os.path.join(".github", "workflows", "deploy.yml"),
                       os.path.join("actions", "build", "action.yml")], got

    def test_the_command_is_offline_unsuppressed_and_writes_nothing(self, tmp_path):
        base = self._tree(tmp_path)
        run = tmp_path / "ev" / "20261023T000000Z"
        ctx = squawk.RunContext(base, "repo", str(run), base)
        ctx.raw_path = str(run / "raw" / "zizmor.json")
        cmd, timeout = squawk.STAGES["zizmor"].build(ctx)
        assert cmd[0] == "zizmor" and timeout == 300
        for flag in ("--offline", "--no-config", "--no-ignores", "--no-exit-codes"):
            assert flag in cmd, flag
        assert cmd[cmd.index("--persona") + 1] == "auditor"
        assert cmd[cmd.index("--format") + 1] == "json"
        assert cmd[-1] == os.path.join(base, ".github", "workflows", "deploy.yml")
        assert not (tmp_path / "ev").exists(), "the builder wrote nothing"
        assert ctx.handed == squawk.Coverage(1, "workflow files", 0, 0, "")

    # -- through the engine ------------------------------------------------- #

    def _service(self):
        return squawk.Service("t", "T", "code", "repo", ("zizmor",), "instant", "")

    def test_a_tree_with_no_workflow_is_a_gap(self, tmp_path, monkeypatch):
        ran = []
        _patch_all(monkeypatch, "tool_path", lambda name: "/usr/bin/" + name)
        _patch_all(monkeypatch, "run_cmd", lambda *a, **k: ran.append(a) or (0, "[]", ""))
        (tmp_path / "app.py").write_text("print(1)\n")
        out = squawk.execute_service(self._service(), str(tmp_path), str(tmp_path / "ev"),
                                     str(tmp_path))
        res = out["results"][0]
        assert res.status == "gap", res
        assert res.detail == "no workflow files to read — nothing to run against", res.detail
        assert ran == [], "nothing was run"

    def test_the_engine_counts_what_zizmor_read_and_seals_it(self, tmp_path, monkeypatch):
        repo = tmp_path / "repo"
        repo.mkdir()
        base = self._tree(repo)
        log = " INFO audit: zizmor: completed %s/.github/workflows/deploy.yml\n" % base
        _patch_all(monkeypatch, "tool_path", lambda name: "/usr/bin/" + name)
        _patch_all(monkeypatch, "run_cmd",
                   lambda cmd, cwd, timeout, **_k: (0, self._report(base), log))
        root = tmp_path / "ev"
        out = squawk.execute_service(self._service(), base, str(root), base)
        res = out["results"][0]
        assert res.status == "ok", res
        assert res.detail == "3 finding(s) across 1 workflow files", res.detail
        assert squawk.verify_root(str(root))["exit"] == 0

    def test_against_the_real_zizmor(self, tmp_path):
        """The measured behaviour, where zizmor is installed: the dangerous
        trigger is found, a suppression comment does not hide it, and a second
        run diffs to nothing."""
        if not squawk.tool_path("zizmor"):
            pytest.skip("zizmor is not installed here; the stage is checked against "
                        "the real tool on a machine that has it")
        repo = tmp_path / "repo"
        repo.mkdir()
        base = self._tree(repo)
        wf = repo / ".github" / "workflows" / "deploy.yml"
        wf.write_text(self.WORKFLOW.replace(
            "  pull_request_target:",
            "  pull_request_target: # zizmor: ignore[dangerous-triggers]"))
        root = tmp_path / "ev"
        out = squawk.execute_service(self._service(), base, str(root), base)
        res = out["results"][0]
        rules = {f.detail["rule"]: f for f in res.findings}
        assert res.status == "ok" and "across 1 workflow files" in res.detail, res.detail
        assert "dangerous-triggers" in rules and rules["dangerous-triggers"].detail["suppressed"]
        assert {"excessive-permissions", "unpinned-uses", "secrets-outside-env"} <= set(rules)
        again = squawk.execute_service(self._service(), base, str(root), base)
        assert ({f.identity for f in again["results"][0].findings}
                == {f.identity for f in res.findings}), "a second run diffs to nothing"

    def test_it_is_registered_where_a_workflow_is_read(self):
        sc = squawk.SCANNERS["zizmor"]
        assert (sc.binary, sc.kind, sc.network) == ("zizmor", "iac", False)
        for svc in ("preflight", "compliance"):
            assert "zizmor" in squawk.SERVICES[svc].stages, svc
        assert "zizmor" not in squawk.SERVICES["baggage"].stages

    def test_its_retest_runs_the_same_audit_offline(self):
        f = {"scanner": "zizmor", "identity": "excessive-permissions:.github/workflows/d.yml:ab",
             "path": ".github/workflows/d.yml",
             "detail": {"rule": "excessive-permissions", "line": 9}}
        assert squawk.report.retest_for(f) == (
            "zizmor --offline --no-ignores --persona auditor <repo>/.github/workflows/d.yml: "
            "no excessive-permissions at line 9")



class TestSchemathesis:
    """Schemathesis through the registry (apiprobe): property-based testing of a
    RUNNING API from its OpenAPI schema. Its JSON run report lists each failing
    check with the operations it failed on; the operation count is the
    denominator, and a check that is not a crash is a conformance finding."""

    # Schemathesis 4.32.4 on a FastAPI target, 2026-10-24, trimmed to the keys
    # the normalizer and coverage read.
    REPORT = (
        '{"schemathesis_version":"4.32.4","exit_code":1,"operations":{"total"'
        ':8,"selected":8,"tested":8,"skipped":0,"errored":0},"test_cases":{"g'
        'enerated":293,"unique_failures":8},"failures":[{"type":"AllowHeaderM'
        'ismatch","code":"ST205","title":"Allow header mismatch","severity":"'
        'medium","count":2,"operations":["OPTIONS /documents","OPTIONS /docum'
        'ents/{document_id}"]},{"type":"UndefinedStatusCode","code":"ST103","'
        'title":"Undocumented status code","severity":"medium","count":6,"ope'
        'rations":["DELETE /documents/{document_id}","GET /documents/{documen'
        't_id}","GET /documents/{document_id}/export","POST /search","PUT /do'
        'cuments/{document_id}","Stateful tests"]}],"errors":[]}')

    def test_the_real_report_reads_into_one_finding_per_operation(self):
        got = {f.identity: f for f in squawk.norm_schemathesis(self.REPORT, "/b")}
        assert len(got) == 8
        assert {f.detail["rule"] for f in got.values()} == {"ST103", "ST205"}
        f = got["ST103:DELETE /documents/{document_id}"]
        assert f.severity == "medium" and f.title == "Undocumented status code"
        assert f.path == "/documents/{document_id}" and f.detail["method"] == "DELETE"
        assert f.detail["reference"].startswith("https://schemathesis")
        assert f.detail["description"] == (
            "Undocumented status code: on DELETE /documents/{document_id}")

    def test_a_step_that_is_not_an_operation_has_no_path(self):
        """A real report names its stateful phase as one of the operations."""
        got = {f.identity: f for f in squawk.norm_schemathesis(self.REPORT, "/b")}
        f = got["ST103:Stateful tests"]
        assert (f.path, f.detail["method"]) == ("", "")
        assert f.detail["evidence"] == "Stateful tests"

    def test_a_clean_report_is_readable_and_a_wrong_shape_is_not(self):
        clean = '{"operations":{"tested":8},"failures":[],"errors":[],"exit_code":0}'
        assert squawk.report_unreadable("schemathesis", clean) is None
        assert squawk.norm_schemathesis(clean, "/b") == []
        why = squawk.report_unreadable("schemathesis", '{"results": []}')
        assert why, why

    @staticmethod
    def _of(*failures):
        return squawk.norm_schemathesis(json.dumps(
            {"operations": {"tested": 3}, "errors": [], "exit_code": 1, "failures": [
                {"type": "x", "code": "ST103", "title": "Undocumented", "severity": sev,
                 "count": len(ops), "operations": ops} for sev, ops in failures]}), "/b")

    def test_one_more_failing_operation_leaves_the_others_as_they_were(self):
        before = {f.identity for f in self._of(("low", ["GET /b", "GET /a"]))}
        after = {f.identity for f in self._of(("low", ["GET /a", "GET /c", "GET /b"]))}
        assert before == {"ST103:GET /a", "ST103:GET /b"}
        assert after - before == {"ST103:GET /c"} and before <= after

    def test_a_check_that_names_no_operation_is_still_a_finding(self):
        [f] = self._of(("low", []))
        assert (f.identity, f.path, f.detail["description"]) == (
            "ST103:all", "", "Undocumented")

    @pytest.mark.parametrize("order", [("low", "high"), ("high", "low")])
    def test_two_entries_for_one_operation_are_one_finding_at_the_worse_severity(self, order):
        [f] = self._of(*((sev, ["GET /a"]) for sev in order))
        assert (f.identity, f.severity) == ("ST103:GET /a", "high")

    def test_a_server_error_is_never_softened_below_high(self):
        import json as _json
        raw = _json.dumps({"operations": {"tested": 5},
                           "failures": [{"type": "ServerError", "code": "ST500",
                                         "title": "Server error", "severity": "medium",
                                         "count": 3, "operations": ["GET /x"]}],
                           "errors": [], "exit_code": 1})
        assert squawk.norm_schemathesis(raw, "/b")[0].severity == "high"

    def test_coverage_counts_operations_and_a_zero_is_a_gap(self):
        import json as _json
        full = _json.dumps({"operations": {"tested": 8, "skipped": 1},
                            "failures": [], "errors": [{"x": 1}], "exit_code": 0})
        cov = squawk.scanners._cov_schemathesis(full)
        assert (cov.examined, cov.unit, cov.skipped, cov.errors) == (8, "API operations", 1, 1)
        zero = _json.dumps({"operations": {"tested": 0}, "failures": [], "errors": []})
        assert squawk.scanners._cov_schemathesis(zero).examined == 0
        assert squawk.scanners._cov_schemathesis("{}").examined is None

    def test_the_schema_url_appends_openapi_or_respects_a_given_schema(self):
        assert squawk.stages.schema_url("http://h:8099") == "http://h:8099/openapi.json"
        assert squawk.stages.schema_url("http://h:8099/") == "http://h:8099/openapi.json"
        assert squawk.stages.schema_url("http://h/custom.yaml") == "http://h/custom.yaml"
        assert squawk.stages.schema_url("http://h/openapi.json") == "http://h/openapi.json"

    def test_the_command_is_pinned_and_writes_its_report(self, tmp_path):
        run = tmp_path / "ev" / "20261024T000000Z"
        ctx = squawk.RunContext("http://127.0.0.1:8099", "url", str(run),
                                "http://127.0.0.1:8099")
        ctx.raw_path = str(run / "raw" / "schemathesis.json")
        cmd, _timeout = squawk.STAGES["schemathesis"].build(ctx)
        assert cmd[:3] == ["schemathesis", "run", "http://127.0.0.1:8099/openapi.json"]
        assert cmd[cmd.index("--checks") + 1] == "all"
        assert cmd[cmd.index("--report") + 1] == "json"
        # the report path is a bare name (cwd is the raw dir), not an absolute path
        assert cmd[cmd.index("--report-json-path") + 1] == "schemathesis.json"
        assert squawk.STAGES["schemathesis"].writes_report and squawk.STAGES["schemathesis"].cwd_raw
        assert not (tmp_path / "ev").exists(), "the builder wrote nothing"

    def _service(self):
        return squawk.Service("t", "T", "web", "url", ("schemathesis",), "instant", "")

    def test_the_engine_counts_operations_and_seals_the_report(self, tmp_path, monkeypatch):
        def fake_run(cmd, cwd, timeout, **_k):
            # schemathesis writes its report to the cwd (the raw dir); exit 1 = failures
            open(__import__("os").path.join(cwd, "schemathesis.json"), "w").write(self.REPORT)
            return 1, "", ""
        _patch_all(monkeypatch, "tool_path", lambda name: "/usr/bin/" + name)
        _patch_all(monkeypatch, "run_cmd", fake_run)
        monkeypatch.setattr(squawk.stages, "_http_probe", lambda *_a: {"location": ""})
        root = tmp_path / "ev"
        out = squawk.execute_service(self._service(), "http://127.0.0.1:8099",
                                     str(root), "http://127.0.0.1:8099")
        res = out["results"][0]
        assert res.status == "ok", res
        assert res.detail == "8 finding(s) across 8 API operations", res.detail
        assert squawk.verify_root(str(root))["exit"] == 0

    def test_it_is_registered_in_apiprobe(self):
        sc = squawk.SCANNERS["schemathesis"]
        assert (sc.binary, sc.kind, sc.network) == ("schemathesis", "dast", True)
        assert squawk.SERVICES["apiprobe"].stages == ("schemathesis",)
        assert squawk.SERVICES["apiprobe"].scope == "url"

    def test_its_retest_reruns_the_api_probe(self):
        f = {"scanner": "schemathesis", "identity": "ST103:GET /me", "path": "/me",
             "detail": {"rule": "ST103"}}
        assert squawk.report.retest_for(f) == (
            "squawk run apiprobe --target <url>: ST103 no longer reported")


class TestNoScannerReportsOnTheScan:
    """semgrep sent its maker the number of findings and which rules fired, and
    trivy its usage, after each run (watched through a proxy, 2026-12-24)."""

    @pytest.mark.parametrize("tool, said", [
        ("semgrep", {"SEMGREP_SEND_METRICS": "off"}),
        ("trivy", {"TRIVY_DISABLE_TELEMETRY": "true", "TRIVY_SKIP_VERSION_CHECK": "true"})])
    @pytest.mark.parametrize("before", [None, "on"])
    def test_the_child_is_told_not_to(self, tmp_path, monkeypatch, tool, said, before):
        """Through the real runner, whatever the caller's shell says."""
        for name in said:
            monkeypatch.delenv(name, raising=False)
            if before:
                monkeypatch.setenv(name, before)
        fake = tmp_path / tool
        fake.write_text("#!/bin/sh\nenv\n")
        fake.chmod(0o755)
        code, out, _err = squawk.run_cmd([str(fake), "scan"], str(tmp_path), 20)
        seen = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
        assert code == 0 and {k: seen.get(k) for k in said} == said
        assert seen["PATH"] == os.environ["PATH"], "the rest of the environment is kept"

    def test_another_tool_is_told_nothing(self, monkeypatch):
        for name in list(os.environ):
            if name.startswith(squawk.proc._OWN_SECRETS):
                monkeypatch.delenv(name)
        assert squawk.proc.child_env(["syft", "."]) is None

    def test_semgrep_can_run_with_its_reporting_off(self):
        """`--config auto` stops with an error when it is off, and `--metrics`
        given twice does too, so a profile's own must be the only one."""
        cmd, _budget = squawk.stage_semgrep(squawk.RunContext("/t", "repo", "", ""))
        assert "auto" not in cmd and not [a for a in cmd if a.startswith("--metrics")]
        assert cmd[:3] == ["semgrep", "--config", "p/default"]
