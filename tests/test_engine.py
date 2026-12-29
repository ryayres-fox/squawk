"""The run engine: stages, coverage verdicts, budgets and what a refused or
stopped tool says.
"""

import builtins
import inspect
import json
import os
import pathlib
import re
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from typing import ClassVar

import squawk

from support import (
    _fd,
    _patch_all,
    _rr,
    _sr,
)


class TestAChainedStageInheritsItsDenominator:
    """grype's denominator is not in grype's report — it is the SBOM syft
    wrote. Found by running `cargo` for the first time (2026-09-12): an image
    syft could not catalogue produced `syft: gap` and `grype: ok`, and the ok
    is the line a reader takes as the CVE answer."""

    @staticmethod
    def _ctx(tmp_path, sbom_body):
        ctx = squawk.RunContext("img", "image", str(tmp_path / "run"), "")
        if sbom_body is not None:
            path = tmp_path / "sbom.json"
            path.write_text(sbom_body, encoding="utf-8")
            ctx.artifacts["sbom"] = str(path)
        return ctx

    def test_an_empty_sbom_is_an_empty_denominator(self, tmp_path):
        cov = squawk.engine._upstream_coverage(
            self._ctx(tmp_path, json.dumps({"artifacts": [],
                                            "source": {"type": "image"}})), "sbom")
        assert cov is not None and cov.examined == 0, cov
        assert cov.unit == "packages"

    def test_a_real_sbom_lends_its_count(self, tmp_path):
        """The number grype had no way to publish, sitting in the file it read."""
        cov = squawk.engine._upstream_coverage(self._ctx(tmp_path, json.dumps(
            {"artifacts": [{"name": "libfoo", "version": "1.0"},
                           {"name": "libbar", "version": "2.0"}],
             "source": {"type": "image"}})), "sbom")
        assert cov is not None and cov.examined == 2, cov

    def test_no_artifact_at_all_lends_nothing(self, tmp_path):
        """grype with no SBOM is already a gap from the stage builder. A second
        reason on the same row would be two answers to one question."""
        assert squawk.engine._upstream_coverage(
            self._ctx(tmp_path, None), "sbom") is None

    def test_an_unreadable_sbom_is_unknown_not_empty(self, tmp_path):
        """An SBOM syft wrote in a shape we cannot parse is not an SBOM of zero
        packages. Lending a zero there would invent the denominator this
        refuses to invent anywhere else (I1)."""
        assert squawk.engine._upstream_coverage(
            self._ctx(tmp_path, "not json at all"), "sbom") is None

    def test_a_full_sbom_gives_grype_the_denominator_it_lacks(self, tmp_path):
        """A `customs` run printed:

            syft   ok 0 finding(s) across 500 packages
            grype  ok 12 finding(s) — tool publishes no coverage

        one line apart. grype examined those 500 packages, and the stage that
        found 12 CVEs in them was the only line on the page with no
        denominator at all."""
        rows = self._cargo(tmp_path, packages=500, matches=1)
        assert rows["grype"].status == "ok"
        assert "across 500 packages" in rows["grype"].detail, rows["grype"].detail
        assert "from the SBOM this stage read" in rows["grype"].detail
        assert "publishes no coverage" not in rows["grype"].detail

    def test_a_borrowed_denominator_says_it_was_borrowed(self, tmp_path):
        """A number a reader cannot trace is a number taken on trust. grype did
        not measure 500; syft did, and the line says so."""
        rows = self._cargo(tmp_path, packages=4, matches=0)
        assert "from the SBOM this stage read" in rows["grype"].detail

    def test_a_stage_with_its_own_coverage_keeps_it(self):
        """The guard. Inheriting must only fill a gap, never overwrite a count
        the tool measured itself.

        Driven through `_apply_coverage` rather than a whole run, because no
        stage today both reads an artifact and publishes its own coverage —
        grype is the only one that reads one, and it publishes none. A run-level
        test would assert nothing. This is the shape the rule has to hold for
        when a second chained stage arrives."""
        lent = squawk.Coverage(500, "packages", 0, 0, "")
        _status, detail, cov = squawk.engine._apply_coverage(
            "syft", json.dumps({"artifacts": [{"name": "a", "version": "1"}],
                                "source": {"type": "dir"}}),
            [], "ok", "0 finding(s)", inherited=lent)
        assert cov.examined == 1, "syft measured 1; the SBOM's 500 must not win"
        assert "across 1 packages" in detail, detail
        assert "from the SBOM this stage read" not in detail, detail

    def test_a_tool_with_no_coverage_takes_the_lent_one(self):
        """The same call, the other way round: gitleaks publishes no
        denominator, so a lent one fills the gap rather than being ignored."""
        lent = squawk.Coverage(500, "packages", 0, 0, "")
        _status, detail, cov = squawk.engine._apply_coverage(
            "grype", json.dumps({"matches": []}), [], "ok", "0 finding(s)",
            inherited=lent)
        assert cov.examined == 500
        assert "across 500 packages" in detail, detail
        assert "from the SBOM this stage read" in detail, detail

    @staticmethod
    def _cargo(tmp_path, packages, matches):
        """A whole `cargo` run with an SBOM of N packages and M CVE matches."""
        import contextlib
        import io as _io
        patch = pytest.MonkeyPatch()
        try:
            patch.setattr(squawk.core, "tool_path", lambda n: "/usr/bin/%s" % n)
            patch.setattr(squawk.engine, "tool_path", lambda n: "/usr/bin/%s" % n)
            out_by_tool = {
                "trivy": json.dumps({"Results": [
                    {"Target": "img", "Vulnerabilities": []}]}),
                "syft": json.dumps({
                    "artifacts": [{"name": "p%d" % i, "version": "1"}
                                  for i in range(packages)],
                    "source": {"type": "image"}}),
                "grype": json.dumps({"matches": [
                    {"vulnerability": {"id": "CVE-%d" % i, "severity": "High"},
                     "artifact": {"name": "p%d" % i, "version": "1"}}
                    for i in range(matches)]}),
            }
            patch.setattr(squawk.engine, "run_cmd",
                          lambda argv, *a, **k: (0, out_by_tool.get(argv[0], ""), ""))
            root = str(tmp_path / ("ev-%d-%d" % (packages, matches)))
            os.makedirs(root, exist_ok=True)
            buf = _io.StringIO()
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                outcome = squawk.execute_service(squawk.SERVICES["cargo"],
                                                 "img:1", root, str(tmp_path))
        finally:
            patch.undo()
        return {r.tool: r for r in outcome["results"]}

    def test_the_whole_run_says_it_on_the_grype_row(self, tmp_path):
        """End to end, because the helper being right is not the point — the
        ledger row a reader sees is."""
        rows = self._cargo(tmp_path, packages=0, matches=0)
        assert rows["syft"].status == "gap", "syft already caught the empty SBOM"
        assert rows["grype"].status == "gap", (
            "grype reported %s over an SBOM of zero packages: %s"
            % (rows["grype"].status, rows["grype"].detail))
        assert "examined 0 packages" in rows["grype"].detail, rows["grype"].detail
        assert "from the SBOM this stage read" in rows["grype"].detail


class TestCoverageVerdict:
    """The rule: findings == 0 AND examined == 0 is a gap, not ok."""

    def test_zero_over_zero_becomes_a_gap(self):
        status, detail, cov = squawk.engine._apply_coverage(
            "semgrep", '{"paths":{"scanned":[]},"errors":[]}', [], "ok",
            "0 finding(s)")
        assert status == "gap"
        assert "examined 0 files" in detail
        assert cov.examined == 0

    def test_zero_over_a_real_denominator_stays_ok(self):
        """The whole point: a real clean scan must not be flagged. This is the
        false-alarm that would teach the reader to ignore the signal."""
        status, detail, _cov = squawk.engine._apply_coverage(
            "semgrep", '{"paths":{"scanned":["a.py","b.py","c.py"]},"errors":[]}',
            [], "ok", "0 finding(s)")
        assert status == "ok"
        assert "across 3 files" in detail

    def test_findings_present_are_never_a_gap(self):
        fake = [squawk.Finding("semgrep", "x:1", "high", "t", "a.py")]
        status, _detail, _cov = squawk.engine._apply_coverage(
            "semgrep", '{"paths":{"scanned":[]},"errors":[]}', fake, "ok",
            "1 finding(s)")
        assert status == "ok", "a scanner that found something has coverage by definition"

    def test_unknown_coverage_leaves_the_verdict_alone(self):
        """A tool with no denominator (gitleaks) must not be gated on one."""
        status, detail, cov = squawk.engine._apply_coverage(
            "gitleaks", "[]", [], "ok", "0 finding(s)")
        assert status == "ok"
        assert cov.examined is None
        assert "across" not in detail

    def test_an_error_status_is_not_overwritten_by_coverage(self):
        status, _d, _c = squawk.engine._apply_coverage(
            "semgrep", '{"paths":{"scanned":[]}}', [], "error", "boom")
        assert status == "error", "coverage must not downgrade a real error to a gap"


class TestErrorChannel:
    """A tool that could not parse part of the tree is telling us the coverage
    is partial. The count was stored and never shown, which overstates what was
    examined. Surfaced now."""

    def test_an_error_that_names_no_file_is_counted_in_the_detail(self):
        """One that names its file is named: tests/test_whole_answers.py."""
        raw = '{"metrics":{"a.py":{},"b.py":{},"_totals":{}},' \
              '"errors":[{"reason":"syntax error"}],"results":[]}'
        _s, detail, cov = squawk.engine._apply_coverage("bandit", raw, [], "ok", "0 finding(s)")
        assert cov.errors == 1
        assert "1 unreadable" in detail, detail

    def test_a_clean_scan_says_nothing_about_errors(self):
        raw = '{"metrics":{"a.py":{},"_totals":{}},"errors":[],"results":[]}'
        _s, detail, _c = squawk.engine._apply_coverage("bandit", raw, [], "ok", "0 finding(s)")
        assert "unreadable" not in detail


class TestReviewFindings:
    """Regressions from the full review pass. Each reproduces a bug that was
    confirmed live before being fixed."""

    def test_fixing_a_correlation_does_not_raise_a_false_7600(self, tmp_path):
        """The correlation stage was appended only when something fired, so
        FIXING a toxic combination removed "correlation" from the ledger and
        the went-quiet check raised 7600, the loudest wrong answer, for doing
        the right thing. The stage is now always present."""
        root = tmp_path / "ev"
        svc = squawk.SERVICES["selfaudit"]
        outcome = squawk.execute_service(svc, "host", str(root), str(tmp_path))
        man = json.load(open(pathlib.Path(outcome["run_dir"]) / "manifest.json"))
        tools = [r["tool"] for r in man["ledger"]]
        assert "correlation" in tools, \
            "the correlation stage must appear even when nothing fired"

    def test_trivy_report_without_results_key_is_a_gap(self):
        """Real trivy OMITS Results when it scanned nothing, rather than
        emitting []. Requiring the key meant the defect-1 case still read as a
        clean ok. Measured against real trivy output."""
        raw = '{"SchemaVersion":2,"ArtifactName":"x","ArtifactType":"filesystem"}'
        cov = squawk.stage_coverage("trivy", raw)
        assert cov.examined == 0
        status, detail, _c = squawk.engine._apply_coverage("trivy", raw, [], "ok", "0")
        assert status == "gap" and "0 scan targets" in detail

    def test_not_a_trivy_report_is_still_unknown_not_zero(self):
        """The fix must not fabricate a denominator for non-trivy documents."""
        assert squawk.stage_coverage("trivy", '{"x":1}').examined is None

    def test_ok_to_gap_reports_once_in_7600(self, tmp_path):
        """An ok->gap transition produced two 7600 lines for one tool: the gap
        row plus the went-quiet diff. One condition, counted once now."""
        root = str(tmp_path)
        for rid, status in (("20260101T000000Z-repo", "ok"),
                            ("20260102T000000Z-repo", "gap")):
            d = os.path.join(root, rid)
            os.makedirs(d)
            json.dump([], open(os.path.join(d, "findings.json"), "w"))
            json.dump({}, open(os.path.join(d, "identities.json"), "w"))
            json.dump({"run_id": rid, "target": "t", "scope": "repo",
                       "service": "x",
                       "ledger": [{"tool": "semgrep", "mode": "auto",
                                   "status": status, "detail": "examined 0"}]},
                      open(os.path.join(d, "manifest.json"), "w"))
        man = next(r for r in squawk.list_runs(root)
                   if r["run_id"].startswith("20260102"))
        lines = [ln for r in squawk.squawk_check(root, man)
                 if r["code"] == "7600" for ln in r["detail"] if "semgrep" in ln]
        assert len(lines) == 1, lines

    def test_public_plus_versioning_only_does_not_claim_unencrypted(self):
        """CKV_AWS_21 is S3 versioning. With it in the crypto tuple, a public
        bucket with encryption fine but versioning off fired a finding titled
        'unencrypted', a false statement on the loud channel."""
        finds = [_fd("checkov", "CKV_AWS_20:main.tf:aws_s3_bucket.b", "main.tf"),
                 _fd("checkov", "CKV_AWS_21:main.tf:aws_s3_bucket.b", "main.tf")]
        ran = [_rr("checkov")]
        c = [x for x in squawk.correlate(finds, ran)
             if x["key"] == "public-unencrypted-store" and x["state"] == "fired"]
        assert c == [], "versioning-off is not unencrypted"

    def test_a_duplicated_tool_makes_the_differential_ambiguous_not_wrong(self):
        """A dict keyed by tool silently kept the LAST stage when a tool ran
        twice in one service, so the comparison used an arbitrary half of that
        tool's output. Ambiguous input now produces no signal rather than a
        wrong one."""
        dup = [_sr("trivy", 0), _sr("trivy", 4), _sr("grype", 9)]
        assert squawk.scanner_differential(dup) == []
        single = [_sr("trivy", 0), _sr("grype", 9)]
        assert len(squawk.scanner_differential(single)) == 1


class TestFindingsTriageAgree:
    """Findings and Triage must count the same. Both group by (scanner, rule)
    now; grouping Findings by the message text split one rule into several rows
    whenever its wording varied by match, which is where the 'says 3 here, 4 in
    triage' came from."""

    def _run(self, tmp_path):
        root = str(tmp_path / "ev")
        d = os.path.join(root, "20260101T000000Z")
        os.makedirs(os.path.join(d, "raw"), exist_ok=True)
        finds = [  # one rule, two matches with DIFFERENT messages
            {"scanner": "semgrep", "identity": "R:a.py:1", "severity": "medium",
             "title": "perm 0o700", "path": "a.py", "detail": {}},
            {"scanner": "semgrep", "identity": "R:b.py:2", "severity": "medium",
             "title": "perm 0o755", "path": "b.py", "detail": {}}]
        man = {"run_id": "20260101T000000Z", "service": "customs", "scope": "repo",
               "target": "/x", "service_label": "Customs (repo)", "not_covered": "",
               "counts": {"total": 2, "excluded": 0},
               "severities": {s: 0 for s in squawk.SEVERITY_ORDER}, "ledger": []}
        man["severities"]["medium"] = 2
        for name, o in (("manifest.json", man),
                        ("identities.json", {"semgrep": ["R:a.py:1", "R:b.py:2"]}),
                        ("findings.json", finds),
                        ("digest.json", {"run_id": man["run_id"]})):
            with open(os.path.join(d, name), "w") as fh:
                json.dump(o, fh)
        return root, man["run_id"]

    def test_findings_groups_one_rule_as_one_row(self, tmp_path):
        root, rid = self._run(tmp_path)
        html = squawk.view_findings(root, rid)
        assert "2 finding(s) in 1 group(s)" in html, \
            "a rule firing with two messages must still be one group"

    def test_triage_reports_the_same_count(self, tmp_path):
        root, rid = self._run(tmp_path)
        html = squawk.view_triage(root, rid)
        assert '"n": 2' in html, "triage must count the same two items for the rule"


class TestFindingsPolish:
    """A truncated title reads as deliberate, and a column that no instance in a
    group fills is not shown — an always-blank Method/Evidence column on a SAST
    finding read as broken."""

    def test_title_truncates_at_a_word_boundary_with_ellipsis(self):
        long = "one two three four five six seven eight nine ten eleven twelve " \
               "thirteen fourteen fifteen sixteen seventeen eighteen nineteen"
        t = squawk.scanners._title(long, 40)
        assert t.endswith("…")
        assert "  " not in t and not t[:-1].endswith(" ")
        assert len(t) <= 41

    def test_short_title_is_untouched(self):
        assert squawk.scanners._title("Weak hash") == "Weak hash"

    def test_title_collapses_whitespace(self):
        assert squawk.scanners._title("a\n  b   c") == "a b c"

    def _run(self, tmp_path, findings):
        root = str(tmp_path / "ev")
        d = os.path.join(root, "20260101T000000Z")
        os.makedirs(os.path.join(d, "raw"), exist_ok=True)
        man = {"run_id": "20260101T000000Z", "service": "s", "scope": "repo",
               "target": "/x", "service_label": "S", "not_covered": "",
               "counts": {"total": len(findings), "excluded": 0},
               "severities": {s: 0 for s in squawk.SEVERITY_ORDER}, "ledger": []}
        for f in findings:
            man["severities"][f["severity"]] += 1
        idents = {}
        for f in findings:
            idents.setdefault(f["scanner"], []).append(f["identity"])
        for name, o in (("manifest.json", man), ("identities.json", idents),
                        ("findings.json", findings),
                        ("digest.json", {"run_id": man["run_id"]})):
            with open(os.path.join(d, name), "w") as fh:
                json.dump(o, fh)
        return root, man["run_id"]

    def test_sast_group_hides_empty_method_and_evidence_columns(self, tmp_path):
        root, rid = self._run(tmp_path, [
            {"scanner": "semgrep", "identity": "R:a.py:1", "severity": "medium",
             "title": "x", "path": "a.py", "detail": {}}])
        html = squawk.view_findings(root, rid)
        assert "<th>Method</th>" not in html and "<th>Evidence</th>" not in html
        assert "<th>Path</th>" in html and "<th>Identity</th>" in html

    def test_dast_group_shows_method_and_evidence(self, tmp_path):
        root, rid = self._run(tmp_path, [
            {"scanner": "zap", "identity": "10011:/x:", "severity": "medium",
             "title": "y", "path": "/x",
             "detail": {"method": "GET", "evidence": "Set-Cookie: sid=1"}}])
        html = squawk.view_findings(root, rid)
        assert "<th>Method</th>" in html and "<th>Evidence</th>" in html


class TestShowYourWork:
    """A clean result must show what it looked at, or it is indistinguishable
    from a scan that never ran. A self-audit drops its passing checks from the
    findings on purpose; they still have to be visible somewhere."""

    def _clean_selfaudit(self, tmp_path):
        root = str(tmp_path / "ev")
        rid = "20260901T223945Z-host"
        d = os.path.join(root, rid)
        os.makedirs(os.path.join(d, "raw"), exist_ok=True)
        checks = [{"check": "logging", "area": "logging", "status": "ok",
                   "severity": "info", "title": "Logging is on", "detail": "log path"},
                  {"check": "clock-sync", "area": "time", "status": "ok",
                   "severity": "info", "title": "Clock synchronised", "detail": "NTP"}]
        with open(os.path.join(d, "raw", "selfaudit.json"), "w") as fh:
            json.dump({"counts": {"ok": 2, "gap": 0, "unknown": 0},
                       "checks": checks}, fh)
        man = {"run_id": rid, "service": "selfaudit", "scope": "host",
               "target": "kali", "service_label": "Instrument check",
               "not_covered": "", "counts": {"total": 0, "excluded": 0},
               "severities": {s: 0 for s in squawk.SEVERITY_ORDER},
               "ledger": [{"tool": "selfaudit", "mode": "host", "status": "ok",
                           "detail": "2 ok", "evidence": "raw/selfaudit.json",
                           "coverage": {"examined": 2, "unit": "checks",
                                        "skipped": 0, "errors": 0, "note": ""}}]}
        for name, o in (("manifest.json", man), ("identities.json", {}),
                        ("findings.json", []), ("digest.json", {"run_id": rid})):
            with open(os.path.join(d, name), "w") as fh:
                json.dump(o, fh)
        return root, rid

    def test_clean_selfaudit_shows_its_passing_checks(self, tmp_path):
        root, rid = self._clean_selfaudit(tmp_path)
        html = squawk.view_findings(root, rid)
        assert "Instrument checks" in html
        assert "Clock synchronised" in html and "Logging is on" in html
        assert "examined 2 checks" in html
        assert "only because it looked" in html

    def test_coverage_panel_omits_instrument_block_for_non_selfaudit(self, tmp_path):
        root, _ = self._clean_selfaudit(tmp_path)
        man = squawk.list_runs(root)[0]
        man["ledger"] = [{"tool": "semgrep", "status": "ok", "evidence": "",
                          "coverage": {"examined": 9, "unit": "files",
                                       "skipped": 0, "errors": 0, "note": ""}}]
        panel = squawk.coverage_panel(man)
        assert "What ran" in panel and "examined 9 files" in panel
        assert "Instrument checks" not in panel

    def _overview_target(self, tmp_path, rid, ledger, total=0):
        root = str(tmp_path / "ev")
        d = os.path.join(root, rid)
        os.makedirs(os.path.join(d, "raw"), exist_ok=True)
        tdir = tmp_path / ("target-" + rid[-4:])
        tdir.mkdir(exist_ok=True)   # a real directory, or the overview demotes it as vanished
        man = {"run_id": rid, "service": "customs", "scope": "repo",
               "target": str(tdir), "service_label": "C", "not_covered": "",
               "counts": {"total": total, "excluded": 0},
               "severities": {s: 0 for s in squawk.SEVERITY_ORDER}, "ledger": ledger}
        for name, o in (("manifest.json", man), ("identities.json", {}),
                        ("findings.json", []), ("digest.json", {"run_id": rid})):
            with open(os.path.join(d, name), "w") as fh:
                json.dump(o, fh)
        return root

    def test_overview_does_not_call_a_gap_run_clean(self, tmp_path):
        """A target with no findings whose run examined nothing is a gap, not a
        clean result — the false all-clear this whole tool exists to refuse."""
        ok = [{"tool": "semgrep", "status": "ok",
               "coverage": {"examined": 10, "unit": "files", "skipped": 0,
                            "errors": 0, "note": ""}}]
        gap = [{"tool": "trivy", "status": "gap",
                "coverage": {"examined": 0, "unit": "targets", "skipped": 0,
                             "errors": 0, "note": ""}}]
        self._overview_target(tmp_path, "20260101T000000Z-aaaa", ok)
        root = self._overview_target(tmp_path, "20260102T000000Z-bbbb", gap)
        html = squawk.view_overview(root)
        assert "clean" in html, "the genuinely clean target still reads clean"
        assert "did not fully scan" in html, "the gap run must not read as clean"
        assert ">gap</span>" in html


class TestAScanSaysItIsNotStuck:
    """A forty-minute active probe showed a spinner and nothing else, so an
    operator could not tell a working scan from a hung one (field report,
    2026-09-07). What is honestly knowable while a scanner runs is elapsed
    time and the bound it is running under — never a percentage, because no
    scanner here publishes progress and a bar that advanced on a guess would
    be a denominator nobody measured."""

    @staticmethod
    def _job(stages):
        job = squawk.Job("job1", squawk.SERVICES["activeprobe"], "http://127.0.0.1:3000")
        job.on_progress({"phase": "run", "run_dir": "/ev/r", "run_id": "r"})
        for st in stages:
            job.on_progress({"phase": "start", "i": 1, "n": 1,
                             "tool": st["tool"], "mode": "active"})
            if "timeout" in st:
                job.on_progress({"phase": "budget", "tool": st["tool"], "mode": "active",
                                 "timeout": st["timeout"],
                                 "timeout_from": st.get("timeout_from", "built-in")})
            if "status" in st:
                job.on_progress({"phase": "done", "i": 1, "n": 1, "tool": st["tool"],
                                 "mode": "active", "status": st["status"],
                                 "detail": st["detail"], "elapsed": st.get("elapsed")})
        return job

    def test_a_running_stage_shows_elapsed_against_the_budget_it_actually_has(self):
        job = self._job([{"tool": "zap", "timeout": 7200,
                          "timeout_from": "[services.activeprobe]"}])
        job.stages[0]["started_at"] = time.time() - 900       # fifteen minutes in
        html = squawk.view_job(job, "/ev")
        assert html.count("15m 00s") == 1, "the elapsed is stated once, not twice"
        assert "15m 00s of the 2h 00m budget" in html, html[:1200]
        assert "[services.activeprobe]" in html, "where the budget came from"
        assert "time against the budget" in html and "not work done" in html
        assert "usually ~20-60min" in html, "the expectation, before the wait"
        assert "<div class='bar'" in html
        assert "width:12.5%" in html, "900 of 7200 seconds"

    def test_there_is_no_bar_until_the_stage_says_what_its_budget_is(self):
        """A stage that has not started its subprocess has no bound to show,
        and an empty bar implying one would be the invention this refuses."""
        job = self._job([{"tool": "zap"}])
        job.stages[0]["started_at"] = time.time() - 30
        html = squawk.view_job(job, "/ev")
        assert "<div class='bar'" not in html and "budget" not in html.split("<p class")[0]
        assert "running…" in html
        assert "30s" in html, "with no bound to show, the elapsed still stands alone"

    def test_the_bar_stops_at_full_rather_than_running_past_it(self):
        job = self._job([{"tool": "zap", "timeout": 60}])
        job.stages[0]["started_at"] = time.time() - 600
        html = squawk.view_job(job, "/ev")
        assert "width:100.0%" in html, "a bar past its own end reads as broken"

    def test_a_finished_stage_keeps_the_time_it_took(self):
        job = self._job([{"tool": "zap", "timeout": 7200, "status": "ok",
                          "detail": "161 finding(s) across 318 URLs", "elapsed": 2292.0}])
        assert job.stages[0]["elapsed"] == 2292.0
        assert job.stage_elapsed(job.stages[0]) == 2292.0
        job.stages[0]["status"] = "running"    # render the row as still running
        assert "38m 12s" in squawk.view_job(job, "/ev")

    def test_the_engine_announces_the_budget_before_the_wait_and_records_what_it_took(
            self, tmp_path, monkeypatch):
        events = []
        _patch_all(monkeypatch, "tool_path", lambda name: "/bin/" + name)
        _patch_all(monkeypatch, "run_cmd", lambda cmd, cwd, timeout, **_k: (0, "{}", ""))
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / "Dockerfile").write_text("FROM ubuntu:latest\n")
        (repo / ".github" / "workflows").mkdir(parents=True)
        (repo / ".github" / "workflows" / "ci.yml").write_text("on: push\n")
        ev = tmp_path / "ev"
        ev.mkdir()
        (ev / "squawk.toml").write_text("[services.compliance]\nstage_timeout = 321\n")
        out = squawk.execute_service(squawk.SERVICES["compliance"], str(repo), str(ev),
                                     str(repo), progress=events.append)
        budgets = [e for e in events if e["phase"] == "budget"]
        assert [(b["tool"], b["timeout"], b["timeout_from"]) for b in budgets] == [
            ("checkov", 321, "[services.compliance]"),
            ("trivy", 321, "[services.compliance]"),
            ("hadolint", 321, "[services.compliance]"),
            ("zizmor", 321, "[services.compliance]")]
        # the budget is announced before the stage's own result, not after it
        assert events.index(budgets[0]) < next(
            i for i, e in enumerate(events) if e["phase"] == "done")
        assert all(e.get("elapsed") is not None
                   for e in events if e["phase"] == "done"), events
        man = next(m for m in squawk.list_runs(str(ev)) if m["run_id"] == out["run_id"])
        rows = {r["tool"]: r for r in man["ledger"]}
        assert isinstance(rows["checkov"]["ran"]["elapsed"], float)
        panel = squawk.coverage_panel(man)
        assert "of 5m 21s" in panel, "the run page keeps it, worded as the job page did"
        assert "of 321 s" not in panel, "one number in one hand, not two"

    def test_an_internal_stage_is_timed_too_and_shows_no_budget(self, tmp_path):
        """recon, skillaudit and selfaudit run in-process: no subprocess, so
        no bound to show — but they take real time and saying nothing about a
        stage that ran hides that it did."""
        ev = tmp_path / "ev"
        events = []
        out = squawk.execute_service(squawk.SERVICES["selfaudit"], "host", str(ev),
                                     str(tmp_path), progress=events.append)
        assert [e for e in events if e["phase"] == "budget"] == [], "no subprocess, no bound"
        done = [e for e in events if e["phase"] == "done"]
        assert done and all(e["elapsed"] is not None for e in done), done
        man = next(m for m in squawk.list_runs(str(ev)) if m["run_id"] == out["run_id"])
        ran = next(r for r in man["ledger"] if r["tool"] == "selfaudit")["ran"]
        assert ran["internal"] is True and ran.get("timeout") is None
        assert "in-process</span>" in squawk.coverage_panel(man)

    def test_a_stage_that_could_not_run_announces_no_budget(self, tmp_path, monkeypatch):
        """It never started a subprocess, so it has no bound and no duration.
        Showing one would say a scan happened."""
        events = []
        _patch_all(monkeypatch, "tool_path", lambda name: None)
        repo = tmp_path / "repo"
        repo.mkdir()
        squawk.execute_service(squawk.SERVICES["compliance"], str(repo), str(tmp_path / "ev"),
                               str(repo), progress=events.append)
        assert [e for e in events if e["phase"] == "budget"] == []
        assert all(e.get("elapsed") is None for e in events if e["phase"] == "done")

    def test_the_cli_says_how_long_to_expect_and_how_long_it_took(self, tmp_path, capsys):
        squawk.main(["run", "selfaudit", "--evidence", str(tmp_path / "ev")])
        out = capsys.readouterr().out
        assert "usually %s" % squawk.SERVICES["selfaudit"].rough_time in out, out
        assert re.search(r"\[1/1\].*·  \d+[smh]", out), out
        assert re.search(r"\nRun \S+  ·  \d+[smh]", out), out

    def test_the_duration_reads_at_a_glance(self):
        assert squawk.human_seconds(0) == "0s"
        assert squawk.human_seconds(42.4) == "42s"
        assert squawk.human_seconds(59.6) == "1m 00s"
        assert squawk.human_seconds(432) == "7m 12s"
        assert squawk.human_seconds(3781) == "1h 03m"


class TestATimeoutNamesItsBudget:
    """The first real Security Hub read hit the built-in ten minutes and said
    only `timed out after 600s` — true, and it left the reader to work out
    that the number is a setting."""

    def test_it_names_the_setting_the_section_and_a_value(self, tmp_path, monkeypatch):
        _patch_all(monkeypatch, "tool_path", lambda name: "/usr/bin/" + name)
        _patch_all(monkeypatch, "run_cmd",
                   lambda cmd, cwd, timeout, **_k: (124, "", "timed out after %ss" % timeout))
        ev = str(tmp_path / "ev")
        out = squawk.execute_service(squawk.SERVICES["cloudaws"], "000000000000",
                                     ev, str(tmp_path))
        man = next(m for m in squawk.list_runs(ev) if m["run_id"] == out["run_id"])
        detail = next(r["detail"] for r in man["ledger"] if r["tool"] == "awscli")
        assert detail.startswith("timed out after 600s")
        assert "that is stage_timeout" in detail
        # Scoped to the SCANNER. `[services.<svc>]` covers every stage in the
        # service, so a run with two timeouts printed two different values for
        # one key — see TestTheAdviceRaisesTheStageThatAsked.
        assert "[scanners.awscli] stage_timeout = 3600" in detail, detail

    def test_the_advice_raises_the_stage_that_asked(self, tmp_path, monkeypatch):
        """gitleaks and semgrep both timed
        out in one preflight, and each printed `[services.preflight]
        stage_timeout` with a DIFFERENT value — 5400 and 7200, for the same
        key. Following either gives bandit ninety minutes to do seven seconds
        of work; following both is impossible.

        `[scanners.<tool>]` is the most specific table a profile has and beats
        the service, so the advice raises the one stage that asked."""
        _patch_all(monkeypatch, "tool_path", lambda name: "/usr/bin/" + name)
        _patch_all(monkeypatch, "run_cmd",
                   lambda cmd, cwd, timeout, **_k: (124, "", "timed out after %ss" % timeout))
        ev = str(tmp_path / "ev")
        out = squawk.execute_service(squawk.SERVICES["preflight"], str(tmp_path),
                                     ev, str(tmp_path))
        man = next(m for m in squawk.list_runs(ev) if m["run_id"] == out["run_id"])
        timed = {r["tool"]: r["detail"] for r in man["ledger"]
                 if "that is stage_timeout" in (r.get("detail") or "")}
        assert len(timed) > 1, "need two timed-out stages to show the clash"
        for tool, detail in timed.items():
            assert "[scanners.%s]" % tool in detail, (tool, detail)
            assert "[services." not in detail, (
                "%s sent the reader to a key shared with every other stage: %s"
                % (tool, detail))
        # And the values genuinely differ, which is what made one shared key wrong.
        values = {d.split("stage_timeout = ")[1].split(")")[0] for d in timed.values()}
        assert len(values) > 1, values

    def test_a_stage_that_failed_some_other_way_is_left_alone(self, tmp_path, monkeypatch):
        _patch_all(monkeypatch, "tool_path", lambda name: "/usr/bin/" + name)
        _patch_all(monkeypatch, "run_cmd", lambda cmd, cwd, timeout, **_k: (1, "", "boom"))
        ev = str(tmp_path / "ev")
        out = squawk.execute_service(squawk.SERVICES["cloudaws"], "000000000000",
                                     ev, str(tmp_path))
        man = next(m for m in squawk.list_runs(ev) if m["run_id"] == out["run_id"])
        detail = next(r["detail"] for r in man["ledger"] if r["tool"] == "awscli")
        assert "stage_timeout" not in detail, detail


class TestAStageIsTimedOnTheClockItsBudgetUses:
    """On a laptop that slept overnight:

        semgrep  !! timed out after 7200s  ·  and it took a further 9h 29m to
        stop, so the stage ran 11h 29m in all

    The stage had not overrun by a second. `subprocess` computes its timeout
    deadline with `time.monotonic`, which on darwin is `mach_absolute_time()`
    and does not advance while the machine is asleep. The elapsed was measured
    with `time.time()`, which does, so the run reported nine and a half hours of
    sleep as time the scanner spent refusing to die.

    An elapsed on one clock against a budget on another is a claim about a
    control that was never measured — and this one said the control had failed.
    """

    @staticmethod
    def _run(tmp_path, monkeypatch, wall_jump, real_overrun=0.0):
        """One stage that times out, with the wall clock jumping `wall_jump`
        seconds during it and the monotonic clock advancing `real_overrun`."""
        import itertools
        mono = itertools.count(1000.0, real_overrun)
        wall = itertools.count(5000.0, wall_jump)
        _patch_all(monkeypatch, "tool_path", lambda name: "/usr/bin/" + name)
        _patch_all(monkeypatch, "run_cmd",
                   lambda cmd, cwd, timeout, **_k: (124, "", "timed out after %ss" % timeout))
        monkeypatch.setattr(squawk.engine.time, "monotonic", lambda: next(mono))
        monkeypatch.setattr(squawk.engine.time, "time", lambda: next(wall))
        ev = str(tmp_path / "ev")
        out = squawk.execute_service(squawk.SERVICES["cloudaws"], "000000000000",
                                     ev, str(tmp_path))
        man = next(m for m in squawk.list_runs(ev) if m["run_id"] == out["run_id"])
        return next(r["detail"] for r in man["ledger"] if r["tool"] == "awscli")

    def test_a_sleeping_machine_is_not_reported_as_an_overrun(self, tmp_path,
                                                              monkeypatch):
        """The wall clock jumps nine hours; the monotonic clock does not move.
        Nothing overran, so nothing is claimed."""
        detail = self._run(tmp_path, monkeypatch, wall_jump=34140.0)
        assert detail.startswith("timed out after 600s"), detail
        assert "took a further" not in detail, detail
        assert "in all" not in detail, detail

    def test_a_real_overrun_is_still_reported(self, tmp_path, monkeypatch):
        """The guard. Fixing the clock must not silence the case the clause was
        written for: a scanner that ignores SIGTERM really does cost the grace
        period, and that is measured on the monotonic clock too."""
        detail = self._run(tmp_path, monkeypatch, wall_jump=0.0,
                           real_overrun=630.0)
        assert "took a further" in detail, detail

    def test_the_engine_reads_the_same_clock_subprocess_does(self):
        """The claim in one assertion, against the standard library rather than
        against a comment: whatever `subprocess` uses for its deadline is what
        a stage must be timed with."""
        import subprocess as sp
        source = inspect.getsource(sp.Popen._remaining_time)
        assert "_time()" in source
        assert sp._time is time.monotonic, sp._time
        engine_src = inspect.getsource(squawk.engine._run_one_stage)
        assert "time.time() - started" not in engine_src, engine_src[:200]
        assert "time.monotonic() - started" in engine_src


class TestAToolThatRefusedTheCommandSaysWhatItRefused:
    """checkov would not take a flag and the run said:

        [1/2] checkov directory … !! usage: checkov [-h] [-v] [--support]
              [-d DIRECTORY] [--add-check]  ·  37 more line(s) in raw/checkov.err

    The sentence naming WHICH flag was in the 38th line of a file the reader
    had to go open. A tool that refused the command names what it refused, and
    argparse -- which checkov, semgrep, bandit and the rest are built on --
    puts a usage banner first and the reason last."""

    ERR = ("usage: checkov [-h] [-v] [--support] [-d DIRECTORY] [--add-check]\n"
           "               [--file FILE] [--skip-path SKIP_PATH]\n"
           "checkov: error: unrecognized arguments: --compact\n")

    def test_the_reason_is_read_from_the_end(self):
        got = squawk.engine._refusal(self.ERR)
        assert got == "checkov refused the command: unrecognized arguments: --compact"
        assert "usage:" not in got

    def test_noise_is_not_a_refusal(self):
        """Kept narrow on purpose: a scanner that merely mentions the word
        must not hijack the summary."""
        for text in ("", "just some output\nand more",
                     "an error: occurred somewhere",
                     "ERROR something went wrong",
                     "Traceback (most recent call last):"):
            assert squawk.engine._refusal(text) == "", text

    def test_the_last_refusal_wins(self):
        """Two programs in one pipeline; the one that stopped is the last to
        speak."""
        got = squawk.engine._refusal(
            "wrapper: error: first\nusage: inner [-h]\ninner: error: second")
        assert "inner refused the command: second" == got

    def test_checkov_asks_for_json_and_nothing_else(self):
        """`--compact` and `--quiet` are documented as "in case of CLI output"
        and this asks for JSON, so they never changed the answer -- and one of
        them is what a real checkov refused. A flag that changes nothing can
        only fail."""
        class Ctx:
            target = "a-target"
            profile = None
            service = "compliance"
        cmd, _timeout = squawk.stage_checkov(Ctx())
        assert cmd == ["checkov", "--directory=a-target", "-o", "json"]
        assert "--compact" not in cmd and "--quiet" not in cmd

    def test_a_refusal_reaches_the_stage_detail(self, tmp_path, monkeypatch):
        """The unit is not the point; the sentence on the run is."""
        monkeypatch.setattr(squawk.engine, "tool_path",
                            lambda _n: "/usr/bin/checkov")
        monkeypatch.setattr(squawk.engine, "run_cmd",
                            lambda *_a, **_k: (2, "", self.ERR))
        out = squawk.execute_service(squawk.SERVICES["compliance"],
                                     str(tmp_path), str(tmp_path),
                                     str(tmp_path))
        row = next(r for r in out["results"] if r.tool == "checkov")
        # Not "refused the command" any more, and correctly so: `--compact` is
        # no longer a flag this tool passes, so a checkov that refuses it is
        # refusing something that reached it some other way. The sharper
        # sentence is `TestArgumentsThisRunDidNotPass`; what this test holds is
        # that the usage banner is not what the reader gets.
        assert "refused" in row.detail
        assert "--compact" in row.detail
        assert not row.detail.startswith("usage:")
        assert "usage: checkov" not in row.detail


class TestArgumentsThisRunDidNotPass:
    """checkov refused flags this tool never passed:

        --example-flag=value --another-flag=True ...

    Squawk builds four tokens: `checkov -d <target> -o json`. Flags like those
    come from a `.checkov.yaml` in the tree being SCANNED, which checkov reads
    itself and turns into argv — reproduced against checkov 3.2.459. The
    message read as though this tool had passed them, and the first thing a
    reader would do is go hunting through code that does not contain them."""

    OURS: ClassVar[list] = ["checkov", "-d", "/t", "-o", "json"]
    THEIRS = ("checkov: error: unrecognized arguments: "
              "--example-flag=value --another-flag=True")

    def test_it_says_the_arguments_are_not_ours(self):
        got = squawk.engine._refusal(self.THEIRS, self.OURS)
        assert "refused arguments this run did not pass" in got
        assert "the command was `checkov -d /t -o json`" in got

    def test_it_names_where_they_came_from(self):
        """Pointing at the file is the difference between a reader fixing it
        and a reader searching for it."""
        got = squawk.engine._refusal(self.THEIRS, self.OURS)
        assert ".checkov.yaml" in got

    def test_it_names_the_remedy_not_only_the_cause(self):
        """Naming the file left the reader with a diagnosis and no move. On a
        repository with its own checkov configuration this takes checkov out of `preflight` AND
        `compliance` on every run — two services down to a coverage gap until
        somebody worked out what to do. Measured against checkov 3.2.459:
        `--config-file` does not override the tree's file and the working
        directory makes no difference, so there is no flag this tool can add
        and the file itself is the only remedy."""
        got = squawk.engine._refusal(self.THEIRS, self.OURS)
        assert "--config-file does not override it" in got, got
        assert "or the file has to go" in got, got

    def test_a_tool_with_no_known_remedy_says_nothing_extra(self):
        """The remedy is per-tool knowledge, verified against that tool. A
        guess appended to every refusal would be advice nobody checked."""
        got = squawk.engine._refusal(
            "semgrep: error: unrecognized arguments: --invented",
            ["semgrep", "--config", "auto", "/t"])
        assert "refused arguments this run did not pass" in got
        assert "does not override" not in got, got

    def test_an_argument_that_is_ours_is_still_ours(self):
        """The fix must not let this tool blame a target for its own flag."""
        got = squawk.engine._refusal(
            "checkov: error: unrecognized arguments: --compact",
            ["checkov", "-d", "/t", "-o", "json", "--compact"])
        assert "did not pass" not in got
        assert got == "checkov refused the command: unrecognized arguments: --compact"

    def test_the_flag_is_matched_without_its_value(self):
        """A flag can be refused as `--x=1` and passed as `--x 1`."""
        got = squawk.engine._refusal(
            "tool: error: unrecognized arguments: --config=auto",
            ["tool", "--config", "auto"])
        assert "did not pass" not in got

    def test_a_refusal_that_is_not_about_arguments_is_unchanged(self):
        got = squawk.engine._refusal(
            "semgrep: error: argument --config: expected one argument",
            ["semgrep", "--config"])
        assert got == ("semgrep refused the command: argument --config: "
                       "expected one argument")

    def test_an_unknown_tool_still_says_something_true(self):
        got = squawk.engine._refusal(
            "widget: error: unrecognized arguments: --zzz", ["widget", "-x"])
        assert "configuration the tool read itself" in got
        assert ".checkov" not in got


class TestALongStageSaysHowLongItMay:
    """"semgrep is still running and has been for some time." The start line
    said which stage; the number that answers "is it slow or is it stuck?" was
    left to the run page, and the run page is not
    where a person sits while semgrep takes twenty minutes on a large tree."""

    def test_the_budget_reaches_the_terminal(self, capsys, monkeypatch,
                                             tmp_path):
        monkeypatch.setattr(squawk.engine, "tool_path",
                            lambda _n: "/usr/bin/" + _n)
        monkeypatch.setattr(squawk.engine, "run_cmd",
                            lambda *_a, **_k: (0, "{}", ""))
        squawk.cli.main(["--run", "compliance", "--repo", str(tmp_path),
                         "--evidence", str(tmp_path / "ev")])
        printed = capsys.readouterr().out
        assert "≤15m 00s" in printed, printed[:400]

    def test_it_is_the_stages_own_budget_not_a_constant(self, tmp_path,
                                                        capsys, monkeypatch):
        """A profile that raises the budget has to raise the number on
        screen, or the number is decoration."""
        ev = tmp_path / "ev"
        ev.mkdir()
        (ev / "squawk.toml").write_text(
            "[services.compliance]\nstage_timeout = 4200\n", encoding="utf-8")
        monkeypatch.setattr(squawk.engine, "tool_path",
                            lambda _n: "/usr/bin/" + _n)
        monkeypatch.setattr(squawk.engine, "run_cmd",
                            lambda *_a, **_k: (0, "{}", ""))
        squawk.cli.main(["--run", "compliance", "--repo", str(tmp_path),
                         "--evidence", str(ev)])
        assert "≤1h 10m" in capsys.readouterr().out
class TestTheBudgetIsWhatItWasAllowedNotWhatItTook:
    """A preflight run printed:

        [2/5] semgrep auto … ≤20m 00s !! timed out after 1200s  ·  27m 04s

    Seven minutes past the budget the same line had just named. The budget
    bounds the SCAN; stopping the scanner is extra, and a line that prints the
    budget as though it were the elapsed is a claim about a control that did
    not hold."""

    @staticmethod
    def _ignores_sigterm():
        return ("import signal,sys,time\n"
                "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                "time.sleep(40)\n")

    def test_a_scanner_that_will_not_die_costs_more_than_its_budget(self):
        """The mechanism, measured rather than argued: SIGTERM, the grace
        period, then SIGKILL."""
        start = time.time()
        code, _out, err = squawk.proc.run_cmd(
            [sys.executable, "-c", self._ignores_sigterm()], None, 3)
        took = time.time() - start
        assert code == 124 and "timed out after 3s" in err
        assert took >= 3 + squawk.proc.CHILD_GRACE_SECONDS - 0.5, took

    def test_the_stage_says_what_it_actually_took(self, tmp_path, monkeypatch):
        monkeypatch.setattr(squawk.engine, "tool_path",
                            lambda _n: sys.executable)
        monkeypatch.setitem(
            squawk.STAGES, "bandit",
            squawk.StageSpec("bandit", "recursive",
                             lambda _c: ([sys.executable, "-c",
                                          self._ignores_sigterm()], 3)))
        root = tmp_path / "ev"
        root.mkdir()
        out = squawk.execute_service(
            squawk.Service("t", "T", "code", "repo", ("bandit",), "instant", ""),
            str(tmp_path), str(root), str(tmp_path))
        detail = out["results"][0].detail
        assert "timed out after 3s" in detail, detail
        assert "took a further" in detail, detail
        assert "the stage ran 8s in all" in detail or "ran 7s in all" in detail, \
            detail

    def test_a_stage_that_stops_promptly_says_nothing_extra(self, tmp_path,
                                                            monkeypatch):
        """The slack exists so the ordinary cost of stopping a child does not
        become a sentence on every timeout."""
        monkeypatch.setattr(squawk.engine, "tool_path",
                            lambda _n: sys.executable)
        monkeypatch.setitem(
            squawk.STAGES, "bandit",
            squawk.StageSpec("bandit", "recursive",
                             lambda _c: ([sys.executable, "-c",
                                          "import time; time.sleep(40)"], 2)))
        root = tmp_path / "ev"
        root.mkdir()
        out = squawk.execute_service(
            squawk.Service("t", "T", "code", "repo", ("bandit",), "instant", ""),
            str(tmp_path), str(root), str(tmp_path))
        detail = out["results"][0].detail
        assert "timed out after 2s" in detail
        assert "took a further" not in detail, detail

    def test_the_slack_is_named_not_a_literal(self):
        assert squawk.engine.STOP_SLACK_SECONDS > 0


class TestARefusalIsKnownEvenWhenTheStderrFileIsNot:
    """The refusal was computed inside the block that writes
    the `.err` file, so an OSError writing that file lost it and the detail
    fell back to the first line of stderr -- the usage banner the refusal
    line was written to replace."""

    ERR = ("usage: checkov [-h] [-v] [--support] [-d DIRECTORY] [--add-check]\n"
           "checkov: error: unrecognized arguments: --compact\n")

    def test_the_detail_still_names_the_refusal(self, tmp_path, monkeypatch):
        real_open = builtins.open

        def no_err_files(path, *a, **k):
            if str(path).endswith(".err"):
                raise OSError(28, "No space left on device")
            return real_open(path, *a, **k)

        monkeypatch.setattr(squawk.engine, "open", no_err_files, raising=False)
        monkeypatch.setattr(squawk.engine, "tool_path",
                            lambda _n: "/usr/bin/checkov")
        monkeypatch.setattr(squawk.engine, "run_cmd",
                            lambda *_a, **_k: (2, "", self.ERR))
        out = squawk.execute_service(squawk.SERVICES["compliance"],
                                     str(tmp_path), str(tmp_path),
                                     str(tmp_path))
        row = next(r for r in out["results"] if r.tool == "checkov")
        assert "refused" in row.detail and "--compact" in row.detail
        assert not row.detail.startswith("usage:")


# --------------------------------------------------------------------------- #
# The steps of `_run_one_stage`, each alone. The stage tests above run them
# together through `execute_service`; these pin what each step does with its
# own inputs, so a change to one is caught at the step rather than as a
# different line on a run.
# --------------------------------------------------------------------------- #

E = squawk.engine
scanners = squawk.scanners


def _spec(**kw):
    """A bandit stage: a real scanner, normalizer and drift check."""
    return squawk.StageSpec("bandit", "recursive", lambda _c: ([], 0), **kw)


def _ctx(tmp_path, profile=None):
    return squawk.RunContext(str(tmp_path), "repo", str(tmp_path / "run"),
                             str(tmp_path), service="t", profile=profile)


class TestTheInternalStageStep:
    def test_a_probe_that_raises_is_an_error_and_the_run_goes_on(self, tmp_path):
        def boom(_ctx):
            raise RuntimeError("the host closed the socket")
        raw = tmp_path / "bandit.json"
        res = E._run_internal_stage(_spec(internal=boom), _ctx(tmp_path),
                                    str(raw), str(tmp_path), "raw/bandit.json")
        assert res.status == "error" and res.detail == "the host closed the socket"
        assert raw.read_text() == "" and res.ran["internal"] is True

    def test_a_probe_that_says_it_could_not_look_is_not_clean(self, tmp_path):
        res = E._run_internal_stage(
            _spec(internal=lambda _c: ('{"results": []}', "gap", "could not look")),
            _ctx(tmp_path), str(tmp_path / "b.json"), str(tmp_path), "raw/b.json")
        assert (res.status, res.detail) == ("gap", "could not look")

    def test_output_it_cannot_read_is_an_error_not_zero_findings(self, tmp_path):
        res = E._run_internal_stage(_spec(internal=lambda _c: "not json"),
                                    _ctx(tmp_path), str(tmp_path / "b.json"),
                                    str(tmp_path), "raw/b.json")
        assert res.status == "error"
        assert res.detail.startswith("unreadable report — "), res.detail


class TestTheCannotStartStep:
    def test_a_missing_scanner_is_a_gap_that_names_it(self, tmp_path, monkeypatch):
        monkeypatch.setattr(E, "tool_path", lambda _n: None)
        res = E._cannot_start(_spec(), _ctx(tmp_path))
        assert res is not None and res.status == "gap"
        assert res.detail == "bandit is not installed — this stage could not run"

    def test_a_missing_input_is_a_gap_that_names_it(self, tmp_path, monkeypatch):
        monkeypatch.setattr(E, "tool_path", lambda n: "/usr/bin/" + n)
        res = E._cannot_start(_spec(requires="sbom"), _ctx(tmp_path))
        assert res is not None and res.status == "gap"
        assert res.detail.startswith("no sbom to read"), res.detail

    def test_a_stage_with_its_scanner_and_input_can_start(self, tmp_path, monkeypatch):
        monkeypatch.setattr(E, "tool_path", lambda n: "/usr/bin/" + n)
        ctx = _ctx(tmp_path)
        ctx.artifacts["sbom"] = str(tmp_path / "sbom.json")
        assert E._cannot_start(_spec(requires="sbom"), ctx) is None


class TestTheNothingToRunStep:
    def test_it_names_the_unit_the_builder_counted_zero_of(self, tmp_path):
        ctx = _ctx(tmp_path)
        ctx.handed = squawk.Coverage(examined=0, unit="Dockerfiles", skipped=0,
                                     errors=0)
        res = E._nothing_to_run(_spec(requires="sbom"), ctx)
        assert res.status == "gap"
        assert res.detail == "no Dockerfiles to read — nothing to run against"
        assert res.coverage == ctx.handed

    def test_otherwise_it_names_what_the_stage_reads(self, tmp_path):
        res = E._nothing_to_run(_spec(requires="sbom"), _ctx(tmp_path))
        assert res.detail == "no sbom to read — nothing to run against"
        res = E._nothing_to_run(_spec(), _ctx(tmp_path))
        assert res.detail == "no input to read — nothing to run against"


class TestTheBudgetStep:
    def test_without_a_profile_the_builder_budget_and_command_stand(self, tmp_path):
        cmd, timeout, ran = E._stage_budget(_spec(), _ctx(tmp_path), ["bandit"], 60)
        assert (cmd, timeout) == (["bandit"], 60)
        version = ran.pop("version")
        assert version == (squawk.tool_version(squawk.SCANNERS["bandit"]) or "")
        assert ran == {"command": ["bandit"], "timeout": 60, "limits": {},
                       "timeout_from": "built-in", "timeout_builtin": 60,
                       "extra_args": []}

    def test_a_profile_replaces_the_budget_and_appends_arguments(self, tmp_path):
        toml = tmp_path / "squawk.toml"
        toml.write_text('[scanners.bandit]\nstage_timeout = 90\n'
                        'extra_args = ["--severity-level", "low"]\n')
        prof = squawk.load_profile(str(tmp_path), str(toml))
        cmd, timeout, ran = E._stage_budget(_spec(), _ctx(tmp_path, prof),
                                            ["bandit", "-r"], 60)
        assert cmd == ["bandit", "-r", "--severity-level", "low"]
        assert timeout == 90 and ran["timeout_builtin"] == 60
        assert ran["timeout_from"] == "[scanners.bandit]", ran
        assert ran["command"] == cmd


class TestTheAnnounceBudgetStep:
    def test_the_budget_is_announced_before_the_wait(self):
        seen = []
        for spec in (_spec(), _spec()._replace(second_look=True)):
            E._announce_budget(spec, {"timeout": 60, "timeout_from": "built-in"}, seen.append)
        first = {"phase": "budget", "tool": "bandit", "mode": "recursive",
                 "timeout": 60, "timeout_from": "built-in", "again": False}
        assert seen == [first, dict(first, again=True)]

    def test_no_listener_is_not_an_error(self):
        E._announce_budget(_spec(), {"timeout": 60, "timeout_from": "built-in"}, None)


class TestThePreflightStep:
    def test_a_refusal_is_returned_and_recorded(self, monkeypatch):
        monkeypatch.setitem(squawk.TOOL_PREFLIGHT, "bandit",
                            lambda: "its database is past its age limit")
        ran: dict = {}
        assert E._preflight_refusal(_spec(), ran, None) == "its database is past its age limit"
        assert ran["refusal"] == "its database is past its age limit"

    def test_a_tool_without_a_preflight_is_not_refused(self, monkeypatch):
        monkeypatch.delitem(squawk.TOOL_PREFLIGHT, "bandit", raising=False)
        ran: dict = {}
        assert E._preflight_refusal(_spec(), ran, None) == "" and ran == {}

    def test_what_the_stage_sees_at_the_target_can_refuse_it(self, monkeypatch):
        monkeypatch.delitem(squawk.TOOL_PREFLIGHT, "bandit", raising=False)
        ran: dict = {}
        spec = _spec(check=lambda ctx: "%s sent it elsewhere" % ctx)
        assert E._preflight_refusal(spec, ran, "the target") == "the target sent it elsewhere"
        assert ran["refusal"] == "the target sent it elsewhere"


class TestTheInputsStep:
    def test_the_pinned_configuration_is_written_and_recorded(self, tmp_path):
        raw = tmp_path / "raw"
        raw.mkdir()
        ran: dict = {}
        assert E._stage_inputs(_spec(config="rules: []\n"), _ctx(tmp_path),
                               str(raw / "bandit.json"), str(tmp_path), ran) == ""
        assert (raw / "bandit.config.yaml").read_text() == "rules: []\n"
        assert ran["config"] == os.path.join("raw", "bandit.config.yaml")

    def test_a_configuration_it_cannot_write_is_the_reason(self, tmp_path):
        ran: dict = {}
        why = E._stage_inputs(_spec(config="rules: []\n"), _ctx(tmp_path),
                              str(tmp_path / "missing" / "bandit.json"),
                              str(tmp_path), ran)
        assert why.startswith("could not write its pinned configuration: "), why
        assert "config" not in ran

    def test_bundled_files_are_copied_and_hashed(self, tmp_path):
        import hashlib
        src = tmp_path / "rules.yml"
        src.write_text("rule: one\n")
        raw = tmp_path / "raw"
        raw.mkdir()
        ran: dict = {}
        spec = _spec(bundle=lambda _c: [(str(src), "rules/rules.yml")])
        assert E._stage_inputs(spec, _ctx(tmp_path), str(raw / "bandit.json"),
                               str(tmp_path), ran) == ""
        assert (raw / "rules" / "rules.yml").read_text() == "rule: one\n"
        assert ran["bundled"] == [{
            "file": os.path.join("raw", "rules", "rules.yml"), "from": str(src),
            "sha256": hashlib.sha256(b"rule: one\n").hexdigest()}]

    def test_a_bundled_file_it_cannot_copy_is_the_reason(self, tmp_path):
        ran: dict = {}
        spec = _spec(bundle=lambda _c: [(str(tmp_path / "gone.yml"), "r.yml")])
        why = E._stage_inputs(spec, _ctx(tmp_path), str(tmp_path / "b.json"),
                              str(tmp_path), ran)
        assert why.startswith("could not copy the files it reads: "), why
        assert "bundled" not in ran


class TestTheWhatChangesTheScanStep:
    def test_the_tool_config_and_withheld_variables_are_recorded(self, monkeypatch):
        monkeypatch.setitem(squawk.TOOL_CONFIG_NOTES, "bandit",
                            lambda: [".bandit skips B101"])
        monkeypatch.setenv("PDCP_API_KEY", "x")
        ran: dict = {}
        E._note_what_changes_the_scan(_spec(), ["nuclei", "-u", "x"], ran, "")
        assert ran["tool_config"] == [".bandit skips B101"]
        assert ran["env_set_aside"] == ["PDCP_API_KEY"]

    def test_nothing_is_recorded_when_nothing_changes_it(self, monkeypatch):
        monkeypatch.delitem(squawk.TOOL_CONFIG_NOTES, "bandit", raising=False)
        ran: dict = {}
        E._note_what_changes_the_scan(_spec(), ["bandit"], ran, "")
        assert ran == {}


class TestTheKeepStderrStep:
    def test_stderr_is_kept_beside_the_report_and_counted(self, tmp_path):
        ran: dict = {}
        E._keep_stderr("warn one\nwarn two\nfatal\n", ["bandit"],
                       str(tmp_path / "bandit.json"), str(tmp_path), ran)
        assert (tmp_path / "bandit.err").read_text() == "warn one\nwarn two\nfatal\n"
        assert ran["stderr"] == "bandit.err" and ran["stderr_lines"] == 3
        assert "refusal" in ran

    def test_empty_stderr_leaves_no_file_and_no_record(self, tmp_path):
        ran: dict = {}
        E._keep_stderr("  \n", ["bandit"], str(tmp_path / "bandit.json"),
                       str(tmp_path), ran)
        assert ran == {} and not (tmp_path / "bandit.err").exists()


class TestTheReadReportStep:
    def test_a_printed_report_is_written_to_the_raw_file(self, tmp_path):
        raw = tmp_path / "bandit.json"
        out, stdout = E._read_report(_spec(), '{"results": []}', str(raw), None)
        assert (out, stdout) == ('{"results": []}', "")
        assert raw.read_text() == '{"results": []}'

    def test_a_written_report_is_read_back_and_stdout_kept(self, tmp_path):
        raw = tmp_path / "zap.json"
        raw.write_text('{"site": []}')
        out, stdout = E._read_report(_spec(writes_report=True), "Total of 7 URLs\n",
                                     str(raw), None)
        assert (out, stdout) == ('{"site": []}', "Total of 7 URLs\n")
        assert (tmp_path / "zap.log").read_text() == "Total of 7 URLs\n"

    def test_a_written_report_is_scrubbed_on_disk_too(self, tmp_path):
        raw = tmp_path / "nuclei.json"
        raw.write_text("token=SECRET")
        out, _ = E._read_report(_spec(writes_report=True), "", str(raw),
                                lambda s: s.replace("SECRET", "[redacted]"))
        assert out == "token=[redacted]" and raw.read_text() == out

    def test_a_report_the_scanner_never_wrote_reads_as_empty(self, tmp_path):
        out, _ = E._read_report(_spec(writes_report=True), "",
                                str(tmp_path / "never.json"), None)
        assert out == ""


class TestTheDocumentStep:
    def test_silence_and_garbage_are_not_documents(self):
        assert E._is_a_document("bandit", "") is False
        assert E._is_a_document("bandit", "  \n") is False
        assert E._is_a_document("bandit", "not json") is False

    def test_a_report_of_the_tool_shape_is_one(self):
        assert E._is_a_document("bandit", '{"results": []}') is True


class TestTheVerdictStep:
    def test_a_failed_exit_with_nothing_written_is_an_error(self):
        assert E._stage_verdict("bandit", 1, "", "boom\nmore", [], [], 0) == \
            ("error", "boom")
        assert E._stage_verdict("bandit", 2, "", "", [], [], 0) == \
            ("error", "exited 2 and wrote nothing")

    def test_a_report_it_cannot_read_is_an_error_not_zero_findings(self):
        status, detail = E._stage_verdict("bandit", 0, "not json", "", [], [], 0)
        assert status == "error"
        assert detail.startswith("unreadable report — "), detail

    # Found 2026-12-18. A non-zero exit was an error only when
    # stdout was empty, so a scanner that failed but still printed a
    # well-formed, empty report read "ok, 0 finding(s)". The semgrep report
    # below is semgrep 1.189.0's own output for a config it could not load
    # (exit 7), measured on Kali.
    SEMGREP_EXIT_7 = (
        '{"version":"1.189.0","results":[],"errors":[{"code":7,"level":"error",'
        '"type":"SemgrepError","message":"invalid configuration file found '
        '(1 configs were invalid)"}],"paths":{"scanned":[]}}')

    @pytest.mark.parametrize("tool,code,out", [
        ("semgrep", 7, SEMGREP_EXIT_7),
        ("gitleaks", 1, "[]"),          # run with --exit-code 0: 1 is a failure
        ("trivy", 2, '{"SchemaVersion": 2, "ArtifactName": "/t", "Results": []}'),
    ])
    def test_a_failed_exit_with_an_empty_report_is_an_error_not_clean(self, tool, code, out):
        status, detail = E._stage_verdict(tool, code, out, "", [], [], 0)
        assert status == "error", (tool, status, detail)
        assert "exited %d" % code in detail, detail

    # Found 2026-12-18. Exit 0 with nothing on
    # stdout read "ok, 0 finding(s)", so a scanner that exited 0 without
    # scanning (a wrapper, a broken install, a stub on PATH) looked clean.
    # Every document-shaped tool Squawk runs writes a report on a clean
    # run, even an empty one; the JSON-lines tools write nothing on a
    # clean run but log on stderr (trufflehog's "finished scanning",
    # nuclei's -stats lines), measured on Kali against a clean repo.
    DOCUMENT_TOOLS = sorted(set(scanners.REPORT_SHAPES) - set(scanners.JSON_LINES))

    @pytest.mark.parametrize("tool", DOCUMENT_TOOLS)
    def test_exit_0_with_no_report_is_an_error_not_clean(self, tool):
        status, detail = E._stage_verdict(tool, 0, "", "", [], [], 0)
        assert status == "error", (tool, status, detail)
        assert "exited 0 and wrote no report" in detail, detail

    @pytest.mark.parametrize("tool", sorted(scanners.JSON_LINES))
    def test_a_json_lines_tool_silent_on_both_streams_is_an_error(self, tool):
        status, detail = E._stage_verdict(tool, 0, " \n", "", [], [], 0)
        assert status == "error", (tool, status, detail)
        assert "printed nothing" in detail, detail

    TRUFFLEHOG_CLEAN_LOG = (
        '{"level":"info-0","logger":"trufflehog","msg":"finished scanning",'
        '"chunks":1,"bytes":6,"verified_secrets":0,"unverified_secrets":0}\n')

    @pytest.mark.parametrize("tool", sorted(scanners.JSON_LINES))
    def test_a_json_lines_tool_that_logged_its_run_is_still_clean(self, tool):
        status, _ = E._stage_verdict(tool, 0, "", self.TRUFFLEHOG_CLEAN_LOG, [], [], 0)
        assert status == "ok"

    def test_an_internal_stage_with_no_report_shape_is_not_held_to_it(self):
        assert "selfaudit" not in scanners.REPORT_SHAPES
        status, _ = E._stage_verdict("selfaudit", 0, "", "", [], [], 0)
        assert status == "ok"

    def test_the_error_quotes_the_first_line_of_stderr_when_there_is_one(self):
        status, detail = E._stage_verdict("trivy", 2, '{"Results": []}',
                                          "FATAL scan error\nmore", [], [], 0)
        assert (status, detail) == ("error", "exited 2 with no findings: FATAL scan error")

    @pytest.mark.parametrize("tool,code,out", [
        ("bandit", 1, '{"results": []}'),
        ("checkov", 1, '{"results": {}}'),
        ("osv-scanner", 1, '{"results": []}'),
        ("schemathesis", 1, '{"operations": [], "failures": []}'),
        ("zap", 1, '{"site": []}'),
        ("zap", 2, '{"site": []}'),
    ])
    def test_an_exit_code_that_means_findings_is_not_an_error(self, tool, code, out):
        """These tools exit non-zero to say they found something (bandit 1
        and checkov 1 measured on Kali). With every finding dropped by the
        normalizer or the exclusions, the exit still does not mean failure."""
        assert E._stage_verdict(tool, code, out, "", [], [], 0)[0] == "ok"

    def test_a_finding_code_of_one_tool_is_a_failure_for_another(self):
        """The table is per tool: 1 means findings to bandit and failure to
        gitleaks, which runs with --exit-code 0."""
        assert E._stage_verdict("bandit", 1, '{"results": []}', "", [], [], 0)[0] == "ok"
        assert E._stage_verdict("gitleaks", 1, "[]", "", [], [], 0)[0] == "error"

    def test_a_failed_exit_with_findings_is_a_gap_that_keeps_them(self):
        found = [object()]
        assert E._stage_verdict("semgrep", 7, '{"results": [{}]}', "", found, found, 0) == \
            ("gap", "1 finding(s), but it exited 7, so it may not have finished")
        assert E._stage_verdict("bandit", 1, '{"results": [{}]}', "", found, found, 0) == \
            ("ok", "1 finding(s)"), "bandit exits 1 to say it found something"

    def test_every_tool_in_the_exit_table_is_a_stage_tool(self):
        tools = {spec.tool for spec in squawk.STAGES.values()}
        assert set(E.FINDING_EXIT_CODES) <= tools, set(E.FINDING_EXIT_CODES) - tools

    def test_a_clean_report_counts_and_names_what_it_excluded(self):
        assert E._stage_verdict("bandit", 0, '{"results": []}', "", [], [], 0) == \
            ("ok", "0 finding(s)")
        found = [squawk.Finding("bandit", "r:%s" % p, "low", "t", p)
                 for p in (".venv/a.py", "svc/.terraform/b.py")]
        assert E._stage_verdict("bandit", 1, '{"results": []}', "", found, [], 2) == \
            ("ok", "0 finding(s) (2 excluded in .venv, svc/.terraform)")


class TestTheExplainFailureStep:
    def test_a_timeout_names_the_setting_behind_it(self):
        detail = E._explain_failure("timed out after 60s", "bandit", 60,
                                    {"command": ["bandit"], "elapsed": 60.4})
        assert "[scanners.bandit] stage_timeout = 360" in detail, detail
        assert "took a further" not in detail

    def test_a_slow_stop_says_how_long_the_stage_really_ran(self):
        detail = E._explain_failure("timed out after 60s", "bandit", 60,
                                    {"command": ["bandit"], "elapsed": 75.0})
        assert "took a further 15s to stop" in detail, detail

    def test_a_refusal_replaces_the_first_stderr_line(self):
        detail = E._explain_failure("usage: bandit [-h]", "bandit", 60,
                                    {"command": ["bandit"],
                                     "refusal": "bandit refused --foo"})
        assert detail == "bandit refused --foo"

    def test_the_rest_of_stderr_is_pointed_at(self):
        detail = E._explain_failure("first line", "bandit", 60,
                                    {"command": ["bandit"], "stderr": "raw/b.err",
                                     "stderr_lines": 5})
        assert detail == "first line  ·  4 more line(s) in raw/b.err"

    def test_the_zap_heap_is_named(self, tmp_path):
        props = tmp_path / "jvm.properties"
        props.write_text("-Xmx512m\n")
        mount = "%s:%s:ro" % (props, E.ZAP_JVM_PROPS)
        detail = E._explain_failure("zap did not report", "zap", 60,
                                    {"command": ["docker", "-v", mount]})
        assert detail.endswith("ZAP ran with -Xmx512m, from zap_memory_mb"), detail


class TestAFailedZapRunSaysWhy:
    """Found 2026-12-21: a liveprobe of a page that redirected to a name that
    did not resolve failed, and the run said only ZAP's stderr, "Failed to
    access summary file /home/zap/zap_out.json". ZAP put the reason on stdout,
    under "Automation plan failures:". The fixture is ZAP's own output from
    that run, the address and name replaced with documentation ones."""

    DIR = os.path.join(os.path.dirname(__file__), "fixtures", "zap")
    WHY = ("Job spider failed to access URL http://192.0.2.10:80 check that it "
           "is valid : app.example: Name or service not known")

    def _read(self, name):
        with open(os.path.join(self.DIR, name), encoding="utf-8") as fh:
            return fh.read()

    def test_zap_s_own_reason_is_read_from_its_output(self):
        assert E._plan_failure("zap", self._read("unresolved-baseline.log")) == self.WHY

    def test_output_without_a_failure_has_none(self):
        assert E._plan_failure("zap", self._read("offsite-baseline.log")) == ""
        assert E._plan_failure("zap", "") == ""
        assert E._plan_failure("bandit", self._read("unresolved-baseline.log")) == ""

    def test_the_failed_stage_leads_with_the_reason(self, tmp_path):
        """The two steps together, as the stage runs them: the report step
        keeps the reason, the failure step puts it before the symptom."""
        ran = {"command": ["docker", "run"]}
        zap = squawk.StageSpec("zap", "baseline", lambda _c: ([], 0), writes_report=True)
        E._read_report(zap, self._read("unresolved-baseline.log"),
                       str(tmp_path / "zap-baseline.json"), None, ran)
        symptom = self._read("unresolved-baseline.err").strip()
        detail = E._explain_failure(symptom, "zap", 60, ran)
        assert detail == "%s  ·  %s" % (self.WHY, symptom), detail


class TestEveryLineOfARunNamesIt:
    """GAP and DRIFT lines carried no run id, and the web server runs jobs on
    threads, so two runs' lines interleaved in one log with nothing to tell
    them apart (found 2026-12-20). The run id is bound once when a run starts,
    and a filter on the logger stamps it on every record the run writes."""

    @staticmethod
    def _gap_run(tmp_path, monkeypatch):
        """A real run whose one stage's tool is not installed: a GAP line."""
        _patch_all(monkeypatch, "tool_path", lambda _name: None)
        tree = tmp_path / "tree"
        tree.mkdir()
        (tree / "a.py").write_text("x = 1\n")
        svc = squawk.Service("t", "T", "code", "dir", ("bandit",), "instant", "")
        return squawk.execute_service(svc, str(tree), str(tmp_path / "ev"), str(tree))

    def test_the_log_file_names_the_run_on_its_gap_line(self, tmp_path, monkeypatch):
        """Through the real file handler setup_logging attaches, read back."""
        import logging
        log = logging.getLogger("squawk")
        monkeypatch.setattr(log, "handlers", [])
        monkeypatch.setattr(log, "_squawk_path", None, raising=False)
        path = squawk.core.setup_logging(str(tmp_path / "ev"))
        out = self._gap_run(tmp_path, monkeypatch)
        for handler in log.handlers:
            handler.close()
        lines = pathlib.Path(path).read_text(encoding="utf-8").splitlines()
        gaps = [ln for ln in lines if " GAP " in ln]
        assert gaps, lines
        assert all(" run=%s GAP " % out["run_id"] in ln for ln in gaps), gaps

    def test_a_line_outside_a_run_has_no_run(self, tmp_path, monkeypatch, caplog):
        """The control: the binding ends with the run."""
        import logging
        self._gap_run(tmp_path, monkeypatch)
        with caplog.at_level(logging.INFO, logger="squawk"):
            logging.getLogger("squawk").propagate = True
            try:
                logging.getLogger("squawk").info("after the run")
            finally:
                logging.getLogger("squawk").propagate = False
        [rec] = [r for r in caplog.records if r.getMessage() == "after the run"]
        assert getattr(rec, "run_tag", None) == "", rec.__dict__

    def test_a_run_that_fails_still_ends_its_binding(self, tmp_path, monkeypatch):
        def boom(*_a, **_k):
            raise RuntimeError("a stage crashed")
        _patch_all(monkeypatch, "_run_one_stage", boom)
        tree = tmp_path / "tree"
        tree.mkdir()
        svc = squawk.Service("t", "T", "code", "dir", ("bandit",), "instant", "")
        with pytest.raises(RuntimeError):
            squawk.execute_service(svc, str(tree), str(tmp_path / "ev"), str(tree))
        assert squawk.core.RUN_ID.get() == ""

    def test_two_threads_keep_their_own_run(self):
        """Two jobs on two threads, logging in lockstep: each record carries
        its own thread's run, never the other's."""
        import logging
        import threading
        log = logging.getLogger("squawk")
        seen = []

        class Keep(logging.Handler):
            def emit(self, record):
                seen.append((record.getMessage(), record.run_tag))

        keep = Keep()
        log.addHandler(keep)
        gate = threading.Barrier(2)

        def job(rid):
            squawk.core.RUN_ID.set(rid)
            for i in range(20):
                gate.wait(timeout=10)
                log.warning("GAP %s line %d", rid, i)

        threads = [threading.Thread(target=job, args=(r,)) for r in ("A-run", "B-run")]
        try:
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=30)
        finally:
            log.removeHandler(keep)
        assert len(seen) == 40
        assert all(tag == "run=%s " % msg.split()[1] for msg, tag in seen), seen
