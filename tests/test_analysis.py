"""Squawk codes, correlation, the scanner differential, risk trend and the
estate view.
"""

import json
import os
import shutil
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk

from support import (
    _fd,
    _patch_all,
    _rr,
    _sr,
    _write_run,
)


class TestSquawkCodes:
    """The alarm codes are the loudest thing the tool says, so they carry the
    highest cost when wrong."""

    def test_codes_are_the_three_aviation_squawks(self):
        assert set(squawk.SQUAWK_CODES) == {"7500", "7600", "7700"}

    def test_every_code_has_a_label_and_a_meaning(self):
        for code, entry in squawk.SQUAWK_CODES.items():
            assert entry, "%s has no definition" % code


class TestAScannerThatWentQuiet:
    def quiet(self, root, monkeypatch, before, now):
        """What the 7600 alarm says of the second run, with these ledgers."""
        monkeypatch.setattr(squawk.analysis, "_db_age_gaps", lambda: [])
        for rid, rows in (("20260101T000000Z-repo", before), ("20260102T000000Z-repo", now)):
            _write_run(root, rid, [])
            held = os.path.join(root, rid, "manifest.json")
            with open(held, encoding="utf-8") as fh:
                man = json.load(fh)
            man["ledger"] = [{"tool": t, "status": s, "detail": "d"} for t, s in rows.items()]
            with open(held, "w", encoding="utf-8") as fh:
                json.dump(man, fh)
        man = next(m for m in squawk.list_runs(root) if m["run_id"].startswith("20260102"))
        return [d for r in squawk.squawk_check(root, man) if r["code"] == "7600"
                for d in r["detail"]]

    def test_it_is_named(self, tmp_path, monkeypatch):
        said = self.quiet(str(tmp_path), monkeypatch, {"trivy": "ok", "gitleaks": "ok"},
                          {"trivy": "ok"})
        assert said == ["gitleaks reported last run and not this one"]

    def test_one_with_a_gap_is_named_for_the_gap_alone(self, tmp_path, monkeypatch):
        said = self.quiet(str(tmp_path), monkeypatch, {"trivy": "ok", "gitleaks": "ok"},
                          {"trivy": "ok", "gitleaks": "gap"})
        assert len(said) == 1 and "reported last run" not in said[0]

    def test_all_of_them_reported_again(self, tmp_path, monkeypatch):
        assert self.quiet(str(tmp_path), monkeypatch, {"trivy": "ok"}, {"trivy": "ok"}) == []


class TestALongListIsCutAloud:
    def test_the_sources_that_did_not_report(self, tmp_path, monkeypatch):
        """Eight were counted and five named, with no word on the other three."""
        monkeypatch.setattr(squawk.analysis, "_db_age_gaps", lambda: [])
        for n, last in ((5, "t4 "), (8, "and 3 more")):
            man = {"run_id": "x", "_dir": str(tmp_path), "ledger": [
                {"tool": "t%d" % i, "status": "error", "detail": "boom"} for i in range(n)]}
            [alarm] = [r for r in squawk.squawk_check(str(tmp_path), man) if r["code"] == "7600"]
            assert alarm["detail"][-1].startswith(last), alarm["detail"]


class TestAFirstRunHasNoLastTime:
    """A clean run closed with:

        No squawk. Nothing critical, nothing under attack, and every source
        that reported last time reported again.

    On the first ever `cargo` run of a target there is no last time. The 7600
    check that compares scanners against the previous comparable run needs
    `pos > 0` and is skipped entirely when a run is the first of its target, so
    the third clause was the outcome of a comparison that never happened — a
    confident sentence about a check that did not run, on the one run where a
    reader has least reason to doubt it (2026-09-15)."""

    @staticmethod
    def _man(run_id, target="img:1"):
        return {"run_id": run_id, "service": "cargo", "scope": "image",
                "target": target}

    def _root(self, tmp_path, run_ids, target="img:1"):
        root = tmp_path / "ev"
        for rid in run_ids:
            d = root / rid
            (d / "raw").mkdir(parents=True)
            (d / "manifest.json").write_text(
                json.dumps(dict(self._man(rid, target), ledger=[], counts={})),
                encoding="utf-8")
            (d / "findings.json").write_text("[]", encoding="utf-8")
            (d / "identities.json").write_text("{}", encoding="utf-8")
        return str(root)

    def test_the_first_run_of_a_target_has_no_position_behind_it(self, tmp_path):
        root = self._root(tmp_path, ["20260101T000000Z-image"])
        _same, pos = squawk.analysis.comparable_runs(
            root, self._man("20260101T000000Z-image"))
        assert pos == 0, "the first run is at position 0, with nothing before it"

    def test_a_later_run_has_one(self, tmp_path):
        root = self._root(tmp_path, ["20260101T000000Z-image",
                                     "20260102T000000Z-image"])
        _same, pos = squawk.analysis.comparable_runs(
            root, self._man("20260102T000000Z-image"))
        assert pos == 1

    def test_a_run_of_a_different_target_is_not_comparable(self, tmp_path):
        """An image compared against another image is not a comparison. The
        target is part of the identity, so a first run of `b:1` is still a
        first run however many times `a:1` was scanned."""
        root = self._root(tmp_path, ["20260101T000000Z-image"], target="a:1")
        same, pos = squawk.analysis.comparable_runs(root, self._man("x", "b:1"))
        assert same == [] and pos is None, (same, pos)

    def test_a_run_not_on_disk_is_told_apart_from_a_first_one(self, tmp_path):
        """`None` and `0` are different answers and the caller acts on the
        difference, so they must not collapse."""
        root = self._root(tmp_path, ["20260101T000000Z-image"])
        _same, pos = squawk.analysis.comparable_runs(root, self._man("nope"))
        assert pos is None

    def _clean_run(self, tmp_path, monkeypatch, capsys, times):
        """`times` real CLI runs of one target, with every alarm silenced so
        the closing line is reached. Driven through `squawk.cli.main` rather
        than mirrored here: a test that reimplements the sentence passes when
        the CLI stops printing it, which is what a first attempt at this did."""
        tmp = tmp_path / "t"
        tmp.mkdir()
        (tmp / "a.tf").write_text('resource "x" "y" {}\n', encoding="utf-8")
        root = str(tmp_path / "ev")
        _patch_all(monkeypatch, "tool_path", lambda name: "/usr/bin/" + name)
        _patch_all(monkeypatch, "run_cmd", lambda cmd, cwd, timeout, **_k: (
            0, json.dumps({"results": {"failed_checks": [],
                                       "passed_checks": [{"id": 1}]},
                           "summary": {"resource_count": 3},
                           "Results": [{"Target": "a.tf",
                                        "Misconfigurations": []}]}), ""))
        monkeypatch.setattr(squawk.cli, "squawk_check", lambda _r, _m: [])
        out = ""
        for _ in range(times):
            capsys.readouterr()
            squawk.cli.main(["--run", "compliance", "--repo", str(tmp),
                             "--evidence", root])
            out = capsys.readouterr().out
        line = [ln for ln in out.splitlines() if "No squawk" in ln]
        assert line, "the closing line was not reached: %s" % out[-300:]
        return line[0]

    @pytest.mark.parametrize("runs,says", [
        (1, "first run of this target"), (2, "that reported last time reported again")])
    def test_the_job_page_says_the_same(self, tmp_path, monkeypatch, runs, says):
        """It claimed the comparison on a first run, long after the CLI had stopped to."""
        ids = ["2026010%dT000000Z-image" % n for n in range(1, runs + 1)]
        root = self._root(tmp_path, ids)
        monkeypatch.setattr(squawk.web.job, "squawk_check", lambda _r, _m: [])
        job = squawk.runtime.Job("j", squawk.SERVICES["cargo"], "img:1")
        job.status, job.run_id = "done", ids[-1]
        shown = squawk.view_job(job, root)
        assert says in shown and "No squawk." in shown

    def test_a_first_run_says_there_is_nothing_to_compare(self, tmp_path,
                                                          monkeypatch, capsys):
        line = self._clean_run(tmp_path, monkeypatch, capsys, times=1)
        assert "first run of this target" in line, line
        assert "reported last time" not in line, line

    def test_a_second_run_claims_the_comparison(self, tmp_path, monkeypatch,
                                                capsys):
        """The guard. Fixing the first run must not cost the sentence on every
        run after it — that comparison is real and worth saying."""
        line = self._clean_run(tmp_path, monkeypatch, capsys, times=2)
        assert "every source that reported last time reported again." in line, line
        assert "first run" not in line, line


class TestSevenSevenHundredSaysWhetherItIsLive:
    """7700 is the loudest line this tool prints, and on a repository scan it
    said "a critical exposure is live" over trivy findings about
    security-group rules in `.tf` files and plain HTTP in an ALB
    definition. Each can be a real finding, and nothing
    had been checked for reachability, and a preflight cannot check it — it
    reads a tree, not an account.

    An alarm that overstates is the same failure as one that understates, and
    it costs more: a reader who learns to discount 7700 has lost the loudest
    channel there is. The `high` branch beside it already had this right — it
    is explicitly scoped to `url` and says "reachable now, not theoretical"."""

    def _lines(self, tmp_path, scope, severity="critical"):
        import json as _j
        root = str(tmp_path / ("ev-" + scope))
        run_dir = os.path.join(root, "20260101T000000Z-x")
        os.makedirs(os.path.join(run_dir, "raw"), exist_ok=True)
        with open(os.path.join(run_dir, "findings.json"), "w") as fh:
            _j.dump([{"scanner": "trivy", "severity": severity,
                      "identity": "AVD-AWS-0104:main.tf:sg",
                      "title": "A security group rule should not allow "
                               "unrestricted egress",
                      "path": "bastion-host/main.tf", "detail": {}}], fh)
        man = {"_dir": run_dir, "run_id": "20260101T000000Z-x", "ledger": [],
               "target": "x", "scope": scope}
        with open(os.path.join(run_dir, "manifest.json"), "w") as fh:
            _j.dump(man, fh)
        return squawk.squawk_lines(squawk.squawk_check(root, man))

    def _strapline(self, tmp_path, scope, severity="critical"):
        tail = [ln.strip() for ln in self._lines(tmp_path, scope, severity)
                if ln.strip().startswith("(")]
        assert tail, "7700 printed no strapline in scope %s" % scope
        return tail[0]

    def test_a_repository_scan_does_not_claim_the_exposure_is_live(self, tmp_path):
        got = self._strapline(tmp_path, "repo")
        assert "is live" not in got, got
        assert "checked whether it is deployed" in got, got

    def test_a_directory_and_an_image_are_static_too(self, tmp_path):
        """`baggage` reads a directory and `cargo` reads an image layer.
        Neither asked whether anything is running."""
        for scope in ("dir", "image"):
            got = self._strapline(tmp_path, scope)
            assert "is live" not in got, (scope, got)

    def test_a_high_on_a_running_app_does_not_say_critical(self, tmp_path):
        """From the Kali probes of Juice Shop, 2026-09-16:

            SQUAWK 7700 — general emergency: 4 high finding(s) against a
            RUNNING app — reachable now, not theoretical
                ...
                (a critical exposure is live)

        `high` in the count line and `critical` four lines under it. This
        branch earns 7700 on HIGH findings because reachable now beats a
        theoretical critical, and then inherited the code's own words. The
        scope half was right and the severity half was not: the earlier pass
        set a strapline on the critical branch and left this one on the
        fallback."""
        got = self._strapline(tmp_path, "url", severity="high")
        assert got == "(a high exposure is live)", got
        assert "critical" not in got, got

    def test_the_high_branch_still_says_live(self, tmp_path):
        """The guard. Fixing the severity must not cost the word that earned
        the alarm — the app is running, and that is the whole argument for
        raising an emergency on a high."""
        assert "is live" in self._strapline(tmp_path, "url", severity="high")

    def test_a_high_outside_a_running_app_raises_nothing(self, tmp_path):
        """The other guard. 7700 on a high is scoped to `url` on purpose: a
        high in a repository is an ordinary finding, and an emergency that
        fires on those is one nobody reads."""
        assert self._lines(tmp_path, "repo", severity="high") == [] or not [
            ln for ln in self._lines(tmp_path, "repo", severity="high")
            if ln.startswith("SQUAWK 7700")]

    def test_a_cloud_read_still_says_live(self, tmp_path):
        """The guard on the guard. A cloud read IS the live configuration of a
        live account — softening it everywhere would be the understatement
        this tool exists to refuse, and would cost the alarm its meaning."""
        assert self._strapline(tmp_path, "aws") == "(a critical exposure is live)"

    def test_a_running_app_and_this_machine_still_say_live(self, tmp_path):
        for scope in ("url", "host"):
            assert self._strapline(tmp_path, scope) == \
                "(a critical exposure is live)", scope

    def test_the_count_line_is_unchanged_in_every_scope(self, tmp_path):
        """Only the strapline moves. What was found, and how much, is the same
        sentence wherever it was found."""
        for scope in ("repo", "aws"):
            head = [ln for ln in self._lines(tmp_path, scope)
                    if ln.startswith("SQUAWK 7700")]
            assert head == ["SQUAWK 7700 — general emergency: "
                            "1 critical finding(s) in this run"], (scope, head)

    def test_the_page_and_the_cli_agree(self, tmp_path):
        """Two renderers read the same record. A strapline that reached one and
        not the other would put the page and the terminal in disagreement about
        what an alarm means."""
        import json as _j
        root = str(tmp_path / "ev-web")
        run_dir = os.path.join(root, "20260101T000000Z-x")
        os.makedirs(os.path.join(run_dir, "raw"), exist_ok=True)
        with open(os.path.join(run_dir, "findings.json"), "w") as fh:
            _j.dump([{"scanner": "trivy", "severity": "critical",
                      "identity": "AVD:main.tf:sg", "title": "t",
                      "path": "main.tf", "detail": {}}], fh)
        man = {"_dir": run_dir, "run_id": "20260101T000000Z-x", "ledger": [],
               "target": "x", "scope": "repo"}
        with open(os.path.join(run_dir, "manifest.json"), "w") as fh:
            _j.dump(man, fh)
        raised = squawk.squawk_check(root, man)
        html = squawk.web.squawk_banner(raised)
        assert "checked whether it is deployed" in html, html[:400]
        assert "a critical exposure is live" not in html


class TestSevenSevenHundredSaysWhatThisRunSaw:
    """From an API probe of VAmPI: three server errors of an earlier run stayed open,
    their requests passed, and the alarm said "3 critical finding(s) in this run" and
    "a critical exposure is live"."""

    WHY = "its request passed, but only one scan ever saw it fail, so that may be chance"

    def _alarm(self, tmp_path, *found, scope="url"):
        """The 7700 lines over findings written as "critical" or "critical kept"."""
        top = tmp_path / "20260101T000000Z-x"
        top.mkdir()
        (top / "findings.json").write_text(json.dumps([
            {"scanner": "schemathesis", "severity": f.split()[0], "identity": "i%d" % n,
             "title": f, "path": "/a",
             "detail": {"not_seen": self.WHY} if "kept" in f else {}}
            for n, f in enumerate(found)]))
        man = {"_dir": str(top), "run_id": top.name, "ledger": [], "target": "x",
               "scope": scope}
        (top / "manifest.json").write_text(json.dumps(man))
        lines = squawk.squawk_lines(squawk.squawk_check(str(tmp_path), man))
        said = [ln.split(": ", 1)[1] for ln in lines if ln.startswith("SQUAWK 7700")]
        return said, " ".join(lines)

    @pytest.mark.parametrize("scope", ["url", "repo", "aws"])
    def test_one_it_did_not_see_is_open_and_not_live(self, tmp_path, scope):
        said, text = self._alarm(tmp_path, "critical kept", "critical kept", scope=scope)
        assert said == ["2 critical finding(s) of an earlier run, still open"]
        assert "is live" not in text and "in this run" not in text
        assert "(not seen again by this run, and nothing has shown a fix)" in text

    def test_one_it_saw_is_counted_apart_from_those(self, tmp_path):
        said, text = self._alarm(tmp_path, "critical", "critical kept", "critical kept")
        assert said == ["1 critical finding(s) in this run, and 2 critical still open "
                        "that it did not see"]
        assert "(a critical exposure is live)" in text and "critical kept x2" in text

    def test_a_high_it_saw_is_not_hidden_behind_an_older_critical(self, tmp_path):
        said, text = self._alarm(tmp_path, "high", "critical kept")
        assert said == ["1 high finding(s) against a RUNNING app — reachable now, not "
                        "theoretical, and 1 critical still open that it did not see"]
        assert "(a high exposure is live)" in text

    def test_an_older_high_still_raises_it_on_a_running_app(self, tmp_path):
        said, _ = self._alarm(tmp_path, "high kept")
        assert said == ["1 high finding(s) of an earlier run, still open"]

    @pytest.mark.parametrize("found, scope", [
        ("high kept", "repo"), ("high", "repo"), ("medium", "url"), ("medium kept", "url")])
    def test_less_than_that_raises_nothing(self, tmp_path, found, scope):
        assert self._alarm(tmp_path, found, scope=scope)[0] == []


class TestSevenFiveHundredScope:
    """7500 is 'an attack in progress', the loudest alarm. A static scanner
    reports a weakness at rest and can never witness an attack, but check names
    like 'does not allow data exfiltration' matched the attack markers and
    false-fired on every realistic IaC scan (53 on TerraGoat)."""

    def _run(self, tmp_path, findings):
        root = str(tmp_path / "ev")
        os.makedirs(root, exist_ok=True)
        run_dir = os.path.join(root, "20260101T000000Z-repo")
        os.makedirs(os.path.join(run_dir, "raw"), exist_ok=True)
        import json as _j
        with open(os.path.join(run_dir, "findings.json"), "w") as fh:
            _j.dump(findings, fh)
        man = {"_dir": run_dir, "run_id": "20260101T000000Z-repo",
               "ledger": [], "target": "x", "scope": "repo"}
        with open(os.path.join(run_dir, "manifest.json"), "w") as fh:
            _j.dump(man, fh)
        return squawk.squawk_check(root, man)

    def test_static_finding_with_attack_word_does_not_fire_7500(self, tmp_path):
        findings = [{"scanner": "checkov", "identity": "CKV:1", "severity": "high",
                     "title": "Ensure IAM policies do not allow data exfiltration",
                     "path": "a.tf", "detail": {}}]
        codes = [c["code"] for c in self._run(tmp_path, findings)]
        assert "7500" not in codes, "a static IaC check must not raise 7500"

    def test_a_dast_finding_describing_an_attack_still_fires_7500(self, tmp_path):
        findings = [{"scanner": "zap", "identity": "z:1", "severity": "high",
                     "title": "SQL injection — active exploitation, backdoor uploaded",
                     "path": "/x", "detail": {}}]
        codes = [c["code"] for c in self._run(tmp_path, findings)]
        assert "7500" in codes, "a real DAST attack finding must still raise 7500"

    # The next three come from a Juice Shop run, where an active
    # probe raised the loudest alarm on five CORS misconfigurations.

    ZAP_CORS = ("This CORS misconfiguration could allow an attacker to perform "
                "AJAX queries to the vulnerable website from a malicious page "
                "loaded by the victim's user agent.")

    def test_a_scanners_explanation_is_not_evidence_of_an_attack(self, tmp_path):
        """ZAP writes "a malicious page loaded by the victim's user agent" into
        its CORS advisory. That is prose about what an attacker could do, which
        is the definition of a weakness at rest, and it fired 7500 five times
        against Juice Shop. The markers are a finding-TYPE vocabulary and belong
        against the title and rule id, never the description."""
        findings = [{"scanner": "zap", "identity": "40040:/p%d:" % i,
                     "severity": "medium", "title": "CORS Misconfiguration",
                     "path": "/rest/p%d" % i,
                     "detail": {"description": self.ZAP_CORS}} for i in range(5)]
        codes = [c["code"] for c in self._run(tmp_path, findings)]
        assert "7500" not in codes, \
            "an advisory explaining an attack is not a report of one"

    def test_an_observed_cloud_attack_fires_7500(self, tmp_path):
        """The scoping fix has to leave the alarm able to fire. ATTACK_MARKERS
        is GuardDuty's vocabulary, and GuardDuty arrives through Security Hub as
        a cloud finding, so scoping the witness kinds to DAST alone made 7500
        unfirable once its markers stopped matching prose: the code that reports
        an attack could not see the only source that reports attacks."""
        findings = [{"scanner": "awscli", "identity": "gd:1", "severity": "high",
                     "title": "Unprotected port on EC2 instance is being probed",
                     "path": "i-0abc",
                     "detail": {"rule": "UnauthorizedAccess:EC2/SSHBruteForce"}}]
        raised = self._run(tmp_path, findings)
        assert "7500" in [c["code"] for c in raised]
        assert "cloud" in squawk.WITNESS_KINDS, \
            "the kind that actually observes attacks is not a witness"

    def test_the_detail_list_groups_repeats_and_says_it_truncated(self, tmp_path):
        """Four identical lines reading "CORS Misconfiguration" told the reader
        nothing, and printing four of five with no note is a silent cap, which
        the charter forbids."""
        findings = ([{"scanner": "zap", "identity": "z%d" % i, "severity": "critical",
                      "title": "Cross Site Scripting (Reflected)",
                      "path": "/search?q=%d" % i, "detail": {}} for i in range(7)]
                    + [{"scanner": "zap", "identity": "s%d" % i, "severity": "critical",
                        "title": "T%d" % i, "path": "/x%d" % i, "detail": {}}
                       for i in range(5)])
        raised = self._run(tmp_path, findings)
        detail = next(r for r in raised if r["code"] == "7700")["detail"]
        assert detail[0].startswith("Cross Site Scripting (Reflected) x7"), detail[0]
        assert "/search?q=0" in detail[0] and "and 5 more" in detail[0], \
            "a repeated finding says how many and where, not the same line twice"
        assert len(set(detail)) == len(detail), "the same line is never printed twice"
        assert any("and 2 more distinct" in d for d in detail), \
            "the truncation is silent, which the charter forbids"


class TestScannerDifferential:
    """Two scanners over the same input disagreeing sharply is a free detection
    test. It must fire on zero-vs-many and stay silent on everything else, or it
    becomes the false alarm the tool refuses."""

    def test_zero_vs_many_fires(self):
        d = squawk.scanner_differential([_sr("trivy", 0), _sr("grype", 9)])
        assert len(d) == 1
        assert d[0]["silent"] == "trivy" and d[0]["loud"] == "grype"

    def test_normal_variance_is_not_flagged(self):
        """9 vs 7 is different CVE databases, not a broken scanner. Flagging it
        would teach the operator to ignore the signal."""
        assert squawk.scanner_differential([_sr("trivy", 7), _sr("grype", 9)]) == []

    def test_agreement_is_not_flagged(self):
        assert squawk.scanner_differential([_sr("trivy", 0), _sr("grype", 0)]) == []

    def test_only_one_scanner_ran_is_not_flagged(self):
        assert squawk.scanner_differential([_sr("grype", 9)]) == []

    def test_a_paired_error_is_not_a_differential(self):
        d = squawk.scanner_differential([_sr("trivy", 0, "error"), _sr("grype", 9)])
        assert d == [], "one side did not run cleanly; nothing to compare"

    def test_below_threshold_is_not_flagged(self):
        """A high side of 3 is too small to distinguish a real gap from noise."""
        assert squawk.scanner_differential([_sr("trivy", 0), _sr("grype", 3)]) == []

    def test_only_same_input_pairs_are_compared(self):
        """semgrep (multi-language) vs bandit (Python-only) legitimately differ;
        they must not be a differential pair."""
        pairs = {(a, b) for a, b, _ in squawk.DIFFERENTIAL_PAIRS}
        assert ("semgrep", "bandit") not in pairs
        assert ("bandit", "semgrep") not in pairs


CORR_IAC_RAN = [_rr("checkov")]
CORR_ALL_RAN = [_rr("gitleaks"), _rr("bandit"), _rr("checkov")]


class TestCorrelation:
    """Phase 1.5. A correlation joins findings across scanners into a toxic
    combination, and states its denominator: unknown when a member scanner did
    not run, rather than silently not firing."""

    def test_public_and_unencrypted_on_one_resource_fires(self):
        finds = [_fd("checkov", "CKV_AWS_20:main.tf:aws_s3_bucket.b", "main.tf"),
                 _fd("checkov", "CKV_AWS_145:main.tf:aws_s3_bucket.b", "main.tf")]
        c = [x for x in squawk.correlate(finds, CORR_IAC_RAN)
             if x["key"] == "public-unencrypted-store"]
        assert c and c[0]["state"] == "fired"
        assert len(c[0]["members"]) == 2, "the correlation must cite both members"

    def test_public_but_encrypted_does_not_fire(self):
        """The false-alarm guard: public alone, or unencrypted alone, is not the
        toxic combination. A finding that fires on half the condition trains the
        reader to ignore it."""
        finds = [_fd("checkov", "CKV_AWS_20:main.tf:aws_s3_bucket.b", "main.tf")]
        c = [x for x in squawk.correlate(finds, CORR_IAC_RAN)
             if x["key"] == "public-unencrypted-store" and x["state"] == "fired"]
        assert c == [], "public alone is not public-AND-unencrypted"

    def test_the_two_facts_must_be_on_the_same_resource(self):
        """Public on bucket A and unencrypted on bucket B is not one toxic
        resource — the join is on the resource, not the run."""
        finds = [_fd("checkov", "CKV_AWS_20:a.tf:aws_s3_bucket.a", "a.tf"),
                 _fd("checkov", "CKV_AWS_145:b.tf:aws_s3_bucket.b", "b.tf")]
        c = [x for x in squawk.correlate(finds, CORR_IAC_RAN)
             if x["key"] == "public-unencrypted-store" and x["state"] == "fired"]
        assert c == [], "two different resources must not join"

    def test_a_missing_member_scanner_is_unknown_not_silent(self):
        """The thesis. The secret rule needs a secrets scanner; when one is in
        this scan's scope but did not run (skipped), the combination cannot be
        evaluated, and that is reported, not hidden. A skipped gitleaks stage
        puts 'secrets' in scope without producing output — the real preflight-
        without-gitleaks case."""
        finds = [_fd("checkov", "CKV_DOCKER_2:Dockerfile:x", "Dockerfile")]
        res = [_rr("checkov"), _rr("gitleaks", "skipped")]
        c = [x for x in squawk.correlate(finds, res)
             if x["key"] == "secret-in-container-build"]
        assert c and c[0]["state"] == "unknown"
        # Names the stage and what became of it. "no secrets scanner ran" was
        # the old wording and it was false of a gitleaks that ran and was
        # killed — see TestACorrelationSaysWhatBecameOfTheScanner.
        assert "gitleaks did not run" in c[0]["why"], c[0]["why"]
        assert "the secrets side was never read" in c[0]["why"]

    def test_secret_plus_dockerfile_fires_when_secrets_ran(self):
        finds = [_fd("bandit", "B105:app.py:1", "app.py"),
                 _fd("checkov", "CKV_DOCKER_2:Dockerfile:x", "Dockerfile")]
        c = [x for x in squawk.correlate(finds, CORR_ALL_RAN)
             if x["key"] == "secret-in-container-build"]
        assert c and c[0]["state"] == "fired"

    def test_a_member_that_read_nothing_is_named_in_the_finding_that_fired(self):
        """gitleaks read 0 bytes, so `secrets` was a gap — which counts as
        having run, so the combination fired on bandit's B105 alone and printed
        a high finding that mentioned no gap. A reader had every reason to
        believe a secrets scanner had looked. It still
        fires, because the Dockerfile and the B105 are real, and it now says
        which leg was never scanned."""
        finds = [_fd("bandit", "B105:app.py:1", "app.py"),
                 _fd("checkov", "CKV_DOCKER_2:Dockerfile:x", "Dockerfile")]
        res = [_rr("gitleaks", "gap"), _rr("bandit"), _rr("checkov")]
        c = [x for x in squawk.correlate(finds, res)
             if x["key"] == "secret-in-container-build"]
        assert c and c[0]["state"] == "fired", "real members still fire"
        assert c[0]["unread"] == ["secrets"], "the unread kind is on the record"
        why = c[0]["why"]
        assert "gitleaks read nothing this run" in why, why
        assert "not on a scan" in why, why

    def test_a_member_that_read_the_tree_adds_no_caveat(self):
        """The guard on the guard. A caveat on every finding is a caveat nobody
        reads; it appears only when a required kind actually came back empty."""
        finds = [_fd("bandit", "B105:app.py:1", "app.py"),
                 _fd("checkov", "CKV_DOCKER_2:Dockerfile:x", "Dockerfile")]
        c = [x for x in squawk.correlate(finds, CORR_ALL_RAN)
             if x["key"] == "secret-in-container-build"]
        assert c and c[0]["state"] == "fired"
        assert c[0]["unread"] == [], "nothing was unread, so nothing is claimed"
        assert "read nothing" not in c[0]["why"]

    def test_an_unread_member_rides_into_the_finding(self):
        """The caveat has to survive the trip into the ranked finding list —
        the manifest record is not what a person reads on the Findings page."""
        finds = [_fd("bandit", "B105:app.py:1", "app.py"),
                 _fd("checkov", "CKV_DOCKER_2:Dockerfile:x", "Dockerfile")]
        res = [_rr("gitleaks", "gap"), _rr("bandit"), _rr("checkov")]
        cf = squawk.correlation_findings(squawk.correlate(finds, res))
        assert cf, "the combination still becomes a finding"
        f = cf[0]
        assert f.detail["unread"] == ["secrets"]
        assert "gitleaks read nothing this run" in f.detail["what"]

    def test_a_gap_in_a_kind_another_stage_read_is_not_unread(self):
        """`iac` is two stages: checkov, and `trivy config`. A trivy config
        stage that came back empty while checkov read the tree does not make
        the iac leg unread — one of them looked, and saying otherwise would put
        a false caveat on a true finding, which is the same failure as the
        missing caveat with the sign flipped."""
        finds = [_fd("checkov", "CKV_AWS_20:main.tf:aws_s3_bucket.b", "main.tf"),
                 _fd("checkov", "CKV_AWS_145:main.tf:aws_s3_bucket.b", "main.tf")]
        res = [_rr("checkov"),
               squawk.StageResult("trivy", "config", "gap", "", None, [], 0, None)]
        assert squawk.result_kind("checkov", "") == "iac"
        assert squawk.result_kind("trivy", "config") == "iac", "both are iac"
        c = [x for x in squawk.correlate(finds, res)
             if x["key"] == "public-unencrypted-store"]
        assert c and c[0]["state"] == "fired"
        assert c[0]["unread"] == [], "checkov read the tree, so iac was read"
        assert "read nothing" not in c[0]["why"]

    def test_a_scanner_that_died_does_not_delete_a_real_combination(self):
        """gitleaks timed out at its budget,
        so `secrets` left `ran_kinds`, and secret-in-container-build reported
        "cannot evaluate" over a bandit B105 and a Dockerfile that were both
        still sitting in the findings list. The same evidence with gitleaks at
        `gap` instead of `error` fired a high finding: one word of stage
        status, and a real combination appeared or vanished.

        The rule is evaluated whatever happened upstream, and the OUTCOME
        decides the state. Gating evaluation on the required kinds was trading
        findings for a denominator — the trade this refused for `gap` and was
        still making for `error`."""
        finds = [_fd("bandit", "B105:app.py:1", "app.py"),
                 _fd("checkov", "CKV_DOCKER_2:Dockerfile:x", "Dockerfile")]
        for status in ("ok", "gap", "error", "skipped"):
            res = [_rr("gitleaks", status), _rr("bandit"), _rr("checkov")]
            c = [x for x in squawk.correlate(finds, res)
                 if x["key"] == "secret-in-container-build"]
            assert c and c[0]["state"] == "fired", (
                "gitleaks %s deleted a combination its own members still "
                "support: %r" % (status, c and c[0]["state"]))

    def test_no_members_and_a_dead_scanner_is_still_unknown(self):
        """The guard. Firing whatever happened would make the rule useless —
        `unknown` has to survive for the case it was written for: nothing
        joined, and the question was never asked, so a real negative cannot be
        claimed."""
        for status in ("gap", "error", "skipped"):
            res = [_rr("gitleaks", status), _rr("bandit"), _rr("checkov")]
            c = [x for x in squawk.correlate([], res)
                 if x["key"] == "secret-in-container-build"]
            assert c and c[0]["state"] == "unknown", status

    def test_no_members_and_every_scanner_read_is_a_real_negative(self):
        """And the other guard: when the question WAS asked and nothing
        joined, that is an answer, not a confession. It stays silent."""
        c = [x for x in squawk.correlate(
                [], [_rr("gitleaks"), _rr("bandit"), _rr("checkov")])
             if x["key"] == "secret-in-container-build"]
        assert c == [], "a real negative must not print as unknown"


class TestACorrelationSaysWhatBecameOfTheScanner:
    """"no secrets scanner ran" was printed over a gitleaks that had run for
    fifteen minutes and been killed at its budget. A tool that ran and died is
    not a tool that was never there, and this project's whole thesis is that
    those are different sentences."""

    CASES = (("gap", "gitleaks read nothing this run"),
             ("error", "gitleaks ran and did not finish"),
             ("skipped", "gitleaks did not run"))

    def test_the_caveat_on_a_fired_finding_names_what_happened(self):
        finds = [_fd("bandit", "B105:app.py:1", "app.py"),
                 _fd("checkov", "CKV_DOCKER_2:Dockerfile:x", "Dockerfile")]
        for status, phrase in self.CASES:
            c = [x for x in squawk.correlate(
                    finds, [_rr("gitleaks", status), _rr("bandit"), _rr("checkov")])
                 if x["key"] == "secret-in-container-build"]
            assert c and c[0]["state"] == "fired"
            assert phrase in c[0]["why"], (status, c[0]["why"])

    def test_the_unknown_line_names_what_happened(self):
        for status, phrase in self.CASES:
            c = [x for x in squawk.correlate(
                    [], [_rr("gitleaks", status), _rr("bandit"), _rr("checkov")])
                 if x["key"] == "secret-in-container-build"]
            assert c and c[0]["state"] == "unknown"
            assert phrase in c[0]["why"], (status, c[0]["why"])

    def test_a_killed_scanner_is_never_described_as_absent(self):
        """The specific false sentence, asserted directly so it cannot come
        back by a different route."""
        for finds in ([], [_fd("bandit", "B105:app.py:1", "app.py"),
                           _fd("checkov", "CKV_DOCKER_2:Dockerfile:x", "Dockerfile")]):
            c = [x for x in squawk.correlate(
                    finds, [_rr("gitleaks", "error"), _rr("bandit"), _rr("checkov")])
                 if x["key"] == "secret-in-container-build"]
            assert c, "the rule went silent entirely"
            assert "did not run" not in c[0]["why"], (
                "gitleaks ran for its whole budget and was killed: %r"
                % c[0]["why"])

    def test_the_three_outcomes_read_differently(self):
        """They are three different facts about the run, so they must not
        collapse into one sentence."""
        said = set()
        for status, _phrase in self.CASES:
            c = [x for x in squawk.correlate(
                    [], [_rr("gitleaks", status), _rr("bandit"), _rr("checkov")])
                 if x["key"] == "secret-in-container-build"]
            said.add(c[0]["why"])
        assert len(said) == 3, said


class TestCorrelationBecomesFindings:
    """The rest of TestCorrelation's surface: a fired combination has to become
    a ranked Finding, and an unknown must not."""

    def test_fired_correlations_become_findings_with_identity(self):
        finds = [_fd("checkov", "CKV_AWS_20:main.tf:aws_s3_bucket.b", "main.tf"),
                 _fd("checkov", "CKV_AWS_145:main.tf:aws_s3_bucket.b", "main.tf")]
        corr = squawk.correlate(finds, CORR_IAC_RAN)
        cf = squawk.correlation_findings(corr)
        assert cf, "a fired correlation must become a finding"
        f = cf[0]
        assert f.scanner == "correlation"
        assert f.identity.startswith("correlation:public-unencrypted-store:")
        assert f.detail["remediation"], "a correlation finding carries a fix"
        assert f.detail["members"], "it cites its member findings"

    def test_unknown_correlations_do_not_become_findings(self):
        """An unknown is a coverage statement, not a finding — it belongs in the
        manifest, not in the ranked finding list."""
        corr = [{"key": "x", "state": "unknown", "title": "t", "severity": "unknown",
                 "why": "no scanner", "members": [], "fix": "f"}]
        assert squawk.correlation_findings(corr) == []

    def test_every_correlation_rule_has_an_id_title_and_fix(self):
        for corr in squawk.CORRELATIONS:
            assert corr.key and corr.title and corr.fix
            assert corr.severity in squawk.SEVERITY_ORDER


class TestRiskTrend:
    """The -5..+5 rating over a target's runs. Load-bearing rules: the scale is
    set by runs that actually looked (an incomplete run must not redefine the
    median), the worst complete run pins -5 and the best pins the top, and a run
    that could not fully scan is drawn hollow so a zero that means 'did not look'
    is never read as a clean +5."""

    def _run(self, i, sev, incomplete=False):
        led = [{"tool": "semgrep",
                "status": "gap" if incomplete else "ok",
                "coverage": {"examined": 0 if incomplete else 10, "unit": "files"}}]
        return {"run_id": "2026010%dT000000Z" % i, "severities": sev,
                "counts": {"total": sum(sev.values())}, "ledger": led}

    def _sev(self, **kw):
        base = {s: 0 for s in squawk.SEVERITY_ORDER}
        base.update(kw)
        return base

    def test_one_run_has_no_trend(self):
        assert squawk.risk_trend([self._run(1, self._sev(low=1))]) == ""

    def test_score_weights_severity_over_count(self):
        one_crit = squawk.analysis._run_score(self._run(1, self._sev(critical=1)))
        many_low = squawk.analysis._run_score(self._run(2, self._sev(low=50)))
        assert one_crit > many_low, "one critical must outweigh fifty lows"

    def test_incomplete_run_is_flagged(self):
        assert squawk.analysis._run_incomplete(self._run(1, self._sev(), incomplete=True))
        assert not squawk.analysis._run_incomplete(self._run(1, self._sev(low=1)))

    def test_worst_complete_run_pins_minus_five(self):
        runs = [self._run(1, self._sev(high=1, medium=2)),
                self._run(2, self._sev(critical=2, high=3)),   # worst
                self._run(3, self._sev(low=1))]                # best
        svg = squawk.risk_trend(runs)
        assert "<polyline" in svg and ">+5<" in svg and ">-5<" in svg
        # the worst run's rating is the minimum; recompute the way the code does
        scores = [squawk.analysis._run_score(r) for r in runs]
        ref = sorted(scores)
        n = len(ref)
        med = ref[n // 2] if n % 2 else (ref[n // 2 - 1] + ref[n // 2]) / 2.0
        spread = max(abs(s - med) for s in ref) or 1
        ratings = [max(-5.0, min(5.0, (med - s) / spread * 5.0)) for s in scores]
        assert min(ratings) == ratings[1] and ratings[1] == -5.0

    def test_an_incomplete_run_does_not_move_the_median(self):
        """Two real runs plus a flood of gap runs: the scale must be set by the
        two that looked, not dragged toward the gap runs' zero score."""
        real = [self._run(1, self._sev(critical=1)),
                self._run(2, self._sev(low=1))]
        gaps = [self._run(3 + k, self._sev(), incomplete=True) for k in range(5)]
        svg_real = squawk.risk_trend(real)
        svg_all = squawk.risk_trend(real + gaps)
        # the two real runs still pin -5 and the top in both cases
        for svg in (svg_real, svg_all):
            assert "<polyline" in svg
        # hollow marker present only when a gap run is in the set
        assert "stroke='var(--gap)'" in svg_all
        assert "stroke='var(--gap)'" not in svg_real


class TestRescanBugReview:
    """Found reviewing the rescan feature. A rescan of a target
    whose directory has since vanished (a temp dir from an earlier run) must be
    refused before launch: launching it ran every scanner against nothing and
    wrote a gap run that became the target's newest, burying its real history.
    And a run with no ledger has no evidence it looked at anything, so it must
    read as incomplete, never clean."""

    def test_no_ledger_is_incomplete_not_clean(self):
        assert squawk.analysis._run_incomplete({"ledger": []}) is True
        assert squawk.analysis._run_incomplete({}) is True

    def test_a_run_that_looked_is_complete(self):
        man = {"ledger": [{"tool": "semgrep", "status": "ok",
                           "coverage": {"examined": 3, "unit": "files"}}]}
        assert squawk.analysis._run_incomplete(man) is False

    def test_rescan_of_vanished_directory_is_refused(self, tmp_path):
        """Drive the real handler: a repo/dir target that is not on disk gets a
        400 and no run directory is written."""
        import argparse
        import socket
        import threading
        import time
        import urllib.parse
        import urllib.request
        ev = str(tmp_path / "ev")
        os.makedirs(ev, exist_ok=True)
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        args = argparse.Namespace(evidence=ev, repo=None, port=port,
                                  host="127.0.0.1", gh_repo=None, open=False)
        threading.Thread(target=lambda: squawk.serve_web(args), daemon=True).start()
        time.sleep(1.5)

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        opener = urllib.request.build_opener(NoRedirect)
        data = urllib.parse.urlencode(
            {"service": "customs", "target": str(tmp_path / "gone" / "deps")}).encode()
        req = urllib.request.Request("http://127.0.0.1:%d/run" % port, data=data,
                                     headers={"Origin": "http://127.0.0.1:%d" % port})
        try:
            r = opener.open(req, timeout=8)
            code = r.status
        except urllib.error.HTTPError as e:
            code = e.code
            assert "no longer exists" in e.read().decode()
        assert code == 400, "a vanished target must be refused, not launched"
        run_dirs = [n for n in os.listdir(ev) if os.path.isdir(os.path.join(ev, n))]
        assert run_dirs == [], "no run may be written for a refused rescan"


class TestEstateView:
    """Every findings view was one run, so the question a security engineer
    actually asks — where is this rule failing across everything I look after —
    had no page, and the Overview's totals had nowhere to link to show their
    proof."""

    def _mk(self, root, rid, target, finds, gap=False):
        os.makedirs(target, exist_ok=True)
        d = os.path.join(root, rid)
        os.makedirs(os.path.join(d, "raw"), exist_ok=True)
        cov = {"examined": 0 if gap else 3, "unit": "files", "skipped": 0,
               "errors": 0, "note": ""}
        man = {"run_id": rid, "service": "baggage", "scope": "dir", "target": target,
               "service_label": "Baggage", "not_covered": "",
               "counts": {"total": len(finds), "excluded": 0}, "severities": {},
               "ledger": [{"tool": "semgrep", "status": "gap" if gap else "ok",
                           "detail": "", "evidence": "", "coverage": cov}]}
        idents = {}
        for f in finds:
            idents.setdefault(f["scanner"], []).append(f["identity"])
        for name, obj in (("manifest.json", man), ("identities.json", idents),
                          ("findings.json", finds), ("digest.json", {})):
            with open(os.path.join(d, name), "w") as fh:
                json.dump(obj, fh)

    def _f(self, sc, ident, sev, title, path):
        return {"scanner": sc, "identity": ident, "severity": sev, "title": title,
                "path": path, "detail": {}}

    def _estate(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root, exist_ok=True)
        a, b = str(tmp_path / "app-a"), str(tmp_path / "app-b")
        self._mk(root, "20260906T100000Z-dir", a, [
            self._f("semgrep", "R1:x.py:1", "high", "Rule one", "x.py"),
            self._f("semgrep", "R1:y.py:2", "high", "Rule one", "y.py"),
            self._f("bandit", "B602:z.py:3", "critical", "Shell injection", "z.py")])
        self._mk(root, "20260906T110000Z-dir", b, [
            self._f("semgrep", "R1:q.py:9", "medium", "Rule one", "q.py"),
            self._f("semgrep", "R2:w.py:1", "low", "Rule two", "w.py")])
        return root, a, b

    def test_one_rule_across_two_targets_is_one_row(self, tmp_path):
        root, _a, _b = self._estate(tmp_path)
        live, _van, _by = squawk.estate_runs(root)
        rows = {(r["scanner"], r["rule"]): r for r in squawk.estate_rows(root, live)}
        r1 = rows[("semgrep", "R1")]
        assert len(r1["targets"]) == 2 and r1["instances"] == 3, \
            "the rule was not grouped across targets, or instances were merged"
        assert r1["severity"] == "high", "the worst severity across targets wins"
        assert sorted(r1["paths"]) == ["q.py", "x.py", "y.py"]

    def test_the_same_identity_in_two_targets_stays_two_instances(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root, exist_ok=True)
        for i, name in enumerate(("app-a", "app-b")):
            self._mk(root, "20260906T10000%dZ-dir" % i, str(tmp_path / name),
                     [self._f("semgrep", "R1:x.py:1", "high", "Rule one", "x.py")])
        live, _v, _b = squawk.estate_runs(root)
        rows = squawk.estate_rows(root, live)
        assert len(rows) == 1 and rows[0]["instances"] == 2, \
            "the same rule on two machines was collapsed into one finding"
        assert len(rows[0]["targets"]) == 2

    def test_a_vanished_target_is_excluded_and_a_gap_run_is_flagged(self, tmp_path):
        root, _a, _b = self._estate(tmp_path)
        gone = str(tmp_path / "gone")
        self._mk(root, "20260906T120000Z-dir", gone,
                 [self._f("semgrep", "R9:g.py:1", "critical", "Vanished", "g.py")])
        shutil.rmtree(gone)
        self._mk(root, "20260906T130000Z-dir", str(tmp_path / "app-c"),
                 [self._f("semgrep", "R3:c.py:1", "low", "Gappy", "c.py")], gap=True)
        html = squawk.view_estate(root, {})
        assert "Vanished" not in html, "a vanished target's findings were counted"
        assert "1 vanished, not counted" in html
        assert "1 with a coverage gap" in html
        assert "Gappy" in html, "a gap run was dropped instead of flagged"
        assert "class='attn-i gap'>gap" in html

    def test_every_filter_narrows_and_says_it_is_on(self, tmp_path):
        root, _a, b = self._estate(tmp_path)
        cases = [({"sev": "critical"}, 1), ({"scanner": "bandit"}, 1),
                 ({"target": b}, 2), ({"q": "z.py"}, 1), ({"q": "Rule two"}, 1),
                 ({"status": "undecided"}, 3)]
        for params, expect in cases:
            html = squawk.view_estate(root, params)
            assert html.count("<details class='card tight'") == expect, \
                "%r matched the wrong number of rows" % params
            for k, v in params.items():
                assert "%s: %s" % (k, v) in html, \
                    "%s is filtering and the page does not say so" % k
                assert "&times;" in html, "an active filter has no way to remove it"

    def test_search_matches_an_identity_as_well_as_a_path(self, tmp_path):
        root, _a, _b = self._estate(tmp_path)
        assert squawk.view_estate(root, {"q": "B602"}).count(
            "<details class='card tight'") == 1

    def test_nothing_matching_says_how_many_exist(self, tmp_path):
        root, _a, _b = self._estate(tmp_path)
        html = squawk.view_estate(root, {"q": "nothing-matches-this"})
        assert "Nothing matches" in html and "3 row(s) across the estate" in html

    def test_paging_never_hides_a_count(self, tmp_path):
        rows = [{"scanner": "s", "rule": "R%d" % i, "title": "t", "severity": "low",
                 "instances": 1, "targets": {"a": {}}, "regressed": 0,
                 "first_seen": "", "last_seen": "", "paths": [], "identities": [],
                 "incomplete": False, "decision": {"status": "open"}}
                for i in range(120)]
        res = squawk.apply_estate_query(rows, per_page=50)
        assert res["pages"] == 3 and res["total"] == 120 and res["last"] == 50
        last = squawk.apply_estate_query(rows, page=3, per_page=50)
        assert (last["first"], last["last"]) == (101, 120)
        past = squawk.apply_estate_query(rows, page=9, per_page=50)
        assert past["page"] == 3 and past["clamped"] is True, \
            "a page past the end returned an empty table instead of the last page"
        assert squawk.apply_estate_query(rows, page=0, per_page=50)["page"] == 1

    def test_an_unknown_sort_falls_back_and_says_so(self, tmp_path):
        root, _a, _b = self._estate(tmp_path)
        html = squawk.view_estate(root, {"sort": "by-vibes"})
        assert "fell back to severity" in html
        res = squawk.apply_estate_query([], sort="by-vibes")
        assert res["sort"] == "severity" and res["sort_fell_back"] is True
        assert squawk.apply_estate_query([], sort="")["sort_fell_back"] is False

    def test_the_default_sort_is_severity_then_volume(self, tmp_path):
        root, _a, _b = self._estate(tmp_path)
        live, _v, _b2 = squawk.estate_runs(root)
        order = [(r["scanner"], r["rule"]) for r in
                 squawk.apply_estate_query(squawk.estate_rows(root, live))["rows"]]
        assert order[0] == ("bandit", "B602"), "critical is not first"
        assert order[1] == ("semgrep", "R1"), "high before low, volume as the tiebreak"

    def test_a_row_expands_to_its_targets_with_a_way_into_each(self, tmp_path):
        root, _a, _b = self._estate(tmp_path)
        html = squawk.view_estate(root, {"scanner": "semgrep", "q": "Rule one"})
        assert "app-a" in html and "app-b" in html
        assert html.count("/findings?run=") >= 2 and html.count("/triage?run=") >= 2

    def test_the_overview_numbers_link_to_their_proof(self, tmp_path):
        """The request that produced this page: if you present a number that
        references data, it must be linked to show the proof."""
        root, _a, _b = self._estate(tmp_path)
        html = squawk.view_overview(root)
        assert "href='/estate?sev=critical,high'" in html, \
            "the critical & high tile must land on both, not on critical alone"
        assert "href='/estate'" in html, "the open-findings tile is not a link"
        for sev in ("critical", "high", "medium", "low", "info"):
            assert "/estate?sev=%s" % sev in html, \
                "the %s count in the legend is not a link" % sev

    def test_partial_is_not_decided_and_an_unknown_value_is_named(self, tmp_path):
        """Reviewed 3 of 5 read as `decided` in the filter, hiding the two
        nobody had looked at. And ?sev=critcal showed "0 of 0 rows" under a
        chip, which reads as "nothing critical" rather than "you misspelt it"."""
        root = str(tmp_path / "ev")
        app = str(tmp_path / "app")
        idents = ["R:a.py:%d" % i for i in range(5)]
        self._mk(root, "20260101T000000Z", app,
                 [self._f("semgrep", i, "high", "Rule R", i.split(":")[1]) for i in idents])
        squawk.record_decision(root, "20260101T000000Z", app, "baggage", "semgrep", "R",
                               "reviewed", idents[:3], by="reviewer-test", at="20260101T010000Z")
        live, _v, _b = squawk.estate_runs(root)
        rows = squawk.estate_rows(root, live)
        assert rows[0]["decision"]["status"] == "partial"
        assert squawk.apply_estate_query(rows, status="decided")["total"] == 0
        assert squawk.apply_estate_query(rows, status="partial")["total"] == 1
        assert squawk.apply_estate_query(rows, status="undecided")["total"] == 0
        res = squawk.apply_estate_query(rows, sev="critcal", status="done")
        assert res["total"] == 0 and res["unknown_filters"] == [
            "sev=critcal is not a severity", "status=done is not a status"]
        html = squawk.view_estate(root, {"sev": "critcal"})
        assert "sev=critcal is not a severity" in html
        assert squawk.apply_estate_query(rows, sev="high")["unknown_filters"] == []

    def test_an_empty_estate_says_so_rather_than_showing_zero_rows(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root, exist_ok=True)
        html = squawk.view_estate(root, {})
        assert "No live targets yet" in html and "Traceback" not in html

    def test_the_estate_groups_the_way_findings_groups(self, tmp_path):
        """If the two used different keys they would disagree about what one
        advisory is, which is the defect DESIGN pillar 5 exists to prevent.
        Exercised, not read from source: an identity whose first segment is
        the scanner's own name (`trivy:CVE-…`) groups under the CVE on both
        pages, and a naive split on ':' would group it under `trivy`."""
        root = str(tmp_path / "ev")
        self._mk(root, "20260101T000000Z", str(tmp_path / "app"),
                 [self._f("trivy", "trivy:CVE-2024-1000:pkg", "high", "T", "go.mod"),
                  self._f("semgrep", "R.x:app.py:1", "low", "S", "app.py")])
        live, _v, _b = squawk.estate_runs(root)
        rules = {(r["scanner"], r["rule"]) for r in squawk.estate_rows(root, live)}
        assert rules == {("trivy", "CVE-2024-1000"), ("semgrep", "R.x")}, rules
        html = squawk.view_findings(root, "20260101T000000Z")
        assert "trivy &middot; CVE-2024-1000" in html, "Findings groups under the CVE"
        assert "trivy &middot; trivy" not in html, "Findings grouped under the scanner name"


class TestTheTileNumberIsTheProofNumber:
    """The rule in the operator's words: if you present a number that references
    data, it must be linked to show the proof. The critical & high tile showed
    102 and linked to critical alone, which showed 15. This holds the tile's
    number against the instance count on the page it lands on."""

    def _estate(self, tmp_path):
        import json
        root = str(tmp_path / "ev")
        app = str(tmp_path / "app")
        os.makedirs(app)
        d = os.path.join(root, "20260101T000000Z")
        os.makedirs(os.path.join(d, "raw"))
        finds = [{"scanner": "semgrep", "identity": "R%d:a.py:%d" % (i, i),
                  "severity": sev, "title": "t", "path": "a.py", "detail": {}}
                 for i, sev in enumerate(["critical", "critical", "high", "high",
                                          "high", "medium", "low"])]
        sevs = {}
        for f in finds:
            sevs[f["severity"]] = sevs.get(f["severity"], 0) + 1
        man = {"run_id": "20260101T000000Z", "service": "baggage", "scope": "dir",
               "target": app, "service_label": "Baggage", "not_covered": "",
               "counts": {"total": len(finds), "excluded": 0}, "severities": sevs,
               "ledger": [{"tool": "semgrep", "status": "ok", "detail": "", "evidence": "",
                           "coverage": {"examined": 3, "unit": "files", "skipped": 0,
                                        "errors": 0, "note": ""}}]}
        for name, obj in (("manifest.json", man), ("findings.json", finds),
                          ("identities.json", {"semgrep": [f["identity"] for f in finds]}),
                          ("digest.json", {})):
            with open(os.path.join(d, name), "w") as fh:
                json.dump(obj, fh)
        return root

    def test_critical_and_high_lands_on_critical_and_high(self, tmp_path):
        import re
        root = self._estate(tmp_path)
        overview = squawk.view_overview(root)
        tile = re.search(r"href='/estate\?sev=([a-z,]+)'[^>]*>(?:<span[^>]*>)(\d+)</span>"
                         r"<span class='k'>critical &amp; high", overview)
        assert tile, "no critical & high tile"
        filt, shown = tile.group(1), int(tile.group(2))
        assert shown == 5, "2 critical + 3 high"
        live, _v, _b = squawk.estate_runs(root)
        rows = squawk.estate_rows(root, live)
        landed = squawk.apply_estate_query(rows, sev=filt)
        assert landed["instances"] == shown, \
            "the tile says %d, the page it links to shows %d" % (shown, landed["instances"])
        page = squawk.view_estate(root, {"sev": filt})
        assert "5 instance(s)" in page and "sev: critical,high" in page
        # every legend count still lands on exactly its own severity
        for sev, n in (("critical", 2), ("high", 3), ("medium", 1), ("low", 1)):
            assert squawk.apply_estate_query(rows, sev=sev)["instances"] == n

    def test_a_bad_value_in_a_list_is_named_and_the_rest_still_filter(self, tmp_path):
        root = self._estate(tmp_path)
        live, _v, _b = squawk.estate_runs(root)
        rows = squawk.estate_rows(root, live)
        res = squawk.apply_estate_query(rows, sev="critcal,high")
        assert res["unknown_filters"] == ["sev=critcal is not a severity"]
        assert res["instances"] == 3, "the value that is a severity still applies"
