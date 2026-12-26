"""Cloud inventory: what the estate holds, what is watching it, and how
readings compare.
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from typing import ClassVar

import squawk

from support import (
    _exposed,
    _fired,
    _run_probe,
    patch_web,
)


def _unknown(records, key):
    return [r for r in records if r["key"] == key and r["state"] == "unknown"]


class TestPartialCloudReadIsNeverClean:
    """The single most important property here: a rule may only say "nothing
    found" over data it actually has."""

    def test_a_failed_group_read_makes_the_rule_unknown(self):
        inv = _exposed()
        inv["reads"]["us-test-1"]["security-groups"] = {
            "status": "error", "detail": "AccessDenied", "count": 0}
        inv["resources"]["us-test-1"]["security-groups"] = []
        recs = squawk.analysis.correlate_cloud(inv)
        for key in ("reachable-admin-port", "reachable-over-permitted"):
            assert not _fired(recs, key)
            unknown = _unknown(recs, key)
            assert unknown, "%s must be unknown, never a clean nothing" % key
            assert "AccessDenied" in unknown[0]["why"]

    def test_an_unread_region_is_named_not_counted_as_clean(self):
        inv = _exposed()
        inv["regions_enabled"] = ["us-test-1", "eu-test-9"]
        inv["regions_unread"] = ["eu-test-9"]
        recs = squawk.analysis.correlate_cloud(inv)
        unknown = _unknown(recs, "reachable-admin-port")
        assert unknown and "eu-test-9" in unknown[0]["why"]
        assert "1 of 2" in unknown[0]["why"]

    def test_a_budget_stopped_read_is_unknown_too(self):
        inv = _exposed()
        inv["reads"]["us-test-1"]["instances"] = {
            "status": "unread", "detail": "the 600s budget ran out first",
            "count": 0}
        assert _unknown(squawk.analysis.correlate_cloud(inv),
                        "reachable-admin-port")

    def test_an_unreadable_role_does_not_read_as_a_safe_role(self):
        inv = _exposed(profile_arn="arn:aws:iam::0:instance-profile/p", role="")
        inv["instance_profiles"] = {"arn:aws:iam::0:instance-profile/p": {
            "status": "unknown", "detail": "AccessDenied", "role": ""}}
        recs = squawk.analysis.correlate_cloud(inv)
        assert not _fired(recs, "reachable-over-permitted")
        assert _fired(recs, "reachable-admin-port"), \
            "the reachability half is still known and must still be reported"


class TestCloudUnknownsReachTheReader:
    """A question this run could not answer must reach the same panel as every
    other question it could not answer.

    The rules run inside the normalizer, which may only return findings, so the
    unknowns had nowhere to go: a denied region was computed, logged, and
    dropped, and the run reported one finding and no doubt. Worse, the first
    fix silently found nothing on every real run —
    a StageResult carries its raw path relative to the run directory, and
    reading it back without that directory opens nothing. Every unit test still
    passed, because they built records directly and never went near a file.
    This one goes near the file."""

    def _run_dir(self, tmp_path, payload):
        run_dir = tmp_path / "run"
        (run_dir / "raw").mkdir(parents=True)
        (run_dir / "raw" / "cloud-inventory.json").write_text(
            json.dumps(payload), encoding="utf-8")
        res = squawk.StageResult("cloudinv", "inventory", "ok", "", 
                                 os.path.join("raw", "cloud-inventory.json"),
                                 [], 0, None)
        return str(run_dir), [res]

    def test_a_denied_region_is_reported_as_unknown(self, tmp_path):
        inv = _exposed()
        inv["regions_enabled"] = ["us-test-1", "us-test-2"]
        inv["regions_read"] = ["us-test-1", "us-test-2"]
        inv["reads"]["us-test-2"] = dict(
            inv["reads"]["us-test-1"],
            **{"security-groups": {"status": "error",
                                   "detail": "UnauthorizedOperation", "count": 0}})
        inv["resources"]["us-test-2"] = {k: [] for k in inv["resources"]["us-test-1"]}
        run_dir, results = self._run_dir(tmp_path, inv)
        recs = squawk.analysis.cloud_correlations(results, run_dir)
        assert recs, "reading the stage's own evidence back returned nothing"
        unknown = [r for r in recs if r["state"] == "unknown"]
        assert unknown, "the denied region vanished"
        assert any("UnauthorizedOperation" in r["why"] for r in unknown)
        assert any(r["state"] == "fired" for r in recs)

    def test_a_relative_raw_path_is_resolved_against_the_run_dir(self, tmp_path):
        run_dir, results = self._run_dir(tmp_path, _exposed())
        assert results[0].raw_file == os.path.join("raw", "cloud-inventory.json"), \
            "the fixture must use the relative path a real run records"
        assert squawk.analysis.cloud_correlations(results, run_dir)

    def test_a_missing_or_corrupt_raw_file_does_not_raise(self, tmp_path):
        res = squawk.StageResult("cloudinv", "inventory", "error", "", 
                                 "raw/nope.json", [], 0, None)
        assert squawk.analysis.cloud_correlations([res], str(tmp_path)) == []
        (tmp_path / "raw").mkdir()
        (tmp_path / "raw" / "bad.json").write_text("{not json", encoding="utf-8")
        bad = squawk.StageResult("cloudinv", "inventory", "ok", "",
                                 "raw/bad.json", [], 0, None)
        assert squawk.analysis.cloud_correlations([bad], str(tmp_path)) == []

    def test_other_stages_are_left_alone(self, tmp_path):
        run_dir, _results = self._run_dir(tmp_path, _exposed())
        other = squawk.StageResult("gitleaks", "detect", "ok", "",
                                   os.path.join("raw", "cloud-inventory.json"),
                                   [], 0, None)
        assert squawk.analysis.cloud_correlations([other], run_dir) == []


# --------------------------------------------------------------------------- #
# Three defects from the first real Security Hub read of a live account
# (2026-09-08). Each test below fails against the code as it stood that
# morning. Fixtures are synthetic and carry a documentation-range account id;
# nothing from the account that produced them is in this file.
# --------------------------------------------------------------------------- #

class TestTheAttackAlarmDoesNotFireOnControls:
    """7500 said "evidence of an active attack" about ordinary configuration findings, because `"c2"
    in "ec2"`."""

    def _asff(self, title, ftype="", status="FAILED", scanner="awscli"):
        return {"scanner": scanner, "title": title, "path": "",
                "detail": {"type": ftype, "rule": "", "status": status}}

    def test_ec2_in_a_title_is_not_command_and_control(self):
        f = self._asff("EC2 subnets should not automatically assign public IP addresses")
        assert not squawk.analysis._looks_like_an_attack(f), \
            "'c2' matched inside 'ec2' — the substring bug"

    def test_ec2_in_an_arn_is_not_command_and_control(self):
        f = self._asff("EBS volumes should be in a backup plan")
        f["path"] = "arn:aws:ec2:us-east-1:000000000000:volume/vol-0abc"
        f["detail"]["rule"] = "arn:aws:ec2:us-east-1:000000000000:volume/vol-0abc"
        assert not squawk.analysis._looks_like_an_attack(f)

    def test_a_control_evaluation_can_never_be_an_incident(self):
        """The structural gate, independent of any wording: a finding with a
        compliance status is a statement about configuration at rest."""
        worst = self._asff("Ensure no backdoor or trojan malicious exfiltration",
                           status="FAILED")
        assert squawk.analysis._is_control_evaluation(worst)

    def test_a_real_guardduty_type_still_fires(self):
        """The alarm must still work. These are GuardDuty's own finding
        types, which is the vocabulary the marker list is drawn from."""
        for title, ftype in (
                ("Bitcoin tool related domain name queried by EC2 instance",
                 "CryptoCurrency:EC2/BitcoinTool.B"),
                ("EC2 instance is communicating with a command and control server",
                 "Backdoor:EC2/C&CActivity.B"),
                ("SSH brute force attacks", "UnauthorizedAccess:EC2/SSHBruteForce"),
                ("Data exfiltration through DNS queries",
                 "Trojan:EC2/DNSDataExfiltration")):
            f = self._asff(title, ftype=ftype, status="")
            assert not squawk.analysis._is_control_evaluation(f)
            assert squawk.analysis._looks_like_an_attack(f), \
                "the alarm stopped recognising %s" % ftype

    def test_the_markers_are_matched_at_word_boundaries(self):
        """Every marker, against a word that merely contains it. This is the
        general form of the bug, so it is tested in the general form."""
        for mark in squawk.analysis.ATTACK_MARKERS:
            if not mark[:1].isalnum():
                continue
            f = self._asff("z%s configuration guidance" % mark, status="")
            assert not squawk.analysis._looks_like_an_attack(f), \
                "%r matched inside a longer word" % mark

    def test_the_end_to_end_alarm_stays_silent_on_a_control_only_run(self, tmp_path):
        run = tmp_path / "20260101T000000Z-aws"
        (run / "raw").mkdir(parents=True)
        findings = [dict(self._asff(t), identity="c%d:0:r" % i, severity="high")
                    for i, t in enumerate([
                        "EC2 subnets should not automatically assign public IP addresses",
                        "EBS volumes should be in a backup plan",
                        "VPC default security groups should not allow inbound traffic"])]
        (run / "findings.json").write_text(json.dumps(findings), encoding="utf-8")
        man = {"_dir": str(run), "run_id": run.name, "service": "cloudaws",
               "target": "000000000000", "ledger": [{"tool": "awscli", "status": "ok"}],
               "counts": {"total": len(findings)}, "severities": {"high": 3}}
        codes = [r["code"] for r in squawk.analysis.squawk_check(str(tmp_path), man)]
        assert "7500" not in codes, "a control-only run reported an active attack"


class TestAlarmLinesMaskTheAccount:
    """The CLI header masked the account id; the alarm lines two rows below it
    printed all twelve digits inside every resource ARN, and those are the
    lines people paste."""

    def _raised(self):
        # The real shape since plan 11 step 3: an alarm line can carry a
        # denial, and an AWS denial under SSO carries the operator's address.
        return [{"code": "7700",
                 "why": "1 critical finding(s) in account 123456789012",
                 "detail": ["Something bad x2 — "
                            "arn:aws:ec2:us-east-1:123456789012:volume/vol-0abc",
                            "policy status (An error occurred (AccessDenied) "
                            "when calling the GetBucketPolicyStatus operation: "
                            "User: arn:aws:sts::123456789012:assumed-role/"
                            "AWSReservedSSO_Admin_abc/someone@example.com is "
                            "not authorized)"]}]

    def test_the_cli_lines_are_masked(self):
        text = "\n".join(squawk.analysis.squawk_lines(self._raised()))
        assert "someone@example.com" not in text, "an address reached the terminal"
        assert "123456789012" not in text, "the account id reached the terminal"
        assert "********9012" in text
        assert "vol-0abc" in text, "masking must not eat the resource id"

    def test_the_web_banner_is_masked(self):
        html = squawk.web.squawk_banner(self._raised())
        assert "someone@example.com" not in html
        assert "123456789012" not in html
        assert "********9012" in html

    def test_the_record_itself_keeps_the_real_arn(self):
        """Evidence stays true. An operator cannot act on a masked ARN, and
        the evidence directory is theirs and owner-only — it is the thing that
        LEAVES the machine that gets masked."""
        raised = self._raised()
        squawk.analysis.squawk_lines(raised)
        assert "123456789012" in raised[0]["detail"][0], \
            "masking mutated the record instead of the rendering"


class TestInventoryIsShownNotJustReasonedOver:
    """The first real run examined 318 resources across 17 regions and the
    screen said "0 findings". True, and useless: the operator asked what is out
    there and was handed a zero. These cover what is shown instead."""

    def _multi(self, regions=("us-test-1", "us-test-2"), instances=True,
               risky_port=22):
        payload = {"account": "000000000000",
                   "regions_enabled": list(regions), "regions_read": list(regions),
                   "regions_unread": [], "reads": {}, "resources": {},
                   "instance_profiles": {}, "roles": {}}
        for n, region in enumerate(regions):
            res = {
                "vpcs": [{"VpcId": "vpc-%d" % n}],
                "subnets": [{"SubnetId": "subnet-%d" % n, "VpcId": "vpc-%d" % n},
                            {"SubnetId": "private-%d" % n, "VpcId": "vpc-%d" % n}],
                "route-tables": [{"RouteTableId": "rtb-%d" % n, "VpcId": "vpc-%d" % n,
                                  "Associations": [{"SubnetId": "subnet-%d" % n}],
                                  "Routes": [{"DestinationCidrBlock": "0.0.0.0/0",
                                              "GatewayId": "igw-%d" % n,
                                              "State": "active"}]}],
                "internet-gateways": [{"InternetGatewayId": "igw-%d" % n,
                                       "Attachments": [{"VpcId": "vpc-%d" % n,
                                                        "State": "available"}]}],
                "security-groups": [{"GroupId": "sg-%d" % n, "VpcId": "vpc-%d" % n,
                                     "IpPermissions": [
                                         {"IpProtocol": "tcp", "FromPort": risky_port,
                                          "ToPort": risky_port,
                                          "IpRanges": ["0.0.0.0/0"],
                                          "Ipv6Ranges": []}]}],
                "network-interfaces": [],
                "instances": ([{"InstanceId": "i-%d" % n, "State": "running",
                                "SubnetId": "subnet-%d" % n, "VpcId": "vpc-%d" % n,
                                "PublicIpAddress": "203.0.113.%d" % (n + 1),
                                "InstanceProfileArn": "",
                                "SecurityGroups": ["sg-%d" % n]}] if instances else []),
            }
            payload["resources"][region] = res
            payload["reads"][region] = {
                k: {"status": "ok", "detail": "", "count": len(v)}
                for k, v in res.items()}
        return payload

    def test_totals_add_up_across_regions(self):
        s = squawk.analysis.inventory_summary(self._multi())
        t = s["totals"]
        assert t["vpcs"] == 2 and t["subnets"] == 4 and t["instances"] == 2
        assert s["regions_read"] == 2 and s["regions_enabled"] == 2
        assert s["resources"] == sum(
            t[k] for k in ("vpcs", "subnets", "route_tables", "igws",
                           "groups", "enis", "instances"))

    def test_public_subnets_are_derived_per_region(self):
        s = squawk.analysis.inventory_summary(self._multi())
        assert s["totals"]["public_subnets"] == 2, \
            "one of the two subnets per region routes to an IGW"

    def test_a_web_port_open_to_the_world_is_not_counted_as_risky(self):
        """A group open to everyone on 443 is a web server doing its job. If
        that reddens the tile, the tile stops being read."""
        s = squawk.analysis.inventory_summary(self._multi(risky_port=443))
        assert s["totals"]["world_open_groups"] == 2
        assert s["totals"]["risky_open_groups"] == 0
        assert s["world_open_ports"] == []

    def test_an_admin_port_open_to_the_world_is(self):
        s = squawk.analysis.inventory_summary(self._multi(risky_port=3389))
        assert s["totals"]["risky_open_groups"] == 2
        assert "3389/RDP" in s["world_open_ports"]

    def test_no_instances_is_said_out_loud(self):
        """The honesty case this account produced: every rule shipped is about
        an instance, so an account with none gets a clean answer from checks
        that never had a subject."""
        s = squawk.analysis.inventory_summary(self._multi(instances=False))
        caveats = " ".join(squawk.analysis.inventory_caveats(s))
        assert "No EC2 instances" in caveats
        assert "none of them had a subject" in caveats
        assert "not the same as an account with nothing dangerous" in caveats

    def test_latent_exposure_is_named_when_nothing_is_behind_it(self):
        s = squawk.analysis.inventory_summary(
            self._multi(instances=False, risky_port=22))
        caveats = " ".join(squawk.analysis.inventory_caveats(s))
        assert "latent, not live" in caveats

    def test_unread_regions_appear_in_the_caveats(self):
        inv = self._multi()
        inv["regions_enabled"] = ["us-test-1", "us-test-2", "eu-test-9"]
        inv["regions_unread"] = ["eu-test-9"]
        caveats = " ".join(squawk.analysis.inventory_caveats(
            squawk.analysis.inventory_summary(inv)))
        assert "eu-test-9" in caveats and "Nothing here covers them" in caveats

    def test_the_scope_caveat_is_always_present(self):
        """Even a perfect run must say what it did not look at.

        Held as a property rather than a phrase: a summary with nothing wrong
        in it still returns a caveat, and one of them scopes this section
        against the whole account. Whether that sentence is *true* is a
        different question, kept by TestCoverageProseMatchesWhatIsRead.
        """
        for inv in (self._multi(), self._multi(instances=False)):
            caveats = squawk.analysis.inventory_caveats(
                squawk.analysis.inventory_summary(inv))
            assert caveats, "a clean run printed no caveat at all"
            assert any("whole-account" in c for c in caveats), caveats

    def _evidence(self, tmp_path, payload):
        run = tmp_path / "20260101T000000Z-aws"
        (run / "raw").mkdir(parents=True)
        (run / "raw" / "cloud-inventory.json").write_text(
            json.dumps(payload), encoding="utf-8")
        # A real run always carries a ledger, and since plan 11 step 2 the
        # panels read it before the file — a stage with no row is not a
        # reading. A fixture without one tests a run that cannot exist.
        return [{"run_id": run.name, "service": "cloudinventory",
                 "target": "000000000000", "severities": {}, "counts": {"total": 0},
                 "ledger": [{"tool": t, "status": "ok", "detail": ""}
                            for t in squawk.web.CLOUD_READINGS],
                 "_dir": str(run)}]

    def test_the_panel_shows_the_counts(self, monkeypatch, tmp_path):
        runs = self._evidence(tmp_path, self._multi(instances=False))
        patch_web(monkeypatch, "list_runs", lambda _r: runs)
        html, summary = squawk.web.cloud_inventory_panel(str(tmp_path))
        assert summary["regions_read"] == 2, \
            "the panel hands its summary back so the watching panel can join it"
        assert "What is in this account" in html
        assert "us-test-1" in html and "us-test-2" in html
        assert "No EC2 instances" in html, "the caveat must be on the page too"

    def test_the_panel_is_absent_with_no_inventory_run(self, monkeypatch, tmp_path):
        patch_web(monkeypatch, "list_runs", lambda _r: [])
        assert squawk.web.cloud_inventory_panel(str(tmp_path)) == ("", {})

    def test_unreadable_evidence_shows_a_reason_not_a_zero(self, monkeypatch,
                                                           tmp_path):
        runs = self._evidence(tmp_path, self._multi())
        (tmp_path / "20260101T000000Z-aws" / "raw" /
         "cloud-inventory.json").write_text("{not json", encoding="utf-8")
        patch_web(monkeypatch, "list_runs", lambda _r: runs)
        html, summary = squawk.web.cloud_inventory_panel(str(tmp_path))
        assert summary == {}, "a summary that could not be read must be empty"
        # The ledger says this stage is ok and the file will not parse. That is
        # a third thing, and it is not a reading either.
        assert "This reading is not available" in html
        assert "could not be read" in html
        assert "Nothing older is substituted" in html

    def test_the_cli_prints_the_same_summary(self, tmp_path):
        runs = self._evidence(tmp_path, self._multi(instances=False))
        lines = "\n".join(squawk.cli.inventory_lines(runs[0]))
        assert "Inventory — " in lines
        assert "0 EC2 instances" in lines, \
            "the zero that explains why nothing fired must not be filtered out"
        assert "What this does not tell you:" in lines

    def test_the_cli_summary_is_only_for_inventory_runs(self, tmp_path):
        runs = self._evidence(tmp_path, self._multi())
        other = dict(runs[0], service="cloudaws")
        assert squawk.cli.inventory_lines(other) == []

    def test_junk_does_not_raise(self):
        for junk in ({}, {"regions_read": "no"}, {"regions_read": ["r"]},
                     {"resources": None, "regions_read": ["r"]}):
            s = squawk.analysis.inventory_summary(junk)
            squawk.analysis.inventory_caveats(s)


class TestDefaultOnlyRegionsCollapse:
    """Sixteen rows of the same default VPC is one fact and fifteen
    repetitions, and a table a reader scrolls past hides the row that
    mattered."""

    def _region(self, name, **kw):
        row = {"region": name, "vpcs": 1, "subnets": 3, "public_subnets": 3,
               "route_tables": 1, "igws": 1, "groups": 1, "world_open_groups": 0,
               "risky_open_groups": 0, "world_open_ports": [], "enis": 0,
               "instances": 0, "running": 0, "public_instances": 0,
               "unreadable": []}
        row.update(kw)
        return row

    def test_a_busy_region_keeps_its_row(self):
        summary = {"regions": [self._region("us-east-1", vpcs=4, instances=7,
                                            enis=102, groups=47),
                               self._region("eu-west-1")]}
        kept, folded = squawk.analysis.split_regions(summary)
        assert [r["region"] for r in kept] == ["us-east-1"]
        assert [r["region"] for r in folded] == ["eu-west-1"]

    def test_a_default_region_with_a_risky_group_is_not_folded_away(self):
        summary = {"regions": [self._region("eu-west-1", risky_open_groups=1,
                                            world_open_groups=1)]}
        kept, folded = squawk.analysis.split_regions(summary)
        assert [r["region"] for r in kept] == ["eu-west-1"] and folded == []

    def test_a_region_that_could_not_be_read_is_never_folded_away(self):
        summary = {"regions": [self._region("eu-west-1",
                                            unreadable=["security-groups"])]}
        kept, folded = squawk.analysis.split_regions(summary)
        assert [r["region"] for r in kept] == ["eu-west-1"] and folded == []

    def test_the_fold_is_reported_as_an_observation(self):
        summary = {"regions": [self._region("r%d" % n) for n in range(16)],
                   "totals": {"instances": 1, "public_instances": 1},
                   "broad_reasons": []}
        caveats = " ".join(squawk.analysis.inventory_caveats(summary))
        assert "16 region(s) contain nothing but the default VPC" in caveats
        assert "routes straight to the internet" in caveats


class TestAReadingDatesItself:
    """From the reference design the operator pointed at: "Every figure below is
    from that one saved reading — a page load costs nothing and dates itself."
    A number is worth what the reader knows about where it came from."""

    def _summary(self, **kw):
        base = {"account": "123456789012",
                "read_as": ("arn:aws:sts::123456789012:assumed-role/"
                            "AWSReservedSSO_Admin_x/First.Last@example.com"),
                "read_at": "2026-09-09T12:00:00Z", "api_calls": 90,
                "elapsed_seconds": 1.3, "resources": 255, "regions_read": 10,
                "regions_enabled": 10, "regions_active": 1, "regions_unread": [],
                "regions": [], "broad_reasons": [],
                "totals": {"running": 7, "enis": 103, "public_instances": 0,
                           "risky_open_groups": 0, "groups": 56,
                           "world_open_groups": 2, "broad_roles": 0, "roles": 6,
                           "unevaluated_roles": 0}}
        base.update(kw)
        return base

    def test_age_is_read_from_the_stamp(self):
        import calendar
        import time as _t
        taken = calendar.timegm(_t.strptime("2026-09-09T12:00:00Z",
                                            "%Y-%m-%dT%H:%M:%SZ"))
        age = squawk.analysis.reading_age(self._summary(), now=taken + 7200)
        assert abs(age - 2.0) < 0.01

    def test_a_reading_with_no_stamp_has_no_age_rather_than_zero(self):
        assert squawk.analysis.reading_age(self._summary(read_at="")) is None
        assert squawk.analysis.reading_age(self._summary(read_at="junk")) is None

    def test_the_header_states_provenance_and_redacts_it(self):
        html = squawk.web.cloud_panels._reading_header(self._summary(), {"run_id": "r"})
        assert "read as" in html and "90 read-only API call(s)" in html
        assert "one saved reading" in html
        assert "123456789012" not in html
        assert "First.Last@example.com" not in html

    def test_a_stale_reading_says_which_estate_it_describes(self, monkeypatch):
        import calendar
        import time as _t
        taken = calendar.timegm(_t.strptime("2026-09-09T12:00:00Z",
                                            "%Y-%m-%dT%H:%M:%SZ"))
        monkeypatch.setattr(squawk.analysis.time, "time",
                            lambda: taken + 3600 * 40)
        html = squawk.web.cloud_panels._reading_header(self._summary(), {"run_id": "r"})
        assert "This reading is" in html
        assert "describes the estate that was" in html
        assert "run cloudinventory" in html, "it must say how to take a fresh one"

    def test_a_fresh_reading_carries_no_banner(self, monkeypatch):
        import calendar
        import time as _t
        taken = calendar.timegm(_t.strptime("2026-09-09T12:00:00Z",
                                            "%Y-%m-%dT%H:%M:%SZ"))
        monkeypatch.setattr(squawk.analysis.time, "time", lambda: taken + 600)
        html = squawk.web.cloud_panels._reading_header(self._summary(), {"run_id": "r"})
        assert "This reading is" not in html

    def test_human_hours_reads_without_arithmetic(self):
        assert squawk.web.human_hours(0.5) == "30m"
        assert squawk.web.human_hours(3.25) == "3.2h"
        assert squawk.web.human_hours(96) == "4.0d"

    def test_the_headline_declares_a_floor_when_roles_were_unreadable(self):
        s = self._summary()
        s["totals"] = dict(s["totals"], broad_roles=1, unevaluated_roles=2)
        roles = next(f for f in squawk.analysis.headline_facts(s)
                     if f["key"] == "roles")
        assert roles["value"].startswith("≥"), \
            "a count over roles that were not all read is a floor"
        assert "FLOOR" in roles["note"] and "not fully readable" in roles["note"]

    def test_the_headline_says_so_when_everything_was_read(self):
        roles = next(f for f in squawk.analysis.headline_facts(self._summary())
                     if f["key"] == "roles")
        assert roles["value"] == "0"
        assert "every policy on 6 instance role(s) read" in roles["note"], (
            "the claim is that all six were read — see "
            "TestTheRolesTileSaysWhichRoles for why it names the population")

    def test_unread_regions_are_a_headline_not_a_footnote(self):
        s = self._summary(regions_unread=["eu-north-1", "sa-east-1"])
        fact = next(f for f in squawk.analysis.headline_facts(s)
                    if f["key"] == "unread")
        assert fact["value"] == "2" and fact["weight"] == "warn"
        assert "eu-north-1" in fact["note"]

    def test_no_unread_regions_shows_a_dash_not_a_zero(self):
        fact = next(f for f in squawk.analysis.headline_facts(self._summary())
                    if f["key"] == "unread")
        assert fact["value"] == "—" and fact["weight"] == ""

    def test_an_inventory_run_that_fired_nothing_is_not_called_empty(self):
        """"none returned" is right for a Security Hub read that came back
        empty and wrong for an inventory that examined 300 resources."""
        assert "no combination fired" in squawk.web.cloud._cloud_found(
            {"service": "cloudinventory"})
        assert "none returned" in squawk.web.cloud._cloud_found({"service": "cloudaws"})

    def test_the_provenance_survives_a_round_trip_through_evidence(self, tmp_path):
        run = tmp_path / "20260101T000000Z-aws"
        (run / "raw").mkdir(parents=True)
        payload = {"account": "123456789012", "read_as": "arn:aws:sts::1:x",
                   "read_at": "2026-09-09T12:00:00Z", "api_calls": 90,
                   "elapsed_seconds": 1.3, "regions_enabled": ["r"],
                   "regions_read": ["r"], "regions_unread": [],
                   "reads": {}, "resources": {}, "roles": {},
                   "instance_profiles": {}}
        (run / "raw" / "cloud-inventory.json").write_text(json.dumps(payload),
                                                          encoding="utf-8")
        s = squawk.analysis.inventory_summary(payload)
        assert s["api_calls"] == 90 and s["read_at"] == "2026-09-09T12:00:00Z"


class TestWhatIsWatchingThisAccount:
    """An account with GuardDuty off in sixteen of seventeen regions looks, to
    every tool that reads only Security Hub, exactly like an account with
    nothing wrong in sixteen regions."""

    def _payload(self, **kw):
        regions = ["us-east-1", "us-east-2", "eu-west-1"]
        regional = {}
        for r in regions:
            home = r == "us-east-1"
            regional[r] = {
                "guardduty": {"state": "on" if home else "off",
                              "detail": "4 of 6 feature(s) on" if home else "none",
                              "features_on": ["DNS_LOGS", "FLOW_LOGS"] if home else [],
                              "features_off": ["RUNTIME_MONITORING"] if home else []},
                "config": {"state": "on" if home else "off", "detail": ""},
                "securityhub": {"state": "on" if home else "off", "detail": ""},
                "inspector": {"state": "on" if home else "off", "detail": ""},
                "accessanalyzer": {"state": "on" if home else
                                   ("unknown" if r == "eu-west-1" else "off"),
                                   "detail": "AccessDenied"},
            }
        payload = {"account_id": "123456789012", "read_as": "arn:x",
                   "read_at": "2026-09-09T12:00:00Z", "api_calls": 33,
                   "elapsed_seconds": 2.0, "regions_enabled": regions,
                   "regions_read": regions, "regions_unread": [],
                   "regional": regional,
                   "account": {
                       "cloudtrail": {"state": "on", "detail": "1 multi-region"},
                       "root": {"state": "on", "detail": "root MFA on"},
                       "s3block": {"state": "off", "detail": "none configured"},
                       "password": {"state": "off", "detail": "no policy"}}}
        payload.update(kw)
        return payload

    def _row(self, summary, key):
        return next(r for r in summary["services"] if r["key"] == key)

    def test_on_in_one_region_of_three_is_partial_not_on(self):
        s = squawk.analysis.enablement_summary(self._payload())
        row = self._row(s, "guardduty")
        assert row["state"] == "partial"
        assert row["detail"] == "1 of 3 region(s)"
        assert "off in" in row["note"] and "us-east-2" in row["note"]

    def test_off_and_could_not_tell_are_both_said(self):
        """The first version used elif, so a service off in some regions and
        UNREADABLE in another reported only the ones we could see."""
        row = self._row(squawk.analysis.enablement_summary(self._payload()),
                        "accessanalyzer")
        assert "off in" in row["note"]
        assert "could not tell in eu-west-1" in row["note"], \
            "the region nobody could read vanished behind the ones we could"

    def test_on_everywhere_readable_but_unreadable_somewhere_is_not_on(self):
        payload = self._payload()
        for r in ("us-east-2", "eu-west-1"):
            payload["regional"][r]["config"] = {"state": "unknown",
                                                "detail": "AccessDenied"}
        row = self._row(squawk.analysis.enablement_summary(payload), "config")
        assert row["state"] == "partial", \
            "calling the account covered on the regions that answered is the " \
            "substitution this tool refuses"

    def test_everything_unreadable_is_unknown_never_off(self):
        payload = self._payload()
        for r in payload["regional"]:
            payload["regional"][r]["config"] = {"state": "unknown", "detail": "x"}
        assert self._row(squawk.analysis.enablement_summary(payload),
                         "config")["state"] == "unknown"

    def test_off_everywhere_is_off(self):
        payload = self._payload()
        for r in payload["regional"]:
            payload["regional"][r]["config"] = {"state": "off", "detail": "none"}
        assert self._row(squawk.analysis.enablement_summary(payload),
                         "config")["state"] == "off"

    def test_account_wide_services_are_carried_through(self):
        s = squawk.analysis.enablement_summary(self._payload())
        assert self._row(s, "cloudtrail")["state"] == "on"
        assert self._row(s, "s3block")["state"] == "off"
        assert self._row(s, "password")["scope"] == "account"

    def test_guardduty_features_are_split_on_and_off(self):
        feats = squawk.analysis.enablement_summary(
            self._payload())["guardduty_features"]
        assert "DNS_LOGS" in feats["on"] and "RUNTIME_MONITORING" in feats["off"]
        assert not set(feats["on"]) & set(feats["off"]), \
            "a feature on somewhere must not also be listed as off"

    def test_junk_does_not_raise(self):
        for junk in ({}, {"regional": None}, {"regional": {"r": None}},
                     {"regions_read": "no", "regional": {}}):
            squawk.analysis.enablement_summary(junk)


class TestRunningAndNotWatched:
    """The join the whole plan is about: exposure comes from the inventory,
    coverage from the enablement read, and neither alone can say it."""

    INV: ClassVar[dict] = {"regions": [
        {"region": "us-east-1", "instances": 3, "risky_open_groups": 0,
         "public_instances": 0},
        {"region": "eu-west-1", "instances": 0, "risky_open_groups": 1,
         "public_instances": 0},
        {"region": "ap-south-1", "instances": 0, "risky_open_groups": 0,
         "public_instances": 0}]}

    def _en(self, **kw):
        base = {"services": [
            {"key": "guardduty", "label": "GuardDuty", "off": [], "unknown": []},
            {"key": "config", "label": "AWS Config", "off": [], "unknown": []},
            {"key": "securityhub", "label": "Security Hub", "off": [],
             "unknown": []}]}
        for row in base["services"]:
            if row["key"] in kw:
                row.update(kw[row["key"]])
        return base

    def test_off_where_something_runs_is_reported(self):
        gaps = squawk.analysis.watching_gaps(
            self.INV, self._en(guardduty={"off": ["us-east-1"]}))
        assert gaps and "GuardDuty is off in us-east-1" in gaps[0]

    def test_off_where_nothing_runs_is_not_reported(self):
        """An idle region with no detector is not a finding, and reporting it
        is how a reader learns to skip the section."""
        assert squawk.analysis.watching_gaps(
            self.INV, self._en(guardduty={"off": ["ap-south-1"]})) == []

    def test_an_unreadable_region_is_unknown_not_clear(self):
        gaps = squawk.analysis.watching_gaps(
            self.INV, self._en(guardduty={"unknown": ["eu-west-1"]}))
        assert gaps and "could not be read" in gaps[0]
        assert "unknown, not clear" in gaps[0]

    def test_a_risky_group_counts_as_worth_watching_without_an_instance(self):
        gaps = squawk.analysis.watching_gaps(
            self.INV, self._en(securityhub={"off": ["eu-west-1"]}))
        assert gaps, "a region whose only exposure is an open group still counts"

    def test_no_enablement_read_produces_no_claim(self):
        assert squawk.analysis.watching_gaps(self.INV, {}) == []
        assert squawk.analysis.watching_gaps({}, self._en()) == []

    def test_a_region_whose_reads_were_refused_is_not_an_idle_region(self):
        """reproduction 5.

        A region whose every read was denied has zero instances and zero open
        groups in the summary, so it fell out of `active` and GuardDuty being
        off there went unsaid — the region nobody could see treated exactly
        like the region with nothing in it.
        """
        inv = {"regions": [
            {"region": "us-east-1", "instances": 0, "risky_open_groups": 0,
             "public_instances": 0,
             "unreadable": ["instances (AccessDenied)"]}]}
        gaps = squawk.analysis.watching_gaps(
            inv, self._en(guardduty={"off": ["us-east-1"]}))
        assert gaps, "a denied region is not an idle region"
        assert "part of the inventory could not be read" in gaps[0]
        assert "unknown" in gaps[0]

    def test_a_denied_region_that_is_also_active_is_said_once(self):
        """It is in `active` on its own merits, so the ordinary line covers
        it and the unknown line must not repeat it."""
        inv = {"regions": [
            {"region": "us-east-1", "instances": 3, "risky_open_groups": 0,
             "public_instances": 0, "unreadable": ["subnets (denied)"]}]}
        gaps = squawk.analysis.watching_gaps(
            inv, self._en(guardduty={"off": ["us-east-1"]}))
        assert len(gaps) == 1 and "GuardDuty is off in us-east-1" in gaps[0]


class TestWhatChangedSinceTheLastReading:
    """Named things first, counts second: a count that moved is a question, and
    a named thing that appeared or vanished is usually the answer."""

    def _reading(self, instances=("i-1",), groups=None, read=("us-east-1",),
                 broken=None, at="2026-09-09T12:00:00Z"):
        groups = groups if groups is not None else ["sg-1"]
        resources, reads = {}, {}
        for region in read:
            resources[region] = {
                "vpcs": [{"VpcId": "vpc-%s" % region}],
                "subnets": [{"SubnetId": "sn-%s" % region,
                             "VpcId": "vpc-%s" % region}],
                "route-tables": [], "internet-gateways": [],
                "security-groups": [{"GroupId": g, "VpcId": "vpc-%s" % region,
                                     "IpPermissions": []} for g in groups],
                "network-interfaces": [],
                "instances": [{"InstanceId": i, "State": "running",
                               "SubnetId": "sn-%s" % region,
                               "VpcId": "vpc-%s" % region,
                               "SecurityGroups": []} for i in instances]}
            reads[region] = {k: {"status": "ok", "detail": "", "count": len(v)}
                             for k, v in resources[region].items()}
            for key in (broken or {}).get(region, []):
                reads[region][key] = {"status": "error", "detail": "AccessDenied",
                                      "count": 0}
        return {"account": "0", "read_at": at, "regions_enabled": list(read),
                "regions_read": list(read), "regions_unread": [],
                "reads": reads, "resources": resources,
                "instance_profiles": {}, "roles": {}}

    def _en(self, guardduty="on", region="us-east-1"):
        return {"regional": {region: {"guardduty": {"state": guardduty,
                                                    "detail": ""}}},
                "regions_read": [region], "regions_enabled": [region],
                "regions_unread": [], "account": {}}

    def test_an_appeared_instance_is_named(self):
        d = squawk.analysis.compare_readings(
            self._reading(instances=("i-1",)),
            self._reading(instances=("i-1", "i-2")))
        assert [(r["kind"], r["id"]) for r in d["appeared"]] == [("instance", "i-2")]
        assert d["vanished"] == []

    def test_a_vanished_instance_is_named(self):
        d = squawk.analysis.compare_readings(
            self._reading(instances=("i-1", "i-2")),
            self._reading(instances=("i-1",)))
        assert [(r["kind"], r["id"]) for r in d["vanished"]] == [("instance", "i-2")]

    def test_counts_that_moved_are_reported_with_their_direction(self):
        d = squawk.analysis.compare_readings(
            self._reading(instances=("i-1",)),
            self._reading(instances=("i-1", "i-2")))
        moved = {r["key"]: r for r in d["moved"]}
        assert moved["instances"]["before"] == 1
        assert moved["instances"]["after"] == 2
        assert moved["instances"]["delta"] == 1

    def test_a_rise_in_exposure_is_weighted_and_a_rise_in_vpcs_is_not(self):
        older = self._reading(groups=[])
        newer = self._reading(groups=["sg-1"])
        newer["resources"]["us-east-1"]["security-groups"][0]["IpPermissions"] = [
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
             "IpRanges": ["0.0.0.0/0"], "Ipv6Ranges": []}]
        d = squawk.analysis.compare_readings(older, newer)
        moved = {r["key"]: r for r in d["moved"]}
        assert moved["risky_open_groups"]["weight"] == "warn"
        assert moved["groups"]["weight"] == ""

    def test_a_service_switched_off_is_the_first_thing_said(self):
        d = squawk.analysis.compare_readings(
            self._reading(), self._reading(),
            self._en("on"), self._en("off"))
        assert len(d["watching"]) == 1
        row = d["watching"][0]
        assert row["label"] == "GuardDuty" and row["before"] == "on"
        assert row["after"] == "off" and row["weight"] == "warn"

    def test_a_service_switched_on_is_reported_without_alarm(self):
        d = squawk.analysis.compare_readings(
            self._reading(), self._reading(), self._en("off"), self._en("on"))
        assert d["watching"][0]["weight"] == ""

    def test_a_service_going_unknown_is_not_reported_as_turned_off(self):
        """That would be a fabrication: what we could see changed, not
        necessarily the account."""
        d = squawk.analysis.compare_readings(
            self._reading(), self._reading(),
            self._en("on"), self._en("unknown"))
        row = d["watching"][0]
        assert row["weight"] == ""
        assert "what we could see changed" in row["why"]

    def test_a_region_read_only_this_time_is_incomparable_not_new(self):
        d = squawk.analysis.compare_readings(
            self._reading(read=("us-east-1",)),
            self._reading(read=("us-east-1", "eu-west-1")))
        assert d["appeared"] == [], \
            "resources in a newly-read region are new to the READING, not the account"
        assert any("eu-west-1" in w and "read this time but not last time" in w
                   for w in d["incomparable"])

    def test_a_region_read_only_last_time_is_incomparable_not_deleted(self):
        d = squawk.analysis.compare_readings(
            self._reading(read=("us-east-1", "eu-west-1")),
            self._reading(read=("us-east-1",)))
        assert d["vanished"] == []
        assert any("nothing here covers them now" in w for w in d["incomparable"])

    def test_a_failed_read_makes_that_region_incomparable(self):
        """The load-bearing one. An instance missing because the read was
        DENIED has not vanished, and saying it did would be the same lie as
        reporting a scanner that never ran as one that found nothing."""
        d = squawk.analysis.compare_readings(
            self._reading(instances=("i-1", "i-2")),
            self._reading(instances=(), broken={"us-east-1": ["instances"]}))
        assert d["vanished"] == [], "a denied read is not a deletion"
        assert d["appeared"] == []
        assert any("could not be read" in w for w in d["incomparable"])

    def test_nothing_changed_is_a_result(self):
        d = squawk.analysis.compare_readings(self._reading(), self._reading())
        assert d["changes"] == 0 and d["incomparable"] == []
        assert any("Nothing changed" in line
                   for line in squawk.analysis.diff_lines(d))

    def test_hours_apart_are_computed_from_the_stamps(self):
        d = squawk.analysis.compare_readings(
            self._reading(at="2026-09-09T10:00:00Z"),
            self._reading(at="2026-09-09T12:30:00Z"))
        assert abs(d["apart_hours"] - 2.5) < 0.01

    def test_the_text_form_leads_with_named_things(self):
        d = squawk.analysis.compare_readings(
            self._reading(instances=("i-1",)),
            self._reading(instances=("i-1", "i-2")),
            self._en("on"), self._en("off"))
        lines = squawk.analysis.diff_lines(d)
        named = next(i for i, s in enumerate(lines) if "appeared: instance" in s)
        counted = next(i for i, s in enumerate(lines) if "EC2 instances:" in s)
        service = next(i for i, s in enumerate(lines) if "GuardDuty" in s)
        assert service < named < counted, \
            "services, then named things, then counts"

    def test_junk_does_not_raise(self):
        for a in ({}, {"resources": None}, {"regions_read": "no"}):
            for b in ({}, {"resources": {"r": None}}):
                squawk.analysis.compare_readings(a, b)

    def test_one_reading_says_so_rather_than_showing_an_empty_diff(self, monkeypatch,
                                                                   tmp_path):
        run = tmp_path / "20260101T000000Z-aws"
        (run / "raw").mkdir(parents=True)
        (run / "raw" / "cloud-inventory.json").write_text(
            json.dumps(self._reading()), encoding="utf-8")
        patch_web(monkeypatch, "list_runs", lambda _r: [
            {"run_id": run.name, "service": "cloudinventory", "_dir": str(run),
             "ledger": [{"tool": t, "status": "ok", "detail": ""}
                        for t in squawk.web.CLOUD_READINGS]}])
        html = squawk.web.cloud_change_panel(str(tmp_path))
        assert "Only one reading is on record" in html
        assert "nothing to compare" in html


def _db_inventory(group_open=True, subnet_public=True, denied=()):
    """An inventory reading a database join can be judged against: one group,
    one subnet, and a route table that reaches an attached gateway."""
    perms = ([{"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432,
               "IpRanges": ["0.0.0.0/0"], "Ipv6Ranges": []}] if group_open else
             [{"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432,
               "IpRanges": ["10.0.0.0/8"], "Ipv6Ranges": []}])
    routes = ([{"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-1"}]
              if subnet_public else
              [{"DestinationCidrBlock": "0.0.0.0/0", "NatGatewayId": "nat-1"}])
    return {
        "regions_read": ["us-east-1"],
        "reads": {"us-east-1": {key: {"status": "error", "detail": "denied"}
                                for key in denied}},
        "resources": {"us-east-1": {
            "vpcs": [{"VpcId": "vpc-1"}],
            "subnets": [{"SubnetId": "subnet-pub", "VpcId": "vpc-1"}],
            "route-tables": [{"RouteTableId": "rtb-1", "VpcId": "vpc-1",
                              "Associations": [{"SubnetId": "subnet-pub"}],
                              "Routes": routes}],
            "internet-gateways": [{"InternetGatewayId": "igw-1",
                                   "Attachments": [{"State": "available"}]}],
            "security-groups": [{"GroupId": "sg-open", "GroupName": "db",
                                 "VpcId": "vpc-1", "IpPermissions": perms}],
            "network-interfaces": [], "instances": []}}}


class TestWhereTheDataIs:
    """S3 and RDS carry the two combinations that put organisations in the
    news, and both are joins: public AND unencrypted, reachable AND
    unencrypted. Neither half is a finding on its own."""

    def _data(self, public=True, encrypted=True, blocked=None, unreadable=(),
              db_public=True, db_encrypted=False):
        return {
            "account": "0", "read_at": "2026-09-09T12:00:00Z", "api_calls": 9,
            "bucket_total": 2, "bucket_limit": 100, "bucket_error": "",
            "account_block_on": blocked,
            "buckets": [{"name": "assets", "region": "us-east-1",
                         "public": public, "encrypted": encrypted,
                         "block": 0, "unreadable": list(unreadable)}],
            "regions_enabled": ["us-east-1"], "regions_read": ["us-east-1"],
            "regions_unread": [],
            "databases": {"us-east-1": {"unreadable": [], "databases": [
                {"id": "reporting-db", "kind": "instance", "engine": "postgres",
                 "public": db_public, "encrypted": db_encrypted,
                 "subnets": [], "groups": []}]}}}

    def _keys(self, data):
        return [r["key"] for r in squawk.analysis.storage_findings(data)]

    def test_a_public_bucket_is_a_finding(self):
        found = squawk.analysis.storage_findings(
            self._data(public=True, encrypted=True, db_public=False))
        assert found[0]["key"] == "bucket-public"
        assert found[0]["severity"] == "high"
        assert "AWS evaluated its policy and said so" in found[0]["why"]

    def test_public_and_unencrypted_is_critical(self):
        found = squawk.analysis.storage_findings(
            self._data(public=True, encrypted=False, db_public=False))
        assert found[0]["key"] == "bucket-public-unencrypted"
        assert found[0]["severity"] == "critical"
        assert "the mistake plus no fallback" in found[0]["why"]

    def test_a_private_bucket_is_not_a_finding_however_unencrypted(self):
        """Unencrypted alone is not exposure. Reporting it as one is how a
        reader learns to skip the section."""
        assert self._keys(self._data(public=False, encrypted=False,
                                     db_public=False)) == []

    def test_the_account_block_changes_what_a_public_policy_means(self):
        """True about the policy, and true about the world. With the block on,
        a policy that says public does not make the bucket public."""
        loose = squawk.analysis.storage_findings(
            self._data(blocked=False, db_public=False))
        held = squawk.analysis.storage_findings(
            self._data(blocked=True, db_public=False))
        assert loose[0]["key"] == "bucket-public"
        assert loose[0]["severity"] == "high"
        assert held[0]["key"] == "bucket-public-policy-blocked"
        assert held[0]["severity"] == "medium"
        assert "the account-wide S3 block is stopping that" in held[0]["why"]
        assert "the day that block came off" in held[0]["why"]

    def test_an_unknown_block_takes_the_stricter_branch(self):
        """A missing input must not soften a verdict."""
        found = squawk.analysis.storage_findings(
            self._data(blocked=None, db_public=False))
        assert found[0]["key"] == "bucket-public"

    def test_an_unreadable_bucket_is_unknown_not_private(self):
        found = squawk.analysis.storage_findings(
            self._data(unreadable=["policy status (AccessDenied)"],
                       db_public=False))
        assert found[0]["key"] == "bucket-unreadable"
        assert found[0]["severity"] == "unknown"
        assert "unknown, not fine" in found[0]["why"]

    def _db(self, data, inventory=None, **kw):
        db = data["databases"]["us-east-1"]["databases"][0]
        db.update(kw)
        return [r for r in squawk.analysis.storage_findings(data, inventory)
                if r["key"].startswith("database")]

    def test_a_public_unencrypted_database_is_critical(self):
        """All three legs: the flag, a group admitting the world on its port,
        and a subnet that routes to an attached gateway."""
        found = self._db(self._data(public=False, db_public=True,
                                    db_encrypted=False),
                         _db_inventory(), port=5432,
                         groups=["sg-open"], subnets=["subnet-pub"])
        assert found[0]["key"] == "database-public-unencrypted"
        assert found[0]["severity"] == "critical"
        assert "cannot be added in place" in found[0]["fix"]
        assert "sg-open admits 0.0.0.0/0 on port 5432" in found[0]["why"]
        assert "subnet-pub routes to igw-1" in found[0]["why"]

    def test_a_public_encrypted_database_is_high(self):
        found = self._db(self._data(public=False, db_public=True,
                                    db_encrypted=True),
                         _db_inventory(), port=5432,
                         groups=["sg-open"], subnets=["subnet-pub"])
        assert found[0]["key"] == "database-public"

    def test_the_flag_alone_is_a_note_not_a_finding(self):
        """reproduction 5. PubliclyAccessible is the console
        wizard's default, and on its own it says only that AWS gave the
        instance a public DNS name."""
        found = self._db(self._data(public=False, db_public=True,
                                    db_encrypted=False),
                         _db_inventory(group_open=False), port=5432,
                         groups=["sg-open"], subnets=["subnet-pub"])
        assert found[0]["key"] == "database-public-flag"
        assert found[0]["severity"] == "low"
        assert "no group on it admits 0.0.0.0/0 on port 5432" in found[0]["why"]

    def test_a_private_subnet_is_also_not_reachable(self):
        found = self._db(self._data(public=False, db_public=True,
                                    db_encrypted=False),
                         _db_inventory(subnet_public=False), port=5432,
                         groups=["sg-open"], subnets=["subnet-pub"])
        assert found[0]["key"] == "database-public-flag"
        assert "no subnet of it routes to an internet gateway" in found[0]["why"]

    def test_no_inventory_is_unknown_not_high(self):
        found = self._db(self._data(public=False, db_public=True,
                                    db_encrypted=False),
                         None, port=5432, groups=["sg-open"],
                         subnets=["subnet-pub"])
        assert found[0]["key"] == "database-reachability-unknown"
        assert found[0]["severity"] == "unknown"

    def test_a_denied_inventory_read_is_unknown_not_reachable(self):
        for denied in (("security-groups",), ("subnets",), ("route-tables",)):
            found = self._db(self._data(public=False, db_public=True,
                                        db_encrypted=False),
                             _db_inventory(denied=denied), port=5432,
                             groups=["sg-open"], subnets=["subnet-pub"])
            assert found[0]["key"] == "database-reachability-unknown", denied
            assert denied[0] in found[0]["why"], denied

    def test_a_group_missing_from_the_inventory_is_unknown(self):
        found = self._db(self._data(public=False, db_public=True,
                                    db_encrypted=False),
                         _db_inventory(), port=5432, groups=["sg-elsewhere"],
                         subnets=["subnet-pub"])
        assert found[0]["key"] == "database-reachability-unknown"

    def test_a_database_with_no_subnet_recorded_is_unknown(self):
        """An Aurora cluster whose subnet group could not be expanded."""
        found = self._db(self._data(public=False, db_public=True,
                                    db_encrypted=False),
                         _db_inventory(), port=5432, groups=["sg-open"],
                         subnets=[])
        assert found[0]["key"] == "database-reachability-unknown"
        assert "no subnet is recorded" in found[0]["why"]

    def test_a_bucket_held_shut_by_its_own_block_is_medium(self):
        """The other half: _bucket_facts read the four settings and nothing
        consulted them."""
        data = self._data(public=True, blocked=False, db_public=False)
        bucket = data["buckets"][0]
        bucket["block"] = {"BlockPublicAcls": False, "IgnorePublicAcls": False,
                           "BlockPublicPolicy": True,
                           "RestrictPublicBuckets": True}
        found = squawk.analysis.storage_findings(data)
        assert found[0]["key"] == "bucket-public-policy-blocked"
        assert found[0]["severity"] == "medium"
        assert "this bucket's own public access block" in found[0]["why"]

    def test_a_block_that_only_covers_acls_does_not_hold_a_policy_shut(self):
        data = self._data(public=True, blocked=False, db_public=False)
        data["buckets"][0]["block"] = {
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": False, "RestrictPublicBuckets": False}
        assert squawk.analysis.storage_findings(data)[0]["key"] == "bucket-public"

    def test_a_block_that_was_never_read_takes_the_stricter_branch(self):
        data = self._data(public=True, blocked=False, db_public=False)
        data["buckets"][0]["block"] = None
        assert squawk.analysis.storage_findings(data)[0]["key"] == "bucket-public"

    def test_a_private_database_is_not_a_finding(self):
        assert [r for r in squawk.analysis.storage_findings(
            self._data(public=False, db_public=False)) ] == []

    def test_an_unreadable_database_read_is_reported(self):
        data = self._data(public=False, db_public=False)
        data["databases"]["us-east-1"]["unreadable"] = ["database instances (denied)"]
        found = squawk.analysis.storage_findings(data)
        assert found[0]["key"] == "database-unreadable"
        assert found[0]["severity"] == "unknown"

    def test_coverage_counts_the_reads_that_answered(self):
        """One global bucket list, plus every region whose database reads
        answered. It counted buckets and databases FOUND, so an account with
        neither examined nothing."""
        cov = squawk.scanners.stage_coverage("cloudstore",
                                             json.dumps(self._data()))
        assert cov.unit == "reads that answered" and cov.examined == 2
        assert "bucket(s) and" in cov.note and "database(s) found" in cov.note

    def test_an_account_with_no_buckets_is_a_result_not_a_gap(self):
        empty = self._data()
        empty["buckets"], empty["bucket_total"] = [], 0
        empty["databases"] = {"us-east-1": {"databases": [], "unreadable": []}}
        status, _detail, _c = squawk.engine._apply_coverage(
            "cloudstore", json.dumps(empty), [], "ok", "0 findings")
        assert status == "ok"

    def test_a_bucket_list_that_failed_is_not_counted_as_answered(self):
        broken = self._data()
        broken["bucket_error"] = "AccessDenied"
        broken["regions_read"] = []
        broken["databases"] = {}
        status, _detail, _c = squawk.engine._apply_coverage(
            "cloudstore", json.dumps(broken), [], "ok", "0 findings")
        assert status == "gap"

    def test_a_bounded_bucket_read_is_declared_a_floor(self):
        data = self._data()
        data["bucket_total"] = 500
        cov = squawk.scanners.stage_coverage("cloudstore", json.dumps(data))
        assert "FLOOR" in cov.note and "cloud_max_buckets" in cov.note
        caveats = " ".join(squawk.analysis.storage_caveats(
            squawk.analysis.storage_summary(data), False))
        assert "1 of 500 bucket(s) were examined" in caveats

    def test_a_complete_read_says_the_negative_is_real(self):
        caveats = " ".join(squawk.analysis.storage_caveats(
            squawk.analysis.storage_summary(
                dict(self._data(), bucket_total=1)), False))
        assert "Every one of the 1 bucket(s)" in caveats

    def test_the_caveats_name_what_is_never_read(self):
        caveats = " ".join(squawk.analysis.storage_caveats(
            squawk.analysis.storage_summary(self._data()), True))
        assert "Object contents are never read" in caveats
        assert "Bucket ACLs and per-object permissions are not read" in caveats
        assert "account-wide S3 block is fully on" in caveats

    def test_an_unreadable_bucket_list_says_nothing_covers_s3(self):
        data = dict(self._data(), bucket_error="AccessDenied", buckets=[])
        caveats = " ".join(squawk.analysis.storage_caveats(
            squawk.analysis.storage_summary(data), False))
        assert "nothing here covers S3 at all" in caveats

    def test_junk_does_not_raise(self):
        for junk in ({}, {"buckets": None}, {"buckets": [None]},
                     {"databases": {"r": None}}):
            squawk.analysis.storage_findings(junk)
            squawk.analysis.storage_summary(junk)
            assert squawk.scanners.norm_cloudstore(json.dumps(junk), "") == []


class TestHowMuchOfTheEstateThisCovers:
    """Squawk reads one account. On a standalone account that is the estate;
    in an organization it is a fraction, and the same number then means
    something different."""

    def _data(self, accounts=(("111111111111", "prod", "ACTIVE"),
                              ("222222222222", "dev", "ACTIVE")),
              this="111111111111", standalone=False, org_error="",
              reaching=None, unreachable=()):
        return {"account": this, "read_at": "2026-09-09T12:00:00Z",
                "api_calls": 5, "standalone": standalone,
                "org_error": org_error,
                "organization": {"id": "o-example", "feature_set": "ALL",
                                 "management_account": "111111111111"},
                "accounts": [{"id": i, "name": n, "status": s}
                             for i, n, s in accounts],
                # Reaching and unreachable only exist if the probe ran, so
                # the flag that says it ran belongs beside them (step 9).
                "profiles_probed": True,
                "profiles_asked": sorted(reaching or {}) + list(unreachable),
                "profiles_reaching": reaching or {},
                "profiles_unreachable": list(unreachable)}

    def test_a_standalone_account_is_the_whole_estate(self):
        s = squawk.analysis.org_summary(self._data(standalone=True, accounts=()))
        caveats = " ".join(squawk.analysis.org_caveats(s))
        assert "it is the whole estate" in caveats
        assert squawk.analysis.org_findings(
            self._data(standalone=True, accounts=())) == []

    def test_one_of_many_says_the_fraction(self):
        s = squawk.analysis.org_summary(self._data())
        assert s["accounts_total"] == 2
        caveats = " ".join(squawk.analysis.org_caveats(s))
        assert "This organization has 2 active account(s)" in caveats
        assert "not the estate" in caveats

    def test_unread_accounts_are_named_as_not_clean(self):
        caveats = " ".join(squawk.analysis.org_caveats(
            squawk.analysis.org_summary(self._data())))
        assert "Unread is not clean" in caveats

    def test_a_profile_that_reaches_another_account_is_counted(self):
        s = squawk.analysis.org_summary(
            self._data(reaching={"dev-profile": "222222222222"}))
        assert s["accounts_reachable"] == 2
        assert s["accounts_unread"] == []
        caveats = " ".join(squawk.analysis.org_caveats(s))
        assert "ARE reachable from this machine" in caveats

    def test_an_inactive_account_is_not_part_of_the_denominator(self):
        s = squawk.analysis.org_summary(self._data(
            accounts=(("111111111111", "prod", "ACTIVE"),
                      ("333333333333", "closed", "SUSPENDED"))))
        assert s["accounts_total"] == 1

    def test_a_run_covering_a_fraction_is_a_finding(self):
        found = squawk.analysis.org_findings(self._data())
        assert len(found) == 1
        assert found[0]["key"] == "organization-mostly-unread"
        assert found[0]["severity"] == "info"
        assert "A clean result here is a clean result about one account" in \
            found[0]["why"]

    def test_full_coverage_produces_no_finding(self):
        assert squawk.analysis.org_findings(
            self._data(reaching={"dev": "222222222222"})) == []

    def test_an_unreadable_organization_is_unknown_not_standalone(self):
        """A member account cannot list the organization. That is different
        from not being in one, and calling it standalone would be a
        fabrication."""
        s = squawk.analysis.org_summary(
            self._data(org_error="AccessDeniedException", accounts=()))
        caveats = " ".join(squawk.analysis.org_caveats(s))
        assert "is unknown" in caveats
        assert "nothing is known about any other" in caveats
        assert squawk.analysis.org_findings(
            self._data(org_error="AccessDeniedException", accounts=())) == []

    def test_the_management_account_is_called_out(self):
        caveats = " ".join(squawk.analysis.org_caveats(
            squawk.analysis.org_summary(self._data())))
        assert "management account" in caveats

    def test_an_expired_profile_is_reported_rather_than_dropped(self):
        s = squawk.analysis.org_summary(
            self._data(unreachable=["stale-profile"]))
        caveats = " ".join(squawk.analysis.org_caveats(s))
        assert "could not say who they are" in caveats

    def test_no_email_is_ever_carried(self):
        """`list-accounts` returns the root email of every account. Real
        addresses for real people, which this tool has no use for and no
        business writing into evidence that outlives the run."""
        import ast
        tree = ast.parse(open(squawk.probes.__file__, encoding="utf-8").read())
        literals = {n.value for n in ast.walk(tree)
                    if isinstance(n, ast.Constant) and isinstance(n.value, str)}
        for field in ("Email", "MasterAccountEmail"):
            assert field not in literals, \
                "the organization read is carrying %s" % field

    def test_coverage_of_a_standalone_account_is_not_a_gap(self):
        cov = squawk.scanners.stage_coverage(
            "cloudorg", json.dumps(self._data(standalone=True, accounts=())))
        assert cov.examined == 1
        assert "whole estate" in cov.note

    def test_coverage_says_the_fraction(self):
        cov = squawk.scanners.stage_coverage("cloudorg",
                                             json.dumps(self._data()))
        assert "read 1 of 2 active account(s)" in cov.note

    def test_the_banner_leads_with_the_fraction(self, monkeypatch, tmp_path):
        run = tmp_path / "20260101T000000Z-aws"
        (run / "raw").mkdir(parents=True)
        (run / "raw" / "cloud-org.json").write_text(json.dumps(self._data()),
                                                    encoding="utf-8")
        patch_web(monkeypatch, "list_runs", lambda _r: [
            {"run_id": run.name, "service": "cloudinventory", "_dir": str(run),
             "ledger": [{"tool": "cloudorg", "status": "ok", "detail": ""}]}])
        html = squawk.web.cloud_estate_banner(str(tmp_path))
        assert "This is 1 of 2 accounts" in html
        assert "unread is not clean" in html
        assert "management account" in html

    def test_junk_does_not_raise(self):
        for junk in ({}, {"accounts": None}, {"accounts": [None]},
                     {"organization": None}):
            squawk.analysis.org_summary(junk)
            squawk.analysis.org_caveats(squawk.analysis.org_summary(junk))
            squawk.analysis.org_findings(junk)
            assert squawk.scanners.norm_cloudorg(json.dumps(junk), "") == []

    def test_no_credential_is_ever_put_in_a_child_environment(self, monkeypatch):
        """A profile NAME reaches the child; a credential never does.

        Asserted over the environment the child actually received, not over
        the source that builds it. The earlier version searched for three
        `child.pop(...)` lines in the text of the function — which a comment
        would satisfy, and which says nothing about the dict that was passed.
        """
        seen = {}

        class _Proc:
            returncode = 0
            stdout = b'{"Account": "000000000000"}'
            stderr = b""

        def fake_run(argv, **kwargs):
            seen["argv"] = argv
            seen["env"] = kwargs.get("env")
            return _Proc()

        for key, value in (("AWS_ACCESS_KEY_ID", "AKIA" + "EXAMPLEKEY000000"),
                           ("AWS_SECRET_ACCESS_KEY", "s" * 40),
                           ("AWS_SESSION_TOKEN", "t" * 60)):
            monkeypatch.setenv(key, value)
        monkeypatch.setattr(squawk.probes.subprocess, "run", fake_run)

        data, why = squawk.probes._aws_json_env(
            ["sts", "get-caller-identity"], 5, {"AWS_PROFILE": "other"})
        assert data == {"Account": "000000000000"} and why == ""

        child = seen["env"]
        assert child["AWS_PROFILE"] == "other", \
            "the profile name is how the CLI is told which profile to use"
        for key in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY",
                    "AWS_SESSION_TOKEN"):
            assert key not in child, key
        blob = " ".join(seen["argv"]) + " " + " ".join(
            "%s=%s" % (k, v) for k, v in child.items())
        for secret in ("AKIA" + "EXAMPLEKEY000000", "s" * 40, "t" * 60):
            assert secret not in blob, "key material reached the child"

    def test_the_profile_probe_waits_for_its_own_acknowledgement(self,
                                                                 monkeypatch):
        """The cloud ack says "read this estate". This asks every
        LOCAL profile who it is, which assumes a role for a role_arn profile
        and runs the configured command for a credential_process one — a
        different thing, on estates the operator did not name."""
        monkeypatch.delenv("SQUAWK_CLOUD_PROFILES_ACK", raising=False)
        monkeypatch.delenv("TOWER_CLOUD_PROFILES_ACK", raising=False)
        ok, why = squawk.probes.profiles_ack()
        assert ok is False and "not set" in why
        monkeypatch.setenv("SQUAWK_CLOUD_PROFILES_ACK", "1")
        ok, why = squawk.probes.profiles_ack()
        assert ok is True and "set" in why

    def test_without_the_acknowledgement_the_probe_never_runs(self, monkeypatch):
        called = []
        monkeypatch.delenv("SQUAWK_CLOUD_PROFILES_ACK", raising=False)
        monkeypatch.delenv("TOWER_CLOUD_PROFILES_ACK", raising=False)
        monkeypatch.setattr(squawk.probes, "_profile_accounts",
                            lambda *a, **k: called.append(a) or ({}, [], ""))

        def responder(argv, _t):
            if argv[0] == "sts":
                return ({"Account": "000000000000", "Arn": "arn:x"}, "")
            return (None, "AWSOrganizationsNotInUseException")

        data, _s, _d = _run_probe(monkeypatch, squawk.probes.aws_organization,
                                  responder)
        assert called == [], "the probe ran without its acknowledgement"
        assert data["profiles_probed"] is False
        assert data["profiles_asked"] == []
        caveats = " ".join(squawk.analysis.org_caveats(
            squawk.analysis.org_summary(data)))
        assert "were not asked who they reach" in caveats
        assert "unknown here — not none" in caveats, \
            "not run must not read as run and found nothing"

    def test_with_the_acknowledgement_it_runs_and_names_what_it_touched(
            self, monkeypatch):
        monkeypatch.setenv("SQUAWK_CLOUD_PROFILES_ACK", "1")
        monkeypatch.setattr(squawk.probes, "run_cmd",
                            lambda *_a, **_k: (0, "alpha\nbravo\n", ""))
        monkeypatch.setattr(
            squawk.probes, "_aws_json_env",
            lambda _argv, _t, env: (({"Account": "222222222222"}, "")
                                    if env["AWS_PROFILE"] == "alpha"
                                    else (None, "expired session")))

        def responder(argv, _t):
            if argv[0] == "sts":
                return ({"Account": "000000000000", "Arn": "arn:x"}, "")
            return (None, "AWSOrganizationsNotInUseException")

        data, _s, _d = _run_probe(monkeypatch, squawk.probes.aws_organization,
                                  responder)
        assert data["profiles_probed"] is True
        assert data["profiles_asked"] == ["alpha", "bravo"], \
            "the evidence says which estates this run touched"
        assert data["profiles_reaching"] == {"alpha": "222222222222"}
        assert data["profiles_unreachable"] and "bravo" in data["profiles_unreachable"][0]

    def test_profiles_beyond_the_cap_are_named_not_dropped(self, monkeypatch):
        monkeypatch.setattr(squawk.probes, "run_cmd",
                            lambda *_a, **_k: (0, "\n".join(
                                "p%d" % i for i in range(30)), ""))
        monkeypatch.setattr(squawk.probes, "_aws_json_env",
                            lambda *_a, **_k: ({"Account": "222222222222"}, ""))
        reached, unreachable, error = squawk.probes._profile_accounts(5, cap=4)
        assert len(reached) == 4 and error == ""
        assert any("26 more profile(s)" in u and "cloud_max_profiles=4" in u
                   for u in unreachable), unreachable


class TestWhatRunsInContainers:
    """An account whose workloads are ECS tasks has no EC2 instances to find,
    and every reachability rule written before this was about an instance."""

    def _data(self, public=True, cidrs=("0.0.0.0/0",), logs=(),
              ecs_public=True, subnets=("sn-public",)):
        return {"account": "0", "read_at": "2026-09-09T12:00:00Z",
                "api_calls": 7, "regions_enabled": ["us-east-1"],
                "regions_read": ["us-east-1"], "regions_unread": [],
                "regional": {"us-east-1": {
                    "eks": [{"name": "prod", "version": "1.30",
                             "public": public, "private": True,
                             "public_cidrs": list(cidrs),
                             "logging": list(logs), "encrypted": False}],
                    "ecs": [{"name": "edge", "cluster": "main",
                             "launch": "FARGATE", "public_ip": ecs_public,
                             "subnets": list(subnets), "groups": ["sg-1"],
                             "running": 3}],
                    "unreadable": []}}}

    def _inv(self, public_subnet="sn-public"):
        return {"regions_read": ["us-east-1"], "reads": {},
                "resources": {"us-east-1": {
                    "vpcs": [{"VpcId": "vpc-1"}],
                    "subnets": [{"SubnetId": s, "VpcId": "vpc-1"}
                                for s in ("sn-public", "sn-private")],
                    "route-tables": [{"RouteTableId": "rtb", "VpcId": "vpc-1",
                                      "Associations": [{"SubnetId": public_subnet}],
                                      "Routes": [{"DestinationCidrBlock": "0.0.0.0/0",
                                                  "GatewayId": "igw-1",
                                                  "State": "active"}]}],
                    "internet-gateways": [{"InternetGatewayId": "igw-1",
                                           "Attachments": [{"VpcId": "vpc-1",
                                                            "State": "available"}]}],
                    "security-groups": [], "network-interfaces": [],
                    "instances": []}}}

    def _keys(self, data, inv=None):
        return {r["key"]: r for r in
                squawk.analysis.container_findings(data, inv)}

    def test_a_kubernetes_api_open_to_the_world_is_high(self):
        """It was critical. High is the scale's answer, not a softening:
        `critical` is a path with NO guard left, and Kubernetes
        authentication is a guard — the same reading that puts SSH on 22 open
        to the world at high. The review's complaint was that the same fact
        carried different weights depending on which stage noticed it."""
        row = self._keys(self._data())["eks-api-open-to-the-world"]
        assert row["severity"] == "high"
        assert "the control plane answers the whole internet" in row["why"]

    def test_a_restricted_public_endpoint_is_low_not_critical(self):
        keys = self._keys(self._data(cidrs=("203.0.113.0/24",)))
        assert "eks-api-open-to-the-world" not in keys
        assert keys["eks-api-public-but-restricted"]["severity"] == "low"

    def test_a_private_endpoint_is_not_a_finding(self):
        keys = self._keys(self._data(public=False, cidrs=()))
        assert "eks-api-open-to-the-world" not in keys
        assert "eks-api-public-but-restricted" not in keys

    def test_a_cluster_with_no_logs_is_reported(self):
        row = self._keys(self._data())["eks-without-control-plane-logs"]
        assert row["severity"] == "low"
        assert "nothing will say what" in row["why"]

    def test_a_cluster_with_logs_is_not(self):
        assert "eks-without-control-plane-logs" not in self._keys(
            self._data(logs=("api", "audit")))

    def test_a_task_taking_a_public_address_in_a_public_subnet_fires(self):
        row = self._keys(self._data(), self._inv())[
            "ecs-service-with-a-public-address"]
        assert row["severity"] == "high"
        assert "sn-public" in row["why"]

    def _inv_with_group(self, permissions):
        inv = self._inv()
        inv["resources"]["us-east-1"]["security-groups"] = [
            {"GroupId": "sg-1", "GroupName": "task", "VpcId": "vpc-1",
             "IpPermissions": permissions}]
        return inv

    def test_a_task_with_an_address_and_no_open_rule_is_a_note(self):
        """Judged like an instance, which is what step 6 did for EC2. An
        address and a route are two legs; the third is a rule somebody can
        connect over. An instance in this position produces nothing and this
        produced HIGH — the same fact, two weights."""
        inv = self._inv_with_group(
            [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
              "IpRanges": ["10.0.0.0/8"], "Ipv6Ranges": []}])
        keys = self._keys(self._data(), inv)
        assert "ecs-service-with-a-public-address" not in keys
        row = keys["ecs-service-public-address-no-open-rule"]
        assert row["severity"] == "low"
        assert "would matter the day a rule opened" in row["why"]

    def test_a_task_behind_a_world_open_rule_on_443_is_not_high(self):
        """"Judged exactly like an instance" has to mean judged
        by the same rule. An instance needs a sensitive port or a broad role; a
        world-open rule on 443 alone is the job and produces nothing. This fired
        HIGH on any world-open TCP rule, so a web service on Fargate behind the
        group every web service has was high while the identical thing on EC2
        was nothing."""
        inv = self._inv_with_group(
            [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
              "IpRanges": ["0.0.0.0/0"], "Ipv6Ranges": []}])
        keys = self._keys(self._data(), inv)
        assert "ecs-service-with-a-public-address" not in keys
        row = keys["ecs-service-public-address-ordinary-ports"]
        assert row["severity"] == "low"
        assert "no administrative or database port" in row["why"]
        assert "own listener, which this does not read" in row["why"]
        assert "ecs-service-public-address-no-open-rule" not in keys

    def test_a_task_behind_a_world_open_rule_on_22_is_high(self):
        """The other half. A sensitive port is what makes an instance in this
        position a finding, and it is what makes a task one."""
        inv = self._inv_with_group(
            [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
              "IpRanges": ["0.0.0.0/0"], "Ipv6Ranges": []}])
        keys = self._keys(self._data(), inv)
        row = keys["ecs-service-with-a-public-address"]
        assert row["severity"] == "high"
        assert "22/SSH" in row["why"]
        assert "ecs-service-public-address-ordinary-ports" not in keys

    def test_a_rule_open_on_everything_reaches_the_sensitive_ports(self):
        """A group open to the world on all traffic admits 22 whether or not
        22 is written down — the same reading an instance gets."""
        inv = self._inv_with_group(
            [{"IpProtocol": "-1", "IpRanges": ["0.0.0.0/0"], "Ipv6Ranges": []}])
        keys = self._keys(self._data(), inv)
        assert keys["ecs-service-with-a-public-address"]["severity"] == "high"

    def test_the_task_and_the_instance_agree_on_the_same_group(self):
        """The defect was one fact getting two weights. This is the thing that
        would have caught it: whatever ports a group admits, the two readers
        name the same ones."""
        for perms, sensitive in (
                ([{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                   "IpRanges": ["0.0.0.0/0"], "Ipv6Ranges": []}], False),
                ([{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                   "IpRanges": ["0.0.0.0/0"], "Ipv6Ranges": []}], True),
                ([{"IpProtocol": "-1",
                   "IpRanges": ["0.0.0.0/0"], "Ipv6Ranges": []}], True)):
            group = {"GroupId": "sg-x", "IpPermissions": perms}
            named = squawk.analysis._named_exposed_ports(
                squawk.analysis._world_open_ports(group))
            assert bool(named) is sensitive, perms
            keys = self._keys(self._data(), self._inv_with_group(perms))
            fired_high = "ecs-service-with-a-public-address" in keys
            assert fired_high is sensitive, perms

    def test_ping_from_anywhere_does_not_make_a_task_reachable(self):
        """The same protocol rule as an instance: a session someone can reach
        a service over, not any rule at all."""
        inv = self._inv_with_group(
            [{"IpProtocol": "icmp", "FromPort": 8, "ToPort": -1,
              "IpRanges": ["0.0.0.0/0"], "Ipv6Ranges": []}])
        keys = self._keys(self._data(), inv)
        assert "ecs-service-with-a-public-address" not in keys
        assert "ecs-service-public-address-no-open-rule" in keys

    def test_a_group_missing_from_the_inventory_keeps_the_stricter_answer(self):
        """A group that is not in the reading is unknown, and an unknown must
        not soften a verdict."""
        keys = self._keys(self._data(), self._inv())
        assert keys["ecs-service-with-a-public-address"]["severity"] == "high"

    def test_the_same_service_in_a_private_subnet_does_not(self):
        """It asks for a public address; its subnet does not route to a
        gateway, so it does not get one that works. Flagging it would be the
        alarm crying wolf on a correct design."""
        keys = self._keys(self._data(subnets=("sn-private",)), self._inv())
        assert "ecs-service-with-a-public-address" not in keys

    def test_without_the_inventory_the_rule_is_stricter(self):
        """A missing input must not soften a verdict."""
        keys = self._keys(self._data(subnets=("sn-private",)), None)
        assert "ecs-service-with-a-public-address" in keys

    def test_an_unreadable_region_is_unknown_not_no_clusters(self):
        data = self._data()
        data["regional"]["us-east-1"]["unreadable"] = ["EKS clusters (denied)"]
        row = self._keys(data)["containers-unreadable"]
        assert row["severity"] == "unknown" and "unknown, not no" in row["why"]

    def test_a_denied_subnet_read_is_unknown_not_a_private_subnet(self):
        """reproduction 5.

        `public_subnets` over a graph whose subnets or route tables were
        refused returns nothing, and the code read nothing as "private
        subnet" — so a service assigning public addresses was dropped in
        exactly the region nobody could see. The denial was in `unreadable`
        all along and this never looked.
        """
        for denied in ("subnets", "route-tables"):
            inv = self._inv()
            inv["reads"] = {"us-east-1": {denied: {"status": "error",
                                                   "detail": "AccessDenied"}}}
            inv["resources"]["us-east-1"][denied] = []
            keys = self._keys(self._data(subnets=("sn-private",)), inv)
            assert "ecs-service-reachability-unknown" in keys, denied
            row = keys["ecs-service-reachability-unknown"]
            assert row["severity"] == "unknown"
            assert "unknown, not no" in row["why"]
            assert "ecs-service-with-a-public-address" not in keys, denied

    def test_a_readable_private_subnet_is_still_not_a_finding(self):
        """The denial is what makes it unknown, not the absence of a match."""
        keys = self._keys(self._data(subnets=("sn-private",)), self._inv())
        assert "ecs-service-reachability-unknown" not in keys
        assert "ecs-service-with-a-public-address" not in keys

    def test_coverage_counts_the_regions_that_answered(self):
        """It counted clusters and services FOUND, so an account with no
        containers examined nothing — which made the run incomplete and
        blanked the panel, with nothing denied."""
        cov = squawk.scanners.stage_coverage("cloudcontain",
                                             json.dumps(self._data()))
        assert cov.unit == "regions read" and cov.examined == 1
        assert "cluster(s) and service(s) found" in cov.note

    def test_an_account_with_no_containers_is_a_result_not_a_gap(self):
        empty = self._data()
        empty["regional"]["us-east-1"] = {"eks": [], "ecs": [], "unreadable": []}
        status, _detail, _c = squawk.engine._apply_coverage(
            "cloudcontain", json.dumps(empty), [], "ok", "0 findings")
        assert status == "ok", "no containers is an answer, not a gap"

    def test_junk_does_not_raise(self):
        for junk in ({}, {"regional": None}, {"regional": {"r": None}}):
            squawk.analysis.container_findings(junk)
            squawk.analysis.container_summary(junk)
            assert squawk.scanners.norm_cloudcontain(json.dumps(junk), "") == []


class TestQueuesTopicsSecretsAndImages:
    """Reachable by policy alone — there is no subnet, no security group and
    no route table between a caller and an SNS topic."""

    ACCOUNT: ClassVar[str] = "123456789012"

    OPEN: ClassVar[dict] = {"Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "sns:Publish"}]}
    # A condition that narrows something OTHER than who: still open, and the
    # medium branch. `aws:PrincipalOrgID` used to sit here, which is why an
    # org-scoped policy was a finding at all.
    NARROWED: ClassVar[dict] = {"Statement": [
        {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sns:Publish",
         "Condition": {"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}}}]}
    ORG_SCOPED: ClassVar[dict] = {"Statement": [
        {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sns:Publish",
         "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-x"}}}]}
    # What `aws sns create-topic` and the console attach to every new topic.
    DEFAULT_TOPIC: ClassVar[dict] = {"Version": "2008-10-17", "Statement": [
        {"Sid": "__default_statement_ID", "Effect": "Allow",
         "Principal": {"AWS": "*"},
         "Action": ["SNS:Publish", "SNS:Subscribe", "SNS:GetTopicAttributes"],
         "Resource": "arn:aws:sns:us-east-1:123456789012:alerts",
         "Condition": {"StringEquals": {"AWS:SourceOwner": "123456789012"}}}]}
    # The subscription policy the SNS console writes onto the target queue.
    SNS_TO_SQS: ClassVar[dict] = {"Statement": [
        {"Effect": "Allow", "Principal": {"AWS": "*"},
         "Action": "sqs:SendMessage",
         "Condition": {"ArnEquals": {
             "aws:SourceArn": "arn:aws:sns:us-east-1:123456789012:alerts"}}}]}

    def _data(self, topic_public=("policy allows ANY principal, with no "
                                  "condition narrowing it",),
              repo_public=(), rotation=False):
        return {"account": "0", "read_at": "2026-09-09T12:00:00Z",
                "api_calls": 9, "truncated": False, "limit": 200,
                "regions_enabled": ["us-east-1"], "regions_read": ["us-east-1"],
                "regions_unread": [],
                "regional": {"us-east-1": {
                    "topics": [{"name": "alerts", "kind": "sns",
                                "encrypted": False,
                                "public": list(topic_public)}],
                    "queues": [{"name": "jobs", "kind": "sqs",
                                "encrypted": True, "public": []}],
                    "secrets": [{"name": "db", "rotation": rotation,
                                 "customer_key": False}],
                    "repositories": [{"name": "app", "scan_on_push": False,
                                      "mutable": True,
                                      "public": list(repo_public)}],
                    "unreadable": []}}}

    def _keys(self, data):
        return {r["key"]: r for r in squawk.analysis.dataservice_findings(data)}

    def test_a_topic_open_to_any_principal_is_high(self):
        row = self._keys(self._data())["messaging-open-to-any-principal"]
        assert row["severity"] == "high"
        assert "the policy is the whole control" in row["why"]

    def test_a_narrowed_policy_is_medium_not_high(self):
        row = self._keys(self._data(
            topic_public=("policy allows any principal, narrowed only by "
                          "aws:principalorgid",)))["messaging-open-to-any-principal"]
        assert row["severity"] == "medium"

    def test_a_topic_with_no_public_statement_is_not_a_finding(self):
        assert self._keys(self._data(topic_public=())) == {}

    def test_a_public_repository_is_reported(self):
        row = self._keys(self._data(
            topic_public=(),
            repo_public=("repository policy allows ANY principal, with no "
                         "condition narrowing it",)))[
            "registry-open-to-any-principal"]
        assert row["severity"] == "high"
        assert "a build often carries more than its author meant" in row["why"]

    def test_no_rotation_is_counted_not_raised(self):
        """A secret nobody can read is not urgent because it is old."""
        assert "secret" not in " ".join(self._keys(self._data()).keys())
        caveats = " ".join(squawk.analysis.dataservice_caveats(
            squawk.analysis.dataservice_summary(self._data())))
        assert "policy question rather than an exposure" in caveats

    def test_mutable_tags_are_explained_not_alarmed(self):
        caveats = " ".join(squawk.analysis.dataservice_caveats(
            squawk.analysis.dataservice_summary(self._data())))
        assert "a tag you deployed is not proof of the image that ran" in caveats
        assert "what makes one hard to investigate" in caveats

    def test_secret_values_are_never_read(self):
        caveats = " ".join(squawk.analysis.dataservice_caveats(
            squawk.analysis.dataservice_summary(self._data())))
        assert "Secret VALUES are never read" in caveats

    def test_no_policy_is_not_the_same_as_no_access(self):
        caveats = " ".join(squawk.analysis.dataservice_caveats(
            squawk.analysis.dataservice_summary(self._data())))
        assert "No policy is not the same as no access" in caveats

    def _reasons(self, doc):
        return squawk.probes._public_policy_reasons(doc, "P", self.ACCOUNT)

    def test_the_public_policy_reader_discriminates(self):
        assert self._reasons(self.OPEN)
        assert "narrowed only by" in self._reasons(self.NARROWED)[0]
        assert self._reasons(
            {"Statement": [{"Effect": "Deny", "Principal": "*"}]}) == []
        assert self._reasons(
            {"Statement": [{"Effect": "Allow",
                            "Principal": {"Service": "s3.amazonaws.com"}}]}
            ) == [], "a service principal is not the world"
        for junk in (None, "", 3, [], {"Statement": "x"}):
            assert self._reasons(junk) == []

    def test_a_condition_that_names_who_is_the_answer_not_a_footnote(self):
        """reproduction 3.

        A `*` principal narrowed by an account, an organization or a source ARN
        is not open to anybody: the condition IS the grant. Reading only the
        key's name made AWS's own default topic policy a finding.
        """
        for name, doc in (("the default SNS topic policy", self.DEFAULT_TOPIC),
                          ("an SNS-to-SQS subscription", self.SNS_TO_SQS),
                          ("an org-scoped policy", self.ORG_SCOPED)):
            assert self._reasons(doc) == [], name

    def test_a_wildcard_condition_value_narrows_nothing(self):
        """`aws:PrincipalAccount` equal to `*` is the same mistake one level
        down: a key that is present and pins nobody."""
        doc = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"},
                              "Action": "sns:Publish",
                              "Condition": {"StringLike": {
                                  "aws:PrincipalAccount": "*"}}}]}
        assert self._reasons(doc), "a wildcard value must not read as narrowing"

    def test_another_account_is_named_not_cleared(self):
        doc = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"},
                              "Action": "sns:Publish",
                              "Condition": {"StringEquals": {
                                  "AWS:SourceOwner": "999988887777"}}}]}
        reasons = self._reasons(doc)
        assert reasons and "which is not this one" in reasons[0]
        assert squawk.probes.is_narrowed_public(reasons[0]), \
            "a named other account is the medium branch, not the high one"
        assert "999988887777" not in reasons[0], "account ids are masked"

    def test_the_org_scoped_repository_is_no_longer_high(self):
        """The ECR half: that branch had no narrowed case at all."""
        data = self._data(repo_public=())
        repo = data["regional"]["us-east-1"]["repositories"][0]
        repo["public"] = list(self._reasons(self.ORG_SCOPED))
        assert not [f for f in squawk.analysis.dataservice_findings(data)
                    if f["key"] == "registry-open-to-any-principal"]
        repo["public"] = list(self._reasons(self.NARROWED))
        fired = [f for f in squawk.analysis.dataservice_findings(data)
                 if f["key"] == "registry-open-to-any-principal"]
        assert fired and fired[0]["severity"] == "medium"
        repo["public"] = list(self._reasons(self.OPEN))
        fired = [f for f in squawk.analysis.dataservice_findings(data)
                 if f["key"] == "registry-open-to-any-principal"]
        assert fired and fired[0]["severity"] == "high"

    def test_coverage_counts_the_regions_that_answered(self):
        """It counted topics, queues, secrets and repositories FOUND."""
        cov = squawk.scanners.stage_coverage("clouddata",
                                             json.dumps(self._data()))
        assert cov.unit == "regions read" and cov.examined == 1
        assert "found" in cov.note

    def test_an_account_with_none_of_them_is_a_result_not_a_gap(self):
        empty = self._data()
        empty["regional"]["us-east-1"] = {"topics": [], "queues": [],
                                          "secrets": [], "repositories": [],
                                          "unreadable": []}
        status, _detail, _c = squawk.engine._apply_coverage(
            "clouddata", json.dumps(empty), [], "ok", "0 findings")
        assert status == "ok"

    def test_junk_does_not_raise(self):
        for junk in ({}, {"regional": None}, {"regional": {"r": None}}):
            squawk.analysis.dataservice_findings(junk)
            squawk.analysis.dataservice_summary(junk)
            assert squawk.scanners.norm_clouddata(json.dumps(junk), "") == []

    def test_every_new_call_is_a_read(self):
        import re
        src = open(squawk.probes.__file__, encoding="utf-8").read()
        block = src[src.index("def _eks_clusters("):]
        verbs = set(re.findall(
            r'"(?:eks|ecs|sns|sqs|secretsmanager|ecr|dynamodb)",\s*"([a-z0-9-]+)"',
            block))
        assert len(verbs) >= 8, "the pattern has gone stale: %s" % sorted(verbs)
        for verb in sorted(verbs):
            assert verb.startswith(("list-", "get-", "describe-")), verb


class TestADeniedRegionIsNotASkippedOne:
    """a region reached and then refused a read is neither read nor
    never-reached, and nothing on the page said so."""

    def _summary(self, denied=("eu-west-1",), unread=()):
        regions = []
        for name in ("us-east-1", "eu-west-1"):
            regions.append({
                "region": name, "vpcs": 1, "subnets": 1, "public_subnets": 0,
                "route_tables": 1, "igws": 0, "groups": 1,
                "world_open_groups": 0, "risky_open_groups": 0,
                "world_open_ports": [], "enis": 0, "instances": 0,
                "running": 0, "public_instances": 0,
                "unreadable": ["security-groups"] if name in denied else []})
        return {"regions": regions, "regions_denied": list(denied),
                "regions_unread": list(unread), "regions_read": 2,
                "regions_enabled": 2, "totals": {"instances": 0, "roles": 0},
                "broad_reasons": []}

    def test_nothing_was_skipped_may_not_print_over_a_denial(self):
        facts = {f["key"]: f for f in
                 squawk.analysis.headline_facts(self._summary())}
        assert facts["unread"]["note"] != "nothing was skipped"
        assert "read refused" in facts["unread"]["note"]

    def test_it_may_print_when_both_are_zero(self):
        facts = {f["key"]: f for f in
                 squawk.analysis.headline_facts(self._summary(denied=()))}
        assert facts["unread"]["note"] == "nothing was skipped"
        assert facts["denied"]["value"] == "—"

    def test_a_denied_region_is_its_own_headline(self):
        facts = {f["key"]: f for f in
                 squawk.analysis.headline_facts(self._summary())}
        assert facts["denied"]["value"] == "1"
        assert facts["denied"]["weight"] == "warn"
        assert "eu-west-1" in facts["denied"]["note"]

    def test_a_denied_region_keeps_its_row(self):
        """Folded into "16 regions hold nothing but the default VPC", a denial
        renders as an absence — and the Could not read column has nothing to
        show."""
        kept, folded = squawk.analysis.split_regions(self._summary())
        assert "eu-west-1" in [r["region"] for r in kept]
        assert "eu-west-1" not in [r["region"] for r in folded]

    def test_the_caveats_name_the_denied_regions(self):
        caveats = " ".join(squawk.analysis.inventory_caveats(self._summary()))
        assert "answered some reads and refused others" in caveats
        assert "eu-west-1" in caveats
        assert "short by whatever was in them" in caveats


class TestEveryCountThePageShowsIsDiffed:
    """A reading went from 40 network interfaces to 41 and the comparison
    said:

        What changed since the last reading — 0 change(s), 24.1h apart
        Nothing changed, over readings that covered the same ground both times.

    That is a positive claim of no change, not an absence of news, and it was
    made over a count the page had just printed. `enis` and `roles` were in
    neither `TRACKED_COUNTS` nor `ID_FIELDS`, so a new one appeared under no
    heading at all.

    The structural test is the point. A total added to the summary later, and
    shown on the page, becomes invisible to the comparison unless somebody
    remembers to track it. Nobody has to remember now."""

    def test_no_total_is_shown_without_being_diffed(self):
        tracked = {key for key, _label, _rise in squawk.analysis.TRACKED_COUNTS}
        shown = set(squawk.INVENTORY_LABELS)
        assert not (shown - tracked), (
            "on the page and never compared: %s" % sorted(shown - tracked))

    def test_a_network_interface_appearing_is_a_change(self):
        """The exact number from the run that found this."""
        moved = self._moved(before=40, after=41, key="enis")
        assert moved, "40 -> 41 network interfaces read as no change"
        assert moved[0]["before"] == 40 and moved[0]["after"] == 41
        assert moved[0]["delta"] == 1

    def test_a_count_that_did_not_move_is_not_reported(self):
        """The false-alarm guard. Tracking more counts must not turn a quiet
        estate into a wall of noise."""
        assert self._moved(before=40, after=40, key="enis") == []

    def test_the_new_counts_do_not_carry_a_warning_on_their_own(self):
        """More interfaces is not worse, the way a new public instance is. A
        count that reddens for ordinary growth teaches the reader to skip it."""
        for key in ("enis", "roles", "igws", "route_tables"):
            row = self._moved(before=1, after=2, key=key)
            assert row and row[0]["weight"] == "", (key, row)

    @staticmethod
    def _moved(before, after, key):
        rise = {k: r for k, _l, r in squawk.analysis.TRACKED_COUNTS}
        assert key in rise, "%s is not tracked" % key
        moved = []
        for k, label, rise_is_bad in squawk.analysis.TRACKED_COUNTS:
            b = before if k == key else 0
            a = after if k == key else 0
            if b == a:
                continue
            delta = a - b
            moved.append({"key": k, "label": label, "before": b, "after": a,
                          "delta": delta,
                          "weight": "warn" if (rise_is_bad and delta > 0) else ""})
        return [m for m in moved if m["key"] == key]


class TestTheComparisonReadsLikeWithLike:
    """The comparison card matched role names from the IAM
    reader against every kind the analyzer reports, keyed on a name that was
    the whole ARN for anything without a slash, and set the account's own
    federation aside on AWS's side only. So a bucket both the storage reader
    and the analyzer flagged was "a disagreement" and "the answer to trust",
    and a GitHub role this page reads as reachable by ANYONE was blamed on
    an SCP. Compared by (kind, name) now, over the kinds this page judges."""

    def _data(self, findings):
        return {"account": "0", "read_at": "2026-09-14T12:00:00Z",
                "api_calls": 4, "limit": 200, "truncated": False,
                "regions_enabled": ["us-east-1"], "regions_read": ["us-east-1"],
                "regions_partial": [], "regions_unread": [],
                "regional": {"us-east-1": {
                    "analyzers": [{"name": "default", "kind": "ACCOUNT",
                                   "arn": "arn:x"}],
                    "findings": list(findings), "unreadable": []}}}

    def _finding(self, name, kind, scope, panel):
        return {"id": name, "resource": "arn:aws:x:::%s" % name, "name": name,
                "kind": kind, "panel": panel, "public": scope == "public",
                "scope": scope, "federation": "",
                "principal": {"AWS": "*"}, "actions": [], "conditions": [],
                "analyzed_at": ""}

    def test_a_bucket_both_sides_name_is_agreement(self):
        agree = squawk.analysis.analyzer_agreement(
            self._data([self._finding("b1", "AWS::S3::Bucket", "external",
                                      "buckets")]),
            [("buckets", "b1")])
        assert agree["both"] == ["bucket b1"]
        assert agree["aws_only"] == [] and agree["ours_only"] == []

    def test_a_bucket_and_a_role_of_the_same_name_are_two_things(self):
        agree = squawk.analysis.analyzer_agreement(
            self._data([self._finding("x", "AWS::S3::Bucket", "external",
                                      "buckets")]),
            [("roles", "x")])
        assert agree["both"] == []
        assert agree["aws_only"] == ["bucket x"]
        assert agree["ours_only"] == ["x"]

    def test_a_bare_name_is_a_role(self):
        agree = squawk.analysis.analyzer_agreement(
            self._data([self._finding("r-aws", "AWS::IAM::Role", "external",
                                      "roles")]),
            ["r-aws", "r-ours"])
        assert agree["both"] == ["r-aws"] and agree["ours_only"] == ["r-ours"]

    def test_own_federation_this_page_calls_anyone_is_its_own_line(self):
        agree = squawk.analysis.analyzer_agreement(
            self._data([self._finding("gh-deploy", "AWS::IAM::Role",
                                      "own-federation", "roles")]),
            [("roles", "gh-deploy")])
        assert agree["own_unpinned"] == ["gh-deploy"]
        assert agree["ours_only"] == [], "it was blamed on an SCP from here"
        assert agree["aws_only"] == [] and agree["both"] == ["gh-deploy"]
        assert agree["own_federation"] == 1

    def test_a_kind_this_page_does_not_judge_is_aws_alone(self):
        agree = squawk.analysis.analyzer_agreement(
            self._data([self._finding("s1", "AWS::SecretsManager::Secret",
                                      "external", "secrets")]), [])
        assert agree["aws_only"] == []
        assert agree["unjudged"] == ["AWS::SecretsManager::Secret s1"]

    def test_the_kind_decides_the_panel_not_the_evidence_file(self):
        """An evidence file written by an older probe carries a panel of its
        own; the kind is the authority."""
        agree = squawk.analysis.analyzer_agreement(
            self._data([self._finding("b1", "AWS::S3::Bucket", "external",
                                      "roles")]),
            [("buckets", "b1")])
        assert agree["both"] == ["bucket b1"]

    def _root(self, tmp_path, monkeypatch, analyzer, iam=None, storage=None):
        run = tmp_path / "20260101T000000Z-aws"
        (run / "raw").mkdir(parents=True)
        files = {"cloud-analyzer.json": analyzer}
        if iam is not None:
            files["cloud-iam.json"] = iam
        if storage is not None:
            files["cloud-storage.json"] = storage
        for name, payload in files.items():
            (run / "raw" / name).write_text(json.dumps(payload),
                                            encoding="utf-8")
        tools = {"cloud-analyzer.json": "cloudanalyzer",
                 "cloud-iam.json": "cloudiam", "cloud-storage.json": "cloudstore"}
        patch_web(monkeypatch, "list_runs", lambda _r: [
            {"run_id": run.name, "service": "cloudinventory", "_dir": str(run),
             "ledger": [{"tool": tools[n], "status": "ok", "detail": "",
                         "coverage": {"examined": 1, "unit": "reads"}}
                        for n in files]}])
        return str(tmp_path)

    def test_the_card_takes_buckets_from_the_storage_reading(self, tmp_path,
                                                             monkeypatch):
        storage = {"account": "0", "bucket_total": 1,
                   "buckets": [{"name": "b1", "public": ["any principal"],
                                "encrypted": True}],
                   "databases": {}, "regions_read": [], "regions_enabled": []}
        page = squawk.web.cloud_analyzer_panel(self._root(
            tmp_path, monkeypatch,
            self._data([self._finding("b1", "AWS::S3::Bucket", "public",
                                      "buckets")]),
            storage=storage))
        assert "Where AWS and this page disagree" not in page
        assert "the policy readers on this page do not" not in page

    def test_an_own_federation_role_read_as_anyone_is_not_blamed_on_an_scp(
            self, tmp_path, monkeypatch):
        iam = {"counts": {}, "users": [], "roles_already_admin": [],
               "roles_with_escalation": [
                   {"name": "gh-deploy", "reach": "anyone",
                    "escalation": ["iam:PutRolePolicy"],
                    "trust": [{"kind": "federated", "who": "gh",
                               "reach": "anyone", "pin": "nothing",
                               "why": "no condition on the sub claim"}]}]}
        page = squawk.web.cloud_analyzer_panel(self._root(
            tmp_path, monkeypatch,
            self._data([self._finding("gh-deploy", "AWS::IAM::Role",
                                      "own-federation", "roles")]),
            iam=iam))
        assert "reads as reachable by ANYONE" in page
        assert "gh-deploy" in page
        assert "a boundary, an SCP" not in page


class TestTheLostCommunicationsAlarmSaysWhatHappened:
    """"did not report" was the one phrase for every ledger
    row that was not ok, so a stage that refused one read of three reported
    two thirds of an answer under a line saying it reported nothing."""

    def _man(self, tmp_path, rows):
        root = str(tmp_path / "ev")
        d = os.path.join(root, "20260101T000000Z")
        os.makedirs(os.path.join(d, "raw"))
        man = {"run_id": "20260101T000000Z", "service": "cloudinventory",
               "scope": "cloud", "target": "aws", "service_label": "Cloud",
               "not_covered": "", "counts": {"total": 0, "excluded": 0},
               "severities": {}, "ledger": rows}
        for name, obj in (("manifest.json", man), ("findings.json", []),
                          ("identities.json", {}), ("digest.json", {})):
            with open(os.path.join(d, name), "w") as fh:
                json.dump(obj, fh)
        return root, squawk.list_runs(root)[0]

    def test_each_kind_of_trouble_has_its_own_verb(self, tmp_path):
        root, man = self._man(tmp_path, [
            {"tool": "cloudorg", "mode": "read", "status": "gap",
             "detail": "1 organization read(s) could not be read: the "
                       "organization's account list (AccessDenied)",
             "evidence": None,
             "coverage": {"examined": 1, "unit": "reads that answered",
                          "skipped": 0, "errors": 1, "note": ""}},
            {"tool": "cloudedge", "mode": "read", "status": "gap",
             "detail": "nothing was read", "evidence": None,
             "coverage": {"examined": 0, "unit": "regions read",
                          "skipped": 0, "errors": 1, "note": ""}},
            {"tool": "cloudiam", "mode": "read", "status": "error",
             "detail": "could not read the IAM graph", "evidence": None,
             "coverage": None},
            {"tool": "cloudstore", "mode": "read", "status": "skipped",
             "detail": "aws not found", "evidence": None, "coverage": None},
            {"tool": "cloudinv", "mode": "read", "status": "gap",
             "detail": "aws CLI not installed", "evidence": None,
             "coverage": None}])
        raised = next(r for r in squawk.squawk_check(root, man)
                      if r["code"] == "7600")
        detail = "\n".join(raised["detail"])
        assert "cloudorg reported, and did not see everything" in detail
        assert "cloudedge read nothing" in detail
        assert "cloudiam ran and did not finish" in detail
        assert "cloudstore did not run" in detail
        assert "cloudinv did not run" in detail
        assert "did not report" not in detail
        assert "did not fully report" in raised["why"]

    def test_the_helper_never_raises_on_a_junk_row(self):
        for row in ({}, {"status": "gap"}, {"status": "gap", "coverage": "x"},
                    {"status": "gap", "coverage": {"examined": True}},
                    {"status": "gap", "coverage": {"examined": "3"}}):
            assert "did not run" in squawk.analysis._ledger_trouble(row)
