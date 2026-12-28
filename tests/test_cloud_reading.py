"""Cloud reads: bounded, recorded, masked, and never clean when a read failed.
"""

import json
import os
import pathlib
import re
import shutil
import sys
import threading
import types

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from typing import ClassVar

import squawk

from support import (
    _exposed,
    _fired,
    _get,
    _patch_all,
    _post,
    _serve,
    patch_web,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENTRY = os.path.join(ROOT, "squawk.py")


_ASFF_SAMPLE = {"Findings": [
    {"Id": "arn:aws:securityhub:us-east-1:123456789012:subscription/x/S3.1/finding/abc",
     "Title": "S3 Block Public Access setting should be enabled",
     "Description": "Block public access is off.",
     "Severity": {"Label": "MEDIUM"},
     "Compliance": {"Status": "FAILED", "SecurityControlId": "S3.1"},
     "GeneratorId": "aws-foundational-security-best-practices/v/1.0.0/S3.1",
     "ProductName": "Security Hub", "AwsAccountId": "123456789012",
     "Region": "us-east-1", "RecordState": "ACTIVE", "Workflow": {"Status": "NEW"},
     "Resources": [{"Type": "AwsAccount", "Id": "AWS::::Account:123456789012"}],
     "Remediation": {"Recommendation": {"Text": "Enable block public access",
                                        "Url": "https://docs.example/s3.1"}},
     "CreatedAt": "2026-01-01T00:00:00Z", "UpdatedAt": "2026-09-01T00:00:00Z"},
    {"Id": "arn:aws:securityhub:us-east-1:123456789012:subscription/x/IAM.1/finding/def",
     "Title": "IAM policies should not allow full * administrative privileges",
     "Severity": {"Label": "INFORMATIONAL"},
     "Compliance": {"Status": "PASSED", "SecurityControlId": "IAM.1"},
     "AwsAccountId": "123456789012", "Region": "us-east-1",
     "Resources": [{"Type": "AwsIamPolicy", "Id": "arn:aws:iam::123456789012:policy/p"}]}]}


class TestCloudIngest:
    """Phase 3, first piece: the findings an AWS account already holds, read
    as the identity in the credential chain, behind an acknowledgement, with
    the identity named first and a gap, never a clean zero, when nothing could
    be read."""

    def test_asff_parses_to_findings_with_stable_identity(self):
        finds = squawk.norm_asff(json.dumps(_ASFF_SAMPLE), ".")
        assert len(finds) == 1, "a PASSED control is not a finding"
        f = finds[0]
        assert f.scanner == "awscli" and f.severity == "medium"
        assert f.identity == "S3.1:123456789012:AWS::::Account:123456789012:us-east-1"
        assert "2026" not in f.identity, "no timestamps in an identity (rule 6)"
        assert f.detail["remediation"] == "Enable block public access"
        assert f.detail["reference"] == "https://docs.example/s3.1"
        assert f.detail["region"] == "us-east-1"

    def test_coverage_counts_passed_and_reads_empty_as_zero(self):
        cov = squawk.scanners._cov_asff(json.dumps(_ASFF_SAMPLE))
        assert cov.examined == 2 and cov.unit == "findings" and cov.skipped == 1
        assert squawk.scanners._cov_asff(json.dumps({"Findings": []})).examined == 0
        assert squawk.scanners._cov_asff("not json at all").examined == 0

    def test_service_stage_and_scanner_are_registered(self):
        svc = squawk.SERVICES["cloudaws"]
        assert svc.scope == "aws" and svc.stages == ("securityhub-findings",)
        assert "SQUAWK_CLOUD_ACK" in svc.not_covered
        st = squawk.STAGES["securityhub-findings"]
        assert st.tool == "awscli" and squawk.SCANNERS["awscli"].kind == "cloud"
        assert squawk.NORMALIZERS["awscli"] is squawk.norm_asff
        assert squawk.COVERAGE["awscli"] is squawk.scanners._cov_asff

    def test_stage_command_carries_no_credential_and_paginates_via_cli(self):
        import types
        cmd, timeout = squawk.stage_securityhub(types.SimpleNamespace(
            target="123456789012", raw_path="/x/raw/securityhub-findings.json"))
        assert cmd[:3] == ["aws", "securityhub", "get-findings"]
        assert all(isinstance(a, str) for a in cmd)
        joined = " ".join(cmd).lower()
        assert "secret" not in joined and "token" not in joined and "profile" not in joined
        assert "--filters" in cmd and "ACTIVE" in cmd[cmd.index("--filters") + 1]
        assert timeout >= 300

    def test_rail_refuses_without_the_acknowledgement(self, monkeypatch):
        monkeypatch.delenv("SQUAWK_CLOUD_ACK", raising=False)
        monkeypatch.delenv("TOWER_CLOUD_ACK", raising=False)
        ok, reason = squawk.cloud_target_ok()
        assert not ok and "SQUAWK_CLOUD_ACK" in reason
        monkeypatch.setenv("SQUAWK_CLOUD_ACK", "1")
        assert squawk.cloud_target_ok()[0]

    def test_identity_is_none_without_the_cli(self, monkeypatch):
        _patch_all(monkeypatch, "tool_path", lambda name: None)
        ident, why = squawk.aws_identity()
        assert ident is None and "not installed" in why

    def test_doctor_no_longer_claims_a_phantom_stage(self):
        src = "".join(open(p, encoding="utf-8").read() for p in squawk.app_sources())
        assert "optional stage skipped" not in src

    def test_cloud_page_names_identity_and_gates_the_run(self, tmp_path, monkeypatch):
        monkeypatch.delenv("SQUAWK_CLOUD_ACK", raising=False)
        _patch_all(monkeypatch, "aws_identity",
                            lambda timeout=20: (None, "aws CLI not installed"))
        html = squawk.view_cloud(str(tmp_path))
        assert "No AWS identity" in html and "not acknowledged" in html
        assert "value='cloudaws'" not in html, "no run form without identity + ack"
        monkeypatch.setenv("SQUAWK_CLOUD_ACK", "1")
        _patch_all(monkeypatch, "aws_identity", lambda timeout=20: (
            {"Account": "123456789012", "Arn": "arn:aws:iam::123456789012:user/ro",
             "UserId": "AID"}, ""))
        html = squawk.view_cloud(str(tmp_path))
        # Named, and masked. This assertion used to require the full twelve
        # digits, which is what the page actually printed while the CLI had
        # masked the same value since the day it printed one. The page is what
        # gets screenshotted into a thread, so the page follows the CLI.
        assert "arn:aws:iam::********9012:user/ro" in html
        assert "123456789012" not in html
        assert "value='cloudaws'" in html and "Read Security Hub as ********9012" in html


class TestAnAnswerCutShort:
    """The CLI exited 0 with half a document and the reader took the half it could parse as
    the whole list, so the buckets after the cut were not there."""

    @pytest.mark.parametrize("out, said", [
        ('{"Buckets": [{"Name": "a"},', (None, "unreadable response")),
        ('[1]', (None, "unreadable response")),
        ('warning {"Buckets": []}', (None, "unreadable response")),
        ("", ({}, "")), ("\n", ({}, "")),
        ('{"Buckets": []}', ({"Buckets": []}, "")),
    ])
    def test_only_a_whole_document_is_an_answer(self, monkeypatch, out, said):
        monkeypatch.setattr(squawk.probes, "run_cmd", lambda *_a, **_k: (0, out, ""))
        assert squawk.probes._aws_json(["s3api", "list-buckets"], 5) == said


class TestTheSuiteNeverRunsTheRealAws:
    """conftest.py puts a fake `aws` first on PATH before any test runs. The
    real CLI ran 15 times per suite run until 2026-10-14, through
    `stages.aws_identity`, which the cloud tests' fakes did not cover, and
    with no credentials each run asked the instance-metadata address. These
    hold the guard in place: if the fake ever stops being the `aws` that
    squawk's code finds, they fail rather than the suite quietly reaching an
    account again."""

    @staticmethod
    def _calls():
        log = os.environ["SQUAWK_TEST_AWS_LOG"]
        if not os.path.exists(log):
            return []
        with open(log, encoding="utf-8") as fh:
            return fh.read().splitlines()

    def test_aws_on_path_is_the_fake(self):
        found = shutil.which("aws")
        assert found, "no aws on PATH under test"
        assert os.path.dirname(found) == os.path.dirname(
            os.environ["SQUAWK_TEST_AWS_LOG"]), found

    def test_the_identity_check_that_leaked_lands_on_the_fake(self):
        before = self._calls()
        ident, why = squawk.stages.aws_identity(timeout=10)
        assert ident is None
        assert "Unable to locate credentials" in why, why
        assert self._calls()[len(before):] == ["sts get-caller-identity --output json"]

    def test_a_subprocess_finds_the_fake_too(self):
        """The zipapp tests run squawk as a child process, so PATH has to
        carry the fake into it, not only into this interpreter."""
        import subprocess
        res = subprocess.run([sys.executable, "-c",
                              "import shutil; print(shutil.which('aws'))"],
                             capture_output=True, text=True, timeout=30)
        assert os.path.dirname(res.stdout.strip()) == os.path.dirname(
            os.environ["SQUAWK_TEST_AWS_LOG"]), res.stdout + res.stderr


class TestAwsNeverAsksTheMetadataAddress:
    """With no credentials, the AWS CLI asks the instance-metadata address,
    169.254.169.254, before anything else. On 2026-10-16 an eBPF probe on the
    lab's Kali box caught `--doctor`'s `aws sts get-caller-identity` doing
    it; on a cloud VM the same lookup would hand the run the machine's role
    without anyone choosing it. Every `aws` child now gets
    AWS_EC2_METADATA_DISABLED=true unless SQUAWK_AWS_IMDS=1.

    conftest sets that variable for the whole session, so each test removes
    it first. Otherwise they would pass on conftest's value, not squawk's."""

    @staticmethod
    def _seen(monkeypatch, call):
        """What the fake aws saw for AWS_EC2_METADATA_DISABLED, per call."""
        monkeypatch.delenv("AWS_EC2_METADATA_DISABLED", raising=False)
        log = os.environ["SQUAWK_TEST_AWS_ENV_LOG"]

        def lines():
            if not os.path.exists(log):
                return []
            with open(log, encoding="utf-8") as fh:
                return fh.read().splitlines()

        before = lines()
        call()
        return lines()[len(before):]

    @staticmethod
    def _no_opt_in(monkeypatch):
        monkeypatch.delenv("SQUAWK_AWS_IMDS", raising=False)
        monkeypatch.delenv("TOWER_AWS_IMDS", raising=False)

    def test_the_identity_check_turns_it_off(self, monkeypatch):
        self._no_opt_in(monkeypatch)
        seen = self._seen(monkeypatch,
                          lambda: squawk.stages.aws_identity(timeout=10))
        assert seen == ["true"], seen

    def test_a_cloud_read_turns_it_off(self, monkeypatch):
        self._no_opt_in(monkeypatch)
        seen = self._seen(monkeypatch, lambda: squawk.probes._aws_json(
            ["s3api", "list-buckets"], 10))
        assert seen == ["true"], seen

    def test_a_call_under_another_profile_turns_it_off(self, monkeypatch):
        self._no_opt_in(monkeypatch)
        seen = self._seen(monkeypatch, lambda: squawk.probes._aws_json_env(
            ["sts", "get-caller-identity"], 10, {"AWS_PROFILE": "other"}))
        assert seen == ["true"], seen

    def test_opting_in_leaves_the_lookup_alone(self, monkeypatch):
        monkeypatch.setenv("SQUAWK_AWS_IMDS", "1")
        seen = self._seen(monkeypatch,
                          lambda: squawk.stages.aws_identity(timeout=10))
        assert seen == ["<unset>"], seen

    def test_any_other_value_is_not_an_opt_in(self, monkeypatch):
        monkeypatch.setenv("SQUAWK_AWS_IMDS", "0")
        seen = self._seen(monkeypatch,
                          lambda: squawk.stages.aws_identity(timeout=10))
        assert seen == ["true"], seen

    def test_no_other_child_is_changed(self, monkeypatch):
        monkeypatch.delenv("AWS_EC2_METADATA_DISABLED", raising=False)
        self._no_opt_in(monkeypatch)
        code, out, _err = squawk.proc.run_cmd(
            ["sh", "-c", 'printf %s "${AWS_EC2_METADATA_DISABLED-unset}"'], None, 10)
        assert (code, out) == (0, "unset")


class TestTheCloudGuideDescribesTheRealThing:
    """`CLOUD-SETUP.md` is run on a machine whose evidence belongs to an
    employer, so the lines it tells the reader to expect have to be the lines
    the tool prints. Two of them were nearly right when it was written."""

    @staticmethod
    def _guide():
        """The guide as one line, because prose wraps and the tool's messages
        do not — a quote broken over two lines is still the same quote."""
        with open(os.path.join(os.path.dirname(ENTRY), "docs", "CLOUD-SETUP.md"),
                  encoding="utf-8") as fh:
            return " ".join(fh.read().split())

    def test_the_gap_line_it_quotes_is_the_line_the_tool_prints(self):
        raw = '{"Findings": []}'
        finds = squawk.NORMALIZERS["awscli"](raw, "")
        status, detail, _cov = squawk.engine._apply_coverage(
            "awscli", raw, finds, "ok", "%d finding(s)" % len(finds))
        assert status == "gap", "an empty Security Hub read is never clean (I15)"
        assert detail in self._guide(), detail

    def test_the_refusals_it_quotes_are_the_refusals_the_tool_gives(self):
        guide = self._guide()
        _ok, reason = squawk.cloud_target_ok()
        assert reason in guide, reason
        assert "SQUAWK_CLOUD_ACK" in guide

    def test_it_names_the_two_commands_the_service_actually_runs(self):
        """The guide promises the account sees nothing but these two reads."""
        guide = self._guide()
        import types
        ctx = types.SimpleNamespace(target="000000000000", raw_path="/r/raw/x.json")
        cmd, _t = squawk.STAGES["securityhub-findings"].build(ctx)
        assert cmd[:3] == ["aws", "securityhub", "get-findings"], cmd
        assert "aws securityhub get-findings" in guide
        assert "aws sts get-caller-identity" in guide
        # Exact tokens, not substrings — `put` lives inside `--output`, which
        # is the same trap `test_charter.py` names for `rm` in `--report-format`
        words = {w.strip("-").lower() for w in cmd}
        assert not (words & squawk.DESTRUCTIVE_TOKENS), sorted(words & squawk.DESTRUCTIVE_TOKENS)

    def test_it_points_at_the_evidence_root_it_says_to_remove(self):
        guide = self._guide()
        assert guide.count("--evidence ~/squawk-work") >= 3, \
            "every command in it keeps work evidence out of the lab's root"
        assert "rm -rf ~/squawk-work" in guide

    def test_the_readme_counts_the_documents_it_lists(self):
        """A number in a document nobody recounts is the same defect as a
        scanner nobody checks — the README says so about itself."""
        here = pathlib.Path(os.path.dirname(ENTRY))
        readme = (here / "README.md").read_text(encoding="utf-8")
        rows = [ln for ln in readme.splitlines()
                if ln.startswith("| [`") or ln.startswith("| `docs/")]
        words = {"nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13,
                 "fourteen": 14, "fifteen": 15, "sixteen": 16, "seventeen": 17,
                 "eighteen": 18, "nineteen": 19, "twenty": 20}
        claimed = re.search(r"(\w+)\s+documents and (\w+) invariants", readme)
        assert claimed, "the README no longer states its own counts"
        assert words[claimed.group(1).lower()] == len(rows), \
            "the README lists %d documents and claims %s" % (len(rows), claimed.group(1))
        charter = (here / "docs" / "CHARTER.md").read_text(encoding="utf-8")
        invariants = len(re.findall(r"^\| \*\*I\d+\*\*", charter, re.M))
        assert words[claimed.group(2).lower()] == invariants, \
            "the charter has %d invariants and the README claims %s" % (
                invariants, claimed.group(2))


class TestWhetherTheIdentityCanWrite:
    """PRODUCT credential rule 2 asks for a read-only identity, and `doctor`
    named the identity without saying what it could do. The first real one
    this tool met was an SSO `AdministratorAccess-<account>` role — exactly
    the case the credential rules specify as a `gap`. Three states, never a boolean, and
    the detail always says what the answer is based on: a policy list and a
    role's name are not the same quality of evidence."""

    @staticmethod
    def _no_iam(monkeypatch):
        """The identity cannot list its own policies."""
        monkeypatch.setattr(squawk.stages, "run_cmd",
                            lambda cmd, cwd, timeout, **_k: (255, "", "AccessDenied"))

    @staticmethod
    def _iam(monkeypatch, attached, inline=()):
        def fake(cmd, cwd, timeout, **_k):
            if "list-attached-role-policies" in cmd or "list-attached-user-policies" in cmd:
                return 0, json.dumps(
                    {"AttachedPolicies": [{"PolicyName": p} for p in attached]}), ""
            return 0, json.dumps({"PolicyNames": list(inline)}), ""
        monkeypatch.setattr(squawk.stages, "run_cmd", fake)

    ADMIN = "arn:aws:sts::000000000000:assumed-role/AdministratorAccess-000000000000/s"
    AUDIT = "arn:aws:sts::000000000000:assumed-role/SecurityAuditRole/s"

    def test_a_write_capable_policy_is_a_gap_and_names_it(self, monkeypatch):
        self._iam(monkeypatch, ["AdministratorAccess"])
        state, detail = squawk.aws_identity_readonly(self.AUDIT)
        assert state == "gap"
        assert "AdministratorAccess" in detail and "can write" in detail
        assert "Squawk only reads" in detail, "it says the run is still a read"

    def test_a_full_access_policy_is_a_gap_too(self, monkeypatch):
        self._iam(monkeypatch, ["AmazonS3FullAccess"])
        state, detail = squawk.aws_identity_readonly(self.AUDIT)
        assert state == "gap" and "AmazonS3FullAccess" in detail

    def test_only_read_only_policies_is_ok(self, monkeypatch):
        self._iam(monkeypatch, ["SecurityAudit", "ViewOnlyAccess"])
        state, detail = squawk.aws_identity_readonly(self.AUDIT)
        assert state == "ok", detail
        assert "SecurityAudit" in detail and "ViewOnlyAccess" in detail

    def test_an_inline_policy_is_not_judged_read_only(self, monkeypatch):
        """An inline policy's contents are not read, so it cannot be called
        read-only — `unknown` is the honest answer, not `ok`."""
        self._iam(monkeypatch, ["SecurityAudit"], inline=["something-inline"])
        state, detail = squawk.aws_identity_readonly(self.AUDIT)
        assert state == "unknown" and "something-inline" in detail

    def test_when_it_cannot_look_the_name_decides_and_says_so(self, monkeypatch):
        """An SSO role called AdministratorAccess-<account> is a permission
        set wearing its policy's name. That is evidence, and weaker evidence
        than a policy list, so the message says which it used."""
        self._no_iam(monkeypatch)
        state, detail = squawk.aws_identity_readonly(self.ADMIN)
        assert state == "gap", detail
        assert "could not list its own policies" in detail
        assert "its NAME says AdministratorAccess" in detail

    def test_when_it_cannot_look_and_the_name_says_nothing_it_says_so(self, monkeypatch):
        self._no_iam(monkeypatch)
        state, detail = squawk.aws_identity_readonly(self.AUDIT)
        assert state == "unknown"
        assert "not established" in detail, detail

    def test_an_arn_that_is_neither_a_role_nor_a_user_is_unknown(self):
        state, detail = squawk.aws_identity_readonly("arn:aws:iam::000000000000:root")
        assert state == "unknown" and "not a role or user" in detail

    def test_it_only_ever_reads(self):
        """The check itself must not be a write. Every call it makes is a
        `list-*`, held to the same charter rule as any built command."""
        calls = []

        def fake(cmd, cwd, timeout, **_k):
            calls.append(cmd)
            return 255, "", "denied"
        import types
        monkey = types.SimpleNamespace(run_cmd=squawk.stages.run_cmd)
        squawk.stages.run_cmd = fake
        try:
            squawk.aws_identity_readonly(self.AUDIT)
        finally:
            squawk.stages.run_cmd = monkey.run_cmd
        assert calls, "it made no call at all"
        for cmd in calls:
            assert cmd[:2] == ["aws", "iam"] and cmd[2].startswith("list-"), cmd
            words = {w.strip("-").lower() for w in cmd}
            assert not (words & squawk.DESTRUCTIVE_TOKENS), cmd

    def test_a_run_says_it_when_the_identity_can_write(self, tmp_path, monkeypatch, capsys):
        """It never blocks — the operator may have no other identity — but a
        report made with a write-capable identity says so."""
        monkeypatch.setenv("SQUAWK_CLOUD_ACK", "1")
        monkeypatch.setattr(squawk.cli, "aws_identity",
                            lambda *a, **k: ({"Account": "000000000000",
                                              "Arn": self.ADMIN, "UserId": "u"}, ""))
        monkeypatch.setattr(squawk.cli, "aws_identity_readonly",
                            lambda arn, **k: ("gap", "its NAME says AdministratorAccess"))
        monkeypatch.setattr(squawk.cli, "execute_service",
                            lambda *a, **k: {"run_id": "r", "run_dir": "/d", "results": []})
        monkeypatch.setattr(squawk.cli, "list_runs", lambda root: [])
        squawk.main(["run", "cloudaws", "--evidence", str(tmp_path / "ev")])
        out = capsys.readouterr().out
        assert "Identity read-only check: gap" in out, out
        assert "AdministratorAccess" in out


class TestTheAccountIsMaskedOnScreen:
    """A cloud run's target IS the account number, so it lands in the CLI
    header, the run picker, the Findings heading and every target list — and
    from there into the first paste or screenshot anyone makes. That happened
    three times in one afternoon while `CLOUD-SETUP.md` asked, in prose, that
    it not. A rule enforced by asking is a claim, not a control.

    Display only: the evidence keeps the whole value, because a run has to be
    attributable to the account it read and has to diff against the last one."""

    # A documentation-range account id. The first version of this test used a
    # REAL one, taken from the paste that prompted the fix -- in the very
    # change whose purpose was to stop that number leaking. A fixture is work
    # product like any other and carries the same rule as everything else.
    ACCOUNT: ClassVar[str] = "123456789012"
    ARN: ClassVar[str] = ("arn:aws:sts::123456789012:assumed-role/"
                          "Admin-123456789012/session")

    def test_only_the_last_four_digits_survive(self):
        assert squawk.mask_account(self.ACCOUNT) == "********9012"
        masked = squawk.mask_account(self.ARN)
        assert self.ACCOUNT not in masked
        assert masked.count("********9012") == 2, "both, including the one in the ARN"
        assert "assumed-role/Admin-" in masked, "the role name still reads"

    @pytest.mark.parametrize("target", [
        "/home/user/repo", "http://127.0.0.1:3000", "nginx:1.27",
        "20260908T201009Z-aws", "kali", "1234567890123", "12345678901",
    ])
    def test_it_leaves_every_other_kind_of_target_alone(self, target):
        assert squawk.mask_account(target) == target

    def test_the_evidence_keeps_the_whole_account(self, tmp_path, monkeypatch):
        """Masking is for the screen. A run that could not say which account
        it read would not be evidence of anything."""
        _patch_all(monkeypatch, "tool_path", lambda name: "/usr/bin/" + name)
        _patch_all(monkeypatch, "run_cmd",
                   lambda cmd, cwd, timeout, **_k: (0, '{"Findings": []}', ""))
        ev = str(tmp_path / "ev")
        out = squawk.execute_service(squawk.SERVICES["cloudaws"], self.ACCOUNT,
                                     ev, str(tmp_path))
        man = next(m for m in squawk.list_runs(ev) if m["run_id"] == out["run_id"])
        assert man["target"] == self.ACCOUNT, "the manifest holds the real one"

    def test_the_pages_show_the_masked_form(self):
        assert squawk.web.layout._short_target(self.ACCOUNT) == "********9012"
        chip = squawk.web.scan._chip("aws", self.ACCOUNT)
        assert "********9012" in chip
        # the form still carries the real target, because a rescan needs it,
        # and a form value is not something a screenshot shows
        assert "data-target='%s'" % self.ACCOUNT in chip

    def test_the_cli_masks_both_places_it_prints_the_account(
            self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("SQUAWK_CLOUD_ACK", "1")
        monkeypatch.setattr(squawk.cli, "aws_identity",
                            lambda *a, **k: ({"Account": self.ACCOUNT, "Arn": self.ARN,
                                              "UserId": "u"}, ""))
        monkeypatch.setattr(squawk.cli, "aws_identity_readonly",
                            lambda arn, **k: ("ok", "fine"))
        monkeypatch.setattr(squawk.cli, "execute_service",
                            lambda *a, **k: {"run_id": "r", "run_dir": "/d", "results": []})
        monkeypatch.setattr(squawk.cli, "list_runs", lambda root: [])
        squawk.main(["run", "cloudaws", "--evidence", str(tmp_path / "ev")])
        out = capsys.readouterr().out
        assert self.ACCOUNT not in out, out
        assert "AWS identity: arn:aws:sts::********9012:" in out
        assert "Target  : ********9012" in out


class TestACloudReadIsBoundedAndSaysSo:
    """Unbounded, `get-findings` pages a hundred findings at a time until it
    has every one an account holds. On a large account that runs past its
    budget and would have produced **nothing**, because a stage killed at its
    budget throws its output away. A bounded read answers in seconds, and the
    CLI's own documentation is explicit that when more exist it returns a
    NextToken — so the count comes back carrying the proof that it is a floor.

    A floor that says it is a floor is a usable answer. An hour of silence is
    not, and a count that quietly stopped is worse than either."""

    @staticmethod
    def _doc(n, truncated):
        rows = [{"Compliance": {"Status": "FAILED", "SecurityControlId": "X.%d" % i},
                 "AwsAccountId": "0" * 12, "Severity": {"Label": "HIGH"},
                 "Title": "t%d" % i, "Resources": [{"Id": "arn:%d" % i, "Type": "T"}]}
                for i in range(n)]
        doc = {"Findings": rows}
        if truncated:
            doc["NextToken"] = "opaque-resume-token"
        return json.dumps(doc)

    def test_the_read_is_bounded_by_default(self):
        import types
        ctx = types.SimpleNamespace(target="0" * 12, raw_path="/r/raw/x.json",
                                    service="cloudaws", profile=None)
        cmd, _t = squawk.STAGES["securityhub-findings"].build(ctx)
        assert cmd[cmd.index("--max-items") + 1] == "1000", cmd
        assert squawk.PROFILE_KEYS["cloud_max_findings"].builtin == 1000

    def test_a_profile_moves_the_bound_and_it_reaches_the_command(self, tmp_path):
        prof = squawk.Profile("p", "--profile", squawk.parse_toml(
            "[services.cloudaws]\ncloud_max_findings = 250\n"))
        prof.validate()
        ctx = squawk.RunContext("0" * 12, "aws", str(tmp_path / "r"), "",
                                service="cloudaws", profile=prof)
        ctx.raw_path = str(tmp_path / "r" / "raw" / "x.json")
        cmd, _t = squawk.STAGES["securityhub-findings"].build(ctx)
        assert cmd[cmd.index("--max-items") + 1] == "250", cmd

    def test_a_truncated_read_reports_a_floor_and_names_the_setting(self):
        cov = squawk.scanners._cov_asff(self._doc(3, truncated=True))
        assert cov.examined == 3
        assert "a FLOOR, not a total" in cov.note
        assert "cloud_max_findings" in cov.note, "and how to pull further"

    def test_a_complete_read_does_not_claim_to_be_a_floor(self):
        cov = squawk.scanners._cov_asff(self._doc(3, truncated=False))
        assert "FLOOR" not in cov.note

    def test_the_floor_reaches_the_line_an_operator_reads(self):
        """The note used to be written into the manifest and shown nowhere but
        the gap message, so 'this count is a floor' was recorded and never
        read. A caveat nobody sees is the silent cap this refuses."""
        raw = self._doc(3, truncated=True)
        finds = squawk.NORMALIZERS["awscli"](raw, "")
        status, detail, cov = squawk.engine._apply_coverage(
            "awscli", raw, finds, "ok", "%d finding(s)" % len(finds))
        assert status == "gap", "the rest of the account was not looked at"
        assert "a FLOOR, not a total" in detail, detail
        assert "cloud_max_findings" in detail
        # and on the page beside the number, not only in the CLI
        man = {"ledger": [{"tool": "awscli", "mode": "securityhub", "status": status,
                           "detail": detail, "evidence": "raw/x.json",
                           "coverage": {"examined": cov.examined, "unit": cov.unit,
                                        "skipped": cov.skipped, "errors": cov.errors,
                                        "note": cov.note}, "ran": None}]}
        html = squawk.coverage_panel(man)
        assert "a FLOOR, not a total" in html, "the run page shows it too"

    def test_an_empty_account_is_still_a_gap_not_a_floor(self):
        """Bounding the read must not turn 'Security Hub is off here' into
        'here is a small number'."""
        raw = self._doc(0, truncated=False)
        finds = squawk.NORMALIZERS["awscli"](raw, "")
        status, detail, _cov = squawk.engine._apply_coverage(
            "awscli", raw, finds, "ok", "0 finding(s)")
        assert status == "gap" and "not a clean result" in detail

    def test_every_other_scanners_note_now_shows_too(self):
        """The fix is general: any coverage note explaining what a count does
        not include reaches the detail, not just this one."""
        raw = json.dumps({"Findings": [
            {"Compliance": {"Status": "PASSED", "SecurityControlId": "P.1"},
             "AwsAccountId": "0" * 12}]})
        finds = squawk.NORMALIZERS["awscli"](raw, "")
        _status, detail, _cov = squawk.engine._apply_coverage(
            "awscli", raw, finds, "ok", "%d finding(s)" % len(finds))
        assert "passed control(s) not carried as findings" in detail, detail


class TestCloudCoverage:
    """Zero findings over real resources is a result. Zero resources is a gap."""

    def test_the_reads_that_answered_are_the_denominator(self):
        """It counted RESOURCES, so an account with a region that answered
        every read and holds nothing in it examined zero and became a gap --
        a tool that found nothing looking like a tool that did not run. The distinguishing fact was
        already in the evidence:
        this stage records `{status, count}` per read per region."""
        cov = squawk.scanners.stage_coverage("cloudinv", json.dumps(_exposed()))
        assert cov.unit == "reads that answered"
        assert cov.examined > 0
        assert "1 of 1 enabled region(s) read" in cov.note
        assert "resource(s) found" in cov.note, \
            "what it found is still said, in the note"

    def test_an_empty_region_that_answered_is_not_a_gap(self):
        """Every read answered and the region holds nothing. That is a result."""
        inv = _exposed()
        for key in list(inv["resources"]["us-test-1"]):
            inv["resources"]["us-test-1"][key] = []
        for key in inv["reads"]["us-test-1"]:
            inv["reads"]["us-test-1"][key] = {"status": "ok", "detail": "",
                                              "count": 0}
        status, _detail, _cov = squawk.engine._apply_coverage(
            "cloudinv", json.dumps(inv), [], "ok", "0 findings")
        assert status == "ok"

    def test_a_read_that_reached_nothing_at_all_is_still_a_gap(self):
        """No region, no read, nothing answered. `_inv()` on its own is no
        longer this case: its reads answer and return nothing, which is the
        result the rule above exists to protect."""
        status, detail, _cov = squawk.engine._apply_coverage(
            "cloudinv", json.dumps({"reads": {}, "resources": {},
                                    "regions_enabled": ["us-test-1"],
                                    "regions_read": []}),
            [], "ok", "0 findings")
        assert status == "gap"
        assert "examined 0 reads that answered" in detail

    def test_zero_findings_over_real_resources_stays_ok(self):
        raw = json.dumps(_exposed(port=443))     # reachable, but nothing toxic
        assert squawk.scanners.norm_cloudinv(raw, "") == []
        status, detail, _cov = squawk.engine._apply_coverage(
            "cloudinv", raw, [], "ok", "0 findings")
        assert status == "ok", "a real read that found nothing is a real result"
        assert "reads that answered" in detail

    def test_unread_regions_are_declared_a_floor(self):
        inv = _exposed()
        inv["regions_enabled"] = ["us-test-1", "eu-test-9"]
        inv["regions_unread"] = ["eu-test-9"]
        cov = squawk.scanners.stage_coverage("cloudinv", json.dumps(inv))
        assert "FLOOR" in cov.note and "eu-test-9" in cov.note
        assert "cloud_inventory_budget" in cov.note

    def test_failed_reads_are_counted_as_errors(self):
        inv = _exposed()
        inv["reads"]["us-test-1"]["security-groups"] = {
            "status": "error", "detail": "AccessDenied", "count": 0}
        cov = squawk.scanners.stage_coverage("cloudinv", json.dumps(inv))
        assert cov.errors == 1


class TestCloudFindingsAreWellFormed:

    def test_identity_is_stable_across_reads(self):
        inv = _exposed()
        one = squawk.scanners.norm_cloudinv(json.dumps(inv), "")
        inv["resources"]["us-test-1"]["instances"][0]["PublicIpAddress"] = "198.51.100.7"
        two = squawk.scanners.norm_cloudinv(json.dumps(inv), "")
        assert [f.identity for f in one] == [f.identity for f in two], \
            "a re-read must diff to nothing; the address is not identity"

    def test_a_finding_carries_its_members_and_its_fix(self):
        found = squawk.scanners.norm_cloudinv(
            json.dumps(_exposed(profile_arn="arn:aws:iam::0:instance-profile/p",
                                role="app-role")), "")
        assert len(found) == 1, "one instance, one path, one finding"
        detail = found[0].detail
        assert "i-1" in detail["members"] and "app-role" in detail["members"]
        assert detail["remediation"] and detail["what"]
        assert found[0].severity == "critical"

    def test_the_stronger_rule_supersedes_the_weaker_one(self):
        """And it must carry everything the weaker one would have said, or
        this is a silent cap rather than a de-duplication."""
        inv = _exposed(profile_arn="arn:aws:iam::0:instance-profile/p",
                       role="app-role")
        recs = squawk.analysis.correlate_cloud(inv)
        assert not _fired(recs, "reachable-admin-port")
        survivor = _fired(recs, "reachable-over-permitted")[0]
        weaker = _fired(squawk.analysis.correlate_cloud(
            _exposed(profile_arn="arn:aws:iam::0:instance-profile/p",
                     role="app-role", policies=("ReadOnlyAccess",))),
            "reachable-admin-port")[0]
        for member in weaker["members"]:
            assert member in survivor["members"], \
                "superseding dropped %s" % member
        assert "22/SSH" in survivor["why"]

    def test_supersedes_only_names_rules_that_exist(self):
        keys = {r.key for r in squawk.analysis.CLOUD_CORRELATIONS}
        for rule in squawk.analysis.CLOUD_CORRELATIONS:
            for weaker in rule.supersedes:
                assert weaker in keys, "%s supersedes a rule that does not exist" % rule.key

    def test_junk_does_not_raise(self):
        for junk in ("", "{}", "null", "[]", '{"regions_read": "not-a-list"}',
                     '{"regions_read": ["r"], "resources": null}'):
            assert squawk.scanners.norm_cloudinv(junk, "") == []
            squawk.scanners.stage_coverage("cloudinv", junk)


class TestCloudPageMasksTheAccount:
    """The CLI masked the account id from the day it printed one; the Cloud
    page printed all twelve digits. Screenshots of that page get pasted into
    issue threads, so the two had to agree, and they agree on the CLI's
    answer."""

    def test_the_identity_card_masks_the_account_and_the_arn(self, monkeypatch, tmp_path):
        patch_web(monkeypatch, "aws_identity",
                            lambda *a, **k: ({"Account": "123456789012",
                                              "Arn": "arn:aws:iam::123456789012:role/r",
                                              "UserId": "U"}, ""))
        patch_web(monkeypatch, "cloud_target_ok", lambda: (True, "acked"))
        html = squawk.web.view_cloud(str(tmp_path))
        assert "123456789012" not in html, "the full account id reached the page"
        assert "********9012" in html, "the masked form should still identify it"

    def test_the_run_history_masks_the_target(self, monkeypatch, tmp_path):
        patch_web(monkeypatch, "aws_identity", lambda *a, **k: (None, "no identity"))
        patch_web(monkeypatch, "cloud_target_ok", lambda: (False, "not acked"))
        patch_web(monkeypatch, "list_runs", lambda _r: [{
            "run_id": "20260101T000000Z-aws", "service": "cloudinventory",
            "target": "123456789012", "severities": {"critical": 1},
            "correlations": [{"state": "unknown", "why": "could not read groups"}]}])
        html = squawk.web.view_cloud(str(tmp_path))
        assert "123456789012" not in html
        assert "unanswered" in html, "the unknowns must be shown beside the findings"


class TestOneBadManifestCannotKillAPage:
    """A run whose target was a JSON null raised out of the run picker and took
    the whole Findings page down — with seventy-six healthy runs beside it."""

    def test_as_text_is_total_over_what_json_can_hold(self):
        for value, want in ((None, ""), ("x", "x"), (12, "12"),
                            ([], ""), ({}, ""), (True, "True")):
            assert squawk.as_text(value) == want, value

    def test_mask_account_does_not_raise_on_a_null_target(self):
        assert squawk.mask_account(None) == ""
        assert squawk.mask_account(12345) == "12345"

    def test_short_target_does_not_raise_on_a_null_target(self):
        assert squawk.web.layout._short_target(None) == ""

    def test_the_findings_page_renders_beside_a_null_target_run(self, monkeypatch,
                                                                tmp_path):
        good = {"run_id": "20260101T000001Z-repo", "service": "preflight",
                "target": str(tmp_path), "scope": "repo", "severities": {},
                "counts": {"total": 0}, "ledger": [], "_dir": str(tmp_path)}
        bad = dict(good, run_id="20260101T000000Z-aws", target=None)
        patch_web(monkeypatch, "list_runs", lambda _r: [good, bad])
        patch_web(monkeypatch, "load_findings", lambda _d: [])
        html = squawk.web.view_findings(str(tmp_path), None)
        assert "20260101T000000Z-aws" in html, "the bad run vanished instead of rendering"

    def test_an_aborted_run_never_persists_a_null_target(self, tmp_path):
        run = tmp_path / "20260101T000000Z-aws"
        run.mkdir()
        (run / "started.json").write_text(
            json.dumps({"service": "cloudaws", "target": None, "scope": None}),
            encoding="utf-8")
        assert squawk.record_aborted_run(str(run), "interrupted")
        man = json.loads((run / "manifest.json").read_text(encoding="utf-8"))
        assert man["target"] == "" and man["scope"] == "", \
            "a null in started.json was copied into the manifest"


class TestIdentityRedaction:
    """An SSO session name is the person's work email, and it sits in the
    middle of every assumed-role ARN this tool prints. The account id beside it
    was masked from the day it was first printed; the address went out in full
    on the page people screenshot."""

    # The shape a real SSO identity has: the account id and the operator's
    # address, in one string, which is what makes it a leak rather than a nit.
    ARN: ClassVar[str] = ("arn:aws:sts::123456789012:assumed-role/"
                          "AWSReservedSSO_AdministratorAccess_abc/"
                          "First.Last@example.com")

    def test_both_identifiers_go_at_once(self):
        out = squawk.redact_identifiers(self.ARN)
        assert "123456789012" not in out
        assert "First.Last@example.com" not in out
        assert "********9012" in out and "F" in out

    def test_the_role_name_survives(self):
        """It is the reason the read-only check says gap; removing it would
        make the warning unactionable."""
        assert "AWSReservedSSO_AdministratorAccess_abc" in \
            squawk.redact_identifiers(self.ARN)

    def test_it_is_total_and_leaves_plain_text_alone(self):
        assert squawk.redact_identifiers(None) == ""
        assert squawk.redact_identifiers("no identifiers here") == \
            "no identifiers here"

    def test_the_cli_and_the_page_both_use_it(self, monkeypatch, tmp_path):
        patch_web(monkeypatch, "aws_identity",
                            lambda *a, **k: ({"Account": "123456789012",
                                              "Arn": self.ARN, "UserId": "U"}, ""))
        patch_web(monkeypatch, "cloud_target_ok", lambda: (True, "ok"))
        html = squawk.web.view_cloud(str(tmp_path))
        assert "First.Last@example.com" not in html
        assert "123456789012" not in html


class TestEnablementCoverage:

    def test_service_checks_are_the_denominator(self):
        payload = {"regional": {"r1": {"guardduty": {"state": "on"},
                                       "config": {"state": "off"}},
                                "r2": {"guardduty": {"state": "unknown"}}},
                   "account": {"root": {"state": "on"}},
                   "regions_enabled": ["r1", "r2"], "regions_read": ["r1", "r2"],
                   "regions_unread": []}
        cov = squawk.scanners.stage_coverage("cloudenable", json.dumps(payload))
        assert cov.unit == "service checks"
        assert cov.examined == 4
        assert cov.errors == 1, "an unknown is a check that could not be answered"

    def test_a_read_that_asked_nothing_is_a_gap(self):
        status, detail, _cov = squawk.engine._apply_coverage(
            "cloudenable", json.dumps({"regional": {}, "account": {}}), [],
            "ok", "0 findings")
        assert status == "gap" and "examined 0 service checks" in detail

    def test_unread_regions_are_declared_a_floor(self):
        payload = {"regional": {"r1": {"guardduty": {"state": "on"}}},
                   "account": {}, "regions_enabled": ["r1", "r2"],
                   "regions_read": ["r1"], "regions_unread": ["r2"]}
        cov = squawk.scanners.stage_coverage("cloudenable", json.dumps(payload))
        assert "FLOOR" in cov.note and "r2" in cov.note

    def test_the_normalizer_produces_no_findings_by_design(self):
        assert squawk.scanners.norm_cloudenable("{}", "") == []


class TestEveryNumberShowsItsWorking:
    """A count is a claim, and a claim a reader cannot check is one they have
    to take on trust. Every figure that names a set of resources links to that
    set — from the SAME saved reading, so the list and the number can never
    disagree."""

    def _inv(self, groups=6, subnets=3, instances=2):
        res = {
            "vpcs": [{"VpcId": "vpc-1"}],
            "subnets": [{"SubnetId": "sn-%d" % n, "VpcId": "vpc-1"}
                        for n in range(subnets)],
            "route-tables": [{"RouteTableId": "rtb-1", "VpcId": "vpc-1",
                              "Associations": [{"Main": True}],
                              "Routes": [{"DestinationCidrBlock": "0.0.0.0/0",
                                          "GatewayId": "igw-1",
                                          "State": "active"}]}],
            "internet-gateways": [{"InternetGatewayId": "igw-1",
                                   "Attachments": [{"VpcId": "vpc-1",
                                                    "State": "available"}]}],
            "security-groups": (
                [{"GroupId": "sg-%d" % n, "GroupName": "g", "VpcId": "vpc-1",
                  "IpPermissions": []} for n in range(groups - 1)]
                + [{"GroupId": "sg-open", "GroupName": "wide", "VpcId": "vpc-1",
                    "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22,
                                       "ToPort": 22, "IpRanges": ["0.0.0.0/0"],
                                       "Ipv6Ranges": []}]}]),
            "network-interfaces": [],
            "instances": [{"InstanceId": "i-%d" % n, "State": "running",
                           "SubnetId": "sn-0", "VpcId": "vpc-1",
                           "SecurityGroups": ["sg-open"]}
                          for n in range(instances)],
        }
        return {"account": "0", "read_at": "2026-09-09T12:00:00Z",
                "regions_enabled": ["us-east-1"], "regions_read": ["us-east-1"],
                "regions_unread": [], "resources": {"us-east-1": res},
                "reads": {"us-east-1": {k: {"status": "ok", "detail": "",
                                            "count": len(v)}
                                        for k, v in res.items()}},
                "instance_profiles": {}, "roles": {}}

    def test_the_list_matches_the_number(self):
        """The property that makes the whole thing worth having."""
        data = self._inv(groups=6, subnets=3, instances=2)
        summary = squawk.analysis.inventory_summary(data)
        for key in ("groups", "subnets", "instances", "vpcs", "route_tables",
                    "igws", "running"):
            rows = squawk.analysis.cloud_drill(key, data)
            assert len(rows) == summary["totals"][key], \
                "%s: tile says %d, list has %d" % (key, summary["totals"][key],
                                                   len(rows))

    def test_a_filtered_count_matches_its_filtered_list(self):
        data = self._inv()
        summary = squawk.analysis.inventory_summary(data)
        for key in ("risky_open_groups", "world_open_groups", "public_subnets"):
            rows = squawk.analysis.cloud_drill(key, data)
            assert len(rows) == summary["totals"][key], key

    def test_every_row_says_where_and_what(self):
        for row in squawk.analysis.cloud_drill("risky_open_groups", self._inv()):
            assert row["name"] and row["where"] and row["note"]
            assert "0.0.0.0/0" in row["note"]

    def test_an_unknown_key_returns_nothing_rather_than_guessing(self):
        assert squawk.analysis.cloud_drill("nonsense", self._inv()) == []

    def test_a_broken_extractor_says_so_rather_than_showing_an_empty_list(
            self, monkeypatch):
        """An empty list reads as "nothing there". A drill-down that failed is
        a different statement and has to look like one."""
        monkeypatch.setitem(squawk.analysis.CLOUD_DRILL, "boom",
                            ("Boom", "cloud-inventory.json",
                             lambda _d: (_ for _ in ()).throw(ValueError("x"))))
        rows = squawk.analysis.cloud_drill("boom", self._inv())
        assert rows and "could not be listed" in rows[0]["name"]

    def test_junk_evidence_does_not_raise(self):
        for junk in ({}, {"resources": None}, {"resources": {"r": None}},
                     {"regions_read": "no"}):
            for key in squawk.analysis.CLOUD_DRILL:
                squawk.analysis.cloud_drill(key, junk)

    def test_every_registered_key_has_a_title_and_a_source(self):
        for key, (title, filename, fn) in squawk.analysis.CLOUD_DRILL.items():
            assert title and title[0].isupper(), key
            assert filename.startswith("cloud-") and filename.endswith(".json"), key
            assert callable(fn), key

    def test_the_page_links_the_figures_it_can_expand(self, monkeypatch,
                                                      tmp_path):
        run = tmp_path / "20260101T000000Z-aws"
        (run / "raw").mkdir(parents=True)
        (run / "raw" / "cloud-inventory.json").write_text(
            json.dumps(self._inv()), encoding="utf-8")
        patch_web(monkeypatch, "list_runs", lambda _r: [
            {"run_id": run.name, "service": "cloudinventory", "_dir": str(run),
             "ledger": [{"tool": t, "status": "ok", "detail": ""}
                        for t in squawk.web.CLOUD_READINGS]}])
        html, _summary = squawk.web.cloud_inventory_panel(str(tmp_path))
        for key in ("groups", "subnets", "vpcs", "risky_open_groups"):
            assert "/cloud/detail?what=%s" % key in html, key

    def test_a_figure_with_no_extractor_is_not_a_dead_link(self):
        """A link that goes nowhere is worse than none."""
        assert squawk.web.drill_link("no-such-key", "12") == "12"
        assert "/cloud/detail" in squawk.web.drill_link("groups", "12")

    def test_the_detail_view_names_the_reading_it_came_from(self, monkeypatch,
                                                            tmp_path):
        run = tmp_path / "20260101T000000Z-aws"
        (run / "raw").mkdir(parents=True)
        (run / "raw" / "cloud-inventory.json").write_text(
            json.dumps(self._inv()), encoding="utf-8")
        patch_web(monkeypatch, "list_runs", lambda _r: [
            {"run_id": run.name, "service": "cloudinventory", "_dir": str(run),
             "ledger": [{"tool": t, "status": "ok", "detail": ""}
                        for t in squawk.web.CLOUD_READINGS]}])
        html = squawk.web.view_cloud_detail(str(tmp_path), "groups")
        assert "2026-09-09T12:00:00Z" in html
        assert "cannot disagree" in html
        assert "cloud-inventory.json" in html

    def test_an_unknown_figure_refuses_rather_than_substituting(self, tmp_path):
        html = squawk.web.view_cloud_detail(str(tmp_path), "nonsense")
        assert "not a figure this page can expand" in html
        assert "Nothing was substituted for it" in html

    def test_a_missing_reading_says_so_rather_than_showing_zero_rows(
            self, monkeypatch, tmp_path):
        patch_web(monkeypatch, "list_runs", lambda _r: [])
        html = squawk.web.view_cloud_detail(str(tmp_path), "buckets")
        assert "No reading holds this yet" in html
        assert "would read as" in html

    def test_an_empty_result_is_distinguished_from_a_missing_one(
            self, monkeypatch, tmp_path):
        run = tmp_path / "20260101T000000Z-aws"
        (run / "raw").mkdir(parents=True)
        (run / "raw" / "cloud-inventory.json").write_text(
            json.dumps(self._inv(instances=0)), encoding="utf-8")
        patch_web(monkeypatch, "list_runs", lambda _r: [
            {"run_id": run.name, "service": "cloudinventory", "_dir": str(run),
             "ledger": [{"tool": t, "status": "ok", "detail": ""}
                        for t in squawk.web.CLOUD_READINGS]}])
        html = squawk.web.view_cloud_detail(str(tmp_path), "running")
        assert "not a failure to look" in html


# --------------------------------------------------------------------------- #
# Plan 11 step 2 — the page reads the ledger before the file.
#
# The review's reproduction 6, made into a fixture: one stage denied at its
# first read, the whole service run through `execute_service`, and the real
# page rendered. Before this, a stage the ledger marked `error` still wrote a
# payload -- `{"users": [], "counts": {}}` for IAM -- and the panel rendered it
# as a reading of an empty account.
# --------------------------------------------------------------------------- #

# Every sentence on the Cloud page that asserts a clean negative. Each is only
# true of a stage whose ledger row says `ok`.
CLEAN_NEGATIVES = (
    "the devices and keys were read, not assumed",
    "The URLs and the groups were read, not assumed",
    "the endpoints and the subnets were read, not assumed",
    "Every resource policy was read, not assumed",
    "AWS evaluated each bucket policy itself and said so",
    "This is the fifth place a front door can be, and it was looked at",
)

DENIED = ("An error occurred (AccessDeniedException) when calling the %s "
          "operation: not authorized")


def _cli_for(denied_service):
    """A fake CLI that answers everything with an empty-but-valid response,
    except one service, which refuses at its first call."""
    def responder(argv, _timeout):
        service, verb = argv[0], argv[1]
        if service == denied_service:
            return (None, DENIED % verb)
        if service == "sts":
            return ({"Account": "000000000000",
                     "Arn": "arn:aws:sts::000000000000:assumed-role/R/s"}, "")
        if verb == "describe-regions":
            return ({"Regions": [{"RegionName": "us-east-1"}]}, "")
        if verb == "get-account-authorization-details":
            return ({"UserDetailList": [], "GroupDetailList": [],
                     "RoleDetailList": [], "Policies": []}, "")
        if verb == "get-account-summary":
            return ({"SummaryMap": {"AccountMFAEnabled": 1,
                                    "AccountAccessKeysPresent": 0}}, "")
        if verb == "describe-organization":
            return (None, "An error occurred (AWSOrganizationsNotInUseException)")
        if verb == "describe-hub":
            return (None, "An error occurred (InvalidAccessException)")
        if verb == "batch-get-account-status":
            return ({"accounts": [{"state": {"status": "DISABLED"},
                                   "resourceState": {}}]}, "")
        if verb == "list-buckets":
            return ({"Buckets": []}, "")
        if verb == "get-public-access-block":
            return (None, "An error occurred (NoSuchPublicAccessBlockConfiguration)")
        if verb == "get-account-password-policy":
            return (None, "An error occurred (NoSuchEntity)")
        return ({}, "")
    return responder


@pytest.mark.parametrize("tool,denied_service,title", [
    ("cloudorg", "organizations", None),
    ("cloudinv", "ec2", "What is in this account"),
    ("cloudenable", "guardduty", "What is watching this account"),
    ("cloudiam", "iam", "Who can do what"),
    ("cloudedge", "lambda", "What the internet can talk to"),
    ("cloudfront", "apigatewayv2", "Where traffic arrives"),
    ("cloudstore", "s3api", "Where the data is"),
    ("cloudcontain", "eks", "What runs in containers"),
    ("clouddata", "sns", "Queues, topics, secrets and images"),
])
def test_a_denied_stage_never_renders_as_a_reading(monkeypatch, tmp_path, tool,
                                                   denied_service, title):
    """for every stage. A panel may only print a clean negative over a
    ledger row that says `ok`."""
    monkeypatch.setattr(squawk.probes, "tool_path", lambda _n: "/usr/bin/aws")
    monkeypatch.setattr(squawk.probes, "_aws_json", _cli_for(denied_service))
    monkeypatch.setenv("SQUAWK_CLOUD_ACK", "1")
    root = str(tmp_path / "ev")
    os.makedirs(root, exist_ok=True)
    outcome = squawk.execute_service(squawk.SERVICES["cloudinventory"],
                                     "credential-chain", root, str(tmp_path))
    row = next(r for r in outcome["results"] if r.tool == tool)
    assert row.status != "ok", \
        "%s answered nothing and the ledger still called it ok" % tool

    html = squawk.view_cloud(root)
    if title:
        assert "This reading is not available" in html
        assert title in html
    for sentence in CLEAN_NEGATIVES:
        if sentence in html:
            # The sentence may legitimately appear for a DIFFERENT stage that
            # did read. What must never happen is it appearing for this one.
            owner = squawk.web.CLOUD_READINGS[tool].replace("cloud-", "")
            assert owner.replace(".json", "") not in sentence


def test_a_lambda_only_denial_is_caught_by_the_page(monkeypatch, tmp_path):
    """The case the ledger alone did not catch before step 1: one load
    balancer reads fine, so coverage stays non-zero. Step 1 made the stage a
    gap; this asserts the PAGE refuses to print the clean negative."""
    def responder(argv, _timeout):
        if argv[0] == "sts":
            return ({"Account": "000000000000", "Arn": "arn:x"}, "")
        if argv[1] == "describe-regions":
            return ({"Regions": [{"RegionName": "us-east-1"}]}, "")
        if argv[1] == "list-functions":
            return (None, DENIED % "ListFunctions")
        if argv[0] == "elbv2":
            return ({"LoadBalancers": [
                {"LoadBalancerName": "lb", "Scheme": "internal",
                 "Type": "application", "VpcId": "vpc-1",
                 "SecurityGroups": [], "DNSName": "d"}]}, "")
        return _cli_for("nothing")(argv, _timeout)
    monkeypatch.setattr(squawk.probes, "tool_path", lambda _n: "/usr/bin/aws")
    monkeypatch.setattr(squawk.probes, "_aws_json", responder)
    monkeypatch.setenv("SQUAWK_CLOUD_ACK", "1")
    root = str(tmp_path / "ev")
    os.makedirs(root, exist_ok=True)
    outcome = squawk.execute_service(squawk.SERVICES["cloudinventory"],
                                     "credential-chain", root, str(tmp_path))
    edge = next(r for r in outcome["results"] if r.tool == "cloudedge")
    assert edge.status == "gap"
    html = squawk.view_cloud(root)
    # The load-bearing one: the clean negative must not print over a read that
    # was refused.
    assert "The URLs and the groups were read, not assumed" not in html
    assert "What the internet can talk to" in html
    # It used to assert the whole panel said "This reading is not available".
    # That threw away the load balancer the stage DID read because of the
    # Lambda list it did not. The panel renders what was read
    # and says, above the numbers, that part of the reading failed.
    assert "Part of this reading failed" in html
    assert "a floor, not a total" in html
    assert "ListFunctions" in html, "it did not say WHICH read failed"


class TestNothingOlderIsSubstituted:
    """The panels used to walk back through older runs hunting for a file that
    parses. A number from a reading three days ago, shown without saying so,
    is a worse answer than none."""

    def test_a_failed_newest_run_is_not_papered_over_by_an_older_one(
            self, monkeypatch, tmp_path):
        good = tmp_path / "20260101T000000Z-aws"
        (good / "raw").mkdir(parents=True)
        (good / "raw" / "cloud-iam.json").write_text(
            json.dumps({"counts": {"users": 9}, "users": [],
                        "roles_with_escalation": [], "roles_already_admin": []}),
            encoding="utf-8")
        newest = tmp_path / "20260102T000000Z-aws"
        (newest / "raw").mkdir(parents=True)
        (newest / "raw" / "cloud-iam.json").write_text(
            json.dumps({"users": [], "counts": {}}), encoding="utf-8")
        patch_web(monkeypatch, "list_runs", lambda _r: [
            {"run_id": newest.name, "service": "cloudinventory",
             "_dir": str(newest),
             "ledger": [{"tool": "cloudiam", "status": "error",
                         "detail": "could not read the IAM graph"}]},
            {"run_id": good.name, "service": "cloudinventory", "_dir": str(good),
             "ledger": [{"tool": "cloudiam", "status": "ok", "detail": ""}]}])
        html = squawk.web.cloud_iam_panel(str(tmp_path))
        assert "This reading is not available" in html
        assert "9" not in html, "an older run's count was shown as this one's"
        assert "Nothing older is substituted" in html

    def test_the_detail_view_refuses_for_a_failed_stage(self, monkeypatch,
                                                        tmp_path):
        run = tmp_path / "20260101T000000Z-aws"
        (run / "raw").mkdir(parents=True)
        (run / "raw" / "cloud-iam.json").write_text(
            json.dumps({"users": [], "counts": {}}), encoding="utf-8")
        patch_web(monkeypatch, "list_runs", lambda _r: [
            {"run_id": run.name, "service": "cloudinventory", "_dir": str(run),
             "ledger": [{"tool": "cloudiam", "status": "error",
                         "detail": "could not read the IAM graph"}]}])
        html = squawk.web.view_cloud_detail(str(tmp_path), "users")
        assert "did not produce a reading" in html
        assert "the number is not there either" in html

    def test_a_comparison_needs_two_readings(self, monkeypatch, tmp_path):
        """A run whose inventory failed is not one of the two. Otherwise
        "nothing changed" is measured against an empty payload and every
        resource in the account reads as vanished."""
        inv = {"account": "0", "read_at": "2026-09-09T12:00:00Z",
               "regions_enabled": ["r"], "regions_read": ["r"],
               "regions_unread": [], "reads": {}, "resources": {},
               "instance_profiles": {}, "roles": {}}
        good = tmp_path / "20260101T000000Z-aws"
        (good / "raw").mkdir(parents=True)
        (good / "raw" / "cloud-inventory.json").write_text(json.dumps(inv),
                                                            encoding="utf-8")
        bad = tmp_path / "20260102T000000Z-aws"
        (bad / "raw").mkdir(parents=True)
        (bad / "raw" / "cloud-inventory.json").write_text(
            json.dumps({"reads": {}, "resources": {}}), encoding="utf-8")
        patch_web(monkeypatch, "list_runs", lambda _r: [
            {"run_id": bad.name, "service": "cloudinventory", "_dir": str(bad),
             "ledger": [{"tool": "cloudinv", "status": "error",
                         "detail": "denied"}]},
            {"run_id": good.name, "service": "cloudinventory",
             "_dir": str(good),
             "ledger": [{"tool": "cloudinv", "status": "ok", "detail": ""}]}])
        html = squawk.web.cloud_change_panel(str(tmp_path))
        assert "Only one reading is on record" in html


# --------------------------------------------------------------------------- #
# Plan 11 step 3 — mask once, at the boundary.
#
# An AccessDenied message carries the caller ARN, and under SSO that ARN
# carries the operator's email address and the account id. That message became
# the read's detail and was written into evidence, where it outlives the run.
#
# These stub `run_cmd`, NOT `_aws_json` — the redaction lives inside
# `_aws_json`, so a test that stubs it tests nothing. That mistake was made
# once while writing this and is the reason the note is here.
# --------------------------------------------------------------------------- #

SSO_ARN = ("arn:aws:sts::111111111111:assumed-role/"
           "AWSReservedSSO_Admin_0123456789abcdef/someone@example.com")

DENIAL_SHAPES = {
    # The ARN after "User:", mid-sentence, with a resource ARN after it.
    "s3": ("An error occurred (AccessDenied) when calling the "
           "GetBucketPolicyStatus operation: User: %s is not authorized to "
           "perform: s3:GetBucketPolicyStatus on resource: "
           "arn:aws:s3:::a-bucket" % SSO_ARN),
    # EC2's shape: a different code, and the ARN in the middle.
    "ec2": ("An error occurred (UnauthorizedOperation) when calling the "
            "DescribeSecurityGroups operation: You are not authorized to "
            "perform this operation. User: %s has no identity-based policy "
            "that allows the ec2:DescribeSecurityGroups action" % SSO_ARN),
    # The stage-level error path: the read that fails takes the whole stage.
    "iam": ("An error occurred (AccessDenied) when calling the "
            "GetAccountAuthorizationDetails operation: User: %s is not "
            "authorized to perform: iam:GetAccountAuthorizationDetails"
            % SSO_ARN),
}


def _cli_denying(service, verb, message):
    """A fake `run_cmd`: everything answers, except one call, which refuses
    with a real AWS message."""
    def fake(cmd, _cwd, _timeout):
        argv = [c for c in cmd[1:] if not c.startswith("--")] \
            if cmd and cmd[0] == "aws" else list(cmd)
        svc = argv[0] if argv else ""
        op = argv[1] if len(argv) > 1 else ""

        def ok(payload):
            return (0, json.dumps(payload), "")
        if svc == service and (verb is None or op == verb):
            return (254, "", message)
        if svc == "configure":
            return (0, "", "")
        if svc == "sts":
            return ok({"Account": "111111111111", "Arn": SSO_ARN})
        if op == "describe-regions":
            return ok({"Regions": [{"RegionName": "us-east-1"}]})
        if op == "list-buckets":
            return ok({"Buckets": [{"Name": "a-bucket"}]})
        if op == "get-account-authorization-details":
            return ok({"UserDetailList": [], "GroupDetailList": [],
                       "RoleDetailList": [], "Policies": []})
        if op == "get-account-summary":
            return ok({"SummaryMap": {"AccountMFAEnabled": 1,
                                      "AccountAccessKeysPresent": 0}})
        return ok({})
    return fake


def _run_with_denial(monkeypatch, tmp_path, service, verb, message):
    monkeypatch.setattr(squawk.probes, "tool_path", lambda _n: "/usr/bin/aws")
    monkeypatch.setattr(squawk.stages, "tool_path", lambda _n: "/usr/bin/aws")
    fake = _cli_denying(service, verb, message)
    monkeypatch.setattr(squawk.probes, "run_cmd", fake)
    monkeypatch.setattr(squawk.stages, "run_cmd", fake)
    monkeypatch.setenv("SQUAWK_CLOUD_ACK", "1")
    root = str(tmp_path / "ev")
    os.makedirs(root, exist_ok=True)
    outcome = squawk.execute_service(squawk.SERVICES["cloudinventory"],
                                     "credential-chain", root, str(tmp_path))
    return root, outcome


class TestNoAddressLeavesTheMachine:
    """The address is the thing that must not be anywhere; the bare
    account id must not reach a rendered page."""

    @pytest.mark.parametrize("shape,service,verb", [
        ("s3", "s3api", "get-bucket-policy-status"),
        ("ec2", "ec2", "describe-security-groups"),
        ("iam", "iam", "get-account-authorization-details"),
    ])
    def test_no_page_and_no_evidence_carries_it(self, monkeypatch, tmp_path,
                                                shape, service, verb):
        root, outcome = _run_with_denial(monkeypatch, tmp_path, service, verb,
                                         DENIAL_SHAPES[shape])
        man = squawk.list_runs(root)[0]

        pages = {
            "view_cloud": squawk.view_cloud(root),
            "view_findings": squawk.view_findings(root, None),
            "coverage_panel": squawk.web.coverage_panel(man),
        }
        for name, html in pages.items():
            assert "someone@example.com" not in html, "%s leaked the address" % name
            assert "111111111111" not in html, "%s leaked the account id" % name

        run_dir = os.path.join(root, outcome["run_id"])
        for base, _dirs, files in os.walk(run_dir):
            for filename in files:
                body = open(os.path.join(base, filename), encoding="utf-8",
                            errors="replace").read()
                assert "someone@example.com" not in body, \
                    "%s holds the address, and evidence outlives the run" % filename

    def test_the_stage_line_the_operator_copies_is_masked(self, monkeypatch,
                                                          tmp_path, capsys):
        """The CLI line is the one that gets pasted into a message."""
        monkeypatch.setattr(squawk.probes, "tool_path", lambda _n: "/usr/bin/aws")
        monkeypatch.setattr(squawk.stages, "tool_path", lambda _n: "/usr/bin/aws")
        fake = _cli_denying("s3api", "get-bucket-policy-status",
                            DENIAL_SHAPES["s3"])
        monkeypatch.setattr(squawk.probes, "run_cmd", fake)
        monkeypatch.setattr(squawk.stages, "run_cmd", fake)
        monkeypatch.setenv("SQUAWK_CLOUD_ACK", "1")
        monkeypatch.setenv("SQUAWK_EVIDENCE", str(tmp_path / "ev"))
        os.makedirs(str(tmp_path / "ev"), exist_ok=True)
        squawk.cli.main(["--run", "cloudinventory",
                         "--evidence", str(tmp_path / "ev")])
        out = capsys.readouterr().out
        assert out, "the run printed nothing"
        assert "someone@example.com" not in out
        assert "111111111111" not in out

    def test_the_reason_is_still_useful_after_masking(self, monkeypatch,
                                                      tmp_path):
        """Redaction that removed the answer would be its own defect. The
        operation, the code and the permission all survive."""
        root, _outcome = _run_with_denial(
            monkeypatch, tmp_path, "s3api", "get-bucket-policy-status",
            DENIAL_SHAPES["s3"])
        raw = os.path.join(root, squawk.list_runs(root)[0]["run_id"], "raw",
                           "cloud-storage.json")
        bucket = json.load(open(raw, encoding="utf-8"))["buckets"][0]
        why = " ".join(bucket["unreadable"])
        assert "AccessDenied" in why
        assert "GetBucketPolicyStatus" in why
        assert "s3:GetBucketPolicyStatus" in why
        assert "someone@example.com" not in why

    def test_the_identity_error_path_is_masked_too(self, monkeypatch):
        """`aws_identity` returns its own error string, and it is the first
        thing `doctor` prints."""
        monkeypatch.setattr(squawk.stages, "tool_path", lambda _n: "/usr/bin/aws")
        monkeypatch.setattr(squawk.stages, "run_cmd",
                            lambda *_a, **_k: (254, "", DENIAL_SHAPES["iam"]))
        ident, why = squawk.aws_identity(5)
        assert ident is None
        assert "someone@example.com" not in why
        assert "AccessDenied" in why

    def test_a_render_helper_masks_whatever_it_is_given(self):
        """The belt for the braces: a future read that builds its own error
        text is still masked on screen."""
        assert "someone@example.com" not in squawk.web.parts._why(DENIAL_SHAPES["s3"])
        assert "111111111111" not in squawk.web.parts._why(DENIAL_SHAPES["s3"])
        assert squawk.web.parts._why(None) == ""

    def test_read_as_keeps_the_account_and_drops_the_address(self, monkeypatch,
                                                             tmp_path):
        """Attribution needs the account id, which is masked at display.
        Nothing needs the operator's address, and evidence outlives the run."""
        root, outcome = _run_with_denial(monkeypatch, tmp_path, "nothing", None,
                                         DENIAL_SHAPES["s3"])
        raw = os.path.join(root, outcome["run_id"], "raw",
                           "cloud-inventory.json")
        read_as = json.load(open(raw, encoding="utf-8"))["read_as"]
        assert "someone@example.com" not in read_as
        assert "111111111111" in read_as, \
            "the account id is attribution and stays in evidence"
        assert "AWSReservedSSO_Admin" in read_as, \
            "the role name explains the read-only verdict and stays"


class TestOneCloudReadAtATime:
    """Two cloud reads at once share more than a counter: they read the
    same live estate under the same identity, they double the API calls
    against the same rate limits, and each writes a run whose numbers the
    other's calls moved.

    Through the socket, because a control in source that the handler does not
    enforce is not a control.
    """

    def _running_cloud_job(self, monkeypatch):
        job = types.SimpleNamespace(
            id="20260101T000000Z-aws", status="running",
            service=squawk.SERVICES["cloudinventory"],
            elapsed=lambda: 42.0)
        monkeypatch.setitem(squawk.runtime.JOBS, job.id, job)
        return job

    def test_a_second_cloud_read_is_refused_with_the_job_that_holds_it(
            self, tmp_path, monkeypatch):
        job = self._running_cloud_job(monkeypatch)
        monkeypatch.setenv("SQUAWK_CLOUD_ACK", "1")
        root = str(tmp_path / "ev")
        os.makedirs(root, exist_ok=True)
        with _serve(root, str(tmp_path)) as base:
            code, body = _post(base + "/run",
                               {"service": "cloudinventory",
                                "target": "credential-chain"})
        assert code == 409, code
        assert "already running" in body
        assert job.id in body, "it did not say which job holds the account"
        assert "no run was recorded" in body

    def test_the_refusal_happens_before_any_identity_call(self, tmp_path,
                                                          monkeypatch):
        """Refused means nothing was read — including the identity lookup that
        every cloud run starts with."""
        self._running_cloud_job(monkeypatch)
        monkeypatch.setenv("SQUAWK_CLOUD_ACK", "1")
        called = []
        _patch_all(monkeypatch, "aws_identity",
                   lambda: (called.append(1), (None, "x"))[1])
        root = str(tmp_path / "ev")
        os.makedirs(root, exist_ok=True)
        with _serve(root, str(tmp_path)) as base:
            code, _body = _post(base + "/run",
                                {"service": "cloudinventory",
                                 "target": "credential-chain"})
        assert code == 409
        assert called == [], "it asked AWS who we are before refusing"

    def test_a_finished_cloud_job_does_not_hold_the_account(self, tmp_path,
                                                            monkeypatch):
        job = self._running_cloud_job(monkeypatch)
        job.status = "done"
        assert squawk.runtime.running_job_for_scope("aws") is None

    def test_a_running_job_of_another_scope_does_not_hold_it(self, tmp_path,
                                                             monkeypatch):
        """A host audit and a cloud read touch nothing in common."""
        monkeypatch.setitem(squawk.runtime.JOBS, "20260101T000000Z-host",
                            types.SimpleNamespace(
                                id="20260101T000000Z-host", status="running",
                                service=squawk.SERVICES["selfaudit"],
                                elapsed=lambda: 1.0))
        assert squawk.runtime.running_job_for_scope("aws") is None


class TestTheJobTableUnderTheLock:
    """The one-cloud-read check and the job insert are one step under the
    lock. Before, `running_job_for_scope` read the table outside the lock and
    `start_job` inserted outside it, so two requests on the threaded server
    could both pass the check and both start a read. The table also grew by
    one entry per scan for the life of the server.
    """

    @pytest.fixture(autouse=True)
    def _quiet_jobs(self, monkeypatch):
        """A job table of our own, and a scan that waits until released, so
        no test here runs a scanner or sees another test's jobs. The table is
        emptied in place: web and service hold the same dict by name."""
        saved = dict(squawk.runtime.JOBS)
        squawk.runtime.JOBS.clear()
        self.release = threading.Event()

        def _scan(service, target, evidence_root, base, progress=None,
                  profile=None):
            self.release.wait(10)
            return {"run_id": "r", "run_dir": "/nonexistent"}
        monkeypatch.setattr(squawk.runtime, "execute_service", _scan)
        yield
        self.release.set()
        squawk.runtime.JOBS.clear()
        squawk.runtime.JOBS.update(saved)

    def test_two_cloud_reads_started_at_once_get_one_refusal(self, tmp_path):
        svc = squawk.SERVICES["cloudinventory"]
        gate = threading.Barrier(2)
        started, refused = [], []

        def _go():
            gate.wait(5)
            try:
                started.append(squawk.runtime.start_job(
                    svc, "123456789012", str(tmp_path), str(tmp_path)))
            except squawk.runtime.ScopeBusy as exc:
                refused.append(exc.job.id)
        threads = [threading.Thread(target=_go) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
        assert len(started) == 1, started
        assert refused == started, "the refusal did not name the running job"

    def test_other_scopes_still_run_side_by_side(self, tmp_path):
        svc = squawk.SERVICES["selfaudit"]
        a = squawk.runtime.start_job(svc, "here", str(tmp_path), str(tmp_path))
        b = squawk.runtime.start_job(svc, "here", str(tmp_path), str(tmp_path))
        assert a != b

    def test_the_lost_race_is_refused_through_the_socket(self, tmp_path,
                                                         monkeypatch):
        """The early look passes, and another request's cloud read starts
        before this one reaches start_job: the 409 still comes."""
        monkeypatch.setenv("SQUAWK_CLOUD_ACK", "1")
        winner = types.SimpleNamespace(
            id="job-winner", status="running",
            service=squawk.SERVICES["cloudinventory"], elapsed=lambda: 1.0)

        def _identity(timeout=20):
            squawk.runtime.JOBS[winner.id] = winner   # the other request wins
            return ({"Account": "123456789012",
                     "Arn": "arn:aws:iam::123456789012:user/ro",
                     "UserId": "AID"}, "")
        _patch_all(monkeypatch, "aws_identity", _identity)
        root = str(tmp_path / "ev")
        os.makedirs(root, exist_ok=True)
        with _serve(root, str(tmp_path)) as base:
            code, body = _post(base + "/run",
                               {"service": "cloudinventory",
                                "target": "credential-chain"})
        assert code == 409, code
        assert winner.id in body and "no run was recorded" in body
        assert list(squawk.runtime.JOBS) == [winner.id], "a second read started"

    def test_finished_jobs_past_the_limit_leave_and_running_ones_stay(
            self, tmp_path, monkeypatch, caplog):
        monkeypatch.setattr(squawk.runtime, "FINISHED_JOBS_KEPT", 3)
        jobs = squawk.runtime.JOBS
        jobs["old-running"] = types.SimpleNamespace(
            id="old-running", status="running",
            service=squawk.SERVICES["selfaudit"])
        for n in range(5):
            jobs["done%d" % n] = types.SimpleNamespace(
                id="done%d" % n, status="done" if n % 2 else "error",
                service=squawk.SERVICES["selfaudit"])
        # The app's own log turns propagation off; caplog needs it on.
        monkeypatch.setattr(squawk.runtime.LOG, "propagate", True)
        with caplog.at_level("INFO", logger="squawk"):
            new = squawk.runtime.start_job(squawk.SERVICES["selfaudit"], "here",
                                           str(tmp_path), str(tmp_path))
        assert list(jobs) == ["old-running", "done2", "done3", "done4", new]
        assert "dropped 2 finished job(s)" in caplog.text, \
            "jobs left the table and nothing said so"

    def test_a_dropped_job_page_says_where_its_run_is(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root, exist_ok=True)
        with _serve(root, str(tmp_path)) as base:
            code, body = _get(base + "/job/job9999")
        assert code == 404
        assert "newest %d finished jobs" % squawk.runtime.FINISHED_JOBS_KEPT in body
        assert "href='/history'" in body


class TestEveryRoleCardOpensTheSetItCounts:
    """`_d_esc_roles(outside=True)` filters on OUTSIDE_REACH, and `unsettled`
    is in neither OUTSIDE_REACH nor the organization set — it is a trusted
    account this run could not place. So its members sat behind no number
    anywhere: the card listed at most eight and said nothing about the rest,
    which is the silent cap this page refuses (I12)."""

    @staticmethod
    def _rows(n, key="role-trust-unsettled"):
        return [{"key": key, "role": "role-%d" % i,
                 "why": "trusts 111111111111",
                 "escalation": ["iam:PutRolePolicy"]} for i in range(n)]

    def test_the_unsettled_count_links_to_its_members(self):
        html = squawk.web.cloud_panels._role_cards(self._rows(3))
        assert "/cloud/detail?what=roles_trust_unsettled" in html, html[:300]

    def test_the_count_is_exact_and_the_remainder_is_named(self):
        """Collapsing is not capping. Eleven says eleven, shows eight, and
        says where the other three are."""
        html = squawk.web.cloud_panels._role_cards(self._rows(11))
        assert ">11<" in html
        assert "and 3 more" in html
        assert html.count("<li><b class='mono'>") == 8

    def test_the_drill_returns_unsettled_roles_and_no_others(self):
        _label, source, extract = squawk.CLOUD_DRILL["roles_trust_unsettled"]
        assert source == "cloud-iam.json"
        got = extract({"roles_with_escalation": [
            {"name": "a", "reach": "unsettled", "escalation": ["x"]},
            {"name": "b", "reach": "anyone", "escalation": ["y"]},
            {"name": "c", "reach": "organization", "escalation": ["z"]},
            {"name": "d", "reach": "internal", "escalation": ["w"]}]})
        assert [r.get("name") for r in got] == ["a"], got

    def test_the_outside_drill_is_unchanged_by_the_new_one(self):
        """The guard. A reach filter added beside OUTSIDE_REACH must not widen
        or narrow the set that was already there."""
        _l, _s, extract = squawk.CLOUD_DRILL["roles_reachable_from_outside"]
        got = extract({"roles_with_escalation": [
            {"name": "a", "reach": "anyone", "escalation": ["x"]},
            {"name": "b", "reach": "external", "escalation": ["y"]},
            {"name": "c", "reach": "unsettled", "escalation": ["z"]}]})
        assert sorted(r.get("name") for r in got) == ["a", "b"], got

    def test_every_card_with_a_drill_key_has_an_extractor(self):
        """A key with no extractor renders as plain text, so a card naming one
        that does not exist would quietly lose its link."""
        for _keys, _colour, title, _blurb, drill in squawk.web.cloud_panels._ROLE_CARDS:
            if drill:
                assert drill in squawk.CLOUD_DRILL, (title, drill)


class TestARuleThatFiredThirtySixTimesIsOneLine:
    """The analyzer section can run to pages of identical paragraphs, one per
    role the account's own federation can assume. Every other number on this
    page keeps its members behind the number; this one printed them inline
    and buried the findings that were not a pattern.

    Collapsing is not capping (I12). The count is exact, the sentence says
    what the set is, and the number links to every member."""

    def _root(self, tmp_path, monkeypatch, findings):
        run = tmp_path / "20260101T000000Z-aws"
        (run / "raw").mkdir(parents=True)
        (run / "raw" / "cloud-analyzer.json").write_text(json.dumps({
            "account": "0", "read_at": "2026-09-11T00:00:00Z", "api_calls": 20,
            "limit": 200, "truncated": False,
            "regions_enabled": ["us-east-1"], "regions_read": ["us-east-1"],
            "regions_partial": [], "regions_unread": [],
            "regional": {"us-east-1": {
                "analyzers": [{"name": "a", "kind": "ACCOUNT", "arn": "arn:x"}],
                "findings": list(findings), "unreadable": []}}}),
            encoding="utf-8")
        patch_web(monkeypatch, "list_runs", lambda _r: [
            {"run_id": run.name, "service": "cloudinventory", "_dir": str(run),
             "ledger": [{"tool": "cloudanalyzer", "status": "ok", "detail": "",
                         "coverage": {"examined": 1, "unit": "regions read"}}]}])
        return str(tmp_path)

    def _own(self, n):
        return [{"id": "f%d" % i, "resource": "arn:aws:iam::0:role/r%d" % i,
                 "name": "r%d" % i, "kind": "AWS::IAM::Role", "panel": "roles",
                 "public": False, "scope": "own-federation",
                 "federation": "its own EKS cluster's OIDC provider",
                 "principal": {"Federated": "arn:aws:iam::0:oidc-provider/x"},
                 "actions": [], "conditions": [], "analyzed_at": ""}
                for i in range(n)]

    def _public(self):
        return {"id": "pub", "resource": "arn:aws:s3:::b1", "name": "b1",
                "kind": "AWS::S3::Bucket", "panel": "buckets", "public": True,
                "scope": "public", "federation": "",
                "principal": {"AWS": "*"}, "actions": ["s3:GetObject"],
                "conditions": [], "analyzed_at": ""}

    def test_thirty_six_of_one_rule_print_as_one_line(self, tmp_path,
                                                      monkeypatch):
        page = squawk.web.cloud_analyzer_panel(
            self._root(tmp_path, monkeypatch, self._own(36)))
        assert page.count("Access Analyzer reports") == 0, \
            "the per-finding paragraph is still printed thirty-six times"
        assert page.count("trust a provider this account created") == 1
        assert "/cloud/detail?what=analyzer_own_federation" in page
        assert ">36<" in page, "the exact count is not on the collapsed line"
        for i in range(36):
            assert "role/r%d" % i not in page, "role r%d is still listed" % i

    def test_the_collapsed_line_is_not_a_clean_negative(self, tmp_path,
                                                        monkeypatch):
        """I1. Thirty-six findings folded behind a number must never read as
        the analyzer having found nothing."""
        page = squawk.web.cloud_analyzer_panel(
            self._root(tmp_path, monkeypatch, self._own(36)))
        assert "none reports a resource reachable" not in page

    def test_a_real_exposure_is_still_printed_in_full(self, tmp_path,
                                                      monkeypatch):
        """Only the pattern collapses. The thing worth reading does not."""
        mixed = [self._public()]
        mixed.extend(self._own(36))
        page = squawk.web.cloud_analyzer_panel(
            self._root(tmp_path, monkeypatch, mixed))
        assert "b1" in page, "the public bucket is gone from the page"
        assert "own evaluation" in page, "its finding text is gone too"

    def test_the_number_still_expands_to_every_member(self, tmp_path,
                                                      monkeypatch):
        detail = squawk.web.view_cloud_detail(
            self._root(tmp_path, monkeypatch, self._own(36)),
            "analyzer_own_federation")
        for i in range(36):
            assert "r%d" % i in detail, "r%d is behind no number at all" % i

    def test_nothing_at_all_still_says_so(self, tmp_path, monkeypatch):
        page = squawk.web.cloud_analyzer_panel(
            self._root(tmp_path, monkeypatch, []))
        assert "none reports a resource reachable" in page


class TestTheEdgeStageCoversBothShapes:
    """`_cov_cloudedge` did `int(per.get("functions") or 0)`.
    A later change made `functions` the list of functions rather than a count,
    so the tile
    could expand, and updated the reader but not the extractor: `int` of a
    non-empty list raises, `stage_coverage` swallows it, and the stage reported
    no coverage at all on every populated account.

    The extractor handles both shapes now. No test pinned either, which is why
    it went unnoticed — these pin both, so a shape change fails here rather
    than silently removing a denominator."""

    def _edge(self, functions):
        return {"regions_enabled": ["us-east-1"], "regions_read": ["us-east-1"],
                "regions_partial": [], "regions_unread": [], "limit": 200,
                "truncated": False,
                "regional": {"us-east-1": {"functions": functions,
                                           "load_balancers": [{"name": "lb"}],
                                           "unreadable": []}}}

    def test_a_list_of_functions_still_has_a_denominator(self):
        cov = squawk.scanners.stage_coverage(
            "cloudedge", json.dumps(self._edge([{"name": "f1"},
                                                {"name": "f2"}])))
        assert cov.examined == 1, "the stage reports no coverage at all"
        assert cov.unit == "regions read"
        assert "3 function(s) and load balancer(s) found" in cov.note

    def test_an_old_reading_that_carried_a_count_still_reads(self):
        """Evidence written before that change holds an integer. A run kept last month
        has to stay readable."""
        cov = squawk.scanners.stage_coverage("cloudedge",
                                             json.dumps(self._edge(2)))
        assert cov.examined == 1
        assert "3 function(s) and load balancer(s) found" in cov.note

    def test_a_shape_it_cannot_read_does_not_lose_the_denominator(self):
        """I6 and I15 together: the extractor must not raise, and a region that
        answered still counts even when what it holds is unreadable."""
        for junk in (None, "two", {"a": 1}, [None]):
            cov = squawk.scanners.stage_coverage("cloudedge",
                                                 json.dumps(self._edge(junk)))
            assert cov.examined == 1, junk

    def test_the_two_counters_never_disagree(self):
        """The defect was two copies of one answer drifting apart. This is the
        thing that would have caught it: the page's counter and the coverage
        extractor's, over every shape either might meet."""
        for shape in ([], [{"name": "a"}], [{"name": "a"}, {"name": "b"}],
                      0, 1, 7, None, "two", {"a": 1}, [None, None]):
            per = {"functions": shape}
            assert (squawk.scanners.function_count(per)
                    == squawk.analysis.edge_function_count(per)), shape
class TestAnOrganizationNobodyCouldEnumerateSaysSo:
    """The Cloud page carried no estate banner at all — not the standalone
    one, not the unknown one, nothing — for an account that runs IAM Identity
    Center, which requires an AWS Organization.

    `cloud_estate_banner` returned "" whenever the account list held one entry
    or none. `organizations:ListAccounts` is the call a MEMBER account is
    usually not allowed to make, so that is the ordinary case for a read-only
    audit role, not an edge one — and the result was a page of counts with
    nothing saying whether they cover the estate or one account of forty-seven
    (I1)."""

    def _root(self, tmp_path, monkeypatch, payload):
        run = tmp_path / "20260101T000000Z-aws"
        (run / "raw").mkdir(parents=True)
        (run / "raw" / "cloud-org.json").write_text(json.dumps(payload),
                                                    encoding="utf-8")
        patch_web(monkeypatch, "list_runs", lambda _r: [
            {"run_id": run.name, "service": "cloudinventory", "_dir": str(run),
             "ledger": [{"tool": "cloudorg", "status": "ok", "detail": "",
                         "coverage": {"examined": 1, "unit": "accounts"}}]}])
        return str(tmp_path)

    def _payload(self, accounts=(), org_id="o-abc", management="111111111111",
                 standalone=False, org_error="", accounts_error=""):
        return {"account": "000000000000", "read_at": "2026-09-11T00:00:00Z",
                "api_calls": 3, "standalone": standalone,
                "org_error": org_error, "accounts_error": accounts_error,
                "organization": ({"id": org_id, "feature_set": "ALL",
                                  "management_account": management}
                                 if org_id else {}),
                "accounts": list(accounts), "profiles_asked": [],
                "profiles_probed": False, "profiles_reaching": {},
                "profiles_unreachable": [], "profiles_error": ""}

    def test_an_org_whose_accounts_did_not_come_back_is_not_silence(self,
                                                                    tmp_path,
                                                                    monkeypatch):
        # The refusal travels in its own field. It arrived under `org_error`
        # -- the slot for describe-organization failing -- so the stage
        # examined zero, went to gap, and this card never rendered on the
        # ordinary member-account run it was written for.
        html = squawk.web.cloud_estate_banner(self._root(
            tmp_path, monkeypatch,
            self._payload(accounts_error="AccessDeniedException on "
                                         "ListAccounts")))
        assert html, "the page said nothing at all about the estate"
        assert "is in an AWS Organization" in html
        assert "needs a permission the identity reading this does not have" \
            in html
        assert "ListAccounts" in html, "the refusal itself is not on the card"
        assert "unread is not clean" in html

    def test_an_empty_list_that_was_read_is_said_as_that(self, tmp_path,
                                                         monkeypatch):
        html = squawk.web.cloud_estate_banner(
            self._root(tmp_path, monkeypatch, self._payload()))
        assert "account list came back empty" in html
        assert "needs a permission" not in html

    def test_the_management_account_is_told_it_can_probably_fix_it(self,
                                                                   tmp_path,
                                                                   monkeypatch):
        html = squawk.web.cloud_estate_banner(self._root(
            tmp_path, monkeypatch,
            self._payload(management="000000000000",
                          accounts_error="AccessDeniedException")))
        assert "management account" in html

    def test_an_org_that_really_holds_one_account_says_that_instead(self,
                                                                    tmp_path,
                                                                    monkeypatch):
        html = squawk.web.cloud_estate_banner(self._root(
            tmp_path, monkeypatch,
            self._payload(accounts=[{"id": "000000000000", "name": "only",
                                     "status": "ACTIVE"}])))
        # The list answered in full and holds this account
        # alone, which is the whole organization -- the card said coverage
        # was "not known", and the test asserted that sentence.
        assert "it is the whole organization" in html
        assert "not known" not in html
        assert "needs a permission" not in html

    def test_a_standalone_account_still_reads_as_the_whole_estate(self,
                                                                  tmp_path,
                                                                  monkeypatch):
        html = squawk.web.cloud_estate_banner(self._root(
            tmp_path, monkeypatch,
            self._payload(org_id="", standalone=True)))
        assert "it is the whole estate" in html

    def test_a_real_organization_still_gives_the_fraction(self, tmp_path,
                                                          monkeypatch):
        html = squawk.web.cloud_estate_banner(self._root(
            tmp_path, monkeypatch, self._payload(accounts=[
                {"id": "000000000000", "name": "a", "status": "ACTIVE"},
                {"id": "111111111111", "name": "b", "status": "ACTIVE"},
                {"id": "222222222222", "name": "c", "status": "ACTIVE"}])))
        assert "1 of 3 accounts in the organization" in html

    def test_a_read_that_failed_outright_still_says_so(self, tmp_path,
                                                       monkeypatch):
        html = squawk.web.cloud_estate_banner(self._root(
            tmp_path, monkeypatch,
            self._payload(org_error="AccessDenied on describe-organization")))
        assert "how much of the estate this covers is unknown" in html.lower()

    def test_no_organization_id_and_no_standalone_is_the_only_silence(self,
                                                                      tmp_path,
                                                                      monkeypatch):
        """The one case left: the stage reported neither an organization nor
        standalone, so there is nothing it learned to report."""
        html = squawk.web.cloud_estate_banner(self._root(
            tmp_path, monkeypatch, self._payload(org_id="")))
        assert html == ""


class TestEveryPanelSaysWhenPartOfItsReadingFailed:
    """Two panels rendered a partial reading without the
    notice every other panel carries above its numbers, and the storage
    tiles printed zero over a bucket whose policy status was refused."""

    def _root(self, tmp_path, monkeypatch, tool, name, payload, partial=True):
        run = tmp_path / "20260101T000000Z-aws"
        (run / "raw").mkdir(parents=True, exist_ok=True)
        (run / "raw" / name).write_text(json.dumps(payload), encoding="utf-8")
        row = {"tool": tool, "status": "gap" if partial else "ok",
               "detail": "1 read(s) could not be read: ListThings "
                         "(AccessDenied)" if partial else "",
               "coverage": {"examined": 1, "unit": "reads that answered",
                            "errors": 1 if partial else 0}}
        patch_web(monkeypatch, "list_runs", lambda _r: [
            {"run_id": run.name, "service": "cloudinventory", "_dir": str(run),
             "ledger": [row]}])
        return str(tmp_path)

    def test_the_inventory_panel_carries_the_notice(self, tmp_path,
                                                    monkeypatch):
        root = self._root(tmp_path, monkeypatch, "cloudinv",
                          "cloud-inventory.json",
                          {"account": "0", "read_at": "2026-09-14T00:00:00Z",
                           "regions_enabled": ["us-east-1"],
                           "regions_read": ["us-east-1"],
                           "regional": {"us-east-1": {}}})
        html, _summary = squawk.web.cloud_inventory_panel(root)
        assert "Part of this reading failed" in html
        assert "ListThings" in html
        assert html.index("Part of this reading failed") \
            < html.index("What is in this account")

    def test_the_watching_panel_carries_the_notice(self, tmp_path,
                                                   monkeypatch):
        root = self._root(tmp_path, monkeypatch, "cloudenable",
                          "cloud-enablement.json",
                          {"account": "0", "read_at": "2026-09-14T00:00:00Z",
                           "regions_enabled": ["us-east-1"],
                           "regions_read": ["us-east-1"],
                           "regional": {"us-east-1": {}}})
        html = squawk.web.cloud_watching_panel(root)
        assert "Part of this reading failed" in html
        assert html.index("Part of this reading failed") \
            < html.index("What is watching this account")

    def test_the_storage_tiles_say_how_many_were_unreadable(self, tmp_path,
                                                            monkeypatch):
        storage = {"account": "0", "bucket_total": 2, "api_calls": 4,
                   "buckets": [{"name": "open", "public": [],
                                "encrypted": True},
                               {"name": "shut", "unreadable":
                                "policy status (AccessDenied)"}],
                   "databases": {}, "regions_read": [], "regions_enabled": []}
        html = squawk.web.cloud_storage_panel(self._root(
            tmp_path, monkeypatch, "cloudstore", "cloud-storage.json", storage))
        assert "with a public policy (1 unreadable)" in html
        assert "with no default encryption (1 unreadable)" in html
        clean = squawk.web.cloud_storage_panel(self._root(
            tmp_path, monkeypatch, "cloudstore", "cloud-storage.json",
            dict(storage, buckets=storage["buckets"][:1]), partial=False))
        assert "unreadable)" not in clean
