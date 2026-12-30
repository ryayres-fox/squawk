"""Cloud identity: reading policies, who can do what, escalation, roles and
organizations.
"""

import json
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from typing import ClassVar

import squawk

from support import (
    _CloudProbeCtx,
    _run_probe,
    patch_web,
)

# --------------------------------------------------------------------------- #
# Cloud inventory and the graph rules.
#
# The reason these tests are long is that the rules make a claim about the
# internet reaching a machine, and a false one of those wastes an operator's
# afternoon while a missed one is the reason the tool exists. Each fixture is
# the smallest graph that isolates one leg of the join.
# --------------------------------------------------------------------------- #

class _CloudCtx:
    """Stand-in RunContext for the inventory probe: it reads the profile, the
    service and the target, and nothing else."""

    def __init__(self):
        self.profile = None
        self.service = "cloudinventory"
        self.target = "aws"
        self.raw_path = ""
        # What one stage hands the next, the way the real RunContext does:
        # the organization stage leaves its reading here for the IAM stage.
        self.artifacts = {}


class TestCloudInventoryIsReadOnly:

    def test_the_stage_refuses_without_the_aws_binary(self, monkeypatch):
        monkeypatch.setattr(squawk.probes, "tool_path", lambda _n: "")
        out, status, detail = squawk.probes.aws_inventory(_CloudCtx())
        assert status == "error" and "nothing was read" in detail
        assert json.loads(out)["resources"] == {}

    def test_no_regions_is_an_error_not_an_empty_inventory(self, monkeypatch):
        monkeypatch.setattr(squawk.probes, "tool_path", lambda _n: "/usr/bin/aws")
        monkeypatch.setattr(squawk.probes, "_aws_json",
                            lambda argv, _t: ({"Account": "0"}, "")
                            if argv[0] == "sts" else (None, "AccessDenied"))
        out, status, detail = squawk.probes.aws_inventory(_CloudCtx())
        assert status == "error"
        assert "denominator" in detail
        assert json.loads(out)["resources"] == {}


class TestRoleBreadthIsReadNotGuessed:
    """The first version judged this from the NAMES of attached managed
    policies, so it could report "0 roles carrying more than read" having
    never opened an inline policy."""

    ADMIN: ClassVar[dict] = {
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    SCOPED: ClassVar[dict] = {
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                       "Resource": "arn:aws:s3:::b/*"}]}

    def test_an_inline_wildcard_is_caught(self):
        assert squawk.probes._broad_reasons(self.ADMIN, "inline X") == \
            ["inline X allows every action"]

    def test_a_service_wildcard_on_everything_is_caught(self):
        doc = {"Statement": [{"Effect": "Allow", "Action": "s3:*",
                              "Resource": "*"}]}
        assert "s3:*" in squawk.probes._broad_reasons(doc, "P")[0]

    def test_a_service_wildcard_on_one_resource_is_not(self):
        doc = {"Statement": [{"Effect": "Allow", "Action": "s3:*",
                              "Resource": "arn:aws:s3:::b/*"}]}
        assert squawk.probes._broad_reasons(doc, "P") == []

    def test_a_scoped_grant_is_not_broad(self):
        assert squawk.probes._broad_reasons(self.SCOPED, "P") == []

    def test_a_deny_is_not_a_grant(self):
        doc = {"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}
        assert squawk.probes._broad_reasons(doc, "P") == []

    def test_the_url_encoded_form_is_still_read(self):
        """The CLI decodes these for us today because botocore registers a
        handler on after-call.iam. If that ever goes away this must not start
        silently reporting nothing."""
        import urllib.parse
        encoded = urllib.parse.quote(json.dumps(self.ADMIN))
        assert squawk.probes._broad_reasons(encoded, "P") == \
            ["P allows every action"]

    def test_junk_is_not_broad_and_does_not_raise(self):
        for junk in (None, "", "not a policy", 12, [], {"Statement": "x"}):
            assert squawk.probes._broad_reasons(junk, "P") == []

    def test_an_unreadable_policy_makes_the_role_unevaluated(self, monkeypatch):
        calls = {"n": 0}

        def fake(argv, _t):
            calls["n"] += 1
            if argv[1] == "list-attached-role-policies":
                return ({"AttachedPolicies": [
                    {"PolicyName": "Custom",
                     "PolicyArn": "arn:aws:iam::000000000000:policy/Custom"}]}, "")
            if argv[1] == "get-policy":
                return (None, "AccessDenied")
            return ({"PolicyNames": []}, "")
        monkeypatch.setattr(squawk.probes, "_aws_json", fake)
        row = squawk.probes._role_breadth("r", 5)
        assert row["broad"] == []
        assert row["unevaluated"], "an unread policy must not read as limited"
        assert "AccessDenied" in row["unevaluated"][0]

    def test_an_aws_managed_policy_is_judged_by_its_name(self, monkeypatch):
        def fake(argv, _t):
            if argv[1] == "list-attached-role-policies":
                return ({"AttachedPolicies": [
                    {"PolicyName": "AdministratorAccess",
                     "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}]},
                    "")
            return ({"PolicyNames": []}, "")
        monkeypatch.setattr(squawk.probes, "_aws_json", fake)
        row = squawk.probes._role_breadth("r", 5)
        assert row["broad"] == ["AdministratorAccess (AWS-managed)"]
        assert row["unevaluated"] == []

    def test_a_customer_policy_named_readonly_is_still_read(self, monkeypatch):
        """A customer-managed policy's name is not evidence. One called
        ReadOnlyish that allows everything must be caught by its contents."""
        def fake(argv, _t):
            if argv[1] == "list-attached-role-policies":
                return ({"AttachedPolicies": [
                    {"PolicyName": "ReadOnlyish",
                     "PolicyArn": "arn:aws:iam::000000000000:policy/ReadOnlyish"}]},
                    "")
            if argv[1] == "get-policy":
                return ({"Policy": {"DefaultVersionId": "v1"}}, "")
            if argv[1] == "get-policy-version":
                return ({"PolicyVersion": {"Document": TestRoleBreadthIsReadNotGuessed.ADMIN}}, "")
            return ({"PolicyNames": []}, "")
        monkeypatch.setattr(squawk.probes, "_aws_json", fake)
        row = squawk.probes._role_breadth("r", 5)
        assert row["broad"] == ["customer policy ReadOnlyish allows every action"]

    def test_every_call_it_makes_is_a_read(self):
        seen = []

        def fake(argv, _t):
            seen.append(argv[1])
            return ({"AttachedPolicies": [], "PolicyNames": []}, "")
        import types
        orig = squawk.probes._aws_json
        squawk.probes._aws_json = fake
        try:
            squawk.probes._role_breadth("r", 5)
        finally:
            squawk.probes._aws_json = orig
        assert seen and all(v.startswith(("list-", "get-")) for v in seen), seen
        assert isinstance(orig, types.FunctionType)


class TestUnevaluatedRolesAreAFloor:

    def _inv(self, roles):
        return {"regions_enabled": ["r"], "regions_read": ["r"],
                "regions_unread": [], "reads": {}, "resources": {},
                "instance_profiles": {}, "roles": roles}

    def test_an_unevaluated_role_makes_the_count_a_floor(self):
        s = squawk.analysis.inventory_summary(self._inv({
            "a": {"status": "ok", "broad": [], "unevaluated": ["inline X"]},
            "b": {"status": "ok", "broad": [], "unevaluated": []}}))
        assert s["totals"]["unevaluated_roles"] == 1
        caveats = " ".join(squawk.analysis.inventory_caveats(s))
        assert "is a floor" in caveats
        assert "only called limited when every policy" in caveats

    def test_a_fully_read_clean_result_says_it_is_real(self):
        s = squawk.analysis.inventory_summary(self._inv({
            "a": {"status": "ok", "broad": [], "unevaluated": []}}))
        caveats = " ".join(squawk.analysis.inventory_caveats(s))
        assert "real negative, not an absence of looking" in caveats

    def test_a_broad_role_is_named_with_its_reason(self):
        s = squawk.analysis.inventory_summary(self._inv({
            "app-role": {"status": "ok", "unevaluated": [],
                         "broad": ["inline policy admin allows every action"]}}))
        notes = squawk.analysis.inventory_notes(s)
        assert notes and "app-role" in notes[0] and "every action" in notes[0]


class TestWhoCanDoWhat:
    """The IAM graph, and the rule that a user with no MFA who can also grant
    itself more is a different sentence from a user with no MFA."""

    ESCALATE: ClassVar[dict] = {"Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "iam:AttachUserPolicy"],
         "Resource": "*"}]}
    HARMLESS: ClassVar[dict] = {"Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}

    # Built rather than written, so no credential-shaped literal exists in the
    # repo. `check_repo_hygiene.py` flags the shape wherever it finds it, and
    # weakening that check to accommodate a test fixture would trade a real
    # control for a convenience -- especially here, where the fixture exists
    # because a real key id reached a screenshot in the first place.
    FAKE_KEY: ClassVar[str] = "AKIA" + "EXAMPLEKEY000000"

    def _data(self, mfa=0, keys=None,
              escalation=("group builders allows iam:AttachUserPolicy",),
              unreadable=(), console=False):
        if keys is None:
            keys = ((self.FAKE_KEY, "Active", "2023-01-01T00:00:00Z"),)
        return {"account": "0", "read_at": "2026-09-09T12:00:00Z",
                "api_calls": 8, "truncated": False, "limit": 1000,
                "counts": {"users": 1, "roles": 2, "groups": 1, "policies": 0},
                "users": [{"name": "deployer", "arn": "arn:aws:iam::0:user/deployer",
                           "mfa": mfa,
                           "keys": [{"id": i, "status": s, "created": c}
                                    for i, s, c in keys],
                           "escalation": list(escalation),
                           "console": console,
                           "unreadable": list(unreadable)}],
                "roles_with_escalation": []}

    def test_no_mfa_plus_an_escalation_path_is_critical(self):
        found = squawk.analysis.iam_findings(self._data())
        assert len(found) == 1
        assert found[0]["key"] == "credential-without-a-guard"
        assert found[0]["severity"] == "critical"
        assert found[0]["escalation"]

    def test_no_mfa_without_an_escalation_path_is_high_not_critical(self):
        found = squawk.analysis.iam_findings(self._data(escalation=()))
        assert found[0]["key"] == "credential-without-mfa"
        assert found[0]["severity"] == "high"

    def test_a_user_with_mfa_produces_nothing(self):
        assert squawk.analysis.iam_findings(self._data(mfa=1)) == []

    def test_unreadable_mfa_is_unknown_never_guarded_and_never_a_finding(self):
        found = squawk.analysis.iam_findings(
            self._data(mfa=None, unreadable=["MFA devices (AccessDenied)"]))
        assert len(found) == 1
        assert found[0]["state"] == "unknown"
        assert found[0]["severity"] == "unknown"
        assert "AccessDenied" in found[0]["why"]

    def test_an_inactive_key_is_not_an_active_one(self):
        found = squawk.analysis.iam_findings(
            self._data(keys=((self.FAKE_KEY, "Inactive",
                              "2023-01-01T00:00:00Z"),), escalation=()))
        assert [f for f in found if f["state"] == "fired"] == [], \
            "a disabled key is not a live credential"

    def test_a_console_password_without_mfa_is_a_finding(self):
        """The one the first version silently skipped. A user with a console
        password and no MFA is the classic finding, and it has no access key
        at all -- so a rule that keyed off keys never saw it, while the tile
        above still counted the user as having no MFA device."""
        found = squawk.analysis.iam_findings(
            self._data(keys=(), escalation=(), console=True))
        assert len(found) == 1 and found[0]["state"] == "fired"
        assert "console password" in found[0]["why"]

    def test_nothing_to_guard_is_said_rather_than_skipped(self):
        """No console password, no key: MFA guards nothing. Said out loud,
        because the tile counts this user among those without a device and a
        count that nothing explains is a count nobody believes."""
        found = squawk.analysis.iam_findings(
            self._data(keys=(), escalation=(), console=False))
        assert len(found) == 1
        assert found[0]["state"] == "noted" and found[0]["severity"] == "info"
        assert "nothing for MFA to guard" in found[0]["why"]

    def test_unknown_console_access_is_unknown_not_clean(self):
        found = squawk.analysis.iam_findings(
            self._data(keys=(), escalation=(), console=None))
        assert found[0]["state"] == "unknown"
        assert "could not be read" in found[0]["why"]

    def test_the_access_key_id_is_masked(self):
        """These lines get screenshotted. The id is not a secret, and it does
        name one credential in one account."""
        found = squawk.analysis.iam_findings(self._data(escalation=()))
        assert self.FAKE_KEY not in found[0]["why"]
        assert self.FAKE_KEY[:6] in found[0]["why"], \
            "still findable in the console"
        assert self.FAKE_KEY[-4:] in found[0]["why"]

    def test_a_stale_key_says_its_age(self):
        found = squawk.analysis.iam_findings(self._data(escalation=()))
        assert "days old" in found[0]["why"]

    def test_the_reasons_are_not_printed_twice(self):
        """They live in `escalation`; the page lists them from there."""
        found = squawk.analysis.iam_findings(self._data())
        assert "iam:AttachUserPolicy" not in found[0]["why"]
        assert any("iam:AttachUserPolicy" in r for r in found[0]["escalation"])


class TestAlreadyAdminIsNotEscalation:
    """A role holding AdministratorAccess does not need to escalate — it is
    already there. Listing it under "can grant themselves more" put the
    account's own SSO admin role in a list of privilege-escalation paths."""

    def test_a_wildcard_reason_is_already_admin(self):
        assert squawk.probes.is_already_admin(["P allows every action"])
        assert squawk.probes.is_already_admin(["P allows every IAM action"])
        assert squawk.probes.is_already_admin(
            ["AdministratorAccess (AWS-managed) grants administrative IAM "
             "permissions"])

    def test_a_specific_escalation_action_is_not_already_admin(self):
        assert not squawk.probes.is_already_admin(
            ["P allows iam:CreateAccessKey — can mint long-lived keys"])

    def test_escalation_only_strips_the_admin_reasons(self):
        reasons = ["P allows every action",
                   "Q allows iam:PassRole — can hand an existing role"]
        assert squawk.probes.escalation_only(reasons) == [reasons[1]]

    def test_the_two_populations_are_counted_apart(self):
        summary = squawk.analysis.iam_summary({
            "counts": {"users": 0, "roles": 2, "groups": 0, "policies": 0},
            "users": [],
            "roles_with_escalation": [{"name": "ci", "escalation": ["x"]}],
            "roles_already_admin": [{"name": "admin", "why": ["y"]}]})
        assert summary["counts"]["roles_that_can_escalate"] == 1
        assert summary["counts"]["roles_already_admin"] == 1


class TestEscalationIsReadFromThePolicy:

    def test_a_wildcard_action_is_named(self):
        doc = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
        assert squawk.probes._escalation_reasons(doc, "P") == \
            ["P allows every action"]

    def test_iam_star_is_named_separately(self):
        doc = {"Statement": [{"Effect": "Allow", "Action": "iam:*",
                              "Resource": "*"}]}
        assert "every IAM action" in squawk.probes._escalation_reasons(doc, "P")[0]

    def test_each_escalation_action_carries_its_reason(self):
        for action, why in squawk.probes.ESCALATION_ACTIONS.items():
            doc = {"Statement": [{"Effect": "Allow", "Action": action,
                                  "Resource": "*"}]}
            reasons = squawk.probes._escalation_reasons(doc, "P")
            assert reasons and why in reasons[0], action

    def test_a_deny_is_not_a_grant(self):
        doc = {"Statement": [{"Effect": "Deny", "Action": "iam:AttachUserPolicy",
                              "Resource": "*"}]}
        assert squawk.probes._escalation_reasons(doc, "P") == []

    def test_an_ordinary_read_policy_is_not_escalation(self):
        assert squawk.probes._escalation_reasons(
            TestWhoCanDoWhat.HARMLESS, "P") == []

    def test_the_same_reason_twice_is_reported_once(self):
        doc = {"Statement": [
            {"Effect": "Allow", "Action": "iam:CreateAccessKey", "Resource": "*"},
            {"Effect": "Allow", "Action": "iam:CreateAccessKey", "Resource": "x"}]}
        assert len(squawk.probes._escalation_reasons(doc, "P")) == 1

    def test_junk_does_not_raise(self):
        for junk in (None, "", "x", 3, [], {"Statement": "x"}):
            assert squawk.probes._escalation_reasons(junk, "P") == []


class TestThePolicyReaderReadsTheWholeStatement:
    """The reader matched action names and read nothing else in the statement, so
    AWS's own "let users manage their own credentials" policy came back as
    three privilege-escalation paths and a deploy role's scoped iam:PassRole as
    a fourth. The Resource is what tells those apart from the real thing, and
    it was never read.
    """

    # AWS's documented self-service policy, verbatim in shape.
    SELF_SERVICE: ClassVar[dict] = {"Statement": [
        {"Effect": "Allow",
         "Action": ["iam:CreateAccessKey", "iam:DeleteAccessKey",
                    "iam:ListAccessKeys", "iam:UpdateAccessKey"],
         "Resource": "arn:aws:iam::*:user/${aws:username}",
         "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}},
        {"Effect": "Allow",
         "Action": ["iam:ChangePassword", "iam:GetUser",
                    "iam:CreateLoginProfile", "iam:UpdateLoginProfile"],
         "Resource": "arn:aws:iam::*:user/${aws:username}"}]}

    def _read(self, doc):
        return squawk.probes.read_policy(doc, "P")

    def _one(self, action, resource="*", **extra):
        st = {"Effect": "Allow", "Action": action, "Resource": resource}
        st.update(extra)
        return {"Statement": [st]}

    def test_the_self_service_policy_is_not_escalation(self):
        """The acceptance the plan names: zero escalation reasons."""
        read = self._read(self.SELF_SERVICE)
        assert read.escalation == [], read.escalation
        assert read.self_service, "the grant still has to be recorded"
        assert all("own user only" in r for r in read.self_service)

    def test_a_scoped_passrole_is_a_deploy_permission(self):
        read = self._read(self._one(
            "iam:PassRole", "arn:aws:iam::123456789012:role/deploy",
            Condition={"StringEquals": {
                "iam:PassedToService": "ecs-tasks.amazonaws.com"}}))
        assert read.escalation == []
        assert read.scoped and "limited to deploy" in read.scoped[0]

    def test_an_unscoped_passrole_still_is_escalation(self):
        assert self._read(self._one("iam:PassRole")).escalation
        # A role ARN with a wildcard in the name pins nothing.
        assert self._read(self._one(
            "iam:PassRole", "arn:aws:iam::*:role/*")).escalation

    def test_a_wildcard_action_finds_the_actions_it_covers(self):
        """`iam:Attach*` grants three escalation actions and used to find
        none, because the lookup was exact."""
        attach = self._read(self._one("iam:Attach*")).escalation
        assert len(attach) == 3, attach
        assert all("through iam:Attach*" in r for r in attach)
        assert self._read(self._one("iam:*Policy*")).escalation

    def test_a_notaction_allow_is_read(self):
        """PowerUserAccess is written this way, and reading only `Action`
        meant such a policy came back with nothing to say."""
        wide = self._one("x", "*")
        wide["Statement"][0].pop("Action")
        wide["Statement"][0]["NotAction"] = ["s3:GetObject"]
        assert "every action except" in self._read(wide).escalation[0]
        assert squawk.probes._broad_reasons(wide, "P")

    def test_a_notaction_that_excludes_iam_is_not_escalation(self):
        power = {"Statement": [{"Effect": "Allow", "Resource": "*",
                                "NotAction": ["iam:*", "organizations:*",
                                              "account:*"]}]}
        read = self._read(power)
        assert read.escalation == []
        assert read.notes and "keeps the permission-granting IAM actions out" \
            in read.notes[0]

    def test_a_notaction_on_one_resource_is_not_broad(self):
        one = {"Statement": [{"Effect": "Allow", "NotAction": ["s3:GetObject"],
                              "Resource": "arn:aws:s3:::b/*"}]}
        assert squawk.probes._broad_reasons(one, "P") == []
        assert self._read(one).escalation == []

    def test_every_action_on_one_resource_is_not_every_action(self):
        """`*` on a single bucket became the fourth leg of a CRITICAL rule
        about the whole account."""
        one = self._one("*", "arn:aws:s3:::one-bucket/*")
        read = self._read(one)
        assert read.escalation == []
        assert read.notes and "every action on" in read.notes[0]
        assert squawk.probes._broad_reasons(one, "P") == []

    def test_a_service_wildcard_on_its_everything_arn_is_broad(self):
        assert squawk.probes._broad_reasons(
            self._one("s3:*", "arn:aws:s3:::*"), "P")
        assert squawk.probes._broad_reasons(
            self._one("s3:*", "arn:aws:s3:::one-bucket"), "P") == []

    def test_an_mfa_condition_is_recorded_beside_the_reason(self):
        """A guard on the path, not the absence of one."""
        read = self._read(self._one(
            "iam:CreateAccessKey",
            Condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}}))
        assert read.escalation and "only with MFA present" in read.escalation[0]

    def test_a_named_user_target_is_named_not_generalised(self):
        read = self._read(self._one(
            "iam:CreateAccessKey", "arn:aws:iam::123456789012:user/alice"))
        assert read.escalation == []
        assert read.scoped and "limited to alice" in read.scoped[0]
        assert "for any user" not in read.scoped[0]

    def test_a_user_with_no_credential_is_never_critical(self):
        """There is no credential for MFA to guard."""
        data = {"users": [{"name": "svc-noop", "mfa": 0, "console": False,
                           "keys": [], "unreadable": [],
                           "escalation": ["policy P allows iam:PutUserPolicy — x"]}]}
        found = squawk.analysis.iam_findings(data)
        assert len(found) == 1
        assert found[0]["key"] == "credential-nothing-to-guard"
        assert found[0]["severity"] == "info"
        assert "the day someone creates a key" in found[0]["why"]
        assert found[0]["escalation"], "the permissions are still recorded"

    def test_a_user_with_a_key_and_escalation_is_still_critical(self):
        data = {"users": [{"name": "svc-key", "mfa": 0, "console": False,
                           "keys": [{"id": "AKIA" + "EXAMPLEKEY000000",
                                     "status": "Active",
                                     "created": "2026-01-01T00:00:00Z"}],
                           "unreadable": [],
                           "escalation": ["policy P allows iam:PutUserPolicy — x"]}]}
        found = squawk.analysis.iam_findings(data)
        assert found[0]["key"] == "credential-without-a-guard"
        assert found[0]["severity"] == "critical"

    def test_what_was_set_aside_is_counted_and_said(self):
        """A permission the tool decided not to raise is still a decision the
        reader is entitled to see."""
        data = {"counts": {"users": 1, "roles": 0, "groups": 0, "policies": 0},
                "users": [{"name": "u", "mfa": 1, "console": False, "keys": [],
                           "escalation": [], "unreadable": [],
                           "self_service": ["policy P allows iam:CreateAccessKey, "
                                            "on its own user only"],
                           "scoped": []}],
                "roles_with_escalation": [], "roles_already_admin": [],
                "truncated": False, "limit": 1000, "account": "0",
                "read_at": "", "api_calls": 1}
        summary = squawk.analysis.iam_summary(data)
        assert summary["counts"]["permissions_set_aside"] == 1
        caveats = " ".join(squawk.analysis.iam_caveats(summary))
        assert "deliberately not raised" in caveats

    # ---- the operator is half the sentence ----------------

    ACCOUNT: ClassVar[str] = "111122223333"

    def _reasons(self, doc):
        return squawk.probes._public_policy_reasons(doc, "policy", self.ACCOUNT)

    def _inverted(self, operator, key, value):
        return {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"},
                               "Action": "sns:Publish",
                               "Condition": {operator: {key: value}}}]}

    def test_a_negated_condition_admits_everyone_it_does_not_name(self):
        """`StringEquals` on `aws:PrincipalAccount` names this
        account; `StringNotEquals` on the same key names every account except
        this one. Flattening operators away made those identical, so a topic
        granted to the whole world minus the owner's organization was filed as
        nothing at all — the exact inverse of the policy."""
        for operator, key, value in (
                ("StringNotEquals", "aws:PrincipalOrgID", "o-abc123"),
                ("StringNotEquals", "aws:PrincipalAccount", self.ACCOUNT),
                ("StringNotLike", "aws:PrincipalAccount", self.ACCOUNT),
                ("ArnNotLike", "aws:PrincipalArn",
                 "arn:aws:iam::%s:role/*" % self.ACCOUNT)):
            reasons = self._reasons(self._inverted(operator, key, value))
            assert reasons, "%s %s produced no finding" % (operator, key)
            assert "except those the condition names" in reasons[0]
            assert "wider than an unconditional" in reasons[0]
            assert not squawk.probes.is_narrowed_public(reasons[0]), \
                "an inverted condition is not the medium branch"

    def test_an_ifexists_suffix_does_not_change_the_sense(self):
        reasons = self._reasons(self._inverted(
            "StringNotEqualsIfExists", "aws:PrincipalAccount", self.ACCOUNT))
        assert reasons and "except those the condition names" in reasons[0]

    def test_a_null_condition_narrows_nobody(self):
        """`Null` says whether the key is present, not what it equals."""
        reasons = self._reasons(self._inverted(
            "Null", "aws:PrincipalAccount", "false"))
        assert reasons and "does not name who" in reasons[0]

    def test_an_affirming_condition_still_narrows(self):
        """The fix must not turn every condition into a finding."""
        assert self._reasons(self._inverted(
            "StringEquals", "aws:PrincipalAccount", self.ACCOUNT)) == []

    def test_a_trust_policy_that_excludes_this_account_is_anyone(self):
        """A role every account on AWS except this one can assume was filed as
        internal."""
        doc = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"},
                              "Condition": {"StringNotEquals": {
                                  "aws:PrincipalAccount": self.ACCOUNT}}}]}
        entries = squawk.probes.who_can_assume(doc, self.ACCOUNT)
        assert entries and entries[0]["reach"] == "anyone", entries
        assert "wider than the `*` it sits beside" in entries[0]["why"]

    # ---- the own-user shortcut is for credentials only -----

    def test_attaching_a_policy_to_yourself_is_escalation(self):
        """AWS's self-service policy grants key and password
        management on the caller's own user. `iam:AttachUserPolicy` on the
        caller's own user is one call from AdministratorAccess, and the
        shortcut filed it beside "rotate my own access key"."""
        for action in ("iam:AttachUserPolicy", "iam:PutUserPolicy"):
            read = self._read(self._one(
                action, "arn:aws:iam::%s:user/${aws:username}" % self.ACCOUNT))
            assert read.escalation, action
            assert read.self_service == [], action
            assert "not managing its own credentials" in read.escalation[0]

    def test_rotating_your_own_key_is_still_self_service(self):
        """The fix must not turn AWS's own documented policy into a finding."""
        read = self._read(self.SELF_SERVICE)
        assert read.escalation == [], read.escalation
        assert read.self_service

    def test_a_policy_action_scoped_to_a_named_user_is_escalation(self):
        """The same defect one step removed: if that user is the caller, or
        the caller holds its key, it is a path."""
        read = self._read(self._one(
            "iam:AttachUserPolicy", "arn:aws:iam::%s:user/alice" % self.ACCOUNT))
        assert read.escalation and "may be or may hold a key for" in read.escalation[0]
        assert read.scoped == []

    def test_a_credential_action_scoped_to_a_named_user_is_still_scoped(self):
        read = self._read(self._one(
            "iam:CreateAccessKey", "arn:aws:iam::%s:user/alice" % self.ACCOUNT))
        assert read.escalation == []
        assert read.scoped and "one named user, not any user" in read.scoped[0]

    def test_assume_role_on_everything_is_escalation(self):
        """It was missing from the table."""
        read = self._read(self._one("sts:AssumeRole", "*"))
        assert read.escalation
        assert "the trust policies are the other half" in read.escalation[0], \
            "it must point at the half of the path this does not read here"

    def test_assume_role_on_one_named_role_is_scoped(self):
        read = self._read(self._one(
            "sts:AssumeRole", "arn:aws:iam::%s:role/deploy" % self.ACCOUNT))
        assert read.escalation == []
        assert read.scoped and "a named role, not any role" in read.scoped[0]

    def test_poweruser_is_still_broad_and_not_a_path(self):
        """sts:AssumeRole is in the table and is not a permission-granting
        action, so requiring a NotAction to exclude it as well would make
        PowerUserAccess read as a path to more, which it is not."""
        power = {"Statement": [{"Effect": "Allow", "Resource": "*",
                                "NotAction": ["iam:*", "organizations:*",
                                              "account:*"]}]}
        assert self._read(power).escalation == []

    def test_the_reader_survives_junk(self):
        for junk in (None, "", "x", 3, [], {"Statement": "x"},
                     {"Statement": [{"Effect": "Allow", "Action": 5,
                                     "Resource": {"a": 1}}]}):
            assert self._read(junk) == squawk.probes.PolicyRead([], [], [], [])


class TestEscalationFollowsTheGraph:
    """A user with no policies of its own can still be an administrator through
    a group. A check that looked only at the user would call it clean."""

    def test_a_path_through_a_group_is_found(self):
        user = {"UserName": "deployer", "GroupList": ["builders"],
                "UserPolicyList": [], "AttachedManagedPolicies": []}
        groups = {"builders": {"GroupName": "builders", "GroupPolicyList": [
            {"PolicyName": "build",
             "PolicyDocument": TestWhoCanDoWhat.ESCALATE}],
            "AttachedManagedPolicies": []}}
        reasons = squawk.probes._principal_reasons(
            user, {}, groups, "user").escalation
        assert reasons and "group builders" in reasons[0]
        assert "iam:AttachUserPolicy" in reasons[0]

    def test_a_customer_managed_policy_is_read_by_its_document(self):
        arn = "arn:aws:iam::000000000000:policy/Custom"
        user = {"UserName": "u", "GroupList": [], "UserPolicyList": [],
                "AttachedManagedPolicies": [{"PolicyName": "Custom",
                                             "PolicyArn": arn}]}
        reasons = squawk.probes._principal_reasons(
            user, {arn: TestWhoCanDoWhat.ESCALATE}, {}, "user").escalation
        assert reasons and "policy Custom" in reasons[0]

    def test_an_aws_managed_admin_policy_is_named(self):
        user = {"UserName": "u", "GroupList": [], "UserPolicyList": [],
                "AttachedManagedPolicies": [
                    {"PolicyName": "AdministratorAccess",
                     "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}]}
        reasons = squawk.probes._principal_reasons(
            user, {}, {}, "user").escalation
        assert reasons and "AdministratorAccess" in reasons[0]

    def test_a_user_with_nothing_attached_has_no_path(self):
        user = {"UserName": "u", "GroupList": [], "UserPolicyList": [],
                "AttachedManagedPolicies": []}
        # Every list, not only escalation: a user with nothing attached has
        # nothing self-service and nothing scoped either.
        assert squawk.probes._principal_reasons(user, {}, {}, "user") == \
            squawk.probes.PolicyRead([], [], [], [])


class TestIamCoverageAndCaveats:

    def _summary(self, **kw):
        data = {"counts": {"users": 3, "roles": 2, "groups": 1, "policies": 0},
                "users": [], "roles_with_escalation": [], "truncated": False,
                "limit": 1000, "account": "0", "read_at": "", "api_calls": 8}
        data.update(kw)
        return squawk.analysis.iam_summary(data)

    def test_a_truncated_graph_is_declared_a_floor(self):
        caveats = " ".join(squawk.analysis.iam_caveats(
            self._summary(truncated=True)))
        assert "is a floor" in caveats and "cloud_max_principals" in caveats

    def test_a_complete_read_says_the_negative_is_real(self):
        caveats = " ".join(squawk.analysis.iam_caveats(self._summary()))
        assert "genuinely guarded, not merely unchecked" in caveats

    def test_the_simulation_caveat_is_always_present(self):
        caveats = " ".join(squawk.analysis.iam_caveats(self._summary()))
        assert "does not simulate a request" in caveats
        assert "permissions boundary" in caveats

    def test_sso_identities_are_explained_rather_than_omitted(self):
        caveats = " ".join(squawk.analysis.iam_caveats(self._summary()))
        assert "Federated and SSO identities" in caveats

    def test_principals_are_the_denominator(self):
        raw = json.dumps({"counts": {"users": 3, "roles": 2, "groups": 1,
                                     "policies": 4}, "users": []})
        cov = squawk.scanners.stage_coverage("cloudiam", raw)
        assert cov.unit == "principals and policies" and cov.examined == 10

    def test_an_empty_graph_is_a_gap_not_an_empty_account(self):
        status, detail, _c = squawk.engine._apply_coverage(
            "cloudiam", json.dumps({"counts": {}, "users": []}), [], "ok",
            "0 findings")
        assert status == "gap" and "examined 0 principals" in detail

    def test_no_credential_report_is_ever_generated(self):
        """Generating one is a write, and I3 says this tool does not write.

        Asserted over the parsed source, not the text: the first version of
        this test searched the file and matched the COMMENT explaining why the
        call is not made. A test that a comment can satisfy tests nothing."""
        import ast
        tree = ast.parse(open(squawk.probes.__file__, encoding="utf-8").read())
        literals = {n.value for n in ast.walk(tree)
                    if isinstance(n, ast.Constant) and isinstance(n.value, str)}
        assert "generate-credential-report" not in literals, \
            "the probe builds a call that creates something in the account"
        assert {"list-mfa-devices", "list-access-keys"} <= literals, \
            "the read-only path to the same facts is gone"

    def test_the_normalizer_survives_junk(self):
        for junk in ("", "{}", "null", '{"users": "no"}'):
            assert squawk.scanners.norm_cloudiam(junk, "") == []


class TestWhoCanAssumeARole:
    """"A role is only a path for whoever can assume it" was a caveat on the
    page — the tool raising the question and leaving it to the reader. The
    trust policy is the answer, and it was already in the graph response."""

    ACC: ClassVar[str] = "000000000000"
    OIDC: ClassVar[str] = ("arn:aws:iam::000000000000:oidc-provider/"
                           "token.actions.githubusercontent.com")

    def _gh(self, sub=None, aud=True):
        cond = {}
        if aud:
            cond["StringEquals"] = {
                "token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}
        if sub:
            cond["StringLike"] = {
                "token.actions.githubusercontent.com:sub": sub}
        return {"Statement": [{"Effect": "Allow",
                               "Principal": {"Federated": self.OIDC},
                               "Action": "sts:AssumeRoleWithWebIdentity",
                               "Condition": cond}]}

    def _reach(self, doc):
        return squawk.probes.widest_reach(
            squawk.probes.who_can_assume(doc, self.ACC))

    def test_github_oidc_without_a_sub_condition_admits_any_repository(self):
        """The known, exploited misconfiguration. It looks identical to a
        correct one until you read the condition."""
        entries = squawk.probes.who_can_assume(self._gh(), self.ACC)
        assert entries[0]["reach"] == "anyone"
        assert "any repository on GitHub" in entries[0]["why"]

    def test_github_oidc_pinned_to_a_repository_is_not(self):
        assert self._reach(self._gh("repo:acme/api:*")) == "federated"

    def test_a_leading_wildcard_in_sub_does_not_pin_anything(self):
        assert self._reach(self._gh("*")) == "anyone"
        assert self._reach(self._gh("*:refs/heads/main")) == "anyone"

    def test_a_wildcard_where_the_owner_belongs_pins_nobody(self):
        """reproduction 4.

        `repo:*/*` admits every repository on GitHub. The old test was
        `sub.startswith("*")`, so all three of these came back "pinned to
        repo:*/*" with reach federated and no finding fired -- on the single
        OIDC pattern this function was written to catch.
        """
        for sub in ("repo:*/*", "repo:*:*", "repo:*", "repo:my*org/api"):
            assert self._reach(self._gh(sub)) == "anyone", sub

    def test_a_wildcard_repository_pins_the_organization_only(self):
        """`repo:acme/*` is a real narrowing and a smaller one than it looks:
        every repository in the organization, including one opened today."""
        entries = squawk.probes.who_can_assume(self._gh("repo:acme/*"), self.ACC)
        assert entries[0]["reach"] == "federated"
        assert "pinned to the organization, not the repository" in entries[0]["why"]

    def test_the_loosest_sub_in_a_list_decides(self):
        """A tight condition beside a loose one does not make up for it."""
        assert self._reach(self._gh(["repo:acme/api:ref:refs/heads/main",
                                     "repo:*/*"])) == "anyone"

    def test_the_sub_scope_helper_is_read_from_the_claim_shape(self):
        scope = squawk.probes._github_sub_scope
        assert scope("repo:acme/api:ref:refs/heads/main") == "repository"
        assert scope("repo:acme/*") == "organization"
        assert scope("repo:acme") == "organization"
        assert scope("repo:acme/my?api") == "organization"
        for loose in ("*", "repo:*", "repo:*/*", "repo:*:*", "", "   "):
            assert scope(loose) == "loose", loose

    def test_a_bare_star_principal_is_anyone(self):
        doc = {"Statement": [{"Effect": "Allow", "Principal": "*"}]}
        assert self._reach(doc) == "anyone"

    def test_a_star_principal_with_a_condition_is_not_called_anyone(self):
        """An org-id condition is a real narrowing. Calling it "anyone" would
        be the alarm crying wolf on a correct configuration.

        It is `organization`, not `external`: this test asserted `external`,
        which made the scale disagree with itself -- the identical condition on
        an SNS topic was read as "the answer to who" and produced nothing."""
        doc = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"},
                              "Condition": {"StringEquals":
                                            {"aws:PrincipalOrgID": "o-x"}}}]}
        assert self._reach(doc) == "organization"

    def test_another_account_is_external_and_masked(self):
        doc = {"Statement": [{"Effect": "Allow", "Principal":
                              {"AWS": "arn:aws:iam::999999999999:root"}}]}
        entries = squawk.probes.who_can_assume(doc, self.ACC)
        assert entries[0]["reach"] == "external"
        assert "999999999999" not in entries[0]["why"]

    def test_the_same_account_is_internal(self):
        doc = {"Statement": [{"Effect": "Allow", "Principal":
                              {"AWS": "arn:aws:iam::000000000000:role/x"}}]}
        assert self._reach(doc) == "internal"

    def _star(self, condition=None):
        st = {"Effect": "Allow", "Principal": {"AWS": "*"}}
        if condition:
            st["Condition"] = condition
        return {"Statement": [st]}

    def test_a_condition_that_does_not_name_who_leaves_the_star_standing(self):
        """Plan 11 step 5e.

        The check was `bool(conditions)`, so any condition at all downgraded a
        `*` from anyone to external. sts:ExternalId is the false friend that
        matters: a shared string against the confused deputy, not an identity.
        A role trusting `*` with nothing but an ExternalId is assumable by
        anyone who learns the string, and the string travels in config files.
        """
        for condition in ({"StringEquals": {"sts:ExternalId": "s3cr3t"}},
                          {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
                          {"Bool": {"aws:SecureTransport": "true"}},
                          {"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}}):
            assert self._reach(self._star(condition)) == "anyone", condition

    def test_a_condition_that_names_who_narrows_to_where_they_are(self):
        assert self._reach(self._star(
            {"StringEquals": {"aws:PrincipalAccount": self.ACC}})) == "internal"
        assert self._reach(self._star(
            {"ArnLike": {"aws:PrincipalArn":
                         "arn:aws:iam::000000000000:role/x"}})) == "internal"
        # Not `external`: an organization is a third answer between this
        # account and a stranger.
        assert self._reach(self._star(
            {"StringEquals": {"aws:PrincipalOrgID": "o-x"}})) == "organization"

    def test_notprincipal_admits_everyone_it_does_not_name(self):
        """The widest grant a trust policy can express, and reading only
        `Principal` produced nothing at all for it."""
        doc = {"Statement": [{"Effect": "Allow", "NotPrincipal": {
            "AWS": "arn:aws:iam::999999999999:root"},
            "Action": "sts:AssumeRole"}]}
        entries = squawk.probes.who_can_assume(doc, self.ACC)
        assert entries and entries[0]["reach"] == "anyone"
        assert "everyone EXCEPT" in entries[0]["why"]
        assert "999999999999" not in entries[0]["why"], "account ids are masked"

    def test_a_service_principal_is_a_service(self):
        doc = {"Statement": [{"Effect": "Allow", "Principal":
                              {"Service": "ec2.amazonaws.com"}}]}
        assert self._reach(doc) == "service"

    def test_a_deny_statement_admits_nobody(self):
        doc = {"Statement": [{"Effect": "Deny", "Principal": "*"}]}
        assert squawk.probes.who_can_assume(doc, self.ACC) == []

    def test_the_widest_statement_wins(self):
        """A role is as reachable as its loosest statement; the tight ones do
        not make up for it."""
        doc = {"Statement": [
            {"Effect": "Allow", "Principal":
             {"AWS": "arn:aws:iam::000000000000:role/x"}},
            {"Effect": "Allow", "Principal": "*"}]}
        assert self._reach(doc) == "anyone"

    def test_an_unreadable_trust_policy_is_unknown_not_nobody(self):
        for junk in (None, "", "not a policy", 7, []):
            assert squawk.probes.widest_reach(
                squawk.probes.who_can_assume(junk, self.ACC)) == "unknown"


# --------------------------------------------------------------------------- #
# Plan 11 step 1 — every failed read is recorded.
#
# The inputs are CLI-shaped error strings, and deliberately NOT AccessDenied:
# the branches these replace recorded a failure only when the text said
# AccessDenied, so a throttle was zero queues, silently.
# --------------------------------------------------------------------------- #

THROTTLE = ("An error occurred (ThrottlingException) when calling the %s "
            "operation: Rate exceeded")


class TestAFailedReadIsNotAnAnswer:
    """Three reads the first emulator run caught taking a non-answer for an
    answer (dev/moto-lab, 2026-10-16). Each test feeds the probe what Moto
    sent, and the read must come out unknown, never clean."""

    MOTO_404 = ("<p>The requested URL was not found on the server. If you entered "
                "the URL manually please check your spelling and try again.</p>")

    @staticmethod
    def _edge(url_answer):
        def responder(argv, _t):
            if argv[0] == "sts":
                return ({"Account": "000000000000", "Arn": "arn:x"}, "")
            if argv[1] == "list-functions":
                return ({"Functions": [{"FunctionName": "fn", "Role": "r",
                                        "VpcConfig": {}}]}, "")
            if argv[1] == "list-function-url-configs":
                return url_answer
            if argv[0] == "elbv2":
                return ({"LoadBalancers": []}, "")
            return ({}, "")
        return responder

    def test_a_call_the_endpoint_does_not_have_is_not_no_url(self, monkeypatch):
        """Moto has no ListFunctionUrlConfigs and answers with its 404 page.
        "not found" in that page read as "this function has no URL"."""
        data, _s, _d = _run_probe(monkeypatch, squawk.probes.aws_edge,
                                  self._edge((None, self.MOTO_404)))
        region = data["regional"]["us-east-1"]
        assert [u["auth"] for u in region["urls"]] == ["unknown"]
        assert any("URL auth for fn" in u for u in region["unreadable"])
        keys = [f["key"] for f in squawk.analysis.edge_findings(data)]
        assert "lambda-url-unreadable" in keys

    def test_aws_saying_the_function_is_gone_is_still_no_url(self, monkeypatch):
        data, _s, _d = _run_probe(monkeypatch, squawk.probes.aws_edge, self._edge(
            (None, "An error occurred (ResourceNotFoundException) when calling the "
                   "ListFunctionUrlConfigs operation: Function not found")))
        region = data["regional"]["us-east-1"]
        assert region["urls"] == [] and region["unreadable"] == []

    def test_an_alias_has_a_url_of_its_own(self, monkeypatch):
        """AWS lists the function's URL and one for each alias. Only the first
        was read, so an open one behind it was not reported."""
        fn = "arn:aws:lambda:us-east-1:000000000000:function:fn"
        data, _s, _d = _run_probe(monkeypatch, squawk.probes.aws_edge, self._edge(
            ({"FunctionUrlConfigs": [
                {"FunctionArn": fn, "AuthType": "AWS_IAM", "FunctionUrl": "https://a.example/"},
                {"FunctionArn": fn + ":PROD", "AuthType": "NONE",
                 "FunctionUrl": "https://b.example/"},
                {"FunctionArn": fn + ":OLD", "AuthType": "NONE",
                 "FunctionUrl": "https://c.example/"}]}, "")))
        found = squawk.analysis.edge_findings(data)
        assert [(f["key"], f["resource"]) for f in found] == [
            ("lambda-url-without-auth", "fn:PROD"), ("lambda-url-without-auth", "fn:OLD")]
        shown = squawk.analysis.edge_summary(data)
        assert shown["counts"]["urls"] == 3 and shown["counts"]["functions"] == 1
        rows = squawk.analysis._d_functions(open_url=True)(data)
        assert [r["name"] for r in rows] == ["fn:PROD", "fn:OLD"]

    def test_a_function_s_own_url_keeps_its_name(self, monkeypatch):
        """The name is in the finding's identity. A decision about it, and its
        deadline, stay with it."""
        data, _s, _d = _run_probe(monkeypatch, squawk.probes.aws_edge, self._edge(
            ({"FunctionUrlConfigs": [{
                "FunctionArn": "arn:aws:lambda:us-east-1:000000000000:function:fn",
                "AuthType": "NONE"}]}, "")))
        (found,) = squawk.analysis.edge_findings(data)
        assert found["resource"] == "fn"

    @staticmethod
    def _storage(status_answer):
        def responder(argv, _t):
            if argv[0] == "sts":
                return ({"Account": "000000000000", "Arn": "arn:x"}, "")
            if argv[1] == "list-buckets":
                return ({"Buckets": [{"Name": "b1"}]}, "")
            if argv[1] == "get-bucket-location":
                return ({"LocationConstraint": None}, "")
            if argv[1] == "get-bucket-policy-status":
                return status_answer
            if argv[1] == "get-bucket-encryption":
                return ({"ServerSideEncryptionConfiguration": {
                    "Rules": [{"ApplyServerSideEncryptionByDefault": {}}]}}, "")
            return (None, "An error occurred (NoSuchPublicAccessBlockConfiguration)")
        return responder

    def test_a_policy_status_with_no_verdict_is_unreadable_not_private(self, monkeypatch):
        """Moto answers GetBucketPolicyStatus with an empty PolicyStatus: it
        does not evaluate policies. A missing IsPublic read as False."""
        data, _s, _d = _run_probe(monkeypatch, squawk.probes.aws_storage,
                                  self._storage(({"PolicyStatus": {}}, "")))
        bucket = data["buckets"][0]
        assert bucket["public"] is None
        assert any("no IsPublic" in u for u in bucket["unreadable"])
        # The database reads get the responder's catch-all and are unreadable
        # too; the bucket is the subject here.
        keys = [f["key"] for f in squawk.analysis.storage_findings(data)
                if f["key"].startswith("bucket")]
        assert keys == ["bucket-unreadable"], keys

    @pytest.mark.parametrize("verdict", [True, False])
    def test_a_verdict_is_still_read_as_given(self, monkeypatch, verdict):
        data, _s, _d = _run_probe(monkeypatch, squawk.probes.aws_storage,
                                  self._storage(({"PolicyStatus": {"IsPublic": verdict}}, "")))
        bucket = data["buckets"][0]
        assert bucket["public"] is verdict
        assert not any("IsPublic" in u for u in bucket["unreadable"])

    def test_an_empty_ecs_cluster_is_in_the_evidence(self, monkeypatch):
        """Only a cluster's services were kept, so a cluster with none was
        read and left no trace: the count said 0 and the evidence could not
        show the read happened."""
        def responder(argv, _t):
            if argv[0] == "sts":
                return ({"Account": "000000000000", "Arn": "arn:x"}, "")
            if argv[0] == "eks":
                return ({"clusters": []}, "")
            if argv[1] == "list-clusters":
                return ({"clusterArns": ["arn:aws:ecs:us-east-1:0:cluster/lab-cluster"]}, "")
            if argv[1] == "list-services":
                return ({"serviceArns": []}, "")
            return ({}, "")
        data, _s, _d = _run_probe(monkeypatch, squawk.probes.aws_containers, responder)
        assert data["regional"]["us-east-1"]["ecs_clusters"] == ["lab-cluster"]
        cov = squawk.scanners.stage_coverage("cloudcontain", json.dumps(data))
        assert "1 cluster(s) and service(s) found" in cov.note


class TestEveryStageHasADeadline:
    """Read, partial and unread are three answers.

    The edge stage broke out of its inner loop on the clock and recorded the
    region as never read while keeping the functions it had already found — so
    one payload had the same region in regions_read and regions_unread at once.
    And the IAM stage had no deadline at all: every other cloud stage is
    bounded by cloud_inventory_budget, and that one asks three questions per
    user.
    """

    def _clock(self, monkeypatch, stop_after):
        """A clock that jumps past the budget after N calls.

        Patches `monotonic`, which is what a deadline in `probes.py` reads. It
        patched `time` until the two were separated: a wall-clock deadline
        counts a sleeping laptop against a scan that was not running, so a
        machine that slept mid-read woke and marked the rest of its regions
        unread. See TestAStageIsTimedOnTheClockItsBudgetUses.
        """
        state = {"n": 0, "now": 1000.0}

        def now():
            state["n"] += 1
            if state["n"] > stop_after:
                state["now"] = 1000.0 + _CloudProbeCtx.BUDGET + 60
            return state["now"]

        monkeypatch.setattr(squawk.probes.time, "monotonic", now)
        return state

    def _iam(self, users):
        def responder(argv, _t):
            if argv[0] == "sts":
                return ({"Account": "000000000000", "Arn": "arn:x"}, "")
            if argv[1] == "get-account-authorization-details":
                return ({"UserDetailList": [
                    {"UserName": name, "Arn": "arn:aws:iam::000000000000:user/%s" % name,
                     "GroupList": [], "UserPolicyList": [],
                     "AttachedManagedPolicies": []} for name in users],
                    "RoleDetailList": [], "GroupDetailList": [],
                    "Policies": []}, "")
            if argv[1] == "get-login-profile":
                return (None, "NoSuchEntity")
            if argv[1] == "list-mfa-devices":
                return ({"MFADevices": [{"SerialNumber": "s"}]}, "")
            if argv[1] == "list-access-keys":
                return ({"AccessKeyMetadata": []}, "")
            return ({}, "")
        return responder

    def test_the_iam_stage_stops_and_says_which_users_it_did_not_read(self,
                                                                      monkeypatch):
        names = ["u1", "u2", "u3", "u4", "u5"]
        # Let the identity call, the graph read and the first three users
        # through, then move the clock past the budget.
        self._clock(monkeypatch, stop_after=5)
        data, _s, _d = _run_probe(monkeypatch, squawk.probes.aws_iam_graph,
                                  self._iam(names))
        assert [u["name"] for u in data["users"]] == names, \
            "a user the clock cut off is recorded, never dropped"
        cut = [u for u in data["users"]
               if any("budget ran out" in w for w in u["unreadable"])]
        assert cut, "no user was recorded as cut off by the budget"
        assert data["users_unread"] == len(cut)
        assert all(u["mfa"] is None for u in cut), \
            "a user that was not read must not read as one with no MFA"

    def test_a_user_the_clock_cut_off_is_unknown_not_guarded(self, monkeypatch):
        self._clock(monkeypatch, stop_after=5)
        data, _s, _d = _run_probe(monkeypatch, squawk.probes.aws_iam_graph,
                                  self._iam(["u1", "u2", "u3", "u4", "u5"]))
        found = squawk.analysis.iam_findings(data)
        unknown = [f for f in found if f["key"] == "credential-unreadable"]
        assert unknown, "a user nobody read is unknown, not clean"

    def _edge_many(self, argv, _t):
        if argv[0] == "sts":
            return ({"Account": "000000000000", "Arn": "arn:x"}, "")
        if argv[1] == "list-functions":
            return ({"Functions": [{"FunctionName": "fn-%d" % i, "Role": "r",
                                    "VpcConfig": {}} for i in range(6)]}, "")
        if argv[1] == "list-function-url-configs":
            return (None, "ResourceNotFoundException")
        if argv[0] == "elbv2":
            return ({"LoadBalancers": []}, "")
        return ({}, "")

    def test_a_region_entered_and_not_finished_is_partial_not_unread(self,
                                                                     monkeypatch):
        """The region is in regions_partial and in NEITHER other list."""
        self._clock(monkeypatch, stop_after=4)
        data, _s, _d = _run_probe(monkeypatch, squawk.probes.aws_edge,
                                  self._edge_many)
        assert data["regions_partial"] == ["us-east-1"]
        assert "us-east-1" not in data["regions_read"]
        assert "us-east-1" not in data["regions_unread"]
        assert any("budget ran out" in w for w in
                   data["regional"]["us-east-1"]["unreadable"])

    def test_the_partial_region_keeps_its_rows_and_says_they_are_a_floor(self,
                                                                        monkeypatch):
        """Dropping the rows would turn a clock running out into resources
        that do not exist, which is the silent cap this refuses (I12)."""
        self._clock(monkeypatch, stop_after=4)
        data, _s, _d = _run_probe(monkeypatch, squawk.probes.aws_edge,
                                  self._edge_many)
        summary = squawk.analysis.edge_summary(data)
        assert summary["counts"]["functions"] == 6, \
            "the functions it did read are still real"
        assert summary["regions_partial"] == 1
        assert summary["regions_read"] == 0
        caveats = " ".join(squawk.analysis.partial_caveat(summary))
        assert "entered and not finished" in caveats
        assert "cloud_inventory_budget" in caveats

    def test_every_cloud_stage_asks_for_the_same_budget(self):
        """The knob says it bounds every cloud stage. This is what makes that
        sentence true rather than a claim."""
        import ast
        tree = ast.parse(open(squawk.probes.__file__, encoding="utf-8").read())
        stages = {name for name, spec in squawk.stages.STAGES.items()
                  if getattr(spec, "internal", None) is not None
                  and name.startswith("cloud-")}
        bounded = set()
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef):
                continue
            src = ast.dump(node)
            if "cloud_inventory_budget" in src:
                bounded.add(node.name)
        expected = {squawk.stages.STAGES[n].internal.__name__ for n in stages}
        assert expected <= bounded, sorted(expected - bounded)


class TestAFailedReadIsRecorded:
    """four call sites discarded the reason a read failed and reported
    zero. A denied read that renders as an empty list is the substitution I1
    exists to refuse."""

    def _edge(self, argv, _t):
        if argv[0] == "sts":
            return ({"Account": "000000000000", "Arn": "arn:x"}, "")
        if argv[1] == "list-functions":
            return (None, THROTTLE % "ListFunctions")
        if argv[0] == "elbv2":
            # One load balancer reads fine. That is the whole point: before
            # this fix, a single successful read carried the failed one
            # through as `ok`, because coverage only degrades a zero over an
            # empty denominator.
            return ({"LoadBalancers": [
                {"LoadBalancerName": "lb", "Scheme": "internal",
                 "Type": "application", "VpcId": "vpc-1",
                 "SecurityGroups": [], "DNSName": "d"}]}, "")
        return ({}, "")

    def test_a_throttled_lambda_read_is_named(self, monkeypatch):
        data, _status, _detail = _run_probe(monkeypatch, squawk.probes.aws_edge,
                                            self._edge)
        unreadable = data["regional"]["us-east-1"]["unreadable"]
        assert any("Lambda functions" in u for u in unreadable)
        assert any("ThrottlingException" in u for u in unreadable)
        # The reading holds the functions themselves now, not how many, so a
        # denied read is an empty list beside a recorded reason -- never a
        # count with nothing behind it.
        assert data["regional"]["us-east-1"]["functions"] == []

    def test_and_the_stage_is_not_ok(self, monkeypatch):
        """Recording it in the evidence is half the job. The ledger is the
        other half, and one readable load balancer used to carry the failure
        through."""
        _data, status, detail = _run_probe(monkeypatch, squawk.probes.aws_edge,
                                           self._edge)
        assert status == "gap"
        assert "could not be read" in detail
        assert "what was not is not zero" in detail.lower()

    def test_and_the_summary_carries_it(self, monkeypatch):
        data, _s, _d = _run_probe(monkeypatch, squawk.probes.aws_edge,
                                  self._edge)
        summary = squawk.analysis.edge_summary(data)
        assert summary["unreadable"], "the panel would print a clean negative"
        assert any("Lambda" in u for u in summary["unreadable"])

    def _data_services(self, failing):
        def responder(argv, _t):
            if argv[0] == "sts":
                return ({"Account": "000000000000", "Arn": "arn:x"}, "")
            if argv[0] == "sqs" and argv[1] == "list-queues":
                if failing == "sqs":
                    return (None, THROTTLE % "ListQueues")
                return ({"QueueUrls": []}, "")
            if argv[0] == "ecr" and argv[1] == "describe-repositories":
                if failing == "ecr":
                    return (None, THROTTLE % "DescribeRepositories")
                return ({"repositories": []}, "")
            if argv[0] == "sns" and argv[1] == "list-topics":
                return ({"Topics": []}, "")
            if argv[0] == "secretsmanager":
                return ({"SecretList": []}, "")
            return ({}, "")
        return responder

    def test_a_throttled_queue_read_is_named(self, monkeypatch):
        """Not an AccessDenied. The branch this replaces matched only on that
        word, so every other failure was zero queues and no record."""
        data, status, _d = _run_probe(monkeypatch,
                                      squawk.probes.aws_dataservices,
                                      self._data_services("sqs"))
        unreadable = data["regional"]["us-east-1"]["unreadable"]
        assert any("SQS queues" in u and "Throttling" in u for u in unreadable)
        assert status == "gap"

    def test_a_throttled_repository_read_is_named(self, monkeypatch):
        data, status, _d = _run_probe(monkeypatch,
                                      squawk.probes.aws_dataservices,
                                      self._data_services("ecr"))
        unreadable = data["regional"]["us-east-1"]["unreadable"]
        assert any("ECR repositories" in u and "Throttling" in u
                   for u in unreadable)
        assert status == "gap"

    def test_the_profile_list_failing_is_unknown_not_none(self, monkeypatch):
        """`aws configure list-profiles` exiting non-zero used to be zero
        profiles, so "you can reach 1 of N accounts" was printed over a
        question nobody had answered."""
        monkeypatch.setattr(squawk.probes, "run_cmd",
                            lambda *_a, **_k: (1, "", "could not load config"))
        reached, unreachable, error = squawk.probes._profile_accounts(5)
        assert reached == {} and unreachable == []
        assert "could not load config" in error

    def test_and_the_caveat_says_so(self):
        summary = squawk.analysis.org_summary({
            "account": "111111111111", "accounts": [], "organization": {},
            # The probe RAN and its first call failed. Without this flag the
            # payload reads as one where the probe was never enabled, which is
            # a different sentence.
            "profiles_probed": True,
            "profiles_reaching": {}, "profiles_unreachable": [],
            "profiles_error": "could not load config"})
        caveats = " ".join(squawk.analysis.org_caveats(summary))
        assert "profile list could not be read" in caveats
        assert "unknown — not none" in caveats


class TestASilentCapIsNotACap:
    """four slices took the first N and said nothing, which is the
    truncation I12 forbids."""

    def _many(self, kind, n):
        def responder(argv, _t):
            if argv[0] == "sts":
                return ({"Account": "000000000000", "Arn": "arn:x"}, "")
            if argv[0] == "sns" and argv[1] == "list-topics":
                return ({"Topics": []}, "")
            if argv[0] == "sqs" and argv[1] == "list-queues":
                return ({"QueueUrls": []}, "")
            if argv[0] == "secretsmanager":
                return ({"SecretList": [{"Name": "s%d" % i}
                                        for i in range(n if kind == "secrets"
                                                       else 0)]}, "")
            if argv[0] == "ecr" and argv[1] == "describe-repositories":
                return ({"repositories": [{"repositoryName": "r%d" % i}
                                          for i in range(n if kind == "repos"
                                                         else 0)]}, "")
            if argv[0] == "ecr":
                return ({}, "")
            return ({}, "")
        return responder

    def test_two_hundred_and_one_secrets_declares_a_floor(self, monkeypatch):
        data, _s, _d = _run_probe(monkeypatch,
                                  squawk.probes.aws_dataservices,
                                  self._many("secrets", 201))
        assert data["truncated"] is True
        cov = squawk.scanners.stage_coverage("clouddata", json.dumps(data))
        assert "FLOOR" in cov.note and "cloud_max_items" in cov.note

    def test_two_hundred_secrets_does_not(self, monkeypatch):
        data, _s, _d = _run_probe(monkeypatch,
                                  squawk.probes.aws_dataservices,
                                  self._many("secrets", 200))
        assert data["truncated"] is False

    def test_two_hundred_and_one_repositories_declares_a_floor(self,
                                                               monkeypatch):
        data, _s, _d = _run_probe(monkeypatch,
                                  squawk.probes.aws_dataservices,
                                  self._many("repos", 201))
        assert data["truncated"] is True

    def _containers(self, clusters, services):
        def responder(argv, _t):
            if argv[0] == "sts":
                return ({"Account": "000000000000", "Arn": "arn:x"}, "")
            if argv[0] == "eks":
                return ({"clusters": []}, "")
            if argv[1] == "list-clusters":
                return ({"clusterArns": ["arn:aws:ecs:us-east-1:0:cluster/c%d"
                                         % i for i in range(clusters)]}, "")
            if argv[1] == "list-services":
                return ({"serviceArns": ["arn:aws:ecs:us-east-1:0:service/c/s%d"
                                         % i for i in range(services)]}, "")
            if argv[1] == "describe-services":
                return ({"services": []}, "")
            return ({}, "")
        return responder

    def test_two_hundred_and_one_clusters_declares_a_floor(self, monkeypatch):
        data, _s, _d = _run_probe(monkeypatch, squawk.probes.aws_containers,
                                  self._containers(201, 0))
        assert data["truncated"] is True
        cov = squawk.scanners.stage_coverage("cloudcontain", json.dumps(data))
        assert "FLOOR" in cov.note and "cloud_max_items" in cov.note

    def test_two_hundred_and_one_services_declares_a_floor(self, monkeypatch):
        data, _s, _d = _run_probe(monkeypatch, squawk.probes.aws_containers,
                                  self._containers(1, 201))
        assert data["truncated"] is True

    def test_a_short_list_does_not(self, monkeypatch):
        data, _s, _d = _run_probe(monkeypatch, squawk.probes.aws_containers,
                                  self._containers(2, 3))
        assert data["truncated"] is False
        assert squawk.analysis.container_summary(data)["truncated"] is False

    def test_the_containers_panel_says_floor_when_it_is_one(self, monkeypatch,
                                                            tmp_path):
        data, _s, _d = _run_probe(monkeypatch, squawk.probes.aws_containers,
                                  self._containers(201, 0))
        run = tmp_path / "20260101T000000Z-aws"
        (run / "raw").mkdir(parents=True)
        (run / "raw" / "cloud-containers.json").write_text(json.dumps(data),
                                                           encoding="utf-8")
        patch_web(monkeypatch, "list_runs", lambda _r: [
            {"run_id": run.name, "service": "cloudinventory", "_dir": str(run),
             "ledger": [{"tool": "cloudcontain", "status": "ok", "detail": ""}]}])
        html = squawk.web.cloud_containers_panel(str(tmp_path))
        assert "these counts are a floor" in html
        assert "cloud_max_items" in html


class TestTheLastFourDiscardedReasons:
    """The plan's "done when": no `_aws_json` call discards its second return
    value. Four remained after the named sites, and one of them was the same
    defect — a repository whose policy could not be read rendered as one with
    no public policy."""

    def test_no_call_discards_the_reason_a_read_failed(self):
        """Asserted over the parsed source: a `_why` binding is the shape the
        plan greps for, and it is the shape that loses the answer."""
        import ast
        tree = ast.parse(open(squawk.probes.__file__, encoding="utf-8").read())
        discarded = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign):
                continue
            call = node.value
            if not (isinstance(call, ast.Call)
                    and isinstance(call.func, ast.Name)
                    and call.func.id in ("_aws_json", "_aws_json_env")):
                continue
            for target in node.targets:
                if not isinstance(target, ast.Tuple):
                    continue
                second = target.elts[1] if len(target.elts) > 1 else None
                if isinstance(second, ast.Name) and second.id.startswith("_"):
                    discarded.append((second.id, node.lineno))
        assert not discarded, "reasons thrown away at %s" % discarded

    def test_an_unreadable_repository_policy_is_unknown_not_private(self):
        data = {"regions_read": ["us-east-1"], "regions_enabled": ["us-east-1"],
                "regions_unread": [], "regional": {"us-east-1": {
                    "topics": [], "queues": [], "secrets": [],
                    "repositories": [{"name": "app", "scan_on_push": True,
                                      "mutable": False, "public": [],
                                      "policy_unreadable": THROTTLE
                                      % "GetRepositoryPolicy"}],
                    "unreadable": []}}}
        rows = {r["key"]: r for r in squawk.analysis.dataservice_findings(data)}
        row = rows["registry-policy-unreadable"]
        assert row["severity"] == "unknown"
        assert "unknown, not no" in row["why"]
        assert "registry-open-to-any-principal" not in rows

        caveats = " ".join(squawk.analysis.dataservice_caveats(
            squawk.analysis.dataservice_summary(data)))
        assert "unknown rather than no" in caveats

    def test_a_repository_with_genuinely_no_policy_is_not_unknown(self):
        """`RepositoryPolicyNotFound` is the API saying there is no policy.
        That is an answer, and treating it as a failure would put every
        ordinary repository in the unknown column."""
        data = {"regions_read": ["us-east-1"], "regions_enabled": ["us-east-1"],
                "regions_unread": [], "regional": {"us-east-1": {
                    "topics": [], "queues": [], "secrets": [],
                    "repositories": [{"name": "app", "scan_on_push": True,
                                      "mutable": False, "public": [],
                                      "policy_unreadable": ""}],
                    "unreadable": []}}}
        assert squawk.analysis.dataservice_findings(data) == []

    def test_an_unreadable_bucket_location_says_the_reads_were_a_guess(
            self, monkeypatch):
        def responder(argv, _t):
            if argv[0] == "sts":
                return ({"Account": "000000000000", "Arn": "arn:x"}, "")
            if argv[1] == "list-buckets":
                return ({"Buckets": [{"Name": "b1"}]}, "")
            if argv[1] == "get-bucket-location":
                return (None, THROTTLE % "GetBucketLocation")
            if argv[1] == "get-bucket-policy-status":
                return ({"PolicyStatus": {"IsPublic": False}}, "")
            if argv[1] == "get-bucket-encryption":
                return ({"ServerSideEncryptionConfiguration": {
                    "Rules": [{"ApplyServerSideEncryptionByDefault": {}}]}}, "")
            return (None, "An error occurred (NoSuchPublicAccessBlockConfiguration)")
        monkeypatch.setattr(squawk.probes, "tool_path", lambda _n: "/usr/bin/aws")
        monkeypatch.setattr(squawk.probes, "_aws_json", responder)
        monkeypatch.setattr(squawk.probes, "_enabled_regions",
                            lambda _t: (["us-east-1"], ""))
        out = squawk.probes.aws_storage(_CloudProbeCtx())
        data = json.loads(out[0] if isinstance(out, tuple) else out)
        bucket = data["buckets"][0]
        assert any("location" in u and "default region" in u
                   for u in bucket["unreadable"])
        assert bucket["region"] == "", "a region nobody read is not us-east-1"

    def test_security_hub_standards_count_is_not_invented(self, monkeypatch):
        calls = {"n": 0}

        def responder(argv, _t):
            calls["n"] += 1
            if argv[1] == "describe-hub":
                return ({"HubArn": "arn:hub"}, "")
            return (None, THROTTLE % "GetEnabledStandards")
        monkeypatch.setattr(squawk.probes, "_aws_json", responder)
        row = squawk.probes._securityhub("us-east-1", 5)
        assert row["state"] == "on", "the hub answered; only the count failed"
        assert "standards count unreadable" in row["detail"]
        assert "0 standard" not in row["detail"]

    def test_an_unreachable_profile_says_why(self, monkeypatch):
        monkeypatch.setattr(squawk.probes, "run_cmd",
                            lambda *_a, **_k: (0, "prod\n", ""))
        monkeypatch.setattr(squawk.probes, "_aws_json_env",
                            lambda *_a, **_k: (None, "Token has expired"))
        reached, unreachable, error = squawk.probes._profile_accounts(5)
        assert reached == {} and error == ""
        assert unreachable and "Token has expired" in unreachable[0]
        assert unreachable[0].startswith("prod")


class TestAnUnreadableConditionValueErrsWide:
    """The condition-value reader returns nothing for a shape the policy grammar does
    not allow — a dict or a list nested inside a condition value. That is right
    by I6: it must not raise. The review asked whether it should also leave an
    `unreadable` note on the role.

    It should not, and this is the reason. A condition narrows a `*`
    principal. A value nobody could read narrows nothing, so the reach stays at
    its widest and the role is reported as assumable by anyone. The failure
    direction is over-reporting, never hiding — which is the direction the
    charter asks for, and a note would add noise to a path that already fails
    safe. IAM validates a policy document when it is written, so the shape
    cannot arrive from an account read in the first place.

    What this test protects is the DIRECTION. If the value reader is ever made
    more permissive, or the narrowing logic changes so an empty value set reads
    as a narrow one, a role that anyone can assume starts reading as internal.
    """

    ACCT = "111111111111"

    def _reach(self, condition):
        doc = {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"AWS": "*"},
            "Action": "sts:AssumeRole", "Condition": condition}]}
        return squawk.probes.widest_reach(
            squawk.probes.who_can_assume(doc, self.ACCT))

    def test_a_well_formed_condition_narrows_the_star(self):
        assert self._reach(
            {"StringEquals": {"aws:PrincipalAccount": self.ACCT}}) == "internal"

    def test_a_nested_value_leaves_the_star_at_its_widest(self):
        assert self._reach(
            {"StringEquals": {"aws:PrincipalAccount": [{"bad": self.ACCT}]}}) \
            == "anyone"

    def test_it_reads_the_same_as_no_condition_at_all(self):
        """The claim in one line: an unreadable narrowing is no narrowing."""
        assert self._reach(
            {"StringEquals": {"aws:PrincipalAccount": [["nested"]]}}) \
            == self._reach({})

    def test_the_value_reader_still_takes_every_shape_iam_allows(self):
        """The guard on the guard. Erring wide must not come from reading
        nothing: a string, a number, a bool and a flat list all still read."""
        from squawk.probes import _condition_values as vals
        assert vals("acct") == ["acct"]
        assert vals(["a", "b"]) == ["a", "b"]
        assert vals(True) == ["true"]
        assert vals(7) == ["7"]


class TestTheRoleAwsOrganizationsCreatesIsNotACriticalFinding:
    """`OrganizationAccountAccessRole` exists in every account
    AWS Organizations creates, carries AdministratorAccess, and trusts the
    management account's root. With only `internal` and `external` as answers,
    every member account of every organization opened on a CRITICAL finding
    about the role AWS put there.

    The organization stage reads the management account in the same run, first,
    and the IAM stage never looked at it."""

    ACC = "000000000000"
    MGMT = "111111111111"
    SIBLING = "222222222222"
    STRANGER = "999999999999"
    ORG: ClassVar[dict] = {"id": "o-abc", "management": MGMT,
                           "accounts": [ACC, MGMT, SIBLING]}

    def _trust(self, who):
        return {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                               "Principal": {"AWS": who}}]}

    def _reach(self, who, org=None):
        rows = squawk.probes.who_can_assume(self._trust(who), self.ACC, org)
        return rows[0]["reach"] if rows else ""

    def test_the_management_account_is_the_organization_not_outside(self):
        assert self._reach("arn:aws:iam::%s:root" % self.MGMT,
                           self.ORG) == "organization"

    def test_it_says_which_account_it_is(self):
        rows = squawk.probes.who_can_assume(
            self._trust("arn:aws:iam::%s:root" % self.MGMT), self.ACC, self.ORG)
        assert "management account" in rows[0]["why"]
        assert self.MGMT not in rows[0]["why"], "the account id is masked"

    def test_a_sibling_account_is_the_organization_too(self):
        assert self._reach("arn:aws:iam::%s:root" % self.SIBLING,
                           self.ORG) == "organization"

    def test_an_account_outside_the_organization_is_still_external(self):
        """The fix must not clear a stranger."""
        assert self._reach("arn:aws:iam::%s:root" % self.STRANGER,
                           self.ORG) == "external"

    def test_without_the_organization_reading_it_stays_external(self):
        """I1 applied to the fix itself. 'This might be a member of an
        organization nobody read' is not something to assume either way, so
        the answer stays what this tool knew before."""
        assert self._reach("arn:aws:iam::%s:root" % self.MGMT,
                           None) == "external"

    def _admin_role(self, reach, why="this organization's management account"):
        return {"roles_already_admin": [
            {"name": "OrganizationAccountAccessRole", "reach": reach,
             "why": ["AdministratorAccess"],
             "trust": [{"kind": "aws", "who": "*", "reach": reach,
                        "why": why}]}],
            "roles_with_escalation": []}

    def test_the_organizations_own_role_is_not_critical(self):
        keys = {f["key"]: f for f in squawk.analysis.role_findings(
            self._admin_role("organization"))}
        assert "administrative-reachable-from-outside" not in keys
        row = keys["role-assumable-within-the-organization"]
        assert row["severity"] == "low"
        assert "not a grant to a third party" in row["why"]
        assert "management account" in row["why"]

    def test_a_real_outsider_is_still_critical(self):
        keys = {f["key"] for f in squawk.analysis.role_findings(
            self._admin_role("external", "a principal in account ****9999"))}
        assert "administrative-reachable-from-outside" in keys

    def test_the_organization_reading_reaches_the_iam_stage(self, monkeypatch):
        """The two stages are joined by the artifact the runner already
        carries between them, the way syft hands grype its SBOM."""
        ctx = _CloudProbeCtx()

        def org_responder(argv, _t):
            if argv[0] == "sts":
                return ({"Account": self.ACC, "Arn": "arn:x"}, "")
            if argv[1] == "describe-organization":
                return ({"Organization": {"Id": "o-abc", "FeatureSet": "ALL",
                                          "MasterAccountId": self.MGMT}}, "")
            if argv[1] == "list-accounts":
                return ({"Accounts": [
                    {"Id": self.ACC, "Name": "this", "Status": "ACTIVE"},
                    {"Id": self.MGMT, "Name": "mgmt", "Status": "ACTIVE"}]}, "")
            return ({}, "")

        _run_probe(monkeypatch, squawk.probes.aws_organization, org_responder,
                   ctx=ctx)
        org = squawk.probes.organization_read(ctx)
        assert org["management"] == self.MGMT
        assert self.ACC in org["accounts"]

    def test_a_stage_that_runs_alone_reads_none(self):
        assert squawk.probes.organization_read(_CloudProbeCtx()) is None
class TestTheProviderIsTheGuardAndAGuestRoleIsNot:
    """`_federated_reach` had two answers for a
    federated principal — narrowed by something, or open to anyone — and used
    the mere PRESENCE of a condition to choose between them.

    So an Okta-backed administrator role with no `SAML:aud` was `anyone` and
    filed CRITICAL, while a Cognito identity pool's GUEST role, which anyone
    holding the pool id can assume by design, was `federated` and produced
    nothing. The two errors point in opposite directions and have the same
    cause: a condition was counted, not read."""

    ACC = "000000000000"
    OTHER = "999999999999"

    def _trust(self, who, condition=None):
        st = {"Effect": "Allow", "Action": "sts:AssumeRoleWithSAML",
              "Principal": {"Federated": who}}
        if condition:
            st["Condition"] = condition
        return {"Statement": [st]}

    def _row(self, who, condition=None, account=None):
        rows = squawk.probes.who_can_assume(
            self._trust(who, condition),
            self.ACC if account is None else account)
        return rows[0] if rows else {}

    # ---- a SAML provider without SAML:aud ---------------------------

    def test_a_saml_provider_with_no_condition_is_not_anyone(self):
        row = self._row("arn:aws:iam::%s:saml-provider/Okta" % self.ACC)
        assert row["reach"] == "federated", \
            "an Okta-backed role reads as assumable by anyone"
        assert "provider decides who it signs for" in row["why"]
        assert "nothing here pins WHICH identity" in row["why"], \
            "the missing condition still has to be said"

    def test_a_saml_provider_with_the_audience_condition_is_narrowed(self):
        row = self._row("arn:aws:iam::%s:saml-provider/Okta" % self.ACC,
                        {"StringEquals": {"SAML:aud":
                                          "https://signin.aws.amazon.com/saml"}})
        assert row["reach"] == "federated"
        assert "narrowed by" in row["why"]

    def test_a_provider_in_another_account_is_external(self):
        """Whose provider it is still matters: somebody else's IdP decides who
        it signs for, and that somebody is not this account."""
        row = self._row("arn:aws:iam::%s:saml-provider/Theirs" % self.OTHER)
        assert row["reach"] == "external"
        assert "another account" in row["why"]

    def test_an_oidc_provider_this_account_created_is_the_same(self):
        row = self._row("arn:aws:iam::%s:oidc-provider/oidc.eks.x" % self.ACC)
        assert row["reach"] == "federated"

    def test_a_public_web_identity_with_no_condition_is_still_anyone(self):
        """The branch the `anyone` answer exists for: any Google account on
        earth matches this, and nothing pins the subject."""
        row = self._row("accounts.google.com")
        assert row["reach"] == "anyone"

    # ---- a Cognito guest role ---------------------------------------

    def _cognito(self, amr=None, aud="us-east-1:pool"):
        cond = {}
        if aud:
            cond["StringEquals"] = {squawk.probes.COGNITO_AUD: aud}
        if amr:
            cond["ForAnyValue:StringLike"] = {squawk.probes.COGNITO_AMR: amr}
        return self._row(squawk.probes.COGNITO_PROVIDER, cond or None)

    def test_an_unauthenticated_pool_role_is_assumable_by_anyone(self):
        row = self._cognito(amr="unauthenticated")
        assert row["reach"] == "anyone", \
            "a guest role read as narrowed because two conditions were present"
        assert "GUEST role" in row["why"]
        assert "knows the pool id" in row["why"]

    def test_an_authenticated_pool_role_is_federated(self):
        assert self._cognito(amr="authenticated")["reach"] == "federated"

    def test_a_pool_with_no_amr_says_what_decides_it(self):
        """Three states, not two: whether a guest of that pool can assume it
        is decided by the pool's own setting, which this does not read."""
        row = self._cognito()
        assert row["reach"] == "federated"
        assert "the pool's own setting, which is not read here" in row["why"]

    def test_a_cognito_principal_with_nothing_at_all_is_anyone(self):
        row = self._cognito(aud=None)
        assert row["reach"] == "anyone"

    # ---- second half: a mixed principal list ------------------------

    def _star(self, condition):
        return {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"},
                               "Condition": condition}]}

    def test_a_principal_list_mixing_accounts_admits_the_other_one(self):
        """The test was whether the set EQUALLED this account, and a mixed set
        does not — so it fell through to "internal, named principals"."""
        rows = squawk.probes.who_can_assume(self._star(
            {"ArnLike": {"aws:PrincipalArn": [
                "arn:aws:iam::%s:role/app" % self.ACC,
                "arn:aws:iam::%s:role/partner" % self.OTHER]}}), self.ACC)
        assert rows[0]["reach"] == "external"
        assert "alongside this one" in rows[0]["why"]
        assert self.OTHER not in rows[0]["why"], "the account id is masked"

    def test_a_list_wholly_inside_this_account_is_still_internal(self):
        rows = squawk.probes.who_can_assume(self._star(
            {"ArnLike": {"aws:PrincipalArn": [
                "arn:aws:iam::%s:role/a" % self.ACC,
                "arn:aws:iam::%s:role/b" % self.ACC]}}), self.ACC)
        assert rows[0]["reach"] == "internal"


class TestATopicGrantedToAnotherAccountProducedNothing:
    """`_public_policy_reasons` says it reports "why a RESOURCE
    policy admits somebody who is not this account" and only ever looked at
    statements whose principal is `*`.

    So a topic granted OUTRIGHT to another account produced nothing, under an
    empty state reading "No topic, queue or repository admits a principal
    outside this account." And a queue narrowed to somebody ELSE'S organization
    read as "principals in this organization", because the reader never knew
    which organization this account belongs to — while the organization stage
    read exactly that, first, in the same run."""

    ACC = "000000000000"
    OTHER = "999999999999"
    SIBLING = "111111111111"
    ORG: ClassVar[dict] = {"id": "o-ours", "management": SIBLING,
                           "accounts": [ACC, SIBLING]}

    def _policy(self, principal, condition=None):
        st = {"Effect": "Allow", "Action": "sns:Publish",
              "Principal": principal}
        if condition:
            st["Condition"] = condition
        return {"Version": "2012-10-17", "Statement": [st]}

    def _reasons(self, principal, condition=None, org=None):
        return squawk.probes._public_policy_reasons(
            self._policy(principal, condition), "sns policy", self.ACC, org)

    # ---- a named outsider -------------------------------------------------

    def test_a_topic_granted_outright_to_another_account_is_reported(self):
        out = self._reasons({"AWS": "arn:aws:iam::%s:root" % self.OTHER})
        assert out, "an explicit cross-account grant produced nothing"
        assert "which is not this one" in out[0]
        assert self.OTHER not in out[0], "the account id is masked"

    def test_it_lands_at_the_same_weight_the_analyzer_gives_it(self):
        out = self._reasons({"AWS": "arn:aws:iam::%s:root" % self.OTHER})
        assert squawk.probes.is_narrowed_public(out[0]), \
            "a named outsider should read as the medium branch, like the " \
            "analyzer's analyzer-external"

    def test_a_sibling_account_says_it_is_inside_the_organization(self):
        out = self._reasons({"AWS": "arn:aws:iam::%s:root" % self.SIBLING},
                            org=self.ORG)
        assert out and "inside this organization" in out[0]

    def test_this_account_named_outright_is_not_a_finding(self):
        assert self._reasons({"AWS": "arn:aws:iam::%s:root" % self.ACC}) == []

    def test_a_service_principal_is_not_an_outsider(self):
        assert self._reasons({"Service": "events.amazonaws.com"}) == []

    # ---- which organization ------------------------------------------------

    def _org_scoped(self, org_id, org=None):
        return self._reasons(
            {"AWS": "*"},
            {"StringEquals": {"aws:PrincipalOrgID": org_id}}, org)

    def test_somebody_elses_organization_is_outside_this_account(self):
        out = self._org_scoped("o-theirs", self.ORG)
        assert out, "a queue shared with another organization produced nothing"
        assert "DIFFERENT organization" in out[0]

    def test_this_organization_is_still_the_answer_to_who(self):
        assert self._org_scoped("o-ours", self.ORG) == []

    def test_without_the_organization_reading_the_verdict_does_not_move(self):
        """Inventing an answer in either direction is worse than saying so. The
        verdict stays what it was; the WORDS say what was not settled."""
        assert self._org_scoped("o-whatever", None) == []
        scope, why = squawk.probes._who_a_condition_names(
            {"StringEquals": {"aws:PrincipalOrgID": "o-whatever"}}, self.ACC)
        assert scope == "organization"
        assert "could not read which organization" in why

    def test_a_trust_policy_reads_the_same_organization(self, monkeypatch):
        """One reader, so the trust policy and the resource policy cannot
        disagree about whose organization a condition names."""
        doc = {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                              "Principal": {"AWS": "*"},
                              "Condition": {"StringEquals":
                                            {"aws:PrincipalOrgID": "o-theirs"}}}]}
        rows = squawk.probes.who_can_assume(doc, self.ACC, self.ORG)
        assert rows[0]["reach"] == "external"
        rows = squawk.probes.who_can_assume(
            dict(doc, Statement=[dict(doc["Statement"][0],
                                      Condition={"StringEquals": {
                                          "aws:PrincipalOrgID": "o-ours"}})]),
            self.ACC, self.ORG)
        assert rows[0]["reach"] == "organization"


class TestAllowEverythingExceptIamIsNotNoneGrantsAWildcardAction:
    """`_broad_reasons` reported a NotAction statement as broad
    only when the exclusions FAILED to cover the permission-granting actions —
    which is the escalation question, asked where the breadth question was.

    PowerUserAccess is written as allow everything except `iam:*`,
    `organizations:*` and `account:*`. That is far more than read, and "far more
    than read" is what the four-leg rule's own title asks about. AWS's own
    PowerUserAccess was caught by name; a customer's hand-written equivalent
    produced nothing — under a caveat reading "none grants a wildcard action.
    That is a real negative, not an absence of looking." """

    POWER: ClassVar[dict] = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Resource": "*",
                       "NotAction": ["iam:*", "organizations:*", "account:*"]}]}

    def test_power_user_written_out_by_hand_is_broad(self):
        out = squawk.probes._broad_reasons(self.POWER, "inline policy p")
        assert out, "a role that can do everything but IAM reads as limited"
        assert "allows every action except" in out[0]
        assert "on every resource" in out[0]

    def test_it_says_it_is_not_a_path_to_more(self):
        """Breadth and escalation are different sentences and the reader has to
        say which one it is answering."""
        out = squawk.probes._broad_reasons(self.POWER, "inline policy p")
        assert "far more than read" in out[0]
        assert "not a path to MORE permission" in out[0]

    def test_a_notaction_that_leaves_iam_in_is_still_reported(self):
        doc = {"Statement": [{"Effect": "Allow", "Resource": "*",
                              "NotAction": ["s3:*"]}]}
        out = squawk.probes._broad_reasons(doc, "inline policy p")
        assert out and "not a path to MORE permission" not in out[0]

    def test_a_notaction_on_one_resource_is_not_account_wide(self):
        doc = {"Statement": [{"Effect": "Allow",
                              "Resource": "arn:aws:s3:::one-bucket/*",
                              "NotAction": ["iam:*"]}]}
        assert squawk.probes._broad_reasons(doc, "inline policy p") == []

    def test_the_four_leg_rule_now_has_its_fourth_leg(self):
        """An internet-reachable instance carrying that role never fired
        `reachable-over-permitted`, because the leg it needed was the one the
        reader would not report."""
        broad = squawk.probes._broad_reasons(self.POWER, "inline policy p")
        assert broad, "no breadth means no fourth leg"

    def test_the_caveat_no_longer_says_wildcard_action(self):
        """The sentence was a claim about what was checked, and it named the
        only shape the reader was NOT checking."""
        text = " ".join(squawk.analysis.inventory_caveats({
            "totals": {"roles": 3, "broad_roles": 0, "unevaluated_roles": 0},
            "regions_unread": [], "regions_denied": [], "counts": {},
            "regions_read": ["us-east-1"], "regions_enabled": ["us-east-1"]}))
        assert "none carries more than read" in text
        assert "allow-everything-except written as NotAction" in text
        assert "none grants a wildcard action" not in text


class TestAnApiWithNoStageIsNotAFrontDoor:
    """`_rest_apis` and `_http_apis` read the API definition
    and its routes. Neither read STAGES.

    A REST API that was never deployed, or whose stage was deleted, has no
    endpoint that answers — and it was reported as "answers on its public
    endpoint and API Gateway authenticates none of N of its N route(s)" at
    HIGH. The recorder's fake CLI has stocked responses for `apigateway
    get-stages` and `apigatewayv2 get-stages` since it was written, and
    nothing called them."""

    def _data(self, stages, unreadable="", routes=2, open_n=2):
        api = {"id": "a1", "name": "webhook", "kind": "HTTP",
               "endpoint": "https://a1.execute-api.us-east-1.amazonaws.com",
               "private": False, "default_endpoint_open": True,
               "open_routes": ["POST /webhook"][:open_n] or [],
               "routes": routes, "unreadable": "",
               "stages": stages, "stages_unreadable": unreadable}
        return {"regions_enabled": ["us-east-1"], "regions_read": ["us-east-1"],
                "regions_partial": [], "regions_unread": [],
                "regional": {"us-east-1": {"apis": [api], "unreadable": []}}}

    def _keys(self, data):
        return {f["key"]: f for f in squawk.analysis.frontdoor_findings(data)}

    def test_an_api_with_no_stage_is_not_high(self):
        keys = self._keys(self._data([]))
        assert "api-open-to-the-internet" not in keys, \
            "an API nobody deployed reads as a front door"
        row = keys["api-not-deployed"]
        assert row["severity"] == "low"
        assert "NO deployed stage" in row["why"]
        assert "one click" in row["why"], \
            "it has to say the door is one deploy away"

    def test_a_deployed_api_is_still_high(self):
        keys = self._keys(self._data(["prod"]))
        assert keys["api-open-to-the-internet"]["severity"] == "high"
        assert "api-not-deployed" not in keys

    def test_stages_that_could_not_be_read_are_unknown(self):
        """I14. Not deployed and could-not-tell are different answers, and the
        second must not become the first."""
        keys = self._keys(self._data(None, "AccessDeniedException"))
        assert keys["api-stages-unreadable"]["severity"] == "unknown"
        assert "not open and not closed" in keys["api-stages-unreadable"]["why"]
        assert "api-open-to-the-internet" not in keys
        assert "api-not-deployed" not in keys

    def test_an_api_with_nothing_open_says_nothing_either_way(self):
        assert self._keys(self._data([], open_n=0)) == {}

    def test_the_reader_asks_for_stages(self, monkeypatch):
        """The call the recorder had a stocked answer for and nobody made."""
        asked = []

        def fake(argv, _t):
            asked.append(list(argv))
            if argv[0] == "apigatewayv2" and argv[1] == "get-apis":
                return ({"Items": [{"ApiId": "a1", "Name": "n",
                                    "ProtocolType": "HTTP",
                                    "ApiEndpoint": "https://x"}]}, "")
            if argv[1] == "get-routes":
                return ({"Items": [{"RouteKey": "POST /w",
                                    "AuthorizationType": "NONE"}]}, "")
            if argv[1] == "get-stages":
                return ({"Items": [{"StageName": "$default"}]}, "")
            return ({}, "")

        monkeypatch.setattr(squawk.probes, "_aws_json", fake)
        rows, _bad = squawk.probes._http_apis("us-east-1", 5,
                                              time.time() + 60)
        assert ["apigatewayv2", "get-stages", "--api-id", "a1",
                "--region", "us-east-1"] in asked
        assert rows[0]["stages"] == ["$default"]

    def test_both_response_shapes_are_read(self, monkeypatch):
        """v1 returns `item`, v2 returns `Items`. A reader that knows one
        shape reports the other as empty — which here reads as "not
        deployed", the exact wrong answer."""
        for payload, want in (({"item": [{"stageName": "prod"}]}, ["prod"]),
                              ({"Items": [{"StageName": "$default"}]},
                               ["$default"])):
            monkeypatch.setattr(squawk.probes, "_aws_json",
                                lambda _a, _t, p=payload: (p, ""))
            got, why = squawk.probes._api_stages(["apigateway", "get-stages"], 5)
            assert got == want and why == ""

    def test_a_failed_read_is_none_not_empty(self, monkeypatch):
        monkeypatch.setattr(squawk.probes, "_aws_json",
                            lambda _a, _t: (None, "AccessDenied"))
        got, why = squawk.probes._api_stages(["apigateway", "get-stages"], 5)
        assert got is None and why == "AccessDenied"


class TestWhatAnArgvRecorderCannotSee:
    """`TestEveryCloudCallIsARead` records every argv the ten
    stages build and asserts over all of it. That is a real control and it is
    not the same as read-only: a `credential_process` in the AWS CLI's config
    runs whatever command it names, in this shell, before any request is
    signed. The recorder sees one read; the machine runs a shell command.

    Not a defect in the recorder — the limit of what an argv recorder can
    promise. The honest answer is to say which profiles carry one."""

    def _config(self, tmp_path, monkeypatch, text, creds=""):
        cfg = tmp_path / "config"
        cfg.write_text(text, encoding="utf-8")
        monkeypatch.setenv("AWS_CONFIG_FILE", str(cfg))
        shared = tmp_path / "credentials"
        shared.write_text(creds, encoding="utf-8")
        monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(shared))

    def test_a_profile_that_runs_a_command_is_named(self, tmp_path,
                                                    monkeypatch):
        self._config(tmp_path, monkeypatch,
                     "[profile evil]\ncredential_process = /bin/sh -c true\n"
                     "\n[profile plain]\nregion = us-east-1\n")
        found, why = squawk.probes.profiles_running_a_command(
            ["evil", "plain", "never-configured"])
        assert found == ["evil"] and why == ""

    def test_the_credentials_file_spelling_counts_too(self, tmp_path,
                                                      monkeypatch):
        """`~/.aws/config` writes "[profile name]"; the credentials file writes
        "[name]". Both are the same profile to the CLI."""
        self._config(tmp_path, monkeypatch, "[profile a]\nregion = x\n",
                     creds="[b]\ncredential_process = /bin/echo hi\n")
        found, _why = squawk.probes.profiles_running_a_command(["a", "b"])
        assert found == ["b"]

    def test_the_command_itself_is_never_read(self, tmp_path, monkeypatch):
        """The value is a command line and may carry anything — a token, a
        path, an argument somebody should not have written there. The KEY is
        the fact; the value is not this tool's business."""
        self._config(tmp_path, monkeypatch,
                     "[profile evil]\n"
                     "credential_process = /bin/sh -c 'echo SECRETVALUE'\n")
        found, _why = squawk.probes.profiles_running_a_command(["evil"])
        assert found == ["evil"]
        assert "SECRETVALUE" not in json.dumps(found)

    def test_no_readable_config_is_unknown_not_none(self, tmp_path,
                                                    monkeypatch):
        monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "absent"))
        monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE",
                           str(tmp_path / "also-absent"))
        found, why = squawk.probes.profiles_running_a_command(["a"])
        assert found == [] and "unknown" in why

    def test_the_page_says_it(self):
        out = squawk.analysis._recorder_caveats(
            {"profiles_running_a_command": ["evil"], "profiles_config_error": ""})
        assert out and "credential_process" in out[0]
        assert "RUNS that command on this machine" in out[0]
        assert "the read-only guarantee is over the commands Squawk builds" \
            in out[0]

    def test_an_unreadable_config_is_said_too(self):
        out = squawk.analysis._recorder_caveats(
            {"profiles_running_a_command": [],
             "profiles_config_error": "no readable AWS CLI config"})
        assert out and "could not be checked" in out[0]

    def test_nothing_to_say_says_nothing(self):
        assert squawk.analysis._recorder_caveats(
            {"profiles_running_a_command": [], "profiles_config_error": ""}) == []

    def test_the_charter_names_the_limit(self):
        # Relative to THIS file, not to the working directory. CI runs pytest
        # from the repository root and a relative "CHARTER.md" is only found
        # when the suite happens to be run from inside the package.
        charter = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "docs", "CHARTER.md")
        row = [ln for ln in open(charter, encoding="utf-8")
               if ln.startswith("| **I3**")]
        assert row, "the I3 row moved"
        assert "credential_process" in row[0]
        assert "What that does not cover" in row[0], \
            "a control whose limit is unstated is a claim"
        assert "SSO and credential caches" in row[0]


class TestTheRolesTileSaysWhichRoles:
    """The headline tile read

        0   roles carrying more than read
            every policy on 3 role(s) read

    and the IAM section on the same page read "40 roles · 2 roles that can
    grant themselves more". Both true. The tile counts roles attached to
    exposed instances, a deliberately bounded lookup; the IAM section counts
    every role in the account. Only one of them said which population it was
    over, so the page read as though it contradicted itself."""

    @staticmethod
    def _summary(**totals):
        base = {"roles": 3, "broad_roles": 0, "unevaluated_roles": 0,
                "running": 2, "enis": 40, "public_instances": 0,
                "risky_open_groups": 0, "groups": 12, "world_open_groups": 1}
        base.update(totals)
        return {"totals": base, "regions_active": 1, "regions_read": 17,
                "regions_unread": [], "regions_denied": []}

    def _tile(self, **totals):
        facts = squawk.headline_facts(self._summary(**totals))
        row = [f for f in facts if f["key"] == "roles"]
        assert row, "the roles tile must exist"
        return row[0]

    def test_the_label_names_the_population(self):
        tile = self._tile()
        assert tile["label"] == "instance roles carrying more than read"

    def test_the_note_points_at_the_section_with_the_other_number(self):
        """A reader who sees 0 here and 10 below needs to be told, on the
        tile, that they are counts of different things."""
        tile = self._tile()
        assert "3 instance role(s) read" in tile["note"], tile["note"]
        assert "IAM section below" in tile["note"], tile["note"]

    def test_the_floor_form_names_the_population_too(self):
        """The unevaluated branch is the one a narrower identity hits, so it
        is the one most likely to be read by somebody who was refused."""
        tile = self._tile(unevaluated_roles=2)
        assert tile["label"] == "instance roles carrying more than read"
        assert "2 of 3 instance role(s)" in tile["note"], tile["note"]
        assert tile["value"].startswith("\u2265"), tile["value"]

    def test_the_domain_card_and_the_tile_agree(self):
        """The card beside it already said "roles on instances". The tile
        disagreeing with its own neighbour is what made this readable as a
        contradiction rather than as two facts."""
        assert squawk.INVENTORY_LABELS["roles"][0] == "roles on instances"
        assert "instance role" in self._tile()["label"]


class TestAJsonBooleanInAConditionDoesNotCrashTheReaders:
    """`Bool` conditions carry JSON `true`, and a numeric
    account id is what a policy editor that types numbers produces. Every
    reader iterated the value with `(value or [])`, so a boolean or a number
    raised TypeError -- and a policy with `aws:MultiFactorAuthPresent: true`
    took the whole IAM stage down with it, on the path that reads a real
    account. The normalizer must never raise (I6), and neither may the
    readers under it."""

    ME = "111111111111"
    ORG: ClassVar[dict] = {"id": "o-mine", "management": "333333333333",
           "accounts": ["111111111111", "333333333333"],
           "accounts_listed": True}

    def _doc(self, condition, principal="*"):
        return {"Statement": [{"Effect": "Allow", "Principal": principal,
                               "Action": "sns:Publish", "Resource": "*",
                               "Condition": condition}]}

    def test_a_boolean_is_read_as_its_word(self):
        got = squawk.probes._condition_map(
            {"Bool": {"aws:SecureTransport": True}})
        assert got == {"aws:securetransport": [("affirms", ["true"])]}
        assert squawk.probes._condition_values(False) == ["false"]
        assert squawk.probes._condition_values(3600) == ["3600"]
        assert squawk.probes._condition_values([True, 1, "x", [2], {"a": 1}]) \
            == ["true", "1", "x"]
        assert squawk.probes._condition_values(None) == []

    def test_a_numeric_account_id_is_still_this_account(self):
        doc = self._doc({"StringEquals": {"aws:PrincipalAccount": 111111111111}})
        rows = squawk.probes.who_can_assume(doc, self.ME, self.ORG)
        assert rows[0]["reach"] == "internal"
        assert squawk.probes._public_policy_reasons(doc, "p", self.ME,
                                                    self.ORG) == []
        squawk.probes.read_policy(doc, "p")

    def test_every_json_scalar_shape_is_survived_by_all_three_readers(self):
        for value in (True, False, 0, 3600, 1.5, None, [True, 1, "x"],
                      [[1]], {"a": 1}, [None]):
            doc = self._doc({"StringEquals": {"aws:PrincipalOrgID": value}})
            squawk.probes.who_can_assume(doc, self.ME, self.ORG)
            squawk.probes._public_policy_reasons(doc, "p", self.ME, self.ORG)
            squawk.probes.read_policy(doc, "p")
            squawk.probes._condition_keys(doc["Statement"][0]["Condition"])

    def test_the_iam_stage_survives_a_boolean_condition(self, monkeypatch):
        """The stage, not the reader: this is the path a live estate takes."""
        trust = {"Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": "arn:aws:iam::%s:root" % self.ME},
            "Action": "sts:AssumeRole",
            "Condition": {"Bool": {"aws:MultiFactorAuthPresent": True},
                          "NumericLessThan": {"aws:MultiFactorAuthAge": 3600}}}]}
        answers = {
            "get-caller-identity": {"Account": self.ME, "Arn": "arn:x"},
            "get-account-authorization-details": {
                "UserDetailList": [],
                "RoleDetailList": [{
                    "RoleName": "ops", "Arn": "arn:aws:iam::%s:role/ops" % self.ME,
                    "AssumeRolePolicyDocument": trust,
                    "RolePolicyList": [{"PolicyName": "all", "PolicyDocument": {
                        "Statement": [{"Effect": "Allow", "Action": "*",
                                       "Resource": "*"}]}}],
                    "AttachedManagedPolicies": []}],
                "GroupDetailList": [], "Policies": []},
            "get-account-summary": {"SummaryMap": {"AccountMFAEnabled": 1}},
        }

        def responder(argv, _t):
            return answers.get(argv[1], {}), ""

        data, status, detail = _run_probe(monkeypatch,
                                          squawk.probes.aws_iam_graph, responder)
        assert status == "ok", detail
        names = [r["name"] for r in data["roles_already_admin"]]
        assert "ops" in names
        role = next(r for r in data["roles_already_admin"] if r["name"] == "ops")
        assert role["reach"] == "internal"


class TestASetOperatorPrefixDoesNotHideTheNegation:
    """`ForAnyValue:StringNotEquals` and
    `ForAllValues:StringNotLike` are the negated operators with a set prefix,
    and `_operator_sense` looked at the whole word, so the prefix hid the
    `Not` and a denylist read as an allowlist. And a GitHub `sub` under a
    negated operator -- "every repository except these" -- read as a pin."""

    ME = "111111111111"
    ORG: ClassVar[dict] = {"id": "o-mine", "management": "333333333333",
           "accounts": ["111111111111"], "accounts_listed": True}

    def test_the_prefixes_are_stripped_before_the_sense_is_read(self):
        for op in ("ForAnyValue:StringNotEquals", "ForAllValues:StringNotLike",
                   "forallvalues:ArnNotEqualsIfExists", "StringNotEquals"):
            assert squawk.probes._operator_sense(op) == "negates", op
        for op in ("ForAnyValue:StringEquals", "ForAllValues:ArnLike",
                   "StringEqualsIfExists"):
            assert squawk.probes._operator_sense(op) == "affirms", op

    def test_a_prefixed_negation_is_the_finding_it_always_was(self):
        for op in ("StringNotEquals", "ForAnyValue:StringNotEquals",
                   "ForAllValues:StringNotLike"):
            doc = {"Statement": [{"Effect": "Allow", "Principal": "*",
                                  "Action": "sns:Publish", "Resource": "*",
                                  "Condition": {op: {"aws:PrincipalOrgID":
                                                     "o-mine"}}}]}
            reasons = squawk.probes._public_policy_reasons(doc, "p", self.ME,
                                                           self.ORG)
            assert len(reasons) == 1, op
            assert "except those the condition names" in reasons[0], op

    def _github(self, operator, sub):
        return {"Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": "arn:aws:iam::%s:oidc-provider/"
                                       "token.actions.githubusercontent.com"
                                       % self.ME},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {operator: {"token.actions.githubusercontent.com:sub":
                                     sub}}}]}

    def test_a_negated_github_sub_pins_nothing(self):
        row = squawk.probes.who_can_assume(
            self._github("StringNotLike", "repo:evil/*"), self.ME, self.ORG)[0]
        assert row["reach"] == "anyone"
        assert row["pin"] == "nothing"
        assert "NEGATED" in row["why"] and "denylist" in row["why"]

    def test_an_affirmed_github_sub_still_pins(self):
        row = squawk.probes.who_can_assume(
            self._github("StringLike", "repo:acme/app:*"), self.ME, self.ORG)[0]
        assert row["reach"] == "federated"
        assert row["pin"] == "github-repository"


class TestAnAccountTheOrganizationReadCouldNotPlace:
    """A member account's audit role can usually describe
    the organization and usually cannot list its accounts. With only
    sibling-or-stranger to choose from, every sibling read as a stranger on
    that ordinary path: an administrative role trusting one was a CRITICAL
    under a 7700 saying the exposure is live, a topic granted to one was
    HIGH, and the banner written for exactly this case never rendered
    because the refusal arrived in the slot for the organization read
    failing. Not settled is its own answer, at unknown."""

    ME = "000000000000"
    OTHER = "444444444444"
    MEMBER: ClassVar[dict] = {"id": "o-mine", "management": "333333333333", "accounts": [],
              "accounts_listed": False}

    def _trust(self):
        return {"Statement": [{"Effect": "Allow",
                               "Principal": {"AWS": "arn:aws:iam::%s:root"
                                                    % self.OTHER},
                               "Action": "sts:AssumeRole"}]}

    def _grant(self):
        return {"Statement": [{"Effect": "Allow",
                               "Principal": {"AWS": "arn:aws:iam::%s:root"
                                                    % self.OTHER},
                               "Action": "sqs:SendMessage", "Resource": "*"}]}

    def test_the_trust_reader_says_unsettled_not_external(self):
        row = squawk.probes.who_can_assume(self._trust(), self.ME, self.MEMBER)[0]
        assert row["reach"] == "unsettled"
        assert "could not be settled" in row["why"]
        assert self.OTHER not in row["why"], "the account id is masked"

    def test_a_list_that_was_read_and_is_empty_is_still_a_stranger(self):
        listed = dict(self.MEMBER, accounts_listed=True)
        row = squawk.probes.who_can_assume(self._trust(), self.ME, listed)[0]
        assert row["reach"] == "external"

    def test_an_older_handoff_without_the_flag_reads_an_empty_list_as_unread(self):
        older = {"id": "o-mine", "management": "333333333333", "accounts": []}
        row = squawk.probes.who_can_assume(self._trust(), self.ME, older)[0]
        assert row["reach"] == "unsettled"

    def test_a_sibling_on_the_list_is_still_the_organization(self):
        listed = dict(self.MEMBER, accounts=[self.OTHER], accounts_listed=True)
        row = squawk.probes.who_can_assume(self._trust(), self.ME, listed)[0]
        assert row["reach"] == "organization"

    def test_a_resource_grant_is_unsettled_too(self):
        reasons = squawk.probes._public_policy_reasons(
            self._grant(), "sqs policy", self.ME, self.MEMBER)
        assert len(reasons) == 1
        assert squawk.probes.is_unsettled_public(reasons[0])
        assert not squawk.probes.is_narrowed_public(reasons[0])
        conditioned = {"Statement": [{
            "Effect": "Allow", "Principal": "*", "Action": "sqs:SendMessage",
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:PrincipalAccount": self.OTHER}}}]}
        reasons = squawk.probes._public_policy_reasons(
            conditioned, "sqs policy", self.ME, self.MEMBER)
        assert len(reasons) == 1 and squawk.probes.is_unsettled_public(reasons[0])

    def test_unsettled_ranks_between_a_stranger_and_a_federation(self):
        assert squawk.probes.widest_reach(
            [{"reach": "federated"}, {"reach": "unsettled"}]) == "unsettled"
        assert squawk.probes.widest_reach(
            [{"reach": "external"}, {"reach": "unsettled"}]) == "external"
        assert "unsettled" not in squawk.analysis.OUTSIDE_REACH

    def _iam(self, admin=True):
        row = {"name": "ops", "arn": "arn:aws:iam::0:role/ops",
               "reach": "unsettled", "escalation": ["iam:PutRolePolicy"],
               "trust": [{"kind": "aws", "who": "arn:aws:iam::%s:root"
                                                % self.OTHER,
                          "reach": "unsettled",
                          "why": "an account that may be in this "
                                 "organization: the organization answered "
                                 "and its account list was refused, so this "
                                 "could not be settled"}]}
        if admin:
            return {"counts": {}, "users": [], "roles_with_escalation": [],
                    "roles_already_admin": [dict(row, why=["allows every "
                                                          "action"])]}
        return {"counts": {}, "users": [], "roles_already_admin": [],
                "roles_with_escalation": [row]}

    def test_an_administrative_role_trusting_it_is_unknown_not_critical(self):
        for admin in (True, False):
            found = squawk.analysis.role_findings(self._iam(admin))
            assert [f["key"] for f in found] == ["role-trust-unsettled"], admin
            assert found[0]["severity"] == "unknown"
            assert "could not be settled" in found[0]["why"]
            assert "not a critical, and not nothing" in found[0]["why"]
            assert "ListAccounts" in found[0]["fix"]

    def test_the_normalizer_carries_it_as_unknown(self):
        found = squawk.scanners.norm_cloudiam(json.dumps(self._iam()), "")
        assert len(found) == 1 and found[0].severity == "unknown"

    def _data_services(self, reason):
        return {"account": "0", "read_at": "2026-09-14T12:00:00Z",
                "api_calls": 3, "truncated": False, "limit": 200,
                "regions_enabled": ["us-east-1"], "regions_read": ["us-east-1"],
                "regions_unread": [],
                "regional": {"us-east-1": {
                    "topics": [{"name": "alerts", "kind": "sns",
                                "encrypted": True, "public": [reason]}],
                    "queues": [],
                    "secrets": [],
                    "repositories": [{"name": "app", "scan_on_push": True,
                                      "mutable": False, "public": [reason]}],
                    "unreadable": []}}}

    def test_a_grant_to_it_is_unknown_not_high(self):
        reason = squawk.probes._public_policy_reasons(
            self._grant(), "sns policy", self.ME, self.MEMBER)[0]
        keys = {f["key"]: f for f in squawk.analysis.dataservice_findings(
            self._data_services(reason))}
        assert "messaging-open-to-any-principal" not in keys
        assert "registry-readable-by-anyone" not in keys
        assert keys["messaging-reach-unsettled"]["severity"] == "unknown"
        assert keys["registry-reach-unsettled"]["severity"] == "unknown"
        assert "could not answer" in keys["messaging-reach-unsettled"]["why"]

    def test_a_grant_the_list_settled_is_still_high(self):
        reason = squawk.probes._public_policy_reasons(
            self._grant(), "sns policy", self.ME,
            dict(self.MEMBER, accounts_listed=True))[0]
        keys = {f["key"] for f in squawk.analysis.dataservice_findings(
            self._data_services(reason))}
        assert "messaging-open-to-any-principal" in keys
        assert "messaging-reach-unsettled" not in keys

    def _org_cli(self, argv, _t):
        if argv[0] == "sts":
            return {"Account": self.ME, "Arn": "arn:x"}, ""
        if argv[1] == "describe-organization":
            return {"Organization": {"Id": "o-mine", "FeatureSet": "ALL",
                                     "MasterAccountId": "333333333333"}}, ""
        if argv[1] == "list-accounts":
            return None, ("An error occurred (AccessDeniedException) when "
                          "calling the ListAccounts operation: not authorized")
        return {}, ""

    def test_the_stage_reports_the_refused_list_as_a_partial_read(self,
                                                                   monkeypatch):
        ctx = _CloudProbeCtx()
        data, status, detail = _run_probe(
            monkeypatch, squawk.probes.aws_organization, self._org_cli, ctx)
        assert status == "gap", "a refused read must move the ledger row (I1)"
        assert "account list" in detail and "AccessDenied" in detail
        assert data["org_error"] == "", "the organization itself answered"
        assert "AccessDenied" in data["accounts_error"]
        assert data["organization"]["id"] == "o-mine"
        handoff = json.loads(ctx.artifacts["organization"])
        assert handoff["accounts_listed"] is False
        assert handoff["standalone"] is False
        cov = squawk.scanners.stage_coverage("cloudorg", json.dumps(data))
        assert cov.examined == 1, "describe-organization answered"
        assert cov.unit == "reads that answered" and cov.errors == 1
        assert "account list was refused" in cov.note

    def test_the_iam_stage_reads_the_handoff_as_unsettled(self, monkeypatch):
        ctx = _CloudProbeCtx()
        _run_probe(monkeypatch, squawk.probes.aws_organization, self._org_cli,
                   ctx)
        org = squawk.probes.organization_read(ctx)
        row = squawk.probes.who_can_assume(self._trust(), self.ME, org)[0]
        assert row["reach"] == "unsettled"

    def test_the_caveat_says_why_every_such_row_is_unsettled(self):
        summary = squawk.analysis.org_summary({
            "account": self.ME, "standalone": False, "org_error": "",
            "accounts_error": "AccessDeniedException",
            "organization": {"id": "o-mine", "management_account": "3"},
            "accounts": [], "profiles_asked": [], "profiles_probed": False,
            "profiles_reaching": {}, "profiles_unreachable": [],
            "profiles_error": ""})
        assert summary["accounts_error"] == "AccessDeniedException"
        caveats = " ".join(squawk.analysis.org_caveats(summary))
        assert "reported as unsettled" in caveats

    def test_the_iam_panel_files_it_under_its_own_card(self, tmp_path,
                                                        monkeypatch):
        run = tmp_path / "20260101T000000Z-aws"
        (run / "raw").mkdir(parents=True)
        (run / "raw" / "cloud-iam.json").write_text(
            json.dumps(self._iam()), encoding="utf-8")
        patch_web(monkeypatch, "list_runs", lambda _r: [
            {"run_id": run.name, "service": "cloudinventory", "_dir": str(run),
             "ledger": [{"tool": "cloudiam", "status": "ok", "detail": "",
                         "coverage": {"examined": 1, "unit": "principals"}}]}])
        html = squawk.web.cloud_iam_panel(str(tmp_path))
        assert "Assumable from an account this run could not place" in html
        assert "Reachable from outside, and able to grant itself more" not in html
        assert "ops" in html


class TestAStandaloneAccountIsInNoOrganization:
    """A grant narrowed to `aws:PrincipalOrgID` on an account
    that is in no organization admits principals this account has no
    relation to, and the reader called it "inside the organization this
    account belongs to"."""

    ME = "111111111111"
    STANDALONE: ClassVar[dict] = {"id": "", "management": "", "accounts": [],
                  "accounts_listed": True, "standalone": True}

    def _doc(self):
        return {"Statement": [{"Effect": "Allow", "Principal": "*",
                               "Action": "sqs:SendMessage", "Resource": "*",
                               "Condition": {"StringEquals": {
                                   "aws:PrincipalOrgID": "o-somebody"}}}]}

    def test_a_grant_narrowed_to_some_organization_is_outside(self):
        reasons = squawk.probes._public_policy_reasons(
            self._doc(), "sqs policy", self.ME, self.STANDALONE)
        assert len(reasons) == 1
        assert "this account is in none" in reasons[0]
        row = squawk.probes.who_can_assume(self._doc(), self.ME,
                                           self.STANDALONE)[0]
        assert row["reach"] == "external"

    def test_with_no_organization_reading_at_all_it_is_still_organization(self):
        """The IAM stage running without the organization handoff falls back
        to what this tool knew before: an organization condition narrows."""
        row = squawk.probes.who_can_assume(self._doc(), self.ME, None)[0]
        assert row["reach"] == "organization"

    def test_the_caveat_says_so(self):
        summary = squawk.analysis.org_summary({
            "account": self.ME, "standalone": True, "org_error": "",
            "accounts_error": "", "organization": {}, "accounts": [],
            "profiles_asked": [], "profiles_probed": False,
            "profiles_reaching": {}, "profiles_unreachable": [],
            "profiles_error": ""})
        caveats = " ".join(squawk.analysis.org_caveats(summary))
        assert "reported as outside" in caveats


class TestAPolicyVariableNamesThisAccount:
    """`${aws:PrincipalAccount}` as an account-key value is
    the documented way to write "the same account as the resource", and the
    reader required twelve digits, so a same-account grant landed at medium
    as a narrowing that names nobody."""

    ME = "111111111111"
    ORG: ClassVar[dict] = {"id": "o-mine", "management": "333333333333",
           "accounts": ["111111111111"], "accounts_listed": True}

    def _doc(self, key, value):
        return {"Statement": [{"Effect": "Allow", "Principal": "*",
                               "Action": "sqs:SendMessage", "Resource": "*",
                               "Condition": {"StringEquals": {key: value}}}]}

    def test_the_account_variable_is_this_account(self):
        for key in ("aws:PrincipalAccount", "aws:SourceAccount"):
            doc = self._doc(key, "${aws:ResourceAccount}")
            assert squawk.probes._public_policy_reasons(doc, "p", self.ME,
                                                        self.ORG) == [], key
            assert squawk.probes.who_can_assume(doc, self.ME,
                                                self.ORG)[0]["reach"] == "internal"

    def test_the_organization_variable_is_the_organization(self):
        doc = self._doc("aws:PrincipalOrgID", "${aws:ResourceOrgID}")
        assert squawk.probes._public_policy_reasons(doc, "p", self.ME,
                                                    self.ORG) == []
        assert squawk.probes.who_can_assume(doc, self.ME,
                                            self.ORG)[0]["reach"] == "organization"

    def test_twelve_digits_are_still_read_as_an_account(self):
        doc = self._doc("aws:PrincipalAccount", "222222222222")
        assert squawk.probes._public_policy_reasons(doc, "p", self.ME, self.ORG)


class TestAConditionThatPassesWithoutItsKey:
    """`...IfExists` and `ForAllValues:` are true for a request that does not
    carry the key. AWS leaves the organization keys out for an account in no
    organization, and the source keys out of every direct call, so a `*` behind
    one of them is open to anyone. It read as limited to this organization."""

    ME = "111111111111"
    OPEN = ("aws:PrincipalOrgID", "o-mine"), ("aws:SourceAccount", ME), \
        ("aws:SourceArn", "arn:aws:s3:::my-bucket")
    LOOSE = "StringEqualsIfExists", "ForAllValues:StringEquals", "forallvalues:StringLikeIfExists"

    def read(self, condition):
        """(the reach of a role that trusts `*` with it, a queue's reasons)."""
        doc = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"},
                              "Action": "sts:AssumeRole", "Condition": condition}]}
        (row,) = squawk.probes.who_can_assume(doc, self.ME)
        return row["reach"], squawk.probes._public_policy_reasons(doc, "queue policy", self.ME)

    @pytest.mark.parametrize("key, value", OPEN)
    @pytest.mark.parametrize("operator", LOOSE)
    def test_it_lets_anyone_in(self, operator, key, value):
        reach, (why,) = self.read({operator: {key: value}})
        assert reach == "anyone"
        assert why.startswith("queue policy allows ANY principal") and key.lower() in why
        doc = {"Statement": {"Effect": "Allow", "Principal": "*",
                             "Condition": {operator: {key: value}}}}
        (row,) = squawk.probes.who_can_assume(doc, self.ME)
        assert row["why"] == ("ANY AWS principal — the condition on %s also passes for a "
                              "request that does not carry it" % key.lower())
        assert not squawk.probes.is_narrowed_public(why), "high, not medium"

    @pytest.mark.parametrize("key, value", OPEN)
    @pytest.mark.parametrize("no", ["false", False])
    def test_requiring_the_key_closes_it(self, key, value, no):
        condition = {"ForAllValues:StringEquals": {key: value}, "Null": {key: no}}
        assert self.read(condition)[1] == []

    def test_requiring_it_to_be_missing_does_not(self):
        condition = {"ForAllValues:StringEquals": {"aws:PrincipalOrgID": "o-mine"},
                     "Null": {"aws:PrincipalOrgID": "true"}}
        assert self.read(condition)[0] == "anyone"

    def test_a_second_condition_that_names_who_still_counts(self):
        condition = {"StringEqualsIfExists": {"aws:PrincipalOrgID": "o-mine"},
                     "StringEquals": {"aws:PrincipalAccount": self.ME}}
        assert self.read(condition) == ("internal", [])

    def test_a_key_that_is_on_every_request_is_no_way_round(self):
        """AWS sends aws:PrincipalAccount always, and aws:PrincipalArn on every
        signed request. Only a signed request can assume a role; a queue can be
        open to an unsigned one."""
        assert self.read({"StringEqualsIfExists": {"aws:PrincipalAccount": self.ME}}) == \
            ("internal", [])
        reach, reasons = self.read({"ArnLikeIfExists": {
            "aws:PrincipalArn": "arn:aws:iam::%s:role/app" % self.ME}})
        assert reach == "internal" and "aws:principalarn" in reasons[0]


class TestASourceArnThatNamesNobody:
    """`arn:aws:s3:::*` is every bucket there is, and read as one named resource."""

    ME = "111111111111"

    @pytest.mark.parametrize("arn, named", [
        ("arn:aws:s3:::my-bucket", True),
        ("arn:aws:s3:*:*:my-bucket", True),
        ("arn:aws:sns:us-east-1:111111111111:*", True),
        ("arn:aws:events:*:${aws:PrincipalAccount}:rule/*", True),
        ("arn:aws:route53:::healthcheck/abc", True),
        ("arn:aws:s3:::*", False),
        ("arn:aws:s3:::my-*", False),
        ("arn:aws:route53:::*", False),
        ("arn:aws:sns:*:*:*", False),
        ("arn:aws:sns:*:*:my-topic", False),
        ("arn:aws:*", False),
        ("*", False),
    ])
    def test_which_do(self, arn, named):
        doc = {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sqs:SendMessage",
                              "Condition": {"ArnLike": {"aws:SourceArn": arn}}}]}
        reasons = squawk.probes._public_policy_reasons(doc, "queue policy", self.ME)
        assert reasons == ([] if named else [
            "queue policy allows any principal, narrowed only by aws:sourcearn, "
            "which does not name who"])

    def test_nor_does_a_pattern_of_organizations(self):
        doc = {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sqs:SendMessage",
                              "Condition": {"StringLike": {"aws:PrincipalOrgID": "o-*"}}}]}
        (why,) = squawk.probes._public_policy_reasons(doc, "queue policy", self.ME)
        assert "any organization" in why


class TestATrailThatIsStoppedIsNotOn:
    """`describe-trails` lists a trail that somebody stopped, and nothing in the
    list says so. It read as "on" in an account that recorded nothing."""

    DENIED = (None, "An error occurred (AccessDeniedException)")

    ALL = ({"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True}]}, "")

    def read(self, monkeypatch, trails, answers, selectors=None):
        asked = []

        def responder(argv, _t):
            if argv[1] == "describe-trails":
                return {"trailList": trails}, ""
            if argv[1] == "get-event-selectors":
                assert argv[4:] == ["--region", "eu-west-1"]
                return (selectors or {}).get(argv[argv.index("--trail-name") + 1], self.ALL)
            asked.append(argv)
            return answers[argv[argv.index("--name") + 1]]
        monkeypatch.setattr(squawk.probes, "_aws_json", responder)
        return squawk.probes._cloudtrail(5), asked

    def trail(self, name, multi=True, checked=True):
        return {"Name": name, "TrailARN": "arn:" + name, "HomeRegion": "eu-west-1",
                "IsMultiRegionTrail": multi, "LogFileValidationEnabled": checked}

    ON, STOPPED = ({"IsLogging": True}, ""), ({"IsLogging": False}, "")

    @pytest.mark.parametrize("answers, state, words", [
        ([ON], "on", "1 multi-region trail(s) recording, 1 with log file validation"),
        ([STOPPED], "off", "1 trail(s), all stopped"),
        ([STOPPED, STOPPED], "off", "2 trail(s), all stopped"),
        ([STOPPED, ON], "on", "1 multi-region trail(s) recording, 1 with log file validation, "
                              "1 not"),
        ([DENIED], "unknown", "AccessDeniedException"),
        ([({}, "")], "unknown", "the answer did not say"),
        ([STOPPED, DENIED], "unknown", "could not be read"),
        ([DENIED, ON], "on", "1 not"),
    ])
    def test_the_state_is_what_each_trail_answers(self, monkeypatch, answers, state, words):
        trails = [self.trail("t%d" % i) for i in range(len(answers))]
        got, asked = self.read(monkeypatch, trails,
                               {"arn:t%d" % i: a for i, a in enumerate(answers)})
        assert got["state"] == state and words in got["detail"], got
        assert asked[0] == ["cloudtrail", "get-trail-status", "--name", "arn:t0",
                            "--region", "eu-west-1"]

    def test_a_trail_of_one_region_is_partial_while_it_records(self, monkeypatch):
        one, many = self.trail("one", multi=False), self.trail("many")
        got, _ = self.read(monkeypatch, [one], {"arn:one": self.ON})
        assert got == {"state": "partial", "detail": "1 trail(s) recording, none multi-region"}
        got, _ = self.read(monkeypatch, [one, many],
                           {"arn:one": self.ON, "arn:many": self.STOPPED})
        assert got["state"] == "partial" and "1 multi-region stopped" in got["detail"]
        got, _ = self.read(monkeypatch, [one, many],
                           {"arn:one": self.ON, "arn:many": self.DENIED})
        assert got["state"] == "unknown"

    @staticmethod
    def advanced(category, **equals):
        return {"FieldSelectors": [{"Field": "eventCategory", "Equals": [category]},
                                   *({"Field": k, "Equals": v} for k, v in equals.items())]}

    @staticmethod
    def basic(management, kind="All"):
        """AWS's default for management events is that they are recorded."""
        said = {} if management is None else {"IncludeManagementEvents": management}
        return {**said, "ReadWriteType": kind}

    @pytest.mark.parametrize("basic, advanced, state, words", [
        ([(True, "All")], [], "on", "1 multi-region trail(s) recording"),
        ([(True, "WriteOnly")], [], "on", "writes only"),
        ([(True, "ReadOnly")], [], "partial", "reads only"),
        ([(False, "All")], [], "off", "data events alone"),
        ([(True, "ReadOnly"), (True, "WriteOnly")], [], "on", "recording"),
        ([(False, "All"), (True, "All")], [], "on", "recording"),
        ([(None, "All")], [], "on", "recording"),
        ([], [("Management", {})], "on", "recording"),
        ([], [("Management", {"readOnly": ["true"]})], "partial", "reads only"),
        ([], [("Management", {"readOnly": ["false"]})], "on", "writes only"),
        ([], [("Data", {"resources.type": ["AWS::S3::Object"]})], "off", "data events alone"),
        ([], [("NetworkActivity", {})], "off", "data events alone"),
        ([], [], "off", "data events alone"),
    ])
    def test_what_it_records_decides(self, monkeypatch, basic, advanced, state, words):
        """A trail that records S3 reads and no call that manages the account is not a
        record of who changed what, and it read as "on"."""
        said = {"AdvancedEventSelectors": [self.advanced(c, **f) for c, f in advanced]} \
            if advanced else {"EventSelectors": [self.basic(*b) for b in basic]}
        got, _ = self.read(monkeypatch, [self.trail("t")], {"arn:t": self.ON},
                           {"arn:t": (said, "")})
        assert got["state"] == state and words in got["detail"], got
        assert ("only" in got["detail"]) is ("only" in words), got

    def test_one_trail_that_records_the_writes_is_enough(self, monkeypatch):
        trails = [self.trail("a"), self.trail("b")]
        both = {"arn:a": self.ON, "arn:b": self.ON}
        data = ({"EventSelectors": [self.basic(False)]}, "")
        got, _ = self.read(monkeypatch, trails, both, {"arn:a": data})
        assert got["state"] == "on"
        got, _ = self.read(monkeypatch, trails, both, {"arn:a": self.DENIED})
        assert got["state"] == "on"
        got, _ = self.read(monkeypatch, trails, both, {"arn:a": data, "arn:b": self.DENIED})
        assert got["state"] == "unknown" and "AccessDeniedException" in got["detail"]

    @pytest.mark.parametrize("answer", [DENIED, ({}, "")])
    def test_what_it_records_not_read_is_unknown(self, monkeypatch, answer):
        got, _ = self.read(monkeypatch, [self.trail("t")], {"arn:t": self.ON},
                           {"arn:t": answer})
        assert got["state"] == "unknown" and "what they record could not be read" in got["detail"]

    def test_a_trail_of_one_region_with_data_events_alone_is_off(self, monkeypatch):
        data = ({"EventSelectors": [self.basic(False)]}, "")
        got, _ = self.read(monkeypatch, [self.trail("t", multi=False)], {"arn:t": self.ON},
                           {"arn:t": data})
        assert got["state"] == "off" and "data events alone" in got["detail"]
        trails = [self.trail("t", multi=False), self.trail("u", multi=False)]
        got, _ = self.read(monkeypatch, trails, {"arn:t": self.ON, "arn:u": self.ON},
                           {"arn:t": data, "arn:u": self.DENIED})
        assert got["state"] == "partial", "what the other records is not known"

    def test_no_trail_is_still_off_and_asks_nothing(self, monkeypatch):
        got, asked = self.read(monkeypatch, [], {})
        assert got["state"] == "off" and asked == []
