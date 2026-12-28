"""An older run's findings, read under the names they have today."""

import hashlib
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk

from support import _write_run

API = "http://app.example"
A, B, C = "GET /orders", "GET /users", "GET /items"


def old_api(*ops, code="ST105", title="Undocumented Content-Type"):
    """An API finding as every version up to 0.18.0 recorded it."""
    ops = sorted(ops)
    return {"scanner": "schemathesis", "severity": "medium", "title": title, "path": "",
            "identity": "%s:%s" % (code, hashlib.sha256(
                "\n".join(ops).encode("utf-8")).hexdigest()[:12]),
            "detail": {"description": "%s: on %d operation(s)" % (title, len(ops)),
                       "evidence": ", ".join(ops), "reference": "https://ref.example",
                       "rule": code, "operations": ops}}


def new_api(*ops, code="ST105", title="Undocumented Content-Type"):
    """The same, through today's normalizer."""
    raw = {"operations": {"tested": 9}, "failures": [
        {"code": code, "title": title, "severity": "medium", "operations": list(ops)}]}
    return [f._asdict() for f in squawk.norm_schemathesis(json.dumps(raw), "")]


def run(root, rid, findings, schema=None, service="apiprobe", scope="url", target=API,
        tool="schemathesis"):
    """A run on disk whose manifest says `schema`, or says none as the oldest do."""
    _write_run(str(root), rid, findings, service=service, scope=scope, target=target)
    path = os.path.join(str(root), rid, "manifest.json")
    with open(path, encoding="utf-8") as fh:
        man = json.load(fh)
    man["ledger"][0]["tool"] = tool
    if schema is not None:
        man["schema_version"] = schema
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(man, fh)
    return next(m for m in squawk.list_runs(str(root)) if m["run_id"] == rid)


D1, D2, D3 = "20260101T000000Z", "20260201T000000Z", "20260301T000000Z"


class TestAnOlderApiRun:
    """Up to 0.18.0 a failing API check was one finding, named after a hash of every
    operation it failed on. One more failing operation closed it and opened another: a
    new first-seen date, a new deadline, and no decision."""

    def test_it_reads_as_todays_normalizer_would_have_written_it(self, tmp_path):
        """The oracle: the same report, through the normalizer in use now."""
        old = run(tmp_path, D1, [old_api(A, B)])
        got = squawk.load_findings(old["_dir"])
        want = new_api(A, B)
        for f in want:
            f["detail"]["reference"] = "https://ref.example"
        assert got == want
        assert squawk.load_identities(old["_dir"]) == {
            "schemathesis": ["ST105:GET /orders", "ST105:GET /users"]}

    @pytest.mark.parametrize("schema", [None, 1])
    def test_one_more_failing_operation_is_the_only_new_one(self, schema, tmp_path):
        old = run(tmp_path, D1, [old_api(A, B)], schema)
        new = run(tmp_path, D2, new_api(A, B, C), squawk.SCHEMA_VERSION)
        diff = squawk.diff_runs(old, new)["schemathesis"]
        assert (diff["added"], diff["removed"], diff["unchanged"]) == (
            ["ST105:GET /items"], [], 2)

    def test_two_older_runs_agree_as_well(self, tmp_path):
        old = run(tmp_path, D1, [old_api(A, B)])
        new = run(tmp_path, D2, [old_api(A, B, C)])
        assert squawk.diff_runs(old, new)["schemathesis"]["removed"] == []

    def test_the_first_seen_date_is_kept(self, tmp_path):
        run(tmp_path, D1, [old_api(A, B)])
        new = run(tmp_path, D2, new_api(B, C), squawk.SCHEMA_VERSION)
        seen = {i: (h["status"], h["first_seen"]) for (_t, i), h in
                squawk.remediation_timeline(str(tmp_path), new).items()}
        # The newer run recorded no request sent again, so its silence closes nothing.
        assert seen == {"ST105:GET /orders": ("open", D1),
                        "ST105:GET /users": ("open", D1),
                        "ST105:GET /items": ("open", D2)}
        first = squawk.report.first_seen_index(squawk.list_runs(str(tmp_path)))
        assert first[(API, "ST105:GET /users")] == D1

    def test_a_report_names_the_operation_with_its_method(self):
        """GET and DELETE on one path are two findings with one title."""
        where = [squawk.report._where(f, str) for f in new_api("GET /me", "DELETE /me")]
        assert where == ["DELETE /me", "GET /me"]

    def test_the_run_on_disk_is_not_touched(self, tmp_path):
        old = run(tmp_path, D1, [old_api(A, B)])
        before = squawk.hash_run_files(old["_dir"])
        squawk.load_findings(old["_dir"])
        squawk.history_entries(str(tmp_path), old)
        assert squawk.hash_run_files(old["_dir"]) == before

    def test_a_run_of_today_is_read_as_it_stands(self, tmp_path):
        """An `operations` list in a run of today is not a reason to split it."""
        new = run(tmp_path, D1, [old_api(A, B)], squawk.SCHEMA_VERSION)
        assert len(squawk.load_findings(new["_dir"])) == 1
        assert squawk.load_identities(new["_dir"]) == {
            "schemathesis": [old_api(A, B)["identity"]]}

    def test_a_run_with_no_manifest_is_read_as_it_stands(self, tmp_path):
        old = run(tmp_path, D1, [old_api(A, B)])
        os.remove(os.path.join(old["_dir"], "manifest.json"))
        assert len(squawk.load_findings(old["_dir"])) == 1

    def test_a_name_its_findings_do_not_explain_is_kept(self, tmp_path):
        """identities.json without its finding: the name stays, and is not lost."""
        old = run(tmp_path, D1, [old_api(A)])
        with open(os.path.join(old["_dir"], "identities.json"), "w", encoding="utf-8") as fh:
            json.dump({"schemathesis": [old_api(A)["identity"], "ST900:stray"]}, fh)
        assert squawk.load_identities(old["_dir"]) == {
            "schemathesis": ["ST105:GET /orders", "ST900:stray"]}

    def test_another_scanner_in_an_old_run_is_not_renamed(self, tmp_path):
        other = {"scanner": "zap", "identity": "10038:/x:", "severity": "low",
                 "title": "t", "path": "/x", "detail": {"operations": [A, B]}}
        old = run(tmp_path, D1, [other, old_api(A)])
        assert squawk.load_findings(old["_dir"])[0] == other
        assert squawk.load_identities(old["_dir"])["zap"] == ["10038:/x:"]


class TestTheHistoryAnOlderRunWrote:
    """A run seals the timeline of its target. An older one holds the old names."""

    def _with_history(self, root, man, extra=()):
        old = squawk.evidence.history_document(man["run_id"], {
            ("schemathesis", f["identity"]): {
                "first_seen": seen, "last_seen": seen, "runs": 1, "status": "resolved",
                "resolved_on": D2, "regressed_on": None, "regressions": 0}
            for f, seen in extra})
        old["schema_version"] = 1
        with open(os.path.join(man["_dir"], "history.json"), "w", encoding="utf-8") as fh:
            json.dump(old, fh)

    def test_its_dates_are_worked_out_again(self, tmp_path):
        run(tmp_path, D1, [old_api(A, B)])
        man = run(tmp_path, D2, [old_api(A, B, C)])
        self._with_history(tmp_path, man, [(old_api(A, B), D1)])
        entries, persisted = squawk.history_entries(str(tmp_path), man)
        assert {i: (h["status"], h["first_seen"]) for (_t, i), h in entries.items()} == {
            "ST105:GET /orders": ("open", D1), "ST105:GET /users": ("open", D1),
            "ST105:GET /items": ("open", D2)}
        assert not persisted, "the page says it was worked out now"

    def test_an_entry_whose_run_is_gone_stays_as_recorded(self, tmp_path):
        man = run(tmp_path, D2, [old_api(B)])
        gone = old_api(A, C)
        self._with_history(tmp_path, man, [(gone, D1)])
        entries, _persisted = squawk.history_entries(str(tmp_path), man)
        assert entries[("schemathesis", gone["identity"])]["first_seen"] == D1
        assert entries[("schemathesis", "ST105:GET /users")]["status"] == "open"

    def test_other_scanners_in_it_are_read_as_recorded(self, tmp_path):
        """Its runs may be gone, and then the record knows a date nothing else does."""
        zap = {"scanner": "zap", "identity": "10038:/x:", "severity": "low", "title": "t",
               "path": "/x", "detail": {}}
        man = run(tmp_path, D2, [old_api(B), zap])
        ledger = os.path.join(man["_dir"], "manifest.json")
        with open(ledger, encoding="utf-8") as fh:
            doc = json.load(fh)
        doc["ledger"].append(dict(doc["ledger"][0], tool="zap"))
        with open(ledger, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        [man] = squawk.list_runs(str(tmp_path))
        assert ("zap", "10038:/x:") in squawk.remediation_timeline(str(tmp_path), man)
        doc = {"schema_version": 1, "entries": [
            {"scanner": "zap", "identity": "10038:/x:", "status": "open", "last_seen": D2,
             "first_seen": "20250101T000000Z"},
            {"scanner": "schemathesis", "identity": old_api(B)["identity"],
             "status": "open", "last_seen": D2, "first_seen": D2}]}
        with open(os.path.join(man["_dir"], "history.json"), "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        entries, _persisted = squawk.history_entries(str(tmp_path), man)
        assert entries[("zap", "10038:/x:")]["first_seen"] == "20250101T000000Z"
        assert set(entries) == {("zap", "10038:/x:"), ("schemathesis", "ST105:GET /users")}


class TestARunSaysWhichNamesItUses:
    def test_a_new_run_says_schema_2(self, tmp_path):
        """What the reader keys on, and what makes an older Squawk refuse the run
        instead of calling every renamed finding fixed and new."""
        out = squawk.execute_service(squawk.SERVICES["selfaudit"], "host",
                                     str(tmp_path / "ev"), os.getcwd())
        for name in ("manifest.json", "history.json", "digest.json"):
            with open(os.path.join(out["run_dir"], name), encoding="utf-8") as fh:
                assert json.load(fh)["schema_version"] == 2, name
        assert squawk.evidence.NAMES_SCHEMA == 2


def cloud(scanner, identity, region, title="t"):
    return {"scanner": scanner, "identity": identity, "severity": "high", "title": title,
            "path": "aws:%s" % region, "detail": {"rule": identity.split(":")[1]}}


def functions(*regions, name="export"):
    """The edge stage's findings for one function name in each region, as of today."""
    raw = {"regional": {r: {"urls": [{"name": name, "auth": "NONE"}]} for r in regions}}
    return [f._asdict() for f in squawk.norm_cloudedge(json.dumps(raw), "")]


def old_function(region, name="export"):
    """The same finding as every version up to 0.18.0 named it."""
    [f] = functions(region, name=name)
    return dict(f, identity="edge:lambda-url-without-auth:" + name)


AWS = {"service": "cloud", "scope": "aws", "target": "111111111111", "tool": "cloudedge"}


class TestACloudFindingIsNamedWithItsRegion:
    """Without it, a function in one region and its namesake in another were one
    finding: the second never showed as new, and one decision covered both."""

    @pytest.mark.parametrize("scanner,old,region,today", [
        ("cloudedge", "edge:lambda-url-without-auth:fn", "us-east-1",
         "edge:lambda-url-without-auth:us-east-1:fn"),
        # a function's alias holds a colon
        ("cloudedge", "edge:lambda-url-without-auth:fn:PROD", "us-east-1",
         "edge:lambda-url-without-auth:us-east-1:fn:PROD"),
        ("cloudstore", "storage:database-public:orders", "eu-west-1",
         "storage:database-public:eu-west-1:orders"),
        ("cloudfront", "frontdoor:api-open-to-the-internet:shop", "eu-west-1",
         "frontdoor:api-open-to-the-internet:eu-west-1:shop"),
        ("cloudcontain", "containers:eks-api-open-to-the-world:prod", "eu-west-1",
         "containers:eks-api-open-to-the-world:eu-west-1:prod"),
        ("clouddata", "data:messaging-open-to-any-principal:q", "eu-west-1",
         "data:messaging-open-to-any-principal:eu-west-1:q"),
        ("cloudanalyzer", "analyzer:analyzer-public:q", "eu-west-1",
         "analyzer:analyzer-public:eu-west-1:q")])
    def test_an_old_name_gains_the_region_its_run_recorded(self, scanner, old, region, today):
        [f] = squawk.findings_today(cloud(scanner, old, region))
        assert f["identity"] == today
        assert squawk.rule_of(f) == old.split(":")[1], "and is grouped as it was"

    @pytest.mark.parametrize("scanner,old,region,title", [
        # a bucket's name is taken in every region at once
        ("cloudstore", "storage:bucket-public:b", "eu-west-1", "t"),
        ("cloudfront", "frontdoor:cloudfront-without-waf:d.example", "global", "t"),
        # one role, reported by the analyzer of each region
        ("cloudanalyzer", "analyzer:analyzer-external:deploy", "eu-west-1",
         "AWS::IAM::Role grants access outside this account"),
        # the region is the resource already
        ("cloudstore", "storage:database-unreadable:eu-west-1", "eu-west-1", "t"),
        ("cloudedge", "edge:lambda-url-without-auth:fn", "", "t"),
        # and these three never needed one
        ("cloudinv", "cloud:reachable-admin-port:us-east-1/i-1", "us-east-1", "t"),
        ("cloudiam", "iam:credential-without-mfa:ann", "", "t"),
        ("cloudorg", "org:one-account-of-many:o-1", "", "t")])
    def test_a_name_that_needs_no_region_stays(self, scanner, old, region, title):
        [f] = squawk.findings_today(cloud(scanner, old, region, title))
        assert f["identity"] == old

    def test_two_regions_are_two_findings(self):
        assert [f["identity"] for f in functions("us-east-1", "eu-west-1")] == [
            "edge:lambda-url-without-auth:us-east-1:export",
            "edge:lambda-url-without-auth:eu-west-1:export"]

    def test_an_old_run_reads_as_todays_normalizer_would_have_written_it(self, tmp_path):
        old = run(tmp_path, D1, [old_function("us-east-1"), old_function("eu-west-1")], **AWS)
        assert squawk.load_findings(old["_dir"]) == functions("us-east-1", "eu-west-1")
        assert squawk.load_identities(old["_dir"]) == {"cloudedge": [
            "edge:lambda-url-without-auth:eu-west-1:export",
            "edge:lambda-url-without-auth:us-east-1:export"]}

    def test_the_second_region_shows_as_new(self, tmp_path):
        old = run(tmp_path, D1, [old_function("us-east-1")], **AWS)
        new = run(tmp_path, D2, functions("us-east-1", "eu-west-1"), squawk.SCHEMA_VERSION,
                  **AWS)
        diff = squawk.diff_runs(old, new)["cloudedge"]
        assert (diff["added"], diff["removed"], diff["unchanged"]) == (
            ["edge:lambda-url-without-auth:eu-west-1:export"], [], 1)

    def test_every_renamed_stage_writes_the_region(self):
        """A stage's normalizer left on the old name would never match its own runs."""
        reads = {
            "cloudstore": (squawk.norm_cloudstore, {"databases": {"R": {"databases": [
                {"id": "db", "public": True, "engine": "postgres"}]}}}),
            "cloudfront": (squawk.norm_cloudfront, {"regional": {"R": {"apis": [
                {"name": "shop", "open_routes": ["GET /"], "stages": ["prod"]}]}}}),
            "cloudanalyzer": (squawk.norm_cloudanalyzer, {"regions_read": ["R"], "regional": {
                "R": {"findings": [{"name": "q", "kind": "AWS::SQS::Queue", "public": True}]}}}),
            "cloudcontain": (squawk.norm_cloudcontain, {"regional": {"R": {"ecs": [
                {"name": "web", "cluster": "c", "public_ip": True}]}}}),
            "clouddata": (squawk.norm_clouddata, {"regional": {"R": {"queues": [
                {"name": "q", "public": ["anyone"]}]}}})}
        for tool, (norm, read) in reads.items():
            text = json.dumps(read).replace('"R"', '"eu-west-1"')
            found = norm(text, "")
            assert found, tool
            for f in found:
                assert f.identity.split(":")[2] == "eu-west-1", (tool, f.identity)


class TestASecurityHubControlOnTheAccount:
    """GuardDuty off in two regions was one identity: the control names the account."""

    @staticmethod
    def _hub(*regions, rtype="AwsAccount", rid="AWS::::Account:111111111111"):
        return squawk.norm_asff(json.dumps({"Findings": [
            {"Compliance": {"Status": "FAILED", "SecurityControlId": "GuardDuty.1"},
             "AwsAccountId": "111111111111", "Region": r, "Title": "GuardDuty should be on",
             "Severity": {"Label": "HIGH"},
             "Resources": [{"Type": rtype, "Id": rid}] if rid else []} for r in regions]}), "")

    def test_each_region_is_a_finding(self):
        assert [f.identity for f in self._hub("us-east-1", "eu-west-1")] == [
            "GuardDuty.1:111111111111:AWS::::Account:111111111111:us-east-1",
            "GuardDuty.1:111111111111:AWS::::Account:111111111111:eu-west-1"]

    def test_a_control_that_names_no_resource_has_its_region_too(self):
        assert [f.identity for f in self._hub("us-east-1", rid="")] == [
            "GuardDuty.1:111111111111::us-east-1"]

    def test_a_resource_of_its_own_needs_no_region(self):
        arn = "arn:aws:s3:::logs"
        assert [f.identity for f in self._hub("us-east-1", rtype="AwsS3Bucket", rid=arn)] == [
            "GuardDuty.1:111111111111:" + arn]

    @pytest.mark.parametrize("rid", ["AWS::::Account:111111111111", "", "arn:aws:s3:::logs"])
    def test_an_old_run_gains_it(self, rid):
        [today] = self._hub("eu-west-1", rid=rid)
        old = dict(today._asdict(), identity="GuardDuty.1:111111111111:" + rid)
        assert squawk.findings_today(old) == [today._asdict()]


def mark(root, rid, scanner, rule, identities, status="reviewed", target=API, old=True):
    """One triage decision; `old` writes the line as 0.18.0 did, with no `names`."""
    ev = squawk.record_decision(str(root), rid, target, "svc", scanner, rule, status,
                                identities, by="ann")
    path = os.path.join(str(root), "decisions", "ledger.jsonl")
    if old:
        with open(path, encoding="utf-8") as fh:
            lines = [json.loads(ln) for ln in fh]
        lines[-1].pop("names")
        with open(path, "w", encoding="utf-8") as fh:
            fh.writelines(json.dumps(ln) + "\n" for ln in lines)
    return ev


ACCOUNT = AWS["target"]
EXPORT = "edge:lambda-url-without-auth:%s:export"


class TestAnOlderDecision:
    """It is read through the run it was made on, so it covers what that run found."""

    def test_it_covers_the_operations_of_its_run_and_no_other(self, tmp_path):
        run(tmp_path, D1, [old_api(A, B)])
        mark(tmp_path, D1, "schemathesis", "ST105", [old_api(A, B)["identity"]])
        cur = squawk.current_decisions(str(tmp_path), API)
        assert {i: ev["status"] for (_s, i), ev in cur.items()} == {
            "ST105:GET /orders": "reviewed", "ST105:GET /users": "reviewed"}

    def test_a_region_that_appears_later_is_undecided(self, tmp_path):
        run(tmp_path, D1, [old_function("us-east-1")], **AWS)
        run(tmp_path, D2, functions("us-east-1", "eu-west-1"), squawk.SCHEMA_VERSION, **AWS)
        mark(tmp_path, D1, "cloudedge", "edge", [old_function("x")["identity"]],
             target=ACCOUNT)
        assert set(squawk.current_decisions(str(tmp_path), ACCOUNT)) == {
            ("cloudedge", EXPORT % "us-east-1")}

    def test_with_its_run_gone_the_finding_is_undecided(self, tmp_path):
        run(tmp_path, D2, new_api(A), squawk.SCHEMA_VERSION)
        mark(tmp_path, D1, "schemathesis", "ST105", [old_api(A)["identity"]])
        assert set(squawk.current_decisions(str(tmp_path), API)) == {
            ("schemathesis", old_api(A)["identity"])}

    def test_a_decision_of_today_on_an_old_run_holds_todays_names(self, tmp_path):
        run(tmp_path, D1, [old_api(A, B)])
        ev = mark(tmp_path, D1, "schemathesis", "ST105", ["ST105:GET /users"], old=False)
        assert ev["names"] == squawk.evidence.NAMES_SCHEMA
        assert set(squawk.current_decisions(str(tmp_path), API)) == {
            ("schemathesis", "ST105:GET /users")}

    def test_a_later_decision_replaces_it(self, tmp_path):
        run(tmp_path, D1, [old_api(A, B)])
        mark(tmp_path, D1, "schemathesis", "ST105", [old_api(A, B)["identity"]])
        mark(tmp_path, D1, "schemathesis", "ST105", ["ST105:GET /users"], "flagged", old=False)
        cur = squawk.current_decisions(str(tmp_path), API)
        assert cur[("schemathesis", "ST105:GET /users")]["status"] == "flagged"
        assert cur[("schemathesis", "ST105:GET /orders")]["status"] == "reviewed"


class TestADecisionOverSeveralCloudRules:
    """Triage showed a cloud stage as one row, under its first rule's title. One mark
    decided rules nobody saw named, so it stops counting and the page asks again."""

    BOTH = ("edge:lambda-url-without-auth:export", "edge:lambda-url-unreadable:billing")

    def _run(self, root):
        read = {"regional": {"us-east-1": {"urls": [
            {"name": "export", "auth": "NONE"},
            {"name": "billing", "auth": "UNKNOWN", "why": "denied"}]}}}
        one, two = (f._asdict() for f in squawk.norm_cloudedge(json.dumps(read), ""))
        return run(root, D1, [dict(one, identity=self.BOTH[0]),
                              dict(two, identity=self.BOTH[1])], **AWS)

    def _state(self, root):
        return {i: ev["status"] for (_s, i), ev in
                squawk.current_decisions(str(root), ACCOUNT).items()}

    def test_it_does_not_count(self, tmp_path):
        self._run(tmp_path)
        mark(tmp_path, D1, "cloudedge", "edge", self.BOTH, target=ACCOUNT)
        assert self._state(tmp_path) == {}
        assert set(squawk.decisions_to_repeat(str(tmp_path), ACCOUNT)) == {
            ("cloudedge", EXPORT % "us-east-1"),
            ("cloudedge", "edge:lambda-url-unreadable:us-east-1:billing")}
        assert len(squawk.load_decisions(str(tmp_path))) == 1, "the line is kept"

    def test_it_ends_what_was_decided_before_it(self, tmp_path):
        """It may have been the mark that reopened them."""
        self._run(tmp_path)
        mark(tmp_path, D1, "cloudedge", "edge", self.BOTH[:1], target=ACCOUNT)
        assert self._state(tmp_path) == {EXPORT % "us-east-1": "reviewed"}
        mark(tmp_path, D1, "cloudedge", "edge", self.BOTH, "open", target=ACCOUNT)
        assert self._state(tmp_path) == {}

    def test_deciding_again_counts_and_ends_the_note(self, tmp_path):
        man = self._run(tmp_path)
        mark(tmp_path, D1, "cloudedge", "edge", self.BOTH, target=ACCOUNT)
        page = squawk.view_triage(str(tmp_path), man["run_id"])
        assert "2 finding(s) here need deciding again" in page and "by ann" in page
        for rule, ident in (("lambda-url-without-auth", EXPORT % "us-east-1"),
                            ("lambda-url-unreadable",
                             "edge:lambda-url-unreadable:us-east-1:billing")):
            mark(tmp_path, D1, "cloudedge", rule, [ident], target=ACCOUNT, old=False)
        assert set(self._state(tmp_path).values()) == {"reviewed"}
        assert "need deciding again" not in squawk.view_triage(str(tmp_path), man["run_id"])

    def test_several_findings_of_one_rule_are_one_decision(self, tmp_path):
        run(tmp_path, D1, [old_function("us-east-1"), old_function("us-east-1", "b")], **AWS)
        mark(tmp_path, D1, "cloudedge", "edge",
             [old_function("x")["identity"], old_function("x", "b")["identity"]],
             target=ACCOUNT)
        assert len(self._state(tmp_path)) == 2

    def test_a_mark_of_today_over_two_rules_was_made_knowing_them(self, tmp_path):
        """`all open` marks what the page lists, and the page lists each rule now."""
        self._run(tmp_path)
        mark(tmp_path, D1, "cloudedge", "", [EXPORT % "us-east-1",
             "edge:lambda-url-unreadable:us-east-1:billing"], target=ACCOUNT, old=False)
        assert len(self._state(tmp_path)) == 2

    def test_another_scanners_rows_are_left_alone(self, tmp_path):
        run(tmp_path, D1, [])
        mark(tmp_path, D1, "zap", "10038", ["10038:/a:", "10020:/a:"])
        assert len(squawk.current_decisions(str(tmp_path), API)) == 2


class TestAnOlderReportDecision:
    """`squawk disposition` seals a decision under the identity its report row had."""

    @staticmethod
    def _accept(root, rid, ident, target, schema=1):
        man = run(root, rid, [], schema, service="disposition", scope="disposition",
                  target="eng-1", tool="operator")
        doc = {"schema": 1, "session": "eng-1", "decisions": [
            {"finding": ident, "state": "accepted", "by": "owner", "recorded_at": rid,
             "targets": [target], "identities": [ident]}]}
        with open(os.path.join(man["_dir"], "dispositions.json"), "w", encoding="utf-8") as fh:
            json.dump(doc, fh)

    @staticmethod
    def _decided(root):
        runs = sorted(squawk.list_runs(str(root)), key=lambda m: m["run_id"])
        decided, unreadable = squawk.report.load_dispositions(runs)
        assert unreadable == []
        return set(decided)

    def test_it_covers_each_operation_the_row_was_for(self, tmp_path):
        run(tmp_path, D1, [old_api(A, B)])
        self._accept(tmp_path, D2, old_api(A, B)["identity"], API)
        run(tmp_path, D3, new_api(A, B, C), squawk.SCHEMA_VERSION)
        assert self._decided(tmp_path) == {(API, "ST105:GET /orders"), (API, "ST105:GET /users")}

    def test_of_two_regions_it_covers_the_one_the_row_showed(self, tmp_path):
        """The report printed one row for both, with the last one's region."""
        run(tmp_path, D1, [old_function("us-east-1"), old_function("eu-west-1")], **AWS)
        [row] = squawk.report.distinct_findings([{"run_id": D1, "_dir": self._raw(tmp_path)}])
        assert row["path"] == "aws:eu-west-1"
        self._accept(tmp_path, D2, old_function("x")["identity"], ACCOUNT)
        assert self._decided(tmp_path) == {(ACCOUNT, EXPORT % "eu-west-1")}

    @staticmethod
    def _raw(root):
        """The first run without its manifest, which reads as it was recorded."""
        there = os.path.join(str(root), "as-recorded")
        os.makedirs(there)
        with open(os.path.join(str(root), D1, "findings.json"), encoding="utf-8") as src, \
                open(os.path.join(there, "findings.json"), "w", encoding="utf-8") as dst:
            dst.write(src.read())
        return there

    def test_the_newest_run_before_it_is_the_one_read(self, tmp_path):
        run(tmp_path, D1, [old_function("us-east-1")], **AWS)
        self._accept(tmp_path, D2, old_function("x")["identity"], ACCOUNT)
        run(tmp_path, D3, [old_function("eu-west-1")], **AWS)
        assert self._decided(tmp_path) == {(ACCOUNT, EXPORT % "us-east-1")}

    def test_of_two_runs_before_it_the_newest_is_read(self, tmp_path):
        run(tmp_path, D1, [old_function("us-east-1")], **AWS)
        run(tmp_path, D2, [old_function("eu-west-1")], **AWS)
        self._accept(tmp_path, D3, old_function("x")["identity"], ACCOUNT)
        assert self._decided(tmp_path) == {(ACCOUNT, EXPORT % "eu-west-1")}

    def test_another_targets_run_is_not_read(self, tmp_path):
        run(tmp_path, D1, [old_function("us-east-1")], **AWS)
        run(tmp_path, D2, [old_function("eu-west-1")], **dict(AWS, target="222222222222"))
        self._accept(tmp_path, D3, old_function("x")["identity"], ACCOUNT)
        assert self._decided(tmp_path) == {(ACCOUNT, EXPORT % "us-east-1")}

    def test_a_name_that_is_todays_already_is_not_renamed_twice(self, tmp_path):
        """A decision recorded by an older Squawk that did not refuse the newer run."""
        run(tmp_path, D1, functions("us-east-1"), squawk.SCHEMA_VERSION, **AWS)
        self._accept(tmp_path, D2, EXPORT % "us-east-1", ACCOUNT)
        assert self._decided(tmp_path) == {(ACCOUNT, EXPORT % "us-east-1")}

    def test_with_no_run_left_it_covers_no_finding(self, tmp_path):
        self._accept(tmp_path, D2, old_api(A)["identity"], API)
        run(tmp_path, D3, new_api(A), squawk.SCHEMA_VERSION)
        assert self._decided(tmp_path) == {(API, old_api(A)["identity"])}

    def test_one_of_today_is_read_as_written(self, tmp_path, monkeypatch):
        """And opens no other run to do it."""
        def opened(*_a):
            raise AssertionError("read a run for a decision that needs none")
        monkeypatch.setattr(squawk.report, "names_shown", opened)
        run(tmp_path, D1, [old_api(A, B)])
        self._accept(tmp_path, D2, "ST105:GET /users", API, squawk.SCHEMA_VERSION)
        assert self._decided(tmp_path) == {(API, "ST105:GET /users")}


class TestAPageOfAnOlderRunSaysWhyItListsMore:
    def test_the_two_counts_are_explained(self, tmp_path):
        old = run(tmp_path, D1, [old_api(A, B, C)])
        page = squawk.view_findings(str(tmp_path), old["run_id"])
        assert "recorded <b>1</b> finding(s), and this page lists <b>3</b>" in page

    def test_nothing_is_said_when_they_agree(self, tmp_path):
        run(tmp_path, D1, [old_api(A)])
        run(tmp_path, D2, new_api(A, B), squawk.SCHEMA_VERSION)
        for rid in (D1, D2):
            assert "this page lists" not in squawk.view_findings(str(tmp_path), rid)

    def test_a_count_that_is_wrong_for_another_reason_is_not_explained_away(self, tmp_path):
        new = run(tmp_path, D1, new_api(A, B), squawk.SCHEMA_VERSION)
        path = os.path.join(new["_dir"], "manifest.json")
        with open(path, encoding="utf-8") as fh:
            man = json.load(fh)
        man["counts"]["total"] = 1
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(man, fh)
        assert "this page lists" not in squawk.view_findings(str(tmp_path), D1)


class TestABaselinePostedUnderOldNames:
    """It names no run, so its identities cannot be brought up to date. Left alone it
    matched nothing and said nothing."""

    @staticmethod
    def _posted(root, *findings, schema=None):
        man = run(root, D1, list(findings), schema)
        return "\n\n".join(squawk.generate_baseline_comments(man["_dir"]))

    def _text(self, root):
        zap = {"scanner": "zap", "identity": "10038:/x:", "severity": "low", "title": "t",
               "path": "/x", "detail": {}}
        return self._posted(root, zap, old_api(A, B))

    def test_one_posted_now_is_used(self, tmp_path):
        got = squawk.parse_baseline_text(self._text(tmp_path))
        assert {s: e["status"] for s, e in got.items()} == {"zap": "ok", "schemathesis": "ok"}
        assert got["schemathesis"]["ids"] == ["ST105:GET /orders", "ST105:GET /users"]

    def _older(self, root):
        text = self._text(root)
        assert "\nIdentity names: 2" in text
        return text.replace("\nIdentity names: 2", "")

    def test_one_posted_before_has_to_be_posted_again(self, tmp_path):
        got = squawk.parse_baseline_text(self._older(tmp_path))
        assert got["zap"]["status"] == "ok", "a scanner whose names are the same is kept"
        assert got["schemathesis"]["status"] == "unusable"
        assert "post it" in got["schemathesis"]["reason"]

    def test_one_that_arrived_short_still_says_so(self, tmp_path):
        got = squawk.parse_baseline_text(
            self._older(tmp_path).replace("ST105:GET /orders\n", ""))
        assert "hash mismatch" in got["schemathesis"]["reason"]

    def test_one_pulled_before_the_upgrade_too(self, tmp_path):
        """The cache on disk was written by the earlier version, as `ok`."""
        got = squawk.parse_baseline_text(self._text(tmp_path))
        for entry in got.values():
            entry.pop("names")
        os.makedirs(tmp_path / ".baselines")
        (tmp_path / ".baselines" / "baselines.json").write_text(
            json.dumps({"repo": "o/r", "issue": 1, "scanners": got}), encoding="utf-8")
        assert set(squawk.baseline_identity_set(str(tmp_path))) == {"zap"}
        assert "changed how this scanner" in squawk.view_baselines(
            str(tmp_path), None, None, None, None)
