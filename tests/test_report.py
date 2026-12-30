"""Reports: the shareable report, remediation deadlines and SARIF."""

import json
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk

from support import (
    _get,
    _serve,
    _write_run,
    patch_web,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENTRY = os.path.join(ROOT, "squawk.py")


class TestSarif:
    """SARIF 2.1.0, because it is the format this category speaks and because
    it already has the vocabulary for the one thing this tool insists on.

    A scanner that ran and read nothing is an unsuccessful invocation carrying
    its denominator. A correlation that could not be evaluated is a result with
    `kind = notApplicable`. Both survive into GitHub code scanning, which is
    where a reader of this output actually lives. An exporter that flattened
    either into "no findings" would be this project's own defect, committed on
    the way out of the door.
    """

    @staticmethod
    def _man(**over):
        man = {
            "run_id": "20260101T000000Z", "service": "preflight", "scope": "repo",
            "target": "/w/app", "not_covered": "No SBOM/CVE scan.",
            "ledger": [
                {"tool": "gitleaks", "mode": "detect", "status": "ok",
                 "detail": "0 finding(s) across 100 bytes",
                 "coverage": {"examined": 100, "unit": "bytes", "skipped": 0,
                              "errors": 0}},
                {"tool": "checkov", "mode": "directory", "status": "gap",
                 "detail": "0 findings, but examined 0 resources — not a clean result",
                 "coverage": {"examined": 0, "unit": "resources", "skipped": 0,
                              "errors": 0}},
            ],
            "correlations": [],
        }
        man.update(over)
        return man

    @staticmethod
    def _finding(**over):
        f = {"scanner": "gitleaks", "identity": "aws-key:app.py:3",
             "severity": "high", "title": "secret: aws-access-key",
             "path": "app.py", "detail": {"rule": "aws-access-key", "line": 3}}
        f.update(over)
        return f

    def test_the_document_is_sarif_2_1_0(self):
        doc = squawk.sarif.sarif_document(self._man(), [])
        assert doc["version"] == "2.1.0"
        assert doc["$schema"].endswith("sarif-2.1.0.json")
        assert isinstance(doc["runs"], list) and doc["runs"]

    def test_one_run_per_scanner_so_which_tool_read_what_survives(self):
        doc = squawk.sarif.sarif_document(self._man(), [self._finding()])
        names = [r["tool"]["driver"]["name"] for r in doc["runs"]]
        assert names == ["gitleaks", "checkov"], names

    def test_a_stage_that_read_nothing_is_not_a_successful_scan(self):
        """The whole reason to emit this format. `0 findings` from a stage that
        examined 0 resources must not arrive as a clean run."""
        doc = squawk.sarif.sarif_document(self._man(), [])
        checkov = next(r for r in doc["runs"]
                       if r["tool"]["driver"]["name"] == "checkov")
        assert checkov["invocations"][0]["executionSuccessful"] is False
        note = checkov["invocations"][0]["toolExecutionNotifications"][0]
        assert "examined 0 resources" in note["message"]["text"]
        assert note["properties"]["examined"] == 0
        assert note["properties"]["unit"] == "resources"

    def test_a_stage_that_read_something_is_a_successful_scan(self):
        doc = squawk.sarif.sarif_document(self._man(), [])
        gl = next(r for r in doc["runs"]
                  if r["tool"]["driver"]["name"] == "gitleaks")
        assert gl["invocations"][0]["executionSuccessful"] is True

    @pytest.mark.parametrize("ledger", ["none", "kept"])
    def test_a_run_that_was_stopped_is_no_successful_scan(self, ledger):
        """It gave a document with no runs, or with the stages that had finished, and exit 0.
        A code-scanning service can read either as all clear."""
        man = self._man(aborted=True, aborted_reason="stopped by SIGTERM")
        if ledger == "none":
            man["ledger"] = []
        doc = squawk.sarif.sarif_document(man, [self._finding(scanner="nuclei")])
        first = doc["runs"][0]
        assert first["tool"]["driver"]["name"] == "squawk"
        assert first["invocations"][0]["executionSuccessful"] is False
        note = first["invocations"][0]["toolExecutionNotifications"][0]
        assert note["level"] == "error" and "stopped by SIGTERM" in note["message"]["text"]
        assert doc["runs"][-1]["tool"]["driver"]["name"] == "nuclei"
        assert doc["runs"][-1]["invocations"][0]["executionSuccessful"] is False

    @pytest.mark.parametrize("over,code", [
        ({}, 0), ({"aborted": True, "ledger": []}, 3), ({"aborted": True}, 3),
        ({"ledger": []}, 3), ({"ledger": [{"tool": "correlation", "status": "ok"}]}, 3)])
    def test_its_exit_code_says_so_too(self, tmp_path, capsys, over, code):
        man = self._man(**{"run_id": "20260101T000000Z-repo", **over})
        _write_run(str(tmp_path), man["run_id"], [])
        held = tmp_path / man["run_id"] / "manifest.json"
        held.write_text(json.dumps({**json.loads(held.read_text()), **man}))
        assert squawk.cli.main(["--sarif", "--evidence", str(tmp_path)]) == code
        said = capsys.readouterr()
        assert json.loads(said.out)["runs"], "a document with no runs reads as all clear"
        assert ("is not a finished scan" in said.err) is bool(code)

    def test_a_correlation_that_could_not_be_evaluated_is_not_applicable(self):
        man = self._man(correlations=[{
            "key": "public-unencrypted-store", "state": "unknown",
            "title": "Publicly reachable AND unencrypted storage",
            "why": "cannot evaluate: checkov read nothing this run",
            "severity": "unknown", "members": [], "fix": "Make it private"}])
        doc = squawk.sarif.sarif_document(man, [])
        corr = next(r for r in doc["runs"]
                    if r["tool"]["driver"]["name"] == "squawk-correlation")
        res = corr["results"][0]
        assert res["kind"] == "notApplicable"
        assert res["level"] == "none", "SARIF requires level none once kind is not fail"
        assert "cannot evaluate" in res["message"]["text"]
        assert res["properties"]["squawkState"] == "unknown"

    def test_a_correlation_that_fired_is_a_finding(self):
        man = self._man(correlations=[{
            "key": "secret-in-container-build", "state": "fired",
            "title": "Secret in a container build context", "why": "joined on file",
            "severity": "high", "members": ["a", "b"], "fix": "Rotate it"}])
        doc = squawk.sarif.sarif_document(man, [])
        res = next(r for r in doc["runs"]
                   if r["tool"]["driver"]["name"] == "squawk-correlation")["results"][0]
        assert res["kind"] == "fail" and res["level"] == "error"

    @pytest.mark.parametrize("sev,level", [
        ("critical", "error"), ("high", "error"), ("medium", "warning"),
        ("low", "note"), ("info", "none"), ("unknown", "none"),
    ])
    def test_every_severity_maps_to_a_level(self, sev, level):
        doc = squawk.sarif.sarif_document(
            self._man(), [self._finding(severity=sev)])
        res = doc["runs"][0]["results"][0]
        assert res["level"] == level
        assert res["properties"]["severity"] == sev, \
            "the original severity must survive the lossy mapping"

    def test_a_finding_carries_its_stable_identity_as_a_fingerprint(self):
        """Two runs of the same tree produce the same document. Without this a
        consumer re-raises every finding on every run."""
        doc = squawk.sarif.sarif_document(self._man(), [self._finding()])
        res = doc["runs"][0]["results"][0]
        assert res["partialFingerprints"]["squawkIdentity/v1"] == "aws-key:app.py:3"

    def test_a_finding_whose_stage_is_not_in_the_ledger_still_appears(self):
        """Silence is the failure mode this tool is about. Dropping a finding
        because its stage row was missing would reintroduce it in the exporter."""
        doc = squawk.sarif.sarif_document(
            self._man(), [self._finding(scanner="mystery")])
        names = [r["tool"]["driver"]["name"] for r in doc["runs"]]
        assert "mystery" in names
        run = next(r for r in doc["runs"] if r["tool"]["driver"]["name"] == "mystery")
        assert len(run["results"]) == 1

    @pytest.mark.parametrize("path, uri", [
        ("src/a b#c.py", "src/a%20b%23c.py"), ("a?b.py", "a%3Fb.py"), ("100%.py", "100%25.py"),
        ("src/app.py", "src/app.py"), ("pkg@1.2", "pkg@1.2"), ("", "unknown"),
        ("https://app.example/a?b=1#c", "https://app.example/a?b=1#c"),
    ])
    def test_a_location_is_an_address_that_reads_back_to_the_file(self, path, uri):
        """`a#b.py` as it stands means the file `a`, so an alert pointed at the wrong one."""
        doc = squawk.sarif.sarif_document(self._man(), [self._finding(path=path)])
        place = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
        assert place["artifactLocation"]["uri"] == uri

    @pytest.mark.parametrize("reference, uri", [
        ("https://a.example/1 https://b.example/2", "https://a.example/1"),
        ("https://a.example/1, https://b.example/2", "https://a.example/1"),
        ("see section 4", None),
    ])
    def test_help_is_one_address_or_none(self, reference, uri):
        finding = self._finding(detail={"rule": "r", "reference": reference})
        doc = squawk.sarif.sarif_document(self._man(), [finding])
        assert doc["runs"][0]["tool"]["driver"]["rules"][0].get("helpUri") == uri

    def test_the_target_is_masked(self):
        doc = squawk.sarif.sarif_document(self._man(target="111111111111"), [])
        assert "111111111111" not in json.dumps(doc)

    def test_every_run_carries_the_squawk_run_id_so_they_regroup(self):
        doc = squawk.sarif.sarif_document(self._man(), [self._finding()])
        for r in doc["runs"]:
            assert r["automationDetails"]["id"].endswith("/20260101T000000Z")

    @staticmethod
    def _categories(man, *findings):
        """All before the last slash of each id, which is what GitHub files the alerts under."""
        return [r["automationDetails"]["id"].rpartition("/")[0]
                for r in squawk.sarif.sarif_document(man, list(findings))["runs"]]

    def test_a_finding_a_person_let_go_is_not_carried(self, tmp_path, monkeypatch):
        """Its scan looks for less, and somebody accepted that."""
        _write_run(str(tmp_path), "20260101T000000Z", [self._finding()])
        man = dict(self._man(run_id="20260102T000000Z"))
        name = ("gitleaks", self._finding()["identity"])
        held = {"open": 1, "unchecked": 0, "renamed": 0, "resolved": 0}
        for status, want in held.items():
            monkeypatch.setattr(squawk.sarif, "remediation_timeline",
                                lambda *_a, s=status: {name: {"status": s}})
            monkeypatch.setattr(squawk.sarif, "open_before", lambda *_a: {
                name[1]: squawk.replays.Open(self._finding(), "20260101T000000Z", [], 1)})
            assert len(squawk.sarif.still_open(str(tmp_path), man, [])) == want, status

    def test_the_next_scan_replaces_this_one(self):
        """The run id stood first, so each scan was a category of its own and no alert of the
        last one was ever closed."""
        first, second = (self._categories(self._man(run_id=r, target=t), self._finding())
                         for r, t in (("20260101T000000Z", "/w/app"), ("20260102T000000Z", "/x")))
        assert first == second == ["squawk/preflight/gitleaks-detect",
                                   "squawk/preflight/checkov-directory"]

    def test_and_no_other_stage_service_or_target(self):
        row = self._man()["ledger"][0]
        twice = self._man(ledger=[dict(row, tool="trivy", mode=m) for m in ("fs", "config")])
        assert len(set(self._categories(twice))) == 2
        assert self._categories(self._man(service="customs")) != self._categories(self._man())
        apps = [self._categories(self._man(scope="url", target="http://%s.example" % n))[0]
                for n in "ab"]
        assert len(set(apps)) == 2 and all(a.startswith("squawk/preflight-") for a in apps)
        accounts = [self._categories(self._man(scope="aws", target=n + "11111112222"))[0]
                    for n in "13"]
        assert len(set(accounts)) == 1, "the hash says no more than the masked number does"

    def test_the_fingerprint_is_under_the_name_github_reads(self):
        def print_of(**over):
            [res] = squawk.sarif.sarif_document(
                self._man(), [self._finding(**over)])["runs"][0]["results"]
            return res["partialFingerprints"]["primaryLocationLineHash"]
        assert re.fullmatch(r"[0-9a-f]{16}:1", print_of())
        assert print_of() == print_of(title="other") != print_of(identity="other")

    def test_a_correlation_is_told_once_and_goes_when_put_right(self):
        """It stood there twice, once as a finding of a stage "not in the ledger"."""
        c = {"key": "k", "state": "fired", "title": "t", "why": "w", "severity": "high",
             "resource": "a.tf:r", "members": ["a", "b"], "fix": "f"}
        f = self._finding(scanner="correlation", identity="correlation:k:a.tf:r",
                          detail={"rule": "k"})
        row = {"tool": "correlation", "mode": "join", "status": "ok"}
        man = self._man(ledger=[*self._man()["ledger"], row])
        now = squawk.sarif.sarif_document(dict(man, correlations=[c]), [f])["runs"]
        [res] = now[-1]["results"]
        later = squawk.sarif.sarif_document(man, [f])["runs"]       # still open, not evaluated
        fixed = squawk.sarif.sarif_document(man, [])["runs"]
        assert [len(d) for d in (now, later, fixed)] == [3, 3, 3]
        [open_still] = later[-1]["results"]
        assert open_still["partialFingerprints"] == res["partialFingerprints"]
        assert (open_still["ruleId"], fixed[-1]["results"]) == (res["ruleId"], [])
        assert len({d[-1]["automationDetails"]["id"] for d in (now, later, fixed)}) == 1

    @pytest.mark.parametrize("status,held", [("error", True), ("gap", True), ("ok", False)])
    def test_a_scan_that_broke_does_not_close_the_alerts(self, tmp_path, capsys, status, held):
        """GitHub closes what a new upload of the category does not hold."""
        for day, found, state in ((1, [self._finding()], "ok"), (2, [], status)):
            run = tmp_path / ("2026010%dT000000Z" % day)
            _write_run(str(tmp_path), run.name, [])
            ledger = [dict(self._man()["ledger"][0], status=state)]
            path = run / "manifest.json"
            path.write_text(json.dumps({**json.loads(path.read_text()), "ledger": ledger}))
            (run / "findings.json").write_text(json.dumps(found))
            (run / "identities.json").write_text(json.dumps(
                {"gitleaks": [f["identity"] for f in found]} if state == "ok" else {}))
        assert squawk.cli.main(["--sarif", "--evidence", str(tmp_path)]) == 0
        results = json.loads(capsys.readouterr().out)["runs"][0]["results"]
        assert [r["message"]["text"] for r in results] == ([
            "secret: aws-access-key (not seen in this scan, still open: %s)"
            % squawk.sarif.NOT_ANSWERED] if held else [])

    def test_the_document_is_json(self):
        doc = squawk.sarif.sarif_document(self._man(), [self._finding()])
        assert json.loads(json.dumps(doc)) == doc

    def test_the_cli_refuses_rather_than_printing_an_empty_document(
            self, tmp_path, capsys):
        """An empty SARIF is indistinguishable from a scan that found nothing."""
        rc = squawk.main(["sarif", "--evidence", str(tmp_path)])
        assert rc == 1
        assert "No runs" in capsys.readouterr().err

    def test_the_cli_refuses_a_run_id_that_is_not_there(self, tmp_path, capsys):
        run = tmp_path / "20260101T000000Z"
        run.mkdir()
        (run / "manifest.json").write_text(json.dumps(self._man()), encoding="utf-8")
        (run / "findings.json").write_text("[]", encoding="utf-8")
        (run / "identities.json").write_text("{}", encoding="utf-8")
        assert squawk.main(["sarif", "20991231T000000Z",
                            "--evidence", str(tmp_path)]) == 1
        assert "No run" in capsys.readouterr().err


class TestTheShareableReport:
    """`report SESSION --share`: the copy somebody else can be handed (plan 14).

    The plain report shows the local machine's paths and counts a finding once
    per run. This copy removes the machine at render time -- the evidence stays
    sealed and byte-for-byte -- lists each finding once per identity, and puts the
    reviewer's own findings first. Every fixture here carries a home path, a user
    name, a host name and a real-looking email, so a test that passes proves they
    came out rather than that they were never there."""

    NAMES = ("alice", "box01")

    def _run(self, root, rid, findings, session="eng-1", service="preflight",
             scope="repo", target="/home/alice/work/app", ledger=None,
             differential=None, not_covered="No DAST."):
        d = root / rid
        d.mkdir(parents=True)
        (d / "manifest.json").write_text(json.dumps({
            "run_id": rid, "session": session, "service": service, "scope": scope,
            "service_label": service.capitalize(), "target": target,
            "not_covered": not_covered, "differential": differential or [],
            "ledger": ledger or [{"tool": "semgrep", "status": "ok", "coverage": {
                "examined": 3, "unit": "files"},
                "detail": "read /home/alice/work/app on box01"}]}))
        (d / "findings.json").write_text(json.dumps(findings))
        (d / "identities.json").write_text("{}")
        return d

    def _scanner(self, ident, sev="high", title="Route has no guard", path="app/main.py",
                 line=12):
        return {"scanner": "semgrep", "identity": ident, "severity": sev, "title": title,
                "path": path, "detail": {"rule": "rules.no-guard", "line": line}}

    def _note(self, sections=None, sev="critical"):
        return {"scanner": "operator", "identity": "note:x:walk-ids", "severity": sev,
                "title": "Any caller reads every tenant's records",
                "path": "http://127.0.0.1:8080", "detail": {
                    "how_found": "python3 ~/private/tools/enum.py --out /home/alice/ev/enum.jsonl",
                    "evidence": "cross-tenant: [2, 4] (mailed alice@corp-mail.net)",
                    "impact": "reads PHI", "remediation": "check grants on read",
                    "sections": sections if sections is not None else {
                        "hipaa": "Access control", "abilities": "read, modify"},
                    "attachments": [{"name": "enum.jsonl", "sha256": "ab" * 32}]}}

    def _session(self, tmp_path):
        root = tmp_path / "ev"
        same = self._scanner("rules.no-guard:app/main.py:12")
        self._run(root, "20261022T100000Z", [same])
        self._run(root, "20261022T100100Z-dir", [same], service="baggage", scope="dir")
        self._run(root, "20261022T100200Z", [same, self._scanner(
            "CKV_AWS_130:infra/main.tf:aws_subnet.public_a", "medium",
            "Subnet assigns public IPs", "infra/main.tf", None)])
        self._run(root, "20261022T100300Z-note", [self._note()], service="note",
                  scope="note", target="http://127.0.0.1:8080")
        self._run(root, "20261022T100400Z", [], session="other-work")
        return root

    def _model(self, root, today=None):
        return squawk.report.share_model(
            str(root), "eng-1", squawk.report.Redactor(str(root), names=list(self.NAMES)),
            today=today)

    # --- redaction ------------------------------------------------------------

    def test_local_paths_become_their_last_component(self, tmp_path):
        r = squawk.report.Redactor(str(tmp_path / "ev"), names=[])
        assert r.clean("/home/alice/work/app/x.py") == "x.py"
        assert r.clean("python3 ~/private/enum.py --out /tmp/abc/raw.json") \
            == "python3 enum.py --out raw.json"
        assert r.clean("/Users/alice/Desktop/shot.png") == "shot.png"

    def test_repo_relative_paths_are_left_alone(self, tmp_path):
        """checkov writes `/infra/main.tf` relative to the scanned tree; it says
        where the finding is and nothing about the local machine."""
        r = squawk.report.Redactor(str(tmp_path / "ev"), names=[])
        for s in ("infra/terraform/main.tf", "/infra/terraform/main.tf",
                  "http://127.0.0.1:8080/documents/2"):
            assert r.clean(s) == s

    def test_an_evidence_root_outside_home_is_removed_too(self):
        r = squawk.report.Redactor("/evidence", names=[])
        assert r.clean("wrote /evidence/20261022T100000Z/raw/syft.json") \
            == "wrote syft.json"

    def test_user_and_host_names_go_as_whole_words(self, tmp_path):
        r = squawk.report.Redactor(str(tmp_path / "ev"), names=list(self.NAMES))
        assert r.clean("alice ran it on box01; malice stays; ALICE too") \
            == "[removed] ran it on [removed]; malice stays; [removed] too"

    def test_emails_go_through_squawks_own_mask(self, tmp_path):
        """One email rule across the tool: the report uses mask_email, as every
        other screen does, rather than a second rule that could disagree."""
        r = squawk.report.Redactor(str(tmp_path / "ev"), names=[])
        out = r.clean("mailed a.person@corp-mail.net")
        assert "a.person" not in out and "corp-mail" not in out, out
        assert out == squawk.mask_email("mailed a.person@corp-mail.net"), out

    # Spellings a scanner's evidence carries: a CDN path, npm, Go, a pin.
    # Found 2026-12-21: the report showed `kit@5.3.2` as `k**@***.2`, hiding
    # the version a reader checks against an advisory.
    VERSIONED = ("https://cdn.example/npm/kit@5.3.2/dist/kit.min.js",
                 "<link href=\"https://cdn.example/npm/icons@1.11.2/icons.css\">",
                 "golang.org/x/net@v0.17.0", "left-pad@1.0.0-beta.1", "pkg@3",
                 "pkg:npm/lodash@4.17.21")
    # Spellings that are a person or a login and must still be masked.
    PEOPLE = ("First.Last@example.com", "a.person@corp-mail.net",
              "user+tag@sub.example.co.uk", "alice@box01", "root@10.0.0.1",
              "nginx@sha256")

    @pytest.mark.parametrize("text", VERSIONED)
    def test_a_package_version_is_not_an_email(self, text):
        assert squawk.mask_email(text) == text
        assert squawk.redact_identifiers(text) == text

    @pytest.mark.parametrize("text", PEOPLE)
    def test_an_address_is_still_masked(self, text):
        out = squawk.mask_email("by %s." % text)
        assert text not in out and "***" in out, out

    def test_the_report_keeps_a_finding_s_version(self, tmp_path):
        """The full report renders evidence through redact_identifiers, and
        the share copy through its Redactor; neither may eat the version."""
        line = self.VERSIONED[1]
        r = squawk.report.Redactor(str(tmp_path / "ev"), names=[])
        assert r.clean(line) == line

    # --- the model ------------------------------------------------------------

    def test_a_finding_three_runs_saw_is_one_row(self, tmp_path):
        m = self._model(self._session(tmp_path))
        guard = [f for f in m["scanner"] if f["title"] == "Route has no guard"]
        assert len(guard) == 1 and guard[0]["runs"] == 3, guard
        assert m["distinct"] == 3, m["distinct"]       # guard, subnet, the note

    def test_another_sessions_runs_stay_out(self, tmp_path):
        m = self._model(self._session(tmp_path))
        assert m["runs"] == 4

    def test_the_checkov_resource_tells_two_rows_apart(self, tmp_path):
        m = self._model(self._session(tmp_path))
        subnet = next(f for f in m["scanner"] if f["title"] == "Subnet assigns public IPs")
        assert subnet["where"] == "infra/main.tf · aws_subnet.public_a"

    def test_the_reviewers_findings_carry_controls_and_abilities(self, tmp_path):
        m = self._model(self._session(tmp_path))
        r1 = m["reviewer"][0]
        assert r1["id"] == "R1" and r1["controls"] == "Access control", r1
        verdicts = {a["ability"]: a["verdict"] for a in m["abilities"]}
        assert verdicts == {"destroy": "none recorded", "modify": "yes",
                            "disrupt": "none recorded", "read": "yes"}, verdicts
        assert m["abilities_recorded"] is True

    def test_who_recorded_a_finding_is_shown_not_mapped(self, tmp_path):
        """A note recorded from another reviewer's output says so on its card,
        and the line never lands in the control-mapping column."""
        root = tmp_path / "ev"
        self._run(root, "20261022T100300Z-note", [self._note(
            {"hipaa": "Integrity", "reviewer": "Second reviewer (a model)",
             "abilities": "modify"})], service="note", scope="note",
            target="http://127.0.0.1:8080")
        m = self._model(root)
        r1 = m["reviewer"][0]
        assert r1["controls"] == "Integrity", r1["controls"]
        assert r1["recorded_by"] == "Second reviewer (a model)"
        md = squawk.report.share_markdown(m)
        assert "**Recorded by:** Second reviewer (a model)" in md

    def test_a_note_without_a_reviewer_line_names_nobody(self, tmp_path):
        m = self._model(self._session(tmp_path))
        assert m["reviewer"][0]["recorded_by"] == ""
        assert "Recorded by:" not in squawk.report.share_markdown(m)

    def test_a_medium_finding_gives_partly_not_yes(self, tmp_path):
        root = tmp_path / "ev"
        self._run(root, "20261022T100300Z-note",
                  [self._note({"abilities": "disrupt"}, sev="medium")],
                  service="note", scope="note", target="http://127.0.0.1:8080")
        m = self._model(root)
        assert {a["ability"]: a["verdict"] for a in m["abilities"]}["disrupt"] == "partly"

    def test_no_recorded_ability_is_not_a_no(self, tmp_path):
        """Absence of a claim is not evidence of safety: the page says nothing was
        recorded rather than that the attacker cannot."""
        root = tmp_path / "ev"
        self._run(root, "20261022T100000Z", [self._scanner("a:b:1")])
        m = self._model(root)
        assert m["abilities_recorded"] is False
        assert all(a["verdict"] == "none recorded" for a in m["abilities"])

    # --- container images -----------------------------------------------------

    def _image(self, root):
        rows = [{"scanner": "trivy", "identity": "CVE-2024-0001:libx:1.0", "severity": "critical",
                 "title": "CVE-2024-0001 in libx 1.0", "path": "img:1", "detail": {}},
                {"scanner": "grype", "identity": "CVE-2024-0001:libx:1.0", "severity": "high",
                 "title": "CVE-2024-0001 in libx 1.0", "path": "libx", "detail": {}},
                {"scanner": "trivy", "identity": "CVE-2024-0002:starlette:0.36.3",
                 "severity": "medium", "title": "CVE-2024-0002 in starlette 0.36.3",
                 "path": "img:1", "detail": {}},
                {"scanner": "grype", "identity": "GHSA-aaaa-bbbb-cccc:starlette:0.36.3",
                 "severity": "medium", "title": "GHSA in starlette", "path": "starlette",
                 "detail": {}}]
        self._run(root, "20261022T100500Z-image", rows, service="cargo", scope="image",
                  target="app:local", ledger=[{"tool": "syft", "status": "ok",
                                               "coverage": {"examined": 9, "unit": "packages"}}])

    def _feeds(self, root):
        f = root / "feeds"
        f.mkdir(parents=True)
        (f / "feeds.json").write_text(json.dumps({"fetched_at": "20261022T090000Z"}))
        (f / "kev.json").write_text(json.dumps({"vulnerabilities": [
            {"cveID": "CVE-2024-0002", "dateAdded": "2024-05-01"}]}))
        (f / "epss.csv").write_text("#model\ncve,epss,percentile\n"
                                    "CVE-2024-0001,0.42,0.97\nCVE-2024-0002,0.01,0.40\n")

    def test_an_image_scan_is_summarised_not_listed(self, tmp_path):
        root = tmp_path / "ev"
        self._image(root)
        self._feeds(root)
        m = self._model(root)
        assert m["scanner"] == [], "image rows belong in the image summary"
        im = m["images"][0]
        assert (im["rows"], im["distinct_cves"], im["other_advisories"]) == (4, 2, 1), im
        assert im["critical_cves"] == 1, "a CVE counts at the highest rating either tool gave"
        assert im["kev"] == [{"cve": "CVE-2024-0002", "severity": "medium",
                              "pkgs": ["starlette"]}], im["kev"]
        assert im["epss_hot"] == 1 and im["packages"] == "9 packages", im

    def test_an_image_runs_configuration_findings_are_listed_not_counted(self, tmp_path):
        """dockle's findings share the image run with trivy's and grype's. The
        summary counted each as an advisory with no CVE id and listed none:
        "runs as root" became a number (found 2026-10-23)."""
        root = tmp_path / "ev"
        self._image(root)
        man = root / "20261022T100500Z-image" / "findings.json"
        rows = [
            *json.loads(man.read_text()),
            {"scanner": "dockle", "identity": "CIS-DI-0001:app", "severity": "medium",
             "title": "Create a user for the container", "path": "app",
             "detail": {"rule": "CIS-DI-0001", "evidence": "Last user should not be root"}},
            {"scanner": "dockle", "identity": "DKL-LI-0003:app", "severity": "low",
             "title": "Only put necessary files", "path": "app",
             "detail": {"rule": "DKL-LI-0003"}}]
        man.write_text(json.dumps(rows))
        m = self._model(root)
        im = m["images"][0]
        assert (im["rows"], im["other_advisories"]) == (4, 1), "dockle is not an advisory"
        assert "dockle" not in im["by_tool"] and im["listed_apart"] == {"dockle": 2}
        listed = [(f["source"], f["title"]) for f in m["scanner"]]
        assert listed == [("dockle", "Create a user for the container"),
                          ("dockle", "Only put necessary files")], listed
        md = squawk.report.share_markdown(m)
        assert "Create a user for the container" in md
        assert "listed with the scanner findings: 2 from dockle" in md
        page = squawk.report.share_html(m)
        assert "listed_apart" in page and "Also from this image" in page

    def test_without_feeds_exploitability_is_unknown_not_none(self, tmp_path):
        root = tmp_path / "ev"
        self._image(root)
        m = self._model(root)
        assert m["images"][0]["feeds"] is False
        md = squawk.report.share_markdown(m)
        assert "Exploitability unknown" in md and "not a statement that none" in md

    # --- the outputs ------------------------------------------------------------

    def test_nothing_personal_reaches_either_output(self, tmp_path):
        root = self._session(tmp_path)
        m = self._model(root)
        for text in (squawk.report.share_markdown(m), squawk.report.share_html(m)):
            for leak in ("/home/alice", "~/private", "alice", "box01", "corp-mail.net",
                         str(tmp_path)):
                assert leak not in text, leak
            assert "enum.py" in text

    def test_the_page_cannot_be_closed_from_the_evidence(self, tmp_path):
        root = tmp_path / "ev"
        note = self._note()
        note["title"] = "</script><script>alert(1)</script>"
        self._run(root, "20261022T100300Z-note", [note], service="note", scope="note",
                  target="http://127.0.0.1:8080")
        page = squawk.report.share_html(self._model(root))
        assert "</script><script>alert" not in page, "the evidence closed the data block"
        assert page.count("</script>") == 2, "only the page's own two blocks close"

    def test_the_page_makes_no_external_request(self, tmp_path):
        page = squawk.report.share_html(self._model(self._session(tmp_path)))
        for marker in ("http://", "https://"):
            hits = [i for i in range(len(page)) if page.startswith(marker, i)]
            for i in hits:
                assert page[i:i + 30].startswith(("http://127.0.0.1", "https://127.0.0.1")), \
                    page[i - 40:i + 60]

    # --- the CLI ------------------------------------------------------------------

    def _cli(self, *args):
        import subprocess
        return subprocess.run([sys.executable, ENTRY, "report", *args],
                              capture_output=True, text=True, timeout=120)

    def test_share_writes_both_files(self, tmp_path):
        root = self._session(tmp_path)
        out = tmp_path / "reports"
        res = self._cli("eng-1", "--share", "--out", str(out), "--evidence", str(root))
        assert res.returncode == 0, res.stderr
        assert sorted(p.name for p in out.iterdir()) == ["eng-1.html", "eng-1.md"]
        assert "3 distinct finding(s)" in res.stdout, res.stdout

    def test_one_format_writes_one_file(self, tmp_path):
        root = self._session(tmp_path)
        out = tmp_path / "reports"
        res = self._cli("eng-1", "--share", "--out", str(out), "--format", "md",
                        "--evidence", str(root))
        assert res.returncode == 0, res.stderr
        assert [p.name for p in out.iterdir()] == ["eng-1.md"]

    def test_out_inside_the_evidence_root_is_refused(self, tmp_path):
        root = self._session(tmp_path)
        before = sorted(os.listdir(root))
        res = self._cli("eng-1", "--share", "--out", str(root / "reports"),
                        "--evidence", str(root))
        assert res.returncode == 2 and "not evidence" in res.stderr, res.stderr
        # squawk.log is every command's own audit log in the evidence root,
        # written by a plain `report` too; no report file may appear there.
        after = [n for n in sorted(os.listdir(root)) if n != "squawk.log"]
        assert after == [n for n in before if n != "squawk.log"], after
        assert not (root / "reports").exists()

    def test_share_needs_an_out_directory(self, tmp_path):
        res = self._cli("eng-1", "--share", "--evidence", str(self._session(tmp_path)))
        assert res.returncode == 2 and "--out" in res.stderr

    def test_without_share_the_report_is_unchanged(self, tmp_path):
        root = self._session(tmp_path)
        res = self._cli("eng-1", "--evidence", str(root))
        assert res.returncode == 0
        assert res.stdout.startswith("# eng-1"), res.stdout[:80]


    # --- executive and engineer, CSV and PDF, and the Reports page ------------

    def test_the_executive_summary_leaves_out_the_engineering_parts(self, tmp_path):
        m = self._model(self._session(tmp_path))
        exe = squawk.report.share_html(m, audience="executive")
        eng = squawk.report.share_html(m)
        assert "<body data-audience='executive'>" in exe
        assert "<body data-audience='engineer'>" in eng
        assert "<title>Executive summary: eng-1</title>" in exe
        assert "body[data-audience=executive] .eng{display:none!important}" in exe
        # the parts an executive does not read are marked, on the body's rule
        for marked in ('<section class="eng"><div class="head"><h2>Findings from scanners',
                       '<section class="eng"><div class="head"><h2>What ran',
                       '<div class="eng" style="display:grid;gap:14px" id="reviewer">'):
            assert marked in exe, marked
        assert '"audience":"executive"' in exe and '"audience":"engineer"' in eng
        with pytest.raises(ValueError, match="audience"):
            squawk.report.share_html(m, audience="board")

    def test_the_executive_summary_is_not_markdown(self, tmp_path):
        root = self._session(tmp_path)
        with pytest.raises(ValueError, match="executive summary is a page"):
            squawk.report.write_share(str(root), "eng-1", str(tmp_path / "o"), "md",
                                      audience="executive")
        res = self._cli("eng-1", "--share", "--out", str(tmp_path / "o"), "--audience",
                        "executive", "--format", "both", "--evidence", str(root))
        assert res.returncode == 2 and "is a page" in res.stderr, res.stderr

    def test_the_csv_holds_each_finding_once_redacted(self, tmp_path):
        import csv as _csv
        import io
        root = self._session(tmp_path)
        self._image(root)
        self._feeds(root)
        man = root / "20261022T100500Z-image" / "manifest.json"
        data = json.loads(man.read_text())
        data["session"] = "eng-1"
        man.write_text(json.dumps(data))
        text = squawk.report.share_csv(
            str(root), "eng-1", squawk.report.Redactor(str(root), names=list(self.NAMES)))
        header, *body = list(_csv.reader(io.StringIO(text)))
        assert tuple(header) == squawk.report.CSV_COLUMNS
        rows = list(_csv.DictReader(io.StringIO(text)))
        kinds = [r["kind"] for r in rows]
        assert kinds == ["reviewer", "scanner", "scanner", "image", "image", "image"], kinds
        assert body[0][:3] == ["Any caller reads every tenant's records", "critical",
                               "check grants on read"], "finding, severity, fix first"
        images = {(r["rule"], r["cve"], r["kev"]) for r in rows if r["kind"] == "image"}
        assert images == {("CVE-2024-0001", "CVE-2024-0001", ""),
                          ("CVE-2024-0002", "CVE-2024-0002", "yes"),
                          ("GHSA-aaaa-bbbb-cccc", "", "")}, images
        crit = next(r for r in rows if r["rule"] == "CVE-2024-0001")
        assert crit["severity"] == "critical" and crit["source"] == "grype+trivy", (
            "one row, both sources")
        for leak in ("alice", "box01", "corp-mail.net", "/home/"):
            assert leak not in text, leak

    def test_an_image_row_names_the_upgrade_either_scanner_gave(self, tmp_path):
        import csv as _csv
        import io
        root = tmp_path / "ev"
        rows = [{"scanner": "trivy", "identity": "CVE-2024-9:idna:2.10", "severity": "high",
                 "title": "CVE-2024-9 in idna 2.10", "path": "img",
                 "detail": {"remediation": "No fixed version released yet"}},
                {"scanner": "grype", "identity": "CVE-2024-9:idna:2.10", "severity": "high",
                 "title": "CVE-2024-9 in idna 2.10", "path": "idna",
                 "detail": {"remediation": "Upgrade idna to 3.7",
                            "reference": "https://example.invalid/CVE-2024-9"}},
                {"scanner": "trivy", "identity": "CVE-2011-3374:apt:3.0.3", "severity": "low",
                 "title": "CVE-2011-3374 in apt 3.0.3", "path": "img",
                 "detail": {"remediation": "The distribution will not fix this"}}]
        self._run(root, "20261022T100500Z-image", rows, service="cargo", scope="image",
                  target="app:local")
        got = {r["finding"]: r for r in _csv.DictReader(io.StringIO(
            squawk.report.share_csv(str(root), "eng-1")))}
        assert got["CVE-2024-9 in idna 2.10"]["remediation"] == "Upgrade idna to 3.7"
        assert got["CVE-2024-9 in idna 2.10"]["reference"] == "https://example.invalid/CVE-2024-9"
        assert got["CVE-2011-3374 in apt 3.0.3"]["remediation"] == (
            "The distribution will not fix this")

    def test_a_finding_seen_again_shows_what_the_newest_run_recorded(self, tmp_path):
        root = tmp_path / "ev"
        old = self._scanner("DS-0002:Dockerfile")
        new = self._scanner("DS-0002:Dockerfile")
        new["detail"]["remediation"] = "Add a USER line"
        self._run(root, "20261022T100000Z", [old])
        self._run(root, "20261022T110000Z", [new])
        [row] = self._model(root)["scanner"]
        assert row["remediation"] == "Add a USER line" and row["runs"] == 2, row

    def test_an_image_scanned_twice_is_reported_once_from_its_newest_run(self, tmp_path):
        import csv as _csv
        import io
        root = tmp_path / "ev"
        row = {"scanner": "trivy", "identity": "CVE-2024-9999:idna:2.10", "severity": "high",
               "title": "CVE-2024-9999 in idna 2.10", "path": "img", "detail": {}}
        newer = dict(row, detail={"remediation": "Upgrade idna to 3.7"})
        for rid, rows in (("20261022T100500Z-image", [row]),
                          ("20261024T110500Z-image", [newer])):
            self._run(root, rid, rows, service="cargo", scope="image", target="app:local")
        m = self._model(root)
        assert len(m["images"]) == 1 and m["images"][0]["run"] == "20261024T110500Z-image"
        text = squawk.report.share_csv(str(root), "eng-1", today="2026-10-25")
        rows = [r for r in _csv.DictReader(io.StringIO(text)) if r["kind"] == "image"]
        # The clock starts at the first run that reported it, not the newest.
        assert rows == [{
            "finding": "CVE-2024-9999 in idna 2.10", "severity": "high",
            "remediation": "Upgrade idna to 3.7",
            "retest": "rebuild, then trivy image <image>: no CVE-2024-9999 for idna",
            "status": "open", "due": "2026-11-21", "first_seen": "2026-10-22",
            "decision": "due in 27 days", "where": "app:local", "source": "trivy",
            "rule": "CVE-2024-9999", "cve": "CVE-2024-9999", "kev": "", "kind": "image",
            "runs": "", "reference": "", "id": "CVE-2024-9999:idna@app:local"}], rows

    def test_the_engineering_report_shows_each_scanner_findings_fix(self, tmp_path):
        root = tmp_path / "ev"
        f = self._scanner("rules.no-guard:app/main.py:12")
        f["detail"]["remediation"] = "Add an authorization dependency"
        self._run(root, "20261022T100000Z", [f])
        m = self._model(root)
        assert m["scanner"][0]["remediation"] == "Add an authorization dependency"
        md = squawk.report.share_markdown(m)
        assert "  - Fix: Add an authorization dependency" in md
        assert ("  - Retest: `semgrep --config r/rules.no-guard --metrics=off "
                "<repo>/app/main.py: no result at line 12`") in md
        page = squawk.report.share_html(m)
        assert '"Fix: " + fix' in page and '"Retest: "' in page

    @pytest.mark.parametrize("finding,expected", [
        ({"scanner": "semgrep", "identity": "python.x.y:app/main.py:62", "path": "app/main.py",
          "detail": {"rule": "python.x.y", "line": 62}},
         "semgrep --config r/python.x.y --metrics=off <repo>/app/main.py: no result at line 62"),
        ({"scanner": "semgrep", "identity": "own-rules.no-authz:app/main.py:65",
          "path": "app/main.py", "detail": {"rule": "own-rules.no-authz", "line": 65}},
         "semgrep --config <your rules> --metrics=off <repo>/app/main.py: rule no-authz no "
         "longer fires at line 65"),
        ({"scanner": "bandit", "identity": "B501:app/main.py:62", "path": "app/main.py",
          "detail": {"rule": "B501", "line": 62}},
         "bandit -t B501 <repo>/app/main.py: no issue at line 62"),
        ({"scanner": "checkov", "identity": "CKV_AWS_17:infra/main.tf:aws_db_instance.docs",
          "path": "infra/main.tf", "detail": {"rule": "CKV_AWS_17"}},
         "checkov -f <repo>/infra/main.tf --check CKV_AWS_17: PASSED for aws_db_instance.docs"),
        ({"scanner": "hadolint", "identity": "DL3042:Dockerfile:abc", "path": "Dockerfile",
          "detail": {"rule": "DL3042"}}, "hadolint <repo>/Dockerfile: no DL3042"),
        ({"scanner": "dockle", "identity": "CIS-DI-0001:app", "path": "app",
          "detail": {"rule": "CIS-DI-0001"}},
         "dockle <image>: CIS-DI-0001 no longer listed (rebuild the image first)"),
        ({"scanner": "trivy", "identity": "CVE-2024-1:idna:2.10", "path": "img", "detail": {}},
         "rebuild, then trivy image <image>: no CVE-2024-1 for idna (it was 2.10)"),
        ({"scanner": "trivy", "identity": "AWS-0180:infra/terraform/main.tf",
          "path": "infra/terraform/main.tf", "detail": {"rule": "AWS-0180"}},
         "trivy config <repo>/infra/terraform: AWS-0180 not listed"),
        ({"scanner": "grype", "identity": "GHSA-x:requests:2.25.0", "path": "requests",
          "detail": {}}, "rebuild, then grype <image>: no GHSA-x for requests (it was 2.25.0)"),
        ({"scanner": "osv-scanner", "identity": "CVE-2023-1:PyPI:requests:2.25.0",
          "path": "requirements.txt", "detail": {"rule": "CVE-2023-1"}},
         "osv-scanner scan source -r <repo>: no CVE-2023-1 for requests (it was 2.25.0)"),
        ({"scanner": "osv-scanner", "identity": "CVE-2026-64847:PyPI:anyio:4.9.0",
          "path": "requirements.txt", "detail": {
              "rule": "CVE-2026-64847",
              "reference": "https://osv.dev/vulnerability/PYSEC-2026-4024"}},
         "osv-scanner scan source -r <repo>: no PYSEC-2026-4024 (CVE-2026-64847) for anyio "
         "(it was 4.9.0)"),
        ({"scanner": "zap", "identity": "10049:/:", "path": "/", "detail": {"rule": "10049"}},
         "squawk run liveprobe --target <url>: alert 10049 not raised for /"),
        ({"scanner": "something-new", "identity": "x", "path": "", "detail": {}},
         "re-run the service that found it: the finding is not in the newest run"),
    ])
    def test_every_scanner_finding_says_how_to_retest_it(self, finding, expected):
        assert squawk.report.retest_for(finding) == expected

    def test_a_finding_the_newest_run_no_longer_reports_is_marked(self, tmp_path):
        root = tmp_path / "ev"
        gone = self._scanner("rules.gone:app/main.py:1", title="Fixed since")
        stays = self._scanner("rules.stays:app/main.py:2", title="Still there")
        self._run(root, "20261022T100000Z", [gone, stays])
        self._run(root, "20261022T110000Z", [stays])
        # Read on a fixed day, like the class's other tests: with the real
        # date the finding first seen 2026-10-22 passes its deadline and reads
        # "overdue".
        rows = {r["title"]: r for r in self._model(root, today="2026-10-23")["scanner"]}
        assert rows["Still there"]["status"] == "open"
        assert rows["Fixed since"]["status"] == "fixed"
        assert rows["Fixed since"]["decision"] == (
            "not reported by run 20261022T110000Z (2026-10-22)")
        md = squawk.report.share_markdown(self._model(root, today="2026-10-23"))
        assert "**fixed** — not reported by run 20261022T110000Z (2026-10-22)" in md

    def test_a_note_carries_its_own_retest_and_references(self, tmp_path):
        root = tmp_path / "ev"
        note = self._note(sections={"hipaa": "Access control",
                                    "retest": "Walk the IDs again as tenant A: no CROSS line.",
                                    "references": "CWE-639; OWASP API1:2023"})
        self._run(root, "20261022T100300Z-note", [note], service="note", scope="note",
                  target="http://127.0.0.1:8080")
        [r] = self._model(root)["reviewer"]
        assert r["retest"] == "Walk the IDs again as tenant A: no CROSS line."
        assert r["references"] == "CWE-639; OWASP API1:2023"
        assert "retest" not in r["controls"] and "CWE" not in r["controls"], r["controls"]
        md = squawk.report.share_markdown(self._model(root))
        assert "**How to retest**" in md and "**References**" in md
        bare = tmp_path / "ev2"
        self._run(bare, "20261022T100300Z-note", [self._note()], service="note",
                  scope="note", target="http://127.0.0.1:8080")
        [b] = squawk.report.share_model(str(bare), "eng-1")["reviewer"]
        assert b["retest"] == squawk.report.NOTE_RETEST_FALLBACK

    def test_the_csv_carries_retest_and_status(self, tmp_path):
        import csv as _csv
        import io
        root = self._session(tmp_path)
        rows = list(_csv.reader(io.StringIO(squawk.report.share_csv(str(root), "eng-1"))))
        assert rows[0][:8] == ["finding", "severity", "remediation", "retest", "status",
                               "due", "first_seen", "decision"]
        scanner = [r for r in _csv.DictReader(io.StringIO(
            squawk.report.share_csv(str(root), "eng-1"))) if r["kind"] == "scanner"]
        assert scanner and all(r["retest"] and r["status"] and r["due"] and r["id"]
                               for r in scanner), scanner

    def test_a_note_retest_keeps_its_command_on_its_own_line_in_the_csv(self, tmp_path):
        import csv as _csv
        import io
        root = tmp_path / "ev"
        note = self._note(sections={"retest": "Read it again as tenant A:\ncurl -s <url>/d/2\n"
                                              "Fixed when: 404."})
        self._run(root, "20261022T100300Z-note", [note], service="note", scope="note",
                  target="http://127.0.0.1:8080")
        row = next(_csv.DictReader(io.StringIO(squawk.report.share_csv(str(root), "eng-1"))))
        assert row["retest"].split("\n") == ["Read it again as tenant A:", "curl -s <url>/d/2",
                                             "Fixed when: 404."]
        assert "\n" not in row["remediation"], "other columns stay one line"

    def test_a_reviewer_finding_keeps_its_number_when_another_is_recorded(self, tmp_path):
        root = tmp_path / "ev"
        high = dict(self._note(sev="high"), identity="note:x:edit", title="Edit anything")
        self._run(root, "20261022T100300Z-note", [high], service="note", scope="note",
                  target="http://127.0.0.1:8080")
        crit = dict(self._note(), identity="note:x:walk", title="Read anything")
        self._run(root, "20261022T110300Z-note", [crit], service="note", scope="note",
                  target="http://127.0.0.1:8080")
        rows = self._model(root)["reviewer"]
        assert [(x["id"], x["title"]) for x in rows] == [
            ("R2", "Read anything"), ("R1", "Edit anything")], (
            "most severe first, numbered as recorded")
        later = dict(self._note(), identity="note:x:deploy", title="Deploy anything")
        self._run(root, "20261022T120300Z-note", [later], service="note", scope="note",
                  target="http://127.0.0.1:8080")
        again = {x["title"]: x["id"] for x in self._model(root)["reviewer"]}
        assert again == {"Edit anything": "R1", "Read anything": "R2", "Deploy anything": "R3"}

    def test_a_cell_a_spreadsheet_would_run_is_stored_as_text(self):
        cell = squawk.report._cell
        assert cell('=HYPERLINK("http://x","y")') == "'=HYPERLINK(\"http://x\",\"y\")"
        assert [cell(v) for v in ("+1", "-1", "@SUM(A1)", "plain", 3, None)] == [
            "'+1", "'-1", "'@SUM(A1)", "plain", "3", ""]
        assert cell("two\nlines\ttab") == "two lines tab", "one line per cell"
        assert cell("run this:\n  =cmd  x\n\n-y", lines=True) == "run this:\n'=cmd x\n'-y", (
            "a kept line is guarded on its own")

    def test_csv_from_the_cli(self, tmp_path):
        root = self._session(tmp_path)
        out = tmp_path / "o"
        res = self._cli("eng-1", "--share", "--out", str(out), "--format", "csv",
                        "--evidence", str(root))
        assert res.returncode == 0, res.stderr
        assert (out / "eng-1-findings.csv").read_text().startswith(
            "finding,severity,remediation,")

    # -- the PDF, printed by a browser -------------------------------------- #

    @staticmethod
    def _browser(tmp_path, monkeypatch, body):
        """A stand-in browser on PATH that records its argv and does `body`."""
        script = tmp_path / "bin" / "chromium"
        script.parent.mkdir(exist_ok=True)
        script.write_text("#!/bin/sh\nprintf '%%s\\n' \"$@\" > %s\n%s\n"
                          % (tmp_path / "argv.txt", body))
        script.chmod(0o755)
        monkeypatch.setattr(squawk.report, "tool_path",
                            lambda name: str(script) if name == "chromium" else None)
        return tmp_path / "argv.txt"

    def test_the_pdf_is_printed_in_a_profile_of_its_own_and_never_unsandboxed(
            self, tmp_path, monkeypatch):
        argv_file = self._browser(tmp_path, monkeypatch, (
            'for a in "$@"; do case "$a" in --print-to-pdf=*) '
            'printf "%%PDF-1.4 stand-in" > "${a#--print-to-pdf=}";; esac; done'))
        out = tmp_path / "r.pdf"
        ok, detail = squawk.report.html_to_pdf("<html><body>x</body></html>", str(out))
        assert ok, detail
        assert out.read_bytes().startswith(b"%PDF-")
        argv = argv_file.read_text().split("\n")
        assert "--headless=new" in argv and "--disable-background-networking" in argv
        assert "--print-to-pdf=%s" % out in argv
        assert not [a for a in argv if "no-sandbox" in a]
        profile = next(a for a in argv if a.startswith("--user-data-dir="))
        src = next(a for a in argv if a.startswith("file://"))
        assert not os.path.exists(profile.split("=", 1)[1]), "its profile is deleted"
        assert not os.path.exists(src[len("file://"):]), "and the page it printed"

    def test_a_browser_that_writes_no_pdf_is_a_failure_with_its_reason(
            self, tmp_path, monkeypatch):
        self._browser(tmp_path, monkeypatch, "echo 'GPU process exited' >&2; exit 3")
        ok, detail = squawk.report.html_to_pdf("<p>x</p>", str(tmp_path / "r.pdf"))
        assert not ok and detail == "GPU process exited", detail

    def test_a_browser_with_no_sandbox_is_named_and_not_unsandboxed(
            self, tmp_path, monkeypatch):
        argv_file = self._browser(tmp_path, monkeypatch, (
            "echo '[1:1:FATAL:zygote_host_impl_linux.cc(130)] No usable sandbox! "
            "If you are running on Ubuntu 23.10+' >&2; exit 133"))
        ok, detail = squawk.report.html_to_pdf("<p>x</p>", str(tmp_path / "r.pdf"))
        assert not ok and "no usable sandbox" in detail and "--no-sandbox" in detail
        assert not [a for a in argv_file.read_text().split("\n") if "no-sandbox" in a]

    def test_no_browser_or_root_means_no_pdf_and_says_why(self, tmp_path, monkeypatch):
        monkeypatch.setattr(squawk.report, "tool_path", lambda name: None)
        ok, detail = squawk.report.html_to_pdf("<p>x</p>", str(tmp_path / "r.pdf"))
        assert not ok and "no headless Chromium" in detail and "print it to PDF" in detail
        self._browser(tmp_path, monkeypatch, "exit 0")
        monkeypatch.setattr(squawk.report, "running_as_root", lambda: True)
        ok, detail = squawk.report.html_to_pdf("<p>x</p>", str(tmp_path / "r.pdf"))
        assert not ok and "--no-sandbox" in detail, detail

    def test_against_the_real_chromium_the_summary_prints(self, tmp_path):
        if not squawk.report.pdf_browser() or squawk.core.running_as_root():
            pytest.skip("no headless Chromium here (or running as root); the PDF is "
                        "checked on a machine that has one")
        page = squawk.report.share_html(self._model(self._session(tmp_path)),
                                        audience="executive")
        out = tmp_path / "r.pdf"
        ok, detail = squawk.report.html_to_pdf(page, str(out))
        if not ok and "no usable sandbox" in detail:
            pytest.skip(detail)       # GitHub's Ubuntu runner: Chrome, no sandbox
        assert ok, detail
        assert out.read_bytes()[:5] == b"%PDF-" and out.stat().st_size > 1000

    def test_the_printed_engineering_report_shows_how_each_note_was_found(self, tmp_path):
        """On screen it is a details box to click open; paper cannot be clicked."""
        import shutil
        import subprocess
        if not squawk.report.pdf_browser() or squawk.core.running_as_root():
            pytest.skip("no headless Chromium here (or running as root)")
        if not shutil.which("pdftotext"):
            pytest.skip("no pdftotext to read the printed page back")
        root = tmp_path / "ev"
        self._run(root, "20261022T100300Z-note", [self._note()], service="note",
                  scope="note", target="http://127.0.0.1:8080")
        page = squawk.report.share_html(squawk.report.share_model(str(root), "eng-1"))
        out = tmp_path / "r.pdf"
        ok, detail = squawk.report.html_to_pdf(page, str(out))
        if not ok and "no usable sandbox" in detail:
            pytest.skip(detail)
        assert ok, detail
        text = subprocess.run(["pdftotext", str(out), "-"], capture_output=True,
                              text=True, check=True).stdout
        assert "enum.py" in text and "cross-tenant" in text, text[-1500:]

    # -- the Reports page ---------------------------------------------------- #

    def test_sessions_are_listed_newest_first_untagged_runs_left_out(self, tmp_path):
        root = self._session(tmp_path)
        got = squawk.report.sessions_of(str(root))
        assert [(s["session"], s["runs"], s["notes"]) for s in got] == [
            ("other-work", 1, 0), ("eng-1", 4, 1)], got

    def test_the_reports_page_and_its_downloads(self, tmp_path, monkeypatch):
        import urllib.request
        monkeypatch.setattr(squawk.report, "tool_path", lambda name: None)
        patch_web(monkeypatch, "pdf_browser", lambda: None)
        root = self._session(tmp_path)
        with _serve(str(root), str(tmp_path)) as base:
            code, body = _get(base + "/reports")
            assert code == 200 and "eng-1" in body and "PDF needs headless Chromium" in body
            assert "/report?session=eng-1&amp;audience=executive" in body
            code, body = _get(base + "/report?session=eng-1&audience=executive")
            assert code == 200 and "<body data-audience='executive'>" in body
            with urllib.request.urlopen(base + "/report.csv?session=eng-1", timeout=10) as r:
                assert r.headers["Content-Type"].startswith("text/csv")
                assert r.headers["Content-Disposition"] == (
                    'attachment; filename="eng-1-findings.csv"')
                assert r.read().decode("utf-8").startswith("finding,severity,remediation")
            code, body = _get(base + "/report.pdf?session=eng-1&audience=executive")
            assert code == 503 and "no headless Chromium" in body, body[:300]
            for bad in ("/report?session=../../etc/passwd&audience=engineer",
                        "/report?session=eng-1&audience=board",
                        "/report.csv?session=nobody"):
                assert _get(base + bad)[0] == 404, bad
        assert not (root / "reports").exists() and not list(root.glob("*.pdf"))


#: A risk acceptance as the report reads it back from a decision run.
_ACCEPTED = {"state": "risk accepted", "by": "Security Officer", "expires": "2027-01-31",
             "reason": "Behind the VPN until the guard ships.",
             "compensating_controls": "VPN only; access logged."}
#: A complete risk acceptance as a reviewer writes it.
_GOOD_DECISION = {"finding": "x", "state": "risk accepted", "by": "Security Officer",
                  "expires": "2027-01-31", "reason": "r", "compensating controls": "c"}


class TestRemediationDeadlines:
    """Every finding has a due date from a stated policy, and is closed only by a
    re-run that no longer reports it or by a sealed decision. HIPAA requires
    risks be reduced to a reasonable and appropriate level (164.308(a)(1)(ii)(B))
    and the documentation kept six years (164.316(b)(2)(i)); it sets no deadline,
    so the windows are policy and the report says where each one comes from."""
    _S = TestTheShareableReport
    NAMES = TestTheShareableReport.NAMES
    P = squawk.core.Profile("", "built-in", {}).remediation()

    def _run(self, *a, **k):
        return self._S._run(self, *a, **k)

    def _base(self, tmp_path):
        root = tmp_path / "ev"
        self._run(root, "20261022T100000Z",
                  [self._S._scanner(self, "rules.no-guard:app/main.py:12")])
        self._run(root, "20261022T100300Z-note", [self._S._note(self)], service="note",
                  scope="note", target="http://127.0.0.1:8080")
        return root

    def _cli(self, *args):
        import subprocess
        return subprocess.run([sys.executable, ENTRY, *args],
                              capture_output=True, text=True, timeout=120)

    @staticmethod
    def _utc_today(plus=0):
        import datetime
        now = datetime.datetime.now(datetime.timezone.utc).date()
        return (now + datetime.timedelta(days=plus)).isoformat()

    # -- the policy ----------------------------------------------------------- #

    def test_the_built_in_windows_say_where_each_comes_from(self):
        assert {k: v[0] for k, v in self.P.items()} == {
            "critical": 15, "high": 30, "medium": 90, "low": 180, "kev": 14,
            "accept_max_days": 365}
        src = squawk.report.REMEDIATION_SOURCES
        assert "164.308(a)(4)(ii)(C)(1)" in src["critical"] and "not final" in src["critical"]
        assert "(C)(2)" in src["high"] and src["medium"].startswith("Policy.")
        assert "BOD 26-04" in src["kev"]
        assert "164.308(a)(1)(ii)(B)" in squawk.report.REMEDIATION_BASIS
        assert "164.316(b)(2)(i)" in squawk.report.REMEDIATION_BASIS

    def test_a_profile_sets_its_own_windows_and_a_bad_one_is_refused_by_name(self, tmp_path):
        root = self._base(tmp_path)
        (root / "squawk.toml").write_text("[remediation]\ncritical = 7\n")
        p = squawk.core.load_profile(str(root)).remediation()
        assert p["critical"][0] == 7 and p["critical"][1].endswith("[remediation]")
        assert p["high"] == (30, "built-in")
        policy = {x["name"]: x for x in self._S._model(self, root)["sla"]["policy"]}
        assert policy["Critical"]["days"] == 7
        assert policy["Critical"]["source"] == "Set in this engagement's squawk.toml [remediation]."
        assert "(C)(2)" in policy["High"]["source"]
        for text, why in (("critcal = 7", "critcal is not a setting"),
                          ("critical = 0", "whole number of days"),
                          ('critical = "7"', "whole number of days")):
            (root / "squawk.toml").write_text("[remediation]\n%s\n" % text)
            with pytest.raises(squawk.core.ProfileError, match=why):
                squawk.core.load_profile(str(root))

    @pytest.mark.parametrize("sev,kev,expected", [
        ("high", False, (30, "high, 30 days")),
        ("critical", False, (15, "critical, 15 days")),
        ("medium", True, (14, "known exploited, 14 days")),
        ("critical", True, (14, "known exploited, 14 days")),
        ("info", False, (None, "no deadline: informational")),
        ("info", True, (14, "known exploited, 14 days")),
        ("unknown", False, (None, "no deadline until it is rated")),
    ])
    def test_a_finding_s_window(self, sev, kev, expected):
        assert squawk.report.due_window(sev, kev, self.P) == expected

    # -- where a finding stands ------------------------------------------------ #

    @pytest.mark.parametrize("decision,rescan,today,status,said", [
        (None, "", "2026-10-23", "open", "due in 29 days"),
        (None, "", "2026-11-25", "overdue", "4 days past due"),
        ({"state": "in progress", "by": "Platform team", "ticket": "SEC-1"}, "", "2026-10-23",
         "in progress", "in progress, Platform team, SEC-1; due in 29 days"),
        ({"state": "in progress", "by": "Platform team"}, "", "2026-11-25",
         "overdue", "in progress, Platform team; 4 days past due"),
        (_ACCEPTED, "", "2026-11-25", "risk accepted",
         "by Security Officer until 2027-01-31: Behind the VPN until the guard ships. "
         "Compensating controls: VPN only; access logged."),
        (dict(_ACCEPTED, expires="2026-11-01"), "", "2026-11-25", "overdue",
         "risk acceptance by Security Officer expired on 2026-11-01; 4 days past due"),
        ({"state": "false positive", "by": "AppSec", "reason": "Not reachable."}, "",
         "2026-10-23", "false positive", "by AppSec: Not reachable."),
        (None, "20261101T000000Z", "2026-12-01", "fixed",
         "not reported by run 20261101T000000Z (2026-11-01)"),
        (None, "20261130T000000Z", "2026-12-01", "fixed late",
         "not reported by run 20261130T000000Z (2026-11-30), 9 days after the due date"),
        (_ACCEPTED, "20261101T000000Z", "2026-12-01", "fixed",
         "not reported by run 20261101T000000Z (2026-11-01)"),
        ({"state": "fixed", "by": "Dev", "recorded_at": "20261101T090000Z"}, "",
         "2026-10-23", "open",
         "recorded fixed by Dev, but the newest run still reports it; due in 29 days"),
        ({"state": "fixed", "by": "Dev", "recorded_at": "20261101T090000Z"}, None,
         "2026-11-02", "fixed", "recorded fixed by Dev on 2026-11-01, with the retest evidence"),
    ])
    def test_where_a_finding_stands(self, decision, rescan, today, status, said):
        got = squawk.report.remediation_state("high", False, "20261022T100000Z", self.P,
                                              today, decision, rescan)
        assert (got["first_seen"], got["due"]) == ("2026-10-22", "2026-11-21")
        assert (got["status"], got["decision"]) == (status, said), got

    # -- a decision ------------------------------------------------------------ #

    @pytest.mark.parametrize("change,drop,problem", [
        ({"expiry": "2027-01-31"}, (), "'expiry' is not a field a decision has"),
        ({}, ("by",), "by is required and is empty"),
        ({"state": "accepted"}, (), "state 'accepted' is not one of"),
        ({}, ("compensating controls",), "needs a ## compensating controls section"),
        ({}, ("expires",), "a risk accepted decision needs expires"),
        ({"expires": "31/01/2027"}, (), "is not a date written YYYY-MM-DD"),
        ({"expires": "2026-10-23"}, (), "is not after today"),
        ({"expires": "2028-01-01"}, (), "more than 365 days away"),
        ({"state": "fixed"}, ("reason", "compensating controls"),
         "expires belongs to a risk acceptance, not to fixed"),
        ({"state": "fixed"}, ("expires", "reason", "compensating controls"),
         "a fixed decision needs a ## evidence section"),
    ])
    def test_a_decision_is_checked_before_it_is_kept(self, change, drop, problem):
        assert squawk.core.disposition_problems(_GOOD_DECISION, "2026-10-23") == []
        fields = {k: v for k, v in dict(_GOOD_DECISION, **change).items() if k not in drop}
        bad = squawk.core.disposition_problems(fields, "2026-10-23")
        assert any(problem in b for b in bad), bad

    def test_a_decision_is_recorded_sealed_and_read_by_every_report(self, tmp_path):
        import csv as _csv
        import io
        root = self._base(tmp_path)
        ids = squawk.report.tracked_keys(str(root), "eng-1")
        assert {"rules.no-guard:app/main.py:12", "note:x:walk-ids"} <= set(ids), ids
        until = self._utc_today(30)
        f = tmp_path / "decisions.txt"
        f.write_text("finding: rules.no-guard:app/main.py:12\nstate: risk accepted\n"
                     "by: Security Officer\nexpires: %s\n\n## reason\nBehind the VPN.\n\n"
                     "## compensating controls\nVPN only; access logged.\n---\n"
                     "finding: note:x:walk-ids\nstate: in progress\nby: Platform team\n"
                     "ticket: SEC-7\n" % until)
        res = self._cli("disposition", "eng-1", "--from", str(f), "--evidence", str(root))
        assert res.returncode == 0, res.stderr
        assert "Recorded 2 decision(s) for session eng-1" in res.stdout, res.stdout
        [run] = [d for d in root.iterdir() if (d / "dispositions.json").is_file()]
        assert "dispositions.json" in (run / "digest.json").read_text(), "the digest covers it"
        model = squawk.report.share_model(str(root), "eng-1", today="2026-10-23")
        [scan] = model["scanner"]
        [rev] = model["reviewer"]
        assert scan["status"] == "risk accepted" and "until %s" % until in scan["decision"]
        assert rev["status"] == "in progress" and "SEC-7" in rev["decision"]
        assert "eng-1" not in model["targets"], "a decision run is not a target"
        rows = {x["severity"]: x for x in model["sla"]["rows"]}
        assert rows["high"]["decided"] == 1 and rows["critical"]["open"] == 1, rows
        md = squawk.report.share_markdown(model)
        assert "## Remediation deadlines" in md and "**risk accepted** — by Security Officer" in md
        page = squawk.report.share_html(model, audience="executive")
        assert '<section><div class="head"><h2>Remediation deadlines</h2>' in page, (
            "the executive summary carries the deadlines")
        csv_rows = {r["id"]: r for r in _csv.DictReader(io.StringIO(
            squawk.report.share_csv(str(root), "eng-1")))}
        assert csv_rows["rules.no-guard:app/main.py:12"]["status"] == "risk accepted"
        assert "VPN only" in csv_rows["rules.no-guard:app/main.py:12"]["decision"]
        listed = self._cli("disposition", "eng-1", "--evidence", str(root))
        assert listed.returncode == 0 and "risk accepted" in listed.stdout
        assert "finding:" in listed.stdout, "with no --from it prints the template"

    def test_a_file_with_one_bad_decision_records_nothing(self, tmp_path):
        root = self._base(tmp_path)
        before = sorted(p.name for p in root.iterdir() if p.is_dir())
        f = tmp_path / "decisions.txt"
        f.write_text("finding: note:x:walk-ids\nstate: in progress\nby: Platform team\n---\n"
                     "finding: no-such-finding\nstate: in progress\nby: Platform team\n---\n"
                     "finding: note:x:walk-ids\nstate: false positive\nby: AppSec\n"
                     "## reason\nNo.\n")
        res = self._cli("disposition", "eng-1", "--from", str(f), "--evidence", str(root))
        assert res.returncode == 2
        assert "no finding 'no-such-finding' in session 'eng-1'" in res.stderr, res.stderr
        assert "block 3 decides the same finding as block 1" in res.stderr, res.stderr
        assert sorted(p.name for p in root.iterdir() if p.is_dir()) == before, (
            "no run was written")

    def test_a_later_decision_replaces_an_earlier_one_and_both_stay(self, tmp_path):
        root = self._base(tmp_path)
        first = tmp_path / "a.txt"
        first.write_text("finding: note:x:walk-ids\nstate: in progress\nby: Platform team\n")
        later = tmp_path / "b.txt"
        later.write_text("finding: note:x:walk-ids\nstate: false positive\nby: AppSec\n"
                         "## reason\nThe IDs walked were the caller's own.\n")
        for f in (first, later):
            res = self._cli("disposition", "eng-1", "--from", str(f), "--evidence", str(root))
            assert res.returncode == 0, res.stderr
        assert len([d for d in root.iterdir() if (d / "dispositions.json").is_file()]) == 2
        [rev] = squawk.report.share_model(str(root), "eng-1")["reviewer"]
        assert rev["status"] == "false positive", rev

    def test_a_decision_run_that_cannot_be_read_is_named(self, tmp_path):
        root = self._base(tmp_path)
        self._run(root, "20261022T110000Z-note", [], service="disposition", scope="note",
                  target="eng-1")
        model = squawk.report.share_model(str(root), "eng-1")
        assert model["sla"]["unreadable"] == ["20261022T110000Z-note"]
        assert "**Not applied:** the decisions in run(s) `20261022T110000Z-note`" in (
            squawk.report.share_markdown(model))

    # -- across engagements ---------------------------------------------------- #

    def test_the_clock_starts_at_the_first_run_on_the_target_not_the_session(self, tmp_path):
        """Opening a new session must not reset a deadline."""
        root = tmp_path / "ev"
        f = self._S._scanner(self, "rules.no-guard:app/main.py:12")
        self._run(root, "20261001T100000Z", [f], session="q3")
        self._run(root, "20261022T100000Z", [f])
        [row] = squawk.report.share_model(str(root), "eng-1", today="2026-11-05")["scanner"]
        assert (row["first_seen"], row["due"], row["status"]) == (
            "2026-10-01", "2026-10-31", "overdue"), row

    def test_a_decision_follows_its_finding_to_the_same_target_and_no_other(self, tmp_path):
        root = tmp_path / "ev"
        f = self._S._scanner(self, "rules.no-guard:app/main.py:12")
        self._run(root, "20261001T100000Z", [f], session="q3")
        self._run(root, "20261022T100000Z", [f])
        self._run(root, "20261022T100100Z", [f], session="elsewhere",
                  target="/home/alice/work/other-app")
        d = tmp_path / "d.txt"
        d.write_text("finding: rules.no-guard:app/main.py:12\nstate: false positive\n"
                     "by: AppSec\n## reason\nThe route is not mounted.\n")
        res = self._cli("disposition", "q3", "--from", str(d), "--evidence", str(root))
        assert res.returncode == 0, res.stderr
        # Read on a fixed day, like the class's other tests: with the real
        # date the open finding passes its deadline and reads "overdue",
        # whatever the decision code does.
        [same] = squawk.report.share_model(str(root), "eng-1", today="2026-10-23")["scanner"]
        [other] = squawk.report.share_model(str(root), "elsewhere",
                                            today="2026-10-23")["scanner"]
        assert same["status"] == "false positive" and "(decision run " in same["decision"]
        assert other["status"] == "open", "a decision never reaches another target"
        listed = self._cli("disposition", "eng-1", "--evidence", str(root))
        assert "false positive" in listed.stdout, listed.stdout

    def test_a_decision_with_nothing_to_file_it_under_writes_nothing(self, tmp_path):
        root = self._base(tmp_path)
        before = sorted(p.name for p in root.iterdir())
        with pytest.raises(ValueError, match="no targets and identities"):
            squawk.engine.write_disposition(
                str(root), "eng-1", [{"finding": "x", "state": "in progress", "by": "r"}], {})
        assert sorted(p.name for p in root.iterdir()) == before


class TestTheIntegrityLineCoversTheReportedRuns:
    """Both reports say whether the evidence was checked. They printed the last
    `squawk verify`'s status as it stood, with no date, whatever runs it had
    covered: found 2026-12-19, when both said `ok` from a verify nine days
    older than every run in the engagement. A run no verify has seen is not
    checked, and a report must not call it `ok`.

    The fixture's verify ran at 2026-12-10 20:51 UTC and covered the two older
    runs; the third was written after it."""

    OLD = ("20261201T100000Z-url", "20261202T100000Z-url")
    NEW = "20261219T233826Z-url"
    AT = "20261210T205105Z"

    def _run(self, root, rid, session="eng-1"):
        d = root / rid
        d.mkdir(parents=True)
        (d / "manifest.json").write_text(json.dumps({
            "run_id": rid, "session": session, "service": "recon", "scope": "url",
            "service_label": "Recon", "target": "http://192.0.2.18",
            "not_covered": "No active scan.", "ledger": [
                {"tool": "recon", "status": "ok", "detail": "1 finding(s)",
                 "coverage": {"examined": 3, "unit": "probes"}}]}))
        (d / "findings.json").write_text("[]")
        (d / "identities.json").write_text("{}")

    def _root(self, tmp_path, states=None, newer=True):
        root = tmp_path / "ev"
        for rid in self.OLD + ((self.NEW,) if newer else ()):
            self._run(root, rid)
        states = states or {}
        runs = [{"run_id": rid, "state": states.get(rid, "ok")} for rid in self.OLD]
        bad = sum(1 for r in runs if r["state"] != "ok")
        squawk.evidence.save_verify(str(root), {
            "at": self.AT, "status": "failed" if bad else "ok", "runs": runs,
            "total": len(runs), "summary": "%d run(s) verified unaltered since they "
            "were written; no decisions recorded." % len(runs)})
        return root

    def _report(self, root, capsys, *extra):
        rc = squawk.cli.main(["report", "eng-1", "--evidence", str(root), *extra])
        assert rc == 0
        return capsys.readouterr().out

    @staticmethod
    def _integrity(text):
        return text.split("## Evidence integrity", 1)[1].strip().split("\n\n")[0]

    def test_a_run_written_after_the_verify_is_not_called_ok(self, tmp_path, capsys):
        line = self._integrity(self._report(self._root(tmp_path), capsys))
        assert not line.startswith("`ok`"), line
        assert line.startswith("`not verified`"), line
        assert "2026-12-10 20:51 UTC" in line
        assert "1 of these 3 run(s)" in line and self.NEW in line

    def test_the_share_copy_says_the_same_in_its_header_and_its_section(
            self, tmp_path, capsys):
        out = tmp_path / "share"
        self._report(self._root(tmp_path), capsys, "--share", "--out", str(out),
                     "--format", "md")
        text = next(out.glob("*.md")).read_text()
        assert "evidence check: **ok**" not in text
        assert "evidence check: **not verified**" in text
        assert self._integrity(text).startswith("`not verified`")
        assert "This shows the evidence has not changed" not in text

    def test_the_web_share_page_carries_the_judged_result(self, tmp_path):
        root = self._root(tmp_path)
        with _serve(str(root), str(tmp_path)) as base:
            status, body = _get(base + "/report?session=eng-1")
        assert status == 200
        data = json.loads(body.split("id='report-data'>", 1)[1]
                          .split("</script>", 1)[0])
        assert data["verify"]["status"] == "not verified"
        assert self.NEW in data["verify"]["summary"]

    def test_every_run_covered_and_ok_reads_ok_with_its_date(self, tmp_path, capsys):
        line = self._integrity(self._report(self._root(tmp_path, newer=False), capsys))
        assert line.startswith("`ok`"), line
        assert "all 2 run(s)" in line and "2026-12-10 20:51 UTC" in line

    def test_a_covered_run_that_did_not_verify_fails_and_is_named(self, tmp_path, capsys):
        root = self._root(tmp_path, states={self.OLD[0]: "altered"}, newer=False)
        line = self._integrity(self._report(root, capsys))
        assert line.startswith("`failed`"), line
        assert self.OLD[0] in line and "altered" in line

    def test_no_verify_at_all_reads_never(self, tmp_path, capsys):
        root = self._root(tmp_path)
        os.remove(root / squawk.evidence.VERIFY_FILE)
        line = self._integrity(self._report(root, capsys))
        assert line.startswith("`never`"), line
        assert "3 run(s)" in line
