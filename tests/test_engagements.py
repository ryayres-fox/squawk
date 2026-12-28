"""Engagements: assigning runs, the engagement pages and a stopped run's place
in one.
"""

import argparse
import json
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from typing import ClassVar

import squawk

from support import (
    _f,
    _patch_all,
    _write_run,
)


class TestEngagements:
    """An engagement groups targets. A target's engagement is the first mapping
    assignment that matches it, else its run's `session` tag, else Unassigned —
    the mapping wins so a target can be reassigned without re-scanning, and each
    target lands in exactly one engagement."""

    E = squawk.engagements
    DATA: ClassVar[dict] = {"version": 1, "assignments": [
        {"engagement": "Acme", "match": ["acme-*", "*/acme-vuln"]},
        {"engagement": "Beacon", "match": ["beacon-*"]},
    ]}

    def _m(self, target, session=""):
        return {"target": target, "session": session, "service": "x", "scope": "y"}

    def test_mapping_matches_by_name_and_basename(self):
        assert self.E.engagement_for(self._m("acme-notes"), self.DATA) == "Acme"
        # a glob on the basename catches a full path, so /srv/acme-vuln maps too
        assert self.E.engagement_for(self._m("/srv/acme-vuln"), self.DATA) == "Acme"
        assert self.E.engagement_for(self._m("beacon-rehearsal:local"), self.DATA) == "Beacon"

    def test_mapping_wins_over_the_session_tag(self):
        # a run tagged for one engagement is shown under the mapping's, by design
        assert self.E.engagement_for(self._m("acme-notes", "Other"), self.DATA) == "Acme"

    def test_session_tag_is_the_fallback_then_unassigned(self):
        assert self.E.engagement_for(self._m("mystery", "Beacon"), self.DATA) == "Beacon"
        assert self.E.engagement_for(self._m("mystery"), self.DATA) == self.E.UNASSIGNED

    def test_first_matching_assignment_wins_so_membership_is_exactly_one(self):
        data = {"assignments": [
            {"engagement": "First", "match": ["acme-*"]},
            {"engagement": "Second", "match": ["acme-notes"]},
        ]}
        assert self.E.engagement_for(self._m("acme-notes"), data) == "First"

    def test_names_are_sorted_with_unassigned_last(self):
        mans = [self._m("beacon-x"), self._m("acme-notes"), self._m("nobody")]
        assert self.E.engagement_names(mans, self.DATA) == ["Acme", "Beacon", "Unassigned"]

    def test_group_by_engagement_buckets_and_keeps_order(self):
        mans = [self._m("acme-notes"), self._m("nobody"), self._m("acme-fixed")]
        groups = self.E.group_by_engagement(mans, self.DATA)
        assert list(groups) == ["Acme", "Unassigned"]
        assert [m["target"] for m in groups["Acme"]] == ["acme-notes", "acme-fixed"]
        assert [m["target"] for m in groups["Unassigned"]] == ["nobody"]

    def test_resolve_filter_is_case_insensitive_and_unknown_is_all(self):
        mans = [self._m("acme-notes")]
        assert self.E.resolve_engagement("acme", mans, self.DATA) == "Acme"
        assert self.E.resolve_engagement("", mans, self.DATA) is None
        assert self.E.resolve_engagement("ghost", mans, self.DATA) is None

    def test_missing_file_is_an_empty_mapping(self, tmp_path):
        data = self.E.load_engagements(str(tmp_path))
        assert data["assignments"] == []
        assert self.E.engagement_for(self._m("acme-notes"), data) == self.E.UNASSIGNED

    def test_assign_and_unassign_round_trip(self, tmp_path):
        root = str(tmp_path)
        self.E.assign(root, "Acme", ["acme-*", "acme-*"])   # dedups
        data = self.E.load_engagements(root)
        assert data["assignments"] == [{"engagement": "Acme", "match": ["acme-*"]}]
        assert self.E.engagement_for(self._m("acme-notes"), data) == "Acme"
        self.E.assign(root, "Acme", ["*/acme-vuln"])          # extends the same one
        assert self.E.load_engagements(root)["assignments"][0]["match"] == \
            ["acme-*", "*/acme-vuln"]
        self.E.unassign(root, ["acme-*", "*/acme-vuln"])      # empties -> dropped
        assert self.E.load_engagements(root)["assignments"] == []

    def test_assign_rejects_an_empty_name_or_no_patterns(self, tmp_path):
        with pytest.raises(ValueError):
            self.E.assign(str(tmp_path), "", ["x"])
        with pytest.raises(ValueError):
            self.E.assign(str(tmp_path), "Acme", [])

    def test_remove_engagement_unmaps_without_deleting_runs(self, tmp_path):
        root = str(tmp_path)
        self.E.assign(root, "Acme", ["acme-*"])
        self.E.assign(root, "Beacon", ["beacon-*"])
        self.E.remove_engagement(root, "Acme")
        names = [a["engagement"] for a in self.E.load_engagements(root)["assignments"]]
        assert names == ["Beacon"]            # only the target app's mapping is gone
        # a target that was mapped now falls back to Unassigned, nothing deleted
        m = {"target": "acme-notes", "session": "", "service": "x", "scope": "y"}
        assert self.E.engagement_for(m, self.E.load_engagements(root)) == self.E.UNASSIGNED

    def test_hide_and_unhide_a_report(self, tmp_path):
        root = str(tmp_path)
        assert self.E.hidden_reports(root) == set()
        self.E.hide_report(root, "old-session")
        assert self.E.hidden_reports(root) == {"old-session"}
        self.E.unhide_report(root, "old-session")
        assert self.E.hidden_reports(root) == set()
        with pytest.raises(ValueError):
            self.E.hide_report(root, "")

    def test_report_resolves_runs_by_engagement_not_only_the_tag(self, tmp_path):
        # a report of an engagement defined by the MAPPING (targets grouped
        # without a per-run session tag) still gathers those runs — so a report
        # and the Overview never disagree about what is in an engagement.
        import json
        root = str(tmp_path)
        for rid, target, session in (("20260101T000001Z", "acme-notes", ""),
                                      ("20260101T000002Z", "a-note", "Acme")):
            d = tmp_path / rid
            d.mkdir()
            (d / "manifest.json").write_text(json.dumps(
                {"run_id": rid, "service": "x", "scope": "image",
                 "target": target, "session": session}), encoding="utf-8")
            (d / "findings.json").write_text("[]", encoding="utf-8")
            (d / "identities.json").write_text("{}", encoding="utf-8")
        self.E.assign(root, "Acme", ["acme-*"])      # acme-notes is mapped, untagged
        got = {m["target"] for m in squawk.report.runs_for_session(root, "Acme")}
        assert got == {"acme-notes", "a-note"}         # mapped run + tagged note, both


class TestEngagementsInTheWebUI:
    """The engagement layer on the pages: the Overview groups its targets by
    engagement and scopes to one; the Estate scopes the same way. Scoping a page
    must hide the other engagement's targets, not merely relabel them."""

    def _estate(self, tmp_path):
        root = str(tmp_path)
        # image-scope targets are never "vanished" (no directory to be gone), so
        # they stay live in the estate without a real path on disk.
        _write_run(root, "20260101T000001Z", [_f("trivy", "CVE-1", "high")],
                   service="cargo", scope="image", target="acme-notes")
        _write_run(root, "20260101T000002Z", [_f("trivy", "CVE-2", "high")],
                   service="cargo", scope="image", target="beacon-x")
        squawk.engagements.assign(root, "Acme", ["acme-*"])
        squawk.engagements.assign(root, "Beacon", ["beacon-*"])
        return root

    def test_overview_groups_by_engagement_with_a_dropdown(self, tmp_path):
        h = squawk.web.view_overview(self._estate(tmp_path))
        assert "All engagements" in h          # the scope dropdown
        assert "Acme" in h and "Beacon" in h
        assert "acme-notes" in h and "beacon-x" in h

    def test_overview_scope_hides_the_other_engagement(self, tmp_path):
        h = squawk.web.view_overview(self._estate(tmp_path), "Acme")
        assert "scoped to" in h
        assert "acme-notes" in h
        assert "beacon-x" not in h           # the target row is gone, not relabelled

    def test_overview_unknown_scope_reads_as_all(self, tmp_path):
        h = squawk.web.view_overview(self._estate(tmp_path), "ghost")
        assert "scoped to" not in h and "beacon-x" in h

    def test_estate_scope_hides_the_other_engagement(self, tmp_path):
        root = self._estate(tmp_path)
        assert "All engagements" in squawk.web.view_estate(root, {})
        scoped = squawk.web.view_estate(root, {"engagement": "Acme"})
        assert "acme-notes" in scoped and "beacon-x" not in scoped

    def test_overview_is_an_engagement_overview_you_drill_into(self, tmp_path):
        root = self._estate(tmp_path)
        top = squawk.web.view_overview(root)
        assert ">Engagements</h3>" in top             # top level lists engagements
        assert "view targets &rarr;" in top           # a drill link per engagement
        # no targets are listed at the top level (above the recent-runs log)
        assert "acme-notes" not in top.split("Scan activity")[0]
        assert "<summary" in top and "Recent runs" in top    # recent runs folded away
        drilled = squawk.web.view_overview(root, "Acme")
        assert ">Targets by risk</h3>" in drilled and "acme-notes" in drilled

    def test_every_finding_page_carries_the_engagement_filter(self, tmp_path):
        root = self._estate(tmp_path)
        pages = {
            "overview": squawk.web.view_overview(root, "Acme"),
            "estate": squawk.web.view_estate(root, {"engagement": "Acme"}),
            "findings": squawk.web.view_findings(root, None, None, None, None, "Acme"),
            "priority": squawk.web.view_priority(root, None, "Acme"),
            "triage": squawk.web.view_triage(root, None, "Acme"),
            "intel": squawk.web.view_intel(root, None, "Acme"),
            "history": squawk.web.view_history(root, "Acme"),
            "checklist": squawk.web.view_checklist(root, "Acme"),
        }
        for name, html in pages.items():
            assert "name='engagement'" in html, "%s lost the engagement filter" % name

    def test_findings_offers_engagement_then_target(self, tmp_path):
        root = str(tmp_path)
        for rid, tgt in (("20260101T000001Z", "acme-notes"),
                         ("20260101T000002Z", "acme-fixed"),
                         ("20260101T000003Z", "beacon-x")):
            _write_run(root, rid, [_f("trivy", "CVE-%s" % rid, "high")],
                       service="cargo", scope="image", target=tgt)
        squawk.engagements.assign(root, "Acme", ["acme-*"])
        squawk.engagements.assign(root, "Beacon", ["beacon-*"])
        # scoped to Acme (2 targets) -> both dropdowns, target narrows the runs
        h = squawk.web.view_findings(root, None, None, None, None, "Acme", None)
        assert "name='engagement'" in h and "name='target'" in h
        assert "acme-notes" in h and "acme-fixed" in h
        scoped = squawk.web.view_findings(root, None, None, None, None,
                                          "Acme", "acme-notes")
        # the run picker now offers only acme-notes runs, not acme-fixed
        picker = scoped.split("name='run'")[1].split("</select>")[0]
        assert "acme-notes" in picker and "acme-fixed" not in picker


class TestEngagementsCli:
    """The `squawk engagements` subcommand edits the mapping file; the exit
    codes and the on-disk result are what a script and the web UI depend on."""

    def _ns(self, root, *engagements):
        return argparse.Namespace(evidence=root, engagements=list(engagements))

    def test_assign_list_unassign_round_trip(self, tmp_path, capsys):
        root = str(tmp_path)
        assert squawk.cli.cmd_engagements(self._ns(root, "assign", "Acme", "acme-*")) == 0
        assert squawk.cli.cmd_engagements(self._ns(root)) == 0          # list
        out = capsys.readouterr().out
        assert "Acme" in out and "acme-*" in out
        assert squawk.cli.cmd_engagements(self._ns(root, "unassign", "acme-*")) == 0
        assert squawk.engagements.load_engagements(root)["assignments"] == []

    def test_assign_needs_a_name_and_a_pattern(self, tmp_path):
        root = str(tmp_path)
        assert squawk.cli.cmd_engagements(self._ns(root, "assign", "OnlyName")) == 2

    def test_unknown_action_is_an_error(self, tmp_path):
        assert squawk.cli.cmd_engagements(self._ns(str(tmp_path), "frobnicate")) == 2

    def test_engagement_flag_is_an_alias_for_session(self):
        p = squawk.cli.build_parser()
        assert p.parse_args(["--run", "customs", "--engagement", "Acme",
                             "--repo", "/x"]).session == "Acme"
        assert p.parse_args(["--run", "customs", "--session", "Legacy",
                             "--repo", "/x"]).session == "Legacy"


class TestAStoppedRunStaysInItsEngagement:
    """An activeprobe started with `--session eng-1` and stopped with Ctrl-C
    was left out of `report eng-1` and its share copy without a word, so the
    target's injection testing read as never attempted. `started.json` did not
    carry the session, and the aborted manifest is built from it. A stopped run
    now belongs to its session, and both reports say it was stopped and why."""

    @staticmethod
    def _engagement(tmp_path, monkeypatch):
        """One finished run and one stopped run, both `--session eng-1`,
        through the real CLI. Returns (evidence root, stopped run's id)."""
        tmp = tmp_path / "t"
        tmp.mkdir()
        (tmp / "a.tf").write_text('resource "x" "y" {}\n', encoding="utf-8")
        root = str(tmp_path / "ev")
        _patch_all(monkeypatch, "tool_path", lambda name: "/usr/bin/" + name)
        monkeypatch.setattr(squawk.cli, "squawk_check", lambda _r, _m: [])
        _patch_all(monkeypatch, "run_cmd", lambda cmd, cwd, timeout, **_k: (
            0, json.dumps({"results": {"failed_checks": [], "passed_checks": [{"id": 1}]},
                           "summary": {"resource_count": 3},
                           "Results": [{"Target": "a.tf", "Misconfigurations": []}]}), ""))
        args = ["--run", "compliance", "--repo", str(tmp), "--evidence", root,
                "--session", "eng-1"]
        squawk.cli.main(args)
        time.sleep(1.1)                    # run ids are second-granular

        def ctrl_c(cmd, cwd, timeout, **_k):
            raise KeyboardInterrupt
        _patch_all(monkeypatch, "run_cmd", ctrl_c)
        assert squawk.cli.main(args) == 130, "a Ctrl-C ends the command with 130"
        stopped = [m for m in squawk.list_runs(root) if m.get("aborted")]
        assert len(stopped) == 1, stopped
        return root, str(stopped[0]["run_id"])

    def test_the_stopped_run_keeps_its_session(self, tmp_path, monkeypatch):
        root, rid = self._engagement(tmp_path, monkeypatch)
        man = json.load(open(os.path.join(root, rid, "manifest.json")))
        assert man.get("session") == "eng-1", man

    def test_the_report_names_the_stopped_run(self, tmp_path, monkeypatch):
        root, rid = self._engagement(tmp_path, monkeypatch)
        text, _n = squawk.report.report_markdown(root, "eng-1")
        assert rid in text, "the stopped run is missing from the report"
        assert "Stopped before it finished" in text and "KeyboardInterrupt" in text

    def test_the_share_copy_names_the_stopped_run(self, tmp_path, monkeypatch):
        root, rid = self._engagement(tmp_path, monkeypatch)
        model = squawk.report.share_model(root, "eng-1")
        text = squawk.report.share_markdown(model)
        assert rid in text, "the stopped run is missing from the share copy"
        assert "Stopped before it finished" in text and "KeyboardInterrupt" in text
        assert [x["run"] for x in model["stopped"]] == [rid]
        page = squawk.report.share_html(model)
        assert 'id="stoppedsec"' in page and rid in page, \
            "the HTML share copy does not carry the stopped run"
