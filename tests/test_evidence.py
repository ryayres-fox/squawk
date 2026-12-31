"""Evidence: tamper evidence, the locker, retention, remediation timelines and
run ids.
"""

import builtins
import hashlib
import json
import os
import shutil
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk

from support import _patch_all


class TestRemediationTimeline:
    """Phase 2's exit criterion, made a test: a finding fixed three runs ago
    shows resolved_on, reintroducing it flags a regression, and disabling a
    scanner produces silent, never resolved. Every run persists the timeline
    as of itself, and the record must equal a recomputation."""

    def _run(self, root, rid, present, tools_ok=("semgrep",), tools_gap=()):
        d = os.path.join(root, rid)
        os.makedirs(os.path.join(d, "raw"), exist_ok=True)
        ledger = [{"tool": t, "status": "ok", "detail": "", "evidence": "",
                   "coverage": {"examined": 3, "unit": "files", "skipped": 0,
                                "errors": 0, "note": ""}} for t in tools_ok]
        ledger += [{"tool": t, "status": "gap", "detail": "not found", "evidence": "",
                    "coverage": None} for t in tools_gap]
        finds = [{"scanner": t, "identity": i, "severity": "high", "title": i,
                  "path": "p", "detail": {}}
                 for t, ids in present.items() for i in ids]
        man = {"run_id": rid, "service": "customs", "scope": "repo", "target": "/x",
               "service_label": "Customs (repo)", "not_covered": "",
               "counts": {"total": len(finds), "excluded": 0}, "severities": {},
               "ledger": ledger}
        for name, o in (("manifest.json", man), ("identities.json", present),
                        ("findings.json", finds), ("digest.json", {"run_id": rid})):
            with open(os.path.join(d, name), "w") as fh:
                json.dump(o, fh)
        return man

    def _five_runs(self, root):
        self._run(root, "20260101T000000Z", {"semgrep": ["R:a.py:1", "R:b.py:2"]})
        self._run(root, "20260102T000000Z", {"semgrep": ["R:a.py:1"]})  # b fixed
        self._run(root, "20260103T000000Z", {"semgrep": []},
                  tools_ok=(), tools_gap=("semgrep",))  # scanner off: silent
        self._run(root, "20260104T000000Z", {"semgrep": ["R:a.py:1"]})  # still fixed
        self._run(root, "20260105T000000Z", {"semgrep": ["R:a.py:1", "R:b.py:2"]})  # b back
        return {m["run_id"]: m for m in squawk.list_runs(root)}

    def test_resolved_then_regressed_with_dates_and_silence(self, tmp_path):
        root = str(tmp_path / "ev")
        runs = self._five_runs(root)
        b = ("semgrep", "R:b.py:2")
        a = ("semgrep", "R:a.py:1")
        t2 = squawk.remediation_timeline(root, runs["20260102T000000Z"])
        assert t2[b]["status"] == "resolved" and t2[b]["resolved_on"] == "20260102T000000Z"
        t3 = squawk.remediation_timeline(root, runs["20260103T000000Z"])
        assert t3[a]["status"] == "open" and t3[a]["last_seen"] == "20260102T000000Z", \
            "a silent scanner resolves nothing and sees nothing"
        t4 = squawk.remediation_timeline(root, runs["20260104T000000Z"])
        assert t4[b]["status"] == "resolved" and t4[b]["resolved_on"] == "20260102T000000Z", \
            "fixed three runs ago keeps its date"
        t5 = squawk.remediation_timeline(root, runs["20260105T000000Z"])
        assert t5[b]["status"] == "regressed"
        assert t5[b]["regressed_on"] == "20260105T000000Z"
        assert t5[b]["resolved_on"] == "20260102T000000Z" and t5[b]["regressions"] == 1
        assert t5[b]["runs"] == 2 and t5[b]["first_seen"] == "20260101T000000Z"
        assert t5[a] == {"first_seen": "20260101T000000Z", "last_seen": "20260105T000000Z",
                         "runs": 4, "status": "open", "resolved_on": None,
                         "regressed_on": None, "regressions": 0}
        assert squawk.history_counts(t5) == {
            "open": 1, "resolved": 0, "regressed": 1, "unchecked": 0, "renamed": 0}

    def test_a_scanner_that_did_not_run_says_nothing_about_its_findings(self, tmp_path):
        root = str(tmp_path / "ev")
        self._run(root, "20260101T000000Z",
                  {"semgrep": ["R:a.py:1"], "trivy": ["CVE-1"]},
                  tools_ok=("semgrep", "trivy"))
        self._run(root, "20260102T000000Z", {"semgrep": ["R:a.py:1"], "trivy": []},
                  tools_ok=("semgrep",), tools_gap=("trivy",))
        t = squawk.remediation_timeline(root, squawk.list_runs(root)[0])
        assert t[("trivy", "CVE-1")]["status"] == "open", \
            "trivy did not run, so CVE-1 is not resolved"

    def test_a_run_persists_its_timeline_and_it_matches_recomputation(self, tmp_path):
        root = str(tmp_path / "ev")
        out = squawk.execute_service(squawk.SERVICES["selfaudit"], "host", root,
                                     os.getcwd())
        man = squawk.list_runs(root)[0]
        doc = squawk.load_history(man["_dir"])
        assert doc and doc["run_id"] == out["run_id"] and doc["schema"] == 1
        entries, persisted = squawk.history_entries(root, man)
        assert persisted
        recomputed = squawk.remediation_timeline(root, man)
        fields = ("status", "first_seen", "last_seen", "runs", "resolved_on",
                  "regressed_on", "regressions")
        assert {k: {f: v[f] for f in fields} for k, v in entries.items()} == recomputed, \
            "the record and the recomputation must agree"
        assert doc["counts"] == squawk.history_counts(recomputed)

    def test_an_older_run_without_the_file_is_reconstructed_and_says_so(self, tmp_path):
        root = str(tmp_path / "ev")
        self._run(root, "20260101T000000Z", {"semgrep": ["R:a.py:1"]})
        entries, persisted = squawk.history_entries(root, squawk.list_runs(root)[0])
        assert not persisted and entries[("semgrep", "R:a.py:1")]["status"] == "open"
        assert squawk.load_history(str(tmp_path / "nowhere")) is None

class TestRetention:
    """Evidence grows without bound and nothing trimmed it. The two rules that
    shape this: pruned evidence must never look like evidence that never
    existed, and nothing is edited, only added or removed."""

    def _mk(self, root, rid, target, idents, raw_bytes=150000):
        d = os.path.join(root, rid)
        os.makedirs(os.path.join(d, "raw"), exist_ok=True)
        finds = [{"scanner": "bandit", "identity": i, "severity": "high",
                  "title": i, "path": "p", "detail": {}} for i in idents]
        man = {"run_id": rid, "service": "baggage", "scope": "dir", "target": target,
               "service_label": "Baggage", "not_covered": "",
               "counts": {"total": len(finds), "excluded": 0}, "severities": {},
               "ledger": [{"tool": "bandit", "status": "ok", "detail": "",
                           "evidence": "raw/bandit.json",
                           "coverage": {"examined": 3, "unit": "files", "skipped": 0,
                                        "errors": 0, "note": ""}}]}
        for name, obj in (("manifest.json", man),
                          ("identities.json", {"bandit": list(idents)}),
                          ("findings.json", finds), ("digest.json", {"run_id": rid}),
                          ("history.json", {"schema": 1, "run_id": rid,
                                            "counts": {}, "entries": []})):
            with open(os.path.join(d, name), "w") as fh:
                json.dump(obj, fh)
        with open(os.path.join(d, "raw", "bandit.json"), "w") as fh:
            fh.write("y" * raw_bytes)
        return rid

    def _rid(self, now, days):
        return time.strftime("%Y%m%dT%H%M%SZ",
                             time.gmtime(now - days * 86400)) + "-dir"

    def _estate(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root, exist_ok=True)
        now = time.time()
        ids = {
            "ancient": self._mk(root, self._rid(now, 400), "/a", ["B:2"]),
            "old": self._mk(root, self._rid(now, 200), "/a", ["B:1"]),
            "recent": self._mk(root, self._rid(now, 10), "/a", ["B:1"]),
            "other_old": self._mk(root, self._rid(now, 300), "/b", ["B:9"]),
            "other_new": self._mk(root, self._rid(now, 1), "/b", ["B:9"]),
        }
        return root, now, ids

    def test_the_two_tiers_split_on_age(self, tmp_path):
        root, now, ids = self._estate(tmp_path)
        plan = squawk.plan_prune(root, trim_days=90, drop_days=365, now=now)
        assert [r["run_id"] for r in plan["drop"]] == [ids["ancient"]]
        assert sorted(r["run_id"] for r in plan["trim"]) == \
            sorted([ids["old"], ids["other_old"]])
        assert plan["reclaim"] > 0

    def test_the_newest_run_of_a_target_is_never_touched(self, tmp_path):
        root, now, ids = self._estate(tmp_path)
        plan = squawk.plan_prune(root, trim_days=0, drop_days=0, now=now)
        moved = {r["run_id"] for r in plan["trim"] + plan["drop"]}
        assert ids["recent"] not in moved and ids["other_new"] not in moved
        for r in plan["keep"]:
            if r["run_id"] in (ids["recent"], ids["other_new"]):
                assert "newest run of its target" in r["why"]

    def test_a_decision_blocks_removal_but_not_a_trim(self, tmp_path):
        """The ledger points at a run id, so dropping the run leaves it
        dangling. Trimming removes the scanner's output and the superseded
        timeline, neither of which a decision depends on."""
        root, now, ids = self._estate(tmp_path)
        squawk.record_decision(root, ids["ancient"], "/a", "baggage", "bandit",
                               "B", "reviewed", ["B:2"], by="t")
        plan = squawk.plan_prune(root, trim_days=90, drop_days=365, now=now)
        assert [r["run_id"] for r in plan["drop"]] == []
        row = next(r for r in plan["trim"] if r["run_id"] == ids["ancient"])
        assert "a triage decision was recorded against it" in row["why"]

    def test_a_baselined_finding_keeps_its_newest_evidence(self, tmp_path):
        root, now, ids = self._estate(tmp_path)
        os.makedirs(os.path.join(root, ".baselines"), exist_ok=True)
        with open(os.path.join(root, ".baselines", "baselines.json"), "w") as fh:
            json.dump({"repo": "x/y", "issue": 1, "synced_at": "n",
                       "scanners": {"bandit": {"status": "ok", "ids": ["B:2"],
                                               "names": 3}}}, fh)
        assert squawk.baseline_identity_set(root) == {"bandit": {"B:2"}}
        plan = squawk.plan_prune(root, trim_days=90, drop_days=365, now=now)
        assert [r["run_id"] for r in plan["drop"]] == [], \
            "the only run holding a baselined identity was removed"
        row = next(r for r in plan["trim"] if r["run_id"] == ids["ancient"])
        assert any("baseline" in w for w in row["why"])

    def _failed(self, root, rid, target):
        """A run of the same target whose scanner did not answer."""
        self._mk(root, rid, target, [])
        path = os.path.join(root, rid, "manifest.json")
        man = json.load(open(path))
        man["ledger"][0].update(status="gap", detail="timed out")
        with open(path, "w") as fh:
            json.dump(man, fh)
        return rid

    def test_the_last_run_that_got_an_answer_outlives_a_newer_one_that_did_not(
            self, tmp_path):
        """What is open on the target is what that run found. Prune removed it, so
        the findings were gone, and came back later as new, with a new deadline."""
        root = str(tmp_path / "ev")
        now = time.time()
        first, middle, good = [self._mk(root, self._rid(now, days), "/a", ["B:1"])
                               for days in (600, 500, 400)]
        self._failed(root, self._rid(now, 380), "/a")
        newest = self._failed(root, self._rid(now, 5), "/a")
        plan = squawk.plan_prune(root, trim_days=90, drop_days=365, now=now)
        kept = {r["run_id"]: r["why"] for r in plan["keep"] + plan["trim"]}
        assert kept[good] == [squawk.retention.LAST_ANSWER]
        assert kept[first] == [squawk.retention.FIRST_REPORT], "its deadline counts from here"
        assert middle in {r["run_id"] for r in plan["drop"]}
        squawk.apply_prune(plan)
        entry = squawk.remediation_timeline(root, squawk.list_runs(root)[0])[("bandit", "B:1")]
        assert squawk.list_runs(root)[0]["run_id"] == newest
        assert entry["status"] == "open" and entry["first_seen"][:8] == first[:8], entry

    def test_it_is_kept_for_each_scanner_and_only_while_it_is_the_last(self, tmp_path):
        root = str(tmp_path / "ev")
        now = time.time()
        old = self._mk(root, self._rid(now, 500), "/a", ["B:1"])
        self._mk(root, self._rid(now, 400), "/a", ["B:1"])
        self._mk(root, self._rid(now, 5), "/a", [])
        other = self._mk(root, self._rid(now, 450), "/b", ["B:1"])
        self._failed(root, self._rid(now, 5) + "-2", "/b")
        plan = squawk.plan_prune(root, trim_days=90, drop_days=365, now=now)
        dropped = {r["run_id"] for r in plan["drop"]}
        assert old in dropped, "a newer run answered, and found it fixed"
        assert other not in dropped, "another target's answer does not stand in for this one"

    def test_a_run_id_that_is_not_a_date_is_never_pruned(self, tmp_path):
        root, now, _ids = self._estate(tmp_path)
        odd = self._mk(root, "not-a-timestamp", "/c", ["B:5"])
        plan = squawk.plan_prune(root, trim_days=0, drop_days=0, now=now)
        assert odd not in {r["run_id"] for r in plan["trim"] + plan["drop"]}
        row = next(r for r in plan["keep"] if r["run_id"] == odd)
        assert any("does not parse" in w for w in row["why"])
        assert squawk.run_age_days({"run_id": "nope"}) is None

    def test_planning_changes_nothing_on_disk(self, tmp_path):
        root, now, _ids = self._estate(tmp_path)
        before = sorted((p, os.path.getsize(os.path.join(dp, p)))
                        for dp, _d, fs in os.walk(root) for p in fs)
        squawk.plan_prune(root, trim_days=0, drop_days=0, now=now)
        after = sorted((p, os.path.getsize(os.path.join(dp, p)))
                       for dp, _d, fs in os.walk(root) for p in fs)
        assert before == after, "the dry run touched the evidence"

    def test_a_trim_keeps_the_record_and_says_what_it_removed(self, tmp_path):
        root, now, ids = self._estate(tmp_path)
        plan = squawk.plan_prune(root, trim_days=90, drop_days=365, now=now)
        done = squawk.apply_prune(plan, by="tester")
        assert done["failed"] == [] and done["reclaimed"] > 0
        d = os.path.join(root, ids["old"])
        assert not os.path.exists(os.path.join(d, "raw"))
        assert not os.path.exists(os.path.join(d, "history.json"))
        for kept in ("manifest.json", "findings.json", "identities.json",
                     "digest.json"):
            assert os.path.exists(os.path.join(d, kept)), kept
        rec = squawk.prune_record(d)
        assert rec and rec["removed"] == ["raw", "history.json"]
        assert rec["by"] == "tester" and rec["at"]
        # nothing was edited: the manifest is unchanged, the record is a new file
        man = json.load(open(os.path.join(d, "manifest.json")))
        assert "pruned" not in man, "the manifest was edited rather than added to"
        assert not os.path.exists(os.path.join(root, ids["ancient"])), \
            "the run past the drop age is gone"

    def test_the_estate_still_reads_after_a_prune(self, tmp_path):
        root, now, ids = self._estate(tmp_path)
        squawk.apply_prune(squawk.plan_prune(root, 90, 365, now=now))
        runs = squawk.list_runs(root)
        assert len(runs) == 4, "a trimmed run stopped being a run"
        newest = next(m for m in runs if m["run_id"] == ids["recent"])
        assert squawk.remediation_timeline(root, newest), "the timeline broke"
        html = squawk.view_findings(root, ids["old"])
        assert "Traceback" not in html
        assert "Raw scanner output was removed from this run" in html, \
            "a trimmed run shows the same blank as a run that never had raw output"
        assert "tester" not in html  # no `by` was passed on this call
        fresh = squawk.view_findings(root, ids["recent"])
        assert "Raw scanner output was removed" not in fresh

    def test_prune_is_a_dry_run_unless_asked(self, tmp_path):
        root, now, _ids = self._estate(tmp_path)
        del now
        rc = squawk.main(["prune", "--evidence", root, "--trim-days", "0",
                          "--drop-days", "0"])
        assert rc == 0
        assert all(os.path.exists(os.path.join(root, n, "raw"))
                   for n in os.listdir(root)
                   if os.path.isdir(os.path.join(root, n))
                   and not n.startswith(".")), "the default run removed something"

    def test_prune_apply_removes_and_reports(self, tmp_path, capsys):
        root, _now, ids = self._estate(tmp_path)
        rc = squawk.main(["prune", "--evidence", root, "--apply",
                          "--trim-days", "30", "--drop-days", "365"])
        out = capsys.readouterr().out
        assert rc == 0, out
        assert "Trimmed" in out and "freed" in out
        assert not os.path.exists(os.path.join(root, ids["old"], "raw"))
        assert os.path.exists(os.path.join(root, ids["recent"], "raw"))

    def test_human_bytes_reads_like_a_size(self):
        assert squawk.human_bytes(0) == "0 B"
        assert squawk.human_bytes(1536) == "1.5 KiB"
        assert squawk.human_bytes(5 * 1024 ** 3).endswith("GiB")


class TestTamperEvidence:
    """Evidence is the product, so the claim it has to answer is "prove this was
    not edited after the fact". Every run hashes its own files and the run before
    it; every decision hashes the decision before it; `verify` walks both and
    names the first thing that does not hold. Three outcomes, never two — a run
    that could not be checked is neither a pass nor a failure."""

    def _run(self, root, rid, target="/repo/a", findings=None):
        """A run written the way the engine writes one: files first, digest last
        over what is actually on disk, then sealed."""
        d = os.path.join(root, rid)
        os.makedirs(os.path.join(d, "raw"), exist_ok=True)
        finds = findings if findings is not None else [
            {"scanner": "trivy", "identity": "trivy:CVE-2024-1000",
             "severity": "high", "title": "A vulnerable dependency",
             "path": "go.mod", "detail": {}}]
        man = {"schema_version": squawk.SCHEMA_VERSION, "run_id": rid,
               "service": "customs", "service_label": "Customs (repo)",
               "scope": "repo", "target": target, "not_covered": "",
               "counts": {"total": len(finds), "excluded": 0},
               "severities": {"high": len(finds)},
               "ledger": [{"tool": "trivy", "status": "ok", "detail": "",
                           "evidence": "raw/trivy.json", "coverage": None}]}
        for name, obj in (("manifest.json", man), ("findings.json", finds),
                          ("identities.json", {"trivy": [f["identity"] for f in finds]})):
            with open(os.path.join(d, name), "w") as fh:
                json.dump(obj, fh)
        with open(os.path.join(d, "raw", "trivy.json"), "w") as fh:
            fh.write('{"Results": []}')
        digest = {"schema_version": squawk.SCHEMA_VERSION, "run_id": rid,
                  "files": squawk.hash_run_files(d)}
        digest.update(squawk.chain_fields(root, rid))
        with open(os.path.join(d, "digest.json"), "w") as fh:
            json.dump(digest, fh, indent=2, sort_keys=True)
        squawk.seal_run(d)
        return d

    def _estate(self, root):
        os.makedirs(root, exist_ok=True)
        # A finding of its own, so retention can remove this run: the first run
        # to report one that a later run still holds is kept.
        self._run(root, "20260101T000000Z-aaa", "/repo/a", findings=[
            {"scanner": "trivy", "identity": "trivy:CVE-2024-0999", "severity": "high",
             "title": "One since fixed", "path": "go.mod", "detail": {}}])
        self._run(root, "20260102T000000Z-bbb", "/repo/b")
        self._run(root, "20260103T000000Z-ccc", "/repo/a")
        return root

    def _row(self, report, run_id):
        return next(r for r in report["runs"] if r["run_id"] == run_id)

    def _writable(self, path):
        """Tampering has to defeat the seal first, which is the point of it."""
        os.chmod(path, 0o600)

    # ---- the digest covers a real run ----------------------------------- #

    def test_a_real_run_digest_lists_every_file_and_the_hashes_match(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root, exist_ok=True)
        out = squawk.execute_service(squawk.SERVICES["selfaudit"], "host", root,
                                     str(tmp_path))
        run_dir = os.path.join(root, out["run_id"])
        digest = squawk.load_digest(run_dir)
        assert digest["schema_version"] == squawk.SCHEMA_VERSION
        on_disk = set(squawk.run_file_names(run_dir))
        assert on_disk and set(digest["files"]) == on_disk, \
            "the digest must cover every file in the run but itself"
        assert "manifest.json" in digest["files"] and "history.json" in digest["files"], \
            "history.json is written before the digest, so the digest covers it"
        for rel, want in digest["files"].items():
            got = squawk.sha256_file(os.path.join(run_dir, rel.replace("/", os.sep)))
            assert got == want, "%s does not match its recorded hash" % rel
        assert squawk.verify_root(root)["exit"] == 0

    def test_a_finished_run_is_sealed_read_only(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root, exist_ok=True)
        out = squawk.execute_service(squawk.SERVICES["selfaudit"], "host", root,
                                     str(tmp_path))
        run_dir = os.path.join(root, out["run_id"])
        for rel in [*squawk.run_file_names(run_dir), "digest.json"]:
            mode = os.stat(os.path.join(run_dir, rel.replace("/", os.sep))).st_mode & 0o777
            assert mode == 0o400, "%s is %o, not sealed" % (rel, mode)

    def test_every_folder_in_a_sealed_run_is_owner_only(self, tmp_path):
        """seal_run made files 0400 and left folders as the umask made them:
        under `umask 002` a note's run folder, and the `.hypothesis` cache
        schemathesis leaves in raw/, were drwxrwxr-x (found 2026-12-19). A
        folder anyone can write is one rename away from a different run."""
        d = tmp_path / "20260104T000000Z-url"
        old = os.umask(0o002)
        try:
            (d / "raw" / ".hypothesis" / "examples").mkdir(parents=True, mode=0o775)
            (d / "raw" / ".hypothesis" / "examples" / "a").write_text("x")
            (d / "manifest.json").write_text("{}")
        finally:
            os.umask(old)
        assert (d / "raw" / ".hypothesis").stat().st_mode & 0o777 == 0o775
        squawk.seal_run(str(d))
        for cur, _dirs, files in os.walk(d):
            assert os.stat(cur).st_mode & 0o777 == 0o700, "%s is %o" % (
                cur, os.stat(cur).st_mode & 0o777)
            for name in files:
                assert os.stat(os.path.join(cur, name)).st_mode & 0o777 == 0o400

    def test_an_aborted_run_gets_a_digest_too(self, tmp_path):
        """A run that never finished is still evidence, and evidence that
        cannot be verified is a gap."""
        root = str(tmp_path / "ev")
        d = os.path.join(root, "20260104T000000Z-ddd")
        os.makedirs(d)
        with open(os.path.join(d, "started.json"), "w") as fh:
            json.dump({"service": "customs", "target": "/repo/a",
                       "started_at": "20260104T000000Z"}, fh)
        assert squawk.record_aborted_run(d, "the server was stopped")
        digest = squawk.load_digest(d)
        assert digest["aborted"] and "manifest.json" in digest["files"]
        assert squawk.verify_run(root, "20260104T000000Z-ddd", {})["state"] == "ok"

    # ---- the chain across runs ------------------------------------------ #

    def test_three_runs_chain_in_order_across_two_targets(self, tmp_path):
        root = self._estate(str(tmp_path / "ev"))
        ids = ["20260101T000000Z-aaa", "20260102T000000Z-bbb", "20260103T000000Z-ccc"]
        assert squawk.load_digest(os.path.join(root, ids[0]))["prev_run"] is None
        for i in range(1, len(ids)):
            older, newer = ids[i - 1], ids[i]
            d = squawk.load_digest(os.path.join(root, newer))
            assert d["prev_run"] == older, "the chain is over the store, not one target"
            assert d["prev_digest_sha256"] == \
                squawk.sha256_file(os.path.join(root, older, "digest.json"))
        report = squawk.verify_root(root)
        assert report["status"] == "ok" and report["exit"] == 0
        assert report["counts"]["ok"] == 3

    def _overlapped(self, root):
        """Run aaa starts first and finishes after bbb. ccc comes last."""
        for rid in ("20260102T000000Z-bbb", "20260101T000000Z-aaa", "20260103T000000Z-ccc"):
            self._run(root, rid)
        return root

    def test_a_run_that_overlapped_another_is_linked_to(self, tmp_path):
        """The next run linked only to the newest by start time, so nothing
        named aaa and it could be deleted with every run still `ok`."""
        import shutil
        root = self._overlapped(str(tmp_path / "ev"))
        aaa = os.path.join(root, "20260101T000000Z-aaa")
        ccc = squawk.load_digest(os.path.join(root, "20260103T000000Z-ccc"))
        assert ccc["prev_run"] == "20260102T000000Z-bbb"
        assert ccc["also_follows"] == {
            "20260101T000000Z-aaa": squawk.sha256_file(os.path.join(aaa, "digest.json"))}
        assert squawk.verify_root(root)["status"] == "ok"
        shutil.rmtree(aaa)
        row = self._row(squawk.verify_root(root), "20260103T000000Z-ccc")
        assert row["state"] == "chain broken"
        assert "20260101T000000Z-aaa; that run is gone" in row["detail"]

    def test_it_is_linked_to_once(self, tmp_path):
        root = self._overlapped(str(tmp_path / "ev"))
        self._run(root, "20260104T000000Z-ddd")
        assert "also_follows" not in squawk.load_digest(
            os.path.join(root, "20260104T000000Z-ddd"))

    def test_a_rewritten_overlapped_run_breaks_the_link(self, tmp_path):
        root = self._overlapped(str(tmp_path / "ev"))
        path = os.path.join(root, "20260101T000000Z-aaa", "digest.json")
        self._writable(path)
        with open(path, "a") as fh:
            fh.write("\n")
        row = self._row(squawk.verify_root(root), "20260103T000000Z-ccc")
        assert row["state"] == "chain broken" and "does not match" in row["detail"]

    def test_an_overlapped_run_retention_removed_is_accounted_for(self, tmp_path):
        import shutil
        root = self._overlapped(str(tmp_path / "ev"))
        aaa = os.path.join(root, "20260101T000000Z-aaa")
        squawk.record_prune(root, "drop", "20260101T000000Z-aaa", "/repo/a",
                            digest_sha256=squawk.sha256_file(os.path.join(aaa, "digest.json")))
        shutil.rmtree(aaa)
        assert squawk.verify_root(root)["exit"] == 0

    def test_runs_in_order_need_no_extra_link(self, tmp_path):
        root = self._estate(str(tmp_path / "ev"))
        assert all("also_follows" not in squawk.load_digest(os.path.join(root, rid))
                   for rid in squawk.evidence.run_ids(root))

    def test_altering_one_byte_is_named_and_exits_one(self, tmp_path):
        root = self._estate(str(tmp_path / "ev"))
        victim = os.path.join(root, "20260102T000000Z-bbb", "findings.json")
        self._writable(victim)
        blob = json.load(open(victim))
        blob[0]["severity"] = "low"
        with open(victim, "w") as fh:
            json.dump(blob, fh)
        report = squawk.verify_root(root)
        row = self._row(report, "20260102T000000Z-bbb")
        assert row["state"] == "altered" and row["altered"] == ["findings.json"]
        assert report["exit"] == 1 and "1 altered" in report["summary"]

    def test_deleting_a_raw_file_is_missing_not_pruned(self, tmp_path):
        root = self._estate(str(tmp_path / "ev"))
        os.remove(os.path.join(root, "20260103T000000Z-ccc", "raw", "trivy.json"))
        report = squawk.verify_root(root)
        row = self._row(report, "20260103T000000Z-ccc")
        assert row["state"] == "missing" and row["missing"] == ["raw/trivy.json"]
        assert row["pruned"] == [], "nothing recorded its removal, so it is not pruned"
        assert report["exit"] == 1

    def test_planting_a_file_in_a_sealed_run_is_reported(self, tmp_path):
        root = self._estate(str(tmp_path / "ev"))
        with open(os.path.join(root, "20260102T000000Z-bbb", "raw", "planted.json"),
                  "w") as fh:
            fh.write("{}")
        report = squawk.verify_root(root)
        row = self._row(report, "20260102T000000Z-bbb")
        assert row["state"] == "extra" and row["extra"] == ["raw/planted.json"], \
            "evidence is written once: an addition after the digest is reported"
        assert report["exit"] == 1

    def test_deleting_a_run_in_the_middle_breaks_the_chain_and_names_it(self, tmp_path):
        root = self._estate(str(tmp_path / "ev"))
        shutil.rmtree(os.path.join(root, "20260102T000000Z-bbb"))
        report = squawk.verify_root(root)
        row = self._row(report, "20260103T000000Z-ccc")
        assert row["state"] == "chain broken"
        assert "20260102T000000Z-bbb" in row["detail"], \
            "the report has to name the run that is missing"
        assert report["exit"] == 1

    def test_a_run_written_before_hashes_is_unverifiable_not_ok(self, tmp_path):
        root = self._estate(str(tmp_path / "ev"))
        for rid in os.listdir(root):
            p = os.path.join(root, rid, "digest.json")
            self._writable(p)
            doc = json.load(open(p))
            for key in ("files", "schema_version", "prev_run", "prev_digest_sha256"):
                doc.pop(key, None)
            with open(p, "w") as fh:
                json.dump(doc, fh)
        report = squawk.verify_root(root)
        assert report["status"] == "unverifiable" and report["exit"] == 3, \
            "could not tell is not a pass"
        assert report["unverifiable"] == 3 and "3 run(s) were written" in report["summary"]

    def test_an_empty_root_is_unverifiable_not_verified(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root)
        report = squawk.verify_root(root)
        assert report["exit"] == 3 and "nothing was verified" in report["summary"]

    # ---- retention and the chain ---------------------------------------- #

    def test_a_pruned_run_keeps_the_chain_and_deleting_its_record_breaks_it(self, tmp_path):
        root = self._estate(str(tmp_path / "ev"))
        plan = squawk.plan_prune(root, trim_days=0, drop_days=0)
        dropped = [r["run_id"] for r in plan["drop"]]
        assert "20260101T000000Z-aaa" in dropped, "the oldest run is droppable"
        squawk.apply_prune(plan, by="test")
        report = squawk.verify_root(root)
        assert report["exit"] == 0, report["summary"]
        row = self._row(report, "20260102T000000Z-bbb")
        assert any("was removed by retention on" in n for n in row["notes"]), \
            "a removal that was recorded is a note, not a broken chain"
        os.remove(os.path.join(root, squawk.DROPPED_FILE))
        after = squawk.verify_root(root)
        assert after["exit"] == 1 and "chain broken" in \
            [r["state"] for r in after["runs"]], \
            "removing the record of a removal is exactly what the chain catches"

    def test_a_trimmed_run_reads_as_pruned_not_as_missing(self, tmp_path):
        root = self._estate(str(tmp_path / "ev"))
        plan = squawk.plan_prune(root, trim_days=0, drop_days=99999)
        squawk.apply_prune(plan, by="test")
        report = squawk.verify_root(root)
        assert report["exit"] == 0, report["summary"]
        trimmed = [r for r in report["runs"] if r["pruned"]]
        assert trimmed and all(r["state"] == "ok" for r in trimmed)
        assert "removed by retention" in trimmed[0]["detail"]

    # ---- the decisions ledger ------------------------------------------- #

    def _decide(self, root, n=3):
        for i in range(n):
            squawk.record_decision(root, "20260101T000000Z-aaa", "/repo/a", "customs",
                                   "trivy", "R%d" % i, "reviewed",
                                   ["trivy:R%d" % i], note="test fixture",
                                   by="reviewer-test", at="2026010%dT010000Z" % (i + 1))

    def test_three_decisions_chain_and_the_first_has_no_predecessor(self, tmp_path):
        root = str(tmp_path / "ev")
        self._decide(root)
        lines = open(squawk.ledger_path(root)).read().splitlines()
        assert json.loads(lines[0])["prev_sha256"] == ""
        for i in range(1, len(lines)):
            assert json.loads(lines[i])["prev_sha256"] == squawk.line_sha256(lines[i - 1])
        out = squawk.verify_ledger(root)
        assert out["state"] == "ok" and out["lines"] == 3 and out["head"]

    def test_editing_a_middle_line_names_the_line_that_changed(self, tmp_path):
        root = str(tmp_path / "ev")
        self._decide(root)
        p = squawk.ledger_path(root)
        lines = open(p).read().splitlines()
        ev = json.loads(lines[1])
        ev["status"] = "skipped"
        lines[1] = json.dumps(ev, sort_keys=True)
        open(p, "w").write("\n".join(lines) + "\n")
        out = squawk.verify_ledger(root)
        assert out["state"] == "broken" and out["broken_at"] == 3
        assert "line 2 was changed" in out["detail"], \
            "the edited line is line 2; line 3 is where it is detected"

    def test_removing_a_line_and_forging_one_both_break(self, tmp_path):
        root = str(tmp_path / "ev")
        self._decide(root)
        p = squawk.ledger_path(root)
        lines = open(p).read().splitlines()
        open(p, "w").write("\n".join([lines[0], lines[2]]) + "\n")
        assert squawk.verify_ledger(root)["state"] == "broken"
        forged = json.loads(lines[0])
        forged["status"] = "skipped"
        forged["prev_sha256"] = "0" * 64
        open(p, "w").write("\n".join([*lines, json.dumps(forged, sort_keys=True)]) + "\n")
        out = squawk.verify_ledger(root)
        assert out["state"] == "broken" and out["broken_at"] == 4

    def test_a_previous_head_catches_an_edit_to_the_newest_line(self, tmp_path):
        """A hash chain vouches for every line but its own last one. The head
        recorded by the previous verify is what closes that."""
        root = str(tmp_path / "ev")
        self._decide(root)
        head = squawk.verify_ledger(root)["head"]
        p = squawk.ledger_path(root)
        lines = open(p).read().splitlines()
        ev = json.loads(lines[-1])
        ev["note"] = "changed after the fact"
        lines[-1] = json.dumps(ev, sort_keys=True)
        open(p, "w").write("\n".join(lines) + "\n")
        assert squawk.verify_ledger(root)["state"] == "ok", \
            "on its own the chain cannot see this, which is why the head is kept"
        out = squawk.verify_ledger(root, since_head=head)
        assert out["state"] == "broken" and "newest decision" in out["detail"]

    def test_a_ledger_written_before_the_chain_is_unverifiable(self, tmp_path):
        root = str(tmp_path / "ev")
        self._decide(root, 1)
        p = squawk.ledger_path(root)
        ev = json.loads(open(p).read().strip())
        ev["v"] = 1
        ev.pop("prev_sha256")
        open(p, "w").write(json.dumps(ev, sort_keys=True) + "\n")
        out = squawk.verify_ledger(root)
        assert out["state"] == "unverifiable" and out["unverifiable"] == 1
        assert squawk.load_decisions(root), "an old line is still a decision"

    # ---- the command ----------------------------------------------------- #

    def test_verify_writes_its_result_and_the_exit_codes_are_three(self, tmp_path, capsys):
        root = self._estate(str(tmp_path / "ev"))
        assert squawk.main(["verify", "--evidence", root]) == 0
        out = capsys.readouterr().out
        assert "3 run(s) verified unaltered" in out
        assert "does not prove" in out, "the docs claim is on the command's own output"
        doc = squawk.load_verify(root)
        assert doc["status"] == "ok" and doc["at"] and doc["total"] == 3
        victim = os.path.join(root, "20260102T000000Z-bbb", "manifest.json")
        self._writable(victim)
        with open(victim, "a") as fh:
            fh.write(" ")
        assert squawk.main(["verify", "--evidence", root]) == 1
        assert "altered" in capsys.readouterr().out
        assert squawk.main(["verify", "--evidence", str(tmp_path / "nope")]) == 1

    def test_verify_json_is_one_document(self, tmp_path, capsys):
        root = self._estate(str(tmp_path / "ev"))
        assert squawk.main(["verify", "--evidence", root, "--json"]) == 0
        doc = json.loads(capsys.readouterr().out)
        assert doc["status"] == "ok" and len(doc["runs"]) == 3
        assert doc["ledger"]["state"] == "ok"

    def test_verify_is_a_subcommand_and_a_flag(self):
        assert squawk.cli._translate_argv(["verify", "--json"]) == ["--verify", "--json"]
        assert "verify" in squawk.SUBCOMMANDS

    # ---- the pages ------------------------------------------------------- #

    def test_healthz_says_never_verified_until_verify_runs(self, tmp_path):
        """Live through the running server, not read from source: a control in
        source that the handler does not serve is not a control."""
        import socket
        import threading
        import urllib.request
        from http.server import ThreadingHTTPServer
        root = self._estate(str(tmp_path / "ev"))
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        srv = ThreadingHTTPServer(("127.0.0.1", port),
                                  squawk.make_handler(root, str(tmp_path)))
        threading.Thread(target=srv.serve_forever, args=(0.02,), daemon=True).start()
        try:
            url = "http://127.0.0.1:%d/healthz" % port
            with urllib.request.urlopen(url, timeout=5) as r:
                health = json.loads(r.read().decode())
            assert health["verify_status"] == "never" and health["verified_at"] == "", \
                "a health document must never call an unrun check ok"
            assert "never verified" in squawk.view_overview(root)
            squawk.save_verify(root, squawk.verify_root(root))
            with urllib.request.urlopen(url, timeout=5) as r:
                health = json.loads(r.read().decode())
            assert health["verify_status"] == "ok" and health["verified_at"]
            html = squawk.view_overview(root)
            assert "Evidence verified" in html and "3 run(s) verified" in html
        finally:
            srv.shutdown()
            srv.server_close()

    def test_the_overview_flags_evidence_that_does_not_verify(self, tmp_path):
        root = self._estate(str(tmp_path / "ev"))
        shutil.rmtree(os.path.join(root, "20260102T000000Z-bbb"))
        squawk.save_verify(root, squawk.verify_root(root))
        html = squawk.view_overview(root)
        assert "the evidence does not verify" in html and "#integrity" in html
        assert "chain broken" in html


    # ---- the second pass: every way the first version could be fooled ---- #

    def test_a_run_whose_manifest_was_deleted_is_missing_not_gone(self, tmp_path):
        """The first version defined a run as "a directory with a manifest",
        so deleting the manifest made the run vanish from verify, the estate
        and the Overview, exit 0, with a note. A run is any directory that was
        ever a run, and its manifest is a file like any other."""
        root = self._estate(str(tmp_path / "ev"))
        victim = os.path.join(root, "20260102T000000Z-bbb", "manifest.json")
        self._writable(victim)
        os.remove(victim)
        report = squawk.verify_root(root)
        row = self._row(report, "20260102T000000Z-bbb")
        assert row["state"] == "missing" and "manifest.json" in row["missing"]
        assert report["exit"] == 1 and report["total"] == 3

    def test_a_forged_pruned_json_hides_nothing(self, tmp_path):
        """pruned.json sits inside the run after the digest was sealed, so it
        is exactly the file a forger would write. verify reads the chained
        retention record at the root instead, and only for the parts
        retention can actually trim."""
        root = self._estate(str(tmp_path / "ev"))
        d = os.path.join(root, "20260102T000000Z-bbb")
        self._writable(os.path.join(d, "findings.json"))
        os.remove(os.path.join(d, "findings.json"))
        with open(os.path.join(d, "pruned.json"), "w") as fh:
            json.dump({"schema": 1, "at": "x", "by": "x", "removed": ["findings.json"]}, fh)
        report = squawk.verify_root(root)
        row = self._row(report, "20260102T000000Z-bbb")
        assert row["state"] == "missing" and row["pruned"] == []
        assert report["exit"] == 1
        # And a retention record naming a part retention cannot trim is not a
        # record of a trim: findings.json stays missing.
        squawk.record_prune(root, "trim", "20260102T000000Z-bbb", "/repo/b",
                            parts=["findings.json"], by="forger")
        assert squawk.trimmed_parts(root) == {"20260102T000000Z-bbb": []}
        assert squawk.verify_root(root)["exit"] == 1

    def test_only_a_recorded_trim_reads_as_pruned(self, tmp_path):
        root = self._estate(str(tmp_path / "ev"))
        d = os.path.join(root, "20260102T000000Z-bbb")
        shutil.rmtree(os.path.join(d, "raw"))
        assert self._row(squawk.verify_root(root), "20260102T000000Z-bbb")["state"] == "missing"
        squawk.record_prune(root, "trim", "20260102T000000Z-bbb", "/repo/b",
                            parts=["raw"], by="retention")
        report = squawk.verify_root(root)
        row = self._row(report, "20260102T000000Z-bbb")
        assert row["state"] == "ok" and row["pruned"] == ["raw/trivy.json"]
        assert report["exit"] == 0
        assert [r["kind"] for r in report["pruned_runs"]] == ["trim"]

    def test_a_removal_record_is_listed_never_trusted_quietly(self, tmp_path):
        """A record of a removal is only as good as the machine that wrote it,
        so verify does two things with one: it checks the record's own chain,
        and it lists every removal by run, date and name so the reader can
        recognise the ones they did. A line appended by hand, outside the
        chain, is unverifiable, and says so."""
        root = self._estate(str(tmp_path / "ev"))
        victim = os.path.join(root, "20260102T000000Z-bbb")
        sha = squawk.digest_sha256(victim)
        with open(os.path.join(root, squawk.DROPPED_FILE), "a") as fh:
            fh.write(json.dumps({"run_id": "20260102T000000Z-bbb", "digest_sha256": sha,
                                 "at": "20260906T000000Z", "by": "someone"}) + "\n")
        shutil.rmtree(victim)
        report = squawk.verify_root(root)
        assert report["exit"] == 3, "an unchained record is not a pass"
        assert report["retention"]["state"] == "unverifiable"
        assert "retention record" in report["summary"]
        # A properly chained record is relied on, and still listed.
        os.remove(os.path.join(root, squawk.DROPPED_FILE))
        squawk.record_prune(root, "drop", "20260102T000000Z-bbb", "/repo/b",
                            digest_sha256=sha, by="retention")
        report = squawk.verify_root(root)
        assert report["exit"] == 0
        assert [(r["run_id"], r["by"]) for r in report["pruned_runs"]] == \
            [("20260102T000000Z-bbb", "retention")]
        assert "removed 1 run(s)" in report["summary"] and "not a proof" in report["summary"]

    def test_the_retention_record_is_chained(self, tmp_path):
        root = self._estate(str(tmp_path / "ev"))
        for rid in ("20260101T000000Z-aaa", "20260102T000000Z-bbb"):
            squawk.record_prune(root, "trim", rid, "/repo", parts=["raw"], by="r")
        assert squawk.verify_retention(root)["state"] == "ok"
        p = os.path.join(root, squawk.DROPPED_FILE)
        lines = open(p).read().splitlines()
        first = json.loads(lines[0])
        first["parts"] = ["raw", "history.json"]          # widened after the fact
        lines[0] = json.dumps(first, sort_keys=True)
        open(p, "w").write("\n".join(lines) + "\n")
        out = squawk.verify_retention(root)
        assert out["state"] == "broken" and "line 1 was changed" in out["detail"]
        assert squawk.verify_root(root)["exit"] == 1

    def test_the_previous_verify_anchors_the_newest_run(self, tmp_path):
        """Nothing in a hash chain vouches for its newest link: alter the
        newest run and rewrite its digest to match, and the chain agrees with
        itself. The previous verify recorded that digest, so the next one
        sees the rewrite. And a run seen then and gone now needs a retention
        record, or it is missing — not merely absent from a list."""
        root = self._estate(str(tmp_path / "ev"))
        first = squawk.verify_root(root)
        assert first["exit"] == 0 and len(first["digests"]) == 3
        squawk.save_verify(root, first)
        d = os.path.join(root, "20260103T000000Z-ccc")
        for name in ("findings.json", "digest.json"):
            self._writable(os.path.join(d, name))
        finds = json.load(open(os.path.join(d, "findings.json")))
        finds[0]["severity"] = "info"
        json.dump(finds, open(os.path.join(d, "findings.json"), "w"))
        digest = json.load(open(os.path.join(d, "digest.json")))
        digest["files"] = squawk.hash_run_files(d)
        json.dump(digest, open(os.path.join(d, "digest.json"), "w"), indent=2, sort_keys=True)
        second = squawk.verify_root(root)
        row = self._row(second, "20260103T000000Z-ccc")
        assert row["state"] == "altered" and "rewritten after the verify" in row["detail"]
        assert second["exit"] == 1 and second["previous_at"] == first["at"]
        # Deleted outright instead: still caught, by the same memory.
        shutil.rmtree(d)
        third = squawk.verify_root(root)
        row = self._row(third, "20260103T000000Z-ccc")
        assert row["state"] == "missing" and "nothing records its removal" in row["detail"]
        assert third["exit"] == 1

    def _newest_emptied(self, root: str) -> str:
        """The newest run's findings emptied, as a forger would to hide one."""
        d = os.path.join(root, "20260103T000000Z-ccc")
        for name in ("findings.json", "digest.json"):
            self._writable(os.path.join(d, name))
        json.dump([], open(os.path.join(d, "findings.json"), "w"))
        return d

    def test_a_removed_digest_is_tampering_not_an_unchecked_run(self, tmp_path):
        """Found 2026-12-18. A run with no digest.json read 'unverifiable, no
        digest.json', the words an unfinished run gets, and exit 3. The
        previous verify recorded that digest, so its removal is known: the
        run was altered and the exit is 1."""
        root = self._estate(str(tmp_path / "ev"))
        squawk.save_verify(root, squawk.verify_root(root))
        d = self._newest_emptied(root)
        os.remove(os.path.join(d, "digest.json"))
        report = squawk.verify_root(root)
        row = self._row(report, "20260103T000000Z-ccc")
        assert row["state"] == "altered", row
        assert "digest.json was removed after the verify" in row["detail"]
        assert "digest.json" in row["missing"]
        assert report["exit"] == 1

    def test_a_tampered_run_is_still_reported_by_the_verify_after_next(self, tmp_path):
        """Every verify is saved, failed or not. The record used to take each
        run's digest as it stood, so a rewritten digest became the new
        baseline, and a removed digest or a deleted run left the record
        altogether: one verify raised the alarm and the next forgot it. The
        first digest recorded for a run stays."""
        root = self._estate(str(tmp_path / "ev"))
        squawk.save_verify(root, squawk.verify_root(root))
        d = self._newest_emptied(root)
        digest = json.load(open(os.path.join(d, "digest.json")))
        digest["files"] = squawk.hash_run_files(d)
        json.dump(digest, open(os.path.join(d, "digest.json"), "w"), indent=2, sort_keys=True)
        for case in ("rewritten", "removed", "deleted"):
            if case == "removed":
                os.remove(os.path.join(d, "digest.json"))
            if case == "deleted":
                shutil.rmtree(d)
            squawk.save_verify(root, squawk.verify_root(root))
            again = squawk.verify_root(root)
            row = self._row(again, "20260103T000000Z-ccc")
            assert row["state"] in ("altered", "missing"), (case, row)
            assert again["exit"] == 1, case

    # Found 2026-12-18. A run written after a verify
    # with an id older than runs that verify saw, its digest built the way the
    # engine builds one, linked to the run before it: every digest checked
    # out, verify passed with exit 0, and the only sign was a note on the next
    # run, "the run before it is now ...".
    INSERTED = "20260101T120000Z-ins"

    def test_a_run_written_behind_a_verified_one_breaks_the_chain(self, tmp_path):
        root = self._estate(str(tmp_path / "ev"))
        squawk.save_verify(root, squawk.verify_root(root))
        self._run(root, self.INSERTED, "/repo/a", findings=[])
        report = squawk.verify_root(root)
        row = self._row(report, self.INSERTED)
        assert row["state"] == "chain broken", row
        assert "older than 20260103T000000Z-ccc" in row["detail"], row["detail"]
        assert "clock was behind" in row["detail"]
        assert report["exit"] == 1
        assert "1 chain broken" in report["summary"]

    def test_a_written_in_run_is_still_reported_by_the_verify_after_next(self, tmp_path):
        """The failed verify is saved and sees the run; the one after must not
        take that as the run having been there all along."""
        root = self._estate(str(tmp_path / "ev"))
        squawk.save_verify(root, squawk.verify_root(root))
        self._run(root, self.INSERTED, "/repo/a", findings=[])
        for _ in range(2):
            squawk.save_verify(root, squawk.verify_root(root))
        again = squawk.verify_root(root)
        assert self._row(again, self.INSERTED)["state"] == "chain broken"
        assert again["exit"] == 1

    def test_a_written_in_run_that_also_fails_keeps_both_reasons(self, tmp_path):
        """The worse state stays and the late arrival is a note, not lost."""
        root = self._estate(str(tmp_path / "ev"))
        squawk.save_verify(root, squawk.verify_root(root))
        d = self._run(root, self.INSERTED, "/repo/a", findings=[])
        self._writable(os.path.join(d, "findings.json"))
        with open(os.path.join(d, "findings.json"), "w") as fh:
            fh.write("[1]")
        row = self._row(squawk.verify_root(root), self.INSERTED)
        assert row["state"] == "altered", row
        assert any("written into the history" in n for n in row["notes"]), row["notes"]

    def test_runs_written_in_order_after_a_verify_are_not_flagged(self, tmp_path):
        """A run newer than all the verify saw, and a run that was unfinished
        when the verify listed it and finished after, are how Squawk writes."""
        root = self._estate(str(tmp_path / "ev"))
        slow = os.path.join(root, "20260102T120000Z-slow")
        os.makedirs(slow)
        with open(os.path.join(slow, "started.json"), "w") as fh:
            json.dump({"service": "customs", "target": "/repo/a"}, fh)
        squawk.save_verify(root, squawk.verify_root(root))
        self._run(root, "20260102T120000Z-slow", "/repo/a")
        self._run(root, "20260104T000000Z-ddd", "/repo/b")
        report = squawk.verify_root(root)
        assert report["exit"] == 0, [(r["run_id"], r["state"], r["detail"])
                                     for r in report["runs"]]

    def test_with_no_verify_before_it_an_older_run_is_only_noted(self, tmp_path):
        """Before any verify there is nothing to say a run came late."""
        root = self._estate(str(tmp_path / "ev"))
        self._run(root, self.INSERTED, "/repo/a", findings=[])
        report = squawk.verify_root(root)
        assert report["exit"] == 0

    def test_an_unfinished_run_is_unverifiable_not_ok(self, tmp_path):
        root = self._estate(str(tmp_path / "ev"))
        d = os.path.join(root, "20260104T000000Z-ddd")
        os.makedirs(os.path.join(d, "raw"))
        with open(os.path.join(d, "started.json"), "w") as fh:
            json.dump({"service": "customs", "target": "/repo/a"}, fh)
        report = squawk.verify_root(root)
        row = self._row(report, "20260104T000000Z-ddd")
        assert row["state"] == "unverifiable" and row["detail"].startswith("unfinished")
        assert report["exit"] == 3 and "never finished" in report["summary"]

    def test_verify_reports_progress_as_it_goes(self, tmp_path):
        root = self._estate(str(tmp_path / "ev"))
        seen = []
        squawk.verify_root(root, progress=seen.append)
        assert [r["run_id"][-3:] for r in seen] == ["aaa", "bbb", "ccc"]

    def test_the_command_lists_what_it_relied_on(self, tmp_path, capsys):
        root = self._estate(str(tmp_path / "ev"))
        assert squawk.main(["verify", "--evidence", root]) == 0
        out = capsys.readouterr().out
        assert "Previous : none" in out
        plan = squawk.plan_prune(root, trim_days=0, drop_days=0)
        squawk.apply_prune(plan, by="reviewer-test")
        assert squawk.main(["verify", "--evidence", root]) == 0
        out = capsys.readouterr().out
        assert "Previous : " in out and "none" not in out.split("Previous :")[1].split("\n")[0]
        assert "Relied on" in out and "removed 20260101T000000Z-aaa by reviewer-test" in out

    def test_the_sweep_survives_a_sealed_run_with_no_manifest(self, tmp_path):
        """Found by the review: deleting a manifest made the start-up sweep
        try to write an 'aborted' digest over the sealed 0400 one, and the
        server died after printing 'is up'."""
        root = str(tmp_path / "ev")
        os.makedirs(root)
        out = squawk.execute_service(squawk.SERVICES["selfaudit"], "host", root,
                                     str(tmp_path))
        d = os.path.join(root, out["run_id"])
        self._writable(os.path.join(d, "manifest.json"))
        os.remove(os.path.join(d, "manifest.json"))
        old = time.time() - 4 * 3600
        os.utime(os.path.join(d, "started.json"), (old, old))
        assert squawk.record_aborted_run(d, "sweep") is False
        assert squawk.record_aborted_runs(root, "sweep", older_than=1) == []
        assert self._row(squawk.verify_root(root), out["run_id"])["state"] == "missing"


class TestRunsDoNotCollide:
    """Two runs of one scope in one second used to share a directory: both
    reported success and the second silently overwrote the first. Reproduced
    with two real self-audits started together. The directory is now claimed
    with an exclusive mkdir."""

    def test_claim_run_dir_never_hands_out_the_same_directory(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root)
        ids = [squawk.claim_run_dir(root, "host")[0] for _ in range(3)]
        assert len(set(ids)) == 3 and all(os.path.isdir(os.path.join(root, i)) for i in ids)
        assert ids == sorted(ids), "later claims sort later, so the chain order holds"
        assert all(squawk.run_age_days({"run_id": i}) is not None for i in ids), \
            "every reader of a run id parses only its leading timestamp"

    def test_two_real_runs_started_together_leave_two_runs(self, tmp_path):
        import threading
        root = str(tmp_path / "ev")
        os.makedirs(root)
        got = []
        gate = threading.Barrier(2)

        def go():
            gate.wait()
            got.append(squawk.execute_service(squawk.SERVICES["selfaudit"], "host",
                                              root, str(tmp_path))["run_id"])
        ts = [threading.Thread(target=go) for _ in range(2)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        assert len(set(got)) == 2, got
        assert len(squawk.list_runs(root)) == 2
        assert squawk.verify_root(root)["exit"] == 0


class TestWatchingAScanIsCheap:
    """Field report, 2026-09-07: the host got sluggish while the job page
    tracked a probe. The page reloads itself, and every reload counted the
    runs by parsing every manifest in the store — dozens of JSON documents
    for one number in the top bar, several times a minute."""

    def test_counting_runs_does_not_read_a_single_manifest(self, tmp_path, monkeypatch):
        root = tmp_path / "ev"
        for i in range(5):
            d = root / ("2026090%dT000000Z" % i)
            d.mkdir(parents=True)
            (d / "manifest.json").write_text('{"run_id": "x"}')
        (root / "feeds").mkdir()          # not a run: no manifest
        (root / "squawk.toml").write_text("")
        assert squawk.count_runs(str(root)) == 5
        assert squawk.count_runs(str(tmp_path / "nope")) == 0

        opened = []
        real_open = builtins.open

        def watch(path, *a, **kw):
            opened.append(str(path))
            return real_open(path, *a, **kw)
        monkeypatch.setattr(builtins, "open", watch)
        squawk.count_runs(str(root))
        assert [p for p in opened if p.endswith("manifest.json")] == [], opened

    def test_it_agrees_with_the_slow_way(self, tmp_path):
        root = tmp_path / "ev"
        (root / "run1").mkdir(parents=True)
        (root / "run1" / "manifest.json").write_text('{"run_id": "run1"}')
        (root / "run1" / "findings.json").write_text("[]")
        (root / "run1" / "identities.json").write_text("{}")
        (root / "broken").mkdir()
        (root / "broken" / "manifest.json").write_text("{not json")
        # list_runs drops the unreadable one; the count is of runs on disk, and
        # says so — a run whose manifest will not parse is still a directory
        # that exists, and the top bar is a count, not a verdict
        assert squawk.count_runs(str(root)) == 2
        assert len(squawk.list_runs(str(root))) == 1

    def test_a_long_scan_backs_off_its_own_reloads(self):
        """Two seconds is right while an operator is watching closely; twelve
        hundred full renders over a forty-minute probe is not.

        Asserted over the numbers the function returns. The earlier version
        searched the handler's SOURCE for `job.elapsed() < 30`, which a comment
        satisfies and which says nothing about the interval the page carries.
        """
        interval = squawk.web.reload_interval
        assert interval(0) == 2 and interval(29.9) == 2
        assert interval(30) == 5 and interval(299) == 5
        assert interval(300) == 15 and interval(4000) == 15
        assert interval(0) < interval(60) < interval(3600), \
            "the beat has to slow down, not merely change"


class TestTheEvidenceLocker:
    """A finding an operator found, recorded so a report can be written from it
    months later — and so a reader can tell it from a scanner's.

    The whole tool rests on one asymmetry: a scanner's finding comes with a
    denominator, and a person's comes with an account of how they found it.
    Rendering them identically would be the same lie as a scan that did not run
    reading like a clean one, so `scanner` is `operator` and every surface says
    so.
    """

    FILLED = ("title: IDOR on /api/user/{id}\n"
              "severity: high\n"
              "\n"
              "## how found\n"
              "curl -s http://10.10.1.5/api/user/2 -H 'Cookie: session=abc'\n"
              "\n"
              "## evidence\n"
              "returned another user's email address\n"
              "\n"
              "## impact\n"
              "any account's details, unauthenticated\n")

    # --- the template and its parser ---------------------------------------

    def test_a_heading_is_not_read_as_a_comment(self):
        """Both start with `#`. The first version checked the comment first and
        swallowed every section, so every line of a filled-in note was read as
        a field — `curl -s http` became a key."""
        f = squawk.parse_note(self.FILLED)
        assert f["how found"].startswith("curl -s"), f
        assert "curl -s http" not in f, "a section body was read as a field"

    def test_a_colon_inside_a_section_stays_in_the_section(self):
        """`Cookie: session=abc` is evidence, not a field."""
        f = squawk.parse_note(self.FILLED)
        assert "Cookie: session=abc" in f["how found"]

    def test_the_empty_template_is_refused_with_every_reason_at_once(self):
        """One editor round trip per mistake is how somebody ends up keeping
        the note in a text file instead."""
        bad = squawk.note_problems(squawk.parse_note(squawk.NOTE_TEMPLATE))
        assert len(bad) == 3, bad
        assert any("title" in b for b in bad)
        assert any("severity" in b for b in bad)
        assert any("how found" in b for b in bad)

    def test_how_found_is_required(self):
        """A finding with no account of how it was found is an assertion."""
        f = squawk.parse_note("title: x\nseverity: high\n")
        assert any("how found" in b for b in squawk.note_problems(f))

    def test_an_invented_severity_is_refused(self):
        f = squawk.parse_note("title: x\nseverity: catastrophic\n"
                              "## how found\nran it\n")
        assert any("catastrophic" in b for b in squawk.note_problems(f))

    def test_the_identity_is_stable_across_sessions(self):
        """Two recordings of the same thing must diff to nothing, or every
        session reports its own findings as new."""
        a = squawk.slug("IDOR on /api/user/{id}")
        b = squawk.slug("IDOR on /api/user/{id}")
        assert a == b == "idor-on-api-user-id"

    # --- writing one --------------------------------------------------------

    def _write(self, tmp_path, session="thm-blue", attach=None):
        return squawk.engine.write_note(
            str(tmp_path / "ev"), "10.10.1.5",
            squawk.parse_note(self.FILLED),
            attachments=attach, session=session)

    def test_a_note_written_under_a_loose_umask_is_owner_only(self, tmp_path):
        """A scan's run folder is chmodded 0700 when it starts; a note's was
        not, so on a box with `umask 002` the note's folder was drwxrwxr-x
        (found 2026-12-19, and on 0.15.0 in a throwaway root)."""
        src = tmp_path / "proof.txt"
        src.write_text("seen")
        old = os.umask(0o002)
        try:
            out = self._write(tmp_path, attach=[str(src)])
        finally:
            os.umask(old)
        d = out["run_dir"]
        assert os.stat(d).st_mode & 0o777 == 0o700
        assert os.stat(os.path.join(d, "attachments")).st_mode & 0o777 == 0o700

    def test_a_note_is_a_sealed_run_like_any_other(self, tmp_path):
        out = self._write(tmp_path)
        d = out["run_dir"]
        for name in ("manifest.json", "findings.json", "digest.json",
                     "identities.json"):
            assert os.path.isfile(os.path.join(d, name)), name

    def test_the_finding_says_a_person_recorded_it(self, tmp_path):
        out = self._write(tmp_path)
        f = json.load(open(os.path.join(out["run_dir"], "findings.json")))[0]
        assert f["scanner"] == "operator", f
        assert f["detail"]["source"] == "operator"
        assert f["detail"]["how_found"].startswith("curl -s")

    def test_a_note_claims_no_coverage_and_says_so(self, tmp_path):
        """The invariant, applied to itself: a note enumerates nothing, so the
        absence of other findings beside it means nothing."""
        out = self._write(tmp_path)
        man = json.load(open(os.path.join(out["run_dir"], "manifest.json")))
        assert man["ledger"][0]["coverage"] is None
        nc = man["not_covered"].lower()
        assert "not a scan" in nc and "denominator" in nc, nc

    def test_an_incomplete_note_writes_nothing_at_all(self, tmp_path):
        """Refused rather than written half-empty — there must be no run
        directory left behind to explain away."""
        root = str(tmp_path / "ev")
        with pytest.raises(ValueError):
            squawk.engine.write_note(root, "10.10.1.5",
                                     squawk.parse_note("title: x\n"))
        assert not os.path.isdir(root) or not [
            d for d in os.listdir(root) if d.startswith("2026")]

    def test_the_session_is_recorded(self, tmp_path):
        out = self._write(tmp_path, session="thm-blue")
        man = json.load(open(os.path.join(out["run_dir"], "manifest.json")))
        assert man["session"] == "thm-blue"

    def test_no_session_is_an_empty_string_not_a_missing_field(self, tmp_path):
        """A report has to be able to say which runs carried no session rather
        than sweeping them in."""
        out = self._write(tmp_path, session="")
        man = json.load(open(os.path.join(out["run_dir"], "manifest.json")))
        assert man["session"] == ""

    # --- attachments --------------------------------------------------------

    def test_an_attachment_is_copied_in_and_hashed(self, tmp_path):
        """A screenshot that can be swapped afterwards proves nothing, and a
        path reference to a file somewhere else proves less."""
        shot = tmp_path / "shot.png"
        shot.write_bytes(b"proof bytes")
        out = self._write(tmp_path, attach=[str(shot)])
        d = out["run_dir"]
        assert os.path.isfile(os.path.join(d, "attachments", "shot.png"))
        digest = json.load(open(os.path.join(d, "digest.json")))
        assert "attachments/shot.png" in digest["files"], sorted(digest["files"])
        f = json.load(open(os.path.join(d, "findings.json")))[0]
        att = f["detail"]["attachments"][0]
        assert att["name"] == "shot.png"
        # The bytes, not a path to them. A mutation that wrote the source path
        # into the destination passed every other assertion here: the file
        # existed, it was in the digest, and the recorded hash was 64
        # characters — of the path. "Copied, not referenced" is the claim, so
        # it is the thing asserted.
        assert open(os.path.join(d, "attachments", "shot.png"), "rb").read() \
            == b"proof bytes"
        assert att["sha256"] == squawk.sha256_file(str(shot)), \
            "the recorded hash must be the hash of what was attached"
        assert att["bytes"] == len(b"proof bytes")

    def test_two_attachments_with_one_name_are_refused_and_nothing_is_written(self, tmp_path):
        """Every attachment is copied into one folder under its own name, so
        `a/shot.png` then `b/shot.png` kept only the second, and the run
        recorded the first one's hash for a file no longer there (found
        2026-12-20). Refused before a run is claimed."""
        (tmp_path / "a").mkdir()
        (tmp_path / "b").mkdir()
        first, second = tmp_path / "a" / "shot.png", tmp_path / "b" / "shot.png"
        first.write_bytes(b"first screenshot")
        second.write_bytes(b"second screenshot")
        with pytest.raises(ValueError) as got:
            self._write(tmp_path, attach=[str(first), str(second)])
        said = str(got.value)
        assert "shot.png" in said and str(first) in said and str(second) in said, said
        root = tmp_path / "ev"
        assert not root.exists() or os.listdir(str(root)) == [], \
            "a refused note must leave no run behind"

    def test_attachments_with_different_names_each_keep_their_own_hash(self, tmp_path):
        """The refusal is for a shared name only; the hash recorded for each
        file is the hash of that file as it sits in the run."""
        one, two = tmp_path / "one.png", tmp_path / "two.png"
        one.write_bytes(b"first screenshot")
        two.write_bytes(b"second screenshot")
        out = self._write(tmp_path, attach=[str(one), str(two)])
        (f,) = json.load(open(os.path.join(out["run_dir"], "findings.json")))
        kept = {a["name"]: a["sha256"] for a in f["detail"]["attachments"]}
        assert sorted(kept) == ["one.png", "two.png"], kept
        for name, digest in kept.items():
            path = os.path.join(out["run_dir"], "attachments", name)
            assert hashlib.sha256(open(path, "rb").read()).hexdigest() == digest, name

    def test_a_swapped_attachment_is_caught_by_verify(self, tmp_path):
        """The claim the locker rests on, exercised rather than asserted."""
        shot = tmp_path / "shot.png"
        shot.write_bytes(b"proof bytes")
        out = self._write(tmp_path, attach=[str(shot)])
        root = str(tmp_path / "ev")
        assert squawk.verify_runs(root)["runs"][0]["state"] == "ok"
        planted = os.path.join(out["run_dir"], "attachments", "shot.png")
        os.chmod(os.path.dirname(planted), 0o700)
        os.chmod(planted, 0o600)
        with open(planted, "wb") as fh:
            fh.write(b"TAMPERED")
        row = squawk.verify_runs(root)["runs"][0]
        assert row["state"] != "ok", row
        assert "attachments/shot.png" in row["altered"], row

    # --- the report ---------------------------------------------------------

    def test_the_report_names_what_was_not_covered_before_the_findings(
            self, tmp_path):
        """The section nobody else writes, and the reason this is a report
        rather than a list."""
        self._write(tmp_path)
        text, n = squawk.report.report_markdown(str(tmp_path / "ev"), "thm-blue")
        assert n == 1
        assert text.index("## What was not covered") < text.index("## Findings")
        assert "not a scan" in text

    def test_the_report_marks_a_hand_recorded_finding_every_time(self, tmp_path):
        self._write(tmp_path)
        text, _ = squawk.report.report_markdown(str(tmp_path / "ev"), "thm-blue")
        assert "recorded by hand" in text
        assert "not a scanner finding" in text

    def test_the_report_carries_how_it_was_found(self, tmp_path):
        """Without this the document is a findings list, which is the thing a
        security report is not."""
        self._write(tmp_path)
        text, _ = squawk.report.report_markdown(str(tmp_path / "ev"), "thm-blue")
        assert "How it was found" in text
        assert "curl -s http://10.10.1.5" in text

    def test_a_session_with_no_runs_says_so_rather_than_reading_empty(
            self, tmp_path):
        """An empty report and an untagged engagement look identical, and one
        of them is a lie."""
        self._write(tmp_path, session="thm-blue")
        text, n = squawk.report.report_markdown(str(tmp_path / "ev"), "thm-red")
        assert n == 0
        assert "No run carries this session tag" in text
        assert "not the same as an engagement with no findings" in text

    def test_a_run_from_another_session_is_not_swept_in(self, tmp_path):
        self._write(tmp_path, session="thm-blue")
        self._write(tmp_path, session="other-work")
        text, n = squawk.report.report_markdown(str(tmp_path / "ev"), "thm-blue")
        assert n == 1, text[:400]

    def test_the_report_states_what_each_stage_read(self, tmp_path):
        self._write(tmp_path)
        text, _ = squawk.report.report_markdown(str(tmp_path / "ev"), "thm-blue")
        assert "## What ran, and what it read" in text


class TestTheLockerKeepsWhatWasTyped:
    """parse_note keeps a heading the template does not name ("silently
    discarding what somebody typed into an evidence locker is the worst
    possible manners"), and write_note then dropped it: only the four template
    sections were copied into the finding, so a control mapping written under
    its own heading vanished between the editor and the report."""

    NOTE = ("title: Records readable across tenants by walking IDs\n"
            "severity: critical\n"
            "cwe: CWE-639\n"
            "\n"
            "## how found\n"
            "walked /records/1-10 as tenant a\n"
            "\n"
            "## impact\n"
            "every tenant's records\n"
            "\n"
            "## control\n"
            "AC-3 access enforcement\n")

    def _write(self, tmp_path, text=None):
        return squawk.engine.write_note(
            str(tmp_path / "ev"), "http://127.0.0.1:8080",
            squawk.parse_note(text or self.NOTE), session="locker")

    def _finding(self, out):
        return json.load(open(os.path.join(out["run_dir"], "findings.json")))[0]

    def test_a_heading_the_template_does_not_name_is_kept(self, tmp_path):
        f = self._finding(self._write(tmp_path))
        sections = f["detail"].get("sections") or {}
        assert sections.get("control") == "AC-3 access enforcement", \
            f["detail"]

    def test_a_field_the_template_does_not_name_is_kept(self, tmp_path):
        f = self._finding(self._write(tmp_path))
        assert (f["detail"].get("sections") or {}).get("cwe") == "CWE-639"

    def test_the_template_sections_are_not_copied_twice(self, tmp_path):
        """title and severity are the finding's own fields, and the four
        template sections have their own keys. Neither belongs in `sections`."""
        sections = self._finding(self._write(tmp_path))["detail"]["sections"]
        for name in ("title", "severity", "how found", "evidence", "impact",
                     "remediation"):
            assert name not in sections, sections

    def test_a_note_with_nothing_extra_has_no_sections_key(self, tmp_path):
        plain = ("title: x\nseverity: low\n\n## how found\nran it\n")
        f = self._finding(self._write(tmp_path, plain))
        assert "sections" not in f["detail"], f["detail"]

    def test_the_kept_heading_reaches_the_report(self, tmp_path):
        self._write(tmp_path)
        text, n = squawk.report.report_markdown(str(tmp_path / "ev"), "locker")
        assert n == 1
        assert "**Control**" in text, text
        assert "AC-3 access enforcement" in text
        assert "CWE-639" in text

    def test_the_template_says_extra_headings_are_kept(self):
        """An operator who does not know a heading survives will not write one."""
        assert "kept" in squawk.NOTE_TEMPLATE
        # ...and saying so must not add a required field or a section.
        bad = squawk.note_problems(squawk.parse_note(squawk.NOTE_TEMPLATE))
        assert len(bad) == 3, bad


class TestAFormatNewerThanThisSquawkIsNotReadAsThisOne:
    """Every manifest and digest records `schema_version`, and nothing read it
    (found 2026-12-20): a run whose manifest said schema 7 was listed as a
    normal run. A newer version, or one that is not a whole number, is now
    refused with the reason: the run is named as unreadable, and verify
    calls it unverifiable rather than checking it by rules it may not follow."""

    @staticmethod
    def _run(tmp_path, monkeypatch):
        _patch_all(monkeypatch, "tool_path", lambda _name: None)
        tree = tmp_path / "tree"
        tree.mkdir()
        svc = squawk.Service("t", "T", "code", "dir", ("bandit",), "instant", "")
        root = tmp_path / "ev"
        out = squawk.execute_service(svc, str(tree), str(root), str(tree))
        return root, out["run_id"]

    @staticmethod
    def _set(root, rid, name, version):
        path = root / rid / name
        path.chmod(0o600)
        doc = json.loads(path.read_text(encoding="utf-8"))
        if version is None:
            doc.pop("schema_version", None)
        else:
            doc["schema_version"] = version
        path.write_text(json.dumps(doc), encoding="utf-8")

    def test_a_newer_manifest_is_named_not_listed(self, tmp_path, monkeypatch):
        root, rid = self._run(tmp_path, monkeypatch)
        self._set(root, rid, "manifest.json", squawk.evidence.SCHEMA_VERSION + 1)
        assert [m["run_id"] for m in squawk.list_runs(str(root))] == []
        [(name, why)] = squawk.evidence.unreadable_runs(str(root))
        assert name == rid and "newer than this Squawk reads" in why, why

    @pytest.mark.parametrize("version", ["2", 1.5, True, [2]])
    def test_a_version_that_is_not_a_whole_number_is_named(self, version, tmp_path,
                                                           monkeypatch):
        root, rid = self._run(tmp_path, monkeypatch)
        self._set(root, rid, "manifest.json", version)
        [(_name, why)] = squawk.evidence.unreadable_runs(str(root))
        assert "not a whole number" in why, why

    @pytest.mark.parametrize("version", [None, 1])
    def test_this_version_and_none_at_all_are_read(self, version, tmp_path,
                                                  monkeypatch):
        """The control: today's runs, and runs from before the field."""
        root, rid = self._run(tmp_path, monkeypatch)
        self._set(root, rid, "manifest.json", version)
        assert [m["run_id"] for m in squawk.list_runs(str(root))] == [rid]
        assert squawk.evidence.unreadable_runs(str(root)) == []

    def test_an_older_verify_does_not_call_a_newer_run_altered(self, tmp_path, monkeypatch):
        """A newer Squawk makes a run and verifies it. The older one then read the
        digest's hash as missing, and said that the digest was removed."""
        now = squawk.evidence.SCHEMA_VERSION
        root, rid = self._run(tmp_path, monkeypatch)
        newer = squawk.verify_runs(str(root))
        assert [r["state"] for r in newer["runs"]] == ["ok"]
        monkeypatch.setattr(squawk.evidence, "SCHEMA_VERSION", now - 1)
        older = squawk.verify_runs(str(root), newer)
        assert older["failed"] == 0
        assert [(r["state"], "newer than this Squawk reads" in r["detail"])
                for r in older["runs"]] == [("unverifiable", True)]
        # What it can still see: the digest is not the one that was verified, or is gone.
        self._set(root, rid, "digest.json", now + 1)
        [row] = squawk.verify_runs(str(root), older)["runs"]
        assert row["state"] == "altered" and "rewritten" in row["detail"]
        (root / rid / "digest.json").unlink()
        [row] = squawk.verify_runs(str(root), older)["runs"]
        assert row["state"] == "altered" and "removed" in row["detail"]

    def test_verify_calls_a_newer_digest_unverifiable(self, tmp_path, monkeypatch):
        root, rid = self._run(tmp_path, monkeypatch)
        self._set(root, rid, "digest.json", squawk.evidence.SCHEMA_VERSION + 1)
        row = squawk.evidence.verify_run(str(root), rid, {})
        assert row["state"] == "unverifiable", row
        assert "digest.json is schema" in row["detail"], row
