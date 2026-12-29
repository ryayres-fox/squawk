"""A scan that stopped before the end is a gap, whoever stopped it: the target
went away, a limit or a time budget ended the read, or the copy scanned did not
hold everything. What it did not reach is never called fixed."""

import json
import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk
import squawk.engine as E
from squawk import evidence, probes, scanners

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")

# A nuclei of a few lines. It asks the target for /<mode>, so the app knows which
# run this is, writes a finding unless the app has gone, and ends as the real one
# does either way: exit 0 and its totals on stderr.
NUCLEI = """#!%s
import json, os, sys, urllib.request
if "-pt" in sys.argv:
    out, url = sys.argv[sys.argv.index("-o") + 1], sys.argv[sys.argv.index("-u") + 1]
    found = os.environ["MODE"] == "whole"
    try:
        urllib.request.urlopen(url + "/" + os.environ["MODE"], timeout=5).read()
    except OSError:
        pass
    with open(out, "w") as f:
        if found:
            f.write(json.dumps({"template-id": "T", "matched-at": url,
                                "info": {"name": "t", "severity": "high"}}) + "\\n")
print('{"templates":"9","requests":"9","total":"9","errors":"0","matched":"0"}', file=sys.stderr)
""" % sys.executable


@pytest.fixture
def cveprobe(app, tmp_path, monkeypatch):
    """Two runs of `cveprobe`: one whole, then one in which the app goes away
    as `gone` says. Gives the second run's manifest and the finding's status."""
    fake = tmp_path / "bin" / "nuclei"
    fake.parent.mkdir()
    fake.write_text(NUCLEI)
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", "%s:%s" % (fake.parent, os.environ["PATH"]))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "none"))
    monkeypatch.setattr(E, "_ASK_AGAIN", (E._ASK_AGAIN[0], 0.01))
    root = str(tmp_path / "ev")

    def go(gone, asked_again=None):
        state = {"gone": False, "asked": 0}

        def reply(_method, path, _headers, _body):
            if path == "/dies":
                state["gone"] = True
            elif state["gone"]:
                state["asked"] += 1
                if asked_again is not None and state["asked"] > asked_again:
                    return 200, {}, b"back"
            return gone if state["gone"] else (200, {}, b"up")
        target = app("127.0.0.1", reply)
        for mode in ("whole", "dies"):
            monkeypatch.setenv("MODE", mode)
            squawk.execute_service(squawk.SERVICES["cveprobe"], target.url, root, target.url)
        man = evidence.list_runs(root)[0]
        (row,) = evidence.remediation_timeline(root, man).values()
        return man["ledger"], row["status"]
    return go


class TestTheTargetWentAway:
    """nuclei, ZAP and Schemathesis each ended with a normal report when the app
    they were scanning died, and the stage said `ok`."""

    @pytest.mark.parametrize("gone, why", [
        (None, "it closed the connection"),
        ((502, {}, b"bad gateway"), "it answers 502"),
        ((503, {}, b""), "it answers 503"),
    ])
    def test_the_stage_is_a_gap_and_its_findings_stay_open(self, cveprobe, gone, why):
        ledger, finding = cveprobe(gone)
        web = ledger[0]
        assert web["status"] == "gap" and why in web["detail"], web
        assert "a finding missing here was not fixed" in web["detail"]
        assert web["ran"]["target_gone"]
        assert finding == "open"

    def test_a_stage_that_starts_after_it_went_is_one_too(self, cveprobe):
        ledger, _finding = cveprobe(None)
        assert ledger[1]["mode"] == "network" and ledger[1]["status"] == "gap", ledger[1]

    def test_an_app_that_was_only_busy_is_asked_again(self, cveprobe):
        ledger, finding = cveprobe((503, {}, b""), asked_again=2)
        assert [r["status"] for r in ledger[:2]] == ["ok", "ok"], ledger
        assert finding == "resolved"

    @pytest.mark.parametrize("answer", [(404, {}, b""), (401, {}, b""), (500, {}, b"")])
    def test_any_other_answer_is_an_app(self, app, answer):
        assert probes.target_silent(app("127.0.0.1", lambda *_a: answer).url) == ""

    def test_an_answer_that_is_not_http_is_one_too(self, tmp_path):
        import socket
        import threading
        with socket.create_server(("127.0.0.1", 0)) as srv:
            def serve():
                conn, _addr = srv.accept()
                conn.recv(1000)
                conn.sendall(b"220 mail ready\r\n")
                conn.close()
            threading.Thread(target=serve, daemon=True).start()
            assert probes.target_silent("http://127.0.0.1:%d" % srv.getsockname()[1]) == ""

    def watched(self, monkeypatch, tmp_path, status, scope="url", silent=("", "refused")):
        """The result of one stage that ends with `status`, and what was asked."""
        asked = []

        def ask(url):
            asked.append(url)
            return silent[min(len(asked), len(silent)) - 1]
        monkeypatch.setattr(E, "_ASK_AGAIN", (2, 0))
        monkeypatch.setattr(E, "target_silent", ask)
        monkeypatch.setattr(E, "_run_one_stage", lambda spec, *_a, **_k: squawk.StageResult(
            spec.tool, spec.mode, status, "as it was", None, [], 0, None, {}))
        ctx = squawk.RunContext("http://app.example", scope, str(tmp_path), "")
        return E._run_watched_stage(squawk.STAGES["nmap"], ctx, "", "", ""), asked

    @pytest.mark.parametrize("status, after", [("ok", "gap"), ("gap", "gap"), ("error", "error")])
    def test_a_stage_that_failed_is_not_made_better(self, monkeypatch, tmp_path, status, after):
        res, _asked = self.watched(monkeypatch, tmp_path, status)
        assert res.status == after and "stopped answering" in res.detail

    def test_a_stage_that_did_not_run_says_only_that(self, monkeypatch, tmp_path):
        res, _asked = self.watched(monkeypatch, tmp_path, "skipped")
        assert (res.status, res.detail) == ("skipped", "as it was")

    @pytest.mark.parametrize("scope", ["host", "repo", "image", "aws"])
    def test_only_a_web_target_is_asked(self, monkeypatch, tmp_path, scope):
        """A scan of a folder sends nothing to anyone."""
        res, asked = self.watched(monkeypatch, tmp_path, "ok", scope)
        assert res.detail == "as it was" and asked == []

    def test_a_host_with_no_web_app_is_not_judged(self, tmp_path, monkeypatch):
        """recon scans hosts that serve nothing on the web."""
        monkeypatch.setattr(E, "_run_one_stage", lambda spec, *_a, **_k: squawk.StageResult(
            spec.tool, spec.mode, "ok", "3 ports", None, [], 0, None, {}))
        ctx = squawk.RunContext("http://127.0.0.1:9", "url", str(tmp_path), "")
        res = E._run_watched_stage(squawk.STAGES["nmap"], ctx, "", "", "")
        assert (res.status, res.detail) == ("ok", "3 ports")


def schemathesis_report(**changed):
    """Schemathesis 4.36.3's report, cut to what is read here."""
    doc = {"stop_reason": "completed", "complete": True, "exit_code": 0, "errors": [],
           "operations": {"total": 6, "selected": 6, "tested": 6, "errored": 0,
                          "skipped": 0, "skip_reasons": []}, "failures": []}
    doc.update(changed)
    return json.dumps(doc)


def verdict(tool, raw, stdout="", stderr=""):
    status, detail, _cov = E._apply_coverage(tool, raw, ["a finding"], "ok", "1 finding(s)",
                                             stdout, stderr)
    return status, detail


class TestTheScannerSaysItStopped:
    def test_schemathesis_whose_api_went_away(self):
        raw = schemathesis_report(
            stop_reason="server_unavailable", exit_code=1,
            operations={"total": 6, "selected": 6, "tested": 1, "errored": 0, "skipped": 5},
            errors=[{"title": "Network Error", "count": 1},
                    {"title": "Server Unavailable", "count": 1}])
        status, detail = verdict("schemathesis", raw)
        assert status == "gap"
        assert "stopped before the end: server unavailable" in detail
        assert "Network Error, Server Unavailable" in detail

    @pytest.mark.parametrize("changed", [
        {"stop_reason": "max_time"},
        {"errors": [{"title": "Schema Error", "count": 1}]},
        {"errors": [{"count": 1}]},
        {"operations": {"selected": 6, "tested": 5, "skipped": 1}},
    ])
    def test_each_sign_of_it_alone_is_enough(self, changed):
        assert verdict("schemathesis", schemathesis_report(**changed))[0] == "gap"

    def test_a_whole_run_is_ok(self):
        assert verdict("schemathesis", schemathesis_report())[0] == "ok"

    def test_nuclei_that_gave_up_on_the_host(self):
        stats = '{"templates":"5161","requests":"227","total":"12408","errors":"144"}'
        gave_up = ("[INF] Skipped 127.0.0.1:8098 from target list as found "
                   "unresponsive 32 times")
        status, detail = verdict("nuclei", "", "", stats + "\n" + gave_up)
        assert status == "gap"
        assert "127.0.0.1:8098 no longer answered" in detail
        assert verdict("nuclei", "", "", stats)[0] == "ok"

    @pytest.mark.parametrize("percent, status", [("8", "ok"), ("24", "ok"), ("25", "gap"),
                                                 ("53", "gap"), ("", "ok")])
    def test_zap_that_could_not_reach_much_of_it(self, percent, status):
        with open(os.path.join(FIX, "zap", "vampi-baseline.json"), encoding="utf-8") as fh:
            doc = json.load(fh)
        (row,) = [r for r in doc["insights"] if r["key"] == "insight.network.failure"]
        row["statistic"] = percent
        got, detail = verdict("zap", json.dumps(doc), "Total of 24 URLs\n")
        assert got == status, detail
        assert ("%s%% of ZAP's requests failed" % percent in detail) is (status == "gap")


#: What each cloud stage writes when it read everything it set out to.
WHOLE = {"account": "0" * 12, "regions_enabled": ["r1", "r2"], "regions_read": ["r1", "r2"],
         "regions_partial": [], "regions_unread": [], "truncated": False, "limit": 5,
         "regional": {"r1": {}, "r2": {}}, "reads": {"r1": {"k": {"status": "ok"}}},
         "counts": {"users": 1}, "bucket_total": 1, "buckets": [{"name": "b"}]}
#: The enablement stage keeps its account-wide checks under `account`.
SERVICES_ON = {"account": {}, "regional": {"r1": {"k": {"state": "on"}}}}
BY_REGION = ("cloudinv", "cloudenable", "cloudedge", "cloudfront", "cloudstore",
             "cloudcontain", "clouddata", "cloudanalyzer")


class TestACloudReadThatStopped:
    """Each of these said "a FLOOR" on the stage line and was `ok`. A public
    bucket past the first hundred was then resolved, and the strict run passed."""

    @pytest.mark.parametrize("tool", BY_REGION)
    @pytest.mark.parametrize("left", ["regions_unread", "regions_partial"])
    def test_a_region_not_read_to_the_end(self, tool, left):
        doc = dict(WHOLE, regions_read=["r1"], **{left: ["r2"]})
        if tool == "cloudenable":
            doc.update(SERVICES_ON)
        status, detail = verdict(tool, json.dumps(doc))
        assert status == "gap", detail
        assert "a FLOOR, not a total — r2 " in detail
        assert "raise cloud_inventory_budget in a profile" in detail

    @pytest.mark.parametrize("tool, setting", [
        ("cloudiam", "cloud_max_principals"), ("cloudedge", "cloud_max_functions"),
        ("cloudcontain", "cloud_max_items"), ("clouddata", "cloud_max_items"),
        ("cloudanalyzer", "cloud_max_items")])
    def test_a_list_longer_than_its_limit(self, tool, setting):
        status, detail = verdict(tool, json.dumps(dict(WHOLE, truncated=True)))
        assert status == "gap" and "raise %s" % setting in detail, detail

    def test_more_buckets_than_were_looked_at(self):
        status, detail = verdict("cloudstore", json.dumps(dict(WHOLE, bucket_total=2)))
        assert status == "gap" and "1 of 2 bucket(s) examined" in detail

    def test_more_security_hub_findings_than_were_fetched(self):
        rows = [{"Compliance": {"Status": "PASSED"}}]
        assert verdict("awscli", json.dumps({"Findings": rows, "NextToken": "t"}))[0] == "gap"
        assert verdict("awscli", json.dumps({"Findings": rows}))[0] == "ok"

    @pytest.mark.parametrize("tool", [*BY_REGION, "cloudiam"])
    def test_a_whole_read_is_ok(self, tool):
        doc = dict(WHOLE)
        if tool == "cloudenable":
            doc.update(SERVICES_ON)
        status, detail = verdict(tool, json.dumps(doc))
        assert status == "ok" and "FLOOR" not in detail, detail

    def test_an_ecs_cluster_whose_services_were_not_described_is_named(self, monkeypatch):
        """The budget could run out between listing a cluster's services and
        describing them, and nothing was written down."""
        answers = {"list-clusters": {"clusterArns": ["arn:aws:ecs:r1:0:cluster/web"]},
                   "list-services": {"serviceArns": ["arn:aws:ecs:r1:0:service/web/api"]}}
        monkeypatch.setattr(probes, "_aws_json", lambda argv, _t: (answers[argv[1]], ""))
        clock = iter([0.0, 9.0])
        monkeypatch.setattr(probes.time, "monotonic", lambda: next(clock))
        services, _clusters, unreadable, _more = probes._ecs_services("r1", 5, 5.0, 200)
        assert services == []
        assert unreadable == ["ECS services in cluster web in r1 (the budget ran out)"]
        assert probes._ran_out({"unreadable": unreadable})


class TestAShallowClone:
    """gitleaks reads the history that is there and says how much. In a clone of
    depth 1 a secret removed from the tree was gone, and read as fixed."""

    @pytest.fixture
    def scan(self, tmp_path, monkeypatch):
        """The gitleaks stage over a clone of a two-commit repository."""
        def git(*args):
            subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                            *args], check=True, capture_output=True)
        origin = tmp_path / "origin"
        git("init", "-q", str(origin))
        for text in ("one", "two"):
            (origin / "a.txt").write_text(text)
            git("-C", str(origin), "add", ".")
            git("-C", str(origin), "commit", "-qm", text)
        fake = tmp_path / "bin" / "gitleaks"
        fake.parent.mkdir()
        fake.write_text("#!%s\nimport sys\nprint('[]')\nprint('1 commits scanned.\\n"
                        "scanned ~4 bytes (4 bytes)', file=sys.stderr)\n" % sys.executable)
        fake.chmod(0o755)
        monkeypatch.setenv("PATH", "%s:%s" % (fake.parent, os.environ["PATH"]))
        (tmp_path / "raw").mkdir()

        def go(scope, *clone, below="", stage="gitleaks"):
            repo = tmp_path / ("clone%d" % len(clone))
            git("clone", "-q", *clone, "file://%s" % origin, str(repo))
            (repo / "sub").mkdir()
            where = str(repo / below)
            ctx = squawk.RunContext(where, scope, str(tmp_path), where)
            return E._run_one_stage(squawk.STAGES[stage], ctx,
                                    str(tmp_path / "raw" / "gitleaks.json"), where,
                                    str(tmp_path))
        return go

    @pytest.mark.parametrize("below", ["", "sub"])
    def test_it_is_a_gap_that_says_how_to_fix_it(self, scan, below):
        res = scan("repo", "--depth", "1", below=below)
        assert res.status == "gap" and "git fetch --unshallow" in res.detail, res.detail

    def test_a_whole_clone_is_ok(self, scan):
        res = scan("repo")
        assert res.status == "ok" and "shallow" not in res.detail, res.detail

    def test_a_scan_of_the_files_alone_claims_no_history(self, scan):
        assert scan("dir", "--depth", "1").status == "ok"

    def test_a_scanner_that_reads_only_files_says_nothing_of_it(self, scan, tmp_path):
        fake = tmp_path / "bin" / "bandit"
        fake.write_text("#!%s\nprint('{\"results\": [], \"errors\": []}')\n" % sys.executable)
        fake.chmod(0o755)
        res = scan("repo", "--depth", "1", stage="bandit")
        assert "shallow" not in res.detail and "history_unread" not in res.ran, res


def test_a_floor_is_a_field_no_reader_sets_by_accident():
    assert scanners.NO_COVERAGE.floor is False
