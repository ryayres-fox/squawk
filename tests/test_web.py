"""The local web UI: pages, routes and what each one shows."""

import contextlib
import datetime
import json
import os
import re
import sys
import time
import zoneinfo

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk

from support import (
    _f,
    _get,
    _patch_all,
    _post,
    _serve,
    _write_feeds,
    _write_run,
    has_code,
    patch_web,
)


class TestADroppedConnectionIsNotACrash:
    """A reload in the browser logged
    `ERROR view crashed for /findings?run=...: [Errno 32] Broken pipe` and two
    500s. A broken pipe is the browser going away mid-reply, not a view that
    raised; the error page it tried to send says "This is a bug in Squawk".
    The view here raises what a dropped connection raises inside `_send`."""

    @pytest.mark.parametrize("gone", [BrokenPipeError(32, "Broken pipe"),
                                      ConnectionResetError(104, "Connection reset by peer")])
    def test_a_client_that_went_away_is_logged_as_that(self, gone, tmp_path,
                                                        monkeypatch, caplog):
        import logging
        root = str(tmp_path / "ev")
        os.makedirs(root)

        def raise_gone(*_a, **_k):
            raise gone
        patch_web(monkeypatch, "view_overview", raise_gone)
        logger = logging.getLogger("squawk")
        old_prop = logger.propagate
        logger.propagate = True
        try:
            with caplog.at_level(logging.INFO, logger="squawk"), \
                    _serve(root, str(tmp_path)) as base:
                try:
                    status, _body = _get(base + "/")
                except OSError:
                    status = None              # no reply: the client was gone
        finally:
            logger.propagate = old_prop
        said = [r.getMessage() for r in caplog.records]
        assert not any("view crashed" in m for m in said), said
        assert status != 500, "a dropped connection was answered as a server error"
        assert any("closed the connection" in m for m in said), said


class TestARefusedRunSaysWhyInTheLog:
    """The UI answered a refused run with
    `"POST /run HTTP/1.1" 400 -` and logged nothing else, so what was refused
    could not be told from the evidence afterwards. Each refusal now logs
    `REFUSED run:` with the reason the page gives."""

    @pytest.mark.parametrize("fields,said", [
        ({"service": "no-such-service"}, "unknown service no-such-service"),
        ({"service": "liveprobe", "target": ""}, "liveprobe needs a target"),
        ({"service": "liveprobe", "target": "http:///x"}, "no host in target URL"),
        ({"service": "cloudinventory", "target": "credential-chain"}, "cloud"),
        # An image target is a positional argument to trivy, syft and dockle.
        ({"service": "cargo", "target": "--help"}, "image target --help"),
        ({"service": "cargo", "target": "/"}, "image target /"),
    ])
    def test_each_refusal_is_logged_with_its_reason(self, fields, said, tmp_path,
                                                    monkeypatch, caplog):
        import logging
        monkeypatch.delenv("SQUAWK_CLOUD_ACK", raising=False)
        root = str(tmp_path / "ev")
        os.makedirs(root)
        logger = logging.getLogger("squawk")
        old_prop = logger.propagate
        logger.propagate = True
        try:
            with caplog.at_level(logging.INFO, logger="squawk"), \
                    _serve(root, str(tmp_path)) as base:
                code, _body = _post(base + "/run", fields)
        finally:
            logger.propagate = old_prop
        assert code == 400, code
        refused = [r.getMessage() for r in caplog.records
                   if r.getMessage().startswith("REFUSED run:")]
        assert refused, "the 400 left no reason in the log: %s" % [
            r.getMessage() for r in caplog.records]
        assert said.lower() in refused[0].lower(), refused


class TestWebErrorSurfacing:
    """A view that raises must not blank the page. The HTTP handler had no
    exception guard, so a crashing view sent a blank 500 to the browser and the
    traceback only to the terminal — the web version of a scan that did not run
    looking like one that found nothing. Reported from the field as a blank
    Findings page with errors."""

    def test_a_crashing_view_is_surfaced_not_blanked(self, tmp_path, monkeypatch):
        """Through the socket, not the source: a view that raises must reach
        the browser as an error page that names the cause, never as a blank
        page that reads as a page with nothing on it."""
        root = str(tmp_path / "ev")
        os.makedirs(root)

        def boom(_root, _engagement=None):
            raise RuntimeError("deliberate crash for the test")
        _patch_all(monkeypatch, "view_overview", boom)
        with _serve(root, str(tmp_path)) as base:
            code, body = _get(base + "/")
        assert code == 500
        assert "This page hit an error" in body and "deliberate crash" in body
        assert "<h1>Overview</h1>" not in body, "the crash must not look like the page"

    def test_the_finish_button_access_is_guarded(self):
        """Unguarded getElementById('finish') threw and blanked the triage page
        whenever the button was absent. Now guarded like the others."""
        # render any triage page and confirm the raw string is guarded
        import glob
        import os
        import tempfile
        root = tempfile.mkdtemp()
        svc = squawk.SERVICES["selfaudit"]
        out = squawk.execute_service(svc, "host", root, os.getcwd())
        html = squawk.view_triage(root, out["run_id"])
        assert not has_code(html, "getElementById('finish').onclick"), \
            "unguarded finish access remains"
        del glob


class TestCompareRuns:
    """A rescan's whole value is showing what moved. The load-bearing rule is
    the same one the tool holds its scanners to: a scanner that did not run OK
    in BOTH runs is silent, never 'remediated' — otherwise a rescan that skips
    a tool reads as its findings fixed. Coverage that drops to zero is a new
    gap, framed over time, not a clean result."""

    def _cov(self, ex, unit="files"):
        return {"examined": ex, "unit": unit, "skipped": 0, "errors": 0, "note": ""}

    def _write(self, root, rid, ledger, idents, findings,
               service="customs", scope="repo", target="/x"):
        run_dir = os.path.join(root, rid)
        os.makedirs(os.path.join(run_dir, "raw"), exist_ok=True)
        man = {"run_id": rid, "service": service, "scope": scope, "target": target,
               "service_label": "Customs (%s)" % scope, "not_covered": "runtime",
               "counts": {"total": len(findings), "excluded": 0},
               "severities": {}, "differential": [], "correlations": [],
               "ledger": ledger}
        for name, obj in (("manifest.json", man), ("identities.json", idents),
                          ("findings.json", findings), ("digest.json", {"run_id": rid})):
            with open(os.path.join(run_dir, name), "w") as fh:
                json.dump(obj, fh)

    def _two_runs(self, tmp_path):
        """Older: semgrep found 2, trivy found 1 (examined 3 targets).
        Newer: one semgrep finding fixed; trivy examined 0 now (a gap)."""
        root = str(tmp_path / "ev")
        os.makedirs(root, exist_ok=True)
        self._write(
            root, "20260101T000000Z",
            [{"tool": "semgrep", "mode": "", "status": "ok", "detail": "",
              "evidence": "", "coverage": self._cov(10)},
             {"tool": "trivy", "mode": "", "status": "ok", "detail": "",
              "evidence": "", "coverage": self._cov(3, "targets")}],
            {"semgrep": ["a.py:1:x", "a.py:2:y"], "trivy": ["CVE-1"]},
            [{"scanner": "semgrep", "identity": "a.py:1:x", "severity": "high",
              "title": "Hardcoded secret", "path": "a.py", "detail": {}},
             {"scanner": "semgrep", "identity": "a.py:2:y", "severity": "medium",
              "title": "Weak hash", "path": "a.py", "detail": {}},
             {"scanner": "trivy", "identity": "CVE-1", "severity": "critical",
              "title": "CVE-2024-1 in libfoo", "path": "go.mod", "detail": {}}])
        self._write(
            root, "20260102T000000Z",
            [{"tool": "semgrep", "mode": "", "status": "ok", "detail": "",
              "evidence": "", "coverage": self._cov(10)},
             {"tool": "trivy", "mode": "", "status": "gap", "detail": "no target",
              "evidence": "", "coverage": self._cov(0, "targets")}],
            {"semgrep": ["a.py:2:y"], "trivy": []},
            [{"scanner": "semgrep", "identity": "a.py:2:y", "severity": "medium",
              "title": "Weak hash", "path": "a.py", "detail": {}}])
        return root

    def test_a_real_fix_shows_as_remediated(self, tmp_path):
        html = squawk.view_compare(self._two_runs(tmp_path), "20260102T000000Z")
        assert "Remediated since last run" in html
        assert "Hardcoded secret" in html, "the fixed semgrep finding must show"
        assert "1 remediated" in html

    def test_a_silent_scanner_is_not_called_remediated(self, tmp_path):
        """trivy went ok -> gap, so its CVE disappearing is unknown, not fixed."""
        html = squawk.view_compare(self._two_runs(tmp_path), "20260102T000000Z")
        assert "Silent scanners" in html
        remediated = html.split("New this run")[0] if "New this run" in html else html
        remediated = remediated.split("Coverage changes")[0]
        assert "CVE-2024-1 in libfoo" not in remediated, \
            "a scanner that went silent must never read as remediated"

    def test_coverage_drop_to_zero_is_framed_over_time(self, tmp_path):
        html = squawk.view_compare(self._two_runs(tmp_path), "20260102T000000Z")
        assert "Coverage changes" in html
        assert "examined 3 targets" in html and "0 — stopped" in html

    def test_first_run_has_nothing_to_compare(self, tmp_path):
        html = squawk.view_compare(self._two_runs(tmp_path), "20260101T000000Z")
        assert "First run of this target" in html
        assert "Remediated since last run" not in html

    def test_only_compares_the_same_target(self, tmp_path):
        """A run of a different target must not become the comparison base."""
        root = self._two_runs(tmp_path)
        self._write(  # a different target entirely
            root, "20260103T000000Z-url",
            [{"tool": "zap", "mode": "", "status": "ok", "detail": "",
              "evidence": "", "coverage": self._cov(5, "endpoints")}],
            {"zap": ["z:1"]},
            [{"scanner": "zap", "identity": "z:1", "severity": "high",
              "title": "XSS", "path": "/x", "detail": {}}],
            service="recon", scope="url", target="http://y")
        man = next(r for r in squawk.list_runs(root)
                   if r["run_id"] == "20260103T000000Z-url")
        assert man.get("scope") == "url"
        html = squawk.view_compare(root, "20260103T000000Z-url")
        assert "First run of this target" in html, \
            "a url-scope run must not diff against the repo-scope runs"

    def test_remediated_findings_drill_down_to_their_detail(self, tmp_path):
        html = squawk.view_compare(self._two_runs(tmp_path), "20260102T000000Z")
        assert "<details" in html, "compare rows must expand"
        # the remediated semgrep finding carried a real remediation string
        assert "Hardcoded secret" in html


class TestPriorityView:
    def _run(self, tmp_path, feeds=True):
        root = str(tmp_path / "ev")
        os.makedirs(root, exist_ok=True)
        if feeds:
            _write_feeds(root, kev=[("CVE-2024-0001", "2024-05-01", "Known")],
                         epss=[("CVE-2024-0001", "0.9", "0.99")])
        rid = _write_run(root, "20260904T000000Z", [
            _f("trivy", "CVE-2024-0001:libfoo:1.0", "high", "KEV one"),
            _f("bandit", "B101:a.py:5", "low", "assert")])
        return root, rid

    def test_renders_tiers_reason_identity_and_the_below_line(self, tmp_path):
        root, rid = self._run(tmp_path)
        html = squawk.view_priority(root, rid)
        assert "Exploited now" in html and "Why it is here" in html
        assert "in CISA KEV, added 2024-05-01" in html
        assert "Below the shortlist: 1 finding(s)" in html
        assert "Reachability is not assessed" in html
        # Pillar 4 asks that the target, service and time are named. They are,
        # in the run picker's selected option, which also lets a reader change
        # the run instead of being told which one they are looking at.
        picker = re.search(r"<form method='get' action='/priority'.*?</form>",
                           html, re.S)
        assert picker, "no run picker"
        chosen = re.search(r"<option value='[^']*' selected>([^<]*)</option>",
                           picker.group(0))
        assert chosen, "the run being shown is not marked in the picker"
        named = chosen.group(1)
        assert named.count("&middot;") == 2, \
            "target, service and time are not all named (pillar 4): %r" % named

    def test_absent_feeds_are_stated_up_front(self, tmp_path):
        root, rid = self._run(tmp_path, feeds=False)
        html = squawk.view_priority(root, rid)
        assert "Exploitability feeds not fetched" in html
        assert "--feeds" in html
        assert "Exploited now" not in html, "no tier may claim exploitation without a feed"

    def test_feeds_dir_is_not_a_run(self, tmp_path):
        root, _rid = self._run(tmp_path)
        assert [m["run_id"] for m in squawk.list_runs(root)] == ["20260904T000000Z"]

    def test_overview_tile_is_honest_in_both_states(self, tmp_path):
        root, _rid = self._run(tmp_path)
        assert "exploited now (KEV)" in squawk.view_overview(root)
        root2, _ = self._run(tmp_path / "b", feeds=False)
        assert "feeds not fetched" in squawk.view_overview(root2)


class TestTargetPicker:
    """A target is picked, not typed. The picker offers recent targets (gone
    ones as gone), git checkouts found under the scan roots, and a directory
    browser that cannot leave those roots."""

    def _roots(self, tmp_path, monkeypatch):
        home = tmp_path / "home"
        (home / "proj" / "app" / ".git").mkdir(parents=True)
        (home / "proj" / "node_modules" / "dep" / ".git").mkdir(parents=True)
        (home / "deep" / "a" / "b" / "c" / "d" / ".git").mkdir(parents=True)
        (home / ".hidden" / "x" / ".git").mkdir(parents=True)
        (home / "plain").mkdir()
        monkeypatch.setenv("SQUAWK_SCAN_ROOTS", str(home))
        return home

    def test_roots_default_to_home_and_honour_the_env(self, tmp_path, monkeypatch):
        monkeypatch.delenv("SQUAWK_SCAN_ROOTS", raising=False)
        assert squawk.scan_roots() == [os.path.realpath(os.path.expanduser("~"))]
        home = self._roots(tmp_path, monkeypatch)
        assert squawk.scan_roots() == [os.path.realpath(str(home))]

    def test_discover_prunes_deps_hidden_and_depth(self, tmp_path, monkeypatch):
        home = self._roots(tmp_path, monkeypatch)
        found = squawk.discover_repos(squawk.scan_roots())
        assert os.path.realpath(str(home / "proj" / "app")) in found
        assert not any("node_modules" in f for f in found), "dependency dirs are pruned"
        assert not any(".hidden" in f for f in found), "hidden dirs are pruned"
        assert not any(f.endswith("d") for f in found), "too deep is not walked"

    def test_browser_stays_inside_the_roots(self, tmp_path, monkeypatch):
        home = self._roots(tmp_path, monkeypatch)
        roots = squawk.scan_roots()
        err, entries = squawk.list_dir(str(home / "proj"), roots)
        assert err is None
        assert (os.path.realpath(str(home / "proj" / "app")), True) in entries
        assert not any(os.path.basename(p) == "node_modules" for p, _r in entries)
        err, entries = squawk.list_dir("/", roots)
        assert err and "outside" in err and entries == []
        err, entries = squawk.list_dir(str(home / "proj" / ".." / ".."), roots)
        assert err and "outside" in err, "dot-dot cannot escape the roots"

    def test_recent_targets_dedup_and_flag_gone(self, tmp_path, monkeypatch):
        root = str(tmp_path / "ev")
        live = tmp_path / "live"
        live.mkdir()
        _write_run(root, "20260901T000000Z", [], target=str(live))
        _write_run(root, "20260902T000000Z", [], target=str(live))
        _write_run(root, "20260903T000000Z", [], target=str(tmp_path / "gone"))
        rec = squawk.recent_targets(root)
        assert [r["target"] for r in rec] == [str(tmp_path / "gone"), str(live)]
        assert rec[0]["gone"] is True and rec[1]["gone"] is False

    def test_each_tile_lists_its_targets_instead_of_asking_for_typing(
            self, tmp_path, monkeypatch):
        """The tile is the picker. A repo tile lists the checkouts found and the
        targets already run; a vanished one is shown as gone and cannot be
        chosen; 'Other path' is the only way a path gets typed. Reported from
        the field: a page-wide browser above the tiles, with a typed field in
        every tile, was the opposite of "I should not have to type"."""
        import re
        home = self._roots(tmp_path, monkeypatch)
        root = str(tmp_path / "ev")
        app = os.path.realpath(str(home / "proj" / "app"))
        plain = os.path.realpath(str(home / "plain"))
        _write_run(root, "20260903T000000Z", [], target=str(tmp_path / "gone"))
        _write_run(root, "20260902T000000Z", [], target=plain)
        html = squawk.view_scan(root, None)
        # the repo tile: a select carrying the recent live target, the gone
        # one disabled, the discovered checkout, and Other
        m = re.search(r"<select name='target' data-scope='repo'.*?</select>", html, re.S)
        assert m, "the repo tile offers no list"
        sel = m.group(0)
        assert "<optgroup label='Recent'>" in sel
        assert "value='%s' title='%s'" % (plain, plain) in sel
        assert "disabled" in sel and "(gone)" in sel, \
            "a vanished recent target is shown as gone, not offered"
        assert "<optgroup label='Git checkouts found'>" in sel
        assert "value='%s' title='%s'" % (app, app) in sel
        assert sel.index("Recent") < sel.index("Git checkouts found") < sel.index("__other__")
        assert "value='__other__'" in sel
        assert sel.count("value='%s'" % app) == 1, "a target is listed once"
        # a directory tile lists the scan roots too
        m = re.search(r"<select name='target' data-scope='dir'.*?</select>", html, re.S)
        assert m and "<optgroup label='Scan roots'>" in m.group(0)
        assert "value='%s'" % os.path.realpath(str(home)) in m.group(0)
        # a URL tile with nothing run yet is the typed field, honestly
        assert "<input type='text' name='target' value='' placeholder='http://" in html
        assert "data-scope='url'" in html
        # host and aws tiles ask for nothing
        assert "name='target' value='host'" in html
        assert "name='target' value='credential-chain'" in html
        # the page-wide chip lists are gone; the browser is folded, not open
        assert "<h3>Pick a target</h3>" not in html and "class='chip gone'" not in html
        assert "<details class='picker'>" in html and "use this directory" in html
        html2 = squawk.view_scan(root, None, browse=str(home / "proj"))
        assert "<details class='picker' open>" in html2, "browsing keeps it open"
        assert "app/</a>" in html2 and "git" in html2
        html3 = squawk.view_scan(root, None, browse="/")
        assert "outside the scan roots" in html3

    def test_a_built_in_probe_is_never_listed_as_missing(self, tmp_path, monkeypatch):
        """The Instrument check tile said "missing: selfaudit, recorded as a
        coverage gap" because the gap note looked for a binary every probe
        built into Squawk lacks by design. A tile must not say a check cannot
        run when it always can."""
        self._roots(tmp_path, monkeypatch)
        html = squawk.view_scan(str(tmp_path / "ev"), None)
        for name, sc in squawk.SCANNERS.items():
            if sc.internal:
                assert "missing: %s" % name not in html
                assert "<span class='tag gap'>%s</span>" % name not in html

    def test_a_typed_other_path_is_what_gets_posted(self):
        t = squawk.web.scan._posted_target
        assert t({"target": ["/a"], "target_other": ["/b"]}) == "/a"
        assert t({"target": ["__other__"], "target_other": [" /b "]}) == "/b"
        assert t({"target": ["__other__"]}) == ""
        assert t({}) == ""

    def test_a_tile_with_a_server_repo_not_in_its_list_falls_back_to_other(
            self, tmp_path, monkeypatch):
        self._roots(tmp_path, monkeypatch)
        elsewhere = tmp_path / "elsewhere"
        (elsewhere / ".git").mkdir(parents=True)
        html = squawk.view_scan(str(tmp_path / "ev"), str(elsewhere))
        assert "value='__other__' selected" in html
        assert "name='target_other' value='%s'" % elsewhere in html

    def test_other_path_and_host_subject_are_wired_through_the_handler(self, tmp_path):
        """Live, not read from source: a posted 'Other path' that no longer
        exists is refused the same way a typed one was, and a self-audit
        launches with nothing typed because the handler names this machine."""
        import argparse
        import socket
        import threading
        import time
        import urllib.error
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
        origin = "http://127.0.0.1:%d" % port

        def post(fields):
            req = urllib.request.Request(
                origin + "/run", data=urllib.parse.urlencode(fields).encode(),
                headers={"Origin": origin})
            try:
                r = opener.open(req, timeout=8)
                return r.status, r.headers.get("Location", ""), ""
            except urllib.error.HTTPError as e:
                # urllib raises for a 303 when redirects are off; the headers
                # ride on the error
                return e.code, e.headers.get("Location", ""), e.read().decode()

        code, _loc, body = post({"service": "customs", "target": "__other__",
                                 "target_other": str(tmp_path / "gone" / "x")})
        assert code == 400 and "no longer exists" in body
        code, loc, _ = post({"service": "selfaudit"})
        assert code == 303 and loc.startswith("/job/"), \
            "a self-audit needs nothing typed"
        job = squawk.JOBS[loc.split("/job/")[1]]
        for _ in range(300):
            if job.status != "running":
                break
            time.sleep(0.1)
        assert job.status != "running", "the self-audit did not finish"
        man = squawk.list_runs(ev)[0]
        assert man["target"] == socket.gethostname(), \
            "the run names this machine, as the CLI does"


class TestScanPageIsGrouped:
    """The scan launcher groups tiles by what you point them at, and each tile
    is compact: a plain subtitle under the themed name, and the long "not
    covered" prose folded into a disclosure rather than always-on. Before this
    rework every one of the 18 tiles sat in one flat grid with its coverage
    paragraph open, so an operator hitting one target read a wall and the tiles
    for that target's scope were scattered among the rest."""

    def test_tiles_are_grouped_by_scope_in_a_fixed_order(self, tmp_path):
        html = squawk.view_scan(str(tmp_path / "ev"), None)
        order = ["A live target", "This machine", "Source code",
                 "A container image", "Cloud (AWS)"]
        at = []
        for h in order:
            tag = "<h2 class='ghead'>%s</h2>" % h
            assert tag in html, "missing group heading %r" % h
            at.append(html.index(tag))
        assert at == sorted(at), "group headings are out of order"
        # a url service sits under A live target, a repo one under Source code,
        # the host one under This machine — each in its own group, not interleaved
        assert at[0] < html.index("Target recon") < at[1], \
            "Target recon is not under A live target"
        assert at[1] < html.index("Instrument check") < at[2], \
            "Instrument check is not under This machine"
        assert at[2] < html.index("Pre-flight check") < at[3], \
            "Pre-flight check is not under Source code"

    def test_every_tile_shows_its_plain_subtitle(self, tmp_path):
        import html as htmllib

        from squawk.stages import SERVICES, SUBTITLES
        page = squawk.view_scan(str(tmp_path / "ev"), None)
        for key in SERVICES:
            sub = SUBTITLES[key]
            assert "<div class='subn'>%s</div>" % htmllib.escape(sub) in page, \
                "tile %r shows no subtitle" % key

    def test_the_coverage_prose_is_folded_into_a_disclosure(self, tmp_path):
        html = squawk.view_scan(str(tmp_path / "ev"), None)
        n = len(squawk.SERVICES)
        folded = ("<details class='cov'><summary>What it does not cover</summary>"
                  "<div class='meta nc'>not covered:")
        assert html.count(folded) == n, \
            "the not-covered prose is not folded once per tile"
        # and it is never left always-on outside a disclosure, as it was before
        assert html.count("not covered:") == n
        assert "Services are grouped by what you point them at." in html


class TestTheScanPageSaysWhereARunGoes:
    """Found 2026-12-21: two runs started from this page had no session and
    sat Unassigned, outside the engagement's report, and nothing on the page
    had said so. The form takes no session; a run reaches an engagement only
    by a target mapping. The page says that, and the test holds the sentence
    to the behaviour it describes."""

    def test_the_page_says_how_a_run_joins_an_engagement(self, tmp_path):
        from squawk.engagements import UNASSIGNED
        html = squawk.view_scan(str(tmp_path / "ev"), None)
        assert "squawk engagements assign" in html, "no way to an engagement named"
        assert UNASSIGNED in html, "the page does not say where a run lands"

    def test_what_the_page_says_is_what_happens(self, tmp_path):
        """The form posts no session, and a run with none and no mapping is
        Unassigned. If the form gains a session field, the sentence is wrong."""
        from squawk.engagements import UNASSIGNED, engagement_for
        html = squawk.view_scan(str(tmp_path / "ev"), None)
        assert "name='session'" not in html and 'name="session"' not in html
        assert engagement_for({"target": "http://192.0.2.10", "session": ""},
                              {"assignments": []}) == UNASSIGNED


class TestScanPageTargetFilter:
    """Point at a target and the scan page shows only the probes that fit it.
    A typed target is classified to a scan-group scope; the page then renders
    only that group and pre-fills the typed value. An empty or ambiguous target
    shows every group, so the filter can never hide the right tile. Before this,
    an operator pointing at one lab machine read all five groups and eighteen tiles to
    find the handful that apply to a live target."""

    def test_classify_target_maps_each_kind_to_its_scope(self):
        from squawk.stages import classify_target
        assert classify_target("http://10.0.0.9") == "url"
        assert classify_target("https://staging.example.com/app") == "url"
        assert classify_target("10.0.0.9") == "url"
        assert classify_target("10.0.0.9:8080") == "url"
        assert classify_target("box.internal") == "url"
        assert classify_target("localhost") == "url"
        assert classify_target("/home/user/code/app") == "repo"
        assert classify_target("~/code/app") == "repo"
        assert classify_target("123456789012") == "aws"

    def test_classify_target_is_empty_when_blank_or_ambiguous(self):
        from squawk.stages import classify_target
        assert classify_target("") == ""
        assert classify_target("   ") == ""
        assert classify_target(None) == ""
        assert classify_target("just some words here") == ""
        # a bare name with no dot could be a host or an image: ambiguous, show all
        assert classify_target("dc01") == ""

    def test_a_live_target_shows_only_the_live_group(self, tmp_path):
        html = squawk.view_scan(str(tmp_path / "ev"), None,
                                target="http://10.0.0.9")
        assert "<h2 class='ghead'>A live target</h2>" in html
        for other in ("This machine", "Source code", "A container image",
                      "Cloud (AWS)"):
            assert "<h2 class='ghead'>%s</h2>" % other not in html, \
                "filtering to a live target still showed the %r group" % other

    def test_a_path_shows_only_the_source_group(self, tmp_path):
        html = squawk.view_scan(str(tmp_path / "ev"), None,
                                target="/home/user/app")
        assert "<h2 class='ghead'>Source code</h2>" in html
        assert "<h2 class='ghead'>A live target</h2>" not in html

    def test_the_typed_target_is_prefilled_into_the_tiles(self, tmp_path):
        url = "http://10.0.0.9"
        html = squawk.view_scan(str(tmp_path / "ev"), None, target=url)
        # once in the filter box, and at least once in a live-target tile
        assert html.count("value='%s'" % url) >= 2, \
            "the typed target was not pre-filled into the tiles"

    def test_no_target_shows_every_group(self, tmp_path):
        html = squawk.view_scan(str(tmp_path / "ev"), None)
        for h in ("A live target", "This machine", "Source code",
                  "A container image", "Cloud (AWS)"):
            assert "<h2 class='ghead'>%s</h2>" % h in html

    def test_an_ambiguous_target_shows_every_group_with_a_note(self, tmp_path):
        html = squawk.view_scan(str(tmp_path / "ev"), None,
                                target="just some words")
        for h in ("A live target", "This machine", "Source code",
                  "A container image", "Cloud (AWS)"):
            assert "<h2 class='ghead'>%s</h2>" % h in html
        assert "Could not tell what kind of target" in html


class TestOverviewPass:
    """The estate as it stands: vanished targets are demoted and not counted,
    a stale scan says so, a target with two runs shows its trend, and the
    attention strip names what needs a look."""

    def test_rel_time_words_and_staleness(self):
        now = 1_800_000_000.0
        import calendar
        rid = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now - 3 * 86400))
        txt, stale = squawk.rel_time(rid, now=now)
        assert txt == "3 d ago" and stale is False
        rid_old = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now - 9 * 86400))
        assert squawk.rel_time(rid_old, now=now) == ("9 d ago", True)
        assert squawk.rel_time("garbage") == ("", False)
        assert calendar.timegm(time.gmtime(0)) == 0

    def test_vanished_target_is_demoted_and_not_counted(self, tmp_path):
        root = str(tmp_path / "ev")
        live = tmp_path / "live"
        live.mkdir()
        _write_run(root, "20260901T000000Z",
                   [_f("semgrep", "R:a.py:1", "high", "live high")], target=str(live))
        _write_run(root, "20260902T000000Z",
                   [_f("semgrep", "R:b.py:1", "critical", "gone crit")],
                   target=str(tmp_path / "gone"))
        html = squawk.view_overview(root)
        assert "vanished target, not counted" in html
        assert "id='vanished'" in html
        # the critical from the vanished target must not be in the headline tile
        assert ">1</span><span class='k'>critical" in html

    def test_two_runs_draw_a_trend_and_one_does_not(self, tmp_path):
        root = str(tmp_path / "ev")
        d = tmp_path / "t"
        d.mkdir()
        _write_run(root, "20260901T000000Z", [_f("semgrep", "R:a:1", "low")], target=str(d))
        html1 = squawk.view_overview(root)
        assert "<svg class='spark'" not in html1
        _write_run(root, "20260902T000000Z", [], target=str(d))
        html2 = squawk.view_overview(root)
        assert "<svg class='spark'" in html2 and "up is cleaner" in html2

    def test_attention_strip_counts_gaps(self, tmp_path):
        root = str(tmp_path / "ev")
        d = tmp_path / "t"
        d.mkdir()
        rid = _write_run(root, "20260901T000000Z", [], target=str(d))
        man = json.load(open(os.path.join(root, rid, "manifest.json")))
        man["ledger"][0]["coverage"]["examined"] = 0
        json.dump(man, open(os.path.join(root, rid, "manifest.json"), "w"))
        html = squawk.view_overview(root)
        assert "1 target with a coverage gap" in html


class TestDecisionsInTheUi:
    """The pages read the ledger and the timeline: a decision made on one run
    shows on the next run of the same target, a regression is flagged where the
    reader is looking, and the endpoint that records a decision refuses what
    it cannot stand behind. Live through the handler, not read from source."""

    def _run(self, root, rid, idents, target="/x", tools_ok=("semgrep",), tools_gap=()):
        d = os.path.join(root, rid)
        os.makedirs(os.path.join(d, "raw"), exist_ok=True)
        ledger = [{"tool": t, "status": "ok", "detail": "", "evidence": "",
                   "coverage": {"examined": 3, "unit": "files", "skipped": 0,
                                "errors": 0, "note": ""}} for t in tools_ok]
        ledger += [{"tool": t, "status": "gap", "detail": "off", "evidence": "",
                    "coverage": None} for t in tools_gap]
        finds = [{"scanner": "semgrep", "identity": i, "severity": "high",
                  "title": "Rule " + i.split(":")[0], "path": i.split(":")[1],
                  "detail": {}} for i in idents]
        man = {"run_id": rid, "service": "customs", "scope": "repo", "target": target,
               "service_label": "Customs (repo)", "not_covered": "",
               "counts": {"total": len(finds), "excluded": 0}, "severities": {},
               "ledger": ledger}
        for name, o in (("manifest.json", man), ("identities.json", {"semgrep": idents}),
                        ("findings.json", finds), ("digest.json", {"run_id": rid})):
            with open(os.path.join(d, name), "w") as fh:
                json.dump(o, fh)

    def test_triage_state_comes_from_the_ledger_and_follows_the_target(self, tmp_path):
        root = str(tmp_path / "ev")
        self._run(root, "20260101T000000Z", ["R:a.py:1", "R:b.py:2"])
        squawk.record_decision(root, "20260101T000000Z", "/x", "customs", "semgrep",
                               "R", "reviewed", ["R:a.py:1", "R:b.py:2"],
                               note="test fixture, not shipped", by="reviewer-test",
                               at="20260101T010000Z")
        self._run(root, "20260102T000000Z", ["R:a.py:1", "R:b.py:2", "R:c.py:3"])
        self._run(root, "20260102T000001Z", ["R:a.py:1"], target="/other")
        later = squawk.view_triage(root, "20260102T000000Z")
        assert '"status": "partial"' in later and '"decided": 2' in later \
            and '"total": 3' in later, "a rule with a new instance is partial, not reviewed"
        assert "reviewer-test" in later and "test fixture, not shipped" in later
        assert "/decide" in later and "tower-triage-" not in later \
            and "localStorage.getItem(store" not in later, "no browser-side state"
        other = squawk.view_triage(root, "20260102T000001Z")
        assert '"status": "open"' in other and "reviewer-test" not in other, \
            "a decision on one target never shows on another"

    def test_findings_shows_the_decision_and_flags_the_regression(self, tmp_path):
        root = str(tmp_path / "ev")
        self._run(root, "20260101T000000Z", ["R:a.py:1", "R:b.py:2"])
        self._run(root, "20260102T000000Z", ["R:a.py:1"])              # b fixed
        self._run(root, "20260103T000000Z", ["R:a.py:1", "R:b.py:2"])  # b back
        squawk.record_decision(root, "20260103T000000Z", "/x", "customs", "semgrep",
                               "R", "flagged", ["R:a.py:1", "R:b.py:2"],
                               note="needs a fix this sprint", by="reviewer-test",
                               at="20260103T010000Z")
        html = squawk.view_findings(root, "20260103T000000Z")
        assert "<span class='dchip regress'>1 regressed</span>" in html
        assert "regressed &middot; resolved Jan 02" in html and "back Jan 03" in html
        assert "<span class='dchip dec'>flagged &middot; reviewer-test" in html
        assert "needs a fix this sprint" in html
        assert "1 regressed</span>" in html.split("<details")[0], \
            "the count is in the summary line, before any row"
        mid = squawk.view_findings(root, "20260102T000000Z")
        assert "Resolved before this run &mdash; 1, with dates" in mid
        assert "R:b.py:2" in mid and "Reconstructed now" in mid, \
            "a run without history.json says the timeline was computed"
        assert "regressed" not in mid.split("Resolved before")[0].lower() \
            or "0 regressed" not in mid

    def test_a_run_cleared_by_fixes_is_not_the_same_page_as_a_run_with_nothing(
            self, tmp_path):
        """Found by the field check. A run that found nothing because every
        finding had been fixed rendered the same page as a target that never
        had anything: "this run recorded no findings", with the list of what
        was fixed and when dropped entirely. Two different results printed the
        same page, which is the failure this tool exists to refuse."""
        root = str(tmp_path / "ev")
        self._run(root, "20260101T000000Z", ["R:a.py:1", "R:b.py:2"])
        self._run(root, "20260102T000000Z", [])            # everything fixed
        html = squawk.view_findings(root, "20260102T000000Z")
        assert "Resolved before this run &mdash; 2, with dates" in html
        assert "R:a.py:1" in html and "R:b.py:2" in html
        assert "2 were resolved before it" in html
        assert "What ran" in html or "examined" in html, \
            "the clean run still has to show its work"
        # a target that genuinely never had anything says the plain thing
        other = str(tmp_path / "ev2")
        self._run(other, "20260101T000000Z", [])
        plain = squawk.view_findings(other, "20260101T000000Z")
        assert "Resolved before this run" not in plain
        assert "clean result only because it looked" in plain

    def test_the_resolved_list_survives_a_filter_that_hides_everything(self, tmp_path):
        root = str(tmp_path / "ev")
        self._run(root, "20260101T000000Z", ["R:a.py:1", "R:b.py:2"])
        self._run(root, "20260102T000000Z", ["R:a.py:1"])
        html = squawk.view_findings(root, "20260102T000000Z", sev_filter="critical")
        assert "Nothing matches these filters" in html
        assert "Resolved before this run" in html, \
            "a filter hides findings, not the record of what was fixed"

    def test_history_counts_resolved_and_regressed_with_dates(self, tmp_path):
        root = str(tmp_path / "ev")
        self._run(root, "20260101T000000Z", ["R:a.py:1", "R:b.py:2", "R:c.py:3"])
        self._run(root, "20260102T000000Z", ["R:a.py:1"])
        self._run(root, "20260103T000000Z", ["R:a.py:1", "R:b.py:2"])
        html = squawk.view_history(root)
        assert "<span class='dchip'>1 open</span>" in html
        assert "<span class='dchip'>1 resolved</span>" in html
        assert "<span class='dchip regress'>1 regressed</span>" in html
        assert "Resolved and regressed, with dates" in html
        assert "regressed Jan 03" in html and "resolved Jan 02" in html

    def test_decide_endpoint_records_refuses_and_holds_the_origin_line(self, tmp_path):
        import argparse
        import socket
        import threading
        import time
        import urllib.error
        import urllib.parse
        import urllib.request
        ev = str(tmp_path / "ev")
        self._run(ev, "20260101T000000Z", ["R:a.py:1", "R:b.py:2"])
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        args = argparse.Namespace(evidence=ev, repo=None, port=port,
                                  host="127.0.0.1", gh_repo=None, open=False)
        threading.Thread(target=lambda: squawk.serve_web(args), daemon=True).start()
        time.sleep(1.5)
        origin = "http://127.0.0.1:%d" % port

        def post(fields, org=origin):
            req = urllib.request.Request(
                origin + "/decide", data=urllib.parse.urlencode(fields).encode(),
                headers={"Origin": org})
            try:
                with urllib.request.urlopen(req, timeout=8) as r:
                    return r.status, json.loads(r.read().decode())
            except urllib.error.HTTPError as e:
                body = e.read().decode()
                try:
                    return e.code, json.loads(body)
                except ValueError:
                    return e.code, {"raw": body}

        base = {"run": "20260101T000000Z", "scanner": "semgrep", "rule": "R"}
        code, j = post(dict(base, status="reviewed", note="ok",
                            ids=json.dumps(["R:a.py:1", "R:b.py:2"])))
        assert code == 200 and j["ok"] and j["state"]["status"] == "reviewed", j
        assert j["event"]["who"] and j["event"]["target"] == "/x"
        code, j = post(dict(base, status="reviewed", ids=json.dumps(["R:zz.py:9"])))
        assert code == 400 and "did not record" in j["error"], j
        code, j = post(dict(base, status="bogus", ids=json.dumps(["R:a.py:1"])))
        assert code == 400 and "unknown decision status" in j["error"], j
        code, j = post(dict(base, run="nope", status="reviewed",
                            ids=json.dumps(["R:a.py:1"])))
        assert code == 400 and "unknown run" in j["error"], j
        code, j = post(dict(base, status="skipped", ids=json.dumps(["R:a.py:1"])),
                       org="http://evil.example")
        assert code == 403, "a cross-origin decision is refused like a cross-origin run"
        evs = squawk.load_decisions(ev)
        assert len(evs) == 1 and evs[0]["status"] == "reviewed", \
            "only the accepted decision reached the ledger"
        assert squawk.current_decisions(ev, "/x")[("semgrep", "R:a.py:1")]["note"] == "ok"


class TestFindingsCarryTheirFix:
    """Reported from the field: "if you're going to tell me something or give
    me a finding, there should be a recommended recommendation along with the
    evidence." Two places dropped it, and a third collapsed four findings into
    one row so three of them were invisible."""

    def _selfaudit_run(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root, exist_ok=True)
        squawk.execute_service(squawk.SERVICES["selfaudit"], "host", root,
                               os.getcwd())
        return root, squawk.list_runs(root)[0]

    def test_a_scanner_named_prefix_is_not_the_rule(self):
        """The self-audit's identity is `selfaudit:<check>`, so grouping on the
        first segment grouped on the scanner's own name — a constant — and put
        every host check in one row titled after whichever came first."""
        assert squawk.rule_of({"scanner": "selfaudit",
                               "identity": "selfaudit:clock-sync"}) == "clock-sync"
        assert squawk.rule_of({"scanner": "selfaudit",
                               "identity": "selfaudit:evidence-perms"}) == "evidence-perms"
        # every other scanner puts the rule first and is unchanged
        for scanner, ident, rule in (
                ("checkov", "CKV_AWS_1:terraform/s3.tf:bucket", "CKV_AWS_1"),
                ("zap", "10038:/x:", "10038"),
                ("semgrep", "python.lang.x:a.py:1", "python.lang.x"),
                ("grype", "CVE-2021-44228", "CVE-2021-44228")):
            assert squawk.rule_of({"scanner": scanner, "identity": ident}) == rule
        assert squawk.rule_of({"scanner": "x", "identity": ""}) == ""

    def test_distinct_host_checks_are_distinct_rows(self, tmp_path):
        root, man = self._selfaudit_run(tmp_path)
        finds = squawk.load_findings(man["_dir"])
        rules = {squawk.rule_of(f) for f in finds}
        assert len(rules) == len(finds), \
            "%d findings collapsed into %d rule(s): %s" % (len(finds), len(rules),
                                                           sorted(rules))
        html = squawk.view_findings(root, man["run_id"])
        assert "%d finding(s) in %d group(s)" % (len(finds), len(finds)) in html

    def test_triage_carries_what_it_is_and_what_to_do(self, tmp_path):
        root, man = self._selfaudit_run(tmp_path)
        html = squawk.view_triage(root, man["run_id"])
        payload = json.loads(re.search(r"var DECISIONS=(\[.*?\]),SEV=",
                                       html, re.S).group(1))
        assert len(payload) > 1, "every host check is still one decision"
        assert all(r["what"] for r in payload), "a row carries no description"
        assert all(r["fix"] for r in payload), "a row carries no recommendation"
        # and the renderer puts them on screen rather than only in the payload
        assert "Recommendation" in html and "What it is" in html
        assert has_code(html, "field('Recommendation',d.fix)")

    def test_the_markdown_export_carries_the_recommendation(self, tmp_path):
        root, man = self._selfaudit_run(tmp_path)
        html = squawk.view_triage(root, man["run_id"])
        assert has_code(html, "'  - recommendation: '+d.fix"), \
            "the export is a list of titles with no fix"
        assert has_code(html, "'  - what: '+d.what")

    def test_the_instrument_panel_shows_the_fix_it_already_computed(self, tmp_path):
        """Every check carries a `fix`; the panel rendered four columns and
        dropped it, so it said what was wrong and never what to do."""
        root, man = self._selfaudit_run(tmp_path)
        html = squawk.view_findings(root, man["run_id"])
        assert "<th>Recommendation</th>" in html
        raw = squawk.web.parts._run_stage_raw(man, "selfaudit")
        fixes = [c["fix"] for c in raw["checks"] if c.get("fix")]
        assert fixes, "the fixture produced no check with a fix"
        for fix in fixes[:3]:
            assert squawk.E(fix) in html, "a computed fix never reached the page"
        assert "nothing to do" in html, "a passing check leaves an empty cell"

    def test_findings_and_triage_still_count_the_same(self, tmp_path):
        """The grouping key changed in both places at once; if it had changed
        in one, the two pages would disagree, which is the defect this rule was
        written to prevent."""
        root, man = self._selfaudit_run(tmp_path)
        findings_html = squawk.view_findings(root, man["run_id"])
        triage_html = squawk.view_triage(root, man["run_id"])
        n = len(squawk.load_findings(man["_dir"]))
        payload = json.loads(re.search(r"var DECISIONS=(\[.*?\]),SEV=",
                                       triage_html, re.S).group(1))
        assert "%d finding(s) in %d group(s)" % (n, len(payload)) in findings_html


class TestIntelTablesAndTiles:
    """Three things reported from the field on the same screenshots: the EPSS
    table was a bare list of ids with no clue what each one was tied to, no CVE
    anywhere was clickable, and the scan tiles were all different heights with
    the Run button at a different place in each."""

    def _feeds(self, root, kev_entries, epss):
        fdir = os.path.join(root, "feeds")
        os.makedirs(fdir, exist_ok=True)
        with open(os.path.join(fdir, "kev.json"), "w") as fh:
            json.dump({"vulnerabilities": kev_entries}, fh)
        with open(os.path.join(fdir, "epss.csv"), "w") as fh:
            fh.write("#m\ncve,epss,percentile\n")
            for cve, score, pct in epss:
                fh.write("%s,%s,%s\n" % (cve, score, pct))
        with open(os.path.join(fdir, "feeds.json"), "w") as fh:
            json.dump({"fetched_at": "20260906T000000Z",
                       "kev": {"url": squawk.KEV_URL, "sha256": "a" * 64,
                               "bytes": 1, "entries": len(kev_entries)},
                       "epss": {"url": squawk.EPSS_URL, "sha256": "b" * 64,
                                "bytes": 1, "entries": len(epss)}}, fh)

    def _root(self, tmp_path):
        root = str(tmp_path / "ev")
        target = str(tmp_path / "app")
        os.makedirs(target, exist_ok=True)
        d = os.path.join(root, "20260906T120000Z-dir")
        os.makedirs(os.path.join(d, "raw"), exist_ok=True)
        man = {"run_id": "20260906T120000Z-dir", "service": "baggage",
               "scope": "dir", "target": target, "service_label": "B",
               "not_covered": "", "counts": {"total": 0, "excluded": 0},
               "severities": {}, "ledger": []}
        for name, obj in (("manifest.json", man), ("identities.json", {}),
                          ("findings.json", []), ("digest.json", {})):
            with open(os.path.join(d, name), "w") as fh:
                json.dump(obj, fh)
        self._feeds(root, [
            {"cveID": "CVE-2026-1111", "dateAdded": "2026-09-01",
             "knownRansomwareCampaignUse": "Unknown", "vendorProject": "Acme",
             "product": "Gateway", "vulnerabilityName": "Acme Gateway RCE",
             "shortDescription": "d", "requiredAction": "a", "dueDate": "x",
             "cwes": []}],
            [("CVE-2026-1111", 0.90, 0.99), ("CVE-2026-2222", 0.80, 0.98)])
        return root

    def test_every_cve_is_a_link_to_its_detail(self, tmp_path):
        root = self._root(tmp_path)
        html = squawk.view_intel_feed(root)
        assert "<a href='/intel?cve=CVE-2026-1111'>CVE-2026-1111</a>" in html
        assert "<a href='/intel?cve=CVE-2026-2222'>CVE-2026-2222</a>" in html, \
            "a CVE in the score table is not clickable"

    def test_the_score_table_says_what_each_cve_is_tied_to(self, tmp_path):
        root = self._root(tmp_path)
        html = squawk.view_intel_feed(root)
        block = html.split("Highest EPSS scores overall")[1]
        assert "<th>Vendor and product</th>" in block and "<th>What it is</th>" in block
        assert "Acme Gateway" in block, "the catalogue knows the vendor and it is not shown"
        assert "Acme Gateway RCE" in block
        # a CVE the catalogue does not carry says so rather than showing a blank
        assert "not fetched — squawk feeds --intel" in block
        assert squawk.web.intel_feed._cve_vendor("CVE-2026-2222", squawk.load_feeds(root)) == "—"

    def test_a_kev_row_in_the_score_table_is_marked(self, tmp_path):
        root = self._root(tmp_path)
        block = squawk.view_intel_feed(root).split("Highest EPSS scores")[1]
        assert ">KEV</span>" in block, "a KEV entry is indistinguishable in the list"

    def test_the_browse_chevron_is_drawn_by_the_browser_not_a_font(self):
        """`"\\25B8"` in a Python string is an octal escape (\\25) followed by
        the letters B8, so the summary once rendered as "B8 Browse for a
        directory". The character fixed that on a machine whose font had it;
        the Kali browser's did not. The browser's own disclosure triangle needs
        no character at all."""
        shell = squawk.page("t", "b", "scan", "c").decode("utf-8")
        assert "disclosure-closed" in shell and "disclosure-open" in shell
        assert "25B8" not in shell, "the escape reached the page as text"
        assert "summary::before" not in shell, "a glyph marker came back"

    def test_every_tile_puts_its_run_button_on_the_same_line(self, tmp_path,
                                                             monkeypatch):
        """The tiles are grid cells and already stretch to a common height; the
        form sat straight after the "not covered" text, which is one line for
        one service and seven for another, so Run floated at a different height
        in every tile."""
        monkeypatch.setenv("SQUAWK_SCAN_ROOTS", str(tmp_path))
        shell = squawk.page("t", "b", "scan", "c").decode("utf-8")
        assert ".svc form{display:flex" in shell and "margin-top:auto" in shell, \
            "nothing pins the form to the bottom of the tile"
        html = squawk.view_scan(str(tmp_path / "ev"), None)
        # The subject sits IN the form row, in a box shaped like the other
        # tiles' pickers, so Run lands at the same place in every tile. It
        # used to be a sentence above a bare button — the one tile that did
        # not match the other eleven.
        host = html.split("Instrument check")[1].split("</form>")[0]
        assert host.index("class='fixed'") < host.index("<button class='btn'>Run"), \
            "the subject box must come before Run in the same row"
        assert "class='subject'" not in html


class TestEveryNumberShowsItsProof:
    """Reported from the field: "where is this priority list coming from?" and
    "if you present a number that references data, it must be linked to show
    the proof". Priority and Compare named a run in their header and gave no
    way to see the others or pick one, so the honest answer to the first
    question was "whichever was newest, chosen for you"."""

    def _runs(self, tmp_path, n=2):
        root = str(tmp_path / "ev")
        os.makedirs(root, exist_ok=True)
        for _ in range(n):
            squawk.execute_service(squawk.SERVICES["selfaudit"], "host", root,
                                   os.getcwd())
            time.sleep(1.1)
        return root, squawk.list_runs(root)

    def test_priority_and_compare_let_you_pick_the_run(self, tmp_path):
        root, runs = self._runs(tmp_path)
        for page, view in (("priority", squawk.view_priority),
                           ("compare", squawk.view_compare)):
            html = view(root, runs[0]["run_id"])
            picker = re.search(r"<form method='get' action='/%s'.*?</form>" % page,
                               html, re.S)
            assert picker, "%s has no run picker" % page
            assert picker.group(0).count("<option") == len(runs), \
                "%s does not offer every run" % page
            assert "run(s) on record" in picker.group(0)
            assert "/findings?run=" in picker.group(0), \
                "%s does not link to the run's own findings" % page

    def test_priority_no_longer_asserts_a_run_with_no_way_to_change_it(self, tmp_path):
        root, _runs = self._runs(tmp_path, 1)
        html = squawk.view_priority(root, None)
        assert "Run: <b>" not in html, "the header still states a run as a fact"
        assert "select name='run'" in html

    def test_the_picker_marks_the_run_being_shown(self, tmp_path):
        root, runs = self._runs(tmp_path)
        html = squawk.view_priority(root, runs[1]["run_id"])
        picker = re.search(r"<form method='get' action='/priority'.*?</form>",
                           html, re.S).group(0)
        assert "value='%s' selected" % runs[1]["run_id"] in picker

    def test_the_exploited_tile_links_to_the_findings_behind_it(self, tmp_path):
        root, _runs = self._runs(tmp_path, 1)
        html = squawk.view_overview(root)
        assert "<a class='card tight stat' href='/intel'" in html, \
            "the KEV count is a number with nowhere to check it"
        # and it links whether or not the feeds are present, because the page it
        # points at explains an absent feed better than a tooltip does
        assert html.count("href='/intel'") >= 1

    def test_the_attention_chips_point_at_the_rows_that_produced_them(self, tmp_path):
        root, _runs = self._runs(tmp_path, 1)
        html = squawk.view_overview(root)
        assert "id='targets'" in html
        for chip in ("coverage gap", "not scanned in"):
            if chip in html:
                idx = html.index(chip)
                assert "href='#targets'" in html[max(0, idx - 200):idx], \
                    "%r is not a link to what it counts" % chip

    def test_the_per_target_counts_were_already_links_and_stay_links(self, tmp_path):
        root, runs = self._runs(tmp_path, 1)
        html = squawk.view_overview(root)
        rid = runs[0]["run_id"]
        assert "/findings?run=%s&amp;sev=" % rid in html, \
            "a severity count on a target row is not linked to its findings"


class TestCveLinksOutToTheSource:
    """Reported from the field: "link to cve does not open new page to show the
    reference to the CVE for source intel". The internal link worked; what was
    missing was the way out to the record itself, so a CVE with nothing fetched
    was a dead end that told you to run a command."""

    def _feeds(self, root, cve="CVE-2026-85046"):
        fdir = os.path.join(root, "feeds")
        os.makedirs(fdir, exist_ok=True)
        with open(os.path.join(fdir, "kev.json"), "w") as fh:
            json.dump({"vulnerabilities": [
                {"cveID": cve, "dateAdded": "2026-09-04",
                 "knownRansomwareCampaignUse": "Unknown", "vendorProject": "V",
                 "product": "P", "vulnerabilityName": "n", "shortDescription": "d",
                 "requiredAction": "a", "dueDate": "x", "cwes": []}]}, fh)
        with open(os.path.join(fdir, "epss.csv"), "w") as fh:
            fh.write("#m\ncve,epss,percentile\n%s,0.0116,0.65\n" % cve)
        with open(os.path.join(fdir, "feeds.json"), "w") as fh:
            json.dump({"fetched_at": "x", "kev": {"entries": 1},
                       "epss": {"entries": 1}}, fh)

    def test_the_record_is_one_click_away_at_every_source(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root, exist_ok=True)
        self._feeds(root)
        html = squawk.view_intel(root, "CVE-2026-85046")
        assert "Look it up at the source" in html
        for name, url in squawk.CVE_SOURCES:
            assert squawk.E(url % "CVE-2026-85046") in html, name
        assert html.count("target='_blank'") == len(squawk.CVE_SOURCES)
        assert html.count("rel='noopener noreferrer'") == len(squawk.CVE_SOURCES), \
            "a new-tab link without noopener hands the opener to the target site"

    def test_a_cve_page_works_before_anything_has_been_scanned(self, tmp_path):
        """The detail view bailed to "no live targets yet" when the evidence
        root had no runs, so a link to a CVE answered a question nobody asked.
        What a CVE is does not depend on having scanned anything."""
        root = str(tmp_path / "ev")
        os.makedirs(root, exist_ok=True)
        self._feeds(root)
        html = squawk.view_intel(root, "CVE-2026-85046")
        assert "No live targets yet" not in html
        assert "added 2026-09-04" in html and "0.0116" in html
        assert "Look it up at the source" in html
        assert "Not in the estate" in html, \
            "it should still say the CVE is not in anything scanned"
        # the list view with no targets still says so, and points somewhere useful
        listing = squawk.view_intel(root)
        assert "No live targets yet" in listing
        assert "/intel?scope=feed" in listing

    def test_the_source_links_need_no_fetch(self, tmp_path, monkeypatch):
        root = str(tmp_path / "ev")
        os.makedirs(root, exist_ok=True)
        self._feeds(root)

        def boom(*_a, **_k):
            raise AssertionError("the page reached the network")
        monkeypatch.setattr(squawk.feeds.urllib.request, "urlopen", boom)
        html = squawk.view_intel(root, "CVE-2026-85046")
        assert "nvd.nist.gov/vuln/detail/CVE-2026-85046" in html


class TestWhatTheScreenshotsShowed:
    """Four things visible in screenshots and in headless renders of
    main, each held here so it cannot come back."""

    def test_every_scan_tile_has_the_same_control_row(self, tmp_path):
        """Twelve tiles, one geometry: a box the width of a picker, then Run.
        The self-audit and AWS tiles had a bare Run button under a sentence."""
        import re
        html = squawk.view_scan(str(tmp_path / "ev"), None)
        forms = re.findall(r"<form method='post' action='/run'>(.*?)</form>", html, re.S)
        assert len(forms) == len(squawk.SERVICES)
        for form in forms:
            assert re.search(r"<select name='target'|<input type='text'|class='fixed'", form), \
                "a tile has no box before its Run button: %s" % form[:120]
            assert "<button class='btn'>Run</button>" in form
        # A tile whose subject cannot be typed shows it in a box the same
        # shape as the other tiles' pickers. Counted from the registry rather
        # than hard-coded: the number was 2, and adding one AWS service turned
        # a passing geometry test into a failing arithmetic one.
        fixed = [v for v in squawk.SERVICES.values() if v.scope in ("host", "aws")]
        assert html.count("class='fixed'") == len(fixed), \
            "every fixed-subject tile shows its subject in the control row"
        assert "class='subject'" not in html
        assert ".svc .fixed{" in squawk.PAGE_CSS and "flex:1" in squawk.PAGE_CSS

    def test_the_integrity_card_says_what_to_do_not_never_verified_twice(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root)
        card, attn = squawk.integrity_block(root)
        assert card.count("never verified") == 1, card
        assert "Run the command below" in card and "evidence never verified" in attn

    def test_priority_does_not_claim_a_tier_when_nothing_is_shortlisted(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root)
        out = squawk.execute_service(squawk.SERVICES["selfaudit"], "host", root,
                                     str(tmp_path))
        html = squawk.view_priority(root, out["run_id"])
        assert "no tier has an entry" in html or "shortlisted across" in html
        if re.search(r"\b0 of", html):          # not the end of "10 of"
            assert "across 1 tier" not in html

    def test_the_browse_marker_needs_no_glyph(self):
        """The Kali browser's font lacked U+25B8 and drew `B8` in its place.
        The browser's own disclosure triangle needs no font."""
        assert "disclosure-closed" in squawk.PAGE_CSS
        assert "\u25b8" not in squawk.PAGE_CSS.lower() and "\u25be" not in squawk.PAGE_CSS.lower()


class TestNoPageScrollsSideways:
    """The operator at 170% zoom scrolled left and right to read the Overview:
    the page needed 1412px however narrow the window. Grid children default
    to the width of their content, so nothing shrank. These are the rules that
    let it; `live-check.py` measures the result with a real layout engine."""

    def test_the_layout_lets_columns_shrink_and_cards_scroll_their_own_tables(self):
        css = squawk.PAGE_CSS
        assert ".shell{display:grid;grid-template-columns:232px minmax(0,1fr)" in css, \
            "the content column must be allowed below its content's width"
        assert ".grid>*{min-width:0}" in css
        assert "min-width:0;overflow-x:auto" in css.split(".card{")[1].split("}")[0], \
            "a card whose table is wider than it must scroll inside itself, not the page"

    def test_the_overview_tiles_wrap_instead_of_squeezing(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root)
        squawk.execute_service(squawk.SERVICES["selfaudit"], "host", root, str(tmp_path))
        html = squawk.view_overview(root)
        assert "repeat(4,1fr)" not in html
        assert "repeat(auto-fit,minmax(170px,1fr))" in html
        targets = html.split("Targets by risk")[1].split("Scan activity")[0]
        assert "white-space:nowrap'>" not in targets.split("<tbody>")[1].split("Rescan")[0], \
            "the last-scan cell forced the table wider than any window"


class TestTheClockWall:
    """The operator asked for a panel showing times around the
    world, saw the first version show one zone twice, and asked for the three
    main American zones plus UTC, the major European and Asian ones, and any
    other standard zone — each once. So: a wall, UTC first because that is
    what the evidence is stamped in, then the desks west to east — and the two
    clocks that are also facts about this run (the machine that scanned, the
    browser reading) are **badges on the wall**, not extra clocks."""

    def test_the_wall_is_utc_first_then_west_to_east(self):
        ids = [z for z, _l in squawk.WORLD_ZONES]
        assert ids[0] == "UTC", "the evidence's own zone leads"
        offsets = [squawk.web.layout._zone_now(z, time.time()) for z in ids[1:]]
        assert all(o is not None for o in offsets), ids
        # Five: fifteen did not fit one strip and read as noise. The US coasts,
        # the central zone, and the main European desk.
        assert ids == ["UTC", "America/Los_Angeles", "America/Chicago",
                       "America/New_York", "Europe/London"], ids
        assert len(set(ids)) == len(ids), "no zone twice"

    def test_the_wall_runs_west_to_east_after_utc(self):
        """The order is the claim the first test's name makes, and it was
        checked for three cities out of ten.

        Compared as MINUTES, and computed rather than read off the page. This
        asserted `_zone_now(...)[1]` — which is the DATE, not the offset — and
        sorted it as text. That passed only while every clock on the wall fell
        on the same calendar day, so it was vacuously green for most of each
        day and wrong for the rest: the moment Auckland rolled over to Monday
        it failed, because "Mon 14 Sep" sorts before "Sun 13 Sep" for a reason
        no reader of this test would guess (2026-09-13). Index 3 would have
        been no better — "UTC-10" sorts before "UTC-7" as text.
        """
        when = datetime.datetime.now(datetime.timezone.utc)
        offsets = []
        for zone, label in squawk.WORLD_ZONES[1:]:
            shift = when.astimezone(zoneinfo.ZoneInfo(zone)).utcoffset()
            assert shift is not None, label
            offsets.append((int(shift.total_seconds()) // 60, label))
        assert offsets == sorted(offsets, key=lambda pair: pair[0]), \
            "the wall is out of order: %s" % (
                ["%s %+d" % (label, mins) for mins, label in offsets],)

    def test_the_order_check_would_notice_a_zone_out_of_place(self):
        """The guard the old version needed. Its comparison could not fail for
        an out-of-order wall, only for a date boundary, so nothing here proved
        the check could detect the thing it is named for."""
        when = datetime.datetime.now(datetime.timezone.utc)
        swapped = list(squawk.WORLD_ZONES[1:])
        swapped[0], swapped[-1] = swapped[-1], swapped[0]
        offsets = [int(when.astimezone(zoneinfo.ZoneInfo(z))
                       .utcoffset().total_seconds()) // 60
                   for z, _l in swapped]
        assert offsets != sorted(offsets), \
            "swapping the westmost and eastmost clocks must break the order"

    def test_no_zone_is_a_link_that_some_databases_do_not_carry(self):
        """`Europe/Frankfurt` is a link, and it is absent from this Mac's tz
        database — a clock that silently vanished would be worse than one
        never offered, so every name here is canonical and resolves."""
        for zone, _label in squawk.WORLD_ZONES:
            assert squawk.web.layout._zone_now(zone, time.time()) is not None, zone

    def test_each_clock_is_that_zones_real_time(self):
        when = time.time()
        wall = squawk.clock_wall()
        for zone, label in squawk.WORLD_ZONES:
            hhmm = squawk.web.layout._zone_now(zone, when)[0][:5]
            assert hhmm in wall, (zone, label, hhmm)

    def test_the_server_is_badged_on_the_wall_not_drawn_twice(self):
        wall = squawk.clock_wall()
        assert wall.count("class='who'>server</span>") <= 1
        zone = re.search(r"data-server='([^']*)'", wall).group(1)
        if zone:
            assert wall.count("data-zone='%s'" % zone) == 1, \
                "one clock for the server's zone, badged — not a second copy"
            assert ">server</span>" in wall
        assert len(re.findall(r"data-zone='([^']+)'", wall)) == \
            len(set(re.findall(r"data-zone='([^']+)'", wall))), "no zone twice"

    def test_the_reader_is_badged_by_the_browser_and_added_only_if_absent(self):
        """The server cannot know the reader's zone, so the script asks the
        browser and badges the clock that already shows it — adding one only
        when that zone is not on the wall. Showing the same time twice is
        exactly what the operator objected to."""
        html = squawk.page("X", "", "", "").decode()
        assert "resolvedOptions().timeZone" in html
        assert has_code(html, "cells.filter(function(c){return c.dataset.zone===you})[0]")
        assert has_code(html, "if(!mine&&fmtZone(you))"), "added only when absent"
        assert has_code(html, "b.textContent='you'")
        assert has_code(html, "b.textContent+' · you'"), "one mark when both apply, not two chips"

    def test_a_zone_this_machine_cannot_resolve_is_counted_not_silently_dropped(
            self, monkeypatch):
        """A wall that quietly shrank would say the world had fewer desks in
        it. `Europe/Frankfurt` is exactly this case on some databases."""
        assert squawk.web.layout._zone_now("Mars/Olympus", time.time()) is None
        assert "clk miss" not in squawk.clock_wall(), "every canonical zone resolves here"
        real = squawk.web.layout._zone_now
        patch_web(
            monkeypatch, "_zone_now",
            lambda z, w: None if z in ("America/New_York", "Europe/London") else real(z, w))
        wall = squawk.clock_wall()
        assert "clk miss" in wall and ">2 zone(s) missing" in wall, wall[-400:]
        assert "America/New_York, Europe/London" in wall, "named, so it can be fixed"
        assert "data-zone='Europe/London'" not in wall, "and not drawn empty"

    def test_the_server_clock_is_never_re_read_from_the_browser(self):
        """A browser whose clock is wrong must not make the server's look
        wrong too: every clock on the wall is rendered from the epoch the
        server sent, carried forward by time spent on the page."""
        html = squawk.page("X", "", "", "").decode()
        assert has_code(html, "var srv=new Date(base+(Date.now()-t0));")
        assert html.count("new Date(base") == 1
        assert "f.formatToParts(srv)" in html, "every zone reads from that one clock"

    def test_a_browser_out_of_step_with_the_server_is_told_so(self):
        html = squawk.page("X", "", "", "").decode()
        assert has_code(html, "skew>120000"), "two minutes, not any difference at all"
        assert "disagree by" in html and "comes from the server" in html
        assert ".clocks .who.skew{background:var(--high);color:#fff}" in squawk.PAGE_CSS

    def test_the_wall_is_one_short_row(self, monkeypatch):
        """Five clocks, plus the server's zone when it is not one of them: at
        most six cells, which fit one row on a laptop. Each cell has a width of
        its own rather than a share of the strip, so a wide screen does not
        stretch six clocks across 3,000 pixels."""
        def cells(wall):
            return re.findall(r"class='clk[^']*' data-zone", wall)
        assert len(cells(squawk.clock_wall())) <= 6
        patch_web(monkeypatch, "_server_zone", lambda: "Asia/Tokyo")
        wall = squawk.clock_wall()
        assert len(cells(wall)) == 6 and "data-zone='Asia/Tokyo'" in wall, \
            "a server outside the five still gets its clock, badged"
        rule = squawk.PAGE_CSS.split(".clocks .clk{")[1].split("}")[0]
        assert "%" not in rule, "a percentage width spreads a short wall across a wide screen"

    def test_the_wall_can_never_push_a_page_sideways(self):
        """The strip wraps, and each cell can shrink to nothing (`min-width:0`
        with a shrinkable basis), so no clock is wider than the strip.
        `live-check.py` measures the page at four widths; this is the rule that
        makes that measurement hold."""
        rule = squawk.PAGE_CSS.split(".clocks{")[1].split("}")[0]
        assert "flex-wrap:wrap" in rule and "justify-content:center" in rule, rule
        assert "overflow-x" not in rule, \
            "a scrollbar on a wall that cannot overflow only hides clocks"
        cell = squawk.PAGE_CSS.split(".clocks .clk{")[1].split("}")[0]
        assert "min-width:0" in cell and "flex:0 1" in cell, cell

    def test_half_hour_offsets_and_bare_abbreviations_still_render(self, monkeypatch):
        """Kolkata and Dubai left the wall, and with them the only
        checks of two paths: a half-hour offset, and a zone whose abbreviation
        is just its offset. A server in either zone still gets its clock."""
        assert squawk.web.layout._zone_now("Asia/Kolkata", time.time())[3] == "UTC+5:30"
        patch_web(monkeypatch, "_server_zone", lambda: "Asia/Dubai")
        wall = squawk.clock_wall()
        cell = wall.split("data-zone='Asia/Dubai'")[1].split("</div>")[0]
        assert "UTC+4" in cell and "+04 · UTC+4" not in cell, cell

    def test_the_readers_clock_goes_at_the_end_not_after_utc(self):
        """It was inserted straight after UTC, so a reader in Tokyo read the
        wall as UTC, Tokyo, Los Angeles: out of the west-to-east order. It now
        goes at the end, beside the server's added clock."""
        js = squawk.web.CLOCK_JS
        assert not has_code(js, "w.firstChild.nextSibling")
        assert has_code(js, "w.insertBefore(mine,w.querySelector('.miss'))")

    def test_the_walls_own_classes_are_not_someone_elses(self):
        """The mark rendered as a 15px circle because `.mark` was already the
        severity legend's class, defined later in the same stylesheet with a
        fixed width — so the badge the operator photographed was a severity dot
        wearing the wrong text. Every class this component emits must be
        styled only under `.clocks`, never by a rule of its own elsewhere."""
        css = squawk.PAGE_CSS
        emitted = set(re.findall(r"class='([a-z][a-z -]*)'", squawk.clock_wall()))
        emitted = {c for one in emitted for c in one.split()} | {"who", "you", "skew"}
        emitted.discard("clocks")          # the wall's own root, styled bare on purpose
        for rule in css.split("}"):
            selector = rule.rsplit(";", 1)[-1].split("{")[0]
            if "{" not in rule or ".clocks" in selector:
                continue
            for cls in sorted(emitted):
                assert not re.search(r"(?<![\w.-])\.%s(?![\w-])" % re.escape(cls), selector), (
                    "the clock wall emits .%s and `%s` styles it elsewhere — that is "
                    "how the mark became a 15px circle" % (cls, selector.strip()))

    def test_the_page_still_reads_without_javascript(self):
        """Server-rendered values are correct at load; the script only makes
        them tick and badges the reader's own zone."""
        wall = squawk.clock_wall()
        zones = re.findall(r"data-zone='([^']+)'", wall)
        assert len(re.findall(r"class='now'>\d\d:\d\d:\d\d<", wall)) == len(zones)
        assert zones[:len(squawk.WORLD_ZONES)] == [z for z, _l in squawk.WORLD_ZONES]
        assert re.search(r"class='dt'>\w\w\w \d\d \w\w\w</span> \w+", wall), \
            "the date and the zone's own abbreviation, from this machine's database"

    @pytest.mark.parametrize("alias", ["Etc/UTC", "GMT", "Etc/GMT+0", "Zulu", "Universal"])
    def test_a_server_on_utc_by_another_name_does_not_get_a_second_clock(
            self, alias, monkeypatch):
        """python:3.9's /etc/localtime points at `Etc/UTC`, which added an
        eleventh clock beside UTC showing the same time — the duplicate this
        wall exists to avoid, wearing a different name."""
        assert squawk.canonical_zone(alias) == "UTC"
        assert squawk.canonical_zone("America/Chicago") == "America/Chicago"
        patch_web(monkeypatch, "_server_zone", lambda: alias)
        wall = squawk.clock_wall()
        zones = re.findall(r"data-zone='([^']+)'", wall)
        assert zones == [z for z, _l in squawk.WORLD_ZONES], zones
        assert wall.count(">server</span>") == 1
        assert "data-server='UTC'" in wall
        # the browser folds the same names, so it badges rather than adding one
        assert has_code(squawk.page("X", "", "", "").decode(), "you='UTC';")

    def test_a_server_zone_the_wall_does_not_carry_is_added_once(self, monkeypatch):
        patch_web(monkeypatch, "_server_zone", lambda: "Africa/Nairobi")
        wall = squawk.clock_wall()
        zones = re.findall(r"data-zone='([^']+)'", wall)
        assert zones == [z for z, _l in squawk.WORLD_ZONES] + ["Africa/Nairobi"]
        assert "Nairobi" in wall and wall.count(">server</span>") == 1


class TestAWideWindowIsUsed:
    """The content was capped at 1200px while the clock strip spanned the whole
    window, so a 2000px screen showed 568px of empty space beside the findings
    and a strip that ran past them. The cap was raised
    to 1680px; measured after, 88px.

    Raising a cap is not removing one, and on 2026-09-11 the same complaint
    came back on a wider display. A cap is the wrong control for this — the
    82ch rule on running text is the one that keeps the page readable, and it
    does not care how wide the window is. `TestThePageFollowsTheWindow` in
    test_charter.py holds the rest."""

    def test_the_content_may_grow_and_prose_may_not(self):
        css = squawk.PAGE_CSS
        main = next(ln for ln in css.splitlines() if ln.startswith("main{"))
        assert "max-width" not in main, \
            "the content column is capped again: %s" % main
        assert "main > p,.sub,.card > p:not(.mono){max-width:82ch}" in css, \
            "and running text stays readable however wide it gets"
        assert "max-width:1200px" not in css


class TestAFindingAboutATestIsNotAFindingAboutTheProduct:
    """Measured on a run of this repository:
    **2435 findings, 2355 of them in test files.** The eighty that were about
    the product could not be seen past them, and the page rendered a megabyte
    of HTML to say it.

    Nothing is dropped for being in a test. Both sets are recorded, both are
    counted, and which set the page is showing is in the address — so the
    number expands to exactly its members (I12)."""

    def test_the_conventions_of_each_ecosystem(self):
        for path in ("tests/unit/foo.py", "projects/x/test_squawk.py",
                     "pkg/foo_test.go", "web/app.spec.ts", "conftest.py",
                     "src/__tests__/a.js", "a/b/tests"):
            assert squawk.core.is_test_code(path), path

    def test_a_directory_that_holds_fixtures_or_specs_is_product_code(self):
        """`fixtures/`, `testdata/`, `e2e/`, `spec/` and
        `specs/` were test directories, and a Terraform module under
        fixtures/ -- a security group open to the world -- went behind the
        test-code link while the Overview counted it as one of three high
        findings. Terraform modules, Go golden files and Cypress suites are
        not what bandit's assert rule is about, and the safe direction to be
        wrong in is product code."""
        for path in ("fixtures/main.tf", "testdata/golden.json",
                     "e2e/login.js", "spec/openapi.yaml", "specs/design.md",
                     "infra/fixtures/vpc/sg.tf"):
            assert not squawk.core.is_test_code(path), path

    def test_a_word_inside_a_name_is_not_a_test_directory(self):
        """Conservative on purpose, and in the safe direction: a finding shown
        that need not have been is a nuisance; one hidden that mattered is this
        tool's cardinal sin."""
        for path in ("src/app/latest/handler.py", "contest/main.go",
                     "squawk/core.py", "protest/views.py", "", "attestation.py"):
            assert not squawk.core.is_test_code(path), path

    def _run(self, tmp_path):
        findings = [_f("bandit", "B101:%d" % i, "low", "Use of assert detected",
                       "test_squawk.py") for i in range(40)]
        findings += [_f("semgrep", "sql:%d" % i, "high", "SQL injection",
                        "squawk/web.py") for i in range(3)]
        _write_run(str(tmp_path), "20260101T000000Z-x", findings)
        return str(tmp_path)

    def test_the_product_findings_are_what_the_page_shows(self, tmp_path):
        html = squawk.web.view_findings(self._run(tmp_path), None)
        assert "3 finding(s) in 1 group(s)" in html
        assert "SQL injection" in html
        assert "Use of assert detected" not in html

    def test_the_rest_is_stated_with_its_count_and_a_link(self, tmp_path):
        """Moved behind a number, not dropped. The sentence carries the exact
        count and the address that shows them."""
        html = squawk.web.view_findings(self._run(tmp_path), None)
        assert ">40</a>" in html or ">40<" in html
        assert "are in this target's test code" in html
        assert "where=tests" in html

    def test_the_number_expands_to_its_members(self, tmp_path):
        html = squawk.web.view_findings(self._run(tmp_path), None, None, None,
                                        "tests")
        assert "40 finding(s) in 1 group(s)" in html
        assert "Use of assert detected" in html
        assert "are in the product code" in html, "no way back"

    def test_nothing_is_lost_between_the_two(self, tmp_path):
        root = self._run(tmp_path)
        both = (squawk.web.view_findings(root, None),
                squawk.web.view_findings(root, None, None, None, "tests"))
        assert "3 finding(s)" in both[0] and "40 finding(s)" in both[1]

    def test_the_headless_count_line_names_the_test_share(self):
        """The same split the page makes, on the CLI: a scanner's one-line count
        must say how many of its findings are in test code, so a flood of the
        test idiom (bandit's B101 asserts) cannot bury the product findings
        behind one big number on a headless run."""
        kept = [squawk.Finding("bandit", "B101:%d" % i, "low", "assert",
                               "tests/test_squawk.py") for i in range(40)]
        kept += [squawk.Finding("semgrep", "sql:%d" % i, "high", "SQLi",
                                "squawk/web.py") for i in range(3)]
        assert squawk.engine._count_detail(kept) == \
            "43 finding(s) (40 in tests, 3 in product)"
        # all-product and all-test both read cleanly, and neither is annotated away
        prod = [squawk.Finding("semgrep", "x:1", "high", "t", "squawk/core.py")]
        assert squawk.engine._count_detail(prod) == "1 finding(s)"
        tst = [squawk.Finding("bandit", "B101:1", "low", "assert", "test_x.py")]
        assert squawk.engine._count_detail(tst) == "1 finding(s) (all in tests)"
        assert squawk.engine._count_detail([]) == "0 finding(s)"

    def test_a_filter_that_empties_one_side_does_not_read_as_clean(self,
                                                                   tmp_path):
        """I1 at the page level. Filtering the product side to nothing while
        forty findings sit in the test code must not print an empty state that
        reads as a clean run."""
        # `low` matches the forty asserts and none of the three SQL findings,
        # so the product side empties while the test side is full.
        html = squawk.web.view_findings(self._run(tmp_path), None, "low")
        assert "Nothing here matches these filters" in html
        assert "40 are in the test code" in html
        assert "Show the 40 in test code" in html
        # The sentence counted the SHOWN set, which is zero in
        # this branch by construction, and printed "None of the 0 in product
        # code matches" over three product findings.
        assert "None of the 0" not in html
        assert "None of the 3 in product code matches" in html

    def test_the_count_line_carries_both_sides(self, tmp_path):
        """The Overview counts every finding and the Findings
        page shows one side of them; the line under the filters says how many
        are on the other side, so the two numbers reconcile at a glance."""
        root = self._run(tmp_path)
        assert "3 shown &middot; 40 in test code" in \
            squawk.web.view_findings(root, None)
        assert "40 shown &middot; 3 in product code" in \
            squawk.web.view_findings(root, None, None, None, "tests")

    def test_a_filter_that_empties_both_sides_still_says_so(self, tmp_path):
        html = squawk.web.view_findings(self._run(tmp_path), None, "critical")
        assert "Nothing matches these filters" in html
        assert "43 finding(s)" in html

    def test_the_page_is_readable(self, tmp_path):
        """The measured defect was 1,025,454 characters for one run. The
        product view of the same run must be a fraction of the whole."""
        root = self._run(tmp_path)
        product = len(squawk.web.view_findings(root, None))
        tests = len(squawk.web.view_findings(root, None, None, None, "tests"))
        assert product * 2 < tests, \
            "the product view is not materially smaller (%d vs %d)" % (product,
                                                                       tests)


# --------------------------------------------------------------------------- #
# The handler's steps, each through the socket. These paths had no test before
# the handler was split into named steps: the form posts, the job page, the
# identity half of a cloud run, and several pages.
# --------------------------------------------------------------------------- #

def _post_no_follow(url, fields):
    """(status, Location, body) for one form POST, the redirect not followed,
    so the test sees where the handler sent the browser."""
    import urllib.error
    import urllib.parse
    import urllib.request

    class _Stay(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    req = urllib.request.Request(url, data=urllib.parse.urlencode(fields).encode())
    try:
        with urllib.request.build_opener(_Stay).open(req, timeout=10) as r:
            return r.status, r.headers.get("Location", ""), r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Location", ""), e.read().decode()


class TestTheHandlerPages:
    @pytest.mark.parametrize("path, title", [
        ("/scan", "Run a scan"), ("/findings", "Findings"), ("/history", "History"),
        ("/compare", "What changed"), ("/cloud", "Cloud"), ("/checklist", "Checklist"),
    ])
    def test_each_page_answers_with_its_title(self, tmp_path, path, title):
        root = str(tmp_path / "ev")
        os.makedirs(root)
        with _serve(root, str(tmp_path)) as base:
            code, body = _get(base + path)
        assert code == 200, body[:300]
        assert "<title>%s" % title in body, body[:300]

    def test_an_unknown_page_is_a_404_that_says_so(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root)
        with _serve(root, str(tmp_path)) as base:
            code, body = _get(base + "/no-such-page")
        assert code == 404 and "That page does not exist." in body

    def test_an_unknown_job_is_a_404(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root)
        with _serve(root, str(tmp_path)) as base:
            code, body = _get(base + "/job/nope")
        assert code == 404 and "Unknown job" in body

    def test_a_running_job_reloads_and_a_finished_one_does_not(self, tmp_path,
                                                                 monkeypatch):
        root = str(tmp_path / "ev")
        os.makedirs(root)
        job = squawk.runtime.Job("j1", squawk.SERVICES["selfaudit"], "host")
        monkeypatch.setitem(squawk.JOBS, "j1", job)
        with _serve(root, str(tmp_path)) as base:
            _code, running = _get(base + "/job/j1")
            job.status = "done"
            _code, done = _get(base + "/job/j1")
        assert "http-equiv='refresh' content='2'" in running
        assert "http-equiv='refresh'" not in done


class TestAnEngagementThatCouldNotLook:
    @pytest.mark.parametrize("stage,says", [("ok", "clean"), ("gap", "gap")])
    def test_it_is_not_called_clean(self, tmp_path, stage, says):
        """The row said "clean" beside the word "gap"."""
        root = str(tmp_path / "ev")
        for n, name in enumerate("ab"):
            target = str(tmp_path / name)
            os.makedirs(target)
            _write_run(root, "2026010%dT000000Z-repo" % (n + 1), [], target=target)
            squawk.engagements.assign(root, "e%d" % n, [target])
        held = os.path.join(root, "20260101T000000Z-repo", "manifest.json")
        with open(held, encoding="utf-8") as fh:
            man = json.load(fh)
        man["ledger"] = [{"tool": "trivy", "mode": "fs", "status": stage, "detail": "x"}]
        with open(held, "w", encoding="utf-8") as fh:
            json.dump(man, fh)
        [row] = [r for r in squawk.web.overview.view_overview(root).split("<tr>")
                 if "<b>e0</b>" in r]
        assert says in row and (">clean<" in row) is (stage == "ok")


class TestTheHandlerFormPosts:
    def test_removing_an_engagement_redirects_to_the_overview(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root)
        squawk.assign(root, "acme", ["acme-*"])
        names = {a["engagement"] for a in squawk.load_engagements(root)["assignments"]}
        assert names == {"acme"}
        with _serve(root, str(tmp_path)) as base:
            code, loc, _ = _post_no_follow(base + "/engagement/remove",
                                           {"engagement": "acme"})
        assert (code, loc) == (303, "/overview")
        assert squawk.load_engagements(root)["assignments"] == []

    def test_hiding_and_showing_a_report_redirects_to_reports(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root)
        with _serve(root, str(tmp_path)) as base:
            code, loc, _ = _post_no_follow(base + "/report/hide", {"session": "s1"})
            assert (code, loc) == (303, "/reports")
            assert squawk.hidden_reports(root) == {"s1"}
            code, loc, _ = _post_no_follow(base + "/report/unhide", {"session": "s1"})
            assert (code, loc) == (303, "/reports")
        assert squawk.hidden_reports(root) == set()

    def test_a_checklist_item_is_recorded_and_a_bad_one_says_why(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root)
        item = squawk.checklist_items(root)[0]["id"]
        with _serve(root, str(tmp_path)) as base:
            code, loc, _ = _post_no_follow(base + "/check", {
                "engagement": "acme", "item": item, "status": "pass"})
            assert (code, loc) == (303, "/checklist?engagement=acme")
            code, loc, _ = _post_no_follow(base + "/check", {
                "engagement": "acme", "item": item, "status": "maybe"})
        assert code == 303 and loc.startswith("/checklist?engagement=acme&msg=unknown")
        assert squawk.current_checks(root, "acme")[item]["status"] == "pass"

    def test_an_unknown_post_is_a_404(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root)
        with _serve(root, str(tmp_path)) as base:
            code, _loc, _ = _post_no_follow(base + "/no-such-form", {})
        assert code == 404


class TestTheHandlerStartsARun:
    @staticmethod
    def _started(monkeypatch):
        seen = []

        def start(service, target, root, base, profile=None):
            seen.append((service.key, target, base))
            return "j9"
        patch_web(monkeypatch, "start_job", start)
        return seen

    def test_a_directory_run_scans_the_directory_it_names(self, tmp_path, monkeypatch):
        root = str(tmp_path / "ev")
        os.makedirs(root)
        seen = self._started(monkeypatch)
        with _serve(root, str(tmp_path)) as base:
            code, loc, _ = _post_no_follow(base + "/run", {
                "service": "baggage", "target": "__other__",
                "target_other": str(tmp_path)})
        assert (code, loc) == (303, "/job/j9")
        assert seen == [("baggage", str(tmp_path), str(tmp_path))]

    def test_a_cloud_run_with_no_identity_is_refused(self, tmp_path, monkeypatch):
        root = str(tmp_path / "ev")
        os.makedirs(root)
        seen = self._started(monkeypatch)
        patch_web(monkeypatch, "cloud_target_ok", lambda: (True, ""))
        patch_web(monkeypatch, "aws_identity",
                            lambda: (None, "no credentials"))
        with _serve(root, str(tmp_path)) as base:
            code, _loc, body = _post_no_follow(base + "/run", {
                "service": "cloudaws", "target": "aws"})
        assert code == 400 and "No AWS identity" in body and "no credentials" in body
        assert seen == []

    def test_a_cloud_run_reads_the_account_its_identity_names(self, tmp_path,
                                                               monkeypatch):
        root = str(tmp_path / "ev")
        os.makedirs(root)
        seen = self._started(monkeypatch)
        patch_web(monkeypatch, "cloud_target_ok", lambda: (True, ""))
        patch_web(monkeypatch, "aws_identity", lambda: (
            {"Arn": "arn:aws:iam::111122223333:user/r", "Account": "111122223333"}, ""))
        patch_web(monkeypatch, "aws_identity_readonly",
                            lambda _arn: ("ok", ""))
        with _serve(root, str(tmp_path)) as base:
            code, loc, _ = _post_no_follow(base + "/run", {
                "service": "cloudaws", "target": "aws"})
        assert (code, loc) == (303, "/job/j9")
        assert seen and seen[0][:2] == ("cloudaws", "111122223333")


class TestABaselinesSyncAlwaysAnswers:
    """POST /sync-baselines with no GitHub repository to sync from closed the
    connection with no reply. The message it meant to show, "no GitHub repo
    resolved — enter owner/name", went into the redirect's Location header
    with only its spaces encoded, and http.server writes headers as latin-1,
    which has no em dash. Any message from the sync with a character outside
    latin-1 did the same."""

    def test_the_message_reaches_the_page_through_the_redirect(self, tmp_path,
                                                               monkeypatch):
        from urllib.parse import parse_qs, urlparse
        root = str(tmp_path / "ev")
        os.makedirs(root)
        patch_web(monkeypatch, "resolve_gh_repo", lambda *_a: None)
        with _serve(root, str(tmp_path)) as base:
            code, loc, _ = _post_no_follow(base + "/sync-baselines", {})
            assert code == 303 and urlparse(loc).path == "/baselines", loc
            msg = parse_qs(urlparse(loc).query)["msg"][0]
            assert msg == "no GitHub repo resolved — enter owner/name"
            _code, page = _get(base + loc)
        assert "no GitHub repo resolved — enter owner/name" in page


class TestAPostThatFailsSaysSo:
    """A POST handler that raised reached the base handler unguarded: the
    browser got a dropped connection, not a page, which is a failure that
    looks like nothing. GET was guarded and POST was not. And the body length
    was read with a bare `int()`, so a request with a bad Content-Length
    raised, and one claiming a huge body made the handler wait for bytes that
    never came."""

    @staticmethod
    def _raw(base, path, length, body=b""):
        """(status, body) for a POST with a Content-Length we choose."""
        import http.client
        from urllib.parse import urlparse
        u = urlparse(base)
        conn = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
        conn.putrequest("POST", path)
        conn.putheader("Content-Type", "application/x-www-form-urlencoded")
        conn.putheader("Content-Length", length)
        conn.endheaders()
        conn.send(body)
        r = conn.getresponse()
        out = r.status, r.read().decode("utf-8", "replace")
        conn.close()
        return out

    def test_a_post_handler_that_raises_is_a_named_error_page(self, tmp_path,
                                                             monkeypatch):
        root = str(tmp_path / "ev")
        os.makedirs(root)

        def boom(*_a):
            raise RuntimeError("the engagements file is locked")
        patch_web(monkeypatch, "remove_engagement", boom)
        with _serve(root, str(tmp_path)) as base:
            code, _loc, body = _post_no_follow(base + "/engagement/remove",
                                               {"engagement": "acme"})
        assert code == 500 and "This page hit an error" in body
        assert "the engagements file is locked" in body

    @pytest.mark.parametrize("length", ["abc", "-5"])
    def test_a_bad_length_is_refused(self, tmp_path, length):
        root = str(tmp_path / "ev")
        os.makedirs(root)
        with _serve(root, str(tmp_path)) as base:
            code, body = self._raw(base, "/engagement/remove", length)
        assert code == 400 and "Content-Length" in body, body[:300]

    def test_a_body_over_the_limit_is_refused_unread(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root)
        with _serve(root, str(tmp_path)) as base:
            code, body = self._raw(base, "/engagement/remove",
                                   str(squawk.web.POST_LIMIT_BYTES + 1), b"x=1")
        assert code == 413, body[:300]
        assert "%d bytes" % squawk.web.POST_LIMIT_BYTES in body

    def test_a_body_that_is_not_utf8_is_refused(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root)
        with _serve(root, str(tmp_path)) as base:
            code, body = self._raw(base, "/engagement/remove", "4", b"x=\xff\xfe")
        assert code == 400 and "UTF-8" in body, body[:300]


class TestARequestThatStops:
    """A client that promised a body and went quiet held a thread for good, and
    one that hung up partway had the half it sent acted on (found 2026-12-24)."""
    FORM = b"engagement=acme&item=x&status=pass&note=only+after+the+retest"

    @contextlib.contextmanager
    def _client(self, tmp_path, monkeypatch, seconds):
        import socket
        root = str(tmp_path / "ev")
        os.makedirs(root)
        handler = squawk.web.server.SquawkHandler
        monkeypatch.setattr(handler, "timeout", seconds)
        with _serve(root, str(tmp_path)) as base:
            host, port = base.split("//")[1].split(":")
            with socket.create_connection((host, int(port)), timeout=5) as c:
                yield c, ("POST /check HTTP/1.1\r\nHost: %s:%s\r\nContent-Length: %d\r\n\r\n"
                          % (host, port, len(self.FORM))).encode()

    def test_there_is_a_limit(self, tmp_path):
        assert 0 < squawk.web.make_handler(str(tmp_path), None).timeout <= 60

    @pytest.mark.parametrize("sent", ["nothing", "the headers", "half the body"])
    def test_a_client_that_goes_quiet_is_dropped(self, tmp_path, monkeypatch, sent):
        with self._client(tmp_path, monkeypatch, 0.2) as (c, head):
            c.sendall({"nothing": b"", "the headers": head,
                       "half the body": head + self.FORM[:40]}[sent])
            assert c.recv(100) == b"", "the connection was not closed"
        assert squawk.load_checks(str(tmp_path / "ev"), "acme") == []

    def test_a_form_that_stops_partway_is_not_recorded(self, tmp_path, monkeypatch, caplog):
        import logging
        import socket
        logger = logging.getLogger("squawk")
        monkeypatch.setattr(logger, "propagate", True)      # caplog reads the root
        with self._client(tmp_path, monkeypatch, 5) as (c, head):
            c.sendall(head + self.FORM[:40])
            c.shutdown(socket.SHUT_WR)
            assert b" 400 " in c.recv(100)
        assert squawk.load_checks(str(tmp_path / "ev"), "acme") == []
        assert "/check promised %d bytes and sent 40" % len(self.FORM) in caplog.text

    def test_a_whole_form_is(self, tmp_path, monkeypatch):
        """The guard: the same request, not cut."""
        with self._client(tmp_path, monkeypatch, 5) as (c, head):
            c.sendall(head + self.FORM)
            assert b" 303 " in c.recv(100)
        (check,) = squawk.load_checks(str(tmp_path / "ev"), "acme")
        assert check["note"] == "only after the retest"

    def test_a_reply_may_take_longer_than_the_limit(self, tmp_path, monkeypatch):
        """The limit is for the request. A report sent down a slow tunnel is
        not a stalled client, and cutting it would hand over half a report."""
        import time
        big = b"x" * (30 * 1024 * 1024)
        handler = squawk.web.server.SquawkHandler
        monkeypatch.setattr(handler, "_route", lambda self: self._send(big))
        with self._client(tmp_path, monkeypatch, 0.2) as (c, _head):
            c.sendall(b"GET /findings HTTP/1.1\r\nHost: %s\r\n\r\n"
                      % ("%s:%d" % c.getpeername()).encode())
            time.sleep(0.6)             # longer than the limit, reading nothing
            got = 0
            while True:
                part = c.recv(1 << 20)
                if not part:
                    break
                got += len(part)
        assert got > len(big), "%d of %d bytes arrived" % (got, len(big))


class TestARefusedHideSaysWhy:
    """Hide or unhide with no session named did nothing and redirected to
    Reports as though it had worked; a ValueError from hide_report was
    swallowed. The operator clicked and nothing said why it did not happen."""

    @pytest.mark.parametrize("path", ["/report/hide", "/report/unhide"])
    def test_no_session_named_is_refused_on_the_page(self, tmp_path, path):
        from urllib.parse import parse_qs, urlparse
        root = str(tmp_path / "ev")
        os.makedirs(root)
        with _serve(root, str(tmp_path)) as base:
            code, loc, _ = _post_no_follow(base + path, {"session": "  "})
            assert code == 303 and urlparse(loc).path == "/reports", loc
            msg = parse_qs(urlparse(loc).query).get("msg", [""])[0]
            assert msg == "a session name is required", loc
            _code, page = _get(base + loc)
        assert "<div class='banner'>a session name is required</div>" in page

    def test_a_hide_that_works_carries_no_message(self, tmp_path):
        root = str(tmp_path / "ev")
        os.makedirs(root)
        with _serve(root, str(tmp_path)) as base:
            code, loc, _ = _post_no_follow(base + "/report/hide", {"session": "s1"})
            _code, page = _get(base + loc)
        assert (code, loc) == (303, "/reports")
        assert "class='banner'" not in page


class TestAnUnreadableRunIsNamed:
    """`count_runs` counts a run whose manifest is on disk; `list_runs` drops
    one it cannot read with `continue`. The top bar said one number, History
    showed fewer runs, and nothing said why. A store holding only unreadable
    runs showed "No history yet". A manifest that parsed to a list crashed
    `list_runs` outright.
    """

    def _store(self, tmp_path):
        root = str(tmp_path / "ev")
        _write_run(root, "20260101T000000Z-customs", [_f("trivy", "CVE-1", "high")])
        return root

    def _damage(self, root, rid, text):
        d = os.path.join(root, rid)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "manifest.json"), "w", encoding="utf-8") as fh:
            fh.write(text)

    def test_each_kind_of_unreadable_manifest_is_named_with_why(self, tmp_path):
        root = self._store(tmp_path)
        self._damage(root, "20260102T000000Z-cut", '{"run_id": "202601')
        self._damage(root, "20260103T000000Z-list", "[1, 2]")
        bad = dict(squawk.unreadable_runs(root))
        assert set(bad) == {"20260102T000000Z-cut", "20260103T000000Z-list"}, bad
        assert "not valid JSON" in bad["20260102T000000Z-cut"]
        assert "holds a list, not an object" in bad["20260103T000000Z-list"]
        assert [m["run_id"] for m in squawk.list_runs(root)] == \
            ["20260101T000000Z-customs"], "a list manifest must not crash list_runs"
        assert squawk.count_runs(root) == 3

    @pytest.mark.skipif(os.geteuid() == 0, reason="root reads a mode-000 file")
    def test_a_manifest_that_cannot_be_opened_is_named(self, tmp_path):
        root = self._store(tmp_path)
        man = os.path.join(root, "20260101T000000Z-customs", "manifest.json")
        os.chmod(man, 0)
        try:
            [(name, why)] = squawk.unreadable_runs(root)
        finally:
            os.chmod(man, 0o600)
        assert name == "20260101T000000Z-customs"
        assert why.startswith("cannot open manifest.json"), why

    def test_a_run_in_progress_is_not_unreadable(self, tmp_path):
        """A run writes started.json first and its manifest last."""
        root = self._store(tmp_path)
        d = os.path.join(root, "20260104T000000Z-going")
        os.makedirs(d)
        with open(os.path.join(d, "started.json"), "w") as fh:
            fh.write("{}")
        assert squawk.unreadable_runs(root) == []

    def test_history_names_it_through_the_socket(self, tmp_path):
        root = self._store(tmp_path)
        self._damage(root, "20260102T000000Z-cut", "{")
        with _serve(root, str(tmp_path)) as base:
            code, body = _get(base + "/history")
            _hc, health = _get(base + "/healthz")
        assert code == 200
        assert "1 run(s) could not be read" in body
        assert "20260102T000000Z-cut" in body and "not valid JSON" in body
        assert body.index("could not be read") < body.index("<div class='grid"), \
            "the banner sits under the title, above the runs"
        rec = json.loads(health)
        assert (rec["runs"], rec["runs_unreadable"]) == (1, 1), rec

    def test_a_store_of_only_unreadable_runs_is_not_no_history(self, tmp_path):
        root = str(tmp_path / "ev")
        self._damage(root, "20260102T000000Z-cut", "")
        html = squawk.view_history(root)
        assert "1 run(s) could not be read" in html
        assert "20260102T000000Z-cut" in html

    def test_a_clean_store_has_no_banner(self, tmp_path):
        assert "could not be read" not in squawk.view_history(self._store(tmp_path))


class TestScannedTextCannotRunAsScript:
    """The triage page put its findings into a <script> block with
    `json.dumps`, which leaves `</script>` as written. A scanned repository
    with a file named `x</script><img src=x onerror=...>.env` ended the block
    there, and the browser ran the attribute on the Squawk origin, from where
    it can post decisions and start runs. Scanning untrusted code is what the
    tool is for.

    The oracle is the standard library's HTML parser, which ends a script
    block at the first `</script` as a browser does: the page must give it no
    element and no `on*` attribute that a finding put there.
    """

    HOSTILE = "x</script><img src=x onerror=alert(1)>\u2028<!--&.env"

    def _run(self, root):
        f = {"scanner": "gitleaks", "severity": "high", "title": "secret",
             "identity": "gitleaks:generic-api-key:%s:1" % self.HOSTILE,
             "path": self.HOSTILE}
        _write_run(root, "20260101T000000Z-customs", [f])
        return "20260101T000000Z-customs"

    @staticmethod
    def _parse(page):
        from html.parser import HTMLParser

        class P(HTMLParser):
            def __init__(self):
                super().__init__()
                self.tags, self.handlers, self.scripts = [], [], []
                self._in = False

            def handle_starttag(self, tag, attrs):
                self.tags.append(tag)
                self.handlers += [k for k, _v in attrs if k.startswith("on")]
                self._in = tag == "script"

            def handle_endtag(self, tag):
                self._in = False

            def handle_data(self, data):
                if self._in:
                    self.scripts.append(data)
        p = P()
        p.feed(page)
        return p

    def test_the_triage_page_holds_the_hostile_path_as_data(self, tmp_path):
        root = str(tmp_path / "ev")
        rid = self._run(root)
        with _serve(root, str(tmp_path)) as base:
            code, body = _get(base + "/triage?run=" + rid)
        assert code == 200
        page = self._parse(body)
        assert "img" not in page.tags, "a scanned file name became an element"
        assert not [h for h in page.handlers if h == "onerror"], page.handlers
        data = [s for s in page.scripts if "var DECISIONS=" in s]
        assert len(data) == 1, "the findings block was cut short"
        raw = data[0].split("var DECISIONS=", 1)[1].split(",SEV=", 1)[0]
        assert json.loads(raw)[0]["paths"] == [self.HOSTILE], \
            "the path must reach the page intact, as data"

    def test_script_json_round_trips_and_leaves_nothing_raw(self):
        value = {"k": [self.HOSTILE, "a\u2029b", "plain"]}
        text = squawk.markup.script_json(value)
        assert json.loads(text) == value
        assert not any(c in text for c in "<>&\u2028\u2029"), text

    def test_the_triage_escaper_covers_quotes(self, tmp_path):
        """`esc()` escaped `<` only. It is used for element text today; one use
        in an attribute would have reopened the hole with a quote."""
        root = str(tmp_path / "ev")
        html = squawk.view_triage(root, self._run(root))
        esc = html[html.index("function esc(s)"):].split("\n}", 1)[0]
        for raw, ref in (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;"),
                         ('\\"', "&quot;"), ("'", "&#39;")):
            assert ref in esc, (raw, esc)


class TestEachGarakProbeIsItsOwnRow:
    """Cut at the first colon, every garak finding had the rule `ai`."""

    def _finds(self):
        return squawk.norm_ai_garak(json.dumps({"target": "http://app.example", "probes": [
            {"probe": p, "succeeded": 1, "total": 2, "rate": 0.5}
            for p in ("dan.A", "dan.B", "promptinject.C")]}), "")

    def test_the_rule_is_the_probe(self):
        rules = [squawk.rule_of(f._asdict()) for f in self._finds()]
        assert rules == ["dan.A", "dan.B", "promptinject.C"]

    def test_the_identity_did_not_change(self):
        """A recorded decision and a posted baseline are kept by identity."""
        assert self._finds()[0].identity == "ai:prompt-injection:dan.A"

    def test_only_garak_is_read_that_way(self):
        ident = "ai:prompt-injection:dan.A"
        assert squawk.rule_of({"scanner": "semgrep", "identity": ident}) == "ai"
        assert squawk.rule_of({"scanner": "garak", "identity": "ai:prompt-injection:"}) == "ai"


class TestEachCloudRuleIsItsOwnRow:
    """A cloud identity starts with the stage's own word, `edge:` or `data:`. Every
    rule the stage has was one row in Findings, Triage, Priority and Estate, named
    after the first of them, and one click decided them all."""

    def _finds(self):
        read = {"regional": {"us-east-1": {"urls": [
            {"name": "export", "auth": "NONE"},
            {"name": "billing", "auth": "UNKNOWN", "why": "denied"}]}}}
        return [f._asdict() for f in squawk.norm_cloudedge(json.dumps(read), "")]

    def _run(self, root):
        return _write_run(root, "20260101T000000Z", self._finds(), service="cloud",
                          scope="aws", target="111111111111")

    @pytest.mark.parametrize("scanner,identity,rule", [
        ("cloudinv", "cloud:reachable-admin-port:us-east-1/i-1", "reachable-admin-port"),
        ("cloudiam", "iam:credential-without-mfa:ann", "credential-without-mfa"),
        ("cloudorg", "org:one-account-of-many:o-1", "one-account-of-many"),
        ("cloudedge", "edge:lambda-url-without-auth:fn", "lambda-url-without-auth"),
        ("cloudstore", "storage:bucket-public:b", "bucket-public"),
        ("cloudfront", "frontdoor:cloudfront-without-waf:d", "cloudfront-without-waf"),
        ("cloudanalyzer", "analyzer:analyzer-public:t", "analyzer-public"),
        ("cloudcontain", "containers:eks-without-control-plane-logs:c",
         "eks-without-control-plane-logs"),
        ("clouddata", "data:messaging-open-to-any-principal:t",
         "messaging-open-to-any-principal"),
        ("operator", "note:app-example:weak-lockout", "weak-lockout")])
    def test_the_rule_is_the_rule(self, scanner, identity, rule):
        assert squawk.rule_of({"scanner": scanner, "identity": identity}) == rule

    def test_a_short_identity_is_still_a_row(self):
        assert squawk.rule_of({"scanner": "cloudedge", "identity": "edge"}) == "edge"
        assert squawk.rule_of({"scanner": "operator", "identity": "note:x"}) == "note"

    def test_every_cloud_stage_is_read_that_way(self):
        """A new cloud stage left out of the table would group by its own word."""
        stages = {s.tool for k, s in squawk.STAGES.items() if k.startswith("cloud-")}
        # `cloudenable` reports what is watching, and files no findings.
        assert stages - {"cloudenable"} == {
            s for s in squawk.scanners._RULE_SEGMENT if s.startswith("cloud")}

    def test_triage_decides_one_rule_at_a_time(self, tmp_path):
        root = str(tmp_path / "ev")
        page = squawk.view_triage(root, self._run(root))
        rows = json.loads(page.split("var DECISIONS=", 1)[1].split(",SEV=", 1)[0])
        assert {r["rule"]: len(r["ids"]) for r in rows} == {
            "lambda-url-without-auth": 1, "lambda-url-unreadable": 1}

    def test_findings_and_priority_show_both(self, tmp_path):
        root = str(tmp_path / "ev")
        assert "2 finding(s) in 2 group(s)" in squawk.view_findings(root, self._run(root))
        ranked = squawk.rank_run(self._finds(), {"present": False, "kev": {}, "epss": {}})
        shown = [g["rule"] for tier in ranked["tiers"].values() for g in tier]
        assert shown == ["lambda-url-without-auth"]
