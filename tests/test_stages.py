"""The stage registry and the probe stages' guards."""

import json
import os
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk

from support import (
    _patch_all,
)


class TestRegistryWiring:
    """A scanner that exists in one registry and not the others is a stage that
    silently never runs."""

    def test_selfaudit_is_registered_everywhere(self):
        assert "selfaudit" in squawk.SCANNERS
        assert "selfaudit" in squawk.STAGES
        assert "selfaudit" in squawk.SERVICES
        assert "selfaudit" in squawk.NORMALIZERS

    def test_every_stage_has_a_normalizer(self):
        for key, spec in squawk.STAGES.items():
            assert spec.tool in squawk.NORMALIZERS, \
                "stage %s produces output nothing can parse" % key

    def test_every_service_stage_exists(self):
        for svc in squawk.SERVICES.values():
            for stage in svc.stages:
                assert stage in squawk.STAGES, \
                    "service %s names a stage that does not exist: %s" % (svc.key, stage)

    def test_every_service_has_a_known_domain(self):
        """A service added without a domain (or with a typo) has nowhere to be
        listed. The empty-string default makes an untagged service fail here."""
        for svc in squawk.SERVICES.values():
            assert svc.domain in squawk.stages.DOMAINS, \
                "service %s has domain %r, not one of %s" % (
                    svc.key, svc.domain, squawk.stages.DOMAINS)

    def test_the_listing_groups_every_service_under_its_domain(self, capsys):
        """`squawk services` lists every service once, with its key appearing in
        domain order -- web services before code, code before cloud, and so on."""
        from squawk.cli import list_services
        list_services()
        out = capsys.readouterr().out
        for svc in squawk.SERVICES.values():
            assert out.count("  %s " % svc.key) == 1, "%s listed %d times" % (
                svc.key, out.count("  %s " % svc.key))
        # keys appear grouped: all of one domain's keys before the next domain's
        order = [k for d in squawk.stages.DOMAINS
                 for k in squawk.SERVICES if squawk.SERVICES[k].domain == d]
        positions = [out.index("  %s " % k) for k in order]
        assert positions == sorted(positions), "services are not grouped by domain"

    def test_web_and_cloud_and_ai_domains_hold_the_expected_services(self):
        by_domain = {}
        for svc in squawk.SERVICES.values():
            by_domain.setdefault(svc.domain, set()).add(svc.key)
        assert {"recon", "liveprobe", "activeprobe"} <= by_domain["web"]
        assert {"cloudinventory", "cloudaws"} <= by_domain["cloud"]
        assert "skillaudit" in by_domain["ai"]            # the AI domain's static half
        assert "selfaudit" in by_domain["host"]


class TestActiveProbe:
    """The active-scan service. It exists because the passive baseline cannot
    find injectable flaws; it sends real attack traffic, so it must be honest
    about that, time-boxed, and held behind the private-target rail."""

    def test_service_is_registered_under_the_url_scope(self):
        svc = squawk.SERVICES["activeprobe"]
        assert svc.scope == "url", "the DAST rail (dast_target_ok) applies to url scope"
        assert svc.stages == ("zap-active",)
        assert "attack" in svc.not_covered.lower()
        assert "you own" in svc.not_covered.lower()

    def test_stage_runs_the_full_scan_time_boxed_as_an_arg_list(self):
        import types
        ctx = types.SimpleNamespace(target="http://127.0.0.1:3000",
                                    raw_path="/ev/run/raw/zap-active.json")
        cmd, timeout = squawk.stage_zap_active(ctx)
        assert isinstance(cmd, list) and all(isinstance(a, str) for a in cmd), \
            "an arg list, never a shell string"
        assert "zap-full-scan.py" in cmd, "the active scanner, not the passive baseline"
        assert "-T" in cmd and cmd[cmd.index("-T") + 1] == "20", "whole-scan cap"
        assert "-m" in cmd, "spider cap"
        assert "http://127.0.0.1:3000" in cmd
        assert timeout > 20 * 60, "subprocess timeout must sit above the -T cap"

    def test_active_and_baseline_are_distinct_stages_of_the_same_tool(self):
        a, b = squawk.STAGES["zap-active"], squawk.STAGES["zap-baseline"]
        assert a.tool == b.tool == "zap"
        assert a.mode != b.mode
        assert a.writes_report and b.writes_report

    def test_active_findings_can_witness_an_attack(self):
        """7500 is scoped to scanners that can see an attack; the active
        scanner is one of them."""
        assert squawk.SCANNERS["zap"].kind in squawk.WITNESS_KINDS

    def test_the_rail_refuses_a_public_target(self, monkeypatch):
        monkeypatch.delenv("SQUAWK_DAST_ACK", raising=False)
        ok, reason = squawk.dast_target_ok("http://93.184.216.34/")
        assert not ok, reason


class TestAMemoryBudgetForTheProbe:
    """Field report: *"live app probe steals all of my memory to copy text
    from cli."* ZAP's launcher takes a quarter of the memory it believes it
    has as its heap — and in a container under cgroup v2 it reads the HOST's,
    so a container limit changes nothing about how much ZAP asks for. The
    first version of this shipped that wrong premise and the operator's probe
    failed on it the same day. The lever that works is ZAP's own JVM
    properties file, measured 2026-09-08."""

    @staticmethod
    def _ctx(tmp_path, toml, service="activeprobe", target="http://127.0.0.1:3000"):
        prof = squawk.Profile("p", "--profile", squawk.parse_toml(toml))
        prof.validate()
        ctx = squawk.RunContext(target, "url", str(tmp_path / "r"), "",
                                service=service, profile=prof)
        ctx.raw_path = str(tmp_path / "r" / "raw" / "zap.json")
        return ctx

    def test_the_heap_is_set_where_zap_reads_it_and_the_container_is_not_capped(
            self, tmp_path, monkeypatch):
        """Not a container limit. ZAP takes a quarter of the memory it believes
        it has, and in a container under cgroup v2 it reads the *host's* —
        measured identical with and without `docker -m` (`Available memory:
        7933 MB · Using JVM args: -Xmx1983m`). `-m` was also measured to break
        this image's scan outright, so the heap goes in the JVM properties
        file ZAP actually reads."""
        monkeypatch.setattr(squawk.stages, "tool_path", lambda name: None)
        raw = tmp_path / "r" / "raw"
        raw.mkdir(parents=True)
        ctx = self._ctx(tmp_path, '[targets."http://127.0.0.1:3000"]\nzap_memory_mb = 1024\n')
        for build in (squawk.stage_zap_active, squawk.stage_zap_baseline):
            cmd, _t = build(ctx)
            assert "--memory-swap" not in cmd, "a container cap breaks this image"
            before_image = cmd[:cmd.index(squawk.ZAP_IMAGE)]
            assert "-m" not in before_image, "no docker memory cap, measured to break it"
            mount = next(a for a in cmd if a.endswith("%s:ro" % squawk.ZAP_JVM_PROPS))
            path = mount.split(":")[0]
            with open(path) as fh:
                assert fh.read().strip() == "-Xmx1024m", "the heap ZAP will use"
            assert path.startswith(str(raw)), "written into the run's own evidence"

    def test_two_folders_with_one_run_id_get_two_container_names(self, tmp_path, monkeypatch):
        """Two scans started in the same second, each into its own evidence folder.
        Docker refused the second one its name."""
        monkeypatch.setattr(squawk.stages, "tool_path", lambda name: None)
        names = []
        for folder in ("one", "two", "one"):
            run = tmp_path / folder / "20260101T000000Z-url"
            ctx = squawk.RunContext("http://127.0.0.1:3000", "url", str(run), "", "activeprobe")
            cmd, _t = squawk.stage_zap_active(ctx)
            names.append(squawk.container_of(cmd))
        assert names[0] != names[1] and names[0] == names[2]
        assert all(n.startswith("squawk-zap-active-20260101T000000Z-url-") for n in names)

    def test_no_heap_is_the_default_and_changes_nothing(self, tmp_path, monkeypatch):
        """Unset, ZAP takes a quarter of the machine. Setting it too small
        turns a working probe into a failed one, and only the operator knows the
        machine — so the built-in is nothing, and it reads `no cap` rather
        than the word None."""
        monkeypatch.setattr(squawk.stages, "tool_path", lambda name: None)
        ctx = self._ctx(tmp_path, "[defaults]\nstage_timeout = 900\n")
        cmd, _t = squawk.stage_zap_active(ctx)
        assert not [a for a in cmd if squawk.ZAP_JVM_PROPS in str(a)], cmd
        assert cmd.count("-m") == 1, "only ZAP's own spider minutes"
        ctx.profile = None
        assert not [a for a in squawk.stage_zap_active(ctx)[0]
                    if squawk.ZAP_JVM_PROPS in str(a)]
        assert squawk.PROFILE_KEYS["zap_memory_mb"].builtin is None
        assert squawk.show_setting(None) == "no cap"
        assert squawk.show_setting(1024) == "1024"

    def test_the_estate_summary_follows_the_table_it_summarises(self):
        """The summary card is short and the targets table is long, so the
        right column was mostly empty on a wide screen (the operator, with a
        screenshot). It sticks below the top bar instead, and goes back to
        normal flow at the width where the columns stack.

        The offset was the literal `73px` — the topbar's height, written here
        and nowhere else. When the clock strip became sticky too this column
        cleared one strip of two and sat under the other, so the number is a
        named variable now and the offset is the sum. See
        `TestThePageFollowsTheWindow` in test_charter.py."""
        css = squawk.PAGE_CSS
        assert "top:calc(var(--topbar-h) + var(--clocks-h) + .8rem)" in css
        assert "--topbar-h:" in css and "--clocks-h:" in css
        assert "@media(max-width:1280px){.cols-2 > :nth-child(2){position:static}}" in css

    def test_a_stage_that_died_with_a_chosen_heap_names_it(self, tmp_path, monkeypatch):
        """ZAP's own message is about a summary file and says nothing about
        memory. The operator chose that number; the run is where it comes
        back to them."""
        ev = tmp_path / "ev"
        ev.mkdir()
        (ev / "squawk.toml").write_text('[services.liveprobe]\nzap_memory_mb = 256\n')
        _patch_all(monkeypatch, "tool_path",
                   lambda name: None if name == "zap-baseline.py" else "/usr/bin/" + name)
        _patch_all(monkeypatch, "run_cmd",
                   lambda cmd, cwd, timeout, **_k: (1, "", "Failed to access summary file"))
        out = squawk.execute_service(squawk.SERVICES["liveprobe"], "http://127.0.0.1:5000",
                                     str(ev), str(tmp_path))
        man = next(m for m in squawk.list_runs(str(ev)) if m["run_id"] == out["run_id"])
        row = next(r for r in man["ledger"] if r["tool"] == "zap")
        assert row["status"] == "error"
        assert "ZAP ran with -Xmx256m, from zap_memory_mb" in row["detail"], row["detail"]
        assert squawk.engine._heap_set(["docker", "run"]) == ""

    def test_it_is_a_budget_like_the_others_so_the_run_prints_it(self):
        assert "zap_memory_mb" in squawk.STAGE_KNOBS["zap-active"]
        assert "zap_memory_mb" in squawk.STAGE_KNOBS["zap-baseline"]
        knob = squawk.PROFILE_KEYS["zap_memory_mb"]
        assert knob.unit == "megabytes" and "quarter" in knob.what

    def test_a_failed_stage_keeps_all_of_its_stderr(self, tmp_path, monkeypatch):
        """One line is enough to know a stage failed and nowhere near enough
        to say why — and the machine that can answer is not always the machine
        that can reproduce it. The whole of
        stderr is evidence, hashed and sealed with the run."""
        ev = tmp_path / "ev"
        ev.mkdir()
        said = "first line, which is all the ledger held\nsecond line\nthird line\n"
        _patch_all(monkeypatch, "tool_path",
                   lambda name: None if name == "zap-baseline.py" else "/usr/bin/" + name)
        _patch_all(monkeypatch, "run_cmd", lambda cmd, cwd, timeout, **_k: (1, "", said))
        out = squawk.execute_service(squawk.SERVICES["liveprobe"], "http://127.0.0.1:5000",
                                     str(ev), str(tmp_path))
        run_dir = os.path.join(str(ev), out["run_id"])
        man = next(m for m in squawk.list_runs(str(ev)) if m["run_id"] == out["run_id"])
        row = next(r for r in man["ledger"] if r["tool"] == "zap")
        assert row["ran"]["stderr"] == "raw/zap-baseline.err"
        with open(os.path.join(run_dir, row["ran"]["stderr"])) as fh:
            assert fh.read() == said, "all of it, not the line the ledger shows"
        assert row["detail"].startswith("first line"), "the ledger still shows the first"
        # ...and points at the rest, because one line is a poor summary of
        # seven: with ZAP's -d on, the first line is a debug message and the
        # run read "zap did not report (Trigger hook: cli_opts, args: 1)"
        assert "2 more line(s) in raw/zap-baseline.err" in row["detail"], row["detail"]
        assert row["ran"]["stderr_lines"] == 3
        # and it is evidence like any other: covered by the digest
        with open(os.path.join(run_dir, "digest.json")) as fh:
            assert "raw/zap-baseline.err" in json.load(fh)["files"]

    def test_a_stage_that_said_nothing_writes_no_empty_file(self, tmp_path, monkeypatch):
        ev = tmp_path / "ev"
        ev.mkdir()
        _patch_all(monkeypatch, "tool_path",
                   lambda name: None if name == "zap-baseline.py" else "/usr/bin/" + name)
        _patch_all(monkeypatch, "run_cmd", lambda cmd, cwd, timeout, **_k: (0, "{}", "   \n"))
        out = squawk.execute_service(squawk.SERVICES["liveprobe"], "http://127.0.0.1:5000",
                                     str(ev), str(tmp_path))
        raw = os.path.join(str(ev), out["run_id"], "raw")
        assert not [n for n in os.listdir(raw) if n.endswith(".err")]


class TestAProbeRefusesAPortWithNothingOnIt:
    """The operator's probe failed three times in under half a minute each, and
    the reason was one line at the bottom of a log nobody had reason to open:
    `Job spider failed to access URL … Connection refused`. Juice Shop was
    down. The run said a scanner had gone quiet, which is true and useless —
    the tool already refuses a directory target that is no longer on disk, and
    a port with nothing on it is the same fact about a different kind of
    target."""

    @staticmethod
    def _dead_port():
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        return port

    def test_a_probe_at_a_closed_port_is_refused_and_writes_no_run(
            self, tmp_path, capsys):
        ev = tmp_path / "ev"
        rc = squawk.main(["run", "liveprobe", "--target",
                          "http://127.0.0.1:%d" % self._dead_port(),
                          "--evidence", str(ev)])
        out = capsys.readouterr().out
        assert rc == 2, out
        assert "nothing is listening on 127.0.0.1:" in out
        assert "scans nothing" in out and "bring the target up" in out
        assert [n for n in os.listdir(str(ev)) if n[:2] == "20"] == [], \
            "no run for a target that was never reachable"

    def test_discovery_is_never_refused_because_that_is_its_job(self, tmp_path, capsys):
        """Recon exists to find out what is listening, and reports an
        unreachable host itself. Holding it to this rail would refuse the one
        service that can answer the question."""
        assert not squawk.probes_a_named_port(squawk.SERVICES["recon"])
        assert squawk.probes_a_named_port(squawk.SERVICES["liveprobe"])
        assert squawk.probes_a_named_port(squawk.SERVICES["activeprobe"])
        ev = tmp_path / "ev"
        rc = squawk.main(["run", "recon", "--target",
                          "http://127.0.0.1:%d" % self._dead_port(),
                          "--evidence", str(ev)])
        out = capsys.readouterr().out
        assert rc == 0 and "Refusing" not in out, out
        man = squawk.list_runs(str(ev))[0]
        row = next(r for r in man["ledger"] if r["tool"] == "recon")
        assert row["status"] == "error" and "no reachable port" in row["detail"], row

    def test_a_listening_port_passes(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        try:
            ok, why = squawk.dast_target_live("http://127.0.0.1:%d" % port)
        finally:
            srv.close()
        assert ok and "is listening" in why, why
        ok, why = squawk.dast_target_live("http://")
        assert not ok and "no host" in why

    def test_the_default_port_comes_from_the_scheme(self, monkeypatch):
        seen = []

        def fake(addr, timeout):
            seen.append(addr)
            raise OSError("nope")
        monkeypatch.setattr(squawk.stages.socket, "create_connection", fake)
        squawk.dast_target_live("https://example.test")
        squawk.dast_target_live("http://example.test")
        assert seen == [("example.test", 443), ("example.test", 80)], seen

    def test_the_server_refuses_it_too_and_starts_no_job(self, tmp_path):
        import argparse
        import threading
        import urllib.parse
        import urllib.request
        ev = tmp_path / "ev"
        ev.mkdir()
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        args = argparse.Namespace(evidence=str(ev), repo=None, port=port,
                                  host="127.0.0.1", gh_repo=None, open=False)
        threading.Thread(target=lambda: squawk.serve_web(args), daemon=True).start()
        time.sleep(1.5)
        jobs_before = len(squawk.JOBS)
        data = urllib.parse.urlencode(
            {"service": "liveprobe",
             "target": "http://127.0.0.1:%d" % self._dead_port()}).encode()
        req = urllib.request.Request("http://127.0.0.1:%d/run" % port, data=data,
                                     headers={"Origin": "http://127.0.0.1:%d" % port})
        try:
            urllib.request.urlopen(req, timeout=8)
            code, body = 200, ""
        except urllib.error.HTTPError as e:
            code, body = e.code, e.read().decode()
        assert code == 400, code
        assert "nothing is listening" in body and "no run was recorded" in body, body[-300:]
        assert len(squawk.JOBS) == jobs_before
