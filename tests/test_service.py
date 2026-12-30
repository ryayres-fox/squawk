"""The service: lifecycle, the systemd unit, stopping, and stopping the scanner
with it.
"""

import inspect
import json
import os
import socket
import sys
import time
import types

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk

from support import (
    _patch_all,
    assert_version_line,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENTRY = os.path.join(ROOT, "squawk.py")


class TestFieldReports20260905:
    """Three defects seen on a real run against a live target."""

    def test_running_the_package_directory_by_path_works(self, tmp_path):
        """`python3 squawk status`, a dropped `.py`, died with
        `ModuleNotFoundError: No module named 'squawk'`. Running the directory
        puts it on sys.path instead of its parent, and the traceback named
        nothing a reader could act on."""
        import subprocess
        pkg = os.path.dirname(os.path.abspath(squawk.__file__))
        parent = os.path.dirname(pkg)
        res = subprocess.run([sys.executable, "squawk", "--version"],
                             capture_output=True, text=True, cwd=parent, timeout=120)
        assert res.returncode == 0, res.stdout + res.stderr
        assert "ModuleNotFoundError" not in (res.stdout + res.stderr)
        assert_version_line(res.stdout)
        res = subprocess.run([sys.executable, "-m", "squawk", "--version"],
                             capture_output=True, text=True, cwd=parent, timeout=120)
        assert_version_line(res.stdout)     # -m still has to work

    def test_status_names_the_service_it_generated(self, tmp_path, monkeypatch):
        """After a reboot, `status` said only "stale pid file" while the unit
        it had written sat there not running. A tool that generates a service
        and cannot see it makes the operator remember what the tool wrote."""
        calls = []

        def fake_run_cmd(cmd, cwd, timeout, **_k):
            calls.append(cmd)
            prop = next(c for c in cmd if c.startswith("--property="))
            return 0, ("inactive" if "ActiveState" in prop else "enabled"), ""
        monkeypatch.setattr(squawk.service, "run_cmd", fake_run_cmd)
        monkeypatch.setattr(squawk.service, "tool_path", lambda b: "/bin/" + b)
        unit = tmp_path / ".config" / "systemd" / "user" / "squawk.service"
        unit.parent.mkdir(parents=True)
        unit.write_text("[Unit]\n")
        monkeypatch.setattr(squawk.service, "unit_path", lambda: str(unit))
        note = squawk.service._service_note("")
        assert "inactive" in note and "enabled at boot" in note
        assert "systemctl --user start squawk" in note
        assert "enable-linger" in note, "surviving a logout is the other half"
        assert calls, "systemctl was never asked"

    def test_status_says_nothing_when_there_is_no_unit(self, tmp_path, monkeypatch):
        monkeypatch.setattr(squawk.service, "unit_path",
                            lambda: str(tmp_path / "nope.service"))
        assert squawk.service._service_note("") == "", \
            "a box with no unit installed must not be told about systemctl"

    def test_an_unwritable_evidence_root_names_the_real_causes(self, tmp_path):
        """The check fired correctly on a read-only filesystem; its fix line
        said "fix ownership", which is the least likely cause on a single-user
        box and sent the reader the wrong way. A finding whose remediation
        points at the wrong thing costs the time the finding saved."""
        from squawk.probes import _audit_evidence
        d = tmp_path / "ev"
        d.mkdir()
        os.chmod(str(d), 0o500)
        try:
            out = []
            _audit_evidence(str(d), out)
        finally:
            os.chmod(str(d), 0o700)
        row = next(c for c in out if c["check"] == "evidence-writable")
        assert row["status"] == "gap" and row["severity"] == "critical"
        assert "read-only" in row["detail"] and "full" in row["detail"]
        assert "mount |" in row["fix"] and "df -h" in row["fix"] and "ls -ld" in row["fix"]
        assert "GiB free" in row["detail"], \
            "capacity belongs beside the refusal, so the two are not confused"


class TestLifecycle:
    """Start, stop, status, restart, and the rule that an interrupted run is
    recorded as aborted under its target rather than vanishing."""

    def _free_port(self):
        import socket
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        return port

    def test_aborted_run_is_recorded_under_its_target(self, tmp_path):
        root = str(tmp_path / "ev")
        d = os.path.join(root, "20260904T120000Z-repo")
        os.makedirs(os.path.join(d, "raw"))
        with open(os.path.join(d, "started.json"), "w") as fh:
            json.dump({"run_id": "20260904T120000Z-repo", "service": "customs",
                       "service_label": "Customs (repo)", "scope": "repo",
                       "target": str(tmp_path), "started_at": "20260904T120000Z"}, fh)
        assert squawk.record_aborted_run(d, "test") is True
        assert squawk.record_aborted_run(d, "again") is False, "never clobbers"
        man = squawk.list_runs(root)[0]
        assert man["aborted"] and man["target"] == str(tmp_path)
        assert squawk.analysis._run_incomplete(man), "an aborted run is incomplete, never clean"
        assert "aborted: test" in squawk.view_overview(root)
        html = squawk.view_findings(root, man["run_id"])
        assert "This run was aborted" in html
        assert "clean result only because it looked" not in html

    def test_sweep_leaves_a_young_run_alone_but_records_an_old_one(self, tmp_path):
        root = str(tmp_path / "ev")
        for name, age in (("20260904T120000Z-repo", 10), ("20260904T110000Z-repo", 4 * 3600)):
            d = os.path.join(root, name)
            os.makedirs(os.path.join(d, "raw"))
            sp = os.path.join(d, "started.json")
            with open(sp, "w") as fh:
                json.dump({"service": "customs", "scope": "repo", "target": "/t"}, fh)
            os.utime(sp, (time.time() - age, time.time() - age))
        got = squawk.record_aborted_runs(root, "sweep", older_than=3 * 3600)
        assert got == ["20260904T110000Z-repo"]

    def test_dir_without_started_json_is_not_ours(self, tmp_path):
        d = tmp_path / "stray"
        d.mkdir()
        assert squawk.record_aborted_run(str(d), "x") is False

    def test_execute_service_records_abort_on_interrupt(self, tmp_path, monkeypatch):
        run_dir = str(tmp_path / "20260904T120000Z-repo")

        def fake_inner(service, target, evidence_root, base, progress=None,
                       profile=None, session=""):
            os.makedirs(run_dir)
            with open(os.path.join(run_dir, "started.json"), "w") as fh:
                json.dump({"service": "customs", "scope": "repo", "target": "/t"}, fh)
            progress({"phase": "run", "run_dir": run_dir, "run_id": "x"})
            raise KeyboardInterrupt
        _patch_all(monkeypatch, "_execute_service_inner", fake_inner)
        svc = squawk.SERVICES["customs"]
        with pytest.raises(KeyboardInterrupt):
            squawk.execute_service(svc, "/t", str(tmp_path), "/t")
        man = json.load(open(os.path.join(run_dir, "manifest.json")))
        assert man["aborted"] and "KeyboardInterrupt" in man["aborted_reason"]

    def test_the_daemon_log_is_written_while_it_runs(self, tmp_path):
        """Found by the field check. The daemon dup2s stdout to the serve log,
        which makes Python block-buffer it, and the child ends with os._exit,
        which does not flush. Every line it printed was discarded: the startup
        banner, the note that an unfinished run was recorded as aborted, and
        any traceback. The startup message points a reader at that file, so the
        file has to hold something before the process ends."""
        import subprocess
        import urllib.request
        ev = str(tmp_path / "ev")
        os.makedirs(ev)
        # a run that never finished, old enough for the start-up sweep
        rid = "20260101T000000Z-dir"
        d = os.path.join(ev, rid)
        os.makedirs(os.path.join(d, "raw"))
        sp = os.path.join(d, "started.json")
        with open(sp, "w") as fh:
            json.dump({"run_id": rid, "service": "baggage", "scope": "dir",
                       "target": str(tmp_path)}, fh)
        old = time.time() - (squawk.ABORT_SWEEP_AGE + 600)
        os.utime(sp, (old, old))
        port = self._free_port()
        res = subprocess.run([sys.executable, ENTRY, "serve", "--daemon",
                              "--evidence", ev, "--port", str(port)],
                             capture_output=True, text=True, timeout=120)
        assert res.returncode == 0, res.stdout + res.stderr
        try:
            for _ in range(40):
                try:
                    urllib.request.urlopen("http://127.0.0.1:%d/healthz" % port,
                                           timeout=2).read()
                    break
                except Exception:
                    time.sleep(0.25)
            log = os.path.join(ev, "squawk-serve.log")
            body = open(log, encoding="utf-8").read()
            assert "is up" in body, \
                "the daemon log is empty while it runs: %r" % body[:200]
            assert rid in body and "never finished" in body, \
                "the abort note never reached the log the startup message names"
        finally:
            subprocess.run([sys.executable, ENTRY, "stop", "--evidence", ev],
                           capture_output=True, text=True, timeout=120)

    def test_pid_file_round_trip_and_stale_handling(self, tmp_path):
        root = str(tmp_path)
        assert squawk.read_pid_file(root) is None
        assert squawk.cmd_status(root) == 1
        squawk.write_pid_file(root, {"pid": 2 ** 22 + 12345, "url": "http://x/"})
        assert oct(os.stat(squawk.runtime._pid_path(root)).st_mode & 0o777) == "0o600"
        assert squawk.cmd_status(root) == 2, "a dead pid is reported stale"
        assert squawk.read_pid_file(root) is None, "and the stale file is removed"
        squawk.write_pid_file(root, {"pid": os.getpid()})
        squawk.remove_pid_file(root, expected_pid=os.getpid() + 1)
        assert squawk.read_pid_file(root) is not None, "never removes another's record"
        squawk.remove_pid_file(root, expected_pid=os.getpid())
        assert squawk.read_pid_file(root) is None

    @pytest.mark.parametrize("daemon", [False, True])
    def test_a_start_waits_for_no_name_lookup(self, tmp_path, daemon):
        """Python's server asks DNS for its own name as it opens. On a macOS
        runner that took 30 seconds, and `--daemon` said it had not come up."""
        import subprocess
        root, port = str(tmp_path / "ev"), str(self._free_port())
        argv = ["--evidence", root, "--port", port] + ["--daemon"] * daemon
        slow = ("import socket, sys, time\n"
                "socket.getfqdn = socket.gethostbyaddr = lambda *a: time.sleep(60)\n"
                "from squawk.cli import main\nsys.exit(main(%r))\n" % argv)
        proc = subprocess.Popen([sys.executable, "-c", slow], cwd=os.path.dirname(ENTRY),
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            until = time.monotonic() + 15
            while squawk.read_pid_file(root) is None and time.monotonic() < until:
                time.sleep(0.05)
            assert squawk.read_pid_file(root), "still not up after 15 s"
        finally:
            if daemon:
                subprocess.run([sys.executable, ENTRY, "--stop", "--evidence", root],
                               capture_output=True, timeout=60)
            else:
                proc.terminate()
            proc.wait(timeout=20)

    def test_a_relay_waits_for_none_either(self, monkeypatch):
        """Every ai-cases run opens one."""
        def asked(*_a):
            raise AssertionError("it asked DNS for a name")
        monkeypatch.setattr(socket, "getfqdn", asked)
        with squawk.relay.LoopbackRelay() as relay:
            assert relay.host.startswith("127.0.0.1:")

    def test_stop_status_and_healthz_against_a_real_server(self, tmp_path):
        import subprocess
        import sys
        import urllib.request
        root = str(tmp_path / "ev")
        port = self._free_port()
        proc = subprocess.Popen([sys.executable, ENTRY, "--evidence", root,
                                 "--port", str(port)],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            for _ in range(80):
                if squawk.read_pid_file(root):
                    break
                time.sleep(0.1)
            rec = squawk.read_pid_file(root)
            assert rec and rec["pid"] == proc.pid
            with urllib.request.urlopen("http://127.0.0.1:%d/healthz" % port, timeout=5) as r:
                health = json.loads(r.read().decode())
            assert health["ok"] and health["version"] == squawk.__version__
            assert squawk.cmd_status(root) == 0
            # The server is this process's child: reap it as it exits, or it
            # lingers as a zombie that kill -0 still sees (a shell or init
            # reaps in real use). Capture the real exit code while doing so.
            import threading
            rc_box = {}
            reaper = threading.Thread(target=lambda: rc_box.setdefault("rc", proc.wait()))
            reaper.start()
            assert squawk.cmd_stop(root) == 0
            reaper.join(10)
            assert rc_box.get("rc") == 0, "SIGTERM is a clean exit"
            assert squawk.read_pid_file(root) is None
            out = proc.stdout.read().decode()
            assert "stopped." in out
        finally:
            if proc.poll() is None:
                proc.kill()

    def test_daemon_starts_in_the_background_and_stops(self, tmp_path):
        import subprocess
        import sys
        import urllib.request
        root = str(tmp_path / "ev")
        port = self._free_port()
        res = subprocess.run([sys.executable, ENTRY, "--daemon",
                              "--evidence", root, "--port", str(port)],
                             capture_output=True, text=True, timeout=30)
        assert res.returncode == 0, res.stdout + res.stderr
        assert "up in the background" in res.stdout
        rec = squawk.read_pid_file(root)
        assert rec and squawk.runtime._alive(int(rec["pid"]))
        assert rec["process"] == squawk.runtime.process_mark(int(rec["pid"]))
        with urllib.request.urlopen("http://127.0.0.1:%d/healthz" % port, timeout=5) as r:
            assert json.loads(r.read().decode())["ok"]
        assert os.path.exists(os.path.join(root, squawk.SERVE_LOG))
        assert squawk.cmd_stop(root) == 0
        assert squawk.read_pid_file(root) is None

    def test_a_number_that_another_program_has_now_is_left_alone(self, tmp_path, capsys):
        """After a power cut the pid file stays, and the system hands its number out again.
        `--stop` ended whatever had it."""
        import subprocess
        other = subprocess.Popen(["sleep", "60"])
        rec = {"pid": other.pid, "port": 1, "url": "http://127.0.0.1:1/",
               "process": squawk.runtime.process_mark(os.getpid())}
        try:
            for call, code in ((squawk.cmd_stop, 1), (squawk.cmd_status, 2)):
                squawk.runtime.write_pid_file(str(tmp_path), rec)
                assert call(str(tmp_path)) == code
                assert "another program's now" in capsys.readouterr().out
                assert squawk.read_pid_file(str(tmp_path)) is None
            assert other.poll() is None, "it was ended"
        finally:
            other.kill()
            other.wait()

    def test_the_server_starts_beside_a_number_that_another_program_has(self, tmp_path,
                                                                        monkeypatch, capsys):
        """It said "already running", and it was not."""
        rec = {"pid": os.getpid(), "port": 1, "url": "http://127.0.0.1:1/", "process": "other"}
        squawk.runtime.write_pid_file(str(tmp_path), rec)
        monkeypatch.setattr(squawk.service, "port_is_free", lambda *_a: (False, "asked"))
        args = types.SimpleNamespace(host="127.0.0.1", port=1)
        assert squawk.service.start_daemon(args, str(tmp_path)) == 1
        assert "cannot start: asked" in capsys.readouterr().out
        assert squawk.read_pid_file(str(tmp_path)) is None

    def test_the_mark_of_a_process(self, monkeypatch):
        import builtins
        mark = squawk.runtime.process_mark(os.getpid())
        assert mark and mark == squawk.runtime.process_mark(os.getpid())
        assert squawk.runtime.process_mark(os.getppid()) != ""
        real = builtins.open
        monkeypatch.setattr(builtins, "open", lambda path, *a, **k: real(
            "/nowhere" if str(path).startswith("/proc/") else path, *a, **k))
        by_ps = squawk.runtime.process_mark(os.getpid())
        assert by_ps and by_ps == squawk.runtime.process_mark(os.getpid())

    def test_a_pid_file_with_no_mark_or_none_to_read_is_believed(self, monkeypatch):
        me = {"pid": os.getpid()}
        assert squawk.runtime.server_alive(me)
        assert not squawk.runtime.server_alive({**me, "process": "other"})
        monkeypatch.setattr(squawk.runtime, "process_mark", lambda _pid: "")
        assert squawk.runtime.server_alive({**me, "process": "other"})

    def test_version_flag(self):
        import subprocess
        import sys
        res = subprocess.run([sys.executable, ENTRY, "--version"],
                             capture_output=True, text=True, timeout=20)
        assert_version_line(res.stdout)

    def test_the_version_check_holds_when_the_cached_build_is_stale(self, monkeypatch):
        """A commit while the suite runs leaves this process's cached build
        behind the one a fresh `--version` reads. The check must still pass
        for a right line, and still refuse a wrong one."""
        import subprocess
        import sys
        monkeypatch.setattr(squawk.core, "_BUILD", ["000000000000"])
        res = subprocess.run([sys.executable, ENTRY, "--version"],
                             capture_output=True, text=True, timeout=20)
        assert_version_line(res.stdout)
        for wrong in ("squawk 0.0.1 (build %s)" % ("a" * 12),
                      "squawk %s" % squawk.__version__,
                      "squawk %s (build )" % squawk.__version__,
                      "squawk %s (build abc)" % squawk.__version__):
            with pytest.raises(AssertionError):
                assert_version_line(wrong)

    def test_install_service_writes_a_unit_or_declines_honestly(self, tmp_path, monkeypatch):
        import argparse
        args = argparse.Namespace(host="127.0.0.1", port=8790)
        _patch_all(monkeypatch, "_systemd_present", lambda: False)
        assert squawk.cmd_install_service(args, str(tmp_path)) == 2
        _patch_all(monkeypatch, "_systemd_present", lambda: True)
        monkeypatch.setenv("HOME", str(tmp_path))
        assert squawk.cmd_install_service(args, str(tmp_path / "ev")) == 0
        unit = tmp_path / ".config" / "systemd" / "user" / "squawk.service"
        body = unit.read_text()
        # Read as arguments: the unit quotes each one (a path with a space
        # was split). No `%` or `$` in these paths, so shlex reads them as
        # systemd does; test_installer checks that with systemd itself.
        import shlex
        line = next(ln for ln in body.splitlines() if ln.startswith("ExecStart="))
        argv = shlex.split(line[len("ExecStart="):])
        assert argv[argv.index("--evidence") + 1] == str(tmp_path / "ev"), argv
        assert argv[argv.index("--host") + 1] == "127.0.0.1", argv
        assert "Restart=on-failure" in body
        assert oct(unit.stat().st_mode & 0o777) == "0o600"


class TestStopStopsTheScanner:
    """`stop` recorded the scan as aborted and exited; the scanner it had
    started kept running. For an active DAST probe that was up to ninety
    minutes of attack traffic after "stopped". Every scanner now runs in its
    own process group, and stopping Squawk stops the group. The child writes
    its own pid and its grandchild's, so liveness is checked by pid, not by
    `pgrep`, which a slim container does not have."""

    SCRIPT = 'echo $$ > "$1"; sleep 300 & echo $! >> "$1"; wait'

    def _pids(self, path):
        with open(path) as fh:
            return [int(x) for x in fh.read().split()]

    def _alive(self, pid):
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False

    def test_a_timeout_kills_the_whole_tree(self, tmp_path):
        pidfile = str(tmp_path / "pids")
        code, _o, err = squawk.run_cmd(["sh", "-c", self.SCRIPT, "sh", pidfile], None, 1)
        assert code == 124 and "timed out" in err
        pids = self._pids(pidfile)
        assert len(pids) == 2, "the shell and its sleep"
        time.sleep(0.3)
        assert not any(self._alive(p) for p in pids), \
            "the scanner's children outlived the timeout"

    # Like ZAP's zap-full-scan.py: SIGTERM does not end it, so the stop has to
    # get past the grace wait to SIGKILL. An ignored signal is inherited, so the
    # grandchild `sleep` ignores it too.
    TERM_DEAF = 'trap "" TERM; echo $$ > "$1"; sleep 300 & echo $! >> "$1"; wait'

    def _wait_for_pids(self, pidfile, n=2):
        for _ in range(100):
            if os.path.exists(pidfile) and len(open(pidfile).read().split()) == n:
                return self._pids(pidfile)
            time.sleep(0.05)
        raise AssertionError("the scanner did not start")

    def _ctrl_c_twice(self, pidfile, gap):
        """Two real SIGINTs at the main thread: the first once the scanner is
        up, the second `gap` seconds later, inside the stop's grace wait.
        pthread_kill, not interrupt_main, so the blocking poll in communicate()
        is woken the way a terminal's Ctrl-C wakes it."""
        import signal
        import threading
        main = threading.main_thread().ident

        def press():
            self._wait_for_pids(pidfile)
            signal.pthread_kill(main, signal.SIGINT)
            time.sleep(gap)
            signal.pthread_kill(main, signal.SIGINT)
        t = threading.Thread(target=press, daemon=True)
        t.start()
        return t

    def test_a_second_ctrl_c_during_the_stop_still_kills_the_scanner(self, tmp_path, monkeypatch):
        """Ctrl-C twice on an activeprobe: the second landed in
        `_kill_group`'s grace wait and ended the cleanup there, so no SIGKILL
        and no `stop_container`, and the ZAP container went on attacking the
        target under a run already written up as aborted. A second Ctrl-C may
        cut the wait short; it may not skip the kill or the container stop."""
        stopped = []
        monkeypatch.setattr(squawk.proc, "container_of", lambda cmd: "squawk-zap-active-x")
        monkeypatch.setattr(squawk.proc, "stop_container",
                            lambda name: stopped.append(name) or {"stopped": True})
        pidfile = str(tmp_path / "pids")
        presser = self._ctrl_c_twice(pidfile, gap=1.0)
        start = time.time()
        with pytest.raises(KeyboardInterrupt):
            squawk.run_cmd(["sh", "-c", self.TERM_DEAF, "sh", pidfile], None, 600)
        presser.join(10)
        took = time.time() - start
        time.sleep(0.3)
        pids = self._pids(pidfile)
        assert not any(self._alive(p) for p in pids), \
            "a second Ctrl-C left the scanner running: %s" % pids
        assert stopped == ["squawk-zap-active-x"], \
            "a second Ctrl-C skipped stopping the container"
        assert took < squawk.CHILD_GRACE_SECONDS + 3, \
            "the second Ctrl-C should cut the grace wait short, took %.1fs" % took

    @pytest.mark.parametrize("record,said", [
        ({"container": "squawk-zap-active-x", "stopped": True, "detail": ""},
         "container squawk-zap-active-x stopped"),
        ({"container": "squawk-zap-active-x", "stopped": None,
          "detail": "docker did not answer"},
         "container squawk-zap-active-x NOT stopped: docker did not answer"),
    ])
    def test_the_log_says_whether_the_container_was_stopped(self, tmp_path, monkeypatch,
                                                           caplog, record, said):
        """squawk.log said a stopped run was aborted, and not whether its
        container was stopped; the check was `docker ps` by hand (found
        2026-12-19). The Ctrl-C path now logs the stop's own record."""
        import logging
        monkeypatch.setattr(squawk.proc, "container_of", lambda cmd: "squawk-zap-active-x")
        monkeypatch.setattr(squawk.proc, "stop_container", lambda name: dict(record))
        monkeypatch.setattr(logging.getLogger("squawk"), "propagate", True)
        pidfile = str(tmp_path / "pids")
        presser = self._ctrl_c_twice(pidfile, gap=0.0)
        with caplog.at_level(logging.WARNING, logger="squawk"):
            with pytest.raises(KeyboardInterrupt):
                squawk.run_cmd(["sh", "-c", self.TERM_DEAF, "sh", pidfile], None, 600)
        presser.join(10)
        lines = [r.getMessage() for r in caplog.records]
        assert any(said in ln and "stopped by KeyboardInterrupt" in ln for ln in lines), lines

    def test_a_ctrl_c_during_the_timeout_cleanup_still_kills_the_scanner(self, tmp_path):
        """The timeout path had the same hole: a Ctrl-C inside its grace
        wait left before SIGKILL. The scanner must be gone, then the Ctrl-C
        honoured."""
        import signal
        import threading
        pidfile = str(tmp_path / "pids")
        main = threading.main_thread().ident

        def press():
            self._wait_for_pids(pidfile)
            time.sleep(2.0)               # the 1 s timeout has fired; in the grace wait
            signal.pthread_kill(main, signal.SIGINT)
        t = threading.Thread(target=press, daemon=True)
        t.start()
        with pytest.raises(KeyboardInterrupt):
            squawk.run_cmd(["sh", "-c", self.TERM_DEAF, "sh", pidfile], None, 1)
        t.join(10)
        time.sleep(0.3)
        pids = self._pids(pidfile)
        assert not any(self._alive(p) for p in pids), \
            "a Ctrl-C during the timeout cleanup left the scanner running: %s" % pids

    def test_a_stopped_scanner_s_output_comes_with_the_interrupt(self, tmp_path):
        """A nuclei run stopped mid-way lost its stats lines (the requests it
        had sent) with the Ctrl-C:
        run_cmd held stdout and stderr in memory and the interrupt dropped
        them. What the scanner printed before the stop comes with the
        interrupt, for the engine to keep."""
        import signal
        import threading
        pidfile = str(tmp_path / "pids")
        script = ('echo $$ > "$1"; sleep 300 & echo $! >> "$1"; '
                  'echo "requests 445 of 12581"; echo "errors 2" >&2; wait')
        main = threading.main_thread().ident

        def press():
            self._wait_for_pids(pidfile)
            time.sleep(0.3)               # the two lines are out
            signal.pthread_kill(main, signal.SIGINT)
        t = threading.Thread(target=press, daemon=True)
        t.start()
        with pytest.raises(KeyboardInterrupt) as got:
            squawk.run_cmd(["sh", "-c", script, "sh", pidfile], None, 600)
        t.join(10)
        out, err = getattr(got.value, "squawk_output", ("", ""))
        assert "requests 445 of 12581" in out, "the scanner's stdout was lost"
        assert "errors 2" in err, "the scanner's stderr was lost"

    def test_terminate_children_stops_a_running_scanner(self, tmp_path):
        import threading
        pidfile = str(tmp_path / "pids")
        t = threading.Thread(target=lambda: squawk.run_cmd(
            ["sh", "-c", self.SCRIPT, "sh", pidfile], None, 60), daemon=True)
        t.start()
        for _ in range(50):
            if os.path.exists(pidfile) and len(open(pidfile).read().split()) == 2:
                break
            time.sleep(0.05)
        pids = self._pids(pidfile)
        assert all(self._alive(p) for p in pids), "the scanner did not start"
        stopped = squawk.terminate_children()
        assert len(stopped) == 1 and stopped[0]["container"] is None
        t.join(5)
        time.sleep(0.3)
        assert not any(self._alive(p) for p in pids)
        assert squawk.terminate_children() == [], "nothing left to stop"

    def test_every_container_squawk_starts_carries_a_name(self, tmp_path):
        """Killing the `docker run` client past its grace period detaches the
        container rather than stopping it; a ZAP scan "stopped" that way kept
        attacking the target. A name is what the stop path kills by."""
        ctx = squawk.RunContext("http://127.0.0.1:3000", "url",
                                str(tmp_path / "20260907T000000Z-url"), str(tmp_path))
        ctx.raw_path = str(tmp_path / "20260907T000000Z-url" / "raw" / "zap.json")
        for key in ("zap-baseline", "zap-active"):
            cmd, _t = squawk.STAGES[key].build(ctx)
            if cmd and cmd[0] == "docker":
                name = squawk.container_of(cmd)
                assert name == squawk.stages.container_name(key, ctx), cmd
                assert name.startswith("squawk-%s-20260907T000000Z-url-" % key), cmd
        assert squawk.container_of(["docker", "run", "--rm", "img"]) is None
        assert squawk.container_of(["zap-baseline.py", "-t", "x"]) is None
        assert squawk.container_of(["docker", "run", "--name"]) is None

    @staticmethod
    def _docker_image_or_skip():
        """alpine:3.20, pulled, or a SKIP that says why. Where docker is absent
        the container path is exercised on a machine that has it."""
        import shutil as _sh
        import subprocess
        if not _sh.which("docker") or subprocess.run(
                ["docker", "info"], capture_output=True, timeout=60).returncode != 0:
            pytest.skip("docker is not available here; the container path is "
                        "exercised on a machine that has it")
        # The pull is its own step, with its own verdict. `docker run` pulls
        # on first use and run_cmd keeps its stderr, so a registry refusing
        # the pull looked exactly like the container path being broken --
        # "never started (pull?)" was a guess. On 2026-10-09 CI failed twice
        # that way, 200 s a time, on a 3 MB image: the registry had rate-
        # limited the runner. A test that cannot look is a SKIP that says why,
        # not a FAIL that blames the code; with the image present, a container
        # that does not come up is still the code's fault and still fails.
        image = "alpine:3.20"
        pull = subprocess.run(["docker", "pull", "--quiet", image],
                              capture_output=True, text=True, timeout=180)
        if pull.returncode != 0:
            why = (pull.stderr.strip().splitlines() or ["no error text"])[-1]
            pytest.skip("docker is here but %s could not be pulled, so the container "
                        "path could not be exercised: %s" % (image, why[:200]))
        return image

    def test_a_second_ctrl_c_still_stops_a_real_container(self, tmp_path):
        """The same with a real container. `sleep` as PID 1 ignores SIGTERM, as
        zap-full-scan.py did, so the `docker run` client waits out the grace
        and the container lives until it is killed by name."""
        import subprocess
        image = self._docker_image_or_skip()
        name = "squawk-test-stop-%d" % os.getpid()
        pidfile = str(tmp_path / "pids")
        # The wrapper writes its pid twice so the presser waits for the same
        # two-line file as the process tests; the container is what is checked.
        script = 'echo $$ > "$1"; echo $$ >> "$1"; exec docker run --rm --name "$2" "$3" sleep 300'
        presser = None
        try:
            import threading
            main = threading.main_thread().ident
            import signal

            def press():
                self._wait_for_pids(pidfile)
                for _ in range(60):
                    if squawk.proc._container_alive(name):
                        break
                    time.sleep(0.5)
                signal.pthread_kill(main, signal.SIGINT)
                time.sleep(1.0)
                signal.pthread_kill(main, signal.SIGINT)
            presser = threading.Thread(target=press, daemon=True)
            presser.start()
            cmd = ["sh", "-c", script, "sh", pidfile, name, image]
            with pytest.raises(KeyboardInterrupt):
                # container_of reads the `--name` of a `docker run` argv; this
                # one is wrapped in sh, so name it for the stop path directly.
                with pytest.MonkeyPatch.context() as mp:
                    mp.setattr(squawk.proc, "container_of", lambda c: name)
                    squawk.run_cmd(cmd, None, 600)
            presser.join(40)
            assert squawk.proc._container_alive(name) is False, \
                "a second Ctrl-C left container %s running" % name
        finally:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=60)

    def test_a_container_is_killed_by_name_and_checked(self, tmp_path):
        """The real thing, where docker exists: a container started through
        run_cmd, then terminate_children, then `docker ps` says it is gone.
        Where docker is absent this skips and says so."""
        import threading
        image = self._docker_image_or_skip()
        name = "squawk-test-%d" % os.getpid()
        t = threading.Thread(target=lambda: squawk.run_cmd(
            ["docker", "run", "--rm", "--name", name, image, "sleep", "300"],
            None, 600), daemon=True)
        t.start()
        for _ in range(60):                    # the image is local: seconds, not minutes
            if squawk.proc._container_alive(name):
                break
            time.sleep(0.5)
        assert squawk.proc._container_alive(name), \
            "the image is present and the container still did not start within 30 s"
        stopped = squawk.terminate_children()
        rec = next(r for r in stopped if r["container"] == name)
        assert rec["container_stopped"] is True, rec
        assert squawk.proc._container_alive(name) is False
        t.join(10)

    def test_stop_waits_past_the_servers_own_shutdown_budget(self):
        """`stop` gave up at 10 s and reported the server still running while
        the server was three seconds from done. Drain 5 + grace 5 + kill 1 +
        a container check up to 10 is 21; the wait must clear it."""
        default = inspect.signature(squawk.cmd_stop).parameters["wait"].default
        assert default >= 5 + squawk.CHILD_GRACE_SECONDS + 1 + 10 + 5


class TestTheFinishedScanSaysWhatItWas:
    """Field report, 2026-09-07: *"when scan completed on this page I have
    no idea what kind of scan this was. I only know it was baggage because I
    waited to see what the scan page went to when done."* The running view
    named the service and target; the finished one showed a run id and
    nothing else, so walking away and coming back lost the answer."""

    def test_the_completed_page_names_the_service_the_target_and_the_time(self, tmp_path):
        job = squawk.Job("j", squawk.SERVICES["baggage"], "/Users/you/code/checkout")
        job.started_at = time.time() - 95
        job.status = "done"
        job.run_id = "20260907T210000Z-dir"
        html = squawk.view_job(job, str(tmp_path))
        assert "Baggage check against" in html and "/Users/you/code/checkout" in html
        assert "took 1m 35s" in html, html[:600]
        assert "20260907T210000Z-dir" in html

    def test_a_failed_run_still_says_which_scan_failed(self):
        job = squawk.Job("j", squawk.SERVICES["cargo"], "nginx:1.27")
        job.status, job.error = "error", "boom"
        html = squawk.view_job(job, "/ev")
        assert "boom" in html


class TestStartupFailuresSayWhatFailed:
    """`serve --daemon` on a busy port printed "Squawk did not come up within
    6 s; see <log>" and left a socketserver traceback in that log — naming
    neither the port nor the reason, for the most ordinary startup failure
    there is."""

    @staticmethod
    def _busy():
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        return s, s.getsockname()[1]

    def test_a_busy_port_is_named_with_a_way_out(self):
        held, port = self._busy()
        try:
            free, why = squawk.port_is_free("127.0.0.1", port)
        finally:
            held.close()
        assert not free
        assert "port %d is already in use" % port in why
        assert "lsof" in why, "it says how to find what has it"
        assert "--port %d" % (port + 12) in why, "and offers another"

    def test_a_free_port_is_free(self):
        held, port = self._busy()
        held.close()
        free, why = squawk.port_is_free("127.0.0.1", port)
        assert free and why == ""

    @pytest.mark.parametrize("daemon", [False, True])
    def test_neither_mode_ends_in_a_traceback(self, tmp_path, daemon):
        """The foreground raised OSError out of ThreadingHTTPServer; the
        daemon buried it in a log. Both say it now, in the terminal."""
        import subprocess
        held, port = self._busy()
        argv = [sys.executable, ENTRY, "serve", "--port", str(port),
                "--evidence", str(tmp_path / "ev")]
        if daemon:
            argv.insert(3, "--daemon")
        try:
            res = subprocess.run(argv, capture_output=True, text=True, timeout=60)
        finally:
            held.close()
        both = res.stdout + res.stderr
        assert res.returncode == 1, both
        assert "Traceback" not in both, both
        assert "Squawk cannot start" in both and "already in use" in both, both

    def test_the_parent_shows_the_child_s_own_words(self, tmp_path, capsys):
        """When it binds and still fails, the reason is in the log, and the
        reader should not have to be sent to a file to see it.

        Driven rather than described: the earlier version searched
        start_daemon's SOURCE for a print() call, which a comment satisfies
        and which says nothing about what reaches the terminal.
        """
        log = tmp_path / "squawk-serve.log"
        log.write_text("Traceback (most recent call last):\n"
                       "ValueError: the child's own words\n", encoding="utf-8")
        squawk.service.report_no_start(str(log))
        printed = capsys.readouterr().out
        assert "did not come up" in printed, printed
        assert "the child's own words" in printed, \
            "the reader was sent to a file instead of shown the reason"
        assert str(log) in printed, "the full log is still named"

    def test_a_missing_log_still_says_it_did_not_come_up(self, tmp_path, capsys):
        """No log is not a reason to say nothing."""
        squawk.service.report_no_start(str(tmp_path / "nope.log"))
        printed = capsys.readouterr().out
        assert "did not come up" in printed and "Full log" in printed
