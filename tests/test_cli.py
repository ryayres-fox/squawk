"""The command line: subcommands, run progress and what a stopped run prints.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk

from support import (
    _patch_all,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENTRY = os.path.join(ROOT, "squawk.py")


class TestAnImageScanNeedsAnImageReference:
    """An operator pointed `cargo` at Docker's own VM disk, 2026-09-15:

        [1/3] trivy image  !! FATAL  unable to initialize a scan service
        [2/3] syft  sbom   … (still running on a multi-gigabyte raw disk)

    trivy fails outright on a path. syft does not — it scans the file. The run
    would have produced an SBOM of a VM disk, grype would have read CVEs out of
    it, and the whole thing would be filed as a container scan. A result that
    looks like an answer to a question nobody asked is the failure this refuses
    everywhere else, arriving through the target rather than through a scanner.

    Refused rather than noted, because there is no path this service can scan:
    both commands it builds take a reference."""

    def _run(self, capsys, argv):
        rc = squawk.cli.main(argv)
        return rc, capsys.readouterr().out

    def test_a_path_on_this_machine_is_refused(self, tmp_path, capsys):
        img = tmp_path / "Docker.raw"
        img.write_bytes(b"not an image")
        rc, out = self._run(capsys, ["--run", "cargo", "--target", str(img),
                                     "--evidence", str(tmp_path / "ev")])
        assert rc == 2, "a refusal must not exit 0"
        assert "is a path on this machine" in out, out

    @pytest.mark.parametrize("target", ["--help", "-h", "--version"])
    def test_a_target_that_starts_with_a_dash_is_refused(self, target, tmp_path,
                                                         capsys):
        """The target is a positional argument to trivy, syft and dockle, so
        `--help` was read as their option: four reports of help text and a
        recorded run. Refused before anything runs or is written."""
        ev = tmp_path / "ev"
        rc, out = self._run(capsys, ["--run", "cargo", "--target=" + target,
                                     "--evidence", str(ev)])
        assert rc == 2, out
        assert "starts with `-`" in out, out
        # squawk.log may be there: the log starts before the target is read.
        assert not [p for p in ev.glob("*") if p.is_dir()], "a run was written"

    def test_the_refusal_names_what_to_pass_instead(self, capsys, tmp_path):
        """A refusal that does not say what would have worked costs the reader
        the same time it just saved them."""
        d = tmp_path / "adir"
        d.mkdir()
        _rc, out = self._run(capsys, ["--run", "cargo", "--target", str(d),
                                      "--evidence", str(tmp_path / "ev")])
        assert "ghcr.io/owner/app:tag" in out, out
        assert "baggage" in out, "the service that does scan a directory"

    def test_an_image_reference_is_not_refused(self, tmp_path, monkeypatch, capsys):
        """The guard. A reference is not a path, and the check must not stop a
        real scan — `alpine:3.19` does not exist on disk, and nor does a
        registry reference with slashes in it."""
        import os as _os
        for ref in ("alpine:3.19", "ghcr.io/owner/app:tag", "ubuntu"):
            assert not _os.path.exists(ref), ref
        _patch_all(monkeypatch, "tool_path", lambda name: None)
        rc, out = self._run(capsys, ["--run", "cargo", "--target", "alpine:3.19",
                                     "--evidence", str(tmp_path / "ev")])
        assert "is a path on this machine" not in out, out
        assert rc != 2, out

    def test_a_missing_target_still_says_so(self, tmp_path, capsys):
        """The older refusal is a different sentence and keeps its own."""
        rc, out = self._run(capsys, ["--run", "cargo",
                                     "--evidence", str(tmp_path / "ev")])
        assert rc == 2
        assert "pass --target <image:name>" in out, out


class TestCliRunProgress:
    """A headless run must not crash on the progress event that reports the run
    directory. That event carries no stage status; the CLI printer assumed one
    (a regression from the lifecycle change), and --run died with a KeyError
    the moment execute_service announced the run. Caught by the smoke test."""

    def test_headless_run_completes_without_a_traceback(self, tmp_path):
        import subprocess
        ev = tmp_path / "ev"
        res = subprocess.run([sys.executable, ENTRY, "run", "selfaudit",
                              "--evidence", str(ev)],
                             capture_output=True, text=True, timeout=120)
        both = res.stdout + res.stderr
        assert "Traceback" not in both and "KeyError" not in both, both[-800:]
        assert res.returncode == 0, both[-800:]
        runs = squawk.list_runs(str(ev))
        assert runs and runs[0].get("ledger"), "the run wrote a ledger, not an abort"


class TestSubcommands:
    """Subcommands are the spelling going forward; the flags keep working; and
    a subcommand that is missing what it needs errors instead of doing
    something else. Bare `run` used to fall through to serving the web UI."""

    def test_translation(self):
        t = squawk.cli._translate_argv
        assert t(["run", "customs", "--target", "/x"]) == ["--run", "customs", "--target", "/x"]
        assert t(["run"]) == ["--run", ""]
        assert t(["run", "--target", "/x"]) == ["--run", "", "--target", "/x"]
        assert t(["serve", "--daemon"]) == ["--daemon"]
        assert t(["status", "--evidence", "/e"]) == ["--status", "--evidence", "/e"]
        assert t(["version"]) == ["--version"]
        assert t(["--doctor"]) == ["--doctor"], "flags pass through untouched"
        assert t([]) == []

    def test_services_and_status_exit_codes(self, tmp_path, capsys):
        assert squawk.main(["services"]) == 0
        assert squawk.main(["status", "--evidence", str(tmp_path)]) == 1
        assert "not running" in capsys.readouterr().out

    def test_bare_run_errors_instead_of_serving(self, tmp_path):
        """Run as a subprocess with a timeout: if this ever falls through to the
        web server again, the timeout fails the test instead of hanging it."""
        import socket
        import subprocess
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        res = subprocess.run([sys.executable, ENTRY, "run", "--evidence", str(tmp_path),
                              "--port", str(port)],
                             capture_output=True, text=True, timeout=20)
        assert res.returncode == 2, res.stdout + res.stderr
        assert "run needs a service" in res.stdout
        assert "is up" not in res.stdout


class TestAStoppedRunKeepsWhatItSaw:
    """The engine's half: what a stopped scanner printed is written into
    the run's raw/ before the run is sealed as aborted, scrubbed like any
    other output, so the run records what it did before it stopped."""

    def test_the_stopped_run_holds_the_scanner_s_output(self, tmp_path, monkeypatch):
        tmp = tmp_path / "t"
        tmp.mkdir()
        (tmp / "a.tf").write_text('resource "x" "y" {}\n', encoding="utf-8")
        root = str(tmp_path / "ev")
        _patch_all(monkeypatch, "tool_path", lambda name: "/usr/bin/" + name)

        def ctrl_c(cmd, cwd, timeout, **_k):
            exc = KeyboardInterrupt()
            exc.squawk_output = ("partial report line\n", "requests 445 of 12581\n")
            raise exc
        _patch_all(monkeypatch, "run_cmd", ctrl_c)
        rc = squawk.cli.main(["--run", "compliance", "--repo", str(tmp),
                              "--evidence", root, "--session", "eng-1"])
        assert rc == 130, "a Ctrl-C ends the command with 130, as a shell expects"
        (man,) = [m for m in squawk.list_runs(root) if m.get("aborted")]
        raw = os.path.join(str(man["_dir"]), "raw")
        said = ""
        for name in sorted(os.listdir(raw)):
            with open(os.path.join(raw, name), encoding="utf-8") as fh:
                said += fh.read()
        assert "requests 445 of 12581" in said, "the stopped scanner's stderr was not kept"
        assert "partial report line" in said, "the stopped scanner's stdout was not kept"
        assert any(n.endswith(".partial") for n in os.listdir(raw)), \
            "stdout must not be written as the report itself"
        v = squawk.verify_root(root)
        assert v.get("status") == "ok", v


class TestACtrlCEndsInOneLine:
    """One Ctrl-C on a CLI run printed a full traceback, and two printed two
    chained ones (found 2026-12-19). The run underneath was recorded right,
    aborted with its session and no scanner left, but the screen read as a
    crash. A stop now ends in one line on stderr that says what was recorded,
    read from the run itself, and exit 130."""

    SLOW_SCANNER = (
        "#!%s\n"
        "import os, sys, time\n"
        "if '--version' in sys.argv:\n"
        "    print('3.2.0')\n"
        "    sys.exit(0)\n"
        "with open(%r, 'w') as fh:\n"
        "    fh.write(str(os.getpid()))\n"
        "time.sleep(120)\n")

    def _stop_a_real_run(self, tmp_path, presses):
        """`squawk run compliance` in its own process, with a fake checkov that
        writes its pid and sleeps; real SIGINTs once it is scanning."""
        import signal
        import subprocess
        import time
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        pidfile = tmp_path / "scanner.pid"
        fake = bin_dir / "checkov"
        fake.write_text(self.SLOW_SCANNER % (sys.executable, str(pidfile)), encoding="utf-8")
        fake.chmod(0o755)
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / "a.tf").write_text('resource "x" "y" {}\n', encoding="utf-8")
        ev = tmp_path / "ev"
        proc = subprocess.Popen(
            [sys.executable, ENTRY, "run", "compliance", "--repo", str(repo),
             "--evidence", str(ev), "--session", "eng-1"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env=dict(os.environ, PATH=str(bin_dir)))
        deadline = time.time() + 60
        while not (pidfile.exists() and pidfile.read_text()):
            if proc.poll() is not None or time.time() > deadline:
                proc.kill()
                out, err = proc.communicate()
                raise AssertionError("the fake scanner never started:\n%s%s" % (out, err))
            time.sleep(0.05)
        for _ in range(presses):
            proc.send_signal(signal.SIGINT)
            time.sleep(0.1)
        out, err = proc.communicate(timeout=60)
        return proc.returncode, out, err, str(ev), int(pidfile.read_text())

    def _assert_one_line(self, rc, out, err, root, scanner_pid):
        both = out + err
        assert "Traceback" not in both and "KeyboardInterrupt" not in both, both[-1500:]
        assert rc == 130, both[-1500:]
        (man,) = squawk.list_runs(root)
        assert man.get("aborted") and man.get("session") == "eng-1", man
        assert ("Stopped. Run %s is recorded as aborted" % man["run_id"]) in err, err
        # The fake scanner printed nothing: the line must not point at the run
        # for what it did (found 2026-12-21, a ZAP run stopped after 621 s).
        assert "had written nothing" in err and "what it did" not in err, err
        try:
            os.kill(scanner_pid, 0)
            alive = True
        except ProcessLookupError:
            alive = False
        assert not alive, "the scanner outlived the stop"

    def test_one_ctrl_c(self, tmp_path):
        self._assert_one_line(*self._stop_a_real_run(tmp_path, presses=1))

    def test_two_ctrl_c(self, tmp_path):
        self._assert_one_line(*self._stop_a_real_run(tmp_path, presses=2))

    def test_a_stop_before_any_run_says_nothing_was_written(self, tmp_path, monkeypatch, capsys):
        def stopped(*_a, **_k):
            raise KeyboardInterrupt
        monkeypatch.setattr(squawk.cli, "execute_service", stopped)
        root = str(tmp_path / "ev")
        rc = squawk.cli.main(["run", "compliance", "--repo", str(tmp_path),
                              "--evidence", root])
        assert rc == 130
        assert "Stopped before a run started. Nothing was written." in capsys.readouterr().err
        assert squawk.list_runs(root) == []

    @staticmethod
    def _aborted_run(tmp_path, raw_files):
        run_dir = tmp_path / "20261221T193328Z-url"
        (run_dir / "raw").mkdir(parents=True)
        (run_dir / "manifest.json").write_text('{"aborted": true}', encoding="utf-8")
        for name, text in raw_files.items():
            (run_dir / "raw" / name).write_text(text, encoding="utf-8")
        return str(run_dir)

    def test_a_stop_before_the_scanner_wrote_says_nothing_was_kept(self, tmp_path):
        """Found 2026-12-21: ZAP prints nothing until it ends, and three
        stopped runs said "what it did before the stop is in <dir>" over an
        empty raw/. An empty file is nothing too: nuclei leaves one."""
        run_dir = self._aborted_run(tmp_path, {"nuclei.json": ""})
        line = squawk.cli._stopped_line(run_dir)
        assert line.startswith("Stopped. Run 20261221T193328Z-url is recorded as aborted")
        assert "had written nothing" in line and "no record of what it sent" in line, line
        assert "what it did" not in line, line

    def test_a_stop_after_the_scanner_wrote_names_what_was_kept(self, tmp_path):
        run_dir = self._aborted_run(tmp_path, {"nuclei.err": "[INF] Requests: 812",
                                               "nuclei.json": ""})
        line = squawk.cli._stopped_line(run_dir)
        assert "what the scanner wrote before the stop is in %s: raw/nuclei.err" \
            % run_dir in line, line
        assert "nuclei.json" not in line, "an empty file is not something kept"

    def test_a_stop_that_was_not_recorded_does_not_say_it_was(self, tmp_path, monkeypatch, capsys):
        """The line is read from the run's manifest. When the abort record
        could not be written, it must say so, not repeat what should have
        happened."""
        tmp = tmp_path / "t"
        tmp.mkdir()
        (tmp / "a.tf").write_text('resource "x" "y" {}\n', encoding="utf-8")
        _patch_all(monkeypatch, "tool_path", lambda name: "/usr/bin/" + name)

        def ctrl_c(cmd, cwd, timeout, **_k):
            raise KeyboardInterrupt
        _patch_all(monkeypatch, "run_cmd", ctrl_c)
        monkeypatch.setattr(squawk.engine, "record_aborted_run", lambda run_dir, reason: False)
        root = str(tmp_path / "ev")
        rc = squawk.cli.main(["run", "compliance", "--repo", str(tmp),
                              "--evidence", root])
        assert rc == 130
        err = capsys.readouterr().err
        assert "was NOT recorded as aborted" in err, err
        assert "is recorded as aborted" not in err, err


class TestStrictExit:
    """`run` exits 0 once the run is written, whatever a scanner did, so a
    script that read only the exit code took a broken scanner for a clean scan
    (found 2026-12-24). `--strict` exits 3 when the run raised 7600."""

    @staticmethod
    def _run(tmp_path, monkeypatch, capsys, *flags, gitleaks="exit 0", trufflehog="exit 0"):
        """A real `run contraband` in this process, with fake scanners on PATH."""
        bins, repo = tmp_path / "bin", tmp_path / "repo"
        for d in (bins, repo):
            d.mkdir(exist_ok=True)
        (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
        for name, body in (("gitleaks", gitleaks), ("trufflehog", trufflehog)):
            (bins / name).write_text("#!/bin/sh\n%s\n" % body, encoding="utf-8")
            (bins / name).chmod(0o755)
        _patch_all(monkeypatch, "tool_path",
                   lambda name: str(bins / name) if (bins / name).exists() else None)
        monkeypatch.setenv("PATH", str(bins) + os.pathsep + os.environ["PATH"])
        _patch_all(monkeypatch, "vuln_db_ages", lambda max_age=0.0: [])
        rc = squawk.cli.main(["run", "contraband", "--repo", str(repo),
                              "--evidence", str(tmp_path / "ev"), *flags])
        return rc, capsys.readouterr()

    # What gitleaks 8 and trufflehog 3 print when they read one 6-byte file,
    # copied from a real run: the stage reads `ok` only on lines like these.
    TRUFFLE_OK = ("""echo '{"level":"info-0","msg":"finished scanning","chunks":1,"""
                  """"bytes":6,"verified_secrets":0,"unverified_secrets":0}' >&2""")

    @staticmethod
    def _gitleaks_ok(rows="[]"):
        return ("echo '%s'\necho '1:25PM INF 1 commits scanned.' >&2\n"
                "echo '1:25PM INF scanned ~6 bytes (6 bytes) in 14.5ms' >&2" % rows)

    def _status(self, tmp_path):
        man = squawk.list_runs(str(tmp_path / "ev"))[0]
        return {row["tool"]: row["status"] for row in man["ledger"]
                if row["tool"] != "correlation"}

    def test_a_scanner_that_failed_exits_3(self, tmp_path, monkeypatch, capsys):
        rc, said = self._run(tmp_path, monkeypatch, capsys, "--strict",
                             gitleaks="echo broken >&2; exit 7", trufflehog=self.TRUFFLE_OK)
        assert self._status(tmp_path) == {"gitleaks": "error", "trufflehog": "ok"}
        assert rc == 3, said.out
        assert "SQUAWK 7600" in said.out and "Strict: exit 3" in said.out

    def test_without_strict_the_exit_code_is_what_it_was(self, tmp_path, monkeypatch, capsys):
        rc, said = self._run(tmp_path, monkeypatch, capsys,
                             gitleaks="echo broken >&2; exit 7", trufflehog=self.TRUFFLE_OK)
        assert rc == 0
        assert "SQUAWK 7600" in said.out and "Strict" not in said.out

    def test_a_run_where_every_scanner_reported_exits_0(self, tmp_path, monkeypatch, capsys):
        rc, said = self._run(tmp_path, monkeypatch, capsys, "--strict",
                             gitleaks=self._gitleaks_ok(), trufflehog=self.TRUFFLE_OK)
        assert self._status(tmp_path) == {"gitleaks": "ok", "trufflehog": "ok"}, said.out
        assert rc == 0, said.out
        assert "No squawk." in said.out and "Strict" not in said.out

    def test_a_finding_does_not_change_the_exit_code(self, tmp_path, monkeypatch, capsys):
        row = ('[{"RuleID":"aws-access-token","Description":"key","File":"a.py",'
               '"StartLine":1,"Fingerprint":"a.py:aws-access-token:1"}]')
        rc, said = self._run(tmp_path, monkeypatch, capsys, "--strict",
                             gitleaks=self._gitleaks_ok(row), trufflehog=self.TRUFFLE_OK)
        man = squawk.list_runs(str(tmp_path / "ev"))[0]
        assert sum(man["severities"].values()) == 1, said.out
        assert rc == 0, said.out

    def test_a_scanner_that_is_not_installed_exits_3(self, tmp_path, monkeypatch, capsys):
        _patch_all(monkeypatch, "vuln_db_ages", lambda max_age=0.0: [])
        _patch_all(monkeypatch, "tool_path", lambda name: None)
        rc = squawk.cli.main(["run", "contraband", "--strict", "--repo", str(tmp_path),
                              "--evidence", str(tmp_path / "ev")])
        assert rc == 3, capsys.readouterr().out

    def test_an_old_vulnerability_database_exits_3(self, tmp_path, monkeypatch, capsys):
        """No stage failed, and the reader was told 7600: the exit code has to
        agree with the screen."""
        rc, _said = self._run(tmp_path, monkeypatch, capsys, "--strict",
                              gitleaks=self._gitleaks_ok(), trufflehog=self.TRUFFLE_OK)
        assert rc == 0
        _patch_all(monkeypatch, "vuln_db_ages", lambda max_age=0.0: [("grype", 99, "")])
        rc = squawk.cli.main(["run", "contraband", "--strict", "--repo", str(tmp_path / "repo"),
                              "--evidence", str(tmp_path / "ev")])
        out = capsys.readouterr().out
        assert rc == 3 and "SQUAWK 7600" in out, out

    def test_a_run_the_web_ui_calls_incomplete_is_not_a_reading(self, tmp_path, monkeypatch):
        """A run with no ledger raises no code: nothing in it says a source
        was silent. It has no record that it looked, either."""
        _patch_all(monkeypatch, "vuln_db_ages", lambda max_age=0.0: [])
        man = {"run_id": "r1", "_dir": str(tmp_path), "ledger": [], "target": "t"}
        monkeypatch.setattr(squawk.cli, "list_runs", lambda root: [man])
        monkeypatch.setattr(squawk.cli, "squawk_check", lambda root, m: [])
        monkeypatch.setattr(squawk.analysis, "comparable_runs", lambda root, m: ([man], 0))
        assert squawk.cli._print_reading(str(tmp_path), "r1") is False
        man["ledger"] = [{"tool": "gitleaks", "status": "ok"}]
        assert squawk.cli._print_reading(str(tmp_path), "r1") is True

    def test_only_7600_counts(self, tmp_path, monkeypatch, capsys):
        """7700 says a finding is critical. Every scanner reported."""
        man = {"run_id": "r1", "_dir": str(tmp_path), "target": "t",
               "ledger": [{"tool": "gitleaks", "status": "ok"}]}
        monkeypatch.setattr(squawk.cli, "list_runs", lambda root: [man])
        for code, looked in (("7700", True), ("7500", True), ("7600", False)):
            monkeypatch.setattr(squawk.cli, "squawk_check", lambda root, m, c=code: [
                {"code": c, "why": "w", "detail": []}])
            assert squawk.cli._print_reading(str(tmp_path), "r1") is looked, code
            assert "SQUAWK " + code in capsys.readouterr().out

    def test_a_run_that_cannot_be_read_back_exits_3(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setattr(squawk.cli, "list_runs", lambda root: [])
        rc, said = self._run(tmp_path, monkeypatch, capsys, "--strict",
                             gitleaks=self._gitleaks_ok(), trufflehog=self.TRUFFLE_OK)
        assert rc == 3, said.out

    @pytest.mark.parametrize("argv, said", [
        (["doctor", "--strict"], "--strict goes with `squawk run SERVICE`"),
        (["verify", "--strict"], "--strict goes with `squawk run SERVICE`"),
        (["--strict"], "--strict goes with `squawk run SERVICE`"),
        (["doctor", "--intel"], "--intel goes with `squawk feeds`"),
        (["doctor", "--attack"], "--attack goes with `squawk feeds`"),
        (["doctor", "--refetch"], "--refetch goes with `squawk feeds`"),
        (["doctor", "--reason", "x"], "--reason goes with `squawk watch add|remove CVE`"),
        (["verify", "--reason", "x"], "or `squawk verify --accept-lost`"),
        (["prune", "--accept-lost", "--reason", "x"], "--accept-lost goes with `squawk verify`"),
        (["verify", "--accept-lost"], "--accept-lost needs --reason TEXT"),
    ])
    def test_a_flag_on_another_command_is_refused(self, argv, said, capsys):
        """Taken and dropped, it would read as a check that ran, a feed that
        was fetched or a reason that was kept."""
        assert squawk.cli.main(argv) == 2
        assert said in capsys.readouterr().err


class TestTheFloorIsSaidOnEveryCommand:
    """Below Python 3.9 a run still completed and wrote evidence that looked
    exactly like evidence from a supported interpreter — measured on
    python:3.8, 2026-09-08 — while only `doctor` mentioned the floor. Evidence
    that cannot be told from the real thing is the failure this tool is built
    around, so every command says it. It warns rather than refuses: being
    stranded is worse than being told."""

    def test_below_the_floor_every_command_says_so_on_stderr(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "version_info", (3, 8, 20, "final", 0))
        # `--version` is argparse's own action and exits before main's body,
        # so it is the one command that cannot carry the warning.
        with pytest.raises(SystemExit):
            squawk.main(["--version"])
        capsys.readouterr()
        squawk.main(["services"])
        err = capsys.readouterr().err
        assert "running on Python 3.8.20" in err, err
        assert "below the supported floor of 3.9" in err
        assert "gates on 3.9" in err, "it says why the floor is the floor"

    def test_on_a_supported_version_it_says_nothing(self, capsys):
        assert sys.version_info >= (3, 9)
        squawk.main(["services"])
        assert "supported floor" not in capsys.readouterr().err

    def test_it_warns_rather_than_refuses(self, tmp_path, monkeypatch, capsys):
        """A refusal would strand someone whose only interpreter is old. The
        run still happens; what changes is that it says what produced it."""
        monkeypatch.setattr(sys, "version_info", (3, 8, 20, "final", 0))
        rc = squawk.main(["run", "selfaudit", "--evidence", str(tmp_path / "ev")])
        out = capsys.readouterr()
        assert rc == 0, out.out
        assert "supported floor" in out.err
        assert squawk.list_runs(str(tmp_path / "ev")), "the run still wrote its evidence"


class TestStopHonoursThePortItWasGiven:
    """`squawk.py --stop --port 8799` stopped the server on 8787.

    A server is found by its evidence root, because that is where the pid file
    lives and one root has one server. `--port` was accepted here and did
    nothing — so on a box with two servers the operator asked for one and got
    the other: a systemd unit they had just repaired went down, and the server
    they meant stayed up.

    A flag that is accepted and silently ignored is I12 in the command line
    rather than in a scan. The port is a check now, not a selector.

    These assert that **nothing was signalled**, not that the exit code was 2.
    The first version asserted the code, and passed with the fix reverted: the
    stand-in process it used was killed but never reaped, so the pid check
    still saw it and `cmd_stop` returned 2 from the "still running" branch
    instead of from the refusal. Two different failures wearing one number.
    """

    @staticmethod
    def _running(root, port, pid=424242):
        rec = {"pid": pid, "host": "127.0.0.1", "port": port,
               "url": "http://127.0.0.1:%d/" % port, "evidence": str(root),
               "started_at": "20260101T000000Z", "version": squawk.__version__}
        squawk.runtime.write_pid_file(str(root), rec)
        return rec

    @staticmethod
    def _watch_kills(monkeypatch, dies=False):
        """Record every signal sent, and let the caller decide whether the
        process goes away afterwards."""
        killed = []
        state = {"alive": True}

        def fake_kill(pid, sig):
            killed.append(pid)
            if dies:
                state["alive"] = False

        monkeypatch.setattr(squawk.service.os, "kill", fake_kill)
        for module in (squawk.service, squawk.runtime):
            monkeypatch.setattr(module, "_alive", lambda pid: state["alive"])
        return killed

    def test_a_port_that_does_not_match_signals_nothing(self, tmp_path, capsys,
                                                        monkeypatch):
        killed = self._watch_kills(monkeypatch)
        self._running(tmp_path, 8787)
        rc = squawk.service.cmd_stop(str(tmp_path), wait=0.1, port=8799)
        out = capsys.readouterr().out
        assert killed == [], "it signalled a process it was told not to stop"
        assert rc == 2, out
        assert "Refusing to stop" in out, out
        assert "8787" in out and "8799" in out, "both ports must be named"
        assert squawk.runtime.read_pid_file(str(tmp_path)) is not None, \
            "the server must still be recorded as running"

    def test_the_refusal_names_the_evidence_root_as_the_way_to_select(
            self, tmp_path, capsys, monkeypatch):
        self._watch_kills(monkeypatch)
        self._running(tmp_path, 8787)
        squawk.service.cmd_stop(str(tmp_path), wait=0.1, port=8799)
        assert "--evidence" in capsys.readouterr().out, \
            "a refusal that does not say how to succeed is half a message"

    def test_a_matching_port_is_allowed_through(self, tmp_path, capsys,
                                                monkeypatch):
        """The false-positive half: the check must not block the ordinary
        case."""
        killed = self._watch_kills(monkeypatch, dies=True)
        self._running(tmp_path, 8787)
        rc = squawk.service.cmd_stop(str(tmp_path), wait=0.1, port=8787)
        assert rc == 0, capsys.readouterr().out
        assert killed == [424242], killed

    def test_no_port_still_stops_the_server_in_this_root(
            self, tmp_path, capsys, monkeypatch):
        killed = self._watch_kills(monkeypatch, dies=True)
        self._running(tmp_path, 8787)
        assert squawk.service.cmd_stop(str(tmp_path), wait=0.1) == 0
        assert killed == [424242]

    # -- through the command line, where the default lives ------------------ #
    # The tests above call cmd_stop and never see the parser. The parser gave
    # --port a default, so `stop --evidence X` reached the port check carrying
    # 8787 as though it had been typed, and a server on any other port was
    # refused. All four passed while that was true -- the one with no port
    # used 8787 too -- and the field check failed 29 of 85 (2026-10-09).
    # These go through main(), on a port that is not the default.

    def test_stop_with_no_port_typed_stops_a_server_on_any_port(
            self, tmp_path, capsys, monkeypatch):
        killed = self._watch_kills(monkeypatch, dies=True)
        self._running(tmp_path, 61338)
        rc = squawk.cli.main(["stop", "--evidence", str(tmp_path)])
        out = capsys.readouterr().out
        assert rc == 0, out
        assert killed == [424242], "the server in this root must be signalled"
        assert "Refusing" not in out, out

    def test_a_typed_default_port_is_still_a_check(self, tmp_path, capsys,
                                                   monkeypatch):
        """Typing --port 8787 at a server on 61338 is exactly the case the
        check exists for, and must still refuse. The fix is to notice whether
        the port was typed, not to stop checking it."""
        killed = self._watch_kills(monkeypatch)
        self._running(tmp_path, 61338)
        rc = squawk.cli.main(["stop", "--evidence", str(tmp_path),
                              "--port", str(squawk.cli.DEFAULT_PORT)])
        out = capsys.readouterr().out
        assert killed == [] and rc == 2, out
        assert "61338" in out and str(squawk.cli.DEFAULT_PORT) in out, out

    def test_a_typed_matching_port_through_the_cli_stops_it(
            self, tmp_path, capsys, monkeypatch):
        killed = self._watch_kills(monkeypatch, dies=True)
        self._running(tmp_path, 61338)
        rc = squawk.cli.main(["stop", "--evidence", str(tmp_path), "--port", "61338"])
        assert rc == 0 and killed == [424242], capsys.readouterr().out

    def test_everything_that_serves_still_gets_the_default_port(
            self, tmp_path, monkeypatch):
        """Taking the parser default away must not take the port away from the
        commands that need a number. install-service writes it into a unit."""
        seen = {}
        monkeypatch.setattr(squawk.cli, "cmd_install_service",
                            lambda args, root: seen.update(port=args.port) or 0)
        assert squawk.cli.main(["install-service", "--evidence", str(tmp_path)]) == 0
        assert seen["port"] == squawk.cli.DEFAULT_PORT
        assert squawk.cli.build_parser().parse_args(["--status"]).port is None

    def test_the_stopped_line_names_what_was_stopped(self, tmp_path, capsys,
                                                     monkeypatch):
        """`Stopped Squawk (pid 481275).` gave a reader no way to notice it was
        the wrong server."""
        self._watch_kills(monkeypatch, dies=True)
        self._running(tmp_path, 8787)
        squawk.service.cmd_stop(str(tmp_path), wait=0.1)
        out = capsys.readouterr().out
        assert "8787" in out, out
        assert str(tmp_path) in out, "the evidence root is half the identity"

    def test_the_cli_passes_the_port_through(self, tmp_path, capsys, monkeypatch):
        """End to end: the flag reaches the check rather than being dropped in
        the parser, which is exactly where it was being dropped."""
        killed = self._watch_kills(monkeypatch)
        self._running(tmp_path, 8787)
        rc = squawk.main(["--stop", "--port", "8799", "--evidence", str(tmp_path)])
        out = capsys.readouterr().out
        assert killed == [], "the CLI dropped the port and stopped the server"
        assert rc == 2 and "Refusing to stop" in out, out


def test_a_clock_set_back_during_a_run_does_not_change_how_long_it_took(
        tmp_path, capsys, monkeypatch):
    """A run whose clock was corrected in the middle said it took -3734 seconds."""
    clock = iter([5000.0, 1266.0, 1266.0, 1266.0])
    monkeypatch.setattr(squawk.cli.time, "time", lambda: next(clock))
    monkeypatch.setattr(squawk.cli, "execute_service",
                        lambda *_a, **_k: {"run_id": "r1", "run_dir": str(tmp_path)})
    squawk.cli._execute_until_stopped(squawk.SERVICES["contraband"], str(tmp_path),
                                      str(tmp_path), "", lambda _ev: None, None, "")
    assert "Run r1  \u00b7  0s" in capsys.readouterr().out
