"""Installing and shipping Squawk: the toolbench installer, the zipapp and its
build id.
"""

import argparse
import inspect
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import time
import zipfile
from typing import ClassVar, Dict

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk

from support import (
    _patch_all,
    assert_version_line,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENTRY = os.path.join(ROOT, "squawk.py")


class TestInventoryDelta:
    """What the updater reports as having changed."""

    def _inv(self, tools):
        return {"tools": {k: {"version": v, "path": "/x/%s" % k}
                          for k, v in tools.items()}}

    def test_a_new_tool_reads_as_installed(self):
        rows = squawk.installer._inventory_delta(self._inv({"grype": None}),
                                       self._inv({"grype": "0.8"}))
        assert [r["state"] for r in rows] == ["installed"]

    def test_a_version_change_reads_as_updated(self):
        rows = squawk.installer._inventory_delta(self._inv({"trivy": "0.1"}),
                                       self._inv({"trivy": "0.2"}))
        assert rows[0]["state"] == "updated"
        assert rows[0]["before"] == "0.1" and rows[0]["after"] == "0.2"

    def test_no_movement_reads_as_unchanged(self):
        rows = squawk.installer._inventory_delta(self._inv({"syft": "1.0"}),
                                       self._inv({"syft": "1.0"}))
        assert rows[0]["state"] == "unchanged"

    def test_still_missing_reads_as_absent_not_unchanged(self):
        """'absent' and 'unchanged' are both no-movement, but only one of them
        means the tool is there."""
        rows = squawk.installer._inventory_delta(self._inv({"zap": None}),
                                       self._inv({"zap": None}))
        assert rows[0]["state"] == "absent"

    def test_a_tool_that_vanished_is_not_silently_dropped(self):
        rows = squawk.installer._inventory_delta(self._inv({"bandit": "1.7"}),
                                       self._inv({"bandit": None}))
        assert rows[0]["state"] == "disappeared"

    def test_a_refreshed_database_is_distinguished_from_an_aged_one(self):
        before = {"tools": {}, "vuln_dbs": {"grype": {"age_days": 30}}}
        after = {"tools": {}, "vuln_dbs": {"grype": {"age_days": 0}}}
        rows = squawk.installer._inventory_delta(before, after)
        assert rows[0]["state"] == "refreshed"


class TestToolInventory:
    """What the install record claims is installed."""

    def test_a_scanner_run_through_another_binary_is_not_given_its_version(self):
        """Regression. ZAP's registered binary is `docker`, so the inventory
        reported Docker's version as ZAP's and the record read "installed zap —
        Docker version 26.1.5". A scanner Squawk runs through something else has
        no version of its own here; the image digest is the honest answer and is
        recorded separately."""
        borrowed = [name for name, sc in squawk.SCANNERS.items()
                    if not sc.internal and sc.binary and sc.binary != name]
        assert borrowed, "expected at least one scanner run through another binary"
        inv = squawk.tool_inventory()
        for name in borrowed:
            assert name not in inv["tools"], \
                "%s reports a version belonging to %s" % (name, squawk.SCANNERS[name].binary)

    def test_the_inventory_has_the_sections_the_record_depends_on(self):
        inv = squawk.tool_inventory()
        for key in ("tools", "pipx", "apt", "images", "vuln_dbs", "python"):
            assert key in inv, "install.json would be missing %r" % key


class TestPipxVenvsReportTheirRunningPython:
    """The update record said bandit, checkov and
    semgrep run Python 3.14.6 and schemathesis 3.14.8, read from pipx's
    metadata `python_version`, which is the Python each venv was CREATED with.
    Each venv's own `bin/python --version` said 3.14.10: the venvs link the
    system interpreter, which the upgrade moved. A CVE in the interpreter
    would have been judged against the wrong version."""

    def test_the_venv_s_own_python_is_asked(self, monkeypatch, tmp_path):
        venvs = str(tmp_path / "venvs")
        listing = json.dumps({"venvs": {"semgrep": {"metadata": {
            "python_version": "Python 3.14.6",
            "main_package": {"package_version": "1.189.0"}}}}})

        def fake(cmd, cwd, timeout, **_k):
            if cmd[:3] == ["pipx", "list", "--json"]:
                return 0, listing, ""
            if cmd[:2] == ["pipx", "environment"]:
                return 0, venvs + "\n", ""
            if cmd == [os.path.join(venvs, "semgrep", "bin", "python"), "--version"]:
                return 0, "Python 3.14.10\n", ""
            return 1, "", "unexpected %s" % cmd
        monkeypatch.setattr(squawk.installer, "tool_path", lambda b: "/usr/bin/" + b)
        monkeypatch.setattr(squawk.installer, "run_cmd", fake)
        dep = squawk.installer.pipx_dependencies()["semgrep"]
        assert dep["python"] == "Python 3.14.10", dep
        assert dep["python_created"] == "Python 3.14.6", dep

    def test_a_venv_that_cannot_be_asked_says_so(self, monkeypatch):
        listing = json.dumps({"venvs": {"bandit": {"metadata": {
            "python_version": "Python 3.14.6", "main_package": {}}}}})

        def fake(cmd, cwd, timeout, **_k):
            if cmd[:3] == ["pipx", "list", "--json"]:
                return 0, listing, ""
            return 1, "", "no"
        monkeypatch.setattr(squawk.installer, "tool_path", lambda b: "/usr/bin/" + b)
        monkeypatch.setattr(squawk.installer, "run_cmd", fake)
        dep = squawk.installer.pipx_dependencies()["bandit"]
        assert dep["python"].startswith("not checked"), dep
        assert "3.14.6" not in dep["python"].split("(")[0], \
            "the creation version must not stand in for the running one"

    def test_the_installed_venvs_agree(self):
        """The oracle: where pipx is installed, each venv's reported Python is
        what its own interpreter says."""
        import shutil as _sh
        import subprocess
        if not _sh.which("pipx"):
            pytest.skip("pipx is not installed here; the fake above still runs")
        deps = squawk.installer.pipx_dependencies()
        if not deps:
            pytest.skip("pipx has no venvs here")
        home = subprocess.run(["pipx", "environment", "--value", "PIPX_LOCAL_VENVS"],
                              capture_output=True, text=True, timeout=60).stdout.strip()
        for name, dep in deps.items():
            own = subprocess.run([os.path.join(home, name, "bin", "python"), "--version"],
                                 capture_output=True, text=True, timeout=30).stdout.strip()
            assert dep["python"] == own, (name, dep["python"], own)


class TestInstallerPrerequisites:
    """The installer is a bash script, and not every Unix ships bash."""

    def test_missing_bash_is_named_not_a_popen_error(
            self, tmp_path, monkeypatch, capsys):
        """Found on alpine:latest, which has apk but no bash. Without this the
        run died as a bare 'No such file or directory' from Popen, naming
        neither the cause nor the fix."""
        _patch_all(monkeypatch, "tool_path",
                            lambda b: None if b == "bash" else "/usr/bin/" + b)
        rc = squawk.run_installer("update", str(tmp_path), str(tmp_path / "x.sh"))
        assert rc == 1
        out = capsys.readouterr().out
        assert "bash" in out
        assert "apk add bash" in out, "the message should name the fix per platform"


class TestInstallerUpgradeHonesty:
    """Reported from the field, on Kali: `apt-get upgrade` failed because dpkg
    had been interrupted, and the installer printed the failure and then
    "ok OS packages (47 upgraded)" underneath it. A step that did not run must
    never print a line saying it did, and a failure with no fix line is a
    complaint. These read the shipped script, because the behaviour lives in
    bash and the alternative is asserting nothing about it."""

    def _script(self):
        path = os.path.join(os.path.dirname(os.path.abspath(squawk.ENTRY_PATH)),
                            "install-tools.sh")
        return open(path, encoding="utf-8").read()

    def test_the_ok_line_is_inside_the_success_branch(self):
        src = self._script()
        assert "if pm_upgrade_all; then" in src, \
            "the upgrade result is not branched on, so a failure falls through"
        block = src.split("if pm_upgrade_all; then", 1)[1].split("\nfi\n", 1)[0]
        success, _sep, failure = block.partition("\n  else\n")
        assert "ok \"OS packages" in success, "the ok line left the success branch"
        assert "ok \"OS packages" not in failure, \
            "an upgrade that failed still prints an OS packages ok line"
        assert "autoremove" in success and "autoremove" not in failure, \
            "autoremove runs on a package database the manager just called broken"

    def test_the_failure_names_the_fix_and_what_still_happened(self):
        src = self._script()
        failure = src.split("bad \"$PM upgrade failed", 1)[1].split("\n  fi\n", 1)[0]
        assert "dpkg --configure -a" in failure, \
            "the commonest recoverable cause has no fix line"
        assert "dpkg --audit" in failure, \
            "the fix is printed without checking the state that calls for it"
        assert "lock" in failure, "a held dpkg lock is the other common cause"
        assert "scanners below are still updated" in failure, \
            "the reader is not told what did still happen"

    def test_the_count_is_measured_after_the_upgrade_not_before(self):
        src = self._script()
        assert "REMAIN=" in src, "nothing measures what is pending afterwards"
        assert 'ok "OS packages ($PENDING upgraded)"' not in src, \
            "the pending count is still being reported as an upgraded count"


class TestTheGeneratedUnitCanStart:
    """A unit written from the release could never start. From the zipapp,
    ENTRY_PATH is a member inside the archive (`…/squawk.pyz/squawk.py`), and
    that is what ExecStart named. With Restart=on-failure and RestartSec=3 it
    never reached systemd's default limit of 5 starts in 10 s either, so on
    Kali (2026-10-13) it restarted 7,281 times before it was stopped by hand.

    Each test reads ExecStart back out of the unit that was written and runs
    it, because the old test checked that ExecStart= was present, which a path
    nothing can open passes."""

    @staticmethod
    def _unit(path):
        import configparser
        cp = configparser.ConfigParser(interpolation=None, strict=False)
        cp.optionxform = str  # systemd keys are case-sensitive
        cp.read_string(pathlib.Path(path).read_text(encoding="utf-8"))
        return cp

    @staticmethod
    def _run_exec_start(cp):
        """ExecStart with its flags swapped for --version: the interpreter and
        the file it names, run as systemd would run them."""
        import shlex
        import subprocess
        argv = shlex.split(cp["Service"]["ExecStart"])
        assert os.path.isfile(argv[1]), "ExecStart runs %s, not a file" % argv[1]
        res = subprocess.run([argv[0], argv[1], "--version"],
                             capture_output=True, text=True, timeout=60)
        assert res.returncode == 0, res.stdout + res.stderr
        assert_version_line(res.stdout)
        return argv

    def test_a_checkout_unit_runs_the_checkouts_entry(self, tmp_path, monkeypatch):
        args = argparse.Namespace(host="127.0.0.1", port=8790)
        _patch_all(monkeypatch, "_systemd_present", lambda: True)
        monkeypatch.setenv("HOME", str(tmp_path))
        assert squawk.cmd_install_service(args, str(tmp_path / "ev")) == 0
        cp = self._unit(tmp_path / ".config" / "systemd" / "user" / "squawk.service")
        argv = self._run_exec_start(cp)
        assert os.path.samefile(argv[1], ENTRY)

    def test_a_zipapp_unit_runs_the_archive(self, tmp_path):
        """The release case, end to end: build the zipapp, run its own
        install-service, and run what the unit it wrote would run."""
        import subprocess
        if not os.path.isdir("/run/systemd/system"):
            pytest.skip("install-service needs systemd running here")
        pyz = TestTheZipappTellsTheTruthAboutExitCodes._build(tmp_path)
        home = tmp_path / "home"
        home.mkdir()
        env = dict(os.environ, HOME=str(home))
        res = subprocess.run([sys.executable, pyz, "install-service",
                              "--evidence", str(tmp_path / "ev")],
                             capture_output=True, text=True, timeout=60, env=env)
        assert res.returncode == 0, res.stdout + res.stderr
        cp = self._unit(home / ".config" / "systemd" / "user" / "squawk.service")
        argv = self._run_exec_start(cp)
        assert os.path.samefile(argv[1], pyz), (
            "the zipapp's unit runs %s, not the archive" % argv[1])

    # Arguments systemd would change if they were written bare: a space
    # splits, `%` starts a specifier (`%d` is the credentials directory), `$`
    # a variable, and `"` and `\\` are quoting.
    ODD = ("/srv/ev dir/100%done/$HOME", 'say "hi" \\ there', "two  spaces",
           "${HOME}", "%d%n%%", "plain")

    @staticmethod
    def _argv_as_systemd_reads(tmp_path, line):
        """The argv systemd gives a program for the command line `line`.

        A oneshot user unit runs a dumper with `line` after it, so the
        dumper's argv past its own two arguments is `line` as systemd parsed
        it: quotes, `%` specifiers and `$` variables applied. The dumper's
        prefix is written by hand, not by the code under test. Needs a user
        manager; skips where there is none. The unit file is removed and the
        manager reloaded afterwards."""
        import json
        import shutil
        import subprocess
        runtime = os.environ.get("XDG_RUNTIME_DIR", "")
        if not (runtime and shutil.which("systemctl") and subprocess.run(
                ["systemctl", "--user", "show-environment"],
                capture_output=True, timeout=10).returncode == 0):
            pytest.skip("no systemd user manager here")
        out = tmp_path / "argv.json"
        assert not set(str(out) + sys.executable) & set(' "\\%$'), (
            "the hand-written prefix needs plain paths")
        dumper = ('"%s" -c "import json,sys;json.dump(sys.argv[2:],'
                  'open(sys.argv[1],\'w\'))" "%s"' % (sys.executable, out))
        name = "squawk-argv-test-%d.service" % os.getpid()
        unit_dir = pathlib.Path(runtime) / "systemd" / "user"
        unit_dir.mkdir(parents=True, exist_ok=True)
        unit = unit_dir / name
        unit.write_text("[Service]\nType=oneshot\nExecStart=%s %s\n" % (dumper, line),
                        encoding="utf-8")
        try:
            subprocess.run(["systemctl", "--user", "daemon-reload"], check=True, timeout=30)
            res = subprocess.run(["systemctl", "--user", "start", name],
                                 capture_output=True, text=True, timeout=60)
            assert res.returncode == 0, res.stderr
            return json.loads(out.read_text(encoding="utf-8"))
        finally:
            unit.unlink()
            subprocess.run(["systemctl", "--user", "reset-failed", name],
                           capture_output=True, timeout=30)
            subprocess.run(["systemctl", "--user", "daemon-reload"], timeout=30)

    def test_systemd_reads_each_argument_back_unchanged(self, tmp_path):
        """`exec_line` against its oracle, systemd itself."""
        line = squawk.service.exec_line(list(self.ODD))
        assert self._argv_as_systemd_reads(tmp_path, line) == list(self.ODD)

    def test_the_units_evidence_path_reaches_squawk_unchanged(self, tmp_path,
                                                             monkeypatch):
        """The generated unit's ExecStart, as systemd reads it, is the argv
        install-service meant: an evidence folder with a space, `%d` and
        `$HOME` in it arrives whole."""
        args = argparse.Namespace(host="127.0.0.1", port=8790)
        _patch_all(monkeypatch, "_systemd_present", lambda: True)
        monkeypatch.setenv("HOME", str(tmp_path))
        root = str(tmp_path / "ev dir" / "100%done" / "$HOME")
        assert squawk.cmd_install_service(args, root) == 0
        cp = self._unit(tmp_path / ".config" / "systemd" / "user" / "squawk.service")
        argv = self._argv_as_systemd_reads(tmp_path, cp["Service"]["ExecStart"])
        assert argv == [sys.executable, squawk.service.unit_entry(), "--host",
                        "127.0.0.1", "--port", "8790", "--evidence", root], argv

    def test_no_unit_for_an_entry_that_is_not_there(self, tmp_path, monkeypatch,
                                                    capsys):
        gone = tmp_path / "gone"
        _patch_all(monkeypatch, "_systemd_present", lambda: True)
        _patch_all(monkeypatch, "APP_DIR", str(gone))
        _patch_all(monkeypatch, "ENTRY_PATH", str(gone / "squawk.py"))
        monkeypatch.setenv("HOME", str(tmp_path))
        args = argparse.Namespace(host="127.0.0.1", port=8790)
        assert squawk.cmd_install_service(args, str(tmp_path / "ev")) == 2
        assert not (tmp_path / ".config" / "systemd" / "user" / "squawk.service").exists()
        assert str(gone / "squawk.py") in capsys.readouterr().out

    def test_the_start_limit_is_one_restarts_can_reach(self, tmp_path, monkeypatch):
        args = argparse.Namespace(host="127.0.0.1", port=8790)
        _patch_all(monkeypatch, "_systemd_present", lambda: True)
        monkeypatch.setenv("HOME", str(tmp_path))
        assert squawk.cmd_install_service(args, str(tmp_path / "ev")) == 0
        cp = self._unit(tmp_path / ".config" / "systemd" / "user" / "squawk.service")
        interval = int(cp["Unit"]["StartLimitIntervalSec"])
        burst = int(cp["Unit"]["StartLimitBurst"])
        restart_sec = int(cp["Service"]["RestartSec"])
        assert burst * restart_sec < interval, (
            "%d restarts %d s apart take %d s, past the %d s window: the limit "
            "never trips" % (burst, restart_sec, burst * restart_sec, interval))

    def test_systemd_stops_a_unit_that_fails_at_once(self, tmp_path, monkeypatch):
        """The limit as systemd applies it: a transient user unit with the
        generated unit's restart and limit settings and an ExecStart that fails
        the way the release's did, a script that is not there. Needs a user
        manager; skips where there is none.

        Stopped means `failed` after exactly StartLimitBurst restarts. Result
        is not the test: systemd 262 (Kali) records `start-limit-hit` and 255
        (Ubuntu CI) records `exit-code` for the same stop, both measured
        2026-10-14. Under the old limit, 5 starts in 10 s, the same unit was
        still `activating`/`auto-restart` at 45 s with NRestarts=13, so this
        tells the two apart."""
        import shutil
        import subprocess
        if not shutil.which("systemd-run") or subprocess.run(
                ["systemctl", "--user", "show-environment"],
                capture_output=True, timeout=10).returncode != 0:
            pytest.skip("no systemd user manager here")
        args = argparse.Namespace(host="127.0.0.1", port=8790)
        _patch_all(monkeypatch, "_systemd_present", lambda: True)
        monkeypatch.setenv("HOME", str(tmp_path))
        assert squawk.cmd_install_service(args, str(tmp_path / "ev")) == 0
        cp = self._unit(tmp_path / ".config" / "systemd" / "user" / "squawk.service")
        name = "squawk-limit-test-%d" % os.getpid()
        props = ["Restart=" + cp["Service"]["Restart"],
                 "RestartSec=" + cp["Service"]["RestartSec"],
                 "StartLimitIntervalSec=" + cp["Unit"]["StartLimitIntervalSec"],
                 "StartLimitBurst=" + cp["Unit"]["StartLimitBurst"]]
        cmd = ["systemd-run", "--user", "--unit=" + name]
        for p in props:
            cmd += ["-p", p]
        cmd += [sys.executable, str(tmp_path / "not-there" / "squawk.py")]
        try:
            assert subprocess.run(cmd, capture_output=True, timeout=30).returncode == 0
            def shown():
                out = subprocess.run(
                    ["systemctl", "--user", "show", name + ".service",
                     "--property=ActiveState,SubState,Result,NRestarts,Restart,"
                     "RestartUSec,StartLimitBurst,StartLimitIntervalUSec"],
                    capture_output=True, text=True, timeout=10).stdout
                return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)

            deadline = time.monotonic() + 90        # a VM's wall clock jumps after a pause
            props = shown()
            while time.monotonic() < deadline and props.get("ActiveState") != "failed":
                time.sleep(2)
                props = shown()
            version = subprocess.run(["systemctl", "--version"], capture_output=True,
                                     text=True, timeout=10).stdout.splitlines()[:1]
            # What systemd applied, so a failure names the setting that did not
            # take on this systemd rather than only that the unit kept going.
            why = "%s; %s" % (" ".join("%s=%s" % kv for kv in sorted(props.items())),
                              " ".join(version))
            assert props.get("StartLimitBurst") == cp["Unit"]["StartLimitBurst"], why
            assert props.get("ActiveState") == "failed", "still restarting at 90 s: " + why
            assert props.get("NRestarts") == cp["Unit"]["StartLimitBurst"], why
            assert props.get("Result") in ("start-limit-hit", "exit-code"), why
        finally:
            subprocess.run(["systemctl", "--user", "stop", name + ".service"],
                           capture_output=True, timeout=30)
            subprocess.run(["systemctl", "--user", "reset-failed", name + ".service"],
                           capture_output=True, timeout=30)


class TestTheZipappCarriesItsInstaller:
    """`--install` answered "install-tools.sh not found beside squawk.py" from
    the zipapp — on the one machine the zipapp exists for.

    The build script's own words are "a work laptop, a locked-down host": a
    machine that cannot clone the repository. That is also the machine with no
    scanners on it, so the command that installs them was the one command the
    one-file build could not run.

    Two homes now. A checkout runs the script beside `squawk.py`. A zipapp
    reads the copy the build carries inside the package, writes it to a
    directory this process owns at mode 0700, and removes it afterwards."""

    def test_a_checkout_runs_the_script_beside_it(self):
        path, how = squawk.installer.installer_script()
        assert how == "beside the app", how
        assert path.endswith("install-tools.sh")
        assert os.path.isfile(path)

    def test_the_build_puts_the_script_inside_the_package(self):
        """Read from the build script rather than from a built artefact, so
        this holds without bash and without a build on the test machine."""
        here = os.path.dirname(os.path.abspath(squawk.__file__))
        build = os.path.join(os.path.dirname(here), "build-zipapp.sh")
        text = open(build, encoding="utf-8").read()
        assert 'cp "$HERE/install-tools.sh" "$STAGE/app/squawk/"' in text, \
            "the build no longer carries the installer into the package"

    def test_the_carried_copy_is_found_when_there_is_no_beside(self, monkeypatch,
                                                               tmp_path):
        """The zipapp case, driven without building one: point APP_DIR at an
        empty directory so the beside lookup fails, and put the script where
        `pkgutil` will find it."""
        monkeypatch.setattr(squawk.installer, "APP_DIR", str(tmp_path))
        monkeypatch.setattr(squawk.installer.pkgutil, "get_data",
                            lambda pkg, name: b"#!/usr/bin/env bash\necho hi\n")
        path, how = squawk.installer.installer_script()
        try:
            assert how == "carried inside the app", how
            assert os.path.isfile(path)
            assert oct(os.stat(path).st_mode & 0o777) == "0o700", \
                "an extracted script other users can read or write"
            assert open(path, encoding="utf-8").read().startswith("#!")
            locks = os.path.join(os.path.dirname(path), "squawk", "locks")
            assert sorted(os.listdir(locks)) == sorted(
                "%s.txt" % t for t in squawk.installer.PIPX_TOOLS)
        finally:
            shutil.rmtree(os.path.dirname(path), ignore_errors=True)

    def test_neither_home_is_a_named_reason_not_a_crash(self, monkeypatch,
                                                        tmp_path):
        """I6 at the command layer. No script anywhere is a thing to say, not
        an exception — and the sentence has to name which lookup failed."""
        monkeypatch.setattr(squawk.installer, "APP_DIR", str(tmp_path))
        monkeypatch.setattr(squawk.installer.pkgutil, "get_data",
                            lambda pkg, name: None)
        path, how = squawk.installer.installer_script()
        assert path == ""
        assert "beside the app" in how and "inside it" in how, how

    def test_the_cli_removes_only_what_it_extracted(self):
        """A checkout's script is the repository's file. Deleting the directory
        it sits in would take the checkout with it, so the cleanup is gated on
        the lookup that made a temporary copy."""
        src = inspect.getsource(squawk.cli)
        assert 'if how.startswith("carried")' in src, \
            "the cleanup is not gated on the extracted case"
        assert "shutil.rmtree" in src


class TestTheCommandsSquawkPrintsRunThisCopy:
    """Doctor told a zipapp install to run `python3 squawk.py --run
    selfaudit` (found 2026-12-20): there is no squawk.py beside a zipapp,
    and the line only worked in a checkout from its own directory. Every
    command Squawk prints for itself now comes from `core.self_command`,
    which names the file that runs this copy by its absolute path."""

    def test_a_zipapp_doctor_names_the_archive(self, tmp_path):
        import shlex
        import subprocess
        pyz = TestTheZipappTellsTheTruthAboutExitCodes._build(tmp_path)
        res = subprocess.run([sys.executable, pyz, "doctor",
                              "--evidence", str(tmp_path / "ev")],
                             capture_output=True, text=True, timeout=180)
        lines = [ln for ln in res.stdout.splitlines() if "full detail:" in ln]
        assert lines, res.stdout[-2000:] + res.stderr[-2000:]
        argv = shlex.split(lines[0].split("full detail:", 1)[1])
        assert argv[2:] == ["--run", "selfaudit"], argv
        assert os.path.isfile(argv[1]) and os.path.samefile(argv[1], pyz), argv

    def test_a_path_with_a_space_survives_the_shell(self, tmp_path, monkeypatch):
        """The control, and the quoting: a checkout under a folder with a
        space is one argument when the line is pasted."""
        import shlex
        entry = str(tmp_path / "a b" / "squawk.py")
        _patch_all(monkeypatch, "ENTRY_PATH", entry)
        assert shlex.split(squawk.core.self_command("--run selfaudit")) == [
            "python3", entry, "--run", "selfaudit"]


class TestTheZipappTellsTheTruthAboutExitCodes:
    """The one-file distribution is what goes on a machine you cannot clone
    onto — a work laptop, a locked-down host. It built with `python -m zipapp
    -m squawk.cli:main`, whose generated entry point is

        import squawk.cli
        squawk.cli.main()

    which calls main and throws the return value away. So the process always
    exited 0: every refusal this tool makes came back as success from the
    zipapp while the same command from the checkout gave 2. A refusal that
    looks like a success is the one thing this tool exists not to do, and the
    zipapp did it for its whole life until 2026-09-08 — invisible because the
    only check on it was `--version`, which exits 0 either way."""

    @staticmethod
    def _build(tmp_path):
        import shutil
        import subprocess
        here = os.path.dirname(ENTRY)
        if not shutil.which("bash"):
            pytest.skip("no bash to run build-zipapp.sh")
        res = subprocess.run(["bash", os.path.join(here, "build-zipapp.sh")],
                             capture_output=True, text=True, timeout=180)
        assert res.returncode == 0, res.stdout + res.stderr
        built = os.path.join(here, "dist", "squawk.pyz")
        assert os.path.isfile(built), res.stdout
        mine = str(tmp_path / "squawk.pyz")
        shutil.copy(built, mine)
        return mine

    @pytest.mark.parametrize("argv, expected", [
        (["run", "cloudaws"], 2),            # refused: no SQUAWK_CLOUD_ACK
        (["run"], 2),                        # a bare run is a usage error
        (["run", "nosuch"], 2),              # no such service
        (["--version"], 0),
    ])
    def test_it_exits_the_way_the_checkout_does(self, tmp_path, argv, expected):
        import subprocess
        pyz = self._build(tmp_path)
        ev = ["--evidence", str(tmp_path / "ev")]
        from_zip = subprocess.run([sys.executable, pyz, *argv, *ev],
                                  capture_output=True, text=True, timeout=120)
        from_src = subprocess.run([sys.executable, ENTRY, *argv, *ev],
                                  capture_output=True, text=True, timeout=120)
        assert from_zip.returncode == expected, from_zip.stdout + from_zip.stderr
        assert from_zip.returncode == from_src.returncode, (
            "the zipapp exits %d where the checkout exits %d for %s"
            % (from_zip.returncode, from_src.returncode, " ".join(argv)))

    def test_its_entry_point_passes_the_code_on(self, tmp_path):
        """The bug was one missing `sys.exit`, so the file is worth asserting
        as well as the behaviour — a future `-m` flag would put it back."""
        pyz = self._build(tmp_path)
        with zipfile.ZipFile(pyz) as z:
            entry = z.read("__main__.py").decode()
        assert "sys.exit(main())" in entry, entry
        assert "squawk.cli.main()" not in entry, "zipapp's own entry drops the code"

    def test_it_carries_every_module_and_static_file(self, tmp_path):
        """The archive is the package as it is in the checkout, byte for byte.
        A stylesheet left out would stop the one-file app from starting."""
        here = os.path.dirname(ENTRY)
        with zipfile.ZipFile(self._build(tmp_path)) as z:
            packed = {n: z.read(n) for n in z.namelist()}
        checked = []
        for base, _dirs, names in os.walk(os.path.join(here, "squawk")):
            for name in names:
                if name.endswith(".pyc"):
                    continue
                path = os.path.join(base, name)
                member = os.path.relpath(path, here).replace(os.sep, "/")
                with open(path, "rb") as fh:
                    assert packed.get(member) == fh.read(), member
                checked.append(member)
        assert "squawk/static/page.css" in checked and "squawk/web/server.py" in checked


class TestAnInstalledPackageIsWhole:
    def test_pyproject_names_every_package_and_the_static_files(self):
        """`pip install` copies only what pyproject.toml names. A package or a
        static file it does not name is missing from the installed app, and
        nothing run from a checkout would show it."""
        here = os.path.dirname(ENTRY)
        with open(os.path.join(here, "pyproject.toml"), encoding="utf-8") as fh:
            text = fh.read()
        named = re.findall(r'"([^"]+)"', re.search(
            r"^packages = \[(.*?)\]", text, re.M | re.S).group(1))
        real = [os.path.relpath(base, here).replace(os.sep, ".")
                for base, _dirs, names in os.walk(os.path.join(here, "squawk"))
                if "__init__.py" in names]
        assert sorted(named) == sorted(real)
        assert re.search(r'^squawk = \["static/\*", "locks/\*"\]$', text, re.M), text


class TestEveryBuildSaysWhichCommit:
    """A UI running the 0.14.1 release and a CLI running main three PRs later
    both said "0.14.1". Nothing on the screen or
    in a run's manifest said which build made it. Every build now names the
    commit it came from, and says when it cannot tell. The oracle is git
    itself, asked here, not Squawk's own reading of it."""

    @staticmethod
    def _git(cwd, *args):
        import shutil
        import subprocess
        if not shutil.which("git"):
            pytest.skip("no git to ask")
        res = subprocess.run(["git", "-C", str(cwd), *args],
                             capture_output=True, text=True, timeout=60)
        assert res.returncode == 0, res.stderr
        return res.stdout.strip()

    def _expected(self):
        here = os.path.dirname(ENTRY)
        if not os.path.isfile(os.path.join(here, "squawk", "core.py")):
            pytest.skip("not run from a checkout")
        head = self._git(here, "rev-parse", "--short=12", "HEAD")
        changed = self._git(here, "status", "--porcelain", "--", "squawk")
        return head + ("-modified" if changed else "")

    @staticmethod
    def _version(argv, cwd, extra_env=None):
        import subprocess
        res = subprocess.run([sys.executable, *argv, "--version"], capture_output=True,
                             text=True, cwd=str(cwd), timeout=120,
                             env={**os.environ, **(extra_env or {})})
        assert res.returncode == 0, res.stdout + res.stderr
        return res.stdout.strip()

    def test_the_checkout_names_its_commit(self, tmp_path):
        want = self._expected()
        assert self._version([ENTRY], tmp_path) == "squawk %s (build %s)" % (
            squawk.__version__, want)

    def test_the_zipapp_names_the_commit_it_was_built_from(self, tmp_path):
        want = self._expected()
        pyz = TestTheZipappTellsTheTruthAboutExitCodes._build(tmp_path)
        with zipfile.ZipFile(pyz) as z:
            assert z.read("squawk/BUILD").decode().strip() == want
        # Run from a directory with no checkout near it: the answer has to
        # come from the archive, not from git.
        alone = tmp_path / "alone"
        alone.mkdir()
        assert self._version([pyz], alone, {"GIT_CEILING_DIRECTORIES": str(tmp_path)}) == (
            "squawk %s (build %s)" % (squawk.__version__, want))

    @staticmethod
    def _copy_app(dest):
        import shutil
        pkg = os.path.dirname(os.path.abspath(squawk.__file__))
        shutil.copytree(pkg, str(dest / "squawk"),
                        ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copy(ENTRY, str(dest / "squawk.py"))
        return str(dest / "squawk.py")

    def test_a_copy_outside_git_says_it_cannot_tell(self, tmp_path):
        entry = self._copy_app(tmp_path)
        out = self._version([entry], tmp_path, {"GIT_CEILING_DIRECTORIES": str(tmp_path.parent)})
        assert out == "squawk %s (build unknown (no build record, and git does not "\
                      "track this copy))" % squawk.__version__

    def test_with_no_git_it_says_so(self, tmp_path):
        """PATH holds only the interpreter, so `shutil.which("git")` finds
        nothing, as on a host without git."""
        entry = self._copy_app(tmp_path)
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        os.symlink(sys.executable, str(bin_dir / "python3"))
        out = self._version([entry], tmp_path, {"PATH": str(bin_dir)})
        assert out.endswith("(build unknown (no build record, and no git to ask))"), out

    def test_a_git_that_fails_is_unknown_not_blank(self, tmp_path):
        """A git that says it tracks the copy and then fails, as a repository
        owned by another user does under git's safe.directory rule."""
        entry = self._copy_app(tmp_path)
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        git = bin_dir / "git"
        git.write_text('#!/bin/sh\ncase "$*" in *ls-files*) echo core.py; exit 0;; esac\n'
                       'echo "fatal: detected dubious ownership" >&2; exit 128\n',
                       encoding="utf-8")
        git.chmod(0o755)
        out = self._version([entry], tmp_path,
                            {"PATH": "%s%s%s" % (bin_dir, os.pathsep, os.environ["PATH"])})
        assert out.endswith("(build unknown (git did not answer))"), out

    def test_ask_turns_each_failure_into_a_code(self, tmp_path):
        import shutil

        from squawk.proc import ask
        code, _out, err = ask([str(tmp_path / "no-such-program")], 5)
        assert code == 127 and err
        if shutil.which("sleep"):
            code, _out, err = ask(["sleep", "5"], 0.2)
            assert code == 124 and "0.2" in err
        (tmp_path / "plain.txt").write_text("x", encoding="utf-8")
        code, _out, err = ask([str(tmp_path / "plain.txt")], 5)      # not executable
        assert code == 126 and err
        code, out, _err = ask([sys.executable, "-c", "print('hi'); raise SystemExit(3)"], 30)
        assert (code, out.strip()) == (3, "hi")

    def test_a_copy_inside_another_repository_is_not_that_commit(self, tmp_path):
        """A venv inside a project repository is the common case: git answers,
        with the project's commit, which is not Squawk's."""
        repo = tmp_path / "project"
        repo.mkdir()
        (repo / "README").write_text("someone else's project\n", encoding="utf-8")
        self._git(repo, "init", "-q")
        self._git(repo, "add", "README")
        self._git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                  "commit", "-q", "-m", "x")
        (repo / "vendor").mkdir()
        entry = self._copy_app(repo / "vendor")
        out = self._version([entry], tmp_path)
        assert "git does not track this copy" in out, out
        assert self._git(repo, "rev-parse", "--short=12", "HEAD") not in out

    def _runs(self, tmp_path, monkeypatch):
        """One finished run and one stopped run through the real CLI, the
        scanner's output faked as in TestAStoppedRunStaysInItsEngagement."""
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
        args = ["--run", "compliance", "--repo", str(tmp), "--evidence", root]
        squawk.cli.main(args)
        time.sleep(1.1)                    # run ids are second-granular

        def ctrl_c(cmd, cwd, timeout, **_k):
            raise KeyboardInterrupt
        _patch_all(monkeypatch, "run_cmd", ctrl_c)
        assert squawk.cli.main(args) == 130, "a Ctrl-C ends the command with 130"
        return root, squawk.list_runs(root)

    def test_every_run_records_the_build_that_made_it(self, tmp_path, monkeypatch):
        want = {"version": squawk.__version__, "build": self._expected()}
        root, runs = self._runs(tmp_path, monkeypatch)
        assert len(runs) == 2 and sum(1 for m in runs if m.get("aborted")) == 1, runs
        for m in runs:
            run_dir = os.path.join(root, str(m["run_id"]))
            man = json.load(open(os.path.join(run_dir, "manifest.json"), encoding="utf-8"))
            assert man.get("made_by") == want, (m["run_id"], man.get("made_by"))
            st = json.load(open(os.path.join(run_dir, "started.json"), encoding="utf-8"))
            assert st.get("made_by") == want

    def test_a_run_from_before_builds_were_recorded_says_so(self, tmp_path):
        run_dir = tmp_path / "20260101T000000Z-repo"
        run_dir.mkdir()
        (run_dir / "started.json").write_text(json.dumps(
            {"run_id": run_dir.name, "service": "compliance", "target": "x"}),
            encoding="utf-8")
        assert squawk.evidence.record_aborted_run(str(run_dir), "test")
        man = json.load(open(str(run_dir / "manifest.json"), encoding="utf-8"))
        assert man["made_by"] == {"version": "",
                                 "build": "unknown (not recorded when it started)"}

    def test_the_ui_shows_the_build_it_is_running(self):
        want = self._expected()
        html = squawk.web.page("Overview", "<p>x</p>").decode("utf-8")
        assert "%s (build %s)" % (squawk.__version__, want) in html


def _installer_src() -> str:
    path = os.path.join(os.path.dirname(os.path.abspath(squawk.ENTRY_PATH)),
                        "install-tools.sh")
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _cut(src: str, *names: str) -> str:
    """The PINS table and the named functions, cut from the real script."""
    pins = re.search(r"(?ms)^PINS='.*?^'\n", src).group(0)
    return pins + "".join(re.search(r"(?ms)^%s\(\) \{.*?^\}\n" % n, src).group(0)
                          for n in names)


def _locks() -> str:
    return os.path.join(os.path.dirname(squawk.__file__), "locks")


def _pinned(tool: str) -> str:
    return re.search(r"(?m)^pipx +%s +(\S+)$" % tool, _installer_src()).group(1)


def _wheel(shelf, name: str, version: str, needs: str) -> str:
    """A package of one module with a command, as a wheel in `shelf`. Returns its sha256."""
    info = "%s-%s.dist-info/" % (name, version)
    path = shelf / ("%s-%s-py3-none-any.whl" % (name, version))
    files = {
        name + ".py": "def main():\n    print('%s %s')\n" % (name, version),
        info + "METADATA": "Metadata-Version: 2.1\nName: %s\nVersion: %s\n%s" % (
            name, version, needs),
        info + "WHEEL": "Wheel-Version: 1.0\nGenerator: t\nRoot-Is-Purelib: true\n"
                        "Tag: py3-none-any\n",
        info + "entry_points.txt": "[console_scripts]\n%s = %s:main\n" % (name, name)}
    files[info + "RECORD"] = "".join("%s,,\n" % n for n in [*files, info + "RECORD"])
    with zipfile.ZipFile(path, "w") as zf:
        for member, text in files.items():
            zf.writestr(member, text)
    return _sha(path)


INSTALL_FUNCS = ("pin_release", "pin_version", "ver_arg", "at_pin", "sha256_of", "is_checked",
                 "note_install", "leave_alone", "runs_at_pin", "install_release",
                 "install_pinned")


def _bash(script: str) -> "subprocess.CompletedProcess[str]":
    if not (shutil.which("bash") and shutil.which("tar")):
        pytest.skip("bash and tar are needed to run the installer's functions")
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                          timeout=60)


def _note(dest):
    """Where the harness has the installer note what it installed."""
    return dest.parent / "state" / "installed.txt"


def _harness(dest, body: str, mode: str = "install", served: str = "",
             extra_path: str = "") -> str:
    """The script's own functions, with `curl` replaced by one that serves
    `served` for any URL and logs the URL, so nothing touches the network."""
    return (
        "have() { command -v \"$1\" >/dev/null 2>&1; }\n"
        "ok() { echo \"ok $*\"; }\nadd() { echo \".. $*\"; }\n"
        "bad() { echo \"!! $*\"; }\nfact() { echo \"fact $*\"; }\n"
        "ver() { \"$1\" \"${2:---version}\" 2>&1 | head -1; }\n"
        "okv() { ok \"$1\"; }\n"
        "curl() { local out=''; while [ $# -gt 0 ]; do case \"$1\" in -o) out=\"$2\"; shift ;; "
        "http*|file*) echo \"fetch $1\" ;; esac; shift; done; cp %s \"$out\"; }\n"
        "MODE=%s; PRIV=none; SUDO=''; REL_OS=linux; REL_ARCH=arm64; REL_DIR=%s\n"
        "INSTALLED=%s\nPATH=%s/usr/bin:/bin\n%s\n%s\n"
        % (served or "/dev/null", mode, dest, _note(dest), extra_path,
           _cut(_installer_src(), *INSTALL_FUNCS), body))


def _sha(p) -> str:
    import hashlib
    return hashlib.sha256(p.read_bytes()).hexdigest()


class TestTheReleaseInstaller:
    """`install_release` in the shipped installer, run for real in bash: the
    download is checked against the sha256 it is given (the pin), not a file
    from the same server, and only then installed."""

    def _payload(self, tmp_path, text="Haskell Dockerfile Linter 9.9.9"):
        binary = tmp_path / "hadolint-linux-arm64"
        binary.write_bytes(("#!/bin/sh\necho '%s'\n" % text).encode())
        return binary

    def test_a_download_that_matches_its_pin_is_installed(self, tmp_path):
        binary = self._payload(tmp_path)
        dest = tmp_path / "bin"
        proc = _bash(_harness(dest, "install_release hadolint https://x/%s %s -"
                              % (binary.name, _sha(binary)), served=str(binary)))
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "matches the pin" in proc.stdout, proc.stdout
        assert (dest / "hadolint").read_bytes() == binary.read_bytes()
        assert os.stat(str(dest / "hadolint")).st_mode & 0o777 == 0o755

    def test_a_mismatch_is_refused_and_nothing_is_installed(self, tmp_path):
        binary = self._payload(tmp_path)
        dest = tmp_path / "bin"
        proc = _bash(_harness(dest, "install_release hadolint https://x/%s %s -"
                              % (binary.name, "0" * 64), served=str(binary)))
        assert proc.returncode != 0
        assert "is not the pinned " + "0" * 64 in proc.stdout, proc.stdout
        assert "not installed" in proc.stdout and "!!" in proc.stdout
        assert not (dest / "hadolint").exists()

    def test_a_binary_inside_a_checked_archive_is_installed(self, tmp_path):
        """dockle ships a tar.gz; the sha256 covers the archive and only the
        named member is taken out of it after the check."""
        import tarfile
        inner = tmp_path / "dockle"
        inner.write_bytes(b"#!/bin/sh\necho 'dockle version 9.9.9'\n")
        archive = tmp_path / "dockle_9.9.9_Linux-ARM64.tar.gz"
        with tarfile.open(str(archive), "w:gz") as tf:
            tf.add(str(inner), arcname="dockle")
            tf.add(str(inner), arcname="README.md")
        dest = tmp_path / "bin"
        proc = _bash(_harness(dest, "install_release dockle https://x/%s %s dockle"
                              % (archive.name, _sha(archive)), served=str(archive)))
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert (dest / "dockle").read_bytes() == inner.read_bytes()
        assert not (dest / "README.md").exists(), "only the binary is installed"

    def test_a_binary_inside_a_checked_zip_is_installed(self, tmp_path):
        """nuclei ships a zip; a member that is not there is refused rather
        than installing something else."""
        if not shutil.which("unzip"):
            pytest.skip("unzip is needed to unpack nuclei's zip")
        payload = b"#!/bin/sh\necho 'Nuclei Engine Version: v9.9.9'\n"
        archive = tmp_path / "nuclei_9.9.9_linux_arm64.zip"
        with zipfile.ZipFile(str(archive), "w") as zf:
            zf.writestr("nuclei", payload)
            zf.writestr("README.md", "readme")
        dest = tmp_path / "bin"
        proc = _bash(_harness(dest, "install_release nuclei https://x/%s %s nuclei"
                              % (archive.name, _sha(archive)), served=str(archive)))
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert (dest / "nuclei").read_bytes() == payload
        assert not (dest / "README.md").exists(), "only the binary is installed"
        missing = _bash(_harness(tmp_path / "bin2",
                                 "install_release nuclei https://x/%s %s not-there"
                                 % (archive.name, _sha(archive)), served=str(archive)))
        assert missing.returncode != 0 and "is not in the archive" in missing.stdout
        assert not (tmp_path / "bin2" / "nuclei").exists()

    def test_an_older_copy_ahead_of_the_new_one_is_not_ok(self, tmp_path):
        """--update put the pinned release in one folder, printed ok, and every
        scan went on running the older copy that comes first on PATH."""
        new = self._payload(tmp_path, "Haskell Dockerfile Linter 9.9.9")
        dest, ahead = tmp_path / "bin", tmp_path / "ahead"
        ahead.mkdir()
        (ahead / "hadolint").write_text("#!/bin/sh\necho 'Haskell Dockerfile Linter 1.0.0'\n")
        (ahead / "hadolint").chmod(0o755)
        call = ("pin_version() { echo 9.9.9; }\n"
                "pin_release() { echo hadolint/hadolint 9.9.9 %s %s -; }\n"
                "install_pinned hadolint; echo \"rc $?\"" % (_sha(new), new.name))
        said = _bash(_harness(dest, call, mode="update", served=str(new),
                              extra_path="%s:" % ahead)).stdout
        assert (dest / "hadolint").exists() and "ok hadolint" not in said, said
        assert "9.9.9 is installed in %s, and a scan still runs %s/hadolint" % (dest, ahead) in said
        assert '"at_pin":false' in said.replace("\\", "") and "rc 1" in said
        # One of the same version in the way is another copy all the same.
        (ahead / "hadolint").write_text("#!/bin/sh\necho 'Haskell Dockerfile Linter 9.9.9'\n")
        said = _bash(_harness(dest, call, mode="update", served=str(new),
                              extra_path="%s:" % ahead)).stdout
        assert "a scan still runs %s/hadolint" % ahead in said and "rc 1" in said, said
        # And with nothing in the way, over an older copy in the same folder.
        (ahead / "hadolint").unlink()
        (dest / "hadolint").write_text("#!/bin/sh\necho 1.0.0\n")
        said = _bash(_harness(dest, call, mode="update", served=str(new),
                              extra_path="%s:" % dest)).stdout
        assert "ok hadolint" in said and "!!" not in said and "rc 0" in said, said

    @pytest.mark.parametrize("known", [True, False])
    def test_the_key_that_signs_gh_has_to_be_the_pinned_one(self, tmp_path, known):
        key = tmp_path / "key.gpg"
        key.write_text("a key")
        step = re.search(r'(?ms)^  GHKEY="\$\(mktemp\)"\n.*?^  fi\n', _installer_src()).group(0)
        call = ("pin_version() { echo %s; }\ndpkg() { echo arm64; }\n"
                "SUDO=run\nrun() { echo \"root: $*\"; }\n"
                "pm_refresh() { :; }\npm_install() { :; }\n%s") % (
            _sha(key) if known else "0" * 64, step)
        said = _bash(_harness(tmp_path / "bin", call, served=str(key))).stdout
        assert ("root: install -D -m 0644" in said) is known, said
        assert ("not the pinned one; nothing was added" in said) is not known

    def test_a_pipx_install_is_held_to_the_copy_a_scan_runs(self, tmp_path):
        """pipx says it worked; the copy on PATH is another one."""
        ahead = tmp_path / "ahead"
        ahead.mkdir()
        (ahead / "bandit").write_text("#!/bin/sh\necho bandit 1.0.0\n")
        (ahead / "bandit").chmod(0o755)
        call = ("pipx() { return 0; }\nHOME=%s\nLOCKS=%s\n%s\n"
                "pipx_pinned bandit; echo \"rc $?\"") % (
            tmp_path, _locks(), _cut(_installer_src(), "pipx_pinned"))
        said = _bash(_harness(tmp_path / "bin", call, mode="update",
                              extra_path="%s:" % ahead)).stdout
        assert "a scan still runs %s/bandit" % ahead in said and "rc 1" in said, said

    def test_a_changed_lock_installs_the_tool_again(self, tmp_path):
        """A dependency was fixed in the lock and the tool's own version stayed: no machine
        that had the tool got the fix."""
        bins, locks, home = tmp_path / "bin", tmp_path / "locks", tmp_path / "home"
        for folder in (bins, locks):
            folder.mkdir()
        (locks / "bandit.txt").write_text("one\n")
        tool = "#!/bin/sh\\necho bandit %s\\n" % _pinned("bandit")
        call = ("pipx() { case $1 in install) echo INSTALL >> %s; printf '%s' > %s/bandit; "
                "chmod +x %s/bandit;; environment) echo %s;; upgrade-shared) echo \"$2\" >> %s;; "
                "esac; }\nLOCKS=%s\nHOME=%s\n%s\n%s\n" % (
                    tmp_path / "log", tool, bins, bins, bins, tmp_path / "log", locks, home,
                    _cut(_installer_src(), "pipx_pinned"),
                    "MODE=%s; pipx_pinned bandit; echo rc $?"))

        def run(mode):
            return _bash(_harness(bins, call.replace("MODE=%s", "MODE=" + mode),
                                  extra_path="%s:" % bins)).stdout
        assert "rc 0" in run("install") and "installs it again" not in run("update")
        (locks / "bandit.txt").write_text("two\n")
        assert "--update installs it again" in run("install")
        assert "Installing it again" in run("update") and "Installing" not in run("update")
        log = (tmp_path / "log").read_text().splitlines()
        assert log.count("INSTALL") == 2
        assert log[0].startswith("--pip-args=--constraint /"), "pipx's own pip is held too"

    @pytest.mark.parametrize("said,why", [
        ("ERROR: THESE PACKAGES DO NOT MATCH THE HASHES FROM", "refused: a package does not have"),
        ("  x Hash mismatch for `pyyaml`", "refused: a package does not have"),
        ("ERROR: Hashes are required in --require-hashes mode", "Run: pipx upgrade-shared"),
        ("noise\nERROR: no matching distribution\n", "ERROR: no matching distribution"),
        ("", "pipx gave no reason")])
    def test_a_refused_pipx_install_says_why(self, tmp_path, said, why):
        """It said "failed", and the advice was about the Python version."""
        call = ("pipx() { [ \"$1\" = install ] && { printf '%%s' '%s'; return 1; }; return 0; }\n"
                "LOCKS=%s\n%s\npipx_pinned bandit; echo \"rc $?\"" % (
                    said, _locks(), _cut(_installer_src(), "pipx_pinned")))
        out = _bash(_harness(tmp_path / "bin", call)).stdout
        assert "!! bandit" in out and why in out and "rc 1" in out, out

    def test_no_lock_and_nothing_is_installed(self, tmp_path):
        call = "pipx() { echo CALLED; }\nLOCKS=%s\n%s\npipx_pinned bandit; echo \"rc $?\"" % (
            tmp_path, _cut(_installer_src(), "pipx_pinned"))
        out = _bash(_harness(tmp_path / "bin", call)).stdout
        assert "its lock file is missing" in out and "rc 1" in out and "CALLED" not in out, out

    def test_pipx_is_handed_a_lock_whose_path_needs_no_quotes(self, tmp_path):
        """pipx 1.7.1 stops with "No closing quotation" at a path in quotes."""
        locks, temp = tmp_path / "a folder", tmp_path / "tmp"
        locks.mkdir()
        temp.mkdir()
        (locks / "bandit.txt").write_text("the lock\n")
        call = ("export TMPDIR=%s\npipx() { [ \"$1\" = install ] || return 0\n"
                "  echo \"<$4>\" > %s; cat \"${4#--pip-args=--constraint }\" >> %s; }\n"
                "LOCKS='%s'\n%s\npipx_pinned bandit" % (
                    temp, tmp_path / "said", tmp_path / "said", locks,
                    _cut(_installer_src(), "pipx_pinned")))
        _bash(_harness(tmp_path / "bin", call))
        first, lock = (tmp_path / "said").read_text().splitlines()
        assert re.fullmatch(r"<--pip-args=--constraint [\w./-]+>", first), first
        assert lock == "the lock"
        assert not list(temp.iterdir()), "the copy is left behind"

    @pytest.mark.parametrize("fault,code", [
        (None, 0), ("tool", 1), ("library", 1), ("missing", 1)])
    def test_the_real_pipx_refuses_a_package_that_is_not_the_locked_one(
            self, tmp_path, fault, code):
        """Offline, with two packages made here: a scanner and the library it needs."""
        if not shutil.which("pipx"):
            pytest.skip("pipx is not installed here")
        shelf, locks, home = (tmp_path / n for n in ("shelf", "locks", "home"))
        shelf.mkdir()
        locks.mkdir()
        lines = []
        for name, version, needs in (("bandit", _pinned("bandit"), "Requires-Dist: squawklib\n"),
                                     ("squawklib", "1.0", "")):
            sha = _wheel(shelf, name, version, needs)
            if fault == {"bandit": "tool", "squawklib": "library"}[name]:
                sha = "0" * 64
            if not (fault == "missing" and name == "squawklib"):
                lines.append("%s==%s --hash=sha256:%s\n" % (name, version, sha))
        (locks / "bandit.txt").write_text("".join(lines))
        shared = subprocess.run(["pipx", "environment", "--value", "PIPX_SHARED_LIBS"],
                                capture_output=True, text=True).stdout.strip()
        if not os.path.isabs(shared) or not os.path.isdir(shared):
            # An empty one means the current folder to pipx, which clears it first.
            pytest.skip("pipx has no shared libraries yet, and offline it cannot make them")
        env = dict(os.environ, PIPX_HOME=str(home), PIPX_BIN_DIR=str(tmp_path / "bin"),
                   PIPX_MAN_DIR=str(tmp_path / "man"), PIPX_SHARED_LIBS=shared,
                   PIP_NO_INDEX="1", PIP_FIND_LINKS=str(shelf), UV_NO_INDEX="1",
                   UV_FIND_LINKS=str(shelf), UV_CACHE_DIR=str(tmp_path / "uv"))
        call = "LOCKS=%s\n%s\npipx_pinned bandit; echo \"rc $?\"" % (
            locks, _cut(_installer_src(), "pipx_pinned"))
        ahead = "%s:%s:" % (tmp_path / "bin", os.path.dirname(shutil.which("pipx") or ""))
        script = _harness(tmp_path / "rel", call, mode="install", extra_path=ahead)
        # The bandit of this machine must not stand in for the one made here.
        script = script.replace('have() { ', 'have() { [ "$1" != bandit ] || return 1; ', 1)
        out = subprocess.run(["bash", "-c", script], env=env, cwd=str(tmp_path),
                             capture_output=True, text=True, timeout=60).stdout
        assert "rc %d" % code in out, out
        assert (tmp_path / "bin" / "bandit").exists() is (code == 0), out
        if fault in ("tool", "library"):
            assert "refused: a package does not have the sha256" in out, out

    def test_the_installer_fetches_nuclei_templates(self):
        src = _installer_src()
        assert "nuclei -update-templates" in src, \
            "Squawk runs nuclei with -duc, so templates must be fetched here"


class TestTheToolbenchIsPinned:
    """Found 2026-12-18: syft, grype, trivy and
    trufflehog came from install scripts on each vendor's main branch, run as
    root; four more from `releases/latest`; pipx scanners unpinned, and
    `--update` ran `pipx upgrade-all`; ZAP by its moving `stable` tag. Every
    one is now a row in the script's PINS table."""

    PLATFORMS = ("linux-x86_64", "linux-arm64", "macos-x86_64", "macos-arm64")

    @staticmethod
    def _rows(kind):
        table = re.search(r"(?ms)^PINS='(.*?)^'\n", _installer_src()).group(1)
        return [line.split() for line in table.splitlines()
                if line.split() and line.split()[0] == kind]

    def _tools(self, name):
        found = re.search(r'(?m)^%s="([^"]+)"$' % name, _installer_src())
        assert found, name
        return found.group(1).split()

    def test_every_release_tool_has_a_checked_row_for_each_platform(self):
        rows = self._rows("release")
        assert all(len(r) == 8 for r in rows), [r for r in rows if len(r) != 8]
        for tool in self._tools("RELEASE_TOOLS"):
            mine = [r for r in rows if r[1] == tool]
            assert sorted(r[4] for r in mine) == sorted(self.PLATFORMS), tool
            assert len({r[3] for r in mine}) == 1, "%s pins two versions" % tool
            for _k, _t, repo, version, _p, sha, asset, _m in mine:
                assert re.fullmatch(r"[0-9a-f]{64}", sha), (tool, sha)
                assert re.fullmatch(r"[\w.-]+/[\w.-]+", repo), (tool, repo)
                assert re.fullmatch(r"\d+(\.\d+)+", version), (tool, version)
                assert version in asset or tool in ("hadolint", "osv-scanner"), \
                    "%s: the asset %s is not the pinned version's" % (tool, asset)
        assert {r[1] for r in rows} == set(self._tools("RELEASE_TOOLS"))

    # A scanner the registry runs that install-tools.sh does not pin, and why.
    # A new scanner fails the test below until it is a PINS row or a line here.
    NOT_PINNED: ClassVar[Dict[str, str]] = {
        "nmap": "the OS package: raw-socket scans need the capabilities it sets",
        "promptfoo": "a Node program, and nothing else here needs Node; docs/SETUP.md "
                     "gives the version ai-cases was measured against",
        "awscli": "installed and configured by whoever holds the AWS credentials",
    }

    def test_every_scanner_the_registry_runs_is_pinned_or_named(self):
        """Found 2026-12-20: gitleaks came from the OS package at whatever
        version that was, and Debian's build cannot say which. A registry
        entry with a binary of its own is a release or pipx row, an image row
        (ZAP runs through docker), or named in NOT_PINNED with its reason."""
        pinned = set(self._tools("RELEASE_TOOLS")) | set(self._tools("PIPX_TOOLS"))
        pinned |= {r[1] for r in self._rows("image")}
        external = {sc.name for sc in squawk.SCANNERS.values()
                    if sc.binary and not sc.internal}
        loose = sorted(external - pinned - set(self.NOT_PINNED))
        assert not loose, "not in PINS and not named in NOT_PINNED: %s" % loose
        stale = sorted(set(self.NOT_PINNED) - external)
        assert not stale, "NOT_PINNED names what the registry does not run: %s" % stale
        both = sorted(set(self.NOT_PINNED) & pinned)
        assert not both, "pinned and named as not pinned: %s" % both

    def test_the_readme_names_the_pinned_tools_as_the_table_does(self):
        """README says which tools come from releases and which from pipx, and
        how many. Read against the table, so a pin added or dropped there
        fails here until the README says so too."""
        text = " ".join(pathlib.Path(squawk.__file__).resolve().parent.parent
                        .joinpath("README.md").read_text(encoding="utf-8").split())
        listed = re.search(r"at all — (.+?) come from their GitHub releases, "
                           r"and (.+?) from pipx", text)
        assert listed, "README's sentence naming the release and pipx tools is gone"

        def names(phrase):
            return set(re.split(r",\s*(?:and\s+)?|\s+and\s+", phrase))
        assert names(listed.group(1)) == set(self._tools("RELEASE_TOOLS"))
        assert names(listed.group(2)) == set(self._tools("PIPX_TOOLS"))
        counted = re.search(r"the (\w+) release binaries by version .*? the (\w+) "
                            r"pipx scanners by version", text)
        assert counted, "README's count of the pinned tools is gone"
        words = ("zero one two three four five six seven eight nine ten eleven "
                 "twelve thirteen fourteen fifteen").split()
        assert words.index(counted.group(1)) == len(self._tools("RELEASE_TOOLS"))
        assert words.index(counted.group(2)) == len(self._tools("PIPX_TOOLS"))

    @staticmethod
    def _lock(tool):
        path = os.path.join(os.path.dirname(squawk.__file__), "locks", tool + ".txt")
        with open(path, encoding="utf-8") as fh:
            return [e.split() for e in re.split(r"(?m)^(?=\S)", re.sub(
                r"(?m)^\s*#.*\n", "", fh.read()).replace("\\\n", " ")) if e.strip()]

    def test_every_pipx_scanner_has_a_lock_with_a_hash_for_each_package(self):
        """`dev/lock.sh` writes them. A pin moved without its lock fails here."""
        tools = self._tools("PIPX_TOOLS")
        assert tuple(tools) == squawk.installer.PIPX_TOOLS
        here = os.path.join(os.path.dirname(squawk.__file__), "locks")
        assert sorted(os.listdir(here)) == sorted("%s.txt" % t for t in tools)
        for _kind, tool, version in self._rows("pipx"):
            entries = self._lock(tool)
            assert "%s==%s" % (tool, version) in [e[0] for e in entries]
            for entry in entries:
                assert re.fullmatch(r"[\w.-]+==[\w.!+-]+", entry[0]), entry[0]
                hashes = [w for w in entry if w.startswith("--hash")]
                assert hashes and all(re.fullmatch(r"--hash=sha256:[0-9a-f]{64}", h)
                                      for h in hashes), entry[0]

    def test_the_shell_lookup_reads_the_table_as_python_does(self):
        """The oracle for the awk lookups: every row, read back through the
        script's own pin_release and pin_version, as split() reads it."""
        calls = ["pin_release %s %s" % (r[1], r[4]) for r in self._rows("release")]
        tools = self._tools("RELEASE_TOOLS") + self._tools("PIPX_TOOLS")
        calls += ["pin_version %s" % t for t in (*tools, "pip", "gh")] + ["pin_image zap"]
        src = _installer_src()
        proc = _bash(_cut(src, "pin_release", "pin_version", "pin_image") + "\n".join(calls))
        assert proc.returncode == 0, proc.stderr
        want = [" ".join([r[2], r[3], r[5], r[6], r[7]]) for r in self._rows("release")]
        want += [next(r[3] for r in self._rows("release") if r[1] == t)
                 for t in self._tools("RELEASE_TOOLS")]
        want += [next(r[2] for r in self._rows("pipx") if r[1] == t)
                 for t in self._tools("PIPX_TOOLS")]
        want += [self._rows("pip")[0][2], self._rows("key")[0][2], self._rows("image")[0][2]]
        assert proc.stdout.splitlines() == want

    def test_the_image_pin_is_the_image_squawk_runs(self):
        [[_k, name, ref]] = self._rows("image")
        assert name == "zap"
        assert re.fullmatch(r"[\w./-]+@sha256:[0-9a-f]{64}", ref), ref
        assert squawk.stages.ZAP_IMAGE == ref
        assert squawk.installer.KNOWN_IMAGES == (ref,)

    @pytest.mark.parametrize("pattern,what", [
        (r"releases/latest", "a release fetched as latest"),
        (r"raw\.githubusercontent\.com", "a vendor script from a branch"),
        (r"upgrade-all", "pipx upgrade-all"),
        (r"\bsh \"\$tmp\"|\| *(sudo )?(ba)?sh\b", "a downloaded script run"),
        (r"pipx install [^\n]*\"\$1\"(?!==)", "a pipx install with no version"),
        (r"zaproxy:stable", "the ZAP image by its tag"),
        (r"\n *pipx upgrade-shared(?! --pip-args=.--constraint)", "pipx's own pip at any version"),
        (r"archive-keyring\.gpg *\\?\n *\|", "a signing key put in place unread"),
    ])
    def test_nothing_is_fetched_unpinned(self, pattern, what):
        code = "\n".join(line for line in _installer_src().splitlines()
                         if not line.lstrip().startswith("#"))
        hit = re.search(pattern, code)
        assert not hit, "%s: %r" % (what, hit.group(0) if hit else "")

    @pytest.mark.parametrize("output,version,at", [
        ("syft 1.58.0", "1.58.0", True),
        ("[INF] Nuclei Engine Version: v3.11.1", "3.11.1", True),
        ("schemathesis, version 4.36.3", "4.36.3", True),
        ("syft 1.58.01", "1.58.0", False),
        ("syft 11.58.0", "1.58.0", False),
        ("syft 1.58.0.1", "1.58.0", False),
        ("Version: dev", "0.77.0", False),
        ("syft 1x58y0", "1.58.0", False),
        ("Application: syft\\nVersion:  1.58.0\\nSchema: 16.1.0", "1.58.0", True),
        ("syft 1.40.0\\nupdate to 1.58.0", "1.58.0", False),
    ])
    def test_at_pin_matches_the_version_whole(self, tmp_path, output, version, at):
        tool = tmp_path / "faketool"
        tool.write_text("#!/bin/sh\nprintf '%%b\\n' '%s'\n" % output)
        tool.chmod(0o755)
        proc = _bash(_cut(_installer_src(), "ver_arg", "at_pin")
                     + "at_pin %s %s && echo AT || echo OFF" % (tool, version))
        assert proc.stdout.strip() == ("AT" if at else "OFF"), proc.stdout + proc.stderr

    def _fake_tool(self, tmp_path, version):
        bindir = tmp_path / "have"
        bindir.mkdir(exist_ok=True)
        tool = bindir / "dockle"
        tool.write_text("#!/bin/sh\necho 'dockle version %s'\n" % version)
        tool.chmod(0o755)
        return bindir

    def _pinned_dockle(self):
        return next(r for r in self._rows("release")
                    if r[1] == "dockle" and r[4] == "linux-arm64")

    @pytest.mark.parametrize("mode", ["install", "update"])
    def test_a_tool_installed_from_here_is_left_alone(self, tmp_path, mode):
        row, have = self._pinned_dockle(), self._fake_tool(tmp_path, self._pinned_dockle()[3])
        proc = _bash(_harness(tmp_path / "bin", "note_install dockle %s %s\ninstall_pinned dockle"
                              % (row[5], have / "dockle"), mode=mode, extra_path="%s:" % have))
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert proc.stdout == "ok dockle\n"

    def test_one_that_only_prints_the_version_is_installed_again(self, tmp_path):
        """A stand-in that says the right version was called ok, with no download."""
        have = self._fake_tool(tmp_path, self._pinned_dockle()[3])
        wrong = tmp_path / "wrong"
        wrong.write_bytes(b"x")
        said = _bash(_harness(tmp_path / "bin", "install_pinned dockle", mode="install",
                              extra_path="%s:" % have)).stdout
        assert "fetch" not in said and "nothing shows this copy came from a checked" in said
        assert '"at_pin":true,"checked":false' in said
        said = _bash(_harness(tmp_path / "bin", "install_pinned dockle; echo rc $?", mode="update",
                              served=str(wrong), extra_path="%s:" % have)).stdout
        assert "fetch https" in said and "ok dockle" not in said and "rc 1" in said, said

    @pytest.mark.parametrize("change", ["the program", "the source", "the place"])
    def test_a_note_holds_for_one_file_from_one_source(self, tmp_path, change):
        have, source = self._fake_tool(tmp_path, "1.2.3"), "a" * 64
        other = tmp_path / "other"
        other.mkdir()
        body = "note_install dockle %s %s\nis_checked dockle %s || echo NO\n" % (
            source, have / "dockle", source)
        body += {"the program": "echo '# more' >> %s\n" % (have / "dockle"),
                 "the source": "", "the place": "cp %s %s\nPATH=%s:$PATH\n" % (
                     have / "dockle", other, other)}[change]
        body += "is_checked dockle %s && echo STILL" % (
            "b" * 64 if change == "the source" else source)
        proc = _bash(_harness(tmp_path / "bin", body, extra_path="%s:" % have))
        assert proc.stdout == "", proc.stdout + proc.stderr

    def test_a_note_replaces_the_one_before_and_keeps_the_others(self, tmp_path):
        have = self._fake_tool(tmp_path, "1.2.3") / "dockle"
        _bash(_harness(tmp_path / "bin", "".join(
            "note_install %s %s\n" % (what, have) for what in
            ("dockle one", "syft two", "dockle three"))))
        lines = [x.split(" ") for x in _note(tmp_path / "bin").read_text().splitlines()]
        assert [(x[0], x[2]) for x in lines] == [("syft", "two"), ("dockle", "three")]
        assert os.listdir(str(_note(tmp_path / "bin").parent)) == ["installed.txt"]

    def test_install_names_a_tool_off_its_pin_and_leaves_it(self, tmp_path):
        have = self._fake_tool(tmp_path, "0.0.1")
        proc = _bash(_harness(tmp_path / "bin", "install_pinned dockle",
                              extra_path="%s:" % have))
        assert "fetch" not in proc.stdout, proc.stdout
        assert "is not the pinned %s; --update moves it" % self._pinned_dockle()[3] \
            in proc.stdout
        assert '"at_pin":false' in proc.stdout

    def test_update_moves_a_tool_off_its_pin_to_the_pinned_release(self, tmp_path):
        """The URL is built from the row, and the download is held to the
        row's sha256: served a file that is not the release, nothing lands."""
        row = self._pinned_dockle()
        have = self._fake_tool(tmp_path, "0.0.1")
        wrong = tmp_path / "not-the-release.tar.gz"
        wrong.write_bytes(b"not the release")
        proc = _bash(_harness(tmp_path / "bin", "install_pinned dockle", mode="update",
                              served=str(wrong), extra_path="%s:" % have))
        url = "https://github.com/%s/releases/download/v%s/%s" % (row[2], row[3], row[6])
        assert "fetch %s" % url in proc.stdout, proc.stdout
        assert "is not the pinned %s" % row[5] in proc.stdout
        assert not (tmp_path / "bin" / "dockle").exists()

    def test_update_does_not_add_a_missing_tool(self, tmp_path):
        proc = _bash(_harness(tmp_path / "bin", "install_pinned dockle", mode="update"))
        assert proc.returncode == 0 and proc.stdout == "", proc.stdout


class TestTheDownloadSummary:
    """The record printed after an install, from the script's facts."""

    def test_a_refused_download_and_a_tool_off_its_pin_are_named(self, capsys):
        squawk.installer._print_downloads([
            {"kind": "download", "tool": "syft", "url": "https://x/syft.tar.gz",
             "sha256": "a" * 64, "ok": True},
            {"kind": "download", "tool": "grype", "url": "https://x/grype.tar.gz",
             "sha256": "b" * 64, "pinned": "c" * 64, "ok": False},
            {"kind": "pin", "tool": "semgrep", "pinned": "1.189.0", "at_pin": False},
        ])
        out = capsys.readouterr().out
        assert "ok" + " " * 7 + "https://x/syft.tar.gz" in out
        assert "REFUSED  https://x/grype.tar.gz" in out
        assert "semgrep      pinned 1.189.0" in out
        assert "run with sudo" not in out

    def test_nothing_fetched_prints_nothing(self, capsys):
        squawk.installer._print_downloads([{"kind": "vulndb", "tool": "trivy", "ok": True}])
        assert capsys.readouterr().out == ""


class TestAVersionWithNoNumberIsNotShownAsOne:
    """Found 2026-12-20: Debian's gitleaks answers `gitleaks version` with
    "version is set by build process", and doctor and the install inventory
    showed that sentence as its version. Each test runs a stand-in binary
    through the real subprocess path."""

    LINE = "version is set by build process"

    @staticmethod
    def _stand_in(tmp_path, monkeypatch, text):
        binary = tmp_path / "stand-in"
        binary.write_text("#!/bin/sh\necho '%s'\n" % text, encoding="utf-8")
        binary.chmod(0o755)
        _patch_all(monkeypatch, "tool_path", lambda _name: str(binary))

    def test_doctor_says_the_version_was_not_reported(self, tmp_path, monkeypatch):
        self._stand_in(tmp_path, monkeypatch, self.LINE)
        got = squawk.core.tool_version(squawk.SCANNERS["gitleaks"])
        assert got == "(installed, version not reported: %s)" % self.LINE, got

    def test_the_install_inventory_says_so_too(self, tmp_path, monkeypatch):
        self._stand_in(tmp_path, monkeypatch, self.LINE)
        got = squawk.installer._binary_version("gitleaks", ("version",))
        assert got == "(installed, version not reported: %s)" % self.LINE, got

    @pytest.mark.parametrize("line", ["8.30.1", "v8.30.1", "Version 3.11.1"])
    def test_a_line_with_a_version_is_kept(self, line, tmp_path, monkeypatch):
        """The control: a real version line passes through unchanged."""
        self._stand_in(tmp_path, monkeypatch, line)
        assert squawk.core.tool_version(squawk.SCANNERS["gitleaks"]) == line
        assert squawk.installer._binary_version("gitleaks", ("version",)) == line


class TestTheInstallRecordReadsWhatTheScriptWrote:
    """install-tools.sh records what it downloaded, refused and left off its
    pin as JSON lines; `run_installer` reads them into install.json and the
    summary. The reader and the summary had no direct test (found
    2026-12-20), and two failing cases were open: a line that is JSON but not
    an object crashed the summary after the install had run, and a facts
    file that could not be read looked like a script that downloaded
    nothing."""

    @staticmethod
    def _fact_fn() -> str:
        return re.search(r"(?ms)^fact\(\) \{.*?^\}\n", _installer_src()).group(0)

    def test_every_fact_the_script_writes_is_read_as_a_fact(self, tmp_path):
        """The oracle is the producer: every `fact "..."` line in the script,
        run by bash through the script's own fact(), with sample values. A
        template added to the script is covered here with no edit."""
        src = _installer_src()
        calls = [ln.strip() for ln in src.splitlines() if re.match(r'\s*fact "', ln)]
        assert len(calls) >= 10, calls
        out = tmp_path / "facts.jsonl"
        script = "\n".join([
            self._fact_fn(),
            "set -- syft https://example.invalid/syft.tar.gz 0123abcd syft",
            "OSNAME='Debian GNU/Linux 12 (bookworm)'; PM=apt-get; PRIV=sudo; "
            "PENDING=3; REMAIN=0; pkg=curl; want=1.2.3; got=0123abcd; bytes=42; "
            "ZAP_REF=ghcr.io/zaproxy/zaproxy@sha256:00",
            *calls])
        # fact() writes only when SQUAWK_INSTALL_FACTS is set
        res = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                             timeout=60, env=dict(os.environ, SQUAWK_INSTALL_FACTS=str(out)))
        assert res.returncode == 0, res.stderr
        facts = squawk.installer._read_facts(str(out))
        assert len(facts) == len(calls), facts
        assert not [f for f in facts if f["kind"] == "note"], facts
        assert {"system", "download", "pin", "pipx", "image"} <= {f["kind"] for f in facts}

    def test_a_line_that_is_not_an_object_is_a_note(self, tmp_path, capsys):
        path = tmp_path / "facts.jsonl"
        path.write_text('7\n"x"\n[1]\nnot json\n\n'
                        '{"kind":"download","url":"https://example.invalid/a",'
                        '"sha256":"ab","ok":true}\n', encoding="utf-8")
        facts = squawk.installer._read_facts(str(path))
        assert [f["kind"] for f in facts] == ["note"] * 4 + ["download"], facts
        squawk.installer._print_downloads(facts)
        out = capsys.readouterr().out
        assert "https://example.invalid/a" in out
        assert "not read as a fact" in out and "not json" in out, out

    def test_a_facts_file_that_cannot_be_read_says_so(self, tmp_path):
        [fact] = squawk.installer._read_facts(str(tmp_path / "missing.jsonl"))
        assert fact["kind"] == "note" and "could not be read" in fact["text"], fact

    def test_run_installer_records_what_the_script_did(self, tmp_path, monkeypatch,
                                                       capsys):
        """End to end, with a stand-in script that writes a fact through the
        real fact() and exits 3: the record, the transcript and the summary
        all say what happened, and the exit code is not swallowed."""
        script = tmp_path / "stand-in.sh"
        script.write_text(
            "#!/usr/bin/env bash\n" + self._fact_fn()
            + "fact '{\"kind\":\"download\",\"tool\":\"syft\",\"url\":"
              "\"https://example.invalid/syft.tar.gz\",\"sha256\":\"ab\","
              "\"bytes\":1,\"ok\":false}'\n"
            + "echo 'fetching syft'\nexit 3\n", encoding="utf-8")
        inventories = iter([
            {"tools": {"syft": {"version": "1.0", "path": "/x/syft"}}},
            {"tools": {"syft": {"version": "1.1", "path": "/x/syft"}}},
        ])
        _patch_all(monkeypatch, "tool_inventory", lambda: next(inventories))
        _patch_all(monkeypatch, "host_facts", lambda: {})
        root = tmp_path / "ev"
        root.mkdir()
        code = squawk.installer.run_installer("update", str(root), str(script))
        out = capsys.readouterr().out
        assert code == 3
        [rec_dir] = list((root / squawk.core.INSTALL_DIRNAME).iterdir())
        record = json.loads((rec_dir / "install.json").read_text(encoding="utf-8"))
        assert record["exit_code"] == 3 and record["ok"] is False
        assert [f["tool"] for f in record["installer_facts"]] == ["syft"]
        assert [(r["name"], r["state"]) for r in record["changes"]
                if r["state"] != "unchanged"] == [("syft", "updated")], record["changes"]
        assert "fetching syft" in (rec_dir / "transcript.log").read_text(encoding="utf-8")
        assert "REFUSED  https://example.invalid/syft.tar.gz" in out, out
        assert "The installer exited 3" in out, out


class TestTheInstallersNextStepRunsThisCopy:
    """install-tools.sh ended with "Next: python3 squawk.py --doctor", which
    names no file a zipapp has and works from a checkout only in its own
    folder (found 2026-12-20). Squawk passes its own command as
    SQUAWK_DOCTOR_COMMAND; run by hand, the script names the squawk.py
    beside it by its full path."""

    @staticmethod
    def _next(script_path, env_extra):
        line = re.search(r"(?m)^NEXT=.*$", _installer_src()).group(0)
        env = {k: v for k, v in os.environ.items() if k != "SQUAWK_DOCTOR_COMMAND"}
        env.update(env_extra)
        res = subprocess.run(["bash", "-c", line + '\necho "$NEXT"', str(script_path)],
                             capture_output=True, text=True, timeout=30, env=env)
        assert res.returncode == 0, res.stderr
        return res.stdout.strip()

    def test_run_by_hand_it_names_the_squawk_py_beside_it(self, tmp_path):
        import shlex
        checkout = tmp_path / "a checkout"
        checkout.mkdir()
        got = self._next(checkout / "install-tools.sh", {})
        assert shlex.split(got) == ["python3", str(checkout / "squawk.py"), "--doctor"], got

    def test_run_by_squawk_it_names_squawks_command(self, tmp_path):
        got = self._next(tmp_path / "install-tools.sh",
                         {"SQUAWK_DOCTOR_COMMAND": "python3 /opt/squawk.pyz --doctor"})
        assert got == "python3 /opt/squawk.pyz --doctor"

    def test_run_installer_passes_its_own_command(self, tmp_path, monkeypatch, capsys):
        script = tmp_path / "stand-in.sh"
        script.write_text('#!/usr/bin/env bash\necho "Next: $SQUAWK_DOCTOR_COMMAND"\n',
                          encoding="utf-8")
        _patch_all(monkeypatch, "tool_inventory", lambda: {"tools": {}})
        _patch_all(monkeypatch, "host_facts", lambda: {})
        root = tmp_path / "ev"
        root.mkdir()
        assert squawk.installer.run_installer("install", str(root), str(script)) == 0
        out = capsys.readouterr().out
        assert "Next: %s" % squawk.core.self_command("--doctor") in out, out
