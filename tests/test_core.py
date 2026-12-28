"""Core rules: dates, codes, permissions, profiles, redaction and denominators.
"""

import json
import os
import signal
import sys
import time
import typing

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk
from squawk import second_look

from support import (
    _fd,
    _get,
    _patch_all,
    _serve,
    web_sources,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENTRY = os.path.join(ROOT, "squawk.py")


def _days_ago(n):
    return time.strftime("%Y-%m-%d", time.gmtime(time.time() - n * 86400))


class TestAgeDays:
    """_age_days converts a tool's printed build date into a staleness call."""

    def test_reads_a_recent_date(self):
        assert squawk.core._age_days("Built: %sT01:02:03Z" % _days_ago(3)) == 3

    def test_today_is_zero_days_old(self):
        assert squawk.core._age_days("Built: " + _days_ago(0)) == 0

    def test_no_date_at_all_is_none(self):
        assert squawk.core._age_days("Status: valid\nSchema: v6.0.0") is None
        assert squawk.core._age_days("") is None
        assert squawk.core._age_days(None) is None

    def test_go_zero_time_is_not_a_date(self):
        """Regression. grype prints Go's zero time.Time when its database has
        never been built. Parsing it literally reported the database as
        '739855 days old', an absent value dressed up as a measurement, which
        reads as a stale database rather than a missing one."""
        out = squawk.core._age_days(
            "Built:\t0001-01-01T00:00:00Z\nStatus:\tno database")
        assert out is None

    def test_a_real_date_after_a_zero_sentinel_still_parses(self):
        """The sentinel must not swallow the whole string. If a usable date
        follows it, that is the answer."""
        text = "Built: 0001-01-01T00:00:00Z\nUpdated: %s" % _days_ago(2)
        assert squawk.core._age_days(text) == 2

    def test_future_date_is_rejected(self):
        """A build date in the future is a broken clock or a misparse, not a
        database that is -40 days old."""
        future = time.strftime("%Y-%m-%d", time.gmtime(time.time() + 40 * 86400))
        assert squawk.core._age_days("Built: " + future) is None

    def test_one_day_of_clock_skew_is_tolerated(self):
        """UTC-vs-local across a midnight boundary is normal and must not read
        as an unusable date."""
        tomorrow = time.strftime("%Y-%m-%d", time.gmtime(time.time() + 3600 * 20))
        assert squawk.core._age_days("Built: " + tomorrow) == 0

    def test_impossible_calendar_date_is_skipped(self):
        assert squawk.core._age_days("Built: 2026-13-45") is None

    def test_a_stale_database_exceeds_the_threshold(self):
        """The number has to actually drive the staleness call it feeds."""
        age = squawk.core._age_days("Built: " + _days_ago(squawk.DB_STALE_DAYS + 5))
        assert age is not None and age > squawk.DB_STALE_DAYS


class TestDbNeverBuilt:
    """Missing and unreadable are different problems with different fixes."""

    def test_go_zero_time_means_missing(self):
        assert squawk.core._db_never_built("Built:\t0001-01-01T00:00:00Z") is True

    def test_a_real_status_is_not_missing(self):
        assert squawk.core._db_never_built("Built: 2026-08-20T01:31:23Z") is False

    def test_empty_output_is_not_a_missing_database(self):
        """No output means a tool that would not answer. That is 'unreadable',
        and saying 'no database downloaded yet' would be a guess."""
        assert squawk.core._db_never_built("") is False
        assert squawk.core._db_never_built(None) is False


class TestReportHelper:
    """`_report` is the single place a scanner's output becomes usable."""

    def test_returns_the_requested_shape_when_the_json_is_the_wrong_one(self):
        assert squawk.core._report("[]", dict) == {}
        assert squawk.core._report("{}", list) == []

    def test_passes_through_the_right_shape(self):
        assert squawk.core._report('{"a":1}', dict) == {"a": 1}
        assert squawk.core._report('[1]', list) == [1]

    def test_unparseable_input_is_empty_not_an_exception(self):
        assert squawk.core._report("not json", dict) == {}
        assert squawk.core._report("", dict) == {}
        assert squawk.core._report(None, dict) == {}

    def test_rows_keeps_only_records(self):
        assert squawk.core._rows([{"a": 1}, 2, None, [], {"b": 2}]) == [{"a": 1}, {"b": 2}]
        assert squawk.core._rows("not a list") == []
        assert squawk.core._rows(None) == []


class TestEvidencePermissions:
    """Regression. The host audit's first run found that Squawk created its own
    log and evidence root with the default umask, so the record of every target
    scanned was readable by any other local user."""

    def test_setup_logging_locks_down_what_it_creates(self, tmp_path):
        root = tmp_path / "ev"
        for h in list(squawk.LOG.handlers):
            squawk.LOG.removeHandler(h)
        if hasattr(squawk.LOG, "_squawk_path"):
            del squawk.LOG._squawk_path
        try:
            path = squawk.setup_logging(str(root))
            assert path, "logging did not come up"
            assert os.stat(str(root)).st_mode & 0o777 == 0o700
            assert os.stat(path).st_mode & 0o777 == 0o600
        finally:
            for h in list(squawk.LOG.handlers):
                h.close()
                squawk.LOG.removeHandler(h)
            if hasattr(squawk.LOG, "_squawk_path"):
                del squawk.LOG._squawk_path


class TestOneRecordIsOneLogLine:
    """The log is what a person reads to learn what this tool refused. A header
    folded over two lines wrote its second half as a line of its own, so
    whoever sent the request could add a record that never happened."""

    @pytest.fixture
    def log_path(self, tmp_path, monkeypatch):
        log = squawk.LOG
        monkeypatch.setattr(log, "propagate", log.propagate)       # put back after
        monkeypatch.setattr(log, "handlers", [])
        path = squawk.setup_logging(str(tmp_path / "ev"))
        yield path
        for h in log.handlers:
            h.close()

    @staticmethod
    def _lines(path):
        with open(path, "rb") as fh:
            return fh.read().decode("utf-8").splitlines()

    def test_a_folded_header_does_not_write_a_line_of_its_own(self, log_path, tmp_path):
        import socket
        with _serve(str(tmp_path / "ev"), None) as base:
            for request in (
                    b"GET / HTTP/1.1\r\nHost: evil\r\n 2026-01-01T00:00:00Z INFO forged\r\n\r\n",
                    b"POST /run HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://evil\r\n"
                    b" 2026-01-01T00:00:00Z INFO forged\r\nContent-Length: 0\r\n\r\n"):
                with socket.create_connection(("127.0.0.1", int(base.rsplit(":", 1)[1])), 10) as c:
                    c.sendall(request)
                    while c.recv(4096):
                        pass
        lines = self._lines(log_path)
        refused = [ln for ln in lines if "REFUSED" in ln]
        assert len(refused) == 2, lines
        assert all("forged" in ln and "\\r\\n" in ln for ln in refused), refused
        assert not [ln for ln in lines if ln.lstrip().startswith("2026-01-01")], lines

    @pytest.mark.parametrize("char, written", [
        ("\n", "\\n"), ("\r", "\\r"), ("\x1b", "\\x1b"), ("\x00", "\\x00"),
        ("\x85", "\\x85"), ("\x7f", "\\x7f"), ("\u2028", "\\u2028"), ("\u2029", "\\u2029")])
    def test_a_control_character_is_written_as_its_escape(self, log_path, char, written):
        squawk.LOG.warning("asked for a%sb", char)
        (line,) = self._lines(log_path)
        assert line.endswith("asked for a%sb" % written)

    def test_ordinary_text_is_written_as_it_is(self, log_path):
        squawk.LOG.warning("read caf\u00e9 and C:\\new")
        (line,) = self._lines(log_path)
        assert line.endswith("read caf\u00e9 and C:\\new")


class TestCorrelationApplicability:
    """A correlation whose required scanner KIND is not in the service's scope
    at all is not applicable and must be silent — not reported as 'cannot
    evaluate'. A host audit reporting 'cannot evaluate secret-in-container-build'
    is a category error: it never runs a secrets scanner, so there is nothing to
    confess. Found on a live selfaudit run."""

    def test_out_of_scope_correlation_is_silent_not_unknown(self):
        host_only = [squawk.StageResult("selfaudit", "host", "ok", "", None, [], 0, None)]
        out = squawk.correlate([], host_only)
        assert out == [], "a host audit must not report IaC/secret correlations at all"

    def test_in_scope_but_skipped_scanner_is_unknown(self):
        """The honest case survives: the scan includes a secrets scanner (via an
        iac + secrets service) but it did not run, so the combination is unknown,
        not silent."""
        res = [squawk.StageResult("checkov", "x", "ok", "", None, [], 0, None),
               squawk.StageResult("gitleaks", "x", "skipped", "not found", None, [], 0, None)]
        out = [x for x in squawk.correlate([], res)
               if x["key"] == "secret-in-container-build"]
        assert out and out[0]["state"] == "unknown"

    def test_in_scope_and_ran_evaluates_the_rule(self):
        cf = [squawk.Finding("checkov", "CKV_AWS_20:m.tf:b", "high", "t", "m.tf"),
              squawk.Finding("checkov", "CKV_AWS_145:m.tf:b", "high", "t", "m.tf")]
        res = [squawk.StageResult("checkov", "x", "ok", "", None, cf, 0, None)]
        finds = [_fd("checkov", "CKV_AWS_20:m.tf:b", "m.tf"),
                 _fd("checkov", "CKV_AWS_145:m.tf:b", "m.tf")]
        out = [x for x in squawk.correlate(finds, res)
               if x["key"] == "public-unencrypted-store"]
        assert out and out[0]["state"] == "fired"


class TestOnlyLoopbackIsAnswered:
    """The bind is loopback; the Host header is the attacker's. A browser
    DNS-rebound to 127.0.0.1 carries `Host: attacker.example:8787` and a page
    from that origin is same-origin with Squawk. Reproduced with curl before
    the check existed: the cross-origin guard passed it."""

    def test_a_foreign_host_header_is_refused_get_and_post(self, tmp_path):
        import urllib.request
        root = str(tmp_path / "ev")
        os.makedirs(root)
        with _serve(root, str(tmp_path)) as base:
            port = base.rsplit(":", 1)[1]
            for host in ("127.0.0.1:%s" % port, "localhost:%s" % port, "[::1]:%s" % port):
                code, body = _get(base + "/", headers={"Host": host})
                assert code == 200 and "<h1>Overview</h1>" in body, host
            code, body = _get(base + "/", headers={"Host": "attacker.example:%s" % port})
            assert code == 421 and "Request refused" in body
            assert "<h1>Overview</h1>" not in body
            req = urllib.request.Request(
                base + "/decide", data=b"run=x", method="POST",
                headers={"Host": "attacker.example:%s" % port,
                         "Origin": "http://attacker.example:%s" % port,
                         "Content-Type": "application/x-www-form-urlencoded"})
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    code = r.status
            except urllib.error.HTTPError as e:
                code = e.code
            assert code == 421, "a rebound page could POST a scan at the LAN"

    def test_the_loopback_check_reads_host_headers_the_way_browsers_write_them(self):
        ok = squawk.host_is_loopback
        assert ok("127.0.0.1") and ok("127.0.0.1:8787") and ok("localhost:8787")
        assert ok("[::1]:8787") and ok("::1") and ok("LOCALHOST")
        assert not ok("attacker.example:8787") and not ok("127.0.0.1.attacker.example")
        assert not ok("") and not ok("0.0.0.0:8787") and not ok("10.0.0.5:8787")


class TestAFileOfTheTarget:
    """`open_regular`: what a scanned tree holds under a name is not always a file."""

    @pytest.mark.parametrize("kind", ["pipe", "device", "folder", "gone"])
    def test_one_that_never_ends_is_not_opened(self, tmp_path, kind):
        path = tmp_path / "main.tf"
        if kind == "pipe":
            os.mkfifo(str(path))
        elif kind == "device":
            # Not /dev/zero: with the check gone, reading it took all of the machine's memory.
            path.symlink_to("/dev/null")
        elif kind == "folder":
            path.mkdir()

        def waited(*_a):
            raise AssertionError("it waited for a writer")
        before = signal.signal(signal.SIGALRM, waited)
        signal.alarm(10)
        try:
            with pytest.raises(OSError):
                squawk.core.open_regular(str(path))
            assert squawk.core.tree_config_found("trivy", str(tmp_path), "config") == []
            assert squawk.probes._read_text(str(path)) == ""
            assert second_look.state_of(str(tmp_path), ["main.tf"])
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, before)

    def test_a_file_and_a_link_to_one_are_read(self, tmp_path):
        (tmp_path / "a").write_bytes(b"x\r\n")
        (tmp_path / "b").symlink_to("a")
        for name in "ab":
            with squawk.core.open_regular(str(tmp_path / name)) as fh:
                assert fh.read() == b"x\r\n"
            assert squawk.probes._read_text(str(tmp_path / name)) == "x\n"


class TestProfiles:
    """A run can be given a profile — timing, budgets and
    options per service or per target — that the run prints back and the
    manifest carries, so a thin scan can never read as a thorough one and a
    changed setting can never be invisible (I12). A value that is parsed is
    a value that reaches the command; a profile never holds a credential
    (PRODUCT rule 1) or a destructive option (I3); and a profile that cannot
    be applied is refused before any stage runs, by name."""

    SAMPLE = (
        '# a profile\n'
        '[defaults]\n'
        'stage_timeout = 2_400   # trailing comment\n'
        '\n'
        '[services.activeprobe]\n'
        'zap_active_spider_minutes = 30\n'
        'zap_startup_wait = 20\n'
        '\n'
        '[targets."http://127.0.0.1:3000"]\n'
        'zap_active_spider_minutes = 45\n'
        '\n'
        '[scanners.semgrep]\n'
        'extra_args = ["--config", "p/owasp-top-ten",\n'
        '              "--metrics=off"]   # spans lines\n'
        'flag = true\n'
        "name = 'lit#eral'\n"
        'quoted = "a \\"b\\" c"\n'
    )
    # SAMPLE exercises the reader; VALID is the part of it that is a profile
    VALID = SAMPLE.split("flag = true")[0]

    # -- the TOML subset ---------------------------------------------------- #

    def test_the_subset_reads_what_a_profile_needs(self):
        data = squawk.parse_toml(self.SAMPLE)
        assert data["defaults"] == {"stage_timeout": 2400}
        assert data["services"]["activeprobe"] == {"zap_active_spider_minutes": 30,
                                                   "zap_startup_wait": 20}
        assert data["targets"]["http://127.0.0.1:3000"] == {"zap_active_spider_minutes": 45}
        sem = data["scanners"]["semgrep"]
        assert sem["extra_args"] == ["--config", "p/owasp-top-ten", "--metrics=off"]
        assert sem["flag"] is True and sem["name"] == "lit#eral" and sem["quoted"] == 'a "b" c'

    def test_the_subset_agrees_with_tomllib(self):
        """Where the standard library has a TOML reader, the subset and the
        standard must read the same document the same way."""
        tomllib = pytest.importorskip("tomllib")
        assert squawk.parse_toml(self.SAMPLE) == tomllib.loads(self.SAMPLE)

    @pytest.mark.parametrize("text, words", [
        ("a.b = 1", "dotted keys"),
        ("[t]\nx = 1\nx = 2", "set twice"),
        ("[t]\n[t]", "defined twice"),
        ("[t]\nx = 1\n\n[t]", "already open at line 1"),
        ("x = {a = 1}", "inline tables"),
        ("x = 1.5", "whole numbers"),
        ("x = [1, [2]]", "nested arrays"),
        ('x = "unterminated', "unterminated string"),
        ("[[t]]", "arrays of tables"),
        ("x = [1,\n2", "unterminated array"),
        ("x = 1 y", "text after the value"),
        ("just words", "expected key = value"),
    ])
    def test_what_is_outside_the_subset_is_refused_with_a_line_number(self, text, words):
        with pytest.raises(squawk.ProfileError) as err:
            squawk.parse_toml(text)
        assert "line " in str(err.value) and words in str(err.value), str(err.value)

    # -- where it comes from ------------------------------------------------ #

    def test_the_lookup_order_and_a_named_file_that_is_missing(self, tmp_path, monkeypatch):
        ev = tmp_path / "ev"
        ev.mkdir()
        monkeypatch.delenv("SQUAWK_PROFILE", raising=False)
        assert squawk.load_profile(str(ev)).source == "built-in"
        (ev / "squawk.toml").write_text("[defaults]\nstage_timeout = 10\n")
        assert squawk.load_profile(str(ev)).source == "evidence root"
        by_env = tmp_path / "env.toml"
        by_env.write_text("[defaults]\nstage_timeout = 20\n")
        monkeypatch.setenv("SQUAWK_PROFILE", str(by_env))
        prof = squawk.load_profile(str(ev))
        assert prof.source == "SQUAWK_PROFILE" and prof.data["defaults"]["stage_timeout"] == 20
        explicit = tmp_path / "x.toml"
        explicit.write_text("[defaults]\nstage_timeout = 30\n")
        prof = squawk.load_profile(str(ev), str(explicit))
        assert prof.source == "--profile" and prof.data["defaults"]["stage_timeout"] == 30
        # a file that was asked for and is not there is refused, never
        # quietly replaced by the built-ins
        with pytest.raises(squawk.ProfileError) as err:
            squawk.load_profile(str(ev), str(tmp_path / "missing.toml"))
        assert "cannot read" in str(err.value) and "--profile" in str(err.value)
        monkeypatch.setenv("SQUAWK_PROFILE", str(tmp_path / "gone.toml"))
        with pytest.raises(squawk.ProfileError) as err:
            squawk.load_profile(str(ev))
        assert "SQUAWK_PROFILE" in str(err.value)

    # -- what is refused, by name ------------------------------------------- #

    @pytest.mark.parametrize("data, words", [
        ({"budgets": {}}, "[budgets] is not a section"),
        ({"defaults": {"spider": 5}}, "spider is not a setting"),
        ({"defaults": {"extra_args": ["-v"]}}, "belongs under [scanners.<tool>]"),
        ({"services": {"liveprobe": 5}}, "one table per service"),
        ({"defaults": {"stage_timeout": 0}}, "at least 1"),
        ({"defaults": {"stage_timeout": True}}, "whole number"),
        ({"defaults": {"stage_timeout": "900"}}, "whole number of seconds"),
        ({"services": {"activeprobe": {"zap_active_spider_minutes": -3}}},
         "whole number of minutes"),
        ({"scanners": {"semgrep": {"extra_args": "--verbose"}}}, "list of strings"),
        ({"scanners": {"semgrep": {"extra_args": ["--delete"]}}}, "'--delete', a destructive"),
    ])
    def test_what_is_not_a_setting_is_refused_by_name(self, data, words):
        with pytest.raises(squawk.ProfileError) as err:
            squawk.Profile("squawk.toml", "--profile", data).validate()
        assert words in str(err.value), str(err.value)

    def test_a_section_for_a_service_or_scanner_that_does_not_exist_is_refused(self, tmp_path):
        ev = tmp_path / "ev"
        ev.mkdir()
        (ev / "squawk.toml").write_text("[services.nosuch]\nstage_timeout = 5\n")
        with pytest.raises(squawk.ProfileError) as err:
            squawk.profile_for(str(ev))
        assert "[services.nosuch] names no service" in str(err.value)
        (ev / "squawk.toml").write_text("[scanners.nosuch]\nextra_args = []\n")
        with pytest.raises(squawk.ProfileError) as err:
            squawk.profile_for(str(ev))
        assert "[scanners.nosuch] names no scanner" in str(err.value)

    # Built from parts, never written out: this repository's own hygiene gate
    # scans every tracked file for exactly these shapes, and a fixture that is
    # a real credential shape trips it — correctly. Verified: it did.
    SHAPES: typing.ClassVar[dict] = {
        "aws": "AKIA" + "IOSFODNN7EXAMPLE",
        "github": "ghp_" + "a" * 30,
        "pem": "%sBEGIN RSA PRIVATE KEY%s" % ("-" * 5, "-" * 5),
        "openai": "sk-" + "b" * 24}

    @pytest.mark.parametrize("key, shape", [
        ("stage_timeout", "aws"),
        ("extra_args", "github"),
        ("extra_args", "pem"),
        ("extra_args", "openai"),
        ("api_token", ""),
        ("password", ""),
    ])
    def test_a_credential_is_refused_by_key_and_never_printed(self, key, shape):
        secret = self.SHAPES.get(shape, "")
        value = ([secret] if key == "extra_args" else secret) if secret else 5
        data = {"scanners": {"semgrep": {key: value}}}
        with pytest.raises(squawk.ProfileError) as err:
            squawk.Profile("squawk.toml", "--profile", data).validate()
        msg = str(err.value)
        assert key in msg and "credential" in msg and "rule 1" in msg, msg
        for token in [*self.SHAPES.values(), "AKIA", "ghp_", "PRIVATE", "sk-"]:
            assert token not in msg, "the value leaked into the message"

    # -- precedence, and the value reaching the command --------------------- #

    def test_the_most_specific_section_wins(self):
        prof = squawk.Profile("p", "--profile", squawk.parse_toml(self.VALID))
        prof.validate()
        s = prof.setting("activeprobe", "http://127.0.0.1:3000", "zap",
                         "zap_active_spider_minutes", 10)
        assert (s.value, s.section, s.builtin, s.changed) == (
            45, '[targets."http://127.0.0.1:3000"]', 10, True)
        s = prof.setting("activeprobe", "http://other", "zap", "zap_active_spider_minutes", 10)
        assert (s.value, s.section) == (30, "[services.activeprobe]")
        s = prof.setting("liveprobe", "http://other", "zap", "zap_active_spider_minutes", 10)
        assert (s.value, s.section, s.changed) == (10, "built-in", False)
        s = prof.setting("liveprobe", "http://other", "zap", "stage_timeout", 2400)
        assert (s.value, s.section) == (2400, "[defaults]")
        assert prof.extra_args("semgrep") == ["--config", "p/owasp-top-ten", "--metrics=off"]
        assert prof.extra_args("bandit") == []

    def test_the_value_reaches_the_zap_command(self, tmp_path, monkeypatch):
        """A profile that is parsed and not applied is the defect this
        repository keeps finding, so the knob is asserted in argv."""
        monkeypatch.setattr(squawk.stages, "tool_path", lambda name: None)  # the image path
        prof = squawk.Profile("p", "--profile", squawk.parse_toml(self.VALID))
        prof.validate()
        ctx = squawk.RunContext("http://127.0.0.1:3000", "url", str(tmp_path / "r"), "",
                                service="activeprobe", profile=prof)
        ctx.raw_path = str(tmp_path / "r" / "raw" / "zap-active.json")
        cmd, _t = squawk.stage_zap_active(ctx)
        assert cmd[cmd.index("-m") + 1] == "45", cmd
        assert cmd[cmd.index("-T") + 1] == "20", cmd
        ctx = squawk.RunContext("http://127.0.0.1:3000", "url", str(tmp_path / "r"), "",
                                service="liveprobe", profile=prof)
        ctx.raw_path = str(tmp_path / "r" / "raw" / "zap-baseline.json")
        cmd, _t = squawk.stage_zap_baseline(ctx)
        assert cmd[cmd.index("-m") + 1] == "5", "the baseline knob was not set; built-in"
        ctx.profile = None
        cmd, _t = squawk.stage_zap_baseline(ctx)
        assert cmd[cmd.index("-m") + 1] == squawk.ZAP_SPIDER_MINS

    @staticmethod
    def _repo(tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / "Dockerfile").write_text("FROM ubuntu:latest\n")
        return str(repo)

    def test_the_engine_applies_the_budget_and_records_what_ran(self, tmp_path, monkeypatch):
        ev = tmp_path / "ev"
        ev.mkdir()
        (ev / "squawk.toml").write_text(
            '[services.compliance]\nstage_timeout = 123\n'
            '[scanners.trivy]\nextra_args = ["--skip-dirs", ".git"]\n')
        seen = []

        def fake_run(cmd, cwd, timeout, **_k):
            seen.append((list(cmd), timeout))
            return 0, "{}", ""
        _patch_all(monkeypatch, "tool_path", lambda name: "/usr/bin/" + name)
        _patch_all(monkeypatch, "run_cmd", fake_run)
        repo = self._repo(tmp_path)
        out = squawk.execute_service(squawk.SERVICES["compliance"], repo, str(ev), repo)
        # checkov, trivy and hadolint (the repo holds a Dockerfile)
        assert [t for _c, t in seen] == [123, 123, 123], seen
        trivy_cmd = next(c for c, _t in seen if c[0] == "trivy")
        assert trivy_cmd[-2:] == ["--skip-dirs", ".git"], "appended, at the end"
        assert next(c for c, _t in seen if c[0] == "checkov")[-1] != ".git"
        man = next(m for m in squawk.list_runs(str(ev)) if m["run_id"] == out["run_id"])
        prof = man["profile"]
        assert prof["path"] == str(ev / "squawk.toml") and prof["source"] == "evidence root"
        assert [(c["stage"], c["value"], c["builtin"], c["section"]) for c in prof["changed"]] == [
            ("checkov", 123, 900, "[services.compliance]"),
            ("trivy-config", 123, 900, "[services.compliance]"),
            ("hadolint", 123, 120, "[services.compliance]")]
        assert prof["extra_args"] == {"trivy": ["--skip-dirs", ".git"]}
        rows = {r["tool"]: r for r in man["ledger"]}
        assert rows["trivy"]["ran"]["command"] == trivy_cmd
        assert rows["trivy"]["ran"]["timeout_from"] == "[services.compliance]"
        assert rows["checkov"]["ran"]["timeout_builtin"] == 900
        assert rows["correlation"]["ran"] is None
        # the manifest is hashed like any other file: verify still holds
        assert squawk.verify_root(str(ev))["exit"] == 0

    def test_a_stage_that_could_not_run_records_no_budget(self, tmp_path, monkeypatch):
        """The CLI prints what a run would use; the manifest records what it
        did. A stage that never ran had no budget applied, and claiming one
        would be the substitution this tool refuses everywhere else."""
        ev = tmp_path / "ev"
        ev.mkdir()
        (ev / "squawk.toml").write_text("[services.compliance]\nstage_timeout = 55\n")
        _patch_all(monkeypatch, "tool_path",
                   lambda name: "/bin/checkov" if name == "checkov" else None)
        _patch_all(monkeypatch, "run_cmd", lambda cmd, cwd, timeout, **_k: (0, "{}", ""))
        repo = self._repo(tmp_path)
        out = squawk.execute_service(squawk.SERVICES["compliance"], repo, str(ev), repo)
        man = next(m for m in squawk.list_runs(str(ev)) if m["run_id"] == out["run_id"])
        rows = {r["tool"]: r for r in man["ledger"]}
        assert rows["checkov"]["ran"]["timeout"] == 55
        assert rows["trivy"]["status"] == "gap" and rows["trivy"]["ran"] is None
        assert [c["stage"] for c in man["profile"]["changed"]] == ["checkov"]
        html = squawk.coverage_panel(man)
        assert "55s <span class='muted'>[services.compliance]</span>" in html
        assert "<td class='mono' style='font-size:.8rem' title=''><span class='muted'>" in html

    def test_a_profile_that_changes_nothing_says_so(self, tmp_path, monkeypatch):
        ev = tmp_path / "ev"
        ev.mkdir()
        (ev / "squawk.toml").write_text("# nothing set\n[defaults]\n")
        _patch_all(monkeypatch, "tool_path", lambda name: None)
        repo = self._repo(tmp_path)
        out = squawk.execute_service(squawk.SERVICES["compliance"], repo, str(ev), repo)
        man = next(m for m in squawk.list_runs(str(ev)) if m["run_id"] == out["run_id"])
        assert man["profile"]["path"].endswith("squawk.toml")
        assert man["profile"]["changed"] == [] and man["profile"]["extra_args"] == {}
        lines = squawk.profile_lines(man["profile"])
        assert lines == ["Profile : %s (evidence root) — no value differs from the built-in"
                         % man["profile"]["path"]]
        assert squawk.profile_lines({"path": ""}) == ["Profile : none — built-in values"]

    # -- the CLI ------------------------------------------------------------ #

    def test_run_prints_the_block_and_a_refused_profile_leaves_no_run(
            self, tmp_path, monkeypatch, capsys):
        ev = tmp_path / "ev"
        ev.mkdir()
        (ev / "squawk.toml").write_text("[services.compliance]\nstage_timeout = 77\n")
        _patch_all(monkeypatch, "tool_path", lambda name: None)
        repo = self._repo(tmp_path)
        rc = squawk.main(["run", "compliance", "--repo", repo, "--evidence", str(ev)])
        out = capsys.readouterr().out
        assert rc == 0
        assert "Profile : %s (evidence root) — 3 value(s) differ" % (ev / "squawk.toml") in out
        assert "checkov       stage_timeout              = 77     built-in 900" in out, out
        (ev / "squawk.toml").write_text('[scanners.checkov]\nextra_args = ["--force"]\n')
        before = [n for n in os.listdir(str(ev)) if n[:2] == "20"]
        # the log is attached once per process, so read the records, not the file
        import logging
        records = []

        class Keep(logging.Handler):
            def emit(self, record):
                records.append(record.getMessage())
        keep = Keep()
        squawk.LOG.addHandler(keep)
        try:
            rc = squawk.main(["run", "compliance", "--repo", repo, "--evidence", str(ev)])
        finally:
            squawk.LOG.removeHandler(keep)
        out = capsys.readouterr().out
        assert rc == 2 and "Profile refused" in out and "'--force'" in out, out
        assert [n for n in os.listdir(str(ev)) if n[:2] == "20"] == before, "no run for a refusal"
        assert any("REFUSED run: profile" in r and "--force" in r for r in records), records

    def test_config_show_names_where_each_value_came_from_without_running(
            self, tmp_path, monkeypatch, capsys):
        ev = tmp_path / "ev"
        ev.mkdir()
        (ev / "squawk.toml").write_text(
            '[defaults]\nstage_timeout = 900\n'
            '[targets."http://127.0.0.1:3000"]\nzap_active_spider_minutes = 30\n')
        monkeypatch.setattr(squawk.stages, "tool_path", lambda name: None)
        rc = squawk.main(["config", "show", "activeprobe", "http://127.0.0.1:3000",
                          "--evidence", str(ev)])
        out = capsys.readouterr().out
        assert rc == 0, out
        row = 'zap_active_spider_minutes  30       10        [targets."http://127.0.0.1:3000"]'
        assert row in out, out
        assert "stage_timeout              900      5400      [defaults]" in out
        assert "zap_startup_wait           20       20        built-in" in out
        assert ("note: zap-active: zap_active_spider_minutes is 30 min but "
                "stage_timeout is 900 s") in out
        assert "Nothing was run" in out
        assert [n for n in os.listdir(str(ev)) if n[:2] == "20"] == []
        assert squawk.main(["config", "show", "--evidence", str(ev)]) == 2
        assert "usage: squawk config show SERVICE" in capsys.readouterr().out
        # an internal stage says no budget applies, rather than showing none
        rc = squawk.main(["config", "show", "recon", "http://127.0.0.1:3000",
                          "--evidence", str(ev)])
        assert rc == 0
        assert "recon         runs in-process" in capsys.readouterr().out

    def test_a_setting_that_bounds_a_cloud_read_is_shown(self, tmp_path, capsys):
        """A profile gave the cloud reads two seconds, every one of them stopped
        early, and the run said "no value differs from the built-in"."""
        ev = tmp_path / "ev"
        ev.mkdir()
        (tmp_path / "squawk.toml").write_text(
            "[scanners.awscli]\ncloud_inventory_budget = 2\n", encoding="utf-8")
        args = ["config", "show", "cloudinventory", "--evidence", str(ev),
                "--profile", str(tmp_path / "squawk.toml")]
        assert squawk.main(args) == 0
        out = capsys.readouterr().out
        assert "no value differs" not in out
        rows = [ln.split() for ln in out.splitlines() if " cloud_inventory_budget " in ln]
        assert len(rows) >= 9 and all(
            r[2:] == ["2", "600", "[scanners.awscli]"] for r in rows), rows
        assert "cloud-iam     runs in-process" not in out, "a budget does apply"

    def test_each_cloud_stage_lists_every_setting_its_code_reads(self):
        """STAGE_KNOBS is written by hand, and six stages had read a budget that
        it did not have. The code is what it is checked against."""
        import ast
        import inspect
        checked = 0
        for key, spec in squawk.stages.STAGES.items():
            if spec.internal is None or not key.startswith("cloud-"):
                continue
            read = {node.args[1].value for node in ast.walk(ast.parse(
                        inspect.getsource(spec.internal)))
                    if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "_budget"}
            assert set(squawk.stages.STAGE_KNOBS[key]) == read, key
            checked += bool(read)
        assert checked >= 10
        assert inspect.getsource(squawk.probes).count("_budget(ctx, ") > checked

    # -- the run page, and the server ---------------------------------------- #

    def test_the_run_page_shows_the_budget_and_the_profile(self):
        man = {"ledger": [
            {"tool": "trivy", "mode": "config", "status": "ok", "detail": "1 finding(s)",
             "evidence": "raw/trivy-config.json", "coverage": None,
             "ran": {"command": ["trivy", "config", "-f", "json", "-q", "/r",
                                 "--skip-dirs", ".git"],
                     "timeout": 123, "timeout_from": "[services.compliance]",
                     "timeout_builtin": 900, "extra_args": ["--skip-dirs", ".git"]}},
            {"tool": "correlation", "mode": "join", "status": "ok", "detail": "0",
             "evidence": None, "coverage": None, "ran": None}],
            "profile": {"path": "/ev/squawk.toml", "source": "evidence root",
                        "changed": [{"stage": "trivy-config", "tool": "trivy",
                                     "key": "stage_timeout", "value": 123, "builtin": 900,
                                     "section": "[services.compliance]"}],
                        "extra_args": {"trivy": ["--skip-dirs", ".git"]},
                        "notes": ["trivy-config: a note"]}}
        html = squawk.coverage_panel(man)
        assert "<th>Budget</th>" in html
        assert "2m 03s <span class='muted'>[services.compliance]</span>" in html
        assert "title='trivy config -f json -q /r --skip-dirs .git'" in html, "the argv, on hover"
        assert "<b>Profile:</b> <span class='mono'>/ev/squawk.toml</span>" in html
        assert "trivy-config stage_timeout = 123" in html and "(built-in 900)" in html
        assert "trivy extra_args + <span class='mono'>--skip-dirs .git</span>" in html
        assert "<b>Note:</b> trivy-config: a note" in html
        # no profile, and a run from before profiles existed, each say so
        man["profile"] = {"path": "", "source": "built-in", "changed": [], "extra_args": {},
                          "notes": []}
        assert "Profile:</b> none &mdash; built-in budgets" in squawk.coverage_panel(man)
        del man["profile"]
        assert "predates profiles" in squawk.coverage_panel(man)

    def test_the_server_refuses_a_bad_profile_before_starting_a_job(self, tmp_path):
        import argparse
        import socket
        import threading
        import urllib.parse
        import urllib.request
        ev = tmp_path / "ev"
        ev.mkdir()
        (ev / "squawk.toml").write_text('[scanners.semgrep]\nextra_args = ["rm"]\n')
        repo = self._repo(tmp_path)
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        args = argparse.Namespace(evidence=str(ev), repo=repo, port=port,
                                  host="127.0.0.1", gh_repo=None, open=False)
        threading.Thread(target=lambda: squawk.serve_web(args), daemon=True).start()
        time.sleep(1.5)
        jobs_before = len(squawk.JOBS)
        data = urllib.parse.urlencode({"service": "compliance", "target": repo}).encode()
        req = urllib.request.Request("http://127.0.0.1:%d/run" % port, data=data,
                                     headers={"Origin": "http://127.0.0.1:%d" % port})
        try:
            urllib.request.urlopen(req, timeout=8)
            code, body = 200, ""
        except urllib.error.HTTPError as e:
            code, body = e.code, e.read().decode()
        assert code == 400, code
        assert "Profile refused" in body and "destructive" in body, body[-400:]
        assert len(squawk.JOBS) == jobs_before, "no job may start under a refused profile"
        assert [n for n in os.listdir(str(ev)) if n[:2] == "20"] == []

    def test_a_refused_profile_says_the_whole_file_is_refused(self, tmp_path, capsys):
        """A `[scanners.zap]` fault stopped a host audit that
        never runs zap, and the refusal read as a non-sequitur. A profile is
        one document — if part of it cannot be applied, none of it is, for
        every service — and the refusal now says so wherever it appears."""
        ev = tmp_path / "ev"
        ev.mkdir()
        (ev / "squawk.toml").write_text('[scanners.zap]\nextra_args = ["--delete"]\n')
        rc = squawk.main(["run", "selfaudit", "--evidence", str(ev)])
        out = capsys.readouterr().out
        assert rc == 2, out
        assert "[scanners.zap] extra_args carries '--delete'" in out
        assert "The whole file is refused, for every service" in out, out
        assert [n for n in os.listdir(str(ev)) if n[:2] == "20"] == []
        # and on `config show`, which is the command an operator reaches for next
        assert squawk.main(["config", "show", "selfaudit", "--evidence", str(ev)]) == 2
        assert squawk.PROFILE_REFUSED_NOTE in capsys.readouterr().out

    def test_two_verifies_in_one_second_do_not_read_as_one(self, tmp_path, monkeypatch, capsys):
        """Verify stamps are second-resolution. Two verifies in the same
        second printed `Previous : <t>` under `Checked : <t>`, which reads as
        an anchor compared against itself. The
        second verify had really used the first as its anchor and caught an
        edit, but the line could not say so."""
        ev = tmp_path / "ev"
        ev.mkdir()
        _patch_all(monkeypatch, "tool_path", lambda name: None)
        repo = self._repo(tmp_path)
        squawk.execute_service(squawk.SERVICES["compliance"], repo, str(ev), repo)
        assert squawk.main(["verify", "--evidence", str(ev)]) == 0
        capsys.readouterr()
        report = squawk.load_verify(str(ev))
        # the next verify lands in the same second as the one just recorded
        monkeypatch.setattr(squawk.evidence.time, "strftime",
                            lambda *_a, **_k: report["at"])
        squawk.main(["verify", "--evidence", str(ev)])
        out = capsys.readouterr().out
        assert "Checked  : %s" % report["at"] in out
        assert "Previous : %s (the verify before this one, within the same second)" \
               % report["at"] in out, out


class TestASyncFolderIsNamedBeforeTheRun:
    """Inside a synced folder gitleaks can run past a fifteen-minute budget
    and semgrep past twenty, while bandit and `trivy config` finish in
    seconds — those two filter to `.py` and to
    IaC files before reading, so they open a fraction of the tree. The split is
    the signature: the cost is opening files, not reading them, because an
    online-only file is fetched over the network when it is opened.

    Measured for comparison: gitleaks reads ~20 MB/s of scannable text on local
    disk and skips binaries itself — a 1.4 GB tree came back as 15.9 MB scanned
    in 0.8s. For 900s to elapse it would need roughly 18 GB of scannable text,
    which that repository is nowhere near.

    One line before the run beats an hour of working out why a small repository
    scans like an enormous one."""

    SYNCED = "/Users/x/OneDrive - Example/Projects/example-app"

    def test_it_names_the_folder_that_owns_the_path(self):
        assert squawk.sync_root(self.SYNCED) == "OneDrive - Example"

    def test_every_client_shape_is_recognised(self):
        for path, want in (
                ("/Users/x/Dropbox/code/app", "Dropbox"),
                ("/Users/x/Google Drive/thing", "Google Drive"),
                ("/Users/x/Library/Mobile Documents/com~apple~CloudDocs/r",
                 "Mobile Documents"),
                ("/Users/x/Nextcloud/repo", "Nextcloud"),
                ("/Users/x/OneDrive/repo", "OneDrive")):
            assert squawk.sync_root(path) == want, path

    def test_an_ordinary_checkout_says_nothing(self):
        """The false-alarm guard. A note on every run is a note nobody reads."""
        for path in ("/Users/x/Documents/GitHub/notes", "/srv/src/app", "", "/"):
            assert squawk.sync_root(path) == "", path

    def test_a_file_that_merely_mentions_a_client_is_not_a_sync_root(self):
        """Matched on a path SEGMENT. `dropbox_client.py` is a source file
        about a sync client, not a file inside one."""
        assert squawk.sync_root("/Users/x/src/dropbox_client.py") == ""
        # This one matched at first, on a `root + "-"` prefix meant for
        # `OneDrive-Personal`. The note is advisory, so a false positive costs
        # more than a miss: one that cries wolf trains the reader to skip the
        # line, and then it is worth nothing on the run where it was right.
        assert squawk.sync_root("/Users/x/src/onedrive-notes.md") == ""
        assert squawk.sync_root("/Users/x/notes/dropbox-migration/plan.md") == ""

    def test_it_reaches_the_header_a_person_reads(self, tmp_path, capsys,
                                                  monkeypatch):
        """The helper being right is not the point; the line before the run is."""
        target = tmp_path / "OneDrive - Example" / "repo"
        target.mkdir(parents=True)
        _patch_all(monkeypatch, "tool_path", lambda name: None)
        squawk.cli.main(["--run", "contraband", "--repo", str(target),
                         "--evidence", str(tmp_path / "ev")])
        out = capsys.readouterr().out
        assert "OneDrive - Example" in out, out[:500]
        assert "cloud-sync folder" in out
        assert "A local clone scans normally" in out

    def test_an_ordinary_target_gets_no_note(self, tmp_path, capsys, monkeypatch):
        target = tmp_path / "plainrepo"
        target.mkdir()
        _patch_all(monkeypatch, "tool_path", lambda name: None)
        squawk.cli.main(["--run", "contraband", "--repo", str(target),
                         "--evidence", str(tmp_path / "ev")])
        assert "cloud-sync folder" not in capsys.readouterr().out

    def test_the_note_changes_nothing_about_the_run(self, tmp_path, monkeypatch):
        """It is printed, never acted on. A path that slows a scan must not
        also silently cap it, refuse it, or alter a budget — that would be the
        silent cap this tool exists to refuse, arriving as a helpful feature."""
        class _Ctx:
            scope, profile, service, raw_path, artifacts = "repo", None, "x", "", {}
            def __init__(self, t):
                self.target = self.repo = t
        plain = str(tmp_path / "plain")
        synced = str(tmp_path / "OneDrive - Example" / "plain")
        for stage in ("gitleaks", "semgrep", "bandit"):
            a, ta = squawk.STAGES[stage].build(_Ctx(plain))
            b, tb = squawk.STAGES[stage].build(_Ctx(synced))
            assert ta == tb, "%s budget changed under a sync root" % stage
            assert [x.replace(synced, plain) for x in b] == a, stage


class TestNoPageRendersARunTargetRaw:
    """The Findings heading read `Run of 111111111111` while the run picker two
    lines under it read `********1111` — one account id, unmasked in one place
    and masked in another on the same page, which is how it leaves the machine
    in a screenshot.

    `mask_account`'s own docstring names "the Findings heading" as a place it
    covers, and `_short_target`'s says "every list, heading and picker goes
    through here". Both were false: six renders took `man["target"]` straight to
    the page. Two were headings, two were the full value printed as a line of
    mono text under an already-masked heading, and two were tooltips.

    This is the structural half. A test that named the six would pass the moment
    somebody wrote a seventh, and the docstrings prove that prose does not hold
    this. It reads the source instead, so the guard covers a render nobody has
    written yet."""

    SAFE = ("mask_account", "_short_target")

    def _raw_renders(self):
        import re
        out = []
        lines = [("%s:%d" % (name, n), line) for name, src in web_sources().items()
                 for n, line in enumerate(src.splitlines(), 1)]
        for num, line in lines:
            for hit in re.finditer(r'E\(\s*(\w+)\.get\("target"', line):
                window = line[max(0, hit.start() - 40):hit.start() + 60]
                if any(safe in window for safe in self.SAFE):
                    continue
                out.append((num, line.strip()))
        return out

    def test_every_render_of_a_target_goes_through_a_masker(self):
        raw = self._raw_renders()
        assert not raw, (
            "an account id reaches the page unmasked at:\n" +
            "\n".join("  %s: %s" % (n, t[:100]) for n, t in raw))

    def test_the_guard_can_see_an_unmasked_render(self):
        """The guard on the guard. A scanner that matches nothing passes
        whatever the code does, which is how the docstrings came to be wrong."""
        import re
        line = '        % (E(man.get("target", "")), E(x))'
        hits = list(re.finditer(r'E\(\s*(\w+)\.get\("target"', line))
        assert hits, "the pattern does not match a raw render at all"
        window = line[max(0, hits[0].start() - 40):hits[0].start() + 60]
        assert not any(safe in window for safe in self.SAFE)

    def test_the_masker_leaves_every_other_target_shape_alone(self):
        """Masking every heading is only safe because the masker is narrow: a
        repository path, an image reference and a URL are targets too, and
        shortening those would cost the reader the thing they identify a run
        by."""
        for target in ("/Users/x/Projects/example-app", "alpine:3.19",
                       "http://127.0.0.1:3000", "example-app-develop"):
            assert squawk.mask_account(target) == target, target

    def test_an_arn_is_masked_in_place(self):
        """A cloud target is not always a bare id — the identity line carries
        an ARN with the account in the middle."""
        got = squawk.mask_account("arn:aws:iam::111111111111:role/r")
        assert got == "arn:aws:iam::********1111:role/r", got
class TestTwoDenominatorsThatWereWrong:
    """Both from one compliance run.

    trivy produced IaC findings across many scan targets, and the run said
    "public-unencrypted-store (cannot evaluate: no iac scanner ran)". And
    gitleaks on the same repository said "0 finding(s) — tool publishes no
    coverage", which the page printed as "No squawk. Nothing critical."
    """

    # ---- I16: what a stage READ is not always its scanner's kind ----------

    def test_trivy_config_is_an_iac_scan(self):
        assert squawk.core.result_kind("trivy", "config") == "iac"

    def test_trivy_fs_and_image_are_still_dependency_scans(self):
        for mode in ("fs", "image"):
            assert squawk.core.result_kind("trivy", mode) == "sca", mode

    def test_an_unregistered_tool_has_no_kind(self):
        assert squawk.core.result_kind("not-a-scanner", "x") == ""

    def test_the_correlation_counts_the_stage_that_ran(self):
        """The defect, end to end: an IaC correlation over a run where the only
        IaC reading came from trivy."""
        results = [squawk.StageResult("trivy", "config", "ok", "", None, [],
                                      0, None, None)]
        out = squawk.correlate([], results)
        unknown = [c for c in out
                   if c["state"] == "unknown" and "no iac" in c["why"]]
        assert not unknown, \
            "an IaC scan ran and the correlation says none did: %s" % unknown

    def test_a_dependency_scan_does_not_stand_in_for_an_iac_one(self):
        """The fix must not make trivy count for everything."""
        results = [squawk.StageResult("trivy", "fs", "ok", "", None, [],
                                      0, None, None),
                   squawk.StageResult("checkov", "directory", "error", "", None,
                                      [], 0, None, None)]
        out = squawk.correlate([], results)
        assert any(c["state"] == "unknown" and "the iac side was never read" in c["why"]
                   for c in out), "a dependency scan was counted as IaC"

    # ---- gitleaks scans what is there, not what the scope claimed --------

    @staticmethod
    def _gitleaks_argv(target, scope="repo"):
        class _Ctx:
            def __init__(self, t, sc):
                self.target, self.scope, self.repo = t, sc, t
                self.profile, self.service, self.raw_path = None, "preflight", ""
                self.artifacts = {}
        argv, _timeout = squawk.STAGES["gitleaks"].build(_Ctx(target, scope))
        return argv

    def test_a_directory_that_is_not_a_repository_gets_no_git(self, tmp_path):
        """A `Projects/example-app` — a directory that HOLDS
        repositories rather than being one. `--no-git` was decided by scope
        alone, so gitleaks was told to walk a history that does not exist and
        reported "0 commits scanned · scanned ~0 bytes". Reproduced against
        gitleaks 8.30.1: a synthetic `ghp_`-shaped token in that tree is missed
        entirely without this flag and found with it. The gap machinery caught
        the empty denominator, so it was never a SILENT false clean — it was a
        permanent one, and every run of that target lost the secrets scanner."""
        target = tmp_path / "Projects" / "example-app"
        (target / "src").mkdir(parents=True)
        assert "--no-git" in self._gitleaks_argv(str(target))

    def test_a_real_repository_still_gets_its_history_read(self, tmp_path):
        """The guard. Git history is where a secret that was committed and then
        deleted still lives, and it is most of what this scanner is for —
        passing --no-git everywhere would trade one blind spot for a worse
        one."""
        target = tmp_path / "realrepo"
        (target / ".git").mkdir(parents=True)
        assert "--no-git" not in self._gitleaks_argv(str(target))

    def test_a_worktree_is_a_repository_even_though_git_is_a_file(self, tmp_path):
        """In a worktree or a submodule `.git` is a FILE holding a gitdir
        pointer. `isdir` would call those not-a-repository and throw away the
        history this scanner exists to read."""
        target = tmp_path / "worktree"
        target.mkdir()
        (target / ".git").write_text("gitdir: /elsewhere/.git/worktrees/w\n")
        assert "--no-git" not in self._gitleaks_argv(str(target))

    def test_a_subdirectory_of_a_repository_keeps_its_history(self, tmp_path):
        """`.git` was looked for at the target alone, so a
        repo-scope target that is a subdirectory of a checkout -- which has
        no `.git` of its own -- was sent into `--no-git`, and a secret removed
        from the tree and left in history was missed under a coverage line
        that read as though the history had been scanned. gitleaks in git
        mode finds the repository from a subdirectory by itself."""
        repo = tmp_path / "checkout"
        (repo / ".git").mkdir(parents=True)
        (repo / "services" / "api").mkdir(parents=True)
        assert "--no-git" not in self._gitleaks_argv(str(repo / "services" / "api"))
        # And a worktree's file-shaped `.git` is found the same way.
        wt = tmp_path / "wt"
        (wt / "src").mkdir(parents=True)
        (wt / ".git").write_text("gitdir: /elsewhere/.git/worktrees/w\n")
        assert "--no-git" not in self._gitleaks_argv(str(wt / "src"))

    def test_a_non_repo_scope_is_unaffected(self, tmp_path):
        """`baggage` and `skillaudit` read a directory and never wanted the
        history; that behaviour predates this and is not what changed."""
        target = tmp_path / "somewhere"
        target.mkdir()
        assert "--no-git" in self._gitleaks_argv(str(target), scope="dir")

    def test_the_decision_is_made_on_disk_not_on_the_scope_word(self, tmp_path):
        """Both directions from one assertion: the same scope, the same target
        path, and the only difference is whether `.git` is there."""
        target = tmp_path / "flips"
        target.mkdir()
        before = "--no-git" in self._gitleaks_argv(str(target))
        (target / ".git").mkdir()
        after = "--no-git" in self._gitleaks_argv(str(target))
        assert (before, after) == (True, False), (before, after)

    # ---- I15: gitleaks says what it read, on stderr -----------------------

    REAL = ("\x1b[90m2:55PM\x1b[0m \x1b[32mINF\x1b[0m "
            "\x1b[1m128 commits scanned.\x1b[0m\n"
            "\x1b[90m2:55PM\x1b[0m \x1b[32mINF\x1b[0m "
            "\x1b[1mscanned ~2048000 bytes (2.05 MB) in 210ms\x1b[0m\n")

    def test_it_reads_the_real_output_escapes_and_all(self):
        """Captured from gitleaks 8.30.1 rather than guessed."""
        cov = squawk.scanners.stage_coverage("gitleaks", "[]", "", self.REAL)
        assert cov.examined == 2048000 and cov.unit == "bytes"
        assert "128 commit(s) of history" in cov.note

    def test_no_git_prints_only_the_bytes_and_that_is_enough(self):
        cov = squawk.scanners.stage_coverage(
            "gitleaks", "[]", "", "INF scanned ~6 bytes (6 bytes) in 9.99ms")
        assert cov.examined == 6 and "commit" not in cov.note

    def test_zero_bytes_is_a_gap_whatever_caused_it(self):
        """The case that matters. "0 commits scanned." with "scanned ~0 bytes"
        read as a clean sweep of a working repository.

        The note no longer offers "a directory that is not a repository
        scanned in repo scope" as a cause, because `stage_gitleaks` decides on
        `.git` rather than on the scope label and that cause can no longer
        happen — see TestGitleaksDecidesOnWhatIsThere."""
        err = "INF 0 commits scanned.\nINF scanned ~0 bytes (0) in 19.6ms"
        status, detail, _c = squawk.engine._apply_coverage(
            "gitleaks", "[]", [], "ok", "0 findings", "", err)
        assert status == "gap"
        assert "examined 0 bytes" in detail
        assert "nothing was read" in detail
        assert "not a repository scanned in repo scope" not in detail, (
            "a cause that can no longer happen sends the reader after a ghost")

    def test_a_real_sweep_is_still_a_real_answer(self):
        status, detail, _c = squawk.engine._apply_coverage(
            "gitleaks", "[]", [], "ok", "0 findings", "", self.REAL)
        assert status == "ok" and "2048000 bytes" in detail

    def test_saying_nothing_is_unknown_not_zero(self):
        """Inventing a denominator is the fabrication this refuses
        everywhere else."""
        for err in ("", "no summary here", "INF no leaks found"):
            assert squawk.scanners.stage_coverage(
                "gitleaks", "[]", "", err).examined is None, err


class TestAScannerThatSaysNothing:
    """grype run with -q on a database past its own age limit exits 1 and writes
    nothing to stdout or stderr. The stage used to read "ok, 0 finding(s) across
    34 packages", the count borrowed from syft, because the error check wanted a
    message on stderr as well (measured 2026-10-22). A scanner that exits
    non-zero and writes nothing has not reported, whether or not it says why."""

    def _cargo(self, tmp_path, grype_result):
        import contextlib
        import io as _io
        patch = pytest.MonkeyPatch()
        try:
            patch.setattr(squawk.core, "tool_path", lambda n: "/usr/bin/%s" % n)
            patch.setattr(squawk.engine, "tool_path", lambda n: "/usr/bin/%s" % n)
            outputs = {
                "trivy": (0, json.dumps({"SchemaVersion": 2, "ArtifactName": "img",
                                         "Results": [{"Target": "img",
                                                      "Vulnerabilities": []}]}), ""),
                "syft": (0, json.dumps({"artifacts": [{"name": "p%d" % i, "version": "1"}
                                                      for i in range(34)],
                                        "source": {"type": "image"}}), ""),
                "grype": grype_result,
            }
            patch.setattr(squawk.engine, "run_cmd",
                          lambda argv, *a, **k: outputs.get(argv[0], (0, "", "")))
            root = str(tmp_path / "ev")
            os.makedirs(root, exist_ok=True)
            buf = _io.StringIO()
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                outcome = squawk.execute_service(squawk.SERVICES["cargo"],
                                                 "img:1", root, str(tmp_path))
        finally:
            patch.undo()
        return {r.tool: r for r in outcome["results"]}

    def test_exit_1_with_nothing_written_is_an_error_not_ok(self, tmp_path):
        row = self._cargo(tmp_path, (1, "", ""))["grype"]
        assert row.status == "error", (row.status, row.detail)
        assert row.detail == "exited 1 and wrote nothing", row.detail
        assert "across" not in row.detail, "no borrowed denominator on a failure"

    def test_the_message_is_used_when_there_is_one(self, tmp_path):
        row = self._cargo(tmp_path, (1, "", "failed to load vulnerability db\nmore"))["grype"]
        assert row.status == "error", row.status
        # The engine points at the rest of stderr after the first line.
        assert row.detail.startswith("failed to load vulnerability db"), row.detail

    def test_a_clean_grype_report_is_still_ok(self, tmp_path):
        """The fix must not turn a genuine zero into an error: a clean report is
        a document, exit 0."""
        row = self._cargo(tmp_path, (0, json.dumps({"matches": [],
                                                    "source": {"type": "sbom"}}), ""))["grype"]
        assert row.status == "ok", (row.status, row.detail)
        assert "across 34 packages" in row.detail, row.detail


class TestNotesFromAFile:
    """`note --from FILE`: a review handed over as many notes, recorded in one
    command and all or none. Recording nineteen notes one editor session at a
    time is how the twentieth gets skipped (2026-10-22)."""

    ONE = ("title: Records readable across tenants\nseverity: critical\n"
           "abilities: read\nreviewer: second reviewer\n\n## how found\nwalked IDs\n\n"
           "## evidence\n200 for tenant b\n")
    TWO = ("title: Anyone can overwrite a record\nseverity: high\n\n## how found\n"
           "read the PUT route\n")

    def _cli(self, *args):
        import subprocess
        return subprocess.run([sys.executable, ENTRY, "note", *args],
                              capture_output=True, text=True, timeout=120)

    def _runs(self, root):
        # Notes written in the same second take the collision suffix, so the
        # second is `...-note-2`: match the scope, not the ending.
        return sorted(d for d in os.listdir(root) if "-note" in d) \
            if os.path.isdir(root) else []

    def test_two_attachments_with_one_name_are_refused_before_anything(self, tmp_path):
        """The CLI says so before the editor opens or a note is read, and
        writes nothing."""
        f = tmp_path / "review.md"
        f.write_text("```\n%s```\n" % self.ONE)
        for d in ("a", "b"):
            (tmp_path / d).mkdir()
            (tmp_path / d / "shot.png").write_bytes(d.encode())
        root = tmp_path / "ev"
        res = self._cli("--from", str(f), "--target", "app", "--evidence", str(root),
                        "--attach", str(tmp_path / "a" / "shot.png"),
                        "--attach", str(tmp_path / "b" / "shot.png"))
        assert res.returncode == 2, res.stdout + res.stderr
        assert "share a name" in res.stderr and "shot.png" in res.stderr, res.stderr
        assert "Nothing was written" in res.stderr, res.stderr
        assert self._runs(root) == []

    def test_fenced_blocks_amid_prose_are_the_notes(self):
        text = ("# A review\n\nSome prose.\n\n```\n%s```\n\nMore prose.\n\n"
                "```python\nprint('a code sample, not a note')\n```\n\n```\n%s```\n"
                % (self.ONE, self.TWO))
        blocks = squawk.split_note_blocks(text)
        assert len(blocks) == 2, blocks
        assert blocks[0].startswith("title: Records readable")

    def test_blocks_separated_by_a_rule(self):
        assert len(squawk.split_note_blocks(self.ONE + "---\n" + self.TWO)) == 2

    def test_a_single_note_is_one_block(self):
        assert squawk.split_note_blocks(self.ONE) == [self.ONE]

    def test_every_note_is_recorded_with_its_fields(self, tmp_path):
        f = tmp_path / "review.md"
        f.write_text("```\n%s```\n\n```\n%s```\n" % (self.ONE, self.TWO))
        root = tmp_path / "ev"
        res = self._cli("--from", str(f), "--target", "app", "--session", "s1",
                        "--evidence", str(root))
        assert res.returncode == 0, res.stderr
        assert "Recording 2 note(s)" in res.stdout, res.stdout
        runs = self._runs(root)
        assert len(runs) == 2, runs
        found = [json.load(open(root / r / "findings.json"))[0] for r in runs]
        first = next(x for x in found if x["title"].startswith("Records readable"))
        assert first["detail"]["sections"] == {"abilities": "read",
                                               "reviewer": "second reviewer"}
        assert all(json.load(open(root / r / "manifest.json"))["session"] == "s1"
                   for r in runs)

    def test_one_incomplete_note_records_none(self, tmp_path):
        f = tmp_path / "review.md"
        broken = "title: No severity here\n\n## how found\nread it\n"
        f.write_text(self.ONE + "---\n" + broken + "---\n" + self.TWO)
        root = tmp_path / "ev"
        res = self._cli("--from", str(f), "--target", "app", "--evidence", str(root))
        assert res.returncode == 2
        assert "1 of 3 note(s)" in res.stderr, res.stderr
        assert "block 2 (No severity here): severity is required" in res.stderr
        assert self._runs(root) == [], "nothing may be written when any block fails"

    def test_a_repeated_title_is_refused(self, tmp_path):
        f = tmp_path / "review.md"
        f.write_text(self.ONE + "---\n" + self.ONE)
        root = tmp_path / "ev"
        res = self._cli("--from", str(f), "--target", "app", "--evidence", str(root))
        assert res.returncode == 2 and "repeats the title of block 1" in res.stderr
        assert self._runs(root) == []

    def test_an_attachment_goes_into_every_note(self, tmp_path):
        f = tmp_path / "review.md"
        f.write_text(self.ONE + "---\n" + self.TWO)
        proof = tmp_path / "review-full.md"
        proof.write_bytes(b"the whole review")
        root = tmp_path / "ev"
        res = self._cli("--from", str(f), "--target", "app", "--evidence", str(root),
                        "--attach", str(proof))
        assert res.returncode == 0, res.stderr
        runs = self._runs(root)
        assert len(runs) == 2, runs
        for r in runs:
            assert (root / r / "attachments" / "review-full.md").read_bytes() \
                == b"the whole review"
            digest = json.load(open(root / r / "digest.json"))
            assert "attachments/review-full.md" in digest["files"]

    def test_a_file_with_no_note_says_so(self, tmp_path):
        f = tmp_path / "empty.md"
        f.write_text("# nothing here\n")
        res = self._cli("--from", str(f), "--target", "app", "--evidence",
                        str(tmp_path / "ev"))
        assert res.returncode == 2
