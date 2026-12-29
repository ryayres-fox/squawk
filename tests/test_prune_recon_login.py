"""What must not be lost quietly: a finding's first date when old runs are
pruned, the rest of a recon when one port does not speak HTTP, and a login
check named wrongly."""

import calendar
import email.message
import http.cookiejar
import json
import os
import socket
import sys
import threading
import time
import types
import urllib.request

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk

DAY = 86400
NOW = calendar.timegm((2026, 12, 1, 0, 0, 0))


def _run(root, days, idents, service="baggage", status="ok", target="/a"):
    """One recorded run, `days` old, in which bandit reported `idents`."""
    rid = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(NOW - days * DAY)) + "-" + service
    run = root / rid
    (run / "raw").mkdir(parents=True)
    (run / "raw" / "bandit.json").write_text("y" * 1000)
    rows = [{"scanner": "bandit", "identity": i, "severity": "high", "title": i,
             "path": "a.py", "detail": {}} for i in idents]
    for name, doc in (
            ("manifest.json", {"run_id": rid, "service": service, "scope": "dir",
                               "target": target, "counts": {"total": len(rows)},
                               "ledger": [{"tool": "bandit", "status": status}]}),
            ("identities.json", {"bandit": idents}),
            ("findings.json", rows)):
        (run / name).write_text(json.dumps(doc))
    return rid


def _pruned(root):
    """Prune for real, and return the ids of the runs that are left."""
    done = squawk.apply_prune(squawk.plan_prune(str(root), 90, 365, now=NOW), by="t")
    assert done["failed"] == []
    return {m["run_id"] for m in squawk.list_runs(str(root))}


def _timeline(root, rid):
    man = next(m for m in squawk.list_runs(str(root)) if m["run_id"] == rid)
    return squawk.remediation_timeline(str(root), man)[("bandit", "X")]["first_seen"]


class TestADeadlineSurvivesAPrune:
    def test_the_first_run_to_report_an_open_finding_is_trimmed_not_removed(self, tmp_path):
        first = _run(tmp_path, 400, ["X"])
        _run(tmp_path, 380, ["X"])
        newest = _run(tmp_path, 10, ["X"])
        plan = squawk.plan_prune(str(tmp_path), 90, 365, now=NOW)
        row = next(r for r in plan["trim"] if r["run_id"] == first)
        assert row["why"] == [squawk.retention.FIRST_REPORT]
        assert _pruned(tmp_path) == {first, newest}, "the run between them is still removed"
        seen = squawk.report.first_seen_index(squawk.list_runs(str(tmp_path)))
        assert seen[("/a", "X")] == first
        assert not (tmp_path / first / "raw").exists()

    def test_a_first_report_nothing_holds_any_more_is_removed(self, tmp_path):
        _run(tmp_path, 400, ["GONE"])
        newest = _run(tmp_path, 10, ["X"])
        assert _pruned(tmp_path) == {newest}

    def test_a_run_kept_for_one_finding_keeps_the_dates_of_its_others(self, tmp_path):
        ids = {_run(tmp_path, 500, ["OLD"]), _run(tmp_path, 450, ["OLD", "X"]),
               _run(tmp_path, 10, ["X"])}
        assert _pruned(tmp_path) == ids

    def test_the_deadline_counts_from_another_service_and_the_timeline_does_not(self, tmp_path):
        other = _run(tmp_path, 500, ["X"], service="pat-down")
        own = _run(tmp_path, 400, ["X"])
        newest = _run(tmp_path, 10, ["X"])
        assert _timeline(tmp_path, newest) == own
        assert _pruned(tmp_path) == {other, own, newest}
        assert _timeline(tmp_path, newest) == own

    def test_the_timeline_counts_from_the_run_that_saw_it_though_it_had_a_gap(self, tmp_path):
        """As the deadline does. Another service saw it first, and that changes nothing."""
        _run(tmp_path, 550, ["X"], service="customs")
        broken = _run(tmp_path, 500, ["X"], status="gap")
        _run(tmp_path, 400, ["X"])
        newest = _run(tmp_path, 10, ["X"])
        assert _timeline(tmp_path, newest) == broken
        assert broken in _pruned(tmp_path)
        assert _timeline(tmp_path, newest) == broken

    def test_a_finding_of_another_target_keeps_nothing(self, tmp_path):
        _run(tmp_path, 400, ["X"])
        kept = {_run(tmp_path, 20, []), _run(tmp_path, 10, ["X"], target="/b")}
        assert _pruned(tmp_path) == kept

    @pytest.mark.skipif(not hasattr(time, "tzset"), reason="needs tzset")
    @pytest.mark.parametrize("zone", ["America/New_York", "Australia/Sydney", "UTC"])
    @pytest.mark.parametrize("month", ["01", "07"])
    def test_an_age_does_not_move_with_the_clocks(self, zone, month, monkeypatch):
        monkeypatch.setenv("TZ", zone)
        time.tzset()
        try:
            now = calendar.timegm((2026, int(month), 2, 0, 0, 0))
            assert squawk.run_age_days({"run_id": "2026%s01T000000Z-x" % month}, now) == 1.0
        finally:
            monkeypatch.undo()
            time.tzset()


GREETING = b"220 mail.example ESMTP ready\r\n"
PAGE = b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n<title>Home</title>\n"
BROKE_OFF = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
             b"13\r\n<title>Home</title>\r\n40\r\nshort")


@pytest.fixture
def port():
    """Open a port that sends `answer` to whoever connects, then closes; with
    `hold`, it leaves the connection open."""
    opened, done = [], threading.Event()

    def serve(answer, hold=False):
        srv = socket.create_server(("127.0.0.1", 0))
        srv.settimeout(0.05)
        opened.append(srv)

        def one(conn):
            with conn:
                try:
                    conn.settimeout(2)
                    if answer is not GREETING:
                        conn.recv(4096)
                    conn.sendall(answer)
                    if answer is GREETING:
                        conn.recv(4096)
                    if hold:
                        done.wait(5)
                except OSError:
                    pass

        def loop():
            while not done.is_set():
                try:
                    conn = srv.accept()[0]
                except socket.timeout:
                    continue
                except OSError:
                    return
                threading.Thread(target=one, args=(conn,), daemon=True).start()

        threading.Thread(target=loop, daemon=True).start()
        return srv.getsockname()[1]

    yield serve
    done.set()
    for srv in opened:
        srv.close()


def _recon(monkeypatch, *ports):
    monkeypatch.setattr(squawk.probes, "RECON_PORTS", [("http", p) for p in ports])
    out = squawk.recon_probe(types.SimpleNamespace(target="127.0.0.1", artifacts={}))
    raw, status, detail = out if isinstance(out, tuple) else (out, "ok", "")
    return raw, json.loads(raw), status, detail


class TestOneOddPortDoesNotEndARecon:
    @pytest.mark.parametrize("mail_first", [True, False])
    def test_the_web_app_beside_a_mail_server_is_found(self, port, monkeypatch, mail_first):
        mail, web = port(GREETING), port(PAGE)
        raw, doc, status, _ = _recon(monkeypatch, *((mail, web) if mail_first else (web, mail)))
        assert status == "ok"
        assert [e["url"] for e in doc["endpoints"]] == ["http://127.0.0.1:%d/" % web]
        assert list(doc["catch_all"]) == [str(web)]
        assert doc["not_http"] == [mail]
        cov = squawk.scanners._cov_recon(raw)
        assert "no web server on %d" % mail in cov.note and str(web) not in cov.note
        asked = len(squawk.probes.RECON_PATHS) + 1
        assert (cov.examined, doc["requests"]) == (asked, 2 * asked)

    def test_a_host_with_no_web_server_is_not_a_clean_recon(self, port, monkeypatch):
        mail = port(GREETING)
        _raw, doc, status, detail = _recon(monkeypatch, mail)
        assert status == "error" and doc["endpoints"] == []
        assert "answered as a web server (%d)" % mail in detail

    def test_no_note_when_every_port_spoke_http(self, port, monkeypatch):
        raw = _recon(monkeypatch, port(PAGE))[0]
        assert "no web server" not in squawk.scanners._cov_recon(raw).note

    def test_a_page_that_broke_off_is_still_an_endpoint(self, port, monkeypatch):
        doc = _recon(monkeypatch, port(BROKE_OFF))[1]
        assert [(e["status"], e["title"]) for e in doc["endpoints"]] == [(200, "Home")]

    def test_a_page_that_never_came_is_still_an_answer(self, port):
        web = port(b"HTTP/1.1 200 OK\r\nServer: x\r\nContent-Length: 20\r\n\r\n", hold=True)
        got = squawk.probes._http_probe("http://127.0.0.1:%d/" % web, 0.5)
        assert got is not None and (got["status"], got["server"]) == (200, "x")


def _flags(set_cookie):
    """What the cookie check says of one Set-Cookie header, read by a real jar."""
    headers = email.message.Message()
    headers["Set-Cookie"] = set_cookie
    jar = http.cookiejar.CookieJar()
    jar.extract_cookies(types.SimpleNamespace(info=lambda: headers),
                        urllib.request.Request("https://app.example/"))
    assert len(jar) == 1
    return [f["detail"].split("missing ")[1]
            for f in squawk.probes._check_session_cookie_flags({"A": {"jar": jar}}, {})[0]]


class TestTheLoginChecks:
    @pytest.mark.parametrize("header, missing", [
        ("s=1; Secure; HttpOnly; SameSite=Lax", []),
        ("s=1; secure; httponly; samesite=lax", []),
        ("s=1; SECURE; HTTPONLY; SAMESITE=Lax", []),
        ("s=1; Secure; httponly", ["SameSite"]),
        ("s=1; Secure; Samesite=Lax", ["HttpOnly"]),
        ("s=1", ["Secure, HttpOnly, SameSite"]),
    ])
    def test_a_cookie_flag_counts_in_any_case(self, header, missing):
        assert _flags(header) == missing

    def _probe(self, monkeypatch, checks):
        for name in [n for n in os.environ if n.startswith("SQUAWK_WEBAUTH_")]:
            monkeypatch.delenv(name)
        monkeypatch.setenv("SQUAWK_WEBAUTH_A", "a:b")
        monkeypatch.setenv("SQUAWK_WEBAUTH_CHECKS", checks)
        sent = []

        def login(_cfg, user, _pw):
            sent.append(user)
            return None, http.cookiejar.CookieJar(), 401, ""

        monkeypatch.setattr(squawk.probes, "_webauth_login", login)
        out = squawk.webauth_probe(types.SimpleNamespace(target="http://app.example"))
        return out[1], out[2], sent

    @pytest.mark.parametrize("checks", ["session-cookie-flag",
                                        "session-cookie-flags,session-cookie-flag"])
    def test_a_check_that_does_not_exist_is_refused_before_any_login(self, monkeypatch, checks):
        status, detail, sent = self._probe(monkeypatch, checks)
        assert (status, sent) == ("error", [])
        assert "no such check: session-cookie-flag." in detail
        assert "weak-session-key" in detail, "the message lists the names that work"

    @pytest.mark.parametrize("checks", ["", "session-cookie-flags, weak-session-key"])
    def test_names_that_exist_go_on_to_log_in(self, monkeypatch, checks):
        _status, detail, sent = self._probe(monkeypatch, checks)
        assert sent and "no such check" not in detail


@pytest.mark.parametrize("name, read", [
    ("main.tf", True), ("prod.tfvars", True), ("stack.template", True), ("app.bicep", True),
    ("k8s.yaml", True), ("Dockerfile", True), ("notes.txt", False), ("main.tofu", False),
])
def test_a_file_checkov_reads_and_could_not_open_is_counted(name, read):
    unread = squawk.core.Unread((), ("deep/" + name,))
    assert squawk.core.unread_by("checkov", "", [], unread) == (["deep/" + name] if read else [])


def test_a_file_that_could_not_be_opened_is_named_once():
    ran = {"unread": ["a.tf"], "unparsed": ["a.tf", "b.tf"]}
    status, line = squawk.engine._with_unread("ok", "7 finding(s)", ran, "checkov")
    assert status == "gap" and (line.count("a.tf"), line.count("b.tf")) == (1, 1)
    assert "1 path(s) in the target could not be read" in line
    assert "1 file(s) were not read in full" in line


def test_a_file_that_could_not_be_opened_does_not_count_as_the_rest_read():
    ran = {"unread": ["a.py"], "unparsed": ["a.py"]}
    assert squawk.engine._with_unread("ok", "", ran, "bandit")[0] == "gap"
    assert "rest_read" not in ran
