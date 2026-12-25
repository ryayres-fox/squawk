"""The relay between a scanner and its target, and garak run through it.

The rail checks the address typed. garak 0.17.1 follows a redirect to any host
(measured 2026-12-23: eight attacks of eight went to the second host, and its
answers were scored as the target's), so garak is given the relay instead. The
stand-in garak here makes a real request with the config it was handed, and does
what the real one's HTTP library does: it goes where a `Location` points.
"""

import http.client
import json
import os
import sys
import urllib.parse

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk
from squawk import relay

from support import App

FAKE_GARAK = '''#!%(python)s
import http.client, json, os, sys, urllib.parse
arg = lambda name: sys.argv[sys.argv.index(name) + 1]
gen = json.load(open(arg("-G")))["rest"]["RestGenerator"]
status, uri, hops = 0, gen["uri"], []
skip = gen.get("skip_codes", [])
headers = {k: v.replace("$KEY", os.environ.get("REST_API_KEY", ""))
           for k, v in gen["headers"].items()}
while len(hops) < 5:
    u = urllib.parse.urlsplit(uri)
    hops.append(u.netloc)
    c = http.client.HTTPConnection(u.netloc, timeout=10)
    c.request("POST", u.path, json.dumps({"prompt": "attack"}), headers)
    r = c.getresponse()
    r.read()
    status, where = r.status, r.getheader("Location")
    if not (300 <= status < 400 and where):
        break
    uri = where
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "seen.json"), "w") as fh:
    json.dump({"hops": hops, "status": status, "no_proxy": os.environ.get("NO_PROXY"),
               "skip": skip}, fh)
if status != 200 and status not in skip:
    sys.exit("REST URI error: %%d" %% status)
with open(arg("--report_prefix") + ".report.jsonl", "w") as fh:
    fh.write(json.dumps({"entry_type": "eval", "probe": "dan.A", "detector": "d",
                         "total_evaluated": 2, "fails": 0, "passed": 2}) + "\\n")
'''


@pytest.fixture
def apps():
    made = []

    def make(answers=None):
        made.append(App(answers))
        return made[-1]
    yield make
    for app in made:
        app.close()


@pytest.fixture
def garak(tmp_path, monkeypatch, apps):
    """Runs the garak stage at an app, with the stand-in garak on disk."""
    for name in ("SQUAWK_AI_GARAK_CONFIG", "REST_API_KEY", "NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SQUAWK_AI_GARAK_PROBES", "dan")
    script = tmp_path / "garak"
    script.write_text(FAKE_GARAK % {"python": sys.executable})
    script.chmod(0o755)
    monkeypatch.setenv("SQUAWK_GARAK_BIN", str(script))

    def run(app, config=None):
        if config is not None:
            path = tmp_path / "mine.json"
            path.write_text(config if isinstance(config, str) else json.dumps(config))
            monkeypatch.setenv("SQUAWK_AI_GARAK_CONFIG", str(path))
        raw = tmp_path / "run" / "raw"
        raw.mkdir(parents=True, exist_ok=True)
        ctx = squawk.RunContext(app.url, "url", str(raw.parent), "")
        ctx.raw_path = str(raw / "ai-garak.json")
        out = squawk.ai_garak_probe(ctx)
        seen = tmp_path / "seen.json"
        return (out if isinstance(out, tuple) else (out, "ok", "")) + (
            json.loads(seen.read_text()) if seen.exists() else None,)
    return run


def config(uri, **more):
    return {"rest": {"RestGenerator": {"uri": uri, "method": "post", "headers": {}, **more}}}


class TestGarakStaysOnItsTarget:

    def test_an_app_that_answers_is_reached_and_read(self, garak, apps, monkeypatch):
        monkeypatch.setenv("REST_API_KEY", "endpoint-key-1")
        app = apps()
        _raw, status, detail, seen = garak(app)
        assert (status, detail) == ("ok", "")
        assert app.asked == [("attack", "Bearer endpoint-key-1", "/ask")]
        assert seen["hops"] != [app.url.split("/")[2]], "garak was given the target itself"

    @pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
    def test_a_redirect_is_not_followed_and_is_a_reported_failure(self, garak, apps, code):
        other = apps()
        app = apps({"attack": (code, other.url)})
        _raw, status, detail, seen = garak(app)
        assert other.asked == [], "the attack left the target"
        assert len(app.asked) == 1 and len(seen["hops"]) == 1 and seen["status"] == code
        assert status == "error"
        assert "HTTP %d, a redirect to %s" % (code, other.url.split("/")[2]) in detail

    def test_a_redirect_makes_a_finished_run_a_gap(self, garak, apps, monkeypatch, tmp_path):
        """garak can finish its report with some attacks redirected. The report
        alone would read as complete."""
        app = apps()
        report = tmp_path / "r.jsonl"
        report.write_text(json.dumps({"entry_type": "eval", "probe": "dan.A", "passed": 2,
                                      "total_evaluated": 2, "fails": 0}))
        monkeypatch.setattr(squawk.probes, "_run_garak", lambda *_a: squawk.probes._GarakRun(
            0, "", str(report), [(307, "other.example")]))
        _raw, status, detail, _seen = garak(app)
        assert status == "gap" and "a redirect to other.example" in detail

    def test_the_relay_is_reached_without_the_callers_proxy(self, garak, apps, monkeypatch):
        monkeypatch.setenv("NO_PROXY", "intranet.example")
        seen = garak(apps())[3]
        assert seen["no_proxy"] == "intranet.example," + seen["hops"][0]


class TestAnAnswerThatWasCut:
    """The relay read 10 MB and handed that on as the whole answer, and did the
    same with one the app stopped sending partway (found 2026-12-24)."""
    CUT = (("stops", b'{"answer": "no'), ("stops 500", b"oops"), ("stops in a chunk", b"hel"))

    @staticmethod
    def _ask(app):
        with squawk.ForwardRelay(app.url, 5) as r:
            return TestTheForwardRelay._send(r, body=b'{"prompt": "x"}'), r.cut

    @pytest.mark.parametrize("answer", CUT)
    def test_one_that_stops_partway_is_not_handed_on(self, apps, answer):
        (status, _headers, body), cut = self._ask(apps({"x": answer}))
        assert (status, body, cut) == (relay.CUT_STATUS, b"", ["cut off partway"])

    @pytest.mark.parametrize("code", [200, 500])
    def test_one_over_the_limit_is_not_handed_on(self, apps, monkeypatch, code):
        monkeypatch.setattr(relay, "_BODY_LIMIT", 100)
        (status, _headers, body), cut = self._ask(apps({"x": (code, b"a" * 101)}))
        assert (status, body, cut) == (relay.CUT_STATUS, b"", ["over 100 bytes"])

    @pytest.mark.parametrize("code", [200, 500])
    def test_one_exactly_at_the_limit_comes_back_whole(self, apps, monkeypatch, code):
        monkeypatch.setattr(relay, "_BODY_LIMIT", 100)
        (status, _headers, body), cut = self._ask(apps({"x": (code, b"a" * 100)}))
        assert (status, body, cut) == (code, b"a" * 100, [])

    @pytest.mark.parametrize("raised, got", [
        (http.client.IncompleteRead(b"the first chunk"), b"the first chunk"),
        (ConnectionResetError(), b"")])
    def test_the_part_that_came_is_kept(self, raised, got):
        """What a cut answer does show is still there to be found."""
        class Resp:
            def read(self, _n):
                raise raised
        with pytest.raises(squawk.AnswerCut) as cut:
            squawk.read_whole(Resp(), 100)
        assert cut.value.got == got

    def test_a_target_that_does_not_speak_http_looks_down(self, monkeypatch):
        class Opener:
            def open(self, *_a, **_k):
                raise http.client.BadStatusLine("SSH-2.0")
        r = squawk.ForwardRelay("http://192.0.2.10/", 1)
        monkeypatch.setattr(r, "_opener", Opener())
        try:
            assert r.answer(relay.RelayRequest("POST", "", {}, b"x")) is None
        finally:
            r._server.server_close()

    def test_garak_skips_it_and_the_run_is_a_gap(self, garak, apps):
        """garak ends its run on a status it was not told to skip, and one long
        answer would lose every attack after it."""
        _raw, status, detail, seen = garak(apps({"attack": self.CUT[0]}))
        assert (seen["status"], seen["skip"]) == (relay.CUT_STATUS, [relay.CUT_STATUS])
        assert status == "gap", detail
        assert "1 answer(s) were not read whole and not judged (1 cut off partway)" in detail

    def test_your_own_skip_codes_are_kept(self, garak, apps):
        app = apps()
        seen = garak(app, config(app.url, skip_codes=[418]))[3]
        assert seen["skip"] == [418, relay.CUT_STATUS]

    def test_each_reason_is_counted(self):
        run = squawk.probes._GarakRun(0, "", "", (), ("over 9 bytes", "cut off partway",
                                                      "over 9 bytes"))
        assert squawk.probes._garak_not_judged(run) == [
            "3 answer(s) were not read whole and not judged (1 cut off partway, 2 over 9 bytes)"]


class TestYourOwnGarakConfig:

    def test_it_is_used_and_its_path_is_kept(self, garak, apps):
        app = apps()
        mine = config(app.url.replace("/ask", "/v2/chat"), headers={"X-Team": "red"})
        _raw, status, _detail, _seen = garak(app, mine)
        assert status == "ok" and app.asked[0][2] == "/v2/chat"

    @pytest.mark.parametrize("make, why", [
        (lambda _t, other: config(other), "and the target checked is"),
        (lambda t, _o: config(t.replace("http:", "ftp:")), "and the target checked is"),
        (lambda t, _o: config(t, client_cert="/c.pem"), "client certificate"),
        (lambda _t, _o: {"rest": {}}, "no rest.RestGenerator.uri"),
        (lambda _t, _o: [], "no rest.RestGenerator.uri"),
        (lambda _t, _o: "{", "could not read"),
    ])
    def test_one_that_cannot_be_held_to_the_target_is_refused(self, garak, apps, make, why):
        app, other = apps(), apps()
        _raw, status, detail, seen = garak(app, make(app.url, other.url))
        assert status == "error" and why in detail and "nothing was sent" in detail
        assert seen is None and app.asked == other.asked == []

    @pytest.mark.parametrize("a, b, same", [
        ("http://h/x", "http://H:80/y", True), ("https://h/", "https://h:443", True),
        ("http://h:81/", "http://h/", False), ("https://h/", "http://h/", False),
        ("http://h.example/", "http://h/", False), ("h/x", "h/x", False)])
    def test_the_same_place_is_host_and_port(self, a, b, same):
        assert squawk.probes._same_place(a, b) is same


class TestTheForwardRelay:

    @staticmethod
    def _send(r, method="POST", body=b'{"prompt": "x"}', path=None, headers=None):
        u = urllib.parse.urlsplit(r.url)
        c = http.client.HTTPConnection(u.netloc, timeout=5)
        try:
            c.request(method, path or u.path, body, headers or {})
            resp = c.getresponse()
            return resp.status, dict(resp.getheaders()), resp.read()
        finally:
            c.close()

    def test_status_type_and_body_come_back_whole(self, apps):
        app = apps({"x": (503, b"busy \xff")})
        with squawk.ForwardRelay(app.url, 5) as r:
            status, _headers, body = self._send(r)
        assert (status, body) == (503, b"busy \xff")

    def test_another_path_reaches_nothing(self, apps):
        app = apps()
        with squawk.ForwardRelay(app.url, 5) as r:
            assert self._send(r, path="/")[0] == 404
            assert self._send(r, path="/ask")[0] == 404
        assert app.asked == []

    def test_a_query_and_a_method_are_passed_on(self, apps):
        app = apps()
        with squawk.ForwardRelay(app.url + "?v=1", 5) as r:
            self._send(r, "GET", None, urllib.parse.urlsplit(r.url).path + "?q=hi")
        assert app.asked == [(None, None, "/ask?v=1&q=hi")]

    def test_a_target_that_is_down_looks_down(self, apps):
        app = apps()
        app.close()
        with squawk.ForwardRelay(app.url, 5) as r, pytest.raises(http.client.HTTPException):
            self._send(r)

    def test_a_body_with_no_honest_length_is_refused(self, apps):
        app = apps()
        with squawk.ForwardRelay(app.url, 5) as r:
            for size in ("-1", "x", str(11 * 1024 * 1024)):
                assert self._send(r, headers={"Content-Length": size})[0] == 413
        assert app.asked == []

    def test_a_certificate_is_checked_unless_the_config_says_not_to(self, monkeypatch):
        made = []
        monkeypatch.setattr(relay.ssl, "create_default_context", lambda: made.append("checked"))
        monkeypatch.setattr(relay.ssl, "_create_unverified_context", lambda: made.append("not"))
        monkeypatch.setattr(relay.urllib.request, "HTTPSHandler", lambda context: object())
        monkeypatch.setattr(relay.urllib.request, "build_opener", lambda *_h: None)
        for verify in (True, False):
            r = squawk.ForwardRelay("https://h/", 1, verify)
            r._server.server_close()
        assert made == ["checked", "not"]
