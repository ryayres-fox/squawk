"""A login in a profile is refused before a scanner starts, and never repeated."""
import json
import os
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk
from squawk.logins import OTHER_WAY, login_in, login_inside

KEY = "Zq7rT2mW9x"


def answering():
    """An app that answers every request with `{}`."""
    from conftest import LiveApp
    return LiveApp("127.0.0.1", lambda *_a: (200, {}, b"{}"))


def shut(live):
    live.server.shutdown()
    live.server.server_close()


def scan(target, evidence):
    """`squawk run apiprobe` as a program of its own: the log is set up once for each."""
    script = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(squawk.__file__))),
                          "squawk.py")
    return subprocess.run([sys.executable, script, "--run", "apiprobe", "--target", target,
                           "--evidence", str(evidence)],
                          capture_output=True, text=True, timeout=60)


class TestWhatIsALogin:
    @pytest.mark.parametrize("tool,args,said", [
        ("schemathesis", ["-H", "Authorization: Bearer " + KEY], "-H"),
        ("schemathesis", ["--header", "X-Team: " + KEY], "--header"),
        ("schemathesis", ["--header=X-Team: " + KEY], "--header"),
        ("schemathesis", ["-HX-Team: " + KEY], "-H"),
        ("schemathesis", ["-n", "5", "-a", "user:" + KEY], "-a"),
        ("schemathesis", ["-auser:" + KEY], "-a"),
        ("schemathesis", ["--auth=user:" + KEY], "--auth"),
        ("nuclei", ["-H", "X-Team: " + KEY], "-H"),
        ("nuclei", ["-header=X-Team: " + KEY], "-header"),
        ("nuclei", ["-itoken", KEY], "-itoken"),
        ("trivy", ["--password", KEY], "--password"),
        ("trivy", ["--registry-token=" + KEY], "--registry-token"),
        ("trivy", ["--custom-headers", "X-Team: " + KEY], "--custom-headers"),
        ("checkov", ["--bc-api-key", KEY], "--bc-api-key"),
        ("trufflehog", ["--session-token", KEY], "--session-token"),
        ("nmap", ["--script-args", "http.password=" + KEY], "argument 2"),
        ("nmap", ["--script-args=user=a,pass=" + KEY], "argument 1"),
        ("zap", ["-z", "-config replacer.full_list(0).replacement=" + KEY], "argument 2"),
        ("zap", ["-z", "-config x.y=Bearer " + KEY], "argument 2"),
        ("zap", ["-z", "-config x.y=Cookie: " + KEY], "argument 2"),
        ("semgrep", ["--config", "https://ci:%s@rules.example/p" % KEY], "argument 2"),
        ("semgrep", ["--config", "https://%s@rules.example/p" % KEY], "argument 2"),
        ("semgrep", ["--config", "https://rules.example/p?token=" + KEY], "argument 2"),
        ("semgrep", ["--proxy", "socks5://me:%s@proxy.example" % KEY], "argument 2"),
        ("grype", ["-c", '{"api_key": "%s"}' % KEY], "argument 2"),
    ])
    def test_is_named_without_its_value(self, tool, args, said):
        assert login_in(tool, args) == said

    @pytest.mark.parametrize("tool,args", [
        ("schemathesis", ["--auth-wfc", "/home/me/login.json", "--auth-wfc-user", "a"]),
        ("schemathesis", ["--phases", "coverage", "-n", "5"]),
        ("schemathesis", ["-H"]),
        ("nuclei", ["-secret-file", "/home/me/secrets.yaml"]),
        ("nuclei", ["-H", "/home/me/headers.txt"]),
        ("nuclei", ["-author", "me", "-headless-options", "x", "-a", "me"]),
        ("trivy", ["--scanners", "vuln,secret", "--secret-config", "/home/me/s.yaml"]),
        ("trivy", ["--severity", "HIGH,CRITICAL", "--token-header", "X-Team"]),
        ("checkov", ["--enable-secret-scan-all-files", "--block-list-secret-scan", "x"]),
        ("semgrep", ["--config", "p/secrets", "--config", "https://rules.example/a@b/p"]),
        ("semgrep", ["--config", "p/owasp-top-ten", "--secrets", "--metrics=off"]),
        ("grype", ["-c", "/home/me/.grype.yaml"]),
        ("nmap", ["--script-args-file", "/home/me/args", "--script", "http-auth"]),
        ("zap", ["-d", "-z", "-config connection.timeoutInSecs=60"]),
    ])
    def test_a_setting_is_not_one(self, tool, args):
        assert login_in(tool, args) == ""

    def test_an_option_this_does_not_know_gets_through(self):
        """The limit the documents name."""
        assert login_in("schemathesis", ["--new-way-in", KEY]) == ""

    @pytest.mark.parametrize("text,is_one", [
        ("http://app.example:3000", False), ("/home/me/src", False),
        ("alpine:3.21@sha256:" + "a" * 64, False), ("git@host.example:me/repo", False),
        ("http://me:%s@app.example" % KEY, True), ("me:%s@app.example:80" % KEY, True),
        ("http://app.example/?api_key=" + KEY, True)])
    def test_an_address(self, text, is_one):
        assert login_inside(text) is is_one


class TestAProfileThatHoldsOne:
    def refusal(self, data):
        with pytest.raises(squawk.ProfileError) as err:
            squawk.Profile("squawk.toml", "--profile", data).validate()
        assert KEY not in str(err.value)
        return str(err.value)

    @pytest.mark.parametrize("tool", ["schemathesis", "nuclei"])
    def test_is_refused_and_told_the_other_way(self, tool):
        said = self.refusal({"scanners": {tool: {"extra_args": ["-H", "X-Team: " + KEY]}}})
        assert "[scanners.%s] extra_args: -H looks like a credential" % tool in said
        assert OTHER_WAY[tool] in said

    def test_says_so_when_there_is_no_other_way(self):
        args = ["-z", "-config a=Bearer " + KEY]
        said = self.refusal({"scanners": {"zap": {"extra_args": args}}})
        assert "no way to give this scanner one yet" in said

    @pytest.mark.parametrize("name", ["http://me:%s@app.example" % KEY, "http://ghp_" + KEY * 3])
    def test_in_the_name_of_a_target_is_refused_too(self, name):
        said = self.refusal({"targets": {name: {"stage_timeout": 5}}})
        assert "a [targets] section has a credential in its name" in said

    def test_starts_no_scan_and_leaves_no_trace(self, tmp_path):
        """With a target that answers: one that does not is refused before the profile."""
        live = answering()
        (tmp_path / "squawk.toml").write_text(
            '[scanners.schemathesis]\nextra_args = ["-H", "Authorization: Bearer %s"]\n' % KEY)
        done = scan(live.url, tmp_path)
        shut(live)
        assert done.returncode == 2 and "Profile refused" in done.stdout + done.stderr
        kept = "".join(p.read_text(errors="replace") for p in tmp_path.rglob("*")
                       if p.is_file() and p.name != "squawk.toml")
        assert KEY not in done.stdout + done.stderr + kept
        assert not list(tmp_path.glob("*-url"))


class TestATargetThatHoldsOne:
    @pytest.mark.parametrize("before", ["http://me:%s@" % KEY, "me:%s@" % KEY])
    def test_is_refused_and_is_not_in_the_log(self, tmp_path, before):
        live = answering()
        target = before + live.url.partition("://")[2]
        done = scan(target, tmp_path)
        shut(live)
        assert done.returncode == 2 and "the address has a login in it" in done.stdout
        log = (tmp_path / "squawk.log").read_text()
        assert "invoked: --run apiprobe --target (left out: it holds a login)" in log
        assert KEY not in log and not live.got
        assert not list(tmp_path.glob("*-url"))

    def test_is_refused_in_the_browser_and_not_in_the_log(self, tmp_path, monkeypatch):
        said = []
        handler = squawk.web.server.SquawkHandler
        asked = type("H", (), {"_refuse_run": lambda _s, why, _h, text: said.extend([why, text]),
                               "repo": ""})()
        target = "http://me:%s@127.0.0.1:9" % KEY
        assert handler._run_target(asked, squawk.SERVICES["apiprobe"], target) is None
        assert "the address has a login in it" in said[1] and KEY not in str(said)


@pytest.mark.skipif(not shutil.which("nuclei"), reason="nuclei is not installed")
def test_nuclei_still_takes_a_login_from_a_file():
    """The way the refusal points to, asked of the scanner itself."""
    done = subprocess.run(["nuclei", "-h"], capture_output=True, text=True, timeout=60,
                          stdin=subprocess.DEVNULL)
    assert "-secret-file" in done.stdout + done.stderr


def test_the_example_in_the_message_is_a_profile_that_loads():
    for tool in ("schemathesis", "nuclei"):
        args = json.loads(OTHER_WAY[tool].partition("extra_args = ")[2])
        squawk.Profile("p", "--profile", {"scanners": {tool: {"extra_args": args}}}).validate()
