"""Make the squawk package importable under pytest from any working
directory, so the tests import the package the app runs as, and make sure no
test can run the real `aws` CLI.

The suites sit in `tests/` and the package sits beside that directory, at the
root of the checkout, which is what goes on the path.

The `aws` part. The cloud services ask who the credential chain is before
they read anything (`stages.aws_identity`), and that call runs `aws` by name.
Tests that faked the cloud readers did not fake it, so the suite ran the real
CLI 15 times per run (counted 2026-10-14 with a wrapper that logged
PYTEST_CURRENT_TEST). With no credentials and no region, that CLI connects to
the instance-metadata address, 169.254.169.254:80, before it looks for
credentials: a test machine made 1,052 such attempts in a day, one burst per
test run. On a machine with credentials it would have
called real STS under whatever profile is active. So a fake `aws` goes first
on PATH for the whole session, before any test is collected. It answers the
way the real CLI does with no credentials, so the tests' outcomes do not
change, and it records each call in SQUAWK_TEST_AWS_LOG for the guard tests.
Subprocesses inherit PATH, so the zipapp runs reach the fake too."""
import atexit
import http.server
import os
import shutil
import socket
import sys
import tempfile
import threading

import pytest

# Python's own test servers look their address up in DNS as they open. On a macOS
# runner that took 28 seconds for each one on 127.0.0.2. The app's servers do not
# look anything up, and tests/test_service.py holds them to that.
socket.getfqdn = lambda name="": name

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

FAKE_AWS = """#!/bin/sh
# The squawk test suite's aws. It answers like the real CLI with no
# credentials and never touches the network or an account. See conftest.py.
printf '%s\\n' "$*" >> "$SQUAWK_TEST_AWS_LOG"
printf '%s\\n' "${AWS_EC2_METADATA_DISABLED-<unset>}" >> "$SQUAWK_TEST_AWS_ENV_LOG"
if [ "$1" = "--version" ]; then
    echo "aws-cli/2.0.0 Python/3 Linux/test squawk-test-fake"
    exit 0
fi
printf '%s %s %s\\n' 'aws: [ERROR]: An error occurred (NoCredentials):' \\
    'Unable to locate credentials.' \\
    'You can configure credentials by running "aws login".' >&2
exit 253
"""

_fake_dir = tempfile.mkdtemp(prefix="squawk-test-aws-")
atexit.register(shutil.rmtree, _fake_dir, True)
with open(os.path.join(_fake_dir, "aws"), "w", encoding="utf-8") as fh:
    fh.write(FAKE_AWS)
os.chmod(os.path.join(_fake_dir, "aws"), 0o700)
os.environ["SQUAWK_TEST_AWS_LOG"] = os.path.join(_fake_dir, "calls.log")
# What each call saw for AWS_EC2_METADATA_DISABLED, one line per call, for
# TestAwsNeverAsksTheMetadataAddress.
os.environ["SQUAWK_TEST_AWS_ENV_LOG"] = os.path.join(_fake_dir, "env.log")
os.environ["PATH"] = _fake_dir + os.pathsep + os.environ.get("PATH", "")
# Belt and braces: anything that reaches botocore without the CLI still may
# not ask the metadata address.
os.environ["AWS_EC2_METADATA_DISABLED"] = "true"


def _may_not_skip(report, why):
    """With SQUAWK_TEST_NO_SKIPS=1, for a machine that has every scanner, a skipped
    test has failed: the scanner it needs is gone, and the suite would still be green.
    Before 3.11 Python has no `tomllib`, so that one skip stands."""
    if (report.outcome != "skipped" or hasattr(report, "wasxfail")
            or os.environ.get("SQUAWK_TEST_NO_SKIPS") != "1"
            or (sys.version_info < (3, 11) and "'tomllib'" in why)):
        return
    report.outcome = "failed"
    report.longrepr = "skipped, and SQUAWK_TEST_NO_SKIPS allows none: %s" % why


@pytest.hookimpl(hookwrapper=True, tryfirst=True)
def pytest_runtest_makereport(item, call):
    report = (yield).get_result()
    _may_not_skip(report, str(call.excinfo.value) if call.excinfo else "")


@pytest.hookimpl(hookwrapper=True, tryfirst=True)
def pytest_make_collect_report(collector):
    """The same for a file that skips itself as a whole."""
    report = (yield).get_result()
    _may_not_skip(report, str(report.longrepr))


@pytest.fixture(autouse=True)
def _fresh_db_ages():
    """Each test reads vulnerability-database ages fresh. The app keeps its
    last reading for a few minutes; a test that fakes the tools must not get
    the reading another test's fakes produced."""
    import squawk.core
    squawk.core._DB_AGES.clear()
    yield
    squawk.core._DB_AGES.clear()


class LiveApp:
    """A server on one loopback address. `reply(method, path, headers, body)`
    gives (status, headers, body), or None to drop the connection."""

    def __init__(self, address, reply):
        self.got = []
        app = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def answer(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                app.got.append((self.command, self.path, dict(self.headers), body))
                got = reply(self.command, self.path, self.headers, body)
                if got is None:
                    self.close_connection = True
                    return
                self.send_response(got[0])
                for key, value in got[1].items():
                    self.send_header(key, value)
                if "Content-Length" not in got[1]:
                    self.send_header("Content-Length", str(len(got[2])))
                self.end_headers()
                self.wfile.write(got[2])
            do_GET = do_POST = do_DELETE = answer

            def log_message(self, *_a):
                pass
        self.server = http.server.ThreadingHTTPServer((address, 0), Handler)
        self.server.daemon_threads = True
        self.url = "http://%s:%d" % (address, self.server.server_address[1])
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()


@pytest.fixture
def app():
    made = []

    def start(address, reply):
        made.append(LiveApp(address, reply))
        return made[-1]
    yield start
    for one in made:
        one.server.shutdown()
        one.server.server_close()


@pytest.fixture
def elsewhere(app):
    """A host nobody approved. Its log must stay empty."""
    return app("127.0.0.2", lambda *_a: (200, {}, b'{"id": 7}'))


@pytest.fixture
def scan(tmp_path, monkeypatch):
    """Run stages through the real engine and runner, with scanners on PATH that
    print what they are given: `says[tool] = (stdout, stderr)`, `{t}` in either
    standing for the target."""
    import squawk
    bins = tmp_path / "bin"
    bins.mkdir()
    monkeypatch.setenv("PATH", "%s:%s" % (bins, os.environ["PATH"]))
    # A run id is a second long; each run here gets its own.
    ticks = iter(range(1, 60))
    monkeypatch.setattr(squawk.engine, "run_id",
                        lambda scope: "20260101T0000%02dZ" % next(ticks))

    def run(target, says, scope="repo"):
        stages = []
        for stage, (out, err) in says.items():
            tool = squawk.STAGES[stage].tool
            stages.append(stage)
            fake = bins / tool
            texts = [(t if isinstance(t, bytes) else t.encode()).replace(
                b"{t}", os.fsencode(str(target))) for t in (out, err)]
            fake.write_text("#!%s\nimport sys\nsys.stdout.buffer.write(%r)\n"
                            "sys.stderr.buffer.write(%r)\n" % (sys.executable, *texts))
            fake.chmod(0o755)
        done = squawk.execute_service(
            squawk.Service("t", "T", "code", scope, tuple(stages), "instant", ""),
            str(target), str(tmp_path / "ev"), str(target))
        done["by"] = {r.tool: r for r in done["results"]}
        return done
    run.root = str(tmp_path / "ev")
    return run


@pytest.fixture
def tree(tmp_path):
    top = tmp_path / "tree"
    (top / ".github" / "workflows").mkdir(parents=True)
    for name in ("a.yml", "b c.yml"):
        (top / ".github" / "workflows" / name).write_text("on: push\n")
    (top / "x.py").write_text("x = 1\n")
    return top
