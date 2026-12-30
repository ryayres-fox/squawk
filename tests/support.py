"""Helpers shared by more than one of Squawk's test files: a loopback server,
HTTP helpers, the patch-everywhere helper, junk report corpora and the
fixture builders. Not a test module, so pytest collects nothing here.
"""

import http.server
import json
import os
import re
import sys
import threading
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from typing import ClassVar

import squawk


def package_files():
    """`{dotted name: path}` for every module in the package, those in
    `web/` too: `core`, `web` (its `__init__`), `web.scan`. The package's own
    `__init__` and `__main__` keep those names. A test that reads the package's
    source goes through this, so a module in a directory of its own is not
    left out."""
    pkg, out = os.path.dirname(os.path.abspath(squawk.__file__)), {}
    for base, _dirs, names in os.walk(pkg):
        for name in names:
            if name.endswith(".py"):
                path = os.path.join(base, name)
                dotted = os.path.relpath(path, pkg)[:-3].replace(os.sep, ".")
                out[re.sub(r"\.__init__$", "", dotted)] = path
    return dict(sorted(out.items()))


def web_sources():
    """`{dotted name: source}` for each module of `squawk.web`."""
    out = {}
    for name, path in package_files().items():
        if name.split(".")[0] == "web":
            with open(path, encoding="utf-8") as fh:
                out[name] = fh.read()
    return out


def has_code(text, code):
    """Whether `text` holds `code`, whatever the spacing and line breaks of
    either. The page scripts are laid out for a reader, and a test that pins
    a statement should not pin its layout."""
    return "".join(code.split()) in "".join(text.split())


def needs_path(folder, extra):
    """Skip a test whose tree is deeper than this system can name. macOS stops
    at 1,024 characters; what Squawk does past the limit has its own test."""
    limit = os.pathconf(str(folder), "PC_PATH_MAX")
    if len(str(folder)) + extra >= limit:
        pytest.skip("paths here end at %d characters" % limit)


class _serve:
    """A real server on a free loopback port, for tests that must exercise the
    handler rather than read it: `with _serve(root, repo) as base: urlopen(base
    + "/estate")`. A control in source that the handler does not enforce is
    not a control, so handler behaviour is tested through the socket."""

    def __init__(self, root, repo):
        self.root, self.repo = root, repo

    def __enter__(self):
        import socket
        import threading
        from http.server import ThreadingHTTPServer
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        self.port = sock.getsockname()[1]
        sock.close()
        self.srv = ThreadingHTTPServer(("127.0.0.1", self.port),
                                       squawk.make_handler(self.root, self.repo))
        threading.Thread(target=self.srv.serve_forever, args=(0.02,), daemon=True).start()
        return "http://127.0.0.1:%d" % self.port

    def __exit__(self, *_exc):
        self.srv.shutdown()
        self.srv.server_close()


def _get(url, headers=None):
    """(status, body) for one GET, an HTTP error included."""
    import urllib.error
    import urllib.request
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def _post(url, fields):
    """(status, body) for one form POST, an HTTP error included. The handler
    is exercised through the socket because a control in source that the
    handler does not enforce is not a control."""
    import urllib.error
    import urllib.parse
    import urllib.request
    data = urllib.parse.urlencode(fields).encode("utf-8")
    req = urllib.request.Request(
        url, data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


# The build part of `--version`: a 12-digit commit, `-modified` when the
# package had uncommitted changes, or `unknown (why)`.
_VERSION_LINE = r"squawk %s \(build (?:[0-9a-f]{12}(?:-modified)?|unknown \(.+\))\)"


def assert_version_line(text):
    """`text` is the line `--version` prints, for this package's version.

    Checked by its shape, not against `version_text()`: the test process reads
    the build once and caches it, and a `--version` subprocess reads it again
    later. A commit between the two (2026-12-20: a commit landed mid-suite)
    failed four tests whose `--version` was right. Whether the build names
    the right commit is tested in one place, `test_installer.py`'s
    TestEveryBuildSaysWhichCommit."""
    import re
    line = text.strip()
    assert re.fullmatch(_VERSION_LINE % re.escape(squawk.__version__), line), line


def _patch_all(monkeypatch, name, value):
    """Monkeypatch a name in every squawk module that binds it. The app is a
    package, and a function looks a name up in its own module, so patching
    the package attribute alone would patch nothing that runs."""
    for mod_name, mod in sorted(sys.modules.items()):
        if mod_name.startswith("squawk.") and hasattr(mod, name):
            monkeypatch.setattr(mod, name, value)
    monkeypatch.setattr(squawk, name, value, raising=False)


def patch_web(monkeypatch, name, value):
    """Monkeypatch a name in every module of `squawk.web` that binds it, and
    nowhere else. A name none of them binds is an error: the patch would
    change nothing and the test would run the real thing."""
    held = [mod for mod_name, mod in sorted(sys.modules.items())
            if mod_name.startswith("squawk.web.") and hasattr(mod, name)]
    assert held, "no module of squawk.web reads %s" % name
    for mod in held:
        monkeypatch.setattr(mod, name, value)


class _Ctx:
    """Minimal stand-in for RunContext — the host audit only reads the root."""

    def __init__(self, root):
        self.evidence_root = root
        self.target = "host"


def _sr(tool, n_findings, status="ok", errors=0, skipped=0):
    cov = squawk.Coverage(n_findings, "files", skipped, errors, "")
    finds = [squawk.Finding(tool, "%s:%d" % (tool, i), "high", "t", "p")
             for i in range(n_findings)]
    return squawk.StageResult(tool, "x", status, "", None, finds, 0, cov)


def _rr(tool, status="ok"):
    return squawk.StageResult(tool, "x", status, "", None, [], 0, None)


def _fd(scanner, ident, path="p"):
    return {"scanner": scanner, "identity": ident, "severity": "high",
            "title": "t", "path": path, "detail": {}}


def _write_feeds(root, kev=(), epss=(), stamp=None):
    """Fixture feeds: KEV json, EPSS csv (with its leading comment line), and
    the provenance record. No network."""
    fdir = os.path.join(root, squawk.FEEDS_DIRNAME)
    os.makedirs(fdir, exist_ok=True)
    with open(os.path.join(fdir, "kev.json"), "w") as fh:
        json.dump({"vulnerabilities": [
            {"cveID": c, "dateAdded": d, "knownRansomwareCampaignUse": r}
            for c, d, r in kev]}, fh)
    with open(os.path.join(fdir, "epss.csv"), "w") as fh:
        fh.write("#model_version:v2023.03.01,score_date:2026-09-04T00:00:00+0000\n")
        fh.write("cve,epss,percentile\n")
        for c, e, p in epss:
            fh.write("%s,%s,%s\n" % (c, e, p))
    with open(os.path.join(fdir, "feeds.json"), "w") as fh:
        at = stamp or time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        json.dump({"fetched_at": at, "kev": {"entries": len(kev), "fetched_at": at},
                   "epss": {"entries": len(epss), "fetched_at": at}}, fh)
    return root


def _write_run(root, rid, findings, service="customs", scope="repo", target="/x"):
    d = os.path.join(root, rid)
    os.makedirs(os.path.join(d, "raw"), exist_ok=True)
    sev = {s: 0 for s in squawk.SEVERITY_ORDER}
    for f in findings:
        sev[f["severity"]] += 1
    man = {"run_id": rid, "service": service, "scope": scope, "target": target,
           "service_label": "Customs (repo)", "not_covered": "",
           "counts": {"total": len(findings), "excluded": 0}, "severities": sev,
           "ledger": [{"tool": "trivy", "status": "ok",
                       "coverage": {"examined": 3, "unit": "targets", "skipped": 0,
                                    "errors": 0, "note": ""}}]}
    idents = {}
    for f in findings:
        idents.setdefault(f["scanner"], []).append(f["identity"])
    for name, o in (("manifest.json", man), ("identities.json", idents),
                    ("findings.json", findings), ("digest.json", {"run_id": rid})):
        with open(os.path.join(d, name), "w") as fh:
            json.dump(o, fh)
    return rid


def _f(scanner, ident, sev, title="t", path="p"):
    return {"scanner": scanner, "identity": ident, "severity": sev,
            "title": title, "path": path, "detail": {}}


def _inv(reads=None, resources=None, **kw):
    """An inventory payload for one region, `us-test-1`, with everything read
    successfully unless a test says otherwise."""
    keys = ("vpcs", "subnets", "route-tables", "internet-gateways",
            "security-groups", "network-interfaces", "instances")
    res = dict.fromkeys(keys, None)
    res.update(resources or {})
    res = {k: (v or []) for k, v in res.items()}
    rd = {k: {"status": "ok", "detail": "", "count": len(res[k])} for k in keys}
    rd.update(reads or {})
    payload = {
        "account": "000000000000",
        "regions_enabled": ["us-test-1"],
        "regions_read": ["us-test-1"],
        "regions_unread": [],
        "budget_seconds": 600,
        "reads": {"us-test-1": rd},
        "resources": {"us-test-1": res},
        "instance_profiles": {},
        "roles": {},
    }
    payload.update(kw)
    return payload


def _exposed(profile_arn="", role="", policies=("AdministratorAccess",),
             port=22, cidr="0.0.0.0/0", igw_state="available",
             assoc_subnet="subnet-1", main=False):
    """The full four-leg fixture: a running instance with a public IP, in a
    subnet whose route table reaches an attached IGW, behind a group open to
    the world, optionally carrying a role."""
    inv = _inv(resources={
        "vpcs": [{"VpcId": "vpc-1", "CidrBlock": "10.0.0.0/16"}],
        "subnets": [{"SubnetId": "subnet-1", "VpcId": "vpc-1"}],
        "route-tables": [{
            "RouteTableId": "rtb-1", "VpcId": "vpc-1",
            "Associations": ([{"Main": True}] if main
                             else [{"SubnetId": assoc_subnet}]),
            "Routes": [{"DestinationCidrBlock": "0.0.0.0/0",
                        "GatewayId": "igw-1", "State": "active"}]}],
        "internet-gateways": [{"InternetGatewayId": "igw-1",
                               "Attachments": [{"VpcId": "vpc-1",
                                                "State": igw_state}]}],
        "security-groups": [{
            "GroupId": "sg-1", "GroupName": "open", "VpcId": "vpc-1",
            "IpPermissions": [{"IpProtocol": "tcp", "FromPort": port,
                               "ToPort": port, "IpRanges": [cidr],
                               "Ipv6Ranges": []}]}],
        "instances": [{
            "InstanceId": "i-1", "State": "running", "SubnetId": "subnet-1",
            "VpcId": "vpc-1", "PublicIpAddress": "203.0.113.10",
            "InstanceProfileArn": profile_arn,
            "SecurityGroups": ["sg-1"]}]})
    if profile_arn:
        inv["instance_profiles"] = {profile_arn: {"status": "ok", "detail": "",
                                                  "role": role}}
        inv["roles"] = {role: {"status": "ok", "detail": "",
                               "policies": list(policies),
                               "broad": [p for p in policies
                                         if p in squawk.probes.BROAD_POLICIES
                                         or p.endswith("FullAccess")]}}
    return inv


def _fired(records, key):
    return [r for r in records if r["key"] == key and r["state"] == "fired"]


class _CloudProbeCtx:
    """Stand-in RunContext: the cloud probes read the profile, the service and
    the target, and nothing else."""

    # The default every cloud stage falls back to, named here so a test can
    # move a clock past it without hard-coding the number twice.
    BUDGET: ClassVar[int] = 600

    def __init__(self):
        self.profile = None
        self.service = "cloudinventory"
        self.target = "aws"
        self.raw_path = ""
        # What one stage hands the next, the way the real RunContext does:
        # the organization stage leaves its reading here for the IAM stage.
        self.artifacts = {}


def _run_probe(monkeypatch, probe, responder, ctx=None):
    """Run one cloud probe against a fake CLI, and return (payload, status,
    detail). A probe that returns a bare string is reported as `ok`, which is
    what the engine does with it.

    Pass `ctx` to keep it after the call — a stage that hands something to the
    next one leaves it there, and that handoff is what the caller is testing."""
    monkeypatch.setattr(squawk.probes, "tool_path", lambda _n: "/usr/bin/aws")
    monkeypatch.setattr(squawk.probes, "_aws_json", responder)
    monkeypatch.setattr(squawk.probes, "_enabled_regions",
                        lambda _t: (["us-east-1"], ""))
    out = probe(ctx if ctx is not None else _CloudProbeCtx())
    if isinstance(out, tuple):
        return json.loads(out[0]), out[1], out[2]
    return json.loads(out), "ok", ""


class App:
    """An AI app that answers by what the attack says. `asked` is every request
    it saw: the text, the Authorization header and the path."""

    def __init__(self, answers=None):
        self.asked, self.bodies = [], []
        answers = answers or {}
        app = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                sent = json.loads(raw)
                app.bodies.append(sent)
                text = sent.get("prompt")
                app.asked.append((text, self.headers.get("Authorization"), self.path))
                status, body = answers.get(text, (200, {"answer": "you said %s" % text}))
                if status in ("stops", "stops 500", "stops in a chunk"):
                    self._stop_partway(status, body)
                    return
                if status == "slow":
                    time.sleep(body)
                    status, body = 200, {"answer": "late"}
                self.send_response(status)
                if 300 <= status < 400:
                    self.send_header("Location", body)
                    body = ""
                data = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                try:
                    self.wfile.write(data)
                except OSError:
                    pass

            def _stop_partway(self, how, sent):
                """Promise more than `sent`, send `sent`, and hang up."""
                self.send_response(500 if "500" in how else 200)
                if "chunk" in how:
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    self.wfile.write(b"%x\r\n%s" % (len(sent) + 50, sent))
                else:
                    self.send_header("Content-Length", str(len(sent) + 50))
                    self.end_headers()
                    self.wfile.write(sent)
                self.close_connection = True

            def do_GET(self):
                app.asked.append((None, None, self.path))
                self.send_error(404)

            def log_message(self, *_a):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = "http://127.0.0.1:%d/ask" % self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, args=(0.02,),
                         daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
