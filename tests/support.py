"""Helpers shared by more than one of Squawk's test files: a loopback server,
HTTP helpers, the patch-everywhere helper, junk report corpora and the
fixture builders. Not a test module, so pytest collects nothing here.
"""

import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from typing import ClassVar

import squawk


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
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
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
    import types
    for mod in list(vars(squawk).values()):
        if (isinstance(mod, types.ModuleType) and mod.__name__.startswith("squawk.")
                and hasattr(mod, name)):
            monkeypatch.setattr(mod, name, value)
    monkeypatch.setattr(squawk, name, value, raising=False)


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
        json.dump({"fetched_at": stamp or time.strftime("%Y%m%dT%H%M%SZ",
                                                        time.gmtime())}, fh)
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
