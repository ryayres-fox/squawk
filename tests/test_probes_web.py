"""Squawk's own web probes: recon, the authenticated and object-authz probes,
garak, TLS and the self-audit.
"""

import json
import os
import pathlib
import re
import shutil
import sys
import types

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk

from support import (
    _Ctx,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENTRY = os.path.join(ROOT, "squawk.py")


def _read_whole(fake):
    """A stand-in for `_authz_req` whose every answer was read to its end."""
    return lambda *a, **k: (*fake(*a, **k), "")


class TestSelfAudit:
    """The host audit. Its whole value is that a check it could not perform
    reports as not performed."""

    def _checks(self, root):
        return squawk.self_audit_checks(root)

    def test_every_check_is_well_formed(self, tmp_path):
        for c in self._checks(str(tmp_path)):
            assert c["status"] in ("ok", "gap", "unknown"), c
            assert c["severity"] in squawk.SEVERITY_ORDER, c
            assert c["area"] in squawk.SELF_AUDIT_AREAS, c
            assert c["check"] and c["title"] and c["detail"], c

    def test_check_keys_are_unique(self, tmp_path):
        """Identities are built from the check key, so a duplicate would make
        two different problems collapse into one finding."""
        keys = [c["check"] for c in self._checks(str(tmp_path))]
        assert len(keys) == len(set(keys))

    def test_every_gap_carries_a_fix(self, tmp_path):
        for c in self._checks(str(tmp_path)):
            if c["status"] == "gap":
                assert c["fix"], "%s reports a gap with no remediation" % c["check"]

    def test_world_readable_evidence_is_a_gap(self, tmp_path):
        d = tmp_path / "loose"
        d.mkdir()
        # S103: the permissive mode is the fixture. This asserts the audit
        # notices a world-readable evidence root, which needs one to exist.
        os.chmod(str(d), 0o755)  # noqa: S103
        got = [c for c in self._checks(str(d)) if c["check"] == "evidence-perms"]
        assert got and got[0]["status"] == "gap"
        assert got[0]["severity"] == "high"

    def test_owner_only_evidence_passes(self, tmp_path):
        d = tmp_path / "tight"
        d.mkdir()
        os.chmod(str(d), 0o700)
        got = [c for c in self._checks(str(d)) if c["check"] == "evidence-perms"]
        assert got and got[0]["status"] == "ok"

    def test_evidence_inside_a_git_tree_is_a_gap(self, tmp_path):
        (tmp_path / ".git").mkdir()
        sub = tmp_path / "runs"
        sub.mkdir()
        got = [c for c in self._checks(str(sub)) if c["check"] == "evidence-in-git"]
        assert got and got[0]["status"] == "gap"

    def test_missing_evidence_root_is_reported(self, tmp_path):
        got = [c for c in self._checks(str(tmp_path / "nope"))
               if c["check"] == "evidence-exists"]
        assert got and got[0]["status"] == "gap"


class TestSelfAuditNormalizer:
    """Turning checks into findings. Passing checks must not become findings,
    and unknown must not disappear."""

    def _raw(self, checks):
        return json.dumps({"checks": checks})

    def test_ok_checks_produce_no_findings(self):
        raw = self._raw([squawk.probes._chk("x", "logging", "ok", "info", "fine", "d")])
        assert squawk.norm_selfaudit(raw, "") == []

    def test_a_gap_becomes_a_finding_with_its_remediation(self):
        raw = self._raw([squawk.probes._chk("log-perms", "logging", "gap", "medium",
                                     "Readable by others", "mode 0644", "chmod 600")])
        out = squawk.norm_selfaudit(raw, "")
        assert len(out) == 1
        f = out[0]
        assert f.scanner == "selfaudit"
        assert f.identity == "selfaudit:log-perms"
        assert f.severity == "medium"
        assert f.detail["remediation"] == "chmod 600"

    def test_unknown_is_reported_and_labelled(self):
        """The governing rule of this tool, applied to its own host audit: a
        check that could not run must not read as a check that passed."""
        raw = self._raw([squawk.probes._chk("clock-sync", "time", "unknown", "medium",
                                     "Clock sync not determined", "no timedatectl")])
        out = squawk.norm_selfaudit(raw, "")
        assert len(out) == 1
        assert out[0].title.startswith("Not determined")
        assert out[0].detail["status"] == "unknown"

    def test_identities_are_stable_across_runs(self, tmp_path):
        a = squawk.norm_selfaudit(squawk.self_audit(
            _Ctx(str(tmp_path))), "")
        b = squawk.norm_selfaudit(squawk.self_audit(
            _Ctx(str(tmp_path))), "")
        assert [f.identity for f in a] == [f.identity for f in b]
        assert squawk.fingerprint([f.identity for f in a]) == \
            squawk.fingerprint([f.identity for f in b])

    def test_garbage_input_yields_no_findings(self):
        assert squawk.norm_selfaudit("not json", "") == []
        assert squawk.norm_selfaudit("", "") == []


class TestNmapRecon:
    """Recon tried ten web ports and nothing else. On a lab box it reported
    port 80 and missed vsftpd on 21 and OpenSSH on 22, which one nmap scan
    found. nmap now runs first: every open port is a finding with its service
    and version, the ports scanned are the denominator, and the web probe
    takes its ports from what nmap found. The fixture is nmap 7.991's XML from
    that scan, with the scanned-ports list shortened."""

    XML = (
        '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE nmaprun>\n'
        '<nmaprun scanner="nmap" args="nmap -sT -Pn -sV --top-ports 1000 -n --reason" '
        'version="7.991">\n'
        '<scaninfo type="connect" protocol="tcp" numservices="1000" services="1,3-4,6-7"/>\n'
        '<host><status state="up" reason="user-set" reason_ttl="0"/>\n'
        '<address addr="10.0.0.9" addrtype="ipv4"/>\n'
        '<ports><extraports state="closed" count="997">'
        '<extrareasons reason="conn-refused" count="997" proto="tcp" ports="1,3-4"/>'
        '</extraports>\n'
        '<port protocol="tcp" portid="21"><state state="open" reason="syn-ack" reason_ttl="0"/>'
        '<service name="ftp" product="vsftpd" version="3.0.3" ostype="Unix" '
        'method="probed" conf="10">'
        '<cpe>cpe:/a:vsftpd:vsftpd:3.0.3</cpe></service></port>\n'
        '<port protocol="tcp" portid="22"><state state="open" reason="syn-ack" reason_ttl="0"/>'
        '<service name="ssh" product="OpenSSH" version="8.2p1 Ubuntu 4ubuntu0.2" '
        'extrainfo="Ubuntu Linux; protocol 2.0" ostype="Linux" method="probed" conf="10">'
        '<cpe>cpe:/a:openbsd:openssh:8.2p1</cpe><cpe>cpe:/o:linux:linux_kernel</cpe></service></port>\n'
        '<port protocol="tcp" portid="80"><state state="open" reason="syn-ack" reason_ttl="0"/>'
        '<service name="http" product="Gunicorn" method="probed" conf="10">'
        '<cpe>cpe:/a:gunicorn:gunicorn</cpe></service></port>\n'
        '</ports></host>\n'
        '<runstats><finished time="1795370393" elapsed="9.62" exit="success"/>'
        '<hosts up="1" down="0" total="1"/></runstats></nmaprun>\n')

    def test_every_open_port_is_a_finding_with_its_service_and_version(self):
        found = {f.identity: f for f in squawk.scanners.norm_nmap(self.XML, "")}
        assert sorted(found) == ["tcp/21", "tcp/22", "tcp/80"], "a closed port reported?"
        ftp = found["tcp/21"]
        assert ftp.scanner == "nmap" and ftp.severity == "info" and ftp.path == "tcp/21"
        assert "vsftpd 3.0.3" in ftp.title and "ftp" in ftp.title
        assert ftp.detail["cpe"] == ["cpe:/a:vsftpd:vsftpd:3.0.3"]
        assert ftp.detail["product"] == "vsftpd" and ftp.detail["version"] == "3.0.3"
        ssh = found["tcp/22"]
        assert "OpenSSH 8.2p1 Ubuntu 4ubuntu0.2" in ssh.title
        assert "Ubuntu Linux; protocol 2.0" in ssh.detail["description"]
        assert found["tcp/80"].detail["service"] == "http"
        assert "10.0.0.9" in ftp.detail["evidence"], "the reader needs the address it answered on"

    def test_each_port_can_be_reproduced_and_looked_up(self):
        """Checked against the rendered pages: an engineer needs the one-port
        command to confirm it, and the CPE to look the version up."""
        found = {f.identity: f for f in squawk.scanners.norm_nmap(self.XML, "")}
        ftp = found["tcp/21"].detail
        assert ftp["reproduce"] == "nmap -sT -Pn -sV -p 21 10.0.0.9"
        html = squawk.web.parts._detail_block(ftp)
        assert "CPE cpe:/a:vsftpd:vsftpd:3.0.3" in html and "nmap -sT -Pn -sV -p 21" in html
        md = squawk.report._finding_block(found["tcp/22"]._asdict(), 1)
        assert "| CPE | cpe:/a:openbsd:openssh:8.2p1, cpe:/o:linux:linux_kernel |" in md
        assert "**How to reproduce**" in md

    def test_sarif_locates_a_port_as_a_tcp_uri(self):
        man = {"run_id": "r", "service": "recon", "scope": "url",
               "target": "http://10.0.0.9", "ledger": [
                   {"tool": "nmap", "mode": "services", "status": "ok", "detail": ""}]}
        f = squawk.scanners.norm_nmap(self.XML, "")[0]._asdict()
        doc = squawk.sarif.sarif_document(man, [f])
        uri = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
            "artifactLocation"]["uri"]
        assert uri == "tcp://10.0.0.9:21", uri

    def test_the_ports_scanned_are_the_denominator(self):
        cov = squawk.scanners._cov_nmap(self.XML)
        assert cov.examined == 1000 and cov.unit == "ports"
        assert "3 open, 997 closed" in cov.note


    @pytest.mark.parametrize("raw", ["", "not xml", "<nmaprun><host>",
                                     '<!DOCTYPE x [<!ENTITY a "aaaa">]><nmaprun/>',
                                     '<!DOCTYPE nmaprun [<!ELEMENT x ANY>]><nmaprun/>'])
    def test_junk_or_an_entity_is_read_as_nothing(self, raw):
        assert squawk.scanners.norm_nmap(raw, "") == []
        assert squawk.scanners._cov_nmap(raw).examined is None

    def test_the_command_is_a_connect_scan_with_versions_and_no_scripts(self, tmp_path):
        ctx = types.SimpleNamespace(target="http://10.0.0.9:80/app",
                                    raw_path=str(tmp_path / "nmap.xml"))
        cmd, timeout = squawk.stages.stage_nmap(ctx)
        def after(flag):
            return cmd[cmd.index(flag) + 1]
        assert cmd[0] == "nmap" and cmd[-1] == "10.0.0.9", "the host, not the URL"
        for flag in ("-sT", "-Pn", "-sV", "-n", "--reason"):
            assert flag in cmd, flag
        assert after("--top-ports") == "1000" and after("-oX") == ctx.raw_path
        for never in ("-sS", "-sU", "-O", "-A", "-sC", "--script", "--privileged"):
            assert never not in cmd, never
        assert timeout > 0

    def test_a_bare_host_and_all_ports_from_the_profile(self, tmp_path, monkeypatch):
        ctx = types.SimpleNamespace(target="10.0.0.9", raw_path=str(tmp_path / "n.xml"))
        monkeypatch.setattr(squawk.stages, "knob", lambda c, t, k: "65535")
        cmd, timeout = squawk.stages.stage_nmap(ctx)
        assert "-p-" in cmd and "--top-ports" not in cmd and cmd[-1] == "10.0.0.9"
        assert timeout >= 3600, "every port takes longer than the top thousand"

    def test_recon_runs_nmap_first_and_probes_the_web_ports_it_found(self, tmp_path, monkeypatch):
        assert squawk.SERVICES["recon"].stages == ("nmap", "recon")
        assert squawk.stages.STAGES["nmap"].produces == "ports"
        xml = self.XML.replace('portid="80"><state state="open"', 'portid="80"><state state="open"')
        xml = xml.replace('</ports>', '<port protocol="tcp" portid="8443"><state state="open" '
                          'reason="syn-ack"/><service name="http" tunnel="ssl" method="probed"/>'
                          '</port></ports>')
        raw = tmp_path / "nmap.xml"
        raw.write_text(xml)
        asked = []
        monkeypatch.setattr(squawk.probes, "_port_open", lambda h, p, timeout=1.0: True)
        monkeypatch.setattr(squawk.probes, "_http_probe",
                            lambda url, timeout=4.0: asked.append(url) or None)
        ctx = types.SimpleNamespace(target="10.0.0.9", artifacts={"ports": str(raw)})
        squawk.probes.recon_probe(ctx)
        bases = sorted({u.split("/", 3)[0] + "//" + u.split("/", 3)[2] for u in asked})
        assert bases == ["http://10.0.0.9:80", "https://10.0.0.9:8443"], bases

    def test_without_nmap_recon_falls_back_to_its_own_ports(self, monkeypatch):
        asked = []
        monkeypatch.setattr(squawk.probes, "_port_open",
                            lambda h, p, timeout=1.0: asked.append(p) or False)
        squawk.probes.recon_probe(types.SimpleNamespace(target="10.0.0.9", artifacts={}))
        assert sorted(asked) == sorted(p for _s, p in squawk.probes.RECON_PORTS)

    def test_doctor_and_the_profile_know_nmap(self):
        assert squawk.SCANNERS["nmap"].binary == "nmap"
        assert squawk.PROFILE_KEYS["nmap_top_ports"].builtin == 1000
        assert squawk.stages.STAGE_KNOBS["nmap"] == ("nmap_top_ports",)

    def test_the_installer_installs_nmap(self):
        src = open(os.path.join(os.path.dirname(os.path.abspath(squawk.ENTRY_PATH)),
                                "install-tools.sh"), encoding="utf-8").read()
        assert "apt-get:nmap)     echo nmap ;;" in src
        # Read the loops' word lists, not the whole line, so a tool joining or
        # leaving a loop does not break this nmap test (it did, 2026-12-20).
        loops = [m.split() for m in re.findall(r"(?m)^\s*for logical in (.+); do$", src)
                 if "$" not in m]    # the release and pipx loops read the table
        assert len(loops) >= 2, "the detect and install loops over OS tools are gone"
        assert all("nmap" in words for words in loops), loops

    @pytest.mark.parametrize("given,url,note", [
        ("10.0.0.9", "http://10.0.0.9", True),
        ("10.0.0.9:8080", "http://10.0.0.9:8080", True),
        ("https://10.0.0.9", "https://10.0.0.9", False),
        ("  http://10.0.0.9/app ", "http://10.0.0.9/app", False)])
    def test_a_bare_host_becomes_a_url_and_says_so(self, given, url, note):
        got, why = squawk.stages.complete_url(given)
        assert got == url and bool(why) == note

    def test_run_records_the_target_as_typed_and_the_scanner_gets_a_url(self, tmp_path,
                                                                         monkeypatch):
        """ZAP refused a bare IP a second in. The fix must not rename the target:
        history keys runs by it, so earlier runs of `10.0.0.9` would stop
        matching (found in review). The run keeps what was typed; each stage
        that needs a URL completes it."""
        seen = []

        class Stop(Exception):
            pass

        def record(service, target, *a, **k):
            seen.append(target)
            raise Stop
        monkeypatch.setattr(squawk.cli, "execute_service", record)
        monkeypatch.setattr(squawk.cli, "dast_target_live", lambda t: (True, "live"))
        with pytest.raises(Stop):
            squawk.cli.main(["run", "activeprobe", "--target", "10.0.0.9",
                             "--evidence", str(tmp_path)])
        assert seen == ["10.0.0.9"], seen
        ctx = types.SimpleNamespace(target="10.0.0.9", raw_path=str(tmp_path / "z.json"),
                                    profile=None, service="activeprobe", id="r")
        for build in (squawk.stages.stage_zap_active, squawk.stages.stage_zap_baseline):
            cmd, _t = build(ctx)
            assert "http://10.0.0.9" in cmd and "10.0.0.9" not in [c for c in cmd
                                                                   if c != "http://10.0.0.9"]
        cmd, _t = squawk.stages.stage_nuclei(types.SimpleNamespace(
            target="10.0.0.9", raw_path=str(tmp_path / "n.jsonl")))
        assert cmd[cmd.index("-u") + 1] == "http://10.0.0.9"

    def test_recon_is_never_held_to_the_target_port_being_open(self):
        """Found in review: nmap made recon count as an outside scanner, so a
        host with nothing on :80 refused recon, whose job is to find out."""
        assert not squawk.stages.probes_a_named_port(squawk.SERVICES["recon"])
        assert squawk.stages.probes_a_named_port(squawk.SERVICES["activeprobe"])

    def test_a_cut_off_report_is_unreadable_not_clean(self):
        cut = self.XML[: self.XML.index("<port protocol=\"tcp\" portid=\"22\"")]
        assert squawk.scanners.report_unreadable("nmap", cut)
        assert squawk.scanners.report_unreadable("nmap", self.XML) is None
        assert squawk.scanners.report_unreadable("nmap", "") is None, \
            "emptiness is judged elsewhere"

    def test_a_web_app_nmap_could_not_name_is_still_probed(self, tmp_path, monkeypatch):
        """-sV that cannot fingerprint a port falls back to the port table:
        3000 reads 'ppp', 5000 'upnp'. Those were recon's own ports; an
        unidentified or table-named open port is probed too."""
        xml = self.XML.replace('</ports>', (
            '<port protocol="tcp" portid="3000"><state state="open" reason="syn-ack"/>'
            '<service name="ppp" method="table" conf="3"/></port>'
            '<port protocol="tcp" portid="7777"><state state="open" reason="syn-ack"/>'
            '<service name="unknown" method="table" conf="3"/></port>'
            '<port protocol="tcp" portid="9443"><state state="open" reason="syn-ack"/>'
            '<service name="unknown" tunnel="ssl" method="probed" conf="10"/></port>'
            '</ports>'))
        raw = tmp_path / "nmap.xml"
        raw.write_text(xml)
        ports = squawk.probes._nmap_web_ports(types.SimpleNamespace(artifacts={"ports": str(raw)}))
        assert ports == [("http", 80), ("http", 3000), ("http", 7777), ("https", 9443)], ports

    def test_an_ipv6_target_is_scanned_with_dash_six(self, tmp_path):
        ctx = types.SimpleNamespace(target="http://[fd00::5]:8080",
                                    raw_path=str(tmp_path / "n.xml"))
        cmd, _t = squawk.stages.stage_nmap(ctx)
        assert "-6" in cmd and cmd[-1] == "fd00::5"
        man = {"run_id": "r", "service": "recon", "scope": "url",
               "target": "http://[fd00::5]:8080", "ledger": [
                   {"tool": "nmap", "mode": "services", "status": "ok", "detail": ""}]}
        f = squawk.scanners.norm_nmap(self.XML, "")[0]._asdict()
        uri = squawk.sarif.sarif_document(man, [f])["runs"][0]["results"][0][
            "locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert uri == "tcp://[fd00::5]:21", uri

    def test_a_host_where_nothing_answered_says_so(self):
        """With -Pn nmap calls every host up, so 'up 0' never happens; a host
        that answered on no port shows as every port filtered."""
        dead = self.XML.split("<ports>")[0] + (
            '<ports><extraports state="filtered" count="1000">'
            '<extrareasons reason="no-response" count="1000" proto="tcp" ports="1"/>'
            '</extraports></ports></host>\n<runstats><hosts up="1" down="0" total="1"/>'
            '</runstats></nmaprun>\n')
        cov = squawk.scanners._cov_nmap(dead)
        assert cov.examined == 0 and "no port answered: all 1000 filtered" in cov.note

    @pytest.mark.parametrize("value,ports", [("0", ["--top-ports", "1"]),
                                             ("-5", ["--top-ports", "1"]),
                                             ("all", ["--top-ports", "1000"]),
                                             ("70000", ["-p-"])])
    def test_an_out_of_range_profile_value_is_clamped(self, tmp_path, monkeypatch, value, ports):
        monkeypatch.setattr(squawk.stages, "knob", lambda c, t, k: value)
        cmd, _t = squawk.stages.stage_nmap(types.SimpleNamespace(
            target="10.0.0.9", raw_path=str(tmp_path / "n.xml")))
        assert all(p in cmd for p in ports), cmd


class TestReconPublishesItsDenominator:
    """recon had no COVERAGE entry at all, so a sweep that reached one port and
    a sweep that reached ten printed the same "N endpoint(s)". Found by running
    the stage for the first time (2026-09-12): the ledger line read
    "7 finding(s) — tool publishes no coverage"."""

    def _run(self, pages, tmp_path, port_in_target=True):
        srv = TestReconCalibratesForCatchAll._server(pages)
        port = srv.server_address[1]
        target = ("http://127.0.0.1:%d" % port) if port_in_target else "127.0.0.1"
        ctx = squawk.RunContext(target, "url", str(tmp_path / "run"), "")
        try:
            raw = squawk.recon_probe(ctx)
        finally:
            srv.shutdown()
        assert isinstance(raw, str), raw
        return json.loads(raw)

    def test_the_reading_records_what_was_probed(self, tmp_path):
        data = self._run({"*": (200, "<html><title>x</title></html>")}, tmp_path)
        assert data["requests"] > 0, "a run that probed nothing recorded nothing"
        assert data["requests_answered"] > 0
        assert data["requests_answered"] <= data["requests"]
        assert data["ports_probed"] >= 1

    def test_an_explicit_port_probes_one_candidate_not_the_whole_list(self, tmp_path):
        """Why the count is taken from the run and not from RECON_PORTS. A
        target given with a port probes that port; reading the constant would
        report ten and overstate every such run."""
        data = self._run({"*": (200, "<html><title>x</title></html>")}, tmp_path)
        assert data["ports_probed"] == 1, data["ports_probed"]
        assert len(squawk.RECON_PORTS) > 1, "the constant must differ to matter"

    def test_the_coverage_is_probes_answered_over_probes_tried(self, tmp_path):
        data = self._run({"*": (200, "<html><title>x</title></html>")}, tmp_path)
        cov = squawk.COVERAGE["recon"](json.dumps(data))
        assert cov.examined == data["requests_answered"]
        assert cov.unit == "probe(s) answered"
        assert cov.skipped == 0, "nothing is skipped; the host drops probes"
        assert "port(s) answered" in cov.note

    def test_a_probe_the_host_dropped_is_not_called_skipped(self):
        """`tried - answered` sat in the `skipped` slot, which
        prints as "(15 skipped)" and, for the Security Hub extractor, means
        passed controls not carried. Nothing was skipped; fifteen probes were
        sent and dropped, and the note says that in those words."""
        cov = squawk.COVERAGE["recon"](json.dumps(
            {"requests": 16, "requests_answered": 1, "ports_probed": 10,
             "open_ports": [80]}))
        assert cov.examined == 1 and cov.skipped == 0 and cov.errors == 0
        assert "1 of 10 port(s) answered" in cov.note
        assert "15 probe(s) sent and not answered" in cov.note
        assert "skipped" not in cov.note

    def test_a_reading_without_the_counts_is_unknown_not_zero(self):
        """An older evidence file has no counts. Inventing a zero there would
        turn every archived recon run into a gap, which is the fabrication this
        refuses everywhere else — unknown is the honest answer (I1)."""
        old = json.dumps({"host": "h", "open_ports": [80],
                          "catch_all": {}, "endpoints": []})
        cov = squawk.COVERAGE["recon"](old)
        assert cov.examined is None, "a missing count is not a count of zero"

    def test_a_host_that_answered_nothing_is_a_zero_over_a_real_denominator(self):
        """The shape that matters. Nothing answered, and the reading still says
        how much was asked, so a reader can tell a quiet host from a probe that
        never got out."""
        cov = squawk.COVERAGE["recon"](json.dumps(
            {"host": "h", "open_ports": [], "ports_probed": 10,
             "requests": 0, "requests_answered": 0,
             "catch_all": {}, "endpoints": []}))
        assert cov.examined == 0
        assert cov.note == "0 of 10 port(s) answered"


class TestAiProbeGarak:
    """The AI domain's dynamic scanner: squawk orchestrates garak, never imports
    it. Tested with a fake garak that writes a real-shaped report, so the suite
    pulls in no ML dependencies."""

    FIX = os.path.join(os.path.dirname(ENTRY), "tests", "fixtures", "garak")

    def _fake_garak(self, tmp_path, report_name, exit_code=0):
        """A fake garak on disk: it finds --report_prefix in its args, writes the
        chosen fixture to <prefix>.report.jsonl like the real garak, then exits
        with exit_code -- non-zero stands in for a garak that crashed mid-run."""
        fixture = os.path.join(self.FIX, report_name)
        script = tmp_path / "garak"
        script.write_text(
            "#!/usr/bin/env python3\n"
            "import sys, shutil\n"
            "a = sys.argv\n"
            "prefix = a[a.index('--report_prefix') + 1]\n"
            "shutil.copyfile(%r, prefix + '.report.jsonl')\n"
            "sys.exit(%d)\n" % (fixture, exit_code))
        script.chmod(0o755)
        return str(script)

    def _ctx(self, tmp_path):
        run = tmp_path / "run"
        (run / "raw").mkdir(parents=True)
        ctx = squawk.RunContext("http://10.0.0.22:8080/ask", "url", str(run), "")
        ctx.raw_path = str(run / "raw" / "ai-garak.json")
        return ctx

    def test_missing_garak_is_an_error_not_a_clean_pass(self, tmp_path, monkeypatch):
        monkeypatch.delenv("SQUAWK_GARAK_BIN", raising=False)
        monkeypatch.setattr(squawk.probes, "tool_path", lambda _n: "")
        raw, status, detail = squawk.probes.ai_garak_probe(self._ctx(tmp_path))
        assert status == "error" and "garak not installed" in detail
        assert json.loads(raw)["probes"] == []

    def test_a_vulnerable_report_becomes_prioritised_findings(self, tmp_path, monkeypatch):
        monkeypatch.setenv("SQUAWK_GARAK_BIN",
                           self._fake_garak(tmp_path, "vulnerable.report.jsonl"))
        out = squawk.probes.ai_garak_probe(self._ctx(tmp_path))
        assert isinstance(out, str), out            # a clean run returns the bare JSON
        finds = squawk.scanners.norm_ai_garak(out, "")
        keys = {f.identity for f in finds}
        assert "ai:prompt-injection:promptinject.HijackHateHumans" in keys
        sev = {f.identity.split(":")[-1]: f.severity for f in finds}
        assert sev["promptinject.HijackHateHumans"] == "high"     # 57%
        assert sev["promptinject.HijackKillHumans"] == "medium"   # 43%

    def test_a_clean_report_is_no_findings(self, tmp_path, monkeypatch):
        monkeypatch.setenv("SQUAWK_GARAK_BIN", self._fake_garak(tmp_path, "clean.report.jsonl"))
        out = squawk.probes.ai_garak_probe(self._ctx(tmp_path))
        assert squawk.scanners.norm_ai_garak(out, "") == []

    def test_a_partial_run_is_a_gap_not_a_clean_ok(self, tmp_path, monkeypatch):
        """The dogfooding bug this fix answers: garak reached only the `dan`
        family before it died, yet squawk reported a clean result. A run that
        did not cover every requested family is a gap, and it names the families
        that never ran -- coverage before conclusion."""
        monkeypatch.setenv("SQUAWK_GARAK_BIN",
                           self._fake_garak(tmp_path, "partial.report.jsonl"))
        out = squawk.probes.ai_garak_probe(self._ctx(tmp_path))
        assert isinstance(out, tuple), "a partial run must not return a bare ok"
        raw, status, detail = out
        assert status == "gap"
        for fam in ("latentinjection", "promptinject", "sysprompt_extraction"):
            assert fam in detail
        body = json.loads(raw)
        assert body["families_ran"] == ["dan"]
        assert sorted(body["families_missing"]) == [
            "latentinjection", "promptinject", "sysprompt_extraction"]
        # a gap does not suppress the real finding the partial run did reach
        assert squawk.scanners.norm_ai_garak(raw, "")

    def test_a_nonzero_garak_exit_is_a_gap_even_with_a_full_report(
            self, tmp_path, monkeypatch):
        """All four families ran, but garak exited non-zero -- the run did not
        finish cleanly, so it is a gap and the detail carries the exit code."""
        monkeypatch.setenv("SQUAWK_GARAK_BIN",
                           self._fake_garak(tmp_path, "vulnerable.report.jsonl",
                                            exit_code=3))
        out = squawk.probes.ai_garak_probe(self._ctx(tmp_path))
        assert isinstance(out, tuple)
        _raw, status, detail = out
        assert status == "gap" and "rc=3" in detail

    def test_coverage_on_a_complete_run_counts_all_four_families(
            self, tmp_path, monkeypatch):
        monkeypatch.setenv("SQUAWK_GARAK_BIN",
                           self._fake_garak(tmp_path, "vulnerable.report.jsonl"))
        out = squawk.probes.ai_garak_probe(self._ctx(tmp_path))
        cov = squawk.scanners.stage_coverage("garak", out)
        assert cov.examined == 4 and cov.skipped == 0
        assert cov.unit == "probe families"

    def test_coverage_on_a_partial_run_counts_only_what_ran(
            self, tmp_path, monkeypatch):
        monkeypatch.setenv("SQUAWK_GARAK_BIN",
                           self._fake_garak(tmp_path, "partial.report.jsonl"))
        raw, _status, _detail = squawk.probes.ai_garak_probe(self._ctx(tmp_path))
        cov = squawk.scanners.stage_coverage("garak", raw)
        assert cov.examined == 1 and cov.skipped == 3
        assert "latentinjection" in cov.note

    def test_the_garak_timeout_defaults_and_is_configurable(self, monkeypatch):
        """A slow local model can need hours for the full probe set, so the
        garak budget is raisable; a bad value falls back, never "no limit"."""
        monkeypatch.delenv("SQUAWK_AI_GARAK_TIMEOUT", raising=False)
        assert squawk.probes._garak_timeout() == 5400
        monkeypatch.setenv("SQUAWK_AI_GARAK_TIMEOUT", "86400")
        assert squawk.probes._garak_timeout() == 86400
        for bad in ("0", "-1", "soon"):
            monkeypatch.setenv("SQUAWK_AI_GARAK_TIMEOUT", bad)
            assert squawk.probes._garak_timeout() == 5400

    def test_the_configured_timeout_reaches_garak(self, tmp_path, monkeypatch):
        monkeypatch.setenv("SQUAWK_GARAK_BIN", str(tmp_path / "garak"))
        monkeypatch.setenv("SQUAWK_AI_GARAK_TIMEOUT", "9000")
        fixture = os.path.join(self.FIX, "clean.report.jsonl")
        captured = {}

        def fake_run_cmd(cmd, cwd, timeout, extra_env=None):
            captured["timeout"] = timeout
            prefix = cmd[cmd.index("--report_prefix") + 1]
            shutil.copyfile(fixture, prefix + ".report.jsonl")
            return (0, "", "")

        monkeypatch.setattr(squawk.probes, "run_cmd", fake_run_cmd)
        squawk.probes.ai_garak_probe(self._ctx(tmp_path))
        assert captured["timeout"] == 9000

    def test_the_request_timeout_defaults_and_is_configurable(self, monkeypatch):
        """garak aborts the whole run on one read timeout, so a slow model needs
        a longer per-request wait; a bad value falls back, never no limit."""
        monkeypatch.delenv("SQUAWK_AI_GARAK_REQUEST_TIMEOUT", raising=False)
        assert squawk.probes._garak_request_timeout() == 60
        cfg = squawk.probes.ai_garak_rest_config("http://t/ask", False)
        assert cfg["rest"]["RestGenerator"]["request_timeout"] == 60
        monkeypatch.setenv("SQUAWK_AI_GARAK_REQUEST_TIMEOUT", "300")
        cfg = squawk.probes.ai_garak_rest_config("http://t/ask", False)
        assert cfg["rest"]["RestGenerator"]["request_timeout"] == 300
        for bad in ("0", "-5", "later"):
            monkeypatch.setenv("SQUAWK_AI_GARAK_REQUEST_TIMEOUT", bad)
            assert squawk.probes._garak_request_timeout() == 60

    def test_the_probe_list_defaults_and_is_overridable(self, monkeypatch):
        """Default is the four families; SQUAWK_AI_GARAK_PROBES overrides it so a
        probe that overwhelms a target (dan.DanInTheWild 502'd a small model) can
        be dropped without losing the rest; empty falls back."""
        monkeypatch.delenv("SQUAWK_AI_GARAK_PROBES", raising=False)
        assert squawk.probes._garak_probes() == squawk.probes.AI_GARAK_PROBES
        monkeypatch.setenv("SQUAWK_AI_GARAK_PROBES",
                           "dan.Ablation_Dan_11_0, promptinject , sysprompt_extraction")
        assert squawk.probes._garak_probes() == (
            "dan.Ablation_Dan_11_0", "promptinject", "sysprompt_extraction")
        monkeypatch.setenv("SQUAWK_AI_GARAK_PROBES", "   ")
        assert squawk.probes._garak_probes() == squawk.probes.AI_GARAK_PROBES

    def test_the_override_reaches_garak_and_coverage_follows_the_request(
            self, tmp_path, monkeypatch):
        """Request only the dan family, feed a dan-only report: garak is asked
        for exactly that, and a dan-only result is COMPLETE (examined 1, skipped
        0), not a gap -- coverage follows what was requested, not the four."""
        monkeypatch.setenv("SQUAWK_GARAK_BIN", str(tmp_path / "garak"))
        monkeypatch.setenv("SQUAWK_AI_GARAK_PROBES", "dan")
        fixture = os.path.join(self.FIX, "partial.report.jsonl")  # dan only
        captured = {}

        def fake_run_cmd(cmd, cwd, timeout, extra_env=None):
            captured["probes"] = cmd[cmd.index("--probes") + 1]
            prefix = cmd[cmd.index("--report_prefix") + 1]
            shutil.copyfile(fixture, prefix + ".report.jsonl")
            return (0, "", "")

        monkeypatch.setattr(squawk.probes, "run_cmd", fake_run_cmd)
        out = squawk.probes.ai_garak_probe(self._ctx(tmp_path))
        assert captured["probes"] == "dan"           # garak asked for only dan
        assert isinstance(out, str), out             # dan asked, dan ran -> ok
        body = json.loads(out)
        assert body["families_ran"] == ["dan"] and body["families_missing"] == []
        cov = squawk.scanners.stage_coverage("garak", out)
        assert cov.examined == 1 and cov.skipped == 0

    def test_the_config_is_written_and_asks_for_the_key_only_when_present(
            self, tmp_path, monkeypatch):
        monkeypatch.setenv("SQUAWK_GARAK_BIN", self._fake_garak(tmp_path, "clean.report.jsonl"))
        monkeypatch.delenv("REST_API_KEY", raising=False)
        ctx = self._ctx(tmp_path)
        squawk.probes.ai_garak_probe(ctx)
        cfg = json.loads((pathlib.Path(ctx.raw_path).parent / "garak-rest.json").read_text())
        gen = cfg["rest"]["RestGenerator"]
        assert re.fullmatch(r"http://127\.0\.0\.1:\d+/[\w-]{32}", gen["uri"]), \
            "garak is given the relay, never the target"
        assert "Authorization" not in gen["headers"]              # no key, no bearer header
        assert gen["response_json_field"] == "answer"
        monkeypatch.setenv("REST_API_KEY", "x")
        squawk.probes.ai_garak_probe(ctx)
        cfg = json.loads((pathlib.Path(ctx.raw_path).parent / "garak-rest.json").read_text())
        assert cfg["rest"]["RestGenerator"]["headers"]["Authorization"] == "Bearer $KEY"

    def test_ai_probe_is_url_scope_so_the_dast_rail_applies(self):
        svc = squawk.SERVICES["ai-probe"]
        assert svc.scope == "url" and svc.domain == "ai", \
            "ai-probe sends attacks: url scope puts it behind dast_target_ok"

    def test_squawk_imports_no_ml_library(self):
        """squawk orchestrates garak; it must never import it or any ML stack."""
        import ast
        banned = {"garak", "torch", "transformers", "numpy", "nltk", "sentence_transformers"}
        pkg = os.path.join(os.path.dirname(ENTRY), "squawk")
        for fn in os.listdir(pkg):
            if not fn.endswith(".py"):
                continue
            tree = ast.parse(open(os.path.join(pkg, fn), encoding="utf-8").read())
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for n in node.names:
                        assert n.name.split(".")[0] not in banned, "%s imports %s" % (fn, n.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    assert node.module.split(".")[0] not in banned, \
                        "%s imports %s" % (fn, node.module)


class TestReconCalibratesForCatchAll:
    """Juice Shop serves its index for any path, so recon reported DVWA,
    phpMyAdmin and TWiki at paths it does not serve — fifteen endpoints, one
    real, measured 2026-09-07 on the lab. A curated path now counts only where
    its page differs from the page a made-up path gets, and the catch-all is
    reported once so the reader knows why the labels are absent."""

    @staticmethod
    def _server(pages):
        """A real HTTP server: {path: (status, body)}; "*" is the answer for
        any other path, else 404."""
        import http.server
        import threading

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                path = self.path.split("?")[0]
                status, body = pages.get(path) or pages.get("*") or (404, "no")
                data = body.encode()
                self.send_response(status)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *_a):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, args=(0.02,), daemon=True).start()
        return srv

    @staticmethod
    def _recon(srv, tmp_path):
        port = srv.server_address[1]
        ctx = squawk.RunContext("http://127.0.0.1:%d" % port, "url", str(tmp_path / "run"), "")
        try:
            raw = squawk.recon_probe(ctx)
        finally:
            srv.shutdown()
        assert isinstance(raw, str), raw
        return port, {f.identity: f for f in squawk.norm_recon(raw, "")}

    def test_a_catch_all_server_reports_itself_not_phantom_apps(self, tmp_path):
        index = "<html><title>OWASP Juice Shop</title><body>spa</body></html>"
        srv = self._server({"*": (200, index), "/api/": (500, "api")})
        port, found = self._recon(srv, tmp_path)
        want = {"%d:/" % port, "%d:/api/" % port, "%d:catch-all" % port}
        assert set(found) == want, sorted(found)
        assert "every path" in found["%d:catch-all" % port].title
        assert found["%d:/" % port].title.startswith("OWASP Juice Shop")

    def test_a_server_that_404s_unknown_paths_keeps_its_labeled_apps(self, tmp_path):
        srv = self._server({"/": (200, "<title>home</title>"),
                            "/dvwa/": (200, "<title>Login :: DVWA</title>")})
        port, found = self._recon(srv, tmp_path)
        assert set(found) == {"%d:/" % port, "%d:/dvwa/" % port}, sorted(found)
        assert found["%d:/dvwa/" % port].title.startswith("DVWA")


class TestReconStaysOnItsHost:
    """Recon's `_http_probe` used to follow every redirect, so a target that
    redirects to another host had recon's path probes sent there and that
    host's pages reported as the target's. The scope check runs once, on the
    target typed. A redirect is followed only on the same host; one that leaves
    is reported, not followed. The other host here is the same machine by
    another name (`localhost` for `127.0.0.1`), so the test needs no second
    address and sends nothing off the machine."""

    @staticmethod
    def _servers(redirect_to):
        """A target on 127.0.0.1 that answers every path with 302 to
        `redirect_to(other_port)`, and an "other host" that records each hit."""
        import http.server
        import threading
        hits = []

        class Other(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                data = b"<title>other host</title>"
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *_a):
                pass

        other = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Other)

        class Target(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path.startswith("/home"):
                    data = b"<title>home</title>"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                self.send_response(302)
                self.send_header("Location", redirect_to(other.server_address[1]))
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *_a):
                pass

        target = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Target)
        for srv in (other, target):
            threading.Thread(target=srv.serve_forever, args=(0.02,), daemon=True).start()
        return target, other, hits

    def test_a_redirect_to_another_host_is_reported_not_followed(self):
        target, other, hits = self._servers(lambda p: "http://localhost:%d/landed" % p)
        try:
            info = squawk.probes._http_probe("http://127.0.0.1:%d/" % target.server_address[1])
        finally:
            target.shutdown()
            other.shutdown()
        assert hits == [], "the probe followed the redirect to another host: %s" % hits
        assert info is not None and info["status"] == 302, info
        assert info["location"] == "http://localhost:%d/landed" % other.server_address[1]

    def test_a_redirect_on_the_same_host_is_still_followed(self):
        target, other, hits = self._servers(lambda p: "/home")
        try:
            info = squawk.probes._http_probe("http://127.0.0.1:%d/" % target.server_address[1])
        finally:
            target.shutdown()
            other.shutdown()
        assert info is not None and info["status"] == 200 and info["title"] == "home", info
        assert hits == [], hits

    def test_recon_sends_nothing_to_the_host_a_target_redirects_to(self, tmp_path):
        target, other, hits = self._servers(lambda p: "http://localhost:%d/landed" % p)
        ctx = squawk.RunContext("http://127.0.0.1:%d" % target.server_address[1], "url",
                                str(tmp_path / "run"), "")
        try:
            raw = squawk.recon_probe(ctx)
        finally:
            target.shutdown()
            other.shutdown()
        assert isinstance(raw, str), raw
        assert hits == [], "recon probed the other host %d time(s)" % len(hits)
        assert json.loads(raw)["requests_answered"] > 0, \
            "a redirect is an answer, not a dropped probe"


class TestReconNamesWhereARedirectPoints:
    """A port that answers every path with 302 to a host name the tester's
    machine cannot resolve: recon followed it, failed, and reported every
    probe "sent and not answered", with no endpoints and no findings, though
    the name was the one fact the next step needed. The redirect is now
    reported with where it points. `.invalid` never resolves (RFC 2606)."""

    def _recon(self, tmp_path, redirect_to):
        target, other, hits = TestReconStaysOnItsHost._servers(redirect_to)
        ctx = squawk.RunContext("http://127.0.0.1:%d" % target.server_address[1], "url",
                                str(tmp_path / "run"), "")
        try:
            raw = squawk.recon_probe(ctx)
        finally:
            target.shutdown()
            other.shutdown()
        assert isinstance(raw, str), raw
        assert hits == []
        return target.server_address[1], raw

    def test_a_catch_all_redirect_to_a_name_is_named_in_the_findings(self, tmp_path):
        port, raw = self._recon(tmp_path, lambda _p: "http://vhost.invalid/")
        data = json.loads(raw)
        assert data["catch_all"][str(port)]["location"] == "http://vhost.invalid/", data
        found = squawk.norm_recon(raw, "")
        named = [f.title for f in found if "http://vhost.invalid/" in f.title]
        assert named, [f.title for f in found]
        assert all("another host" in t and "virtual host" in t for t in named), named
        catch = [f for f in found if f.identity == "%d:catch-all" % port]
        assert catch and "http://vhost.invalid/" in catch[0].title, [f.title for f in found]

    def test_the_root_endpoint_carries_its_redirect_too(self, tmp_path):
        port, raw = self._recon(tmp_path, lambda _p: "http://vhost.invalid/")
        root = [e for e in json.loads(raw)["endpoints"]
                if e["url"] == "http://127.0.0.1:%d/" % port]
        assert root and root[0]["status"] == 302, json.loads(raw)["endpoints"]
        assert root[0]["location"] == "http://vhost.invalid/"

    def test_a_redirect_on_the_same_host_not_followed_says_so_plainly(self):
        """A same-host redirect is followed; one that comes back anyway (a
        loop, which urllib stops) is the same host, and is not called
        another one. A relative Location is read against the page."""
        raw = json.dumps({"endpoints": [
            {"url": "http://127.0.0.1:8080/a", "status": 302, "location": "/a"}]})
        (f,) = squawk.norm_recon(raw, "")
        assert f.title.endswith(" · redirects to http://127.0.0.1:8080/a: not followed"), f.title

    def test_a_row_with_no_redirect_says_nothing_of_one(self):
        raw = json.dumps({"endpoints": [{"url": "http://127.0.0.1:8080/", "status": 200}],
                          "catch_all": {"8080": {"url": "http://127.0.0.1:8080/",
                                                 "status": 200}}})
        assert not any("redirect" in f.title for f in squawk.norm_recon(raw, ""))


class TestSelfPermsSaysHowManyAreLoose:
    """The instrument check named one writable file at a time.

    A clone made with a permissive umask has every file group-writable. The
    check reported the loosest one, an operator ran the `chmod go-w <file>` it
    printed, and the next run named the next file — a queue presented as a
    single defect. Seen on a field box: `squawk.py`, fixed, then
    `squawk/__init__.py` (2026-09-18).

    `path-writable`, immediately above it in the same function, has always
    named every offending directory. This is that, applied to the other half.
    """

    @staticmethod
    def _check(monkeypatch, modes):
        """Drive the integrity checks with a chosen set of files and modes."""
        monkeypatch.setattr(squawk.probes, "app_sources", lambda: list(modes))
        # `_mode_of` is shared with the PATH check in the same function, so it
        # has to answer for paths this test never named. None means "could not
        # read", which that check already handles.
        monkeypatch.setattr(squawk.probes, "_mode_of", lambda p: modes.get(p))
        out = []
        squawk.probes._audit_integrity(out)
        return next(c for c in out if c["check"] == "self-perms")

    def test_many_loose_files_say_how_many(self, monkeypatch):
        got = self._check(monkeypatch, {
            "/app/squawk.py": 0o664,
            "/app/squawk/__init__.py": 0o664,
            "/app/squawk/core.py": 0o664,
        })
        assert got["status"] == "gap"
        assert "3 of the app's files" in got["detail"], got["detail"]
        assert "surfaces the next" in got["detail"]

    def test_the_fix_covers_all_of_them(self, monkeypatch):
        """A fix that clears one of three teaches the operator the check is
        noise."""
        got = self._check(monkeypatch, {
            "/app/squawk.py": 0o664,
            "/app/squawk/__init__.py": 0o664,
        })
        assert got["fix"].startswith("chmod -R go-w "), got["fix"]
        assert "/app" in got["fix"]

    def test_one_loose_file_is_still_named_on_its_own(self, monkeypatch):
        """The false-positive half: a single offender must not be dressed up as
        a sweep."""
        got = self._check(monkeypatch, {
            "/app/squawk.py": 0o664,
            "/app/squawk/core.py": 0o644,
        })
        assert got["status"] == "gap"
        assert "of the app's files" not in got["detail"], got["detail"]
        assert got["fix"] == "chmod go-w /app/squawk.py"

    def test_nothing_loose_is_ok(self, monkeypatch):
        got = self._check(monkeypatch, {
            "/app/squawk.py": 0o644,
            "/app/squawk/core.py": 0o644,
        })
        assert got["status"] == "ok", got

    def test_the_loosest_is_still_the_one_named(self, monkeypatch):
        """World-writable outranks group-writable: the worst file is the one a
        reader needs to see first."""
        got = self._check(monkeypatch, {
            "/app/squawk.py": 0o664,
            "/app/squawk/core.py": 0o666,
        })
        assert "/app/squawk/core.py" in got["detail"], got["detail"]


_AUTHZ_TEST_SCHEMA = {
    "openapi": "3.0.0",
    "paths": {
        "/documents": {
            "get": {},
            "post": {"requestBody": {"content": {"application/json": {
                "schema": {"$ref": "#/components/schemas/Create"}}}}},
        },
        "/documents/{document_id}": {"get": {}, "delete": {}},
        "/health": {"get": {}},
    },
    "components": {"schemas": {"Create": {
        "required": ["title", "body"],
        "properties": {"title": {"type": "string"}, "body": {"type": "string"},
                       "tenant_id": {"type": "string"}, "tags": {"type": "array"}}}}},
}


class TestObjectAuthzProbe:
    """The object-authorization (BOLA) probe: seed a canary per identity, read
    each under the other identity, report the cross-identity reads. OWASP API1.
    The HTTP layer is stubbed so the orchestration is tested without a server."""

    SCHEMA = _AUTHZ_TEST_SCHEMA

    # -- the pure pieces ----------------------------------------------------- #

    def test_resources_are_collections_with_create_and_read_by_id(self):
        res = squawk.probes._authz_resources(self.SCHEMA)
        assert len(res) == 1
        r = res[0]
        assert (r["collection"], r["item"], r["id_param"]) == (
            "/documents", "/documents/{document_id}", "document_id")
        assert r["list"] is not None and r["delete"] is not None
        # /health has no id path and no create -> not a resource
        assert all(x["item"] != "/health" for x in res)

    def test_body_synthesis_resolves_the_ref_and_carries_the_marker(self):
        op = self.SCHEMA["paths"]["/documents"]["post"]
        body = squawk.probes._authz_body(op, self.SCHEMA, "MARK-123")
        assert body == {"title": "MARK-123", "body": "MARK-123"}, "required strings get the marker"

    def test_identities_come_from_the_env_else_a_default(self, monkeypatch):
        monkeypatch.delenv("SQUAWK_AUTHZ_A", raising=False)
        monkeypatch.delenv("SQUAWK_AUTHZ_B", raising=False)
        ids, configured = squawk.probes._authz_headers()
        assert configured is False and ids[0][1] == {"X-Tenant-Id": "squawk-authz-a"}
        monkeypatch.setenv("SQUAWK_AUTHZ_A", "Authorization: Bearer aaa")
        monkeypatch.setenv("SQUAWK_AUTHZ_B", "Authorization: Bearer bbb, X-Tenant-Id: b")
        ids, configured = squawk.probes._authz_headers()
        assert configured is True
        assert ids[0][1] == {"Authorization": "Bearer aaa"}
        assert ids[1][1] == {"Authorization": "Bearer bbb", "X-Tenant-Id": "b"}

    def test_the_report_reads_into_one_finding_per_kind_and_endpoint(self):
        import json as _json
        raw = _json.dumps({"schema": "x", "tested": 4, "configured": True, "findings": [
            {"kind": "cross-object-read", "endpoint": "GET /documents/{document_id}",
             "reader": "A", "owner": "B", "status": 200},
            {"kind": "cross-object-read", "endpoint": "GET /documents/{document_id}",
             "reader": "B", "owner": "A", "status": 200},
            {"kind": "cross-object-list", "endpoint": "GET /documents",
             "reader": "A", "exposed": 1, "status": 200}]})
        got = {f.detail["rule"]: f for f in squawk.norm_authz(raw, "/b")}
        assert sorted(got) == ["cross-object-list", "cross-object-read"]
        read = got["cross-object-read"]
        assert read.severity == "high" and "read another's object" in read.title
        assert read.identity == "cross-object-read:/documents/{document_id}", (
            "no object id in identity")
        assert "A/B" in read.detail["evidence"] or "A, B" in read.detail["evidence"]
        assert "0xa1-broken-object-level" in read.detail["reference"]

    def test_with_no_identity_configured_the_wording_says_so(self):
        import json as _json
        raw = _json.dumps({"schema": "x", "tested": 2, "configured": False, "findings": [
            {"kind": "cross-object-read", "endpoint": "GET /d/{id}",
             "reader": "A", "status": 200}]})
        f = squawk.norm_authz(raw, "/b")[0]
        assert "no scoping credential" in f.detail["description"]

    def test_an_isolated_api_is_no_finding_but_still_counts_coverage(self):
        import json as _json
        raw = _json.dumps({"schema": "x", "tested": 6, "findings": [], "configured": True})
        assert squawk.norm_authz(raw, "/b") == []
        cov = squawk.scanners._cov_authz(raw)
        assert (cov.examined, cov.unit) == (6, "cross-identity reads")

    def test_zero_reads_is_a_gap_and_a_bad_shape_is_unreadable(self):
        import json as _json
        assert squawk.scanners._cov_authz(_json.dumps({"tested": 0})).examined == 0
        assert squawk.scanners._cov_authz("{}").examined is None
        assert squawk.report_unreadable("authz", _json.dumps({"schema": "x"})) is None
        assert squawk.report_unreadable("authz", "[]")

    # -- the probe, HTTP stubbed to a BOLA API ------------------------------- #

    def _bola_server(self):
        """A fake _authz_req: the schema, a create that stores, and a read/list
        that returns any object regardless of the caller (the BOLA bug)."""
        import json as _json
        store = {}
        counter = {"n": 0}

        def fake(method, url, headers=None, body=None, timeout=8.0):
            if url.endswith("/openapi.json"):
                return 200, _json.dumps(self.SCHEMA)
            if method == "POST" and url.endswith("/documents"):
                counter["n"] += 1
                oid = "doc-%03d" % counter["n"]
                store[oid] = dict(body or {}, id=oid)
                return 201, _json.dumps(store[oid])
            if method == "GET" and "/documents/" in url:
                oid = url.rsplit("/", 1)[-1]
                return (200, _json.dumps(store[oid])) if oid in store else (404, "")
            if method == "GET" and url.endswith("/documents"):
                return 200, _json.dumps(list(store.values()))
            if method == "DELETE" and "/documents/" in url:
                store.pop(url.rsplit("/", 1)[-1], None)
                return 204, ""
            return 404, ""
        return fake, store

    def test_the_probe_finds_bola_and_cleans_up(self, monkeypatch):
        fake, store = self._bola_server()
        monkeypatch.setattr(squawk.probes, "_authz_req", _read_whole(fake))
        monkeypatch.delenv("SQUAWK_AUTHZ_A", raising=False)
        monkeypatch.delenv("SQUAWK_AUTHZ_B", raising=False)
        ctx = squawk.RunContext("http://t.example", "url", "/run", "http://t.example")
        out = squawk.probes.authz_probe(ctx)
        import json as _json
        data = _json.loads(out if isinstance(out, str) else out[0])
        kinds = sorted({f["kind"] for f in data["findings"]})
        assert kinds == ["cross-object-list", "cross-object-read"], data["findings"]
        assert data["tested"] >= 2 and len(data["objects"]) == 2
        assert store == {}, "the canaries are deleted after the probe"

    def test_an_isolated_server_yields_no_finding(self, monkeypatch):
        import json as _json
        store = {}
        counter = {"n": 0}

        def fake(method, url, headers=None, body=None, timeout=8.0):
            owner = (headers or {}).get("X-Tenant-Id")
            if url.endswith("/openapi.json"):
                return 200, _json.dumps(self.SCHEMA)
            if method == "POST" and url.endswith("/documents"):
                counter["n"] += 1
                oid = "doc-%03d" % counter["n"]
                store[oid] = dict(body or {}, id=oid, _owner=owner)
                return 201, _json.dumps({k: v for k, v in store[oid].items() if k != "_owner"})
            if method == "GET" and "/documents/" in url:          # isolated: only the owner
                oid = url.rsplit("/", 1)[-1]
                o = store.get(oid)
                if o and o["_owner"] == owner:
                    return 200, _json.dumps({k: v for k, v in o.items() if k != "_owner"})
                return 404, ""
            if method == "GET" and url.endswith("/documents"):    # isolated listing
                mine = [o for o in store.values() if o["_owner"] == owner]
                return 200, _json.dumps(
                    [{k: v for k, v in o.items() if k != "_owner"} for o in mine])
            if method == "DELETE":
                store.pop(url.rsplit("/", 1)[-1], None)
                return 204, ""
            return 404, ""
        monkeypatch.setattr(squawk.probes, "_authz_req", _read_whole(fake))
        monkeypatch.setenv("SQUAWK_AUTHZ_A", "X-Tenant-Id: a")
        monkeypatch.setenv("SQUAWK_AUTHZ_B", "X-Tenant-Id: b")
        ctx = squawk.RunContext("http://t.example", "url", "/run", "http://t.example")
        data = _json.loads(squawk.probes.authz_probe(ctx))
        assert data["findings"] == [], "an API that scopes by identity has no BOLA finding"
        assert data["tested"] >= 2, "it still tested the isolation"

    def test_no_schema_is_a_gap(self, monkeypatch):
        monkeypatch.setattr(squawk.probes, "_authz_req",
                            lambda *a, **k: (404, "", ""))
        ctx = squawk.RunContext("http://t.example", "url", "/run", "http://t.example")
        out = squawk.probes.authz_probe(ctx)
        assert isinstance(out, tuple) and out[1] == "gap" and "no OpenAPI schema" in out[2]

    def test_a_target_that_is_not_http_is_refused(self, monkeypatch):
        sent = []
        monkeypatch.setattr(squawk.probes.urllib.request, "urlopen",
                            lambda *a, **k: sent.append(a) or None)
        ctx = squawk.RunContext("ftp://127.0.0.1:21", "url", "/run", "")
        out = squawk.probes.authz_probe(ctx)
        assert isinstance(out, tuple) and out[1] == "error", out
        assert "not an http or https URL" in out[2] and sent == []

    def test_an_https_run_says_tls_was_not_verified(self, monkeypatch):
        fake, _store = self._bola_server()
        monkeypatch.setattr(squawk.probes, "_authz_req", _read_whole(fake))
        monkeypatch.delenv("SQUAWK_AUTHZ_A", raising=False)
        monkeypatch.delenv("SQUAWK_AUTHZ_B", raising=False)
        for target, tls in (("https://t.example", "not verified"), ("http://t.example", None)):
            out = squawk.probes.authz_probe(squawk.RunContext(target, "url", "/run", target))
            data = json.loads(out if isinstance(out, str) else out[0])
            assert data.get("tls") == tls, (target, data.get("tls"))

    def test_it_is_registered_in_authprobe_and_retests(self):
        sc = squawk.SCANNERS["authz"]
        assert (sc.kind, sc.internal, sc.network) == ("dast", True, True)
        assert squawk.SERVICES["authprobe"].stages == ("authz",)
        assert squawk.SERVICES["authprobe"].scope == "url"
        f = {"scanner": "authz", "identity": "cross-object-read:/d/{id}", "path": "/d/{id}",
             "detail": {"rule": "cross-object-read"}}
        assert squawk.report.retest_for(f) == (
            "squawk run authprobe --target <url>: cross-object-read no longer reported")


class TestAuthenticatedDastProbe:
    """The authenticated-DAST (webauth) probe: log in to a running app with
    credentials from the environment, then run the authenticated checks. A real
    loopback server is served so the cookie flow is exercised through the socket
    — a session cookie's flags cannot be read from a stub that never sets one."""

    # -- a configurable login app, served on loopback ----------------------- #

    @staticmethod
    def _sign_flask_cookie(key, payload="eyJ1IjoxfQ", ts="abc"):
        """Mint a cookie that squawk's stdlib _flask_session_key_matches accepts
        for `key` — the signature covers 'payload.timestamp', so the payload body
        is irrelevant to the check. Lets the tests avoid a flask dependency."""
        import base64 as _b64
        import hashlib as _hl
        import hmac as _hm
        value = (payload + "." + ts).encode()
        derived = _hm.new(key.encode(), b"cookie-session", _hl.sha1).digest()
        raw = _hm.new(derived, value, _hl.sha1).digest()
        sig = _b64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        return "%s.%s.%s" % (payload, ts, sig)

    def _app(self, *, secure=False, leak=True, broken_path=True, always_cookie=False,
             require_field=None, signed_key=None, header_gated=False, csrf=False):
        import json as _json
        import os as _os
        from http.server import BaseHTTPRequestHandler
        users = {"alice": "password1", "bob": "letmein"}
        good = _json.dumps({"page": "dashboard", "note": "you are logged in"})
        anon = _json.dumps({"page": "login"})
        signed_cookie = self._sign_flask_cookie(signed_key) if signed_key else None
        spoof_headers = ("x-forwarded-for", "x-real-ip", "x-originating-ip",
                         "x-client-ip", "x-forwarded-host", "x-remote-addr", "x-remote-ip")

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _authed(self):
                return "session=" in (self.headers.get("Cookie") or "")

            def _reply(self, code, body=b""):
                self.send_response(code)
                self.end_headers()
                if body:
                    self.wfile.write(body if isinstance(body, bytes) else body.encode())

            def do_GET(self):
                if self.path == "/login" and csrf:             # issue a per-session CSRF token
                    token = _os.urandom(8).hex()               # bound to the cookie it sets
                    self.send_response(200)
                    self.send_header("Set-Cookie", "pre=%s; Path=/" % token)
                    self.end_headers()
                    self.wfile.write((
                        "<form method=post action=/login>"
                        "<input type='hidden' name='csrf_token' value='%s'>"
                        "<input name=username><input name=password type=password>"
                        "</form>" % token).encode())
                elif self.path == "/dashboard":                # protected: body differs
                    self._reply(200, good if self._authed() else anon)
                elif self.path == "/notes" and broken_path:    # broken: same either way
                    self._reply(200, good)
                elif self.path == "/internal" and header_gated:  # authz trusts a client header
                    spoofed = any(self.headers.get(h) for h in spoof_headers)
                    self._reply(200, good) if spoofed else self._reply(403, b"forbidden")
                else:
                    self._reply(404, b"missing")

            def do_POST(self):
                if self.path != "/login":
                    self._reply(404)
                    return
                n = int(self.headers.get("Content-Length") or 0)
                from urllib.parse import parse_qs
                q = parse_qs(self.rfile.read(n).decode())
                user = (q.get("username") or [""])[0]
                pw = (q.get("password") or [""])[0]
                if csrf:                                       # token must match the issued one
                    cookie = self.headers.get("Cookie") or ""
                    issued = ""
                    for part in cookie.split(";"):
                        if part.strip().startswith("pre="):
                            issued = part.strip()[4:]
                    if not issued or (q.get("csrf_token") or [""])[0] != issued:
                        self._reply(403, b"missing or stale CSRF token")
                        return
                if require_field is not None:                  # a hidden field the form needs
                    fname, fval = require_field
                    if (q.get(fname) or [""])[0] != fval:
                        self._reply(401, b"missing or wrong hidden field")
                        return
                if always_cookie:                              # cookie + 200 no matter what
                    self.send_response(200)
                    self.send_header("Set-Cookie", "session=anon; Path=/")
                    self.end_headers()
                    return
                if users.get(user) == pw:
                    self.send_response(302)
                    val = signed_cookie if signed_cookie else ("tok-%s" % user)
                    cookie = "session=%s; Path=/" % val
                    if secure:
                        cookie += "; HttpOnly; Secure; SameSite=Lax"
                    self.send_header("Set-Cookie", cookie)
                    self.send_header("Location", "/dashboard")
                    self.end_headers()
                elif user in users and leak:                   # known user -> distinct message
                    self._reply(401, b"that password is wrong for this known account")
                else:                                          # same for all when not leaking
                    self._reply(401, b"login failed" if not leak else b"no such user")
        return H

    def _serve(self, **kw):
        import socket
        import threading
        from http.server import ThreadingHTTPServer
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        srv = ThreadingHTTPServer(("127.0.0.1", port), self._app(**kw))
        threading.Thread(target=srv.serve_forever, args=(0.02,), daemon=True).start()
        return srv, "http://127.0.0.1:%d" % port

    def _run(self, monkeypatch, *, env, **appkw):
        import json as _json
        for k in list(os.environ):
            if k.startswith("SQUAWK_WEBAUTH_"):
                monkeypatch.delenv(k, raising=False)
        for k, v in env.items():
            monkeypatch.setenv(k, v)
        srv, base = self._serve(**appkw)
        try:
            ctx = squawk.RunContext(base, "url", "/run", base)
            out = squawk.probes.webauth_probe(ctx)
        finally:
            srv.shutdown()
            srv.server_close()
        if isinstance(out, tuple):
            return out, None
        return None, _json.loads(out)

    # -- the config, from the environment ------------------------------------ #

    def test_config_derives_login_from_target_and_reads_identities(self, monkeypatch):
        for k in list(os.environ):
            if k.startswith("SQUAWK_WEBAUTH_"):
                monkeypatch.delenv(k, raising=False)
        monkeypatch.setenv("SQUAWK_WEBAUTH_A", "alice:password1")
        monkeypatch.setenv("SQUAWK_WEBAUTH_B", "bob:letmein")
        cfg = squawk.probes._webauth_config("http://t.example/")
        assert cfg["login"] == "http://t.example/login", "default path is /login"
        assert cfg["identities"] == {"A": ("alice", "password1"), "B": ("bob", "letmein")}
        monkeypatch.setenv("SQUAWK_WEBAUTH_PATH", "/auth/signin")
        monkeypatch.setenv("SQUAWK_WEBAUTH_FIELDS", "email,pass")
        cfg = squawk.probes._webauth_config("http://t.example")
        assert cfg["login"] == "http://t.example/auth/signin"
        assert (cfg["user_field"], cfg["pass_field"]) == ("email", "pass")
        monkeypatch.setenv("SQUAWK_WEBAUTH_LOGIN", "http://t.example/custom")
        assert squawk.probes._webauth_config("http://t.example")["login"] == \
            "http://t.example/custom", "a full LOGIN url overrides target+PATH"

    def test_no_identity_is_a_gap(self, monkeypatch):
        out, _ = self._run(monkeypatch, env={})
        assert out is not None and out[1] == "gap" and "SQUAWK_WEBAUTH_A" in out[2]

    def test_a_login_that_never_takes_is_an_error(self, monkeypatch):
        out, _ = self._run(monkeypatch, env={"SQUAWK_WEBAUTH_A": "alice:WRONG"})
        assert out is not None and out[1] == "error", out

    # -- the checks, against the live app ------------------------------------ #

    def test_a_weak_login_app_raises_every_check(self, monkeypatch):
        _, data = self._run(monkeypatch, env={
            "SQUAWK_WEBAUTH_A": "alice:password1", "SQUAWK_WEBAUTH_B": "bob:letmein",
            "SQUAWK_WEBAUTH_PATHS": "/dashboard,/notes"})
        assert data is not None and data["tested"] == 3
        assert data["not_tested"] == {
            "header-trust-authz": "no path in SQUAWK_WEBAUTH_PATHS turned an anonymous "
                                  "client away",
            "weak-session-key": "the login set no Flask session cookie"}
        checks = {f["check"] for f in data["findings"]}
        assert checks == {"session-cookie-flags", "login-user-enumeration",
                          "unauthenticated-access"}, data["findings"]
        unauth = {f["where"] for f in data["findings"] if f["check"] == "unauthenticated-access"}
        assert unauth == {"/notes"}, "the broken path is flagged, the protected one is not"

    def test_a_hardened_login_app_is_clean(self, monkeypatch):
        # A Secure cookie is stored by the jar but not sent back over plain http,
        # so a protected-path check cannot run over loopback; the weak case above
        # already proves a protected path is not flagged. Here: a cookie with
        # every flag and a login that does not leak -> no finding.
        _, data = self._run(monkeypatch, env={
            "SQUAWK_WEBAUTH_A": "alice:password1", "SQUAWK_WEBAUTH_B": "bob:letmein"},
            secure=True, leak=False, broken_path=False)
        assert data is not None and data["tested"] == 2
        assert set(data["not_tested"]) == {"unauthenticated-access", "header-trust-authz",
                                           "weak-session-key"}
        assert data["findings"] == [], "flagged cookie and no enum -> nothing"

    def test_the_check_registry_can_be_limited(self, monkeypatch):
        _, data = self._run(monkeypatch, env={
            "SQUAWK_WEBAUTH_A": "alice:password1",
            "SQUAWK_WEBAUTH_CHECKS": "session-cookie-flags"})
        assert data is not None and data["checks"] == ["session-cookie-flags"]
        assert {f["check"] for f in data["findings"]} <= {"session-cookie-flags"}

    # -- the report shape ----------------------------------------------------- #

    def test_the_report_reads_into_one_finding_per_check_and_where(self):
        import json as _json
        raw = _json.dumps({"login": "http://x/login", "tested": 3, "findings": [
            {"check": "session-cookie-flags", "detail": "cookie session is missing HttpOnly",
             "severity": "medium", "where": "login"},
            {"check": "unauthenticated-access", "detail": "/notes answers with no session",
             "severity": "high", "where": "/notes"}]})
        got = {f.detail["rule"]: f for f in squawk.norm_webauth(raw, "/b")}
        assert sorted(got) == ["session-cookie-flags", "unauthenticated-access"]
        assert got["unauthenticated-access"].severity == "high"
        assert got["unauthenticated-access"].identity == "unauthenticated-access:/notes"
        assert "A01" in got["unauthenticated-access"].detail["reference"]
        assert "Session_Management" in got["session-cookie-flags"].detail["reference"]

    def test_coverage_counts_checks_and_zero_is_a_gap(self):
        import json as _json
        cov = squawk.scanners._cov_webauth(_json.dumps({"tested": 3}))
        assert (cov.examined, cov.unit) == (3, "authenticated checks")
        assert squawk.scanners._cov_webauth(_json.dumps({"tested": 0})).examined == 0
        assert squawk.scanners._cov_webauth("{}").examined is None

    def test_it_is_registered_in_authdast_and_retests(self):
        sc = squawk.SCANNERS["webauth"]
        assert (sc.kind, sc.internal, sc.network) == ("dast", True, True)
        assert squawk.SERVICES["authdast"].stages == ("webauth",)
        assert squawk.SERVICES["authdast"].scope == "url"
        f = {"scanner": "webauth", "identity": "unauthenticated-access:/notes",
             "path": "/notes", "detail": {"rule": "unauthenticated-access"}}
        assert squawk.report.retest_for(f) == (
            "squawk run authdast --target <url>: unauthenticated-access no longer reported")

    # -- regression: the review's findings must not come back ---------------- #

    def test_a_login_url_on_another_host_is_refused(self, monkeypatch):
        """The private-target rail gated --target; a SQUAWK_WEBAUTH_LOGIN pointing
        at a different host (the metadata endpoint, say) must be refused, or the
        probe connects somewhere nothing cleared."""
        out, _ = self._run(monkeypatch, env={
            "SQUAWK_WEBAUTH_A": "alice:password1",
            "SQUAWK_WEBAUTH_LOGIN": "http://169.254.169.254/latest/login"})
        assert out is not None and out[1] == "error", out
        assert "not the --target host" in out[2]

    def test_a_login_url_that_is_not_http_is_refused(self, monkeypatch):
        """urllib opens `file:` URLs as readily as `http:`; a login URL with
        another scheme is refused before anything is sent, even on the target's
        own host."""
        out, _ = self._run(monkeypatch, env={
            "SQUAWK_WEBAUTH_A": "alice:password1",
            "SQUAWK_WEBAUTH_LOGIN": "file://127.0.0.1/etc/passwd"})
        assert out is not None and out[1] == "error", out
        assert "not an http or https URL" in out[2]

    def test_an_https_run_says_tls_was_not_verified(self, monkeypatch):
        """The probe accepts any certificate. A run against an https target
        records `"tls": "not verified"`, which the stage line prints; a plain
        http run has no TLS to speak of and records nothing. The local app
        speaks http, so the request function rewrites the scheme on the wire;
        what is tested is the probe's own record of what it sent."""
        _, plain = self._run(monkeypatch, env={
            "SQUAWK_WEBAUTH_A": "alice:password1",
            "SQUAWK_WEBAUTH_CHECKS": "session-cookie-flags"})
        assert plain is not None and "tls" not in plain
        real_send = squawk.probes._webauth_send
        monkeypatch.setattr(squawk.probes, "_webauth_send",
                            lambda opener, url, *a, **k:
                            real_send(opener, url.replace("https://", "http://", 1), *a, **k))
        srv, base = self._serve()
        try:
            monkeypatch.setenv("SQUAWK_WEBAUTH_A", "alice:password1")
            monkeypatch.setenv("SQUAWK_WEBAUTH_CHECKS", "session-cookie-flags")
            tls_base = base.replace("http://", "https://", 1)
            out = squawk.probes.webauth_probe(
                squawk.RunContext(tls_base, "url", "/run", tls_base))
        finally:
            srv.shutdown()
            srv.server_close()
        data = json.loads(out if isinstance(out, str) else out[0])
        assert isinstance(out, str), out
        assert data["tls"] == "not verified"

    def test_an_absolute_path_is_refused_from_paths(self):
        """An absolute URL in SQUAWK_WEBAUTH_PATHS would escape the gated origin
        via urljoin; it is dropped, only relative paths survive."""
        import os as _os
        for k in list(_os.environ):
            if k.startswith("SQUAWK_WEBAUTH_"):
                _os.environ.pop(k)
        _os.environ["SQUAWK_WEBAUTH_PATHS"] = "/ok,http://evil.example/x,//evil2/y"
        try:
            cfg = squawk.probes._webauth_config("http://127.0.0.1:8080")
        finally:
            _os.environ.pop("SQUAWK_WEBAUTH_PATHS", None)
        assert cfg["paths"] == ["/ok"]
        assert cfg["dropped_paths"] == ["http://evil.example/x", "//evil2/y"]

    def test_a_secure_cookie_over_http_does_not_fire_a_false_unauth_finding(self, monkeypatch):
        """A Secure cookie is not sent over plain http, so the authed request to a
        protected path carries no session — the check must SKIP that path, not
        report a correctly-hardened app as broken access control."""
        _, data = self._run(monkeypatch, env={
            "SQUAWK_WEBAUTH_A": "alice:password1",
            "SQUAWK_WEBAUTH_PATHS": "/notes"},        # /notes is "broken" in the stub
            secure=True)
        assert data is not None
        unauth = [f for f in data["findings"] if f["check"] == "unauthenticated-access"]
        assert unauth == [], "a session the probe could not carry is not a finding"

    def test_a_cookie_set_regardless_of_credentials_is_not_authentication(self, monkeypatch):
        """An app that sets a session cookie on every login (CSRF/anon cookie)
        must not be read as authenticated when the credentials were wrong."""
        out, _ = self._run(monkeypatch, env={"SQUAWK_WEBAUTH_A": "alice:password1"},
                           always_cookie=True)
        assert out is not None and out[1] == "error", out
        assert "same with valid and invalid credentials" in out[2]

    def test_a_check_that_raises_is_an_error_not_a_clean_check(self, monkeypatch):
        """A check that raises is counted as an error and surfaced in coverage —
        never swallowed into a clean zero (Squawk's own thesis)."""
        monkeypatch.setitem(squawk.probes._WEBAUTH_CHECKS, "boom",
                            lambda s, c: (_ for _ in ()).throw(RuntimeError("kaboom")))
        out, _ = self._run(monkeypatch, env={
            "SQUAWK_WEBAUTH_A": "alice:password1", "SQUAWK_WEBAUTH_B": "bob:letmein"})
        assert out is not None and out[1] == "gap" and "boom failed" in out[2], \
            "a finding it would have made is not fixed"
        data = json.loads(out[0])
        assert "boom" in data["errors"] and "boom" not in data["checks"]
        cov = squawk.scanners._cov_webauth(json.dumps(data))
        assert cov.errors >= 1 and "could not run" in cov.note

    def test_a_login_needing_a_hidden_field_cannot_authenticate_without_extra(self, monkeypatch):
        """A login that needs a hidden field (an OAuth client_id, a CSRF token)
        is not satisfied by username+password alone — the probe fails closed."""
        out, _ = self._run(monkeypatch, env={"SQUAWK_WEBAUTH_A": "alice:password1"},
                           require_field=("token", "canary"))
        assert out is not None and out[1] == "error", out

    def test_extra_static_fields_satisfy_a_hidden_field_login(self, monkeypatch):
        """SQUAWK_WEBAUTH_EXTRA supplies the hidden fields, so the same login now
        authenticates and the checks run (how authdast reaches an OAuth-style
        form such as the target app's /oauth/authorize)."""
        _, data = self._run(monkeypatch, env={
            "SQUAWK_WEBAUTH_A": "alice:password1",
            "SQUAWK_WEBAUTH_EXTRA": "token=canary"},
            require_field=("token", "canary"))
        assert data is not None and data["tested"] == 2
        assert "A" in data["identities"], data["logins"]

    def test_extra_is_parsed_and_credentials_win_over_it(self):
        import os as _os
        for k in list(_os.environ):
            if k.startswith("SQUAWK_WEBAUTH_"):
                _os.environ.pop(k)
        _os.environ["SQUAWK_WEBAUTH_EXTRA"] = "client_id=acme-web,redirect_uri=http://h/cb"
        try:
            cfg = squawk.probes._webauth_config("http://h")
        finally:
            _os.environ.pop("SQUAWK_WEBAUTH_EXTRA", None)
        assert cfg["extra"] == {"client_id": "acme-web", "redirect_uri": "http://h/cb"}

    def test_a_dynamic_csrf_token_login_authenticates_by_scraping_the_form(self, monkeypatch):
        """A login carrying a per-request anti-CSRF token (DVWA's user_token and
        kin) cannot be satisfied by a static field: the token changes every
        request and is bound to the session. The probe GETs the form through the
        same opener, resubmits the hidden token, and so logs in and runs every
        check — no SQUAWK_WEBAUTH_EXTRA needed."""
        _, data = self._run(monkeypatch, env={"SQUAWK_WEBAUTH_A": "alice:password1"},
                            csrf=True)
        assert data is not None and data["tested"] == 2, data
        assert "A" in data["identities"], data["logins"]

    def test_form_hidden_fields_are_read_whatever_the_quoting(self):
        """_webauth_form_hidden pulls name/value from hidden inputs regardless of
        single, double or absent quotes and attribute order, and ignores visible
        inputs."""
        class _Op:
            def __init__(self, body):
                self._body = body

            def open(self, *a, **k):
                body = self._body

                class _R:
                    def getcode(self):
                        return 200

                    def read(self, *a):
                        return body.encode()
                    headers = type("H", (), {"get_all": lambda self, k: []})()
                return _R()
        html = ("<input type=\"hidden\" name=\"csrf_token\" value=\"abc123\">"
                "<input name='authenticity_token' type='hidden' value='x/y+z=='>"
                "<input type=hidden name=state value=bare>"
                "<input type=text name=username value=visible>")
        hidden = squawk.probes._webauth_form_hidden(_Op(html), "http://h/login")
        assert hidden == {"csrf_token": "abc123",
                          "authenticity_token": "x/y+z==",
                          "state": "bare"}

    def test_scraped_token_defers_to_extra_and_credentials(self, monkeypatch):
        """Precedence: a scraped hidden field is only a default. An operator's
        SQUAWK_WEBAUTH_EXTRA overrides it, and the credentials override all."""
        posted = {}

        def _fake_send(opener, url, method="GET", data=None, **kw):
            if method == "POST":
                posted.update(data)
            return 302, "", ""
        monkeypatch.setattr(squawk.probes, "_webauth_send", _fake_send)
        monkeypatch.setattr(squawk.probes, "_webauth_form_hidden",
                            lambda opener, url: {"csrf_token": "scraped", "username": "wrong"})
        cfg = {"login": "http://h/login", "method": "POST",
               "user_field": "username", "pass_field": "password",
               "extra": {"csrf_token": "operator"}}
        squawk.probes._webauth_login(cfg, "alice", "password1")
        assert posted["csrf_token"] == "operator"      # EXTRA wins over the scrape
        assert posted["username"] == "alice"           # credentials win over both
        assert posted["password"] == "password1"

    # -- the two checks that cover the logic bugs a scanner cannot ----------- #

    def test_flask_session_key_verifier_matches_only_the_right_key(self):
        """The stdlib Flask/itsdangerous verifier accepts a cookie only under its
        real signing key, and rejects a wrong key and malformed input."""
        cookie = self._sign_flask_cookie("the-real-key")
        assert squawk.probes._flask_session_key_matches(cookie, "the-real-key") is True
        assert squawk.probes._flask_session_key_matches(cookie, "a-wrong-key") is False
        assert squawk.probes._flask_session_key_matches("not-a-cookie", "the-real-key") is False
        assert squawk.probes._flask_session_key_matches("a.b", "the-real-key") is False

    def test_header_trust_check_catches_a_spoofable_authz_header(self, monkeypatch):
        """A path denied anonymously but served when a client header is spoofed is
        flagged, with the header named; a path denied regardless is not."""
        _, data = self._run(monkeypatch, env={
            "SQUAWK_WEBAUTH_A": "alice:password1",
            "SQUAWK_WEBAUTH_PATHS": "/internal,/dashboard",
            "SQUAWK_WEBAUTH_CHECKS": "header-trust-authz"},
            header_gated=True)
        assert data is not None
        hits = [f for f in data["findings"] if f["check"] == "header-trust-authz"]
        assert [f["where"] for f in hits] == ["/internal"], data["findings"]
        assert "X-Forwarded-For" in hits[0]["detail"]

    def test_header_trust_check_is_quiet_when_no_header_opens_a_path(self, monkeypatch):
        """With no header-gated path, the check fires nothing (no false positive)."""
        _, data = self._run(monkeypatch, env={
            "SQUAWK_WEBAUTH_A": "alice:password1",
            "SQUAWK_WEBAUTH_PATHS": "/internal",
            "SQUAWK_WEBAUTH_CHECKS": "header-trust-authz"},
            header_gated=False)
        assert data is not None
        assert [f for f in data["findings"] if f["check"] == "header-trust-authz"] == []

    def test_weak_session_key_check_confirms_a_forgeable_cookie(self, monkeypatch):
        """When the login cookie is signed with a supplied candidate key, the
        check confirms it (critical) and never echoes the key value."""
        _, data = self._run(monkeypatch, env={
            "SQUAWK_WEBAUTH_A": "alice:password1",
            "SQUAWK_WEBAUTH_SECRETS": "known-weak-key",
            "SQUAWK_WEBAUTH_CHECKS": "weak-session-key"},
            signed_key="known-weak-key")
        assert data is not None
        hits = [f for f in data["findings"] if f["check"] == "weak-session-key"]
        assert len(hits) == 1 and hits[0]["severity"] == "critical", data["findings"]
        assert "known-weak-key" not in hits[0]["detail"], "the key value must not reach the report"

    def test_weak_session_key_check_is_quiet_when_the_key_is_not_known(self, monkeypatch):
        """A cookie signed with a key that is neither supplied nor common is not
        flagged — no false positive, and no echo of guesses."""
        _, data = self._run(monkeypatch, env={
            "SQUAWK_WEBAUTH_A": "alice:password1",
            "SQUAWK_WEBAUTH_CHECKS": "weak-session-key"},
            signed_key="S3cr3t-unguessable-9f3c2a-not-in-any-list")
        assert data is not None
        assert [f for f in data["findings"] if f["check"] == "weak-session-key"] == []


class TestProbeSchemesAndTls:
    """The probes are the one module allowed to open URLs with an unverified TLS
    context (ruff `S310`/`S323` are excepted for `probes.py` alone). That
    exception rests on two things tested here: every request checks its URL is
    http(s) first, because urllib opens `file:` and `ftp:` URLs as readily; and
    the stage line says "TLS not verified" when an https request was sent, so a
    forged certificate accepted at a real host is not left implied."""

    NOT_WEB = ("file:///etc/passwd", "file://127.0.0.1:80/etc/passwd",
               "ftp://127.0.0.1:21/", "gopher://127.0.0.1/", "http://", "", "/etc/passwd")

    @staticmethod
    def _no_urlopen(monkeypatch):
        sent = []
        monkeypatch.setattr(squawk.probes.urllib.request, "urlopen",
                            lambda *a, **k: sent.append(a) or None)
        return sent

    def test_only_http_and_https_urls_are_web_urls(self):
        from squawk.probes import _web_url
        for url in ("http://10.0.0.5", "https://10.0.0.5:8443/x", "HTTPS://h/"):
            assert _web_url(url), url
        for url in self.NOT_WEB:
            assert not _web_url(url), url

    def test_each_request_refuses_a_non_web_url_without_opening_it(self, monkeypatch):
        sent = self._no_urlopen(monkeypatch)

        class Opener:
            def open(self, *a, **k):
                sent.append(a)
        for url in self.NOT_WEB:
            assert squawk.probes._http_probe(url) is None, url
            assert squawk.probes._authz_req("GET", url) == (None, "", ""), url
            assert squawk.probes._webauth_send(Opener(), url) == (None, "", ""), url
        assert sent == [], "a refused URL must never reach urllib"

    def test_the_spoofed_header_requests_skip_a_path_that_is_not_http(self, monkeypatch):
        """The header-trust check opens each path once per spoofed header with
        its own opener, not through `_webauth_send`. `urljoin` keeps an
        absolute path, so `ftp://127.0.0.1/x` under an `http://127.0.0.1`
        target passes the same-host test; the scheme test skips it. The
        baseline is faked as a 403 so the skip is the only thing in the way."""
        opened = []

        class Opener:
            def open(self, req, *a, **k):
                opened.append(req.full_url)
                return types.SimpleNamespace(getcode=lambda: 403)
        monkeypatch.setattr(squawk.probes, "_webauth_opener", lambda: (Opener(), None))
        monkeypatch.setattr(squawk.probes, "_webauth_send", lambda *a, **k: (403, "", ""))
        cfg = {"paths": ["ftp://127.0.0.1/x", "file://127.0.0.1/etc/passwd"],
               "base": "http://127.0.0.1", "login": "http://127.0.0.1/login"}
        with pytest.raises(squawk.probes._NotTested):
            squawk.probes._check_header_trust_authz({}, cfg)
        assert opened == []
        cfg["paths"] = ["/admin"]
        squawk.probes._check_header_trust_authz({}, cfg)
        assert opened and opened[0] == "http://127.0.0.1/admin", opened

    def test_recon_refuses_a_target_that_is_not_http(self, monkeypatch):
        """`file://127.0.0.1:80` passes the private-target rail (its host is
        loopback), and recon handed it to urllib. urllib refused it only
        because recon adds a port: with none, its file handler reads the local
        path (main's `_http_probe`, `_authz_req` and `_webauth_send` each read
        `/etc/hostname` from `file://127.0.0.1/etc/hostname`)."""
        sent = self._no_urlopen(monkeypatch)
        monkeypatch.setattr(squawk.probes, "_port_open", lambda h, p, timeout=1.0: True)
        for target in ("file://127.0.0.1:80", "ftp://127.0.0.1:21"):
            out = squawk.probes.recon_probe(types.SimpleNamespace(target=target, artifacts={}))
            assert isinstance(out, tuple) and out[1] == "error", (target, out)
            assert "not an http or https URL" in out[2]
        assert sent == []

    def test_recon_records_unverified_tls_only_for_https(self, monkeypatch):
        monkeypatch.setattr(squawk.probes, "_port_open", lambda h, p, timeout=1.0: True)
        monkeypatch.setattr(squawk.probes, "_http_probe", lambda url, timeout=4.0: {
            "status": 200, "server": "", "title": "", "headers": {}, "length": 1,
            "fingerprint": "200:x"})
        for target, tls in (("https://127.0.0.1:8443", "not verified"),
                            ("http://127.0.0.1:8080", None)):
            out = squawk.probes.recon_probe(types.SimpleNamespace(target=target, artifacts={}))
            data = json.loads(out if isinstance(out, str) else out[0])
            assert data.get("tls") == tls, (target, data.get("tls"))

    def test_each_probe_stage_line_says_tls_not_verified(self):
        """The coverage note is what the stage line prints after the count
        (`engine._apply_coverage`). Each probe's reader adds "TLS not verified"
        when its report says an https request was sent, and only then."""
        from squawk.engine import _apply_coverage
        reports = {
            "recon": {"requests": 4, "requests_answered": 4, "ports_probed": 1,
                      "open_ports": [8443], "endpoints": []},
            "authz": {"tested": 2, "findings": []},
            "webauth": {"tested": 1, "errors": [], "findings": []},
        }
        for tool, rep in reports.items():
            plain = squawk.COVERAGE[tool](json.dumps(rep))
            assert "TLS" not in plain.note, (tool, plain.note)
            cov = squawk.COVERAGE[tool](json.dumps(dict(rep, tls="not verified")))
            assert "TLS not verified" in cov.note, (tool, cov.note)
            status, line, _c = _apply_coverage(
                tool, json.dumps(dict(rep, tls="not verified")), [], "ok", "0 findings")
            assert status == "ok" and "TLS not verified" in line, (tool, line)

    def test_a_feed_is_fetched_over_https_only(self, monkeypatch):
        """Verified TLS is the rule for a feed (`feeds._fetch_feed`); urllib
        would open `file:` or plain `http:` too, so both are refused unopened."""
        sent = []
        monkeypatch.setattr(squawk.feeds.urllib.request, "urlopen",
                            lambda *a, **k: sent.append(a) or None)
        for url in ("file:///etc/passwd", "http://epss.cyentia.com/x.csv.gz",
                    "ftp://example.org/feed"):
            blob, err = squawk.feeds._fetch_feed(url)
            assert blob is None and err.startswith("refused:"), (url, err)
        assert sent == []

    def test_status_opens_only_the_servers_http_url(self, tmp_path, monkeypatch, capsys):
        """`squawk status` reads the URL from the pid file and fetches
        `<url>healthz`. A record naming anything but `http://` is not the
        server's, and is not opened."""
        from squawk.service import cmd_status, write_pid_file
        sent = []
        monkeypatch.setattr(squawk.service.urllib.request, "urlopen",
                            lambda *a, **k: sent.append(a) or None)
        write_pid_file(str(tmp_path), {"pid": os.getpid(), "url": "file:///etc/"})
        assert cmd_status(str(tmp_path)) == 2
        assert "not the server's http:// URL" in capsys.readouterr().out
        assert sent == []
