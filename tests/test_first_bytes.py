"""A text file that starts like a compressed one does not hide what is in it."""

import bz2
import gzip
import json
import os
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk
from squawk import engine, evidence, first_bytes, narrower

#: {name: (first bytes, the scanners that then skip the file)}
BOTH, GITLEAKS, TRUFFLEHOG, NONE = "gt", "g", "t", ""
STARTS = {
    "plain": (b"A=1\n", NONE), "bzip2": (b"BZh91=1\n", BOTH), "gzip": (b"\x1f\x8b\x08\n", BOTH),
    "zip": (b"PK\x03\x04\n", BOTH), "zip_empty": (b"PK\x05\x06\n", GITLEAKS),
    "xz": (b"\xfd7zXZ\x00\n", BOTH), "7z": (b"7z\xbc\xaf\x27\x1c\n", BOTH),
    "rar": (b"Rar!\x1a\x07\x00\n", BOTH), "not_rar": (b"Rar!=1\n", NONE),
    "zstd": (b"\x28\xb5\x2f\xfd\n", BOTH), "lzip": (b"LZIP=1\n", BOTH), "mz": (b"MZ=1\n", BOTH),
    "flash": (b"FWS=1\n", BOTH), "flash_c": (b"CWS=1\n", BOTH), "ar": (b"!<arch>\n", BOTH),
    "class": (b"\xca\xfe\xba\xbe\n", BOTH), "cab": (b"MSCF=1\n", GITLEAKS),
    "crx": (b"Cr24=1\n", GITLEAKS), "z": (b"\x1f\x9d\n", GITLEAKS), "ps": (b"%!PS-A\n", GITLEAKS),
    "sqlite": (b"SQLite format 3\x00\n", GITLEAKS), "gif": (b"GIF89a=1\n", TRUFFLEHOG),
    "png": (b"\x89PNG\r\n\x1a\n", TRUFFLEHOG), "psd": (b"8BPS=1\n", TRUFFLEHOG),
    "tar": (b"#" * 256 + b"\nustar=1\n", GITLEAKS),
    "elf": (b"\x7fELF\n", GITLEAKS), "flash_z": (b"ZWS=1\n", TRUFFLEHOG),
    "gltf": (b"glTF\x02\0\0\0\n", TRUFFLEHOG),
    "ftyp": (b"\0\0\0\x18ftypmp42\n", TRUFFLEHOG),
    "wave": (b"RIFF=1;\nWAVE\n", TRUFFLEHOG), "riff": (b"RIFF=1\n", NONE),
    "dicom": (b"#" * 127 + b"\nDICM=1\n", GITLEAKS), "sfnt": (b"wOFF=1\n", TRUFFLEHOG),
    "script": (b"#!/bin/sh\n", NONE), "nul": (b"a\x00b\n", NONE)}
TOOLS = {"gitleaks": "g", "trufflehog": "t"}


def lay_out(root, value="1"):
    for name, (start, _who) in STARTS.items():
        (root / (name + ".sh")).write_bytes(
            start + b"echo hello\n" * 80 + ("TOKEN=%s\n" % value).encode())
    return str(root)


class TestWhatIsNamed:
    @pytest.mark.parametrize("tool", sorted(TOOLS))
    def test_each_text_it_skips(self, tmp_path, tool):
        want = sorted(n + ".sh" for n, (_s, who) in STARTS.items() if TOOLS[tool] in who)
        assert first_bytes.text_left_out(tool, lay_out(tmp_path)) == want

    def test_not_a_real_archive_or_picture(self, tmp_path):
        text = b"TOKEN=1\n" * 500
        for name, held in (("a.gz", gzip.compress(os.urandom(4000))),
                           ("a.bz2", bz2.compress(os.urandom(4000))),
                           ("tiny.gz", gzip.compress(text)),
                           ("empty.zip", b"PK\x05\x06" + b"\0" * 18),
                           ("a.png", b"\x89PNG\r\n\x1a\n" + os.urandom(500)),
                           ("doc.pdf", b"%PDF-1.4\n" + text), ("doc.PS", b"%!PS\n" + text)):
            (tmp_path / name).write_bytes(held)
        (tmp_path / "link.sh").symlink_to(tmp_path / "none")
        os.mkfifo(str(tmp_path / "pipe"))
        for tool in TOOLS:
            assert first_bytes.text_left_out(tool, str(tmp_path)) == []
        assert first_bytes.leaves_out("gitleaks", str(tmp_path / "a.gz"))
        assert not first_bytes.leaves_out("bandit", str(tmp_path / "a.gz"))

    def test_a_few_odd_bytes_do_not_make_it_a_binary(self, tmp_path):
        (tmp_path / "a.sh").write_bytes(b"BZh=1\n" + b"TOKEN=1 # caf\xe9\n" * 50)
        (tmp_path / "b.sh").write_bytes("BZh=1\n# \u65e5\u672c\u8a9e\n".encode() * 9)
        assert first_bytes.text_left_out("gitleaks", str(tmp_path)) == ["a.sh", "b.sh"]


FAKE = """#!%s
import json, os, sys
args = sys.argv[1:]
tree = args[args.index("--source") + 1]
rows = []
for name in sorted(os.listdir(tree)):
    path = os.path.join(tree, name)
    data = open(path, "rb").read() if os.path.isfile(path) else b""
    for n, line in enumerate(data.split(b"\\n"), 1):
        if line.startswith(b"TOKEN=") and not data.startswith((b"BZh", b"\\x1f\\x8b")):
            rows.append({"RuleID": "tok", "File": path, "StartLine": n, "Secret": "REDACTED",
                         "Match": "TOKEN=REDACTED", "Description": "a token"})
sys.stderr.write("scanned ~90 bytes (90 bytes) in 1ms\\n")
print(json.dumps(rows))
""" % sys.executable


class TestTheRun:
    @pytest.fixture
    def scan(self, tmp_path, monkeypatch):
        bins, tree = tmp_path / "bin", tmp_path / "tree"
        bins.mkdir()
        tree.mkdir()
        (bins / "gitleaks").write_text(FAKE)
        (bins / "gitleaks").chmod(0o755)
        monkeypatch.setenv("PATH", "%s:%s" % (bins, os.environ["PATH"]))
        ticks = iter(range(1, 60))
        monkeypatch.setattr(engine, "run_id", lambda scope: "20260101T0000%02dZ" % next(ticks))
        service = squawk.Service("t", "T", "code", "dir", ("gitleaks",), "", "")

        def one(**files):
            for name, held in files.items():
                (tree / (name + ".sh")).write_bytes(held)
            out = engine.execute_service(service, str(tree), str(tmp_path / "ev"), str(tree))
            newest = evidence.list_runs(str(tmp_path / "ev"))[0]
            line = evidence.remediation_timeline(str(tmp_path / "ev"), newest)
            return out["results"][0], {k[1].split(":")[1]: v["status"] for k, v in line.items()}
        return one

    def test_a_disguised_file_is_a_gap_and_the_others_still_close(self, scan):
        assert scan(a=b"TOKEN=1\n", b=b"TOKEN=2\n")[1] == {"a.sh": "open", "b.sh": "open"}
        res, states = scan(a=b"BZh91=1\nTOKEN=1\n", b=b"\n")
        assert res.status == "gap" and "a.sh" in res.detail, res
        assert states == {"a.sh": "open", "b.sh": "resolved"}
        assert scan(a=b"\n")[1]["a.sh"] == "resolved"

    def test_a_file_that_became_a_real_archive_keeps_its_finding(self, scan):
        """That is no gap: archives are not named. Whether the secret is in it is not known."""
        scan(a=b"TOKEN=1\n", b=b"x\n")
        res, states = scan(a=gzip.compress(b"TOKEN=1\n" + os.urandom(900)))
        assert res.status == "ok" and states == {"a.sh": "open"}, res
        [f] = res.findings
        assert f.detail["not_seen"] == "a.sh now starts like a file gitleaks does not read"


@pytest.mark.parametrize("option, held", [("--no-git", True), ("--log-opts", False)])
def test_gitleaks_reads_the_history_of_such_a_file_as_text(tmp_path, option, held):
    (tmp_path / "a.sh").write_bytes(b"BZh91=1\nTOKEN=1\n")
    ctx = squawk.RunContext(str(tmp_path), "repo", str(tmp_path / "r"), str(tmp_path))
    cmd, ran = ["gitleaks", "detect", option], {}
    engine._note_unparsed(squawk.STAGES["gitleaks"], cmd, None, ran, ctx)
    assert ran.get("unparsed", []) == ["a.sh"] * held
    finding = {"scanner": "gitleaks", "identity": "tok:a.sh:1", "path": "a.sh"}
    row = {"tool": "gitleaks", "ran": {"command": cmd}}
    assert ("does not read" in narrower._out_of_sight(finding, [row], ctx)) is held


@pytest.mark.parametrize("tool", sorted(TOOLS))
def test_the_real_scanner_skips_what_the_table_says(tmp_path, tool):
    if not shutil.which(tool):
        pytest.skip("%s is not installed" % tool)
    root = lay_out(tmp_path, "gh" + "p_" + "aB3dE5gH7jK9mN1pQ3sT5vW7xY9zA2cD4fG6")
    cmd = {"gitleaks": ["gitleaks", "detect", "--no-git", "--source", root, "--report-format",
                        "json", "--report-path", "-", "--exit-code", "0", "--redact"],
           "trufflehog": ["trufflehog", "filesystem", root, "--json", "--no-verification",
                          "--no-update"]}[tool]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False).stdout
    if tool == "gitleaks":
        found = {os.path.basename(r["File"]) for r in json.loads(out)}
    else:
        found = {os.path.basename(json.loads(x)["SourceMetadata"]["Data"]["Filesystem"]["file"])
                 for x in out.splitlines() if "DetectorName" in x}
    missed = {n for n in STARTS if n + ".sh" not in found}
    said = {n for n, (_s, who) in STARTS.items() if TOOLS[tool] in who}
    assert missed <= said
    assert said - missed <= {"zstd"}, "trufflehog reads some of those"
