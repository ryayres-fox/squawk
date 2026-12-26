"""The two scripts the public workflows lean on: `dev/sbom.py`, which says what
is in a release, and `dev/codeql_gate.py`, which decides whether a code scan
passes. Each can be wrong in one way that looks right, so that way is tested:
an SBOM that leaves something out, and a scan that read nothing.
"""

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _script(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "dev" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sbom = _script("sbom")
gate = _script("codeql_gate")


def _archive(path, **files):
    """A small app: a package `squawk` with a version, and `files` beside it."""
    members = {"__main__.py": "import squawk.core\n", "squawk/__init__.py": "",
               "squawk/core.py": '__version__ = "9.9.9"\n'}
    members.update({k.replace("__slash__", "/") + ".py": v for k, v in files.items()})
    with zipfile.ZipFile(path, "w") as z:
        for name, text in members.items():
            z.writestr(zipfile.ZipInfo(name, (2026, 1, 2, 3, 4, 6)), text)
    return path


class TestTheSbomSaysWhatIsInTheRelease:
    @pytest.fixture(scope="class")
    def built(self, tmp_path_factory):
        """The real app, built the way the release builds it, in a copy."""
        if shutil.which("bash") is None:
            pytest.skip("no bash to run build-zipapp.sh")
        top = tmp_path_factory.mktemp("build")
        shutil.copytree(ROOT / "squawk", top / "squawk",
                        ignore=shutil.ignore_patterns("__pycache__"))
        for name in ("squawk.py", "install-tools.sh", "build-zipapp.sh", "LICENSE",
                     "NOTICE", "pyproject.toml", "README.md"):
            shutil.copy(ROOT / name, top / name)
        done = subprocess.run(["bash", str(top / "build-zipapp.sh")], cwd=top,
                              capture_output=True, text=True, timeout=120)
        assert done.returncode == 0, done.stdout + done.stderr
        return top / "dist" / "squawk.pyz"

    def test_every_file_in_the_app_is_listed_with_its_hash(self, built):
        listed = {c["name"]: c["hashes"] for c in sbom.document(built)["components"]}
        with zipfile.ZipFile(built) as z:
            held = {i.filename: [{"alg": "SHA-256",
                                  "content": hashlib.sha256(z.read(i)).hexdigest()}]
                    for i in z.infolist() if not i.is_dir()}
        assert listed == held
        assert "squawk/core.py" in listed

    def test_it_names_the_app_its_version_and_its_hash(self, built):
        import squawk
        doc = sbom.document(built)
        about = doc["metadata"]["component"]
        assert about["name"] == "squawk"
        assert about["version"] == squawk.__version__
        assert about["hashes"][0]["content"] == hashlib.sha256(built.read_bytes()).hexdigest()
        assert doc["dependencies"] == [{"ref": about["bom-ref"], "dependsOn": []}]

    def test_the_same_app_gives_the_same_bytes(self, built, tmp_path):
        other = shutil.copy(built, tmp_path / "renamed.pyz")
        one, two = (subprocess.run([sys.executable, str(ROOT / "dev/sbom.py"), str(p)],
                                   capture_output=True, check=True, timeout=60).stdout
                    for p in (built, other))
        assert one == two
        assert json.loads(one)["bomFormat"] == "CycloneDX"

    @pytest.mark.parametrize("line", [
        "import notapackage", "from notapackage.inner import x",
        "def f():\n    import notapackage", "import os, notapackage as n"])
    def test_an_app_that_needs_something_else_gets_no_sbom(self, tmp_path, capsys, line):
        """"No dependencies" is the claim a reader relies on."""
        path = _archive(tmp_path / "a.pyz", squawk__slash__extra=line + "\n")
        assert sbom.main([str(path)]) == 1
        out, err = capsys.readouterr()
        assert out == "" and "notapackage" in err

    def test_an_installed_package_is_not_mistaken_for_python_s_own(self, tmp_path, capsys):
        """pytest is importable here, which is how a real one would be missed."""
        path = _archive(tmp_path / "a.pyz", squawk__slash__extra="import pytest\n")
        assert sbom.main([str(path)]) == 1
        assert "pytest" in capsys.readouterr().err

    @pytest.mark.parametrize("folder", ["site-packages", "dist-packages"])
    def test_nor_is_one_installed_inside_python_s_own_folder(self, monkeypatch, folder):
        """Where a system Python puts them: under the standard library's path."""
        import sysconfig
        origin = os.path.join(sysconfig.get_path("stdlib"), folder, "extra", "__init__.py")
        monkeypatch.setattr(sbom.importlib.util, "find_spec",
                            lambda name: importlib.util.spec_from_file_location(name, origin))
        assert not sbom._in_stdlib("extra")

    def test_its_own_modules_and_python_s_are_fine(self, tmp_path):
        path = _archive(tmp_path / "a.pyz", squawk__slash__extra=(
            "import json, sys, sqlite3\nfrom . import core\nfrom squawk import core\n"))
        assert sbom.document(path)["metadata"]["timestamp"] == "2026-01-02T03:04:06Z"

    @pytest.mark.parametrize("break_it", ["missing", "not a zip", "no version"])
    def test_a_file_it_cannot_describe_gets_no_sbom(self, tmp_path, capsys, break_it):
        path = tmp_path / "a.pyz"
        if break_it == "not a zip":
            path.write_text("no")
        elif break_it == "no version":
            _archive(path, squawk__slash__core="x = 1\n")
        assert sbom.main([str(path)]) == 1
        assert capsys.readouterr().out == ""


def _sarif(folder, language, results=(), read=1, finished=True, broken=()):
    """One result file, in the shape CodeQL 2.27 writes. It lists a file with a
    syntax error as read, and says beside that what went wrong with it."""
    notes = [{"descriptor": {"id": language + "/diagnostics/successfully-extracted-files"}}] * read
    notes.append({"descriptor": {"id": "py/baseline/expected-extracted-files"}})
    notes += [{"descriptor": {"id": language + "/diagnostics/" + kind},
               "message": {"text": "Extraction failed in /x/%s with error Syntax Error" % name},
               "locations": [{"physicalLocation": {"artifactLocation": {"uri": name}}}]}
              for kind, name in broken]
    (folder / (language + ".sarif")).write_text(json.dumps({"runs": [{
        "invocations": [{"executionSuccessful": finished,
                         "toolExecutionNotifications": notes}],
        "results": [{"ruleId": rule, "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": name}, "region": {"startLine": line}}}]}
            for rule, name, line in results]}]}))


ENTRY = {"rule": "py/redos", "file": "a.py", "lines": ["risky(x)"], "why": "read, and harmless"}
REDOS = ("py/redos", "a.py", 3)


class TestACodeScanPassesOnlyWhenItRanAndFoundNothingNew:
    @pytest.fixture
    def judge(self, tmp_path, monkeypatch, capsys):
        """judge(accepted, py=…): the exit code and what was printed."""
        def run(accepted=(), py=(), skip=None, **how):
            for language in gate.LANGUAGES:
                if language != skip:
                    _sarif(tmp_path, language, py if language == "py" else (),
                           **(how if language == "py" else {}))
            path = tmp_path / "accepted.json"
            path.write_text(json.dumps(list(accepted)))
            for name in ("a.py", "b.py"):
                (tmp_path / name).write_text("import x\n\n    risky(x)\nother(x)\n    risky(x)\n")
            monkeypatch.setattr(gate, "ACCEPTED", path)
            monkeypatch.setattr(gate, "TREE", tmp_path)
            code = gate.main([str(tmp_path)])
            both = capsys.readouterr()
            return code, both.out + both.err
        return run

    def test_nothing_found_passes(self, judge):
        assert judge() == (0, "\n0 findings, all of them accepted\n")

    def test_a_finding_fails_and_is_named(self, judge):
        code, said = judge(py=[REDOS])
        assert code == 1
        assert "py/redos a.py:3" in said and "1 found, 0 accepted: risky(x)" in said

    def test_an_accepted_finding_passes(self, judge):
        assert judge([ENTRY], py=[REDOS])[0] == 0

    def test_it_stays_accepted_when_its_line_number_moves(self, judge):
        assert judge([ENTRY], py=[("py/redos", "a.py", 5)])[0] == 0

    @pytest.mark.parametrize("found", [
        [REDOS] * 2, [("py/redos", "b.py", 3)], [("py/other", "a.py", 3)]])
    def test_an_acceptance_covers_one_rule_in_one_file_that_many_times(self, judge, found):
        assert judge([ENTRY], py=found)[0] == 1

    def test_a_new_finding_does_not_take_the_place_of_an_accepted_one(self, judge):
        """The list held a count for each rule and file. One finding fixed and
        another added left the count right, and the new one passed as read."""
        code, said = judge([ENTRY], py=[("py/redos", "a.py", 4)])
        assert code == 1
        assert "1 found, 0 accepted: other(x)" in said
        assert "0 found, 1 accepted. Bring the entry up to date: risky(x)" in said

    @pytest.mark.parametrize("kind", ["extraction-errors", "extraction-warnings"])
    def test_a_file_codeql_could_not_read_fails(self, judge, kind):
        """JavaScript's are errors and Python's are warnings."""
        code, said = judge(broken=[(kind, "a.py")])
        assert code == 1 and "a.py: CodeQL could not read this file" in said

    def test_a_finding_in_a_file_that_is_not_here_fails(self, judge):
        code, said = judge(py=[("py/redos", "gone.py", 1)])
        assert code == 1 and "could not read the results" in said

    def test_an_acceptance_that_matches_nothing_fails(self, judge):
        """Left in the list, it would hide the next finding of that kind."""
        code, said = judge([ENTRY])
        assert code == 1 and "up to date" in said

    def test_an_acceptance_needs_a_reason(self, judge):
        assert judge([dict(ENTRY, why=" ")], py=[REDOS])[0] == 1

    def test_the_same_place_is_not_accepted_twice(self, judge):
        code, said = judge([ENTRY, ENTRY], py=[REDOS])
        assert code == 1 and "twice" in said

    @pytest.mark.parametrize("language", gate.LANGUAGES)
    def test_a_language_with_no_results_file_fails(self, judge, language):
        code, said = judge(skip=language)
        assert code == 1 and language + ": no file of this language was read" in said

    def test_a_scan_that_read_no_files_fails(self, judge):
        """It found nothing, and the scan itself calls that a success."""
        code, said = judge(read=0)
        assert code == 1 and "py: no file of this language was read" in said

    def test_a_scan_that_did_not_finish_fails(self, judge):
        assert judge(finished=False)[0] == 1

    @pytest.mark.parametrize("text", ["", "[]", "{}", '{"runs": [{}]}'])
    def test_a_results_file_it_cannot_read_fails(self, judge, tmp_path, text):
        (tmp_path / "zz.sarif").write_text(text)
        code, said = judge()
        assert code == 1 and "could not read the results" in said

    def test_the_real_list_names_files_that_exist_and_says_why(self):
        entries = json.loads((ROOT / "dev/codeql-accepted.json").read_text(encoding="utf-8"))
        assert entries
        for entry in entries:
            assert set(entry) == {"rule", "file", "lines", "why"}, entry
            assert entry["lines"] and len(entry["why"].split()) > 5, entry
            code = (ROOT / entry["file"]).read_text(encoding="utf-8").split("\n")
            assert set(entry["lines"]) <= {line.strip() for line in code}, entry
