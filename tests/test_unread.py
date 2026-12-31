"""What a file that a scanner did not read in full holds back, and what it does not.

The names and the reports are shaped like those of checkov 3.4.15, trivy 0.77.0, grype
0.124.0 and osv-scanner 2.7.0 for one tree with a file of it broken (2026-12-30).
"""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk
from squawk import core, engine, evidence, scanners
from squawk.unread import FOUND_IN, HeldBack, kind_of, kinds_held, places_of


@pytest.mark.parametrize("path,kind", [
    ("a/main.tf", "terraform"), ("a/main.tf.json", "terraform"), ("prod.tfvars", "terraform"),
    ("js/package-lock.json", "npm"), ("yarn.lock", "npm"), ("pnpm-lock.yaml", "npm"),
    ("py/requirements-dev.txt", "python"), ("uv.lock", "python"), ("java/pom.xml", "java"),
    ("lib/x.jar", "java"), ("go/go.sum", "go"), ("Cargo.lock", "rust"), ("Gemfile", "ruby"),
    ("composer.lock", "php"), ("App.csproj", "dotnet"), ("packages.lock.json", "dotnet"),
    ("api/Dockerfile.prod", "dockerfile"), ("x.dockerfile", "dockerfile"),
    ("chart/Chart.yaml", "manifest"), ("cfn/t.JSON", "manifest"), ("a\\b\\main.tf", "terraform"),
    ("mix.lock", ""), ("bin/tool", ""), ("notes.txt", ""), ("", ""), (None, ""),
    ("main.tf/readme", ""), ("main.tf\n", "")])
def test_the_kind_of_a_file(path, kind):
    assert kind_of(path) == kind


def test_a_file_of_no_known_kind_could_have_held_anything():
    assert kinds_held(["Cargo.lock", "mix.lock"]) is None and kinds_held([]) is None
    assert kinds_held(["Cargo.lock", "go.mod"]) == ["go", "rust"]
    assert kinds_held(["values.yaml"]) == ["manifest", "terraform"]
    assert kinds_held(["main.tf"]) == ["terraform"]


class TestWhatAFindingWasIn:
    def test_a_package_from_before_this_was_kept_is_in_a_file_not_known(self):
        """Its record names one file, or none, and the package may be in another."""
        for tool, detail in (("grype", {}), ("osv-scanner", {}), ("trivy", {"package": "p"})):
            old = {"scanner": tool, "path": "package.json", "detail": detail}
            assert places_of(old) == [""]
            assert HeldBack(kinds=frozenset({"rust"})).holds(old)
            assert places_of(dict(old, detail={FOUND_IN: ["go.mod"]})) == ["go.mod"]

    def test_any_other_is_in_its_own(self):
        for f in ({"scanner": "trivy", "path": "a.tf", "detail": {"rule": "r"}},
                  {"scanner": "checkov", "path": "a.tf", "detail": None}):
            assert places_of(f) == ["a.tf"]
        assert places_of({}) == [""]

    def test_nothing_unread_holds_nothing(self):
        assert not HeldBack() and not HeldBack().holds({"scanner": "checkov", "path": "a.tf"})


LOCKS = ("js/package-lock.json", "py/poetry.lock")


def trivy_report(*files):
    return json.dumps({"SchemaVersion": 2, "Results": [
        {"Target": at, "Vulnerabilities": [
            {"VulnerabilityID": "CVE-1", "PkgName": "p", "InstalledVersion": "1"}]}
        for at in files]})


def grype_report(*files):
    return json.dumps({"matches": [
        {"vulnerability": {"id": "CVE-1"}, "artifact": {
            "name": "p", "version": "1", "locations": [{"path": "/" + at}]}} for at in files]})


def osv_report(*files):
    return json.dumps({"results": [
        {"source": {"path": "/t/" + at, "type": "lockfile"}, "packages": [{
            "package": {"name": "p", "version": "1", "ecosystem": "npm"},
            "vulnerabilities": [{"id": "CVE-1"}], "groups": [{"ids": ["CVE-1"]}]}]}
        for at in files]})


@pytest.mark.parametrize("tool,report", [
    ("trivy", trivy_report), ("grype", grype_report), ("osv-scanner", osv_report)])
def test_a_package_finding_names_every_file_it_is_in(tool, report):
    """It stands for all of them. With the first alone, a fix there closed it while the
    second file, which could not be read, may still have it."""
    found = scanners.NORMALIZERS[tool](report(*reversed(LOCKS), LOCKS[0]), "/t")
    assert found and all(f.detail[FOUND_IN] == list(LOCKS) for f in map(_sorted, found))


def test_a_package_grype_gives_no_file_for_is_in_one_not_known():
    """Also where the same package stands in the report again, with its file."""
    data = json.loads(grype_report(*LOCKS))
    data["matches"][0]["artifact"]["locations"] = []
    for f in scanners.NORMALIZERS["grype"](json.dumps(data), "/t"):
        assert "" in places_of(f._asdict())


def _sorted(f):
    return f._replace(detail={**f.detail, FOUND_IN: sorted(f.detail[FOUND_IN])})


def test_trivy_names_a_broken_pom_without_its_own_words():
    line = ('2026-12-30T00:00:00Z\tDEBUG\t[analyzer] Analysis error\terr="java/pom.xml parse '
            'error: failed to parse java/pom.xml: failed to parse POM: xml decode error"\n')
    assert scanners.COVERAGE["trivy"](trivy_report(), "", line).unparsed == ("java/pom.xml",)


class Tree:
    """Scans of one folder by a stand-in for checkov, through the engine. It reports each
    file with `bug` in it. A broken one is named, and takes its whole kind along."""

    def __init__(self, tmp_path, monkeypatch, tool="checkov"):
        self.path, self.root = str(tmp_path / "code"), str(tmp_path / "ev")
        os.makedirs(self.path)
        stamps = iter(range(1, 60))
        monkeypatch.setattr(engine, "run_id", lambda _s: "20260101T0000%02dZ" % next(stamps))
        monkeypatch.setattr(engine, "tool_path", lambda _t: "/bin/true")
        monkeypatch.setattr(engine, "tool_version", lambda _t: "1")
        monkeypatch.setattr(engine, "run_cmd", lambda *_a, **_k: (1, self.report(), ""))
        spec = squawk.stages.STAGES[tool]
        self.service = squawk.SERVICES["contraband"]._replace(stages=(tool,))
        assert spec.tool == tool

    def put(self, **files):
        for name, text in files.items():
            with open(os.path.join(self.path, NAMES[name]), "w", encoding="utf-8") as fh:
                fh.write(text)

    def report(self):
        text = {}
        for name in NAMES.values():
            if os.path.exists(os.path.join(self.path, name)):
                with open(os.path.join(self.path, name), encoding="utf-8") as fh:
                    text[name] = fh.read()
        broken = [n for n in text if text[n] == "broken"]
        lost = {kind_of(n) for n in broken}
        checks = [{"check_id": "CKV_1", "check_name": "c", "file_path": "/" + n, "resource": "r",
                   "file_abs_path": os.path.join(self.path, n), "file_line_range": [1, 1]}
                  for n in text if "bug" in text[n] and kind_of(n) not in lost]
        return json.dumps({"check_type": "terraform", "summary": {"resource_count": 9},
                           "results": {"failed_checks": checks, "parsing_errors": [
                               os.path.join(self.path, n) for n in broken]}})

    def scan(self):
        squawk.execute_service(self.service, self.path, self.root, self.path)
        return self

    man = property(lambda self: evidence.list_runs(self.root)[0])
    row = property(lambda self: self.man["ledger"][0])

    def status(self):
        first = evidence.list_runs(self.root)[-1]
        path_of = {f["identity"]: f["path"] for f in evidence.load_findings(first["_dir"])}
        line = evidence.remediation_timeline(self.root, self.man)
        return {path_of[i]: h["status"] for (_t, i), h in line.items() if i in path_of}


NAMES = {"main": "main.tf", "mod": "mod.tf", "docker": "Dockerfile", "odd": "x.conf"}


@pytest.fixture
def tree(tmp_path, monkeypatch):
    made = Tree(tmp_path, monkeypatch)
    made.put(main="bug", mod="bug", docker="bug")
    return made.scan()


class TestThroughTheEngine:
    def test_a_fix_in_a_file_of_another_kind_closes(self, tree):
        assert tree.row["status"] == "ok" and set(tree.status()) == {
            "main.tf", "mod.tf", "Dockerfile"}
        tree.put(main="broken", docker="fine")
        tree.scan()
        assert tree.row["status"] == "gap" and tree.row["ran"]["kinds_unread"] == ["terraform"]
        assert "rest_read" not in tree.row["ran"]       # an older Squawk then closes nothing
        assert tree.status() == {"main.tf": "open", "mod.tf": "open", "Dockerfile": "resolved"}

    def test_the_comparison_of_two_runs_says_the_same(self, tree):
        tree.put(main="broken", docker="fine")
        newer, older = evidence.list_runs(tree.scan().root)
        [gone] = evidence.diff_runs(older, newer)["checkov"]["removed"]
        assert "Dockerfile" in gone
        assert len(evidence.diff_runs(older, newer)["checkov"]["not_read"]) == 2

    def test_the_report_says_the_same(self, tree):
        tree.put(main="broken", docker="fine")
        newer, older = evidence.list_runs(tree.scan().root)
        says = {f["path"]: squawk.report._answers_for(newer, f, older)
                for f in evidence.load_findings(older["_dir"])}
        assert says == {"main.tf": False, "mod.tf": False, "Dockerfile": True}

    def test_read_again_and_put_right_it_closes(self, tree):
        tree.put(main="broken")
        tree.scan().put(main="fine")
        tree.scan()
        assert tree.status() == {"main.tf": "resolved", "mod.tf": "open", "Dockerfile": "open"}

    def test_a_broken_file_of_no_known_kind_holds_everything(self, tree):
        tree.put(odd="broken", docker="fine")
        tree.scan()
        assert "kinds_unread" not in tree.row["ran"]
        assert set(tree.status().values()) == {"open"}

    def test_a_file_that_could_not_be_opened_holds_everything(self):
        ran = {"unread": ["main.tf"], "unparsed": ["mod.tf"]}
        assert engine._with_unread("ok", "", ran, "checkov")[0] == "gap"
        assert "kinds_unread" not in ran

    def test_a_scan_that_failed_closes_nothing(self):
        ran = {"unparsed": ["main.tf"]}
        assert engine._with_unread("error", "", ran, "checkov")[0] == "error"
        assert "kinds_unread" not in ran


def _look(status, **ran):
    return core.StageResult("checkov", "directory", status, "", [], 0, None, ran=ran)


@pytest.mark.parametrize("first,second,kinds", [
    ({"kinds_unread": ["rust"], "unparsed": ["Cargo.lock"]},
     {"kinds_unread": ["go"], "unparsed": ["go.mod"]}, ["go", "rust"]),
    ({"rest_read": True, "unparsed": ["a.yaml"]},
     {"kinds_unread": ["rust"], "unparsed": ["Cargo.lock"]}, ["manifest", "rust", "terraform"]),
    ({"unparsed": ["go.mod"], "unread": ["secret"]},
     {"kinds_unread": ["rust"], "unparsed": ["Cargo.lock"]}, None)])
def test_two_looks_hold_back_what_either_did_not_read(first, second, kinds):
    ran = dict(first)
    engine._joined(_look("gap", **first), _look("gap", **second), ran, [])
    assert ran.get("kinds_unread") == kinds and "rest_read" not in ran
