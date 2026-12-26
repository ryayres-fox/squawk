"""What outside the command can make a scanner report less: the caller's
variables, a configuration file in the home or the working directory, a path
that cannot be read, and the most files one command names. Each was measured on
the real scanner first, 2026-12-24; the fakes here stand in for it."""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk

from support import needs_path

ROOT_READS_ALL = pytest.mark.skipif(os.geteuid() == 0, reason="root reads through mode 000")

#: A report each scanner could print that says it found nothing but did look.
CLEAN = {
    "gitleaks": "[]", "hadolint": "[]", "zizmor": "[]", "trufflehog": "",
    "trivy": '{"Results": [{"Target": "a", "Class": "config"}]}',
    "checkov": '{"summary": {"failed": 0, "resource_count": 1}, "results": {"failed_checks": []}}',
    "semgrep": '{"results": [], "errors": [], "paths": {"scanned": ["a.py"]}}',
    "bandit": '{"results": [], "errors": [], "metrics": {"a.py": {"loc": 1}, "_totals": {}}}',
    "syft": '{"artifacts": [{"name": "a", "version": "1"}]}',
    "grype": '{"matches": []}',
}
#: trufflehog prints nothing when it finds nothing, and counts on stderr.
SAYS = {"trufflehog": '{"level":"info-0","logger":"trufflehog","msg":"finished scanning",'
                      '"chunks":6,"bytes":718,"verified_secrets":0,"unverified_secrets":0}'}


@pytest.fixture
def scan(tmp_path, monkeypatch):
    """Run one stage through the real engine and runner with a fake scanner on
    PATH. Gives the stage's result, and what the scanner saw: its arguments, its
    working directory and its environment."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()

    def run(*stages, target, scope="repo", from_dir=None):
        bins = tmp_path / "bin"
        bins.mkdir(exist_ok=True)
        for tool in {squawk.STAGES[s].tool for s in stages}:
            fake = bins / tool
            fake.write_text(
                "#!%s\nimport json, os, sys\n"
                "json.dump({'argv': sys.argv[1:], 'cwd': os.getcwd(), 'env': dict(os.environ)},"
                " open(%r, 'w'))\nprint(%r)\nprint(%r, file=sys.stderr)\n"
                % (sys.executable, str(tmp_path / (tool + ".saw")), CLEAN[tool],
                   SAYS.get(tool, "")))
            fake.chmod(0o755)
        monkeypatch.setenv("PATH", "%s:%s" % (bins, os.environ["PATH"]))
        monkeypatch.chdir(from_dir or tmp_path)
        out = squawk.execute_service(
            squawk.Service("t", "T", "code", scope, stages, "instant", ""),
            str(target), str(tmp_path / "ev"), str(target))
        result = next(r for r in out["results"] if r.tool == squawk.STAGES[stages[-1]].tool)
        with open(tmp_path / (result.tool + ".saw"), encoding="utf-8") as fh:
            return result, json.load(fh), out
    return run


@pytest.fixture
def tree(tmp_path):
    top = tmp_path / "tree"
    (top / ".github" / "workflows").mkdir(parents=True)
    (top / ".github" / "workflows" / "ci.yml").write_text("on: push\n")
    (top / "Dockerfile").write_text("FROM scratch\n")
    (top / "a.py").write_text("x = 1\n")
    (top / "notes.txt").write_text("hello\n")
    return top


class TestTheCallersVariables:
    @pytest.mark.parametrize("tool, narrows, reaches", [
        ("trivy", ("TRIVY_SEVERITY", "TRIVY_CONFIG", "TRIVY_SKIP_DIRS", "TRIVY_NOT_YET_INVENTED"),
         ("TRIVY_PASSWORD", "TRIVY_CACHE_DIR", "TRIVY_DB_REPOSITORY", "TRIVY_SKIP_DB_UPDATE")),
        ("checkov", ("CKV_FRAMEWORK", "CKV_SKIP_CHECK", "CHECKOV_NO_OUTPUT", "BC_API_KEY"),
         ("BC_CA_BUNDLE", "CKV_SKIP_PACKAGE_UPDATE_CHECK")),
        ("gitleaks", ("GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML"), ()),
        ("hadolint", ("HADOLINT_IGNORE", "HADOLINT_FORMAT"), ()),
        ("grype", ("GRYPE_ONLY_NOTFIXED", "GRYPE_EXCLUDE", "GRYPE_FILE"),
         ("GRYPE_DB_CACHE_DIR", "GRYPE_REGISTRY_CA_CERT")),
        ("syft", ("SYFT_EXCLUDE", "SYFT_DEFAULT_CATALOGERS"), ("SYFT_REGISTRY_AUTH_TOKEN",)),
        ("semgrep", ("SEMGREP_BASELINE_COMMIT", "SEMGREP_RULES"), ("SEMGREP_APP_TOKEN",)),
        ("zizmor", ("ZIZMOR_CONFIG",), ("GH_TOKEN",)),
        ("schemathesis", ("SCHEMATHESIS_HOOKS",), ("HYPOTHESIS_PROFILE",)),
        ("nmap", ("NMAPDIR",), ("NMAP_PRIVILEGED",)),
        ("nuclei", ("NUCLEI_CONFIG_DIR", "PDCP_API_KEY", "ENABLE_CLOUD_UPLOAD"),
         ("NUCLEI_TEMPLATES_DIR",)),
        ("dockle", ("DOCKLE_IGNORES",), ("DOCKLE_AUTH_URL", "DOCKLE_HOST"))])
    def test_what_changes_the_report_goes_and_what_reaches_it_stays(
            self, monkeypatch, tool, narrows, reaches):
        for name in list(os.environ):
            if name.startswith(tool.upper()):
                monkeypatch.delenv(name)
        for name in narrows + reaches:
            monkeypatch.setenv(name, "x")
        cmd = ["/opt/" + tool, "x"]
        assert squawk.proc.env_set_aside(cmd) == sorted(narrows)
        child = squawk.proc.child_env(cmd)
        assert not [n for n in narrows if n in child]
        assert all(child[n] == "x" for n in reaches)

    def test_another_tools_variables_are_not_touched(self, monkeypatch):
        monkeypatch.setenv("TRIVY_SEVERITY", "LOW")
        assert squawk.proc.env_set_aside(["bandit", "-r", "."]) == []
        assert squawk.proc.env_set_aside(["grype"]) == []
        assert squawk.proc.env_set_aside([]) == []

    def test_a_run_records_the_name_and_never_the_value(self, scan, tree, monkeypatch):
        monkeypatch.setenv("TRIVY_SEVERITY", "SENTINEL-VALUE")
        result, saw, out = scan("trivy-config", target=tree)
        assert result.ran["env_set_aside"] == ["TRIVY_SEVERITY"]
        assert "TRIVY_SEVERITY" not in saw["env"]
        with open(os.path.join(out["run_dir"], "manifest.json"), encoding="utf-8") as fh:
            assert "SENTINEL-VALUE" not in fh.read()

    def test_squawks_own_settings_are_not_called_set_aside(self, monkeypatch):
        for name in ("TRIVY_DISABLE_TELEMETRY", "TRIVY_SKIP_VERSION_CHECK"):
            monkeypatch.setenv(name, "false")
        assert squawk.proc.env_set_aside(["trivy"]) == []
        assert squawk.proc.child_env(["trivy"])["TRIVY_DISABLE_TELEMETRY"] == "true"


class TestAScannersOwnFile:
    @pytest.mark.parametrize("stage", ["trivy-config", "trivy-fs", "checkov", "semgrep"])
    def test_it_does_not_start_where_squawk_was_started(self, scan, tree, tmp_path, stage):
        """trivy and checkov obey a file of theirs in the working directory."""
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        _result, saw, out = scan(stage, target=tree, from_dir=elsewhere)
        assert os.path.realpath(saw["cwd"]) == os.path.realpath(
            os.path.join(out["run_dir"], "raw"))

    def test_nor_does_an_image_scan(self, scan):
        _result, saw, _out = scan("trivy-image", target="app:1", scope="image")
        assert saw["cwd"].endswith("/raw") and saw["argv"][-1] == "app:1"

    @pytest.mark.parametrize("stages", [("syft",), ("syft", "grype")])
    def test_syft_and_grype_are_given_an_empty_one(self, scan, tree, stages):
        result, saw, out = scan(*stages, target=tree)
        assert saw["argv"][0] == "-c"
        with open(saw["argv"][1], encoding="utf-8") as fh:
            assert fh.read() == "{}\n"
        assert result.ran["config"] == os.path.relpath(saw["argv"][1], out["run_dir"])

    def test_checkovs_in_the_home_directory_is_named(self, scan, tree, tmp_path):
        """checkov reads it whatever it is told, so the stage line says so."""
        (tmp_path / "home" / ".checkov.yaml").write_text("check:\n  - CKV_DOCKER_3\nquiet: true\n")
        result, _saw, _out = scan("checkov", target=tree)
        assert result.ran["tool_config"] == ["~/.checkov.yaml sets check, quiet"]
        assert "its own config: ~/.checkov.yaml sets check, quiet" in result.detail

    def test_no_file_and_an_empty_file_say_nothing(self, tmp_path):
        assert squawk.core.checkov_config_narrowing(str(tmp_path)) == []
        (tmp_path / ".checkov.yml").write_text("# nothing\n")
        assert squawk.core.checkov_config_narrowing(str(tmp_path)) == []


class TestTheTargetIsOneFolder:
    @pytest.mark.parametrize("scope", ["repo", "dir"])
    @pytest.mark.parametrize("given", [".", "../tree"])
    def test_a_relative_target_means_the_same_to_every_scanner(self, scan, tree, scope, given):
        """semgrep runs from the run's own folder. Given `.` it scanned that
        folder and reported a clean tree."""
        _result, saw, out = scan("semgrep", target=given, scope=scope, from_dir=tree)
        assert saw["argv"][-1] == str(tree)
        with open(os.path.join(out["run_dir"], "manifest.json"), encoding="utf-8") as fh:
            assert json.load(fh)["target"] == str(tree)

    def test_an_image_name_is_left_alone(self, scan):
        _result, saw, _out = scan("syft", target="app", scope="image")
        assert saw["argv"][-1] == "app"

    def test_the_command_line_prints_the_folder_it_scans(self, tree, tmp_path, monkeypatch, capsys):
        monkeypatch.chdir(tree)
        monkeypatch.setenv("PATH", str(tmp_path / "none"))
        squawk.main(["run", "baggage", "--target", ".", "--evidence", str(tmp_path / "ev")])
        assert "Target  : %s\n" % tree in capsys.readouterr().out


@ROOT_READS_ALL
class TestWhatCannotBeRead:
    @pytest.fixture
    def shut(self, tree):
        """One file and one folder this user may not open."""
        (tree / "a.py").chmod(0)
        (tree / "deep").mkdir()
        (tree / "deep" / "b.txt").write_text("x\n")
        (tree / "deep").chmod(0)
        yield tree
        (tree / "deep").chmod(0o700)

    def test_both_kinds_are_listed_and_the_rest_is_not(self, shut):
        (shut / "gone").symlink_to(shut / "nowhere")
        for skipped in (".git", ".venv-old"):
            (shut / skipped).mkdir()
            (shut / skipped / "f").write_text("x")
            (shut / skipped / "f").chmod(0)
        assert squawk.core.unread_paths(str(shut)) == squawk.core.Unread(("deep",), ("a.py",))

    def test_a_tree_that_can_be_read_has_none(self, tree):
        assert squawk.core.unread_paths(str(tree)) == squawk.core.Unread()

    def test_a_single_file_target(self, tree):
        target = tree / "a.py"
        assert squawk.core.unread_paths(str(target)) == squawk.core.Unread()
        target.chmod(0)
        assert squawk.core.unread_paths(str(target)) == squawk.core.Unread((), ("a.py",))

    @pytest.mark.parametrize("stage", ["gitleaks", "trufflehog", "semgrep", "trivy-fs", "bandit"])
    def test_a_scan_that_missed_a_file_it_reads_is_a_gap(self, scan, shut, stage):
        """gitleaks left the file out and printed `no leaks found`."""
        result, _saw, out = scan(stage, target=shut, scope="dir")
        assert result.status == "gap", result
        assert result.ran["unread"] == ["a.py", "deep/"]
        assert ("2 path(s) in the target could not be read, so were not scanned: a.py, deep/"
                in result.detail)
        with open(os.path.join(out["run_dir"], "manifest.json"), encoding="utf-8") as fh:
            man = dict(json.load(fh), _dir=out["run_dir"])
        assert "7600" in [c["code"] for c in squawk.squawk_check(
            os.path.dirname(out["run_dir"]), man)]

    @pytest.mark.parametrize("stage", ["hadolint", "zizmor", "trivy-config", "checkov"])
    def test_a_file_it_would_not_have_read_is_no_loss_but_a_folder_is(self, scan, tree, stage):
        (tree / "a.py").chmod(0)
        (tree / "notes.txt").chmod(0)
        result, _saw, _out = scan(stage, target=tree)
        assert result.status == "ok" and "unread" not in result.ran, result
        (tree / "more").mkdir()
        (tree / "more").chmod(0)
        try:
            result, _saw, _out = scan(stage, target=tree)
        finally:
            (tree / "more").chmod(0o700)
        assert result.status == "gap" and result.ran["unread"] == ["more/"], result

    @pytest.mark.parametrize("tool, name", [
        ("hadolint", "x/api.Dockerfile"), ("hadolint", "Containerfile"), ("bandit", "x/a.py"),
        ("zizmor", ".github/workflows/ci.yml"), ("zizmor", "x/action.yaml"),
        ("checkov", "main.tf"), ("syft", "requirements.txt"), ("grype", "requirements.txt"),
        ("osv-scanner", "go.mod")])
    def test_a_file_of_its_own_kind_is(self, tool, name):
        unread = squawk.core.Unread((), (name,))
        assert squawk.core.unread_by(tool, "", [tool], unread) == [name]

    def test_gitleaks_over_a_repository_reads_history_and_not_the_files(self):
        unread = squawk.core.Unread(("d",), ("f",))
        assert squawk.core.unread_by("gitleaks", "detect", ["gitleaks", "detect"], unread) == []
        assert squawk.core.unread_by("gitleaks", "detect", ["gitleaks", "--no-git"],
                                     unread) == ["d/", "f"]

    def test_an_image_with_the_name_of_a_folder_is_not_looked_for_on_disk(self, scan, shut):
        result, _saw, _out = scan("syft", target="tree", scope="image", from_dir=shut.parent)
        assert result.status == "ok" and "unread" not in result.ran

    def test_a_long_list_is_cut_on_the_line_and_whole_in_the_record(self, scan, tree):
        for n in range(5):
            (tree / ("f%d" % n)).write_text("x")
            (tree / ("f%d" % n)).chmod(0)
        result, _saw, _out = scan("trufflehog", target=tree)
        assert result.detail.endswith("not scanned: f0, f1, f2, and 2 more")
        assert len(result.ran["unread"]) == 5


class TestTheMostFilesOneCommandNames:
    @pytest.mark.parametrize("stage, unit, where", [
        ("hadolint", "Dockerfiles", "d%d/Dockerfile"),
        ("zizmor", "workflow files", ".github/workflows/w%d.yml")])
    def test_the_rest_are_counted_and_the_scan_is_a_gap(
            self, scan, tmp_path, monkeypatch, stage, unit, where):
        top = tmp_path / "many"
        for n in range(6):
            path = top / (where % n)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("FROM scratch\n")
        for module in (squawk.stages, squawk.engine):
            monkeypatch.setattr(module, "HANDED_LIMIT", 4)
        result, saw, _out = scan(stage, target=top)
        assert len([a for a in saw["argv"] if a.startswith(str(top))]) == 4
        assert result.status == "gap", result
        assert "2 %s past the first 4 were not scanned" % unit in result.detail
        assert result.ran["left_out"] == {"files": 2, "unit": unit}
        for n in (4, 5):
            (top / (where % n)).unlink()
        result, _saw, _out = scan(stage, target=top)
        assert result.status == "ok" and "left_out" not in result.ran, "exactly the limit"


    @pytest.mark.parametrize("stage, where", [
        ("hadolint", "d%d.Dockerfile"), ("zizmor", ".github/workflows/w%d.yml")])
    def test_the_real_limit_is_not_a_silent_one(self, scan, tmp_path, stage, where):
        """Both searches used to stop at 500 themselves, so nothing knew of more."""
        top = tmp_path / "many"
        (top / ".github" / "workflows").mkdir(parents=True)
        for n in range(squawk.stages.HANDED_LIMIT + 2):
            (top / (where % n)).write_text("on: push\n")
        result, _saw, _out = scan(stage, target=top)
        assert result.status == "gap" and result.ran["left_out"]["files"] == 2, result


class TestWalkTree:
    def test_it_lists_what_os_walk_lists(self, tree):
        (tree / "linked").symlink_to(tree / ".github")
        (tree / "b" / "c").mkdir(parents=True)
        want = []
        for here, dirs, files in os.walk(str(tree)):
            dirs.sort()
            want.append((here, list(dirs), sorted(files)))
        assert list(squawk.core.walk_tree(str(tree))) == want

    def test_a_pruned_folder_is_not_entered(self, tree):
        seen = []
        for here, dirs, _files in squawk.core.walk_tree(str(tree)):
            seen.append(here)
            dirs[:] = []
        assert seen == [str(tree)]

    def test_a_folder_too_deep_to_open_is_named(self, tmp_path, monkeypatch):
        """Past the longest path the system takes, no scanner can read either."""
        top = tmp_path / "t"
        top.mkdir()
        monkeypatch.chdir(top)
        name = "d" * 200
        depth = os.pathconf(str(top), "PC_PATH_MAX") // len(name) + 2
        for _ in range(depth):
            os.mkdir(name)
            os.chdir(name)
        try:
            unread = squawk.core.unread_paths(str(top))
            assert len(unread.dirs) == 1 and set(unread.dirs[0].split("/")) == {name}
        finally:
            for _ in range(depth):
                os.chdir("..")
                os.rmdir(name)

    def test_a_very_deep_tree_does_not_stop_a_scan(self, tmp_path, monkeypatch):
        """`os.walk` raised RecursionError here on Python 3.9 and 3.11."""
        top = tmp_path / "t"
        top.mkdir()
        monkeypatch.chdir(top)
        depth = sys.getrecursionlimit() + 200
        needs_path(top, depth * len("/d") + len("/Dockerfile"))
        for _ in range(depth):
            os.mkdir("d")
            os.chdir("d")
        with open("Dockerfile", "w", encoding="utf-8") as fh:
            fh.write("FROM scratch\n")
        try:
            found = squawk.stages.dockerfiles_in(str(top))
            assert [os.path.basename(f) for f in found] == ["Dockerfile"]
            assert squawk.core.tree_config_found("bandit", str(top)) == []
            assert squawk.core.tree_config_found("trivy", str(top), "config") == []
        finally:
            # From the bottom up: pytest's own clean-up recurses too.
            os.remove("Dockerfile")
            for _ in range(depth):
                os.chdir("..")
                os.rmdir("d")
