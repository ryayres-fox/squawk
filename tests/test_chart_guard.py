"""checkov reads what is in the target, all of it, and leaves it as it was."""

import os
import shutil
import subprocess
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk
import squawk.engine as E
from squawk import unlisted
from squawk.chart_guard import (
    charts_as_they_are,
    charts_rendered,
    checkov_log,
    not_installed,
)
from squawk.evidence import list_runs, remediation_timeline

POD = ("apiVersion: v1\nkind: Pod\nmetadata: {name: %s}\n"
       "spec: {containers: [{name: c, image: \"x:1\", securityContext: {privileged: true}}]}\n")
GROUP = ('resource "aws_security_group" "a" {\n  ingress {\n    from_port = 22\n    to_port = 22\n'
         '    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n')


def _chart(at, name, repository=""):
    (at / "templates").mkdir(parents=True)
    (at / "templates" / "p.yaml").write_text(POD % name)
    needs = "dependencies:\n- {name: lib, version: 1.0.0, repository: \"%s\"}\n" % repository
    (at / "Chart.yaml").write_text("apiVersion: v2\nname: %s\nversion: 1.0.0\n%s"
                                   % (name, needs if repository else ""))


@pytest.fixture
def fake(tmp_path, monkeypatch):
    """A `helm` that prints the words it was given."""
    prog = tmp_path / "it's bin" / "helm"
    prog.parent.mkdir()
    prog.write_text("#!/bin/sh\nfor a; do echo \"$a\"; done\n")
    prog.chmod(0o755)
    monkeypatch.setenv("PATH", "%s:%s" % (prog.parent, os.environ["PATH"]))


@pytest.mark.parametrize("given, left", [
    (["template", "--dependency-update", "/a b/c"], ["template", "/a b/c"]),
    (["template", "--dependency-update=true", "x*", "-f", ""], ["template", "x*", "-f", ""]),
    (["dependency", "list", "$HOME"], ["dependency", "list", "$HOME"])])
def test_the_one_option_is_dropped_and_the_rest_is_kept(fake, given, left):
    with charts_as_they_are("checkov") as env:
        said = subprocess.run(["helm", *given], env={**os.environ, **env}, check=True,
                              capture_output=True, text=True).stdout
    assert said.split("\n")[:-1] == left


def test_another_scanner_and_a_machine_without_helm_are_told_nothing(fake, monkeypatch):
    with charts_as_they_are("trivy") as env:
        assert env == {}
    monkeypatch.setenv("PATH", "/nowhere")
    with charts_as_they_are("checkov") as env:
        assert env == {}


def _said(level, text):
    return "2026-12-30 14:19:09,195 [MainThread  ] [%s]  %s\n" % (level, text)


#: checkov's own words (3.4.15), the folders apart.
LOG = ("checkov: a line before the log starts\n"
       + _said("INFO ", "Checking necessary system dependencies for helm checks.")
       + _said("INFO ", "Failed to load chart metadata from /t/bad/Chart.yaml.")
       + 'Traceback (most recent call last):\n  File "runner.py", line 227\n'
       + _said("INFO ", "Done helm run for: /t/a b/good")
       + _said("INFO ", "Done helm run for: /t/odd")
       + _said("INFO ", "Error parsing output odd at dir: /t/odd. Working dir: /tmp/x.")
       + _said("WARNI", "Failed processing helm chart c at dir: /t/c. Working dir: /tmp/x. "
                        "Failure details: a\n  second line"))


class TestTheLog:
    def test_the_charts_it_read_are_known(self):
        assert charts_rendered(LOG, "/t") == ["a b/good"]
        assert charts_rendered("", "/t") == []

    def test_none_was_when_it_gave_their_report_up(self):
        gave_up = _said("WARNI", "Failed to run Kubernetes runner on charts [('/t/a b/good', {})]")
        assert charts_rendered(LOG + gave_up, "/t") == []

    def test_a_reader_gets_what_it_warns_of(self):
        lines = LOG.splitlines()
        assert checkov_log(LOG).splitlines() == [lines[0], *lines[-2:]]
        assert checkov_log("") == ""


def _missed(root, listed=(), rendered=(), args=()):
    report = '{"results": {"passed_checks": [%s]}}' % ", ".join(
        '{"file_path": "/%s"}' % f for f in listed)
    return unlisted.not_read("checkov", "directory", report, str(root), list(args), rendered)


class TestWhatWasNotRendered:
    @pytest.fixture
    def tree(self, tmp_path):
        _chart(tmp_path / "a", "a")
        _chart(tmp_path / "b", "b")
        _chart(tmp_path / "node_modules" / "c", "c")
        for over in ("yaml", "yml"):
            (tmp_path / over).mkdir()
            (tmp_path / over / ("kustomization." + over)).write_text("resources: [../x.yaml]\n")
        return tmp_path

    def test_a_chart_is_a_file_that_was_not_read(self, tree):
        assert _missed(tree, rendered=["a"]).files == ["b/Chart.yaml"]
        assert _missed(tree, rendered=["a", "b"]).files == []

    def test_a_chart_at_the_top(self, tmp_path):
        _chart(tmp_path / "t", "t")
        assert _missed(tmp_path / "t").files == ["Chart.yaml"]
        assert _missed(tmp_path / "t", rendered=["."]).files == []

    def test_a_kustomization_may_have_been_read(self, tree):
        got = _missed(tree, ["yml/kustomization.yml"], ["a", "b"])
        assert (got.files, got.perhaps) == ([], ("yaml/kustomization.yaml",))

    @pytest.mark.parametrize("args, files, perhaps", [
        (["--skip-framework", "helm"], 0, 2), (["--framework=terraform,helm"], 2, 0),
        (["--skip-path", "/b/", "--skip-path", "yml$"], 1, 1)])
    def test_what_a_person_leaves_out_is_none(self, tree, args, files, perhaps):
        got = _missed(tree, args=args)
        assert (len(got.files), len(got.perhaps)) == (files, perhaps)

    def test_the_program_that_is_not_here_is_named(self, tree, monkeypatch):
        monkeypatch.setenv("PATH", "/nowhere")
        assert _missed(tree).missing == (
            "helm is not installed, so 2 chart(s) were not rendered",
            "neither kubectl nor kustomize is installed, so 2 kustomization(s) were not built")
        assert not_installed([], []) == ()


@pytest.mark.skipif(not shutil.which("checkov"), reason="needs checkov")
class TestTheScan:
    def _run(self, target, tmp_path):
        (tmp_path / "raw").mkdir()
        raw = str(tmp_path / "raw" / "checkov.json")
        ctx = squawk.RunContext(str(target), "repo", raw, str(target))
        return E._run_one_stage(squawk.STAGES["checkov"], ctx, raw, str(target), str(tmp_path))

    @pytest.mark.skipif(not shutil.which("helm"), reason="needs helm")
    def test_a_chart_is_rendered_or_named_and_nothing_is_written(self, tmp_path):
        target = tmp_path / "src"
        _chart(target / "lib", "lib")
        _chart(target / "whole", "whole", "file://../lib")
        shutil.copytree(str(target / "lib"), str(target / "whole" / "charts" / "lib"))
        _chart(target / "short", "short", "file://../lib")
        before = {p: p.stat().st_mtime_ns for p in target.rglob("*")}
        res = self._run(target, tmp_path)
        assert {p: p.stat().st_mtime_ns for p in target.rglob("*")} == before
        assert res.status == "gap" and res.ran["unparsed"] == ["short/Chart.yaml"], res.detail
        assert any("whole" in f.path for f in res.findings), [f.path for f in res.findings]

    @pytest.mark.parametrize("broken", ["  x: [\n", None, ""])
    def test_a_chart_it_leaves_out_without_a_word_is_named(self, tmp_path, broken):
        """One that does not parse, one with no name, and an empty one."""
        target = tmp_path / "src"
        _chart(target / "good", "good")
        _chart(target / "bad", "bad")
        about = target / "bad" / "Chart.yaml"
        about.write_text("version: 1.0.0\n" if broken is None else
                         about.read_text() + broken if broken else "# nothing\n")
        res = self._run(target, tmp_path)
        helm = bool(shutil.which("helm"))
        assert res.status == "gap", res.detail
        assert res.ran["unparsed"] == ["bad/Chart.yaml"] + ["good/Chart.yaml"] * (not helm)
        assert res.ran["charts_rendered"] == ["good"] * helm

    def test_without_helm_no_chart_reads_as_clean(self, tmp_path, monkeypatch):
        alone = tmp_path / "bin"
        alone.mkdir()
        os.symlink(shutil.which("checkov"), str(alone / "checkov"))
        monkeypatch.setenv("PATH", "%s:/usr/bin:/bin" % alone)
        if shutil.which("helm"):
            pytest.skip("helm is a program of the system here")
        _chart(tmp_path / "src" / "a", "a")
        res = self._run(tmp_path / "src", tmp_path)
        assert res.status == "gap" and "helm is not installed, so 1 chart(s)" in res.detail

    @pytest.mark.skipif(not (shutil.which("kubectl") or shutil.which("kustomize")),
                        reason="needs kubectl or kustomize")
    @pytest.mark.parametrize("broken, kept", [("  x: [\n", True), (None, False)])
    def test_an_overlay_that_does_not_build_closes_nothing(self, tmp_path, broken, kept):
        """Its findings are kept. When it was taken away they are not."""
        root, ev = tmp_path / "src", tmp_path / "ev"
        for name, needs in (("base", "p.yaml"), ("over", "../base")):
            (root / name).mkdir(parents=True)
            (root / name / "kustomization.yaml").write_text(
                "resources: [%s]\nnamePrefix: %s-\n" % (needs, name))
        (root / "base" / "p.yaml").write_text(POD % "p")
        about = root / "over" / "kustomization.yaml"

        service = squawk.Service("t", "T", "code", "repo", ("checkov",), "", "")

        def scan():
            squawk.execute_service(service, str(root), str(ev), str(root))
            time.sleep(1.1)                      # a run is named by its second
            return {i for (_t, i), row in remediation_timeline(
                str(ev), list_runs(str(ev))[0]).items()
                if "over/" in i and row["status"] == "open"}

        first = scan()
        assert first
        if broken:
            about.write_text(about.read_text() + broken)
        else:
            about.unlink()
        assert scan() == (first if kept else set())

    def test_a_folder_that_starts_with_a_dot_is_read(self, tmp_path):
        target = tmp_path / "src"
        (target / ".infra").mkdir(parents=True)
        (target / ".infra" / "main.tf").write_text(GROUP)
        res = self._run(target, tmp_path)
        assert ".infra/main.tf" in {f.path for f in res.findings}, res.detail
