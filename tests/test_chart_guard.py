"""checkov reads what is in the target, all of it, and leaves it as it was."""

import os
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk
import squawk.engine as E
from squawk.chart_guard import charts_as_they_are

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

    def test_a_folder_that_starts_with_a_dot_is_read(self, tmp_path):
        target = tmp_path / "src"
        (target / ".infra").mkdir(parents=True)
        (target / ".infra" / "main.tf").write_text(GROUP)
        res = self._run(target, tmp_path)
        assert ".infra/main.tf" in {f.path for f in res.findings}, res.detail
