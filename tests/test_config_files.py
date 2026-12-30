"""A configuration file that trivy or checkov could not read is told from one they have
nothing to say of.

Each file here is healthy, and `READ_BY` is what each scanner listed of them (trivy 0.77.0,
checkov 3.4.15, 2026-12-30). Broken, none is listed. The last class asks the real scanners.
"""

import json
import os
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from squawk import config_files, scanners, unlisted

CFN = "AWSTemplateFormatVersion: '2010-09-09'\n"
BUCKET = "Resources:\n  B:\n    Type: AWS::S3::Bucket\n"
ARM = {"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
       "contentVersion": "1.0.0.0", "resources": [
           {"type": "Microsoft.Storage/storageAccounts", "apiVersion": "2019-06-01", "name": "a",
            "properties": {}}]}
PLAY = "- hosts: all\n  %s:\n  - name: a\n    %s\n"
STEP = "    steps:\n    - run: echo\n"
BOTH, TRIVY, CHECKOV, NONE = {"trivy", "checkov"}, {"trivy"}, {"checkov"}, set()

#: {path: (text, who lists it when it is healthy)}
FILES = {
    "cfn/a.yaml": (CFN + BUCKET, BOTH),
    "cfn/start.yaml": ("---\n" + CFN + BUCKET, BOTH),
    "cfn/other.yaml": (CFN + "Resources:\n  B:\n    Type: Custom::X\n", TRIVY),
    "cfn/bare.yml": (BUCKET, BOTH),
    "cfn/params.yaml": (CFN + "Parameters:\n  P:\n    Type: String\n", NONE),
    "cfn/a.json": (json.dumps({"Resources": {"B": {"Type": "AWS::S3::Bucket"}}}), BOTH),
    "arm/a.json": (json.dumps(ARM), BOTH),
    "arm/note.json": (json.dumps(ARM).replace("{", "{ // a note\n", 1), TRIVY),
    "arm/params.json": (json.dumps({"$schema": "https://schema.management.azure.com/schemas/"
                                    "2015-01-01/deploymentParameters.json#"}), NONE),
    "gha/.github/workflows/a.yml": ("on: push\njobs:\n  a:\n    runs-on: u\n" + STEP, CHECKOV),
    "gha/.github/workflows/call.yaml": (
        "on: push\njobs:\n  a:\n    uses: o/r/.github/workflows/x.yml@v1\n", CHECKOV),
    "gha/.github/workflows/none.yml": ("on: push\njobs: {}\n", NONE),
    "gha/.github/dependabot.yml": ("version: 2\nupdates: []\n", NONE),
    "gha/.github/actions/a/action.yml": (
        "name: a\nruns: {using: composite, steps: [{run: echo, shell: bash}]}\n", NONE),
    "gitlab/.gitlab-ci.yml": ("a:\n  script:\n  - echo\n", CHECKOV),
    "gitlab/x.gitlab-ci.yml": (".a:\n  services: [x]\n", CHECKOV),
    "gitlab/include/.gitlab-ci.yml": ("image: x\ninclude: y.yml\n", NONE),
    "gitlab/trigger/.gitlab-ci.yml": ("a:\n  trigger: x\n", NONE),
    "bit/bitbucket-pipelines.yml": (
        "image: x\npipelines:\n  default:\n  - step:\n      script: [echo]\n", CHECKOV),
    "bit/step/bitbucket-pipelines.yml": (
        "pipelines:\n  default:\n  - step:\n      name: a\n      image: x\n"
        "      script: [echo]\n", CHECKOV),
    "bit/branch/bitbucket-pipelines.yml": (
        "pipelines:\n  branches:\n    main:\n    - step:\n        image: {name: x}\n", CHECKOV),
    "bit/none/bitbucket-pipelines.yml": (
        "pipelines:\n  default:\n  - step:\n      script: [echo]\ndefinitions:\n  services:\n"
        "    a:\n      image: x\n", NONE),
    "circle/.circleci/config.yml": (
        "version: 2.1\njobs:\n  a:\n    docker:\n    - image: x\n    steps: [checkout]\n", CHECKOV),
    "circle/orb/.circleci/config.yml": (
        "version: 2.1\norbs: {node: circleci/node@5}\nworkflows:\n  a:\n    jobs: [node/t]\n",
        CHECKOV),
    "azure/azure-pipelines.yml": ("jobs:\n- job: a\n  steps: [{script: echo}]\n", CHECKOV),
    "azure/stage/azure-pipelines.yml": (
        "stages:\n- stage: s\n  jobs:\n  - job: a\n    steps: []\n", CHECKOV),
    "azure/steps/azure-pipelines.yml": ("steps:\n- bash: echo\n", NONE),
    "azure/template/azure-pipelines.yml": ("stages:\n- template: x.yml\n", NONE),
    "sls/serverless.yml": (
        "service: a\nprovider: {name: aws}\nfunctions:\n  a: {handler: x}\n", CHECKOV),
    "sls/file/serverless.yml": (
        "service: a\nprovider: {name: aws}\nfunctions: ${file(x.yml)}\n", NONE),
    "sls/google/serverless.yml": (
        "service: a\nprovider: {name: google}\nfunctions:\n  a: {handler: x}\n", NONE),
    "sls/no/serverless.yml": ("service: a\nprovider: {name: aws}\n", NONE),
    "api/a.yaml": ("openapi: 3.0.0\ninfo: {title: a, version: '1'}\npaths: {}\n", CHECKOV),
    "api/late.yml": ("info: {title: a, version: '1'}\nswagger: '2.0'\npaths: {}\n", CHECKOV),
    "api/a.json": (json.dumps({"openapi": "3.0.0", "info": {"title": "a", "version": "1"},
                               "paths": {}}), CHECKOV),
    "play/uri.yml": (PLAY % ("tasks", "uri: {url: https://a}"), CHECKOV),
    "play/long.yml": (PLAY % ("tasks", "ansible.builtin.apt: {name: x}"), CHECKOV),
    "play/line.yml": (PLAY % ("tasks", "yum: name=x state=present"), CHECKOV),
    "play/dnf.yml": (PLAY % ("tasks", "dnf: {name: x}"), CHECKOV),
    "play/deep.yml": ("- name: play\n  hosts: all\n  tasks:\n    - name: b\n      apt: {name: x}\n",
                      CHECKOV),
    "play/block.yml": (PLAY % ("tasks", "block:\n    - debug: {msg: x}"), CHECKOV),
    "play/debug.yml": (PLAY % ("tasks", "debug: {msg: x}"), NONE),
    "play/pre.yml": (PLAY % ("pre_tasks", "get_url: {url: https://a, dest: /x}"), NONE),
    "play/handler.yml": (PLAY % ("handlers", "apt: {name: x}")
                         + "  tasks:\n  - name: b\n    debug: {msg: x}\n", NONE),
    "play/unnamed.yml": ("- hosts: all\n  tasks:\n  - apt: {name: x}\n", NONE),
    "play/s3.yml": (PLAY % ("tasks", "amazon.aws.s3_bucket: {name: x}"), TRIVY),
    "play/roles/r/tasks/main.yml": ("- name: a\n  apt: {name: x}\n- name: b\n  debug: {msg: x}\n",
                                    CHECKOV),
    "play/roles/s/tasks/main.yml": ("- name: a\n  amazon.aws.s3_bucket: {name: x}\n", NONE),
    "argo/a.yaml": ("apiVersion: argoproj.io/v1alpha1\nkind: Workflow\nmetadata: {name: a}\n"
                    "spec: {templates: []}\n", BOTH),
    "argo/app.yaml": ("apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata: {name: a}\n"
                      "spec: {}\n", TRIVY),
    "other/a.yaml": ("a: 1\nb: [2]\n", NONE),
    "other/compose.yml": ("services:\n  a:\n    image: nginx\n", NONE),
    "other/names.yml": ("- name: a\n  value: 1\n", NONE),
    "other/task/Taskfile.yml": ("version: '3'\ntasks:\n  apt:\n    cmds: [echo]\n", NONE),
}
#: checkov names these itself when they are broken.
NAMED_BY_CHECKOV = ("cfn/", "arm/")
#: Listed when healthy, and told from another file only once a finding was in it.
PERHAPS = {"trivy": ["play/roles/s/tasks/main.yml", "play/s3.yml"], "checkov": [
    "play/handler.yml", "play/pre.yml"]}
MODES = {"trivy": "config", "checkov": "directory"}


def broken(path, text):
    """The same file with an end that does not parse."""
    return text[:-2] if path.endswith(".json") else text + "\t x: [\n"


def lay_out(root, change=lambda _path, text: text):
    for path, (text, _who) in FILES.items():
        here = root / path
        here.parent.mkdir(parents=True, exist_ok=True)
        here.write_text(change(path, text), encoding="utf-8")
    return str(root)


def report_of(tool, files):
    if tool == "trivy":
        return json.dumps({"Results": [{"Target": f} for f in files]})
    return json.dumps({"results": {"passed_checks": [{"file_path": "/" + f} for f in files]}})


def should_be_missed(tool):
    return sorted(f for f, (_text, who) in FILES.items() if tool in who
                  and not (tool == "checkov" and f.startswith(NAMED_BY_CHECKOV))
                  and f not in PERHAPS[tool])


@pytest.mark.parametrize("tool", ["trivy", "checkov"])
class TestTheTable:
    def test_a_broken_file_is_named(self, tmp_path, tool):
        root = lay_out(tmp_path, broken)
        got = unlisted.not_read(tool, MODES[tool], report_of(tool, []), root, [])
        assert got.files == should_be_missed(tool)

    def test_a_healthy_one_is_not(self, tmp_path, tool):
        listed = [f for f, (_text, who) in FILES.items() if tool in who]
        got = unlisted.not_read(tool, MODES[tool], report_of(tool, listed), lay_out(tmp_path), [])
        assert got.files == []
        assert list(got.perhaps) == [f for f in PERHAPS[tool] if f not in listed]


class TestAPlan:
    PLAN = json.dumps({"format_version": "1.2", "terraform_version": "1.5.0",
                       "planned_values": {}, "resource_changes": []})

    @pytest.mark.parametrize("text, missed", [(PLAN, []), (PLAN[:-3], ["plan.json"]),
                                              ('{"terraform_version": "1", "resources": [', [])])
    def test_a_broken_one_holds_back_the_terraform_files(self, tmp_path, text, missed):
        """trivy lists what is in a plan under the names of the files it was made from."""
        (tmp_path / "plan.json").write_text(text)
        got = unlisted.not_read("trivy", "config", report_of("trivy", []), str(tmp_path), [])
        assert (got.files, list(got.shared)) == (missed, missed)


class TestTheText:
    def test_windows_line_ends_and_a_mark_at_the_start(self):
        text = "\ufeff" + (CFN + BUCKET).replace("\n", "\r\n")
        form = config_files.form_of("trivy", "a.yaml", text.encode())
        assert form is not None and form.framework == "cloudformation"

    def test_a_long_playbook_takes_no_time(self):
        """The patterns stay linear: 20,000 tasks in well under a second."""
        text = "- hosts: all\n  tasks:\n" + "  - name: a\n    debug: {msg: x}\n\n" * 20000
        text += "- step:\n" + "      x: y\n" * 20000
        started = time.monotonic()
        for tool in ("trivy", "checkov"):
            config_files.form_of(tool, "bitbucket-pipelines.yml", text.encode())
        assert time.monotonic() - started < 5


@pytest.mark.skipif(not (shutil.which("trivy") and shutil.which("checkov")),
                    reason="trivy and checkov are not installed")
class TestTheRealScanners:
    """The table, held to the scanners themselves: what they list of a healthy tree, and
    that of a broken one Squawk names every file they leave out without a word."""

    @pytest.fixture(scope="class")
    def said(self, tmp_path_factory):
        trees = {"healthy": lay_out(tmp_path_factory.mktemp("healthy")),
                 "broken": lay_out(tmp_path_factory.mktemp("broken"), broken)}
        commands = {"trivy": ["trivy", "config", "-q", "-f", "json", "--skip-check-update"],
                    "checkov": ["checkov", "-o", "json", "--compact", "--skip-download", "-d"]}
        env = dict(os.environ, CKV_IGNORE_HIDDEN_DIRECTORIES="False")

        def scan(job):
            tool, state = job
            return subprocess.run([*commands[tool], trees[state]], capture_output=True,
                                  text=True, timeout=300, env=env, check=False)
        jobs = [(tool, state) for tool in commands for state in trees]
        with ThreadPoolExecutor(2) as pool:
            ran = list(pool.map(scan, jobs))
        return trees, {job: ran[n] for n, job in enumerate(jobs)}

    @pytest.mark.parametrize("tool", ["trivy", "checkov"])
    def test_what_is_listed_of_healthy_files(self, said, tool):
        out = said[1][tool, "healthy"].stdout
        listed = unlisted._trivy_files(out) if tool == "trivy" else scanners.checkov_files(out)
        assert {f for f in FILES if f in listed} == {
            f for f, (_text, who) in FILES.items() if tool in who}
        assert unlisted.not_read(tool, MODES[tool], out, said[0]["healthy"], []).files == []

    @pytest.mark.parametrize("tool", ["trivy", "checkov"])
    def test_every_broken_one_is_named(self, said, tool):
        done, root = said[1][tool, "broken"], said[0]["broken"]
        names = {os.path.relpath(p, root) if os.path.isabs(p) else p for p in
                 scanners.stage_coverage(tool, done.stdout, "", done.stderr).unparsed}
        names.update(unlisted.not_read(tool, MODES[tool], done.stdout, root, []).files)
        want = {f for f, (_text, who) in FILES.items() if tool in who}
        assert want - names <= set(PERHAPS[tool])
