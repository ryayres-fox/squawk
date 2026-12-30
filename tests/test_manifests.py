"""A Kubernetes file that trivy or checkov did not read is named.

Neither scanner says so. The reports here are real ones, of trivy 0.77.0 and checkov 3.4.15
over the files `MANIFESTS` writes (2026-12-29), cut to the fields that are read."""

import json
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk
from squawk import core, engine, evidence, manifests, scanners, unlisted

SPEC = "spec: {containers: [{name: a, image: nginx, securityContext: {privileged: true}}]}\n"
POD = "apiVersion: v1\nkind: Pod\nmetadata: {name: z}\n" + SPEC
LIST = ("apiVersion: v1\nkind: %s\n%sitems:\n- apiVersion: v1\n  kind: Pod\n  metadata: {}\n  "
        + SPEC)
MANIFESTS = {
    "plain.yaml": POD,
    "crlf.yaml": POD.replace("\n", "\r\n"),
    "bom.yaml": "\ufeff" + POD,
    "flow.yaml": "{apiVersion: v1, kind: Pod, metadata: {name: z}, %s}\n" % SPEC.strip(),
    "directive.yaml": "%YAML 1.1\n---\n" + POD,
    "SHOUT.YAML": POD,
    "list.yaml": LIST % ("List", ""),
    "listmeta.yaml": LIST % ("List", "metadata: {}\n"),
    "podlist.yaml": LIST % ("PodList", "metadata: {}\n"),
    "half.yaml": POD + "---\napiVersion: v1\nkind: Pod\nmetadata: {name: b\n",
    "template.yaml": POD.replace("{name: z}", "{name: {{ .Values.x }}}"),
    "crd.yaml": "apiVersion: example.com/v1\nkind: Widget\nmetadata: {name: c}\n",
    "netpol.yaml": "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {}\n",
    "pod.json": json.dumps({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "j"}}),
}
#: What each scanner listed of them.
TRIVY = ["bom.yaml", "crd.yaml", "crlf.yaml", "listmeta.yaml", "netpol.yaml", "plain.yaml",
         "pod.json", "podlist.yaml"]
CHECKOV = ["bom.yaml", "crlf.yaml", "directive.yaml", "flow.yaml", "list.yaml",
           "listmeta.yaml", "plain.yaml", "pod.json"]


def trivy_report(files):
    return json.dumps({"SchemaVersion": 2, "ArtifactName": "t", "Results": [
        {"Target": f, "Class": "config", "Type": "kubernetes",
         "MisconfSummary": {"Successes": 81, "Failures": 0}} for f in files]})


def checkov_report(files):
    return json.dumps({"check_type": "kubernetes", "summary": {"resource_count": len(files)},
                       "results": {"failed_checks": [], "passed_checks": [
                           {"file_path": "/" + f, "check_id": "CKV_K8S_21"} for f in files]}})


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "t"
    root.mkdir()
    for name, text in MANIFESTS.items():
        (root / name).write_bytes(text.encode("utf-8"))
    return root


def add(root, name, text):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class TestWhatWasNotRead:
    def test_trivy(self, tree):
        """It lists a manifest that holds a list, and looks at nothing in it."""
        got = unlisted.not_read("trivy", "config", trivy_report(TRIVY), str(tree), [])
        assert got.files == ["SHOUT.YAML", "directive.yaml", "flow.yaml", "half.yaml",
                             "list.yaml", "listmeta.yaml", "podlist.yaml", "template.yaml"]

    def test_checkov(self, tree):
        """`crd.yaml` and `netpol.yaml` are of kinds it has no check for, so nothing tells
        whether it read them."""
        got = unlisted.not_read("checkov", "directory", checkov_report(CHECKOV), str(tree), [])
        assert got.files == ["SHOUT.YAML", "half.yaml", "podlist.yaml", "template.yaml"]

    def test_another_mode_of_trivy_is_not_asked(self, tree):
        assert unlisted.not_read("trivy", "fs", trivy_report([]), str(tree), []).files == []

    @pytest.mark.parametrize("option", [["--check", "CKV_K8S_1"], ["-c=CKV_K8S_1"], ["--quiet"]])
    def test_an_option_that_picks_checks_hides_whether_a_file_was_read(self, tree, option):
        """Then the files that are not listed count as not read."""
        got = unlisted.not_read("checkov", "directory", checkov_report(["plain.yaml"]),
                                str(tree), option)
        assert got.option == option[0].partition("=")[0]
        assert "pod.json" in got.files and "plain.yaml" not in got.files

    @pytest.mark.parametrize("tool, option, left", [
        ("trivy", ["--skip-files=a/x.yaml"], ["a/b/y.yaml", "z.yaml"]),
        ("trivy", ["--skip-files", "*.yaml,a/*/y.yaml"], ["a/x.yaml"]),
        ("trivy", ["--skip-files", "**/*.yaml"], []),
        ("trivy", ["--skip-dirs", "./a"], ["z.yaml"]),
        ("trivy", ["--skip-dirs", "**/b", "--skip-files", "z.yaml"], ["a/x.yaml"]),
        ("trivy", ["--skip-dirs", "b"], ["a/b/y.yaml", "a/x.yaml", "z.yaml"]),
        ("trivy", ["--misconfig-scanners", "helm,terraform"], []),
        ("trivy", ["--misconfig-scanners", "helm,kubernetes"],
         ["a/b/y.yaml", "a/x.yaml", "z.yaml"]),
        ("trivy", ["--skip-check-update"], ["a/b/y.yaml", "a/x.yaml", "z.yaml"]),
        ("checkov", ["--skip-path", "a/b"], ["a/x.yaml", "z.yaml"]),
        ("checkov", ["--skip-path", "/a$", "--skip-path=[z"], ["z.yaml"]),
        ("checkov", ["--framework", "terraform", "helm"], []),
        ("checkov", ["--framework", "all"], ["a/b/y.yaml", "a/x.yaml", "z.yaml"]),
        ("checkov", ["--skip-framework=kubernetes"], []),
        ("checkov", ["--skip-check", "CKV_K8S_1"], ["a/b/y.yaml", "a/x.yaml", "z.yaml"])])
    def test_an_option_that_leaves_files_out_is_followed(self, tmp_path, tool, option, left):
        """Its files were left out on purpose, and the others were not."""
        for name in ("a/x.yaml", "a/b/y.yaml", "z.yaml"):
            add(tmp_path, name, POD)
        mode, report = (("config", trivy_report([])) if tool == "trivy" else
                        ("directory", checkov_report([])))
        got = unlisted.not_read(tool, mode, report, str(tmp_path), option)
        assert got == unlisted.Missed(left), got

    def test_an_absolute_path_is_followed_too(self, tmp_path):
        add(tmp_path, "a/x.yaml", POD)
        assert unlisted.not_read("trivy", "config", trivy_report([]), str(tmp_path),
                                 ["--skip-dirs", str(tmp_path / "a")]).files == []

    def test_a_kind_of_somebody_elses_with_a_known_name(self, tmp_path):
        """Knative has a `Service` too, and checkov has no check for it."""
        add(tmp_path, "a.yaml", "apiVersion: serving.knative.dev/v1\nkind: Service\nmetadata: {}\n")
        assert unlisted.not_read("checkov", "directory", checkov_report([]), str(tmp_path),
                                  []).files == []

    def test_what_a_tool_downloaded_is_left_out(self, tmp_path):
        add(tmp_path, ".terraform/modules/m/a.yaml", POD)
        assert unlisted.not_read("trivy", "config", trivy_report([]), str(tmp_path), []).files == []

    def test_a_file_whose_checks_were_all_skipped_was_read(self):
        report = json.dumps({"results": {"skipped_checks": [{"file_path": "/a.yaml"}]}})
        assert scanners.checkov_files(report) == {"a.yaml"}

    def test_other_options_change_nothing(self, tree):
        got = unlisted.not_read("trivy", "config", trivy_report(TRIVY), str(tree),
                                 ["--severity", "CRITICAL"])
        assert len(got.files) == 8 and not got.option

    def test_an_option_that_could_have_hidden_a_file_hid_none(self, tmp_path):
        add(tmp_path, "a.yaml", POD)
        got = unlisted.not_read("trivy", "config", trivy_report(["a.yaml"]), str(tmp_path),
                                ["--config", "x.yaml"])
        assert got == unlisted.Missed([])

    def test_a_template_of_a_chart_is_left_to_the_chart(self, tmp_path):
        """And one in a folder of that name with no chart is not."""
        add(tmp_path, "c/Chart.yaml", "name: c\n")
        add(tmp_path, "c/templates/a.yaml", MANIFESTS["template.yaml"])
        add(tmp_path, "c/templates/deep/b.yaml", MANIFESTS["template.yaml"])
        add(tmp_path, "d/templates/a.yaml", MANIFESTS["template.yaml"])
        got = unlisted.not_read("trivy", "config", trivy_report([]), str(tmp_path), [])
        assert got.files == ["d/templates/a.yaml"]

    def test_what_checkov_never_enters_is_not_its_loss(self, tmp_path):
        add(tmp_path, "node_modules/p/a.yaml", POD)
        for tool, mode, report, want in (
                ("checkov", "directory", checkov_report([]), []),
                ("trivy", "config", trivy_report([]), ["node_modules/p/a.yaml"])):
            assert unlisted.not_read(tool, mode, report, str(tmp_path), []).files == want

    def test_a_link_and_a_pipe_are_left_out(self, tmp_path):
        add(tmp_path, "a.yaml", POD)
        (tmp_path / "link.yaml").symlink_to(tmp_path / "a.yaml")
        os.mkfifo(str(tmp_path / "pipe.yaml"))
        assert unlisted.not_read("trivy", "config", trivy_report([]), str(tmp_path),
                                 []).files == ["a.yaml"]


class TestWhatIsAManifest:
    @pytest.mark.parametrize("text", [
        "- hosts: all\n  tasks:\n  - k8s:\n      definition:\n        apiVersion: v1\n"
        "        kind: Pod\n        metadata: {name: x}\n",
        "jobs:\n  a:\n    run: |\n      kubectl apply -f - <<EOF\n      apiVersion: v1\n"
        "      kind: Pod\n      metadata: {name: x}\n      EOF\n",
        "# apiVersion: v1\n# kind: Pod\n# metadata: {}\na: 1\n",
        "apiVersion: kind.x-k8s.io/v1alpha4\nkind: Cluster\nnodes: []\n",
        "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nmetadata: {}\n",
        "{a: {apiVersion: v1, kind: Pod, metadata: {}}}\n",
        "", "---\n", "apiVersion: v1\n"])
    def test_these_are_not(self, text):
        assert manifests.kinds_in("a.yaml", text.encode()) == []

    @pytest.mark.parametrize("text, kind", [
        ('"apiVersion": "v1"\n"kind": "Pod"\n"metadata": {}\n', "Pod"),
        ("apiVersion: v1 # the core\nkind: Pod # one\nmetadata:\n  name: x\n", "Pod"),
        ("  apiVersion: v1\n  kind: Pod\n  metadata: {}\n", "Pod"),
        ("apiVersion:\n  v1\nkind:\n  Pod\nmetadata: {}\n", ""),
        ("--- {apiVersion: v1, kind: Pod, metadata: {}}\n", "Pod"),
        ("\ufeffapiVersion: v1\nkind: Pod\nmetadata: {}\n", "Pod"),
        ("apiVersion: v1\rkind: Pod\rmetadata: {}\r", "Pod"),
        ("{apiVersion: v1, metadata: {name: '{', x: \"}, \\\"{\"}, kind: Pod}\n", "Pod"),
        ("{apiVersion: v1, metadata: {name: it's}, kind: Pod}\n", "Pod"),
        ("{note: '{', apiVersion: v1, x: 'a, kind: Secret', metadata: {}, kind: Pod}\n", "Pod"),
        ("{metadata: {ownerReferences: [{apiVersion: a/v1, kind: X}]}, apiVersion: v1, "
         "kind: Pod}\n", "Pod")])
    def test_these_are(self, text, kind):
        assert [k.name for k in manifests.kinds_in("a.yaml", text.encode())] == [kind]

    def test_a_json_file_is_read_as_json(self):
        """A brace in a text of it would mislead the search."""
        text = json.dumps({"note": "{", "apiVersion": "v1", "kind": "Pod", "metadata": {}})
        assert manifests.kinds_in("a.json", text.encode()) == [manifests.Kind("v1", "Pod")]

    def test_a_broken_json_file_still_says_what_it_was(self):
        text = '{"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "x"},}'
        assert manifests.kinds_in("a.json", text.encode()) == [manifests.Kind("v1", "Pod")]

    def test_the_search_agrees_with_a_real_parser(self):
        """The oracle: PyYAML, over documents put together from these parts."""
        yaml = pytest.importorskip("yaml")
        hypothesis = pytest.importorskip("hypothesis")
        st = hypothesis.strategies
        names = st.sampled_from(["apiVersion", "kind", "metadata", "items", "spec", "data", "x"])
        values = st.sampled_from(["v1", "Pod", "apps/v1", "apiVersion", "a: b", "kind: Pod",
                                  "#", "", "{", "}", "---", "- a", "x\ny", "apiVersion: v1"])
        inner = st.recursive(values, lambda c: st.lists(c, max_size=2)
                             | st.dictionaries(names, c, max_size=3), max_leaves=6)
        tops = st.dictionaries(names, inner, max_size=6)

        @hypothesis.settings(max_examples=400, deadline=None, database=None)
        @hypothesis.given(st.lists(tops, min_size=1, max_size=3), st.sampled_from([None, False]))
        def agrees(docs, style):
            for d in docs:                       # these two are words in every manifest
                for key in ("apiVersion", "kind"):
                    if key in d and not (isinstance(d[key], str)
                                         and re.fullmatch(r"[\w/]+", d[key])):
                        d[key] = "v1"
            text = yaml.safe_dump_all(docs, default_flow_style=style, sort_keys=False)
            want = [d for d in yaml.safe_load_all(text) if isinstance(d, dict)
                    and "apiVersion" in d and "kind" in d and ("metadata" in d or "items" in d)]
            got = manifests.kinds_in("a.yaml", text.encode())
            assert [(k.api, k.name) for k in got] == [
                (d["apiVersion"], d["kind"]) for d in want], text
        agrees()


class TestTheRunSaysSo:
    def row(self, tree, tmp_path, monkeypatch, tool, report, err=""):
        """The stage as the real engine runs it, with a stand-in for the scanner."""
        spec = squawk.stages.STAGES["trivy-config" if tool == "trivy" else tool]
        monkeypatch.setattr(engine, "tool_path", lambda _t: "/bin/true")
        monkeypatch.setattr(engine, "tool_version", lambda _t: "1")
        monkeypatch.setattr(engine, "run_cmd", lambda *_a, **_k: (0, report, err))
        run = tmp_path / "run"
        (run / "raw").mkdir(parents=True)
        ctx = core.RunContext(target=str(tree), scope="repo", run_dir=str(run),
                              base=str(tree))
        return engine._run_one_stage(spec, ctx, str(run / "raw" / "x.json"), str(tree), str(run))

    def test_trivy_is_a_gap_and_its_other_findings_still_close(self, tree, tmp_path, monkeypatch):
        res = self.row(tree, tmp_path, monkeypatch, "trivy", trivy_report(TRIVY))
        assert res.status == "gap" and "SHOUT.YAML" in res.detail, res.detail
        ok, held = evidence.tools_and_unread([(res.tool, res.status, res.ran)])
        assert ok == {"trivy"}
        assert "flow.yaml" in held["trivy"].files and "plain.yaml" not in held["trivy"].files
        assert not held["trivy"].kinds

    def test_a_broken_plan_holds_the_terraform_files_too(self, tmp_path, monkeypatch):
        """What trivy finds in a plan it reports in the files the plan was made from."""
        add(tmp_path / "t", "plan.json", '{"terraform_version": "1", "resource_changes": [')
        res = self.row(tmp_path / "t", tmp_path, monkeypatch, "trivy", trivy_report(["main.tf"]))
        _ok, held = evidence.tools_and_unread([(res.tool, res.status, res.ran)])
        assert held["trivy"].holds({"path": "main.tf"}), res.ran

    def test_the_folders_checkov_never_enters_are_named(self, tmp_path, monkeypatch):
        """It says nothing of them. They are other people's code, so it is no gap."""
        home = tmp_path / "code"
        for folder in ("a/node_modules/b/node_modules", ".terraform/x", ".serverless",
                       ".external_modules", ".git/node_modules", "vendor", ".idea"):
            (home / folder).mkdir(parents=True)
        res = self.row(home, tmp_path, monkeypatch, "checkov", checkov_report([]))
        assert res.ran["folders_left_out"] == [
            ".external_modules", ".serverless", ".terraform", os.path.join("a", "node_modules")]
        assert "checkov never enters 4 folder(s) here (.external_modules, " in res.detail
        res = self.row(home, tmp_path / "2", monkeypatch, "trivy", trivy_report([]))
        assert "folders_left_out" not in res.ran

    def test_checkov_is_a_gap_and_closes_no_manifest(self, tree, tmp_path, monkeypatch):
        """Some of its checks read several manifests together."""
        res = self.row(tree, tmp_path, monkeypatch, "checkov", checkov_report(CHECKOV))
        assert res.status == "gap" and "half.yaml" in res.detail
        held = evidence.tools_and_unread([(res.tool, res.status, res.ran)])[1]["checkov"]
        assert held.holds({"path": "another.yaml"}) and not held.holds({"path": "Dockerfile"})

    def test_with_a_terraform_file_unread_too_trivy_closes_neither(self, tree, tmp_path,
                                                                   monkeypatch):
        """trivy judges a Terraform folder as one."""
        err = '2026-12-29T00:00:00Z\tERROR\tWalk error\tfile_path="main.tf"\terr="x"\n'
        res = self.row(tree, tmp_path, monkeypatch, "trivy", trivy_report(TRIVY), err)
        assert "main.tf" in res.ran["unparsed"] and "flow.yaml" in res.ran["unparsed"]
        held = evidence.tools_and_unread([(res.tool, res.status, res.ran)])[1]["trivy"]
        assert held.holds({"path": "another.yaml"}) and held.holds({"path": "mod/b.tf"})
        assert not held.holds({"path": "Dockerfile"})

    def test_a_report_that_is_none_names_no_file(self, tree, tmp_path, monkeypatch):
        """The stage has failed already, and all the files would be named beside it."""
        res = self.row(tree, tmp_path, monkeypatch, "trivy", '{"error": "x"}')
        assert res.status != "ok" and "manifests_unread" not in res.ran

    def test_what_is_not_known_is_a_gap(self, tree, tmp_path, monkeypatch):
        monkeypatch.setattr(engine, "not_read", lambda *_a: unlisted.Missed(["plain.yaml"], "--x"))
        res = self.row(tree, tmp_path, monkeypatch, "trivy", trivy_report(TRIVY))
        assert res.status == "gap", res
        assert "1 of them may have been read, which cannot be told with --x" in res.detail
        held = evidence.tools_and_unread([(res.tool, res.status, res.ran)])[1]["trivy"]
        assert held.holds({"path": "plain.yaml"}) and not held.holds({"path": "b.yaml"})

    def test_all_of_them_read_is_ok(self, tmp_path, monkeypatch):
        root = tmp_path / "t"
        add(root, "plain.yaml", POD)
        res = self.row(root, tmp_path, monkeypatch, "trivy", trivy_report(["plain.yaml"]))
        assert res.status == "ok", res.detail


class TestWhatElseWasNotSaid:
    def test_a_chart_trivy_could_not_render_is_named(self):
        """The line is trivy's own (0.77.0)."""
        err = ('2026-12-29T17:10:32-06:00\tWARN\t[helm scanner] Skipping chart\tfile_path='
               '"broken" err="parse chart: parse error at (broken/templates/x.yaml:3): '
               'unexpected \\"}\\" in operand"\n')
        assert scanners.stage_coverage("trivy", trivy_report([]), "", err
                                       ).unparsed == (os.path.join("broken", "Chart.yaml"),)

    def test_semgrep_names_what_its_own_list_left_out(self):
        report = json.dumps({"results": [], "errors": [], "paths": {
            "scanned": ["/t/a.py"], "skipped": [
                {"path": "/t/" + p, "reason": "semgrepignore_patterns_match"}
                for p in (".git", "vendor/three", "inner/.git", "tests")]}})
        cov = scanners.stage_coverage("semgrep", report, target="/t")
        assert cov.note == "semgrep left out 2 on its own ignore list (tests, vendor/three)"
        assert cov.skipped == 2

    def test_a_repository_inside_the_target_is_named_for_gitleaks(self, tmp_path):
        """A submodule has a file named `.git`, and a checkout has a folder."""
        (tmp_path / ".git").mkdir()
        assert engine._inner_history(str(tmp_path)) == []
        (tmp_path / "libs/one/.git").mkdir(parents=True)
        add(tmp_path, "sub/.git", "gitdir: ../.git/modules/sub\n")
        said, = engine._inner_history(str(tmp_path))
        assert "2 git repositories" in said and "libs/one, sub" in said
