"""What makes a file a Kubernetes one, and whether trivy or checkov read it (`unlisted`).

A manifest in braces on one line, one with a broken document beside a good one, or one in a
file named `.YAML` is left out, and the scan reads as clean (trivy 0.77.0, checkov 3.4.15,
2026-12-29).

The manifests are found by their text, since Squawk carries no YAML parser.
`tests/test_manifests.py` holds that search to PyYAML.
"""

import json
import os
import re
from typing import Any, Dict, List, NamedTuple, Optional


class Kind(NamedTuple):
    """What one document of a manifest says it is."""
    api: str
    name: str


_DOCUMENT = re.compile(r"^---(?=[ \t\n]|$)", re.M)
_VALUE = r"[ \t]*(?:[\"']([^\"'\n]*)[\"']|([^\s#,{}\[\]\"']+))?"
_KEYS = r"[\"']?(apiVersion|kind|metadata|items)[\"']?"
#: `apiVersion: v1` on a line of its own, and how far in it stands.
_LINE_KEY = re.compile(r"^([ \t]*)" + _KEYS + r"[ \t]*:(?=[ \t]|$)" + _VALUE, re.M)
#: The same inside braces.
_BRACE_KEY = re.compile(r"[{,]\s*" + _KEYS + r"\s*:" + _VALUE)
#: A text in quotes. An apostrophe inside a word starts none.
_QUOTED = re.compile(r"""(?<=[\s{\[,:])(?:"(?:[^"\\]|\\.)*"|'(?:[^']|'')*')""", re.S)
_FIRST = re.compile(r"^([ \t]*)(?![ \t#%\n])\S", re.M)

#: The groups Kubernetes itself defines, beside those that end in `.k8s.io`.
_BUILT_IN = frozenset({"v1", "apps", "batch", "autoscaling", "policy", "extensions"})
#: The built-in kinds for which checkov always lists the file (3.4.15, 2026-12-29).
_CHECKOV_LISTS = frozenset({
    "Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController",
    "Job", "CronJob", "ConfigMap", "Secret", "Service", "ServiceAccount", "Ingress", "Role",
    "ClusterRole", "RoleBinding", "ClusterRoleBinding", ""})     # "" is one it could not tell
#: And those of Argo Workflows.
_ARGO = frozenset({"Workflow", "WorkflowTemplate"})
#: Folders checkov never enters, wherever they are (3.4.15, 2026-12-30).
_CHECKOV_SKIPS = frozenset({"node_modules", ".terraform", ".serverless", ".external_modules"})

def _kind_of(document: str) -> Optional[Kind]:
    """What this document says it is, or None when it is no manifest. Only the keys at its
    top count: a playbook or a workflow can hold a manifest further in. The settings file of
    a tool can have `apiVersion` and `kind` as well, and no `metadata`."""
    first = _FIRST.search(document)
    if first is None:
        return None
    found: Dict[str, str] = {}
    if document[first.end() - 1] == "{":
        # A brace or a comma in a quoted text is not the document's.
        document = _QUOTED.sub(lambda m: re.sub("[{},]", " ", m.group(0)), document)
        at = depth = 0
        for m in _BRACE_KEY.finditer(document):
            depth += document.count("{", at, m.start() + 1) - document.count("}", at, m.start())
            at = m.start() + 1
            if depth == 1:
                found.setdefault(m.group(1), m.group(2) or m.group(3) or "")
    else:
        for m in _LINE_KEY.finditer(document):
            if len(m.group(1)) <= len(first.group(1)):
                found.setdefault(m.group(2), m.group(3) or m.group(4) or "")
    return _as_kind(found)


def _as_kind(top: Dict[str, Any]) -> Optional[Kind]:
    if "apiVersion" in top and "kind" in top and ("metadata" in top or "items" in top):
        return Kind(str(top["apiVersion"] or ""), str(top["kind"] or ""))
    return None


def kinds_in(name: str, content: bytes) -> List[Kind]:
    """The kinds of the manifests in a file."""
    text = content.decode("utf-8-sig", "replace").replace("\r\n", "\n").replace("\r", "\n")
    if "apiVersion" not in text or "kind" not in text:
        return []
    if name.lower().endswith(".json"):
        try:
            whole = json.loads(text)
        except (ValueError, RecursionError):
            pass                                 # broken: its text still says what it was
        else:
            one = _as_kind(whole) if isinstance(whole, dict) else None
            return [one] if one else []
    return [k for k in map(_kind_of, _DOCUMENT.split(text))
            if k is not None and k.api.split("/")[0] != "kustomize.config.k8s.io"]


def in_a_chart(root: str, rel: str) -> bool:
    """Whether this is a template of a chart. One is read when its chart is rendered, and a
    chart that is not rendered is named by its `Chart.yaml`."""
    parts = rel.split(os.sep)
    return any(part == "templates" and os.path.isfile(os.path.join(root, *parts[:i], "Chart.yaml"))
               for i, part in enumerate(parts[:-1]))


def folders_checkov_leaves(root: str) -> List[str]:
    """The folders in a target that checkov does not enter, and says nothing of. They hold
    other people's code, so this is no gap, but the stage line names them."""
    out: List[str] = []
    for cur, dirs, _files in os.walk(root):
        out += [os.path.relpath(os.path.join(cur, d), root) for d in dirs if d in _CHECKOV_SKIPS]
        dirs[:] = [d for d in dirs if d not in _CHECKOV_SKIPS and d != ".git"]
    return sorted(out)


def _built_in(kind: Kind) -> bool:
    group = kind.api.split("/")[0]
    return group in _BUILT_IN or group.endswith(".k8s.io")


def _checkov_lists(kind: Kind) -> bool:
    return (kind.name in _CHECKOV_LISTS if _built_in(kind) else
            kind.api.split("/")[0] == "argoproj.io" and kind.name in _ARGO)


def _a_list(kind: Kind) -> bool:
    return kind.name.endswith("List") and _built_in(kind)


def missed(tool: str, listed: bool, kinds: List[Kind]) -> bool:
    """Whether trivy or checkov did not read a manifest, all of it. trivy lists each one it
    read. It lists one that holds a list too, and looks at nothing in it."""
    if tool == "trivy":
        return not listed or any(map(_a_list, kinds))
    return not listed and any(_a_list(k) or _checkov_lists(k) for k in kinds)


def checkov_enters(rel: str) -> bool:
    """Whether checkov looks into the folder of this file at all."""
    return not _CHECKOV_SKIPS & set(rel.split(os.sep))


__all__ = [
    'Kind',
    'checkov_enters',
    'folders_checkov_leaves',
    'in_a_chart',
    'kinds_in',
    'missed',
]
