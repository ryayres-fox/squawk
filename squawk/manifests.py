"""The Kubernetes files in a target that trivy or checkov did not read.

Neither says so. A manifest in braces on one line, one with a broken document beside a good
one, or one in a file named `.YAML` is left out, and the scan reads as clean (trivy 0.77.0,
checkov 3.4.15, 2026-12-29). Both list the files they did read, so what is in the target and
not in the report was not read.

The manifests are found by their text, since Squawk carries no YAML parser.
`tests/test_manifests.py` holds that search to PyYAML.
"""

import json
import os
import re
from typing import Any, Dict, List, NamedTuple, Optional, Set

from squawk.core import is_contaminated, open_regular, walk_tree
from squawk.scanners import checkov_files


class Kind(NamedTuple):
    """What one document of a manifest says it is."""
    api: str
    name: str


_FILE = re.compile(r"\.(ya?ml|json)$", re.I)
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
#: Folders checkov never enters.
_CHECKOV_SKIPS = frozenset({"node_modules", ".terraform", ".serverless"})

#: An option of the person's own that picks files or checks, so that a file which is not
#: listed may have been left out on purpose.
_PICKS = {"trivy": ("--skip-", "--file-patterns", "--misconfig-scanners"),
          "checkov": ("--skip-", "--check", "-c", "--framework", "--quiet", "--file", "-f")}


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


def _in_a_chart(root: str, rel: str) -> bool:
    """Whether this is a template of a chart. One is read when its chart is rendered, and a
    chart that is not is named by itself."""
    parts = rel.split(os.sep)
    return any(part == "templates" and os.path.isfile(os.path.join(root, *parts[:i], "Chart.yaml"))
               for i, part in enumerate(parts[:-1]))


def manifests_in(root: str) -> Dict[str, List[Kind]]:
    """The Kubernetes files under `root` by their path in it, with the kinds in each. A link
    is left out, as both scanners leave it out."""
    out: Dict[str, List[Kind]] = {}
    for here, dirs, files in walk_tree(root):
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in files:
            path = os.path.join(here, name)
            rel = os.path.relpath(path, root)
            if not _FILE.search(name) or os.path.islink(path) or is_contaminated(rel):
                continue
            try:
                with open_regular(path) as fh:
                    kinds = kinds_in(name, fh.read())
            except OSError:
                continue                         # named as a path that could not be read
            if kinds and not _in_a_chart(root, rel):
                out[rel] = kinds
    return out


def _built_in(kind: Kind) -> bool:
    group = kind.api.split("/")[0]
    return group in _BUILT_IN or group.endswith(".k8s.io")


def _a_list(kind: Kind) -> bool:
    return kind.name.endswith("List") and _built_in(kind)


def _trivy_missed(listed: Set[str], rel: str, kinds: List[Kind]) -> bool:
    """trivy lists each manifest it read. It lists one that holds a list too, and looks at
    nothing in it."""
    return rel not in listed or any(map(_a_list, kinds))


def _checkov_missed(listed: Set[str], rel: str, kinds: List[Kind]) -> bool:
    if rel in listed or _CHECKOV_SKIPS & set(rel.split(os.sep)):
        return False
    return any(_built_in(k) and (k.name in _CHECKOV_LISTS or _a_list(k)) for k in kinds)


def _trivy_files(raw: str) -> Set[str]:
    results = json.loads(raw).get("Results") or []
    return {str(r.get("Target")) for r in results if isinstance(r, dict)}


class Missed(NamedTuple):
    """The manifests a scanner did not read, or why that is not known."""
    files: List[str]
    not_known: str = ""


def not_read(tool: str, mode: str, raw: str, root: str, options: List[str]) -> Missed:
    """The Kubernetes files under `root` that this scan of it did not read."""
    if (tool, mode) not in (("trivy", "config"), ("checkov", "directory")):
        return Missed([])
    try:
        listed = _trivy_files(raw) if tool == "trivy" else checkov_files(raw)
    except (ValueError, AttributeError, TypeError):
        return Missed([])                        # no report: the stage is not ok already
    held = manifests_in(root)
    picks = [o for o in options if o.startswith(_PICKS[tool])]
    if picks and held:
        return Missed([], "whether it read each of the %d Kubernetes file(s) is not known "
                          "with %s" % (len(held), picks[0].split("=")[0]))
    missed = _trivy_missed if tool == "trivy" else _checkov_missed
    return Missed(sorted(rel for rel, kinds in held.items() if missed(listed, rel, kinds)))


__all__ = [
    'Kind',
    'Missed',
    'kinds_in',
    'manifests_in',
    'not_read',
]
