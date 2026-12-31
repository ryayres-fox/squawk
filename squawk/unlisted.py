"""The configuration files in a target that trivy or checkov did not read, and did not name.

Both say which files they read, and neither says which it could not: a template with a
broken line is only missing from the list, and the scan reads as clean. So the files that
have to be on the list are found by their text (`manifests`, `config_files`), and one that is
not there was not read.

A person's own options can take a file off the list on purpose. Those that say which files or
which kinds are followed here. Of one that says which checks to run the effect is not known,
and then neither is whether an unlisted file was read: it counts as one that was not.
"""

import json
import os
import re
from typing import Dict, Iterable, Iterator, List, NamedTuple, Set, Tuple

from squawk.chart_guard import KUSTOMIZATIONS, not_installed
from squawk.config_files import PERHAPS, SHARED, form_of
from squawk.core import is_contaminated, open_regular, walk_tree
from squawk.manifests import checkov_enters, in_a_chart, kinds_in, missed
from squawk.scanners import checkov_files

_FILE = re.compile(r"\.(ya?ml|json)$", re.I)
_KUBERNETES = "kubernetes"

#: Options that leave files out by their path, for trivy.
_SKIPS = ("--skip-dirs", "--skip-files")
#: Options that change what is on the list, in a way that is not followed.
_HIDES = {"trivy": ("--config", "-c"),
          "checkov": ("--check", "-c", "--quiet", "--file", "-f", "--config-file")}


class Missed(NamedTuple):
    """What a scan left off its list."""
    files: List[str]                 # not read, or because of `option` that is not known
    option: str = ""
    shared: Tuple[str, ...] = ()     # those of them that hold what is reported in others
    perhaps: Tuple[str, ...] = ()    # of a kind that is not always listed
    missing: Tuple[str, ...] = ()    # the programs that were not here for some of them


def options_of(args: List[str]) -> Dict[str, List[str]]:
    """{option: its values} from a list of arguments, each value split at its commas."""
    out: Dict[str, List[str]] = {}
    last = ""
    for arg in map(str, args):
        value = arg
        if arg.startswith("-"):
            last, _eq, value = arg.partition("=")
            out.setdefault(last, [])
        if last and value and not value.startswith("-"):
            out[last] += [v.strip() for v in value.split(",") if v.strip()]
    return out


def _glob(pattern: str) -> "re.Pattern[str]":
    """trivy's pattern for a path: `*` and `?` stay in one folder, and `**` does not."""
    parts = {"**/": "(?:.*/)?", "**": ".*", "*": "[^/]*", "?": "[^/]"}
    return re.compile("".join(parts.get(p) or re.escape(p) for p in
                              re.split(r"(\*\*/|\*\*|\*|\?)", pattern)) + r"\Z", re.S)


def _left_out(tool: str, options: Dict[str, List[str]], root: str, rel: str) -> bool:
    """Whether the person's own options leave this file out by its path."""
    path = rel.replace(os.sep, "/")
    folders = [path[:m.start()] for m in re.finditer("/", path)]
    if tool == "trivy":
        def given(option: str) -> List["re.Pattern[str]"]:
            return [_glob(os.path.relpath(p, root) if os.path.isabs(p) else os.path.normpath(p))
                    for p in options.get(option, [])]
        return (any(p.match(f) for p in given("--skip-dirs") for f in folders)
                or any(p.match(path) for p in given("--skip-files")))
    for pattern in options.get("--skip-path", []):
        try:
            if any(re.search(pattern, os.path.join(root, p)) for p in (*folders, path)):
                return True
        except re.error:
            continue
    return False


def _looks_at(tool: str, options: Dict[str, List[str]], framework: str) -> bool:
    """Whether the person's own options leave this kind of file in."""
    if tool == "trivy":
        only = options.get("--misconfig-scanners")
        return only is None or framework in only
    only = options.get("--framework")
    return ((only is None or "all" in only or framework in only)
            and framework not in options.get("--skip-framework", []))


def _files(root: str) -> Iterator[Tuple[str, bytes]]:
    """The YAML and JSON files under `root` by their path in it, with what is in each. A link
    is left out, as both scanners leave it out, and so is a template of a chart."""
    for here, dirs, names in walk_tree(root):
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in names:
            path = os.path.join(here, name)
            rel = os.path.relpath(path, root)
            if (not _FILE.search(name) or os.path.islink(path) or is_contaminated(rel)
                    or in_a_chart(root, rel)):
                continue
            try:
                with open_regular(path) as fh:
                    content = fh.read()
            except OSError:
                continue                         # named as a path that could not be read
            yield rel, content


def _trivy_files(raw: str) -> Set[str]:
    results = json.loads(raw).get("Results") or []
    return {str(r.get("Target")) for r in results if isinstance(r, dict)}


def _not_rendered(options: Dict[str, List[str]], root: str, listed: Set[str],
                  rendered: Iterable[str]) -> Tuple[List[str], List[str]]:
    """The charts that checkov did not render, and the kustomizations it lists nothing of. One
    that builds nothing checkov has a check for is never listed, so those may have been read."""
    charts: List[str] = []
    kustomizations: List[str] = []
    done = {os.path.normpath(chart) for chart in rendered}
    for here, dirs, names in walk_tree(root):
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in {"Chart.yaml", *KUSTOMIZATIONS} & set(names):
            rel = os.path.relpath(os.path.join(here, name), root)
            chart = name == "Chart.yaml"
            if (is_contaminated(rel) or not checkov_enters(rel)
                    or not _looks_at("checkov", options, "helm" if chart else "kustomize")
                    or _left_out("checkov", options, root, rel)):
                continue
            if chart and (os.path.dirname(rel) or ".") not in done:
                charts.append(rel)
            elif not chart and rel not in listed:
                kustomizations.append(rel)
    return charts, kustomizations


def not_read(tool: str, mode: str, raw: str, root: str, args: List[str],
             rendered: Iterable[str] = ()) -> Missed:
    """The configuration files under `root` that this scan of it did not read. `rendered` are
    the folders of the charts that checkov says it rendered."""
    if (tool, mode) not in (("trivy", "config"), ("checkov", "directory")):
        return Missed([])
    try:
        listed = _trivy_files(raw) if tool == "trivy" else checkov_files(raw)
    except (ValueError, AttributeError, TypeError):
        return Missed([])                        # no report: the stage is not ok already
    options = options_of(args)
    files: List[str] = []
    shared: List[str] = []
    perhaps: List[str] = []
    for rel, content in _files(root):
        kinds = kinds_in(rel, content)
        if kinds:
            framework = _KUBERNETES
            into = files if missed(tool, rel in listed, kinds) else None
        else:
            form = None if rel in listed else form_of(tool, rel, content)
            framework = form.framework if form else ""
            into = None if form is None else perhaps if form.listed == PERHAPS else files
        if (into is None or not _looks_at(tool, options, framework)
                or _left_out(tool, options, root, rel)
                or (tool == "checkov" and not checkov_enters(rel))):
            continue
        into.append(rel)
        if framework in SHARED:
            shared.append(rel)
    hides = [o for o in options if o in _HIDES[tool]]
    unsure = len(files)
    charts, kustomizations = (_not_rendered(options, root, listed, rendered)
                              if tool == "checkov" else ([], []))
    return Missed(sorted(files + charts), hides[0] if hides and unsure else "",
                  tuple(sorted(shared)), tuple(sorted(perhaps + kustomizations)),
                  not_installed(charts, kustomizations))


__all__ = ['Missed', 'not_read', 'options_of']
