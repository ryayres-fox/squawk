"""checkov renders a Helm chart from what is in it, and fetches nothing for it.

checkov runs `helm template --dependency-update` on each chart it finds. helm then downloads
what `Chart.yaml` asks for, from the host it names, and writes `Chart.lock` and `charts/`
into the scanned folder (checkov 3.4.15, 2026-12-28). Squawk writes nothing in a target.
checkov has a list of hosts to allow, and neither a `file://` nor an `oci://` dependency is
held to it.

So checkov finds Squawk's own `helm` first on its PATH. It drops that one option and starts
the real one. A chart whose dependencies are in its `charts/` folder is rendered as before.
One whose are not cannot be, and `_cov_checkov` names it as a file that was not read.

A chart with a broken `Chart.yaml` is left out without a word, and so is every chart when helm
is not here. At the level INFO its log names each chart that it did render, so the others are
known (`charts_rendered`). Of what it built with kustomize the log says nothing of use: a
build that failed reads as one that did not.
"""

import contextlib
import os
import re
import shlex
import shutil
import tempfile
from typing import Iterable, Iterator, List, Mapping, Tuple

#: The scanners that run helm.
RUNS_HELM = frozenset({"checkov"})
KUSTOMIZATIONS = frozenset({"kustomization.yaml", "kustomization.yml"})

#: The start of a record in checkov's log. What follows up to the next one belongs to it.
_RECORD = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d+ \[.*?\] \[(\w+) *\]")
_DONE = re.compile(r"\] {2}Done helm run for: (.+)$", re.M)
_NOT_PARSED = re.compile(r"\] {2}Error parsing output .*? at dir: (.+?)\. Working dir: ")
#: checkov then gives the report of all the charts up.
_NONE_READ = "]  Failed to run Kubernetes runner on charts "

_HELM = """#!/bin/sh
# Written by Squawk. See squawk/chart_guard.py.
for word; do
    shift
    case $word in --dependency-update|--dependency-update=*) ;; *) set -- "$@" "$word" ;; esac
done
exec %s "$@"
"""


@contextlib.contextmanager
def charts_as_they_are(tool: str) -> Iterator[Mapping[str, str]]:
    """The environment in which `tool` cannot have helm change a chart, for as long as the
    block runs. Without helm on this machine there is nothing to hold."""
    real = shutil.which("helm") if tool in RUNS_HELM else None
    if not real:
        yield {}
        return
    with tempfile.TemporaryDirectory(prefix="squawk-helm-") as folder:
        own = os.path.join(folder, "helm")
        with open(own, "w", encoding="utf-8", errors="surrogateescape") as fh:
            fh.write(_HELM % shlex.quote(os.path.abspath(real)))
        os.chmod(own, 0o700)
        yield {"PATH": os.pathsep.join([folder, os.environ.get("PATH", os.defpath)])}


def checkov_log(err: str) -> str:
    """checkov's log without its DEBUG and INFO records, as it is when nobody asks for them."""
    kept: List[str] = []
    keep = True
    for line in err.splitlines():
        record = _RECORD.match(line)
        if record:
            keep = record.group(1) not in ("DEBUG", "INFO")
        if keep:
            kept.append(line)
    return "\n".join(kept) + ("\n" if kept else "")


def charts_rendered(err: str, root: str) -> List[str]:
    """The folders of the charts that checkov rendered and read, by their path in `root`."""
    if _NONE_READ in err:
        return []
    done = set(_DONE.findall(err)) - set(_NOT_PARSED.findall(err))
    return sorted(os.path.relpath(chart, root) for chart in done)


def not_installed(charts: Iterable[str], kustomizations: Iterable[str]) -> Tuple[str, ...]:
    """Which program is not here to render these with, in words."""
    out = []
    for files, programs, said in (
            (list(charts), ("helm",), "helm is not installed, so %d chart(s) were not rendered"),
            (list(kustomizations), ("kubectl", "kustomize"),
             "neither kubectl nor kustomize is installed, so %d kustomization(s) were not built")):
        if files and not any(map(shutil.which, programs)):
            out.append(said % len(files))
    return tuple(out)


__all__ = [
    'KUSTOMIZATIONS',
    'RUNS_HELM',
    'charts_as_they_are',
    'charts_rendered',
    'checkov_log',
    'not_installed',
]
