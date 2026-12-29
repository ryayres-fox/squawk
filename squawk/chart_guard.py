"""checkov renders a Helm chart from what is in it, and fetches nothing for it.

checkov runs `helm template --dependency-update` on each chart it finds. helm then downloads
what `Chart.yaml` asks for, from the host it names, and writes `Chart.lock` and `charts/`
into the scanned folder (checkov 3.4.15, 2026-12-28). Squawk writes nothing in a target.
checkov has a list of hosts to allow, and neither a `file://` nor an `oci://` dependency is
held to it.

So checkov finds Squawk's own `helm` first on its PATH. It drops that one option and starts
the real one. A chart whose dependencies are in its `charts/` folder is rendered as before.
One whose are not cannot be, and `_cov_checkov` names it as a file that was not read.
"""

import contextlib
import os
import shlex
import shutil
import tempfile
from typing import Iterator, Mapping

#: The scanners that run helm.
RUNS_HELM = frozenset({"checkov"})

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


__all__ = [
    'RUNS_HELM',
    'charts_as_they_are',
]
