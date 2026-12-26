#!/usr/bin/env python3
"""The software bill of materials of a built `squawk.pyz`, as CycloneDX 1.6 JSON.

    python dev/sbom.py dist/squawk.pyz > dist/squawk.cdx.json

It lists every file in the archive with its SHA-256, and says that Squawk
depends on no other package. It does not take that on trust: every module the
archive imports has to be Squawk's own or part of the Python that runs this, or
nothing is written. The scanners are not in the archive and so are not in the
list; each is installed by the operator from its own publisher.

The same archive gives the same document, byte for byte: the date is the newest
one in the archive, and the serial number comes from the archive's hash."""

import ast
import hashlib
import importlib.util
import json
import re
import sys
import sysconfig
import uuid
import zipfile
from pathlib import Path
from typing import List, Set

HOME = "https://github.com/ryayres-fox/squawk"


def outside_modules(archive: zipfile.ZipFile) -> List[str]:
    """The top-level modules the archive imports that are neither its own nor in
    this Python's standard library."""
    names: Set[str] = set()
    for member in archive.namelist():
        if not member.endswith(".py"):
            continue
        for node in ast.walk(ast.parse(archive.read(member), member)):
            if isinstance(node, ast.Import):
                names |= {alias.name.split(".")[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names.add(node.module.split(".")[0])
    own = {member.split("/")[0] for member in archive.namelist() if "/" in member}
    return sorted(n for n in names - own if not _in_stdlib(n))


def _in_stdlib(name: str) -> bool:
    """Whether `name` comes with this Python, and was not installed into it."""
    if name in sys.builtin_module_names:
        return True
    spec = importlib.util.find_spec(name)
    if spec is None or not spec.origin:
        return False
    if spec.origin in ("built-in", "frozen"):
        return True
    origin = Path(spec.origin).resolve()
    homes = [Path(sysconfig.get_path(k)).resolve() for k in ("stdlib", "platstdlib")]
    return (any(home in origin.parents for home in homes)
            and not {"site-packages", "dist-packages"} & set(origin.parts))


def document(path: Path) -> dict:
    """The SBOM of the archive at `path`. Raises ValueError when it imports
    something it does not carry, or does not say its version."""
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    with zipfile.ZipFile(path) as archive:
        outside = outside_modules(archive)
        if outside:
            raise ValueError("it imports %s, which it does not carry and Python does not have"
                             % ", ".join(outside))
        found = re.search(rb'^__version__ = "([^"]+)"', archive.read("squawk/core.py"), re.M)
        if found is None:
            raise ValueError("squawk/core.py does not state a version")
        version = found.group(1).decode()
        members = sorted((i for i in archive.infolist() if not i.is_dir()),
                         key=lambda i: i.filename)
        files = [{"type": "file", "bom-ref": "file:" + i.filename, "name": i.filename,
                  "hashes": [{"alg": "SHA-256",
                              "content": hashlib.sha256(archive.read(i)).hexdigest()}]}
                 for i in members]
        newest = max(i.date_time for i in members)
    ref = "pkg:github/ryayres-fox/squawk@v" + version
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:%s" % uuid.uuid5(uuid.NAMESPACE_URL, "sha256:" + digest),
        "version": 1,
        "metadata": {
            "timestamp": "%04d-%02d-%02dT%02d:%02d:%02dZ" % newest,
            "component": {
                "type": "application", "bom-ref": ref, "name": "squawk", "version": version,
                "purl": ref, "licenses": [{"license": {"id": "Apache-2.0"}}],
                "hashes": [{"alg": "SHA-256", "content": digest}],
                "externalReferences": [{"type": "vcs", "url": HOME}]}},
        "components": files,
        "dependencies": [{"ref": ref, "dependsOn": []}],
        "compositions": [{"aggregate": "complete", "dependencies": [ref]}],
    }


def main(argv: List[str]) -> int:
    """Print the SBOM of the archive named in `argv`."""
    if len(argv) != 1:
        sys.stderr.write("usage: python dev/sbom.py dist/squawk.pyz\n")
        return 2
    try:
        bom = document(Path(argv[0]))
    except (OSError, ValueError, KeyError, SyntaxError, zipfile.BadZipFile) as exc:
        sys.stderr.write("no SBOM for %s: %s\n" % (argv[0], exc))
        return 1
    print(json.dumps(bom, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
