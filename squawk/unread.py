"""Which findings a file that a scanner did not read in full could have held.

A finding that is missing from a scan is fixed only when the scanner would have reported it.
bandit, semgrep and zizmor judge each file alone, so a broken file holds back its own
findings. The others read files together. A broken `main.tf` takes the findings of the module
it calls, in another folder, and a broken `pom.xml` takes those listed under its parent. What
they never do is read across kinds: a broken lock file changes nothing in a Dockerfile
(checkov 3.4.15, trivy 0.77.0, syft 1.58.0, grype 0.124.0, osv-scanner 2.7.0, one file of a
mixed tree broken at a time, 2026-12-30). So a file holds back the findings of its kind.
"""

import re
from typing import Dict, FrozenSet, Iterable, List, NamedTuple, Optional, Tuple

#: Where a finding about a package keeps every file that names the package.
FOUND_IN = "found_in"
#: The scanners whose finding is a package, and stands for all the files that name it.
_BY_PACKAGE = frozenset({"trivy", "grype", "osv-scanner"})

#: The kinds, and the names of their files. The first that fits is the kind.
_KINDS: Tuple[Tuple[str, "re.Pattern[str]"], ...] = tuple(
    (kind, re.compile(r"(?:%s)\Z" % names, re.I)) for kind, names in (
        ("terraform", r".*\.(tf|tofu|tfvars)(\.json)?|.*\.hcl"),
        ("npm", r"package(-lock)?\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.ya?ml"
                r"|bun\.lockb?"),
        ("python", r".*requirements.*\.txt|(poetry|uv|pdm)\.lock|Pipfile(\.lock)?"
                   r"|pylock.*\.toml|pyproject\.toml|setup\.(py|cfg)|METADATA|PKG-INFO"),
        ("java", r"pom\.xml|.*\.(pom|jar|war|ear|par|gradle|gradle\.kts)"
                 r"|(buildscript-)?gradle\.lockfile|verification-metadata\.xml"
                 r"|.*\.versions\.toml|build\.sbt(\.lock)?"),
        ("go", r"go\.(mod|sum|work|work\.sum)"),
        ("rust", r"Cargo\.(lock|toml)"),
        ("ruby", r"Gemfile(\.lock)?|gems\.(rb|locked)|.*\.gemspec"),
        ("php", r"composer\.(json|lock)|installed\.json"),
        ("dotnet", r"packages\.(lock\.json|config)|.*\.([a-z]{2}proj|props|deps\.json)"),
        ("dockerfile", r"(Dockerfile|Containerfile)(\..*)?|.*\.(dockerfile|containerfile)"),
        ("manifest", r".*\.(ya?ml|json|tpl|template)")))
#: What else reads a file of this kind. A Terraform file can take values out of one.
_READ_BY: Dict[str, Tuple[str, ...]] = {"manifest": ("terraform",)}


def kind_of(path: object) -> str:
    """The kind of this file by its name, or "" when it is of none we know."""
    name = str(path or "").replace("\\", "/").rpartition("/")[2]
    return next((kind for kind, names in _KINDS if names.match(name)), "")


def kinds_held(files: Iterable[str]) -> Optional[List[str]]:
    """The kinds whose findings these unread files hold back. None when one of the files is
    of no known kind, since it could have held any finding."""
    kinds = {kind_of(f) for f in files}
    if not kinds or "" in kinds:
        return None
    return sorted(kinds.union(*(_READ_BY.get(kind, ()) for kind in kinds)))


def places_of(finding: dict) -> List[str]:
    """The files a finding was in. [""] when they are not known: grype names a package and
    no file, and a run from before 0.22.0 kept only one of the files a package is in."""
    detail = finding.get("detail")
    held = detail.get(FOUND_IN) if isinstance(detail, dict) else None
    if isinstance(held, list) and held:
        return [str(p) for p in held]
    if finding.get("scanner") in _BY_PACKAGE and (
            finding.get("scanner") != "trivy" or "package" in (detail or {})):
        return [""]
    return [str(finding.get("path") or "")]


def is_configuration(finding: dict) -> bool:
    """Whether a finding is of a configuration file's own settings, and not of a package or a
    secret in it."""
    return ("package" not in (finding.get("detail") or {})
            and not str(finding.get("title")).startswith("secret: ")
            and not str(finding.get("identity")).startswith("CKV_SECRET"))


class HeldBack(NamedTuple):
    """What a scanner did not read in a run: files that hold back their own findings, and
    kinds of file that hold back every finding of the kind."""
    files: FrozenSet[str] = frozenset()
    kinds: FrozenSet[str] = frozenset()

    def holds(self, finding: dict) -> bool:
        """Whether this finding could be in what was not read, so that its absence says
        nothing. One whose file is of no known kind always could."""
        places = places_of(finding)
        return any(p in self.files for p in places) or (
            bool(self.kinds) and any(kind_of(p) in ("", *self.kinds) for p in places))

    def __bool__(self) -> bool:
        return bool(self.files or self.kinds)


__all__ = ["FOUND_IN", "HeldBack", "is_configuration", "kind_of", "kinds_held", "places_of"]
