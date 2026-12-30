"""Whether two runs of a scanner looked for the same things.

A finding that is missing from a run was fixed only if that run would have reported it.
Limited to critical findings, trivy "fixed" ten that were high. Cut from 1,000 ports to
10, nmap "fixed" an open one. So each row of a run holds the settings that decide what
its scanner can find, and they are compared here:

- the profile's extra arguments, which must be the same: Squawk does not guess what one
  does;
- the limits, such as a number of ports, where more is as good;
- the rule files the profile adds, by their hash, for the findings of those rules;
- the scanner's own configuration on this machine, where it changes which checks run;
- what is in each file that an extra argument names, or that this configuration is, by its
  hash. An ignore file with one more line in it is another scan under the same command.

A timeout is not here. A scan that was cut short is a gap, and a gap closes nothing. Nor
is the scanner's version: trivy's data and semgrep's rules change without one, so it cannot
show that two scans looked for the same things. A run records it, and Compare shows it.
"""

import hashlib
import os
import re
from typing import Any, Dict, Iterable, List, Mapping, NamedTuple, Optional, Tuple

from squawk.core import (
    OWN_RULES_DIR,
    PROFILE_KEYS,
    own_config_files,
    sha256_file,
    walk_tree,
)
from squawk.stages import STAGE_KNOBS, STAGES

#: The limits that decide how much a scanner looks at. The other knobs are time and memory.
REACH_LIMITS = frozenset({
    "nmap_top_ports", "zap_spider_minutes", "zap_active_spider_minutes",
    "schemathesis_examples", "cloud_max_items", "cloud_max_buckets", "cloud_max_functions",
    "cloud_max_principals", "cloud_max_profiles", "cloud_max_findings"})

_LIMITS_OF: Dict[Tuple[str, str], Tuple[str, ...]] = {
    (spec.tool, spec.mode): tuple(k for k in STAGE_KNOBS.get(key, ()) if k in REACH_LIMITS)
    for key, spec in STAGES.items()}

_MAKES = {spec.produces: spec.tool for spec in STAGES.values() if spec.produces}
#: The scanner whose result another one works from. recon looks for apps on the ports nmap
#: found, so fewer ports mean fewer apps.
WORKS_FROM: Dict[str, str] = {
    "recon": "nmap", **{s.tool: _MAKES[s.requires] for s in STAGES.values() if s.requires}}

#: Options whose value is a login, in runs from before a profile with one was refused. It
#: changes from day to day and is not shown.
_LOGIN = {"-H": True, "--header": True, "-a": False, "--auth": False}


#: In a stage's record: {file or folder the scanner takes settings from: its hash}.
SETTINGS_FILES = "settings_files"
#: The most files of a folder that are hashed. A folder with more is known by its first ones.
_FOLDER_FILES = 20000


def _hash_of(path: str, words_only: bool = False) -> str:
    """The sha256 of a file, or of a folder's files and their names. With `words_only`, of a
    settings file without its comments and blank lines: nuclei writes one of its own again
    whenever it fetches templates. "" when it cannot be read."""
    try:
        if not os.path.isdir(path):
            if not os.path.isfile(path):
                return ""
            if not words_only:
                return sha256_file(path)
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines = [line.split("#", 1)[0].rstrip() for line in fh]
            return hashlib.sha256("\n".join(x for x in lines if x).encode("utf-8")).hexdigest()
        names = [os.path.join(here, name) for here, dirs, files in walk_tree(path)
                 if ".git" not in here.split(os.sep) for name in files]
        whole = hashlib.sha256()
        for name in sorted(n for n in names if os.path.isfile(n))[:_FOLDER_FILES]:
            whole.update(("%s %s\n" % (sha256_file(name), os.path.relpath(name, path)))
                         .encode("utf-8", "surrogateescape"))
        return whole.hexdigest()
    except OSError:
        return ""


def _overlap(one: str, two: str) -> bool:
    """Whether one of these folders is the other, or is in it."""
    a, b = (os.path.realpath(p).rstrip(os.sep) + os.sep for p in (one, two))
    return a.startswith(b) or b.startswith(a)


#: Options that name a file or folder whose content decides nothing about what is found: a
#: cache, an output, a certificate, or what is to be left out.
_NO_SETTINGS = re.compile(r"cache|output|\bdb|skip|exclude|cert|report|^-[ox]$")


def files_used(tool: str, args: Iterable[str], target: str) -> Dict[str, str]:
    """{path: hash} for each file and folder the extra arguments name, and for the scanner's
    own settings in the home folder. A folder of the target is what is scanned, and no
    setting."""
    out = {}
    option = ""
    for arg in map(str, args):
        value = arg
        if arg.startswith("-"):
            option, _eq, value = arg.partition("=")
        if _NO_SETTINGS.search(option):
            continue
        for name in {value, *value.split(",")}:
            at = os.path.expanduser(name.strip())
            if os.path.isabs(at) and not (os.path.isdir(at) and _overlap(at, target)):
                out[name.strip()] = _hash_of(at)
    for path in own_config_files(tool):
        digest = _hash_of(path, words_only=True)
        if digest:
            home = os.path.expanduser("~")
            out[path.replace(home, "~", 1) if path.startswith(home + os.sep) else path] = digest
    return {path: digest for path, digest in out.items() if digest}


class Settings(NamedTuple):
    """What decided what one scan could find."""
    args: Tuple[str, ...]
    limits: Dict[str, int]
    files: Dict[str, str]
    own: Tuple[str, ...]
    given: Tuple[Tuple[str, str], ...] = ()     # (file or folder, hash) it was told to use


#: One run's settings that bear on one scanner's findings: {"trivy config": Settings}.
Held = Dict[str, Settings]


def _header_name(value: str) -> str:
    return value.partition(":")[0].strip() + ": …"


def without_logins(args: Iterable[str]) -> List[str]:
    """The arguments with the value of each login left out. A new token is the same
    setting, and a page that names a change must not print one."""
    out: List[str] = []
    waiting: Optional[bool] = None
    for arg in map(str, args):
        flag, eq, value = arg.partition("=")
        if waiting is not None:
            out.append(_header_name(arg) if waiting else "…")
            waiting = None
        elif arg in _LOGIN:
            out.append(arg)
            waiting = _LOGIN[arg]
        elif eq and flag in _LOGIN:
            out.append("%s=%s" % (flag, _header_name(value) if _LOGIN[flag] else "…"))
        else:
            out.append(arg)
    return out


def limits_now(tool: str, mode: str, service: str, target: str, profile: Any) -> Dict[str, int]:
    """The limits a stage runs under, for its row."""
    out = {}
    for key in _LIMITS_OF.get((tool, mode), ()):
        value = PROFILE_KEYS[key].builtin
        if profile is not None:
            asked = "awscli" if key.startswith("cloud_") else tool
            value = profile.setting(service, target, asked, key, value).value
        if isinstance(value, int):
            out[key] = value
    return out


def _limits_recorded(row: dict, changed: Iterable[Any]) -> Dict[str, int]:
    """A row's limits. A run from before 0.20.0 kept the ones its profile changed, and ran
    with the built-in value for the rest."""
    ran = row.get("ran") or {}
    if isinstance(ran.get("limits"), dict):
        return {str(k): v for k, v in ran["limits"].items() if isinstance(v, int)}
    keys = _LIMITS_OF.get((str(row.get("tool")), str(row.get("mode"))), ())
    out = {k: PROFILE_KEYS[k].builtin for k in keys}
    out.update((str(c["key"]), c["value"]) for c in changed
               if isinstance(c, dict) and c.get("key") in keys)
    return {k: v for k, v in out.items() if isinstance(v, int)}


def _name_in_bundle(path: str) -> str:
    return path.replace(os.sep, "/").partition(OWN_RULES_DIR + "/")[2] or path


def settings_of(row: dict, changed: Iterable[Any] = ()) -> Settings:
    """The settings one row of a run records."""
    ran = row.get("ran") or {}
    return Settings(
        tuple(without_logins(ran.get("extra_args") or [])),
        _limits_recorded(row, changed),
        {_name_in_bundle(str(b.get("file"))): str(b.get("sha256"))
         for b in ran.get("bundled") or [] if isinstance(b, dict)},
        tuple(str(t) for t in ran.get("tool_config") or []),
        tuple(sorted((str(k), str(v)) for k, v in (ran.get(SETTINGS_FILES) or {}).items())))


def run_settings(man: Mapping[str, Any]) -> Dict[str, Held]:
    """{scanner: the settings its findings depend on} for a run: its own rows' and those
    of the scanner it works from. A combined finding depends on every scanner."""
    changed = (man.get("profile") or {}).get("changed") or []
    rows = [(str(r.get("tool")), "%s %s" % (r.get("tool"), r.get("mode")),
             settings_of(r, changed)) for r in man.get("ledger") or []]
    out: Dict[str, Held] = {}
    for tool in {t for t, _name, _held in rows}:
        wanted = {tool, WORKS_FROM.get(tool, tool)}
        out[tool] = {name: held for t, name, held in rows
                     if t in wanted or tool == "correlation"}
    return out


def cannot_compare(was: Held, now: Held) -> bool:
    """Whether `was` is from before the files a scanner is told to use were hashed, so that
    it cannot say they were the same as now."""
    return any(now[name].given and not held.given for name, held in was.items() if name in now)


def _covers(was: Settings, now: Settings, identity: str) -> bool:
    """Whether a scan with `now` would report what one with `was` did."""
    if was.args != now.args or was.own != now.own:
        return False
    if was.given and now.given and was.given != now.given:
        return False
    if any(now.limits.get(k, v) < v for k, v in was.limits.items()):
        return False
    return (not identity.startswith(OWN_RULES_DIR + ".")
            or all(now.files.get(name) == sha for name, sha in was.files.items()))


def narrowed(was: Held, now: Held, identity: str) -> List[str]:
    """The stages whose settings in `now` may miss what those in `was` found."""
    return [name for name, held in was.items()
            if name in now and not _covers(held, now[name], identity)]


def _listed(args: Iterable[str]) -> str:
    return " ".join(args)


def change_in(was: Settings, now: Settings) -> List[str]:
    """What differs between two scans' settings, in words."""
    out = []
    if was.args != now.args:
        out.append("extra arguments were `%s`, now `%s`" % (_listed(was.args), _listed(now.args))
                   if was.args and now.args else
                   "`%s` was added" % _listed(now.args) if now.args else
                   "`%s` was taken away" % _listed(was.args))
    out += ["%s was %d, now %d" % (k, v, now.limits[k]) for k, v in sorted(was.limits.items())
            if now.limits.get(k, v) != v]
    for name in sorted(set(was.files) | set(now.files)):
        if was.files.get(name) != now.files.get(name):
            out.append("the rule file %s %s" % (
                name, "was added" if name not in was.files else
                "is gone" if name not in now.files else "changed"))
    if was.own != now.own:
        out.append("its own configuration on this machine changed")
    if was.given and now.given and was.args == now.args and was.own == now.own:
        before, after = dict(was.given), dict(now.given)
        out += ["what is in %s changed" % path for path in sorted({*before, *after})
                if before.get(path) != after.get(path)]
    return out


def changes_between(older: Mapping[str, Any], newer: Mapping[str, Any]
                    ) -> List[Tuple[str, str]]:
    """(scanner, what changed) for each stage both runs have: its settings, and the
    version it gave."""
    def rows(man: Mapping[str, Any]) -> Dict[Tuple[str, str], Tuple[Settings, str]]:
        changed = (man.get("profile") or {}).get("changed") or []
        return {(str(r.get("tool")), str(r.get("mode"))): (
            settings_of(r, changed), str((r.get("ran") or {}).get("version") or ""))
            for r in man.get("ledger") or []}
    was, now = rows(older), rows(newer)
    out = []
    for key in sorted(set(was) & set(now)):
        words = change_in(was[key][0], now[key][0])
        before, after = was[key][1], now[key][1]
        if before and after and before != after:
            words.append("version %s, now %s" % (before, after))
        if words:
            out.append((key[0], ", ".join(words)))
    return out


def why_narrowed(was: Held, now: Held, identity: str) -> str:
    """Why a finding missing from the run with `now` was not shown fixed by it, or ""."""
    return "; ".join("%s ran with other settings: %s" % (
        name.partition(" ")[0], ", ".join(change_in(was[name], now[name])))
        for name in narrowed(was, now, identity))


__all__ = [
    'REACH_LIMITS',
    'SETTINGS_FILES',
    'WORKS_FROM',
    'Held',
    'Settings',
    'cannot_compare',
    'change_in',
    'changes_between',
    'files_used',
    'limits_now',
    'narrowed',
    'run_settings',
    'settings_of',
    'why_narrowed',
    'without_logins',
]
