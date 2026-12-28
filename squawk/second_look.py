"""A file in the scanned tree cannot make a finding disappear.

gitleaks, bandit, semgrep and osv-scanner obey a settings file in the code they scan, and
`trivy config` obeys comments there. Whoever wrote the code wrote those too, and a finding
one of them hid read as fixed. So a scanner that obeyed one is asked again without it:

- both scans report a finding: an ordinary finding;
- only the scan without the file does: a finding, marked as hidden by the target;
- neither does: it is fixed;
- only the scan with the file does: it needs a rule of the target's own. It is marked with
  the state of the file, because a later scan without that rule cannot show it fixed.

checkov is not here. Its settings file can name Python to load, which is the target's code
running on this machine, so it is never given one (`stages.stage_checkov`).

Each way to switch a file off was measured on 2026-12-27: gitleaks 8.30.1, bandit 1.9.4,
semgrep 1.189.0, osv-scanner 2.7.0, trivy 0.77.0.
"""

import contextlib
import hashlib
import os
import tempfile
from typing import Any, Callable, Dict, Iterator, List, NamedTuple, Optional, Tuple

from squawk.core import TRIVY_ORDER, Finding, RunContext, open_regular, trivy_reads, walk_tree
from squawk.evidence import list_runs
from squawk.replays import carried, open_before
from squawk.scanners import IGNORED_NOTE
from squawk.stages import StageSpec, config_path

HIDDEN_NOTE = " (a file in the target hides it)"
#: What the second scan's report is called, beside the first one's.
SECOND_LOOK = ".second-look"

#: On a finding only the target's own rule reports: the state of the target's files.
TARGET_RULE = "target_rule"
_NOT_KNOWN = "not known"

RULE_CHANGED = ("only a rule in the target's own file reported it, and that file has "
                "changed or is gone")
RULE_NOT_KNOWN = ("the scan that saw it used the target's own file, and did not say "
                  "whether the finding needs it")

#: The scanners whose file can add a rule, so that a finding from before 0.19.0 may need it.
_ADD_RULES = frozenset({"gitleaks", "checkov"})


class CannotLook(Exception):
    """The scanner has no way to be asked without the target's files. Says why."""


class _Recipe(NamedTuple):
    """How a scanner is asked without the target's files."""
    command: Callable[[List[str], RunContext, str], List[str]]
    config: str = ""        # what goes into the settings file it is given instead
    suffix: str = ""


def _gitleaks(cmd: List[str], ctx: RunContext, conf: str) -> List[str]:
    """`.gitleaksignore` beside the source is obeyed whatever the options say, so a
    repository is read from the run's own raw directory, where there is none. Which
    repository that is, `git_view` says. Its `.git` can hold such a file."""
    out = [*cmd, "--config", conf]
    if "--no-git" not in cmd:
        out[out.index("--source") + 1] = os.path.dirname(ctx.raw_path) or "."
    elif os.path.exists(os.path.join(ctx.target, ".gitleaksignore")):
        raise CannotLook("gitleaks always obeys .gitleaksignore in a folder that is not a "
                         "git repository")
    return out


def _before_target(*options: str) -> Callable[[List[str], RunContext, str], List[str]]:
    """The command with these options before its last word, the target."""
    def command(cmd: List[str], _ctx: RunContext, conf: str) -> List[str]:
        return [*cmd[:-1], *(o.replace("CONF", conf) for o in options), cmd[-1]]
    return command


_RECIPES: Dict[Tuple[str, str], _Recipe] = {
    ("gitleaks", "detect"): _Recipe(_gitleaks, "[extend]\nuseDefault = true\n", ".config.toml"),
    ("bandit", "recursive"): _Recipe(lambda cmd, _ctx, conf: [*cmd, "--ini", conf],
                                     "[bandit]\n", ".config.ini"),
    ("semgrep", "default"): _Recipe(_before_target("--x-ignore-semgrepignore-files")),
    ("osv-scanner", "source"): _Recipe(_before_target("--config=CONF"),
                                       "# Nothing is ignored.\n", ".config.toml"),
    ("trivy", "config"): _Recipe(_before_target()),
}

def _copy_without_orders(target: str, dest: str) -> None:
    """The files `trivy config` reads, with each comment that would silence it broken. A
    link is left out, as trivy leaves it out. A file that cannot be read is left out too:
    the run already says that it was not scanned."""
    for here, dirs, files in walk_tree(target):
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in files:
            path = os.path.join(here, name)
            if not trivy_reads(name) or os.path.islink(path):
                continue
            try:
                with open_regular(path) as fh:
                    text = fh.read()
            except OSError:
                continue
            copy = os.path.join(dest, os.path.relpath(path, target))
            os.makedirs(os.path.dirname(copy), exist_ok=True)
            with open(copy, "wb") as out:
                out.write(TRIVY_ORDER.sub(rb"\1-ignore-", text))


@contextlib.contextmanager
def without_target_files(spec: StageSpec, ctx: RunContext, base: str
                         ) -> Iterator[Tuple[StageSpec, str]]:
    """(the stage that reads the same code and none of the target's settings, what its
    paths are relative to), for as long as the block runs."""
    recipe = _RECIPES[(spec.tool, spec.mode)]

    def build(at: RunContext) -> Tuple[List[str], int]:
        cmd, timeout = spec.build(at)
        return recipe.command(cmd, at, config_path(at.raw_path, recipe.suffix)), timeout

    second = spec._replace(build=build, second_look=True, config=recipe.config,
                           config_suffix=recipe.suffix)
    if (spec.tool, spec.mode) != ("trivy", "config"):
        yield second, base
        return
    with tempfile.TemporaryDirectory(prefix="squawk-look-") as copy:
        _copy_without_orders(ctx.target, copy)

        def build_copy(at: RunContext) -> Tuple[List[str], int]:
            cmd, timeout = build(at)
            return [*cmd[:-1], copy], timeout

        yield second._replace(build=build_copy), copy


def state_of(target: str, files: List[str]) -> str:
    """One hash over the target's own files, or "" when there are none."""
    if not files:
        return ""
    whole = hashlib.sha256()
    for name in sorted(files):
        whole.update(os.fsencode(name) + b"\0")
        try:
            with open_regular(os.path.join(target, name)) as fh:
                whole.update(hashlib.sha256(fh.read()).digest())
        except OSError:
            whole.update(b"unread")
    return whole.hexdigest()


class Compared(NamedTuple):
    """Both scans as one list of findings, and which of them only one scan reported."""
    findings: List[Finding]
    hidden: List[str]
    target_rule: List[str]


def compare_looks(first: List[Finding], second: List[Finding], tool: str,
                  files: List[str], state: str) -> Compared:
    """The findings of both scans, each one that only one scan reported marked. With no
    `state` the second scan did not finish, so what it lacks says nothing."""
    seen, whole = {f.identity for f in first}, {f.identity for f in second}
    out = []
    for f in first:
        if state and f.identity not in whole:
            f = f._replace(detail={**(f.detail or {}), TARGET_RULE: state})
        out.append(f)
    for f in second:
        if f.identity in seen:
            continue
        by = [f.path] if tool == "trivy" else files
        out.append(f._replace(title=f.title + (IGNORED_NOTE if tool == "trivy" else HIDDEN_NOTE),
                              detail={**(f.detail or {}), "hidden_by": ", ".join(by)}))
    return Compared(out, sorted(whole - seen),
                    sorted(seen - whole) if state else [])


def _used_target_files(root: str, tool: str) -> List[str]:
    """The runs whose scan obeyed the target's files and was not asked again: every such
    run from before 0.19.0."""
    return [man["run_id"] for man in list_runs(root) for row in man.get("ledger", [])
            if row.get("tool") == tool and (row.get("ran") or {}).get("tree_config")
            and "second_look" not in row["ran"]]


def held_open(found: List[Finding], tool: str, ctx: RunContext, state: str
              ) -> Tuple[List[Finding], Dict[str, str]]:
    """The findings that were open, are missing, and cannot be called fixed by this scan:
    a rule of the target's own reported them and it is not the rule this scan used. With
    {identity: why} for the ledger."""
    me = {"run_id": os.path.basename(os.path.abspath(ctx.run_dir)), "service": ctx.service,
          "scope": ctx.scope, "target": ctx.target}
    before = open_before(ctx.evidence_root, me, tool)
    here = {f.identity for f in found}
    older: Optional[List[str]] = None
    kept: List[Finding] = []
    why: Dict[str, str] = {}
    for ident in sorted(set(before) - here):
        was = before[ident]
        needs: Any = (was.finding.get("detail") or {}).get(TARGET_RULE)
        if not needs and tool in _ADD_RULES:
            older = _used_target_files(ctx.evidence_root, tool) if older is None else older
            needs = _NOT_KNOWN if was.run_id in older else ""
        if not needs or needs == state:
            continue
        why[ident] = RULE_NOT_KNOWN if needs == _NOT_KNOWN else RULE_CHANGED
        f = carried(was, why[ident])
        kept.append(f._replace(detail={**(f.detail or {}), TARGET_RULE: needs}))
    return kept, why


__all__ = [
    'HIDDEN_NOTE',
    'RULE_CHANGED',
    'RULE_NOT_KNOWN',
    'SECOND_LOOK',
    'TARGET_RULE',
    'CannotLook',
    'Compared',
    'compare_looks',
    'held_open',
    'state_of',
    'without_target_files',
]
