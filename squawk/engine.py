"""Running a service: stages, coverage, contamination, and writing the evidence."""

import functools
import hashlib
import json
import logging
import logging.handlers
import os
import re
import shutil
import time
from typing import Callable, Dict, FrozenSet, List, Optional, Sequence, Tuple

from squawk.acceptances import _today, acceptance_ended, current_acceptances
from squawk.analysis import (
    cloud_correlations,
    correlate,
    correlation_findings,
    scanner_differential,
)
from squawk.api_guard import held_to_the_api
from squawk.asked import on_target, settle_unlisted, write_open
from squawk.chart_guard import RUNS_HELM, charts_as_they_are, charts_rendered
from squawk.core import (
    DISPOSITION_FIELDS,
    DISPOSITION_SECTIONS,
    DISPOSITIONS_FILE,
    LOG,
    NOTE_SECTIONS,
    RUN_ID,
    SCANNERS,
    SEVERITY_ORDER,
    TOOL_CONFIG_NOTES,
    TOOL_PREFLIGHT,
    TRACKED_DIRS,
    TREE_CONFIG_FILES,
    Coverage,
    Finding,
    Inventory,
    Profile,
    RunContext,
    StageResult,
    __version__,
    _rel,
    build_id,
    contaminated_dirs,
    fingerprint,
    human_seconds,
    is_contaminated,
    is_test_code,
    load_profile,
    note_problems,
    repositories_inside,
    sha256_file,
    slug,
    tool_path,
    tool_version,
    tree_config_found,
    unread_by,
    unread_paths,
    writable,
)
from squawk.evidence import (
    ASKING_SCANNERS,
    HISTORY_FILE,
    JUDGING_PROBES,
    OTHER_SETTINGS,
    REPLAYED_SCANNERS,
    SCHEMA_VERSION,
    SETTINGS_ACCEPTED,
    chain_fields,
    hash_run_files,
    history_document,
    list_runs,
    record_aborted_run,
    remediation_timeline,
    seal_run,
    tools_and_unread,
    value_key,
    write_digest,
    write_json,
)
from squawk.first_bytes import text_left_out
from squawk.git_view import history_unread, own_git, tracked_files
from squawk.manifests import folders_checkov_leaves
from squawk.merges import MergeError, merges_of, place_of
from squawk.narrower import PERHAPS_UNREAD, acceptance_of, left_out
from squawk.probes import target_silent
from squawk.proc import (
    STOP_REQUESTED,
    TIMED_OUT,
    RunInterrupted,
    env_set_aside,
    proxies_set,
    run_cmd,
)
from squawk.relay import ScopeGate
from squawk.replays import keep_unjudged, settle_missing
from squawk.scanners import (
    FILE_BY_FILE,
    JSON_LINES,
    KIND_BY_KIND,
    NORMALIZERS,
    REPORT_SHAPES,
    SCRUBBERS,
    STDERR_KEEPS,
    VALUE_KEY,
    mark_ignored,
    report_unreadable,
    stage_coverage,
)
from squawk.second_look import (
    SECOND_LOOK,
    CannotLook,
    compare_looks,
    held_open,
    state_of,
    without_target_files,
)
from squawk.settings import SETTINGS_FILES, files_used, limits_now, settings_of
from squawk.stages import (
    DISPOSITION_SERVICE,
    HANDED_LIMIT,
    NOTE_SERVICE,
    SERVICES,
    STAGE_KNOBS,
    STAGES,
    ZAP_JVM_PROPS,
    Service,
    StageSpec,
    config_path,
    workflow_assets,
)
from squawk.unlisted import not_read
from squawk.unread import HeldBack, kinds_held

# --------------------------------------------------------------------------- #
# Run engine
# --------------------------------------------------------------------------- #


def profile_for(evidence_root: str, explicit: Optional[str] = None) -> Profile:
    """The profile a run would use, loaded and checked against the
    registries — a section for a service or a scanner that does not exist is
    refused by name, before any stage runs. Raises ProfileError."""
    prof = load_profile(evidence_root, explicit)
    prof.check_names(SERVICES, SCANNERS)
    return prof


# `prog: error: <why>` is argparse's own shape, and checkov, semgrep, bandit
# and the rest of the Python scanners are built on it. Kept narrow on purpose:
# a line has to name a program and then say `error:` to count, so a scanner
# that merely mentions the word in passing does not hijack the summary.
_REFUSAL = re.compile(r"^(?P<prog>[\w.-]+): error: (?P<why>.+)$")
_UNRECOGNISED = re.compile(r"unrecognized arguments: (?P<args>.+)$")

# Where a tool reads arguments that did not come from the command line. Named
# so the sentence can point at the file rather than leave a reader hunting.
_OWN_CONFIG = {
    "checkov": "a .checkov.yaml or .checkov.yml in your home directory, whose "
               "keys checkov turns into command-line arguments",
}

# And what to do about it. Naming the cause left the reader with a diagnosis and no
# move. checkov reads that file whatever `--config-file` names, so the file is the
# remedy. It no longer reads the one in the scanned tree (`stages.stage_checkov`).
_OWN_CONFIG_FIX = {
    "checkov": "checkov reads that file whatever this run passes — --config-file does "
               "not override it — so the keys in it have to be ones checkov itself "
               "accepts, or the file has to go",
}


#: The heading ZAP's packaged scans print on stdout above why their plan failed.
_ZAP_PLAN_FAILED = "Automation plan failures:"


def _plan_failure(tool: str, stdout: str) -> str:
    """ZAP's own reason a run failed, from its stdout, or "".

    Whatever goes wrong, ZAP's stderr says only "Failed to access summary file
    /home/zap/zap_out.json". The reason is on stdout: the heading
    `_ZAP_PLAN_FAILED`, then one tab-indented line per failed job. A liveprobe
    of a page that redirected to a name that did not resolve showed only the
    stderr line (found 2026-12-21)."""
    if tool != "zap":
        return ""
    lines = (stdout or "").splitlines()
    if _ZAP_PLAN_FAILED not in (line.strip() for line in lines):
        return ""
    start = [line.strip() for line in lines].index(_ZAP_PLAN_FAILED) + 1
    why: List[str] = []
    for line in lines[start:]:
        if not line[:1].isspace() or not line.strip():
            break
        why.append(line.strip())
    return "; ".join(why)


def _refusal(err: str, cmd: "Optional[List[str]]" = None) -> str:
    """The line where a tool says it would not take the command, or "".

    Read from the END, because a usage banner comes first and the reason last.

    And it says WHOSE arguments were refused. A checkov run over a repository
    with its own `.checkov.yaml` refuses flags Squawk has never built -- the
    tree's configuration, which checkov reads itself and turns into argv
    (reproduced against checkov 3.2.459). The
    message read as though this tool had passed them, and the first thing a
    reader would have done is go looking through code that does not contain
    them.
    """
    for line in reversed((err or "").strip().splitlines()):
        found = _REFUSAL.match(line.strip())
        if not found:
            continue
        prog, why = found.group("prog"), found.group("why")
        args = _UNRECOGNISED.search(why)
        if args and cmd and not _ours(args.group("args"), cmd):
            where = _OWN_CONFIG.get(prog)
            fix = _OWN_CONFIG_FIX.get(prog)
            return ("%s refused arguments this run did not pass: %s  ·  the "
                    "command was `%s`, so they reached it from %s%s"
                    % (prog, args.group("args"), " ".join(cmd),
                       where or "configuration the tool read itself",
                       ("  ·  %s" % fix) if fix else ""))
        return "%s refused the command: %s" % (prog, why)
    return ""


def _ours(refused: str, cmd: "List[str]") -> bool:
    """Whether any refused argument is one this run actually built.

    A flag can be refused as `--x=1` and passed as `--x 1`, so the comparison
    is on the flag rather than the whole token."""
    passed = {token.split("=", 1)[0] for token in cmd}
    return any(token.split("=", 1)[0] in passed
               for token in refused.split() if token.startswith("-"))


def _heap_set(cmd: object) -> str:
    """The ZAP heap a built command sets, or "" when it sets none."""
    if not isinstance(cmd, list):
        return ""
    for arg in cmd:
        text = str(arg)
        if text.endswith("%s:ro" % ZAP_JVM_PROPS):
            path = text.split(":")[0]
            try:
                with open(path, encoding="utf-8") as fh:
                    return fh.readline().strip()
            except OSError:
                return ""
    return ""


def _as_int(value: object, default: int) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else default


def stage_rows(service: Service, target: str, base: str, profile: Profile) -> List[dict]:
    """What each stage of a service would run with, without running it: the
    command, the built-in timeout and the knobs the stage reads. `config
    show` prints these; the run writes the real ones."""
    ctx = RunContext(target, service.scope, os.path.join(base, "<run>"), base,
                     service=service.key, profile=profile)
    rows: List[dict] = []
    for key in service.stages:
        spec = STAGES[key]
        if spec.internal is not None:
            rows.append({"stage": key, "tool": spec.tool, "internal": True,
                         "knobs": STAGE_KNOBS.get(key, ())})
            continue
        ctx.raw_path = os.path.join("<run>", "raw", "%s.json" % key)
        try:
            cmd, timeout = spec.build(ctx)
        except Exception:                 # a builder that needs a live artifact
            cmd, timeout = [], 0
        rows.append({"stage": key, "tool": spec.tool,
                     "knobs": STAGE_KNOBS.get(key, ()),
                     "timeout_builtin": timeout or None, "command": cmd})
    return rows


def run_id(scope: str) -> str:
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    suffix = "" if scope == "repo" else "-%s" % scope
    return stamp + suffix


def claim_run_dir(evidence_root: str, scope: str) -> Tuple[str, str]:
    """A run id and a directory that are this run's alone.

    Run ids are second-granular, so two runs of one scope started in the same
    second used to get the same directory: both wrote into it, both reported
    success, and the second's evidence overwrote the first's with nothing to
    say so. The directory is claimed with an exclusive mkdir, which is atomic,
    and a collision takes the next suffix — `-2`, `-3` — which sorts after the
    original, so the chain order stays the order of writing. Every reader of
    a run id parses only its leading timestamp."""
    base = run_id(scope)
    for n in range(1, 1000):
        rid = base if n == 1 else "%s-%d" % (base, n)
        run_dir = os.path.join(evidence_root, rid)
        try:
            os.mkdir(run_dir)
        except FileExistsError:
            continue
        return rid, run_dir
    raise RuntimeError("could not claim a run directory under %s" % evidence_root)


# Below this, the gap between a stage's budget and its elapsed is the ordinary
# cost of stopping a child -- SIGTERM, the grace period, SIGKILL. Above it, the
# scanner did not let go, and the run says so rather than printing the budget as
# though it were the truth.
STOP_SLACK_SECONDS = 2.0


# Which scanner's coverage extractor reads a given chained artifact. The SBOM
# is syft's own output, so syft's extractor is the one that already knows how
# to count it -- a second parser here would be a second thing to keep current.
ARTIFACT_TOOLS = {"sbom": "syft"}

# What a borrowed denominator is called on the stage line, so a reader can
# see the number did not come from the tool that printed it.
ARTIFACT_LABEL = "SBOM"


def _upstream_coverage(ctx: "RunContext", key: str) -> "Optional[Coverage]":
    """What the artifact a chained stage read actually covered, or None.

    grype's denominator is not in grype's own report: it is the SBOM syft
    wrote. That mattered first for the empty case -- syft gaps when it
    catalogues nothing, grype then matched no CVEs against a package list of
    length zero and reported `ok`, and a chain launders the gap unless the
    upstream denominator travels with the artifact.

    It matters the same way when the SBOM is full. A run could print

        syft   ok 0 finding(s) across 500 packages
        grype  ok 12 finding(s) -- tool publishes no coverage

    one line apart. grype examined those 500 packages. The number was sitting
    in the file it had just read, and the stage that found 12 CVEs in them was
    the one line on the page with no denominator at all.
    """
    path = (getattr(ctx, "artifacts", None) or {}).get(key)
    tool = ARTIFACT_TOOLS.get(key, "")
    if not path or not tool:
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            body = fh.read()
    except OSError:
        return None
    cov = stage_coverage(tool, body)
    # An upstream that publishes no denominator of its own cannot lend one, and
    # an unknown upstream is not an empty one (I1).
    return cov if cov.examined is not None else None


def _apply_coverage(tool: str, out: str, findings: list, status: str,
                    detail: str, stdout: str = "", stderr: str = "",
                    inherited: "Optional[Coverage]" = None,
                    handed: "Optional[Coverage]" = None, target: str = ""
                    ) -> "Tuple[str, str, Optional[Coverage]]":
    """Fold coverage into a stage's verdict.

    The rule is the whole point of Phase 1: a scan that found nothing AND
    examined nothing is not clean, it is empty. It becomes a gap naming the
    denominator, so a zero over zero can never again read as a zero over a real
    tree. A tool that publishes no coverage (examined is None) is left alone —
    unknown is honest, and inventing a denominator to gate on would be the same
    fabrication this refuses everywhere else.

    `inherited` is the exception, and it is not an invention: a stage that reads
    an artifact another stage wrote covered exactly what that artifact holds.
    grype publishes nothing about what it examined, and it examines the SBOM it
    was handed, which syft already counted.

    `handed` is the same idea one step earlier: the files the stage's builder
    found and put on the command line, for a scanner whose report lists only
    what it flagged (hadolint). The tool's own count still wins when it has
    one, and a file it says it could not parse comes off the count. `target` is
    the run's, for a reader that names what lies outside it.

    A count the tool itself calls a floor is a gap too, however many findings
    it holds: what lies past the cut was not looked at (`Coverage.floor`)."""
    cov = stage_coverage(tool, out, stdout, stderr, target)
    if cov.examined is None and handed is not None:
        cov = handed._replace(errors=cov.errors, unparsed=cov.unparsed,
                              examined=(handed.examined or 0) - len(cov.unparsed))
    if (cov.examined is None and inherited is not None
            and inherited.examined is not None):
        cov = inherited._replace(
            note=("from the %s this stage read" % ARTIFACT_LABEL)
            if not inherited.note else
            "%s, from the %s this stage read" % (inherited.note, ARTIFACT_LABEL))
    if status == "ok" and not findings and cov.examined == 0:
        note = (" — %s" % cov.note) if cov.note else ""
        return ("gap",
                "0 findings, but examined 0 %s%s — not a clean result"
                % (cov.unit or "units", note),
                cov)
    # Otherwise annotate the count with the denominator when we have one.
    if status == "ok" and cov.examined is not None:
        detail = "%s across %d %s" % (detail, cov.examined, cov.unit)
    # And with what the denominator does not include. A coverage note used to
    # be written into the manifest and shown nowhere but the gap message, so
    # "this count is a floor" and "N passed controls are not carried here"
    # were recorded and never read (2026-09-08). A caveat nobody sees is the
    # silent cap this tool exists to refuse (I12).
    if status == "ok" and cov.note:
        detail = "%s — %s" % (detail, cov.note)
    # The tool's own error channel: files it could not parse, rules it dropped.
    # A count that ignores them overstates coverage. "Examined 200 files" when
    # 12 failed to parse is a different, weaker claim. Surfaced, not swallowed.
    notes = []
    if cov.errors > len(cov.unparsed):        # `_with_unread` names the rest
        notes.append("%d unreadable" % (cov.errors - len(cov.unparsed)))
    if cov.skipped:
        notes.append("%d skipped" % cov.skipped)
    if notes and status in ("ok", "gap"):
        detail = "%s (%s)" % (detail, ", ".join(notes))
        LOG.info("COVERAGE %s %s", tool, ", ".join(notes))
    if cov.floor and status == "ok":
        status = "gap"
    return (status, detail, cov)


def _count_detail(kept: list) -> str:
    """The per-scanner count line. Findings in test code are counted but shown
    apart, so a flood of the test idiom (bandit's B101 `assert` across a test
    suite) cannot bury the product's findings behind one number. Nothing is
    dropped — the total leads and the test share is named (core.is_test_code,
    I12: the cap that is printed is not a cap)."""
    n = len(kept)
    in_tests = sum(1 for f in kept if is_test_code(getattr(f, "path", "") or ""))
    if not in_tests:
        return "%d finding(s)" % n
    if in_tests == n:
        return "%d finding(s) (all in tests)" % n
    return "%d finding(s) (%d in tests, %d in product)" % (n, in_tests, n - in_tests)


def _run_scanner(cmd: List[str], spec: "StageSpec", raw_file: str, timeout: int,
                 target: str, ran: dict) -> Tuple[int, str, str]:
    """run_cmd for one stage. A scanner that would follow a redirect off the
    target runs through a `ScopeGate`, and `ran` gets the command as it was run
    and what the gate refused. If the gate cannot be put in place, the scanner
    does not start."""
    if spec.gated is None:
        if spec.hooked is not None:
            try:
                cmd = spec.hooked(cmd, raw_file)
            except OSError as exc:
                return 1, "", "not started: %s" % exc
            ran["command"] = list(cmd)
        return _run_and_keep(cmd, spec, raw_file, timeout, target, ran)
    try:
        gate = ScopeGate(target, spec.gated.crawl_first)
    except (OSError, ValueError) as exc:
        return 1, "", "not started: it could not be held to the target (%s)" % exc
    with gate:
        try:
            cmd = spec.gated.command(cmd, gate.port, raw_file)
        except (OSError, ValueError) as exc:
            return 1, "", "not started: %s" % exc
        ran["command"] = list(cmd)
        try:
            return _run_and_keep(cmd, spec, raw_file, timeout, target, ran)
        finally:
            if gate.refused:
                ran["off_target"] = dict(gate.refused)
            if not gate.held:
                ran["not_held"] = True


def _run_and_keep(cmd: List[str], spec: "StageSpec", raw_file: str,
                  timeout: int, target: str, ran: dict) -> Tuple[int, str, str]:
    """run_cmd, with Squawk's own git directory for a scanner that runs git on
    the target (`git_view`), its hook for one that reads an API's schema
    (`api_guard`), and its helm for one that renders charts (`chart_guard`). If
    the run is stopped mid-scan, keep what the scanner had printed in raw/ before
    the stop goes on up."""
    where = os.path.dirname(raw_file) if spec.cwd_raw else None
    try:
        with own_git(spec.tool, target, where) as own, held_to_the_api(
                spec.tool, target, raw_file, ran) as held, charts_as_they_are(spec.tool) as helm:
            code, out, err = run_cmd(cmd, cwd=where, timeout=timeout,
                                     extra_env={**own, **held, **helm})
        if spec.tool in RUNS_HELM:
            ran["charts_rendered"] = charts_rendered(err, target)
        keeps = STDERR_KEEPS.get(spec.tool)
        return code, out, keeps(err) if keeps else err
    except (OSError, ValueError) as exc:
        return 1, "", "not started: %s" % exc
    except BaseException as exc:
        _keep_stopped_output(exc, spec, raw_file)
        raise


def _keep_stopped_output(exc: BaseException, spec: "StageSpec", raw_file: str) -> None:
    """Write a stopped scanner's output beside where its report would have
    gone: stderr as `<tool>.err`, as for a finished run, and stdout as
    `<tool>.partial`, never as the report itself, so nothing reads a cut-off
    report as a whole one. Scrubbed as a finished run's stdout is. The run is
    then sealed as aborted with these files in its digest.

    Before this a stopped run kept none of it: a scanner stopped mid-run left
    an empty raw/ and no record of the requests it had sent (fixed
    2026-12-17). A file that cannot be written is skipped; the stop
    itself must not fail here."""
    out, err = getattr(exc, "squawk_output", ("", ""))
    scrub = SCRUBBERS.get(spec.tool)
    if scrub is not None and not spec.writes_report:
        out = scrub(out)
    stem = os.path.splitext(raw_file)[0]
    for text, suffix in ((err, ".err"), (out, ".partial")):
        if not text.strip():
            continue
        try:
            with open(stem + suffix, "w", encoding="utf-8") as fh:
                fh.write(text)
        except OSError:
            LOG.warning("could not keep the stopped %s's output in %s%s",
                        spec.tool, stem, suffix)


def _without_vendored(found: List[Finding], ctx: RunContext) -> List[Finding]:
    """The findings outside the folders a run keeps none of, such as an untracked `.venv`.
    The others are noted: one that is open was not fixed (`narrower`)."""
    ctx.dropped.update((f.scanner, f.identity) for f in found if is_contaminated(f.path))
    return [f for f in found if not is_contaminated(f.path)]


def _run_one_stage(spec: StageSpec, ctx: RunContext, raw_file: str,
                   base: str, run_dir: str,
                   progress: Optional[Callable[[dict], None]] = None) -> StageResult:
    """Run a single stage and return its result. No I/O to the caller's lists —
    that (and progress reporting) is done once, by execute_service.

    Each step is a function of its own, in the order it runs: the gaps for a
    stage that cannot start, the budget, the refusal and the inputs, the scan,
    what it wrote, the verdict and the failure's explanation."""
    rel_raw = os.path.relpath(raw_file, run_dir)

    # Internal stages run in-process — no binary, no subprocess.
    if spec.internal is not None:
        return _run_internal_stage(spec, ctx, raw_file, base, rel_raw)

    blocked = _cannot_start(spec, ctx)
    if blocked is not None:
        return blocked

    ctx.raw_path = raw_file              # a writes_report stage targets this
    ctx.handed = None                    # the builder sets it; never carried over
    cmd, timeout = spec.build(ctx)
    if not cmd:
        return _nothing_to_run(spec, ctx)

    cmd, timeout, ran = _stage_budget(spec, ctx, cmd, timeout)
    _announce_budget(spec, ran, progress)

    refused = _preflight_refusal(spec, ran, ctx) or _stage_inputs(spec, ctx, raw_file,
                                                             run_dir, ran)
    if refused:
        return StageResult(spec.tool, spec.mode, "error", refused, None, [], 0, None, ran)

    # `monotonic`, because that is the clock the budget is measured against.
    # `subprocess` computes its timeout deadline with `time.monotonic`, which on
    # darwin is `mach_absolute_time()` and does not advance while the machine is
    # asleep. This was `time.time()`, which does. A laptop that slept overnight
    # mid-run reported "timed out after 7200s · and it took a further 9h 29m to
    # stop, so the stage ran 11h 29m in all" — the stage had not overrun by a
    # second, and the line said the timeout control had failed. Comparing an
    # elapsed on one clock against a budget on
    # another is a claim about a control that was never measured.
    started = time.monotonic()
    _note_what_changes_the_scan(spec, cmd, ran, ctx.target)
    _note_unread(spec, cmd, ran, ctx)
    code, out, err = _run_scanner(cmd, spec, raw_file, timeout, ctx.target, ran)
    ran.update(elapsed=round(time.monotonic() - started, 1), exit_code=code)
    # Before anything is written or read: a scanner that prints the secret it
    # found (trufflehog has no redaction flag) has it removed here, so no file
    # in the locker and no page ever holds it.
    scrub = SCRUBBERS.get(spec.tool)
    if scrub is not None and not spec.writes_report:
        out = scrub(out)
    _keep_stderr(err, cmd, raw_file, run_dir, ran)
    out, stdout = _read_report(spec, out, raw_file, scrub, ran)

    if spec.produces and out.strip():
        # syft's stdout IS the SBOM; nmap's XML is the port list recon reads.
        ctx.artifacts[spec.produces] = raw_file

    findings = mark_ignored(spec.tool, NORMALIZERS[spec.tool](out, base), base)
    kept = _without_vendored(findings, ctx)
    excluded = len(findings) - len(kept)

    document_ok = _is_a_document(spec.tool, out)
    status, detail = _stage_verdict(spec.tool, code, out, err, findings, kept,
                                    excluded)
    status, detail, cov = _apply_coverage(
        spec.tool, out, kept, status, detail, stdout, err,
        inherited=_upstream_coverage(ctx, spec.requires) if spec.requires else None,
        handed=ctx.handed, target=ctx.target)
    _note_unparsed(spec, cmd, cov, ran, ctx, out)
    if status in ("error", "gap"):
        detail = _explain_failure(detail, spec.tool, timeout, ran)
    status, detail = _with_off_target(
        *_with_unread(status, _with_tool_config(detail, ran), ran, spec.tool), ran)
    if status == "gap":
        LOG.warning("GAP %s %s", spec.tool, detail)
    return StageResult(spec.tool, spec.mode, status, detail, rel_raw, kept,
                       excluded, cov, ran, document_ok)


#: How often, and how far apart in seconds, a target that has just been scanned
#: is asked again before it is called gone: a scan can leave an app busy.
_ASK_AGAIN = (3, 2.0)


def _run_watched_stage(spec: StageSpec, ctx: RunContext, raw_file: str,
                       base: str, run_dir: str,
                       progress: Optional[Callable[[dict], None]] = None) -> StageResult:
    """One stage, and whether its web target was still there at the end of it.

    A scanner whose target goes away partway often ends as if it had finished:
    nuclei, ZAP and Schemathesis each did, with exit code 0 or 1 and a normal
    report (2026-12-26). The findings it did not get to were then read as
    fixed. A target that has answered nothing in this run is not judged here: a
    scan of a host with no web app is an ordinary scan. One that answered an
    earlier stage and is gone when this one starts is."""
    if ctx.scope == "url" and not ctx.target_answered:
        ctx.target_answered = not target_silent(ctx.target)
    if spec.tool in ASKING_SCANNERS:
        _note_open_pages(ctx, raw_file)
    res = _run_one_stage(spec, ctx, raw_file, base, run_dir, progress=progress)
    if spec.tool in ASKING_SCANNERS:
        res = _with_asked(res, ctx, raw_file)
    if spec.tool in REPLAYED_SCANNERS and res.status == "ok":
        res = _with_replays(res, ctx, raw_file)
    if spec.tool in JUDGING_PROBES and res.status == "ok":
        res = _with_unjudged(res, ctx, raw_file)
    if spec.tool in TREE_CONFIG_FILES or (res.ran or {}).get("tree_config"):
        res = _with_second_look(res, spec, ctx, raw_file, base, run_dir, progress)
    if spec.tool == "gitleaks" and "--log-opts" in (res.ran or {}).get("command", ()) \
            and res.status in ("ok", "gap"):
        res = _with_merges(res, spec, ctx, raw_file, run_dir)
    if not ctx.target_answered or res.status == "skipped":
        return res
    tries, pause = _ASK_AGAIN
    why = target_silent(ctx.target)
    for _ in range(tries - 1):
        if not why:
            return res
        time.sleep(pause)
        why = target_silent(ctx.target)
    if not why:
        return res
    LOG.warning("GAP %s the target stopped answering during the stage: %s", spec.tool, why)
    return res._replace(
        status="gap" if res.status == "ok" else res.status,
        detail="%s  ·  the target stopped answering before this stage ended (%s), so a "
               "finding missing here was not fixed" % (res.detail, why),
        ran=dict(res.ran or {}, target_gone=why))


def _with_merges(res: StageResult, spec: StageSpec, ctx: RunContext, raw_file: str,
                 run_dir: str) -> StageResult:
    """The stage's result with the secrets that came in with a merge itself (`merges`)."""
    stem, ext = os.path.splitext(raw_file)
    second, found = None, []
    try:
        with merges_of(ctx.target) as (folder, files):
            if not files:
                return res
            alone = spec._replace(build=lambda at: (
                ["gitleaks", "detect", "--no-git", "--source", folder, "--report-format",
                 "json", "--report-path", "-", "--redact", "--exit-code", "0",
                 "--ignore-gitleaks-allow"], 900), second_look=True, config="")
            here = RunContext(folder, "dir", ctx.run_dir, folder, ctx.service, ctx.profile)
            second = _run_one_stage(alone, here, stem + ".merges" + ext, folder, run_dir)
            for f in second.findings:
                at = place_of(f.path, (f.detail or {}).get("line"), files)
                rule = str((f.detail or {}).get("rule"))
                found.append(f._replace(
                    path=str(at["path"]), detail={**(f.detail or {}), "line": at["line"]},
                    identity="%s:%s:%s:%s" % (at["commit"], at["path"], rule, at["line"])))
        failed = "" if _usable(second) else second.detail
    except (MergeError, OSError) as exc:
        failed = str(exc)
    ran = {**(res.ran or {}), "merges": {
        "evidence": second.raw_file if second else None, "found": len(found), "failed": failed}}
    notes = ["%d of them typed in while merging" % len(found)] if found else []
    if failed:
        LOG.warning("GAP gitleaks did not read what the merges changed: %s", failed)
        notes.append("what the merges themselves changed was not scanned: %s" % failed)
        res = res._replace(status="gap" if res.status == "ok" else res.status)
    return _recounted(res, res.findings + found, notes, ran)


def _with_replays(res: StageResult, ctx: RunContext, raw_file: str) -> StageResult:
    """The stage's result, with each finding that was open and is missing from this scan
    decided by its own request (`replays`). Only a finished scan gets here: a gap closes
    nothing."""
    ran = dict(res.ran or {})
    settled = settle_missing(res.findings, res.tool, ctx, raw_file, ran.get("extra_args"))
    ran["replays"] = settled.record
    for note in settled.notes:
        LOG.info("%s: %s", res.tool, note)
    detail = res.detail.replace(_count_detail(res.findings), _count_detail(settled.findings), 1)
    return res._replace(findings=settled.findings, ran=ran,
                        detail="  ·  ".join([detail, *settled.notes]))


def _note_open_pages(ctx: RunContext, raw_file: str) -> None:
    """The pages of the open findings, written down for ZAP. Without them the scan runs, and
    closes nothing."""
    try:
        write_open(ctx, raw_file)
    except OSError as exc:
        LOG.warning("could not write down the open pages: %s", exc.strerror or exc)


def _with_asked(res: StageResult, ctx: RunContext, raw_file: str) -> StageResult:
    """The stage's result without what ZAP found on other hosts and, when the scan finished,
    with each open finding it does not list decided by what ZAP asked for (`asked`)."""
    here = on_target(res.findings, ctx)
    away = len(res.findings) - len(here)
    if away:
        res = _recounted(res, here, [
            "%d on other hosts left out, and kept in the report" % away], dict(res.ran or {}))
    if res.status != "ok":
        return res
    looked = settle_unlisted(res.findings, ctx, raw_file)
    res = _recounted(res, looked.findings, looked.notes,
                     {**(res.ran or {}), "asked_again": looked.record})
    if not looked.gap:
        return res
    return res._replace(status="gap", detail="%s  ·  %s" % (looked.gap, res.detail))


def _with_unjudged(res: StageResult, ctx: RunContext, raw_file: str) -> StageResult:
    """The stage's result, with each open finding the probe did not look for still in it."""
    kept, why = keep_unjudged(res.findings, res.tool, ctx, raw_file)
    ran = {**(res.ran or {}), "judged": {"not_seen": why}}
    return _recounted(res, res.findings + kept, [
        "%d of them not looked for this time and still open" % len(why)] if why else [], ran)


def _usable(res: StageResult) -> bool:
    """Whether a scan finished, but for files it named as not read in full."""
    ran = res.ran or {}
    return res.status == "ok" or (res.status == "gap" and bool(
        ran.get("rest_read") or ran.get("kinds_unread") or ran.get("gap_accepted")))


def _with_second_look(res: StageResult, spec: StageSpec, ctx: RunContext, raw_file: str,
                      base: str, run_dir: str,
                      progress: Optional[Callable[[dict], None]] = None) -> StageResult:
    """The stage's result once the target's own files can neither hide a finding nor close
    one (`second_look`). A scan that did not finish is left as it is: it closes nothing."""
    files = (res.ran or {}).get("tree_config") or []
    state = state_of(ctx.target, files)
    if files and res.document_ok and res.status in ("ok", "gap"):
        res = _asked_again(res, spec, ctx, raw_file, base, run_dir, files, state, progress)
    if not _usable(res):
        return res
    kept, why = held_open(res.findings, spec.tool, ctx, state)
    if not why:
        return res
    ran = dict(res.ran or {})
    ran["second_look"] = {**(ran.get("second_look") or {}), "not_seen": why}
    return _recounted(res, res.findings + kept,
                      ["%d of them not seen this time and still open" % len(why)], ran)


def _with_settings(res: StageResult, before: List[StageResult], after: Sequence[str],
                   ctx: RunContext) -> StageResult:
    """The stage's result, with each open finding that this run's settings leave out still
    in it (`narrower`). `before` are the stages that ran, `after` the ones to come: a
    scanner that runs twice is judged once, after its last stage."""
    name = "%s %s" % (res.tool, res.mode)
    ran = dict(res.ran or {})
    if ran:
        accepted = acceptance_of(ctx, name, settings_of({"tool": res.tool, "mode": res.mode,
                                                         "ran": ran}))
        if accepted:
            ran[SETTINGS_ACCEPTED] = accepted
            res = res._replace(ran=ran)
    results = [*before, res]
    whole, unread = tools_and_unread((r.tool, r.status, r.ran) for r in results)
    if res.tool not in whole or res.tool in {STAGES[k].tool for k in after if k in STAGES}:
        return res
    out = left_out(res.tool, [f for r in results if r.tool == res.tool for f in r.findings],
                   _ledger_rows(results), unread.get(res.tool, HeldBack()), ctx)
    if not out.kept:
        return res
    ran[OTHER_SETTINGS] = {
        "not_seen": out.not_seen,
        "seen_with": {i: {stage: s._asdict() for stage, s in held.items()}
                      for i, held in out.seen_with.items()}}
    LOG.warning("%s: %d open finding(s) not looked for: %s", res.tool, len(out.kept),
                "; ".join(sorted(set(out.not_seen.values()))[:3]))
    return _recounted(res, res.findings + out.kept, [
        "%d of them this scan did not look for, and still open" % len(out.kept)], ran)


def _recounted(res: StageResult, findings: List[Finding], notes: List[str],
               ran: dict) -> StageResult:
    """The result with these findings, their count on its line, and these notes after it."""
    detail = res.detail.replace(_count_detail(res.findings), _count_detail(findings), 1)
    return res._replace(findings=findings, ran=ran, detail="  ·  ".join([detail, *notes]))


def _asked_again(res: StageResult, spec: StageSpec, ctx: RunContext, raw_file: str,
                 base: str, run_dir: str, files: List[str], state: str,
                 progress: Optional[Callable[[dict], None]]) -> StageResult:
    """The scan and a second one without the target's `files`, as one result."""
    stem, ext = os.path.splitext(raw_file)
    ran = dict(res.ran or {})
    named = _name_some(files)
    second, failed = None, ""
    try:
        with without_target_files(spec, ctx, base) as (again, its_base):
            second = _run_one_stage(again, ctx, stem + SECOND_LOOK + ext, its_base, run_dir,
                                    progress=progress)
    except (CannotLook, OSError) as exc:
        failed = str(exc)
    if second is not None and not _usable(second):
        failed = second.detail
    found = second.findings if second is not None else []
    both = compare_looks(res.findings, found, spec.tool, files, "" if failed else state)
    also = (second.ran if second is not None else None) or {}
    ran["second_look"] = {
        "command": also.get("command"), "elapsed": also.get("elapsed"),
        "exit_code": also.get("exit_code"), "evidence": second.raw_file if second else None,
        "state": state, "hidden": both.hidden, "target_rule": both.target_rule}
    notes = ["%d of them hidden by the target's own %s" % (len(both.hidden), named)
             if both.hidden else "the target's own %s hides nothing" % named]
    if both.hidden:
        LOG.warning("%s: the target's own %s hid %d finding(s)", spec.tool, named,
                    len(both.hidden))
    if second is None or failed:
        LOG.warning("GAP %s was not asked again in full without %s: %s", spec.tool, named, failed)
        ran["second_look"]["failed"] = failed
        for mark in ("rest_read", "kinds_unread", "gap_accepted"):
            ran.pop(mark, None)
        notes = [*(notes if both.hidden else []), "the target's own %s can hide findings, and the "
                 "scan without it did not finish: %s" % (named, failed)]
        return _recounted(res._replace(status="gap"), both.findings, notes, ran)
    lead = _joined(res, second, ran, notes)
    return _recounted(lead, both.findings, notes, ran)


def _joined(res: StageResult, second: StageResult, ran: dict, notes: List[str]) -> StageResult:
    """The scan whose line stands for both. The second read at least as much, so it is that
    one, unless the first did not finish. A first scan that read nothing because the
    target's file left everything out has been made good by the second. Files only the second
    scan met and could not read in full go into `ran`, and into `notes`."""
    nothing = (res.status == "gap" and res.coverage is not None
               and res.coverage.examined == 0 and not res.findings)
    also = second.ran or {}
    gaps = [r.ran or {} for r in (res, second) if r.status == "gap" and not (
        nothing and r is res)]
    for mark in ("rest_read", "kinds_unread", "gap_accepted"):
        ran.pop(mark, None)
    for mark in ("rest_read", "gap_accepted"):
        if gaps and all(g.get(mark) for g in gaps):
            ran[mark] = True
    ran["unparsed"] = sorted({*(ran.get("unparsed") or []), *(also.get("unparsed") or [])})
    if gaps and "rest_read" not in ran and all(
            g.get("rest_read") or g.get("kinds_unread") for g in gaps):
        ran["kinds_unread"] = kinds_held(ran["unparsed"])
    if not ran["unparsed"]:
        del ran["unparsed"]
    for mark in ("accepted", "acceptance_ended"):
        if also.get(mark):
            ran[mark] = {**(ran.get(mark) or {}), **also[mark]}
    if res.status == "gap" and not nothing:
        more = sorted(set(also.get("unparsed") or []) - set((res.ran or {}).get("unparsed") or []))
        if more:
            notes.append("%d more file(s) not read in full without it: %s"
                         % (len(more), _name_some(more)))
        return res
    return second._replace(raw_file=res.raw_file)


def _announce_budget(spec: StageSpec, ran: dict,
                     progress: Optional[Callable[[dict], None]]) -> None:
    """Announce the budget before the wait, not after it. A scanner publishes no
    progress of its own, so the honest thing to show an operator watching a
    forty-minute probe is the time it has taken against the bound it is
    actually running under — never a percentage, which would be a denominator
    nobody measured."""
    if progress:
        progress({"phase": "budget", "tool": spec.tool, "mode": spec.mode,
                  "timeout": ran["timeout"], "timeout_from": ran["timeout_from"],
                  "again": spec.second_look})


def _is_a_document(tool: str, out: str) -> bool:
    """Whether the scanner produced a RECOGNISED document (output that parses to
    its report shape), not empty output or garbage. The asset-examined join
    uses this so a zizmor that printed NOTHING (exit 0, empty stdout) cannot
    mark every workflow and identity `examined` through the per-kind fallback
    (a clean result is a document, silence is not; §21-O)."""
    return bool(out and out.strip()) and report_unreadable(tool, out) is None


def _run_internal_stage(spec: StageSpec, ctx: RunContext, raw_file: str,
                        base: str, rel_raw: str) -> StageResult:
    """An internal stage: Squawk's own probe, run in-process. Its output is
    written to `raw_file` and read like a scanner's, and it is held to the same
    drift and coverage rules, so a probe that could not look is never clean."""
    ctx.raw_path = raw_file
    forced_status, forced_detail = "", ""
    # An internal stage runs in-process, so it has no subprocess bound and
    # no budget — but it still takes real time (recon against a host with
    # many ports is not instant), and an operator watching it deserves the
    # same "this is moving" as any other stage.
    started = time.monotonic()
    try:
        result = spec.internal(ctx) if spec.internal is not None else ""
        # An internal stage may return either the raw JSON, or a
        # (json, status, detail) triple to declare its own outcome — so it
        # can say "I could not look" instead of reporting an empty result.
        if isinstance(result, tuple):
            out, forced_status, forced_detail = result
        else:
            out = result
        err_detail = ""
    except Exception as exc:  # an internal probe must not crash the run
        out, err_detail = "", str(exc)[:120]
    with open(raw_file, "w", encoding="utf-8") as fh:
        fh.write(out)
    findings = NORMALIZERS[spec.tool](out, base)
    kept = [f for f in findings if not is_contaminated(f.path)]
    status = "error" if err_detail else (forced_status or "ok")
    detail = err_detail or forced_detail or _count_detail(kept)
    drift = report_unreadable(spec.tool, out) if not findings else None
    if drift and status == "ok":
        status = "error"
        detail = "unreadable report — %s" % drift
        LOG.warning("DRIFT %s produced a report we could not read: %s",
                    spec.tool, drift)
    status, detail, cov = _apply_coverage(spec.tool, out, kept, status, detail)
    if status == "gap":
        LOG.warning("GAP %s %s", spec.tool, detail)
    return StageResult(spec.tool, spec.mode, status, detail, rel_raw, kept,
                       len(findings) - len(kept), cov,
                       {"internal": True,
                        "limits": limits_now(spec.tool, spec.mode, ctx.service, ctx.target,
                                             ctx.profile),
                        "elapsed": round(time.monotonic() - started, 1),
                        **_proxies_unused(ctx)})


def _proxies_unused(ctx: RunContext) -> Dict[str, List[str]]:
    """The proxy variables a live probe of Squawk's own did not use, for the
    record. A cloud or a file stage sends nothing to a target."""
    aside = proxies_set() if ctx.scope in ("url", "host") else []
    if aside:
        LOG.warning("this probe goes to the target itself, not through the proxy in %s",
                    ", ".join(aside))
    return {"env_set_aside": aside} if aside else {}


def _cannot_start(spec: StageSpec, ctx: RunContext) -> Optional[StageResult]:
    """The gap for a stage that cannot start: its scanner is not installed, or
    the stage it reads from left nothing. None when it can start.

    A stage that could not run is a GAP, never a skip. "skipped" read as
    neutral to everything downstream: a run whose every scanner was missing
    showed a blue "clean" pill on the Overview, "a clean result only because
    it looked" on Findings, and "No squawk" on the CLI — while the Scan tile
    promised the missing scanner would be recorded as a coverage gap. The
    ledger is where that promise is kept, so it is kept here."""
    sc = SCANNERS[spec.tool]
    if not tool_path(sc.binary):
        LOG.warning("GAP %s: %s is not installed, the stage could not run",
                    spec.tool, sc.binary)
        return StageResult(spec.tool, spec.mode, "gap",
                           "%s is not installed — this stage could not run"
                           % sc.binary, None, [], 0)
    if spec.requires and spec.requires not in ctx.artifacts:
        LOG.warning("GAP %s: no %s to read", spec.tool, spec.requires)
        return StageResult(spec.tool, spec.mode, "gap",
                           "no %s to read — the stage that produces it did not"
                           % spec.requires, None, [], 0)
    return None


def _nothing_to_run(spec: StageSpec, ctx: RunContext) -> StageResult:
    """The gap for a builder that found nothing to put on the command line. It
    names what was missing: the unit the builder counted when it counted zero
    of them, else what the stage reads."""
    LOG.warning("GAP %s: nothing to run against", spec.tool)
    handed = ctx.handed
    what = (handed.unit if handed is not None and handed.examined == 0
            else spec.requires or "input")
    return StageResult(spec.tool, spec.mode, "gap",
                       "no %s to read — nothing to run against" % what,
                       None, [], 0, handed)


def _stage_budget(spec: StageSpec, ctx: RunContext, cmd: List[str],
                  timeout: int) -> Tuple[List[str], int, dict]:
    """The command and the budget this stage runs under, and the record of both
    (`ran`) that goes into the ledger.

    The profile's stage_timeout replaces the builder's; its extra_args are
    appended, never substituted, so a profile can add a rule pack but not take
    a flag away. The command itself is recorded: "what ran" is the argv, not a
    summary."""
    builtin_timeout, timeout_from = timeout, "built-in"
    extra: List[str] = []
    if ctx.profile is not None:
        st = ctx.profile.setting(ctx.service, ctx.target, spec.tool,
                                 "stage_timeout", timeout)
        timeout, timeout_from = _as_int(st.value, timeout), st.section
        extra = ctx.profile.extra_args(spec.tool)
        if extra:
            cmd = [*cmd, *extra]
    ran = {"command": list(cmd), "timeout": timeout, "timeout_from": timeout_from,
           "timeout_builtin": builtin_timeout, "extra_args": extra,
           "limits": limits_now(spec.tool, spec.mode, ctx.service, ctx.target, ctx.profile),
           "version": _version_of(spec.tool)}
    return cmd, timeout, ran


@functools.lru_cache(maxsize=256)
def _asked_version(tool: str, _program: str, _changed: int, _size: int) -> str:
    return tool_version(SCANNERS[tool]) or ""


def _version_of(tool: str) -> str:
    """The version the scanner gives, for the record. It is asked again when its program
    file has changed: checkov takes 2.4 seconds to answer. ZAP comes as an image, and the
    command names it by its digest."""
    path = os.path.realpath(tool_path(SCANNERS[tool].binary) or "")
    try:
        info = os.stat(path)
    except OSError:
        return ""
    return "" if tool == "zap" else _asked_version(tool, path, info.st_mtime_ns, info.st_size)


def _preflight_refusal(spec: StageSpec, ran: dict, ctx: RunContext) -> str:
    """Why the tool's own preflight, or the stage's look at the target, will not
    let it run, recorded in `ran`; "" when both will, or it has neither."""
    preflight = TOOL_PREFLIGHT.get(spec.tool)
    refused = (preflight() if preflight else "") or (spec.check(ctx) if spec.check else "")
    if refused:
        LOG.warning("%s %s", spec.tool, refused)
        ran["refusal"] = refused
    return refused


def _stage_inputs(spec: StageSpec, ctx: RunContext, raw_file: str,
                  run_dir: str, ran: dict) -> str:
    """Write the stage's pinned configuration and copy the files it reads into
    the raw directory, each recorded in `ran` so it is sealed with the run.
    Returns why it could not, or "" when it could."""
    if spec.config:
        conf = config_path(raw_file, spec.config_suffix)
        try:
            with open(conf, "w", encoding="utf-8") as fh:
                fh.write(spec.config)
        except OSError as exc:
            return ("could not write its pinned configuration: %s"
                    % (exc.strerror or exc))
        ran["config"] = os.path.relpath(conf, run_dir)

    if spec.bundle is not None:
        bundled: List[dict] = []
        try:
            for src, rel in spec.bundle(ctx):
                dest = os.path.join(os.path.dirname(raw_file), rel)
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                shutil.copyfile(src, dest)
                with open(dest, "rb") as fh:
                    digest = hashlib.sha256(fh.read()).hexdigest()
                bundled.append({"file": os.path.relpath(dest, run_dir),
                                "from": src, "sha256": digest})
        except (OSError, ValueError) as exc:
            return ("could not copy the files it reads: %s"
                    % (getattr(exc, "strerror", None) or exc))
        if bundled:
            ran["bundled"] = bundled
    return ""


def _note_unread(spec: StageSpec, cmd: List[str], ran: dict, ctx: RunContext) -> None:
    """Record, and log, what this scanner would have read in the tree and will
    not: paths this user may not open, and files past what one command names."""
    if ctx.scope in ("repo", "dir"):
        if ctx.unread is None:
            ctx.unread = unread_paths(ctx.target)
        paths = unread_by(spec.tool, spec.mode, cmd, ctx.unread)
        if paths:
            ran["unread"] = paths
            LOG.warning("%s cannot read %d path(s) in the target: %s", spec.tool,
                        len(paths), ", ".join(paths[:_PATHS_NAMED]))
        folders = folders_checkov_leaves(ctx.target) if spec.tool == "checkov" else []
        if folders:
            ran["folders_left_out"] = folders
    if ctx.handed is not None and ctx.handed.skipped:
        ran["left_out"] = {"files": ctx.handed.skipped, "unit": ctx.handed.unit}


def _is_empty(path: str) -> bool:
    """Whether this is a file with nothing in it, so with nothing to miss."""
    try:
        return os.path.isfile(path) and os.path.getsize(path) == 0
    except OSError:
        return False


def _manifests_missed(spec: StageSpec, ran: dict, ctx: RunContext, out: str) -> List[str]:
    """The configuration files this scanner did not read, which only its report tells."""
    if not _is_a_document(spec.tool, out):
        return []
    missed = not_read(spec.tool, spec.mode, out, ctx.target, ran.get("extra_args") or [],
                      ran.get("charts_rendered") or [])
    if missed.files:
        ran["manifests_unread"] = [f for f in missed.files if f not in missed.shared]
    if missed.option:
        ran["not_known_with"] = {"option": missed.option, "files": sum(
            os.path.basename(f) != "Chart.yaml" for f in missed.files)}      # its log says that
    if missed.perhaps:
        ran[PERHAPS_UNREAD] = list(missed.perhaps)
    if missed.missing:
        ran["not_installed"] = list(missed.missing)
    return missed.files


def _note_unparsed(spec: StageSpec, cmd: List[str], cov: Optional[Coverage], ran: dict,
                   ctx: RunContext, out: str = "") -> None:
    """Record, and log, the files this scanner opened and did not read in full. One
    line of broken syntax used to take every old finding in the file off the
    run, which then listed them as fixed. A scanner that counts such a file and
    does not name it (zizmor) names the ones it did read, so what is left of
    the files it was handed is them."""
    base = ctx.base
    names = cov.unparsed if cov is not None else ()
    if spec.tool == "zizmor" and cov is not None and cov.errors:
        names = tuple(a for a in cmd[1:] if os.path.isabs(a) and a not in cov.paths)
    names = (*names, *_manifests_missed(spec, ran, ctx, out))
    if spec.tool != "gitleaks" or "--no-git" in cmd:        # it reads a history as text
        names = (*names, *text_left_out(spec.tool, ctx.target))
    rel = [_rel(n, base) if os.path.isabs(base) else n for n in names]
    lost = sorted({r for r in rel if not is_contaminated(r)
                   and not _is_empty(os.path.join(base, r))})
    if lost:
        ran["unparsed"] = lost
        LOG.warning("%s did not read %d file(s) in full: %s", spec.tool, len(lost),
                    _name_some(lost))
        _note_accepted(spec, ran, ctx)


def _note_accepted(spec: StageSpec, ran: dict, ctx: RunContext) -> None:
    """Record which of the files not read in full a person has accepted as that,
    and which acceptances have ended, so the sealed run shows what it relied on."""
    problems: List[str] = []
    held = current_acceptances(ctx.evidence_root, writable(ctx.target), problems)
    for name in map(writable, ran["unparsed"]):
        ev = held.get((spec.tool, name))
        if ev is None:
            continue
        ended = acceptance_ended(ev, os.path.join(ctx.base, name), _today())
        if ended:
            ran.setdefault("acceptance_ended", {})[name] = ended
        else:
            ran.setdefault("accepted", {})[name] = {
                k: ev[k] for k in ("by", "expires", "reason", "sha256", "at", "who")}
    if problems:
        ran["acceptances_refused"] = problems[0]


def _inner_history(target: str) -> List[str]:
    """What gitleaks did not scan of the repositories inside the target, in words."""
    inner = repositories_inside(target)
    if not inner:
        return []
    return ["%d git repositor%s inside the target, whose history was not scanned: %s. Scan "
            "each by itself" % (len(inner), "y" if len(inner) == 1 else "ies",
                                _name_some(inner))]


def _note_what_changes_the_scan(spec: StageSpec, cmd: List[str], ran: dict,
                                target: str) -> None:
    """Record, and log, what outside the command changes what the scanner runs:
    its own configuration file, one the scanned tree carries, and environment
    variables Squawk sets aside."""
    narrowing = TOOL_CONFIG_NOTES.get(spec.tool)
    narrows = narrowing() if narrowing else []
    if narrows:
        ran["tool_config"] = narrows
        LOG.warning("%s reads its own configuration, which changes what it runs: %s",
                    spec.tool, "; ".join(narrows))
    used = files_used(spec.tool, ran.get("extra_args") or [], target)
    if used:
        ran[SETTINGS_FILES] = used
    in_tree = [] if spec.second_look else tree_config_found(spec.tool, target, spec.mode)
    if in_tree and spec.tool == "checkov":
        ran["target_files_unused"] = in_tree
    elif in_tree:
        ran["tree_config"] = in_tree
        LOG.warning("%s obeys files in the target, so it is asked again without them: %s",
                    spec.tool, ", ".join(in_tree))
    if spec.tool == "gitleaks" and "--no-git" not in cmd:
        missed = history_unread(target) + _inner_history(target)
        if missed:
            ran["history_unread"] = missed
    aside = env_set_aside(cmd)
    if aside:
        ran["env_set_aside"] = aside
        LOG.warning("%s runs without %s from the environment, which can change what "
                    "it reports unsaid; the profile's extra_args can set it",
                    spec.tool, ", ".join(aside))


def _keep_stderr(err: str, cmd: List[str], raw_file: str, run_dir: str,
                 ran: dict) -> None:
    """Keep the scanner's stderr beside its report and record it, with any
    refusal read from it, in `ran`.

    Everything the scanner said on stderr, kept as evidence rather than the
    first line of it. A ZAP probe that failed in 25 seconds left a run
    holding one line — enough to know it failed,
    nowhere near enough to say why, and the machine that could answer was
    not the machine that could reproduce it. The file is hashed into the
    digest and sealed with the run like any other evidence."""
    if not err.strip():
        return
    # Read from the text, not from the file, so a refusal is still known
    # when the file could not be written.
    ran["refusal"] = _refusal(err, cmd)
    err_file = os.path.splitext(raw_file)[0] + ".err"
    try:
        with open(err_file, "w", encoding="utf-8") as fh:
            fh.write(err)
        ran["stderr"] = os.path.relpath(err_file, run_dir)
        ran["stderr_lines"] = len(err.strip().splitlines())
    except OSError:
        pass


def _read_report(spec: StageSpec, out: str, raw_file: str,
                 scrub: Optional[Callable[[str], str]],
                 ran: Optional[dict] = None) -> Tuple[str, str]:
    """The report and the scanner's stdout, as `(report, stdout)`. A scanner
    that prints its report has it written to `raw_file` and `stdout` is "". One
    that writes its own report has the report read back from `raw_file` and its
    stdout kept beside it, and the reason it gives there for failing, if any,
    recorded in `ran` as `cause`."""
    stdout = ""
    if spec.writes_report:
        # The scanner wrote its own report to raw_file; read it back. Its
        # stdout is kept beside the report rather than dropped: ZAP prints the
        # one crawl denominator it publishes — `Total of N URLs` — there and
        # nowhere else, and for weeks it was discarded on this line while the
        # coverage extractor guessed from where the alerts were seen.
        stdout = out
        cause = _plan_failure(spec.tool, stdout)
        if cause and ran is not None:
            ran["cause"] = cause
        if stdout.strip():
            log_file = os.path.splitext(raw_file)[0] + ".log"
            with open(log_file, "w", encoding="utf-8") as fh:
                fh.write(stdout)
        try:
            with open(raw_file, encoding="utf-8", errors="replace") as fh:
                out = fh.read()
        except OSError:
            out = ""
        # A report the scanner wrote itself is scrubbed the same way, and the
        # file rewritten before anything is sealed: nuclei's exposure templates
        # extract what they find, and what they find can be a secret.
        if scrub is not None and out:
            out = scrub(out)
            try:
                with open(raw_file, "w", encoding="utf-8") as fh:
                    fh.write(out)
            except OSError:
                pass
    else:
        with open(raw_file, "w", encoding="utf-8") as fh:
            fh.write(out)
    return out, stdout


# The exit codes that mean "found something", for the scanners that still say
# so with their exit code: bandit and checkov exit 1 on a finding (measured on
# Kali, 2026-12-18), osv-scanner 1 on a vulnerability, schemathesis 1 on a
# failed check, and zap-baseline.py 1 on a FAIL and 2 on a WARN. Every other
# scanner here either never signals a finding that way or is run with the
# signal off (gitleaks `--exit-code 0`, hadolint `--no-fail`, zizmor
# `--no-exit-codes`), so a non-zero exit from it means the tool failed.
FINDING_EXIT_CODES: Dict[str, FrozenSet[int]] = {
    "bandit": frozenset({1}),
    "checkov": frozenset({1}),
    "osv-scanner": frozenset({1}),
    "schemathesis": frozenset({1}),
    "zap": frozenset({1, 2}),
}


def _silent_run(tool: str, err: str) -> str:
    """Why an exit-0 run that wrote no report cannot be read as clean, or ""
    when it can. A tool with a report shape writes a document when clean; a
    JSON Lines tool writes nothing when clean but logs on stderr, so silence on
    both is a run that cannot be shown to have read anything."""
    if tool not in REPORT_SHAPES:
        return ""                        # an internal stage; the shape is ours
    if tool in JSON_LINES:
        if err.strip():
            return ""
        return ("exited 0 and printed nothing, no report and no log line; "
                "a %s run that read anything logs it" % tool)
    return "exited 0 and wrote no report; a clean %s run writes one" % tool


def _stage_verdict(tool: str, code: int, out: str, err: str, findings: list,
                   kept: list, excluded: int) -> Tuple[str, str]:
    """The stage's status and detail from what the scanner did, before
    coverage is applied.

    A non-zero exit is an error, or with findings a gap, unless the code is one
    the tool uses to say it found something (`FINDING_EXIT_CODES`). The findings
    of a gap are kept, but the scan did not finish: a nuclei stopped at its
    budget after one finding read "ok, 1 finding(s)", and the next compare
    listed the ones it never reached as fixed (found 2026-12-24).

    Whether or not it says why. This used to need a message on stderr too,
    and grype run with -q on a database past its own age limit exits 1 with
    nothing on stdout or stderr: the stage read "ok, 0 finding(s) across 34
    packages", the count borrowed from syft, on 2026-10-22.

    An exit of 0 with no report is not clean either (`_silent_run`). Every
    scanner with a report shape writes a document when clean, except the two
    that write JSON Lines (trufflehog, nuclei), which write nothing and log on
    stderr. A gitleaks and a trufflehog that exited 0 and wrote nothing read
    "ok, 0 finding(s)" and "No squawk" (found 2026-12-18).

    And whether or not it wrote a document. An error was once only a
    non-zero exit with empty stdout, so semgrep exiting 7 on a config it
    could not load, with a well-formed report of no results, read "ok, 0
    finding(s)" here (found 2026-12-18). Coverage happened to catch that one,
    because semgrep scanned nothing; the verdict does not rely on it."""
    drift = report_unreadable(tool, out) if not findings else None
    lines = err.strip().splitlines()
    fatal = next((ln for ln in lines if "\tFATAL\t" in ln), "")      # trivy warns first
    first = (fatal.partition("\tFATAL\t")[2].replace("\t", ": ")
             or (lines or [""])[0])[:120]
    if code != 0 and not findings and not out.strip():
        return "error", first or "exited %d and wrote nothing" % code
    silent = _silent_run(tool, err) if code == 0 and not out.strip() else ""
    if silent:
        return "error", silent
    if drift:
        # The scanner ran and produced output we could not understand. Reporting
        # that as "0 findings" is the exact substitution this tool refuses to
        # make everywhere else.
        LOG.warning("DRIFT %s produced a report we could not read: %s",
                    tool, drift)
        return "error", "unreadable report — %s" % drift
    detail = _count_detail(kept)
    if excluded:
        dirs = sorted({contaminated_dirs(f.path)[0] for f in findings if is_contaminated(f.path)})
        detail += " (%d excluded in %s)" % (excluded, _name_some(dirs))
    if code != 0 and code not in FINDING_EXIT_CODES.get(tool, ()):
        if not findings:
            return "error", "exited %d with no findings%s" % (code, ": " + first if first else "")
        if code == TIMED_OUT:
            return "gap", "%s  ·  %s before it was stopped" % (first, detail)
        return "gap", "%s, but it exited %d, so it may not have finished%s" % (
            detail, code, ": " + first if first else "")
    return "ok", detail


def _explain_failure(detail: str, tool: str, timeout: int, ran: dict) -> str:
    """The detail of a stage that ended in error or a gap, with what the reader
    needs to act on it: the setting behind a timeout and how long the stop
    took, the tool's own refusal, where the rest of stderr is, and the heap
    ZAP ran with.

    A stage that died with a heap set by the operator must say so: ZAP's own
    message is about a summary file and says nothing about memory, and the
    operator chose that number. Measured 2026-09-08 — a heap too small fails
    in well under a minute, which is how it reads on the run."""
    # A stage killed at its budget should name the budget. A Security Hub
    # read that hit the built-in ten minutes said only "timed out after
    # 600s" — true, and it left the reader to work out that the number is
    # a setting.
    if detail.startswith("timed out after"):
        # Scoped to the SCANNER, not the service. `[services.preflight]`
        # applies to every stage in it, so a run where two stages time out
        # printed two different values for one key — gitleaks asking for
        # 5400 and semgrep for 7200, in the same block, both writing
        # `[services.preflight] stage_timeout`. Following either gave
        # bandit ninety minutes to do
        # seven seconds of work, and following both is impossible.
        # `[scanners.<tool>]` is the most specific table a profile has and
        # wins over the service, so it raises the one stage that asked.
        detail = ("%s  ·  that is stage_timeout; raise it in a profile "
                  "([scanners.%s] stage_timeout = %d) if the target needs "
                  "longer" % (detail, tool, timeout * 6))
        # And how long it ACTUALLY took. A semgrep given twenty minutes
        # reported "timed out after 1200s" beside an elapsed of 27m 04s --
        # seven minutes past the budget the same line had just named.
        # Reproduced at three seconds: a scanner that
        # ignores SIGTERM costs the grace period, and one that does not die
        # costs more. The budget bounds the SCAN; stopping is extra, and a
        # line that prints the budget as though it were the elapsed is a
        # claim about a control that did not hold.
        took = ran.get("elapsed")
        elapsed = took if isinstance(took, (int, float)) else 0.0
        over = elapsed - timeout
        if over >= STOP_SLACK_SECONDS:
            detail = ("%s  ·  and it took a further %s to stop, so the "
                      "stage ran %s in all"
                      % (detail, human_seconds(round(over)),
                         human_seconds(round(elapsed))))
    # A tool that REFUSED the command names what it refused, and it does
    # it on the last line. The detail is the first line of stderr, so a
    # checkov that would not take a flag reported its usage banner --
    # "usage: checkov [-h] [-v] [--support] ..." -- and the sentence that
    # says which flag was in the 38th line of a file the reader had to go
    # open. argparse is what most of these are
    # built on, and `prog: error: ...` is its convention.
    refusal = str(ran.get("refusal") or "")
    if refusal:
        detail = refusal
    # ZAP's stderr says only that its summary file is missing, whatever went
    # wrong; its reason, read from stdout by `_read_report`, goes first.
    cause = str(ran.get("cause") or "")
    if cause:
        detail = "%s  ·  %s" % (cause, detail)
    # The detail is otherwise the FIRST line of stderr, which is a poor
    # summary when a scanner is verbose: with ZAP's `-d` on, the first line
    # is a debug message and the run read "zap did not report (Trigger
    # hook: cli_opts, args: 1)". Point at the rest,
    # which is kept, rather than let one line stand for all of it.
    lines = ran.get("stderr_lines")
    more = (lines - 1) if isinstance(lines, int) else 0
    if more > 0 and ran.get("stderr"):
        detail = "%s  ·  %d more line(s) in %s" % (detail, more, ran["stderr"])
    heap = _heap_set(ran["command"])
    if heap:
        detail = ("%s  ·  ZAP ran with %s, from zap_memory_mb"
                  % (detail, heap))
    return detail


#: How many of the target's own files the stage line names; the record has all.
_PATHS_NAMED = 3


def _name_some(paths: List[str]) -> str:
    """The first few of these paths, and how many more there are."""
    left = len(paths) - _PATHS_NAMED
    return ", ".join(paths[:_PATHS_NAMED]) + (", and %d more" % left if left > 0 else "")


def _with_tool_config(detail: str, ran: dict) -> str:
    """The stage line, with what the scanner's own configuration changed, and
    a file in the scanned tree that was not used. A count of templates is only half a
    denominator when nuclei's ignore file left some out; the line the operator
    reads says so, not only the record."""
    notes = ran.get("tool_config") or []
    if notes:
        detail += "  ·  its own config: %s" % "; ".join(notes)
    unused = ran.get("target_files_unused") or []
    if unused:
        detail += "  ·  the target's own %s was not used" % _name_some(unused)
    return detail


def _acceptance_notes(unparsed: List[str], alarming: List[str], ran: dict) -> List[str]:
    """What the stage line says of files somebody accepted as not read in full:
    who and until when, or why an acceptance did not count in this run."""
    notes = []
    accepted = ran.get("accepted") or {}
    settled = [f for f in unparsed if f not in alarming]
    if settled:
        rows = [(f, accepted[writable(f)]) for f in settled]
        notes.append("%d file(s) were not read in full, which is accepted: %s" % (
            len(rows), _name_some(["%s (by %s until %s)" % (f, held["by"], held["expires"])
                                   for f, held in rows])))
    notes += ["the acceptance of %s no longer holds: %s" % row
              for row in sorted((ran.get("acceptance_ended") or {}).items())]
    if ran.get("acceptances_refused"):
        notes.append("no acceptance applies, because the record of them does not verify: %s"
                     % ran["acceptances_refused"])
    return notes


def _with_unread(status: str, detail: str, ran: dict, tool: str) -> Tuple[str, str]:
    """The stage's verdict and line, with what in the target it did not read. A
    count over part of a tree is a floor, so a finished scan becomes a gap: a
    finding in a file that has since become unreadable was not fixed. A file a
    person accepted is a gap too, and `gap_accepted` says it is the whole of it."""
    notes = []
    unread = ran.get("unread") or []
    if unread:
        notes.append("%d path(s) in the target could not be read, so were not scanned: %s"
                     % (len(unread), _name_some(unread)))
    left_out = ran.get("left_out")
    if left_out:
        notes.append("%d %s past the first %d were not scanned"
                     % (left_out["files"], left_out["unit"], HANDED_LIMIT))
    notes += ran.get("history_unread") or []
    unparsed = [f for f in ran.get("unparsed") or [] if f not in unread]
    alarming = [f for f in unparsed if writable(f) not in (ran.get("accepted") or {})]
    if unparsed and not notes and status == "ok":
        # trivy judges each manifest by itself, and a Terraform folder as one.
        # Both marks are read by evidence.tools_and_unread.
        kinds = kinds_held(unparsed) if tool in KIND_BY_KIND else None
        if tool in FILE_BY_FILE or (tool == "trivy" and set(unparsed)
                                    <= set(ran.get("manifests_unread") or [])):
            ran["rest_read"] = True
        elif kinds:
            ran["kinds_unread"] = kinds
        if not alarming:
            ran["gap_accepted"] = True        # analysis.gap_accepted
    if alarming:
        notes.append("%d file(s) were not read in full, so findings in them may be missing "
                     "from this count: %s" % (len(alarming), _name_some(alarming)))
        hidden = ran.get("not_known_with")
        if hidden:
            notes.append("%d of them may have been read, which cannot be told with %s"
                         % (hidden["files"], hidden["option"]))
    notes += _acceptance_notes(unparsed, alarming, ran)
    folders = ran.get("folders_left_out")
    if folders:
        detail += "  ·  checkov never enters %d folder(s) here (%s)" % (
            len(folders), _name_some(folders))
    detail = "  ·  ".join([detail, *(ran.get("not_installed") or [])])
    if not notes:
        return status, detail
    return ("gap" if status == "ok" else status), "  ·  ".join([detail, *notes])


def _with_off_target(status: str, detail: str, ran: dict) -> Tuple[str, str]:
    """The stage's verdict and line, with what the gate refused. The scan did
    not look at those hosts, so what they hold is not in its count. A scan that
    finished without telling the gate it was attacking is a gap: nothing held it
    to the target."""
    if ran.get("not_held") and status == "ok":
        return "gap", ("%s  ·  the scan never told Squawk its attack was starting, so it "
                       "was not held to the target" % detail)
    files, away = ran.get("files_refused") or [], ran.get("only_redirects") or []
    if files:
        detail += ("  ·  the API's schema names %d file(s) on this machine, which were not "
                   "read: %s" % (len(files), _name_some(files)))
    if away:
        detail += "  ·  %d operation(s) answered only a redirect" % len(away)
    refused = ran.get("off_target") or {}
    if not refused:
        return status, detail
    most = sorted(refused.items(), key=lambda kv: (-kv[1], kv[0]))
    shown = ", ".join("%s (%d)" % row for row in most[:5])
    more = ", and %d more host(s), all in the manifest" % (len(most) - 5) if len(most) > 5 else ""
    return status, ("%s  ·  %d connection(s) to a host outside the target refused, not "
                    "scanned: %s%s" % (detail, sum(refused.values()), shown, more))


def execute_service(service: Service, target: str, evidence_root: str,
                    base: str, progress: Optional[Callable[[dict], None]] = None,
                    profile: Optional[Profile] = None,
                    session: str = "") -> Dict[str, object]:
    """Run a service and write its evidence. If the run is interrupted — a
    Ctrl-C, a server stop, a crash in a stage — the run directory it had
    already created is written up as aborted, under its target, rather than
    left as a nameless directory that no page can see."""
    seen: Dict[str, str] = {}
    if service.scope in ("repo", "dir"):
        # Some scanners run from the run's own directory. Given `.`, semgrep
        # scanned that directory there and reported a clean tree.
        target, base = os.path.abspath(target), os.path.abspath(base)
    # _execute_service_inner binds the run id once it has one; this puts back
    # what the thread had before, however the run ends.
    outside = RUN_ID.set("")

    def _capture(ev: dict) -> None:
        if ev.get("phase") == "run":
            seen["run_dir"] = str(ev.get("run_dir", ""))
        if progress:
            progress(ev)

    try:
        return _execute_service_inner(service, target, evidence_root, base,
                                      progress=_capture, profile=profile,
                                      session=session)
    except BaseException as exc:
        if seen.get("run_dir"):
            record_aborted_run(seen["run_dir"],
                               "interrupted: %s" % (str(exc) or type(exc).__name__))
        raise
    finally:
        RUN_ID.reset(outside)


def which_squawk() -> Dict[str, str]:
    """The code that made a run: the version and the build it came from. Two
    builds can carry one version number, so a run records both."""
    return {"version": __version__, "build": build_id()}


def _write_started(run_dir: str, rid: str, service: Service, target: str,
                   session: str) -> None:
    """What this run is for, recorded before any stage runs, so an interrupted
    run can still be attributed to its target and recorded as aborted."""
    with open(os.path.join(run_dir, "started.json"), "w", encoding="utf-8") as fh:
        json.dump({"run_id": rid, "service": service.key,
                   "service_label": service.label, "scope": service.scope,
                   "target": target, "not_covered": service.not_covered,
                   # so a run stopped mid-way still belongs to its engagement
                   # (the report used to leave a stopped run out)
                   "session": session,
                   "made_by": which_squawk(),
                   "started_at": time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())}, fh)


def _ledger_rows(results: List[StageResult]) -> List[dict]:
    """One manifest row per stage: what ran, how it ended, what it examined."""
    return [
        {"tool": r.tool, "mode": r.mode, "status": r.status,
         "detail": r.detail, "evidence": r.raw_file,
         "coverage": ({"examined": r.coverage.examined,
                       "unit": r.coverage.unit,
                       "skipped": r.coverage.skipped,
                       "errors": r.coverage.errors,
                       "note": r.coverage.note}
                      if r.coverage else None),
         "ran": r.ran}
        for r in results
    ]


def _owner_only(*dirs: str) -> None:
    """Owner-only, explicitly, rather than whatever the ambient umask allows.
    The evidence root is already 0700, and under `umask 000` the run
    directories inside it were created 0777 — world-writable directories
    holding findings.json, protected only by the parent's mode. That is one
    permission change away from evidence anyone can edit, and evidence that
    can be edited is not evidence. Measured in a container, not assumed. A
    failure is reported by the host self-audit instead."""
    for d in dirs:
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass


def _execute_service_inner(service: Service, target: str, evidence_root: str,
                           base: str,
                           progress: Optional[Callable[[dict], None]] = None,
                           profile: Optional[Profile] = None,
                           session: str = "") -> Dict[str, object]:
    # The profile is read before the run directory exists, so a profile that
    # is refused leaves no run behind — not even an aborted one.
    if profile is None:
        profile = profile_for(evidence_root)
    os.makedirs(evidence_root, exist_ok=True)
    rid, run_dir = claim_run_dir(evidence_root, service.scope)
    RUN_ID.set(rid)
    TRACKED_DIRS.set(frozenset(
        d for name in (tracked_files(target) if service.scope in ("repo", "dir") else ())
        for d in contaminated_dirs(os.path.dirname(name))))
    VALUE_KEY.set(value_key(evidence_root))
    raw_dir = os.path.join(run_dir, "raw")
    os.makedirs(raw_dir, exist_ok=True)
    _write_started(run_dir, rid, service, target, session)
    if progress:
        progress({"phase": "run", "run_dir": run_dir, "run_id": rid})
    _owner_only(run_dir, raw_dir)

    LOG.info("run start: id=%s service=%s scope=%s target=%s",
             rid, service.key, service.scope, target)
    ctx = RunContext(target, service.scope, run_dir, base,
                     service=service.key, profile=profile)
    results: List[StageResult] = []
    ledger_rows: List[str] = ["tool\tmode\tstatus\tdetail\tevidence"]
    total = len(service.stages)

    for idx, stage_key in enumerate(service.stages, 1):
        if STOP_REQUESTED.is_set():
            raise RunInterrupted()
        spec = STAGES[stage_key]
        raw_file = os.path.join(raw_dir, "%s.json" % stage_key)
        if progress:
            progress({"phase": "start", "i": idx, "n": total,
                      "tool": spec.tool, "mode": spec.mode})

        res = writable(_with_settings(_run_watched_stage(
            spec, ctx, raw_file, base, run_dir, progress), results, service.stages[idx:], ctx))
        results.append(res)
        ledger_rows.append("%s\t%s\t%s\t%s\t%s" % (
            res.tool, res.mode, res.status, res.detail, res.raw_file or "-"))
        LOG.log(logging.WARNING if res.status == "error" else logging.INFO,
                "stage: tool=%s mode=%s status=%s detail=%s",
                res.tool, res.mode, res.status, res.detail)
        if progress:
            progress({"phase": "done", "i": idx, "n": total, "tool": res.tool,
                      "mode": res.mode, "status": res.status, "detail": res.detail,
                      "elapsed": (res.ran or {}).get("elapsed")})

    # Correlate across the run's findings before writing evidence, so the
    # correlations are findings like any other and inherit identity and history.
    all_findings = [_finding_dict(f) for r in results for f in r.findings]
    correlations = correlate(all_findings, results)
    corr_finds = correlation_findings(correlations)
    # The cloud graph rules already ran, inside the inventory stage's
    # normalizer, and turned into findings there. Their unknowns did not — a
    # region whose security groups could not be read is a question this run
    # failed to answer, and it belongs on the same panel as every other
    # question this run failed to answer, not in the raw file alone.
    correlations.extend(cloud_correlations(results, run_dir))
    # Always append the stage, fired or not. When it was appended only on a
    # hit, fixing a toxic combination removed "correlation" from the ledger and
    # the went-quiet check raised a false 7600, the loudest wrong answer, for
    # doing the right thing. Reproduced live before this line existed.
    n_unknown = sum(1 for c in correlations if c.get("state") == "unknown")
    corr_detail = "%d correlation(s)" % len(corr_finds)
    if n_unknown:
        corr_detail += ", %d not evaluable" % n_unknown
    results.append(StageResult("correlation", "join", "ok", corr_detail,
                               None, corr_finds, 0, None))

    _write_evidence(run_dir, service, target, results, ledger_rows,
                    correlations=correlations, profile=profile, session=session)
    return {"run_id": rid, "run_dir": run_dir, "results": results}


def _collect_identities(results: List[StageResult]) -> Dict[str, List[str]]:
    by_scanner: Dict[str, List[str]] = {}
    whole, _unread = tools_and_unread((r.tool, r.status, r.ran) for r in results)
    for r in results:
        if r.tool not in whole:
            continue
        by_scanner.setdefault(r.tool, [])
        by_scanner[r.tool].extend(f.identity for f in r.findings)
    # de-dupe, stable
    return {k: sorted(set(v)) for k, v in by_scanner.items()}


# --------------------------------------------------------------------------- #
# Correlation: the thing a platform sells, done locally
#
# A scanner reports a finding. A platform joins findings across layers into a
# path: a secret, a public bucket and a reachable service are three findings and
# one incident. Squawk already holds every finding from a run in one place with
# stable identities, so the join is a local operation. See CORRELATION-DESIGN.md.
#
# The novel part is not the join, which graph tools do. It is that a correlation
# states its denominator: if a member scanner did not run, the rule reports
# `unknown` rather than silently not firing, so a toxic combination is never
# missed because half of it was never looked for. That is charter I1 one layer
# up, and it is the part no platform shows you.
# --------------------------------------------------------------------------- #


def attachment_clashes(paths: List[str]) -> List[str]:
    """The attachments that share a file name with another, as
    "name (path, path)", in the order given. Every attachment is copied into
    one folder under its own name, so a second `shot.png` would overwrite the
    first: the evidence lost, and its hash still recorded for a file that is
    no longer there (found 2026-12-20)."""
    by_name: Dict[str, List[str]] = {}
    for src in paths:
        by_name.setdefault(os.path.basename(src), []).append(src)
    return ["%s (%s)" % (name, ", ".join(srcs))
            for name, srcs in by_name.items() if len(srcs) > 1]


def write_note(evidence_root: str, target: str, fields: Dict[str, str],
               attachments: Optional[List[str]] = None,
               session: str = "") -> Dict[str, object]:
    """Record one finding an operator found, as a sealed run.

    It goes through `_write_evidence` like every scan does, so it inherits the
    digest chain, the read-only sealing, the stable identity, the triage ledger
    and the history. Attachments are copied INTO the run directory, which means
    the digest covers them: a screenshot that proves a finding is worth nothing
    if it can be swapped afterwards, and a path reference to a file somewhere
    else proves nothing at all.

    The finding's scanner is `operator`, never a tool's name. A hand-entered
    finding that reads like a scanner's output is the same lie as a scan that
    did not run reading like a clean one.
    """
    problems = note_problems(fields)
    clashes = attachment_clashes(attachments or [])
    if clashes:
        problems.append("two attachments share a name, and one would overwrite "
                        "the other: %s" % "; ".join(clashes))
    if problems:
        raise ValueError("; ".join(problems))

    sev = (fields.get("severity") or "").strip().lower()
    title = (fields.get("title") or "").strip()
    ident = "note:%s:%s" % (slug(target, 32), slug(title))

    os.makedirs(evidence_root, exist_ok=True)
    rid, run_dir = claim_run_dir(evidence_root, NOTE_SERVICE.scope)

    kept: List[dict] = []
    if attachments:
        adir = os.path.join(run_dir, "attachments")
        os.makedirs(adir, exist_ok=True)
        for src in attachments:
            name = os.path.basename(src)
            dst = os.path.join(adir, name)
            shutil.copy2(src, dst)
            kept.append({"name": name, "sha256": sha256_file(dst),
                         "bytes": os.path.getsize(dst)})

    detail: Dict[str, object] = {
        "description": title,
        "source": "operator",
        "recorded_at": time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())}
    for key in NOTE_SECTIONS:
        val = (fields.get(key) or "").strip()
        if val:
            detail[key.replace(" ", "_")] = val
    # Anything else the operator wrote -- a heading of their own, or a
    # `key: value` line the template does not name -- is kept as typed.
    # parse_note keeps it; this copy used to take the four template sections
    # only, so a control mapping vanished between the editor and the report.
    extra = {k: (v or "").strip() for k, v in fields.items()
             if k not in NOTE_SECTIONS and k not in ("title", "severity")
             and (v or "").strip()}
    if extra:
        detail["sections"] = extra
    if kept:
        detail["attachments"] = kept

    finding = Finding("operator", ident, sev, title, target, detail)
    result = StageResult(
        "operator", "note", "ok",
        "1 finding recorded by hand%s"
        % ("" if not kept else " with %d attachment(s)" % len(kept)),
        None, [finding], 0, None, None)

    _write_evidence(run_dir, NOTE_SERVICE, target, [result],
                    ["operator\tnote\tok\trecorded by hand"],
                    correlations=[], session=session)
    return {"run_id": rid, "run_dir": run_dir, "identity": ident,
            "attachments": len(kept)}


def write_disposition(evidence_root: str, session: str,
                      records: List[Dict[str, str]],
                      keys: Dict[str, dict]) -> Dict[str, object]:
    """Record decisions about findings already in `session`, as one sealed run.

    The caller has validated each record (core.disposition_problems) and that
    each names a finding the session holds; this writes, it does not judge.
    `keys` maps each finding ID to the targets and scanner identities the
    decision is filed under (report.tracked_keys), so it follows the finding
    into a later session on the same target and onto no other target.
    The decisions go in dispositions.json inside the run directory, so the
    digest covers them: a risk acceptance that could be edited afterwards
    is not a record of a decision. The run carries no findings."""
    if not session:
        raise ValueError("a decision belongs to a session")
    if not records:
        raise ValueError("no decision to record")
    at = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    kept: List[Dict[str, object]] = []
    # Every row is built and checked before a run directory is claimed, so a
    # refusal leaves nothing behind.
    for rec in records:
        row: Dict[str, object] = {k.replace(" ", "_"): (rec.get(k) or "").strip()
                                  for k in DISPOSITION_FIELDS + DISPOSITION_SECTIONS
                                  if (rec.get(k) or "").strip()}
        fid = str(row.get("finding") or "")
        k = keys.get(fid) or {}
        if not (k.get("targets") and k.get("identities")):
            raise ValueError("no targets and identities for finding %r" % fid)
        row.update(state=str(row.get("state") or "").lower(), recorded_at=at,
                   targets=list(k["targets"]), identities=list(k["identities"]))
        kept.append(row)
    os.makedirs(evidence_root, exist_ok=True)
    rid, run_dir = claim_run_dir(evidence_root, DISPOSITION_SERVICE.scope)
    with open(os.path.join(run_dir, DISPOSITIONS_FILE), "w", encoding="utf-8") as fh:
        json.dump({"schema": 1, "session": session, "decisions": kept}, fh,
                  indent=2, sort_keys=True)
    result = StageResult(
        "operator", "disposition", "ok",
        "%d decision(s) recorded by hand" % len(kept), None, [], 0, None, None)
    _write_evidence(run_dir, DISPOSITION_SERVICE, session, [result],
                    ["operator\tdisposition\tok\trecorded by hand"],
                    correlations=[], session=session)
    return {"run_id": rid, "run_dir": run_dir, "decisions": len(kept)}


def _finding_dict(f: "Finding") -> dict:
    """A Finding as the plain dict the evidence and correlation layers use."""
    return {"scanner": f.scanner, "identity": f.identity, "severity": f.severity,
            "title": f.title, "path": f.path, "detail": f.detail or {}}


#: Which stage examines which asset kind. A workflow and an action definition
#: are both read by zizmor, as is the `pipeline-identity` it carries -- zizmor
#: audits the OIDC/permissions surface, and the identity asset shares its file's
#: repo-relative name, so the per-name join already marks it examined when
#: zizmor read that file; this entry extends the per-kind fallback to it too.
#: The check state on the join (below) is `examined` only when that stage ran
#: and produced a readable result in the same run.
_ASSET_EXAMINERS = {"workflow": "zizmor", "action": "zizmor",
                    "pipeline-identity": "zizmor", "runner": "zizmor"}

#: zizmor audits that concern the identity surface -- the grant's placement and
#: breadth. A finding from one of these belongs to the `pipeline-identity` asset
#: at that path (when one exists); every other finding stays on the workflow, so
#: a finding is counted on exactly one row, never both.
_IDENTITY_FINDING_RULES = frozenset({"excessive-permissions",
                                      "undocumented-permissions"})

#: zizmor's audit of the self-hosted runner, routed to the `runner` row the same
#: way (when one exists at the path), so the runner's one real finding this run
#: is not stranded on the workflow row.
_RUNNER_FINDING_RULES = frozenset({"self-hosted-runner"})

#: What `examined` covers for a `pipeline-identity`, written beside the row so it
#: cannot read as "the identity was audited and is clean". zizmor checks where
#: the grant is declared and whether it is too broad; what TRUSTS the token --
#: the cloud trust policy and the subject claim -- lives off the tree, unseen.
_IDENTITY_EXAMINED_NOTE = ("grant placement and breadth, by zizmor; what trusts "
                           "the token is not in this tree")

#: What `examined` covers for a `runner`: zizmor flags that a self-hosted runner
#: is used, not how it is scoped or isolated (which is set on the runner, off
#: the tree). So `examined` on a runner is not "the runner was vetted".
_RUNNER_EXAMINED_NOTE = ("that a self-hosted runner is used, by zizmor; how the "
                         "runner is scoped or isolated is not in this tree")


def _inventory_dict(inv: "Inventory",
                    examined_kinds: "frozenset[str]" = frozenset(),
                    examined_names: "frozenset[str]" = frozenset(),
                    findings_by_path: "Optional[Dict[str, List[Tuple[str, str]]]]"
                    = None,
                    runner_cross_check: "Tuple[str, ...]" = ()) -> dict:
    """An asset Inventory as the plain dict written to a run's assets.json.

    The completeness `state` and the `skipped` list travel with the assets, so
    a reader of the sealed evidence can tell a tree that held no workflow from
    one that could not be fully read (I8, I15).

    Each asset also carries `checked`: `examined` when this run looked at it,
    `unknown` otherwise — so a run with no workflow scanner lists the workflows
    and says plainly it did not check them, rather than leaving a reader to
    assume. An asset is examined when its name is in `examined_names` (the exact
    files the examining stage reported reading), or, for an examiner that ran
    and produced a recognised document but published no path list, when its kind
    is in `examined_kinds`. A workflow zizmor was handed but FAILED TO PARSE, or
    a zizmor that printed nothing, is in neither, so it reads `unknown` — it was
    not actually read (I8, I15). An examined `pipeline-identity` also carries
    `examined_note`, saying what that examination did and did not cover: zizmor
    checks the grant, not what the token can reach. This state is of the JOIN
    between what exists and what this run looked at, so it lives here on the
    written record, never on the `Asset` itself.

    An asset with findings at its path also carries a `findings` object — the
    `count` and the `worst` severity (most severe by `SEVERITY_ORDER`). A
    finding is placed on ONE row: a permission/identity audit
    (`_IDENTITY_FINDING_RULES`) belongs to the `pipeline-identity` at that path
    when one exists, every other finding to the workflow, so the rows' counts
    sum to the run's finding count and never double it. A path with no identity
    asset keeps all of its findings on the workflow. An asset with none carries
    no `findings` key (an empty column is not shown)."""
    fbp = findings_by_path or {}
    identity_names = {a.name for a in inv.assets if a.kind == "pipeline-identity"}
    runner_names = {a.name for a in inv.assets if a.kind == "runner"}
    assets: List[Dict[str, object]] = []
    for a in inv.assets:
        # Examined only for a kind an examiner covers. zizmor examines the
        # workflow, the action, the identity grant AND the self-hosted runner
        # (its `self-hosted-runner` audit), so a `runner` at a path zizmor
        # completed reads `examined` — but see its `examined_note`: zizmor flags
        # that a self-hosted runner is used, not how it is scoped.
        examined = a.kind in _ASSET_EXAMINERS and (
            a.name in examined_names or a.kind in examined_kinds)
        rec: Dict[str, object] = {
            "kind": a.kind, "identity": a.identity, "name": a.name,
            "checked": "examined" if examined else "unknown"}
        here = fbp.get(a.name) or []
        if a.kind == "pipeline-identity":
            mine = [s for (s, rule) in here if rule in _IDENTITY_FINDING_RULES]
        elif a.kind == "runner":
            mine = [s for (s, rule) in here if rule in _RUNNER_FINDING_RULES]
        elif a.kind in ("workflow", "action"):
            # The file row carries every finding a sibling identity or runner at
            # this path does NOT claim, so each finding is counted exactly once.
            mine = [s for (s, rule) in here
                    if not (rule in _IDENTITY_FINDING_RULES
                            and a.name in identity_names)
                    and not (rule in _RUNNER_FINDING_RULES
                             and a.name in runner_names)]
        else:
            mine = [s for (s, _rule) in here]
        if mine:
            rec["findings"] = {"count": len(mine),
                               "worst": min(mine, key=SEVERITY_ORDER.index)}
        if examined and a.kind == "pipeline-identity":
            rec["examined_note"] = _IDENTITY_EXAMINED_NOTE
        if examined and a.kind == "runner":
            rec["examined_note"] = _RUNNER_EXAMINED_NOTE
        if a.detail:
            rec["detail"] = a.detail
        assets.append(rec)
    skipped = [
        dict({"name": s.name, "reason": s.reason},
             **({"detail": s.detail} if s.detail else {}))
        for s in inv.skipped]
    state = inv.state
    note = inv.note
    if runner_cross_check:
        # zizmor's `self-hosted-runner` audit fired on a path the text scan did
        # NOT list as a runner: the scan missed a self-hosted runner that a real
        # parser saw. The list cannot read `complete` — name the path and go
        # `unknown` (§21-O, I8). zizmor cross-checks the scan; it does not own
        # the inventory (it adds no runner asset of its own).
        for path in runner_cross_check:
            skipped.append({"name": path, "reason": "unresolved",
                            "detail": "runner: zizmor flagged a self-hosted "
                                      "runner the scan did not list"})
        state = "unknown"
        extra = ("zizmor flagged a self-hosted runner not in the list: %s"
                 % ", ".join(sorted(runner_cross_check)))
        tail = " — this list may be incomplete"
        core = note[:-len(tail)] if note.endswith(tail) else note
        note = "%s%s" % ("; ".join(p for p in (core, extra) if p), tail)
    return {"state": state, "note": note, "assets": assets, "skipped": skipped}


def _log_inventory(run_dir: str, inv_doc: dict) -> None:
    """The inventory verdict on the run's own log, with a stable token, so a
    content-read failure or an `unknown` state is not confined to assets.json
    and the page: a run that could not fully inventory the tree says so where
    the run is read (I12). The count is per kind, and every skipped path is
    named with its reason."""
    kind_counts: Dict[str, int] = {}
    for a in inv_doc.get("assets", []):
        kind_counts[a["kind"]] = kind_counts.get(a["kind"], 0) + 1
    counts = ", ".join("%d %s" % (n, k)
                       for k, n in sorted(kind_counts.items())) or "0 assets"
    skips = inv_doc.get("skipped", [])
    skip_txt = ("; skipped: %s" % ", ".join(
        "%s (%s)" % (s.get("name"), s.get("reason")) for s in skips)) if skips else ""
    level = logging.WARNING if inv_doc.get("state") == "unknown" else logging.INFO
    LOG.log(level, "INVENTORY run=%s state=%s %s%s",
            os.path.basename(run_dir), inv_doc.get("state"), counts, skip_txt)


def _write_inventory(run_dir: str, target: str, results: List[StageResult]) -> None:
    """Write what EXISTS in the scanned tree to assets.json, beside the other
    evidence and BEFORE the digest so the chain covers it (I17). Only a local
    target has a tree to inventory; a URL or an image target does not, and
    writes no assets.json rather than an empty one that would read as "we looked
    and there is nothing here"."""
    if not (os.path.isdir(target) or os.path.isfile(target)):
        return
    try:
        inventory = workflow_assets(target)
        # The join: an asset kind is `examined` when its stage ran and
        # produced a readable result in this run. A service with no workflow
        # scanner leaves every workflow `unknown` — exists, not checked
        # (I8). Per file where the examiner names what it read (zizmor logs
        # a `completed <path>` line per input), per kind otherwise. A
        # workflow zizmor failed to parse is handed but not completed, so it
        # is in neither set and reads `unknown` — honestly not examined (I8).
        # It makes the stage a gap; the ones it completed are still read.
        ok_by_tool = {r.tool: r for r in results if r.status == "ok" or (
            r.status == "gap" and r.coverage is not None and r.coverage.paths)}
        tgt = os.path.abspath(target)
        examined_names: set = set()
        examined_kinds: set = set()
        on_dir = os.path.isdir(target)
        for kind, tool in _ASSET_EXAMINERS.items():
            res = ok_by_tool.get(tool)
            if res is None:
                continue                   # examiner did not run ok -> unknown
            paths = res.coverage.paths if res.coverage else ()
            if paths and on_dir:
                examined_names.update(os.path.relpath(p, tgt) for p in paths)
            elif res.document_ok:
                # Produced a recognised document but named no paths: per
                # kind. Gated on a real document so an examiner that printed
                # NOTHING does not mark the kind examined (§21-O).
                examined_kinds.add(kind)
        # What is wrong with each asset: every finding, grouped by the
        # repo-relative path it sits in, each carrying its severity and the
        # rule that raised it, so `_inventory_dict` can place an identity's
        # permission findings on its own row and count each finding once.
        findings_by_path: Dict[str, List[Tuple[str, str]]] = {}
        for r in results:
            for f in r.findings:
                rule = str((f.detail or {}).get("rule") or "")
                findings_by_path.setdefault(f.path, []).append(
                    (f.severity, rule))
        # Cross-check: a path where zizmor's `self-hosted-runner` audit fired
        # but the text scan listed no `runner` asset. A real parser saw a
        # self-hosted runner the scan missed, so the list is not complete —
        # name the path and go `unknown` (the text scan is the asset source;
        # zizmor guards it). Only when zizmor actually ran.
        runner_paths = {a.name for a in inventory.assets if a.kind == "runner"}
        flagged = {p for p, sevs in findings_by_path.items()
                   if any(rule in _RUNNER_FINDING_RULES for _s, rule in sevs)}
        cross = tuple(sorted(flagged - runner_paths))
        inv_doc = _inventory_dict(inventory, frozenset(examined_kinds),
                                  frozenset(examined_names), findings_by_path,
                                  runner_cross_check=cross)
    except Exception as exc:  # the seal must outrank the inventory
        # Inventorying the tree must never stop the run from sealing (I17).
        # An asset source that raises — a read that runs the process out of
        # memory, anything — leaves an honest `unknown` assets.json that the
        # digest still covers, rather than aborting AFTER the manifest and
        # BEFORE the seal, which left the run unsealed yet reading as
        # finished with every stage `ok`.
        LOG.warning("run %s: inventory failed, recording unknown: %s: %s",
                    os.path.basename(run_dir), type(exc).__name__, exc)
        inv_doc = {"state": "unknown",
                   "note": "the inventory could not be built (%s); absence "
                           "here proves nothing" % type(exc).__name__,
                   "assets": [], "skipped": []}
    inv_doc = writable(inv_doc)
    write_json(os.path.join(run_dir, "assets.json"), inv_doc)
    _log_inventory(run_dir, inv_doc)


def _write_evidence(run_dir: str, service: Service, target: str,
                    results: List[StageResult], ledger_rows: List[str],
                    correlations: Optional[List[dict]] = None,
                    profile: Optional[Profile] = None,
                    session: str = "") -> None:
    identities = _collect_identities(results)
    # What the run ran under: every value the profile changed, with the
    # built-in it replaced and the section it came from (I12).
    #
    # A stage that could not run has no budget row here, because no budget
    # was applied to it — the CLI prints what the run *would* use before it
    # starts, this records what it *did*, and a gap row's Budget cell on the
    # run page reads "—" beside its reason. Reporting a budget for a stage
    # that never ran would be the same substitution this tool refuses
    # everywhere else.
    if profile is None:
        profile = Profile("", "built-in", {})
    by_stage: Dict[str, StageResult] = {}
    for i, key in enumerate(service.stages):     # results follow the stage order
        if i < len(results):
            by_stage[key] = results[i]
    prof_rows = [{"stage": key, "tool": STAGES[key].tool,
                  "knobs": STAGE_KNOBS.get(key, ()),
                  "internal": STAGES[key].internal is not None,
                  "timeout_builtin": ((by_stage[key].ran or {}).get("timeout_builtin")
                                      if key in by_stage else None)}
                 for key in service.stages]
    prof_summary = profile.summary(service.key, target, prof_rows)
    prof_summary.pop("settings", None)   # derivable; the ledger rows carry each budget
    total = sum(len(r.findings) for r in results)
    excluded_total = sum(r.excluded for r in results)

    severities: Dict[str, int] = {s: 0 for s in SEVERITY_ORDER}
    for r in results:
        for f in r.findings:
            severities[f.severity] = severities.get(f.severity, 0) + 1

    fingerprints = {tool: fingerprint(ids) for tool, ids in identities.items()}
    differential = scanner_differential(results)

    manifest = {
        "schema_version": SCHEMA_VERSION,
        "run_id": os.path.basename(run_dir),
        "service": service.key,
        "service_label": service.label,
        "scope": service.scope,
        "target": target,
        # The engagement this run belongs to, or "". Empty is a real answer and
        # is kept as one: a report over a session must be able to say which
        # runs carried no session rather than quietly sweeping them in.
        "session": session,
        "tools_requested": list(service.stages),
        "not_covered": service.not_covered,
        "counts": {"total": total, "excluded": excluded_total},
        "severities": severities,
        "differential": differential,
        "correlations": correlations or [],
        "profile": prof_summary,
        "ledger": _ledger_rows(results),
        "made_by": which_squawk(),
    }
    all_findings = [_finding_dict(f) for r in results for f in r.findings]

    # The manifest last: once a run has one, a page reads the other two as well.
    write_json(os.path.join(run_dir, "identities.json"), identities)
    write_json(os.path.join(run_dir, "findings.json"), all_findings)
    write_json(os.path.join(run_dir, "manifest.json"), manifest)
    with open(os.path.join(run_dir, ".ledger.tsv"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(ledger_rows) + "\n")

    # The target's remediation timeline as of this run, persisted: what is
    # open, what was resolved and when, what came back. It is reconstructed
    # from the run evidence just written (this run included), so it is a
    # record of what the tool reported on this date, not a second source of
    # truth: a page can recompute it and must get the same answer.
    root = os.path.dirname(os.path.abspath(run_dir))
    rid = os.path.basename(run_dir)
    me = next((m for m in list_runs(root) if m["run_id"] == rid), None)
    if me is not None:
        entries = remediation_timeline(root, me)
        write_json(os.path.join(run_dir, HISTORY_FILE), history_document(rid, entries))

    _write_inventory(run_dir, target, results)

    # The digest is written LAST and covers every other file in the run, plus
    # the run that came before it anywhere in the store. Written last because a
    # hash of a file that is still to be written is a hash of nothing, and the
    # whole claim here is that the digest covers the finished run.
    digest = {
        "schema_version": SCHEMA_VERSION,
        "run_id": os.path.basename(run_dir),
        "service": service.key,
        "scope": service.scope,
        "total": total,
        "excluded": excluded_total,
        "severities": severities,
        "per_scanner": {t: len(ids) for t, ids in identities.items()},
        "fingerprints": fingerprints,
        "files": hash_run_files(run_dir),
    }
    digest.update(chain_fields(root, rid))
    write_digest(run_dir, digest)
    seal_run(run_dir)


__all__ = [
    'ARTIFACT_LABEL',
    'ARTIFACT_TOOLS',
    'FINDING_EXIT_CODES',
    'STOP_SLACK_SECONDS',
    'attachment_clashes',
    'claim_run_dir',
    'execute_service',
    'profile_for',
    'run_id',
    'stage_rows',
    'which_squawk',
    'write_disposition',
    'write_note',
]
