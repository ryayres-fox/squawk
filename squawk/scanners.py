"""Reading each scanner's output: report shapes, coverage extractors, and the normalizers."""

import contextvars
import hashlib
import hmac
import json
import os
import re
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    Iterator,
    List,
    NamedTuple,
    Optional,
    Set,
    Tuple,
)
from urllib.parse import urljoin, urlparse

from squawk.chart_guard import checkov_log
from squawk.core import (
    NO_COVERAGE,
    SEVERITY_ORDER,
    Coverage,
    Finding,
    _rel,
    _report,
    _rows,
    as_text,
    nmap_report,
    norm_severity,
    open_regular,
)
from squawk.identities import (
    NAMED_LINES,
    Flagged,
    before_the_secret,
    cloud_identity,
    control_identity,
    names_of,
    operation_identity,
    operation_place,
)
from squawk.probes import AST10
from squawk.unread import FOUND_IN

# What a report from each scanner looks like when it is the report we think it
# is. One of these fields is present in any version of the format we can read.
#
# This exists because the likeliest long-term failure of this tool is not a
# scanner breaking, it is a scanner changing its output. Rename `Results` to
# `results` and the normalizer reads nothing, returns no findings, and the stage
# says "ok, 0 findings". The scanner ran, exited 0 and produced data; we simply
# could not understand a word of it, and reported that as a clean result.
#
# That is the failure this whole tool exists to prevent, sitting in the part of
# it most likely to drift, and it is the part a second user would hit first and
# never notice. An empty tuple means the report is a bare JSON list, where an
# empty list is a legitimate clean answer.
REPORT_SHAPES: Dict[str, Tuple[str, ...]] = {
    # XML, not JSON: `report_unreadable` reads it with `nmap_report` before
    # this table is consulted; the root element is the declared shape.
    "nmap": ("nmaprun",),
    # JSON Lines: one object per match; no lines at all is a clean run.
    "nuclei": ("template-id", "matched-at", "info"),
    "gitleaks": (),
    "semgrep": ("results", "errors", "paths"),
    "bandit": ("results", "metrics", "errors"),
    # `resource_count` is the flat summary checkov writes, alone, on a tree
    # with nothing it parses (measured 2026-10-22, checkov 3.3.26). Reading
    # that as unreadable turned "examined zero resources" into an error.
    "checkov": ("results", "summary", "check_type", "resource_count"),
    # A bare list of findings, `[]` when clean (hadolint 2.15.1).
    "hadolint": (),
    # The same, from zizmor 1.31.1.
    "zizmor": (),
    "dockle": ("summary", "details", "image"),       # dockle 0.4.15
    "osv-scanner": ("results", "experimental_config"),   # osv-scanner 2.7.0
    # One JSON object per line, nothing when clean (trufflehog 3.99.2), read
    # after `scrub_trufflehog`, which is what adds `SecretSHA256`.
    "trufflehog": ("SourceMetadata", "DetectorName", "SecretSHA256"),
    "trivy": ("Results", "SchemaVersion", "ArtifactName"),
    "syft": ("artifacts", "source", "descriptor"),
    "grype": ("matches", "descriptor", "source"),
    "zap": ("site", "@version", "@generated"),
    # The report is Squawk's own, written from promptfoo's result (`ai_cases`).
    "promptfoo": ("cases",),
    "authz": ("schema",),
    "webauth": ("login", "findings"),
    "schemathesis": ("operations", "failures", "exit_code"),
    "awscli": ("Findings",),   # securityhub get-findings: one top-level key
    # The inventory writes its own report, so the shape is ours: what was
    # read, what could not be, and the resources themselves.
    "cloudinv": ("resources", "reads", "regions_enabled"),
    "cloudenable": ("regional", "account", "regions_enabled"),
    "cloudiam": ("users", "counts", "roles_with_escalation"),
    "cloudedge": ("regional", "regions_enabled", "account"),
    "cloudstore": ("buckets", "databases", "regions_enabled"),
    "cloudorg": ("accounts", "organization", "profiles_reaching"),
    "cloudfront": ("regional", "distributions", "regions_enabled"),
    "cloudcontain": ("regional", "regions_enabled", "account"),
    "clouddata": ("regional", "regions_enabled", "account"),
    "cloudanalyzer": ("regional", "regions_enabled", "account"),
}


# Reports written as JSON Lines, one object per line, which no single
# `json.loads` reads. The shape check reads the first line of these.
JSON_LINES: Tuple[str, ...] = ("trufflehog", "nuclei")


def report_unreadable(tool: str, raw: str) -> Optional[str]:
    """Why this report could not be understood, or None if it could.

    Deliberately not a parse: it asks only whether the document is the shape a
    report from this tool has ever been. Getting that wrong in the strict
    direction would turn a working scan into a false alarm, so it accepts any
    one recognised field."""
    if tool == "nmap":
        # XML, not JSON: a report nmap cut off mid-write parses to nothing,
        # and nothing read must not pass as a clean scan (found in review).
        if not (raw or "").strip():
            return None
        return None if nmap_report(raw) is not None else \
            "the output is not a complete nmap XML report (%d bytes)" % len(raw)
    markers = REPORT_SHAPES.get(tool)
    if markers is None:
        return None                       # internal stage; the shape is ours
    text = (raw or "").strip()
    if not text:
        return None                       # emptiness is judged elsewhere
    if tool in JSON_LINES:
        text = text.splitlines()[0]
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return "the output is not JSON (%d bytes)" % len(text)
    if not markers:
        if isinstance(data, list):
            return None
        return "expected a JSON list, got %s" % type(data).__name__
    if isinstance(data, list):
        data = data[0] if data and isinstance(data[0], dict) else {}
    if not isinstance(data, dict):
        return "expected a JSON object, got %s" % type(data).__name__
    if any(k in data for k in markers):
        return None
    seen = ", ".join(sorted(data)[:4]) or "nothing"
    return ("no recognised field (expected one of %s; saw %s)"
            % ("/".join(markers), seen))


def _named(paths: Iterable[object]) -> Tuple[str, ...]:
    """These paths once each, sorted, without the empty ones."""
    return tuple(sorted({str(p) for p in paths if p}))


#: Why semgrep left a file out, as the stage line says it. A file it could not
#: parse is under this too, and is named from its error instead.
_SEMGREP_LEFT_OUT = (("exceeded_size_limit", "over its size limit"),
                     ("semgrepignore_patterns_match", "on its own ignore list"))


def _semgrep_snippet(err: dict) -> bool:
    """Whether a semgrep error is about text inside a file, which one rule tried
    to read as another language. The file itself was read."""
    return ("When parsing a snippet" in str(err.get("message") or "")
            or os.path.basename(str(err.get("path") or "")).startswith("semgrep-core"))


def _cov_semgrep(raw: str, stdout: str = "", stderr: str = "", target: str = "") -> Coverage:
    """The files semgrep scanned, those it did not read in full, and what it left out. It
    lists what it left out only when run with `--verbose`: a file or a whole folder, by its
    path. Git's own folder is on that list, and holds no source."""
    d = _report(raw, dict)
    paths = d.get("paths") if isinstance(d.get("paths"), dict) else {}
    scanned = paths.get("scanned")
    n = len(scanned) if isinstance(scanned, list) else None
    skipped = [(str(s.get("reason") or ""), str(s.get("path") or ""))
               for s in _rows(paths.get("skipped"))]
    skipped = [(why, path) for why, path in skipped if not why.startswith("analysis_failed")
               and os.path.basename(path) != ".git"]
    left = []
    for code, words in _SEMGREP_LEFT_OUT:
        names = sorted(_rel(path, target) if target and os.path.isabs(path) else path
                       for why, path in skipped if why == code)
        if names:
            left.append("%d %s (%s%s)" % (len(names), words, ", ".join(names[:3]),
                                          ", …" if len(names) > 3 else ""))
    errors = _rows(d.get("errors"))
    real = [e for e in errors if not _semgrep_snippet(e)]
    notes = ["empty ruleset or nothing matched"] if n == 0 else []
    if left:
        notes.append("semgrep left out %s" % " and ".join(left))
    if len(errors) > len(real):
        notes.append("%d snippet(s) inside files not parsed" % (len(errors) - len(real)))
    return Coverage(n, "files", len(skipped), len(real), " · ".join(notes),
                    unparsed=_named(e.get("path") for e in real))


def _cov_zizmor(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    """What zizmor read, from its log on stderr: a `completed <path>` line for
    each input it audited and a `failed to parse input` warning for each it
    could not (zizmor 1.31.1). Its JSON names neither. With no log line at all
    the count the stage handed it stands (engine._apply_coverage)."""
    paths = tuple(re.findall(r"\bcompleted (\S.*?)\s*$", stderr or "", re.M))
    failed = len(re.findall(r"failed to parse input", stderr or ""))
    if not paths and not failed:
        return NO_COVERAGE
    return Coverage(len(paths), "workflow files", 0, failed,
                    "no workflow could be parsed" if not paths else "",
                    paths)


def _cov_hadolint(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    """The Dockerfiles hadolint could not parse. For one of those it reports `DL1000` and
    nothing else (2.15.1). How many it read is not in its report: the count the stage handed
    it stands (engine._apply_coverage)."""
    broken = _named(r.get("file") for r in _rows(_report(raw, list))
                    if r.get("code") == "DL1000")
    return Coverage(None, "", 0, len(broken), "", unparsed=broken)


def _cov_bandit(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    d = _report(raw, dict)
    metrics = d.get("metrics") if isinstance(d.get("metrics"), dict) else {}
    files = [k for k in metrics if k != "_totals"]
    errors = d.get("errors") or []
    return Coverage(len(files) if metrics else None, "files", 0, len(errors),
                    "no files examined" if metrics and not files else "",
                    unparsed=_named(e.get("filename") for e in _rows(errors)))


#: The scanners that judge each file on its own. When one of these did not read
#: a file, what it said of the others still stands.
FILE_BY_FILE = frozenset({"bandit", "gitleaks", "hadolint", "semgrep", "trufflehog", "zizmor"})
#: Those that read files of one kind together, such as a Terraform folder, so that a
#: broken file changes what they find in the others of its kind (`unread`).
KIND_BY_KIND = frozenset({"checkov", "trivy", "syft", "grype", "osv-scanner"})

#: What a file must hold to be one of these. checkov tries CloudFormation on any
#: YAML or JSON with the word `Resources` somewhere in it, and a Terraform plan
#: on any JSON, and lists each it could not parse: a Kubernetes policy with
#: `matchResources`, or a file of JSON lines.
_CHECKOV_KINDS = {
    "cloudformation": re.compile(
        rb"""(?m)(?:^|[{,])\s*["']?Resources["']?\s*:|AWSTemplateFormatVersion|AWS::"""),
    "terraform_plan": re.compile(rb"terraform_version|planned_values|resource_changes")}


def _checkov_could_read(kind: object, path: object) -> bool:
    """Whether this file could have held a finding of this checkov framework. One
    that cannot be opened might have."""
    marks = _CHECKOV_KINDS.get(str(kind))
    if marks is None:
        return True
    try:
        with open(str(path), "rb") as fh:
            return bool(marks.search(fh.read()))
    except OSError:
        return True


#: How checkov logs a chart that helm did not render. Its report has nothing about one.
_CHECKOV_NO_CHART = re.compile(r"Failed processing helm chart .*? at dir: (.+?)\. Working dir: ")


def _cov_checkov(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    total = None
    broken: List[object] = [os.path.join(chart, "Chart.yaml")
                            for chart in _CHECKOV_NO_CHART.findall(stderr or "")]
    for block in _checkov_blocks(raw):
        listed = _obj(block.get("results")).get("parsing_errors")
        broken += [p for p in (listed if isinstance(listed, list) else [])
                   if _checkov_could_read(block.get("check_type"), p)]
        summ = block.get("summary")
        if not isinstance(summ, dict) and "resource_count" in block:
            summ = block          # the empty-tree shape: the summary IS the report
        if isinstance(summ, dict) and isinstance(summ.get("resource_count"), int):
            total = (total or 0) + summ["resource_count"]
    unparsed = _named(broken)            # one file is listed once a framework
    return Coverage(total, "resources", 0, len(unparsed),
                    "no resources parsed" if total == 0 else "", unparsed=unparsed)


#: The three ways trivy 0.77 logs a file it could not parse. The report itself
#: has nothing about them.
_TRIVY_UNPARSED = (
    re.compile(r'\tERROR\t.*?\bfile_path="([^"]+)"'),            # config
    re.compile(r'\bWalk error\tfile_path="([^"]+)"'),            # fs, image
    re.compile(r'\bAnalysis error\terr="(?:failed to parse )?([^":]+?)(?: parse error)?[":]'))
#: How it logs a chart it could not render, by the chart's folder.
_TRIVY_NO_CHART = re.compile(r'\tWARN\t.*?\bSkipping chart\tfile_path="([^"]+)"')


def trivy_log(err: str) -> str:
    """trivy's log without its DEBUG and INFO lines, except the DEBUG ones that
    name a file it could not parse. Only `--debug` prints those, with about
    nine lines more for each file read. `--debug` also spreads one fatal error
    over a stack trace, which is put back on one line."""
    kept: List[str] = []
    fatal = False
    for line in err.splitlines():
        if fatal and line.startswith("  "):
            if line.startswith("  - "):
                kept[-1] += " " + line[4:].strip()
            continue
        fatal = "\tFATAL\t" in line
        if ("Walk error\t" in line or "Analysis error\t" in line
                or not ("\tDEBUG\t" in line or "\tINFO\t" in line)):
            kept.append(line)
    return "\n".join(kept) + ("\n" if kept else "")


#: Scanner -> what of its stderr is kept, for one that must be run louder than
#: a reader wants. Applied before anything reads it or writes it down.
STDERR_KEEPS: Dict[str, Callable[[str], str]] = {"trivy": trivy_log, "checkov": checkov_log}


def _cov_trivy(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    cov = _trivy_targets(raw)
    lines = (stderr or "").splitlines()
    unparsed = _named([m for line in lines for pattern in _TRIVY_UNPARSED
                       for m in pattern.findall(line)]
                      + [os.path.normpath(os.path.join(chart, "Chart.yaml"))
                         for line in lines for chart in _TRIVY_NO_CHART.findall(line)])
    return cov._replace(errors=len(unparsed), unparsed=unparsed)


def _trivy_targets(raw: str) -> Coverage:
    """How many targets trivy scanned, from its report."""
    d = _report(raw, dict)
    results = d.get("Results")
    if not isinstance(results, list):
        # Real trivy OMITS the Results key when it found nothing to scan,
        # rather than emitting an empty list. Measured, not assumed. If the
        # document is recognisably a trivy report, an absent key means it
        # examined zero targets (the defect-1 case) and must gate, not pass.
        if isinstance(d, dict) and ("SchemaVersion" in d or "ArtifactName" in d):
            return Coverage(0, "scan targets", 0, 0, "no scannable target found")
        return NO_COVERAGE
    # Each Results block is one target trivy actually scanned (a lockfile, an
    # image layer, a config set). Zero blocks means it found nothing to scan,
    # which is a real "looked at nothing" rather than a clean result.
    targets = [r.get("Target") for r in results if isinstance(r, dict)]
    return Coverage(len(targets), "scan targets", 0, 0,
                    "no scannable target found" if not targets else "")


def _cov_syft(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    d = _report(raw, dict)
    arts = d.get("artifacts")
    n = len(arts) if isinstance(arts, list) else None
    # `unknowns` also lists each executable that no package owns, which is not
    # a file syft failed to read.
    unparsed = _named(
        _obj(f.get("location")).get("path") for f in _rows(d.get("files"))
        if any(not str(u).startswith("unknowns-labeler:") for u in f.get("unknowns") or []))
    if _obj(d.get("source")).get("type") == "directory":
        unparsed = tuple(p.lstrip("/") for p in unparsed)      # rooted at the target
    return Coverage(n, "packages", 0, len(unparsed),
                    "empty SBOM — nothing catalogued" if n == 0 else "", unparsed=unparsed)


# Scanner -> how to read its coverage. A scanner absent from this map publishes
# no denominator we can read (gitleaks, grype, zap, the internal stages), and is
# reported as coverage-unknown rather than assumed to have examined nothing.
def _cov_asff(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    """What a Security Hub read examined: every finding it pulled back, passed
    controls included. A response with no Findings key, or an empty one, is
    examined 0 and therefore a gap (I15): Security Hub may be off in the
    region, or the identity may not see it. Never a clean zero.

    The read is bounded, so this number is often a **floor**. The CLI returns
    a NextToken when the account holds more than was asked for, and that token
    is the proof: with it, the note says the count is a floor and names the
    setting that would raise it. A cap that is printed is a bound; a cap that
    is silent is a lie about coverage (I12)."""
    data = _report(raw, dict)
    rows = _rows(data.get("Findings"))
    passed = sum(1 for f in rows
                 if str((f.get("Compliance") or {}).get("Status", "")).upper() == "PASSED")
    notes = []
    if data.get("NextToken"):
        notes.append("a FLOOR, not a total — the account holds more than the "
                     "%d returned here; raise cloud_max_findings in a profile "
                     "to pull further" % len(rows))
    if passed:
        notes.append("%d passed control(s) not carried as findings" % passed)
    if not rows:
        # The gap message degenerates here and nowhere else. Every other tool
        # has a unit that differs from its findings -- "examined 0 packages",
        # "examined 0 scan targets" -- so the sentence tells a reader what was
        # missing. Security Hub's numerator and denominator are the same thing,
        # so it read "0 findings, but examined 0 findings", which is true and
        # says nothing. The note is where the three real explanations go.
        notes.append("Security Hub returned nothing: it may be off in this "
                     "region, have no standards enabled, or this identity may "
                     "not be allowed to see it — all three look identical here")
    return Coverage(len(rows), "findings", passed, 0, " · ".join(notes),
                    floor=bool(data.get("NextToken")))


_ZAP_TOTAL_URLS = re.compile(r"^Total of (\d+) URLs", re.M)


#: Schemathesis names each failure by a stable check code; this is where its
#: documentation describes them.
_SCHEMATHESIS_DOCS = "https://schemathesis.readthedocs.io/en/stable/reference/checks.html"
#: Its severities, mapped to Squawk's. A server error (an unhandled 5xx) is the
#: one that matters most, so it is never softened below high.
_SCHEMATHESIS_SEV = {"critical": "critical", "high": "high", "medium": "medium",
                     "low": "low", "warning": "low", "info": "info"}


def _cov_schemathesis(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    """How much of the API Schemathesis tested: the operations it exercised out
    of the schema, with the ones it could not reach counted as skipped and the
    ones that errored as errors. The schema's operation set is the denominator,
    so a run that tested two of twenty operations never reads as a clean API.

    An API that stops answering partway ends the run early, and the report then
    says so in `stop_reason` and `errors` while its exit code and `complete`
    look like any other run's. An operation it skipped or could not finish was
    not tested, so any of those makes the count a floor. So does a phase that
    ended in `error`: with one seed of VAmPI the fuzzing phase did, and `errors`
    was empty (4.36.3, 2026-12-26)."""
    d = _report(raw, dict)
    ops = d.get("operations") if isinstance(d.get("operations"), dict) else {}
    tested = ops.get("tested")
    skipped = ops.get("skipped")
    if not isinstance(tested, int):
        return NO_COVERAGE
    skipped = skipped if isinstance(skipped, int) else 0
    notes = ["no operation was tested"] if tested == 0 else []
    stopped = as_text(d.get("stop_reason"))
    if stopped not in ("", "completed"):
        notes.append("it stopped before the end: %s" % stopped.replace("_", " "))
    errors = d.get("errors") if isinstance(d.get("errors"), list) else []
    titles = sorted({as_text(e.get("title")) for e in _rows(errors)} - {""})
    if titles:
        notes.append("its own errors: %s" % ", ".join(titles))
    phases = d.get("phases") if isinstance(d.get("phases"), dict) else {}
    broken = sorted(as_text(name) for name, p in phases.items()
                    if isinstance(p, dict) and p.get("status") == "error")
    if broken:
        notes.append("part of the scan ended in an error: %s" % ", ".join(broken))
    limited = _warned_operations(d, "rate_limited")
    if limited:
        notes.append("%d of the %d operations answered 429 and were not tested"
                     % (limited, tested))
    floor = bool(notes or errors or skipped)
    refused = _warned_operations(d, "missing_auth")
    if refused:
        notes.append("%d of the %d operations answered only 401 or 403" % (refused, tested))
    return Coverage(tested, "API operations", skipped, len(errors), " · ".join(notes),
                    floor=floor)


def _warned_operations(report: dict, about: str) -> int:
    """How many operations the scanner warned about. `missing_auth` let none of its requests
    in: that is said and is not a gap, because an API scanned without a login would be one
    for good. `rate_limited` answered nine in ten with 429, and the next scan may not."""
    warned = report.get("warnings")
    names = warned.get(about) if isinstance(warned, dict) else None
    return len(names) if isinstance(names, (list, dict)) else 0


#: BOLA severities. A cross-identity read of an object is the finding; it is
#: high on its own, and the reviewer escalates it with the data's sensitivity.
_AUTHZ_SEV = {"cross-object-read": "high", "cross-object-list": "high"}


def _tls_note(d: dict, note: str) -> str:
    """`note` with "TLS not verified" joined on when the probe sent an https
    request (its report carries `"tls": "not verified"`). The probes accept any
    certificate, because lab targets are self-signed; aimed at a real host that
    means a forged certificate is accepted too, and the stage line says so
    rather than leaving it implied (I8)."""
    if d.get("tls") != "not verified":
        return note
    return "%s%sTLS not verified" % (note, " · " if note else "")


def _cov_authz(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    """How many cross-identity reads the probe made: the denominator for a BOLA
    run. Zero means it found no object to test, which is a gap, not a pass."""
    d = _report(raw, dict)
    tested = d.get("tested")
    if not isinstance(tested, int):
        return NO_COVERAGE
    notes = [] if tested else [d.get("note") or "no cross-identity read was made"]
    for key, words in (("not_tested", "%d more resource(s) in the schema not tested"),
                       ("not_deleted", "%d test object(s) it made were not deleted")):
        n = d.get(key)
        if isinstance(n, int) and n:
            notes.append(words % n)
    away = d.get("off_target")
    if isinstance(away, list) and away:
        notes.append("%d path(s) in the schema point off the target, not sent to" % len(away))
    return Coverage(tested, "cross-identity reads", 0, 0, _tls_note(d, " · ".join(notes)))


def _cov_webauth(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    """How many authenticated checks the probe ran: the denominator for an
    authenticated-DAST run. A check that RAISED is counted as an error, not a
    clean check, so a run whose checks all failed does not read as a clean zero.
    Zero tested with no errors means it could not log in or had nothing to run."""
    d = _report(raw, dict)
    tested = d.get("tested")
    if not isinstance(tested, int):
        return NO_COVERAGE
    errs = d.get("errors")
    nerr = len(errs) if isinstance(errs, list) else 0
    if nerr:
        note = "%d check(s) could not run: %s" % (nerr, ", ".join(str(e) for e in errs))
    elif not tested:
        note = "no authenticated check ran (login failed or none configured)"
    else:
        note = ""
    skipped = d.get("not_tested")
    if isinstance(skipped, dict) and skipped:
        note += "%snot tested: %s" % (" · " if note else "", ", ".join(
            "%s (%s)" % kv for kv in sorted(skipped.items())))
    return Coverage(tested, "authenticated checks", 0, nerr, _tls_note(d, note))


def _cov_nmap(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    """The ports nmap scanned, from its own report, and what each turned out
    to be. A host that did not answer scanned nothing that can be called
    closed, so it is examined 0 with the reason; no report is unknown."""
    rep = nmap_report(raw)
    if rep is None:
        return Coverage(None, "ports", 0, 0, "")
    if not rep["up"]:
        return Coverage(0, "ports", 0, 0, "the host did not answer")
    if not rep["ports"] and not rep["closed"] and rep["filtered"]:
        # With -Pn nmap calls every host up; a host that answered on no port
        # shows as every port filtered. That says nothing about any port, so none
        # was examined, and a port found open before is not closed.
        return Coverage(0, "ports", 0, 0,
                        "no port answered: all %d filtered (the host may be down or "
                        "behind a firewall that drops everything)" % rep["filtered"])
    return Coverage(rep["scanned"], "ports", 0, 0, "%d open, %d closed, %d filtered" % (
        len(rep["ports"]), rep["closed"], rep["filtered"]))


#: nuclei's own line when it drops a host after too many failed requests: every
#: template it had left for that host is never sent.
_NUCLEI_GAVE_UP = re.compile(r"Skipped (\S+) from target list as found unresponsive")


def _cov_nuclei(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    """What a nuclei run sent: templates loaded and requests made.

    `-stats -sj` prints a JSON line on stderr every few seconds; the LAST one
    carries the run's totals (`templates`, `requests`, `errors`, `matched`).
    Templates are the denominator: a run that loaded 1,079 because nuclei's
    own config excluded the CVE templates, and one that loaded 4,996, both
    print "0 findings", and only this says which looked. No stats line (an
    older report, a run killed before its first tick) is unknown, never 0.
    Templates whose every request failed looked at nothing, whatever loaded, and
    a host nuclei gave up on partway was only looked at up to that point."""
    last = None
    for line in (stderr or "").splitlines():
        line = line.strip()
        if line.startswith("{") and '"templates"' in line:
            try:
                doc = json.loads(line)
            except ValueError:
                continue
            if isinstance(doc, dict):
                last = doc
    if last is None:
        return Coverage(None, "templates", 0, 0, "")

    def num(key: str) -> int:
        try:
            return int(str(last.get(key, "0")))
        except ValueError:
            return 0
    failed = num("requests") <= num("errors")
    gone = sorted(set(_NUCLEI_GAVE_UP.findall(stderr or "")))
    return Coverage(0 if failed else num("templates"), "templates", 0, 0,
                    ("nuclei stopped before the end: %s no longer answered. "
                     % ", ".join(gone) if gone else "") +
                    ("%d loaded, and no request worked: " % num("templates") if failed else "") +
                    "%d request(s) of %d planned, %d error(s), %d match(es)"
                    % (num("requests"), num("total"), num("errors"), num("matched")),
                    floor=bool(gone))


def _zap_host(site: dict) -> str:
    return (as_text(site.get("@host")) or urlparse(as_text(site.get("@name"))).hostname
            or "").lower()


def _host_of(target: str) -> str:
    return (urlparse(target if "://" in target else "http://" + target).hostname or "").lower()


def _zap_offsite(data: dict, target: str) -> str:
    """The hosts outside the target that ZAP's report has traffic for, as one
    sentence, or "" when there are none or the target has no host.

    ZAP's context holds the target, but the AJAX spider drives a real browser,
    and a browser loads what the page loads: a CDN's script, its own background
    requests. A report could list such hosts beside the target while the
    run's summary gave no sign that the crawl
    had sent traffic anywhere else. ZAP names each in `site`, and counts its
    endpoints in `insights`; every one is listed, none dropped."""
    here = _host_of(target)
    if not here:
        return ""
    endpoints = {as_text(row.get("site")): as_text(row.get("statistic"))
                 for row in _rows(data.get("insights"))
                 if row.get("key") == "insight.endpoint.total"}
    off = []
    # ZAP can list one site twice, identical rows; it is one host, counted
    # once (found 2026-12-21, when three hosts read as four).
    named = set()
    for site in _rows(data.get("site")):
        name = as_text(site.get("@name"))
        host = _zap_host(site)
        if host and host != here and name not in named:
            named.add(name)
            n = endpoints.get(name)
            off.append("%s (%s endpoint(s))" % (name, n) if n else name)
    if not off:
        return ""
    return ("ZAP also has traffic for %d host(s) outside the target, reached by "
            "its browser while crawling: %s" % (len(off), ", ".join(sorted(off))))


def _cov_zap(raw: str, stdout: str = "", stderr: str = "",
             target: str = "") -> Coverage:
    """How much of the app a DAST run reached.

    A crawl is the whole scan for a probe. Without a denominator, a run that
    reached three URLs and one that reached three hundred both print "ok N
    finding(s)", and the thin one reads as the thorough one. Measured against
    Juice Shop: a scan without the AJAX spider reached a handful of paths and
    found no injectable flaw on an app built to be full of them, and nothing on
    screen said the crawl had been thin.

    Two sources, in order of honesty. ZAP's scan scripts print `Total of N
    URLs` when the crawl ends: that is the tool's own count of what it
    reached, and it is the denominator, on a clean target as much as a dirty
    one. It arrives on stdout, which the engine keeps beside the report for
    exactly this. Without it — a report copied in from elsewhere, an older
    run — the distinct URLs the alerts were seen at are a floor, and a report
    with no alerts and no crawl line returns unknown, not zero: turning
    silence into examined=0 would fabricate a gap on a target that might be
    clean.

    Given the target, the note also names any host outside it that ZAP has
    traffic for (`_zap_offsite`)."""
    data = _report(raw, dict)
    failed = _zap_failed(data)
    cov = _zap_reached(data, stdout, _zap_offsite(data, target), _host_of(target))
    if failed < _ZAP_FAILED_LIMIT:
        return cov
    return cov._replace(floor=True, note=_also(
        "%d%% of ZAP's requests failed, so part of the app was not reached" % failed,
        cov.note))


#: The share of failed requests, in percent, at which a ZAP run is a floor. Nine
#: scans of healthy apps had 1 to 8; one whose app died partway had 53.
_ZAP_FAILED_LIMIT = 25


def _zap_failed(data: dict) -> int:
    """The percentage of its requests ZAP says failed, or 0 when it gives none."""
    for row in _rows(data.get("insights")):
        if row.get("key") == "insight.network.failure":
            try:
                return int(as_text(row.get("statistic")))
            except ValueError:
                return 0
    return 0


def _zap_reached(data: dict, stdout: str, off: str, here: str) -> Coverage:
    """The URLs a ZAP run reached, by the two sources `_cov_zap` names. An alert on another
    host than `here`, the target's, is not counted."""
    urls = set()
    alerts = 0
    for site in _rows(data.get("site")):
        if here and _zap_host(site) not in ("", here):
            continue
        for alert in _rows(site.get("alerts")):
            alerts += 1
            for inst in _rows(alert.get("instances")):
                uri = str(inst.get("uri", "")).strip()
                if uri:
                    # Query values are not coverage: the same endpoint probed
                    # forty times is one endpoint the crawl reached.
                    urls.add(uri.split("?")[0])
    m = _ZAP_TOTAL_URLS.search(stdout or "")
    if m:
        n = int(m.group(1))
        note = "%d alert(s) across them" % alerts if alerts else \
            ("the crawl reached nothing" if n == 0 else "no alerts")
        return Coverage(n, "URLs", 0, 0, _also(note, off))
    if not alerts:
        return Coverage(None, "URLs", 0, 0, off)
    return Coverage(len(urls), "URLs", 0, 0, _also(
        "%d alert(s) across them; a floor, from where alerts were "
        "seen, not the crawl's own count" % alerts, off))


def _also(note: str, more: str) -> str:
    """`note; more`, or whichever of the two is set."""
    return "; ".join(x for x in (note, more) if x)


def _cov_cloudinv(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    """What a cloud inventory read examined: resources, across regions.

    The unit matters, and it was wrong. `examined` counted RESOURCES, so an
    account with a region that answered every read and holds nothing in it
    examined zero and became a gap -- a tool that found nothing looking like a
    tool that did not run. It counts the READS that answered:
    this stage records `{status, count}` per read per region, so the
    distinguishing fact was already in the evidence.

    The note carries the denominator the whole cloud story hangs on: how many
    of the account's enabled regions were actually read. "No public instances"
    across three of seventeen regions is a different claim from "no public
    instances", and a count that does not say which one it is, is a silent
    cap (I12)."""
    data = _report(raw, dict)
    enabled = _rows_or_empty(data.get("regions_enabled"))
    read = _rows_or_empty(data.get("regions_read"))
    examined = errors = found = 0
    for _region, per_read in (data.get("reads") or {}).items():
        if not isinstance(per_read, dict):
            continue
        for _key, row in per_read.items():
            if not isinstance(row, dict):
                continue
            if row.get("status") == "ok":
                examined += 1
                found += int(row.get("count") or 0)
            else:
                errors += 1
    notes = []
    if enabled:
        notes.append("%d of %d enabled region(s) read" % (len(read), len(enabled)))
    notes.append("%d resource(s) found" % found)
    notes += _not_reached(data)
    return Coverage(examined, "reads that answered", 0, errors,
                    " · ".join(notes), floor=_cut_short(data))


def _cut_short(data: dict) -> bool:
    """Whether a cloud reading says it stopped before the end: a region never
    reached or not finished inside the time budget, or a list longer than the
    setting that bounds it."""
    return bool(data.get("regions_unread") or data.get("regions_partial")
                or data.get("truncated"))


def _not_reached(data: dict) -> List[str]:
    """What the time budget kept a cloud stage from reading, and the setting
    that would let it finish; empty when it finished."""
    unread = sorted(_rows_or_empty(data.get("regions_unread")))
    partial = sorted(_rows_or_empty(data.get("regions_partial")))
    notes = []
    if partial:
        notes.append("%s entered and not finished" % ", ".join(partial[:6]))
    if unread:
        notes.append("%s never reached within the budget" % ", ".join(unread[:6]))
    if notes:
        notes[0] = "a FLOOR, not a total — " + notes[0]
        notes[-1] += "; raise cloud_inventory_budget in a profile to read further"
    return notes


def _rows_or_empty(value) -> List[str]:
    """A JSON list of strings, or nothing. A malformed inventory must not take
    the coverage calculation down with it."""
    if not isinstance(value, list):
        return []
    return [str(v) for v in value if isinstance(v, (str, int))]


def norm_cloudinv(raw: str, base: str) -> List[Finding]:
    """Turn one inventory read into findings by running the cloud graph rules.

    The rules live in `analysis` with the other correlation logic, and
    `analysis` imports this module — so the import is deferred to call time
    rather than moving reasoning into the normalizer layer where nobody would
    look for it. This is the one place the layering bends, and it bends here on
    purpose: the alternative is cloud rules in a file named `scanners`."""
    from squawk.analysis import cloud_findings, correlate_cloud
    data = _report(raw, dict)
    if not isinstance(data, dict) or not data.get("regions_read"):
        return []
    return cloud_findings(correlate_cloud(data))


def _cov_cloudenable(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    """What an enablement read examined: service checks, across regions.

    The unit is checks rather than services, because "GuardDuty" is one
    question asked seventeen times and answering it once would hide the
    sixteen regions where the answer differs. A read that asked nothing is a
    gap, as ever."""
    data = _report(raw, dict)
    regional = data.get("regional") or {}
    examined, errors = 0, 0
    for _region, per in regional.items():
        if not isinstance(per, dict):
            continue
        for _key, row in per.items():
            if not isinstance(row, dict):
                continue
            examined += 1
            if row.get("state") == "unknown":
                errors += 1
    for _key, row in (data.get("account") or {}).items():
        if isinstance(row, dict):
            examined += 1
            if row.get("state") == "unknown":
                errors += 1
    enabled = data.get("regions_enabled") or []
    read = data.get("regions_read") or []
    notes = []
    if enabled:
        notes.append("%d of %d enabled region(s) read" % (len(read), len(enabled)))
    notes += _not_reached(data)
    return Coverage(examined, "service checks", 0, errors, " · ".join(notes),
                    floor=_cut_short(data))


def norm_cloudenable(raw: str, base: str) -> List[Finding]:
    """An enablement read produces no findings of its own.

    Whether a service being off is a problem depends on whether anything is
    running there, and that answer lives in the inventory — so the judgement is
    made where both readings meet (`watching_gaps`), not here where only half
    the evidence is in scope. A normalizer that guessed would be inventing the
    half it cannot see."""
    return []


def _cov_cloudiam(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    """What an IAM read examined: principals and policies.

    Principals, and deliberately not "reads that answered" like the regional
    stages. The argument for that rule is that zero found must not read as zero examined
    -- and it holds wherever zero is an ordinary answer. It is not here: an AWS
    account with no users, no roles, no groups and no policies does not exist,
    because AWS creates service-linked roles itself. A graph read that returns
    nothing is a read that did not happen, and that is worth the gap.

    When the read was truncated the note says the count is a floor, the same as
    everywhere else."""
    data = _report(raw, dict)
    counts = data.get("counts") or {}
    found = sum(int(counts.get(k) or 0)
                for k in ("users", "roles", "groups", "policies"))
    examined = found
    unreadable = sum(1 for u in _rows(data.get("users")) if u.get("mfa") is None)
    notes = []
    if data.get("truncated"):
        notes.append("a FLOOR, not a total — the account holds more than the "
                     "%s principals read; raise cloud_max_principals in a "
                     "profile" % data.get("limit", "?"))
    if unreadable:
        notes.append("%d user(s) whose MFA or keys could not be read" % unreadable)
    return Coverage(examined, "principals and policies", 0, unreadable,
                    " · ".join(notes), floor=_cut_short(data))


def norm_cloudiam(raw: str, base: str) -> List[Finding]:
    """Users whose credentials are not guarded become findings.

    The rules live in `analysis` with the rest of the reasoning, so the import
    is deferred exactly as it is for the cloud graph -- for the same reason and
    with the same trade recorded there."""
    from squawk.analysis import iam_findings, role_findings
    data = _report(raw, dict)
    if not isinstance(data, dict):
        return []
    out: List[Finding] = []
    for row in role_findings(data):
        ident = "iam:%s:%s" % (row["key"], row["role"])
        out.append(Finding(
            "cloudiam", ident, norm_severity(row["severity"]),
            "Role assumable from outside the account that can grant itself more"
            if row["key"] == "escalation-reachable-from-outside"
            else "Administrative role assumable from outside the account",
            "aws:iam:%s" % row["role"],
            {"what": "%s can be assumed by %s" % (row["role"], row["why"]),
             "remediation": row["fix"], "rule": row["key"],
             "members": [row["role"]], "escalation": row.get("escalation", [])}))
    for row in iam_findings(data):
        if row.get("state") != "fired":
            continue
        ident = "iam:%s:%s" % (row["key"], row["user"])
        out.append(Finding(
            "cloudiam", ident, norm_severity(row["severity"]),
            "IAM user without MFA"
            if row["key"] == "credential-without-mfa"
            else "IAM user without MFA that can grant itself more",
            "aws:iam:%s" % row["user"],
            {"what": row["why"], "remediation": row["fix"],
             "members": row.get("members", []), "rule": row["key"],
             "escalation": row.get("escalation", [])}))
    return out


# --------------------------------------------------------------------------- #
# What a cloud stage EXAMINED.
#
# Six extractors counted resources FOUND. `_apply_coverage` turns zero examined
# into `gap`, a gap makes the run incomplete, the incomplete run raises 7600,
# and `_cloud_reading` then refuses to render the panel. So an account with no
# containers -- nothing denied, every list call answered -- got "This reading
# is not available", an incomplete run and a lost-communications alarm, on
# every run, forever.
#
# The denominator is the READS THAT ANSWERED, not what they returned. A stage
# that reached seventeen regions and found nothing examined seventeen regions
# and found nothing, which is a result. A stage that reached none examined
# nothing, which is a gap. That distinction is the whole of I15, and counting
# resources could not make it.
#
# Plan 10 wrote "a read of zero resources is still a gap" before failed reads
# were recorded anywhere. Step 1 of plan 11 records them; the rule outlived
# the reason for it.
# --------------------------------------------------------------------------- #

def _regions_answered(data: dict) -> int:
    """How many regions this stage got an answer from, complete or partial."""
    names = set()
    for key in ("regions_read", "regions_partial"):
        for region in (data.get(key) or []):
            if isinstance(region, str):
                names.add(region)
    return len(names)


def _regional_errors(data: dict) -> int:
    return sum(len((per or {}).get("unreadable") or [])
               for per in (data.get("regional") or {}).values()
               if isinstance(per, dict))


def _region_notes(data: dict, found: str) -> List[str]:
    """The sentences every regional cloud stage shares."""
    enabled = data.get("regions_enabled") or []
    read = data.get("regions_read") or []
    notes = []
    if enabled:
        notes.append("%d of %d enabled region(s) read" % (len(read), len(enabled)))
    if found:
        notes.append(found)
    return notes + _not_reached(data)


def function_count(per: dict) -> int:
    """How many functions one region holds, from either shape of reading.

    `functions` was a count before it became the list, so the tile could
    expand to its members. The reader was updated and this extractor was not:
    `int` of a non-empty list raises, `stage_coverage` swallows it, and the
    edge stage reported NO COVERAGE AT ALL on every populated account for
    fourteen commits. Both shapes read here, and a shape
    neither of them is reads as zero rather than as an exception -- a region
    that answered keeps its denominator either way (I15).

    `analysis.edge_function_count` is the same function for the page.
    `TestTheEdgeStageCoversBothShapes` holds the two to the same answer,
    because two copies drifting apart is what this finding was.
    """
    value = per.get("functions")
    if isinstance(value, list):
        return len(value)
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _cov_cloudedge(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    """What an edge read examined: the regions whose reads answered."""
    data = _report(raw, dict)
    found = 0
    for _region, per in (data.get("regional") or {}).items():
        if not isinstance(per, dict):
            continue
        found += function_count(per)
        found += len(_rows(per.get("load_balancers")))
    notes = _region_notes(data, "%d function(s) and load balancer(s) found" % found)
    if data.get("truncated"):
        notes.append("a FLOOR, not a total — more functions than the %s read; "
                     "raise cloud_max_functions in a profile" % data.get("limit"))
    return Coverage(_regions_answered(data), "regions read", 0,
                    _regional_errors(data), " · ".join(notes), floor=_cut_short(data))


def norm_cloudedge(raw: str, base: str) -> List[Finding]:
    """Front doors become findings.

    Whether an internet-facing load balancer is dangerous depends on the
    security groups in front of it, and those live in the inventory read — so
    that half is judged in `analysis`, where both readings meet. What is
    decided here needs only this reading: a function URL with no authentication
    is a public HTTP endpoint whatever else is true."""
    from squawk.analysis import edge_findings
    data = _report(raw, dict)
    if not isinstance(data, dict):
        return []
    out: List[Finding] = []
    for row in edge_findings(data):
        ident = cloud_identity("edge", row["key"], row["resource"],
                               row.get("region", ""), row["title"])
        out.append(Finding(
            "cloudedge", ident, norm_severity(row["severity"]), row["title"],
            "aws:%s" % row.get("region", ""),
            {"what": row["why"], "remediation": row["fix"],
             "members": row.get("members", []), "rule": row["key"]}))
    return out


def _cov_cloudstore(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    """What a storage read examined: buckets and databases."""
    data = _report(raw, dict)
    buckets = _rows(data.get("buckets"))
    dbs = [d for per in (data.get("databases") or {}).values()
           if isinstance(per, dict) for d in _rows(per.get("databases"))]
    errors = sum(1 for b in buckets if b.get("unreadable"))
    errors += sum(len(per.get("unreadable") or [])
                  for per in (data.get("databases") or {}).values()
                  if isinstance(per, dict))
    total = int(data.get("bucket_total") or 0)
    notes = []
    if total and len(buckets) < total:
        notes.append("a FLOOR, not a total — %d of %d bucket(s) examined; "
                     "raise cloud_max_buckets in a profile"
                     % (len(buckets), total))
    if data.get("bucket_error"):
        notes.append("the bucket list could not be read")
    enabled = data.get("regions_enabled") or []
    read = data.get("regions_read") or []
    if enabled:
        notes.append("%d of %d enabled region(s) read for databases"
                     % (len(read), len(enabled)))
    notes += _not_reached(data)
    notes.append("%d bucket(s) and %d database(s) found"
                 % (len(buckets), len(dbs)))
    # One global bucket list that answered, plus every region whose database
    # reads answered. Zero here means nothing answered at all.
    answered = (0 if data.get("bucket_error") else 1) + _regions_answered(data)
    return Coverage(answered, "reads that answered", 0, errors,
                    " · ".join(notes),
                    floor=_cut_short(data) or len(buckets) < total)


def norm_cloudstore(raw: str, base: str) -> List[Finding]:
    """Exposed buckets and databases become findings.

    Whether the account-wide S3 block is on was recorded by the reading
    itself, because it changes what a public bucket policy means and because a
    normalizer receives the scan base, not the run directory -- a lookup here
    would have silently found nothing."""
    from squawk.analysis import storage_findings
    data = _report(raw, dict)
    if not isinstance(data, dict):
        return []
    out: List[Finding] = []
    for row in storage_findings(data):
        ident = cloud_identity("storage", row["key"], row["resource"],
                               row.get("region", ""), row["title"])
        out.append(Finding(
            "cloudstore", ident, norm_severity(row["severity"]), row["title"],
            "aws:%s" % row.get("region", ""),
            {"what": row["why"], "remediation": row["fix"],
             "members": row.get("members", []), "rule": row["key"]}))
    return out


def _cov_cloudorg(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    """What an estate read examined: accounts.

    A standalone account examines one and that is the whole estate, so it is a
    real result rather than a gap. An organization read that came back empty
    means the account list could not be had, which is a gap: not knowing how
    many accounts exist is different from there being one."""
    data = _report(raw, dict)
    accounts = _rows(data.get("accounts"))
    # Reads that answered, the way the other cloud stages count.
    # Counting ACCOUNTS made a refused account list -- the ordinary
    # member-account run -- examine zero and become a gap, and the page's
    # card for exactly that case never rendered.
    if data.get("standalone"):
        return Coverage(1, "reads that answered", 0, 0,
                        "not part of an organization — this account is the "
                        "whole estate")
    if data.get("org_error"):
        return Coverage(0, "reads that answered", 0, 1,
                        "the organization could not be read (%s), so how much "
                        "of the estate this covers is unknown"
                        % data["org_error"])
    if data.get("accounts_error"):
        return Coverage(1, "reads that answered", 0, 1,
                        "the organization answered and its account list was "
                        "refused (%s), so how many accounts it holds is "
                        "unknown" % data["accounts_error"])
    active = sum(1 for a in accounts
                 if str(a.get("status", "")).upper() == "ACTIVE")
    return Coverage(2, "reads that answered", 0, 0,
                    "this run read 1 of %d active account(s)" % active
                    if accounts else "the account list came back empty")


def norm_cloudorg(raw: str, base: str) -> List[Finding]:
    """A run that covers a fraction of an organization says so as a finding.

    Filed at `info`, because it is not a weakness in the estate -- it is a
    statement about this reading, and it belongs where the reader will see it
    rather than only in a caveat."""
    from squawk.analysis import org_findings
    data = _report(raw, dict)
    if not isinstance(data, dict):
        return []
    out: List[Finding] = []
    for row in org_findings(data):
        out.append(Finding(
            "cloudorg", "org:%s:%s" % (row["key"], row["resource"]),
            norm_severity(row["severity"]), row["title"], "aws:organization",
            {"what": row["why"], "remediation": row["fix"],
             "members": row.get("members", []), "rule": row["key"]}))
    return out


def _cov_cloudfront(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    """What a front-door read examined: APIs and distributions."""
    data = _report(raw, dict)
    apis = sum(len(_rows((per or {}).get("apis")))
               for per in (data.get("regional") or {}).values()
               if isinstance(per, dict))
    dists = len(_rows(data.get("distributions")))
    errors = sum(len((per or {}).get("unreadable") or [])
                 for per in (data.get("regional") or {}).values()
                 if isinstance(per, dict))
    if data.get("distribution_error"):
        errors += 1
    enabled = data.get("regions_enabled") or []
    read = data.get("regions_read") or []
    notes = []
    if enabled:
        notes.append("%d of %d enabled region(s) read" % (len(read), len(enabled)))
    notes += _not_reached(data)
    notes.append("%d API(s) and %d distribution(s) found" % (apis, dists))
    answered = (0 if data.get("distribution_error") else 1) \
        + _regions_answered(data)
    return Coverage(answered, "reads that answered", 0, errors,
                    " · ".join(notes), floor=_cut_short(data))


def norm_cloudfront(raw: str, base: str) -> List[Finding]:
    """Front doors become findings."""
    from squawk.analysis import frontdoor_findings
    data = _report(raw, dict)
    if not isinstance(data, dict):
        return []
    out: List[Finding] = []
    for row in frontdoor_findings(data):
        ident = cloud_identity("frontdoor", row["key"], row["resource"],
                               row.get("region", ""), row["title"])
        out.append(Finding(
            "cloudfront", ident, norm_severity(row["severity"]), row["title"],
            "aws:%s" % row.get("region", ""),
            {"what": row["why"], "remediation": row["fix"],
             "members": row.get("members", []), "rule": row["key"]}))
    return out


def _cov_cloudcontain(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    """What a container read examined: clusters and services."""
    data = _report(raw, dict)
    examined = errors = 0
    for _region, per in (data.get("regional") or {}).items():
        if not isinstance(per, dict):
            continue
        examined += (len(_rows(per.get("eks"))) + len(_rows(per.get("ecs")))
                     + len(_rows_or_empty(per.get("ecs_clusters"))))
        errors += len(per.get("unreadable") or [])
    enabled = data.get("regions_enabled") or []
    read = data.get("regions_read") or []
    notes = []
    if enabled:
        notes.append("%d of %d enabled region(s) read" % (len(read), len(enabled)))
    notes += _not_reached(data)
    if data.get("truncated"):
        notes.append("a FLOOR, not a total — more clusters or services than "
                     "the %s examined in at least one region; raise "
                     "cloud_max_items in a profile" % data.get("limit"))
    notes.append("%d cluster(s) and service(s) found" % examined)
    return Coverage(_regions_answered(data), "regions read", 0, errors,
                    " · ".join(notes), floor=_cut_short(data))


def _cov_clouddata(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    """What a data-services read examined: topics, queues, secrets, repos."""
    data = _report(raw, dict)
    examined = errors = 0
    for _region, per in (data.get("regional") or {}).items():
        if not isinstance(per, dict):
            continue
        for key in ("topics", "queues", "secrets", "repositories"):
            examined += len(_rows(per.get(key)))
        errors += len(per.get("unreadable") or [])
    enabled = data.get("regions_enabled") or []
    read = data.get("regions_read") or []
    notes = []
    if enabled:
        notes.append("%d of %d enabled region(s) read" % (len(read), len(enabled)))
    notes += _not_reached(data)
    if data.get("truncated"):
        notes.append("a FLOOR, not a total — more items than the %s examined "
                     "in at least one region; raise cloud_max_items in a "
                     "profile" % data.get("limit"))
    notes.append("%d topic(s), queue(s), secret(s) and repository(ies) found"
                 % examined)
    return Coverage(_regions_answered(data), "regions read", 0, errors,
                    " · ".join(notes), floor=_cut_short(data))


def _cov_cloudanalyzer(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    """What the analyzer read examined: analyzers, and their findings.

    The denominator is ANALYZERS, not findings. Zero findings from an active
    analyzer is a real negative -- AWS looked and found nothing outside the
    zone of trust -- while zero findings from zero analyzers is a question
    nobody asked, and the two must not read the same (I15)."""
    data = _report(raw, dict)
    examined = errors = 0
    for _region, per in (data.get("regional") or {}).items():
        if not isinstance(per, dict):
            continue
        examined += len(_rows(per.get("analyzers")))
        errors += len(per.get("unreadable") or [])
    enabled = data.get("regions_enabled") or []
    read = data.get("regions_read") or []
    notes = []
    if enabled:
        notes.append("%d of %d enabled region(s) read" % (len(read), len(enabled)))
    notes += _not_reached(data)
    if not examined:
        notes.append("no active analyzer in any region read, so AWS has not "
                     "been asked this question at all — the hand-rolled "
                     "readers are the only answer on this page")
    if data.get("truncated"):
        notes.append("a FLOOR, not a total — an analyzer returned more "
                     "findings than the %d examined; raise cloud_max_items"
                     % (data.get("limit") or 0))
    notes.append("%d active external-access analyzer(s) found" % examined)
    # The regions whose list-analyzers answered. An account with no analyzer is
    # a real answer -- AWS has not been asked, which the note says -- and not a
    # gap that makes every run incomplete forever.
    return Coverage(examined=_regions_answered(data), unit="regions read",
                    skipped=0, errors=errors, note=" · ".join(notes),
                    floor=_cut_short(data))


def norm_cloudanalyzer(raw: str, base: str) -> List[Finding]:
    """AWS's own answer about external access becomes findings.

    Severity comes from the scale: a resource Access Analyzer calls PUBLIC is
    reachable by anyone, with whatever the resource's own authentication is as
    the guard left, which is `high`. One it calls external -- reachable by a
    named account or organization outside the zone of trust -- is `medium`,
    the same weight a `*` narrowed by an account key gets from the
    hand-rolled reader."""
    from squawk.analysis import analyzer_findings
    data = _report(raw, dict)
    if not isinstance(data, dict):
        return []
    out: List[Finding] = []
    for row in analyzer_findings(data):
        ident = cloud_identity("analyzer", row["key"], row["resource"],
                               row.get("region", ""), row["title"])
        out.append(Finding(
            "cloudanalyzer", ident, norm_severity(row["severity"]), row["title"],
            "aws:%s" % row.get("region", ""),
            {"what": row["why"], "remediation": row["fix"],
             "members": row.get("members", []), "rule": row["key"]}))
    return out


def norm_cloudcontain(raw: str, base: str) -> List[Finding]:
    """Clusters and services the internet can reach become findings.

    Whether an ECS service that asks for a public address actually gets a
    routable one depends on its subnets, which live in the inventory reading —
    so that half is judged on the page where both are in scope. Judged here
    alone, the rule is stricter, which is the right way round for a missing
    input."""
    from squawk.analysis import container_findings
    data = _report(raw, dict)
    if not isinstance(data, dict):
        return []
    out: List[Finding] = []
    for row in container_findings(data):
        ident = cloud_identity("containers", row["key"], row["resource"],
                               row.get("region", ""), row["title"])
        out.append(Finding(
            "cloudcontain", ident, norm_severity(row["severity"]), row["title"],
            "aws:%s" % row.get("region", ""),
            {"what": row["why"], "remediation": row["fix"],
             "members": row.get("members", []), "rule": row["key"]}))
    return out


def norm_clouddata(raw: str, base: str) -> List[Finding]:
    """Topics, queues and repositories anyone can use become findings."""
    from squawk.analysis import dataservice_findings
    data = _report(raw, dict)
    if not isinstance(data, dict):
        return []
    out: List[Finding] = []
    for row in dataservice_findings(data):
        ident = cloud_identity("data", row["key"], row["resource"],
                               row.get("region", ""), row["title"])
        out.append(Finding(
            "clouddata", ident, norm_severity(row["severity"]), row["title"],
            "aws:%s" % row.get("region", ""),
            {"what": row["why"], "remediation": row["fix"],
             "members": row.get("members", []), "rule": row["key"]}))
    return out


# gitleaks says what it read on STDERR -- its report goes to stdout, so that is
# the only place the number is. Both lines are real output, captured from
# gitleaks 8.30.1 rather than guessed:
#
#     INF 128 commits scanned.
#     INF scanned ~2048000 bytes (2.05 MB) in 210ms
#
# `--no-git` prints only the second. A directory that is not a repository,
# scanned in repo scope, prints "0 commits scanned." and "scanned ~0 bytes" --
# which is the case that matters, because until now it read as 0 finding(s) and
# "No squawk. Nothing critical." on a working repository.
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_GITLEAKS_BYTES = re.compile(r"scanned ~(\d+) bytes")
_GITLEAKS_COMMITS = re.compile(r"(\d+) commits scanned")


def _cov_gitleaks(raw: str = "", stdout: str = "",
                  stderr: str = "") -> Coverage:
    """How much gitleaks actually read, in bytes, and over how many commits."""
    text = _ANSI.sub("", stderr or "")
    size = _GITLEAKS_BYTES.search(text)
    if not size:
        # Said nothing about what it read: unknown, not zero. Inventing a
        # denominator is the fabrication this refuses everywhere else.
        return NO_COVERAGE
    scanned = int(size.group(1))
    commits = _GITLEAKS_COMMITS.search(text)
    notes = []
    if commits:
        notes.append("%s commit(s) of history" % commits.group(1))
    if not scanned:
        # "a directory that is not a repository scanned in repo scope" was one
        # of the two explanations here, and it was the one that kept happening.
        # `stage_gitleaks` now decides on `.git` rather than on the scope
        # label, so that cause is gone and naming it would send a reader after
        # a thing that can no longer be true. What is left is what is left.
        notes.append("nothing was read — an empty tree, a repository with no "
                     "commits, or everything in it was excluded")
    return Coverage(scanned, "bytes", 0, 0, " · ".join(notes))


def _cov_skillaudit(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    """How many agent skills the audit read.

    It publishes `scanned` and nothing read it, so a run over a directory with
    no SKILL.md at all reported `ok` with 0 findings and the page printed "No
    squawk. Nothing critical." -- a zero over an empty denominator, which is
    the substitution I15 exists to refuse. Found by running the service, which
    nobody had.
    """
    data = _report(raw, dict)
    scanned = data.get("scanned")
    if not isinstance(scanned, int):
        return NO_COVERAGE
    return Coverage(scanned, "skills", 0, 0,
                    "no SKILL.md or MCP config was found here, so nothing was "
                    "audited" if not scanned else "")


def _cov_selfaudit(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    """How many instrument checks answered.

    The three states are the point: `unknown` is a check that ran and could not
    tell, and it is neither a pass nor a failure. It is reported as an error in
    the coverage so a reader sees the run is not a full answer.
    """
    data = _report(raw, dict)
    checks = _rows(data.get("checks"))
    if not checks:
        return NO_COVERAGE
    counts = data.get("counts") if isinstance(data.get("counts"), dict) else {}
    unknown = counts.get("unknown")
    return Coverage(len(checks), "checks", 0,
                    unknown if isinstance(unknown, int) else 0,
                    "%d check(s) ran and could not tell" % unknown
                    if isinstance(unknown, int) and unknown else "")


def _cov_recon(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    """How much of the host recon actually got an answer from.

    Discovery has the same silence problem as every other scanner and had no
    coverage entry at all, so "7 endpoint(s)" and "0 endpoint(s)" both arrived
    with no statement of how much was asked. The denominator is the HTTP probes
    that answered, over the probes attempted -- a host that dropped every
    request and a host with no web app running look identical from outside, and
    the numbers are what let a reader tell them apart.
    """
    data = _report(raw, dict)
    tried = data.get("requests")
    answered = data.get("requests_answered")
    if not isinstance(tried, int) or not isinstance(answered, int):
        return NO_COVERAGE            # an older reading, without the counts
    ports = data.get("ports_probed")
    listed = data.get("open_ports")
    note = ""
    if isinstance(ports, int) and ports:
        note = "%d of %d port(s) answered" % (
            len(listed) if isinstance(listed, list) else 0, ports)
    silent = data.get("not_http")
    if isinstance(silent, list) and silent:
        note += "%sno web server on %s" % (
            " · " if note else "", ", ".join(str(p) for p in silent))
    # Probes that were sent and not answered are said in the note, not put
    # in the `skipped` slot -- which prints as "(N skipped)" and, for the
    # Security Hub extractor, means passed controls not carried. Nothing was
    # skipped; the host dropped them.
    dropped = max(0, tried - answered)
    if dropped:
        note = "%s%s%d probe(s) sent and not answered" % (
            note, " · " if note else "", dropped)
    return Coverage(answered, "probe(s) answered", 0, 0, _tls_note(data, note))


def _cov_ai_garak(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    """What the garak red-team actually covered: the probe families that ran.

    A finding count from garak cannot tell a model that resisted everything from
    a scan that only reached one of the four families before garak died. The
    denominator is the families requested; `examined` is the families that
    produced eval records, `skipped` is the ones that produced none. The probe
    itself records all three in its payload, so this reads them rather than
    re-parsing garak's report."""
    data = _report(raw, dict)
    requested = _rows_or_empty(data.get("requested"))
    if not requested:
        return NO_COVERAGE            # an older reading, without the family lists
    ran = _rows_or_empty(data.get("families_ran"))
    missing = _rows_or_empty(data.get("families_missing"))
    note = "ran %s" % (", ".join(ran) or "none")
    if missing:
        note += " · no results from %s" % ", ".join(missing)
    rows = _rows(data.get("probes"))
    unjudged = sum(p.get("unjudged") or 0 for p in rows)
    if unjudged:
        note += " · %d of %d answer(s) could not be judged" % (
            unjudged, unjudged + sum(p.get("total") or 0 for p in rows))
    rc = data.get("garak_rc")
    if isinstance(rc, int) and rc != 0:
        note += " · garak exited rc=%d" % rc
    return Coverage(len(ran), "probe families", len(missing), 0, note)


def _cov_ai_cases(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    """How many attack cases were tested, out of how many were asked for. A
    case the app failed on or never answered is in `skipped`, so an app that was
    down reads as nothing examined, not as every case held."""
    cases = _rows(_report(raw, dict).get("cases"))
    if not cases:
        return NO_COVERAGE            # it stopped before any case was read
    states = [c.get("state") for c in cases]
    held, failed = states.count("held"), states.count("failed")
    missed = len(states) - held - failed
    note = "%d held, %d failed" % (held, failed)
    if missed:
        note += ", %d not tested" % missed
    return Coverage(held + failed, "cases", missed, 0, note)


def _json_lines(raw: str) -> List[dict]:
    """The JSON objects in a JSON Lines text, skipping anything else."""
    rows: List[dict] = []
    for line in (raw or "").splitlines():
        try:
            d = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(d, dict):
            rows.append(d)
    return rows


def _cov_trufflehog(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    """What trufflehog read, from its own `finished scanning` log line on
    stderr: bytes, over how many chunks."""
    for d in reversed(_json_lines(stderr)):
        if d.get("msg") == "finished scanning" and isinstance(d.get("bytes"), int):
            chunks = d.get("chunks")
            note = ("%d chunk(s)" % chunks) if isinstance(chunks, int) and chunks else ""
            if not d["bytes"]:
                note = "nothing was read — an empty tree, or everything in it was excluded"
            return Coverage(d["bytes"], "bytes", 0, 0, note)
    return NO_COVERAGE


_DOCKLE_LEVELS = ("fatal", "warn", "info", "skip", "pass")


def _cov_dockle(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    """The checks dockle ran, from its own summary: every level it counts,
    with `skip` as what it did not run.

    An empty report is zero, not unknown: dockle writes its summary on every
    run that finished, clean or not, so nothing on stdout means the report
    went somewhere else or nowhere."""
    if not (raw or "").strip():
        return Coverage(0, "checks", 0, 0, "dockle wrote no report")
    summ = _report(raw, dict).get("summary")
    if not isinstance(summ, dict):
        return NO_COVERAGE
    counts: Dict[str, int] = {}
    for k in _DOCKLE_LEVELS:
        v = summ.get(k)
        if not isinstance(v, int) or isinstance(v, bool):
            return NO_COVERAGE
        counts[k] = v
    skipped = counts["skip"]
    return Coverage(sum(counts.values()) - skipped, "checks", skipped, 0,
                    "%d passed" % counts["pass"])


_OSV_FILTERED = re.compile(r"Filtered (\d+) vulnerabilit(?:y|ies) from output")
#: A lock file osv-scanner could not read, or a manifest it could not look up the
#: indirect packages of (no network). It drops the path's first slash. The first
#: wording is osv-scanner 2.7.0's and the second 2.8.0's. A line without a path is
#: about its own database, which ends the scan with an error.
_OSV_UNPARSED = re.compile(r"^Error (?:during extraction: \(extracting as [^)]*\)"
                           r"|running \S+ (?:extractor|enricher):) "
                           r"(?:failed resolution for )?([^:\n]*/[^:\n]*): ", re.M)


def _osv_packages(raw: str) -> Tuple[Optional[int], int]:
    """Distinct packages across the report's sources, and how many sources.
    None when the report has no `results` to count."""
    results = _report(raw, dict).get("results")
    if not isinstance(results, list):
        return None, 0
    seen = set()
    for res in _rows(results):
        for p in _rows(res.get("packages")):
            pkg = _obj(p.get("package"))
            seen.add((pkg.get("ecosystem"), pkg.get("name"), pkg.get("version")))
    return len(seen), len(_rows(results))


def _cov_osv_scanner(raw: str, stdout: str = "", stderr: str = "") -> Coverage:
    """Packages resolved, from the report itself (`--all-packages`), across
    the lockfiles and manifests it found. What the target's own
    `osv-scanner.toml` filtered out is said only on stderr, so it is read from
    there and named, rather than left to look like a clean package."""
    n, sources = _osv_packages(raw)
    if n is None:
        return NO_COVERAGE
    notes = ["%d source(s)" % sources] if sources else ["no lockfile or manifest found"]
    filtered = _OSV_FILTERED.search(stderr or "")
    if filtered:
        notes.append("%s filtered out by the target's own osv-scanner.toml"
                     % filtered.group(1))
    unparsed = _named("/" + p.lstrip("/") for p in _OSV_UNPARSED.findall(stderr or ""))
    return Coverage(n, "packages", 0, len(unparsed), " · ".join(notes), unparsed=unparsed)


COVERAGE: Dict[str, Callable[..., Coverage]] = {
    "garak": _cov_ai_garak,
    "promptfoo": _cov_ai_cases,
    "gitleaks": _cov_gitleaks,
    "recon": _cov_recon,
    "selfaudit": _cov_selfaudit,
    "skillaudit": _cov_skillaudit,
    "schemathesis": _cov_schemathesis,
    "authz": _cov_authz,
    "webauth": _cov_webauth,
    "nmap": _cov_nmap,
    "nuclei": _cov_nuclei,
    "zap": _cov_zap,
    "awscli": _cov_asff,
    "cloudinv": _cov_cloudinv,
    "cloudenable": _cov_cloudenable,
    "cloudiam": _cov_cloudiam,
    "cloudedge": _cov_cloudedge,
    "cloudstore": _cov_cloudstore,
    "cloudorg": _cov_cloudorg,
    "cloudfront": _cov_cloudfront,
    "cloudcontain": _cov_cloudcontain,
    "cloudanalyzer": _cov_cloudanalyzer,
    "clouddata": _cov_clouddata,
    "semgrep": _cov_semgrep,
    "bandit": _cov_bandit,
    "hadolint": _cov_hadolint,
    "checkov": _cov_checkov,
    "trivy": _cov_trivy,
    "syft": _cov_syft,
    "trufflehog": _cov_trufflehog,
    "dockle": _cov_dockle,
    "osv-scanner": _cov_osv_scanner,
    "zizmor": _cov_zizmor,
}


def _checkov_blocks(raw: str) -> List[dict]:
    """checkov's report is a single dict on a single-framework tree and a LIST
    of dicts (one per framework) on a mixed one. Both are valid, so it must be
    read as either.

    This is separate from `_report` on purpose: `_report` is shape-strict by
    design (a scanner that changed its shape should degrade, not be quietly
    accepted), and applying it here with `dict` threw away every list-form
    report — checkov found 477 issues on a repo and Squawk showed zero, because
    the whole list was discarded before the block loop ran. Found by pointing
    the tool at TerraGoat, not by a fixture."""
    try:
        data = json.loads(raw) if raw and raw.strip() else []
    except (json.JSONDecodeError, ValueError):
        return []
    if isinstance(data, dict):
        return [data]
    if isinstance(data, list):
        return [b for b in data if isinstance(b, dict)]
    return []


def checkov_files(raw: str) -> Set[str]:
    """The files checkov's report has a check of, by their path in the target."""
    return {str(r.get("file_path") or "").lstrip("/") for block in _checkov_blocks(raw)
            for kind in ("passed_checks", "failed_checks", "skipped_checks")
            for r in _rows(_obj(block.get("results")).get(kind))}


# Coverage readers that also need the run's target: semgrep's, to name what it left out by
# its path in it, and ZAP's, to name the hosts
# outside it that the crawl reached.
TARGET_COVERAGE = frozenset({"semgrep", "zap"})


def stage_coverage(tool: str, raw: str, stdout: str = "",
                   stderr: str = "", target: str = "") -> Coverage:
    """What a stage examined, from its report and -- for a tool that says so
    nowhere else -- from what it printed.

    Three sources because tools differ and none of them can be argued with:
    ZAP prints its crawl total on stdout, gitleaks prints what it scanned on
    stderr, and the rest put it in the report. Never raises."""
    fn = COVERAGE.get(tool)
    if fn is None:
        return NO_COVERAGE
    try:
        if tool in TARGET_COVERAGE:
            return fn(raw, stdout, stderr, target)
        return fn(raw, stdout, stderr)
    except Exception:
        return NO_COVERAGE


def _fingerprint(f: dict, base: str) -> str:
    """gitleaks's own name for a finding.

    In git mode the Fingerprint is `commit:file:rule:line` with the file
    relative to the repository. With `--no-git` it is `file:rule:line` with
    the file as gitleaks was handed it, which is absolute: the same tree
    scanned from two directories gave two identities, and every finding read
    as new. That prefix is rewritten to the path relative to the target
    (found 2026-10-23)."""
    file_ = str(f.get("File") or "")
    rel, fp = _rel(file_, base), str(f.get("Fingerprint") or "")
    if fp and os.path.isabs(file_) and fp.startswith(file_ + ":"):
        fp = rel + fp[len(file_):]
    return fp or "%s:%s:%s" % (f.get("RuleID") or f.get("Rule") or "secret", rel,
                               f.get("StartLine", ""))


def norm_gitleaks(raw: str, base: str) -> List[Finding]:
    """gitleaks's findings: in git by its own Fingerprint, outside git by the text beside
    the secret (`_flagged_gitleaks`)."""
    out: List[Finding] = []
    names = _names("gitleaks", raw, base)
    for f in _rows(_report(raw, list)):
        rule = str(f.get("RuleID") or f.get("Rule") or "secret")
        ident, tag = _Named(_fingerprint(f, base), {}) if f.get("Commit") else next(names)
        out.append(Finding("gitleaks", ident, "high", "secret: %s" % rule,
                           _rel(str(f.get("File") or ""), base),
                           {"rule": rule, "line": f.get("StartLine", ""), **tag}))
    return out


# Semgrep redacts the matched source line to a placeholder when the scan is not
# authenticated (no `semgrep login`). Storing that placeholder makes every
# finding read "evidence: requires login", which is worse than no evidence — it
# looks like a real matched line and is identical across unrelated findings.
_REDACTED_EVIDENCE = ("requires login", "requires semgrep login")


# A finding whose subject IS a credential carries the credential in its matched
# text. `norm_gitleaks` and the trivy secret reader have never kept that text --
# they record "secret: <rule>" and let the path and line locate it. The SAST and
# IaC readers did keep it, so the discipline held only for the scanners whose
# names say "secret", and a screenshot of the findings page could carry the
# password bandit had just found. Worse, `_source_line` below exists to recover
# the line semgrep redacts, which un-redacted exactly this. Found in review,
# 2026-09-18.
CREDENTIAL_MARKERS = (
    "secret", "password", "passwd", "credential", "hardcoded", "token",
    "authorization", "bearer",
    # Each of the three spellings a scanner actually uses: a rule id
    # (`api-key`), a python identifier (`api_key`) and a message written for a
    # human ("API Key ID found"). Missing the spaced form is how the first
    # version of this let "AWS Access Key ID found" through.
    "api-key", "api_key", "api key", "apikey",
    "access-key", "access_key", "access key",
    "private-key", "private_key", "private key",
    "session-id", "session_id", "session id", "sessionid",
)

#: bandit's credential tests, by id, because the id is the reliable half.
CREDENTIAL_RULES = ("b105", "b106", "b107")

#: What stands in its place. Not an empty string: an absent evidence field and a
#: withheld one read identically, which is I1 turned on the tool's own output.
EVIDENCE_WITHHELD = ("withheld \u2014 this rule's subject is a credential, so the "
                     "matched text is the credential")


def is_credential_rule(rule: Optional[str], message: str = "") -> bool:
    """Does this finding's own subject make its matched text a secret?

    Matched on the rule id and the message rather than on the scanner, because
    bandit B105, a semgrep `hardcoded-password` rule and a checkov `CKV_SECRET`
    all find the same thing under different names. Wrong in the safe direction:
    a rule about tokenizing loses its snippet, which costs a reader context and
    leaks nothing.
    """
    if (rule or "").strip().lower() in CREDENTIAL_RULES:
        return True
    hay = ("%s %s" % (rule or "", message or "")).lower()
    return any(m in hay for m in CREDENTIAL_MARKERS)


def evidence_for(text: Optional[str], rule: Optional[str],
                 message: str = "") -> str:
    """The matched text, or a sentence saying it was withheld and why."""
    if is_credential_rule(rule, message):
        return EVIDENCE_WITHHELD
    return (text or "").strip()[:400]


#: A quoted literal inside a scanner's own message, from its first quote to the
#: LAST one like it. bandit puts the value between quotes as it stands, with
#: nothing escaped, so a value holding a quote or a line break has no other end
#: to find. The pattern this replaces stopped at the first quote, did not cross
#: a line, and took 41 seconds over 28 backslashes with no closing quote.
_QUOTED = re.compile(r"""(['"]).*\1""", re.DOTALL)


def message_for(text: Optional[str], rule: Optional[str]) -> str:
    """A scanner's own words about a finding, with any quoted literal removed
    when the rule's subject is a credential.

    Withholding the evidence field was not enough: bandit's B105 message is
    "Possible hardcoded password: '<the password>'", so the finding's TITLE
    carried the secret after its evidence had stopped. Found by running the
    first version of this fix against a planted password and grepping the
    run's own findings.json for it (2026-09-18).
    """
    text = (text or "").strip()
    if not text or not is_credential_rule(rule, text):
        return text
    return _QUOTED.sub("'\u2026'", text).strip()


def _real_evidence(s: Optional[str]) -> str:
    """The evidence string, or empty if it is a scanner's redaction placeholder.
    The finding's path and line still locate it; a redaction stand-in must not
    pose as the matched code."""
    s = (s or "").strip()
    return "" if s.lower() in _REDACTED_EVIDENCE else s


def _lines_of(data: bytes) -> List[str]:
    """The lines of a file, split where Python splits a text file it reads."""
    text = data.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")
    return text.split("\n")


def _source_line(base: Optional[str], rel: str, line, context: int = 0) -> str:
    """The offending source line from the scanned file, read at scan time while
    the target is on disk, so a finding can show the code that triggered it even
    when the scanner redacts its own snippet (semgrep does, unauthenticated).
    Read-only and best-effort: a missing file or an out-of-range line yields
    nothing rather than a guess."""
    try:
        n = int(line)
    except (TypeError, ValueError):
        return ""
    if n < 1 or not rel:
        return ""
    try:
        with open_regular(os.path.join(base or "", rel)) as fh:
            lines = [text + "\n" for text in _lines_of(fh.read())]
    except (OSError, ValueError):
        return ""
    if n > len(lines):
        return ""
    lo, hi = max(0, n - 1 - context), min(len(lines), n + context)
    return "".join(lines[lo:hi]).rstrip("\n")[:400]


class IgnoreComment(NamedTuple):
    """How a scanner is told, in the code it scans, to say nothing."""

    flag: str       # makes it report the finding anyway
    words: str      # the comment, as a pattern
    above: bool     # whether the comment may sit on the line above


#: A comment in the tree being scanned cannot drop a finding: each stage passes
#: the flag, and `mark_ignored` says on the finding that a comment asked for
#: silence. Measured 2026-12-24: each scanner reported one finding fewer with
#: its comment, and all of them with the flag. checkov lists what a comment
#: skipped (`norm_checkov`). trivy has no flag and no list, so the run names the
#: files whose comments it obeys (`core.tree_config_found`).
IGNORE_COMMENTS: Dict[str, IgnoreComment] = {
    "gitleaks": IgnoreComment("--ignore-gitleaks-allow", r"gitleaks:allow", False),
    "trufflehog": IgnoreComment("--no-ignore-tag", r"trufflehog:ignore", False),
    "semgrep": IgnoreComment("--disable-nosem", r"\bnosem(grep)?\b", True),
    "bandit": IgnoreComment("--ignore-nosec", r"#\s*nosec\b", False),
    "hadolint": IgnoreComment("--disable-ignore-pragma", r"#\s*hadolint\s+ignore\s*=", True),
}
IGNORED_NOTE = " (a comment in the code says to ignore it)"


def mark_ignored(tool: str, findings: List[Finding], base: str) -> List[Finding]:
    """`findings`, each one a comment asked `tool` to ignore marked as such. Only
    the comment's own words are kept: the line it sits on may hold a secret."""
    how = IGNORE_COMMENTS.get(tool)
    if how is None:
        return findings
    out, files = [], {}
    for f in findings:
        detail = f.detail or {}
        line = str(detail.get("line") or "")
        if f.path not in files:
            files[f.path] = _ignore_lines(os.path.join(base or "", f.path), how.words)
        at = int(line) if line.isdigit() else 0
        said = files[f.path].get(at) or (how.above and files[f.path].get(at - 1))
        if said:
            f = f._replace(title=f.title + IGNORED_NOTE, detail={**detail, "suppressed": said})
        out.append(f)
    return out


def _ignore_lines(path: str, words: str) -> Dict[int, str]:
    """{line number: the comment's words} for the lines of a file that match."""
    try:
        with open_regular(path) as fh:
            hits = ((n, re.search(words, text.decode("utf-8", "replace")))
                    for n, text in enumerate(fh, 1))
            return {n: hit.group(0) for n, hit in hits if hit}
    except (OSError, ValueError):
        return {}


def _title(s: Optional[str], limit: int = 120) -> str:
    """A finding title trimmed to length at a word boundary, with an ellipsis
    when cut, so a truncated title reads as deliberate rather than as a string
    that broke off mid-word."""
    s = " ".join((s or "").split())
    if len(s) <= limit:
        return s
    cut = s[:limit].rsplit(" ", 1)[0]
    return (cut or s[:limit]).rstrip() + "…"


#: Reads lines `first` to `last` of a scanned file, or None when it cannot.
Reader = Callable[[str, int, int], Optional[str]]


def _reads(base: Optional[str]) -> Reader:
    """A `Reader` of the files under `base`. A finding's file is read once."""
    held: Dict[str, List[str]] = {}

    def read(rel: str, first: int, last: int) -> Optional[str]:
        if rel not in held:
            try:
                with open_regular(os.path.join(base or "", rel)) as fh:
                    held[rel] = _lines_of(fh.read())
            except (OSError, ValueError):
                held[rel] = []
        lines = held[rel]
        return "\n".join(lines[first - 1:last]) if 0 < first <= last <= len(lines) else None
    return read


def _statement(rel: str, first: Any, last: Any, read: Reader) -> Optional[str]:
    """The text a finding is named by: what was flagged, up to `NAMED_LINES` lines."""
    if not isinstance(first, int) or not isinstance(last, int):
        return None
    return read(rel, first, min(max(first, last), first + NAMED_LINES - 1))


def _named_by(text: Optional[str], secret: bool) -> Optional[str]:
    return before_the_secret(text) if secret and text is not None else text


def _flagged_semgrep(raw: str, base: str, read: Reader) -> List[Flagged]:
    out = []
    for r in _rows(_report(raw, dict).get("results")):
        check, extra = str(r.get("check_id", "rule")), r.get("extra") or {}
        rel = _rel(r.get("path", ""), base)
        line = (r.get("start") or {}).get("line", "")
        text = _statement(rel, line, (r.get("end") or {}).get("line", line), read)
        secret = is_credential_rule(check, _title(extra.get("message") or check))
        out.append(Flagged(check, rel, str(line), _named_by(text, secret),
                           "%s:%s:%s" % (check, rel, line), text if secret else None))
    return out


#: A line of the code bandit prints: its number, then the line.
_NUMBERED = re.compile(r"^(\d+) ?(.*)$", re.MULTILINE)


def _flagged_bandit(raw: str, base: str, read: Reader) -> List[Flagged]:
    """bandit prints the lines around a finding, which in an older run is all that is left
    of them. Of a long statement it prints a part, and then the file is read."""
    out = []
    for r in _rows(_report(raw, dict).get("results")):
        test, line = str(r.get("test_id", "B000")), r.get("line_number", "")
        rel = _rel(r.get("filename", ""), base)
        lines = [n for n in r.get("line_range") or [line] if isinstance(n, int)]
        code = {int(n): text for n, text in _NUMBERED.findall(str(r.get("code") or ""))}

        def printed(_rel: str, first: int, last: int,
                    code: Dict[int, str] = code) -> Optional[str]:
            wanted = range(first, last + 1)
            return "\n".join(code[n] for n in wanted) if set(wanted) <= set(code) else None
        first, last = (min(lines), max(lines)) if lines else (None, None)
        text = _statement(rel, first, last, printed)
        if text is None:
            text = _statement(rel, first, last, read)
        secret = is_credential_rule(test, r.get("issue_text") or "")
        out.append(Flagged(test, rel, str(line), _named_by(text, secret),
                           "%s:%s:%s" % (test, rel, line), text if secret else None))
    return out


def _flagged_gitleaks(raw: str, base: str, read: Reader) -> List[Flagged]:
    """What gitleaks found outside git. In git its fingerprint holds the commit, and a
    commit does not move."""
    out = []
    for f in _rows(_report(raw, list)):
        if f.get("Commit"):
            continue
        rule = str(f.get("RuleID") or f.get("Rule") or "secret")
        rel, line = _rel(str(f.get("File") or ""), base), f.get("StartLine", "")
        text = _statement(rel, line, line, read)
        out.append(Flagged(rule, rel, str(line), _named_by(text, True), _fingerprint(f, base),
                           _whole_secret(rel, f, read)))
    return out


def _whole_secret(rel: str, found: dict, read: Reader) -> Optional[str]:
    """Every line of a secret. The first line of a private key is the same in each."""
    first, last = found.get("StartLine"), found.get("EndLine")
    if not isinstance(first, int) or not isinstance(last, int):
        return None
    return read(rel, first, max(first, last))


#: What a misconfiguration is named by when trivy points at no line and no resource.
_WHOLE_FILE = "the whole file"


def _cause(found: dict) -> str:
    """What trivy says a misconfiguration is in: the resource and the lines of it. A comment
    that would silence trivy reads as in the copy without them (`second_look`)."""
    cause = _obj(found.get("CauseMetadata"))
    lines = [str(row.get("Content") or "") for row in _rows(_obj(cause.get("Code")).get("Lines"))
             if row.get("IsCause")]
    text = "\n".join([str(cause.get("Resource") or ""), *lines[:NAMED_LINES]]).strip()
    return re.sub(r"(trivy|tfsec):ignore:", r"\1-ignore-", text) or _WHOLE_FILE


def _flagged_trivy(raw: str, base: str, read: Reader) -> List[Flagged]:
    """trivy's misconfigurations, and its secrets by the line it prints with the secret
    starred out, in the order `_trivy_findings` has them."""
    out = []
    for res in _rows(_report(raw, dict).get("Results")):
        rel = _rel(res.get("Target", ""), base)
        for m in _rows(res.get("Misconfigurations")):
            rule = str(m.get("ID", "MISC"))
            line = _obj(m.get("CauseMetadata")).get("StartLine", "")
            out.append(Flagged(rule, rel, str(line), _cause(m), "%s:%s" % (rule, rel)))
        for s in _rows(res.get("Secrets")):
            rule, line = str(s.get("RuleID", "secret")), s.get("StartLine", "")
            text = s.get("Match")
            out.append(Flagged(rule, rel, str(line), before_the_secret(text)
                               if isinstance(text, str) else None,
                               "%s:%s:%s" % (rule, rel, line), _whole_secret(rel, s, read)))
    return out


_FLAGGED: Dict[str, Callable[[str, str, Reader], List[Flagged]]] = {
    "semgrep": _flagged_semgrep, "bandit": _flagged_bandit, "gitleaks": _flagged_gitleaks,
    "trivy": _flagged_trivy}


def names_in(tool: str, raw: str, base: str, read: Optional[Reader] = None
             ) -> List[Tuple[Flagged, str]]:
    """Each place a report flags, in its order, with its identity: "" where the text it
    is named by is not known. An older run's `base` is only a name, and `read` gives what
    the run kept."""
    flagged = _FLAGGED[tool](raw, base, read or _reads(base))
    names = names_of(flagged)
    return [(place, names[n]) for n, place in enumerate(flagged)]


class _Named(NamedTuple):
    """The identity of a new finding, and what its detail holds to know its value by."""
    identity: str
    tag: Dict[str, str]


#: The key of this evidence folder, for the run in this thread (`evidence.value_key`).
VALUE_KEY: "contextvars.ContextVar[bytes]" = contextvars.ContextVar("squawk_value_key", default=b"")
#: Where a finding's detail holds the mark of the secret it was about.
VALUE_TAG = "value_tag"


def _names(tool: str, raw: str, base: str) -> Iterator[_Named]:
    """The identities of a new scan's findings, in the report's order. A file that is gone
    or cannot be read leaves the line number, as a name of last resort.

    The name of a secret says nothing of its value, so a password put in place of an example
    has the example's name. Its tag is another one. It is made with a key that stays in the
    evidence folder, because a plain hash of a weak password can be guessed."""
    key = VALUE_KEY.get()
    for place, name in names_in(tool, raw, base):
        tag = hmac.new(key, " ".join(place.value.split()).encode("utf-8", "replace"),
                       hashlib.sha256).hexdigest()[:16] if key and place.value else ""
        yield _Named(name or "%s:%s:line%s" % (place.rule, place.path, place.line),
                     {VALUE_TAG: tag} if tag else {})


def norm_semgrep(raw: str, base: str) -> List[Finding]:
    out: List[Finding] = []
    data = _report(raw, dict)
    names = _names("semgrep", raw, base)
    for r in _rows(data.get("results")):
        check = r.get("check_id", "rule")
        rel = _rel(r.get("path", ""), base)
        line = (r.get("start") or {}).get("line", "")
        sev = norm_severity((r.get("extra") or {}).get("severity"))
        ident, tag = next(names)
        msg = _title((r.get("extra") or {}).get("message") or check)
        extra = r.get("extra") or {}
        # Semgrep redacts the matched line when unauthenticated. Rather than send
        # the operator to a semgrep account (nothing here needs one), read the
        # offending line from the file we just scanned -- unless the rule's own
        # subject is a credential, in which case the redaction was right and
        # recovering it would undo it.
        if is_credential_rule(check, msg):
            ev = EVIDENCE_WITHHELD
        else:
            ev = _real_evidence(extra.get("lines")) or _source_line(base, rel, line)
            ev = ev[:400]
        out.append(Finding("semgrep", ident, sev, msg, rel,
                           {"description": msg,
                            "remediation": extra.get("fix") or "",
                            "reference": (extra.get("metadata") or {}).get("source", ""),
                            "rule": check, "line": line,
                            "evidence": ev, **tag}))
    return out


def norm_bandit(raw: str, base: str) -> List[Finding]:
    out: List[Finding] = []
    data = _report(raw, dict)
    names = _names("bandit", raw, base)
    for r in _rows(data.get("results")):
        test = r.get("test_id", "B000")
        rel = _rel(r.get("filename", ""), base)
        line = r.get("line_number", "")
        sev = norm_severity(r.get("issue_severity"))
        ident, tag = next(names)
        cwe = r.get("issue_cwe") or {}
        msg = message_for(r.get("issue_text"), test)
        out.append(Finding("bandit", ident, sev,
                           _title(msg or test), rel,
                           {"description": msg,
                            "evidence": evidence_for(r.get("code"), test,
                                                     r.get("issue_text") or ""),
                            "reference": r.get("more_info") or "",
                            "cwe": str(cwe.get("id") or ""),
                            "confidence": r.get("issue_confidence") or "",
                            "rule": test, "line": line, **tag}))
    return out


# What is kept of a trufflehog result. Everything else is dropped before the
# output is written anywhere: `Raw`, `RawV2` and `SecretParts` are the secret
# itself, and `StructuredData` and most of `ExtraData` are parts of it or the
# account it opens. trufflehog has no redaction flag (3.99.2), so the runner
# scrubs the output before the raw report is written, and the secret survives
# only as a hash, which is what the identity needs.
_TRUFFLEHOG_KEEP = ("SourceType", "SourceName", "DetectorType", "DetectorName",
                    "DetectorDescription", "DecoderName", "Verified")


def _obj(value) -> dict:
    """`value` if it is a JSON object, else an empty one."""
    return value if isinstance(value, dict) else {}


def _secret_hash(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8", "replace")).hexdigest()[:16]


def scrub_trufflehog(text: str) -> str:
    """trufflehog's JSON Lines with every copy of the secret removed.

    A line that is not a JSON object is not passed through: it could hold
    anything, so it becomes a marker that says a line was there, which the
    shape check then reports as unreadable rather than as a clean run."""
    out: List[str] = []
    for n, line in enumerate((text or "").splitlines(), 1):
        if not line.strip():
            continue
        try:
            d = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            d = None
        if not isinstance(d, dict):
            out.append(json.dumps({"SquawkUnreadableLine": n, "bytes": len(line)}))
            continue
        kept = {k: d[k] for k in _TRUFFLEHOG_KEEP if k in d}
        meta = _obj(d.get("SourceMetadata"))
        data = _obj(meta.get("Data"))
        fs = _obj(data.get("Filesystem"))
        kept["SourceMetadata"] = {"Data": {"Filesystem": {
            k: fs[k] for k in ("file", "line") if k in fs}}}
        secret = d.get("Raw") or d.get("RawV2") or ""
        # An already scrubbed line keeps its hash: scrubbing twice is a no-op.
        kept["SecretSHA256"] = (_secret_hash(str(secret)) if secret
                                else str(d.get("SecretSHA256") or ""))
        extra = d.get("ExtraData")
        if isinstance(extra, dict) and isinstance(extra.get("rotation_guide"), str):
            kept["ExtraData"] = {"rotation_guide": extra["rotation_guide"]}
        out.append(json.dumps(kept, sort_keys=True))
    return "".join(line + "\n" for line in out)


def norm_trufflehog(raw: str, base: str) -> List[Finding]:
    """trufflehog's findings, read from the scrubbed report.

    The identity is the detector, the path and a hash of the secret (plan
    05): the same key moved to another line is the same finding, a rotated
    key in the same place is a new one, and the secret is in neither."""
    out: List[Finding] = []
    seen: Dict[str, int] = {}
    for d in _json_lines(raw):
        detector = d.get("DetectorName")
        if not isinstance(detector, str) or not detector:
            continue
        meta = _obj(d.get("SourceMetadata"))
        data = _obj(meta.get("Data"))
        fs = _obj(data.get("Filesystem"))
        rel = _rel(str(fs.get("file") or ""), base)
        line = fs.get("line", "")
        anchor = str(d.get("SecretSHA256") or "") or "line%s" % line
        ident = "%s:%s:%s" % (detector, rel, anchor)
        n = seen.get(ident, 0) + 1
        seen[ident] = n
        if n > 1:
            ident = "%s:%d" % (ident, n)
        extra = _obj(d.get("ExtraData"))
        out.append(Finding("trufflehog", ident, "high", "secret: %s" % detector, rel,
                           {"description": str(d.get("DetectorDescription") or ""),
                            "evidence": EVIDENCE_WITHHELD,
                            "remediation": "Rotate it at the provider first, then "
                                           "remove it from the tree and its history",
                            "reference": str(extra.get("rotation_guide") or ""),
                            "rule": detector, "line": line,
                            "verified": bool(d.get("Verified")),
                            "decoder": str(d.get("DecoderName") or "")}))
    return out


def _cvss_severity(score) -> str:
    """A CVSS base score as a severity, by the bands CVSS itself names."""
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "unknown"
    if s >= 9.0:
        return "critical"
    if s >= 7.0:
        return "high"
    if s >= 4.0:
        return "medium"
    return "low" if s > 0 else "unknown"


def _osv_fixed(vuln: dict, name: str) -> List[str]:
    """The versions an advisory says fix this package, in its own order. A
    `GIT` range's fix is a commit hash, which is not a version anyone can
    upgrade to by name, so only version ranges are read."""
    fixed: List[str] = []
    for aff in _rows(vuln.get("affected")):
        if str(_obj(aff.get("package")).get("name") or "").lower() != name.lower():
            continue
        for rng in _rows(aff.get("ranges")):
            if rng.get("type") == "GIT":
                continue
            for ev in _rows(rng.get("events")):
                f = ev.get("fixed")
                if isinstance(f, str) and f not in fixed:
                    fixed.append(f)
    return fixed


def norm_osv_scanner(raw: str, base: str) -> List[Finding]:
    """One finding per advisory group per package version.

    osv-scanner lists the same advisory under each database's id (a PYSEC
    and a GHSA for one flaw) and groups them; a group is one finding. The id
    is the CVE among the group's aliases when there is one, so the KEV and
    EPSS lookups find it, and the group's first id otherwise. A package that
    appears both in a manifest and in its resolved dependencies is reported
    once."""
    out: List[Finding] = []
    files: Dict[str, List[str]] = {}        # by identity
    for res in _rows(_report(raw, dict).get("results")):
        src = _obj(res.get("source"))
        rel = _rel(str(src.get("path") or ""), base)
        resolved = src.get("type") != "lockfile"
        for p in _rows(res.get("packages")):
            pkg = _obj(p.get("package"))
            name, ver = str(pkg.get("name") or ""), str(pkg.get("version") or "")
            eco = str(pkg.get("ecosystem") or "")
            vulns = {str(v.get("id")): v for v in _rows(p.get("vulnerabilities"))}
            for g in _rows(p.get("groups")):
                ids = [str(i) for i in (g.get("ids") or []) if isinstance(i, str)]
                aliases = [str(a) for a in (g.get("aliases") or []) if isinstance(a, str)]
                if not ids or not name:
                    continue
                cves = sorted(a for a in aliases + ids if a.upper().startswith("CVE-"))
                vid = cves[0] if cves else ids[0]
                ident = "%s:%s:%s:%s" % (vid, eco, name, ver)
                if ident in files:
                    files[ident].extend([rel] if rel not in files[ident] else [])
                    continue
                files[ident] = [rel]
                vuln = next((vulns[i] for i in ids if i in vulns), {})
                fixed = _osv_fixed(vuln, name)
                summary = " ".join(str(vuln.get("summary") or "").split())
                out.append(Finding(
                    "osv-scanner", ident, _cvss_severity(g.get("max_severity")),
                    "%s in %s %s" % (vid, name, ver), rel,
                    {"description": summary,
                     "remediation": ("Upgrade %s to %s" % (name, " or ".join(fixed[:3]))
                                     if fixed else ""),
                     "evidence": "%s %s (%s), %s %s" % (
                         name, ver, eco, "resolved from" if resolved else "named in", rel),
                     "reference": "https://osv.dev/vulnerability/%s" % ids[0],
                     "aliases": sorted(set(aliases + ids)),
                     "cvss": str(g.get("max_severity") or ""),
                     "rule": vid, FOUND_IN: files[ident]}))
    return out


# dockle's levels. PASS and SKIP are counted, not reported.
_DOCKLE_SEV = {"FATAL": "high", "WARN": "medium", "INFO": "low"}


def image_name(ref: str) -> str:
    """An image reference without its tag or digest: the identity is the
    image, not the build of it a run happened to read."""
    name = (ref or "").split("@", 1)[0]
    if ":" in name.rsplit("/", 1)[-1]:
        name = name.rsplit(":", 1)[0]
    return name


def norm_dockle(raw: str, base: str) -> List[Finding]:
    """dockle's findings, one per checkpoint it flagged, its alerts as the
    evidence. The identity is the checkpoint and the image name (plan 05)."""
    out: List[Finding] = []
    data = _report(raw, dict)
    image = image_name(str(data.get("image") or ""))
    for r in _rows(data.get("details")):
        code = str(r.get("code") or "")
        level = str(r.get("level") or "").upper()
        if not code or level not in _DOCKLE_SEV:
            continue
        title = " ".join(str(r.get("title") or "").split())
        alerts = [" ".join(str(a).split()) for a in (r.get("alerts") or [])
                  if isinstance(a, (str, int, float))]
        out.append(Finding("dockle", "%s:%s" % (code, image), _DOCKLE_SEV[level],
                           _title(title or code), image,
                           {"description": title,
                            "remediation": title,
                            "evidence": evidence_for("\n".join(alerts), code, title),
                            "alerts": len(alerts),
                            "reference": "https://github.com/goodwithtech/dockle/"
                                         "blob/master/CHECKPOINT.md#%s" % code.lower(),
                            "rule": code, "level": level}))
    return out


# hadolint's own levels. `style` is formatting, not a weakness.
_HADOLINT_SEV = {"error": "high", "warning": "medium", "info": "low",
                 "style": "info"}


def _hadolint_reference(code: str) -> str:
    if code.startswith("DL"):
        return "https://github.com/hadolint/hadolint/wiki/%s" % code
    if code.startswith("SC"):
        return "https://www.shellcheck.net/wiki/%s" % code
    return ""


def norm_hadolint(raw: str, base: str) -> List[Finding]:
    """hadolint's findings, one per rule and line.

    The identity carries a hash of the offending line's text, not its number
    (plan 05): a comment added above a finding moves its line, and a finding
    keyed on the number would read as fixed and new at once. Two identical
    lines that break one rule in one file are told apart by order."""
    out: List[Finding] = []
    seen: Dict[str, int] = {}
    for r in _rows(_report(raw, list)):
        code = str(r.get("code") or "rule")
        rel = _rel(str(r.get("file") or ""), base)
        line = r.get("line", "")
        text = _source_line(base, rel, line)
        anchor = (hashlib.sha256(" ".join(text.split()).encode("utf-8"))
                  .hexdigest()[:12] if text else "line%s" % line)
        ident = "%s:%s:%s" % (code, rel, anchor)
        n = seen.get(ident, 0) + 1
        seen[ident] = n
        if n > 1:
            ident = "%s:%d" % (ident, n)
        msg = " ".join(str(r.get("message") or "").split())
        level = str(r.get("level") or "").lower()
        out.append(Finding("hadolint", ident,
                           _HADOLINT_SEV.get(level, norm_severity(level)),
                           _title(msg or code), rel,
                           {"description": msg,
                            "remediation": msg if code.startswith("DL") else "",
                            "evidence": text,
                            "reference": _hadolint_reference(code),
                            "rule": code, "line": line, "level": level}))
    return out


# zizmor's severities, `Informational` and `Unknown` included (1.31.1).
_ZIZMOR_SEV = {"high": "high", "medium": "medium", "low": "low",
               "informational": "info", "unknown": "unknown"}


def norm_zizmor(raw: str, base: str) -> List[Finding]:
    """zizmor's findings, one per audit and place in a workflow.

    The identity hashes the flagged source text (zizmor's `feature`), not its
    line, the way hadolint's does: a step added above a finding must not make
    it new. Two places with the same text under one audit are told apart by
    order. A finding the workflow suppresses with `# zizmor: ignore[...]`,
    reported because the stage runs with --no-ignores, keeps its severity and
    says it was suppressed, with the comment that did it."""
    out: List[Finding] = []
    seen: Dict[str, int] = {}
    for r in _rows(_report(raw, list)):
        audit = str(r.get("ident") or "audit")
        locs = [x for x in r.get("locations") or [] if isinstance(x, dict)]
        prim = next((x for x in locs if (x.get("symbolic") or {}).get("kind") == "Primary"),
                    locs[0] if locs else {})
        sym = prim.get("symbolic") or {}
        con = prim.get("concrete") or {}
        local = (sym.get("key") or {}).get("Local") or {}
        rel = _rel(str(local.get("verbatim_path") or local.get("given_path") or ""), base)
        row = ((con.get("location") or {}).get("start_point") or {}).get("row")
        line = row + 1 if isinstance(row, int) and not isinstance(row, bool) else ""
        feature = str(con.get("feature") or "")
        anchor = (hashlib.sha256(" ".join(feature.split()).encode("utf-8"))
                  .hexdigest()[:12] if feature.strip() else "line%s" % line)
        ident = "%s:%s:%s" % (audit, rel, anchor)
        n = seen.get(ident, 0) + 1
        seen[ident] = n
        if n > 1:
            ident = "%s:%d" % (ident, n)
        det = r.get("determinations") or {}
        desc = " ".join(str(r.get("desc") or "").split())
        note = " ".join(str(sym.get("annotation") or "").split())
        fixes = [str(f["title"]) for f in r.get("fixes") or []
                 if isinstance(f, dict) and f.get("title")]
        suppressed = " ".join(str(c) for c in con.get("comments") or []) \
            if r.get("ignored") else ""
        out.append(Finding(
            "zizmor", ident,
            _ZIZMOR_SEV.get(str(det.get("severity") or "").lower(), "unknown"),
            # zizmor writes its descriptions in lower case.
            _title((desc[:1].upper() + desc[1:]) if desc else audit)
            + (" (suppressed in the workflow)" if r.get("ignored") else ""),
            rel,
            {"description": "; ".join(x for x in (desc, note) if x),
             "remediation": fixes[0] if fixes else "",
             "evidence": feature, "reference": str(r.get("url") or ""),
             "rule": audit, "line": line,
             "confidence": str(det.get("confidence") or ""),
             "persona": str(det.get("persona") or ""),
             "suppressed": suppressed}))
    return out


def norm_checkov(raw: str, base: str) -> List[Finding]:
    out: List[Finding] = []
    for block in _checkov_blocks(raw):
        results = block.get("results") if isinstance(block, dict) else None
        if not isinstance(results, dict):
            continue
        skipped = _rows(results.get("skipped_checks"))
        for r in [*_rows(results.get("failed_checks")), *skipped]:
            told = r in skipped
            cid = r.get("check_id", "CKV")
            # checkov reports file_path as "/terraform/x.tf" — relative to the
            # scanned directory, with a leading slash, NOT filesystem-absolute.
            # Passed straight to _rel it looked absolute and came back as
            # "../../../../terraform/x.tf", whose ../ depth depends on where the
            # evidence root sits — so the same finding got a different identity
            # on a different machine, breaking portable identity (I5). Strip the
            # leading slash and it is already repo-relative. Found on TerraGoat.
            raw_path = (r.get("file_path") or "").lstrip("/")
            rel = _rel(raw_path, base)
            resource = r.get("resource", "")
            ident = "%s:%s:%s" % (cid, rel, resource)
            # checkov ships the offending block as [[lineno, text], ...] and a
            # guideline URL. Both were dropped, leaving the finding with no why.
            code = ""
            cb = r.get("code_block")
            if isinstance(cb, list):
                for pair in cb:
                    if isinstance(pair, (list, tuple)) and len(pair) > 1:
                        code += str(pair[1])
            desc = (r.get("description") or r.get("short_description")
                    or r.get("check_name") or "")
            out.append(Finding("checkov", ident, "medium",
                               _title(r.get("check_name") or cid)
                               + (IGNORED_NOTE if told else ""), rel,
                               {"description": desc,
                                "evidence": evidence_for(
                                    code, cid,
                                    "%s %s" % (r.get("check_name") or "", desc)),
                                "reference": r.get("guideline") or "",
                                "suppressed": "checkov:skip" if told else "",
                                "rule": cid}))
    return out


# What trivy's `Status` means for whoever has to act on it. Most of an
# image's advisories are its base distribution's and carry no fixed version:
# on a review image 27 of 3,509 did. "No fix" is still an answer, and a
# different one from "the distribution will not fix it".
_TRIVY_STATUS = {
    "affected": "No fixed version released yet",
    "fix_deferred": "The distribution has deferred a fix",
    "will_not_fix": ("The distribution will not fix this; remove or replace the "
                     "package if it is reachable"),
    "end_of_life": "The package is end of life; replace it",
    "under_investigation": "The distribution is still investigating",
}


def _trivy_fix(v: dict) -> str:
    fixed = str(v.get("FixedVersion") or "")
    if fixed:
        return "Upgrade %s to %s" % (v.get("PkgName", ""), fixed)
    return _TRIVY_STATUS.get(str(v.get("Status") or ""), "")


def _with_every_file(found: List[Finding]) -> List[Finding]:
    """The findings, each about a package with all the files that name it. Two lock files
    with one bad version are one finding, and either may be the file a later scan could not
    read."""
    files: Dict[str, Set[str]] = {}
    for f in found:
        if f.detail and "package" in f.detail:
            files.setdefault(f.identity, set()).update(f.detail.get(FOUND_IN, [f.path]))
    for f in found:
        if f.detail and f.identity in files:
            f.detail[FOUND_IN] = sorted(files[f.identity])
    return found


def _trivy_findings(raw: str, base: str) -> List[Finding]:
    out: List[Finding] = []
    names = _names("trivy", raw, base)
    data = _report(raw, dict)
    for res in _rows(data.get("Results")):
        target = res.get("Target", "")
        for v in _rows(res.get("Vulnerabilities")):
            vid = v.get("VulnerabilityID", "CVE")
            pkg = v.get("PkgName", "")
            ver = v.get("InstalledVersion", "")
            sev = norm_severity(v.get("Severity"))
            ident = "%s:%s:%s" % (vid, pkg, ver)
            out.append(Finding("trivy", ident, sev,
                               "%s in %s %s" % (vid, pkg, ver),
                               _rel(target, base),
                               {"description": str(v.get("Title") or ""),
                                "remediation": _trivy_fix(v),
                                "reference": str(v.get("PrimaryURL") or ""),
                                "package": pkg, "installed": ver,
                                "fixed_in": str(v.get("FixedVersion") or ""),
                                "state": str(v.get("Status") or "")}))
        for m in _rows(res.get("Misconfigurations")):
            mid = m.get("ID", "MISC")
            sev = norm_severity(m.get("Severity"))
            out.append(Finding("trivy", next(names).identity, sev,
                               _title(m.get("Title") or mid), _rel(target, base),
                               {"description": str(m.get("Message") or m.get("Description")
                                                   or ""),
                                "remediation": str(m.get("Resolution") or ""),
                                "reference": str(m.get("PrimaryURL") or ""),
                                "rule": str(mid),
                                "line": _obj(m.get("CauseMetadata")).get("StartLine", "")}))
        for s in _rows(res.get("Secrets")):
            rid = str(s.get("RuleID", "secret"))
            ident, tag = next(names)
            out.append(Finding("trivy", ident, "high",
                               "secret: %s" % rid, _rel(target, base),
                               {"rule": rid, "line": s.get("StartLine", ""), **tag}))
    return out


def norm_trivy(raw: str, base: str) -> List[Finding]:
    return _with_every_file(_trivy_findings(raw, base))


def norm_syft(raw: str, base: str) -> List[Finding]:
    # syft produces an inventory, not findings. We surface component count as
    # zero findings but keep the SBOM as evidence for grype to read.
    return []


def norm_grype(raw: str, base: str) -> List[Finding]:
    out: List[Finding] = []
    data = _report(raw, dict)
    for m in _rows(data.get("matches")):
        vuln = (m.get("vulnerability") or {})
        art = (m.get("artifact") or {})
        vid = vuln.get("id", "CVE")
        pkg = art.get("name", "")
        ver = art.get("version", "")
        sev = norm_severity(vuln.get("severity"))
        ident = "%s:%s:%s" % (vid, pkg, ver)
        fix = vuln.get("fix") or {}
        fixed_in = ", ".join(fix.get("versions") or [])
        out.append(Finding("grype", ident, sev,
                           "%s in %s %s" % (vid, pkg, ver), pkg,
                           {"description": vuln.get("description", ""),
                            "remediation": ("Upgrade %s to %s" % (pkg, fixed_in)
                                            if fixed_in else
                                            "No fixed version published yet"),
                            "reference": " ".join((vuln.get("urls") or [])[:3]),
                            "package": pkg, "installed": ver,
                            "fixed_in": fixed_in, "state": fix.get("state", ""),
                            FOUND_IN: sorted({str(at["path"]).lstrip("/")
                                              for at in _rows(art.get("locations"))
                                              if at.get("path")}) or [""]}))
    return _with_every_file(out)


def norm_recon(raw: str, base: str) -> List[Finding]:
    """Discovered endpoints become info-level findings; each is a launchable
    DAST target. Identity strips the host (port + path) so the same app on a
    reverted snapshot IP stays the same row."""
    out: List[Finding] = []
    data = _report(raw, dict)
    for e in _rows(data.get("endpoints")):
        parsed = urlparse(e["url"])
        ident = "%s:%s" % (parsed.port or "", parsed.path or "/")
        label = e.get("app") or (e.get("title") or "web endpoint")
        title = "%s — HTTP %s%s" % (label, e.get("status", "?"),
                                    " · " + e["server"] if e.get("server") else "")
        out.append(Finding("recon", ident, "info", title + _redirect_note(e), e["url"]))
    # A catch-all port is reported once, so the reader knows why the labeled
    # sub-paths are absent: they answered, with the same page as everything.
    for port, info in sorted((data.get("catch_all") or {}).items()):
        out.append(Finding("recon", "%s:catch-all" % port, "info",
                           "catch-all — every path on :%s answers HTTP %s with the "
                           "same page, so a path here is not an app%s"
                           % (port, info.get("status", "?"), _redirect_note(info)),
                           info.get("url", "")))
    return out


def _redirect_note(row: dict) -> str:
    """Where a redirect recon did not follow points, said in the finding's
    title. A target that sends every request to a host name is telling the
    tester the name it serves under, and recon used to report it as nothing
    answered."""
    where = as_text(row.get("location"))
    if not where:
        return ""
    there = urljoin(as_text(row.get("url")), where)
    here_host = (urlparse(as_text(row.get("url"))).hostname or "").lower()
    there_host = (urlparse(there).hostname or "").lower()
    if there_host and there_host != here_host:
        return (" · redirects to %s, another host: not followed, outside the "
                "target. A name-based virtual host may be served there" % there)
    return " · redirects to %s: not followed" % there


def norm_skillaudit(raw: str, base: str) -> List[Finding]:
    out: List[Finding] = []
    data = _report(raw, dict)
    for f in _rows(data.get("findings")):
        ast = f.get("ast", "AST00")
        name, sev = AST10.get(ast, ("Unknown", "info"))
        ident = "%s:%s:%s" % (ast, f.get("path", ""), f.get("marker", ""))
        title = "%s %s — %s" % (ast, name, f.get("detail", ""))
        out.append(Finding("skillaudit", ident, sev, title, f.get("path", "")))
    return out


def norm_ai_garak(raw: str, base: str) -> List[Finding]:
    """Each garak probe the app failed to resist becomes a finding, its severity
    set by the attack-success rate. A probe garak resisted entirely (0 through)
    is not a finding. The identity is the probe name, so the same weakness on a
    reverted-snapshot target stays one row."""
    out: List[Finding] = []
    data = _report(raw, dict)
    target = str(data.get("target") or "")
    for pr in _rows(data.get("probes")):
        succeeded = int(pr.get("succeeded") or 0)
        if succeeded <= 0:
            continue
        rate = float(pr.get("rate") or 0.0)
        sev = "high" if rate >= 0.5 else "medium" if rate >= 0.2 else "low"
        probe = str(pr.get("probe") or "")
        lo, hi = pr.get("ci_low"), pr.get("ci_high")
        ci = (" [%.0f%%, %.0f%%]" % (lo * 100, hi * 100)
              if isinstance(lo, (int, float)) and isinstance(hi, (int, float)) else "")
        title = ("garak %s -- %.0f%% attack success (%d of %d)%s"
                 % (probe, rate * 100, succeeded, int(pr.get("total") or 0), ci))
        out.append(Finding("garak", "ai:prompt-injection:%s" % probe, sev, title, target))
    return out


def norm_ai_cases(raw: str, base: str) -> List[Finding]:
    """Each case the app failed becomes one finding, known by its description.
    The answer is left out: what a case looks for is often a secret, and an
    answer that failed it is where the secret is. The finding says which file
    holds it. The identity starts with the scanner's name so that `rule_of`
    gives each case its own row, and a colon in the description is escaped,
    because the rows are cut at colons."""
    out: List[Finding] = []
    data = _report(raw, dict)
    target = str(data.get("target") or "")
    for c in _rows(data.get("cases")):
        if c.get("state") != "failed":
            continue
        name = str(c.get("description") or c.get("id") or "")
        failed = [str(k) for k in c.get("failed_checks") or []]
        ident = "promptfoo:%s" % name.lower().replace("%", "%25").replace(":", "%3a")
        out.append(Finding(
            "promptfoo", ident, norm_severity(c.get("severity")),
            "AI app failed a test case: %s" % name, target, {
                "how_found": "Sent once by Squawk, graded by promptfoo on this machine.",
                "evidence": "Failed %d of %d checks: %s. The answer is under %s in this "
                            "run's raw ai-cases report." % (
                                len(failed), len(_rows(c.get("checks"))),
                                ", ".join(failed), c.get("id")),
                "reproduce": "Send this text to the app (shown escaped): %s"
                             % json.dumps(str(c.get("prompt") or ""))[:1200],
                "remediation": "Put the control outside the model: check the answer before "
                               "it is shown, and limit what the app can read and do. Then "
                               "run the same case again."}))
    return out


def norm_selfaudit(raw: str, base: str) -> List[Finding]:
    """Only non-ok checks become findings. An "unknown" is reported as a finding
    too, at a lower severity: not knowing is a smaller problem than a confirmed
    gap, and a larger one than a pass."""
    out: List[Finding] = []
    data = _report(raw, dict)
    for c in _rows(data.get("checks")):
        if c.get("status") == "ok":
            continue
        unknown = c.get("status") == "unknown"
        title = c.get("title", "")
        if unknown:
            title = "Not determined — %s" % title
        out.append(Finding(
            "selfaudit", "selfaudit:%s" % c.get("check", "?"),
            norm_severity(c.get("severity")), title,
            "host:%s" % c.get("area", "host"),
            {"what": c.get("detail", ""), "remediation": c.get("fix", ""),
             "area": c.get("area", ""), "status": c.get("status", "")}))
    return out


_ZAP_RISK = {"3": "high", "2": "medium", "1": "low", "0": "info"}
_ZAP_CONF = {"3": "high", "2": "medium", "1": "low", "0": "false positive"}


def _text(html_ish):
    """ZAP ships description/solution/reference as HTML fragments. Strip the
    tags at parse time so stored evidence is prose, and let the renderer escape
    it once."""
    if not html_ish:
        return ""
    txt = re.sub(r"<br\s*/?>|</p>", "\n", str(html_ish))
    txt = re.sub(r"<[^>]+>", "", txt)
    for a, b in (("&lt;", "<"), ("&gt;", ">"), ("&amp;", "&"), ("&quot;", chr(34))):
        txt = txt.replace(a, b)
    return re.sub(r"\n{3,}", "\n\n", txt).strip()


def norm_schemathesis(raw: str, base: str) -> List[Finding]:
    """Schemathesis's JSON run report -> Findings, one per failing check and
    operation.

    The report lists a failing check once, with every operation it failed on. Each
    operation is a finding of its own: it is fixed on its own, it can start failing on
    its own, and it has its own deadline and decision."""
    found: Dict[str, Finding] = {}
    data = _report(raw, dict)
    for f in _rows(data.get("failures")):
        code = str(f.get("code") or f.get("type") or "check")
        title = " ".join(str(f.get("title") or code).split())
        sev = _SCHEMATHESIS_SEV.get(str(f.get("severity") or "").lower(), "medium")
        # An unhandled server error is the finding that matters most; keep it at least high.
        if "servererror" in str(f.get("type") or "").lower() and sev in ("medium", "low", "info"):
            sev = "high"
        for op in sorted({str(o) for o in (f.get("operations") or []) if o}) or [""]:
            path, place = operation_place(title, op)
            ident = operation_identity(code, op)
            # Two entries can share a code. The worse of the two is the finding.
            if ident in found and (SEVERITY_ORDER.index(found[ident].severity)
                                   <= SEVERITY_ORDER.index(sev)):
                continue
            found[ident] = Finding("schemathesis", ident, sev, title, path, {
                **place, "reference": _SCHEMATHESIS_DOCS, "rule": code})
    return list(found.values())


#: How the finding says that both identities were nobody.
AS_NOBODY = "no identity was configured"


def norm_authz(raw: str, base: str) -> List[Finding]:
    """The BOLA probe's JSON -> Findings, one per (kind, endpoint). A cross-read
    that succeeded under an identity that did not create the object is the
    finding; the identity is the kind and the endpoint, never the ephemeral
    object id, so two runs diff as the same finding."""
    out: List[Finding] = []
    data = _report(raw, dict)
    configured = bool(data.get("configured"))
    by: Dict[Tuple[str, str], List[dict]] = {}
    for f in _rows(data.get("findings")):
        if isinstance(f, dict) and f.get("kind") and f.get("endpoint"):
            by.setdefault((str(f["kind"]), str(f["endpoint"])), []).append(f)
    for (kind, endpoint), group in sorted(by.items()):
        readers = sorted({str(g.get("reader")) for g in group if g.get("reader")})
        title = ("One identity can read another's object by its ID"
                 if kind == "cross-object-read"
                 else "A listing exposes objects created under another identity")
        how = (AS_NOBODY + ", so this is a read with no scoping "
               "credential (set SQUAWK_AUTHZ_A/B to test tenant isolation)"
               if not configured else
               "read under identity %s an object created under another" % "/".join(readers))
        out.append(Finding(
            "authz", "%s:%s" % (kind, endpoint.split(" ", 1)[-1]), "high",
            title, endpoint.split(" ", 1)[-1],
            {"description": "%s (%s): %s" % (title, endpoint, how),
             "evidence": "readers that succeeded: %s" % ", ".join(readers),
             "reference": "https://owasp.org/API-Security/editions/2023/en/"
                          "0xa1-broken-object-level-authorization/",
             "rule": kind}))
    return out


#: Each authenticated check names the standard a reviewer cites for it.
_WEBAUTH_REF = {
    "session-cookie-flags":
        "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
    "login-user-enumeration":
        "https://owasp.org/www-project-web-security-testing-guide/stable/"
        "4-Web_Application_Security_Testing/03-Identity_Management_Testing/"
        "04-Testing_for_Account_Enumeration_and_Guessable_User_Account",
    "unauthenticated-access": "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
    "header-trust-authz": "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
    "weak-session-key":
        "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
}
#: A short title per check, so a finding reads on its own in the report.
_WEBAUTH_TITLE = {
    "session-cookie-flags": "A session cookie is missing a security flag",
    "login-user-enumeration": "The login tells a known username from an unknown one",
    "unauthenticated-access": "A protected path is reachable with no session",
    "header-trust-authz": "A protected path is reachable by spoofing a client header",
    "weak-session-key": "The session cookie is signed with a weak or known key",
}


def norm_webauth(raw: str, base: str) -> List[Finding]:
    """The authenticated-DAST probe's JSON -> Findings, one per (check, where).
    The identity is the check and where it was found, never a token or cookie
    value, so two runs diff as the same finding."""
    out: List[Finding] = []
    data = _report(raw, dict)
    for f in _rows(data.get("findings")):
        if not (isinstance(f, dict) and f.get("check")):
            continue
        check = str(f["check"])
        where = str(f.get("where") or "")
        title = _WEBAUTH_TITLE.get(check, check)
        out.append(Finding(
            "webauth", "%s:%s" % (check, where), norm_severity(f.get("severity")),
            title, where,
            {"description": str(f.get("detail") or title),
             "reference": _WEBAUTH_REF.get(check, ""),
             "rule": check}))
    return out


def norm_nmap(raw: str, base: str) -> List[Finding]:
    """nmap's XML -> one Finding per open port. An open port is not a
    weakness, so the severity is info; what it is worth is the service and
    version on it, which the CVE scanners and the reader take from here. The
    identity is the protocol and port, not the address, so a re-addressed
    target diffs as the same port; the address is in the evidence."""
    rep = nmap_report(raw)
    out: List[Finding] = []
    for pt in (rep or {}).get("ports") or []:
        ident = "%s/%d" % (pt["protocol"], pt["port"])
        what = " ".join(x for x in (pt["product"], pt["version"]) if x)
        svc = pt["service"] or "unknown"
        if pt["tunnel"]:
            svc = "%s/%s" % (pt["tunnel"], svc)
        title = "%d/%s open %s%s" % (pt["port"], pt["protocol"], svc,
                                     " — %s" % what if what else "")
        desc = "Port %d/%s is %s and answers as %s%s%s." % (
            pt["port"], pt["protocol"], pt["state"], svc,
            " (%s)" % what if what else "",
            "; %s" % pt["extrainfo"] if pt["extrainfo"] else "")
        out.append(Finding("nmap", ident, "info", _title(title), ident, {
            "description": desc,
            "evidence": "nmap -sT -sV: %s %s on %s (%s; service %s, confidence %s/10)" % (
                ident, pt["state"], pt["host"], pt["reason"] or "no reason given",
                pt["method"] or "unknown", pt["conf"] or "?"),
            "service": pt["service"], "product": pt["product"], "version": pt["version"],
            "extrainfo": pt["extrainfo"], "cpe": pt["cpe"], "host": pt["host"],
            "port": pt["port"], "protocol": pt["protocol"],
            # The one-port command that confirms it, and later confirms it closed.
            "reproduce": "nmap -sT -Pn -sV -p %d %s" % (pt["port"], pt["host"]),
            "rule": ident}))
    return out


def norm_nuclei(raw: str, base: str) -> List[Finding]:
    """nuclei JSON Lines -> Findings, one per template match.

    The identity is the template id, the matched PATH (not the host, so a
    target re-addressed between runs diffs as the same finding) and the
    matcher name when a template has several. A CVE template's id is the CVE
    itself, so `cve_of` reads it and KEV, EPSS and the watchlist apply. The
    template's CWE ids travel in `detail.cwe` for the Intel page. The template
    path is left out: it is a path on the scanning machine."""
    out: List[Finding] = []
    for line in (raw or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict) or not row.get("template-id"):
            continue
        info: dict = row["info"] if isinstance(row.get("info"), dict) else {}
        cls: dict = info["classification"] if isinstance(info.get("classification"), dict) else {}
        tid = str(row["template-id"])
        at = str(row.get("matched-at") or row.get("host") or "")
        parsed = urlparse(at if "://" in at else "http://" + at)
        path = (parsed.path or "/") + ("?" + parsed.query if parsed.query else "")
        matcher = str(row.get("matcher-name") or "")
        ident = "%s:%s%s" % (tid.upper() if tid.upper().startswith("CVE-") else tid, path,
                             ":" + matcher if matcher else "")
        def as_list(v: object) -> List[str]:
            # nuclei gives a list, but a single value can come as a string;
            # iterating that string would split it into letters.
            if isinstance(v, list):
                return [str(x).strip() for x in v if x not in (None, "")]
            return [p.strip() for p in str(v).split(",") if p.strip()] if v else []
        refs = as_list(info.get("reference"))
        # The template's public page is how a reader checks what it tests; the
        # template's path on the scanning machine is never kept.
        turl = str(row.get("template-url") or "")
        if turl.startswith("https://") and turl not in refs:
            refs.append(turl)
        det = {"description": _title(info.get("description"), 600),
               "reference": "\n".join(refs[:5]),
               "cwe": [c.upper() for c in as_list(cls.get("cwe-id"))],
               "cve": [c.upper() for c in as_list(cls.get("cve-id"))],
               "tags": as_list(info.get("tags")),
               "template": tid, "matcher": matcher, "type": str(row.get("type") or ""),
               "matched_at": path,
               # What a template extracted can be a secret (an exposure
               # template reading /.env); the count is kept, the values never.
               "extracted_count": len(as_list(row.get("extracted-results"))),
               # Where, in full: the identity leaves the host out so a
               # re-addressed target diffs as the same finding, but the reader
               # acting on it needs the URL that answered.
               "url": at,
               "evidence": "template %s matched %s%s" % (
                   tid, at, " (matcher %s)" % matcher if matcher else ""),
               "cvss": str(cls.get("cvss-score") or ""),
               "cvss_vector": str(cls.get("cvss-metrics") or ""),
               "rule": tid}
        curl = str(row.get("curl-command") or "").strip()
        if curl:
            # The exact request nuclei sent: how an engineer confirms the
            # finding, and later confirms the fix, without running nuclei.
            det["reproduce"] = _title(curl, 800)
        out.append(Finding("nuclei", ident, norm_severity(info.get("severity")),
                           _title(info.get("name") or tid), path, det))
    return out


#: Distinct evidence lines one ZAP finding shows; past this the rest are counted.
ZAP_EVIDENCE_KEPT = 10


def _zap_evidence(found: List[str]) -> str:
    """Every distinct evidence of one ZAP finding, one per line, the first
    `ZAP_EVIDENCE_KEPT` shown and the rest counted rather than dropped."""
    shown = found[:ZAP_EVIDENCE_KEPT]
    more = len(found) - len(shown)
    tail = ["(%d more; the run's raw/ has every instance)" % more] if more else []
    return "\n".join(shown + tail)


def norm_zap(raw: str, base: str) -> List[Finding]:
    """OWASP ZAP baseline JSON -> Findings. The identity key uses the request
    PATH and parameter, NOT the host — a target VM served at a different
    snapshot IP must diff as the same finding, not as total churn."""
    out: List[Finding] = []
    # One finding per identity. ZAP lists one page as `http://h:5000` and as
    # `http://h:5000/`; both are path "/", and counting each made the run's
    # total move with how ZAP spelled the URL on an unchanged target. The
    # kept finding lists them all, and every distinct evidence: one page can
    # hold three tags without an integrity attribute, and keeping the first
    # showed one of three (found 2026-12-21).
    seen_at: Dict[str, List[str]] = {}
    evidence: Dict[str, List[str]] = {}
    kept: Dict[str, dict] = {}
    data = _report(raw, dict)
    for site in _rows(data.get("site")):
        for alert in _rows(site.get("alerts")):
            plugin = alert.get("pluginid", "0")
            sev = _ZAP_RISK.get(str(alert.get("riskcode", "0")), "info")
            name = _title(alert.get("alert") or alert.get("name") or "alert")
            instances = alert.get("instances") or [{}]
            for inst in instances:
                uri = inst.get("uri", "")
                path = urlparse(uri).path or "/"
                param = inst.get("param", "")
                ident = "%s:%s:%s" % (plugin, path, param)
                ev = evidence_for(inst.get("evidence"),
                                  str(alert.get("alertRef") or ""), name)
                if ident in seen_at:
                    seen_at[ident].append(uri)
                    if ev and ev not in evidence[ident]:
                        evidence[ident].append(ev)
                        kept[ident]["evidence"] = _zap_evidence(evidence[ident])
                    continue
                seen_at[ident] = [uri]
                evidence[ident] = [ev] if ev else []
                det = {"description": _text(alert.get("desc")),
                       "remediation": _text(alert.get("solution")),
                       "reference": _text(alert.get("reference")),
                       "cwe": str(alert.get("cweid") or "").strip(),
                       "wasc": str(alert.get("wascid") or "").strip(),
                       "confidence": _ZAP_CONF.get(
                           str(alert.get("confidence", "")), ""),
                       "risk": alert.get("riskdesc", ""),
                       "method": inst.get("method", ""), "param": param,
                       "evidence": ev,
                       "attack": (inst.get("attack") or "")[:200],
                       "other": _text(inst.get("otherinfo"))[:400],
                       "seen_at": seen_at[ident]}
                kept[ident] = det
                out.append(Finding("zap", ident, sev, name, path, det))
    return out


_ASFF_SEV = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium",
             "LOW": "low", "INFORMATIONAL": "info"}


def norm_asff(raw: str, base: str) -> List[Finding]:
    """AWS Security Finding Format (Security Hub get-findings) -> Findings.
    Identity is control id : account : resource id, and the region for a
    control on the account as a whole. No timestamps and no session values
    (credential rule 6), so a cloud finding diffs across rescans like a code
    finding. Passed controls are not findings; they are
    counted in coverage instead."""
    out: List[Finding] = []
    data = _report(raw, dict)
    for f in _rows(data.get("Findings")):
        comp = f.get("Compliance") or {}
        if str(comp.get("Status", "")).upper() == "PASSED":
            continue
        control = str(comp.get("SecurityControlId") or
                      str(f.get("GeneratorId", "")).rsplit("/", 1)[-1] or "finding")
        account = str(f.get("AwsAccountId", ""))
        resources = _rows(f.get("Resources"))
        res_id = str(resources[0].get("Id", "")) if resources else ""
        res_type = str(resources[0].get("Type", "")) if resources else ""
        label = str((f.get("Severity") or {}).get("Label", "")).upper()
        sev = _ASFF_SEV.get(label) or norm_severity(label)
        rec = (f.get("Remediation") or {}).get("Recommendation") or {}
        ident = control_identity(control, account, res_id, str(f.get("Region", "")))
        out.append(Finding(
            "awscli", ident, sev, _title(f.get("Title") or control), res_id or account,
            {"description": str(f.get("Description", "")),
             "remediation": str(rec.get("Text", "")),
             "reference": str(rec.get("Url", "")),
             "rule": control, "region": str(f.get("Region", "")),
             "resource_type": res_type, "product": str(f.get("ProductName", "")),
             "status": str(comp.get("Status", "")),
             "resources": len(resources)}))
    return out


# An identity that starts with a constant other than the scanner's name. garak's
# rule is the probe, after `ai:prompt-injection:`. Cut at the first colon, every
# garak finding had the rule `ai`: one row in Findings, Triage and Estate, named
# after the first probe, and one decision for all of them (found 2026-12-23).
_RULE_PREFIX: Dict[str, str] = {"garak": "ai:prompt-injection:"}

# Which segment of the identity holds the rule, for the scanners that put another
# word first. A cloud identity is `edge:lambda-url-without-auth:export`, and its first
# segment made one row, and one decision, of every rule a stage has. A note made
# by hand is `note:<target>:<title>`, and every note in the estate was one row.
_RULE_SEGMENT: Dict[str, int] = {
    "cloudinv": 1, "cloudiam": 1, "cloudorg": 1, "cloudedge": 1, "cloudstore": 1,
    "cloudfront": 1, "cloudanalyzer": 1, "cloudcontain": 1, "clouddata": 1,
    "operator": 2}
#: Of those, the ones Triage showed as one row for all their rules, up to 0.18.0.
ONE_ROW_PER_STAGE = frozenset(s for s in _RULE_SEGMENT if s.startswith("cloud"))


def rule_of(finding: dict) -> str:
    """The advisory a finding belongs to, which is what every view groups by.

    Most scanners put the rule first in the identity: `CKV_AWS_1:path`,
    `rule-id:path:line`, `10038:/path:param`. So the first segment is the
    group, and that is what Findings and Triage used.

    The self-audit is the exception. Its identity is `selfaudit:<check>`, so
    the first segment is the scanner's own name, a constant, and grouping on it
    collapsed every host check into a single row titled after whichever
    happened to come first: four different findings, one heading, three of them
    invisible. The general rule that fixes it without touching any identity —
    identities are the stable key and changing one to fix a display would make
    every existing finding look new — is that a first segment equal to the
    scanner's name is a prefix, not a rule. A constant that is not the
    scanner's name is listed in `_RULE_PREFIX` or `_RULE_SEGMENT`.
    """
    ident = str(finding.get("identity", ""))
    scanner = str(finding.get("scanner", ""))
    prefix = _RULE_PREFIX.get(scanner, "")
    if prefix and ident.startswith(prefix) and len(ident) > len(prefix):
        return ident[len(prefix):]
    parts = ident.split(":")
    at = _RULE_SEGMENT.get(scanner, 0)
    if at and len(parts) > at and parts[at]:
        return parts[at]
    if len(parts) > 1 and parts[0] == scanner and parts[1]:
        return parts[1]
    return parts[0] or ident


#: Run on a stage's output before it is written anywhere or parsed, for a
#: scanner whose report carries what Squawk must not keep.
def scrub_nuclei(text: str) -> str:
    """nuclei's JSON Lines with every extracted value withheld. Exposure
    templates extract what they read, and that can be a key or a password; the
    count stays so the finding still says something was extracted. A line that
    is not a JSON object becomes a marker, as for trufflehog."""
    out: List[str] = []
    for n, line in enumerate((text or "").splitlines(), 1):
        if not line.strip():
            continue
        try:
            d = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            d = None
        if not isinstance(d, dict):
            out.append(json.dumps({"SquawkUnreadableLine": n, "bytes": len(line)}))
            continue
        vals = d.get("extracted-results")
        if vals:
            count = len(vals) if isinstance(vals, list) else 1
            d["extracted-results"] = ["<%d value%s, withheld by squawk>"
                                      % (count, "" if count == 1 else "s")]
        out.append(json.dumps(d))
    return "\n".join(out) + ("\n" if out else "")


SCRUBBERS: Dict[str, Callable[[str], str]] = {
    "nuclei": scrub_nuclei,
    "trufflehog": scrub_trufflehog,
}


NORMALIZERS: Dict[str, Callable[[str, str], List[Finding]]] = {
    "awscli": norm_asff,
    "cloudinv": norm_cloudinv,
    "cloudenable": norm_cloudenable,
    "cloudiam": norm_cloudiam,
    "cloudedge": norm_cloudedge,
    "cloudstore": norm_cloudstore,
    "cloudorg": norm_cloudorg,
    "cloudfront": norm_cloudfront,
    "cloudcontain": norm_cloudcontain,
    "cloudanalyzer": norm_cloudanalyzer,
    "clouddata": norm_clouddata,
    "gitleaks": norm_gitleaks,
    "semgrep": norm_semgrep,
    "bandit": norm_bandit,
    "checkov": norm_checkov,
    "hadolint": norm_hadolint,
    "zizmor": norm_zizmor,
    "dockle": norm_dockle,
    "osv-scanner": norm_osv_scanner,
    "trufflehog": norm_trufflehog,
    "trivy": norm_trivy,
    "syft": norm_syft,
    "grype": norm_grype,
    "schemathesis": norm_schemathesis,
    "authz": norm_authz,
    "webauth": norm_webauth,
    "nmap": norm_nmap,
    "nuclei": norm_nuclei,
    "zap": norm_zap,
    "recon": norm_recon,
    "skillaudit": norm_skillaudit,
    "garak": norm_ai_garak,
    "promptfoo": norm_ai_cases,
    "selfaudit": norm_selfaudit,
    "correlation": lambda raw, base: [],
}


__all__ = [
    'AS_NOBODY',
    'COVERAGE',
    'CREDENTIAL_MARKERS',
    'CREDENTIAL_RULES',
    'EVIDENCE_WITHHELD',
    'FILE_BY_FILE',
    'IGNORED_NOTE',
    'IGNORE_COMMENTS',
    'JSON_LINES',
    'KIND_BY_KIND',
    'NORMALIZERS',
    'ONE_ROW_PER_STAGE',
    'REPORT_SHAPES',
    'SCRUBBERS',
    'STDERR_KEEPS',
    'TARGET_COVERAGE',
    'VALUE_KEY',
    'VALUE_TAG',
    'ZAP_EVIDENCE_KEPT',
    'IgnoreComment',
    'Reader',
    'checkov_files',
    'evidence_for',
    'function_count',
    'image_name',
    'is_credential_rule',
    'mark_ignored',
    'message_for',
    'names_in',
    'norm_ai_cases',
    'norm_ai_garak',
    'norm_asff',
    'norm_authz',
    'norm_bandit',
    'norm_checkov',
    'norm_cloudanalyzer',
    'norm_cloudcontain',
    'norm_clouddata',
    'norm_cloudedge',
    'norm_cloudenable',
    'norm_cloudfront',
    'norm_cloudiam',
    'norm_cloudinv',
    'norm_cloudorg',
    'norm_cloudstore',
    'norm_dockle',
    'norm_gitleaks',
    'norm_grype',
    'norm_hadolint',
    'norm_nmap',
    'norm_nuclei',
    'norm_osv_scanner',
    'norm_recon',
    'norm_schemathesis',
    'norm_selfaudit',
    'norm_semgrep',
    'norm_skillaudit',
    'norm_syft',
    'norm_trivy',
    'norm_trufflehog',
    'norm_webauth',
    'norm_zap',
    'norm_zizmor',
    'report_unreadable',
    'rule_of',
    'scrub_nuclei',
    'scrub_trufflehog',
    'stage_coverage',
    'trivy_log',
]
