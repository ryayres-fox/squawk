"""The command line: the parser, the subcommands, --doctor, --run, and main()."""

import argparse
import json
import os
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from typing import Callable, Dict, List, Optional, Tuple

from squawk.acceptances import (
    acceptance_blocks,
    acceptance_ended,
    acceptance_problems,
    acceptances_path,
    current_acceptances,
    record_acceptances,
    unread_files,
)
from squawk.analysis import (
    _run_incomplete,
    accepted_lines,
    comparable_runs,
    compare_readings,
    diff_lines,
    inventory_caveats,
    inventory_notes,
    inventory_summary,
    squawk_check,
    squawk_lines,
    verify_root,
)
from squawk.baselines import resolve_gh_repo, sync_baselines
from squawk.checklist import grep_sweep
from squawk.core import (
    DB_STALE_DAYS,
    DEFAULT_EVIDENCE,
    DEFAULT_PORT,
    DISPOSITION_TEMPLATE,
    FEEDS_DIRNAME,
    LOG,
    NOTE_TEMPLATE,
    PROFILE_REFUSED_NOTE,
    SCANNERS,
    SEVERITY_ORDER,
    SUPPORTING,
    TOOL_CONFIG_NOTES,
    Profile,
    ProfileError,
    disposition_problems,
    evidence_writable,
    guard_host,
    human_seconds,
    load_profile,
    mask_account,
    note_problems,
    parse_note,
    redact_identifiers,
    resolve_repo,
    self_command,
    setup_logging,
    show_setting,
    slug,
    split_note_blocks,
    sync_root,
    tool_path,
    tool_version,
    version_text,
    vuln_db_ages,
)
from squawk.decisions import (
    current_watchlist,
    is_cve_id,
    load_watch_events,
    record_watch,
    watch_path,
    who,
)
from squawk.engagements import assign, engagements_path, load_engagements, unassign
from squawk.engine import (
    attachment_clashes,
    execute_service,
    profile_for,
    stage_rows,
    write_disposition,
    write_note,
)
from squawk.evidence import (
    MANIFEST_FILE,
    estate_runs,
    list_runs,
    load_findings,
    save_verify,
)
from squawk.feeds import (
    FEED_STALE_DAYS,
    estate_cves,
    feed_ages,
    fetch_intel,
    intel_dir,
    update_attack,
    update_cwe,
    update_feeds,
)
from squawk.installer import (
    installer_script,
    last_install_record,
    run_installer,
)
from squawk.narrower import (
    accepted_settings,
    accepted_settings_path,
    changes_waiting,
    record_accepted_settings,
)
from squawk.probes import self_audit_checks
from squawk.proc import env
from squawk.report import (
    AUDIENCES,
    SHARE_FORMATS,
    decision_for,
    load_dispositions,
    report_markdown,
    today_utc,
    tracked_keys,
    verify_for_session,
    write_share,
)
from squawk.retention import (
    DEFAULT_DROP_DAYS,
    DEFAULT_TRIM_DAYS,
    apply_prune,
    human_bytes,
    plan_prune,
)
from squawk.runtime import read_pid_file
from squawk.sarif import sarif_document
from squawk.service import cmd_install_service, cmd_status, cmd_stop, serve_web, start_daemon
from squawk.stages import (
    DOMAINS,
    SERVICES,
    ZAP_IMAGE,
    Service,
    aws_identity,
    aws_identity_readonly,
    cloud_target_ok,
    complete_url,
    dast_target_live,
    dast_target_ok,
    image_target_problem,
    probes_a_named_port,
)


def doctor(args: argparse.Namespace) -> int:
    print("Squawk — preflight\n")
    print("Python: %s" % sys.version.split()[0])
    if sys.version_info < (3, 9):
        print("  ! Squawk needs Python 3.9+. Every command says so now, not "
              "just this one.")

    print("\nScanners:")
    any_scanner = False
    for name, sc in SCANNERS.items():
        if sc.internal:
            any_scanner = True
            print("  ok   %-9s built-in (%s)" % (name, sc.kind))
            continue
        if name == "zap":
            native = [n for n in ("zap-baseline.py", "zap-full-scan.py")
                      if tool_path(n)]
            if native:
                any_scanner = True
                print("  ok   zap       native %s" % ", ".join(native))
            elif tool_path("docker"):
                any_scanner = True
                print("  ok   zap       via docker (%s)" % ZAP_IMAGE)
            else:
                print("  gap  zap       needs docker, or zap-baseline.py / "
                      "zap-full-scan.py on PATH")
            continue
        ver = tool_version(sc)
        if ver:
            any_scanner = True
            print("  ok   %-9s %s" % (name, ver))
            # A tool whose own configuration changes what it runs, read the
            # same way the run reads it, so the doctor and the run agree.
            narrowing = TOOL_CONFIG_NOTES.get(name)
            for note in (narrowing() if narrowing else []):
                print("  note %-9s %s: it changes which checks run" % (name, note))
        else:
            print("  gap  %-9s not found — install it (%s)" % (name, sc.contributes))

    print("\nSupporting tools:")
    for name, why in SUPPORTING.items():
        mark = "ok " if tool_path(name) else "gap"
        note = "" if tool_path(name) else "  (%s degraded)" % why
        print("  %s  %-7s%s" % (mark, name, note))

    ages = vuln_db_ages()
    if ages:
        print("\nVulnerability databases:")
        for name, age, detail in ages:
            if age is None:
                print("  gap  %-9s %s — run --update" % (name, detail))
            elif age > DB_STALE_DAYS:
                print("  gap  %-9s %d days old — STALE, findings under-report; "
                      "run --update" % (name, age))
            else:
                print("  ok   %-9s %d day(s) old" % (name, age))

    froot = args.evidence or env("EVIDENCE") or DEFAULT_EVIDENCE
    print("\nExploitability feeds (CISA KEV, EPSS):")
    for name, age, detail in feed_ages(froot):
        if age is None:
            print("  gap  %-9s %s — run --feeds" % (name, detail))
        elif age > FEED_STALE_DAYS:
            print("  gap  %-9s %d days old — STALE, ranking says so; run --feeds"
                  % (name, age))
        else:
            print("  ok   %-9s %d day(s) old" % (name, age))

    root = args.evidence or env("EVIDENCE") or DEFAULT_EVIDENCE
    writable = evidence_writable(root)
    for name, age, detail in vuln_db_ages():
        if age is None:
            LOG.warning("GAP vuln-db %s %s", name, detail or "no readable date")
        elif age > DB_STALE_DAYS:
            LOG.warning("GAP vuln-db %s %d days old", name, age)
    log_path = getattr(LOG, "_squawk_path", None)
    if log_path:
        print("\nLogging: %s" % log_path)
    else:
        print("\nLogging: OFF — actions are not being recorded and cannot be "
              "audited. Fix the evidence root.")
    print("\nEvidence root: %s  [%s]" % (root, "writable" if writable else "NOT writable"))

    repo = resolve_repo(args.repo or env("REPO"))
    print("Default repo target: %s" % (repo or "none resolved (pass --repo)"))

    gh = tool_path("gh")
    print("GitHub baselines: %s" % ("gh present" if gh else "gh missing — baselines unavailable"))

    # Credential rule 3: name the identity before it is used. There is no
    # optional AWS stage that runs on its own; the cloud service reads Security
    # Hub as whoever the credential chain resolves to, behind an acknowledgement.
    print("\nAWS (Security Hub ingest, read-only):")
    if not tool_path("aws"):
        print("  gap  aws       CLI not installed; the cloud service cannot run")
    else:
        ident, why = aws_identity()
        if ident:
            print("  ok   identity  %s (account %s)" % (ident["Arn"], ident["Account"]))
            # Credential rule 2: read-only identities only. Naming the
            # identity is not the same as knowing what it can do, and the
            # first real one this met was an SSO AdministratorAccess role.
            state, detail = aws_identity_readonly(ident["Arn"])
            print("  %-4s read-only %s" % ({"ok": "ok", "gap": "gap"}.get(state, "?"),
                                           detail))
        else:
            print("  gap  identity  none in the credential chain: %s" % why)
        if env("CLOUD_ACK"):
            print("  ok   ack       SQUAWK_CLOUD_ACK set")
        else:
            print("  gap  ack       SQUAWK_CLOUD_ACK not set; a cloud run is refused "
                  "until it is")
        # A second, separate acknowledgement. A check nobody sees is a check
        # that does not exist, and this one governs whether the run touches
        # estates the operator did not name.
        if env("CLOUD_PROFILES_ACK"):
            print("  ok   profiles  SQUAWK_CLOUD_PROFILES_ACK set; local CLI "
                  "profiles will be asked who they reach")
        else:
            print("  --   profiles  SQUAWK_CLOUD_PROFILES_ACK not set; local CLI "
                  "profiles are not asked who they reach")

    # The instrument, not the target. Everything above answers "can I scan";
    # this answers "is what I produce worth keeping". Printed here because
    # --doctor is the command people actually run, and a check nobody sees is
    # a check that does not exist.
    checks = self_audit_checks(root)
    gaps = [c for c in checks if c["status"] == "gap"]
    unknown = [c for c in checks if c["status"] == "unknown"]
    rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    gaps.sort(key=lambda c: rank.get(c["severity"], 99))
    print("\nInstrument check (this machine, not a target): "
          "%d ok, %d gap, %d not determined"
          % (len(checks) - len(gaps) - len(unknown), len(gaps), len(unknown)))
    for c in gaps:
        print("  gap  %-8s %-22s %s" % (c["severity"], c["check"], c["title"]))
        if c.get("fix"):
            print("       fix: %s" % c["fix"])
    for c in unknown:
        # Kept separate from the gaps on purpose. "I could not tell" is not a
        # pass, and folding it into one is how a machine with no clock sync
        # reads as a machine with a good one.
        print("  ?    %-8s %-22s %s" % (c["severity"], c["check"], c["title"]))
    if not gaps and not unknown:
        print("  every instrument check passed")
    print("  full detail: %s" % self_command("--run selfaudit"))

    # Doctor decides whether this machine is fit to produce evidence, and until
    # now it recorded nothing about that decision. Charter I9: nothing is done
    # without evidence. Someone asking next week what the instrument check said
    # had no way to find out, which makes the check advice rather than a record.
    # Gaps go to WARNING so they grep out of the log the way REFUSED does.
    LOG.info("doctor: instrument check %d ok, %d gap, %d unknown",
             len(checks) - len(gaps) - len(unknown), len(gaps), len(unknown))
    for c in gaps:
        LOG.warning("GAP %s [%s] %s", c["check"], c["severity"], c["title"])
    for c in unknown:
        LOG.info("UNDETERMINED %s %s", c["check"], c["title"])

    last = last_install_record(root)
    if last:
        print("\nLast %s: %s (%s), %d change(s)%s"
              % (last["mode"], last["started_utc"],
                 "ok" if last.get("ok") else "EXIT %s" % last.get("exit_code"),
                 last.get("changed", 0),
                 "" if last.get("ok") else " — read the transcript"))
    else:
        print("\nLast install/update: no record found. Run --update to create "
              "one; before this version nothing was written.")

    # Exit non-zero on exactly two conditions: no scanner at all, or evidence
    # not writable. Every other absence narrows what you can run, it does not
    # stop you, so it prints as a gap and still exits 0 — safe to gate on.
    if not any_scanner:
        print("\nFAIL: no scanner installed. Install at least one (see the table above).")
        LOG.error("doctor: FAIL — no scanner installed")
        return 1
    if not writable:
        print("\nFAIL: evidence root is not writable.")
        LOG.error("doctor: FAIL — evidence root not writable: %s", root)
        return 1
    print("\nOK: enough is present to run.")
    LOG.info("doctor: OK — enough is present to run")
    return 0


# --------------------------------------------------------------------------- #
# Headless run (verification path; the web Scan page is the other one)
# --------------------------------------------------------------------------- #


def _kept_before_stop(run_dir: str) -> List[str]:
    """The files a stopped scanner wrote into the run's raw/ that hold
    something, as paths relative to the run. An empty file is nothing kept."""
    kept: List[str] = []
    raw = os.path.join(run_dir, "raw")
    for here, _dirs, files in os.walk(raw):
        for name in sorted(files):
            path = os.path.join(here, name)
            try:
                if os.path.getsize(path) > 0:
                    kept.append(os.path.relpath(path, run_dir))
            except OSError:
                continue
    return sorted(kept)


def _stopped_line(run_dir: str) -> str:
    """What a Ctrl-C left behind, read from the run's own manifest rather than
    assumed: the engine records the run as aborted, but that write can fail,
    and the line must not say it happened when it did not.

    Nor that the run holds what the scanner did, unless it does. ZAP prints
    nothing until it ends, and three stopped runs pointed at an empty raw/
    for "what it did before the stop" (found 2026-12-21)."""
    if not run_dir:
        return "Stopped before a run started. Nothing was written."
    rid = os.path.basename(run_dir.rstrip(os.sep))
    try:
        with open(os.path.join(run_dir, MANIFEST_FILE), encoding="utf-8") as fh:
            aborted = bool(json.load(fh).get("aborted"))
    except (OSError, ValueError):
        aborted = False
    if aborted:
        kept = _kept_before_stop(run_dir)
        if not kept:
            return ("Stopped. Run %s is recorded as aborted in %s. The scanner "
                    "had written nothing before the stop, so the run holds no "
                    "record of what it sent to the target." % (rid, run_dir))
        return ("Stopped. Run %s is recorded as aborted; what the scanner wrote "
                "before the stop is in %s: %s"
                % (rid, run_dir, ", ".join(kept[:3]) + (" and %d more" % (len(kept) - 3)
                                                       if len(kept) > 3 else "")))
    return ("Stopped. Run %s was NOT recorded as aborted (see squawk.log); the "
            "next `squawk serve` records it. Its directory is %s" % (rid, run_dir))


def _execute_until_stopped(service: Service, target: str, root: str, base: str,
                           on_progress: Callable[[dict], None],
                           profile: Optional[Profile],
                           session: str) -> Optional[dict]:
    """Run the service and print where its evidence went. A Ctrl-C ends here
    with one line on stderr and None (exit 130), not a traceback.

    Found 2026-12-19: one Ctrl-C printed a full traceback and two printed two
    chained ones, so a stop the engine had recorded right read as a crash. The
    engine has already killed the scanner, stopped its container and recorded
    the run as aborted by the time the interrupt reaches this frame."""
    seen = {"run_dir": ""}

    def _watch(ev: dict) -> None:
        if ev.get("phase") == "run":
            seen["run_dir"] = str(ev.get("run_dir", ""))
        on_progress(ev)

    began = time.monotonic()        # a clock that is set during a run gave -3734s
    try:
        outcome = execute_service(service, target, root, base, progress=_watch,
                                  profile=profile, session=session)
    except KeyboardInterrupt:
        line = _stopped_line(seen["run_dir"])
        LOG.warning("CLI run stopped by Ctrl-C: %s", line)
        sys.stderr.write("\n%s\n" % line)
        return None
    print("\nRun %s  ·  %s" % (outcome["run_id"], human_seconds(time.monotonic() - began)))
    print("Evidence written to %s" % outcome["run_dir"])
    return outcome


# `run --strict`, for a run that did not fully look. The same number `verify`
# uses for "nothing was wrong and something could not be checked".
RUN_EXIT_INCOMPLETE = 3


def _print_reading(root: str, run_id: str) -> bool:
    """Print what a finished run means: its correlations, its inventory, and
    the squawk codes it raised. True when every source fully reported.

    "Fully reported" is what the reader was just told: no 7600, and not a run
    the web UI draws as incomplete. A run that cannot be read back is False."""
    man = next((m for m in list_runs(root) if m["run_id"] == run_id), None)
    if man is None:
        return False
    for c in (man.get("correlations") or []):
        if c.get("state") == "fired":
            print("  CORRELATION [%s] %s: %s"
                  % (c.get("severity", "?"), c.get("key", ""), c.get("why", "")))
        else:
            print("  correlation not evaluable: %s (%s)"
                  % (c.get("key", ""), c.get("why", "")))
    for d in (man.get("differential") or []):
        print("  differential: %s" % d["note"])
    for line in inventory_lines(man):
        print(line)
    # The alarm. Printed after the run because that is when it is actionable,
    # and printed even when nothing fires so silence is a stated result.
    raised = squawk_check(root, man)
    print("")
    if raised:
        for line in squawk_lines(raised):
            print(line)
    else:
        # The third clause is the outcome of a comparison against the
        # previous comparable run. On a first run there is no previous one,
        # the comparison is skipped, and claiming its result would be a
        # confident sentence about a check that never ran (I1). Two of the
        # three claims still hold, so the line says those and says why the
        # third is missing.
        _same, pos = comparable_runs(root, man)
        print("No squawk. Nothing critical, nothing under attack, and %s"
              % ("every source that reported last time reported again."
                 if pos else
                 "this is the first run of this target, so there is "
                 "nothing to compare it against."))
    for line in accepted_lines(man):
        print(line)
    return not (_run_incomplete(man) or any(r["code"] == "7600" for r in raised))


def cmd_run(args: argparse.Namespace) -> int:
    service = SERVICES.get(args.run)
    if not service:
        print("Unknown service %r. Available: %s"
              % (args.run, ", ".join(SERVICES)))
        return 2

    root = args.evidence or env("EVIDENCE") or DEFAULT_EVIDENCE
    if not evidence_writable(root):
        print("Evidence root not writable: %s" % root)
        return 1

    if service.scope == "image":
        target = args.target
        base = os.getcwd()
        if not target:
            print("Service %r scans an image; pass --target <image:name>." % args.run)
            return 2
        # A leading `-` or a path on this machine: image_target_problem says why.
        problem = image_target_problem(args.run, target)
        if problem:
            print(problem)
            return 2
    elif service.scope == "url":
        target = args.target
        base = os.getcwd()
        if not target:
            print("Service %r probes a running app; pass --target <url>." % args.run)
            return 2
        # The run keeps the target as typed: history keys runs by it, and an
        # earlier run of `10.0.0.5` must still match. The stages that need a
        # URL complete it themselves; this says what they will use.
        url, why = complete_url(target)
        if why:
            print("Target  : %s, scanned as %s (%s)" % (target, url, why))
        ok, reason = dast_target_ok(target)
        if not ok:
            print("Refusing DAST target: %s" % reason)
            return 2
        print("DAST target check: %s" % reason)
        if probes_a_named_port(service):
            ok, reason = dast_target_live(target)
            if not ok:
                print("Refusing DAST target: %s" % reason)
                return 2
    elif service.scope == "aws":
        ok, reason = cloud_target_ok()
        if not ok:
            print("Refusing cloud query: %s" % reason)
            return 2
        ident, why = aws_identity()
        if not ident:
            print("No AWS identity in the credential chain: %s" % why)
            return 2
        target = ident["Account"]
        base = os.getcwd()
        # Masked on screen, whole in the evidence: this line is the one most
        # often pasted, and it carries the account twice.
        print("AWS identity: %s (account %s)"
              % (redact_identifiers(ident["Arn"]), mask_account(target)))
        state, detail = aws_identity_readonly(ident["Arn"])
        if state != "ok":
            # Never blocks: the operator may have no other identity. It is
            # said here and carried on the run, so a report made with a
            # write-capable identity says so for as long as the run exists.
            print("Identity read-only check: %s — %s" % (state, detail))
    elif service.scope == "host":
        # The subject is this machine, so there is no target to pass and none
        # to get wrong. Naming the host here is deliberate: unlike a finding
        # identity, which stays host-free so the same issue matches across
        # machines, an instrument check is only meaningful about one machine.
        target = socket.gethostname()
        base = os.getcwd()
    elif service.scope == "repo":
        target = resolve_repo(args.repo or env("REPO"))
        base = target or os.getcwd()
        if not target:
            print("No repo resolved. Pass --repo <checkout>.")
            return 2
    else:  # dir
        target = os.path.abspath(args.target or args.repo or os.getcwd())
        base = target

    print("Service : %s (%s) · usually %s" % (service.label, service.scope,
                                              service.rough_time))
    print("Target  : %s" % mask_account(target))
    # A target inside a cloud-sync folder is a fact about how long this will
    # take, and it is worth one line before the run rather than an hour of
    # working out why a small repository scans like an enormous one. Printed,
    # never acted on: the run is not changed, refused or capped by it.
    owner = sync_root(target)
    if owner:
        print("\033[33mNote    : the target is inside %s, a cloud-sync folder. "
              "If its files are\n          stored online-only, every scanner that "
              "walks the tree pays a download\n          per file, and the ones "
              "that read everything (gitleaks, semgrep) may\n          exhaust "
              "their budget before they finish. A local clone scans "
              "normally.\033[0m" % owner)
    print("Evidence: %s" % root)
    # The budgets this run runs under, printed before it runs (I12): a run
    # under a profile names the file and every value it changed; a run under
    # none says so. A profile that cannot be applied is refused here, with
    # the fault named, and no run directory exists to record it.
    try:
        profile = profile_for(root, args.profile)
    except ProfileError as exc:
        print("Profile refused: %s" % exc)
        print("  %s" % PROFILE_REFUSED_NOTE)
        LOG.error("REFUSED run: profile — %s", exc)
        return 2
    for line in profile_lines(profile.summary(
            service.key, target, stage_rows(service, target, base, profile))):
        print(line)
    print("")

    marks = {"ok": "\033[32mok\033[0m", "skipped": "\033[33m--\033[0m",
             "gap": "\033[33m??\033[0m", "error": "\033[31m!!\033[0m"}

    def on_progress(ev: dict) -> None:
        if ev["phase"] == "run":
            return              # carries no stage status
        if ev["phase"] == "budget":
            # The number that answers "is it slow or is it stuck?". It was left to the run page, and
            # the run page is not where a person sits while semgrep takes twenty minutes on a large
            # tree. It arrives just after the start line and before the wait, which is exactly when
            # it is wanted.
            sys.stdout.write("\033[90m%s≤%s\033[0m " % (
                "and again " if ev.get("again") else "", human_seconds(ev["timeout"])))
            sys.stdout.flush()
            return
        if ev["phase"] == "start":
            sys.stdout.write("  [%d/%d] %-9s %-9s … " % (
                ev["i"], ev["n"], ev["tool"], ev["mode"]))
            sys.stdout.flush()
        else:
            # How long it took, beside what it found. A forty-minute stage that
            # printed only its result left an operator with no idea what to
            # expect the next time, and no way to tell slow from stuck.
            took = ev.get("elapsed")
            # Redacted here as well as at the source. This line is the one an
            # operator copies into a message, and a stage detail is a string
            # some future read may build for itself.
            sys.stdout.write("%s %s%s\n" % (
                marks.get(ev["status"], ev["status"]),
                redact_identifiers(ev["detail"]),
                "  ·  %s" % human_seconds(took) if took is not None else ""))
            sys.stdout.flush()

    outcome = _execute_until_stopped(service, target, root, base, on_progress,
                                     profile, args.session)
    if outcome is None:
        return 130

    print("Coverage NOT included: %s" % service.not_covered)
    looked = _print_reading(root, str(outcome["run_id"]))
    if args.strict and not looked:
        print("\nStrict: exit %d. This run could not look at everything, so it cannot be "
              "read as clean." % RUN_EXIT_INCOMPLETE)
        return RUN_EXIT_INCOMPLETE
    return 0


def inventory_lines(man: dict) -> List[str]:
    """What a cloud inventory run found, for the terminal.

    Without this the headline read "0 finding(s) across 318 resources" and then
    "No squawk", and an operator who had just asked what is in the account was
    shown two numbers and a reassurance. The resources were read, aggregated
    and thrown away because no rule fired on them. An inventory is worth
    seeing whether or not a rule fired."""
    if man.get("service") != "cloudinventory":
        return []
    raw = os.path.join(man.get("_dir", ""), "raw", "cloud-inventory.json")
    try:
        with open(raw, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return []
    if not isinstance(data, dict):
        return []
    summary = inventory_summary(data)
    out = ["", "Inventory — %d resources, %d of %d enabled region(s) read"
           % (summary["resources"], summary["regions_read"],
              summary["regions_enabled"])]
    for domain in summary["domains"]:
        # Every count, zeros included. "0 EC2 instances" can be the single most
        # important line in a reading -- it is why nothing fired -- and a
        # filter that hid zeros would hide exactly that.
        parts = ["%d %s" % (i["count"], i["label"]) for i in domain["items"]]
        out.append("  %-9s %s" % (domain["label"] + ":", ", ".join(parts)))
    if summary["world_open_ports"]:
        out.append("  %-9s %s" % ("Open:",
                                  ", ".join(summary["world_open_ports"][:10])))
    out.extend(_compare_lines(man, summary))
    notes = inventory_notes(summary)
    if notes:
        out.append("")
        out.append("Worth knowing:")
        for note in notes:
            out.append("  - %s" % note)
    out.append("")
    out.append("What this does not tell you:")
    for caveat in inventory_caveats(summary):
        out.append("  - %s" % caveat)
    return out


def _compare_lines(man: dict, _summary: dict) -> List[str]:
    """The comparison against the previous reading, for the terminal.

    Read from the evidence root the run just wrote into, so the CLI says the
    same thing the page will."""
    root = os.path.dirname(os.path.abspath(man.get("_dir", "") or "."))
    runs = [m for m in list_runs(root) if m.get("service") == "cloudinventory"]
    pairs = []
    for row in runs:
        inv = _raw_of(row, "cloud-inventory.json")
        if inv:
            pairs.append((inv, _raw_of(row, "cloud-enablement.json")))
        if len(pairs) == 2:
            break
    if len(pairs) < 2:
        return []
    (new_inv, new_en), (old_inv, old_en) = pairs
    return diff_lines(compare_readings(old_inv, new_inv, old_en, new_en))


def _raw_of(man: dict, name: str) -> "Optional[dict]":
    try:
        with open(os.path.join(man.get("_dir", ""), "raw", name),
                  encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def profile_lines(summ: dict) -> List[str]:
    """The Profile block: the file and its source, then one line per value
    that differs from the built-in, then any note. Nothing is folded."""
    if not summ.get("path"):
        return ["Profile : none — built-in values"]
    changed = summ.get("changed") or []
    extra = summ.get("extra_args") or {}
    rules = summ.get("semgrep_rules") or []
    n = len(changed) + len(extra) + (1 if rules else 0)
    lines = ["Profile : %s (%s) — %s" % (
        summ["path"], summ["source"],
        ("%d value(s) differ from the built-in" % n) if n
        else "no value differs from the built-in")]
    for c in changed:
        lines.append("  %-13s %-26s = %-6s built-in %-6s %s"
                     % (c["stage"], c["key"], show_setting(c["value"]),
                        show_setting(c["builtin"]), c["section"]))
    for tool, args in sorted(extra.items()):
        lines.append("  %-13s %-26s + %s   [scanners.%s]"
                     % (tool, "extra_args", " ".join(args), tool))
    for r in rules:
        lines.append("  %-13s %-26s + %s (%d rule file(s))   [scanners.semgrep]"
                     % ("semgrep", "rules", r["path"], r["files"]))
    for note in summ.get("notes") or []:
        lines.append("  note: %s" % note)
    return lines


def cmd_config(args: argparse.Namespace) -> int:
    """`config show SERVICE [TARGET]`: the effective profile for a run that is
    not made — every setting, its value, the built-in and where the value
    came from — so a budget can be checked before an hour is spent on it."""
    words = list(args.config or [])
    if not words or words[0] != "show" or len(words) < 2:
        print("usage: squawk config show SERVICE [TARGET]   (see: squawk services)")
        return 2
    service = SERVICES.get(words[1])
    if not service:
        print("Unknown service %r. Available: %s" % (words[1], ", ".join(SERVICES)))
        return 2
    if len(words) > 2:
        target = words[2]
    elif service.scope == "repo":
        target = resolve_repo(args.repo or env("REPO")) or "<repo>"
    elif service.scope == "host":
        target = socket.gethostname()
    elif service.scope == "aws":
        target = "<account>"
    else:
        target = args.target or "<target>"
    root = args.evidence or env("EVIDENCE") or DEFAULT_EVIDENCE
    try:
        profile = profile_for(root, args.profile)
    except ProfileError as exc:
        print("Profile refused: %s" % exc)
        print("  %s" % PROFILE_REFUSED_NOTE)
        LOG.error("REFUSED config show: profile — %s", exc)
        return 2
    rows = stage_rows(service, target, os.getcwd(), profile)
    summ = profile.summary(service.key, target, rows)
    print(profile_lines(summ)[0])
    print("Service : %s (%s) · target %s\n" % (service.label, service.key, target))
    print("  %-13s %-26s %-8s %-9s %s" % ("stage", "setting", "value", "built-in", "from"))
    for st in summ["settings"]:
        print("  %-13s %-26s %-8s %-9s %s"
              % (st["stage"], st["key"], show_setting(st["value"]),
                 show_setting(st["builtin"]), st["section"]))
    for tool, extra in sorted(summ["extra_args"].items()):
        print("  %-13s %-26s + %s   [scanners.%s]" % (tool, "extra_args",
                                                     " ".join(extra), tool))
    for row in rows:
        if row.get("internal"):
            if not row.get("knobs"):
                print("  %-13s runs in-process — no budget applies" % row["stage"])
        elif not row.get("timeout_builtin"):
            print("  %-13s waits on an earlier stage's artifact — its budget is "
                  "set when that exists" % row["stage"])
    for note in summ["notes"]:
        print("  note: %s" % note)
    print("\nNothing was run. `squawk run %s` prints the same block before it runs."
          % service.key)
    return 0


# --------------------------------------------------------------------------- #
# Not-yet-built flags — announce honestly, never fake a pass.
# --------------------------------------------------------------------------- #


def cmd_prune(args: argparse.Namespace) -> int:
    """Show what retention would remove, and remove it only when asked.

    The dry run is the default because this is the one irreversible thing the
    tool does. Everything it would keep and why is printed too: a retention
    policy you cannot see the exceptions to is a policy you cannot trust."""
    root = args.evidence or env("EVIDENCE") or DEFAULT_EVIDENCE
    if not os.path.isdir(root):
        print("No evidence root at %s — nothing to prune." % root)
        return 1
    plan = plan_prune(root, args.trim_days, args.drop_days)
    n_all = len(plan["trim"]) + len(plan["drop"]) + len(plan["keep"])
    print("Evidence : %s" % root)
    print("Runs     : %d, %s on disk" % (n_all, human_bytes(plan["total"])))
    print("Policy   : trim the raw output of runs older than %d days; "
          "remove runs older than %d days" % (args.trim_days, args.drop_days))
    print()

    if plan["trim"]:
        print("Trim — keeps the manifest, findings, identities and digest; drops the")
        print("scanner's own output and the superseded timeline. Pages still render.")
        for r in plan["trim"]:
            print("  %s  %-28s %5.0f days  frees %s"
                  % (r["run_id"], _short(r["target"]), r["age_days"],
                     human_bytes(r["reclaim"])))
        print()
    if plan["drop"]:
        print("Remove — the run stops existing and this target's history gets shorter.")
        for r in plan["drop"]:
            print("  %s  %-28s %5.0f days  frees %s"
                  % (r["run_id"], _short(r["target"]), r["age_days"],
                     human_bytes(r["bytes"])))
        print()

    # Only the runs a protection actually rescued. Listing a run that is a day
    # old under "kept although old enough" says the policy did work it did not
    # do, and a policy you cannot see the real exceptions to is one you cannot
    # trust.
    guarded = [r for r in plan["keep"]
               if r["why"] and (r["age_days"] is None
                                or r["age_days"] >= min(args.trim_days, args.drop_days))]
    if guarded:
        print("Old enough to prune, kept because something still depends on them:")
        for r in guarded[:20]:
            print("  %s  %s" % (r["run_id"], "; ".join(r["why"])))
        if len(guarded) > 20:
            print("  ... and %d more" % (len(guarded) - 20))
        print()

    if not plan["trim"] and not plan["drop"]:
        print("Nothing is old enough to prune. Nothing was changed.")
        return 0

    print("Would free %s of %s." % (human_bytes(plan["reclaim"]),
                                    human_bytes(plan["total"])))
    if not args.apply:
        print()
        print("This was a dry run and nothing was removed. To carry it out:")
        print("  squawk prune --apply --trim-days %d --drop-days %d"
              % (args.trim_days, args.drop_days))
        return 0

    done = apply_prune(plan, by=who())
    print()
    print("Trimmed %d run(s), removed %d, freed %s."
          % (len(done["trimmed"]), len(done["dropped"]),
             human_bytes(done["reclaimed"])))
    for f in done["failed"]:
        print("  could not remove %s from %s: %s"
              % (f["part"], f["run_id"], f["error"]))
    print("A trimmed run keeps a pruned.json saying what went and when, so it "
          "reads as pruned rather than as a run that never had raw output.")
    return 1 if done["failed"] else 0


def _edit(text: str) -> Optional[str]:
    """Open $EDITOR on `text` and return what came back, or None if the editor
    failed. The buffer is written where the run will not be: a half-filled note
    in the evidence root would be a run directory nothing can read."""
    editor = os.environ.get("SQUAWK_EDITOR") or os.environ.get("EDITOR") or "vi"
    fd, path = tempfile.mkstemp(prefix="squawk-note-", suffix=".md")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        # The user's own $EDITOR on a file Squawk just made; a list, no shell.
        code = subprocess.call([*shlex.split(editor), path])  # noqa: S603
        if code != 0:
            sys.stderr.write("%s exited %d; nothing was written.\n"
                             % (editor, code))
            return None
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


def _notes_from_file(args: argparse.Namespace, target: str) -> int:
    """`note --from FILE`: every note block in the file, all or none.

    Each block is checked before any is written. A file where one note is
    incomplete records nothing and names every problem with its block number,
    so a review handed over as many notes never lands half in the locker."""
    try:
        with open(os.path.expanduser(args.from_file), encoding="utf-8") as fh:
            blocks = split_note_blocks(fh.read())
    except OSError as exc:
        sys.stderr.write("Cannot read %s: %s\n" % (args.from_file, exc.strerror or exc))
        return 2
    if not blocks:
        sys.stderr.write("No note in %s: a note starts with a title: line.\n"
                         % args.from_file)
        return 2
    parsed = [parse_note(b) for b in blocks]
    bad: List[Tuple[int, str]] = []
    seen: Dict[str, int] = {}
    for n, fields in enumerate(parsed, 1):
        title = (fields.get("title") or "").strip()
        for problem in note_problems(fields):
            bad.append((n, "block %d (%s): %s" % (n, title or "untitled", problem)))
        key = slug(title)
        if title and key in seen:
            bad.append((n, "block %d repeats the title of block %d: one identity, "
                           "one note" % (n, seen[key])))
        seen.setdefault(key, n)
    if bad:
        sys.stderr.write("Not recorded — %d of %d note(s) in %s need fixing:\n"
                         % (len({n for n, _ in bad}), len(blocks), args.from_file))
        for _n, line in bad:
            sys.stderr.write("  %s\n" % line)
        sys.stderr.write("Nothing was written.\n")
        return 2
    root = args.evidence or env("EVIDENCE") or DEFAULT_EVIDENCE
    print("Recording %d note(s) from %s" % (len(parsed), args.from_file))
    for fields in parsed:
        out = write_note(root, target, fields, attachments=args.attach,
                         session=args.session)
        print("  %s" % out["identity"])
    if args.attach:
        print("Attached to each: %s"
              % ", ".join(os.path.basename(a) for a in args.attach))
    if args.session:
        print("Session  : %s" % args.session)
    print("\nThese are findings recorded by hand. None is a scan: nothing was "
          "enumerated.")
    return 0


def cmd_note(args: argparse.Namespace) -> int:
    """Record a finding an operator found, as a sealed run.

    Refuses rather than writing something it would later have to explain away:
    a note with no title, no severity or no account of how it was found is an
    assertion rather than evidence, and the locker is worth exactly what its
    weakest entry is worth.
    """
    target = (args.target or args.repo or "").strip()
    if not target:
        sys.stderr.write(
            "A note needs a target: what the finding is about.\n"
            "  squawk note --target 10.10.1.5 --session thm-blue\n")
        return 2

    missing = [a for a in args.attach if not os.path.isfile(a)]
    if missing:
        sys.stderr.write("No such file: %s\n" % ", ".join(missing))
        return 2
    clashes = attachment_clashes(args.attach)
    if clashes:
        # Before the editor opens, so nobody types a note to have it refused.
        sys.stderr.write("Two attachments share a name, and the second would overwrite "
                         "the first in the run: %s\nRename one. Nothing was written.\n"
                         % "; ".join(clashes))
        return 2
    if args.from_file:
        return _notes_from_file(args, target)

    head = ("# target: %s\n# session: %s\n"
            % (target, args.session or "(none)"))
    if args.attach:
        head += "# attaching: %s\n" % ", ".join(os.path.basename(a)
                                                 for a in args.attach)
    text = _edit(head + NOTE_TEMPLATE)
    if text is None:
        return 2

    fields = parse_note(text)
    problems = note_problems(fields)
    if problems:
        sys.stderr.write("Not recorded — the note is incomplete:\n")
        for p in problems:
            sys.stderr.write("  %s\n" % p)
        sys.stderr.write("Nothing was written. Run it again to try once more.\n")
        return 2

    root = args.evidence or env("EVIDENCE") or DEFAULT_EVIDENCE
    out = write_note(root, target, fields, attachments=args.attach,
                     session=args.session)
    print("Recorded %s" % out["identity"])
    print("  Run      : %s" % out["run_dir"])
    attached = out["attachments"]
    if attached:
        print("  Attached : %s file(s), hashed into the run's digest" % attached)
    if args.session:
        print("  Session  : %s" % args.session)
    print("\nThis is one finding, recorded by hand. It is not a scan: nothing "
          "was\nenumerated, so nothing here says what was looked at and not "
          "found.")
    return 0


def cmd_disposition(args: argparse.Namespace) -> int:
    """`disposition SESSION --from FILE`: decisions about the session's
    findings, as one sealed run, all or none.

    Every block is checked before anything is written, and each must name a
    finding the session holds, by the ID the report and its CSV print: a
    decision about a finding that does not exist is a record of nothing.
    With no --from, the decisions in force and the template."""
    root = args.evidence or env("EVIDENCE") or DEFAULT_EVIDENCE
    session = (args.disposition or "").strip()
    if not session:
        sys.stderr.write("A decision belongs to a session: which engagement it is about.\n"
                         "  squawk disposition thm-blue --from decisions.txt\n")
        return 2
    try:
        known = tracked_keys(root, session)
        policy = load_profile(root).remediation()
    except ValueError as exc:
        sys.stderr.write("Refused: %s.\n" % exc)
        return 2
    if not args.from_file:
        # Every decision run in the root: one recorded in an earlier session
        # on the same target still applies to the finding here.
        decided, unreadable = load_dispositions(
            sorted(list_runs(root), key=lambda m: str(m.get("run_id") or "")))
        shown = 0
        for fid, k in sorted(known.items()):
            d = decision_for(decided, [(t, i) for t in k["targets"] for i in k["identities"]])
            if d:
                shown += 1
                print("  %-14s by %s%s · run %s\n    %s" % (
                    d.get("state"), d.get("by"),
                    " until %s" % d["expires"] if d.get("expires") else "", d.get("run"), fid))
        if not shown:
            print("No decision recorded about the findings in session %r." % session)
        for rid in unreadable:
            print("  run %s: its decisions could not be read; squawk verify says why" % rid)
        print("\nRecord decisions with: squawk disposition %s --from FILE\n"
              "The file, one block per decision, separated by ---:\n" % session)
        sys.stdout.write(DISPOSITION_TEMPLATE)
        return 0
    try:
        with open(os.path.expanduser(args.from_file), encoding="utf-8") as fh:
            blocks = split_note_blocks(fh.read())
    except OSError as exc:
        sys.stderr.write("Cannot read %s: %s\n" % (args.from_file, exc.strerror or exc))
        return 2
    parsed = [parse_note(b) for b in blocks]
    parsed = [f for f in parsed if any((v or "").strip() for v in f.values())]
    if not parsed:
        sys.stderr.write("No decision in %s: a decision starts with a finding: line.\n"
                         % args.from_file)
        return 2
    today = today_utc()
    bad: List[str] = []
    seen: Dict[str, int] = {}
    for n, fields in enumerate(parsed, 1):
        fid = (fields.get("finding") or "").strip()
        for problem in disposition_problems(fields, today, policy["accept_max_days"][0]):
            bad.append("block %d: %s" % (n, problem))
        if fid and fid not in known:
            bad.append("block %d: no finding %r in session %r; the IDs are the report's "
                       "ID lines and the CSV's id column" % (n, fid, session))
        if fid in seen:
            bad.append("block %d decides the same finding as block %d: one decision "
                       "per finding per file" % (n, seen[fid]))
        seen.setdefault(fid, n)
    if bad:
        sys.stderr.write("Not recorded — %d problem(s) in %s:\n" % (len(bad), args.from_file))
        for line in bad:
            sys.stderr.write("  %s\n" % line)
        sys.stderr.write("Nothing was written.\n")
        return 2
    out = write_disposition(root, session, parsed, known)
    print("Recorded %s decision(s) for session %s" % (out["decisions"], session))
    print("  Run      : %s" % out["run_dir"])
    for fields in parsed:
        print("  %-14s %s" % (fields["state"].strip().lower(), fields["finding"].strip()))
    print("\nEach is sealed with the evidence. A later decision about the same finding "
          "replaces\nit in the report; this one stays on record.")
    return 0


def cmd_accept_file(args: argparse.Namespace) -> int:
    """Accept that a scanner does not read a file in full, from --from FILE, as
    chained lines. Every block is checked before anything is written. With no
    --from, what is accepted now, and the blocks for the files that are not:
    all of it one file to fill in, so the listing is comments."""
    root = args.evidence or env("EVIDENCE") or DEFAULT_EVIDENCE
    target = os.path.abspath(args.target) if args.target \
        else resolve_repo(args.repo or env("REPO")) or ""
    runs = [m for m in list_runs(root) if m.get("target") == target]
    if not runs:
        sys.stderr.write("No run of %s in %s. Scan it first: an acceptance is about a "
                         "file a run listed.\n" % (target or "a target", root))
        return 2
    unread = unread_files(runs, target)
    problems: List[str] = []
    held = current_acceptances(root, target, problems)
    if problems:
        sys.stderr.write("The record of accepted files does not verify, so none applies "
                         "and none can be added: %s\n" % problems[0])
        return 1
    if args.from_file:
        return _accept_from_file(args.from_file, root, target, unread, held)
    in_force = set()
    for (scanner, name), ev in sorted(held.items()):
        ended = acceptance_ended(ev, os.path.join(target, name), today_utc())
        if not ended:
            in_force.add((scanner, name))
        print("# %s  %s · by %s · %s\n#   %s" % (
            scanner, name, ev["by"], "no longer holds: " + ended if ended
            else "until " + ev["expires"], " ".join(ev["reason"].split())))
    left = [row for row in unread if row not in in_force]
    if not left:
        print("# No file is waiting: every one the newest runs did not read in full is "
              "accepted." if unread else "# The newest runs list no file as not read in full.")
        return 0
    print("# %d file(s) not read in full and not accepted. Save this text to a file, fill "
          "it in, then:\n#   squawk accept-file --target %s --from FILE\n#"
          % (len(left), shlex.quote(target)))
    sys.stdout.write(acceptance_blocks(left))
    return 0


def _accept_from_file(path: str, root: str, target: str, unread: List[Tuple[str, str]],
                      held: Dict[Tuple[str, str], dict]) -> int:
    """Check every block in the file at `path`, then record them all or none."""
    try:
        with open(os.path.expanduser(path), encoding="utf-8") as fh:
            parsed = [parse_note(b) for b in split_note_blocks(fh.read())]
        max_days = load_profile(root).remediation()["accept_max_days"][0]
    except (OSError, ValueError) as exc:
        sys.stderr.write("Cannot read %s: %s\n" % (path, getattr(exc, "strerror", None) or exc))
        return 2
    parsed = [f for f in parsed if any((v or "").strip() for v in f.values())]
    bad = [] if parsed else ["no block in it: one starts with a file: line"]
    seen: Dict[Tuple[str, str], int] = {}
    for n, fields in enumerate(parsed, 1):
        key = (fields.get("scanner", ""), fields.get("file", ""))
        bad += ["block %d: %s" % (n, why) for why in
                acceptance_problems(fields, unread, held, today_utc(), max_days)]
        if key in seen:
            bad.append("block %d is about the same file and scanner as block %d" % (n, seen[key]))
        seen.setdefault(key, n)
    events: List[dict] = []
    if not bad:
        try:
            events = record_acceptances(root, target, parsed)
        except (OSError, ValueError) as exc:
            bad.append(str(exc))
    if bad:
        sys.stderr.write("Not recorded: %d problem(s) in %s:\n%s\nNothing was written.\n"
                         % (len(bad), path, "\n".join("  " + line for line in bad)))
        return 2
    for ev in events:
        print("  %-9s %s  %s%s" % (ev["state"], ev["scanner"], ev["file"],
                                   " until " + ev["expires"] if ev["expires"] else ""))
    print("Recorded in %s. It counts from the next run on; runs already made keep "
          "their result." % acceptances_path(root))
    return 0


def cmd_accept_settings(args: argparse.Namespace) -> int:
    """Accept that a scanner looks for less, or list the changes that keep findings open.
    It counts from the next run on."""
    root = args.evidence or env("EVIDENCE") or DEFAULT_EVIDENCE
    target = _target_as_scanned(args, root)
    waiting = changes_waiting(list_runs(root), target)
    problems: List[str] = []
    held = accepted_settings(root, target, problems)
    if problems:
        sys.stderr.write("The record of accepted settings does not verify, so none applies "
                         "and none can be added: %s\n" % problems[0])
        return 1
    if not args.scanner:
        for (stage, _digest), ev in sorted(held.items()):
            print("accepted  %s · by %s\n          %s" % (stage, ev["by"], ev["reason"]))
        for c in waiting:
            if (c.stage, c.settings) not in held:
                print("waiting   %s · %d finding(s) stay open: %s" % (c.stage, c.findings, c.words))
        if not (held or waiting):
            print("No change of settings keeps a finding of %s open." % (target or "a target"))
        return 0
    rows = sorted(held) if args.withdraw else [(c.stage, c.settings) for c in waiting]
    rows = [r for r in rows if r[0].partition(" ")[0] == args.scanner]
    if not rows:
        sys.stderr.write("Nothing to %s: %s of %s in the newest runs of %s.\n" % (
            ("withdraw", "no accepted settings", args.scanner, target) if args.withdraw else
            ("accept", "no change of settings keeps a finding open", args.scanner, target)))
        return 2
    try:
        events = record_accepted_settings(root, target, rows, "withdrawn" if args.withdraw
                                          else "accepted", args.by, args.reason)
    except (OSError, ValueError) as exc:
        sys.stderr.write("Not recorded: %s. Give --by ROLE and --reason TEXT.\n" % exc)
        return 2
    for ev in events:
        print("  %-9s %s" % (ev["state"], ev["stage"]))
    print("Recorded in %s. It counts from the next run on; runs already made keep their "
          "result." % accepted_settings_path(root))
    return 0


def _target_as_scanned(args: argparse.Namespace, root: str) -> str:
    """The target the way its runs name it: a folder by its full path, else as given."""
    if not args.target:
        return resolve_repo(args.repo or env("REPO")) or ""
    named = {m.get("target") for m in list_runs(root)}
    return args.target if args.target in named else os.path.abspath(args.target)


def _share_report(args: argparse.Namespace, root: str, session: str) -> int:
    """`report SESSION --share --out DIR`: the copy somebody else can be handed.

    Redacted and de-duplicated (squawk/report.py, plan 14), written to files
    rather than stdout so the Markdown and the page always travel together, and
    never into the evidence root."""
    if not args.out:
        sys.stderr.write("--share writes files: name a directory with --out.\n"
                         "  squawk report %s --share --out ~/reports\n" % session)
        return 2
    try:
        paths, model = write_share(root, session, os.path.expanduser(args.out),
                                   args.format, verify=verify_for_session(root, session),
                                   audience=args.audience)
    except ValueError as exc:
        sys.stderr.write("Refused: %s.\n" % exc)
        return 2
    except RuntimeError as exc:
        sys.stderr.write("No PDF: %s.\n" % exc)
        return 1
    if not model["runs"]:
        sys.stderr.write("No run carries the session tag %r; the files say so.\n" % session)
    for path in paths:
        print("wrote %s" % path)
    print("%d distinct finding(s), %d recorded by the reviewer, from %d run(s). "
          "Local paths, the user and host names and email addresses are removed."
          % (model["distinct"], len(model["reviewer"]), model["runs"]))
    return 0


def cmd_engagements(args: argparse.Namespace) -> int:
    """List or edit the target→engagement mapping the web UI groups and scopes
    by. The mapping assigns existing targets without re-scanning; a run's own
    `--engagement` tag is the fallback when a target is unmapped."""
    root = args.evidence or env("EVIDENCE") or DEFAULT_EVIDENCE
    items = list(args.engagements or [])
    action = (items[0] if items else "list").lower()
    rest = items[1:]
    if action == "list":
        assignments = load_engagements(root).get("assignments") or []
        if not assignments:
            print("No engagements mapped in %s." % engagements_path(root))
            print('Assign one:  squawk engagements assign "Acme web app" acme-*')
            return 0
        print("Engagements in %s:" % engagements_path(root))
        for a in assignments:
            print("  %-28s %s" % (a.get("engagement", ""), " ".join(a.get("match") or [])))
        return 0
    if action == "assign":
        if len(rest) < 2:
            sys.stderr.write("usage: squawk engagements assign NAME PATTERN [PATTERN ...]\n")
            return 2
        try:
            assign(root, rest[0], rest[1:])
        except ValueError as exc:
            sys.stderr.write("engagements: %s\n" % exc)
            return 2
        print("Assigned to %s: %s" % (rest[0], " ".join(rest[1:])))
        return 0
    if action == "unassign":
        if not rest:
            sys.stderr.write("usage: squawk engagements unassign PATTERN [PATTERN ...]\n")
            return 2
        unassign(root, rest)
        print("Removed: %s" % " ".join(rest))
        return 0
    sys.stderr.write("engagements: unknown action %r (use list, assign, unassign)\n" % action)
    return 2


def cmd_watch(args: argparse.Namespace) -> int:
    """List, add to or take from the CVE watchlist. Every change is a new chained
    line in the evidence root; nothing is edited, so `watch` with no action also
    says how many changes the list has seen."""
    root = args.evidence or env("EVIDENCE") or DEFAULT_EVIDENCE
    items = list(args.watch or [])
    action = (items[0] if items else "list").lower()
    rest = items[1:]
    problems: List[str] = []
    if action == "list":
        if rest:
            sys.stderr.write("usage: squawk watch [list]  (list takes no arguments)\n")
            return 2
        watched = current_watchlist(root, problems)
        for msg in problems:
            sys.stderr.write("watch: %s\n" % msg)
        if not watched:
            print("Nothing on the watchlist in %s." % watch_path(root))
            print('Add one:  squawk watch add CVE-2021-44228 --reason "log4shell"')
            return 1 if problems else 0
        changes = len(load_watch_events(root))
        print("Watching %d CVE(s) in %s (%d %schange(s) recorded):"
              % (len(watched), watch_path(root), changes,
                 "readable " if problems else ""))
        for cve, ev in watched.items():
            print("  %-18s since %s by %s%s" % (cve, ev.get("at", ""), ev.get("who", ""),
                                               "  · %s" % ev["reason"] if ev.get("reason") else ""))
        return 1 if problems else 0
    if action in ("add", "remove"):
        if len(rest) != 1:
            sys.stderr.write("usage: squawk watch %s CVE [--reason TEXT]\n" % action)
            return 2
        cve = rest[0].strip().upper()
        # The id is checked before the list is read: `remove log4j` used to
        # answer "not on the watchlist" and exit 0, as if it were a real id.
        if not is_cve_id(cve):
            sys.stderr.write("watch: not a CVE id: %r (expected CVE-YYYY-NNNN)\n" % cve)
            return 2
        on_list = cve in current_watchlist(root, problems)
        for msg in problems:
            sys.stderr.write("watch: %s\n" % msg)
        if action == "add" and on_list:
            print("%s is already on the watchlist; nothing written." % cve)
            return 0
        if action == "remove" and not on_list:
            print("%s is not on the watchlist; nothing written." % cve)
            return 0
        try:
            record_watch(root, cve, "watch" if action == "add" else "unwatch",
                         reason=args.reason or "")
        except ValueError as exc:
            sys.stderr.write("watch: %s\n" % exc)
            return 2
        print("%s %s the watchlist." % (cve, "added to" if action == "add" else "taken off"))
        return 0
    sys.stderr.write("watch: unknown action %r (use list, add, remove)\n" % action)
    return 2


def cmd_greps(args: argparse.Namespace) -> int:
    """The manual-review grep sweep — a backup to the scanners, grouped by the
    checklist's coverage areas. Every hit is a line to read, not a finding."""
    items = list(args.greps or [])
    if not items:
        sys.stderr.write("usage: squawk greps DIR [AREA]\n")
        return 2
    target = items[0]
    area = " ".join(items[1:]) or None
    if not os.path.isdir(target):
        sys.stderr.write("not a directory: %s\n" % target)
        return 2
    total = 0
    for name, hits in grep_sweep(target, area):
        total += len(hits)
        print("\n=== %s ===" % name)
        if not hits:
            print("  (no hits — read the code anyway; grep misses what it has no pattern for)")
            continue
        last = None
        for label, rel, line_no, text in hits:
            if label != last:
                print("  * %s" % label)
                last = label
            print("    %s:%d: %s" % (rel, line_no, text))
    print("\n%d line(s) to look at. A hit is a place to LOOK, not a finding." % total)
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    """One engagement as markdown on stdout.

    Read-only. Writes nothing: a report is a rendering of evidence, and a run
    directory is sealed.
    """
    root = args.evidence or env("EVIDENCE") or DEFAULT_EVIDENCE
    session = (args.report or "").strip()
    if not session:
        sys.stderr.write(
            "A report needs a session: which engagement to compile.\n"
            "  squawk report thm-blue --evidence ~/squawk-work\n"
            "Tag runs and notes with --session NAME as you go.\n")
        return 2
    if args.share:
        return _share_report(args, root, session)
    text, count = report_markdown(root, session, verify=verify_for_session(root, session))
    sys.stdout.write(text)
    if not text.endswith("\n"):
        sys.stdout.write("\n")
    # The count goes to stderr so a redirect captures the document alone.
    sys.stderr.write("\n%d finding(s) from session %r.\n" % (count, session))
    return 0


def cmd_sarif(args: argparse.Namespace) -> int:
    """One run as SARIF 2.1.0 on stdout.

    Read-only, and it writes nothing: a run directory is sealed, and a format
    conversion has no business inside one. Redirect it where you want it.

    Exit 1 rather than printing an empty document when there is no run to
    convert -- an empty SARIF is indistinguishable from a scan that found
    nothing, which is the one thing this tool will not do.
    """
    root = args.evidence or env("EVIDENCE") or DEFAULT_EVIDENCE
    runs = list_runs(root)
    if not runs:
        sys.stderr.write("No runs under %s. Run a scan first.\n" % root)
        return 1
    wanted = (args.sarif or "").strip()
    if wanted:
        picked = [r for r in runs if r.get("run_id") == wanted]
        if not picked:
            sys.stderr.write(
                "No run %r under %s. `squawk verify` lists them.\n"
                % (wanted, root))
            return 1
        man = picked[0]
    else:
        man = runs[0]                  # list_runs is newest first
    run_dir = man.get("_dir") or os.path.join(root, man.get("run_id") or "")
    doc = sarif_document(man, load_findings(run_dir))
    json.dump(doc, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    """Prove the evidence has not been edited since it was written.

    Three outcomes, never two. 0: every run verified. 1: something was altered,
    is missing, was added, or the chain is broken. 3: nothing was wrong and
    something could not be checked — a run written before digests carried file
    hashes, say. "Could not tell" is not a pass, so it does not exit 0."""
    root = args.evidence or env("EVIDENCE") or DEFAULT_EVIDENCE
    if not os.path.isdir(root):
        print("No evidence root at %s — nothing to verify." % root)
        return 1
    def show(r: dict) -> None:
        line = "  %s  %-28s %s" % (r["run_id"], _short(r["target"]), r["state"])
        if r["detail"]:
            line += " — %s" % r["detail"]
        print(line, flush=True)
        for note in r["notes"]:
            print("      note: %s" % note, flush=True)

    if not args.json:
        print("Evidence : %s" % root)
        print("Checking : one line per run as it is hashed, oldest first\n", flush=True)
    # Each run prints as it is checked rather than all at the end, so a large
    # root shows movement instead of silence — silence being the thing this
    # command exists to refuse.
    report = verify_root(root, progress=None if args.json else show,
                         accept_lost=args.reason if args.accept_lost else "")
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        if not report["runs"]:
            print("  (no runs)")
        print("\nChecked  : %s" % report["at"])
        if report.get("previous_at"):
            # Verify stamps are second-resolution, so two verifies in one
            # second print the same string and "then" and "now" read as the
            # same moment — which makes the anchor look like it compared
            # against itself. Say which it is.
            same = report["previous_at"] == report["at"]
            print("Previous : %s%s — every digest seen then was compared with now"
                  % (report["previous_at"],
                     " (the verify before this one, within the same second)" if same else ""))
        else:
            print("Previous : none — the newest run and the newest ledger line are "
                  "covered from the next verify on")
        pruned = report.get("pruned_runs") or []
        if pruned:
            print("\nRetention record, %s — %s" % (report["retention"]["state"],
                                                   report["retention"]["detail"]))
            print("Relied on for the lines above. A record, not a proof: anyone who "
                  "can write this\nroot can add one. Each is listed so you can "
                  "recognise the ones you did:")
            for r in pruned:
                what = ("removed" if r["kind"] == "drop"
                        else "trimmed %s from" % ", ".join(r.get("parts") or []))
                print("  %s  %s %s by %s" % (r["at"], what, r["run_id"], r["by"] or "?"))
        _print_ledgers(report)
        print("\n%s" % report["summary"])
        print("\nWhat this proves: no file in a verified run changed since the run "
              "wrote it,\nand each run proves the one before it existed. What it does "
              "not prove:\nwho wrote it. There are no signatures here.")
    try:
        path = save_verify(root, report)
        if not args.json:
            print("\nRecorded in %s, which the Overview reads." % path)
    except OSError as exc:
        print("could not record the result: %s" % exc)
    return report["exit"]


def _print_ledgers(report: dict) -> None:
    """The verify's line for each ledger, the losses accepted so far, and what
    to do about one that is not."""
    print("")
    for key, name in (("ledger", "Decisions ledger"), ("checklist", "Checklist ledger"),
                      ("watchlist", "Watchlist"), ("accepted", "Accepted files"),
                      ("settings", "Accepted settings")):
        print("%s: %s — %s" % (name, report[key]["state"], report[key]["detail"]))
    for row in report["losses"]:
        print("Loss accepted: %s  %s by %s (%s): %s" % tuple(
            row.get(k) or "?" for k in ("at", "record", "by", "reason", "detail")))
    if any(report[key]["lost"] for key in ("ledger", "retention", "checklist",
                                           "watchlist", "accepted", "settings")):
        print("A line that was there is gone. Put the file back from a backup. If that "
              "cannot be done,\n`squawk verify --accept-lost --reason TEXT` records why "
              "and starts from what is left.")


def _short(target: str) -> str:
    """A target short enough for a list, with the account masked.

    Its web sibling `_short_target` has always called `mask_account`; this one
    did not, so `--verify` and `--prune` printed every run's account id in full
    -- a transcript somebody pastes. Found in review, 2026-09-18.
    """
    if "/" in target and not target.startswith(("image:", "http")):
        return os.path.basename(target.rstrip("/")) or target
    return mask_account(target)[:28]


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def cmd_intel(root: str, force: bool = False) -> bool:
    """Fetch the per-CVE detail for every CVE the estate currently carries.

    Scoped to the estate on purpose. Fetching the whole of NVD would be a
    different tool and a worse neighbour; what a reader needs is the context for
    the CVEs actually in front of them. The key, where there is one, comes from
    the environment and rides in a header: never on argv, which is visible in
    the process table."""
    live, _vanished, _by_target = estate_runs(root)
    if not live:
        print("\nPer-CVE detail: no live targets, so there is nothing to look up.")
        return True
    cves = sorted(estate_cves(list(live.values()), load_findings))
    print("\nPer-CVE detail (OSV + NVD) -> %s" % intel_dir(root))
    if not cves:
        print("  no CVE-bearing findings in the newest run of any live target")
        return True
    key = os.environ.get("SQUAWK_NVD_API_KEY") or ""
    ok, lines = fetch_intel(root, cves, force=force, api_key=key or None)
    print("\n".join(lines))
    return ok


def _add_run_flags(p: argparse.ArgumentParser) -> None:
    """The headless run, and how it reports to a script."""
    p.add_argument("--run", metavar="SERVICE", help="run one service headless and exit")
    p.add_argument("--strict", action="store_true",
                   help="with run: exit %d when a source did not fully report "
                        "(SQUAWK 7600). Findings do not change the exit code"
                        % RUN_EXIT_INCOMPLETE)


def _add_record_args(p: argparse.ArgumentParser) -> None:
    """The commands that record what a person decided, from a filled-in file."""
    p.add_argument("--from", dest="from_file", metavar="FILE",
                   help="with note: record every note in FILE without opening an "
                        "editor (fenced blocks starting with title:, or blocks "
                        "separated by ---); all or none. With disposition: every "
                        "decision in FILE, blocks separated by ---; all or none. With "
                        "accept-file: every block in FILE; all or none")
    p.add_argument("--disposition", nargs="?", const="", metavar="SESSION",
                   help="record decisions about a session's findings (in progress, "
                        "fixed, risk accepted, false positive) from --from FILE, as "
                        "a sealed run; with no --from, list the decisions and print "
                        "the template")
    p.add_argument("--accept-file", action="store_true",
                   help="accept that a scanner does not read a file of --target (or "
                        "--repo) in full, so `run --strict` stops failing on it, from "
                        "--from FILE; with no --from, list what is accepted and print "
                        "the blocks to fill in")
    p.add_argument("--accept-settings", action="store_true",
                   help="accept that a scan of --target (or --repo) looks for less since its "
                        "settings changed, with --scanner, --by and --reason: what it no "
                        "longer looks for leaves the open list and is never called fixed; "
                        "with no --scanner, list the changes that keep findings open")
    p.add_argument("--scanner", default="", metavar="NAME",
                   help="with accept-settings: the scanner whose change is meant")
    p.add_argument("--by", default="", metavar="ROLE",
                   help="with accept-settings: the role that decided, not a person's name")
    p.add_argument("--withdraw", action="store_true",
                   help="with accept-settings: end the acceptance; the findings open again "
                        "at the next run")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="squawk",
        description=(
            "Local, single-user orchestrator for open-source scanners.\n"
            "\n"
            "Start here:\n"
            "  squawk doctor                 what is installed, and what is missing\n"
            "  squawk install                provision the scanner toolbench (Unix)\n"
            "  squawk services               every service and what each one\n"
            "                                does NOT cover\n"
            "  squawk run SERVICE --repo DIR scan a checkout\n"
            "  squawk serve                  the read-only web UI, on loopback\n"
            "\n"
            "Everything else:\n"
            "  feeds | update | status | stop | restart | install-service |\n"
            "  sync-baselines | verify | prune | config show | version\n"
            "\n"
            "Subcommands are the spelling going forward. Every flag below still\n"
            "works, and each subcommand is the flag of the same name."),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Docs: README.md, then docs/CHARTER.md for the rules this holds "
               "itself to.")
    p.add_argument("--repo", help="repo target (default: nearest git checkout)")
    p.add_argument("--target", help="explicit target for dir/image scopes")
    p.add_argument("--evidence", help="evidence root (default ~/scan-evidence)")
    p.add_argument("--profile", metavar="PATH",
                   help="squawk.toml to run under (default: SQUAWK_PROFILE, then "
                        "squawk.toml in the evidence root)")
    p.add_argument("--config", nargs="+", metavar="ARG",
                   help="config show SERVICE [TARGET]: the effective profile, "
                        "without running anything")
    # No parser default, on purpose: `stop` has to tell a port the operator
    # typed from the built-in one, and a default is indistinguishable from
    # typing it. main() fills in DEFAULT_PORT for everything that serves.
    p.add_argument("--port", type=int, default=None,
                   help="web UI port (default %d)" % DEFAULT_PORT)
    p.add_argument("--host", default="127.0.0.1", help="loopback only")
    p.add_argument("--gh-repo", help="owner/name for GitHub baselines")
    p.add_argument("--doctor", action="store_true", help="preflight and exit")
    p.add_argument("--intel", action="store_true",
                   help="with feeds: also fetch per-CVE detail (OSV and NVD) for "
                        "every CVE in the estate")
    p.add_argument("--attack", action="store_true",
                   help="with feeds: also fetch MITRE's CAPEC catalogue and Enterprise "
                        "ATT&CK (about 55 MB) for the derived technique table")
    p.add_argument("--refetch", action="store_true",
                   help="with feeds --intel: re-fetch detail already cached")
    p.add_argument("--feeds", action="store_true",
                   help="refresh the CISA KEV and EPSS exploitability feeds and exit")
    p.add_argument("--install", action="store_true",
                   help="install the scanner toolbench (runs install-tools.sh)")
    p.add_argument("--update", action="store_true",
                   help="update the OS, the scanners, their vulnerability "
                        "databases and the ZAP image")
    _add_run_flags(p)
    p.add_argument("--list-services", action="store_true", help="list kiosk services")
    p.add_argument("--sync-baselines", action="store_true",
                   help="pull per-finding baselines from GitHub issues and exit")
    p.add_argument("--verify", action="store_true",
                   help="check every run in the evidence root against its digest "
                        "and the chain, and the decisions ledger, then exit")
    p.add_argument("--accept-lost", action="store_true",
                   help="with verify: accept that a ledger's newest line, seen by an "
                        "earlier verify, is gone for good. Needs --reason; both are "
                        "kept and shown by every verify after")
    p.add_argument("--json", action="store_true",
                   help="with verify: print the whole report as one JSON document")
    p.add_argument("--note", action="store_true",
                   help="record a finding you found yourself: opens $EDITOR "
                        "with a template, writes it as a sealed run")
    _add_record_args(p)
    p.add_argument("--session", "--engagement", dest="session", default="", metavar="NAME",
                   help="the engagement this run or note belongs to (also groups "
                        "it in the web UI), so a report can be compiled from it later")
    p.add_argument("--engagements", nargs="*", default=None, metavar="ARG",
                   help="map targets to engagements for the web UI (no re-scan): "
                        "`engagements` lists the mapping; `engagements assign NAME "
                        "PATTERN...` adds target globs (e.g. acme-*); `engagements "
                        "unassign PATTERN...` removes them")
    p.add_argument("--watch", nargs="*", default=None, metavar="ARG",
                   help="the CVE watchlist the Intel page flags: `watch` lists it; "
                        "`watch add CVE [--reason TEXT]` adds one; `watch remove CVE "
                        "[--reason TEXT]` takes one off. Append-only and chained; "
                        "`squawk verify` checks it")
    p.add_argument("--reason", default="", metavar="TEXT",
                   help="with watch add or remove, or verify --accept-lost: why, "
                        "recorded with the entry")
    p.add_argument("--greps", nargs="*", default=None, metavar="DIR",
                   help="manual-review grep sweep, a backup to the scanners, over a "
                        "directory: `greps DIR [AREA]`. High recall — a hit is a "
                        "line to read, not a finding. Pairs with the Checklist page")
    p.add_argument("--attach", action="append", default=[], metavar="FILE",
                   help="with note: a file to copy into the run and hash into "
                        "its digest (repeatable). A screenshot that can be "
                        "swapped afterwards proves nothing")
    p.add_argument("--report", nargs="?", const="", metavar="SESSION",
                   help="compile the runs and notes carrying this session tag "
                        "into one markdown report on stdout, with what each "
                        "service did NOT cover stated before the findings")
    p.add_argument("--share", action="store_true",
                   help="with report: write the copy somebody else can be handed, "
                        "with local paths, user and host names and email addresses "
                        "removed and each finding listed once, to --out")
    p.add_argument("--out", metavar="DIR",
                   help="with report --share: the directory for the report files "
                        "(refused inside the evidence root)")
    p.add_argument("--format", choices=SHARE_FORMATS, default="both",
                   help="with report --share: md, html, both (default), pdf, or "
                        "csv (every finding as a row). pdf needs headless Chromium")
    p.add_argument("--audience", choices=AUDIENCES, default="engineer",
                   help="with report --share: engineer (default: every finding with "
                        "its location and evidence) or executive (what an attacker "
                        "can do, the reviewer's findings, what was not covered; "
                        "html or pdf)")
    p.add_argument("--sarif", nargs="?", const="", metavar="RUN",
                   help="print one run as SARIF 2.1.0 on stdout (default: the "
                        "newest run). A scanner that read nothing is an "
                        "unsuccessful invocation carrying its denominator, and "
                        "a correlation that could not be evaluated is a "
                        "notApplicable result -- both survive into GitHub code "
                        "scanning")
    p.add_argument("--prune", action="store_true",
                   help="show what retention would remove from the evidence root")
    p.add_argument("--apply", action="store_true",
                   help="with prune: actually remove it (the default is a dry run)")
    p.add_argument("--trim-days", type=int, default=DEFAULT_TRIM_DAYS,
                   metavar="N", help="prune: drop raw output from runs older than N "
                                     "days (default %d)" % DEFAULT_TRIM_DAYS)
    p.add_argument("--drop-days", type=int, default=DEFAULT_DROP_DAYS,
                   metavar="N", help="prune: remove runs older than N days entirely "
                                     "(default %d)" % DEFAULT_DROP_DAYS)
    p.add_argument("--open", action="store_true",
                   help="open the browser once the server is up")
    p.add_argument("--version", action="version", version="squawk %s" % version_text())
    p.add_argument("--daemon", action="store_true",
                   help="start the web UI in the background (pid file under the "
                        "evidence root; output to squawk-serve.log)")
    p.add_argument("--status", action="store_true",
                   help="is the web UI running, and is it answering? then exit")
    p.add_argument("--stop", action="store_true",
                   help="stop the running web UI (a scan in progress is recorded "
                        "as aborted) and exit")
    p.add_argument("--restart", action="store_true",
                   help="stop the web UI if running, then start it in the background")
    p.add_argument("--install-service", action="store_true",
                   help="write a systemd user unit so Squawk starts at login "
                        "(Kali); prints the enable commands, does not run them")
    return p


def list_services() -> int:
    titles = {
        "web": "Web / network", "code": "Code & supply chain", "cloud": "Cloud",
        "ai": "AI", "host": "Host (the machine squawk runs on)",
    }
    print("Services, by domain:\n")
    for domain in DOMAINS:
        in_domain = [s for s in SERVICES.values() if s.domain == domain]
        if not in_domain:
            continue
        print("%s:" % titles.get(domain, domain))
        for s in in_domain:
            print("  %-11s %-18s %-6s %s" % (s.key, s.label, s.scope, s.rough_time))
            print("              tools: %s" % ", ".join(s.stages))
            print("              not covered: %s\n" % s.not_covered)
    return 0


SUBCOMMANDS = {
    "serve": [], "run": ["--run"], "doctor": ["--doctor"], "feeds": ["--feeds"],
    "update": ["--update"], "install": ["--install"], "services": ["--list-services"],
    "status": ["--status"], "stop": ["--stop"], "restart": ["--restart"],
    "install-service": ["--install-service"], "sync-baselines": ["--sync-baselines"],
    "prune": ["--prune"], "verify": ["--verify"], "version": ["--version"],
    "config": ["--config"],
    "sarif": ["--sarif"],
    "note": ["--note"],
    "report": ["--report"],
    "disposition": ["--disposition"],
    "accept-file": ["--accept-file"], "accept-settings": ["--accept-settings"],
    "engagements": ["--engagements"],
    "greps": ["--greps"],
    "watch": ["--watch"],
}


def _translate_argv(argv: Optional[List[str]]) -> List[str]:
    """`squawk run customs --target X` is `--run customs --target X`. Subcommands
    are the professional spelling; the flags stay, so nothing already written
    down stops working."""
    args = list(argv if argv is not None else sys.argv[1:])
    if not args or args[0].startswith("-") or args[0] not in SUBCOMMANDS:
        return args
    head, rest = args[0], args[1:]
    if head == "run":
        if rest and not rest[0].startswith("-"):
            return ["--run", rest[0], *rest[1:]]
        return ["--run", "", *rest]
    return [*SUBCOMMANDS[head], *rest]


def _misplaced_flag(args: argparse.Namespace) -> str:
    """The refusal for a flag given to a command that would take it and drop
    it, or "" when every flag has its command. The operator would believe the
    reason was kept, the feed fetched, or the exit code checked."""
    for flag, given in (("--attack", args.attack), ("--intel", args.intel),
                        ("--refetch", args.refetch)):
        if given and not args.feeds:
            return "%s goes with `squawk feeds`; nothing else fetches" % flag
    if args.accept_lost and not args.verify:
        return "--accept-lost goes with `squawk verify`; nothing else reads the ledgers"
    if args.accept_lost and not args.reason.strip():
        return ("--accept-lost needs --reason TEXT: it is kept with your name and shown by "
                "every verify after this one")
    if args.reason and args.watch is None and not (args.accept_lost or args.accept_settings):
        return ("--reason goes with `squawk watch add|remove CVE`, `squawk accept-settings` or "
                "`squawk verify --accept-lost`; nothing else records it")
    if (args.by or args.scanner or args.withdraw) and not args.accept_settings:
        return ("--scanner, --by and --withdraw go with `squawk accept-settings`; nothing "
                "else reads them")
    if args.strict and args.run is None:
        return "--strict goes with `squawk run SERVICE`; nothing else reads it"
    return ""


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(_translate_argv(argv))
    # Whether a port was TYPED is a fact only the parser knows, and it is the
    # fact `stop` needs: the port is a check there, and a check that was never
    # asked for must not run. With a parser default, `stop --evidence X` on a
    # server at any other port arrived carrying 8787 as if somebody had typed
    # it, and was refused -- the field check failed 29 of 85 that way, every
    # later section talking to the server the first one could not stop
    # (2026-10-09). The four unit tests for the check called cmd_stop directly
    # and never saw the parser.
    port_typed = args.port is not None
    if not port_typed:
        args.port = DEFAULT_PORT
    misplaced = _misplaced_flag(args)
    if misplaced:
        sys.stderr.write(misplaced + "\n")
        return 2

    # The floor, said on every command rather than only in `doctor`. Below it
    # a run still completed and wrote evidence that looked exactly like
    # evidence from a supported interpreter — measured on python:3.8,
    # 2026-09-08 — and evidence that cannot be told from the real thing is the
    # failure this tool is built around. It warns rather than refuses: being
    # stranded is worse than being told, and the message names both versions.
    if sys.version_info < (3, 9):
        sys.stderr.write(
            "squawk: running on Python %s, below the supported floor of 3.9. "
            "Results from this run are not covered by the test suite, which "
            "gates on 3.9.\n" % ".".join(str(n) for n in sys.version_info[:3]))

    # Logging comes up before anything else can refuse, run or serve, so that
    # every one of those leaves a record. It is on by default.
    setup_logging(args.evidence or env("EVIDENCE") or DEFAULT_EVIDENCE)
    LOG.info("invoked: %s", " ".join(argv if argv is not None else sys.argv[1:]))

    if args.host:
        guard_host(args.host)

    root0 = args.evidence or env("EVIDENCE") or DEFAULT_EVIDENCE
    if args.status:
        return cmd_status(root0)
    if args.stop:
        # The port is a check, not a selector -- see cmd_stop. Passed through
        # only when the operator typed one, which `args.port` alone cannot say.
        return cmd_stop(root0, port=args.port if port_typed else None)
    if args.install_service:
        return cmd_install_service(args, root0)
    if args.restart:
        if read_pid_file(root0):
            cmd_stop(root0)
        args.daemon = True
    if args.install or args.update:
        # The zipapp has no "beside": it is one file, for a machine that cannot
        # clone the repository — and that is exactly the machine with no
        # scanners on it. `installer_script` reads the copy the build carries
        # inside the package when there is no checkout.
        script, how = installer_script()
        if not script:
            print("Cannot run the installer: %s." % how)
            return 1
        root = args.evidence or env("EVIDENCE") or DEFAULT_EVIDENCE
        print("Installer: %s (%s)" % (script, how))
        try:
            rc = run_installer("update" if args.update else "install", root, script)
        finally:
            # Only what this process extracted, and only the directory it made.
            if how.startswith("carried"):
                shutil.rmtree(os.path.dirname(script), ignore_errors=True)
        if args.update:
            print("\nExploitability feeds:")
            _ok, lines = update_feeds(root)
            print("\n".join(lines))
        return rc
    if args.feeds:
        froot = args.evidence or env("EVIDENCE") or DEFAULT_EVIDENCE
        print("Exploitability feeds -> %s" % os.path.join(froot, FEEDS_DIRNAME))
        ok, lines = update_feeds(froot)
        print("\n".join(lines))
        # The CWE catalogue rides with the feeds: one 0.6 MB file that names
        # every weakness the Intel page counts.
        cwe_ok, cwe_lines = update_cwe(froot)
        print("\n".join(cwe_lines))
        ok = ok and cwe_ok
        if args.attack:
            att_ok, att_lines = update_attack(froot)
            print("\n".join(att_lines))
            ok = ok and att_ok
        if args.intel:
            ok = cmd_intel(froot, force=args.refetch) and ok
        return 0 if ok else 1
    if args.doctor:
        return doctor(args)
    if args.list_services:
        return list_services()
    if args.config:
        return cmd_config(args)
    if args.run == "":
        print("run needs a service: squawk run <service> [--target ...]. "
              "See: squawk services")
        return 2
    if args.run:
        return cmd_run(args)
    if args.note:
        return cmd_note(args)
    if args.report is not None:
        return cmd_report(args)
    if args.disposition is not None:
        return cmd_disposition(args)
    if args.accept_file or args.accept_settings:
        return (cmd_accept_file if args.accept_file else cmd_accept_settings)(args)
    if args.engagements is not None:
        return cmd_engagements(args)
    if args.watch is not None:
        return cmd_watch(args)
    if args.greps is not None:
        return cmd_greps(args)
    if args.sarif is not None:
        return cmd_sarif(args)
    if args.verify:
        return cmd_verify(args)
    if args.prune:
        return cmd_prune(args)
    if args.sync_baselines:
        root = args.evidence or env("EVIDENCE") or DEFAULT_EVIDENCE
        repo = resolve_repo(args.repo or env("REPO"))
        gh_repo = resolve_gh_repo(args.gh_repo, repo)
        if not gh_repo:
            print("No GitHub repo resolved. Pass --gh-repo owner/name "
                  "or set SQUAWK_GH_REPO.")
            return 2
        ok, msg, cache = sync_baselines(root, gh_repo)
        print(("synced — %s" if ok else "not synced — %s") % msg)
        for tool, e in sorted((cache.get("scanners") or {}).items()):
            print("  %-9s %-8s %s" % (tool, e["status"], e["reason"]))
        return 0 if ok else 1

    # Default action: serve the loopback web UI (also on --open).
    if args.daemon:
        return start_daemon(args, root0)
    return serve_web(args)


__all__ = [
    'RUN_EXIT_INCOMPLETE',
    'SUBCOMMANDS',
    'build_parser',
    'cmd_accept_file',
    'cmd_accept_settings',
    'cmd_config',
    'cmd_disposition',
    'cmd_engagements',
    'cmd_greps',
    'cmd_intel',
    'cmd_note',
    'cmd_prune',
    'cmd_report',
    'cmd_run',
    'cmd_sarif',
    'cmd_verify',
    'cmd_watch',
    'doctor',
    'inventory_lines',
    'list_services',
    'main',
    'profile_lines',
]
