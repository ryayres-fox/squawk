"""Running other programs: the scanner subprocess, the registry of children
Squawk has started, stopping them and the containers they run, and the
environment each child gets.

Split from `core` so the domain model does no process I/O. This
module imports nothing from squawk: it is the bottom layer. Each module that
runs a program imports from here; `squawk.run_cmd` and the rest still resolve,
because the package star-imports this module as it does every other. A test
that patches one of these names patches it in the module that looks it up.
"""

import contextlib
import logging
import os
import shutil
import signal
import subprocess
import threading
import time
from typing import Callable, Dict, List, Mapping, NamedTuple, Optional, Tuple

# The same logger `core` writes to: `logging.getLogger` returns one object per
# name.
LOG = logging.getLogger("squawk")

#: The exit code of a program stopped because it ran past its time, as
#: `timeout(1)` uses it.
TIMED_OUT = 124

#: How a program's output is read. A file name need not be UTF-8, and one name
#: that was not used to end the run and lose what every scanner had found. The
#: bytes that are not text read as U+FFFD, which leaves a JSON report readable.
_BAD_BYTES = "replace"


def env(name: str) -> Optional[str]:
    """SQUAWK_* first, TOWER_* honoured as the pre-rename name so an existing
    shell or script keeps working rather than silently falling back to a
    default — a config that stops being read without saying so is its own
    silent failure."""
    val = os.environ.get("SQUAWK_" + name)
    if val:
        return val
    return os.environ.get("TOWER_" + name)


def capture(argv: List[str], timeout: float) -> Tuple[str, str]:
    """Run a short command (a scanner's version query) and return its stdout
    and stderr. Raises what `subprocess.run` raises; the caller decides what a
    failure means."""
    out = subprocess.run(argv, capture_output=True, timeout=timeout,
                         env=child_env(argv),
                         encoding="utf-8", errors=_BAD_BYTES)
    return out.stdout or "", out.stderr or ""


def ask(argv: List[str], timeout: float) -> Tuple[int, str, str]:
    """Run a short query (git, say) and return its exit code, stdout and
    stderr. A failure to run it is a code, not an exception: 127 when the
    program is missing, 124 when it ran past `timeout`, 126 for any other
    start failure, with the reason in stderr."""
    try:
        out = subprocess.run(argv, capture_output=True, timeout=timeout,
                             env=child_env(argv),
                             encoding="utf-8", errors=_BAD_BYTES)
    except FileNotFoundError as exc:
        return 127, "", str(exc)
    except subprocess.TimeoutExpired:
        return TIMED_OUT, "", "no answer within %ss" % timeout
    except (OSError, subprocess.SubprocessError) as exc:
        return 126, "", str(exc)
    return out.returncode, out.stdout or "", out.stderr or ""


# --------------------------------------------------------------------------- #
# Subprocess runner
# --------------------------------------------------------------------------- #


# Every scanner Squawk starts, while it runs. Kept so that stopping Squawk
# stops them: before this existed, `squawk stop` recorded a scan as aborted and
# exited, and the scanner it had started — an active DAST probe, say — kept
# attacking the target for up to ninety more minutes. "Aborted" was a claim
# about a file, not about the traffic. Each child runs in its own session so
# its whole tree can be signalled at once, and docker's client forwards the
# signal into the container it started.
_CHILDREN: Dict[int, "subprocess.Popen[str]"] = {}
_CHILDREN_LOCK = threading.Lock()
CHILD_GRACE_SECONDS = 5.0

# Set by the server on its way out, before it kills anything. A stage whose
# scanner was killed used to return an error and the run went on to write a
# normal manifest — the reason the scan ended (the operator stopped it) was
# lost, and "aborted" was never recorded. With this set, the engine stops at
# the next stage boundary and the run is written up as aborted, with why.
STOP_REQUESTED = threading.Event()


class RunInterrupted(BaseException):
    """Raised inside a run when the server is stopping. A BaseException, like
    KeyboardInterrupt, so nothing that catches Exception swallows it and the
    run is recorded as aborted by `execute_service`."""

    def __str__(self) -> str:
        return "server stopped mid-run"


#: How long what is left of a group gets once its first process has gone.
_WORKER_GRACE_SECONDS = 1.0


def _group_alive(pgid: int) -> bool:
    """Whether any process is left in this process group."""
    try:
        os.killpg(pgid, 0)
    except OSError:
        return False
    return True


def _kill_group(proc: "subprocess.Popen[str]", grace: float = CHILD_GRACE_SECONDS) -> None:
    """SIGTERM the child's process group, wait, then SIGKILL what is left.

    What is left includes the workers of a scanner whose first process has
    gone. This stopped at that process, so a worker that ignored SIGTERM, or
    held the output open after the scanner had exited, went on with the scan
    after the run said it had stopped."""
    for sig, wait in ((signal.SIGTERM, grace), (signal.SIGKILL, 1.0)):
        if proc.poll() is not None:
            break
        try:
            os.killpg(proc.pid, sig)
        except OSError:
            try:
                proc.send_signal(sig)
            except OSError:
                break
        try:
            proc.wait(timeout=wait)
        except subprocess.TimeoutExpired:
            continue
    until = time.monotonic() + min(grace, _WORKER_GRACE_SECONDS)
    while _group_alive(proc.pid) and time.monotonic() < until:
        time.sleep(0.02)
    with contextlib.suppress(OSError):
        os.killpg(proc.pid, signal.SIGKILL)


#: How many Ctrl-Cs one cleanup step absorbs before it gives up and says so.
CLEANUP_TRIES = 3


def _despite_interrupts(step: "Callable[[], object]", what: str) -> Optional[KeyboardInterrupt]:
    """Run one cleanup step to its end even if Ctrl-C arrives during it. Each
    interrupt is kept and the step run again, up to CLEANUP_TRIES times.
    Returns the first interrupt, or None; past the limit it logs that the step
    did not finish rather than letting the caller believe it did."""
    late: Optional[KeyboardInterrupt] = None
    for _try in range(CLEANUP_TRIES):
        try:
            step()
            return late
        except KeyboardInterrupt as exc:
            late = late or exc
    LOG.error("%s did not finish: interrupted %d times", what, CLEANUP_TRIES)
    return late


def _end_child(proc: "subprocess.Popen[str]", cmd: List[str]
               ) -> "Tuple[Optional[Dict[str, object]], Optional[KeyboardInterrupt]]":
    """End a scanner for good: its process group, then the container it
    started. Returns `stop_container`'s record (None when it started no
    container) and a Ctrl-C that arrived meanwhile, for the caller to raise
    once the scanner is gone.

    A second Ctrl-C used to land in `_kill_group`'s grace wait and end the
    cleanup there: no SIGKILL and no `stop_container`, so a ZAP container went
    on attacking the target under a run already written up as aborted (fixed
    2026-12-17). Now an interrupt only cuts the waiting short. The group gets SIGKILL at once and
    the container is still stopped by name."""
    late: Optional[KeyboardInterrupt] = None
    try:
        _kill_group(proc)
    except KeyboardInterrupt as exc:     # hurry: skip the grace, not the kill
        late = exc
        late = _despite_interrupts(lambda: _kill_group(proc, grace=0.0),
                                   "killing scanner pid %d" % proc.pid) or late
    name = container_of(cmd)
    record: Optional[Dict[str, object]] = None
    if name:
        holder: List[Dict[str, object]] = []
        late = _despite_interrupts(lambda: holder.append(stop_container(name)),
                                   "stopping container %s" % name) or late
        record = holder[-1] if holder else {"container": name, "stopped": None,
                                            "detail": "the stop was interrupted"}
    return record, late


def _stop_note(res: Optional[Dict[str, object]]) -> str:
    """`_end_child`'s container record as a clause, or "" when it started none.
    The Ctrl-C path logs it: squawk.log said a run was aborted and not whether
    its container was stopped, so the check was `docker ps` by hand (found
    2026-12-19)."""
    if res is None:
        return ""
    return "; container %s %s" % (res.get("container"), "stopped" if res["stopped"]
                                  else "NOT stopped: %s" % res["detail"])


def _attach_output(exc: BaseException, proc: "subprocess.Popen[str]") -> None:
    """Hang what a stopped scanner printed on the interrupt, as
    `exc.squawk_output = (stdout, stderr)`, for the engine to keep in raw/.

    communicate() keeps what it has read across calls, so a second call after
    the kill returns everything the scanner wrote. Before this a Ctrl-C threw it
    away: a scanner stopped mid-run kept an empty raw/, and no record of the
    requests it had already sent (fixed 2026-12-17). Best effort:
    a pipe that cannot be drained leaves the attribute unset, never raises."""
    try:
        out, err = proc.communicate(timeout=2)
        exc.squawk_output = (out or "", err or "")  # type: ignore[attr-defined]
    except (KeyboardInterrupt, subprocess.TimeoutExpired, OSError, ValueError):
        pass


def container_of(argv: object) -> Optional[str]:
    """The `--name` a `docker run` command line gives its container, or None.
    Every container Squawk starts carries one (see `stages.container_name`)."""
    if not isinstance(argv, (list, tuple)) or len(argv) < 3:
        return None
    args = [str(a) for a in argv]
    if args[0] != "docker" or args[1] != "run" or "--name" not in args:
        return None
    i = args.index("--name")
    return args[i + 1] if i + 1 < len(args) else None


def _container_alive(name: str) -> Optional[bool]:
    """True/False from `docker ps`; None when docker itself cannot answer."""
    docker = shutil.which("docker")
    if not docker:
        return None
    try:
        res = subprocess.run([docker, "ps", "-q", "--filter", "name=^/%s$" % name],
                             capture_output=True, timeout=20,
                             env=child_env([docker]),
                             encoding="utf-8", errors=_BAD_BYTES)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if res.returncode != 0:
        return None
    return bool(res.stdout.strip())


def stop_container(name: str, wait: float = 10.0) -> Dict[str, object]:
    """Stop a container Squawk started, and check that it is gone.

    Killing the `docker run` client does not stop the container: past its
    grace period the client is SIGKILLed and the container is left running,
    detached. For a ZAP scan that is the attack traffic continuing after
    "stopped". So the container is killed by name and `docker ps` is asked
    before anything claims it stopped. The result says which."""
    out: Dict[str, object] = {"container": name, "stopped": None, "detail": ""}
    alive = _container_alive(name)
    if alive is None:
        out["detail"] = "docker did not answer; whether the container is running is unknown"
        return out
    if not alive:
        out["stopped"] = True
        out["detail"] = "already gone"
        return out
    docker = shutil.which("docker") or "docker"
    try:
        res = subprocess.run([docker, "kill", name], capture_output=True,
                             timeout=wait + 20, env=child_env([docker]),
                             encoding="utf-8", errors=_BAD_BYTES)
        if res.returncode != 0:
            out["detail"] = (res.stderr or res.stdout).strip()[:200]
    except (OSError, subprocess.TimeoutExpired) as exc:
        out["detail"] = str(exc)[:200]
    deadline = time.time() + wait
    while time.time() < deadline:
        if _container_alive(name) is False:
            out["stopped"] = True
            out["detail"] = out["detail"] or "killed"
            return out
        time.sleep(0.25)
    out["stopped"] = False
    out["detail"] = out["detail"] or "still listed by docker ps after %.0fs" % wait
    LOG.error("container %s did NOT stop: %s", name, out["detail"])
    return out


def terminate_children(grace: float = CHILD_GRACE_SECONDS) -> List[Dict[str, object]]:
    """Stop every scanner still running — the process group, and the container
    it started if it started one. Returns one record per scanner: what it was,
    and for a container whether `docker ps` confirms it is gone. A caller that
    prints "stopped" prints it from this, not from having sent a signal."""
    with _CHILDREN_LOCK:
        live = [p for p in _CHILDREN.values() if p.poll() is None or _group_alive(p.pid)]
    out: List[Dict[str, object]] = []
    for proc in live:
        argv = list(proc.args) if isinstance(proc.args, (list, tuple)) else [str(proc.args)]
        LOG.warning("stopping scanner pid=%d: %s", proc.pid, " ".join(map(str, argv[:3])))
        rec: Dict[str, object] = {"pid": proc.pid, "cmd": " ".join(map(str, argv[:3])),
                                  "container": None, "container_stopped": None,
                                  "detail": ""}
        _kill_group(proc, grace)
        name = container_of(argv)
        if name:
            res = stop_container(name)
            rec.update(container=name, container_stopped=res["stopped"],
                       detail=res["detail"])
        out.append(rec)
    return out


#: Credentials Squawk reads for its own requests: the logins of the two
#: authenticated probes, an AI endpoint's key, the NVD key. No scanner uses them.
_OWN_SECRETS = ("SQUAWK_WEBAUTH_", "SQUAWK_AUTHZ_", "SQUAWK_NVD_API_KEY", "REST_API_KEY")


def without_own_secrets(base: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    """An environment, this one unless `base` is given, without the credentials
    only Squawk itself uses. Every program Squawk starts gets one of these."""
    return {k: v for k, v in (os.environ if base is None else base).items()
            if not k.startswith(_OWN_SECRETS)}


def aws_child_env(base: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    """The environment an `aws` child runs with.

    With no credentials elsewhere, the AWS CLI asks the instance-metadata
    address, 169.254.169.254, before anything else. On a cloud VM that hands
    the run the machine's role without anyone choosing it; anywhere else it is
    a request that should not leave the machine. On 2026-10-16 an eBPF probe
    on a Kali workstation caught `--doctor`'s identity check doing it. So every
    `aws` child gets AWS_EC2_METADATA_DISABLED=true, unless SQUAWK_AWS_IMDS=1
    says the machine's role is the identity meant (credential rule 1: the
    identity is the operator's choice)."""
    child = without_own_secrets(base)
    if env("AWS_IMDS") != "1":
        child["AWS_EC2_METADATA_DISABLED"] = "true"
    return child


def _is_aws(cmd: List[str]) -> bool:
    return bool(cmd) and os.path.basename(cmd[0]) == "aws"


class EnvRule(NamedTuple):
    """Which of the caller's variables a scanner runs without: every one that
    starts with one of `prefixes`, and each of `names`, except those that start
    with one of `keeps`."""
    prefixes: Tuple[str, ...] = ()
    names: Tuple[str, ...] = ()
    keeps: Tuple[str, ...] = ()


# Variables that change what a scanner reports, with nothing in its output to
# say so. A child of these scanners runs without them, and the run records which
# were set and set aside. The whole prefix goes, not a list of names: trivy,
# grype, syft and checkov read some hundreds between them, and more with each
# release. What is kept is how a scanner reaches something: a registry login, a
# mirror, a cache, a certificate, a time limit. A setting that is meant goes in
# the profile's `extra_args`, where the run records it.
#
# Measured on one small tree, 2026-12-24, each still exiting 0:
# TRIVY_SEVERITY=CRITICAL took `trivy config` from 17 findings to 0,
# CKV_FRAMEWORK=helm took checkov from 17 to 0, GITLEAKS_CONFIG took gitleaks
# from 2 to 0, GRYPE_ONLY_NOTFIXED grype from 14 to 0, SYFT_DEFAULT_CATALOGERS
# syft from 4 packages to 0, and HADOLINT_IGNORE hadolint from 4 to 2 though
# its configuration is pinned. SEMGREP_BASELINE_COMMIT and ZIZMOR_CONFIG stop
# those two with an error. NMAPDIR took `nmap -F` from 100 ports to 1.
SCANNER_ENV_IGNORED: Dict[str, EnvRule] = {
    "trivy": EnvRule(("TRIVY_",), keeps=(
        "TRIVY_USERNAME", "TRIVY_PASSWORD", "TRIVY_REGISTRY_TOKEN", "TRIVY_INSECURE",
        "TRIVY_CACERT", "TRIVY_CACHE_", "TRIVY_REDIS_", "TRIVY_DOCKER_HOST",
        "TRIVY_PODMAN_HOST", "TRIVY_TIMEOUT", "TRIVY_DB_REPOSITORY",
        "TRIVY_JAVA_DB_REPOSITORY", "TRIVY_CHECKS_BUNDLE_REPOSITORY",
        # A machine with no way out. The age of the database is on the report.
        "TRIVY_SKIP_DB_UPDATE", "TRIVY_SKIP_JAVA_DB_UPDATE", "TRIVY_SKIP_CHECK_UPDATE",
        # Set by Squawk itself (SCANNER_ENV_SET), so not set aside.
        "TRIVY_DISABLE_TELEMETRY", "TRIVY_SKIP_VERSION_CHECK")),
    "grype": EnvRule(("GRYPE_",), keeps=(
        "GRYPE_DB_", "GRYPE_REGISTRY_", "GRYPE_CHECK_FOR_APP_UPDATE")),
    "syft": EnvRule(("SYFT_",), keeps=(
        "SYFT_REGISTRY_", "SYFT_CACHE_", "SYFT_CHECK_FOR_APP_UPDATE", "SYFT_PARALLELISM")),
    # BC_API_KEY also makes checkov send its results to its maker's platform.
    "checkov": EnvRule(("CKV_", "CHECKOV_", "BC_"), keeps=(
        "BC_CA_BUNDLE", "CKV_CACHE_DIR", "CKV_SKIP_PACKAGE_UPDATE_CHECK")),
    "gitleaks": EnvRule(("GITLEAKS_",)),
    "hadolint": EnvRule(("HADOLINT_",)),
    "zizmor": EnvRule(("ZIZMOR_",)),
    "semgrep": EnvRule(("SEMGREP_",), keeps=(
        "SEMGREP_APP_TOKEN", "SEMGREP_APP_URL", "SEMGREP_URL", "SEMGREP_SETTINGS_FILE",
        "SEMGREP_ENABLE_VERSION_CHECK", "SEMGREP_SEND_METRICS")),
    # SCHEMATHESIS_HOOKS loads code that can drop a test or a check.
    "schemathesis": EnvRule(("SCHEMATHESIS_",)),
    "nmap": EnvRule(names=("NMAPDIR",)),
    # nuclei uploads its results to ProjectDiscovery's cloud when these say so
    # (measured, 0.x and 3.x). A finding about a target leaving the machine is
    # the thing Squawk exists not to do (PRODUCT rule 6). NUCLEI_CONFIG_DIR
    # moves the configuration that `core.nuclei_config_refusal` reads.
    "nuclei": EnvRule(("PDCP_",), names=("ENABLE_CLOUD_UPLOAD", "NUCLEI_CONFIG_DIR")),
    # DOCKLE_IGNORES=CIS-DI-0006 removed that check and counted it as passed
    # (0.4.15), and DOCKLE_OUTPUT_FILE leaves stdout empty.
    "dockle": EnvRule(("DOCKLE_",), keeps=(
        "DOCKLE_AUTH_URL", "DOCKLE_USERNAME", "DOCKLE_PASSWORD", "DOCKLE_HOST",
        "DOCKLE_CERT_PATH", "DOCKLE_INSECURE", "DOCKLE_NON_SSL", "DOCKLE_TIMEOUT")),
}


# What a scanner is told in its environment so that it does not report on the
# scan. Watched through a proxy, 2026-12-24: semgrep sent metrics.semgrep.dev a
# lasting user id, the languages, the number of findings and a hash of each rule
# that fired, and a hash of the repository's address when it ran inside one;
# trivy asked check.trivy.dev, whose own help calls it anonymous usage data and
# a version check. In the environment and not on the command line, because
# semgrep refuses `--metrics` given twice and a profile may give it.
SCANNER_ENV_SET: Dict[str, Dict[str, str]] = {
    "semgrep": {"SEMGREP_SEND_METRICS": "off"},
    "trivy": {"TRIVY_DISABLE_TELEMETRY": "true", "TRIVY_SKIP_VERSION_CHECK": "true"},
    # By default it reads no folder whose name starts with a dot and says nothing of it.
    # The same Terraform had 3 findings in `infra/` and none in `.infra/` (3.4.15, 2026-12-28).
    # Its log names the charts it rendered at the level INFO only (`chart_guard`), and at
    # ERROR it would not name the ones it could not.
    "checkov": {"CKV_IGNORE_HIDDEN_DIRECTORIES": "False", "LOG_LEVEL": "INFO"},
}


#: The variables that tell git, and what runs git, to use another repository
#: than the one it is pointed at. git sets some of them for a hook, so gitleaks
#: started from one read that repository's history as the target's. The list is
#: git's own (`git rev-parse --local-env-vars`), less its GIT_CONFIG ones.
GIT_PLACES = frozenset({
    "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR", "GIT_DIR", "GIT_GRAFT_FILE",
    "GIT_IMPLICIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_NO_REPLACE_OBJECTS",
    "GIT_OBJECT_DIRECTORY", "GIT_PREFIX", "GIT_REPLACE_REF_BASE", "GIT_SHALLOW_FILE",
    "GIT_WORK_TREE"})

#: The scanners that send requests to a running target. A proxy between the two
#: is another host: it gets the traffic and any login in it, and its answers
#: were read as the target's.
_LIVE_SCANNERS = frozenset({"schemathesis", "nuclei", "nmap"})
_PROXY_NAMES = frozenset({"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"})


def proxies_set() -> List[str]:
    """The proxy variables in this environment, which no live probe obeys."""
    return sorted(k for k in os.environ if k.upper() in _PROXY_NAMES)


def env_set_aside(cmd: List[str]) -> List[str]:
    """The variables in this environment that `cmd`'s scanner would read and
    Squawk withholds from it."""
    if not cmd:
        return []
    tool = os.path.basename(cmd[0])
    rule = SCANNER_ENV_IGNORED.get(tool, EnvRule())
    aside = [k for k in os.environ if k in GIT_PLACES or (
        (k in rule.names or k.startswith(rule.prefixes)) and not k.startswith(rule.keeps))]
    return sorted(aside + (proxies_set() if tool in _LIVE_SCANNERS else []))


# promptfoo reads provider keys from its environment, and calls home on every
# start, `--version` included (measured, 0.128.0). So it gets these variables of
# the caller's and no others, and a closed local port as its proxy. With its own
# switches set it still makes one connection home; the closed port ends that one.
_PROMPTFOO_KEEPS = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR")
_CLOSED_PORT = "http://127.0.0.1:9"


def promptfoo_child_env() -> Dict[str, str]:
    """The environment a promptfoo child runs with. The stage that runs cases
    adds the one address promptfoo may reach."""
    child = {k: os.environ[k] for k in _PROMPTFOO_KEEPS if k in os.environ}
    child.update({"PROMPTFOO_DISABLE_TELEMETRY": "1", "PROMPTFOO_DISABLE_UPDATE": "1",
                  "PROMPTFOO_DISABLE_REMOTE_GENERATION": "true"})
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        child[name] = child[name.lower()] = _CLOSED_PORT
    return child


#: The scanners that only read files, and so have no use for a cloud or GitHub login. For
#: trivy it depends on the scan: one of an image may need the login of a registry.
_FILE_SCANNERS = frozenset({"bandit", "checkov", "gitleaks", "hadolint", "osv-scanner",
                            "semgrep", "trufflehog", "zizmor"})
_TRIVY_FILE_SCANS = ("config", "fs")
_LOGINS = ("AWS_", "AZURE_", "ARM_", "GOOGLE_", "GH_TOKEN", "GH_ENTERPRISE_TOKEN",
           "GITHUB_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "GITHUB_PAT")


def _unused_logins(cmd: List[str]) -> List[str]:
    """The cloud and GitHub logins in this environment, for a scanner that reads files. It
    works on code nobody has vouched for, so it is not handed what it has no use for."""
    tool = os.path.basename(cmd[0]) if cmd else ""
    if tool not in _FILE_SCANNERS and not (tool == "trivy" and cmd[1:2]
                                           and cmd[1] in _TRIVY_FILE_SCANS):
        return []
    return [k for k in os.environ if k.startswith(_LOGINS)]


def child_env(cmd: List[str]) -> Optional[Dict[str, str]]:
    """The environment a child runs with, or None to inherit it unchanged. No
    child gets Squawk's own credentials; garak, which sends an AI endpoint's
    key itself, is handed that one by the stage that runs it."""
    if cmd and os.path.basename(cmd[0]) == "promptfoo":
        return promptfoo_child_env()
    if _is_aws(cmd):
        return aws_child_env()
    aside = {*env_set_aside(cmd), *_unused_logins(cmd)}
    child = {k: v for k, v in without_own_secrets().items() if k not in aside}
    told = SCANNER_ENV_SET.get(os.path.basename(cmd[0]), {}) if cmd else {}
    return {**child, **told} if told or len(child) < len(os.environ) else None


def _with_extra(base: Optional[Dict[str, str]],
                extra: Optional[Mapping[str, str]]) -> Optional[Dict[str, str]]:
    """A child's environment with the caller's additions, or `base` as it is
    when there are none (None still means inherit)."""
    return {**(os.environ if base is None else base), **extra} if extra else base


def run_cmd(cmd: List[str], cwd: Optional[str], timeout: int,
            extra_env: Optional[Mapping[str, str]] = None) -> Tuple[int, str, str]:
    """Run one scanner and capture its output. The child gets its own process
    group and is registered while it runs, so a timeout, a Ctrl-C or a server
    stop ends the scanner and everything it spawned, not only the front
    process. See `terminate_children`, and `child_env` for what it can read.
    `extra_env` is added last."""
    try:
        proc = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, start_new_session=True,
                                env=_with_extra(child_env(cmd), extra_env),
                                encoding="utf-8", errors=_BAD_BYTES)
    except FileNotFoundError:
        return 127, "", "binary not found"
    except Exception as exc:  # a bad scanner must never crash the run
        return 1, "", str(exc)
    with _CHILDREN_LOCK:
        _CHILDREN[proc.pid] = proc
    try:
        try:
            out, err = proc.communicate(timeout=timeout)
            result = (proc.returncode, out, err)
        except subprocess.TimeoutExpired:
            res, late = _end_child(proc, cmd)
            if late is not None:
                raise late from None    # the scanner is gone; now honour the Ctrl-C
            result = (TIMED_OUT, "", "timed out after %ss%s" % (timeout, _stop_note(res)))
        except BaseException as exc:    # Ctrl-C, or the server going down
            res, _late = _end_child(proc, cmd)
            if res is not None:
                LOG.warning("%s stopped by %s%s", cmd[0], type(exc).__name__, _stop_note(res))
            _attach_output(exc, proc)
            raise
        if STOP_REQUESTED.is_set():
            # The scanner ended because the server is going — terminate_children
            # killed it and communicate() returned. Say so, rather than handing
            # the stage an exit code it would record as an ordinary error and a
            # run that would then be written up as finished.
            raise RunInterrupted()
        return result
    finally:
        with _CHILDREN_LOCK:
            _CHILDREN.pop(proc.pid, None)


__all__ = [
    'CHILD_GRACE_SECONDS',
    'CLEANUP_TRIES',
    'GIT_PLACES',
    'LOG',
    'SCANNER_ENV_IGNORED',
    'SCANNER_ENV_SET',
    'STOP_REQUESTED',
    'TIMED_OUT',
    'EnvRule',
    'RunInterrupted',
    'ask',
    'aws_child_env',
    'capture',
    'child_env',
    'container_of',
    'env',
    'env_set_aside',
    'promptfoo_child_env',
    'proxies_set',
    'run_cmd',
    'stop_container',
    'terminate_children',
    'without_own_secrets',
]
