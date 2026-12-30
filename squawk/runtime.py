"""Jobs in flight and the server's pid file."""

import json
import os
import threading
import time
from typing import Dict, List, Optional

from squawk.core import PID_FILENAME, Profile
from squawk.engine import execute_service
from squawk.proc import LOG, RunInterrupted, run_cmd
from squawk.stages import Service

# --------------------------------------------------------------------------- #
# Background job runner — a scan takes up to a couple of minutes, so the UI
# starts it in a thread and polls a status page rather than hanging the request.
# --------------------------------------------------------------------------- #


class Job:
    def __init__(self, job_id: str, service: Service, target: str) -> None:
        self.id = job_id
        self.service = service
        self.target = target
        self.status = "running"     # running | done | error
        self.run_id: Optional[str] = None
        self.run_dir: Optional[str] = None
        self.error: Optional[str] = None
        self.stages: List[dict] = []    # live per-stage progress for the UI
        # A scan can run for the best part of an hour and the page showed a
        # spinner and nothing else, so an operator could not tell a working
        # probe from a stuck one. These are what is honestly knowable while it
        # runs: when it started, and the bound each stage is running under.
        self.started_at = time.time()

    def elapsed(self) -> float:
        return max(0.0, time.time() - self.started_at)

    def on_progress(self, ev: dict) -> None:
        if ev["phase"] == "run":
            self.run_dir = ev.get("run_dir")
            self.run_id = ev.get("run_id")
            return
        if ev["phase"] == "start":
            self.stages.append({"tool": ev["tool"], "mode": ev["mode"],
                                "status": "running", "detail": "",
                                "started_at": time.time(), "timeout": None,
                                "timeout_from": "", "elapsed": None})
        elif not self.stages:
            return
        elif ev["phase"] == "budget":
            self.stages[-1].update(timeout=ev.get("timeout"),
                                   timeout_from=ev.get("timeout_from", ""))
        else:
            self.stages[-1].update(status=ev["status"], detail=ev["detail"],
                                   elapsed=ev.get("elapsed"))

    def stage_elapsed(self, stage: dict) -> float:
        """How long a stage has been running, or how long it took."""
        if stage.get("elapsed") is not None:
            return float(stage["elapsed"])
        return max(0.0, time.time() - float(stage.get("started_at") or self.started_at))


JOBS: Dict[str, Job] = {}
_JOB_SEQ = [0]
_JOB_LOCK = threading.Lock()

# Scopes that run one job at a time. Two cloud reads at once read the same
# live estate under the same identity, double the API calls against the same
# rate limits, and each writes a run whose numbers the other's calls moved.
ONE_AT_A_TIME_SCOPES = frozenset({"aws"})

# Finished jobs kept in memory for their /job pages. The table grew by one
# entry per scan for the life of the server; past this many, the oldest
# finished jobs leave it. Their runs stay in the evidence, and the /job page
# for one says where to look.
FINISHED_JOBS_KEPT = 200


class ScopeBusy(Exception):
    """A job of a one-at-a-time scope is already running; `job` is that job."""

    def __init__(self, job: "Job") -> None:
        super().__init__("job %s is already running in scope %s"
                         % (job.id, getattr(job.service, "scope", "")))
        self.job = job


def all_jobs() -> List["Job"]:
    """A copy of the job table, taken under the lock, so a reader iterates a
    list no other thread is adding to or pruning."""
    with _JOB_LOCK:
        return list(JOBS.values())


def _running_in(scope: str) -> "Optional[Job]":
    """The running job of `scope`, if any. The caller holds `_JOB_LOCK`."""
    for job in JOBS.values():
        if job.status == "running" and getattr(job.service, "scope", "") == scope:
            return job
    return None


def _prune_finished() -> int:
    """Drop the oldest finished jobs past FINISHED_JOBS_KEPT and return how
    many left. The caller holds `_JOB_LOCK`. A running job is never dropped."""
    finished = [jid for jid, job in JOBS.items() if job.status != "running"]
    gone = finished[:max(0, len(finished) - FINISHED_JOBS_KEPT)]
    for jid in gone:
        del JOBS[jid]
    return len(gone)


def start_job(service: Service, target: str, evidence_root: str, base: str,
              profile: Optional[Profile] = None) -> str:
    """Start a scan in a thread and return its job id.

    Raises ScopeBusy when `service` is in a one-at-a-time scope and a job of
    that scope is running. The check and the insert are one step under the
    lock: two requests that both passed an earlier look at the table cannot
    both start."""
    scope = getattr(service, "scope", "")
    with _JOB_LOCK:
        busy = _running_in(scope) if scope in ONE_AT_A_TIME_SCOPES else None
        if busy is not None:
            raise ScopeBusy(busy)
        pruned = _prune_finished()
        _JOB_SEQ[0] += 1
        job_id = "job%d" % _JOB_SEQ[0]
        job = Job(job_id, service, target)
        JOBS[job_id] = job
    if pruned:
        LOG.info("job table: dropped %d finished job(s) past the newest %d; "
                 "their runs stay in the evidence", pruned, FINISHED_JOBS_KEPT)

    def _work() -> None:
        try:
            outcome = execute_service(service, target, evidence_root, base,
                                      progress=job.on_progress, profile=profile)
            job.run_id = str(outcome["run_id"])
            job.run_dir = str(outcome["run_dir"])
            job.status = "done"
        except RunInterrupted as exc:
            # The server is stopping and killed this job's scanner; the run
            # has already been written up as aborted with that reason. Land
            # the job the same way rather than let a BaseException print a
            # traceback into the serve log on its way out of the thread.
            job.error = str(exc)
            job.status = "error"
        except Exception as exc:  # a failed run must not take the server down
            job.error = str(exc)
            job.status = "error"

    threading.Thread(target=_work, daemon=True).start()
    return job_id


def _pid_path(root: str) -> str:
    return os.path.join(root, PID_FILENAME)


def read_pid_file(root: str) -> Optional[dict]:
    try:
        with open(_pid_path(root), encoding="utf-8") as fh:
            rec = json.load(fh)
        return rec if isinstance(rec, dict) and rec.get("pid") else None
    except (OSError, ValueError):
        return None


def write_pid_file(root: str, rec: dict) -> None:
    """Write down the server that runs, with the mark that tells it from a later process of
    the same number."""
    path, marked = _pid_path(root), {"process": process_mark(int(rec["pid"])), **rec}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(marked, fh, indent=2, sort_keys=True)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def remove_pid_file(root: str, expected_pid: Optional[int] = None) -> None:
    """Remove the pid file, but only if it is ours (or no owner is given), so a
    dying old server never deletes a newer server's record."""
    rec = read_pid_file(root)
    if rec is None:
        return
    if expected_pid is not None and rec.get("pid") != expected_pid:
        return
    try:
        os.remove(_pid_path(root))
    except OSError:
        pass


def process_mark(pid: int) -> str:
    """What tells one process from a later one with the same number: when it started. "" when
    it cannot be read. Linux counts from the boot, so the boot is part of it. `ps` works that
    time out from a clock that a paused machine sets again, and says it only elsewhere."""
    try:
        with open("/proc/%d/stat" % pid, encoding="utf-8", errors="replace") as fh:
            ticks = fh.read().rpartition(")")[2].split()[19]
        with open("/proc/sys/kernel/random/boot_id", encoding="utf-8") as fh:
            return "%s %s" % (fh.read().strip(), ticks)
    except (OSError, IndexError):
        pass
    code, out, _err = run_cmd(["ps", "-o", "lstart=", "-p", str(pid)], None, 10)
    return " ".join(out.split()) if code == 0 else ""


def server_alive(rec: dict) -> bool:
    """Whether the server a pid file is about still runs. After a power cut the file stays,
    and its number may be another program's. A file of before 0.21.0 has no mark."""
    pid = int(rec.get("pid", 0))
    if not _alive(pid):
        return False
    mark = str(rec.get("process") or "")
    return not mark or process_mark(pid) in ("", mark)


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def running_job_for_scope(scope: str) -> "Optional[Job]":
    """A job of this scope that is still running, if there is one.

    This is the early look, so a refusal comes before any identity call.
    `start_job` makes the same check again under the lock, and that one is
    the control."""
    with _JOB_LOCK:
        return _running_in(scope)


def _drain_jobs(seconds: float) -> int:
    """Give in-flight scans a moment to finish before the server exits; the
    ones still running are then recorded as aborted. Returns how many were."""
    deadline = time.time() + seconds
    while time.time() < deadline:
        if not any(j.status == "running" for j in all_jobs()):
            break
        time.sleep(0.2)
    return sum(1 for j in all_jobs() if j.status == "running")


__all__ = [
    'FINISHED_JOBS_KEPT',
    'JOBS',
    'ONE_AT_A_TIME_SCOPES',
    'Job',
    'ScopeBusy',
    'all_jobs',
    'process_mark',
    'read_pid_file',
    'remove_pid_file',
    'running_job_for_scope',
    'server_alive',
    'start_job',
    'write_pid_file',
]
