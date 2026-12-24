"""`/job/<id>`: one run, live, stage by stage."""

from squawk.analysis import squawk_check
from squawk.core import human_seconds
from squawk.evidence import list_runs, target_key
from squawk.markup import E
from squawk.runtime import Job
from squawk.stages import STAGES
from squawk.web.parts import coverage_panel, squawk_banner


def _budget_bar(job: Job, stage: dict) -> str:
    """Elapsed against the bound this stage actually runs under, labelled as
    time rather than as work. A scanner publishes no progress, so a bar that
    advanced on a guess would be a denominator nobody measured — the one
    substitution this tool refuses everywhere else. When the stage has not yet
    said what its budget is, there is no bar and the elapsed stands alone."""
    budget = stage.get("timeout")
    if not budget:
        return ""
    elapsed = job.stage_elapsed(stage)
    pct = min(100.0, 100.0 * elapsed / float(budget))
    where = stage.get("timeout_from") or "built-in"
    return ("<div class='bar' title='time against this stage&#39;s %ss budget "
            "(%s) — not work done'><i style='width:%.1f%%'></i></div>"
            "<div class='muted' style='font-size:.75rem'>%s of the %s budget"
            "%s</div>"
            % (E(str(budget)), E(where), pct,
               E(human_seconds(elapsed)), E(human_seconds(budget)),
               "" if where == "built-in" else " &middot; %s" % E(where)))


def view_job(job: Job, root: str) -> str:
    if job.status == "running":
        done_n = sum(1 for s in job.stages if s["status"] != "running")
        total = len(job.service.stages)
        planned = list(dict.fromkeys(STAGES[st].tool for st in job.service.stages))
        rows = []
        for i, tool in enumerate(planned):
            st = job.stages[i] if i < len(job.stages) else None
            if st is None:
                icon_html = "<span style='color:var(--faint)'>·</span>"
                cell = "<span class='muted'>queued</span>"
                took = ""
            elif st["status"] == "running":
                icon_html = "<span class='spin'></span>"
                # The bar's caption already carries the elapsed; repeating it
                # in the right-hand column says the same number twice.
                bar = _budget_bar(job, st)
                cell = "<span class='soft'>running…</span>" + bar
                took = "" if bar else human_seconds(job.stage_elapsed(st))
            else:
                dot = {"ok": "var(--low)", "skipped": "var(--faint)",
                       "gap": "var(--high)",
                       "error": "var(--crit)"}.get(st["status"], "var(--faint)")
                icon_html = "<span class='dot' style='background:%s'></span>" % dot
                cell = "%s <span class='muted'>%s</span>" % (
                    E(st["status"]), E(st["detail"]))
                took = (human_seconds(st["elapsed"]) if st.get("elapsed") is not None
                        else "")
            rows.append("<tr><td style='width:24px'>%s</td>"
                        "<td class='mono'>%s</td><td>%s</td>"
                        "<td class='mono muted' style='text-align:right;"
                        "white-space:nowrap;font-size:.8rem'>%s</td></tr>"
                        % (icon_html, E(tool), cell, E(took)))
        return (
            "<h1><span class='spin'></span>&nbsp; Scanning… "
            "<span class='muted' style='font-size:1rem'>%d/%d</span></h1>"
            "<p class='sub'>%s against <span class='mono'>%s</span> &middot; "
            "%s in total so far, usually %s</p>"
            "<div class='card tight'><table><tbody>%s</tbody></table></div>"
            "<p class='muted' style='font-size:.8rem'>Scanners run as local "
            "subprocesses and publish no progress of their own, so the bar is "
            "time against the budget the stage is running under &mdash; not "
            "work done. A first run can be slower while databases download. "
            "This page refreshes itself.</p>"
            % (done_n, total, E(job.service.label), E(job.target),
               E(human_seconds(job.elapsed())), E(job.service.rough_time),
               "".join(rows)))
    if job.status == "error":
        return ("<h1>Run failed</h1><div class='card'>"
                "<p class='added'>%s</p>"
                "<p><a class='btn ghost' href='/scan'>Back to scans</a></p></div>"
                % E(job.error or "unknown error"))
    # The alarm belongs here as well. It was wired into the CLI and the
    # Findings header, but this is the page an operator is looking at the moment
    # a scan ends — an alarm you have to navigate to is an alarm that did not
    # sound. Silence is stated rather than left blank, for the same reason.
    runs_all = list_runs(root)
    man = next((m for m in runs_all if m["run_id"] == job.run_id), None)
    raised = squawk_check(root, man) if man else []
    if raised:
        verdict = squawk_banner(raised)
    elif man:
        verdict = ("<div class='card tight' style='border-left:4px solid "
                   "var(--low)'><b>No squawk.</b> <span class='muted'>Nothing "
                   "critical, nothing under attack, and every source that "
                   "reported last time reported again.</span></div>")
    else:
        verdict = ("<div class='card tight' style='border-left:4px solid "
                   "var(--high)'><b>No squawk verdict.</b> <span class='muted'>"
                   "The run's evidence could not be read, so no check was made "
                   "— this is not the same as nothing being wrong.</span></div>")
    # A rescan lands here. If this target has an earlier run, the first thing
    # the operator wants is what moved, so offer that before the raw findings.
    priors = sum(1 for m in runs_all if man and target_key(m) == target_key(man))
    compare_btn = ("<a class='btn' href='/compare?run=%s'>What changed</a>"
                   % E(job.run_id or "")) if priors >= 2 else ""
    # Which scan, and against what. The page said only "Scan complete" and a run id, so an operator
    # who had walked away could not tell what had just run without watching where the job page came
    # from. The running view says it; the finished one must too.
    took = human_seconds(job.elapsed())
    return (
        "<h1>Scan complete</h1>"
        "<p class='sub'>%s against <span class='mono'>%s</span> &middot; took %s</p>"
        "<div class='banner'>Evidence written for run "
        "<span class='mono'>%s</span>.</div>%s"
        "<div class='card'>"
        "<p style='display:flex;gap:.6rem;flex-wrap:wrap'>%s"
        "<a class='btn ghost' href='/findings?run=%s'>Review findings</a>"
        "<a class='btn ghost' href='/history'>See drift</a>"
        "<a class='btn ghost' href='/'>Overview</a></p></div>%s"
        % (E(job.service.label), E(job.target), E(took), E(job.run_id or ""), verdict,
           compare_btn, E(job.run_id or ""),
           coverage_panel(man) if man else ""))


__all__ = ["view_job"]
