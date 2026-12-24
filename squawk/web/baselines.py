"""`/baselines`: accept findings as GitHub issues."""

from typing import Optional

from squawk.baselines import generate_baseline_comments, load_baselines
from squawk.core import BASE_TITLE
from squawk.evidence import list_runs
from squawk.markup import E
from squawk.web.layout import _fmt_run_time


def view_baselines(root: str, repo: Optional[str], gh_repo: Optional[str],
                   generate_run: Optional[str], sync_msg: Optional[str]) -> str:
    cache = load_baselines(root)
    runs = list_runs(root)

    status_rows = ""
    if cache.get("scanners"):
        status_rows = (
            "<div class='card'><h3>Pulled baseline — %s issue #%s</h3>"
            "<p class='muted' style='font-size:.8rem'>synced %s · only scanners "
            "whose posted hash reconciles are used; the rest are excluded with "
            "the reason shown</p><table><thead><tr><th>Scanner</th><th>Status</th>"
            "<th>Detail</th></tr></thead><tbody>%s</tbody></table></div>"
            % (E(cache.get("repo", "")), E(str(cache.get("issue", "?"))),
               E(cache.get("synced_at", "")),
               "".join(
                   "<tr><td class='mono'>%s</td><td>%s</td><td class='muted'>%s"
                   "</td></tr>"
                   % (E(t), ("<span class='removed'>hash reconciles</span>"
                             if e["status"] == "ok" else
                             "<span class='added'>unusable</span>"),
                      E(e["reason"]))
                   for t, e in sorted(cache["scanners"].items()))))
    else:
        status_rows = ("<div class='card'><h3>No pulled baseline</h3>"
                       "<p class='muted'>Sync reads issues titled "
                       "'<span class='mono'>%s</span>' from GitHub (read-only, "
                       "via your gh login) so a fresh machine can still diff "
                       "per finding.</p></div>" % E(BASE_TITLE))

    sync_form = (
        "<form method='post' action='/sync-baselines' class='card tight' "
        "style='display:flex;gap:.5rem;align-items:center;flex-wrap:wrap'>"
        "<input type='text' name='gh_repo' value='%s' placeholder='owner/name'>"
        "<button class='btn'>Sync baselines</button>"
        "<span class='muted' style='font-size:.8rem'>read-only — Squawk never "
        "writes to GitHub</span></form>" % E(gh_repo or ""))
    banner = ("<div class='banner'>%s</div>" % E(sync_msg)) if sync_msg else ""

    gen = ["<div class='card'><h3>Publish this run's baseline</h3>"
           "<p class='muted' style='font-size:.85rem'>Generate the comment(s), "
           "then file an issue titled '<span class='mono'>%s</span>' and paste "
           "them onto it in order. Squawk generates but <b>never posts</b> — a "
           "write to a shared repository stays your decision.</p>" % E(BASE_TITLE)]
    if runs:
        opts = "".join("<option value='%s'%s>%s · %s</option>"
                       % (E(m["run_id"]),
                          " selected" if m["run_id"] == generate_run else "",
                          E(_fmt_run_time(m["run_id"])),
                          E(m.get("service_label", "")))
                       for m in runs)
        gen.append("<form method='get' action='/baselines' style='display:flex;"
                   "gap:.5rem;flex-wrap:wrap'><select name='generate'>%s</select>"
                   "<button class='btn ghost'>Generate</button></form>" % opts)
        if generate_run:
            man = next((m for m in runs if m["run_id"] == generate_run), None)
            if man:
                for i, comment in enumerate(generate_baseline_comments(man["_dir"]), 1):
                    gen.append(
                        "<h3 style='margin-top:1rem'>Comment %d</h3>"
                        "<textarea readonly class='mono' style='width:100%%;"
                        "min-height:160px;background:var(--panel-2);"
                        "color:var(--ink);border:1px solid var(--line-2);"
                        "border-radius:8px;padding:.7rem'>%s</textarea>"
                        % (i, E(comment)))
    else:
        gen.append("<p class='muted'>No runs yet.</p>")
    gen.append("</div>")

    return ("<h1>Baselines</h1><p class='sub'>Per-finding baselines posted to a "
            "GitHub issue let a fresh machine diff against what is already "
            "filed. The truncation guard means a partial set is rejected, never "
            "read as resolved findings.</p>%s%s%s%s"
            % (banner, sync_form, status_rows, "".join(gen)))


__all__ = ["view_baselines"]
