"""`/assets`: what a run looked at, whether or not it found anything."""

import json
import os
from typing import Dict, Optional
from urllib.parse import quote

from squawk.core import SEVERITY_ORDER, mask_account
from squawk.evidence import list_runs
from squawk.markup import E, empty_state, sev_pill
from squawk.web.layout import _fmt_run_time


def _check_mark(state: str) -> str:
    """A completeness or checked state as a SHAPE first, colour second (pillar
    2): a filled dot for `complete`/`examined`, a triangle for `truncated`, a
    dashed ring for `unknown`."""
    cls = {"complete": "st-ok", "examined": "st-ok", "truncated": "st-gap"}.get(
        state, "st-unknown")
    return "<span class='%s' title='%s'></span>" % (cls, E(state))


def view_assets(root: str, run_id: Optional[str] = None) -> str:
    """The inventory a run found in the tree it scanned: what EXISTS, whether it
    was CHECKED, and what is WRONG with it (DESIGN pillar 1 — show the work,
    never assert). Read from the run's sealed assets.json. A run against a
    target that was not a local tree has none, and that is said plainly rather
    than drawn as a clean result."""
    runs = list_runs(root)
    if not runs:
        return empty_state("scan", "No runs yet",
                           "Run a scan against a checkout and its assets land here.",
                           "<a class='btn' href='/scan'>Run a scan</a>")
    man = next((m for m in runs if m["run_id"] == run_id), None) if run_id else None
    if man is None:
        man = runs[0]
    head = ("<h1>Assets</h1>"
            "<div class='card tight' style='display:flex;gap:.6rem;align-items:center;"
            "flex-wrap:wrap'><b>%s</b><span class='muted'>%s</span>"
            "<span class='muted'>%s</span>"
            "<a href='/findings?run=%s' style='margin-left:auto'>Findings &rarr;</a></div>"
            % (E(mask_account(man.get("target") or "the scanned tree")),
               E(man.get("service_label") or man.get("service") or ""),
               E(_fmt_run_time(man["run_id"])), E(man["run_id"])))
    try:
        with open(os.path.join(man["_dir"], "assets.json"), encoding="utf-8") as fh:
            inv = json.load(fh)
    except (OSError, ValueError):
        inv = None
    if not isinstance(inv, dict):
        tgt = man.get("target") or ""
        if tgt and (os.path.isdir(tgt) or os.path.isfile(tgt)):
            # The target is a local tree, so there was something to inventory;
            # the inventory step did not write one. Do not claim it was a URL.
            msg = ("This run scanned a local tree but wrote no inventory — the "
                   "inventory step did not complete. Run `squawk verify` to "
                   "check the run's integrity.")
        else:
            msg = ("This run's target was not a local tree (a URL or an image), "
                   "so there was nothing to inventory. Point squawk at a "
                   "checkout to see its assets.")
        return head + empty_state("scan", "No inventory for this run", msg, "")
    state = str(inv.get("state") or "unknown")
    assets = [a for a in (inv.get("assets") or []) if isinstance(a, dict)]
    skipped = [s for s in (inv.get("skipped") or []) if isinstance(s, dict)]
    note = {"complete": "The tree was read in full.",
            "truncated": "A file limit was hit — some assets are not listed.",
            "unknown": "Part of the tree could not be read — absence here "
                       "proves nothing."}.get(state, "")
    # What `skipped` means on an asset's own row, so a file that was not fully
    # read is not drawn like one that was (I8).
    _SKIP_ROW = {"unreadable": "content not read", "too-large": "too large to scan",
                 "unresolved": "a scan could not resolve it",
                 "irregular": "not a regular file", "contaminated": "excluded by filter"}
    skipped_by_name = {str(s.get("name")): str(s.get("reason")) for s in skipped}
    skip_txt = (" &middot; %d skipped" % len(skipped)) if skipped else ""
    banner = ("<div class='card tight'>%s <b>%s</b> &middot; <span class='muted'>%s%s"
              "</span></div>" % (_check_mark(state), E(state), E(note), skip_txt))
    # Name every skipped path with its reason — and, for an `unresolved` one,
    # which scan and why — so "N skipped" is never a count the reader cannot act
    # on: which file, and what was not counted (I8, I12).
    if skipped:
        items = "".join(
            "<li><code>%s</code> &middot; <span class='muted'>%s</span></li>"
            % (E(str(s.get("name"))),
               E(str(s.get("detail")) if s.get("detail") else str(s.get("reason"))))
            for s in sorted(skipped, key=lambda s: str(s.get("name"))))
        banner += ("<div class='card tight'><b>Skipped</b> "
                   "<span class='muted' style='font-size:.85rem'>not counted, and "
                   "why</span><ul style='margin:.4rem 0 0;padding-left:1.1rem'>%s"
                   "</ul></div>" % items)
    if not assets:
        return head + banner + empty_state(
            "scan", "No assets found",
            "The tree held no workflows or action definitions to inventory.", "")
    rid = man["run_id"]

    def _worst_first(a: dict) -> tuple:
        """The thing to act on first comes first (pillar 5): assets with
        findings, worst severity then highest count, then the clean ones by
        name."""
        f = a.get("findings") if isinstance(a.get("findings"), dict) else None
        if f:
            idx = (SEVERITY_ORDER.index(f["worst"])
                   if f.get("worst") in SEVERITY_ORDER else len(SEVERITY_ORDER))
            return (0, idx, -int(f.get("count") or 0), str(a.get("name") or ""))
        return (1, 0, 0, str(a.get("name") or ""))

    by_kind: Dict[str, list] = {}
    for a in assets:
        by_kind.setdefault(str(a.get("kind") or "other"), []).append(a)
    sections = []
    for kind in sorted(by_kind):
        rows = []
        for a in sorted(by_kind[kind], key=_worst_first):
            name = str(a.get("name") or "")
            checked = str(a.get("checked") or "unknown")
            f = a.get("findings") if isinstance(a.get("findings"), dict) else None
            # The asset name drills through to exactly this file's findings.
            href = "/findings?run=%s&amp;path=%s" % (E(rid), quote(name, safe=""))
            sev = ("<a href='%s'>%s</a>"
                   % (href, sev_pill(str(f.get("worst")), f.get("count")))
                   if f else "<span class='muted'>&mdash;</span>")
            det = a.get("detail") if isinstance(a.get("detail"), dict) else {}
            rg = det.get("runs_on_github")
            notes = []
            if rg is not None:
                notes.append("runs on GitHub" if rg else "not run by GitHub")
            if det.get("oidc"):
                how = str(det.get("granted_by") or "")
                notes.append("mints OIDC token (%s)" % how if how
                             else "mints OIDC token")
            if det.get("assumes_role"):
                via = str(det.get("role_via") or "")
                notes.append("assumes a cloud role (via %s)" % via if via
                             else "assumes a cloud role")
            if det.get("self_hosted"):
                notes.append("self-hosted runner")
            # A file this run could not fully read is marked on its own row, so
            # it is not read as a clean, fully-examined asset (I8).
            skip_mark = ""
            if name in skipped_by_name:
                reason = skipped_by_name[name]
                skip_mark = (" <span class='warn' style='font-size:.8rem' "
                             "title='%s'>&middot; %s</span>"
                             % (E(reason), E(_SKIP_ROW.get(reason, reason))))
            tag = ("".join(" <span class='muted' style='font-size:.8rem'>&middot; "
                           "%s</span>" % E(n) for n in notes)) + skip_mark
            rows.append(
                "<tr><td style='white-space:nowrap'>%s "
                "<a href='%s'><code>%s</code></a>%s</td>"
                "<td>%s %s</td><td>%s</td></tr>"
                % (_check_mark(checked), href, E(name), tag,
                   _check_mark(checked), E(checked), sev))
        # Under the identity heading, say what the text scan does and does not
        # resolve, so a short or empty list is not read as "no pipeline mints a
        # token" (I12). Forms it cannot resolve are listed skipped, not clean.
        caption = ("<p class='muted' style='margin:.1rem 0 .4rem;font-size:.8rem'>"
                   "Found by text scan: a token minted by <code>id-token: write</code> "
                   "under <code>permissions:</code> or <code>permissions: write-all</code>, "
                   "and a cloud role assumed by a <code>uses:</code> credential action "
                   "(configure-aws-credentials, azure/login, google-github-actions/auth), "
                   "at the workflow or a job. A grant it cannot resolve is listed "
                   "under skipped as <code>unresolved</code>, never as clean; a token "
                   "or role reached through a reusable workflow or a local "
                   "<code>./</code> action is not seen. "
                   "<b>Examined</b> here means zizmor audited the grant's "
                   "placement and breadth — what trusts the token (the cloud "
                   "trust policy and subject claim) is not in this tree.</p>"
                   if kind == "pipeline-identity" else
                   "<p class='muted' style='margin:.1rem 0 .4rem;font-size:.8rem'>"
                   "A workflow job that <code>runs-on: self-hosted</code> runs on "
                   "infrastructure the operator owns. A custom runner label the scan "
                   "cannot classify is listed <code>unresolved</code>, never assumed "
                   "GitHub-hosted. <b>Examined</b> means zizmor flagged that a "
                   "self-hosted runner is used — it does not check how the runner "
                   "is scoped or isolated, which is set on the runner, not in this "
                   "tree.</p>"
                   if kind == "runner" else "")
        sections.append(
            "<h2 style='margin:1.2rem 0 .4rem'>%s <span class='muted' "
            "style='font-weight:400;font-size:.85rem'>(%d)</span></h2>%s"
            "<div class='card tight'><table><thead><tr><th>Asset</th>"
            "<th>Checked</th><th>Findings</th></tr></thead><tbody>%s</tbody>"
            "</table></div>" % (E(kind), len(by_kind[kind]), caption, "".join(rows)))
    return head + banner + "".join(sections)


__all__ = ["view_assets"]
