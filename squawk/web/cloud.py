"""`/cloud`: the account's readings, each panel on its own so one that fails does
not take the page, and the page behind each number."""

import os
from typing import Callable, Tuple

from squawk.analysis import CLOUD_DRILL, DRILL_SUMS, cloud_drill
from squawk.core import LOG, SEVERITY_ORDER, as_text, mask_account, redact_identifiers, self_command
from squawk.evidence import list_runs
from squawk.markup import E, empty_state, icon, sev_pill
from squawk.stages import SERVICES, aws_identity, cloud_target_ok
from squawk.web.cloud_panels import (
    cloud_analyzer_panel,
    cloud_change_panel,
    cloud_containers_panel,
    cloud_dataservices_panel,
    cloud_edge_panel,
    cloud_estate_banner,
    cloud_frontdoor_panel,
    cloud_iam_panel,
    cloud_inventory_panel,
    cloud_storage_panel,
    cloud_watching_panel,
)
from squawk.web.cloud_parts import CLOUD_READINGS, _cloud_reading
from squawk.web.layout import _fmt_run_time
from squawk.web.parts import _why


def _cloud_found(man: dict) -> str:
    """What a cloud read with no findings actually did.

    "none returned" is right for a Security Hub read that came back empty, and
    wrong for an inventory that examined three hundred resources and joined no
    toxic combination — the second is a real negative and printing it as
    emptiness makes a run that worked look like a run that did not."""
    if man.get("service") == "cloudinventory":
        return ("<span class='muted'>no combination fired</span>")
    return "<span class='muted'>none returned</span>"


def _cloud_doubt(man: dict) -> str:
    """What a cloud run could NOT answer, as a cell of its own.

    A severity row on its own says "here is what we found", and a reader takes
    the absence of a pill as the absence of a problem. For a cloud read that is
    exactly wrong: a region whose security groups were denied produces no pill
    and no finding, and the run looks cleaner than the one that could see
    everything. So the unknowns get a column, next to the findings, at the same
    size (I1)."""
    unknown = [c for c in (man.get("correlations") or [])
               if isinstance(c, dict) and c.get("state") == "unknown"]
    if not unknown:
        return "<span class='muted'>&mdash;</span>"
    return ("<span class='pill' style='background:var(--gap-bg);color:var(--gap)' "
            "title='%s'>%d question(s) unanswered</span>"
            % (E(" · ".join(c.get("why", "") for c in unknown[:4])), len(unknown)))


def view_cloud_detail(root: str, key: str) -> str:
    """The resources behind one number on the Cloud page."""
    entry = CLOUD_DRILL.get(key or "")
    if not entry:
        return ("<h1>Nothing to show</h1>" + empty_state(
            "cloud", "That is not a figure this page can expand",
            "The address names a detail view that does not exist. Nothing was "
            "substituted for it.",
            "<a class='btn' href='/cloud'>Back to Cloud</a>"))
    title, filename, _fn = entry
    tool = next((t for t, f in CLOUD_READINGS.items() if f == filename), "")
    data, row, man = _cloud_reading(root, tool)
    if data is None:
        return ("<h1>%s</h1>" % E(title) + empty_state(
            "cloud",
            "That stage did not produce a reading"
            if row is not None else "No reading holds this yet",
            ("Its ledger row on the newest run says %s: %s. There is nothing "
             "behind the number because the number is not there either."
             % (as_text(row.get("status")),
                redact_identifiers(as_text(row.get("detail")))))
            if row is not None else
            ("The stage that produces %s has not run. Nothing is shown rather "
             "than an empty list, which would read as \u201cnothing there\u201d."
             % filename),
            "<a class='btn' href='/cloud'>Back to Cloud</a>"))
    rows = cloud_drill(key, data)
    body = "".join(
        "<tr><td class='mono'>%s</td><td class='mono muted'>%s</td>"
        "<td>%s</td></tr>"
        % (E(r["name"]), E(r["where"]), E(r["note"])) for r in rows)
    if not body:
        body = ("<tr><td colspan='3' class='muted'>None. That is what the "
                "reading found, not a failure to look — the count above it is "
                "zero for the same reason.</td></tr>")
    stamp = as_text(data.get("read_at"))
    # One number on the page is a sum rather than a count of rows: Squawk reads
    # ECS services, not individual tasks. Saying which field adds up to the
    # figure above is the difference between a reconcilable list and one that
    # looks like it disagrees with the tile that led here.
    summed = DRILL_SUMS.get(key)
    counted = "%d row(s)" % len(rows)
    if summed:
        total = sum(int(r.get(summed) or 0) for r in rows
                    if isinstance(r.get(summed), (int, float)))
        counted = ("%d row(s), %d in total — the figure on the tile is the sum "
                   "of the \u201c%s\u201d column, not the number of rows"
                   % (len(rows), total, summed))
    return ("<h1>%s</h1><p class='sub'>%s, from the reading taken at "
            "<span class='mono'>%s</span>. This is the same saved reading the "
            "number came from — not a fresh query — so the list and the number "
            "cannot disagree.</p>"
            "<p class='muted' style='font-size:.8rem'>"
            "<a href='/cloud'>&larr; Back to Cloud</a> &middot; evidence "
            "<span class='mono'>%s</span></p>"
            "<div class='card tight'><div style='overflow-x:auto'><table>"
            "<thead><tr><th>Name</th><th>Where</th><th>What the reading says"
            "</th></tr></thead><tbody>%s</tbody></table></div></div>"
            % (E(title), E(counted), E(stamp or "unknown"),
               E(os.path.join(as_text((man or {}).get("run_id")), "raw", filename)),
               body))


def _panel_failed(label: str, exc: BaseException) -> str:
    """One panel, replaced by what went wrong with it.

    A reader that raises should not be possible -- TestACloudReaderNeverRaises
    holds the readers to that. This is the second layer, for the case the
    corpus did not think of: one unreadable evidence file costs its own panel
    and nothing else. It names the exception type rather than swallowing it,
    because a panel that silently disappeared would be the substitution I1
    exists to refuse.
    """
    LOG.warning("CLOUD panel %s raised %s: %s", label, type(exc).__name__, exc)
    return ("<h2 style='margin:1.2rem 0 .3rem'>%s</h2>"
            "<div class='card tight' style='border-left:4px solid var(--gap)'>"
            "<b>This reading could not be read.</b> <span class='muted'>The "
            "panel raised <span class='mono'>%s</span> while reading its "
            "evidence file — most likely a truncated or hand-edited one. The "
            "rest of this page is unaffected, and this section is missing "
            "rather than empty: nothing here is a statement that there is "
            "nothing to find.</span></div>"
            % (E(label), E(type(exc).__name__)))


def _isolated(label: str, panel: "Callable[..., str]", *args: object) -> str:
    """Render one panel, or say why it could not be rendered."""
    try:
        return panel(*args)
    except Exception as exc:
        return _panel_failed(label, exc)


def _isolated_pair(label: str, panel: "Callable[..., Tuple[str, dict]]",
                   *args: object) -> "Tuple[str, dict]":
    """The same, for the one panel that also returns a summary its siblings
    need. They get an empty one, and each says its own piece about it."""
    try:
        return panel(*args)
    except Exception as exc:
        return _panel_failed(label, exc), {}


def view_cloud(root: str) -> str:
    """The cloud page: who the credential chain resolves to, whether a live
    query is acknowledged, and what the last Security Hub reads found. It
    names the identity before anything is queried (credential rule 3) and
    never shows an empty account as clean."""
    ident, why = aws_identity()
    acked, ack_reason = cloud_target_ok()
    if ident:
        who = ("<div class='card tight' style='border-left:4px solid var(--ok)'>"
               "<b>Identity:</b> <span class='mono'>%s</span> "
               "<span class='muted'>account %s, from your AWS credential chain "
               "(AWS_PROFILE / ~/.aws). Squawk holds no credential.</span></div>"
               % (E(redact_identifiers(ident["Arn"])), E(mask_account(ident["Account"]))))
    else:
        who = ("<div class='card tight' style='border-left:4px solid var(--gap)'>"
               "<b>No AWS identity.</b> <span class='muted'>%s. Point AWS_PROFILE at "
               "a read-only identity (SecurityAudit / ViewOnlyAccess) and reload.</span>"
               "</div>" % _why(why))
    ack = ("<div class='card tight' style='border-left:4px solid %s'><b>%s</b> "
           "<span class='muted'>%s</span></div>"
           % ("var(--ok)" if acked else "var(--gap)",
              "Live query acknowledged." if acked else "Live query not acknowledged.",
              E(ack_reason)))
    def _launch(service: str, label: str) -> str:
        if not (ident and acked):
            hint = ""
            if ident and not acked:
                # The usual case, and it used to read like a dead end: the
                # acknowledgement is an environment variable, and the SERVER
                # is the process that needs it -- setting it in the shell that
                # runs the CLI does nothing for a server started without it.
                hint = ("<br>The server process is the one that needs it: "
                        "<span class='mono'>SQUAWK_CLOUD_ACK=1 %s</span>, or "
                        "run it from the terminal." % E(self_command("serve")))
            return ("<p class='muted' style='font-size:.82rem;margin-top:.6rem'>A "
                    "read needs both an identity and the acknowledgement above.%s"
                    "</p>" % hint)
        return ("<form method='post' action='/run' style='margin-top:.6rem'>"
                "<input type='hidden' name='service' value='%s'>"
                "<input type='hidden' name='target' value='credential-chain'>"
                "<button class='btn' type='submit'>%s %s as %s</button></form>"
                % (E(service), icon("cloud"), E(label),
                   E(mask_account(ident["Account"]))))
    launch = _launch("cloudaws", "Read Security Hub")
    launch_inv = _launch("cloudinventory", "Read the account's resources")
    # Both cloud services, not only Security Hub. The inventory read is the one
    # that works when Security Hub is off, so a page that listed only Hub runs
    # would hide the answer an operator came here for.
    cloud_services = {"cloudaws": "Security Hub", "cloudinventory": "Inventory"}
    runs = [m for m in list_runs(root) if m.get("service") in cloud_services]
    if runs:
        rows = "".join(
            "<tr><td class='muted' style='white-space:nowrap'>%s</td>"
            "<td>%s</td><td class='mono'>account %s</td><td>%s</td><td>%s</td>"
            "<td><a href='/findings?run=%s'>findings &rarr;</a> &middot; "
            "<a href='/priority?run=%s'>priority &rarr;</a></td></tr>"
            % (E(_fmt_run_time(m["run_id"])),
               E(cloud_services.get(m.get("service", ""), "")),
               E(mask_account(m.get("target", ""))),
               " ".join(sev_pill(sv, m.get("severities", {}).get(sv, 0))
                        for sv in SEVERITY_ORDER
                        if m.get("severities", {}).get(sv))
               or _cloud_found(m),
               _cloud_doubt(m), E(m["run_id"]), E(m["run_id"]))
            for m in runs[:12])
        history = ("<div class='card'><h3>Cloud reads</h3><div style="
                   "'overflow-x:auto'><table><thead><tr><th>When</th><th>Read</th>"
                   "<th>Account</th><th>Found</th><th>Could not answer</th><th></th>"
                   "</tr></thead><tbody>%s</tbody></table></div></div>" % rows)
    else:
        history = empty_state("cloud", "No cloud reads yet",
                              "A read lands here with the account it was made as, "
                              "and its findings rank on the Priority page like any "
                              "other run.")
    estate = _isolated("this account's estate", cloud_estate_banner, root)
    inventory_panel, inv_summary = _isolated_pair(
        "What is in this account", cloud_inventory_panel, root)
    inventory_panel = estate + inventory_panel
    for label, panel, args in (
            ("What is watching this account", cloud_watching_panel,
             (root, inv_summary)),
            ("Where the data is", cloud_storage_panel, (root,)),
            ("Where traffic arrives", cloud_frontdoor_panel, (root,)),
            ("What runs in containers", cloud_containers_panel,
             (root, inv_summary)),
            ("Queues, topics, secrets and images", cloud_dataservices_panel,
             (root,)),
            ("What the internet can talk to", cloud_edge_panel,
             (root, inv_summary)),
            ("Who can do what", cloud_iam_panel, (root,)),
            ("What AWS says is reachable from outside", cloud_analyzer_panel,
             (root,)),
            ("What changed since the last reading", cloud_change_panel,
             (root,))):
        inventory_panel += _isolated(label, panel, *args)
    return (
        "<h1>Cloud</h1><p class='sub'>Two different questions. <b>The account's "
        "own resources</b> — what exists, what the internet can reach, and which "
        "combinations of ordinary settings add up to something dangerous — read "
        "through the API whether or not the account runs any security service. "
        "And <b>what the account already knows about itself</b>, from Security "
        "Hub. Both read-only, as the identity in your credential chain.</p>%s%s"
        "<div class='cols-2'>"
        "<div class='card'><h3>Read the account's resources</h3>"
        "<p class='muted' style='font-size:.82rem'>%s</p>%s</div>"
        "<div class='card'><h3>Read Security Hub</h3><p class='muted' style="
        "'font-size:.82rem'>%s</p>%s</div></div>%s%s"
        % (who, ack, E(SERVICES["cloudinventory"].not_covered), launch_inv,
           E(SERVICES["cloudaws"].not_covered), launch,
           inventory_panel, history))


__all__ = ["view_cloud", "view_cloud_detail"]
