"""`/reports`: each session's report, to read or hand over."""

from urllib.parse import urlencode

from squawk.engagements import hidden_reports
from squawk.markup import E
from squawk.report import pdf_browser, sessions_of


def view_reports(root: str, msg: str = "") -> str:
    """Every session, with its executive summary, its engineering report and
    its findings table. Each is made when it is asked for, redacted the way
    `report --share` is, and nothing is written into the evidence. `msg` is
    why a hide or unhide was refused, shown above the list."""
    hidden = hidden_reports(root)
    sessions = [s for s in sessions_of(root) if s["session"] not in hidden]
    browser = pdf_browser()
    head = ("<h1>Reports</h1><p class='sub'>One report per session: the tag a run "
            "or a note carries with <span class='mono'>--session</span>. Local "
            "paths, the user and host names and email addresses are removed; the "
            "sealed runs keep the originals. Each file is made when you ask for "
            "it, and nothing is written into the evidence.</p>")
    if msg:
        head += "<div class='banner'>%s</div>" % E(msg)
    hidden_block = ""
    if hidden:
        items = "".join(
            "<li class='mono' style='margin:.2rem 0'>%s <form method='post' "
            "action='/report/unhide' style='display:inline'><input type='hidden' "
            "name='session' value='%s'><button class='btn ghost' style='padding:"
            ".05rem .45rem;font-size:.72rem'>unhide</button></form></li>"
            % (E(h), E(h)) for h in sorted(hidden))
        hidden_block = ("<details style='margin-top:.6rem'><summary class='muted' "
                        "style='cursor:pointer'>%d hidden report(s)</summary>"
                        "<ul style='list-style:none;padding:.4rem 0'>%s</ul></details>"
                        % (len(hidden), items))
    if not sessions:
        return head + hidden_block + (
            "<div class='card empty'><h3>No session yet</h3><p>Tag runs and notes "
            "as you go: <span class='mono'>squawk run preflight --repo DIR "
            "--session NAME</span>. A report is the runs one session carries."
            "</p></div>")
    banner = "" if browser else (
        "<div class='banner'>PDF needs headless Chromium or Chrome, and none was "
        "found on this machine. Open a report with <b>View</b> and print it to "
        "PDF from the browser: the page is laid out for paper.</div>")

    def link(route: str, label: str, **q: str) -> str:
        return "<a class='btn ghost' href='%s?%s'>%s</a>" % (
            route, E(urlencode(q)), label)

    rows = []
    for s in sessions:
        name = s["session"]
        cells = []
        for aud in ("executive", "engineer"):
            pdf = (link("/report.pdf", "PDF", session=name, audience=aud) if browser
                   else "<span class='muted'>PDF needs Chromium</span>")
            cells.append("<td><span class='btnset'>%s %s</span></td>"
                         % (link("/report", "View", session=name, audience=aud), pdf))
        hide = ("<form method='post' action='/report/hide' style='display:inline' "
                "onsubmit=\"return confirm('Hide %s from Reports? Its runs are "
                "untouched and you can unhide it.')\"><input type='hidden' "
                "name='session' value='%s'><button class='btn ghost' style='padding:"
                ".05rem .45rem;font-size:.72rem'>hide</button></form>"
                % (E(name), E(name)))
        rows.append("<tr><td class='mono'>%s</td><td>%d</td><td>%d</td>"
                    "<td class='muted'>%s &ndash; %s</td>%s<td>%s</td><td>%s</td></tr>"
                    % (E(name), s["runs"], s["notes"], E(s["first"]), E(s["last"]),
                       "".join(cells), link("/report.csv", "CSV", session=name), hide))
    table = ("<div class='card tight'><table><thead><tr><th>Session</th><th>Runs</th>"
             "<th>Notes</th><th>When</th><th class='wrap'>Executive summary</th>"
             "<th class='wrap'>Engineering report</th><th>Findings</th><th></th>"
             "</tr></thead><tbody>%s"
             "</tbody></table></div>%s" % ("".join(rows), hidden_block))
    holds = (
        "<div class='card'><h3>What each holds</h3><ul>"
        "<li><b>Executive summary</b>: what an attacker can do, the reviewer's "
        "findings with their control mapping, the image's known-exploited CVEs, "
        "what was not covered, and whether the evidence is intact. No file paths "
        "or rule ids.</li>"
        "<li><b>Engineering report</b>: every finding once, with where it is, the "
        "rule, the evidence and the fix, and every run with what each tool "
        "examined.</li>"
        "<li><b>Findings</b>: the same findings as CSV rows for a tracker or a "
        "spreadsheet, the image's advisories once per package. A cell that a "
        "spreadsheet would run as a formula is stored as text.</li></ul></div>")
    return head + banner + table + holds


__all__ = ["view_reports"]
