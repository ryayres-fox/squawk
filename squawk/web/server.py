"""The request handler: which path shows which page, what a form may do, and what
is refused. Loopback only."""

import json
import os
import shutil
import socket
import sys
import tempfile
from http.server import BaseHTTPRequestHandler
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, quote, urlencode, urlparse

from squawk.analysis import verify_state
from squawk.baselines import resolve_gh_repo, sync_baselines
from squawk.checklist import record_check
from squawk.core import (
    LOG,
    PROFILE_REFUSED_NOTE,
    ProfileError,
    __version__,
    build_id,
    host_is_loopback,
    resolve_repo,
)
from squawk.decisions import current_decisions, record_decision, summarize
from squawk.engagements import hide_report, remove_engagement, unhide_report
from squawk.engine import profile_for
from squawk.evidence import count_runs, list_runs, load_findings, unreadable_runs
from squawk.logins import masked
from squawk.markup import E, empty_state
from squawk.report import (
    AUDIENCES,
    html_to_pdf,
    sessions_of,
    share_csv,
    share_file_name,
    share_html,
    share_model,
    verify_for_session,
)
from squawk.runtime import (
    FINISHED_JOBS_KEPT,
    JOBS,
    Job,
    ScopeBusy,
    all_jobs,
    read_pid_file,
    running_job_for_scope,
    start_job,
)
from squawk.stages import (
    SERVICES,
    Service,
    aws_identity,
    aws_identity_readonly,
    cloud_target_ok,
    dast_target_live,
    dast_target_ok,
    image_target_problem,
    probes_a_named_port,
)
from squawk.web.assets import view_assets
from squawk.web.baselines import view_baselines
from squawk.web.checklist import view_checklist
from squawk.web.cloud import view_cloud, view_cloud_detail
from squawk.web.compare import view_compare
from squawk.web.estate import view_estate
from squawk.web.findings import view_findings
from squawk.web.history import view_history
from squawk.web.intel import view_intel
from squawk.web.intel_feed import view_intel_feed
from squawk.web.job import view_job
from squawk.web.layout import human_hours, page
from squawk.web.overview import view_overview
from squawk.web.priority import view_priority
from squawk.web.reports import view_reports
from squawk.web.scan import _posted_target, view_scan
from squawk.web.triage import view_triage

# The largest form body the server reads. Its forms are a few fields and a note
# of at most 2,000 characters, so a megabyte is far past any real one; a body
# over it is refused with 413 and the limit named, never cut short.
POST_LIMIT_BYTES = 1024 * 1024


def reload_interval(elapsed: float) -> int:
    """How often a running job's page reloads itself, in seconds.

    A forty-minute probe reloaded this page twelve hundred times at two
    seconds apiece, each one a full render. The first half-minute is when an
    operator is watching closely; after that a slower beat says the same thing
    for a fraction of the work.

    A function rather than an expression inside the handler, because the only
    test the backoff had was one that searched the handler's SOURCE for the
    literals -- which a comment satisfies, and which says nothing about the
    number the page actually carries."""
    if elapsed < 30:
        return 2
    if elapsed < 300:
        return 5
    return 15


class SquawkHandler(BaseHTTPRequestHandler):
    """Squawk's web UI: the GET pages and the POST forms, served on loopback.

    One server serves one evidence root and one default repository, set on a
    subclass by `make_handler`; every request reads them from there."""
    server_version = "Squawk/2"
    #: Seconds a client may go quiet while it sends a request. Without it, one
    #: that promises a body and never sends it holds a thread for good. `_send`
    #: lifts it: a long report down a slow tunnel is not a stalled request.
    timeout = 30.0
    evidence_root: str = ""
    repo: Optional[str] = None

    def log_message(self, fmt, *a) -> None:
        # Previously this was `pass`, so nothing the server did was
        # recorded. Requests go to the log file instead of the console:
        # quiet for the operator, but auditable afterwards.
        try:
            LOG.info("http %s - %s", self.address_string(), fmt % a)
        except Exception as exc:
            # A logging failure must not break the request — but it must
            # not be silent either, or the log goes quiet and the tool
            # still looks healthy.
            sys.stderr.write("squawk: request log failed: %s\n" % exc)

    def _refuse_run(self, why: str, heading: str, text: str,
                    scanned: bool = True) -> None:
        """Refuse a POST /run: log `REFUSED run: <why>`, then send the page.

        Some refusals sent only the page, so the log held `"POST /run" 400`
        and nothing else, and what was refused could not be told
        afterwards. `scanned` adds the line that nothing
        ran; a cloud refusal's text already says nothing was read."""
        LOG.warning("REFUSED run: %s", why)
        if scanned:
            text = ("%s Nothing was scanned and no run was recorded." % text).strip()
        self._send(page("Refused", empty_state("shield", heading, text),
                        "scan", self._ctx()), 400)

    def _send(self, body: bytes, code: int = 200,
              ctype: str = "text/html; charset=utf-8",
              headers: Optional[Dict[str, str]] = None) -> None:
        self.connection.settimeout(None)
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        # No other site may show these pages in a frame: the scan form takes its
        # target from the address, and a click on Run inside one is same-origin.
        self.send_header("Content-Security-Policy", "frame-ancestors 'none'")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _report(self, path: str, qs: Dict[str, List[str]], ctx: str) -> None:
        """/report (the page), /report.csv and /report.pdf for one session.
        The session must be one the evidence carries, so the name in the
        query is never a path or anything but a tag Squawk wrote."""
        session = qs.get("session", [""])[0]
        audience = qs.get("audience", ["engineer"])[0]
        if (session not in {s["session"] for s in sessions_of(self.evidence_root)}
                or audience not in AUDIENCES):
            self._send(page("Reports", "<h1>No such report</h1><p class='sub'>"
                            "Pick a session on <a href='/reports'>Reports</a>."
                            "</p>", "reports", ctx), 404)
            return

        def attachment(ext: str) -> Dict[str, str]:
            return {"Content-Disposition": 'attachment; filename="%s"'
                    % share_file_name(session, audience, ext)}
        if path == "/report.csv":
            self._send(share_csv(self.evidence_root, session).encode("utf-8"), 200,
                       "text/csv; charset=utf-8", attachment("csv"))
            return
        doc = share_html(share_model(self.evidence_root, session),
                         verify_for_session(self.evidence_root, session), audience)
        if path == "/report":
            self._send(doc.encode("utf-8"))
            return
        work = tempfile.mkdtemp(prefix="squawk-pdf-out-")
        try:
            out = os.path.join(work, "report.pdf")
            ok, detail = html_to_pdf(doc, out)
            data = b""
            if ok:
                with open(out, "rb") as fh:
                    data = fh.read()
        finally:
            shutil.rmtree(work, ignore_errors=True)
        if not ok:
            self._send(page("Reports", "<h1>No PDF</h1><p class='sub'>%s.</p>"
                            "<p><a href='/report?%s'>Open the page</a> and print "
                            "it to PDF from the browser.</p>"
                            % (E(detail), E(urlencode({"session": session,
                                                       "audience": audience}))),
                            "reports", ctx), 503)
            return
        self._send(data, 200, "application/pdf", attachment("pdf"))

    def _ctx(self) -> str:
        n = count_runs(self.evidence_root)
        return ("<span class='lbl'>Evidence</span>"
                "<span class='path mono' title='%s'>%s</span>"
                "<span class='sep'>·</span><b>%d</b> runs"
                "<span class='sep'>·</span>"
                "<span class='badge' title='Bound to 127.0.0.1 — never "
                "reachable off this machine'>loopback only</span>"
                % (E(self.evidence_root), E(self.evidence_root), n))

    def _host_ok(self) -> bool:
        """Refuse any request whose Host header is not this machine's
        loopback, GET included.

        The bind is loopback, but a browser that has been DNS-rebound to
        127.0.0.1 arrives here carrying `Host: attacker.example:8787`, and
        a page from that origin is then same-origin with Squawk: it can
        read every finding and POST a scan at anything on the LAN, and
        the Origin check below passes it, because Origin and Host are
        both the attacker's. Reproduced against a live server with curl
        before this method existed. 421 is the code for exactly this."""
        if host_is_loopback(self.headers.get("Host", "")):
            return True
        LOG.warning("REFUSED non-loopback Host: host=%s path=%s",
                    self.headers.get("Host", "-"), urlparse(self.path).path)
        self._send(page("Refused", empty_state(
            "shield", "Request refused",
            "This request named a host that is not this machine. Squawk "
            "answers only to its own loopback address; a browser reaching "
            "it under another name has been redirected to it, and it does "
            "not answer that."), "", ""), 421)
        return False

    def do_GET(self) -> None:
        if not self._host_ok():
            return
        self._guarded(self._route)

    def _guarded(self, serve: Callable[[], None]) -> None:
        """Run one request's handler, and answer an error it raises with a
        page that names it.

        A view that raises used to reach the base handler unguarded, which
        sent a blank 500 to the browser and a traceback to the terminal.
        That is the web version of this tool's cardinal sin: a page that
        failed looking like a page with nothing on it. Surface the error
        instead, so the next failure names its cause rather than blanking.
        GET and POST both come through here; POST used not to, and a form
        whose handler raised closed the connection with no reply."""
        try:
            serve()
        except ConnectionError as exc:
            # The browser left mid-reply (a reload, a closed tab): a broken
            # pipe or a reset while the page was being written. Not a view
            # that raised, and nobody is there to read a 500 page that says
            # "a bug in Squawk".
            LOG.info("client closed the connection before %s was sent: %s",
                     self.path, exc)
        except Exception as exc:  # a view crash must be shown, not hidden
            import traceback
            LOG.error("view crashed for %s: %s", self.path, exc)
            tb = E(traceback.format_exc())
            body = ("<h1>This page hit an error</h1>"
                    "<p class='sub'>The view raised rather than rendering. "
                    "This is a bug in Squawk, not in your data. The detail "
                    "below is what to send.</p>"
                    "<pre style='white-space:pre-wrap;overflow:auto;"
                    "background:var(--panel);padding:1rem;border-radius:6px;"
                    "font-size:.8rem'>%s</pre>" % tb)
            try:
                self._send(page("Error", body, "", self._ctx()), 500)
            except Exception:  # last resort if even the shell fails
                self._send(("<pre>%s</pre>" % tb).encode("utf-8"), 500)

    def _route(self) -> None:
        """Serve one GET. Each page is a `path ==` branch below, naming its view
        and the query values the view takes; `dev/live-check.py` reads these
        branches to know which pages to fetch."""
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        ctx = self._ctx()
        root = self.evidence_root

        def q(name: str) -> Optional[str]:
            return qs.get(name, [None])[0]

        def show(title: str, body: str, nav: str) -> None:
            self._send(page(title, body, nav, ctx))

        if path in ("/", "/overview"):
            show("Overview", view_overview(root, q("engagement")), "overview")
        elif path in ("/scan", "/kiosk"):
            show("Run a scan", view_scan(root, self.repo, q("browse"), q("target")), "scan")
        elif path == "/estate":
            show("Estate", view_estate(root, {k: v[0] for k, v in qs.items()}), "estate")
        elif path == "/findings":
            show("Findings", view_findings(root, q("run"), q("sev"), q("scanner"), q("where"),
                                           q("engagement"), q("target"), q("path")),
                 "findings")
        elif path == "/cloud/detail":
            show("Cloud detail", view_cloud_detail(root, qs.get("what", [""])[0]), "cloud")
        elif path == "/history":
            show("History", view_history(root, q("engagement"), q("target")), "history")
        elif path == "/assets":
            show("Assets", view_assets(root, q("run")), "")
        elif path == "/compare":
            show("What changed", view_compare(root, q("run")), "history")
        elif path == "/priority":
            show("Priority", view_priority(root, q("run"), q("engagement"), q("target")),
                 "priority")
        elif path == "/intel":
            if qs.get("scope", [""])[0] == "feed":
                show("What is being exploited", view_intel_feed(root), "intel")
            else:
                show("Threat intel",
                     view_intel(root, q("cve"), q("engagement"), q("target")), "intel")
        elif path == "/cloud":
            show("Cloud", view_cloud(root), "cloud")
        elif path == "/triage":
            show("Triage", view_triage(root, q("run"), q("engagement"), q("target")),
                 "triage")
        elif path == "/checklist":
            show("Checklist",
                 view_checklist(root, q("engagement"), qs.get("msg", [""])[0]), "checklist")
        elif path == "/baselines":
            show("Baselines",
                 view_baselines(root, self.repo, resolve_gh_repo(None, self.repo),
                                q("generate"), q("msg")), "baselines")
        elif path.startswith("/job/"):
            self._job_page(path.split("/job/")[1], ctx)
        elif path == "/reports":
            show("Reports", view_reports(root, qs.get("msg", [""])[0]), "reports")
        elif path in ("/report", "/report.csv", "/report.pdf"):
            self._report(path, qs, ctx)
        elif path == "/healthz":
            self._healthz()
        else:
            self._send(page("Not found",
                            empty_state("findings", "Not found",
                                        "That page does not exist."),
                            "", ctx), 404)

    def _job_page(self, job_id: str, ctx: str) -> None:
        """One scan job's page, reloading itself while the job runs."""
        job = JOBS.get(job_id)
        if not job:
            self._send(page("Job", empty_state(
                "findings", "Unknown job",
                "No job %s is in this server's memory. A job lives only as "
                "long as the server that ran it, and the server keeps the "
                "newest %d finished jobs. A finished job's run stays in the "
                "evidence: look for it on the History page."
                % (E(job_id), FINISHED_JOBS_KEPT),
                "<a class='btn' href='/history'>History</a>"), "", ctx), 404)
            return
        # A forty-minute probe reloaded this page twelve hundred
        # times at two seconds apiece, each one a full render. The
        # first half-minute is when an operator is watching closely;
        # after that a slower beat says the same thing for a fraction
        # of the work.
        secs = reload_interval(job.elapsed())
        refresh = ("<meta http-equiv='refresh' content='%d'>" % secs
                   if job.status == "running" else "")
        self._send(page("Scan", view_job(job, self.evidence_root), "scan", ctx,
                        head_extra=refresh))

    def _healthz(self) -> None:
        """/healthz: the server's state as JSON, for a script or a monitor."""
        rec = read_pid_file(self.evidence_root) or {}
        ver = verify_state(self.evidence_root)
        body = json.dumps({
            "ok": True, "pid": os.getpid(), "version": __version__, "build": build_id(),
            "runs": len(list_runs(self.evidence_root)),
            # On disk and not readable: in no page's count but this one's.
            "runs_unreadable": len(unreadable_runs(self.evidence_root)),
            "jobs_running": sum(1 for j in all_jobs()
                                if j.status == "running"),
            "started_at": rec.get("started_at", ""),
            # Never verified is reported as "never", not as ok. A health
            # document that says ok about a check nobody ran is the
            # exact failure this tool exists to refuse.
            "verify_status": ver["status"],
            "verified_at": ver["at"],
            "verify_summary": ver["summary"],
            "evidence": self.evidence_root})
        self._send(body.encode("utf-8"), 200, "application/json")

    def _decide(self, form: Dict[str, List[str]]) -> None:
        """Record one triage decision and answer JSON. It refuses, with the
        reason, anything it could not later stand behind: an unknown run,
        a status outside the vocabulary, or an identity the run did not
        record. Cross-origin posts were already refused above."""
        def reply(code: int, payload: dict) -> None:
            self._send(json.dumps(payload).encode("utf-8"), code, "application/json")
        run_id = (form.get("run", [""])[0] or "").strip()
        man = next((m for m in list_runs(self.evidence_root) if m["run_id"] == run_id), None)
        if man is None:
            reply(400, {"ok": False, "error": "unknown run %r" % run_id})
            return
        scanner = (form.get("scanner", [""])[0] or "").strip()
        rule = (form.get("rule", [""])[0] or "").strip()
        status = (form.get("status", [""])[0] or "").strip()
        note = (form.get("note", [""])[0] or "").strip()
        try:
            ids = json.loads(form.get("ids", ["[]"])[0] or "[]")
        except ValueError:
            ids = None
        if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
            reply(400, {"ok": False, "error": "ids must be a JSON list of identities"})
            return
        recorded = {f["identity"] for f in load_findings(man["_dir"])
                    if f.get("scanner") == scanner}
        unknown = sorted(set(ids) - recorded)
        if unknown:
            reply(400, {"ok": False, "error": "run %s did not record %s for %s"
                        % (run_id, ", ".join(unknown[:3]), scanner or "?")})
            return
        try:
            ev = record_decision(self.evidence_root, run_id, man.get("target", ""),
                                 man.get("service", ""), scanner, rule, status,
                                 ids, note=note)
        except ValueError as exc:
            reply(400, {"ok": False, "error": str(exc)})
            return
        cur = current_decisions(self.evidence_root, man.get("target", ""))
        state = summarize([cur.get((scanner, i)) for i in ev["identities"]])
        reply(200, {"ok": True, "event": ev, "state": state})

    def _origin_ok(self) -> bool:
        """Refuse a cross-origin POST.

        /run spawns scanner subprocesses — and with a url-scope service that
        means active DAST traffic at a target — so a page open in the same
        browser must not be able to trigger one. Loopback binding is the
        main mitigation; this closes the gap it leaves.

        A request carrying NO Origin passes on purpose. This is a
        single-user loopback tool and curl, a script or a cron caller send
        no Origin; breaking every CLI caller to stop a browser is the wrong
        trade. A browser always sends Origin on a cross-site POST, which is
        the case being refused.
        """
        origin = self.headers.get("Origin")
        if not origin:
            return True
        host = self.headers.get("Host", "")
        return origin in ("http://%s" % host, "https://%s" % host)

    def do_POST(self) -> None:
        if not self._host_ok():
            return
        if not self._origin_ok():
            LOG.warning("REFUSED cross-origin POST: path=%s origin=%s",
                        urlparse(self.path).path,
                        self.headers.get("Origin", "-"))
            self._send(page("Refused", empty_state(
                "shield", "Cross-origin request refused",
                "This request came from another site. Squawk runs scanners "
                "and can send live traffic at a target, so it only accepts "
                "writes from its own pages."), "", ""), 403)
            return
        length = self._post_length()
        if length is None:
            return
        raw = self.rfile.read(length)
        if len(raw) < length:
            # The client hung up partway. Half a form is still a form: a
            # sign-off went into the sealed ledger without its note.
            LOG.warning("REFUSED POST: %s promised %d bytes and sent %d; nothing was recorded",
                        urlparse(self.path).path, length, len(raw))
            self._send(page("Refused", empty_state(
                "shield", "Bad request",
                "The request stopped partway. Nothing was recorded."), "", ""), 400)
            return
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            LOG.warning("REFUSED POST: the body is not UTF-8")
            self._send(page("Refused", empty_state(
                "shield", "Bad request", "The request's body is not UTF-8 text."),
                "", ""), 400)
            return
        form = parse_qs(text)
        self._guarded(lambda: self._post(urlparse(self.path).path, form))

    def _post_length(self) -> Optional[int]:
        """The request body's length, or None after refusing it: 400 for a
        Content-Length that is not a whole number of bytes, 413 for one over
        POST_LIMIT_BYTES. The limit is checked before the body is read, so a
        request claiming a huge body is answered, not waited on."""
        raw = self.headers.get("Content-Length", "0")
        try:
            length = int(raw)
        except ValueError:
            length = -1
        if length < 0:
            LOG.warning("REFUSED POST: Content-Length %r", raw)
            self._send(page("Refused", empty_state(
                "shield", "Bad request",
                "The request's Content-Length (%s) is not a number of bytes."
                % raw), "", ""), 400)
            return None
        if length > POST_LIMIT_BYTES:
            LOG.warning("REFUSED POST: %d bytes, over %d", length, POST_LIMIT_BYTES)
            self._send(page("Refused", empty_state(
                "shield", "Request too large",
                "The request carries %d bytes; Squawk's forms take at most %d "
                "bytes. Nothing was read or recorded." % (length, POST_LIMIT_BYTES)),
                "", ""), 413)
            return None
        return length

    def _post(self, post_path: str, form: Dict[str, List[str]]) -> None:
        """Dispatch one POST, after the host, origin and length checks."""
        if post_path == "/decide":
            self._decide(form)
        elif post_path == "/run":
            self._start_run(form)
        elif not self._post_form(post_path, form):
            self._send(page("Not found", "<h1>Not found</h1>", ""), 404)

    def _see_other(self, location: str) -> None:
        """Answer a form post with a redirect to the page that shows its result."""
        self.send_response(303)
        self.send_header("Location", location)
        self.end_headers()

    def _post_form(self, post_path: str, form: Dict[str, List[str]]) -> bool:
        """The form posts that change a record and redirect: a baselines sync,
        a checklist item, removing an engagement, hiding or showing a report.
        False when `post_path` is none of them."""
        if post_path == "/sync-baselines":
            gh_repo = (form.get("gh_repo", [""])[0] or "").strip() \
                or resolve_gh_repo(None, self.repo)
            if not gh_repo:
                msg = "no GitHub repo resolved — enter owner/name"
            else:
                _ok, msg, _cache = sync_baselines(self.evidence_root, gh_repo)
            # Percent-encoded, as the checklist's redirect is: the header is
            # written as latin-1, and a message with an em dash in it closed
            # the connection with no reply.
            self._see_other("/baselines?msg=%s" % quote(msg[:180]))
        elif post_path == "/check":
            engagement = (form.get("engagement", [""])[0] or "").strip()
            msg = ""
            try:
                record_check(self.evidence_root, engagement,
                             (form.get("item", [""])[0] or "").strip(),
                             (form.get("status", [""])[0] or "").strip(),
                             note=(form.get("note", [""])[0] or "").strip())
            except ValueError as exc:
                msg = str(exc)
            self._see_other("/checklist?engagement=%s%s"
                            % (quote(engagement),
                               "&msg=" + quote(msg[:180]) if msg else ""))
        elif post_path == "/engagement/remove":
            name = (form.get("engagement", [""])[0] or "").strip()
            if name:
                remove_engagement(self.evidence_root, name)
            self._see_other("/overview")
        elif post_path in ("/report/hide", "/report/unhide"):
            name = (form.get("session", [""])[0] or "").strip()
            # A refusal is said on the page, as the checklist's is. Both used
            # to redirect as though they had worked.
            msg = "" if name else "a session name is required"
            if name and post_path == "/report/hide":
                try:
                    hide_report(self.evidence_root, name)
                except ValueError as exc:
                    msg = str(exc)
            elif name:
                unhide_report(self.evidence_root, name)
            self._see_other("/reports%s" % ("?msg=" + quote(msg[:180]) if msg else ""))
        else:
            return False
        return True

    def _start_run(self, form: Dict[str, List[str]]) -> None:
        """POST /run: refuse what cannot be run, saying why, or start the job
        and redirect to its page."""
        service = SERVICES.get(form.get("service", [""])[0])
        if not service:
            self._refuse_run("unknown service %s" % form.get("service", [""])[0],
                             "Unknown service", "")
            return
        where = self._run_target(service, _posted_target(form))
        if where is None:
            return
        target, base = where
        if service.scope == "aws":
            account = self._cloud_account()
            if account is None:
                return
            target = account
        # The profile is read here, before the job exists, so a refused
        # profile is a page that says why and no run at all.
        try:
            profile = profile_for(self.evidence_root)
        except ProfileError as exc:
            LOG.error("REFUSED run: profile — %s", exc)
            self._send(page("Refused", empty_state(
                "shield", "Profile refused",
                "%s. %s Nothing was scanned and no run was recorded."
                % (exc, PROFILE_REFUSED_NOTE)),
                "scan", self._ctx()), 400)
            return
        # The early look above can pass in two requests at once; start_job
        # checks again under the lock, and its refusal is the one that holds.
        try:
            job_id = start_job(service, target, self.evidence_root, base,
                               profile=profile)
        except ScopeBusy as exc:
            self._refuse_busy(exc.job)
            return
        self._see_other("/job/%s" % job_id)

    def _run_target(self, service: Service, target: str) -> Optional[Tuple[str, str]]:
        """The target and base directory a run of `service` scans, as
        `(target, base)`; None after refusing a target that is missing, gone
        from disk, or not a DAST target this tool will send traffic at."""
        if service.scope == "repo":
            resolved = resolve_repo(target or self.repo)
            target, base = resolved or (target or ""), resolved or target
        elif service.scope == "dir":
            base = target
        elif service.scope == "host":
            # The subject is this machine, named as the CLI names it; a
            # typed target would be a lie about what was audited.
            target, base = socket.gethostname(), os.getcwd()
        else:
            base = os.getcwd()
        if not target:
            self._refuse_run("%s needs a target" % service.key,
                             "A target is required for this service.", "")
            return None
        problem = (image_target_problem(service.key, target)
                   if service.scope == "image" else None)
        if problem:
            self._refuse_run("image target %s" % target, "Image target refused",
                             problem.replace("\n", " "))
            return None
        # A rescan of a directory that no longer exists (a temp dir from an
        # earlier run, say) must be refused here, not launched. Launching it
        # ran every scanner against nothing and wrote a gap run that became
        # the target's newest, burying its real history under a phantom.
        if service.scope in ("repo", "dir") and not os.path.isdir(target):
            LOG.warning("REFUSED run: target directory missing path=%s", target)
            self._send(page("Refused", empty_state(
                "shield", "Target directory no longer exists",
                "%s is not on disk. It was probably a temporary directory "
                "from an earlier run. Nothing was scanned and no run was "
                "recorded, so this target's history is untouched." % target),
                "scan", self._ctx()), 400)
            return None
        if service.scope == "url":
            ok, reason = dast_target_ok(target)
            if ok and probes_a_named_port(service):
                ok, reason = dast_target_live(target)
            if not ok:
                self._refuse_run("DAST target %s: %s" % (masked(target), reason),
                                 "DAST target refused", reason)
                return None
        return target, base

    def _refuse_busy(self, busy: Job) -> None:
        """409: a cloud read is already running, and which job holds it."""
        LOG.warning("REFUSED run: a cloud read is already running "
                    "(job %s)", busy.id)
        self._send(page("Refused", empty_state(
            "shield", "A cloud read is already running",
            "Job %s started %s ago and is still reading the "
            "account. Two reads at once double the API calls "
            "against the same rate limits, and each would write a "
            "run whose numbers the other moved. Nothing was read "
            "and no run was recorded."
            % (busy.id, human_hours(busy.elapsed() / 3600.0)),
            "<a class='btn' href='/job/%s'>Watch job %s</a>"
            % (busy.id, busy.id)),
            "scan", self._ctx()), 409)

    def _cloud_account(self) -> Optional[str]:
        """The account a cloud run reads, from the credential chain's identity;
        None after refusing a second cloud read, a refused query, or a chain
        that resolves to no identity."""
        # One live estate, one reader. Two cloud reads at once double
        # the API calls against the same rate limits and each writes a
        # run whose numbers the other's calls moved.
        busy = running_job_for_scope("aws")
        if busy is not None:
            self._refuse_busy(busy)
            return None
        ok, reason = cloud_target_ok()
        if not ok:
            self._refuse_run("cloud query: %s" % reason, "Cloud query refused",
                             reason, scanned=False)
            return None
        ident, why = aws_identity()
        if not ident:
            self._refuse_run("no AWS identity: %s" % why, "No AWS identity",
                             "The credential chain resolved to no identity: "
                             "%s. Nothing was read." % why, scanned=False)
            return None
        LOG.info("cloud run as %s (account %s)", ident["Arn"], ident["Account"])
        state, detail = aws_identity_readonly(ident["Arn"])
        if state != "ok":
            LOG.warning("cloud identity read-only check: %s — %s", state, detail)
        return ident["Account"]


def make_handler(evidence_root: str, repo: Optional[str]):
    """The request handler class for one server: `SquawkHandler`, bound to
    this evidence root and default repository."""
    class Handler(SquawkHandler):
        """SquawkHandler for one evidence root."""
    Handler.evidence_root = evidence_root
    Handler.repo = repo
    return Handler


__all__ = ["POST_LIMIT_BYTES", "SquawkHandler", "make_handler", "reload_interval"]
