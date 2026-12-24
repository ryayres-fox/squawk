"""`/scan`: pick a service and a target. The folder browser reads only under the
scan roots."""

import os
import socket
from typing import Dict, List, Optional, Tuple

from squawk.core import SCANNERS, mask_account, tool_path
from squawk.engagements import UNASSIGNED
from squawk.evidence import list_runs, target_key
from squawk.markup import E, static_text
from squawk.proc import env
from squawk.stages import SCAN_GROUPS, SERVICES, STAGES, SUBTITLES, classify_target
from squawk.web.layout import _short_target

_SCAN_PAGE_JS = static_text("scan.js")
_SKIP_DIRS = frozenset((".git", "node_modules", ".venv", "venv", "__pycache__",
                        "site-packages", "Library", ".Trash", ".cache", ".npm",
                        ".cargo", "dist", "build", ".tox", ".idea", "Applications"))


def scan_roots() -> List[str]:
    """Directories the target picker may list and search: SQUAWK_SCAN_ROOTS
    (colon-separated), defaulting to the home directory. The browser never
    leaves these, so the picker cannot be used to walk the rest of the disk."""
    raw = env("SCAN_ROOTS") or os.path.expanduser("~")
    out: List[str] = []
    for part in raw.split(":"):
        real = os.path.realpath(os.path.expanduser(part.strip()))
        if part.strip() and os.path.isdir(real) and real not in out:
            out.append(real)
    return out


def _under_roots(path: str, roots: List[str]) -> bool:
    real = os.path.realpath(path)
    return any(real == r or real.startswith(r.rstrip(os.sep) + os.sep) for r in roots)


def discover_repos(roots: List[str], max_depth: int = 3, budget: int = 4000) -> List[str]:
    """Git checkouts under the scan roots, a few levels deep, so a repo is
    picked rather than typed. Hidden and dependency directories are pruned, a
    checkout is not descended into, and a directory budget bounds the walk so a
    large home cannot stall the page."""
    found: List[str] = []
    seen = 0
    for root in roots:
        base_depth = root.rstrip(os.sep).count(os.sep)
        for cur, dirs, _files in os.walk(root):
            seen += 1
            if seen > budget:
                dirs[:] = []
                break
            if ".git" in dirs:
                found.append(cur)
                dirs[:] = []
                continue
            if cur.rstrip(os.sep).count(os.sep) - base_depth >= max_depth:
                dirs[:] = []
                continue
            dirs[:] = sorted(d for d in dirs
                             if not d.startswith(".") and d not in _SKIP_DIRS)
    return sorted(set(found))


def list_dir(path: str, roots: List[str]) -> Tuple[Optional[str], List[Tuple[str, bool]]]:
    """Subdirectories of one directory inside the scan roots, each flagged as a
    git checkout or not. Outside the roots, or unreadable, it returns the reason
    and nothing. Hidden entries are skipped and the listing is capped."""
    real = os.path.realpath(os.path.expanduser(path or ""))
    if not _under_roots(real, roots):
        return "outside the scan roots (set SQUAWK_SCAN_ROOTS)", []
    if not os.path.isdir(real):
        return "not a directory", []
    try:
        names = sorted(os.listdir(real))
    except OSError as exc:
        return str(exc), []
    out: List[Tuple[str, bool]] = []
    for name in names:
        if name.startswith(".") or name in _SKIP_DIRS:
            continue
        full = os.path.join(real, name)
        if os.path.isdir(full):
            out.append((full, os.path.isdir(os.path.join(full, ".git"))))
        if len(out) >= 300:
            break
    return None, out


def recent_targets(root: str) -> List[dict]:
    """Every target that has a run, newest first, once each, with whether it is
    still on disk. A vanished one is offered as gone, not as a choice that would
    launch a run against nothing."""
    out: List[dict] = []
    seen = set()
    for m in list_runs(root):
        key = target_key(m)
        if key in seen:
            continue
        seen.add(key)
        scope = m.get("scope", "")
        tgt = m.get("target", "")
        out.append({"service": m.get("service", ""), "scope": scope, "target": tgt,
                    "label": m.get("service_label", ""), "run_id": m["run_id"],
                    "gone": scope in ("repo", "dir") and not os.path.isdir(tgt)})
    return out


def _chip(scope: str, target: str, gone: bool = False) -> str:
    shown = _short_target(target) if scope in ("repo", "dir") else mask_account(target)
    return ("<button type='button' class='chip%s' data-scope='%s' data-target='%s'%s "
            "title='%s'><span class='sc'>%s</span>%s%s</button>"
            % (" gone" if gone else "", E(scope), E(target),
               " disabled" if gone else "", E(target), E(scope), E(shown),
               " <span class='sc'>gone</span>" if gone else ""))


def _rel_root(path: str, roots: List[str]) -> str:
    """A path as the picker labels it: relative to the scan root that holds it,
    with the home directory written as ~, so two checkouts that share a name
    still read as different choices."""
    real = os.path.realpath(path)
    home = os.path.realpath(os.path.expanduser("~"))
    for r in roots:
        base = r.rstrip(os.sep)
        if real == base or real.startswith(base + os.sep):
            head = "~" if base == home else (os.path.basename(base) or base)
            rel = real[len(base):].lstrip(os.sep)
            return head + ("/" + rel if rel else "")
    return path


def _target_options(scope: str, recent: List[dict], repos: List[str],
                    roots: List[str]) -> List[Tuple[str, List[Tuple[str, str, bool]]]]:
    """What a service tile offers for its scope, grouped: the targets it has run
    against (a vanished one shown as gone, never as a choice that would launch a
    run against nothing), then what the scan roots hold. A repo tile lists the
    git checkouts found; a directory tile lists the roots and the checkouts too,
    since a checkout is also a directory. Each entry is (value, label, gone)."""
    groups: List[Tuple[str, List[Tuple[str, str, bool]]]] = []
    seen = set()
    rec = []
    for r in recent:
        if r["scope"] != scope or r["target"] in seen:
            continue
        seen.add(r["target"])
        label = _rel_root(r["target"], roots) if scope in ("repo", "dir") else r["target"]
        rec.append((r["target"], label, r["gone"]))
    if rec:
        groups.append(("Recent", rec))
    if scope == "repo":
        found = [(p, _rel_root(p, roots), False) for p in repos if p not in seen]
        if found:
            groups.append(("Git checkouts found", found))
    elif scope == "dir":
        base = [(p, _rel_root(p, roots), False) for p in roots if p not in seen]
        if base:
            groups.append(("Scan roots", base))
        found = [(p, _rel_root(p, roots), False) for p in repos
                 if p not in seen and p not in roots]
        if found:
            groups.append(("Git checkouts found", found))
    return groups


def _target_select(scope: str, groups: List[Tuple[str, List[Tuple[str, str, bool]]]],
                   default: str, placeholder: str, label: str) -> str:
    """The tile's target control: a list of what it knows plus 'Other path',
    which reveals a typed field. With nothing to list (no image or URL has been
    run yet, say) it is the typed field alone, honestly, rather than an empty
    list. The posted field is always `target`; `_posted_target` reads it."""
    choices = [v for _t, es in groups for v, _l, gone in es if not gone]
    if not choices:
        return ("<input type='text' name='target' value='%s' placeholder='%s' "
                "data-scope='%s' aria-label='target for %s'>"
                % (E(default), E(placeholder), E(scope), E(label)))
    listed = default in choices
    opts = []
    for title, entries in groups:
        body = "".join(
            "<option value='%s' title='%s'%s%s>%s%s</option>"
            % (E(v), E(v), " disabled" if gone else "",
               " selected" if (v == default and not gone) else "",
               E(lbl), " (gone)" if gone else "")
            for v, lbl, gone in entries)
        opts.append("<optgroup label='%s'>%s</optgroup>" % (E(title), body))
    other = default and not listed
    return ("<select name='target' data-scope='%s' aria-label='target for %s'>%s"
            "<option value='__other__'%s>Other path&hellip;</option></select>"
            "<input type='text' name='target_other' value='%s' placeholder='%s' "
            "data-scope='%s' aria-label='other target for %s'>"
            % (E(scope), E(label), "".join(opts), " selected" if other else "",
               E(default if other else ""), E(placeholder), E(scope), E(label)))


def _posted_target(form: Dict[str, List[str]]) -> str:
    """The target a tile posted. A tile offers a list plus 'Other path'; when
    the list says other, the typed field is the answer."""
    picked = (form.get("target", [""])[0] or "").strip()
    if picked == "__other__":
        return (form.get("target_other", [""])[0] or "").strip()
    return picked


#: Where a run started from the scan page goes. The form takes no session, so a
#: run joins an engagement only by a target mapping (found 2026-12-21: two
#: runs sat Unassigned and the page had not said so).
_SCAN_ENGAGEMENT_NOTE = (
    "A run started here carries no engagement tag. It joins an engagement "
    "only when its target matches one mapped with <code>squawk engagements "
    "assign NAME PATTERN</code>; otherwise it is %s and is left out of that "
    "engagement's report. From the command line, <code>--session NAME</code> "
    "tags a run." % UNASSIGNED)


def view_scan(root: str, repo: Optional[str], browse: Optional[str] = None,
              target: Optional[str] = None) -> str:
    """The scan launcher: each tile is the picker. A tile lists the targets it
    knows for its scope (recent runs, git checkouts under the scan roots, the
    roots themselves) and 'Other path' for one it does not; nothing has to be
    typed to run against something already known. A directory browser, kept
    folded, finds one none of the tiles lists. It never leaves the scan roots.

    `target` drives the target-first filter: a typed target is classified to a
    scan-group scope, and when it maps to one the page shows only that group and
    pre-fills the typed value into its tiles — point at a lab machine and you see
    just the live-target probes, not all eighteen tiles. An empty or ambiguous
    target shows every group, so the filter can never hide the right tile."""
    from urllib.parse import quote
    roots = scan_roots()
    tfilter = (target or "").strip()
    tscope = classify_target(tfilter)
    shown_scopes = next((set(sc) for _h, _n, sc in SCAN_GROUPS if tscope in sc),
                        set()) if tscope else set()
    fillable = {"url", "repo", "dir", "image"}
    recent = recent_targets(root)
    repos = discover_repos(roots)
    cur = browse or (roots[0] if roots else "")
    err, entries = list_dir(cur, roots) if cur else ("no scan roots", [])
    if err:
        brows = ("<div class='muted' style='font-size:.8rem'>%s: %s</div>"
                 % (E(cur), E(err)))
    else:
        real = os.path.realpath(cur)
        parent = os.path.dirname(real)
        up = ("<div class='brow'><a href='/scan?browse=%s'>&uarr; %s</a></div>"
              % (quote(parent), E(parent))
              if parent != real and _under_roots(parent, roots) else "")
        rows = "".join(
            "<div class='brow'><a href='/scan?browse=%s'>%s/</a>%s"
            "<button type='button' class='chip' data-scope='%s' data-target='%s'>"
            "use</button></div>"
            % (quote(p), E(os.path.basename(p)),
               " <span class='repo'>git</span>" if is_repo else "",
               "repo" if is_repo else "dir", E(p))
            for p, is_repo in entries)
        here_scope = "repo" if os.path.isdir(os.path.join(real, ".git")) else "dir"
        brows = ("<div class='mono muted' style='font-size:.74rem;margin-bottom:.3rem'>"
                 "%s <button type='button' class='chip' data-scope='%s' "
                 "data-target='%s'>use this directory</button></div>%s"
                 "<div class='list'>%s</div>"
                 % (E(real), here_scope, E(real), up,
                    rows or "<div class='muted' style='font-size:.8rem'>no "
                            "subdirectories</div>"))
    picker = (
        "<details class='picker'%s><summary>Browse for a directory no tile lists"
        "</summary><p class='muted' style='font-size:.82rem;margin:.4rem 0 .6rem'>"
        "Each tile below lists what it knows: targets already run, and the git "
        "checkouts under <span class='mono'>%s</span> (set <span class='mono'>"
        "SQUAWK_SCAN_ROOTS</span> to look elsewhere). This browser is for a "
        "directory none of them lists; <b>use</b> puts it in every matching "
        "tile. It never leaves the scan roots.</p>"
        "<div class='browse'>%s</div></details>"
        % (" open" if browse else "", E(", ".join(roots)), brows))

    placeholders = {"repo": "/path/to/git/checkout", "dir": "/path/to/directory",
                    "image": "registry/image:tag", "url": "http://192.168.56.x/"}
    cards: Dict[str, List[str]] = {}
    for s in SERVICES.values():
        # A probe built into Squawk has no binary to be missing; listing it as
        # a gap told the reader the self-audit could not run when it always can.
        gaps = [STAGES[st].tool for st in s.stages
                if not SCANNERS[STAGES[st].tool].internal
                and not tool_path(SCANNERS[STAGES[st].tool].binary)]
        tools = "".join(
            "<span class='tag%s'>%s</span>"
            % (" gap" if STAGES[st].tool in gaps else "", E(STAGES[st].tool))
            for st in dict.fromkeys(s.stages))
        gap_note = ("<div class='meta' style='color:var(--high)'>missing: %s — "
                    "recorded as coverage gaps, never as a pass</div>"
                    % E(", ".join(gaps)) if gaps else "")
        if s.scope == "host":
            # The subject is this machine, named the way the CLI names it.
            # Nothing typed could change that, so nothing is asked for. It sits
            # above the form rather than inside it: the form is a flex row, so
            # a subject line in it shared the row with the button and left Run
            # floating in the middle of the tile.
            # The subject sits IN the control row, in a box the same shape as
            # the other tiles' pickers, so twelve tiles share one geometry: a
            # bare Run button under a sentence was the one tile that did not.
            control = ("<input type='hidden' name='target' value='host' "
                       "data-scope='host'>"
                       "<div class='fixed' title='The subject is this machine; "
                       "nothing typed could change that.'>this machine &middot; "
                       "<span class='mono'>%s</span></div>" % E(socket.gethostname()))
        elif s.scope == "aws":
            control = ("<input type='hidden' name='target' value='credential-chain' "
                       "data-scope='aws'>"
                       "<div class='fixed' title='The AWS account the credential "
                       "chain resolves to. The identity is named before anything "
                       "is read.'>the account your AWS credential chain resolves "
                       "to</div>")
        else:
            if tfilter and s.scope in shown_scopes and s.scope in fillable:
                default = tfilter
            else:
                default = (repo or "") if s.scope == "repo" else ""
            control = _target_select(
                s.scope, _target_options(s.scope, recent, repos, roots),
                default, placeholders.get(s.scope, ""), s.label)
        cards.setdefault(s.scope, []).append(
            "<div class='svc'><div class='row'><span class='name'>%s</span>"
            "<span class='meta'>%s · %s</span></div>"
            "<div class='subn'>%s</div>"
            "<div class='tools'>%s</div>%s"
            "<details class='cov'><summary>What it does not cover</summary>"
            "<div class='meta nc'>not covered: %s</div></details>"
            "<form method='post' action='/run'>"
            "<input type='hidden' name='service' value='%s'>%s"
            "<button class='btn'>Run</button></form></div>"
            % (E(s.label), E(s.scope), E(s.rough_time),
               E(SUBTITLES.get(s.key, "")), tools, gap_note,
               E(s.not_covered), E(s.key), control))
    groups = []
    for heading, hint, scopes in SCAN_GROUPS:
        if tscope and tscope not in scopes:
            continue
        group_cards = [c for sc in scopes for c in cards.get(sc, [])]
        if not group_cards:
            continue
        groups.append(
            "<section class='svcgroup'><h2 class='ghead'>%s</h2>"
            "<p class='ghint'>%s</p><div class='grid cols-auto'>%s</div></section>"
            % (E(heading), E(hint), "".join(group_cards)))
    filt = (
        "<form class='tfilter' method='get' action='/scan'>"
        "<label for='tfld'>Point at a target</label>"
        "<input id='tfld' type='text' name='target' value='%s' autocomplete='off' "
        "placeholder='http://10.0.0.9  &middot;  an IP  &middot;  /path/to/repo'>"
        "<button class='btn'>Show matching</button>%s</form>"
        % (E(tfilter),
           " <a class='clear' href='/scan'>Show all</a>" if tfilter else ""))
    if tfilter and tscope:
        head = next(h for h, _n, sc in SCAN_GROUPS if tscope in sc)
        status = ("<p class='tnote'>Showing <b>%s</b> for <span class='mono'>%s</span>."
                  "</p>" % (E(head), E(tfilter)))
    elif tfilter:
        status = ("<p class='tnote warn'>Could not tell what kind of target that is, "
                  "so every group is shown. A URL or IP filters to the live-target "
                  "probes; a path to the source-code ones.</p>")
    else:
        status = ""
    show_picker = (not tscope) or bool(shown_scopes & {"repo", "dir"})
    return (
        "<h1>Run a scan</h1><p class='sub'>Services are grouped by what you point "
        "them at. Point at a target to see just the probes that fit it, or scroll "
        "the groups below. Each tile names its tools and rough time; open <i>What "
        "it does not cover</i> for the gaps that text records.</p>"
        "<p class='sub'>%s</p>%s%s%s%s%s"
        % (_SCAN_ENGAGEMENT_NOTE, filt, status, picker if show_picker else "",
           "".join(groups), "<script>%s</script>" % _SCAN_PAGE_JS))


__all__ = ["discover_repos", "list_dir", "recent_targets", "scan_roots", "view_scan"]
