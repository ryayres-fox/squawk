"""How each scanner is invoked, the stage and service registries, and the safety rails."""

import ipaddress
import json
import os
import re
import socket
import sys
from typing import Callable, Dict, List, NamedTuple, Optional, Set, Tuple, Union
from urllib.parse import urlparse

from squawk.ai_cases import ai_cases_probe
from squawk.core import (
    LOG,
    OWN_RULES_DIR,
    PROFILE_KEYS,
    Coverage,
    Inventory,
    RunContext,
    Skipped,
    _report,
    is_contaminated,
    make_asset,
    open_regular,
    redact_identifiers,
    semgrep_rule_files,
    tool_path,
    walk_tree,
)
from squawk.git_view import repository_of
from squawk.probes import (
    LOCATION_LIMIT,
    _http_probe,
    ai_garak_probe,
    authz_probe,
    aws_analyzer,
    aws_containers,
    aws_dataservices,
    aws_edge,
    aws_enablement,
    aws_frontdoor,
    aws_iam_graph,
    aws_inventory,
    aws_organization,
    aws_storage,
    recon_probe,
    self_audit,
    skill_audit,
    webauth_probe,
)
from squawk.proc import env, run_cmd
from squawk.relay import Scope, is_private_address, resolved_addresses
from squawk.scanners import IGNORE_COMMENTS

# What gitleaks hands `git log`. The first three are its own, for a run given
# none. A `.gitattributes` line, `*.env -diff`, makes git print "Binary files
# differ" in place of the lines, and the secret in them was not found (8.30.1,
# 2026-12-27). `--text` prints them. `--no-textconv` is for your own git config,
# which can have a program rewrite the lines for reading. `t` is out of its list of what to
# leave out: a link that became a file is a change of type, and the file's lines were
# not read (2026-12-28). What a merge itself changed is not in this output: see `merges`.
GITLEAKS_LOG = "--full-history --all --diff-filter=uxdb --text --no-textconv"


def stage_gitleaks(ctx: RunContext) -> Tuple[List[str], int]:
    src = ctx.target
    cmd = ["gitleaks", "detect", "--source", src, "--report-format", "json",
           "--report-path", "-", "--redact", "--exit-code", "0",
           IGNORE_COMMENTS["gitleaks"].flag,
           # By default it obeys the `.gitleaksignore` of whatever directory
           # Squawk was started in. The run's raw directory holds none.
           "--gitleaks-ignore-path", os.path.dirname(ctx.raw_path) or "."]
    # `--no-git` was decided by SCOPE alone, and scope is what the operator
    # ASKED for; `.git` is what is actually there. Pointed at a directory that
    # holds repositories rather than being one -- "GitHub Repos/example" --
    # gitleaks was told to walk a git history that does
    # not exist, reported "0 commits scanned · scanned ~0 bytes", and found
    # nothing. Reproduced against gitleaks 8.30.1: a synthetic `ghp_`-shaped
    # token in that tree is MISSED entirely without this and found with it.
    #
    # The gap machinery caught the zero denominator and said so, which is why
    # it was never a silent false clean. It was still a permanent one: every
    # run of that target lost the secrets scanner, and the scan the operator
    # asked for never happened.
    #
    # `exists`, not `isdir`: in a worktree or a submodule `.git` is a FILE
    # holding a gitdir pointer, and treating those as not-a-repository would
    # throw away the history this is here to read.
    #
    # And WALKED UP, not checked at the target alone. A repo-scope target that
    # is a subdirectory of a checkout has no `.git` of its own, and gitleaks
    # in git mode finds the repository from a subdirectory by itself -- so the
    # check sent every `--repo path/to/subdir` run into `--no-git`, and a
    # secret removed from the tree and left in history was missed under a
    # coverage line that read as though the history had been scanned
    #.
    if ctx.scope != "repo" or repository_of(src) is None:
        cmd.append("--no-git")
    else:
        cmd += ["--log-opts", GITLEAKS_LOG]
    return cmd, 900


# trufflehog reads `.git` as files and decodes the objects in it, so a secret
# committed once was reported twice, the second time at a path like
# `.git/objects/59/80b1...` that tells a reader nothing. History is gitleaks's
# half, beside it in every service that runs this. Measured on the lab's
# secrets corpus: 28,077 bytes read with `.git`, 436 without, the same one
# finding in the tree.
TRUFFLEHOG_EXCLUDE = "(^|/)\\.git/\n"
TRUFFLEHOG_EXCLUDE_SUFFIX = ".exclude.txt"


def stage_trufflehog(ctx: RunContext) -> Tuple[List[str], int]:
    # --no-verification: verifying sends each secret found to its provider to
    # test it, and Squawk transmits no secret anywhere (plan 05, PRODUCT rule
    # 6). --no-update: by default trufflehog checks for a newer version of
    # itself on every run and replaces itself with it.
    return ["trufflehog", "filesystem", ctx.target, "--json",
            "--no-verification", "--no-update", "--no-color",
            IGNORE_COMMENTS["trufflehog"].flag,
            "--exclude-paths", config_path(ctx.raw_path, TRUFFLEHOG_EXCLUDE_SUFFIX)], 600


def stage_semgrep(ctx: RunContext) -> Tuple[List[str], int]:
    # `auto` refuses to run unless semgrep may report on the scan (SCANNER_ENV_SET).
    # `p/default` loads the same rules: on one repository, 2026-12-24, both ran
    # 642 rules over 332 files and gave the same 41 findings.
    cmd = ["semgrep", "--config", "p/default"]
    profile = getattr(ctx, "profile", None)
    if profile is not None and profile.semgrep_rules():
        # Relative on purpose: the stage runs from the raw directory, where
        # the runner has copied the rules (`semgrep_bundle`).
        cmd += ["--config", OWN_RULES_DIR]
    # --verbose, or the report does not list the files semgrep left out.
    # --max-target-bytes=0: over 1 MB it reads no file, so a comment long enough
    # took 4 findings away. With no limit it reads the file, or names it as one it
    # did not finish (1.189.0, 2026-12-27).
    # --no-git-ignore: it leaves out a file git does not track and a `.gitignore`
    # names. Taking a file out of git took its findings away, though the file was
    # still there (2026-12-28). What its own list leaves out is still counted.
    return [*cmd, "--json", "--verbose", "--max-target-bytes=0", "--no-git-ignore",
            IGNORE_COMMENTS["semgrep"].flag, ctx.target], 1200


def semgrep_bundle(ctx: RunContext) -> List[Tuple[str, str]]:
    """The rules a profile adds, as (source, path under the raw directory),
    for the runner to copy before semgrep starts."""
    profile = getattr(ctx, "profile", None)
    if profile is None:
        return []
    return [(src, os.path.join(OWN_RULES_DIR, name))
            for src, name in semgrep_rule_files(profile.semgrep_rules())]


def stage_bandit(ctx: RunContext) -> Tuple[List[str], int]:
    return ["bandit", "-r", ctx.target, "-f", "json", "-q", IGNORE_COMMENTS["bandit"].flag], 600


# The names a Dockerfile goes by. `Containerfile` is podman's and buildah's,
# and `Dockerfile.prod` / `api.Dockerfile` are how a repository with more than
# one image names them.
# `Dockerfile.md` is a page about one, not one; hadolint would report it as a
# parse error and the run would carry that as a finding.
_NOT_A_DOCKERFILE = (".md", ".txt", ".rst", ".adoc", ".html", ".orig", ".bak",
                     ".swp", ".j2", ".tmpl", ".template")


def is_dockerfile(name: str) -> bool:
    low = name.lower()
    if low.endswith(_NOT_A_DOCKERFILE):
        return False
    return (low in ("dockerfile", "containerfile")
            or low.startswith(("dockerfile.", "containerfile."))
            or low.endswith((".dockerfile", ".containerfile")))


# A pinned configuration, written beside the raw report and sealed with it.
# Without it hadolint reads `.hadolint.yaml` from whatever directory Squawk was
# started in and from the home directory, and an `ignored:` list in either
# drops a rule from the run with nothing on the page to say so. Measured
# against hadolint 2.15.1: a stray `.hadolint.yaml` ignoring DL3066 in the
# working directory turned one finding into `[]`; with `-c` it came back. An
# empty file is not a configuration hadolint accepts, so it is this one line.
HADOLINT_CONFIG = "ignored: []\n"


def dockerfiles_in(root: str) -> List[str]:
    """Every Dockerfile under `root`, sorted, skipping `.git`, `node_modules`
    (a package's own build files are not this repository's) and the
    directories whose findings would be excluded anyway. A file target is
    returned as itself when it is a Dockerfile."""
    if os.path.isfile(root):
        return [root] if is_dockerfile(os.path.basename(root)) else []
    found: List[str] = []
    for cur, dirs, files in walk_tree(root):
        rel = os.path.relpath(cur, root)
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules")
                   and not is_contaminated(os.path.join(rel, d))]
        found += [os.path.join(cur, name) for name in files if is_dockerfile(name)]
    return found


#: The most files one command names, so that the command line stays inside what
#: the system allows. The stage counts the rest as skipped, and is then a gap.
HANDED_LIMIT = 500


def _hand_over(ctx: RunContext, files: List[str], unit: str, none: str) -> List[str]:
    """The files to put on a scanner's command line, at most `HANDED_LIMIT`.
    What it was given, and what was left out, go in `ctx.handed` before the run:
    a report that lists only what it flagged says neither, and a tree with none
    of them is "examined 0", a gap and not a clean result."""
    given = [os.path.abspath(f) for f in files[:HANDED_LIMIT]]
    ctx.handed = Coverage(len(given), unit, len(files) - len(given), 0,
                          "" if given else none)
    return given


def stage_hadolint(ctx: RunContext) -> Tuple[List[str], int]:
    files = _hand_over(ctx, dockerfiles_in(ctx.target), "Dockerfiles",
                       "no Dockerfile in the tree")
    if not files:
        return [], 0
    # --no-fail: hadolint exits 1 for "found something", which would leave the
    # exit code unable to tell a finding from a file it could not open.
    return ["hadolint", "-c", config_path(ctx.raw_path), "--no-fail",
            "--no-color", IGNORE_COMMENTS["hadolint"].flag, "-f", "json", *files], 120


_WORKFLOW_SUFFIXES = (".yml", ".yaml")


#: The most workflow/action files one scan lists. A tree with more is reported
#: `truncated` (I12), never silently cut.
WORKFLOW_FILE_LIMIT = 500

#: The most bytes of a workflow/action file read into memory for the identity
#: scan. A real workflow is kilobytes; a GitHub-hosted one cannot exceed the
#: push limit. A regular file larger than this is NOT read (the read is bounded
#: at this many bytes plus one, so memory never tracks the file's size), is
#: listed `skipped` with reason `too-large`, and makes the inventory `unknown`
#: and names the limit (I12) rather than aborting the run that writes the
#: evidence. 5 MiB is far above any real workflow and far below a memory risk.
WORKFLOW_READ_LIMIT = 5 * 1024 * 1024


# A workflow that grants the OpenID Connect token -- a short-lived credential a
# cloud or identity provider will exchange for real access (an AWS role, a
# registry push) -- is an identity-bearing asset in its own right, a
# `pipeline-identity`, separate from any zizmor finding about whether the grant
# is too broad. The grant is `id-token: write` under a `permissions:` mapping,
# or `permissions: write-all` (which grants every permission, id-token
# included), at the workflow or a job.
#
# `_oidc_grant` reports this in THREE states, never a bool (a bool conflates "no
# grant" with "cannot tell", so a form it does not understand reads as absent --
# a silent false clean, the §21-O trap). It is a targeted text scan, NOT a YAML
# parse: squawk carries no YAML parser (I13, stdlib only). It resolves the
# common block, job-level, inline-map and value-on-the-next-line spellings, and
# `write-all`; it scopes the match to a `permissions:` mapping (so `id-token`
# under `env:`/`with:`, in a `run:` block scalar, in a comment or in a quoted
# string is not a grant); and it returns `unresolved` -- never `none` -- for a
# permissions construct it cannot read: an anchor, alias or tag, a block scalar
# as the value, an explicit `?`/`:` key, a backslash escape in a quoted scalar,
# tab indentation, or a quoted scalar still open at the end of the file (the
# lines after it were never read). An `unresolved` file is listed `skipped` so the inventory
# reads `unknown`, not a clean absence. A token granted through a reusable
# workflow it calls is still out of scope and unseen -- a named follow-up.
_OIDC_SPLIT_RE = re.compile(r"\r\n|\r|\n")
# A block-scalar header: `|` or `>` as the value, after a `key:` or a bare `- `
# sequence marker, with an optional indent digit and chomp (`+`/`-`) in either
# order (`|2+`, `|+2`). The more-indented lines that follow are literal text.
_BLOCK_INDICATOR_RE = re.compile(
    r"(?::\s*|^\s*-\s+)[|>][0-9]*[+-]?[0-9]*\s*$")


def _scan_yaml_line(s: str, state: Optional[str]) -> Tuple[int, Optional[str]]:
    """Walk one physical line and return `(end, state)`: `end` is where a
    trailing comment starts (`len(s)` when there is none) and `state` is the
    open-quote state at the end of the line (`None`, `'"'` or `"'"`), given the
    state at its start.

    A quote opens a quoted scalar only where a scalar can START: at the start of
    the content, after a `- `, `? ` or `: ` indicator, after `key: `, or after
    `[`, `{` or `,` inside a flow collection, or after a `:` there that directly
    follows a quoted key or a closing bracket (`{"a":"b"}`); a `:` inside a
    plain value (`{token: aa:"}`) is a character of it. Anywhere else it is a
    character of
    a plain scalar: `description: The build's name` holds an apostrophe, not the
    start of a string that runs to the end of the file. Reading it as a quote
    once swallowed every line after it, so the detectors saw nothing and said
    `none` (a false clean on real workflows). A `\\` escapes the next char in a
    double quote; `''` is an escaped quote in a single quote. A `#` at the start
    or after whitespace, outside a quote, starts a comment.

    The comment strip and the quote carry share this one walk, so they cannot
    disagree about where a string is."""
    i, n = 0, len(s)
    at_start = state is None     # a scalar may start here
    depth = 0                    # flow `[`/`{` nesting
    prev_ws = True               # line start counts as after whitespace
    json_end = False             # the last token closed a quote or a bracket
    while i < n:
        c = s[i]
        follow = s[i + 1:i + 2]
        closed = False
        if state == '"':
            if c == "\\":
                i += 1
            elif c == '"':
                state, closed = None, True
        elif state == "'":
            if c == "'" and follow == "'":
                i += 1
            elif c == "'":
                state, closed = None, True
        elif c in " \t":
            prev_ws = True
            i += 1
            continue
        elif c == "#" and prev_ws:
            return i, state
        elif at_start and c in "'\"":
            state = c
            at_start = False
        elif at_start and c in "-?:" and follow in ("", " ", "\t"):
            pass                 # an indicator: a scalar may still start
        elif c in "[{" and (at_start or depth):
            depth += 1
            at_start = True
        elif depth and c in "]}":
            depth -= 1
            at_start, closed = False, True
        elif depth and c == ",":
            at_start = True
        elif c == ":" and (follow in ("", " ", "\t") or (depth and json_end)):
            at_start = True      # `key: ` -- the value may be quoted
        else:
            at_start = False     # inside a plain scalar: a quote is literal
        prev_ws = False
        json_end = closed
        i += 1
    return n, state


def _strip_yaml_comment(line: str) -> str:
    """Drop a trailing YAML comment (see `_scan_yaml_line` for where one
    starts). The lines this scan reads carry simple values, so this stays
    conservative rather than parsing the whole grammar."""
    return line[:_scan_yaml_line(line, None)[0]]


def _ends_block_scalar(content: str) -> bool:
    """Whether a `key:` value is a block-scalar indicator (`|`, `>`, with an
    optional chomping/indent marker) -- so the more-indented lines that follow
    are literal text, not YAML to scan."""
    return bool(_BLOCK_INDICATOR_RE.search(content))


def _perm_line_unresolvable(content: str) -> bool:
    """A permissions-context line the text scan cannot safely resolve: an
    explicit `?`/`:` key, an anchor/alias/tag (`&`, `*`, `!`), or a backslash
    escape in a quoted scalar. Within a `permissions:` mapping none of these
    appear in an ordinary grant, so their presence means the scan must say
    `unresolved`, not guess."""
    s = content.lstrip()
    if s.startswith("? ") or s == "?" or s.startswith(": ") or s == ":":
        return True
    return "&" in content or "*" in content or "!" in content or "\\" in content


def _split_yaml_kv(content: str) -> Tuple[str, Optional[str]]:
    """`(key, value)` at the first top-level `:` (outside quotes and flow
    `{}`/`[]`), value `None` when there is no such colon."""
    in_s = in_d = False
    depth = 0
    for i, ch in enumerate(content):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif not in_s and not in_d:
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth -= 1
            elif ch == ":" and depth == 0 and content[i + 1:i + 2] in ("", " ", "\t"):
                return content[:i].strip(), content[i + 1:].strip()
    return content.strip(), None


def _unquote_yaml_key(key: str) -> str:
    k = key.strip()
    if len(k) >= 2 and k[0] == k[-1] and k[0] in "'\"":
        return k[1:-1]
    return k


def _seq_item_body(content: str) -> str:
    """A line's content with its sequence markers (`- `, `- - `) removed, so a
    step's first key reads `uses`, not `- uses`."""
    bare = content.lstrip()
    while bare[:2] == "- ":
        bare = bare[2:].lstrip(" ")
    return bare


def _in_flow_collection(content: str, word: str) -> bool:
    """Whether `word` appears after a `{` or `[` on this line: a key that may
    sit inside a flow collection the line scan does not read into."""
    starts = [i for i in (content.find("{"), content.find("[")) if i >= 0]
    return bool(starts) and word in content[min(starts):]


def _input_map(content: str) -> Optional[str]:
    """For a `with:` or `env:` line, whose keys are inputs or variables of the
    author's choosing (an input named `permissions` or `uses` is not one):
    `"block"` when the map follows on deeper lines, `"flow"` when it is a
    `{...}` on this line. `None` for any other line."""
    key, val = _split_yaml_kv(_seq_item_body(content))
    if val is None or _unquote_yaml_key(key) not in ("with", "env"):
        return None
    return "block" if val.strip() == "" else "flow"


def _inline_permissions_grant(value: str) -> Optional[str]:
    """A flow map `{...}` as the `permissions:` value: `"declared"` when it
    grants `id-token: write`, else `None`."""
    inner = value.strip()
    if inner.startswith("{"):
        inner = inner[1:]
    if inner.endswith("}"):
        inner = inner[:-1]
    for part in inner.split(","):
        key, val = _split_yaml_kv(part.strip())
        if val is not None and _unquote_yaml_key(key) == "id-token" \
                and _unquote_yaml_key(val) == "write":
            return "declared"
    return None


def _quote_span(s: str, state: Optional[str]) -> Optional[str]:
    """The open-quote state at the end of `s`, given the state at its start:
    `None`, `'"'` or `"'"` (see `_scan_yaml_line`). Used to carry a quoted
    scalar that spans lines, so its inner text is not scanned as YAML."""
    return _scan_yaml_line(s, state)[1]


def _yaml_logical_lines(
        text: str) -> Tuple[Optional[List[Tuple[int, str]]], str]:
    """The `(indent, content)` lines an identity scan reads: blank lines gone,
    trailing comments stripped, block-scalar bodies dropped, and the inner lines
    of a multi-line quoted scalar dropped, so a `run:` or `description:` block,
    or a quoted value that spans lines, never leaks `id-token: write`/`uses:`/
    `runs-on:` into the scan.

    Returns `(lines, "")`, or `(None, reason)` when the scan will not guess and
    the caller must report `unresolved`:
      - `"tab-indent"` -- a line indented with a tab (invalid YAML indentation);
      - `"unclosed-quote"` -- a quoted scalar still open at the end of the file.
        Either the file is not valid YAML or the scan misread a quote; in both
        cases the lines after it were dropped unread, so `none` would be a
        false clean.

    Shared by every detector (`_oidc_grant`, `_cloud_cred_use`, `_runner_use`)
    so they strip comments and skip block scalars and multi-line quotes the same
    way, by construction."""
    logical: List[Tuple[int, str]] = []
    skip_indent: Optional[int] = None
    quote: Optional[str] = None
    for raw in _OIDC_SPLIT_RE.split(text):
        if quote is not None:
            # Inside a multi-line quoted scalar: this line is string content.
            quote = _quote_span(raw, quote)
            continue
        if raw.strip() == "":
            continue
        indent_ws = raw[:len(raw) - len(raw.lstrip(" \t"))]
        if "\t" in indent_ws:
            return None, "tab-indent"
        indent = len(indent_ws)
        if skip_indent is not None:
            if indent > skip_indent:
                continue
            skip_indent = None
        content = _strip_yaml_comment(raw).rstrip()
        if content.strip() == "":
            continue
        logical.append((indent, content))
        if _ends_block_scalar(content):
            skip_indent = indent
        else:
            quote = _quote_span(content, None)   # an unclosed quote carries on
    if quote is not None:
        return None, "unclosed-quote"
    return logical, ""


def _permissions_key(content: str, val: str) -> Tuple[Optional[Tuple[str, str]], bool]:
    """A `permissions:` key's own line, as `(grant, opens_a_block)`.

    `grant` is what the line resolves by itself: a value the scan cannot read
    (`unresolved`), `write-all`, or an inline map that grants the token. A
    bare `permissions:` opens a block of entries on the lines below; any
    other value (read-all, `{}`, a scalar) is not a grant and opens nothing."""
    if _perm_line_unresolvable(content):
        return ("unresolved", "permissions"), False
    v = _unquote_yaml_key(val.strip())
    if v == "write-all":
        return ("declared", "write-all"), False
    if v.startswith("{"):
        inline = _inline_permissions_grant(v)
        return ((inline, "id-token:write") if inline else None), False
    return None, v == ""


def _oidc_grant(data: bytes) -> Tuple[str, str]:
    """Whether a workflow's bytes grant the OIDC token, in three states.

    Returns `(state, how)`:
      - `("declared", "id-token:write")` or `("declared", "write-all")` -- a
        grant the scan resolved.
      - `("unresolved", <reason>)` -- a `permissions:` construct the scan cannot
        read (see `_perm_line_unresolvable` and the module comment), or
        `permissions` inside a flow collection on another key's line (a
        flow-style job or jobs map: `flow-permissions`). A grant may be
        present; the scan will not call it absent.
      - `("none", "")` -- no grant the scan is confident of.

    A quoted value is the same value (`"write-all"`, `'write'`). The keys under
    a `with:` or `env:` map are inputs and variables of the author's choosing,
    so a `permissions` among them is not a grant. Operates on bytes decoded
    leniently, so a file that is not valid UTF-8 is still scanned and never
    raises. CR, LF and CRLF line endings are all read. Checked against PyYAML
    on generated workflows in `tests/test_yaml_oracle.py`.
    """
    logical, why = _yaml_logical_lines(data.decode("utf-8", "replace"))
    if logical is None:
        return ("unresolved", why)
    # Find a grant under a permissions mapping.
    in_perm = False
    perm_indent = -1
    pending = None            # indent of an `id-token:` awaiting a next-line value
    skip_indent: Optional[int] = None   # inside `with:`/`env:`: free-form keys
    for indent, content in logical:
        if skip_indent is not None:
            if indent > skip_indent:
                continue
            skip_indent = None
        if pending is not None:
            if indent > pending:
                v = content.strip()
                if _unquote_yaml_key(v) == "write":
                    return ("declared", "id-token:write")
                if v[:1] in ("|", ">") or _perm_line_unresolvable(content):
                    return ("unresolved", "id-token-value")
            pending = None
        if in_perm and indent <= perm_indent:
            in_perm = False
        inputs = None if in_perm else _input_map(content)
        if inputs:
            if inputs == "block":
                skip_indent = indent
            continue
        key, val = _split_yaml_kv(content)
        name = _unquote_yaml_key(key)
        if name != "permissions" and _in_flow_collection(content, "permissions"):
            # A flow-style job or jobs map: a grant inside it is not read.
            return ("unresolved", "flow-permissions")
        if name == "permissions" and val is not None:
            got, in_perm = _permissions_key(content, val)
            if got:
                return got
            perm_indent = indent
            continue
        if in_perm and indent > perm_indent:
            if _perm_line_unresolvable(content):
                return ("unresolved", "permissions-entry")
            if name == "id-token":
                v = (val or "").strip()
                if _unquote_yaml_key(v) == "write":
                    return ("declared", "id-token:write")
                if v[:1] in ("|", ">"):
                    return ("unresolved", "id-token-value")
                if v == "":
                    pending = indent
    return ("none", "")


# A step that `uses:` one of these actions exchanges credentials for real cloud
# access -- it assumes a role (via OIDC or static keys). That is an identity
# capability in its own right, beside the `id-token: write` grant, so a workflow
# with one is a `pipeline-identity`. Keyed by the action's `owner/repo` (lower
# case; the ref after `@` and any subpath do not matter to identity), valued by
# the short label shown to the operator. The first slice names the three
# role-assumption actions; others (`amazon-ecr-login`, a reusable workflow or a
# local `./` action that assumes a role inside it) are an unresolved limit named
# on the page, never a silent clean.
_CLOUD_CRED_ACTIONS = {
    "aws-actions/configure-aws-credentials": "configure-aws-credentials",
    "azure/login": "azure/login",
    "google-github-actions/auth": "google-github-actions/auth",
}


def _cloud_cred_use(data: bytes) -> Tuple[str, str]:
    """Whether a workflow `uses:` a known cloud-credential action, three-state.

    Returns `(state, how)`:
      - `("declared", <label>)` -- a step uses one of `_CLOUD_CRED_ACTIONS`.
      - `("unresolved", "dynamic-uses")` -- a `uses:` whose action NAME is a
        `${{ }}` expression (it could be a credential action; the scan cannot
        tell) and no step resolved to a known one. Never called `none`.
      - `("unresolved", "flow-style")` -- `uses` inside a flow collection (a
        flow-style step, steps list or job) that the line scan does not read
        into, and no step resolved to a known one.
      - `("none", "")` -- no `uses:` resolves to a known credential action.

    A targeted text scan, not a YAML parse (I13). A local `./` action or a
    reusable workflow is not read into, so a credential action buried in one is
    unseen -- a stated limit, like the OIDC detector's reusable-workflow limit.
    A `uses` key under a step's `with:` or an `env:` map is an input or a
    variable, not a step action, so it is skipped. Checked against PyYAML on
    generated workflows in `tests/test_yaml_oracle.py`.
    """
    logical, why = _yaml_logical_lines(data.decode("utf-8", "replace"))
    if logical is None:
        return ("unresolved", why)
    saw_dynamic = saw_flow = False
    with_indent: Optional[int] = None
    for indent, content in logical:
        if with_indent is not None and indent <= with_indent:
            with_indent = None            # left the `with:`/`env:` block
        if with_indent is not None:
            continue                       # inside `with:`/`env:`: not an action
        inputs = _input_map(content)
        if inputs:
            if inputs == "block":
                with_indent = indent       # a `uses` under here is an input
            continue
        # A step is a sequence item, so `uses:` usually arrives as `- uses: ...`
        # (and `- - ` in a nested sequence); read the key without the dashes.
        key, val = _split_yaml_kv(_seq_item_body(content))
        keyname = _unquote_yaml_key(key)
        if val is None or keyname != "uses":
            if _in_flow_collection(content, "uses"):
                saw_flow = True            # a flow-style step or job: not read
            continue
        ref = _unquote_yaml_key(val.strip())
        name_part = ref.split("@", 1)[0]
        if "${{" in name_part:
            saw_dynamic = True      # the action name itself is dynamic
            continue
        owner_repo = "/".join(name_part.split("/")[:2]).lower()
        label = _CLOUD_CRED_ACTIONS.get(owner_repo)
        if label:
            return ("declared", label)
    if saw_dynamic:
        return ("unresolved", "dynamic-uses")
    return ("unresolved", "flow-style") if saw_flow else ("none", "")


# A job that `runs-on:` a self-hosted runner runs on infrastructure the operator
# owns -- a `runner` asset, distinct from a workflow or a pipeline-identity, and
# a known attack surface when a public or fork-triggered workflow reaches it.
# GitHub adds the `self-hosted` label to every self-hosted runner, so a
# `runs-on:` that names it is the one reliable, repo-visible signal.
#
# A GitHub-HOSTED label is one of GitHub's published names, matched by a tight
# pattern, NOT a prefix: a custom label like `ubuntu-gpu` that only starts like a
# hosted one is a custom label (it may BE a self-hosted runner), so it is
# `unresolved`, never assumed hosted (I8). The pattern is `<os>-<version>` with
# the published size/arch suffixes, from GitHub's runner documentation as of
# 2026-12-14; take the current names from the docs when this is next touched.
_HOSTED_RUNNER_RE = re.compile(
    r"^(?:ubuntu|windows|macos)-(?:latest|\d+(?:\.\d+)?)"
    r"(?:-(?:arm|large|xlarge))?$")


def _runner_label_class(label: str) -> str:
    """One `runs-on` label as `self-hosted`, `hosted`, or `unknown`."""
    low = _unquote_yaml_key(label.strip()).lower()
    if low == "self-hosted":
        return "self-hosted"
    if _HOSTED_RUNNER_RE.match(low):
        return "hosted"
    return "unknown"


def _classify_labels(labels: List[str]) -> str:
    """A set of labels as `declared` (any is self-hosted), `hosted` (every one is
    a known hosted name) or `doubt` (an unknown label, or none)."""
    classes = {_runner_label_class(x) for x in labels if x.strip()}
    if "self-hosted" in classes:
        return "declared"
    if classes and "unknown" not in classes:
        return "hosted"
    return "doubt"


def _flow_labels(value: str) -> Optional[List[str]]:
    """Labels from a one-line flow list `[a, b]`, or `None` when it is not a
    complete flow list on this line (no closing `]` -- it wraps, unreadable)."""
    v = value.strip()
    if not v.startswith("["):
        return None
    if "]" not in v:
        return None
    return [x for x in v[1:v.index("]")].split(",") if x.strip()]


def _flow_map_items(value: str) -> Optional[Dict[str, str]]:
    """A one-line flow map `{k: v, ...}` as `{key: raw value}`, keys unquoted,
    split at top-level commas (not those inside `[]`, `{}` or quotes). `None`
    when the map does not close on this line or a part is not `key: value`."""
    v = value.strip()
    if not (v.startswith("{") and v.endswith("}")):
        return None
    parts: List[str] = []
    cur: List[str] = []
    depth = 0
    quote: Optional[str] = None
    for ch in v[1:-1]:
        if quote:
            quote = None if ch == quote else quote
        elif ch in "'\"":
            quote = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    parts.append("".join(cur))
    out: Dict[str, str] = {}
    for part in (x.strip() for x in parts):
        key, val = _split_yaml_kv(part)
        if val is None:
            if part:
                return None
            continue
        out[_unquote_yaml_key(key)] = val
    return out


def _group_self_hosted(labels_value: str) -> str:
    """A runner-group mapping's `labels:` value, classified like a label set."""
    flow = _flow_labels(labels_value)
    if flow is not None:
        return _classify_labels(flow)
    if labels_value.strip():
        return _classify_labels([labels_value])
    return "doubt"


#: A `runs-on:` value that is exactly a `${{ matrix.<key> }}` expression. The
#: key's literal values are looked up in the job's `strategy.matrix`, so the
#: common OS matrix resolves instead of making the whole inventory `unknown`.
_MATRIX_EXPR_RE = re.compile(r"\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}$")


def _literal_list(val: Optional[str], indent: int,
                  logical: List[Tuple[int, str]], nxt: int) -> Optional[List[str]]:
    """A matrix key's value as a list of LITERAL labels, or `None` when it is not
    a literal list the scan can resolve (a scalar, an unclosed flow list, or any
    item that is itself a `${{ }}` expression)."""
    v = (val or "").strip()
    if v.startswith("["):
        flow = _flow_labels(v)
        if flow is None:
            return None
        return None if any("${{" in x for x in flow) else flow
    if v == "":
        items: List[str] = []
        j, n = nxt, len(logical)
        while j < n:
            jin, inner = logical[j][0], logical[j][1].lstrip()
            if inner[:2] != "- " or jin < indent:
                break
            items.append(inner[2:].strip())
            j += 1
        if not items or any("${{" in x for x in items):
            return None
        return items
    return None


def _runner_use(data: bytes) -> Tuple[str, str]:
    """Whether a workflow runs on a self-hosted runner, three-state.

    Returns `(state, how)`:
      - `("declared", "self-hosted")` -- a job's `runs-on:` names the
        `self-hosted` label (scalar, flow or block list, group mapping, on the
        key's line or the next, or a `${{ matrix.K }}` whose job matrix lists
        it).
      - `("none", "")` -- a job's `runs-on:` was read and every label is a
        published GitHub-hosted name, with nothing left in doubt.
      - `("unresolved", <reason>)` -- otherwise: a custom label, a `${{ }}`
        expression that is not a resolvable matrix key, a matrix entry the
        scan cannot read for that key (a `${{ }}` value, a flow-style
        `include:`), a wrapped or next-line flow list, an anchor/tag/explicit
        key, a flow-style or JSON job, `runs-on` text anywhere but a job's own
        key (under `env:`/`with:`, or inside a value), a job that calls a
        reusable workflow (it picks its own runner, so a hosted job beside it
        does not make the file clean), or a file that is not readable UTF-8.
        `none` requires a hosted runner actually read, so a self-hosted job the
        scan cannot see is never called absent (§21-O, I8).

    A targeted text scan, not a YAML parse (I13). `declared` wins over
    `unresolved`, which wins over `none`: one self-hosted job makes the workflow
    a runner whatever the others say, and one doubt keeps it from reading clean.
    `runs-on:` is matched only as a direct key of a job (grandparent `jobs:`), so
    an input or variable named `runs-on` elsewhere is never read as a job's
    runner (it is doubt, above). A `- ` item at its key's own indent is that
    key's child (`include:` then `- os: x` directly below). A
    `runs-on: ${{ matrix.K }}` is resolved against the SAME job's
    `strategy.matrix` (the direct list, a block list, or `include:` entries) when
    those are literal; a matrix the scan cannot read is doubt, not clean.
    Checked against PyYAML on generated workflows in `tests/test_yaml_oracle.py`.
    """
    if data[:2] in (b"\xff\xfe", b"\xfe\xff") or b"\x00" in data[:400]:
        return ("unresolved", "unreadable")      # UTF-16/32 or binary, not UTF-8
    logical, why = _yaml_logical_lines(data.decode("utf-8", "replace"))
    if logical is None:
        return ("unresolved", why)
    stack: List[Tuple[int, str, bool]] = []      # (indent, keyname, is_jobid)
    matrices = _JobMatrices()
    pending: List[Tuple[str, str]] = []          # (job, matrix key) from runs-on
    seen: Set[str] = set()                       # declared / hosted / doubt
    saw_jobs = False
    for nxt, (indent, content) in enumerate(logical, 1):
        stripped = content.lstrip()
        # A `- ` item may sit at its key's own indent (`include:` then `- os:`
        # directly below): it is that key's child, not its sibling.
        item = stripped.startswith("- ")
        while stack and (stack[-1][0] > indent
                         or (stack[-1][0] == indent and not item)):
            stack.pop()
        body = _seq_item_body(content)
        key, val = _split_yaml_kv(body)
        keyname = _unquote_yaml_key(key)
        parent = stack[-1][1] if stack else None
        job = next((kn for (_in, kn, jid) in reversed(stack) if jid), "")
        job_level = bool(stack) and stack[-1][2] and not item
        if keyname == "jobs":
            saw_jobs = True
        if (parent == "jobs" and val is not None and val.strip()) \
                or (keyname == "uses" and job_level):
            seen.add("doubt")    # a flow-style job; or a called workflow, which
            #                      picks its own runner in its own file
        if keyname == "runs-on" and job_level:
            m = _MATRIX_EXPR_RE.fullmatch(_unquote_yaml_key((val or "").strip()))
            if m:
                pending.append((job, m.group(1)))   # resolve against the matrix
            else:
                seen.add(_classify_runs_on(val, indent, logical, nxt))
        elif "runs-on" in content:
            # `runs-on` text that is not a clean job-level key: a flow-style or
            # JSON job, an anchored or explicit key, one under env:/with:, or
            # the words inside a value.
            seen.add("doubt")
        matrices.collect(job, parent, keyname, val, indent, logical, nxt)
        if val is None or val.strip() == "":
            is_jobid = bool(stack) and stack[-1][1] == "jobs"
            # A key on a `- ` line sits at its own column, past the dash.
            stack.append((indent + len(stripped) - len(body), keyname, is_jobid))
    # Resolve the deferred matrix expressions now every matrix is collected (the
    # matrix may be written after the `runs-on:` that refers to it).
    seen.update(matrices.resolve(job, mkey) for job, mkey in pending)
    return _runner_verdict(seen, saw_jobs)


class _JobMatrices:
    """Each job's `strategy.matrix`, as far as the line scan reads it: the
    literal values under each key, and the keys it could not read whole (a
    `${{ }}` value, a flow-style `include:`, an entry with no plain
    `key: value`). `runs-on: ${{ matrix.K }}` resolves only from a key read
    whole; one unread entry for K makes it doubt, because the entry the scan
    skipped may be the self-hosted one."""

    def __init__(self) -> None:
        self.values: Dict[str, Dict[str, List[str]]] = {}
        self.unread: Set[Tuple[str, str]] = set()    # (job, key); key "*" = any

    def collect(self, job: str, parent: Optional[str], keyname: str,
                val: Optional[str], indent: int,
                logical: List[Tuple[int, str]], nxt: int) -> None:
        """Read one line: a key directly under `matrix:`, or a `key: val` in a
        `matrix.include:` entry."""
        if not job:
            return
        if parent == "matrix" and keyname == "include":
            if val is not None and val.strip():
                self.unread.add((job, "*"))          # a flow-style include list
        elif parent == "matrix" and keyname:
            lits = _literal_list(val, indent, logical, nxt)
            if lits is None:
                self.unread.add((job, keyname))
            else:
                self.values.setdefault(job, {}).setdefault(keyname, []).extend(lits)
        elif parent == "include":
            iv = (val or "").strip()
            if keyname and iv and "${{" not in iv and not iv.startswith(("[", "{")):
                self.values.setdefault(job, {}).setdefault(keyname, []).append(iv)
            else:
                self.unread.add((job, keyname if val is not None else "*"))

    def resolve(self, job: str, key: str) -> str:
        """`declared`, `hosted` or `doubt` for `runs-on: ${{ matrix.<key> }}`."""
        labels = self.values.get(job, {}).get(key)
        if not labels or {(job, key), (job, "*")} & self.unread:
            return "doubt"
        return _classify_labels(labels)


def _runner_verdict(seen: Set[str], saw_jobs: bool) -> Tuple[str, str]:
    """One workflow's answer from the classes its `runs-on` values got:
    `declared` wins over doubt, which wins over a hosted runner read; jobs with
    no `runs-on` read at all are doubt, not clean."""
    if "declared" in seen:
        return ("declared", "self-hosted")
    if seen - {"hosted"}:
        return ("unresolved", "runs-on")
    if seen:
        return ("none", "")
    if saw_jobs:
        return ("unresolved", "runs-on")         # jobs, but no runs-on was read
    return ("none", "")                           # nothing to classify


def _classify_runs_on(val: Optional[str], indent: int,
                      logical: List[Tuple[int, str]], nxt: int) -> str:
    """Classify a job's `runs-on:` value as `declared`/`hosted`/`doubt`. `val` is
    what followed the colon; `logical[nxt:]` are the lines after it, for a value
    carried onto following lines (a block list at the key's indent or deeper, a
    scalar, or a runner-group mapping)."""
    v = (val or "").strip()
    if v == "":
        items: List[str] = []
        group_labels: Optional[str] = None
        j, n = nxt, len(logical)
        while j < n:
            jin, jcon = logical[j]
            inner = jcon.lstrip()
            if inner[:2] == "- ":
                if jin < indent:
                    break                         # dedented past the key
                items.append(inner[2:].strip())
                j += 1
                continue
            if jin <= indent:
                break                             # a sibling key ends the block
            ik, iv = _split_yaml_kv(inner)
            ikey = _unquote_yaml_key(ik)
            if ikey == "labels":
                group_labels = (iv or "").strip()
                if group_labels == "":            # labels: on its own block list
                    k = j + 1
                    while k < n and logical[k][0] > jin:
                        li = logical[k][1].lstrip()
                        if li[:2] == "- ":
                            items.append(li[2:].strip())
                        k += 1
            elif ikey == "group":
                pass                              # a group name is not a label
            elif iv is None and inner.startswith("["):
                return "doubt"                    # a flow list on the next line
            elif iv is None:
                items.append(inner)               # a bare scalar value
            j += 1
        if group_labels is not None and not items:
            return _group_self_hosted(group_labels)
        return _classify_labels(items) if items else "doubt"
    if "${{" in v:
        return "doubt"
    if v.startswith("{"):
        fmap = _flow_map_items(v)
        if fmap is None or "labels" not in fmap:
            return "doubt"
        return _group_self_hosted(fmap["labels"])
    if v.startswith("["):
        flow = _flow_labels(v)
        return _classify_labels(flow) if flow is not None else "doubt"
    if _perm_line_unresolvable(v):               # an anchor, alias or tag on the value
        return "doubt"
    return _classify_labels([v])


def _under_root(path: str, root: str) -> bool:
    """Whether `path`'s real target sits inside `root` (both resolved), so a
    symlink is followed only while it stays in the scanned tree. On any error
    telling — a broken link, paths that do not compare — the answer is `False`,
    so the path is treated as outside and reported, never silently read."""
    try:
        real = os.path.realpath(path)
        root_real = os.path.realpath(root)
        return os.path.commonpath([real, root_real]) == root_real
    except (OSError, ValueError):
        return False


def _scan_workflows(
    root: str, limit: int = WORKFLOW_FILE_LIMIT,
) -> Tuple[List[str], List[Skipped], bool]:
    """The one selector for the zizmor stage and the asset inventory, so they
    cannot disagree about what a workflow is. Returns `(files, skipped,
    truncated)`:

    - `files`: matched workflow (`.github/workflows/*.yml|.yaml`) and action
      (`action.yml|.yaml`) paths, sorted, at most `limit`.
    - `skipped`: directories not read (`unreadable`), dropped by the
      contamination rule (`contaminated`), or a name-matched path that is not a
      regular file OR is a symlink pointing OUT of the scanned tree (`irregular`
      — a dangling symlink, a named pipe, or a link that would read a file
      squawk never scanned and attribute it to this tree), each as a
      repo-relative name — so a caller can tell a tree it fully read from one it
      did not (I8, I15), an action under a `.venv*` dir that CI actually runs is
      reported not lost, and a scanner is never handed a pipe to block on.
    - `truncated`: `True` when more than `limit` files matched. One file past
      the limit is collected to tell `limit` exact from `limit + 1`, then
      dropped, so `files` is never longer than `limit`.

    A directory read error (a missing root, an unreadable subdirectory, a path
    that is neither file nor directory) reaches `skipped`, so absence from an
    unreadable tree is never read as a clean empty tree.

    The walk is an explicit stack over `os.scandir`, not `os.walk`: before
    Python 3.13 `os.walk` recurses, so a repo carrying a deeply nested tree
    (well within the path-length limit) raised `RecursionError` on the 3.9 and
    3.11 floors — and the zizmor stage shares this walk. The order matches
    `os.walk` top-down: a directory's own files in sorted order, then its
    subdirectories in sorted order (symlinked directories are listed but not
    descended, as `os.walk` with `followlinks=False`).
    """
    if os.path.isfile(root):
        files = [root] if root.lower().endswith(_WORKFLOW_SUFFIXES) else []
        return files, [], False
    found: List[str] = []
    skipped: List[Skipped] = []
    stack = [root]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as err:
            name = getattr(err, "filename", None) or cur
            skipped.append(Skipped(os.path.relpath(name, root), "unreadable"))
            continue
        workflows = (os.path.basename(cur) == "workflows"
                     and os.path.basename(os.path.dirname(cur)) == ".github")
        subdirs: List[str] = []
        for entry in entries:
            try:
                is_dir = entry.is_dir()           # follows symlinks, like os.walk
            except OSError:
                is_dir = False
            if is_dir:
                if entry.name in (".git", "node_modules"):
                    continue
                child = os.path.relpath(entry.path, root)
                if is_contaminated(child):
                    skipped.append(Skipped(child, "contaminated"))
                    continue
                if not entry.is_symlink():        # followlinks=False: don't descend a link
                    subdirs.append(entry.path)
                continue
            low = entry.name.lower()
            if ((workflows and low.endswith(_WORKFLOW_SUFFIXES))
                    or low in ("action.yml", "action.yaml")):
                try:
                    regular = entry.is_file(follow_symlinks=True)
                except OSError:
                    regular = False
                if not regular:
                    # A dangling symlink or a named pipe can carry a workflow's
                    # name. It is not a workflow to read, and handing a pipe to
                    # a scanner can block it — so it is reported, not counted.
                    skipped.append(Skipped(os.path.relpath(entry.path, root),
                                           "irregular"))
                    continue
                if entry.is_symlink() and not _under_root(entry.path, root):
                    # A workflow name that is a symlink to a file OUTSIDE the
                    # scanned tree would read content squawk never scanned and
                    # attribute it to this tree's identity (and hand it to
                    # zizmor). It is reported `irregular`, not followed out.
                    skipped.append(Skipped(os.path.relpath(entry.path, root),
                                           "irregular"))
                    continue
                found.append(entry.path)
                if len(found) > limit:
                    found.pop()
                    return found, skipped, True
        # Push reversed so the stack pops them in sorted order (pre-order DFS).
        stack.extend(reversed(subdirs))
    return found, skipped, False


def workflow_files_in(root: str, limit: int = WORKFLOW_FILE_LIMIT) -> List[str]:
    """Every GitHub Actions workflow (`.github/workflows/*.yml` or `.yaml`) and
    action definition (`action.yml` or `action.yaml`) under `root`, sorted,
    skipping `.git`, `node_modules` and the directories whose findings would be
    excluded anyway. A file target is returned as itself when it is YAML.

    The file list only — the thin wrapper the zizmor stage uses. `_scan_workflows`
    is the same walk; callers that need to know what was skipped or truncated
    (the asset inventory) read its other two return values instead.

    zizmor is handed these by name, not the directory: given a directory it
    leaves out whatever the tree's `.gitignore` lists, so the tree it audits
    could keep a workflow from it."""
    return _scan_workflows(root, limit)[0]


def _workflow_kind(name: str) -> str:
    """An `action.yml`/`action.yaml` is a composite or Docker *action*, invoked
    by `uses:`, not a workflow GitHub schedules. Classify it as `action` so the
    inventory does not call every YAML a workflow. Everything
    else `_scan_workflows` matched is a workflow."""
    base = os.path.basename(name).lower()
    return "action" if base in ("action.yml", "action.yaml") else "workflow"


def _repo_relative_name(path: str) -> str:
    """A single-file target named relative to its repository root, so it gets
    the same identity as the directory scan would give it.

    The root is the nearest ancestor holding a `.git` (a directory, or a file
    in a worktree or submodule) or a `.github` directory. A workflow at
    `<root>/.github/workflows/ci.yml` then resolves to `.github/workflows/ci.yml`
    whether squawk is pointed at the file or at `<root>`. With no such ancestor
    the basename is the most that can be known without a repository around it.
    """
    path = os.path.abspath(path)
    cur = os.path.dirname(path)
    prev = ""
    while cur and cur != prev:
        if (os.path.exists(os.path.join(cur, ".git"))
                or os.path.isdir(os.path.join(cur, ".github"))):
            return os.path.relpath(path, cur)
        prev, cur = cur, os.path.dirname(cur)
    return os.path.basename(path)


def _in_root_workflows(name: str) -> bool:
    """Whether a workflow sits where GitHub actually schedules it: directly in
    the repository's root `.github/workflows/`. A workflow nested under another
    path, or in a subdirectory of `.github/workflows`, is listed but never run.

    True only for `.github/workflows/<file>`. This is accurate when the scanned
    tree is the repository root; a scan rooted inside a subtree cannot know the
    real root, so it is a statement about the scanned tree, not a promise about
    the remote.
    """
    parts = name.split("/")
    return len(parts) == 3 and parts[0] == ".github" and parts[1] == "workflows"


def workflow_assets(root: str) -> Inventory:
    """The GitHub Actions workflows and action definitions under `root`, as an
    `Inventory`: the assets plus how complete the list is. Pure: it reads the
    tree and writes nothing.

    Shares `_scan_workflows` with the zizmor stage, so the inventory and the
    scan can never disagree about what a workflow is. Each asset's name is
    repo-relative, so its identity is portable (I5): the same checkout on
    another machine, or under a different absolute path, derives the same
    assets. A workflow is kind `workflow`; an `action.yml`/`action.yaml` is kind
    `action`. A single-file target is named relative to its repository root (see
    `_repo_relative_name`), so pointing at the file and scanning the repo give
    one identity. A workflow carries `detail["runs_on_github"]`: whether it
    sits in the root `.github/workflows/` GitHub actually schedules.

    Each workflow is also read for the OIDC-token grant it declares. A grant the
    scan resolves (`id-token: write` under `permissions:`, or
    `permissions: write-all`) yields a second asset of kind `pipeline-identity`
    at the same repo-relative name (identity `pipeline-identity:<name>`, distinct
    from the file's own `workflow` identity) carrying `detail["oidc"] = True`,
    `granted_by` and `runs_on_github`. A composite action cannot grant
    permissions, so it gets no identity. This is a targeted text scan in three
    states, not a YAML parse (I13): `_oidc_grant` documents exactly what it
    resolves, and a `permissions:` construct it cannot read is listed `skipped`
    `unresolved` so the list reads `unknown`, never a clean absence.

    The completeness state is the honest part. `truncated` means the file limit
    was hit and some workflows are not listed (I12). `unknown` means part of the
    tree could not be read, so an empty or short list proves nothing (I8, I15),
    and that includes a matched file whose CONTENT could not be read, or a
    workflow whose grant could not be resolved: its own asset still stands, but
    a `pipeline-identity` asset it might carry could have
    been missed, so the list reads `unknown`, not `complete`. `complete` means
    the tree was read in full. The skipped entries are carried so a reader can
    see what was not counted and why.
    """
    is_file = os.path.isfile(root)
    files, skipped, truncated = _scan_workflows(root)
    assets = []
    for path in files:
        name = _repo_relative_name(path) if is_file else os.path.relpath(path, root)
        kind = _workflow_kind(name)
        detail = {"runs_on_github": _in_root_workflows(name)} if kind == "workflow" else None
        assets.append(make_asset(kind, name, detail))
        # Read the file to inventory the identity capabilities it declares. The
        # read is bounded (WORKFLOW_READ_LIMIT) so a pathological multi-gigabyte
        # file at a workflow's name can never balloon memory in the step that
        # writes the evidence. A content-read failure, or a file over the limit,
        # is recorded like an unreadable directory: the file's own asset stands,
        # but the list is no longer provably complete.
        try:
            with open_regular(path) as fh:
                data = fh.read(WORKFLOW_READ_LIMIT + 1)
        except OSError:
            skipped.append(Skipped(name, "unreadable"))
            continue
        if len(data) > WORKFLOW_READ_LIMIT:
            skipped.append(Skipped(name, "too-large"))
            continue
        # Composite actions cannot grant permissions, assume roles or pick a
        # runner, so only a workflow carries these. Three independent capability
        # scans run over its bytes: the OIDC-token grant and a cloud-credential
        # `uses:` action feed a `pipeline-identity`; a `runs-on: self-hosted`
        # job feeds a `runner`. A DECLARED scan yields its asset; if no scan on
        # the file declared anything but one was UNRESOLVED, the file is listed
        # `unresolved` so the inventory reads `unknown`, never a silent absence.
        if kind == "workflow":
            oidc_state, oidc_how = _oidc_grant(data)
            cred_state, cred_how = _cloud_cred_use(data)
            runner_state, runner_how = _runner_use(data)
            pid: Dict[str, object] = {"runs_on_github": _in_root_workflows(name)}
            if oidc_state == "declared":
                pid["oidc"] = True
                pid["granted_by"] = oidc_how
            if cred_state == "declared":
                pid["assumes_role"] = True
                pid["role_via"] = cred_how
            if oidc_state == "declared" or cred_state == "declared":
                assets.append(make_asset("pipeline-identity", name, pid))
            if runner_state == "declared":
                assets.append(make_asset(
                    "runner", name,
                    {"self_hosted": True,
                     "runs_on_github": _in_root_workflows(name)}))
            # A file is `unresolved` if ANY scan could not resolve it, even when
            # another scan declared an asset: a declared identity must not hide
            # an unresolved runner (and the reverse), or a whole asset goes
            # missing under a `complete` banner (§21-C). Each unresolved scan is
            # named with its own reason, not one fixed sentence.
            doubt = []
            if oidc_state == "unresolved":
                doubt.append("oidc: %s" % oidc_how)
            if cred_state == "unresolved":
                doubt.append("uses: %s" % cred_how)
            if runner_state == "unresolved":
                doubt.append("runner: %s" % runner_how)
            if doubt:
                skipped.append(Skipped(name, "unresolved", "; ".join(doubt)))
    unreadable = [s.name for s in skipped if s.reason == "unreadable"]
    too_large = [s.name for s in skipped if s.reason == "too-large"]
    unresolved = [s for s in skipped if s.reason == "unresolved"]
    # Every incompleteness fact is carried, not just the first. `unknown` and
    # `truncated` can hold at once -- a tree over the file limit with an
    # unreadable file in it -- and the note names BOTH, so a `truncated` dropped
    # by an `unknown` can never hide the 500-file cut (I12).
    bits = []
    if unreadable:
        bits.append("could not read: %s" % ", ".join(sorted(unreadable)))
    if too_large:
        bits.append("over the %d-byte read limit, not scanned for identity: "
                    "%s" % (WORKFLOW_READ_LIMIT, ", ".join(sorted(too_large))))
    if unresolved:
        # Name each file with the scan that could not resolve it, so a runner
        # problem is never recorded as a permissions one.
        parts = ", ".join("%s (%s)" % (s.name, s.detail) if s.detail else s.name
                          for s in sorted(unresolved, key=lambda s: s.name))
        bits.append("a grant or runner the scan could not resolve: %s" % parts)
    if truncated:
        bits.append("stopped at the %d-file limit; more workflows exist than "
                    "are listed" % WORKFLOW_FILE_LIMIT)
    if unreadable or too_large or unresolved:
        state = "unknown"
    elif truncated:
        state = "truncated"
    else:
        state = "complete"
    note = ("%s — this list may be incomplete" % "; ".join(bits)) if bits else ""
    return Inventory(assets, state, skipped, note)


def stage_zizmor(ctx: RunContext) -> Tuple[List[str], int]:
    # zizmor's own log, when it prints one, replaces this count of what it read
    # (scanners._cov_zizmor).
    files = _hand_over(ctx, workflow_files_in(ctx.target, limit=sys.maxsize),
                       "workflow files", "no GitHub Actions workflow in the tree")
    if not files:
        return [], 0
    # --offline: no request to GitHub, so nothing about the repository leaves
    # the machine and the audits that need the network do not run.
    # --no-config and --no-ignores: a zizmor.yml or a `# zizmor: ignore[...]`
    # comment in the tree being audited cannot drop a finding; one it
    # suppresses is reported, marked as suppressed (zizmor 1.31.1 dropped it
    # from the JSON otherwise). --persona auditor: every audit, with zizmor's
    # confidence kept beside each. --no-exit-codes: 0 with findings, so a
    # nonzero exit is the tool failing.
    return ["zizmor", "--offline", "--no-config", "--no-ignores", "--persona", "auditor",
            "--format", "json", "--no-exit-codes", "--no-progress", *files], 300


def stage_checkov(ctx: RunContext) -> Tuple[List[str], int]:
    # `--compact` and `--quiet` are documented as "in case of CLI output" and
    # this asks for JSON, so they never did anything here -- and one of them is
    # what a checkov refused, which cost the whole IaC half of a compliance
    # run. A flag that changes nothing about
    # the answer is a flag that can only fail.
    #
    # `--directory=` in one word: given `-d DIR`, checkov reads a `.checkov.yaml` in
    # DIR, and that file can name a folder of Python checks for it to load. A
    # repository ran its own code on this machine that way (3.4.15, 2026-12-27). In one
    # word it does not look there. `--config-file` does not stop it.
    return ["checkov", "--directory=%s" % ctx.target, "-o", "json"], 900


def stage_trivy_config(ctx: RunContext) -> Tuple[List[str], int]:
    # Never -q: trivy names a file it could not parse in its log and nowhere else.
    return ["trivy", "config", "-f", "json", ctx.target], 900


def stage_trivy_fs(ctx: RunContext) -> Tuple[List[str], int]:
    # --debug: a broken lock file is logged at that level only. The runner keeps
    # what matters of it (scanners.trivy_log).
    return ["trivy", "fs", "-f", "json", "--debug", ctx.target], 900


def stage_dockle(ctx: RunContext) -> Tuple[List[str], int]:
    # --timeout is dockle's wait on the docker daemon, 90 seconds by default;
    # exporting a large image takes longer than that.
    return ["dockle", "-f", "json", "--no-color", "--timeout", "10m", ctx.target], 900


def stage_trivy_image(ctx: RunContext) -> Tuple[List[str], int]:
    return ["trivy", "image", "-f", "json", "--debug", ctx.target], 900


def stage_osv_scanner(ctx: RunContext) -> Tuple[List[str], int]:
    # --no-call-analysis=all: its Rust call analysis runs the target's build
    # scripts, which is running the target's code. --allow-no-lockfiles: with
    # none it exits 128 and prints nothing to read; with this it writes an
    # empty report, which the coverage reads as zero packages and a gap.
    # --all-packages: the report then lists every package it resolved, which
    # is the denominator, not only the ones with an advisory.
    # --offline-vulnerabilities --download-offline-databases: by default it
    # sends the package list to api.osv.dev to be matched; with these it
    # downloads each ecosystem's database and matches here, the way trivy
    # and grype do. Measured on a review target: the same 27 advisories.
    # Resolving what a manifest pulls in still asks deps.dev about the
    # manifest's packages; `contributes` says so.
    # --no-ignore: it leaves out what a `.gitignore` names. One line there took
    # a lock file and its 9 advisories out (2.7.0, 2026-12-27), and the run
    # after it called them fixed. The other scanners read such a file too.
    return ["osv-scanner", "scan", "source", "-r", "--format", "json",
            "--all-packages", "--allow-no-lockfiles", "--no-call-analysis=all",
            "--offline-vulnerabilities", "--download-offline-databases",
            "--no-ignore", ctx.target], 600


def stage_syft(ctx: RunContext) -> Tuple[List[str], int]:
    # syft scans a directory path or an image name identically by position.
    return ["syft", "-c", config_path(ctx.raw_path), "-q", "-o", "syft-json",
            ctx.target], 900


def stage_grype(ctx: RunContext) -> Tuple[List[str], int]:
    sbom = ctx.artifacts.get("sbom")
    if not sbom:
        return [], 0  # signals "skipped — no SBOM to read"
    return ["grype", "-c", config_path(ctx.raw_path), "-q", "-o", "json",
            "sbom:%s" % sbom], 900


# syft and grype each read a file of their own from the working directory and
# from the home directory, and `exclude:` or `ignore:` there drops packages and
# matches unsaid: `~/.grype.yaml` took a run from 14 to 0, `~/.syft.yaml` from 4
# packages to 1 (0.124.0 and 1.58.0). `-c` with an empty one stops both. A
# profile's `-c` comes after this one and still counts.
ANCHORE_CONFIG = "{}\n"


# The ZAP image by digest, not by the `stable` tag, which was a different
# image week to week, and the scan it performs changed with it. The same
# reference is the image pin in install-tools.sh; a test holds them equal.
ZAP_IMAGE = ("ghcr.io/zaproxy/zaproxy@sha256:"
             "d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c")


# ZAP flags that decide whether a scan sees the app at all.
#
# -j runs the AJAX spider alongside the traditional one. Without it, a
# JavaScript single-page app is a shell of static HTML to the crawler: it finds
# almost no endpoints, so the active scanner has almost no parameter to inject
# into. Measured against Juice Shop without -j: 91 findings and not one SQLi or
# XSS, on an app built to be full of both, because the crawl never reached the
# REST API the injectable parameters live behind.
#
# -T is NOT a cap on the scan. ZAP's own help: "max time in minutes to wait for
# ZAP to start and the passive scan to run". This comment used to claim it
# bounded the whole scan so an active scan could not run unbounded, which was a
# control that did not exist. The real bound is the subprocess timeout below,
# and hitting that kills the container before it writes its report, so the
# timeout is set above what a crawl of this shape needs rather than at it.
# The built-in budgets come from the profile table, so a profile and the code
# agree on one number; a profile (squawk.toml) overrides them per service, per
# target or per tool, and the run prints what it changed.
ZAP_SPIDER_MINS = str(PROFILE_KEYS["zap_spider_minutes"].builtin)        # -m: spider budget
ZAP_ACTIVE_SPIDER_MINS = str(PROFILE_KEYS["zap_active_spider_minutes"].builtin)
ZAP_STARTUP_WAIT = str(PROFILE_KEYS["zap_startup_wait"].builtin)         # -T: not a cap

# Which profile settings each stage reads besides its timeout, so the run's
# Profile block and `config show` list exactly the knobs that reach argv, or
# that bound a probe Squawk runs in-process.
STAGE_KNOBS: Dict[str, Tuple[str, ...]] = {
    "securityhub-findings": ("cloud_max_findings",),
    "cloud-inventory": ("cloud_inventory_budget", "cloud_call_timeout"),
    "cloud-enablement": ("cloud_inventory_budget", "cloud_call_timeout"),
    "cloud-iam": ("cloud_max_principals", "cloud_inventory_budget", "cloud_call_timeout"),
    "cloud-edge": ("cloud_max_functions", "cloud_inventory_budget", "cloud_call_timeout"),
    "cloud-storage": ("cloud_max_buckets", "cloud_inventory_budget", "cloud_call_timeout"),
    "cloud-containers": ("cloud_max_items", "cloud_inventory_budget", "cloud_call_timeout"),
    "cloud-dataservices": ("cloud_max_items", "cloud_inventory_budget", "cloud_call_timeout"),
    "cloud-org": ("cloud_max_profiles", "cloud_inventory_budget", "cloud_call_timeout"),
    "cloud-frontdoor": ("cloud_inventory_budget", "cloud_call_timeout"),
    "cloud-analyzer": ("cloud_max_items", "cloud_inventory_budget", "cloud_call_timeout"),
    "zap-baseline": ("zap_spider_minutes", "zap_memory_mb"),
    "zap-active": ("zap_active_spider_minutes", "zap_startup_wait", "zap_memory_mb"),
    "schemathesis": ("schemathesis_examples",),
    "nmap": ("nmap_top_ports",),
}


# Where ZAP looks for JVM arguments of its own, inside the official image.
ZAP_JVM_PROPS = "/home/zap/.ZAP/.ZAP_JVM.properties"


def memory_args(ctx: RunContext, tool: str) -> List[str]:
    """`docker run` flags setting ZAP's Java heap, or none.

    Not a container limit. ZAP's launcher takes a quarter of the memory it
    believes it has, and in a container under cgroup v2 it reads the *host's*
    memory — so `docker -m` changes nothing about how much ZAP asks for, and
    was measured to break this image's baseline scan outright (rc=3 in 40
    seconds at 2048m and at 4096m, heap set or not, larger /dev/shm or not,
    where the same scan with no cap passes). What ZAP does honour is the JVM
    properties file it reads at start-up, so that is what this writes: one
    line, `-Xmx<N>m`, mounted read-only. It lands in the run's own raw
    directory, so the evidence records the heap the probe ran under.

    Measured 2026-09-08 against Juice Shop: no setting gives `-Xmx1983m` on an
    8 GB machine; `zap_memory_mb = 1024` gives `-Xmx1024m` and the same scan
    passes with the same findings."""
    prof = getattr(ctx, "profile", None)
    if prof is None:
        return []
    value = prof.setting(getattr(ctx, "service", ""), ctx.target, tool,
                         "zap_memory_mb", None).value
    if not isinstance(value, int) or isinstance(value, bool):
        return []
    raw_dir = os.path.dirname(ctx.raw_path) or "."
    path = os.path.join(raw_dir, "zap-jvm.properties")
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("-Xmx%dm\n" % value)
    except OSError:
        return []            # no heap set rather than a mount of nothing
    return ["-v", "%s:%s:ro" % (path, ZAP_JVM_PROPS)]


def knob(ctx: RunContext, tool: str, key: str) -> str:
    """A stage's budget as an argv string: the profile's value for this
    service, target and tool, or the built-in. A fixture that is not a
    RunContext carries no profile and gets the built-in."""
    builtin = PROFILE_KEYS[key].builtin
    prof = getattr(ctx, "profile", None)
    if prof is None or builtin is None:
        return str(builtin)
    return str(prof.setting(getattr(ctx, "service", ""), ctx.target, tool, key,
                            builtin).value)


def container_name(stage: str, ctx: RunContext) -> str:
    """The name every container Squawk starts runs under, so stopping Squawk
    can stop it by name. Killing the `docker run` client after its grace
    period does not stop the container — it detaches it — and a ZAP scan that
    was "stopped" that way kept attacking the target. Measured, not assumed:
    the client died, `docker ps` still listed the container."""
    run_id = os.path.basename(str(getattr(ctx, "run_dir", "") or "").rstrip("/")) or "run"
    safe = "".join(c if c.isalnum() or c in "_.-" else "-" for c in run_id)
    return "squawk-%s-%s" % (stage, safe)


#: FastAPI, and most OpenAPI frameworks, serve the schema at this path. A
#: target that already names a schema file is used as given.
_SCHEMA_SUFFIXES = (".json", ".yaml", ".yml")


def schema_url(target: str) -> str:
    """The OpenAPI schema URL for a target: the target itself when it already
    names a schema document, else its `/openapi.json`."""
    t = (target or "").rstrip("/")
    low = t.lower().split("?")[0]
    return t if low.endswith(_SCHEMA_SUFFIXES) else t + "/openapi.json"


def stage_schemathesis(ctx: RunContext) -> Tuple[List[str], int]:
    # Property-based testing of a RUNNING API from its OpenAPI schema. It
    # generates requests for every operation and checks the responses:
    # conformance to the schema, unhandled 5xx errors, and the documented status
    # codes. It sends writes (POST/PUT/DELETE are operations like any other),
    # so it runs only under the url scope behind dast_target_ok, against a
    # throwaway target you own.
    #
    # It writes a JSON run report (--report json) to the raw file, which the
    # normalizer reads; --output-sanitize keeps generated secrets out of it.
    # cwd is the raw dir so the report path in the report's own `command`
    # field is a bare name, not an absolute path. A non-zero exit means
    # failures were found, which the runner treats as findings, not an error.
    n = knob(ctx, "schemathesis", "schemathesis_examples")
    report = os.path.basename(ctx.raw_path)
    return (["schemathesis", "run", schema_url(complete_url(ctx.target)[0]),
             "--checks", "all", "-n", n,
             "--report", "json", "--report-json-path", report,
             "--output-sanitize", "true", "--no-color"], 2400)


def stage_zap_baseline(ctx: RunContext) -> Tuple[List[str], int]:
    # The ZAP baseline scan against a RUNNING app: it spiders, then runs the
    # PASSIVE scan rules on what it saw. zap-baseline.py does not run the active
    # scanner, so injectable flaws (SQLi, XSS) are out of scope by design; active
    # testing is zap-full-scan.py, a separate and heavier stage. It writes its
    # JSON report to a file (-J), so this stage is marked writes_report and the
    # runner reads that file.
    #
    # Distros (Kali included) ship ZAP without the zap-baseline.py wrapper, which
    # only comes with the ZAP Docker image / full release. So prefer the native
    # script if it happens to be on PATH, and otherwise run the official image
    # over host networking (so the container's 127.0.0.1 is the host's target)
    # with the run's raw dir mounted as ZAP's working dir for the report.
    args = ["-m", knob(ctx, "zap", "zap_spider_minutes"), "-j", "-I"]
    if tool_path("zap-baseline.py"):
        return (["zap-baseline.py", "-t", complete_url(ctx.target)[0], "-J", ctx.raw_path,
                 *args], 2400)
    raw_dir = os.path.dirname(ctx.raw_path) or "."
    report = os.path.basename(ctx.raw_path)
    return (["docker", "run", "--rm", "--network", "host",
             "--name", container_name("zap-baseline", ctx),
             *memory_args(ctx, "zap"),
             "-v", "%s:/zap/wrk:rw" % raw_dir, ZAP_IMAGE,
             "zap-baseline.py", "-t", complete_url(ctx.target)[0], "-J", report,
             *args], 2400)


def stage_zap_active(ctx: RunContext) -> Tuple[List[str], int]:
    # The ZAP full scan: spider, then the ACTIVE scanner, which sends real
    # attack traffic (injection, traversal, command-execution probes) at a
    # RUNNING app. This is the stage that can find what a passive baseline
    # cannot: SQLi, XSS and their kin. It runs only under the url scope behind
    # dast_target_ok, so it never aims at an address you do not own. Same
    # native-or-image choice as the baseline stage.
    args = ["-m", knob(ctx, "zap", "zap_active_spider_minutes"), "-j",
            "-T", knob(ctx, "zap", "zap_startup_wait"), "-I"]
    if tool_path("zap-full-scan.py"):
        return (["zap-full-scan.py", "-t", complete_url(ctx.target)[0], "-J", ctx.raw_path,
                 *args], 5400)
    raw_dir = os.path.dirname(ctx.raw_path) or "."
    report = os.path.basename(ctx.raw_path)
    return (["docker", "run", "--rm", "--network", "host",
             "--name", container_name("zap-active", ctx),
             *memory_args(ctx, "zap"),
             "-v", "%s:/zap/wrk:rw" % raw_dir, ZAP_IMAGE,
             "zap-full-scan.py", "-t", complete_url(ctx.target)[0], "-J", report,
             *args], 5400)


# What nuclei may run, fixed here and nowhere else. Tags that prove a known
# CVE, a misconfiguration or an exposure; never the tags that fuzz, flood or
# change state; medium and above, because info and low are inventory, not
# findings. Measured on a synthetic target in 2026-10: these loaded 4,735
# templates and left its data unchanged.
NUCLEI_TAGS = "cve,misconfig,exposure"
NUCLEI_EXCLUDED_TAGS = "dos,fuzz,intrusive"
NUCLEI_SEVERITY = "medium,high,critical"
NUCLEI_RATE = "50"


def _nuclei_command(ctx: RunContext, which: List[str]) -> Tuple[List[str], int]:
    # nuclei sends crafted requests, so it is a url service behind
    # dast_target_ok, never part of the passive liveprobe. What is NOT passed
    # matters as much as what is: no `-code` (templates that run code on this
    # machine are refused without it), no `-headless`, no `-dast` (its fuzzing
    # mode); `-ni` so no template calls out to an interaction server; `-duc` so
    # it does not reach for updates mid-run. `-or` keeps request and response
    # bodies out of the report. `-stats -sj` print a JSON stats line on stderr
    # every few seconds; the last one is the denominator (templates, requests,
    # errors). Cloud upload is set aside through SCANNER_ENV_IGNORED.
    # The widening options are also switched off explicitly, so a config file
    # that turned one on is overridden on the command line as well as refused
    # before the stage starts (TOOL_PREFLIGHT).
    return (["nuclei", "-u", complete_url(ctx.target)[0], *which, "-tags", NUCLEI_TAGS,
             "-etags", NUCLEI_EXCLUDED_TAGS, "-severity", NUCLEI_SEVERITY,
             "-code=false", "-esc=false", "-headless=false", "-dast=false",
             "-dashboard=false",
             "-ni", "-duc", "-or", "-nc", "-rl", NUCLEI_RATE,
             "-stats", "-sj", "-jsonl", "-o", ctx.raw_path], 2400)


def stage_nuclei(ctx: RunContext) -> Tuple[List[str], int]:
    """The templates that make a web request. They run inside the gate."""
    return _nuclei_command(ctx, ["-pt", "http"])


def stage_nuclei_network(ctx: RunContext) -> Tuple[List[str], int]:
    """The rest: templates that speak another protocol to the target's host.

    They cannot go through the gate. It is a SOCKS proxy and nuclei sends no
    UDP through one. Four of the 5,279 templates loaded need UDP; three of them
    then stopped without an error (3.11.1, 2026-12-24). `-pt http` and
    `-ept http` split the set with nothing lost or run twice. A template with
    any web request in it was on the other side, and `-dr` holds one that a
    later nuclei puts here."""
    return _nuclei_command(ctx, ["-ept", "http", "-dr"])


def _takes_away_the_gate(cmd: List[str], options: Tuple[str, ...]) -> None:
    """Raise when the command already sets one of `options`, which would send
    the scan round the gate. A profile's `extra_args` can."""
    for arg in cmd:
        if arg.partition("=")[0] in options:
            raise ValueError("%s is set for it, and Squawk sets that itself to hold "
                             "the scan to its target; remove it from extra_args"
                             % arg.partition("=")[0])


def gate_nuclei(cmd: List[str], port: int, _raw_path: str) -> List[str]:
    # A template with `redirects: true` follows a redirect to any host: 77 of
    # 159 requests went to a second one, POST bodies too (3.11.1, 2026-12-23).
    # Its own `-fhr` stops that and costs findings: it makes every template
    # follow on the same host, and a secret in the body of a redirect was then
    # missed by two templates of three.
    _takes_away_the_gate(cmd, ("-p", "--p", "-proxy", "--proxy"))
    return [*cmd, "-proxy", "socks5://127.0.0.1:%d" % port]


# Run inside ZAP's scan script. All its traffic goes through the gate from the
# start. The crawl is not held: a page that loads its scripts from a CDN has to
# load them to be crawled. The attack is, and it does not start unless the gate
# answers that it has been carrying the crawl.
ZAP_GATE_HOOK = """\
import socket

GATE = ("127.0.0.1", %d)


def zap_started(zap, target):
    zap.network.set_socks_proxy(GATE[0], str(GATE[1]), "5", "true")
    zap.network.set_socks_proxy_enabled("true")


def zap_active_scan(zap, target, policy):
    with socket.create_connection(GATE, timeout=10) as gate:
        gate.sendall(bytes(1))
        carried = gate.recv(32).strip()
    if not carried.isdigit() or int(carried) == 0:
        raise RuntimeError("ZAP is not using Squawk's proxy; no attack was sent")
    print("Squawk holds the active scan to its target")
"""


def gate_zap(cmd: List[str], port: int, raw_path: str) -> List[str]:
    # The active scanner attacks what a redirect points at, on any host: path
    # traversal and script payloads reached a second one (2.17.1, 2026-12-23).
    # The hook is written beside the report, in the
    # directory mounted as ZAP's own, and sealed with the run.
    _takes_away_the_gate(cmd, ("--hook",))
    path = os.path.splitext(raw_path)[0] + ".hook.py"
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(ZAP_GATE_HOOK % port)
    # Java leaves loopback addresses out of a SOCKS proxy unless told not to, so
    # an app that redirected to 127.0.0.1 had its attacks sent to this machine.
    java = "JAVA_TOOL_OPTIONS=-DsocksNonProxyHosts="
    # Python would leave a compiled copy of the hook among the run's evidence.
    plain = "PYTHONDONTWRITEBYTECODE=1"
    if os.path.basename(cmd[0]) == "docker":
        at = cmd.index("run") + 1
        return [*cmd[:at], "-e", java, "-e", plain, *cmd[at:],
                "--hook", "/zap/wrk/" + os.path.basename(path)]
    return ["env", java, plain, *cmd, "--hook", path]


#: Seconds `apiprobe` waits for the schema before it decides not to start.
SCHEMA_WAIT = 30


def schema_off_target(ctx: RunContext) -> str:
    """Why schemathesis must not run: its schema is served by another host.

    It follows no redirect while it tests (4.36.3, 2026-12-23), but it does to
    fetch the schema, and what it then sends the target is written there."""
    url = schema_url(complete_url(ctx.target)[0])
    got = _http_probe(url, SCHEMA_WAIT)
    if got is None:
        return ("%s did not answer within %d seconds, so whether it redirects outside "
                "the target could not be checked. No test was sent" % (url, SCHEMA_WAIT))
    where = got.get("location") or ""
    host = urlparse(where).hostname or ""
    if len(where) >= LOCATION_LIMIT and not urlparse(where).path:
        host = "an address too long to read"        # cut inside the host part
    elif not host or Scope(ctx.target).holds(host):
        return ""
    return ("%s redirects to %s, outside the target, and the schema decides what "
            "is sent. No test was sent. To test that host, name it as the target"
            % (url, host))


def complete_url(target: str) -> Tuple[str, str]:
    """A url service's target as a URL, and why it changed ("" when it did not).
    Given a bare host (`10.0.0.5`, `10.0.0.5:8080`) the stages that need
    a URL failed after the run had started: ZAP refused it with "Target must
    start with 'http://' or 'https://'". http:// is assumed and said so; a
    host that only speaks https is named with https:// by the operator."""
    t = (target or "").strip()
    if not t or "://" in t:
        return t, ""
    return "http://" + t, "no scheme given; http:// assumed"


def stage_nmap(ctx: RunContext) -> Tuple[List[str], int]:
    # Recon's first stage: which TCP ports are open and what answers on each.
    # A connect scan (-sT) because it needs no root and completes the
    # handshake a service expects; -Pn because a lab or VPN target often drops
    # ping; -sV for the service and version; -n so no DNS lookup leaves the
    # machine; --reason so each state says why. No scripts (-sC), no OS
    # detection (root), no UDP. The top 1,000 ports by default; the profile's
    # nmap_top_ports at 65535 scans every port. The XML report is the raw
    # evidence and the hand-off to recon's web probe (produces="ports").
    parsed = urlparse(ctx.target if "://" in ctx.target else "http://" + ctx.target)
    host = parsed.hostname or ctx.target
    raw_top = str(knob(ctx, "nmap", "nmap_top_ports") or "").strip()
    # A profile value nmap would reject, clamped to what it can mean: below 1
    # is 1, 65535 or more is every port, anything not a number is the default.
    top = max(1, int(raw_top)) if raw_top.lstrip("-").isdigit() else 1000
    ports = ["-p-"] if top >= 65535 else ["--top-ports", str(top)]
    import ipaddress
    try:
        six = ["-6"] if ipaddress.ip_address(host).version == 6 else []
    except ValueError:
        six = []                    # a hostname; -n means it is not looked up here
    return (["nmap", "-sT", "-Pn", "-sV", "-n", "--reason", "-T4", *six, *ports,
             "-oX", ctx.raw_path, host], 7200 if top >= 65535 else 1800)


def stage_securityhub(ctx: RunContext) -> Tuple[List[str], int]:
    # Read the findings the account already holds, as the identity in the AWS
    # credential chain. No credential touches argv (credential rule 1): the
    # CLI reads AWS_PROFILE / ~/.aws itself, and the region comes from the
    # profile. Active findings still open.
    #
    # BOUNDED, and that is the whole point. Unbounded, the CLI paginates a
    # hundred findings at a time until it has every one the account holds,
    # which on a large account runs past its budget and would
    # have produced nothing, because a stage killed at its budget throws its
    # output away. `--max-items` stops it, and the CLI's own documentation is
    # explicit that when there is more it returns a NextToken — so the answer
    # comes back in seconds carrying the proof that it is a floor.
    filters = json.dumps({
        "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
        "WorkflowStatus": [{"Value": "NEW", "Comparison": "EQUALS"},
                           {"Value": "NOTIFIED", "Comparison": "EQUALS"}]})
    return (["aws", "securityhub", "get-findings", "--output", "json",
             "--filters", filters,
             "--max-items", knob(ctx, "awscli", "cloud_max_findings")], 600)


# A stage spec binds a tool, a display mode, its command builder, and any
# artifact it produces for a downstream stage.
class Gated(NamedTuple):
    # The command as the gate needs it, given the gate's port and the raw
    # report's path. Raises ValueError with the reason when it cannot be.
    command: Callable[[List[str], int, str], List[str]]
    # The scanner crawls first, unheld, and tells the gate when it attacks.
    crawl_first: bool = False


class StageSpec(NamedTuple):
    tool: str
    mode: str
    build: Callable[[RunContext], Tuple[List[str], int]]
    produces: Optional[str] = None      # artifact key, e.g. "sbom"
    requires: Optional[str] = None      # artifact key it needs upstream
    writes_report: bool = False         # stage writes its report to ctx.raw_path
    # An internal stage returns the raw JSON, or (json, status, detail) to
    # declare its own outcome — "I could not look" instead of an empty result.
    internal: Optional[Callable[["RunContext"], "Union[str, Tuple[str, str, str]]"]] = None
    # A configuration the scanner is pinned to, written by the runner at
    # `config_path(raw)` just before the scan and sealed with the run. The
    # builder only names the path: `config show` calls builders to print what
    # would run, and a builder that wrote files would write them there too.
    config: str = ""
    config_suffix: str = ".config.yaml"
    # Run from the run's own raw directory rather than wherever Squawk was
    # started, for a scanner that reads a file from its working directory.
    cwd_raw: bool = False
    # Files the runner copies into the raw directory before the scan, as
    # (source, path under raw/), each recorded with its sha256 and sealed
    # with the run: the rules a finding came from are evidence too.
    bundle: Optional[Callable[["RunContext"], List[Tuple[str, str]]]] = None
    # For a scanner that would follow a redirect off the target: how it is sent
    # through a `relay.ScopeGate`.
    gated: Optional["Gated"] = None
    # A last look at the target before the scan: why it must not run, or "".
    check: Optional[Callable[["RunContext"], str]] = None
    # The second scan of a tree, without the target's own settings (`second_look`).
    second_look: bool = False


def config_path(raw_path: str, suffix: str = ".config.yaml") -> str:
    """Where a stage's pinned configuration goes: beside its raw report."""
    return os.path.splitext(raw_path)[0] + suffix


def stage_recon(_ctx: RunContext) -> Tuple[List[str], int]:
    return [], 0  # internal stage; the runner calls spec.internal instead


def stage_authz(_ctx: RunContext) -> Tuple[List[str], int]:
    return [], 0  # internal stage; the runner calls spec.internal instead


def stage_webauth(_ctx: RunContext) -> Tuple[List[str], int]:
    return [], 0  # internal stage; the runner calls spec.internal instead


STAGES: Dict[str, StageSpec] = {
    "nmap": StageSpec("nmap", "services", stage_nmap, writes_report=True, produces="ports"),
    "recon": StageSpec("recon", "discover", stage_recon, internal=recon_probe),
    "authz": StageSpec("authz", "bola", stage_authz, internal=authz_probe),
    "webauth": StageSpec("webauth", "authdast", stage_webauth, internal=webauth_probe),
    "ai-garak": StageSpec("garak", "redteam", stage_recon,
                           internal=ai_garak_probe),
    "ai-cases": StageSpec("promptfoo", "cases", stage_recon, internal=ai_cases_probe),
    "skillaudit": StageSpec("skillaudit", "AST10", stage_recon, internal=skill_audit),
    "selfaudit": StageSpec("selfaudit", "host", stage_recon, internal=self_audit),
    "gitleaks": StageSpec("gitleaks", "detect", stage_gitleaks),
    "trufflehog": StageSpec("trufflehog", "filesystem", stage_trufflehog,
                            config=TRUFFLEHOG_EXCLUDE,
                            config_suffix=TRUFFLEHOG_EXCLUDE_SUFFIX),
    # From the raw directory, so the profile's rules copied there are
    # named `own-rules.<id>` wherever Squawk runs. The registry's rules and
    # the files scanned were measured the same from either directory.
    "semgrep": StageSpec("semgrep", "default", stage_semgrep, cwd_raw=True,
                         bundle=semgrep_bundle),
    "bandit": StageSpec("bandit", "recursive", stage_bandit),
    # checkov and trivy obey a `.checkov.yaml`, `trivy.yaml` or `.trivyignore` in
    # their working directory: started beside one, trivy went from 17 findings
    # to 0. The run's raw directory holds none.
    "checkov": StageSpec("checkov", "directory", stage_checkov, cwd_raw=True),
    "hadolint": StageSpec("hadolint", "dockerfile", stage_hadolint,
                          config=HADOLINT_CONFIG),
    "zizmor": StageSpec("zizmor", "workflows", stage_zizmor),
    "trivy-config": StageSpec("trivy", "config", stage_trivy_config, cwd_raw=True),
    "trivy-fs": StageSpec("trivy", "fs", stage_trivy_fs, cwd_raw=True),
    "trivy-image": StageSpec("trivy", "image", stage_trivy_image, cwd_raw=True),
    # dockle reads `.dockleignore` from its working directory: one there
    # holding CIS-DI-0001 removed the root-user warning from the run and
    # counted it as passed (0.4.15). The run's raw directory holds none.
    "dockle": StageSpec("dockle", "image", stage_dockle, cwd_raw=True),
    "osv-scanner": StageSpec("osv-scanner", "source", stage_osv_scanner),
    "syft": StageSpec("syft", "sbom", stage_syft, produces="sbom",
                      config=ANCHORE_CONFIG),
    "grype": StageSpec("grype", "cve", stage_grype, requires="sbom",
                       config=ANCHORE_CONFIG),
    "schemathesis": StageSpec("schemathesis", "apifuzz", stage_schemathesis,
                              writes_report=True, cwd_raw=True,
                              check=schema_off_target),
    "nuclei": StageSpec("nuclei", "templates", stage_nuclei, writes_report=True,
                        gated=Gated(gate_nuclei)),
    "nuclei-network": StageSpec("nuclei", "network", stage_nuclei_network,
                                writes_report=True),
    "zap-baseline": StageSpec("zap", "baseline", stage_zap_baseline,
                              writes_report=True),
    "zap-active": StageSpec("zap", "active", stage_zap_active,
                            writes_report=True, gated=Gated(gate_zap, crawl_first=True)),
    "securityhub-findings": StageSpec("awscli", "securityhub", stage_securityhub),
    "cloud-inventory": StageSpec("cloudinv", "inventory", stage_recon,
                                 internal=aws_inventory),
    "cloud-enablement": StageSpec("cloudenable", "watching", stage_recon,
                                  internal=aws_enablement),
    "cloud-iam": StageSpec("cloudiam", "identity", stage_recon,
                           internal=aws_iam_graph),
    "cloud-edge": StageSpec("cloudedge", "edge", stage_recon,
                            internal=aws_edge),
    "cloud-storage": StageSpec("cloudstore", "storage", stage_recon,
                               internal=aws_storage),
    "cloud-containers": StageSpec("cloudcontain", "containers", stage_recon,
                                  internal=aws_containers),
    "cloud-dataservices": StageSpec("clouddata", "data services", stage_recon,
                                    internal=aws_dataservices),
    "cloud-org": StageSpec("cloudorg", "estate", stage_recon,
                           internal=aws_organization),
    "cloud-frontdoor": StageSpec("cloudfront", "frontdoor", stage_recon,
                                 internal=aws_frontdoor),
    "cloud-analyzer": StageSpec("cloudanalyzer", "external access", stage_recon,
                                internal=aws_analyzer),
}


# --------------------------------------------------------------------------- #
# Services — the kiosk. A service is an ordered list of stages plus the scope
# it runs against and an explicit statement of what it does NOT cover.
# --------------------------------------------------------------------------- #


#: The target domains a service belongs to. Every service is grouped under one,
#: so the listing and the report read by domain. `host` is squawk auditing the
#: machine it runs on; the rest are target types.
DOMAINS: Tuple[str, ...] = ("web", "code", "cloud", "ai", "host")


class Service(NamedTuple):
    key: str
    label: str
    domain: str                     # one of DOMAINS
    scope: str                      # repo | dir | image | url | host | aws | note
    stages: Tuple[str, ...]
    rough_time: str
    not_covered: str


#: A note is not a scan, so it is deliberately NOT in SERVICES: it takes no
#: scanner, has no stages, and `squawk run note` would be a category error.
#: It is a Service only so one finding recorded by hand goes through exactly
#: the same evidence path as a scan -- the digest chain, the sealing, the
#: identity model, the triage ledger, the history. A second store for hand-made
#: findings would be a second thing to trust.
#:
#: The `not_covered` sentence is the whole discipline applied to this: a note
#: enumerates nothing, so it has no denominator, and the absence of other
#: findings beside it means nothing at all.
NOTE_SERVICE = Service(
    "note", "Operator note", "host", "note", (),
    "instant",
    "One finding recorded by hand. This is not a scan: nothing was enumerated, "
    "so there is no denominator and no coverage claim. Other findings being "
    "absent here means only that nobody wrote them down.")


#: A decision about findings already recorded (core.py, remediation): sealed
#: the same way, so a risk acceptance has the same standing as the finding.
DISPOSITION_SERVICE = Service(
    "disposition", "Decision on findings", "host", "note", (),
    "instant",
    "Decisions about findings already recorded: in progress, fixed, risk "
    "accepted or false positive. This is not a scan: nothing was examined, "
    "and a decision is only as good as the evidence it names.")


SERVICES: Dict[str, Service] = {
    "preflight": Service(
        "preflight", "Pre-flight check", "code", "repo",
        ("gitleaks", "trufflehog", "semgrep", "bandit", "checkov", "trivy-config",
         "hadolint", "zizmor"),
        "~60s", "No SBOM/CVE scan, no DAST, no cloud config."),
    "contraband": Service(
        "contraband", "Contraband sweep", "code", "repo", ("gitleaks", "trufflehog"),
        "~15s", "Secrets only. No code, dependency, or IaC analysis. Whether a "
        "secret still works is not tested: nothing found is sent to its "
        "provider."),
    "customs": Service(
        "customs", "Customs manifest", "code", "repo", ("syft", "grype", "osv-scanner"),
        "~70s", "Dependencies only. No source, secret, or IaC analysis. The "
        "packages a manifest pulls in are osv-scanner's prediction of what an "
        "install would get, not what is installed."),
    "compliance": Service(
        "compliance", "Compliance audit", "code", "repo",
        ("checkov", "trivy-config", "hadolint", "zizmor"),
        "~50s", "IaC/config only. No source, secret, or dependency analysis."),
    "baggage": Service(
        "baggage", "Baggage check", "code", "dir",
        ("gitleaks", "trufflehog", "semgrep", "bandit", "trivy-fs", "syft", "grype",
         "osv-scanner"),
        "~90s", "No git history (dir scope). No IaC policy, no DAST."),
    "cargo": Service(
        "cargo", "Cargo scan", "code", "image",
        ("trivy-image", "syft", "grype", "dockle"),
        "~90s", "Image only. No source, secret, or IaC analysis of the build."),
    "skillaudit": Service(
        "skillaudit", "Skill audit", "ai", "dir", ("skillaudit",),
        "~15s", "Static AST10 checks on agent skills (SKILL.md) and MCP configs "
        "only. Cannot see runtime behaviour — AST01 malicious execution, AST06 "
        "isolation, and AST08/10 are partial. Maps to the OWASP Agentic Skills "
        "Top 10 (v1.0 2026)."),
    "selfaudit": Service(
        "selfaudit", "Instrument check", "host", "host", ("selfaudit",),
        "~5s", "Audits the machine running the scans, not any target: logging, "
        "evidence permissions and free space, clock synchronisation, host audit "
        "trail, privilege, PATH and code integrity, database freshness. It "
        "cannot tell you the host is uncompromised. It checks the conditions "
        "that make a finding trustworthy, not the absence of an intruder."),
    "recon": Service(
        "recon", "Target recon", "web", "url", ("nmap", "recon"),
        "~1min", "Discovery only. nmap finds the open TCP ports among the 1,000 "
        "most common (every port with nmap_top_ports = 65535) and the service "
        "and version on each; then the web ports it found are probed for apps "
        "to offer as DAST targets. UDP, ports outside the scanned set, nmap's "
        "scripts and OS detection are not run, so a service on an uncommon "
        "port is missed at the default. Sends no attacks; a private target you "
        "own is still required."),
    "liveprobe": Service(
        "liveprobe", "Live app probe", "web", "url", ("zap-baseline",),
        "~5-10min", "Passive DAST baseline of a RUNNING app: it crawls, with "
        "the AJAX spider so a single-page app is more than its static shell, "
        "and reads the responses for misconfiguration and information "
        "disclosure. It does not attack, so injectable flaws (SQLi, XSS) and "
        "business logic are not tested — their absence here is a coverage "
        "limit, not a clean result. The URL count on the run says how much of "
        "the app it reached. Its crawl drives a browser, which loads what each "
        "page loads (a CDN's script, say), so traffic can reach hosts outside "
        "the target; the run names each one ZAP has traffic for. ZAP's passive "
        "results vary between runs on an "
        "unchanged target: an instance seen in one run may be absent in the "
        "next, so compare two runs with that in mind. Point it at a target "
        "you own on a private network."),
    "cveprobe": Service(
        "cveprobe", "Known-vulnerability probe", "web", "url",
        ("nuclei", "nuclei-network"),
        "~5-10min", "Sends nuclei's public templates for known CVEs, "
        "misconfigurations and exposures at a RUNNING app and reports the ones "
        "it can prove, medium severity and up. It is not a fuzzer: templates "
        "tagged fuzz, dos or intrusive are excluded, as are headless, code and "
        "out-of-band (interaction-server) templates, so blind and second-order "
        "flaws, business logic and anything no template describes are not "
        "tested, and info or low results are not reported. The template and "
        "request counts on the run say how much was sent. nuclei's own "
        "~/.config/nuclei/config.yaml can narrow what loads; the run records it "
        "when it does. Its web templates reach the target through a gate that "
        "connects to no other host, because some follow a redirect anywhere; "
        "the run names each host it was refused. The templates for other "
        "protocols run as a second stage, straight to the target, with "
        "redirects off. Point it at a private target you own."),
    "apiprobe": Service(
        "apiprobe", "API probe", "web", "url", ("schemathesis",),
        "~2-15min", "Property-based testing of a RUNNING API from its OpenAPI "
        "schema (Schemathesis): it generates requests for every operation and "
        "checks conformance, unhandled 5xx errors and schema validity. It sends "
        "writes, so point it at a throwaway target you own; it does not send "
        "attack payloads (that is activeprobe). It cannot test authorization "
        "or business logic, and an operation missing from the schema is not "
        "tested — the operation count says how much was covered. It sends again "
        "the saved request of each finding from before that it did not hit, "
        "and only a request that passes closes one. It does not "
        "run when the schema redirects to another host, because the schema "
        "decides what is sent."),
    "authprobe": Service(
        "authprobe", "Object authorization probe", "web", "url", ("authz",),
        "~10s", "Tests object-level authorization on a RUNNING API (BOLA, OWASP "
        "API1): it reads the OpenAPI schema, seeds one canary object per "
        "request identity, and checks whether one identity can read "
        "another's object by its ID or see it in a listing. It sends writes "
        "to seed and then deletes those the API can delete and counts the "
        "rest, so point it at a throwaway target you own. The two "
        "identities come from SQUAWK_AUTHZ_A and SQUAWK_AUTHZ_B (header "
        "specs), never argv. It does not test function-level authorization "
        "(BFLA), field-level exposure, or an API with no "
        "create-and-read-by-id pair."),
    "authdast": Service(
        "authdast", "Authenticated app probe", "web", "url", ("webauth",),
        "~10s", "Authenticated DAST of a RUNNING web app: it logs in with "
        "credentials from the environment (SQUAWK_WEBAUTH_A=user:pass, never "
        "argv) and runs the authenticated checks against the session it gets — "
        "session cookie flags (HttpOnly / Secure / SameSite), username "
        "enumeration at the login, a protected path that answers the same with "
        "no session as with one, a protected path reachable by spoofing a "
        "client header (X-Forwarded-For and kin), and a session cookie signed "
        "with a weak or known key (Flask/itsdangerous, forgeable). The login "
        "path defaults to /login; set SQUAWK_WEBAUTH_PATH, _METHOD and _FIELDS "
        "to match the app, _EXTRA for hidden form fields (an OAuth client_id, a "
        "CSRF token), _SECRETS / _SECRET_FILE for candidate signing keys, and "
        "SQUAWK_WEBAUTH_PATHS for the protected paths to check. It sends login "
        "traffic to a running app, so it runs only against a private address, "
        "or a public one you acknowledged with SQUAWK_DAST_ACK. It tests only "
        "the checks in its registry, not the whole authenticated surface, and "
        "it cannot tell whether you own the target; nothing can."),
    "activeprobe": Service(
        "activeprobe", "Active app probe", "web", "url", ("zap-active",),
        "~20-60min", "Active DAST of a RUNNING app: ZAP's active scanner sends "
        "real attack traffic (injection, traversal, command-execution probes) "
        "to find what a passive baseline cannot — SQLi, XSS and their kin. "
        "Unauthenticated, no business logic, and no authenticated area, so "
        "anything behind a login is untested. It is only as good as its crawl: "
        "check the URL count on the run, because an injectable parameter the "
        "crawl never reached cannot be attacked, and finding none of them is "
        "then a coverage limit rather than a clean result. Its crawl drives a "
        "browser, which loads what each page loads (a CDN's script, say), so "
        "traffic can reach hosts outside the target; the run names each one "
        "ZAP has traffic for. The attack that follows cannot: it goes through a "
        "gate that connects to the target only, and the run counts what the "
        "gate refused, ZAP's own browser calling home included. It attacks, so it "
        "runs only against a private address, or a public one you have "
        "acknowledged with SQUAWK_DAST_ACK. It cannot tell whether you own "
        "the target; nothing can. That part is on you."),
    "ai-probe": Service(
        "ai-probe", "AI app probe", "ai", "url", ("ai-garak",), "~15-40min",
        "Red-teams a RUNNING LLM app by orchestrating garak (NVIDIA's LLM "
        "vulnerability scanner); squawk never imports it. It runs garak's "
        "promptinject, latentinjection, dan and sysprompt_extraction probe "
        "families and reports each probe's attack-success rate. Only those "
        "four families run, so a weakness outside them is untested, not absent; "
        "it tests DIRECT injection (the probe is the request), not indirect "
        "(planted in the app's own data), and it is only as good as garak's "
        "probes. It sends real attack traffic, so it runs behind the same DAST "
        "rail as the ZAP probes -- a private target, or a public one "
        "acknowledged with SQUAWK_DAST_ACK. garak talks to the target through a "
        "relay in squawk, because it follows a redirect to any host; an app "
        "that redirects is a gap. garak reads REST_API_KEY for the endpoint's "
        "key."),
    "ai-cases": Service(
        "ai-cases", "AI app test cases", "ai", "url", ("ai-cases",), "~1-10min",
        "Sends a list of attack cases to a RUNNING AI app and says which held, "
        "which failed and which were not tested. SQUAWK_AI_CASES names your own "
        "list, in promptfoo's tests format; with none set, five general cases "
        "run. promptfoo grades each answer on this machine with text checks "
        "only, so no model judges anything, and a check that would run code or "
        "ask a hosted model is refused. A case the app answered with an error, "
        "or did not answer, is a gap. Each case is one message sent once: a "
        "model can answer differently the next time, a conversation of several "
        "turns is not tested, and neither is a tool the app calls. It "
        "sends attack text, so it runs behind the same DAST rail as the ZAP "
        "probes -- a private target, or a public one acknowledged with "
        "SQUAWK_DAST_ACK. Squawk reads REST_API_KEY for the endpoint's key and "
        "does not give it to promptfoo."),
    "cloudinventory": Service(
        "cloudinventory", "Cloud inventory (AWS)", "cloud", "aws",
        ("cloud-org", "cloud-inventory", "cloud-enablement",
         "cloud-iam", "cloud-edge", "cloud-frontdoor", "cloud-storage",
         "cloud-containers", "cloud-dataservices", "cloud-analyzer"),
        "~14-45 min",
        # What a scan says it does not cover is the sentence a reader trusts
        # to decide what a quiet answer means, so it is part of the product.
        # It has drifted twice. The first repair (2026-09-09) wrote this
        # comment and did not change the sentence below it, which went on
        # naming ECS, EKS, SNS/SQS and Secrets Manager as unread through two
        # releases that read all four.
        # It is now held by TestCoverageProseMatchesWhatIsRead, which reads
        # the services the probes actually call and fails any sentence here
        # that denies reading one of them. Add a probe, and this text has to
        # keep up or the suite goes red.
        "One account \u2014 whichever the credential chain resolves to \u2014 in "
        "every enabled region the budget reaches. DynamoDB, EFS and Redshift "
        "are not read, so a data store of one of those kinds would not appear. "
        "Which services are watching is read per region; whether they are "
        "configured well is not. The IAM graph is read as written: no request "
        "is simulated, so a permissions boundary or an SCP could stop a path "
        "named here. Object contents, message bodies and secret values are "
        "never read \u2014 only the settings that decide who could read them. "
        "Where the account runs an AWS Access Analyzer, its findings are read "
        "and shown beside the policy readers here; where it runs none, those "
        "readers are the only answer and say so."),
    "cloudaws": Service(
        "cloudaws", "AWS Security Hub", "cloud", "aws", ("securityhub-findings",),
        "~1-3min", "Reads the findings the account already holds in Security Hub, "
        "as the read-only identity in your AWS credential chain. Squawk never "
        "stores a credential and never passes one on the command line. It does "
        "not scan resources itself: if Security Hub is off in the profile's "
        "region, the run reads as a gap, not clean. Requires SQUAWK_CLOUD_ACK=1, "
        "because it queries a live estate."),
}


#: A plain one-line subtitle shown under each service's themed name on the scan
#: page, so a reader (and an operator on a box) can tell what a tile does at a
#: glance without opening its coverage note. Every SERVICES key has one; the
#: charter test (test_charter.py) fails if one is missing or blank.
SUBTITLES: Dict[str, str] = {
    "preflight": "Full source sweep: secrets, SAST, deps, IaC",
    "contraband": "Secret scan of a git repo",
    "customs": "Dependency and SBOM vulnerabilities",
    "compliance": "IaC and config policy checks",
    "baggage": "Full sweep of a plain directory",
    "cargo": "Container image vulnerabilities",
    "skillaudit": "Agent skills and MCP configs (static)",
    "selfaudit": "Health of the machine running Squawk",
    "recon": "Find open ports and services (nmap)",
    "liveprobe": "Passive DAST baseline (ZAP)",
    "cveprobe": "Known-CVE templates (nuclei)",
    "apiprobe": "Property-based API testing (Schemathesis)",
    "authprobe": "Object-level authorization, BOLA (built-in)",
    "authdast": "Authenticated DAST, logs in first (built-in)",
    "activeprobe": "Active attack scan (ZAP)",
    "ai-probe": "LLM prompt-injection red-team (garak)",
    "ai-cases": "Your attack cases for an AI app (promptfoo)",
    "cloudinventory": "Inventory one AWS account",
    "cloudaws": "Read AWS Security Hub findings",
}


#: The scan page groups tiles by what you point them at (their scope), so the
#: services for one kind of target sit together instead of interleaved. Order is
#: live-target first (the DAST workflow), then local, build, cloud. Each
#: entry: (heading, one-line hint, the scopes it holds).
SCAN_GROUPS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    ("A live target", "A URL or IP you own or are cleared to test — a staging "
     "app, a lab box. These send traffic to it.", ("url",)),
    ("This machine", "The host running Squawk, not any target.", ("host",)),
    ("Source code", "A git repo or a directory of code on disk.", ("repo", "dir")),
    ("A container image", "A built image in a registry.", ("image",)),
    ("Cloud (AWS)", "The AWS account your credential chain resolves to.", ("aws",)),
)


def classify_target(target: Optional[str]) -> str:
    """Which scan-group scope a typed target belongs to, for the scan page's
    target-first filter. Returns a scope that appears in SCAN_GROUPS ("url",
    "repo", or "aws") so the page can show only the matching group, or "" when
    the target is empty or its kind is ambiguous — the page then shows every
    group rather than risk hiding the right one.

    Host and image targets are not auto-detected: a bare "name:tag" is as much
    an "ip:port" as it is an image reference, so guessing would mislead. They
    are reached by clearing the filter. The rules, widest-apart first so each
    one is unambiguous:

        http:// or https://       -> url    (an explicit live target)
        a filesystem path (/ ~ .) -> repo   (source code: the repo+dir group)
        a 12-digit account id     -> aws
        a bare host or ip[:port]  -> url    (the DAST case this exists for)
        anything else             -> ""     (unknown; show every group)
    """
    t = (target or "").strip()
    if not t:
        return ""
    if t.lower().startswith(("http://", "https://")):
        return "url"
    if t.startswith(("/", "~", "./", "../")):
        return "repo"
    if len(t) == 12 and t.isdigit():
        return "aws"
    if any(c.isspace() for c in t):
        return ""
    host = t.split(":", 1)[0].split("/", 1)[0]
    try:
        ipaddress.ip_address(host)
        return "url"
    except ValueError:
        pass
    if host == "localhost" or ("." in host and not host.endswith(".")):
        return "url"
    return ""


def cloud_target_ok() -> Tuple[bool, str]:
    """Querying a live estate is a deliberate act: it needs SQUAWK_CLOUD_ACK=1,
    the same shape as the DAST private-target rail (credential rule 8)."""
    if env("CLOUD_ACK"):
        return True, "SQUAWK_CLOUD_ACK set"
    return False, ("set SQUAWK_CLOUD_ACK=1 to acknowledge that this reads a live AWS "
                   "account, as the identity in your credential chain")


def aws_identity(timeout: int = 20) -> Tuple[Optional[dict], str]:
    """Who the AWS credential chain resolves to, or why not. Squawk never
    holds the credential; it asks the CLI, which reads AWS_PROFILE / ~/.aws
    itself (credential rules 1 and 3)."""
    if not tool_path("aws"):
        return None, "aws CLI not installed"
    code, out, err = run_cmd(["aws", "sts", "get-caller-identity", "--output", "json"],
                             None, timeout)
    if code != 0:
        # Redacted before it is returned, for the same reason as `_aws_json`:
        # this string becomes a detail that is written into evidence, and an
        # STS error under SSO carries the operator's address.
        lines = (err or out or "sts get-caller-identity failed").strip().splitlines()
        text = lines[-1] if lines else "sts get-caller-identity failed"
        return None, redact_identifiers(text)[:200]
    data = _report(out, dict)
    if not data.get("Account"):
        return None, "no Account in the identity response"
    return ({"Account": str(data["Account"]), "Arn": str(data.get("Arn", "")),
             "UserId": str(data.get("UserId", ""))}, "")


# Managed policies that can write, and the permission-set names built from
# them. A role called AdministratorAccess-<account> or
# AWSReservedSSO_PowerUserAccess_<hash> is an SSO permission set wearing its
# policy's name.
WRITE_CAPABLE = ("AdministratorAccess", "PowerUserAccess")
READ_ONLY_POLICIES = ("SecurityAudit", "ViewOnlyAccess", "ReadOnlyAccess",
                      "AWSSecurityHubReadOnlyAccess")


def _role_or_user(arn: str) -> Tuple[str, str]:
    """("role", name) or ("user", name) from an ARN, or ("", "")."""
    tail = arn.rsplit(":", 1)[-1]
    if tail.startswith("assumed-role/"):
        return "role", tail.split("/")[1] if "/" in tail else ""
    if tail.startswith("role/"):
        return "role", tail.split("/", 1)[1]
    if tail.startswith("user/"):
        return "user", tail.rsplit("/", 1)[-1]
    return "", ""


def _attached_policies(kind: str, name: str, timeout: int) -> Optional[List[str]]:
    """Every policy on the identity — managed and inline — or None when it
    cannot look. Read-only calls, and a failure is "could not tell"."""
    if kind not in ("role", "user") or not name:
        return None
    got: List[str] = []
    for verb, key, field in (("list-attached-%s-policies" % kind, "AttachedPolicies",
                              "PolicyName"),
                             ("list-%s-policies" % kind, "PolicyNames", "")):
        code, out, _err = run_cmd(
            ["aws", "iam", verb, "--%s-name" % kind, name, "--output", "json"],
            None, timeout)
        if code != 0:
            return None
        data = _report(out, dict)
        rows = data.get(key) or []
        got.extend([str(r.get(field, "")) for r in rows] if field else
                   [str(r) for r in rows])
    return got


def aws_identity_readonly(arn: str, timeout: int = 20) -> Tuple[str, str]:
    """Can the identity Squawk is about to read as also write? Three states,
    never a boolean (PRODUCT credential rule 2).

    `ok` when every policy on it is one of the read-only managed ones and
    there are no inline policies. `gap` when something write-capable is
    attached, or — when the identity cannot list its own policies — when its
    own name is a write-capable permission set, which is what an SSO role
    called `AdministratorAccess-<account>` is. `unknown` when neither can be
    established, said as "could not tell" rather than guessed either way.

    The detail always names what the answer is based on, because a policy list
    and a role's name are not the same quality of evidence."""
    kind, name = _role_or_user(arn)
    if not kind:
        return "unknown", "the ARN is not a role or user, so its policies cannot be read"
    policies = _attached_policies(kind, name, timeout)
    if policies is not None:
        writeable = [p for p in policies
                     if any(w in p for w in WRITE_CAPABLE) or p.endswith("FullAccess")]
        if writeable:
            return "gap", ("%s %s carries %s — this identity can write; Squawk only "
                           "reads, but the credential rules ask for a read-only one"
                           % (kind, name, ", ".join(sorted(writeable))))
        unknown_named = [p for p in policies if p not in READ_ONLY_POLICIES]
        if unknown_named:
            return "unknown", ("%s %s carries %s, which is not one of the read-only "
                               "managed policies and was not read further"
                               % (kind, name, ", ".join(sorted(unknown_named))))
        if not policies:
            return "unknown", "%s %s has no attached or inline policy to judge" % (kind, name)
        return "ok", "%s %s carries only %s" % (kind, name, ", ".join(sorted(policies)))
    # Could not list them — fall back to the name, and say that is what it is.
    named = [w for w in WRITE_CAPABLE if w in name]
    if named:
        return "gap", ("%s %s could not list its own policies; its NAME says %s, "
                       "which writes. Squawk only reads, but the credential rules "
                       "ask for a read-only identity" % (kind, name, named[0]))
    return "unknown", ("%s %s could not list its own policies, so whether it can "
                       "write is not established" % (kind, name))


def image_target_problem(key: str, target: str) -> Optional[str]:
    """Why `target` cannot be the image a `key` run scans, or None.

    The target goes to trivy, syft and dockle as a positional argument, so a
    target that starts with `-` is read as one of their options: `--help`
    gave four reports of help text and a recorded run (found 2026-12-20),
    and an option that writes a file would write it. A path on this machine
    is refused too: `syft <path>` scans the file, and an operator who
    pointed this at Docker's own VM disk got an SBOM of a raw disk with CVEs
    read out of it, labelled a container scan (2026-09-15). There is no path
    this service can scan; `baggage` scans a directory."""
    if target.startswith("-"):
        return ("Service %r scans a container image, and %s starts with `-`, "
                "which the scanners would read as one of their own options.\n"
                "Pass a reference instead — `alpine:3.19`, "
                "`ghcr.io/owner/app:tag`." % (key, target))
    if os.path.exists(os.path.expanduser(target)):
        return ("Service %r scans a container image, and %s is a path on this "
                "machine.\n"
                "Pass a reference instead — `alpine:3.19`, "
                "`ghcr.io/owner/app:tag` — or use `--run baggage --target` to "
                "scan a directory." % (key, target))
    return None


def dast_target_ok(url: str) -> Tuple[bool, str]:
    """DAST sends real attack traffic, so this refuses a public address unless
    SQUAWK_DAST_ACK is set — the same 'small, local, deliberate' stance as the
    loopback bind guard. Aiming an active scan at something you do not own is
    the one-line mistake this rail exists to stop.

    What it checks is **every address the name resolves to**, not the name: one
    public address among them, IPv6 included, is refused, because a scanner may
    try that one first. A name that answers only with `127.0.0.1` is allowed.
    Decimal and hexadecimal spellings of an address normalise, a URL with a
    port is handled, and a name that does not resolve fails closed. The name
    could answer differently a moment later; the stages that run behind the
    gate (`relay.ScopeGate`) hold the address, the others look it up again.

    What it does **not** check is ownership, because nothing can. A private
    address is not an owned address: every RFC1918 host inside a corporate
    network passes this with no acknowledgement at all, and aiming
    `zap-full-scan` at one of those is the likelier real mistake. This rail
    narrows the blast radius; it does not confer permission. Said plainly
    because the docstring used to claim "a target you own", which is not
    something the code can know (review, 2026-09-18).

    `169.254.169.254` passes as link-local. That is the cloud metadata
    endpoint, and it is deliberate: the self-audit reads it, and a scan of a
    host inside a VPC may legitimately reach it.
    """
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = parsed.hostname
    if not host:
        return False, "no host in target URL"
    if host == "localhost":
        return True, "localhost"
    ips = resolved_addresses(host)
    if not ips:
        return False, "could not resolve %s" % host
    public = [ip for ip in ips if not is_private_address(ip)]
    if not public:
        return True, "%s is private" % ", ".join(ips)
    ip = public[0]
    if env("DAST_ACK"):
        return True, "%s is public — allowed by SQUAWK_DAST_ACK" % ip
    LOG.warning("REFUSED dast target: %s resolves to public %s", host, ip)
    return (False, "%s is a public address. DAST is refused unless you own it; "
            "set SQUAWK_DAST_ACK=1 to override." % ip)


def probes_a_named_port(service: "Service") -> bool:
    """Does this service point an outside scanner at one address?

    Recon must never be held to this: discovering what is listening is its
    whole job, and it reports an unreachable host itself — *no reachable port
    on X, nothing was scanned*. Its stage runs in-process and knows how to say
    that. An external scanner does not: pointed at a closed port it starts up,
    fails to connect, and leaves a run that reads as a scanner gone quiet."""
    return any(STAGES[key].internal is None and key not in DISCOVERY_STAGES
               for key in service.stages)


#: External stages whose job is to find out what is listening. nmap in recon
#: must not be held to the target's own port being open (found in review: a
#: host with nothing on :80 refused recon).
DISCOVERY_STAGES: Tuple[str, ...] = ("nmap",)


def dast_target_live(url: str, timeout: float = 4.0) -> Tuple[bool, str]:
    """Is anything listening at the target? A DAST probe against a closed port
    is thirty seconds of ZAP starting up, a spider that cannot connect, and a
    run that says a scanner went silent without saying why.

    That is what happens when the target is down: with Juice Shop stopped, three
    probes failed in under half a minute each, and the evidence that named the
    cause — `Job spider failed to access URL … Connection refused` — was one
    line at the bottom of a log nobody had reason to open. The run should
    refuse before it starts, the way it already refuses a directory target
    that is no longer on disk."""
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = parsed.hostname
    if not host:
        return False, "no host in target URL"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, "%s:%d is listening" % (host, port)
    except OSError as exc:
        LOG.warning("REFUSED dast target: nothing listening on %s:%d (%s)",
                    host, port, exc)
        return (False, "nothing is listening on %s:%d (%s). A probe against a "
                "closed port scans nothing and records a run that looks like a "
                "scanner going quiet — bring the target up and run it again."
                % (host, port, exc.strerror or exc.__class__.__name__))


__all__ = [
    'ANCHORE_CONFIG',
    'DISCOVERY_STAGES',
    'DISPOSITION_SERVICE',
    'DOMAINS',
    'GITLEAKS_LOG',
    'HADOLINT_CONFIG',
    'HANDED_LIMIT',
    'NOTE_SERVICE',
    'NUCLEI_EXCLUDED_TAGS',
    'NUCLEI_RATE',
    'NUCLEI_SEVERITY',
    'NUCLEI_TAGS',
    'READ_ONLY_POLICIES',
    'SCAN_GROUPS',
    'SCHEMA_WAIT',
    'SERVICES',
    'STAGES',
    'STAGE_KNOBS',
    'SUBTITLES',
    'TRUFFLEHOG_EXCLUDE',
    'TRUFFLEHOG_EXCLUDE_SUFFIX',
    'WORKFLOW_FILE_LIMIT',
    'WORKFLOW_READ_LIMIT',
    'WRITE_CAPABLE',
    'ZAP_ACTIVE_SPIDER_MINS',
    'ZAP_GATE_HOOK',
    'ZAP_IMAGE',
    'ZAP_JVM_PROPS',
    'ZAP_SPIDER_MINS',
    'ZAP_STARTUP_WAIT',
    'Gated',
    'Service',
    'StageSpec',
    'aws_identity',
    'aws_identity_readonly',
    'classify_target',
    'cloud_target_ok',
    'complete_url',
    'config_path',
    'container_name',
    'dast_target_live',
    'dast_target_ok',
    'dockerfiles_in',
    'gate_nuclei',
    'gate_zap',
    'image_target_problem',
    'is_dockerfile',
    'knob',
    'memory_args',
    'probes_a_named_port',
    'schema_off_target',
    'schema_url',
    'semgrep_bundle',
    'stage_authz',
    'stage_bandit',
    'stage_checkov',
    'stage_dockle',
    'stage_gitleaks',
    'stage_grype',
    'stage_hadolint',
    'stage_nmap',
    'stage_nuclei',
    'stage_nuclei_network',
    'stage_osv_scanner',
    'stage_recon',
    'stage_schemathesis',
    'stage_securityhub',
    'stage_semgrep',
    'stage_syft',
    'stage_trivy_config',
    'stage_trivy_fs',
    'stage_trivy_image',
    'stage_trufflehog',
    'stage_webauth',
    'stage_zap_active',
    'stage_zap_baseline',
    'stage_zizmor',
    'workflow_assets',
    'workflow_files_in',
]
