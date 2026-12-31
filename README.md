# Squawk

A local, single-user orchestrator for open-source security scanners. Point it at
a git repo, a directory, or a container image; it runs a chosen set of scanners,
normalizes their findings into one model with a stable per-finding identity, and
keeps every run as immutable evidence on disk so later runs can diff against it.

A small package beside one entry point, standard library only, no database,
no server to run, loopback-only.

**What this is for:** the instrument a security engineer carries into a new org —
code, running app, and cloud in one ranked, read-only assessment they can rerun to
prove things are getting fixed. See [`PRODUCT.md`](docs/PRODUCT.md) for the product
definition and the hard boundaries.

## Quick start

```bash
python3 squawk.py --install               # provision the scanner toolbench (Unix)
python3 squawk.py --update                 # OS, scanners, vuln DBs, ZAP image, and record what moved
python3 squawk.py --doctor                 # what's installed, what's missing, and the instrument check
python3 squawk.py --run selfaudit          # audit this machine, not a target
python3 squawk.py --list-services          # the nineteen services
python3 squawk.py --run compliance --repo /path/to/checkout
python3 squawk.py --run contraband --repo /path/to/checkout --strict   # in a script: exit 3 if it could not fully look
python3 squawk.py accept-file --target /path/to/checkout > accept.txt   # files no scanner can parse: fill it in, then --from accept.txt
python3 squawk.py accept-settings --target /path/to/checkout   # settings that now find less, and what they keep open
python3 squawk.py sarif > squawk.sarif        # the last run, as SARIF 2.1.0

# an engagement: tag the runs, record what you find by hand, compile it
python3 squawk.py --run recon --target http://10.10.1.5 --session thm-blue
python3 squawk.py note --target 10.10.1.5 --session thm-blue --attach shot.png
python3 squawk.py note --from review.md --target 10.10.1.5 --session thm-blue   # every note in a file
python3 squawk.py report thm-blue > engagement.md
python3 squawk.py report thm-blue --share --out ~/reports   # the copy you hand over
python3 squawk.py report thm-blue --share --audience executive --format pdf --out ~/reports
python3 squawk.py report thm-blue --share --format csv --out ~/reports   # every finding, a row
python3 squawk.py disposition thm-blue --from decisions.txt   # fixed, risk accepted, ...
```

Every report carries **remediation deadlines**: each finding is due a set
number of days after the first run that reported it (`[remediation]` in
`squawk.toml`, [`SETUP.md`](docs/SETUP.md)), and stays open until a re-run
no longer reports it or a sealed decision closes it. `squawk disposition`
records one decision per finding: in progress, fixed (with the retest's
evidence), risk accepted (by a role, with the reason, compensating controls
and an expiry), or false positive (with the reason). A decision is keyed to
the finding's target and identity, so it follows the finding into the next
engagement on that target. With no `--from` it lists the decisions in force
and prints the template.

The same three are on the web UI's **Reports** page, per session: the executive
summary and the engineering report (view, or download as PDF) and the findings
as CSV. They are made when asked for and nothing is written into the evidence.
A PDF is printed by headless Chromium or Chrome when one is installed; without
one the page says so, and the report's page prints to PDF from any browser.

`--doctor` exits non-zero on exactly two conditions: no scanner at all, or an
unwritable evidence root. Every other absence prints as a gap with a reason and
still exits 0, because it narrows what you can run rather than stopping you.

`--run` exits 0 once the run is written, even when a scanner failed. With
`--strict` it exits 3 when a scanner did not fully report. A file no scanner
will ever parse can be accepted with `accept-file`. Findings do not change
either code. The table is in
[`SETUP.md`](docs/SETUP.md#running-it-from-a-script).

To stand it up on Kali against a containerized target end to end, meaning Docker,
the target, recon, DAST and the full scanner set, follow [`SETUP.md`](docs/SETUP.md).

### The instrument check

Findings are only worth what the machine producing them is worth. A finding
written to a world-readable directory has leaked. A timestamp from an
unsynchronised clock cannot order two runs. A scanner resolved through a
world-writable `PATH` entry is whatever the last writer wanted it to be. None of
that appears in a scan of the target, because none of it is wrong with the
target.

`--run selfaudit` checks the analysis host itself: logging on and rotating,
permissions on both the evidence root and the run directories inside it, free
space, whether the evidence root sits inside a git working tree, clock
synchronisation, the host's own audit trail, whether Squawk is running as root or
in the docker group, `PATH` and code integrity, and database freshness.
`--doctor` prints the summary and records it.

The number of checks is not fixed and the documentation does not claim one: some
depend on what is installed, since each vulnerability database present is its own
check, and the logging checks only exist once logging is up.

The denominator is published next to every count. A scanner reports what it
found; almost none reports what it *looked at*, and a zero over nothing examined
prints the same as a zero over a real tree. Squawk reads the coverage each
scanner already emits: semgrep's `paths.scanned`, bandit's per-file `metrics`,
checkov's `resource_count`, trivy's `Results` targets, syft's `artifacts`, and
gitleaks' `scanned ~N bytes` and trufflehog's `finished scanning` line — which
both write to stderr rather than into their reports. grype publishes none, and is lent the package count from the SBOM it
was handed, which the run says out loud: `from the SBOM this stage read`.
hadolint's report lists only what it flagged, so its denominator is the
Dockerfiles Squawk found and put on its command line. zizmor's report is the
same, but its log names each workflow file it completed and each it could not
parse, and that is its denominator. It
shows the number inline. `0 findings across 214 files` is a clean scan; `0
findings, but examined 0 files` is a **gap**, not a pass, and it raises squawk
code 7600. A tool that publishes no coverage and has none to borrow is reported
`unknown`, never a fabricated zero.

Correlation joins findings across scanners into toxic combinations: a public
bucket that is also unencrypted, or a secret in a tree that builds a container
image. The join is what a platform sells; the honest part, which no platform
shows, is that a combination a member scanner could not evaluate reports
`unknown` rather than silently not firing, so a toxic combination is never missed
because half of it was never looked for.

Scanner drift is checked the same way. A scanner changing its output is more
likely than a scanner breaking, and it used to be silent: rename a field, the
normalizer reads nothing, and the stage reports `0 findings` from a scan that ran
fine and produced data nobody could read. A report that does not look like a
report from that tool is now an error naming what it expected and what it saw.

Every check reports one of three states, and the third is the point. **`ok`** is
a verified pass, **`gap`** is a verified problem with a fix line, and **`not
determined`** is an admission: the honest answer where the probe does not exist,
which is never folded into a pass.

The first real run found a defect in Squawk itself: it was creating its own log
and evidence root with the default umask, leaving the record of every target
scanned readable by any other local user. Both are owner-only now.


### What an update records

`--update` takes an inventory before and after and writes it to
`~/scan-evidence/installs/<stamp>-update/`, alongside the installer's full
transcript. It reports what moved, what did not, and what is still absent; the
dependency tree behind each pipx-managed scanner, because `semgrep 1.2.3` does
not tell you what came with it; the digest of each container image; and the
sha256 of every release download.

### Pinned versions

Every scanner the installer fetches is pinned in one table at the top of
`install-tools.sh`: the nine release binaries by version and by the sha256 of
each platform's asset, the five pipx scanners by version, and the ZAP image by
digest. Everything a pipx scanner brings along is in its lock file, in
`squawk/locks/`, with one version and the sha256 of each package. A download whose sha256 is not the pinned one is refused and nothing is
installed. `--install` fetches what is missing at its pin and names a tool that
is present at another version; `--update` moves such a tool to its pin, and fails
if an older copy comes first on PATH, because that is the one a scan runs. The version a
tool prints is not enough. The installer notes the sha256 of each copy it installs, and of the
release or lock file it came from, in `~/.local/state/squawk/installed.txt`. `--update`
installs a tool again when its copy or its pin no longer matches that note, or when there is
none. No scanner is fetched as "latest", and no vendor script runs as root. Three limits: the
vulnerability databases and nuclei's templates are data that every update refreshes; the pip
that pipx keeps for itself is held to a version, not to a sha256; and `docker`, `git`, `nmap`
and the other packages of your system are whatever its package manager has. Moving a pin
is a reviewed change to that table (CONTRIBUTING.md).

The pipx scanners need Python 3.10 or newer, and zizmor and schemathesis need 3.11.
They install from ready-made packages only. semgrep has none for a Mac with an Intel
processor, so it does not install there.

A failed step now exits non-zero. A half-finished update that reports success is
the same silent-clean problem the rest of the tool exists to avoid.

`--doctor` exits non-zero on exactly two conditions — no scanner at all, or an
unwritable evidence root. Every other absence prints as a gap with a reason and
still exits 0, because it narrows what you can run rather than stopping you.

To stand it up on Kali against a containerized target end to end — Docker, the
target, recon, DAST, and the full scanner set — follow [`SETUP.md`](docs/SETUP.md).

## Why "Squawk"

Aircraft squawk a transponder code when something is wrong, and the three
emergency codes map onto this tool almost exactly:

| Code | Aviation | Here |
|---|---|---|
| **7700** | general emergency | a critical exposure is live |
| **7600** | lost communications | a scanner or target went silent |
| **7500** | unlawful interference | evidence of an active attack |

**7600 is the one this tool is built around.** "Radio failure" is precisely the
governing rule: *a scanner that did not run must never look like a scanner that
found nothing.* A quiet run is not a clean run, and the alarm says so — a
scanner that reported last time and not this time raises 7600 rather than
letting the smaller number read as progress.

The rest of the vocabulary is the same airport. **Scan** is where a run starts,
and the nineteen services are **pre-flight check**, **customs manifest**,
**baggage check**, **contraband sweep**, **cargo scan**, **recon**, **live
probe**, **active probe**, **known-vulnerability probe**, **authenticated app probe**, **API probe**, **object
authorization probe**, **compliance**, **cloud (AWS)**, **self-audit**, **skill
audit**, **AI probe** and **AI test cases**. Every one of them declares what it does *not* cover before you
read its result. (The Scan page was called the Kiosk until each service tile
became its own target picker; `squawk services` lists them.)


## Status

Rebuilt in iterations from a private handoff document, each verified before the next. The design record that came out of it is
[`DESIGN.md`](docs/DESIGN.md) and [`CHARTER.md`](docs/CHARTER.md); nothing here depends on the source material.

- **Iteration 1 — the engine (done).** `--doctor` preflight, the scanner registry
  and normalizers, the run pipeline, the evidence model (`manifest.json`,
  `.ledger.tsv`, `raw/` — a scanner's own report and, where it prints its
  coverage only to stdout, that too — `identities.json`, `digest.json` — which
  is written last and hashes all the rest, plus the run before it), stable identity keys,
  the contamination filter, and a headless `--run <service>`.
- **Iteration 2 — the loopback web UI (done).** Kiosk (pick a service + target,
  runs execute in a background thread and stream to a self-refreshing status
  page), Findings (the evidence table with the identity key on every row),
  History (per-scanner identity diff against the previous comparable run, where
  a scanner absent from either run reads *silent*, never *resolved*), and Posture
  (newest run per target, a 12-week strip where a week with no scan is a gap).
- **Iteration 3 — baselines, triage, and `squawk-dashboard.py` (done).**
  - *GitHub-issue baselines*: `--sync-baselines` (or the Baselines page) pulls
    issues titled "Local scan report" read-only via `gh`, parses the
    `## Diff baseline` table + `<details>` identity blocks, and caches under
    `<evidence>/.baselines/`. The **truncation guard** recomputes
    `sha256(sorted ids)[:16]` from what was actually parsed and only uses
    scanners whose hash reconciles — a deleted slice of a 4,000-identity set is
    rejected, never read as 1,150 fixes (tested). Counts-only issues are
    unusable, with the reason shown. The generator splits sets across comments
    (and within a scanner, labeled `part N of M`) to stay under GitHub's 65,536
    cap — and Squawk generates but **never posts**.
  - *Triage*: one row per **decision** (an advisory affecting four packages is
    one decision showing 4 items), `j/k/x/a/r/f/s/o/n` keyboard flow, every
    mark recorded in an append-only ledger in the evidence store (who, when,
    why, which identities) and shown on every later run of the target,
    baseline-matched findings hidden as already filed (with a show-anyway
    toggle), and Finish produces paste-ready markdown of that record.
  - *`squawk-dashboard.py`*: a static single-page render of one run. It imports
    its counting logic **from** `squawk.py` (same directory, refuses to run
    without it) so the identity keys, the contamination filter, and the
    fingerprint are defined once — its per-scanner fingerprint is byte-identical
    to the baseline table's, so you can eyeball one against the other.

- **Iteration 4 — the estate, and evidence you can prove (done).** Ten pages
  now, not four: **Overview** (newest run per target, every number a link),
  **Scan** (each service tile is its own picker), **Findings**, **Estate** (one
  row per `(scanner, rule)` across every live target, filtered, searched and
  paged, with every count stating what it is out of), **Priority** (ranked by
  exploitability, not severity), **Intel** (CISA KEV and EPSS with provenance,
  per-CVE detail from OSV and NVD, general intel that does not depend on
  having scanned anything, and a CVE watchlist kept with `squawk watch`),
  **Triage**, **History**, **Cloud** (AWS Security Hub
  ingest, read-only), **Baselines**. Underneath: a real lifecycle (`status`,
  `stop`, `restart`, `--daemon`, `/healthz`, a generated systemd unit, aborted
  runs recorded), evidence retention with a dry run and a record of what went,
  and — as of plan 02 — a digest chain across runs, a hash chain in the
  decisions ledger and `squawk verify` to walk both. A run can be given a
  **profile** (`squawk.toml`): timing, budgets and scanner options per
  service, per target or per scanner, printed before the run, carried in the
  manifest, shown on the run page, and refused by name when a value is unsafe
  or unknown. The type checker is a gate: `mypy` 1.20.2 against the 3.9
  floor, zero errors, on every push.

Start the UI with no flag (or `--open` to launch a browser):

```bash
python3 squawk.py --repo /path/to/checkout        # serves http://127.0.0.1:8787/
```

## What makes it worth building next to DefectDojo

The category is not empty. [DefectDojo](https://www.defectdojo.org/) is the
open-source aggregator of record — 200+ scanner formats, dedupe, compliance
mapping — but it is a server plus a database, built for teams. **Hokage** and AWS
**ASH** orchestrate a similar scanner set. Squawk is deliberately a different
shape, and borrows the good ideas from all three:

| The platforms | Squawk |
|---|---|
| Server + database | Standard library only, one file to download |
| Team-scale | Single user, loopback-only, personal |
| Aggregate & dedupe | Aggregate **plus** correctness guarantees |
| CI / org pipeline | The tool you run on your own laptop, on your own checkout |

The correctness guarantees are the reason it exists:

- **Absence is a gap, not a pass.** A missing scanner is recorded with a reason;
  it never reads as a clean zero.
- **A lived-in tree is noisy.** The contamination filter drops `.terraform`,
  `.terraform.nosync`, `.venv*` and `.local-scans` from every count and shows the
  excluded total separately (the difference between a grype count of 12 and 1,270). The
  stage line names the folders. One that git tracks files in is part of the target, so
  it is counted.
- **Stable identity.** A finding's identity carries no timestamp or absolute path,
  so two identical runs diff to nothing and a real change stands out. An API check is
  named with its operation (`ST105:GET /me`) and a cloud resource with its region. Runs
  from 0.18.0 and earlier named these two otherwise. They are read under the names used
  now, and the files on disk stay as they were sealed.
- **Silent is not resolved** (from iteration 2): a scanner that did not run in
  both runs is reported silent, not fixed. The same holds for a file it could not
  parse, and for a run that stopped partway or was damaged since. The API scanner
  sends new random requests on every run, so a finding it does not hit is tested by its
  own saved request, and closes only when that passes.
- **The scanned code cannot hide a finding.** gitleaks, bandit, semgrep and
  osv-scanner obey a config file in the tree they scan, and `trivy config` obeys
  comments. When there is one, the scanner runs a second time without it. A finding
  only the second scan reports is in the run, marked as hidden by the target, and it
  closes when it is fixed. A comment such as `# nosec` is handled in one scan: the
  finding is reported, marked with the comment. checkov is never given the tree's
  config file, because that file can make it load Python from the tree. git is never
  given the tree's `.git/config`, because that file can name programs for git to run.

## The charter

The guarantees are the product; the scanners are commodity. So the rules are
written down as things a test can check rather than intentions to agree with:
[`CHARTER.md`](docs/CHARTER.md) holds seventeen invariants, and `test_charter.py`
fails when one is broken.

They are enforced across the registry rather than per feature, so a scanner
added later is checked automatically. A sample of what that catches: a scanner
registered without a normalizer, a stage no service offers, a service with no
coverage statement, a normalizer that raises on an unexpected report shape, a
finding identity carrying a timestamp or hostname, a built command containing a
destructive token, and a host check that reports a boolean where three states
are required.

Verified by breaking them on purpose: four deliberate violations produced five
test failures. A conformance suite that cannot fail is decoration.

## The direction

Squawk is built to grow into the widest local insight one machine can give —
beyond source and dependencies into **containers, builds, running apps, and
infrastructure**. The engine is registry-driven on purpose: a new scanner is an
entry in `SCANNERS` plus a normalizer, and a new service is an entry in
`SERVICES`. That is the seam every future capability plugs into.

Next up is **runtime testing**: DAST (OWASP ZAP) against an app running in a
VirtualBox VM, and standing containerized apps up under Docker locally to probe
them live. The full plan — scopes, safety rails, and setup notes — is in
[`ROADMAP.md`](docs/ROADMAP.md).

## Requirements and portability

Python 3.9+ (and 3.9-safe, no `X | Y` annotations). Scanners are optional and
discovered at runtime: `gitleaks`, `semgrep`, `bandit`, `checkov`, `trivy`, `schemathesis`,
`syft`, `grype`, `hadolint`, `zizmor`, `trufflehog`, `dockle`, `osv-scanner`. Supporting: `git`, `docker`, `gh`. [`SETUP.md`](docs/SETUP.md) is
the install and first run, [`CLOUD-SETUP.md`](docs/CLOUD-SETUP.md) the AWS side, and
[`DESIGN.md`](docs/DESIGN.md) the reasoning behind each design choice.

**POSIX only.** Squawk is stdlib Python, but it is not portable to Windows and
is not tested there: it locks with `fcntl`, ends a runaway scanner by process
group with `os.killpg` and `SIGKILL`, and reads uid, gid and group membership
through `os` and `grp`. On Windows, use WSL2 — which is a Linux, and untested
here rather than known good. macOS, Kali, Debian, Ubuntu, Fedora, Alpine and
openSUSE are the ground it is built and run on: the six Linuxes are the
container matrix `test-matrix.sh` runs. Arch is in that matrix on request, and
only on amd64.

Two parts touch the operating system more than that: the installer and the host
self-audit.

The installer works out the package manager and how to escalate, so the same
script serves **apt** (Debian, Kali, Ubuntu), **dnf** and **yum** (Fedora, RHEL,
Rocky, Alma), **apk** (Alpine), **pacman** (Arch), **zypper** (openSUSE) and
**brew** (macOS). Distribution knowledge is confined to one table and one
dispatch; everything after it is shared. The heavy tools need no package manager
at all — gitleaks, syft, grype, trivy, trufflehog, hadolint, osv-scanner,
dockle and nuclei come from their GitHub releases, and semgrep, bandit, checkov, zizmor and
schemathesis from pipx, each at a pinned version (above) — so most of the
toolbench lands even on a system it does not recognise.

`./install-tools.sh --detect` reports what it would do on the current machine
and changes nothing. The answer to "what will this do to my system" should not
require running it on your system.

It needs `bash`, which Alpine does not ship. That is named with the per-platform
fix rather than failing as an unexplained `No such file or directory`.

### Verifying that claim

`./dev/test-matrix.sh` runs the detection and the host self-audit across container
images and reports a table. Portability asserted is not portability tested.

Currently passing 18 of 18 checks on `debian:stable-slim`, `ubuntu:24.04`,
`fedora:latest`, `alpine:latest`, `opensuse/tumbleweed` and
`kalilinux/kali-rolling`, plus `brew` detection on macOS. Arch is published for
amd64 only, so it is out of the default set on an arm64 host.

Containers are not virtual machines. They run as root, usually have no sudo and
have no systemd, which makes them a hostile environment for an installer — three
conditions that each broke the original script. What they cannot test is the
systemd side: `clock-sync` and `journal-persistent` answer *not determined*
there, and only a real VM makes them answer properly.

## Environment variables

Every `SQUAWK_*` name Squawk reads. A test holds this table to the source: a
name read and not listed here fails it, and so do a row for a name nothing
reads and a wrong cell in the second column. That column says whether the old
`TOWER_<name>` spelling is also read, from before the rename. A secret is a
credential or a key: load it from a file only you can read, not by typing it
on a command line, where shell history keeps it.

| Name | Also `TOWER_` | Secret | What it does |
| --- | --- | --- | --- |
| `SQUAWK_AI_ANSWER_FIELD` | yes | no | The response field `ai-probe` and `ai-cases` read from an AI endpoint (default `answer`). |
| `SQUAWK_AI_CASES` | yes | no | A JSON file of attack cases for `ai-cases`, in promptfoo's `tests` format. Not set: Squawk's five default cases. |
| `SQUAWK_AI_CASES_REQUEST` | yes | no | The JSON body `ai-cases` sends, with `$INPUT` where the attack goes, for a chat endpoint. |
| `SQUAWK_AI_CASES_REQUEST_TIMEOUT` | yes | no | Seconds the AI app has to answer one case (default 60). |
| `SQUAWK_AI_GARAK_CONFIG` | yes | no | A garak config file to use in place of the one Squawk writes. Its `uri` has to be on the target's host and port. |
| `SQUAWK_AI_GARAK_PROBES` | yes | no | Comma-separated garak probes to run in place of the default four families. |
| `SQUAWK_AI_GARAK_REQUEST_TIMEOUT` | yes | no | Seconds garak waits for one response (default 60). |
| `SQUAWK_AI_GARAK_TIMEOUT` | yes | no | Seconds a garak run may take (default 90 minutes). |
| `SQUAWK_AI_INPUT_FIELD` | yes | no | The request field `ai-probe` and `ai-cases` put the prompt in (default `prompt`). |
| `SQUAWK_AUTHZ_A` | no | yes | Identity A for the object-authorization probe: `Name: value` headers, comma-separated. |
| `SQUAWK_AUTHZ_B` | no | yes | Identity B for the same probe. |
| `SQUAWK_AWS_IMDS` | yes | no | `1` lets the `aws` CLI use the instance-metadata address, the machine's own role. Unset, Squawk turns it off for every `aws` it starts. |
| `SQUAWK_CLOUD_ACK` | yes | no | `1` acknowledges that a cloud run reads a live AWS account. Without it a cloud run is refused. |
| `SQUAWK_CLOUD_PROFILES_ACK` | yes | no | `1` lets the profile probe ask every local AWS CLI profile who it is. That can assume roles and run `credential_process` commands. |
| `SQUAWK_DAST_ACK` | yes | no | `1` allows a DAST run at a public address. Without it every address the name resolves to, IPv6 included, has to be private, loopback or link-local. |
| `SQUAWK_EDITOR` | no | no | The editor for a hand-written note (then `EDITOR`, then `vi`). |
| `SQUAWK_EVIDENCE` | yes | no | The evidence root when `--evidence` is not given. |
| `SQUAWK_GARAK_BIN` | yes | no | The garak executable, for an install that is not on `PATH`. |
| `SQUAWK_GH_REPO` | yes | no | The GitHub repository (`owner/name`) for baselines when `--gh-repo` is not given. |
| `SQUAWK_INSTALL_FACTS` | no | no | Set by Squawk for `install-tools.sh`: the file the installer writes what it fetched to. Do not set it yourself. |
| `SQUAWK_DOCTOR_COMMAND` | no | no | Set by Squawk for `install-tools.sh`: the command its last line tells you to run next. Do not set it yourself. |
| `SQUAWK_NVD_API_KEY` | no | yes | An NVD API key. Without it, NVD requests are spaced out. |
| `SQUAWK_PROFILE` | yes | no | The `squawk.toml` to run under when `--profile` is not given. |
| `SQUAWK_REPO` | yes | no | The repository to scan when `--repo` is not given. |
| `SQUAWK_SCAN_ROOTS` | yes | no | Colon-separated directories the web target picker may browse (default: your home directory). |
| `SQUAWK_USER` | no | no | The name recorded on a decision (default: the login user). |
| `SQUAWK_WEBAUTH_A` | no | yes | Identity A for the authenticated web probe, as `user:pass`. Required for that probe. |
| `SQUAWK_WEBAUTH_B` | no | yes | Identity B, as `user:pass`, kept for cross-user checks. |
| `SQUAWK_WEBAUTH_CHECKS` | no | no | Comma-separated webauth checks to run (default: all). A name that is not a check stops the run. |
| `SQUAWK_WEBAUTH_EXTRA` | no | no | Extra login-form fields as `k=v,k=v`, such as a CSRF token. |
| `SQUAWK_WEBAUTH_FIELDS` | no | no | The user and password field names (default `username,password`). |
| `SQUAWK_WEBAUTH_LOGIN` | no | no | A full login URL. It must be on the same host as `--target`. |
| `SQUAWK_WEBAUTH_METHOD` | no | no | `POST` (default) or `GET` for the login. |
| `SQUAWK_WEBAUTH_PATH` | no | no | The login path on the target (default `/login`). |
| `SQUAWK_WEBAUTH_PATHS` | no | no | Comma-separated relative paths that only a logged-in user can reach. |
| `SQUAWK_WEBAUTH_SECRET_FILE` | no | no | A file of candidate session-signing keys, one per line. |
| `SQUAWK_WEBAUTH_SECRETS` | no | yes | Comma-separated candidate session-signing keys. |

## Reporting something, and what is maintained

[`SECURITY.md`](SECURITY.md) is how to report a vulnerability — through GitHub's
private reporting, never a public issue. It also says what counts as one here,
including the case people do not expect: **a clean result Squawk did not earn.**
If you can make this tool print an empty finding list, a green stage or a zero
over something it did not read, that is a security report and it is the one most
wanted.

[`CONTRIBUTING.md`](CONTRIBUTING.md) is the gate a change passes and the six
questions a new capability answers. [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)
is one paragraph.

**Maintenance is one person, best-effort**: security issues first, bugs triaged
as time allows, no commitment on feature requests. Pre-1.0, the newest release
is the only supported one and there are no backports. Written down so nobody has
to guess it.

## Development standard

Branches, code and PRs here are written to pass a peer-review standard,
summarised for a contributor in [`CONTRIBUTING.md`](CONTRIBUTING.md):
default-block posture, evidence for every claim, real tests, no secrets or wildcards, arg-list
subprocess calls, explicit error handling, and live-vs-source verification. See
[`PRODUCT.md`](docs/PRODUCT.md) for the credential-handling rules that gate every
future cloud and authenticated capability.

Live-vs-source verification has a script. `./dev/live-check.py` reads the route
table out of the handler, serves a daemon on a free port against a throwaway
evidence root, fetches every route it found, and fails on a non-200, a
traceback in a body or in the server log, or a server still listening after
stop. A route added to the handler is a route it fetches, so a page cannot be
added and never seen fail.

`./dev/kali-check.py` is the field check: 84 assertions over the lifecycle, the
subcommands, an aborted run, the decisions ledger, resolved and regressed
dates, a scanner going silent, the refusals and the empty-feed states, the
evidence chain and every way of editing it, `stop` killing a live ZAP
container, and a profile printed, applied and refused, each printing the
value it saw. It found two defects the first time it ran, which is
the argument for it. `./dev/smoke-test.sh` and `./dev/phase1-check.sh` are the other
half: the whole app against real code, because a fixture is the author's idea
of the format.

`./dev/lab-targets.py` is the lab: the container targets on loopback, the file corpora with a known answer each, and `check`, which holds every service to the answer written beside its target in [`TARGETS.md`](dev/TARGETS.md) — `PASS`, `FAIL` or `SKIP` per line with the value it saw, and a skip is never a pass.

## The documents, and which one answers what

Ten, which is enough to need an order. They answer different questions, and
where two of them disagree the one higher in this list wins.

| Read this | To answer |
|---|---|
| [`CHARTER.md`](docs/CHARTER.md) | What must stay true no matter what gets built. Seventeen invariants, each naming the test that fails when it is broken, and the six questions every new capability answers in its own commit. **Start here.** |
| [`PRODUCT.md`](docs/PRODUCT.md) | What this is, what it will never be, and the eight credential rules |
| [`DESIGN.md`](docs/DESIGN.md) | The seven experience pillars and the user journey: what must stay consistent on screen, with a checklist to hold each page against |
| [`ROADMAP.md`](docs/ROADMAP.md) | What gets built next, in what order, and how you know a phase is finished |
| [`CHANGELOG.md`](CHANGELOG.md) | What shipped, newest first |
| [`SETUP.md`](docs/SETUP.md) | Standing it up on Kali, with verify lines |
| [`TARGETS.md`](dev/TARGETS.md) | Sample targets with known properties, and how to verify a scan's output is what it should be |
| [`LAB-SETUP.md`](dev/LAB-SETUP.md) | The container lab on the Kali box, and the VM topology it replaced |
| [`CLOUD-SETUP.md`](docs/CLOUD-SETUP.md) | Reading AWS Security Hub for the first time, written for a machine you do not own — including what is safe to send back |
| [`CORRELATION-DESIGN.md`](docs/CORRELATION-DESIGN.md) | Phase 1.5 design: joining findings across layers, verified against real scanner output |

Both counts in this section were wrong here for weeks — it said nine documents
and thirteen invariants while listing eleven and enforcing sixteen. A number in
a document nobody recounts is the same defect as a scanner nobody checks, so if
you add a document or an invariant, fix the count in the same commit. Ten
documents and seventeen invariants as of 2026-09-18.

## Layout

The code is a package, `squawk/`, beside a thin entry point, `squawk.py`, so
`python3 squawk.py ...` works exactly as before. The modules are layered so that
each imports only from the ones above it:

| Module | What it holds |
|---|---|
| `proc` | running other programs: the scanner subprocess, the children Squawk started and how they are stopped (containers too), and the environment each child gets |
| `git_view` | how a scanner's git reads the scanned repository: through a git directory Squawk writes, without the repository's own config, hooks or attributes |
| `merges` | the lines a merge itself changed, which `git log` does not print, put where gitleaks can read them |
| `logins` | a login in a profile, found before a scanner starts |
| `chart_guard` | the `helm` checkov is given, which fetches nothing and writes nothing in a chart, and which charts were rendered |
| `core` | constants, logging, the finding model, the small helpers everything uses |
| `identities` | how a finding is named, and what a finding an older run recorded is named today |
| `markup` | the HTML building blocks the web UI and the report share: the two escapers, the severity colours, the icons; `static_text` reads the web UI's stylesheet and scripts, which are files in `squawk/static/` |
| `relay` | a server on 127.0.0.1 between a scanner and its target, for a scanner that would follow a redirect somewhere else: a relay to one address, or a gate that connects to one host |
| `api_guard` | the hook that keeps the API scanner to its target: no local file, no other host, and a count of what each operation answered |
| `probes` | Squawk's own in-process probes: target recon, the skill audit, the host self-audit |
| `ai_cases` | attack cases for an AI app: what a cases file may ask for, the relay that sends each one, and the reading of promptfoo's result |
| `unread` | which findings a file that a scanner did not read in full could have held |
| `scanners` | reading each scanner's output: report shapes, coverage extractors, normalizers |
| `first_bytes` | the text files a scanner for secrets skips because of how they start |
| `manifests` | what makes a file a Kubernetes one, and whether trivy or checkov read it |
| `config_files` | the other kinds of configuration file, told by their text |
| `unlisted` | the configuration files trivy or checkov did not read, which neither says |
| `zap_hook` | the script Squawk runs inside ZAP: it writes down what ZAP asked for, and asks for the page of each open finding again |
| `stages` | how each scanner is invoked; the stage and service registries; the safety rails |
| `settings` | whether two runs of a scanner looked for the same things: its extra arguments, its limits and its rule files |
| `evidence` | reading runs back from the evidence root; the remediation timeline (open, resolved, regressed, no longer checked); the per-run digest chain and what verifies it |
| `replays` | whether an API finding a scan did not hit is fixed: its saved request is sent again |
| `asked` | whether a ZAP finding a scan does not list is fixed, from what that script wrote down |
| `second_look` | a second scan without the settings the target carries, and what only one of the two reported |
| `decisions` | triage decisions: an append-only ledger of who decided what, when and why, each line hashing the one before it |
| `acceptances` | files a scanner never reads in full, accepted by a person until a date or until the file changes: a chained record |
| `narrower` | a scan that looks for less than the ones before it: what it left out stays open, unless a person accepted the change |
| `analysis` | the differential, correlation, the squawk codes, the run score, the estate row model, the verify verdict |
| `engine` | running a service and writing its evidence |
| `feeds` | CISA KEV and EPSS, cached with provenance; per-CVE detail from OSV and NVD; the priority ranking |
| `installer` | the toolbench: what is installed, what an update changed |
| `baselines` | GitHub-issue baselines |
| `retention` | what evidence is kept, what is let go, and what is said about it |
| `runtime` | jobs in flight; the server's pid file |
| `report` | an engagement as markdown: the findings, how each was found, the evidence attached to it, and — before any of them — what each service did not cover |
| `report --share` | the copy somebody else can be handed, as Markdown and one self-contained page: local paths, the user and host names and identifiers removed at render time (the evidence stays sealed), each finding once per identity across the session, the reviewer's findings first with their control mapping and the attacker abilities their notes record, and a container image summarised by distinct CVEs and what is known to be exploited. For an engineer, each finding with its fix, the command that retests it, its due date and where it stands, and its reference; a reviewer's note carries its own `## retest` and `## references`. Both audiences get the remediation deadlines, with where each window comes from. Refused inside the evidence root |
| `sarif` | one run as SARIF 2.1.0: a stage that read nothing is an unsuccessful invocation carrying its denominator, and a correlation that could not be evaluated is a `notApplicable` result |
| `web` | a package: one module per page, the pieces pages share (`layout`, `parts`, `cloud_parts`), and the request handler (`server`) |
| `service` | serve, daemonize, status, stop, the systemd unit |
| `cli` | the parser, the subcommands, `--doctor`, `--run`, `main()` |

Subcommands are the spelling going forward and the flags still work:
`python3 squawk.py run customs --target /path`, `doctor`, `serve --daemon`,
`status`, `stop`, `restart`, `feeds`, `update`, `install`, `services`,
`install-service`, `prune`, `verify`, `version`. `python3 -m squawk` works too, and
`./build-zipapp.sh` builds a one-file `dist/squawk.pyz` of the app.
