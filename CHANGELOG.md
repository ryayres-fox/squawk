# Changelog

Dates are when the change merged to `main`.

This repository starts at its first public release. Squawk was developed in a
private repository before this one existed, and that history is not carried
over: the published record begins with this tree.

Everything here is tested against synthetic fixtures and against deliberately
vulnerable public targets — OWASP Juice Shop, DVWA and VAmPI.

**The cloud services are published ahead of their validation.** Their
validation against a dedicated test AWS account is in progress, using the lab
in [`dev/cloud-lab`](dev/cloud-lab/README.md), which plants a known weakness
for every cloud stage and checks that the stage names it. Until that report is
in, treat the two `aws` services as unvalidated; a stage that fails validation
is removed in a follow-up release rather than left in.

Where a decision looks arbitrary, one of four documents says why:
[`CHARTER.md`](docs/CHARTER.md) for the invariants,
[`PRODUCT.md`](docs/PRODUCT.md) for the boundaries and the credential rules,
[`DESIGN.md`](docs/DESIGN.md) for what must stay true on screen, and
[`CORRELATION-DESIGN.md`](docs/CORRELATION-DESIGN.md) for how findings are
joined across layers.

## 0.22.0 — 2026-12-30

### Before you upgrade

- **Run `./install-tools.sh --update` once.** It installs every scanner again, because the
  installer has no note of the copies that are there now. `--install` only says so.
- **A stage can be a gap where it was green.** hadolint, checkov, trivy, gitleaks, trufflehog
  and nmap now name what they did not read. `docs/SETUP.md` has the list. If a file is meant to
  be unreadable, accept it with `squawk accept-file`. A Helm chart is a gap for checkov on a
  machine without `helm`.
- **Accepted settings that name a file have to be accepted again**, because the file's content
  now counts. Use `squawk accept-settings`. Until then the findings that are missing stay open.
- **Findings stay open longer in three cases.** A package finding of an older run, while any
  file is unread. A ZAP finding at more addresses than are kept. A finding in a file that a
  scanner may not have read. The run gives the reason for each.
- **Alerts on GitHub from older uploads stay** until you close them.
- **semgrep does not install on a Mac with an Intel processor.** There is no ready-made package
  of it, and the installer builds none.

### Fixed

- **`verify` of an older Squawk no longer calls a newer run altered.** A run in a format newer
  than it can read is "unverifiable", with the reason. It still says so when that run's
  digest was rewritten or removed after an earlier verify. Versions before this one cannot be
  changed, so do not run them on a folder that this one has written to.
- **Two ZAP scans that start in the same second no longer want the same container.** The
  second one, with its own evidence folder, failed to start. The name of the container now
  ends with a short mark of the folder.
- **The folders checkov never enters are named.** They are `node_modules`, `.terraform`,
  `.serverless` and `.external_modules`. The stage line now says which of them your target
  has. That is no gap: they hold other people's code, and osv-scanner reads its lock files.
- **A ZAP finding is not closed while it may still be at another address.** One finding stands
  for a page, and `?page=a` and `?page=b` are two addresses of it. When a scan listed only the
  first, the next one asked for that alone, and a fix there closed the finding for both. Now
  the older addresses are asked for as well, while they still give the page: up to 20, and
  five with the same parameters. A finding at more addresses than that is closed by a person.
- **One broken file no longer keeps every finding of a scanner open.** This is about checkov,
  trivy, grype and osv-scanner. A broken lock file held back a fix in a Dockerfile, in each
  run, for as long as it stood there. Now a file that was not read holds the findings of its
  own kind: Terraform, YAML and JSON, Dockerfiles, or the lock files of one language.
- **A package finding names every file the package is in.** The report of a run had one of
  them, and grype's had none. What an older run found with grype or osv-scanner, or trivy
  found in a package, stays open while any file is unread, until a new scan finds it again.
- **An alert on GitHub closes when its finding is fixed.** `squawk sarif` put the time of the
  scan first in the id of each part, so GitHub filed each scan on its own and closed nothing.
  It now files by service and scanner. The fingerprint has the name GitHub reads. A finding
  that a scan could not look for is in the file too, or a scanner that failed would close its
  alerts. Alerts from older uploads stay until you close them.
- **`squawk sarif` lists a correlation once.** It was there twice, once under "unledgered".
- **What a pipx scanner brings along is pinned too.** `--install` and `--update` held semgrep,
  bandit, checkov, zizmor and schemathesis to a version, and took their dependencies as they
  came that day. Each now has a lock file with the sha256 of every package. A package that is
  not in it, or has another sha256, is refused, and the scanner is not installed.
  Only ready-made packages are used. semgrep has none for a Mac with an Intel processor.
- **CI installs its test tools from a lock file.** They were pinned by version. Now pip also
  checks the sha256 of each package, and of all that they bring along (`dev/locks/`).
- **The search for a free port tries 127.0.0.1 only.** ZAP listens there and nowhere else since
  0.21.0. A port that a program held on another address was passed over for nothing.
- **A Dockerfile that hadolint cannot parse no longer closes its findings.** hadolint reports
  the syntax error as a finding (`DL1000`) and nothing else of that file. The stage read as
  whole, and what it had found there before read as fixed. The file is named as not read now.
- **A configuration file that checkov or trivy left out in silence is named.** Neither says so
  when it cannot parse a CloudFormation file, a Terraform plan, an ARM template or another of
  the kinds they read, and what was found there read as fixed. checkov also leaves out a sound
  GitHub workflow with a permission that it does not know. Squawk looks for these files itself
  and compares them with what the scanner lists. If a file may or may not be one of them, it is
  no gap, but its findings stay open. An option that leaves files out, such as `--skip-files`,
  is followed.
- **A Helm chart that checkov did not render is named.** It leaves a chart with a broken
  `Chart.yaml` out without a word, and every chart when `helm` is not installed. What it had
  found in one read as fixed. A kustomize overlay that no longer builds did the same. Its
  findings stay open now.
- **A changed settings file closes nothing.** An argument such as `--ignorefile x.yaml` was
  compared by its name. A line added to the file hid a finding, which then read as fixed. The
  run now records the sha256 of each file that an argument names, and of `~/.checkov.yaml` and
  nuclei's own files. When one changed, the findings stay open until you accept the change.
- **A folder that git stopped tracking closes nothing.** Findings in a folder with the name of
  a virtual environment or of vendored code are left out when git does not track it. When it
  was tracked before, its findings read as fixed. They stay open now, with the reason.
- **A secret in a file that starts like a program is not called fixed.** gitleaks and trufflehog
  leave out a file whose first bytes are those of a picture, an archive or a program, and do not
  say so. Two letters are enough: `MZ` starts a Windows program. Such a text file is a gap now.
- **A host with every port filtered is a gap for nmap.** The stage said that the host may be
  down, and all its open ports read as fixed.
- **The installer no longer trusts what a program says of its version.** Another program that
  printed the right number was left in place as checked. The installer notes the sha256 of
  what it installs, and where it came from, in `~/.local/state/squawk/installed.txt`.
- **pip and GitHub's signing key are pinned too.** pipx fetched the newest pip for itself, and
  the key that signs the `gh` packages was taken as it came. pip is held to a version, and the
  key to a sha256.

## 0.21.0 — 2026-12-29

### Before you upgrade

- **Findings of `liveprobe` and `activeprobe` that read as fixed may open again.** An older
  run did not record what ZAP asked for, so it can no longer show one fixed. The next scan
  decides each of them. One that is not there and was never listed for its page by itself
  stays open, and a person closes it.
- **The number of open ZAP findings goes up at first.** Each scan lists another sample, and
  what the last one listed now stays open until ZAP looked at its page again.
- **A stage can be a gap where it was green.** checkov and trivy name the Kubernetes files
  they did not read, gitleaks names a git repository inside the target whose history it did
  not read, and a ZAP scan of a target that gives no page any more is a gap. If a file is
  meant to be unreadable, accept it with `squawk accept-file`.
- **A CloudTrail trail can change from "on" to "partial" or "off".** Squawk now asks what the
  trail records, with `cloudtrail:GetEventSelectors`. `SecurityAudit` allows it.
- **A login or a header in `extra_args` is refused, and so is a target with a login in its
  address.** For Schemathesis and
  nuclei, put it in a file and name the file. `docs/SETUP.md` shows both, under "A scanner
  that has to log in". ZAP cannot be given a login for now. The arguments are then others
  than in the last run, so a finding that is missing from the next one stays open until you
  accept the new settings with `squawk accept-settings`.
- **On this machine, one port is one target.** An active scan of `http://127.0.0.1:3000` no
  longer reaches your other ports. Scan each program under its own address.
- **Requests of an active scan have one more header**, `X-ZAP-Scan-ID`, with the number of
  ZAP's rule. Your firewall and your logs can see it.
- **`squawk sarif` exits 3 for a run that was stopped**, and for one with no stage.

### Fixed

- **A ZAP finding no longer reads as fixed by chance.** Two scans of an unchanged app gave 51
  and 45 findings, and the 11 that were gone read as fixed. ZAP stops a passive rule after ten
  hits, shows five examples of some rules, and crawls other pages on each scan. Now a script
  inside ZAP asks for the page of each open finding again when the scan is done, with no limit
  on the rules. A finding closes when ZAP does not list it there, and did in an earlier scan.
  One that an attack found closes when the same attack was sent to the same place and got its
  answers from the app. Otherwise it stays open, and the run says why. Forms are not sent
  again: a finding on one waits for a crawl that sends it.
- **What does not show a fix, for a ZAP finding.** A firewall that refuses or cuts off the
  attacks. A target that drops the connections of one rule: ZAP calls that rule complete all
  the same. A page that is gone once: two scans in a row have to say so. An app that answers
  404 to everything. A page that gives a stranger something else than it gave the crawl with
  its cookie. A second name of the target that cannot be looked up this time.
- **An alert on another host is not a finding of your target.** The active scan listed those
  of every site the crawl's browser loaded. They stay in ZAP's report, and the run counts them.
  Older ones leave the list at the next scan, where the report that run kept has the host.
- **Two ZAP scans at once no longer stop each other.** The second one lost its screen server
  when the first one ended, and stopped partway.
- **ZAP gets a port that is free.** It picked one at random, and when that was taken it waited
  ten minutes and gave up.
- **The 7700 alarm says what this run saw.** An API finding that a scan does not hit stays
  open. The alarm counted it as "in this run" and said "a critical exposure is live", also
  when its request had just passed. It now says "of an earlier run, still open". One the run
  did see is counted apart, and a high finding on a running app is no longer hidden behind
  an older critical one.
- **A login is refused in a profile and in a target's address.** The documents said that a
  profile holds none, and an `Authorization` header in `extra_args` got through.
  `http://user:password@app` did as well. Both were then on the scanner's command line and in
  the evidence. If you used either, renew that login, and remove the runs that hold it.
- **ZAP's own API is held to this machine.** ZAP's scan scripts open it on every address of
  the machine, with no key. While a scan ran, anybody on the network could drive ZAP.
- **A scanner cannot be sent to another program on this machine.** An app under test on
  127.0.0.1 could redirect nuclei to a local admin page, and the page was reported as the
  target's. Refused ports are listed with the refused hosts.
- **An API that now fails does not close its findings.** A wrong answer was found in a 200. When
  the API answers 500 to the same request, there is no answer to look at.
- **Kubernetes files a scanner skipped are named.** checkov and trivy leave out a file they
  cannot parse, and say nothing. trivy also reads no object inside a `List`. Squawk now finds
  the files that hold Kubernetes objects and compares.
- **A trail that records no change is not "on".** One limited to data events recorded no
  management write and read as on.
- **Git repositories inside the target are named.** gitleaks reads the history of the target
  itself, and said nothing of a submodule or a copied repository. semgrep names the files its
  own ignore list left out.
- **A failed `feeds` run no longer makes old feeds look new.** Each feed keeps the time it was
  really fetched, its hash and its count. A download that breaks off leaves the old file.
- **A CVE detail that could not be fetched is asked for again.** One 503 was kept for good. The
  other names of a CVE (`GHSA-…`) are read.
- **SARIF says that a run was stopped.** It gave a document with no runs, or only the stages
  that had finished, and a code-scanning service can read either as all clear.
- **`stop` leaves another program alone.** After a power cut the pid file stays, and its number
  may belong to something else by then.
- **Words that claimed too much.** The page of a first run said every source "reported again".
  An engagement with a gap said "clean". The 7600 alarm named five sources of eight and did
  not say there were more. The Priority page said "0 days ago" of feeds with no date.

## 0.20.0 — 2026-12-28

### Before you upgrade

- **Many findings have a new identity**: those of semgrep and bandit, trivy's secrets and
  configuration checks, and what gitleaks finds outside git. The old one held a line
  number, or for a configuration check no more than the rule and the file. Older runs are
  read under the new names, and no file of an older run is changed. Dates, deadlines and
  decisions carry over where the older run kept the flagged text. That is so for bandit,
  for trivy and for a semgrep finding on one line.
- **Upgrade before you prune.** Squawk reads the new names from the scanner reports that
  `prune` removes. This version writes the names down first. An older version does not, so
  decisions on the runs it trims have to be made again.
- **Some older decisions have to be made again**: on a semgrep finding that covers several
  lines or is about a credential, and on a gitleaks finding outside git. The run kept no
  text for these. Their dates carry over if the next run has the same rule on the same
  line. One that cannot be matched is listed as renamed, never as fixed.
- **Findings may open again or appear.** An older run closed a finding when a changed
  setting hid it. The scanners also read more than they did: see "Fixed".
- **A Helm chart that lacks a dependency now makes checkov's stage a gap.** checkov had
  helm download it into the folder you scan. To have such a chart read, run
  `helm dependency build` on it yourself, in code you trust.
- **A baseline on GitHub has to be posted again** if it holds a renamed finding. Squawk
  says which. GitHub code scanning closes and reopens these alerts once.
- 0.19.0 leaves out a run made by this version, and its `verify` calls that run altered.
  Use one version on an evidence folder.

### Fixed

- **A scan writes nothing in the folder it reads.** For a Helm chart, checkov had helm
  write `Chart.lock` and `charts/` there.
- **A repository can no longer hide its history.** A changed `commit-graph` file took a
  commit out of what gitleaks reads, and the secret in it read as fixed. That file is not
  used any more. Each scan has git check the history, and a changed commit makes the
  stage a gap.
- **A secret typed in while merging is found**, and so is one in a file that replaced a
  link. gitleaks read neither.
- **A line in `.gitignore` no longer hides a file.** semgrep and osv-scanner left out an
  untracked file that it names, and what they had found there read as fixed.
- **checkov reads folders whose name starts with a dot.** It left them out and did not
  say so.
- **A changed setting no longer reads as a fix.** Limited to critical findings, trivy
  "fixed" ten that were high. Cut to 10 ports, nmap "fixed" an open one. A deleted semgrep
  rule "fixed" what it had found. Such a finding now stays open and names the setting, and
  Compare lists what changed.
- **A moved line no longer reads as a fix.** One comment above a finding closed it, opened
  a new one and restarted its deadline.
- **An API that answers 404 or 410 no longer closes a finding.** Started again without its
  test data, an API "fixed" the crashes it still had.
- **A decision no longer covers something else.** A risk accepted for one command covered
  whatever stood on that line later. One accepted for an open security group covered the
  next one in the same file. One on an example password covered the real password put in
  its place: a decision on a secret is asked for again when the value changes.
- **`prune` keeps what decisions and deadlines need** from a run it trims.
- A finding that was fixed and came back in a run with a gap was still "fixed" in the
  history. The run's own list showed it.
- A scanner that reported a named pipe in the scanned folder made the run wait for ever.
- A scanner that only reads files no longer gets the AWS, Azure, Google and GitHub logins
  in your environment.

### Added

- `squawk accept-settings`: accept that a scan looks for less, with a role and a reason.
  What it left out reads as "no longer checked", and never as fixed.
- Each run records the version of every scanner, and Compare shows when one changed.

## 0.19.0 — 2026-12-27

### Before you upgrade

- **API findings are counted per operation.** A check that fails on six operations was
  one finding and is now six. Triage still shows one row per check. The page of an older
  run lists more findings than the run counted, and says so.
- **Some findings have a new identity**: API checks, Security Hub controls on the
  account as a whole, and cloud resources that belong to a region. Older runs are read
  under the new names, so first-seen dates, deadlines and decisions carry over. No file
  of an older run is changed.
- **Some API findings open again.** An older run closed a finding when the API scanner did
  not report it. Such a finding is open until the next scan sends its saved request. If
  that passes and only one scan ever saw the finding, it stays open, and you can close it
  with `--disposition` and a reason. The open count of an API can go up.
- **Findings that a file in your code was hiding appear.** Such a file is
  `.gitleaks.toml`, `.gitleaksignore`, `.bandit`, `.semgrepignore`, `osv-scanner.toml`,
  `.checkov.yaml`, or one with a `trivy:ignore` comment. A repository whose
  `.semgrepignore` skips a large folder can gain many at once. To close one that is
  hidden on purpose, use `--disposition` with a reason. Such a scan runs twice, so it
  takes longer.
- **Some older decisions have to be made again.** Triage showed a cloud stage as one row,
  under the title of its first rule, and one mark decided every rule in it. Such a mark
  no longer counts. The Triage page says how many findings this reopens. A decision on a
  renamed finding also stops counting when the run it was made on is gone.
- **Findings that were hidden in other ways appear too**: in files over 1 MB (semgrep),
  under a `.gitattributes` line that calls a file binary (gitleaks), in a lock file that
  `.gitignore` names (osv-scanner), behind a `trivy:ignore` that follows other words in
  its comment, and in a folder named `.venv*` that git tracks. A scan of a repository with
  large data files can take longer, and a file semgrep gives up on is named.
- **A profile that gives semgrep `--max-target-bytes` has to drop it.** Squawk now passes
  that option, and semgrep refuses it twice.
- **Some findings of the login checks open again.** `authdast` and `authprobe` runs of older
  versions did not record which checks ran. A finding they closed is open until a run
  tests its place again.
- **A baseline on GitHub counts only when an owner, a member or a collaborator of the
  repository wrote it.** Sync names anyone else it left out.
- A baseline for these scanners that you posted to GitHub has to be generated and posted
  again. The Baselines page names each one.
- If you upload SARIF to GitHub, the alerts for these findings close and open again once.
- 0.15.1 to 0.18.0 refuse a run written by this version and say why. Do not point an
  older Squawk at the same evidence folder.

### Fixed

- **Scanning a repository no longer runs its code.** checkov reads a `.checkov.yaml` in
  the folder it scans, and that file can name a folder of Python checks to load. So a
  repository could run its own code as you, on the machine that scanned it. Up to 0.18.0
  this is true of the services that run checkov. It is no longer given that file. Until
  you upgrade, look for `.checkov.yaml` or `.checkov.yml` in code you do not trust
  before you scan it.
- **A scanned folder's `.git` can no longer run a program.** gitleaks and semgrep run
  git, and a `.git/config` can name programs that git runs. `git clone` does not carry the
  sender's file, but an archive or a copied folder does. Up to 0.18.0, scanning such a
  folder ran that program as you. trivy could do the same when the evidence folder was
  inside the scanned repository. Until you upgrade, do not scan an unpacked archive that has
  a `.git` folder you did not make.
- **An API that is busy or sends you to a login no longer closes a finding.** The
  saved request of an open finding was sent, the API answered 429 or a redirect, and the
  finding read as fixed. It stays open, with the reason. A scan in which operations
  answered 429 is a gap.
- **A login check that did not run no longer closes its finding.** With
  `SQUAWK_WEBAUTH_PATHS` not set, an open high finding read as fixed.
- **Five ways to hide a finding in the scanned code are closed.**
  They are listed above. Replaced git objects and grafts, which hid a secret in the
  history, are closed too.
- **An API's schema can no longer name a file on your machine or another host.** The
  scanner read the file and sent what was in it to the API. It now refuses, the scan is a
  gap, and the stage line names what the schema asked for.
- **A stranger can no longer supply your baseline.** Anyone who can open an issue on a
  public repository could post one that marked your findings as decided.
- **A named pipe in the scanned folder no longer hangs the scan.**
- **Half an answer from the AWS CLI is unreadable.** It was read as a short list.
- **The time a run took is right when the clock is set during it.**
- **SARIF files hold valid addresses.** A path with a space or a `#` is quoted, and a
  rule's help link is one address.
- **The setup guide says which hosts the scanned code can make a scanner contact.**
- **A file in the scanned code cannot hide or close a finding.** Six scanners obeyed one.
  The run named the file, and a finding it hid read as fixed. Each of them now runs a
  second time without it, and what the file hid is reported and marked. A finding that
  only a rule in the target's own file reports stays open when that rule changes or goes.
- **gitleaks no longer obeys the `.gitleaksignore` of the folder you start Squawk in.**
- **A `.semgrepignore` above the scanned folder counts too.** semgrep obeys it up to the
  top of the repository, and the run did not name it.
- **An API finding no longer reads as fixed by chance.** Schemathesis sends new random
  requests on every run, and Squawk called a finding fixed when they did not hit it. Of 7
  scans of an unchanged API, one found its SQL injection. Each scan now sends the saved
  request of every open finding it did not hit. A finding closes when that passes. If it
  fails, or cannot be tested, the finding stays open with its first date, and the pages,
  the report and SARIF say why. A failure that comes and goes with nothing changed is
  marked so, and no pass closes it.
- **An API scan with a broken phase is a gap.** Schemathesis can end a phase in an error
  and list none. The stage line also says how many operations answered only 401 or 403.
- **The shared report calls a finding fixed only when a scan could show it.** It counted
  any later run of the service, even one whose scanner had failed.
- **One more failing API operation no longer closes the finding.** A failing check was
  one finding, named after the whole list of operations it failed on. When the list
  changed, the finding read as fixed and a new one opened, with a new deadline and no
  decision. There is now one finding per operation.
- **A cloud finding is named with its region.** A function in one region and one with
  the same name in another were one finding. The second never showed as new, and a
  decision about the first covered both. Databases, APIs, container services, topics,
  queues, registries and Access Analyzer rows had the same fault.
- **A Security Hub control on the whole account is one finding per region.** GuardDuty
  off in two regions was one finding. A control that is the same in every region, such as
  the password policy, now shows once per region.
- **Cloud findings are grouped by rule.** Findings, Triage and Estate put every rule of
  a cloud stage in one row. Priority did too, and there the self-audit and garak were one
  row each as well. Notes made by hand were one row in Estate.

## 0.18.0 — 2026-12-26

### Before you upgrade

- If you ran `prune --apply` with an earlier version, check the due dates of
  findings that were open for more than a year. A run it removed cannot come back,
  so a date that moved stays moved.
- `prune` can keep more old runs than before, each without its raw output.
- More runs are a gap, so `run --strict` can exit 3 where it exited 0. The ones to
  expect: a shallow clone, as most CI checkouts make (fetch the whole history first);
  an account with more than 100 buckets or 1,000 Security Hub findings (raise
  `cloud_max_buckets` or `cloud_max_findings`); and an app that went down mid-scan.
- A run with AWS's `ViewOnlyAccess` now says unknown for CloudTrail. That policy may
  list trails and may not ask whether they are recording. `SecurityAudit` may do both.
- `--update` can exit non-zero where it exited 0, when an older copy of a scanner comes
  first on PATH. It names the copy to remove.
- A `SQUAWK_WEBAUTH_CHECKS` with a name that is not a check now stops `authdast`.
- Runs and reports you already have are not changed. If bandit found a password written
  over two lines, or one with a quote in it, its title there still shows some of it.

### Added

- **A file a scanner never reads can be accepted.** A Helm template or a broken
  fixture made `run --strict` exit 3 on every run. `squawk accept-file --target DIR`
  prints a block for each such file. Fill in who decided, an end date and the reason,
  and record it with `--from FILE`. It covers one file and one scanner. The run still
  names the file, and findings already recorded in it stay open. It ends on its date,
  or when the file changes. `squawk verify` checks the record, and when the record does
  not verify no acceptance counts.
- **Each release lists what is in it.** `squawk.cdx.json` is a software bill of materials
  (CycloneDX 1.6): every file in `squawk.pyz` with its SHA-256. It is attested like the
  app. A release now also runs every check on the tagged commit before it builds.
- **More checks on this repository.** Every pull request now gets a secret scan of the
  whole history, a CodeQL scan of the code, and the tests on macOS.

### Fixed

- **An app that goes down mid-scan no longer reads as a clean one.** nuclei,
  ZAP and Schemathesis each ended with a normal report when the app they were scanning
  died. The stage said `ok`, `--strict` passed, and open findings read as fixed. Squawk
  now asks the target whether it still answers after each stage, and a 502, 503 or 504
  from a proxy counts as no answer. It also reads each scanner's own word for having
  stopped early. Either one makes the stage a gap.
- **A cloud read that stopped at a limit is a gap.** A stage that ran out of time
  before the last region, or met more items than its setting allows, said "a FLOOR, not
  a total" and still read `ok`. With 100 newer buckets in the account, a public one was
  no longer read, and its finding was closed. The line names the setting to raise.
- **A shallow clone is a gap for gitleaks.** It reads the history that is there. In
  a clone of depth 1, a secret that had been removed from the files but not from the
  history was gone, and read as fixed. The line says to run `git fetch --unshallow`.
- **`verify` keeps reporting a ledger that was cut short.** When the newest line of
  the decisions, retention, checklist, watchlist or accepted-files record was removed,
  the first `verify` said so and the next one passed. A withdrawn acceptance was then
  in force again. It is now reported until the line is back. If it cannot come back,
  `squawk verify --accept-lost --reason TEXT` records who accepted that and why, and
  every later `verify` shows it.
- **A policy condition that also passes when its key is missing is no limit.** `StringEqualsIfExists`
  and `ForAllValues:` are true for a request that does not carry the key. AWS leaves
  the organization key out for an account that is in no organization. A role or a queue
  open to `*` behind such a test read as limited to your organization, and is open to
  anyone. It is now reported that way, unless a `Null` test requires the key or the key
  is one AWS always sends. An `aws:SourceArn` that matches any account's resource, such
  as `arn:aws:s3:::*`, no longer counts as naming one.
- **Every URL of a Lambda function is read.** A function can have one of its own
  and one for each alias. Only the first was read, so an alias open to the internet was
  not reported. The finding names it as `function:alias`.
- **A CloudTrail trail that was stopped is not on.** The list of trails does not say
  which of them are recording, so an account with every trail stopped read as covered.
  Squawk now asks each trail, and says unknown when it may not.
- **A profile that limits the cloud reads is shown.** With `cloud_inventory_budget = 2`
  every cloud stage stopped early, and the run said that no value differed from the
  built-in. The run, its page and `config show` now list each such setting.
- **`prune` keeps the last run in which a scanner answered.** When a target's newest run
  had failed and the one before it was past the drop age, `prune --apply` removed the
  only record of what was open. The findings came back later as new, with a new deadline.
- **`--update` checks the copy that a scan runs.** It put the pinned version in one
  folder and printed `ok` while an older copy, earlier on PATH, went on doing every scan.
  It now names that copy and counts the step as failed. It does not remove it.
- **The CodeQL check holds each accepted finding to its line of code.** It compared a
  count for each rule and file, so a new finding passed when an accepted one in the same
  file was fixed. A file that CodeQL could not read now fails the check as well.
- **A crafted file can no longer hang a scan.** The pattern that removes a password
  from a bandit title could take minutes on a string with many backslashes: 28 of
  them took 41 seconds, and each one more doubled it.
- **No part of a password is left in a title.** A bandit title kept the whole of a
  password written over two lines, and what followed a quote inside one.
- **A request cannot write its own line in the log.** A header folded over two lines
  put its second half in the log as a separate line, with any date and text the
  sender chose. Control characters are now written as escapes, such as `\n`.
- **Starting no longer waits for a name lookup.** Python's web server asks DNS for its
  own name when it opens. Where that is slow, `--daemon` said Squawk had not come up
  when it was still starting. On a macOS test machine it took 30 seconds.
- **Pruning no longer moves a finding's deadline.** `prune --apply` removed every
  run past the drop age. A finding's deadline is counted from the first run that
  reported it, so an overdue finding could get a new deadline. In one test it moved
  from May 2026 to June 2027. That first run is now kept, without its raw output,
  for as long as a later run still holds the finding.
- **One port that is not a web server no longer ends a recon.** A mail or SSH
  server on a port recon tried stopped the stage, and the web servers beside it were
  lost. They are now reported, and the stage line names the ports with no web server.
  If no open port is one, the stage is an error. A page that breaks off
  partway is now reported too.
- **A cookie flag counts in any case.** `authdast` reported a cookie sent with
  `httponly` in lower case as missing `HttpOnly`. Browsers accept it.
- **A misspelled name in `SQUAWK_WEBAUTH_CHECKS` is refused.** It was dropped, so
  fewer checks ran than you asked for. The message lists the names that exist, and no
  login is sent.
- **A file checkov could not open is named once, for what it is.** A Bicep,
  CloudFormation `.template` or Terraform `.tfvars` file was named only as not read in
  full, and a `.tf` file was named twice in the same line.
- **A run's age no longer depends on daylight time.** `prune` could act an hour
  early or late.

## 0.17.0 — 2026-12-25

### Before you upgrade

- A scan of the same code can show more findings. Ones that a comment such as
  `# nosec` used to hide are now reported, each marked with the comment. Record a
  decision on them in Triage.
- A target whose name also has a public address is now refused without
  `SQUAWK_DAST_ACK=1`.
- A scan with `authdast` can show findings it used to miss, on an app whose login
  page is over 8 KB.
- A profile that passes semgrep `--config auto` now stops it with an error. Use
  `p/default`, or add `--metrics=on` beside it.
- Scanner settings in your shell, `~/.syft.yaml` and `~/.grype.yaml` are no longer
  used. Put the ones you want in the profile's `extra_args`. `docs/SETUP.md` lists
  what is kept.
- A folder with files you cannot read now shows gaps, and `--strict` exits 3 for it.
- A target given as `.` or another relative path is now recorded by its full path,
  so its history starts again under that name.
- A file a scanner could not parse now makes that scanner's stage a gap, and
  `--strict` exits 3 for it. A Helm template, a Python 2 file or a broken test
  fixture does this in every run. Findings that an earlier version showed as fixed
  after a file broke may still be there.
- If you ran `authprobe` against an address without a port, and you do not trust
  whoever wrote that API's schema, replace the two test credentials. The schema
  could send them to another host.
- `authprobe` now needs two logins that work, on an API that shows an owner their
  own object. Anything less is a gap. It used to be `ok`.
- A live probe no longer uses the proxy in your shell. If a target can only be
  reached through one, the probe now fails to reach it.
- A run whose findings file is missing or damaged is no longer in the lists;
  History names it. A run that never finished no longer counts in a finding's
  history, so some findings shown as fixed can be open again.

### Added

- **`run --strict` tells a script when a scanner did not report.** `run` exits 0
  once the run is written, even when a scanner failed. With `--strict` it exits 3
  whenever the run says SQUAWK 7600. Without the option nothing changes.

### Fixed

- **A comment in the scanned code cannot hide a finding.** `gitleaks:allow`,
  `trufflehog:ignore`, `nosemgrep`, `# nosec`, `checkov:skip` and
  `hadolint ignore` each made the scanner drop one, and the run did not say so.
  It is now reported and marked. trivy has no option for this and no count: one
  comment took a Terraform file from 8 findings to 0. The run names the files
  whose `trivy:ignore` comments it obeyed.
- **The check that a target is private reads every address its name has.** It read
  one IPv4 address. A name with a private IPv4 address and a public IPv6 one
  passed, and a scanner may try IPv6 first. An IPv4 address written inside an
  IPv6 one is judged as the IPv4 it leads to.
- **`verify` notices when a run that overlapped another is deleted.** Runs were
  linked by start time, so nothing linked to one that started first and finished
  last. The next run to finish now links to any run nothing links to, older
  ones included.
- **An answer that was cut is not graded.** For `ai-probe`, Squawk read at most
  10 MB of an app's answer and passed on what it had as if it were all of it, and
  did the same when the app hung up partway. garak then judged half an answer. It
  now skips that one, the rest of the attacks still run, and the run says how many
  were not judged. `ai-cases` had the same fault with an app that hung up.
- **The web UI does not act on half a form.** A sign-off whose connection dropped
  partway was recorded without its note. It is refused, and so is any other form
  that stops. A client that goes quiet while sending is dropped after 30 seconds;
  it used to hold a thread until it left.
- **`authprobe` and `authdast` say when they did not read a whole answer.**
  `authprobe` looked for the other user's object in whatever part of an answer
  came, so an API that shows every object to everyone read as `ok` when its
  answers stopped early. A finding in the part that came still counts. Finding
  nothing there, or a page that never answered, is now a gap.
- **`authdast` compares whole pages.** It read 8 KB of a login page, so one that
  gives away which usernames exist after a long menu had no finding. It read
  128 KB of other pages, so two that differ after that were reported as a page
  open to anyone.
- **semgrep and trivy no longer report on the scan.** After each run semgrep sent
  its maker a lasting user id, the languages, how many findings there were and a
  hash of each rule that fired; trivy sent usage data. Both are now turned off.
  semgrep runs `p/default` in place of `auto`, which will not run with reporting
  off. On one repository both gave the same rules and the same 41 findings.
  `docs/SETUP.md` lists which hosts the scanners contact.
- **Your shell and your own scanner files cannot hide a finding.** With
  `TRIVY_SEVERITY=CRITICAL` set, trivy went from 17 findings to 0 and the run read
  `ok`. Settings for checkov, gitleaks, hadolint, syft and grype did the same, and
  so did a `trivy.yaml` in the folder Squawk was started from and a `~/.grype.yaml`.
  Scanners now run without them. checkov always reads `~/.checkov.yaml`, so the run
  names what it sets.
- **`--target .` scans the folder you are in.** semgrep runs from the run's own
  folder, so given `.` it scanned that and reported `ok` with 0 findings. Any other
  relative path stopped it with an error.
- **A file that could not be read is reported.** gitleaks skipped one and printed
  `no leaks found`. Each scanner that would have read it is now a gap, and the
  stage line names the path.
- **More than 500 Dockerfiles or workflow files is a gap.** hadolint and zizmor
  were given the first 500, and nothing said there were more.
- **A very deep folder does not stop a scan.** On Python 3.11 and older, one 1,500
  levels deep raised an error.
- **A file the scanner could not read in full is named, and is not a fix.** One line
  of broken syntax took a file's findings out of the run, the stage read `ok`, and
  the next comparison listed them as fixed. This held for bandit, checkov, semgrep,
  zizmor, trivy, syft, grype and osv-scanner. The stage is now a gap that names the
  file. bandit, semgrep and zizmor judge each file on its own, so what they say of
  the other files still counts, and only findings in that file are held.
- **`authprobe` stays on its target.** A path in the target's own schema that did
  not start with `/` changed the host, and both test tokens went there.
- **`authprobe` proves it could have seen the flaw.** With one login run out, or an
  API that does not show the value the probe wrote, it read as `ok` with 0 findings
  over an API open to everyone. Each owner now reads its own object first.
- **A live probe talks to the target itself.** With `http_proxy` set, logins, tokens
  and requests went to the proxy, and its answers were read as the target's. The
  run names the variable it did not use.
- **`authdast` does not count a check that could not judge.** Its test for telling
  usernames apart sent the login without the form's hidden token, so every try was
  turned away alike. It now sends the whole form. The session-key check says when
  there is no Flask cookie to test, or when your key file could not be read.
- **A full disk does not read as everything fixed.** A run that stopped while it
  wrote its evidence showed every finding as fixed, and as back in the next run.
  Evidence is now written whole or not at all, and a run that did not finish says
  nothing about any finding.
- **A damaged run does not read as clean.** A cut-off findings file was shown as "a
  clean result". History now names the run and what is wrong with it.
- **A combined finding is not fixed because one of its scanners fell short.**
- **`skillaudit` says what it passed over.** A config with a comment in it, one in
  VS Code's form and one in a folder it could not open were left out unsaid. It
  now reads VS Code's, and the other two are a gap.
- **semgrep's own exclusions are on the stage line.** It leaves out files over its
  size limit and folders such as `tests/`. The count of those was always 0.
- **An `osv-scanner.toml` in the scanned tree is named.** It can switch off every
  advisory for a package, and osv-scanner does not say so. In a small test two of
  14 findings went.
- **osv-scanner without a network is a gap.** With its database at hand and the
  lookup of a manifest's indirect packages failing, those packages were left out
  and the stage read `ok`.
- **git variables in your shell cannot point a scan elsewhere.** Started from a git
  hook, gitleaks could read another repository in place of the target.
- **A file name that is not UTF-8 does not end the run.** One lost every finding.
- **A stopped scanner takes its workers with it.** One that ignored the stop signal,
  or outlived the scanner, went on scanning after the run said it had stopped.
- **A workflow file with a space in its name is counted as read.**

## 0.16.0 — 2026-12-24

### Before you upgrade

- **A scan that did not finish is now a gap.** A scanner that ran out of time, or
  failed after its first finding, used to read as complete. Findings that an
  earlier version showed as fixed after such a run may still be there, so scan
  those targets again.
- If you ran `authprobe` or `authdast` against a target that redirects to another
  host, that host got the requests, and from `authprobe` the bearer token too.
  Replace those test credentials.
- `cveprobe` and `ai-probe` now refuse some settings that would let a scan leave
  its target: `proxy`, `follow-redirects` and `follow-host-redirects` in
  nuclei's `config.yaml`, a proxy in nuclei's `extra_args`, and a garak
  configuration that names another host. `activeprobe` refuses a `--hook` in
  ZAP's `extra_args`. Each refusal names the setting.
- Look again at garak decisions made in Triage. Every garak finding shared one
  row, and a decision on it was recorded for all of them.

### Added

- **`ai-cases` runs your own attack cases at a running AI app, with promptfoo.**
  `SQUAWK_AI_CASES` names a JSON list in promptfoo's `tests` format; with none
  set, five general cases run. Each case ends as held, failed or not tested,
  and a run with any case not tested is a gap. promptfoo 0.128.0 counts an
  HTTP 500, an empty answer, a number and an object as a pass, and follows a
  redirect to another host. So Squawk sends each case itself, through a relay
  on 127.0.0.1 that promptfoo is pointed at, follows no redirect, and counts a
  case only when it saw the app answer in text. Only text checks made on this
  machine run. A check that runs code, opens a file or asks a hosted model is
  refused before anything is sent. promptfoo never gets the endpoint's key.
  `docs/SETUP.md` has the steps.

### Fixed

- **A scan that was cut short never reads as clean.** One that timed out, or
  failed after its first finding, is a gap that keeps what it found, and the
  next comparison does not call the rest fixed. The run records the exit code.
- **`authprobe` and `authdast` stay on their target.** Both followed a redirect to
  any host; `authprobe` sent its bearer token along, and `authdast` could report
  the other host's page as the target's.
- **A check that was not made is not counted.** `authprobe` and `authdast` name
  each one and why. `ai-probe` is a gap when garak could judge no answer, and
  says how many it could not judge. `cveprobe` is a gap when no request worked.
- **A config file in the scanned tree cannot hide findings unseen.** A
  `.gitleaks.toml`, `.gitleaksignore`, `.bandit`, `.checkov.yaml` or
  `.semgrepignore` in the tree can switch findings off. The run now names the
  file. Comments in the code, such as `# nosec`, still work and are not named.
- **`apiprobe` does not run when it could not see where the schema leads.** A slow
  answer or a padded address got past the check.
- **No scanner is handed Squawk's own logins and keys.** The test credentials for
  `authprobe` and `authdast`, the NVD key and the AI endpoint's key were in the
  environment of every program Squawk started. Only garak gets the endpoint's
  key now, because it sends it.
- **Another site cannot frame the web UI**, so a click there cannot start a scan.
- **`authprobe` works against more APIs.** It stopped reading the schema at 8 KB
  and called the rest invalid; it now reads 8 MB. It can test an API where the
  caller names the object, and it counts every test object it left behind.
- **`activeprobe` and `cveprobe` no longer attack a host the target redirects
  to.** The check that a target is private, or acknowledged, sees only the
  address you type. ZAP 2.17.1's active scanner followed a redirect and sent
  path-traversal and script payloads to a second host; nuclei 3.11.1 sent it 77
  requests of 159. Both now run through a gate on 127.0.0.1 that connects to
  the target's address and no other. What it refused is on the stage line and
  in the manifest, by host. ZAP's crawl is not held, because a page has to load
  its scripts to be crawled; the attack does not start unless the gate confirms
  it carried the crawl.
- **`cveprobe` has two stages.** The templates that make a web request go
  through the gate. The 118 of 5,279 that speak another protocol go straight to
  the target with redirects off, because nuclei sends no UDP through a proxy
  and three templates stopped without an error behind one.
- **`ai-probe` no longer sends attacks to a host the target redirects to.**
  garak 0.17.1 sent eight attacks of eight to the second host, and that host's
  answers were scored as the target's. garak now talks to a relay that follows
  no redirect. A redirect is reported, and the run is not clean.
- **`apiprobe` does not run when the schema redirects to another host.** The
  schema decides what the target is sent.
- **Each garak probe is its own row** in Findings, Triage and Estate. No
  identity changed, so earlier decisions still apply.
- **`squawk help` no longer says there are thirteen services.** It says "every
  service".

### Changed

- **The web UI's code is split into one module per page**, in `squawk/web/`,
  with its stylesheet and scripts as files in `squawk/static/`. On 261
  pages rendered before and after, the HTML and the styles are the same and
  every script parses to the same program.

## 0.15.3 — 2026-12-22

### Added

- **A release can be checked back to the workflow that built it.** `squawk.pyz`
  had a checksum published beside it, which shows a download is whole and not
  where it came from. The release workflow now signs a build provenance
  attestation for the file, and publishes nothing unless that attestation
  verifies and a copy with one byte changed fails. `gh attestation verify`
  checks a download; `docs/SETUP.md` has the command.

## 0.15.2 — 2026-12-21

### Fixed

- **A ZAP finding shows every distinct evidence.** ZAP reports one finding per
  page, rule and parameter, which Squawk keeps as one finding, but it kept
  only the first instance's evidence. A page with three tags missing an
  integrity attribute showed one, so a reader fixed one of three. The finding
  now lists each distinct evidence, one per line; past ten the rest are
  counted, with a pointer to the run's raw report.
- **A package version is no longer masked as an email address.** The address
  mask took `name@1.2.3` for an address, so evidence such as a CDN link read
  `kit@5.3.2` as `k**@***.2` in the full report and the share copy, hiding the
  version a reader checks against an advisory. A version after the `@` (digits
  with at most two dots, an optional `v`) is left alone; addresses and
  `user@host` logins are still masked.
- **A failed ZAP run says why.** ZAP's stderr says only "Failed to access
  summary file", whatever went wrong. Its reason is on stdout, under
  "Automation plan failures:" (a page that redirects to a name that does not
  resolve, for one). The stage's detail now leads with that reason.
- **The scan page says how a run joins an engagement.** A run started from the
  web UI carries no engagement tag, and two such runs sat Unassigned, outside
  their engagement's report, with nothing on the page to say so. The page now
  says a run started there joins an engagement only through `squawk
  engagements assign NAME PATTERN`, and that `--session NAME` tags a run from
  the command line.
- **A Ctrl-C says what the stopped run kept, or that it kept nothing.** The
  stop line said the run held "what it did before the stop" even when the
  scanner had written nothing: ZAP prints nothing until it ends. It now names
  the files the scanner wrote, or says the run holds no record of what was
  sent to the target.
- **A host ZAP lists twice is counted once.** When ZAP's report held two
  identical rows for one outside host, the line counted and named it twice.

## 0.15.1 — 2026-12-20

### Fixed

- **A report no longer calls unchecked evidence `ok`.** Both reports, the
  Markdown and the share copy (its header and its integrity section, and the
  web page's), printed the last `squawk verify` result as it stood, with no
  date, whatever runs that verify had covered: an engagement whose every run
  was written after the last verify read `ok`. The line now judges the runs
  in the report: `not verified` when any was written after the verify,
  `failed` or `unverifiable` when one covered run did not check out, `ok`
  only when every run was covered and verified. It names when the verify
  ran and the runs it did not cover. The sentence under it no longer says the
  evidence has not changed; it says what `squawk verify` checks.
- **Every folder in a run is owner-only once it is sealed.** Sealing made
  each file 0400 and left folders as the umask made them, so under `umask
  002` a note's run folder, its attachments folder, and the cache folders a
  scanner leaves in `raw/` (schemathesis's `.hypothesis`) were
  `drwxrwxr-x`, which doctor's instrument check reports as a high gap. A
  sealed run's folders, its own included, are now 0700.
- **A Ctrl-C on a CLI run ends in one line, not a traceback.** One Ctrl-C
  printed a full Python traceback and two printed two chained ones, so a stop
  the engine had recorded right (aborted, session kept, scanner and container
  gone) read as a crash.
  `squawk run` now prints one line on stderr and exits 130. The line is read
  from the run's own manifest: it says the run is recorded as aborted only
  when it is, and says so when the record could not be written. `squawk.log`
  now also says whether a stopped scanner's container was stopped, which was
  a `docker ps` by hand.
- **Two note attachments with the same file name are refused.** Every
  attachment is copied into one folder under its own name, so `a/shot.png`
  then `b/shot.png` kept only the second, and the note recorded the first
  one's hash for a file no longer there. `squawk note` now refuses before
  the editor opens and writes nothing; the engine refuses too, before a run
  is claimed.
- **The systemd unit quotes its arguments.** `install-service` wrote
  `ExecStart=` with the paths bare, so an evidence folder with a space was
  split in two, `%d` in it became the credentials folder, and `$HOME` was
  expanded when the service started. Each argument is now quoted, with
  `%` and `$` doubled, and a test has systemd read the line back.
- **An image target that starts with `-` is refused.** The target goes to
  trivy, syft and dockle as a positional argument, so `--target=--help`
  was read as their option and recorded a run of four help texts.
  The command line and the web UI now refuse it before anything runs; the
  web UI also refuses a path on this machine, as the command line did.
- **gitleaks is pinned, and a version that is not one says so.** gitleaks
  came from the OS package at whatever version that was, and Debian's
  build answers `gitleaks version` with "version is set by build
  process", which doctor showed as the version. It is now a
  release row in `install-tools.sh` at 8.30.1, checked by sha256, and
  `--update` moves an OS copy to the pin. Doctor and the install
  inventory show a version line with no number in it as "version not
  reported". A test fails when a scanner the registry runs is neither
  pinned nor named with the reason it is not.
- **The commands Squawk prints for itself run this copy.** Doctor said
  `python3 squawk.py --run selfaudit` on a zipapp install, where there is
  no squawk.py; eight more strings in the server, the
  installer, the self-audit and the web UI were written the same way.
  Each now names the file that runs this copy, the `.pyz` or `squawk.py`,
  by its absolute path. A structure test refuses a command for Squawk
  written out by hand.
- **Every line a run logs names the run.** GAP and DRIFT lines carried no
  run id, and the web UI runs scans on threads, so two runs' lines mixed in
  `squawk.log` with nothing to tell them apart. The run id is now
  bound once when a run starts, and every line the run writes begins
  `run=<run id>`.
- **A run in a newer format is not read as this one.** Manifests and
  digests record `schema_version`, and nothing read it: a run whose
  manifest said schema 7 was listed as a normal run. A newer
  version, or one that is not a whole number, is now named as unreadable
  with the reason, and `verify` calls such a digest unverifiable. A run
  from before the field is read as version 1.
- **The install summary survives a record it cannot read.** The
  installer's facts file is read after the install has run; a line that
  was JSON but not an object crashed the summary there, and a file that
  could not be read looked like nothing was downloaded. Both are now
  notes, printed under their own heading and kept in `install.json`.
- **The installer's last line names a command that runs.** `install-tools.sh`
  ended with `python3 squawk.py --doctor`, which a zipapp install
  has no file for. Squawk now passes its own command, and the script run
  by hand names the `squawk.py` beside it by its full path.

## 0.15.0 — 2026-12-19

A hardening release. Two reviews of the code before it, and what they
found, fixed: script injection on the Triage page, a scanner that
exits 0 without a report read as clean, a backdated run that verify
passed. The installer now pins every scanner it fetches, and every build
names the commit it came from.

### Added

- **Every build names the commit it came from.** A UI running a release and a
  CLI running a later checkout both printed the same version. `--version`, the
  UI sidebar, `/healthz`, the service's start line and each run's
  `started.json` and `manifest.json` (`made_by`) now carry the build: the
  zipapp's `BUILD` file, or git for a checkout (marked `-modified` when the
  package has uncommitted changes), or "unknown (why)", never blank.
- **A README table of every `SQUAWK_*` setting**, with whether the old
  `TOWER_` spelling is also read, whether it is a secret, and what it does. A
  test reads the source, including names built from a prefix that a search
  never finds, and fails on a setting missing from the table or a row nothing
  reads.

### Fixed

- **The installer pins every scanner it fetches.** syft, grype, trivy and
  trufflehog came from install scripts on each vendor's main branch, run as
  root; hadolint, osv-scanner, dockle and nuclei from each project's latest
  release; the pipx scanners at whatever was newest; ZAP by its `stable`
  tag. A table at the top of `install-tools.sh` now pins each release tool's
  version and the sha256 of its asset on four platforms, each pipx scanner's
  version, and the ZAP image by digest, which the DAST stage runs. A
  download that does not match its pin is refused. `--install` names a tool
  present at another version; `--update` moves it to the pin. CONTRIBUTING.md
  says how a pin moves.
- **Scanned text can no longer run as script on the Triage page.** The page
  put findings into a `<script>` block as JSON, which leaves `</script>` as
  written, so a scanned file named `x</script><img src=x onerror=...>.env`
  ran script on the Squawk origin, which can record decisions and start
  runs. Every JSON in a script block now escapes `<`, `>`, `&`, U+2028 and
  U+2029, and the page's own escaping covers all five HTML characters.
- **A scanner that exits 0 and writes nothing is an error.** It read "ok, 0
  finding(s)", SARIF said the run succeeded and the CLI said "No squawk".
  Every scanner with a report format writes a document on a clean run;
  trufflehog and nuclei write JSON Lines, empty when clean, but log on
  stderr, so for those two only silence on both streams is the error.
- **verify fails a run written behind one it already saw.** A run added
  after a verify, with an older id and a digest linked to the run before
  it, passed with a note. Squawk cannot write a run there, since run ids are
  start times and an unfinished run is listed from its start. It is now
  `chain broken`, exit 1, on that verify and every one after; the detail
  also names a clock that was behind, which looks the same.
- **A scanner that fails no longer reads as clean because it printed a
  report.** A non-zero exit was an error only when stdout was empty, so a
  well-formed empty report with a failing exit read "ok, 0 finding(s)"
  (semgrep 7, gitleaks 1, trivy 2). A non-zero exit with no findings is now an
  error that names the code and the first line of stderr, unless the code is
  one the tool uses to say it found something (bandit 1, checkov 1,
  osv-scanner 1, schemathesis 1, zap 1 and 2).
- **A tampered run stays tampered across verifies.** Each verify's record
  took every run's digest as it stood, so a rewritten digest became the new
  baseline, and a removed digest or a deleted run left the record: one verify
  raised the alarm and the next said ok. The first digest recorded for a run
  now stays. A removed digest that a previous verify recorded reads
  "altered", exit 1, not "unverifiable".
- **A second Ctrl-C no longer leaves the scanner running.** The second
  interrupt landed in the cleanup's grace wait and ended it before the kill,
  so a ZAP container went on scanning under a run already recorded as
  stopped. The interrupt now cuts the wait short, the process group is
  killed, and the container is stopped by name.
- **A stopped run keeps what the scanner printed.** The output was dropped
  with the interrupt. It is now written to `raw/` as `<tool>.err` and
  `<tool>.partial` (never as the report, so nothing reads a cut-off report as
  a whole one) and sealed with the run.
- **A stopped run stays in its engagement, and both reports say it
  stopped.** A run stopped with Ctrl-C belonged to no session and was left out
  of the session report without a word. Both reports now list each stopped
  run, when and why it stopped, and that what it would have found is not in
  the report.
- **Recon follows a redirect only on the target's own host**, and names where
  one it did not follow points. The scope check ran once, on the target typed,
  so a target answering 302 to another host had the path probes sent there.
- **A ZAP run names the hosts outside the target that its browser reached**
  while crawling, with ZAP's endpoint count for each.
- **ZAP counts each finding once.** One page listed with and without a
  trailing slash made two findings with one identity; every URL is now kept
  on the one finding. liveprobe says that ZAP's passive results vary between
  runs.
- **Two cloud reads can no longer start at once.** The one-read-at-a-time
  check and the job start were separate steps on a threaded server; they are
  now one step under a lock. Finished jobs past the newest 200 leave memory,
  with a log line, and a job page that is gone says where its run is.
- **A run whose manifest cannot be read is named** on History and counted in
  `/healthz` (`runs_unreadable`). Before, it was counted in the top bar and
  missing from every page; a store holding only such runs showed "No history
  yet", and a manifest holding a list crashed every page that lists runs.
- **A `/findings` render no longer starts two processes.** The vulnerability
  database ages are reused for up to five minutes when read with the same
  tool binaries; `doctor` and the installer still read fresh.
- **doctor shows syft's and grype's version**, not their "Application:" row.
- **The update record says which Python each pipx venv runs**, asked of the
  venv, not the version it was created with.
- **A browser that drops the connection is not logged as a crash**, and
  every refused run logs why it was refused.
- **A probe target that is not http or https is refused.** The target check
  looks at the host only, so a `file:` URL on a loopback host passed it.
  urllib opens `file:` URLs: given `file://127.0.0.1/etc/hostname`, the
  probes' request functions read the local file, and two of them returned
  its text. Recon was spared only because it adds a port, which urllib
  refuses for `file:`; a `file:` login URL on the target's host reached the
  authenticated probe's request function. Every probe request now
  refuses a URL that is not http(s), and the recon, authorization and
  authenticated probes report such a target as an error that says why.
- **The probe stage lines say "TLS not verified".** The probes accept any
  certificate, because test targets carry self-signed ones, and nothing said
  so: a probe at a real host would accept a forged certificate silently. A
  run that sent an https request now records `"tls": "not verified"`, and the
  recon, authorization and authenticated probe stage lines print it.
- **Feeds are fetched over https only**, and `squawk status` opens only the
  server's own `http://` URL from its pid file.
- **Six ways a workflow's identity could read as absent (false cleans)**, in
  the workflow scan's three checks: the OIDC grant, the cloud-credential
  action, and the self-hosted runner. A quoted `"write-all"` or `'write'` was
  not read as a grant. A credential action in a flow-style step, and a grant
  inside a flow-style job, were not seen; the scan does not read into flow
  collections, so it now says it cannot tell. A matrix `include:` written
  with its `- ` items at the key's own indent lost its entries, and an
  `include:` entry the scan could not read was dropped without a word, so a
  self-hosted matrix could read as hosted. A `:` inside a plain value in a
  flow map (`with: {token: aa:"}`) was read as a key's colon, so the `"`
  after it opened a quote and every line up to the next `"` was skipped, the
  grant with them.
- **A called workflow beside a hosted job read as no self-hosted runner.** A
  called workflow picks its own runner, so the answer is now "can't tell", as
  the documentation already said.
- **An action input or variable named `permissions` or `uses`** was read as a
  grant or a credential action. Keys under `with:` and `env:` are now skipped.
- A runner group written as a flow map with quoted keys now reads its labels.

- **The Reports page fits its card at 1000 px.** With a session listed, the
  table was 94 px wider than its card at 1000 px, because each report cell held
  two buttons side by side and the two long headers could not wrap. The View
  and PDF buttons now stack in a narrow column, and those two headers wrap.

### Checks

- **A function-length ceiling.** A structure test lists every function over
  80 lines with its length; a listed one may not grow, an unlisted one may not
  pass 80, and a shrink lowers the number in the same change.
- **A subprocess call outside `squawk/proc.py` fails lint and a test.** The
  `S603`/`S607` exception covered the whole package (a glob's `*` crosses
  directories); each path is now named, and the three direct calls elsewhere
  carry a one-line reason.
- **One name, one definition.** Three names were exported by two modules each,
  so `squawk.X` was whichever loaded last; a test now fails on any name in two
  modules' `__all__`.
- **CONTRIBUTING's gate block is held to `ci.yml`.** A test parses the workflow
  and fails when the block and the 3.11 steps differ in a command or a pin.
- **The process code is its own module, `squawk/proc.py`**: running a
  scanner, tracking the children Squawk started, stopping them and their
  containers, and the environment each child gets. `core.py` keeps the
  finding model and does no process I/O; a test fails on any import or call
  there that starts or signals a process. Modules import the moved names from
  `squawk.proc`; `squawk.run_cmd` and the rest still resolve through the
  package.
- **A test patch must land where the name is read.** A patch on a module that
  holds a name but never reads it changes nothing, and the test runs the real
  program. A test now fails on any such patch.
- **CI prints coverage per module.** The 3.11 job runs the suite under
  `pytest-cov` (pinned, test-only, like the YAML oracle's packages) and prints
  each module's covered share with the lines no test reached. It is a report,
  not a gate: a test fails if a threshold is ever set. The CONTRIBUTING gate
  prints the same table.
- **The URL and TLS lint rules apply everywhere but the probes.** ruff's
  `S310` (URL open) and `S323` (unverified TLS context) were off for every
  module; they are now excepted for `squawk/probes.py` alone. The tests and
  three `dev/` checks are excepted from `S310` by name, so a new file that
  opens URLs is linted. A planted unverified context in `feeds.py` and a bare
  `urlopen` in `engine.py` each fail ruff.
- **`dev/live-check.py` and `dev/smoke-test.sh` run in CI.** `CONTRIBUTING.md`
  said they did, and gave paths that did not exist. live-check had been
  failing since the report routes arrived: it fetched `/report`, `/report.csv`
  and `/report.pdf` with no session and expected 200, where the right answer
  is a 404 refusal. Now the bare routes must refuse, and every report link the
  Reports page renders for a session must answer 200, the PDFs included.
  `--runs N` tags its runs with a session so those links exist.
- **The baseline parser has tests.** `parse_baseline_text` reads the identity
  sets posted to a scan-report issue, and a set read short and called whole
  would hide live findings. The new tests build the posted text with the
  producer, then damage it: cut at every character, a comment cut short in
  the middle of a split set, a part missing, an identity changed, the hash
  row or the identity block missing, nothing posted. None of these may come
  back usable. Each of the parser's guards was removed in turn, and each
  removal fails a test.
- **The workflow scan is checked against a real YAML parser.** Squawk reads
  workflow files with a targeted text scan, because it is standard library
  only. `tests/test_yaml_oracle.py` generates workflows in the styles real
  files use, gives the same bytes to the scan and to PyYAML, and fails when
  the scan's answer contradicts the parser's, or when it gives up on a file
  the parser reads plainly. That test found every item under Fixed above.
  PyYAML and Hypothesis are installed for the tests only (pinned in CI and in
  `CONTRIBUTING.md`); nothing in `squawk/` imports them.

## 0.14.1 — 2026-12-15

A fix release for a false clean in the workflow scan.

### Fixed

- **An apostrophe inside a plain value no longer hides the rest of a
  workflow.** A `'` in `description: The build's name` was read as the start of
  a quoted string that never closed. Every line after it went unread, and a
  workflow that grants `id-token: write`, uses a cloud-credential action or runs
  on a self-hosted runner was reported `none`: a false clean. A quote now opens
  only where a YAML scalar can start. A quoted string still open at the end of
  the file makes the workflow `unresolved` (`unclosed-quote`) and the inventory
  `unknown`, never a clean `none`.

## 0.14.0 — 2026-12-15

Two more things the asset inventory records about a GitHub Actions workflow:
the cloud/CI identity it can obtain, and whether it runs on a self-hosted
runner. Both are inventoried as what EXISTS, kept apart from any finding about
whether they are safe.

### A workflow's identity: tokens and roles

- **A workflow that can obtain cloud credentials is a `pipeline-identity`.**
  Two capabilities are read: a workflow that mints an OpenID Connect token —
  `id-token: write` under `permissions:`, or `permissions: write-all` — and one
  that assumes a cloud role through a credential action
  (`aws-actions/configure-aws-credentials`, `azure/login`,
  `google-github-actions/auth`). Either makes the workflow a
  `pipeline-identity` asset at its path, carrying how the identity is granted
  and whether the workflow is one GitHub actually schedules. The common
  OIDC→cloud workflow — both an `id-token: write` permission and a
  `configure-aws-credentials` step — reads as the one identity it is.

### A workflow's runner

- **A job that `runs-on: self-hosted` is a `runner`.** A self-hosted runner is
  infrastructure the operator owns and a known attack surface when a public or
  fork-triggered workflow reaches it, so it is inventoried as its own asset. A
  GitHub-hosted runner is matched by its published name, not a prefix, so a
  custom label such as `ubuntu-gpu` is never assumed hosted.

### Honest to the byte, with no YAML parser

- **Three states, never a false clean.** squawk carries no YAML parser (it must
  run on a bare machine's Python), so these are targeted text scans — and a
  text scan can be fooled. Each reports three states: the grant is **declared**,
  it is genuinely **absent**, or the file holds a construct the scan cannot
  read (an anchor, a tag, a flow-style job, an expression, a runner label it
  does not know) and is **unresolved**. A capability the scan cannot rule out is
  never reported as absent: the file is listed `unresolved` and the inventory
  reads `unknown`, so a grant hidden in an unusual spelling cannot pass as a
  clean bill. A `runs-on: ${{ matrix.os }}` is resolved against the job's
  literal matrix so the common build matrix is not left `unknown`.
- **What examined means, stated.** zizmor examines these assets — the grant's
  placement and breadth, and that a self-hosted runner is used — and each
  asset's row says what that did and did not cover: what trusts a token, and
  how a runner is scoped, live off the tree and are not checked. When zizmor
  flags a self-hosted runner the text scan did not list, the inventory says so
  rather than read clean.

## 0.13.0 — 2026-12-10

The first public release since 0.12.0; it includes everything below.

### The scan page starts from a target

- **Point at a target, see only the probes that fit.** The scan launcher drew
  all five groups and eighteen service tiles at once. A **Point at a target**
  box now takes a URL, an IP, or a path, classifies it to a scope (a URL or
  bare IP → a live target, a path → source code, a 12-digit id → AWS), and
  shows only that group with the value pre-filled. An empty or ambiguous target
  shows every group with a note, so the filter can never hide the tile you
  wanted.
- **Tiles are grouped and labelled.** Each service sits under a heading for
  what you point it at, with a one-line plain subtitle and its full "not
  covered" note folded behind a disclosure, so the page is readable rather than
  a wall.

### Recon finds a target's services with nmap

- **Recon runs nmap first** — a no-root TCP connect scan of the common ports
  with service and version detection — and takes its web probe's ports from
  what nmap found. Each open port is a finding with its service, version and
  CPE names and the one-port command that reproduces it, and the ports scanned
  are the denominator. A url service given a bare host completes it to
  `http://` rather than failing mid-run.

### An asset inventory: what exists, kept apart from what was checked

- **A run records the assets in the tree it scanned** — for now, the GitHub
  Actions workflows and action definitions — as a sealed `assets.json` beside
  its other evidence, covered by the same tamper-evident digest as everything
  else. The record carries a completeness state, so a tree that could not be
  fully read, or one truncated at a limit, is never read as a clean empty tree;
  a workflow is told from an action, and each workflow is marked by whether it
  sits in the root `.github/workflows/` that actually runs. A scan of a target
  that is not a local tree (a URL, an image) records no inventory.

## 0.12.0 — 2026-11-20

The first public release since 0.10.0; it includes everything below.

### nuclei, a known-vulnerability probe

- **`cveprobe` runs ProjectDiscovery's nuclei** against a running web app,
  behind the same private-target rail as the other DAST services. Only the
  `cve`, `misconfig` and `exposure` template tags, never `dos`, `fuzz` or
  `intrusive`; medium severity and up; no code, headless or fuzzing templates
  (switched off explicitly on the command line), nothing sent to an
  interaction server, no cloud upload. A nuclei configuration that turns any
  of those on is refused, with the key named.
- **The run states what it sent**: templates loaded, requests, errors and
  matches, from nuclei's own final stats line. What nuclei's own configuration
  and its `.nuclei-ignore` leave out is printed on the stage line and listed
  by `doctor`.
- **A finding says where, how serious and how to reproduce it**: the full URL,
  the template's CWE and CVSS score, the exact request nuclei sent, and the
  template's public page. A CVE template's finding is read as its CVE, so KEV,
  EPSS and the watchlist apply. Anything a template extracted (exposure
  templates can extract secrets) is withheld from the evidence; only a count
  is kept.
- **`install-tools.sh` installs nuclei** from its release zip, checked against
  the release's checksums, and fetches its templates.

### Reports and exports

- **The engineer report** lists each finding once with how often it was seen,
  and carries CWE, CVSS, references and a reproduction step for every scanner
  that supplies them.
- **SARIF** gives a web finding its full URL rather than a path a
  code-scanning tool would read as a repository file.

### Threat intel: a watchlist, the estate by weakness, and ATT&CK techniques

- **A CVE watchlist.** `squawk watch add CVE --reason TEXT`, `squawk watch
  remove CVE` and `squawk watch` keep a list of CVEs to flag whenever they
  appear. Each change is an append-only, chained line in the evidence root;
  `verify` checks the chain, and an edited line makes the verdict `failed`. The
  Intel page shows each watched CVE and the targets it is present in, or "not
  in what you have scanned" ("in this scope" under a filter). A bad id exits 2
  and writes nothing; a damaged line is reported wherever the list is read.
- **The estate by weakness.** The Intel page counts every CWE the live
  findings name, with MITRE's name and abstraction level for each, out of
  every finding, so a scanner that names none shows as a gap. A CWE comes from
  the finding itself (ZAP, Bandit, Semgrep) or, for a CVE, from its cached NVD
  record. `squawk feeds` now fetches MITRE's CWE catalogue with its URL, size
  and sha256.
- **ATT&CK techniques, derived and labelled.** `squawk feeds --attack`
  (opt-in, about 55 MB) fetches MITRE's CAPEC catalogue and Enterprise ATT&CK.
  Techniques are derived CWE to CAPEC to ATT&CK from MITRE's own links and the
  page says so: a row is MITRE's statement that the weakness is used in that
  technique, not an observed attack. Only Base and Variant CWEs are followed,
  because a Pillar such as CWE-693 maps to everything. Every finding is
  accounted for (derived, no CWE, only broad CWEs, no route in MITRE's data,
  or a CWE the catalogue does not list), and a technique ATT&CK has revoked or
  deprecated is named, never counted.
- **The conformance test for chained files** now finds every function that
  writes one and fails on any that `verify` does not walk.

### The clock wall is five clocks, one row

- **UTC, Los Angeles, Chicago, New York and London**, down from fifteen, plus
  the server's zone and the reader's when either is not one of them. Each clock
  has its own width, so a wide screen keeps them together, and the sticky
  offset below the strip follows its drawn height when it wraps.

## 0.10.0 — 2026-10-27

### Engagements, a pre-handover checklist, and reports you can hand over

- **Engagements.** The web UI groups the estate by engagement and scopes each
  page to one; an `engagements.json` maps targets to an engagement by glob
  without re-scanning. Remove an engagement (the runs stay, read as
  `Unassigned`) and hide a report (the runs stay) from the UI.
- **A pre-handover checklist.** A per-engagement manual-review signoff (OWASP
  WSTG / ASVS by default, overridable with `checklist.md`). Each tick is a
  sealed, chained ledger line that `verify` now checks, and "ready to hand over"
  turns green only when every item is `pass` or `N/A`.
- **Handover reports.** `report --share` writes an executive and an engineer
  report (Markdown, HTML, PDF), redacted at render time, the reviewer's findings
  and attacker abilities first, each image summarised by what it exposes. Every
  report carries remediation deadlines, and a sealed decision can close a finding.
- **A grep backup** for the checklist: a manual-review sweep grouped by the
  checklist's coverage areas, cross-language, high recall — a corroboration of
  the scanners and a lead where they are blind.

### Authenticated DAST, and more scanners

- **`authdast`** logs in to a running web app and tests the authenticated
  surface — including a login behind a per-request CSRF token (DVWA's
  `user_token`, Rails' `authenticity_token`, a Flask-WTF `csrf_token`).
  Credentials come from the environment, never argv, and the session is never
  written to disk.
- **An object-authorization (BOLA) probe**, **schemathesis** against a running
  API's OpenAPI schema, and **zizmor** for GitHub Actions workflows.
- **hadolint, trufflehog, dockle and osv-scanner** added through the registry,
  each with its own coverage denominator (or a stated reason it has none).
- **Headless count lines name the test share** — `N finding(s) (X in tests, Y in
  product)` — so a flood of a test idiom never buries the product findings.

### `verify` covers the checklist ledger

- `squawk verify` now walks the pre-handover checklist's signoff chain as well
  as the runs and the decisions ledger, so a tampered or back-dated signoff is
  reported, not passed silently.

### `stop` stops the server in the evidence root again, whatever port it is on

`stop --evidence X` was refused for any server not on port 8787. The port
check — a typed `--port` must match the server about to be stopped, so a stop
aimed at one server cannot land on another — received the built-in default as
though it had been typed, because the parser supplied one. The parser no
longer does: the port is filled in after parsing for the commands that serve,
and `stop` checks a port only when one was typed. Found by the field check,
which starts its servers on free ports and could not stop any of them; the
unit tests for the check called the function directly and never met the
parser, and the one with no port used 8787. They go through the command line
now, on a port that is not the default.

## 0.9.1 — 2026-10-08

### First release of this repository

Services across six scopes, from one entry point, standard library only, on
Python 3.9 and up:

| Scope | Services |
|---|---|
| repo | pre-flight check, contraband sweep, customs manifest, compliance audit |
| dir | baggage check, skill audit |
| image | cargo scan |
| url | recon, live probe, active probe |
| host | self-audit |
| aws | cloud inventory, cloud (AWS) |

Each one declares what it does **not** cover before you read its result, and
each run is kept on disk as immutable evidence so a later run can diff against
it rather than against memory.

The governing rule, and the reason for the name: **a scanner that did not run
must never look like a scanner that found nothing.** A quiet run is not a clean
run. Seventeen invariants in `CHARTER.md` hold that line, each naming the test
that fails when it is broken, and the suite that runs on every push is the
argument that they hold.

Correlation joins findings across layers and states its denominator when it
does — a correlation that could not be evaluated says so and says which input
was missing, rather than reporting nothing found.
