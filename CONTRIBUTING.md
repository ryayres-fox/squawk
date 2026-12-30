# Contributing

Squawk is a small tool with a strong opinion, and the opinion is the part worth
protecting. Read [`CHARTER.md`](docs/CHARTER.md) first — seventeen rules, each naming
the test that fails when it is broken. A change that breaks one of them is not
rejected for style; it is a different tool.

## What is wanted

- **Bug reports with a reproduction.** Best of all: a case where Squawk printed
  a clean result over something it did not read. See
  [`SECURITY.md`](SECURITY.md) — that is a security report, not a bug.
- **A scanner integration**, if the scanner is free, is better than anything
  that could be written here, and answers the six questions below.
- **Portability fixes.** It is built on macOS and Kali and runs on the other
  POSIX platforms by argument rather than by measurement.
- **Documentation that is wrong.** A claim the code contradicts is a defect on
  the same footing as a crash. The README claimed to run on Windows for weeks.

## What is not

[`CHARTER.md`](docs/CHARTER.md) has a section called *What Squawk will never be*.
It is not a list of priorities to revisit. In short: not a remediator, not
multi-user, not a SIEM, not an agent, not CI, and not a scanner — where a good
free tool exists, Squawk drives it rather than competing with it.

Adding a dependency is also out. Standard library only (I13), so it stands up on
a bare machine's system Python with no install step. The tests are the one
exception, and only for checking: Hypothesis generates workflow files and
PyYAML parses them, so the workflow text scan is checked against a real parser
(`tests/test_yaml_oracle.py`). Nothing under `squawk/` imports either.

## The six questions

Before a scanner, stage, service or check is added, it answers all six. A "no"
is not a blocker — it is a thing that must be written down in the same commit.

1. **What does it claim?** State it as a sentence someone could disagree with.
2. **How would a reader check it?** If the answer is "trust the output", stop.
3. **What does it look like when the underlying tool is broken?** If that looks
   the same as a clean result, it violates I1 and cannot ship.
4. **What does it not cover?** Goes in `not_covered`, in the words a user would
   use, not a disclaimer.
5. **What is its identity, and is it portable?** No timestamps, paths or hosts.
6. **What evidence does it leave?** If a run of it leaves nothing on disk, it
   did not happen.

## The gate

Everything below passes before a change is proposed. It is the set
`.github/workflows/ci.yml` runs on Python 3.11, at the versions it pins, and a
test fails when the two differ. CI then runs the suite
again under Python 3.9, the floor, with pytest 8.4.2, the newest that installs
there. From the root of a checkout, in a virtual environment of Python 3.11 or newer:

```bash
python3 -m venv .venv && . .venv/bin/activate
python3 -m pip install --require-hashes --only-binary=:all: -r dev/locks/ci-3.11.txt
python3 -m ruff check .
python3 -m mypy --python-version 3.9 --ignore-missing-imports squawk
python3 -m pytest -q -rs --cov=squawk --cov-report=term-missing
python3 dev/live-check.py --runs 2
bash dev/smoke-test.sh
```

- **`ruff`** and **`mypy`** at the 3.9 floor, both with zero errors. The floor is
  a claim the code makes; CI pins the newest mypy that still accepts it.
- **`pytest`** green, with the YAML oracle running: without Hypothesis and
  PyYAML it skips on a workstation, and under CI it is an error. New behaviour
  arrives with a test that **fails against the old code** — say so in the pull request, with the failure pasted. A test that
  passes before and after has not established anything.
- **Coverage** is printed per module after the tests, with the lines no test
  reached. It is a report, not a gate: there is no threshold. Read the line for
  each module you changed, and the missing lines in what you added. It counts
  only code the tests run in their own process, so the CLI and the server read
  lower than they are; `live-check.py` and `smoke-test.sh` exercise those.
- **`smoke-test.sh`** and **`live-check.py`** exercise the real CLI and every
  HTTP route. A view that raises is a failure, because a page that failed must
  never look like a page with nothing on it.

Four more checks run on a pull request, and need nothing from you unless one
fails:

- **The tests with the real scanners.** Tests that need a scanner skip where it is not
  installed. This job installs every scanner with `install-tools.sh` and fails on any
  skip. To get the same on a machine that has them all, set `SQUAWK_TEST_NO_SKIPS=1`.
  It also runs weekly, because the scanners' rules change with no commit here.
- **The tests on macOS**, on Python 3.11. To run the suite on a Mac yourself, add a
  second loopback address first: `sudo ifconfig lo0 alias 127.0.0.2 up`. It is gone
  after a restart.
- **A secret scan** (gitleaks) of every commit, not only the last one. A secret you
  added and then removed still fails it. Treat it as leaked: replace it at its
  source first.
- **A code security scan** (CodeQL) of the package, the tests and the workflows. It
  fails on any finding that is not in `dev/codeql-accepted.json`. Fix the finding.
  If it is harmless, add an entry with the rule, the file, the line of code, and why.
  It also fails on a file that CodeQL could not read.

A release runs the checks in `ci.yml` again on the tagged commit before it builds.

## Habits the code keeps

These are conventions, not style preferences. Each exists because its absence
caused a specific defect.

- **Three states, never two.** `ok`, `gap`, `unknown`. Never a boolean, because
  a boolean has nowhere to put "the probe does not exist here".
- **No silent caps (I12).** Any truncation, top-N, sampling or retry limit is
  printed. A number folded behind a link is fine — a number quietly capped is
  not. The difference is whether it expands to its members.
- **A zero needs a denominator (I15).** Findings are a numerator. A scan that
  found nothing and examined nothing prints the same zero as a scan of a real
  tree.
- **Remediation travels with the finding.** A finding with no fix line is a
  complaint. It also has to reach the screen — the fix was computed for every
  self-audit check and rendered by no view for weeks, which is the same defect
  as not computing it.
- **An identity is never changed to fix a display.** Identities are the stable
  key every diff, baseline, decision and timeline hangs off. Change the view.
  When two findings share an identity, or one has several, the charter says how
  to change it so that old runs, decisions and deadlines carry over.
- **Add to the registry, not beside it.** `SCANNERS`, `STAGES`, `SERVICES`,
  `NORMALIZERS`. Anything reaching findings by another route skips identity,
  evidence, history and baselines.
- **Docs change in the commit that changes the behaviour.** Not the next one.

## Commits and pull requests

- One idea per branch. Branch names read `feature/…`, `fix/…`, `docs/…` and say
  what the change does, not which file it touches.
- **The commit message is the argument.** What was wrong, what a reader saw,
  why this is the fix, and what it deliberately does not do. Not a summary of
  the diff — the diff is already there.
- The pull request carries the evidence: the failing output before, the passing
  output after, and the gate.
- No generated co-author trailers.

## Moving a scanner pin

The scanners Squawk installs are pinned in the `PINS` table at the top of
`install-tools.sh`. A pin moves in its own pull request, with the release notes
read, and only by editing that table.

- **A release binary.** Each tool has four rows, one per platform. Take the
  sha256 of each asset from the checksums file the new release publishes, for
  example:

  ```bash
  curl -sSfL https://github.com/anchore/syft/releases/download/v1.58.0/syft_1.58.0_checksums.txt | grep -E '_(linux|darwin)_(amd64|arm64)\.tar\.gz$'
  ```

  Change the version, the sha256 and the asset name in all four rows.
- **A pipx scanner.** Change its version, then write its lock file again (this needs
  `uv`), and read what changed in it:

  ```bash
  dev/lock.sh semgrep
  git diff squawk/locks/semgrep.txt
  ```

  `tests/test_installer.py` fails when the lock holds another version than the table.
- **The ZAP image.** Pull the tag and read the digest it lands on:

  ```bash
  docker pull ghcr.io/zaproxy/zaproxy:stable
  docker image inspect --format '{{index .RepoDigests 0}}' ghcr.io/zaproxy/zaproxy:stable
  ```

  Put the digest in the table's `image` row and in `ZAP_IMAGE` in
  `squawk/stages.py`. `tests/test_installer.py` fails when the two differ.

The test tools are pinned in the same way, one lock file for each Python that CI uses.
Change the version in `dev/locks/ci-3.11.in` or `dev/locks/ci-3.9.in`, and run
`dev/lock.sh ci-3.11` or `dev/lock.sh ci-3.9`. pip refuses a package whose sha256 is not in
the file.

After a scanner's pin moved, run `./install-tools.sh --update`. It moves each tool to its new pin and
refuses a download whose sha256 is not the pinned one. After that, run the gate:
the tests in `tests/test_scanner_tools.py` that need a real scanner run against
the tools that are installed.

## Reporting a security issue

Not here. [`SECURITY.md`](SECURITY.md).

## Maintenance

**One person, best-effort.** Security issues first, bugs triaged as time allows,
and no commitment on feature requests. Pre-1.0: the newest release is the only
supported one and there are no backports. That is the honest bound, and it is
written down so nobody has to guess it.
