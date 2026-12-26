#!/usr/bin/env python3
"""Fail when a CodeQL scan found something that is not in the accepted list.

    python dev/codeql_gate.py RESULTS_DIR

CodeQL's own action uploads what it finds and exits 0, so without this a finding
is a line on a page that nobody has to open. `codeql-accepted.json`, beside this
file, holds the findings a person has read and judged harmless: the rule, the
file, how many, and why.

It fails on four things: a finding that is not in the list, more or fewer of one
than the list says (fewer means the entry is out of date), an entry with no
reason, and a language whose results are missing or that read no files. The last
one matters because a scan that read nothing also finds nothing."""

import collections
import json
import sys
from pathlib import Path
from typing import Counter, List, Set, Tuple

#: How CodeQL's results name the languages the workflow asks for.
LANGUAGES = ("py", "js", "actions")
ACCEPTED = Path(__file__).resolve().parent / "codeql-accepted.json"
READ_A_FILE = "/diagnostics/successfully-extracted-files"

Place = Tuple[str, str]


def read_results(folder: Path) -> Tuple[Counter[Place], List[str], Set[str]]:
    """What the result files in `folder` hold: findings counted by rule and
    file, a line for each, and the languages that read at least one file."""
    found: Counter[Place] = collections.Counter()
    lines: List[str] = []
    read: Set[str] = set()
    for path in sorted(folder.glob("*.sarif")):
        for run in json.loads(path.read_text(encoding="utf-8"))["runs"]:
            for call in run["invocations"]:
                if not call["executionSuccessful"]:
                    raise ValueError("%s says its scan did not finish" % path.name)
                for note in call.get("toolExecutionNotifications", []):
                    name = note["descriptor"]["id"]
                    if name.endswith(READ_A_FILE):
                        read.add(name[:-len(READ_A_FILE)])
            for result in run["results"]:
                where = result["locations"][0]["physicalLocation"]
                place = (result["ruleId"], where["artifactLocation"]["uri"])
                found[place] += 1
                lines.append("%s %s:%s" % (*place, where["region"]["startLine"]))
    return found, lines, read


def problems(found: Counter[Place], read: Set[str], accepted: List[dict]) -> List[str]:
    """Why this scan does not pass, one line each. Empty when it does."""
    out = ["%s: no file of this language was read" % lang
           for lang in LANGUAGES if lang not in read]
    allowed: Counter[Place] = collections.Counter()
    for entry in accepted:
        place = (entry["rule"], entry["file"])
        if place in allowed:
            out.append("%s in %s is in the accepted list twice" % place)
        if not str(entry.get("why", "")).strip():
            out.append("%s in %s is accepted with no reason" % place)
        allowed[place] = entry["count"]
    for place in sorted(set(found) | set(allowed)):
        if found[place] > allowed[place]:
            out.append("%s in %s: %d found, %d accepted"
                       % (*place, found[place], allowed[place]))
        elif found[place] < allowed[place]:
            out.append("%s in %s: %d found, %d accepted. Bring the entry up to date"
                       % (*place, found[place], allowed[place]))
    return out


def main(argv: List[str]) -> int:
    """Read the results folder named in `argv` and print the verdict."""
    if len(argv) != 1:
        sys.stderr.write("usage: python dev/codeql_gate.py RESULTS_DIR\n")
        return 2
    try:
        found, lines, read = read_results(Path(argv[0]))
        wrong = problems(found, read, json.loads(ACCEPTED.read_text(encoding="utf-8")))
    except (OSError, ValueError, KeyError, IndexError, TypeError) as exc:
        sys.stderr.write("could not read the results: %r\n" % exc)
        return 1
    print("\n".join(sorted(lines)))
    for line in wrong:
        print("FAIL " + line)
    if not wrong:
        print("%d findings, all of them accepted" % len(lines))
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
