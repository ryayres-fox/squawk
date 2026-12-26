#!/usr/bin/env python3
"""Fail when a CodeQL scan found something that is not in the accepted list.

    python dev/codeql_gate.py RESULTS_DIR

CodeQL's own action uploads what it finds and exits 0, so without this a finding
is a line on a page that nobody has to open. `codeql-accepted.json`, beside this
file, holds the findings a person has read and judged harmless: the rule, the
file, the lines of code, and why. A line is held as its text, so an acceptance
stays with the code that was read when its line number moves, and does not pass to
another line. A line that has two findings is there twice.

It fails on five things: a finding that is not in the list, an entry that matches
no finding (it is out of date), an entry with no reason, a language whose results
are missing or that read no files, and a file CodeQL could not read. The last two
matter because a scan that read nothing also finds nothing."""

import collections
import json
import sys
from pathlib import Path
from typing import Counter, List, Set, Tuple

#: How CodeQL's results name the languages the workflow asks for.
LANGUAGES = ("py", "js", "actions")
ACCEPTED = Path(__file__).resolve().parent / "codeql-accepted.json"
#: The tree that was scanned, which the results name files in.
TREE = Path(__file__).resolve().parents[1]
READ_A_FILE = "/diagnostics/successfully-extracted-files"
#: CodeQL lists a file with a syntax error among the ones it read as well, so
#: only these say that it did not.
NOT_READ = ("/diagnostics/extraction-errors", "/diagnostics/extraction-warnings")

Place = Tuple[str, str, str]


def read_results(folder: Path) -> Tuple[Counter[Place], List[str], Set[str], Set[str]]:
    """What the result files in `folder` hold: findings counted by rule, file and
    line of code, a line for each, the languages that read at least one file, and
    the files that could not be read."""
    found: Counter[Place] = collections.Counter()
    lines: List[str] = []
    read: Set[str] = set()
    unread: Set[str] = set()
    for path in sorted(folder.glob("*.sarif")):
        for run in json.loads(path.read_text(encoding="utf-8"))["runs"]:
            for call in run["invocations"]:
                if not call["executionSuccessful"]:
                    raise ValueError("%s says its scan did not finish" % path.name)
                for note in call.get("toolExecutionNotifications", []):
                    name = note["descriptor"]["id"]
                    if name.endswith(READ_A_FILE):
                        read.add(name[:-len(READ_A_FILE)])
                    elif name.endswith(NOT_READ):
                        unread.update([at["physicalLocation"]["artifactLocation"]["uri"]
                                       for at in note.get("locations", [])]
                                      or [str(note["message"]["text"])])
            for result in run["results"]:
                where = result["locations"][0]["physicalLocation"]
                name, number = where["artifactLocation"]["uri"], where["region"]["startLine"]
                code = (TREE / name).read_text(encoding="utf-8").split("\n")[number - 1].strip()
                found[(result["ruleId"], name, code)] += 1
                lines.append("%s %s:%s" % (result["ruleId"], name, number))
    return found, lines, read, unread


def problems(found: Counter[Place], read: Set[str], unread: Set[str],
             accepted: List[dict]) -> List[str]:
    """Why this scan does not pass, one line each. Empty when it does."""
    out = ["%s: no file of this language was read" % lang
           for lang in LANGUAGES if lang not in read]
    out += ["%s: CodeQL could not read this file" % name for name in sorted(unread)]
    allowed: Counter[Place] = collections.Counter()
    seen: Set[Tuple[str, str]] = set()
    for entry in accepted:
        where = (entry["rule"], entry["file"])
        if where in seen:
            out.append("%s in %s is in the accepted list twice" % where)
        seen.add(where)
        if not str(entry.get("why", "")).strip():
            out.append("%s in %s is accepted with no reason" % where)
        allowed.update((*where, code) for code in entry["lines"])
    for place in sorted(set(found) | set(allowed)):
        if found[place] > allowed[place]:
            out.append("%s in %s: %d found, %d accepted: %s"
                       % (*place[:2], found[place], allowed[place], place[2]))
        elif found[place] < allowed[place]:
            out.append("%s in %s: %d found, %d accepted. Bring the entry up to date: %s"
                       % (*place[:2], found[place], allowed[place], place[2]))
    return out


def main(argv: List[str]) -> int:
    """Read the results folder named in `argv` and print the verdict."""
    if len(argv) != 1:
        sys.stderr.write("usage: python dev/codeql_gate.py RESULTS_DIR\n")
        return 2
    try:
        found, lines, read, unread = read_results(Path(argv[0]))
        wrong = problems(found, read, unread,
                         json.loads(ACCEPTED.read_text(encoding="utf-8")))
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
