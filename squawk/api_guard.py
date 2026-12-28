"""Schemathesis reads only the API it was pointed at, and says what it was answered.

An API's schema is the API's own text, and Schemathesis follows what it names. A `$ref` to a
file on this machine was read and its value sent to the API. A `$ref` or an `externalValue`
naming another host was fetched (4.36.3, 2026-12-27). So each scan and each replay runs with a
hook file of Squawk's (`SCHEMATHESIS_HOOKS`), inside the scanner's own process:

- a reference to a local file is refused;
- a connection or a name lookup for anything but the target is refused;
- each operation's HTTP statuses are counted, because `replay` prints none for a request that
  passed and the run's report has none at all.

What was refused is in the run's ledger. The hook replaces one function of Schemathesis by
name. If a later version has moved it, the hook fails to load and no scan starts.
"""

import contextlib
import json
import os
import tempfile
from typing import Any, Dict, Iterator, List, NamedTuple
from urllib.parse import urlparse

from squawk.relay import Scope

#: The scanners that run with the hook.
GUARDED = frozenset({"schemathesis"})

HOOK = '''"""Written by Squawk. See squawk/api_guard.py."""
import atexit
import json
import os
import sys
import threading

import schemathesis
from schemathesis.core.jsonschema import resolver

GUARD = json.loads(os.environ["API_GUARD"])
answers, refused, lock = {}, {}, threading.Lock()


def refuse(what):
    with lock:
        refused[what] = refused.get(what, 0) + 1
    raise OSError("Squawk refused it, because it is not the API being scanned: " + what)


def no_file(location, _opener):
    refuse("file " + str(location)[:200])


def name_of(host):
    return (host.decode("latin-1") if isinstance(host, bytes) else str(host)).lower()


def watch(event, args):
    if event == "socket.getaddrinfo" and args[0] is not None:
        if name_of(args[0]) not in GUARD["names"]:
            refuse(name_of(args[0])[:200])
    elif event == "socket.connect" and isinstance(args[1], tuple):
        host, port = args[1][:2]
        if host not in GUARD["names"] or (GUARD["port"] and port != GUARD["port"]):
            refuse("%s:%s" % (host, port))


@schemathesis.hook
def after_call(context, case, response):
    with lock:
        seen = answers.setdefault(case.operation.label, {})
        seen[response.status_code] = seen.get(response.status_code, 0) + 1


def write():
    with open(GUARD["said"], "w", encoding="utf-8") as out:
        json.dump({"answers": answers, "refused": refused}, out, indent=2, sort_keys=True)


resolver.load_file_impl         # moved in this version? Then nothing would refuse a file.
resolver.load_file_impl = no_file
sys.addaudithook(watch)
atexit.register(write)
'''


class Said(NamedTuple):
    """What the hook wrote down."""
    answers: Dict[str, Dict[int, int]]      # {operation: {HTTP status: how often}}
    refused: Dict[str, int]                 # {"host:port", or "file <path>": how often}


def guard_env(target: str, folder: str, said: str) -> Dict[str, str]:
    """The environment that puts the hook in the scanner. The hook is written into `folder`,
    where Python leaves a compiled copy beside it, and it writes to `said`. OSError or
    ValueError when it cannot be, and then the scanner must not start."""
    scope = Scope(target)
    url = urlparse(target if "://" in target else "http://" + target)
    # Another port of a real host is that host. Another port of this machine is another
    # program, which the API has no business reading.
    here = any(a.startswith("127.") or a == "::1" for a in scope.connect_to)
    port = (url.port or (443 if url.scheme == "https" else 80)) if here else 0
    hook = os.path.join(os.path.abspath(folder), "squawk_hook.py")
    with open(hook, "w", encoding="utf-8") as fh:
        fh.write(HOOK)
    return {"SCHEMATHESIS_HOOKS": hook, "API_GUARD": json.dumps(
        {"names": scope.names(), "port": port, "said": os.path.abspath(said)})}


def what_it_said(path: str) -> Said:
    """What the hook wrote there, empty when it wrote nothing readable."""
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
        return Said({str(op): {int(s): int(n) for s, n in seen.items()}
                     for op, seen in doc["answers"].items()},
                    {str(k): int(n) for k, n in doc["refused"].items()})
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return Said({}, {})


@contextlib.contextmanager
def held_to_the_api(tool: str, target: str, raw_file: str, ran: Dict[str, Any]
                    ) -> Iterator[Dict[str, str]]:
    """The environment for one scan of `tool`, nothing for a scanner that has no hook. What
    the hook refused, and the operations that answered only a redirect, go into `ran`."""
    if tool not in GUARDED:
        yield {}
        return
    path = os.path.splitext(raw_file)[0] + ".said.json"
    with tempfile.TemporaryDirectory(prefix="squawk-hook-") as folder:
        yield guard_env(target, folder, path)
    said = what_it_said(path)
    hosts = {k: n for k, n in said.refused.items() if not k.startswith("file ")}
    files = sorted(k[len("file "):] for k in said.refused if k.startswith("file "))
    away: List[str] = sorted(op for op, seen in said.answers.items()
                             if seen and all(300 <= s < 400 for s in seen))
    for key, value in (("off_target", hosts), ("files_refused", files),
                       ("only_redirects", away)):
        if value:
            ran[key] = value


__all__ = [
    'GUARDED',
    'HOOK',
    'Said',
    'guard_env',
    'held_to_the_api',
    'what_it_said',
]
