"""The script Squawk runs inside ZAP's own scan scripts.

ZAP lists a sample. It stops a passive rule after ten hits, repeats of one page counted, and
its report shows at most five examples of some rules (2.17.1, 2026-12-29). It does not reach
the same pages on each scan either. So a finding that is missing from a report is not a
finding that is gone.

The script does this about it, in `zap-baseline.py` and `zap-full-scan.py` alike:

- it writes down what the crawl asked: method, address and field names, no values;
- it asks for the page of each open finding that an attack found and the crawl missed, before
  the attack starts, so the attack covers it. GET only;
- it counts what the attack's requests were answered, for each page where an attack found
  something. A firewall that refuses every attack leaves ZAP's rules "Complete" all the same
  (2.17.1, 2026-12-29);
- it has ZAP name the rule in each of the attack's requests (`X-ZAP-Scan-ID`), and writes down
  which rules got an answer from which page. A rule that got none is "Complete" as well: the
  target dropped connections while one rule ran, and its findings on half the pages of an
  unchanged app read as fixed (2.17.1, 2026-12-29);
- once ZAP's report is written, it writes down every alert ZAP has, those the report left out
  among them. Then it asks for each page by itself, in an empty session with no limit on the
  rules, and writes down what ZAP lists for it alone. It does that for the open findings, and
  for those of this scan: a rule that compares several requests never lists a page alone, and
  then its silence about that page means nothing. It asks the way a stranger would first, and
  then the way the crawl did, with the crawl's cookie. The two are written down apart.

It also holds ZAP's own API to this machine. ZAP's scripts open it on every address with no
key, so for as long as the scan ran, anybody on the network could drive ZAP (2.17.1,
2026-12-29).

The addresses come from `<report>.open.json`, the answers go to `<report>.asked.json`. Both
are sealed with the run. `asked` writes the first and reads the second. Nothing that fails
here may fail the scan: the reason is written down, and then the scan closes no finding.
"""

import os
import random
import socket
from typing import List

OPEN_SUFFIX = ".open.json"
ASKED_SUFFIX = ".asked.json"

# For the active scan only. All its traffic goes through the gate from the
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
    safely(before_the_attack, zap)
    safely(name_the_attacks, zap)
    with socket.create_connection(GATE, timeout=10) as gate:
        gate.sendall(bytes(1))
        carried = gate.recv(32).strip()
    if not carried.isdigit() or int(carried) == 0:
        raise RuntimeError("ZAP is not using Squawk's proxy; no attack was sent")
    print("Squawk holds the active scan to its target")
"""

ZAP_ASK_HOOK = '''\
import json
import time
from urllib.parse import parse_qsl, urlsplit

STEM = %r
ASK_SECONDS = 300
PAGE = 50
NOT_THE_CRAWL = {"0", "3", "14", "15"}  # ZAP's own, the attack's, and those sent by this script
THE_ATTACK = {"3", "14"}
HERE, EVERYWHERE = "127.0.0.1", "0.0.0.0"
NAMED = "x-zap-scan-id: "
BROWSER = {"10", "24"}
LIKE_A_BROWSER = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
SAID = {"requests": [], "stopped": [], "attack": {}, "attacked": [], "by_rule": [],
        "unnamed": [], "again": {},
        "as_crawled": {}, "listed": [], "plain": [], "alone": [], "done": [], "api": ""}
AS_CRAWLED = {}


def on_this_machine(options):
    """ZAP's script starts it with its API open to the network, and no key."""
    def start(*args):
        given = options(*args)
        SAID["api"] = HERE if EVERYWHERE in given else ""
        return [HERE if part == EVERYWHERE else part for part in given]
    return start


try:
    import zap_common
    zap_common.create_start_options = on_this_machine(zap_common.create_start_options)
except (ImportError, AttributeError):
    print("Squawk could not hold ZAP's API to this machine")


def keep():
    with open(STEM + ".asked.json", "w", encoding="utf-8") as fh:
        json.dump(SAID, fh, indent=1)


def safely(step, zap):
    if step.__name__ in SAID["done"]:
        return
    try:
        step(zap)
        SAID["done"].append(step.__name__)
    except Exception as exc:
        SAID["error"] = "%%s: %%s" %% (step.__name__, str(exc)[:200])
        print("Squawk could not finish %%s" %% SAID["error"])
    try:
        keep()
    except OSError as exc:
        print("Squawk could not write what ZAP asked: %%s" %% exc)


def told(what):
    with open(STEM + ".open.json", encoding="utf-8") as fh:
        return json.load(fh)[what]


def alerts(zap):
    start = 0
    while True:
        got = zap.core.alerts(start=start, count=1000)
        yield from got
        if len(got) < 1000:
            return
        start += len(got)


def fields(message):
    header, body = message["requestHeader"].lower(), message["requestBody"]
    if "application/x-www-form-urlencoded" in header:
        return [name for name, _ in parse_qsl(body, keep_blank_values=True)]
    if "application/json" in header:
        try:
            held = json.loads(body)
        except ValueError:
            return []
        return [str(name) for name in held] if isinstance(held, dict) else []
    return []


def status_of(message):
    code = message["responseHeader"].split(" ")[1:2]
    return int(code[0]) if code and code[0].isdigit() else 0


def host_of(url):
    at = urlsplit(url)
    return "%%s:%%d" %% (at.hostname or "", at.port or (443 if at.scheme == "https" else 80))


def is_target(url):
    host, _, port = host_of(url).rpartition(":")
    return host in told("hosts") and told("port") in (0, int(port))


def note_request(message, browser):
    method, url = message["requestHeader"].split("\\r\\n", 1)[0].split(" ")[:2]
    at = urlsplit(url)
    row = {"method": method, "host": host_of(url), "path": at.path or "/",
           "fields": sorted({name for name, _ in parse_qsl(at.query, keep_blank_values=True)}
                            .union(fields(message))),
           "browser": browser, "status": status_of(message)}
    if row not in SAID["requests"]:
        SAID["requests"].append(row)
    return method, url


def list_requests(zap):
    for page in told("pages"):
        AS_CRAWLED[page["url"]] = []
    for alert in alerts(zap):
        if alert["method"] == "GET" and is_target(alert["url"]):
            AS_CRAWLED.setdefault(alert["url"].partition("#")[0], [])
    start = 0
    while True:
        got = zap.core.messages(start=start, count=PAGE)
        for message in got:
            if message["type"] in NOT_THE_CRAWL:
                continue
            method, url = note_request(message, message["type"] in BROWSER)
            if method == "GET" and url in AS_CRAWLED:
                ways = AS_CRAWLED[url]
                if message["requestHeader"] not in ways and len(ways) < 3:
                    ways.append(message["requestHeader"])
        if len(got) < PAGE:
            return
        start += len(got)


def before_the_attack(zap):
    safely(list_requests, zap)
    asked = {(r["method"], r["host"], r["path"], tuple(r["fields"])) for r in SAID["requests"]}
    for page in told("pages"):
        at = urlsplit(page.get("attack") or "")
        names = tuple(sorted({n for n, _ in parse_qsl(at.query, keep_blank_values=True)}))
        if not at.hostname or (*place("GET", page["attack"]), names) in asked:
            continue
        for message in answers(zap.core.access_url(page["attack"], "false")):
            note_request(message, False)


def name_the_attacks(zap):
    zap.ascan.set_option_inject_plugin_id_in_header("true")


def rule_of(message):
    for line in message["requestHeader"].lower().split("\\r\\n"):
        if line.startswith(NAMED):
            return line[len(NAMED):].strip()
    return ""


def answers(got):
    return got if isinstance(got, list) else []     # a string says why it was not sent


def zap_get_alerts(zap, baseurl, ignored, out_of_scope):
    safely(list_requests, zap)
    safely(what_ran, zap)


def what_ran(zap):
    sent = set()
    SAID["stopped"] = sorted(r["id"] for r in zap.pscan.scanners if r["enabled"] != "true")
    for scan in zap.ascan.scans:
        for part in zap.ascan.scan_progress(scan["id"]):
            for row in part.get("HostProcess", []) if isinstance(part, dict) else []:
                SAID["attack"][row["Plugin"][1]] = row["Plugin"][3]
                if str(row["Plugin"][5]) != "0":
                    sent.add(row["Plugin"][1])
    if SAID["attack"]:
        named = count_attacks(zap)
        # Heartbleed's rule (20015) opens a connection of its own, with no header to name it.
        SAID["unnamed"] = sorted(sent - named) if named else []


def place(method, url):
    return method, host_of(url), urlsplit(url).path or "/"


def count_attacks(zap):
    found = [(a["pluginId"], a["attack"], a["method"], a["url"]) for a in alerts(zap)]
    found += [(f["rule"], f["attack"], f["method"], f["url"]) for f in told("found")]
    places = {place(method, url): {} for rule, attack, method, url in found
              if attack or rule in SAID["attack"]}
    rules = {(rule, *place(method, url)): 0 for rule, attack, method, url in found}
    named, start = set(), 0
    while places:
        got = zap.core.messages(start=start, count=PAGE)
        for message in got:
            if message["type"] in THE_ATTACK:
                rule, where = rule_of(message), place(*message["requestHeader"].split(" ")[:2])
                named.add(rule)
                said = places.get(where)
                if said is not None:
                    status = str(status_of(message))
                    said[status] = said.get(status, 0) + 1
                if status_of(message) and (rule, *where) in rules:
                    rules[(rule, *where)] += 1
        if len(got) < PAGE:
            break
        start += len(got)
    SAID["attacked"] = [[*where, answers] for where, answers in sorted(places.items())]
    SAID["by_rule"] = [[*where, count] for where, count in sorted(rules.items()) if count]
    return named - {""}


def zap_pre_shutdown(zap):
    safely(ask_again, zap)


def ways_to_ask(url):
    plain = "GET %%s HTTP/1.1\\r\\nHost: %%s\\r\\nUser-Agent: Mozilla/5.0\\r\\n" %% (
        url, urlsplit(url).netloc)
    return [plain + "\\r\\n", plain + "Accept: " + LIKE_A_BROWSER + "\\r\\n\\r\\n"]


def ways_of_the_crawl(url):
    return ["\\r\\n".join(line for line in header.split("\\r\\n")
                        if not line.lower().startswith("if-"))
            for header in AS_CRAWLED[url]]


def wait_for_rules(zap):
    ends, quiet = time.time() + 60, 0
    while quiet < 3:
        if time.time() > ends:
            raise RuntimeError("ZAP did not finish reading the pages")
        quiet = quiet + 1 if int(zap.pscan.records_to_scan) == 0 else 0
        time.sleep(0.2)


def names_of(zap):
    listed = set()
    for alert in alerts(zap):
        at = urlsplit(alert["url"])
        listed.add((alert["pluginId"], host_of(alert["url"]), at.path or "/", alert["param"]))
    return sorted(listed)


def ask_again(zap):
    SAID["listed"] = names_of(zap)
    if not AS_CRAWLED:
        return
    zap.core.new_session(overwrite="true")
    zap.pscan.enable_all_scanners()
    zap.pscan.set_max_alerts_per_rule("0")
    ends = time.time() + ASK_SECONDS
    # One after the other: ZAP lists a fault of two requests for one address once only.
    for ways, answered, listed in ((ways_to_ask, "again", "plain"),
                                   (ways_of_the_crawl, "as_crawled", "alone")):
        for url in AS_CRAWLED:
            if time.time() > ends:
                break
            SAID[answered][url] = [
                status_of(message) for way in ways(url)
                for message in answers(zap.core.send_request(way, "false"))]
        wait_for_rules(zap)
        SAID[listed] = names_of(zap)
    print("Squawk asked for %%d page(s) again" %% len(SAID["again"]))
'''


#: ZAP's image starts a screen server, and with the host's network two containers share one.
#: The second ZAP then died when the first scan ended (2.17.1, 2026-12-29). It needs no screen.
NO_SCREEN = "-Djava.awt.headless=true"


def with_env(cmd: List[str], java: str = "") -> List[str]:
    """`cmd` with what ZAP's Java is told, `java` added to it."""
    # Python would leave a compiled copy of the script among the run's evidence.
    env = ["JAVA_TOOL_OPTIONS=" + " ".join(o for o in (NO_SCREEN, java) if o),
           "PYTHONDONTWRITEBYTECODE=1"]
    if os.path.basename(cmd[0]) != "docker":
        return ["env", *env, *cmd]
    at = cmd.index("run") + 1
    return [*cmd[:at], *(a for e in env for a in ("-e", e)), *cmd[at:]]


def free_port() -> int:
    """A port for ZAP's own API. ZAP picks one from the range that every program on the
    machine draws from, and when it was taken, waited ten minutes and gave up (2.17.1,
    2026-12-29). These are below that range."""
    for port in random.sample(range(20000, 32000), 50):
        with socket.socket() as probe:
            try:
                probe.bind(("0.0.0.0", port))  # noqa: S104 - tried and closed, never listened on
            except OSError:
                continue
            return port
    return 0                                    # ZAP picks one itself


def with_hook(cmd: List[str], raw_path: str, gate: str = "", java: str = "") -> List[str]:
    """`cmd` with the script written beside the report, in the directory mounted as ZAP's
    own, and named to it. `gate` is the part for the active scan."""
    stem = os.path.splitext(raw_path)[0]
    inside = stem
    if os.path.basename(cmd[0]) == "docker":
        inside = "/zap/wrk/" + os.path.basename(stem)
    with open(stem + ".hook.py", "w", encoding="utf-8") as fh:
        fh.write(ZAP_ASK_HOOK % inside + ("\n\n" + gate if gate else ""))
    return [*with_env(cmd, java), "-P", str(free_port()), "--hook", inside + ".hook.py"]


__all__ = [
    'ASKED_SUFFIX',
    'NO_SCREEN',
    'OPEN_SUFFIX',
    'ZAP_ASK_HOOK',
    'ZAP_GATE_HOOK',
    'free_port',
    'with_env',
    'with_hook',
]
