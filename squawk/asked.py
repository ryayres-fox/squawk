"""A ZAP finding closes when ZAP looked at its page again and did not list it.

ZAP lists a sample of what it finds, and it crawls other pages on each scan. Of the findings
of one unchanged app, 11 of 51 were gone from the next scan and read as fixed (2026-12-29).
So after a scan, each finding that was open and is missing is looked at here, with what the
script inside ZAP wrote down (`zap_hook`):

- ZAP has it, though its report left it out, or has it when the page is asked for again: it
  is in this run;
- its page was asked for by itself, and ZAP does not list it: it is fixed, when ZAP did list
  it before for a page asked for the same way. A stranger may get another page than the crawl
  with its cookie (`alone`, `repeats`). A rule that compares several requests never lists a
  page alone, and then its silence means nothing;
- it was found by an attack: it is fixed when this scan sent the same rule to the same place,
  the page answered that rule, and nothing in front of it refused the attack's requests;
- it is on a page that is asked for with something other than GET: that is not sent again. It
  is fixed when the crawl sent it, ZAP was still listing its rule, and two scans had seen it.
  The same goes for what only the crawl's browser shows;
- its page is gone (404): it is fixed when two scans in a row say so and the app still gives
  other pages. An app that was not deployed answers 404 to everything;
- anything else, a page that now answers with a login or an error among it: it stays open in
  this run, marked `not_seen` with the reason.

A finding is one row for a page, and it can be there for `?page=a` and not for `?page=b`. Each
scan lists some of its addresses. The others are kept beside them (`also_at`) while they still
give the page, up to a limit, and the finding closes when all of them were asked for.

An alert on another host is no finding of the target. The crawl's browser loads what a page
loads, and ZAP reports on that too. The report keeps those alerts, and the run does not. A
finding keeps the names it was found under (`hosts`). One of them that is no longer known to
be the target, a failed name lookup among the causes, closes nothing.
"""

import json
import os
from itertools import zip_longest
from typing import Any, Dict, FrozenSet, Iterable, List, NamedTuple, Optional, Set, Tuple
from urllib.parse import parse_qsl, quote, urlencode, urlparse, urlsplit

from squawk.core import LOG, Finding, RunContext
from squawk.relay import TURNED_AWAY, Scope, port_of, resolved_addresses
from squawk.replays import REPEATS, Open, carried, open_before
from squawk.scanners import norm_zap
from squawk.zap_hook import ASKED_SUFFIX, OPEN_SUFFIX

#: The mark of a finding ZAP lists when a stranger asks for its page, with no cookie.
#: `repeats` is for whoever asks.
ALONE = "alone"
#: The mark of a finding whose page was gone in the scan before.
GONE = "gone"
#: The names of the target that a finding was found under.
HOSTS = "hosts"
#: Addresses an earlier scan listed a finding at, and the last one did not.
ALSO = "also_at"
#: How many of them are kept, the newest first: in all, and with the same parameters. A
#: Socket.IO client makes up a new address for each request, 33 of them in three scans of
#: Juice Shop. ZAP itself lists five.
_MOST_ALSO, _MOST_ALIKE = 20, 5
#: How many were left out for it, in all scans since the finding was opened. The fault may be
#: at one of them, so a finding that has any is closed by a person.
LEFT = "also_at_left_out"
#: What refused the attack's requests in the scan that listed the finding.
REFUSED = "attack_refused"

#: Answers that say there is no such page.
_NO_PAGE = frozenset({404, 410})
#: What an address answers whose session has ended.
_OVER = 400
#: Answers that are not the page: a redirect, most often to a login, a refusal, or an error.
_NOT_THE_PAGE = frozenset(range(300, 600)) - _NO_PAGE
#: How many of the attack's requests to its page got an answer in that scan. A firewall can
#: cut the connection too, and ZAP keeps no such request: 130 were left of 287 (2.17.1,
#: 2026-12-29). The scan after the fix had 292, so a quarter fewer is not the fix.
ANSWERED = "attack_answers"
_ENOUGH = 0.75

#: Refusals an attack gets from a firewall in front of a page that others can read. A redirect
#: is one too, most often to a login or to the firewall's own page. 406 is what ModSecurity's
#: older rules answer.
_REFUSALS = frozenset({401, 403, 406}).union(range(300, 400))
#: ZAP's rules that read what a page keeps in the browser.
_BROWSER_RULES = range(120000, 121000)

NOT_WRITTEN = "what ZAP asked for was not recorded in this scan"
NOT_ASKED = "there was no time left to ask for its page again"
NO_ANSWER = "its page did not answer when it was asked for again"
NOT_ATTACKED = "the scan did not reach it, so the attack that found it was not sent there"
UNANSWERED = "the attack that found it got no answer from its page in this scan"
NOT_SENT = "the crawl did not send this %s request, and Squawk does not send one itself"
ONLY_A_BROWSER = "only the browser of the crawl can show it, and that did not open this page"
NOT_ALONE = ("ZAP never listed it for this page by itself, so that it does not now shows "
             "nothing")
SEEN_BY_ONE = "only one scan ever saw it, so that this one did not may be chance"
GONE_NOW = "its page is not there (HTTP %d). When the next scan says so too, it is fixed"
ALL_GONE = "nothing the scan asked for is there, so the app itself may not be"
HOST_UNKNOWN = "%s, where it was found, could not be tied to the target in this scan"
REFUSED_NOW = ("%d of the %d attack requests to its page were answered HTTP %s, so they may not "
               "have reached it")
CUT_OFF = ("%d attack requests to its page got an answer, and %d did when it was found, so "
           "something may have cut them off")
STRANGER = ("the crawl did not come by its page, and ZAP never listed it for whoever asks "
            "without the crawl's cookie")
NOT_KEPT = ("it was at %d more address(es) than are kept, so not each of them could be asked for "
            "again")
API_OPEN = "ZAP's own API was open to the network while it scanned"
RULE_STOPPED = "ZAP had stopped listing this rule: it had reached its limit"


class Asked(NamedTuple):
    """What ZAP asked for in one scan, and what it said of the open pages."""
    requests: List[dict]
    stopped: FrozenSet[str]                 # passive rules it had stopped
    attack: Dict[str, str]                  # {attack rule: how it ended}
    attacked: Dict[Tuple[str, str], Dict[int, int]]     # {(method, path): {status: how often}}
    by_rule: FrozenSet[Tuple[str, str, str]]    # (rule, method, path) that got an answer
    unnamed: FrozenSet[str]                 # rules that send requests with no name in them
    again: Dict[str, List[int]]             # {address: what a stranger was answered}
    as_crawled: Dict[str, List[int]]        # the same, asked the way the crawl did
    listed: FrozenSet[Tuple[str, str, str]]  # (rule, path, parameter) of each alert it had
    plain: FrozenSet[Tuple[str, str, str]]   # the same, of a page a stranger asked for alone
    alone: FrozenSet[Tuple[str, str, str]]   # the same, whoever asked
    api: str = ""                            # the one address ZAP's API was held to

    def answered(self, url: str) -> List[int]:
        return [s for s in self.again.get(url, []) + self.as_crawled.get(url, []) if s]


class Looked(NamedTuple):
    """What became of the open findings: this run's findings, the record for the ledger,
    and the words for the stage line."""
    findings: List[Finding]
    record: Dict[str, Any]
    notes: List[str]
    gap: str = ""                   # why the scan cannot be believed at all, if so


def _me(ctx: RunContext) -> dict:
    return {"run_id": os.path.basename(os.path.abspath(ctx.run_dir)), "service": ctx.service,
            "scope": ctx.scope, "target": ctx.target}


class _Target:
    """Which addresses are on the target. When its name cannot be looked up, only the name
    itself is."""

    def __init__(self, target: str) -> None:
        at = urlparse(target if "://" in target else "http://" + target)
        self.root = "%s://%s" % (at.scheme, at.netloc.rpartition("@")[2])
        self._host = (at.hostname or "").lower()
        self.hosts, self.port = [self._host], 0
        self._told: Dict[str, bool] = {}
        try:
            self._scope: Optional[Scope] = Scope(target)
            self.hosts = sorted({self._host, *self._scope.names()})
            self.port = self._scope.port
        except ValueError:
            self._scope = None

    def holds(self, url: str) -> bool:
        at = urlparse(url)
        if self.port and port_of(at) != self.port:
            return False                            # another program on this machine
        return self.has(at.hostname or "")

    def has(self, host: str) -> bool:
        host = host.lower()
        if host not in self._told:
            self._told[host] = host == self._host or bool(
                self._scope and self._scope.holds(host))
        return self._told[host]

    def at(self, place: object) -> bool:
        """The same for `host:port`, as the script in ZAP writes it."""
        host, _, port = str(place).rpartition(":")
        return self.port in (0, int(port)) and self.has(host)


def _host_of(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def _seen_at(f: dict) -> List[str]:
    held = (f.get("detail") or {}).get("seen_at")
    return [u for u in held if isinstance(u, str) and u] if isinstance(held, list) else []


def _also_at(f: dict) -> List[str]:
    held = (f.get("detail") or {}).get(ALSO)
    return [u for u in held if isinstance(u, str) and u] if isinstance(held, list) else []


def _elsewhere(f: dict, target: _Target) -> bool:
    """Whether a finding is on other hosts only. One that names no host is not."""
    urls = _seen_at(f)
    return bool(urls) and not any(target.holds(u) for u in urls)


def _lost_host(f: dict, target: _Target) -> str:
    """A host of this open finding that was the target when it was found, or may have been,
    and is not known to be now. "" when there is none."""
    held = (f.get("detail") or {}).get(HOSTS)
    for host in held if isinstance(held, list) else []:
        if not target.has(str(host)):
            return str(host)
    if not held and _elsewhere(f, target):          # found before the names were kept
        return next((h for h in map(_host_of, _seen_at(f)) if not resolved_addresses(h)), "")
    return ""


def _addresses(f: dict, target: _Target) -> List[str]:
    """Where to ask for a finding's page again: on the target, by GET, or nowhere."""
    detail = f.get("detail") or {}
    if str(detail.get("method") or "GET").upper() != "GET":
        return []
    urls = [*(_seen_at(f) or [target.root + str(f.get("path") or "/")]), *_also_at(f)]
    return list(dict.fromkeys(_as_asked(u) for u in urls if target.holds(u)))


def _as_asked(url: str) -> str:
    """An address as the script in ZAP is given it, and writes it down."""
    return quote(url.partition("#")[0], safe="%/:?#[]@!$&'()*+,;=~")


def _to_attack(f: dict, url: str) -> str:
    """The address that puts this finding under attack again, or "". It is the page with a
    harmless value where the attack was. An address that the attack itself made up, a guess
    at a backup file say, is not asked for: ZAP would make up new ones from it."""
    detail = f.get("detail") or {}
    attack, param, at = str(detail.get("attack") or ""), detail.get("param"), urlsplit(url)
    if not attack or urlsplit(attack).path == at.path:
        return ""
    query = [(k, "1" if k == param else v)
             for k, v in parse_qsl(at.query, keep_blank_values=True)]
    return at._replace(query=urlencode(query)).geturl()


def _addresses_in(run_dir: str) -> Dict[str, List[str]]:
    """{identity: the addresses ZAP's own report has for it} for one run. {} when the report
    was pruned or cannot be read."""
    out: Dict[str, List[str]] = {}
    try:
        with open(os.path.join(run_dir, "manifest.json"), encoding="utf-8") as fh:
            rows = json.load(fh)["ledger"]
        for row in rows:
            if row["tool"] == "zap" and row.get("evidence"):
                with open(os.path.join(run_dir, row["evidence"]), encoding="utf-8") as fh:
                    for f in norm_zap(fh.read(), ""):
                        out.setdefault(f.identity, []).extend((f.detail or {})["seen_at"])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        LOG.warning("zap: the report of an older run cannot be read: %s", exc)
    return out


def _open_findings(ctx: RunContext) -> Dict[str, Open]:
    """What was open when this scan began. An early run kept no address with a finding, so
    nothing said which were on another host. They come from the report it kept."""
    before = open_before(ctx.evidence_root, _me(ctx), "zap")
    reports: Dict[str, Dict[str, List[str]]] = {}
    for ident, was in before.items():
        if _seen_at(was.finding):
            continue
        detail = was.finding.get("detail") or {}
        run = os.path.basename(str(detail.get("last_seen_run") or was.run_id))
        if run not in reports:
            reports[run] = _addresses_in(os.path.join(ctx.evidence_root, run))
        if reports[run].get(ident):
            before[ident] = was._replace(finding={
                **was.finding, "detail": {**detail, "seen_at": reports[run][ident]}})
    return before


def write_open(ctx: RunContext, raw_file: str) -> None:
    """Write the pages of the open findings beside the report, for the script in ZAP. The
    first address of each finding comes first, then the second of each: the script has a
    limit of time, not of addresses."""
    target = _Target(ctx.target)
    held = [was.finding for _ident, was in sorted(_open_findings(ctx).items())]
    pages: Dict[str, str] = {}
    for row in zip_longest(*([(f, u) for u in _addresses(f, target)] for f in held)):
        for f, url in filter(None, row):
            pages[url] = pages.get(url) or _to_attack(f, url)
    found = [{"rule": _rule(f), "attack": str((f.get("detail") or {}).get("attack") or ""),
              "method": _method(f), "url": u}
             for f in held for u in _seen_at(f) if target.holds(u)]
    with open(os.path.splitext(raw_file)[0] + OPEN_SUFFIX, "w", encoding="utf-8") as fh:
        json.dump({"hosts": target.hosts, "port": target.port, "found": found,
                   "pages": [{"url": u, "attack": a} for u, a in pages.items()]}, fh, indent=1)


def read_asked(raw_file: str, target: _Target) -> Optional[Asked]:
    """What the script in ZAP wrote down of the target, or None when it is missing, cut or
    not finished."""
    try:
        with open(os.path.splitext(raw_file)[0] + ASKED_SUFFIX, encoding="utf-8") as fh:
            held = json.load(fh)
        if not {"list_requests", "what_ran", "ask_again"} <= set(held["done"]):
            LOG.warning("zap: %s", held.get("error") or "the script in ZAP did not finish")
            return None

        def listed(which: str) -> FrozenSet[Tuple[str, str, str]]:
            return frozenset((str(rule), str(path), str(param))
                             for rule, host, path, param in held[which] if target.at(host))

        attacked: Dict[Tuple[str, str], Dict[int, int]] = {}
        for method, host, path, answers in held["attacked"]:
            if target.at(host):
                here = attacked.setdefault((str(method), str(path)), {})
                for status, n in answers.items():
                    here[int(status)] = here.get(int(status), 0) + int(n)
        return Asked(
            requests=[{**row, "fields": frozenset(row["fields"]), "status": int(row["status"])}
                      for row in held["requests"] if target.at(row["host"])],
            stopped=frozenset(str(r) for r in held["stopped"]),
            attack={str(k): str(v) for k, v in held["attack"].items()},
            attacked=attacked,
            by_rule=frozenset((str(rule), str(method), str(path))
                              for rule, method, host, path, _n in held.get("by_rule") or []
                              if target.at(host)),
            unnamed=frozenset(str(r) for r in held.get("unnamed") or []),
            again={str(k): [int(s) for s in v] for k, v in held["again"].items()},
            as_crawled={str(k): [int(s) for s in v] for k, v in held["as_crawled"].items()},
            listed=listed("listed"), plain=listed("plain"), alone=listed("alone"),
            api=str(held.get("api") or ""))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        LOG.warning("zap: what it asked for cannot be read: %s", exc)
        return None


def _was(f: dict) -> Set[int]:
    """What a finding's page answered in the scan that listed it."""
    return set((f.get("detail") or {}).get("answered") or ())


def _turned_away(now: Iterable[int], f: dict) -> str:
    """Why these answers are not the page the finding was on, or "". A refusal is the page
    when that is all it gave when the finding was seen."""
    was, got = _was(f), {s for s in now if s}
    if not got:
        return NO_ANSWER
    if got - _NOT_THE_PAGE or (got & was and was <= _NOT_THE_PAGE):
        return ""
    return "its page now answers HTTP %d, so nothing was tested" % min(got)


def _rule(f: dict) -> str:
    return str(f.get("identity")).partition(":")[0]


def _method(f: dict) -> str:
    return str((f.get("detail") or {}).get("method") or "GET").upper()


def _of(asked: Asked, f: dict) -> List[dict]:
    """The crawl's requests for a finding's page, by method and path."""
    where = (_method(f), str(f.get("path") or "/"))
    return [r for r in asked.requests if (r["method"], r["path"]) == where]


def _statuses(asked: Asked, f: dict, target: _Target) -> List[int]:
    """What a finding's page answered in this scan."""
    again = [s for u in _addresses(f, target) for s in asked.answered(u)]
    return sorted({*again, *(r["status"] for r in _of(asked, f))} - {0})


def _all_gone(asked: Asked) -> bool:
    """Whether nothing the crawl asked the target for is there."""
    return not any(200 <= r["status"] < 300 for r in asked.requests)


def _gone(answers: Iterable[List[int]], f: dict, asked: Asked) -> Optional[str]:
    """Why a page that is not there closes nothing yet, "" when it does, or None when each
    address of it answers. `answers` has a list for each. An error page that is all there
    ever was is not gone."""
    missing = [min(got) for got in answers if got and set(got) <= _NO_PAGE - _was(f)]
    if not missing:
        return None
    if _all_gone(asked):
        return ALL_GONE
    return "" if (f.get("detail") or {}).get(GONE) else GONE_NOW % min(missing)


def _refused(asked: Asked, f: dict) -> Dict[int, int]:
    """{status: how often} for the attack's requests to a finding's page that something in
    front of it refused. What the page gives everybody is not a refusal."""
    sent = asked.attacked.get((_method(f), str(f.get("path") or "/")), {})
    own = {r["status"] for r in _of(asked, f)}
    return {s: n for s, n in sent.items()
            if s in TURNED_AWAY or (s in _REFUSALS and s not in own)}


def _after_an_attack(f: dict, asked: Asked, target: _Target) -> str:
    """Why the attack that found this says nothing now, or "" when it was sent again."""
    ended = asked.attack.get(_rule(f))
    if ended != "Complete":
        return "the scan did not finish the attack that found it (%s)" % (ended or "not run")
    detail = f.get("detail") or {}
    param = str(detail.get("param") or "")
    reached = [r["status"] for r in _of(asked, f)
               if not param or param in r["fields"] or param.startswith("Header ")]
    gone = _gone([reached] if reached else
                 [asked.answered(u) for u in _addresses(f, target)], f, asked)
    if gone is not None:
        return gone
    sent = asked.attacked.get((_method(f), str(f.get("path") or "/")))
    if not reached or not sent:
        return NOT_ATTACKED
    # The attack that found it came through this firewall. A rate limit is another matter: it
    # refuses other requests each time.
    then = set(detail.get(REFUSED) or ()) - TURNED_AWAY
    now = {s: n for s, n in _refused(asked, f).items() if s not in then}
    if now:
        return REFUSED_NOW % (sum(now.values()), sum(sent.values()),
                              " and ".join(str(s) for s in sorted(now)))
    if _rule(f) not in asked.unnamed and (
            _rule(f), _method(f), str(f.get("path") or "/")) not in asked.by_rule:
        return UNANSWERED
    before, answered = int(detail.get(ANSWERED) or 0), _attacks_answered(asked, f)
    if answered < before * _ENOUGH:
        return CUT_OFF % (answered, before)
    return _turned_away(reached, f)


def _attacks_answered(asked: Asked, f: dict) -> int:
    sent = asked.attacked.get((_method(f), str(f.get("path") or "/")), {})
    return sum(n for status, n in sent.items() if status)


def _after_asking(f: dict, urls: List[str], asked: Asked) -> str:
    """Why asking for a finding's pages by themselves shows nothing, or "". Somebody has to
    get the page who was shown the fault before: the stranger, or the crawl."""
    if not urls or set(urls) - set(asked.again):
        return NOT_ASKED
    gone = _gone([asked.answered(u) for u in urls], f, asked)
    if gone is not None:
        return gone or next(filter(None, (_turned_away(asked.answered(u), f) for u in urls)), "")
    detail = f.get("detail") or {}
    if not detail.get(REPEATS):
        return next(filter(None, (_turned_away(asked.answered(u), f) for u in urls)), NOT_ALONE)
    for url in urls:
        asks = ([asked.again[url]] if detail.get(ALONE) else []) + (
            [asked.as_crawled[url]] if asked.as_crawled.get(url) else [])
        if not asks:
            return _turned_away(asked.again[url], f) or STRANGER
        why = [_turned_away(got, f) for got in asks]
        if all(why):
            return why[0]
    return ""


def _why_open(f: dict, scans: int, asked: Asked, target: _Target) -> str:
    """Why a finding this scan does not list is not shown fixed by it, or "". `scans` is how
    many saw it."""
    detail, rule, method = f.get("detail") or {}, _rule(f), _method(f)
    lost = _lost_host(f, target)
    if lost:
        return HOST_UNKNOWN % lost
    if rule in asked.attack or detail.get("attack"):
        return _after_an_attack(f, asked, target)
    sent = _of(asked, f)
    if rule.isdigit() and int(rule) in _BROWSER_RULES:
        sent = [r for r in sent if r["browser"]]
        if not sent or any("#" in u for u in _seen_at(f)):
            return ONLY_A_BROWSER
    elif method == "GET":
        left = int(detail.get(LEFT) or 0)
        return (_after_asking(f, _addresses(f, target), asked)
                or (NOT_KEPT % left if left else ""))
    if not sent:
        return NOT_SENT % method
    statuses = [r["status"] for r in sent]
    gone = _gone([statuses], f, asked)
    if gone is not None:
        return gone
    if method != "GET" and rule in asked.stopped:
        return RULE_STOPPED
    return _turned_away(statuses, f) or _by_chance(scans)


def _by_chance(scans: int) -> str:
    return SEEN_BY_ONE if scans < 2 else ""


def _key(f: dict) -> Tuple[str, str, str]:
    return (_rule(f), str(f.get("path") or "/"),
            str((f.get("detail") or {}).get("param") or ""))


def _still_there(now: dict, was: dict, asked: Optional[Asked], target: _Target
                 ) -> Tuple[List[str], int]:
    """The older addresses of a finding that this scan did not list it at, and how many were
    ever left out for the limit. One whose session has ended is dropped. One that gave no
    answer, or a login or an error, is kept, since the fault may still be there: a page that is
    gone has a rule of its own (`_gone`). An attack is judged by page and parameter, whatever
    the address, so its finding keeps none."""
    if (now.get("detail") or {}).get("attack") or _method(now) != "GET":
        return [], 0
    listed = {_as_asked(u) for u in _seen_at(now)}
    kept: Dict[str, str] = {}
    alike: Dict[Tuple[str, ...], int] = {}
    left = int((was.get("detail") or {}).get(LEFT) or 0)
    for url in (*_seen_at(was), *_also_at(was)):
        at = _as_asked(url)
        if at in listed or at in kept or not target.holds(url):
            continue
        if asked and set(asked.answered(at)) == {_OVER} and _OVER not in _was(was):
            continue
        names = tuple(sorted({k for k, _v in parse_qsl(urlsplit(at).query, True)}))
        if len(kept) == _MOST_ALSO or alike.get(names, 0) == _MOST_ALIKE:
            left += 1
            continue
        kept[at], alike[names] = url, alike.get(names, 0) + 1
    return list(kept.values()), left


def _for_the_next(f: Finding, was: dict, asked: Optional[Asked], target: _Target) -> Finding:
    """The finding with what the scan that will not list it has to know: the names it was
    found under, what its page and the attack on it were answered, and whether ZAP lists it
    for that page by itself, and for whom. One that was not asked for keeps what an earlier
    scan found out."""
    detail, before = dict(f.detail or {}), was.get("detail") or {}
    also, left = _still_there(f._asdict(), was, asked, target)
    for key, value in ((ALSO, also), (LEFT, left)):
        detail.pop(key, None)
        if value:
            detail[key] = value
    f = f._replace(detail=detail)
    now = f._asdict()
    detail[HOSTS] = sorted({_host_of(u) for u in _seen_at(now) + also if target.holds(u)})
    if asked is None:
        return f._replace(detail=detail)
    got = _statuses(asked, now, target)
    if got:
        detail["answered"] = got
    refused = sorted(_refused(asked, now))
    if refused:
        detail[REFUSED] = refused
    if _attacks_answered(asked, now) and (_rule(now) in asked.attack or detail.get("attack")):
        detail[ANSWERED] = _attacks_answered(asked, now)
    urls = _addresses(now, target)
    asked_all = bool(urls) and not set(urls) - set(asked.again)
    for mark, listed in ((REPEATS, asked.alone), (ALONE, asked.plain)):
        detail.pop(mark, None)
        if _key(now) in listed or (not asked_all and before.get(mark)):
            detail[mark] = True
    return f._replace(detail=detail)


def on_target(found: List[Finding], ctx: RunContext) -> List[Finding]:
    """The findings that are on the target."""
    target = _Target(ctx.target)
    return [f for f in found if not _elsewhere(f._asdict(), target)]


def _still_open(before: Open, why: str) -> Finding:
    """An open finding this scan did not see, with the reason. A page that is gone is marked,
    for the next scan to say so again, and the mark goes when this one said anything else."""
    f = carried(before, why)
    detail = {k: v for k, v in (f.detail or {}).items() if k != GONE}
    if why in {GONE_NOW % status for status in _NO_PAGE}:
        detail[GONE] = True
    return f._replace(detail=detail)


def _app_is_gone(asked: Optional[Asked], before: Dict[str, Open]) -> str:
    """The words for a target that gave pages when its open findings were found, and gives
    none now, or ""."""
    if asked is None or not _all_gone(asked):
        return ""
    if not any(200 <= int(s) < 300 for was in before.values() for s in _was(was.finding)):
        return ""
    said = sorted({r["status"] for r in asked.requests} - {0})
    return ("the target gives no page any more: all it answered was HTTP %s"
            % ", ".join(str(s) for s in said) if said else "the target gave no answer")


def settle_unlisted(found: List[Finding], ctx: RunContext, raw_file: str) -> Looked:
    """Decide each finding that was open on this target and is not in this scan."""
    target = _Target(ctx.target)
    asked = read_asked(raw_file, target)
    before = _open_findings(ctx)
    record: Dict[str, Any] = {"listed_again": [], "fixed": [], "other_host": [], "not_seen": {},
                              "pages": len(asked.again) if asked else 0}
    kept: List[Finding] = []
    here: Set[str] = {f.identity for f in found}
    for ident in sorted(set(before) - here):
        was = before[ident].finding
        if _elsewhere(was, target) and not _lost_host(was, target):
            record["other_host"].append(ident)
        elif asked and _key(was) in asked.listed | asked.alone:
            record["listed_again"].append(ident)
            again = _still_open(before[ident], "")
            kept.append(_for_the_next(again, was, asked, target))
        else:
            why = (_why_open(was, before[ident].scans, asked, target) if asked
                   else NOT_WRITTEN)
            if why:
                record["not_seen"][ident] = why
                kept.append(_still_open(before[ident], why))
            else:
                record["fixed"].append(ident)
    listed = [_for_the_next(f, before[f.identity].finding if f.identity in before else {},
                            asked, target) for f in found]
    notes = _notes(record) + ([API_OPEN] if asked and not asked.api else [])
    return Looked(listed + kept, record, notes, _app_is_gone(asked, before))


def _notes(record: Dict[str, Any]) -> List[str]:
    """What the stage line says of the findings that were open."""
    said = (("listed_again", "%d of them not in ZAP's report, and there when the page was asked "
                             "for again"),
            ("not_seen", "%d of them not seen this time and still open"),
            ("fixed", "%d from before fixed: ZAP looked again and does not list them"),
            ("other_host", "%d from before were on other hosts, and are not listed any more"))
    return [words % len(record[key]) for key, words in said if record[key]]


__all__ = [
    'ALL_GONE',
    'ALONE',
    'ALSO',
    'ANSWERED',
    'API_OPEN',
    'CUT_OFF',
    'GONE',
    'GONE_NOW',
    'HOSTS',
    'HOST_UNKNOWN',
    'LEFT',
    'NOT_ALONE',
    'NOT_ASKED',
    'NOT_ATTACKED',
    'NOT_KEPT',
    'NOT_SENT',
    'NOT_WRITTEN',
    'NO_ANSWER',
    'ONLY_A_BROWSER',
    'REFUSED',
    'REFUSED_NOW',
    'RULE_STOPPED',
    'SEEN_BY_ONE',
    'STRANGER',
    'UNANSWERED',
    'Asked',
    'Looked',
    'on_target',
    'read_asked',
    'settle_unlisted',
    'write_open',
]
