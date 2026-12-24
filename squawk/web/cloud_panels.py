"""The panels of the cloud page, one function for each reading."""

from typing import List, Optional, Tuple

from squawk.analysis import (
    OUTSIDE_REACH,
    READING_STALE_HOURS,
    analyzer_agreement,
    analyzer_caveats,
    analyzer_findings,
    analyzer_summary,
    compare_readings,
    container_findings,
    container_summary,
    dataservice_caveats,
    dataservice_findings,
    dataservice_summary,
    edge_findings,
    edge_gaps,
    edge_summary,
    enablement_summary,
    frontdoor_caveats,
    frontdoor_findings,
    frontdoor_summary,
    headline_facts,
    iam_caveats,
    iam_summary,
    interface_owners,
    inventory_caveats,
    inventory_notes,
    inventory_summary,
    org_summary,
    partial_caveat,
    reach_words,
    reading_age,
    split_regions,
    storage_caveats,
    storage_findings,
    storage_summary,
    watching_gaps,
)
from squawk.core import _rows, as_text, mask_account, redact_identifiers, self_command
from squawk.evidence import list_runs
from squawk.markup import E
from squawk.web.cloud_parts import (
    _cloud_reading,
    _finding_rows,
    _ledger_row,
    _num,
    _panel,
    _partial_notice,
    _read_raw,
    _unavailable,
    _unavailable_banner,
    _unreadable_note,
    drill_link,
)
from squawk.web.layout import human_hours
from squawk.web.parts import _why

STATE_COLOURS = {"on": "var(--ok)", "off": "var(--high)",
                 "partial": "var(--gap)", "unknown": "var(--muted)"}


def _state_pill(state: str) -> str:
    colour = STATE_COLOURS.get(state, "var(--muted)")
    return ("<span class='pill' style='border:1px solid %s;color:%s;"
            "font-size:.68rem;letter-spacing:.04em;text-transform:uppercase'>"
            "%s</span>" % (colour, colour, E(state)))


def _named_regions(regions: "List[str]", cap: int = 4) -> str:
    """A region list a person reads, capped — the full list is one click away."""
    names = [as_text(r) for r in regions]
    if len(names) <= cap:
        return ", ".join(names)
    return "%s and %d more" % (", ".join(names[:cap]), len(names) - cap)


def _service_tile(row: dict) -> str:
    """One service: is it watching, where is it not, and what does it do.

    The state word is the headline because it is the question. The region
    count sits under it because "on" and "on in 1 of 17 regions" are different
    answers and only one of them is this account's."""
    colour = STATE_COLOURS.get(row["state"], "var(--muted)")
    # The region list is capped at four with "and N more", so on an account
    # with seventeen regions the ones a reader most wants are the ones the tile
    # cannot show. Each phrase links to the full list, which is what the
    # services_on / services_off / services_unknown views hold -- three drill
    # keys that existed and that nothing on the page linked to.
    bits = []
    if row["off"]:
        bits.append(drill_link("services_off",
                               E("off in %s" % _named_regions(row["off"]))))
    if row["unknown"]:
        bits.append(drill_link(
            "services_unknown",
            E("could not tell in %s" % _named_regions(row["unknown"]))))
    note = ""
    if bits:
        note = ("<div class='muted' style='font-size:.72rem;margin-top:.3rem'>%s"
                "</div>" % " \u00b7 ".join(bits))
    sample = ""
    if row["sample"]:
        sample = ("<div class='muted' style='font-size:.72rem;margin-top:.15rem'>"
                  "%s</div>" % E(row["sample"]))
    detail = E(row["detail"] or "\u2014")
    if row["on"]:
        detail = drill_link("services_on", detail)
    return ("<div class='card tight'>"
            "<div style='display:flex;justify-content:space-between;gap:.5rem;"
            "align-items:center'><b style='font-size:.9rem'>%s</b>%s</div>"
            "<div class='mono' style='font-size:1.05rem;font-weight:700;"
            "color:%s;margin-top:.35rem'>%s</div>"
            "<div class='muted' style='font-size:.72rem'>%s</div>%s%s</div>"
            % (E(row["label"]), _state_pill(row["state"]), colour,
               detail, E(row["what"]), sample, note))


def cloud_watching_panel(root: str, inventory: "Optional[dict]" = None) -> str:
    """What is on, what is off, and where — from the newest enablement read.

    An account with GuardDuty off in sixteen of seventeen regions looks, to
    every tool that reads only Security Hub, exactly like an account with
    nothing wrong in sixteen regions. This is the panel that refuses to let
    that stand."""
    data, row, _man = _cloud_reading(root, "cloudenable")
    if data is None:
        return _unavailable("What is watching this account", row, _man)
    summary = enablement_summary(data)
    tiles = "".join(_service_tile(r) for r in summary["services"])

    feats = summary["guardduty_features"]
    strip = ""
    if feats["on"] or feats["off"]:
        pills = "".join(
            "<span class='pill' style='font-size:.68rem;border:1px solid %s;"
            "color:%s'>%s</span>"
            % (("var(--ok)", "var(--ok)", E(f)) if f in feats["on"]
               else ("var(--muted)", "var(--muted)", E(f)))
            for f in sorted(feats["on"] + feats["off"]))
        strip = ("<div class='card tight'><div class='muted' style='font-size:"
                 ".72rem;letter-spacing:.06em;text-transform:uppercase;"
                 "margin-bottom:.4rem'>GuardDuty features &mdash; %d on, %d off"
                 "</div><div style='display:flex;flex-wrap:wrap;gap:.3rem'>%s"
                 "</div></div>" % (len(feats["on"]), len(feats["off"]), pills))

    gaps = watching_gaps(inventory or {}, summary)
    blind = ""
    if gaps:
        blind = ("<div class='card tight' style='border-left:4px solid var(--crit)'>"
                 "<h3 style='margin:0 0 .35rem'>Running, and not watched</h3>"
                 "<ul style='font-size:.85rem;margin:0 0 0 1rem'>%s</ul></div>"
                 % "".join("<li>%s</li>" % _why(g) for g in gaps))

    unread = ""
    if summary["regions_unread"]:
        unread = ("<p class='muted' style='font-size:.78rem;margin:.4rem 0 0'>"
                  "%d region(s) were never asked: %s. Nothing above covers them."
                  "</p>" % (len(summary["regions_unread"]),
                            E(", ".join(summary["regions_unread"][:8]))))

    return (_partial_notice(row)
            + "<h2 style='margin:1.2rem 0 0'>What is watching this account</h2>"
            "<p class='muted' style='font-size:.82rem;margin:.25rem 0 .6rem'>"
            "%d service check(s) across %d of %d enabled region(s), %d read-only "
            "API call(s). Off and <i>could not tell</i> are different answers "
            "and are shown as different words.</p>"
            "<div class='grid cols-3' style='margin-bottom:.7rem'>%s</div>%s%s%s"
            % (sum(1 for _ in summary["services"]), summary["regions_read"],
               summary["regions_enabled"], summary["api_calls"],
               tiles, strip, blind, unread))


# The headline facts are named for what they say, not for the count they are
# drawn from, so this says which set each one expands to.
HEADLINE_DRILL = {"regions": "regions_active", "instances": "running",
                  "reachable": "public_instances", "open": "risky_open_groups",
                  "roles": "broad_roles", "unread": "regions_unread",
                  "denied": "regions_denied"}


def cloud_estate_banner(root: str) -> str:
    """How much of the estate this reading covers, said before anything else.

    Every number below it is a count about one account. On a standalone
    account that is the estate; in an organization it is a fraction, and the
    same number then means something different. Putting this last would be
    letting the reader form the wrong impression first and correcting it
    afterwards."""
    data, _row, _man = _cloud_reading(root, "cloudorg")
    if data is None:
        return _unavailable_banner(_row, _man)
    if not data:
        return ""
    summary = org_summary(data)
    if summary["standalone"]:
        return ("<div class='card tight' style='border-left:4px solid var(--ok);"
                "margin:.6rem 0'><b>One account, and it is the whole estate.</b> "
                "<span class='muted'>This account is not part of an AWS "
                "Organization, so every count below covers all of it.</span>"
                "</div>")
    if summary["org_error"]:
        return ("<div class='card tight' style='border-left:4px solid var(--gap);"
                "margin:.6rem 0'><b>How much of the estate this covers is "
                "unknown.</b> <span class='muted'>The organization could not be "
                "read (%s). Everything below is about this account; whether "
                "there are others is not known.</span></div>"
                % E(summary["org_error"]))
    total = summary["accounts_total"]
    if total <= 1:
        # The stage learned this account IS in an organization -- it has an
        # org id and did not report standalone -- and the account list either
        # was refused or holds this account alone. `list-accounts` is the call
        # a member account is usually not allowed to make, so the refusal is
        # the ORDINARY case for a read-only audit role. It arrived here under
        # `org_error` and never reached this card; and a
        # one-account organization, whose list answered in full, was told its
        # coverage was unknown.
        if summary["org_id"] and summary.get("accounts_error"):
            return ("<div class='card tight' style='border-left:4px solid "
                    "var(--gap);margin:.6rem 0'><b>This account is in an AWS "
                    "Organization, and how much of it this covers is not "
                    "known.</b> <span class='muted'>The organization answered "
                    "and its account list did not: %s. Listing the accounts "
                    "needs a permission the identity reading this does not "
                    "have, which is the usual answer for a member account. "
                    "Every count below is about this one account. Whether that "
                    "is the whole estate or one account of many is the "
                    "question this reading could not settle, and unread is not "
                    "clean.%s</span></div>"
                    % (_why(summary["accounts_error"]),
                       " This is the organization's management account, so the "
                       "permission is more likely to be grantable here."
                       if summary["is_management"] else ""))
        if summary["org_id"] and total == 1:
            return ("<div class='card tight' style='border-left:4px solid "
                    "var(--ok);margin:.6rem 0'><b>One account, and it is the "
                    "whole organization.</b> <span class='muted'>The "
                    "organization answered and its account list holds this "
                    "account alone, so every count below covers all of it."
                    "</span></div>")
        if summary["org_id"]:
            return ("<div class='card tight' style='border-left:4px solid "
                    "var(--gap);margin:.6rem 0'><b>This account is in an AWS "
                    "Organization whose account list came back empty.</b> "
                    "<span class='muted'>The organization answered and listed "
                    "no active account, not even this one. Every count below "
                    "is about this one account, and unread is not clean."
                    "</span></div>")
        return ""
    unread = len(summary["accounts_unread"])
    reachable = summary["accounts_reachable"]
    extra = ""
    if reachable > 1:
        extra = (" <span class='muted'>%d account(s) are reachable from this "
                 "machine with profiles you already have — run again with "
                 "<span class='mono'>AWS_PROFILE</span> set to each.</span>"
                 % reachable)
    return ("<div class='card tight' style='border-left:4px solid var(--high);"
            "margin:.6rem 0'><b>This is 1 of %d accounts in the "
            "organization.</b> <span class='muted'>Every count below is about "
            "this one account, not the estate. %d account(s) have no "
            "configured profile here, so nothing on this page covers them — "
            "unread is not clean.%s</span>%s</div>"
            % (total, unread, extra,
               "<p class='muted' style='font-size:.78rem;margin:.4rem 0 0'>"
               "This is the organization's management account.</p>"
               if summary["is_management"] else ""))


def cloud_storage_panel(root: str) -> str:
    """Where the data is, and what is keeping people out of it."""
    data, row, _man = _cloud_reading(root, "cloudstore")
    if data is None:
        return _unavailable("Where the data is", row, _man)
    if not data:
        return ""
    summary = storage_summary(data)
    blocked = data.get("account_block_on") is True
    c = summary["counts"]
    tiles = "".join(
        "<div class='card tight'><div style='line-height:1.1'>%s</div>"
        "<div style='font-size:.8rem;margin-top:.2rem'>%s</div></div>"
        % (_num(key, value,
                "var(--high)" if weight and value else "inherit", "700",
                "1.4rem"), E(label))
        for key, value, label, weight in (
            ("buckets", summary["bucket_total"], "S3 buckets", False),
            # A tile that says "0" over a bucket whose policy status was
            # refused is a zero over nothing. The count of
            # unreadable buckets travels on the label.
            ("buckets_public", c["buckets_public"],
             "with a public policy%s" % _unreadable_note(c["buckets_unreadable"]),
             True),
            ("buckets_unencrypted", c["buckets_unencrypted"],
             "with no default encryption%s"
             % _unreadable_note(c["buckets_unreadable"]), True),
            ("databases", c["databases"], "databases", False),
            ("databases_public", c["databases_public"], "publicly accessible", True),
            ("databases_unencrypted", c["databases_unencrypted"],
             "with unencrypted storage", True)))

    raw_inv, _r2, _m2 = _cloud_reading(root, "cloudinv")
    # Through the shared renderer. Three panels each carried their own copy of
    # it, and each copy had a slightly different severity-to-colour map -- so
    # a `low` finding was grey on one panel and the default gap colour on
    # another, and only one of the three would have picked up a new level.
    found = _finding_rows(
        storage_findings(data, raw_inv),
        "No bucket is public and no database is reachable from the internet. "
        "AWS evaluated each bucket policy itself and said so — this is not a "
        "guess from the policy text.", row=row)

    caveats = "".join("<li>%s</li>" % E(x)
                      for x in storage_caveats(summary, blocked))
    return (_partial_notice(row)
            + "<h2 style='margin:1.2rem 0 .3rem'>Where the data is</h2>"
            "<p class='muted' style='font-size:.82rem;margin:0 0 .6rem'>"
            "%d bucket(s) and %d database(s), read in %d read-only API "
            "call(s). Whether a bucket is public is AWS's own answer, from "
            "<span class='mono'>get-bucket-policy-status</span> — nothing here "
            "reimplements policy evaluation.</p>"
            "<div class='grid cols-3' style='margin-bottom:.7rem'>%s</div>"
            "<div class='card tight'>%s</div>"
            "<div class='card tight' style='border-left:4px solid var(--gap);"
            "margin-top:.6rem'><h3 style='margin:0 0 .35rem'>What this does "
            "not tell you</h3><ul class='muted' style='font-size:.82rem;"
            "margin:0 0 0 1rem'>%s</ul></div>"
            % (summary["bucket_total"], c["databases"], summary["api_calls"],
               tiles, found, caveats))


def cloud_containers_panel(root: str, inventory: "Optional[dict]" = None) -> str:
    """ECS and EKS — the compute an account has when it has no instances."""
    data, row, _man = _cloud_reading(root, "cloudcontain")
    raw_inv, _r2, _m2 = _cloud_reading(root, "cloudinv")
    if data is None:
        return _unavailable("What runs in containers", row, _man)
    if not data:
        return ""
    summary = container_summary(data)
    c = summary["counts"]
    tiles = "".join(
        "<div class='card tight'><div style='line-height:1.1'>%s</div>"
        "<div style='font-size:.8rem;margin-top:.2rem'>%s</div></div>"
        % (_num(key, value,
                "var(--high)" if weight and value else "inherit", "700",
                "1.4rem"), E(label))
        for key, value, label, weight in (
            ("eks_clusters", c["eks_clusters"], "EKS clusters", False),
            ("eks_public", c["eks_public"], "with a public API endpoint", True),
            ("eks_without_logs", c["eks_without_logs"],
             "with no control-plane logging", True),
            ("ecs_services", c["ecs_services"], "ECS services", False),
            ("ecs_public", c["ecs_public"], "assigning public addresses", True),
            ("ecs_tasks", c["ecs_tasks"], "running tasks", False)))
    found = _finding_rows(
        container_findings(data, raw_inv),
        "No cluster answers the internet without an address restriction, and "
        "no service puts its tasks on a public address. The endpoints and the "
        "subnets were read, not assumed.", row=row)
    caveats = "".join("<li>%s</li>" % E(x) for x in (
        (["More clusters or services exist in at least one region than were "
          "examined, so these counts are a floor. Raise cloud_max_items in a "
          "profile."] if summary.get("truncated") else [])
        + ["A task's own IAM role is not read, so the four-leg combination an "
         "instance gets — public address, route, a world-open rule and a role "
         "that can do far more than read — cannot be built for a task. The "
         "one combination that would justify a critical here is the one this "
         "does not read.",
         "Task definitions are not read, so an environment variable holding a "
         "secret would not appear here.",
         "Kubernetes itself is not read — only the AWS side of the cluster. "
         "RBAC, admission control and what runs in the cluster are invisible "
         "from the API this uses."]
        + (["%d region(s) were never reached." % len(summary["regions_unread"])]
           if summary["regions_unread"] else [])
        + partial_caveat(summary)))
    return _panel(
        "What runs in containers",
        "%d cluster(s) and %d service(s) across %d of %d enabled region(s), "
        "%d read-only API call(s). An account whose workloads are tasks has no "
        "instances to find." % (c["eks_clusters"], c["ecs_services"],
                                summary["regions_read"],
                                summary["regions_enabled"],
                                summary["api_calls"]),
        tiles, found, caveats, row=row)


def _outside_pairs(root: str) -> "List[Tuple[str, str]]":
    """What the readers on this page called reachable from outside, as
    (panel, name), from every reading that judges a kind the analyzer also
    reports on. The comparison used to take roles only, so a bucket both the
    storage reader and the analyzer flagged was "a disagreement"."""
    ours: List[Tuple[str, str]] = []
    raw_iam, _r, _m = _cloud_reading(root, "cloudiam")
    if raw_iam:
        iam = iam_summary(raw_iam)
        for role in (_rows(iam.get("roles_with_escalation"))
                     + _rows(iam.get("roles_already_admin"))):
            if as_text(role.get("reach")) in OUTSIDE_REACH:
                ours.append(("roles", as_text(role.get("name"))))
    raw_store, _r, _m = _cloud_reading(root, "cloudstore")
    if raw_store:
        for bucket in _rows(raw_store.get("buckets")):
            if bucket.get("public"):
                ours.append(("buckets", as_text(bucket.get("name"))))
    raw_data, _r, _m = _cloud_reading(root, "clouddata")
    if raw_data:
        regional = raw_data.get("regional")
        for per in (regional.values() if isinstance(regional, dict) else []):
            if not isinstance(per, dict):
                continue
            for panel in ("topics", "queues", "repositories"):
                for item in _rows(per.get(panel)):
                    if item.get("public"):
                        ours.append((panel, as_text(item.get("name"))))
    return ours


def cloud_analyzer_panel(root: str) -> str:
    """What AWS's own external-access analyzer found, beside what this page
    worked out by reading policies."""
    data, row, _man = _cloud_reading(root, "cloudanalyzer")
    if data is None:
        return _unavailable("What AWS says is reachable from outside", row, _man)
    if not data:
        return ""
    summary = analyzer_summary(data)
    c = summary["counts"]
    tiles = "".join(
        "<div class='card tight'><div style='line-height:1.1'>%s</div>"
        "<div style='font-size:.8rem;margin-top:.2rem'>%s</div></div>"
        % (_num(key, value,
                "var(--high)" if weight and value else "inherit", "700",
                "1.4rem"), E(label))
        for key, value, label, weight in (
            ("analyzers", c["analyzers"], "active analyzers", False),
            ("analyzer_findings", c["findings"], "resources reachable from "
             "outside the account", False),
            ("analyzer_public", c["public"], "of those, reachable by anyone",
             True),
            ("analyzer_external", c["external"], "by a named account or "
             "organization", True),
            ("analyzer_own_federation", c["own_federation"],
             "through this account's own identity federation", False)))

    # Both halves, always. A disagreement is the most interesting thing here.
    agree = analyzer_agreement(data, _outside_pairs(root))
    compare = ""
    parts = []
    if agree["asked"]:
        if agree["aws_only"]:
            parts.append("<li><b>%d</b> that AWS names and the policy readers "
                         "on this page do not: %s. AWS evaluated conditions, "
                         "SCPs and resource control policies; the readers "
                         "here cannot see any of the three, so this is the "
                         "answer to trust.</li>"
                         % (len(agree["aws_only"]),
                            E(", ".join(agree["aws_only"][:6]))))
        if agree["own_unpinned"]:
            parts.append("<li><b>%d</b> that AWS files under this account's "
                         "own federation and this page reads as reachable by "
                         "ANYONE: %s. AWS is right that the provider is this "
                         "account's; this page is right that nothing pins "
                         "which identity the provider admits. Both are true, "
                         "and the second is the finding.</li>"
                         % (len(agree["own_unpinned"]),
                            E(", ".join(agree["own_unpinned"][:6]))))
        if agree["ours_only"]:
            parts.append("<li><b>%d</b> that the policy readers name and AWS "
                         "does not: %s. Either something outside the policy "
                         "text stops the path — a boundary, an SCP — or the "
                         "resource is a kind the analyzer does not cover. "
                         "Both are worth knowing and neither is a false "
                         "alarm.</li>"
                         % (len(agree["ours_only"]),
                            E(", ".join(agree["ours_only"][:6]))))
        set_aside = agree["own_federation"] - len(agree["own_unpinned"])
        if parts and set_aside > 0:
            parts.append("<li>%d finding(s) are left out of this comparison on "
                         "purpose: roles the account's own OIDC and SAML "
                         "providers can assume, whose trust this page reads "
                         "as pinned. The analyzer counts a federated principal "
                         "as outside its zone of trust, so putting them here "
                         "would manufacture a disagreement about definitions "
                         "rather than about the account.</li>" % set_aside)
    if parts:
        compare = ("<div class='card tight' style='border-left:4px solid "
                   "var(--gap);margin-top:.6rem'><h3 style='margin:0 0 .35rem'>"
                   "Where AWS and this page disagree</h3>"
                   "<ul style='font-size:.85rem;margin:0 0 0 1rem'>%s</ul></div>"
                   % "".join(parts))
    elif agree["asked"] and agree["own_federation"]:
        compare = ("<div class='card tight' style='border-left:4px solid "
                   "var(--ok);margin-top:.6rem'><h3 style='margin:0 0 .35rem'>"
                   "Where AWS and this page agree</h3>"
                   "<p class='muted' style='font-size:.85rem;margin:0'>Nothing "
                   "outside this account's own control is named by either. The "
                   "%d finding(s) above are roles the account's own OIDC and "
                   "SAML providers can assume — the analyzer counts a "
                   "federated principal as outside its zone of trust, and this "
                   "page reads the same trust policies and finds each pinned "
                   "to a repository, a service account or an audience. Same "
                   "answer, different words.</p></div>"
                   % agree["own_federation"])
    unjudged = ""
    if agree["unjudged"]:
        unjudged = ("<li>%d finding(s) are about kinds the readers on this "
                    "page do not judge — %s — and are AWS's answer alone.</li>"
                    % (len(agree["unjudged"]),
                       E(", ".join(agree["unjudged"][:6]))))

    found = _finding_rows(
        analyzer_findings(data),
        "Every active analyzer answered and none reports a resource reachable "
        "from outside this account. That is AWS's own evaluation, not a "
        "reading of the policy text.", row=row,
        collapse=(("analyzer-own-federation", "analyzer_own_federation",
                   "resource(s) are reachable from outside the account only "
                   "because they trust a provider this account created — its "
                   "own EKS cluster, its own GitHub Actions OIDC, its own "
                   "SAML. That is how the federation works, not a grant to a "
                   "third party; what decides whether it is safe is the "
                   "condition on the claim, which the identity section of this "
                   "page reads. Every one of them is behind that number."),))
    caveats = ("".join("<li>%s</li>" % E(x) for x in analyzer_caveats(summary))
               + unjudged)
    return _panel(
        "What AWS says is reachable from outside",
        "%d active analyzer(s) across %d of %d enabled region(s), %d read-only "
        "API call(s). Access Analyzer evaluates the policy the way IAM does — "
        "this asks it what it found, rather than only whether it is on."
        % (c["analyzers"], summary["regions_read"], summary["regions_enabled"],
           summary["api_calls"]),
        tiles, found + compare, caveats, row=row)


def cloud_dataservices_panel(root: str) -> str:
    """Topics, queues, secrets and repositories — reachable by policy alone."""
    data, row, _man = _cloud_reading(root, "clouddata")
    if data is None:
        return _unavailable("Queues, topics, secrets and images", row, _man)
    if not data:
        return ""
    summary = dataservice_summary(data)
    c = summary["counts"]
    tiles = "".join(
        "<div class='card tight'><div style='line-height:1.1'>%s</div>"
        "<div style='font-size:.8rem;margin-top:.2rem'>%s</div></div>"
        % (_num(key, value,
                "var(--high)" if weight and value else "inherit", "700",
                "1.4rem"), E(label))
        for key, value, label, weight in (
            ("topics", c["topics"], "SNS topics", False),
            ("queues", c["queues"], "SQS queues", False),
            ("messaging_public", c["topics_public"] + c["queues_public"],
             "usable by any AWS principal", True),
            ("secrets", c["secrets"], "secrets", False),
            ("repositories", c["repositories"], "container repositories", False),
            ("repositories_public", c["repositories_public"],
             "repositories any principal can pull", True)))
    found = _finding_rows(
        dataservice_findings(data),
        "No topic, queue or repository admits a principal outside this "
        "account. Every resource policy was read, not assumed.", row=row)
    caveats = "".join("<li>%s</li>" % E(x)
                      for x in dataservice_caveats(summary))
    return _panel(
        "Queues, topics, secrets and images",
        "%d topic(s), %d queue(s), %d secret(s) and %d repository(ies) across "
        "%d of %d enabled region(s), %d read-only API call(s). These are "
        "reachable by policy alone — there is no subnet or security group "
        "between a caller and them."
        % (c["topics"], c["queues"], c["secrets"], c["repositories"],
           summary["regions_read"], summary["regions_enabled"],
           summary["api_calls"]),
        tiles, found, caveats, row=row)


def cloud_frontdoor_panel(root: str) -> str:
    """Where traffic from the internet actually arrives.

    Sits directly above the edge panel, because on an account with no public
    instances and no internet-facing load balancers this is the section that
    decides whether "0 reachable from the internet" is a finding or an
    artefact of not having looked."""
    data, row, _man = _cloud_reading(root, "cloudfront")
    if data is None:
        return _unavailable("Where traffic arrives", row, _man)
    if not data:
        return ""
    summary = frontdoor_summary(data)
    c = summary["counts"]
    tiles = "".join(
        "<div class='card tight'><div style='line-height:1.1'>%s</div>"
        "<div style='font-size:.8rem;margin-top:.2rem'>%s</div></div>"
        % (_num(key, value,
                "var(--high)" if weight and value else "inherit", "700",
                "1.4rem"), E(label))
        for key, value, label, weight in (
            ("apis", c["apis"], "API Gateway APIs", False),
            ("apis_public", c["apis_public"], "reachable from the internet", False),
            ("apis_with_open_routes", c["apis_with_open_routes"],
             "with routes that authenticate nothing", True),
            ("distributions", c["distributions_enabled"], "CloudFront distributions", False),
            ("distributions_without_waf", c["distributions_without_waf"], "with no web ACL", True),
            ("frontdoor_regions_unread", len(summary["regions_unread"]),
             "regions never reached", True)))

    found = _finding_rows(
        frontdoor_findings(data),
        "Every API route and every distribution was read, and none is open "
        "without authentication.", row=row)

    caveats = "".join("<li>%s</li>" % E(x) for x in frontdoor_caveats(summary))
    return (_partial_notice(row)
            + "<h2 style='margin:1.2rem 0 .3rem'>Where traffic arrives</h2>"
            "<p class='muted' style='font-size:.82rem;margin:0 0 .6rem'>"
            "%d API(s) and %d distribution(s) across %d of %d enabled "
            "region(s), %d read-only API call(s). An account with no public "
            "instance and no internet-facing load balancer can still have a "
            "front door here.</p>"
            "<div class='grid cols-3' style='margin-bottom:.7rem'>%s</div>"
            "<div class='card tight'>%s</div>"
            "<div class='card tight' style='border-left:4px solid var(--gap);"
            "margin-top:.6rem'><h3 style='margin:0 0 .35rem'>What this does "
            "not tell you</h3><ul class='muted' style='font-size:.82rem;"
            "margin:0 0 0 1rem'>%s</ul></div>"
            % (c["apis"], c["distributions"], summary["regions_read"],
               summary["regions_enabled"], summary["api_calls"], tiles, found,
               caveats))


def cloud_edge_panel(root: str, inventory: "Optional[dict]" = None) -> str:
    """What the internet can actually talk to.

    On a container-first account the instance count is the wrong denominator.
    A hundred and three interfaces against seven instances says the workloads
    are Lambda, ECS tasks and load balancers — and until this read, none of
    them were looked at, so every reachability answer was a clean result from
    checks that had no subject."""
    data, row, _man = _cloud_reading(root, "cloudedge")
    raw_inv, _r2, _m2 = _cloud_reading(root, "cloudinv")
    if data is None:
        return _unavailable("What the internet can talk to", row, _man)
    if not data:
        return ""
    summary = edge_summary(data)
    c = summary["counts"]
    tiles = "".join(
        "<div class='card tight'><div style='line-height:1.1'>%s</div>"
        "<div style='font-size:.8rem;margin-top:.2rem'>%s</div></div>"
        % (_num(key, value,
                "var(--high)" if weight and value else "inherit", "700",
                "1.4rem"), E(label))
        for key, value, label, weight in (
            ("functions", c["functions"], "Lambda functions", False),
            ("function_urls", c["urls"], "with a function URL", False),
            ("urls_without_auth", c["urls_without_auth"], "URLs with no authentication", True),
            ("load_balancers", c["load_balancers"], "load balancers", False),
            ("internet_facing", c["internet_facing"], "internet-facing", False),
            ("edge_unreadable", len(summary["unreadable"]),
             "reads that failed", True)))

    found = _finding_rows(
        edge_findings(data) + edge_gaps(raw_inv or {}, data),
        "No function URL is open without authentication, and no "
        "internet-facing load balancer admits the world on a risky port. The "
        "URLs and the groups were read, not assumed.", row=row)

    owners = interface_owners(raw_inv or {})
    strip = ""
    if owners:
        pills = "".join(
            "<span class='pill' style='font-size:.72rem'>%s &middot; %d</span>"
            % (E(name), count) for name, count in owners)
        strip = ("<div class='card tight' style='margin-top:.6rem'>"
                 "<div class='muted' style='font-size:.72rem;letter-spacing:"
                 ".06em;text-transform:uppercase;margin-bottom:.4rem'>What owns "
                 "the network interfaces &mdash; %d in total</div>"
                 "<div style='display:flex;flex-wrap:wrap;gap:.3rem'>%s</div>"
                 "<p class='muted' style='font-size:.75rem;margin:.4rem 0 0'>"
                 "Interfaces outnumber instances on any account that runs "
                 "containers or functions. This says by how much, and what the "
                 "difference is.</p></div>"
                 % (sum(n for _o, n in owners), pills))

    caveat = ""
    bits = []
    if summary["truncated"]:
        bits.append("more functions exist than were read, so the counts are a "
                    "floor")
    if summary["unreadable"]:
        bits.append("%d read(s) failed: %s"
                    % (len(summary["unreadable"]),
                       "; ".join(summary["unreadable"][:3])))
    if summary["regions_unread"]:
        bits.append("%d region(s) were never reached"
                    % len(summary["regions_unread"]))
    bits.extend(partial_caveat(summary))
    bits.append("A network load balancer carries no security group, so what it "
                "admits is decided by its listeners and by the groups on the "
                "targets behind it. Neither is read: an internet-facing one is "
                "reported as unknown rather than as clear.")
    bits.append("Container workloads are read in their own section of this "
                "page, so a task behind a load balancer is counted there and "
                "not here. API Gateway and CloudFront are read, in the "
                "section above this one.")
    caveat = ("<div class='card tight' style='border-left:4px solid var(--gap);"
              "margin-top:.6rem'><h3 style='margin:0 0 .35rem'>What this does "
              "not tell you</h3><ul class='muted' style='font-size:.82rem;"
              "margin:0 0 0 1rem'>%s</ul></div>"
              % "".join("<li>%s</li>" % E(b) for b in bits))

    return (_partial_notice(row)
            + "<h2 style='margin:1.2rem 0 .3rem'>What the internet can talk to</h2>"
            "<p class='muted' style='font-size:.82rem;margin:0 0 .6rem'>"
            "%d function(s) and %d load balancer(s) across %d of %d enabled "
            "region(s), %d read-only API call(s).</p>"
            "<div class='grid cols-3' style='margin-bottom:.7rem'>%s</div>"
            "<div class='card tight'>%s</div>%s%s"
            % (c["functions"], c["load_balancers"], summary["regions_read"],
               summary["regions_enabled"], summary["api_calls"], tiles, found,
               strip, caveat))


# The role findings, one card per reach. They shared one card headed
# "Reachable from outside, and able to grant itself more" -- which was true of
# the critical rows and false of the low ones about the organization's own
# accounts, and would have been false of the unknown ones about accounts the
# organization read could not place.
# Each card carries the drill key its members live behind, or "" when the page
# has no extractor for that set. The card lists eight at most, so without a key
# the ninth member is behind no number anywhere — which is the silent cap this
# page refuses (I12).
_ROLE_CARDS = (
    (("escalation-reachable-from-outside",
      "administrative-reachable-from-outside"), "var(--crit)",
     "Reachable from outside, and able to grant itself more",
     "Either half is ordinary. The combination is a path from outside this "
     "account to more permission than the role was given, and the two halves "
     "live in different documents.", "roles_reachable_from_outside"),
    (("role-trust-unsettled",), "var(--gap)",
     "Assumable from an account this run could not place",
     "The organization answered and its account list was refused, so whether "
     "the trusted account is a sibling or a stranger is unknown. Not a "
     "critical, and not nothing.", "roles_trust_unsettled"),
    (("role-assumable-within-the-organization",), "var(--muted)",
     "Assumable from within the organization",
     "An organization is a trust boundary somebody chose. Stated, not raised.",
     ""),
)


def _role_cards(rows: "List[dict]") -> str:
    out = []
    for keys, colour, title, blurb, drill in _ROLE_CARDS:
        mine = [r for r in rows if as_text(r.get("key")) in keys]
        if not mine:
            continue
        items = "".join(
            "<li><b class='mono'>%s</b> — %s<br>"
            "<span class='muted' style='font-size:.78rem'>%s</span></li>"
            % (E(as_text(r.get("role"))), _why(r.get("why")),
               _why("; ".join(r.get("escalation", [])[:2])))
            for r in mine[:8])
        # The count, linked to the set. Eight members are shown and the number
        # is exact, so a card with nine says nine and opens all nine.
        plain = "<b class='mono'>%d</b>" % len(mine)
        count = drill_link(drill, plain) if drill else plain
        rest = ("" if len(mine) <= 8 else
                "<li class='muted' style='font-size:.78rem'>and %d more, "
                "behind the count above</li>" % (len(mine) - 8))
        out.append("<div class='card tight' style='border-left:4px solid %s;"
                   "margin-top:.6rem'><h3 style='margin:0 0 .35rem'>%s %s</h3>"
                   "<p class='muted' style='font-size:.8rem;margin:0 0 .4rem'>"
                   "%s</p><ul style='font-size:.85rem;margin:0 0 0 1rem'>%s%s"
                   "</ul></div>"
                   % (colour, count, E(title), E(blurb), items, rest))
    return "".join(out)


def cloud_iam_panel(root: str) -> str:
    """Who exists in this account, and which of them can become more.

    The counts are the frame; the findings are the point. A user without MFA
    is worth a line, and a user without MFA that can attach itself a policy is
    a different sentence — so the second is not shown as a stronger version of
    the first, it replaces it."""
    data, row, _man = _cloud_reading(root, "cloudiam")
    if data is None:
        return _unavailable("Who can do what", row, _man)
    if not data:
        return ""
    summary = iam_summary(data)
    c = summary["counts"]
    tiles = "".join(
        "<div class='card tight'><div style='line-height:1.1'>%s</div>"
        "<div style='font-size:.8rem;margin-top:.2rem'>%s</div></div>"
        % (_num(key, value,
                "var(--high)" if weight and value else "inherit", "700",
                "1.4rem"), E(label))
        for key, value, label, weight in (
            ("users", c["users"], "IAM users", False),
            ("users_without_mfa", c["users_without_mfa"], "without an MFA device", True),
            ("users_with_keys", c["users_with_keys"], "with an active access key", True),
            ("iam_roles", c["roles"], "roles", False),
            ("roles_that_can_escalate", c["roles_that_can_escalate"],
             "roles that can grant themselves more", True),
            ("roles_already_admin", c.get("roles_already_admin", 0), "roles that are already "
             "administrative", False),
            ("roles_reachable_from_outside", c.get("roles_reachable_from_outside", 0),
             "of those, assumable from outside the account", True)))

    rows = []
    for row in summary["findings"]:
        colour = {"critical": "var(--crit)", "high": "var(--high)",
                  "info": "var(--muted)"}.get(row["severity"], "var(--gap)")
        extra = ""
        if row.get("escalation"):
            extra = ("<ul class='muted' style='font-size:.78rem;margin:.3rem 0 0 1rem'>"
                     "%s</ul>" % "".join("<li>%s</li>" % E(r)
                                         for r in row["escalation"][:6]))
        rows.append("<div style='border-left:3px solid %s;padding:.35rem 0 .35rem "
                    ".6rem;margin-bottom:.45rem'><b class='mono'>%s</b> "
                    "<span style='font-size:.85rem'>%s</span>%s</div>"
                    % (colour, E(row["user"]), _why(row["why"]), extra))
    found = ("".join(rows) if rows else
             "<p class='muted' style='font-size:.85rem;margin:0'>Every user has "
             "an MFA device, or has no credential that MFA would guard. That is "
             "a real negative — the devices and keys were read, not assumed.</p>")

    admin = ""
    if summary.get("roles_already_admin"):
        rows_admin = summary["roles_already_admin"]
        names = ", ".join(E(as_text(r.get("name"))) for r in rows_admin[:8])
        admin = ("<p class='muted' style='font-size:.8rem;margin:.6rem 0 0'>"
                 "<b>%d role(s)</b> are already administrative — they hold a "
                 "wildcard action, so there is nothing for them to escalate "
                 "to: <span class='mono'>%s</span>%s. That is a fact about how "
                 "the account is built, not a privilege-escalation path.</p>"
                 % (len(rows_admin), names,
                    " and more" if len(rows_admin) > 8 else ""))
    outside = _role_cards(summary.get("role_findings") or [])
    esc = ""
    if summary["roles_with_escalation"]:
        names = ", ".join(
            "%s <span class='muted'>(%s)</span>"
            % (E(as_text(r.get("name"))), E(reach_words(r)))
            for r in summary["roles_with_escalation"][:10])
        esc = ("<p class='muted' style='font-size:.8rem;margin:.6rem 0 0'>"
               "<b>%d role(s)</b> carry a permission that can grant more than "
               "they already hold: <span class='mono'>%s</span>%s. A role is "
               "only a path for whoever can assume it.</p>"
               % (len(summary["roles_with_escalation"]), names,
                  " and more" if len(summary["roles_with_escalation"]) > 10 else ""))

    caveats = "".join("<li>%s</li>" % E(c2) for c2 in iam_caveats(summary))
    return (_partial_notice(row)
            + "<h2 style='margin:1.2rem 0 .3rem'>Who can do what</h2>"
            "<p class='muted' style='font-size:.82rem;margin:0 0 .6rem'>"
            "%d principal(s) and %d policy(ies), read in %d API call(s). MFA "
            "and access keys are read per user; no credential report is "
            "generated, because generating one would be a write.</p>"
            "<div class='grid cols-3' style='margin-bottom:.7rem'>%s</div>"
            "<div class='card tight'>%s%s</div>"
            "<div class='card tight' style='border-left:4px solid var(--gap);"
            "margin-top:.6rem'><h3 style='margin:0 0 .35rem'>What this does not "
            "settle</h3><ul class='muted' style='font-size:.82rem;margin:0 0 0 "
            "1rem'>%s</ul></div>"
            % (c["users"] + c["roles"] + c["groups"], c["policies"],
               summary["api_calls"], tiles, found, outside + esc + admin,
               caveats))


def cloud_change_panel(root: str) -> str:
    """What changed between the two newest readings.

    Named things first, counts second. A count that moved is a question — why
    are there three more subnets? — and a named thing that appeared or vanished
    is usually the answer. Most diffs are shown the other way round, which is
    why most diffs need a second tool to interpret."""
    # A comparison is only as good as the two readings under it. A run whose
    # inventory stage failed is not a reading, so it is not one of the two --
    # otherwise "nothing changed" would be measured against an empty payload
    # and every resource in the account would read as vanished.
    pairs = []
    for man in list_runs(root):
        if man.get("service") != "cloudinventory":
            continue
        row = _ledger_row(man, "cloudinv")
        if row is None or row.get("status") != "ok":
            continue
        inv = _read_raw(man, "cloud-inventory.json")
        if inv:
            pairs.append((man, inv, _read_raw(man, "cloud-enablement.json")))
        if len(pairs) == 2:
            break
    if len(pairs) < 2:
        return ("<h2 style='margin:1.2rem 0 .3rem'>What changed since the last "
                "reading</h2><div class='card tight'><p class='muted' style="
                "'font-size:.82rem;margin:0'>Only one reading is on record, so "
                "there is nothing to compare it against yet. Run the inventory "
                "again and this fills in — a second reading is what turns a "
                "snapshot into a trend.</p></div>")
    (new_man, new_inv, new_en), (old_man, old_inv, old_en) = pairs
    diff = compare_readings(old_inv, new_inv, old_en, new_en)

    def pill(text, weight=""):
        colour = "var(--high)" if weight == "warn" else "var(--muted)"
        return ("<span class='pill' style='border:1px solid %s;color:%s;"
                "font-size:.75rem'>%s</span>" % (colour, colour, E(text)))

    blocks = []
    if diff["watching"]:
        blocks.append("<div style='display:flex;flex-wrap:wrap;gap:.35rem;"
                      "margin-bottom:.5rem'>%s</div>"
                      % "".join(pill("%s in %s: %s → %s%s"
                                     % (r["label"], r["region"], r["before"],
                                        r["after"],
                                        " · %s" % r["why"] if r["why"] else ""),
                                     r["weight"])
                                for r in diff["watching"]))
    named = ([("appeared", r) for r in diff["appeared"][:12]]
             + [("vanished", r) for r in diff["vanished"][:12]])
    if named:
        blocks.append("<div style='display:flex;flex-wrap:wrap;gap:.35rem;"
                      "margin-bottom:.5rem'>%s</div>"
                      % "".join(pill("%s: %s %s in %s"
                                     % (word, r["kind"], r["id"], r["region"]))
                                for word, r in named))
    extra = len(diff["appeared"]) + len(diff["vanished"]) - 24
    if extra > 0:
        blocks.append("<p class='muted' style='font-size:.78rem;margin:0 0 .5rem'>"
                      "… and %d more named change(s); the evidence has them all."
                      "</p>" % extra)
    if diff["moved"]:
        blocks.append("<div style='display:flex;flex-wrap:wrap;gap:.35rem'>%s</div>"
                      % "".join(pill("%s: %d → %d (%+d)"
                                     % (r["label"], r["before"], r["after"],
                                        r["delta"]), r["weight"])
                                for r in diff["moved"]))
    if not diff["changes"]:
        blocks.append("<p class='muted' style='font-size:.85rem;margin:0'>"
                      "Nothing changed, over readings that covered the same "
                      "ground both times. That is a result, not an absence of "
                      "one.</p>")
    gaps = ""
    if diff["incomparable"]:
        gaps = ("<details style='margin-top:.6rem'><summary class='muted' "
                "style='font-size:.8rem;cursor:pointer'>%d path(s) could not be "
                "compared — said out loud rather than reported as \u201cno "
                "change\u201d</summary><ul class='muted' style='font-size:.8rem;"
                "margin:.4rem 0 0 1rem'>%s</ul></details>"
                % (len(diff["incomparable"]),
                   "".join("<li>%s</li>" % _why(w) for w in diff["incomparable"])))
    apart = ""
    if diff.get("apart_hours") is not None:
        apart = " · %s apart" % human_hours(diff["apart_hours"])
    return ("<div style='display:flex;justify-content:space-between;"
            "align-items:baseline;flex-wrap:wrap;gap:.6rem;margin:1.2rem 0 .3rem'>"
            "<h2 style='margin:0'>What changed since the last reading</h2>"
            "<span class='muted' style='font-size:.8rem'>%d change(s)%s</span>"
            "</div>"
            "<div class='card tight'>"
            "<p class='muted' style='font-size:.8rem;margin:0 0 .55rem'>"
            "<span class='mono'>%s</span> → <span class='mono'>%s</span>. "
            "A count that moved is a question; a named thing that appeared or "
            "vanished is usually the answer.</p>%s%s</div>"
            % (diff["changes"], apart, E(diff["from"] or old_man["run_id"]),
               E(diff["to"] or new_man["run_id"]), "".join(blocks), gaps))


def _reading_header(summary: dict, man: dict) -> str:
    """Where these numbers came from, said before any of them are shown.

    A figure on a page is worth what the reader knows about its provenance:
    which identity took it, when, and what it cost. And the page must not imply
    it is live — everything below is one saved reading, so it dates itself and
    says how old it is rather than letting a reader assume it is now."""
    age = reading_age(summary)
    who = redact_identifiers(summary.get("read_as") or "")
    bits = ["account <span class='mono'>%s</span>"
            % E(mask_account(summary.get("account")))]
    if who:
        bits.append("read as <span class='mono'>%s</span>" % E(who))
    if summary.get("read_at"):
        bits.append("<span class='mono'>%s</span>" % E(summary["read_at"]))
    if age is not None:
        bits.append("%s ago" % E(human_hours(age)))
    if summary.get("api_calls"):
        bits.append("%d read-only API call(s) in %ss"
                    % (summary["api_calls"], summary.get("elapsed_seconds", 0)))
    stale = ""
    if age is not None and age >= READING_STALE_HOURS:
        # Not an error. An estate changes, and a snapshot cannot know what
        # happened after it was taken — so the page says which estate it is
        # describing rather than quietly describing the wrong one.
        stale = ("<div class='card tight' style='border-left:4px solid var(--gap);"
                 "margin:.5rem 0'><b>This reading is %s old.</b> "
                 "<span class='muted'>An estate changes; a stale snapshot "
                 "describes the estate that was. Take a fresh one with "
                 "<span class='mono'>SQUAWK_CLOUD_ACK=1 %s</span>, or with "
                 "the button above.</span></div>"
                 % (E(human_hours(age)), E(self_command("--run cloudinventory"))))
    return ("<h2 style='margin:0'>What is in this account</h2>"
            "<p class='muted' style='font-size:.82rem;margin:.25rem 0 0'>%s.<br>"
            "Every figure below is from that one saved reading — a page load "
            "costs nothing and dates itself. %d resources across %d of %d "
            "enabled region(s).</p>%s"
            % (" &middot; ".join(bits), summary["resources"],
               summary["regions_read"], summary["regions_enabled"], stale))


def _headline_row(summary: dict) -> str:
    """The few numbers worth reading before the rest of the page."""
    cells = []
    for fact in headline_facts(summary):
        colour = "var(--high)" if (fact["weight"] == "warn"
                                   and fact["value"] not in ("0", "—")) else "inherit"
        cells.append(
            "<div class='card tight'><div style='line-height:1.1'>%s</div>"
            "<div style='font-size:.8rem;margin-top:.2rem'>%s</div>"
            "<div class='muted' style='font-size:.72rem;margin-top:.15rem'>%s</div>"
            "</div>" % (_num(HEADLINE_DRILL.get(fact["key"], fact["key"]),
                             fact["value"], colour, "700", "1.5rem"),
                        E(fact["label"]), E(fact["note"])))
    return ("<div class='grid cols-3' style='margin:.7rem 0'>%s</div>"
            % "".join(cells))


def _inv_tile(domain: dict) -> str:
    """One domain tile: the headline, then each count with its meaning.

    Counts that carry a security meaning are coloured; the rest are plain
    facts. A tile of twelve identical grey numbers is a table pretending to be
    a dashboard."""
    rows = []
    for item in domain["items"]:
        weight = item["weight"] if item["count"] else ""
        colour = {"warn": "var(--high)", "note": "var(--accent)"}.get(weight,
                                                                     "inherit")
        rows.append(
            "<div style='display:flex;justify-content:space-between;gap:.8rem;"
            "align-items:baseline;padding:.22rem 0'>"
            "<span class='muted' style='font-size:.8rem'>%s</span>%s</div>"
            % (E(item["label"]),
               _num(item["key"], item["count"], colour,
                    "700" if weight == "warn" else "500")))
    return ("<div class='card tight'><h3 style='margin:0 0 .45rem'>%s</h3>%s</div>"
            % (E(domain["label"]), "".join(rows)))


def cloud_inventory_panel(root: str) -> "Tuple[str, dict]":
    """What the account actually contains, from the newest inventory read.

    The first real run examined 318 resources across 17 regions and the screen
    said "0 findings" and nothing else. The reasoning had run; the inventory it
    reasoned over was in a raw file nobody opens. An operator asking "what is
    out there" was handed a zero."""
    data, row, man = _cloud_reading(root, "cloudinv")
    if data is None:
        return _unavailable("What is in this account", row, man), {}
    summary = inventory_summary(data)
    tiles = "".join(_inv_tile(d) for d in summary["domains"])

    ports = summary["world_open_ports"]
    ports_line = ""
    if ports:
        ports_line = ("<p class='muted' style='font-size:.8rem;margin:.6rem 0 0'>"
                      "Admitted from anywhere, somewhere in the account: "
                      "<span class='mono'>%s</span></p>"
                      % E(", ".join(ports[:12])))

    head = _reading_header(summary, man or {})
    facts = _headline_row(summary)

    # Regions that hold only the default VPC are one fact, not sixteen rows.
    rows, default_only = split_regions(summary)
    body = "".join(
        "<tr><td class='mono'>%s</td><td>%d</td><td>%s</td><td>%d</td>"
        "<td>%s</td><td>%s</td><td>%s</td></tr>"
        % (E(r["region"]), r["vpcs"],
           _count_cell(r["public_subnets"], r["subnets"], "note"),
           r["groups"],
           _count_cell(r["risky_open_groups"], r["world_open_groups"]),
           _count_cell(r["public_instances"], r["running"]),
           ("<span class='mono' style='color:var(--gap)'>%s</span>"
            % E(", ".join(r["unreadable"]))) if r["unreadable"]
           else "<span class='muted'>&mdash;</span>")
        for r in rows)
    if default_only:
        body += ("<tr><td class='muted' colspan='7' style='padding-top:.55rem'>"
                 "<b>%d region(s)</b> hold nothing but the default VPC AWS "
                 "created there — no instances, no interfaces, nothing admitted "
                 "on a risky port: <span class='mono' style='font-size:.78rem'>"
                 "%s</span></td></tr>"
                 % (len(default_only),
                    E(", ".join(r["region"] for r in default_only))))
    if not body:
        body = ("<tr><td colspan='7' class='muted'>Every region read came back "
                "empty. That is a real answer — it is what an account with no "
                "networking in those regions looks like.</td></tr>")
    table = ("<div class='card tight'><div style='overflow-x:auto'><table>"
             "<thead><tr><th>Region</th><th>VPCs</th><th>Public subnets</th>"
             "<th>Groups</th><th>Open to the world, on a risky port</th>"
             "<th>Reachable instances</th><th>Could not read</th></tr></thead>"
             "<tbody>%s</tbody></table></div>%s</div>" % (body, ports_line))

    notes = inventory_notes(summary)
    worth = ""
    if notes:
        worth = ("<div class='card tight' style='border-left:4px solid var(--high)'>"
                 "<h3 style='margin:0 0 .35rem'>Worth knowing</h3>"
                 "<ul style='font-size:.85rem;margin:0 0 0 1rem'>%s</ul></div>"
                 % "".join("<li>%s</li>" % E(n) for n in notes))
    caveats = "".join("<li>%s</li>" % E(c) for c in inventory_caveats(summary))
    limits = ("<div class='card tight' style='border-left:4px solid var(--gap)'>"
              "<h3 style='margin:0 0 .35rem'>What this does not tell you</h3>"
              "<ul class='muted' style='font-size:.82rem;margin:0 0 0 1rem'>"
              "%s</ul></div>" % caveats)

    # The notice every other panel carries above its numbers when a read was
    # refused; these two did not.
    return ("%s%s%s<div class='grid cols-4' style='margin:.7rem 0'>%s</div>%s%s%s"
            % (_partial_notice(row), head, facts, tiles, table, worth, limits),
            summary)


def _count_cell(n: int, of: "Optional[int]", weight: str = "warn") -> str:
    """A count with its denominator, coloured by what a non-zero one means.
    `4 of 12` says more than `4`, and a zero stays grey either way."""
    tail = "<span class='muted'> of %d</span>" % of if of else ""
    if not n:
        return "<span class='muted'>0%s</span>" % (" of %d" % of if of else "")
    colour = "var(--high)" if weight == "warn" else "var(--accent)"
    return ("<span class='mono' style='font-weight:%s;color:%s'>%d</span>%s"
            % ("700" if weight == "warn" else "600", colour, n, tail))


__all__ = [
    "HEADLINE_DRILL",
    "STATE_COLOURS",
    "cloud_analyzer_panel",
    "cloud_change_panel",
    "cloud_containers_panel",
    "cloud_dataservices_panel",
    "cloud_edge_panel",
    "cloud_estate_banner",
    "cloud_frontdoor_panel",
    "cloud_iam_panel",
    "cloud_inventory_panel",
    "cloud_storage_panel",
    "cloud_watching_panel",
]
