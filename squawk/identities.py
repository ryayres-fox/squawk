"""How a finding is named, and what a finding an older run recorded is named today.

An identity is the name every page, diff, deadline and decision finds a finding by.
Two kinds of identity were wrong. A check of an API was named after a hash of every
operation it failed on, so one more failing operation closed the finding and opened
another. A cloud resource was named without its region, so a function in one region and
its namesake in another were one finding, with one decision.

The rules for both live here, once: for the normalizers that write an identity, and for
the reader that brings an older run's names up to date.

A sealed run is never rewritten. `findings_today` works from what the run recorded,
so an old name becomes exactly the names its own findings would have now.
"""

from typing import Dict, List, Tuple

#: The scanners whose identities were named otherwise in a run before schema 2.
RENAMED_SCANNERS = frozenset({
    "schemathesis", "awscli", "cloudedge", "cloudstore", "cloudfront", "cloudanalyzer",
    "cloudcontain", "clouddata"})

#: How a Security Hub resource says "the account", with no resource in it.
_THE_ACCOUNT = "AWS::::Account:"


def operation_identity(code: str, operation: str) -> str:
    """A failed API check on one operation: `ST105:GET /me`. The operation carries no
    host, so a target served at another address keeps its findings."""
    return "%s:%s" % (code, operation or "all")


def operation_place(title: str, operation: str) -> Tuple[str, Dict[str, str]]:
    """(path, detail) for a check that failed on `operation`. A step that is not one
    operation (`Stateful tests`) has no path."""
    method, _, path = operation.partition(" ")
    if not path.startswith("/"):
        method = path = ""
    return path, {"description": "%s: on %s" % (title, operation) if operation else title,
                  "evidence": operation, "operation": operation, "method": method}


def cloud_identity(domain: str, key: str, resource: str, region: str,
                   title: str = "") -> str:
    """A cloud finding: `edge:lambda-url-without-auth:us-east-1:export`. The region comes
    before the resource, which can hold a colon of its own.

    It is left out where it says nothing. A bucket's name is taken across all regions,
    and its region can be unreadable one day and not the next. CloudFront has no region.
    An IAM role is one role, and Access Analyzer reports it from every region it runs in,
    with the kind of resource first in the title. A region that could not be read is its
    own resource."""
    everywhere = (region in ("", "global", resource) or key.startswith("bucket-")
                  or title.startswith("AWS::IAM::"))
    return ":".join([domain, key] + ([] if everywhere else [region]) + [resource])


def control_identity(control: str, account: str, resource: str, region: str) -> str:
    """A failed Security Hub control. A resource's own id tells it from its namesakes. A
    control on the account names none, and is answered once per region."""
    ident = "%s:%s:%s" % (control, account, resource)
    alone = resource and not resource.startswith(_THE_ACCOUNT)
    return ident if alone or not region else "%s:%s" % (ident, region)


def _with_region(finding: dict) -> dict:
    """An older run's cloud finding, named with the region it recorded."""
    ident, path = str(finding.get("identity") or ""), str(finding.get("path") or "")
    if finding.get("scanner") == "awscli":
        region = str((finding.get("detail") or {}).get("region") or "")
        control, _, rest = ident.partition(":")
        account, _, resource = rest.partition(":")
        return dict(finding, identity=control_identity(control, account, resource, region))
    domain, _, rest = ident.partition(":")
    key, _, resource = rest.partition(":")
    region = path[len("aws:"):] if path.startswith("aws:") else ""
    return dict(finding, identity=cloud_identity(domain, key, resource, region,
                                                 str(finding.get("title") or "")))


def _by_operation(finding: dict) -> List[dict]:
    """One finding per operation, from an older run's finding for all of them."""
    detail = finding.get("detail") or {}
    ops = detail.get("operations")
    if not isinstance(ops, list) or not ops:
        return [finding]
    kept = {k: v for k, v in detail.items() if k != "operations"}
    out = []
    for op in sorted({str(o) for o in ops}):
        path, place = operation_place(str(finding.get("title") or ""), op)
        out.append(dict(finding, path=path, detail=dict(kept, **place),
                        identity=operation_identity(str(detail.get("rule") or ""), op)))
    return out


def findings_today(finding: dict) -> List[dict]:
    """What a finding recorded before schema 2 is named today: itself, or several."""
    if finding.get("scanner") == "schemathesis":
        return _by_operation(finding)
    if finding.get("scanner") in RENAMED_SCANNERS:
        return [_with_region(finding)]
    return [finding]


__all__ = [
    'RENAMED_SCANNERS',
    'cloud_identity',
    'control_identity',
    'findings_today',
    'operation_identity',
    'operation_place',
]
