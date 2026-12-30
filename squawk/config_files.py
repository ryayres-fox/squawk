"""What a configuration file that is no Kubernetes one is, by its name and its text.

trivy and checkov leave such a file out without a word when it does not parse. Each kind here
is one they always list when it does (trivy 0.77.0, checkov 3.4.15, 2026-12-30), so one that
is not on the list was not read. checkov names a broken CloudFormation, ARM or plan file
itself, so those are here for trivy only.

A kind is told by its text, since Squawk carries no YAML parser, and only by text that has
something in it for the scanner to list: a pipeline that does nothing but include another is
never listed. `tests/test_config_files.py` holds the table to the real scanners.
"""

import json
import re
from typing import Callable, NamedTuple, Optional, Tuple

#: Whether the scanner always lists a file of the kind that parses, or does for some.
SURE = "sure"
PERHAPS = "perhaps"


def _top(*names: str) -> Callable[[str], bool]:
    """Every one of these is a key at the top of a YAML text."""
    keys = [re.compile(r"""^["']?(?:%s)["']?[ \t]*:""" % name, re.M) for name in names]
    return lambda text: all(key.search(text) for key in keys)


def _some(*patterns: str) -> Callable[[str], bool]:
    """Every one of these is somewhere in the text."""
    found = [re.compile(p, re.M) for p in patterns]
    return lambda text: all(p.search(text) for p in found)


#: What checkov looks at in a playbook, and the block of a play it looks in.
_MODULE = re.compile(
    r"""^[ \t]*(?:-[ \t]+)?["']?(?:(?:ansible\.builtin\.)?(?:uri|get_url|yum|apt|dnf)|block"""
    r"""|paloaltonetworks\.panos\.panos_\w+)["']?[ \t]*:""", re.M)
_TASKS = re.compile(r"^([ \t]*)tasks:[ \t]*(?:#.*)?\n((?:\1[ \t-].*\n?|[ \t]*(?:#.*)?\n)*)", re.M)
_HOSTS = re.compile(r"^(?:-[ \t]+|[ \t]+)hosts[ \t]*:", re.M)
_NAMED_TASK = re.compile(r"^\s*-\s+name:\s+", re.M)
_A_LIST = re.compile(r"\A(?:[ \t]*(?:#.*|---.*|%.*)?\n)*-[ \t]")


def _tasks_for_checkov(text: str) -> bool:
    """Whether a playbook, or the tasks of a role, has a task checkov lists the file for. It
    reads a file only when a task in it has a name, and not `pre_tasks` or `handlers`."""
    if not _NAMED_TASK.search(text) or not _A_LIST.match(text):
        return False
    where = [m.group(2) for m in _TASKS.finditer(text)] if _HOSTS.search(text) else [text]
    return any(_MODULE.search(tasks) for tasks in where)


class Form(NamedTuple):
    """One kind of configuration file, as one scanner reads it."""
    tool: str
    framework: str          # the scanner's own name for the kind
    path: "re.Pattern[str]"
    says: Callable[[str], bool]
    listed: str = SURE


def _form(tool: str, framework: str, path: str, says: Callable[[str], bool],
          listed: str = SURE) -> Form:
    return Form(tool, framework, re.compile(r"(?:.*/)?(?:%s)\Z" % path, re.S), says, listed)


#: An image for the whole pipeline, or one inside a step. One that a service has is no use.
_IMAGE = re.compile(r"^image[ \t]*:|^([ \t]*)-[ \t]+step[ \t]*:.*\n(?:\1[ \t]{2}.*\n)*?"
                    r"\1[ \t]{3,}image[ \t]*:", re.M)
_YAML, _JSON = r"[^/]*\.ya?ml", r"[^/]*\.json"
_JOBS = _some(r"""^[ \t]*(?:-[ \t]+)?["']?jobs["']?[ \t]*:""")

FORMS: Tuple[Form, ...] = (
    _form("trivy", "cloudformation", _YAML,
          lambda text: _top("Resources")(text) and _some("AWS::|Custom::")(text)),
    _form("trivy", "cloudformation", _JSON,
          _some(r'[{,]\s*"Resources"\s*:', "AWS::|Custom::|AWSTemplateFormatVersion")),
    _form("trivy", "azure-arm", _JSON, _some(r"[dD]eploymentTemplate\.json")),
    _form("trivy", "terraformplan-json", _JSON,
          _some('"terraform_version"', '"(?:planned_values|resource_changes)"')),
    _form("trivy", "ansible", _YAML,
          _some(r"""^[ \t]*(?:-[ \t]+)?["']?(?:amazon\.aws\.)?s3_bucket["']?[ \t]*:"""), PERHAPS),
    _form("checkov", "github_actions", r"\.github/workflows/" + _YAML,
          _some(r"""^["']?jobs["']?[ \t]*:[ \t]*(?:#.*)?$""", r"^[ \t]+\S")),
    _form("checkov", "gitlab_ci", r"[^/]*\.gitlab-ci\.ya?ml",
          _some(r"""^[ \t]+["']?(?:script|before_script|image|services)["']?[ \t]*:""")),
    _form("checkov", "bitbucket_pipelines", r"[^/]*bitbucket-pipelines\.ya?ml",
          lambda text: _top("pipelines")(text) and bool(_IMAGE.search(text))),
    _form("checkov", "circleci_pipelines", r"\.circleci/(?:.*/)?[^/]*config\.ya?ml",
          _top("version")),
    _form("checkov", "azure_pipelines", r"[^/]*azure-pipelines\.ya?ml", _JOBS),
    _form("checkov", "serverless", r"serverless\.ya?ml",
          _some(r"^functions[ \t]*:[ \t]*(?:#.*)?$", r"\baws\b")),
    _form("checkov", "openapi", _YAML, _top("openapi|swagger", "info")),
    _form("checkov", "openapi", _JSON, _some(r'[{,]\s*"(?:openapi|swagger)"\s*:',
                                             r'[{,]\s*"info"\s*:')),
    _form("checkov", "ansible", _YAML, _tasks_for_checkov),
    _form("checkov", "ansible", _YAML, lambda text: bool(
        _NAMED_TASK.search(text) and _MODULE.search(text)), PERHAPS),
)
#: The kinds one scanner reads as one with others: what a plan holds is reported in the
#: Terraform files it was made from.
SHARED = frozenset({"terraformplan-json"})


def form_of(tool: str, path: str, content: bytes) -> Optional[Form]:
    """What this file is to this scanner, when the scanner's list says whether it was read.
    None for a JSON file that parses: a scanner reads one or has no interest in it."""
    text = content.decode("utf-8-sig", "replace").replace("\r\n", "\n").replace("\r", "\n")
    path = path.replace("\\", "/")
    fits = [f for f in FORMS if f.tool == tool and f.path.match(path) and f.says(text)]
    if fits and path.endswith(".json"):
        try:
            json.loads(text)
            return None
        except (ValueError, RecursionError):
            pass
    return fits[0] if fits else None


__all__ = ["FORMS", "PERHAPS", "SHARED", "SURE", "Form", "form_of"]
