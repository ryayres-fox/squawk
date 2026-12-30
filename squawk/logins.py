"""A login in a profile or in a target's address, found before any scanner starts.

A profile's extra arguments go on a scanner's command line. Every program on the machine can
read that while the scan runs, and the run keeps it in its evidence. So a profile that holds a
login is refused, and so is an address with one in it. Schemathesis and nuclei read one from a
file, and the profile then names the file (measured with 4.36.3 and 3.11.1).

What is refused: an option that takes a login, any header, a login inside another option's
value, and one inside an address. A bare word after an option that is not known here cannot be
told from a setting, and it is not refused.
"""

import re
from typing import Sequence

#: How a scanner takes a login without one on its command line.
OTHER_WAY = {
    "schemathesis": 'put it in a file and name that: extra_args = ["--auth-wfc", "/full/path"]',
    "nuclei": 'put it in a file and name that: extra_args = ["-secret-file", "/full/path"]',
    "trivy": "trivy reads TRIVY_USERNAME, TRIVY_PASSWORD and TRIVY_REGISTRY_TOKEN from the "
             "environment",
}

#: The options that take a header. Any header is refused: `X-Team: …` can be a key too.
_HEADER = {"schemathesis": ("-H", "--header"), "nuclei": ("-H", "--H", "-header", "--header"),
           "trivy": ("--custom-headers",)}
#: Options that take a login, and whose name does not say so.
_LOGIN = {"schemathesis": ("-a",)}
#: The scanners that also read `-Hname: value`, with nothing between.
_JOINED = frozenset({"schemathesis"})

_LOGIN_OPTION = re.compile(
    r"--?(?:[a-z0-9]+[-_])*(?:auth|[a-z0-9]*token|password|passwd|pass|pwd|secret|credentials?|"
    r"(?:api|access|secret)[-_]?key)", re.I)
_LOGIN_INSIDE = re.compile(
    # A name and its value: `http.password=x`, `?token=x`, `Cookie: x`.
    r"(?:^|[^a-z])(?:password|passwd|pwd|pass|token|secret|(?:api|access|secret)[-_.]?key|"
    r"authorization|cookie)[\"']?\s*[=:]\s*[^\s,]"
    # A login as HTTP sends it, whatever it is the value of.
    r"|\b(?:bearer|basic)\s+[a-z0-9+/._~=-]{6}"
    # ZAP's rule that writes something into each request.
    r"|\breplacer\.\S*\breplacement=\S"
    # `https://user:password@host`, and a token alone before the @.
    r"|://[^/\s@:]*:[^/\s@]+@|\bhttps?://[^/\s@]+@"
    # The same with no scheme. An image has its digest there: `alpine:3@sha256:…`.
    r"|^[^/\s@:]+:[^/\s@]+@(?!sha256:)", re.I)

IN_THE_ADDRESS = ("the address has a login in it. It would be on each scanner's command line and "
                  "in the evidence. Leave it out; `docs/SETUP.md` says how a scanner gets one")


def login_inside(text: str) -> bool:
    """Whether a text holds a login that can be told as one."""
    return _LOGIN_INSIDE.search(text) is not None


def masked(text: str) -> str:
    """A text for the log: as it is, or that it held a login."""
    return "(left out: it holds a login)" if login_inside(text) else text


def login_in(tool: str, args: Sequence[str]) -> str:
    """Which of a scanner's extra arguments is a login, in words that do not repeat it. ""
    when none is."""
    for n, arg in enumerate(args):
        option, eq, value = arg.partition("=")
        if arg.startswith("-") and (_LOGIN_OPTION.fullmatch(option)
                                    or option in _LOGIN.get(tool, ())):
            return option
        if option in _HEADER.get(tool, ()):
            # nuclei also takes the name of a file here, and that has no colon.
            if ":" in (value if eq else "".join(args[n + 1:n + 2])):
                return option
        elif tool in _JOINED and re.match(r"-[Ha][^-=\s]", arg):
            return arg[:2]
        if login_inside(arg):
            return "argument %d" % (n + 1)
    return ""


__all__ = [
    'IN_THE_ADDRESS',
    'OTHER_WAY',
    'login_in',
    'login_inside',
    'masked',
]
