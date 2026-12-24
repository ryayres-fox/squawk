"""HTML building blocks shared by the web UI and the report: the escapers,
the severity colours and marks, the icons, and the small pieces drawn with
them.

`E` for text and attributes, `script_json` for data inside a `<script>` block.
Every page uses these two and no other: a structure test fails when another
module escapes HTML by its own means. `static_text` reads the styles and
scripts in `static/`, which the pages carry inline."""

import html
import json
import pkgutil
from typing import Any, Dict, Optional

from squawk.core import SEVERITY_ORDER

E = html.escape


# What JSON may not carry into an HTML <script> block as written. `</script>`
# ends the block wherever it appears, even inside a string, so a scanned file
# named `x</script><img onerror=...>` ran as script on the triage page. `<!--`
# changes how the block is parsed, `&` and `>` are escaped with `<` for the
# same reason, and U+2028/U+2029 end a line in older JavaScript. Each becomes
# its \u escape, which JSON.parse and a script read as the same character.
_SCRIPT_UNSAFE = {"<": "\\u003c", ">": "\\u003e", "&": "\\u0026",
                  "\u2028": "\\u2028", "\u2029": "\\u2029"}


def script_json(value: object, **dumps_kw: Any) -> str:
    """`value` as JSON that is safe inside an HTML <script> block: no `<`,
    `>`, `&` or line separator appears raw, whatever the strings hold."""
    text = json.dumps(value, **dumps_kw)
    return "".join(_SCRIPT_UNSAFE.get(ch, ch) for ch in text)


def static_text(name: str) -> str:
    """A style or script from `squawk/static/`, to write into a page.

    Pages carry them inline: a saved page or report is one file, and there is
    no second request to fail. `pkgutil` reads from a checkout and from inside
    the zipapp alike. A missing file raises as the module loads, so a build
    that left one out does not start, rather than serving a bare page."""
    data = pkgutil.get_data("squawk", "static/" + name)
    if data is None:
        raise FileNotFoundError("squawk/static/%s is not in this build" % name)
    return data.decode("utf-8")


# Lightness descends with severity so the ramp survives grayscale; the letter
# marker (C/H/M/L/I) is the primary signal, color is reinforcement (WCAG 1.4.1).
SEV_COLORS = {"critical": "var(--crit)", "high": "var(--high)",
              "medium": "var(--med)", "low": "var(--low)",
              "info": "var(--info)", "unknown": "var(--unknown)"}
SEV_MARKS = {"critical": "C", "high": "H", "medium": "M",
             "low": "L", "info": "I", "unknown": "?"}

# Small stroke icons keep the shell reading like a product, not a script.
ICONS = {
    "overview": "<path d='M3 3h7v7H3zM14 3h7v4h-7zM14 10h7v11h-7zM3 13h7v8H3z'/>",
    "scan": "<circle cx='12' cy='12' r='3'/><path d='M12 2v3M12 19v3M2 12h3M19 12h3"
            "M20 12a8 8 0 1 1-8-8'/>",
    "findings": "<path d='M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01'/>",
    "history": "<circle cx='12' cy='12' r='9'/><path d='M12 7v5l3 2'/>",
    "shield": "<path d='M12 2l8 3v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V5z'/>",
    "triage": "<path d='M9 11l3 3 8-8M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5"
              "a2 2 0 0 1 2-2h11'/>",
    "baselines": "<path d='M12 3v18M3 12h18M7.5 7.5l9 9M16.5 7.5l-9 9'/>",
    "reports": "<path d='M6 2h9l5 5v15H6z'/><path d='M14 2v6h6M9 13h8M9 17h8'/>",
    "rescan": ("<path d='M3 12a9 9 0 0 1 15-6.7L21 8M21 3v5h-5'/>"
               "<path d='M21 12a9 9 0 0 1-15 6.7L3 16M3 21v-5h5'/>"),
    "compare": ("<path d='M12 3v18'/><path d='M7 8l-4 4 4 4'/>"
                "<path d='M17 8l4 4-4 4'/>"),
    "priority": "<path d='M5 21V4h11l-2 4 2 4H5'/>",
    "cloud": "<path d='M7 18a4 4 0 0 1-.6-8 6 6 0 0 1 11.3-1.5A4 4 0 0 1 17 18z'/>",
}


def icon(name: str, cls: str = "") -> str:
    return ("<svg viewBox='0 0 24 24' class='%s' stroke-linecap='round' "
            "stroke-linejoin='round'>%s</svg>" % (cls, ICONS.get(name, "")))


def sev_pill(sev: str, count: Optional[int] = None) -> str:
    c = SEV_COLORS.get(sev, "var(--info)")
    mark = SEV_MARKS.get(sev, "?")
    label = E(sev) if count is None else "%s %d" % (E(sev), count)
    return ("<span class='pill' style='color:%s;"
            "background:color-mix(in srgb,%s 13%%,transparent);"
            "border-color:color-mix(in srgb,%s 42%%,transparent)'>"
            "<span class='mark' style='background:%s'>%s</span>%s</span>"
            % (c, c, c, c, mark, label))


def sev_donut(counts: Dict[str, int]) -> str:
    total = sum(counts.get(s, 0) for s in SEVERITY_ORDER)
    if not total:
        return ("<div class='donut' style='background:conic-gradient(var(--low) 0 100%%)'>"
                "<div class='hole'><span class='big'>0</span>"
                "<span class='lab'>findings</span></div></div>")
    stops, acc = [], 0.0
    for s in SEVERITY_ORDER:
        n = counts.get(s, 0)
        if not n:
            continue
        frac = n / total * 100.0
        stops.append("%s %.2f%% %.2f%%" % (SEV_COLORS[s], acc, acc + frac))
        acc += frac
    grad = "conic-gradient(%s)" % ", ".join(stops)
    label = ", ".join("%d %s" % (counts.get(sv, 0), sv)
                      for sv in SEVERITY_ORDER if counts.get(sv, 0))
    return ("<div class='donut' role='img' aria-label='%s' title='%s' "
            "style='background:%s'><div class='hole'>"
            "<span class='big'>%d</span><span class='lab'>findings</span></div></div>"
            % (E(label), E(label), grad, total))


def sev_breakdown(counts: Dict[str, int]) -> str:
    total = sum(counts.get(s, 0) for s in SEVERITY_ORDER) or 1
    bar = "".join(
        "<span style='width:%.2f%%;background:%s' title='%s: %d'></span>"
        % (counts.get(s, 0) / total * 100.0, SEV_COLORS[s], s, counts.get(s, 0))
        for s in SEVERITY_ORDER if counts.get(s, 0))
    # Each count links to exactly the findings behind it. A number that
    # references data and cannot be opened is a number the reader has to take
    # on trust, which is the thing this tool exists not to ask for.
    rows = "".join(
        "<a class='sevrow' href='/estate?sev=%s' style='text-decoration:none;"
        "color:inherit' title='Every %s finding across the estate'>"
        "<span class='lbl'><span class='mark' style='background:%s'>%s</span>%s"
        "</span><b>%d</b></a>"
        % (s, s, SEV_COLORS[s], SEV_MARKS[s], s, counts.get(s, 0))
        for s in SEVERITY_ORDER if s != "unknown")
    return "<div class='sevbar'>%s</div>%s" % (bar, rows)


def empty_state(icon_name: str, title: str, msg: str, cta: str = "") -> str:
    return ("<div class='empty'>%s<h3>%s</h3><p>%s</p>%s</div>"
            % (icon(icon_name), E(title), E(msg), cta))


__all__ = [
    'ICONS',
    'SEV_COLORS',
    'SEV_MARKS',
    'E',
    'empty_state',
    'icon',
    'script_json',
    'sev_breakdown',
    'sev_donut',
    'sev_pill',
    'static_text',
]
