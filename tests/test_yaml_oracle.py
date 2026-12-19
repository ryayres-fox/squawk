"""The workflow text-scan detectors, checked against a real YAML parser.

Squawk reads GitHub workflow files with a targeted text scan, because the
package is standard library only (I13). Three detectors are built on it:
`_oidc_grant` (does the workflow grant `id-token: write`), `_cloud_cred_use`
(does a step use a cloud-credential action) and `_runner_use` (does a job run
on a self-hosted runner). A hand-written reader of a format Squawk does not own
needs an oracle: here PyYAML, installed for the tests only and never imported
by the package.

Hypothesis builds a workflow as data, then renders it to text in the styles
real files use: block and flow collections, three quote styles, keys quoted or
plain, comments with quotes in them, block scalars and multi-line quoted
values holding look-alike lines, apostrophes in plain values, both sequence
indents, two indent widths, CRLF. The same bytes go to the detector and to
PyYAML. The renderer is checked first: PyYAML must read back exactly the data
that was drawn, or the example is a renderer bug and fails as one.

What each test enforces, for every detector:

- `unresolved` is always allowed. It is "can't tell", never a clean (I8).
- Otherwise the detector's answer must be the one PyYAML's reading gives.
  `none` where the parser sees a grant, a credential action or a self-hosted
  runner is a false clean; `declared` where it sees none is a false alarm.
- Where the file uses no construct the detector documents as out of its
  reach, `unresolved` is not allowed either, so the test cannot pass by the
  detector giving up.

Not generated: anchors and aliases, tags, explicit `?` keys, flow
collections that wrap across lines, and tab indentation. The detectors call
each of these `unresolved`, and the probe-set tests in `test_assets.py` pin
that; a generator for them is a known gap, not a claim.

Missing PyYAML or Hypothesis skips this file on a workstation. Under CI
(`CI` set, as GitHub sets it in every job) it is an import error, so the
oracle cannot quietly stop running.
"""
import json
import os

import pytest

try:
    import yaml
    from hypothesis import HealthCheck, given, settings
    from hypothesis import strategies as st
except ImportError:
    if os.environ.get("CI"):
        raise
    pytest.skip("PyYAML and Hypothesis are test-only; not installed here",
                allow_module_level=True)

from squawk.stages import _cloud_cred_use, _oidc_grant, _runner_use

from workflow_shapes import SHAPES

# --------------------------------------------------------------- the oracle
#
# What GitHub would see, read from PyYAML's parse. Three states, like the
# detectors: "declared", "none", or "unknown" where the answer depends on
# something the file does not hold (an expression, a custom runner label, a
# called workflow).

CRED_ACTIONS = {"aws-actions/configure-aws-credentials", "azure/login",
                "google-github-actions/auth"}
HOSTED = {"ubuntu-latest", "ubuntu-24.04", "windows-2022", "macos-14",
          "ubuntu-24.04-arm"}


def _jobs(doc):
    jobs = doc.get("jobs") if isinstance(doc, dict) else None
    return [j for j in (jobs or {}).values() if isinstance(j, dict)]


def oracle_oidc(doc):
    """Workflow-level or job-level `permissions` granting the OIDC token."""
    def grants(p):
        return p == "write-all" or (isinstance(p, dict) and p.get("id-token") == "write")
    found = grants(doc.get("permissions")) or any(
        grants(j.get("permissions")) for j in _jobs(doc))
    return "declared" if found else "none"


def oracle_cloud(doc):
    """A step whose `uses` names a cloud-credential action."""
    unknown = False
    for job in _jobs(doc):
        for step in job.get("steps") or []:
            uses = step.get("uses") if isinstance(step, dict) else None
            if not isinstance(uses, str):
                continue
            name = uses.split("@", 1)[0]
            if "${{" in name:
                unknown = True
            elif "/".join(name.split("/")[:2]).lower() in CRED_ACTIONS:
                return "declared"
    return "unknown" if unknown else "none"


def _label_set(labels):
    low = [x.lower() for x in labels]
    if "self-hosted" in low:
        return "declared"
    if low and all(x in HOSTED for x in low):
        return "hosted"
    return "unknown"


def _job_runner(job):
    ro = job.get("runs-on")
    if ro is None:
        return "unknown"                      # a called workflow: not in this file
    if isinstance(ro, str):
        if ro.startswith("${{ matrix.") and ro.endswith(" }}"):
            key = ro[len("${{ matrix."):-len(" }}")]
            matrix = (job.get("strategy") or {}).get("matrix") or {}
            values = list(matrix.get(key) or [])
            values += [e[key] for e in matrix.get("include") or [] if key in e]
            return _label_set(values) if values else "unknown"
        if "${{" in ro:
            return "unknown"
        return _label_set([ro])
    if isinstance(ro, list):
        return _label_set(ro)
    labels = ro.get("labels")                 # a runner group
    if labels is None:
        return "unknown"
    return _label_set([labels] if isinstance(labels, str) else labels)


def oracle_runner(doc):
    """Any job on a self-hosted runner; `none` only when every job was read and
    every label is a published hosted name."""
    states = {_job_runner(j) for j in _jobs(doc)}
    if "declared" in states:
        return "declared"
    if "unknown" in states or not states:
        return "unknown" if doc.get("jobs") else "none"
    return "none"


DETECTORS = (("oidc", _oidc_grant, oracle_oidc),
             ("cloud", _cloud_cred_use, oracle_cloud),
             ("runner", _runner_use, oracle_runner))


# ------------------------------------------------------------- the renderer

class Block:
    """A literal block scalar (`run: |`): its body is text, not YAML."""

    def __init__(self, lines, chomp):
        self.lines, self.chomp = lines, chomp

    def value(self):
        body = "\n".join(self.lines)
        return body if self.chomp == "-" else body + "\n"


class Folded:
    """A quoted scalar written over two lines; YAML folds the break to a space."""

    def __init__(self, parts, quote):
        self.parts, self.quote = parts, quote

    def value(self):
        return " ".join(self.parts)


def plain(node):
    """The data PyYAML must read back for a drawn node."""
    if isinstance(node, (Block, Folded)):
        return node.value()
    if isinstance(node, dict):
        return {k: plain(v) for k, v in node.items()}
    if isinstance(node, list):
        return [plain(v) for v in node]
    return node


def _plain_ok(s, flow):
    """Whether `s` reads back as itself written plain (no quotes)."""
    if not s or s != s.strip():
        return False
    doc = "k: [%s]" % s if flow else "k: %s" % s
    try:
        got = yaml.safe_load(doc)
    except yaml.YAMLError:
        return False
    return got == {"k": [s] if flow else s}


class Renderer:
    """Writes a drawn workflow as YAML text, drawing each style choice from
    Hypothesis as it goes, and records which constructs it used."""

    COMMENTS = ("# note", "# it's fine", '# say "hi"', "# a: b", "#", "# 'x' # y")

    def __init__(self, data):
        self.d = data
        self.w = data.draw(st.sampled_from([2, 4]), label="indent width")
        self.lines = []
        self.used = set()

    def draw(self, strategy, label):
        return self.d.draw(strategy, label=label)

    def scalar(self, s, flow=False):
        styles = ["single", "double"] + (["plain"] if _plain_ok(s, flow) else [])
        style = self.draw(st.sampled_from(styles), "scalar style")
        if style == "plain":
            return s
        self.used.add("quoted")
        if style == "single":
            return "'" + s.replace("'", "''") + "'"
        return json.dumps(s)

    def comment(self):
        if self.draw(st.integers(0, 3), "comment?") == 0:
            self.used.add("comment")
            return "  " + self.draw(st.sampled_from(self.COMMENTS), "comment")
        return ""

    def interject(self, indent):
        """Sometimes a blank line or a whole-line comment between entries."""
        pick = self.draw(st.integers(0, 6), "interject")
        if pick == 0:
            self.lines.append("")
        elif pick == 1:
            self.used.add("comment")
            self.lines.append(" " * indent + self.draw(st.sampled_from(self.COMMENTS), "comment"))

    def flow(self, node):
        if isinstance(node, dict):
            return "{" + ", ".join("%s: %s" % (self.scalar(k, True), self.flow(v))
                                   for k, v in node.items()) + "}"
        if isinstance(node, list):
            return "[" + ", ".join(self.flow(v) for v in node) + "]"
        return self.scalar(node, flow=True)

    def flowable(self, node):
        if isinstance(node, (Block, Folded)):
            return False
        if isinstance(node, dict):
            return bool(node) and all(self.flowable(v) for v in node.values())
        if isinstance(node, list):
            return bool(node) and all(self.flowable(v) for v in node)
        return True

    def mapping(self, node, indent, first=None):
        """A block mapping at `indent`; `first` replaces the first line's
        indentation (a `- ` sequence item)."""
        for n, (key, value) in enumerate(node.items()):
            if n:
                self.interject(indent)
            lead = first if (n == 0 and first is not None) else " " * indent
            self.entry(lead + self.scalar(key) + ":", value, indent, key)

    def entry(self, head, value, indent, key=""):
        if isinstance(value, Block):
            self.used.add("block-scalar")
            self.lines.append("%s |%s%s" % (head, value.chomp, self.comment()))
            self.lines.extend(" " * (indent + self.w) + ln if ln else ""
                              for ln in value.lines)
        elif isinstance(value, Folded):
            self.used.add("multi-line-quote")
            q = value.quote
            self.lines.append("%s %s%s" % (head, q, value.parts[0]))
            self.lines.append(" " * (indent + self.w) + value.parts[1] + q + self.comment())
        elif isinstance(value, (dict, list)) and not value:
            self.lines.append("%s %s%s" % (head, "{}" if isinstance(value, dict) else "[]",
                                           self.comment()))
        elif isinstance(value, (dict, list)) and self.flowable(value) \
                and self.draw(st.booleans(), "flow?"):
            self.used.add("flow:" + ("job" if key in JOB_IDS else key))
            self.lines.append("%s %s%s" % (head, self.flow(value), self.comment()))
        elif isinstance(value, dict):
            self.lines.append(head + self.comment())
            self.mapping(value, indent + self.w)
        elif isinstance(value, list):
            self.lines.append(head + self.comment())
            at = indent + self.draw(st.sampled_from([0, self.w]), "sequence indent")
            for n, item in enumerate(value):
                if n:
                    self.interject(at)
                if isinstance(item, dict) and self.flowable(item) \
                        and self.draw(st.integers(0, 4), "flow item?") == 0:
                    self.used.add("flow:" + ("job" if key in JOB_IDS else key))
                    self.lines.append(" " * at + "- " + self.flow(item) + self.comment())
                elif isinstance(item, dict):
                    self.mapping(item, at + 2, first=" " * at + "- ")
                else:
                    self.lines.append(" " * at + "- " + self.scalar(item) + self.comment())
        else:
            self.lines.append("%s %s%s" % (head, self.scalar(value), self.comment()))

    def render(self, workflow):
        if self.draw(st.booleans(), "document marker?"):
            self.lines.append("---")
        items = list(workflow.items())
        self.entry(self.scalar(items[0][0]) + ":", items[0][1], 0, items[0][0])
        self.lines.append("on: push")             # PyYAML reads `on` as True
        for key, value in items[1:]:
            self.interject(0)
            self.entry(self.scalar(key) + ":", value, 0, key)
        text = "\n".join(self.lines) + "\n"
        if self.draw(st.booleans(), "CRLF?"):
            self.used.add("crlf")
            text = text.replace("\n", "\r\n")
        return text


# --------------------------------------------------------------- the model

NAMES = ("build", "Bob's build", "don't deploy", "it's fine", 'say "hi"', "a: b",
         "x # y", "#x build", "'quoted' start", "50% done", "-dash", "ok's #x",
         "id-token: write", "runs-on: self-hosted")
LOOKALIKES = ("echo build", "id-token: write", "permissions: write-all",
              "uses: aws-actions/configure-aws-credentials@v4", "runs-on: self-hosted",
              "echo it's done", "  - uses: azure/login@v2", 'echo "#x"', "permissions:",
              "  id-token: write", "")
ACTIONS = ("actions/checkout@v4", "aws-actions/configure-aws-credentials@v4",
           "Azure/login@v2", "google-github-actions/auth@v2",
           "google-github-actions/auth/sub@v2", "actions/setup-python@v5",
           "docker://alpine:3", "./local-action", "${{ inputs.action }}@v1",
           "aws-actions/amazon-ecr-login@v2")
JOB_IDS = ("build", "deploy", "test-1", "lint")
LABELS = (*sorted(HOSTED), "self-hosted", "Self-Hosted", "linux", "x64", "gpu", "ubuntu-gpu")

text_value = st.one_of(st.sampled_from(NAMES),
                       st.text(alphabet="ab '\"#:-", min_size=1, max_size=10))
block = st.builds(Block,
                  st.lists(st.sampled_from(LOOKALIKES), min_size=1, max_size=4)
                  .map(lambda ls: ["echo start", *ls[:-1], ls[-1] or "echo end"]),
                  st.sampled_from(["", "-"]))
folded = st.builds(Folded,
                   st.lists(st.sampled_from(("one", "id-token: write", "runs-on: self-hosted",
                                             "uses: azure/login@v2", "two")),
                            min_size=2, max_size=2),
                   st.sampled_from(["'", '"']))
permissions = st.one_of(
    st.sampled_from(["read-all", "write-all"]),
    st.just({}),
    st.dictionaries(st.sampled_from(["contents", "id-token", "packages", "actions"]),
                    st.sampled_from(["read", "write", "none"]), min_size=1, max_size=3))
env_map = st.dictionaries(st.sampled_from(["NOTE", "uses", "permissions", "runs-on", "id-token"]),
                          st.one_of(text_value, folded,
                                    st.sampled_from(("write", "write-all", "self-hosted",
                                                     "azure/login@v2"))),
                          min_size=1, max_size=2)
with_inputs = st.dictionaries(
    st.sampled_from(["uses", "permissions", "runs-on", "role-to-assume", "token"]),
    st.one_of(st.sampled_from((*ACTIONS, "write-all", "self-hosted")), text_value),
    min_size=1, max_size=3)


@st.composite
def step(draw):
    s = {}
    if draw(st.booleans()):
        s["name"] = draw(st.one_of(text_value, folded))
    if draw(st.booleans()):
        s["uses"] = draw(st.sampled_from(ACTIONS))
        if draw(st.booleans()):
            s["with"] = draw(with_inputs)
    else:
        s["run"] = draw(st.one_of(block, st.sampled_from(["make", "echo it's ok"])))
    return s


@st.composite
def runs_on(draw):
    """`(runs-on value, strategy or None)`."""
    kind = draw(st.sampled_from(["one", "list", "group", "matrix", "expr"]))
    if kind == "one":
        return draw(st.sampled_from(LABELS)), None
    if kind == "list":
        return draw(st.lists(st.sampled_from(LABELS), min_size=1, max_size=3)), None
    if kind == "group":
        g = {"group": "runners"}
        if draw(st.booleans()):
            g["labels"] = draw(st.one_of(st.sampled_from(LABELS),
                                         st.lists(st.sampled_from(LABELS), min_size=1,
                                                  max_size=2)))
        return g, None
    if kind == "expr":
        return "${{ inputs.runner }}", None
    matrix = {"os": draw(st.lists(st.sampled_from(LABELS), min_size=1, max_size=3))}
    if draw(st.booleans()):
        matrix["include"] = [{"os": draw(st.sampled_from(LABELS))}]
    return "${{ matrix.os }}", {"matrix": matrix}


@st.composite
def job(draw):
    parts = {}
    if draw(st.integers(0, 5)) == 0:
        parts["uses"] = "./.github/workflows/reuse.yml"       # a called workflow
    else:
        value, strategy = draw(runs_on())
        parts["runs-on"] = value
        if strategy:
            parts["strategy"] = strategy
        parts["steps"] = draw(st.lists(step(), min_size=1, max_size=3))
    if draw(st.booleans()):
        parts["name"] = draw(text_value)
    if draw(st.booleans()):
        parts["permissions"] = draw(permissions)
    if draw(st.integers(0, 3)) == 0:
        parts["env"] = draw(env_map)
    order = draw(st.permutations(sorted(parts)))
    return {k: parts[k] for k in order}


@st.composite
def workflow(draw):
    w = {"name": draw(st.one_of(text_value, folded))}
    if draw(st.booleans()):
        w["permissions"] = draw(permissions)
    if draw(st.integers(0, 3)) == 0:
        w["env"] = draw(env_map)
    ids = draw(st.lists(st.sampled_from(JOB_IDS),
                        min_size=1, max_size=3, unique=True))
    w["jobs"] = {i: draw(job()) for i in ids}
    return w


# ------------------------------------------------------------- the check

def model_flags(node, parent=""):
    """Constructs in the drawn data (not its rendering) that a detector
    documents as doubt: `runs-on` text anywhere but a job's own key."""
    flags = set()
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "runs-on" and parent not in JOB_IDS:
                flags.add("runs-on-text")
            flags |= model_flags(v, k)
    elif isinstance(node, list):
        for v in node:
            flags |= model_flags(v, parent)
    elif isinstance(node, (str, Folded)) and "runs-on" in plain(node):
        flags.add("runs-on-text")
    return flags


# What each detector documents as out of its reach, by the construct that put
# it there: where one was used, `unresolved` is an honest answer, not a
# failure. Each is in the detector's docstring.
OUT_OF_REACH = {
    "oidc": {"flow:jobs", "flow:job", "flow:steps"},
    "cloud": {"flow:jobs", "flow:job", "flow:steps"},
    "runner": {"flow:jobs", "flow:job", "flow:strategy", "flow:matrix", "flow:include",
               "runs-on-text"},
}


def disagreement(name, said, truth, used):
    """Why a detector's answer contradicts the parser, or '' if it does not."""
    if said == "unresolved":
        if truth != "unknown" and not (used & OUT_OF_REACH[name]):
            return "gave up (unresolved) on a file the parser reads as %s" % truth
        return ""
    if truth == "unknown":
        return "said %s where the file does not settle it" % said
    if said != truth:
        kind = "FALSE CLEAN" if said == "none" else "false alarm"
        return "%s: said %s, the parser reads %s" % (kind, said, truth)
    return ""


def check_text(text, used=frozenset()):
    doc = yaml.safe_load(text)
    doc.pop(True, None)
    problems = []
    for name, detector, oracle in DETECTORS:
        said = detector(text.encode("utf-8"))[0]
        why = disagreement(name, said, oracle(doc), set(used))
        if why:
            problems.append("%s: %s" % (name, why))
    return problems


class TestDetectorsAgreeWithTheParser:

    @settings(max_examples=400, deadline=None,
              suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large])
    @given(st.data())
    def test_generated_workflows(self, data):
        model = data.draw(workflow(), label="workflow")
        r = Renderer(data)
        text = r.render(model)
        doc = yaml.safe_load(text)
        assert doc.pop(True, None) == "push"
        assert doc == plain(model), "renderer bug: PyYAML read back other data\n" + text
        problems = check_text(text, r.used | model_flags(model))
        assert not problems, "\n".join(problems) + "\n--- workflow ---\n" + text

    # Shapes seen in the field or found by this oracle (`workflow_shapes.py`):
    # the detectors give the pinned answer, and it agrees with the parser.
    @pytest.mark.parametrize("label", sorted(SHAPES))
    def test_known_shapes(self, label):
        shape = SHAPES[label]
        said = tuple(d(shape["text"].encode("utf-8"))[0] for _n, d, _o in DETECTORS)
        assert said == shape["detector"]
        problems = check_text(shape["text"], shape["reach"])
        assert not problems, "\n".join(problems)

    @pytest.mark.parametrize("label", sorted(SHAPES))
    def test_the_oracle_reads_the_known_shapes_as_pinned(self, label):
        """The oracle is code too: pin what it says on shapes whose answer is
        not in doubt, so a broken oracle cannot agree with a broken detector."""
        doc = yaml.safe_load(SHAPES[label]["text"])
        assert tuple(o(doc) for _n, _d, o in DETECTORS) == SHAPES[label]["parser"]
