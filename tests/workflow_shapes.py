"""Workflow shapes for the three text-scan detectors, each with the answer the
detectors must give and the answer a real YAML parser gives.

Most are shapes the YAML oracle (`test_yaml_oracle.py`) found the
scan misreading, kept as fixed cases so they are checked on every run, with or
without PyYAML: `test_assets.py` checks the detector answers everywhere, and
`test_yaml_oracle.py` checks the parser answers where PyYAML is installed.

Each entry: `text`, `detector` and `parser` as `(oidc, cloud, runner)`, and
`reach`, the constructs that make `unresolved` an honest detector answer
where the parser has a definite one (see `OUT_OF_REACH` in the oracle). The
parser's third state is `unknown`: the file does not settle it.
"""

_STEP = "    steps:\n      - run: make\n"

SHAPES = {
    # The 0.14.0 false clean: two apostrophes in plain values read as
    # one quoted string, and every line between them vanished.
    "apostrophes in plain values (0.14.0)": {
        "text": ("name: Bob's build\n"
                 "on: push\n"
                 "permissions:\n"
                 "  id-token: write\n"
                 "jobs:\n"
                 "  build:\n"
                 "    name: Don't skip\n"
                 "    runs-on: ubuntu-latest\n"
                 "    steps:\n"
                 "      - uses: aws-actions/configure-aws-credentials@v4\n"),
        "detector": ("declared", "declared", "none"),
        "parser": ("declared", "declared", "none"),
        "reach": frozenset(),
    },
    "look-alike lines in a run block": {
        "text": ("name: ci\n"
                 "on: push\n"
                 "jobs:\n"
                 "  build:\n"
                 "    runs-on: ubuntu-latest\n"
                 "    steps:\n"
                 "      - run: |\n"
                 "          permissions: write-all\n"
                 "          id-token: write\n"
                 "          uses: azure/login@v2\n"
                 "          runs-on: self-hosted\n"),
        "detector": ("none", "none", "none"),
        "parser": ("none", "none", "none"),
        "reach": frozenset(),
    },
    "self-hosted through the job matrix": {
        "text": ("name: ci\n"
                 "on: push\n"
                 "jobs:\n"
                 "  build:\n"
                 "    runs-on: ${{ matrix.os }}\n"
                 "    strategy:\n"
                 "      matrix:\n"
                 "        os: [ubuntu-latest, self-hosted]\n" + _STEP),
        "detector": ("none", "none", "declared"),
        "parser": ("none", "none", "declared"),
        "reach": frozenset(),
    },
    # Found by the oracle. A quoted value is the same value: the scan compared
    # the text with its quotes on, and said `none` (a false clean).
    "a quoted write-all and a quoted write": {
        "text": ("name: ci\n"
                 "on: push\n"
                 "permissions: \"write-all\"\n"
                 "jobs:\n"
                 "  build:\n"
                 "    runs-on: ubuntu-latest\n"
                 "    permissions:\n"
                 "      id-token: 'write'\n" + _STEP),
        "detector": ("declared", "none", "none"),
        "parser": ("declared", "none", "none"),
        "reach": frozenset(),
    },
    "a quoted write on its own": {
        "text": ("name: ci\n"
                 "on: push\n"
                 "permissions:\n"
                 "  \"id-token\": \"write\"\n"),
        "detector": ("declared", "none", "none"),
        "parser": ("declared", "none", "none"),
        "reach": frozenset(),
    },
    # Found by the oracle: a flow-style step hid the credential action (a
    # false clean). The scan does not read into it, so it says so.
    "a credential action in a flow-style step": {
        "text": ("name: ci\n"
                 "on: push\n"
                 "jobs:\n"
                 "  build:\n"
                 "    runs-on: ubuntu-latest\n"
                 "    steps: [{uses: aws-actions/configure-aws-credentials@v4}]\n"),
        "detector": ("none", "unresolved", "none"),
        "parser": ("none", "declared", "none"),
        "reach": frozenset({"flow:steps"}),
    },
    # Found by the oracle: a grant inside a flow-style job (a false clean).
    "a grant inside a flow-style job": {
        "text": ("name: ci\n"
                 "on: push\n"
                 "jobs:\n"
                 "  build: {runs-on: ubuntu-latest, permissions: {id-token: write}}\n"),
        "detector": ("unresolved", "none", "unresolved"),
        "parser": ("declared", "none", "none"),
        "reach": frozenset({"flow:job"}),
    },
    # Found by the oracle: a called workflow picks its own runner, so a hosted
    # job beside it does not make the file clean. The runner docstring said so;
    # the code said `none`.
    "a called workflow beside a hosted job": {
        "text": ("name: ci\n"
                 "on: push\n"
                 "jobs:\n"
                 "  build:\n"
                 "    runs-on: ubuntu-latest\n" + _STEP +
                 "  deploy:\n"
                 "    uses: ./.github/workflows/deploy.yml\n"),
        "detector": ("none", "none", "unresolved"),
        "parser": ("none", "none", "unknown"),
        "reach": frozenset(),
    },
    # Found by the oracle: an action input named `permissions` is an input,
    # not a grant (a false alarm).
    "an action input named permissions": {
        "text": ("name: ci\n"
                 "on: push\n"
                 "jobs:\n"
                 "  build:\n"
                 "    runs-on: ubuntu-latest\n"
                 "    env:\n"
                 "      uses: azure/login@v2\n"
                 "    steps:\n"
                 "      - uses: some/action@v1\n"
                 "        with:\n"
                 "          permissions: write-all\n"),
        "detector": ("none", "none", "none"),
        "parser": ("none", "none", "none"),
        "reach": frozenset(),
    },
    # Found by the oracle: `- ` items at their key's own indent. The scan's key
    # stack popped `include:` and lost `os: self-hosted` (a false clean).
    "a matrix include written flush": {
        "text": ("name: ci\n"
                 "on: push\n"
                 "jobs:\n"
                 "  build:\n"
                 "    runs-on: ${{ matrix.os }}\n"
                 "    strategy:\n"
                 "      matrix:\n"
                 "        os:\n"
                 "        - ubuntu-latest\n"
                 "        include:\n"
                 "        - os: self-hosted\n" + _STEP),
        "detector": ("none", "none", "declared"),
        "parser": ("none", "none", "declared"),
        "reach": frozenset(),
    },
    # Found by the oracle: an include entry the scan could not read was
    # dropped, so the matrix looked all hosted (a false clean).
    "a matrix include written as a flow list": {
        "text": ("name: ci\n"
                 "on: push\n"
                 "jobs:\n"
                 "  build:\n"
                 "    runs-on: ${{ matrix.os }}\n"
                 "    strategy:\n"
                 "      matrix:\n"
                 "        os: [ubuntu-latest]\n"
                 "        include: [{os: gpu}]\n" + _STEP),
        "detector": ("none", "none", "unresolved"),
        "parser": ("none", "none", "unknown"),
        "reach": frozenset(),
    },
    # Found by the oracle: a runner group's labels behind a quoted key.
    "a runner group as a flow map with quoted keys": {
        "text": ("name: ci\n"
                 "on: push\n"
                 "jobs:\n"
                 "  build:\n"
                 "    runs-on: {\"group\": \"farm\", 'labels': [\"self-hosted\"]}\n" + _STEP),
        "detector": ("none", "none", "declared"),
        "parser": ("none", "none", "declared"),
        "reach": frozenset(),
    },
    # Found by the oracle: a `:` inside a plain value in a flow map was read as
    # a key's colon, so the `"` after it opened a quote and every line to the
    # next `"` was dropped, the grant with them (a false clean).
    "a colon inside a plain value in a flow map": {
        "text": ("name: ci\n"
                 "on: push\n"
                 "jobs:\n"
                 "  build:\n"
                 "    runs-on: ubuntu-latest\n"
                 "    steps:\n"
                 "      - uses: actions/checkout@v4\n"
                 "        with: {token: aa:\"}\n"
                 "    permissions:\n"
                 "      id-token: write\n"
                 "    name: \"x\"\n"),
        "detector": ("declared", "none", "none"),
        "parser": ("declared", "none", "none"),
        "reach": frozenset(),
    },
}
