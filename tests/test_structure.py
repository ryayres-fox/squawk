"""The package's shape: layering, exports, docstrings, and where a patch lands.
"""

import os
import sys
from typing import ClassVar, Dict

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk


class TestPackageShape:
    """The split's guarantees, enforced rather than described: the layering is
    acyclic and matches the README, every module re-exports all it defines, and
    the version is stated once."""

    ORDER = ("proc", "core", "probes", "scanners", "stages", "evidence", "decisions", "analysis",
             "engine", "feeds", "installer", "baselines", "engagements", "checklist",
             "retention", "report", "runtime", "sarif", "web", "service", "cli", "api")

    # The one place the layering bends, documented at `scanners.norm_cloudinv`:
    # the cloud rules live in `analysis`, which imports `scanners`, so each cloud
    # normalizer imports them at call time. Listed by function, so a NEW function
    # that imports upward fails until it is added here on purpose; an entry that
    # no longer matches an import fails too, so the list cannot go stale.
    LAYER_EXCEPTIONS = frozenset(
        ("scanners", "analysis", fn) for fn in (
            "norm_cloudinv", "norm_cloudiam", "norm_cloudedge", "norm_cloudstore",
            "norm_cloudorg", "norm_cloudfront", "norm_cloudanalyzer",
            "norm_cloudcontain", "norm_clouddata"))

    def _pkg(self):
        return os.path.dirname(os.path.abspath(squawk.__file__))

    @staticmethod
    def _squawk_imports(src):
        """Every import of a squawk module in `src`, at ANY depth, as
        `(line, dep, function)`: `function` is the enclosing def's name, or
        `None` at module level. Reads `from squawk.X import`, `from squawk
        import X`, `import squawk.X` and relative `from .X import` / `from .
        import X`. A text match sees only the first form at column 0, which let
        nine function-level back-imports pass."""
        import ast
        found = []

        def visit(node, fn):
            for child in ast.iter_child_nodes(node):
                inner = fn
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    inner = child.name
                deps = []
                if isinstance(child, ast.ImportFrom):
                    mod = child.module or ""
                    if child.level and mod:          # from .X import y
                        deps = [mod.split(".")[0]]
                    elif child.level or mod == "squawk":   # from . / squawk import X
                        deps = [a.name for a in child.names]
                    elif mod.startswith("squawk."):
                        deps = [mod.split(".")[1]]
                elif isinstance(child, ast.Import):
                    deps = [a.name.split(".")[1] for a in child.names
                            if a.name.startswith("squawk.")]
                found.extend((child.lineno, d, fn) for d in deps)
                visit(child, inner)

        visit(ast.parse(src), None)
        return found

    def test_the_import_walk_sees_every_form_at_every_depth(self):
        """The control fires: each spelling of a back-import, at module level
        and inside a function, is seen with its function."""
        src = ("from squawk.core import env\n"
               "from squawk import web\n"
               "import squawk.cli\n"
               "from . import service\n"
               "from .report import x\n"
               "def f():\n"
               "    from squawk.analysis import y\n"
               "    if True:\n"
               "        import squawk.engine as e\n"
               "class C:\n"
               "    def g(self):\n"
               "        from squawk import sarif\n")
        assert sorted(self._squawk_imports(src)) == [
            (1, "core", None), (2, "web", None), (3, "cli", None),
            (4, "service", None), (5, "report", None), (7, "analysis", "f"),
            (9, "engine", "f"), (12, "sarif", "g")]

    def test_every_module_imports_only_from_earlier_layers(self):
        pkg = self._pkg()
        mods = sorted(f[:-3] for f in os.listdir(pkg)
                      if f.endswith(".py") and not f.startswith("__"))
        assert mods == sorted(self.ORDER), "a module was added or removed: update ORDER"
        used, bad = set(), []
        for m in self.ORDER:
            src = open(os.path.join(pkg, m + ".py"), encoding="utf-8").read()
            for line, dep, fn in self._squawk_imports(src):
                assert dep in self.ORDER, "%s:%d imports squawk.%s, not a module" % (
                    m, line, dep)
                if self.ORDER.index(dep) < self.ORDER.index(m):
                    continue
                if fn is not None and (m, dep, fn) in self.LAYER_EXCEPTIONS:
                    used.add((m, dep, fn))
                    continue
                bad.append("%s:%d (%s) imports from %s, which is not an earlier layer"
                           % (m, line, fn or "module level", dep))
        assert not bad, "\n".join(bad)
        assert used == self.LAYER_EXCEPTIONS, (
            "stale layer exceptions: %s" % sorted(self.LAYER_EXCEPTIONS - used))

    # What makes a module one that runs programs: the imports and calls that
    # start or signal another process. They all live in `proc`.
    PROCESS_IMPORTS = frozenset({"subprocess", "signal", "multiprocessing", "pty"})
    PROCESS_CALLS = frozenset({"os.system", "os.popen", "os.kill", "os.killpg",
                               "os.fork", "os.spawnv", "os.spawnvp", "os.execv",
                               "os.execvp", "os.posix_spawn", "os.posix_spawnp"})

    # The process work outside `proc`, by function, each on purpose. Squawk
    # runs its scanners through `proc`; these are the few places that start or
    # signal a process for another reason. A NEW place fails until it is listed
    # here, and an entry that no longer matches fails too. Module-level
    # (`None`) means the `import subprocess` the listed function needs.
    PROCESS_EXCEPTIONS = frozenset({
        ("cli", None), ("cli", "_edit"),                      # the user's $EDITOR
        ("installer", None), ("installer", "run_installer"),  # install-tools.sh
        ("probes", None), ("probes", "_aws_json_env"),        # the AWS CLI, read-only
        ("runtime", "_alive"),                                # os.kill(pid, 0): alive?
        ("service", "cmd_stop"),                              # signal the daemon
        ("service", "start_daemon"),                          # fork the daemon
        ("service", "serve_web"),                             # its signal handlers
    })

    @classmethod
    def _process_io(cls, src):
        """Each import, call or attribute in `src` that starts or signals a
        process, as `(line, what, function)`, at any depth. `function` is the
        enclosing def's name, or `None` at module level."""
        import ast
        found = []

        def visit(node, fn):
            for child in ast.iter_child_nodes(node):
                inner = child.name if isinstance(
                    child, (ast.FunctionDef, ast.AsyncFunctionDef)) else fn
                if isinstance(child, ast.Import):
                    found.extend((child.lineno, "import " + a.name, fn) for a in child.names
                                 if a.name.split(".")[0] in cls.PROCESS_IMPORTS)
                elif isinstance(child, ast.ImportFrom) and not child.level:
                    if (child.module or "").split(".")[0] in cls.PROCESS_IMPORTS:
                        found.append((child.lineno, "from %s import" % child.module, fn))
                elif isinstance(child, ast.Attribute) and isinstance(child.value, ast.Name):
                    dotted = "%s.%s" % (child.value.id, child.attr)
                    if dotted in cls.PROCESS_CALLS or child.value.id in cls.PROCESS_IMPORTS:
                        found.append((child.lineno, dotted, fn))
                visit(child, inner)

        visit(ast.parse(src), None)
        return sorted(found, key=lambda h: (h[0], h[1]))

    def test_the_process_walk_sees_each_spelling(self):
        """The control fires on every form it claims to catch."""
        src = ("import subprocess\n"
               "import signal as sig\n"
               "from subprocess import Popen\n"
               "def f():\n"
               "    import multiprocessing.pool\n"
               "    os.killpg(1, 9)\n"
               "    return os.system\n"
               "import os.path\n"
               "from .proc import run_cmd\n"
               "def g():\n"
               "    return subprocess.run(['x'])\n")
        assert self._process_io(src) == [
            (1, "import subprocess", None), (2, "import signal", None),
            (3, "from subprocess import", None), (5, "import multiprocessing.pool", "f"),
            (6, "os.killpg", "f"), (7, "os.system", "f"), (11, "subprocess.run", "g")]

    def test_only_proc_does_process_io_but_where_listed(self):
        """`core` is the domain model, and Squawk runs its scanners through
        `proc`, so a reader can reason about `Finding` without process
        handling and a change to how children are killed touches one module.
        Anything else that starts or signals a process is listed above by
        function, with its reason. This used to read `core.py` only, and three
        modules ran a program directly."""
        found, used = [], set()
        for name in sorted(os.listdir(self._pkg())):
            module = name[:-3]
            if not name.endswith(".py") or module == "proc":
                continue
            with open(os.path.join(self._pkg(), name), encoding="utf-8") as fh:
                for line, what, fn in self._process_io(fh.read()):
                    if (module, fn) in self.PROCESS_EXCEPTIONS:
                        used.add((module, fn))
                    else:
                        found.append("%s.py:%d %s in %s" % (module, line, what,
                                                           fn or "module level"))
        assert not found, "process work outside proc, not listed: %s" % found
        assert used == self.PROCESS_EXCEPTIONS, \
            "stale process exceptions: %s" % sorted(self.PROCESS_EXCEPTIONS - used)

    @staticmethod
    def _module_patches(src):
        """Each `<x>.setattr(squawk.<module>, "<name>", ...)` in `src`, as
        `(line, module, name)`. A nested target (`squawk.proc.subprocess`) is a
        standard-library module, patched for every caller, and is not listed."""
        import ast
        found = []
        for node in ast.walk(ast.parse(src)):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "setattr" and len(node.args) >= 2):
                continue
            target, name = node.args[0], node.args[1]
            if (isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name)
                    and target.value.id == "squawk" and isinstance(name, ast.Constant)
                    and isinstance(name.value, str)):
                found.append((node.lineno, target.attr, name.value))
        return sorted(found)

    @staticmethod
    def _names_read(src):
        import ast
        return {n.id for n in ast.walk(ast.parse(src))
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}

    def test_the_patch_walk_reads_targets_and_names(self):
        src = ("def t(monkeypatch):\n"
               "    monkeypatch.setattr(squawk.engine, \"run_cmd\", f)\n"
               "    monkeypatch.setattr(squawk.proc.subprocess, \"run\", f)\n"
               "    mp.setattr(squawk.core, \"tool_path\", lambda b: b)\n")
        assert self._module_patches(src) == [(2, "engine", "run_cmd"), (4, "core", "tool_path")]
        assert self._names_read("import x\ny = run_cmd(1)\n") == {"run_cmd"}

    def test_every_patch_lands_where_the_name_is_read(self):
        """`monkeypatch.setattr(squawk.core, "run_cmd", fake)` replaces
        `core`'s name only. If `core` holds the name but its code never reads
        it (an import kept for others, or a function moved to another module),
        the patch changes nothing and the test runs the real thing: on a
        machine with the tool installed it can still pass. The process code
        moved to `proc`; every patch must reach code that reads it."""
        tests = os.path.dirname(os.path.abspath(__file__))
        reads, silent = {}, []
        for f in sorted(os.listdir(tests)):
            if not f.endswith(".py"):
                continue
            with open(os.path.join(tests, f), encoding="utf-8") as fh:
                patches = self._module_patches(fh.read())
            for line, mod, name in patches:
                if mod not in reads:
                    with open(os.path.join(self._pkg(), mod + ".py"), encoding="utf-8") as fh:
                        reads[mod] = self._names_read(fh.read())
                if name not in reads[mod]:
                    silent.append("%s:%d patches squawk.%s.%s, which squawk.%s never reads"
                                  % (f, line, mod, name, mod))
        assert reads, "found no patches: the walk is broken"
        assert not silent, "\n".join(silent)

    def test_every_module_exports_exactly_its_public_names(self):
        """`__all__` is what the package star-imports, so it is the package's
        surface. It names every public name a module defines and no private
        one: a `_` name in it is a helper every caller can reach through
        `squawk`, which is how the tests came to depend on 28 of them."""
        import ast
        import importlib
        for m in self.ORDER:
            if m == "api":
                continue        # it defines nothing; see the api tests below
            path = os.path.join(self._pkg(), m + ".py")
            tree = ast.parse(open(path, encoding="utf-8").read())
            defined = set()
            for n in tree.body:
                if isinstance(n, (ast.FunctionDef, ast.ClassDef)):
                    defined.add(n.name)
                elif isinstance(n, ast.Assign):
                    defined |= {t.id for t in n.targets if isinstance(t, ast.Name)}
                elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name):
                    defined.add(n.target.id)
            public = {n for n in defined if not n.startswith("_")}
            exported = set(importlib.import_module("squawk." + m).__all__)
            assert exported == public, "%s: __all__ drifted: %s" % (
                m, sorted(exported ^ public))

    def _outside_uses(self):
        """{name: [file, ...]} for each public package name used by code
        outside the package: the entry point and the scripts in `dev/`,
        through `squawk.X`, `squawk.<module>.X` or `from squawk... import X`.
        A private name a lab check takes from its own module, as a test
        does, is not counted."""
        import ast
        import glob
        import types
        root = os.path.dirname(self._pkg())
        subs = {n for n, v in vars(squawk).items() if isinstance(v, types.ModuleType)}
        files = [os.path.join(root, "squawk.py"), *sorted(
            glob.glob(os.path.join(root, "dev", "**", "*.py"), recursive=True))]
        used: dict = {}

        def note(name, path):
            if name != "*" and name not in subs and not name.startswith("_"):
                used.setdefault(name, []).append(os.path.relpath(path, root))
        for path in files:
            for n in ast.walk(ast.parse(open(path, encoding="utf-8").read())):
                if isinstance(n, ast.Attribute):
                    base = n.value
                    if isinstance(base, ast.Attribute) and isinstance(base.value, ast.Name) \
                            and base.value.id == "squawk":
                        note(n.attr, path)
                    elif isinstance(base, ast.Name) and base.id == "squawk":
                        note(n.attr, path)
                elif isinstance(n, ast.ImportFrom) and (n.module or "").split(".")[0] == "squawk":
                    for a in n.names:
                        note(a.name, path)
        return used

    def test_code_outside_the_package_uses_only_the_api(self):
        """`squawk/api.py` is the list of what outside code may rely on. A
        name used outside and missing from it is a dependency nobody
        decided to support."""
        import squawk.api
        used = self._outside_uses()
        assert {"main", "list_runs", "grep_sweep"} <= set(used), sorted(used)
        missing = {n: f for n, f in used.items() if n not in squawk.api.__all__}
        assert not missing, "used outside the package, not in squawk.api: %s" % missing

    # Names more than one module may export, each the same object: the one
    # logger every module writes to (`proc` and `core` both hand it out).
    SHARED_NAMES = frozenset({"LOG"})

    def test_no_two_modules_export_the_same_name(self):
        """The package star-imports every module, so where two modules define
        one name, `squawk.X` is whichever is imported last, and a reader of
        `squawk.ledger_path` cannot tell it is the decisions ledger and not the
        checklist's. Three names were like that until 2026-12-18. A shared
        name must be listed and be one object."""
        import importlib
        owners = {}
        for name in sorted(os.listdir(self._pkg())):
            if name.endswith(".py") and name not in ("__init__.py", "__main__.py", "api.py"):
                mod = importlib.import_module("squawk." + name[:-3])
                for public in getattr(mod, "__all__", ()):
                    owners.setdefault(public, []).append(mod)
        twice = {n: [m.__name__ for m in ms] for n, ms in owners.items()
                 if len(ms) > 1 and n not in self.SHARED_NAMES}
        assert not twice, "exported by more than one module: %s" % twice
        for n in self.SHARED_NAMES:
            objs = {id(getattr(m, n)) for m in owners.get(n, [])}
            assert len(objs) == 1, "%s is not one object across %s" % (n, owners.get(n))

    def test_the_api_is_the_package_not_a_second_copy(self):
        """Each api name is the very object `squawk.X` is, so the api cannot
        drift from what the package runs."""
        import squawk.api
        for name in squawk.api.__all__:
            assert getattr(squawk.api, name) is getattr(squawk, name), name

    def test_the_package_exposes_no_private_name(self):
        """No `_` name is reachable as `squawk._x`, and `from squawk import *`
        brings none. The second holds for any package without an `__all__`,
        so it is not the check; the first is, because a private name only
        reaches the package through a module's `__all__`. A test or a script
        that needs a private name imports it from the module that defines
        it."""
        private = sorted(n for n in vars(squawk) if n.startswith("_")
                         and not (n.startswith("__") and n.endswith("__")))
        assert not private, "private names on the package: %s" % private[:10]
        # What `from squawk import *` binds: the package's `__all__` when it
        # has one, else its names without a leading underscore.
        star = getattr(squawk, "__all__",
                       [n for n in vars(squawk) if not n.startswith("_")])
        assert not [n for n in star if n.startswith("_")], star

    def test_version_is_stated_once(self):
        import re
        pyproject = open(os.path.join(os.path.dirname(self._pkg()), "pyproject.toml"),
                         encoding="utf-8").read()
        assert re.search(r'^version = "%s"$' % re.escape(squawk.__version__), pyproject, re.M)

    def test_every_module_has_a_docstring(self):
        import importlib
        for m in self.ORDER:
            assert importlib.import_module("squawk." + m).__doc__, m

    def _ci_text(self, what: str) -> str:
        """The workflow nearest above the package: the repository's own
        `ci.yml` in the development tree, the published one in the published
        tree. Skips in a package-only checkout, which cannot see a workflow."""
        probe = os.path.dirname(self._pkg())
        while True:
            cand = os.path.join(probe, ".github", "workflows", "ci.yml")
            if os.path.exists(cand):
                with open(cand, encoding="utf-8") as fh:
                    return fh.read()
            parent = os.path.dirname(probe)
            if parent == probe:
                pytest.skip("no .github above the package: a package-only "
                            "checkout cannot see the workflow, so it cannot say "
                            "whether %s is wired" % what)
            probe = parent

    def test_coverage_is_reported_per_module_and_never_gated(self):
        """Config, read as config. The 3.11 job prints each module's covered
        share and the lines no test reached (`baselines.py` sat at 18% with
        nothing in CI showing it). It is a report: a threshold would turn a
        number someone reads into a gate nobody chose, so none may be set."""
        import re
        ci = self._ci_text("the coverage report")
        for key in ("PYTEST_COV_VERSION", "COVERAGE_VERSION"):
            assert re.search(r'^\s*%s: "\d+\.\d+\.\d+"$' % key, ci, re.M), \
                "%s is not pinned in CI" % key
        installs = [ln for ln in ci.splitlines() if re.match(r"\s*- run: pip install ", ln)]
        assert any("pytest-cov==${PYTEST_COV_VERSION}" in ln
                   and "coverage==${COVERAGE_VERSION}" in ln for ln in installs), \
            "no job installs the pinned coverage plugin"
        # Any line that runs pytest, as `- run: pytest` or inside a `run: |`
        # block as `python -m pytest` (the 3.9 job's form); comments aside.
        runs = [ln for ln in ci.splitlines()
                if not ln.lstrip().startswith("#")
                and re.search(r"\bpytest\s", ln) and "--cov" in ln]
        assert len(runs) == 1, "coverage runs on exactly one job (3.11): %r" % runs
        assert re.search(r"--cov=\S*squawk(\s|$)", runs[0]), runs[0]
        assert "--cov-report=term-missing" in runs[0], runs[0]
        here = os.path.dirname(self._pkg())
        with open(os.path.join(here, "pyproject.toml"), encoding="utf-8") as fh:
            pyproject = fh.read()
        for text, where in ((ci, "ci.yml"), (pyproject, "pyproject.toml")):
            assert not re.search(r"cov-fail-under|fail_under", text), \
                "coverage is report-only; %s sets a threshold" % where

    def test_the_type_gate_is_wired_to_the_floor(self):
        """Config, read as config: the suite cannot run mypy (stdlib only), so
        this asserts the gate exists where it must — pinned in CI, run against
        the 3.9 floor, and declared beside the package — so a deleted step or
        a drifted floor fails here rather than passing silently in a green
        build with no type check in it."""
        import re
        here = os.path.dirname(self._pkg())
        pyproject = open(os.path.join(here, "pyproject.toml"), encoding="utf-8").read()
        assert "[tool.mypy]" in pyproject
        assert re.search(r'^python_version = "3\.9"$', pyproject, re.M), \
            "the checker must reason about the floor the code claims"
        ci = self._ci_text("the type gate")
        pin = re.search(r'^\s*MYPY_VERSION: "(\d+)\.(\d+)\.\d+"$', ci, re.M)
        assert pin, "mypy is not pinned in CI"
        assert int(pin.group(1)) == 1, \
            "mypy 2.x refuses --python-version 3.9; the pin must stay on 1.x"
        # The monorepo's step names Squawk's pyproject.toml, which it would not
        # read from the repository root; tools/test_gate_copies.py pins it.
        assert re.search(r"^\s*- run: mypy (?:--config-file \S+ )?--python-version 3\.9 "
                         r".*\bsquawk\s*$", ci, re.M), \
            "CI does not run the type gate against the floor"


class TestFunctionLength:
    """No function grows past about 80 lines; a change that would take one
    there extracts a named step instead.

    The rule was written down on 2026-12-15 and checked by eye, and two
    changes made in the next two days took a function past 80 with nobody
    noticing. The table is
    every function over 80 lines on 2026-12-18 with its length then. It is a
    ceiling and a ratchet: a listed function may not grow, one not listed may
    not pass 80, and an entry must match the function as it is, so a function
    that shrinks takes its lower number (or leaves the table) in the same
    change, and cannot quietly grow back."""

    LIMIT = 80
    CEILINGS: ClassVar[Dict[str, int]] = {
        "analysis.analyzer_findings": 114,
        "analysis.container_findings": 178,
        "analysis.correlate": 84,
        "analysis.dataservice_findings": 100,
        "analysis.edge_gaps": 81,
        "analysis.frontdoor_findings": 158,
        "analysis.iam_findings": 104,
        "analysis.inventory_summary": 81,
        "analysis.role_findings": 109,
        "analysis.squawk_check": 107,
        "analysis.storage_findings": 144,
        "cli.build_parser": 153,
        "cli.cmd_disposition": 81,
        "cli.cmd_run": 203,
        "cli.doctor": 184,
        "cli.main": 147,
        "engine._execute_service_inner": 82,
        "engine._inventory_dict": 97,
        "engine._write_evidence": 190,
        "evidence.record_aborted_run": 83,
        "evidence.verify_run": 87,
        "installer.run_installer": 135,
        "probes._audit_evidence": 112,
        "probes._audit_integrity": 100,
        "probes._federated_reach": 99,
        "probes._project": 86,
        "probes._who_a_condition_names": 125,
        "probes.ai_garak_probe": 92,
        "probes.aws_analyzer": 89,
        "probes.aws_dataservices": 142,
        "probes.aws_edge": 87,
        "probes.aws_enablement": 94,
        "probes.aws_iam_graph": 135,
        "probes.aws_inventory": 138,
        "probes.aws_organization": 91,
        "probes.aws_storage": 124,
        "probes.read_policy": 102,
        "probes.who_can_assume": 110,
        "report.share_markdown": 96,
        "report.share_model": 151,
        "service.serve_web": 82,
        "stages._runner_use": 83,
        "stages._scan_workflows": 95,
        "stages.workflow_assets": 128,
        "web._intel_detail": 139,
        "web._technique_section": 95,
        "web.cloud_analyzer_panel": 116,
        "web.cloud_change_panel": 96,
        "web.cloud_edge_panel": 91,
        "web.cloud_estate_banner": 87,
        "web.cloud_iam_panel": 91,
        "web.coverage_panel": 107,
        "web.view_assets": 164,
        "web.view_checklist": 106,
        "web.view_cloud": 110,
        "web.view_compare": 162,
        "web.view_estate": 171,
        "web.view_findings": 327,
        "web._history_runs": 92,
        "web.view_intel": 96,
        "web.view_intel_feed": 95,
        "web.view_job": 93,
        "web.view_overview": 277,
        "web.view_priority": 109,
        "web.view_scan": 181,
        "web.view_triage": 219,
    }

    @staticmethod
    def _lengths(src, module):
        """`{"module.Class.method": lines}` for every def at any depth, the
        line count from `def` to its last line, decorators not counted."""
        import ast
        out = {}

        def visit(node, prefix):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    name = prefix + child.name
                    out["%s.%s" % (module, name)] = child.end_lineno - child.lineno + 1
                    visit(child, name + ".")
                elif isinstance(child, ast.ClassDef):
                    visit(child, prefix + child.name + ".")
                else:
                    visit(child, prefix)

        visit(ast.parse(src), "")
        return out

    def _package_lengths(self):
        pkg = os.path.dirname(os.path.abspath(squawk.__file__))
        out = {}
        for name in sorted(os.listdir(pkg)):
            if name.endswith(".py"):
                with open(os.path.join(pkg, name), encoding="utf-8") as fh:
                    out.update(self._lengths(fh.read(), name[:-3]))
        return out

    def test_the_length_walk_names_methods_and_nested_defs(self):
        src = ("class C:\n"
               "    def m(self):\n"
               "        def inner():\n"
               "            return 1\n"
               "        return inner\n"
               "@decorated\n"
               "async def f():\n"
               "    pass\n")
        assert self._lengths(src, "mod") == {
            "mod.C.m": 4, "mod.C.m.inner": 2, "mod.f": 2}

    def test_no_function_passes_its_ceiling(self):
        lengths = self._package_lengths()
        problems = []
        for name, n in sorted(lengths.items()):
            ceiling = self.CEILINGS.get(name)
            if ceiling is None and n > self.LIMIT:
                problems.append("%s is %d lines, over %d: extract a named step"
                                % (name, n, self.LIMIT))
            elif ceiling is not None and n > ceiling:
                problems.append("%s grew from %d to %d lines: extract a named step"
                                % (name, ceiling, n))
        for name, ceiling in sorted(self.CEILINGS.items()):
            n = lengths.get(name)
            if n is None:
                problems.append("%s is listed and no longer exists: remove it" % name)
            elif n <= self.LIMIT:
                problems.append("%s is %d lines now: remove it from the table" % (name, n))
            elif n < ceiling:
                problems.append("%s shrank from %d to %d: lower its ceiling" % (name, ceiling, n))
        assert not problems, "\n".join(problems)


class TestEveryEnvironmentNameIsDocumented:
    """Every `SQUAWK_*` name Squawk reads has a row in the README's table, and
    every row names something read. Before, 24 of the names were in no
    document, and three were in no source line either: `env("REPO")` and the
    webauth probe build their names from a prefix, so a search for the full
    name never finds them.

    The oracle reads the source three ways: a full name written out, the
    argument to `proc.env` (which adds `SQUAWK_` and also reads `TOWER_`), and
    the names `_webauth_config` actually asks the environment for, recorded
    while it runs.
    """

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    # Python names that look like environment names and are not.
    NOT_ENV = frozenset({"SQUAWK_CODES"})     # the table of alert codes

    def _sources(self):
        pkg = os.path.join(self.ROOT, "squawk")
        paths = [os.path.join(pkg, n) for n in sorted(os.listdir(pkg))
                 if n.endswith(".py")]
        return paths + [os.path.join(self.ROOT, n)
                        for n in ("squawk.py", "squawk-dashboard.py",
                                  "install-tools.sh")]

    def _via_env(self):
        """{name: path:line} for each `env("X")` call, and the calls whose
        argument is not a literal (each would hide a name)."""
        import ast
        named, hidden = {}, []
        for path in self._sources():
            if not path.endswith(".py"):
                continue
            with open(path, encoding="utf-8") as fh:
                tree = ast.parse(fh.read())
            for node in ast.walk(tree):
                fn = getattr(node, "func", None)
                if not (isinstance(node, ast.Call) and isinstance(fn, ast.Name)
                        and fn.id == "env"):
                    continue
                arg = node.args[0] if node.args else None
                where = "%s:%d" % (os.path.basename(path), node.lineno)
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    named["SQUAWK_" + arg.value] = where
                else:
                    hidden.append(where)
        return named, hidden

    def _written_out(self):
        import re
        out = set()
        for path in self._sources():
            with open(path, encoding="utf-8") as fh:
                for tok in re.findall(r"\bSQUAWK_[A-Z0-9_]+", fh.read()):
                    if not tok.endswith("_") and tok not in self.NOT_ENV:
                        out.add(tok)
        return out

    def _webauth_asks(self, monkeypatch):
        """The names `_webauth_config` looks up, recorded as it runs."""
        asked = []

        class Recording(dict):
            def get(self, key, default=None):
                asked.append(key)
                return super().get(key, default)
        with monkeypatch.context() as m:
            m.setattr(os, "environ", Recording())
            squawk.probes._webauth_config("http://127.0.0.1:1")
        return {k for k in asked if k.startswith("SQUAWK_")}

    def _table(self):
        """{name: "yes" | "no"} from the README's environment table."""
        import re
        with open(os.path.join(self.ROOT, "README.md"), encoding="utf-8") as fh:
            text = fh.read()
        start = text.index("## Environment variables")
        section = text[start:text.index("\n## ", start + 1)]
        return {m.group(1): m.group(2) for m in re.finditer(
            r"^\| `(SQUAWK_[A-Z0-9_]+)` \| (yes|no) \|", section, re.M)}

    def test_every_env_call_names_its_variable(self):
        _named, hidden = self._via_env()
        assert hidden == [], ("env() called with a name built at run time; "
                              "the table cannot be checked: %s" % hidden)

    def test_the_readme_table_is_every_name_read(self, monkeypatch):
        named, _hidden = self._via_env()
        read = self._written_out() | set(named) | self._webauth_asks(monkeypatch)
        table = self._table()
        assert sorted(read - set(table)) == [], "read and not in the README table"
        assert sorted(set(table) - read) == [], "in the README table and read nowhere"

    def test_the_tower_column_is_what_env_reads(self):
        named, _hidden = self._via_env()
        wrong = {n: col for n, col in self._table().items()
                 if col != ("yes" if n in named else "no")}
        assert wrong == {}, "the Also TOWER_ column is wrong for: %s" % wrong

    def test_the_oracle_sees_the_names_a_grep_misses(self, monkeypatch):
        """Three names never appear written out in the source. If the oracle
        stopped finding them, the table check above would pass on a gap."""
        named, _hidden = self._via_env()
        assert "SQUAWK_REPO" in named and "SQUAWK_AI_GARAK_CONFIG" in named
        assert "SQUAWK_WEBAUTH_B" in self._webauth_asks(monkeypatch)
