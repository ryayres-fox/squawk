"""The package's shape: layering, exports, docstrings, and where a patch lands.
"""

import ast
import os
import re
import sys
from typing import ClassVar, Dict, Tuple

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk

from support import package_files, web_sources


class TestPackageShape:
    """The split's guarantees, enforced rather than described: the layering is
    acyclic and matches the README, every module re-exports all it defines, and
    the version is stated once."""

    ORDER = ("proc", "git_view", "merges", "chart_guard", "logins", "core",
             "identities", "markup",
             "relay", "api_guard", "probes", "ai_cases",
             "unread", "first_bytes", "scanners", "manifests", "config_files", "unlisted",
             "zap_hook", "stages", "settings", "evidence",
             "replays", "asked", "second_look",
             "decisions", "acceptances", "narrower", "analysis", "engine", "feeds",
             "installer", "baselines", "engagements", "checklist",
             "retention", "report", "runtime", "sarif",
             "web.layout", "web.parts", "web.overview", "web.scan", "web.job", "web.findings",
             "web.assets", "web.history", "web.compare", "web.priority", "web.intel",
             "web.intel_feed", "web.estate", "web.cloud_parts", "web.cloud_panels", "web.cloud",
             "web.checklist", "web.triage", "web.reports", "web.baselines", "web.server", "web",
             "service", "cli", "api")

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

    @classmethod
    def _squawk_imports(cls, src, package=""):
        """Every import of a squawk module in `src`, at ANY depth, as
        `(line, dep, function)`: `function` is the enclosing def's name, or
        `None` at module level. Reads `from squawk.X import`, `from squawk
        import X`, `import squawk.X` and relative `from .X import` / `from .
        import X`; `package` is the subpackage `src` sits in, which a relative
        import starts from. A text match sees only the first form at column 0,
        which let nine function-level back-imports pass."""
        import ast
        found = []

        def module(dotted):
            """The longest module `dotted` names: `web.scan` is its own layer,
            and `web.view_scan` is an import from `web`."""
            parts = dotted.split(".")
            return next((".".join(parts[:n]) for n in range(len(parts), 0, -1)
                         if ".".join(parts[:n]) in cls.ORDER), parts[0])

        def visit(node, fn):
            for child in ast.iter_child_nodes(node):
                inner = fn
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    inner = child.name
                deps = []
                if isinstance(child, ast.ImportFrom):
                    mod = child.module or ""
                    base = None
                    if child.level:                  # from . / .X / ..X import y
                        up = package.split(".") if package else []
                        up = up[:len(up) - child.level + 1]
                        base = ".".join([*up, *([mod] if mod else [])])
                    elif mod.split(".")[0] == "squawk":
                        base = mod[len("squawk."):]
                    if base is not None:
                        deps = sorted({module((base + "." if base else "") + a.name)
                                       for a in child.names})
                elif isinstance(child, ast.Import):
                    deps = [module(a.name[len("squawk."):]) for a in child.names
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
        # The same from inside `web/`, where each file is a layer of its own.
        src = ("from squawk.web.layout import page, E\n"
               "from squawk.web import scan, view_job\n"
               "import squawk.web.server as s\n"
               "from .parts import x\n"
               "from . import cloud\n"
               "from ..core import y\n")
        assert sorted(self._squawk_imports(src, "web")) == [
            (1, "web.layout", None), (2, "web", None), (2, "web.scan", None),
            (3, "web.server", None), (4, "web.parts", None), (5, "web.cloud", None),
            (6, "core", None)]

    def test_every_module_imports_only_from_earlier_layers(self):
        files = package_files()
        mods = sorted(m for m in files if not m.startswith("__"))
        assert mods == sorted(self.ORDER), "a module was added or removed: update ORDER"
        used, bad = set(), []
        for m in self.ORDER:
            with open(files[m], encoding="utf-8") as fh:
                src = fh.read()
            package = "web" if m.split(".")[0] == "web" else ""
            for line, dep, fn in self._squawk_imports(src, package):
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
    # `asyncio` and `concurrent` start processes too (`create_subprocess_exec`,
    # `ProcessPoolExecutor`); a planted `create_subprocess_exec` passed the
    # old list (found 2026-12-18). Neither is used, so either now needs a
    # listed reason.
    PROCESS_IMPORTS = frozenset({"subprocess", "signal", "multiprocessing", "pty",
                                 "asyncio", "concurrent", "_posixsubprocess"})
    # `os` functions that start, replace, signal or wait on a process, by
    # prefix, so a variant the list never named (`os.execvpe`, `os.spawnlp`,
    # `os.forkpty`) is caught without an edit here.
    PROCESS_CALL_PREFIXES = ("system", "popen", "kill", "fork", "spawn", "exec",
                             "posix_spawn", "wait", "startfile", "pidfd")

    @classmethod
    def _starts_a_process(cls, os_name):
        return os_name.startswith(cls.PROCESS_CALL_PREFIXES)

    # The process work outside `proc`, by function, each on purpose. Squawk
    # runs its scanners through `proc`; these are the few places that start or
    # signal a process for another reason. A NEW place fails until it is listed
    # here, and an entry that no longer matches fails too. Module-level
    # (`None`) means the `import subprocess` the listed function needs.
    PROCESS_EXCEPTIONS = frozenset({
        ("cli", None), ("cli", "_edit"),                      # the user's $EDITOR
        ("installer", None), ("installer", "_run_script"),  # install-tools.sh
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
                    elif child.module == "os":
                        found.extend((child.lineno, "from os import " + a.name, fn)
                                     for a in child.names if cls._starts_a_process(a.name))
                elif isinstance(child, ast.Attribute) and isinstance(child.value, ast.Name):
                    dotted = "%s.%s" % (child.value.id, child.attr)
                    if ((child.value.id == "os" and cls._starts_a_process(child.attr))
                            or child.value.id in cls.PROCESS_IMPORTS):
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

    def test_the_process_walk_sees_asyncio_and_os_variants(self):
        """`asyncio.create_subprocess_exec` passed this test, and so would an
        `os` variant the old list never named."""
        src = ("import asyncio\n"
               "def f():\n"
               "    return asyncio.create_subprocess_exec('id')\n"
               "from concurrent.futures import ProcessPoolExecutor\n"
               "def g():\n"
               "    os.execvpe('x', [], {})\n"
               "    os.spawnlp(0, 'x')\n"
               "    os.forkpty()\n"
               "from os import system, path\n"
               "def h():\n"
               "    return os.path.join('a')\n")
        assert self._process_io(src) == [
            (1, "import asyncio", None), (3, "asyncio.create_subprocess_exec", "f"),
            (4, "from concurrent.futures import", None), (6, "os.execvpe", "g"),
            (7, "os.spawnlp", "g"), (8, "os.forkpty", "g"),
            (9, "from os import system", None)]

    def test_only_proc_does_process_io_but_where_listed(self):
        """`core` is the domain model, and Squawk runs its scanners through
        `proc`, so a reader can reason about `Finding` without process
        handling and a change to how children are killed touches one module.
        Anything else that starts or signals a process is listed above by
        function, with its reason. This used to read `core.py` only, and three
        modules ran a program directly."""
        found, used = [], set()
        for module, path in package_files().items():
            if module == "proc":
                continue
            with open(path, encoding="utf-8") as fh:
                for line, what, fn in self._process_io(fh.read()):
                    if (module, fn) in self.PROCESS_EXCEPTIONS:
                        used.add((module, fn))
                    else:
                        found.append("%s.py:%d %s in %s" % (module, line, what,
                                                           fn or "module level"))
        assert not found, "process work outside proc, not listed: %s" % found
        assert used == self.PROCESS_EXCEPTIONS, \
            "stale process exceptions: %s" % sorted(self.PROCESS_EXCEPTIONS - used)

    # Ways to run or import code that no static walk can follow: the layer
    # test above reads `import` statements, and `importlib.import_module(
    # "squawk.web")` passed it (found 2026-12-18). None is used, so none is
    # allowed. `pkgutil.get_data` reads a file the zipapp carries; any other
    # `pkgutil` name can import.
    DYNAMIC_IMPORTS = frozenset({"importlib", "imp", "runpy", "zipimport"})
    DYNAMIC_CALLS = frozenset({"__import__", "exec", "eval", "compile"})

    @classmethod
    def _dynamic_code(cls, src):
        """Each import of, or call to, something that loads code by a name
        built at run time, as `(line, what)`."""
        import ast
        found = []
        for node in ast.walk(ast.parse(src)):
            if isinstance(node, ast.Import):
                found.extend((node.lineno, "import " + a.name) for a in node.names
                             if a.name.split(".")[0] in cls.DYNAMIC_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and not node.level:
                if (node.module or "").split(".")[0] in cls.DYNAMIC_IMPORTS:
                    found.append((node.lineno, "from %s import" % node.module))
            elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                  and node.func.id in cls.DYNAMIC_CALLS):
                found.append((node.lineno, node.func.id + "()"))
            elif (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
                  and node.value.id == "pkgutil" and node.attr != "get_data"):
                found.append((node.lineno, "pkgutil." + node.attr))
        return sorted(found)

    def test_the_dynamic_code_walk_sees_each_spelling(self):
        src = ("import importlib\n"
               "def f():\n"
               "    importlib.import_module('squawk.web')\n"
               "    __import__('squawk.web')\n"
               "    exec('import squawk.web')\n"
               "from importlib import import_module\n"
               "x = re.compile('a')\n"
               "b = pkgutil.get_data('squawk', 'x')\n"
               "m = pkgutil.iter_modules()\n")
        assert self._dynamic_code(src) == [
            (1, "import importlib"), (4, "__import__()"), (5, "exec()"),
            (6, "from importlib import"), (9, "pkgutil.iter_modules")]

    def test_no_module_loads_code_by_a_name_built_at_run_time(self):
        """So the layer and process tests see every import there is."""
        found = []
        for name, path in package_files().items():
            with open(path, encoding="utf-8") as fh:
                found += ["%s:%d %s" % (name, line, what)
                          for line, what in self._dynamic_code(fh.read())]
        assert found == [], found

    @staticmethod
    def _module_patches(src):
        """Each `<x>.setattr(squawk.<module>, "<name>", ...)` in `src`, as
        `(line, module, name)`, a module in `web/` as `web.<module>`. Any other
        nested target (`squawk.proc.subprocess`) is a standard-library module,
        patched for every caller, and is not listed."""
        import ast
        found = []
        for node in ast.walk(ast.parse(src)):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "setattr" and len(node.args) >= 2):
                continue
            target, name = node.args[0], node.args[1]
            head, _, module = ast.unparse(target).partition(".")
            if (head == "squawk" and (module.count(".") == 0 or module.startswith("web."))
                    and module and isinstance(name, ast.Constant)
                    and isinstance(name.value, str)):
                found.append((node.lineno, module, name.value))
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
               "    mp.setattr(squawk.core, \"tool_path\", lambda b: b)\n"
               "    mp.setattr(squawk.web.scan, \"list_runs\", f)\n")
        assert self._module_patches(src) == [
            (2, "engine", "run_cmd"), (4, "core", "tool_path"), (5, "web.scan", "list_runs")]
        assert self._names_read("import x\ny = run_cmd(1)\n") == {"run_cmd"}

    def test_every_patch_lands_where_the_name_is_read(self):
        """`monkeypatch.setattr(squawk.core, "run_cmd", fake)` replaces
        `core`'s name only. If `core` holds the name but its code never reads
        it (an import kept for others, or a function moved to another module),
        the patch changes nothing and the test runs the real thing: on a
        machine with the tool installed it can still pass. The process code
        moved to `proc`; every patch must reach code that reads it."""
        tests = os.path.dirname(os.path.abspath(__file__))
        reads, silent, files = {}, [], package_files()
        for f in sorted(os.listdir(tests)):
            if not f.endswith(".py"):
                continue
            with open(os.path.join(tests, f), encoding="utf-8") as fh:
                patches = self._module_patches(fh.read())
            for line, mod, name in patches:
                if mod not in reads:
                    with open(files[mod], encoding="utf-8") as fh:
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
        files = package_files()
        for m in self.ORDER:
            if m in ("api", "web"):
                continue        # they define nothing; see the tests below
            with open(files[m], encoding="utf-8") as fh:
                tree = ast.parse(fh.read())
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

    def test_the_web_package_exports_what_its_modules_do(self):
        """`squawk.web` names every public name of the modules in `web/`, and
        nothing else, so a new page is reachable without a second list."""
        import importlib
        mods = [importlib.import_module("squawk." + m)
                for m in self.ORDER if m.startswith("web.")]
        assert sorted(squawk.web.__all__) == sorted(n for m in mods for n in m.__all__)
        for m in mods:
            for n in m.__all__:
                assert getattr(squawk.web, n) is getattr(m, n), n

    # `web.py` reached 6,898 lines before it was split. The larger modules
    # outside `web/` are not held to this yet.
    WEB_FILE_LIMIT = 1500

    def test_no_file_of_the_web_ui_grows_past_the_limit(self):
        long = {name: src.count("\n") for name, src in web_sources().items()
                if src.count("\n") > self.WEB_FILE_LIMIT}
        assert not long, "over %d lines, split it: %s" % (self.WEB_FILE_LIMIT, long)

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
        for name in package_files():
            if name not in ("__init__", "__main__", "api", "web"):
                mod = importlib.import_module("squawk." + name)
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

    def _locks(self, name: str) -> str:
        with open(os.path.join(os.path.dirname(self._pkg()), "dev", "locks", name),
                  encoding="utf-8") as fh:
            return fh.read()

    def _asked(self, lock: str) -> "dict[str, str]":
        """Package to version: what the .in file of a lock asks for."""
        import re
        lines = [ln for ln in self._locks(lock + ".in").splitlines() if not ln.startswith("#")]
        found = [re.fullmatch(r"([a-z0-9-]+)==(\d[\d.]*)", ln) for ln in lines]
        assert found and all(found), lines
        return {m.group(1): m.group(2) for m in found if m}

    def test_ci_installs_only_what_a_lock_file_names(self):
        """A version alone is not enough: the file behind it can be another one tomorrow.
        pip checks the sha256 of each package when every line of the file has one."""
        import re
        ci = self._ci_text("the lock files")
        lines = [ln.strip() for ln in ci.splitlines()
                 if re.search(r"\bpip3?\s+install\b", ln) and not ln.lstrip().startswith("#")]
        used = set()
        for line in lines:
            m = re.fullmatch(r"pip install --require-hashes --only-binary=:all: "
                             r"-r (?:\S+/)?dev/locks/(ci-3\.\d+)\.txt", line)
            assert m, "an install that is not held to a lock file: %s" % line
            used.add(m.group(1))
        assert used == {"ci-3.11", "ci-3.9"}

    @pytest.mark.parametrize("lock", ["ci-3.11", "ci-3.9"])
    def test_a_lock_file_holds_each_version_asked_for_with_its_hashes(self, lock):
        """`dev/lock.sh` writes it. A version moved in the .in file alone fails here."""
        import re
        text = re.sub(r"(?m)^\s*#.*\n", "", self._locks(lock + ".txt")).replace("\\\n", " ")
        held = {}
        for line in text.splitlines():
            m = re.match(r"([a-z0-9-]+)==(\S+)", line)
            assert m and re.search(r"--hash=sha256:[0-9a-f]{64}\b", line), line
            held[m.group(1)] = m.group(2)
        assert self._asked(lock).items() <= held.items(), (self._asked(lock), held)

    def test_coverage_is_reported_per_module_and_never_gated(self):
        """Config, read as config. The 3.11 job prints each module's covered
        share and the lines no test reached (`baselines.py` sat at 18% with
        nothing in CI showing it). It is a report: a threshold would turn a
        number someone reads into a gate nobody chose, so none may be set."""
        import re
        ci = self._ci_text("the coverage report")
        assert {"pytest-cov", "coverage"} <= set(self._asked("ci-3.11")), \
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
        assert self._asked("ci-3.11")["mypy"].startswith("1."), \
            "mypy 2.x refuses --python-version 3.9; the pin must stay on 1.x"
        # The monorepo's step names Squawk's pyproject.toml, which it would not
        # read from the repository root; tools/test_gate_copies.py pins it.
        assert re.search(r"^\s*- run: mypy (?:--config-file \S+ )?--python-version 3\.9 "
                         r".*\bsquawk\s*$", ci, re.M), \
            "CI does not run the type gate against the floor"


class TestEveryCommandForSquawkComesFromOnePlace:
    """Doctor told a zipapp install to run `python3 squawk.py --run
    selfaudit`, and there is no squawk.py there (found 2026-12-20). Nine
    strings spelled a command for Squawk by hand. `core.self_command` names
    the file that runs this copy; a string in the package that writes
    `squawk.py` or `squawk.pyz` followed by an option or a subcommand is
    refused. Docstrings and comments may still name the files."""

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    # Built from the CLI's own table, so a new subcommand is covered with
    # nothing to update here.
    _PATTERN = re.compile(r"\bsquawk\.pyz?\s+(?:-|(?:%s)\b)" % "|".join(
        re.escape(c) for c in squawk.cli.SUBCOMMANDS))

    @classmethod
    def _spelled(cls, source):
        """Line numbers of string constants, not docstrings, that spell a
        command for Squawk. Adjacent literals are one constant in the tree,
        so a command split across two lines is still seen."""
        tree = ast.parse(source)
        docs = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef,
                                 ast.AsyncFunctionDef)) and node.body:
                first = node.body[0]
                if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                    docs.add(id(first.value))
        return sorted(n.lineno for n in ast.walk(tree)
                      if isinstance(n, ast.Constant) and isinstance(n.value, str)
                      and id(n) not in docs and cls._PATTERN.search(n.value))

    def test_the_check_sees_each_spelling(self):
        source = ('"""Run `squawk.py --run x` to see."""\n'
                  'a = "python3 squawk.py --run selfaudit"\n'
                  'b = ("run <span>squawk.py --feeds"\n'
                  '     "</span>")\n'
                  'c = "SQUAWK_CLOUD_ACK=1 squawk.pyz serve"\n'
                  'd = "squawk.pyz run cloudinventory"\n'
                  'e = "the squawk.py beside this package"\n'
                  'f = "squawk.py"\n'
                  '# python3 squawk.py --update\n')
        assert self._spelled(source) == [2, 3, 5, 6]

    @classmethod
    def _spelled_in_shell(cls, text):
        """Line numbers of shell lines, not comments, that spell a command
        for Squawk."""
        return [i for i, line in enumerate(text.splitlines(), 1)
                if not line.lstrip().startswith("#") and cls._PATTERN.search(line)]

    def test_the_shell_check_skips_comments(self):
        text = ('# python3 squawk.py --doctor\n'
                'echo "Next: python3 squawk.py --doctor"\n'
                'echo "Next: $NEXT"\n')
        assert self._spelled_in_shell(text) == [2]

    def test_no_command_for_squawk_is_spelled_by_hand(self):
        found = []
        for name, path in package_files().items():
            with open(path, encoding="utf-8") as fh:
                found += ["squawk.%s:%d" % (name, n) for n in self._spelled(fh.read())]
        # install-tools.sh ships with the app and prints a next step too.
        with open(os.path.join(self.ROOT, "install-tools.sh"), encoding="utf-8") as fh:
            found += ["install-tools.sh:%d" % n for n in self._spelled_in_shell(fh.read())]
        assert not found, "use core.self_command: %s" % found


class TestEverySecuritySuppressionSaysWhy:
    """Build fundamental 6: a security lint suppression is one line, with
    its reason beside it. A `# noqa: S603` with no reason was found in review
    and fixed by hand (2026-12-18); nothing held it, so the next one would
    pass. The reason may follow the codes on the line, or sit in the comment
    lines directly above it."""

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    @classmethod
    def _bare(cls, text):
        """Line numbers of each `# noqa: S...` with no reason on the line and
        no comment on the line above."""
        import re
        pattern = re.compile(r"#\s*noqa:\s*((?:S\d+[,\s]*)+)(.*)$")
        lines = text.splitlines()
        bare = []
        for i, line in enumerate(lines):
            m = pattern.search(line)
            if not m:
                continue
            said_here = m.group(2).strip(" -:()")
            said_above = i > 0 and lines[i - 1].strip().startswith("#")
            if not said_here and not said_above:
                bare.append(i + 1)
        return bare

    def test_the_check_sees_a_bare_suppression(self):
        text = ("x = run(a)  # noqa: S603\n"
                "y = run(b)  # noqa: S603, S607\n"
                "z = run(c)  # noqa: S603 our own script\n"
                "w = run(d)  # noqa: S310 -- https only\n"
                "# The user's editor; a list, no shell.\n"
                "v = run(e)  # noqa: S603\n"
                "u = run(f)  # noqa: E501\n")
        assert self._bare(text) == [1, 2]

    def test_no_security_suppression_is_bare(self):
        found = []
        for sub in ("squawk", "dev", "tests"):
            for cur, _dirs, files in os.walk(os.path.join(self.ROOT, sub)):
                for name in sorted(files):
                    if name.endswith(".py"):
                        path = os.path.join(cur, name)
                        with open(path, encoding="utf-8") as fh:
                            found += ["%s:%d" % (os.path.relpath(path, self.ROOT), n)
                                      for n in self._bare(fh.read())]
        for name in ("squawk.py", "squawk-dashboard.py"):
            with open(os.path.join(self.ROOT, name), encoding="utf-8") as fh:
                found += ["%s:%d" % (name, n) for n in self._bare(fh.read())]
        assert found == [], "a security noqa with no reason beside it: %s" % found


class TestEveryPageEscapesTheSameWay:
    """`squawk.markup` holds the two escapers: `E` for text and attributes,
    `script_json` for data in a `<script>` block. A second way to do either is
    a page whose escaping nobody reviewed with the rest."""

    # The functions of the page modules that write JSON as a response of its
    # own, never into a page.
    JSON_RESPONSES = frozenset({("web.server", "_healthz"), ("web.server", "reply")})

    @staticmethod
    def _own_means(src):
        """`(line, function, what)` for each HTML escape or JSON dump in `src`
        that does not go through `markup`: the stdlib escapers under any
        import spelling, a `<` replaced by hand, and `json.dumps`. Turning
        `&lt;` back into `<`, as the scanner readers do, is the other way."""
        import ast
        escapers = {("html", "escape"), ("cgi", "escape"),
                    ("xml.sax.saxutils", "escape"), ("xml.sax.saxutils", "quoteattr"),
                    ("json", "dumps")}
        tree, names, found = ast.parse(src), {}, []
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    names[a.asname or a.name] = a.name
            elif isinstance(n, ast.ImportFrom):
                for a in n.names:
                    names[a.asname or a.name] = "%s.%s" % (n.module, a.name)

        def text(n):
            return n.value if isinstance(n, ast.Constant) else None

        pairs = []      # (from, to) in `.replace(a, b)`, `(a, b)` and `{a: b}`
        for n in ast.walk(tree):
            if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "replace":
                pairs.append(n.args[:2])
            elif isinstance(n, (ast.Tuple, ast.List)):
                pairs.append(n.elts)
            elif isinstance(n, ast.Dict):
                pairs.extend((k, n.values[i]) for i, k in enumerate(n.keys))
        by_hand = {id(p[1]) for p in pairs
                   if len(p) == 2 and text(p[0]) == "<" and text(p[1]) == "&lt;"}

        def visit(node, fn):
            for child in ast.iter_child_nodes(node):
                inner = child.name if isinstance(child, ast.FunctionDef) else fn
                if isinstance(child, (ast.Attribute, ast.Name)):
                    head, _, rest = ast.unparse(child).partition(".")
                    full = names.get(ast.unparse(child)) or ".".join(
                        p for p in (names.get(head, head), rest) if p)
                    if tuple(full.rpartition(".")[::2]) in escapers:
                        found.append((child.lineno, fn, full))
                elif id(child) in by_hand:
                    found.append((child.lineno, fn, "&lt; by hand"))
                visit(child, inner)

        visit(tree, None)
        return found

    def test_the_walk_sees_each_spelling(self):
        for src, what in (
                ("import html\ndef f(s): return html.escape(s)", "html.escape"),
                ("import html as h\nE = h.escape", "html.escape"),
                ("from html import escape as e\ndef f(s): return e(s)", "html.escape"),
                ("from xml.sax import saxutils\nx = saxutils.quoteattr('a')",
                 "xml.sax.saxutils.quoteattr"),
                ("def f(s): return s.replace('<', '&lt;')", "&lt; by hand"),
                ("T = {'<': '&lt;'}", "&lt; by hand"),
                ("for a, b in (('<', '&lt;'),): pass", "&lt; by hand"),
                ("import json\ndef f(s): return '<script>' + json.dumps(s)", "json.dumps")):
            assert [w for _, _, w in self._own_means(src)] == [what], src
        for src in ("import html\nx = html.unescape('&lt;b')",
                    "x = 'a'.replace('&lt;', '<')",
                    "for a, b in (('&lt;', '<'),): pass"):
            assert self._own_means(src) == [], src

    def test_no_module_escapes_html_but_markup(self):
        seen, wrong = set(), []
        for mod, path in package_files().items():
            if mod == "markup":
                continue
            with open(path, encoding="utf-8") as fh:
                for line, fn, what in self._own_means(fh.read()):
                    if what == "json.dumps":
                        if mod.split(".")[0] not in ("web", "report"):
                            continue        # evidence and ledgers, not pages
                        if (mod, fn) in self.JSON_RESPONSES:
                            seen.add((mod, fn))
                            continue
                    wrong.append("%s:%d %s in %s" % (mod, line, what, fn))
        assert not wrong, "escape through squawk.markup: %s" % wrong
        assert seen == self.JSON_RESPONSES, "stale: %s" % sorted(self.JSON_RESPONSES - seen)


class TestStylesAndScriptsAreFiles:
    """The web UI's styles and scripts are files in `squawk/static/`, written
    into each page by `markup.static_text`."""

    STATIC = os.path.join(os.path.dirname(os.path.abspath(squawk.__file__)), "static")

    def test_every_static_file_is_read_and_none_can_end_its_block(self):
        """A file nothing reads is dead code. `</script>` or `</style>`
        inside one, even in a comment, would end the block it is written
        into and print the rest on the page."""
        src = ""
        for path in package_files().values():
            with open(path, encoding="utf-8") as fh:
                src += fh.read()
        files = sorted(os.listdir(self.STATIC))
        assert files and set(files) == set(re.findall(r'static_text\("([^"]+)"\)', src))
        for name in files:
            text = squawk.markup.static_text(name).lower()
            assert text.strip() and "</script" not in text and "</style" not in text, name

    def test_a_build_without_a_file_does_not_start(self):
        with pytest.raises(FileNotFoundError):
            squawk.markup.static_text("absent.css")

    def test_no_page_script_is_written_in_python(self):
        """Statements in a Python string are not linted, coloured or read as
        what they are. The pages write the tags, and the one line of data the
        triage script reads."""
        script = re.compile(r"\bfunction\s*\w*\([^)]*\)\s*\{|getElementById|addEventListener")
        inline = ["%s:%d" % (name, n.lineno) for name, src in web_sources().items()
                  for n in ast.walk(ast.parse(src))
                  if isinstance(n, ast.Constant) and isinstance(n.value, str)
                  and script.search(n.value)]
        assert not inline, "a script written in Python: %s: put it in static/" % inline


class TestFunctionLength:
    """No function grows past about 80 lines; a change that would take one
    there extracts a named step instead.

    The rule was written down on 2026-12-15 and checked by eye, and two
    changes made in the next two days took a function past 80 with nobody
    noticing. The table is
    every function over 80 lines on 2026-12-18 with its length then. It is a
    ceiling: a listed function may not grow past it, and one not listed may
    not pass 80. Only growth fails. A function that shrinks keeps its entry
    until someone lowers it; the ratchet that made every shrink a hand edit
    was dropped on 2026-12-20. An entry for a function that no longer
    exists still fails, so a new function cannot inherit a stale ceiling."""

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
        "analysis.squawk_check": 81,
        "analysis.storage_findings": 144,
        "cli.build_parser": 153,
        "cli.cmd_disposition": 81,
        "cli.cmd_run": 188,
        "cli.doctor": 184,
        "cli.main": 147,
        "engine._execute_service_inner": 82,
        "engine._inventory_dict": 97,
        "engine._write_evidence": 103,
        "evidence.record_aborted_run": 83,
        "evidence.verify_run": 87,
        "installer.run_installer": 124,
        "probes._audit_evidence": 112,
        "probes._audit_integrity": 100,
        "probes._federated_reach": 99,
        "probes._project": 86,
        "probes._who_a_condition_names": 97,
        "probes.aws_analyzer": 89,
        "probes.aws_dataservices": 142,
        "probes.aws_edge": 87,
        "probes.aws_enablement": 94,
        "probes.aws_iam_graph": 135,
        "probes.aws_inventory": 138,
        "probes.aws_organization": 91,
        "probes.aws_storage": 124,
        "probes.read_policy": 102,
        "report.share_markdown": 96,
        "report.share_model": 151,
        "service.serve_web": 82,
        "stages._runner_use": 83,
        "stages._scan_workflows": 95,
        "stages.workflow_assets": 128,
        "web.intel._intel_detail": 139,
        "web.intel._technique_section": 95,
        "web.cloud_panels.cloud_analyzer_panel": 116,
        "web.cloud_panels.cloud_change_panel": 96,
        "web.cloud_panels.cloud_edge_panel": 91,
        "web.cloud_panels.cloud_estate_banner": 87,
        "web.cloud_panels.cloud_iam_panel": 91,
        "web.parts.coverage_panel": 107,
        "web.assets.view_assets": 164,
        "web.checklist.view_checklist": 106,
        "web.cloud.view_cloud": 110,
        "web.compare.view_compare": 138,
        "web.estate.view_estate": 171,
        "web.findings.view_findings": 318,
        "web.history._history_runs": 92,
        "web.intel.view_intel": 96,
        "web.intel_feed.view_intel_feed": 95,
        "web.job.view_job": 93,
        "web.overview.view_overview": 277,
        "web.priority.view_priority": 109,
        "web.scan.view_scan": 181,
        "web.triage.view_triage": 219,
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
        out = {}
        for name, path in package_files().items():
            with open(path, encoding="utf-8") as fh:
                out.update(self._lengths(fh.read(), name))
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
        for name in sorted(self.CEILINGS):
            if name not in lengths:
                problems.append("%s is listed and no longer exists: remove it" % name)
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
        return list(package_files().values()) + [os.path.join(self.ROOT, n)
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

    # The reads whose variable name is not a literal, by function, with how
    # many each has. The table check above finds a name written out, an
    # `env()` argument, or a webauth lookup; a name built anywhere else is
    # invisible to it (a planted `os.environ.get("SQUAWK_" + x)` passed,
    # found 2026-12-18). A new such read fails until it is listed here, and a
    # listed function that gains one fails too, because its count changes.
    BUILT_NAME_READS: ClassVar[Dict[Tuple[str, str], int]] = {
        ("proc", "env"): 2,              # SQUAWK_/TOWER_ + a literal env() argument
        ("proc", "promptfoo_child_env"): 1,  # _PROMPTFOO_KEEPS: PATH, HOME and such
        ("decisions", "who"): 2,         # USER, LOGNAME: not Squawk's names
        ("probes", "_authz_headers"): 1,  # AUTHZ_ENV: both names written out
        ("probes", "_webauth_config"): 1,  # recorded as it runs, _webauth_asks
    }

    @staticmethod
    def _built_name_reads(src):
        """Each read of one environment variable whose name is not a string
        literal, as `(line, function)`: `os.environ.get/pop/setdefault(x)`,
        `os.environ[x]`, `os.getenv(x)`, and the same through `from os import
        environ, getenv`."""
        import ast

        def is_environ(node):
            return ((isinstance(node, ast.Attribute) and node.attr == "environ"
                     and isinstance(node.value, ast.Name) and node.value.id == "os")
                    or (isinstance(node, ast.Name) and node.id == "environ"))

        def literal(node):
            return isinstance(node, ast.Constant) and isinstance(node.value, str)

        found = []

        def visit(node, fn):
            for child in ast.iter_child_nodes(node):
                inner = child.name if isinstance(
                    child, (ast.FunctionDef, ast.AsyncFunctionDef)) else fn
                name = None
                if isinstance(child, ast.Call):
                    f = child.func
                    if (isinstance(f, ast.Attribute) and f.attr in ("get", "pop", "setdefault")
                            and is_environ(f.value)) or (
                            isinstance(f, ast.Attribute) and f.attr == "getenv"
                            and isinstance(f.value, ast.Name) and f.value.id == "os") or (
                            isinstance(f, ast.Name) and f.id == "getenv"):
                        name = child.args[0] if child.args else child
                elif isinstance(child, ast.Subscript) and is_environ(child.value):
                    name = child.slice
                if name is not None and not literal(name):
                    found.append((child.lineno, fn))
                visit(child, inner)

        visit(ast.parse(src), None)
        return found

    def test_the_built_name_walk_sees_each_spelling(self):
        src = ("def f(x):\n"
               "    a = os.environ.get('SQUAWK_' + 'PLANTED_HIDDEN')\n"
               "    b = os.environ[x]\n"
               "    c = os.getenv(x)\n"
               "    d = environ.pop(x, None)\n"
               "    e = getenv(x)\n"
               "    ok = os.environ.get('SQUAWK_FINE')\n"
               "    ok2 = os.environ['HOME']\n"
               "    whole = dict(os.environ)\n"
               "g = lambda k: os.environ.get('P_' + k)\n")
        assert self._built_name_reads(src) == [
            (2, "f"), (3, "f"), (4, "f"), (5, "f"), (6, "f"), (10, None)]

    def test_every_built_environment_name_is_listed(self):
        counts = {}
        for path in self._sources():
            if not path.endswith(".py"):
                continue
            module = os.path.basename(path)[:-3]
            with open(path, encoding="utf-8") as fh:
                for _line, fn in self._built_name_reads(fh.read()):
                    counts[(module, fn)] = counts.get((module, fn), 0) + 1
        assert counts == self.BUILT_NAME_READS, (
            "environment reads with a built name, by function, differ from "
            "BUILT_NAME_READS: found %s" % sorted(counts.items()))

    def test_the_oracle_sees_the_names_a_grep_misses(self, monkeypatch):
        """Three names never appear written out in the source. If the oracle
        stopped finding them, the table check above would pass on a gap."""
        named, _hidden = self._via_env()
        assert "SQUAWK_REPO" in named and "SQUAWK_AI_GARAK_CONFIG" in named
        assert "SQUAWK_WEBAUTH_B" in self._webauth_asks(monkeypatch)
