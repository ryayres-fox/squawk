"""The asset model and its inventory: identities, evidence and the inventory
page.
"""

import json
import os
import pathlib
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from support import (
    _patch_all,
    needs_path,
)


class TestAsset:
    """The Asset record and the first derivation (GitHub Actions workflows).

    An asset is a thing that EXISTS in a target, recorded apart from what was
    checked about it. The record's whole value is that its identity is stable
    and portable (I5): the same checkout, on another machine or under a
    different absolute path, must derive the same assets, or every run invents
    a new inventory and nothing can be compared across runs.
    """

    def test_asset_is_well_formed(self):
        from squawk.core import ASSET_KINDS, Asset
        a = Asset("workflow", "workflow:.github/workflows/ci.yml",
                  ".github/workflows/ci.yml")
        assert a.kind in ASSET_KINDS
        assert a.name == ".github/workflows/ci.yml"
        assert a.detail is None

    def test_identity_is_stable(self):
        """The same kind and name give the same key, every call."""
        from squawk.core import asset_identity
        one = asset_identity("workflow", ".github/workflows/ci.yml")
        two = asset_identity("workflow", ".github/workflows/ci.yml")
        assert one == two == "workflow:.github/workflows/ci.yml"

    @pytest.mark.skipif(os.sep != "/", reason="backslash is a path byte only on POSIX")
    def test_backslash_names_stay_distinct(self, tmp_path):
        """A backslash is an ordinary filename byte on Linux, so a directory
        `a/b` holding `action.yml` and a directory literally named `a\\b`
        holding `action.yml` are two different files and must get two different
        identities. Normalising the backslash (the old behaviour) collapsed
        them into one — an I5 collision, so the review pulled it."""
        from squawk.stages import workflow_assets
        r = str(tmp_path)
        os.makedirs(os.path.join(r, "a", "b"))
        open(os.path.join(r, "a", "b", "action.yml"), "w").write("on: push\n")
        os.makedirs(os.path.join(r, "a\\b"))
        open(os.path.join(r, "a\\b", "action.yml"), "w").write("on: push\n")
        ids = {a.identity for a in workflow_assets(r).assets}
        assert ids == {"action:a/b/action.yml", "action:a\\b/action.yml"}, ids

    def test_make_asset_rejects_bad_input(self):
        """The record's claims are enforced, not just asserted:
        a kind outside the closed set, an absolute name, a `..` escape, and an
        empty name each raise rather than build a mislabelled or unportable
        asset."""
        from squawk.core import make_asset
        for kind, name in (
            ("wrkflow", "ci.yml"),               # typo'd kind
            ("workflow", "/home/u/ci.yml"),      # absolute: not portable
            ("workflow", "a/../../etc/ci.yml"),  # escapes the tree
            ("workflow", ""),                    # empty
        ):
            with pytest.raises(ValueError):
                make_asset(kind, name)

    def test_make_asset_identity_matches_name_for_every_kind(self):
        """A built asset's identity always equals asset_identity(kind, name),
        so the two can never drift, and every declared kind is accepted."""
        from squawk.core import ASSET_KINDS, asset_identity, make_asset
        for kind in ASSET_KINDS:
            a = make_asset(kind, "dir/thing.yml")
            assert a.identity == asset_identity(kind, "dir/thing.yml")
            assert a.kind == kind

    def test_identity_does_not_normalise_unicode(self):
        """Decision, pinned: NFC and NFD spellings of one name are two distinct
        files on Linux, so they are two assets, not one.
        Normalising would re-introduce the backslash case's I5 collision."""
        import unicodedata

        from squawk.core import asset_identity
        nfc = asset_identity("workflow", unicodedata.normalize("NFC", "café.yml"))
        nfd = asset_identity("workflow", unicodedata.normalize("NFD", "café.yml"))
        assert nfc != nfd

    def test_identity_escapes_control_characters(self):
        """A filename may hold a newline or an ESC. Left in the identity, a
        newline would split the key so its tail reads as a second forged
        identity; so control bytes are percent-encoded and the key is one line."""
        from squawk.core import asset_identity
        ident = asset_identity("workflow", "a\nb\x1bc.yml")
        assert "\n" not in ident and "\x1b" not in ident
        assert ident == "workflow:a%0Ab%1Bc.yml"

    def test_identity_is_utf8_encodable_for_a_non_utf8_name(self):
        """A filename byte that is not valid UTF-8 reaches Python as a lone
        surrogate (surrogateescape). Left in, it raises on a UTF-8 write; the
        identity percent-encodes it so the key always encodes."""
        from squawk.core import asset_identity
        ident = asset_identity("workflow", "bad\udcff.yml")
        ident.encode("utf-8")  # must not raise
        assert ident == "workflow:bad%FF.yml"

    def test_identity_escaping_is_injective(self):
        """`%` is reserved as the escape introducer, so a literal `%0A` in a
        name cannot collide with an escaped newline — two different names give
        two different keys."""
        from squawk.core import asset_identity
        literal = asset_identity("workflow", "a%0A.yml")   # the characters % 0 A
        newline = asset_identity("workflow", "a\n.yml")     # a real newline
        assert literal == "workflow:a%250A.yml"
        assert newline == "workflow:a%0A.yml"
        assert literal != newline

    def test_printable_name_is_unchanged(self):
        """An ordinary name, café.yml included, is left verbatim, so existing
        identities do not move and stay readable."""
        from squawk.core import asset_identity
        assert asset_identity("workflow", "café.yml") == "workflow:café.yml"
        assert asset_identity("workflow", ".github/workflows/ci.yml") == \
            "workflow:.github/workflows/ci.yml"

    def _tree(self, root):
        wf = os.path.join(root, ".github", "workflows")
        os.makedirs(wf)
        for name in ("ci.yml", "release.yaml"):
            pathlib.Path(wf, name).write_text("on: push\n", encoding="utf-8")
        # An action definition anywhere counts; a plain YAML elsewhere does not.
        pathlib.Path(root, "action.yml").write_text("name: x\n", encoding="utf-8")
        pathlib.Path(root, "config.yml").write_text("unrelated: true\n", encoding="utf-8")

    def test_workflow_assets_finds_workflows_and_excludes_noise(self, tmp_path):
        from squawk.stages import workflow_assets
        self._tree(str(tmp_path))
        inv = workflow_assets(str(tmp_path))
        names = sorted(a.name for a in inv.assets)
        assert names == [
            ".github/workflows/ci.yml",
            ".github/workflows/release.yaml",
            "action.yml",
        ]
        # The unrelated top-level YAML is not picked up at all.
        assert all("config.yml" not in a.name for a in inv.assets)
        # A fully-read tree with no read errors is complete.
        assert inv.state == "complete"

    def test_action_definitions_are_kind_action_not_workflow(self, tmp_path):
        """An `action.yml`/`action.yaml` is a composite/Docker action invoked by
        `uses:`, not a workflow GitHub schedules, so it is kind `action` — the
        inventory does not call every matched YAML a workflow.
        The identity carries the kind, so it also stays distinct from a
        would-be `workflow:` key for the same path."""
        from squawk.stages import workflow_assets
        self._tree(str(tmp_path))
        kinds = {a.name: a.kind for a in workflow_assets(str(tmp_path)).assets}
        assert kinds[".github/workflows/ci.yml"] == "workflow"
        assert kinds[".github/workflows/release.yaml"] == "workflow"
        assert kinds["action.yml"] == "action"
        action = next(a for a in workflow_assets(str(tmp_path)).assets
                      if a.name == "action.yml")
        assert action.identity == "action:action.yml"

    def test_identity_is_portable_no_absolute_path(self, tmp_path):
        """The I5 teeth: the absolute scan path must never leak into an
        identity or a name — if it did, the same repo on another machine would
        read as an entirely different set of assets."""
        self._tree(str(tmp_path))
        from squawk.stages import workflow_assets
        abs_token = str(tmp_path)
        for a in workflow_assets(str(tmp_path)).assets:
            assert abs_token not in a.identity, a
            assert abs_token not in a.name, a
            assert not os.path.isabs(a.name), a
            assert a.identity == "%s:%s" % (a.kind, a.name)

    def test_empty_tree_is_complete_with_no_assets(self, tmp_path):
        """A fully-read tree with no workflow is `complete` and empty — told
        apart from a tree that could not be read (that is `unknown`)."""
        from squawk.stages import workflow_assets
        inv = workflow_assets(str(tmp_path))
        assert inv.assets == []
        assert inv.state == "complete"
        assert inv.skipped == []

    def test_file_target_matches_the_directory_identity(self, tmp_path):
        """Pointing squawk at one workflow file gives the same
        identity as scanning the repository that holds it, because the file is
        named relative to its repo root (the nearest `.git`/`.github`
        ancestor)."""
        from squawk.stages import workflow_assets
        repo = tmp_path / "repo"
        wf = repo / ".github" / "workflows"
        wf.mkdir(parents=True)
        f = wf / "ci.yml"
        f.write_text("on: push\n", encoding="utf-8")
        via_file = workflow_assets(str(f)).assets
        via_dir = [a for a in workflow_assets(str(repo)).assets
                   if a.name.endswith("ci.yml")]
        assert len(via_file) == 1 and len(via_dir) == 1
        assert via_file[0].identity == via_dir[0].identity == \
            "workflow:.github/workflows/ci.yml"

    def test_runs_on_github_marks_only_the_root_workflows(self, tmp_path):
        """A workflow in the root `.github/workflows` is what GitHub
        schedules; one in a nested `.github/workflows` exists but is never run,
        so it is listed with `runs_on_github` False. An action carries no such
        flag."""
        from squawk.stages import workflow_assets
        root = tmp_path
        (root / ".github" / "workflows").mkdir(parents=True)
        (root / ".github" / "workflows" / "ci.yml").write_text("on: push\n", encoding="utf-8")
        nested = root / "docs" / "sample" / ".github" / "workflows"
        nested.mkdir(parents=True)
        (nested / "never.yml").write_text("on: push\n", encoding="utf-8")
        (root / "action.yml").write_text("name: x\n", encoding="utf-8")
        by_name = {a.name: a for a in workflow_assets(str(root)).assets}
        assert by_name[".github/workflows/ci.yml"].detail == {"runs_on_github": True}
        assert by_name["docs/sample/.github/workflows/never.yml"].detail == {
            "runs_on_github": False}
        assert by_name["action.yml"].kind == "action"
        assert by_name["action.yml"].detail is None

    def test_a_single_file_target_is_one_asset(self, tmp_path):
        from squawk.stages import workflow_assets
        f = tmp_path / "ci.yml"
        f.write_text("on: push\n", encoding="utf-8")
        inv = workflow_assets(str(f))
        assert [a.name for a in inv.assets] == ["ci.yml"]
        assert inv.assets[0].identity == "workflow:ci.yml"
        assert inv.state == "complete"

    def test_scan_reports_truncation_at_its_limit(self, tmp_path):
        """`_scan_workflows` tells `limit` exact from `limit + 1`: one file past
        the limit flips `truncated`, and the list is never longer than the
        limit. Tested with a small limit so it stays fast."""
        from squawk.stages import _scan_workflows
        for i in range(4):
            d = tmp_path / ("d%d" % i)
            d.mkdir()
            (d / "action.yml").write_text("name: x\n", encoding="utf-8")
        files, _skipped, truncated = _scan_workflows(str(tmp_path), limit=3)
        assert len(files) == 3 and truncated is True
        # Remove one so exactly the limit remains.
        (tmp_path / "d3" / "action.yml").unlink()
        files, _skipped, truncated = _scan_workflows(str(tmp_path), limit=3)
        assert len(files) == 3 and truncated is False

    def test_inventory_reports_truncation_not_a_silent_cut(self, tmp_path):
        """The real limit: more than WORKFLOW_FILE_LIMIT files is `truncated`,
        the note names the limit (I12), and the list is capped — never a silent
        cut that reads as 'we saw everything'."""
        from squawk.stages import WORKFLOW_FILE_LIMIT, workflow_assets
        for i in range(WORKFLOW_FILE_LIMIT + 1):
            d = tmp_path / ("a%04d" % i)
            d.mkdir()
            (d / "action.yml").write_text("name: x\n", encoding="utf-8")
        inv = workflow_assets(str(tmp_path))
        assert inv.state == "truncated"
        assert str(WORKFLOW_FILE_LIMIT) in inv.note
        assert len(inv.assets) == WORKFLOW_FILE_LIMIT

    @pytest.mark.skipif(os.geteuid() == 0, reason="root reads through mode 000")
    def test_truncated_and_unreadable_are_both_reported(self, tmp_path):
        """`unknown` and `truncated` can hold at once — a tree over
        the file limit that also holds an unreadable file. The state is
        `unknown`, and the note names BOTH the unreadable file and the 500-file
        limit, so the truncation is not dropped by the unknown (I12)."""
        from squawk.stages import WORKFLOW_FILE_LIMIT, workflow_assets
        wf = tmp_path / ".github" / "workflows"
        wf.mkdir(parents=True)
        for i in range(WORKFLOW_FILE_LIMIT + 1):
            (wf / ("w%04d.yml" % i)).write_text("on: push\n", encoding="utf-8")
        locked = wf / "w0000.yml"            # sorts first, within the kept 500
        os.chmod(str(locked), 0)
        try:
            inv = workflow_assets(str(tmp_path))
        finally:
            os.chmod(str(locked), 0o644)
        assert inv.state == "unknown"
        assert str(WORKFLOW_FILE_LIMIT) in inv.note          # the cut is named
        assert ".github/workflows/w0000.yml" in inv.note     # and so is the file

    @pytest.mark.skipif(os.geteuid() == 0, reason="root reads through mode 000")
    def test_inventory_unknown_when_a_directory_cannot_be_read(self, tmp_path):
        """'Could not look' is not 'nothing is there' (I8/I15):
        an unreadable workflows directory gives state `unknown` and names the
        path it could not read, not an empty `complete`."""
        from squawk.core import SKIP_REASONS
        from squawk.stages import workflow_assets
        wf = tmp_path / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "ci.yml").write_text("on: push\n", encoding="utf-8")
        os.chmod(str(wf), 0)
        try:
            inv = workflow_assets(str(tmp_path))
        finally:
            os.chmod(str(wf), 0o700)  # restore just enough for tmp cleanup
        assert inv.state == "unknown"
        assert any(s.reason == "unreadable" for s in inv.skipped)
        assert all(s.reason in SKIP_REASONS for s in inv.skipped)
        assert ".github/workflows" in inv.note

    def test_inventory_unknown_for_a_missing_root(self, tmp_path):
        from squawk.stages import workflow_assets
        inv = workflow_assets(str(tmp_path / "does-not-exist"))
        assert inv.state == "unknown"
        assert inv.assets == []

    def test_contaminated_dir_is_reported_not_silently_dropped(self, tmp_path):
        """A `.venv*` directory can hold an action CI actually runs. The
        contamination filter still skips it, but the skip is reported with its
        reason, so the inventory does not quietly decide it does not exist."""
        from squawk.stages import workflow_assets
        root = str(tmp_path)
        wf = os.path.join(root, ".github", "workflows")
        os.makedirs(wf)
        pathlib.Path(wf, "ci.yml").write_text("on: push\n", encoding="utf-8")
        hidden = os.path.join(root, ".venv-tools", "build")
        os.makedirs(hidden)
        pathlib.Path(hidden, "action.yml").write_text("name: runs in ci\n", encoding="utf-8")
        inv = workflow_assets(root)
        assert ".github/workflows/ci.yml" in {a.name for a in inv.assets}
        assert all("venv" not in a.name for a in inv.assets)
        assert any(s.reason == "contaminated" and "venv" in s.name
                   for s in inv.skipped), inv.skipped

    @pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX fifo only")
    def test_non_regular_matches_are_reported_not_scanned(self, tmp_path):
        """A dangling symlink or a named pipe can carry a workflow's name. It is
        not a workflow to read, and handing a pipe to zizmor could block it, so
        it is skipped with reason `irregular` — reported, not counted, and not
        passed on."""
        from squawk.core import SKIP_REASONS
        from squawk.stages import workflow_assets, workflow_files_in
        wf = tmp_path / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "real.yml").write_text("on: push\n", encoding="utf-8")
        os.symlink(str(tmp_path / "nowhere"), str(wf / "dangling.yml"))
        os.mkfifo(str(wf / "pipe.yml"))
        inv = workflow_assets(str(tmp_path))
        names = {a.name for a in inv.assets}
        assert names == {".github/workflows/real.yml"}
        irregular = {s.name for s in inv.skipped if s.reason == "irregular"}
        assert irregular == {".github/workflows/dangling.yml",
                             ".github/workflows/pipe.yml"}, inv.skipped
        assert all(s.reason in SKIP_REASONS for s in inv.skipped)
        # A matched non-regular path is not handed to the zizmor stage either.
        files = workflow_files_in(str(tmp_path))
        assert all("pipe.yml" not in f and "dangling.yml" not in f for f in files)
        # Seeing an irregular entry is not the same as failing to read the tree.
        assert inv.state == "complete"

    @pytest.mark.skipif(os.sep != "/", reason="POSIX symlinks")
    def test_a_symlink_out_of_the_tree_is_irregular(self, tmp_path):
        """A workflow name that is a symlink to a file OUTSIDE the
        scanned tree would read content squawk never scanned and attribute it to
        this tree (and hand it to zizmor). It is reported `irregular`; a symlink
        that stays inside the tree is still read."""
        from squawk.core import SKIP_REASONS
        from squawk.stages import workflow_assets, workflow_files_in
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "secret.yml").write_text(
            "on: push\npermissions:\n  id-token: write\n", encoding="utf-8")
        repo = tmp_path / "repo"
        wf = repo / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "real.yml").write_text("on: push\n", encoding="utf-8")
        (wf / "target.yml").write_text("on: push\n", encoding="utf-8")
        os.symlink(str(wf / "target.yml"), str(wf / "link-in.yml"))     # in tree
        os.symlink(str(outside / "secret.yml"), str(wf / "link-out.yml"))  # out
        inv = workflow_assets(str(repo))
        names = {a.name for a in inv.assets}
        assert ".github/workflows/link-out.yml" not in names
        assert ".github/workflows/link-in.yml" in names       # in-tree link read
        irregular = {s.name for s in inv.skipped if s.reason == "irregular"}
        assert ".github/workflows/link-out.yml" in irregular
        assert all(s.reason in SKIP_REASONS for s in inv.skipped)
        # No identity is forged from the out-of-tree file's `id-token: write`.
        assert all(a.kind != "pipeline-identity" for a in inv.assets)
        # The out-of-tree link is not handed to zizmor; the in-tree one is.
        files = workflow_files_in(str(repo))
        assert all("link-out.yml" not in f for f in files)
        assert any("link-in.yml" in f for f in files)

    def test_scan_order_is_sorted_preorder(self, tmp_path):
        """The scandir walk keeps os.walk's order — a directory's own files in
        sorted order, then its subdirectories in sorted order — so the file
        the zizmor stage receives, and which files survive a truncation, do not
        shift under the rewrite."""
        from squawk.stages import workflow_files_in
        r = str(tmp_path)
        for rel in ("b/action.yml", "a/action.yml", "a/c/action.yml",
                    "a/action.yaml", "action.yml"):
            p = os.path.join(r, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "w").write("x\n")
        got = [os.path.relpath(f, r) for f in workflow_files_in(r)]
        assert got == [
            "action.yml",
            "a/action.yaml",
            "a/action.yml",
            "a/c/action.yml",
            "b/action.yml",
        ], got

    def test_deep_tree_does_not_recurse(self, tmp_path):
        """A deeply nested tree fits inside a real repo, and before the scandir
        rewrite `os.walk` recursed and raised `RecursionError` on the 3.9 and
        3.11 floors — the zizmor stage included. The tree is
        torn down bottom-up because `shutil.rmtree` would recurse on those
        versions too."""
        from squawk.stages import workflow_files_in
        needs_path(tmp_path, len("/deep") + 1500 * len("/d") + len("/action.yml"))
        root = tmp_path / "deep"
        root.mkdir()
        cur = root
        for _ in range(1500):
            cur = cur / "d"
            cur.mkdir()
        (cur / "action.yml").write_text("on: push\n", encoding="utf-8")
        try:
            files = workflow_files_in(str(root))
            assert len(files) == 1 and files[0].endswith("action.yml")
        finally:
            (cur / "action.yml").unlink()
            while True:
                try:
                    os.rmdir(str(cur))
                except OSError:
                    break
                if cur == root:
                    break
                cur = cur.parent

    def test_oidc_grant_is_three_state_never_a_false_clean(self):
        """The detector reports three states, not a bool: a grant it resolves
        is `declared`, a `permissions:` construct it
        cannot read is `unresolved`, and only a genuine non-grant is `none`. The
        rule it must never break: a file that grants the token is never `none`.

        The inputs are the security review's probe set. `declared`:
        `id-token: write` block/job/inline/next-line, and `write-all`.
        `unresolved`: anchor, alias, tag, folded scalar, escaped key/value,
        explicit key, aliased permissions map, tab indent. `none`: `id-token`
        under `env:`/`with:`, inside a `run:` or description block scalar, in a
        comment or quoted string, `id-token: read`, and an upper-case key."""
        from squawk.stages import _oidc_grant
        job = b"on: push\njobs:\n  d:\n    runs-on: ubuntu-latest\n"
        step = b"    steps:\n      - run: echo hi\n"
        declared = {
            "block": b"on: push\npermissions:\n  id-token: write\n",
            "job-level": job + b"    permissions:\n      id-token: write\n",
            "inline map": b"on: push\npermissions: {contents: read, id-token: write}\n",
            "value next line": b"on: push\npermissions:\n  id-token:\n    write\n",
            "comment between": b"on: push\npermissions:\n  id-token: # x\n    write\n",
            "write-all wf": b"on: push\npermissions: write-all\n",
            "write-all job": job + b"    permissions: write-all\n" + step,
            "CR line endings": b"on: push\rpermissions:\r  id-token: write\r",
        }
        unresolved = {
            "anchor value": b"on: push\npermissions:\n  id-token: &w write\n",
            "alias value": b"on: push\npermissions:\n  contents: &w write\n  id-token: *w\n",
            "tagged value": b"on: push\npermissions:\n  id-token: !!str write\n",
            "folded scalar": b"on: push\npermissions:\n  id-token: >-\n    write\n",
            "escaped key": b'on: push\npermissions:\n  "id\\x2Dtoken": write\n',
            "escaped value": b'on: push\npermissions:\n  id-token: "\\x77rite"\n',
            "explicit key": b"on: push\npermissions:\n  ? id-token\n  : write\n",
            "anchored key": b"on: push\npermissions:\n  &k id-token: write\n",
            "aliased perms": b"on: push\nx: &p\n  id-token: write\npermissions: *p\n",
            "tab indent": b"on: push\npermissions:\n\tid-token: write\n",
        }
        none = {
            "env var": job + b"    env:\n      id-token: write\n" + step,
            "with input": job + b"    steps:\n      - uses: a/b@v1\n"
                                b"        with:\n          id-token: write\n",
            "run block": job + b"    steps:\n      - run: |\n"
                               b"          permissions:\n            id-token: write\n",
            "description block": b"on: push\nenv:\n  N: |\n    id-token: write\n",
            "comment after comma": b"on: push\npermissions:\n  contents: read  # id-token: write\n",
            "quoted string": b'on: push\nname: "x, id-token: write"\n'
                             b'permissions:\n  contents: read\n',
            "id-token read": b"on: push\npermissions:\n  id-token: read\n",
            "upper-case key": b"on: push\npermissions:\n  ID-TOKEN: WRITE\n",
            "empty": b"",
        }
        for label, data in declared.items():
            assert _oidc_grant(data)[0] == "declared", label
        for label, data in unresolved.items():
            assert _oidc_grant(data)[0] == "unresolved", label
        for label, data in none.items():
            assert _oidc_grant(data)[0] == "none", label

    def test_a_workflow_with_id_token_write_yields_a_pipeline_identity_asset(
            self, tmp_path):
        """A workflow that declares `id-token: write` can mint an OIDC token, so
        it is inventoried as a `pipeline-identity` asset — a credential
        capability that EXISTS, recorded apart from any finding about whether it
        is too broad. A workflow that only reads contents mints no token and
        yields no such asset."""
        from squawk.stages import workflow_assets
        wf = tmp_path / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "deploy.yml").write_text(
            "on: push\npermissions:\n  id-token: write\n  contents: read\n",
            encoding="utf-8")
        (wf / "lint.yml").write_text(
            "on: push\npermissions:\n  contents: read\n", encoding="utf-8")
        inv = workflow_assets(str(tmp_path))
        assert inv.state == "complete"
        pi = [a for a in inv.assets if a.kind == "pipeline-identity"]
        assert len(pi) == 1
        assert pi[0].name == ".github/workflows/deploy.yml"
        assert pi[0].identity == "pipeline-identity:.github/workflows/deploy.yml"
        assert pi[0].detail == {"oidc": True, "granted_by": "id-token:write",
                                "runs_on_github": True}
        # The deploy workflow still exists in its own right as a workflow asset.
        assert "workflow:.github/workflows/deploy.yml" in {
            a.identity for a in inv.assets}

    def test_write_all_is_a_pipeline_identity_not_a_clean_complete(self, tmp_path):
        """`permissions: write-all` grants id-token too, so it
        yields a `pipeline-identity` asset recording how it was granted — it is
        not missing from the identity list under a `complete` banner."""
        from squawk.stages import workflow_assets
        wf = tmp_path / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "all.yml").write_text("on: push\npermissions: write-all\n",
                                    encoding="utf-8")
        inv = workflow_assets(str(tmp_path))
        pi = [a for a in inv.assets if a.kind == "pipeline-identity"]
        assert len(pi) == 1 and pi[0].name == ".github/workflows/all.yml"
        assert pi[0].detail["granted_by"] == "write-all"
        assert pi[0].detail["oidc"] is True

    def test_an_unresolvable_grant_is_unknown_not_absent(self, tmp_path):
        """A `permissions:` construct the text scan cannot read
        (an anchor here) yields no identity, but is NOT called absent — the file
        is listed `skipped` `unresolved`, the inventory reads `unknown`, and the
        note names the file. A grant may be there; the scan will not deny it."""
        from squawk.core import SKIP_REASONS
        from squawk.stages import workflow_assets
        wf = tmp_path / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "anchor.yml").write_text(
            "on: push\npermissions:\n  id-token: &w write\n", encoding="utf-8")
        inv = workflow_assets(str(tmp_path))
        assert inv.state == "unknown"
        assert all(a.kind != "pipeline-identity" for a in inv.assets)
        assert any(s.reason == "unresolved"
                   and s.name == ".github/workflows/anchor.yml"
                   for s in inv.skipped), inv.skipped
        assert all(s.reason in SKIP_REASONS for s in inv.skipped)
        assert ".github/workflows/anchor.yml" in inv.note

    def test_a_composite_action_gets_no_identity(self, tmp_path):
        """A composite action cannot grant workflow
        permissions, so an `action.yml` that mentions the grant is NOT written as
        a `pipeline-identity` — only workflows carry one."""
        from squawk.stages import workflow_assets
        (tmp_path / "action.yml").write_text(
            "name: x\nruns:\n  using: composite\n  steps:\n"
            "    - run: echo\n      shell: bash\n      env:\n"
            "        id-token: write\n", encoding="utf-8")
        inv = workflow_assets(str(tmp_path))
        kinds = {a.kind for a in inv.assets}
        assert "action" in kinds
        assert "pipeline-identity" not in kinds

    def test_cloud_cred_use_detects_role_assumption_three_state(self):
        """A step that `uses:` a known cloud-credential action assumes a
        role, which is an identity capability beside the OIDC grant. Three
        states, never a false clean: the three role-assumption actions
        (`@v4`, `@sha`, quoted, caps, on their own line) are `declared`; a
        `uses:` whose action NAME is a `${{ }}` expression is `unresolved`; a
        non-credential action, a local `./` action, a docker ref, a reusable
        workflow, and the marker in a comment or a `run:` block are `none`."""
        from squawk.stages import _cloud_cred_use
        job = b"on: push\njobs:\n  d:\n    runs-on: ubuntu-latest\n"
        st = b"    steps:\n      - uses: "       # a one-step workflow's `uses:`
        declared = {
            "aws @v4": job + st + b"aws-actions/configure-aws-credentials@v4\n",
            "aws @sha": job + st + b"aws-actions/configure-aws-credentials@abc12\n",
            "azure": job + st + b"azure/login@v2\n",
            "gcp": job + st + b"google-github-actions/auth@v2\n",
            "ref expression": job + st
            + b'"aws-actions/configure-aws-credentials@${{ env.V }}"\n',
            "caps": job + st + b"Azure/login@v2\n",
            "own line": job + b"    steps:\n      - name: creds\n"
            + b"        uses: azure/login@v2\n",
            "after a non-cred step": job + st + b"actions/checkout@v4\n"
            + b"      - uses: azure/login@v2\n",
        }
        unresolved = {
            "dynamic name": job + st + b"${{ matrix.action }}\n",
        }
        none = {
            "checkout": job + st + b"actions/checkout@v4\n",
            "local action": job + st + b"./.github/actions/deploy\n",
            "docker": job + st + b"docker://alpine:3\n",
            "reusable workflow":
                b"on: push\njobs:\n  c:\n    uses: o/r/.github/workflows/w.yml@v1\n",
            "in a comment": job + b"    steps:\n      - run: echo  "
            + b"# uses: azure/login@v2\n",
            "in a run block": job + b"    steps:\n      - run: |\n"
            + b"          uses: azure/login@v2\n",
        }
        for label, data in declared.items():
            assert _cloud_cred_use(data)[0] == "declared", label
        for label, data in unresolved.items():
            assert _cloud_cred_use(data)[0] == "unresolved", label
        for label, data in none.items():
            assert _cloud_cred_use(data)[0] == "none", label

    def test_a_cloud_credential_action_is_a_pipeline_identity(self, tmp_path):
        """A workflow that assumes a cloud role via a credential action,
        with no `id-token: write`, is still a `pipeline-identity` — the detail
        records `assumes_role` and `role_via`, not `oidc`."""
        from squawk.stages import workflow_assets
        wf = tmp_path / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "deploy.yml").write_text(
            "on: push\njobs:\n  d:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: aws-actions/configure-aws-credentials@v4\n",
            encoding="utf-8")
        pi = [a for a in workflow_assets(str(tmp_path)).assets
              if a.kind == "pipeline-identity"]
        assert len(pi) == 1
        assert pi[0].detail["assumes_role"] is True
        assert pi[0].detail["role_via"] == "configure-aws-credentials"
        assert "oidc" not in pi[0].detail

    def test_oidc_and_role_assumption_are_both_recorded(self, tmp_path):
        """The token-mint and role-assumption scans are additive. A
        workflow that both declares `id-token: write` and uses a credential
        action carries both on one `pipeline-identity` — the common OIDC→cloud
        pattern reads as the one capability it is."""
        from squawk.stages import workflow_assets
        wf = tmp_path / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "deploy.yml").write_text(
            "on: push\npermissions:\n  id-token: write\njobs:\n  d:\n"
            "    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: aws-actions/configure-aws-credentials@v4\n",
            encoding="utf-8")
        pi = [a for a in workflow_assets(str(tmp_path)).assets
              if a.kind == "pipeline-identity"]
        assert len(pi) == 1
        assert pi[0].detail["oidc"] is True
        assert pi[0].detail["granted_by"] == "id-token:write"
        assert pi[0].detail["assumes_role"] is True
        assert pi[0].detail["role_via"] == "configure-aws-credentials"

    def test_a_dynamic_uses_is_unresolved_not_absent(self, tmp_path):
        """A `uses:` whose action name is a `${{ }}` expression could be a
        credential action; the scan cannot tell, so the workflow is `unresolved`
        and the inventory reads `unknown`, never a clean absence."""
        from squawk.stages import workflow_assets
        wf = tmp_path / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "dyn.yml").write_text(
            "on: push\njobs:\n  d:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: ${{ matrix.action }}\n", encoding="utf-8")
        inv = workflow_assets(str(tmp_path))
        assert inv.state == "unknown"
        assert all(a.kind != "pipeline-identity" for a in inv.assets)
        assert any(s.reason == "unresolved" and s.name.endswith("dyn.yml")
                   for s in inv.skipped), inv.skipped

    def test_line_prep_skips_block_scalars_and_multiline_quotes(self):
        """The identity scans must
        not read `runs-on:`/`uses:` out of a block scalar or a multi-line quoted
        value. A `|+2` header (chomp before indent) and a value quoted across
        lines were leaking; now the job's real hosted runner is seen and the
        inner text is not. One line-prep, so this guards every detector."""
        from squawk.stages import _cloud_cred_use, _runner_use
        j = b"on: push\njobs:\n  d:\n    runs-on: ubuntu-latest\n"
        # runner: the self-hosted text sits in a block scalar / quoted value, so
        # only the job's real `ubuntu-latest` is read -> none, not declared.
        runner_none = {
            "`|+2` block scalar": j + b"    steps:\n      - run: |+2\n"
            + b"          runs-on: self-hosted\n",
            "multi-line quoted": j + b"    env:\n      N: \"our farm uses\n"
            + b"        runs-on: self-hosted\n        here\"\n"
            + b"    steps:\n      - run: echo\n",
        }
        for label, data in runner_none.items():
            assert _runner_use(data)[0] == "none", label
        # cloud-cred: the credential action sits in a block scalar / quoted
        # value, so it is not a step action -> none, not a forged declared.
        cred_none = {
            "block scalar": j + b"    steps:\n      - run: |\n"
            + b"          uses: azure/login@v2\n",
            "multi-line quoted": j + b"    env:\n      N: \"see\n"
            + b"        uses: azure/login@v2\n        here\"\n"
            + b"    steps:\n      - run: echo\n",
        }
        for label, data in cred_none.items():
            assert _cloud_cred_use(data)[0] == "none", label

    # The apostrophe spellings below are the ones that hid three identity
    # workflows in a real public repository from the 0.14.0 scan: each one
    # opened a "quote" that never closed, the rest of the file went unread, and
    # every detector answered `none`.
    _APOSTROPHE_LINES = (
        b"        description: The build's name\n",
        b"        description: Top-level label for what's being built/tested.\n",
        b"      - name: Check release assets against GitHub's size cap\n"
        b"        run: echo\n",
    )

    def test_an_apostrophe_in_a_plain_scalar_does_not_hide_the_file(self):
        """A `'` inside a plain scalar is a character, not the start of a quoted
        string. Before the fix each spelling below swallowed the rest of the
        workflow, so a grant, a credential action and a self-hosted runner
        after it all read `none`, a false clean."""
        from squawk.stages import _cloud_cred_use, _oidc_grant, _runner_use
        head = (b"on:\n  workflow_call:\n    inputs:\n      build_name:\n")
        for line in self._APOSTROPHE_LINES:
            data = (head + line
                    + b"jobs:\n  up:\n    runs-on: [self-hosted, linux]\n"
                    + b"    permissions:\n      id-token: write\n"
                    + b"    steps:\n"
                    + b"      - uses: aws-actions/configure-aws-credentials@v4\n")
            assert _oidc_grant(data) == ("declared", "id-token:write"), line
            assert _cloud_cred_use(data) == (
                "declared", "configure-aws-credentials"), line
            assert _runner_use(data) == ("declared", "self-hosted"), line

    def test_an_apostrophe_does_not_drop_lines_from_the_middle(self):
        """A plain-scalar `'` early and another `'` later made a false "quoted
        string" between them, and the grant inside that span was never read.
        The workflow was still listed (through its credential action), so this
        one hid the `id-token: write` detail rather than the whole asset."""
        from squawk.stages import _oidc_grant
        data = (b"on: push\n"
                b"env:\n  LABEL: what's built\n"
                b"permissions:\n  id-token: write\n"
                b"jobs:\n  t:\n"
                b"    # Don't run on forks\n"
                b"    runs-on: ubuntu-latest\n"
                b"    steps:\n      - run: echo\n")
        assert _oidc_grant(data) == ("declared", "id-token:write")

    def test_an_unclosed_quote_is_unresolved_not_none(self, tmp_path):
        """A quoted scalar still open at the end of the file means the lines
        after it were never read. Every detector says `unresolved`, and the
        inventory reads `unknown` with the file skipped, never a clean `none`
        (I8). This is the guard if the quote rule is ever wrong again."""
        from squawk.stages import _cloud_cred_use, _oidc_grant, _runner_use, workflow_assets
        data = (b"on: push\nenv:\n  NOTE: 'opened and never closed\n"
                b"jobs:\n  d:\n    runs-on: self-hosted\n"
                b"    permissions:\n      id-token: write\n"
                b"    steps:\n      - uses: azure/login@v2\n")
        for detect in (_oidc_grant, _cloud_cred_use, _runner_use):
            assert detect(data) == ("unresolved", "unclosed-quote"), detect
        wf = tmp_path / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "open.yml").write_bytes(data)
        inv = workflow_assets(str(tmp_path))
        assert inv.state == "unknown"
        assert any(s.reason == "unresolved" and s.name.endswith("open.yml")
                   for s in inv.skipped), inv.skipped
        assert all(a.kind != "pipeline-identity" for a in inv.assets)

    def test_quote_rule_opens_only_where_a_scalar_starts(self):
        """The one line walk that strips comments and carries quotes. A real
        quoted scalar (after `key: `, `- `, `[`, `{` or `,`, with `''` and `\\"`
        escapes) still opens and closes; an apostrophe inside a plain scalar
        never opens one; a `#` after it still starts a comment."""
        from squawk.stages import _quote_span, _strip_yaml_comment
        opens = {
            "value": "key: 'spans",
            "double": 'key: "spans',
            "sequence item": "- 'spans",
            "flow list item": "k: [a, 'spans",
            "flow map value": "k: {a: 'spans",
            "line start": "'spans",
        }
        for label, line in opens.items():
            assert _quote_span(line, None) is not None, label
        closed = {
            "plain apostrophe": "description: The build's name",
            "two apostrophes": "x: it's what's here",
            "escaped single": "k: 'it''s fine'",
            "escaped double": 'k: "a \\" b"',
            "flow": "k: [a, 'b, c', d]",
            "after a closed quote": "if: a == 'x' && b's",
            "apostrophe in a comment": "k: v  # it's a note",
        }
        for label, line in closed.items():
            assert _quote_span(line, None) is None, label
        # carried state: a continuation line closes the open quote
        assert _quote_span("  rest of it' # it's", "'") is None
        assert _strip_yaml_comment(
            "name: the build's name  # it's a 'note'") == "name: the build's name  "
        assert _strip_yaml_comment("k: '# not a comment' # one") == (
            "k: '# not a comment' ")

    def test_cloud_cred_use_ignores_a_with_input_named_uses(self):
        """A `uses:` nested under a step's `with:` is
        an input named `uses`, not a step action, so it does not forge a
        pipeline-identity. The step's real action (`a/b`) is not a credential
        action, so the workflow mints/assumes nothing -> none."""
        from squawk.stages import _cloud_cred_use
        data = (b"on: push\njobs:\n  d:\n    runs-on: ubuntu-latest\n"
                b"    steps:\n      - uses: a/b@v1\n        with:\n"
                b"          uses: azure/login@v2\n")
        assert _cloud_cred_use(data)[0] == "none"

    def test_runner_use_detects_self_hosted_three_state(self):
        """A job that `runs-on:` a self-hosted runner is a `runner`.
        Three states, never assumed hosted: the `self-hosted` label (scalar,
        flow list, block list, quoted, case-folded, or one job of several) is
        `declared`; a GitHub-hosted label (ubuntu-/windows-/macos-) is `none`; a
        custom label, a runner-group mapping, a `${{ }}` expression and an
        anchor are `unresolved` — a custom label may BE a self-hosted runner."""
        from squawk.stages import _runner_use
        j = b"on: push\njobs:\n  d:\n"
        declared = {
            "scalar": j + b"    runs-on: self-hosted\n",
            "flow list": j + b"    runs-on: [self-hosted, linux, x64]\n",
            "block list": j + b"    runs-on:\n      - self-hosted\n      - linux\n",
            "quoted": j + b'    runs-on: "self-hosted"\n',
            "case-folded": j + b"    runs-on: Self-Hosted\n",
            "one job of two": b"on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n"
            + b"  b:\n    runs-on: self-hosted\n",
        }
        none = {
            "ubuntu": j + b"    runs-on: ubuntu-latest\n",
            "windows flow": j + b"    runs-on: [windows-2022]\n",
            "macos": j + b"    runs-on: macos-14\n",
            "no jobs at all": b"on: push\nname: x\n",
            "self-hosted only in a comment": j + b"    runs-on: ubuntu-latest\n"
            + b"    steps:\n      - run: echo  # runs-on: self-hosted\n",
        }
        unresolved = {
            "custom label": j + b"    runs-on: gpu-box\n",
            "custom in flow": j + b"    runs-on: [linux, gpu]\n",
            "expression": j + b"    runs-on: ${{ matrix.os }}\n",
            "runner group": j + b"    runs-on:\n      group: my-group\n",
            "anchor": j + b"    runs-on: &r self-hosted\n",
        }
        for label, data in declared.items():
            assert _runner_use(data)[0] == "declared", label
        for label, data in none.items():
            assert _runner_use(data)[0] == "none", label
        for label, data in unresolved.items():
            assert _runner_use(data)[0] == "unresolved", label

    def test_shapes_the_yaml_oracle_found_read_as_pinned(self):
        """Each shape in `tests/workflow_shapes.py` gets its pinned answer from
        all three detectors. Most were found by the PyYAML oracle:
        five false cleans (a quoted `write-all`, a flow-style step or job, a
        flush or flow-style matrix `include:`, a `:` inside a plain flow value
        that opened a quote), a called workflow read as clean beside a hosted
        job, and an input named `permissions` read as a grant. This runs with
        no PyYAML; `test_yaml_oracle.py` checks the same shapes against it."""
        from squawk.stages import _cloud_cred_use, _oidc_grant, _runner_use

        from workflow_shapes import SHAPES
        for label, shape in SHAPES.items():
            data = shape["text"].encode("utf-8")
            said = (_oidc_grant(data)[0], _cloud_cred_use(data)[0], _runner_use(data)[0])
            assert said == shape["detector"], label

    def test_runner_scan_reads_hard_spellings_and_never_false_cleans(self):
        """A self-hosted job the scan cannot read is
        `unresolved`, never `none` (§21-O), and a label is `hosted` only if it
        matches a published GitHub name, not merely its prefix. `none` now
        requires a hosted runner that was actually read.

        The inputs are the review's probe set. `declared`: the common
        self-hosted spellings — a block list at the key's indent, a scalar or
        group map on the next line. `none`: only published hosted names.
        `unresolved`: a custom label (including one that starts like a hosted
        one, `ubuntu-gpu`), a flow-style or JSON job, an anchored or explicit
        key, a job with only a reusable-workflow `uses:`, and a non-UTF-8 file."""
        from squawk.stages import _runner_use
        j = b"on: push\njobs:\n  d:\n"
        s = b"    steps:\n      - run: echo hi\n"
        declared = {
            "block list at key indent": j + b"    runs-on:\n    - self-hosted\n" + s,
            "scalar on next line": j + b"    runs-on:\n      self-hosted\n" + s,
            "group map inline labels":
                j + b"    runs-on: {group: farm, labels: [self-hosted]}\n" + s,
            "group map block labels":
                j + b"    runs-on:\n      group: farm\n      labels: self-hosted\n" + s,
        }
        none = {
            "published version": j + b"    runs-on: ubuntu-22.04\n" + s,
            "published arm": j + b"    runs-on: ubuntu-24.04-arm\n" + s,
            "flow hosted": j + b"    runs-on: [windows-latest]\n" + s,
        }
        unresolved = {
            "custom hosted-like ubuntu": j + b"    runs-on: ubuntu-gpu\n" + s,
            "custom hosted-like windows": j + b"    runs-on: windows-onprem\n" + s,
            "custom hosted-like macos": j + b"    runs-on: [macos-build-farm]\n" + s,
            "flow-style job": b"on: push\njobs: {d: {runs-on: self-hosted}}\n",
            "whole workflow json":
                b'{"on":"push","jobs":{"d":{"runs-on":"self-hosted"}}}\n',
            "wrapped flow list":
                j + b"    runs-on: [ubuntu-22.04,\n              self-hosted]\n" + s,
            "anchor on the key": j + b"    &k runs-on: self-hosted\n" + s,
            "explicit key": j + b"    ? runs-on\n    : self-hosted\n" + s,
            "reusable workflow":
                b"on: push\njobs:\n  d:\n    uses: o/r/.github/workflows/b.yml@v1\n",
            "non-utf8 file": (j + b"    runs-on: self-hosted\n" + s).decode().encode("utf-16"),
        }
        for label, data in declared.items():
            assert _runner_use(data)[0] == "declared", label
        for label, data in none.items():
            assert _runner_use(data)[0] == "none", label
        for label, data in unresolved.items():
            assert _runner_use(data)[0] == "unresolved", label

    def test_a_self_hosted_runner_is_a_runner_asset(self, tmp_path):
        """A workflow with a self-hosted job yields a `runner` asset
        at the workflow path (identity `runner:<path>`, its own kind), carrying
        `self_hosted`. A workflow can be both a pipeline-identity and a runner."""
        from squawk.stages import workflow_assets
        wf = tmp_path / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "build.yml").write_text(
            "on: push\npermissions:\n  id-token: write\njobs:\n  d:\n"
            "    runs-on: self-hosted\n    steps:\n      - run: echo\n",
            encoding="utf-8")
        by_kind = {a.kind: a for a in workflow_assets(str(tmp_path)).assets}
        assert "runner" in by_kind and "pipeline-identity" in by_kind
        runner = by_kind["runner"]
        assert runner.identity == "runner:.github/workflows/build.yml"
        assert runner.detail["self_hosted"] is True

    def test_runner_resolves_a_literal_matrix(self):
        """`runs-on: ${{ matrix.os }}` is resolved against
        the SAME job's `strategy.matrix` when it is literal, so the common OS
        matrix is not `unknown`. `none` when the matrix lists only hosted names,
        `declared` when it lists `self-hosted` (direct list or `include:`
        entries, in either order); a matrix the scan cannot read stays
        `unresolved`, never assumed hosted."""
        from squawk.stages import _runner_use
        j = b"on: push\njobs:\n  d:\n"
        s = b"    steps:\n      - run: echo hi\n"
        none = {
            "hosted flow list": j + b"    strategy:\n      matrix:\n"
            b"        os: [ubuntu-latest, windows-latest]\n"
            b"    runs-on: ${{ matrix.os }}\n" + s,
            "hosted block list": j + b"    strategy:\n      matrix:\n"
            b"        os:\n          - ubuntu-latest\n          - macos-14\n"
            b"    runs-on: ${{ matrix.os }}\n" + s,
        }
        declared = {
            "self-hosted in list": j + b"    strategy:\n      matrix:\n"
            b"        os: [ubuntu-latest, self-hosted]\n"
            b"    runs-on: ${{ matrix.os }}\n" + s,
            "self-hosted via include": j + b"    strategy:\n      matrix:\n"
            b"        include:\n          - os: ubuntu-latest\n"
            b"          - os: self-hosted\n    runs-on: ${{ matrix.os }}\n" + s,
            "matrix written after runs-on": j + b"    runs-on: ${{ matrix.os }}\n"
            b"    strategy:\n      matrix:\n        os: [self-hosted]\n" + s,
        }
        unresolved = {
            "custom label in matrix": j + b"    strategy:\n      matrix:\n"
            b"        os: [gpu-box]\n    runs-on: ${{ matrix.os }}\n" + s,
            "matrix key not found": j + b"    strategy:\n      matrix:\n"
            b"        py: [3.11]\n    runs-on: ${{ matrix.os }}\n" + s,
            "matrix value is an expression": j + b"    strategy:\n      matrix:\n"
            b'        os: [ubuntu-latest, "${{ env.X }}"]\n'
            b"    runs-on: ${{ matrix.os }}\n" + s,
        }
        for label, data in none.items():
            assert _runner_use(data)[0] == "none", label
        for label, data in declared.items():
            assert _runner_use(data)[0] == "declared", label
        for label, data in unresolved.items():
            assert _runner_use(data)[0] == "unresolved", label

    def test_a_custom_runner_label_is_unresolved_not_hosted(self, tmp_path):
        """A custom runner label the scan cannot classify is NOT
        assumed GitHub-hosted — it may be a self-hosted runner, so the workflow
        is `unresolved` and the inventory `unknown`, never a clean absence."""
        from squawk.stages import workflow_assets
        wf = tmp_path / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "gpu.yml").write_text(
            "on: push\njobs:\n  d:\n    runs-on: gpu-box\n    steps:\n"
            "      - run: echo\n", encoding="utf-8")
        inv = workflow_assets(str(tmp_path))
        assert inv.state == "unknown"
        assert all(a.kind != "runner" for a in inv.assets)
        assert any(s.reason == "unresolved" and s.name.endswith("gpu.yml")
                   for s in inv.skipped), inv.skipped

    def test_an_unresolved_scan_is_not_dropped_by_a_declared_one(self, tmp_path):
        """A scan that could not resolve is tracked per
        scan, so a declared identity does not hide an unresolved runner (and the
        reverse, and the two-scan case). The file is both an asset source
        AND skipped `unresolved`, the state is `unknown`, and the skip names the
        scan that could not resolve — not a `complete` banner with a whole asset
        missing."""
        from squawk.stages import workflow_assets
        wf = tmp_path / ".github" / "workflows"
        wf.mkdir(parents=True)
        # OIDC token declared, runner label the scan cannot classify.
        (wf / "mixed.yml").write_text(
            "on: push\npermissions:\n  id-token: write\njobs:\n  d:\n"
            "    runs-on: gpu-farm\n    steps:\n      - run: echo\n",
            encoding="utf-8")
        inv = workflow_assets(str(tmp_path))
        assert inv.state == "unknown"
        # the identity asset is still produced...
        assert any(a.kind == "pipeline-identity" for a in inv.assets)
        # ...and the unresolved runner is recorded, named as the runner scan.
        skip = next(s for s in inv.skipped if s.reason == "unresolved"
                    and s.name.endswith("mixed.yml"))
        assert "runner" in skip.detail

    def test_an_unresolved_runner_is_not_recorded_as_a_permissions_problem(
            self, tmp_path):
        """Each scan carries its own reason, so a runner
        the scan could not resolve is NOT written to the note as a permissions
        problem (a cause that is not in the file)."""
        from squawk.stages import workflow_assets
        wf = tmp_path / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "gpu.yml").write_text(
            "on: push\njobs:\n  d:\n    runs-on: gpu-farm\n    steps:\n"
            "      - run: echo\n", encoding="utf-8")
        inv = workflow_assets(str(tmp_path))
        assert "gpu.yml" in inv.note
        assert "runner" in inv.note
        assert "permissions" not in inv.note

    def test_pipeline_identity_shares_the_file_name_but_a_distinct_identity(
            self, tmp_path):
        """The identity asset sits at the same repo-relative name as the file it
        came from, so the two never collide: `workflow:<path>` is the file,
        `pipeline-identity:<path>` is its OIDC-mint capability. The inline-map
        spelling is inventoried the same as the block form."""
        from squawk.stages import workflow_assets
        wf = tmp_path / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "deploy.yml").write_text(
            "permissions: {id-token: write}\n", encoding="utf-8")
        by_kind = {a.kind: a for a in workflow_assets(str(tmp_path)).assets}
        assert by_kind["workflow"].name == by_kind["pipeline-identity"].name
        assert by_kind["workflow"].identity == \
            "workflow:.github/workflows/deploy.yml"
        assert by_kind["pipeline-identity"].identity == \
            "pipeline-identity:.github/workflows/deploy.yml"

    def test_a_file_over_the_read_limit_is_skipped_not_read(
            self, tmp_path, monkeypatch):
        """The content read is bounded. A regular file larger than
        `WORKFLOW_READ_LIMIT` is not read into memory — it is listed as its own
        asset but skipped `too-large`, the inventory reads `unknown`, and the
        note names the limit (I12). A grant at the very start of such a file is
        NOT turned into a `pipeline-identity` asset, which proves the file was
        not read for content."""
        import squawk.stages as S
        monkeypatch.setattr(S, "WORKFLOW_READ_LIMIT", 64)
        wf = tmp_path / ".github" / "workflows"
        wf.mkdir(parents=True)
        big = wf / "deploy.yml"
        big.write_text("permissions:\n  id-token: write\n" + "#" * 200,
                       encoding="utf-8")   # > 64 bytes, grant at the start
        inv = S.workflow_assets(str(tmp_path))
        assert inv.state == "unknown"
        assert str(S.WORKFLOW_READ_LIMIT) in inv.note
        assert ".github/workflows/deploy.yml" in inv.note
        assert any(s.reason == "too-large"
                   and s.name == ".github/workflows/deploy.yml"
                   for s in inv.skipped), inv.skipped
        # The file's own asset stands; no identity was derived (not read).
        assert "workflow:.github/workflows/deploy.yml" in {
            a.identity for a in inv.assets}
        assert all(a.kind != "pipeline-identity" for a in inv.assets)

    def test_a_large_sparse_file_does_not_balloon_memory(self, tmp_path):
        """The real-size path: a 64 MiB sparse file at a workflow's name
        is handled without reading it whole — it is `too-large`, the inventory
        is `unknown`, and the call returns promptly. The read is bounded at
        `WORKFLOW_READ_LIMIT + 1` bytes, so memory never tracks the file size."""
        from squawk.stages import workflow_assets
        wf = tmp_path / ".github" / "workflows"
        wf.mkdir(parents=True)
        with open(str(wf / "huge.yml"), "wb") as fh:
            fh.truncate(64 * 1024 * 1024)        # sparse: no disk, no content
        inv = workflow_assets(str(tmp_path))
        assert inv.state == "unknown"
        assert any(s.reason == "too-large" for s in inv.skipped), inv.skipped

    def test_a_content_read_failure_makes_the_list_unknown(
            self, tmp_path, monkeypatch):
        """A matched workflow whose CONTENT cannot be read still lists its own
        asset, but the list can no longer claim to be complete: a
        `pipeline-identity` it might carry could have been missed. So the state
        is `unknown` and the file is named unreadable (I8/I15) — not a silent
        `complete` that would read as 'it mints no token'."""
        import builtins

        import squawk.stages as S
        wf = tmp_path / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "deploy.yml").write_text(
            "permissions:\n  id-token: write\n", encoding="utf-8")
        real_open = builtins.open

        def fake_open(path, *a, **k):
            if str(path).endswith("deploy.yml"):
                raise OSError("boom")
            return real_open(path, *a, **k)
        monkeypatch.setattr(S, "open", fake_open, raising=False)
        inv = S.workflow_assets(str(tmp_path))
        assert ".github/workflows/deploy.yml" in {a.name for a in inv.assets}
        assert "pipeline-identity:.github/workflows/deploy.yml" not in {
            a.identity for a in inv.assets}
        assert inv.state == "unknown"
        assert any(s.reason == "unreadable"
                   and s.name == ".github/workflows/deploy.yml"
                   for s in inv.skipped), inv.skipped


class TestAssetInventoryEvidence:
    """The asset inventory on disk: a run against a local tree writes a sealed
    `assets.json` the digest covers (I17); a non-path target writes none."""

    def test_inventory_dict_has_a_stable_shape(self, tmp_path):
        import squawk.engine as E
        from squawk.stages import workflow_assets
        wf = tmp_path / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "ci.yml").write_text("on: push\n", encoding="utf-8")
        (tmp_path / "action.yml").write_text("name: x\n", encoding="utf-8")
        doc = E._inventory_dict(workflow_assets(str(tmp_path)))
        assert doc["state"] == "complete"
        assert doc["note"] == ""
        assert {(a["kind"], a["name"]) for a in doc["assets"]} == {
            ("workflow", ".github/workflows/ci.yml"), ("action", "action.yml")}
        assert all(a["identity"] == "%s:%s" % (a["kind"], a["name"])
                   for a in doc["assets"])
        assert doc["skipped"] == []

    def test_a_local_run_writes_a_sealed_assets_json(self, tmp_path, monkeypatch, capsys):
        """A run against a tree writes assets.json before the seal, so the
        digest covers it and the run still verifies; and the workflow zizmor
        examined reads `examined` on the join. `tool_path` is patched so the
        stage runs on any host — CI has no scanner binaries, where an unpatched
        run would (correctly) gap the stage and mark the asset `unknown`."""
        import squawk
        from squawk.evidence import verify_run
        repo = tmp_path / "repo"
        wf = repo / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "ci.yml").write_text("on: push\n", encoding="utf-8")
        ci_abs = os.path.abspath(str(wf / "ci.yml"))
        # zizmor names what it read on stderr (`completed <path>`) and prints a
        # JSON list on stdout — a recognised document. Every other scanner is
        # faked as 'ran, printed nothing'.
        zlog = " INFO audit: zizmor: completed %s\n" % ci_abs

        def fake_run(argv, *a, **k):
            parts = argv if isinstance(argv, (list, tuple)) else [argv]
            if any("zizmor" in str(x) for x in parts):
                return (0, "[]", zlog)
            return (0, "", "")
        monkeypatch.setattr(squawk.engine, "run_cmd", fake_run)
        _patch_all(monkeypatch, "tool_path", lambda name: "/usr/bin/" + name)
        root = tmp_path / "ev"
        out = squawk.execute_service(squawk.SERVICES["compliance"], str(repo),
                                     str(root), str(repo))
        run_dir = out["run_dir"]
        assets_path = os.path.join(run_dir, "assets.json")
        assert os.path.isfile(assets_path), "a local run must write assets.json"
        doc = json.loads(pathlib.Path(assets_path).read_text(encoding="utf-8"))
        assert doc["state"] == "complete"
        ci = next(a for a in doc["assets"] if a["name"] == ".github/workflows/ci.yml")
        # zizmor named ci.yml as completed, so the join marks it examined BY NAME
        # — not through the per-kind fallback, and not merely present.
        assert ci["checked"] == "examined", ci
        # The digest, written after, covers it (I17).
        digest = json.loads(pathlib.Path(run_dir, "digest.json").read_text(encoding="utf-8"))
        assert "assets.json" in digest["files"]
        # And the run verifies: assets.json is neither altered nor an extra.
        v = verify_run(str(root), out["run_id"], {})
        assert v["state"] == "ok", v
        assert "assets.json" not in v["extra"] and "assets.json" not in v["altered"]

    def test_a_run_without_a_workflow_scanner_marks_workflows_unknown(
            self, tmp_path, monkeypatch, capsys):
        """`contraband` is gitleaks + trufflehog — no workflow scanner. The
        workflow exists, but nothing in this run examined it, so the join reads
        `unknown`, not a silent clean (I8). This is the point of the join:
        what was CHECKED, not only what EXISTS."""
        import squawk
        monkeypatch.setattr(squawk.engine, "run_cmd",
                            lambda argv, *a, **k: (0, "", ""))
        repo = tmp_path / "repo"
        wf = repo / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "ci.yml").write_text("on: push\n", encoding="utf-8")
        out = squawk.execute_service(squawk.SERVICES["contraband"], str(repo),
                                     str(tmp_path / "ev"), str(repo))
        doc = json.loads(pathlib.Path(out["run_dir"], "assets.json").read_text(encoding="utf-8"))
        ci = next(a for a in doc["assets"] if a["name"] == ".github/workflows/ci.yml")
        assert ci["checked"] == "unknown", ci

    def test_examined_is_per_file_a_failed_parse_reads_unknown(
            self, tmp_path, monkeypatch, capsys):
        """Per-file, not per-kind: zizmor logs a `completed <path>` line for each
        input it audited. A workflow it completed reads `examined`; a sibling it
        was handed but FAILED TO PARSE is in neither the completed set nor a
        per-kind fallback, so it reads `unknown` — it was not actually read
        (I8/I15)."""
        import squawk
        repo = tmp_path / "repo"
        wf = repo / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "good.yml").write_text("on: push\n", encoding="utf-8")
        (wf / "bad.yml").write_text(": : :\n", encoding="utf-8")
        good_abs = os.path.abspath(str(wf / "good.yml"))
        zlog = (" INFO audit: zizmor: completed %s\n"
                " WARN collect_inputs: zizmor::registry::input: failed to parse "
                "input: did not find expected node content\n" % good_abs)

        def fake_run(argv, *a, **k):
            parts = argv if isinstance(argv, (list, tuple)) else [argv]
            if any("zizmor" in str(x) for x in parts):
                return (0, "[]", zlog)
            return (0, "", "")
        monkeypatch.setattr(squawk.engine, "run_cmd", fake_run)
        monkeypatch.setattr(squawk.engine, "tool_path", lambda name: "/usr/bin/" + name)
        out = squawk.execute_service(squawk.SERVICES["compliance"], str(repo),
                                     str(tmp_path / "ev"), str(repo))
        by = {a["name"]: a for a in json.loads(
            pathlib.Path(out["run_dir"], "assets.json").read_text(encoding="utf-8"))["assets"]}
        assert by[".github/workflows/good.yml"]["checked"] == "examined", by
        assert by[".github/workflows/bad.yml"]["checked"] == "unknown", by

    def test_findings_attach_to_their_asset_worst_first(self):
        """An asset carries the findings at its path: a count and the worst
        severity. An asset with none carries no `findings` key (empty columns
        are not shown). On the join, not on the record."""
        import squawk.engine as E
        from squawk.core import Inventory, make_asset
        inv = Inventory([make_asset("workflow", ".github/workflows/ci.yml"),
                         make_asset("workflow", ".github/workflows/clean.yml")],
                        "complete", [], "")
        doc = E._inventory_dict(
            inv, frozenset({"workflow"}), frozenset(),
            {".github/workflows/ci.yml": [("low", "x"), ("high", "y"),
                                          ("medium", "z")]})
        by = {a["name"]: a for a in doc["assets"]}
        assert by[".github/workflows/ci.yml"]["findings"] == {"count": 3, "worst": "high"}
        assert "findings" not in by[".github/workflows/clean.yml"]

    def test_a_flagged_workflow_carries_its_finding(self, tmp_path, monkeypatch, capsys):
        """End to end: zizmor flags a workflow, and that asset in assets.json
        carries the finding (count and worst severity) while reading
        `examined`."""
        import squawk
        repo = tmp_path / "repo"
        wf = repo / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "ci.yml").write_text("on: push\npermissions: write-all\n", encoding="utf-8")
        ci_abs = os.path.abspath(str(wf / "ci.yml"))
        zj = json.dumps([{
            "ident": "excessive-permissions", "desc": "overly broad permissions",
            "url": "https://docs.zizmor.sh/audits/#excessive-permissions",
            "determinations": {"confidence": "High", "severity": "High",
                               "persona": "Regular"},
            "locations": [{"symbolic": {"key": {"Local": {"verbatim_path": ci_abs}},
                           "annotation": "uses write-all permissions",
                           "route": {"route": [{"Key": "permissions"}]},
                           "feature_kind": "Normal", "kind": "Primary"},
                           "concrete": {"location": {"start_point": {"row": 2, "column": 0},
                                        "end_point": {"row": 2, "column": 22},
                                        "offset_span": {"start": 9, "end": 31}},
                                        "feature": "permissions: write-all",
                                        "comments": []}}],
            "ignored": False, "fixes": []}])
        zlog = " INFO audit: zizmor: completed %s\n" % ci_abs

        def fake_run(argv, *a, **k):
            parts = argv if isinstance(argv, (list, tuple)) else [argv]
            if any("zizmor" in str(x) for x in parts):
                return (0, zj, zlog)
            return (0, "", "")
        monkeypatch.setattr(squawk.engine, "run_cmd", fake_run)
        monkeypatch.setattr(squawk.engine, "tool_path", lambda name: "/usr/bin/" + name)
        out = squawk.execute_service(squawk.SERVICES["compliance"], str(repo),
                                     str(tmp_path / "ev"), str(repo))
        by = {a["name"]: a for a in json.loads(
            pathlib.Path(out["run_dir"], "assets.json").read_text(encoding="utf-8"))["assets"]}
        ci = by[".github/workflows/ci.yml"]
        assert ci["checked"] == "examined", ci
        assert ci["findings"] == {"count": 1, "worst": "high"}, ci

    def test_check_state_is_on_the_join_not_the_asset_record(self):
        """The check state belongs to the run's join of exists-with-examined,
        never to the Asset. The record has no such field; the serialized dict
        does: per-asset check state lives on the join, not on Asset."""
        import squawk.engine as E
        from squawk.core import Asset, Inventory, make_asset
        assert Asset._fields == ("kind", "identity", "name", "detail")
        inv = Inventory([make_asset("workflow", ".github/workflows/ci.yml")],
                        "complete", [], "")
        examined = E._inventory_dict(inv, frozenset({"workflow"}))
        unknown = E._inventory_dict(inv, frozenset())
        assert examined["assets"][0]["checked"] == "examined"
        assert unknown["assets"][0]["checked"] == "unknown"

    def test_the_examiner_map_reads_workflows_with_zizmor(self):
        import squawk.engine as E
        assert E._ASSET_EXAMINERS == {"workflow": "zizmor", "action": "zizmor",
                                      "pipeline-identity": "zizmor",
                                      "runner": "zizmor"}

    def _run_with_zizmor(self, squawk, monkeypatch, tmp_path, workflow_text,
                         stdout, stderr_tmpl, name="deploy.yml"):
        """Run the compliance service with zizmor returning a captured stdout and
        a stderr templated with the workflow's absolute path; other scanners are
        faked as 'ran, printed nothing'. Returns assets.json keyed by (kind,
        name)."""
        repo = tmp_path / "repo"
        wf = repo / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / name).write_text(workflow_text, encoding="utf-8")
        abs_path = os.path.abspath(str(wf / name))
        stderr = stderr_tmpl.replace("{path}", abs_path)

        def fake_run(argv, *a, **k):
            parts = argv if isinstance(argv, (list, tuple)) else [argv]
            if any("zizmor" in str(x) for x in parts):
                return (0, stdout, stderr)
            return (0, "", "")
        monkeypatch.setattr(squawk.engine, "run_cmd", fake_run)
        _patch_all(monkeypatch, "tool_path", lambda n: "/usr/bin/" + n)
        out = squawk.execute_service(squawk.SERVICES["compliance"], str(repo),
                                     str(tmp_path / "ev"), str(repo))
        return {(a["kind"], a["name"]): a for a in json.loads(
            pathlib.Path(out["run_dir"], "assets.json").read_text(
                encoding="utf-8"))["assets"]}

    def test_a_pipeline_identity_asset_is_written_and_examined_by_name(
            self, tmp_path, monkeypatch, capsys):
        """End to end with a captured zizmor document: a workflow that
        grants the token is written as a `pipeline-identity`, and because zizmor
        named the file as `completed` it reads `examined` BY NAME — not through
        the per-kind fallback. The identity also carries the `examined_note`
        saying what that examination covered."""
        import squawk
        by = self._run_with_zizmor(
            squawk, monkeypatch, tmp_path,
            "on: push\npermissions:\n  id-token: write\n",
            "[]", " INFO audit: zizmor: completed {path}\n")
        pi = by[("pipeline-identity", ".github/workflows/deploy.yml")]
        assert pi["identity"] == "pipeline-identity:.github/workflows/deploy.yml"
        assert pi["detail"]["oidc"] is True
        assert pi["detail"]["granted_by"] == "id-token:write"
        assert pi["checked"] == "examined", pi
        assert "not in this tree" in pi["examined_note"]

    def test_a_runner_is_examined_and_carries_its_self_hosted_finding(
            self, tmp_path, monkeypatch, capsys):
        """zizmor DOES audit the self-hosted runner, so
        the runner row reads `examined` (with a note saying what that covers —
        that it is used, not how it is scoped), and zizmor's `self-hosted-runner`
        finding sits on the RUNNER row, not the workflow row. Each finding is
        counted once: the rows' counts sum to the run's finding count. A captured
        zizmor document, so the count-once branch can actually fail."""
        import squawk
        name = ".github/workflows/deploy.yml"
        abs_path = os.path.abspath(str(tmp_path / "repo" / name))

        def zf(ident, sev):
            return {"ident": ident, "desc": ident, "url": "",
                    "determinations": {"confidence": "High", "severity": sev,
                                       "persona": "Regular"},
                    "locations": [{"symbolic": {
                        "key": {"Local": {"verbatim_path": abs_path}},
                        "annotation": ident, "route": {"route": []},
                        "feature_kind": "Normal", "kind": "Primary"},
                        "concrete": {"location": {
                            "start_point": {"row": 1, "column": 0},
                            "end_point": {"row": 1, "column": 1},
                            "offset_span": {"start": 0, "end": 1}},
                            "feature": "%s-x" % ident, "comments": []}}],
                    "ignored": False, "fixes": []}
        zj = json.dumps([zf("self-hosted-runner", "Medium"),
                         zf("template-injection", "High")])
        by = self._run_with_zizmor(
            squawk, monkeypatch, tmp_path,
            "on: push\njobs:\n  d:\n    runs-on: self-hosted\n"
            "    steps:\n"
            "      - run: echo \"${{ github.event.issue.title }}\"\n",
            zj, " INFO audit: zizmor: completed {path}\n")
        runner = by[("runner", name)]
        workflow = by[("workflow", name)]
        assert runner["checked"] == "examined", runner
        assert "how the runner is scoped" in runner["examined_note"]
        # the self-hosted-runner finding is on the runner row...
        assert runner["findings"]["count"] == 1
        # ...and the other finding on the workflow row, so the sum is 2, not 3.
        assert workflow["findings"]["count"] == 1
        assert runner["findings"]["count"] + workflow["findings"]["count"] == 2

    def test_zizmor_flagging_a_runner_the_scan_missed_is_unknown_not_complete(
            self, tmp_path, monkeypatch, capsys):
        """If zizmor's
        `self-hosted-runner` audit fires on a path the text scan did NOT list as
        a runner, a real parser saw a self-hosted runner the scan missed — the
        inventory cannot read `complete`. It goes `unknown` and names the path.
        zizmor cross-checks the scan; it adds no runner asset of its own."""
        import squawk
        name = ".github/workflows/deploy.yml"
        abs_path = os.path.abspath(str(tmp_path / "repo" / name))
        zj = json.dumps([{"ident": "self-hosted-runner", "desc": "self-hosted",
                          "url": "",
                          "determinations": {"confidence": "High",
                                             "severity": "Medium",
                                             "persona": "Regular"},
                          "locations": [{"symbolic": {
                              "key": {"Local": {"verbatim_path": abs_path}},
                              "annotation": "x", "route": {"route": []},
                              "feature_kind": "Normal", "kind": "Primary"},
                              "concrete": {"location": {
                                  "start_point": {"row": 1, "column": 0},
                                  "end_point": {"row": 1, "column": 1},
                                  "offset_span": {"start": 0, "end": 1}},
                                  "feature": "x", "comments": []}}],
                          "ignored": False, "fixes": []}])
        # A runner the text scan reads as GitHub-hosted (so no runner asset),
        # but zizmor flags as self-hosted.
        import pathlib as _pl
        by = self._run_with_zizmor(
            squawk, monkeypatch, tmp_path,
            "on: push\njobs:\n  d:\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - run: echo\n",
            zj, " INFO audit: zizmor: completed {path}\n")
        assert ("runner", name) not in by           # the scan listed no runner
        # the sealed inventory is unknown and names the discrepant path
        run_dir = _pl.Path(str(tmp_path / "ev"))
        doc = json.loads(next(run_dir.glob("*/assets.json")).read_text(
            encoding="utf-8"))
        assert doc["state"] == "unknown"
        assert any("did not list" in str(s.get("detail", "")) and name in s["name"]
                   for s in doc["skipped"]), doc["skipped"]

    def test_a_zizmor_that_printed_nothing_marks_identity_unknown(
            self, tmp_path, monkeypatch, capsys):
        """A zizmor that exits 0 with EMPTY output produced no recognised
        document and named no file, so the identity reads `unknown`, not
        `examined`. This is the path the old per-kind fallback got wrong — the
        change gates the fallback on a recognised document, and empty output has
        no `examined_note`."""
        import squawk
        by = self._run_with_zizmor(
            squawk, monkeypatch, tmp_path,
            "on: push\npermissions:\n  id-token: write\n", "", "")
        pi = by[("pipeline-identity", ".github/workflows/deploy.yml")]
        assert pi["checked"] == "unknown", pi
        assert "examined_note" not in pi

    def test_findings_are_counted_once_across_the_two_rows(
            self, tmp_path, monkeypatch, capsys):
        """A file's findings are placed on ONE row. A permission audit
        (`excessive-permissions`) goes to the `pipeline-identity`; every other
        finding stays on the workflow. The rows' counts sum to the findings at
        that path, never double it."""
        import squawk
        repo = tmp_path / "repo"
        wf = repo / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "deploy.yml").write_text(
            "on: push\npermissions: write-all\n", encoding="utf-8")
        ci_abs = os.path.abspath(str(wf / "deploy.yml"))

        def zfinding(ident, sev):
            return {"ident": ident, "desc": ident, "url": "",
                    "determinations": {"confidence": "High", "severity": sev,
                                       "persona": "Regular"},
                    "locations": [{"symbolic": {
                        "key": {"Local": {"verbatim_path": ci_abs}},
                        "annotation": ident, "route": {"route": []},
                        "feature_kind": "Normal", "kind": "Primary"},
                        "concrete": {"location": {
                            "start_point": {"row": 1, "column": 0},
                            "end_point": {"row": 1, "column": 1},
                            "offset_span": {"start": 0, "end": 1}},
                            "feature": "%s-here" % ident, "comments": []}}],
                    "ignored": False, "fixes": []}
        zj = json.dumps([zfinding("excessive-permissions", "High"),
                         zfinding("template-injection", "High"),
                         zfinding("artipacked", "Medium")])
        zlog = " INFO audit: zizmor: completed %s\n" % ci_abs

        def fake_run(argv, *a, **k):
            parts = argv if isinstance(argv, (list, tuple)) else [argv]
            if any("zizmor" in str(x) for x in parts):
                return (0, zj, zlog)
            return (0, "", "")
        monkeypatch.setattr(squawk.engine, "run_cmd", fake_run)
        _patch_all(monkeypatch, "tool_path", lambda n: "/usr/bin/" + n)
        out = squawk.execute_service(squawk.SERVICES["compliance"], str(repo),
                                     str(tmp_path / "ev"), str(repo))
        by = {(a["kind"], a["name"]): a for a in json.loads(
            pathlib.Path(out["run_dir"], "assets.json").read_text(
                encoding="utf-8"))["assets"]}
        name = ".github/workflows/deploy.yml"
        ident = by[("pipeline-identity", name)]
        workflow = by[("workflow", name)]
        # The one permission finding on the identity; the other two on the workflow.
        assert ident["findings"]["count"] == 1
        assert workflow["findings"]["count"] == 2
        # Sum equals the findings at the path (3), not 6.
        assert ident["findings"]["count"] + workflow["findings"]["count"] == 3

    @pytest.mark.skipif(os.geteuid() == 0, reason="root reads through mode 000")
    def test_a_run_logs_the_inventory_verdict(
            self, tmp_path, monkeypatch, capsys, caplog):
        """The inventory verdict is on the run's own log, with a
        stable token, not confined to assets.json and the page. A run whose
        workflow could not be read logs `INVENTORY`, the `unknown` state, and the
        file it could not read — so a content-read failure is visible where the
        run is read (I12)."""
        import logging

        import squawk
        monkeypatch.setattr(squawk.engine, "run_cmd",
                            lambda argv, *a, **k: (0, "", ""))
        repo = tmp_path / "repo"
        wf = repo / ".github" / "workflows"
        wf.mkdir(parents=True)
        locked = wf / "locked.yml"
        locked.write_text("on: push\npermissions:\n  id-token: write\n",
                          encoding="utf-8")
        os.chmod(str(locked), 0)
        # Another test may have turned off the squawk logger's propagation
        # (a daemon writes its own log); caplog reads through the root handler,
        # so propagation must be on for it to see the record.
        logger = logging.getLogger("squawk")
        old_prop = logger.propagate
        logger.propagate = True
        try:
            with caplog.at_level(logging.INFO, logger="squawk"):
                squawk.execute_service(squawk.SERVICES["compliance"], str(repo),
                                       str(tmp_path / "ev"), str(repo))
        finally:
            logger.propagate = old_prop
            os.chmod(str(locked), 0o644)
        line = next((r.getMessage() for r in caplog.records
                     if "INVENTORY" in r.getMessage()), "")
        assert line, "the run must log an INVENTORY verdict"
        assert "state=unknown" in line
        assert ".github/workflows/locked.yml" in line

    def test_a_non_path_target_writes_no_assets_json(self, tmp_path, monkeypatch, capsys):
        """An image target has no tree to inventory, so it writes no
        assets.json rather than an empty one reading as 'nothing is here'."""
        import squawk
        monkeypatch.setattr(squawk.engine, "run_cmd",
                            lambda argv, *a, **k: (0, "", ""))
        root = tmp_path / "ev"
        out = squawk.execute_service(squawk.SERVICES["cargo"], "img:1",
                                     str(root), str(tmp_path))
        assert not os.path.isfile(os.path.join(out["run_dir"], "assets.json"))

    def test_an_asset_with_a_non_utf8_name_serialises_to_json(self):
        """The write path _write_evidence uses: a surrogate-named asset must
        serialise with the engine's default json.dump (ensure_ascii), so a
        pathological filename can never crash a run's assets.json. Its identity
        is clean."""
        import json as _json

        import squawk.engine as E
        from squawk.core import Inventory, make_asset
        inv = Inventory([make_asset("workflow", "bad\udcff.yml")], "complete", [], "")
        doc = E._inventory_dict(inv)
        _json.dumps(doc)  # engine default ensure_ascii=True — must not raise
        assert "\udcff" not in doc["assets"][0]["identity"]
        assert doc["assets"][0]["identity"] == "workflow:bad%FF.yml"

    def test_an_inventory_failure_still_seals_the_run(
            self, tmp_path, monkeypatch, capsys):
        """Inventorying the tree must never stop the run from sealing. If
        the inventory step raises — a read that runs the process out of memory,
        anything — the run writes an `unknown` assets.json and still writes its
        digest, rather than aborting after the manifest and before the seal and
        leaving a run that reads as finished with every stage `ok`."""
        import squawk
        from squawk.evidence import verify_run
        monkeypatch.setattr(squawk.engine, "run_cmd",
                            lambda argv, *a, **k: (0, "", ""))

        def boom(_target):
            raise MemoryError()
        monkeypatch.setattr(squawk.engine, "workflow_assets", boom)
        repo = tmp_path / "repo"
        wf = repo / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "ci.yml").write_text("on: push\n", encoding="utf-8")
        root = tmp_path / "ev"
        out = squawk.execute_service(squawk.SERVICES["compliance"], str(repo),
                                     str(root), str(repo))
        run_dir = out["run_dir"]
        # The run sealed despite the inventory failure.
        assert os.path.isfile(os.path.join(run_dir, "digest.json")), \
            "the seal must outrank the inventory"
        doc = json.loads(pathlib.Path(run_dir, "assets.json").read_text(
            encoding="utf-8"))
        assert doc["state"] == "unknown" and doc["assets"] == []
        # The digest covers the honest assets.json, and the run verifies.
        digest = json.loads(pathlib.Path(run_dir, "digest.json").read_text(
            encoding="utf-8"))
        assert "assets.json" in digest["files"]
        v = verify_run(str(root), out["run_id"], {})
        assert v["state"] == "ok", v

    def test_a_manifest_without_a_digest_is_sealed_as_aborted(self, tmp_path):
        """What makes a run finished is its digest, not its manifest. A
        run that wrote a manifest and crashed before the seal is recorded
        aborted IN PLACE and sealed, so it reads as not finished everywhere and
        stays verifiable — not as a finished run with every stage `ok`."""
        import squawk
        from squawk.evidence import verify_run
        root = tmp_path / "ev"
        run_dir = root / "20260904T120000Z-repo"
        run_dir.mkdir(parents=True)
        (run_dir / "started.json").write_text(json.dumps(
            {"service": "compliance", "scope": "repo", "target": str(tmp_path)}),
            encoding="utf-8")
        (run_dir / "manifest.json").write_text(json.dumps(
            {"run_id": "20260904T120000Z-repo", "service": "compliance",
             "ledger": [{"tool": "zizmor", "status": "ok"}]}), encoding="utf-8")
        assert not (run_dir / "digest.json").exists()
        assert squawk.record_aborted_run(str(run_dir), "crashed mid-seal") is True
        man = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
        assert man["aborted"] and "crashed mid-seal" in man["aborted_reason"]
        assert (run_dir / "digest.json").exists()
        # A digest now present: a second call leaves it untouched.
        assert squawk.record_aborted_run(str(run_dir), "again") is False
        # It reads as incomplete, and still verifies as sealed.
        row = next(m for m in squawk.list_runs(str(root))
                   if m["run_id"] == "20260904T120000Z-repo")
        assert squawk.analysis._run_incomplete(row)
        assert verify_run(str(root), "20260904T120000Z-repo", {})["state"] == "ok"


class TestAssetInventoryPage:
    """The /assets page renders a run's sealed inventory — what exists, what was
    checked, and what is wrong — in the design system (DESIGN pillars 1 and 2)."""

    def _run(self, root, rid, manifest, assets):
        run = root / rid
        run.mkdir(parents=True)
        (run / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        (run / "findings.json").write_text("[]", encoding="utf-8")
        (run / "identities.json").write_text("{}", encoding="utf-8")
        if assets is not None:
            (run / "assets.json").write_text(json.dumps(assets), encoding="utf-8")
        return run

    def test_view_assets_renders_the_inventory(self, tmp_path):
        from squawk.web import view_assets
        root = tmp_path / "ev"
        self._run(root, "20260101T000000Z-x",
                  {"run_id": "20260101T000000Z-x", "service": "compliance",
                   "service_label": "Compliance sweep", "target": "/x/repo",
                   "ledger": []},
                  {"state": "complete", "note": "", "skipped": [], "assets": [
                      {"kind": "workflow",
                       "identity": "workflow:.github/workflows/ci.yml",
                       "name": ".github/workflows/ci.yml", "checked": "examined",
                       "detail": {"runs_on_github": True},
                       "findings": {"count": 1, "worst": "high"}},
                      {"kind": "workflow",
                       "identity": "workflow:docs/s/.github/workflows/n.yml",
                       "name": "docs/s/.github/workflows/n.yml",
                       "checked": "unknown", "detail": {"runs_on_github": False}}]})
        html = view_assets(str(root))
        assert ".github/workflows/ci.yml" in html
        assert "docs/s/.github/workflows/n.yml" in html
        assert "examined" in html and "unknown" in html
        assert "high" in html                              # worst-severity chip
        assert "complete" in html                          # completeness state
        assert "st-ok" in html and "st-unknown" in html    # shape marks (pillar 2)
        assert "not run by GitHub" in html                 # runs_on_github False

    def test_view_assets_says_when_a_run_has_no_inventory(self, tmp_path):
        from squawk.web import view_assets
        root = tmp_path / "ev"
        self._run(root, "20260101T000000Z-u",
                  {"run_id": "20260101T000000Z-u", "service": "liveprobe",
                   "target": "http://x", "ledger": []}, None)
        html = view_assets(str(root))
        assert "No inventory for this run" in html
        assert "was not a local tree" in html

    def test_view_assets_does_not_call_a_local_target_a_url(self, tmp_path):
        """A run whose target IS a local tree but that wrote no
        inventory must not be told it was a URL or an image. The page says the
        inventory step did not complete and points at `squawk verify`."""
        from squawk.web import view_assets
        root = tmp_path / "ev"
        local = tmp_path / "repo"
        local.mkdir()
        self._run(root, "20260101T000000Z-l",
                  {"run_id": "20260101T000000Z-l", "service": "compliance",
                   "target": str(local), "ledger": []}, None)
        html = view_assets(str(root))
        assert "No inventory for this run" in html
        assert "was not a local tree" not in html
        assert "did not complete" in html and "verify" in html

    def test_view_assets_shows_a_self_hosted_runner(self, tmp_path):
        """A `runner` asset gets its own kind heading and says `self-hosted
        runner` on its row. Its caption states what
        `examined` covers: zizmor flags that a self-hosted runner is used, not
        how it is scoped — not that nothing audits it."""
        from squawk.web import view_assets
        root = tmp_path / "ev"
        self._run(root, "20260101T000000Z-rn",
                  {"run_id": "20260101T000000Z-rn", "service": "compliance",
                   "target": "/x/repo", "ledger": []},
                  {"state": "complete", "note": "", "skipped": [], "assets": [
                      {"kind": "runner",
                       "identity": "runner:.github/workflows/build.yml",
                       "name": ".github/workflows/build.yml", "checked": "examined",
                       "examined_note": "that a self-hosted runner is used, by "
                       "zizmor; how the runner is scoped or isolated is not in "
                       "this tree",
                       "detail": {"self_hosted": True, "runs_on_github": True}}]})
        html = view_assets(str(root))
        assert "runner" in html
        assert "self-hosted runner" in html
        assert "how the runner is scoped" in html

    def test_view_assets_empty_when_no_runs(self, tmp_path):
        from squawk.web import view_assets
        assert "No runs yet" in view_assets(str(tmp_path / "empty"))

    def test_view_assets_orders_worst_first(self, tmp_path):
        """Act on first comes first (pillar 5): assets with findings, worst
        severity first, then the clean ones."""
        from squawk.web import view_assets
        root = tmp_path / "ev"

        def a(name, worst=None, count=0):
            d = {"kind": "workflow", "identity": "workflow:" + name,
                 "name": name, "checked": "examined"}
            if worst:
                d["findings"] = {"count": count, "worst": worst}
            return d
        self._run(root, "20260101T000000Z-o",
                  {"run_id": "20260101T000000Z-o", "service": "compliance",
                   "target": "/x/repo", "ledger": []},
                  {"state": "complete", "note": "", "skipped": [], "assets": [
                      a("wf/clean.yml"), a("wf/low.yml", "low", 1),
                      a("wf/high.yml", "high", 2)]})
        html = view_assets(str(root))
        assert (html.index("wf/high.yml") < html.index("wf/low.yml")
                < html.index("wf/clean.yml")), "worst severity should sort first"

    def test_view_assets_drills_through_to_the_assets_findings(self, tmp_path):
        from squawk.web import view_assets
        root = tmp_path / "ev"
        self._run(root, "20260101T000000Z-d",
                  {"run_id": "20260101T000000Z-d", "service": "compliance",
                   "target": "/x/repo", "ledger": []},
                  {"state": "complete", "note": "", "skipped": [], "assets": [
                      {"kind": "workflow", "identity": "workflow:.github/workflows/ci.yml",
                       "name": ".github/workflows/ci.yml", "checked": "examined",
                       "findings": {"count": 1, "worst": "high"}}]})
        html = view_assets(str(root))
        assert "/findings?run=20260101T000000Z-d&amp;path=.github%2Fworkflows%2Fci.yml" in html

    def test_view_findings_filters_by_path(self, tmp_path):
        from squawk.web import view_findings
        root = tmp_path / "ev"
        run = self._run(root, "20260101T000000Z-f",
                        {"run_id": "20260101T000000Z-f", "service": "compliance",
                         "target": "/x/repo", "ledger": []}, None)
        (run / "findings.json").write_text(json.dumps([
            {"scanner": "zizmor", "identity": "a:wf/a.yml:1", "severity": "high",
             "title": "A on a", "path": "wf/a.yml", "detail": {}},
            {"scanner": "zizmor", "identity": "b:wf/b.yml:1", "severity": "low",
             "title": "B on b", "path": "wf/b.yml", "detail": {}}]), encoding="utf-8")
        html = view_findings(str(root), "20260101T000000Z-f", path_filter="wf/a.yml")
        assert "A on a" in html and "B on b" not in html
        assert "Findings in <code>wf/a.yml</code>" in html

    def test_view_assets_renders_the_pipeline_identity_capability(self, tmp_path):
        """A `pipeline-identity` asset gets its own kind heading and its row
        says what capability exists — `mints OIDC token` — so the inventory
        reads as more than a bare file name."""
        from squawk.web import view_assets
        root = tmp_path / "ev"
        self._run(root, "20260101T000000Z-p",
                  {"run_id": "20260101T000000Z-p", "service": "compliance",
                   "target": "/x/repo", "ledger": []},
                  {"state": "complete", "note": "", "skipped": [], "assets": [
                      {"kind": "workflow",
                       "identity": "workflow:.github/workflows/deploy.yml",
                       "name": ".github/workflows/deploy.yml",
                       "checked": "examined", "detail": {"runs_on_github": True}},
                      {"kind": "pipeline-identity",
                       "identity": "pipeline-identity:.github/workflows/deploy.yml",
                       "name": ".github/workflows/deploy.yml",
                       "checked": "examined",
                       "detail": {"oidc": True, "granted_by": "write-all",
                                  "runs_on_github": True}}]})
        html = view_assets(str(root))
        assert "pipeline-identity" in html          # its own kind heading
        assert "mints OIDC token (write-all)" in html  # capability + how granted
        # The detector's limits are stated under the identity heading.
        assert "write-all" in html and "unresolved" in html
        # And what `examined` means for an identity: the grant, not the trust
        # policy. The caption says so, so a reader never takes
        # `examined` for "the identity was audited and is clean".
        assert "not in this tree" in html

    def test_view_assets_shows_role_assumption(self, tmp_path):
        """A `pipeline-identity` that assumes a cloud role says so on its
        row, naming the credential action it uses."""
        from squawk.web import view_assets
        root = tmp_path / "ev"
        self._run(root, "20260101T000000Z-r",
                  {"run_id": "20260101T000000Z-r", "service": "compliance",
                   "target": "/x/repo", "ledger": []},
                  {"state": "complete", "note": "", "skipped": [], "assets": [
                      {"kind": "pipeline-identity",
                       "identity": "pipeline-identity:.github/workflows/deploy.yml",
                       "name": ".github/workflows/deploy.yml",
                       "checked": "examined",
                       "detail": {"assumes_role": True,
                                  "role_via": "configure-aws-credentials",
                                  "runs_on_github": True}}]})
        html = view_assets(str(root))
        assert "assumes a cloud role (via configure-aws-credentials)" in html

    def test_view_assets_names_skipped_files_and_marks_the_row(self, tmp_path):
        """The page names each skipped file with its reason, and
        marks the row of a file whose content was not read — so `unknown` is not
        a count the reader cannot act on, and a file squawk could not read is not
        drawn like a clean one."""
        from squawk.web import view_assets
        root = tmp_path / "ev"
        self._run(root, "20260101T000000Z-s",
                  {"run_id": "20260101T000000Z-s", "service": "compliance",
                   "target": "/x/repo", "ledger": []},
                  {"state": "unknown",
                   "note": "could not read: .github/workflows/locked.yml",
                   "skipped": [{"name": ".github/workflows/locked.yml",
                                "reason": "unreadable"}],
                   "assets": [
                       {"kind": "workflow",
                        "identity": "workflow:.github/workflows/locked.yml",
                        "name": ".github/workflows/locked.yml",
                        "checked": "examined",
                        "detail": {"runs_on_github": True}},
                       {"kind": "workflow",
                        "identity": "workflow:.github/workflows/ok.yml",
                        "name": ".github/workflows/ok.yml",
                        "checked": "examined",
                        "detail": {"runs_on_github": True}}]})
        html = view_assets(str(root))
        # The skipped file is named with its reason in a Skipped block.
        assert "Skipped" in html
        assert "locked.yml" in html and "unreadable" in html
        # Exactly one row is marked — the unread file's, not the readable one's.
        # Only locked.yml is skipped, so a single marker proves it is on that row.
        assert "content not read" in html
        assert html.count("content not read") == 1
