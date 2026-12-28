"""Per-finding baselines read back from GitHub issues: the parser and its
truncation guard.
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from typing import ClassVar

import pytest


class TestBaselineParser:
    """`parse_baseline_text` reads the identity sets a scan-report issue
    carries, so a later run can mark findings "already filed". A set read short
    and called complete hides live findings, the worst failure this tool has,
    so the guard is the recomputed hash. These tests use the producer
    (`generate_baseline_comments`) as the oracle and then damage its output the
    ways GitHub can: a comment cut at the 65,536-character cap, a part missing,
    a row or a block missing, nothing posted at all."""

    SMALL: ClassVar[dict] = {
        "gitleaks": ["gitleaks:aws-key:src/app.py:%d" % i for i in range(30)],
        "semgrep": ["semgrep:py.sqli:src/db_%02d.py:%d" % (i, i) for i in range(25)]}

    @staticmethod
    def _posted(tmp_path, identities):
        """The issue text exactly as `sync_baselines` joins body and comments."""
        from squawk.baselines import generate_baseline_comments
        run = tmp_path / "run"
        run.mkdir()
        (run / "identities.json").write_text(json.dumps(identities), encoding="utf-8")
        comments = generate_baseline_comments(str(run))
        return comments, "\n\n".join(comments)

    @staticmethod
    def _big():
        """One scanner large enough that the producer splits it into parts."""
        return {"trivy": ["trivy:CVE-2026-%05d:usr/lib/python3/site-packages/pkg_%05d/x.py"
                          % (i, i) for i in range(2500)]}

    def test_a_whole_set_reconciles(self, tmp_path):
        from squawk.baselines import parse_baseline_text
        _comments, text = self._posted(tmp_path, self.SMALL)
        got = parse_baseline_text(text)
        assert set(got) == set(self.SMALL)
        for name, ids in self.SMALL.items():
            assert got[name]["status"] == "ok", got[name]
            assert got[name]["ids"] == sorted(ids)
            assert got[name]["posted_count"] == len(ids)

    def test_a_split_set_reconciles_only_with_every_part(self, tmp_path):
        import re

        from squawk.baselines import parse_baseline_text
        big = self._big()
        _comments, text = self._posted(tmp_path, big)
        parts = re.findall(r"\(part (\d+) of (\d+)\)", text)
        assert len(parts) >= 2, "the fixture must make the producer split"
        whole = parse_baseline_text(text)["trivy"]
        assert whole["status"] == "ok" and whole["ids"] == sorted(big["trivy"])
        # Drop part 2's block: the rest must not be read as the whole set.
        no_two = re.sub(r"<details><summary>trivy — \d+ identities \(part 2 of \d+\)"
                        r"</summary>.*?</details>", "", text, flags=re.S)
        assert no_two != text
        got = parse_baseline_text(no_two)["trivy"]
        assert got["status"] == "unusable" and got["ids"] == []
        assert got["reason"].startswith("incomplete — missing part(s) 2 of ")

    def test_a_truncated_set_is_never_ok(self, tmp_path):
        """Cut the posted text at EVERY character, as a comment cap would. Any
        scanner still `ok` must carry exactly the set that was posted, never a
        shorter one."""
        from squawk.baselines import parse_baseline_text
        _comments, text = self._posted(tmp_path, self.SMALL)
        want = {name: sorted(ids) for name, ids in self.SMALL.items()}
        short_but_ok = []
        for cut in range(len(text)):
            for name, entry in parse_baseline_text(text[:cut]).items():
                if entry["status"] == "ok" and entry["ids"] != want[name]:
                    short_but_ok.append((cut, name, len(entry["ids"])))
                if entry["status"] != "ok":
                    assert entry["ids"] == [], (cut, name, entry)
        assert short_but_ok == []

    def test_a_truncated_split_set_is_never_ok(self, tmp_path):
        from squawk.baselines import parse_baseline_text
        big = self._big()
        _comments, text = self._posted(tmp_path, big)
        want = sorted(big["trivy"])
        for cut in range(0, len(text), 211):
            entry = parse_baseline_text(text[:cut]).get("trivy")
            if entry and entry["status"] == "ok":
                assert entry["ids"] == want, cut

    def test_a_comment_cut_short_mid_issue_is_never_ok(self, tmp_path):
        """GitHub caps each comment on its own, so a cut can land in a comment
        that is not the last. Its fence is then left open and the next
        comment's opening fence closes it, which swallows that comment's
        part header: the missing-parts check is what catches it (removing
        that check fails this test; removing the hash compare does not).
        Cut every comment but the last, at sampled points and at each line
        end of its last 2,000 characters."""
        from squawk.baselines import parse_baseline_text
        big = self._big()
        comments, _text = self._posted(tmp_path, big)
        assert len(comments) >= 3, "the fixture must give a comment before the last"
        want = sorted(big["trivy"])
        tried, short_but_ok = 0, []
        for i in range(len(comments) - 1):
            body = comments[i]
            tail = [n + 1 for n, ch in enumerate(body) if ch == "\n"
                    and n > len(body) - 2000]
            for cut in sorted(set(range(0, len(body), 397)) | set(tail)):
                joined = "\n\n".join([*comments[:i], body[:cut], *comments[i + 1:]])
                entry = parse_baseline_text(joined).get("trivy")
                tried += 1
                if entry and entry["status"] == "ok" and entry["ids"] != want:
                    short_but_ok.append((i, cut, len(entry["ids"])))
        assert tried > 50
        assert short_but_ok == []

    def test_a_changed_identity_is_a_hash_mismatch(self, tmp_path):
        from squawk.baselines import parse_baseline_text
        _comments, text = self._posted(tmp_path, self.SMALL)
        forged = text.replace("gitleaks:aws-key:src/app.py:7\n",
                              "gitleaks:aws-key:src/app.py:700\n", 1)
        assert forged != text
        got = parse_baseline_text(forged)
        assert got["gitleaks"]["status"] == "unusable"
        assert got["gitleaks"]["reason"].startswith("hash mismatch")
        assert got["semgrep"]["status"] == "ok"      # one bad set spoils only itself

    def test_a_set_with_no_hash_row_is_unusable(self, tmp_path):
        import re

        from squawk.baselines import parse_baseline_text
        _comments, text = self._posted(tmp_path, self.SMALL)
        no_row = re.sub(r"^\| gitleaks \|.*\n", "", text, flags=re.M)
        assert no_row != text
        got = parse_baseline_text(no_row)["gitleaks"]
        assert (got["status"], got["ids"]) == ("unusable", [])
        assert got["reason"] == "identity set posted with no hash row"

    def test_a_hash_row_with_no_set_is_counts_only(self, tmp_path):
        import re

        from squawk.baselines import parse_baseline_text
        _comments, text = self._posted(tmp_path, self.SMALL)
        no_set = re.sub(r"<details><summary>semgrep — .*?</details>", "", text,
                        flags=re.S)
        assert no_set != text
        got = parse_baseline_text(no_set)["semgrep"]
        assert (got["status"], got["ids"]) == ("unusable", [])
        assert got["reason"].startswith("counts only")

    def test_nothing_posted_is_nothing_parsed(self):
        from squawk.baselines import parse_baseline_text
        assert parse_baseline_text("") == {}
        assert parse_baseline_text("## Diff baseline\n\n| scanner | findings | sha256 |\n"
                                   "|---|---|---|\n") == {}
        assert parse_baseline_text("an issue with no baseline section at all") == {}

    def test_only_reconciled_sets_reach_the_diff(self, tmp_path):
        """What the diff uses: `baseline_identity_set` reads the cache, and a
        scanner that did not reconcile must not be in it at all."""
        from squawk.baselines import (
            baseline_identity_set,
            baselines_cache_path,
            parse_baseline_text,
        )
        _comments, text = self._posted(tmp_path, self.SMALL)
        forged = text.replace("gitleaks:aws-key:src/app.py:7\n", "", 1)
        root = tmp_path / "evidence"
        path = baselines_cache_path(str(root))
        os.makedirs(os.path.dirname(path))
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"scanners": parse_baseline_text(forged)}, fh)
        got = baseline_identity_set(str(root))
        assert set(got) == {"semgrep"}
        assert got["semgrep"] == set(self.SMALL["semgrep"])


class FakeGitHub:
    """`gh` as `sync_baselines` calls it: an issue's text, its comments in pages, and who
    wrote each."""

    def __init__(self, body, comments=(), title="Local scan report"):
        self.body, self.comments, self.title, self.asked = body, list(comments), title, []

    @staticmethod
    def part(text, standing, login):
        return {"body": text, "author_association": standing, "user": {"login": login}}

    def __call__(self, cmd, cwd=None, timeout=0, **_k):
        self.asked.append(cmd)
        if cmd[1:3] == ["issue", "list"]:
            return 0, json.dumps([{"number": 7, "title": self.title}]), ""
        where = cmd[-1]
        if "/comments" not in where:
            return 0, json.dumps(self.body), ""
        page = int(where.rpartition("page=")[2])
        return 0, json.dumps(self.comments[(page - 1) * 100:page * 100]), ""


class TestWhoMayDecide:
    """On a public repository anybody can open an issue with the right title. A baseline in
    it marked the user's findings as decided: the hash says a list is whole, not whose."""

    def _sync(self, monkeypatch, tmp_path, github, repo="owner/name"):
        import squawk.baselines as B
        monkeypatch.setattr(B, "tool_path", lambda _t: "/bin/gh")
        monkeypatch.setattr(B, "run_cmd", github)
        ok, said, _cache = B.sync_baselines(str(tmp_path / "evidence"), repo)
        return ok, said, B.baseline_identity_set(str(tmp_path / "evidence"))

    @staticmethod
    def _posted(tmp_path, ids):
        tmp_path.mkdir(exist_ok=True)
        return TestBaselineParser._posted(tmp_path, {"semgrep": ids})[1]

    @pytest.mark.parametrize("standing", ["NONE", "CONTRIBUTOR", "FIRST_TIME_CONTRIBUTOR", None])
    def test_a_strangers_issue_decides_nothing_and_is_named(self, monkeypatch, tmp_path, standing):
        text = self._posted(tmp_path / "x", ["r:app.py:3"])
        ok, said, ids = self._sync(monkeypatch, tmp_path,
                                   FakeGitHub(FakeGitHub.part(text, standing, "stranger")))
        assert (ok, ids) == (False, {}), said
        assert "a baseline by stranger, who is no owner, member or collaborator" in said

    @pytest.mark.parametrize("standing", ["OWNER", "MEMBER", "COLLABORATOR"])
    def test_one_by_somebody_who_belongs_to_the_repository_counts(
            self, monkeypatch, tmp_path, standing):
        text = self._posted(tmp_path / "x", ["r:app.py:3"])
        ok, said, ids = self._sync(monkeypatch, tmp_path,
                                   FakeGitHub(FakeGitHub.part(text, standing, "me")))
        assert ok and ids == {"semgrep": {"r:app.py:3"}}
        assert said.startswith("owner/name issue ") and "left out" not in said

    def test_a_strangers_comment_under_the_owners_issue_is_left_out(self, monkeypatch, tmp_path):
        mine = self._posted(tmp_path / "x", ["r:app.py:3"])
        theirs = self._posted(tmp_path / "y", ["r:app.py:3", "r:app.py:9"])
        ok, said, ids = self._sync(monkeypatch, tmp_path, FakeGitHub(
            FakeGitHub.part(mine, "OWNER", "me"),
            [FakeGitHub.part("thanks!", "NONE", "a-reader"),
             FakeGitHub.part(theirs, "NONE", "stranger")]))
        assert ok and ids == {"semgrep": {"r:app.py:3"}}
        assert "by stranger," in said and "a-reader" not in said

    def test_a_baseline_after_the_first_hundred_comments_is_read(self, monkeypatch, tmp_path):
        talk = [FakeGitHub.part("ok", "OWNER", "me")] * 100
        text = self._posted(tmp_path / "x", ["r:app.py:3"])
        ok, _said, ids = self._sync(monkeypatch, tmp_path, FakeGitHub(
            FakeGitHub.part("see below", "OWNER", "me"),
            [*talk, FakeGitHub.part(text, "OWNER", "me")]))
        assert ok and ids == {"semgrep": {"r:app.py:3"}}

    def test_a_repository_on_another_host_is_asked_there(self, monkeypatch, tmp_path):
        github = FakeGitHub(FakeGitHub.part("", "OWNER", "me"))
        self._sync(monkeypatch, tmp_path, github, "git.example/owner/name")
        assert github.asked[1] == ["gh", "api", "--hostname", "git.example",
                                   "repos/owner/name/issues/7"]
