"""Triage decisions, alone and under load."""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk


class TestDecisions:
    """Triage decisions live in the evidence store, not a browser: who decided
    what, when, and why, append-only, keyed to the target and each finding
    identity so they follow the finding on to every later run of that target
    and never leak to another."""

    def test_record_and_read_back_latest_wins(self, tmp_path, monkeypatch):
        root = str(tmp_path / "ev")
        monkeypatch.setenv("SQUAWK_USER", "reviewer")
        e1 = squawk.record_decision(root, "r1", "/x", "customs", "semgrep", "R",
                                    "reviewed", ["R:b.py:2", "R:a.py:1"],
                                    note="fixture only")
        assert e1["who"] == "reviewer"
        assert e1["identities"] == ["R:a.py:1", "R:b.py:2"], "sorted, deduplicated"
        squawk.record_decision(root, "r1", "/x", "customs", "semgrep", "R",
                               "flagged", ["R:a.py:1"], at="20260905T000001Z")
        evs = squawk.load_decisions(root)
        assert [e["status"] for e in evs] == ["reviewed", "flagged"], \
            "append-only, in the order recorded"
        cur = squawk.current_decisions(root, "/x")
        assert cur[("semgrep", "R:a.py:1")]["status"] == "flagged"
        assert cur[("semgrep", "R:b.py:2")]["status"] == "reviewed"
        assert squawk.current_decisions(root, "/other") == {}, \
            "a decision never leaks to another target"
        path = squawk.ledger_path(root)
        assert oct(os.stat(path).st_mode & 0o777) == "0o600"
        assert oct(os.stat(os.path.dirname(path)).st_mode & 0o777) == "0o700"

    def test_refuses_what_it_could_not_later_explain(self, tmp_path):
        root = str(tmp_path / "ev")
        with pytest.raises(ValueError):
            squawk.record_decision(root, "r", "/x", "s", "t", "R", "bogus", ["a"])
        with pytest.raises(ValueError):
            squawk.record_decision(root, "r", "/x", "s", "t", "R", "reviewed", [])
        with pytest.raises(ValueError):
            squawk.record_decision(root, "r", "/x", "s", "t", "R", "reviewed", ["a"],
                                   note="x" * (squawk.NOTE_CAP + 1))
        assert not os.path.exists(squawk.ledger_path(root)), "nothing refused is written"

    def test_a_damaged_line_is_reported_not_dropped_silently(self, tmp_path):
        root = str(tmp_path / "ev")
        squawk.record_decision(root, "r", "/x", "s", "t", "R", "reviewed", ["a"])
        with open(squawk.ledger_path(root), "a") as fh:
            fh.write("{not json\n")
            fh.write(json.dumps({"status": "reviewed"}) + "\n")  # no identities
        problems = []
        evs = squawk.load_decisions(root, problems)
        assert len(evs) == 1
        assert len(problems) == 2 and "line 2" in problems[0] and "line 3" in problems[1]
        assert squawk.load_decisions(str(tmp_path / "none")) == []

    def test_who_falls_back_to_the_login_user(self, monkeypatch):
        monkeypatch.setenv("SQUAWK_USER", "  ")
        monkeypatch.setenv("USER", "login-name")
        assert squawk.who() == "login-name"
        monkeypatch.setenv("SQUAWK_USER", "named")
        assert squawk.who() == "named"

    def test_summarize_reads_partial_honestly(self):
        ev = {"status": "reviewed", "who": "r", "at": "20260905T000000Z", "note": ""}
        assert squawk.summarize([ev, ev])["status"] == "reviewed"
        assert squawk.summarize([ev, None])["status"] == "partial"
        assert squawk.summarize([None, None])["status"] == "open"
        assert squawk.summarize([])["status"] == "open"
        later = {"status": "flagged", "who": "q", "at": "20260906T000000Z", "note": "why"}
        s = squawk.summarize([ev, later])
        assert s["status"] == "partial" and s["decided"] == 2 and s["total"] == 2
        assert s["who"] == "q" and s["note"] == "why" and s["latest"] == "flagged"


class TestDecisionsUnderLoad:
    """Two triage marks a moment apart used to read the same predecessor and
    fork the chain, and `verify` then reported the ledger as tampered with —
    the tool crying wolf on its own legitimate action. Eight at once now."""

    def test_concurrent_decisions_stay_chained(self, tmp_path):
        import threading
        root = str(tmp_path / "ev")
        squawk.record_decision(root, "r", "/t", "customs", "trivy", "R0", "reviewed",
                               ["trivy:R0"], by="t")
        gate = threading.Barrier(8)

        def go(i):
            gate.wait()
            squawk.record_decision(root, "r", "/t", "customs", "trivy", "R%d" % i,
                                   "reviewed", ["trivy:R%d" % i], by="t")
        ts = [threading.Thread(target=go, args=(i,)) for i in range(1, 9)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        out = squawk.verify_ledger(root)
        assert out["state"] == "ok" and out["lines"] == 9, out
        assert len(squawk.load_decisions(root)) == 9
