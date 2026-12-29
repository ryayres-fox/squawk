"""The pre-handover checklist and its page."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk


class TestChecklist:
    """The pre-handover signoff: a manual-review checklist per engagement, each
    tick a sealed ledger line. Ready to hand over means every item is pass or
    N/A — none open or failed."""

    C = squawk.checklist

    def test_default_has_items_across_several_sections(self, tmp_path):
        items = self.C.checklist_items(str(tmp_path))
        assert len(items) >= 15
        assert len({i["section"] for i in items}) >= 4
        assert all(i["id"] and i["text"] and i["section"] for i in items)

    def test_item_ids_are_unique_even_on_repeated_text(self, tmp_path):
        (tmp_path / "checklist.md").write_text(
            "## S\n- same text\n- same text\n", encoding="utf-8")
        ids = [i["id"] for i in self.C.checklist_items(str(tmp_path))]
        assert len(ids) == len(set(ids)) == 2

    def test_markdown_override_parses_bullets_and_task_lists(self, tmp_path):
        (tmp_path / "checklist.md").write_text(
            "## Custom\n- [ ] first\n- [x] second\n* third\n"
            "## Prose only\nno items here\n", encoding="utf-8")
        got = self.C.load_checklist(str(tmp_path))
        assert got == [("Custom", ["first", "second", "third"])]  # empty section dropped

    def test_record_then_current_latest_wins(self, tmp_path):
        root = str(tmp_path)
        iid = self.C.checklist_items(root)[0]["id"]
        self.C.record_check(root, "Acme", iid, "fail", note="first look")
        self.C.record_check(root, "Acme", iid, "pass", note="fixed now")
        cur = self.C.current_checks(root, "Acme")
        assert cur[iid]["status"] == "pass" and cur[iid]["note"] == "fixed now"
        assert self.C.current_checks(root, "Other") == {}      # scoped per engagement

    def test_ready_only_when_every_item_is_pass_or_na(self, tmp_path):
        root = str(tmp_path)
        items = self.C.checklist_items(root)
        assert self.C.signoff_state(root, "E", items)["ready"] is False   # nothing ticked
        for n, it in enumerate(items):
            self.C.record_check(root, "E", it["id"], "na" if n % 2 else "pass")
        st = self.C.signoff_state(root, "E", items)
        assert st["ready"] is True and st["open"] == 0 and st["who"]
        self.C.record_check(root, "E", items[0]["id"], "fail")
        assert self.C.signoff_state(root, "E", items)["ready"] is False

    def test_record_rejects_a_bad_status_or_missing_fields(self, tmp_path):
        root = str(tmp_path)
        import pytest
        with pytest.raises(ValueError):
            self.C.record_check(root, "E", "x", "bogus")
        with pytest.raises(ValueError):
            self.C.record_check(root, "E", "", "pass")
        with pytest.raises(ValueError):
            self.C.record_check(root, "", "x", "pass")

    def test_missing_ledger_is_empty_not_an_error(self, tmp_path):
        assert self.C.load_checks(str(tmp_path)) == []
        assert self.C.current_checks(str(tmp_path), "E") == {}

    def test_grep_sweep_sees_sql_built_into_a_variable(self, tmp_path):
        # the evasion a single-line execute pattern misses: SQL assembled into a
        # variable, run elsewhere — plus an owner-scoped lookup that must NOT fire
        (tmp_path / "app.py").write_text(
            'sql = "SELECT * FROM notes WHERE t LIKE \'%s\'" % q\n'
            'db.execute("SELECT * FROM notes WHERE owner_id = ?", (session["user_id"],))\n'
            'x = yaml.load(raw, Loader=yaml.Loader)\n', encoding="utf-8")
        found = {area: hits for area, hits in self.C.grep_sweep(str(tmp_path))}
        inj = [h for area, hits in found.items() if "Injection" in area for h in hits]
        assert any("sql =" in h[3] for h in inj)            # the string-build is caught
        assert all("owner_id" not in h[3] for hits in found.values() for h in hits)
        assert any("yaml.load" in h[3] for area, hits in found.items()
                   if "parsing" in area for h in hits)

    def test_grep_sweep_area_filter(self, tmp_path):
        (tmp_path / "a.py").write_text("x = eval(user)\n", encoding="utf-8")
        only = self.C.grep_sweep(str(tmp_path), "parsing")
        assert len(only) == 1 and "parsing" in only[0][0]

    def test_verify_checklist_matches_the_checklist_module(self):
        # verify_checklist lives in analysis (which cannot import checklist, a
        # later layer), so it duplicates two facts from here: the ledger path
        # and the valid states. They must not drift.
        import squawk.analysis as A
        assert os.path.join("root", *A._CHECKLIST_LEDGER) == self.C.checklist_ledger_path("root")
        assert A._CHECKLIST_STATES == self.C.CHECK_STATES

    def test_every_function_that_writes_a_chain_has_a_verifier(self, tmp_path):
        """The test below is a list someone keeps,
        so the next chained file could again be written and never walked. This
        one finds every function in the package that calls `append_chained` and
        fails on any that `verify_root` does not report. A new chained file
        fails here until its verifier is wired in and named below."""
        import ast
        pkg = os.path.dirname(squawk.core.__file__)
        writers = set()
        for name in sorted(os.listdir(pkg)):
            if not name.endswith(".py"):
                continue
            with open(os.path.join(pkg, name), encoding="utf-8") as fh:
                tree = ast.parse(fh.read())
            for fn in ast.walk(tree):
                if isinstance(fn, ast.FunctionDef) and fn.name != "append_chained":
                    for call in ast.walk(fn):
                        if not isinstance(call, ast.Call):
                            continue
                        callee = getattr(call.func, "id", getattr(call.func, "attr", ""))
                        if callee == "append_chained":
                            writers.add("%s.%s" % (name[:-3], fn.name))
        verified_by = {"decisions.record_decision": "ledger",
                       "decisions.record_watch": "watchlist",
                       "checklist.record_check": "checklist",
                       "evidence.record_prune": "retention",
                       "acceptances.record_acceptances": "accepted",
                       "narrower.record_accepted_settings": "settings"}
        assert writers == set(verified_by), \
            "a chained file with no verifier: %s" % sorted(writers - set(verified_by))
        report = squawk.verify_root(str(tmp_path))
        for key in verified_by.values():
            assert key in report, "verify_root does not walk %s" % key

    def test_verify_root_covers_every_chained_ledger(self, tmp_path):
        # The gap this closes: a chained ledger was written but no verifier read
        # it. verify_root must cover every append_chained ledger. A new one is
        # added here the day it is written.
        root = str(tmp_path)
        self.C.record_check(root, "E", self.C.checklist_items(root)[0]["id"], "pass")
        report = squawk.verify_root(root)
        assert "ledger" in report and "checklist" in report
        assert report["checklist"]["present"] and report["checklist"]["state"] == "ok"
        squawk.record_watch(root, "CVE-2021-44228", by="ana")
        report = squawk.verify_root(root)
        assert report["watchlist"]["present"] and report["watchlist"]["state"] == "ok"

    def test_a_tampered_checklist_tick_is_caught(self, tmp_path):
        # A chain cannot vouch for its own last line; the recorded verify closes
        # that hole. So: tick, record a verify (saves the head), then alter the
        # sealed tick — the next verify must report it broken, not ok.
        root = str(tmp_path)
        iid = self.C.checklist_items(root)[0]["id"]
        self.C.record_check(root, "E", iid, "pass", note="reviewed")
        squawk.evidence.save_verify(root, squawk.verify_root(root))
        path = self.C.checklist_ledger_path(root)
        with open(path, encoding="utf-8") as fh:
            tampered = fh.read().replace('"pass"', '"fail"')
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(tampered)
        report = squawk.verify_root(root)
        assert report["checklist"]["state"] == "broken"
        assert report["status"] == "failed" and report["exit"] != 0


class TestChecklistWeb:
    """The checklist page renders the signoff, and recording every item flips it
    from 'not ready' to 'ready to hand over'."""

    def test_page_renders_sections_picker_and_not_ready(self, tmp_path):
        h = squawk.web.view_checklist(str(tmp_path))
        assert "<h1>Checklist</h1>" in h
        assert "Not ready to hand over" in h
        assert "name='engagement'" in h
        assert "action='/check'" in h          # a tick form per item

    def test_recording_every_item_flips_to_ready(self, tmp_path):
        root = str(tmp_path)
        # the empty-estate default engagement is 'Unassigned'
        for it in squawk.checklist.checklist_items(root):
            squawk.checklist.record_check(root, "Unassigned", it["id"], "pass")
        h = squawk.web.view_checklist(root)
        assert "Ready to hand over" in h and "signed off by" in h
