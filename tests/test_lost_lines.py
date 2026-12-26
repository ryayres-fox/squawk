"""A ledger whose newest line was cut off fails `verify` until the line is back
or a person says, on the record, that it will not be. The first verify after the
cut reported it, saved the shorter ledger as good, and every later one passed."""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import squawk
from squawk import acceptances, checklist, decisions, evidence


def two_decisions(root, target):
    for state in ("reviewed", "flagged"):
        decisions.record_decision(root, "r", target, "preflight", "semgrep", "rule", state, ["i"])
    return decisions.ledger_path(root)


def two_prunes(root, target):
    for rid in ("20200101T000000Z", "20200102T000000Z"):
        evidence.record_prune(root, "drop", rid, target)
    return os.path.join(root, evidence.DROPPED_FILE)


def two_ticks(root, _target):
    for state in ("pass", "fail"):
        checklist.record_check(root, "E", checklist.checklist_items(root)[0]["id"], state)
    return checklist.checklist_ledger_path(root)


def two_watches(root, _target):
    for cve in ("CVE-2021-44228", "CVE-2022-22965"):
        squawk.record_watch(root, cve, by="ana")
    return squawk.watch_path(root)


def accepted_then_withdrawn(root, target):
    row = {"file": "x.yaml", "scanner": "semgrep", "by": "lead", "reason": "a template"}
    acceptances.record_acceptances(root, target, [dict(row, expires="2099-01-01")])
    acceptances.record_acceptances(root, target, [dict(row, state="withdrawn")])
    return acceptances.acceptances_path(root)


LEDGERS = {"ledger": two_decisions, "retention": two_prunes, "checklist": two_ticks,
           "watchlist": two_watches, "accepted": accepted_then_withdrawn}


@pytest.fixture(params=sorted(LEDGERS))
def cut(request, tmp_path):
    """A root with one run and one ledger of two lines, verified, and then cut
    by `cut(how)`. `verify(*args)` runs the command and gives its exit code."""
    target = tmp_path / "t"
    target.mkdir()
    (target / "x.yaml").write_text("{{ broken\n")
    root = str(tmp_path / "ev")
    os.makedirs(root)
    squawk.write_note(root, str(target), {"title": "t", "severity": "low", "how found": "x"})
    path = LEDGERS[request.param](root, str(target))

    class Cut:
        key = request.param

        def __init__(self):
            self.root, self.path, self.target = root, path, str(target)
            assert self.verify() == 0
            with open(path, encoding="utf-8") as fh:
                self.before = fh.read()

        def verify(self, *args):
            return squawk.main(["verify", "--evidence", root, *args])

        def report(self):
            return squawk.load_verify(root)[self.key]

        def __call__(self, how):
            if how == "gone":
                os.remove(path)
            else:
                self.write("".join(self.before.splitlines(True)[:-1]))

        def write(self, text):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
    return Cut()


@pytest.mark.parametrize("how", ["last line", "gone"])
def test_it_is_reported_until_it_is_put_right(cut, how):
    cut(how)
    for _ in range(3):
        assert cut.verify() == 1
        assert cut.report()["state"] == "broken", cut.report()
    cut.write(cut.before)
    assert cut.verify() == 0


def test_a_record_that_is_gone_is_not_called_empty(cut):
    cut("gone")
    cut.verify()
    assert "gone" in cut.report()["detail"], cut.report()


def test_a_line_added_after_the_cut_does_not_settle_it(cut):
    cut("last line")
    assert cut.verify() == 1
    LEDGERS[cut.key](cut.root, cut.target)
    assert cut.verify() == 1 and cut.verify() == 1


@pytest.mark.parametrize("how", ["last line", "gone"])
def test_a_person_can_accept_the_loss_and_it_is_shown_ever_after(cut, how, capsys):
    cut(how)
    assert cut.verify() == 1
    assert "--accept-lost --reason TEXT" in capsys.readouterr().out
    assert cut.verify("--accept-lost", "--reason", "the disk filled up") == 0
    for _ in range(2):
        assert "the disk filled up" in capsys.readouterr().out
        assert cut.verify() == 0
    doc = squawk.load_verify(cut.root)
    assert "1 loss(es) of ledger lines accepted by a person" in doc["summary"]
    (loss,) = doc["losses"]
    assert loss["by"] and loss["at"] and loss["head"], loss


def test_a_second_loss_is_not_covered_by_the_first(cut):
    cut("last line")
    assert cut.verify("--accept-lost", "--reason", "one") == 0
    os.remove(cut.path)
    assert cut.verify() == 1


def test_an_edited_line_cannot_be_accepted_away(cut):
    lines = cut.before.splitlines(True)
    first = json.loads(lines[0])
    first["note"] = "changed"
    cut.write(json.dumps(first, sort_keys=True) + "\n" + "".join(lines[1:]))
    assert cut.verify("--accept-lost", "--reason", "no") == 1
    assert squawk.load_verify(cut.root)["losses"] == []


def test_no_loss_is_recorded_when_there_is_none(cut):
    assert cut.verify("--accept-lost", "--reason", "just in case") == 0
    assert squawk.load_verify(cut.root)["losses"] == []


def test_it_needs_a_reason(cut, capsys):
    cut("gone")
    assert cut.verify("--accept-lost") == 2
    assert "needs --reason TEXT" in capsys.readouterr().err
    assert cut.report()["state"] == "ok", "nothing was recorded"


def test_a_withdrawn_acceptance_stays_out_of_force(tmp_path):
    """What the second verify gave back: the file was accepted again."""
    target = tmp_path / "t"
    target.mkdir()
    (target / "x.yaml").write_text("{{ broken\n")
    root = str(tmp_path / "ev")
    os.makedirs(root)
    path = accepted_then_withdrawn(root, str(target))
    squawk.main(["verify", "--evidence", root])
    with open(path, encoding="utf-8") as fh:
        first = fh.readline()
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(first)
    for _ in range(2):
        squawk.main(["verify", "--evidence", root])
        assert acceptances.current_acceptances(root, str(target)) == {}


def test_a_verify_that_cannot_be_written_leaves_the_last_one(tmp_path, monkeypatch):
    root = str(tmp_path)
    evidence.save_verify(root, {"status": "ok"})

    def full(*_a, **_k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(evidence.json, "dump", full)
    with pytest.raises(OSError):
        evidence.save_verify(root, {"status": "failed"})
    assert squawk.load_verify(root) == {"status": "ok"}
