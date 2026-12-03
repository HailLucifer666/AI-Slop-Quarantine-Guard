"""Live scan progress — `findings_so_far` must move while the scan runs.

SCAN #42's dashboard behaviour (2026-12-02): the progress bar jumped to 8/8 (100%)
immediately and `findings_so_far` stayed 0 for the whole 3m37s scan. The cause was
in `run_scan`: `on_progress` fired once before `asyncio.gather` STARTED each
analyzer, so all eight callbacks ran within milliseconds of each other, and the
accumulated `findings` list stayed empty until every analyzer had returned. The
increment of `completed_count` was dead code — nothing ever read it.

The contract these tests pin is the one a progress UI actually needs:
  * one callback per analyzer that has FINISHED, with `completed` = 1..N,
  * `findings_so_far` counting what finished analyzers produced so far,
  * a final `phase == "reporting"` callback with the completed total.

Sabotage probes (run 2026-12-02; the first attempt is recorded because it failed
to reproduce the bug):
  * move `findings += produced` to just AFTER the on_progress call (a one-callback
    lag) — both tests stay GREEN. That is NOT the scan #42 bug, and a test that
    calls it red would be a false green.
  * accumulate findings only after every analyzer returns (the real old ordering,
    `for entry in ordered: findings += entry[0]`) —
    test_progress_carries_findings_from_finished_analyzers_first goes RED with
    "findings_so_far was 0 until the end". Restored, green.
"""

import asyncio

import pytest

import app.scan as scanmod
from app.analyzers.base import Confidence, Evidence, Finding
from app.coverage import CAPABILITIES


def _finding(rule_id: str, n: int) -> Finding:
    return Finding(
        category="dependency",
        confidence=Confidence.MEDIUM,
        block_eligible=False,
        file_path=f"file{n}.py",
        line_start=n,
        line_end=n,
        message=f"finding {n}",
        evidence=Evidence(snippet="snippet"),
        tool="test",
        rule_id=rule_id,
    )


@pytest.mark.asyncio
async def test_progress_carries_findings_from_finished_analyzers_first(monkeypatch):
    """The first analyzer to finish has its findings visible while the rest run."""
    produced = {"SQG001": [_finding("SQG001", i) for i in range(3)]}

    async def fake_run(rule_id, producer, budget):
        # SQG001 finishes first AND alone, so the assertion below is about which
        # findings are visible on the first completion callback rather than about
        # scheduling luck.
        await asyncio.sleep(0 if rule_id == "SQG001" else 0.02)
        return produced.get(rule_id, [])

    monkeypatch.setattr(scanmod, "_run_analyzer", fake_run)

    calls: list[dict] = []

    async def cb(payload: dict) -> None:
        calls.append(payload)

    # A manifest must be present or SQG001 is NOT_APPLICABLE and never reaches
    # _run_analyzer at all — the fake would then have nothing to return.
    await scanmod.run_scan(
        {"package.json": '{"dependencies": {}}', "a.py": "x = 1\n"}, on_progress=cb
    )

    # One callback per analyzer + the final reporting one.
    assert len(calls) == len(CAPABILITIES) + 1
    # The three findings must be counted by a callback that fires DURING the scan,
    # not only in the final 'reporting' one. Which callback is not pinned: several
    # rules legitimately skip without running (NOT_APPLICABLE / disabled) and so
    # finish first — asserting calls[0] would test the schedule, not the contract.
    assert 3 in [c["findings_so_far"] for c in calls[:-1]], (
        "findings_so_far was 0 until the end: the scan #42 symptom"
    )
    assert calls[-1]["findings_so_far"] == 3


@pytest.mark.asyncio
async def test_progress_completed_counter_rises_monotonically(monkeypatch):
    async def fake_run(rule_id, producer, budget):
        await asyncio.sleep(0)
        return []

    monkeypatch.setattr(scanmod, "_run_analyzer", fake_run)

    calls: list[dict] = []

    async def cb(payload: dict) -> None:
        calls.append(payload)

    await scanmod.run_scan({"a.py": "x = 1\n"}, on_progress=cb)

    per_analyzer = calls[:-1]
    total = len(CAPABILITIES)
    assert [c["completed"] for c in per_analyzer] == list(range(1, total + 1))
    assert all(c["total"] == total for c in calls)
    # `index` is the completed count in the new contract, so a UI that divides
    # index/total shows 1/N .. N/N instead of N/N from the first tick.
    assert [c["index"] for c in per_analyzer] == list(range(1, total + 1))
    assert calls[-1]["index"] == total
