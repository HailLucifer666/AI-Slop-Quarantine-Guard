"""Scoreboard math: precision, recall and the lower bound that gates blocking.

These tests use synthetic counts on purpose. They must catch a scoring bug without
depending on the corpus, a scan, or the network — the corpus-backed run is a separate
integration test (tests/test_accuracy.py).

Sabotage probe (run 2026-12-02): make `score_case` count a forbidden rule's hit as a
true positive (`min(want, got)` instead of the forbidden branch) -> the surprise test
goes RED. Restored, green.
"""

from app.eval.scoreboard import (
    POOLED,
    Scoreboard,
    regressions,
    score_case,
    scoreboard_from_cases,
)


def test_a_perfect_case_scores_one():
    s = score_case(rule_id="SQG001", expected={"SQG001": 1}, surprises=(), actual={"SQG001": 1})
    assert (s.true_positives, s.false_positives, s.false_negatives) == (1, 0, 0)
    assert s.precision == 1.0 and s.recall == 1.0


def test_an_extra_finding_is_a_false_positive():
    s = score_case(rule_id="SQG001", expected={"SQG001": 1}, surprises=(), actual={"SQG001": 3})
    assert (s.true_positives, s.false_positives, s.false_negatives) == (1, 2, 0)


def test_a_missing_finding_is_a_false_negative():
    s = score_case(rule_id="SQG001", expected={"SQG001": 2}, surprises=(), actual={"SQG001": 0})
    assert (s.true_positives, s.false_positives, s.false_negatives) == (0, 0, 2)
    assert s.recall == 0.0


def test_a_forbidden_rule_firing_is_all_false_positives():
    # The corpus says SQG003 must not fire on this fixture. One hit is one FP, and
    # no amount of expectation elsewhere makes it a true positive.
    s = score_case(
        rule_id="SQG003",
        expected={"SQG001": 1},
        surprises={"SQG003"},
        actual={"SQG003": 1},
    )
    assert (s.true_positives, s.false_positives) == (0, 1)


def test_a_contradictory_corpus_treats_hits_as_false_positives():
    """Forbidden wins over expected when the corpus contradicts itself.

    A fixture that says "SQG003 must fire once" AND "SQG003 must not fire" is a corpus
    bug. The arithmetic alone would score the hit as a true positive; the explicit
    branch refuses to credit a hit the corpus also forbids — fail-safe toward not
    trusting the finding. (This is the case that makes the branch non-redundant; the
    probe below disables it and this test goes red.)
    """
    s = score_case(
        rule_id="SQG003",
        expected={"SQG003": 1},
        surprises={"SQG003"},
        actual={"SQG003": 1},
    )
    assert (s.true_positives, s.false_positives) == (0, 1)


def test_an_empty_stratum_reports_zero_not_one():
    s = score_case(rule_id="SQG001", expected={}, surprises=(), actual={})
    assert s.precision == 0.0 and s.recall == 0.0 and s.lcb95 == 0.0


def test_the_bound_is_below_the_point_estimate_on_small_samples():
    s = score_case(rule_id="SQG001", expected={"SQG001": 19}, surprises=(), actual={"SQG001": 20})
    assert s.precision > 0.9
    assert s.lcb95 < 0.80, "a 95% point estimate over 20 decisions is not a 95% promise"


def test_rules_accumulate_across_cases():
    board = scoreboard_from_cases(
        [
            ("SQG001", {"SQG001": 1}, (), {"SQG001": 1}),
            ("SQG001", {"SQG001": 1}, (), {"SQG001": 0}),
        ]
    )
    score = board.strata[("SQG001", POOLED)]
    assert (score.true_positives, score.false_negatives) == (1, 1)
    assert score.recall == 0.5


def test_metrics_payload_matches_the_ledger_contract():
    board = Scoreboard().merged(
        score_case(rule_id="SQG001", expected={"SQG001": 2}, surprises=(), actual={"SQG001": 2})
    )
    payload = board.to_metrics_payload()
    assert payload["strata"] == [{"rule_id": "SQG001", "input_class": "*", "tp": 2, "fp": 0}]

    from app.calibration import CalibrationLedger

    ledger = CalibrationLedger.from_metrics(payload)
    assert ledger.strata[("SQG001", POOLED)].true_positives == 2


def test_a_rise_in_false_positives_is_a_regression():
    board = Scoreboard().merged(
        score_case(rule_id="SQG001", expected={"SQG001": 1}, surprises=(), actual={"SQG001": 2})
    )
    baseline = {"strata": [{"rule_id": "SQG001", "input_class": POOLED, "tp": 1, "fp": 0,
                            "precision": 1.0}]}
    problems = regressions(board, baseline)
    assert problems and "false positives rose" in problems[0]


def test_an_improvement_is_not_a_regression():
    board = Scoreboard().merged(
        score_case(rule_id="SQG001", expected={"SQG001": 1}, surprises=(), actual={"SQG001": 1})
    )
    baseline = {"strata": [{"rule_id": "SQG001", "input_class": POOLED, "tp": 0, "fp": 1,
                            "precision": 0.0}]}
    assert regressions(board, baseline) == []
