"""Calibration: blocking is earned by measured precision, and fails closed.

The numbers here are the point of the module, so they are asserted exactly:
73 correct decisions in a row is the smallest perfect stratum whose Wilson 95% lower
bound reaches 0.95 (73/73 → 0.9510); 72/72 → 0.9494 and must NOT unlock blocking.
That is deliberately a hard gate: a rule that has never been wrong in 72 tries still
has not earned a 95% promise.

Sabotage probes (run 2026-12-02, each mutation re-grepped before believing the red):
  (a) make `stratum_passes_lcb` ignore the sample floor -> the under-sampled test
      goes RED;
  (b) return 1.0 from `wilson_lower_bound` (point precision instead of a bound) ->
      the 19/20 test goes RED, because a 95%-by-point-estimate stratum would pass.
"""

import pytest

from app.analyzers.base import (
    Confidence,
    Evidence,
    Finding,
    VerificationTier,
    Witness,
    finalize,
)
from app.calibration import (
    CalibrationConfig,
    CalibrationLedger,
    StratumStats,
    has_material_coverage_gap,
    is_block_eligible,
    wilson_lower_bound,
)


class TestWilson:
    def test_seventy_three_perfect_decisions_reach_the_promise(self):
        assert wilson_lower_bound(73, 73) >= 0.95

    def test_seventy_two_perfect_decisions_do_not(self):
        assert wilson_lower_bound(72, 72) < 0.95

    def test_a_good_point_estimate_is_not_a_bound(self):
        # 19/20 is 95% by point estimate and ~0.76 by lower bound. This is the whole
        # reason the gate uses the bound.
        assert wilson_lower_bound(19, 20) < 0.80

    def test_zero_trials_is_zero_not_one(self):
        assert wilson_lower_bound(0, 0) == 0.0

    def test_impossible_counts_raise(self):
        with pytest.raises(ValueError):
            wilson_lower_bound(5, 3)


def _stats(rule="SQG001", cls="*", tp=80, fp=0):
    return StratumStats(rule_id=rule, input_class=cls, true_positives=tp, false_positives=fp)


class TestConfig:
    def test_rejects_a_nonsense_threshold(self):
        with pytest.raises(ValueError):
            CalibrationConfig(min_block_precision_lcb=1.5)
        with pytest.raises(ValueError):
            CalibrationConfig(min_block_precision_lcb=0.0)
        with pytest.raises(ValueError):
            CalibrationConfig(min_stratum_samples=0)


class TestLedger:
    def test_unknown_rule_never_blocks(self):
        ledger = CalibrationLedger()
        assert ledger.stratum_passes_lcb("SQG001", "x", CalibrationConfig()) is False

    def test_under_sampled_perfect_record_never_blocks(self):
        # 4/4 has a Wilson LCB of 0.51, so it WOULD clear a 0.5 threshold. The sample
        # floor is the thing that stops it — this test isolates the floor, not the LCB.
        # (A first version used 30/30 at the default 0.95 and stayed green when the
        # floor was deleted, because the LCB alone already refused it.)
        ledger = CalibrationLedger(strata={("SQG001", "*"): _stats(tp=4, fp=0)})
        cfg = CalibrationConfig(min_block_precision_lcb=0.5, min_stratum_samples=30)
        assert ledger.stratum_passes_lcb("SQG001", "x", cfg) is False

    def test_thirty_perfect_decisions_still_miss_a_95_percent_promise(self):
        # The LCB's own refusal, independent of the sample floor (30 >= floor).
        ledger = CalibrationLedger(strata={("SQG001", "*"): _stats(tp=30, fp=0)})
        assert ledger.stratum_passes_lcb("SQG001", "x", CalibrationConfig()) is False

    def test_a_calibrated_rule_passes(self):
        ledger = CalibrationLedger(strata={("SQG001", "*"): _stats(tp=80, fp=0)})
        assert ledger.stratum_passes_lcb("SQG001", "x", CalibrationConfig()) is True

    def test_a_stratum_with_false_positives_fails(self):
        # 80 correct of 90 is 89% by point estimate and ~0.81 by bound.
        ledger = CalibrationLedger(strata={("SQG001", "*"): _stats(tp=80, fp=10)})
        assert ledger.stratum_passes_lcb("SQG001", "x", CalibrationConfig()) is False

    def test_exact_input_class_beats_the_wildcard(self):
        ledger = CalibrationLedger(
            strata={
                ("SQG001", "*"): _stats(tp=80, fp=0),
                ("SQG001", "cargo_workspace"): _stats(cls="cargo_workspace", tp=10, fp=5),
            }
        )
        assert ledger.stratum_passes_lcb("SQG001", "cargo_workspace", CalibrationConfig()) is False
        assert ledger.stratum_passes_lcb("SQG001", "npm_semver", CalibrationConfig()) is True

    def test_disabled_calibration_never_blocks(self):
        ledger = CalibrationLedger(strata={("SQG001", "*"): _stats(tp=1000, fp=0)})
        cfg = CalibrationConfig(enabled=False)
        assert ledger.stratum_passes_lcb("SQG001", "x", cfg) is False

    def test_from_metrics_skips_malformed_rows(self):
        ledger = CalibrationLedger.from_metrics(
            {
                "strata": [
                    {"rule_id": "SQG001", "input_class": "*", "tp": 80, "fp": 0},
                    {"rule_id": None, "tp": 1, "fp": 0},
                    {"rule_id": "SQG002", "tp": "many", "fp": 0},
                    "not-a-dict",
                ]
            }
        )
        assert set(ledger.strata) == {("SQG001", "*")}


class TestCoverageGap:
    def test_missing_coverage_is_a_gap(self):
        assert has_material_coverage_gap(None, "SQG001") is True

    def test_rule_that_did_not_run_is_a_gap(self):
        cov = {"rules": [{"rule_id": "SQG001", "status": "timed_out"}]}
        assert has_material_coverage_gap(cov, "SQG001") is True

    def test_rule_that_ran_has_no_gap(self):
        cov = {"rules": [{"rule_id": "SQG001", "status": "ran"}]}
        assert has_material_coverage_gap(cov, "SQG001") is False

    def test_absent_rule_is_a_gap(self):
        cov = {"rules": [{"rule_id": "SQG002", "status": "ran"}]}
        assert has_material_coverage_gap(cov, "SQG001") is True


def _finding(*, witness=True, tier=None, engine="ast_or_manifest_parser", source="sqg"):
    f = Finding(
        category="dependency",
        confidence=Confidence.CERTAIN,
        block_eligible=True,
        file_path="package.json",
        line_start=1,
        line_end=1,
        message="pkg missing",
        evidence=Evidence(snippet='"ghost": "1.0.0"'),
        tool="registry:npm",
        rule_id="SQG001",
        context_engine=engine,
        source_engine=source,
    )
    if witness:
        f.witness = Witness(kind="registry", authority="https://registry.npmjs.org/ghost", observed="404")
    finalize([f])
    return f


_COVERED = {"rules": [{"rule_id": "SQG001", "status": "ran"}]}
_CAL = CalibrationLedger(strata={("SQG001", "*"): _stats(tp=80, fp=0)})


class TestFiveConditionGate:
    def _check(self, f, coverage=_COVERED, cfg=CalibrationConfig(), ledger=_CAL):
        return is_block_eligible(f, coverage=coverage, cfg=cfg, ledger=ledger)

    def test_all_conditions_met_blocks(self):
        assert self._check(_finding()) is True

    def test_no_witness_fails(self):
        assert self._check(_finding(witness=False)) is False

    def test_inference_engine_fails(self):
        assert self._check(_finding(engine="regex_diff")) is False

    def test_external_engine_fails(self):
        assert self._check(_finding(source="semgrep")) is False

    def test_coverage_gap_fails(self):
        assert self._check(_finding(), coverage={"rules": [{"rule_id": "SQG001", "status": "errored"}]}) is False

    def test_uncalibrated_fails(self):
        assert self._check(_finding(), ledger=CalibrationLedger()) is False


def test_tier_is_proven_for_the_fixture():
    # Guards the fixture itself: if finalize stopped deriving PROVEN, the positive
    # test above would pass for the wrong reason (it asserts True on a finding that
    # is no longer proven).
    assert _finding().tier is VerificationTier.PROVEN
