"""Phase 2 strict-gate regressions (CR-HARDENING finding 4).

The gate must derive CLEAN from the server-owned rule registry and the actual
coverage rows, never from a caller-supplied boolean or a hand-kept list of "bad"
statuses. These tests cross every non-conclusive state with zero findings and
assert that verdict, fully_covered and clean cannot contradict one another.

Mutation probes, both run 2026-11-29 and red before restore:
(a) gate trusted ``coverage["fully_covered"]`` -> tampered-boolean and legacy-policy
    assertions failed;
(b) summarize accepted all-present rows as complete -> missing, duplicate and
    unknown-rule assertions failed.
"""

import copy

from app.analyzers.base import Confidence, Evidence, Finding
from app.coverage import (
    CAPABILITIES,
    ERRORED,
    NOT_RUN_DISABLED,
    NOT_RUN_ENGINE_MISSING,
    NOT_RUN_UNSUPPORTED,
    PARTIAL,
    RAN,
    TIMED_OUT,
    RuleCoverage,
    normalize_stored_analytics,
    summarize,
)
from app.gate import GateInput, Verdict, decide


REQUIRED = list(CAPABILITIES)


def _rows(overrides=None, *, omit=None):
    overrides = overrides or {}
    rows = [
        RuleCoverage(rule_id, CAPABILITIES[rule_id].title, overrides.get(rule_id, RAN))
        for rule_id in REQUIRED
        if rule_id != omit
    ]
    return rows


def _coverage(overrides=None, *, omit=None):
    return summarize(_rows(overrides, omit=omit))


def test_every_non_conclusive_status_prevents_clean_with_zero_findings():
    for status in (
        PARTIAL,
        NOT_RUN_DISABLED,
        NOT_RUN_UNSUPPORTED,
        NOT_RUN_ENGINE_MISSING,
        TIMED_OUT,
        ERRORED,
    ):
        coverage = _coverage({REQUIRED[0]: status})
        assert decide(GateInput(findings=[], coverage=coverage)) is Verdict.UNVERIFIED, status
        assert coverage["fully_covered"] is False, status
        assert coverage["clean"] is False, status


def test_missing_required_rule_row_prevents_clean():
    coverage = _coverage(omit=REQUIRED[0])
    assert coverage["fully_covered"] is False
    assert any(
        row["rule_id"] == REQUIRED[0] and row["status"] == "not_run_missing"
        for row in coverage["rules"]
    )
    assert decide(GateInput(findings=[], coverage=coverage)) is Verdict.UNVERIFIED


def test_duplicate_rule_row_prevents_clean():
    rows = _rows()
    rows.append(RuleCoverage(REQUIRED[0], CAPABILITIES[REQUIRED[0]].title, RAN))
    coverage = summarize(rows)
    assert coverage["fully_covered"] is False
    assert decide(GateInput(findings=[], coverage=coverage)) is Verdict.UNVERIFIED


def test_unknown_rule_row_prevents_clean():
    rows = _rows()
    rows.append(RuleCoverage("SQG999", "unregistered check", RAN))
    coverage = summarize(rows)
    assert coverage["fully_covered"] is False
    assert decide(GateInput(findings=[], coverage=coverage)) is Verdict.UNVERIFIED


def test_absent_coverage_prevents_clean():
    assert decide(GateInput(findings=[], coverage=None)) is Verdict.UNVERIFIED


def test_tampered_coverage_booleans_cannot_override_rows():
    coverage = _coverage({REQUIRED[0]: PARTIAL})
    tampered = copy.deepcopy(coverage)
    tampered["fully_covered"] = True
    tampered["clean"] = True
    assert decide(GateInput(findings=[], coverage=tampered)) is Verdict.UNVERIFIED


def test_old_or_unknown_policy_version_prevents_clean():
    coverage = _coverage()
    coverage["policy_version"] = "legacy-unversioned"
    assert decide(GateInput(findings=[], coverage=coverage)) is Verdict.UNVERIFIED


def test_complete_conclusive_coverage_is_clean_and_self_consistent():
    coverage = _coverage()
    verdict = decide(GateInput(findings=[], coverage=coverage))
    assert verdict is Verdict.CLEAN
    assert coverage["fully_covered"] is True
    assert coverage["clean"] is True
    assert coverage["rules_incomplete"] == 0


def test_a_real_finding_still_outranks_incomplete_coverage():
    coverage = _coverage({REQUIRED[0]: TIMED_OUT})
    finding = Finding(
        category="dependency",
        confidence=Confidence.CERTAIN,
        block_eligible=False,
        file_path="requirements.txt",
        line_start=1,
        line_end=1,
        message="package does not exist",
        evidence=Evidence(snippet="missing-package==1.0.0"),
        tool="registry:pypi",
        rule_id="SQG001",
    )
    assert decide(GateInput(findings=[finding], coverage=coverage)) is Verdict.FLAGGED


def test_legacy_clean_analytics_are_downgraded_on_read():
    analytics = {"verdict": "CLEAN", "clean": True}
    normalize_stored_analytics(analytics, coverage=None)
    assert analytics == {
        "verdict": "UNVERIFIED",
        "clean": False,
        "legacy_unverified": True,
    }


def test_contradictory_legacy_coverage_is_downgraded_on_read():
    analytics = {"verdict": "CLEAN", "clean": True}
    normalize_stored_analytics(analytics, _coverage({REQUIRED[0]: PARTIAL}))
    assert analytics["verdict"] == "UNVERIFIED"
    assert analytics["legacy_unverified"] is True


def test_current_conclusive_clean_analytics_are_unchanged():
    analytics = {"verdict": "CLEAN", "clean": True}
    normalize_stored_analytics(analytics, _coverage())
    assert analytics == {"verdict": "CLEAN", "clean": True}
