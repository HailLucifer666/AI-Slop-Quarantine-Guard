"""Honest PR Gate verdict decision (CLEAN / FLAGGED / BLOCKED / UNVERIFIED).

Separates four outcomes that a boolean findings-or-not check previously collapsed:
- CLEAN: every applicable check ran conclusively and found nothing -> GitHub `success`.
- FLAGGED: at least one finding (advisory or label-only) -> GitHub `action_required`.
- BLOCKED: opt-in blocking enabled AND at least one block-eligible finding on a
  configured blocked rule -> GitHub `failure`.
- UNVERIFIED: the diff could not be fetched, or checks errored/timed out with zero
  findings -> GitHub `neutral` (never green `success` on an unverified change).

A proven finding always beats UNVERIFIED: if SQG002 caught a real secret while SQG004
timed out, the PR is FLAGGED (or BLOCKED), never downgraded to neutral.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable, List, Optional

from app.analyzers.base import Finding
from app.calibration import CalibrationConfig, CalibrationLedger, is_block_eligible
from app.coverage import is_coverage_conclusive


class Verdict(str, Enum):
    CLEAN = "CLEAN"
    FLAGGED = "FLAGGED"
    BLOCKED = "BLOCKED"
    UNVERIFIED = "UNVERIFIED"


CONCLUSION: dict[Verdict, str] = {
    Verdict.CLEAN: "success",
    Verdict.FLAGGED: "action_required",
    Verdict.BLOCKED: "failure",
    Verdict.UNVERIFIED: "neutral",
}

UNVERIFIED_DIFF_SUMMARY = (
    "⚠️ Slop Guard could not examine this change (diff unavailable), so it makes no claim."
)


class PolicyProfile(str, Enum):
    """What a verdict is allowed to MEAN, per caller.

    ``pr_advisory`` (default) caps at FLAGGED: a human decides, the check never fails.
    ``strict_ci`` lets a fully calibrated, witnessed finding fail the build.
    ``observe`` and ``local_audit`` are for reporting only. Blocking always needs
    BOTH the profile and ``block_mode`` — two switches that must agree, so a profile
    picked by the wrong caller cannot start failing builds on its own.

    NOT dataclass-decorated: an Enum under @dataclass gets a generated ``__eq__``
    comparing no fields, which makes every member equal to every other —
    ``PR_ADVISORY in {STRICT_CI}`` then returns True and the profile check silently
    passes no matter what the caller chose. (Caught 2026-12-02 by
    test_gate_refuses_to_block_under_the_default_advisory_profile.)
    """
    OBSERVE = "observe"
    PR_ADVISORY = "pr_advisory"
    STRICT_CI = "strict_ci"
    LOCAL_AUDIT = "local_audit"


BLOCKING_PROFILES = frozenset({PolicyProfile.STRICT_CI, PolicyProfile.LOCAL_AUDIT})


@dataclass(frozen=True)
class GateInput:
    findings: List[Finding] = field(default_factory=list)
    diff_available: bool = True
    coverage: Optional[dict] = None
    block_mode: bool = False
    blocked_rules: Iterable[str] = field(default_factory=tuple)
    profile: PolicyProfile = PolicyProfile.PR_ADVISORY
    calibration: CalibrationConfig = field(default_factory=CalibrationConfig)
    ledger: CalibrationLedger = field(default_factory=CalibrationLedger)


def _has_incomplete_failure(coverage: Optional[dict]) -> bool:
    """True unless the result is conclusive under the versioned coverage contract.

    The predicate delegates to the server-owned registry: missing/duplicate/unknown
    rows, every non-RAN status, unexamined files, and legacy unversioned coverage all
    fail closed. No second hand-kept status list lives here.
    """
    return not is_coverage_conclusive(coverage)


def qualified_for_block(inp: GateInput) -> List[Finding]:
    """Findings that pass every blocking condition, or none.

    Blocking requires: the caller's profile allows it, ``block_mode`` is on, the rule
    is on the owner's blocked list, and — per finding — the calibration module's five
    conditions (PROVEN + witness + own engine + provable substrate + conclusive
    coverage + measured LCB). Any one of them missing means no block.
    """
    if not inp.block_mode or inp.profile not in BLOCKING_PROFILES:
        return []
    blocked_rules = set(inp.blocked_rules or ())
    return [
        f
        for f in inp.findings
        if f.rule_id in blocked_rules
        and is_block_eligible(
            f, coverage=inp.coverage, cfg=inp.calibration, ledger=inp.ledger
        )
    ]


def decide(inp: GateInput) -> Verdict:
    """Pure verdict function — maps GateInput to one of four honest Verdicts.

    Precedence: BLOCKED > FLAGGED > UNVERIFIED > CLEAN. Findings outrank an incomplete
    picture because the alternative hides a proven leak behind a grey check; the plan
    proposed UNVERIFIED above FLAGGED, and this deliberately does not follow it —
    coverage gaps stay visible in ``coverage.rules`` and the summary instead.
    """
    if not inp.diff_available:
        return Verdict.UNVERIFIED
    if inp.findings:
        if qualified_for_block(inp):
            return Verdict.BLOCKED
        return Verdict.FLAGGED
    if _has_incomplete_failure(inp.coverage):
        return Verdict.UNVERIFIED
    return Verdict.CLEAN


def conclusion_for(inp: GateInput) -> str:
    """Map GateInput directly to the GitHub Check Run conclusion string."""
    return CONCLUSION[decide(inp)]
