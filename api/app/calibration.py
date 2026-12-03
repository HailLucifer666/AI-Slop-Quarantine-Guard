"""Empirical pre-block calibration: blocking is unlocked by measured precision.

The product's promise is "never a false block". A rule's own confidence label cannot
carry that promise — scan #42 (2026-12-02) had four CERTAIN block-eligible findings
and four were wrong. So a block needs BOTH a witness (see ``analyzers.base``) AND a
measured record on the exact class of input it is about to block on.

Why a lower confidence bound instead of a point ratio: 19 correct in 20 samples is
95% by point estimate and tells you almost nothing. The Wilson 95% lower bound for
19/20 is 0.76 — the true precision could easily be far below the promise. Requiring
the LCB to clear 0.95 means a stratum needs roughly 73 consecutive correct decisions
before it may block (73/73 → 0.9500, a 6e-6 margin — the floor is a minimum, not a
target), which is the point: blocking is earned slowly
and lost quickly.

Consequences, stated plainly:
* An unseen stratum never blocks (fail-closed).
* An under-sampled stratum never blocks, however perfect its record (30/30 → LCB
  0.887).
* A stratum whose measured record degrades stops blocking the moment the LCB drops
  below the configured floor — no code change, no deploy.

The numbers come from `api/corpus/baseline_metrics.json`, written by
`app.eval.scoreboard` (Wave 1A) and by the adjudicated-dismissal loop (Wave 3C).
Until that file exists, the ledger is empty and NOTHING blocks — which is the
correct, conservative starting state for a gate whose whole value is that a block
is true.
"""

import json
import math
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Optional, Tuple

from app.analyzers.base import (
    PROVABLE_CONTEXT_ENGINES,
    Finding,
    VerificationTier,
)

# A stratum is (rule_id, input_class). "*" means "every input class for this rule".
StratumKey = Tuple[str, str]

DEFAULT_MIN_BLOCK_PRECISION_LCB = 0.95
# A floor, not a target: the LCB does the real work. 30 keeps a three-sample streak
# from ever being considered, and documents that small strata are not evidence.
DEFAULT_MIN_STRATUM_SAMPLES = 30


def wilson_lower_bound(successes: int, trials: int, z: float = 1.96) -> float:
    """Lower bound of the Wilson score interval for a binomial proportion.

    Chosen over the normal approximation because the interesting cases are small
    samples and proportions near 1.0, where the normal approximation produces
    intervals that extend below 0 and above 1 and overstate confidence.
    """
    if trials <= 0:
        return 0.0
    if successes < 0 or successes > trials:
        raise ValueError("successes must be between 0 and trials")
    p = successes / trials
    z2 = z * z
    denom = 1.0 + z2 / trials
    centre = p + z2 / (2.0 * trials)
    margin = z * math.sqrt(p * (1.0 - p) / trials + z2 / (4.0 * trials * trials))
    return max(0.0, (centre - margin) / denom)


@dataclass(frozen=True)
class StratumStats:
    """One measured stratum: how many of its decisions were correct."""
    rule_id: str
    input_class: str
    true_positives: int
    false_positives: int

    @property
    def samples(self) -> int:
        return self.true_positives + self.false_positives

    @property
    def precision(self) -> float:
        """Point precision. 0.0 with no samples — never an optimistic default."""
        return self.true_positives / self.samples if self.samples else 0.0

    @property
    def lcb95(self) -> float:
        return wilson_lower_bound(self.true_positives, self.samples)


@dataclass(frozen=True)
class CalibrationConfig:
    """Thresholds read from configuration; every value validated on construction."""
    min_block_precision_lcb: float = DEFAULT_MIN_BLOCK_PRECISION_LCB
    min_stratum_samples: int = DEFAULT_MIN_STRATUM_SAMPLES
    enabled: bool = True

    def __post_init__(self) -> None:
        # A threshold that parses to nonsense makes every comparison false and the
        # gate silently never fires again (Fix Protocol Stage 2 #4). Reject loudly.
        if not 0.0 < self.min_block_precision_lcb <= 1.0:
            raise ValueError(
                f"min_block_precision_lcb must be in (0, 1], got {self.min_block_precision_lcb!r}"
            )
        if self.min_stratum_samples < 1:
            raise ValueError(
                f"min_stratum_samples must be >= 1, got {self.min_stratum_samples!r}"
            )


@dataclass
class CalibrationLedger:
    """Measured strata, keyed by (rule_id, input_class)."""
    strata: Dict[StratumKey, StratumStats] = field(default_factory=dict)

    @classmethod
    def from_metrics(cls, payload: dict) -> "CalibrationLedger":
        """Build from the scoreboard's JSON: {"strata": [{rule_id, input_class, tp, fp}]}.

        Unknown or malformed entries are SKIPPED, not guessed: a stratum we cannot
        read simply never blocks (fail-closed).
        """
        ledger = cls()
        for row in (payload or {}).get("strata", []):
            if not isinstance(row, dict):
                continue
            rule_id = row.get("rule_id")
            input_class = row.get("input_class", "*")
            tp = row.get("tp", row.get("true_positives"))
            fp = row.get("fp", row.get("false_positives"))
            if not isinstance(rule_id, str) or not isinstance(input_class, str):
                continue
            if not isinstance(tp, int) or not isinstance(fp, int) or tp < 0 or fp < 0:
                continue
            ledger.strata[(rule_id, input_class)] = StratumStats(
                rule_id=rule_id, input_class=input_class,
                true_positives=tp, false_positives=fp,
            )
        return ledger

    def stats_for(self, rule_id: str, input_class: str) -> Optional[StratumStats]:
        """The measured record for this class, falling back to the rule's "*" row.

        An exact match is preferred; the wildcard row is the honest fallback because
        it pools every input class that rule has seen. No row at all → None.
        """
        exact = self.strata.get((rule_id, input_class))
        if exact is not None:
            return exact
        return self.strata.get((rule_id, "*"))

    def stratum_passes_lcb(
        self, rule_id: str, input_class: str, cfg: CalibrationConfig
    ) -> bool:
        """True only when this class has enough measured, precise decisions."""
        if not cfg.enabled:
            return False
        stats = self.stats_for(rule_id, input_class)
        if stats is None or stats.samples < cfg.min_stratum_samples:
            return False
        return stats.lcb95 >= cfg.min_block_precision_lcb


def has_material_coverage_gap(coverage: Optional[dict], rule_id: str) -> bool:
    """True unless this rule actually ran to a conclusion on this scan.

    A block built on a rule that was skipped, timed out, or errored would claim more
    than the scan knows. Unknown shapes fail closed.
    """
    if not isinstance(coverage, dict):
        return True
    rows = coverage.get("rules")
    if not isinstance(rows, list):
        return True
    for row in rows:
        if isinstance(row, dict) and row.get("rule_id") == rule_id:
            return row.get("status") != "ran"
    return True


def is_block_eligible(
    finding: Finding,
    *,
    coverage: Optional[dict],
    cfg: CalibrationConfig,
    ledger: CalibrationLedger,
) -> bool:
    """The 5-condition blocking gate. Every condition must hold; fail closed.

    1. the finding is PROVEN (it carries a Witness — derived in finalize),
    2. the analysis substrate reads structure (never a bare diff regex),
    3. it came from our own engine, not a SARIF import,
    4. the rule ran to a conclusion on this scan (no material coverage gap),
    5. this exact input class has measured precision whose Wilson 95% LCB clears
       the configured floor.
    """
    return (
        finding.tier is VerificationTier.PROVEN
        and finding.witness is not None
        and finding.source_engine == "sqg"
        and finding.context_engine in PROVABLE_CONTEXT_ENGINES
        and not has_material_coverage_gap(coverage, finding.rule_id)
        and ledger.stratum_passes_lcb(finding.rule_id, finding.input_class, cfg)
    )


def default_metrics_path() -> str:
    """Where the committed ledger lives — one definition for the CLI and the API.

    Two copies of this lookup already existed once (the CLI's private helper), and the
    API's adjudication endpoint had a third, wrong one. The env override exists so a
    deployment can point at a mounted ledger without a rebuild.
    """
    configured = os.environ.get("SQG_BASELINE_METRICS")
    if configured:
        return configured
    return str(Path(__file__).resolve().parents[1] / "corpus" / "baseline_metrics.json")


def load_baseline_metrics(path: str) -> CalibrationLedger:
    """Load the committed baseline metrics, or an empty ledger when absent.

    Absent file → nothing blocks. That is deliberate: an uncalibrated gate must not
    block, and an error here must not be swallowed into "looks calibrated".
    """
    try:
        with open(path, encoding="utf-8") as handle:
            return CalibrationLedger.from_metrics(json.load(handle))
    except FileNotFoundError:
        return CalibrationLedger()
    except (json.JSONDecodeError, OSError) as exc:
        raise ValueError(f"cannot read calibration metrics at {path}: {exc}") from exc
