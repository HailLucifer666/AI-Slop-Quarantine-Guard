"""Per-stratum scoreboard: what each rule's decisions are actually worth.

The proof corpus (`tests/fixtures/proof_corpus` + `tests/proof_ground_truth.py`) has
been asserting recall and exclusion since Wave 1 — but only as pass/fail per fixture.
This module turns the same data into the numbers a gate can act on:

  * per (rule, input_class) stratum: tp, fp, fn, precision, recall, f1,
  * the Wilson 95% LOWER bound of precision, which is what `app.calibration` consumes,
  * abstention (how often a rule was expected to speak and did not).

HONESTY ABOUT THE UNIT. The corpus labels FIXTURES with expected counts per rule, not
individual decisions. So these are COUNT-level scores: an extra finding on a fixture
supplies its own count, not a labelled decision. That is enough to catch a precision
regression and enough to feed the calibration ledger, but it is NOT the decision-unit
corpus the plan describes, and nothing here should be read as if it were.

Two rules for anyone editing this file:
  * Never invent a value that was not measured. A stratum with no cases is absent,
    not 100%.
  * Precision is reported with its lower bound, because a point estimate over a small
    stratum is exactly the number that lies in the confident direction.
"""

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Mapping, Optional, Tuple

from app.calibration import wilson_lower_bound

# A stratum is keyed by (rule_id, input_class). The corpus does not label input
# classes yet, so every case lands in "*" — the pooled record for that rule.
POOLED = "*"


@dataclass(frozen=True)
class StratumScore:
    rule_id: str
    input_class: str
    true_positives: int
    false_positives: int
    false_negatives: int
    abstentions: int = 0

    @property
    def samples(self) -> int:
        """Decisions that were scored: everything the rule said, plus what it missed."""
        return self.true_positives + self.false_positives + self.false_negatives

    @property
    def precision(self) -> float:
        denominator = self.true_positives + self.false_positives
        return self.true_positives / denominator if denominator else 0.0

    @property
    def recall(self) -> float:
        denominator = self.true_positives + self.false_negatives
        return self.true_positives / denominator if denominator else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0

    @property
    def lcb95(self) -> float:
        """Wilson lower bound of precision over the decisions the rule made."""
        return wilson_lower_bound(
            self.true_positives, self.true_positives + self.false_positives
        )

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "input_class": self.input_class,
            "tp": self.true_positives,
            "fp": self.false_positives,
            "fn": self.false_negatives,
            "abstentions": self.abstentions,
            "samples": self.samples,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "lcb95": round(self.lcb95, 4),
        }


def score_case(
    *,
    rule_id: str,
    expected: Mapping[str, int],
    surprises: Iterable[str],
    actual: Mapping[str, int],
    input_class: str = POOLED,
) -> StratumScore:
    """Score ONE rule over one fixture.

    ``expected`` maps rule -> how many findings the ground truth says must appear.
    ``surprises`` names rules the ground truth says must NOT fire on this fixture
    (``must_not_find``); any finding from them is a false positive.
    ``actual`` is what the scan produced, per rule.
    """
    want = max(0, int(expected.get(rule_id, 0)))
    got = max(0, int(actual.get(rule_id, 0)))
    if rule_id in set(surprises) and got:
        # A forbidden rule fired at all: every hit is a false positive, and nothing
        # on this fixture was expected from it.
        return StratumScore(rule_id, input_class, 0, got, 0)
    true_positives = min(want, got)
    return StratumScore(
        rule_id=rule_id,
        input_class=input_class,
        true_positives=true_positives,
        false_positives=max(0, got - want),
        false_negatives=max(0, want - got),
    )


@dataclass
class Scoreboard:
    """Every stratum, keyed by (rule_id, input_class)."""
    strata: Dict[Tuple[str, str], StratumScore] = field(default_factory=dict)

    def add(self, score: StratumScore) -> None:
        key = (score.rule_id, score.input_class)
        current = self.strata.get(key)
        if current is None:
            self.strata[key] = score
            return
        self.strata[key] = StratumScore(
            rule_id=score.rule_id,
            input_class=score.input_class,
            true_positives=current.true_positives + score.true_positives,
            false_positives=current.false_positives + score.false_positives,
            false_negatives=current.false_negatives + score.false_negatives,
            abstentions=current.abstentions + score.abstentions,
        )

    def merged(self, score: StratumScore) -> "Scoreboard":
        self.add(score)
        return self

    @property
    def totals(self) -> StratumScore:
        tp = sum(s.true_positives for s in self.strata.values())
        fp = sum(s.false_positives for s in self.strata.values())
        fn = sum(s.false_negatives for s in self.strata.values())
        return StratumScore(POOLED, POOLED, tp, fp, fn)

    def to_metrics_payload(self) -> dict:
        """The JSON `app.calibration.CalibrationLedger.from_metrics` reads."""
        return {
            "unit": "count_level_fixture_expectations",
            "strata": [
                {"rule_id": s.rule_id, "input_class": s.input_class,
                 "tp": s.true_positives, "fp": s.false_positives}
                for s in sorted(self.strata.values(), key=lambda s: (s.rule_id, s.input_class))
            ],
        }

    def metrics_document(self, *, generated_on: str) -> dict:
        """A baseline file: the ledger contract plus the precision `regressions()` reads.

        `to_metrics_payload` deliberately carries only tp/fp (the ledger contract), but
        a baseline also needs `precision`, because that is the field the regression
        comparison reads. Generating both from one place is what stops a hand-typed
        baseline from silently weakening the check (independent review, 2026-12-03).
        """
        payload = self.to_metrics_payload()
        by_key = {(s.rule_id, s.input_class): s for s in self.strata.values()}
        for row in payload["strata"]:
            row["precision"] = round(by_key[(row["rule_id"], row["input_class"])].precision, 4)
        payload["generated_on"] = generated_on
        payload["note"] = (
            "Generated by `sqg scoreboard --write-metrics`. Strata are small on "
            "purpose: the 30-sample floor exists, but 30/30 has a Wilson 95% lower "
            "bound of 0.887 and 73/73 is 0.9500 — blocking is earned at roughly 73 "
            "consecutive correct decisions, not 30."
        )
        return payload

    def render(self) -> str:
        rows = sorted(self.strata.values(), key=lambda s: (s.rule_id, s.input_class))
        header = f"{'RULE':<8} {'CLASS':<18} {'TP':>4} {'FP':>4} {'FN':>4} {'PREC':>6} {'REC':>6} {'LCB95':>6}"
        lines = [header, "-" * len(header)]
        for s in rows:
            lines.append(
                f"{s.rule_id:<8} {s.input_class:<18} {s.true_positives:>4} "
                f"{s.false_positives:>4} {s.false_negatives:>4} "
                f"{s.precision:>6.3f} {s.recall:>6.3f} {s.lcb95:>6.3f}"
            )
        totals = self.totals
        lines.append(
            f"{'TOTAL':<8} {'':<18} {totals.true_positives:>4} {totals.false_positives:>4} "
            f"{totals.false_negatives:>4} {totals.precision:>6.3f} {totals.recall:>6.3f} "
            f"{totals.lcb95:>6.3f}"
        )
        return "\n".join(lines)


# Rules the proof corpus expects to be scored, and the forbidden-rule sets it
# declares. Kept as a function of the corpus data rather than a hand-typed list so a
# new fixture is scored without touching this module.
def scoreboard_from_cases(
    cases: Iterable[Tuple[str, Mapping[str, int], Iterable[str], Mapping[str, int]]],
) -> Scoreboard:
    """Build a scoreboard from (rule_id, expected, surprises, actual) tuples."""
    board = Scoreboard()
    for rule_id, expected, surprises, actual in cases:
        board.add(
            score_case(
                rule_id=rule_id, expected=expected, surprises=surprises, actual=actual
            )
        )
    return board


def regressions(scoreboard: Scoreboard, baseline: Mapping[str, Mapping[str, int]]) -> List[str]:
    """Compare against `baseline_metrics.json`; return human-readable regressions.

    A regression is either a false positive on a rule that had none, or a precision
    drop below the baseline for the same stratum. Improvements are not failures.
    """
    base: Dict[str, Dict[str, int]] = {}
    for row in baseline.get("strata", []):
        if isinstance(row, dict) and isinstance(row.get("rule_id"), str):
            base[f"{row.get('rule_id')}:{row.get('input_class', POOLED)}"] = row

    problems: List[str] = []
    for key, score in scoreboard.strata.items():
        label = f"{key[0]}:{key[1]}"
        previous = base.get(label)
        if previous is None:
            continue
        if score.false_positives > int(previous.get("fp", 0)):
            problems.append(
                f"{label}: false positives rose {previous.get('fp', 0)} -> {score.false_positives}"
            )
        if score.precision + 1e-9 < float(previous.get("precision", 0.0)):
            problems.append(
                f"{label}: precision fell {previous.get('precision', 0.0)} -> {round(score.precision, 4)}"
            )
    return problems


def load_baseline(path: str) -> Optional[dict]:
    """The committed baseline, or None when the repo has none yet."""
    import json

    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return None
