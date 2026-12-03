"""Per-stratum scoreboard: what each rule's decisions are actually worth.

The proof corpus (`tests/fixtures/proof_corpus` + `tests/proof_ground_truth.py`) has
been asserting recall and exclusion since Wave 1 — but only as pass/fail per fixture.
This module turns the same data into the numbers a gate can act on:

  * per (rule, input_class) stratum: tp, fp, fn, precision, recall, f1,
  * the Wilson 95% LOWER bound of precision, which is what `app.calibration` consumes,
  * abstention (how often a rule was expected to speak and did not).

TWO UNITS, AND THE DIFFERENCE MATTERS.

`score_case` is COUNT-level: the corpus says a rule must emit N findings on a fixture,
and any mismatch is scored in the `"*"` stratum. It catches a precision regression and
it is what the corpus asserted before decisions were labelled.

`score_decisions` is DECISION-level: the corpus names the individual decision it
expects — `(rule_id, file, anchor, input_class)` — and each one is matched against a
finding's own identity. That is what makes a *per-decision* precision claim possible,
and it is the only unit in which "which call was wrong" can be answered. An anchor is
a substring of the finding's message or witness, so a finding that moves to a different
fact stops matching instead of silently counting as correct.

Two rules for anyone editing this file:
  * Never invent a value that was not measured. A stratum with no cases is absent,
    not 100%.
  * Precision is reported with its lower bound, because a point estimate over a small
    stratum is exactly the number that lies in the confident direction.
"""

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from app.calibration import wilson_lower_bound

# A stratum is keyed by (rule_id, input_class). Count-level cases land in "*" — the
# pooled record for that rule — because a count labels no input class.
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


@dataclass(frozen=True)
class Decision:
    """One decision the corpus expects, decoupled from where it is declared.

    Kept here rather than importing the corpus's dataclass so that `app` never depends
    on `tests`: the CLI is a product surface and must import cleanly from an installed
    wheel, where the corpus does not exist at all.
    """

    rule_id: str
    file: str
    anchor: str
    input_class: str
    tier: Optional[str] = None

    @property
    def identity(self) -> Tuple[str, str, str]:
        return (self.rule_id, self.file, self.anchor)


@dataclass(frozen=True)
class DecisionMismatch:
    """One way a run disagreed with the corpus. A single mismatch fails the replay."""

    fixture: str
    kind: str          # missing | unexpected | input_class | tier
    rule_id: str
    input_class: str
    detail: str

    def __str__(self) -> str:
        return f"{self.fixture}/{self.rule_id}[{self.input_class}] {self.kind}: {self.detail}"


def _finding_file(finding: Mapping[str, object]) -> str:
    return str(finding.get("file_path") or "").replace("\\", "/")


def _finding_haystack(finding: Mapping[str, object]) -> str:
    """Everything a decision's anchor may legitimately appear in.

    The message is what a user reads; the witness is what makes the claim re-checkable.
    An anchor in either one identifies the decision — an anchor nowhere is not this
    decision, which is the whole point of matching on it.
    """
    parts = [str(finding.get("message") or "")]
    witness = finding.get("witness")
    if isinstance(witness, Mapping):
        parts.extend(
            str(witness.get(key) or "") for key in ("kind", "authority", "observed")
        )
    return " ".join(parts)


def score_decisions(
    *,
    fixture: str,
    expected: Sequence[Decision],
    counts: Mapping[str, int],
    forbidden: Iterable[str],
    findings: Sequence[Mapping[str, object]],
) -> Tuple[List[StratumScore], List[DecisionMismatch]]:
    """Score ONE fixture at decision level.

    Identity is ``(rule_id, file, anchor)``. A finding matches a decision when all three
    agree; the anchor is matched as a substring of the message or witness.

    ``counts`` is the fixture's ``must_find`` map. It stays authoritative for the count
    it declares: if a rule is expected to emit two findings and only one is individually
    labelled, the second is neither credit nor blame — it is an unlabelled expectation,
    not a false positive. Anything beyond the declared count IS a false positive, which
    is what stops an extra finding from hiding behind a satisfied count.
    """
    forbidden_set = set(forbidden)
    expected_rules = {d.rule_id for d in expected}
    consumed: set = set()
    matched_per_rule: Dict[str, int] = {}
    scored: List[StratumScore] = []
    mismatches: List[DecisionMismatch] = []

    for decision in expected:
        match_index = None
        for index, finding in enumerate(findings):
            if index in consumed:
                continue
            if finding.get("rule_id") != decision.rule_id:
                continue
            if _finding_file(finding) != decision.file:
                continue
            if decision.anchor not in _finding_haystack(finding):
                continue
            match_index = index
            break

        if match_index is None:
            scored.append(StratumScore(decision.rule_id, decision.input_class, 0, 0, 1))
            mismatches.append(DecisionMismatch(
                fixture=fixture, kind="missing", rule_id=decision.rule_id,
                input_class=decision.input_class,
                detail=f"no finding on {decision.file} mentioning {decision.anchor!r}",
            ))
            continue

        consumed.add(match_index)
        matched_per_rule[decision.rule_id] = matched_per_rule.get(decision.rule_id, 0) + 1
        scored.append(StratumScore(decision.rule_id, decision.input_class, 1, 0, 0))

        finding = findings[match_index]
        declared_class = str(finding.get("input_class") or "")
        if declared_class and declared_class != decision.input_class:
            mismatches.append(DecisionMismatch(
                fixture=fixture, kind="input_class", rule_id=decision.rule_id,
                input_class=decision.input_class,
                detail=f"the rule classified this finding as {declared_class!r}",
            ))
        if decision.tier is not None and finding.get("tier") != decision.tier:
            mismatches.append(DecisionMismatch(
                fixture=fixture, kind="tier", rule_id=decision.rule_id,
                input_class=decision.input_class,
                detail=f"expected tier {decision.tier}, got {finding.get('tier')!r}",
            ))

    # Everything left over is either an unlabelled expectation or a false positive.
    for index, finding in enumerate(findings):
        if index in consumed:
            continue
        rule_id = str(finding.get("rule_id") or "")
        declared_class = str(finding.get("input_class") or "") or POOLED
        allowance = int(counts.get(rule_id, 0)) - matched_per_rule.get(rule_id, 0)
        if rule_id in expected_rules and allowance > 0:
            matched_per_rule[rule_id] = matched_per_rule.get(rule_id, 0) + 1
            continue
        scored.append(StratumScore(rule_id, declared_class, 0, 1, 0))
        mismatches.append(DecisionMismatch(
            fixture=fixture, kind="unexpected", rule_id=rule_id,
            input_class=declared_class,
            detail=(
                f"at {_finding_file(finding)}: "
                f"{str(finding.get('message') or '')[:90]}"
                + (" (rule is forbidden on this fixture)" if rule_id in forbidden_set else "")
            ),
        ))

    return scored, mismatches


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
            "unit": "decision_level_corpus",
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
            "Generated by `sqg scoreboard --write-metrics`. Each stratum is "
            "(rule, input_class) and counts INDIVIDUAL decisions, so the sample sizes "
            "are small on purpose: 73/73 has a Wilson 95% lower bound of 0.9500 and "
            "30/30 is 0.887, so blocking is earned at roughly 73 consecutive correct "
            "decisions in one stratum. Every stratum below is far smaller than that, "
            "which is why the ledger cannot license a rule to block yet. That floor is "
            "the product's own honesty rule, not a missing feature."
        )
        return payload

    def render(self) -> str:
        rows = sorted(self.strata.values(), key=lambda s: (s.rule_id, s.input_class))
        # Column widths follow the data. Input-class names are not a fixed vocabulary
        # (a rule declares its own), so a hardcoded width silently ran two of them
        # together the first time a longer name appeared.
        rule_w = max([len("RULE")] + [len(s.rule_id) for s in rows])
        class_w = max([len("CLASS")] + [len(s.input_class) for s in rows])
        header = (
            f"{'RULE':<{rule_w}} {'CLASS':<{class_w}} {'TP':>4} {'FP':>4} {'FN':>4} "
            f"{'PREC':>6} {'REC':>6} {'LCB95':>6}"
        )
        lines = [header, "-" * len(header)]
        for s in rows:
            lines.append(
                f"{s.rule_id:<{rule_w}} {s.input_class:<{class_w}} {s.true_positives:>4} "
                f"{s.false_positives:>4} {s.false_negatives:>4} "
                f"{s.precision:>6.3f} {s.recall:>6.3f} {s.lcb95:>6.3f}"
            )
        totals = self.totals
        lines.append(
            f"{'TOTAL':<{rule_w}} {'':<{class_w}} {totals.true_positives:>4} "
            f"{totals.false_positives:>4} {totals.false_negatives:>4} "
            f"{totals.precision:>6.3f} {totals.recall:>6.3f} {totals.lcb95:>6.3f}"
        )
        return "\n".join(lines)


@dataclass
class DecisionReport:
    """The decision-level result for the whole corpus.

    ``ok`` is False on a SINGLE mismatch of any kind — a missing decision, an
    unexpected one, a rule disagreeing about its own input class, or a decision that
    reached a weaker verification tier than the fact supports.
    """

    board: Scoreboard
    mismatches: List[DecisionMismatch] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.mismatches

    def render(self) -> str:
        lines = [self.board.render()]
        if not self.mismatches:
            lines.append("\nEvery declared decision matched; no unexpected findings.")
            return "\n".join(lines)
        lines.append(f"\nMISMATCHES ({len(self.mismatches)})")
        for mismatch in self.mismatches:
            lines.append(f"- {mismatch}")
        return "\n".join(lines)


# Rules the proof corpus expects to be scored, and the forbidden-rule sets it
# declares. Kept as a function of the corpus data rather than a hand-typed list so a
# new fixture is scored without touching this module.
def scoreboard_from_cases(    cases: Iterable[Tuple[str, Mapping[str, int], Iterable[str], Mapping[str, int]]],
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
