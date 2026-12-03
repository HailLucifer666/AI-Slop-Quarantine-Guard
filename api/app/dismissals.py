"""Dismissals — evidence a human offers, and the only path from it to a ledger.

The product's whole value is that a finding is true, so "a user clicked dismiss" is
worth recording and worth nothing else on its own. If a dismissal could move precision
directly, the fastest way to disable the gate would be to dismiss everything a rule
reports; the second fastest would be to dismiss it with a reason code that sounds
technical. So the loop has two rungs:

1. ``POST /api/scans/{id}/findings/{fingerprint}/dismiss`` writes a row with
   ``adjudication_status="pending"``. **It moves no number.**
2. ``POST /api/admin/dismissals/{id}/adjudicate`` requires the adjudicator credential
   and writes ``confirmed_fp`` or ``rejected``. Only ``confirmed_fp`` is applied here.

What "applied" means, precisely: one confirmed false positive moves its stratum from
``tp`` to ``fp`` — the decision happened, and it was wrong. That is the honest
accounting; deleting the sample would turn a 97% rule into a 100% rule by forgetting.

SCOPE, stated so the docstring is not ahead of the code: this module COMPUTES the
adjusted ledger and returns it. The API adjudication endpoint audits breaker events, and
publishing the adjusted numbers into the file the gate reads is the scoreboard's
``--write-metrics`` step (a server must not write repo files). Until that publish runs,
a confirmed false positive has been recorded and audited but has not changed a block
decision.

The circuit breaker is a consequence, not a separate mechanism: ``stratum_passes_lcb``
is recomputed after every apply, and a stratum that used to clear the floor and no
longer does gets a ``BreakerEvent``. The caller writes an AuditLog row for each event,
because "the gate quietly stopped blocking" is exactly the kind of change a security
owner must be told about.

Reason codes exist for humans and for the dashboard; they do not change the arithmetic.
An adjudicator who confirms a false positive has the authority to move the ledger
whatever label the reporter chose.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional

from app.calibration import CalibrationConfig, CalibrationLedger, StratumStats

# The eight reasons a user may pick. Free-text reasons were rejected on purpose: they
# cannot be counted, and a dashboard that shows nine spellings of "false positive"
# teaches the owner nothing.
REASON_CODES = frozenset({
    "false_positive",
    "accepted_risk",
    "not_applicable",
    "duplicate",
    "pre_existing",
    "fixed",
    "unable_to_reproduce",
    "needs_review",
})

ADJUDICATION_STATUSES = frozenset({"pending", "confirmed_fp", "rejected"})
# The statuses a human may SET through the adjudication endpoint. `pending` is the
# initial state, never a verdict.
ADJUDICATION_VERDICTS = frozenset({"confirmed_fp", "rejected"})


@dataclass(frozen=True)
class DismissalFact:
    """The only fields of a dismissal that can affect calibration."""

    status: str
    rule_id: str = ""
    input_class: str = ""
    fingerprint: str = ""


@dataclass(frozen=True)
class BreakerEvent:
    """A stratum lost its licence to block as a result of adjudication."""

    rule_id: str
    input_class: str
    lcb_before: float
    lcb_after: float
    samples_before: int
    samples_after: int

    def to_detail(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "input_class": self.input_class,
            "lcb_before": round(self.lcb_before, 4),
            "lcb_after": round(self.lcb_after, 4),
            "samples_before": self.samples_before,
            "samples_after": self.samples_after,
        }


@dataclass
class Recalibration:
    """The new ledger, what moved it, and what must be alerted on."""

    ledger: CalibrationLedger
    breaker_events: List[BreakerEvent]
    applied: int = 0
    unattributed: int = 0


def validate_reason(code: str) -> str:
    """Return the reason code, or raise ValueError naming every accepted one.

    Called at the API boundary so a caller gets a 422 listing the vocabulary instead of
    a database row that no report can count.
    """
    if code not in REASON_CODES:
        raise ValueError(
            f"unknown dismissal reason {code!r}; accepted: {', '.join(sorted(REASON_CODES))}"
        )
    return code


def recalibrate(
    ledger: CalibrationLedger,
    facts: Iterable[DismissalFact],
    cfg: Optional[CalibrationConfig] = None,
) -> Recalibration:
    """Apply adjudicated false positives to a COPY of the ledger.

    Raw (``pending``) and ``rejected`` dismissals are counted nowhere. A
    ``confirmed_fp`` with no ``rule_id`` cannot be attributed to a stratum and is
    reported as unattributed rather than guessed onto the rule's pooled row — putting a
    rule's numbers on the wrong input class is worse than leaving them alone.
    """
    config = cfg or CalibrationConfig()
    counts: Dict[tuple, List[int]] = {
        key: [stats.true_positives, stats.false_positives]
        for key, stats in ledger.strata.items()
    }
    applied = 0
    unattributed = 0
    seen: set = set()
    for fact in facts:
        if fact.status != "confirmed_fp":
            continue
        # One finding can only be wrong once. Rows written before the unique
        # constraint existed could repeat a fingerprint; counting each of them would
        # let a duplicate subtract several true positives for one false one.
        identity = (fact.fingerprint, fact.rule_id, fact.input_class)
        if fact.fingerprint and identity in seen:
            continue
        if fact.fingerprint:
            seen.add(identity)
        if not fact.rule_id:
            unattributed += 1
            continue
        key = (fact.rule_id, fact.input_class or "*")
        true_positives, false_positives = counts.setdefault(key, [0, 0])
        # A confirmed false positive is a wrong decision, so it must exist in the
        # ledger as a decision first. If tp is already 0 the sample came from a rule
        # revision that is not in this ledger; add the fp and let the LCB speak.
        counts[key] = [max(0, true_positives - 1), false_positives + 1]
        applied += 1

    new_ledger = CalibrationLedger({
        key: StratumStats(
            rule_id=key[0], input_class=key[1],
            true_positives=value[0], false_positives=value[1],
        )
        for key, value in counts.items()
    })

    events: List[BreakerEvent] = []
    for key, stats in counts.items():
        before = ledger.strata.get(key)
        if before is None:
            continue
        if not ledger.stratum_passes_lcb(key[0], key[1], config):
            continue
        if new_ledger.stratum_passes_lcb(key[0], key[1], config):
            continue
        events.append(BreakerEvent(
            rule_id=key[0], input_class=key[1],
            lcb_before=before.lcb95,
            lcb_after=new_ledger.strata[key].lcb95,
            samples_before=before.samples,
            samples_after=new_ledger.strata[key].samples,
        ))
    return Recalibration(
        ledger=new_ledger, breaker_events=events,
        applied=applied, unattributed=unattributed,
    )
