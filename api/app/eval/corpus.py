"""Score the committed proof corpus through the REAL engine, decision by decision.

`tests/test_accuracy.py` asserts each fixture pass/fail on counts. This module runs the
same corpus through the same entry point (`app.scan.run_scan`) and scores the
INDIVIDUAL decisions the corpus declares — `(rule_id, file, anchor, input_class)` —
which is what `sqg corpus replay` prints and what `api/corpus/baseline_metrics.json` is
generated from.

Two things are checked per fixture, and they answer different questions:

* the declared decisions are made (missing ones are false negatives, unexpected ones
  are false positives, grouped into the decision's own input class);
* the fixture's MUTATION — the same files with the underlying fact flipped — produces
  none of that rule's findings. A detector keyed off the fixture's shape rather than
  off the fact fails here.

It lives under ``app`` because the CLI is a product surface. The ground truth and the
fixtures live under ``tests`` and are imported lazily: an installed wheel has no corpus,
and pretending otherwise would produce an empty scoreboard that reads like a perfect
one. A missing corpus raises :class:`CorpusUnavailable`, which the CLI maps to exit 3.
"""

from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, cast

from app.eval.scoreboard import (
    Decision,
    DecisionMismatch,
    DecisionReport,
    Scoreboard,
    score_decisions,
)
from app.ingest import walk_dir
from app.scan import run_scan


class CorpusUnavailable(RuntimeError):
    """The source checkout (fixtures or ground truth) is not available here."""


def _corpus_root(corpus_dir: Optional[Path]) -> Path:
    if corpus_dir is not None:
        return Path(corpus_dir)
    # app/eval/corpus.py -> api/
    return Path(__file__).resolve().parents[2]


async def _findings_for(fixture_dir: Path, overrides: Dict[str, Callable[..., Any]]) -> List[dict]:
    ingested = walk_dir(str(fixture_dir))
    result = await run_scan(ingested.files, ingested.skipped, overrides=overrides)
    return list(result["findings"])


async def score_corpus(corpus_dir: Optional[Path] = None) -> DecisionReport:
    """Score every labelled fixture's decisions, and prove each mutation goes silent."""
    try:
        from tests.proof_ground_truth import CORPUS_DIR, EXPECTATIONS
        from tests.replay_facts import REPLAY_OVERRIDES
    except ImportError as exc:  # pragma: no cover - exercised only by an installed wheel
        raise CorpusUnavailable(
            "the proof corpus is not installed; run `sqg corpus replay` from a source checkout"
        ) from exc

    root = _corpus_root(corpus_dir)
    corpus = root / CORPUS_DIR
    if not corpus.is_dir():
        raise CorpusUnavailable(f"proof corpus not found at {corpus}")

    overrides = cast(Dict[str, Callable[..., Any]], REPLAY_OVERRIDES)
    board = Scoreboard()
    mismatches: List[DecisionMismatch] = []

    for expectation in EXPECTATIONS:
        fixture = corpus / expectation.fixture
        if not fixture.is_dir():
            raise CorpusUnavailable(f"fixture missing on disk: {fixture}")

        findings = await _findings_for(fixture, overrides)
        scored, fixture_mismatches = score_decisions(
            fixture=expectation.fixture,
            expected=[
                Decision(
                    rule_id=d.rule_id, file=d.file, anchor=d.anchor,
                    input_class=d.input_class, tier=d.tier,
                )
                for d in expectation.decisions
            ],
            counts=expectation.must_find,
            forbidden=expectation.forbidden,
            findings=findings,
        )
        for score in scored:
            board.add(score)
        mismatches.extend(fixture_mismatches)

        if expectation.mutation:
            mutated = corpus / expectation.mutation
            if not mutated.is_dir():
                raise CorpusUnavailable(
                    f"mutation fixture missing on disk: {mutated} "
                    f"(declared by {expectation.fixture})"
                )
            for finding in await _findings_for(mutated, overrides):
                rule_id = str(finding.get("rule_id") or "")
                if rule_id not in expectation.rules_under_test():
                    continue
                mismatches.append(DecisionMismatch(
                    fixture=expectation.mutation, kind="mutation", rule_id=rule_id,
                    input_class=str(finding.get("input_class") or "*"),
                    detail=(
                        "the fact this fixture flips, yet the rule still fired at "
                        f"{finding.get('file_path')}: {str(finding.get('message') or '')[:80]}"
                    ),
                ))

    return DecisionReport(board=board, mismatches=mismatches)
