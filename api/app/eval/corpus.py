"""Score the committed proof corpus through the REAL engine.

`tests/test_accuracy.py` already asserts each fixture pass/fail. This module runs the
same corpus through the same entry point (`app.scan.run_scan`) and returns the counts
as a :class:`app.eval.scoreboard.Scoreboard`, which is what `sqg scoreboard` prints and
what `api/corpus/baseline_metrics.json` is generated from.

It lives under ``app`` because the CLI is a product surface. The ground truth and the
fixtures live under ``tests`` and are imported lazily: an installed wheel has no corpus,
and pretending otherwise would produce an empty scoreboard that reads like a perfect
one. A missing corpus raises :class:`CorpusUnavailable`, which the CLI maps to exit 3.
"""

from pathlib import Path
from typing import Any, Callable, Dict, Optional, cast

from app.eval.scoreboard import Scoreboard, score_case
from app.ingest import walk_dir
from app.scan import run_scan


class CorpusUnavailable(RuntimeError):
    """The source checkout (fixtures or ground truth) is not available here."""


def _corpus_root(corpus_dir: Optional[Path]) -> Path:
    if corpus_dir is not None:
        return Path(corpus_dir)
    # app/eval/corpus.py -> api/
    return Path(__file__).resolve().parents[2]


async def score_corpus(corpus_dir: Optional[Path] = None) -> Scoreboard:
    """Run every labelled fixture and score each declared rule.

    Rules are scored when the corpus declares an expectation about them
    (``must_find`` or ``must_not_find``). An unexpected rule firing on a fixture that
    never mentioned it is left unscored rather than guessed at — the same honesty the
    scoreboard module documents at the top.
    """
    try:
        from tests.proof_ground_truth import CORPUS_DIR, EXPECTATIONS, REPLAY_OVERRIDES
    except ImportError as exc:  # pragma: no cover - exercised only by an installed wheel
        raise CorpusUnavailable(
            "the proof corpus is not installed; run `sqg scoreboard` from a source checkout"
        ) from exc

    root = _corpus_root(corpus_dir)
    corpus = root / CORPUS_DIR
    if not corpus.is_dir():
        raise CorpusUnavailable(f"proof corpus not found at {corpus}")

    board = Scoreboard()
    for expectation in EXPECTATIONS:
        fixture = corpus / expectation.fixture
        if not fixture.is_dir():
            raise CorpusUnavailable(f"fixture missing on disk: {fixture}")
        ingested = walk_dir(str(fixture))
        result = await run_scan(
            ingested.files, ingested.skipped,
            overrides=cast(Dict[str, Callable[..., Any]], REPLAY_OVERRIDES),
        )
        counts: Dict[str, int] = {}
        for finding in result["findings"]:
            counts[finding["rule_id"]] = counts.get(finding["rule_id"], 0) + 1
        for rule_id in sorted(set(expectation.must_find) | set(expectation.must_not_find)):
            board.add(score_case(
                rule_id=rule_id,
                expected=expectation.must_find,
                surprises=expectation.must_not_find,
                actual=counts,
            ))
    return board
