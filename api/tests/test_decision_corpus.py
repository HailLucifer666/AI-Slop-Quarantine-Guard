"""The decision-unit corpus, and the guards that keep it honest.

`tests/test_accuracy.py` asserts counts per fixture. This file asserts the thing a count
cannot: that each DECLARED decision — `(rule_id, file, anchor, input_class)` — is the
one the engine makes, that every mutation of a fact goes silent, and that the corpus
cannot silently stop covering a boundary.

THE STRUCTURAL GUARD. `run_scan` falls back to the LIVE client for any boundary an
override omits, so a replay dict that covers four of seven boundaries is not "slightly
offline" — it is a scan that quietly reaches the network and produces answers CI then
trusts. `test_every_network_boundary_is_replayed` ties the replay set to
`scan.NETWORK_BOUNDARIES`, so adding a boundary without a recorded fact fails here
rather than in production.

PROBE LOG (both run 2026-12-04 against the real corpus, then restored):

(a) Changed one decision's anchor in `proof_ground_truth.py` — the SQG011 constructor
    case — to a string that appears nowhere in any message. Exactly ONE mismatch
    appeared, `sdk-invented-ctor-kwarg/SQG011[python_class_kwarg] missing`, and the
    other sixteen decisions stayed matched. That is the proof this file measures
    identity rather than re-counting findings.

(b) Renamed the symbol in `sdk-invented-symbol_mutated/app.py` back to the invented
    `FakeClient`. Exactly one `mutation` mismatch appeared for that pair, and the
    positive fixture was unaffected — so the mutation assertion is what makes
    "keys off the fact, not the shape" checkable.
"""

from pathlib import Path

import pytest

from app.coverage import CAPABILITIES
from app.eval.corpus import score_corpus
from app.scan import NETWORK_BOUNDARIES
from tests.proof_ground_truth import EXPECTATIONS
from tests.replay_facts import (
    REPLAY_OVERRIDES,
    pinned_digest,
    recorded_wheels,
    wheel_digest,
    zip_deterministic,
)

_CORPUS_ON_DISK = "tests/fixtures/proof_corpus"


@pytest.mark.asyncio
async def test_the_corpus_matches_decision_for_decision():
    """The gate: every declared decision is made, and nothing else is."""
    report = await score_corpus()
    assert report.ok, report.render()
    assert report.board.strata, "a corpus that scored nothing is not evidence"


@pytest.mark.asyncio
async def test_no_stratum_is_pooled():
    """A pooled "*" stratum would mean a decision was scored without a class.

    That is the count-level unit wearing a decision-level label, and it would make the
    per-stratum precision numbers mean less than they appear to.
    """
    report = await score_corpus()
    pooled = [s for s in report.board.strata.values() if s.input_class == "*"]
    assert not pooled, f"decisions scored in the pooled bucket: {pooled}"


def test_every_network_boundary_is_replayed():
    assert set(REPLAY_OVERRIDES) == set(NETWORK_BOUNDARIES), (
        "an unstubbed boundary falls back to the LIVE client, so the corpus would be "
        f"quietly online. missing: {sorted(set(NETWORK_BOUNDARIES) - set(REPLAY_OVERRIDES))}; "
        f"unknown: {sorted(set(REPLAY_OVERRIDES) - set(NETWORK_BOUNDARIES))}"
    )


def test_every_recorded_wheel_matches_its_pinned_digest():
    """The digest is what makes "the surface changed" a review event, not a surprise.

    Editing a wheel's source without regenerating `tests/fixtures/wheels/<dist>/
    <version>.sha256` would change what SQG011 calls "declared" while the diff looks
    like a comment tweak. Run `python -m tests.replay_facts` from `api/` to regenerate,
    and read the surface change in the same commit.
    """
    wheels = recorded_wheels()
    assert wheels, "no recorded wheels: the SQG011 half of the corpus has no substrate"
    for distribution, version in wheels:
        committed = pinned_digest(distribution, version)
        actual = wheel_digest(distribution, version)
        assert committed is not None, (
            f"{distribution}=={version} has no pinned digest; "
            "run `python -m tests.replay_facts` from api/"
        )
        assert committed == actual, (
            f"{distribution}=={version}: sources changed without regenerating the "
            f"digest ({committed} -> {actual}). Review the surface change on purpose."
        )


def test_the_wheel_zip_is_deterministic():
    """Same sources, same bytes — otherwise the digest depends on iteration order."""
    members = {"pkg/__init__.py": "", "pkg/mod.py": "x = 1\n"}
    reversed_order = {key: members[key] for key in reversed(list(members))}
    assert zip_deterministic(members) == zip_deterministic(reversed_order)


def test_every_positive_fixture_names_its_decisions():
    """A fixture that asserts a count without naming the decision is count-level only.

    That is allowed for a rule whose decisions are not individually labelled yet, but
    it must be visible: this test lists the exceptions so a new positive fixture is a
    decision to make rather than an omission nobody notices.
    """
    unlabelled = [e.fixture for e in EXPECTATIONS if e.must_find and not e.decisions]
    assert not unlabelled, (
        f"fixtures assert counts but name no decision: {unlabelled}. Either label the "
        "decision or say here why the count is the most that can be claimed."
    )


def test_negative_fixtures_declare_no_decisions():
    """A refusal produces no decision — that is the whole shape of a refusal."""
    assert not [e.fixture for e in EXPECTATIONS if not e.must_find and e.decisions]


def test_decision_rules_exist_and_classes_are_not_pooled():
    for expectation in EXPECTATIONS:
        for decision in expectation.decisions:
            assert decision.rule_id in CAPABILITIES, decision.rule_id
            assert decision.input_class and decision.input_class != "*", (
                f"{expectation.fixture}/{decision.rule_id}: a decision needs a real "
                "input class; '*' is the pooled count-level bucket"
            )


def test_each_mutation_is_declared_once_and_never_mutates_itself():
    mutations = [e.mutation for e in EXPECTATIONS if e.mutation]
    assert len(mutations) == len(set(mutations)), "a mutation is claimed by two fixtures"
    assert not set(mutations) & {e.fixture for e in EXPECTATIONS}, (
        "a mutation directory must not also be a scored fixture"
    )


def test_the_web_rule_catalog_matches_capabilities():
    """The dashboard's rule list and the engine's rule list must name the same set.

    The backend list is derived (`store.RULE_IDS = frozenset(CAPABILITIES)`), but the web
    catalogue is TypeScript — a different language at build time — so it is the one place
    a new rule needs a human. That human forgot five times: SQG010-SQG014 shipped after
    `web/lib/checks.ts` was written, and their findings were counted in the dashboard
    total while appearing in no breakdown (independent review, 2026-12-04). This test
    reads the catalogue as TEXT and compares the set, so a missing entry fails CI instead
    of vanishing from a chart.
    """
    import re

    catalogue = Path(__file__).resolve().parents[2] / "web" / "lib" / "checks.ts"
    assert catalogue.is_file(), f"web catalogue not found at {catalogue}"
    listed = set(re.findall(r"^\s*(SQG\d{3}):\s*\{", catalogue.read_text(encoding="utf-8"), re.M))
    assert listed == set(CAPABILITIES), (
        f"web/lib/checks.ts lists {sorted(listed)}; CAPABILITIES is {sorted(CAPABILITIES)}"
    )


@pytest.mark.asyncio
async def test_the_method_shaped_refusal_is_DISCLOSED_not_silent():
    """Refusing to judge is only honest if the refusal is announced.

    The fixture proves the rule stays silent; nothing proved it also reports WHY. Delete
    the `report_coverage_issue` block and every test still passed — the difference
    between an honest refusal and an unannounced amnesty was unguarded (independent
    review, 2026-12-04).
    """
    from app.ingest import walk_dir
    from app.scan import run_scan
    from tests.replay_facts import REPLAY_OVERRIDES

    ingested = walk_dir(str(Path(__file__).resolve().parent / "fixtures" / "proof_corpus"
                           / "sdk-method-shaped-signature"))
    result = await run_scan(ingested.files, ingested.skipped, overrides=REPLAY_OVERRIDES)
    assert not result["findings"]
    # The coverage row carries the reason in `detail` (with its issue code) and names
    # the affected artefact in `not_covered`.
    sqg011 = next(r for r in result["coverage"]["rules"] if r["rule_id"] == "SQG011")
    assert sqg011["status"] == "partial"
    assert "sqg011_method_shaped_signature" in (sqg011.get("detail") or ""), (
        f"the refusal was silent: {sqg011.get('detail')!r}"
    )
    assert any("SpecialForm" in item for item in sqg011.get("not_covered", []))
