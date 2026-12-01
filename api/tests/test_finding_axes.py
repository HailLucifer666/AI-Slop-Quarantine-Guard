"""The 6-axis schema (RULE_VERSION 3.0): tier is derived, and only PROVEN blocks.

Two things this file exists to prevent:

1. **Certainty standing in for proof.** Scan #42 (2026-12-02) produced four CERTAIN,
   block-eligible dependency findings and all four were false. Under 3.0 a finding is
   PROVEN only when it carries a `Witness` — a fact a third party can re-check — and
   only PROVEN can be block-eligible. A CERTAIN finding with no witness stays
   HEURISTIC and cannot block anywhere.

2. **Two occurrences sharing one identity.** `fingerprint` is deliberately
   line-independent so a moved line is not re-posted as a new PR comment. That makes
   it wrong as a UI key: seven identical snippets share one fingerprint, which is how
   scan #42's dashboard drew seven cards pointing at one line. `occurrence_id` adds
   the position.

Sabotage probes (run 2026-12-02, each mutation re-grepped before believing the red):
  (a) drop the `tier is VerificationTier.PROVEN` term from `checks.is_block_eligible`
      -> test_certainty_without_a_witness_cannot_block and
      test_an_external_sarif_finding_can_never_block go RED;
  (b) make `compute_occurrence_id` return the fingerprint -> the duplicate-line test
      goes RED (both occurrences share an id).
"""

from app.analyzers.base import (
    RULE_VERSION,
    Confidence,
    Evidence,
    EvidenceStrength,
    Finding,
    VerificationTier,
    Witness,
    finalize,
)
from app.checks import apply_block_eligibility


def _dep_finding(line: int, *, witness: bool = True, engine: str = "ast_or_manifest_parser"):
    finding = Finding(
        category="dependency",
        confidence=Confidence.CERTAIN,
        block_eligible=True,
        file_path="package.json",
        line_start=line,
        line_end=line,
        message="Package 'ghost' does not exist in npm (404)",
        evidence=Evidence(snippet='"ghost": "1.0.0"'),
        tool="registry:npm",
        rule_id="SQG001",
        context_engine=engine,
    )
    if witness:
        finding.witness = Witness(
            kind="registry", authority="https://registry.npmjs.org/ghost", observed="404"
        )
    return finding


def test_rule_version_is_three():
    assert RULE_VERSION == "3.0"


def test_a_witnessed_certain_finding_is_proven_and_blocks():
    findings = apply_block_eligibility(finalize([_dep_finding(7)]))
    f = findings[0]
    assert f.tier is VerificationTier.PROVEN
    assert f.evidence_strength is EvidenceStrength.DIRECT
    assert f.verification_state.value == "VERIFIED"
    assert f.block_eligible is True


def test_certainty_without_a_witness_cannot_block():
    findings = apply_block_eligibility(finalize([_dep_finding(7, witness=False)]))
    f = findings[0]
    assert f.tier is VerificationTier.HEURISTIC
    assert f.block_eligible is False, "a CERTAIN finding with no witness is not a proof"


def test_an_inference_engine_cannot_reach_proven():
    # A bare diff regex — the "inference, not parsing" failure — never blocks, even
    # with a witness attached, because the substrate is not a parser.
    findings = apply_block_eligibility(finalize([_dep_finding(7, engine="regex_diff")]))
    assert findings[0].tier is VerificationTier.HEURISTIC
    assert findings[0].block_eligible is False


def test_an_external_sarif_finding_can_never_block():
    external = _dep_finding(7)
    external.source_engine = "semgrep"
    external.context_engine = "sarif_external"
    findings = apply_block_eligibility(finalize([external]))
    assert findings[0].tier is VerificationTier.EXTERNAL_ADVISORY
    assert findings[0].block_eligible is False


def test_identical_snippets_on_different_lines_get_different_occurrence_ids():
    # The scan #42 duplicate: one snippet repeated across lines/locales.
    a, b = _dep_finding(20), _dep_finding(2227)
    finalize([a, b])
    assert a.fingerprint == b.fingerprint, "fingerprint must stay line-independent"
    assert a.occurrence_id != b.occurrence_id, "occurrences must not collide"
    assert len(a.occurrence_id) == 16


def test_occurrence_id_is_stable_for_the_same_occurrence():
    first = _dep_finding(7)
    finalize([first])
    second = _dep_finding(7)
    finalize([second])
    assert first.occurrence_id == second.occurrence_id
