"""The Finding record — the one currency every check reports in.

``Finding`` carries everything a report needs about a single result: where it is, how
confident we are, whether it may block, the advisories behind it, a remediation, and the
provenance (which analyzer and engine version produced it) that lets a reader re-check
the claim rather than trust it. ``finalize`` stamps the fingerprint and evidence hash on
the way out so no rule can forget to.
"""

import hashlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from enum import Enum

from app.redaction import redact_finding

# Revision of the built-in rule set. Bump on any change to detection logic so findings
# recorded by different revisions stay distinguishable in a stored scan.
# 1.1 — 2026-11-12: SQG002 key-material requirement + label-echo skip; SQG003 TODO marker forms.
# 2.0 — 2026-11-26: Tree-sitter AST SAST & placeholders; SQG002 entropy/sentinel/taxonomy precision.
# 3.0 — 2026-12-02: 6-axis schema (tier/evidence/verification/introduced state, witness,
#       occurrence_id) — a finding now carries how strong its CLAIM is, separately from
#       how confident the detector is, and only a witnessed PROVEN finding may block.
RULE_VERSION = "3.0"


class Confidence(str, Enum):
    """Confidence level for findings."""
    CERTAIN = "CERTAIN"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"


class VerificationTier(str, Enum):
    """How strong the CLAIM is — orthogonal to confidence, which says how sure.

    PROVEN means the finding carries a witness a third party can re-check: a registry
    answered 404, a token matched its provider's published format. HEURISTIC means a
    pattern fired. EXTERNAL_ADVISORY means another tool said so (SARIF import) and it
    can never block, because we cannot re-check someone else's proof.
    """
    PROVEN = "PROVEN"
    HEURISTIC = "HEURISTIC"
    EXTERNAL_ADVISORY = "EXTERNAL_ADVISORY"


class EvidenceStrength(str, Enum):
    """What kind of support backs the finding, independent of its tier."""
    DIRECT = "DIRECT"              # the authority itself was observed (404, 200, file span)
    CORROBORATED = "CORROBORATED"  # two independent sources agree
    HEURISTIC = "HEURISTIC"        # a pattern fired
    INSUFFICIENT = "INSUFFICIENT"


class VerificationState(str, Enum):
    """Whether the claim was actually verified against its authority."""
    VERIFIED = "VERIFIED"
    CONTRADICTED = "CONTRADICTED"
    INCONCLUSIVE = "INCONCLUSIVE"
    NOT_RUN = "NOT_RUN"


class IntroducedState(str, Enum):
    """Did this change bring the problem, or did it already exist?

    Always UNKNOWN unless a caller with a base revision says otherwise; inferring
    INTRODUCED from a whole-repo scan would claim something the scan cannot see.
    """
    INTRODUCED = "INTRODUCED"
    WORSENED = "WORSENED"
    UNCHANGED = "UNCHANGED"
    RESOLVED = "RESOLVED"
    UNKNOWN = "UNKNOWN"


class RemediationTier(str, Enum):
    """The five-rung remediation ladder.

    Only VALIDATED_PATCH may be offered as a one-click suggestion: the patch was
    applied in isolation, re-parsed, and the detector re-run on the result.
    """
    NONE = "NONE"
    GUIDANCE = "GUIDANCE"
    DETERMINISTIC_PATCH = "DETERMINISTIC_PATCH"
    VALIDATED_PATCH = "VALIDATED_PATCH"
    HUMAN_APPROVED = "HUMAN_APPROVED"


@dataclass(frozen=True)
class Witness:
    """A machine-checkable reason to believe the finding — not prose.

    ``authority`` is WHERE the fact was read (a URL, a file:line, a registry name);
    ``observed`` is WHAT it said ("404", "version 2.31.0 is not in the surface").
    A finding with no witness can never be PROVEN and can never block.
    """
    kind: str          # registry | osv | source_span | package_manifest | lockfile | action_ref | oci_ref | wheel_signature
    authority: str
    observed: str
    digest: str = ""   # sha256 of the artefact the claim rests on, when it has content


@dataclass(frozen=True)
class CoverageIssue:
    """A precise reason an analyzer could not answer part of its domain.

    This is NOT a finding: an outage must not look like a vulnerability or a license.
    The runner turns it into PARTIAL coverage, so zero findings plus an unresolved
    provider becomes UNVERIFIED rather than CLEAN.
    """

    code: str
    detail: str
    affected: Tuple[str, ...] = ()


def report_coverage_issue(
    repo_context: Dict[str, Any],
    code: str,
    detail: str,
    affected: Tuple[str, ...] = (),
) -> None:
    """Record an analyzer coverage issue in the runner-owned sink, when present."""
    sink = repo_context.get("coverage_issues")
    if isinstance(sink, list):
        sink.append(CoverageIssue(code=code, detail=detail, affected=affected))


@dataclass
class Evidence:
    """Evidence for a finding."""
    snippet: str
    context_before: List[str] = field(default_factory=list)
    context_after: List[str] = field(default_factory=list)


@dataclass
class Advisory:
    """A published advisory backing a finding — an identifier plus where to read it.

    Advisory links used to be interpolated into the free-text ``fix_suggestion``, which
    made them unlinkable, unsortable and impossible to render as a proper reference.
    """
    id: str
    url: str


# How a finding can be remediated. "patch" is reserved for a replacement derived
# mechanically from an authoritative source (an OSV/Trivy fixed version, a Semgrep
# autofix) — never for something inferred. Anything else is "guidance": prose only.
REMEDIATION_PATCH = "patch"
REMEDIATION_GUIDANCE = "guidance"


@dataclass
class Remediation:
    """A proposed fix, and an honest statement of where it came from.

    ``kind == "patch"`` promises the replacement is machine-derived and safe to apply
    verbatim; that is what allows it to be offered as a one-click GitHub suggestion. A
    fabricated patch would be worse than no patch at all, so a finding with no
    authoritative fix gets ``kind == "guidance"`` and no replacement text.
    """
    kind: str
    text: str
    suggested_replacement: Optional[str] = None
    # Free-form note on provenance, e.g. "OSV reports 2.31.0 as the first patched
    # release" — so a reader can check the claim rather than trust it.
    basis: str = ""

    @property
    def is_applicable(self) -> bool:
        """True when there is a concrete replacement a reviewer could commit."""
        return self.kind == REMEDIATION_PATCH and bool(self.suggested_replacement)


@dataclass
class Finding:
    """A single finding (the universal currency).

    Attributes:
        category: e.g., "dependency", "secret", "sast", "placeholder", "license", "vulnerability".
        confidence: CERTAIN, HIGH, or MEDIUM.
        block_eligible: True if this finding can trigger a block (under user control).
        file_path: File where finding was detected.
        line_start: Starting line number.
        line_end: Ending line number.
        message: Human-readable description.
        evidence: Code evidence + context.
        tool: Tool that produced this (e.g., "gitleaks", "semgrep", "trivy").
        fix_suggestion: Optional fix (for advisories).
        rule_id: Stable rule ID (e.g., "SQG001").
    """
    category: str
    confidence: Confidence
    block_eligible: bool
    file_path: str
    line_start: int
    line_end: int
    message: str
    evidence: Evidence
    tool: str
    rule_id: str
    fix_suggestion: Optional[str] = None
    analyzer_version: str = "0.1"
    # Version of the detection logic for this specific rule. Bumped when a rule's
    # patterns or thresholds change, so a report states which revision of the rule
    # produced the finding and a result from an older scan stays interpretable.
    rule_version: str = RULE_VERSION
    tool_version: str = ""
    evidence_hash: str = ""
    # --- review-grade detail. Every field below is populated ONLY from a source that
    # actually states it; an empty list means "not known", never "none apply". -------
    # CWE identifiers, e.g. ["CWE-78"]. Set where the detection itself defines the
    # weakness class (a shell=True call IS command injection), or where a tool says so.
    cwe: List[str] = field(default_factory=list)
    # Published advisories (CVE/GHSA/OSV) with links.
    advisories: List[Advisory] = field(default_factory=list)
    # Severity as reported by the SOURCE, not computed by us. None when nothing
    # authoritative said one — inventing a severity would make the report less true.
    severity: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    # Versions the source names as fixed, which is what makes a patch derivable.
    fix_versions: List[str] = field(default_factory=list)
    remediation: Optional[Remediation] = None
    # Documentation for the rule itself.
    rule_url: str = ""
    # Content-derived identity, stable across scans and across line moves. Used to
    # group duplicates and to avoid re-posting the same PR comment.
    fingerprint: str = ""
    # --- the 6-axis schema (RULE_VERSION 3.0). Orthogonal on purpose: what the claim
    # rests on (tier/evidence), whether it was checked (verification), whether this
    # change caused it (introduced), and what analysis produced it (context_engine).
    tier: VerificationTier = VerificationTier.HEURISTIC
    evidence_strength: EvidenceStrength = EvidenceStrength.HEURISTIC
    verification_state: VerificationState = VerificationState.NOT_RUN
    introduced_state: IntroducedState = IntroducedState.UNKNOWN
    # The substrate that produced the claim: "ast_or_manifest_parser", "token_format",
    # "wheel_ast", "sarif_external", or "" when the rule did not say. Only a substrate
    # that reads structure (never a bare diff regex) may reach PROVEN.
    context_engine: str = ""
    witness: Optional[Witness] = None
    # Reasons the claim might not hold, and things it does not cover. Empty means
    # "none stated", never "none exist".
    counterevidence: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)
    # Which engine produced it: "sqg" for the built-in rules, otherwise a SARIF tool name.
    source_engine: str = "sqg"
    # Per-OCCURRENCE identity (fingerprint + position). Two identical snippets on ten
    # lines share a fingerprint — deliberately, so a PR comment is not re-posted — but
    # they must never share a UI card (scan #42: 7 cards, one line).
    occurrence_id: str = ""
    # Root-cause grouping key, locale-normalized by app.grouping when groups are built.
    group_key: str = ""
    # The input SHAPE this decision was made on (e.g. "cargo_workspace_inherited",
    # "npm_semver", "requirements_pin"). Calibration is stratified by it because a
    # rule can be precise on one shape and useless on another. "" means the rule did
    # not classify it; calibration then falls back to that rule's pooled record.
    input_class: str = ""


def compute_fingerprint(finding: "Finding") -> str:
    """Stable identity for a finding, from its content rather than its position.

    Line numbers are excluded deliberately: inserting an import above a vulnerable call
    must not turn one finding into a "new" one, or every unrelated edit would re-post the
    same PR comment. Identity is (rule, file, the matched text), with whitespace
    collapsed so reindentation is not a change either.
    """
    snippet = " ".join((finding.evidence.snippet or "").split())
    basis = "\x00".join((finding.rule_id, finding.file_path, snippet))
    return hashlib.sha256(basis.encode("utf-8", errors="replace")).hexdigest()[:16]


def finalize(findings: List["Finding"]) -> List["Finding"]:
    """Fill in derived fields every finding must carry before it is reported.

    Analyzers stay focused on detection; anything mechanically derivable is computed in
    one place so no rule can forget it and no two rules can disagree on how.

    Redaction happens FIRST: every human/source string is sanitized before either the
    fingerprint or evidence hash is computed, so a raw credential is never hashed or
    carried into a downstream sink. See app.redaction (CR-HARDENING finding 7).
    """
    for finding in findings:
        redact_finding(finding)
        # Always recompute after redaction: a fingerprint/hash minted from raw source
        # must never become a persisted derivative of the credential.
        finding.fingerprint = compute_fingerprint(finding)
        finding.occurrence_id = compute_occurrence_id(finding)
        snippet = (finding.evidence.snippet or "").encode("utf-8", errors="replace")
        finding.evidence_hash = hashlib.sha256(snippet).hexdigest()[:16]
        _derive_axes(finding)
    return findings


# Substrates that may reach PROVEN. All of them read STRUCTURE — a manifest parser, a
# wheel's own symbol table, or a provider token's published format. A bare diff regex
# is deliberately absent: it is the "inference, not parsing" defect that made scan #42
# wrong, and no amount of confidence makes an inference checkable.
PROVABLE_CONTEXT_ENGINES = frozenset(
    {"ast_or_manifest_parser", "wheel_ast", "token_format"}
)


def _derive_axes(finding: "Finding") -> None:
    """Fill the 6-axis fields from what the finding actually carries.

    Derived in ONE place, from properties, so no rule can forget a field and no
    hand-kept per-rule list can drift (Kee Gate D). The invariant that matters:
    **PROVEN requires a witness.** A finding whose detector is certain but which
    cannot show a third party what it observed stays HEURISTIC and cannot block.
    """
    if finding.source_engine != "sqg":
        finding.tier = VerificationTier.EXTERNAL_ADVISORY
        finding.evidence_strength = EvidenceStrength.INSUFFICIENT
        return
    if finding.context_engine not in PROVABLE_CONTEXT_ENGINES:
        finding.tier = VerificationTier.HEURISTIC
        finding.evidence_strength = EvidenceStrength.HEURISTIC
        return
    if finding.witness is not None:
        finding.tier = VerificationTier.PROVEN
        finding.evidence_strength = EvidenceStrength.DIRECT
        finding.verification_state = (
            finding.verification_state
            if finding.verification_state is not VerificationState.NOT_RUN
            else VerificationState.VERIFIED
        )
        return
    finding.tier = VerificationTier.HEURISTIC
    finding.evidence_strength = EvidenceStrength.HEURISTIC


def compute_occurrence_id(finding: "Finding") -> str:
    """Per-occurrence identity: the fingerprint plus where it is.

    The fingerprint is deliberately line-independent (so a moved line is not a new
    PR comment). That makes it WRONG as a UI key: seven identical snippets on seven
    lines share one fingerprint, and scan #42's dashboard rendered seven identical
    cards for line 2227. Identity is fingerprint + file + line.
    """
    basis = f"{finding.fingerprint}:{finding.file_path}:{finding.line_start}"
    return hashlib.sha256(basis.encode("utf-8", errors="replace")).hexdigest()[:16]
