"""SARIF 2.1.0 is a control plane, not a second opinion.

Two hard rules, both pinned here:

1. **Our export is schema-valid** — validated against the OASIS schema vendored at
   ``app/_schemas/sarif-2.1.0.json`` (retrieved 2026-12-03), not against a shape we
   invented and then asserted.
2. **Their import can never become our proof.** A SARIF result — even one that claims
   ``level: error`` and even one that spoofs a native rule id — lands in the
   ``EXTERNAL_ADVISORY`` lane, where ``app.calibration.is_block_eligible`` refuses it
   because ``source_engine != "sqg"``. The positive control below proves that refusal
   is doing work: the same corpus, a native witnessed finding, same ledger, BLOCKS.

The exporter's ``fixes`` array is emitted ONLY for a machine-derived patch
(``Remediation.is_applicable``). ``fix_suggestion`` is detector prose; putting it in
``fixes`` would make GitHub offer a one-click commit for something nobody validated.

Sabotage probes (run 2026-12-03, each mutation re-grepped before believing the red):
  (a) delete ``source_engine == "sqg"`` from ``calibration.is_block_eligible`` ->
      test_an_imported_finding_fails_the_source_engine_condition_itself goes RED;
  (b) emit ``fixes`` whenever ``fix_suggestion`` is set ->
      test_only_a_machine_derived_patch_becomes_a_sarif_fix goes RED;
  (c) key ``checks.dedupe_findings`` without ``source_engine`` ->
      test_a_spoofed_external_rule_id_cannot_displace_a_native_finding goes RED.
"""

import json
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

from app.analyzers.base import (
    RULE_VERSION,
    Confidence,
    Evidence,
    Finding,
    Remediation,
    VerificationTier,
    Witness,
    finalize,
)
from app.calibration import CalibrationConfig, CalibrationLedger, is_block_eligible
from app.checks import apply_block_eligibility, dedupe_findings
from app.coverage import CAPABILITIES, RAN, RuleCoverage, summarize
from app.gate import GateInput, PolicyProfile, Verdict, decide
from app.scan import finding_from_dict, finding_to_dict
from app.sarif import SARIF_SCHEMA_URI, build_sarif, import_sarif, merge_external_findings

_SCHEMA_PATH = Path(__file__).resolve().parents[1] / "app" / "_schemas" / "sarif-2.1.0.json"


def _schema() -> dict:
    with _SCHEMA_PATH.open(encoding="utf-8") as handle:
        return json.load(handle)


def _finding(**overrides) -> Finding:
    defaults = dict(
        category="dependency",
        confidence=Confidence.CERTAIN,
        block_eligible=False,
        file_path="requirements.txt",
        line_start=3,
        line_end=3,
        message="package does not exist",
        evidence=Evidence(snippet="fake-pkg==1.0"),
        tool="registry:pypi",
        rule_id="SQG001",
        context_engine="ast_or_manifest_parser",
        witness=Witness(kind="registry", authority="https://pypi.org/pypi/fake-pkg/json",
                        observed="404"),
    )
    defaults.update(overrides)
    return Finding(**defaults)


def _result(*findings: Finding, coverage: dict | None = None, unexamined: int = 0) -> dict:
    return {
        "findings": [finding_to_dict(f) for f in finalize(list(findings))],
        "coverage": coverage if coverage is not None else _all_ran(),
        "analytics": {"unexamined_files": unexamined, "truncated": False},
        "unexamined_files": unexamined,
        "engine_versions": {"sqg-core": RULE_VERSION},
        "duration_ms": 12,
    }


def _all_ran() -> dict:
    return summarize([RuleCoverage(rid, cap.title, RAN) for rid, cap in CAPABILITIES.items()])


def _sarif_doc(*results, tool: str = "gitleaks", version: str = "8.18.0") -> dict:
    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": tool, "version": version, "rules": []}},
            "results": list(results),
        }],
    }


def _sarif_result(**overrides) -> dict:
    defaults = {
        "ruleId": "aws-access-token",
        "level": "error",
        "message": {"text": "AWS access key"},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "src/config.py"},
            "region": {"startLine": 12, "endLine": 12},
        }}],
    }
    defaults.update(overrides)
    return defaults


# --- export ------------------------------------------------------------------------

def test_the_vendored_schema_is_the_oasis_one():
    doc = _schema()
    assert doc["title"].startswith("Static Analysis Results Format (SARIF) Version 2.1.0")
    assert "$schema" in doc


def test_export_is_valid_against_the_vendored_schema():
    result = _result(
        _finding(),
        _finding(rule_id="SQG003", category="placeholder", confidence=Confidence.MEDIUM,
                 context_engine="", witness=None, file_path="app.py", line_start=7),
    )
    sarif = build_sarif(result)
    Draft7Validator(_schema()).validate(sarif)


def test_export_carries_tier_witness_and_fingerprint():
    finding = finalize([_finding()])[0]
    sarif = build_sarif(_result(finding))
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "sqg"
    assert run["tool"]["driver"]["rules"][0]["id"] == "SQG001"

    row = run["results"][0]
    assert row["properties"]["sqgTier"] == "PROVEN"
    assert row["properties"]["sqgConfidence"] == "CERTAIN"
    assert row["properties"]["sqgEvidenceStrength"] == "DIRECT"
    assert row["properties"]["witness"]["kind"] == "registry"
    assert row["partialFingerprints"]["sqgFingerprint/v1"] == finding.fingerprint


def test_a_heuristic_is_never_exported_as_an_error():
    heuristic = finalize([_finding(witness=None, context_engine="")])[0]
    sarif = build_sarif(_result(heuristic))
    assert sarif["runs"][0]["results"][0]["level"] == "warning"


def test_only_a_machine_derived_patch_becomes_a_sarif_fix():
    patch = _finding(
        rule_id="SQG009",
        category="simplify",
        message="rewrite available",
        remediation=Remediation(
            kind="patch", text="simplify",
            suggested_replacement="value = 1\n", basis="ast.unparse",
        ),
    )
    prose = _finding(
        rule_id="SQG001",
        message="remove the dependency",
        fix_suggestion="Remove 'fake-pkg' from requirements.txt",
    )
    sarif = build_sarif(_result(patch, prose))
    rows = {r["ruleId"]: r for r in sarif["runs"][0]["results"]}
    assert "fixes" in rows["SQG009"]
    assert rows["SQG009"]["fixes"][0]["artifactChanges"][0]["replacements"][0][
        "insertedContent"]["text"] == "value = 1\n"
    assert "fixes" not in rows["SQG001"], (
        "fix_suggestion is prose; GitHub renders fixes as one-click commits"
    )


def test_unexamined_files_and_incomplete_checks_reach_the_invocation():
    coverage = summarize([
        RuleCoverage(rid, cap.title, "timed_out" if rid == "SQG004" else RAN)
        for rid, cap in CAPABILITIES.items()
    ])
    sarif = build_sarif(_result(coverage=coverage, unexamined=17))
    invocation = sarif["runs"][0]["invocations"][0]
    assert invocation["executionSuccessful"] is False
    text = " ".join(n["message"]["text"] for n in invocation["toolExecutionNotifications"])
    assert "17" in text and "SQG004" in text


def test_the_exported_document_declares_the_sarif_version_and_schema():
    sarif = build_sarif(_result(_finding()))
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"] == SARIF_SCHEMA_URI


def test_a_result_with_an_imported_finding_still_validates():
    """The lane round-trips: what we import, we can export, and it stays valid."""
    imported = finalize(import_sarif(_sarif_doc(_sarif_result())))
    result = _result(_finding())
    result["external_findings"] = [finding_to_dict(f) for f in imported]
    sarif = build_sarif(result)
    Draft7Validator(_schema()).validate(sarif)

    run = sarif["runs"][0]
    rule_ids = [rule["id"] for rule in run["tool"]["driver"]["rules"]]
    assert any("aws-access-token" in rule_id for rule_id in rule_ids)
    levels = {row["properties"]["sqgTier"]: row["level"] for row in run["results"]}
    assert levels["EXTERNAL_ADVISORY"] == "note"


# --- import ------------------------------------------------------------------------

def test_a_document_naming_itself_sqg_stays_in_the_external_lane():
    """A tool may call itself anything, including our name.

    Without the import prefix, `source_engine == "sqg"` put the finding in the native
    lane: the CLI's JSON and the re-exported SARIF then said our engine made a claim
    it never saw (independent review, 2026-12-03).
    """
    imported = import_sarif(_sarif_doc(_sarif_result(), tool="sqg"))
    assert imported[0].source_engine != "sqg"
    assert imported[0].tier is VerificationTier.EXTERNAL_ADVISORY

    result = _result()
    result["findings"] = []
    result["external_findings"] = [finding_to_dict(f) for f in imported]
    from app.cli import gate_result

    gate_result(
        result, profile=PolicyProfile.PR_ADVISORY,
        calibration=CalibrationConfig(), ledger=CalibrationLedger(),
    )
    assert result["findings"] == [], "a self-named document must not enter the native lane"
    assert result["external_findings"], "it must still be reported, as external"


def test_a_deserialized_row_with_no_source_engine_is_not_native():
    """An empty engine is unknown, not ours — fail-safe is the external lane."""
    payload = finding_to_dict(finalize([_finding()])[0])
    payload.pop("source_engine")
    assert finding_from_dict(payload).source_engine == "unknown"


def test_import_maps_an_external_result_to_external_advisory():
    findings = import_sarif(_sarif_doc(_sarif_result()))
    assert len(findings) == 1
    f = findings[0]
    assert f.tier is VerificationTier.EXTERNAL_ADVISORY
    assert f.source_engine == "sarif:gitleaks", (
        "the prefix makes the external lane unforgeable by the document's own name"
    )
    assert f.tool == "gitleaks"
    assert f.tool_version == "8.18.0"
    assert f.confidence is Confidence.HIGH
    assert f.block_eligible is False
    assert f.file_path == "src/config.py"
    assert f.line_start == 12
    assert f.rule_id != "SQG002" and "aws-access-token" in f.rule_id


@pytest.mark.parametrize("document", [
    None,
    {},
    {"version": "2.0.0", "runs": []},
    {"version": "2.1.0"},
    {"version": "2.1.0", "runs": "not-a-list"},
])
def test_import_rejects_a_document_that_is_not_sarif_2_1_0(document):
    with pytest.raises(ValueError):
        import_sarif(document)


def test_suppressed_and_passing_results_are_not_findings():
    doc = _sarif_doc(
        _sarif_result(suppressions=[{"kind": "inSource"}]),
        _sarif_result(ruleId="passing", kind="pass"),
        _sarif_result(ruleId="not-applicable", kind="notApplicable"),
        _sarif_result(ruleId="silenced", level="none"),
    )
    assert import_sarif(doc) == []


def test_import_survives_a_result_without_a_location():
    doc = _sarif_doc(_sarif_result(locations=[]))
    finding = import_sarif(doc)[0]
    assert finding.file_path == "(no location)"


def test_a_spoofed_external_rule_id_cannot_displace_a_native_finding():
    """Dedupe keys on (source_engine, file, line, rule) — not rule alone.

    The importer namespaces rule ids, so this simulates a caller that bypassed that
    namespacing (or a future lane that deliberately reuses a native id). The native
    finding is MEDIUM and the external one HIGH, so a rule-only key would let the
    imported claim *replace* ours — the exact contamination this key prevents.
    """
    native = finalize([_finding(rule_id="SQG002", category="secret",
                                confidence=Confidence.MEDIUM,
                                file_path="src/config.py", line_start=12)])[0]
    external = import_sarif(_sarif_doc(_sarif_result(ruleId="SQG002")))
    external[0].rule_id = "SQG002"  # bypass the importer's namespacing
    merged = dedupe_findings([native] + external)
    assert native in merged, (
        "a SARIF document naming SQG002 must not be able to delete our own finding"
    )
    assert external[0] in merged


def test_merge_drops_only_an_overlapping_unproven_native_heuristic():
    heuristic = finalize([_finding(rule_id="SQG006", category="sast",
                                   context_engine="", witness=None,
                                   file_path="src/config.py", line_start=12)])[0]
    proven = finalize([_finding(rule_id="SQG002", category="secret",
                                context_engine="token_format",
                                file_path="src/config.py", line_start=12)])[0]
    external = import_sarif(_sarif_doc(_sarif_result()))

    merged = merge_external_findings([heuristic, proven], external)
    assert heuristic not in merged, "the external tool already reported this line"
    assert proven in merged, "a witnessed finding is never dropped for an advisory"
    assert external[0] in merged


# --- the gate ----------------------------------------------------------------------

def _ledger_for(rule_id: str) -> CalibrationLedger:
    return CalibrationLedger.from_metrics({
        "strata": [{"rule_id": rule_id, "input_class": "*", "tp": 73, "fp": 0}]
    })


def test_an_external_sarif_error_cannot_block():
    """`error` is the external tool's severity, not our proof."""
    external = apply_block_eligibility(finalize(import_sarif(_sarif_doc(_sarif_result()))))
    idents = {f.rule_id for f in external}
    inp = GateInput(
        findings=external,
        coverage=_all_ran(),
        block_mode=True,
        blocked_rules=idents,          # even if the owner blocks this exact id
        profile=PolicyProfile.STRICT_CI,
        ledger=_ledger_for(next(iter(idents))),
    )
    assert decide(inp) is Verdict.FLAGGED


def test_an_imported_finding_fails_the_source_engine_condition_itself():
    """The last line of defence, tested with every OTHER condition satisfied.

    An external finding is first kept out by its tier, then by its missing witness.
    This test hands it a PROVEN tier, a witness and a provable context engine — i.e.
    everything except its origin — so the only condition that can reject it is
    ``source_engine == "sqg"``. That is the line a SARIF importer must never cross.
    """
    imported = import_sarif(_sarif_doc(_sarif_result(ruleId="SQG002")))[0]
    imported.tier = VerificationTier.PROVEN
    imported.context_engine = "token_format"
    imported.witness = Witness(kind="token_format", authority="aws", observed="AKIA...")
    # Reuse a native id so a coverage row exists for it: every other condition must
    # be satisfiable, leaving source_engine as the only possible rejection.
    imported.rule_id = "SQG004"
    assert is_block_eligible(
        imported,
        coverage=_all_ran(),
        cfg=CalibrationConfig(),
        ledger=_ledger_for(imported.rule_id),
    ) is False


def test_the_positive_control_a_native_witnessed_finding_does_block():
    native = apply_block_eligibility(finalize([_finding(
        rule_id="SQG002", category="secret", context_engine="token_format",
        witness=Witness(kind="token_format", authority="aws",
                        observed="AKIAIOSFODNN7EXAMPLE"),
    )]))
    inp = GateInput(
        findings=native,
        coverage=_all_ran(),
        block_mode=True,
        blocked_rules={"SQG002"},
        profile=PolicyProfile.STRICT_CI,
        ledger=_ledger_for("SQG002"),
    )
    assert decide(inp) is Verdict.BLOCKED


def test_the_same_native_finding_without_the_ledger_is_only_flagged():
    native = apply_block_eligibility(finalize([_finding(
        rule_id="SQG002", category="secret", context_engine="token_format",
        witness=Witness(kind="token_format", authority="aws",
                        observed="AKIAIOSFODNN7EXAMPLE"),
    )]))
    inp = GateInput(
        findings=native,
        coverage=_all_ran(),
        block_mode=True,
        blocked_rules={"SQG002"},
        profile=PolicyProfile.STRICT_CI,
        ledger=CalibrationLedger(),
    )
    assert decide(inp) is Verdict.FLAGGED
