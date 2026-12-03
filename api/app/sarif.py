"""SARIF 2.1.0 export and import — one control plane, two lanes.

Export turns a scan result into a SARIF 2.1.0 document that any code-scanning
consumer (GitHub, an IDE, a SIEM) can read. The SQG-specific axes ride along in
``properties`` so a consumer never has to infer them from the SARIF ``level``:
``sqgTier`` is the claim's strength, ``witness`` is the thing a reader can re-open,
``sqgBlockEligible`` is what our own gate concluded. ``fixes`` is emitted ONLY for a
machine-derived patch (``Remediation.is_applicable``); ``fix_suggestion`` is detector
prose and putting it in ``fixes`` would offer a one-click commit for something nobody
validated.

Import is deliberately one-way and quarantined. A SARIF result is another tool's
claim, which we cannot re-check, so every imported finding is
``EXTERNAL_ADVISORY`` with ``source_engine=<tool>``. That is enforced structurally in
two places: ``analyzers.base._derive_axes`` (source_engine != "sqg" -> advisory) and
``calibration.is_block_eligible`` (requires source_engine == "sqg"). Even a document
that says ``level: error`` and names a native rule id cannot block, and ``dedupe``
keys on ``source_engine`` so it cannot displace a native finding either.

The document shape is validated in tests against the OASIS schema vendored at
``app/_schemas/sarif-2.1.0.json`` (retrieved 2026-12-03 from
https://docs.oasis-open.org/sarif/sarif/v2.1.0/cs01/schemas/sarif-schema-2.1.0.json).
"""

import hashlib
import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence
from urllib.parse import quote, unquote, urlsplit

from app.analyzers.base import (
    Confidence,
    Evidence,
    EvidenceStrength,
    Finding,
    IntroducedState,
    VerificationState,
    VerificationTier,
)
from app.coverage import CAPABILITIES

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA_URI = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/cs01/schemas/sarif-schema-2.1.0.json"
)
# Every imported finding's source_engine carries this prefix. Without it a document
# whose driver calls itself "sqg" produced source_engine="sqg", which the lane split
# and `_derive_axes` treat as OUR OWN engine — provenance falsified in the JSON and
# SARIF we hand consumers (independent review, 2026-12-03).
SARIF_ENGINE_PREFIX = "sarif:"
DEFAULT_INFORMATION_URI = "https://github.com/HailLucifer666/AI-Slop-Quarantine-Guard"
RULES_DOCUMENT_URI = (
    "https://github.com/HailLucifer666/AI-Slop-Quarantine-Guard/blob/main/docs/CHECKS_CATALOG.md"
)

# SARIF's level is a rendering hint; our tier is the claim. The mapping is deliberately
# conservative in one direction: a heuristic can never become an `error`.
_LEVEL_BY_TIER = {
    VerificationTier.PROVEN.value: "error",
    VerificationTier.HEURISTIC.value: "warning",
    VerificationTier.EXTERNAL_ADVISORY.value: "note",
}

# A rule that did not reach a conclusion is a blind spot the document must state.
_GAP_STATUSES = frozenset({
    "partial", "not_run_unsupported", "not_run_engine_missing",
    "not_run_disabled", "errored", "timed_out",
})
_EXECUTION_FAILURES = frozenset({"errored", "timed_out"})

# Rules whose unproven output yields to an external tool that reports the same line.
# Both are pattern matchers an external scanner re-checks with its own engine; keeping
# both would double-list one observation. A witnessed (PROVEN) finding is never dropped.
_EXTERNAL_OVERLAP_RULES = frozenset({"SQG002", "SQG006"})

_CWE_TAG = re.compile(r"cwe[-/ ]?(\d{1,4})", re.IGNORECASE)


class SarifError(ValueError):
    """The document is not the SARIF 2.1.0 we know how to read."""


def _tool_version() -> str:
    try:
        from importlib.metadata import version

        return version("ai-slop-quarantine-guard-api")
    except Exception:  # noqa: BLE001 — provenance must not break an export
        return "0.0.0+unknown"


def _uri(path: str) -> str:
    """Repo-relative path as a URI reference (spaces and ``#`` encoded)."""
    return quote((path or "(no location)").replace("\\", "/"), safe="/")


def _level(finding: Mapping[str, Any]) -> str:
    tier = finding.get("tier") or VerificationTier.HEURISTIC.value
    return _LEVEL_BY_TIER.get(str(tier), "warning")


def _fingerprint_value(finding: Mapping[str, Any]) -> str:
    value = finding.get("fingerprint") or finding.get("occurrence_id") or ""
    if value:
        return str(value)
    # A consumer requires something stable and non-empty. Deriving it from the same
    # identity fields keeps it reproducible without inventing a claim.
    basis = f"{finding.get('rule_id')}:{finding.get('file_path')}:{finding.get('line_start')}"
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]


def _rule_descriptor(rule_id: str, finding: Mapping[str, Any]) -> Dict[str, Any]:
    capability = CAPABILITIES.get(rule_id)
    title = capability.title if capability is not None else str(finding.get("message") or rule_id)
    descriptor: Dict[str, Any] = {
        "id": rule_id,
        "name": rule_id,
        "shortDescription": {"text": title[:200]},
        "defaultConfiguration": {"level": _level(finding)},
        "properties": {
            "category": finding.get("category") or "unknown",
            "ruleVersion": finding.get("rule_version") or "",
        },
    }
    if capability is not None:
        descriptor["helpUri"] = f"{RULES_DOCUMENT_URI}#{rule_id.lower()}"
    return descriptor


def _result_row(finding: Mapping[str, Any], rule_index: int) -> Dict[str, Any]:
    line_start = max(1, int(finding.get("line_start") or 1))
    line_end = max(line_start, int(finding.get("line_end") or line_start))
    row: Dict[str, Any] = {
        "ruleId": finding.get("rule_id") or "unknown",
        "ruleIndex": rule_index,
        "level": _level(finding),
        "message": {"text": str(finding.get("message") or "(no message)")},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": _uri(str(finding.get("file_path") or ""))},
                "region": {"startLine": line_start, "endLine": line_end},
            }
        }],
        "partialFingerprints": {"sqgFingerprint/v1": _fingerprint_value(finding)},
        "properties": {
            "sqgTier": finding.get("tier") or VerificationTier.HEURISTIC.value,
            "sqgConfidence": finding.get("confidence") or "",
            "sqgEvidenceStrength": finding.get("evidence_strength") or "",
            "sqgVerificationState": finding.get("verification_state") or "",
            "sqgIntroducedState": finding.get("introduced_state") or "",
            "sqgContextEngine": finding.get("context_engine") or "",
            "sqgSourceEngine": finding.get("source_engine") or "sqg",
            "sqgOccurrenceId": finding.get("occurrence_id") or "",
            "sqgInputClass": finding.get("input_class") or "",
            "sqgBlockEligible": bool(finding.get("block_eligible")),
        },
    }
    witness = finding.get("witness")
    if isinstance(witness, Mapping):
        row["properties"]["witness"] = {
            "kind": witness.get("kind") or "",
            "authority": witness.get("authority") or "",
            "observed": witness.get("observed") or "",
            "digest": witness.get("digest") or "",
        }
    cwe = [str(c) for c in (finding.get("cwe") or [])]
    if cwe:
        row["properties"]["cwe"] = cwe

    remediation = finding.get("remediation")
    if (
        isinstance(remediation, Mapping)
        and remediation.get("applicable")
        and remediation.get("kind") == "patch"
        and remediation.get("suggested_replacement")
    ):
        row["fixes"] = [{
            "description": {"text": str(remediation.get("text") or "Apply the validated patch")[:1000]},
            "artifactChanges": [{
                "artifactLocation": {"uri": _uri(str(finding.get("file_path") or ""))},
                "replacements": [{
                    "deletedRegion": {"startLine": line_start, "endLine": line_end},
                    "insertedContent": {"text": str(remediation["suggested_replacement"])},
                }],
            }],
        }]
    return row


def _notifications(result: Mapping[str, Any]) -> List[Dict[str, Any]]:
    notes: List[Dict[str, Any]] = []
    coverage = result.get("coverage") or {}
    for row in coverage.get("rules") or []:
        if not isinstance(row, Mapping):
            continue
        status = row.get("status")
        if status in _GAP_STATUSES:
            detail = row.get("detail") or status
            notes.append({
                "level": "error" if status in _EXECUTION_FAILURES else "warning",
                "descriptor": {"id": str(row.get("rule_id") or "coverage")},
                "message": {"text": f"{row.get('rule_id')} {status}: {detail}"},
            })
    unexamined = result.get("unexamined_files")
    if unexamined is None:
        unexamined = (result.get("analytics") or {}).get("unexamined_files", 0)
    if unexamined:
        notes.append({
            "level": "warning",
            "descriptor": {"id": "unexamined-files"},
            "message": {"text": (
                f"{unexamined} eligible file(s) were not read. Anything they contain is "
                "UNKNOWN, not absent."
            )},
        })
    if (result.get("analytics") or {}).get("truncated"):
        notes.append({
            "level": "warning",
            "descriptor": {"id": "truncated"},
            "message": {"text": "The memory budget stopped ingest before the whole tree was read."},
        })
    return notes


def build_sarif(
    result: Mapping[str, Any],
    *,
    information_uri: str = DEFAULT_INFORMATION_URI,
    tool_version: Optional[str] = None,
) -> Dict[str, Any]:
    """Render a scan/PR result (native + imported findings) as SARIF 2.1.0."""
    findings: List[Mapping[str, Any]] = list(result.get("findings") or [])
    findings += list(result.get("external_findings") or [])

    rules: List[Dict[str, Any]] = []
    index_by_rule: Dict[str, int] = {}
    rows: List[Dict[str, Any]] = []
    for finding in findings:
        if not isinstance(finding, Mapping):
            continue
        rule_id = str(finding.get("rule_id") or "unknown")
        if rule_id not in index_by_rule:
            index_by_rule[rule_id] = len(rules)
            rules.append(_rule_descriptor(rule_id, finding))
        rows.append(_result_row(finding, index_by_rule[rule_id]))

    coverage = result.get("coverage") or {}
    statuses = [
        row.get("status")
        for row in (coverage.get("rules") or [])
        if isinstance(row, Mapping)
    ]
    execution_successful = not any(status in _EXECUTION_FAILURES for status in statuses)

    driver: Dict[str, Any] = {
        "name": "sqg",
        "fullName": "AI Slop Quarantine Guard",
        "informationUri": information_uri,
        "version": tool_version or _tool_version(),
        "rules": rules,
    }
    run: Dict[str, Any] = {
        "tool": {"driver": driver},
        "invocations": [{
            "executionSuccessful": execution_successful,
            "toolExecutionNotifications": _notifications(result),
        }],
        "results": rows,
        "properties": {
            "sqgRulesVersion": (result.get("engine_versions") or {}).get("sqg-core", ""),
            "sqgCoverage": {
                "fullyCovered": bool(coverage.get("fully_covered")),
                "rulesRan": coverage.get("rules_ran"),
                "rulesApplicable": coverage.get("rules_applicable"),
                "unexaminedFiles": result.get("unexamined_files", 0),
            },
        },
    }
    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [run],
    }


# --- import ------------------------------------------------------------------------

_LEVEL_TO_CONFIDENCE = {
    "error": Confidence.HIGH,
    "warning": Confidence.MEDIUM,
    "note": Confidence.MEDIUM,
}


def _external_path(uri: str) -> str:
    """A SARIF artifact URI as a repository-relative path."""
    if not uri:
        return "(no location)"
    parsed = urlsplit(uri)
    if parsed.scheme == "file":
        path = unquote(parsed.path)
        if re.match(r"^/[A-Za-z]:", path):  # Windows file:///C:/...
            path = path[1:]
        return path.replace("\\", "/")
    if parsed.scheme:
        return uri
    return unquote(uri).replace("\\", "/")


def _external_cwe(*bags: Mapping[str, Any]) -> List[str]:
    found: List[str] = []
    for bag in bags:
        tags = bag.get("tags")
        if not isinstance(tags, list):
            continue
        for tag in tags:
            match = _CWE_TAG.search(str(tag))
            if match:
                label = f"CWE-{int(match.group(1)):03d}"
                if label not in found:
                    found.append(label)
    return found


def import_sarif(document: Any, *, default_tool: str = "external") -> List[Finding]:
    """Read a SARIF 2.1.0 document into quarantined advisory findings.

    Every result becomes ``EXTERNAL_ADVISORY`` with ``source_engine`` set to the
    producing tool. The rule id is namespaced with that tool so it can never collide
    with the native ``SQGnnn`` namespace. Malformed documents raise :class:`SarifError`
    (the CLI maps that to exit 3 — an ingest failure is operational, not a verdict).
    """
    if not isinstance(document, Mapping):
        raise SarifError("SARIF document must be a JSON object")
    if document.get("version") != SARIF_VERSION:
        raise SarifError(f"unsupported SARIF version: {document.get('version')!r}")
    runs = document.get("runs")
    if not isinstance(runs, list):
        raise SarifError("SARIF document has no 'runs' array")

    findings: List[Finding] = []
    for run_index, run in enumerate(runs):
        if not isinstance(run, Mapping):
            raise SarifError(f"run[{run_index}] is not an object")
        tool = run.get("tool")
        driver = tool.get("driver") if isinstance(tool, Mapping) else None
        if not isinstance(driver, Mapping) or not isinstance(driver.get("name"), str):
            raise SarifError(f"run[{run_index}] has no tool.driver.name")
        tool_name = driver["name"]
        tool_version = str(driver.get("version") or "")
        raw_rules = driver.get("rules")
        driver_rules: List[Any] = raw_rules if isinstance(raw_rules, list) else []

        results = run.get("results") or []
        if not isinstance(results, list):
            raise SarifError(f"run[{run_index}].results is not an array")
        for result in results:
            if not isinstance(result, Mapping):
                continue
            kind = result.get("kind")
            if kind in ("pass", "notApplicable"):
                continue
            if result.get("suppressions"):
                continue
            level = result.get("level")
            if level == "none":
                continue

            rule_id = result.get("ruleId")
            if not isinstance(rule_id, str) or not rule_id:
                index = result.get("ruleIndex")
                if isinstance(index, int) and 0 <= index < len(driver_rules):
                    candidate = driver_rules[index]
                    if isinstance(candidate, Mapping) and isinstance(candidate.get("id"), str):
                        rule_id = candidate["id"]
            rule_id = rule_id or "unknown"
            safe_tool = re.sub(r"\s+", "-", tool_name).strip() or default_tool
            namespaced = f"{safe_tool}:{rule_id}"
            # The prefix makes the external lane unforgeable by a document's own name.
            source_engine = f"{SARIF_ENGINE_PREFIX}{safe_tool}"

            message = result.get("message")
            text = ""
            if isinstance(message, Mapping):
                text = str(message.get("text") or message.get("markdown") or "")
            text = text or f"Imported {rule_id} result from {tool_name}"

            locations = result.get("locations") or []
            path = "(no location)"
            line_start = 1
            line_end = 1
            snippet = ""
            if isinstance(locations, list) and locations:
                physical = locations[0].get("physicalLocation") if isinstance(locations[0], Mapping) else None
                if isinstance(physical, Mapping):
                    artifact = physical.get("artifactLocation")
                    if isinstance(artifact, Mapping) and isinstance(artifact.get("uri"), str):
                        path = _external_path(artifact["uri"])
                    region = physical.get("region")
                    if isinstance(region, Mapping):
                        if isinstance(region.get("startLine"), int) and region["startLine"] > 0:
                            line_start = region["startLine"]
                        end = region.get("endLine")
                        line_end = end if isinstance(end, int) and end >= line_start else line_start
                        snip = region.get("snippet")
                        if isinstance(snip, Mapping) and isinstance(snip.get("text"), str):
                            snippet = snip["text"]

            rule_descriptor: Mapping[str, Any] = {}
            index = result.get("ruleIndex")
            if isinstance(index, int) and 0 <= index < len(driver_rules):
                candidate = driver_rules[index]
                if isinstance(candidate, Mapping):
                    rule_descriptor = candidate
            properties = result.get("properties")
            rule_props = rule_descriptor.get("properties")
            if not isinstance(rule_props, Mapping):
                rule_props = {}
            cwe = _external_cwe(
                properties if isinstance(properties, Mapping) else {},
                rule_props,
            )

            findings.append(Finding(
                category="external",
                confidence=_LEVEL_TO_CONFIDENCE.get(str(level), Confidence.MEDIUM),
                block_eligible=False,
                file_path=path,
                line_start=line_start,
                line_end=line_end,
                message=text[:2000],
                evidence=Evidence(snippet=snippet or " ".join(text.split())[:200]),
                tool=tool_name,
                tool_version=tool_version,
                rule_id=namespaced,
                rule_version=tool_version or "external",
                rule_url=str(rule_descriptor.get("helpUri") or ""),
                cwe=cwe,
                # Stated here AND re-derived in finalize; a consumer that forgets to
                # finalize still cannot mistake this for a proof.
                tier=VerificationTier.EXTERNAL_ADVISORY,
                evidence_strength=EvidenceStrength.INSUFFICIENT,
                verification_state=VerificationState.INCONCLUSIVE,
                introduced_state=IntroducedState.UNKNOWN,
                context_engine="sarif_external",
                source_engine=source_engine,
                limitations=[f"Imported from {tool_name}; SQG did not re-verify this claim."],
            ))
    return findings


def _overlaps(native: Finding, external: Finding) -> bool:
    if native.file_path != external.file_path:
        return False
    native_end = max(native.line_end, native.line_start)
    external_end = max(external.line_end, external.line_start)
    return native.line_start <= external_end and external.line_start <= native_end


def merge_external_findings(
    native: Iterable[Finding], external: Sequence[Finding]
) -> List[Finding]:
    """Combine native and imported findings, one observation per line.

    An external tool re-checking the same line already reported it, so an overlapping
    native *heuristic* from the two named pattern rules is dropped. This is the only
    dropping that happens: a native PROVEN finding is a witness and always survives,
    and nothing here changes a tier.
    """
    external_list = list(external)
    kept: List[Finding] = []
    for finding in native:
        if (
            finding.rule_id in _EXTERNAL_OVERLAP_RULES
            and finding.tier is VerificationTier.HEURISTIC
            and any(_overlaps(finding, ext) for ext in external_list)
        ):
            continue
        kept.append(finding)
    return kept + external_list
