"""Whole-repo scan orchestrator.

Runs the same analyzer set the PR gate uses, but over an entire codebase instead of a PR
diff. The trick: a synthetic all-added diff (every line counts as added) plus locally-injected
file readers, so the analyzers run unchanged. Returns findings, per-rule coverage, and
aggregated analytics for the dashboard.

Coverage is not decoration. A check that was skipped, timed out, or cannot read this
repository's languages produces zero findings, which is indistinguishable from a clean
pass unless it is recorded separately — see app.coverage.
"""

import asyncio
import logging
import time
from typing import Awaitable, Callable, Dict, List, Optional, Tuple

from app.analyzers.base import (
    REMEDIATION_GUIDANCE,
    RULE_VERSION,
    Advisory,
    Confidence,
    CoverageIssue,
    Evidence,
    EvidenceStrength,
    Finding,
    IntroducedState,
    Remediation,
    VerificationState,
    VerificationTier,
    Witness,
    finalize,
)
from app.analyzers.dependencies import check_dependencies
from app.analyzers.ast_ctx import BoundedAstCache
from app.analyzers.supply_chain import check_supply_chain
from app.analyzers.licenses import check_licenses
from app.analyzers.placeholders import check_placeholders
from app.analyzers.sast import check_sast
from app.analyzers.secrets import check_secrets
from app.analyzers.sdk_hallucinations import check_sdk_hallucinations
from app.analyzers.local_imports import check_local_imports
from app.analyzers.test_quality import check_test_quality
from app.analyzers.error_paths import check_error_paths
from app.analyzers.simplify import check_simplify
from app.analyzers.typosquat import check_typosquat
from app.analyzers.vulns import check_vulnerabilities
from app.cache import cached_existence, cached_license, cached_osv_batch, cached_registry_created
from app.checks import apply_block_eligibility, dedupe_findings
from app.config import settings
from app.coverage import (
    CAPABILITIES,
    ERRORED,
    NOT_APPLICABLE,
    NOT_RUN_DISABLED,
    TIMED_OUT,
    RuleCoverage,
    note_analyzer_issues,
    note_missing_engines,
    plan_rule,
    summarize,
    take_census,
)
from app.engines import probe_all_cached, rules_missing_an_engine
from app.gate import GateInput, decide
from app.grouping import group_findings, summarize_groups
from app.manifests import collect_workspace_names
from app.registries import check_action_ref, verify_oci_tag
from app.sdk_index import fetch_sdk_surface

logger = logging.getLogger("scan")

# Every injectable network boundary a scan accepts, with the live implementation it
# falls back to. One list, so "stub the network" has a complete, derived definition:
# `cli_scan --offline` builds its override dict FROM these names, and a caller that
# omits one gets the live client silently — which is how `--offline` still made
# HTTP calls in SQG007's registry-age check (2026-12-02).
BOUNDARY_DEFAULTS: Dict[str, Callable] = {
    "check_exists": cached_existence,
    "query_batch": cached_osv_batch,
    "fetch_license": cached_license,
    "created_fn": cached_registry_created,
    "verify_action_ref": check_action_ref,
    "verify_oci_tag": verify_oci_tag,
    # SQG011: an exact pin -> PyPI JSON -> digest-verified wheel -> symbol table.
    # Nothing in the wheel is imported or executed.
    "fetch_sdk_surface": fetch_sdk_surface,
}
NETWORK_BOUNDARIES: Tuple[str, ...] = tuple(BOUNDARY_DEFAULTS)

TOP_FILES = 10
# A single analyzer may never hang a whole scan: cap each at this wall-clock budget.
# On timeout it contributes no findings and the scan continues (fail-safe).
ANALYZER_BUDGET = 90.0

# Analyzers that are declared `async def` but contain ZERO await expressions: they are
# pure CPU work over the file map. A coroutine with no await runs start-to-finish in a
# single step, so asyncio.wait_for never reaches a suspension point at which to fire —
# the budget above was decorative for these, and the heartbeat task on the same loop was
# starved for the whole run (which is what would let store's 300s lease lapse and get a
# healthy scan reconciled to "failed"). Adding an await to any of them means removing it
# from this set in the same change.
#
# Note what protects this path now: the offload wrapper below, plus the adaptive rule
# budget (90s + 20ms per ingested file, overridable). The old fixed 50 MB ingest
# ceiling that used to bound these analyzers is gone — a large repository now reaches
# them with far more work, so do not delete this wrapper on the grounds that "it never
# times out anyway".
SYNC_RULES = frozenset(
    {"SQG002", "SQG003", "SQG006", "SQG012", "SQG013", "SQG014"}
)


async def _run_analyzer(rule_id: str, run: Callable, budget: float) -> List[Finding]:
    """Await one analyzer under `budget`, moving the CPU-bound ones off the event loop.

    The sync three are driven by asyncio.run inside a worker thread. That is safe only
    because they never await — an analyzer that did real I/O would be given a second,
    unrelated event loop, so adding an await to one of these means removing it from
    SYNC_RULES in the same change.

    A thread cannot be cancelled: on timeout we stop waiting and report TIMED_OUT, and
    the abandoned thread runs to completion in the background rather than being killed.
    That is the deliberate trade — a free event loop and an enforceable budget, at the
    cost of one lingering thread in a case that also means something is badly wrong.
    """
    if rule_id in SYNC_RULES:
        return await asyncio.wait_for(asyncio.to_thread(lambda: asyncio.run(run())), timeout=budget)
    return await asyncio.wait_for(run(), timeout=budget)


def _local_fetch_one(files: Dict[str, str]):
    """fetch_file(path) -> content  — the contract dependencies.py expects via repo_context."""
    async def fetch(path: str) -> Optional[str]:
        return files.get(path)
    return fetch


def _local_fetch_four(files: Dict[str, str]):
    """fetch_file(repo, path, ref, token) -> content — the kwarg vulns/licenses expect."""
    async def fetch(_repo: str, path: str, _ref: str, _token: str) -> Optional[str]:
        return files.get(path)
    return fetch


def finding_to_dict(f: Finding) -> dict:
    """Serialize a Finding for JSON (API + persistence).

    Provenance (which analyzer version, which tool version, the evidence hash) is part
    of the payload: a finding a user cannot trace back to the thing that produced it is
    a claim, not a result. These fields exist on the dataclass and were previously
    dropped here, so they never reached the dashboard or the PR.
    """
    return {
        "rule_id": f.rule_id,
        "category": f.category,
        "confidence": f.confidence.value,
        "block_eligible": f.block_eligible,
        "file_path": f.file_path,
        "line_start": f.line_start,
        "line_end": f.line_end,
        "message": f.message,
        "tool": f.tool,
        "fix_suggestion": f.fix_suggestion,
        "analyzer_version": f.analyzer_version,
        "rule_version": f.rule_version,
        "tool_version": f.tool_version,
        "evidence_hash": f.evidence_hash,
        "fingerprint": f.fingerprint,
        # 3.0 identity + axes. `fingerprint` stays line-independent (PR-comment
        # stability); `occurrence_id` is what a UI must key a card by.
        "occurrence_id": f.occurrence_id,
        "group_key": f.group_key,
        "input_class": f.input_class,
        "tier": f.tier.value,
        "evidence_strength": f.evidence_strength.value,
        "verification_state": f.verification_state.value,
        "introduced_state": f.introduced_state.value,
        "context_engine": f.context_engine,
        "source_engine": f.source_engine,
        "witness": (
            {
                "kind": f.witness.kind,
                "authority": f.witness.authority,
                "observed": f.witness.observed,
                "digest": f.witness.digest,
            }
            if f.witness is not None
            else None
        ),
        "counterevidence": list(f.counterevidence),
        "limitations": list(f.limitations),
        # Review-grade detail. Empty/None means "no source stated this", which is why
        # these are never defaulted to a plausible-looking value.
        "cwe": list(f.cwe),
        "advisories": [{"id": a.id, "url": a.url} for a in f.advisories],
        "severity": f.severity,
        "cvss_score": f.cvss_score,
        "cvss_vector": f.cvss_vector,
        "fix_versions": list(f.fix_versions),
        "rule_url": f.rule_url,
        "remediation": (
            {
                "kind": f.remediation.kind,
                "text": f.remediation.text,
                "suggested_replacement": f.remediation.suggested_replacement,
                "basis": f.remediation.basis,
                "applicable": f.remediation.is_applicable,
            }
            if f.remediation else None
        ),
        "evidence": {
            "snippet": f.evidence.snippet,
            "context_before": f.evidence.context_before,
            "context_after": f.evidence.context_after,
        },
    }


def finding_from_dict(payload: dict) -> Finding:
    """Rebuild a Finding from :func:`finding_to_dict` output.

    The CLI needs it because ``run_scan`` returns serialized findings but the gate
    reasons over objects (tier, witness, source_engine). Kept next to the serializer so
    the two cannot drift: ``test_a_serialized_finding_round_trips_every_axis`` asserts
    ``to_dict(from_dict(to_dict(f))) == to_dict(f)`` for a finding carrying every field.

    Unknown or missing axis values fall back to the FAIL-SAFE default, never to the
    strong one: a row stored before RULE_VERSION 3.0 has no tier, and reading it as
    HEURISTIC is what "no witness, no proof" means.
    """
    def _enum(cls, value, default):
        try:
            return cls(value)
        except (TypeError, ValueError):
            return default

    evidence = payload.get("evidence") or {}
    witness = payload.get("witness")
    remediation = payload.get("remediation")
    advisories = [
        Advisory(id=str(a["id"]), url=str(a["url"]))
        for a in (payload.get("advisories") or [])
        if isinstance(a, dict) and a.get("id") and a.get("url")
    ]
    return Finding(
        category=str(payload.get("category") or "unknown"),
        confidence=_enum(Confidence, payload.get("confidence"), Confidence.MEDIUM),
        block_eligible=bool(payload.get("block_eligible")),
        file_path=str(payload.get("file_path") or ""),
        line_start=int(payload.get("line_start") or 1),
        line_end=int(payload.get("line_end") or payload.get("line_start") or 1),
        message=str(payload.get("message") or ""),
        evidence=Evidence(
            snippet=str(evidence.get("snippet") or ""),
            context_before=[str(x) for x in (evidence.get("context_before") or [])],
            context_after=[str(x) for x in (evidence.get("context_after") or [])],
        ),
        tool=str(payload.get("tool") or ""),
        rule_id=str(payload.get("rule_id") or "unknown"),
        fix_suggestion=payload.get("fix_suggestion"),
        analyzer_version=str(payload.get("analyzer_version") or "0.1"),
        rule_version=str(payload.get("rule_version") or RULE_VERSION),
        tool_version=str(payload.get("tool_version") or ""),
        evidence_hash=str(payload.get("evidence_hash") or ""),
        cwe=[str(x) for x in (payload.get("cwe") or [])],
        advisories=advisories,
        severity=payload.get("severity"),
        cvss_score=payload.get("cvss_score"),
        cvss_vector=payload.get("cvss_vector"),
        fix_versions=[str(x) for x in (payload.get("fix_versions") or [])],
        remediation=(
            Remediation(
                kind=str(remediation.get("kind") or REMEDIATION_GUIDANCE),
                text=str(remediation.get("text") or ""),
                suggested_replacement=remediation.get("suggested_replacement"),
                basis=str(remediation.get("basis") or ""),
            )
            if isinstance(remediation, dict)
            else None
        ),
        rule_url=str(payload.get("rule_url") or ""),
        fingerprint=str(payload.get("fingerprint") or ""),
        tier=_enum(VerificationTier, payload.get("tier"), VerificationTier.HEURISTIC),
        evidence_strength=_enum(
            EvidenceStrength, payload.get("evidence_strength"), EvidenceStrength.HEURISTIC
        ),
        verification_state=_enum(
            VerificationState, payload.get("verification_state"), VerificationState.NOT_RUN
        ),
        introduced_state=_enum(
            IntroducedState, payload.get("introduced_state"), IntroducedState.UNKNOWN
        ),
        context_engine=str(payload.get("context_engine") or ""),
        witness=(
            Witness(
                kind=str(witness.get("kind") or ""),
                authority=str(witness.get("authority") or ""),
                observed=str(witness.get("observed") or ""),
                digest=str(witness.get("digest") or ""),
            )
            if isinstance(witness, dict)
            else None
        ),
        counterevidence=[str(x) for x in (payload.get("counterevidence") or [])],
        limitations=[str(x) for x in (payload.get("limitations") or [])],
        source_engine=str(payload.get("source_engine") or "unknown"),
        occurrence_id=str(payload.get("occurrence_id") or ""),
        group_key=str(payload.get("group_key") or ""),
        input_class=str(payload.get("input_class") or ""),
    )


def aggregate(
    findings: List[Finding],
    files_scanned: int,
    skipped: List[str],
    coverage: Optional[dict] = None,
    suppressed: Optional[List[str]] = None,
    *,
    files_total: Optional[int] = None,
    unexamined_by_reason: Optional[Dict[str, int]] = None,
    truncated: bool = False,
    budget_bytes: int = 0,
) -> dict:
    """Roll findings up into the analytics the dashboard renders.

    ``clean`` comes from the coverage rollup, not from ``len(findings) == 0``: a scan
    where three of seven checks never ran has not established that anything is clean.
    ``files_total`` is the eligible universe, so the dashboard can show "read / total"
    instead of dividing by the files that happened to be read.
    """
    by_confidence = {c.value: 0 for c in Confidence}
    by_rule: Dict[str, int] = {}
    by_file: Dict[str, int] = {}
    block_eligible = 0
    for f in findings:
        by_confidence[f.confidence.value] = by_confidence.get(f.confidence.value, 0) + 1
        by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1
        by_file[f.file_path] = by_file.get(f.file_path, 0) + 1
        if f.block_eligible:
            block_eligible += 1
    top_files = sorted(by_file.items(), key=lambda kv: kv[1], reverse=True)[:TOP_FILES]
    coverage = coverage or {}
    return {
        "total_findings": len(findings),
        "by_confidence": by_confidence,
        "by_rule": by_rule,
        "block_eligible": block_eligible,
        "top_files": [{"file_path": p, "count": n} for p, n in top_files],
        "files_scanned": files_scanned,
        "files_total": files_total if files_total is not None else files_scanned,
        "files_read": files_scanned,
        "files_skipped": len(skipped),
        # Reported apart from files_skipped: the cause differs, so the sentence the user
        # needs differs. Both feed coverage.summarize's unexamined count.
        "files_suppressed": len(suppressed or []),
        # True only when every check reached a conclusive result and found nothing.
        # Absent coverage means we cannot claim cleanliness, so we don't.
        "clean": bool(coverage.get("clean", False)),
        "fully_covered": bool(coverage.get("fully_covered", False)),
        "rules_ran": coverage.get("rules_ran", 0),
        "rules_total": coverage.get("rules_total", 0),
        "rules_applicable": coverage.get("rules_applicable", coverage.get("rules_total", 0)),
        "rules_not_applicable": coverage.get("rules_not_applicable", 0),
        "rules_incomplete": coverage.get("rules_incomplete", 0),
        "unexamined_files": coverage.get("unexamined_files", 0),
        "unexamined_by_reason": dict(unexamined_by_reason or {}),
        "truncated": truncated,
        "budget_bytes": budget_bytes,
    }


ProgressCb = Callable[[dict], Awaitable[None]]


async def run_scan(
    files: Dict[str, str],
    skipped: Optional[List[str]] = None,
    on_progress: Optional[ProgressCb] = None,
    overrides: Optional[Dict[str, Callable]] = None,
    suppressed: Optional[List[str]] = None,
    unexamined_files: Optional[int] = None,
    files_total: Optional[int] = None,
    unexamined_by_reason: Optional[Dict[str, int]] = None,
    truncated: bool = False,
    budget_bytes: int = 0,
) -> dict:
    """Run every registered analyzer over a whole codebase and aggregate the results.

    Args:
        files: {repo-relative path: full content} map (from app.ingest).
        skipped: paths skipped during ingest (size/count caps), surfaced to the user.
        suppressed: paths excluded by the scanned repository's OWN ignore rules. Kept
            separate from ``skipped`` because the cause — and therefore the wording the
            user needs — is different. Both count as unexamined.
        unexamined_files: the true count of eligible files ingest did not read. Falls
            back to the entry counts of skipped+suppressed, which is only correct for a
            caller that never had a file inventory.
        files_total: the eligible universe (read + unexamined), for an honest
            denominator; defaults to the number read.
        unexamined_by_reason: why those files were not read (ignored_directory,
            memory_budget, file_size_cap, unreadable).
        truncated: True when the memory budget stopped the read.
        on_progress: optional async callback invoked as each analyzer FINISHES, and once
            before reporting, with a real {phase, index, completed, total,
            findings_so_far, files_total} payload. ``index`` and ``completed`` are both
            the count of analyzers done so far (1..total); ``phase`` is the rule that
            just finished, so the order is not fixed. Honest phase progress, no
            invented %/ETA.
        overrides: replacements for any of :data:`BOUNDARY_DEFAULTS` — ``check_exists``,
            ``query_batch``, ``fetch_license``, ``created_fn``. Same injection the
            analyzers already accept individually, hoisted here so an offline accuracy
            test can exercise the real detection logic against known answers instead of
            mocking it away. A boundary omitted here falls back to its LIVE
            implementation, so a caller that means "offline" must stub all of them
            (see ``NETWORK_BOUNDARIES``).

    Returns:
        {findings: [...], analytics: {...}, coverage: {...}, skipped: [...],
         duration_ms: int}
    """
    skipped = skipped or []
    suppressed = suppressed or []
    overrides = overrides or {}
    files_read_count = len(files)
    repository_files = files_total if files_total is not None else files_read_count
    unexamined_count = (
        unexamined_files
        if unexamined_files is not None
        else len(skipped) + len(suppressed)
    )
    # A fixed 90s budget was measured against a 5,000-file / 50 MB ceiling; with real
    # repositories that number would time out a healthy rule. Scale with the work, and
    # let an operator pin an explicit ceiling when one is wanted.
    rule_budget = settings.scan_rule_timeout_s or (
        ANALYZER_BUDGET + 0.02 * files_read_count
    )
    started = time.monotonic()

    # Pre-parse added lines directly from the file map ONCE instead of building a
    # 50 MB synthetic unified diff string and re-parsing it 8 separate times.
    # An empty diff string is passed alongside `added_by_file` so every analyzer
    # uses the pre-parsed structure directly (and still honors `parse_diff(diff)`
    # when invoked standalone on a PR diff).
    added_by_file = {
        path: list(enumerate(content.splitlines(), 1))
        for path, content in files.items()
    }
    diff = ""
    # Cached registry/OSV/license lookups so a big repo doesn't re-hit the network
    # for the same package (fail-open — see app.cache). `overrides` may replace any
    # of them; see BOUNDARY_DEFAULTS for the complete set.
    injected = {
        name: overrides.get(name, default) for name, default in BOUNDARY_DEFAULTS.items()
    }
    repo_context = {
        "repo": "", "head_sha": "", "token": "",
        "fetch_file": _local_fetch_one(files),
        # registry existence (SQG001), OSV batch (SQG004), license (SQG005) and
        # first-release age (SQG007's established-package gate, ADR-025).
        **injected,
        # Names this repo itself declares (workspace-internal packages) — SQG001
        # downgrades a public-registry 404 for one of these instead of blocking.
        "workspace_names": collect_workspace_names(files),
        # Whole-repo fast path + shared Tree-sitter AST cache + mode tag.
        "files": files,
        "added_by_file": added_by_file,
        "ast_cache": BoundedAstCache(
            settings.scan_ast_cache_entries, settings.scan_ast_cache_bytes
        ),
        "mode": "repo",
    }
    query_batch = injected["query_batch"]
    fetch_license = injected["fetch_license"]
    fetch4 = _local_fetch_four(files)

    # (phase label, rule id, thunk) — keep the analyzer order stable; the index is
    # the progress. ``rule_id`` lets the kill-switch drop a disabled analyzer.
    analyzers: List[tuple] = [
        ("dependencies", "SQG001", lambda ctx: check_dependencies(diff, ctx)),
        ("placeholders", "SQG003", lambda ctx: check_placeholders(diff, ctx)),
        ("secrets", "SQG002", lambda ctx: check_secrets(diff, ctx)),
        ("vulnerabilities", "SQG004", lambda ctx: check_vulnerabilities(diff, ctx, fetch_file=fetch4, query_batch=query_batch)),
        ("sast", "SQG006", lambda ctx: check_sast(diff, ctx)),
        ("licenses", "SQG005", lambda ctx: check_licenses(diff, ctx, fetch_file=fetch4, fetch_license=fetch_license)),
        ("typosquat", "SQG007", lambda ctx: check_typosquat(diff, ctx)),
        ("simplify", "SQG009", lambda ctx: check_simplify(diff, ctx)),
        ("supply_chain", "SQG010", lambda ctx: check_supply_chain(diff, ctx)),
        ("sdk_hallucinations", "SQG011", lambda ctx: check_sdk_hallucinations(diff, ctx)),
        ("local_imports", "SQG012", lambda ctx: check_local_imports(diff, ctx)),
        ("test_quality", "SQG013", lambda ctx: check_test_quality(diff, ctx)),
        ("error_paths", "SQG014", lambda ctx: check_error_paths(diff, ctx)),
    ]
    disabled = settings.disabled_analyzer_ids
    total = len(analyzers)
    files_total = len(files)

    # What the repository actually contains, so each rule can be judged against what
    # it was able to read rather than against silence.
    census = take_census(files)

    findings: List[Finding] = []
    coverages: List[RuleCoverage] = []

    # Run all analyzers concurrently so I/O-bound (registry/OSV) and CPU-bound
    # (off-loop thread) checks overlap instead of waiting serially — but report
    # progress as each one FINISHES, not as each one STARTS.
    #
    # Scan #42 (anomalyco/opencode, 2026-12-02): the previous version fired
    # on_progress at the top of every analyzer, before its first await. All eight
    # callbacks therefore ran within milliseconds, the dashboard jumped to 8/8
    # (100%) immediately, and findings_so_far stayed 0 for the whole 3m37s scan
    # because `findings` is only populated once every result is in. `completed_count`
    # was incremented and never read.
    completed_count = 0
    progress_lock = asyncio.Lock()
    phases = [phase for phase, _rule_id, _run in analyzers]

    async def _execute_one(idx: int, phase: str, rule_id: str, run: Callable):
        if rule_id in disabled:
            return [], RuleCoverage(
                rule_id, CAPABILITIES[rule_id].title if rule_id in CAPABILITIES else rule_id,
                NOT_RUN_DISABLED, detail="switched off by DISABLED_ANALYZERS",
            )

        coverage = plan_rule(rule_id, census)
        if not coverage.covered and coverage.status == NOT_APPLICABLE:
            return [], coverage

        rule_started = time.monotonic()
        produced: List[Finding] = []
        issues: list[CoverageIssue] = []
        scoped_context = {**repo_context, "coverage_issues": issues}
        try:
            produced = await _run_analyzer(rule_id, lambda: run(scoped_context), rule_budget)
            coverage.findings = len(produced)
        except asyncio.TimeoutError:
            coverage.status = TIMED_OUT
            coverage.detail = f"exceeded its {rule_budget:.0f}s budget and was stopped"
            logger.warning("analyzer %s (%s) exceeded %ss budget — skipped", phase, rule_id, rule_budget)
        except Exception as exc:  # noqa: BLE001 — one broken rule must not void the scan
            coverage.status = ERRORED
            coverage.detail = f"failed with an internal error: {exc}"[:300]
            logger.exception("analyzer %s (%s) failed", phase, rule_id)
        note_analyzer_issues(coverage, issues)
        coverage.duration_ms = int((time.monotonic() - rule_started) * 1000)
        return produced, coverage

    # asyncio.wait(FIRST_COMPLETED) rather than gather, so each finished rule is
    # accounted for — and its findings counted — while the rest are still running.
    # (`asyncio.as_completed` is not portable here: it yields futures on 3.12 and
    # an async iterator on 3.13, and this project supports both.)
    # Results are stored BY INDEX and `findings` is rebuilt from that list after the
    # loop: `done` is a SET, so accumulating in completion order would make the
    # report order nondeterministic between identical scans (dedupe keeps first-seen
    # order, and the API persists what it is given).
    tasks = {
        asyncio.create_task(_execute_one(idx, phase, rule_id, run)): idx
        for idx, (phase, rule_id, run) in enumerate(analyzers)
    }
    ordered: List[Optional[Tuple[List[Finding], RuleCoverage]]] = [None] * total
    pending = set(tasks)
    while pending:
        done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
        for finished in done:
            idx = tasks[finished]
            produced, coverage = finished.result()
            ordered[idx] = (produced, coverage)
            completed_count += 1
            if on_progress:
                async with progress_lock:
                    await on_progress({
                        "phase": phases[idx], "index": completed_count,
                        "completed": completed_count, "total": total,
                        "findings_so_far": sum(
                            len(entry[0]) for entry in ordered if entry is not None
                        ),
                        "files_total": files_total,
                    })

    for entry in ordered:
        assert entry is not None  # every task is awaited above
        # Index order, always: the report must not depend on which analyzer finished first.
        findings += entry[0]
        coverages.append(entry[1])

    if on_progress:
        await on_progress({
            "phase": "reporting", "index": total, "completed": total, "total": total,
            "findings_so_far": len(findings), "files_total": files_total,
        })

    # Canonicalize the block-eligibility invariant, then collapse duplicates a
    # cross-analyzer overlap could produce — before aggregating the analytics.
    findings = dedupe_findings(apply_block_eligibility(finalize(findings)))

    # Re-derive per-rule counts from the FINAL list. Counting what each analyzer
    # returned would overstate any rule whose findings were deduped away, and the
    # coverage table must never disagree with the findings the user is shown.
    final_by_rule: Dict[str, int] = {}
    for f in findings:
        final_by_rule[f.rule_id] = final_by_rule.get(f.rule_id, 0) + 1
    for c in coverages:
        c.findings = final_by_rule.get(c.rule_id, 0)

    # Say which advertised engine was absent, so no rule's result is attributed to a
    # scanner that never ran here. Probe once off the event loop (TTL-cached in prod).
    engine_status = await asyncio.to_thread(probe_all_cached)
    note_missing_engines(coverages, rules_missing_an_engine(engine_status))

    # Files nobody read cannot coexist with a clean verdict — see summarize.
    coverage_summary = summarize(coverages, unexamined_count=unexamined_count)
    verdict = decide(
        GateInput(
            findings=findings,
            diff_available=True,
            coverage=coverage_summary,
            block_mode=False,
        )
    )
    analytics = aggregate(
        findings,
        files_read_count,
        skipped,
        coverage_summary,
        suppressed,
        files_total=repository_files,
        unexamined_by_reason=unexamined_by_reason,
        truncated=truncated,
        budget_bytes=budget_bytes,
    )
    analytics["verdict"] = verdict.value
    duration_ms = int((time.monotonic() - started) * 1000)
    return {
        "verdict": verdict.value,
        "findings": [finding_to_dict(f) for f in findings],
        "analytics": analytics,
        "coverage": coverage_summary,
        "files_total": repository_files,
        "files_read": files_read_count,
        "unexamined_files": unexamined_count,
        "unexamined_by_reason": dict(unexamined_by_reason or {}),
        "truncated": truncated,
        "budget_bytes": budget_bytes,
        # Clustered view, so 318 real TODOs cannot bury 3 real secrets. Every finding
        # still appears above; this is structure, not filtering.
        "groups": summarize_groups(group_findings(findings)),
        "engine_versions": {
            name: status.version for name, status in engine_status.items() if status.available
        },
        "skipped": skipped,
        "suppressed": suppressed,
        "duration_ms": duration_ms,
    }
