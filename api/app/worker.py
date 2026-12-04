"""Background worker (Phase 2).

Consumes the raw webhook deliveries enqueued by the webhook handler (Phase 1),
runs the GitHub auth chain, fetches the PR diff, and parses it into added lines.
Analyzers (Phase 3) and Check Run output (Phase 4) plug in at analyze_pr later.

Run with: python -m app.worker
"""

import asyncio
import json
import logging
import signal
import os
import time
from typing import Optional

import redis

from app.analyzers.dependencies import check_dependencies
from app.analyzers.placeholders import check_placeholders
from app.analyzers.secrets import check_secrets
from app.analyzers.vulns import check_vulnerabilities
from app.analyzers.sast import check_sast
from app.analyzers.licenses import check_licenses
from app.analyzers.typosquat import check_typosquat
from app.analyzers.simplify import check_simplify
from app.analyzers.sdk_hallucinations import check_sdk_hallucinations
from app.analyzers.local_imports import check_local_imports
from app.analyzers.test_quality import check_test_quality
from app.analyzers.error_paths import check_error_paths
from app.cache import cached_existence, cached_license, cached_osv_batch, cached_registry_created
from app.registries import check_action_ref, verify_oci_tag
from app.sdk_index import fetch_sdk_surface
from app.analyzers.base import CoverageIssue, finalize
from app.redaction import configure_redacting_logging, sanitize_url_origin
from app.checks import (
    apply_block_eligibility,
    build_annotations,
    build_review_comments,
    dedupe_findings,
    format_check_run_summary,
    would_block_findings,
)
from app.config import assert_server_entrypoint, settings
from app.coverage import (
    CAPABILITIES,
    ERRORED,
    NOT_RUN_DISABLED,
    NOT_APPLICABLE,
    TIMED_OUT,
    RuleCoverage,
    note_analyzer_issues,
    note_missing_engines,
    plan_rule,
    summarize,
    take_census,
)
from app.analyzers.ast_ctx import BoundedAstCache
from app.analyzers.supply_chain import check_supply_chain
from app.db.session import init_db
from app.diff import parse_diff
from app.engines import probe_all_cached, rules_missing_an_engine
from app.manifests import collect_workspace_names
from app.gate import CONCLUSION, UNVERIFIED_DIFF_SUMMARY, GateInput, Verdict, conclusion_for
from app.github_auth import get_installation_token
from app.github_client import (
    fetch_file_content,
    fetch_pr_file_bundle,
    MAX_REVIEW_COMMENTS,
    create_check_run,
    create_review,
    fetch_pr_diff,
    fetch_review_comment_bodies,
    update_check_run,
)
from app.grouping import group_findings
from app.ingest import (
    IngestError,
    IngestResult,
    clone_repo,
    content_hash,
    head_sha,
    read_zip,
    upload_directory,
    walk_dir,
)
from app.queue import (
    QUEUE_PAIRS,
    SCAN_QUEUE_KEY,
    WEBHOOK_QUEUE_KEY,
    ack_job,
    ping_redis,
    recover_orphaned_jobs,
    reserve_job,
    reset_redis_client,
)
from app.scan import ANALYZER_BUDGET, _run_analyzer, run_scan
from app.store import (
    complete_scan,
    fail_scan,
    get_settings,
    mark_running,
    reconcile_stale_scans,
    record_event,
    record_ingest_provenance,
    touch_scan_heartbeat,
    touch_worker_heartbeat,
    update_progress,
)

logger = logging.getLogger("worker")

# PR actions worth analyzing (ignore label/assignee/etc. churn).
RELEVANT_ACTIONS = {"opened", "synchronize", "reopened"}

# How often a running scan renews its liveness lease. Well under
# store.STALE_LEASE_SECONDS so a healthy scan is never reconciled away.
HEARTBEAT_INTERVAL_S = 20
# How often the idle worker proves it is alive at all, for /api/health.
WORKER_HEARTBEAT_INTERVAL_S = 10

# Backoff between Redis reconnect attempts (seconds). An unavailable queue is a
# condition to wait out, never a crash — same invariant as store's DB guard,
# extended to the queue layer.
_BACKOFF_SCHEDULE = (1.0, 2.0, 5.0)
_BACKOFF_CAP_SECONDS = 10.0
_REDIS_RESET_AFTER_FAILURES = 3


class RedisUnavailable(Exception):
    """Raised when Redis cannot be reached; the worker backs off and retries."""


def _backoff_seconds(attempt: int) -> float:
    """Sleep before retry number ``attempt`` (0-based), capped at 10s."""
    if attempt < len(_BACKOFF_SCHEDULE):
        return _BACKOFF_SCHEDULE[attempt]
    return _BACKOFF_CAP_SECONDS


async def _poll_for_job():
    """Poll each source queue for a job; never let a dead Redis kill the worker.

    Returns ``(source_key, processing_key, raw)`` or ``(None, None, None)`` on
    an idle pass (everything empty). Raises RedisUnavailable when Redis itself
    cannot be reached — the caller backs off and retries. Idle and unavailable
    stay distinguishable so a healthy empty queue is never logged as an outage.
    """
    for source_key, proc_key in QUEUE_PAIRS:
        try:
            raw = await reserve_job(source_key, proc_key)
        except (redis.exceptions.ConnectionError, redis.exceptions.TimeoutError, OSError) as exc:
            raise RedisUnavailable(str(exc)) from exc
        if raw is not None:
            return source_key, proc_key, raw
    return None, None, None


async def analyze_pr(repo: str, pr_number: int, head_sha: str, installation_id: int) -> dict:
    """Turn a PR reference into a parsed diff in memory (Phase 2 endpoint).

    Phase 3 will run analyzers over the parsed lines; Phase 4 will write a Check Run.

    Any failure past this point is caught below: the Check Run is resolved to a
    visible terminal state (never left stuck "in_progress" forever — that would
    make a required check permanently unmergeable) and the failure is recorded to
    the audit trail before re-raising, mirroring how a whole-repo scan's failure
    is never silently dropped (store.fail_scan).
    """
    token = await get_installation_token(installation_id)

    # Open the Check Run immediately so the gate shows as "running" on the PR
    # while analyzers work. None => the API rejected it; we skip the update.
    check_run_id = await create_check_run(repo, head_sha, token)

    try:
        return await _run_pr_analysis(repo, pr_number, head_sha, token, check_run_id)
    except Exception as exc:
        await record_event("pr_analysis.failed", {
            "repo": repo, "pr_number": pr_number, "head_sha": head_sha,
            "check_run_id": check_run_id, "error": str(exc)[:500],
        })
        if check_run_id is not None:
            try:
                await update_check_run(
                    repo, check_run_id, "action_required",
                    "⚠️ The quality gate hit an internal error and could not finish "
                    "analyzing this PR. This is not a finding about your code — "
                    "re-run the check or contact the repo owner if it persists.",
                    token,
                )
            except Exception:
                logger.exception(
                    "failed to resolve stuck check run %s for %s#%s after an error",
                    check_run_id, repo, pr_number,
                )
        raise


def _added_lines_by_file(added) -> dict[str, list[tuple[int, str]]]:
    """Group parse_diff output into {path: [(line, content)]} for the analyzers."""
    grouped: dict[str, list[tuple[int, str]]] = {}
    for path, line, content in added:
        grouped.setdefault(path, []).append((line, content))
    return grouped


def _bundle_first_fetcher(bundle, repo: str, head_sha: str, token: str):
    """fetch_file that answers from the bundle, then falls back to one API call.

    The bundle already holds every changed file plus ancestor manifests, so the
    common path costs nothing. Anything else (a sibling .npmrc, a workspace root the
    diff did not touch) is fetched once rather than treated as absent.
    """
    async def _fetch(path: str):
        normalized = path.replace("\\", "/")
        if normalized in bundle.files:
            return bundle.files[normalized]
        return await fetch_file_content(repo, normalized, head_sha, token)

    return _fetch


async def _run_pr_analysis(
    repo: str, pr_number: int, head_sha: str, token: str, check_run_id: Optional[int]
) -> dict:
    """The actual analysis body of analyze_pr, split out so its caller can wrap
    it in one try/except covering every failure mode (see analyze_pr)."""
    diff_text = await fetch_pr_diff(repo, pr_number, token)
    if diff_text is None:
        logger.warning("no diff available for %s#%s", repo, pr_number)
        if check_run_id is not None:
            await update_check_run(
                repo, check_run_id, CONCLUSION[Verdict.UNVERIFIED],
                UNVERIFIED_DIFF_SUMMARY, token,
            )
        return {
            "repo": repo, "pr_number": pr_number, "files": {}, "added_lines": 0,
            "conclusion": CONCLUSION[Verdict.UNVERIFIED],
        }

    added = parse_diff(diff_text)
    files: dict[str, int] = {}
    for file_path, _line, _content in added:
        files[file_path] = files.get(file_path, 0) + 1

    # Read the changed files (and their ancestor manifests) at head_sha, bounded.
    # Before this, PR analysis had NO file content: every analyzer saw only the
    # diff's own lines, so a rule that needs the surrounding file silently used its
    # weakest path, and the census below was built from empty strings — which made
    # every touched manifest look unparseable and forced its rules to PARTIAL
    # (2026-12-02). Unfetched paths are recorded, not ignored.
    bundle = await fetch_pr_file_bundle(repo, head_sha, list(files), token)
    repo_context = {
        "repo": repo, "head_sha": head_sha, "token": token,
        "check_exists": cached_existence,
        "created_fn": cached_registry_created,
        "verify_action_ref": check_action_ref,
        "verify_oci_tag": verify_oci_tag,
        "fetch_sdk_surface": fetch_sdk_surface,
        # Same inputs a whole-repo scan gets, so the two paths cannot disagree about
        # what a rule can see.
        "files": bundle.files,
        "ast_cache": BoundedAstCache(
            settings.scan_ast_cache_entries, settings.scan_ast_cache_bytes
        ),
        "workspace_names": collect_workspace_names(bundle.files),
        "fetch_file": _bundle_first_fetcher(bundle, repo, head_sha, token),
        "added_by_file": _added_lines_by_file(added),
        "mode": "pr",
    }
    disabled = settings.disabled_analyzer_ids
    # (rule id, context-taking thunk) — the kill-switch drops any disabled analyzer.
    runners = [
        ("SQG001", lambda ctx: check_dependencies(diff_text, ctx)),
        ("SQG003", lambda ctx: check_placeholders(diff_text, ctx)),
        ("SQG002", lambda ctx: check_secrets(diff_text, ctx)),
        ("SQG004", lambda ctx: check_vulnerabilities(diff_text, ctx, query_batch=cached_osv_batch)),
        ("SQG006", lambda ctx: check_sast(diff_text, ctx)),
        ("SQG005", lambda ctx: check_licenses(diff_text, ctx, fetch_license=cached_license)),
        ("SQG007", lambda ctx: check_typosquat(diff_text, ctx)),
        ("SQG009", lambda ctx: check_simplify(diff_text, ctx)),
        ("SQG010", lambda ctx: check_supply_chain(diff_text, ctx)),
        ("SQG011", lambda ctx: check_sdk_hallucinations(diff_text, ctx)),
        ("SQG012", lambda ctx: check_local_imports(diff_text, ctx)),
        ("SQG013", lambda ctx: check_test_quality(diff_text, ctx)),
        ("SQG014", lambda ctx: check_error_paths(diff_text, ctx)),
    ]
    # Coverage over the files this PR touched, so the check run can say which rules
    # actually inspected the change instead of implying all of them did.
    # Census over what was actually READ. Building it from `{path: ""}` (the old
    # shape) failed every manifest parse on empty content, marking manifest-backed
    # rules PARTIAL on ordinary PRs.
    census = take_census(bundle.files)
    if bundle.unread:
        logger.warning(
            "%s path(s) in %s#%s could not be read at %s: %s",
            len(bundle.unread), repo, pr_number, head_sha,
            ", ".join(sorted(bundle.unread)[:5]),
        )

    findings = []
    coverages: list[RuleCoverage] = []
    for rule_id, run in runners:
        if rule_id in disabled:
            coverages.append(RuleCoverage(
                rule_id, CAPABILITIES[rule_id].title if rule_id in CAPABILITIES else rule_id,
                NOT_RUN_DISABLED, detail="switched off by DISABLED_ANALYZERS",
            ))
            continue

        coverage = plan_rule(rule_id, census)
        if not coverage.covered and coverage.status == NOT_APPLICABLE:
            coverages.append(coverage)
            continue

        issues: list[CoverageIssue] = []
        scoped_context = {**repo_context, "coverage_issues": issues}
        try:
            # Same off-loop dispatch as the whole-repo scan — see scan._run_analyzer.
            produced = await _run_analyzer(rule_id, lambda: run(scoped_context), ANALYZER_BUDGET)
            findings += produced
        except asyncio.TimeoutError:
            # One slow analyzer must never hang the PR check — but the check run must
            # report the gap rather than presenting it as a pass.
            coverage.status = TIMED_OUT
            coverage.detail = f"exceeded its {ANALYZER_BUDGET:.0f}s budget and was stopped"
            logger.warning("analyzer %s exceeded %ss budget — skipped for %s#%s",
                           rule_id, ANALYZER_BUDGET, repo, pr_number)
        except Exception as exc:  # noqa: BLE001 — one broken rule must not void the check
            coverage.status = ERRORED
            coverage.detail = f"failed with an internal error: {exc}"[:300]
            logger.exception("analyzer %s failed for %s#%s", rule_id, repo, pr_number)
        note_analyzer_issues(coverage, issues)
        coverages.append(coverage)

    # Canonicalize block-eligibility + collapse duplicate (file,line,rule) findings.
    findings = dedupe_findings(apply_block_eligibility(finalize(findings)))

    # Per-rule counts from the FINAL list, so the table can't disagree with the
    # annotations shown on the PR.
    final_by_rule: dict[str, int] = {}
    for f in findings:
        final_by_rule[f.rule_id] = final_by_rule.get(f.rule_id, 0) + 1
    for c in coverages:
        c.findings = final_by_rule.get(c.rule_id, 0)
    engine_status = await asyncio.to_thread(probe_all_cached)
    note_missing_engines(coverages, rules_missing_an_engine(engine_status))
    coverage_summary = summarize(coverages)

    logger.info(
        "analyzed %s#%s sha=%s files=%d added_lines=%d findings=%d",
        repo, pr_number, head_sha[:7], len(files), len(added), len(findings),
    )
    for file_path, count in files.items():
        logger.info("  %s: +%d", file_path, count)
    for f in findings:
        logger.info("  [%s/%s] %s:%d %s", f.rule_id, f.confidence.value, f.file_path, f.line_start, f.message)

    # Honest verdict: label-only today (block_mode=False), but errored/timed-out
    # checks with zero findings degrade to neutral (UNVERIFIED) rather than green.
    conclusion = conclusion_for(GateInput(
        findings=findings, diff_available=True, coverage=coverage_summary, block_mode=False,
    ))

    # Shadow gate (Phase 9 precursor): record what real blocking WOULD do, but never
    # actually block — the gate stays label-only until the <1% FP bar is met.
    settings_row = await get_settings()
    would = would_block_findings(findings, settings_row.get("blocked_rules", []))
    if would:
        logger.info(
            "SHADOW would-block %s#%s: %d finding(s) rules=%s — NOT blocked (label-only)",
            repo, pr_number, len(would), sorted({f.rule_id for f in would}),
        )

    groups = group_findings(findings)

    if check_run_id is not None:
        summary = format_check_run_summary(
            findings,
            dashboard_url=settings.dashboard_url or None,
            coverage=coverage_summary,
            groups=groups,
        )
        ok = await update_check_run(
            repo, check_run_id, conclusion, summary, token,
            annotations=build_annotations(findings),
        )
        if not ok:
            logger.error("failed to complete check run %s for %s#%s", check_run_id, repo, pr_number)

    # Inline review comments, with a one-click suggestion wherever a patch is
    # machine-derived. Anchored only to lines that exist in this diff: GitHub rejects an
    # entire review if one comment lands outside it.
    if findings:
        diff_lines = {(path, line) for path, line, _content in added}
        existing = await fetch_review_comment_bodies(repo, pr_number, token)
        comments = build_review_comments(
            findings, diff_lines=diff_lines, already_posted=existing,
            max_comments=MAX_REVIEW_COMMENTS,
        )
        if comments:
            posted = await create_review(repo, pr_number, head_sha, comments, token)
            if not posted:
                # The Check Run above already carries every finding, so a failed review
                # loses convenience, not information.
                logger.warning(
                    "review comments could not be posted for %s#%s (%d comment(s))",
                    repo, pr_number, len(comments),
                )

    return {
        "repo": repo,
        "pr_number": pr_number,
        "head_sha": head_sha,
        "files": files,
        "added_lines": len(added),
        "findings": findings,
        "coverage": coverage_summary,
        "conclusion": conclusion,
        "check_run_id": check_run_id,
    }


def _extract_pr(payload: dict) -> tuple[str, int, str, int]:
    """Pull (repo, pr_number, head_sha, installation_id) from a pull_request payload."""
    return (
        payload["repository"]["full_name"],
        payload["pull_request"]["number"],
        payload["pull_request"]["head"]["sha"],
        payload["installation"]["id"],
    )


def ingest_codebase(source: str, ref: str) -> IngestResult:
    """Turn a scan job's (source, ref) into an IngestResult.

    Read-only by construction: clone is shallow and we only parse text — scanned
    code is never executed. The temp zip is deleted after reading.

    ``resolved_sha`` is the commit examined, or None where there genuinely isn't one
    (a zip upload, a folder that isn't a git repo). None means "not applicable", and is
    reported as such rather than filled in with a guess.
    """
    if source == "url":
        return clone_repo(ref)
    if source == "zip":
        # A job is data from Redis, not a trusted instruction: only a file the API
        # spooled into the upload directory may be opened or deleted. Without this,
        # a forged job could read (and then remove) any path the worker can reach.
        upload_root = os.path.realpath(upload_directory())
        real_ref = os.path.realpath(ref)
        if not (real_ref == upload_root or real_ref.startswith(upload_root + os.sep)):
            raise IngestError("zip path is outside the upload directory")
        try:
            with open(real_ref, "rb") as fh:
                data = fh.read()
            return read_zip(data)  # an archive has no commit; resolved_sha stays None
        finally:
            try:
                os.remove(real_ref)
            except OSError:
                pass
    if source == "local":
        if settings.environment != "development":
            raise IngestError("local-folder scans are only allowed in development")
        result = walk_dir(ref)
        result.resolved_sha = head_sha(ref)  # None when the folder isn't a git repo
        return result
    raise IngestError(f"unknown scan source: {source}")


async def _heartbeat_loop(scan_id: int) -> None:
    """Renew a running scan's lease until cancelled.

    Progress advances only between analyzers, so one analyzer sitting near its 90s
    budget would otherwise let the lease lapse and get a perfectly healthy scan
    reconciled to failed. Errors are swallowed: a heartbeat is a liveness signal, and
    losing one must never be what kills a scan that is still working.
    """
    while True:
        await asyncio.sleep(HEARTBEAT_INTERVAL_S)
        try:
            await touch_scan_heartbeat(scan_id)
        except Exception:  # noqa: BLE001
            logger.debug("heartbeat dropped for scan %s", scan_id)


async def handle_scan_job(job: dict) -> None:
    """Run a whole-repo scan end-to-end: ingest → analyzers → persist analytics.

    Any failure is recorded on the row with a reason — a scan never silently dies
    (the product's "never lie / fail-safe" promise applies to our own pipeline too).
    """
    scan_id = job.get("scan_id")
    source = job.get("source", "")
    ref = job.get("ref", "")
    if scan_id is None:
        logger.error("scan job missing scan_id: %r", job)
        return

    heartbeat = asyncio.create_task(_heartbeat_loop(scan_id))
    try:
        await mark_running(scan_id)

        # Progress reporting starts BEFORE ingest: cloning is the longest silent
        # window for a big repo, and the queued+clone stretch is exactly what read
        # as a hang on scans 21/22 (qwen-code, free-claude-code, 2026-11-12).
        async def _progress(payload: dict) -> None:
            # Best-effort: a progress-update failure must never fail the scan.
            try:
                await update_progress(scan_id, payload)
            except Exception:  # noqa: BLE001
                logger.debug("progress update dropped for scan %s", scan_id)

        await _progress({"phase": "cloning", "index": 0, "total": 0, "findings_so_far": 0, "files_total": None})

        # Ingest runs OFF the event loop: a synchronous clone/walk on the loop starved
        # the heartbeat task (which could then let the reconcile watchdog reap a
        # healthy scan) and froze all progress reporting for the whole download.
        ingested = await asyncio.to_thread(ingest_codebase, source, ref)
        files = ingested.files
        await _progress({"phase": "reading", "index": 0, "total": 0, "findings_so_far": 0, "files_total": len(files)})

        # Record the snapshot before analyzing it, so even a scan that dies mid-analysis
        # still proves which commit and which file set it was looking at.
        await record_ingest_provenance(
            scan_id,
            resolved_sha=ingested.resolved_sha,
            content_hash=content_hash(files),
            file_count=len(files),
        )

        result = await run_scan(
            files, ingested.skipped, on_progress=_progress,
            suppressed=ingested.suppressed,
            unexamined_files=ingested.unexamined_count,
            files_total=ingested.files_seen or len(files),
            unexamined_by_reason=ingested.unexamined_by_reason,
            truncated=ingested.truncated,
            budget_bytes=ingested.budget_bytes,
        )

        # Shadow gate: count findings that WOULD block under the configured rules,
        # so the dashboard + audit show enforcement impact without ever blocking.
        settings_row = await get_settings()
        blocked = set(settings_row.get("blocked_rules", []))
        would = [
            f for f in result["findings"]
            if f.get("block_eligible") and f.get("rule_id") in blocked
        ]
        result["analytics"]["would_block"] = len(would)

        await complete_scan(scan_id, result)
        a = result["analytics"]
        logger.info(
            "scan %s done: %d findings over %d files (%d skipped) in %dms",
            scan_id, a["total_findings"], a["files_scanned"], a["files_skipped"],
            result["duration_ms"],
        )
    except IngestError as exc:
        await fail_scan(scan_id, str(exc))
        logger.warning("scan %s failed to ingest: %s", scan_id, exc)
    except Exception as exc:  # noqa: BLE001 — record, never crash the worker loop
        await fail_scan(scan_id, f"internal error: {exc}")
        logger.exception("scan %s failed", scan_id)
    finally:
        heartbeat.cancel()


async def _refresh_redis_state(was_down: bool) -> bool:
    """Return the updated was_down flag; log the restore transition (once).

    Called only while ``was_down`` so a healthy idle queue never costs a PING
    or a log line. A successful PING means Redis is back even with an empty
    queue — the worker should say so instead of waiting for the first job.
    """
    if was_down and await ping_redis():
        logger.info("Redis connection restored at %s — resuming consumption", sanitize_url_origin(settings.redis_url))
        return False
    return was_down


async def _recover_startup_state() -> None:
    """Recover queued/stale state, treating Redis refusal as retryable at startup.

    Orphan recovery used to run before the guarded polling loop, so a refused Redis
    connection at process start escaped and killed the worker before any backoff or
    startup ping. This boundary keeps startup inside the same soft-dependency
    contract as polling: back off, rebuild a stale client when needed, retry.
    """
    failures = 0
    while True:
        try:
            recovered = await recover_orphaned_jobs()
            if recovered:
                logger.warning("recovered %d orphaned job(s) from a previous crash", recovered)
            # Jobs whose worker died mid-scan are not in a processing list any more,
            # so recovery cannot see them — reconcile their stuck rows after Redis
            # answers, before consuming anything new.
            await reconcile_stale_scans()
            return
        except (
            RedisUnavailable,
            redis.exceptions.ConnectionError,
            redis.exceptions.TimeoutError,
            OSError,
        ) as exc:
            failures += 1
            logger.warning(
                "Redis unavailable during startup recovery (attempt %d: %s) — backing off",
                failures, type(exc).__name__,
            )
            await asyncio.sleep(_backoff_seconds(failures - 1))
            if failures >= _REDIS_RESET_AFTER_FAILURES:
                reset_redis_client()
                failures = 0


def _decode_job(raw: object) -> Optional[dict]:
    """A queue job is data, not a trusted instruction: syntax AND shape must hold.

    A JSON array/scalar used to parse cleanly and then crash the consumer loop on
    the first ``job.get(...)`` — one malformed message took the worker down.

    ``UnicodeDecodeError`` is caught explicitly because it is NOT a
    ``JSONDecodeError`` (both derive from ``ValueError``, on separate branches).
    Redis hands back ``bytes``, and nothing constrains a queue message to valid
    UTF-8, so a single non-UTF-8 payload would otherwise escape this guard and
    kill the loop — the exact failure the guard exists to prevent.
    """
    if not isinstance(raw, (str, bytes, bytearray)):
        return None
    try:
        job = json.loads(raw)
    except (json.JSONDecodeError, TypeError, UnicodeDecodeError):
        return None
    return job if isinstance(job, dict) else None


def install_shutdown_handlers(stop) -> None:
    """Turn SIGTERM/SIGINT into "finish the current job, then stop".

    The default disposition kills the process mid-write. A container sends SIGTERM and
    waits, so abandoning a scan there means the leased row is recovered as failed later
    and the work is simply lost. Setting an event lets the loop ack the job it is
    holding before it exits.

    Windows has no `loop.add_signal_handler`, hence the `signal.signal` fallback that
    hops back to the loop thread. Both paths are exercised by the tests.
    """
    loop = asyncio.get_running_loop()

    def _stop(signame: str) -> None:
        if not stop.is_set():
            logger.info("%s received — finishing the current job, then stopping", signame)
            stop.set()

    for name in ("SIGTERM", "SIGINT"):
        sig = getattr(signal, name, None)
        if sig is None:
            continue
        try:
            loop.add_signal_handler(sig, _stop, name)
        except (NotImplementedError, RuntimeError, ValueError):
            try:
                def _fallback(_signum, _frame, _name: str = name) -> None:
                    loop.call_soon_threadsafe(_stop, _name)

                signal.signal(sig, _fallback)
            except (ValueError, OSError):
                # A non-main thread cannot install signal handlers; the process still
                # runs, it just cannot be asked to stop gracefully. Say nothing here —
                # the caller logs its own startup state.
                pass


async def _drain_outbox() -> list:
    """One dispatch pass over the outbox, in its own session.

    Defined here rather than inline so the loop body stays readable and so a test can
    drive exactly one pass without starting the consumer.
    """
    from app import store as store_module
    from app.outbox import dispatch_outbox_once

    # `store.async_session` is the single seam tests replace (see api_security); an
    # import straight from app.db.session would sidestep it and make this pass a
    # production DB session in a test that believed it was isolated.
    async with store_module.async_session() as session:
        return await dispatch_outbox_once(session)


async def run_worker() -> None:
    """Consume both queues forever: PR webhooks → analyze_pr, scan jobs → handle_scan_job.

    Reliable-queue pattern (see app.queue): each job is reserved into a processing
    list before it's handled and only acknowledged — removed from Redis — once
    handling finishes, successfully or not. A worker crash mid-job leaves it
    sitting in the processing list, recovered on the next startup, instead of the
    old plain BRPOP which discarded the job from Redis the instant it was popped.
    """
    # Create/migrate the schema before touching any table. The API normally starts
    # first, but a worker-only start (run_worker_supervised.bat, a container with one
    # process per worker) previously found no tables at all and failed every job.
    assert_server_entrypoint("the worker")
    await init_db()

    # Refuse to run a tenant-mode worker whose read paths are not tenant-scoped, and
    # warn loudly when the database cannot enforce the isolation being claimed.
    from app.tenants import verify_rls_posture, verify_tenant_wiring

    wiring_warning = verify_tenant_wiring()
    if wiring_warning:
        logger.warning("hosted-mode warning: %s", wiring_warning)
    posture_warning = await verify_rls_posture()
    if posture_warning:
        logger.warning("rls posture: %s", posture_warning)

    # The worker is cross-tenant by construction (it completes scans without knowing
    # whose they are), so on PostgreSQL it needs a role that can see across tenants.
    # Refusing here beats completing every scan invisibly.
    from app import store as _store
    from app.tenants import assert_worker_can_cross_tenants

    async with _store.async_session() as session:
        await assert_worker_can_cross_tenants(session)

    await _recover_startup_state()

    logger.info("worker started, consuming %s + %s", WEBHOOK_QUEUE_KEY, SCAN_QUEUE_KEY)

    if await ping_redis():
        logger.info("Redis reachable at %s", sanitize_url_origin(settings.redis_url))
    else:
        logger.warning(
            "Redis NOT reachable at %s — retrying in background; scans will queue once it's up",
            sanitize_url_origin(settings.redis_url),
        )

    stop = asyncio.Event()
    install_shutdown_handlers(stop)

    consecutive_failures = 0
    was_down = False
    last_liveness = 0.0
    while not stop.is_set():
        try:
            # Prove the worker is alive even while idle, so /api/health can tell
            # "nothing to do" apart from "process is gone".
            now = time.monotonic()
            if now - last_liveness >= WORKER_HEARTBEAT_INTERVAL_S:
                last_liveness = now
                try:
                    await touch_worker_heartbeat()
                except Exception:  # noqa: BLE001 — liveness reporting must not stop work
                    logger.debug("worker liveness stamp dropped")

            if stop.is_set():
                # The signal arrived while the previous job was finishing; do not
                # reserve a NEW job we would then abandon.
                break

            # Outbox: deliver anything a committed scan owes. Its own try/except, so a
            # receiver that hangs, a handler that raises, or a DB hiccup in the claim
            # cannot kill the queue consumer. Rows are retried on their own backoff.
            try:
                for outcome in await _drain_outbox():
                    logger.info(
                        "outbox %s row=%s: %s",
                        outcome.topic, outcome.row_id, outcome.detail,
                    )
            except Exception:  # noqa: BLE001 — never let dispatch stop consumption
                logger.warning("outbox dispatch pass failed; retrying next loop", exc_info=True)

            key, processing_key, raw = await _poll_for_job()
        except RedisUnavailable:
            consecutive_failures += 1
            if not was_down:
                # Log once per outage, not once per retry.
                logger.warning(
                    "Redis unreachable at %s (attempt %d) — backing off; will keep retrying",
                    sanitize_url_origin(settings.redis_url), consecutive_failures,
                )
                was_down = True
            await asyncio.sleep(_backoff_seconds(consecutive_failures - 1))
            if consecutive_failures >= _REDIS_RESET_AFTER_FAILURES:
                # A connection that has failed repeatedly may be stale/broken even
                # after Redis returns — drop it so the next iteration rebuilds.
                reset_redis_client()
                consecutive_failures = 0
            continue

        if raw is None:
            # Idle pass. Mid-outage, a successful PING means Redis is back even
            # with an empty queue — log the restore and reset.
            if was_down:
                was_down = await _refresh_redis_state(was_down)
                if not was_down:
                    consecutive_failures = 0
            await asyncio.sleep(1)
            continue

        if was_down:
            logger.info("Redis connection restored at %s — resuming consumption", sanitize_url_origin(settings.redis_url))
            was_down = False
        consecutive_failures = 0

        try:
            job = _decode_job(raw)
            if job is None:
                logger.error("dropping malformed or non-object job: %r", raw)
                continue

            if key == SCAN_QUEUE_KEY or job.get("kind") == "scan":
                # Guard the loop: handle_scan_job records its own failures, but a DB error
                # inside fail_scan must not kill the consumer.
                try:
                    await handle_scan_job(job)
                except Exception:
                    logger.exception("handle_scan_job crashed for %r", job.get("scan_id"))
                continue

            if job.get("event") != "pull_request":
                logger.info("skip event=%s delivery=%s", job.get("event"), job.get("delivery_guid"))
                continue

            payload = job.get("payload")
            if not isinstance(payload, dict):
                # _decode_job validates the OUTER object. A delivery whose payload is
                # a string passed that check and then raised AttributeError on the
                # next line, inside a try that had only `finally` - so it escaped
                # run_worker() and ended the process. The queue is attacker-influenced
                # (see the compose comment on Redis), so one message cost every queued
                # scan. Depth matters as much as shape.
                logger.error(
                    "dropping job whose payload is a %s, not an object: %r",
                    type(payload).__name__,
                    raw,
                )
                continue

            action = payload.get("action")
            if action not in RELEVANT_ACTIONS:
                logger.info("skip pull_request action=%s", action)
                continue

            try:
                repo, pr_number, head_sha, installation_id = _extract_pr(payload)
            except KeyError as exc:
                logger.error("pull_request payload missing field %s", exc)
                continue

            try:
                await analyze_pr(repo, pr_number, head_sha, installation_id)
            except Exception:
                logger.exception("analyze_pr failed for %s#%s", repo, pr_number)
        except Exception:
            # Last line of defence. Everything above assumes a job shape the producer
            # may not have sent; a consumer loop must pay for that with one message,
            # never with the process. The job is still acked by the `finally` below -
            # it cannot be executed, and re-queueing it would spin.
            logger.exception("unhandled error while processing job: %r", raw)
        finally:
            # Ack unconditionally: whatever branch handled (or dropped) the job
            # above, it's fully done now — never left in the processing list.
            # If Redis dies mid-ack, leave the job for orphan recovery on the
            # next start rather than killing the consumer.
            try:
                await ack_job(processing_key, raw)
            except (redis.exceptions.ConnectionError, redis.exceptions.TimeoutError, OSError):
                logger.warning("Redis lost during ack of %s — leaving job for recovery", processing_key)


def main() -> None:
    configure_redacting_logging()
    asyncio.run(run_worker())


if __name__ == "__main__":
    main()
