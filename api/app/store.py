"""Scan persistence (Stage 2).

Thin async helpers over the ``scans`` table, shared by the API (create/read/list)
and the worker (mark running, complete, fail). Findings + analytics are stored as
JSON text on the row for the MVP — normalized into real tables in Phase 5.
"""

import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import and_, delete, func, or_, select, update

from app.analyzers.base import RULE_VERSION
from app.coverage import CAPABILITIES, is_coverage_conclusive, normalize_stored_analytics
from app.db.models import (
    AppSettings,
    AuditLog,
    FindingDismissal,
    Scan,
    WorkerHeartbeat,
)
from app.db.session import async_session
from app.outbox import SCAN_COMPLETED_TOPIC, stage
from app.tenants import set_session_tenant

# Settings validation contract, shared with settings_router.
# DERIVED from `coverage.CAPABILITIES`, not hand-kept: the literal list that used to
# live here named the eight rules that existed when it was written, so SQG010-SQG014
# were rejected with "must be a subset of SQG001..SQG007" and a user could not
# pre-configure them (independent review, 2026-12-04). SQG008 is absent from
# CAPABILITIES on purpose (specified, not built), so it stays absent here too.
RULE_IDS = frozenset(CAPABILITIES)
RETENTION_CHOICES = {30, 90, 365}
# Stamped onto every completed scan so a stored result records which revision of the
# rule set produced it. Imported from analyzers.base so the two can never drift — the
# hand-copied literal here stopped half-way once (RULE_VERSION went 1.1 while this kept
# stamping 1.0), caught in the 2026-11-12 audit and locked by test_stored_scan_rule_version_matches_engine.
SQG_RULES_VERSION = RULE_VERSION
_DEFAULT_BLOCKED = ["SQG001", "SQG002"]  # fake-dep + secret: the safest block defaults

# How stale a running scan's heartbeat may get before we declare its worker dead.
# 5 minutes matches the watchdog docs/ARCHITECTURE.md already promises for Check Runs
# ("no orphaned spinners") and is comfortably above the worker's 20s stamp interval,
# so a slow analyzer or a GC pause can never be mistaken for a crash.
STALE_LEASE_SECONDS = 300

logger = logging.getLogger("store")


def _iso_utc(dt: Optional[datetime]) -> Optional[str]:
    """Serialize a stored (naive-UTC) timestamp as a tz-aware ISO string.

    Timestamps are written with ``datetime.utcnow()`` — correct UTC, but naive. A
    naive ``.isoformat()`` ("2026-06-29T11:21:00") is parsed by the browser as LOCAL
    time, skewing relative times by the viewer's offset. Tagging it UTC ("…+00:00")
    makes ``new Date(...)`` parse it correctly everywhere.
    """
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc).isoformat()


def _audit(session, action: str, details: dict) -> None:
    """Stage an immutable audit-trail row inside the caller's transaction.

    Every scan lifecycle transition is recorded so a non-technical owner (and any
    future compliance review) can answer "what did the Guard do, and when" without
    trusting the mutable scan row. Best-effort detail payload, never secrets.
    """
    session.add(AuditLog(action=action, details=json.dumps(details, default=str)))


async def record_event(action: str, details: dict) -> None:
    """Record a standalone audit-trail event not tied to a scan row — e.g. a PR
    analysis failure. PR analysis has no persisted DB row the way a whole-repo
    scan does (the Check Run on GitHub is its own user-facing record), so this is
    the only durable trail of "the gate hit an internal error and didn't finish"
    for operational visibility."""
    async with async_session() as session:
        _audit(session, action, details)
        await session.commit()


async def create_scan(source: str, ref: str, tenant_id: Optional[int] = None) -> int:
    """Insert a queued scan row and return its id.

    ``tenant_id`` stays None in open (single-install) mode on purpose: attributing an
    anonymous scan to a real customer would be a lie the quota and RLS layers then act
    on.
    """
    async with async_session() as session:
        # The GUC must be set for the INSERT as well as for a SELECT: a PostgreSQL
        # RLS policy with a WITH CHECK rejects a row whose tenant does not match
        # `current_setting('app.tenant_id')`. Writing the correct tenant_id into the
        # row is not the same thing, and the difference only shows on Postgres.
        if tenant_id is not None:
            await set_session_tenant(session, tenant_id)
        scan = Scan(source=source, ref=ref, status="queued", tenant_id=tenant_id)
        session.add(scan)
        await session.flush()  # assigns scan.id without closing the transaction
        _audit(session, "scan.created", {"scan_id": scan.id, "source": source, "ref": ref})
        await session.commit()  # single atomic commit: scan row + audit row together
        assert scan.id is not None  # flushed above; mypy needs the narrowing
        return scan.id


async def mark_running(scan_id: int) -> None:
    """Flip a queued scan to running when the worker picks it up."""
    async with async_session() as session:
        scan = await session.get(Scan, scan_id)
        if scan is None:
            logger.warning("mark_running: scan_id=%s not found, skipping", scan_id)
            return
        scan.status = "running"
        scan.heartbeat_at = datetime.utcnow()  # open the liveness lease
        _audit(session, "scan.running", {"scan_id": scan_id})
        await session.commit()


async def update_progress(scan_id: int, payload: dict) -> None:
    """Record live scan progress (phase/index while running). Best-effort: a failure
    here must never fail the scan, so callers swallow exceptions."""
    async with async_session() as session:
        scan = await session.get(Scan, scan_id)
        if scan is None:
            return
        scan.progress = json.dumps(payload, default=str)
        scan.heartbeat_at = datetime.utcnow()  # same UPDATE — no extra round trip
        await session.commit()


async def touch_scan_heartbeat(scan_id: int) -> None:
    """Renew a running scan's liveness lease. Best-effort, like update_progress.

    Progress only advances between analyzers, so a single analyzer running near its
    90s budget could otherwise let the lease lapse mid-scan and get a healthy scan
    reconciled out from under itself.
    """
    async with async_session() as session:
        scan = await session.get(Scan, scan_id)
        if scan is None:
            return
        scan.heartbeat_at = datetime.utcnow()
        await session.commit()


async def fail_stale_scan(scan_id: int, cutoff: datetime, reason: str) -> bool:
    """Atomically fail a scan only if it is still running and still stale.

    The stale-id SELECT and this write are deliberately separate statements; the
    WHERE clause re-checks the *current* state at write time. A worker that completed
    the scan or renewed its heartbeat after selection therefore wins the race.
    Returns True only when this statement actually transitioned the row.
    """
    async with async_session() as session:
        result = await session.execute(
            update(Scan)
            .where(
                Scan.id == scan_id,
                Scan.status == "running",
                or_(
                    Scan.heartbeat_at < cutoff,
                    and_(Scan.heartbeat_at.is_(None), Scan.created_at < cutoff),
                ),
            )
            .values(
                status="failed",
                error=reason[:2000],
                progress=None,
                completed_at=datetime.utcnow(),
            )
        )
        updated = int(getattr(result, "rowcount", 0) or 0)
        if updated:
            _audit(session, "scan.failed", {"scan_id": scan_id, "reason": reason[:500]})
        await session.commit()
    return bool(updated)


async def reconcile_stale_scans() -> list[int]:
    """Fail every running scan whose worker lease has lapsed; return their ids.

    A worker that dies mid-scan leaves the row at "running" forever. Because the
    dashboard's headline numbers come only from *completed* scans, that stuck row
    silently leaves the previous scan on screen as if it were the current result —
    the "stale results" symptom. Failing it honestly makes the gap visible instead.

    Candidate selection is only a hint: :func:`fail_stale_scan` re-checks status and
    lease in one conditional UPDATE, so a completion or renewal after selection is
    never overwritten by this reconciler.
    """
    cutoff = datetime.utcnow() - timedelta(seconds=STALE_LEASE_SECONDS)
    async with async_session() as session:
        stale_ids = (
            await session.execute(
                select(Scan.id).where(
                    Scan.status == "running",
                    or_(
                        Scan.heartbeat_at < cutoff,
                        # Pre-upgrade rows (and any scan that died before its first
                        # stamp) have no heartbeat — fall back to when it was created.
                        Scan.heartbeat_at.is_(None) & (Scan.created_at < cutoff),
                    ),
                )
            )
        ).scalars().all()

    stale_ids_clean = [sid for sid in stale_ids if sid is not None]
    failed_ids: list[int] = []
    reason = (
        f"worker heartbeat lease expired (no update for over {STALE_LEASE_SECONDS}s) — "
        "the worker process most likely stopped mid-scan. No results were produced; "
        "re-run the scan."
    )
    for scan_id in stale_ids_clean:
        if await fail_stale_scan(scan_id, cutoff, reason):
            failed_ids.append(scan_id)
    if failed_ids:
        logger.warning("reconciled %d stale running scan(s): %s", len(failed_ids), failed_ids)
    return failed_ids


async def touch_worker_heartbeat() -> None:
    """Stamp the global worker-liveness row, whether or not a scan is in flight."""
    async with async_session() as session:
        row = await session.get(WorkerHeartbeat, 1)
        if row is None:
            session.add(WorkerHeartbeat(id=1, updated_at=datetime.utcnow()))
        else:
            row.updated_at = datetime.utcnow()
        await session.commit()


async def get_worker_heartbeat() -> Optional[datetime]:
    """When a worker last reported in, or None if one never has."""
    async with async_session() as session:
        row = await session.get(WorkerHeartbeat, 1)
        return row.updated_at if row is not None else None


async def record_ingest_provenance(
    scan_id: int,
    *,
    resolved_sha: Optional[str],
    content_hash: str,
    file_count: int,
) -> None:
    """Record exactly what was ingested, before analysis begins.

    Written up front deliberately: a scan that dies during analysis still proves which
    snapshot it was looking at. It also answers the question behind "is this stale?" —
    a re-scan of unchanged code yields a NEW scan id with a MATCHING content hash,
    which is evidence of a fresh run, not of a cached one.
    """
    async with async_session() as session:
        scan = await session.get(Scan, scan_id)
        if scan is None:
            logger.warning("record_ingest_provenance: scan_id=%s not found", scan_id)
            return
        scan.resolved_sha = resolved_sha
        scan.content_hash = content_hash
        scan.file_count = file_count
        scan.ingested_at = datetime.utcnow()
        await session.commit()


async def complete_scan(scan_id: int, result: dict) -> None:
    """Persist a finished scan's analytics + findings and mark it completed.

    ``result`` is the dict returned by ``app.scan.run_scan``.
    """
    analytics = result.get("analytics", {})
    async with async_session() as session:
        scan = await session.get(Scan, scan_id)
        if scan is None:
            logger.warning("complete_scan: scan_id=%s not found, result dropped", scan_id)
            return
        # NOTE: the tenant cannot be scoped HERE, and that is not an oversight. This
        # method must READ the row to learn which tenant it belongs to, so a session
        # that cannot see across tenants returns None and the result is dropped
        # silently. The worker therefore runs as a role that can cross tenants
        # (`BYPASSRLS`), which `tenants.assert_worker_can_cross_tenants` refuses to
        # start without on PostgreSQL. Setting the GUC after the read would be a
        # no-op on the read that mattered.
        scan.status = "completed"
        scan.files_scanned = analytics.get("files_scanned", 0)
        scan.files_skipped = analytics.get("files_skipped", 0)
        scan.duration_ms = result.get("duration_ms")
        scan.analytics_json = json.dumps(analytics)
        scan.findings_json = json.dumps(result.get("findings", []))
        scan.skipped_json = json.dumps(result.get("skipped", []))
        scan.suppressed_json = json.dumps(result.get("suppressed", []))
        coverage = result.get("coverage")
        scan.coverage_json = json.dumps(coverage) if coverage else None
        groups = result.get("groups")
        scan.groups_json = json.dumps(groups) if groups else None
        scan.engine_versions_json = json.dumps({
            "rules_version": SQG_RULES_VERSION,
            "engines": result.get("engine_versions", {}),
        })
        scan.progress = None  # finished — clear live progress
        scan.completed_at = datetime.utcnow()
        would_block = analytics.get("would_block", 0)
        _audit(session, "scan.completed", {
            "scan_id": scan_id,
            "total_findings": analytics.get("total_findings", 0),
            "block_eligible": analytics.get("block_eligible", 0),
            "would_block": would_block,
            "files_scanned": scan.files_scanned,
        })
        # Shadow gate: a separate, explicit trail row when enforcement WOULD have
        # blocked — recorded only; no merge is ever blocked (real blocking is Phase 9).
        if would_block:
            _audit(session, "scan.shadow_block", {
                "scan_id": scan_id,
                "would_block": would_block,
                "note": "shadow only — no block was applied",
            })
        # Wave 4: normalize the findings into their own table in the SAME transaction,
        # so a completed scan can be queried by rule without parsing a JSON blob, and
        # so the two representations can never disagree about what the scan found.
        await _persist_scan_findings(
            session, scan_id, scan.tenant_id, result.get("findings", [])
        )
        # The outbox row is staged in THIS transaction, before the commit. That is the
        # whole point of the outbox: if the process dies after the commit, the intent
        # to notify is already durable, and the dispatcher sends it on the next pass.
        # Staging it after the commit would be the fire-and-forget write the outbox
        # exists to replace.
        await stage(
            session,
            SCAN_COMPLETED_TOPIC,
            {
                "scan_id": scan_id,
                "status": "completed",
                "total_findings": analytics.get("total_findings", 0),
                "block_eligible": analytics.get("block_eligible", 0),
                "would_block": would_block,
                "files_scanned": scan.files_scanned,
                "completed_at": _iso_utc(scan.completed_at),
            },
            tenant_id=scan.tenant_id,
        )
        await session.commit()


async def _persist_scan_findings(session, scan_id: int, tenant_id, findings) -> None:
    """Upsert one row per finding. Idempotent on (scan_id, occurrence_id).

    A re-run of ``complete_scan`` (a retried job) must not duplicate rows, so an
    existing occurrence is skipped rather than inserted again. Rows that the NEW result
    no longer contains are deleted in the same transaction: skipping alone left a stale
    row beside a replaced JSON blob — a URL scan re-cloning a moved branch produces a
    different finding set — so the two representations COULD disagree, contrary to what
    this function's caller claims (independent review, 2026-12-04).
    """
    from app.db.models import ScanFinding

    if not isinstance(findings, list):
        return
    existing = set(
        (
            await session.execute(
                select(ScanFinding.occurrence_id).where(ScanFinding.scan_id == scan_id)
            )
        ).scalars()
    )
    kept: set = set()
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        occurrence = str(finding.get("occurrence_id") or finding.get("fingerprint") or "")
        if not occurrence:
            continue
        kept.add(occurrence[:32])
        if occurrence in existing:
            continue
        session.add(ScanFinding(
            scan_id=scan_id,
            tenant_id=tenant_id,
            occurrence_id=occurrence[:32],
            fingerprint=str(finding.get("fingerprint") or "")[:64],
            rule_id=str(finding.get("rule_id") or "")[:16],
            category=str(finding.get("category") or "")[:32],
            input_class=str(finding.get("input_class") or "")[:80],
            tier=str(finding.get("tier") or "HEURISTIC")[:24],
            confidence=str(finding.get("confidence") or "MEDIUM")[:16],
            file_path=str(finding.get("file_path") or "")[:1024],
            line_start=int(finding.get("line_start") or 1),
        ))
        existing.add(occurrence)
    stale = existing - kept
    if stale:
        await session.execute(
            delete(ScanFinding).where(
                ScanFinding.scan_id == scan_id,
                ScanFinding.occurrence_id.in_(sorted(stale)),
            )
        )


async def fail_scan(scan_id: int, reason: str, tenant_id: Optional[int] = None) -> None:
    """Mark a scan failed with a human-readable reason (never a silent drop).

    ``tenant_id`` matters on PostgreSQL: without the GUC the fail-closed policy hides
    the row, `session.get` returns None, and this function logs "failure reason
    dropped" while the caller tells the user the scan WAS recorded as failed. The row
    then stays "queued" forever. A caller that knows the tenant must pass it
    (independent review, 2026-12-04).
    """
    async with async_session() as session:
        if tenant_id is not None:
            await set_session_tenant(session, tenant_id)
        scan = await session.get(Scan, scan_id)
        if scan is None:
            logger.warning("fail_scan: scan_id=%s not found, failure reason dropped: %s", scan_id, reason[:200])
            return
        scan.status = "failed"
        scan.error = reason[:2000]
        scan.progress = None  # finished — clear live progress
        scan.completed_at = datetime.utcnow()
        _audit(session, "scan.failed", {"scan_id": scan_id, "reason": reason[:500]})
        await session.commit()


def _row_to_dict(scan: Scan, *, include_findings: bool = False) -> dict:
    # Narrow before loads(): these columns are nullable, and getattr(...) does not
    # narrow the attribute for mypy.
    coverage_json = getattr(scan, "coverage_json", None)
    groups_json = getattr(scan, "groups_json", None)
    progress_json = getattr(scan, "progress", None)
    engine_versions_json = getattr(scan, "engine_versions_json", None)
    analytics = json.loads(scan.analytics_json) if scan.analytics_json else None
    coverage = json.loads(coverage_json) if coverage_json else None
    normalize_stored_analytics(analytics, coverage)
    data = {
        "id": scan.id,
        "source": scan.source,
        "ref": scan.ref,
        "status": scan.status,
        "files_scanned": scan.files_scanned,
        "files_skipped": scan.files_skipped,
        # The honest denominator. files_scanned is what was read; files_total is the
        # eligible universe, so a client can say "43 of 15,703" instead of 43 of 43.
        "files_total": (analytics or {}).get("files_total", scan.files_scanned),
        "files_read": (analytics or {}).get("files_read", scan.files_scanned),
        "unexamined_files": (analytics or {}).get("unexamined_files", 0),
        "unexamined_by_reason": (analytics or {}).get("unexamined_by_reason", {}),
        "truncated": bool((analytics or {}).get("truncated", False)),
        "budget_bytes": (analytics or {}).get("budget_bytes", 0),
        "duration_ms": scan.duration_ms,
        "error": scan.error,
        "analytics": analytics,
        "coverage": coverage,
        "groups": json.loads(groups_json) if groups_json else None,
        "progress": json.loads(progress_json) if progress_json else None,
        # Provenance — what was analyzed, so the result can be re-derived and checked.
        "resolved_sha": getattr(scan, "resolved_sha", None),
        "content_hash": getattr(scan, "content_hash", None),
        "file_count": getattr(scan, "file_count", None),
        "ingested_at": _iso_utc(getattr(scan, "ingested_at", None)),
        "engine_versions": (
            json.loads(engine_versions_json)
            if engine_versions_json else None
        ),
        "skipped": json.loads(scan.skipped_json) if scan.skipped_json else [],
        "suppressed": json.loads(scan.suppressed_json) if scan.suppressed_json else [],
        "created_at": _iso_utc(scan.created_at),
        "completed_at": _iso_utc(scan.completed_at),
        "heartbeat_at": _iso_utc(getattr(scan, "heartbeat_at", None)),
    }
    if include_findings:
        data["findings"] = json.loads(scan.findings_json) if scan.findings_json else []
    return data


async def _scope_to_tenant(session, statement, tenant_id: Optional[int]):
    """Apply the tenant to the TRANSACTION and to the STATEMENT.

    Both are needed and neither is redundant:

    * ``set_session_tenant`` is what PostgreSQL row-level security reads
      (``current_setting('app.tenant_id')``). Without it the policy is fail-closed and
      a tenant-scoped query returns ZERO rows — the failure that made this wiring land.
      It is a no-op on SQLite, which has no RLS.
    * ``Scan.tenant_id == tenant_id`` is the filter SQLite can enforce, and on Postgres
      it is the second, independent predicate — so a missing GUC hides rows rather than
      exposing them.

    ``tenant_id is None`` means single-install mode and adds NO predicate: it must never
    become ``or tenant_id is NULL``, which would hand a tenant every anonymous row.
    """
    if tenant_id is None:
        return statement
    await set_session_tenant(session, tenant_id)
    return statement.where(Scan.tenant_id == tenant_id)


async def get_scan(scan_id: int, tenant_id: Optional[int] = None) -> Optional[dict]:
    """Full scan detail (incl. findings) for GET /api/scans/{id}; None if missing.

    With a tenant, another tenant's scan is "missing" rather than forbidden: the
    difference between 404 and 403 is itself an existence oracle.
    """
    async with async_session() as session:
        statement = await _scope_to_tenant(
            session, select(Scan).where(Scan.id == scan_id), tenant_id
        )
        scan = (await session.execute(statement)).scalars().first()
        if scan is None:
            return None
        data = _row_to_dict(scan, include_findings=True)
        if scan.status == "queued":
            # Queue context for the dashboard: how many queued scans precede this one.
            # 0 = next up. A RUNNING scan is not queued and counts for nobody.
            data["queue_position"] = await _queued_ahead(
                session, scan_id, tenant_id=tenant_id
            )
        return data


async def _queued_ahead(session, scan_id: int, tenant_id: Optional[int] = None) -> int:
    """Count queued scans with a smaller id — FIFO, because enqueue follows
    create_scan and ids are assigned at creation. The count self-corrects on every
    poll; if orphan-requeue ever returns jobs out of id order, the position is
    advisory UI information, not a guarantee (the Redis LPOS order is the truth the
    worker consumes — this number is what a human reads).

    Tenant-scoped like the row it describes: a queue position counted across every
    tenant would disclose how busy somebody else's install is.
    """
    statement = (
        select(func.count())
        .select_from(Scan)
        .where(Scan.status == "queued", Scan.id < scan_id)
    )
    statement = await _scope_to_tenant(session, statement, tenant_id)
    result = await session.execute(statement)
    return int(result.scalar_one())


async def list_scans(
    limit: int = 50, offset: int = 0, tenant_id: Optional[int] = None
) -> list[dict]:
    """Most-recent scans first (summary only, no findings) for the dashboard list."""
    async with async_session() as session:
        statement = await _scope_to_tenant(
            session, select(Scan).order_by(Scan.id.desc()).limit(limit).offset(offset),
            tenant_id,
        )
        rows = (await session.execute(statement)).scalars().all()
        return [_row_to_dict(row) for row in rows]


async def count_scans(tenant_id: Optional[int] = None) -> int:
    """Total scan count (all statuses) — pagination metadata for the scans list.

    Scoped with the list it describes. An unscoped total beside a scoped list would
    leak another tenant's volume, and would report a "has_more" that never comes.
    """
    async with async_session() as session:
        statement = await _scope_to_tenant(
            session, select(func.count()).select_from(Scan), tenant_id
        )
        return (await session.execute(statement)).scalar_one()


# Cap how many completed scans a summary rolls up over. Analytics are stored as a
# JSON blob per row (see module docstring), so the rollup happens in Python, not
# SQL — an unbounded history would mean loading everything into memory. Capped,
# never silently: `scanned_in_range` always reports exactly how many were rolled up.
SUMMARY_SCAN_CAP = 2000


async def summarize_scans(
    since: Optional[datetime] = None, tenant_id: Optional[int] = None
) -> dict:
    """Cross-scan rollup for the dashboard overview: clean-pass-rate, totals,
    by-rule, top-files — computed server-side instead of the client re-deriving
    it from a capped scan list on every poll."""
    async with async_session() as session:
        query = select(Scan).where(Scan.status == "completed")
        if since is not None:
            query = query.where(Scan.created_at >= since)
        query = await _scope_to_tenant(
            session, query.order_by(Scan.id.desc()).limit(SUMMARY_SCAN_CAP), tenant_id
        )
        rows = (await session.execute(query)).scalars().all()

    total_findings = 0
    certain_total = 0
    clean_count = 0
    incomplete_count = 0
    by_rule: dict[str, int] = {}
    by_file: dict[str, int] = {}
    for row in rows:
        a = json.loads(row.analytics_json) if row.analytics_json else None
        if not a:
            continue
        coverage = json.loads(row.coverage_json) if row.coverage_json else None
        normalize_stored_analytics(a, coverage)
        total_findings += a.get("total_findings", 0)
        certain_total += a.get("by_confidence", {}).get("CERTAIN", 0)
        # A clean count requires a current, row-verifiable coverage contract; old
        # contradictory CLEAN JSON is normalized above and cannot enter the numerator.
        if a.get("clean") and is_coverage_conclusive(coverage):
            clean_count += 1
        if (
            a.get("rules_incomplete")
            or a.get("unexamined_files")
            or a.get("truncated")
            or a.get("legacy_unverified")
        ):
            incomplete_count += 1
        for rule_id, n in a.get("by_rule", {}).items():
            by_rule[rule_id] = by_rule.get(rule_id, 0) + n
        for f in a.get("top_files", []):
            by_file[f["file_path"]] = by_file.get(f["file_path"], 0) + f["count"]

    completed = len(rows)
    top_files = sorted(by_file.items(), key=lambda kv: kv[1], reverse=True)[:10]
    return {
        "scanned_in_range": completed,
        # No completed scans is "no data", not a 100% pass rate.
        "clean_pass_rate": round(clean_count / completed * 100) if completed else None,
        # How many of those scans had at least one check that couldn't finish — the
        # caveat that belongs next to any pass rate.
        "scans_with_incomplete_coverage": incomplete_count,
        "certain_total": certain_total,
        "findings_total": total_findings,
        "by_rule": by_rule,
        "top_files": [{"file_path": p, "count": n} for p, n in top_files],
    }


async def list_audit(limit: int = 100) -> list[dict]:
    """Most-recent audit entries first — the tamper-evident trail of Guard actions."""
    async with async_session() as session:
        rows = (
            await session.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(limit))
        ).scalars().all()
        return [
            {
                "id": row.id,
                "action": row.action,
                "details": json.loads(row.details) if row.details else None,
                "created_at": _iso_utc(row.created_at),
            }
            for row in rows
        ]


def _settings_to_dict(s: AppSettings) -> dict:
    return {
        "block_mode": s.block_mode,
        "blocked_rules": json.loads(s.blocked_rules) if s.blocked_rules else [],
        "retention_days": s.retention_days,
        "updated_at": _iso_utc(s.updated_at),
    }


def _new_settings_row() -> AppSettings:
    return AppSettings(
        id=1, block_mode=False, blocked_rules=json.dumps(_DEFAULT_BLOCKED), retention_days=90
    )


async def get_settings() -> dict:
    """Global gate settings (the single id=1 row), seeding defaults on first read."""
    async with async_session() as session:
        row = await session.get(AppSettings, 1)
        if row is None:
            row = _new_settings_row()
            session.add(row)
            await session.commit()
            await session.refresh(row)
        return _settings_to_dict(row)


async def update_settings(patch: dict) -> dict:
    """Partial-update the settings row and audit it. Caller validates the payload."""
    async with async_session() as session:
        row = await session.get(AppSettings, 1)
        if row is None:
            row = _new_settings_row()
            session.add(row)
            await session.flush()
        if "block_mode" in patch:
            row.block_mode = bool(patch["block_mode"])
        if "blocked_rules" in patch:
            row.blocked_rules = json.dumps([r for r in patch["blocked_rules"] if r in RULE_IDS])
        if "retention_days" in patch:
            row.retention_days = int(patch["retention_days"])
        row.updated_at = datetime.utcnow()
        _audit(session, "settings.updated", _settings_to_dict(row))
        await session.commit()
        await session.refresh(row)
        return _settings_to_dict(row)


# --- finding dismissals (Wave 3C) -------------------------------------------------
#
# A dismissal is a user's claim; an adjudication is a verdict. Every write here is
# audited, and `adjudicate_dismissal` refuses to move a row out of `pending` twice so
# one verdict cannot be quietly rewritten into another.

def _dismissal_to_dict(row) -> dict:
    return {
        "id": row.id,
        "scan_id": row.scan_id,
        "fingerprint": row.fingerprint,
        "rule_id": row.rule_id,
        "input_class": row.input_class,
        "reason_code": row.reason_code,
        "actor": row.actor,
        "note": row.note,
        "created_at": _iso_utc(row.created_at),
        "adjudication_status": row.adjudication_status,
        "adjudicator": row.adjudicator,
        "adjudicated_at": _iso_utc(row.adjudicated_at),
        "adjudication_note": row.adjudication_note,
    }


async def create_dismissal(
    scan_id: int,
    fingerprint: str,
    reason_code: str,
    *,
    actor: str = "anonymous",
    note: Optional[str] = None,
    rule_id: Optional[str] = None,
    input_class: Optional[str] = None,
) -> dict:
    """Record a dismissal. Idempotent per (scan, fingerprint, actor).

    A retried POST must not create a second row and must not reset an adjudicated one.
    """
    async with async_session() as session:
        existing = (
            await session.execute(
                select(FindingDismissal).where(
                    and_(
                        FindingDismissal.scan_id == scan_id,
                        FindingDismissal.fingerprint == fingerprint,
                    )
                )
            )
        ).scalars().first()
        if existing is not None:
            return _dismissal_to_dict(existing)
        row = FindingDismissal(
            scan_id=scan_id, fingerprint=fingerprint, reason_code=reason_code,
            actor=actor, note=note, rule_id=rule_id, input_class=input_class,
            adjudication_status="pending",
        )
        session.add(row)
        await session.flush()
        _audit(session, "finding.dismissed", {
            "scan_id": scan_id, "fingerprint": fingerprint,
            "reason_code": reason_code, "actor": actor, "rule_id": rule_id,
        })
        await session.commit()
        await session.refresh(row)
        return _dismissal_to_dict(row)


async def get_dismissal(dismissal_id: int) -> Optional[dict]:
    async with async_session() as session:
        row = await session.get(FindingDismissal, dismissal_id)
        return _dismissal_to_dict(row) if row is not None else None


async def list_dismissals(
    *, scan_id: Optional[int] = None, status: Optional[str] = None, limit: int = 200
) -> list[dict]:
    async with async_session() as session:
        statement = select(FindingDismissal).order_by(FindingDismissal.id.desc())
        if scan_id is not None:
            statement = statement.where(FindingDismissal.scan_id == scan_id)
        if status is not None:
            statement = statement.where(FindingDismissal.adjudication_status == status)
        rows = (await session.execute(statement.limit(limit))).scalars().all()
        return [_dismissal_to_dict(row) for row in rows]


async def adjudicate_dismissal(
    dismissal_id: int, status: str, *, adjudicator: str, note: Optional[str] = None
) -> Optional[dict]:
    """Set the verdict on a pending dismissal. Returns None if it does not exist.

    Raises ValueError when the row is not `pending` or the status is not a verdict:
    the adapter layer turns that into a 409/422. Re-adjudication is refused because a
    second verdict on the same evidence would let an audit trail say two things.
    """
    from app.dismissals import ADJUDICATION_VERDICTS

    if status not in ADJUDICATION_VERDICTS:
        raise ValueError(f"not an adjudication verdict: {status!r}")
    async with async_session() as session:
        row = await session.get(FindingDismissal, dismissal_id)
        if row is None:
            return None
        if row.adjudication_status != "pending":
            raise ValueError(
                f"dismissal {dismissal_id} is already {row.adjudication_status}"
            )
        row.adjudication_status = status
        row.adjudicator = adjudicator
        row.adjudicated_at = datetime.utcnow()
        row.adjudication_note = note
        _audit(session, "finding_dismissal.adjudicated", {
            "dismissal_id": dismissal_id, "status": status,
            "adjudicator": adjudicator, "rule_id": row.rule_id,
        })
        await session.commit()
        await session.refresh(row)
        return _dismissal_to_dict(row)


async def dismissal_facts() -> list[dict]:
    """Every dismissal's calibration-relevant fields, for `dismissals.recalibrate`."""
    async with async_session() as session:
        rows = (await session.execute(select(FindingDismissal))).scalars().all()
        return [
            {
                "status": row.adjudication_status,
                "rule_id": row.rule_id or "",
                "input_class": row.input_class or "",
                "fingerprint": row.fingerprint or "",
            }
            for row in rows
        ]


async def record_breaker_events(events) -> None:
    """Audit every stratum that lost its licence to block.

    A gate that quietly stops blocking is a security-relevant change, so it cannot be
    visible only in a metrics file nobody reads.
    """
    if not events:
        return
    async with async_session() as session:
        for event in events:
            _audit(session, "calibration.blocking_disabled", event.to_detail())
        await session.commit()
