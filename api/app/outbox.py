"""Transactional outbox (Wave 4).

The failure this removes: a scan completes, the row is committed, and then the process
dies before the webhook/notification goes out. The side effect is gone and nothing
knows it was owed. Staging the intent in the SAME transaction as the scan makes the
side effect part of the commit — either both happened or neither did.

Dispatch is a separate reader:

* claim rows that are due (never dispatched, `next_attempt_at` in the past);
* dispatch them;
* on success, stamp `dispatched_at`;
* on failure, increment `attempts` and schedule a backoff.

The claim is an `UPDATE ... SET claimed_until = now + lease ... RETURNING id`, atomic on
both SQLite (3.35+) and PostgreSQL — a plain `FOR UPDATE SKIP LOCKED` releases its lock
when the selecting transaction ends, which let two workers dispatch the same row
(independent review, 2026-12-03). A worker that dies mid-dispatch leaves an expired
lease and the row is claimed again.

NOT YET WIRED: the worker loop does not run a dispatcher, so nothing consumes
`claim_due` in production. The helpers and their tests are the substrate; the consumer
lands with the hosted-mode work.

Delivery is at-least-once. A crash between dispatch and the `dispatched_at` stamp will
re-send, which is why a consumer must be idempotent on the payload's id — the standard
trade, and the honest one: at-most-once silently loses side effects.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Iterable, List, Optional

from sqlalchemy import select, update

# Caps the schedule so a permanently failing row does not push its next attempt past
# any useful horizon; 1h, 2h, 4h … max 6h.
MAX_BACKOFF = timedelta(hours=6)


@dataclass
class OutboxRow:
    id: int
    tenant_id: Optional[int]
    topic: str
    payload: dict
    attempts: int


def backoff_for(attempts: int) -> timedelta:
    """Exponential backoff from one minute, capped. attempts=0 → 1 min."""
    seconds = min(60 * (2 ** max(0, attempts)), int(MAX_BACKOFF.total_seconds()))
    return timedelta(seconds=seconds)


async def stage(session, topic: str, payload: dict, tenant_id: Optional[int] = None) -> None:
    """Append an outbox row INSIDE the caller's transaction. Never commits."""
    from app.db.models import ScanOutbox

    session.add(ScanOutbox(
        tenant_id=tenant_id,
        topic=topic[:64],
        payload=json.dumps(payload, default=str),
    ))


async def claim_due(
    session, *, limit: int = 50, topic: Optional[str] = None,
    lease_seconds: int = 60,
) -> List[OutboxRow]:
    """Claim due rows by LEASE and return them. Commits the claim itself.

    A plain `SELECT ... FOR UPDATE SKIP LOCKED` is not enough: the row lock is released
    the moment the selecting transaction ends, and the dispatch result is written in a
    later transaction — so two workers could dispatch the same row. The claim is
    therefore an `UPDATE ... SET claimed_until = now + lease ... RETURNING id`, which is
    atomic per row on both SQLite (3.35+) and PostgreSQL. A worker that dies mid-dispatch
    leaves an expired lease, and the row becomes claimable again.
    """
    from app.db.models import ScanOutbox

    now = datetime.utcnow()
    due = [
        ScanOutbox.dispatched_at.is_(None),
        (ScanOutbox.next_attempt_at.is_(None)) | (ScanOutbox.next_attempt_at <= now),
        (ScanOutbox.claimed_until.is_(None)) | (ScanOutbox.claimed_until <= now),
    ]
    candidates = select(ScanOutbox.id).where(*due).order_by(ScanOutbox.id).limit(limit)
    if topic is not None:
        candidates = candidates.where(ScanOutbox.topic == topic)
    ids = list((await session.execute(candidates)).scalars())
    if not ids:
        await session.commit()
        return []

    claim = (
        update(ScanOutbox)
        .where(ScanOutbox.id.in_(ids), *due)
        .values(claimed_until=now + timedelta(seconds=lease_seconds))
        .returning(ScanOutbox.id)
    )
    claimed_ids = list((await session.execute(claim)).scalars())
    await session.commit()

    rows = (await session.execute(
        select(ScanOutbox).where(ScanOutbox.id.in_(claimed_ids)).order_by(ScanOutbox.id)
    )).scalars().all()
    claimed: List[OutboxRow] = []
    for row in rows:
        try:
            payload = json.loads(row.payload)
        except (TypeError, ValueError):
            payload = {"_unparseable": row.payload}
        claimed.append(OutboxRow(
            id=row.id, tenant_id=row.tenant_id, topic=row.topic,
            payload=payload, attempts=row.attempts,
        ))
    return claimed


async def mark_dispatched(session, row_ids: Iterable[int]) -> None:
    from app.db.models import ScanOutbox

    ids = list(row_ids)
    if not ids:
        return
    for row in (await session.execute(
        select(ScanOutbox).where(ScanOutbox.id.in_(ids))
    )).scalars():
        row.dispatched_at = datetime.utcnow()
    await session.commit()


async def mark_failed(session, row_id: int, error: str) -> int:
    """Record one failed attempt and schedule the next. Returns the new attempt count."""
    from app.db.models import ScanOutbox

    row = await session.get(ScanOutbox, row_id)
    if row is None:
        return 0
    row.attempts = (row.attempts or 0) + 1
    row.last_error = (error or "")[:2000]
    row.next_attempt_at = datetime.utcnow() + backoff_for(row.attempts)
    await session.commit()
    return row.attempts
