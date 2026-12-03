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

On PostgreSQL the claim is `FOR UPDATE SKIP LOCKED`, so two workers cannot dispatch the
same row. SQLite has no such clause and a single writer, so the plain claim is correct
there; the difference is stated rather than hidden.

Delivery is at-least-once. A crash between dispatch and the `dispatched_at` stamp will
re-send, which is why a consumer must be idempotent on the payload's id — the standard
trade, and the honest one: at-most-once silently loses side effects.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Iterable, List, Optional

from sqlalchemy import select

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


async def claim_due(session, *, limit: int = 50, topic: Optional[str] = None) -> List[OutboxRow]:
    """Rows that are due now, oldest first. Does not mark them; the caller owns that.

    Commits nothing: the caller decides when the dispatch result is durable.
    """
    from app.db.models import ScanOutbox

    now = datetime.utcnow()
    statement = (
        select(ScanOutbox)
        .where(
            ScanOutbox.dispatched_at.is_(None),
            (ScanOutbox.next_attempt_at.is_(None))
            | (ScanOutbox.next_attempt_at <= now),
        )
        .order_by(ScanOutbox.id)
        .limit(limit)
    )
    if topic is not None:
        statement = statement.where(ScanOutbox.topic == topic)
    bind = getattr(session, "bind", None)
    if getattr(getattr(bind, "dialect", None), "name", "") == "postgresql":
        # Two workers must not dispatch the same row. SKIP LOCKED is a PG feature;
        # SQLite has a single writer, so the plain claim is correct there.
        statement = statement.with_for_update(skip_locked=True)
    rows = (await session.execute(statement)).scalars().all()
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
