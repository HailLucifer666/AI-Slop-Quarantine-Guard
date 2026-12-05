"""Transactional outbox (Wave 4).

The failure this removes: a scan completes, the row is committed, and then the process
dies before the webhook/notification goes out. The side effect is gone and nothing
knows it was owed. Staging the intent in the SAME transaction as the scan makes the
side effect part of the commit — either both happened or neither did.

Three parts, and all three are wired:

* **Producer** — `store.complete_scan` stages `scan.completed` before its commit.
* **Dispatcher** — `dispatch_outbox_once`, called once per `worker.run_worker` loop.
* **Delivery** — a handler per topic, registered with `@handles(topic)` so a topic and
  its handler are declared in one place and `stage()`-ing a topic nobody handles fails
  in the row (`no handler registered`) rather than silently.

Claim → dispatch → mark, with an expiring lease:

* claim rows that are due (never dispatched, `next_attempt_at` in the past);
* dispatch them;
* on success, stamp `dispatched_at`;
* on failure, increment `attempts` and schedule a backoff.

The claim is an `UPDATE ... SET claimed_until = now + lease ... RETURNING id`, atomic on
both SQLite (3.35+) and PostgreSQL — a plain `FOR UPDATE SKIP LOCKED` releases its lock
when the selecting transaction ends, which let two workers dispatch the same row
(independent review, 2026-12-03). A worker that dies mid-dispatch leaves an expired
lease and the row is claimed again.

SCOPE OF THAT LEASE, stated because it is easy to over-read: 60 seconds proves
single-claim ownership for a batch that finishes inside it. One `dispatch_outbox_once`
pass can run `limit` (50) rows × `WEBHOOK_TIMEOUT_S` (10s), so a slow receiver can
outlive the lease and a second worker may re-claim rows mid-batch. Delivery is
at-least-once, so duplicates are tolerated rather than lost — but the lease bounds
DUPLICATION, it does not eliminate it (independent review, 2026-12-04).

Delivery is at-least-once. A crash between dispatch and the `dispatched_at` stamp will
re-send, which is why a consumer must be idempotent on `outbox_id` — the standard
trade, and the honest one: at-most-once silently loses side effects.

THE `last_error` COLUMN RECORDS THE OUTCOME OF THE LAST ATTEMPT, not only errors. A
dispatched row with "skipped: no destination" was handled correctly and had nowhere to
send; an empty note beside a `dispatched_at` means delivered without comment. Nothing
here invents a second column for that distinction.

CROSS-TENANT BY CONSTRUCTION. `claim_due` selects every tenant's due rows — it cannot
filter by tenant, because the dispatcher learns a row's tenant by reading the row. Under
`FORCE ROW LEVEL SECURITY` that select returns nothing, so the outbox would drain silently
on PostgreSQL. The worker role is therefore required to hold BYPASSRLS, and
`tenants.assert_worker_can_cross_tenants` refuses to start a tenant-mode worker without
it. This is the one place tenancy and the outbox intersect, and it is a deployment
requirement rather than something code can paper over.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Awaitable, Callable, Dict, Iterable, List, Optional

from sqlalchemy import select, update

# Caps the schedule so a permanently failing row does not push its next attempt past
# any useful horizon; 1h, 2h, 4h … max 6h.
MAX_BACKOFF = timedelta(hours=6)

SCAN_COMPLETED_TOPIC = "scan.completed"

# How long a webhook delivery may take before the attempt counts as failed and backs
# off. Long enough for a slow receiver, short enough that one bad endpoint cannot hold
# the dispatcher for a whole loop iteration.
WEBHOOK_TIMEOUT_S = 10.0

# A dispatched row that had nowhere to go says so, rather than looking like a delivery
# that vanished. Exported so a test asserts the wording instead of guessing it.
SKIPPED_NO_DESTINATION = "skipped: no destination"


@dataclass
class OutboxRow:
    id: int
    tenant_id: Optional[int]
    topic: str
    payload: dict
    attempts: int


def backoff_for(attempts: int) -> timedelta:
    """Exponential backoff from one minute, capped.

    ``attempts`` is the count BEFORE this failure is recorded in one reading and AFTER
    in another, so state the mapping rather than a phrase: 1 -> 2 min, 2 -> 4 min, ...
    to the 6h cap. `mark_failed` increments `attempts` first, so the FIRST retry after a
    failure is 2 minutes, not 1 (independent review, 2026-12-04).
    """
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


async def mark_dispatched(session, row_ids: Iterable[int], outcome: str = "") -> None:
    """Stamp `dispatched_at`, and record the delivery note when there is one.

    ``outcome`` lands in `last_error` because the column is "what happened on the last
    attempt" — see the module docstring. Empty CLEARS the field: leaving a previous
    attempt's failure text on a row that has since been delivered made "delivered with a
    stale error" indistinguishable from "delivered without comment" (independent review,
    2026-12-04).
    """
    from app.db.models import ScanOutbox

    ids = list(row_ids)
    if not ids:
        return
    for row in (await session.execute(
        select(ScanOutbox).where(ScanOutbox.id.in_(ids))
    )).scalars():
        row.dispatched_at = datetime.utcnow()
        row.last_error = outcome[:2000] if outcome else None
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


# --- delivery ----------------------------------------------------------------------
#
# A handler takes the claimed row and returns a NOTE for the record: "" when the
# delivery speaks for itself, or a short reason when it did not send. It raises on a
# real failure, which becomes an attempt + backoff.

Handler = Callable[[OutboxRow], Awaitable[str]]
_HANDLERS: Dict[str, Handler] = {}


def handles(topic: str) -> Callable[[Handler], Handler]:
    """Register the handler for a topic. One decorator, so a topic and its handler can
    never be declared in two places and drift apart."""

    def register(function: Handler) -> Handler:
        if topic in _HANDLERS:  # pragma: no cover - a wiring bug, not a runtime path
            raise RuntimeError(f"two handlers registered for topic {topic!r}")
        _HANDLERS[topic] = function
        return function

    return register


def _validated_webhook_url(raw: str) -> str:
    """Reject a destination we would not POST to. A config error is loud, not a skip.

    https everywhere, with plain http only for a loopback host so local development
    works. The URL is operator-configured rather than user-supplied, so this is about
    catching a typo or a cleartext secret in transit — not an SSRF boundary.
    """
    from urllib.parse import urlsplit

    candidate = raw.strip()
    parts = urlsplit(candidate)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"NOTIFY_WEBHOOK_URL is not an http(s) URL: {candidate[:80]!r}")
    if parts.scheme == "http" and parts.hostname not in ("localhost", "127.0.0.1", "::1"):
        raise ValueError(
            "NOTIFY_WEBHOOK_URL uses plain http to a non-loopback host; use https"
        )
    return candidate


@handles(SCAN_COMPLETED_TOPIC)
async def _notify_scan_completed(row: OutboxRow) -> str:
    """POST the completed-scan summary to the configured webhook, or say why not."""
    from app.config import settings

    destination = settings.notify_webhook_url
    if not destination.strip():
        return SKIPPED_NO_DESTINATION

    import httpx

    url = _validated_webhook_url(destination)
    body = {
        # `outbox_id` is the idempotency key: delivery is at-least-once, so a receiver
        # must be able to drop a duplicate re-send after a crash.
        "outbox_id": row.id,
        "topic": row.topic,
        "tenant_id": row.tenant_id,
        "payload": row.payload,
    }
    async with httpx.AsyncClient(timeout=WEBHOOK_TIMEOUT_S) as client:
        response = await client.post(url, json=body)
    if response.status_code >= 400:
        # The status is the cause; a generic "delivery failed" would hide it.
        raise RuntimeError(
            f"webhook answered {response.status_code} {response.reason_phrase}"
        )
    return ""


@dataclass(frozen=True)
class DispatchOutcome:
    """What happened to one row, for logs, tests and a CLI hook."""

    row_id: int
    topic: str
    delivered: bool
    detail: str


async def dispatch_outbox_once(session, *, limit: int = 50) -> List[DispatchOutcome]:
    """Claim, dispatch and mark due rows ONCE. Returns one outcome per row.

    The caller runs this on a loop. Every failure path is contained per row: one
    receiver that hangs or rejects cannot stop the rows behind it, and the row that
    failed records its own attempt count and backoff.
    """
    rows = await claim_due(session, limit=limit)
    outcomes: List[DispatchOutcome] = []
    for row in rows:
        handler = _HANDLERS.get(row.topic)
        if handler is None:
            attempts = await mark_failed(
                session, row.id, f"no handler registered for topic {row.topic!r}"
            )
            outcomes.append(DispatchOutcome(
                row.id, row.topic, False, f"no handler (attempt {attempts})"
            ))
            continue
        try:
            note = await handler(row)
        except Exception as exc:  # noqa: BLE001 — one row's failure is isolated
            attempts = await mark_failed(
                session, row.id, f"{type(exc).__name__}: {exc}"
            )
            outcomes.append(DispatchOutcome(
                row.id, row.topic, False, f"failed: {exc} (attempt {attempts})"
            ))
            continue
        await mark_dispatched(session, [row.id], outcome=note)
        outcomes.append(DispatchOutcome(
            row.id, row.topic, True, note or "delivered"
        ))
    return outcomes
