"""Redis queue: raw webhook delivery + whole-repo scan enqueue + idempotency.

The worker consumes both the webhook queue (PR deliveries) and the scan queue.

Redis is a soft dependency: nothing here may crash the API or the worker when
Redis is down — the API returns 503, the worker backs off and retries (see the
RedisUnavailable contract in worker.py).
"""

import asyncio
import collections.abc
import json
from typing import Any

import redis.asyncio as aioredis

from app.config import settings


async def _await_result(value: Any) -> Any:
    """Await a redis command result whose stubs union ``Awaitable[T] | T``.

    redis's shared sync/async mixin types list commands (lpush, rpoplpush,
    lrem, llen, …) as ``Union[Awaitable[T], T]``. ``await`` on that union is
    rejected by mypy ([misc]); this unwraps the actual value instead of using
    per-call ``# type: ignore`` suppressions.
    """
    if isinstance(value, collections.abc.Awaitable):
        return await value
    return value

WEBHOOK_QUEUE_KEY = "slopguard:webhook_queue"
SCAN_QUEUE_KEY = "slopguard:scan_queue"
# Reliable-queue pattern: a job moves source -> processing (atomically, via
# RPOPLPUSH) and is only LREM'd out of processing once the worker has fully
# handled it (success or recorded failure) — see reserve_job/ack_job. A worker
# crash between reserve and ack leaves the job sitting safely in `processing`,
# recoverable on the next startup (see recover_orphaned_jobs), instead of a bare
# BRPOP that discards the job from Redis the instant it's popped.
WEBHOOK_PROCESSING_KEY = f"{WEBHOOK_QUEUE_KEY}:processing"
SCAN_PROCESSING_KEY = f"{SCAN_QUEUE_KEY}:processing"
DEDUPE_KEY_PREFIX = "slopguard:delivery:"
# GitHub never retries a failed delivery by itself, so 24h covers a same-day explicit
# redelivery without deduping a genuinely new event forever.
DEDUPE_TTL_SECONDS = 86400

_redis: aioredis.Redis | None = None


def get_redis() -> aioredis.Redis:
    """Lazily create a module-level async Redis client from settings.

    ``socket_connect_timeout`` keeps a down Redis a fast, typed failure instead
    of a hang; ``health_check_interval`` catches silently dead connections.
    """
    global _redis
    if _redis is None:
        _redis = aioredis.from_url(
            settings.redis_url,
            decode_responses=True,
            socket_connect_timeout=2,
            socket_timeout=2,
            health_check_interval=30,
        )
    return _redis


def reset_redis_client() -> None:
    """Drop the cached client so the next ``get_redis()`` builds a fresh one.

    Called by the worker after repeated connectivity failures: a stale broken
    connection can keep failing even after Redis comes back. (Probe 2026-11-11:
    without this, a client whose first connect failed is never rebuilt.)
    """
    global _redis
    _redis = None


async def ping_redis(timeout: float = 1.0) -> bool:
    """True iff Redis answers PING within ``timeout`` seconds.

    Health-check helper: never raises, never hangs. A false here means the
    worker is (or will be) backing off in the background, not that the API
    is broken.
    """
    try:
        await asyncio.wait_for(get_redis().ping(), timeout=timeout)
        return True
    except Exception:
        return False


# Claim + enqueue must be ONE server-side operation. Two round trips (SET NX, then
# LPUSH) leave a window between them: if the API dies after the claim is written but
# before the job is, the dedupe key survives with no job behind it, and every
# redelivery inside the TTL is answered "duplicate" — a PR silently never analysed.
# The delete-on-failure that used to follow could only undo a failure the same process
# survived to observe; it could not cover a crash.
#
# redis.pcall so a failing LPUSH (wrong-type key, OOM) is rolled back inside the same
# script: a delivery whose enqueue failed is not a delivery we accepted.
_CLAIM_AND_ENQUEUE_LUA = """
local claimed = redis.call('SET', KEYS[1], '1', 'NX', 'EX', ARGV[2])
if not claimed then
  return 0
end
local pushed = redis.pcall('LPUSH', KEYS[2], ARGV[1])
if type(pushed) == 'table' and pushed.err then
  redis.call('DEL', KEYS[1])
  return redis.error_reply('webhook enqueue failed: ' .. pushed.err)
end
return 1
"""


async def claim_and_queue_delivery(delivery_guid: str, event: str, payload: dict) -> bool:
    """Claim ``delivery_guid`` and queue its job as one atomic Redis operation.

    Returns True when this call accepted the delivery — the dedupe key was taken
    *and* the job was pushed — and False when the GUID was already accepted (GitHub
    redelivering a request whose 202 it never received). Raises when Redis cannot be
    reached or the push fails; nothing is left claimed in either case, so the
    redelivery is processed instead of being deduped away.

    Requires a single-node or non-sharded Redis: the script touches two keys, so a
    clustered instance would reject it with CROSSSLOT.

    Payload shape and the 24h dedupe expiry are unchanged from the two-step path.
    """
    job = json.dumps({"delivery_guid": delivery_guid, "event": event, "payload": payload})
    result = await _await_result(
        get_redis().eval(
            _CLAIM_AND_ENQUEUE_LUA,
            2,
            f"{DEDUPE_KEY_PREFIX}{delivery_guid}",
            WEBHOOK_QUEUE_KEY,
            job,
            str(DEDUPE_TTL_SECONDS),
        )
    )
    return bool(int(result))


async def enqueue_scan(scan_id: int, source: str, ref: str) -> None:
    """Push a whole-repo scan job onto the scan queue (Stage 2).

    ``ref`` is what the worker ingests from: a clone URL, a local dir path, or a
    temp zip path written by the upload endpoint.
    """
    job = json.dumps({"kind": "scan", "scan_id": scan_id, "source": source, "ref": ref})
    await _await_result(get_redis().lpush(SCAN_QUEUE_KEY, job))


# (source queue key, its processing-list key) pairs the worker polls in
# round-robin. Redis has no multi-key BRPOPLPUSH, so — unlike the old single
# BRPOP([key1, key2]) call — the worker tries each source in turn.
QUEUE_PAIRS = (
    (WEBHOOK_QUEUE_KEY, WEBHOOK_PROCESSING_KEY),
    (SCAN_QUEUE_KEY, SCAN_PROCESSING_KEY),
)


async def reserve_job(source_key: str, processing_key: str) -> str | None:
    """Atomically move one job (if any) from `source_key` to `processing_key`,
    returning its raw JSON, or None if the source is empty right now."""
    raw = await _await_result(get_redis().rpoplpush(source_key, processing_key))
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return raw if isinstance(raw, str) else None


async def ack_job(processing_key: str, raw: str) -> None:
    """Remove a job from its processing list once it's been fully handled
    (successfully or with its failure recorded) — never before."""
    await _await_result(get_redis().lrem(processing_key, 1, raw))


async def recover_orphaned_jobs() -> int:
    """Startup recovery: move anything left in a processing list back onto its
    source queue. With this product's single-worker deployment shape, a job
    sitting in `processing` at startup can only be a leftover from a previous
    crash (not a peer worker actively handling it), so it's always safe to
    requeue. Returns the number of jobs recovered."""
    redis = get_redis()
    recovered = 0
    for source_key, processing_key in QUEUE_PAIRS:
        while True:
            raw = await _await_result(redis.rpoplpush(processing_key, source_key))
            if raw is None:
                break
            recovered += 1
    return recovered
