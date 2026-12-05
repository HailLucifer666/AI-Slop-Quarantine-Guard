"""Queue tests: soft-dependency helpers (ping/reset), the reliable-queue pattern,
and the atomic webhook claim+enqueue.

Redis is a soft dependency — ping_redis never raises and reset_redis_client
rebuilds a stale client. The reliable-queue half pins reserve_job/ack_job/
recover_orphaned_jobs: a job is never lost between being popped and being fully
handled.

The claim+enqueue half needs a real server: the property is Redis-side atomicity,
which an in-memory fake would re-implement instead of verifying. CI starts a
`redis:7` service (see .github/workflows/ci.yml); locally these skip when nothing
listens on the configured `redis_url`.
"""

import asyncio
import json
import socket
import urllib.parse

import pytest
import pytest_asyncio
import redis
import redis.asyncio as aioredis

from app import queue
from app import queue as queue_mod
from app.queue import (
    QUEUE_PAIRS,
    SCAN_PROCESSING_KEY,
    SCAN_QUEUE_KEY,
    ack_job,
    reserve_job,
    recover_orphaned_jobs,
)

# ---------------------------------------------------------------- live Redis


def redis_address() -> tuple[str, int]:
    parsed = urllib.parse.urlparse(queue.settings.redis_url)
    return parsed.hostname or "localhost", parsed.port or 6379


def redis_reachable() -> bool:
    host, port = redis_address()
    try:
        with socket.create_connection((host, port), timeout=0.25):
            return True
    except OSError:
        return False


requires_redis = pytest.mark.skipif(
    not redis_reachable(), reason="no Redis listening on the configured redis_url"
)


@pytest_asyncio.fixture
async def live_redis(monkeypatch):
    """A real client, on DB 15 so a test run cannot touch the app's DB 0 queue."""
    host, port = redis_address()
    client = aioredis.Redis(host=host, port=port, db=15, decode_responses=True)
    try:
        await client.ping()
    except Exception:  # noqa: BLE001 — unreachable means skip, not fail
        await client.aclose()
        pytest.skip("Redis not usable")
    await client.flushdb()
    monkeypatch.setattr(queue, "_redis", client)
    try:
        yield client
    finally:
        await client.flushdb()
        await client.aclose()


class _RaisingRedis:
    async def ping(self):
        raise redis.exceptions.ConnectionError("redis down")


class _OkRedis:
    async def ping(self):
        return True


class _FakeAwaitable:
    def __init__(self, value):
        self._value = value

    def __await__(self):
        async def _finish():
            return self._value
        return _finish().__await__()


@pytest.mark.asyncio
async def test_await_result_unwraps_awaitable_and_passthrough():
    """Mutation (2026-11-11): drop the isinstance branch -> an already-awaited
    plain value (redis stubs union Awaitable[T] | T) is returned but a real
    awaitable would be returned unawaited and this test fails."""
    assert await queue._await_result(_FakeAwaitable(7)) == 7
    assert await queue._await_result("plain") == "plain"
    assert await queue._await_result(None) is None


@pytest.mark.asyncio
async def test_ping_redis_false_when_client_raises(monkeypatch):
    """Mutation (2026-11-11): drop the `except Exception` in ping_redis -> the
    ConnectionError escapes to the caller. With it, we get a clean False."""
    monkeypatch.setattr(queue, "get_redis", lambda: _RaisingRedis())
    assert await queue.ping_redis() is False


@pytest.mark.asyncio
async def test_ping_redis_true_when_client_responds(monkeypatch):
    monkeypatch.setattr(queue, "get_redis", lambda: _OkRedis())
    assert await queue.ping_redis() is True


def test_reset_redis_client_drops_cached_client():
    """Mutation (2026-11-11): make reset_redis_client a no-op -> the stale cached
    client survives and this test fails."""
    saved = queue._redis
    queue._redis = object()
    try:
        queue.reset_redis_client()
        assert queue._redis is None
    finally:
        queue._redis = saved


class _FakeListRedis:
    """Minimal in-memory stand-in supporting the list ops the queue module uses."""

    def __init__(self):
        self.lists: dict[str, list[str]] = {}

    def _l(self, key):
        return self.lists.setdefault(key, [])

    async def lpush(self, key, value):
        self._l(key).insert(0, value)

    async def rpoplpush(self, src, dst):
        lst = self._l(src)
        if not lst:
            return None
        val = lst.pop()
        self._l(dst).insert(0, val)
        return val

    async def lrem(self, key, count, value):
        lst = self._l(key)
        for i, v in enumerate(lst):
            if v == value:
                del lst[i]
                return 1
        return 0


@pytest.fixture
def fake_redis(monkeypatch):
    r = _FakeListRedis()
    monkeypatch.setattr(queue_mod, "get_redis", lambda: r)
    return r


@pytest.mark.asyncio
async def test_reserve_job_moves_from_source_to_processing(fake_redis):
    await fake_redis.lpush(SCAN_QUEUE_KEY, '{"scan_id": 1}')

    raw = await reserve_job(SCAN_QUEUE_KEY, SCAN_PROCESSING_KEY)

    assert raw == '{"scan_id": 1}'
    assert fake_redis.lists[SCAN_QUEUE_KEY] == []
    assert fake_redis.lists[SCAN_PROCESSING_KEY] == ['{"scan_id": 1}']


@pytest.mark.asyncio
async def test_reserve_job_returns_none_when_source_empty(fake_redis):
    assert await reserve_job(SCAN_QUEUE_KEY, SCAN_PROCESSING_KEY) is None


@pytest.mark.asyncio
async def test_ack_job_removes_from_processing(fake_redis):
    await fake_redis.lpush(SCAN_QUEUE_KEY, '{"scan_id": 1}')
    raw = await reserve_job(SCAN_QUEUE_KEY, SCAN_PROCESSING_KEY)

    await ack_job(SCAN_PROCESSING_KEY, raw)

    assert fake_redis.lists[SCAN_PROCESSING_KEY] == []


@pytest.mark.asyncio
async def test_job_survives_crash_before_ack(fake_redis):
    """The core crash-safety property: reserve without ack (simulating a worker
    crash mid-job) must not lose the job — it must still be recoverable."""
    await fake_redis.lpush(SCAN_QUEUE_KEY, '{"scan_id": 1}')
    raw = await reserve_job(SCAN_QUEUE_KEY, SCAN_PROCESSING_KEY)
    assert raw is not None
    # Simulate a crash here — no ack_job call.

    recovered = await recover_orphaned_jobs()

    assert recovered == 1
    assert fake_redis.lists[SCAN_QUEUE_KEY] == ['{"scan_id": 1}']  # back on the source queue
    assert fake_redis.lists[SCAN_PROCESSING_KEY] == []


@pytest.mark.asyncio
async def test_recover_orphaned_jobs_across_both_queues(fake_redis):
    for source_key, processing_key in QUEUE_PAIRS:
        await fake_redis.lpush(source_key, f"job-for-{source_key}")
        await reserve_job(source_key, processing_key)  # reserve, never ack

    recovered = await recover_orphaned_jobs()

    assert recovered == len(QUEUE_PAIRS)
    for source_key, processing_key in QUEUE_PAIRS:
        assert fake_redis.lists[source_key] == [f"job-for-{source_key}"]
        assert fake_redis.lists[processing_key] == []


@pytest.mark.asyncio
async def test_recover_orphaned_jobs_is_noop_when_nothing_pending(fake_redis):
    assert await recover_orphaned_jobs() == 0


@pytest.mark.asyncio
async def test_claim_and_enqueue_is_one_redis_round_trip(monkeypatch):
    """The property is structural, so pin the structure: one command, not three.

    Two round trips (SET NX, then LPUSH, then DELETE on failure) leave a window
    between the claim and the job that no except-branch can cover — a crash there
    drops the PR silently. A reverted implementation issues set/lpush here and this
    test fails before the crash-window tests can even run.

    Mutation: split the EVAL into already_seen + enqueue_webhook_delivery -> the
    recording client sees commands the queue module no longer has, and this fails.
    """

    class _RecordingRedis:
        def __init__(self, reply: int) -> None:
            self.reply = reply
            self.calls: list[tuple] = []

        async def eval(self, script, numkeys, *keys_and_args):
            self.calls.append((script, numkeys, keys_and_args))
            return self.reply

    recording = _RecordingRedis(reply=1)
    monkeypatch.setattr(queue, "get_redis", lambda: recording)

    accepted = await queue.claim_and_queue_delivery(
        "guid-one", "pull_request", {"action": "opened"}
    )

    assert accepted is True
    assert len(recording.calls) == 1, "the claim and the enqueue must share one round trip"
    script, numkeys, args = recording.calls[0]
    dedupe_key, queue_key, job, ttl = args
    assert numkeys == 2
    assert dedupe_key == f"{queue.DEDUPE_KEY_PREFIX}guid-one"
    assert queue_key == queue.WEBHOOK_QUEUE_KEY
    assert json.loads(job) == {
        "delivery_guid": "guid-one",
        "event": "pull_request",
        "payload": {"action": "opened"},
    }
    assert ttl == str(queue.DEDUPE_TTL_SECONDS)  # the 24h window is unchanged
    # The rollback for a failing LPUSH lives inside the same script.
    assert "SET" in script and "LPUSH" in script and "DEL" in script


@pytest.mark.asyncio
async def test_claim_and_enqueue_reports_a_duplicate(monkeypatch):
    class _DuplicateRedis:
        async def eval(self, *_args):
            return 0

    monkeypatch.setattr(queue, "get_redis", lambda: _DuplicateRedis())

    assert (
        await queue.claim_and_queue_delivery("guid-dup", "pull_request", {"action": "opened"})
        is False
    )


@requires_redis
@pytest.mark.asyncio
async def test_repeated_delivery_claims_once_and_queues_one_job(live_redis):
    """A sender that never got a 2xx redelivers explicitly — GitHub does not retry by
    itself. The redelivery must find the job already in the queue: not claim a second
    time, and not queue a second job."""
    first = await queue.claim_and_queue_delivery(
        "guid-repeat", "pull_request", {"action": "opened"}
    )
    retry = await queue.claim_and_queue_delivery(
        "guid-repeat", "pull_request", {"action": "opened"}
    )

    assert (first, retry) == (True, False)
    assert await live_redis.llen(queue.WEBHOOK_QUEUE_KEY) == 1

    job = json.loads(await live_redis.lindex(queue.WEBHOOK_QUEUE_KEY, 0))
    assert job == {
        "delivery_guid": "guid-repeat",
        "event": "pull_request",
        "payload": {"action": "opened"},
    }
    ttl = await live_redis.ttl(f"{queue.DEDUPE_KEY_PREFIX}guid-repeat")
    # The literal 24h window is the property DEPLOYMENT §15's recovery instruction
    # depends on, so pin the value, not just the constant reference.
    assert 86390 < ttl <= 86400


@requires_redis
@pytest.mark.asyncio
async def test_concurrent_deliveries_of_one_guid_queue_exactly_one_job(live_redis):
    """GitHub can have the same delivery in flight twice. One EVAL serialises on the
    server, so exactly one caller may win the claim and exactly one job may exist."""
    results = await asyncio.gather(
        *(
            queue.claim_and_queue_delivery("guid-concurrent", "pull_request", {"n": i})
            for i in range(20)
        )
    )

    assert results.count(True) == 1
    assert results.count(False) == 19
    assert await live_redis.llen(queue.WEBHOOK_QUEUE_KEY) == 1


@requires_redis
@pytest.mark.asyncio
async def test_a_failed_enqueue_rolls_the_claim_back(live_redis):
    """Deterministic version of the crash window, with no fault injection.

    Making the queue key a string forces the script's LPUSH to fail *after* the SET
    succeeded. The script must delete the claim before returning the error: a delivery
    whose enqueue failed is not a delivery we accepted, and a redelivery must not be
    answered "duplicate".

    Mutation: drop the pcall/DEL rollback -> the claim survives and the second call
    returns False instead of True.
    """
    await live_redis.set(queue.WEBHOOK_QUEUE_KEY, "not-a-list")

    with pytest.raises(redis.exceptions.ResponseError):
        await queue.claim_and_queue_delivery("guid-rollback", "pull_request", {"a": 1})

    assert await live_redis.exists(f"{queue.DEDUPE_KEY_PREFIX}guid-rollback") == 0

    await live_redis.delete(queue.WEBHOOK_QUEUE_KEY)
    assert (
        await queue.claim_and_queue_delivery("guid-rollback", "pull_request", {"a": 1})
        is True
    )
    assert await live_redis.llen(queue.WEBHOOK_QUEUE_KEY) == 1
