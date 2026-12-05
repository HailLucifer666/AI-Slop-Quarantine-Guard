"""Test the webhook spine: HMAC verify → atomic claim+enqueue → 202.

The handler-level control flow is tested with the atomic helper faked, so it runs
with no live Redis. The last two tests drive the real handler against a real
server (CI's redis service, or a local one) because the property they pin —
claim and job are written together, and a delivery that was not accepted stays
redeliverable — cannot be observed through a fake.
"""

import hashlib
import hmac
import json
import socket
import urllib.parse

import pytest
import redis
from fastapi.testclient import TestClient

from app import main, queue
from app.config import settings

SECRET = "test_secret"


def _sign(body: bytes) -> str:
    return "sha256=" + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()


@pytest.fixture
def client(monkeypatch):
    """TestClient with a fixed secret and a fake atomic claim+enqueue.

    Patching only `claim_and_queue_delivery` is deliberate: if the handler ever goes
    back to a two-step claim/enqueue path, nothing here intercepts it. `get_redis` is
    also poisoned so that regression fails loudly — since CI runs a real Redis, an
    un-intercepted call would otherwise quietly enqueue test junk into DB 0 and still
    return 2xx.
    """
    monkeypatch.setattr(settings, "github_webhook_secret", SECRET)

    claimed: set[str] = set()
    enqueued: list[dict] = []

    async def fake_claim(guid: str, event: str, payload: dict) -> bool:
        if guid in claimed:
            return False
        claimed.add(guid)
        enqueued.append({"delivery_guid": guid, "event": event, "payload": payload})
        return True

    def no_direct_redis():
        raise AssertionError(
            "the handler reached Redis outside claim_and_queue_delivery — the atomic "
            "write was bypassed"
        )

    monkeypatch.setattr(main, "claim_and_queue_delivery", fake_claim)
    monkeypatch.setattr(queue, "get_redis", no_direct_redis)

    c = TestClient(main.app)
    c.enqueued = enqueued  # expose for assertions
    c.claimed = claimed
    c.claim = fake_claim
    return c


def _post(client, body: bytes, *, sig: str | None = None, guid: str = "guid-1", event: str = "pull_request"):
    headers = {
        "X-Hub-Signature-256": _sign(body) if sig is None else sig,
        "X-GitHub-Delivery": guid,
        "X-GitHub-Event": event,
    }
    return client.post("/webhooks/github", content=body, headers=headers)


def test_healthz_reports_redis_state(client, monkeypatch):
    """Redis is a soft dependency: /healthz tells the truth about it instead of
    pretending everything is fine. Mutation (2026-11-11): revert healthz to the
    static {"status": "ok"} -> this test fails."""
    async def ping_false() -> bool:
        return False

    async def ping_true() -> bool:
        return True

    monkeypatch.setattr(main, "ping_redis", ping_false)
    assert client.get("/healthz").json() == {"status": "ok", "redis": False}

    monkeypatch.setattr(main, "ping_redis", ping_true)
    assert client.get("/healthz").json() == {"status": "ok", "redis": True}


def test_webhook_returns_503_when_redis_down(client, monkeypatch):
    """Redis down → 503, not 500: nothing was accepted, so an explicit redelivery
    succeeds once Redis returns, and the worker drains the queue. Mutation
    (2026-11-11): remove the except in github_webhook -> a 500 traceback instead of
    this 503."""
    async def boom(guid: str, event: str, payload: dict) -> bool:
        raise ConnectionError("redis down")

    monkeypatch.setattr(main, "claim_and_queue_delivery", boom)
    body = json.dumps({"action": "opened"}).encode()
    resp = _post(client, body)
    assert resp.status_code == 503
    assert resp.json()["detail"] == "Webhook processing unavailable (Redis not reachable)."


def test_valid_event_enqueued_202(client):
    body = json.dumps({"action": "opened", "number": 1}).encode()
    resp = _post(client, body)
    assert resp.status_code == 202
    assert resp.json() == {"status": "accepted"}
    assert len(client.enqueued) == 1
    job = client.enqueued[0]
    assert job["delivery_guid"] == "guid-1"
    assert job["event"] == "pull_request"
    assert job["payload"]["action"] == "opened"


def test_bad_signature_rejected_401(client):
    body = b'{"action": "opened"}'
    resp = _post(client, body, sig="sha256=deadbeef")
    assert resp.status_code == 401
    assert client.enqueued == []


def test_malformed_signature_header_401(client):
    body = b'{"action": "opened"}'
    resp = _post(client, body, sig="garbage_no_equals")
    assert resp.status_code == 401
    assert client.enqueued == []


def test_missing_delivery_guid_400(client):
    body = json.dumps({"action": "opened"}).encode()
    headers = {"X-Hub-Signature-256": _sign(body), "X-GitHub-Event": "pull_request"}
    resp = client.post("/webhooks/github", content=body, headers=headers)
    assert resp.status_code == 400
    assert client.enqueued == []


def test_duplicate_delivery_deduped(client):
    body = json.dumps({"action": "opened"}).encode()
    first = _post(client, body, guid="dup-guid")
    second = _post(client, body, guid="dup-guid")
    assert first.status_code == 202
    assert second.status_code == 200
    assert second.json() == {"status": "duplicate"}


def test_malformed_json_body_400_not_500(client):
    # A validly-signed but malformed body must return a clean 400, not an
    # uncaught JSONDecodeError surfacing as a 500.
    body = b"not json at all"
    resp = _post(client, body, guid="malformed-guid")
    assert resp.status_code == 400
    assert client.enqueued == []


def test_an_unexpected_failure_is_not_reported_as_accepted(client, monkeypatch):
    """An exception the handler does not map must surface, not become a 2xx.

    The fake raises before claiming anything because `claim_and_queue_delivery` *is*
    the write — there is no separate claim to observe at this level. The case where
    the write half-succeeds (claim written, job not) is pinned by
    test_queue.py::test_a_failed_enqueue_rolls_the_claim_back, which fails whenever
    the claim and the push are two writes and the process never reaches its cleanup.
    """
    body = json.dumps({"action": "opened"}).encode()

    async def failing_claim(guid, event, payload):
        raise RuntimeError("unexpected enqueue failure")

    monkeypatch.setattr(main, "claim_and_queue_delivery", failing_claim)
    with pytest.raises(RuntimeError):
        _post(client, body, guid="guid-retry")

    # The sender redelivers; it must be processed, not deduped away.
    monkeypatch.setattr(main, "claim_and_queue_delivery", client.claim)
    resp = _post(client, body, guid="guid-retry")
    assert resp.status_code == 202
    assert [j["delivery_guid"] for j in client.enqueued] == ["guid-retry"]


def test_malformed_json_does_not_consume_the_delivery_guid(client):
    """A body we could not read was never a delivery we handled."""
    resp = _post(client, b"{not json", guid="guid-bad")
    assert resp.status_code == 400
    assert "guid-bad" not in client.claimed


def test_a_json_scalar_body_is_rejected_before_it_is_queued(client):
    """`"x"` and `42` are valid JSON, so they parsed and were enqueued - then the
    worker called payload.get(...) on a string and died. Validate the shape where a
    status code can still be returned to the sender."""
    resp = _post(client, b'"x"', guid="guid-scalar")

    assert resp.status_code == 400
    assert client.enqueued == []
    assert "guid-scalar" not in client.claimed  # nothing claimed, so a retry is accepted


@pytest.mark.asyncio
async def test_the_webhook_body_cap_rejects_a_declared_oversize_body():
    """The handler used to buffer `await request.body()` with no ceiling."""
    from starlette.requests import Request

    async def receive():
        raise AssertionError("the body must not be read past the declared cap")

    request = Request(
        {
            "type": "http",
            "headers": [
                (b"content-length", str(main.MAX_WEBHOOK_BYTES + 1).encode())
            ],
        },
        receive,
    )

    with pytest.raises(main.HTTPException) as exc:
        await main._read_body_capped(request, main.MAX_WEBHOOK_BYTES)

    assert exc.value.status_code == 413


@pytest.mark.asyncio
async def test_the_webhook_body_cap_counts_chunked_bodies():
    from starlette.requests import Request

    chunks = [b"x" * 8, b"y" * 8]

    async def receive():
        if chunks:
            return {"type": "http.request", "body": chunks.pop(0), "more_body": bool(chunks)}
        return {"type": "http.request", "body": b"", "more_body": False}

    request = Request({"type": "http", "headers": []}, receive)

    with pytest.raises(main.HTTPException) as exc:
        await main._read_body_capped(request, 10)

    assert exc.value.status_code == 413


@pytest.mark.asyncio
async def test_the_cap_is_a_ceiling_and_a_body_exactly_at_it_passes():
    """The adjacent case a one-off guard gets wrong: cap-1 bytes must be accepted.

    Uses a tiny cap so the boundary is exercised exactly rather than against 26 MB.
    """
    from starlette.requests import Request

    async def receive():
        return {"type": "http.request", "body": b"12345678", "more_body": False}

    request = Request({"type": "http", "headers": [(b"content-length", b"8")]}, receive)

    assert await main._read_body_capped(request, 8) == b"12345678"


def test_the_route_actually_calls_the_cap(client, monkeypatch):
    """A correct helper proves nothing about whether the handler uses it.

    Every test above drives _read_body_capped directly, so the suite would stay green
    if github_webhook went back to `await request.body()`. Patching the constant keeps
    this cheap - 200 bytes against a 64-byte cap takes the same branch a multi-MB body
    would - and the failed delivery must not reach the queue.
    """
    monkeypatch.setattr(main, "MAX_WEBHOOK_BYTES", 64)

    resp = _post(client, b"x" * 200, guid="guid-oversize")

    assert resp.status_code == 413
    assert client.enqueued == []


# ------------------------------------------------------------ live-Redis spine


def _redis_parts() -> tuple[str, int]:
    parsed = urllib.parse.urlparse(settings.redis_url)
    return parsed.hostname or "localhost", parsed.port or 6379


def _redis_up() -> bool:
    host, port = _redis_parts()
    try:
        with socket.create_connection((host, port), timeout=0.25):
            return True
    except OSError:
        return False


requires_redis = pytest.mark.skipif(
    not _redis_up(), reason="no Redis listening on the configured redis_url"
)


@pytest.fixture
def live_stack(monkeypatch):
    """Real handler + real Redis, on DB 15 so the app's DB 0 queue is untouched.

    TestClient gives each request its own event loop unless it is used as a context
    manager, so the cached async client is dropped before every post — otherwise the
    second request would reuse a connection bound to the first, now-closed loop.
    """
    host, port = _redis_parts()
    url = f"redis://{host}:{port}/15"
    monkeypatch.setattr(settings, "github_webhook_secret", SECRET)
    monkeypatch.setattr(settings, "redis_url", url)

    previous_client = queue._redis
    inspector = redis.Redis(host=host, port=port, db=15, decode_responses=True)
    inspector.flushdb()
    client = TestClient(main.app)

    class _Stack:
        def __init__(self) -> None:
            self.inspector = inspector
            self.url = url

        def post(self, body: bytes, guid: str):
            # Each TestClient request runs in its own event loop unless the client is
            # used as a context manager; a cached client would be bound to the previous,
            # now-closed loop.
            queue._redis = None
            return _post(client, body, guid=guid)

    try:
        yield _Stack()
    finally:
        # Drop the client the last request created inside its now-dead loop; leaving it
        # set would hand a closed-loop connection pool to the next test.
        queue._redis = previous_client
        inspector.flushdb()
        inspector.close()


@requires_redis
def test_a_redelivery_after_acceptance_is_a_duplicate_and_queues_nothing_new(live_stack):
    """An accepted delivery that is sent again must not queue a second job.

    This pins the contract, not the crash window: it passes on the old two-step code
    too. The claim-without-job state — the reason for the atomic write — is pinned by
    test_queue.py::test_a_failed_enqueue_rolls_the_claim_back, which fails whenever
    the claim and the push are two writes and the process never reaches its cleanup.
    """
    body = json.dumps({"action": "opened", "number": 7}).encode()

    first = live_stack.post(body, guid="guid-lost")
    retry = live_stack.post(body, guid="guid-lost")

    assert first.status_code == 202
    assert retry.status_code == 200
    assert retry.json() == {"status": "duplicate"}
    assert live_stack.inspector.llen(queue.WEBHOOK_QUEUE_KEY) == 1


@requires_redis
def test_redis_down_before_acceptance_leaves_the_delivery_redeliverable(live_stack, monkeypatch):
    """No Redis, no acceptance: 503 and nothing recorded.

    The same delivery arriving after Redis returns is accepted and queued once. The
    recovery path is an explicit redelivery — GitHub does not retry by itself.
    """
    body = json.dumps({"action": "opened"}).encode()

    monkeypatch.setattr(settings, "redis_url", "redis://127.0.0.1:1/15")
    down = live_stack.post(body, guid="guid-down")
    assert down.status_code == 503

    monkeypatch.setattr(settings, "redis_url", live_stack.url)
    up = live_stack.post(body, guid="guid-down")

    assert up.status_code == 202
    assert live_stack.inspector.llen(queue.WEBHOOK_QUEUE_KEY) == 1
