"""Test the webhook spine: HMAC verify → dedupe → enqueue → 202.

Redis-backed helpers (already_seen, enqueue_webhook_delivery) are monkeypatched
so the tests run with no live Redis. This proves the handler's control flow.
"""

import hashlib
import hmac
import json

import pytest
from fastapi.testclient import TestClient

from app import main
from app.config import settings

SECRET = "test_secret"


def _sign(body: bytes) -> str:
    return "sha256=" + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()


@pytest.fixture
def client(monkeypatch):
    """TestClient with a fixed secret and fake (in-memory) queue helpers."""
    monkeypatch.setattr(settings, "github_webhook_secret", SECRET)

    seen: set[str] = set()
    enqueued: list[dict] = []

    async def fake_already_seen(guid: str) -> bool:
        if guid in seen:
            return True
        seen.add(guid)
        return False

    async def fake_enqueue(guid: str, event: str, payload: dict) -> None:
        enqueued.append({"delivery_guid": guid, "event": event, "payload": payload})

    async def fake_release(guid: str) -> None:
        seen.discard(guid)

    monkeypatch.setattr(main, "already_seen", fake_already_seen)
    monkeypatch.setattr(main, "enqueue_webhook_delivery", fake_enqueue)
    monkeypatch.setattr(main, "release_delivery", fake_release)

    c = TestClient(main.app)
    c.enqueued = enqueued  # expose for assertions
    c.seen = seen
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
    """Redis down → 503, not 500: GitHub retries the delivery later, and the
    worker drains the queue once Redis returns. Mutation (2026-11-11): remove
    the except in github_webhook -> a 500 traceback instead of this 503."""
    async def boom(guid: str) -> bool:
        raise ConnectionError("redis down")

    monkeypatch.setattr(main, "already_seen", boom)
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


def test_a_failed_enqueue_does_not_consume_the_delivery_guid(client, monkeypatch):
    """GitHub retries a delivery it never got a 2xx for. Claiming the dedupe key before
    the job was durably queued meant that retry was answered 200 {"status":"duplicate"}
    and the PR was never analysed — silently, with no error anywhere.
    """
    body = json.dumps({"action": "opened"}).encode()
    real_enqueue = main.enqueue_webhook_delivery

    async def failing_enqueue(guid, event, payload):
        raise RuntimeError("redis unavailable")

    monkeypatch.setattr(main, "enqueue_webhook_delivery", failing_enqueue)
    with pytest.raises(RuntimeError):
        _post(client, body, guid="guid-retry")
    assert "guid-retry" not in client.seen  # the claim was released

    # GitHub retries the same delivery; it must be processed, not deduped away.
    monkeypatch.setattr(main, "enqueue_webhook_delivery", real_enqueue)
    resp = _post(client, body, guid="guid-retry")
    assert resp.status_code == 202
    assert [j["delivery_guid"] for j in client.enqueued] == ["guid-retry"]


def test_malformed_json_does_not_consume_the_delivery_guid(client):
    """A body we could not read was never a delivery we handled."""
    resp = _post(client, b"{not json", guid="guid-bad")
    assert resp.status_code == 400
    assert "guid-bad" not in client.seen


def test_a_json_scalar_body_is_rejected_before_it_is_queued(client):
    """`"x"` and `42` are valid JSON, so they parsed and were enqueued - then the
    worker called payload.get(...) on a string and died. Validate the shape where a
    status code can still be returned to the sender."""
    resp = _post(client, b'"x"', guid="guid-scalar")

    assert resp.status_code == 400
    assert client.enqueued == []
    assert "guid-scalar" not in client.seen  # nothing claimed, so a retry is accepted


def test_a_redis_outage_during_enqueue_also_releases_the_claim(client, monkeypatch):
    """The redis-specific branch returns 503 *and* must release the claim.

    The generic-exception branch already did; this one returned 503 with the key
    still SET, so every GitHub retry was answered "duplicate" and the PR was never
    analysed. Different branch, same obligation.
    """
    import redis

    async def failing_enqueue(guid, event, payload):
        raise redis.exceptions.ConnectionError("redis down")

    body = json.dumps({"action": "opened"}).encode()
    monkeypatch.setattr(main, "enqueue_webhook_delivery", failing_enqueue)

    resp = _post(client, body, guid="guid-503")

    assert resp.status_code == 503
    assert "guid-503" not in client.seen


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
