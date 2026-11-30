"""The readiness route is public and unauthenticated: it reports health, never the
host's layout or credentials.

Each probe used to echo its raw exception text to the caller, and the database probe
published the sqlite path outright. A readiness endpoint is easy to reach and rarely
scrutinised, which is exactly what makes it a good reconnaissance target — the
database path names the deployment layout, and a driver error quotes the connection
string.
"""

import pytest
from fastapi.testclient import TestClient

from app import health_router, main


class _ExplodingSession:
    """Stands in for ``async_session()`` and fails with a message worth stealing."""

    def __init__(self, message: str):
        self.message = message

    def __call__(self, *args, **kwargs):
        return self

    async def __aenter__(self):
        raise RuntimeError(self.message)

    async def __aexit__(self, *exc_info):
        return False


class _ExplodingRedis:
    async def ping(self):
        raise ConnectionError(
            "Error 111 connecting to redis://:hunter2@cache.internal:6379/0"
        )


async def _stub_worker_status() -> dict:
    return {
        "last_heartbeat_at": None,
        "seconds_since_heartbeat": None,
        "considered_alive": True,
        "error": None,
    }


@pytest.fixture
def health_client(monkeypatch):
    """Client with the two probes that shell out or read the clock stubbed.

    The database and redis probes — the two fields this file is about — are left to
    each test to arrange, because that is the branch under test.
    """
    monkeypatch.setattr(health_router, "availability", lambda: {})
    monkeypatch.setattr(health_router, "_worker_status", _stub_worker_status)
    return TestClient(main.app)


@pytest.mark.asyncio
async def test_the_database_probe_publishes_no_filesystem_path():
    status = await health_router._database_status()

    assert "path" not in status
    assert status["dialect"]  # the dialect is enough to identify the backend


def test_the_health_route_does_not_echo_a_database_error(health_client, monkeypatch):
    monkeypatch.setattr(
        health_router,
        "async_session",
        _ExplodingSession("/srv/private/app-config/app.db"),
    )

    resp = health_client.get("/api/health")

    assert resp.status_code == 200
    assert "/srv/private" not in resp.text
    assert resp.json()["database"]["error"] == "RuntimeError"


def test_the_health_route_does_not_echo_the_redis_url(health_client, monkeypatch):
    monkeypatch.setattr(health_router, "get_redis", lambda: _ExplodingRedis())

    resp = health_client.get("/api/health")

    assert resp.status_code == 200
    assert "hunter2" not in resp.text
    assert "cache.internal" not in resp.text
    assert resp.json()["redis"]["error"] == "ConnectionError"