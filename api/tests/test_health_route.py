"""The readiness route is public and unauthenticated: it reports health, never the
host's layout or credentials.

Each probe used to echo its raw exception text to the caller, and the database probe
published the sqlite path outright. A readiness endpoint is easy to reach and rarely
scrutinised, which is exactly what makes it a good reconnaissance target — the
database path names the deployment layout, and a driver error quotes the connection
string.
"""

import threading

import pytest
from fastapi.testclient import TestClient

from app import engines, health_router, main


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
    """Client with the probes that shell out or read the clock neutralised.

    The engine block is NOT stubbed away: an earlier version replaced
    ``availability`` with ``{}``, which hid the fact that the real payload publishes
    each binary's absolute path - a fixture more generous than production. Instead
    ``which`` returns None, so the real code path runs and spawns no subprocess.
    """
    monkeypatch.setattr(engines.shutil, "which", lambda name: None)
    monkeypatch.setattr(health_router, "_worker_status", _stub_worker_status)
    return TestClient(main.app)


@pytest.mark.asyncio
async def test_the_database_probe_publishes_no_filesystem_path():
    status = await health_router._database_status()

    assert "path" not in status
    assert status["dialect"]  # the dialect is enough to identify the backend
    # The split-database diagnostic survives as a fingerprint, not a published path.
    assert len(status["database_id"]) == 12


def test_the_health_route_publishes_no_absolute_binary_path(health_client, monkeypatch):
    """`engines` embeds each scanner's location, and it used to be the full path.

    A public readiness route that names C:/Users/<name>/AppData/... hands an attacker
    the account and layout, and the first version of this redaction pass stubbed this
    block out of the response in tests, so nothing could see it.
    """
    absolute = r"C:\Users\acarg\AppData\Local\Programs\semgrep\semgrep.exe"
    monkeypatch.setattr(engines.shutil, "which", lambda name: absolute)

    resp = health_client.get("/api/health")

    assert resp.status_code == 200
    assert "AppData" not in resp.text
    assert "Users" not in resp.text
    engines_payload = resp.json()["engines"]["engines"]
    assert engines_payload  # the block is present, not stubbed away
    for entry in engines_payload.values():
        assert "\\" not in (entry.get("binary") or "")
        assert "/" not in (entry.get("binary") or "")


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


@pytest.mark.asyncio
async def test_the_engine_probe_runs_off_the_event_loop(monkeypatch):
    """engines_payload() calls subprocess.run synchronously, up to five times.

    On the request path of an unauthenticated route, one hung engine binary stalls
    every other request this process is serving - a DoS that costs an attacker nothing.

    Driven by awaiting the route coroutine directly rather than through TestClient:
    TestClient already runs the app on its own thread, so comparing thread ids there
    would pass whether or not the probe is offloaded (measured 2026-11-30 - that
    version of this test stayed green with the offload removed).

    Probe, run 2026-11-30: replacing `await asyncio.to_thread(engines_payload)` with a
    direct call fails this assertion.
    """
    loop_thread = threading.get_ident()
    seen = {}

    def fake_availability():
        seen["thread"] = threading.get_ident()
        return {}

    async def fast_status():
        return {"reachable": True, "considered_alive": True, "error": None}

    monkeypatch.setattr(health_router, "engines_payload", fake_availability)
    monkeypatch.setattr(health_router, "_database_status", fast_status)
    monkeypatch.setattr(health_router, "_redis_status", fast_status)
    monkeypatch.setattr(health_router, "_worker_status", fast_status)

    await health_router.health()

    assert seen["thread"] != loop_thread

@pytest.mark.parametrize(
    "path",
    [
        r"C:\Users\acarg\AppData\Local\Programs\semgrep\semgrep.exe",
        "/usr/local/bin/semgrep",
        r"C:\an\odd/mixed\shape/tool.exe",
        "/opt/scanners/",
        "semgrep",
    ],
)
def test_a_binary_path_is_reduced_to_a_bare_name(path):
    """The published name must contain no separator, whichever OS shaped the path.

    `os.path.basename` splits on the HOST separator only, so on Linux a Windows path
    came back whole and /api/health published the account and the install directory
    (`C:` plus backslash-joined segments).

    Probed 2026-12-04 against `os.path.basename`: this parametrization fails on EVERY
    platform, via the trailing-separator case (`basename("/opt/scanners/")` is `""`). The
    Windows-path case additionally fails on Linux only, because `ntpath` accepts both
    separators — that half was found by the CI run, not by this file on Windows. Both
    shapes are here so the helper's contract is stated rather than implied.
    """
    name = engines.binary_name(path)
    assert name, f"{path!r} produced no name"
    assert "\\" not in name and "/" not in name, f"{path!r} leaked a path: {name!r}"


def test_an_empty_binary_path_is_none():
    assert engines.binary_name(None) is None
    assert engines.binary_name("") is None
