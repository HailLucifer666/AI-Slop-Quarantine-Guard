"""`cli_scan --offline` must not touch the network — and the stub set is derived.

The leak (found 2026-12-02): `_offline_overrides` stubbed check_exists, query_batch
and fetch_license but not `created_fn`, and `run_scan` falls back to the LIVE
`cached_registry_created` for any key `overrides` omits. So an "offline" scan of a
repo with dependencies still made HTTP calls — for every package SQG007 looked at.

Two guards below:
  * the structural one: the override dict's keys are scan.NETWORK_BOUNDARIES, so a
    boundary added to scan.py without a stub raises instead of silently going live;
  * the behavioural one: a scan run through the offline overrides cannot send an
    HTTP request at all (the transport is booby-trapped).

Sabotage probe (run 2026-12-02): delete the "created_fn" stub -> both tests RED
(test_offline_overrides_name_every_boundary on the missing key, and the scan-level
test on the RuntimeError). Restored, green.
"""

import httpx
import pytest

from app.cli_scan import _offline_overrides
from app.scan import NETWORK_BOUNDARIES, run_scan


@pytest.mark.asyncio
async def test_offline_overrides_name_every_boundary():
    overrides = await _offline_overrides()
    assert set(overrides) == set(NETWORK_BOUNDARIES), (
        "an unstubbed boundary falls back to the live client — that is the leak"
    )


@pytest.mark.asyncio
async def test_an_offline_scan_sends_no_http_request(monkeypatch):
    """A repo with every registry-backed manifest must still scan with no network."""

    def _boom(*_args, **_kwargs):
        raise AssertionError("offline scan attempted an HTTP request")

    monkeypatch.setattr(httpx.AsyncClient, "send", _boom)

    files = {
        "package.json": '{"name": "demo", "dependencies": {"left-pad": "1.0.0"}}',
        # A LOOK-ALIKE of a popular package: this is what makes SQG007 ask the
        # registry for a first-release date, which is the boundary `created_fn`
        # stubs. Exact popular names (left-pad, requests) short-circuit before that
        # call, so a test built only from those would never exercise the leak.
        "requirements.txt": "reqeusts==2.0\n",
        "Cargo.toml": '[package]\nname = "demo"\n\n[dependencies]\nserde = "1"\n',
        "app.py": "x = 1\n",
    }
    overrides = await _offline_overrides()
    called: list[str] = []
    offline_created = overrides["created_fn"]

    async def spy_created(ecosystem, name, client=None):
        called.append(name)
        return await offline_created(ecosystem, name, client)

    overrides["created_fn"] = spy_created
    result = await run_scan(files, overrides=overrides)

    # The boundary this commit fixes was actually reached, and it did not go live.
    assert "reqeusts" in called, "SQG007 never consulted created_fn — the test proves nothing"
    # The scan completes and reports honestly that the registry-backed checks could
    # not conclude — it never silently claims the dependencies are clean. An
    # `errored` rule is a crash, not a pass, so it is excluded explicitly.
    statuses = {r["rule_id"]: r["status"] for r in result["coverage"]["rules"]}
    assert statuses["SQG001"] not in {"errored", "timed_out"}, statuses


@pytest.mark.asyncio
async def test_an_offline_scan_never_invents_a_missing_action_ref():
    """SQG010's PROVEN claim is a 404; offline there is no 404 to observe."""
    files = {
        "app.py": "x = 1\n",
        ".github/workflows/ci.yml": (
            "name: ci\non: [push]\npermissions:\n  contents: read\n"
            "jobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: fake-org/fake-action@v1\n"
        ),
    }
    overrides = await _offline_overrides()
    result = await run_scan(files, overrides=overrides)
    sqg010 = [f for f in result["findings"] if f["rule_id"] == "SQG010"]
    assert all(f["witness"] is None for f in sqg010), (
        "offline must never produce a PROVEN '404' for an action ref"
    )
    statuses = {row["rule_id"]: row["status"] for row in result["coverage"]["rules"]}
    assert statuses["SQG010"] == "partial", (
        "the unverified ref must be disclosed as a coverage gap, not a pass"
    )
