"""Wave 4 — tenancy, quotas, outbox, posture, and the backup drill.

Each section pins a property that is invisible when it breaks:

* keys are stored as hashes and a revoked key stops working;
* a quota refuses BEFORE a scan is enqueued, not after a clone;
* a staged outbox row is part of the transaction, and a failed dispatch backs off;
* the posture probe asks the catalog (and says "unsupported" on SQLite instead of
  implying protection);
* a backup drill compares restorable row counts, not file existence.

Sabotage probes (run 2026-12-03):
  (a) store the raw key instead of the hash in `create_api_key`
      -> test_the_raw_key_is_never_stored RED;
  (b) make the quota comparison `<=` instead of `<`
      -> test_a_spent_quota_refuses_the_next_scan RED;
  (c) drop the `dispatched_at IS NULL` filter in `claim_due`
      -> test_a_dispatched_row_is_not_claimed_again RED.
"""

import asyncio
import sqlite3
from datetime import datetime, timedelta

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from app import main, outbox, scans_router, store
from app.config import settings
from app.db.models import ApiKey, Base, Scan, ScanOutbox
from app.posture import POSTURE_SQL, TENANT_SCOPED_TABLES, posture_summary, unsupported
from app.tenants import (
    TENANT_ROLES,
    create_api_key,
    create_tenant,
    evaluate_quota,
    generate_api_key,
    hash_api_key,
    list_tenants,
    redis_prefix,
    resolve_api_key,
    revoke_api_key,
    rolling_day,
    validate_role,
)


@pytest_asyncio.fixture
async def db(tmp_path, monkeypatch):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'wave4.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(store, "async_session", factory)
    yield factory, engine
    await engine.dispose()


# --- keys and roles ---------------------------------------------------------------


def test_a_key_is_stored_only_as_a_hash():
    raw, digest = generate_api_key()
    assert digest == hash_api_key(raw)
    assert digest != raw
    assert len(digest) == 64
    assert hash_api_key(raw) == digest  # deterministic lookup key


def test_roles_are_a_closed_set():
    for role in TENANT_ROLES:
        assert validate_role(role) == role
    with pytest.raises(ValueError):
        validate_role("superuser")


def test_redis_keys_are_namespaced_per_tenant():
    assert redis_prefix(7) == "sqg:t7:"
    assert redis_prefix(None) == "sqg:"


def test_quota_boundaries():
    assert evaluate_quota(0, 2).allowed is True
    assert evaluate_quota(1, 2).allowed is True
    assert evaluate_quota(2, 2).allowed is False  # AT the limit is already over
    assert evaluate_quota(100, 0).allowed is True  # 0 means unlimited


def test_the_quota_window_is_a_rolling_day_not_midnight():
    now = datetime(2026, 12, 3, 0, 30)
    assert rolling_day(now) == now - timedelta(hours=24)


@pytest.mark.asyncio
async def test_the_raw_key_is_never_stored(db):
    factory, _engine = db
    async with factory() as session:
        tenant = await create_tenant(session, "acme", "Acme")
        raw, row = await create_api_key(session, tenant["id"], role="member")
        stored = (await session.execute(select(ApiKey))).scalars().all()
    assert len(stored) == 1
    assert stored[0].key_hash == hash_api_key(raw)
    assert raw not in stored[0].key_hash
    # The returned row must not carry the raw value either.
    assert raw not in str(row)


@pytest.mark.asyncio
async def test_a_key_resolves_to_its_tenant_and_a_revoked_key_does_not(db):
    factory, _engine = db
    async with factory() as session:
        tenant = await create_tenant(session, "acme", "Acme", scan_quota_per_day=5)
        raw, row = await create_api_key(session, tenant["id"], role="maintainer")
        resolved = await resolve_api_key(session, raw)
        assert resolved is not None
        assert resolved["tenant_slug"] == "acme"
        assert resolved["role"] == "maintainer"
        assert resolved["quota"] == 5
        assert await resolve_api_key(session, "not-a-key") is None
        assert await revoke_api_key(session, row["id"]) is True
        assert await revoke_api_key(session, row["id"]) is False
        assert await resolve_api_key(session, raw) is None


@pytest.mark.asyncio
async def test_an_inactive_tenant_cannot_authenticate(db):
    factory, _engine = db
    async with factory() as session:
        tenant = await create_tenant(session, "gone", "Gone")
        raw, _row = await create_api_key(session, tenant["id"])
        from app.db.models import Tenant

        row = await session.get(Tenant, tenant["id"])
        row.active = False
        await session.commit()
        assert await resolve_api_key(session, raw) is None


@pytest.mark.asyncio
async def test_a_duplicate_slug_is_refused(db):
    factory, _engine = db
    async with factory() as session:
        await create_tenant(session, "acme", "Acme")
        with pytest.raises(ValueError, match="already exists"):
            await create_tenant(session, "acme", "Another")
        with pytest.raises(ValueError, match="slug"):
            await create_tenant(session, "not a slug!", "Bad")
        tenants = await list_tenants(session)
        assert [t["slug"] for t in tenants] == ["acme"]


# --- tenant mode at the scan endpoint ---------------------------------------------


@pytest_asyncio.fixture
async def api(db, monkeypatch):
    factory, _engine = db
    monkeypatch.setattr(settings, "tenant_mode", True)

    async def fake_enqueue(scan_id: int, source: str, ref: str) -> None:
        return None

    monkeypatch.setattr(scans_router, "enqueue_scan", fake_enqueue)
    monkeypatch.setattr(settings, "environment", "development")
    transport = ASGITransport(app=main.app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield client, factory


@pytest.mark.asyncio
async def test_tenant_mode_refuses_a_request_without_a_key(api):
    client, _factory = api
    resp = await client.post(
        "/api/scans", json={"source": "local", "path": "/tmp"}
    )
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_a_spent_quota_refuses_the_next_scan(api, tmp_path):
    client, factory = api
    directory = tmp_path / "repo"
    directory.mkdir()
    async with factory() as session:
        tenant = await create_tenant(session, "acme", "Acme", scan_quota_per_day=1)
        raw, _row = await create_api_key(session, tenant["id"])

    first = await client.post(
        "/api/scans", json={"source": "local", "path": str(directory)},
        headers={"X-API-Key": raw},
    )
    assert first.status_code == 202

    second = await client.post(
        "/api/scans", json={"source": "local", "path": str(directory)},
        headers={"X-API-Key": raw},
    )
    assert second.status_code == 429
    assert "quota" in second.json()["detail"]


@pytest.mark.asyncio
async def test_the_scan_row_records_its_tenant(api, tmp_path):
    client, factory = api
    directory = tmp_path / "repo2"
    directory.mkdir()
    async with factory() as session:
        tenant = await create_tenant(session, "acme", "Acme")
        raw, _row = await create_api_key(session, tenant["id"])
    resp = await client.post(
        "/api/scans", json={"source": "local", "path": str(directory)},
        headers={"X-API-Key": raw},
    )
    scan_id = resp.json()["scan_id"]
    async with factory() as session:
        row = await session.get(Scan, scan_id)
    assert row.tenant_id == tenant["id"]


@pytest.mark.asyncio
async def test_single_install_mode_still_works_without_a_key(api, monkeypatch, tmp_path):
    client, _factory = api
    monkeypatch.setattr(settings, "tenant_mode", False)
    directory = tmp_path / "repo3"
    directory.mkdir()
    resp = await client.post(
        "/api/scans", json={"source": "local", "path": str(directory)}
    )
    assert resp.status_code == 202


# --- normalized findings -----------------------------------------------------------


@pytest.mark.asyncio
async def test_completed_scans_normalize_their_findings(db):
    factory, _engine = db
    async with factory() as session:
        scan_id = await store.create_scan("local", "/x", tenant_id=4)
    result = {
        "analytics": {"files_scanned": 1},
        "findings": [{
            "occurrence_id": "occ-1", "fingerprint": "fp-1", "rule_id": "SQG014",
            "category": "error_handling", "input_class": "python_except_pass",
            "tier": "HEURISTIC", "confidence": "HIGH", "file_path": "app/x.py",
            "line_start": 4,
        }],
        "coverage": None,
    }
    await store.complete_scan(scan_id, result)
    await store.complete_scan(scan_id, result)  # a retried job must not duplicate

    from app.db.models import ScanFinding

    async with factory() as session:
        rows = (await session.execute(select(ScanFinding))).scalars().all()
    assert len(rows) == 1
    assert rows[0].tenant_id == 4
    assert rows[0].rule_id == "SQG014"


# --- outbox -----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_staged_row_is_claimed_and_dispatched_once(db):
    factory, _engine = db
    async with factory() as session:
        await outbox.stage(session, "scan.completed", {"scan_id": 1}, tenant_id=2)
        await session.commit()
    async with factory() as session:
        claimed = await outbox.claim_due(session)
        assert len(claimed) == 1
        assert claimed[0].payload == {"scan_id": 1}
        assert claimed[0].tenant_id == 2
        assert claimed[0].topic == "scan.completed"
        await outbox.mark_dispatched(session, [claimed[0].id])
    async with factory() as session:
        assert await outbox.claim_due(session) == []


@pytest.mark.asyncio
async def test_a_failed_dispatch_backs_off(db):
    factory, _engine = db
    async with factory() as session:
        await outbox.stage(session, "t", {"a": 1})
        await session.commit()
    async with factory() as session:
        claimed = await outbox.claim_due(session)
        attempts = await outbox.mark_failed(session, claimed[0].id, "boom")
        assert attempts == 1
    async with factory() as session:
        # Not due yet: backoff scheduled it in the future.
        assert await outbox.claim_due(session) == []
        row = await session.get(ScanOutbox, claimed[0].id)
        assert row.attempts == 1
        assert row.last_error == "boom"
        assert row.next_attempt_at > datetime.utcnow()


def test_backoff_is_exponential_and_capped():
    assert outbox.backoff_for(1) == timedelta(minutes=2)
    assert outbox.backoff_for(20) == outbox.MAX_BACKOFF


@pytest.mark.asyncio
async def test_staging_is_part_of_the_callers_transaction(db):
    factory, _engine = db
    async with factory() as session:
        await outbox.stage(session, "t", {"a": 1})
        await session.rollback()  # the scan write it belonged to never happened
    async with factory() as session:
        assert await outbox.claim_due(session) == []


# --- posture ----------------------------------------------------------------------


def test_the_probe_asks_the_catalog_not_the_source():
    assert "relrowsecurity" in POSTURE_SQL
    assert "relforcerowsecurity" in POSTURE_SQL
    # `pg_policy` is the catalog table; the `pg_policies` view is derived from it.
    # Reading the table is the stronger check — the view can lag a policy change.
    assert "pg_policy" in POSTURE_SQL
    assert "scans" in TENANT_SCOPED_TABLES


def test_sqlite_is_reported_as_unsupported_not_as_protected():
    answer = unsupported("sqlite")
    assert answer["supported"] is False
    assert "PostgreSQL feature" in answer["detail"]


@pytest.mark.asyncio
async def test_posture_on_a_sqlite_engine_says_unsupported(db):
    _factory, engine = db
    answer = await posture_summary(engine)
    assert answer["supported"] is False
    assert answer["dialect"] == "sqlite"


# --- backup/restore drill ---------------------------------------------------------


def test_the_backup_drill_restores_and_compares_counts(tmp_path):
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
    from backup_restore_drill import run_drill

    source = tmp_path / "app.db"
    with sqlite3.connect(source) as connection:
        connection.execute("CREATE TABLE scans (id INTEGER PRIMARY KEY, ref TEXT)")
        connection.execute("INSERT INTO scans (ref) VALUES ('a'), ('b')")
        connection.commit()

    report = run_drill(source, tmp_path / "out")
    assert report.ok is True
    assert report.integrity.lower() == "ok"
    assert report.tables["scans"] == (2, 2)


def test_the_drill_refuses_a_missing_source(tmp_path):
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
    from backup_restore_drill import run_drill

    report = run_drill(tmp_path / "absent.db", tmp_path / "out")
    assert report.ok is False
    assert any("does not exist" in mismatch for mismatch in report.mismatches)


def test_the_drill_exit_code_is_nonzero_on_failure(tmp_path):
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
    from backup_restore_drill import main as drill_main

    assert drill_main(["--source", str(tmp_path / "absent.db"),
                       "--dest", str(tmp_path / "out")]) == 1


@pytest.mark.asyncio
async def test_the_admin_routes_mint_a_working_tenant(api, monkeypatch, tmp_path):
    """The whole path: create tenant → mint key → scan → revoke → refused."""
    client, _factory = api
    monkeypatch.setattr(
        __import__("app.api_security", fromlist=["settings"]).settings,
        "admin_api_key", "s3cret-admin-key",
    )
    headers = {"X-Admin-Key": "s3cret-admin-key"}

    created = await client.post(
        "/api/admin/tenants",
        json={"slug": "acme", "name": "Acme", "scan_quota_per_day": 3},
        headers=headers,
    )
    assert created.status_code == 201, created.text
    tenant_id = created.json()["id"]

    minted = await client.post(
        f"/api/admin/tenants/{tenant_id}/keys",
        json={"label": "ci", "role": "member"},
        headers=headers,
    )
    assert minted.status_code == 201, minted.text
    raw = minted.json()["api_key"]
    key_id = minted.json()["key"]["id"]
    assert "cannot be shown again" in minted.json()["note"]

    directory = tmp_path / "repo4"
    directory.mkdir()
    scan = await client.post(
        "/api/scans", json={"source": "local", "path": str(directory)},
        headers={"X-API-Key": raw},
    )
    assert scan.status_code == 202

    revoked = await client.delete(f"/api/admin/keys/{key_id}", headers=headers)
    assert revoked.status_code == 200

    after = await client.post(
        "/api/scans", json={"source": "local", "path": str(directory)},
        headers={"X-API-Key": raw},
    )
    assert after.status_code == 401


@pytest.mark.asyncio
async def test_tenant_creation_requires_the_admin_key(api):
    client, _factory = api
    denied = await client.post(
        "/api/admin/tenants", json={"slug": "acme", "name": "Acme"}
    )
    assert denied.status_code in (401, 403, 503)


# --- graceful shutdown ------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_shutdown_signal_sets_the_stop_event(monkeypatch):
    """The primary path: the loop can install a handler, and SIGTERM sets the event."""
    import signal as signal_module

    from app import worker

    stop = asyncio.Event()
    callbacks = {}

    class FakeLoop:
        def add_signal_handler(self, sig, callback, *args):
            callbacks[sig] = (callback, args)

    monkeypatch.setattr(worker.asyncio, "get_running_loop", lambda: FakeLoop())
    worker.install_shutdown_handlers(stop)
    callback, args = callbacks[signal_module.SIGTERM]
    callback(*args)
    assert stop.is_set()


@pytest.mark.asyncio
async def test_the_windows_fallback_still_stops(monkeypatch):
    """Windows has no add_signal_handler; the signal.signal fallback must still work."""
    import signal as signal_module

    from app import worker

    stop = asyncio.Event()
    installed = {}

    class FakeLoop:
        def add_signal_handler(self, sig, callback, *args):
            raise NotImplementedError

        def call_soon_threadsafe(self, callback, *args):
            callback(*args)

    monkeypatch.setattr(worker.asyncio, "get_running_loop", lambda: FakeLoop())
    monkeypatch.setattr(
        worker.signal, "signal",
        lambda sig, handler: installed.__setitem__(sig, handler),
    )
    worker.install_shutdown_handlers(stop)
    installed[signal_module.SIGTERM](signal_module.SIGTERM, None)
    assert stop.is_set()


# --- independent-review regressions -------------------------------------------------


@pytest.mark.asyncio
async def test_two_reporters_on_one_finding_share_a_row(db):
    """Idempotency is keyed on the FINDING, not the actor: two clicks on one false
    positive must not let calibration subtract two true positives."""
    factory, _engine = db
    async with factory():
        first = await store.create_dismissal(7, "fp-x", "false_positive", actor="alice")
        second = await store.create_dismissal(7, "fp-x", "false_positive", actor="bob")
    assert first["id"] == second["id"]
    assert len(await store.list_dismissals(scan_id=7)) == 1


def _ledger(tp: int, fp: int, rule: str = "SQG001", input_class: str = "npm_semver"):
    from app.calibration import CalibrationLedger, StratumStats

    return CalibrationLedger({
        (rule, input_class): StratumStats(
            rule_id=rule, input_class=input_class,
            true_positives=tp, false_positives=fp,
        )
    })


def test_legacy_duplicate_rows_count_once():
    """Rows written before the unique constraint still exist elsewhere; recalibration
    must not let one fingerprint subtract more than one true positive."""
    from app.dismissals import DismissalFact, recalibrate

    facts = [
        DismissalFact(status="confirmed_fp", rule_id="SQG011",
                      input_class="python_import_symbol", fingerprint="same"),
        DismissalFact(status="confirmed_fp", rule_id="SQG011",
                      input_class="python_import_symbol", fingerprint="same"),
    ]
    result = recalibrate(_ledger(10, 0, rule="SQG011", input_class="python_import_symbol"), facts)
    assert result.applied == 1
    stats = result.ledger.strata[("SQG011", "python_import_symbol")]
    assert (stats.true_positives, stats.false_positives) == (9, 1)


@pytest.mark.asyncio
async def test_a_claimed_row_is_not_claimed_by_a_second_worker(db):
    """The lease, not the FOR UPDATE lock, is what stops double dispatch."""
    factory, _engine = db
    async with factory() as session:
        await outbox.stage(session, "t", {"a": 1})
        await session.commit()
    async with factory() as session:
        first = await outbox.claim_due(session)
    assert len(first) == 1
    async with factory() as session:
        second = await outbox.claim_due(session)
    assert second == []


@pytest.mark.asyncio
async def test_an_expired_lease_is_claimable_again(db):
    factory, _engine = db
    async with factory() as session:
        await outbox.stage(session, "t", {"a": 1})
        await session.commit()
    async with factory() as session:
        claimed = await outbox.claim_due(session)
        row = await session.get(ScanOutbox, claimed[0].id)
        row.claimed_until = datetime.utcnow() - timedelta(seconds=1)
        await session.commit()
    async with factory() as session:
        again = await outbox.claim_due(session)
    assert [row.id for row in again] == [claimed[0].id]


@pytest.mark.asyncio
async def test_scan_auth_uses_the_tenant_key_when_tenant_mode_is_on(
    api, monkeypatch, tmp_path
):
    """`settings.api_key` is mandatory in production; requiring it AND a tenant key on
    the same header would 401 every scan (independent review, 2026-12-03)."""
    client, factory = api
    monkeypatch.setattr(settings, "api_key", "the-global-scan-key")
    directory = tmp_path / "repo5"
    directory.mkdir()
    async with factory() as session:
        tenant = await create_tenant(session, "acme", "Acme")
        raw, _row = await create_api_key(session, tenant["id"])
    resp = await client.post(
        "/api/scans", json={"source": "local", "path": str(directory)},
        headers={"X-API-Key": raw},
    )
    assert resp.status_code == 202, resp.text


def test_rls_covers_data_tables_and_not_the_auth_tables():
    """A policy on api_keys would block the key lookup that names the tenant."""
    assert TENANT_SCOPED_TABLES == ("scans", "scan_findings", "scan_outbox")
    assert "api_keys" not in TENANT_SCOPED_TABLES
    assert "tenants" not in TENANT_SCOPED_TABLES


@pytest.mark.asyncio
async def test_setting_the_session_tenant_is_inert_on_sqlite(db):
    from app.tenants import TENANT_SETTING_SQL, set_session_tenant

    assert "set_config" in TENANT_SETTING_SQL
    factory, _engine = db
    async with factory() as session:
        await set_session_tenant(session, 7)  # must not raise or emit SQLite SQL
        await set_session_tenant(session, None)
        assert await resolve_api_key(session, "nothing") is None
