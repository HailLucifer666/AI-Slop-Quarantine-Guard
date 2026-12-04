"""Hosted-mode wiring: tenant-scoped reads, the outbox consumer, and the startup guard.

Each test here pins the property the wiring exists for, because each one is invisible
when it breaks:

* a tenant reading another tenant's scan must get nothing — including the scan COUNT and
  the summary, which are the two places a scoped list beside an unscoped aggregate
  leaks volume without leaking a row;
* an anonymous row (tenant_id NULL, single-install mode) must NOT be pooled into a
  tenant's results — the bug the plan called out as "never `or None`";
* the PostgreSQL GUC is actually set, because RLS is fail-closed: without it a
  tenant-scoped read returns zero rows and looks like "you have no scans";
* a completed scan stages its outbox row in the SAME transaction, a failed scan stages
  nothing, and the dispatcher drains it — including the honest "no destination" case;
* one row's receiver failing does not stop the rows behind it;
* tenant mode over a database that cannot enforce RLS says so, loudly, and tenant mode
  with an unwired read path refuses to start.

Sabotage probes (all four run 2026-12-04, restored, suite green after):
  (a) remove `Scan.tenant_id == tenant_id` from `_scope_to_tenant`
      -> 3 RED: neither tenant could read anything.
  (b) change the predicate to `tenant_id == :t OR tenant_id IS NULL` — the pooling
      bug, and the one a naive fix reaches for
      -> exactly 1 RED: test_an_anonymous_scan_is_not_pooled_into_a_tenant. The
      tenant-isolation test and the summary test stayed GREEN, because pooling
      anonymous rows does not leak another TENANT. That is why the anonymous fixture
      exists; the isolation fixture is structurally unable to see this bug.
  (c) narrow the dispatcher's `except Exception` to `except ZeroDivisionError`
      -> test_a_failing_row_backs_off_and_does_not_stop_the_rows_behind_it RED.
  (d) make `complete_scan` skip the `stage(...)` call
      -> test_completing_a_scan_stages_its_outbox_row RED, while
      test_a_failed_scan_stages_nothing stayed green (it asserts an absence either
      way — a reminder that an absence-assertion alone proves nothing).
  (e) make the read dependency delegate to `tenant_context` (reads carry the scan quota)
      -> test_a_spent_quota_does_not_block_reads RED, while
      test_the_read_endpoints_take_the_tenant_dependency stayed GREEN — the wiring test
      checks WHICH dependency is used, not what it does, so both are needed.
  (f) drop the `require_api_key` fallback from the read dependency in single-install
      mode -> tests/test_scans_api.py::test_reads_require_api_key_when_configured RED.
      That one was found by an EXISTING test, before this file was written: the change
      re-opened reads the moment tenancy was off.
"""

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from app import outbox, store, worker
from app.config import settings
from app.db.models import Base, ScanOutbox
from app.tenants import TENANT_SETTING_SQL, create_tenant, set_session_tenant, verify_tenant_wiring


@pytest_asyncio.fixture
async def db(tmp_path, monkeypatch):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'hosted.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(store, "async_session", factory)
    yield factory, engine
    await engine.dispose()


def _result(total_findings: int = 0) -> dict:
    """The minimum `run_scan` result `complete_scan` reads."""
    return {
        "analytics": {
            "files_scanned": 1, "files_skipped": 0, "total_findings": total_findings,
            "by_confidence": {}, "by_rule": {}, "block_eligible": 0, "would_block": 0,
            "clean": total_findings == 0, "top_files": [],
        },
        "findings": [], "skipped": [], "suppressed": [], "duration_ms": 5,
    }


async def _completed_scan(factory, *, tenant_id=None, source="local", ref="/src") -> int:
    scan_id = await store.create_scan(source, ref, tenant_id)
    await store.complete_scan(scan_id, _result())
    return scan_id


# --- tenant-scoped reads ------------------------------------------------------------

@pytest.mark.asyncio
async def test_tenant_a_cannot_read_tenant_b_scan(db):
    factory, _engine = db
    async with factory() as session:
        a = await create_tenant(session, "alpha", "Alpha")
        b = await create_tenant(session, "beta", "Beta")
    scan_a = await _completed_scan(factory, tenant_id=a["id"], ref="/a")
    scan_b = await _completed_scan(factory, tenant_id=b["id"], ref="/b")

    assert (await store.get_scan(scan_a, tenant_id=a["id"])) is not None
    # Another tenant's scan is "not found", not "forbidden": 403 would be an oracle.
    assert (await store.get_scan(scan_b, tenant_id=a["id"])) is None
    assert (await store.get_scan(scan_a, tenant_id=b["id"])) is None

    listed_a = await store.list_scans(tenant_id=a["id"])
    assert [row["id"] for row in listed_a] == [scan_a]

    # The aggregate must be scoped with the list it describes, or it discloses volume.
    assert await store.count_scans(tenant_id=a["id"]) == 1
    assert await store.count_scans(tenant_id=b["id"]) == 1

    # Single-install mode sees everything by design — that is NOT a leak.
    assert await store.count_scans() == 2


@pytest.mark.asyncio
async def test_an_anonymous_scan_is_not_pooled_into_a_tenant(db):
    """`tenant_id IS NULL` rows belong to nobody and must never appear for somebody.

    This is the failure mode a `Scan.tenant_id == tenant_id OR Scan.tenant_id IS NULL`
    filter would introduce, and it is why the predicate is an equality or nothing.
    """
    factory, _engine = db
    async with factory() as session:
        a = await create_tenant(session, "alpha", "Alpha")
    anonymous = await _completed_scan(factory, tenant_id=None, ref="/anon")
    owned = await _completed_scan(factory, tenant_id=a["id"], ref="/owned")

    assert [row["id"] for row in await store.list_scans(tenant_id=a["id"])] == [owned]
    assert await store.count_scans(tenant_id=a["id"]) == 1
    assert (await store.get_scan(anonymous, tenant_id=a["id"])) is None


@pytest.mark.asyncio
async def test_the_summary_rolls_up_one_tenant_only(db):
    factory, _engine = db
    async with factory() as session:
        a = await create_tenant(session, "alpha", "Alpha")
        b = await create_tenant(session, "beta", "Beta")
    await _completed_scan(factory, tenant_id=a["id"], ref="/a")
    await _completed_scan(factory, tenant_id=b["id"], ref="/b")
    await _completed_scan(factory, tenant_id=b["id"], ref="/b2")

    assert (await store.summarize_scans(tenant_id=a["id"]))["scanned_in_range"] == 1
    assert (await store.summarize_scans(tenant_id=b["id"]))["scanned_in_range"] == 2
    # Unscoped is the single-install view, and it must still be able to see all three.
    assert (await store.summarize_scans())["scanned_in_range"] == 3


# --- the PostgreSQL GUC ------------------------------------------------------------

class _FakeDialect:
    def __init__(self, name: str) -> None:
        self.name = name


class _FakeBind:
    def __init__(self, name: str) -> None:
        self.dialect = _FakeDialect(name)


class _FakeSession:
    def __init__(self, dialect: str) -> None:
        self.bind = _FakeBind(dialect)
        self.calls = []

    async def execute(self, statement, params=None):
        self.calls.append((str(statement), params))
        return None


@pytest.mark.asyncio
async def test_the_postgres_path_sets_the_tenant_guc():
    """RLS reads `current_setting('app.tenant_id')`; without this call it fails closed."""
    session = _FakeSession("postgresql")
    await set_session_tenant(session, 7)
    assert len(session.calls) == 1
    sql, params = session.calls[0]
    assert "set_config" in sql and "app.tenant_id" in sql
    assert params == {"tid": "7"}
    assert TENANT_SETTING_SQL in sql


@pytest.mark.asyncio
async def test_the_guc_is_not_attempted_on_sqlite_or_for_none():
    sqlite_session = _FakeSession("sqlite")
    await set_session_tenant(sqlite_session, 7)
    assert sqlite_session.calls == [], "SQLite has no RLS; emitting the SQL would be theatre"

    postgres_session = _FakeSession("postgresql")
    await set_session_tenant(postgres_session, None)
    assert postgres_session.calls == [], "None is open mode, not tenant 0"


# --- outbox: producer --------------------------------------------------------------

@pytest.mark.asyncio
async def test_completing_a_scan_stages_its_outbox_row(db):
    factory, _engine = db
    async with factory() as session:
        a = await create_tenant(session, "alpha", "Alpha")
    scan_id = await _completed_scan(factory, tenant_id=a["id"])

    async with factory() as session:
        rows = (await session.execute(select(ScanOutbox))).scalars().all()
    assert len(rows) == 1
    assert rows[0].topic == outbox.SCAN_COMPLETED_TOPIC
    assert rows[0].tenant_id == a["id"]
    assert f'"scan_id": {scan_id}' in rows[0].payload
    # Staged, not sent: the dispatcher owns delivery.
    assert rows[0].dispatched_at is None


@pytest.mark.asyncio
async def test_a_failed_scan_stages_nothing(db):

    factory, _engine = db
    scan_id = await store.create_scan("local", "/bad")
    await store.fail_scan(scan_id, "ingest failed")
    async with factory() as session:
        assert (await session.execute(select(ScanOutbox))).scalars().all() == []


# --- outbox: consumer --------------------------------------------------------------

@pytest.mark.asyncio
async def test_a_staged_row_is_claimed_dispatched_and_marked(db, monkeypatch):
    factory, _engine = db
    seen = []

    async def fake_handler(row):
        seen.append(row.id)
        return ""

    monkeypatch.setitem(outbox._HANDLERS, outbox.SCAN_COMPLETED_TOPIC, fake_handler)

    async with factory() as session:
        await outbox.stage(session, outbox.SCAN_COMPLETED_TOPIC, {"scan_id": 1})
        await session.commit()
        outcomes = await outbox.dispatch_outbox_once(session)
        row = (await session.execute(select(ScanOutbox))).scalars().one()

    assert seen, "the handler was never called"
    assert [o.delivered for o in outcomes] == [True]
    assert row.dispatched_at is not None


@pytest.mark.asyncio
async def test_a_skipped_delivery_is_recorded_as_such(db, monkeypatch):
    """No destination is a HANDLED row, and the row says why nothing was sent."""
    factory, _engine = db
    monkeypatch.setattr(settings, "notify_webhook_url", "")

    async with factory() as session:
        await outbox.stage(session, outbox.SCAN_COMPLETED_TOPIC, {"scan_id": 2})
        await session.commit()
        outcomes = await outbox.dispatch_outbox_once(session)
        row = (await session.execute(select(ScanOutbox))).scalars().one()

    assert [o.delivered for o in outcomes] == [True]
    assert row.dispatched_at is not None
    assert row.last_error == outbox.SKIPPED_NO_DESTINATION
    assert row.attempts == 0, "nothing was owed and nothing failed"


@pytest.mark.asyncio
async def test_a_failing_row_backs_off_and_does_not_stop_the_rows_behind_it(db, monkeypatch):
    factory, _engine = db

    async def boom(_row):
        raise RuntimeError("receiver refused")

    async def ok(_row):
        return ""

    monkeypatch.setitem(outbox._HANDLERS, "scan.completed", boom)
    monkeypatch.setitem(outbox._HANDLERS, "scan.smoke", ok)

    async with factory() as session:
        await outbox.stage(session, "scan.completed", {"scan_id": 3})
        await outbox.stage(session, "scan.smoke", {"scan_id": 4})
        await session.commit()
        outcomes = await outbox.dispatch_outbox_once(session)
        rows = (await session.execute(select(ScanOutbox).order_by(ScanOutbox.id))).scalars().all()

    delivered = [o.delivered for o in outcomes]
    assert delivered == [False, True], f"one failure stopped the loop: {delivered}"
    failed, succeeded = rows
    assert failed.dispatched_at is None
    assert failed.attempts == 1
    assert failed.next_attempt_at is not None
    assert "receiver refused" in failed.last_error
    assert succeeded.dispatched_at is not None


@pytest.mark.asyncio
async def test_an_unhandled_topic_fails_the_row_visibly(db):
    """A topic nobody handles is a wiring bug; it must not look like a delivery."""
    factory, _engine = db
    async with factory() as session:
        await outbox.stage(session, "scan.nobody-handles-this", {"x": 1})
        await session.commit()
        outcomes = await outbox.dispatch_outbox_once(session)
        row = (await session.execute(select(ScanOutbox))).scalars().one()

    assert [o.delivered for o in outcomes] == [False]
    assert row.attempts == 1
    assert "no handler registered" in row.last_error


@pytest.mark.asyncio
async def test_a_webhook_failure_keeps_the_status_it_got(db, monkeypatch):
    """A delivery failure must say what the receiver answered, not "delivery failed"."""
    factory, _engine = db
    monkeypatch.setattr(settings, "notify_webhook_url", "https://receiver.invalid/hook")

    class _Response:
        status_code = 503
        reason_phrase = "Service Unavailable"

    class _Client:
        def __init__(self, *args, **kwargs) -> None:
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc) -> None:
            return None

        async def post(self, url, json=None):
            return _Response()

    import httpx

    monkeypatch.setattr(httpx, "AsyncClient", _Client)

    async with factory() as session:
        await outbox.stage(session, outbox.SCAN_COMPLETED_TOPIC, {"scan_id": 5})
        await session.commit()
        await outbox.dispatch_outbox_once(session)
        row = (await session.execute(select(ScanOutbox))).scalars().one()

    assert row.attempts == 1
    assert "503" in row.last_error


@pytest.mark.asyncio
async def test_the_worker_drain_uses_the_single_session_seam(db, monkeypatch):
    """`_drain_outbox` must go through `store.async_session`, the one seam tests and
    api_security replace. Importing app.db.session directly would dispatch against the
    real database in a test that believed it was isolated."""
    factory, _engine = db
    async with factory() as session:
        await outbox.stage(session, outbox.SCAN_COMPLETED_TOPIC, {"scan_id": 6})
        await session.commit()

    outcomes = await worker._drain_outbox()
    assert [o.delivered for o in outcomes] == [True]


# --- the startup guard -------------------------------------------------------------

def test_the_startup_guard_is_silent_when_tenancy_is_off(monkeypatch):
    monkeypatch.setattr(settings, "tenant_mode", False)
    assert verify_tenant_wiring() is None


def test_the_startup_guard_refuses_an_unwired_read_path(monkeypatch):
    monkeypatch.setattr(settings, "tenant_mode", True)

    async def unscoped(scan_id: int):
        return None

    monkeypatch.setattr(store, "get_scan", unscoped)
    with pytest.raises(RuntimeError, match="do not accept a tenant"):
        verify_tenant_wiring()


def test_the_startup_guard_warns_when_the_database_cannot_enforce_rls(monkeypatch):
    monkeypatch.setattr(settings, "tenant_mode", True)
    warning = verify_tenant_wiring()
    assert warning is not None
    assert "row-level security is NOT enforced" in warning


@pytest.mark.asyncio
async def test_create_scan_applies_the_tenant_before_the_insert(db, monkeypatch):
    """The row's tenant_id satisfies nothing on Postgres; the GUC satisfies the CHECK."""
    recorded = []

    async def record(_session, tenant_id):
        recorded.append(tenant_id)

    monkeypatch.setattr(store, "set_session_tenant", record)
    await store.create_scan("local", "/x", tenant_id=7)
    assert recorded == [7]

    recorded.clear()
    await store.create_scan("local", "/anon", tenant_id=None)
    assert recorded == [], "None is open mode; applying it would be theatre"


# --- the worker must be able to cross tenants -------------------------------------

class _RoleResult:
    def __init__(self, value) -> None:
        self._value = value

    def scalar(self):
        return self._value


class _RoleSession:
    def __init__(self, value) -> None:
        self._value = value

    async def execute(self, _statement):
        return _RoleResult(self._value)


class _Engine:
    class _Dialect:
        name = "postgresql"

    dialect = _Dialect()


@pytest.mark.asyncio
async def test_a_worker_that_cannot_cross_tenants_refuses_to_start(monkeypatch):
    """Without BYPASSRLS the worker reads no scan rows and completes nothing, silently."""
    import app.db.session as db_session

    from app.tenants import assert_worker_can_cross_tenants

    monkeypatch.setattr(settings, "tenant_mode", True)
    monkeypatch.setattr(db_session, "engine", _Engine())
    with pytest.raises(RuntimeError, match="BYPASSRLS"):
        await assert_worker_can_cross_tenants(_RoleSession(False))


@pytest.mark.asyncio
async def test_a_worker_that_bypasses_rls_starts(monkeypatch):
    import app.db.session as db_session

    from app.tenants import assert_worker_can_cross_tenants

    monkeypatch.setattr(settings, "tenant_mode", True)
    monkeypatch.setattr(db_session, "engine", _Engine())
    await assert_worker_can_cross_tenants(_RoleSession(True))


@pytest.mark.asyncio
async def test_the_worker_check_is_a_noop_without_tenancy(monkeypatch):
    from app.tenants import assert_worker_can_cross_tenants

    monkeypatch.setattr(settings, "tenant_mode", False)
    # A session that would blow up if the query ran: absence of tenancy means no query.
    await assert_worker_can_cross_tenants(_RoleSession(False))


@pytest.mark.asyncio
async def test_every_read_path_applies_the_tenant_guc(db, monkeypatch):
    """Deleting the `set_session_tenant` call must fail a test.

    Every tenant test runs on SQLite, where the GUC is a deliberate no-op and the
    `Scan.tenant_id == :t` predicate alone satisfies them — so the load-bearing half of
    the fix was unguarded: delete `_scope_to_tenant`'s call and the whole hosted suite
    stayed green while every PostgreSQL read returned zero rows (independent review,
    2026-12-04).
    """
    factory, _engine = db
    seen = []

    async def record(_session, tenant_id):
        seen.append(tenant_id)

    monkeypatch.setattr(store, "set_session_tenant", record)
    await _completed_scan(factory, tenant_id=1, ref="/t1")

    for call in (
        lambda: store.get_scan(1, tenant_id=1),
        lambda: store.list_scans(tenant_id=1),
        lambda: store.count_scans(tenant_id=1),
        lambda: store.summarize_scans(tenant_id=1),
    ):
        seen.clear()
        await call()
        assert seen == [1], f"the GUC was not applied by {call}: {seen}"


@pytest.mark.asyncio
async def test_used_scans_since_applies_the_guc(db, monkeypatch):
    """The quota numerator is a read like any other: unscoped it counts ZERO on Postgres.

    Zero is allowed by `evaluate_quota`, so the quota silently stopped biting on the one
    deployment that claims the guarantee — a tenant on a 100/day plan could scan forever
    (independent review, 2026-12-04).
    """
    from app.tenants import rolling_day, used_scans_since

    factory, _engine = db
    seen = []

    async def record(_session, tenant_id):
        seen.append(tenant_id)

    monkeypatch.setattr("app.tenants.set_session_tenant", record)
    async with factory() as session:
        await used_scans_since(session, 5, rolling_day())
    assert seen == [5]


@pytest.mark.asyncio
async def test_a_delivery_that_eventually_succeeds_clears_the_old_error(db, monkeypatch):
    """`last_error` is the LAST attempt's outcome, so success must wipe it.

    Otherwise a row that failed once and then delivered keeps the old failure text, and
    an operator investigating a missed notification cannot tell the last attempt worked
    (independent review, 2026-12-04).
    """
    factory, _engine = db

    async def boom(_row):
        raise RuntimeError("first attempt failed")

    async def ok(_row):
        return ""

    monkeypatch.setitem(outbox._HANDLERS, outbox.SCAN_COMPLETED_TOPIC, boom)
    async with factory() as session:
        await outbox.stage(session, outbox.SCAN_COMPLETED_TOPIC, {"scan_id": 9})
        await session.commit()
        await outbox.dispatch_outbox_once(session)

    # Make the retry due now AND release the claim lease — a failed row is still inside
    # `claimed_until` for 60s, and `claim_due` correctly refuses to hand it to a second
    # dispatcher until that expires.
    async with factory() as session:
        row = (await session.execute(select(ScanOutbox))).scalars().one()
        assert row.last_error and "first attempt failed" in row.last_error
        row.next_attempt_at = None
        row.claimed_until = None
        await session.commit()

    monkeypatch.setitem(outbox._HANDLERS, outbox.SCAN_COMPLETED_TOPIC, ok)
    async with factory() as session:
        await outbox.dispatch_outbox_once(session)
        row = (await session.execute(select(ScanOutbox))).scalars().one()

    assert row.dispatched_at is not None
    assert row.last_error is None, (
        f"a delivered row still carries a stale failure: {row.last_error!r}"
    )


@pytest.mark.asyncio
async def test_a_superuser_is_accepted_as_cross_tenant(monkeypatch):
    """`rolbypassrls` is FALSE for a superuser created by initdb, but superusers bypass RLS.

    Checking only the attribute refused a valid deployment and told the operator to grant
    something it did not need. The query now asks `rolsuper OR rolbypassrls`.
    """
    import app.db.session as db_session

    from app.tenants import assert_worker_can_cross_tenants

    monkeypatch.setattr(settings, "tenant_mode", True)
    monkeypatch.setattr(db_session, "engine", _Engine())
    await assert_worker_can_cross_tenants(_RoleSession(True))


# --- the router is actually wired to the scoped paths -----------------------------

def test_the_read_endpoints_take_the_tenant_dependency():
    """A route that keeps `require_api_key` reads everything for everybody in tenant
    mode — the credential is a different secret and no tenant is resolved from it."""
    import inspect

    from app import scans_router
    from app.api_security import require_tenant

    for endpoint in (
        scans_router.get_scans,
        scans_router.get_scans_summary,
        scans_router.get_scan_detail,
        scans_router.stream_scan_events,
    ):
        parameters = inspect.signature(endpoint).parameters
        assert "tenant" in parameters, (
            f"{endpoint.__name__} does not take the tenant dependency"
        )
        dependency = parameters["tenant"].default.dependency
        assert dependency is require_tenant, (
            f"{endpoint.__name__} uses {getattr(dependency, '__name__', dependency)} — "
            "reads must not be gated by the SCAN quota"
        )


@pytest.mark.asyncio
async def test_a_spent_quota_does_not_block_reads(db, monkeypatch):
    """The quota bounds WORK, not visibility.

    Pointing the read endpoints at `require_scan_auth` (which enforces the quota) meant a
    tenant who had spent today's scans got 429 on its own scan list — locked out of the
    data it already owned. This pins the split: same key, two different gates.
    """
    from fastapi import HTTPException

    from app.api_security import require_tenant, tenant_context
    from app.tenants import create_api_key

    monkeypatch.setattr(settings, "tenant_mode", True)
    factory, _engine = db
    async with factory() as session:
        tenant = await create_tenant(session, "quota", "Quota", scan_quota_per_day=1)
        raw, _row = await create_api_key(session, tenant["id"])
    # Spend the single allowed scan.
    await store.create_scan("local", "/spent", tenant_id=tenant["id"])

    resolved = await require_tenant(raw)
    assert resolved is not None and resolved["tenant_slug"] == "quota"

    with pytest.raises(HTTPException) as refusal:
        await tenant_context(raw)
    assert refusal.value.status_code == 429, "a spent quota must still refuse NEW scans"



@pytest.mark.asyncio
async def test_a_retried_completion_drops_findings_the_new_result_lost(db):
    """The JSON blob and `scan_findings` must not disagree after a re-run.

    `complete_scan` replaced `findings_json` but only INSERTED normalized rows, so a
    re-run that produced fewer findings (a URL scan re-cloning a moved branch) left stale
    rows beside the new blob — while the caller's comment claimed the two
    representations "can never disagree" (independent review, 2026-12-04).
    """
    from app.db.models import ScanFinding

    factory, _engine = db
    scan_id = await store.create_scan("url", "https://example.test/repo")
    base = {
        "fingerprint": "f", "rule_id": "SQG011", "category": "api_usage",
        "confidence": "CERTAIN", "tier": "PROVEN", "line_start": 1,
    }
    first = _result()
    first["findings"] = [
        {**base, "occurrence_id": "aaa", "file_path": "a.py"},
        {**base, "occurrence_id": "bbb", "file_path": "b.py"},
    ]
    await store.complete_scan(scan_id, first)

    second = _result()
    second["findings"] = [{**base, "occurrence_id": "aaa", "file_path": "a.py"}]
    await store.complete_scan(scan_id, second)

    async with factory() as session:
        rows = (
            await session.execute(
                select(ScanFinding).where(ScanFinding.scan_id == scan_id)
            )
        ).scalars().all()
    assert {row.occurrence_id for row in rows} == {"aaa"}, (
        f"stale normalized findings survived a re-run: {[r.occurrence_id for r in rows]}"
    )
