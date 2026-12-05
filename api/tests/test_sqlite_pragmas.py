"""SQLite concurrency settings: WAL and busy_timeout must be on every connection.

The product runs two processes against one SQLite file — the API serving the dashboard
and the worker writing scan rows. With the default rollback journal, a reader blocks a
writer and the write fails with "database is locked"; `busy_timeout` alone is
per-connection, so a pooled connection that missed it behaves differently from its
neighbours. This test builds a real engine on a temp file, applies the same function
production uses, and asks SQLite what it actually got.

Sabotage probe (run 2026-12-02): drop the `busy_timeout` PRAGMA -> the timeout
assertion RED. Drop only the WAL one -> the journal-mode assertion RED.
"""

from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from app.db.session import configure_sqlite


@pytest.mark.asyncio
async def test_wal_and_busy_timeout_are_applied(tmp_path: Path):
    db = tmp_path / "pragmas.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db.as_posix()}")
    configure_sqlite(engine)
    try:
        async with engine.connect() as conn:
            journal = (await conn.execute(text("PRAGMA journal_mode"))).scalar()
            timeout = (await conn.execute(text("PRAGMA busy_timeout"))).scalar()
    finally:
        await engine.dispose()

    assert str(journal).lower() == "wal"
    assert int(timeout) == 5000


@pytest.mark.asyncio
async def test_a_non_sqlite_engine_is_left_alone():
    # The helper must be a no-op for Postgres rather than emitting SQLite SQL at it.
    # The fake engine FAILS if its sync_engine is touched, which is the explicit
    # assertion: the guard must return before a listener is attached. Without this the
    # test only proved "it did not raise" (SQG013 flagged it, 2026-12-03).
    class _FakeDialect:
        name = "postgresql"

    class _FakeEngine:
        dialect = _FakeDialect()

        @property
        def sync_engine(self):
            raise AssertionError(
                "a non-sqlite engine must not have a pragma listener attached"
            )

    assert configure_sqlite(_FakeEngine()) is None  # type: ignore[arg-type]
