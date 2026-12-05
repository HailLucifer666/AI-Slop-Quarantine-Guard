"""Async SQLAlchemy engine and session factory (real impl).

Uses SQLAlchemy 2.0 async with asyncio.
"""

import logging

from sqlalchemy import event
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from typing import AsyncGenerator

from ..config import settings

logger = logging.getLogger("db.session")


def _to_async_url(url: str) -> str:
    """Map a plain DB URL to its async driver (create_async_engine needs one).

    Users/Supabase paste sync-style URLs (``sqlite:///`` / ``postgresql://``); the
    async engine needs the aiosqlite/asyncpg driver. SQLite is the MVP path now;
    Postgres lands in Phase 5 (requires asyncpg).
    """
    if url.startswith("sqlite+") or url.startswith("postgresql+"):
        return url  # already names an async driver
    if url.startswith("sqlite:"):
        return url.replace("sqlite:", "sqlite+aiosqlite:", 1)
    if url.startswith("postgresql:"):
        return url.replace("postgresql:", "postgresql+asyncpg:", 1)
    return url


def configure_sqlite(target: AsyncEngine, busy_timeout_ms: int = 5000) -> None:
    """Apply the two SQLite pragmas that keep concurrent readers from failing.

    ``journal_mode=WAL`` lets a reader (the API serving the dashboard) continue while
    the worker writes a scan row; the default rollback journal blocks it and surfaces
    as "database is locked" under exactly the two-process load this product runs.
    ``busy_timeout`` makes a write wait for the lock instead of failing immediately.
    Both are applied per connection, because ``busy_timeout`` is a per-connection
    setting and a pooled connection that missed it would behave differently from its
    neighbours.

    Called for the app engine below and for any engine a test builds, so the behaviour
    under test is the behaviour production gets.
    """
    if target.dialect.name != "sqlite":
        return

    @event.listens_for(target.sync_engine, "connect")
    def _sqlite_pragmas(dbapi_connection, _connection_record) -> None:  # noqa: ANN001
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)}")
        finally:
            cursor.close()


# Create async engine
engine = create_async_engine(
    _to_async_url(settings.database_url),
    echo=False,
    pool_pre_ping=True,
)
configure_sqlite(engine)

# Create async session factory (async_sessionmaker is the typed SA 2.0 factory
# for AsyncEngine; plain sessionmaker only accepts Engine/Connection).
async_session = async_sessionmaker(engine, expire_on_commit=False)


async def get_session() -> AsyncGenerator[AsyncSession, None]:
    """Dependency for FastAPI: provide async session."""
    async with async_session() as session:
        yield session


# Columns added after their table first shipped. create_all() won't alter an existing
# table, so each is applied idempotently on startup: ADD COLUMN works on both SQLite
# and Postgres, and re-adding raises, which we swallow. Append-only — never reorder or
# remove an entry, since an older database may still need every earlier one.
#
# THIS LIST IS A COMPATIBILITY PATH, NOT THE SCHEMA MANAGER. It exists for databases
# created before Alembic was adopted (a dev SQLite file never runs a migration), and
# every column here also appears in a numbered revision — currently
# `alembic/versions/0004_legacy_columns.py`. New schema goes in a numbered revision;
# nothing new is added here. Removing this list would break every pre-Alembic database
# with "no such column" on its next query, which is why it stays.
_ADDED_COLUMNS = (
    ("scans", "progress", "TEXT"),
    ("scans", "heartbeat_at", "TIMESTAMP"),
    ("scans", "coverage_json", "TEXT"),
    ("scans", "groups_json", "TEXT"),
    ("scans", "resolved_sha", "VARCHAR"),
    ("scans", "content_hash", "VARCHAR"),
    ("scans", "file_count", "INTEGER"),
    ("scans", "ingested_at", "TIMESTAMP"),
    ("scans", "engine_versions_json", "TEXT"),
    ("scans", "suppressed_json", "TEXT"),
    # Wave 4. A database created before the tenancy model would otherwise fail every
    # scan query with "no such column" — create_all does not ALTER an existing table,
    # and most deployments never run Alembic.
    ("scans", "tenant_id", "INTEGER"),
    # The outbox lease. This column arrives WITH the scan_outbox table in migration
    # 0003, but a database whose `scan_outbox` was created by an earlier build has the
    # table without it — and nothing noticed, because until the dispatcher was wired
    # into the worker loop nothing ever SELECTed `claimed_until`. The first real scan
    # then failed every dispatcher pass with "no such column: scan_outbox.claimed_until"
    # (measured 2026-12-04 on a dev database created before 0003).
    ("scan_outbox", "claimed_until", "TIMESTAMP"),
)


async def init_db():
    """Initialize database (create tables) + lightweight column migrations."""
    from .models import Base
    from .diagnostics import log_stray_databases
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        for table, column, coltype in _ADDED_COLUMNS:
            # One SAVEPOINT per column. On SQLite a failed DDL statement is
            # harmless, but on PostgreSQL (asyncpg) ANY failed statement aborts the
            # enclosing transaction and every later statement raises
            # InFailedSQLTransactionError — so on an existing database the first
            # already-present column crashed API startup outright (found 2026-12-02;
            # all ten columns exist on every database past its first run).
            # The exception must escape the `begin_nested()` block: SQLAlchemy only
            # issues ROLLBACK TO SAVEPOINT for an exception leaving that block.
            try:
                async with conn.begin_nested():
                    await conn.exec_driver_sql(
                        f"ALTER TABLE {table} ADD COLUMN {column} {coltype}"
                    )
            except Exception:
                pass  # column already exists — the savepoint contained the abort
        # The insert path filters by tenant on hosted deployments; an index created
        # here is idempotent and works on SQLite and PostgreSQL alike.
        await conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_scans_tenant_id ON scans (tenant_id)"
        )
        # State which database is live, in absolute terms. When the API and worker
        # disagree about this path the dashboard silently serves another file's rows,
        # so it must be greppable in the logs of both processes.
        scans = (await conn.exec_driver_sql("SELECT COUNT(*) FROM scans")).scalar()
        logger.info(
            "database resolved: %s (dialect=%s, scans=%s rows)",
            engine.url.database, engine.dialect.name, scans,
        )
    log_stray_databases()


async def close_db():
    """Close engine."""
    await engine.dispose()
