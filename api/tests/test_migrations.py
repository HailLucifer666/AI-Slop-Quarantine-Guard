"""The Alembic baseline must run forward AND back on a real database file.

Before this, the schema was created by `Base.metadata.create_all()` at startup and
ten later columns were bolted on by idempotent ALTERs. That cannot be reviewed, cannot
be diffed, and — the Postgres savepoint bug — could not even fail safely. The baseline
in `alembic/versions/0001_baseline_schema.py` adopts the existing schema in one
numbered migration, and this test drives the real Alembic CLI against a throwaway
SQLite file so `upgrade` and `downgrade` are both proven, not asserted.

Sabotage probe (run 2026-12-02): make `downgrade()` a no-op -> the "tables are gone
after downgrade" assertion goes RED. Restored, green.
"""

import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

API_ROOT = Path(__file__).resolve().parents[1]

EXPECTED_TABLES = {
    "analyses",
    "findings",
    "webhook_deliveries",
    "audit_log",
    "installations",
    "scans",
    "worker_heartbeat",
    "app_settings",
    # 0002 — the dismissal queue. Listed so a migration that forgets to create it is a
    # red test, not a missing endpoint discovered in production.
    "finding_dismissals",
    # 0003 — the tenant boundary, normalized findings and the outbox.
    "tenants",
    "api_keys",
    "scan_findings",
    "scan_outbox",
}


def _run_alembic(database_url: str, *args: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "DATABASE_URL": database_url, "ENVIRONMENT": "development"}
    return subprocess.run(
        [sys.executable, "-m", "alembic", *args],
        cwd=str(API_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )


def _tables_in(db_path: Path) -> set[str]:
    connection = sqlite3.connect(db_path)
    try:
        rows = connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
    finally:
        connection.close()
    return {name for (name,) in rows if not name.startswith("sqlite_")}


def test_baseline_upgrades_and_downgrades_on_a_real_database(tmp_path):
    db_path = tmp_path / "migrations.db"
    url = f"sqlite+aiosqlite:///{db_path.as_posix()}"

    upgrade = _run_alembic(url, "upgrade", "head")
    assert upgrade.returncode == 0, upgrade.stderr[-2000:]
    assert EXPECTED_TABLES <= _tables_in(db_path)

    downgrade = _run_alembic(url, "downgrade", "base")
    assert downgrade.returncode == 0, downgrade.stderr[-2000:]
    remaining = _tables_in(db_path) - {"alembic_version"}
    assert remaining == set(), f"downgrade left tables behind: {sorted(remaining)}"


def test_upgrade_is_idempotent_when_already_at_head(tmp_path):
    db_path = tmp_path / "twice.db"
    url = f"sqlite+aiosqlite:///{db_path.as_posix()}"

    first = _run_alembic(url, "upgrade", "head")
    assert first.returncode == 0, first.stderr[-2000:]
    second = _run_alembic(url, "upgrade", "head")
    assert second.returncode == 0, second.stderr[-2000:]
    assert EXPECTED_TABLES <= _tables_in(db_path)


@pytest.mark.parametrize("command", ["current", "history"])
def test_the_revision_chain_is_readable(command):
    result = _run_alembic("sqlite+aiosqlite:///:memory:", command)
    assert result.returncode == 0, result.stderr[-2000:]


def test_every_startup_added_column_is_also_in_a_revision():
    """The two column lists must name the same set, or one is silently incomplete.

    `db/session.py::_ADDED_COLUMNS` adds these at process start for pre-Alembic
    databases, and `alembic/versions/0004_legacy_columns.py` is supposed to be the same
    list for deployments that manage their schema. Both docstrings and DATA_MODEL claim
    they agree; nothing asserted it. Append a column to the startup list and an
    Alembic-managed Postgres never gets it — the "no such column" failure 0004 exists to
    remove (independent review, 2026-12-04). `tenant_id` is excluded because 0003 owns it.
    """
    import importlib.util

    from app.db.session import _ADDED_COLUMNS

    path = (
        Path(__file__).resolve().parents[1] / "alembic" / "versions" / "0004_legacy_columns.py"
    )
    spec = importlib.util.spec_from_file_location("migration_0004", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    in_revision = {name for name, _type in module.LEGACY_SCAN_COLUMNS}
    at_startup = {
        name for table, name, _coltype in _ADDED_COLUMNS if table == "scans"
    } - {"tenant_id"}
    assert at_startup == in_revision, (
        "startup list and revision 0004 disagree; missing from the revision: "
        f"{sorted(at_startup - in_revision)}; only in the revision: "
        f"{sorted(in_revision - at_startup)}"
    )


def test_every_added_column_names_a_real_model_column():
    """A typo in `_ADDED_COLUMNS` fails INVISIBLY.

    The ALTER raises, the per-column savepoint swallows it, and the column simply never
    appears — so the list can look maintained while a database stays broken. Every entry
    must name a real table and column in the models.
    """
    from app.db.models import Base
    from app.db.session import _ADDED_COLUMNS

    for table, column, _coltype in _ADDED_COLUMNS:
        assert table in Base.metadata.tables, f"no such table in models: {table}"
        assert column in Base.metadata.tables[table].columns, (
            f"no such column in models: {table}.{column}"
        )


def test_a_pre_alembic_database_gains_the_outbox_lease_column(tmp_path, monkeypatch):
    """The exact failure observed on 2026-12-04, reproduced.

    A database whose `scan_outbox` was created by an earlier build has the table without
    `claimed_until`. `create_all` skips the table because it exists, so nothing added the
    column, and the first dispatcher pass raised
    `no such column: scan_outbox.claimed_until` on every loop iteration — the outbox
    never drained. This builds that database and asserts `init_db` repairs it.
    """
    import asyncio
    import sqlite3

    from sqlalchemy.ext.asyncio import create_async_engine

    import app.db.session as session_module

    db_path = tmp_path / "legacy.db"
    legacy = sqlite3.connect(db_path)
    # The pre-0003 shape: the table exists, the lease column does not.
    legacy.execute(
        "CREATE TABLE scan_outbox ("
        "id INTEGER PRIMARY KEY, tenant_id INTEGER, topic VARCHAR(64) NOT NULL, "
        "payload TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, "
        "last_error TEXT, dispatched_at TIMESTAMP, next_attempt_at TIMESTAMP)"
    )
    legacy.commit()
    legacy.close()

    new_engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
    monkeypatch.setattr(session_module, "engine", new_engine)
    try:
        asyncio.run(session_module.init_db())
    finally:
        asyncio.run(new_engine.dispose())

    columns = {
        row[1] for row in sqlite3.connect(db_path).execute("PRAGMA table_info(scan_outbox)")
    }
    assert "claimed_until" in columns, (
        "init_db did not add the outbox lease column to a pre-Alembic database"
    )
