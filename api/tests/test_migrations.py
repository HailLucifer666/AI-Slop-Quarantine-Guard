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
