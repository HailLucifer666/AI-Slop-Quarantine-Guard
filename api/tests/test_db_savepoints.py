"""init_db must survive a database where every added column already exists.

FOUND 2026-12-02 while auditing the Postgres path: `_ADDED_COLUMNS` runs ten
`ALTER TABLE ... ADD COLUMN` statements inside ONE transaction. On SQLite a
failed DDL statement is contained, so the loop's `except: pass` looked correct —
but on PostgreSQL (asyncpg) any failed statement aborts the WHOLE transaction,
and every later statement raises InFailedSQLTransactionError. On any database
that has already been migrated (i.e. every real deployment) the first existing
column aborts the transaction, and the `SELECT COUNT(*)` at the end of init_db
raises out of API startup.

WHAT THIS TEST IS AND IS NOT. It MODELS PostgreSQL's abort semantics with a fake
connection; it cannot prove them (no Postgres server in this environment — the
live posture test belongs to the Wave 4 Gate G4 work). What it does prove is the
control flow that makes the difference: with a SAVEPOINT per statement, a failure
is rolled back to the savepoint and later statements still run; without one, the
transaction stays aborted and the final SELECT raises.

Sabotage probe (run 2026-12-02): delete the `async with conn.begin_nested():` line
(dedent the exec_driver_sql call) -> this test RED with
"InFailedSQLTransactionError" from the final SELECT, which is the production
startup crash reproduced in the model. Restored, green.
"""

import types

import pytest

import app.db.session as session_mod
from app.db.session import _ADDED_COLUMNS, init_db


class _Result:
    def scalar(self):
        return 0


class _Savepoint:
    def __init__(self, conn):
        self.conn = conn

    async def __aenter__(self):
        self.conn.depth += 1
        return self

    async def __aexit__(self, exc_type, exc, tb):
        self.conn.depth -= 1
        if exc_type is not None:
            # ROLLBACK TO SAVEPOINT: the transaction is usable again.
            self.conn.aborted = False
        return False


class _PostgresLikeConn:
    """Emulates the one asyncpg behaviour that matters: abort is transaction-wide."""

    def __init__(self, existing: set[str]):
        self.existing = existing
        self.depth = 0
        self.aborted = False
        self.alters: list[str] = []
        self.queries: list[str] = []

    async def run_sync(self, _fn):
        return None

    def begin_nested(self):
        return _Savepoint(self)

    async def exec_driver_sql(self, sql: str):
        if self.aborted:
            raise RuntimeError("InFailedSQLTransactionError: transaction is aborted")
        if sql.startswith("ALTER"):
            self.alters.append(sql)
            if any(f"ADD COLUMN {column} " in sql for column in self.existing):
                if self.depth == 0:
                    self.aborted = True  # no savepoint to roll back to
                raise RuntimeError("duplicate column name")
            return _Result()
        self.queries.append(sql)
        return _Result()


class _Begin:
    def __init__(self, conn):
        self.conn = conn

    async def __aenter__(self):
        return self.conn

    async def __aexit__(self, *_exc):
        return False


def _install(monkeypatch, conn):
    engine = types.SimpleNamespace(
        begin=lambda: _Begin(conn),
        url=types.SimpleNamespace(database="test"),
        dialect=types.SimpleNamespace(name="postgresql"),
    )
    monkeypatch.setattr(session_mod, "engine", engine)
    # init_db imports this at call time, so patching session_mod would not take.
    import app.db.diagnostics as diagnostics_mod

    monkeypatch.setattr(diagnostics_mod, "log_stray_databases", lambda: None)


@pytest.mark.asyncio
async def test_init_db_survives_a_fully_migrated_postgres_database(monkeypatch):
    conn = _PostgresLikeConn(existing={column for _t, column, _c in _ADDED_COLUMNS})
    _install(monkeypatch, conn)

    await init_db()  # must not raise

    # Every column was attempted, and the transaction was still usable afterwards:
    # the final SELECT COUNT(*) — the statement that crashes startup today — ran.
    assert len(conn.alters) == len(_ADDED_COLUMNS)
    assert any(q.startswith("SELECT COUNT(*)") for q in conn.queries)


@pytest.mark.asyncio
async def test_init_db_adds_missing_columns_on_a_fresh_database(monkeypatch):
    conn = _PostgresLikeConn(existing=set())
    _install(monkeypatch, conn)

    await init_db()

    assert len(conn.alters) == len(_ADDED_COLUMNS)
    assert any(q.startswith("SELECT COUNT(*)") for q in conn.queries)
