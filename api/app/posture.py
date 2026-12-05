"""Catalog posture probe — ask the DATABASE what is enforced, not the source files.

The defect this replaces is the category the /kee rules call "a model of a system is not
the system": a test that greps migrations for `ENABLE ROW LEVEL SECURITY` proves what
somebody typed, not what the running database enforces. This module queries
`pg_class.relrowsecurity`, `relforcerowsecurity` and `pg_policies` — the catalog — and
reports what is actually true.

On SQLite the honest answer is that the feature does not exist: isolation there is the
database FILE. Returning "unsupported" is the correct result, and much better than an
empty list that a dashboard renders as all-green.
"""

from __future__ import annotations

from typing import Any

# Tables RLS protects. DATA tables only: `tenants` and `api_keys` are the control
# plane and must be readable before a tenant context exists (authenticating a request
# means looking the key up first), so a policy there would make login impossible.
# Kept explicit so a new data table added without RLS shows up as a missing row.
TENANT_SCOPED_TABLES = ("scans", "scan_findings", "scan_outbox")

# Built from the module's constant tuple, never from input, so it can be inlined.
# `exec_driver_sql` does NOT translate `%(name)s` — asyncpg needs `$1` — so a bound
# parameter here would work on SQLite (unused) and fail on the one dialect this runs on.
_POSTURE_TABLE_LIST = ", ".join(f"'{name}'" for name in TENANT_SCOPED_TABLES)

POSTURE_SQL = f"""
SELECT
    c.relname                                   AS table_name,
    c.relrowsecurity                            AS rls_enabled,
    c.relforcerowsecurity                       AS rls_forced,
    COALESCE(
        (SELECT array_agg(p.polname ORDER BY p.polname)
         FROM pg_policy p WHERE p.polrelid = c.oid),
        ARRAY[]::name[]
    )                                           AS policies
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = current_schema()
  AND c.relkind = 'r'
  AND c.relname IN ({_POSTURE_TABLE_LIST})
ORDER BY c.relname
"""


def unsupported(dialect: str) -> dict:
    """The honest answer for a database with no row-level security."""
    return {
        "supported": False,
        "dialect": dialect,
        "tables": [],
        "detail": (
            "row-level security is a PostgreSQL feature; this database isolates by "
            "file, so tenant isolation is not enforced in-database here"
        ),
    }


async def rls_posture(connection: Any) -> dict:
    """Report enforced RLS per tenant-scoped table.

    `connection` is an AsyncConnection. On PostgreSQL every expected table is reported,
    with `missing=True` when the catalog has no row for it (the table is absent or was
    never migrated). A table with RLS disabled or unforced is reported as such — that
    is a real finding about the deployment, not an error here.
    """
    dialect = getattr(getattr(connection, "dialect", None), "name", "")
    if dialect != "postgresql":
        return unsupported(dialect or "unknown")

    rows = (await connection.exec_driver_sql(POSTURE_SQL)).fetchall()
    observed = {
        row[0]: {
            "table": row[0],
            "rls_enabled": bool(row[1]),
            "rls_forced": bool(row[2]),
            "policies": list(row[3] or []),
        }
        for row in rows
    }
    tables = []
    for name in TENANT_SCOPED_TABLES:
        entry = observed.get(name)
        if entry is None:
            tables.append({
                "table": name, "rls_enabled": False, "rls_forced": False,
                "policies": [], "missing": True,
            })
            continue
        entry["missing"] = False
        entry["isolated"] = entry["rls_enabled"] and entry["rls_forced"] and bool(
            entry["policies"]
        )
        tables.append(entry)
    return {
        "supported": True,
        "dialect": dialect,
        "tables": tables,
        "all_isolated": all(entry.get("isolated", False) for entry in tables),
        "detail": "catalog answer, not a source scan",
    }


async def posture_summary(engine: Any) -> dict:
    """Convenience wrapper: open a connection and probe."""
    if engine is None:
        return unsupported("unknown")
    async with engine.connect() as connection:
        return await rls_posture(connection)
