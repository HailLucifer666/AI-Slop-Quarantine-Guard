"""the legacy `scans` columns, as a numbered revision

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-04

WHAT THIS ADDS. `db/session.py::_ADDED_COLUMNS` has been adding these ten columns at
startup since before Alembic was adopted. That works, and it STAYS for the databases
that need it — a dev SQLite file created before Alembic never runs a migration, and
`create_all` does not ALTER an existing table. Removing the startup list would break
every such database with "no such column" on its next query.

What the startup list cannot do is describe the schema to a deployment that MANAGED its
schema: an ALTER inside `init_db` is invisible to `alembic history`, cannot be reviewed
or ordered against other changes, and will happily run against production on a process
start. This revision is the same statements, in a number that can be read and replayed,
each guarded by an inspector check so it is a no-op on a fresh database (where 0001
created the columns from current metadata) and on a database that already has them.

So the division of labour is explicit: **new schema goes in a numbered revision; the
startup list stays only as the compatibility path for pre-Alembic databases.**
"""
from alembic import op
import sqlalchemy as sa

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


# (column, type). Types are the portable SQLAlchemy equivalents of the raw DDL strings
# in `_ADDED_COLUMNS` (`TIMESTAMP` -> DateTime, `VARCHAR` -> String, `INTEGER` ->
# Integer) so the same migration applies on SQLite and PostgreSQL without a dialect
# branch. All ten are nullable: they were added to an existing table whose rows predate
# them, and a NOT NULL column with no default cannot be added to a populated table.
LEGACY_SCAN_COLUMNS = (
    ("progress", sa.Text()),
    ("heartbeat_at", sa.DateTime()),
    ("coverage_json", sa.Text()),
    ("groups_json", sa.Text()),
    ("resolved_sha", sa.String()),
    ("content_hash", sa.String()),
    ("file_count", sa.Integer()),
    ("ingested_at", sa.DateTime()),
    ("engine_versions_json", sa.Text()),
    ("suppressed_json", sa.Text()),
)


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    existing = {column["name"] for column in inspector.get_columns("scans")}
    missing = [
        (name, type_) for name, type_ in LEGACY_SCAN_COLUMNS if name not in existing
    ]
    if not missing:
        return
    # batch_alter_table is what makes this work on SQLite, which has no
    # ADD COLUMN ... IF NOT EXISTS and needs a table rebuild for some alterations.
    with op.batch_alter_table("scans") as batch:
        for name, type_ in missing:
            batch.add_column(sa.Column(name, type_, nullable=True))


def downgrade() -> None:
    """Drop the columns this revision added.

    Schema-only, and stated plainly: on a deployment that still runs `init_db`, the
    startup list re-adds every one of these on the next process start, so this
    downgrade is meaningful only where Alembic is the sole schema manager. It is
    provided because a revision without a reverse is a trap for the next operator.
    """
    inspector = sa.inspect(op.get_bind())
    existing = {column["name"] for column in inspector.get_columns("scans")}
    present = [name for name, _ in LEGACY_SCAN_COLUMNS if name in existing]
    if not present:
        return
    with op.batch_alter_table("scans") as batch:
        for name in present:
            batch.drop_column(name)
