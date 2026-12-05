"""baseline schema — the tables the app has been creating at startup

Revision ID: 0001
Revises:
Create Date: 2026-12-02

WHY THIS SHAPE. Until now the schema was created by
`Base.metadata.create_all()` in `init_db()`, and ten later columns were bolted on by
idempotent `ALTER TABLE` statements. That works but cannot be diffed, cannot be
reviewed, and cannot be rolled back. This baseline adopts exactly what `create_all`
produces, in one forward migration, so every later change is a numbered revision.

`downgrade()` drops the tables `upgrade()` created, in reverse dependency order, so
the baseline is testable both ways (tests/test_migrations.py runs upgrade -> assert
-> downgrade -> assert on a temp SQLite database).
"""
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

# Ordered so a create never depends on a table that does not exist yet, and a drop
# always runs child-first. Kept explicit (not "all tables in metadata") so a future
# model added without a migration is VISIBLE as a drift rather than silently swept in.
TABLES = (
    "analyses",
    "findings",
    "webhook_deliveries",
    "audit_log",
    "installations",
    "scans",
    "worker_heartbeat",
    "app_settings",
)


def upgrade() -> None:
    # Bind the real metadata: the baseline's job is to reproduce the schema the code
    # already expects, and hand-copying eight tables would drift on the first change.
    #
    # But ONLY the tables this revision declares. `create_all(metadata)` also swept in
    # every model added later — 0002's `finding_dismissals` was created here first and
    # then failed in 0002 with "table already exists". That is exactly the drift
    # `TABLES` exists to expose: a new model belongs in a new revision.
    import app.db.models as models

    bind = op.get_bind()
    models.Base.metadata.create_all(
        bind=bind,
        tables=[models.Base.metadata.tables[name] for name in TABLES],
        checkfirst=False,
    )


def downgrade() -> None:
    import app.db.models as models

    bind = op.get_bind()
    for name in reversed(TABLES):
        table = models.Base.metadata.tables.get(name)
        if table is not None:
            table.drop(bind=bind, checkfirst=True)
