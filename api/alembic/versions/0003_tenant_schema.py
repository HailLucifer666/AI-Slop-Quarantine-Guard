"""tenant boundary, normalized findings, transactional outbox

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-03

WHAT THIS ADDS. Four tables that turn "one deployment, one customer" into a boundary
the database enforces:

* `tenants` — the customer record and its plan limit.
* `api_keys` — SHA-256 hashes only; a leaked dump must not yield working credentials.
* `scan_findings` — findings normalized off the JSON blob so they can be indexed,
  joined and counted. `tenant_id` is denormalized so an RLS policy needs no subquery.
* `scan_outbox` — side effects staged in the same transaction as the row they belong
  to, dispatched later, retried safely.

ROW-LEVEL SECURITY (PostgreSQL only, on DATA tables, deliberately fail-closed).
Policies read `current_setting('app.tenant_id', true)`; when the setting is absent the
expression is NULL and the policy matches NO rows. The application MUST set it per
transaction (`SELECT set_config('app.tenant_id', $1, true)`, see
`app.tenants.set_session_tenant`) or it will read nothing — which is the correct failure
direction, but it means RLS is not something a deployment can switch on without also
setting the tenant on every session. A pooled connection that forgot to set the tenant
therefore reads nothing rather than everything. `FORCE ROW LEVEL SECURITY` makes the
table owner subject to the policy too, so a migration or a psql session cannot
accidentally see across tenants. An administrative process that genuinely needs all
rows connects as a role with BYPASSRLS, which is a visible, auditable decision.

SQLite is first-class for CLI and dev, and there is no row-level security in SQLite —
isolation there is the database FILE. The posture probe (`app.posture`) reports that
difference honestly instead of implying a protection that does not exist.

`scans.tenant_id` is nullable, and NOT defaulted: a default would attribute anonymous
or pre-tenancy scans to a real customer.
"""
from alembic import op
import sqlalchemy as sa

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

# RLS applies to DATA tables only. `tenants` and `api_keys` are the CONTROL plane:
# authenticating a request means reading api_keys BEFORE any tenant context exists, so a
# tenant policy there would make login impossible (nobody could read the key that names
# the tenant). They are protected by the application role instead.
TENANT_TABLES = ("scans", "scan_findings", "scan_outbox")

POLICY_COLUMN = {
    "scans": "tenant_id",
    "scan_findings": "tenant_id",
    "scan_outbox": "tenant_id",
}

TENANT_SETTING = "NULLIF(current_setting('app.tenant_id', true), '')::int"


def upgrade() -> None:
    op.create_table(
        "tenants",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("slug", sa.String(length=64), nullable=False, unique=True),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("scan_quota_per_day", sa.Integer(), nullable=False,
                  server_default="100"),
        sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(), nullable=True),
    )
    op.create_table(
        "api_keys",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("tenant_id", sa.Integer(), nullable=False),
        sa.Column("key_hash", sa.String(length=64), nullable=False, unique=True),
        sa.Column("label", sa.String(length=120), nullable=False, server_default=""),
        sa.Column("role", sa.String(length=32), nullable=False, server_default="member"),
        sa.Column("created_at", sa.DateTime(), nullable=True),
        sa.Column("revoked_at", sa.DateTime(), nullable=True),
    )
    op.create_index("ix_api_keys_tenant_id", "api_keys", ["tenant_id"])
    op.create_table(
        "scan_findings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("scan_id", sa.Integer(), nullable=False),
        sa.Column("tenant_id", sa.Integer(), nullable=True),
        sa.Column("occurrence_id", sa.String(length=32), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("rule_id", sa.String(length=16), nullable=False),
        sa.Column("category", sa.String(length=32), nullable=False),
        sa.Column("input_class", sa.String(length=80), nullable=False,
                  server_default=""),
        sa.Column("tier", sa.String(length=24), nullable=False,
                  server_default="HEURISTIC"),
        sa.Column("confidence", sa.String(length=16), nullable=False),
        sa.Column("file_path", sa.String(length=1024), nullable=False),
        sa.Column("line_start", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("created_at", sa.DateTime(), nullable=True),
        sa.UniqueConstraint("scan_id", "occurrence_id",
                            name="uq_scan_findings_occurrence"),
    )
    op.create_index("ix_scan_findings_scan_id", "scan_findings", ["scan_id"])
    op.create_index("ix_scan_findings_tenant_id", "scan_findings", ["tenant_id"])
    op.create_index("ix_scan_findings_rule_id", "scan_findings", ["rule_id"])
    op.create_index("ix_scan_findings_fingerprint", "scan_findings", ["fingerprint"])
    op.create_table(
        "scan_outbox",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("tenant_id", sa.Integer(), nullable=True),
        sa.Column("topic", sa.String(length=64), nullable=False),
        sa.Column("payload", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=True),
        sa.Column("next_attempt_at", sa.DateTime(), nullable=True),
        sa.Column("claimed_until", sa.DateTime(), nullable=True),
        sa.Column("dispatched_at", sa.DateTime(), nullable=True),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_error", sa.Text(), nullable=True),
    )
    op.create_index("ix_scan_outbox_tenant_id", "scan_outbox", ["tenant_id"])
    op.create_index("ix_scan_outbox_topic", "scan_outbox", ["topic"])

    # `scans` is created by 0001 from the CURRENT metadata, so on a fresh database the
    # column is already there. Add it only when the inspector says it is missing — the
    # same class of bug that made 0002 collide with 0001's create_all, one level down.
    inspector = sa.inspect(op.get_bind())
    columns = {column["name"] for column in inspector.get_columns("scans")}
    if "tenant_id" not in columns:
        with op.batch_alter_table("scans") as batch:
            batch.add_column(sa.Column("tenant_id", sa.Integer(), nullable=True))
    indexes = {index["name"] for index in inspector.get_indexes("scans")}
    if "ix_scans_tenant_id" not in indexes:
        with op.batch_alter_table("scans") as batch:
            batch.create_index("ix_scans_tenant_id", ["tenant_id"])

    if op.get_bind().dialect.name == "postgresql":
        _enable_rls()


def _enable_rls() -> None:
    """Force row-level security and a fail-closed tenant policy on PG.

    Written as one statement per table so the failure names the table. `IF NOT EXISTS`
    is not available for CREATE POLICY, so the catalog is checked first — a re-run of a
    partially applied migration must not abort on the policy it already created.
    """
    bind = op.get_bind()
    for table in TENANT_TABLES:
        column = POLICY_COLUMN[table]
        bind.exec_driver_sql(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        bind.exec_driver_sql(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        # Literal, not a bound parameter: `exec_driver_sql` hands the string to the
        # DBAPI untouched, and asyncpg expects $1 — `%(table)s` fails there. The value
        # comes from this module's constant tuple, never from input.
        exists = bind.exec_driver_sql(
            "SELECT 1 FROM pg_policies WHERE schemaname = current_schema() "
            f"AND tablename = '{table}' AND policyname = 'tenant_isolation'"
        ).first()
        if exists:
            continue
        bind.exec_driver_sql(
            f"CREATE POLICY tenant_isolation ON {table} "
            f"USING ({column} = {TENANT_SETTING}) "
            f"WITH CHECK ({column} = {TENANT_SETTING})"
        )


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        for table in TENANT_TABLES:
            op.get_bind().exec_driver_sql(
                f"DROP POLICY IF EXISTS tenant_isolation ON {table}"
            )
            op.get_bind().exec_driver_sql(
                f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY"
            )
    inspector = sa.inspect(op.get_bind())
    columns = {column["name"] for column in inspector.get_columns("scans")}
    indexes = {index["name"] for index in inspector.get_indexes("scans")}
    if "tenant_id" in columns:
        with op.batch_alter_table("scans") as batch:
            if "ix_scans_tenant_id" in indexes:
                batch.drop_index("ix_scans_tenant_id")
            batch.drop_column("tenant_id")
    op.drop_index("ix_scan_outbox_topic", table_name="scan_outbox")
    op.drop_index("ix_scan_outbox_tenant_id", table_name="scan_outbox")
    op.drop_table("scan_outbox")
    op.drop_index("ix_scan_findings_fingerprint", table_name="scan_findings")
    op.drop_index("ix_scan_findings_rule_id", table_name="scan_findings")
    op.drop_index("ix_scan_findings_tenant_id", table_name="scan_findings")
    op.drop_index("ix_scan_findings_scan_id", table_name="scan_findings")
    op.drop_table("scan_findings")
    op.drop_index("ix_api_keys_tenant_id", table_name="api_keys")
    op.drop_table("api_keys")
    op.drop_table("tenants")
