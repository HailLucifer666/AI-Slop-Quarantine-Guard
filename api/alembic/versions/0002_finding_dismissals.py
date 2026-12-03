"""finding dismissals: a claim, an adjudication, and nothing else

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-03

WHY THIS TABLE EXISTS. The gate's promise is that a finding is true. A user saying
"that one is wrong" is evidence worth recording and worth nothing else on its own —
if a dismissal moved precision, the fastest way to switch the gate off would be to
dismiss everything a rule reports. So the row carries two independent fields:
`adjudication_status` starts at `pending` and only an adjudicator's
`confirmed_fp`/`rejected` verdict can change it, and `dismissals.recalibrate` applies
ONLY `confirmed_fp`.

`rule_id` and `input_class` are copied from the finding at dismissal time because a
confirmed false positive has to land on the stratum it came from. Re-reading them from
the scan's JSON blob would break after retention prunes it, and guessing a stratum is
worse than leaving the sample alone.
"""
from alembic import op
import sqlalchemy as sa

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "finding_dismissals",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("scan_id", sa.Integer(), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("rule_id", sa.String(length=16), nullable=True),
        sa.Column("input_class", sa.String(length=80), nullable=True),
        sa.Column("reason_code", sa.String(length=32), nullable=False),
        sa.Column("actor", sa.String(length=120), nullable=False,
                  server_default="anonymous"),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=True),
        sa.Column("adjudication_status", sa.String(length=16), nullable=False,
                  server_default="pending"),
        sa.Column("adjudicator", sa.String(length=120), nullable=True),
        sa.Column("adjudicated_at", sa.DateTime(), nullable=True),
        sa.Column("adjudication_note", sa.Text(), nullable=True),
        # Idempotency is (scan_id, fingerprint): one finding, one dismissal record, no
        # matter how many reporters click. Actor-keyed idempotency would let the same
        # false positive be counted twice in calibration.
        sa.UniqueConstraint("scan_id", "fingerprint",
                            name="uq_finding_dismissals_scan_fp"),
    )
    op.create_index(
        "ix_finding_dismissals_scan_id", "finding_dismissals", ["scan_id"]
    )
    op.create_index(
        "ix_finding_dismissals_fingerprint", "finding_dismissals", ["fingerprint"]
    )


def downgrade() -> None:
    op.drop_index("ix_finding_dismissals_fingerprint", table_name="finding_dismissals")
    op.drop_index("ix_finding_dismissals_scan_id", table_name="finding_dismissals")
    op.drop_table("finding_dismissals")
