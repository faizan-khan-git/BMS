"""Bind audiences and dispatch attempts to the approved list and provider."""

import sqlalchemy as sa
from alembic import op

revision = "0011_live_dispatch"
down_revision = "0010_prod_hardening"
branch_labels = None
depends_on = None


def upgrade():
    if op.get_bind().dialect.name == "postgresql":
        op.execute("ALTER TYPE outbox_status ADD VALUE IF NOT EXISTS 'UNCERTAIN'")
    for table in ("campaigns", "outbox_messages"):
        op.add_column(
            table, sa.Column("provider", sa.String(8), nullable=False, server_default="mock")
        )
    for table in ("campaigns", "consent_records"):
        op.add_column(
            table, sa.Column("list_name", sa.String(100), nullable=False, server_default="default")
        )
    with op.batch_alter_table("consent_records") as batch:
        batch.drop_constraint("uq_consent_evidence", type_="unique")
        batch.create_unique_constraint(
            "uq_consent_evidence", ["contact_id", "list_name", "source", "consented_at", "purpose"]
        )
    op.add_column(
        "campaigns",
        sa.Column("operator_test", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    # Cleartext addresses in earlier SNS keys also exceeded the old column length.
    # Use the same digest the ingress handler now generates, preserving replay protection.
    if op.get_bind().dialect.name == "postgresql":
        op.execute("""
            UPDATE campaign_events SET event_key =
                split_part(event_key, ':', 1) || ':' || split_part(event_key, ':', 2) || ':' ||
                encode(sha256(convert_to(substring(event_key from '^sns:[^:]+:(.*)$'), 'UTF8')), 'hex')
            WHERE event_key LIKE 'sns:%' AND position('@' in event_key) > 0
        """)
    op.add_column("campaigns", sa.Column("scheduled_at", sa.DateTime(timezone=True)))
    op.add_column("outbox_messages", sa.Column("provider_message_id", sa.String(255)))
    op.create_index(
        "uq_outbox_provider_id", "outbox_messages", ["provider_message_id"], unique=True
    )
    for column in ("accepted_at", "delivered_at", "feedback_at"):
        op.add_column("outbox_messages", sa.Column(column, sa.DateTime(timezone=True)))
    op.add_column(
        "campaign_events",
        sa.Column("hidden", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.create_table(
        "dispatch_attempts",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("outbox_id", sa.Integer(), sa.ForeignKey("outbox_messages.id"), nullable=False),
        sa.Column("provider", sa.String(8), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_dispatch_attempts_started_at", "dispatch_attempts", ["started_at"])
    op.create_table(
        "worker_heartbeat",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade():
    # A downgrade loses provider bindings and permits replay of uncertain sends.
    raise RuntimeError("Restore a verified pre-upgrade backup with dispatch stopped.")
