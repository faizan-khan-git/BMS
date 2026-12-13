"""production hardening: nullable campaign events, dispatch claim status

Revision ID: 0010_prod_hardening
Revises: 0009_outbox_status
Create Date: 2026-12-07 18:30:00.000000
"""

import sqlalchemy as sa
from alembic import op

revision = "0010_prod_hardening"
down_revision = "0009_outbox_status"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    is_postgres = bind.dialect.name == "postgresql"

    # 1. Provider events may not reference a campaign (for example, untagged
    #    SES notifications). Persisting them must not fail the webhook.
    with op.batch_alter_table("campaign_events") as batch:
        batch.alter_column("campaign_id", existing_type=sa.Integer(), nullable=True)

    # 2. Claim status prevents two workers from dispatching the same message.
    if is_postgres:
        op.execute("ALTER TYPE outbox_status ADD VALUE IF NOT EXISTS 'DISPATCHING';")

    op.create_index(
        "ix_outbox_dispatching",
        "outbox_messages",
        ["status", "updated_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_outbox_dispatching", table_name="outbox_messages")
    with op.batch_alter_table("campaign_events") as batch:
        batch.alter_column("campaign_id", existing_type=sa.Integer(), nullable=False)
