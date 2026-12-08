"""Add incident investigation fields, analysis history and hot-path indexes."""

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"

INDEXES = (
    ("ix_events_kind_time_id", "security_events", ["kind", "timestamp", "id"]),
    ("ix_events_time_id", "security_events", ["timestamp", "id"]),
    ("ix_events_source_time_id", "security_events", ["source_id", "timestamp", "id"]),
    ("ix_alerts_created_id", "alerts", ["created", "id"]),
    ("ix_incidents_created_id", "incidents", ["created", "id"]),
    ("ix_history_incident_id", "investigation_history", ["incident_id", "id"]),
)


def upgrade():
    op.add_column(
        "incidents",
        sa.Column("hypotheses", sa.Text(), nullable=False, server_default=""),
    )
    op.create_table(
        "ai_conversations",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "incident_id", sa.Integer(), sa.ForeignKey("incidents.id"), nullable=False
        ),
        sa.Column("owner_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
        sa.UniqueConstraint("incident_id", "owner_id"),
    )
    op.create_table(
        "ai_messages",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "conversation_id",
            sa.Integer(),
            sa.ForeignKey("ai_conversations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("focus", sa.String(24), nullable=False),
        sa.Column("label", sa.String(64), nullable=False),
        sa.Column("analysis", sa.JSON(), nullable=False),
        sa.Column("created", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(
        "ix_ai_messages_conversation_id", "ai_messages", ["conversation_id", "id"]
    )
    for name, table, columns in INDEXES:
        op.create_index(name, table, columns)


def downgrade():
    for name, table, _ in reversed(INDEXES):
        op.drop_index(name, table_name=table)
    op.drop_table("ai_messages")
    op.drop_table("ai_conversations")
    op.drop_column("incidents", "hypotheses")
