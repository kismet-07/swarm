"""Add lifecycle status to security findings.

Revision ID: 0004_finding_status
Revises: 0003_security_findings
Create Date: 2026-12-28
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0004_finding_status"
down_revision = "0003_security_findings"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "security_findings",
        sa.Column("status", sa.String(length=24), nullable=False, server_default="new"),
    )
    with op.batch_alter_table("security_findings") as batch_op:
        batch_op.create_check_constraint(
            "ck_security_finding_status",
            "status IN ('new', 'awaiting_verification', 'confirmed', 'false_positive', 'accepted_risk', 'resolved')",
        )


def downgrade() -> None:
    with op.batch_alter_table("security_findings") as batch_op:
        batch_op.drop_constraint("ck_security_finding_status", type_="check")
        batch_op.drop_column("status")
