"""Persist verified security findings and evidence references.

Revision ID: 0003_security_findings
Revises: 0002_discovery_inventory
Create Date: 2026-12-28
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0003_security_findings"
down_revision = "0002_discovery_inventory"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "security_findings",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("target_id", sa.String(length=36), nullable=False),
        sa.Column("authorization_id", sa.String(length=36), nullable=False),
        sa.Column("vulnerability_type", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.Integer(), nullable=False),
        sa.Column("endpoint", sa.String(length=2048), nullable=False),
        sa.Column("parameter", sa.String(length=128), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("evidence_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "severity IN ('info', 'low', 'medium', 'high', 'critical')",
            name="ck_security_finding_severity",
        ),
        sa.CheckConstraint(
            "confidence >= 0 AND confidence <= 100",
            name="ck_security_finding_confidence",
        ),
        sa.ForeignKeyConstraint(["target_id"], ["targets.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["authorization_id"], ["authorization_grants.id"], ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_security_findings_target_id", "security_findings", ["target_id"], unique=False
    )
    op.create_index(
        "ix_security_findings_authorization_id",
        "security_findings",
        ["authorization_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_security_findings_authorization_id", table_name="security_findings")
    op.drop_index("ix_security_findings_target_id", table_name="security_findings")
    op.drop_table("security_findings")
