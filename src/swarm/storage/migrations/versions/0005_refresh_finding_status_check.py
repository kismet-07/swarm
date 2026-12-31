"""Refresh the finding status check constraint for existing installations.

Revision ID: 0005_refresh_finding_status_check
Revises: 0004_finding_status
Create Date: 2026-12-30
"""
from __future__ import annotations

from alembic import op

revision = "0005_refresh_finding_status_check"
down_revision = "0004_finding_status"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 0004 was revised during development after some local databases had
    # already applied an earlier status list. Rebuild the named constraint
    # so existing installations accept the current finding lifecycle values.
    with op.batch_alter_table("security_findings") as batch_op:
        batch_op.drop_constraint("ck_security_finding_status", type_="check")
        batch_op.create_check_constraint(
            "ck_security_finding_status",
            "status IN ('new', 'awaiting_verification', 'confirmed', "
            "'false_positive', 'accepted_risk', 'resolved')",
        )


def downgrade() -> None:
    with op.batch_alter_table("security_findings") as batch_op:
        batch_op.drop_constraint("ck_security_finding_status", type_="check")
        batch_op.create_check_constraint(
            "ck_security_finding_status",
            "status IN ('new', 'confirmed', 'false_positive', 'accepted_risk', 'resolved')",
        )
