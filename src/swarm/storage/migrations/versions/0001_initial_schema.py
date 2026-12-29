"""Create SWARM's initial local assessment schema.

Revision ID: 0001_initial
Revises:
Create Date: 2026-12-28
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def _validate_existing_schema(bind) -> None:
    inspector = sa.inspect(bind)
    expected_columns = {
        "projects": {"id", "name", "created_at"},
        "targets": {"id", "project_id", "base_url", "created_at"},
        "authorization_grants": {"id", "target_id", "authorization_note", "confirmed", "created_at"},
        "http_observations": {
            "id", "target_id", "authorization_id", "method", "requested_url",
            "status_code", "duration_ms", "response_bytes", "body_sha256", "created_at",
        },
    }
    existing = set(inspector.get_table_names()) - {"alembic_version"}
    if existing != set(expected_columns):
        raise RuntimeError(
            "Existing SQLite database has a partial or unexpected schema; "
            "refusing to mark it as migrated. Back up the database and inspect it first."
        )

    for table_name, names in expected_columns.items():
        actual = {column["name"] for column in inspector.get_columns(table_name)}
        if actual != names:
            raise RuntimeError(
                f"Existing table {table_name!r} does not match the initial SWARM schema; "
                "refusing to mark it as migrated."
            )

    expected_foreign_keys = {
        "targets": {("project_id", "projects", "id", "CASCADE")},
        "authorization_grants": {("target_id", "targets", "id", "CASCADE")},
        "http_observations": {
            ("target_id", "targets", "id", "CASCADE"),
            ("authorization_id", "authorization_grants", "id", "RESTRICT"),
        },
        "projects": set(),
    }
    for table_name, expected in expected_foreign_keys.items():
        actual = set()
        for foreign_key in inspector.get_foreign_keys(table_name):
            constrained = foreign_key.get("constrained_columns") or []
            referred = foreign_key.get("referred_columns") or []
            if len(constrained) == 1 and len(referred) == 1:
                actual.add((
                    constrained[0],
                    foreign_key.get("referred_table"),
                    referred[0],
                    (foreign_key.get("options") or {}).get("ondelete", "").upper(),
                ))
        if actual != expected:
            raise RuntimeError(
                f"Existing table {table_name!r} has unexpected foreign keys; "
                "refusing to mark it as migrated."
            )

    expected_indexes = {
        "projects": set(),
        "targets": {("project_id",)},
        "authorization_grants": {("target_id",)},
        "http_observations": {("target_id",), ("authorization_id",)},
    }
    for table_name, expected in expected_indexes.items():
        actual = {
            tuple(index.get("column_names") or [])
            for index in inspector.get_indexes(table_name)
            if index.get("column_names")
        }
        if actual != expected:
            raise RuntimeError(
                f"Existing table {table_name!r} has unexpected indexes; "
                "refusing to mark it as migrated."
            )


def upgrade() -> None:
    bind = op.get_bind()
    existing = set(sa.inspect(bind).get_table_names()) - {"alembic_version"}
    if existing:
        # The initial development CLI created this schema with metadata.create_all.
        # Validate it before adopting it into Alembic's version history.
        _validate_existing_schema(bind)
        return

    op.create_table(
        "projects",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "targets",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("base_url", sa.String(length=2048), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_targets_project_id", "targets", ["project_id"], unique=False)

    op.create_table(
        "authorization_grants",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("target_id", sa.String(length=36), nullable=False),
        sa.Column("authorization_note", sa.Text(), nullable=False),
        sa.Column("confirmed", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["target_id"], ["targets.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_authorization_grants_target_id",
        "authorization_grants",
        ["target_id"],
        unique=False,
    )

    op.create_table(
        "http_observations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("target_id", sa.String(length=36), nullable=False),
        sa.Column("authorization_id", sa.String(length=36), nullable=False),
        sa.Column("method", sa.String(length=10), nullable=False),
        sa.Column("requested_url", sa.String(length=2048), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=False),
        sa.Column("duration_ms", sa.Integer(), nullable=False),
        sa.Column("response_bytes", sa.Integer(), nullable=False),
        sa.Column("body_sha256", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["authorization_id"], ["authorization_grants.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["target_id"], ["targets.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_http_observations_target_id", "http_observations", ["target_id"], unique=False)
    op.create_index(
        "ix_http_observations_authorization_id",
        "http_observations",
        ["authorization_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_http_observations_authorization_id", table_name="http_observations")
    op.drop_index("ix_http_observations_target_id", table_name="http_observations")
    op.drop_table("http_observations")
    op.drop_index("ix_authorization_grants_target_id", table_name="authorization_grants")
    op.drop_table("authorization_grants")
    op.drop_index("ix_targets_project_id", table_name="targets")
    op.drop_table("targets")
    op.drop_table("projects")
