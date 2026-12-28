"""Persist normalized passive Discovery inventories.

Revision ID: 0002_discovery_inventory
Revises: 0001_initial
Create Date: 2026-12-28
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0002_discovery_inventory"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "discovered_endpoints",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("target_id", sa.String(length=36), nullable=False),
        sa.Column("method", sa.String(length=32), nullable=False),
        sa.Column("url", sa.String(length=8192), nullable=False),
        sa.Column("url_kind", sa.String(length=16), nullable=False),
        sa.Column("identity_url", sa.String(length=8192), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "length(method) > 0 AND method = upper(method)",
            name="ck_discovered_endpoint_method",
        ),
        sa.CheckConstraint(
            "url_kind IN ('absolute', 'path_template')",
            name="ck_discovered_endpoint_url_kind",
        ),
        sa.ForeignKeyConstraint(["target_id"], ["targets.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "target_id", "method", "url_kind", "identity_url",
            name="uq_discovered_endpoint_identity",
        ),
    )
    op.create_index("ix_discovered_endpoints_target_id", "discovered_endpoints", ["target_id"], unique=False)

    op.create_table(
        "discovery_endpoint_sources",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("endpoint_id", sa.String(length=36), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "source IN ('link', 'form', 'javascript', 'sitemap', 'openapi', 'har')",
            name="ck_discovery_endpoint_source",
        ),
        sa.ForeignKeyConstraint(["endpoint_id"], ["discovered_endpoints.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("endpoint_id", "source", name="uq_discovery_endpoint_source"),
    )
    op.create_index("ix_discovery_endpoint_sources_endpoint_id", "discovery_endpoint_sources", ["endpoint_id"], unique=False)

    op.create_table(
        "discovered_parameters",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("endpoint_id", sa.String(length=36), nullable=False),
        sa.Column("location", sa.String(length=16), nullable=False),
        sa.Column("name", sa.String(length=256), nullable=False),
        sa.Column("input_type", sa.String(length=64), nullable=True),
        sa.Column("required", sa.Boolean(), nullable=False),
        sa.Column("schema_type", sa.String(length=64), nullable=True),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "location IN ('path', 'query', 'header', 'cookie', 'body')",
            name="ck_discovered_parameter_location",
        ),
        sa.ForeignKeyConstraint(["endpoint_id"], ["discovered_endpoints.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "endpoint_id", "location", "name",
            name="uq_discovered_parameter_identity",
        ),
    )
    op.create_index("ix_discovered_parameters_endpoint_id", "discovered_parameters", ["endpoint_id"], unique=False)

    op.create_table(
        "discovery_endpoint_metadata",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("endpoint_id", sa.String(length=36), nullable=False),
        sa.Column("metadata_type", sa.String(length=32), nullable=False),
        sa.Column("value", sa.String(length=8192), nullable=False),
        sa.CheckConstraint(
            "metadata_type IN ('request_content_type', 'server', 'operation_id', "
            "'request_header_name', 'cookie_name', 'response_status')",
            name="ck_discovery_endpoint_metadata_type",
        ),
        sa.ForeignKeyConstraint(["endpoint_id"], ["discovered_endpoints.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "endpoint_id", "metadata_type", "value",
            name="uq_discovery_endpoint_metadata",
        ),
    )
    op.create_index("ix_discovery_endpoint_metadata_endpoint_id", "discovery_endpoint_metadata", ["endpoint_id"], unique=False)

    op.create_table(
        "discovery_security_alternatives",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("endpoint_id", sa.String(length=36), nullable=False),
        sa.Column("alternative_index", sa.Integer(), nullable=False),
        sa.CheckConstraint("alternative_index >= 0", name="ck_discovery_security_alternative_index"),
        sa.ForeignKeyConstraint(["endpoint_id"], ["discovered_endpoints.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "endpoint_id", "alternative_index",
            name="uq_discovery_security_alternative",
        ),
    )
    op.create_index("ix_discovery_security_alternatives_endpoint_id", "discovery_security_alternatives", ["endpoint_id"], unique=False)

    op.create_table(
        "discovery_security_schemes",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("alternative_id", sa.String(length=36), nullable=False),
        sa.Column("scheme_name", sa.String(length=128), nullable=False),
        sa.ForeignKeyConstraint(["alternative_id"], ["discovery_security_alternatives.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "alternative_id", "scheme_name",
            name="uq_discovery_security_scheme",
        ),
    )
    op.create_index("ix_discovery_security_schemes_alternative_id", "discovery_security_schemes", ["alternative_id"], unique=False)

    op.create_table(
        "discovery_security_scopes",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("scheme_id", sa.String(length=36), nullable=False),
        sa.Column("scope", sa.String(length=256), nullable=False),
        sa.ForeignKeyConstraint(["scheme_id"], ["discovery_security_schemes.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("scheme_id", "scope", name="uq_discovery_security_scope"),
    )
    op.create_index("ix_discovery_security_scopes_scheme_id", "discovery_security_scopes", ["scheme_id"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_discovery_security_scopes_scheme_id", table_name="discovery_security_scopes")
    op.drop_table("discovery_security_scopes")
    op.drop_index("ix_discovery_security_schemes_alternative_id", table_name="discovery_security_schemes")
    op.drop_table("discovery_security_schemes")
    op.drop_index("ix_discovery_security_alternatives_endpoint_id", table_name="discovery_security_alternatives")
    op.drop_table("discovery_security_alternatives")
    op.drop_index("ix_discovery_endpoint_metadata_endpoint_id", table_name="discovery_endpoint_metadata")
    op.drop_table("discovery_endpoint_metadata")
    op.drop_index("ix_discovered_parameters_endpoint_id", table_name="discovered_parameters")
    op.drop_table("discovered_parameters")
    op.drop_index("ix_discovery_endpoint_sources_endpoint_id", table_name="discovery_endpoint_sources")
    op.drop_table("discovery_endpoint_sources")
    op.drop_index("ix_discovered_endpoints_target_id", table_name="discovered_endpoints")
    op.drop_table("discovered_endpoints")
