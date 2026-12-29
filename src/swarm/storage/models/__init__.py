"""SQLAlchemy models for local assessment records."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    """Base metadata for SWARM's local database."""


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    targets: Mapped[list["Target"]] = relationship(back_populates="project", cascade="all, delete-orphan")


class Target(Base):
    __tablename__ = "targets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    base_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    project: Mapped[Project] = relationship(back_populates="targets")
    authorizations: Mapped[list["AuthorizationGrant"]] = relationship(back_populates="target", cascade="all, delete-orphan")
    observations: Mapped[list["HttpObservation"]] = relationship(back_populates="target", cascade="all, delete-orphan")
    discovered_endpoints: Mapped[list["DiscoveredEndpoint"]] = relationship(
        back_populates="target", cascade="all, delete-orphan"
    )


class AuthorizationGrant(Base):
    __tablename__ = "authorization_grants"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True)
    authorization_note: Mapped[str] = mapped_column(Text, nullable=False)
    confirmed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    target: Mapped[Target] = relationship(back_populates="authorizations")
    observations: Mapped[list["HttpObservation"]] = relationship(back_populates="authorization")


class HttpObservation(Base):
    __tablename__ = "http_observations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True)
    authorization_id: Mapped[str] = mapped_column(ForeignKey("authorization_grants.id", ondelete="RESTRICT"), nullable=False, index=True)
    method: Mapped[str] = mapped_column(String(10), nullable=False)
    requested_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    status_code: Mapped[int] = mapped_column(Integer, nullable=False)
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False)
    response_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    body_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    target: Mapped[Target] = relationship(back_populates="observations")
    authorization: Mapped[AuthorizationGrant] = relationship(back_populates="observations")


class DiscoveredEndpoint(Base):
    """A passive endpoint candidate associated with one project target."""

    __tablename__ = "discovered_endpoints"
    __table_args__ = (
        UniqueConstraint(
            "target_id", "method", "url_kind", "identity_url",
            name="uq_discovered_endpoint_identity",
        ),
        CheckConstraint("length(method) > 0 AND method = upper(method)", name="ck_discovered_endpoint_method"),
        CheckConstraint("url_kind IN ('absolute', 'path_template')", name="ck_discovered_endpoint_url_kind"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True)
    method: Mapped[str] = mapped_column(String(32), nullable=False)
    url: Mapped[str] = mapped_column(String(8192), nullable=False)
    url_kind: Mapped[str] = mapped_column(String(16), nullable=False)
    identity_url: Mapped[str] = mapped_column(String(8192), nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    target: Mapped[Target] = relationship(back_populates="discovered_endpoints")
    sources: Mapped[list["DiscoveryEndpointSource"]] = relationship(
        back_populates="endpoint", cascade="all, delete-orphan"
    )
    parameters: Mapped[list["DiscoveredParameter"]] = relationship(
        back_populates="endpoint", cascade="all, delete-orphan"
    )
    metadata_items: Mapped[list["DiscoveryEndpointMetadata"]] = relationship(
        back_populates="endpoint", cascade="all, delete-orphan"
    )
    security_alternatives: Mapped[list["DiscoverySecurityAlternative"]] = relationship(
        back_populates="endpoint", cascade="all, delete-orphan"
    )


class DiscoveryEndpointSource(Base):
    __tablename__ = "discovery_endpoint_sources"
    __table_args__ = (
        UniqueConstraint("endpoint_id", "source", name="uq_discovery_endpoint_source"),
        CheckConstraint(
            "source IN ('link', 'form', 'javascript', 'sitemap', 'openapi', 'har')",
            name="ck_discovery_endpoint_source",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    endpoint_id: Mapped[str] = mapped_column(
        ForeignKey("discovered_endpoints.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    endpoint: Mapped[DiscoveredEndpoint] = relationship(back_populates="sources")


class DiscoveredParameter(Base):
    __tablename__ = "discovered_parameters"
    __table_args__ = (
        UniqueConstraint("endpoint_id", "location", "name", name="uq_discovered_parameter_identity"),
        CheckConstraint(
            "location IN ('path', 'query', 'header', 'cookie', 'body')",
            name="ck_discovered_parameter_location",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    endpoint_id: Mapped[str] = mapped_column(
        ForeignKey("discovered_endpoints.id", ondelete="CASCADE"), nullable=False, index=True
    )
    location: Mapped[str] = mapped_column(String(16), nullable=False)
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    input_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    required: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    schema_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    endpoint: Mapped[DiscoveredEndpoint] = relationship(back_populates="parameters")


class DiscoveryEndpointMetadata(Base):
    """Typed-by-kind scalar metadata associated with an endpoint."""

    __tablename__ = "discovery_endpoint_metadata"
    __table_args__ = (
        UniqueConstraint("endpoint_id", "metadata_type", "value", name="uq_discovery_endpoint_metadata"),
        CheckConstraint(
            "metadata_type IN ('request_content_type', 'server', 'operation_id', "
            "'request_header_name', 'cookie_name', 'response_status')",
            name="ck_discovery_endpoint_metadata_type",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    endpoint_id: Mapped[str] = mapped_column(
        ForeignKey("discovered_endpoints.id", ondelete="CASCADE"), nullable=False, index=True
    )
    metadata_type: Mapped[str] = mapped_column(String(32), nullable=False)
    value: Mapped[str] = mapped_column(String(8192), nullable=False)
    endpoint: Mapped[DiscoveredEndpoint] = relationship(back_populates="metadata_items")


class DiscoverySecurityAlternative(Base):
    """One OR alternative; its child schemes are AND requirements."""

    __tablename__ = "discovery_security_alternatives"
    __table_args__ = (
        UniqueConstraint("endpoint_id", "alternative_index", name="uq_discovery_security_alternative"),
        CheckConstraint("alternative_index >= 0", name="ck_discovery_security_alternative_index"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    endpoint_id: Mapped[str] = mapped_column(
        ForeignKey("discovered_endpoints.id", ondelete="CASCADE"), nullable=False, index=True
    )
    alternative_index: Mapped[int] = mapped_column(Integer, nullable=False)
    endpoint: Mapped[DiscoveredEndpoint] = relationship(back_populates="security_alternatives")
    schemes: Mapped[list["DiscoverySecurityScheme"]] = relationship(
        back_populates="alternative", cascade="all, delete-orphan"
    )


class DiscoverySecurityScheme(Base):
    __tablename__ = "discovery_security_schemes"
    __table_args__ = (
        UniqueConstraint("alternative_id", "scheme_name", name="uq_discovery_security_scheme"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    alternative_id: Mapped[str] = mapped_column(
        ForeignKey("discovery_security_alternatives.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scheme_name: Mapped[str] = mapped_column(String(128), nullable=False)
    alternative: Mapped[DiscoverySecurityAlternative] = relationship(back_populates="schemes")
    scopes: Mapped[list["DiscoverySecurityScope"]] = relationship(
        back_populates="scheme", cascade="all, delete-orphan"
    )


class DiscoverySecurityScope(Base):
    __tablename__ = "discovery_security_scopes"
    __table_args__ = (
        UniqueConstraint("scheme_id", "scope", name="uq_discovery_security_scope"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    scheme_id: Mapped[str] = mapped_column(
        ForeignKey("discovery_security_schemes.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scope: Mapped[str] = mapped_column(String(256), nullable=False)
    scheme: Mapped[DiscoverySecurityScheme] = relationship(back_populates="scopes")



class SecurityFinding(Base):
    """A verified security finding with bounded, non-secret evidence metadata."""

    __tablename__ = "security_findings"
    __table_args__ = (
        CheckConstraint(
            "severity IN ('info', 'low', 'medium', 'high', 'critical')",
            name="ck_security_finding_severity",
        ),
        CheckConstraint(
            "confidence >= 0 AND confidence <= 100",
            name="ck_security_finding_confidence",
        ),
        CheckConstraint(
            "status IN ('new', 'awaiting_verification', 'confirmed', 'false_positive', 'accepted_risk', 'resolved')",
            name="ck_security_finding_status",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    target_id: Mapped[str] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    authorization_id: Mapped[str] = mapped_column(
        ForeignKey("authorization_grants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    vulnerability_type: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence: Mapped[int] = mapped_column(Integer, nullable=False)
    endpoint: Mapped[str] = mapped_column(String(2048), nullable=False)
    parameter: Mapped[str] = mapped_column(String(128), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_json: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="new")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
