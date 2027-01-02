"""Extensible DBMS fingerprint registry. Only active profiles have tested assessment support."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Iterable
from swarm.engines.sql.signals import SqlErrorSignal

@dataclass(frozen=True, slots=True)
class DbmsProfile:
    key: str
    display_name: str
    aliases: tuple[str, ...]
    implemented_techniques: tuple[str, ...]
    support_level: str

_PROFILES = (
    DbmsProfile("mysql", "MySQL / MariaDB", ("MySQL", "MariaDB", "Percona"), ("boolean", "error", "time", "union", "inline", "stacked", "enumeration"), "active"),
    DbmsProfile("postgresql", "PostgreSQL", ("PostgreSQL", "EnterpriseDB", "Greenplum"), ("boolean", "error", "time", "union", "enumeration"), "active"),
    DbmsProfile("microsoft_sql_server", "Microsoft SQL Server", ("SQL Server", "Azure SQL"), ("boolean", "error", "time", "union", "enumeration"), "active"),
    DbmsProfile("oracle", "Oracle Database", ("Oracle",), ("boolean", "error", "time", "union", "enumeration"), "active"),
    DbmsProfile("sqlite", "SQLite", ("SQLite3",), ("boolean", "error", "union", "enumeration"), "active"),
    DbmsProfile("ibm_db2", "IBM Db2", ("DB2",), ("boolean", "error", "union", "enumeration"), "active"),
    DbmsProfile("firebird", "Firebird", (), (), "fingerprint_only"),
    DbmsProfile("sap_maxdb", "SAP MaxDB", (), (), "fingerprint_only"),
    DbmsProfile("sybase_ase", "SAP / Sybase ASE", (), (), "fingerprint_only"),
    DbmsProfile("microsoft_access", "Microsoft Access", (), (), "fingerprint_only"),
    DbmsProfile("hsqldb", "HSQLDB", (), (), "fingerprint_only"),
    DbmsProfile("h2", "H2 Database", (), (), "fingerprint_only"),
    DbmsProfile("apache_derby", "Apache Derby", (), (), "fingerprint_only"),
    DbmsProfile("informix", "IBM Informix", (), (), "fingerprint_only"),
    DbmsProfile("monetdb", "MonetDB", (), (), "fingerprint_only"),
    DbmsProfile("vertica", "Vertica", (), (), "fingerprint_only"),
    DbmsProfile("cockroachdb", "CockroachDB", (), (), "fingerprint_only"),
    DbmsProfile("tidb", "TiDB", (), (), "fingerprint_only"),
    DbmsProfile("presto", "Presto", (), (), "fingerprint_only"),
    DbmsProfile("trino", "Trino", (), (), "fingerprint_only"),
    DbmsProfile("clickhouse", "ClickHouse", (), (), "fingerprint_only"),
    DbmsProfile("redshift", "Amazon Redshift", (), (), "fingerprint_only"),
    DbmsProfile("snowflake", "Snowflake", (), (), "fingerprint_only"),
    DbmsProfile("sap_hana", "SAP HANA", (), (), "fingerprint_only"),
    DbmsProfile("cubrid", "CUBRID", (), (), "fingerprint_only"),
    DbmsProfile("altibase", "Altibase", (), (), "fingerprint_only"),
    DbmsProfile("mimer", "Mimer SQL", (), (), "fingerprint_only"),
    DbmsProfile("crate", "CrateDB", (), (), "fingerprint_only"),
    DbmsProfile("interbase", "InterBase", (), (), "fingerprint_only"),
    DbmsProfile("frontbase", "FrontBase", (), (), "fingerprint_only"),
    DbmsProfile("ingres", "Actian Ingres", (), (), "fingerprint_only"),
    DbmsProfile("teradata", "Teradata", (), (), "fingerprint_only"),
    DbmsProfile("exasol", "Exasol", (), (), "fingerprint_only"),
    DbmsProfile("dynamodb", "Amazon DynamoDB", (), (), "fingerprint_only"),
    DbmsProfile("spanner", "Google Cloud Spanner", (), (), "fingerprint_only"),
    DbmsProfile("yugabytedb", "YugabyteDB", (), (), "fingerprint_only"),
    DbmsProfile("starrocks", "StarRocks", (), (), "fingerprint_only"),
    DbmsProfile("apache_doris", "Apache Doris", (), (), "fingerprint_only"),
)
DBMS_PROFILES = {p.key: p for p in _PROFILES}


@dataclass(frozen=True, slots=True)
class BooleanMetadataProfile:
    """Dialect-specific scalar expressions supported by the Boolean metadata reader."""

    key: str
    database_expression: str
    length_function: str
    substring_function: str
    max_database_name_bytes: int = 64


@dataclass(frozen=True, slots=True)
class BooleanPredicateProfile:
    """DBMS-specific true/false predicate pair used during SQLi verification."""

    key: str
    technique_name: str
    true_suffix: str
    false_suffix: str


_BOOLEAN_PREDICATE_PROFILES = (
    BooleanPredicateProfile("mysql", "mysql_integer_predicate", " AND CAST(1 AS SIGNED)=1", " AND CAST(1 AS SIGNED)=2"),
    BooleanPredicateProfile("postgresql", "postgres_integer_predicate", " AND CAST(1 AS INTEGER)=1", " AND CAST(1 AS INTEGER)=2"),
    BooleanPredicateProfile("microsoft_sql_server", "mssql_integer_predicate", " AND CONVERT(INT,1)=1", " AND CONVERT(INT,1)=2"),
    BooleanPredicateProfile("oracle", "oracle_integer_predicate", " AND TO_NUMBER('1')=1", " AND TO_NUMBER('1')=2"),
    BooleanPredicateProfile("sqlite", "sqlite_integer_predicate", " AND CAST(1 AS INTEGER)=1", " AND CAST(1 AS INTEGER)=2"),
    BooleanPredicateProfile("ibm_db2", "db2_integer_predicate", " AND INTEGER(1)=1", " AND INTEGER(1)=2"),
)
BOOLEAN_PREDICATE_PROFILES = {profile.key: profile for profile in _BOOLEAN_PREDICATE_PROFILES}


def get_boolean_predicate_profiles() -> tuple[BooleanPredicateProfile, ...]:
    """Return dialect-specific Boolean predicate pairs in deterministic order."""
    return _BOOLEAN_PREDICATE_PROFILES


# Keep metadata extraction profiles separate: a dialect predicate can help
# identify a DBMS before that DBMS has a catalog/metadata executor.
_BOOLEAN_METADATA_PROFILES = (
    BooleanMetadataProfile("mysql", "DATABASE()", "LENGTH", "SUBSTRING"),
    BooleanMetadataProfile(
        "postgresql", "current_database()", "LENGTH", "SUBSTRING",
        max_database_name_bytes=63,
    ),
)
BOOLEAN_METADATA_PROFILES = {profile.key: profile for profile in _BOOLEAN_METADATA_PROFILES}


def get_boolean_metadata_profiles() -> tuple[BooleanMetadataProfile, ...]:
    """Return registered current-database scalar expressions."""
    return _BOOLEAN_METADATA_PROFILES


@dataclass(frozen=True, slots=True)
class DbmsExtractionCapabilities:
    """Explicitly implemented extraction capabilities for one DBMS adapter."""

    union_catalog: bool = False
    boolean_current_database: bool = False
    boolean_catalog: bool = False
    boolean_dump: bool = False
    error_current_database: bool = False
    metadata_adapter: str | None = None
    dump_adapter: str | None = None


_EXTRACTION_CAPABILITIES = {
    "mysql": DbmsExtractionCapabilities(
        union_catalog=True,
        boolean_current_database=True,
        boolean_catalog=True,
        boolean_dump=True,
        error_current_database=True,
        metadata_adapter="mysql",
        dump_adapter="mysql",
    ),
    "postgresql": DbmsExtractionCapabilities(
        boolean_current_database=True,
        boolean_catalog=True,
        boolean_dump=True,
        metadata_adapter="postgresql",
        dump_adapter="postgresql",
    ),
}


def get_extraction_capabilities(dbms: str | None) -> DbmsExtractionCapabilities:
    """Return only capabilities explicitly implemented for the requested DBMS."""
    if not isinstance(dbms, str):
        return DbmsExtractionCapabilities()
    return _EXTRACTION_CAPABILITIES.get(dbms, DbmsExtractionCapabilities())

@dataclass(frozen=True, slots=True)
class DbmsFingerprint:
    key: str | None
    display_name: str
    confidence: str
    evidence: tuple[str, ...]
    supported_techniques: tuple[str, ...]
    support_level: str

def fingerprint_from_signals(signals: Iterable[SqlErrorSignal]) -> DbmsFingerprint:
    values = tuple(signals)
    vendors = {x.vendor for x in values}
    if not vendors:
        return DbmsFingerprint(None, "Not identified", "unknown", (), (), "unknown")
    if len(vendors) != 1:
        return DbmsFingerprint(None, "Ambiguous DBMS", "low", tuple(sorted({x.signature for x in values})), (), "unknown")
    key = next(iter(vendors))
    profile = DBMS_PROFILES.get(key)
    if profile is None:
        return DbmsFingerprint(key, key.replace("_", " ").title(), "possible", tuple(sorted({x.signature for x in values})), (), "fingerprint_only")
    confidence = "probable" if len({x.signature for x in values}) > 1 else "possible"
    return DbmsFingerprint(profile.key, profile.display_name, confidence, tuple(sorted({x.signature for x in values})), profile.implemented_techniques, profile.support_level)

def get_dbms_profiles() -> tuple[DbmsProfile, ...]:
    return _PROFILES
