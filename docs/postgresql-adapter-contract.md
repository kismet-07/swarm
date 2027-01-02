# SQLi DBMS adapter contract

## Purpose

Keep DBMS syntax and result decoding out of the shared HTTP assessment and
operator-permission workflow. The PostgreSQL adapter is introduced incrementally;
it does not make PostgreSQL extraction available merely because PostgreSQL was
fingerprinted or an injection technique was detected.

## Ownership boundaries

The shared SQLi engine and worker remain responsible for:

- Scope-validated HTTP transport, request budgets, deadlines and cancellation.
- Baseline collection, response normalization and reflected-input removal.
- Repeatability checks and independent channel verification.
- Exact finding/endpoint/parameter/session identity.
- Bounded IPC events and result validation.

A DBMS adapter owns:

- Dialect-specific SQL expressions and catalog queries.
- SQL identifier/literal handling for values selected by the operator.
- Result encoding/decoding, including NULL, empty, Unicode and binary values.
- DBMS-specific bounds and metadata shape.

Adapters must not perform HTTP I/O, change GUI state, bypass authorization, or
persist extracted values directly.

## Capability stages

These stages are independent and must not be inferred from one another:

1. **Fingerprint identified** — a DBMS error signature or other fingerprint evidence.
2. **Detection verified** — a repeatable SQLi technique has independent evidence.
3. **Channel verified** — the selected extraction channel returns repeatable,
   non-reflected, independently validated data.
4. **Metadata enumerated** — database/schema/table/column results pass strict
   decoding, repeatability and bounds checks.
5. **Data dump verified** — each selected row/column result passes shape,
   integrity, repeatability and size checks.

A profile's advertised assessment techniques are not proof that its metadata
enumeration or data-dump adapter is implemented. The SQLi Explorer must continue
to enforce its current-session finding gate before every operator action.

## PostgreSQL scalar wire format

PostgreSQL text and BYTEA values use an explicit NULL-aware token:

- `N`: SQL NULL.
- `V`: non-NULL empty value.
- `V` followed by even-length hexadecimal bytes: non-NULL value.

Text bytes are UTF-8 and must decode strictly. BYTEA bytes remain binary and
must not be coerced through UTF-8. This avoids conflating NULL with empty text,
preserves Unicode and arbitrary binary values, and prevents delimiter collisions.

Metadata lists use comma-delimited hex tokens. Commas cannot occur inside a
hex token. Column entries use `hex(column_name):hex(data_type)`. Decoders reject
malformed entries, invalid UTF-8, duplicate ambiguity where applicable, and
results that exceed configured limits; they never silently discard malformed
values or truncate a result.

## Current implementation boundary

The PostgreSQL adapter foundation provides safe identifier/literal quoting,
NULL-aware text/BYTEA codecs, bounded catalog-expression builders, and strict
metadata decoders. The shared Boolean scalar reader now has a dialect-profile
registry and can identify a DBMS and recover its current database name when a
repeatable Boolean oracle is verified. The Boolean detection-predicate registry currently covers MySQL,
PostgreSQL, Microsoft SQL Server, Oracle, SQLite, and IBM Db2. The current
database scalar-extraction registry enables MySQL and PostgreSQL only. A
separate capability registry declares which metadata and dump executors are
actually available per DBMS; an unregistered capability must remain disabled
even if a generic detection technique succeeds. Additional metadata profiles
and executors must remain disabled until their dialect expressions pass
dedicated tests and an isolated integration lab.

The assessment-time current-database scalar reader is limited to printable
ASCII database identifiers. PostgreSQL catalog enumeration avoids that
limitation for catalog names by extracting adapter-generated hexadecimal ASCII
tokens and decoding the original UTF-8 names strictly. The shared assessment
reader applies one total request budget across attempted DBMS profiles. Each
Explorer catalog operation separately applies its own bounded Boolean request
budget and encoded-result ceiling.

## PostgreSQL catalog implementation boundary

PostgreSQL Boolean-blind catalog enumeration is implemented for:
- Connectable database names from `pg_catalog.pg_database`.
- Schemas in the application's current database.
- Tables/views in an explicitly selected schema.
- Column names and data types in an explicitly selected table.

Catalog values are hex-encoded by adapter expressions and strictly decoded as
UTF-8. The shared Boolean scalar reader revalidates the persisted true/false
controls and repeats each predicate before accepting its result. Each operation
has a bounded request budget of at most 7,000 HTTP requests and a 200-character encoded-result ceiling.
The full catalog scalar is extracted twice and must match exactly. The Explorer
models PostgreSQL navigation as database → schema → table → columns.

PostgreSQL catalogs are database-local. Listing database names does not grant
access to another database's schemas or tables. SWARM verifies the selected
database against `current_database()` and rejects cross-database catalog
requests rather than implying that the current connection can inspect them.

PostgreSQL Boolean-blind selected-row dumping is implemented through the
adapter's `dump_cell_expression` codec and the shared repeatable Boolean scalar
reader. It supports one to eight explicitly selected columns and at most five
rows per operation, with a 7,000-request budget and a 1,024-character token
ceiling. `N` preserves SQL NULL, `V` plus UTF-8 hex preserves text including
empty strings and Unicode, and `B` plus hex preserves BYTEA without text
coercion. Row presence and every cell value are extracted twice and must match
exactly; malformed tokens, invalid UTF-8, oversized tokens and non-repeatable
responses are rejected rather than truncated or guessed.

The BYTEA type check uses `pg_typeof(column)::text='bytea'`. Comparing
`pg_typeof(column)='bytea'` directly makes PostgreSQL resolve the untyped
literal as `oid` and fail with `invalid input syntax for type oid: "bytea"`.
When the legacy duplicated character-range predicate would exceed the current
lab's 512-byte input bound, the shared scalar reader uses the semantically
equivalent `NOT BETWEEN 32 AND 126` form instead.

PostgreSQL UNION, error-based and time-based extraction are not enabled by
this implementation. New DBMS support must be added as a profile/adapter with
its own syntax, codecs, bounds, and lab coverage; do not add vendor conditionals
throughout the shared transport or verification engine.
