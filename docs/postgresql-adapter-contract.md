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

The first PostgreSQL adapter slice provides safe identifier/literal quoting,
NULL-aware text/BYTEA codecs, bounded catalog-expression builders, and strict
metadata decoders. It is a tested foundation only. It does **not** yet provide
end-to-end UNION, Boolean-blind, error-based or time-based extraction, Explorer
worker integration, or PostgreSQL data dumping. Those capabilities remain
unavailable until their channel-specific evidence and integration tests pass.
