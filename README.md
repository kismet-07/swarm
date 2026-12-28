# SWARM

SWARM is an independent modular desktop platform for authorized web application, API, and database security assessments.

> **Current status:** The PySide6 desktop shell is user-reported working in Kali Linux. The post-migration test suite passed in Kali Linux with 29 tests and no failures; `pip check` reported no broken requirements. The one-request PortSwigger lab probe completed successfully, and the Alembic migration was verified against the existing SQLite database: revision `0001_initial` is recorded, both historical HTTP observations remain present, and `PRAGMA foreign_key_check` reports no violations. The passive HTML and static JavaScript discovery parsers are verified in Kali Linux: 23 discovery-specific tests and all 52 project tests passed; `pip check` reported no broken requirements. Offline robots.txt and sitemap XML parsers are implemented and user-validated in Kali Linux: 34 Discovery tests and all 63 project tests passed; `pip check` reported no broken requirements. The offline OpenAPI 3.0/3.1 JSON/YAML importer and regression tests are user-reported green in Kali Linux. The offline HAR 1.2 importer and its regression tests are user-validated green in Kali Linux. The canonical passive Discovery inventory aggregator is implemented and user-validated in Kali Linux; focused inventory tests, Discovery regression tests, the full project test suite, and `pip check` were reported green. Discovery inventory persistence is user-validated in Kali Linux: 12 persistence/migration tests, 102 Discovery regression tests, and all 140 project tests passed; `pip check` reported no broken requirements. The first live DVWA boolean-based SQL injection assessment completed successfully in Kali Linux: three HTTP checks produced the expected 1/1/0 result-row differential, and the finding was verified in the user's SQLite database. The latest complete project suite passed with 169 tests and `pip check` reported no broken requirements. The first operational PySide6 GUI workflow is now implemented on a feature branch and awaits Kali validation.

## Approved architecture

SWARM is a modular monolith. The first GUI workflow now uses a spawned, network-only assessment worker; the generic worker supervisor and versioned IPC layer remain future work.

```text
SWARM Desktop GUI
       |
SWARM Core Services
(Project, Target, Authorization, Scope, Orchestrator, Storage)
       |
Worker Supervisor / authenticated local IPC
       |
One SWARM Scan Worker per active scan
       |
Discovery / HTTP / SQL / Evidence Engines
       |
Core persists structured results
       |
SQLite + controlled local evidence files
```

Architecture rules:
- The Core application owns SQLite writes. Scan workers do not open the database; they return bounded, schema-validated result metadata over IPC. Core revalidates the worker result before persistence.
- Initial concurrency policy: one active scan, additional jobs queued.
- Every active network request must pass centralized authorization and scope enforcement.
- Scope is default-deny; explicit exclusions override allow rules.
- Authorization and scope must be revalidated before scans, at stage boundaries, and before every request.
- The first CLI lab probe remains a synchronous Core diagnostic. The GUI DVWA workflow uses a spawned network-only worker; Core creates the authorization record before launch and persists worker results after validating them.

## Technology baseline

| Area | Technology |
|---|---|
| Python | 3.14.x primary; 3.13 secondary |
| Desktop GUI | PySide6 |
| HTTP | Initial pinned-socket HTTP/1.1 probe; HTTPX remains a planned engine dependency |
| Validation | Pydantic |
| ORM | SQLAlchemy 2.1 |
| Migrations | Alembic migrations |
| Local database | SQLite |
| Tests | Pytest |
| Initial development OS | Kali Linux |
| Additional OS | Windows deferred; Linux/Kali is the current development target |

## Implemented

### Milestone 1: Application bootstrap

**Status: User-reported working in Kali Linux.**

- PySide6 desktop application shell.
- `python -m swarm` launch entry point.
- Initial application metadata and GUI tests.

### Milestone 2: Configuration, SQLite, and first lab HTTP probe

**Status: Implemented and verified in Kali Linux by the user.**

- Typed, immutable Pydantic settings with conservative HTTP timeout and response-size limits.
- SQLite engine lifecycle and Core-owned SQLAlchemy session factory.
- SQLite foreign-key enforcement, WAL mode, five-second busy timeout, and NORMAL synchronous mode.
- Initial relational schema: projects, targets, authorization grants, and HTTP observations.
- Alembic migration environment, initial schema revision, and application migration runner.
- Existing development databases are adopted only after checking the expected tables, columns, foreign keys, and indexes; partial or unexpected schemas fail closed rather than being stamped as migrated.
- Explicit CLI authorization confirmation and a required authorization note.
- Exact-origin scope for IP literals and fully-qualified DNS hostnames. Wildcards, credentials, alternate hosts, schemes, ports, query strings, fragments, and non-root paths are rejected.
- DNS answers are resolved once. Every returned address must be globally routable; private, loopback, link-local, reserved, multicast, unspecified, and IPv4-mapped IPv6 answers are blocked.
- The TCP socket connects directly to the validated IP literal, avoiding a second DNS lookup. HTTPS uses the exact authorized hostname for TLS SNI and certificate verification.
- One GET request only. Redirects are not followed. The transport does not use environment proxies.
- Response body is not stored. Only status, elapsed time, inspected byte count, and SHA-256 digest are persisted.
- Automated tests cover settings, scope boundaries, DNS validation, pinned-IP connection behavior, SQLite pragmas/schema, and persistence.

**Migration status: verified in Kali Linux.** The existing `swarm.db` reports Alembic revision `0001_initial`; both previously recorded PortSwigger observations remain present with their expected HTTP status and response size; SQLite reports no foreign-key violations; and fresh-database, idempotency, legacy-adoption, and partial-schema migration tests passed. The complete post-migration suite passed with 29 tests. The CLI remains a development lab probe, not a complete scanner and not yet the final worker-process architecture.

## Run the PortSwigger lab probe

Sync this branch in Kali, activate the project's virtual environment, and install the editable package:

```bash
git switch main
git pull --ff-only origin main
python -m pip install -e ".[dev]"
```

Run unit tests:

```bash
python -m pytest -v
```

Then probe only your active PortSwigger Academy lab instance or another system you are explicitly authorized to test:

```bash
python -m swarm.lab_probe \
  --target "https://your-lab-id.web-security-academy.net/" \
  --authorization-note "My active PortSwigger Web Security Academy lab instance" \
  --i-am-authorized
```

The probe sends exactly one GET request to the exact origin-root URL. It does not crawl, fuzz, submit forms, follow redirects, or attempt exploitation. DNS resolution is pinned to a validated public IP for the connection; TLS certificate verification remains enabled.

Database default: `~/.local/share/swarm/swarm.db`.

Optional local configuration:
- `SWARM_DATABASE_PATH`
- `SWARM_HTTP_TIMEOUT_SECONDS` (default 10 seconds, maximum 30)
- `SWARM_MAX_RESPONSE_BYTES` (default 1 MiB, maximum 10 MiB)

## Security boundaries

The MVP excludes destructive testing, unrestricted data extraction, arbitrary OS command execution, stealth/evasion, and automatic exploitation.

Further work must address credential isolation, browser traffic enforcement, IPC authentication/schema limits, OS-level worker restrictions, evidence redaction, and migration upgrade/downgrade regression coverage before broader scanning is enabled.

SQLite does not provide PostgreSQL-style native RLS. The single-user desktop MVP uses application-layer boundaries. A future multi-user PostgreSQL service would require RLS, least-privilege roles, and carefully constrained SECURITY DEFINER functions where justified.

### Milestone 3: Passive HTML and JavaScript discovery

**Status: HTML and static JavaScript parsers verified in Kali Linux.**

- Parses caller-supplied HTML without making network requests or executing JavaScript.
- Extracts HTTP(S) links, form actions, methods, and parameter names/types.
- Honors the first valid HTML base URL and normalizes relative references.
- Does not retain submitted field values, including password and hidden-field values.
- Applies input-size and candidate-count bounds.
- Extracted URLs remain untrusted candidates. The future orchestrator must apply centralized authorization and scope enforcement before any request.
- HTML parser regression coverage: 13 discovery-specific tests at the HTML-only validation checkpoint.
- Static JavaScript endpoint extraction recognizes direct quoted URL arguments to `fetch()`, `axios` HTTP methods, and `XMLHttpRequest.open()`; it preserves explicit static `fetch` methods, deduplicates results, and applies a 2 MiB input and 2,000-result cap.
- JavaScript extraction is heuristic, not a JavaScript interpreter. Dynamic expressions and template literals are ignored; false positives are possible. It performs no execution or network access.
- Combined Discovery regression coverage: 23 tests passed in Kali Linux. The complete project suite passed with 52 tests and 0 failures; `pip check` reported no broken requirements.

### Milestone 4: Passive robots.txt and sitemap discovery

**Status: Implemented and verified in Kali Linux by the user.**

- Parses caller-supplied robots.txt text without fetching it.
- Extracts absolute HTTP(S) sitemap declarations and deduplicates them.
- Groups User-agent declarations with Allow and Disallow path patterns.
- Does not interpret robots rules as authorization or scope permission.
- Parses sitemap XML urlset documents and sitemapindex documents, including namespaced XML.
- Rejects DTD/entity declarations and malformed XML; ignores invalid or non-HTTP(S) location values.
- Applies bounded input sizes and candidate limits: 512 KiB / 10,000 rules for robots.txt, and 5 MiB / 5,000 locations for sitemap XML.
- No network requests, crawling, XML external entity resolution, or recursive sitemap fetching are performed.
- Regression coverage: 34 Discovery tests and 63 project-wide tests passed in Kali Linux; `pip check` reported no broken requirements.



### Milestone 5: Passive OpenAPI 3.0/3.1 import

**Status: Implemented and user-validated in Kali Linux; focused and full test suites were reported green.**

- Imports caller-supplied OpenAPI 3.0.x and 3.1.x documents in JSON or YAML format.
- Parses API title/version, server URL templates, paths, HTTP operations, operation IDs, path/query/header/cookie parameters, request-body media types, security schemes, and security requirements.
- Supports path-level parameters with operation-level overrides and operation/path/root server precedence.
- Uses PyYAML 6.0.5 with SafeLoader. YAML aliases, duplicate mapping keys, unsafe Python object tags, multiple YAML documents, excessive nesting, and excessive node counts are rejected.
- JSON duplicate object keys are rejected. JSON/YAML parsing is bounded to 2 MiB, 100,000 nodes, and 64 levels of nesting.
- Limits include 5,000 paths, 10,000 operations, 1,000 combined parameters per operation, 32 servers, 100 security schemes, and 100 request media types per operation.
- Local and remote `$ref` values are not resolved. No external document or server URL is fetched; no code is executed.
- Server URLs and operation paths are untrusted metadata only. They do not grant authorization or scope. Every future request must pass the central authorization and scope checks.
- OpenAPI 2.0/Swagger is not supported by this milestone.

### Milestone 6: Passive HAR 1.2 import

**Status: Implemented and user-validated in Kali Linux; focused and full test suites reported green.**

- Parses caller-supplied HAR 1.2 JSON offline. It performs no network requests and does not execute imported content.
- Extracts request method, sanitized URL, request header names, cookie names, query/body parameter names, request content type, response status, and response content type.
- Removes query-string values from returned URLs; retains parameter names only. Header, cookie, form/body, and response-body values are never copied into result objects.
- Path segments are preserved and may contain identifiers. Treat all imported URLs as untrusted candidates and enforce centralized authorization and exact scope before any future request.
- Invalid/non-HTTP URLs and invalid methods are counted as skipped entries. Malformed document structure fails the import instead of silently discarding entries.
- Limits: 10 MiB input, 5,000 entries, 100,000 JSON nodes, 64 nesting levels, 8,192 characters per URL, 200 header/cookie names, and 256 query/body parameter names per location.
- Rejects duplicate JSON keys and non-standard JSON constants. Response content, request body text, header values, cookie values, and parameter values are not retained.
- No HAR network replay, authentication replay, or request scheduling is implemented.
### Milestone 7: Canonical passive Discovery inventory

**Status: Implemented and user-validated in Kali Linux; focused inventory tests, Discovery regression tests, the full project test suite, and `pip check` were reported green.**

- Merges HTML links/forms, static JavaScript candidates, sitemap locations, OpenAPI operations, and HAR request metadata into one immutable inventory.
- Deduplicates by URL kind, HTTP method, and normalized URL/path while preserving source provenance.
- Keeps OpenAPI path templates distinct from absolute request URLs and retains server templates as metadata.
- Unions parameter names and merges available OpenAPI required/schema metadata without retaining parameter values.
- Preserves HAR header/cookie names, response status, and request content types without importing captured values.
- Blanks query-string values in every absolute URL stored in the normalized inventory. URL path segments remain intact and may contain identifiers.
- Preserves OpenAPI security alternatives, including AND/OR grouping and per-scheme scopes.
- Enforces an aggregate 20,000-endpoint cap and a 512-parameter-per-endpoint cap. Invalid candidates are counted, not scheduled.
- This layer performs no network requests, scope authorization, database writes, or request scheduling.
### Milestone 8: Discovery inventory persistence

**Status: Implemented and user-validated in Kali Linux.**

- Adds Alembic revision `0002_discovery_inventory`; revision `0001_initial` remains unchanged.
- Persists endpoint candidates under an existing target, with project ownership inherited through the target relationship.
- Uses a canonical endpoint identity that excludes query strings, so query parameter ordering and newly observed query names do not create duplicate endpoint records.
- Merges source provenance and parameter metadata across repeated imports; records first-seen and last-seen timestamps.
- Persists request content types, server templates, operation IDs, request header names, cookie names, response statuses, and OpenAPI security alternatives/scopes.
- Query-string values are rejected at the persistence boundary; server query values are blanked. Header, cookie, body, and parameter values are not stored.
- Uses foreign-key cascades from targets through endpoint metadata. Repositories do not commit; the SWARM Core caller owns the transaction. Persistence rejects imports exceeding 20,000 endpoints, 250,000 parameters, 200,000 metadata values, 50,000 security schemes, or 100,000 scopes.
- Imported endpoints remain untrusted candidates. Persistence does not grant authorization or schedule network requests.
- SQLite has no native row-level security. The single-user desktop application enforces project/target ownership through Core-controlled repository access and SQLite foreign keys. No SECURITY DEFINER functions are applicable to this SQLite design.


### Milestone 9: Local DVWA boolean-based SQL injection assessment

**Status: Implemented and user-validated in Kali Linux on `feature/dvwa-sqli-lab`.**

Validation recorded on 2026-12-28:
- Live DVWA assessment completed against the fixed local SQLi endpoint.
- Baseline: HTTP 200, 1 result row; boolean true: HTTP 200, 1 result row; boolean false: HTTP 200, 0 result rows.
- SWARM persisted a High-severity SQL injection finding with 95% detector confidence. The user verified the exact finding record in `security_findings`.
- Full project test suite: 167 passed; `python -m pip check`: no broken requirements.
- The session cookie was used in memory only and was not persisted.

**Detection limitation:** the current DVWA-only adapter estimates result rows by counting the literal `First name:` marker in the response body. This heuristic is validated against the configured DVWA Low-security page only; it is not a general HTML result parser and must not be reused as a generic SQLi detection strategy. Keep this adapter as a narrow integration/regression test while broader SQLi techniques receive dedicated response-analysis implementations. A subsequent CLI hardening change validates the fixed target and authorization-note length before prompting for the session cookie; two regression tests cover this preflight behavior and are pending rerun in Kali Linux.

- Adds a separate local-lab scope that accepts only `http://127.0.0.1/dvwa`, TCP port 80, and the fixed `/dvwa/vulnerabilities/sqli/` endpoint. DNS names, other loopback addresses, LAN/private addresses, other ports, and other paths are rejected.
- Hardens the general public-target scope to reject private, loopback, reserved, unspecified, and multicast IP literals. Public DNS answers continue to be checked and pinned before connecting.
- Uses only GET requests with the `id` and `Submit` query parameters. The test sends one baseline value, one boolean-true condition, and one boolean-false condition, with a 500 ms pause between requests.
- The detector confirms SQL injection only when the baseline and true-condition result-row counts match and the false-condition request returns no rows. It does not enumerate or extract database contents.
- Requires a logged-in DVWA session cookie supplied interactively. Only `PHPSESSID` and `security=low` are accepted. The cookie is held in memory for the assessment and is not written to logs or the database.
- Persists authorization, three HTTP observation records, and a finding with bounded evidence metadata (test labels, response hashes, sizes, timings, and result-row counts). Raw response bodies and cookies are not persisted.
- Adds Alembic revision `0003_security_findings`.
- This is a fixed DVWA lab verification path, not a general SQL injection scanner. No POST, time-based, error-based, UNION, stacked-query, or arbitrary endpoint testing is implemented.

Run after syncing the feature branch and installing the editable package:

```bash
git fetch origin
git switch feature/dvwa-sqli-lab
git pull --ff-only origin feature/dvwa-sqli-lab
python -m pip install -e ".[dev]"
python -m pytest -v
python -m pip check
```

Log in to DVWA in the browser, confirm the security level is Low, then open browser developer tools and copy only the `PHPSESSID` and `security` cookie values for `127.0.0.1`. Run:

```bash
swarm-dvwa-sqli \
  --target "http://127.0.0.1/dvwa" \
  --authorization-note "Owned local DVWA instance for controlled SQL injection testing" \
  --i-am-authorized
```

The cookie prompt is hidden. Do not paste the cookie into a shell command or commit it to a file. The command will refuse any target other than the fixed local DVWA scope.

## Product module direction

SWARM will expose separate assessment modules over shared Core services:

1. **SQL Injection Engine (first priority):** independently implemented, SQLMap-like SQL injection assessment. The long-term direction includes boolean-, error-, time-, and UNION-based techniques, DBMS identification, dialect-aware adapters, parameter discovery, and reproducible verification. Each technique and DBMS capability must be implemented and regression-tested before being advertised as supported. The current DVWA adapter is only a fixed local integration test, not a general SQLi engine.
2. **Web Vulnerability Scanner (separate module):** broader authorized web application assessment from a supplied target. It will use passive discovery and controlled crawling to inventory pages, endpoints, forms, parameters, JavaScript references, and APIs, then run category-specific vulnerability checks. It must not become a monolithic scanner or bypass the SQLi engine's specialized verification.

Both modules share project/target management, authorization, centralized scope enforcement, orchestration, HTTP transport, evidence, findings, and reporting. A discovered SQLi candidate may be handed from the web scanner to the SQLi engine, but every active request remains subject to the same authorization and scope checks. The web scanner is a future module and is not implemented by Milestone 9.

## Not implemented yet

- GUI project/target/authorization management.
- Background worker process, supervisor, IPC, cancellation, and job queue.
- Active crawling.
- HTTP methods beyond the single GET lab probe.
- General-purpose evidence management and reporting.
- General-purpose SQL injection detection beyond the fixed DVWA lab check.
- Windows packaging and cross-platform validation (deferred; current development is Linux/Kali-first).

Do not treat a planned feature as supported until implementation and tests verify it.

## Development commands

```bash
python -m swarm
python -m pytest -v
python -m pip check
```

Use SWARM only against systems for which explicit authorization has been obtained.
