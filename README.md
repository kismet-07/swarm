# SWARM

SWARM is an independent modular desktop platform for authorized web application, API, and database security assessments.

> **Current status:** SWARM's general website Scanner now performs bounded same-origin discovery across deeper HTML routes, GET forms, static JavaScript endpoint references, robots.txt, and sitemap documents. It supports an optional visible session-cookie field and uses DNS-pinned requests with strict host/port/path scope enforcement. Findings are paginated to keep the GUI responsive. Current active vulnerability detection remains limited to HTTP security-header checks; broad route discovery is not yet equivalent to SQLi, XSS, access-control, or business-logic testing. The dedicated SQLi assessment currently supports repeatable GET boolean-differential checks and baseline-correlated database error-signal probes. Error-based results are candidates requiring independent verification; POST assessment, broader DBMS-specific techniques, enumeration, and extraction remain in development.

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
- The general Scanner accepts an optional visible session-cookie header and passes it to its worker through a one-shot local pipe. Cookies are not persisted or logged.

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


### Milestone 10: Scanner and Findings GUI refactor

**Status: Implemented on `feature/gui-first-assessment`; pending user validation in Kali Linux.**

- Window title: **Security Workflow and Assessment Research Management**.
- Sidebar branding displays **SWARM** only.
- Replaces **SQLi Lab** with **Scanner**.
- Provides an optional visible session-cookie field for authenticated same-origin crawling.
- Scanner target input is labeled **Authorized Target**, with the **SWARM IT** action placed at the right end of the same row.
- The Scanner activity panel occupies the main workspace and displays each full in-scope request URL immediately before its GET request, then updates that row with the returned HTTP status. The progress indicator and scan status are grouped in a bottom footer.
- The general Scanner includes an optional **Session Cookie** field displayed as plain text. A validated Cookie header is passed to the spawned worker over a one-shot local pipe, applied only to in-scope same-origin requests, and cleared from the GUI immediately after handoff. It is not written to SQLite, worker events, findings, or logs.
- Connects the Scanner action to a spawned, network-only worker. The Core GUI process owns database writes and validates worker results before persistence.
- Performs bounded same-origin, same-port, path-prefix GET discovery (maximum 250 requests, depth 5, up to 1,000 links per page and 5,000 queued URLs), with DNS pinning and TLS verification. It discovers HTML links, GET form actions, static JavaScript endpoints, robots.txt sitemap declarations, and sitemap locations. POST forms are discovered as a future test surface but are never submitted by the discovery crawler. Query-bearing GET links remain intact as endpoint candidates.
- Streams discovered endpoint candidates to the activity panel, including non-GET form and JavaScript endpoints with parameter names. Non-GET endpoints are displayed but never submitted by the discovery worker. GET links and query-bearing routes are crawled within scope.
- Findings loads 40 records per page using scalar-column queries and stable timestamp/ID ordering. It avoids loading ORM entities and rendering the entire finding history into Qt widgets at once.
- Reports actual page progress and completion state in the footer progress bar. Persists HTTP observation metadata and findings through the Core process.
- Current active detection coverage is limited to missing HTTP security headers (CSP, HSTS on HTTPS, X-Content-Type-Options, Referrer-Policy, Permissions-Policy). Discovery coverage is broader, but the scanner does not yet test SQL injection, XSS, authentication, authorization, or business logic.
- Findings displays a **Full URL** column and supports a right-click context menu: Copy URL, Mark as False Positive, Send to SQL Injection, and Send to XSS. The URL retains the recorded query string for exact manual reproduction.
- Adds **Clear Findings**, which requires confirmation and permanently deletes all finding records while retaining projects, targets, and observations.
- Adds Dashboard **Clear**, which requires confirmation and deletes every application data table (projects, targets, authorizations, findings, HTTP observations, and discovery inventory) in one transaction. Alembic migration history and the database schema are retained.
- While a scan is active, the action changes to **CANCEL**. A Yes/No confirmation defaults to No. Yes terminates the worker and removes the empty project/target/authorization records created for that scan; No leaves the scan running.
- Adds finding lifecycle status and a sidebar count for findings with status `new`.
- SQL Injection and XSS open as dedicated assessment workspaces populated with the selected finding context, following the Burp-style handoff model. They are not permanent sidebar entries.
- Adds Alembic revision `0004_finding_status`; existing findings receive status `new`.
- The visible authorization form is removed. Internal authorization records remain in the data model for auditability and to preserve the finding-to-authorization relationship.

**Implementation boundary:** the first active Scanner worker is now connected, but its detection coverage is deliberately narrow and requires user validation in Kali. It currently performs GET crawling and HTTP security-header checks only; it does not generate or send SQLi/XSS payloads. Therefore, payload logging and payload-based vulnerability evidence will be supplied by the specialized SQL Injection/XSS engines when those engines are implemented. The current header checks are hardening observations, not proof of exploitable vulnerabilities.

## Product module direction

SWARM will expose separate assessment modules over shared Core services:

1. **SQL Injection Engine (first priority):** independently implemented, SQLMap-like SQL injection assessment. The long-term direction includes boolean-, error-, time-, and UNION-based techniques, DBMS identification, dialect-aware adapters, parameter discovery, and reproducible verification. Each technique and DBMS capability must be implemented and regression-tested before being advertised as supported. The SQLi engine is independently implemented and must not depend on a demonstration application.
2. **Web Vulnerability Scanner (separate module):** broader authorized web application assessment from a supplied target. It will use passive discovery and controlled crawling to inventory pages, endpoints, forms, parameters, JavaScript references, and APIs, then run category-specific vulnerability checks. It must not become a monolithic scanner or bypass the SQLi engine's specialized verification.

Both modules share project/target management, authorization, centralized scope enforcement, orchestration, HTTP transport, evidence, findings, and reporting. A discovered SQLi candidate may be handed from the web scanner to the SQLi engine, but every active request remains subject to the same authorization and scope checks. The web scanner is a future module and is not implemented by Milestone 9.

## Active GET SQLi implementation status

The first active slice now performs a bounded boolean-based differential check
against numeric parameter values present in an actually crawled GET URL. It
sends one true/false pair twice (four additional requests per parameter), uses
the already-collected response as baseline, requires stable status codes and
repeatable normalized response hashes, and stores only parameter names,
endpoint paths, status codes, and response digests. It skips non-numeric values
and parameter names that appear to contain credentials, secrets, tokens,
session identifiers, or CSRF values. The scan-wide cap is 20 active SQLi
requests across at most five parameters. POST forms and form-only GET
parameters are not actively submitted or tested.

This is not yet a broad SQLi engine: string-context probes, DBMS-specific
error-based verification, time-based testing, and richer response normalization
remain future work. A passive database error by itself remains
awaiting_verification; only the repeatable boolean differential is persisted
as confirmed.

## Next SQL Injection milestone: active GET assessment

**Current implementation boundary:** GET and POST parameter discovery is implemented. Passive database-error triage can raise an unconfirmed signal, but it does not actively test parameters. POST forms are discovered and inventoried only; no POST form is submitted and no POST SQLi test is performed in this milestone.

**Immediate scope: GET parameters only.** The next SQLi implementation must operate on GET query parameters discovered by the Scanner and must remain within the existing explicit target authorization and scope. Do not expand this milestone to POST, cookies, headers, JSON bodies, or other injection locations.

Implementation sequence:

1. Select eligible discovered GET query parameters and construct bounded requests while preserving unrelated query parameters.
2. Capture a baseline response before sending test variants.
3. Implement controlled boolean-based differential checks, using paired true/false conditions and repeatability checks. Compare response status and normalized response content; do not confirm SQLi from a single response difference.
4. Implement error-based verification using recognized DBMS-specific error signatures. A database error alone is an unconfirmed signal, not a confirmed vulnerability.
5. Capture reproducible evidence: HTTP method, parameter name, technique, sanitized request identity, baseline/test response status, response digests, comparison metrics, and verification outcome. Never persist parameter values, passwords, CSRF tokens, or session cookies in evidence.
6. Keep discovered candidates, unconfirmed signals, and confirmed SQLi findings as distinct states. Only reproducible verification may create a confirmed finding.
7. Enforce hard caps for requests per endpoint/parameter, total SQLi requests, response bytes, timeout, and concurrency. Revalidate authorization and scope before every active request. Never follow an out-of-scope redirect.

The initial active implementation is GET-only and must not submit discovered POST forms.

## Planned POST form workflow (later milestone)

POST form discovery must eventually become visible in Findings as a grouped **POST Form · Candidate**, rather than appearing only in Scan Activity or as unrelated individual parameter rows. Selecting the candidate should open a dedicated request workspace from Findings, not a permanent sidebar menu.

Planned workflow:

1. Discover a POST form and record its source page, action URL, method, content type, and named field metadata.
2. Show the form as a reviewable candidate in Findings, separate from confirmed vulnerabilities.
3. Build a redacted request template without automatically submitting the form.
4. Open a dedicated Request Editor / Repeater workspace. Support editable method, URL, headers, and body; manual send/resend; response status, headers, and body; request history; and copy request/response.
5. Handle session cookies and dynamic CSRF tokens safely. Do not persist raw credentials, cookie values, or secret field values in ordinary history/evidence. Allow refresh/rebuild when tokens expire.
6. Add the **Send to SQL Injection** action only when the SQLi engine supports the selected request method and body encoding. POST SQLi assessment is explicitly out of scope for the immediate GET milestone.
7. Keep form discovery, request construction, Repeater, SQLi assessment, and Findings persistence as separate components sharing centralized authorization, scope enforcement, transport, and evidence handling.

Future form/request support must account for multiple and duplicate forms, redirects, URL-encoded and multipart bodies, file uploads, JSON APIs, expired sessions, CSRF rotation, and out-of-scope redirects. A form candidate is not evidence of a vulnerability.

## Not implemented yet

- GUI project/target/authorization management.
- Generic worker supervisor, versioned/authenticated IPC, cancellation, and job queue.
- Active SQL injection verification (the immediate next milestone is GET-only; POST testing is deferred).
- Comprehensive web vulnerability coverage and specialized XSS verification.
- HTTP methods beyond the single GET lab probe.
- General-purpose evidence management and reporting.
- General-purpose SQL injection detection and verification techniques.
- Windows packaging and cross-platform validation (deferred; current development is Linux/Kali-first).

Do not treat a planned feature as supported until implementation and tests verify it.

## Development commands

```bash
python -m swarm
python -m pytest -v
python -m pip check
```

Use SWARM only against systems for which explicit authorization has been obtained.



## Native SQLi engine: current implementation

The dedicated SQL Injection assessment worker now uses SWARM's independent SQLi engine and the shared scope-validated HTTP transport. It does not invoke the site crawler during a selected-parameter assessment.

Implemented in this milestone:
- Parameter-context classification for numeric, single-quoted, double-quoted, unquoted-token, and other printable GET values.
- Boolean differential variants with DBMS comment syntax for MySQL, PostgreSQL, SQL Server, Oracle, SQLite, and Db2 where applicable.
- DBMS-specific error recognition correlated against baseline responses; errors remain candidates unless independently confirmed.
- Time-based blind probes for MySQL, PostgreSQL, SQL Server, and Oracle. Two control timings and two delay timings are compared; a 1.5-second minimum differential is required.
- UNION column-count probing is bounded to five columns and uses a unique SWARM canary. It does not select application tables or records.
- DBMS fingerprinting from recognized response signatures, plus metadata-only version-banner and current-database-name checks for supported DBMS profiles.
- Technique progress and payload evidence are routed to the SQLi activity view. Raw payloads are not persisted in findings.
- Findings evidence is validated by the GUI before persistence. Cookies and original parameter values are not included in evidence.

Important implementation limits:
- Active assessment currently supports observed GET query parameters only. POST bodies, JSON bodies, headers, and cookies are inventoried or handled as session context, not injection locations.
- Timing support depends on a DBMS-specific delay primitive and a recognized DBMS fingerprint. Unknown DBMS targets do not receive time-delay probes.
- UNION testing confirms only when the unique canary is reflected; it does not enumerate tables, columns, users, or application records.
- Version enumeration is limited to a version/banner expression for the six active DBMS profiles. Unsupported or fingerprint-only DBMS profiles are not advertised as having active technique support.
- Stacked queries, out-of-band SQLi, second-order SQLi, and automated data extraction are not implemented.
- The current dedicated assessment is bounded per selected parameter. General crawler-wide SQLi triage remains narrower than the dedicated SQLi assessment.

Do not treat a planned feature as supported until implementation and tests verify it.
