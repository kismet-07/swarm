# SWARM

SWARM is an independent modular desktop platform for authorized web application, API, and database security assessments.

> **Current status:** The redesigned GUI includes a separate local-DVWA SQLi workspace connected to the existing boolean-based detector. It displays each exact payload, endpoint, HTTP method, parameter, response status, duration, and result-row count as tests run. Core persists the exact payload and per-request metadata in finding evidence; session cookies are passed to the worker through a one-shot local IPC pipe and are not persisted. This SQLi adapter is deliberately restricted to the fixed loopback DVWA target and is not yet a general bug bounty SQLi engine. The separate website Scanner remains a bounded GET crawler whose active checks currently cover missing HTTP security headers only. The new GUI integration and tests are pending user validation in Kali Linux.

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
- The general website Scanner does not implicitly run SQL injection checks. The dedicated Local DVWA SQL Injection Lab requires an explicit authorization assertion and note, and accepts a masked session-cookie field. The cookie is transferred to the spawned worker through a one-shot local pipe, is not logged, and is not persisted.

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


### Legacy local-lab adapter

The repository retains the narrowly scoped DVWA boolean-SQLi adapter as a regression fixture for the original live-lab milestone. It is not exposed in the redesigned GUI and is not the general-purpose Scanner or SQL Injection engine. It still requires a local DVWA session cookie when invoked through its legacy CLI. Do not use it as a substitute for the planned general website assessment workflow.

### Milestone 10: Scanner and Findings GUI refactor

**Status: Implemented on `feature/gui-first-assessment`; pending user validation in Kali Linux.**

- Window title: **Security Workflow and Assessment Research Management**.
- Sidebar branding displays **SWARM** only.
- Replaces **SQLi Lab** with **Scanner**.
- Removes the visible DVWA-specific authorization form and DVWA cookie input. The general Scanner separately provides an optional session-cookie field for authenticated same-origin crawling.
- Scanner target input is labeled **Authorized Target**, with the **SWARM IT** action placed at the right end of the same row.
- The Scanner activity panel occupies the main workspace and displays each full in-scope request URL immediately before its GET request, then updates that row with the returned HTTP status. The progress indicator and scan status are grouped in a bottom footer.
- The general Scanner includes an optional masked **Session Cookie** field with a Show/Hide control. A validated Cookie header is passed to the spawned worker over a one-shot local pipe, applied to same-origin in-scope GET requests, and cleared from the GUI immediately after handoff. It is not written to SQLite, worker events, findings, or logs. Cookies are never sent to a different origin because every request is restricted to the exact authorized scheme, host, port, and path prefix.
- Connects the Scanner action to a spawned, network-only worker. The Core GUI process owns database writes and validates worker results before persistence.
- Performs bounded same-origin, same-port, path-prefix GET crawling (maximum 25 pages, depth 2, bounded links and response bodies), with DNS pinning and TLS verification. Redirects are manually revalidated and only same-scope destinations are queued; forms are not submitted, and query values are not replayed.
- Reports actual page progress and completion state in the footer progress bar. Persists HTTP observation metadata and findings through the Core process.
- Initial active detection coverage is limited to missing HTTP security headers (CSP, HSTS on HTTPS, X-Content-Type-Options, Referrer-Policy, Permissions-Policy). This is not yet a comprehensive vulnerability scanner and does not currently test SQL injection, XSS, authentication, authorization, or business logic.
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

1. **SQL Injection Engine (first priority):** independently implemented, SQLMap-like SQL injection assessment. The long-term direction includes boolean-, error-, time-, and UNION-based techniques, DBMS identification, dialect-aware adapters, parameter discovery, and reproducible verification. Each technique and DBMS capability must be implemented and regression-tested before being advertised as supported. The current DVWA adapter is only a fixed local integration test, not a general SQLi engine.
2. **Web Vulnerability Scanner (separate module):** broader authorized web application assessment from a supplied target. It will use passive discovery and controlled crawling to inventory pages, endpoints, forms, parameters, JavaScript references, and APIs, then run category-specific vulnerability checks. It must not become a monolithic scanner or bypass the SQLi engine's specialized verification.

Both modules share project/target management, authorization, centralized scope enforcement, orchestration, HTTP transport, evidence, findings, and reporting. A discovered SQLi candidate may be handed from the web scanner to the SQLi engine, but every active request remains subject to the same authorization and scope checks. The web scanner is a future module and is not implemented by Milestone 9.

## Not implemented yet

- GUI project/target/authorization management.
- Generic worker supervisor, versioned/authenticated IPC, cancellation, and job queue.
- Comprehensive web vulnerability coverage and specialized SQLi/XSS verification.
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


### SQL Injection Lab UI and payload evidence (current feature branch)

- The Scanner page exposes a separate **SQL INJECTION LAB (LOCAL DVWA)** action. It does not change the behavior of the general website crawler.
- Current adapter scope is fixed to `http://127.0.0.1/dvwa` and `/dvwa/vulnerabilities/sqli/`; it sends only three GET checks to query parameter `id`: baseline `1`, boolean true `1' AND '1'='1`, and boolean false `1' AND '1'='2`.
- The UI displays the test name, exact payload, endpoint, method, parameter/location, HTTP status, duration, response byte count, observed result-row count, and response SHA-256 digest. A payload is shown as pending before the request; completed response metadata fills the same row, including non-200 response status when received.
- Finding evidence stores the exact payload, endpoint path, method, parameter and location, request URL, response status, duration, response byte count, SHA-256 digest, result-row count, and observation record ID. The Findings context menu includes **View Evidence** so these details remain inspectable after the assessment dialog closes. Session cookies and response bodies are not stored.
- Core validates the payload against the fixed test-case allowlist before persistence. Worker result metadata is validated again in Core.
- The session cookie field is masked. The cookie is sent to the spawned worker through a one-shot local IPC pipe and is not placed in the database or application logs.
- This is a controlled local-lab integration only. It does not yet test arbitrary bug bounty endpoints, POST/body parameters, authenticated public targets, or other SQLi techniques. The current response marker counter is a narrow DVWA Low heuristic, not a general-purpose SQLi response-differential engine.
- Validation is pending in the user's Kali environment. No test-pass claim is made until the user runs the updated branch.
