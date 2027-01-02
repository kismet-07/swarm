# SWARM

SWARM (Security Workflow and Assessment Research Management) is an independent modular desktop platform for authorized web application, API, and database security assessments. The current development target is Linux/Kali Linux.

> **Repository status:** The desktop GUI, Findings workflow, same-origin crawler, two-phase Worker 1/Worker 2 scan lifecycle, and dedicated native SQL Injection Workbench are implemented. Worker 1 completes the authorized crawl and input inventory before Worker 2 begins bounded GET query and safe URL-encoded POST form checks; JSON/XML request-body discovery and active checks remain planned. The SQLi workbench remains operator-controlled and reports structured per-technique evidence, per-probe Activity progress, and an explicit final summary. Worker 2 scan activity correlates active GET probe and payload events with a monotonically increasing HTTP request ID; Boolean metadata probes also expose their verified TRUE_CLASS, FALSE_CLASS, or UNKNOWN_CLASS response classification. For confirmed MySQL UNION findings, the operator-triggered database explorer receives the persisted UNION column count from the finding and independently re-verifies that exact result shape in the worker before enumerating schemas, tables, and columns or performing bounded, explicitly selected column extraction. The assessment engine has bounded Boolean-blind current-database identification and metadata enumeration for MySQL and PostgreSQL. The operator-triggered Explorer reuses the verified, repeatable Boolean oracle and applies fresh-worker baselines, request budgets, cancellation, and result validation. PostgreSQL additionally supports explicitly selected, bounded Boolean-based row dumping (up to five rows and eight columns) with NULL, empty-string, UTF-8, and BYTEA preservation. MySQL's existing UNION-based dump path remains unchanged; Boolean-based MySQL row dumping is not yet verified. Error-based and time-based metadata extraction are not implemented. Time-based detection is not treated as a metadata extraction channel. Other advanced SQLi capabilities remain partial or planned. The broader advanced SQLi capabilities listed in the roadmap are **not implemented** until their checkboxes are completed and verified. Do not infer support from a planned item.

## Target Architecture — Product Baseline

This section is the product and engineering baseline for SWARM. Future implementation work must preserve these requirements. A feature must not be described as implemented until its code, persistence, UI behavior, and regression tests are present.

### Core operating model

SWARM runs a strict two-phase scan. Worker 1 first crawls the complete authorized scope and inventories reachable pages, endpoints, GET parameters, and POST form inputs. Discovered inputs are buffered in a bounded in-memory queue; Worker 2 performs no active vulnerability probes during this phase. Only after Worker 1 completes does Worker 2 start, prioritize the buffered inputs, and run bounded initial detection. The progress bar resets between phases. Findings appear as Worker 2 validates candidates, and scan completion waits for Worker 2 to finish.

```text
                         ┌─────────────────────────┐
                         │      User / GUI         │
                         │ Target, scope, session  │
                         └────────────┬────────────┘
                                      │
                         ┌────────────▼────────────┐
                         │ Central Scan Scheduler  │
                         │ bounded queues, dedupe, │
                         │ limits, cancellation    │
                         └────────────┬─────────────┘
                                      │
                 ┌──────────────────┐
                 │ Worker 1         │
                 │ Discovery/Crawler│
                 │ pages, routes,   │
                 │ forms, APIs,     │
                 │ parameters       │
                 └────────┬─────────┘
                          │
                 ┌────────▼─────────┐
                 │ Bounded discovery│
                 │ input queue      │
                 └────────┬─────────┘
                          │ stream discoveries
                 ┌────────▼─────────┐
                 │ Worker 2         │
                 │ Initial Detection│
                 │ passive + bounded│
                 │ active checks    │
                 └────────┬─────────┘
                                                  │
                                      ┌───────────▼───────────┐
                                      │ Live Candidate Queue  │
                                      │ Findings / Prioritize │
                                      └───────────┬───────────┘
                                                  │ user selects
                            ┌─────────────────────▼────────────────────┐
                            │ Specialized Verification Workbenches     │
                            │ SQLi · XSS · CSRF · CORS · Traversal ·   │
                            │ XXE · SSTI · Command Injection · SSRF ·  │
                            │ IDOR and future modules                   │
                            └─────────────────────┬────────────────────┘
                                                  │
                                      ┌───────────▼───────────┐
                                      │ Final Classification  │
                                      │ confirmed / false     │
                                      │ positive / inconclusive│
                                      └───────────────────────┘
```

### Worker responsibilities

**Worker 1 — Discovery and crawling**
- Crawl reachable, in-scope pages and endpoints continuously.
- Discover links, query parameters, forms, POST fields, API routes, JavaScript endpoint candidates, robots.txt and sitemap references.
- Record request/response metadata and provenance for each discovered item.
- Build a bounded, value-redacted input inventory for Worker 2. Do not start vulnerability probes during discovery.

**Worker 2 — Initial vulnerability detection**
- Wait until Worker 1 has completed the full crawl and input inventory; then consume prioritized GET parameters and eligible POST form fields from the bounded queue.
- Run applicable passive analysis and bounded, low-impact initial checks for supported vulnerability classes.
- Create a candidate only when there is a meaningful signal; discovery by itself is not a vulnerability.
- Attach evidence, affected endpoint/input, method/location, confidence and potential severity.
- Send each candidate to the live Findings prioritization view immediately as soon as Worker 2 identifies it.
- Do not label a candidate as confirmed solely from an initial signal.

**Central scheduler and persistence**
- Own bounded queues, worker lifecycle, per-target concurrency/rate limits, deduplication, retry policy, timeouts and cancellation.
- Enforce the same target scope and safe HTTP transport for every worker and verification engine.
- Workers perform network work; a central persistence layer owns database writes and transactions.
- A failure in one worker or one assessment must not discard other workers' completed results.
- Scan completion must account for queued and active detection/verification tasks; do not report fully complete while work remains.

### Detection severity and confidence policy

- Severity represents potential impact, not certainty. Confidence represents evidence strength; status represents workflow state.
- A repeatable active boolean or quote-induced database-error differential is an SQLi candidate with **HIGH potential severity**, even while its status remains **Awaiting Verification**. Confidence must reflect the strength of the differential and must not be used to lower severity.
- A passive database-error signature is a **LOW-severity triage/disclosure signal**, not proof that the selected parameter is injectable. It remains distinct in its title and evidence until active parameter influence is demonstrated.
- Worker 2 findings are candidates. The SQLi Workbench is reserved for explicit operator-triggered verification; Worker 2 must report only to the general Scan Activity and Findings workflow.

### POST form source/action context

- A POST finding records both the form's action endpoint and the source page that contained the form.
- The operator SQLi Workbench re-fetches the source page, finds the form by its action endpoint and selected field, and submits only bounded synthetic values.
- Safe ephemeral CSRF defaults may be used for that assessment session. Challenge/answer controls and original submitted values are not replayed or persisted.
- If the source page or matching form is no longer available, report a clear assessment error instead of silently treating the POST action URL as the form page.

### Findings and prioritization

The first/main page is the **live vulnerability prioritization workspace**. It shows Worker 2 candidates immediately as they are identified during the second phase. It must contain vulnerability candidates/findings only; discovered endpoints and parameter inventory are stored separately and never rendered as Findings rows. Sort by Critical, High, Medium, Low, then Info severity, and apply consistent severity color coding.

Each candidate should expose:
- Vulnerability type and concise title.
- Endpoint, HTTP method, parameter and input location.
- Potential severity, confidence and detection source.
- Current state: `detected`, `verifying`, `confirmed`, `false_positive`, or `inconclusive`.
- Evidence summary and timestamp.
- Action to open the matching top-menu verification workbench with the candidate context preloaded.

Keep discovered inputs separate from vulnerability candidates. A parameter found by the crawler is an inventory item, not a SQLi/XSS finding. Keep candidates separate from confirmed findings. Severity is based on demonstrated impact and evidence; an initial signal must not automatically become HIGH.

### Top vulnerability menus are verification workbenches

The top vulnerability menus are dedicated, specialized verification tools. They are not decorative shortcuts and must not be treated as independent generic scanners. Each workbench receives the selected candidate's endpoint, method, parameter/input location, request context and initial evidence. It then performs its own repeatable checks, records evidence, and returns a final classification.

Planned verification modules:
- **SQLi:** SQL injection verification and DBMS fingerprinting.
- **Database Enumeration (within SQLi):** database names, schemas, tables, columns and explicitly selected data extraction, only after SQLi is verified and the operator explicitly starts each operation.
- **XSS:** reflection/context analysis and execution verification.
- **CSRF:** token and request-origin validation.
- **CORS:** origin reflection, credential and policy validation.
- **Directory Traversal:** traversal verification.
- **XXE:** XML entity processing verification.
- **SSTI:** template expression evaluation verification.
- **Command Injection:** command execution verification.
- **SSRF:** server-side request behavior verification.
- **IDOR:** object-level authorization verification.

### SQLi workbench capability target

The SQLi workbench is intended to provide an independent, native assessment workflow with SQLmap/Havij-style capability concepts; it must not wrap or invoke SQLmap/Havij as its engine or copy their implementation/source.

Target capabilities, implemented incrementally and accurately marked in the feature status table:
- Boolean-based, error-based, UNION-based, time-based and inline injection assessment.
- Context and DBMS-specific syntax handling, response normalization and repeatability checks.
- DBMS fingerprinting and version identification.
- Explicit database/schema/table/column enumeration.
- Explicit, operator-selected and bounded data extraction.
- Per-technique evidence, reproducibility, cancellation and assessment history.

**Enumeration and extraction are never automatic side effects of detection.** They are separate operator-initiated actions after verification. Enforce row/byte/time limits, cancellation, sensitive-data handling, and audit records. Never claim a DBMS/version/schema/table/column or extracted value unless evidence supports it.

### Metadata channel states and safe request-body discovery

The SQLi assessment keeps injection confirmation and DBMS fingerprinting separate from metadata-channel availability. A confirmed Boolean, error, or time-based SQLi signal does not by itself establish that metadata can be extracted. The reporting/validation boundary is implemented in `src/swarm/engines/sql/metadata_channels.py`; it does not execute SQLi probes or retrieve database contents.

- Channel states: `not_tested`, `unsupported`, `verification_failed`, `available`, `extraction_inconclusive`, and `extraction_completed`.
- The SQLi assessment report now includes an `extraction_channels` list. A channel is available only with verification evidence, an independent non-reflected result, and at least one validated result. HTTP 200 or a DBMS fingerprint is insufficient.
- Time-based detection is excluded from metadata-channel selection. Available channels are ordered error-based, Boolean-based, then UNION-based.
- The module includes bounded JSON/XML body-field discovery that returns field paths only. It excludes sensitive field names, rejects XML DTD/entity declarations, and does not retain or return field values.
- JSON/XML discovery is a tested utility and is **not yet wired into Worker 2 active checks**. The MySQL Boolean metadata adapter and PostgreSQL Boolean metadata/dump adapter are implemented in the SQLi Explorer with repeatable assessment-derived oracles and bounded scalar extraction. Error-based and time-based metadata adapters remain **not implemented**.

### Engineering invariants

- SQLi Explorer controls use one authoritative eligibility gate. Persisted database names are historical display metadata only and never enable Get Databases. The exact selected finding must be successfully assessed in the current application session; starting a new scan, switching findings, or restarting/failing an assessment invalidates the relevant permission. Worker result handlers cannot independently enable buttons. Dump Data additionally requires a verified UNION channel or verified MySQL Boolean channel, completed column enumeration, and 1–100 selected columns; Boolean dumps are bounded to 10 rows and 256 encoded characters per row.

1. Worker 1 completes discovery before Worker 2 is allowed to start.
2. Worker 2 evaluates each eligible discovered endpoint/input, subject to documented limits; skipped items and reasons are visible.
3. Candidates appear on the main Findings/prioritization page immediately.
4. Candidate verification is delegated to the corresponding specialized workbench.
5. Only sufficient reproducible evidence can produce a confirmed vulnerability.
6. False positives and inconclusive assessments remain auditable and are not silently deleted.
7. Scope validation, DNS pinning, TLS verification, redirect policy and request limits apply to every worker and module.
8. Secrets, session cookies, raw credentials and sensitive payload values are not written to logs or ordinary finding metadata.
9. Bounded concurrency, deduplication, timeouts, retry ceilings and graceful cancellation are mandatory.
10. UI responsiveness and database integrity must be maintained under large scans.
11. The progress bar completes the discovery phase, resets, then reports vulnerability-check progress. Do not report overall completion until Worker 2 has finished.
12. README feature status must reflect actual implementation and tested behavior, not the target architecture.

### Implementation roadmap

**Phase A implementation note:** `swarm.core.orchestration.scheduler` remains a standalone scheduler foundation and is not yet the GUI scanner's lifecycle controller. The current scan process runs Worker 1 to completion, then starts a separate Worker 2 detection thread over the bounded collected input inventory. Worker 2 performs active verification on discovered GET query inputs only. POST input discovery remains available in Worker 1 and Findings, but Worker 2 POST checks and direct POST workbench assessments are explicitly deferred; no POST payloads are sent in this GET-focused build. GET detection starts with generic repeatable Boolean differential and DBMS error-signature checks without assuming MySQL; dialect-specific probes are enabled only when baseline or repeatable error evidence identifies a DBMS. Detection is bounded to 75 parameters / 3,600 HTTP requests per scan. JSON, header, and cookie injection checks remain outstanding. Scan Activity reports GET coverage, deferred POST input counts, and budget skips. The existing central scheduler is not yet wired into this process pipeline. Transport timeouts remain mandatory because Python threads cannot be force-killed.

- [~] **Phase A — Scheduler foundation (partial):** typed task contracts, bounded per-kind queues, deduplication, per-target concurrency, worker isolation, cooperative cancellation/deadlines, bounded retries, serialized result persistence, progress events, and outstanding-task accounting are implemented as a standalone core scheduler. GUI/scanner integration, hard termination of blocked third-party calls, and full lifecycle integration remain incomplete.
- [~] **Phase B — Sequential Worker 1 then Worker 2:** Worker 1 completes the crawl and collects GET baselines before Worker 2 starts. Current detection runs the native SQLi engine on up to 75 eligible GET inputs (3,600-request ceiling). GET begins with DBMS-neutral Boolean and error checks; supported dialect-specific time/stacked/metadata checks require DBMS evidence. Active POST checks cover safe synthetic URL-encoded form fields; JSON/XML request bodies and other input locations remain deferred. GET includes Boolean, error, time-based, UNION marker, inline scalar-expression, read-only stacked-constant, and metadata-only checks where the selected profile supports them. Scheduler lifecycle integration, broader input locations and full per-task persistence remain outstanding.
- [~] **Phase C — Live Findings prioritization (partial):** repeatable boolean SQLi candidates are validated and persisted into Findings as soon as Worker 2 emits them; the list contains vulnerability findings only, is severity sorted, and uses Awaiting Verification status for initial Worker 2 results. Final-result persistence deduplicates the same evidence. Discovered endpoint/parameter inventory remains stored separately.
- [ ] **Phase D — Verification handoff:** top-menu modules load the selected candidate context, run asynchronously, and return confirmed/false-positive/inconclusive outcomes.
- [~] **Phase E — SQLi verification expansion:** bounded MySQL metadata enumeration is integrated into the SQLi Workbench with explicit operator confirmation and confirmed-finding prerequisites. The database-list action enumerates information_schema.schemata without requiring DATABASE(); the operator selects a database before table enumeration. Automatic UNION shape discovery tests 1–20 columns, supported quoting contexts, and rendered result positions, suppressing original rows for first-row-only pages. Bounded operator-initiated extraction of explicitly selected columns (maximum 100 columns and 50 rows) is implemented. The GUI result validator matches the engine's 100-column and 64 KiB raw-field bounds. Operator acceptance: Mutillidae dumped all 10 selected columns with complete, non-duplicated values; FVGFL `news` (8 columns) and `content` (2 columns) both dumped successfully. PostgreSQL is supported through its separate adapter with bounded Boolean-blind catalog enumeration and selected-row dumping (maximum eight columns and five rows per operation, preserving NULL, empty text, Unicode, integers and BYTEA); automated isolated-lab verification covers these value classes. Key metadata, export, and remaining non-MySQL adapters remain open.
- [ ] **Phase F — Other specialized engines:** implement and test XSS, CSRF, CORS, traversal, XXE, SSTI, command injection, SSRF and IDOR verification.
- [ ] **Phase G — Reliability and scale:** crash isolation, recovery, audit history, load tests, false-positive controls, and large Findings/candidate queues.

## Status legend

- [x] Implemented in the repository (tests exist; user validation is noted separately where known).
- [ ] Not implemented yet.
- [~] Partially implemented or implemented with a stated limitation.

## Product scope at a glance

| Area | Current status | Boundary |
|---|---|---|
| Desktop application and GUI | [x] Implemented | PySide6 |
| SQLite persistence and Alembic migrations | [x] Implemented | Single-user desktop model; no native SQLite RLS |
| Passive discovery and imports | [x] Implemented | HTML, static JavaScript, robots/sitemaps, OpenAPI 3.0/3.1, HAR 1.2 |
| Canonical endpoint inventory | [x] Implemented | Candidate metadata only; no authorization is implied |
| Same-origin website crawler | [x] Implemented | Bounded GET crawling; scope/DNS/TLS safeguards |
| HTTP security-header checks | [x] Implemented | Narrow active check set |
| Dedicated SQLi Workbench | [x] Implemented | Resizable side-by-side Response and SQLi Assessment panes; Headers, Body, styled passive Preview; direct operator-entered GET/POST assessment without a prior crawl; Findings handoff |
| SQLi technique coverage | [~] GET and safe URL-encoded POST active checks plus evidence-selected DBMS profiles; JSON/XML/header/cookie injection locations deferred | GET: Boolean, error, time-based, UNION marker, inline scalar-expression, read-only stacked constant marker, version/database metadata where supported; other DBMS profiles remain partial |
| General-scan and Workbench POST form injection | [~] MySQL-focused coverage implemented | Worker 2 actively checks selected safe read-oriented URL-encoded form fields; non-selected synthetic fields and safe CSRF defaults are preserved; JSON/XML adapters remain planned |
| JSON/header/cookie injection locations | [ ] Not implemented | Cookie may be used as session context, not an injection point |
| Stacked, out-of-band, second-order SQLi | [ ] Not implemented | Roadmap |
| Schema/table/column enumeration | [~] GUI-integrated; UNION path validated, Boolean fallback under automated test and Kali validation | Explicit Workbench action; requires a matching completed assessment in the current session and either independently verified UNION shape or repeatable MySQL Boolean evidence; MySQL Boolean mode supports bounded metadata and selected-row extraction; metadata is bounded to 3,600 requests and data dumping to 32,000 requests, 10 rows, and 256 encoded characters per row |
| Application-record extraction | [~] Operator-selected, bounded | Explicit confirmation after metadata enumeration; maximum 100 columns and 50 rows; repeatable responses; no automatic record dump or background extraction |
| XSS and other vulnerability modules | [~] UI handoff/placeholders | Dedicated active verification is not yet implemented for all categories |
| Generic worker supervisor and versioned IPC | [ ] Not implemented | Current scanner/assessment workers are specialized |
| Reporting and export | [ ] Not implemented | Future milestone |
| Windows packaging | [ ] Deferred | Linux/Kali first |

## Implemented capabilities

### 1. Application, configuration, and persistence

- [x] PySide6 desktop application shell and `python -m swarm` entry point.
- [x] Typed Pydantic settings.
- [x] SQLAlchemy persistence with SQLite and Alembic migrations.
- [x] SQLite foreign-key enforcement, WAL mode, busy timeout, and controlled transaction ownership.
- [x] Core process owns database writes; network workers return bounded results for validation and persistence.
- [x] Existing database adoption checks expected schema structure rather than blindly stamping migration state.
- [x] Project/target relationships and persisted HTTP observations, findings, and discovery inventory.
- [x] Findings pagination using bounded page queries.
- [x] Finding status and false-positive workflow.
- [x] Clear Findings and application-data clear actions with confirmation.

**Database security note:** SQLite does not provide PostgreSQL-style row-level security (RLS) or SECURITY DEFINER functions. The current single-user desktop application relies on Core-controlled repository access, project/target relationships, validation, and SQLite constraints. If SWARM becomes a multi-user PostgreSQL service, add RLS policies, least-privilege roles, and narrowly scoped SECURITY DEFINER functions only where justified.

### 2. Authorization, scope, and HTTP transport

- [x] Exact-origin target scope with explicit host, scheme, port, and path handling.
- [x] Default-deny scope behavior; explicit exclusions override allow rules.
- [x] DNS validation and pinned-IP connections to avoid a second DNS lookup.
- [x] HTTPS hostname/SNI and certificate verification.
- [x] Crawler redirects are not followed automatically; POST verification follows at most one same-scope 301/302/303 redirect as GET, with scope revalidation.
- [x] Request timeout and response-size bounds.
- [x] Centralized scope-validated transport reused by active SQLi assessment.
- [x] Optional session-cookie context for scanner/Workbench requests; cookie values are not persisted in findings or ordinary logs.
- [~] Authorization and scope checks exist in the current workflow, but a generic supervisor that enforces them across every future worker and module remains future work.

### 3. Passive discovery and imports

- [x] HTML parser: links, form actions, methods, and parameter names/types; no JavaScript execution.
- [x] Static JavaScript endpoint extraction for supported literal `fetch`, Axios, and XMLHttpRequest patterns.
- [x] robots.txt parser for sitemap declarations and Allow/Disallow rules.
- [x] Sitemap XML urlset and sitemapindex parser with bounded input and XML hardening.
- [x] OpenAPI 3.0.x and 3.1.x JSON/YAML import, including operations, parameters, request media types, servers, and security metadata.
- [x] HAR 1.2 offline import with request metadata extraction and sensitive-value filtering.
- [x] Canonical passive inventory merges sources and retains provenance.
- [x] Inventory persistence with endpoint identity, parameter metadata, content types, and source metadata.
- [x] Imported URLs and API definitions remain untrusted candidates; they do not grant scope or authorization.

**Discovery limitations:** JavaScript parsing is heuristic, not a JavaScript interpreter. OpenAPI external/local references are not resolved. HAR files are not replayed. Discovery parsers do not themselves schedule network requests.

### 4. Scanner and Findings GUI

- [x] Scanner and Findings navigation.
- [x] Bounded same-origin/same-port/path-prefix GET crawler.
- [x] Discovers links, GET forms, static JavaScript endpoints, robots.txt sitemap declarations, and sitemap locations.
- [~] Displays discovered non-GET form/API candidates; Worker 2 submits only bounded read-oriented POST search/lookup forms with synthetic field values.
- [x] Optional visible session-cookie input passed to the worker through a one-shot local pipe.
- [x] Findings pagination and full-URL display.
- [x] Finding actions include copy URL, mark false positive, and handoff to assessment workspaces.
- [x] Scan cancellation and progress display in the current scanner workflow.
- [~] Active general-scanner vulnerability checks are limited to HTTP security-header observations. Discovery breadth is not the same as vulnerability coverage.
- [ ] General scanner-wide active SQLi/XSS testing across all discovered endpoints.
- [ ] Full Repeater/request-history workflow for arbitrary methods and bodies.

### 5. Dedicated SQL Injection Workbench — implemented

The SQLi Workbench is a separate selected-request assessment workflow. It does not rerun the general crawler when assessing a selected parameter.

- [x] Workbench request context: method, URL, selected parameter, and optional session-cookie header.
- [x] Active assessment of observed GET query parameters.
- [x] Parameter-context classification for numeric, single-quoted, double-quoted, unquoted-token, and other printable GET values.
- [x] Boolean-based differential testing with repeated true/false comparisons, DBMS-specific comment syntax, and an initial DBMS-specific integer-predicate family.
- [x] Error-signal checks correlated against the baseline response. Error signals are candidates and are not automatically treated as confirmed vulnerabilities.
- [x] Time-based blind checks for MySQL, PostgreSQL, Microsoft SQL Server, and Oracle when a supported DBMS profile is selected. Repeated controls and delay observations are used to reduce timing-noise false positives.
- [x] GET assessments report HTTP 403/406/429/503 probe interference as an inconclusive filtering/rate-limit condition; SWARM does not attempt to evade the control or interpret blocked probes as proof of safety.
- [x] UNION-based column-count probing bounded to twenty columns, using distinct per-column SWARM canaries, supported quoting contexts, and repeatable marker reflection. MySQL shape discovery suppresses the original row with a false predicate so first-row-only pages render the canary row instead of hiding it behind application data.
- [x] UNION and metadata marker extraction rejects SQL-error bodies and payload-only reflections, strips complete reflected input, and requires two matching metadata responses before reporting version, database, schema, table, column, or extracted values.
- [x] Structured SQLi assessment reports record endpoint, parameter, method, context, DBMS confidence, per-technique status and request counts, response status/size/duration characteristics, UNION width and visible columns, timing baseline/delay, error signatures, failure/skip reasons, total duration, and final confidence/severity.
- [x] SQLi Activity displays bounded per-probe progress (technique, probe number/control, HTTP status, response size, duration, outcome, and failure explanation) plus explicit per-technique and final-summary events so completion is unambiguous.
- [x] DBMS fingerprint profiles for MySQL, PostgreSQL, Microsoft SQL Server, Oracle, SQLite, and IBM Db2.
- [x] GET Worker 2 no longer assumes MySQL when the baseline has no DBMS evidence; it runs generic bounded checks first and enables dialect-specific probes only when passive or repeatable error evidence identifies a profile. Fingerprint confidence is `possible` for one explicit vendor-specific signature and `probable` for two or more distinct signatures. A single signature may select that vendor's bounded verification profile, but does not upgrade the fingerprint beyond `possible`; SQLi confirmation still requires independent active evidence.
- [x] Metadata-only version/banner and current-database-name checks for supported DBMS profiles.
- [x] Activity events for technique progress and payload evidence.
- [x] GUI-side validation of SQLi evidence before persistence.
- [x] Passive SQL error triage is only attributed to a parameter when the URL contains exactly one query parameter; multi-parameter responses are not falsely attributed to every input.
- [x] Deduplicate identical SQLi signals within one persisted scan result.
- [x] Require two distinct same-vendor DBMS error signatures before enabling dialect-specific GET payload families.
- [x] Reject UNION marker matches when the complete submitted SQL fragment is reflected in the response; a marker-only result is still a candidate and requires lab validation.
- [x] Findings do not persist raw payload values or original parameter values.
- [x] Request budgets and the shared scope-validated transport constrain active requests.

**Current SQLi limitations:**

- Active injection locations currently include GET query parameters and selected read-oriented URL-encoded POST form fields. MySQL is the first profile with a shared expanded technique suite across both methods.
- SQLmap-compatible --level and --risk controls are not implemented. The current 75-input / 3,600-request cap is SWARM's own bounded scan budget, not level=1 or risk=1. Worker 2 also has a five-minute execution ceiling to prevent indefinite scans.
- Scan Activity displays the generated SQL fragment for each probe. The original parameter value is represented as `<input>` rather than copied into activity history; credentials, session cookies, CSRF tokens and raw request values remain excluded from persisted evidence.
- The Workbench cookie field supplies session context; it does not mean cookie values are actively fuzzed.
- POST form checks are limited to eligible read-oriented forms and use synthetic values plus safe ephemeral form defaults. JSON/XML bodies, custom headers, and cookie parameters are not yet active injection locations. POST Boolean confirmation compares repeatable true and false response classes directly; it does not require the successful true condition to match the unauthenticated baseline, which is important for login forms such as Mutillidae's username/password handler. MySQL POST also includes explicit comment-terminated Boolean variants for trailing login predicates.
- UNION testing during assessment confirms a reflected canary; it does not retrieve application records. Application data extraction is a separate, explicitly confirmed operator action in the database explorer. MySQL UNION dumps are limited to 100 selected columns and 50 rows with repeatable responses; PostgreSQL Boolean dumps are limited to eight selected columns and five rows.
- Automatic assessment metadata is limited to version/banner and current database name for supported profiles. Schema, table, and column enumeration is an operator-triggered MySQL Explorer action available after a matching current-session assessment confirms either a verified UNION result shape or a repeatable Boolean metadata channel.
- Metadata extraction is channel-aware rather than treating UNION as the only possible SQLi channel. The GET assessment includes bounded MySQL Boolean-blind current-database identification and MySQL XPATH error-based current-database identification. The Explorer independently rechecks the selected channel before returning a database name. Error-based mode returns only the current database identifier; it does not enable table/column enumeration or data dumping. Boolean mode supports bounded metadata and explicitly selected data extraction: MySQL is limited to 10 rows, 256 encoded characters per row and 32,000 requests; PostgreSQL is limited to five rows, eight selected columns, 1,024 encoded token characters per cell and 7,000 requests. When the DBMS fingerprint is unknown, a separate Boolean-only profile probe tests MySQL, PostgreSQL, SQL Server, and Oracle current-database expressions; it returns only a verified current database name and does not enable table/column enumeration. Error-based and time-based schema/table/column metadata adapters remain open work; time-based detection alone is not treated as metadata extraction evidence.
- Only a read-only constant-SELECT stacked-query capability marker is implemented for MySQL. Data-changing stacked queries, out-of-band SQLi, and second-order SQLi are not implemented.
- The general crawler's SQLi triage remains narrower than the dedicated Workbench.
- Automated background extraction is not implemented; there is no automatic data dump.

## Development phases

The following three phases consolidate the detailed milestones below. They are the active delivery sequence; a phase is complete only when its code, automated tests, and Kali GUI validation are complete.

| Phase | Scope | Status |
|---|---|---|
| **Phase 1 — Injection coverage and DBMS syntax** | URL-encoded POST, JSON/XML, selected custom headers and cookie parameters; context-aware encoding; broader DBMS syntax/payload families; evidence validation | [~] In progress — MySQL GET and URL-encoded POST technique suite implemented; JSON/XML/header/cookie injection adapters remain open; other DBMS profiles need equivalent depth |
| **Phase 2 — Advanced SQLi techniques** | Carefully controlled stacked-query assessment, second-order and out-of-band assessment; stronger timing and blind inference | [~] Partial — read-only MySQL stacked constant-marker check exists; higher-impact techniques remain unimplemented |
| **Phase 3 — Database enumeration and controlled extraction** | Schema/database, table, column and key metadata; explicit bounded application-record extraction | [~] Partial — MySQL schema/table/column enumeration and bounded explicitly selected extraction are implemented for confirmed UNION findings; key metadata, restricted-user handling, export, and non-MySQL adapters remain open |

### Phase 1 delivery checklist

- [x] Keep existing GET query parameter testing as the regression baseline.
- [x] Add bounded DBMS-specific boolean predicate families for MySQL, PostgreSQL, Microsoft SQL Server, Oracle, SQLite, and IBM Db2.
- [x] Add MySQL GET and URL-encoded POST coverage for Boolean, error, time-based, UNION-marker, inline scalar-expression, read-only stacked constant-marker, and metadata-only version/database checks.
- [x] Route Worker 2 and the operator SQLi Workbench through the shared MySQL-focused assessment engine; keep Worker 2 in the background and the Workbench operator-triggered.
- [x] Raise the bounded initial-detection request budget to 3,600 requests across at most 75 prioritized eligible inputs.
- [~] Selected URL-encoded POST form parameter injection for bounded read-oriented forms; JSON/XML body adapters, broader form coverage and location-specific controls remain open.
- [ ] JSON scalar property injection, including bounded nested paths.
- [ ] Selected custom header injection with transport/framing headers excluded.
- [ ] Cookie parameter injection, distinct from the session cookie used for authentication.
- [ ] Preserve duplicate parameter names, ordering, encodings, and content type.
- [ ] Apply location-specific context classification and sensitive-name exclusions.
- [ ] Add per-location request budgets and repeatable true/false evidence.
- [ ] Add positive/negative regression fixtures for every supported request location and DBMS dialect.
- [ ] Add SQLi evidence viewer with baseline/true/false/error observations.

## End-to-end roadmap: from current state to completion

The checklist below is the implementation plan. Items remain unchecked until code, regression tests, and GUI validation demonstrate the capability. Work should proceed in order because later phases depend on earlier request/session and evidence infrastructure.

### Milestone A — Stabilize the current baseline

- [x] Dedicated native SQLi engine integrated with the SQLi assessment worker.
- [x] Boolean-differential technique.
- [x] Baseline-correlated error-signal technique.
- [x] Time-based technique for supported DBMS profiles.
- [~] Bounded UNION marker technique; reflected full-payload echoes are rejected, but Kali validation against representative vulnerable and non-vulnerable applications remains required.
- [x] DBMS fingerprinting and limited metadata checks.
- [x] SQLi evidence validation and persistence.
- [ ] User completes Kali validation of the latest SQLi Workbench build.
- [ ] Add/verify integration fixtures for representative vulnerable and non-vulnerable responses across supported DBMS profiles.
- [ ] Verify cancellation, request-budget exhaustion, timeouts, and worker failure behavior in the GUI.
- [ ] Record a tagged baseline release after user acceptance.

### Scanner persistence and repeated-scan integrity

- [x] Keep HTTP response status codes separate from security-finding lifecycle status during result persistence.
- [x] Resolve duplicate SQLi evidence against each finding's own evidence document, not a loop variable left over from the last validated finding.
- [x] Regression-test repeated persistence of a passive database-error candidate: the finding remains a single LOW candidate in `awaiting_verification` and the transaction commits.
- [x] Preserve operator-confirmed and false-positive dispositions when duplicate detector evidence is refreshed.

### Strict two-phase scan lifecycle
- [x] Refresh the `ck_security_finding_status` constraint in migration `0005` for databases that applied an earlier development version of migration `0004`; preserve existing findings and allow the documented `awaiting_verification` lifecycle state.
- [x] Stream generated SQL fragments as Worker 2 emits them instead of buffering payload messages until detection completes; original input values remain represented as `<input>`. The GUI processes a bounded event batch per timer tick so worker output does not monopolize navigation and painting.
- [x] GUI event polling is limited to 25 events per 100 ms tick, activity auto-scroll occurs once per batch, and activity widgets are bounded to 500 visible entries to keep the main window interactive during Worker 2.

- [x] Lifecycle regression test uses a real asynchronous thread with start-order instrumentation; a synchronous fake thread would deadlock because the worker consumes a stop sentinel queued after `start()` returns.


- [x] Worker 1 completes the full authorized crawl and GET/POST input inventory before Worker 2 starts any active vulnerability probes.
- [x] Worker 2 remains visibly in a waiting state throughout Worker 1 discovery; discovered inputs are buffered in a bounded queue only.
- [x] After Worker 1 completes, reset the progress bar and switch its label to "Checking for possible vulnerabilities..." for Worker 2.
- [x] Sort queued detection inputs by the existing input priority before checking them.
- [x] Label crawler requests and progress explicitly as Worker 1; keep Worker 2 probe activity in the general Scan Activity panel, never in the operator SQLi workbench.
- [x] Report progress for safety-budget-skipped inputs as well as checked and unsupported inputs.

### Scanner result and SQLi handoff hardening

- [x] Keep origin-wide security-header findings represented by an endpoint inside the authorized path prefix (for example, `/mutillidae/`), so result validation cannot reject an otherwise successful scan for an out-of-prefix root URL.
- [x] Preserve the HTTP method from SQLi finding evidence when opening the workbench; POST findings no longer get misclassified as GET.
- [x] POST SQLi assessment re-fetches the authorized form page, reconstructs only safe synthetic form fields, retains ephemeral CSRF defaults, and omits challenge/answer controls.
- [x] Sidebar navigation explicitly handles item clicks while a vulnerability workbench is active.
- [x] Response tabs include a styled passive visual Preview. Scripts, embedded content, remote links, and remote assets are not executed or loaded; safe structure and inline styles are retained, and form controls are displayed inertly.

### Milestone B — Request Editor and multi-step session workflow

This is the foundation for POST/JSON/header/cookie testing and second-order SQLi.

- [x] Request Editor controls are integrated into the SQLi Workbench and load selected finding context.
- [x] SQLi Workbench accepts a manually entered authorized GET/POST endpoint and parameter; a prior crawler run or Findings candidate is not required. Direct assessment creates an explicit authorization record after operator confirmation.
- [x] Editable method, URL, headers, and body fields.
- [x] Manual send/replay in a background Qt thread; no GUI-thread network I/O.
- [x] Response status, bounded headers, bounded text body, and sanitized visual HTML preview.
- [x] In-memory recent request history (metadata only; no body/cookie persistence).
- [x] Session-cookie context is handed to the request thread and cleared from the GUI after handoff.
- [~] Manual replay currently supports GET, POST, HEAD, and OPTIONS; GET/HEAD bodies are rejected.
- [~] Header validation blocks Host/framing/connection/Cookie overrides; cookies use the dedicated field.
- [ ] Copy request and response in a reproducible format.
- [ ] Preserve arbitrary content encodings and binary bodies.
- [ ] Multi-step session workflow and dynamic CSRF token refresh.
- [ ] Support CSRF token extraction/refresh workflows where the application flow makes this possible.
- [ ] Handle expired sessions and token rotation with clear, actionable errors.
- [ ] Correlate requests within a multi-step workflow and retain only the minimum sensitive state in memory.
- [ ] Add safe cancellation, per-request timeout, response-size cap, and request budget.
- [ ] Revalidate authorization and scope before every request and every redirect decision.
- [ ] Add tests for duplicate parameters, multiple forms, redirects, cookies, CSRF rotation, and malformed requests.

**Current acceptance boundary:** manual replay is available for one in-scope request at a time, with no automatic redirects, no database persistence of the response, bounded request/response sizes, and metadata-only in-memory history. Multi-step workflows, CSRF automation, copy-as-cURL, binary/multipart support, and complete request-history replay remain open.

### Milestone C — Active injection-location coverage

- [ ] URL query parameters (existing location; regression coverage maintained).
- [~] Selected read-oriented URL-encoded POST form parameters; broaden form coverage and verification.
- [ ] Multipart form fields (file upload contents excluded by default).
- [ ] JSON object properties, including nested objects and arrays with bounded traversal.
- [ ] Custom request headers, excluding transport/security-sensitive headers by default.
- [ ] Cookie parameters, distinct from the session cookie used to authenticate the request.
- [ ] Duplicate parameter names and parameter ordering preserved.
- [ ] Parameter location and content type displayed in findings/evidence.
- [ ] Context classification adapted to each location and encoding.
- [ ] Per-location request budgets and sensitive-field exclusions.
- [ ] Tests for encoding, escaping, duplicate keys, nested JSON, and content-type mismatches.

**Acceptance criteria:** the user can choose which discovered request location to assess; SWARM changes only the selected parameter and preserves the rest of the request.

### MySQL metadata enumeration implementation status

- [x] Add a separate engine entry point for operator-triggered MySQL metadata enumeration after verification.
- [x] Enumerate at most 50 visible schema names, 100 tables in the selected database, and 100 columns/types in a selected table.
- [x] Encode selected database/table identifiers as hex literals rather than interpolating identifier text into SQL.
- [x] Require two matching metadata responses for each query and reject payload-only reflection.
- [x] Require a repeatable UNION canary and discovered visible result column before metadata queries; do not require current DATABASE() to list available schemas.
- [x] Decode current database names from a hex-delimited result marker; reject reflected SQL syntax errors and malformed identifiers.
- [x] Prepend a false predicate before UNION metadata SELECTs so first-row-only pages render the metadata canary rather than the original row.
- [x] Reject SQL-error bodies and stripped reflected input when extracting canaries or metadata, and require two matching responses for each metadata query.
- [x] Query only MySQL `information_schema`; no application-table rows are selected unless the operator explicitly starts selected-column extraction.
- [x] Replace manual database/table/UNION-count fields with a click-driven database explorer tree and Get Databases / Get Tables / Get Columns actions.
- [x] Infer a repeatable UNION column count automatically within a fixed twenty-column probe ceiling and locate rendered result columns using distinct canaries.
- [x] Add explicit confirmation for database metadata enumeration and selected-column data extraction; keep Get Databases disabled until the exact selected finding has completed a successful SQLi assessment with confirmed active evidence. Persist the assessment result on that finding only; findings that share an endpoint/parameter must not inherit one another's database metadata or UNION evidence. After a matching assessment completes in the current workbench session, Get Databases and the schema/table/column actions are enabled only when the finding retains either a verified UNION shape or a repeatable MySQL Boolean extraction channel. The worker independently rechecks the Boolean response classes before extraction. Boolean MySQL mode can dump explicitly selected columns after column enumeration; it is limited to 10 rows and 256 encoded characters per row. UNION verification reuses the exact assessed quote style instead of rebuilding the payload with a default context.
- [x] Add a bounded Dump Data action for operator-selected columns (maximum 100 columns and 50 rows, repeatable responses).
- [x] Align GUI dump-result validation with the engine limits: accept up to 100 selected columns and large text/binary cells up to the engine's bounded 64 KiB raw-field limit; preserve the underlying validation reason in the activity error instead of collapsing it to the generic InvalidDumpResult label.
- [x] Restore the latest observed non-sensitive GET parameter value when handing a finding to the SQLi workbench.
- [x] Accept both four-probe and six-probe MySQL error evidence when the DBMS fingerprint is first established during the active probe sequence.
- [x] Add isolated worker execution, cancellation through the existing worker lifecycle, bounded metadata display, rich explorer probe progress, and request/duration completion reporting.
- [x] Regression-test a controlled local MariaDB/PHP fixture with a first-row-only page and a dual-query same-parameter page, plus the authorized MySQL `store` lab (`book.php` 7-column UNION metadata/explorer and `bookPerPub.php?pubid=6` dual-query limitation).
- [ ] Add metadata and dump export/persistence.
- [ ] Validate against Mutillidae and a second authorized MySQL lab on Kali.

### Milestone D — Database metadata enumeration

- [x] Extend metadata support beyond current database name and version with bounded schema/table/column enumeration.
- [x] Enumerate accessible database/schema names in `information_schema.schemata`.
- [x] Enumerate table names within the validated current database/schema.
- [x] Enumerate column names and data types for a selected table.
- [ ] Identify primary-key metadata where supported.
- [ ] Add DBMS-specific adapters and capability declarations.
- [ ] Handle permission-denied and unsupported metadata paths as explicit outcomes.
- [ ] Add pagination, cancellation, request budgets, and result caps.
- [ ] Store structured metadata and dump results separately from vulnerability findings.
- [ ] Add exportable metadata results with evidence provenance.
- [ ] Test supported DBMS versions and restricted database users.

**Acceptance criteria:** metadata results are reproducible, bounded, clearly associated with the injection point and DBMS confidence, and do not silently imply access to objects the database user cannot see.

### Milestone D.1 — PostgreSQL support (next active development milestone)

PostgreSQL is the next DBMS adapter to implement. The PostgreSQL lab previously referred to as `store` has demonstrated time-based SQLi detection in operator testing, but that does **not** establish PostgreSQL metadata enumeration or data extraction support. Do not infer PostgreSQL extraction readiness from detection success, and do not classify the PostgreSQL `store` lab as MySQL.

Implementation must extend the existing DBMS adapter architecture rather than adding PostgreSQL-specific branches throughout the MySQL engine or GUI. Reuse the shared assessment evidence model, worker lifecycle, session gating, request budgets, cancellation, result validation, and SQLi Explorer UI. Keep DBMS-specific syntax and extraction logic in a PostgreSQL adapter with explicit capability declarations.

- [ ] Add PostgreSQL-specific fingerprint evidence and profile selection; distinguish confirmed identification from possible fingerprints.
- [ ] Implement PostgreSQL UNION metadata extraction where a repeatably verified UNION channel and usable rendered result position exist.
- [ ] Implement PostgreSQL Boolean-blind metadata extraction only when repeatable true/false response classes are established.
- [ ] Implement PostgreSQL error-based metadata extraction only for validated, reproducible error channels.
- [ ] Implement PostgreSQL time-based extraction only after a repeatable timing oracle is established against fresh controls; detection-only timing evidence must not enable extraction.
- [ ] Enumerate accessible databases, schemas, tables, columns, and supported column metadata using PostgreSQL-specific catalog semantics.
- [ ] Add explicitly operator-triggered, bounded selected-column data extraction after metadata enumeration.
- [ ] Handle NULL, empty strings, duplicate values, large text, binary/encoded values, response reflection, template rendering, and row/field boundaries without silent truncation or fabricated results.
- [ ] Enforce per-operation request, response-size, row, byte, and time budgets, plus cancellation and partial-result reporting.
- [ ] Preserve exact finding, endpoint, parameter, DBMS evidence, and current-session gating across worker handoff.
- [ ] Add unit tests for each supported extraction channel, negative controls, malformed responses, unstable oracles, timeouts, cancellation, and regression behavior.
- [ ] Add a controlled PostgreSQL integration fixture with known schemas, tables, NULL/empty values, duplicate values, and large fields.
- [ ] Validate against the authorized PostgreSQL `store` lab and record each verified operation separately from CI results.
- [ ] Re-run MySQL regression tests and operator-verified Mutillidae/FVGFL workflows without changing their behavior.

**Acceptance criteria:** PostgreSQL support is not complete until the supported channels are individually verified, database/schema/table/column enumeration is correct, selected data extraction preserves complete values, negative controls are rejected, and MySQL regression tests remain green. A PostgreSQL time-based detection result alone is not an extraction acceptance test.

### Capability expansion backlog — Kimi comparison

This backlog records proposed capabilities identified in the comparison with SQLmap. It supplements the existing product architecture and milestones; it does not replace, reorder, or silently complete them. Items remain planned until implementation, regression tests, and the applicable acceptance criteria are verified. The immediate next milestone remains **PostgreSQL support (Milestone D.1)**.

**Priority 1 — broader extraction and request coverage (after PostgreSQL foundation)**

- [ ] MySQL error-based metadata extraction adapter with repeatable, validated result decoding.
- [ ] MySQL time-based metadata extraction adapter with calibrated timing controls, jitter handling, and strict budgets.
- [ ] WAF/security-control characterization: classify status changes, challenge pages, rate limits, and response fingerprints; report blocked/inconclusive probes distinctly.
- [ ] Bounded, operator-controlled request-compatibility testing for encoding and syntax variants. Do not claim WAF bypass or silently retry with evasive payloads.
- [ ] Wire existing safe JSON/XML field discovery into Worker 2 and the SQLi Workbench for active checks, with content-type-aware parsing and sensitive-field exclusions.
- [ ] Support selected custom HTTP headers and cookie parameters as explicit injection locations, separately from the authentication/session cookie.

**Priority 2 — operator control and extraction maturity**

- [ ] Operator-entered read-only SQL query workflow, available only after a verified extraction channel; enforce read-only statement validation, scope, result caps, and audit logging.
- [ ] Add row-range selection, pagination, resumable extraction, optional row filtering, and structured CSV export.
- [ ] Add raw HTTP request import (for example, a Burp-exported request) with safe parsing, secret redaction, and explicit target/scope confirmation.
- [ ] Add bounded assessment-depth controls with documented request/time budgets, safe defaults, and clear impact warnings.
- [ ] Add second-order SQLi workflow as already specified in Milestone F.

**Priority 3 — advanced capability, deferred**

- [ ] Evaluate out-of-band SQLi with an explicitly configured interaction service, unique correlation identifiers, and strict opt-in controls (see Milestone G).
- [ ] Evaluate direct database connection as a separate educational workflow, not as SQL injection evidence.
- [ ] Evaluate additional DBMS adapters (MSSQL, Oracle, SQLite, and others) after PostgreSQL adapter boundaries and shared extraction contracts are stable.

**Explicit non-goals:** OS command shells, operating-system file read/write, UDF-based takeover, and other post-exploitation features are not required for SWARM's educational assessment scope. Do not add them merely to claim SQLmap feature parity.

**Backlog acceptance rule:** each item must have a documented scope, security constraints, positive and negative tests, regression coverage, and an updated implemented/partial/planned status before its README checkbox changes.

### Milestone E — Stacked-query assessment

- [ ] Add DBMS-specific stacked-query capability detection.
- [ ] Detect whether the request/driver context can execute multiple statements.
- [ ] Use controlled non-destructive verification rather than modifying application data.
- [ ] Separate syntax acceptance from proof of second-statement execution.
- [ ] Handle response splitting, multi-result behavior, and asynchronous execution differences.
- [ ] Add strict request limits, timeouts, cancellation, and evidence validation.
- [ ] Add positive and negative integration fixtures for supported DBMS profiles.

**Acceptance criteria:** SWARM reports stacked-query support only when it has reproducible evidence of a second statement being executed; a syntax error or ordinary response difference is not sufficient.

### Milestone F — Second-order SQLi assessment

- [ ] Add a multi-step workflow model linking input submission to later retrieval.
- [ ] Let the user identify the input point and the follow-up page/action to observe.
- [ ] Preserve session continuity and refresh dynamic CSRF tokens.
- [ ] Correlate a unique test marker across the workflow without persisting secret values.
- [ ] Compare follow-up responses against controls and baseline observations.
- [ ] Distinguish stored/reflected content from evidence of SQL execution.
- [ ] Add repeatability checks, cancellation, and workflow time limits.
- [ ] Add integration fixtures for delayed execution and negative controls.

**Acceptance criteria:** a second-order result requires evidence that the submitted test input affected a later SQL execution path, not merely that the value was stored or displayed.

### Milestone G — Out-of-band SQLi assessment

- [ ] Define an opt-in callback integration and its configuration lifecycle.
- [ ] Support unique per-test correlation identifiers.
- [ ] Support DNS and HTTP interaction evidence through a configured interaction service.
- [ ] Correlate callbacks to the originating target, request, parameter, and test.
- [ ] Handle delayed callbacks, polling, expiration, duplicate events, and clock skew.
- [ ] Prevent one test's callback from being attributed to another.
- [ ] Store callback metadata and timestamps with minimal retained data.
- [ ] Add clear configuration health checks and negative controls.
- [ ] Add tests for delayed, missing, duplicated, and unrelated interactions.

**Acceptance criteria:** an out-of-band result is confirmed only when a unique callback is correlated to the exact test; absence of a callback is reported as inconclusive, not proof of safety.

### Milestone H — Controlled application-record extraction

This milestone follows metadata enumeration and is not part of the current SQLi engine.

- [ ] Require explicit user selection of database/schema, table, and columns.
- [ ] Show a preview of the exact extraction scope before starting.
- [ ] Add strict row, byte, time, and request limits with safe defaults.
- [ ] Support pagination and resumable progress without duplicate rows.
- [ ] Add cancellation and partial-result handling.
- [ ] Redact likely secrets and sensitive columns by default.
- [ ] Keep extracted data separate from ordinary vulnerability findings.
- [ ] Encrypt sensitive local result storage or avoid persisting raw values unless explicitly enabled.
- [ ] Add export controls and an audit record of user-selected extraction scope.
- [ ] Add tests for permission errors, large result sets, truncation, cancellation, and redaction.

**Acceptance criteria:** extraction is explicitly user-directed, bounded, auditable, cancellable, and does not run automatically as a side effect of vulnerability detection.

### Milestone I — General scanner integration

- [ ] Allow the general crawler to submit discovered candidates to specialized assessment engines.
- [ ] Add configurable, bounded SQLi triage across supported discovered request types.
- [ ] Keep passive discovery, active testing, and confirmed findings as separate states.
- [ ] Add XSS engine implementation and verification.
- [ ] Add CSRF, CORS, traversal, XXE, SSTI, command injection, SSRF, and IDOR modules as independently verified engines.
- [ ] Add per-module capability declarations so the UI never advertises a placeholder as active.
- [ ] Deduplicate findings across crawler and dedicated assessment workflows.
- [ ] Preserve provenance from discovery candidate to request, test, evidence, and finding.

### Milestone J — Reliability, security, and operations

- [ ] Generic worker supervisor and versioned, authenticated local IPC.
- [ ] One active job plus bounded queue policy, with explicit concurrency controls.
- [ ] Reliable cancellation and cleanup after crashes or forced termination.
- [ ] OS-level worker restrictions and credential isolation.
- [ ] Central authorization/scope revalidation for every module and request.
- [ ] Evidence redaction and secret-handling review.
- [ ] Database migration upgrade, downgrade, backup, and recovery tests.
- [ ] GUI responsiveness tests with large endpoint and finding inventories.
- [ ] Performance tests for long scans and large result sets.
- [ ] Dependency, packaging, and reproducible-build checks.
- [ ] Security review of IPC, local storage, logs, and imported files.

### Milestone K — Reporting and release readiness

- [ ] Assessment summary with scope, timestamps, modules, and coverage.
- [ ] Findings report with severity, confidence, reproduction steps, and evidence.
- [ ] Distinguish confirmed, candidate, informational, and false-positive states.
- [ ] Export formats and redaction controls.
- [ ] Project-level assessment history and comparison.
- [ ] Kali Linux clean-install and upgrade validation.
- [ ] Windows packaging and validation (only after Linux baseline is stable).
- [ ] User acceptance test plan and release checklist.
- [ ] Versioned release notes and tagged release.

## Definition of done

A feature is not considered implemented merely because a button, menu item, or placeholder exists. Each feature must meet all applicable conditions:

1. Implementation is integrated into the intended module and shared Core services.
2. Authorization and scope are enforced before every network request.
3. Input, output, request count, response size, execution time, and concurrency are bounded.
4. Sensitive values are not unintentionally persisted or logged.
5. Positive, negative, malformed-input, timeout, cancellation, and regression tests exist.
6. Findings distinguish candidates from verified vulnerabilities and include reproducible evidence.
7. GUI workflows remain responsive and expose progress, failure, and cancellation.
8. README status is updated only after implementation and tests are complete.
9. Kali validation is recorded separately from CI results; CI passing does not imply user-environment validation.

## Development and validation

Install the project and development dependencies in the active virtual environment:

```bash
python -m pip install -e ".[dev]"
```

Run focused tests:

```bash
python -m pytest tests/unit/test_sql_engine.py -v
python -m pytest tests/unit/test_sql_dbms.py -v
python -m pytest tests/unit/test_gui.py -v
```

Run the full suite and dependency check:

```bash
python -m pytest -q
python -m pip check
```

Launch SWARM:

```bash
python -m swarm
```

For branch updates, use the active development branch rather than assuming the default branch:

```bash
git switch feature/gui-sqli-payload-evidence
git pull --ff-only origin feature/gui-sqli-payload-evidence
```

## Current issues and validation status

This section records observed behavior separately from automated test status. Do not treat a passing CI run as proof that every authorized lab works.

### SQLi Workbench GUI refresh

- [x] Remove the redundant SQLi workbench instructional/status line and the in-page "SQL Injection Workbench" heading.
- [x] Replace the product-comparison tagline with an educational-purpose and authorized-testing warning.
- [x] Compact the method, endpoint, parameter, and optional cookie inputs in a left-side request panel.
- [x] Move the DATABASES / TABLES / COLUMNS explorer and its actions to the right-side panel.
- [x] Keep the five primary actions together: Check SQLi, Get Databases, Get Tables, Get Columns, and Dump Data.
- [x] Keep the five primary actions and loading indicator in a fixed action strip above the resizable Explorer/Results/Activity panes, so resizing the database tree cannot push the buttons out of view.
- [x] Rename the assessment action to Check SQLi; while an assessment runs, the same button reads Cancel and uses a red danger style.
- [x] Remove the "Selected columns for dump" text summary.
- [x] Give RESULTS / DUMP DATA a separate, vertically resizable pane with table scrollbars for large result sets.
- [x] Reduce the Activity pane's minimum height so the results grid has more room.
- [x] Add an indeterminate loading indicator and animated busy state to the active Explorer action button.
- [ ] Validate the refreshed SQLi layout and busy/cancel states in the Kali GUI at common window sizes; automated GUI tests do not replace visual acceptance.

### SQLi Explorer and data extraction

- [x] Remove the arbitrary five-column GUI/engine mismatch. The UI supports up to 100 selected columns.
- [x] Align GUI cell validation with the engine's bounded field size. Text cells may contain up to 65,536 characters; binary values are rendered as hex and may use up to 131,074 display characters.
- [x] Preserve specific dump-result validation errors instead of collapsing them into the generic InvalidDumpResult label.
- [x] Mutillidae UNION dump: operator confirmed all 10 selected columns dumped successfully, with values complete and neither truncated nor duplicated.
- [x] FVGFL `fvgfl_master.news`: operator confirmed all eight columns dumped successfully.
- [x] FVGFL `fvgfl_master.content`: operator confirmed both columns dumped successfully.
- [x] Duplicate dump markers: parser accepts repeated template rendering only when every normalized marker value is identical; conflicting duplicates remain rejected. Mutillidae live validation passed after this correction.
- [x] PostgreSQL metadata enumeration and record extraction: Boolean-blind catalog enumeration and bounded selected-row dumping (one to eight columns, at most five rows) were verified by the operator in the PostgreSQL lab. The operator confirmed three rows retrieved successfully and the dump operation completed. This is PostgreSQL validation, not MySQL Boolean-blind validation.
- [ ] Verify Boolean-blind MySQL data dumping against a separately identified MySQL lab. Do not infer DBMS from a lab/project name such as `store`.
- [ ] Add metadata/dump result export, resumable pagination, and structured result persistence; these remain unimplemented.

### Other observed lab status

- **PostgreSQL lab:** operator confirmed successful GUI dumping of three bounded rows. Boolean oracle classifications were visible and the operation completed successfully. The implementation is merged in PR #17; CI Run #757 passed. This does not establish PostgreSQL UNION, error-based, or time-based extraction support.
- **Mutillidae:** UNION-based extraction of all 10 selected columns is now operator-verified. Values were checked and reported complete and not duplicated. Time-based detection was previously reported not working; possible DBMS-specific error detection was reported working.
- **FVGFL:** database, table, and column enumeration are working. Both `fvgfl_master.news` (8 columns) and `fvgfl_master.content` (2 columns) have now been operator-verified as successfully dumped.
- **Kingdom Gourmet:** testing was stopped by the operator after repeated HTTP 403/WAF interference and inability to extract metadata. No WAF bypass capability should be claimed.
- **PEM (pem.org.my):** latest reported assessment was inconclusive, with no verified Boolean, error, or UNION extraction channel. Database enumeration is therefore correctly unavailable. Further validation is pending.
- **Zloffshore:** treat the earlier signal as unconfirmed/likely false positive. PHP warnings caused by a failed database query do not independently establish exploitable SQL injection.

### Engineering rules for follow-up work

- Never increase extraction limits merely to hide a decoding or rendering defect. Keep engine and GUI limits consistent and bounded.
- Never claim successful extraction based only on HTTP 200 status or response-size changes. Validate marker recovery, repeatability, row shape, and field integrity.
- Keep current-session assessment gating and exact finding/endpoint/parameter binding intact.
- Record CI results and Kali/lab acceptance separately. Mutillidae and both FVGFL table dumps are operator-verified; PostgreSQL adapter unit/isolated-lab verification is tracked separately from GUI operator acceptance and MySQL Boolean-blind validation.

## PostgreSQL SQLi technique coverage and isolated labs

README is the source of truth for implementation progress and operator acceptance. Keep the technique matrix and endpoint matrix below in sync with code, tests, CI, and lab results. A technique is not implemented merely because a lab endpoint exists; mark it implemented only after its executor, capability gate, regression tests, and applicable lab acceptance are complete.

### PostgreSQL technique status

| Technique | PostgreSQL status |
|---|---|
| Boolean | Implemented |
| Enumeration | Implemented |
| Boolean data dump | Implemented |
| UNION | Pending |
| Error-based | Pending |
| Time-based | Pending |
| Stacked | Pending |
| Inline | Pending |

**Status rule:** Boolean, enumeration, and Boolean data dumping are implemented and have passed the existing PostgreSQL lab verification. UNION, error-based, time-based, stacked, and inline remain pending. Do not enable an Explorer operation or advertise a technique as supported until its independent capability gate and verification are in place.

### Required isolated PostgreSQL lab endpoints

Extend the existing `tests/integration/postgres_lab/` Docker Compose environment with separate, deterministic endpoints. Keep the existing Boolean endpoint and its fixtures working. Each technique endpoint must have a corresponding safe negative-control endpoint or equivalent prepared-statement control.

| Endpoint | Purpose | Required validation |
|---|---|---|
| `boolean.php?id=1` | Boolean-based | TRUE/FALSE oracle repeatability |
| `union.php?id=1` | UNION-based | Column count, result position and extraction |
| `error.php?id=1` | Error-based | Reproducible DBMS error and validated result decoding |
| `time.php?id=1` | Time-based | Calibrated delay, controls and jitter resistance |
| `stacked.php?id=1` | Stacked queries | Controlled second-statement execution proof |
| `inline.php?id=1` | Inline injection | Context-specific expression evaluation |

### Lab implementation and acceptance checklist

- [ ] Add the six technique endpoints above to the isolated PostgreSQL lab; do not replace or regress the existing Boolean endpoint.
- [ ] Add safe negative-control counterparts and verify that they do not produce SQLi signals.
- [ ] Use deterministic seeded fixtures with known expected results; include multiple schemas/tables, differing column counts, integers, numerics, text, Unicode, NULL, empty strings, duplicates, long text, and BYTEA values.
- [ ] Keep each endpoint's SQL context independent so one technique cannot be accidentally credited for another technique's detection or extraction.
- [ ] Add positive, negative, malformed-input, wrong-parameter, permission-denied, timeout, cancellation, non-repeatability, and request-budget tests as applicable to each technique.
- [ ] Capture request/response evidence and verify decoded values against fixture ground truth; HTTP status or response-size differences alone are insufficient.
- [ ] Record implementation, unit-test, CI, and operator lab acceptance separately in this README.
- [ ] Keep the lab loopback-bound and database service private to the Compose network; do not expose the vulnerable lab to public interfaces.

### Per-technique acceptance gates

- **Boolean:** repeatable true/false response classes and stable extraction under bounded requests.
- **Enumeration:** correct accessible database/schema/table/column metadata with strict decoding and scope enforcement.
- **Boolean data dump:** explicit selected-column scope, bounded rows/requests, repeatability, and NULL/empty/Unicode/BYTEA preservation.
- **UNION:** independently verified column count and rendered result position before enabling extraction.
- **Error-based:** reproducible DBMS-specific error channel and validated result decoding; generic errors do not count.
- **Time-based:** calibrated delay oracle with fresh controls, jitter handling, repeatability, and strict time/request budgets.
- **Stacked:** controlled proof of second-statement execution, with read-only lab fixture behavior and no unsupported claims.
- **Inline:** context-specific expression evaluation and independently verified true/false or rendered-result behavior.

## PostgreSQL integration lab

The reproducible local PostgreSQL test target is maintained at `tests/integration/postgres_lab/`. It uses Docker Compose with PostgreSQL 16 and an intentionally vulnerable PHP endpoint. The web service is bound to `127.0.0.1:8080`; PostgreSQL is reachable only on the private internal Compose network and does not publish port 5432 to the host.

- [x] Add a Docker Compose PostgreSQL 16 service with health checking and persistent lab volume.
- [x] Add a loopback-only PHP/Apache HTTP service and PDO PostgreSQL driver.
- [x] Add an intentionally vulnerable GET `id` endpoint for controlled SQLi assessment.
- [x] Add a prepared-statement safe endpoint as a negative control.
- [x] Seed known fixtures covering multiple tables, a second schema, NULL, empty strings, duplicate values, Unicode, large text, and binary values.
- [x] Build and start the lab on the operator's Kali machine.
- [x] Verify vulnerable endpoint and SQLi dump workflow from SWARM. (Safe-endpoint negative-control acceptance remains to be recorded.)
- [x] Add PostgreSQL adapter foundation: identifier/literal quoting, NULL-aware text/BYTEA hex codecs, bounded catalog-expression builders, and strict metadata decoders.
- [~] Implement PostgreSQL Boolean-blind catalog enumeration for connectable databases, schemas in the application's current database, tables in a selected schema, and columns/types in a selected table. Catalog results use bounded hex expressions and strict UTF-8 decoders; each full scalar result is extracted twice, must match exactly, and is capped at 200 encoded characters and 7,000 requests per operation. Cross-database schema/table enumeration is deliberately rejected because PostgreSQL catalogs are database-local.
- [~] Add direct SQLi assessment startup diagnostics, visible worker progress, and PostgreSQL quoted-numeric Boolean differential regression coverage. This is not end-to-end PostgreSQL acceptance; lab verification remains pending.
- [~] Add an extensible Boolean metadata dialect registry and PostgreSQL `current_database()` identification through a repeatable Boolean oracle. Unit regression coverage is added; CI and Kali lab acceptance remain pending.
- [ ] Implement and independently verify PostgreSQL UNION-based, error-based, and time-based extraction paths.
- [x] Implement bounded PostgreSQL selected-row dumping with NULL/empty/Unicode/BYTEA preservation. Automated tests, CI, and operator GUI lab dump verification passed; the operator confirmed three bounded rows retrieved.
- [x] Record PostgreSQL catalog and data-dump acceptance: automated isolated-lab checks, CI, and operator GUI dump verification passed.

See [PostgreSQL lab instructions](tests/integration/postgres_lab/README.md) and the [SQLi DBMS adapter contract](docs/postgresql-adapter-contract.md). The PostgreSQL path supports verified Boolean-based current-database identification, bounded Boolean-blind catalog enumeration, and bounded selected-row dumping through its adapter.

## Current baseline

- Next active development milestone: **Milestone D.1 follow-through — additional DBMS adapters and extraction-channel coverage**. PostgreSQL Boolean catalog enumeration and bounded dumping are implemented; PostgreSQL UNION/error/time extraction and other DBMS adapters remain unimplemented.

- PostgreSQL catalog enumeration and bounded Boolean row dumping were merged into `main` through PR #17 (squash merge `bcfcc8d259d44518c3f4105d74aa5376b7fdff9b`). The source feature branch was `feature/postgresql-technique-lab`; PR #17 is closed as merged.
- The Boolean detection-predicate registry covers MySQL, PostgreSQL, Microsoft SQL Server, Oracle, SQLite, and IBM Db2. Current-database scalar extraction and bounded Boolean catalog enumeration are enabled for MySQL and PostgreSQL only. PostgreSQL catalog access is limited to the application's current database for schemas/tables/columns; PostgreSQL dump is enabled through the adapter capability gate for one to eight selected columns and at most five rows. A separate capability registry gates each executor per DBMS.
- Latest CI and operator acceptance status must be refreshed from the current PR head before claiming completion.
- Operator-verified Kali/lab acceptance: Mutillidae UNION dump (10 columns, complete and non-duplicated); FVGFL `news` dump (8 columns); FVGFL `content` dump (2 columns).
- PostgreSQL Docker lab: operator verified PostgreSQL fingerprinting, current database identification, database/schema/table/column enumeration, and successful bounded row dumping. The final dump activity reported three rows retrieved and 3,885 requests. PostgreSQL UNION/error/time extraction remains unverified and unavailable.
- Strict two-phase lifecycle is the current scan contract; older concurrent Worker 1/Worker 2 descriptions are superseded.
- PR #17 merged successfully after CI Run #757 passed: [GitHub Actions Run #757](https://github.com/kismet-07/swarm/actions/runs/53237102509). The operator also confirmed successful PostgreSQL GUI dumping in the local lab. Run the full suite again after updating the local `main` checkout.
- PostgreSQL row dumping is implemented and merged. Automated and isolated-lab tests passed, CI Run #757 passed, and operator GUI testing confirmed three rows retrieved. Broader data-type and safe-endpoint acceptance should continue as regression coverage.

Update this section whenever the branch baseline or verified test status changes.
