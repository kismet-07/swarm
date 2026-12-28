# SWARM

SWARM is an independent modular desktop platform for authorized web application, API, and database security assessments.

> **Current status:** The PySide6 desktop shell is user-reported working in Kali Linux. This feature branch adds local configuration, SQLite persistence, explicit authorization recording, and a minimal GET-only lab probe. The new code has not yet been executed in the user's Kali environment.

## Approved architecture

SWARM is a modular monolith with a process-isolated scan worker planned for the next stages.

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
- The Core application owns SQLite writes. Workers must return structured results over validated IPC and must not write directly to the database.
- Initial concurrency policy: one active scan, additional jobs queued.
- Every active network request must pass centralized authorization and scope enforcement.
- Scope is default-deny; explicit exclusions override allow rules.
- Authorization and scope must be revalidated before scans, at stage boundaries, and before every request.
- The first lab probe is a temporary direct Core diagnostic. It is not yet the final worker architecture.

## Technology baseline

| Area | Technology |
|---|---|
| Python | 3.14.x primary; 3.13 secondary |
| Desktop GUI | PySide6 |
| HTTP | HTTPX |
| Validation | Pydantic |
| ORM | SQLAlchemy 2.1 |
| Migrations | Alembic (dependency installed; migration environment still pending) |
| Local database | SQLite |
| Tests | Pytest |
| Initial development OS | Kali Linux |
| Planned additional OS | Windows |

## Implemented

### Milestone 1: Application bootstrap

**Status: User-reported working in Kali Linux.**

- PySide6 desktop application shell.
- `python -m swarm` launch entry point.
- Initial application metadata and GUI tests.

### Milestone 2: Configuration, SQLite, and first lab HTTP probe

**Status: Implemented on this feature branch; awaiting Kali test execution.**

- Typed, immutable Pydantic settings with conservative HTTP timeout and response-size limits.
- SQLite engine lifecycle and Core-owned SQLAlchemy session factory.
- SQLite foreign-key enforcement, WAL mode, five-second busy timeout, and NORMAL synchronous mode.
- Initial relational schema: projects, targets, authorization grants, and HTTP observations.
- Explicit CLI authorization confirmation and a required authorization note.
- Exact IP-literal target scope. DNS names, wildcard targets, non-HTTP(S) schemes, query strings, fragments, non-root paths, malformed URLs, unspecified IPs, and multicast IPs are rejected.
- One GET request only. Redirects and environment proxies are disabled; TLS verification remains enabled.
- Response body is not stored. Only status, elapsed time, inspected byte count, and SHA-256 digest are persisted.
- Automated tests cover settings, scope boundaries, SQLite pragmas/schema, HTTP transport behavior, and persistence.

**Important implementation boundary:** The first CLI uses SQLAlchemy metadata creation as a temporary bootstrap. Alembic migration scripts and the production migration startup path are not yet complete. The CLI is a development lab probe, not a complete scanner and not yet the final worker-process architecture.

## Run the lab probe

Sync this branch in Kali, activate the project's virtual environment, and install the editable package:

```bash
git fetch origin
git switch --track origin/feature/config-sqlite-lab-http
python -m pip install -e ".[dev]"
```

Run the unit tests first:

```bash
python -m pytest -v
```

Then probe only a lab machine you own or are explicitly authorized to test. Example target below is illustrative; replace it with your actual lab machine IP and HTTP port:

```bash
python -m swarm.lab_probe \
  --target http://192.168.56.101:8080/ \
  --authorization-note "Owned local lab machine; authorized for this assessment" \
  --i-am-authorized
```

The probe sends exactly one GET request to the exact origin-root URL. It does not crawl, fuzz, submit forms, follow redirects, or attempt exploitation.

Database default: `~/.local/share/swarm/swarm.db`.

Optional local configuration:
- `SWARM_DATABASE_PATH`
- `SWARM_HTTP_TIMEOUT_SECONDS` (default 10 seconds, maximum 30)
- `SWARM_MAX_RESPONSE_BYTES` (default 1 MiB, maximum 10 MiB)

## Security boundaries

The MVP excludes destructive testing, unrestricted data extraction, arbitrary OS command execution, stealth/evasion, and automatic exploitation.

Further work must address DNS rebinding, resolved-IP validation, redirect revalidation, credential isolation, browser traffic enforcement, IPC authentication/schema limits, OS-level worker restrictions, evidence redaction, and proper migration handling before broader scanning is enabled.

SQLite does not provide PostgreSQL-style native RLS. The single-user desktop MVP uses application-layer boundaries. A future multi-user PostgreSQL service would require RLS, least-privilege roles, and carefully constrained SECURITY DEFINER functions where justified.

## Not implemented yet

- Alembic migration environment and initial migration.
- GUI project/target/authorization management.
- Background worker process, supervisor, IPC, cancellation, and job queue.
- Discovery/crawling.
- HTTP methods beyond the single GET lab probe.
- Request/response evidence storage and reporting.
- SQL injection detection.
- Windows packaging and cross-platform validation.

Do not treat a planned feature as supported until implementation and tests verify it.

## Development commands

```bash
python -m swarm
python -m pytest -v
python -m pip check
```

Use SWARM only against systems for which explicit authorization has been obtained.
