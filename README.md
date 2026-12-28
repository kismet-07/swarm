# SWARM

**SWARM (Security Workflow and Assessment Research/Management platform)** is an independent modular desktop platform for authorized web application, API, and database security assessments.

> **Project status:** Early development. The application bootstrap is implemented and has been reported working in the Kali Linux development environment. Security assessment functionality is not implemented yet.

## Project goals

SWARM is intended to provide a desktop environment for structured, evidence-based security assessments. It is being developed as an independent platform rather than a thin wrapper around existing scanners.

The initial supported development environment is Kali Linux. Windows is a planned supported platform.

## Approved architecture

SWARM follows a **modular monolith** architecture with a separate background worker process.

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

- The core application owns SQLite writes. Workers return structured results over IPC and must not write directly to the database.
- One active scan worker at a time in the initial release. Additional jobs are queued.
- Every active network request must pass through centralized authorization and scope enforcement.
- Browser-originated traffic, if browser crawling is added, must receive the same scope enforcement as HTTP engine traffic.
- Scope enforcement is default-deny. Explicit exclusions override allow rules.
- Authorization and scope are revalidated before a scan, at stage boundaries, and before each network request.
- Local storage uses SQLite. Large evidence artifacts are stored as controlled local files; credentials are held through OS credential storage rather than plaintext database values.

## Technology baseline

| Area | Selected technology |
|---|---|
| Language | Python 3.14.x |
| Secondary Python target | Python 3.13 |
| Desktop GUI | PySide6 |
| HTTP transport | HTTPX |
| Data validation | Pydantic |
| ORM | SQLAlchemy 2.1 |
| Database migrations | Alembic |
| Local database | SQLite |
| Automated tests | Pytest |
| Optional browser automation | Playwright |
| Initial development OS | Kali Linux |
| Planned additional OS | Windows |

The project currently pins its direct dependencies in `pyproject.toml`. Dependency lockfile generation and a reproducible cross-platform packaging pipeline remain future setup work.

## Implemented progress

### Milestone 1: Application bootstrap

**Status: Implemented; user-reported working in Kali Linux.**

Implemented files:

- `src/swarm/__init__.py`: application name and version metadata.
- `src/swarm/app.py`: minimal PySide6 main window and application entry point.
- `src/swarm/__main__.py`: supports launching with `python -m swarm`.
- `tests/unit/test_application.py`: initial tests for application metadata and main window initialization.
- `pyproject.toml`: package metadata, Python version range, direct dependencies, development dependency, and console-script entry point.
- `.gitignore`: excludes virtual environments, build artifacts, local databases, logs, secrets, evidence, and generated reports.

The initial window displays the SWARM name, platform description, and idle status. This is a bootstrap interface, not the final UI design.

### Development environment validation

The following were observed in the Kali development environment during setup:

- Python 3.14.10
- SQLite 3.54.1
- PySide6 6.12.1 / Qt 6.12.1
- HTTPX 0.29.0
- SQLAlchemy 2.1.10
- Alembic 1.20.1
- Pydantic 2.14.4
- Pytest 9.2.0

The Qt GUI smoke test successfully displayed a window on the user's Kali desktop. The application bootstrap was subsequently reported working after synchronization from GitHub.

## Planned MVP scope

The initial MVP is limited to three core assessment capabilities plus supporting infrastructure.

### 1. Discovery engine

Planned capabilities:

- HTML link and form discovery.
- JavaScript endpoint extraction.
- Sitemap and robots.txt parsing.
- OpenAPI and HAR import.
- Endpoint and parameter inventory.
- Optional browser-assisted crawling, disabled by default.

### 2. HTTP engine

Planned capabilities:

- Controlled HTTP methods: GET, POST, PUT, PATCH, DELETE, HEAD, and OPTIONS.
- Form, multipart, JSON, XML, and raw request support.
- Explicit authentication and cookie handling.
- Redirect validation and credential isolation across origins.
- TLS verification, timeout controls, cancellation, and rate limiting.
- Centralized scope checks before every request.

The HTTP engine will be the only approved network transport for MVP assessment engines. Individual engines must not create unrestricted HTTP clients.

### 3. SQL injection assessment engine

Planned technique families:

- Boolean-based
- Error-based
- Time-based
- UNION-based
- Stacked-query
- Inline-query

Technique support will be tied to verified database dialect and adapter capabilities. Identifying a DBMS does not imply that every technique is supported for it.

### Supporting infrastructure

- Project, target, authorization, and scope management.
- Scan orchestration and job queue.
- Process-isolated worker and validated IPC.
- SQLite persistence and migrations.
- Evidence capture, redaction, confidence scoring, and reproducibility.
- Reporting in HTML, PDF, JSON, and CSV.

These capabilities are planned and must not be represented as implemented until code and tests demonstrate them.

## Security boundaries

The MVP is designed for authorized assessments only.

Explicitly excluded from the MVP:

- Destructive testing.
- Unrestricted data extraction.
- Arbitrary operating-system command execution.
- Stealth or evasion features.
- Automatic exploitation.
- Unrestricted network access outside authorized scope.

Additional security requirements include:

- Default-deny authorization and scope evaluation.
- Deny rules taking precedence over allow rules.
- DNS rebinding and resolved-IP validation protections.
- Redirect scope revalidation and no cross-origin forwarding of authentication secrets.
- IPv4 and IPv6 normalization and private/loopback/link-local address protections.
- IPC schema validation, message size limits, protocol versioning, authenticated worker handshake, and bounded queues.
- Secret redaction in logs and reports.
- Database foreign keys, transactions, migrations, and a centralized core write path.
- Worker process isolation with explicit resource and filesystem restrictions. Process separation alone is not considered a complete sandbox.

SQLite does not provide PostgreSQL-style native row-level security. The single-user desktop MVP will enforce access boundaries in the application layer. If a future server or multi-user PostgreSQL deployment is introduced, database RLS and least-privilege roles will be designed as part of that architecture.

## Development setup

### Requirements

- Python >= 3.13 and < 3.15
- Git
- Kali Linux for the current development workflow

### Create and activate a virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### Install the project and development dependencies

```bash
python -m pip install -e ".[dev]"
```

### Launch the desktop application

```bash
python -m swarm
```

### Run automated tests

```bash
python -m pytest -v
```

### Check installed dependency consistency

```bash
python -m pip check
```

## Git development workflow

- `main`: stable, verified code.
- `develop`: integration branch for completed features.
- `feature/*`: individual feature work.
- `fix/*`: bug fixes.

Feature work should be reviewed and tested before integration into `main`. Do not commit virtual environments, credentials, local databases, scan evidence, or generated artifacts.

## Current limitations

At this stage, SWARM is only an application shell. It does not yet:

- Create or manage projects and targets.
- Store authorization or scope records.
- Create or migrate the SQLite database.
- Start background workers or manage scan jobs.
- Crawl websites or issue assessment requests.
- Detect SQL injection.
- Capture assessment evidence or generate reports.

No scanning capability should be considered available until its implementation, security controls, and tests are complete.

## Next development milestone

**Configuration Management and SQLite Infrastructure**

Planned deliverables:

1. Typed application configuration and safe defaults.
2. SQLite connection and engine lifecycle management.
3. SQLAlchemy declarative base and initial metadata.
4. Alembic migration environment and first migration.
5. Foreign-key enforcement, WAL configuration, and busy timeout.
6. Core-owned persistence boundary and transaction handling.
7. Unit and integration tests for database creation, migrations, rollback, integrity, and failure handling.

No assessment engine will be connected to persistence until this foundation passes its acceptance tests.

## Authorization

Use SWARM only against systems for which explicit authorization has been obtained. Authorization records, scope enforcement, safe request handling, and evidence protection are foundational requirements of the platform.
