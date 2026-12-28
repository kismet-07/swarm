# SWARM

**SWARM** is an independent modular desktop platform for authorized web application, API, and database security assessments.

## Development baseline

- Python 3.14.x (Python 3.13 is the secondary compatibility target)
- PySide6 desktop GUI
- HTTPX for the controlled HTTP transport layer
- SQLAlchemy and Alembic for local SQLite persistence
- Pydantic for validated data contracts
- Pytest for automated testing

## Architecture principles

SWARM is a modular monolith with a process-isolated background worker. The core application owns persistence and coordinates scan execution. Workers communicate with the core through validated local IPC and do not write directly to the database.

All active network traffic must pass through centralized authorization and scope enforcement. The MVP excludes destructive testing, unrestricted data extraction, stealth/evasion, arbitrary operating-system command execution, and automatic exploitation.

## Current status

**Milestone:** Application bootstrap.

The current implementation contains only a minimal desktop application shell and its initial tests. Discovery, HTTP, SQL, worker, persistence, and reporting functionality are not yet implemented.

## Development setup

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install the project and development dependencies:

```bash
python -m pip install -e ".[dev]"
```

Run SWARM:

```bash
python -m swarm
```

Run tests:

```bash
python -m pytest -v
```

## Security and authorization

Use SWARM only against systems for which you have explicit authorization. Scope enforcement and evidence handling are foundational requirements, not optional scanning features.
