"""Isolated process entry point for GUI-triggered DVWA assessments."""

from __future__ import annotations

from pathlib import Path
from queue import Empty
from typing import Any

from sqlalchemy import text

from swarm.config import Settings
from swarm.core.dvwa_assessment import run_dvwa_sqli_assessment
from swarm.storage.database import Database


def assessment_process_entry(
    result_queue: Any,
    database_path: str,
    target_url: str,
    authorization_note: str,
    cookie_header: str,
) -> None:
    """Run one assessment in a spawned process and return secret-free metadata."""
    database: Database | None = None
    try:
        settings = Settings(database_path=Path(database_path))
        database = Database(settings)
        with database.engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        database.upgrade_schema()

        outcome = run_dvwa_sqli_assessment(
            database,
            settings,
            target_url=target_url,
            authorization_note=authorization_note,
            confirmed_authorization=True,
            cookie_header=cookie_header,
        )
        result_queue.put(
            {
                "ok": True,
                "target_id": outcome.target_id,
                "finding_id": outcome.finding_id,
                "vulnerable": outcome.result.vulnerable,
                "confidence": round(outcome.result.confidence * 100),
                "summary": outcome.result.summary,
                "checks": [
                    {
                        "name": item.test_name,
                        "status": item.response.status_code,
                        "rows": item.result_rows,
                        "bytes": item.response.response_bytes,
                    }
                    for item in outcome.result.observations
                ],
            }
        )
    except Exception as exc:
        # Do not forward exception text: it may contain request or credential data.
        result_queue.put({"ok": False, "error_type": type(exc).__name__})
    finally:
        if database is not None:
            database.close()


def poll_result(result_queue: Any) -> dict[str, Any] | None:
    """Read one worker result without blocking the GUI thread."""
    try:
        value = result_queue.get_nowait()
    except Empty:
        return None
    return value if isinstance(value, dict) else {"ok": False, "error_type": "InvalidWorkerResult"}
