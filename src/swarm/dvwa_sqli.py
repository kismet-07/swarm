"""CLI entry point for the explicitly authorized local DVWA SQLi assessment."""

from __future__ import annotations

import argparse
import getpass
import sys

from sqlalchemy import text

from swarm.config import Settings
from swarm.core.dvwa_assessment import run_dvwa_sqli_assessment
from swarm.security.local_lab import LocalLabScope
from swarm.storage.database import Database


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="swarm-dvwa-sqli",
        description=(
            "Run three bounded boolean-based SQLi checks against the fixed local DVWA endpoint."
        ),
    )
    parser.add_argument(
        "--target",
        default="http://127.0.0.1/dvwa",
        help="Local DVWA base URL. Only http://127.0.0.1/dvwa on port 80 is accepted.",
    )
    parser.add_argument(
        "--authorization-note",
        required=True,
        help="Record why you are authorized to assess this local DVWA instance.",
    )
    parser.add_argument(
        "--i-am-authorized",
        action="store_true",
        help="Confirm that this is your own local DVWA lab.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.i_am_authorized:
        print("Refusing to run without --i-am-authorized.", file=sys.stderr)
        return 2

    # Reject invalid scope and authorization metadata before requesting a session secret.
    try:
        LocalLabScope.from_target_url(args.target)
        if len(args.authorization_note.strip()) < 12:
            raise ValueError("Authorization note must contain at least 12 characters.")
    except ValueError as exc:
        print(f"Preflight validation failed: {exc}", file=sys.stderr)
        return 2

    database: Database | None = None
    try:
        cookie_header = getpass.getpass(
            "Paste the DVWA browser Cookie header (PHPSESSID=...; security=low): "
        )
        settings = Settings.from_environment()
        database = Database(settings)
        with database.engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        database.upgrade_schema()
        outcome = run_dvwa_sqli_assessment(
            database,
            settings,
            target_url=args.target,
            authorization_note=args.authorization_note,
            confirmed_authorization=True,
            cookie_header=cookie_header,
        )
        result = outcome.result
        print("\nSWARM DVWA assessment completed.")
        print("Target: http://127.0.0.1/dvwa/vulnerabilities/sqli/")
        print(f"Checks completed: {len(result.observations)}")
        for item in result.observations:
            print(
                f"  {item.test_name}: HTTP {item.response.status_code}, "
                f"result rows={item.result_rows}, response bytes={item.response.response_bytes}"
            )
        if result.vulnerable:
            print("\nFinding: BOOLEAN-BASED SQL INJECTION CONFIRMED")
            print("Severity: High")
            print(f"Confidence: {round(result.confidence * 100)}%")
            print(f"Finding ID: {outcome.finding_id}")
        else:
            print("\nFinding: No SQL injection confirmed by this test.")
        print(f"Target record: {outcome.target_id}")
        print(f"Database: {settings.database_path.expanduser().resolve()}")
        print("Session cookie was used in memory only and was not persisted.")
        return 0
    except Exception as exc:
        print(f"DVWA assessment failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    finally:
        if database is not None:
            database.close()


if __name__ == "__main__":
    raise SystemExit(main())
