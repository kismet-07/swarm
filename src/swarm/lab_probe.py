"""CLI entry point for a single explicitly authorized lab HTTP probe."""

from __future__ import annotations

import argparse
import sys

from sqlalchemy import text

from swarm.config import Settings
from swarm.core.lab_probe import run_authorized_lab_probe
from swarm.storage.database import Database
from swarm.storage.models import Base


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="swarm-lab-probe",
        description="Send one scope-enforced GET request to an explicitly authorized lab target.",
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Exact lab origin, e.g. https://your-lab-id.web-security-academy.net/",
    )
    parser.add_argument(
        "--authorization-note",
        required=True,
        help="Short record of why you are authorized to test this target.",
    )
    parser.add_argument(
        "--i-am-authorized",
        action="store_true",
        help="Confirm you own the target or have explicit permission.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.i_am_authorized:
        print("Refusing to run: pass --i-am-authorized after confirming permission.", file=sys.stderr)
        return 2

    settings = Settings.from_environment()
    database = Database(settings)
    try:
        with database.engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        Base.metadata.create_all(database.engine)
        outcome = run_authorized_lab_probe(
            database,
            settings,
            target_url=args.target,
            authorization_note=args.authorization_note,
            confirmed_authorization=args.i_am_authorized,
        )
        result = outcome.result
        print("SWARM lab probe completed.")
        print(f"Target: {result.requested_url}")
        print(f"HTTP status: {result.status_code}")
        print(f"Duration: {result.duration_ms} ms")
        print(f"Response bytes inspected: {result.response_bytes}")
        print(f"Body SHA-256: {result.body_sha256}")
        print(f"Observation ID: {outcome.observation_id}")
        print(f"Database: {settings.database_path.expanduser().resolve()}")
        return 0
    except Exception as exc:
        print(f"Lab probe failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    finally:
        database.close()


if __name__ == "__main__":
    raise SystemExit(main())
