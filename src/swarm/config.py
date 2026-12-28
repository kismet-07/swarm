"""Typed application configuration with conservative local defaults."""

from __future__ import annotations

import os
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field


def _default_database_path() -> Path:
    data_home = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return data_home / "swarm" / "swarm.db"


class Settings(BaseModel):
    """Validated settings for the local SWARM desktop application."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    database_path: Path = Field(default_factory=_default_database_path)
    http_timeout_seconds: float = Field(default=10.0, gt=0, le=30)
    max_response_bytes: int = Field(default=1_048_576, gt=0, le=10_485_760)

    @property
    def database_url(self) -> str:
        """Return an absolute SQLite URL with path separators normalized."""
        path = self.database_path.expanduser().resolve()
        return f"sqlite+pysqlite:///{path.as_posix()}"

    @classmethod
    def from_environment(cls) -> "Settings":
        """Load supported environment overrides and validate them."""
        values: dict[str, object] = {}
        if raw_path := os.getenv("SWARM_DATABASE_PATH"):
            values["database_path"] = Path(raw_path)
        if raw_timeout := os.getenv("SWARM_HTTP_TIMEOUT_SECONDS"):
            values["http_timeout_seconds"] = float(raw_timeout)
        if raw_limit := os.getenv("SWARM_MAX_RESPONSE_BYTES"):
            values["max_response_bytes"] = int(raw_limit)
        return cls(**values)
