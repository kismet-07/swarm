"""SQLite engine, migrations, and session lifecycle management."""

from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from swarm.config import Settings


def create_database_engine(settings: Settings, *, database_url: str | None = None) -> Engine:
    """Create a SQLite engine with required integrity and concurrency pragmas."""
    url = database_url or settings.database_url
    if not url.startswith("sqlite"):
        raise ValueError("The desktop MVP supports SQLite databases only.")
    if database_url is None:
        Path(settings.database_path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)

    engine = create_engine(
        url,
        connect_args={"check_same_thread": False, "timeout": 5.0},
        future=True,
    )

    @event.listens_for(engine, "connect")
    def configure_sqlite(dbapi_connection, _connection_record) -> None:
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA busy_timeout=5000")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=NORMAL")
        finally:
            cursor.close()

    return engine


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Return the Core-owned session factory."""
    return sessionmaker(bind=engine, class_=Session, expire_on_commit=False, autoflush=False)


def upgrade_database(engine: Engine) -> None:
    """Apply all packaged Alembic migrations to the supplied SQLite engine."""
    migration_directory = Path(__file__).with_name("migrations")
    config = Config()
    config.set_main_option("script_location", str(migration_directory))
    config.set_main_option("sqlalchemy.url", engine.url.render_as_string(hide_password=False).replace("%", "%%"))

    # Reuse the application's configured engine so SQLite pragmas and the exact
    # database file are consistent with normal application connections.
    with engine.connect() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "head")


class Database:
    """Own the engine and session lifecycle for the Core application."""

    def __init__(self, settings: Settings, *, database_url: str | None = None) -> None:
        self.engine = create_database_engine(settings, database_url=database_url)
        self.sessions = create_session_factory(self.engine)

    def create_schema_for_tests(self) -> None:
        """Create metadata directly; production startup must use Alembic migrations."""
        from swarm.storage.models import Base
        Base.metadata.create_all(self.engine)

    def upgrade_schema(self) -> None:
        """Bring the local database to the latest packaged schema revision."""
        upgrade_database(self.engine)

    def close(self) -> None:
        self.engine.dispose()
