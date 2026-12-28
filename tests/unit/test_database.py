from sqlalchemy import inspect, text

from swarm.config import Settings
from swarm.storage.database import Database
from swarm.storage.models import Base


def test_database_enables_foreign_keys_and_creates_schema(tmp_path) -> None:
    database = Database(Settings(database_path=tmp_path / "swarm.db"))
    try:
        Base.metadata.create_all(database.engine)
        with database.engine.connect() as connection:
            assert connection.execute(text("PRAGMA foreign_keys")).scalar_one() == 1
            assert connection.execute(text("PRAGMA journal_mode")).scalar_one().lower() == "wal"
        table_names = set(inspect(database.engine).get_table_names())
        assert {"projects", "targets", "authorization_grants", "http_observations"} <= table_names
    finally:
        database.close()
