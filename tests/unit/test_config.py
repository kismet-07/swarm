from pydantic import ValidationError
import pytest

from swarm.config import Settings


def test_settings_default_database_is_under_user_data_directory() -> None:
    settings = Settings()
    assert settings.database_path.name == "swarm.db"
    assert settings.database_path.parent.name == "swarm"


def test_settings_rejects_unbounded_http_timeout() -> None:
    with pytest.raises(ValidationError):
        Settings(http_timeout_seconds=60)
