"""Settings validation."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from sentinelgate.config import Settings

BASE = {"_env_file": None, "database_url": "postgresql+asyncpg://x", "redis_url": "redis://x"}


def test_public_base_url_is_normalised() -> None:
    settings = Settings(**BASE, public_base_url="https://api.example.com/")
    assert settings.public_base_url == "https://api.example.com"


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost:8443",  # plain HTTP
        "https://localhost:8443/api",  # path
        "https://localhost:8443?x=1",  # query
        "https://user@localhost:8443",  # credentials
        "localhost:8443",  # no scheme
    ],
)
def test_public_base_url_must_be_an_https_origin(url: str) -> None:
    with pytest.raises(ValidationError):
        Settings(**BASE, public_base_url=url)


def test_secrets_are_hidden_from_repr() -> None:
    settings = Settings(**{**BASE, "database_url": "postgresql+asyncpg://u:hunter2@db/x"})
    assert "hunter2" not in repr(settings)
