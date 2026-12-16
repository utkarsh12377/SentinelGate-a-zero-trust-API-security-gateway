"""Settings validation."""

from __future__ import annotations

import pytest
from cryptography.fernet import Fernet
from pydantic import ValidationError

from sentinelgate.config import Settings

# Every required setting is given explicitly, so these tests never depend on a developer's
# .env or on SG_* variables in the environment (CI has neither).
BASE = {
    "_env_file": None,
    "database_url": "postgresql+asyncpg://x",
    "redis_url": "redis://x",
    "key_encryption_key": Fernet.generate_key().decode(),
    "edge_secret": "test-edge-secret-value",
    "internal_assertion_secret": "test-assertion-secret-value",
}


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


def test_invalid_encryption_key_is_rejected() -> None:
    with pytest.raises(ValidationError):
        Settings(**{**BASE, "key_encryption_key": "not-a-fernet-key"})
