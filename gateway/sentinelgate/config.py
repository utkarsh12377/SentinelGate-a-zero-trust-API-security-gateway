"""Gateway configuration.

Values come from SG_* environment variables. When the gateway runs natively
(scripts/local.py) they are also read from ./.env, which scripts/setup.py writes.
Secrets are typed as SecretStr so they never appear in reprs or logs.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SG_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: Literal["dev", "test", "prod"] = "dev"
    database_url: SecretStr
    redis_url: SecretStr

    # The one origin clients use. Security checks (DPoP htu, CORS, cookies) are built
    # from this value and never from Host or X-Forwarded-* request headers.
    public_base_url: str = "https://localhost:8443"

    # Argon2id needs 64 MiB per hash; cap how many run at once so a login flood
    # cannot exhaust memory.
    max_concurrent_hashes: int = Field(default=4, ge=1, le=64)

    @field_validator("public_base_url")
    @classmethod
    def _must_be_https_origin(cls, value: str) -> str:
        parts = urlsplit(value)
        if (
            parts.scheme != "https"
            or not parts.hostname
            or parts.path not in ("", "/")
            or parts.query
            or parts.fragment
            or parts.username
        ):
            raise ValueError("public_base_url must be an https origin, e.g. https://localhost:8443")
        return value.rstrip("/")


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]  # values come from the environment
