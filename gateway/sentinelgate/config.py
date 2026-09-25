"""Gateway configuration.

Values come from SG_* environment variables. When the gateway runs natively
(scripts/local.py) they are also read from ./.env, which scripts/setup.py writes.
Secrets are typed as SecretStr so they never appear in reprs or logs.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Literal
from urllib.parse import urlsplit

from cryptography.fernet import Fernet
from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

DAY = 24 * 3600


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

    # ---- Tokens -------------------------------------------------------------------
    # Fernet key that encrypts JWT signing keys and TOTP secrets at rest.
    key_encryption_key: SecretStr
    jwt_audience: str = "sentinelgate-api"
    access_token_ttl: int = Field(default=600, ge=60, le=3600)
    refresh_token_ttl: int = Field(default=7 * DAY, ge=3600, le=30 * DAY)
    session_max_age: int = Field(default=30 * DAY, ge=3600, le=90 * DAY)
    clock_skew: int = Field(default=30, ge=0, le=120)
    key_refresh_interval: int = Field(default=30, ge=1, le=600)

    # ---- Admin MFA ----------------------------------------------------------------
    mfa_challenge_ttl: int = Field(default=300, ge=30, le=900)
    mfa_max_attempts: int = Field(default=5, ge=1, le=10)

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

    @field_validator("key_encryption_key")
    @classmethod
    def _must_be_fernet_key(cls, value: SecretStr) -> SecretStr:
        try:
            Fernet(value.get_secret_value())
        except (ValueError, TypeError):
            raise ValueError(
                "key_encryption_key must be a Fernet key (run scripts/setup.py)"
            ) from None
        return value

    @property
    def jwt_issuer(self) -> str:
        return self.public_base_url

    @property
    def key_overlap_seconds(self) -> int:
        """How long a retired signing key stays published: long enough for every
        token it signed to expire."""
        return self.access_token_ttl + self.clock_skew

    def fernet(self) -> Fernet:
        return Fernet(self.key_encryption_key.get_secret_value())


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]  # values come from the environment
