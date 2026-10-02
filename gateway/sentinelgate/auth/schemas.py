"""Request and response models for the auth API.

Request models forbid unknown fields, so a client cannot smuggle extra attributes
such as {"role": "admin"} into registration (mass-assignment protection).
"""

from __future__ import annotations

import re
import unicodedata
import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

USERNAME_PATTERN = re.compile(r"[a-z0-9][a-z0-9._-]{1,30}[a-z0-9]")


def normalize_username(value: str) -> str:
    """NFKC + lowercase, then 3-32 chars of [a-z0-9._-], starting/ending alphanumeric."""
    value = unicodedata.normalize("NFKC", value).strip().lower()
    if not USERNAME_PATTERN.fullmatch(value):
        raise ValueError(
            "username must be 3-32 characters of letters, digits, '.', '_' or '-', "
            "starting and ending with a letter or digit"
        )
    return value


Username = Annotated[str, Field(min_length=1, max_length=64), AfterValidator(normalize_username)]
Password = Annotated[str, Field(min_length=1, max_length=128)]


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: Username
    password: Password


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # Not pattern-validated here: a malformed username is simply "invalid credentials".
    username: Annotated[str, Field(min_length=1, max_length=64)]
    password: Password


class MfaRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mfa_token: Annotated[str, Field(min_length=16, max_length=128)]
    code: Annotated[str, Field(min_length=6, max_length=32)]


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    username: str
    role: str
    created_at: datetime


class TokenResponse(BaseModel):
    access_token: str
    token_type: str
    expires_in: int
    user: UserOut


class MfaChallengeResponse(BaseModel):
    mfa_required: Literal[True] = True
    mfa_token: str
    expires_in: int


class MeOut(BaseModel):
    user_id: uuid.UUID
    role: str
    session_id: uuid.UUID
    amr: list[str]


class SessionOut(BaseModel):
    id: uuid.UUID
    created_at: datetime
    last_used_at: datetime
    ip: str | None
    user_agent: str | None
    current: bool
