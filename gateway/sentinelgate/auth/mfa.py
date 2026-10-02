"""Admin two-factor authentication: TOTP (RFC 6238) plus one-time recovery codes.

- The TOTP secret is 160 random bits, Fernet-encrypted at rest.
- A code is accepted for the previous, current or next 30-second step (clock drift),
  but each step can be used only once: totp_last_step is advanced atomically, so a
  shoulder-surfed or intercepted code cannot be replayed.
- Recovery codes have 80 bits of entropy, are stored as SHA-256 hashes and are
  single-use (atomic UPDATE ... WHERE used_at IS NULL).
- Login is two steps. After the password check the client gets a short-lived MFA
  challenge (Redis) that allows a limited number of code attempts.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

import pyotp
from cryptography.fernet import Fernet, InvalidToken
from redis.asyncio import Redis
from sqlalchemy import delete, or_, update
from sqlalchemy.ext.asyncio import AsyncSession

from sentinelgate.models import RecoveryCode, User
from sentinelgate.tokens.keys import KeyUnavailable

ISSUER = "SentinelGate"
STEP_SECONDS = 30
RECOVERY_CODE_COUNT = 10
_BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_TOTP_CODE = re.compile(r"\d{6}")
_RECOVERY_CODE = re.compile(r"[A-Z2-7]{16}")


def provisioning_uri(secret: str, username: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=ISSUER)


def generate_recovery_codes() -> list[str]:
    codes = []
    for _ in range(RECOVERY_CODE_COUNT):
        raw = "".join(secrets.choice(_BASE32) for _ in range(16))
        codes.append("-".join(raw[i : i + 4] for i in range(0, 16, 4)))
    return codes


def _normalise_recovery_code(code: str) -> str:
    return code.strip().upper().replace("-", "").replace(" ", "")


def hash_recovery_code(code: str) -> str:
    return hashlib.sha256(_normalise_recovery_code(code).encode()).hexdigest()


async def enroll(db: AsyncSession, fernet: Fernet, user: User) -> tuple[str, str, list[str]]:
    """(Re)enrol a user: new secret, new recovery codes. Returns (secret, uri, codes)."""
    secret = pyotp.random_base32()
    user.totp_secret_encrypted = fernet.encrypt(secret.encode()).decode("ascii")
    user.totp_enabled = True
    user.totp_last_step = None
    await db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    codes = generate_recovery_codes()
    db.add_all(RecoveryCode(user_id=user.id, code_hash=hash_recovery_code(c)) for c in codes)
    await db.commit()
    return secret, provisioning_uri(secret, user.username), codes


async def verify_second_factor(
    db: AsyncSession, fernet: Fernet, user: User, code: str
) -> str | None:
    """Return "otp" or "recovery" for an accepted code, else None."""
    code = code.strip()
    if _TOTP_CODE.fullmatch(code):
        return "otp" if await _verify_totp(db, fernet, user, code) else None
    if _RECOVERY_CODE.fullmatch(_normalise_recovery_code(code)):
        return "recovery" if await _use_recovery_code(db, user, code) else None
    return None


async def _verify_totp(db: AsyncSession, fernet: Fernet, user: User, code: str) -> bool:
    if not user.totp_enabled or not user.totp_secret_encrypted:
        return False
    try:
        secret = fernet.decrypt(user.totp_secret_encrypted.encode()).decode()
    except InvalidToken as exc:
        raise KeyUnavailable("TOTP secret cannot be decrypted") from exc
    totp = pyotp.TOTP(secret)
    current = int(time.time()) // STEP_SECONDS
    for step in (current - 1, current, current + 1):
        if hmac.compare_digest(totp.at(step * STEP_SECONDS), code):
            accepted = await db.execute(
                update(User)
                .where(
                    User.id == user.id,
                    or_(User.totp_last_step.is_(None), User.totp_last_step < step),
                )
                .values(totp_last_step=step)
                .returning(User.id)
            )
            ok = accepted.first() is not None
            await db.commit()
            return ok
    return False


async def _use_recovery_code(db: AsyncSession, user: User, code: str) -> bool:
    used = await db.execute(
        update(RecoveryCode)
        .where(
            RecoveryCode.user_id == user.id,
            RecoveryCode.code_hash == hash_recovery_code(code),
            RecoveryCode.used_at.is_(None),
        )
        .values(used_at=datetime.now(UTC))
        .returning(RecoveryCode.id)
    )
    ok = used.first() is not None
    await db.commit()
    return ok


@dataclass(frozen=True)
class Challenge:
    user_id: uuid.UUID
    jkt: str | None


class MfaChallenges:
    """Short-lived, attempt-limited tokens linking password step and code step."""

    def __init__(self, redis: Redis, ttl: int, max_attempts: int) -> None:
        self._redis = redis
        self._ttl = ttl
        self._max_attempts = max_attempts

    @staticmethod
    def _key(token: str) -> str:
        return "sg:mfa:" + hashlib.sha256(token.encode()).hexdigest()

    async def create(self, user_id: uuid.UUID, jkt: str | None) -> str:
        token = secrets.token_urlsafe(32)
        key = self._key(token)
        async with self._redis.pipeline(transaction=True) as pipe:
            pipe.hset(key, mapping={"user_id": str(user_id), "jkt": jkt or "", "attempts": 0})
            pipe.expire(key, self._ttl)
            await pipe.execute()
        return token

    async def attempt(self, token: str) -> Challenge | None:
        """Count one attempt. None if the challenge is unknown, expired or exhausted."""
        key = self._key(token)
        async with self._redis.pipeline(transaction=True) as pipe:
            pipe.hincrby(key, "attempts", 1)
            pipe.hgetall(key)
            attempts, data = await pipe.execute()
        if not data or b"user_id" not in data:
            await self._redis.delete(key)  # HINCRBY created a stray key
            return None
        if attempts > self._max_attempts:
            await self._redis.delete(key)
            return None
        jkt = data.get(b"jkt", b"").decode() or None
        return Challenge(user_id=uuid.UUID(data[b"user_id"].decode()), jkt=jkt)

    async def consume(self, token: str) -> None:
        await self._redis.delete(self._key(token))
