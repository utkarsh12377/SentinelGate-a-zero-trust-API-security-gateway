"""ES256 signing keys: generation, encrypted storage, rotation and the JWKS key ring.

- Keys are P-256 (ES256). The kid is the RFC 7638 thumbprint of the public key.
- Private keys are Fernet-encrypted in PostgreSQL and destroyed when a key stops
  being the active signer; only its public half stays published.
- Rotation overlap: the previous key stays in the JWKS for access_token_ttl + skew,
  so tokens it already signed keep verifying until they expire.
- Fail closed: no active key, or a key that cannot be decrypted, means no tokens
  are issued (KeyUnavailable -> HTTP 503).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from jwt import PyJWK
from jwt.algorithms import ECAlgorithm
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sentinelgate.models import SigningKey
from sentinelgate.tokens.jose import b64url

__all__ = ["ALGORITHM", "KeyRing", "KeyUnavailable", "b64url", "jwk_thumbprint", "public_jwk"]

ALGORITHM = "ES256"
_FORCED_RELOAD_COOLDOWN = 5.0  # seconds between reloads triggered by unknown kids


class KeyUnavailable(Exception):
    """No usable signing or verification key: the gateway must fail closed."""


def public_jwk(public_key: ec.EllipticCurvePublicKey) -> dict[str, str]:
    jwk = json.loads(ECAlgorithm.to_jwk(public_key))
    return {"kty": "EC", "crv": jwk["crv"], "x": jwk["x"], "y": jwk["y"]}


def jwk_thumbprint(jwk: dict[str, Any]) -> str:
    """RFC 7638 JWK thumbprint (SHA-256) of an EC public key."""
    members = {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]}
    canonical = json.dumps(members, separators=(",", ":"), sort_keys=True).encode()
    return b64url(hashlib.sha256(canonical).digest())


def _now() -> datetime:
    return datetime.now(UTC)


async def rotate_signing_key(db: AsyncSession, fernet: Fernet, overlap_seconds: int) -> str:
    """Create a new active key; the old active key becomes 'retiring' and loses its
    private half immediately. Returns the new kid."""
    now = _now()
    await db.execute(
        update(SigningKey)
        .where(SigningKey.status == "active")
        .values(
            status="retiring",
            private_key_encrypted=None,
            retire_after=now + timedelta(seconds=overlap_seconds),
        )
    )
    private_key = ec.generate_private_key(ec.SECP256R1())
    jwk = public_jwk(private_key.public_key())
    pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    kid = jwk_thumbprint(jwk)
    db.add(
        SigningKey(
            kid=kid,
            algorithm=ALGORITHM,
            private_key_encrypted=fernet.encrypt(pem).decode("ascii"),
            public_jwk=jwk,
            status="active",
        )
    )
    await db.commit()
    return kid


async def ensure_active_key(db: AsyncSession, fernet: Fernet, overlap_seconds: int) -> str | None:
    """Create the first key if none is active. Returns the new kid, or None."""
    exists = await db.scalar(select(SigningKey.kid).where(SigningKey.status == "active"))
    if exists is not None:
        return None
    return await rotate_signing_key(db, fernet, overlap_seconds)


async def retire_expired_keys(db: AsyncSession) -> int:
    """Stop publishing retiring keys whose overlap window has passed."""
    result = await db.execute(
        update(SigningKey)
        .where(SigningKey.status == "retiring", SigningKey.retire_after <= _now())
        .values(status="retired", private_key_encrypted=None)
    )
    await db.commit()
    return result.rowcount or 0


@dataclass(frozen=True)
class LoadedKey:
    kid: str
    status: str
    public_key: Any
    private_key: ec.EllipticCurvePrivateKey | None
    jwk: dict[str, str]


class KeyRing:
    """In-memory cache of the published keys, reloaded from the database periodically."""

    def __init__(
        self, sessionmaker: async_sessionmaker[AsyncSession], fernet: Fernet, refresh_interval: int
    ) -> None:
        self._sessionmaker = sessionmaker
        self._fernet = fernet
        self._interval = refresh_interval
        self._keys: dict[str, LoadedKey] = {}
        self._active: LoadedKey | None = None
        self._loaded_at = float("-inf")
        self._forced_at = float("-inf")
        self._lock = asyncio.Lock()

    async def _load(self) -> None:
        async with self._sessionmaker() as db:
            rows = (
                await db.scalars(
                    select(SigningKey).where(SigningKey.status.in_(("active", "retiring")))
                )
            ).all()
        now = _now()
        keys: dict[str, LoadedKey] = {}
        active: LoadedKey | None = None
        for row in rows:
            if row.status == "retiring" and row.retire_after and row.retire_after <= now:
                continue
            private_key = None
            if row.status == "active":
                try:
                    pem = self._fernet.decrypt((row.private_key_encrypted or "").encode())
                    loaded = serialization.load_pem_private_key(pem, password=None)
                except (InvalidToken, ValueError) as exc:
                    raise KeyUnavailable("active signing key cannot be decrypted") from exc
                if not isinstance(loaded, ec.EllipticCurvePrivateKey):
                    raise KeyUnavailable("active signing key has the wrong type")
                private_key = loaded
            published = {**row.public_jwk, "kid": row.kid, "use": "sig", "alg": ALGORITHM}
            key = LoadedKey(
                kid=row.kid,
                status=row.status,
                public_key=PyJWK(row.public_jwk, algorithm=ALGORITHM).key,
                private_key=private_key,
                jwk=published,
            )
            keys[row.kid] = key
            if row.status == "active":
                active = key
        self._keys, self._active = keys, active
        self._loaded_at = time.monotonic()

    async def refresh(self, force: bool = False) -> None:
        if not force and time.monotonic() - self._loaded_at < self._interval:
            return
        async with self._lock:
            if force or time.monotonic() - self._loaded_at >= self._interval:
                await self._load()

    async def signing_key(self) -> LoadedKey:
        await self.refresh()
        if self._active is None or self._active.private_key is None:
            raise KeyUnavailable("no active signing key")
        return self._active

    async def verification_key(self, kid: str) -> LoadedKey | None:
        await self.refresh()
        key = self._keys.get(kid)
        # A kid we have not seen may belong to a key rotated in by another process.
        # Reload at most once per cooldown so random kids cannot hammer the database.
        if key is None and time.monotonic() - self._forced_at > _FORCED_RELOAD_COOLDOWN:
            self._forced_at = time.monotonic()
            await self.refresh(force=True)
            key = self._keys.get(kid)
        return key

    async def jwks(self) -> dict[str, list[dict[str, str]]]:
        await self.refresh()
        return {"keys": [k.jwk for k in self._keys.values()]}
