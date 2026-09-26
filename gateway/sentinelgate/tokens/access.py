"""Access tokens: short-lived ES256 JWTs (RFC 9068 "at+jwt").

Verification never trusts the token to say how it should be verified:
- the algorithm is fixed server-side to ES256 ("none" and HS* are rejected up front)
- jku / x5u / jwk / x5c headers are never used; tokens carrying them are rejected
- the key comes from our own key ring by kid, never from the token
- iss, aud, exp, nbf, iat, jti, sub are all required and checked
- revocation is checked per token (jti) and per session (sid) in Redis
"""

from __future__ import annotations

import base64
import json
import re
import secrets
import time
import uuid
from dataclasses import dataclass
from typing import Any

import jwt
from redis.asyncio import Redis

from sentinelgate.config import Settings
from sentinelgate.models import Role
from sentinelgate.tokens.keys import ALGORITHM, KeyRing, KeyUnavailable

TOKEN_TYPE = "at+jwt"  # noqa: S105 - JWT "typ" header value, not a secret
MAX_TOKEN_LENGTH = 4096
FORBIDDEN_HEADERS = frozenset({"jku", "x5u", "jwk", "x5c", "x5t", "x5t#S256", "crit"})
_KID = re.compile(r"[A-Za-z0-9_-]{16,64}")
_JTI = re.compile(r"[A-Za-z0-9_-]{16,64}")
_REQUIRED = ["exp", "iat", "nbf", "iss", "aud", "sub", "jti"]


class TokenRejected(Exception):
    """An access token failed validation.

    `reason` goes back to the client; `attack` names the security event when the
    failure looks like an attack rather than an ordinary expired session.
    """

    def __init__(self, reason: str, *, attack: str | None = None, severity: str = "medium"):
        super().__init__(reason)
        self.reason = reason
        self.attack = attack
        self.severity = severity


@dataclass(frozen=True)
class AccessClaims:
    user_id: uuid.UUID
    role: str
    sid: uuid.UUID
    jti: str
    jkt: str | None
    amr: tuple[str, ...]
    exp: int


def _parse_header(token: str) -> dict[str, Any]:
    """Decode the JOSE header ourselves (no validation yet), so every attack is
    classified consistently before the library rejects it."""
    segments = token.split(".")
    if len(segments) != 3:
        raise TokenRejected("malformed")
    try:
        raw = base64.urlsafe_b64decode(segments[0] + "=" * (-len(segments[0]) % 4))
        header = json.loads(raw)
    except ValueError:  # bad base64, bad UTF-8 and bad JSON are all ValueErrors
        raise TokenRejected("malformed") from None
    if not isinstance(header, dict):
        raise TokenRejected("malformed")
    return header


def _revoked_jti_key(jti: str) -> str:
    return f"sg:revoked:jti:{jti}"


def _revoked_sid_key(sid: uuid.UUID | str) -> str:
    return f"sg:revoked:sid:{sid}"


class AccessTokenService:
    def __init__(self, settings: Settings, keyring: KeyRing, redis: Redis) -> None:
        self._settings = settings
        self._keyring = keyring
        self._redis = redis

    async def issue(
        self,
        *,
        user_id: uuid.UUID,
        role: str,
        sid: uuid.UUID,
        amr: tuple[str, ...],
        jkt: str | None,
    ) -> tuple[str, AccessClaims]:
        key = await self._keyring.signing_key()
        if key.private_key is None:  # signing_key() guarantees this; keeps type checkers honest
            raise KeyUnavailable("active key has no private half")
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": self._settings.jwt_issuer,
            "aud": self._settings.jwt_audience,
            "sub": str(user_id),
            "iat": now,
            "nbf": now,
            "exp": now + self._settings.access_token_ttl,
            "jti": secrets.token_urlsafe(16),
            "role": role,
            "sid": str(sid),
            "amr": list(amr),
        }
        if jkt is not None:
            claims["cnf"] = {"jkt": jkt}  # RFC 9449: token is bound to this DPoP key
        token = jwt.encode(
            claims,
            key.private_key,
            algorithm=ALGORITHM,
            headers={"kid": key.kid, "typ": TOKEN_TYPE},
        )
        return token, self._to_claims(claims)

    async def verify(self, token: str) -> AccessClaims:
        if not token or len(token) > MAX_TOKEN_LENGTH:
            raise TokenRejected("malformed")
        header = _parse_header(token)

        alg = header.get("alg")
        if not isinstance(alg, str):
            raise TokenRejected("malformed")
        if alg.lower() == "none":
            raise TokenRejected("alg_not_allowed", attack="jwt_alg_none", severity="high")
        if alg.upper().startswith("HS"):
            raise TokenRejected("alg_not_allowed", attack="jwt_alg_confusion", severity="high")
        if alg != ALGORITHM:
            raise TokenRejected("alg_not_allowed", attack="jwt_alg_not_allowed", severity="high")
        if FORBIDDEN_HEADERS & header.keys():
            raise TokenRejected("forbidden_header", attack="jwt_header_injection", severity="high")
        if header.get("typ") != TOKEN_TYPE:
            raise TokenRejected("wrong_token_type", attack="jwt_wrong_type", severity="medium")
        kid = header.get("kid")
        if not isinstance(kid, str) or not _KID.fullmatch(kid):
            raise TokenRejected("malformed")

        key = await self._keyring.verification_key(kid)
        if key is None:
            raise TokenRejected("unknown_key", attack="jwt_unknown_key", severity="medium")

        skew = self._settings.clock_skew
        try:
            claims = jwt.decode(
                token,
                key.public_key,
                algorithms=[ALGORITHM],
                audience=self._settings.jwt_audience,
                issuer=self._settings.jwt_issuer,
                leeway=skew,
                options={"require": _REQUIRED, "strict_aud": True},
            )
        except jwt.ExpiredSignatureError:
            raise TokenRejected("expired", attack="jwt_expired", severity="low") from None
        except jwt.InvalidSignatureError:
            raise TokenRejected("bad_signature", attack="jwt_tampered", severity="high") from None
        except jwt.ImmatureSignatureError:
            raise TokenRejected("not_yet_valid", attack="jwt_invalid_claims") from None
        except (jwt.InvalidAudienceError, jwt.InvalidIssuerError, jwt.MissingRequiredClaimError):
            raise TokenRejected("invalid_claims", attack="jwt_invalid_claims") from None
        except jwt.InvalidTokenError:
            raise TokenRejected("malformed") from None

        now = int(time.time())
        iat, exp = claims["iat"], claims["exp"]
        if not isinstance(iat, int) or not isinstance(exp, int) or iat > now + skew:
            raise TokenRejected("invalid_claims", attack="jwt_invalid_claims")
        if exp - iat > self._settings.access_token_ttl + skew:
            # Only reachable with a stolen signing key: refuse absurd lifetimes.
            raise TokenRejected("invalid_lifetime", attack="jwt_invalid_claims", severity="high")
        result = self._to_claims(claims)

        if await self._redis.exists(_revoked_jti_key(result.jti), _revoked_sid_key(result.sid)):
            raise TokenRejected("revoked", attack="jwt_revoked", severity="medium")
        return result

    def _to_claims(self, claims: dict[str, Any]) -> AccessClaims:
        try:
            amr = claims.get("amr", [])
            cnf = claims.get("cnf")
            jkt = cnf.get("jkt") if isinstance(cnf, dict) else None
            result = AccessClaims(
                user_id=uuid.UUID(claims["sub"]),
                role=Role(claims["role"]).value,
                sid=uuid.UUID(claims["sid"]),
                jti=claims["jti"],
                jkt=jkt if isinstance(jkt, str) else None,
                amr=tuple(a for a in amr if isinstance(a, str)) if isinstance(amr, list) else (),
                exp=int(claims["exp"]),
            )
        except (KeyError, ValueError, TypeError, AttributeError):
            raise TokenRejected("invalid_claims", attack="jwt_invalid_claims") from None
        if not _JTI.fullmatch(result.jti):
            raise TokenRejected("invalid_claims", attack="jwt_invalid_claims")
        return result

    async def revoke_token(self, jti: str, exp: int) -> None:
        ttl = max(1, exp - int(time.time()) + self._settings.clock_skew)
        await self._redis.set(_revoked_jti_key(jti), b"1", ex=ttl)

    async def revoke_sessions(self, sids: list[uuid.UUID]) -> None:
        """Kill every access token of these sessions until they would expire anyway."""
        if not sids:
            return
        ttl = self._settings.access_token_ttl + self._settings.clock_skew
        async with self._redis.pipeline(transaction=True) as pipe:
            for sid in sids:
                pipe.set(_revoked_sid_key(sid), b"1", ex=ttl)
            await pipe.execute()
