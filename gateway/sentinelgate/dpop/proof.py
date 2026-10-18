"""DPoP proof validation (RFC 9449).

A DPoP proof is a small JWT the client signs with its own private key for every
request. Tokens issued to that client carry the key's thumbprint (cnf.jkt), so a
stolen token is useless without the key, which never leaves the client.

Checks, in order:
  typ == "dpop+jwt"; alg in the server allowlist; header jwk is a *public* P-256 key
  signature verifies with that jwk
  htm == request method; htu == configured public URL + request path
    (never derived from Host or X-Forwarded-* headers)
  iat within the freshness window; jti present
  ath == SHA-256 of the access token, when one is presented
  jti not seen before (Redis SET NX with TTL: atomic, so a replay race has one winner)
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import jwt
from jwt import PyJWK
from redis.asyncio import Redis
from starlette.requests import Request

from sentinelgate.config import Settings
from sentinelgate.tokens.jose import MalformedJose, access_token_hash, unverified_header
from sentinelgate.tokens.keys import jwk_thumbprint

ALLOWED_ALGORITHMS = ("ES256",)
PROOF_TYPE = "dpop+jwt"
MAX_PROOF_LENGTH = 4096


class DpopRejected(Exception):
    def __init__(self, reason: str, *, attack: str | None = None, severity: str = "medium"):
        super().__init__(reason)
        self.reason = reason
        self.attack = attack
        self.severity = severity


@dataclass(frozen=True)
class DpopProof:
    jkt: str
    jti: str
    iat: int


def _origin_and_path(url: str) -> tuple[str, str, int, str]:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    port = parts.port or (443 if scheme == "https" else 80)
    return scheme, (parts.hostname or "").lower(), port, parts.path or "/"


class DpopVerifier:
    def __init__(self, settings: Settings, redis: Redis) -> None:
        self._settings = settings
        self._redis = redis
        self._expected_origin = _origin_and_path(settings.public_base_url)[:3]

    def _expected_htu(self, request: Request) -> tuple[str, str, int, str]:
        raw_path = request.scope.get("raw_path")
        path = raw_path.decode("latin-1") if raw_path else request.url.path
        return (*self._expected_origin, path)

    async def verify(self, request: Request, *, access_token: str | None) -> DpopProof:
        proofs = request.headers.getlist("dpop")
        if not proofs:
            raise DpopRejected("missing_proof")
        if len(proofs) > 1:
            raise DpopRejected("multiple_proofs", attack="dpop_invalid")
        proof = proofs[0]
        if len(proof) > MAX_PROOF_LENGTH:
            raise DpopRejected("malformed_proof", attack="dpop_invalid")
        try:
            header = unverified_header(proof)
        except MalformedJose:
            raise DpopRejected("malformed_proof", attack="dpop_invalid") from None

        if header.get("typ") != PROOF_TYPE:
            raise DpopRejected("wrong_proof_type", attack="dpop_invalid")
        alg = header.get("alg")
        if alg not in ALLOWED_ALGORITHMS:
            raise DpopRejected(
                "proof_alg_not_allowed", attack="dpop_alg_not_allowed", severity="high"
            )
        jwk = header.get("jwk")
        if not isinstance(jwk, dict) or jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
            raise DpopRejected("bad_proof_key", attack="dpop_invalid")
        if "d" in jwk:
            raise DpopRejected("private_key_in_proof", attack="dpop_invalid")
        try:
            public_key = PyJWK({k: jwk[k] for k in ("kty", "crv", "x", "y")}, algorithm=alg).key
        except (jwt.PyJWKError, jwt.InvalidKeyError, KeyError, ValueError, TypeError):
            # Attacker-controlled input: any parsing failure is a clean 401, never a 500.
            raise DpopRejected("bad_proof_key", attack="dpop_invalid") from None

        try:
            claims: dict[str, Any] = jwt.decode(
                proof,
                public_key,
                algorithms=list(ALLOWED_ALGORITHMS),
                options={"require": ["jti", "htm", "htu", "iat"], "verify_iat": False},
            )
        except jwt.InvalidSignatureError:
            raise DpopRejected(
                "bad_proof_signature", attack="dpop_invalid", severity="high"
            ) from None
        except jwt.InvalidTokenError:
            raise DpopRejected("malformed_proof", attack="dpop_invalid") from None

        if claims["htm"] != request.method:
            raise DpopRejected("htm_mismatch", attack="dpop_mismatch")
        htu = claims["htu"]
        if not isinstance(htu, str) or _origin_and_path(htu) != self._expected_htu(request):
            raise DpopRejected("htu_mismatch", attack="dpop_mismatch")
        iat, now = claims["iat"], int(time.time())
        skew = self._settings.clock_skew
        if not isinstance(iat, int) or not (
            now - self._settings.dpop_max_age - skew <= iat <= now + skew
        ):
            raise DpopRejected("stale_proof", attack="dpop_stale")
        jti = claims["jti"]
        if not isinstance(jti, str) or not 16 <= len(jti) <= 128:
            raise DpopRejected("malformed_proof", attack="dpop_invalid")
        if access_token is not None and claims.get("ath") != access_token_hash(access_token):
            raise DpopRejected("ath_mismatch", attack="dpop_mismatch", severity="high")

        jkt = jwk_thumbprint(jwk)
        # Replay check last, after the signature is verified, so junk cannot fill the cache.
        replay_key = "sg:dpop:jti:" + hashlib.sha256(f"{jkt}:{jti}".encode()).hexdigest()
        ttl = self._settings.dpop_max_age + 2 * skew
        if not await self._redis.set(replay_key, b"1", nx=True, ex=ttl):
            raise DpopRejected("proof_replayed", attack="dpop_replay", severity="high")
        return DpopProof(jkt=jkt, jti=jti, iat=iat)
