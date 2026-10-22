"""Verify the identity assertion the gateway attaches to every forwarded request.

The assertion is a short-lived JWT (HS256, shared secret, algorithm pinned here),
bound to the exact method and path of the request, with a unique jti that is
accepted once. Without it, a request is refused, so the backend is not usable
directly even if another local process can reach its port, and a captured
assertion cannot be replayed or reused for a different endpoint.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

import jwt
from fastapi import HTTPException, Request, status

ASSERTION_HEADER = "x-sentinelgate-identity"
AUDIENCE = "demo-backend"
ISSUER = "sentinelgate-gateway"
_REQUIRED = ["iss", "aud", "iat", "exp", "jti", "mth", "pth"]


@dataclass(frozen=True)
class Identity:
    user_id: str | None
    role: str | None
    request_id: str

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"


class ReplayCache:
    """Remembers assertion ids until they expire (in-memory; one process)."""

    def __init__(self) -> None:
        self._seen: dict[str, float] = {}

    def first_use(self, jti: str, expires_at: float) -> bool:
        now = time.time()
        if len(self._seen) > 10_000:
            self._seen = {k: v for k, v in self._seen.items() if v > now}
        if jti in self._seen and self._seen[jti] > now:
            return False
        self._seen[jti] = expires_at
        return True


def _deny(reason: str) -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, detail={"code": reason})


def verify_assertion(request: Request, secret: str, replay: ReplayCache) -> Identity:
    token = request.headers.get(ASSERTION_HEADER)
    if not token:
        raise _deny("missing_gateway_assertion")
    try:
        claims = jwt.decode(
            token,
            secret,
            algorithms=["HS256"],
            audience=AUDIENCE,
            issuer=ISSUER,
            options={"require": _REQUIRED},
        )
    except jwt.InvalidTokenError:
        raise _deny("invalid_gateway_assertion") from None
    if claims["mth"] != request.method or claims["pth"] != request.url.path:
        raise _deny("assertion_request_mismatch")
    if not replay.first_use(str(claims["jti"]), float(claims["exp"])):
        raise _deny("assertion_replayed")
    return Identity(
        user_id=claims.get("sub"), role=claims.get("role"), request_id=str(claims["jti"])
    )
