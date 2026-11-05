"""Signed identity assertion sent to the backend with every forwarded request.

Client-supplied identity headers are always stripped. The gateway then adds its own
short-lived (30s), single-use, request-bound JWT. HS256 with a shared secret is
appropriate here: both ends are ours and the backend pins the algorithm.
"""

from __future__ import annotations

import time

import jwt

from sentinelgate.auth.guard import Principal

ASSERTION_HEADER = "x-sentinelgate-identity"
AUDIENCE = "demo-backend"
ISSUER = "sentinelgate-gateway"
TTL_SECONDS = 30


def mint_assertion(
    secret: str, *, method: str, path: str, request_id: str, principal: Principal | None
) -> str:
    now = int(time.time())
    claims: dict[str, object] = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": now,
        "exp": now + TTL_SECONDS,
        "jti": request_id,
        "mth": method,
        "pth": path,
    }
    if principal is not None:
        claims["sub"] = str(principal.user_id)
        claims["role"] = principal.role
    return jwt.encode(claims, secret, algorithm="HS256")
