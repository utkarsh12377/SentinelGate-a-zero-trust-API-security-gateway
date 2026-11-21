"""Request authentication: who is calling, and are they allowed?

`CurrentUser` runs on every protected request (zero trust: nothing is trusted
because of where it came from):
  1. `Authorization: DPoP <token>`: Bearer is refused, every token is key-bound
  2. the access token is fully validated (see tokens/access.py)
  3. the DPoP proof is validated and its key must match the token's cnf.jkt,
     so a stolen token is useless without the client's private key
  4. the per-user rate limit is applied
`AdminUser` additionally requires the admin role AND a second factor in the session.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status

from sentinelgate.dpop.proof import DpopProof, DpopRejected, DpopVerifier
from sentinelgate.events import record
from sentinelgate.models import Role
from sentinelgate.tokens.access import AccessTokenService, TokenRejected

ACCEPTED_SCHEME = "dpop"


@dataclass(frozen=True)
class Principal:
    user_id: uuid.UUID
    role: str
    sid: uuid.UUID
    jti: str
    jkt: str | None
    amr: tuple[str, ...]
    exp: int

    @property
    def is_admin(self) -> bool:
        return self.role == Role.ADMIN.value


def unauthorized(reason: str, *, dpop_error: bool = False) -> HTTPException:
    error = "invalid_dpop_proof" if dpop_error else "invalid_token"
    return HTTPException(
        status.HTTP_401_UNAUTHORIZED,
        detail={"code": reason, "message": "Authentication required"},
        headers={
            "WWW-Authenticate": f'DPoP algs="ES256", error="{error}", error_description="{reason}"'
        },
    )


def forbidden(reason: str) -> HTTPException:
    return HTTPException(
        status.HTTP_403_FORBIDDEN, detail={"code": reason, "message": "Not allowed"}
    )


def _split_authorization(request: Request) -> tuple[str, str]:
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    return scheme.lower(), token.strip()


async def require_proof(request: Request, *, access_token: str | None) -> DpopProof:
    """Validate the request's DPoP proof, recording attacks; raises 401 on failure."""
    verifier: DpopVerifier = request.app.state.dpop
    try:
        return await verifier.verify(request, access_token=access_token)
    except DpopRejected as exc:
        if exc.attack:
            record(request, exc.attack, exc.severity, reason=exc.reason)
        elif access_token is not None:  # a token presented without its proof
            record(request, "dpop_missing", "medium", reason=exc.reason)
        else:  # e.g. a scripted login attempt from a tool that does not speak DPoP
            record(request, "dpop_missing", "low", reason=exc.reason)
        raise unauthorized(exc.reason, dpop_error=True) from None


async def authenticate_request(request: Request) -> Principal:
    scheme, token = _split_authorization(request)
    if not token:
        raise unauthorized("missing_token")
    if scheme == "bearer":
        record(request, "dpop_missing", "medium", reason="bearer_scheme")
        raise unauthorized("dpop_required")
    if scheme != ACCEPTED_SCHEME:
        raise unauthorized("unsupported_scheme")

    tokens: AccessTokenService = request.app.state.tokens
    try:
        claims = await tokens.verify(token)
    except TokenRejected as exc:
        if exc.attack:
            record(request, exc.attack, exc.severity, reason=exc.reason)
        raise unauthorized(exc.reason) from None
    if claims.jkt is None:
        raise unauthorized("unbound_token")

    proof = await require_proof(request, access_token=token)
    if proof.jkt != claims.jkt:
        record(request, "stolen_token_replay", "critical", reason="dpop_key_mismatch")
        raise unauthorized("dpop_key_mismatch", dpop_error=True)

    principal = Principal(
        user_id=claims.user_id,
        role=claims.role,
        sid=claims.sid,
        jti=claims.jti,
        jkt=claims.jkt,
        amr=claims.amr,
        exp=claims.exp,
    )
    request.state.principal = principal

    limiter = request.app.state.limiter
    decision = await limiter.hit(limiter.per_user, str(principal.user_id))
    if not decision.allowed:
        record(request, "user_rate_limited", "low")
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            detail={"code": "rate_limited", "message": "Too many requests"},
            headers={"Retry-After": str(decision.retry_after_seconds)},
        )
    return principal


CurrentUser = Annotated[Principal, Depends(authenticate_request)]


async def require_admin(request: Request, principal: CurrentUser) -> Principal:
    if not principal.is_admin:
        record(request, "privilege_escalation", "high", reason="admin_required")
        raise forbidden("admin_required")
    if "otp" not in principal.amr:
        record(request, "admin_without_mfa", "high", reason="mfa_required")
        raise forbidden("mfa_required")
    return principal


AdminUser = Annotated[Principal, Depends(require_admin)]
