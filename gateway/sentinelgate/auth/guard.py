"""Request authentication: who is calling, and are they allowed?

`CurrentUser` validates the access token on every request (zero trust: nothing is
trusted because of where it came from). `AdminUser` additionally requires the
admin role AND that the session was established with a second factor.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status

from sentinelgate.events import record
from sentinelgate.models import Role
from sentinelgate.tokens.access import AccessTokenService, TokenRejected

ACCEPTED_SCHEME = "bearer"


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


def unauthorized(reason: str) -> HTTPException:
    return HTTPException(
        status.HTTP_401_UNAUTHORIZED,
        detail={"code": reason, "message": "Authentication required"},
        headers={"WWW-Authenticate": f'Bearer error="invalid_token", error_description="{reason}"'},
    )


def forbidden(reason: str) -> HTTPException:
    return HTTPException(
        status.HTTP_403_FORBIDDEN, detail={"code": reason, "message": "Not allowed"}
    )


def _split_authorization(request: Request) -> tuple[str, str]:
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    return scheme.lower(), token.strip()


async def authenticate_request(request: Request) -> Principal:
    scheme, token = _split_authorization(request)
    if not token:
        raise unauthorized("missing_token")
    if scheme != ACCEPTED_SCHEME:
        raise unauthorized("unsupported_scheme")
    tokens: AccessTokenService = request.app.state.tokens
    try:
        claims = await tokens.verify(token)
    except TokenRejected as exc:
        if exc.attack:
            record(request, exc.attack, exc.severity, reason=exc.reason)
        raise unauthorized(exc.reason) from None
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
