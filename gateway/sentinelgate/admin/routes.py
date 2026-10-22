"""Admin endpoints for incident response: kill sessions and tokens, manage IP bans."""

from __future__ import annotations

import ipaddress
import time
from typing import Annotated

from fastapi import APIRouter, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from sentinelgate.auth.guard import AdminUser
from sentinelgate.auth.schemas import normalize_username
from sentinelgate.deps import SessionDep, SettingsDep
from sentinelgate.events import record
from sentinelgate.models import User
from sentinelgate.tokens.access import AccessTokenService
from sentinelgate.tokens.refresh import revoke_user_sessions
from sentinelgate.traffic.bans import BanList

router = APIRouter(prefix="/admin", tags=["admin"])


class BanOut(BaseModel):
    ip: str
    seconds_left: int
    reason: str


@router.get("/bans")
async def list_bans(request: Request, admin: AdminUser) -> list[BanOut]:
    bans: BanList = request.app.state.bans
    return [
        BanOut(ip=b.ip, seconds_left=b.seconds_left, reason=b.reason) for b in await bans.active()
    ]


@router.delete("/bans/{ip}", status_code=status.HTTP_204_NO_CONTENT)
async def lift_ban(ip: str, request: Request, admin: AdminUser) -> Response:
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail={"code": "not_found"}) from None
    bans: BanList = request.app.state.bans
    if not await bans.lift(ip):
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail={"code": "not_found"})
    record(request, "admin_lifted_ban", "info", "allowed", target_ip=ip)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


class RevokeTokenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    jti: Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{16,64}$")]


class RevokedSessions(BaseModel):
    username: str
    revoked_sessions: int


@router.post("/users/{username}/revoke-sessions")
async def revoke_sessions_for_user(
    username: str, request: Request, admin: AdminUser, db: SessionDep
) -> RevokedSessions:
    """Log a user out everywhere: every refresh family and every live access token."""
    try:
        username = normalize_username(username)
    except ValueError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail={"code": "not_found"}) from None
    user = await db.scalar(select(User).where(User.username == username))
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail={"code": "not_found"})
    revoked = await revoke_user_sessions(db, user.id, "admin_revoked")
    tokens: AccessTokenService = request.app.state.tokens
    await tokens.revoke_sessions(revoked)
    record(
        request, "admin_revoked_sessions", "info", "allowed", target=username, count=len(revoked)
    )
    return RevokedSessions(username=username, revoked_sessions=len(revoked))


@router.post("/tokens/revoke", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_token(
    body: RevokeTokenRequest, request: Request, admin: AdminUser, settings: SettingsDep
) -> Response:
    """Revoke a single access token by its jti (e.g. one seen in a leaked log)."""
    tokens: AccessTokenService = request.app.state.tokens
    await tokens.revoke_token(body.jti, int(time.time()) + settings.access_token_ttl)
    record(request, "admin_revoked_token", "info", "allowed", jti=body.jti)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
