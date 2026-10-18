"""Auth endpoints: register, login (+ MFA step), refresh, logout and sessions.

Every token-issuing endpoint requires a DPoP proof. The proof's key is bound into
the session and every access token (cnf.jkt), and later refreshes must prove
possession of the same key.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Cookie, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse

from sentinelgate.auth import service
from sentinelgate.auth.backoff import LoginBackoff
from sentinelgate.auth.guard import CurrentUser, require_proof
from sentinelgate.auth.mfa import MfaChallenges, verify_second_factor
from sentinelgate.auth.schemas import (
    LoginRequest,
    MeOut,
    MfaChallengeResponse,
    MfaRequest,
    RegisterRequest,
    SessionOut,
    TokenResponse,
    UserOut,
)
from sentinelgate.config import Settings
from sentinelgate.deps import PasswordsDep, SessionDep, SettingsDep
from sentinelgate.events import client_ip, record
from sentinelgate.models import User
from sentinelgate.tokens.access import AccessTokenService
from sentinelgate.tokens.refresh import (
    REFRESH_COOKIE,
    REFRESH_COOKIE_PATH,
    RefreshRejected,
    active_sessions,
    revoke_session,
    rotate,
    start_session,
)

router = APIRouter(prefix="/auth", tags=["auth"])

TOKEN_TYPE = "DPoP"  # noqa: S105 - OAuth token_type value, not a secret
INVALID_CREDENTIALS = {"code": "invalid_credentials", "message": "Invalid username or password"}
NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}


def _set_refresh_cookie(response: Response, token: str, settings: Settings) -> None:
    response.set_cookie(
        REFRESH_COOKIE,
        token,
        max_age=settings.refresh_token_ttl,
        path=REFRESH_COOKIE_PATH,
        secure=True,
        httponly=True,
        samesite="strict",
    )


def _clear_refresh_cookie(response: Response) -> None:
    response.delete_cookie(
        REFRESH_COOKIE, path=REFRESH_COOKIE_PATH, secure=True, httponly=True, samesite="strict"
    )


async def _issue_tokens(
    request: Request,
    response: Response,
    db: SessionDep,
    user: User,
    *,
    amr: tuple[str, ...],
    jkt: str,
) -> TokenResponse:
    settings: Settings = request.app.state.settings
    tokens: AccessTokenService = request.app.state.tokens
    session, refresh_token = await start_session(
        db,
        settings,
        user,
        amr=amr,
        ip=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        jkt=jkt,
    )
    access, _ = await tokens.issue(
        user_id=user.id, role=user.role, sid=session.id, amr=amr, jkt=jkt
    )
    _set_refresh_cookie(response, refresh_token, settings)
    response.headers.update(NO_STORE)
    return TokenResponse(
        access_token=access,
        token_type=TOKEN_TYPE,
        expires_in=settings.access_token_ttl,
        user=UserOut.model_validate(user),
    )


@router.post("/register", status_code=status.HTTP_201_CREATED)
async def register(body: RegisterRequest, session: SessionDep, passwords: PasswordsDep) -> UserOut:
    """Public registration. Always creates a normal user; admins come from the CLI."""
    try:
        user = await service.register_user(session, passwords, body.username, body.password)
    except service.WeakPassword as exc:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={"code": "weak_password", "problems": exc.problems},
        ) from None
    except service.UsernameTaken:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            detail={"code": "username_unavailable", "message": "Username is not available"},
        ) from None
    return UserOut.model_validate(user)


@router.post("/login")
async def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    db: SessionDep,
    passwords: PasswordsDep,
    settings: SettingsDep,
) -> TokenResponse | MfaChallengeResponse:
    # Cheap checks first: a bad proof or an active backoff costs no password hashing.
    proof = await require_proof(request, access_token=None)
    backoff: LoginBackoff = request.app.state.backoff
    ip = client_ip(request) or "unknown"
    wait = await backoff.wait_seconds(ip, body.username)
    if wait:
        record(request, "login_throttled", "medium", username=body.username[:64])
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            detail={"code": "login_throttled", "message": "Too many failed attempts"},
            headers={"Retry-After": str(wait)},
        )

    user = await service.authenticate(db, passwords, body.username, body.password)
    if user is None:
        outcome = await backoff.record_failure(ip, body.username)
        record(request, "login_failed", "low", username=body.username[:64])
        if outcome.newly_suspicious:
            record(
                request, "brute_force_suspected", "high", "detected",
                username=body.username[:64], lock_seconds=outcome.lock_seconds,
            )  # fmt: skip
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail=INVALID_CREDENTIALS)
    await backoff.record_success(ip, body.username)

    if user.totp_enabled:
        challenges: MfaChallenges = request.app.state.mfa
        token = await challenges.create(user.id, jkt=proof.jkt)
        response.headers.update(NO_STORE)
        return MfaChallengeResponse(mfa_token=token, expires_in=settings.mfa_challenge_ttl)
    return await _issue_tokens(request, response, db, user, amr=("pwd",), jkt=proof.jkt)


@router.post("/login/mfa")
async def login_mfa(
    body: MfaRequest, request: Request, response: Response, db: SessionDep, settings: SettingsDep
) -> TokenResponse:
    proof = await require_proof(request, access_token=None)
    challenges: MfaChallenges = request.app.state.mfa
    challenge = await challenges.attempt(body.mfa_token)
    user = await db.get(User, challenge.user_id) if challenge else None
    if challenge is None or user is None or not user.is_active:
        record(request, "mfa_failed", "medium", reason="invalid_or_expired_challenge")
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            detail={"code": "invalid_mfa", "message": "Invalid or expired MFA challenge"},
        )
    if challenge.jkt != proof.jkt:
        # The challenge was issued to a different client key: likely stolen.
        await challenges.consume(body.mfa_token)
        record(request, "mfa_challenge_hijack", "high", user_id=str(user.id))
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            detail={"code": "invalid_mfa", "message": "Invalid or expired MFA challenge"},
        )
    factor = await verify_second_factor(db, settings.fernet(), user, body.code)
    if factor is None:
        record(request, "mfa_failed", "medium", reason="wrong_code", user_id=str(user.id))
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            detail={"code": "invalid_mfa", "message": "Invalid code"},
        )
    await challenges.consume(body.mfa_token)
    if factor == "recovery":
        record(request, "mfa_recovery_code_used", "medium", "detected", user_id=str(user.id))
    return await _issue_tokens(
        request, response, db, user, amr=("pwd", "otp", "mfa"), jkt=proof.jkt
    )


@router.post("/refresh")
async def refresh(
    request: Request,
    response: Response,
    db: SessionDep,
    settings: SettingsDep,
    refresh_token: Annotated[str | None, Cookie(alias=REFRESH_COOKIE)] = None,
) -> TokenResponse:
    tokens: AccessTokenService = request.app.state.tokens
    if not refresh_token or len(refresh_token) > 256:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            detail={"code": "missing_refresh_token", "message": "Authentication required"},
        )
    proof = await require_proof(request, access_token=None)
    try:
        session, user, new_token = await rotate(db, settings, refresh_token, jkt=proof.jkt)
    except RefreshRejected as exc:
        if exc.reason in ("reused", "key_mismatch") and exc.session_id is not None:
            await tokens.revoke_sessions([exc.session_id])
            record(
                request,
                "refresh_token_reuse" if exc.reason == "reused" else "refresh_token_wrong_key",
                "critical",
                session_id=str(exc.session_id),
            )
        failure = JSONResponse(
            {"detail": {"code": "invalid_refresh_token", "message": "Please log in again"}},
            status_code=status.HTTP_401_UNAUTHORIZED,
            headers=NO_STORE,
        )
        _clear_refresh_cookie(failure)
        return failure  # type: ignore[return-value]

    amr = tuple(session.amr.split())
    access, _ = await tokens.issue(
        user_id=user.id, role=user.role, sid=session.id, amr=amr, jkt=session.dpop_jkt
    )
    _set_refresh_cookie(response, new_token, settings)
    response.headers.update(NO_STORE)
    return TokenResponse(
        access_token=access,
        token_type=TOKEN_TYPE,
        expires_in=settings.access_token_ttl,
        user=UserOut.model_validate(user),
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(request: Request, principal: CurrentUser, db: SessionDep) -> Response:
    tokens: AccessTokenService = request.app.state.tokens
    await revoke_session(db, principal.sid, "logout")
    await tokens.revoke_sessions([principal.sid])
    await tokens.revoke_token(principal.jti, principal.exp)
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    _clear_refresh_cookie(response)
    return response


@router.get("/me")
async def me(principal: CurrentUser) -> MeOut:
    return MeOut(
        user_id=principal.user_id,
        role=principal.role,
        session_id=principal.sid,
        amr=list(principal.amr),
    )


@router.get("/sessions")
async def list_sessions(principal: CurrentUser, db: SessionDep) -> list[SessionOut]:
    sessions = await active_sessions(db, principal.user_id)
    return [
        SessionOut(
            id=s.id,
            created_at=s.created_at,
            last_used_at=s.last_used_at,
            ip=s.ip,
            user_agent=s.user_agent,
            current=s.id == principal.sid,
        )
        for s in sessions
    ]


@router.delete("/sessions/{session_id}", status_code=status.HTTP_204_NO_CONTENT)
async def end_session(
    session_id: uuid.UUID, request: Request, principal: CurrentUser, db: SessionDep
) -> Response:
    """Log out one of your own sessions (e.g. a lost phone)."""
    owned = {s.id for s in await active_sessions(db, principal.user_id)}
    if session_id not in owned:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail={"code": "not_found"})
    await revoke_session(db, session_id, "user_revoked")
    tokens: AccessTokenService = request.app.state.tokens
    await tokens.revoke_sessions([session_id])
    return Response(status_code=status.HTTP_204_NO_CONTENT)
