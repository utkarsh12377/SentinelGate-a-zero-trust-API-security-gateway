"""Public auth endpoints."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, status

from sentinelgate.auth import service
from sentinelgate.auth.schemas import LoginRequest, LoginResponse, RegisterRequest, UserOut
from sentinelgate.deps import PasswordsDep, SessionDep

router = APIRouter(prefix="/auth", tags=["auth"])

INVALID_CREDENTIALS = {"code": "invalid_credentials", "message": "Invalid username or password"}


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
async def login(body: LoginRequest, session: SessionDep, passwords: PasswordsDep) -> LoginResponse:
    user = await service.authenticate(session, passwords, body.username, body.password)
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail=INVALID_CREDENTIALS)
    return LoginResponse(user=UserOut.model_validate(user))
