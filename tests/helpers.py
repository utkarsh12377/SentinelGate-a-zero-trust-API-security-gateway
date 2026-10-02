"""Test helpers: create accounts and drive the API like a real client."""

from __future__ import annotations

import base64
import json
from typing import Any

import httpx
import pyotp
from fastapi import FastAPI

from sentinelgate.auth.mfa import enroll
from sentinelgate.auth.service import register_user
from sentinelgate.models import Role, User
from sentinelgate.tokens.refresh import REFRESH_COOKIE
from tests.conftest import STRONG_PASSWORD


async def create_user(
    app: FastAPI, username: str = "alice", password: str = STRONG_PASSWORD, role: Role = Role.USER
) -> User:
    async with app.state.db.sessionmaker() as session:
        return await register_user(session, app.state.passwords, username, password, role=role)


async def create_admin(app: FastAPI, username: str = "root") -> tuple[User, str, list[str]]:
    """An admin enrolled in TOTP. Returns (user, totp_secret, recovery_codes)."""
    created = await create_user(app, username, role=Role.ADMIN)
    async with app.state.db.sessionmaker() as session:
        user = await session.get(User, created.id)
        assert user is not None
        secret, _, codes = await enroll(session, app.state.settings.fernet(), user)
    return user, secret, codes


def b64url_json(data: dict[str, Any]) -> str:
    raw = json.dumps(data, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def decode_segment(segment: str) -> dict[str, Any]:
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


class Account:
    """A user driving the API through an httpx client (one cookie jar per client)."""

    def __init__(
        self, client: httpx.AsyncClient, username: str = "alice", password: str = STRONG_PASSWORD
    ) -> None:
        self.client = client
        self.username = username
        self.password = password
        self.access_token: str | None = None

    def headers(self, method: str, path: str, token: str | None = None) -> dict[str, str]:
        return {"Authorization": f"Bearer {token or self.access_token}"}

    def _remember(self, resp: httpx.Response) -> httpx.Response:
        if resp.status_code == 200 and "access_token" in resp.json():
            self.access_token = resp.json()["access_token"]
        return resp

    async def login(self, **extra: Any) -> httpx.Response:
        body = {"username": self.username, "password": self.password, **extra}
        return self._remember(await self.client.post("/auth/login", json=body))

    async def login_with_mfa(self, secret: str) -> httpx.Response:
        first = await self.login()
        assert first.json().get("mfa_required"), first.text
        return await self.submit_mfa(first.json()["mfa_token"], pyotp.TOTP(secret).now())

    async def submit_mfa(self, mfa_token: str, code: str) -> httpx.Response:
        body = {"mfa_token": mfa_token, "code": code}
        return self._remember(await self.client.post("/auth/login/mfa", json=body))

    async def refresh(self, refresh_token: str | None = None) -> httpx.Response:
        if refresh_token is not None:  # replay a specific (possibly stolen) token
            self.client.cookies.clear()
            self.client.cookies.set(REFRESH_COOKIE, refresh_token, domain="localhost.local")
        return self._remember(await self.client.post("/auth/refresh"))

    async def request(
        self, method: str, path: str, *, token: str | None = None, **kwargs: Any
    ) -> httpx.Response:
        headers = {**self.headers(method, path, token), **kwargs.pop("headers", {})}
        return await self.client.request(method, path, headers=headers, **kwargs)

    def refresh_cookie(self) -> str | None:
        return self.client.cookies.get(REFRESH_COOKIE)
