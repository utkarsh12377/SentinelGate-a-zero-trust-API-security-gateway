"""Test helpers: create accounts and drive the API like a real DPoP client."""

from __future__ import annotations

import base64
import json
import secrets
import time
from typing import Any

import httpx
import jwt
import pyotp
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI

from sentinelgate.auth.mfa import enroll
from sentinelgate.auth.service import register_user
from sentinelgate.models import Role, User
from sentinelgate.tokens.jose import access_token_hash
from sentinelgate.tokens.keys import jwk_thumbprint, public_jwk
from sentinelgate.tokens.refresh import REFRESH_COOKIE
from tests.conftest import PUBLIC_BASE_URL, STRONG_PASSWORD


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


class DpopKey:
    """A client-held P-256 key that signs DPoP proofs (RFC 9449)."""

    def __init__(self) -> None:
        self.private_key = ec.generate_private_key(ec.SECP256R1())
        self.jwk = public_jwk(self.private_key.public_key())
        self.jkt = jwk_thumbprint(self.jwk)

    def proof(
        self,
        method: str,
        path: str,
        *,
        access_token: str | None = None,
        header: dict[str, Any] | None = None,
        **claims: Any,
    ) -> str:
        body: dict[str, Any] = {
            "jti": secrets.token_urlsafe(16),
            "htm": method,
            "htu": PUBLIC_BASE_URL + path.split("?")[0],
            "iat": int(time.time()),
        }
        if access_token is not None:
            body["ath"] = access_token_hash(access_token)
        body.update(claims)
        jose_header = {"typ": "dpop+jwt", "jwk": self.jwk, **(header or {})}
        return jwt.encode(body, self.private_key, algorithm="ES256", headers=jose_header)


class Account:
    """A user driving the API through an httpx client (one cookie jar per client)."""

    def __init__(
        self,
        client: httpx.AsyncClient,
        username: str = "alice",
        password: str = STRONG_PASSWORD,
        key: DpopKey | None = None,
    ) -> None:
        self.client = client
        self.username = username
        self.password = password
        self.key = key or DpopKey()
        self.access_token: str | None = None

    def headers(self, method: str, path: str, token: str | None = None) -> dict[str, str]:
        token = token or self.access_token or ""
        return {
            "Authorization": f"DPoP {token}",
            "DPoP": self.key.proof(method, path, access_token=token),
        }

    def _remember(self, resp: httpx.Response) -> httpx.Response:
        if resp.status_code == 200 and "access_token" in resp.json():
            self.access_token = resp.json()["access_token"]
        return resp

    async def login(self, **extra: Any) -> httpx.Response:
        body = {"username": self.username, "password": self.password, **extra}
        proof = self.key.proof("POST", "/auth/login")
        return self._remember(
            await self.client.post("/auth/login", json=body, headers={"DPoP": proof})
        )

    async def login_with_mfa(self, secret: str) -> httpx.Response:
        first = await self.login()
        assert first.json().get("mfa_required"), first.text
        return await self.submit_mfa(first.json()["mfa_token"], pyotp.TOTP(secret).now())

    async def submit_mfa(self, mfa_token: str, code: str) -> httpx.Response:
        body = {"mfa_token": mfa_token, "code": code}
        proof = self.key.proof("POST", "/auth/login/mfa")
        resp = await self.client.post("/auth/login/mfa", json=body, headers={"DPoP": proof})
        return self._remember(resp)

    async def refresh(self, refresh_token: str | None = None) -> httpx.Response:
        if refresh_token is not None:  # replay a specific (possibly stolen) token
            self.client.cookies.clear()
            self.client.cookies.set(REFRESH_COOKIE, refresh_token, domain="localhost.local")
        proof = self.key.proof("POST", "/auth/refresh")
        return self._remember(await self.client.post("/auth/refresh", headers={"DPoP": proof}))

    async def request(
        self, method: str, path: str, *, token: str | None = None, **kwargs: Any
    ) -> httpx.Response:
        headers = {**self.headers(method, path, token), **kwargs.pop("headers", {})}
        return await self.client.request(method, path, headers=headers, **kwargs)

    def refresh_cookie(self) -> str | None:
        return self.client.cookies.get(REFRESH_COOKIE)
