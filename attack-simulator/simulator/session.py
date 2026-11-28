"""A signed-in test account on one target, plus helpers the scenarios share."""

from __future__ import annotations

import secrets
from typing import Any

import httpx

from simulator.jose import DpopKey, parts
from simulator.net import Http
from simulator.targets import Target

REFRESH_COOKIE = "__Secure-sg_refresh"


class SetupFailed(RuntimeError):
    pass


class Session:
    def __init__(self, target: Target) -> None:
        self.target = target
        self.http = Http(target)
        self.key = DpopKey()
        self.username = f"sim-{secrets.token_hex(4)}"
        self.password = f"Sim-{secrets.token_urlsafe(18)}"
        self.access_token = ""
        self.refresh_token = ""  # insecure target only; SentinelGate uses an HttpOnly cookie

    @property
    def secure(self) -> bool:
        return self.target.secure

    def close(self) -> None:
        self.http.close()

    # ------------------------------------------------------------------ setup

    def sign_up_and_log_in(self) -> None:
        creds = {"username": self.username, "password": self.password}
        created = self.http.client.post(
            "/auth/register" if self.secure else "/register", json=creds
        )
        if created.status_code != 201:
            raise SetupFailed(f"could not register a test user (HTTP {created.status_code})")
        resp = self.login(self.password)
        if resp.status_code != 200:
            raise SetupFailed(f"could not log in the test user (HTTP {resp.status_code})")

    def login(self, password: str) -> httpx.Response:
        creds = {"username": self.username, "password": password}
        if self.secure:
            proof = self.key.proof("POST", self.http.url("/auth/login"))
            resp = self.http.client.post("/auth/login", json=creds, headers={"DPoP": proof})
        else:
            resp = self.http.client.post("/login", json=creds)
        if resp.status_code == 200:
            body = resp.json()
            self.access_token = body["access_token"]
            self.refresh_token = body.get("refresh_token", "")
        return resp

    # ------------------------------------------------------------------ requests

    def call(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        key: DpopKey | None = None,
        proof: str | None = None,
        headers: dict[str, str] | None = None,
        authenticate: bool = True,
        **kwargs: Any,
    ) -> httpx.Response:
        headers = dict(headers or {})
        if authenticate:
            token = token if token is not None else self.access_token
            if self.secure:
                signer = key or self.key
                headers.setdefault("Authorization", f"DPoP {token}")
                headers.setdefault(
                    "DPoP", proof or signer.proof(method, self.http.url(path), access_token=token)
                )
            else:
                headers.setdefault("Authorization", f"Bearer {token}")
        return self.http.client.request(method, path, headers=headers, **kwargs)

    def refresh(self, refresh_token: str | None = None) -> httpx.Response:
        if not self.secure:
            body = {"refresh_token": refresh_token or self.refresh_token}
            return self.http.client.post("/refresh", json=body)
        if refresh_token is not None:  # replay a specific token
            self.http.client.cookies.clear()
            self.http.client.cookies.set(REFRESH_COOKIE, refresh_token, domain="localhost.local")
        proof = self.key.proof("POST", self.http.url("/auth/refresh"))
        return self.http.client.post("/auth/refresh", headers={"DPoP": proof})

    def refresh_cookie(self) -> str | None:
        return self.http.client.cookies.get(REFRESH_COOKIE)

    def claims(self) -> dict[str, Any]:
        return parts(self.access_token)[1]

    def kid(self) -> str | None:
        return parts(self.access_token)[0].get("kid")


def code(resp: httpx.Response) -> str:
    """The error code from a SentinelGate-style error body, if any."""
    try:
        detail = resp.json().get("detail")
    except ValueError:
        return ""
    if isinstance(detail, dict):
        return str(detail.get("code", ""))
    return str(detail or "")[:40]
