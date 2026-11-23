"""A naive "API with JWT auth" containing classic, real-world mistakes.

    WARNING: intentionally insecure. Demo use on 127.0.0.1 only.

Mistakes on purpose (each one is a simulator scenario):
  1. trusts the token's `alg` header: "none" skips verification, HS* is verified
     with the server's *public* key as the HMAC secret (algorithm confusion)
  2. ES256 tokens are decoded with signature and expiry checks switched off
     (a debugging shortcut left in)
  3. plain bearer tokens: a stolen token works from anywhere, replays succeed
  4. refresh tokens never rotate, so a stolen one works forever
  5. no rate limiting and no login backoff
  6. trusts a client-supplied identity header (X-User)
  7. the admin endpoint checks authentication but not the role
  8. no honeypots, no logging of attacks
Run directly with uvicorn and no header timeout, so Slowloris connections linger.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel

PRIVATE_KEY = ec.generate_private_key(ec.SECP256R1())
PUBLIC_PEM = PRIVATE_KEY.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
)


class Credentials(BaseModel):
    username: str
    password: str


class RefreshBody(BaseModel):
    refresh_token: str


def _b64decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def insecure_verify(token: str) -> dict[str, Any]:
    """Everything this function does is wrong, on purpose."""
    try:
        header_b64, payload_b64, signature_b64 = token.split(".")
        header = json.loads(_b64decode(header_b64))
        payload = json.loads(_b64decode(payload_b64))
    except ValueError:
        raise HTTPException(401, "malformed token") from None
    alg = str(header.get("alg", "")).upper()
    if alg == "NONE":  # mistake 1a: unsigned tokens accepted
        return payload
    if alg.startswith("HS"):  # mistake 1b: public key used as HMAC secret
        expected = hmac.new(
            PUBLIC_PEM, f"{header_b64}.{payload_b64}".encode(), hashlib.sha256
        ).digest()
        if hmac.compare_digest(expected, _b64decode(signature_b64)):
            return payload
        raise HTTPException(401, "bad signature")
    # mistake 2: "temporarily" skipping signature and expiry checks
    return jwt.decode(token, options={"verify_signature": False, "verify_exp": False})


def create_app() -> FastAPI:
    app = FastAPI(title="Insecure demo target (DO NOT DEPLOY)", docs_url=None, redoc_url=None)
    users: dict[str, str] = {}
    refresh_tokens: dict[str, str] = {}

    def issue(username: str, role: str) -> str:
        now = int(time.time())
        claims = {"sub": username, "role": role, "iat": now, "exp": now + 600}
        return jwt.encode(claims, PRIVATE_KEY, algorithm="ES256")

    def caller(request: Request) -> dict[str, Any]:
        spoofed = request.headers.get("x-user")
        if spoofed:  # mistake 6: identity taken from a client header
            return {"sub": spoofed, "role": request.headers.get("x-role", "user")}
        auth = request.headers.get("authorization", "")
        if not auth.lower().startswith("bearer "):
            raise HTTPException(401, "missing token")
        return insecure_verify(auth[7:].strip())

    @app.get("/public-key.pem")
    async def public_key() -> dict[str, str]:
        return {"pem": PUBLIC_PEM.decode()}

    @app.post("/register", status_code=201)
    async def register(body: Credentials) -> dict[str, str]:
        users[body.username] = body.password  # (plaintext: yet another mistake)
        return {"username": body.username}

    @app.post("/login")
    async def login(body: Credentials) -> dict[str, str]:
        if users.get(body.username) != body.password:  # mistake 5: unlimited guesses
            raise HTTPException(401, "invalid credentials")
        refresh = secrets.token_urlsafe(24)
        refresh_tokens[refresh] = body.username
        return {"access_token": issue(body.username, "user"), "refresh_token": refresh}

    @app.post("/refresh")
    async def refresh(body: RefreshBody) -> dict[str, str]:
        username = refresh_tokens.get(body.refresh_token)  # mistake 4: never rotated
        if username is None:
            raise HTTPException(401, "invalid refresh token")
        return {"access_token": issue(username, "user")}

    @app.get("/api/public/status")
    async def status() -> dict[str, str]:
        return {"service": "insecure-demo", "status": "ok"}

    @app.get("/api/notes")
    async def notes(request: Request) -> dict[str, Any]:
        who = caller(request)
        return {"user": who.get("sub"), "role": who.get("role"), "notes": []}

    @app.get("/api/admin/stats")
    async def admin_stats(request: Request) -> dict[str, Any]:
        who = caller(request)  # mistake 7: authenticated is treated as authorised
        return {"users": len(users), "viewer": who.get("sub")}

    return app
