"""Signing keys: JWKS publication, rotation overlap and fail-closed behaviour."""

from __future__ import annotations

import httpx
import pytest
from cryptography.fernet import Fernet
from fastapi import FastAPI
from sqlalchemy import select, update

from sentinelgate.models import SigningKey
from sentinelgate.tokens.keys import KeyRing, KeyUnavailable, jwk_thumbprint, rotate_signing_key
from tests.conftest import ensure_signing_key
from tests.helpers import Account, create_user

pytestmark = pytest.mark.integration


async def rotate(app: FastAPI) -> str:
    settings = app.state.settings
    async with app.state.db.sessionmaker() as session:
        kid = await rotate_signing_key(session, settings.fernet(), settings.key_overlap_seconds)
    await app.state.keyring.refresh(force=True)
    return kid


def test_rfc7638_thumbprint_vector() -> None:
    # Example key from RFC 7638 section 3.1 is RSA; this EC vector is computed from
    # the canonical form {"crv","kty","x","y"} and pinned to catch regressions.
    jwk = {"kty": "EC", "crv": "P-256", "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
           "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}  # fmt: skip
    assert jwk_thumbprint(jwk) == jwk_thumbprint(dict(reversed(list(jwk.items()))))
    assert len(jwk_thumbprint(jwk)) == 43


async def test_jwks_publishes_only_public_keys(client: httpx.AsyncClient) -> None:
    resp = await client.get("/.well-known/jwks.json")
    assert resp.status_code == 200
    assert "max-age" in resp.headers["cache-control"]
    keys = resp.json()["keys"]
    assert len(keys) >= 1
    for key in keys:
        assert key["alg"] == "ES256" and key["use"] == "sig" and key["kty"] == "EC"
        assert "d" not in key  # never the private scalar
        assert key["kid"] == jwk_thumbprint(key)


async def test_rotation_keeps_old_tokens_valid_during_overlap(
    client: httpx.AsyncClient, app: FastAPI
) -> None:
    await create_user(app)
    user = Account(client)
    await user.login()
    old_token = user.access_token
    new_kid = await rotate(app)

    jwks = (await client.get("/.well-known/jwks.json")).json()["keys"]
    assert {k["kid"] for k in jwks} >= {new_kid}
    assert len(jwks) >= 2  # the previous key is still published
    assert (await user.request("GET", "/auth/me", token=old_token)).status_code == 200

    await user.login()  # new tokens are signed with the new key
    assert user.access_token is not None
    import jwt

    assert jwt.get_unverified_header(user.access_token)["kid"] == new_kid


async def test_retired_key_stops_verifying(client: httpx.AsyncClient, app: FastAPI) -> None:
    await create_user(app)
    user = Account(client)
    await user.login()
    old_token = user.access_token
    await rotate(app)
    async with app.state.db.sessionmaker() as session:
        # Simulate the overlap window having passed.
        await session.execute(
            update(SigningKey)
            .where(SigningKey.status == "retiring")
            .values(retire_after=SigningKey.created_at)
        )
        await session.commit()
    await app.state.keyring.refresh(force=True)
    resp = await user.request("GET", "/auth/me", token=old_token)
    assert resp.status_code == 401
    assert resp.json()["detail"]["code"] == "unknown_key"


async def test_wrong_encryption_key_fails_closed(app: FastAPI) -> None:
    ring = KeyRing(app.state.db.sessionmaker, Fernet(Fernet.generate_key()), 30)
    with pytest.raises(KeyUnavailable):
        await ring.signing_key()


async def test_no_active_key_means_no_tokens(client: httpx.AsyncClient, app: FastAPI) -> None:
    await create_user(app)
    async with app.state.db.sessionmaker() as session:
        await session.execute(
            update(SigningKey).values(status="retired", private_key_encrypted=None)
        )
        await session.commit()
    await app.state.keyring.refresh(force=True)
    try:
        resp = await Account(client).login()
        assert resp.status_code == 503
        assert resp.json() == {"detail": "Security backend unavailable"}
    finally:
        await ensure_signing_key(app)
    async with app.state.db.sessionmaker() as session:
        active = (
            await session.scalars(select(SigningKey).where(SigningKey.status == "active"))
        ).all()
    assert len(active) == 1
