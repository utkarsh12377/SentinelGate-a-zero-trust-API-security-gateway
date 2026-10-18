"""Integration tests for registration and login."""

from __future__ import annotations

import httpx
import pytest
from argon2 import PasswordHasher
from fastapi import FastAPI
from sqlalchemy import select, update

from sentinelgate.models import User
from tests.conftest import STRONG_PASSWORD
from tests.helpers import Account

pytestmark = pytest.mark.integration


async def register(client: httpx.AsyncClient, username: str = "alice", **extra: object):
    return await client.post(
        "/auth/register", json={"username": username, "password": STRONG_PASSWORD, **extra}
    )


async def fetch_user(app: FastAPI, username: str) -> User | None:
    async with app.state.db.sessionmaker() as session:
        return await session.scalar(select(User).where(User.username == username))


async def test_register_creates_normal_user(client: httpx.AsyncClient, app: FastAPI) -> None:
    resp = await register(client)
    assert resp.status_code == 201
    body = resp.json()
    assert body["username"] == "alice"
    assert body["role"] == "user"
    assert "password" not in body and "password_hash" not in body
    stored = await fetch_user(app, "alice")
    assert stored is not None and stored.password_hash.startswith("$argon2id$")


async def test_register_cannot_request_admin_role(client: httpx.AsyncClient, app: FastAPI) -> None:
    resp = await register(client, "mallory", role="admin")
    assert resp.status_code == 422
    assert await fetch_user(app, "mallory") is None


async def test_username_is_normalised(client: httpx.AsyncClient) -> None:
    resp = await register(client, "  Alice.Smith ")
    assert resp.status_code == 201
    assert resp.json()["username"] == "alice.smith"


@pytest.mark.parametrize("username", ["ab", "-alice", "alice-", "al ice", "a" * 33, "al!ce"])
async def test_invalid_usernames_are_rejected(client: httpx.AsyncClient, username: str) -> None:
    assert (await register(client, username)).status_code == 422


async def test_duplicate_username_is_rejected(client: httpx.AsyncClient) -> None:
    assert (await register(client)).status_code == 201
    resp = await register(client, "ALICE")
    assert resp.status_code == 409
    assert resp.json()["detail"]["code"] == "username_unavailable"


async def test_weak_password_lists_problems(client: httpx.AsyncClient, app: FastAPI) -> None:
    resp = await client.post("/auth/register", json={"username": "bob", "password": "password"})
    assert resp.status_code == 422
    detail = resp.json()["detail"]
    assert detail["code"] == "weak_password"
    assert any("at least 12" in p for p in detail["problems"])
    assert await fetch_user(app, "bob") is None


async def test_login_success(client: httpx.AsyncClient) -> None:
    await register(client)
    resp = await Account(client, "Alice").login()
    assert resp.status_code == 200
    assert resp.json()["user"]["username"] == "alice"
    assert resp.json()["token_type"] == "DPoP"


async def test_login_requires_a_dpop_proof(client: httpx.AsyncClient) -> None:
    await register(client)
    resp = await client.post("/auth/login", json={"username": "alice", "password": STRONG_PASSWORD})
    assert resp.status_code == 401
    assert resp.json()["detail"]["code"] == "missing_proof"
    assert 'error="invalid_dpop_proof"' in resp.headers["www-authenticate"]


@pytest.mark.parametrize(
    ("username", "password"),
    [
        ("alice", "wrong-password-entirely"),
        ("nobody", STRONG_PASSWORD),
        ("not a valid name!", STRONG_PASSWORD),
    ],
)
async def test_login_failures_are_indistinguishable(
    client: httpx.AsyncClient, username: str, password: str
) -> None:
    await register(client)
    resp = await Account(client, username, password).login()
    assert resp.status_code == 401
    assert resp.json() == {
        "detail": {"code": "invalid_credentials", "message": "Invalid username or password"}
    }


async def test_disabled_account_cannot_log_in(client: httpx.AsyncClient, app: FastAPI) -> None:
    await register(client)
    async with app.state.db.sessionmaker() as session:
        await session.execute(update(User).where(User.username == "alice").values(is_active=False))
        await session.commit()
    resp = await Account(client).login()
    assert resp.status_code == 401


async def test_login_upgrades_weak_hash(client: httpx.AsyncClient, app: FastAPI) -> None:
    await register(client)
    weak = PasswordHasher(time_cost=1, memory_cost=8192, parallelism=1).hash(STRONG_PASSWORD)
    async with app.state.db.sessionmaker() as session:
        stmt = update(User).where(User.username == "alice").values(password_hash=weak)
        await session.execute(stmt)
        await session.commit()
    resp = await Account(client).login()
    assert resp.status_code == 200
    stored = await fetch_user(app, "alice")
    assert stored is not None and stored.password_hash != weak
    assert "m=65536,t=3,p=4" in stored.password_hash


async def test_oversized_password_is_rejected_before_hashing(client: httpx.AsyncClient) -> None:
    resp = await client.post("/auth/login", json={"username": "alice", "password": "x" * 129})
    assert resp.status_code == 422


async def test_validation_errors_never_echo_submitted_values(client: httpx.AsyncClient) -> None:
    secret = "Sup3r-Secret-Value-" + "z" * 120
    resp = await client.post("/auth/register", json={"username": "bob", "password": secret})
    assert resp.status_code == 422
    assert secret not in resp.text
    assert resp.json()["detail"][0]["loc"] == ["body", "password"]
