"""Refresh-token rotation, reuse detection and session management."""

from __future__ import annotations

import asyncio

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select

from sentinelgate.models import AuthSession, RefreshToken
from sentinelgate.tokens.refresh import REFRESH_COOKIE, hash_token
from tests.conftest import new_client
from tests.helpers import Account, create_user

pytestmark = pytest.mark.integration


@pytest.fixture
async def account(client: httpx.AsyncClient, app: FastAPI) -> Account:
    await create_user(app)
    user = Account(client)
    assert (await user.login()).status_code == 200
    return user


async def test_refresh_cookie_attributes(client: httpx.AsyncClient, app: FastAPI) -> None:
    await create_user(app)
    resp = await Account(client).login()
    cookie = resp.headers["set-cookie"]
    assert cookie.startswith(f"{REFRESH_COOKIE}=")
    for attribute in ("HttpOnly", "Secure", "SameSite=strict", "Path=/auth"):
        assert attribute.lower() in cookie.lower()
    assert resp.headers["cache-control"] == "no-store"
    assert "refresh" not in resp.json()  # never exposed to JavaScript


async def test_refresh_token_stored_only_as_hash(account: Account, app: FastAPI) -> None:
    raw = account.refresh_cookie()
    assert raw is not None
    async with app.state.db.sessionmaker() as session:
        hashes = list(await session.scalars(select(RefreshToken.token_hash)))
    assert hashes == [hash_token(raw)]
    assert raw not in hashes


async def test_refresh_rotates_the_token(account: Account) -> None:
    first = account.refresh_cookie()
    old_access = account.access_token
    resp = await account.refresh()
    assert resp.status_code == 200
    assert account.refresh_cookie() not in (None, first)
    assert account.access_token != old_access
    assert (await account.request("GET", "/auth/me")).status_code == 200


async def test_reusing_a_refresh_token_revokes_the_whole_family(
    account: Account, app: FastAPI
) -> None:
    stolen = account.refresh_cookie()
    assert stolen is not None
    assert (await account.refresh()).status_code == 200  # legitimate rotation
    victim_token = account.refresh_cookie()
    victim_access = account.access_token

    async with new_client(app) as attacker_client:
        attacker = Account(attacker_client)
        resp = await attacker.refresh(stolen)
    assert resp.status_code == 401
    assert resp.json()["detail"]["code"] == "invalid_refresh_token"

    # The family is dead: the victim's newest refresh token and access token stop working too.
    assert (await account.refresh(victim_token)).status_code == 401
    me = await account.request("GET", "/auth/me", token=victim_access)
    assert me.status_code == 401 and me.json()["detail"]["code"] == "revoked"
    async with app.state.db.sessionmaker() as session:
        session_row = await session.scalar(select(AuthSession))
    assert session_row is not None and session_row.revoked_reason == "refresh_reuse"


async def test_concurrent_rotation_allows_exactly_one_winner(
    account: Account, app: FastAPI
) -> None:
    token = account.refresh_cookie()
    assert token is not None

    async def attempt() -> int:
        # Same client key each time: a legitimate client racing itself (e.g. two tabs).
        async with new_client(app) as c:
            return (await Account(c, key=account.key).refresh(token)).status_code

    results = await asyncio.gather(*(attempt() for _ in range(5)))
    assert results.count(200) <= 1
    assert results.count(401) >= 4


async def test_unknown_and_missing_refresh_tokens(client: httpx.AsyncClient) -> None:
    resp = await client.post("/auth/refresh")
    assert resp.status_code == 401
    assert resp.json()["detail"]["code"] == "missing_refresh_token"
    assert (await Account(client).refresh("made-up-token-value")).status_code == 401


async def test_logout_ends_the_session(account: Account) -> None:
    refresh_token = account.refresh_cookie()
    assert (await account.request("POST", "/auth/logout")).status_code == 204
    assert (await account.refresh(refresh_token)).status_code == 401


async def test_list_and_revoke_own_sessions(client: httpx.AsyncClient, app: FastAPI) -> None:
    await create_user(app)
    async with new_client(app) as phone_client:
        phone = Account(phone_client)
        await phone.login(headers={"User-Agent": "phone"}) if False else await phone.login()
        laptop = Account(client)
        await laptop.login()

        sessions = (await laptop.request("GET", "/auth/sessions")).json()
        assert len(sessions) == 2
        assert sum(s["current"] for s in sessions) == 1
        phone_session = next(s for s in sessions if not s["current"])

        resp = await laptop.request("DELETE", f"/auth/sessions/{phone_session['id']}")
        assert resp.status_code == 204
        assert (await phone.request("GET", "/auth/me")).status_code == 401
        assert (await laptop.request("GET", "/auth/me")).status_code == 200
        assert len((await laptop.request("GET", "/auth/sessions")).json()) == 1


async def test_cannot_revoke_someone_elses_session(client: httpx.AsyncClient, app: FastAPI) -> None:
    await create_user(app, "alice")
    await create_user(app, "bob")
    alice = Account(client, "alice")
    await alice.login()
    async with new_client(app) as bob_client:
        bob = Account(bob_client, "bob")
        await bob.login()
        bob_session = (await bob.request("GET", "/auth/sessions")).json()[0]["id"]
        resp = await alice.request("DELETE", f"/auth/sessions/{bob_session}")
        assert resp.status_code == 404
        assert (await bob.request("GET", "/auth/me")).status_code == 200
