"""Admin two-factor login and admin-only endpoints."""

from __future__ import annotations

import time

import httpx
import pyotp
import pytest
from fastapi import FastAPI

from tests.conftest import new_client
from tests.helpers import Account, create_admin, create_user

pytestmark = pytest.mark.integration


async def test_admin_login_requires_second_factor(client: httpx.AsyncClient, app: FastAPI) -> None:
    _, secret, _ = await create_admin(app)
    admin = Account(client, "root")
    first = await admin.login()
    assert first.status_code == 200
    assert first.json()["mfa_required"] is True
    assert "access_token" not in first.json()

    resp = await admin.submit_mfa(first.json()["mfa_token"], pyotp.TOTP(secret).now())
    assert resp.status_code == 200
    me = (await admin.request("GET", "/auth/me")).json()
    assert me["role"] == "admin"
    assert "otp" in me["amr"]


async def test_totp_code_cannot_be_replayed(client: httpx.AsyncClient, app: FastAPI) -> None:
    _, secret, _ = await create_admin(app)
    admin = Account(client, "root")
    code = pyotp.TOTP(secret).now()
    first = await admin.login()
    assert (await admin.submit_mfa(first.json()["mfa_token"], code)).status_code == 200
    second = await admin.login()
    resp = await admin.submit_mfa(second.json()["mfa_token"], code)
    assert resp.status_code == 401


async def test_wrong_codes_exhaust_the_challenge(client: httpx.AsyncClient, app: FastAPI) -> None:
    _, secret, _ = await create_admin(app)
    admin = Account(client, "root")
    challenge = (await admin.login()).json()["mfa_token"]
    max_attempts = app.state.settings.mfa_max_attempts
    for _ in range(max_attempts):
        assert (await admin.submit_mfa(challenge, "000000")).status_code == 401
    # Even the right code is refused once the attempts are used up.
    resp = await admin.submit_mfa(challenge, pyotp.TOTP(secret).now())
    assert resp.status_code == 401


async def test_unknown_challenge_is_rejected(client: httpx.AsyncClient) -> None:
    resp = await Account(client).submit_mfa("x" * 43, "123456")
    assert resp.status_code == 401
    assert resp.json()["detail"]["code"] == "invalid_mfa"


async def test_old_totp_steps_are_rejected(client: httpx.AsyncClient, app: FastAPI) -> None:
    _, secret, _ = await create_admin(app)
    admin = Account(client, "root")
    stale = pyotp.TOTP(secret).at(time.time() - 120)  # four steps ago
    challenge = (await admin.login()).json()["mfa_token"]
    assert (await admin.submit_mfa(challenge, stale)).status_code == 401


async def test_recovery_codes_work_once(client: httpx.AsyncClient, app: FastAPI) -> None:
    _, _, codes = await create_admin(app)
    admin = Account(client, "root")
    challenge = (await admin.login()).json()["mfa_token"]
    assert (await admin.submit_mfa(challenge, codes[0].lower())).status_code == 200
    challenge = (await admin.login()).json()["mfa_token"]
    assert (await admin.submit_mfa(challenge, codes[0])).status_code == 401
    assert (await admin.submit_mfa(challenge, codes[1])).status_code == 200


async def test_normal_users_cannot_reach_admin_endpoints(
    client: httpx.AsyncClient, app: FastAPI
) -> None:
    await create_user(app)
    user = Account(client)
    await user.login()
    resp = await user.request("POST", "/admin/users/alice/revoke-sessions")
    assert resp.status_code == 403
    assert resp.json()["detail"]["code"] == "admin_required"


async def test_admin_session_without_mfa_is_refused(
    client: httpx.AsyncClient, app: FastAPI
) -> None:
    """An admin account whose session lacks the 'otp' method cannot use admin APIs."""
    from sentinelgate.models import Role

    await create_user(app, "legacy-admin", role=Role.ADMIN)  # no TOTP enrolled
    admin = Account(client, "legacy-admin")
    assert (await admin.login()).status_code == 200
    resp = await admin.request("POST", "/admin/users/legacy-admin/revoke-sessions")
    assert resp.status_code == 403
    assert resp.json()["detail"]["code"] == "mfa_required"


async def test_admin_can_log_a_user_out_everywhere(client: httpx.AsyncClient, app: FastAPI) -> None:
    _, secret, _ = await create_admin(app)
    await create_user(app)
    admin = Account(client, "root")
    await admin.login_with_mfa(secret)
    async with new_client(app) as victim_client:
        victim = Account(victim_client)
        await victim.login()
        resp = await admin.request("POST", "/admin/users/alice/revoke-sessions")
        assert resp.status_code == 200
        assert resp.json() == {"username": "alice", "revoked_sessions": 1}
        assert (await victim.request("GET", "/auth/me")).status_code == 401
        assert (await victim.refresh()).status_code == 401
    missing = await admin.request("POST", "/admin/users/nobody/revoke-sessions")
    assert missing.status_code == 404


async def test_admin_can_revoke_a_single_token(client: httpx.AsyncClient, app: FastAPI) -> None:
    _, secret, _ = await create_admin(app)
    await create_user(app)
    admin = Account(client, "root")
    await admin.login_with_mfa(secret)
    async with new_client(app) as user_client:
        user = Account(user_client)
        await user.login()
        assert user.access_token is not None
        import jwt

        jti = jwt.decode(user.access_token, options={"verify_signature": False})["jti"]
        resp = await admin.request("POST", "/admin/tokens/revoke", json={"jti": jti})
        assert resp.status_code == 204
        assert (await user.request("GET", "/auth/me")).status_code == 401
        assert (await user.refresh()).status_code == 200  # the session itself lives on
