"""DPoP (RFC 9449): proof validation, replay protection and key binding."""

from __future__ import annotations

import time

import httpx
import jwt
import pytest
from fastapi import FastAPI

from tests.conftest import new_client
from tests.helpers import Account, DpopKey, create_user, decode_segment

pytestmark = pytest.mark.integration


@pytest.fixture
async def account(client: httpx.AsyncClient, app: FastAPI) -> Account:
    await create_user(app)
    user = Account(client)
    assert (await user.login()).status_code == 200
    return user


async def call_me(account: Account, proof: str, token: str | None = None) -> httpx.Response:
    headers = {"Authorization": f"DPoP {token or account.access_token}", "DPoP": proof}
    return await account.client.get("/auth/me", headers=headers)


def code(resp: httpx.Response) -> str:
    return resp.json()["detail"]["code"]


async def test_tokens_are_bound_to_the_client_key(account: Account) -> None:
    assert account.access_token is not None
    claims = decode_segment(account.access_token.split(".")[1])
    assert claims["cnf"] == {"jkt": account.key.jkt}
    assert (await account.request("GET", "/auth/me")).status_code == 200


async def test_stolen_token_is_useless_without_the_key(account: Account) -> None:
    """The attacker has the access token but signs proofs with their own key."""
    attacker = DpopKey()
    proof = attacker.proof("GET", "/auth/me", access_token=account.access_token)
    resp = await call_me(account, proof)
    assert resp.status_code == 401
    assert code(resp) == "dpop_key_mismatch"


async def test_bearer_scheme_is_refused(account: Account) -> None:
    resp = await account.client.get(
        "/auth/me", headers={"Authorization": f"Bearer {account.access_token}"}
    )
    assert resp.status_code == 401
    assert code(resp) == "dpop_required"
    assert resp.headers["www-authenticate"].startswith("DPoP")


async def test_token_without_proof_is_refused(account: Account) -> None:
    resp = await account.client.get(
        "/auth/me", headers={"Authorization": f"DPoP {account.access_token}"}
    )
    assert resp.status_code == 401
    assert code(resp) == "missing_proof"


async def test_replayed_proof_is_refused(account: Account) -> None:
    proof = account.key.proof("GET", "/auth/me", access_token=account.access_token)
    assert (await call_me(account, proof)).status_code == 200
    replay = await call_me(account, proof)
    assert replay.status_code == 401
    assert code(replay) == "proof_replayed"


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        ({"htm": "POST"}, "htm_mismatch"),
        ({"htu": "https://evil.example/auth/me"}, "htu_mismatch"),
        ({"htu": "https://localhost:8443/auth/sessions"}, "htu_mismatch"),
        ({"htu": "http://localhost:8443/auth/me"}, "htu_mismatch"),
        ({"iat": int(time.time()) - 3600}, "stale_proof"),
        ({"iat": int(time.time()) + 3600}, "stale_proof"),
        ({"ath": "wrong-hash"}, "ath_mismatch"),
        ({"jti": "short"}, "malformed_proof"),
    ],
)
async def test_proof_claims_are_checked(
    account: Account, overrides: dict[str, object], reason: str
) -> None:
    proof = account.key.proof("GET", "/auth/me", access_token=account.access_token, **overrides)
    resp = await call_me(account, proof)
    assert resp.status_code == 401
    assert code(resp) == reason


async def test_htu_matching_ignores_query_and_default_port(account: Account) -> None:
    proof = account.key.proof(
        "GET", "/auth/me", access_token=account.access_token,
        htu="HTTPS://LOCALHOST:8443/auth/me?ignored=1",
    )  # fmt: skip
    assert (await call_me(account, proof)).status_code == 200


async def test_proof_signed_by_another_key_than_its_header(account: Account) -> None:
    other = DpopKey()
    claims = {"jti": "a" * 22, "htm": "GET", "htu": "https://localhost:8443/auth/me",
              "iat": int(time.time()), "ath": "x"}  # fmt: skip
    forged = jwt.encode(
        claims, other.private_key, algorithm="ES256",
        headers={"typ": "dpop+jwt", "jwk": account.key.jwk},
    )  # fmt: skip
    resp = await call_me(account, forged)
    assert resp.status_code == 401
    assert code(resp) == "bad_proof_signature"


@pytest.mark.parametrize(
    ("header", "reason"),
    [
        ({"typ": "JWT"}, "wrong_proof_type"),
        ({"jwk": {"kty": "RSA", "n": "x", "e": "AQAB"}}, "bad_proof_key"),
        ({"jwk": {"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"}}, "bad_proof_key"),
    ],
)
async def test_proof_header_is_checked(
    account: Account, header: dict[str, object], reason: str
) -> None:
    proof = account.key.proof("GET", "/auth/me", access_token=account.access_token, header=header)
    resp = await call_me(account, proof)
    assert resp.status_code == 401
    assert code(resp) == reason


async def test_proof_must_not_carry_a_private_key(account: Account) -> None:
    jwk = {**account.key.jwk, "d": "c2VjcmV0"}
    proof = account.key.proof(
        "GET", "/auth/me", access_token=account.access_token, header={"jwk": jwk}
    )
    resp = await call_me(account, proof)
    assert code(resp) == "private_key_in_proof"


async def test_symmetric_proof_algorithm_is_refused(account: Account) -> None:
    proof = jwt.encode(
        {"jti": "b" * 22, "htm": "GET", "htu": "https://localhost:8443/auth/me",
         "iat": int(time.time())},
        "secret-key-material-that-is-long-enough", algorithm="HS256",
        headers={"typ": "dpop+jwt", "jwk": account.key.jwk},
    )  # fmt: skip
    resp = await call_me(account, proof)
    assert code(resp) == "proof_alg_not_allowed"


async def test_multiple_proofs_are_refused(account: Account) -> None:
    proof = account.key.proof("GET", "/auth/me", access_token=account.access_token)
    resp = await account.client.get(
        "/auth/me",
        headers=[
            ("Authorization", f"DPoP {account.access_token}"),
            ("DPoP", proof),
            ("DPoP", proof),
        ],
    )
    assert code(resp) == "multiple_proofs"


async def test_refresh_requires_the_same_key(account: Account, app: FastAPI) -> None:
    """A stolen (still unused) refresh token presented with another key kills the session."""
    stolen = account.refresh_cookie()
    async with new_client(app) as attacker_client:
        attacker = Account(attacker_client)  # different DPoP key
        resp = await attacker.refresh(stolen)
    assert resp.status_code == 401
    # The legitimate session was revoked too: the token was compromised.
    assert (await account.refresh(stolen)).status_code == 401
    assert (await account.request("GET", "/auth/me")).status_code == 401


async def test_mfa_step_must_use_the_same_key(client: httpx.AsyncClient, app: FastAPI) -> None:
    import pyotp

    from tests.helpers import create_admin

    _, secret, _ = await create_admin(app)
    admin = Account(client, "root")
    challenge = (await admin.login()).json()["mfa_token"]
    thief = Account(client, "root")  # same challenge token, different key
    resp = await thief.submit_mfa(challenge, pyotp.TOTP(secret).now())
    assert resp.status_code == 401
    # The challenge is burned, so the legitimate admin must start over.
    assert (await admin.submit_mfa(challenge, pyotp.TOTP(secret).now())).status_code == 401
