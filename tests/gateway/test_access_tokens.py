"""Access-token validation against classic JWT attacks."""

from __future__ import annotations

import hashlib
import hmac
import time
import uuid
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI

from sentinelgate.tokens.access import AccessTokenService, TokenRejected
from sentinelgate.tokens.keys import b64url
from tests.helpers import Account, b64url_json, create_user, decode_segment

pytestmark = pytest.mark.integration


@pytest.fixture
async def account(client: httpx.AsyncClient, app: FastAPI) -> Account:
    await create_user(app)
    user = Account(client)
    assert (await user.login()).status_code == 200
    return user


async def claims_template(app: FastAPI, **overrides: Any) -> dict[str, Any]:
    settings = app.state.settings
    now = int(time.time())
    return {
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "sub": str(uuid.uuid4()),
        "iat": now,
        "nbf": now,
        "exp": now + 300,
        "jti": "j" * 22,
        "role": "admin",
        "sid": str(uuid.uuid4()),
        "amr": ["pwd", "otp"],
        **overrides,
    }


async def sign_with_real_key(app: FastAPI, claims: dict[str, Any], **headers: Any) -> str:
    key = await app.state.keyring.signing_key()
    return jwt.encode(
        claims,
        key.private_key,
        algorithm="ES256",
        headers={"kid": key.kid, "typ": "at+jwt", **headers},
    )


async def verify(app: FastAPI, token: str) -> None:
    service: AccessTokenService = app.state.tokens
    await service.verify(token)


async def expect_rejected(app: FastAPI, token: str, reason: str, attack: str | None) -> None:
    with pytest.raises(TokenRejected) as exc:
        await verify(app, token)
    assert exc.value.reason == reason
    assert exc.value.attack == attack


async def test_valid_token_is_accepted(account: Account) -> None:
    resp = await account.request("GET", "/auth/me")
    assert resp.status_code == 200
    assert resp.json()["role"] == "user"
    assert resp.json()["amr"] == ["pwd"]


async def test_token_header_and_claims(account: Account, app: FastAPI) -> None:
    assert account.access_token is not None
    header, payload, _ = account.access_token.split(".")
    assert decode_segment(header) == {
        "alg": "ES256",
        "kid": decode_segment(header)["kid"],
        "typ": "at+jwt",
    }
    claims = decode_segment(payload)
    assert claims["exp"] - claims["iat"] == app.state.settings.access_token_ttl
    assert {"iss", "aud", "sub", "iat", "nbf", "exp", "jti", "sid", "role"} <= claims.keys()


async def test_alg_none_is_rejected(account: Account, app: FastAPI) -> None:
    key = await app.state.keyring.signing_key()
    for alg in ("none", "None", "NONE"):
        header = b64url_json({"alg": alg, "typ": "at+jwt", "kid": key.kid})
        token = f"{header}.{b64url_json(await claims_template(app))}."
        await expect_rejected(app, token, "alg_not_allowed", "jwt_alg_none")
    resp = await account.request("GET", "/auth/me", token=token)
    assert resp.status_code == 401
    assert resp.json()["detail"]["code"] == "alg_not_allowed"


async def test_algorithm_confusion_with_public_key_as_hmac_secret(app: FastAPI) -> None:
    """Attacker signs HS256 using the server's *public* key as the HMAC secret."""
    key = await app.state.keyring.signing_key()
    pem = key.public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    header = b64url_json({"alg": "HS256", "typ": "at+jwt", "kid": key.kid})
    body = b64url_json(await claims_template(app))
    signature = hmac.new(pem, f"{header}.{body}".encode(), hashlib.sha256).digest()
    token = f"{header}.{body}.{b64url(signature)}"
    await expect_rejected(app, token, "alg_not_allowed", "jwt_alg_confusion")


async def test_other_algorithms_are_rejected(app: FastAPI) -> None:
    key = await app.state.keyring.signing_key()
    header = b64url_json({"alg": "RS256", "typ": "at+jwt", "kid": key.kid})
    token = f"{header}.{b64url_json(await claims_template(app))}.c2ln"
    await expect_rejected(app, token, "alg_not_allowed", "jwt_alg_not_allowed")


async def test_tampered_payload_is_rejected(account: Account, app: FastAPI) -> None:
    assert account.access_token is not None
    header, payload, signature = account.access_token.split(".")
    claims = decode_segment(payload)
    claims["role"] = "admin"
    forged = f"{header}.{b64url_json(claims)}.{signature}"
    await expect_rejected(app, forged, "bad_signature", "jwt_tampered")
    assert (await account.request("GET", "/auth/me", token=forged)).status_code == 401


@pytest.mark.parametrize("header", ["jku", "x5u", "jwk", "x5c", "crit"])
async def test_key_injection_headers_are_rejected(app: FastAPI, header: str) -> None:
    value: Any = "https://attacker.example/keys.json"
    if header == "jwk":
        value = {"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"}
    elif header in ("x5c", "crit"):
        value = ["anything"]
    token = await sign_with_real_key(app, await claims_template(app), **{header: value})
    await expect_rejected(app, token, "forbidden_header", "jwt_header_injection")


async def test_wrong_token_type_is_rejected(app: FastAPI) -> None:
    token = await sign_with_real_key(app, await claims_template(app), typ="JWT")
    await expect_rejected(app, token, "wrong_token_type", "jwt_wrong_type")


async def test_unknown_kid_is_rejected(app: FastAPI) -> None:
    rogue = ec.generate_private_key(ec.SECP256R1())
    token = jwt.encode(
        await claims_template(app), rogue, algorithm="ES256",
        headers={"kid": "k" * 43, "typ": "at+jwt"},
    )  # fmt: skip
    await expect_rejected(app, token, "unknown_key", "jwt_unknown_key")


async def test_expired_token_is_rejected(app: FastAPI) -> None:
    now = int(time.time())
    claims = await claims_template(app, iat=now - 900, nbf=now - 900, exp=now - 300)
    await expect_rejected(app, await sign_with_real_key(app, claims), "expired", "jwt_expired")


async def test_token_from_the_future_is_rejected(app: FastAPI) -> None:
    now = int(time.time())
    claims = await claims_template(app, iat=now + 600, nbf=now + 600, exp=now + 900)
    token = await sign_with_real_key(app, claims)
    with pytest.raises(TokenRejected) as exc:
        await verify(app, token)
    assert exc.value.reason in ("not_yet_valid", "invalid_claims")


async def test_excessive_lifetime_is_rejected(app: FastAPI) -> None:
    now = int(time.time())
    claims = await claims_template(app, exp=now + 30 * 24 * 3600)
    token = await sign_with_real_key(app, claims)
    await expect_rejected(app, token, "invalid_lifetime", "jwt_invalid_claims")


@pytest.mark.parametrize(
    "override",
    [{"aud": "someone-else"}, {"iss": "https://evil.example"}, {"role": "superuser"},
     {"sub": "not-a-uuid"}, {"jti": "short"}],
)  # fmt: skip
async def test_bad_claims_are_rejected(app: FastAPI, override: dict[str, Any]) -> None:
    token = await sign_with_real_key(app, await claims_template(app, **override))
    await expect_rejected(app, token, "invalid_claims", "jwt_invalid_claims")


@pytest.mark.parametrize("missing", ["exp", "iat", "nbf", "jti", "sub", "iss", "aud"])
async def test_required_claims(app: FastAPI, missing: str) -> None:
    claims = await claims_template(app)
    del claims[missing]
    with pytest.raises(TokenRejected) as exc:
        await verify(app, await sign_with_real_key(app, claims))
    assert exc.value.reason == "invalid_claims"


@pytest.mark.parametrize("token", ["", "abc", "a.b.c", "x" * 5000, "e30.e30.e30", "W10.e30.e30"])
async def test_garbage_is_rejected_as_malformed(app: FastAPI, token: str) -> None:
    with pytest.raises(TokenRejected) as exc:
        await verify(app, token)
    assert exc.value.reason == "malformed"
    assert exc.value.attack is None


async def test_missing_and_unsupported_authorization(client: httpx.AsyncClient) -> None:
    assert (await client.get("/auth/me")).json()["detail"]["code"] == "missing_token"
    resp = await client.get("/auth/me", headers={"Authorization": "Basic dXNlcjpwYXNz"})
    assert resp.status_code == 401
    assert resp.json()["detail"]["code"] == "unsupported_scheme"
    assert "invalid_token" in resp.headers["www-authenticate"]


async def test_logout_revokes_the_access_token(account: Account) -> None:
    token = account.access_token
    assert (await account.request("POST", "/auth/logout")).status_code == 204
    resp = await account.request("GET", "/auth/me", token=token)
    assert resp.status_code == 401
    assert resp.json()["detail"]["code"] == "revoked"
