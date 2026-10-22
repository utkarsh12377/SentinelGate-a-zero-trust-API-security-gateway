"""The demo backend refuses anything that did not come through the gateway."""

from __future__ import annotations

import time
import uuid

import httpx
import jwt
import pytest

from demo_backend.app import BackendSettings, create_app
from demo_backend.identity import AUDIENCE, ISSUER

SECRET = "backend-test-secret-value-1234567890"


def assertion(method: str, path: str, **overrides: object) -> str:
    now = int(time.time())
    claims: dict[str, object] = {
        "iss": ISSUER, "aud": AUDIENCE, "iat": now, "exp": now + 30,
        "jti": uuid.uuid4().hex, "mth": method, "pth": path,
        "sub": "user-1", "role": "user",
    }  # fmt: skip
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, str(overrides.get("_secret", SECRET)), algorithm="HS256")


@pytest.fixture
async def backend() -> httpx.AsyncClient:
    app = create_app(BackendSettings(internal_assertion_secret=SECRET))
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8001"
    ) as client:
        yield client


def headers(token: str) -> dict[str, str]:
    return {"X-SentinelGate-Identity": token}


async def test_direct_access_without_assertion_is_refused(backend: httpx.AsyncClient) -> None:
    resp = await backend.get("/api/notes")
    assert resp.status_code == 401
    assert resp.json()["detail"]["code"] == "missing_gateway_assertion"


async def test_valid_assertion_is_accepted(backend: httpx.AsyncClient) -> None:
    resp = await backend.get("/api/notes", headers=headers(assertion("GET", "/api/notes")))
    assert resp.status_code == 200
    assert resp.json() == []


@pytest.mark.parametrize(
    "overrides",
    [
        {"_secret": "wrong-secret-wrong-secret-wrong-secret"},
        {"aud": "someone-else"},
        {"iss": "attacker"},
        {"exp": int(time.time()) - 60},
        {"mth": None},
    ],
)
async def test_bad_assertions_are_refused(backend: httpx.AsyncClient, overrides: dict) -> None:
    token = assertion("GET", "/api/notes", **overrides)
    resp = await backend.get("/api/notes", headers=headers(token))
    assert resp.status_code == 401


async def test_unsigned_assertion_is_refused(backend: httpx.AsyncClient) -> None:
    now = int(time.time())
    claims = {"iss": ISSUER, "aud": AUDIENCE, "iat": now, "exp": now + 30, "jti": "x",
              "mth": "GET", "pth": "/api/notes", "sub": "u", "role": "admin"}  # fmt: skip
    import base64
    import json

    def seg(d: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()

    token = f"{seg({'alg': 'none', 'typ': 'JWT'})}.{seg(claims)}."
    assert (await backend.get("/api/notes", headers=headers(token))).status_code == 401


async def test_assertion_is_bound_to_method_and_path(backend: httpx.AsyncClient) -> None:
    token = assertion("GET", "/api/notes")
    resp = await backend.get("/api/admin/stats", headers=headers(token))
    assert resp.status_code == 401
    assert resp.json()["detail"]["code"] == "assertion_request_mismatch"


async def test_assertion_cannot_be_replayed(backend: httpx.AsyncClient) -> None:
    token = assertion("GET", "/api/notes")
    assert (await backend.get("/api/notes", headers=headers(token))).status_code == 200
    replay = await backend.get("/api/notes", headers=headers(token))
    assert replay.status_code == 401
    assert replay.json()["detail"]["code"] == "assertion_replayed"


async def test_admin_route_checks_role_again(backend: httpx.AsyncClient) -> None:
    user = assertion("GET", "/api/admin/stats", role="user")
    assert (await backend.get("/api/admin/stats", headers=headers(user))).status_code == 403
    admin = assertion("GET", "/api/admin/stats", role="admin")
    assert (await backend.get("/api/admin/stats", headers=headers(admin))).status_code == 200


async def test_notes_are_private_per_user(backend: httpx.AsyncClient) -> None:
    created = await backend.post(
        "/api/notes",
        json={"title": "secret plan"},
        headers=headers(assertion("POST", "/api/notes", sub="alice")),
    )
    assert created.status_code == 201
    note_id = created.json()["id"]
    path = f"/api/notes/{note_id}"
    mine = await backend.get(path, headers=headers(assertion("GET", path, sub="alice")))
    assert mine.status_code == 200
    theirs = await backend.get(path, headers=headers(assertion("GET", path, sub="bob")))
    assert theirs.status_code == 404
    deleted = await backend.delete(path, headers=headers(assertion("DELETE", path, sub="alice")))
    assert deleted.status_code == 204
    gone = await backend.delete(path, headers=headers(assertion("DELETE", path, sub="alice")))
    assert gone.status_code == 404


async def test_anonymous_assertion_cannot_use_user_routes(backend: httpx.AsyncClient) -> None:
    token = assertion("GET", "/api/notes", sub=None, role=None)
    assert (await backend.get("/api/notes", headers=headers(token))).status_code == 401
    status = assertion("GET", "/api/public/status", sub=None, role=None)
    assert (await backend.get("/api/public/status", headers=headers(status))).status_code == 200


async def test_note_limit(backend: httpx.AsyncClient) -> None:
    from demo_backend.app import MAX_NOTES_PER_USER

    for _ in range(MAX_NOTES_PER_USER):
        token = assertion("POST", "/api/notes", sub="carol")
        await backend.post("/api/notes", json={"title": "n"}, headers=headers(token))
    token = assertion("POST", "/api/notes", sub="carol")
    resp = await backend.post("/api/notes", json={"title": "n"}, headers=headers(token))
    assert resp.status_code == 409
