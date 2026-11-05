"""Reverse proxy: allowlist, authorisation, header hygiene, SSRF safety and failures."""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import jwt
import pytest
import pytest_asyncio
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncEngine

from sentinelgate.config import Settings
from sentinelgate.main import create_app
from sentinelgate.proxy.allowlist import Allowlist, path_problem
from sentinelgate.proxy.forwarder import Forwarder
from sentinelgate.traffic.edge import framing_problem
from tests.conftest import PUBLIC_BASE_URL, TEST_ASSERTION_SECRET, reset_state
from tests.helpers import Account, create_admin, create_user

pytestmark = pytest.mark.integration


@pytest.fixture
async def account(client: httpx.AsyncClient, app: FastAPI) -> Account:
    await create_user(app)
    user = Account(client)
    assert (await user.login()).status_code == 200
    return user


# ------------------------------------------------------------------ through to the backend


async def test_public_route_needs_no_login(client: httpx.AsyncClient) -> None:
    resp = await client.get("/api/public/status")
    assert resp.status_code == 200
    assert resp.json() == {"service": "demo-backend", "status": "ok"}


async def test_notes_round_trip(account: Account) -> None:
    created = await account.request("POST", "/api/notes", json={"title": "hello", "body": "world"})
    assert created.status_code == 201
    note_id = created.json()["id"]
    listed = await account.request("GET", "/api/notes")
    assert [n["id"] for n in listed.json()] == [note_id]
    assert (await account.request("GET", f"/api/notes/{note_id}")).json()["title"] == "hello"
    assert (await account.request("DELETE", f"/api/notes/{note_id}")).status_code == 204


async def test_user_routes_require_a_token(client: httpx.AsyncClient) -> None:
    resp = await client.get("/api/notes")
    assert resp.status_code == 401
    assert resp.json()["detail"]["code"] == "missing_token"


async def test_admin_route_is_enforced_by_the_gateway(
    account: Account, client: httpx.AsyncClient, app: FastAPI
) -> None:
    resp = await account.request("GET", "/api/admin/stats")
    assert resp.status_code == 403
    _, secret, _ = await create_admin(app)
    admin = Account(client, "root")
    await admin.login_with_mfa(secret)
    assert (await admin.request("GET", "/api/admin/stats")).status_code == 200


# ------------------------------------------------------------------ allowlist and paths


@pytest.mark.parametrize(
    ("method", "path"),
    [("GET", "/api/internal/secrets"), ("PUT", "/api/notes"), ("GET", "/api/notes/a/b"),
     ("PATCH", "/api/notes/abc"), ("GET", "/api/notes/" + "x" * 65)],
)  # fmt: skip
async def test_unlisted_routes_never_reach_the_backend(
    account: Account, method: str, path: str
) -> None:
    resp = await account.request(method, path)
    assert resp.status_code == 404
    assert resp.json()["detail"]["code"] == "not_found"


@pytest.mark.parametrize(
    "path",
    ["/api/notes/%2e%2e/admin/stats", "/api/notes%2fadmin", "/api/notes/%00", "/api/notes/%252e"],
)
async def test_encoded_traversal_is_rejected(client: httpx.AsyncClient, path: str) -> None:
    resp = await client.get(path)
    assert resp.status_code == 400
    assert resp.json()["detail"]["code"] == "bad_path"


@pytest.mark.parametrize(
    ("raw", "decoded", "problem"),
    [
        (b"/api/notes/../admin", "/api/notes/../admin", "path_traversal"),
        (b"/api/./notes", "/api/./notes", "path_traversal"),
        (b"/api//notes", "/api//notes", "malformed_path"),
        (b"/api/notes\\x", "/api/notes\\x", "malformed_path"),
        (b"/api/notes", "/api/notes", None),
    ],
)
def test_path_problems(raw: bytes, decoded: str, problem: str | None) -> None:
    assert path_problem(raw, decoded) == problem


def test_allowlist_matching() -> None:
    allowlist = Allowlist.load()
    assert allowlist.match("GET", "/api/notes/abc-123").auth == "user"  # type: ignore[union-attr]
    assert allowlist.match("GET", "/api/admin/stats").auth == "admin"  # type: ignore[union-attr]
    assert allowlist.match("POST", "/api/notes").json_body  # type: ignore[union-attr]
    assert allowlist.match("GET", "/api/notes/abc/../x") is None
    assert allowlist.match("HEAD", "/api/notes") is None


@pytest.mark.parametrize(
    "content",
    [
        '[[route]]\nmethod = "TRACE"\npath = "/api/x"\n',
        '[[route]]\nmethod = "GET"\npath = "/internal/x"\n',
        '[[route]]\nmethod = "GET"\npath = "/api/x/*"\n',
        '[[route]]\nmethod = "GET"\npath = "/api/x"\nauth = "root"\n',
        '[[route]]\nmethod = "GET"\npath = "/api/x"\nbody = "xml"\n',
        "",
    ],
)
def test_invalid_allowlists_refuse_to_load(tmp_path: Path, content: str) -> None:
    file = tmp_path / "routes.toml"
    file.write_text(content)
    with pytest.raises((ValueError, KeyError)):
        Allowlist.load(file)


async def test_json_routes_require_json(account: Account) -> None:
    resp = await account.request(
        "POST", "/api/notes", content=b"title=x", headers={"Content-Type": "text/plain"}
    )
    assert resp.status_code == 415


async def test_oversized_body_is_rejected(account: Account, app: FastAPI) -> None:
    big = b'{"title":"' + b"x" * app.state.settings.max_body_bytes + b'"}'
    resp = await account.request(
        "POST", "/api/notes", content=big, headers={"Content-Type": "application/json"}
    )
    assert resp.status_code == 413


# ------------------------------------------------------------------ smuggling guard


@pytest.mark.parametrize(
    ("headers", "problem"),
    [
        ([(b"content-length", b"5"), (b"transfer-encoding", b"chunked")],
         "content_length_and_transfer_encoding"),
        ([(b"content-length", b"5"), (b"content-length", b"6")], "conflicting_content_length"),
        ([(b"content-length", b"-1")], "invalid_content_length"),
        ([(b"transfer-encoding", b"chunked, identity")], "unsupported_transfer_encoding"),
        ([(b"content-length", b"5")], None),
        ([(b"transfer-encoding", b"chunked")], None),
    ],
)  # fmt: skip
def test_framing_problems(headers: list[tuple[bytes, bytes]], problem: str | None) -> None:
    assert framing_problem({"headers": headers}) == problem


async def test_ambiguous_length_is_rejected_at_the_edge(client: httpx.AsyncClient) -> None:
    resp = await client.post(
        "/api/notes",
        content=b"hello",
        headers={"Content-Length": "5", "Transfer-Encoding": "chunked"},
    )
    assert resp.status_code == 400
    assert resp.json()["detail"]["code"] == "ambiguous_request_framing"


# ------------------------------------------------------------------ header hygiene (echo upstream)


def echo_backend() -> FastAPI:
    echo = FastAPI()

    @echo.api_route("/api/{rest:path}", methods=["GET", "POST", "DELETE"])
    async def reflect(request: Request) -> JSONResponse:
        return JSONResponse(
            {"headers": dict(request.headers), "url": str(request.url)},
            headers={"Server": "leaky/1.0", "X-Powered-By": "PHP/5.1", "X-Backend": "ok"},
        )

    return echo


@pytest_asyncio.fixture
async def echo_gateway(
    settings: Settings, migrated_engine: AsyncEngine, app: FastAPI
) -> AsyncIterator[httpx.AsyncClient]:
    await reset_state(app)
    gateway = create_app(settings, upstream_transport=httpx.ASGITransport(app=echo_backend()))
    async with gateway.router.lifespan_context(gateway):
        transport = httpx.ASGITransport(app=gateway)
        async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE_URL) as client:
            yield client


async def test_client_headers_are_sanitised(echo_gateway: httpx.AsyncClient) -> None:
    resp = await echo_gateway.get(
        "/api/public/status?x=1",
        headers={
            "Host": "evil.example",
            "X-SentinelGate-Identity": "forged",
            "X-SentinelGate-Edge": "guess",
            "X-Forwarded-For": "6.6.6.6",
            "Forwarded": "for=6.6.6.6",
            "Cookie": "session=steal-me",
            "Authorization": "DPoP leaked",
            "Proxy-Authorization": "Basic eA==",
            "Connection": "x-secret-hop",
            "X-Secret-Hop": "should-not-pass",
            "X-Custom": "kept",
        },
    )
    assert resp.status_code == 200
    seen = resp.json()["headers"]
    for header in ("cookie", "authorization", "proxy-authorization", "forwarded",
                   "x-secret-hop", "x-sentinelgate-edge"):  # fmt: skip
        assert header not in seen, header
    assert seen["x-custom"] == "kept"
    assert seen["x-forwarded-for"] == "127.0.0.1"  # resolved by the gateway, not the client
    assert seen["host"] == "127.0.0.1:8001"  # fixed upstream, whatever Host the client sent
    assertion = jwt.decode(
        seen["x-sentinelgate-identity"], TEST_ASSERTION_SECRET, algorithms=["HS256"],
        audience="demo-backend",
    )  # fmt: skip
    assert assertion["pth"] == "/api/public/status" and assertion["mth"] == "GET"
    assert resp.json()["url"] == "http://127.0.0.1:8001/api/public/status?x=1"


async def test_backend_fingerprint_headers_are_removed(echo_gateway: httpx.AsyncClient) -> None:
    resp = await echo_gateway.get("/api/public/status")
    assert resp.headers["x-backend"] == "ok"
    assert "x-powered-by" not in resp.headers
    assert "leaky" not in resp.headers.get("server", "")


# ------------------------------------------------------------------ upstream failures and SSRF


async def _swap_forwarder(app: FastAPI, forwarder: Forwarder) -> Forwarder:
    original = app.state.forwarder
    app.state.forwarder = forwarder
    return original


async def test_upstream_down_is_502(client: httpx.AsyncClient, app: FastAPI) -> None:
    original = await _swap_forwarder(app, Forwarder("http://127.0.0.1:1", 2.0))
    try:
        resp = await client.get("/api/public/status")
    finally:
        await app.state.forwarder.aclose()
        app.state.forwarder = original
    assert resp.status_code == 502


async def test_upstream_timeout_is_504(client: httpx.AsyncClient, app: FastAPI) -> None:
    def slow(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("upstream too slow", request=request)

    transport = httpx.MockTransport(slow)
    original = await _swap_forwarder(app, Forwarder("http://127.0.0.1:8001", 0.1, transport))
    try:
        resp = await client.get("/api/public/status")
    finally:
        await app.state.forwarder.aclose()
        app.state.forwarder = original
    assert resp.status_code == 504


@pytest.mark.parametrize(
    "url", ["ftp://127.0.0.1", "http://", "http://127.0.0.1:8001/path", "http://u:p@host"]
)
def test_upstream_must_be_a_bare_origin(url: str) -> None:
    with pytest.raises(ValueError):
        Forwarder(url, 1.0)


async def test_redirects_are_not_followed(client: httpx.AsyncClient, app: FastAPI) -> None:
    def redirect(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest"})

    original = await _swap_forwarder(
        app, Forwarder("http://127.0.0.1:8001", 1.0, httpx.MockTransport(redirect))
    )
    try:
        resp = await client.get("/api/public/status", follow_redirects=False)
    finally:
        await app.state.forwarder.aclose()
        app.state.forwarder = original
    assert resp.status_code == 302  # passed back to the client; the gateway itself never follows
