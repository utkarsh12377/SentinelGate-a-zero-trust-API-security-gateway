"""Edge protections: client-IP trust, rate limits, login backoff, honeypots and bans."""

from __future__ import annotations

import asyncio
import logging

import httpx
import pytest
from fastapi import FastAPI

from sentinelgate.redis_client import create_redis
from sentinelgate.traffic.bans import is_honeypot
from sentinelgate.traffic.client_ip import UNKNOWN, resolve_client_ip
from sentinelgate.traffic.ratelimit import Limit
from tests.conftest import STRONG_PASSWORD, TEST_EDGE_SECRET, new_client
from tests.helpers import Account, create_user

pytestmark = pytest.mark.integration

TRUSTED = ["127.0.0.1/32", "::1/128"]


def scope(peer: str, headers: dict[str, str]) -> dict[str, object]:
    raw = [(k.lower().encode(), v.encode()) for k, v in headers.items()]
    return {"type": "http", "client": (peer, 5000), "headers": raw}


# ---------------------------------------------------------------- client IP


def test_forwarded_for_is_trusted_only_from_proxy_with_edge_secret() -> None:
    good = {"X-Forwarded-For": "203.0.113.9", "X-SentinelGate-Edge": TEST_EDGE_SECRET}
    assert resolve_client_ip(scope("127.0.0.1", good), TRUSTED, TEST_EDGE_SECRET) == "203.0.113.9"


@pytest.mark.parametrize(
    ("peer", "headers"),
    [
        ("127.0.0.1", {"X-Forwarded-For": "203.0.113.9"}),  # no edge secret
        ("127.0.0.1", {"X-Forwarded-For": "203.0.113.9", "X-SentinelGate-Edge": "guess"}),
        (
            "198.51.100.7",
            {"X-Forwarded-For": "203.0.113.9", "X-SentinelGate-Edge": TEST_EDGE_SECRET},
        ),
    ],
)
def test_spoofed_forwarded_for_is_ignored(peer: str, headers: dict[str, str]) -> None:
    assert resolve_client_ip(scope(peer, headers), TRUSTED, TEST_EDGE_SECRET) == peer


def test_garbage_forwarded_for_falls_back_to_peer() -> None:
    headers = {"X-Forwarded-For": "not-an-ip", "X-SentinelGate-Edge": TEST_EDGE_SECRET}
    assert resolve_client_ip(scope("127.0.0.1", headers), TRUSTED, TEST_EDGE_SECRET) == "127.0.0.1"


def test_missing_peer_is_unknown() -> None:
    assert resolve_client_ip({"type": "http", "headers": []}, TRUSTED, "x") == UNKNOWN


# ---------------------------------------------------------------- rate limiting


async def test_token_bucket_allows_burst_then_blocks_then_refills(app: FastAPI) -> None:
    await app.state.redis.flushdb()
    limiter = app.state.limiter
    limit = Limit("test", capacity=3, refill_per_second=20.0)
    decisions = [await limiter.hit(limit, "client-a") for _ in range(4)]
    assert [d.allowed for d in decisions] == [True, True, True, False]
    assert decisions[-1].retry_after_seconds >= 1
    assert (await limiter.hit(limit, "client-b")).allowed  # buckets are per identity
    await asyncio.sleep(0.2)  # 20 tokens/s refill
    assert (await limiter.hit(limit, "client-a")).allowed


async def test_concurrent_hits_never_overspend(app: FastAPI) -> None:
    await app.state.redis.flushdb()
    limit = Limit("race", capacity=10, refill_per_second=0.001)
    results = await asyncio.gather(*(app.state.limiter.hit(limit, "x") for _ in range(30)))
    assert sum(d.allowed for d in results) == 10


async def test_auth_endpoints_have_a_stricter_bucket(
    client: httpx.AsyncClient, app: FastAPI
) -> None:
    capacity = app.state.settings.rate_auth_capacity
    statuses = [
        (
            await client.post("/auth/register", json={"username": f"u{i}x", "password": "short"})
        ).status_code
        for i in range(capacity + 2)
    ]
    assert statuses[:capacity] == [422] * capacity
    assert statuses[capacity:] == [429, 429]
    blocked = await client.post("/auth/register", json={"username": "abc", "password": "x"})
    assert int(blocked.headers["retry-after"]) >= 1
    assert (await client.get("/.well-known/jwks.json")).status_code == 200  # other bucket


async def test_general_per_ip_limit(client: httpx.AsyncClient, app: FastAPI) -> None:
    capacity = app.state.settings.rate_ip_capacity
    statuses = [
        (await client.get("/.well-known/jwks.json")).status_code for _ in range(capacity + 5)
    ]
    assert 429 in statuses
    async with new_client(app, client=("127.0.0.9", 4000)) as other_ip:
        assert (await other_ip.get("/.well-known/jwks.json")).status_code == 200


async def test_health_probes_are_never_limited(client: httpx.AsyncClient, app: FastAPI) -> None:
    capacity = app.state.settings.rate_ip_capacity
    for _ in range(capacity + 5):
        assert (await client.get("/healthz")).status_code == 200


# ---------------------------------------------------------------- login backoff


async def test_backoff_after_repeated_failures(
    client: httpx.AsyncClient, app: FastAPI, caplog: pytest.LogCaptureFixture
) -> None:
    await create_user(app)
    threshold = app.state.settings.login_backoff_threshold
    wrong = Account(client, "alice", "definitely-the-wrong-password")
    caplog.set_level(logging.WARNING, logger="sentinelgate.security")
    for _ in range(threshold):
        assert (await wrong.login()).status_code == 401
    # Locked now: even the correct password is refused until the backoff expires.
    locked = await Account(client).login()
    assert locked.status_code == 429
    assert locked.json()["detail"]["code"] == "login_throttled"
    assert int(locked.headers["retry-after"]) >= 1
    assert "brute_force_suspected" in caplog.text
    await asyncio.sleep(1.1)  # first lock is 1 second
    assert (await Account(client).login()).status_code == 200


async def test_backoff_is_per_ip(client: httpx.AsyncClient, app: FastAPI) -> None:
    await create_user(app)
    for _ in range(app.state.settings.login_backoff_threshold):
        await Account(client, "alice", "wrong-password-again!").login()
    async with new_client(app, client=("127.0.0.7", 4000)) as other_ip:
        assert (await Account(other_ip).login()).status_code == 200


async def test_unknown_usernames_back_off_identically(
    client: httpx.AsyncClient, app: FastAPI
) -> None:
    for _ in range(app.state.settings.login_backoff_threshold):
        assert (await Account(client, "ghost", "whatever-password").login()).status_code == 401
    assert (await Account(client, "ghost", "whatever-password").login()).status_code == 429


async def test_success_resets_the_counter(client: httpx.AsyncClient, app: FastAPI) -> None:
    await create_user(app)
    threshold = app.state.settings.login_backoff_threshold
    for _ in range(threshold - 1):
        await Account(client, "alice", "wrong-password-again!").login()
    assert (await Account(client).login()).status_code == 200
    for _ in range(threshold - 1):
        assert (await Account(client, "alice", "wrong-password-again!").login()).status_code == 401


# ---------------------------------------------------------------- honeypots & bans


@pytest.mark.parametrize(
    "path", ["/.env", "/.git/config", "/wp-login.php", "/WP-ADMIN/", "/.aws/credentials"]
)
def test_honeypot_paths(path: str) -> None:
    assert is_honeypot(path)


@pytest.mark.parametrize("path", ["/api/notes", "/auth/login", "/", "/.well-known/jwks.json"])
def test_normal_paths_are_not_honeypots(path: str) -> None:
    assert not is_honeypot(path)


async def test_honeypot_hit_bans_the_ip(
    client: httpx.AsyncClient, app: FastAPI, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger="sentinelgate.security")
    resp = await client.get("/.env")
    assert resp.status_code == 404  # looks like nothing is there
    assert "honeypot_triggered" in caplog.text
    banned = await client.get("/.well-known/jwks.json")
    assert banned.status_code == 403
    assert banned.json()["detail"]["code"] == "ip_banned"
    assert int(banned.headers["retry-after"]) > 0
    async with new_client(app, client=("127.0.0.8", 4000)) as innocent:
        assert (await innocent.get("/.well-known/jwks.json")).status_code == 200


async def test_bans_escalate_and_expire(app: FastAPI) -> None:
    await app.state.redis.flushdb()
    bans = app.state.bans
    base = app.state.settings.ban_base_seconds
    assert await bans.strike("192.0.2.1", "test") == base
    assert await bans.strike("192.0.2.1", "test") == base * 2
    assert await bans.strike("192.0.2.1", "test") == base * 4
    assert 0 < await bans.seconds_left("192.0.2.1") <= base * 4
    assert await bans.lift("192.0.2.1")
    assert await bans.seconds_left("192.0.2.1") == 0


async def test_admin_can_list_and_lift_bans(client: httpx.AsyncClient, app: FastAPI) -> None:
    from tests.helpers import create_admin

    _, secret, _ = await create_admin(app)
    admin = Account(client, "root")
    await admin.login_with_mfa(secret)
    await app.state.bans.strike("198.51.100.4", "honeypot")
    listed = (await admin.request("GET", "/admin/bans")).json()
    assert listed[0]["ip"] == "198.51.100.4" and listed[0]["reason"] == "honeypot"
    assert (await admin.request("DELETE", "/admin/bans/198.51.100.4")).status_code == 204
    assert (await admin.request("DELETE", "/admin/bans/198.51.100.4")).status_code == 404
    assert (await admin.request("DELETE", "/admin/bans/not-an-ip")).status_code == 404


# ---------------------------------------------------------------- headers & fail closed


async def test_security_headers_on_every_response(client: httpx.AsyncClient) -> None:
    for resp in (
        await client.get("/healthz"),
        await client.get("/nope"),
        await client.get("/.env"),
    ):
        assert resp.headers["x-content-type-options"] == "nosniff"
        assert resp.headers["x-frame-options"] == "DENY"
        assert "frame-ancestors 'none'" in resp.headers["content-security-policy"]
        assert "x-request-id" in resp.headers


async def test_redis_outage_fails_closed_at_the_edge(
    client: httpx.AsyncClient, app: FastAPI
) -> None:
    real = app.state.redis
    app.state.bans._redis = create_redis("redis://:x@127.0.0.1:1/0")
    try:
        resp = await client.get("/.well-known/jwks.json")
    finally:
        await app.state.bans._redis.aclose()
        app.state.bans._redis = real
    assert resp.status_code == 503
    assert resp.json() == {"detail": "Security backend unavailable"}


async def test_password_for_login_flood_helper_is_strong() -> None:
    assert len(STRONG_PASSWORD) >= 12
