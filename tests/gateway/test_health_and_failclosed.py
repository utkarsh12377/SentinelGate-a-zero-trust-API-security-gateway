"""Health probes and fail-closed behaviour when security backends are down."""

from __future__ import annotations

import httpx
import pytest
from fastapi import FastAPI

from sentinelgate.db import Database
from sentinelgate.redis_client import create_redis
from tests.conftest import STRONG_PASSWORD

pytestmark = pytest.mark.integration

# Port 1 on loopback: nothing listens there, so connections are refused immediately.
DEAD_DB = "postgresql+asyncpg://nobody:nothing@127.0.0.1:1/none"
DEAD_REDIS = "redis://:nothing@127.0.0.1:1/0"


async def test_healthz(client: httpx.AsyncClient) -> None:
    resp = await client.get("/healthz")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


async def test_readyz_when_everything_is_up(client: httpx.AsyncClient) -> None:
    resp = await client.get("/readyz")
    assert resp.status_code == 200
    assert resp.json()["checks"] == {"database": "ok", "redis": "ok"}


async def test_readyz_reports_redis_outage(client: httpx.AsyncClient, app: FastAPI) -> None:
    real = app.state.redis
    app.state.redis = create_redis(DEAD_REDIS)
    try:
        resp = await client.get("/readyz")
    finally:
        await app.state.redis.aclose()
        app.state.redis = real
    assert resp.status_code == 503
    assert resp.json()["checks"]["redis"] == "unavailable"


async def test_database_outage_fails_closed_with_generic_error(
    client: httpx.AsyncClient, app: FastAPI
) -> None:
    real = app.state.db
    app.state.db = Database(DEAD_DB)
    try:
        resp = await client.post(
            "/auth/login", json={"username": "alice", "password": STRONG_PASSWORD}
        )
        ready = await client.get("/readyz")
    finally:
        await app.state.db.dispose()
        app.state.db = real
    assert resp.status_code == 503
    assert resp.json() == {"detail": "Security backend unavailable"}
    assert resp.headers["retry-after"] == "5"
    assert "127.0.0.1" not in resp.text
    assert ready.status_code == 503
