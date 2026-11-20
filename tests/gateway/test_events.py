"""Security events: redaction, hash-chained storage, admin API, live stream, no secret leaks."""

from __future__ import annotations

import asyncio
import json
import logging

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import delete, select, update

from sentinelgate.db import Database
from sentinelgate.events import SecurityEvent, redact
from sentinelgate.events.chain import ANCHOR_KEY
from sentinelgate.events.sink import CHANNEL, EventSink
from sentinelgate.logging_setup import JsonFormatter
from sentinelgate.models import SecurityEventRow
from tests.conftest import STRONG_PASSWORD
from tests.helpers import Account, create_admin, create_user

pytestmark = pytest.mark.integration


async def stored_events(app: FastAPI) -> list[SecurityEventRow]:
    await app.state.events.flush()
    async with app.state.db.sessionmaker() as session:
        return list(await session.scalars(select(SecurityEventRow).order_by(SecurityEventRow.id)))


@pytest.fixture
async def admin(client: httpx.AsyncClient, app: FastAPI) -> Account:
    _, secret, _ = await create_admin(app)
    account = Account(client, "root")
    assert (await account.login_with_mfa(secret)).status_code == 200
    return account


# ------------------------------------------------------------------ model & redaction


def test_redaction_drops_secret_looking_fields() -> None:
    clean = redact(
        {"password": "hunter2", "access_token": "eyJ...", "dpop_proof": "x", "api_key": "k",
         "Authorization": "DPoP x", "reason": "bad_signature", "count": 3, "nested": {"a": 1}}
    )  # fmt: skip
    for key in ("password", "access_token", "dpop_proof", "api_key", "Authorization"):
        assert clean[key] == "[redacted]"
    assert clean["reason"] == "bad_signature" and clean["count"] == 3
    assert clean["nested"] == "{'a': 1}"


def test_redaction_caps_size() -> None:
    clean = redact({f"k{i}": "v" * 500 for i in range(50)})
    assert len(clean) == 20 and all(len(v) == 200 for v in clean.values())


def test_event_validates_severity_and_action() -> None:
    with pytest.raises(ValueError):
        SecurityEvent(type="x", severity="apocalyptic", action="blocked")
    with pytest.raises(ValueError):
        SecurityEvent(type="x", severity="low", action="ignored")


def test_json_log_formatter() -> None:
    event = SecurityEvent(type="jwt_tampered", severity="high", action="blocked")
    record = logging.LogRecord(
        "sentinelgate.security",
        logging.WARNING,
        __file__,
        1,
        json.dumps(event.to_dict()),
        None,
        None,
    )
    line = json.loads(JsonFormatter().format(record))
    assert line["event"]["type"] == "jwt_tampered" and line["level"] == "warning"
    plain = logging.LogRecord("sentinelgate.edge", logging.INFO, __file__, 1, "hi %s", ("x",), None)
    assert json.loads(JsonFormatter().format(plain))["message"] == "hi x"


# ------------------------------------------------------------------ storage and the chain


async def test_attacks_are_stored_with_structured_fields(
    client: httpx.AsyncClient, app: FastAPI
) -> None:
    await client.get("/.env")
    rows = await stored_events(app)
    assert [r.type for r in rows] == ["honeypot_triggered"]
    row = rows[0]
    assert (row.severity, row.action, row.ip, row.method, row.path) == (
        "critical", "blocked", "127.0.0.1", "GET", "/.env",
    )  # fmt: skip
    assert row.prev_hash == "0" * 64 and len(row.hash) == 64


async def test_chain_verifies_and_detects_tampering(
    client: httpx.AsyncClient, app: FastAPI, admin: Account
) -> None:
    for i in range(3):
        await Account(client, f"ghost{i}", "wrong-password-x").login()
    rows = await stored_events(app)
    assert len(rows) >= 3
    ok = (await admin.request("GET", "/admin/audit/verify")).json()
    assert ok["ok"] is True and ok["checked"] == len(rows)

    target = rows[1]
    async with app.state.db.sessionmaker() as session:
        await session.execute(
            update(SecurityEventRow).where(SecurityEventRow.id == target.id)
            .values(detail={"username": "someone-else"})
        )  # fmt: skip
        await session.commit()
    report = (await admin.request("GET", "/admin/audit/verify")).json()
    assert report == {**report, "ok": False, "broken_at_id": target.id, "reason": "event_modified"}


async def test_chain_detects_deleted_rows(
    client: httpx.AsyncClient, app: FastAPI, admin: Account
) -> None:
    for i in range(3):
        await Account(client, f"ghost{i}", "wrong-password-x").login()
    rows = await stored_events(app)
    async with app.state.db.sessionmaker() as session:
        await session.execute(delete(SecurityEventRow).where(SecurityEventRow.id == rows[1].id))
        await session.commit()
    report = (await admin.request("GET", "/admin/audit/verify")).json()
    assert report["ok"] is False and report["reason"] == "chain_link_broken"


async def test_anchor_detects_a_truncated_tail(
    client: httpx.AsyncClient, app: FastAPI, admin: Account
) -> None:
    await Account(client, "ghost", "wrong-password-x").login()
    rows = await stored_events(app)
    assert await app.state.redis.get(ANCHOR_KEY)
    newest = max(r.id for r in rows)
    async with app.state.db.sessionmaker() as session:
        await session.execute(delete(SecurityEventRow).where(SecurityEventRow.id == newest))
        await session.commit()
    report = (await admin.request("GET", "/admin/audit/verify")).json()
    assert report["ok"] is False and report["reason"] == "tail_truncated"


async def test_writer_survives_a_database_outage(caplog: pytest.LogCaptureFixture) -> None:
    dead = Database("postgresql+asyncpg://x:y@127.0.0.1:1/none")
    sink = EventSink(dead.sessionmaker, None)
    await sink.start()
    caplog.set_level(logging.ERROR, logger="sentinelgate.events")
    sink.emit(SecurityEvent(type="test", severity="low", action="blocked"))
    await asyncio.wait_for(sink.flush(), timeout=20)
    await sink.stop()
    await dead.dispose()
    assert "could not store 1 security event" in caplog.text


# ------------------------------------------------------------------ admin API


async def test_event_feed_filters_and_pagination(
    client: httpx.AsyncClient, app: FastAPI, admin: Account
) -> None:
    from tests.conftest import new_client

    # Attack from other IPs: a honeypot hit bans the caller, and the admin must stay usable.
    async with new_client(app, client=("127.0.0.41", 1000)) as scanner:
        await scanner.get("/.env")
    async with new_client(app, client=("127.0.0.42", 1000)) as other:
        for i in range(3):
            await Account(other, f"nobody{i}", "wrong-password-x").login()
    await app.state.events.flush()

    feed = (await admin.request("GET", "/admin/events?limit=2")).json()
    assert len(feed["events"]) == 2 and feed["next_before_id"]
    older = await admin.request("GET", f"/admin/events?limit=2&before_id={feed['next_before_id']}")
    assert all(e["id"] < feed["next_before_id"] for e in older.json()["events"])

    critical = (await admin.request("GET", "/admin/events?min_severity=critical")).json()["events"]
    assert {e["type"] for e in critical} == {"honeypot_triggered"}
    by_ip = (await admin.request("GET", "/admin/events?ip=127.0.0.42")).json()["events"]
    assert {e["type"] for e in by_ip} == {"login_failed"} and len(by_ip) == 3
    by_type = (await admin.request("GET", "/admin/events?type=login_failed")).json()["events"]
    assert len(by_type) == 3
    bad = await admin.request("GET", "/admin/events?type=DROP%20TABLE")
    assert bad.status_code == 422


async def test_stats_summarise_attacks_and_traffic(
    client: httpx.AsyncClient, app: FastAPI, admin: Account
) -> None:
    await client.get("/api/public/status")
    from tests.conftest import new_client

    async with new_client(app, client=("127.0.0.66", 1000)) as attacker:
        await attacker.get("/wp-login.php")
        await attacker.get("/api/public/status")  # banned now
    await app.state.events.flush()
    stats = (await admin.request("GET", "/admin/stats?minutes=15")).json()
    assert stats["totals"]["allowed"] >= 1
    assert stats["totals"]["blocked"] >= 2
    types = {t["type"]: t["count"] for t in stats["by_type"]}
    assert types["honeypot_triggered"] == 1 and types["banned_ip_request"] == 1
    assert stats["top_ips"][0] == {"ip": "127.0.0.66", "count": 2}
    assert stats["by_severity"]["critical"] == 1
    assert len(stats["timeline"]) == 15


async def test_event_api_is_admin_only(client: httpx.AsyncClient, app: FastAPI) -> None:
    await create_user(app)
    user = Account(client)
    await user.login()
    for path in ("/admin/events", "/admin/stats", "/admin/audit/verify", "/admin/events/stream"):
        assert (await user.request("GET", path)).status_code == 403
    assert (await client.get("/admin/events")).status_code == 401


async def test_live_stream_delivers_new_events(app: FastAPI) -> None:
    from sentinelgate.admin.events import event_stream

    class FakeRequest:
        def __init__(self) -> None:
            self.calls = 0

        async def is_disconnected(self) -> bool:
            self.calls += 1
            return self.calls > 20

    stream = event_stream(FakeRequest(), app.state.redis)  # type: ignore[arg-type]
    assert await stream.__anext__() == ": connected\n\n"
    await app.state.redis.publish(CHANNEL, json.dumps({"type": "jwt_tampered"}))
    chunk = await asyncio.wait_for(stream.__anext__(), timeout=5)
    assert chunk.startswith("event: security\ndata: ") and "jwt_tampered" in chunk
    await stream.aclose()


# ------------------------------------------------------------------ no secrets anywhere


async def test_no_secrets_in_logs_or_stored_events(
    client: httpx.AsyncClient, app: FastAPI, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    _, secret, codes = await create_admin(app)
    admin = Account(client, "root")
    first = await admin.login()
    mfa_token = first.json()["mfa_token"]
    await admin.submit_mfa(mfa_token, "000000")  # failure gets logged
    await admin.submit_mfa(mfa_token, codes[0])  # recovery-code use gets logged
    token = admin.access_token
    refresh = admin.refresh_cookie()
    proof = admin.key.proof("GET", "/auth/me", access_token=token)
    await client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})  # logged attack
    await Account(client, "root", "Wrong-" + STRONG_PASSWORD).login()

    rows = await stored_events(app)
    stored = json.dumps([r.detail for r in rows])
    assert rows, "expected some security events"
    for value in (STRONG_PASSWORD, "Wrong-" + STRONG_PASSWORD, token, refresh, mfa_token,
                  codes[0], secret, proof):  # fmt: skip
        assert value and value not in caplog.text, value[:12]
        assert value not in stored


# ------------------------------------------------------------------ CORS


async def test_cors_allows_only_the_dashboard_origin(client: httpx.AsyncClient) -> None:
    preflight = {"Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "dpop"}
    good = await client.options(
        "/auth/login", headers={"Origin": "https://localhost:8443", **preflight}
    )
    assert good.headers["access-control-allow-origin"] == "https://localhost:8443"
    evil = await client.options(
        "/auth/login", headers={"Origin": "https://evil.example", **preflight}
    )
    assert "access-control-allow-origin" not in evil.headers
