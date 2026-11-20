"""Admin API for the dashboard: event feed, statistics, live stream, audit verification."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from redis.asyncio import Redis
from sqlalchemy import func, select

from sentinelgate.auth.guard import AdminUser
from sentinelgate.deps import SessionDep
from sentinelgate.events.chain import ANCHOR_KEY, verify_chain
from sentinelgate.events.model import SEVERITIES
from sentinelgate.events.sink import CHANNEL, public_event
from sentinelgate.events.stats import TrafficStats
from sentinelgate.models import SecurityEventRow

router = APIRouter(prefix="/admin", tags=["admin"])

Severity = Literal["info", "low", "medium", "high", "critical"]
KEEPALIVE_SECONDS = 15


class EventPage(BaseModel):
    events: list[dict[str, Any]]
    next_before_id: int | None


@router.get("/events")
async def list_events(
    admin: AdminUser,
    db: SessionDep,
    type: Annotated[str | None, Query(max_length=64, pattern=r"^[a-z_]+$")] = None,
    severity: Severity | None = None,
    min_severity: Severity | None = None,
    ip: Annotated[str | None, Query(max_length=45)] = None,
    action: Literal["blocked", "detected", "allowed"] | None = None,
    since_minutes: Annotated[int, Query(ge=1, le=7 * 24 * 60)] = 24 * 60,
    before_id: Annotated[int | None, Query(ge=1)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> EventPage:
    since = datetime.now(UTC) - timedelta(minutes=since_minutes)
    query = select(SecurityEventRow).where(SecurityEventRow.occurred_at >= since)
    if type:
        query = query.where(SecurityEventRow.type == type)
    if severity:
        query = query.where(SecurityEventRow.severity == severity)
    if min_severity:
        allowed = SEVERITIES[SEVERITIES.index(min_severity) :]
        query = query.where(SecurityEventRow.severity.in_(allowed))
    if ip:
        query = query.where(SecurityEventRow.ip == ip)
    if action:
        query = query.where(SecurityEventRow.action == action)
    if before_id:
        query = query.where(SecurityEventRow.id < before_id)
    rows = (await db.scalars(query.order_by(SecurityEventRow.id.desc()).limit(limit))).all()
    next_id = rows[-1].id if len(rows) == limit else None
    return EventPage(events=[public_event(r) for r in rows], next_before_id=next_id)


@router.get("/stats")
async def stats(
    request: Request,
    admin: AdminUser,
    db: SessionDep,
    minutes: Annotated[int, Query(ge=5, le=180)] = 60,
) -> dict[str, Any]:
    since = datetime.now(UTC) - timedelta(minutes=minutes)
    recent = SecurityEventRow.occurred_at >= since
    by_type = (
        await db.execute(
            select(SecurityEventRow.type, func.count())
            .where(recent, SecurityEventRow.action != "allowed")
            .group_by(SecurityEventRow.type)
            .order_by(func.count().desc())
        )
    ).all()
    top_ips = (
        await db.execute(
            select(SecurityEventRow.ip, func.count())
            .where(recent, SecurityEventRow.action == "blocked", SecurityEventRow.ip.is_not(None))
            .group_by(SecurityEventRow.ip)
            .order_by(func.count().desc())
            .limit(10)
        )
    ).all()
    by_severity = dict(
        (
            await db.execute(
                select(SecurityEventRow.severity, func.count())
                .where(recent)
                .group_by(SecurityEventRow.severity)
            )
        ).all()
    )
    timeline = await TrafficStats(request.app.state.redis).timeline(minutes)
    return {
        "window_minutes": minutes,
        "timeline": timeline,
        "totals": {
            "allowed": sum(int(p["allowed"]) for p in timeline),  # type: ignore[call-overload]
            "blocked": sum(int(p["blocked"]) for p in timeline),  # type: ignore[call-overload]
        },
        "by_type": [{"type": t, "count": c} for t, c in by_type],
        "top_ips": [{"ip": ip, "count": c} for ip, c in top_ips],
        "by_severity": {s: int(by_severity.get(s, 0)) for s in SEVERITIES},
    }


async def event_stream(request: Request, redis: Redis) -> AsyncIterator[str]:
    """Server-sent events from the Redis channel, with keep-alive comments."""
    pubsub = redis.pubsub()
    await pubsub.subscribe(CHANNEL)
    try:
        yield ": connected\n\n"
        idle = 0.0
        while not await request.is_disconnected():
            message = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
            if message is None:
                idle += 1.0
                if idle >= KEEPALIVE_SECONDS:
                    idle = 0.0
                    yield ": keep-alive\n\n"
                await asyncio.sleep(0)
                continue
            idle = 0.0
            data = message["data"]
            yield f"event: security\ndata: {data.decode() if isinstance(data, bytes) else data}\n\n"
    finally:
        await pubsub.unsubscribe(CHANNEL)
        await pubsub.aclose()


@router.get("/events/stream")
async def stream_events(request: Request, admin: AdminUser) -> StreamingResponse:
    return StreamingResponse(
        event_stream(request, request.app.state.redis),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )


@router.get("/audit/verify")
async def verify_audit(request: Request, admin: AdminUser, db: SessionDep) -> dict[str, Any]:
    raw = await request.app.state.redis.get(ANCHOR_KEY)
    anchor = None
    if raw:
        anchor_id, _, anchor_hash = raw.decode().partition(":")
        anchor = (int(anchor_id), anchor_hash)
    report = await verify_chain(db, anchor)
    return {
        "ok": report.ok,
        "checked": report.checked,
        "head_id": report.head_id,
        "broken_at_id": report.broken_at_id,
        "reason": report.reason,
    }
