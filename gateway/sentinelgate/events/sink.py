"""Where security events go.

emit() never blocks a request. Each event is:
  1. written immediately as one JSON line to the "sentinelgate.security" logger
  2. queued for a background writer that appends batches to the hash chain in
     PostgreSQL (serialised with an advisory lock so the chain stays linear)
  3. published on a Redis channel after commit, for the live dashboard feed
If the database is down, events are still in the log; the writer logs the failure
and keeps going. If the queue is full (extreme flood), events are counted as
dropped from storage but still logged.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

from redis.asyncio import Redis
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sentinelgate.events.chain import ANCHOR_KEY, GENESIS, chain_hash, event_fields
from sentinelgate.events.model import SecurityEvent
from sentinelgate.models import SecurityEventRow

log = logging.getLogger("sentinelgate.security")
writer_log = logging.getLogger("sentinelgate.events")

CHANNEL = "sg:events"
_CHAIN_LOCK = 0x5E47_1E57  # pg_advisory_xact_lock key for appending to the chain


def public_event(row: SecurityEventRow) -> dict[str, Any]:
    return {
        "id": row.id,
        "occurred_at": row.occurred_at.isoformat(),
        "type": row.type,
        "severity": row.severity,
        "action": row.action,
        "ip": row.ip,
        "method": row.method,
        "path": row.path,
        "user_id": row.user_id,
        "detail": row.detail,
        "hash": row.hash,
    }


class EventSink:
    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession] | None = None,
        redis: Redis | None = None,
        *,
        queue_size: int = 10_000,
        batch_size: int = 200,
    ) -> None:
        self._sessionmaker = sessionmaker
        self._redis = redis
        self._queue: asyncio.Queue[SecurityEvent | None] = asyncio.Queue(maxsize=queue_size)
        self._batch_size = batch_size
        self._task: asyncio.Task[None] | None = None
        self.dropped = 0

    async def start(self) -> None:
        if self._sessionmaker is not None and self._task is None:
            self._task = asyncio.create_task(self._run(), name="security-event-writer")

    async def stop(self) -> None:
        if self._task is None:
            return
        await self._queue.put(None)
        try:
            await asyncio.wait_for(self._task, timeout=10)
        except TimeoutError:
            self._task.cancel()
        self._task = None

    def emit(self, event: SecurityEvent) -> None:
        log.warning(json.dumps(event.to_dict(), separators=(",", ":")))
        if self._task is None:
            return
        try:
            self._queue.put_nowait(event)
        except asyncio.QueueFull:
            self.dropped += 1

    async def flush(self) -> None:
        """Wait until every queued event has been written (used by tests and shutdown)."""
        await self._queue.join()

    async def _run(self) -> None:
        while True:
            first = await self._queue.get()
            if first is None:
                self._queue.task_done()
                return
            batch = [first]
            while len(batch) < self._batch_size and not self._queue.empty():
                item = self._queue.get_nowait()
                if item is None:
                    self._queue.put_nowait(None)  # handle the stop marker after this batch
                    self._queue.task_done()
                    break
                batch.append(item)
            try:
                await self._persist(batch)
            except Exception:  # the writer must survive outages; events are already logged
                writer_log.exception("could not store %d security event(s)", len(batch))
            finally:
                for _ in batch:
                    self._queue.task_done()

    async def _persist(self, events: list[SecurityEvent]) -> None:
        if self._sessionmaker is None:
            return
        async with self._sessionmaker() as db, db.begin():
            await db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _CHAIN_LOCK})
            prev = await db.scalar(
                select(SecurityEventRow.hash).order_by(SecurityEventRow.id.desc()).limit(1)
            )
            prev = prev or GENESIS
            rows = []
            for event in events:
                fields = event_fields(
                    occurred_at=event.occurred_at,
                    type_=event.type,
                    severity=event.severity,
                    action=event.action,
                    ip=event.ip,
                    method=event.method,
                    path=event.path,
                    user_id=event.user_id,
                    request_id=event.request_id,
                    detail=event.detail,
                )
                digest = chain_hash(prev, fields)
                rows.append(
                    SecurityEventRow(
                        occurred_at=event.occurred_at,
                        type=event.type,
                        severity=event.severity,
                        action=event.action,
                        ip=event.ip,
                        method=event.method,
                        path=event.path,
                        user_id=event.user_id,
                        request_id=event.request_id,
                        detail=event.detail,
                        prev_hash=prev,
                        hash=digest,
                    )
                )
                prev = digest
            db.add_all(rows)
            await db.flush()
        if self._redis is not None and rows:
            async with self._redis.pipeline(transaction=False) as pipe:
                pipe.set(ANCHOR_KEY, f"{rows[-1].id}:{rows[-1].hash}")
                for row in rows:
                    pipe.publish(CHANNEL, json.dumps(public_event(row), separators=(",", ":")))
                await pipe.execute()
