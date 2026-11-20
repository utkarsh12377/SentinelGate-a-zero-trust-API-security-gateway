"""Per-minute allowed/blocked request counters in Redis (cheap, no database writes)."""

from __future__ import annotations

import time
from datetime import UTC, datetime

from redis.asyncio import Redis

RETENTION_SECONDS = 3 * 3600


def _minute(ts: float) -> int:
    return int(ts // 60)


class TrafficStats:
    def __init__(self, redis: Redis) -> None:
        self._redis = redis

    async def count(self, blocked: bool) -> None:
        key = f"sg:stats:{_minute(time.time())}:{'blocked' if blocked else 'allowed'}"
        async with self._redis.pipeline(transaction=False) as pipe:
            pipe.incr(key)
            pipe.expire(key, RETENTION_SECONDS)
            await pipe.execute()

    async def timeline(self, minutes: int) -> list[dict[str, object]]:
        now = _minute(time.time())
        slots = list(range(now - minutes + 1, now + 1))
        keys = [f"sg:stats:{m}:{kind}" for m in slots for kind in ("allowed", "blocked")]
        values = await self._redis.mget(keys)
        result = []
        for i, minute in enumerate(slots):
            allowed, blocked = values[2 * i], values[2 * i + 1]
            result.append(
                {
                    "minute": datetime.fromtimestamp(minute * 60, UTC).isoformat(),
                    "allowed": int(allowed or 0),
                    "blocked": int(blocked or 0),
                }
            )
        return result
