"""Redis token-bucket rate limiting (per IP, per IP on auth endpoints, per user)."""

from __future__ import annotations

import math
from dataclasses import dataclass
from pathlib import Path

from redis.asyncio import Redis

from sentinelgate.config import Settings

_SCRIPT = (Path(__file__).parent / "token_bucket.lua").read_text(encoding="utf-8")


@dataclass(frozen=True)
class Limit:
    name: str
    capacity: int
    refill_per_second: float

    @property
    def ttl_ms(self) -> int:
        # Long enough for an empty bucket to refill completely, then let Redis forget it.
        return int(self.capacity / self.refill_per_second * 1000) + 1000


@dataclass(frozen=True)
class Decision:
    allowed: bool
    remaining: float
    retry_after_seconds: int


class RateLimiter:
    def __init__(self, redis: Redis, settings: Settings) -> None:
        self._script = redis.register_script(_SCRIPT)
        self.per_ip = Limit("ip", settings.rate_ip_capacity, settings.rate_ip_refill)
        self.auth = Limit("auth", settings.rate_auth_capacity, settings.rate_auth_refill)
        self.per_user = Limit("user", settings.rate_user_capacity, settings.rate_user_refill)

    async def hit(self, limit: Limit, identity: str, cost: int = 1) -> Decision:
        key = f"sg:rl:{limit.name}:{identity}"
        allowed, remaining, retry_ms = await self._script(
            keys=[key], args=[limit.capacity, limit.refill_per_second, cost, limit.ttl_ms]
        )
        return Decision(
            allowed=bool(allowed),
            remaining=float(remaining),
            retry_after_seconds=max(1, math.ceil(int(retry_ms) / 1000)) if not allowed else 0,
        )
