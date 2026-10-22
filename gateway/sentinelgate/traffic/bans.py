"""Temporary IP bans with escalation, and honeypot paths that trigger them.

Honeypots are URLs no legitimate client of this API would ever request (/.env,
/wp-login.php, ...). Scanners and attackers probe them constantly, so a hit is a
high-confidence signal. Each strike doubles the ban (base, 2x, 4x, ...) up to a
cap; strikes are forgotten after a day. Bans always expire: no permanent lockout.
"""

from __future__ import annotations

from dataclasses import dataclass

from redis.asyncio import Redis

STRIKE_MEMORY_SECONDS = 24 * 3600

_HONEYPOT_EXACT = frozenset(
    {
        "/.env",
        "/.env.local",
        "/.env.production",
        "/.htpasswd",
        "/.ds_store",
        "/.aws/credentials",
        "/wp-login.php",
        "/xmlrpc.php",
        "/admin.php",
        "/config.php",
        "/phpinfo.php",
        "/server-status",
        "/actuator/env",
        "/backup.zip",
        "/db.sql",
    }
)
_HONEYPOT_PREFIXES = ("/.git/", "/wp-admin", "/phpmyadmin", "/cgi-bin/")


def is_honeypot(path: str) -> bool:
    lowered = path.lower()
    return lowered.rstrip("/") in _HONEYPOT_EXACT or lowered.startswith(_HONEYPOT_PREFIXES)


@dataclass(frozen=True)
class Ban:
    ip: str
    seconds_left: int
    reason: str


class BanList:
    def __init__(self, redis: Redis, base_seconds: int, max_seconds: int) -> None:
        self._redis = redis
        self._base = base_seconds
        self._max = max_seconds

    @staticmethod
    def _ban_key(ip: str) -> str:
        return f"sg:ban:{ip}"

    @staticmethod
    def _strike_key(ip: str) -> str:
        return f"sg:strikes:{ip}"

    async def seconds_left(self, ip: str) -> int:
        ttl = await self._redis.ttl(self._ban_key(ip))
        return max(0, int(ttl))

    async def strike(self, ip: str, reason: str) -> int:
        """Record a strike and (re)ban the IP. Returns the ban length in seconds."""
        async with self._redis.pipeline(transaction=True) as pipe:
            pipe.incr(self._strike_key(ip))
            pipe.expire(self._strike_key(ip), STRIKE_MEMORY_SECONDS)
            strikes, _ = await pipe.execute()
        seconds = min(self._base * 2 ** (int(strikes) - 1), self._max)
        await self._redis.set(self._ban_key(ip), reason.encode(), ex=seconds)
        return seconds

    async def lift(self, ip: str) -> bool:
        return bool(await self._redis.delete(self._ban_key(ip), self._strike_key(ip)))

    async def active(self, limit: int = 200) -> list[Ban]:
        bans: list[Ban] = []
        async for key in self._redis.scan_iter(match="sg:ban:*", count=200):
            ip = key.decode().removeprefix("sg:ban:")
            async with self._redis.pipeline(transaction=False) as pipe:
                pipe.ttl(key)
                pipe.get(key)
                ttl, reason = await pipe.execute()
            if ttl > 0:
                bans.append(Ban(ip, int(ttl), (reason or b"").decode()))
            if len(bans) >= limit:
                break
        return sorted(bans, key=lambda b: -b.seconds_left)
