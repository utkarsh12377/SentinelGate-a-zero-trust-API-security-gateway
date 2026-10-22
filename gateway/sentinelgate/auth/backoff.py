"""Temporary login backoff after failed attempts (brute-force protection).

Two counters, both in Redis with a sliding expiry:
  - per (IP, username): after `threshold` failures, wait 1s, 2s, 4s ... up to a cap
  - per username across all IPs: a higher threshold, against distributed guessing
Locks are always temporary (capped), so an attacker can slow a victim's login but
never lock the account permanently. Usernames are hashed in key names, and unknown
usernames are treated exactly like real ones, so the backoff reveals nothing.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from redis.asyncio import Redis

from sentinelgate.config import Settings


@dataclass(frozen=True)
class FailureOutcome:
    lock_seconds: int
    newly_suspicious: bool


def _id(username: str) -> str:
    return hashlib.sha256(username.strip().lower().encode()).hexdigest()[:32]


class LoginBackoff:
    def __init__(self, redis: Redis, settings: Settings) -> None:
        self._redis = redis
        self._threshold = settings.login_backoff_threshold
        self._user_threshold = settings.login_backoff_user_threshold
        self._max = settings.login_backoff_max
        self._window = settings.login_failure_window

    def _keys(self, ip: str, username: str) -> tuple[str, str, str, str]:
        user = _id(username)
        return (
            f"sg:lf:ipuser:{ip}:{user}",
            f"sg:lf:user:{user}",
            f"sg:lock:ipuser:{ip}:{user}",
            f"sg:lock:user:{user}",
        )

    def _delay(self, failures: int, threshold: int) -> int:
        return 0 if failures < threshold else min(2 ** (failures - threshold), self._max)

    async def wait_seconds(self, ip: str, username: str) -> int:
        _, _, lock_ipuser, lock_user = self._keys(ip, username)
        async with self._redis.pipeline(transaction=False) as pipe:
            pipe.ttl(lock_ipuser)
            pipe.ttl(lock_user)
            ttls = await pipe.execute()
        return max(0, *(int(t) for t in ttls))

    async def record_failure(self, ip: str, username: str) -> FailureOutcome:
        fail_ipuser, fail_user, lock_ipuser, lock_user = self._keys(ip, username)
        async with self._redis.pipeline(transaction=True) as pipe:
            pipe.incr(fail_ipuser)
            pipe.expire(fail_ipuser, self._window)
            pipe.incr(fail_user)
            pipe.expire(fail_user, self._window)
            n_ipuser, _, n_user, _ = await pipe.execute()
        delay_ipuser = self._delay(int(n_ipuser), self._threshold)
        delay_user = self._delay(int(n_user), self._user_threshold)
        async with self._redis.pipeline(transaction=True) as pipe:
            if delay_ipuser:
                pipe.set(lock_ipuser, b"1", ex=delay_ipuser)
            if delay_user:
                pipe.set(lock_user, b"1", ex=delay_user)
            await pipe.execute()
        return FailureOutcome(
            lock_seconds=max(delay_ipuser, delay_user),
            newly_suspicious=int(n_ipuser) == self._threshold
            or int(n_user) == self._user_threshold,
        )

    async def record_success(self, ip: str, username: str) -> None:
        fail_ipuser, _, lock_ipuser, _ = self._keys(ip, username)
        await self._redis.delete(fail_ipuser, lock_ipuser)
