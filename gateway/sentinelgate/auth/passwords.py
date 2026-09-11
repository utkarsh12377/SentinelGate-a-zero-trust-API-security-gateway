"""Argon2id password hashing via argon2-cffi.

Parameters follow the RFC 9106 "low memory" recommendation: Argon2id, 3 passes,
64 MiB of memory, 4 lanes. Hashing runs in worker threads (it is CPU-bound and
would otherwise block the event loop), and a capacity limiter caps how many
hashes run at once so a login flood cannot exhaust memory.
"""

from __future__ import annotations

import anyio
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from argon2.profiles import RFC_9106_LOW_MEMORY


class PasswordService:
    def __init__(self, max_concurrency: int = 4) -> None:
        self._hasher = PasswordHasher.from_parameters(RFC_9106_LOW_MEMORY)
        self._limiter = anyio.CapacityLimiter(max_concurrency)
        self._dummy_hash: str | None = None

    async def hash(self, password: str) -> str:
        return await anyio.to_thread.run_sync(self._hasher.hash, password, limiter=self._limiter)

    async def verify(self, password_hash: str, password: str) -> bool:
        def _verify() -> bool:
            try:
                return self._hasher.verify(password_hash, password)
            except (VerifyMismatchError, VerificationError, InvalidHashError):
                return False

        return await anyio.to_thread.run_sync(_verify, limiter=self._limiter)

    def needs_rehash(self, password_hash: str) -> bool:
        """True when the stored hash uses older/weaker parameters than the current ones."""
        try:
            return self._hasher.check_needs_rehash(password_hash)
        except InvalidHashError:
            return True

    async def warm_up(self) -> None:
        if self._dummy_hash is None:
            self._dummy_hash = await self.hash("sentinelgate-timing-equaliser")

    async def burn(self, password: str) -> None:
        """Do the work of a real verification for an account that does not exist.

        Without this, "unknown user" would answer much faster than "wrong password",
        and response timing would reveal which usernames are registered.
        """
        await self.warm_up()
        await self.verify(self._dummy_hash or "", password)
