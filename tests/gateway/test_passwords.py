"""Unit tests for Argon2id hashing."""

from __future__ import annotations

from argon2 import PasswordHasher, extract_parameters

from sentinelgate.auth.passwords import PasswordService


async def test_hash_uses_argon2id_with_rfc9106_parameters() -> None:
    service = PasswordService()
    hashed = await service.hash("correct-horse-battery-staple")
    params = extract_parameters(hashed)
    assert hashed.startswith("$argon2id$")
    assert (params.time_cost, params.memory_cost, params.parallelism) == (3, 65536, 4)


async def test_hashes_are_salted() -> None:
    service = PasswordService()
    assert await service.hash("same-password-twice") != await service.hash("same-password-twice")


async def test_verify() -> None:
    service = PasswordService()
    hashed = await service.hash("correct-horse-battery-staple")
    assert await service.verify(hashed, "correct-horse-battery-staple")
    assert not await service.verify(hashed, "Correct-horse-battery-staple")


async def test_garbage_hash_never_verifies() -> None:
    service = PasswordService()
    assert not await service.verify("not-a-hash", "anything")
    assert not await service.verify("", "anything")


def test_weaker_hash_needs_rehash() -> None:
    weak = PasswordHasher(time_cost=1, memory_cost=8192, parallelism=1).hash("pw-for-rehash")
    service = PasswordService()
    assert service.needs_rehash(weak)
    assert service.needs_rehash("garbage")


async def test_burn_does_not_raise() -> None:
    await PasswordService().burn("any-password")
