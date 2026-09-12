"""Account registration and credential checks."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from sentinelgate.auth.passwords import PasswordService
from sentinelgate.auth.policy import check_password
from sentinelgate.auth.schemas import normalize_username
from sentinelgate.models import Role, User


class WeakPassword(Exception):
    def __init__(self, problems: list[str]) -> None:
        super().__init__("password rejected by policy")
        self.problems = problems


class UsernameTaken(Exception):
    pass


async def register_user(
    session: AsyncSession,
    passwords: PasswordService,
    username: str,
    password: str,
    *,
    role: Role = Role.USER,
) -> User:
    """Create an account. The public API never passes `role`; only the admin CLI does."""
    problems = check_password(password, username)
    if problems:
        raise WeakPassword(problems)
    if await session.scalar(select(User.id).where(User.username == username)) is not None:
        raise UsernameTaken
    user = User(username=username, password_hash=await passwords.hash(password), role=role.value)
    session.add(user)
    try:
        await session.commit()
    except IntegrityError:  # lost a race with a concurrent registration
        await session.rollback()
        raise UsernameTaken from None
    return user


async def authenticate(
    session: AsyncSession, passwords: PasswordService, username: str, password: str
) -> User | None:
    """Return the user for valid credentials, else None.

    Unknown, malformed and disabled accounts cost the same hashing work as a wrong
    password, so timing does not reveal which accounts exist.
    """
    try:
        username = normalize_username(username)
    except ValueError:
        await passwords.burn(password)
        return None
    user = await session.scalar(select(User).where(User.username == username))
    if user is None or not user.is_active:
        await passwords.burn(password)
        return None
    if not await passwords.verify(user.password_hash, password):
        return None
    if passwords.needs_rehash(user.password_hash):
        # Transparent upgrade when hashing parameters are raised in the future.
        user.password_hash = await passwords.hash(password)
        await session.commit()
    return user
