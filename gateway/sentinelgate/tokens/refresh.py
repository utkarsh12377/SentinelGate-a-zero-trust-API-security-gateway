"""Refresh tokens and login sessions.

- A refresh token is 256 random bits, shown to the client once and stored only as
  a SHA-256 hash.
- Every use rotates it: the old token is marked used and a new one is issued in the
  same family (session).
- Rotation is atomic: `UPDATE ... WHERE used_at IS NULL RETURNING` row-locks the
  token, so of two concurrent requests with the same token exactly one succeeds.
- Reuse of an already-used token means it was stolen (or replayed): the whole
  family is revoked, which logs out both the attacker and the victim.
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from sentinelgate.config import Settings
from sentinelgate.models import AuthSession, RefreshToken, User

REFRESH_COOKIE = "__Secure-sg_refresh"
REFRESH_COOKIE_PATH = "/auth"


class RefreshRejected(Exception):
    def __init__(self, reason: str, session_id: uuid.UUID | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.session_id = session_id


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _now() -> datetime:
    return datetime.now(UTC)


def _new_refresh(
    session: AuthSession, settings: Settings, now: datetime
) -> tuple[RefreshToken, str]:
    token = secrets.token_urlsafe(32)
    expires = min(now + timedelta(seconds=settings.refresh_token_ttl), session.expires_at)
    row = RefreshToken(
        session_id=session.id, token_hash=hash_token(token), created_at=now, expires_at=expires
    )
    return row, token


async def start_session(
    db: AsyncSession,
    settings: Settings,
    user: User,
    *,
    amr: tuple[str, ...],
    ip: str | None,
    user_agent: str | None,
    jkt: str | None,
) -> tuple[AuthSession, str]:
    now = _now()
    session = AuthSession(
        id=uuid.uuid4(),
        user_id=user.id,
        created_at=now,
        last_used_at=now,
        expires_at=now + timedelta(seconds=settings.session_max_age),
        ip=ip,
        user_agent=(user_agent or "")[:200] or None,
        amr=" ".join(amr),
        dpop_jkt=jkt,
    )
    db.add(session)
    row, token = _new_refresh(session, settings, now)
    db.add(row)
    await db.commit()
    return session, token


async def rotate(
    db: AsyncSession, settings: Settings, presented: str, *, jkt: str | None
) -> tuple[AuthSession, User, str]:
    """Exchange a refresh token for a new one. Raises RefreshRejected."""
    now = _now()
    token_hash = hash_token(presented)
    claimed = (
        await db.execute(
            update(RefreshToken)
            .where(
                RefreshToken.token_hash == token_hash,
                RefreshToken.used_at.is_(None),
                RefreshToken.expires_at > now,
            )
            .values(used_at=now)
            .returning(RefreshToken.session_id)
        )
    ).first()

    if claimed is None:
        existing = await db.scalar(
            select(RefreshToken).where(RefreshToken.token_hash == token_hash)
        )
        if existing is None:
            await db.rollback()
            raise RefreshRejected("invalid")
        if existing.used_at is not None:
            session_id = existing.session_id
            await _revoke(db, [session_id], "refresh_reuse", now)
            await db.commit()
            raise RefreshRejected("reused", session_id)
        await db.rollback()
        raise RefreshRejected("expired", existing.session_id)

    session = await db.get(AuthSession, claimed.session_id, with_for_update=True)
    if session is None or session.revoked_at is not None or session.expires_at <= now:
        await db.commit()  # keep the token marked as used
        raise RefreshRejected("session_ended", claimed.session_id)
    if session.dpop_jkt is not None and session.dpop_jkt != jkt:
        # Right token, wrong key: someone else is holding this refresh token.
        await _revoke(db, [session.id], "dpop_key_mismatch", now)
        await db.commit()
        raise RefreshRejected("key_mismatch", session.id)
    user = await db.get(User, session.user_id)
    if user is None or not user.is_active:
        await _revoke(db, [session.id], "user_disabled", now)
        await db.commit()
        raise RefreshRejected("session_ended", session.id)

    row, token = _new_refresh(session, settings, now)
    db.add(row)
    session.last_used_at = now
    await db.commit()
    return session, user, token


async def _revoke(
    db: AsyncSession, session_ids: list[uuid.UUID], reason: str, now: datetime
) -> list[uuid.UUID]:
    result = await db.execute(
        update(AuthSession)
        .where(AuthSession.id.in_(session_ids), AuthSession.revoked_at.is_(None))
        .values(revoked_at=now, revoked_reason=reason)
        .returning(AuthSession.id)
    )
    return list(result.scalars())


async def revoke_session(db: AsyncSession, session_id: uuid.UUID, reason: str) -> bool:
    revoked = await _revoke(db, [session_id], reason, _now())
    await db.commit()
    return bool(revoked)


async def revoke_user_sessions(
    db: AsyncSession, user_id: uuid.UUID, reason: str
) -> list[uuid.UUID]:
    ids = list(
        await db.scalars(
            select(AuthSession.id).where(
                AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None)
            )
        )
    )
    revoked = await _revoke(db, ids, reason, _now()) if ids else []
    await db.commit()
    return revoked


async def active_sessions(db: AsyncSession, user_id: uuid.UUID) -> list[AuthSession]:
    return list(
        await db.scalars(
            select(AuthSession)
            .where(
                AuthSession.user_id == user_id,
                AuthSession.revoked_at.is_(None),
                AuthSession.expires_at > _now(),
            )
            .order_by(AuthSession.last_used_at.desc())
        )
    )
