"""Tamper-evident audit chain.

hash(n) = SHA-256( hash(n-1) || canonical_json(event n) ), starting from 64 zeros.

Changing any stored field, deleting a row or reordering rows changes the hashes from
that point on, so `verify_chain` pinpoints the first broken row. The newest hash is
also mirrored to Redis as an anchor, which catches someone deleting the *last* rows
(a pure chain cannot notice a truncated tail). An attacker who controls both the
database and Redis could rebuild everything, so for real deployments the anchor
should also be shipped somewhere append-only (documented as a limitation).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinelgate.models import SecurityEventRow

GENESIS = "0" * 64
ANCHOR_KEY = "sg:audit:head"


def canonical(fields: dict[str, Any]) -> bytes:
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), default=str).encode()


def event_fields(
    *,
    occurred_at: datetime,
    type_: str,
    severity: str,
    action: str,
    ip: str | None,
    method: str | None,
    path: str | None,
    user_id: str | None,
    request_id: str | None,
    detail: dict[str, Any],
) -> dict[str, Any]:
    return {
        "occurred_at": occurred_at.isoformat(),
        "type": type_,
        "severity": severity,
        "action": action,
        "ip": ip,
        "method": method,
        "path": path,
        "user_id": user_id,
        "request_id": request_id,
        "detail": detail,
    }


def row_fields(row: SecurityEventRow) -> dict[str, Any]:
    return event_fields(
        occurred_at=row.occurred_at,
        type_=row.type,
        severity=row.severity,
        action=row.action,
        ip=row.ip,
        method=row.method,
        path=row.path,
        user_id=row.user_id,
        request_id=row.request_id,
        detail=row.detail,
    )


def chain_hash(prev_hash: str, fields: dict[str, Any]) -> str:
    return hashlib.sha256(prev_hash.encode() + canonical(fields)).hexdigest()


@dataclass(frozen=True)
class ChainReport:
    ok: bool
    checked: int
    head_id: int | None
    broken_at_id: int | None = None
    reason: str | None = None


async def verify_chain(
    db: AsyncSession, anchor: tuple[int, str] | None = None, batch: int = 1000
) -> ChainReport:
    prev, last_id, checked = GENESIS, 0, 0
    while True:
        rows = (
            await db.scalars(
                select(SecurityEventRow)
                .where(SecurityEventRow.id > last_id)
                .order_by(SecurityEventRow.id)
                .limit(batch)
            )
        ).all()
        if not rows:
            break
        for row in rows:
            if row.prev_hash != prev:
                return ChainReport(False, checked, last_id or None, row.id, "chain_link_broken")
            if chain_hash(prev, row_fields(row)) != row.hash:
                return ChainReport(False, checked, last_id or None, row.id, "event_modified")
            prev, last_id = row.hash, row.id
            checked += 1
    if anchor is not None:
        anchor_id, anchor_hash = anchor
        if anchor_id > last_id or (anchor_id == last_id and anchor_hash != prev):
            return ChainReport(False, checked, last_id or None, last_id or None, "tail_truncated")
    return ChainReport(True, checked, last_id or None)
