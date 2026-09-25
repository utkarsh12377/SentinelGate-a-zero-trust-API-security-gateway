"""The SecurityEvent record and the redaction applied to every event."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

SEVERITIES = ("info", "low", "medium", "high", "critical")
ACTIONS = ("blocked", "detected", "allowed")

# Detail keys that could carry secrets are never stored, whatever the caller passes.
_SENSITIVE_KEY = re.compile(
    r"pass|token|secret|authori[sz]ation|cookie|dpop|proof|jwk|key|otp|assertion", re.I
)
_MAX_DETAIL_KEYS = 20
_MAX_STRING = 200


def redact(detail: dict[str, Any]) -> dict[str, Any]:
    """Drop secret-looking keys, stringify complex values and cap sizes."""
    clean: dict[str, Any] = {}
    for key, value in list(detail.items())[:_MAX_DETAIL_KEYS]:
        if _SENSITIVE_KEY.search(key):
            clean[key] = "[redacted]"
        elif value is None or isinstance(value, bool | int | float):
            clean[key] = value
        else:
            clean[key] = str(value)[:_MAX_STRING]
    return clean


@dataclass(frozen=True)
class SecurityEvent:
    type: str
    severity: str
    action: str
    ip: str | None = None
    method: str | None = None
    path: str | None = None
    user_id: str | None = None
    request_id: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)
    occurred_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"unknown severity {self.severity!r}")
        if self.action not in ACTIONS:
            raise ValueError(f"unknown action {self.action!r}")

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["occurred_at"] = self.occurred_at.isoformat()
        return data
