"""Structured security events.

Every blocked attack or suspicious action becomes a SecurityEvent with a fixed shape:
time, type, severity, IP, method, path, action, and a small redacted detail map.
Events never contain passwords, tokens, keys or DPoP proofs.
"""

from __future__ import annotations

from sentinelgate.events.model import SEVERITIES, SecurityEvent, redact
from sentinelgate.events.record import client_ip, record

__all__ = ["SEVERITIES", "SecurityEvent", "client_ip", "record", "redact"]
