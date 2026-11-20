"""JSON logging for the gateway's own loggers.

Every line is a single JSON object (easy to ship to a SIEM). Only the fields we put
in log calls are written; request bodies and headers are never logged, so passwords,
tokens, keys and DPoP proofs cannot leak into logs.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        message = record.getMessage()
        payload: dict[str, object] = {
            "time": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname.lower(),
            "logger": record.name,
        }
        if record.name == "sentinelgate.security":
            payload["event"] = json.loads(message)  # already a redacted SecurityEvent
        else:
            payload["message"] = message
        if record.exc_info and record.exc_info[0] is not None:
            payload["error"] = record.exc_info[0].__name__
        return json.dumps(payload, separators=(",", ":"))


def configure_logging(level: int = logging.INFO) -> None:
    logger = logging.getLogger("sentinelgate")
    if any(getattr(h, "_sentinelgate", False) for h in logger.handlers):
        return
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    handler._sentinelgate = True  # type: ignore[attr-defined]
    logger.addHandler(handler)
    logger.setLevel(level)
