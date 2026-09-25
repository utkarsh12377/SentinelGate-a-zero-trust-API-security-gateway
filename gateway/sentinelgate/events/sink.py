"""Where security events go.

emit() is synchronous and never blocks the request: events are written as one JSON
line each to the "sentinelgate.security" logger.
"""

from __future__ import annotations

import json
import logging

from sentinelgate.events.model import SecurityEvent

log = logging.getLogger("sentinelgate.security")


class EventSink:
    async def start(self) -> None:
        return None

    async def stop(self) -> None:
        return None

    def emit(self, event: SecurityEvent) -> None:
        log.warning(json.dumps(event.to_dict(), separators=(",", ":")))
