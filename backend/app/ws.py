"""Real-time WebSocket broadcast manager for telemetry & incident events."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Dict, Set

from fastapi import WebSocket

logger = logging.getLogger("edgesentinel.ws")


class TelemetryBroadcaster:
    def __init__(self) -> None:
        self._connections: Set[WebSocket] = set()
        self._lock = asyncio.Lock()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        async with self._lock:
            self._connections.add(ws)

    async def disconnect(self, ws: WebSocket) -> None:
        async with self._lock:
            self._connections.discard(ws)

    async def broadcast(self, message_type: str, payload: Dict[str, Any]) -> None:
        message = json.dumps({"type": message_type, "data": payload}, default=str)
        async with self._lock:
            clients = list(self._connections)
        stale: list[WebSocket] = []
        for ws in clients:
            try:
                await ws.send_text(message)
            except Exception:
                stale.append(ws)
        if stale:
            async with self._lock:
                for ws in stale:
                    self._connections.discard(ws)

    @property
    def active_count(self) -> int:
        return len(self._connections)


broadcaster = TelemetryBroadcaster()
