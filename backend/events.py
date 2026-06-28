from __future__ import annotations

import asyncio
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set
from uuid import uuid4


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class ScanEvent:
    type: str
    session_id: str
    timestamp: str = field(default_factory=utc_now)
    data: Dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False)


class EventBus:
    def __init__(self) -> None:
        self._clients: Set[asyncio.Queue] = set()
        self._history: Dict[str, List[ScanEvent]] = {}
        self._lock = asyncio.Lock()

    async def subscribe(self) -> asyncio.Queue:
        queue: asyncio.Queue = asyncio.Queue(maxsize=512)
        self._clients.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue) -> None:
        self._clients.discard(queue)

    async def publish(self, event: ScanEvent) -> None:
        async with self._lock:
            self._history.setdefault(event.session_id, []).append(event)

        dead: List[asyncio.Queue] = []
        for client in self._clients:
            try:
                client.put_nowait(event)
            except asyncio.QueueFull:
                dead.append(client)
        for client in dead:
            self._clients.discard(client)

    async def get_history(self, session_id: str) -> List[Dict[str, Any]]:
        async with self._lock:
            return [asdict(e) for e in self._history.get(session_id, [])]

    async def list_sessions(self) -> List[Dict[str, Any]]:
        async with self._lock:
            sessions = []
            for sid, events in self._history.items():
                if not events:
                    continue
                started = next((e for e in events if e.type == "scan_started"), events[0])
                finished = next((e for e in reversed(events) if e.type == "scan_finished"), None)
                vulns = sum(1 for e in events if e.type == "vuln_found")
                urls = sum(1 for e in events if e.type == "url_discovered")
                sessions.append({
                    "id": sid,
                    "target": started.data.get("target", "unknown"),
                    "mode": started.data.get("mode", "demo"),
                    "started_at": started.timestamp,
                    "finished_at": finished.timestamp if finished else None,
                    "status": "finished" if finished else "running",
                    "vuln_count": vulns,
                    "url_count": urls,
                    "event_count": len(events),
                })
            sessions.sort(key=lambda s: s["started_at"], reverse=True)
            return sessions


def new_session_id() -> str:
    return uuid4().hex[:12]