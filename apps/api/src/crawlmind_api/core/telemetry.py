"""
Telemetry, Live Logs Event Bus, and Metrics Registry.
"""

import asyncio
from collections import deque
from datetime import UTC, datetime
from typing import Any


class TelemetryEventBus:
    """In-memory pub/sub event bus with ring buffer for WebSockets and polling fallback."""

    def __init__(self, history_limit: int = 200):
        self._subscribers: dict[str, set[asyncio.Queue[dict[str, Any]]]] = {}
        self.recent_events: deque[dict[str, Any]] = deque(maxlen=history_limit)

    def subscribe(self, channel: str) -> asyncio.Queue[dict[str, Any]]:
        if channel not in self._subscribers:
            self._subscribers[channel] = set()
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self._subscribers[channel].add(queue)
        return queue

    def unsubscribe(self, channel: str, queue: asyncio.Queue[dict[str, Any]]) -> None:
        if channel in self._subscribers:
            self._subscribers[channel].discard(queue)
            if not self._subscribers[channel]:
                del self._subscribers[channel]

    async def publish(self, job_id: str, event_type: str, data: dict[str, Any]) -> None:
        message = {
            "job_id": job_id,
            "timestamp": datetime.now(UTC).isoformat(),
            "event_type": event_type,
            "payload": data,
        }
        self.recent_events.append(message)

        for target_channel in (job_id, "all"):
            if target_channel in self._subscribers:
                for queue in list(self._subscribers[target_channel]):
                    await queue.put(message)

    def get_recent(self, job_id: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        events = list(self.recent_events)
        if job_id and job_id != "all":
            events = [e for e in events if e.get("job_id") == job_id]
        return events[-limit:]


telemetry_bus = TelemetryEventBus()


class MetricsRegistry:
    """Tracks runtime operational metrics."""

    def __init__(self) -> None:
        self.crawled_urls_total: int = 0
        self.extracted_documents_total: int = 0
        self.indexed_chunks_total: int = 0
        self.knowledge_triples_total: int = 0
        self.active_jobs_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "crawled_urls_total": self.crawled_urls_total,
            "extracted_documents_total": self.extracted_documents_total,
            "indexed_chunks_total": self.indexed_chunks_total,
            "knowledge_triples_total": self.knowledge_triples_total,
            "active_jobs_count": self.active_jobs_count,
        }


metrics = MetricsRegistry()
