"""Streaming bus supporting Redis Streams (XADD/XREAD) with an in-process ring-buffer fallback."""

from __future__ import annotations

import json
from collections import deque
from typing import Any

from .config import REDIS_STREAM_KEY, REDIS_URL


class LogStreamBus:
    def __init__(self, redis_url: str = REDIS_URL, stream_key: str = REDIS_STREAM_KEY, maxlen: int = 2000) -> None:
        self.stream_key = stream_key
        self.maxlen = maxlen
        self._buffer: deque[dict[str, Any]] = deque(maxlen=maxlen)
        self._redis = None
        self.backend = "in-process-stream"

        if redis_url:
            try:
                import redis

                client = redis.from_url(redis_url, decode_responses=True, socket_connect_timeout=2)
                client.ping()
                self._redis = client
                self.backend = "redis-streams"
            except Exception:
                self._redis = None
                self.backend = "in-process-stream"

    def publish(self, event: dict[str, Any]) -> None:
        self._buffer.append(event)
        if self._redis is not None:
            try:
                self._redis.xadd(
                    self.stream_key,
                    {"payload": json.dumps(event)},
                    maxlen=self.maxlen,
                    approximate=True,
                )
            except Exception:
                pass

    def recent(self, limit: int = 100) -> list[dict[str, Any]]:
        if limit <= 0:
            return []
        return list(self._buffer)[-limit:]
