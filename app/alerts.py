"""Webhook/Slack alert dispatcher with per-(service, anomaly_type) cooldown deduplication."""

from __future__ import annotations

import time
from typing import Any

from .config import ALERT_COOLDOWN_SEC, GENERIC_WEBHOOK_URL, SLACK_WEBHOOK_URL


class AlertDispatcher:
    def __init__(self, cooldown_sec: int = ALERT_COOLDOWN_SEC) -> None:
        self.cooldown_sec = cooldown_sec
        self._last_sent: dict[str, float] = {}

    def should_fire(self, service: str, anomaly_type: str, now: float | None = None) -> bool:
        t = time.time() if now is None else now
        key = f"{service}::{anomaly_type}"
        prev = self._last_sent.get(key)
        if prev is not None and (t - prev) < self.cooldown_sec:
            return False
        self._last_sent[key] = t
        return True

    def dispatch(self, alert: dict[str, Any]) -> dict[str, Any]:
        target_url = SLACK_WEBHOOK_URL or GENERIC_WEBHOOK_URL
        if not target_url:
            return {"delivered": False, "channel": "dry-run"}

        try:
            import httpx

            payload = (
                {
                    "text": (
                        f"*[LogSentinel · {alert['severity'].upper()}]* `{alert['service']}` — "
                        f"`{alert['anomaly_type']}` (score `{alert['anomaly_score']}`)\n"
                        + "\n".join(f"• {r}" for r in alert.get("reasons", []))
                    )
                }
                if SLACK_WEBHOOK_URL
                else alert
            )
            resp = httpx.post(target_url, json=payload, timeout=5.0)
            return {"delivered": resp.is_success, "channel": "slack" if SLACK_WEBHOOK_URL else "webhook", "status": resp.status_code}
        except Exception as exc:
            return {"delivered": False, "channel": "webhook-error", "error": str(exc)[:120]}
