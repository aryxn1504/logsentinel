"""Sliding-window feature extraction for structured application logs."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, asdict

import numpy as np

FEATURE_NAMES = [
    "error_rate",
    "status_5xx_rate",
    "latency_p50",
    "latency_p95",
    "latency_p99",
    "unique_template_ratio",
    "rare_template_ratio",
    "auth_fail_rate",
]


@dataclass
class WindowFeatures:
    window_id: str
    service: str
    log_count: int
    error_rate: float
    status_5xx_rate: float
    status_5xx_count: int
    latency_p50: float
    latency_p95: float
    latency_p99: float
    unique_templates: int
    unique_template_ratio: float
    rare_template_ratio: float
    auth_fail_rate: float
    sample_error: str | None
    rare_template_sample: str | None
    started_at: str
    ended_at: str

    def to_vector(self) -> np.ndarray:
        return np.array(
            [
                self.error_rate,
                self.status_5xx_rate,
                self.latency_p50,
                self.latency_p95,
                self.latency_p99,
                self.unique_template_ratio,
                self.rare_template_ratio,
                self.auth_fail_rate,
            ],
            dtype=np.float32,
        )

    def to_dict(self) -> dict:
        return asdict(self)


def extract_window_features(window_id: str, logs: list[dict]) -> WindowFeatures:
    if not logs:
        raise ValueError("Cannot extract features from an empty log window.")

    n = len(logs)
    svc_counts = Counter(str(l.get("service", "api")) for l in logs)
    dominant_service = svc_counts.most_common(1)[0][0]

    latencies = np.array([float(l.get("latency_ms", 0.0)) for l in logs], dtype=np.float32)
    p50, p95, p99 = [float(x) for x in np.percentile(latencies, [50, 95, 99])]

    error_logs = [
        l for l in logs
        if str(l.get("level", "INFO")).upper() in ("ERROR", "FATAL", "CRITICAL")
        or int(l.get("status_code", 200)) >= 500
    ]
    status_5xx_count = sum(1 for l in logs if int(l.get("status_code", 200)) >= 500)
    auth_fail_count = sum(
        1 for l in logs
        if int(l.get("status_code", 200)) in (401, 403)
        or "unauthorized" in str(l.get("message", "")).lower()
        or "invalid password" in str(l.get("message", "")).lower()
    )

    template_ids = [str(l.get("template_id", "")) for l in logs if l.get("template_id")]
    unique_templates = len(set(template_ids))
    rare_logs = [l for l in logs if l.get("is_rare_template")]

    sample_error = error_logs[0].get("message") if error_logs else None
    rare_sample = rare_logs[0].get("template") if rare_logs else None

    return WindowFeatures(
        window_id=window_id,
        service=dominant_service,
        log_count=n,
        error_rate=round(len(error_logs) / n, 4),
        status_5xx_rate=round(status_5xx_count / n, 4),
        status_5xx_count=status_5xx_count,
        latency_p50=round(p50, 2),
        latency_p95=round(p95, 2),
        latency_p99=round(p99, 2),
        unique_templates=unique_templates,
        unique_template_ratio=round(unique_templates / n, 4),
        rare_template_ratio=round(len(rare_logs) / n, 4),
        auth_fail_rate=round(auth_fail_count / n, 4),
        sample_error=str(sample_error)[:220] if sample_error else None,
        rare_template_sample=str(rare_sample)[:220] if rare_sample else None,
        started_at=str(logs[0].get("timestamp", "")),
        ended_at=str(logs[-1].get("timestamp", "")),
    )
