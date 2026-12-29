"""Realistic structured log & chaos-incident generator for demos, tests, and ML benchmarking."""

from __future__ import annotations

import random
import uuid
from datetime import datetime, timezone
from typing import Literal

IncidentType = Literal["latency_spike", "error_storm", "crash_loop", "auth_burst", "subtle_degradation"]

SERVICES = ["api-gateway", "auth-service", "billing-api", "search-service"]

HEALTHY_MESSAGES = [
    ("INFO", 200, "GET /api/v1/users/{uid} completed in {lat}ms"),
    ("INFO", 200, "POST /api/v1/search query executed in {lat}ms"),
    ("INFO", 200, "Cache hit for key usr_{uid} from 10.0.1.{oct}"),
    ("INFO", 201, "Order tx_{uid} persisted in {lat}ms"),
    ("INFO", 200, "Healthcheck ok from 10.0.0.{oct}"),
    ("WARN", 404, "Resource /api/v1/items/{uid} not found"),
]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def generate_healthy_logs(count: int = 25, seed: int | None = None, service: str | None = None) -> list[dict]:
    rng = random.Random(seed)
    logs: list[dict] = []
    for _ in range(count):
        lvl, code, tpl = rng.choice(HEALTHY_MESSAGES)
        # Occasional benign 500 or slow request (~2% noise)
        if rng.random() < 0.02:
            lvl, code = "ERROR", 502
            lat = rng.uniform(180, 260)
            msg = f"Transient upstream timeout calling /api/v1/profile/{uuid.uuid4().hex[:6]}"
        else:
            lat = max(12.0, rng.gauss(68.0, 22.0))
            uid = str(uuid.uuid4())
            oct_ = rng.randint(2, 240)
            msg = tpl.format(uid=uid, lat=f"{lat:.1f}", oct=oct_)
        logs.append(
            {
                "timestamp": _now_iso(),
                "service": service or rng.choice(SERVICES),
                "level": lvl,
                "status_code": code,
                "latency_ms": round(lat, 2),
                "message": msg,
            }
        )
    return logs


def generate_incident_logs(
    incident: IncidentType,
    count: int = 25,
    seed: int | None = None,
    service: str | None = None,
) -> list[dict]:
    rng = random.Random(seed)
    target_svc = service or {
        "latency_spike": "billing-api",
        "error_storm": "api-gateway",
        "crash_loop": "search-service",
        "auth_burst": "auth-service",
        "subtle_degradation": "search-service",
    }[incident]

    logs: list[dict] = []
    for i in range(count):
        uid = str(uuid.uuid4())
        oct_ = rng.randint(10, 250)
        if incident == "latency_spike":
            lat = max(290.0, rng.gauss(520.0, 95.0)) if i % 5 != 0 else rng.uniform(120.0, 190.0)
            lvl = "WARN" if lat > 420 else "INFO"
            code = 200
            msg = f"Slow postgres pool wait on /api/v1/invoices/{uid} in {lat:.1f}ms"
        elif incident == "error_storm":
            is_err = rng.random() < 0.52
            lat = rng.uniform(140.0, 380.0) if is_err else rng.uniform(55.0, 110.0)
            lvl = "ERROR" if is_err else "INFO"
            code = rng.choice([500, 502, 503]) if is_err else 200
            msg = (
                f"Upstream gateway failure {code} for tx_{uid} from 10.2.4.{oct_}"
                if is_err
                else f"GET /api/v1/health completed in {lat:.1f}ms"
            )
        elif incident == "crash_loop":
            is_crash = rng.random() < 0.45
            lat = rng.uniform(90.0, 260.0)
            lvl = "FATAL" if is_crash else "INFO"
            code = 500 if is_crash else 200
            unique_exc = rng.choice(
                [
                    f"Unhandled SegFault in vector worker shard_{rng.randint(1,9)} addr 0x{rng.randint(1000,999999):x}",
                    f"OutOfMemoryError allocating index buffer_{rng.randint(10,99)} on pod search-{rng.randint(1,6)}",
                    f"DeadlockDetectedError on lock_table_{rng.randint(100,999)} tx_{uid}",
                    f"CorruptCheckpointException reading segment_{rng.randint(10,999)}.bin",
                ]
            )
            msg = unique_exc if is_crash else f"POST /api/v1/search executed in {lat:.1f}ms"
        elif incident == "subtle_degradation":
            # Sneaks below naive static thresholds (p95 ~260ms, error ~12%) yet shifts multiple distributions
            is_err = rng.random() < 0.12
            lat = max(165.0, rng.gauss(225.0, 28.0))
            lvl = "ERROR" if is_err else "WARN" if lat > 240 else "INFO"
            code = 503 if is_err else 200
            msg = (
                f"Replica read retry exceeded soft budget on /api/v1/search/{uid}"
                if is_err
                else f"Cache miss fallback query in {lat:.1f}ms from 10.0.2.{oct_}"
            )
        else:  # auth_burst
            is_fail = rng.random() < 0.72
            lat = rng.uniform(35.0, 95.0)
            lvl = "WARN" if is_fail else "INFO"
            code = 401 if is_fail else 200
            msg = (
                f"Unauthorized invalid password attempt from 185.220.101.{oct_} for usr_{uid[:8]}"
                if is_fail
                else f"GET /api/v1/session ok in {lat:.1f}ms"
            )

        logs.append(
            {
                "timestamp": _now_iso(),
                "service": target_svc,
                "level": lvl,
                "status_code": code,
                "latency_ms": round(lat, 2),
                "message": msg,
            }
        )
    return logs
