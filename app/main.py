"""FastAPI application for LogSentinel — Real-Time Log Anomaly Detection."""

from __future__ import annotations

import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel, Field

from .alerts import AlertDispatcher
from .config import FRONTEND_PATH, WINDOW_SIZE_LOGS
from .detector import HybridAnomalyDetector
from .eval import run_incident_benchmark
from .features import WindowFeatures, extract_window_features
from .simulator import IncidentType, generate_healthy_logs, generate_incident_logs
from .store import SentinelStore
from .stream import LogStreamBus
from .templates import TemplateTracker

store = SentinelStore()
stream = LogStreamBus()
tracker = TemplateTracker(rare_threshold=3)
detector = HybridAnomalyDetector()
dispatcher = AlertDispatcher()

_pending_logs: list[dict[str, Any]] = []
_baseline_buffer: list[WindowFeatures] = []


def _seed_baseline_if_empty() -> None:
    if detector.fitted:
        return
    store.reset()
    _baseline_buffer.clear()
    for i in range(18):
        logs = generate_healthy_logs(WINDOW_SIZE_LOGS, seed=40 + i)
        _process_batch(logs, allow_alert=False, is_baseline=True)
    detector.fit_baseline(_baseline_buffer)


def _process_batch(raw_logs: list[dict[str, Any]], allow_alert: bool = True, is_baseline: bool = False) -> list[dict[str, Any]]:
    created_windows: list[dict[str, Any]] = []
    for raw in raw_logs:
        msg = str(raw.get("message", ""))
        tid, tpl, is_rare, freq = tracker.observe(msg)
        event = {
            "timestamp": raw.get("timestamp") or datetime.now(timezone.utc).isoformat(),
            "service": str(raw.get("service", "api-gateway")),
            "level": str(raw.get("level", "INFO")).upper(),
            "status_code": int(raw.get("status_code", 200)),
            "latency_ms": float(raw.get("latency_ms", 0.0)),
            "message": msg,
            "template_id": tid,
            "template": tpl,
            "is_rare_template": is_rare,
            "template_freq": freq,
        }
        stream.publish(event)
        _pending_logs.append(event)

        if len(_pending_logs) >= WINDOW_SIZE_LOGS:
            window_logs = list(_pending_logs[:WINDOW_SIZE_LOGS])
            del _pending_logs[:WINDOW_SIZE_LOGS]
            wid = f"win_{uuid.uuid4().hex[:8]}"
            wf = extract_window_features(wid, window_logs)

            if is_baseline:
                _baseline_buffer.append(wf)

            verdict = detector.score_hybrid(wf)
            store.save_window(wf.to_dict(), verdict.to_dict())

            alert_obj = None
            if allow_alert and verdict.is_anomaly and dispatcher.should_fire(wf.service, verdict.anomaly_type):
                alert_payload = {
                    "alert_id": f"alt_{uuid.uuid4().hex[:8]}",
                    "window_id": wid,
                    "service": wf.service,
                    "severity": verdict.severity,
                    "anomaly_type": verdict.anomaly_type,
                    "anomaly_score": verdict.anomaly_score,
                    "reasons": verdict.top_reasons,
                    "sample_error": wf.sample_error or wf.rare_template_sample,
                    "created_at": datetime.now(timezone.utc).isoformat(),
                }
                delivery = dispatcher.dispatch(alert_payload)
                alert_payload["channel"] = delivery["channel"]
                store.save_alert(alert_payload)
                alert_obj = alert_payload

            created_windows.append({"window": wf.to_dict(), "verdict": verdict.to_dict(), "alert": alert_obj})

    return created_windows


@asynccontextmanager
async def lifespan(_: FastAPI):
    _seed_baseline_if_empty()
    yield


app = FastAPI(
    title="LogSentinel — Real-Time Log Anomaly Detection API",
    description="Streaming log anomaly detection combining Drain-style template mining, sliding-window features, Isolation Forest, z-score baselines, and root-cause alerts.",
    version="1.0.0",
    lifespan=lifespan,
)


class LogEvent(BaseModel):
    service: str = Field(default="api-gateway", min_length=1, max_length=64)
    level: str = Field(default="INFO")
    status_code: int = Field(default=200, ge=100, le=599)
    latency_ms: float = Field(default=50.0, ge=0.0)
    message: str = Field(..., min_length=1, max_length=2000)
    timestamp: str | None = None


class IncidentRequest(BaseModel):
    incident_type: IncidentType = "error_storm"
    count: int = Field(default=WINDOW_SIZE_LOGS, ge=10, le=100)


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def serve_ui():
    if FRONTEND_PATH.exists():
        return FileResponse(FRONTEND_PATH)
    return HTMLResponse("<h1>LogSentinel API running. Visit /docs</h1>")


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "stream_backend": stream.backend,
        "model_fitted": detector.fitted,
        "baseline_windows": detector.baseline_window_count,
        "window_size": WINDOW_SIZE_LOGS,
        "templates_tracked": len(tracker.counts),
    }


@app.post("/api/logs/ingest")
def ingest_single(event: LogEvent) -> dict[str, Any]:
    windows = _process_batch([event.model_dump()], allow_alert=True)
    return {"accepted": 1, "pending_in_window": len(_pending_logs), "windows_scored": windows}


@app.post("/api/logs/batch")
def ingest_batch(events: list[LogEvent]) -> dict[str, Any]:
    if not events:
        raise HTTPException(status_code=400, detail="Batch must contain at least one log event.")
    windows = _process_batch([e.model_dump() for e in events], allow_alert=True)
    return {"accepted": len(events), "windows_scored": windows}


@app.post("/api/simulate/baseline")
def simulate_healthy() -> dict[str, Any]:
    logs = generate_healthy_logs(WINDOW_SIZE_LOGS)
    windows = _process_batch(logs, allow_alert=True)
    return {"injected": len(logs), "type": "healthy", "windows_scored": windows}


@app.post("/api/simulate/incident")
def simulate_incident(payload: IncidentRequest) -> dict[str, Any]:
    logs = generate_incident_logs(payload.incident_type, count=payload.count)
    windows = _process_batch(logs, allow_alert=True)
    return {"injected": len(logs), "type": payload.incident_type, "windows_scored": windows}


@app.get("/api/windows")
def get_windows(limit: int = 36) -> dict[str, Any]:
    return {"windows": store.list_windows(limit=min(limit, 100))}


@app.get("/api/alerts")
def get_alerts(limit: int = 30) -> dict[str, Any]:
    return {"alerts": store.list_alerts(limit=min(limit, 100))}


@app.post("/api/alerts/{alert_id}/ack")
def ack_alert(alert_id: str) -> dict[str, Any]:
    if not store.ack_alert(alert_id):
        raise HTTPException(status_code=404, detail="Alert not found.")
    return {"acknowledged": alert_id}


@app.get("/api/templates")
def get_templates(limit: int = 16) -> dict[str, Any]:
    return {"templates": tracker.top_templates(limit=min(limit, 50))}


@app.post("/api/benchmark/run")
def run_benchmark() -> dict[str, Any]:
    return run_incident_benchmark()
