"""Unit and API integration tests for LogSentinel."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.alerts import AlertDispatcher
from app.detector import HybridAnomalyDetector
from app.eval import run_incident_benchmark
from app.features import extract_window_features
from app.main import app
from app.simulator import generate_healthy_logs, generate_incident_logs
from app.templates import TemplateTracker, mine_template


def test_template_mining_masks_dynamic_tokens():
    t1, tpl1 = mine_template("Timeout calling /api/v1/users/123 from 10.0.1.5 in 420ms")
    t2, tpl2 = mine_template("Timeout calling /api/v1/users/999 from 192.168.0.2 in 15ms")
    assert t1 == t2
    assert "<IP>" in tpl1
    assert "<NUM>" in tpl1
    assert tpl1 == tpl2


def test_rare_template_detection():
    tracker = TemplateTracker(rare_threshold=2)
    for _ in range(4):
        _, _, is_rare, _ = tracker.observe("Healthcheck ok from 10.0.0.1")
    assert is_rare is False
    _, _, rare_crash, _ = tracker.observe("CorruptCheckpointException shard 0xdeadbeef")
    assert rare_crash is True


def test_alert_cooldown_prevents_storms():
    d = AlertDispatcher(cooldown_sec=30)
    assert d.should_fire("billing-api", "latency_spike", now=100.0) is True
    assert d.should_fire("billing-api", "latency_spike", now=110.0) is False
    assert d.should_fire("billing-api", "error_storm", now=110.0) is True
    assert d.should_fire("billing-api", "latency_spike", now=135.0) is True


def test_isolation_forest_catches_incidents():
    tracker = TemplateTracker(rare_threshold=3)
    train_ws = []
    for i in range(18):
        raw = generate_healthy_logs(25, seed=10 + i)
        enriched = []
        for l in raw:
            tid, tpl, rare, _ = tracker.observe(l["message"])
            enriched.append({**l, "template_id": tid, "template": tpl, "is_rare_template": rare})
        train_ws.append(extract_window_features(f"t_{i}", enriched))

    det = HybridAnomalyDetector()
    det.fit_baseline(train_ws)
    assert det.fitted is True

    inc_raw = generate_incident_logs("error_storm", 25, seed=99)
    inc_enriched = []
    for l in inc_raw:
        tid, tpl, rare, _ = tracker.observe(l["message"])
        inc_enriched.append({**l, "template_id": tid, "template": tpl, "is_rare_template": rare})
    verdict = det.score_hybrid(extract_window_features("inc_1", inc_enriched))
    assert verdict.is_anomaly is True
    assert verdict.severity in ("medium", "high", "critical")


def test_benchmark_runs_cleanly():
    res = run_incident_benchmark()
    assert res["eval_windows"] == 44
    hybrid = next(d for d in res["detectors"] if d["detector"] == "isolation_forest_hybrid")
    assert hybrid["recall"] >= 0.9


def test_api_end_to_end():
    with TestClient(app) as client:
        h = client.get("/health")
        assert h.status_code == 200
        assert h.json()["model_fitted"] is True

        inc = client.post("/api/simulate/incident", json={"incident_type": "auth_burst"})
        assert inc.status_code == 200
        scored = inc.json()["windows_scored"][0]
        assert scored["verdict"]["is_anomaly"] is True

        alerts = client.get("/api/alerts")
        assert alerts.status_code == 200
        assert len(alerts.json()["alerts"]) >= 1
        aid = alerts.json()["alerts"][0]["alert_id"]

        ack = client.post(f"/api/alerts/{aid}/ack")
        assert ack.status_code == 200

        b = client.post("/api/benchmark/run")
        assert b.status_code == 200
        assert "best_detector" in b.json()
