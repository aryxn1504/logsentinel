"""Incident replay benchmark comparing static_threshold, zscore_baseline, and isolation_forest_hybrid."""

from __future__ import annotations

import time
from typing import Any

from .detector import HybridAnomalyDetector
from .features import WindowFeatures, extract_window_features
from .simulator import IncidentType, generate_healthy_logs, generate_incident_logs
from .templates import TemplateTracker


def _annotate(tracker: TemplateTracker, raw_logs: list[dict]) -> list[dict]:
    enriched = []
    for l in raw_logs:
        tid, tpl, is_rare, freq = tracker.observe(str(l.get("message", "")))
        enriched.append({**l, "template_id": tid, "template": tpl, "is_rare_template": is_rare, "template_freq": freq})
    return enriched


def _metrics(name: str, tp: int, fp: int, fn: int, tn: int, total_ms: float, n: int) -> dict[str, Any]:
    prec = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
    far = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    return {
        "detector": name,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(prec, 3),
        "recall": round(rec, 3),
        "f1": round(f1, 3),
        "false_alarm_rate": round(far, 3),
        "avg_latency_ms": round(total_ms / max(n, 1), 2),
    }


def run_incident_benchmark(n_train: int = 24, n_healthy_eval: int = 24, n_per_incident: int = 4) -> dict[str, Any]:
    tracker = TemplateTracker(rare_threshold=3)
    train_windows: list[WindowFeatures] = []
    for i in range(n_train):
        enriched = _annotate(tracker, generate_healthy_logs(25, seed=100 + i))
        train_windows.append(extract_window_features(f"train_{i}", enriched))

    detector = HybridAnomalyDetector()
    detector.fit_baseline(train_windows)

    eval_cases: list[tuple[WindowFeatures, int, str]] = []
    for i in range(n_healthy_eval):
        enriched = _annotate(tracker, generate_healthy_logs(25, seed=500 + i))
        eval_cases.append((extract_window_features(f"ok_{i}", enriched), 0, "healthy"))

    incidents: list[IncidentType] = ["latency_spike", "error_storm", "crash_loop", "auth_burst", "subtle_degradation"]
    for idx_t, inc in enumerate(incidents):
        for j in range(n_per_incident):
            enriched = _annotate(tracker, generate_incident_logs(inc, 25, seed=900 + idx_t * 20 + j))
            eval_cases.append((extract_window_features(f"{inc}_{j}", enriched), 1, inc))

    tallies = {
        "static_threshold": [0, 0, 0, 0, 0.0],
        "zscore_baseline": [0, 0, 0, 0, 0.0],
        "isolation_forest_hybrid": [0, 0, 0, 0, 0.0],
    }

    for wf, y_true, _label in eval_cases:
        for name, fn in (
            ("static_threshold", detector.score_static_threshold),
            ("zscore_baseline", detector.score_zscore),
            ("isolation_forest_hybrid", detector.score_hybrid),
        ):
            t0 = time.perf_counter()
            v = fn(wf)
            ms = (time.perf_counter() - t0) * 1000.0
            y_pred = 1 if v.is_anomaly else 0
            b = tallies[name]
            if y_true == 1 and y_pred == 1:
                b[0] += 1
            elif y_true == 0 and y_pred == 1:
                b[1] += 1
            elif y_true == 1 and y_pred == 0:
                b[2] += 1
            else:
                b[3] += 1
            b[4] += ms

    total = len(eval_cases)
    results = [_metrics(name, b[0], b[1], b[2], b[3], b[4], total) for name, b in tallies.items()]
    best = max(results, key=lambda m: (m["f1"], m["precision"], -m["false_alarm_rate"]))
    return {
        "train_windows": n_train,
        "eval_windows": total,
        "incidents": len(incidents) * n_per_incident,
        "healthy": n_healthy_eval,
        "best_detector": best["detector"],
        "detectors": results,
    }
