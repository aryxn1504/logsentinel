"""Unsupervised ML anomaly detection: Isolation Forest + Rolling Z-Score + Root-Cause Explainer."""

from __future__ import annotations

from dataclasses import dataclass, asdict

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from .config import ANOMALY_THRESHOLD
from .features import FEATURE_NAMES, WindowFeatures


@dataclass
class DetectionVerdict:
    detector: str
    is_anomaly: bool
    anomaly_score: float       # normalized [0..1]
    isolation_score: float     # raw IF mapped [0..1]
    zscore_max: float
    severity: str              # "normal" | "low" | "medium" | "high" | "critical"
    anomaly_type: str          # "none" | "latency_spike" | "error_storm" | "rare_crash_loop" | "auth_burst" | "multivariate"
    top_reasons: list[str]

    def to_dict(self) -> dict:
        return asdict(self)


def _classify_severity(score: float, is_anomaly: bool) -> str:
    if not is_anomaly:
        return "normal"
    if score >= 0.85:
        return "critical"
    if score >= 0.72:
        return "high"
    if score >= 0.62:
        return "medium"
    return "low"


def _classify_root_cause(wf: WindowFeatures, z_map: dict[str, float]) -> tuple[str, list[str]]:
    reasons: list[str] = []
    if wf.latency_p95 > 250 or z_map.get("latency_p95", 0) >= 3.0 or z_map.get("latency_p99", 0) >= 3.0:
        reasons.append(f"p95 latency jumped to {wf.latency_p95:.1f} ms (p99: {wf.latency_p99:.1f} ms)")
    if wf.error_rate >= 0.12 or wf.status_5xx_count >= 3 or z_map.get("error_rate", 0) >= 3.0:
        reasons.append(f"Error rate spiked to {wf.error_rate * 100:.1f}% ({wf.status_5xx_count} HTTP 5xx)")
    if wf.auth_fail_rate >= 0.25 or z_map.get("auth_fail_rate", 0) >= 3.5:
        reasons.append(f"Auth failures reached {wf.auth_fail_rate * 100:.1f}% of window")
    if wf.rare_template_ratio >= 0.16 or z_map.get("rare_template_ratio", 0) >= 3.0:
        tpl_note = f": '{wf.rare_template_sample}'" if wf.rare_template_sample else ""
        reasons.append(f"Novel/rare log templates hit {wf.rare_template_ratio * 100:.1f}%{tpl_note}")

    if wf.auth_fail_rate >= 0.28:
        a_type = "auth_burst"
    elif wf.rare_template_ratio >= 0.24 and wf.error_rate >= 0.12:
        a_type = "rare_crash_loop"
    elif wf.error_rate >= 0.15 or wf.status_5xx_rate >= 0.15:
        a_type = "error_storm"
    elif wf.latency_p95 >= 320 or z_map.get("latency_p95", 0) >= 3.5:
        a_type = "latency_spike"
    elif reasons:
        a_type = "multivariate"
    else:
        a_type = "none"

    if not reasons:
        reasons.append("Within learned baseline distribution")
    return a_type, reasons


class HybridAnomalyDetector:
    """Combines scikit-learn IsolationForest with baseline z-scores and rare-template signals."""

    def __init__(self, threshold: float = ANOMALY_THRESHOLD) -> None:
        self.threshold = threshold
        self.scaler = StandardScaler()
        self.model = IsolationForest(
            n_estimators=120,
            contamination=0.04,
            random_state=42,
        )
        self.baseline_mean: np.ndarray | None = None
        self.baseline_std: np.ndarray | None = None
        self.fitted: bool = False
        self.baseline_window_count: int = 0

    def fit_baseline(self, windows: list[WindowFeatures]) -> None:
        if len(windows) < 6:
            return
        X = np.vstack([w.to_vector() for w in windows])
        self.baseline_mean = X.mean(axis=0)
        # Floor std so constant healthy features don't explode z-scores on minor jitter
        floors = np.array([0.04, 0.03, 18.0, 28.0, 40.0, 0.08, 0.06, 0.05], dtype=np.float32)
        self.baseline_std = np.maximum(X.std(axis=0), floors)
        X_scaled = self.scaler.fit_transform(X)
        self.model.fit(X_scaled)
        self.fitted = True
        self.baseline_window_count = len(windows)

    def _compute_zscores(self, vec: np.ndarray) -> tuple[dict[str, float], float]:
        if self.baseline_mean is None or self.baseline_std is None:
            return {n: 0.0 for n in FEATURE_NAMES}, 0.0
        zs = (vec - self.baseline_mean) / self.baseline_std
        z_map = {name: round(float(max(0.0, z)), 2) for name, z in zip(FEATURE_NAMES, zs)}
        return z_map, float(max(z_map.values(), default=0.0))

    def score_static_threshold(self, wf: WindowFeatures) -> DetectionVerdict:
        hit = wf.error_rate >= 0.15 or wf.latency_p95 >= 400 or wf.auth_fail_rate >= 0.45
        score = 0.8 if hit else 0.15
        a_type, reasons = _classify_root_cause(wf, {})
        return DetectionVerdict(
            detector="static_threshold",
            is_anomaly=hit,
            anomaly_score=score,
            isolation_score=0.0,
            zscore_max=0.0,
            severity=_classify_severity(score, hit),
            anomaly_type=a_type if hit else "none",
            top_reasons=reasons if hit else ["Below static threshold"],
        )

    def score_zscore(self, wf: WindowFeatures) -> DetectionVerdict:
        z_map, z_max = self._compute_zscores(wf.to_vector())
        hit = z_max >= 3.2
        score = float(min(1.0, z_max / 6.0))
        a_type, reasons = _classify_root_cause(wf, z_map)
        return DetectionVerdict(
            detector="zscore_baseline",
            is_anomaly=hit,
            anomaly_score=round(score, 4),
            isolation_score=0.0,
            zscore_max=round(z_max, 2),
            severity=_classify_severity(score, hit),
            anomaly_type=a_type if hit else "none",
            top_reasons=reasons if hit else ["All z-scores < 3.2"],
        )

    def score_hybrid(self, wf: WindowFeatures) -> DetectionVerdict:
        vec = wf.to_vector()
        z_map, z_max = self._compute_zscores(vec)

        if self.fitted:
            X_scaled = self.scaler.transform(vec.reshape(1, -1))
            # decision_function > 0 = normal, < 0 = outlier (roughly in [-0.35, +0.20])
            raw_df = float(self.model.decision_function(X_scaled)[0])
            iso_norm = float(np.clip((0.12 - raw_df) / 0.34, 0.0, 1.0))
        else:
            iso_norm = 0.0

        z_norm = float(np.clip(z_max / 5.5, 0.0, 1.0))
        rare_boost = float(np.clip(wf.rare_template_ratio * 1.4, 0.0, 1.0))

        combined = 0.45 * iso_norm + 0.40 * z_norm + 0.15 * rare_boost
        is_anomaly = combined >= self.threshold or (z_max >= 4.8) or (wf.error_rate >= 0.20 and wf.status_5xx_count >= 4)

        a_type, reasons = _classify_root_cause(wf, z_map)
        if not is_anomaly:
            a_type = "none"
            reasons = ["Within learned Isolation Forest & z-score baseline"]

        return DetectionVerdict(
            detector="isolation_forest_hybrid",
            is_anomaly=is_anomaly,
            anomaly_score=round(float(combined), 4),
            isolation_score=round(iso_norm, 4),
            zscore_max=round(z_max, 2),
            severity=_classify_severity(combined, is_anomaly),
            anomaly_type=a_type,
            top_reasons=reasons,
        )
