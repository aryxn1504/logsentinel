"""SQLite persistence for sliding windows, alerts, and acknowledgements (TimescaleDB schema in sql/schema.sql)."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import DB_PATH


class SentinelStore:
    def __init__(self, db_path: Path = DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS windows (
                    window_id TEXT PRIMARY KEY,
                    service TEXT NOT NULL,
                    log_count INTEGER NOT NULL,
                    error_rate REAL NOT NULL,
                    latency_p95 REAL NOT NULL,
                    latency_p99 REAL NOT NULL,
                    rare_template_ratio REAL NOT NULL,
                    auth_fail_rate REAL NOT NULL,
                    anomaly_score REAL NOT NULL,
                    is_anomaly INTEGER NOT NULL,
                    anomaly_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    reasons_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    window_id TEXT NOT NULL,
                    service TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    anomaly_type TEXT NOT NULL,
                    anomaly_score REAL NOT NULL,
                    reasons_json TEXT NOT NULL,
                    sample_error TEXT,
                    channel TEXT NOT NULL,
                    acknowledged INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );
                """
            )

    def save_window(self, wf: dict[str, Any], verdict: dict[str, Any]) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO windows
                (window_id, service, log_count, error_rate, latency_p95, latency_p99, rare_template_ratio,
                 auth_fail_rate, anomaly_score, is_anomaly, anomaly_type, severity, reasons_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    wf["window_id"], wf["service"], wf["log_count"], wf["error_rate"],
                    wf["latency_p95"], wf["latency_p99"], wf["rare_template_ratio"],
                    wf["auth_fail_rate"], verdict["anomaly_score"], int(verdict["is_anomaly"]),
                    verdict["anomaly_type"], verdict["severity"], json.dumps(verdict["top_reasons"]), now,
                ),
            )

    def save_alert(self, alert: dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO alerts
                (alert_id, window_id, service, severity, anomaly_type, anomaly_score, reasons_json, sample_error, channel, acknowledged, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    alert["alert_id"], alert["window_id"], alert["service"], alert["severity"],
                    alert["anomaly_type"], alert["anomaly_score"], json.dumps(alert["reasons"]),
                    alert.get("sample_error"), alert["channel"], alert["created_at"],
                ),
            )

    def list_windows(self, limit: int = 40) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM windows ORDER BY rowid DESC LIMIT ?", (limit,)
            ).fetchall()
        return [
            {
                **dict(r),
                "is_anomaly": bool(r["is_anomaly"]),
                "reasons": json.loads(r["reasons_json"]),
            }
            for r in reversed(rows)
        ]

    def list_alerts(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM alerts ORDER BY rowid DESC LIMIT ?", (limit,)
            ).fetchall()
        return [
            {
                **dict(r),
                "acknowledged": bool(r["acknowledged"]),
                "reasons": json.loads(r["reasons_json"]),
            }
            for r in rows
        ]

    def ack_alert(self, alert_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("UPDATE alerts SET acknowledged = 1 WHERE alert_id = ?", (alert_id,))
            return cur.rowcount > 0

    def reset(self) -> None:
        with self._connect() as conn:
            conn.executescript("DELETE FROM alerts; DELETE FROM windows;")
