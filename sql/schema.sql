-- TimescaleDB / PostgreSQL 16 schema for LogSentinel

CREATE EXTENSION IF NOT EXISTS timescaledb;

CREATE TABLE IF NOT EXISTS log_windows (
  window_id TEXT NOT NULL,
  ts TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  service TEXT NOT NULL,
  log_count INTEGER NOT NULL,
  error_rate DOUBLE PRECISION NOT NULL,
  status_5xx_rate DOUBLE PRECISION NOT NULL,
  latency_p50 DOUBLE PRECISION NOT NULL,
  latency_p95 DOUBLE PRECISION NOT NULL,
  latency_p99 DOUBLE PRECISION NOT NULL,
  rare_template_ratio DOUBLE PRECISION NOT NULL,
  auth_fail_rate DOUBLE PRECISION NOT NULL,
  anomaly_score DOUBLE PRECISION NOT NULL,
  is_anomaly BOOLEAN NOT NULL,
  anomaly_type TEXT NOT NULL,
  severity TEXT NOT NULL,
  reasons_json JSONB NOT NULL,
  PRIMARY KEY (window_id, ts)
);

SELECT create_hypertable('log_windows', 'ts', if_not_exists => TRUE);

CREATE TABLE IF NOT EXISTS anomaly_alerts (
  alert_id TEXT PRIMARY KEY,
  window_id TEXT NOT NULL,
  service TEXT NOT NULL,
  severity TEXT NOT NULL,
  anomaly_type TEXT NOT NULL,
  anomaly_score DOUBLE PRECISION NOT NULL,
  reasons_json JSONB NOT NULL,
  sample_error TEXT,
  channel TEXT NOT NULL,
  acknowledged BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_alerts_service ON anomaly_alerts(service, created_at DESC);
