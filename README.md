# LogSentinel — Real-Time Log Anomaly Detection

An event-driven **Python + FastAPI + scikit-learn** observability system that ingests structured logs (over **Redis Streams** or an in-process ring-buffer fallback), mines normalized log templates (Drain-style masking), extracts sliding-window reliability features, detects anomalies online using **`IsolationForest` + rolling z-scores**, explains probable root causes, and dispatches **cooldown-deduplicated Slack/Webhook alerts**.

## Architecture

```text
Structured Logs (REST /api/logs/ingest | /api/logs/batch | Chaos Simulator)
   └─▶ Stream Bus (Redis Streams XADD OR in-process ring buffer)
          └─▶ Drain-Style Template Miner (masks UUID / IP / HEX / ID / PATH / NUM → tracks rare templates)
                 └─▶ Sliding-Window Feature Extractor (25 logs/window):
                       error_rate · status_5xx_rate · latency p50/p95/p99 ·
                       unique_template_ratio · rare_template_ratio · auth_fail_rate
                        └─▶ Hybrid Detector: IsolationForest (120 trees) + Z-Score + Rare-Template Boost
                               └─▶ Root-Cause Explainer + Cooldown Alert Dispatcher (Slack / Webhook / dry-run)
                                      └─▶ SQLite local store (TimescaleDB hypertable schema in sql/schema.sql)
```

## Measured Incident Replay Benchmark

Evaluated on 24 healthy warmup windows + **44 unseen eval windows** (24 healthy + 20 incidents across `latency_spike`, `error_storm`, `crash_loop`, `auth_burst`, and `subtle_degradation`) via `python scripts/run_benchmark.py`:

| Detector | TP | FP | FN | TN | Precision | Recall | F1 | FAR | Avg Latency |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `static_threshold` | 18 | 0 | 2 | 24 | 100.0% | 90.0% | 0.947 | 0.0% | 0.01 ms |
| `zscore_baseline` | 20 | 3 | 0 | 21 | 87.0% | 100.0% | 0.930 | 12.5% | 0.03 ms |
| `isolation_forest_hybrid` ★ | **20** | **1** | **0** | **23** | **95.2%** | **100.0%** | **0.976** | **4.2%** | 9.03 ms |

### Key Takeaway
- Static rules missed **2 subtle multivariate degradations** (`90.0%` recall).
- Rolling z-scores caught everything but triggered **3 false alarms** (`12.5%` FAR) on normal jitter.
- **`isolation_forest_hybrid`** caught **100% of incidents (`20/20`)** with only **1 false alarm (`4.2%` FAR)** — delivering the best **F1 (`0.976`)** at `~9 ms` CPU inference per window.

## API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/` | Pure-black live SRE dashboard with p95/anomaly canvas chart & chaos controls |
| `GET` | `/health` | Stream backend, fitted status, baseline window count, template count |
| `POST` | `/api/logs/ingest` | Ingest a single structured log event |
| `POST` | `/api/logs/batch` | Ingest a batch of structured log events |
| `POST` | `/api/simulate/baseline` | Inject one healthy traffic window |
| `POST` | `/api/simulate/incident` | Inject `latency_spike`, `error_storm`, `crash_loop`, `auth_burst`, or `subtle_degradation` |
| `GET` | `/api/windows` | Fetch recent sliding windows + scores |
| `GET` | `/api/alerts` | List fired root-cause alerts |
| `POST` | `/api/alerts/{id}/ack` | Acknowledge an alert |
| `GET` | `/api/templates` | List top & rare mined log templates |
| `POST` | `/api/benchmark/run` | Execute the 44-window incident replay benchmark |

## Run Locally

```bash
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8001
```

Open `http://127.0.0.1:8001/` and click the chaos buttons (`DB Latency Spike`, `5xx Error Storm`, `Rare Crash Loop`, `Auth Brute-Force Burst`, `Subtle Degradation`) to watch anomalies, root causes, and rare templates appear live.

### Run Tests & Benchmark

```bash
pytest -v
python scripts/run_benchmark.py
```

### Run Full Stack with Docker Compose (API + Redis 7 + TimescaleDB)

```bash
docker compose up --build
```

TimescaleDB hypertable schema is loaded automatically from `sql/schema.sql`.
