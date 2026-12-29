import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("LOGSENTINEL_DATA_DIR", BASE_DIR / "data"))
DB_PATH = Path(os.getenv("LOGSENTINEL_DB_PATH", DATA_DIR / "logsentinel.db"))
FRONTEND_PATH = BASE_DIR / "frontend" / "index.html"

REDIS_URL = os.getenv("REDIS_URL", "").strip()
REDIS_STREAM_KEY = os.getenv("REDIS_STREAM_KEY", "logsentinel:events")
SLACK_WEBHOOK_URL = os.getenv("SLACK_WEBHOOK_URL", "").strip()
GENERIC_WEBHOOK_URL = os.getenv("ALERT_WEBHOOK_URL", "").strip()

WINDOW_SIZE_LOGS = int(os.getenv("LOGSENTINEL_WINDOW_SIZE", "25"))
ALERT_COOLDOWN_SEC = int(os.getenv("LOGSENTINEL_ALERT_COOLDOWN", "20"))
ANOMALY_THRESHOLD = float(os.getenv("LOGSENTINEL_ANOMALY_THRESHOLD", "0.66"))
