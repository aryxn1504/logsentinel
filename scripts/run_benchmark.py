"""CLI runner for LogSentinel incident replay benchmark."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.eval import run_incident_benchmark


def main() -> None:
    res = run_incident_benchmark()
    print(
        f"LogSentinel Benchmark | train={res['train_windows']} healthy | "
        f"eval={res['eval_windows']} ({res['healthy']} healthy, {res['incidents']} incidents) | "
        f"best={res['best_detector']}\n"
    )
    print("| Detector | TP | FP | FN | TN | Precision | Recall | F1 | FAR | Avg Latency |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for d in res["detectors"]:
        star = " ★" if d["detector"] == res["best_detector"] else ""
        print(
            f"| `{d['detector']}`{star} | {d['tp']} | {d['fp']} | {d['fn']} | {d['tn']} | "
            f"{d['precision']*100:.1f}% | {d['recall']*100:.1f}% | {d['f1']:.3f} | "
            f"{d['false_alarm_rate']*100:.1f}% | {d['avg_latency_ms']:.2f} ms |"
        )


if __name__ == "__main__":
    main()
