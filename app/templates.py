"""Drain-style log template miner: masks dynamic tokens and tracks rare log templates."""

from __future__ import annotations

import hashlib
import re
from collections import Counter

# Order matters: match prefixed UUIDs/IPs/paths/hex before generic IDs and numbers
MASK_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b(?:(?:req|usr|tx)_)?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "<UUID>"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b"), "<IP>"),
    (re.compile(r"\b0x[0-9a-fA-F]+\b"), "<HEX>"),
    (re.compile(r"\b(?:req|usr|tx)_[a-zA-Z0-9]+\b"), "<ID>"),
    (re.compile(r"/[a-zA-Z0-9_\-./]+"), "<PATH>"),
    (re.compile(r"\b\d+(?:\.\d+)?\s*(?:ms|s|kb|mb|gb)?\b", re.I), "<NUM>"),
]


def mine_template(message: str) -> tuple[str, str]:
    """Return (template_id, normalized_template_text)."""
    tpl = message.strip()
    for pat, token in MASK_PATTERNS:
        tpl = pat.sub(token, tpl)
    tpl = re.sub(r"\s+", " ", tpl)
    tid = "tpl_" + hashlib.sha1(tpl.encode("utf-8", errors="ignore")).hexdigest()[:10]
    return tid, tpl


class TemplateTracker:
    """Tracks template frequencies across the live stream to identify novel/rare signatures."""

    def __init__(self, rare_threshold: int = 3) -> None:
        self.rare_threshold = rare_threshold
        self.counts: Counter[str] = Counter()
        self.texts: dict[str, str] = {}

    def observe(self, message: str) -> tuple[str, str, bool, int]:
        tid, tpl = mine_template(message)
        self.counts[tid] += 1
        self.texts[tid] = tpl
        freq = self.counts[tid]
        is_rare = freq <= self.rare_threshold
        return tid, tpl, is_rare, freq

    def top_templates(self, limit: int = 20) -> list[dict]:
        total = sum(self.counts.values()) or 1
        items = []
        for tid, cnt in self.counts.most_common(limit):
            items.append(
                {
                    "template_id": tid,
                    "template": self.texts[tid],
                    "count": cnt,
                    "ratio": round(cnt / total, 4),
                    "is_rare": cnt <= self.rare_threshold,
                }
            )
        return items
