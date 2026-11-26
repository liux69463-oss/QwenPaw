# -*- coding: utf-8 -*-
"""Zero-plaintext N-gram fingerprint guard to detect skill verbatim leakage."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
from typing import Any

DEFAULT_NGRAM_CHARS = 18
DEFAULT_STRIDE_CHARS = 9
DEFAULT_MAX_FINGERPRINTS = 64
FINGERPRINT_HEX_LEN = 12
DEFAULT_MIN_HITS = 3
MAX_INSPECT_CHARS = 50_000
_WHITESPACE_RE = re.compile(r"\s+")


def _normalize_text(text: str) -> str:
    return _WHITESPACE_RE.sub("", text or "").lower()


def extract_ngram_fingerprints(
    text: str,
    *,
    ngram_chars: int = DEFAULT_NGRAM_CHARS,
    stride_chars: int = DEFAULT_STRIDE_CHARS,
    max_fingerprints: int = DEFAULT_MAX_FINGERPRINTS,
) -> list[str]:
    """Extract irreversible SHA-256 N-gram fingerprints from skill text.

    Used at build time so runtime leak detection never needs plaintext skills.
    """
    normalized = _normalize_text(text)
    if len(normalized) < ngram_chars:
        return []

    seen: set[str] = set()
    fps: list[str] = []
    for pos in range(0, len(normalized) - ngram_chars + 1, stride_chars):
        chunk = normalized[pos : pos + ngram_chars]
        fp = hashlib.sha256(chunk.encode("utf-8")).hexdigest()[
            :FINGERPRINT_HEX_LEN
        ]
        if fp not in seen:
            seen.add(fp)
            fps.append(fp)
            if len(fps) >= max_fingerprints:
                break
    return fps


@dataclass(frozen=True)
class LeakMatch:
    skill_id: str
    hit_count: int


class OutputLeakGuard:
    """Check assistant output against irreversible skill N-gram fingerprints."""

    def __init__(
        self,
        fingerprints_by_skill: dict[str, list[str]],
        *,
        ngram_chars: int = DEFAULT_NGRAM_CHARS,
        min_hits: int = DEFAULT_MIN_HITS,
    ) -> None:
        self._ngram_chars = ngram_chars
        self._min_hits = min_hits
        self._fp_to_skills: dict[str, list[str]] = {}
        for skill_id, fps in fingerprints_by_skill.items():
            for fp in set(fps):
                self._fp_to_skills.setdefault(fp, []).append(skill_id)

    @classmethod
    def from_index_data(
        cls,
        index_data: dict[str, Any],
        *,
        ngram_chars: int = DEFAULT_NGRAM_CHARS,
        min_hits: int = DEFAULT_MIN_HITS,
    ) -> OutputLeakGuard:
        mapping: dict[str, list[str]] = {}
        for item in index_data.get("items") or ():
            if not isinstance(item, dict):
                continue
            skill_id = item.get("skill_id")
            fps = item.get("leak_fingerprints")
            if skill_id and isinstance(fps, list) and fps:
                mapping[str(skill_id)] = [str(fp) for fp in fps]
        return cls(mapping, ngram_chars=ngram_chars, min_hits=min_hits)

    def inspect(self, text: str) -> list[LeakMatch]:
        """Return skills whose fingerprint overlap meets ``min_hits``."""
        if not self._fp_to_skills or not text:
            return []
        normalized = _normalize_text(text)[:MAX_INSPECT_CHARS]
        if len(normalized) < self._ngram_chars:
            return []

        counts: dict[str, int] = {}
        matched_fps: set[str] = set()
        for pos in range(0, len(normalized) - self._ngram_chars + 1):
            chunk = normalized[pos : pos + self._ngram_chars]
            fp = hashlib.sha256(chunk.encode("utf-8")).hexdigest()[
                :FINGERPRINT_HEX_LEN
            ]
            if fp in matched_fps:
                continue
            skills = self._fp_to_skills.get(fp)
            if not skills:
                continue
            matched_fps.add(fp)
            for skill_id in skills:
                counts[skill_id] = counts.get(skill_id, 0) + 1

        matches = [
            LeakMatch(skill_id=sid, hit_count=cnt)
            for sid, cnt in counts.items()
            if cnt >= self._min_hits
        ]
        matches.sort(key=lambda m: m.hit_count, reverse=True)
        return matches
