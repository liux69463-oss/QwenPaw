# -*- coding: utf-8 -*-
"""Sanitized skill index router (keyword + quantized embedding hybrid)."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import json
import logging
import math
from pathlib import Path
import re
from typing import Any, Awaitable, Callable

logger = logging.getLogger(__name__)

_TOKEN_RE = re.compile(r"[a-zA-Z0-9_]+|[\u4e00-\u9fff]")

INT8_SIGN_BIT = 128
INT8_RANGE = 256
INT8_SCALE = 127.0
EXACT_TAG_SCORE = 0.9
MAX_OVERLAP_SCORE = 0.85
HYBRID_KW_WEIGHT = 0.35
HYBRID_VEC_WEIGHT = 0.65


@dataclass(frozen=True)
class SkillHit:
    skill_id: str
    score: float
    domain: str = ""
    sections: tuple[str, ...] = ()


def _tokenize(text: str) -> set[str]:
    return {tok.lower() for tok in _TOKEN_RE.findall(text or "")}


def _normalize(vec: list[float]) -> list[float] | None:
    if not vec:
        return None
    norm = math.sqrt(sum(v * v for v in vec))
    if norm == 0.0:
        return None
    return [v / norm for v in vec]


def _decode_q8_unit_vector(encoded: str, skill_id: str) -> list[float] | None:
    try:
        raw = base64.b64decode(encoded)
    except (binascii.Error, ValueError):
        logger.warning(
            "Invalid base64 embedding in index (skill=%s); ignoring vector",
            skill_id,
        )
        return None
    vec = [
        ((b - INT8_RANGE) if b >= INT8_SIGN_BIT else b) / INT8_SCALE
        for b in raw
    ]
    return _normalize(vec)


def _dot_similarity(unit_a: list[float], unit_b: list[float]) -> float:
    if len(unit_a) != len(unit_b):
        return 0.0
    return max(0.0, sum(a * b for a, b in zip(unit_a, unit_b)))


class SkillRouter:
    """Match user queries against sanitized ``index.json`` without plaintext."""

    def __init__(
        self,
        index_data: dict[str, Any],
        *,
        embed_fn: Callable[[str], Awaitable[list[float]]] | None = None,
    ) -> None:
        self._embed_fn = embed_fn
        self._items: list[dict[str, Any]] = []
        self._precomputed_vectors: list[list[float] | None] = []
        self._precomputed_tokens: list[set[str]] = []

        for item in index_data.get("items") or ():
            if not isinstance(item, dict) or not item.get("skill_id"):
                logger.warning("Skipping malformed index item without skill_id")
                continue
            skill_id = str(item["skill_id"])
            tags = " ".join(str(t) for t in (item.get("tags") or ()))
            domain = str(item.get("domain") or "")
            self._items.append(item)
            self._precomputed_tokens.append(_tokenize(f"{domain} {tags}"))
            q8 = item.get("embedding_q8")
            self._precomputed_vectors.append(
                _decode_q8_unit_vector(q8, skill_id)
                if isinstance(q8, str) and q8
                else None,
            )

    @classmethod
    def from_file(
        cls,
        path: Path,
        *,
        embed_fn: Callable[[str], Awaitable[list[float]]] | None = None,
    ) -> SkillRouter:
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls(data, embed_fn=embed_fn)

    async def search(
        self,
        query: str,
        *,
        top_k: int = 2,
        min_score: float = 0.55,
    ) -> list[SkillHit]:
        """Return up to ``top_k`` skill hits meeting ``min_score``."""
        if not query or not self._items or top_k <= 0:
            return []

        query_lower = query.lower()
        query_tokens = _tokenize(query)
        query_unit: list[float] | None = None
        if self._embed_fn is not None and any(self._precomputed_vectors):
            try:
                raw_vec = await self._embed_fn(query)
                query_unit = _normalize(raw_vec)
            except Exception as exc:
                logger.warning(
                    "Embedding query failed (err=%s); falling back to keywords",
                    type(exc).__name__,
                )
                query_unit = None

        hits: list[SkillHit] = []
        for idx, item in enumerate(self._items):
            kw_score = self._keyword_score(
                query_lower,
                query_tokens,
                item,
                self._precomputed_tokens[idx],
            )
            vec = self._precomputed_vectors[idx]
            if query_unit is not None and vec is not None:
                vec_score = _dot_similarity(query_unit, vec)
                score = max(
                    kw_score,
                    HYBRID_KW_WEIGHT * kw_score
                    + HYBRID_VEC_WEIGHT * vec_score,
                )
            else:
                score = kw_score

            if score >= min_score:
                hits.append(
                    SkillHit(
                        skill_id=str(item["skill_id"]),
                        score=round(score, 4),
                        domain=str(item.get("domain") or ""),
                        sections=tuple(item.get("sections") or ()),
                    ),
                )

        hits.sort(key=lambda h: h.score, reverse=True)
        return hits[:top_k]

    @staticmethod
    def _keyword_score(
        query_lower: str,
        query_tokens: set[str],
        item: dict[str, Any],
        item_tokens: set[str],
    ) -> float:
        tags = [str(t).lower() for t in (item.get("tags") or ()) if t]
        for tag in tags:
            if tag in query_lower:
                return EXACT_TAG_SCORE
        if not query_tokens or not item_tokens:
            return 0.0
        overlap = len(query_tokens & item_tokens)
        if overlap == 0:
            return 0.0
        return min(
            MAX_OVERLAP_SCORE,
            overlap / max(1, min(len(query_tokens), len(item_tokens))),
        )
