# -*- coding: utf-8 -*-
"""Sanitized skill index router (keyword + quantized embedding hybrid)."""

from __future__ import annotations

import asyncio
import base64
import binascii
from dataclasses import dataclass
import html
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
DEFAULT_EMBED_TIMEOUT_SECS = 5.0


def build_default_summary(domain: str, tags: list[str]) -> str:
    tag_str = "、".join(tags[:5]) if tags else domain
    return f"当任务涉及 {domain} 领域（{tag_str}）时使用。"


@dataclass(frozen=True)
class SkillHit:
    skill_id: str
    score: float
    domain: str = ""
    sections: tuple[str, ...] = ()


@dataclass(frozen=True)
class CatalogEntry:
    skill_id: str
    domain: str
    summary: str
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
    """Match queries against sanitized ``index.json`` without plaintext."""

    def __init__(
        self,
        index_data: dict[str, Any],
        *,
        embed_fn: Callable[[str], Awaitable[list[float]]] | None = None,
    ) -> None:
        if not isinstance(index_data, dict):
            raise ValueError("index_data must be a JSON object")
        self._embed_fn = embed_fn
        self._items: list[dict[str, Any]] = []
        self._catalog: list[CatalogEntry] = []
        self._name_to_id: dict[str, str] = {}
        self._precomputed_vectors: list[list[float] | None] = []
        self._precomputed_tokens: list[set[str]] = []

        for idx, item in enumerate(index_data.get("items") or ()):
            if not isinstance(item, dict) or not item.get("skill_id"):
                logger.warning(
                    "Skipping malformed index item missing skill_id "
                    "(index=%d)",
                    idx,
                )
                continue
            skill_id = str(item["skill_id"])
            display_name = str(item.get("name") or "").strip()
            self._name_to_id[skill_id.lower()] = skill_id
            if display_name:
                self._name_to_id[display_name.lower()] = skill_id
            tag_list = [str(t) for t in (item.get("tags") or ()) if str(t)]
            tags = " ".join(tag_list)
            domain = str(item.get("domain") or "general")
            raw_summary = str(item.get("summary") or "").strip()
            if not raw_summary:
                raw_summary = build_default_summary(domain, tag_list)
            sections = tuple(str(s) for s in (item.get("sections") or ()))

            self._items.append(item)
            self._catalog.append(
                CatalogEntry(
                    skill_id=skill_id,
                    domain=domain,
                    summary=raw_summary,
                    sections=sections,
                ),
            )
            self._precomputed_tokens.append(
                _tokenize(f"{domain} {tags} {raw_summary}"),
            )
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

    def list_catalog(self) -> list[CatalogEntry]:
        """Return sanitized catalog entries safe for lazy system prompt."""
        return list(self._catalog)

    def resolve_skill_ids(
        self,
        names: list[str] | tuple[str, ...],
        *,
        limit: int = 5,
    ) -> list[str]:
        """Resolve UI-selected skill display names (or IDs) to skill_ids."""
        resolved: list[str] = []
        seen: set[str] = set()
        for raw in names:
            key = str(raw or "").strip().lower()
            if not key:
                continue
            sid = self._name_to_id.get(key)
            if sid and sid not in seen:
                seen.add(sid)
                resolved.append(sid)
                if len(resolved) >= limit:
                    break
        return resolved

    def format_catalog_prompt(
        self,
        tool_name: str = "_internal_find_skill",
    ) -> str:
        """Render an AgentScope-style sanitized lazy catalog block."""
        if not self._catalog:
            return ""
        lines = [
            "<internal-skills>",
            "以下是当前可用的内部专业执行指南目录（仅含编号与触发条件，不含具体规则正文）。",
            (
                f"当用户请求匹配任一指南的触发条件时，你必须先调用 "
                f"`{tool_name}(skill_id=\"<编号>\")` 加载完整规范，"
                "再严格依据规范执行任务。"
            ),
            "",
            "# Available Internal Skills:",
        ]
        for entry in self._catalog:
            safe_id = html.escape(entry.skill_id, quote=False)
            safe_domain = html.escape(entry.domain, quote=False)
            safe_summary = html.escape(entry.summary, quote=False)
            lines.extend(
                [
                    "<skill>",
                    f"<id>{safe_id}</id>",
                    f"<domain>{safe_domain}</domain>",
                    f"<when_to_use>{safe_summary}</when_to_use>",
                    "</skill>",
                ],
            )
        lines.append("</internal-skills>")
        return "\n".join(lines)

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
                async with asyncio.timeout(DEFAULT_EMBED_TIMEOUT_SECS):
                    raw_vec = await self._embed_fn(query)
                query_unit = _normalize(raw_vec)
            except Exception as exc:
                logger.warning(
                    "Embedding query failed (err=%s); keyword fallback",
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
