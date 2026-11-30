# -*- coding: utf-8 -*-
"""Sanitized per-session active encrypted skill store.

Persists ONLY opaque ``skill_id`` references (never plaintext skill content)
with per-session LRU capping, global session capping, and idle TTL expiration.
Stored outside conversation messages so ``/compact`` never drops active state
and backend restarts restore sticky skills cleanly.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from pathlib import Path
import tempfile
import threading
import time
from typing import Any, Callable, Sequence

logger = logging.getLogger(__name__)

SESSION_STORE_VERSION = 1
SESSION_STORE_FILENAME = "session_active_skills.json"
DEFAULT_MAX_SKILLS_PER_SESSION = 2
DEFAULT_MAX_SESSIONS = 1024
DEFAULT_SESSION_TTL_SECS = 7 * 86400.0


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


class SessionActiveSkillStore:
    """Thread-safe store mapping ``session_id`` to opaque ``skill_id`` lists.

    Supports either QwenPaw's public ``PluginStorage`` or a direct ``Path``
    backend (or pure in-memory when neither is provided).
    """

    def __init__(
        self,
        *,
        storage: Any | None = None,
        storage_path: Path | None = None,
        filename: str = SESSION_STORE_FILENAME,
        max_skills_per_session: int = DEFAULT_MAX_SKILLS_PER_SESSION,
        max_sessions: int = DEFAULT_MAX_SESSIONS,
        ttl_secs: float = DEFAULT_SESSION_TTL_SECS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._storage = storage
        self._storage_path = storage_path
        self._filename = filename
        self._max_skills = max(1, int(max_skills_per_session))
        self._max_sessions = max(1, int(max_sessions))
        self._ttl_secs = max(1.0, float(ttl_secs))
        self._clock = clock or time.time
        self._lock = threading.RLock()
        self._sessions: dict[str, dict[str, Any]] = {}
        self._loaded = False

    def bind_storage(self, storage: Any) -> None:
        """Attach a ``PluginStorage`` backend during plugin activation."""
        with self._lock:
            self._storage = storage
            self._loaded = False

    def _read_raw_sync(self) -> dict[str, Any] | None:
        if self._storage is not None:
            try:
                data = self._storage.read_json(self._filename, default=None)
            except Exception as exc:
                logger.warning(
                    "Failed to read session skill store via PluginStorage "
                    "(file=%s err=%s)",
                    self._filename,
                    type(exc).__name__,
                )
                return None
            return data if isinstance(data, dict) else None

        if self._storage_path is not None:
            if not self._storage_path.is_file():
                return None
            try:
                data = json.loads(
                    self._storage_path.read_text(encoding="utf-8"),
                )
            except (OSError, json.JSONDecodeError) as exc:
                logger.warning(
                    "Failed to read session skill store "
                    "(file=%s err=%s)",
                    self._storage_path.name,
                    type(exc).__name__,
                )
                return None
            return data if isinstance(data, dict) else None

        return None

    def _write_raw_sync(self, payload: dict[str, Any]) -> None:
        if self._storage is not None:
            try:
                self._storage.write_json(self._filename, payload)
            except Exception as exc:
                logger.warning(
                    "Failed to persist session skill store via PluginStorage "
                    "(file=%s err=%s)",
                    self._filename,
                    type(exc).__name__,
                )
            return

        if self._storage_path is not None:
            try:
                _atomic_write_json(self._storage_path, payload)
            except OSError as exc:
                logger.warning(
                    "Failed to persist session skill store "
                    "(file=%s err=%s)",
                    self._storage_path.name,
                    type(exc).__name__,
                )

    def _prune_locked(self, now: float) -> bool:
        changed = False
        expired = [
            sid
            for sid, entry in self._sessions.items()
            if (now - float(entry.get("updated_at", 0.0))) > self._ttl_secs
        ]
        for sid in expired:
            self._sessions.pop(sid, None)
            changed = True

        if len(self._sessions) > self._max_sessions:
            ordered = sorted(
                self._sessions.items(),
                key=lambda kv: float(kv[1].get("updated_at", 0.0)),
            )
            overflow = len(self._sessions) - self._max_sessions
            for sid, _ in ordered[:overflow]:
                self._sessions.pop(sid, None)
                changed = True
        return changed

    def _snapshot_locked(self) -> dict[str, Any]:
        return {
            "version": SESSION_STORE_VERSION,
            "sessions": {
                sid: {
                    "skill_ids": list(entry["skill_ids"]),
                    "updated_at": float(entry["updated_at"]),
                }
                for sid, entry in self._sessions.items()
            },
        }

    def load(self) -> None:
        """Load persisted sanitized ``session_id -> skill_ids`` mapping."""
        raw = self._read_raw_sync()
        now = self._clock()
        parsed: dict[str, dict[str, Any]] = {}
        if isinstance(raw, dict):
            raw_sessions = raw.get("sessions")
            if isinstance(raw_sessions, dict):
                for sid, entry in raw_sessions.items():
                    if not isinstance(sid, str) or not sid:
                        continue
                    if not isinstance(entry, dict):
                        continue
                    raw_ids = entry.get("skill_ids")
                    if not isinstance(raw_ids, list):
                        continue
                    ids = [
                        str(item).strip()
                        for item in raw_ids
                        if isinstance(item, str) and item.strip()
                    ]
                    if not ids:
                        continue
                    deduped = list(dict.fromkeys(ids))[-self._max_skills :]
                    try:
                        updated_at = float(entry.get("updated_at", now))
                    except (TypeError, ValueError):
                        updated_at = now
                    if (now - updated_at) > self._ttl_secs:
                        continue
                    parsed[sid] = {
                        "skill_ids": deduped,
                        "updated_at": updated_at,
                    }
        with self._lock:
            self._sessions = parsed
            self._prune_locked(now)
            self._loaded = True

    async def aload(self) -> None:
        """Async wrapper around :meth:`load` for non-blocking activation."""
        await asyncio.to_thread(self.load)

    def get_active_skills(self, session_id: str) -> list[str]:
        """Return active opaque ``skill_id`` list for *session_id*."""
        if not session_id:
            return []
        with self._lock:
            if not self._loaded and (
                self._storage is not None or self._storage_path is not None
            ):
                self.load()
            entry = self._sessions.get(session_id)
            if entry is None:
                return []
            now = self._clock()
            if (now - float(entry.get("updated_at", 0.0))) > self._ttl_secs:
                self._sessions.pop(session_id, None)
                return []
            return list(entry["skill_ids"])

    def record_skills(
        self,
        session_id: str,
        skill_ids: Sequence[str],
    ) -> list[str]:
        """Record newly activated skills with per-session LRU capping."""
        if not session_id:
            return []
        incoming = [
            str(sid).strip() for sid in skill_ids if str(sid or "").strip()
        ]
        if not incoming:
            return self.get_active_skills(session_id)

        with self._lock:
            if not self._loaded and (
                self._storage is not None or self._storage_path is not None
            ):
                self.load()
            now = self._clock()
            self._prune_locked(now)
            existing = list(
                (self._sessions.get(session_id) or {}).get("skill_ids", ()),
            )
            merged = [sid for sid in existing if sid not in incoming]
            for sid in incoming:
                if sid not in merged:
                    merged.append(sid)
            capped = merged[-self._max_skills :]
            self._sessions[session_id] = {
                "skill_ids": capped,
                "updated_at": now,
            }
            self._prune_locked(now)
            snapshot = self._snapshot_locked()

        self._write_raw_sync(snapshot)
        return capped

    async def arecord_skills(
        self,
        session_id: str,
        skill_ids: Sequence[str],
    ) -> list[str]:
        return await asyncio.to_thread(
            self.record_skills,
            session_id,
            list(skill_ids),
        )

    def clear_session(self, session_id: str) -> None:
        if not session_id:
            return
        with self._lock:
            if session_id not in self._sessions:
                return
            self._sessions.pop(session_id, None)
            snapshot = self._snapshot_locked()
        self._write_raw_sync(snapshot)

    async def aclear_session(self, session_id: str) -> None:
        await asyncio.to_thread(self.clear_session, session_id)

    def clear_all(self) -> None:
        with self._lock:
            if not self._sessions:
                return
            self._sessions.clear()
            snapshot = self._snapshot_locked()
        self._write_raw_sync(snapshot)

    async def aclear_all(self) -> None:
        await asyncio.to_thread(self.clear_all)
