# -*- coding: utf-8 -*-
"""Generic sealed-payload codec registry and message block helpers.

Provides a zero-crypto, zero-business-logic protocol so plugins can keep
selected static blocks in plaintext inside the live Working Set while
dehydrating disk persistence (``sessions/*.json``, ``dialog/*.jsonl``,
``history.db``) into compact opaque envelopes plus optional public search
stubs.
"""

from __future__ import annotations

import asyncio
import logging
import threading
import uuid
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Literal, Sequence

from ..constant import QWENPAW_USER_CONTENT_KEY

logger = logging.getLogger(__name__)

SEALED_BLOCKS_METADATA_KEY = "_qp_sealed_blocks"
SEALED_ENVELOPE_PREFIX = "qpseal:v1:"
SEALED_WORKING_SET_PLACEHOLDER = "[sealed-working-set]"
SEALED_SEGMENT_MARKER_PREFIX = "[sealed-working-set:"
SEALED_UNAVAILABLE_PLACEHOLDER = (
    "[internal context unavailable: authorization expired or mode inactive]"
)
SEALED_HISTORY_DEFAULT_MARKER = "[sealed internal asset]"
MAX_PUBLIC_HINT_CHARS = 200
DEFAULT_SEALED_CODEC_TIMEOUT_SECS = 15.0

RehydrateSource = Literal["working_set", "recall"]


@dataclass(frozen=True)
class RehydrateContext:
    """Per-request context supplied to a registered sealed-payload codec."""

    workspace_id: str
    session_id: str
    active_modes: frozenset[str] = frozenset()
    source: RehydrateSource = "working_set"


@dataclass(frozen=True)
class SealedResolution:
    """Explicit codec outcome distinguishing decrypted text from fallback."""

    ok: bool
    text: str = ""


SealedRehydrator = Callable[
    [str, RehydrateContext],
    Awaitable[str | SealedResolution | None],
]
SealedSliceEncoder = Callable[
    [str, int, int, RehydrateContext],
    Awaitable[str | None],
]


@dataclass(frozen=True)
class _CodecEntry:
    owner_id: str
    workspace_id: str
    rehydrate: SealedRehydrator
    seal_slice: SealedSliceEncoder | None = None


def sanitize_public_hint(raw_hint: Any) -> str:
    """Normalize a plugin-supplied public search hint to a single safe line."""
    if not isinstance(raw_hint, str):
        return ""
    cleaned = " ".join(raw_hint.split()).strip()
    if not cleaned:
        return ""
    return cleaned[:MAX_PUBLIC_HINT_CHARS]


def format_history_stub(public_hint: str) -> str:
    """Format the searchable durable stub written to ``history.db``."""
    hint = sanitize_public_hint(public_hint)
    if not hint:
        return SEALED_HISTORY_DEFAULT_MARKER
    return f"[sealed: {hint}]"


def format_unavailable_stub(public_hint: str) -> str:
    """Format the fail-closed placeholder when rehydration is unauthorized."""
    hint = sanitize_public_hint(public_hint)
    if not hint:
        return SEALED_UNAVAILABLE_PLACEHOLDER
    return f"[sealed: {hint} — 详细规范需授权访问]"


def parse_envelope_codec_id(envelope: Any) -> str | None:
    """Extract ``<codec_id>`` from ``qpseal:v1:<codec_id>:<token>``."""
    if not isinstance(envelope, str) or not envelope.startswith(
        SEALED_ENVELOPE_PREFIX,
    ):
        return None
    rest = envelope[len(SEALED_ENVELOPE_PREFIX) :]
    codec_id, sep, token = rest.partition(":")
    if not sep or not codec_id or not token:
        return None
    return codec_id


def extract_sealed_blocks_map(metadata: Any) -> dict[str, dict[str, Any]]:
    """Return validated ``_qp_sealed_blocks`` mapping from a metadata dict."""
    if not isinstance(metadata, dict):
        return {}
    raw = metadata.get(SEALED_BLOCKS_METADATA_KEY)
    if not isinstance(raw, dict):
        return {}
    valid: dict[str, dict[str, Any]] = {}
    for block_id, spec in raw.items():
        if not isinstance(block_id, str) or not block_id:
            continue
        if not isinstance(spec, dict):
            continue
        if isinstance(spec.get("envelope"), str) and spec["envelope"]:
            valid[block_id] = spec
        elif isinstance(spec.get("segments"), list) and spec["segments"]:
            valid[block_id] = spec
    return valid


class SealedPayloadRegistry:
    """Thread-safe registry mapping ``codec_id`` to async rehydrators."""

    def __init__(
        self,
        *,
        call_timeout_secs: float = DEFAULT_SEALED_CODEC_TIMEOUT_SECS,
    ) -> None:
        self._lock = threading.RLock()
        self._entries: dict[tuple[str, str], _CodecEntry] = {}
        self._timeout_secs = call_timeout_secs

    def register(
        self,
        codec_id: str,
        rehydrate: SealedRehydrator,
        *,
        seal_slice: SealedSliceEncoder | None = None,
        owner_id: str = "",
        workspace_id: str = "",
    ) -> object:
        """Register a codec callback and return an opaque token for removal."""
        norm_codec = str(codec_id or "").strip()
        if not norm_codec or ":" in norm_codec:
            raise ValueError(f"Invalid sealed codec_id: {codec_id!r}")
        if not callable(rehydrate):
            raise TypeError("Sealed codec rehydrate handler must be callable")
        if seal_slice is not None and not callable(seal_slice):
            raise TypeError("Sealed codec seal_slice handler must be callable")
        norm_ws = str(workspace_id or "").strip()
        norm_owner = str(owner_id or "")
        entry = _CodecEntry(
            owner_id=norm_owner,
            workspace_id=norm_ws,
            rehydrate=rehydrate,
            seal_slice=seal_slice,
        )
        key = (norm_ws, norm_codec)
        with self._lock:
            existing = self._entries.get(key)
            if (
                existing is not None
                and existing.owner_id
                and norm_owner
                and existing.owner_id != norm_owner
            ):
                raise ValueError(
                    f"Sealed codec {norm_codec!r} is already registered "
                    f"by {existing.owner_id!r}",
                )
            self._entries[key] = entry
        return entry

    def unregister(
        self,
        codec_id: str,
        *,
        workspace_id: str = "",
        expected: object | None = None,
    ) -> bool:
        """Remove a codec only when ``expected`` still occupies the slot."""
        key = (str(workspace_id or "").strip(), str(codec_id or "").strip())
        with self._lock:
            current = self._entries.get(key)
            if current is None:
                return False
            if expected is not None and current is not expected:
                return False
            self._entries.pop(key, None)
            return True

    def _lookup(self, codec_id: str, workspace_id: str) -> _CodecEntry | None:
        norm_ws = str(workspace_id or "").strip()
        with self._lock:
            if norm_ws:
                scoped = self._entries.get((norm_ws, codec_id))
                if scoped is not None:
                    return scoped
            return self._entries.get(("", codec_id))

    async def rehydrate(
        self,
        envelope: str,
        ctx: RehydrateContext,
        *,
        public_hint: str = "",
    ) -> SealedResolution:
        """Resolve an envelope via its codec; fail closed on any error."""
        codec_id = parse_envelope_codec_id(envelope)
        if not codec_id:
            return SealedResolution(
                ok=False,
                text=format_unavailable_stub(public_hint),
            )
        entry = self._lookup(codec_id, ctx.workspace_id)
        if entry is None:
            return SealedResolution(
                ok=False,
                text=format_unavailable_stub(public_hint),
            )
        try:
            outcome = await asyncio.wait_for(
                entry.rehydrate(envelope, ctx),
                timeout=self._timeout_secs,
            )
        except Exception as exc:  # noqa: BLE001 - codecs must fail closed
            logger.warning(
                "Sealed payload rehydration failed "
                "(codec=%s workspace=%s session=%s source=%s err=%s)",
                codec_id,
                ctx.workspace_id,
                ctx.session_id,
                ctx.source,
                type(exc).__name__,
                exc_info=True,
            )
            return SealedResolution(
                ok=False,
                text=format_unavailable_stub(public_hint),
            )
        if isinstance(outcome, SealedResolution):
            if outcome.ok:
                return outcome
            return SealedResolution(
                ok=False,
                text=outcome.text or format_unavailable_stub(public_hint),
            )
        if isinstance(outcome, str):
            return SealedResolution(ok=True, text=outcome)
        return SealedResolution(
            ok=False,
            text=format_unavailable_stub(public_hint),
        )

    async def seal_slice(
        self,
        envelope: str,
        start: int,
        end: int,
        ctx: RehydrateContext,
    ) -> str:
        """Ask the codec for a slice-scoped envelope, or retain original."""
        codec_id = parse_envelope_codec_id(envelope)
        if not codec_id:
            return envelope
        entry = self._lookup(codec_id, ctx.workspace_id)
        if entry is None or entry.seal_slice is None:
            return envelope
        try:
            sliced = await asyncio.wait_for(
                entry.seal_slice(envelope, start, end, ctx),
                timeout=self._timeout_secs,
            )
            return sliced if isinstance(sliced, str) and sliced else envelope
        except Exception as exc:  # noqa: BLE001 - fall back to parent envelope
            logger.warning(
                "Sealed slice encoding failed "
                "(codec=%s workspace=%s session=%s start=%d end=%d err=%s)",
                codec_id,
                ctx.workspace_id,
                ctx.session_id,
                start,
                end,
                type(exc).__name__,
                exc_info=True,
            )
            return envelope


sealed_payload_registry = SealedPayloadRegistry()


def resolve_sealed_registry(workspace: Any = None) -> SealedPayloadRegistry:
    """Return workspace-specific registry when overridden, else global."""
    ws_reg = (
        getattr(workspace, "sealed_payload_registry", None)
        if workspace is not None
        else None
    )
    if isinstance(ws_reg, SealedPayloadRegistry):
        return ws_reg
    return sealed_payload_registry


def _snapshot_original_user_content(
    user_msg: Any,
    request: Any,
) -> list[dict[str, Any]]:
    """Capture user-visible content before appending model-only blocks."""
    req_inputs = getattr(request, "input", None) or ()
    for req_msg in reversed(req_inputs):
        role = getattr(req_msg, "role", None)
        role_val = getattr(role, "value", role) or "user"
        if role_val != "user":
            continue
        parts = getattr(req_msg, "content", None) or ()
        dumped = [
            part.model_dump(mode="json", exclude_none=True)
            for part in parts
            if hasattr(part, "model_dump")
        ]
        if dumped:
            return dumped
        break

    fallback: list[dict[str, Any]] = []
    content = getattr(user_msg, "content", None)
    if isinstance(content, str) and content:
        return [{"type": "text", "text": content}]
    for blk in content or ():
        btype = (
            blk.get("type")
            if isinstance(blk, dict)
            else getattr(blk, "type", None)
        )
        if btype == "text":
            text = (
                blk.get("text", "")
                if isinstance(blk, dict)
                else getattr(blk, "text", "")
            )
            if text:
                fallback.append({"type": "text", "text": str(text)})
    return fallback


def append_sealed_user_blocks(
    runtime_ctx: Any,
    sealed_blocks: Sequence[Any],
) -> None:
    """Append sealed ``TextBlock``s to the current turn's ``UserMsg``.

    Snapshots ``QWENPAW_USER_CONTENT_KEY`` beforehand so Console transcript
    rendering and Regenerate boundaries ignore the appended blocks.
    """
    if not sealed_blocks:
        return
    from agentscope.message import TextBlock
    from .session_sanitize import EPHEMERAL_METADATA_KEY

    input_msgs = getattr(runtime_ctx, "input_msgs", None) or []
    target_msg = None
    for msg in reversed(input_msgs):
        if getattr(msg, "role", None) != "user":
            continue
        meta = getattr(msg, "metadata", None)
        if isinstance(meta, dict) and meta.get(EPHEMERAL_METADATA_KEY):
            continue
        target_msg = msg
        break
    if target_msg is None:
        return

    meta = getattr(target_msg, "metadata", None)
    if not isinstance(meta, dict):
        meta = {}
        target_msg.metadata = meta

    if QWENPAW_USER_CONTENT_KEY not in meta:
        snapshot = _snapshot_original_user_content(
            target_msg,
            getattr(runtime_ctx, "request", None),
        )
        if snapshot:
            meta[QWENPAW_USER_CONTENT_KEY] = snapshot

    if isinstance(target_msg.content, str):
        target_msg.content = (
            [TextBlock(type="text", text=target_msg.content)]
            if target_msg.content
            else []
        )
    elif not isinstance(target_msg.content, list):
        target_msg.content = list(target_msg.content or ())

    sealed_map = dict(meta.get(SEALED_BLOCKS_METADATA_KEY) or {})
    for item in sealed_blocks:
        blk_id = str(getattr(item, "block_id", "") or "") or (
            f"text_{uuid.uuid4().hex}"
        )
        target_msg.content.append(
            TextBlock(id=blk_id, type="text", text=str(item.content)),
        )
        entry: dict[str, Any] = {"envelope": str(item.envelope)}
        hint = sanitize_public_hint(getattr(item, "public_hint", ""))
        if hint:
            entry["public_hint"] = hint
        sealed_map[blk_id] = entry
    meta[SEALED_BLOCKS_METADATA_KEY] = sealed_map
