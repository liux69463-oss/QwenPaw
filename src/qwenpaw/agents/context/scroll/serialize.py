# -*- coding: utf-8 -*-
"""Serialize AgentScope ``Msg`` blocks into ``conversation_history`` rows."""
from __future__ import annotations

import re
from copy import deepcopy
from dataclasses import dataclass
from typing import Any

from agentscope.message import Msg

from ....constant import QWENPAW_MESSAGE_TAG_KEY
from ....runtime.sealed_payload import (
    SEALED_BLOCKS_METADATA_KEY,
    SEALED_HISTORY_DEFAULT_MARKER,
    extract_sealed_blocks_map,
    format_history_stub,
    sanitize_public_hint,
)
from ....runtime.session_sanitize import (
    EPHEMERAL_METADATA_KEY,
    NO_PERSIST_METADATA_KEY,
    REDACTED_TOOL_INPUT,
    REDACTED_TOOL_OUTPUT,
    is_scroll_folded_output,
)
from ....utils.tool_call_extra import TOOL_CALL_EXTRAS_METADATA_KEY
from ..types import LogEntry
from ...utils.tool_message_utils import (
    dump_block as _dump,
    flatten_output,
    media_ref as _media_ref,
)

# The model echoes a milestone as a fenced single line: ``⟦ text ⟧`` (rare
# brackets U+27E6 / U+27E7, chosen to almost never collide with code, markdown,
# or diff hunks). Older prompts wrapped the fence in an HTML comment, so the
# parser keeps accepting that legacy form even though new prompts use only the
# plain fence.
#
# Qwen routinely substitutes the visually-identical white square brackets
# U+301A/U+301B (``〚 〛``) for the intended U+27E6/U+27E7 (``⟦ ⟧``). Accept both
# pairs on each side so a lookalike fence is still stripped from display and
# captured into the index rather than leaking as a visible comment. The inner
# text never contains a closing bracket of either variant.
_OPEN = r"[⟦〚]"
_CLOSE = r"[⟧〛]"
_HEADLINE_RE = re.compile(
    rf"^[ \t]*(?:<!--)?[ \t]*{_OPEN}[ \t]*(.+?)[ \t]*{_CLOSE}"
    rf"[ \t]*(?:-->)?[ \t]*$",
    re.MULTILINE,
)
# Display cleanup is deliberately more tolerant than index extraction. If a
# model starts a final headline but mixes it with provider tool-protocol tokens
# or never closes the fence, hide that trailing protocol line without treating
# it as a valid index entry (issue #6240).
_TRAILING_HEADLINE_RE = re.compile(
    rf"(?:<!--[ \t]*{_OPEN}|(?:^|\n)[ \t]*{_OPEN})[^\r\n]*\Z",
)
_HEADLINE_MAX = 2000  # safety ceiling; prompts still ask for concise headlines
_LEGACY_START_RE = re.compile(r"<!--\s*[⟦〚]")
_PLAIN_START_RE = re.compile(r"(?:^|\n)[ \t]*[⟦〚]")
_LEGACY_CLOSE_RE = re.compile(r"[⟧〛]\s*-->")
_PLAIN_CLOSE_RE = re.compile(r"[⟧〛]")


@dataclass
class HeadlineDeltaState:
    """Per-output-stream state for hiding a chunked headline protocol."""

    pending: str = ""
    suppressing: bool = False
    legacy_comment: bool = False


def _state_value(state: Any) -> str | None:
    if state is None:
        return None
    if isinstance(state, str):
        return state
    return getattr(state, "value", state)


def extract_headline(text: str | None) -> str | None:
    """Return a valid ``⟦ … ⟧`` headline, otherwise ``None``."""
    if text:
        m = _HEADLINE_RE.search(text)
        if m and m.group(1).strip():
            return m.group(1).strip()[:_HEADLINE_MAX]
    return None


def strip_headline(text: str | None) -> str | None:
    """Remove Scroll's headline protocol line for display.

    Complete fences remain extractable by :func:`extract_headline`. A malformed
    trailing fence is also removed from display but is intentionally not
    indexed. The live context and persisted row keep the original text; this
    function only cleans channel/console output.
    """
    if not text:
        return text
    m = _HEADLINE_RE.search(text)
    if not m or not m.group(1).strip():
        m = _TRAILING_HEADLINE_RE.search(text)
        if not m:
            return text
    start, end = m.span()  # one line: ``.`` never crosses a newline
    cleaned = text[:start] + text[end:]
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)  # collapse blank line left
    return cleaned.strip()


def strip_headline_delta(
    text: str,
    *,
    state: HeadlineDeltaState | None = None,
) -> tuple[str, HeadlineDeltaState]:
    """Hide one streamed headline fragment and return its updated state.

    SSE content events carry deltas rather than the complete assistant text.
    Both the opening and closing markers may straddle chunk boundaries, so
    ambiguous trailing prefixes are buffered until the next delta.

    Headlines are a trailing protocol line, so any text after their opening
    fence in the same delta is intentionally hidden.
    """
    state = state or HeadlineDeltaState()
    text = state.pending + text
    state.pending = ""
    visible: list[str] = []

    while text:
        if state.suppressing:
            close_re = (
                _LEGACY_CLOSE_RE if state.legacy_comment else _PLAIN_CLOSE_RE
            )
            close = close_re.search(text)
            if close is not None:
                text = text[close.end() :]
                state.suppressing = False
                state.legacy_comment = False
                continue
            if state.legacy_comment:
                close_start = max(text.rfind("⟧"), text.rfind("〛"))
                if close_start >= 0 and _possible_legacy_close_prefix(
                    text[close_start:],
                ):
                    state.pending = text[close_start:]
            return "".join(visible), state

        legacy = _LEGACY_START_RE.search(text)
        plain = _PLAIN_START_RE.search(text)
        starts = [
            (match.start(), match.end(), is_legacy)
            for match, is_legacy in ((legacy, True), (plain, False))
            if match is not None
        ]
        if starts:
            start, end, is_legacy = min(starts, key=lambda item: item[0])
            visible.append(text[:start])
            text = text[end:]
            state.suppressing = True
            state.legacy_comment = is_legacy
            continue

        prefix_start = text.rfind("<")
        if prefix_start >= 0 and _possible_legacy_start_prefix(
            text[prefix_start:],
        ):
            visible.append(text[:prefix_start])
            state.pending = text[prefix_start:]
            return "".join(visible), state

        visible.append(text)
        break

    return "".join(visible), state


def flush_headline_delta(state: HeadlineDeltaState) -> str:
    """Finalize one stream, releasing only an unconfirmed marker prefix."""
    visible = "" if state.suppressing else state.pending
    state.pending = ""
    state.suppressing = False
    state.legacy_comment = False
    return visible


def _possible_legacy_start_prefix(value: str) -> bool:
    marker = "<!--"
    if len(value) < len(marker):
        return marker.startswith(value)
    return value.startswith(marker) and not value[len(marker) :].strip()


def _possible_legacy_close_prefix(value: str) -> bool:
    if not value or value[0] not in "⟧〛":
        return False
    suffix = value[1:]
    marker_start = next(
        (index for index, char in enumerate(suffix) if not char.isspace()),
        len(suffix),
    )
    return "-->".startswith(suffix[marker_start:])


def _is_no_persist_result(block: Any) -> bool:
    """Return True if a tool_result block carries the no-persist flag."""
    meta = (
        block.get("metadata")
        if isinstance(block, dict)
        else getattr(block, "metadata", None)
    )
    return isinstance(meta, dict) and bool(meta.get(NO_PERSIST_METADATA_KEY))


def _redact_dumped_tool_call(
    dumped: dict[str, Any],
    no_persist_call_ids: set[str],
) -> dict[str, Any]:
    """Redact tool_call arguments for calls whose result is no-persist."""
    if dumped.get("type") not in ("tool_call", "tool_use"):
        return dumped
    call_id = dumped.get("id")
    if not call_id or str(call_id) not in no_persist_call_ids:
        return dumped
    redacted = dict(dumped)
    if "input" in redacted:
        redacted["input"] = REDACTED_TOOL_INPUT
    return redacted


def _redact_dumped_tool_result(dumped: dict[str, Any]) -> dict[str, Any]:
    """Replace no-persist tool_result output with a fixed redaction stub."""
    redacted = dict(dumped)
    redacted["output"] = [{"type": "text", "text": REDACTED_TOOL_OUTPUT}]
    return redacted


def _history_text_for_sealed_spec(
    raw_text: str,
    spec: dict[str, Any],
) -> str:
    """Replace confidential block/segment text with public search stubs."""
    segments = spec.get("segments")
    if not isinstance(segments, list) or not segments:
        return format_history_stub(str(spec.get("public_hint", "")))

    if all(isinstance(s, dict) and "marker" in s for s in segments):
        out = raw_text
        for seg in segments:
            stub = format_history_stub(str(seg.get("public_hint", "")))
            out = out.replace(str(seg["marker"]), stub, 1)
        return out

    prev_end = 0
    validated: list[tuple[int, int, str]] = []
    for seg in segments:
        if not isinstance(seg, dict):
            return SEALED_HISTORY_DEFAULT_MARKER
        start = seg.get("start")
        end = seg.get("end")
        if (
            not isinstance(start, int)
            or not isinstance(end, int)
            or start < prev_end
            or end < start
            or end > len(raw_text)
        ):
            return SEALED_HISTORY_DEFAULT_MARKER
        prev_end = end
        validated.append(
            (start, end, format_history_stub(str(seg.get("public_hint", "")))),
        )

    out = raw_text
    for start, end, stub in reversed(validated):
        out = out[:start] + stub + out[end:]
    return out


def _clean_sealed_map_for_history(
    sealed_map: dict[str, dict[str, Any]],
) -> dict[str, dict[str, str]]:
    """Retain only reversible whole-block envelopes for durable recall."""
    cleaned: dict[str, dict[str, str]] = {}
    for blk_id, spec in sealed_map.items():
        envelope = spec.get("envelope")
        if not isinstance(envelope, str) or not envelope:
            continue
        entry: dict[str, str] = {"envelope": envelope}
        hint = sanitize_public_hint(spec.get("public_hint", ""))
        if hint:
            entry["public_hint"] = hint
        cleaned[blk_id] = entry
    return cleaned


def _dehydrate_dumped_result_for_history(
    dumped: dict[str, Any],
    sealed_map: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Replace sealed blocks inside a dumped ``tool_result`` with stubs."""
    cloned = deepcopy(dumped)
    output = cloned.get("output")
    if is_scroll_folded_output(output):
        return cloned
    if isinstance(output, list):
        matched = False
        for item in output:
            if not isinstance(item, dict) or item.get("type") != "text":
                continue
            blk_id = str(item.get("id") or "")
            spec = sealed_map.get(blk_id)
            if spec is not None:
                matched = True
                item["text"] = _history_text_for_sealed_spec(
                    str(item.get("text") or ""),
                    spec,
                )
        if not matched:
            first_spec = next(iter(sealed_map.values()))
            cloned["output"] = [
                {
                    "type": "text",
                    "text": format_history_stub(
                        str(first_spec.get("public_hint", "")),
                    ),
                },
            ]
    else:
        first_id, first_spec = next(iter(sealed_map.items()))
        cloned["output"] = [
            {
                "type": "text",
                "id": first_id,
                "text": format_history_stub(
                    str(first_spec.get("public_hint", "")),
                ),
            },
        ]
    return cloned


def msg_to_entries(msg: Msg) -> list[LogEntry]:
    """Map one ``Msg`` to one or more durable ``LogEntry`` rows.

    The assistant text/thinking/tool-call blocks become a single ``model_turn``
    (or ``context_msg`` for user) row; each ``tool_result`` block becomes its
    own ``tool_result`` row whose ``content`` is the flattened output (so it is
    recallable by ``tool_call_id``).

    Messages flagged ``_qp_ephemeral`` are skipped entirely,
    ``_qp_sealed_blocks`` are replaced with searchable
    ``[sealed: <public_hint>]`` stubs while keeping their AEAD envelopes in
    ``metadata``, and unsealed ``_qp_no_persist`` tool results (plus paired
    call inputs) are redacted.
    """
    msg_meta = getattr(msg, "metadata", None)
    if isinstance(msg_meta, dict) and msg_meta.get(EPHEMERAL_METADATA_KEY):
        return []

    non_result = [
        b for b in msg.content if getattr(b, "type", None) != "tool_result"
    ]
    results = [
        b for b in msg.content if getattr(b, "type", None) == "tool_result"
    ]
    no_persist_call_ids = {
        str(getattr(b, "id", None))
        for b in results
        if _is_no_persist_result(b)
        and getattr(b, "id", None)
        and str(getattr(b, "name", "") or "").lower() != "recall_history"
    }
    msg_sealed = extract_sealed_blocks_map(msg_meta)
    created_at = getattr(msg, "created_at", None)
    entries: list[LogEntry] = []

    if non_result or not results:
        name = tool_call_id = None
        tool_input = None
        for b in non_result:
            if getattr(b, "type", None) == "tool_call":
                # Scalar columns describe the turn's tool call (the last one,
                # if several); the full set is always in ``blocks``. ``input``
                # is the call's arguments (a dict or a raw JSON string) — kept
                # so ``recall_tool`` can show *what* was called, not just the
                # result. ``append()`` JSON-encodes a dict; a str passes thru.
                name = getattr(b, "name", None)
                tool_call_id = getattr(b, "id", None)
                is_redacted_call = (
                    bool(tool_call_id)
                    and str(tool_call_id) in no_persist_call_ids
                )
                tool_input = (
                    REDACTED_TOOL_INPUT
                    if is_redacted_call
                    else getattr(b, "input", None)
                )
        dumped = [
            _redact_dumped_tool_call(_dump(b), no_persist_call_ids)
            for b in non_result
        ]
        if msg_sealed:
            for item in dumped:
                if item.get("type") == "text":
                    blk_id = str(item.get("id") or "")
                    spec = msg_sealed.get(blk_id)
                    if spec is not None:
                        item["text"] = _history_text_for_sealed_spec(
                            str(item.get("text") or ""),
                            spec,
                        )
            text = "\n".join(
                str(item["text"])
                for item in dumped
                if item.get("type") == "text" and item.get("text")
            )
        else:
            text = msg.get_text_content() or ""
        # Headline only on the model's own turns; user/placeholder rows
        # need none. Computed from the model's own text, before media refs
        # are appended, so a placeholder line can't be mistaken for a fence.
        headline = extract_headline(text) if msg.role == "assistant" else None
        # Append a text reference for any media/file block so a turn that
        # carried only an image isn't stored (and recalled) as empty content.
        media = [r for r in (_media_ref(b) for b in dumped) if r]
        if media:
            joined = "\n".join(media)
            text = f"{text}\n{joined}".strip() if text else joined
        # Persist only protocol metadata required to reconstruct the turn:
        # runtime tags distinguish synthetic stubs from real requests, while
        # provider tool-call extras preserve signatures for exact archives.
        persisted_metadata: dict[str, Any] = {}
        if isinstance(msg_meta, dict):
            tag = msg_meta.get(QWENPAW_MESSAGE_TAG_KEY)
            if tag:
                persisted_metadata[QWENPAW_MESSAGE_TAG_KEY] = str(tag)
            tool_call_extras = msg_meta.get(
                TOOL_CALL_EXTRAS_METADATA_KEY,
            )
            if isinstance(tool_call_extras, dict):
                persisted_metadata[TOOL_CALL_EXTRAS_METADATA_KEY] = deepcopy(
                    tool_call_extras,
                )
            if msg_sealed:
                cleaned_sealed = _clean_sealed_map_for_history(msg_sealed)
                if cleaned_sealed:
                    persisted_metadata[SEALED_BLOCKS_METADATA_KEY] = (
                        cleaned_sealed
                    )
        entries.append(
            LogEntry(
                kind="model_turn"
                if msg.role == "assistant"
                else "context_msg",
                role=msg.role,
                name=name,
                content=text,
                tool_call_id=tool_call_id,
                tool_input=tool_input,
                headline=headline,
                blocks=dumped or None,
                metadata=persisted_metadata,
                created_at=created_at,
            ),
        )
    for b in results:
        block_metadata = (
            b.get("metadata")
            if isinstance(b, dict)
            else getattr(b, "metadata", None)
        )
        block_sealed = extract_sealed_blocks_map(block_metadata)
        is_no_persist = _is_no_persist_result(b)
        dumped_result = _dump(b)
        persisted_block_meta = (
            dict(block_metadata) if isinstance(block_metadata, dict) else {}
        )
        if block_sealed:
            dumped_result = _dehydrate_dumped_result_for_history(
                dumped_result,
                block_sealed,
            )
            cleaned_sealed = _clean_sealed_map_for_history(block_sealed)
            for target_meta in (
                persisted_block_meta,
                dumped_result.get("metadata"),
            ):
                if isinstance(target_meta, dict):
                    target_meta.pop("_sdk_tool_result", None)
                    if cleaned_sealed:
                        target_meta[SEALED_BLOCKS_METADATA_KEY] = (
                            cleaned_sealed
                        )
                    else:
                        target_meta.pop(SEALED_BLOCKS_METADATA_KEY, None)
            content_text = flatten_output(dumped_result.get("output"))
        elif is_no_persist:
            content_text = REDACTED_TOOL_OUTPUT
            dumped_result = _redact_dumped_tool_result(dumped_result)
        else:
            content_text = flatten_output(getattr(b, "output", None))
        entries.append(
            LogEntry(
                kind="tool_result",
                role=msg.role,
                name=getattr(b, "name", None),
                content=content_text,
                tool_call_id=getattr(b, "id", None),
                tool_state=_state_value(getattr(b, "state", None)),
                blocks=[dumped_result],
                metadata=persisted_block_meta,
                created_at=created_at,
            ),
        )
    return entries
