# -*- coding: utf-8 -*-
"""Sanitize agent state dicts before persisting session history.

Strips ephemeral context injections, dehydrates reversible
``_qp_sealed_blocks`` into ``[sealed-working-set]`` placeholders (while keeping
Scroll-folded stubs untouched), and redacts unsealed ``no_persist`` tool
call/result payloads while preserving LLM API tool-call/result pairing.
"""

from __future__ import annotations

import asyncio
import copy
from typing import Any, Collection

from .sealed_payload import (
    RehydrateContext,
    SEALED_BLOCKS_METADATA_KEY,
    SEALED_HISTORY_DEFAULT_MARKER,
    SEALED_SEGMENT_MARKER_PREFIX,
    SEALED_UNAVAILABLE_PLACEHOLDER,
    SEALED_WORKING_SET_PLACEHOLDER,
    SealedPayloadRegistry,
    extract_sealed_blocks_map,
    sanitize_public_hint,
)

EPHEMERAL_METADATA_KEY = "_qp_ephemeral"
NO_PERSIST_METADATA_KEY = "_qp_no_persist"
REDACTED_TOOL_OUTPUT = "[internal context omitted]"
REDACTED_TOOL_INPUT = "{}"
_SCROLL_FOLD_PREFIXES = ("[scroll folded]", "[scroll recall folded]")


def _get_field(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _set_field(obj: Any, key: str, value: Any) -> None:
    if isinstance(obj, dict):
        obj[key] = value
    else:
        setattr(obj, key, value)


def _block_type(block: Any) -> str:
    return str(_get_field(block, "type", "") or "")


def _is_ephemeral_message(msg: Any) -> bool:
    metadata = _get_field(msg, "metadata")
    return isinstance(metadata, dict) and bool(
        metadata.get(EPHEMERAL_METADATA_KEY),
    )


def _is_no_persist_result_block(block: Any) -> bool:
    if _block_type(block) != "tool_result":
        return False
    meta = _get_field(block, "metadata")
    return isinstance(meta, dict) and bool(meta.get(NO_PERSIST_METADATA_KEY))


def is_scroll_folded_output(output: Any) -> bool:
    """Return True when Scroll already replaced a tool output with a stub."""
    if isinstance(output, str):
        return output.startswith(_SCROLL_FOLD_PREFIXES)
    if isinstance(output, list) and len(output) == 1:
        first = output[0]
        if _block_type(first) == "text":
            text = str(_get_field(first, "text", "") or "")
            return text.startswith(_SCROLL_FOLD_PREFIXES)
    return False


def _collect_redacted_call_ids(
    messages: list[Any],
    no_persist_lower: set[str],
) -> tuple[set[str], set[str]]:
    """Return ``(redact_input_call_ids, unsealed_redact_output_call_ids)``."""
    redact_input_ids: set[str] = set()
    unsealed_output_ids: set[str] = set()
    sealed_result_ids: set[str] = set()

    for msg in messages:
        content = _get_field(msg, "content")
        if not isinstance(content, list):
            continue
        for block in content:
            btype = _block_type(block)
            call_id = str(_get_field(block, "id", "") or "")
            if not call_id:
                continue
            if btype == "tool_result":
                meta = _get_field(block, "metadata")
                has_sealed = bool(extract_sealed_blocks_map(meta))
                if has_sealed:
                    sealed_result_ids.add(call_id)
                tname = str(_get_field(block, "name", "") or "").lower()
                if _is_no_persist_result_block(block):
                    if tname != "recall_history":
                        redact_input_ids.add(call_id)
                    if not has_sealed:
                        unsealed_output_ids.add(call_id)

    for msg in messages:
        content = _get_field(msg, "content")
        if not isinstance(content, list):
            continue
        for block in content:
            btype = _block_type(block)
            if btype not in ("tool_call", "tool_use"):
                continue
            call_id = str(_get_field(block, "id", "") or "")
            name = str(_get_field(block, "name", "") or "").lower()
            if call_id and name in no_persist_lower:
                redact_input_ids.add(call_id)
                if call_id not in sealed_result_ids:
                    unsealed_output_ids.add(call_id)

    return redact_input_ids, unsealed_output_ids


def _dehydrate_segments_in_text(
    text: str,
    segments: list[Any],
) -> tuple[str, list[dict[str, Any]]] | None:
    """Replace live char-span segments with indexed working-set markers."""
    if not segments:
        return None
    if all(isinstance(s, dict) and "marker" in s for s in segments):
        return text, [dict(s) for s in segments]

    validated: list[tuple[int, int, str, str]] = []
    prev_end = 0
    for seg in segments:
        if not isinstance(seg, dict):
            return None
        start = seg.get("start")
        end = seg.get("end")
        envelope = seg.get("envelope")
        if (
            not isinstance(start, int)
            or not isinstance(end, int)
            or not isinstance(envelope, str)
            or not envelope
            or start < prev_end
            or end < start
            or end > len(text)
        ):
            return None
        prev_end = end
        validated.append(
            (
                start,
                end,
                envelope,
                sanitize_public_hint(seg.get("public_hint", "")),
            ),
        )

    dehydrated_text = text
    persisted_segments: list[dict[str, Any]] = []
    for idx in range(len(validated) - 1, -1, -1):
        start, end, envelope, hint = validated[idx]
        marker = f"{SEALED_SEGMENT_MARKER_PREFIX}{idx}]"
        dehydrated_text = (
            dehydrated_text[:start] + marker + dehydrated_text[end:]
        )
        entry: dict[str, Any] = {"marker": marker, "envelope": envelope}
        if hint:
            entry["public_hint"] = hint
        persisted_segments.append(entry)
    persisted_segments.reverse()
    return dehydrated_text, persisted_segments


def _dehydrate_text_block(
    block: Any,
    sealed_map: dict[str, dict[str, Any]],
) -> None:
    if _block_type(block) != "text":
        return
    blk_id = str(_get_field(block, "id", "") or "")
    spec = sealed_map.get(blk_id)
    if spec is None:
        return
    if "segments" in spec and isinstance(spec["segments"], list):
        raw_text = str(_get_field(block, "text", "") or "")
        outcome = _dehydrate_segments_in_text(raw_text, spec["segments"])
        if outcome is None:
            # Corrupt span metadata must fail closed rather than leak text.
            _set_field(block, "text", SEALED_WORKING_SET_PLACEHOLDER)
            spec.pop("segments", None)
        else:
            new_text, persisted_segs = outcome
            _set_field(block, "text", new_text)
            spec["segments"] = persisted_segs
        return
    _set_field(block, "text", SEALED_WORKING_SET_PLACEHOLDER)


def _clear_sealed_metadata(meta: dict[str, Any]) -> None:
    meta.pop(SEALED_BLOCKS_METADATA_KEY, None)
    sdk_env = meta.get("_sdk_tool_result")
    if isinstance(sdk_env, dict) and isinstance(sdk_env.get("original"), dict):
        sdk_env["original"].pop(SEALED_BLOCKS_METADATA_KEY, None)


def _sync_sdk_sealed_metadata(meta: dict[str, Any]) -> None:
    sdk_env = meta.get("_sdk_tool_result")
    if isinstance(sdk_env, dict) and isinstance(sdk_env.get("original"), dict):
        if SEALED_BLOCKS_METADATA_KEY in meta:
            sdk_env["original"][SEALED_BLOCKS_METADATA_KEY] = copy.deepcopy(
                meta[SEALED_BLOCKS_METADATA_KEY],
            )


def _dehydrate_tool_result_block(block: Any) -> bool:
    """Dehydrate a ``tool_result`` block if it owns ``_qp_sealed_blocks``."""
    meta = _get_field(block, "metadata")
    sealed_map = extract_sealed_blocks_map(meta)
    if not sealed_map or not isinstance(meta, dict):
        return False

    output = _get_field(block, "output")
    if is_scroll_folded_output(output):
        _clear_sealed_metadata(meta)
        return True

    if isinstance(output, list):
        matched_any = False
        for item in output:
            blk_id = str(_get_field(item, "id", "") or "")
            if blk_id in sealed_map:
                matched_any = True
                _dehydrate_text_block(item, sealed_map)
        if not matched_any:
            _set_field(
                block,
                "output",
                [{"type": "text", "text": SEALED_WORKING_SET_PLACEHOLDER}],
            )
    else:
        first_id = next(iter(sealed_map))
        _set_field(
            block,
            "output",
            [
                {
                    "type": "text",
                    "id": first_id,
                    "text": SEALED_WORKING_SET_PLACEHOLDER,
                },
            ],
        )
    _sync_sdk_sealed_metadata(meta)
    return True


def _redact_block(
    block: Any,
    redact_input_ids: set[str],
    unsealed_output_ids: set[str],
) -> None:
    btype = _block_type(block)
    if btype not in ("tool_call", "tool_use", "tool_result"):
        return
    call_id = str(_get_field(block, "id", "") or "")

    if btype in ("tool_call", "tool_use"):
        if call_id not in redact_input_ids:
            return
        if isinstance(block, dict):
            if "input" in block:
                block["input"] = (
                    {}
                    if isinstance(block["input"], dict)
                    else REDACTED_TOOL_INPUT
                )
            if "raw_input" in block:
                block["raw_input"] = REDACTED_TOOL_INPUT
        else:
            if hasattr(block, "input"):
                block.input = (
                    {}
                    if isinstance(block.input, dict)
                    else REDACTED_TOOL_INPUT
                )
            if hasattr(block, "raw_input"):
                block.raw_input = REDACTED_TOOL_INPUT
        return

    if _dehydrate_tool_result_block(block):
        return
    if call_id not in unsealed_output_ids:
        return

    output = _get_field(block, "output")
    if isinstance(output, list):
        _set_field(
            block,
            "output",
            [{"type": "text", "text": REDACTED_TOOL_OUTPUT}],
        )
    else:
        _set_field(block, "output", REDACTED_TOOL_OUTPUT)


def _sanitize_message_list(
    messages: list[Any],
    no_persist_lower: set[str],
    *,
    precomputed_ids: tuple[set[str], set[str]] | None = None,
) -> list[Any]:
    filtered = [m for m in messages if not _is_ephemeral_message(m)]
    if precomputed_ids is not None:
        redact_input_ids, unsealed_output_ids = precomputed_ids
    else:
        redact_input_ids, unsealed_output_ids = _collect_redacted_call_ids(
            filtered,
            no_persist_lower,
        )

    for msg in filtered:
        msg_meta = _get_field(msg, "metadata")
        msg_sealed = extract_sealed_blocks_map(msg_meta)
        content = _get_field(msg, "content")
        if not isinstance(content, list):
            continue
        for block in content:
            if msg_sealed:
                _dehydrate_text_block(block, msg_sealed)
            _redact_block(block, redact_input_ids, unsealed_output_ids)
    return filtered


def _analyze_sanitization(
    messages: list[Any],
    no_persist_lower: set[str],
) -> tuple[bool, list[Any], set[str], set[str]]:
    filtered = [m for m in messages if not _is_ephemeral_message(m)]
    has_ephemeral = len(filtered) != len(messages)
    has_markers = False
    for msg in filtered:
        if extract_sealed_blocks_map(_get_field(msg, "metadata")):
            has_markers = True
            break
        content = _get_field(msg, "content")
        if not isinstance(content, list):
            continue
        for block in content:
            if _block_type(block) == "tool_result":
                meta = _get_field(block, "metadata")
                if _is_no_persist_result_block(block) or bool(
                    extract_sealed_blocks_map(meta),
                ):
                    has_markers = True
                    break
        if has_markers:
            break

    redact_in, redact_out = _collect_redacted_call_ids(
        filtered,
        no_persist_lower,
    )
    needs_work = bool(
        has_ephemeral or has_markers or redact_in or redact_out,
    )
    return needs_work, filtered, redact_in, redact_out


def _list_needs_sanitization(
    messages: list[Any],
    no_persist_lower: set[str],
) -> bool:
    return _analyze_sanitization(messages, no_persist_lower)[0]


def sanitize_messages_for_persistence(
    messages: list[Any],
    no_persist_tools: Collection[str] | None = None,
) -> list[dict[str, Any]]:
    """Return sanitized dict copies of AgentScope ``Msg`` or dict messages."""
    no_persist_lower = {
        str(name).lower() for name in (no_persist_tools or ()) if name
    }
    needs_work, filtered, redact_in, redact_out = _analyze_sanitization(
        messages,
        no_persist_lower,
    )
    target = filtered if needs_work else messages
    raw_dicts = [
        copy.deepcopy(m) if isinstance(m, dict) else m.to_dict()
        for m in target
    ]
    if not needs_work:
        return raw_dicts
    return _sanitize_message_list(
        raw_dicts,
        no_persist_lower,
        precomputed_ids=(redact_in, redact_out),
    )


def sanitize_state_for_persistence(
    state_dict: dict[str, Any],
    no_persist_tools: Collection[str] | None = None,
) -> dict[str, Any]:
    """Return a deep-copied state dict safe for disk persistence."""
    if not isinstance(state_dict, dict):
        return state_dict

    no_persist_lower = {
        str(name).lower() for name in (no_persist_tools or ()) if name
    }

    target_lists: list[list[Any]] = []
    for container_key, list_key in (
        ("state", "context"),
        ("memory", "content"),
    ):
        container = state_dict.get(container_key)
        if isinstance(container, dict) and isinstance(
            container.get(list_key),
            list,
        ):
            target_lists.append(container[list_key])
    if isinstance(state_dict.get("context"), list):
        target_lists.append(state_dict["context"])

    if not any(
        _list_needs_sanitization(msgs, no_persist_lower)
        for msgs in target_lists
    ):
        return state_dict

    cloned = copy.deepcopy(state_dict)

    for container_key, list_key in (
        ("state", "context"),
        ("memory", "content"),
    ):
        container = cloned.get(container_key)
        if isinstance(container, dict) and isinstance(
            container.get(list_key),
            list,
        ):
            container[list_key] = _sanitize_message_list(
                container[list_key],
                no_persist_lower,
            )

    if isinstance(cloned.get("context"), list):
        cloned["context"] = _sanitize_message_list(
            cloned["context"],
            no_persist_lower,
        )

    return cloned


async def rehydrate_messages_in_place(
    messages: list[Any],
    registry: SealedPayloadRegistry,
    rctx: RehydrateContext,
) -> int:
    """Rehydrate ``[sealed-working-set]`` blocks in-place before compression.

    Leaves Scroll-folded ``[scroll folded]`` / ``[scroll recall folded]``
    stubs untouched so compressed tool results never expand back.
    Returns the count of rehydrated blocks/segments.
    """
    whole_targets: list[tuple[Any, str, str]] = []
    segment_targets: list[tuple[Any, dict[str, Any], list[dict[str, Any]]]] = (
        []
    )

    for msg in messages:
        msg_meta = _get_field(msg, "metadata")
        msg_sealed = extract_sealed_blocks_map(msg_meta)
        content = _get_field(msg, "content")
        if not isinstance(content, list):
            continue
        for block in content:
            btype = _block_type(block)
            if btype == "text" and msg_sealed:
                blk_id = str(_get_field(block, "id", "") or "")
                spec = msg_sealed.get(blk_id)
                if (
                    spec is not None
                    and "envelope" in spec
                    and _get_field(block, "text", "")
                    == SEALED_WORKING_SET_PLACEHOLDER
                ):
                    whole_targets.append(
                        (
                            block,
                            str(spec["envelope"]),
                            str(spec.get("public_hint", "")),
                        ),
                    )
            elif btype == "tool_result":
                output = _get_field(block, "output")
                if is_scroll_folded_output(output) or not isinstance(
                    output,
                    list,
                ):
                    continue
                bmeta = _get_field(block, "metadata")
                bsealed = extract_sealed_blocks_map(bmeta)
                if not bsealed:
                    continue
                for item in output:
                    if _block_type(item) != "text":
                        continue
                    blk_id = str(_get_field(item, "id", "") or "")
                    spec = bsealed.get(blk_id)
                    if spec is None:
                        continue
                    if (
                        "envelope" in spec
                        and _get_field(item, "text", "")
                        == SEALED_WORKING_SET_PLACEHOLDER
                    ):
                        whole_targets.append(
                            (
                                item,
                                str(spec["envelope"]),
                                str(spec.get("public_hint", "")),
                            ),
                        )
                    elif isinstance(spec.get("segments"), list):
                        markers = [
                            s
                            for s in spec["segments"]
                            if isinstance(s, dict)
                            and isinstance(s.get("marker"), str)
                            and isinstance(s.get("envelope"), str)
                        ]
                        if markers:
                            segment_targets.append((item, spec, markers))

    if not whole_targets and not segment_targets:
        return 0

    envelope_jobs: list[tuple[str, str]] = [
        (env, hint) for _, env, hint in whole_targets
    ]
    for _, _, markers in segment_targets:
        for seg in markers:
            envelope_jobs.append(
                (str(seg["envelope"]), str(seg.get("public_hint", ""))),
            )

    resolutions = await asyncio.gather(
        *(
            registry.rehydrate(env, rctx, public_hint=hint)
            for env, hint in envelope_jobs
        ),
    )

    cursor = 0
    rehydrated_count = 0
    for block, _, _ in whole_targets:
        res = resolutions[cursor]
        cursor += 1
        _set_field(block, "text", res.text)
        if res.ok:
            rehydrated_count += 1

    for item, spec, markers in segment_targets:
        current_text = str(_get_field(item, "text", "") or "")
        live_segments: list[dict[str, Any]] = []
        for seg in markers:
            res = resolutions[cursor]
            cursor += 1
            marker = str(seg["marker"])
            pos = current_text.find(marker)
            if pos < 0:
                continue
            current_text = (
                current_text[:pos]
                + res.text
                + current_text[pos + len(marker) :]
            )
            if res.ok:
                rehydrated_count += 1
                live_entry: dict[str, Any] = {
                    "start": pos,
                    "end": pos + len(res.text),
                    "envelope": str(seg["envelope"]),
                }
                hint = sanitize_public_hint(seg.get("public_hint", ""))
                if hint:
                    live_entry["public_hint"] = hint
                live_segments.append(live_entry)
        _set_field(item, "text", current_text)
        if live_segments:
            spec["segments"] = live_segments
        else:
            spec.pop("segments", None)

    return rehydrated_count


__all__ = [
    "EPHEMERAL_METADATA_KEY",
    "NO_PERSIST_METADATA_KEY",
    "REDACTED_TOOL_INPUT",
    "REDACTED_TOOL_OUTPUT",
    "SEALED_BLOCKS_METADATA_KEY",
    "SEALED_HISTORY_DEFAULT_MARKER",
    "SEALED_UNAVAILABLE_PLACEHOLDER",
    "SEALED_WORKING_SET_PLACEHOLDER",
    "is_scroll_folded_output",
    "rehydrate_messages_in_place",
    "sanitize_messages_for_persistence",
    "sanitize_state_for_persistence",
]
