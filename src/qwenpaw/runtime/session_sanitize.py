# -*- coding: utf-8 -*-
"""Sanitize agent state dicts before persisting session history.

Strips ephemeral context injections and redacts tool call/result payloads
belonging to ``no_persist`` tools while preserving LLM API tool-call/result
pairing invariants so reloaded sessions never fail with HTTP 400.
"""

from __future__ import annotations

import copy
from typing import Any, Collection

EPHEMERAL_METADATA_KEY = "_qp_ephemeral"
NO_PERSIST_METADATA_KEY = "_qp_no_persist"
REDACTED_TOOL_OUTPUT = "[internal context omitted]"
REDACTED_TOOL_INPUT = "{}"


def _block_type(block: Any) -> str:
    if isinstance(block, dict):
        return str(block.get("type") or "")
    return str(getattr(block, "type", "") or "")


def _is_ephemeral_message(msg: Any) -> bool:
    metadata = (
        msg.get("metadata")
        if isinstance(msg, dict)
        else getattr(msg, "metadata", None)
    )
    return isinstance(metadata, dict) and bool(
        metadata.get(EPHEMERAL_METADATA_KEY),
    )


def _collect_no_persist_call_ids(
    messages: list[Any],
    no_persist_lower: set[str],
) -> set[str]:
    call_ids: set[str] = set()
    for msg in messages:
        content = (
            msg.get("content")
            if isinstance(msg, dict)
            else getattr(msg, "content", None)
        )
        if not isinstance(content, list):
            continue
        for block in content:
            btype = _block_type(block)
            if btype not in ("tool_call", "tool_use"):
                continue
            name = (
                block.get("name", "")
                if isinstance(block, dict)
                else getattr(block, "name", "")
            )
            call_id = (
                block.get("id", "")
                if isinstance(block, dict)
                else getattr(block, "id", "")
            )
            if call_id and str(name or "").lower() in no_persist_lower:
                call_ids.add(str(call_id))
    return call_ids


def _redact_block(block: Any, redacted_ids: set[str]) -> None:
    btype = _block_type(block)
    if btype not in ("tool_call", "tool_use", "tool_result"):
        return
    call_id = (
        block.get("id", "")
        if isinstance(block, dict)
        else getattr(block, "id", "")
    )
    if str(call_id) not in redacted_ids:
        return

    if btype in ("tool_call", "tool_use"):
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

    # tool_result
    if isinstance(block, dict):
        output = block.get("output")
        if isinstance(output, list):
            block["output"] = [{"type": "text", "text": REDACTED_TOOL_OUTPUT}]
        else:
            block["output"] = REDACTED_TOOL_OUTPUT
    else:
        output = getattr(block, "output", None)
        if isinstance(output, list):
            block.output = [{"type": "text", "text": REDACTED_TOOL_OUTPUT}]
        else:
            block.output = REDACTED_TOOL_OUTPUT


def _sanitize_message_list(
    messages: list[Any],
    no_persist_lower: set[str],
) -> list[Any]:
    filtered = [m for m in messages if not _is_ephemeral_message(m)]
    if not no_persist_lower:
        return filtered

    redacted_ids = _collect_no_persist_call_ids(filtered, no_persist_lower)
    if not redacted_ids:
        return filtered

    for msg in filtered:
        content = (
            msg.get("content")
            if isinstance(msg, dict)
            else getattr(msg, "content", None)
        )
        if not isinstance(content, list):
            continue
        for block in content:
            _redact_block(block, redacted_ids)
    return filtered


def _list_needs_sanitization(
    messages: list[Any],
    no_persist_lower: set[str],
) -> bool:
    for msg in messages:
        if _is_ephemeral_message(msg):
            return True
    if not no_persist_lower:
        return False
    return bool(_collect_no_persist_call_ids(messages, no_persist_lower))


def sanitize_state_for_persistence(
    state_dict: dict[str, Any],
    no_persist_tools: Collection[str] | None = None,
) -> dict[str, Any]:
    """Return a deep-copied state dict safe for disk persistence.

    Fast-paths without deep copying when no ephemeral messages or matching
    ``no_persist`` tool calls are present.
    """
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

    # AgentScope 2.0 state_dict stores conversation history under
    # ``state.context`` or ``memory.content`` depending on backend.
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
