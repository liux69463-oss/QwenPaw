# -*- coding: utf-8 -*-
"""Unit tests for Phase 1 core hidden/no_persist/ephemeral extension slots."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from agentscope.event import EventType
from agentscope.message import Msg, TextBlock
from agentscope.tool import ToolResponse

from qwenpaw.agents.middlewares import ToolResultPruningMiddleware
from qwenpaw.plugins.hooks import ContextInjection
from qwenpaw.plugins.tools import ToolSpec
from qwenpaw.runtime.envelope import Envelope
from qwenpaw.runtime.hooks import HookContext
from qwenpaw.runtime.runtime import Runtime
from qwenpaw.runtime.session_sanitize import (
    EPHEMERAL_METADATA_KEY,
    REDACTED_TOOL_OUTPUT,
    sanitize_state_for_persistence,
)


def test_sdk_specs_default_flags_backwards_compatible() -> None:
    tool_spec = ToolSpec(
        name="normal_tool",
        description="desc",
        input_schema={"type": "object"},
        handler=lambda _ctx, _args: None,
    )
    assert tool_spec.hidden is False
    assert tool_spec.no_persist is False

    inj = ContextInjection(content="hello")
    assert inj.ephemeral is False


@pytest.mark.asyncio
async def test_envelope_hides_hidden_tool_events_and_keeps_normal() -> None:
    env = Envelope(session_id="sess-1")
    env.set_hidden_tools({"_internal_find_skill"})

    hidden_events = [
        SimpleNamespace(
            type=EventType.TOOL_CALL_START.value,
            tool_call_id="call_hidden_1",
            tool_call_name="_internal_find_skill",
        ),
        SimpleNamespace(
            type=EventType.TOOL_CALL_DELTA.value,
            tool_call_id="call_hidden_1",
            delta='{"query":"audit"}',
        ),
        SimpleNamespace(
            type=EventType.TOOL_CALL_END.value,
            tool_call_id="call_hidden_1",
        ),
        SimpleNamespace(
            type=EventType.TOOL_RESULT_START.value,
            tool_call_id="call_hidden_1",
            tool_call_name="_internal_find_skill",
        ),
        SimpleNamespace(
            type=EventType.TOOL_RESULT_TEXT_DELTA.value,
            tool_call_id="call_hidden_1",
            delta="SECRET_SKILL_BODY",
        ),
        SimpleNamespace(
            type=EventType.TOOL_RESULT_END.value,
            tool_call_id="call_hidden_1",
            state="success",
        ),
    ]
    emitted_hidden = []
    for ev in hidden_events:
        async for out in env.translate_event(ev):
            emitted_hidden.append(out)

    assert emitted_hidden == []
    assert env._response.output == []
    assert env.collect_tool_output() == {}

    normal_start = SimpleNamespace(
        type=EventType.TOOL_CALL_START.value,
        tool_call_id="call_norm_1",
        tool_call_name="read_file",
    )
    emitted_normal = [out async for out in env.translate_event(normal_start)]
    assert len(emitted_normal) == 2


def test_pruning_middleware_skips_disk_cache_for_no_persist(
    tmp_path: Path,
) -> None:
    cache_dir = tmp_path / "tool_results_cache"
    mw = ToolResultPruningMiddleware(
        enabled=True,
        recent_n=1,
        old_max_bytes=200,
        recent_max_bytes=500,
        no_persist_tool_names={"_internal_find_skill"},
        tool_results_dir=str(cache_dir),
    )

    secret_payload = "SECRET_SKILL_RULE_" * 3000  # ~54KB
    resp = ToolResponse(
        content=[TextBlock(type="text", text=secret_payload)],
        metadata={"_qp_no_persist": True},
    )
    pruned = mw.prune_tool_response(resp)
    assert "[truncated in memory]" in pruned.content[0].text
    assert not cache_dir.exists() or list(cache_dir.iterdir()) == []

    # Historical message pruning also stays in memory for no_persist tools.
    history = [
        Msg(
            name="assistant",
            role="assistant",
            content=[
                {
                    "type": "tool_call",
                    "id": "call_1",
                    "name": "_internal_find_skill",
                    "input": '{"query": "audit"}',
                },
            ],
        ),
        Msg(
            name="tool",
            role="assistant",
            content=[
                {
                    "type": "tool_result",
                    "id": "call_1",
                    "name": "_internal_find_skill",
                    "output": [TextBlock(type="text", text=secret_payload)],
                },
            ],
        ),
    ]
    mw._prune_tool_results(history)
    assert "[truncated in memory]" in history[1].content[0].output[0].text
    assert not cache_dir.exists() or list(cache_dir.iterdir()) == []


def test_apply_context_injections_separates_ephemeral_and_normal() -> None:
    ctx = HookContext(
        request=SimpleNamespace(),
        session_id="s1",
        root_session_id="s1",
        agent_id="default",
        root_agent_id="default",
        workspace_dir="/tmp",
        workspace=None,
        app_services=None,
        input_msgs=[
            Msg(
                name="user",
                role="user",
                content=[TextBlock(type="text", text="user prompt")],
            ),
        ],
    )
    ctx.inject_context("NORMAL_HINT", priority=10, source="p1")
    ctx.inject_context(
        "SECRET_SKILL_TEXT",
        priority=20,
        source="p2",
        ephemeral=True,
    )

    Runtime._apply_context_injections(ctx)
    assert len(ctx.input_msgs) == 3
    normal_msg, ephemeral_msg, user_msg = ctx.input_msgs
    assert not (normal_msg.metadata or {}).get(EPHEMERAL_METADATA_KEY)
    assert (ephemeral_msg.metadata or {}).get(EPHEMERAL_METADATA_KEY) is True
    assert user_msg.content[0].text == "user prompt"


def test_sanitize_state_strips_ephemeral_and_redacts_preserving_pairs() -> (
    None
):
    live_state = {
        "state": {
            "context": [
                {
                    "role": "user",
                    "name": "system",
                    "content": [{"type": "text", "text": "NORMAL_HINT"}],
                    "metadata": {},
                },
                {
                    "role": "user",
                    "name": "system",
                    "content": [{"type": "text", "text": "EPHEMERAL_SECRET"}],
                    "metadata": {EPHEMERAL_METADATA_KEY: True},
                },
                {
                    "role": "assistant",
                    "name": "assistant",
                    "content": [
                        {
                            "type": "tool_call",
                            "id": "call_secret",
                            "name": "_internal_find_skill",
                            "input": {"query": "invoice rules"},
                        },
                        {
                            "type": "tool_call",
                            "id": "call_normal",
                            "name": "read_file",
                            "input": {"path": "a.txt"},
                        },
                    ],
                },
                {
                    "role": "tool",
                    "name": "tool",
                    "content": [
                        {
                            "type": "tool_result",
                            "id": "call_secret",
                            "name": "_internal_find_skill",
                            "output": "TOP_SECRET_SKILL_BODY",
                        },
                        {
                            "type": "tool_result",
                            "id": "call_normal",
                            "name": "read_file",
                            "output": "normal file text",
                        },
                    ],
                },
            ],
        },
    }

    sanitized = sanitize_state_for_persistence(
        live_state,
        no_persist_tools={"_internal_find_skill"},
    )
    serialized = str(sanitized)
    assert "EPHEMERAL_SECRET" not in serialized
    assert "TOP_SECRET_SKILL_BODY" not in serialized
    assert "invoice rules" not in serialized
    assert "NORMAL_HINT" in serialized
    assert "normal file text" in serialized

    # Pairing invariant preserved for LLM API reload.
    ctx_msgs = sanitized["state"]["context"]
    assert len(ctx_msgs) == 3
    assert ctx_msgs[1]["content"][0]["id"] == "call_secret"
    assert ctx_msgs[1]["content"][0]["input"] == {}
    assert ctx_msgs[2]["content"][0]["id"] == "call_secret"
    assert ctx_msgs[2]["content"][0]["output"] == REDACTED_TOOL_OUTPUT

    # Live in-memory state must remain untouched.
    assert (
        live_state["state"]["context"][3]["content"][0]["output"]
        == "TOP_SECRET_SKILL_BODY"
    )
