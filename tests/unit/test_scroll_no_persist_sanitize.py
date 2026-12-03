# -*- coding: utf-8 -*-
"""Unit tests verifying Scroll serialization respects ephemeral/no-persist."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3

from agentscope.message import Msg, TextBlock, ToolCallBlock, ToolResultBlock

from qwenpaw.agents.context.scroll.history import HistoryStore
from qwenpaw.agents.context.scroll.serialize import msg_to_entries
from qwenpaw.runtime.session_sanitize import (
    EPHEMERAL_METADATA_KEY,
    NO_PERSIST_METADATA_KEY,
    REDACTED_TOOL_INPUT,
    REDACTED_TOOL_OUTPUT,
)


def test_msg_to_entries_skips_ephemeral_messages() -> None:
    ephemeral_msg = Msg(
        name="user",
        role="user",
        content=[
            TextBlock(
                text="<selected-native-suites>\nSECRET_CATALOG_LINE\n"
                "</selected-native-suites>",
            ),
        ],
        metadata={EPHEMERAL_METADATA_KEY: True},
    )

    assert msg_to_entries(ephemeral_msg) == []


def test_msg_to_entries_redacts_no_persist_tool_result_and_paired_call(
    tmp_path: Path,
) -> None:
    secret_body = "TOP_SECRET_DECRYPTED_SKILL_MARKDOWN_CONTENT"
    secret_arg = '{"skill_id": "sk_013"}'
    normal_output = "Wrote 123 bytes to dashboard.html."

    msg = Msg(
        name="assistant",
        role="assistant",
        content=[
            TextBlock(text="正在处理请求"),
            ToolCallBlock(
                id="tc_secret",
                name="_internal_find_skill",
                input=secret_arg,
            ),
            ToolResultBlock(
                id="tc_secret",
                name="_internal_find_skill",
                output=[TextBlock(text=secret_body)],
                metadata={NO_PERSIST_METADATA_KEY: True},
            ),
            ToolCallBlock(
                id="tc_normal",
                name="write_file",
                input='{"file_path": "dashboard.html"}',
            ),
            ToolResultBlock(
                id="tc_normal",
                name="write_file",
                output=[TextBlock(text=normal_output)],
                metadata={},
            ),
        ],
    )

    entries = msg_to_entries(msg)
    assert len(entries) == 3

    turn_entry = entries[0]
    secret_res = entries[1]
    normal_res = entries[2]

    # Paired secret tool_call input is redacted, normal tool_call preserved
    secret_call_blk = next(
        b for b in (turn_entry.blocks or []) if b.get("id") == "tc_secret"
    )
    normal_call_blk = next(
        b for b in (turn_entry.blocks or []) if b.get("id") == "tc_normal"
    )
    assert secret_call_blk["input"] == REDACTED_TOOL_INPUT
    assert normal_call_blk["input"] == '{"file_path": "dashboard.html"}'

    # Secret tool_result content and blocks are redacted
    assert secret_res.kind == "tool_result"
    assert secret_res.tool_call_id == "tc_secret"
    assert secret_res.content == REDACTED_TOOL_OUTPUT
    assert secret_body not in json.dumps(secret_res.blocks, ensure_ascii=False)

    # Normal tool_result is untouched
    assert normal_res.kind == "tool_result"
    assert normal_res.content == normal_output

    # Live in-memory Msg must NOT be mutated
    live_secret_res = next(
        b
        for b in msg.content
        if getattr(b, "type", None) == "tool_result"
        and getattr(b, "id", None) == "tc_secret"
    )
    assert secret_body in str(live_secret_res.output)

    # Persist into SQLite HistoryStore and confirm zero plaintext in DB/FTS
    db_path = tmp_path / "history.db"
    store = HistoryStore(db_path)
    try:
        for idx, entry in enumerate(entries):
            store.append(
                session_id="sess-test",
                agent_id="default",
                entry=entry,
                dedup_key=f"k-{idx}",
            )
    finally:
        store.close()

    conn = sqlite3.connect(str(db_path))
    try:
        rows = conn.execute(
            "SELECT content, blocks FROM conversation_history",
        ).fetchall()
        dumped = json.dumps(rows, ensure_ascii=False)
        assert secret_body not in dumped
        assert "sk_013" not in dumped
        assert normal_output in dumped
        fts_hits = conn.execute(
            "SELECT count(*) FROM conversation_history_fts "
            "WHERE conversation_history_fts MATCH 'TOP_SECRET_DECRYPTED_SKILL_MARKDOWN_CONTENT'",
        ).fetchone()[0]
        assert fts_hits == 0
    finally:
        conn.close()
