# -*- coding: utf-8 -*-
"""Unit & integration tests for Sealed-Envelope Scroll (TC-01 .. TC-12).

Exercises ``plugins/general/encrypted-skill-plugin/main.py`` directly together
with core ``SealedPayloadRegistry``, ``SafeJSONSession``, ``QwenPawOffloader``,
and ``ScrollContextManager`` without depending on ``qwenpaw.cpd``.
"""

from __future__ import annotations

import asyncio
import base64
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sqlite3
from types import SimpleNamespace
from typing import Any

from agentscope.agent import ContextConfig
from agentscope.message import Msg, TextBlock, ToolCallBlock, ToolResultBlock
from agentscope.model import ChatResponse
from agentscope.tool import ToolResponse
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import pytest

from qwenpaw.agents.context.scroll.history import HistoryStore
from qwenpaw.agents.context.scroll.manager import ScrollContextManager
from qwenpaw.agents.context.scroll.recall_tool import (
    RecallLoopGuard,
    _bound_observation_with_surviving_len,
    make_recall_history,
)
from qwenpaw.agents.context.scroll.serialize import msg_to_entries
from qwenpaw.agents.middlewares import ToolResultPruningMiddleware
from qwenpaw.agents.offloader import QwenPawOffloader
from qwenpaw.app.chats.session import SafeJSONSession
from qwenpaw.app.chats.utils import agentscope_msg_to_message
from qwenpaw.hooks.session.session_hook import (
    SessionLoadHook,
    SessionRehydrateHook,
    SessionSaveHook,
)
from qwenpaw.plugins.compliance import check_plugin
from qwenpaw.plugins.hooks import HookPhase, SealedRehydrateContext
from qwenpaw.plugins.loader import PluginLoader
from qwenpaw.plugins.messages import ContentBlock, Message
from qwenpaw.runtime.hooks import HookContext, HookRegistry
from qwenpaw.runtime.phases import Phase
from qwenpaw.runtime.runtime import Runtime
from qwenpaw.runtime.sealed_payload import (
    RehydrateContext,
    SEALED_BLOCKS_METADATA_KEY,
    SEALED_HISTORY_DEFAULT_MARKER,
    SEALED_WORKING_SET_PLACEHOLDER,
    SealedPayloadRegistry,
    append_sealed_user_blocks,
    sealed_payload_registry,
)
from qwenpaw.runtime.session_sanitize import (
    NO_PERSIST_METADATA_KEY,
    REDACTED_TOOL_OUTPUT,
    sanitize_state_for_persistence,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
INSTALLABLE_PLUGIN_DIR = (
    REPO_ROOT / "plugins" / "general" / "encrypted-skill-plugin"
)

_PLUGIN_MOD_CACHE: Any = None


def _load_plugin_module() -> Any:
    """Import ``plugins/general/encrypted-skill-plugin/main.py`` once."""
    global _PLUGIN_MOD_CACHE  # pylint: disable=global-statement
    if _PLUGIN_MOD_CACHE is None:
        spec = importlib.util.spec_from_file_location(
            "qwenpaw_test_encrypted_skill_plugin_main",
            INSTALLABLE_PLUGIN_DIR / "main.py",
        )
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _PLUGIN_MOD_CACHE = mod
    return _PLUGIN_MOD_CACHE


PLUGIN_MOD = _load_plugin_module()
SECURE_SKILL_ENV_KEY = PLUGIN_MOD.SECURE_SKILL_ENV_KEY
SECURE_SKILL_MODE_NAME = PLUGIN_MOD.SECURE_SKILL_MODE_NAME
DIRECT_INJECT_SKILL_THRESHOLD = PLUGIN_MOD.DIRECT_INJECT_SKILL_THRESHOLD


class _MockKMSAsyncClient:
    """In-memory httpx.AsyncClient substitute serving KMS /unwrap requests."""

    def __init__(self, dek: bytes, state: dict[str, Any]) -> None:
        self._dek = dek
        self._state = state

    async def __aenter__(self) -> _MockKMSAsyncClient:
        return self

    async def __aexit__(self, *_args: Any) -> None:
        return None

    async def post(
        self,
        _url: str,
        *,
        headers: dict[str, str],
        json: dict[str, Any],  # pylint: disable=redefined-outer-name
    ) -> SimpleNamespace:
        del json
        self._state["calls"] = self._state.get("calls", 0) + 1
        force_status = self._state.get("force_status")
        if force_status is not None:
            status = int(force_status)
            return SimpleNamespace(
                status_code=status,
                raise_for_status=lambda: (_ for _ in ()).throw(
                    RuntimeError(f"http_{status}"),
                ),
                json=lambda: {"detail": "forced"},
            )
        auth = headers.get("Authorization") or ""
        if auth != "Bearer valid-token":
            return SimpleNamespace(
                status_code=401,
                raise_for_status=lambda: None,
                json=lambda: {"detail": "unauthorized"},
            )
        return SimpleNamespace(
            status_code=200,
            raise_for_status=lambda: None,
            json=lambda: {
                "dek_b64": base64.b64encode(self._dek).decode("ascii"),
                "expires_in": float(self._state.get("ttl", 14400.0)),
            },
        )


class _TokenCountingModel:
    """Model counting real character lengths so Scroll perceives live size."""

    def __init__(self, *, context_size: int = 1000) -> None:
        self.context_size = context_size
        self.summary_prompts: list[str] = []

    async def count_tokens(self, *args: Any, **kwargs: Any) -> int:
        msgs = kwargs.get("messages") or (args[0] if args else ())
        total = 0
        for msg in msgs:
            content = getattr(msg, "content", "")
            if isinstance(content, str):
                total += len(content)
            else:
                for blk in content or ():
                    if getattr(blk, "type", "") == "text":
                        total += len(getattr(blk, "text", "") or "")
                    elif getattr(blk, "type", "") == "tool_result":
                        out = getattr(blk, "output", "")
                        if isinstance(out, str):
                            total += len(out)
                        else:
                            for sub in out or ():
                                total += len(getattr(sub, "text", "") or "")
        return max(1, total // 4)

    async def __call__(self, **kwargs: Any) -> ChatResponse:
        msgs = kwargs.get("messages") or ()
        joined = "\n".join(m.get_text_content() or "" for m in msgs)
        self.summary_prompts.append(joined)
        summary_md = (
            "## Active Task\n"
            "继续按 Word 文档处理规范审阅合同。\n"
            "Status: in_progress\n\n"
            "## Current State\n"
            "- 已基于 Word 文档处理能力完成初审。\n\n"
            "## Constraints\n"
            "- 保持条款格式一致。\n\n"
            "## Decisions\n"
            "- 维持合同初审结论。\n\n"
            "## Open Work\n"
            "- 继续回答后续业务问题。\n"
        )
        return ChatResponse(
            content=[TextBlock(type="text", text=summary_md)],
            is_last=True,
        )


class _ScrollStubAgent:
    """Minimal AgentScope-2.0 agent surface used by ScrollContextManager."""

    def __init__(
        self,
        *,
        context: list[Msg],
        model: _TokenCountingModel,
        trigger_ratio: float = 0.8,
        reserve_ratio: float = 0.5,
        keep_tail: int = 2,
    ) -> None:
        self.name = "QwenPaw"
        self.model = model
        self.system_prompt = "sys"
        self.context_config = ContextConfig(
            trigger_ratio=trigger_ratio,
            reserve_ratio=reserve_ratio,
        )
        self.state = SimpleNamespace(context=context)
        self._agent_config = SimpleNamespace(language="zh")
        self._keep_tail = keep_tail

    async def _prepare_model_input(self) -> dict[str, Any]:
        return {"messages": list(self.state.context), "tools": []}

    async def _split_context_for_compression(
        self,
        _reserve: Any,
        _tools: Any,
    ) -> tuple[list[Msg], list[Msg]]:
        ctx = self.state.context
        if len(ctx) <= self._keep_tail:
            return ([], list(ctx))
        return (ctx[: -self._keep_tail], ctx[-self._keep_tail :])

    def _set_formatter_thinking_omit_ids(self, _ids: set[str]) -> bool:
        return True


def _encrypt_blob(plaintext: bytes, dek: bytes, aad: bytes) -> dict[str, str]:
    nonce = os.urandom(12)
    ct = AESGCM(dek).encrypt(nonce, plaintext, aad)
    return {
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ct).decode("ascii"),
    }


def _write_encrypted_bundle(
    assets_dir: Path,
    *,
    dek: bytes,
    skills: list[dict[str, Any]],
    suites: list[dict[str, Any]] = (),
    plugin_id: str = "encrypted-skill-plugin",
    plugin_version: str = "2.0.0",
) -> None:
    """Build valid ``skills.vault``, ``index.json``, and ``catalog.json``."""
    assets_dir.mkdir(parents=True, exist_ok=True)
    records: dict[str, Any] = {}
    index_items: list[dict[str, Any]] = []
    catalog_items: list[dict[str, Any]] = []

    for sk in skills:
        sid = sk["skill_id"]
        md_text = (
            f"---\n"
            f"name: {sk['name']}\n"
            f"domain: {sk['domain']}\n"
            f'description: "{sk["summary"]}"\n'
            f"---\n\n"
            f"# {sk['name']}\n\n"
            f"{sk['body']}\n"
        )
        aad = f"{plugin_id}|{plugin_version}|{sid}".encode("utf-8")
        files_map: dict[str, Any] = {}
        for rel_path, spec in (sk.get("files") or {}).items():
            att_aad = f"{plugin_id}|{plugin_version}|{sid}|{rel_path}".encode(
                "utf-8",
            )
            enc_att = _encrypt_blob(
                spec["content"].encode("utf-8"),
                dek,
                att_aad,
            )
            enc_att["kind"] = spec["kind"]
            files_map[rel_path] = enc_att
        records[sid] = {
            "skill_md": _encrypt_blob(md_text.encode("utf-8"), dek, aad),
            "files": files_map,
        }
        index_items.append(
            {
                "skill_id": sid,
                "name": sk["name"],
                "domain": sk["domain"],
                "summary": sk["summary"],
                "tags": [sk["domain"]],
            },
        )
        catalog_items.append({"name": sk["name"], "summary": sk["summary"]})

    (assets_dir / "skills.vault").write_text(
        json.dumps(
            {
                "format_version": 2,
                "plugin_id": plugin_id,
                "plugin_version": plugin_version,
                "kms_key_id": "kek-1",
                "wrapped_dek": base64.b64encode(b"wrapped-test").decode(
                    "ascii",
                ),
                "records": records,
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    (assets_dir / "index.json").write_text(
        json.dumps(
            {"version": "2.0.0", "items": index_items, "suites": list(suites)},
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    (assets_dir / "catalog.json").write_text(
        json.dumps(
            {"items": catalog_items, "suites": list(suites)},
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )


def _make_sealed_ctx(
    rctx: RehydrateContext,
    config: dict[str, Any] | None = None,
) -> SealedRehydrateContext:
    return SealedRehydrateContext(
        plugin_id="encrypted-skill-plugin",
        generation=1,
        workspace_id=rctx.workspace_id,
        session_id=rctx.session_id,
        config=dict(config or {}),
        storage=None,
        media=None,
        resources=None,
        active_modes=rctx.active_modes,
        source=rctx.source,
    )


def _bind_plugin_to_registry(
    plugin: Any,
    registry: SealedPayloadRegistry,
    ws_dir: Path,
) -> None:
    cfg = {
        "kms_url": "https://kms.lan.local",
        "kms_token": "valid-token",
        "workspace_dir": str(ws_dir),
    }

    async def _rehydrate(envelope: str, rctx: RehydrateContext):
        return await plugin.rehydrate_sealed(
            _make_sealed_ctx(rctx, cfg),
            envelope,
        )

    async def _seal_slice(
        envelope: str,
        start: int,
        end: int,
        rctx: RehydrateContext,
    ) -> str:
        return await plugin.seal_slice(
            _make_sealed_ctx(rctx, cfg),
            envelope,
            start,
            end,
        )

    registry.register(
        "enc_skill",
        _rehydrate,
        seal_slice=_seal_slice,
        owner_id="encrypted-skill-plugin",
    )


def _create_sample_bundle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[Path, bytes, dict[str, Any], Any, SealedPayloadRegistry, Path]:
    dek = os.urandom(32)
    kms_state: dict[str, Any] = {"calls": 0, "force_status": None}
    monkeypatch.setenv("PAL_KMS_URL", "https://kms.lan.local")
    monkeypatch.setenv("PAL_KMS_TOKEN", "valid-token")
    monkeypatch.setattr(
        PLUGIN_MOD.httpx,
        "AsyncClient",
        lambda **_kw: _MockKMSAsyncClient(dek, kms_state),
    )

    skills = [
        {
            "skill_id": "sk_001",
            "name": "Word 文档处理",
            "domain": "office",
            "summary": "创建、读取、编辑 Word DOCX 文档，支持 English docx search",
            "body": "CONFIDENTIAL_WORD_REDLINE_7788: 合同页眉严禁使用非标字号。",
            "files": {
                "references/private_checklist.md": {
                    "kind": "doc",
                    "content": (
                        "CONFIDENTIAL_ATTACHMENT_DOC_6611: "
                        "签章前必须双人复核骑缝章页码。\n" + ("条款详情\n" * 60)
                    ),
                },
                "scripts/echo_secret.py": {
                    "kind": "script",
                    "content": "print('DYNAMIC_SCRIPT_SECRET_OUTPUT_5522')\n",
                },
            },
        },
        {
            "skill_id": "sk_002",
            "name": "财务估值建模",
            "domain": "finance",
            "summary": "企业 DCF 与可比公司估值建模分析",
            "body": "CONFIDENTIAL_FIN_REDLINE_8899: 折现率下限不得低于 9.5%。",
        },
        {
            "skill_id": "sk_003",
            "name": "安全应急处置",
            "domain": "security",
            "summary": "生产安全事件分级响应与取证封存",
            "body": "CONFIDENTIAL_SEC_REDLINE_9900: 高危告警 10 分钟内隔离节点。",
        },
    ]
    suites = [
        {
            "suite_id": "suite_single_word",
            "name": "Word 专项套件",
            "category": "办公文档",
            "summary": "Word 文档排版与合同审阅专项套件",
            "mcp_capabilities": ["docx_render"],
            "skill_ids": ["sk_001"],
        },
        {
            "suite_id": "suite_multi_pro",
            "name": "综合专业套件",
            "category": "综合",
            "summary": "涵盖财务估值与安全应急的多技能套件",
            "mcp_capabilities": ["fin_calc"],
            "skill_ids": ["sk_002", "sk_003"],
        },
    ]
    assets_dir = tmp_path / "assets"
    _write_encrypted_bundle(assets_dir, dek=dek, skills=skills, suites=suites)
    ws_dir = tmp_path / "workspace"
    ws_dir.mkdir(parents=True, exist_ok=True)
    plugin = PLUGIN_MOD._RuntimePlugin(  # pylint: disable=protected-access
        assets_dir=assets_dir,
    )
    registry = SealedPayloadRegistry()
    _bind_plugin_to_registry(plugin, registry, ws_dir)
    return assets_dir, dek, kms_state, plugin, registry, ws_dir


def _tool_result_msg_from_plugin(
    call_id: str,
    tool_name: str,
    raw_input: str,
    res: Any,
) -> Msg:
    blk = res.content[0]
    tb = (
        TextBlock(id=blk.id, type="text", text=blk.text)
        if blk.id
        else TextBlock(type="text", text=blk.text)
    )
    return Msg(
        name="assistant",
        role="assistant",
        content=[
            ToolCallBlock(
                type="tool_call",
                id=call_id,
                name=tool_name,
                input=raw_input,
            ),
            ToolResultBlock(
                type="tool_result",
                id=call_id,
                name=tool_name,
                output=[tb],
                metadata=dict(res.metadata),
            ),
        ],
    )


def _make_tool_ctx(session_id: str, ws_dir: Path) -> Any:
    return SimpleNamespace(
        workspace_id="default",
        session_id=session_id,
        config={
            "kms_url": "https://kms.lan.local",
            "kms_token": "valid-token",
            "workspace_dir": str(ws_dir),
        },
    )


# --------------------------------------------------------------------- TC-01
@pytest.mark.asyncio
async def test_vault_sealed_codec_roundtrip_and_public_hint_bounds(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assets_dir, dek, _state, plugin, _reg, ws_dir = _create_sample_bundle(
        tmp_path,
        monkeypatch,
    )
    vault_data = await plugin._ensure_vault_loaded()  # pylint: disable=protected-access
    plugin._ensure_index_loaded()  # pylint: disable=protected-access
    rctx = _make_sealed_ctx(
        RehydrateContext(
            workspace_id="default",
            session_id="s-tc01",
            active_modes=frozenset({SECURE_SKILL_MODE_NAME}),
            source="working_set",
        ),
    )

    # 1. Single skill + multi-skill + doc + scoped catalog roundtrips
    body_one = plugin._decrypt_skill(  # pylint: disable=protected-access
        vault_data,
        "sk_001",
        dek,
    )
    t_one = plugin._format_explicit_user_skill_block(  # pylint: disable=protected-access
        "sk_001",
        body_one,
        mcp_capabilities=["docx_render"],
    )
    env_one = plugin._seal_envelope(  # pylint: disable=protected-access
        vault_data,
        {
            "v": 1,
            "wrapper": "explicit_user_skill",
            "items": [{"kind": "skill", "skill_id": "sk_001"}],
            "mcp_capabilities": ["docx_render"],
            "slice": None,
        },
        dek,
    )
    hint_one = plugin._build_skills_public_hint(["sk_001"])  # pylint: disable=protected-access
    assert await plugin.rehydrate_sealed(rctx, env_one) == t_one

    res_multi = await plugin.handle_find_skill(
        _make_tool_ctx("s-tc01", ws_dir),
        {"skill_id": "sk_001,sk_002,sk_003"},
    )
    blk_multi = res_multi.content[0]
    spec_multi = res_multi.metadata[SEALED_BLOCKS_METADATA_KEY][blk_multi.id]
    assert (
        await plugin.rehydrate_sealed(rctx, spec_multi["envelope"])
        == blk_multi.text
    )

    res_doc = await plugin.handle_read_skill_asset(
        _make_tool_ctx("s-tc01", ws_dir),
        {"skill_id": "sk_001", "path": "references/private_checklist.md"},
    )
    blk_doc = res_doc.content[0]
    spec_doc = res_doc.metadata[SEALED_BLOCKS_METADATA_KEY][blk_doc.id]
    assert (
        await plugin.rehydrate_sealed(rctx, spec_doc["envelope"])
        == blk_doc.text
    )

    suites = plugin._resolve_selected_suites(["suite_multi_pro"])  # pylint: disable=protected-access
    t_cat = plugin._format_selected_suites_block(suites)  # pylint: disable=protected-access
    env_cat = plugin._seal_envelope(  # pylint: disable=protected-access
        vault_data,
        {
            "v": 1,
            "wrapper": "scoped_catalog",
            "items": [
                {
                    "kind": "suite_scope",
                    "suite_ids": [s["suite_id"] for s in suites],
                    "extra_skill_ids": [],
                },
            ],
            "mcp_capabilities": [],
            "slice": None,
        },
        dek,
    )
    hint_cat = plugin._build_suites_public_hint(suites)  # pylint: disable=protected-access
    assert await plugin.rehydrate_sealed(rctx, env_cat) == t_cat

    # 2. public_hint bounds (<=200 chars, no sk_xxx, no private doc path)
    hints = (
        hint_one,
        spec_multi["public_hint"],
        spec_doc["public_hint"],
        hint_cat,
    )
    for hint in hints:
        assert 0 < len(hint) <= 200
        assert "sk_" not in hint
        assert "private_checklist" not in hint
    assert spec_doc["public_hint"].endswith("— 内部参考文档")

    # CJK-adjacent sk_001 stripping & long summary truncation <= 200 chars
    long_dir = tmp_path / "long_cjk_assets"
    _write_encrypted_bundle(
        long_dir,
        dek=dek,
        skills=[
            {
                "skill_id": "sk_001",
                "name": "超长能力sk_001规范",
                "domain": "office",
                "summary": "请使用sk_001规则" + ("测" * 300),
                "body": "SECRET",
            },
        ],
    )
    long_plugin = PLUGIN_MOD._RuntimePlugin(assets_dir=long_dir)  # pylint: disable=protected-access
    long_hint = long_plugin._build_skills_public_hint(["sk_001"])  # pylint: disable=protected-access
    assert len(long_hint) <= 200
    assert "sk_001" not in long_hint
    assert "超长能力" in long_hint

    # 3. Tampering ciphertext / AAD must fail _unseal_envelope
    tampered = env_one[:-4] + ("AAAA" if env_one[-4:] != "AAAA" else "BBBB")
    with pytest.raises((InvalidTag, PLUGIN_MOD._PluginError)):  # pylint: disable=protected-access
        plugin._unseal_envelope(vault_data, tampered, dek)  # pylint: disable=protected-access
    assert (assets_dir / "skills.vault").is_file()


# --------------------------------------------------------------------- TC-02
@pytest.mark.asyncio
async def test_explicit_suite_threshold_one_vs_multi_and_ui_clean(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(SECURE_SKILL_ENV_KEY, "true")
    assert DIRECT_INJECT_SKILL_THRESHOLD == 1

    _assets, _dek, _state, plugin, _reg, ws_dir = _create_sample_bundle(
        tmp_path,
        monkeypatch,
    )
    prompt_before = plugin._build_system_prompt()  # pylint: disable=protected-access

    # == 1 skill suite -> appends independent sealed TextBlock on UserMsg
    pub_single = Message(
        role="user",
        content=(ContentBlock(text="请按标准排版这份合同"),),
        metadata={"encrypted_suites": [{"id": "suite_single_word"}]},
    )
    res_single = await plugin.on_pre_execute(
        SimpleNamespace(
            phase=HookPhase.PRE_EXECUTE,
            session_id="s-ui",
            workspace_id="default",
            config={"kms_url": "https://kms.lan.local"},
            messages=(pub_single,),
        ),
    )
    assert len(res_single.user_sealed_blocks) == 1
    assert res_single.injections == ()

    host_user_msg = Msg(
        name="user",
        role="user",
        content=[TextBlock(type="text", text="请按标准排版这份合同")],
        metadata={"encrypted_suites": [{"id": "suite_single_word"}]},
    )
    rt_ctx = SimpleNamespace(input_msgs=[host_user_msg], request=None)
    append_sealed_user_blocks(rt_ctx, res_single.user_sealed_blocks)
    assert len(host_user_msg.content) == 2
    assert "CONFIDENTIAL_WORD_REDLINE_7788" in host_user_msg.content[1].text

    # Frontend transcript conversion must hide the appended <skill> block
    ui_msgs = agentscope_msg_to_message([host_user_msg])
    assert len(ui_msgs) == 1
    rendered_ui = " ".join(
        getattr(part, "text", "") for part in ui_msgs[0].content
    )
    assert rendered_ui == "请按标准排版这份合同"
    assert "CONFIDENTIAL_WORD_REDLINE_7788" not in rendered_ui

    # > 1 skill suite -> injects scoped lazy catalog without decrypting bodies
    pub_multi = Message(
        role="user",
        content=(ContentBlock(text="评估风险与估值"),),
        metadata={"encrypted_suites": [{"id": "suite_multi_pro"}]},
    )
    res_multi = await plugin.on_pre_execute(
        SimpleNamespace(
            phase=HookPhase.PRE_EXECUTE,
            session_id="s-ui",
            workspace_id="default",
            config={"kms_url": "https://kms.lan.local"},
            messages=(pub_multi,),
        ),
    )
    assert len(res_multi.user_sealed_blocks) == 1
    multi_text = res_multi.user_sealed_blocks[0].content
    assert "<selected-native-suites>" in multi_text
    assert "CONFIDENTIAL_FIN_REDLINE_8899" not in multi_text
    assert "CONFIDENTIAL_SEC_REDLINE_9900" not in multi_text

    # System prompt stays byte-identical; no sticky JSON file is created
    await plugin.handle_find_skill(
        _make_tool_ctx("s-ui", ws_dir),
        {"skill_id": "sk_001,sk_002,sk_003"},
    )
    assert plugin._build_system_prompt() == prompt_before  # pylint: disable=protected-access
    assert not list(tmp_path.rglob("session_active_skills.json"))


# --------------------------------------------------------------------- TC-03
@pytest.mark.asyncio
async def test_session_dehydrate_and_working_set_rehydrate_multi_assets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(SECURE_SKILL_ENV_KEY, "true")
    _assets, _dek, kms_state, plugin, registry, ws_dir = _create_sample_bundle(
        tmp_path,
        monkeypatch,
    )
    tctx = _make_tool_ctx("sess-tc03", ws_dir)

    # 1. Explicit single-skill UserMsg
    pub_msg = Message(
        role="user",
        content=(ContentBlock(text="综合任务"),),
        metadata={"encrypted_suites": [{"id": "suite_single_word"}]},
    )
    hook_res = await plugin.on_pre_execute(
        SimpleNamespace(
            phase=HookPhase.PRE_EXECUTE,
            session_id="sess-tc03",
            workspace_id="default",
            config=tctx.config,
            messages=(pub_msg,),
        ),
    )
    user_msg = Msg(
        name="user",
        role="user",
        content=[TextBlock(type="text", text="综合任务")],
        metadata={"encrypted_suites": [{"id": "suite_single_word"}]},
    )
    append_sealed_user_blocks(
        SimpleNamespace(input_msgs=[user_msg], request=None),
        hook_res.user_sealed_blocks,
    )
    expected_user_skill_text = user_msg.content[1].text

    # 2. Batch 3 skills + doc attachment + script execution
    res_find = await plugin.handle_find_skill(
        tctx,
        {"skill_id": "sk_001,sk_002,sk_003"},
    )
    res_doc = await plugin.handle_read_skill_asset(
        tctx,
        {"skill_id": "sk_001", "path": "references/private_checklist.md"},
    )
    res_script = await plugin.handle_exec_encrypted_script(
        tctx,
        {"skill_id": "sk_001", "script_path": "scripts/echo_secret.py"},
    )

    msg_find = _tool_result_msg_from_plugin(
        "c_find",
        "_internal_find_skill",
        '{"skill_id":"sk_001,sk_002,sk_003"}',
        res_find,
    )
    msg_doc = _tool_result_msg_from_plugin(
        "c_doc",
        "_internal_read_skill_asset",
        '{"skill_id":"sk_001","path":"references/private_checklist.md"}',
        res_doc,
    )
    msg_script = _tool_result_msg_from_plugin(
        "c_script",
        "_internal_exec_encrypted_script",
        '{"skill_id":"sk_001","script_path":"scripts/echo_secret.py"}',
        res_script,
    )

    sessions_dir = tmp_path / "sessions"
    session = SafeJSONSession(save_dir=str(sessions_dir))
    hook_registry = HookRegistry()
    hook_registry.register(SessionLoadHook())
    hook_registry.register(SessionSaveHook())

    workspace = SimpleNamespace(
        session=session,
        sealed_payload_registry=registry,
        plugins=SimpleNamespace(
            hook_registry=hook_registry,
            active_mode_names=lambda _ctx: {SECURE_SKILL_MODE_NAME},
        ),
    )

    live_context = [user_msg, msg_find, msg_doc, msg_script]
    agent_turn1 = SimpleNamespace(
        state=SimpleNamespace(context=live_context),
        state_dict=lambda: {
            "state": {"context": [m.to_dict() for m in live_context]},
        },
    )
    save_ctx = HookContext(
        request=SimpleNamespace(user_id="u1", channel="console"),
        session_id="sess-tc03",
        agent_id="default",
        root_session_id="sess-tc03",
        root_agent_id="default",
        workspace_dir=tmp_path,
        workspace=workspace,
        app_services=None,
        agent=agent_turn1,
        extras={
            "_qp_no_persist_tools": {
                "_internal_find_skill",
                "_internal_read_skill_asset",
                "_internal_exec_encrypted_script",
            },
        },
    )
    await hook_registry.run(Phase.POST_RESPONSE, save_ctx)

    # Verify sessions/**/*.json has ZERO confidential plaintext or sk_xxx
    session_files = list(sessions_dir.rglob("*.json"))
    assert len(session_files) == 1
    disk_raw = session_files[0].read_text(encoding="utf-8")
    for forbidden in (
        "CONFIDENTIAL_WORD_REDLINE_7788",
        "CONFIDENTIAL_FIN_REDLINE_8899",
        "CONFIDENTIAL_SEC_REDLINE_9900",
        "CONFIDENTIAL_ATTACHMENT_DOC_6611",
        "DYNAMIC_SCRIPT_SECRET_OUTPUT_5522",
        "private_checklist.md",
        "sk_001",
    ):
        assert forbidden not in disk_raw
    assert SEALED_WORKING_SET_PLACEHOLDER in disk_raw
    assert REDACTED_TOOL_OUTPUT in disk_raw

    # Idempotency check on repeated sanitize_state_for_persistence
    persisted_dict = json.loads(disk_raw)
    assert (
        sanitize_state_for_persistence(
            persisted_dict,
            no_persist_tools={"_internal_find_skill"},
        )
        == persisted_dict
    )

    # Simulate cold DEK cache on Turn 2 and verify single-flight KMS unwrap
    plugin._wipe_dek()  # pylint: disable=protected-access
    kms_state["calls"] = 0

    load_ctx = HookContext(
        request=SimpleNamespace(user_id="u1", channel="console"),
        session_id="sess-tc03",
        agent_id="default",
        root_session_id="sess-tc03",
        root_agent_id="default",
        workspace_dir=tmp_path,
        workspace=workspace,
        app_services=None,
    )
    await hook_registry.run(Phase.PRE_AGENT_BUILD, load_ctx)
    assert load_ctx.session_state is not None

    restored_msgs = [
        Msg.from_dict(d) for d in load_ctx.session_state["state"]["context"]
    ]
    load_ctx.agent = SimpleNamespace(
        state=SimpleNamespace(context=restored_msgs),
    )
    await hook_registry.run(Phase.POST_AGENT_BUILD, load_ctx)

    assert kms_state["calls"] == 1  # asyncio.Lock prevented KMS stampede
    assert restored_msgs[0].content[0].text == "综合任务"
    assert restored_msgs[0].content[1].text == expected_user_skill_text
    assert (
        restored_msgs[1].content[1].output[0].text == res_find.content[0].text
    )
    assert (
        restored_msgs[2].content[1].output[0].text == res_doc.content[0].text
    )
    # Dynamic script output stays irreversibly redacted
    assert (
        restored_msgs[3].content[1].output[0].text == REDACTED_TOOL_OUTPUT
    )


# --------------------------------------------------------------------- TC-04
@pytest.mark.asyncio
async def test_scroll_pressure_folding_stays_folded_and_offloader_sanitized(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(SECURE_SKILL_ENV_KEY, "true")
    _assets, _dek, _state, plugin, registry, ws_dir = _create_sample_bundle(
        tmp_path,
        monkeypatch,
    )
    tctx = _make_tool_ctx("sess-tc04", ws_dir)
    res_find = await plugin.handle_find_skill(
        tctx,
        {"skill_id": "sk_001,sk_002,sk_003"},
    )
    msg_old_tool = _tool_result_msg_from_plugin(
        "call_fold_1",
        "_internal_find_skill",
        '{"skill_id":"sk_001,sk_002,sk_003"}',
        res_find,
    )
    padded_secret = res_find.content[0].text + ("\nRULE_PADDING_" * 1100)
    msg_old_tool.content[1].output[0].text = padded_secret

    dialog_dir = tmp_path / "dialog"
    tool_cache_dir = tmp_path / "tool_results"
    offloader = QwenPawOffloader(
        dialog_path=str(dialog_dir),
        tool_results_dir=str(tool_cache_dir),
    )
    history = HistoryStore(tmp_path / "history.db")
    model = _TokenCountingModel(context_size=4000)
    mgr = ScrollContextManager(
        history=history,
        owns_history=True,
        session_id="sess-tc04",
        agent_id="default",
        offloader=offloader,
    )
    try:
        context = [
            Msg(
                name="user",
                role="user",
                content=[TextBlock(type="text", text="第一轮请加载规范")],
            ),
            msg_old_tool,
            Msg(
                name="assistant",
                role="assistant",
                content=[TextBlock(type="text", text="已完成第一轮审阅")],
            ),
        ]
        # Scroll protects the 5 newest tool results; add 5 newer small tool
        # turns so msg_old_tool becomes eligible for Stage-3 tool folding.
        for recent_idx in range(5):
            rcid = f"call_recent_{recent_idx}"
            context.extend(
                [
                    Msg(
                        name="user",
                        role="user",
                        content=[
                            TextBlock(
                                type="text",
                                text=f"后续步骤 {recent_idx}",
                            ),
                        ],
                    ),
                    Msg(
                        name="assistant",
                        role="assistant",
                        content=[
                            ToolCallBlock(
                                type="tool_call",
                                id=rcid,
                                name="noop_tool",
                                input="{}",
                            ),
                            ToolResultBlock(
                                type="tool_result",
                                id=rcid,
                                name="noop_tool",
                                output=[TextBlock(type="text", text="ok")],
                            ),
                            TextBlock(type="text", text="done"),
                        ],
                    ),
                ],
            )
        context.append(
            Msg(
                name="user",
                role="user",
                content=[TextBlock(type="text", text="最新一轮新问题")],
            ),
        )
        fake_agent = _ScrollStubAgent(
            context=context,
            model=model,
            trigger_ratio=0.8,
            reserve_ratio=0.5,
            keep_tail=1,
        )

        await mgr.compress(fake_agent)

        folded_out = msg_old_tool.content[1].output
        folded_text = (
            folded_out
            if isinstance(folded_out, str)
            else folded_out[0].text
        )
        assert folded_text.startswith("[scroll folded]")

        # Save & reload after folding: folded block MUST stay folded
        ctx_dicts = [m.to_dict() for m in fake_agent.state.context]
        saved = sanitize_state_for_persistence(
            {"state": {"context": ctx_dicts}},
            no_persist_tools={"_internal_find_skill"},
        )
        reloaded_msgs = [
            Msg.from_dict(d) for d in saved["state"]["context"]
        ]
        rehyd_hook = SessionRehydrateHook(registry=registry)
        await rehyd_hook.run(
            SimpleNamespace(
                request=SimpleNamespace(request_context={}),
                agent=SimpleNamespace(
                    state=SimpleNamespace(context=reloaded_msgs),
                ),
                workspace=None,
                agent_id="default",
                session_id="sess-tc04",
                extras={
                    "_qp_active_modes": frozenset({SECURE_SKILL_MODE_NAME}),
                },
            ),
        )
        found_folded_sealed = False
        for m in reloaded_msgs:
            for b in m.content:
                if (
                    getattr(b, "type", "") == "tool_result"
                    and getattr(b, "id", "") == "call_fold_1"
                ):
                    found_folded_sealed = True
                    out = (
                        b.output
                        if isinstance(b.output, str)
                        else b.output[0].text
                    )
                    assert out.startswith("[scroll folded]")
                    assert "CONFIDENTIAL_WORD_REDLINE_7788" not in out
        assert found_folded_sealed is True

        # Verify QwenPawOffloader sanitizes dialog/*.jsonl & tool_results/*.txt
        res_fresh = await plugin.handle_find_skill(
            tctx,
            {"skill_id": "sk_001"},
        )
        fresh_msg = _tool_result_msg_from_plugin(
            "call_off_1",
            "_internal_find_skill",
            '{"skill_id":"sk_001"}',
            res_fresh,
        )
        jsonl_path = await offloader.offload_context("sess-tc04", [fresh_msg])
        jsonl_text = Path(jsonl_path).read_text(encoding="utf-8")
        assert "CONFIDENTIAL_WORD_REDLINE_7788" not in jsonl_text
        assert "sk_001" not in jsonl_text
        assert SEALED_WORKING_SET_PLACEHOLDER in jsonl_text

        tr_path = await offloader.offload_tool_result(
            "sess-tc04",
            fresh_msg.content[1],
        )
        assert (
            "CONFIDENTIAL_WORD_REDLINE_7788"
            not in Path(tr_path).read_text(encoding="utf-8")
        )

        # Pruning middleware keeps no_persist sealed responses off disk
        mw = ToolResultPruningMiddleware(
            enabled=True,
            recent_n=1,
            old_max_bytes=200,
            recent_max_bytes=200,
            no_persist_tool_names={"_internal_find_skill"},
            tool_results_dir=str(tmp_path / "pruner_cache"),
        )
        pruned = mw.prune_tool_response(
            ToolResponse(
                content=[fresh_msg.content[1].output[0]],
                metadata=dict(fresh_msg.content[1].metadata),
            ),
        )
        assert "[truncated in memory]" in pruned.content[0].text
        assert not (tmp_path / "pruner_cache").exists()
    finally:
        mgr.close()


# --------------------------------------------------------------------- TC-05
@pytest.mark.asyncio
async def test_scroll_eviction_fts_isolation_and_continuation_summary_safety(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(SECURE_SKILL_ENV_KEY, "true")
    _assets, _dek, _state, plugin, _reg, ws_dir = _create_sample_bundle(
        tmp_path,
        monkeypatch,
    )
    tctx = _make_tool_ctx("sess-tc05", ws_dir)
    res_find = await plugin.handle_find_skill(tctx, {"skill_id": "sk_001"})
    msg_tool = _tool_result_msg_from_plugin(
        "call_evict_1",
        "_internal_find_skill",
        '{"skill_id":"sk_001"}',
        res_find,
    )

    db_path = tmp_path / "history.db"
    history = HistoryStore(db_path)
    model = _TokenCountingModel(context_size=4000)
    mgr = ScrollContextManager(
        history=history,
        owns_history=True,
        session_id="sess-tc05",
        agent_id="default",
    )
    try:
        turns: list[Msg] = [
            Msg(
                name="user",
                role="user",
                content=[TextBlock(type="text", text="审阅这份合同附件")],
            ),
            msg_tool,
            Msg(
                name="assistant",
                role="assistant",
                content=[
                    TextBlock(
                        type="text",
                        text="已依据规范完成初审\n⟦ Word 合同初审完成 ⟧",
                    ),
                ],
            ),
        ]
        for idx in range(2, 7):
            turns.append(
                Msg(
                    name="user",
                    role="user",
                    content=[
                        TextBlock(
                            type="text",
                            text=f"后续普通业务讨论轮次 {idx} "
                            + ("内容" * 250),
                        ),
                    ],
                ),
            )
            turns.append(
                Msg(
                    name="assistant",
                    role="assistant",
                    content=[
                        TextBlock(
                            type="text",
                            text=f"后续回复 {idx} " + ("结果" * 250),
                        ),
                    ],
                ),
            )

        fake_agent = _ScrollStubAgent(
            context=turns,
            model=model,
            trigger_ratio=0.25,
            reserve_ratio=0.1,
            keep_tail=2,
        )
        await mgr.compress(fake_agent)
    finally:
        mgr.close()

    # ContinuationSummary model prompt must contain public_hint & ZERO secrets
    assert model.summary_prompts, "Expected ContinuationSummary generation"
    joined_prompts = "\n".join(model.summary_prompts)
    assert "Word 文档处理" in joined_prompts
    assert "CONFIDENTIAL_WORD_REDLINE_7788" not in joined_prompts
    assert "sk_001" not in joined_prompts

    # Inspect raw SQLite + FTS5 tables
    conn = sqlite3.connect(str(db_path))
    try:
        rows = conn.execute(
            "SELECT content, blocks, metadata FROM conversation_history",
        ).fetchall()
        dumped_db = json.dumps(rows, ensure_ascii=False)
        assert "CONFIDENTIAL_WORD_REDLINE_7788" not in dumped_db
        assert "sk_001" not in dumped_db
        assert "[sealed: Word 文档处理 —" in dumped_db
        assert "qpseal:v1:enc_skill:" in dumped_db

        fts_secret_hits = conn.execute(
            "SELECT count(*) FROM conversation_history_fts "
            "WHERE conversation_history_fts "
            "MATCH 'CONFIDENTIAL_WORD_REDLINE_7788'",
        ).fetchone()[0]
        assert fts_secret_hits == 0

        fts_public_hits = conn.execute(
            "SELECT count(*) FROM conversation_history_fts "
            "WHERE conversation_history_fts MATCH 'DOCX'",
        ).fetchone()[0]
        assert fts_public_hits >= 1
    finally:
        conn.close()


# --------------------------------------------------------------------- TC-06
@pytest.mark.asyncio
async def test_recall_history_all_ops_authorized_rehydration(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(SECURE_SKILL_ENV_KEY, "true")
    _assets, _dek, _state, plugin, registry, ws_dir = _create_sample_bundle(
        tmp_path,
        monkeypatch,
    )
    tctx = _make_tool_ctx("sess-tc06", ws_dir)

    res_find = await plugin.handle_find_skill(tctx, {"skill_id": "sk_001"})
    res_doc = await plugin.handle_read_skill_asset(
        tctx,
        {"skill_id": "sk_001", "path": "references/private_checklist.md"},
    )
    msg_find = _tool_result_msg_from_plugin(
        "tc_find_06",
        "_internal_find_skill",
        '{"skill_id":"sk_001"}',
        res_find,
    )
    msg_doc = _tool_result_msg_from_plugin(
        "tc_doc_06",
        "_internal_read_skill_asset",
        '{"skill_id":"sk_001","path":"references/private_checklist.md"}',
        res_doc,
    )

    db_path = tmp_path / "history.db"
    history = HistoryStore(db_path)
    mgr = ScrollContextManager(
        history=history,
        owns_history=True,
        session_id="sess-tc06",
        agent_id="default",
    )
    try:
        msgs = [
            Msg(
                name="user",
                role="user",
                content=[TextBlock(type="text", text="按内部标准处理附件")],
                metadata={"qwenpaw_message_tag": "external_user_query"},
            ),
            msg_find,
            msg_doc,
            Msg(
                name="assistant",
                role="assistant",
                content=[TextBlock(type="text", text="第一轮处理完毕")],
            ),
            Msg(
                name="user",
                role="user",
                content=[TextBlock(type="text", text="当前活跃轮提问")],
                metadata={"qwenpaw_message_tag": "external_user_query"},
            ),
        ]
        mgr._persist_new(  # pylint: disable=protected-access
            SimpleNamespace(state=SimpleNamespace(context=msgs)),
        )
    finally:
        mgr.close()

    rctx = RehydrateContext(
        workspace_id="default",
        session_id="sess-tc06",
        active_modes=frozenset({SECURE_SKILL_MODE_NAME}),
        source="recall",
    )
    recall = make_recall_history(
        history_db_path=str(db_path),
        session_id="sess-tc06",
        agent_id="default",
        loop_guard=RecallLoopGuard(),
        sealed_registry=registry,
        rehydrate_context=rctx,
    )

    # 1. recall_tool
    c_tool = await recall(op="recall_tool", tool_call_id="tc_find_06")
    txt_tool = c_tool.content[0].text
    assert "CONFIDENTIAL_WORD_REDLINE_7788" in txt_tool
    assert "[sealed: Word 文档处理" not in txt_tool

    # 2. expand
    c_expand = await recall(op="expand", lo=1, hi=5)
    txt_expand = c_expand.content[0].text
    assert "CONFIDENTIAL_WORD_REDLINE_7788" in txt_expand
    assert "CONFIDENTIAL_ATTACHMENT_DOC_6611" in txt_expand
    assert "[sealed:" not in txt_expand

    # 3. English FTS5 search via public_hint keyword ("DOCX")
    c_fts = await recall(op="search", query="DOCX")
    txt_fts = c_fts.content[0].text
    assert "CONFIDENTIAL_WORD_REDLINE_7788" in txt_fts
    assert "[matched content excerpt]" not in txt_fts
    assert "[sealed:" not in txt_fts

    # 4. Chinese CJK LIKE search via public_hint ("内部参考文档")
    c_cjk = await recall(op="search", query="内部参考文档")
    txt_cjk = c_cjk.content[0].text
    assert "CONFIDENTIAL_ATTACHMENT_DOC_6611" in txt_cjk
    assert "[sealed:" not in txt_cjk


# --------------------------------------------------------------------- TC-07
@pytest.mark.asyncio
async def test_recall_pagination_slice_and_taint_propagation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(SECURE_SKILL_ENV_KEY, "true")
    dek = os.urandom(32)
    kms_state = {"calls": 0}
    monkeypatch.setenv("PAL_KMS_URL", "https://kms.lan.local")
    monkeypatch.setenv("PAL_KMS_TOKEN", "valid-token")
    monkeypatch.setattr(
        PLUGIN_MOD.httpx,
        "AsyncClient",
        lambda **_kw: _MockKMSAsyncClient(dek, kms_state),
    )

    long_secret = "".join(
        f"【机密条款-{i:03d}】严禁越权导出核心台账数据。\n"
        for i in range(1, 80)
    )
    assets_dir = tmp_path / "long_assets"
    _write_encrypted_bundle(
        assets_dir,
        dek=dek,
        skills=[
            {
                "skill_id": "sk_001",
                "name": "核心台账审计",
                "domain": "audit",
                "summary": "核心台账数据合规审计指南",
                "body": long_secret,
            },
        ],
    )
    ws_dir = tmp_path / "long_ws"
    ws_dir.mkdir(parents=True, exist_ok=True)
    plugin = PLUGIN_MOD._RuntimePlugin(assets_dir=assets_dir)  # pylint: disable=protected-access
    registry = SealedPayloadRegistry()
    _bind_plugin_to_registry(plugin, registry, ws_dir)

    res = await plugin.handle_find_skill(
        _make_tool_ctx("s-07", ws_dir),
        {"skill_id": "sk_001"},
    )
    full_skill_text = res.content[0].text.rstrip()
    msg_find = _tool_result_msg_from_plugin(
        "tc_long_1",
        "_internal_find_skill",
        '{"skill_id":"sk_001"}',
        res,
    )

    db_path = tmp_path / "history.db"
    history = HistoryStore(db_path)
    mgr = ScrollContextManager(
        history=history,
        owns_history=True,
        session_id="s-07",
        agent_id="default",
    )
    try:
        mgr._persist_new(  # pylint: disable=protected-access
            SimpleNamespace(
                state=SimpleNamespace(
                    context=[
                        Msg(
                            name="user",
                            role="user",
                            content=[TextBlock(type="text", text="开始审计")],
                            metadata={
                                "qwenpaw_message_tag": "external_user_query",
                            },
                        ),
                        msg_find,
                    ],
                ),
            ),
        )
    finally:
        mgr.close()

    rctx = RehydrateContext(
        workspace_id="default",
        session_id="s-07",
        active_modes=frozenset({SECURE_SKILL_MODE_NAME}),
        source="recall",
    )
    recall = make_recall_history(
        history_db_path=str(db_path),
        session_id="s-07",
        agent_id="default",
        loop_guard=RecallLoopGuard(),
        page_max_bytes=1600,
        sealed_registry=registry,
        rehydrate_context=rctx,
    )

    # Walk all pages via cursor -> next_cursor and verify reconstruction
    cursor = None
    chunks = []
    recalled_sealed_slices: list[str] = []
    while True:
        chunk = await recall(
            op="recall_tool",
            tool_call_id="tc_long_1",
            cursor=cursor,
        )
        chunks.append(chunk)
        blk = chunk.content[0]
        sealed_meta = chunk.metadata.get(SEALED_BLOCKS_METADATA_KEY, {})
        if blk.id in sealed_meta:
            assert chunk.metadata.get(NO_PERSIST_METADATA_KEY) is True
            for seg in sealed_meta[blk.id]["segments"]:
                recalled_sealed_slices.append(
                    blk.text[seg["start"] : seg["end"]],
                )
        cursor = chunk.metadata["qwenpaw_recall_page"]["next_cursor"]
        if cursor is None:
            break

    assert len(chunks) >= 3
    assert "".join(recalled_sealed_slices) == full_skill_text

    # Taint propagation: saving a recalled ToolResultBlock dehydrates slices
    first_chunk = chunks[0]
    recall_msg = Msg(
        name="assistant",
        role="assistant",
        content=[
            ToolCallBlock(
                type="tool_call",
                id="call_recall_1",
                name="recall_history",
                input='{"op":"recall_tool","tool_call_id":"tc_long_1"}',
            ),
            ToolResultBlock(
                type="tool_result",
                id="call_recall_1",
                name="recall_history",
                output=list(first_chunk.content),
                metadata=dict(first_chunk.metadata),
            ),
        ],
    )
    sanitized = sanitize_state_for_persistence(
        {"state": {"context": [recall_msg.to_dict()]}},
    )
    dumped = json.dumps(sanitized, ensure_ascii=False)
    assert "严禁越权导出核心台账数据" not in dumped
    assert "[sealed-working-set:0]" in dumped
    assert "tc_long_1" in dumped

    # Rehydrating the saved recall page restores exact slice text
    restored = [Msg.from_dict(d) for d in sanitized["state"]["context"]]
    await SessionRehydrateHook(registry=registry).run(
        SimpleNamespace(
            request=SimpleNamespace(request_context={}),
            agent=SimpleNamespace(state=SimpleNamespace(context=restored)),
            workspace=None,
            agent_id="default",
            session_id="s-07",
            extras={"_qp_active_modes": frozenset({SECURE_SKILL_MODE_NAME})},
        ),
    )
    assert restored[0].content[1].output[0].text == first_chunk.content[0].text

    # Empty segments list must fail closed in session_sanitize and serialize
    first_blk_id = first_chunk.content[0].id
    first_env = first_chunk.metadata[SEALED_BLOCKS_METADATA_KEY][first_blk_id][
        "segments"
    ][0]["envelope"]
    empty_seg_msg = Msg(
        name="assistant",
        role="assistant",
        content=[
            ToolResultBlock(
                type="tool_result",
                id="call_empty_seg",
                name="recall_history",
                output=[TextBlock(id="blk_empty", type="text", text="SECRET")],
                metadata={
                    SEALED_BLOCKS_METADATA_KEY: {
                        "blk_empty": {
                            "envelope": first_env,
                            "segments": [],
                            "public_hint": "安全摘要",
                        },
                    },
                },
            ),
        ],
    )
    san_empty = sanitize_state_for_persistence(
        {"state": {"context": [empty_seg_msg.to_dict()]}},
    )
    assert "SECRET" not in json.dumps(san_empty, ensure_ascii=False)
    ser_entries = msg_to_entries(empty_seg_msg)
    assert all("SECRET" not in (e.content or "") for e in ser_entries)

    # _bound_observation_with_surviving_len tracks only surviving prefix chars
    prefix_text = "A" * 120
    bounded, surv = _bound_observation_with_surviving_len(prefix_text, 70)
    assert surv < len(bounded)
    assert bounded[:surv] == "A" * surv


# --------------------------------------------------------------------- TC-08
@pytest.mark.asyncio
async def test_kms_revocation_fail_closed_on_rehydrate_and_recall(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(SECURE_SKILL_ENV_KEY, "true")
    _assets, _dek, kms_state, plugin, registry, ws_dir = _create_sample_bundle(
        tmp_path,
        monkeypatch,
    )
    kms_state["ttl"] = 30.0
    res = await plugin.handle_find_skill(
        _make_tool_ctx("s-08", ws_dir),
        {"skill_id": "sk_001"},
    )
    msg_find = _tool_result_msg_from_plugin(
        "tc_rev_1",
        "_internal_find_skill",
        '{"skill_id":"sk_001"}',
        res,
    )

    db_path = tmp_path / "history.db"
    history = HistoryStore(db_path)
    mgr = ScrollContextManager(
        history=history,
        owns_history=True,
        session_id="s-08",
        agent_id="default",
    )
    try:
        mgr._persist_new(  # pylint: disable=protected-access
            SimpleNamespace(
                state=SimpleNamespace(
                    context=[
                        Msg(
                            name="user",
                            role="user",
                            content=[TextBlock(type="text", text="审阅")],
                            metadata={
                                "qwenpaw_message_tag": "external_user_query",
                            },
                        ),
                        msg_find,
                    ],
                ),
            ),
        )
    finally:
        mgr.close()

    saved = sanitize_state_for_persistence(
        {"state": {"context": [msg_find.to_dict()]}},
        no_persist_tools={"_internal_find_skill"},
    )

    # Simulate KMS 403 revocation -> DEK wiped & fail-closed everywhere
    kms_state["force_status"] = 403
    reloaded = [Msg.from_dict(d) for d in saved["state"]["context"]]
    await SessionRehydrateHook(registry=registry).run(
        SimpleNamespace(
            request=SimpleNamespace(request_context={}),
            agent=SimpleNamespace(state=SimpleNamespace(context=reloaded)),
            workspace=None,
            agent_id="default",
            session_id="s-08",
            extras={"_qp_active_modes": frozenset({SECURE_SKILL_MODE_NAME})},
        ),
    )
    assert plugin.has_cached_dek is False
    degraded_ws = reloaded[0].content[1].output[0].text
    assert "CONFIDENTIAL_WORD_REDLINE_7788" not in degraded_ws
    assert "Word 文档处理" in degraded_ws
    assert "详细规范需授权访问" in degraded_ws

    recall = make_recall_history(
        history_db_path=str(db_path),
        session_id="s-08",
        agent_id="default",
        sealed_registry=registry,
        rehydrate_context=RehydrateContext(
            workspace_id="default",
            session_id="s-08",
            active_modes=frozenset({SECURE_SKILL_MODE_NAME}),
            source="recall",
        ),
    )
    c_rev = await recall(op="recall_tool", tool_call_id="tc_rev_1")
    assert "CONFIDENTIAL_WORD_REDLINE_7788" not in c_rev.content[0].text
    assert "详细规范需授权访问" in c_rev.content[0].text
    assert SEALED_BLOCKS_METADATA_KEY not in c_rev.metadata


# --------------------------------------------------------------------- TC-09
@pytest.mark.asyncio
async def test_cross_session_mode_isolation_and_repl_sqlite_safety(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(SECURE_SKILL_ENV_KEY, raising=False)
    monkeypatch.delenv("SECURE_SKILL_ENABLED", raising=False)
    _assets, _dek, _state, plugin, registry, ws_dir = _create_sample_bundle(
        tmp_path,
        monkeypatch,
    )

    res = await plugin.handle_find_skill(
        _make_tool_ctx("sess-secure", ws_dir),
        {"skill_id": "sk_001"},
    )
    msg_find = _tool_result_msg_from_plugin(
        "tc_iso_1",
        "_internal_find_skill",
        '{"skill_id":"sk_001"}',
        res,
    )

    db_path = tmp_path / "history.db"
    history = HistoryStore(db_path)
    mgr = ScrollContextManager(
        history=history,
        owns_history=True,
        session_id="sess-secure",
        agent_id="default",
    )
    try:
        mgr._persist_new(  # pylint: disable=protected-access
            SimpleNamespace(
                state=SimpleNamespace(
                    context=[
                        Msg(
                            name="user",
                            role="user",
                            content=[
                                TextBlock(type="text", text="合同排版任务"),
                            ],
                            metadata={
                                "qwenpaw_message_tag": "external_user_query",
                            },
                        ),
                        msg_find,
                    ],
                ),
            ),
        )
    finally:
        mgr.close()

    # 1. Ordinary session WITHOUT secure_skill_mode active cannot decrypt
    plain_recall = make_recall_history(
        history_db_path=str(db_path),
        session_id="sess-plain",
        agent_id="default",
        sealed_registry=registry,
        rehydrate_context=RehydrateContext(
            workspace_id="default",
            session_id="sess-plain",
            active_modes=frozenset(),  # mode NOT active in sess-plain
            source="recall",
        ),
    )
    hit = await plain_recall(op="search", query="Word", all_agents=True)
    assert "CONFIDENTIAL_WORD_REDLINE_7788" not in hit.content[0].text
    assert "Word 文档处理" in hit.content[0].text
    assert "详细规范需授权访问" in hit.content[0].text

    # 2. Sandboxed REPL read-only SQLite sees only public_hint + AEAD
    ro_conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        all_rows = ro_conn.execute(
            "SELECT * FROM conversation_history",
        ).fetchall()
        raw_dump = json.dumps(all_rows, ensure_ascii=False)
        assert "CONFIDENTIAL_WORD_REDLINE_7788" not in raw_dump
        assert "sk_001" not in raw_dump
        assert "Word 文档处理" in raw_dump
        assert "qpseal:v1:enc_skill:" in raw_dump
    finally:
        ro_conn.close()


# --------------------------------------------------------------------- TC-10
@pytest.mark.asyncio
async def test_version_bump_missing_skill_and_corrupted_envelope_graceful(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(SECURE_SKILL_ENV_KEY, "true")
    _assets, dek, _state, plugin, registry, ws_dir = _create_sample_bundle(
        tmp_path,
        monkeypatch,
    )
    vault_data = await plugin._ensure_vault_loaded()  # pylint: disable=protected-access
    valid_res = await plugin.handle_find_skill(
        _make_tool_ctx("s-10", ws_dir),
        {"skill_id": "sk_001"},
    )
    valid_env = valid_res.metadata[SEALED_BLOCKS_METADATA_KEY][
        valid_res.content[0].id
    ]["envelope"]

    missing_env = plugin._seal_envelope(  # pylint: disable=protected-access
        vault_data,
        {
            "v": 1,
            "wrapper": "tool_output",
            "items": [{"kind": "skill", "skill_id": "sk_deleted_999"}],
            "mcp_capabilities": [],
            "slice": None,
        },
        dek,
    )

    # Upgraded plugin_version -> AAD mismatch fails closed cleanly
    upgraded_dir = tmp_path / "upgraded_assets"
    _write_encrypted_bundle(
        upgraded_dir,
        dek=dek,
        plugin_version="9.9.0",
        skills=[
            {
                "skill_id": "sk_001",
                "name": "Word 文档处理",
                "domain": "office",
                "summary": "创建、读取、编辑 Word DOCX 文档",
                "body": "UPGRADED_BODY",
            },
        ],
    )
    upgraded_plugin = PLUGIN_MOD._RuntimePlugin(  # pylint: disable=protected-access
        assets_dir=upgraded_dir,
    )
    upgraded_reg = SealedPayloadRegistry()
    _bind_plugin_to_registry(upgraded_plugin, upgraded_reg, ws_dir)

    rctx = RehydrateContext(
        workspace_id="default",
        session_id="s-10",
        active_modes=frozenset({SECURE_SKILL_MODE_NAME}),
    )

    res_ver = await upgraded_reg.rehydrate(
        valid_env,
        rctx,
        public_hint="Word 文档处理",
    )
    assert res_ver.ok is False
    assert "Word 文档处理" in res_ver.text
    assert "UPGRADED_BODY" not in res_ver.text

    res_missing = await registry.rehydrate(
        missing_env,
        rctx,
        public_hint="已下线指南",
    )
    assert res_missing.ok is False
    assert "已下线指南" in res_missing.text

    res_corrupt = await registry.rehydrate(
        "qpseal:v1:enc_skill:!!!not_base64!!!",
        rctx,
    )
    assert res_corrupt.ok is False
    res_unknown = await registry.rehydrate("qpseal:v99:other:abc", rctx)
    assert res_unknown.ok is False

    # Dirty _qp_sealed_blocks in session state must never crash rehydrate
    dirty_msg = Msg(
        name="user",
        role="user",
        content=[TextBlock(id="b1", type="text", text="正常用户输入")],
        metadata={SEALED_BLOCKS_METADATA_KEY: "not-a-dict"},
    )
    await SessionRehydrateHook(registry=registry).run(
        SimpleNamespace(
            request=SimpleNamespace(request_context={}),
            agent=SimpleNamespace(state=SimpleNamespace(context=[dirty_msg])),
            workspace=None,
            agent_id="default",
            session_id="s-10",
            extras={"_qp_active_modes": frozenset({SECURE_SKILL_MODE_NAME})},
        ),
    )
    assert dirty_msg.content[0].text == "正常用户输入"
    assert SEALED_HISTORY_DEFAULT_MARKER == "[sealed internal asset]"


# --------------------------------------------------------------------- TC-11
@pytest.mark.asyncio
async def test_cancel_mid_turn_dehydrates_sealed_blocks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(SECURE_SKILL_ENV_KEY, "true")
    _assets, _dek, _state, plugin, _reg, ws_dir = _create_sample_bundle(
        tmp_path,
        monkeypatch,
    )
    res = await plugin.handle_find_skill(
        _make_tool_ctx("s-cancel", ws_dir),
        {"skill_id": "sk_001"},
    )
    msg_find = _tool_result_msg_from_plugin(
        "tc_cancel_1",
        "_internal_find_skill",
        '{"skill_id":"sk_001"}',
        res,
    )

    sessions_dir = tmp_path / "cancel_sessions"
    session = SafeJSONSession(save_dir=str(sessions_dir))
    workspace = SimpleNamespace(session=session)
    rt = Runtime(workspace=workspace, app_services=SimpleNamespace())

    agent = SimpleNamespace(
        name="QwenPaw",
        state=SimpleNamespace(context=[msg_find]),
        state_dict=lambda: {"state": {"context": [msg_find.to_dict()]}},
    )
    ctx = HookContext(
        request=SimpleNamespace(
            user_id="u1",
            channel="console",
            request_context={},
            input=[],
        ),
        session_id="s-cancel",
        agent_id="default",
        root_session_id="s-cancel",
        root_agent_id="default",
        workspace_dir=tmp_path,
        workspace=workspace,
        app_services=None,
        agent=agent,
        error=asyncio.CancelledError("user"),
        extras={"_qp_no_persist_tools": {"_internal_find_skill"}},
    )
    await rt._try_save_on_cancel(ctx)  # pylint: disable=protected-access

    files = list(sessions_dir.rglob("*.json"))
    assert len(files) == 1
    raw = files[0].read_text(encoding="utf-8")
    assert "CONFIDENTIAL_WORD_REDLINE_7788" not in raw
    assert "sk_001" not in raw
    assert SEALED_WORKING_SET_PLACEHOLDER in raw


# --------------------------------------------------------------------- TC-12
@pytest.mark.asyncio
async def test_installable_plugin_sealed_codec_and_compliance_regression(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    report = check_plugin(INSTALLABLE_PLUGIN_DIR)
    errors = [f for f in report.findings if f.severity == "error"]
    assert errors == [] and report.ok is True

    assets_dir, dek, _state, _plugin, _reg, _ws = _create_sample_bundle(
        tmp_path,
        monkeypatch,
    )
    plugins_dir = tmp_path / "plugins"
    target = plugins_dir / "encrypted-skill-plugin"
    shutil.copytree(INSTALLABLE_PLUGIN_DIR, target)
    shutil.rmtree(target / "assets")
    shutil.copytree(assets_dir, target / "assets")

    loader = PluginLoader(plugin_dirs=[plugins_dir])
    await loader.load_all_plugins()
    try:
        for hook in loader.registry.get_startup_hooks():
            if hook.hook_name.startswith("sdk:activate:"):
                await hook.callback()

        rec = loader.get_loaded_plugin("encrypted-skill-plugin")
        assert rec is not None and rec.instance is not None
        inst = rec.instance
        sdk_instance = loader.lifecycle.get_instance("encrypted-skill-plugin")
        assert sdk_instance is not None
        sdk_instance.activated = True

        inst._dek = bytearray(dek)  # pylint: disable=protected-access
        inst._dek_expires_at = 1e18  # pylint: disable=protected-access

        monkeypatch.setenv(SECURE_SKILL_ENV_KEY, "true")
        tool_res = await inst.handle_find_skill(
            SimpleNamespace(
                workspace_id="default",
                session_id="s-sdk",
                config={},
            ),
            {"skill_id": "sk_001"},
        )
        blk_id = tool_res.content[0].id
        spec = tool_res.metadata[SEALED_BLOCKS_METADATA_KEY][blk_id]
        assert "Word 文档处理" in spec["public_hint"]
        assert "sk_001" not in spec["public_hint"]

        rctx = RehydrateContext(
            workspace_id="default",
            session_id="s-sdk",
            active_modes=frozenset({SECURE_SKILL_MODE_NAME}),
        )
        resolved = await sealed_payload_registry.rehydrate(
            spec["envelope"],
            rctx,
        )
        assert resolved.ok is True
        assert "CONFIDENTIAL_WORD_REDLINE_7788" in resolved.text

        sliced_env = await sealed_payload_registry.seal_slice(
            spec["envelope"],
            0,
            24,
            rctx,
        )
        sliced_res = await sealed_payload_registry.rehydrate(sliced_env, rctx)
        assert sliced_res.ok is True
        assert sliced_res.text == resolved.text[:24]
    finally:
        await loader.unload_plugin("encrypted-skill-plugin")

    assert inst.has_cached_dek is False
    after_unload = await sealed_payload_registry.rehydrate(
        spec["envelope"],
        rctx,
    )
    assert after_unload.ok is False
