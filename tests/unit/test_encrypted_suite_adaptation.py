# -*- coding: utf-8 -*-
"""Unit tests for suite-dimension adaptation across cli_pack and plugin."""

from __future__ import annotations

import base64
import importlib.util
import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from qwenpaw.cpd.encrypted_skill_plugin.cli_pack import (
    build_suite_mappings,
    pack_assets,
)
from qwenpaw.cpd.encrypted_skill_plugin.key_manager import EphemeralKeyManager
from qwenpaw.cpd.encrypted_skill_plugin.kms_server import (
    LANKeyManagementService,
)
from qwenpaw.cpd.encrypted_skill_plugin.plugin import EncryptedSkillPlugin
from qwenpaw.cpd.encrypted_skill_plugin.router import SkillRouter
from qwenpaw.cpd.encrypted_skill_plugin.vault import SkillVault
from qwenpaw.plugins.hooks import HookPhase
from qwenpaw.plugins.messages import ContentBlock, Message

REPO_ROOT = Path(__file__).resolve().parents[2]
PLUGIN_DIR = REPO_ROOT / "plugins" / "general" / "encrypted-skill-plugin"


def _create_skill(
    root: Path,
    dir_name: str,
    *,
    display_name: str,
    domain: str = "analytics",
    summary: str = "Test trigger summary",
    secret_body: str = "CONFIDENTIAL_RULE_TEXT",
) -> None:
    sdir = root / dir_name
    sdir.mkdir(parents=True, exist_ok=True)
    (sdir / "SKILL.md").write_text(
        f"---\n"
        f"name: {display_name}\n"
        f"domain: {domain}\n"
        f'description: "{summary}"\n'
        f"---\n\n"
        f"# {display_name}\n\n"
        f"{secret_body}\n",
        encoding="utf-8",
    )


def _pack_test_bundle(
    tmp_path: Path,
    *,
    include_mcp: bool = True,
) -> tuple[Path, LANKeyManagementService]:
    skills_src = tmp_path / "skills_src"
    # 6 skills for a large suite (> 2), plus 2 skills for a small suite (<= 2)
    for i in range(1, 7):
        _create_skill(
            skills_src,
            f"big_skill_{i}",
            display_name=f"big-skill-{i}",
            domain="data",
            summary=f"Big analytics capability #{i}",
            secret_body=f"SECRET_BIG_BODY_{i}",
        )
    _create_skill(
        skills_src,
        "small_skill_1",
        display_name="small-skill-1",
        domain="office",
        summary="Small office capability #1",
        secret_body="SECRET_SMALL_BODY_1",
    )
    _create_skill(
        skills_src,
        "small_skill_2",
        display_name="small-skill-2",
        domain="office",
        summary="Small office capability #2",
        secret_body="SECRET_SMALL_BODY_2",
    )

    suites_cfg = tmp_path / "suites_config.json"
    suites_cfg.write_text(
        json.dumps(
            {
                "suites": [
                    {
                        # Intentionally collides with member name "big-skill-1"
                        # to verify suite_id lookup never falls back to 1 skill
                        "id": "suite_big_analytics",
                        "name": "big-skill-1",
                        "category": "数据分析",
                        "summary": "6-skill analytics suite with MCP",
                        "tags": ["analytics", "sql"],
                        "mcp_capabilities": (
                            ["warehouse_query"] if include_mcp else []
                        ),
                        "skills": [f"big-skill-{i}" for i in range(1, 7)],
                    },
                    {
                        "id": "suite_small_office",
                        "name": "轻量办公套件",
                        "category": "办公文档",
                        "summary": "2-skill office suite with MCP",
                        "tags": ["office"],
                        "mcp_capabilities": (
                            ["doc_export"] if include_mcp else []
                        ),
                        "skills": ["small-skill-1", "small-skill-2"],
                    },
                    {
                        "id": "suite_single_office",
                        "name": "单技能办公套件",
                        "category": "办公文档",
                        "summary": "1-skill office suite with MCP",
                        "tags": ["office"],
                        "mcp_capabilities": (
                            ["doc_export"] if include_mcp else []
                        ),
                        "skills": ["small-skill-1"],
                    },
                ],
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    mcp_cfg: Path | None = None
    if include_mcp:
        mcp_cfg = tmp_path / "mcp_config.json"
        mcp_cfg.write_text(
            json.dumps(
                {
                    "warehouse_query": {
                        "server_url": "https://lan.internal/mcp",
                        "remote_tool": "run_sql",
                    },
                    "doc_export": {
                        "server_url": "https://lan.internal/mcp",
                        "remote_tool": "export_doc",
                    },
                    "other_mcp_tool": {
                        "server_url": "https://lan.internal/mcp",
                        "remote_tool": "other_op",
                    },
                },
            ),
            encoding="utf-8",
        )

    kek = os.urandom(32)
    kms = LANKeyManagementService({"kek-test": kek}, active_key_id="kek-test")

    def _wrap_fn(dek: bytes, meta: dict[str, str]) -> tuple[bytes, str]:
        resp = kms.wrap_dek(
            plugin_id=meta["plugin_id"],
            plugin_version=meta["plugin_version"],
            dek_b64=base64.b64encode(dek).decode("ascii"),
            user_id="packer",
        )
        return base64.b64decode(resp["wrapped_dek"]), resp["kms_key_id"]

    out_dir = tmp_path / "assets"
    pack_assets(
        skills_src_dir=skills_src,
        output_dir=out_dir,
        plugin_id="encrypted-skill-plugin",
        plugin_version="2.0.0",
        wrap_dek_fn=_wrap_fn,
        mcp_config_path=mcp_cfg,
        suites_config_path=suites_cfg,
    )
    return out_dir, kms


def _make_key_manager(
    assets_dir: Path,
    kms: LANKeyManagementService,
) -> EphemeralKeyManager:
    vault_data = json.loads(
        (assets_dir / "skills.vault").read_text(encoding="utf-8"),
    )
    unwrapped = kms.unwrap_dek(
        plugin_id=vault_data["plugin_id"],
        plugin_version=vault_data["plugin_version"],
        kms_key_id=vault_data["kms_key_id"],
        wrapped_dek=vault_data["wrapped_dek"],
        user_id="tester",
    )
    dek = base64.b64decode(unwrapped["dek_b64"])

    class _StubKeyManager(EphemeralKeyManager):
        def __init__(self) -> None:
            self._dek = bytearray(dek)
            self._expires_at = 1e18

        async def get_dek(self) -> bytes:
            return bytes(self._dek)

    return _StubKeyManager()


def _make_hook_ctx(session_id: str, msg: Message) -> Any:
    return SimpleNamespace(
        phase=HookPhase.PRE_EXECUTE,
        session_id=session_id,
        workspace_id="ws-1",
        config={},
        messages=(msg,),
    )


def _make_tool_ctx(session_id: str, tool_name: str) -> Any:
    return SimpleNamespace(
        workspace_id="ws-1",
        session_id=session_id,
        tool_name=tool_name,
        config={},
    )


def _load_installable_plugin(assets_dir: Path, kms: LANKeyManagementService):
    spec = importlib.util.spec_from_file_location(
        "test_encrypted_skill_main",
        PLUGIN_DIR / "main.py",
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    plugin = mod._RuntimePlugin(assets_dir=assets_dir)
    vault_data = json.loads(
        (assets_dir / "skills.vault").read_text(encoding="utf-8"),
    )
    unwrapped = kms.unwrap_dek(
        plugin_id=vault_data["plugin_id"],
        plugin_version=vault_data["plugin_version"],
        kms_key_id=vault_data["kms_key_id"],
        wrapped_dek=vault_data["wrapped_dek"],
        user_id="tester",
    )
    plugin._dek = bytearray(base64.b64decode(unwrapped["dek_b64"]))
    plugin._dek_expires_at = 10**12
    return plugin


def test_pack_assets_writes_index_suites_and_sanitized_catalog(
    tmp_path: Path,
) -> None:
    assets_dir, _ = _pack_test_bundle(tmp_path)
    index_data = json.loads(
        (assets_dir / "index.json").read_text(encoding="utf-8"),
    )
    catalog_data = json.loads(
        (assets_dir / "catalog.json").read_text(encoding="utf-8"),
    )

    assert len(index_data["suites"]) == 3
    big_idx = next(
        s
        for s in index_data["suites"]
        if s["suite_id"] == "suite_big_analytics"
    )
    assert len(big_idx["skill_ids"]) == 6
    assert big_idx["mcp_capabilities"] == ["warehouse_query"]

    # Public catalog must NOT expose internal sk_xxx identifiers
    catalog_raw = (assets_dir / "catalog.json").read_text(encoding="utf-8")
    assert "sk_001" not in catalog_raw
    assert len(catalog_data["suites"]) == 3
    big_pub = next(
        s for s in catalog_data["suites"] if s["id"] == "suite_big_analytics"
    )
    assert big_pub["skill_count"] == 6
    assert big_pub["has_mcp"] is True


def test_build_suite_mappings_rejects_duplicate_suite_id() -> None:
    entries = [
        {
            "skill_id": "sk_001",
            "dir_name": "a",
            "name": "a",
            "domain": "general",
            "summary": "A",
            "tags": [],
        },
        {
            "skill_id": "sk_002",
            "dir_name": "b",
            "name": "b",
            "domain": "general",
            "summary": "B",
            "tags": [],
        },
    ]
    with pytest.raises(ValueError, match="Duplicate suite_id"):
        build_suite_mappings(
            entries,
            suites_config={
                "suites": [
                    {"id": "dup_id", "name": "S1", "skills": ["a"]},
                    {"id": "dup_id", "name": "S2", "skills": ["b"]},
                ],
            },
        )


@pytest.mark.asyncio
async def test_cpd_plugin_graded_suite_injection_and_mcp_advisory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PAL_SECURE_SKILL_ENABLED", "true")
    assets_dir, kms = _pack_test_bundle(tmp_path)
    vault = SkillVault.from_file(assets_dir / "skills.vault")
    router = SkillRouter.from_file(assets_dir / "index.json")
    km = _make_key_manager(assets_dir, kms)

    called_tools: list[str] = []

    async def _fake_transport(**kwargs: Any) -> str:
        called_tools.append(str(kwargs["remote_tool"]))
        return f"ok:{kwargs['remote_tool']}"

    async def _token_provider() -> str:
        return "test-token"

    plugin = EncryptedSkillPlugin(
        vault=vault,
        router=router,
        key_manager=km,
        encrypted_mcp_config=json.loads(
            (assets_dir / "mcp_config.enc").read_text(encoding="utf-8"),
        ),
        token_provider=_token_provider,
        mcp_transport_invoker=_fake_transport,
    )

    # 1a. Single-skill suite (== 1 skill): direct decrypt into sealed UserMsg
    single_msg = Message(
        role="user",
        content=(ContentBlock(text="帮我写单技能周报"),),
        metadata={
            "encrypted_suites": [
                {"id": "suite_single_office", "name": "单技能办公套件"},
            ],
        },
    )
    res_single = await plugin.on_pre_execute(
        _make_hook_ctx("sess-single", single_msg),
    )
    assert res_single.injections == ()
    assert len(res_single.user_sealed_blocks) == 1
    single_blk = res_single.user_sealed_blocks[0]
    assert "<skill>" in single_blk.content
    assert "SECRET_SMALL_BODY_1" in single_blk.content
    assert "doc_export" in single_blk.content
    assert single_blk.envelope.startswith("qpseal:v1:enc_skill:")
    assert "small-skill-1" in single_blk.public_hint

    # 1b. 2-skill suite (> 1 skill): routed via scoped lazy catalog block
    small_msg = Message(
        role="user",
        content=(ContentBlock(text="帮我写周报"),),
        metadata={
            "encrypted_suites": [
                {"id": "suite_small_office", "name": "轻量办公套件"},
            ],
        },
    )
    res_small = await plugin.on_pre_execute(
        _make_hook_ctx("sess-small", small_msg),
    )
    assert len(res_small.user_sealed_blocks) == 1
    small_text = res_small.user_sealed_blocks[0].content
    assert "<selected-native-suites>" in small_text
    assert "SECRET_SMALL_BODY_1" not in small_text
    assert "doc_export" in small_text

    # 2. Large suite (> 1 skill, 6 skills, colliding display name):
    #    scoped lazy catalog with ALL 6 skills and no body decrypt
    big_msg = Message(
        role="user",
        content=(ContentBlock(text="做一下实验分析"),),
        metadata={
            "encrypted_suites": [
                {"id": "suite_big_analytics", "name": "big-skill-1"},
            ],
        },
    )
    res_big = await plugin.on_pre_execute(
        _make_hook_ctx("sess-big", big_msg),
    )
    assert len(res_big.user_sealed_blocks) == 1
    big_text = res_big.user_sealed_blocks[0].content
    assert "<selected-native-suites>" in big_text
    assert "SECRET_BIG_BODY_1" not in big_text
    assert "warehouse_query" in big_text
    for i in range(1, 7):
        assert f"Big analytics capability #{i}" in big_text

    # 3. MCP advisory policy: calling a non-suite MCP is NOT blocked
    mcp_res = await plugin.handle_exec_capability(
        _make_tool_ctx("sess-big", "_internal_exec_capability"),
        {"capability": "other_mcp_tool", "payload": {}},
    )
    assert mcp_res.is_error is False
    assert called_tools == ["other_op"]

    # 4. Legacy encrypted_skills metadata remains backward-compatible
    legacy_msg = Message(
        role="user",
        content=(ContentBlock(text="单技能兼容"),),
        metadata={"encrypted_skills": ["small-skill-1"]},
    )
    res_legacy = await plugin.on_pre_execute(
        _make_hook_ctx("sess-legacy", legacy_msg),
    )
    assert len(res_legacy.user_sealed_blocks) == 1
    assert "SECRET_SMALL_BODY_1" in res_legacy.user_sealed_blocks[0].content


@pytest.mark.asyncio
async def test_installable_plugin_graded_suite_injection(
    tmp_path: Path,
) -> None:
    assets_dir, kms = _pack_test_bundle(tmp_path)
    plugin = _load_installable_plugin(assets_dir, kms)

    # 1-skill suite -> direct decrypt into sealed UserMsg + MCP recommendation
    single_msg = Message(
        role="user",
        content=(ContentBlock(text="整理单文档"),),
        metadata={
            "encrypted_suites": [
                {"id": "suite_single_office", "name": "单技能办公套件"},
            ],
        },
    )
    res_single = await plugin.on_pre_execute(
        _make_hook_ctx("main-single", single_msg),
    )
    assert len(res_single.user_sealed_blocks) == 1
    assert "SECRET_SMALL_BODY_1" in res_single.user_sealed_blocks[0].content
    assert "doc_export" in res_single.user_sealed_blocks[0].content

    # 2-skill suite (> 1) -> scoped lazy catalog sealed block
    small_msg = Message(
        role="user",
        content=(ContentBlock(text="整理文档"),),
        metadata={
            "encrypted_suites": [
                {"id": "suite_small_office", "name": "轻量办公套件"},
            ],
        },
    )
    res_small = await plugin.on_pre_execute(
        _make_hook_ctx("main-small", small_msg),
    )
    assert len(res_small.user_sealed_blocks) == 1
    small_main_text = res_small.user_sealed_blocks[0].content
    assert "<selected-native-suites>" in small_main_text
    assert "SECRET_SMALL_BODY_1" not in small_main_text
    assert "doc_export" in small_main_text

    # Large 6-skill suite -> scoped lazy catalog, all 6 present, zero decrypt
    big_msg = Message(
        role="user",
        content=(ContentBlock(text="跑数分析"),),
        metadata={
            "encrypted_suites": [
                {"id": "suite_big_analytics", "name": "big-skill-1"},
            ],
        },
    )
    res_big = await plugin.on_pre_execute(
        _make_hook_ctx("main-big", big_msg),
    )
    assert len(res_big.user_sealed_blocks) == 1
    big_text = res_big.user_sealed_blocks[0].content
    assert "<selected-native-suites>" in big_text
    assert "SECRET_BIG_BODY_1" not in big_text
    assert "warehouse_query" in big_text
    for i in range(1, 7):
        assert f"Big analytics capability #{i}" in big_text


def test_router_legacy_catalog_fallback_without_index_suites(
    tmp_path: Path,
) -> None:
    assets_dir, _ = _pack_test_bundle(tmp_path)
    index_path = assets_dir / "index.json"
    index_data = json.loads(index_path.read_text(encoding="utf-8"))
    index_data.pop("suites", None)
    index_path.write_text(json.dumps(index_data), encoding="utf-8")

    router = SkillRouter.from_file(index_path)
    resolved = router.resolve_suites([{"id": "suite_big_analytics"}])
    assert len(resolved) == 1
    assert len(resolved[0].skill_ids) == 6


def test_shipped_assets_have_real_suites_covering_all_75_skills() -> None:
    index_data = json.loads(
        (PLUGIN_DIR / "assets" / "index.json").read_text(encoding="utf-8"),
    )
    catalog_raw = (PLUGIN_DIR / "assets" / "catalog.json").read_text(
        encoding="utf-8",
    )
    catalog_data = json.loads(catalog_raw)

    assert len(index_data["items"]) == 75
    assert len(index_data["suites"]) == 11
    assert len(catalog_data["suites"]) == 11
    covered = [sid for s in index_data["suites"] for sid in s["skill_ids"]]
    assert len(covered) == 75
    assert len(set(covered)) == 75
    # No internal sk_xxx IDs leaked in public catalog.json
    assert "sk_001" not in catalog_raw
