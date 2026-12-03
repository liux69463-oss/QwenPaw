# -*- coding: utf-8 -*-
"""Integration test verifying installable plugin passes SDK check & loads."""

from __future__ import annotations

from pathlib import Path
import shutil

import pytest

from qwenpaw.plugins.compliance import check_plugin
from qwenpaw.plugins.lifecycle import PluginState
from qwenpaw.plugins.loader import PluginLoader

PLUGIN_SRC_DIR = (
    Path(__file__).resolve().parents[2]
    / "plugins"
    / "general"
    / "encrypted-skill-plugin"
)


def test_installable_plugin_passes_static_sdk_compliance_check() -> None:
    report = check_plugin(PLUGIN_SRC_DIR)
    errors = [f for f in report.findings if f.severity == "error"]
    assert errors == [], f"SDK compliance errors: {errors}"
    assert report.ok is True
    assert report.plugin_id == "encrypted-skill-plugin"

    # Confirm zero plaintext skill content in shipped assets & sanitized UI.
    import json

    assets = PLUGIN_SRC_DIR / "assets"
    assert (assets / "skills.vault").is_file()
    assert (assets / "index.json").is_file()
    assert (assets / "catalog.json").is_file()
    assert (PLUGIN_SRC_DIR / "frontend" / "dist" / "index.js").is_file()

    catalog_text = (assets / "catalog.json").read_text("utf-8")
    catalog_data = json.loads(catalog_text)
    if "suites" in catalog_data:
        assert len(catalog_data["suites"]) >= 1
        for suite in catalog_data["suites"]:
            assert suite.get("name") and suite.get("skills")
            for item in suite["skills"]:
                assert set(item.keys()) == {"name", "summary"}
                assert item["name"] and item["summary"]
    else:
        assert len(catalog_data["items"]) >= 5
        for item in catalog_data["items"]:
            assert set(item.keys()) == {"name", "summary"}
            assert item["name"] and item["summary"]

    assert "风控总监复核" not in (assets / "skills.vault").read_text("utf-8")
    assert "风控总监复核" not in (assets / "index.json").read_text("utf-8")
    assert "风控总监复核" not in catalog_text
    if (assets / "mcp_config.enc").is_file():
        assert "lan-mcp.internal" not in (
            assets / "mcp_config.enc"
        ).read_text("utf-8")


@pytest.mark.asyncio
async def test_qwenpaw_plugin_loader_loads_and_unloads_plugin(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace
    from qwenpaw.runtime.prompt_manager import PromptManager

    plugins_dir = tmp_path / "plugins"
    target = plugins_dir / "encrypted-skill-plugin"
    shutil.copytree(PLUGIN_SRC_DIR, target)

    loader = PluginLoader(plugin_dirs=[plugins_dir])
    await loader.load_all_plugins()

    inst = loader.lifecycle.get_instance("encrypted-skill-plugin")
    assert inst is not None
    assert inst.state is PluginState.ACTIVE

    # Verify prompt section, /secure-skill, hidden tools, and mode scheduled.
    startup_hooks = loader.registry.get_startup_hooks()
    hook_names = {h.hook_name for h in startup_hooks}
    assert any(name.startswith("sdk:activate:") for name in hook_names)
    assert "slash_command_encrypted-skill-plugin_secure-skill" in hook_names
    assert (
        "register_tool_encrypted-skill-plugin__internal_find_skill"
        in hook_names
    )
    assert (
        "register_tool_encrypted-skill-plugin__internal_exec_capability"
        in hook_names
    )
    assert "mode_encrypted-skill-plugin_secure_skill_mode" in hook_names

    # Run sdk:activate startup hook to arm deferred DEK wipe on unload.
    for h in startup_hooks:
        if h.hook_name.startswith("sdk:activate:"):
            await h.callback()
    record = loader.get_loaded_plugin("encrypted-skill-plugin")
    assert record is not None and record.instance is not None
    plugin_obj = record.instance
    plugin_obj._dek = bytearray(b"A" * 32)  # pylint: disable=protected-access
    assert plugin_obj.has_cached_dek is True

    # Verify PromptManager.build_sync works with AgentBuilder's stripped
    # SimpleNamespace (no session_id) and respects PAL_SECURE_SKILL_ENABLED!
    sections = loader.registry.get_prompt_sections()
    sec = next(
        s for s in sections if s.name == "secure_skill_lazy_catalog"
    )
    pm = PromptManager()
    from qwenpaw.runtime.prompt_manager import SyncPromptContributor

    class _Sec(SyncPromptContributor):
        name = sec.name
        priority = 20

        def contribute_sync(self, ctx):
            return sec.provider(ctx)

    pm.register(_Sec())
    stripped_prompt_ctx = SimpleNamespace(
        workspace_dir=tmp_path,
        agent_id="default",
        extras={},
    )
    monkeypatch.setenv("PAL_SECURE_SKILL_ENABLED", "false")
    assert "<internal-skills>" not in pm.build_sync(stripped_prompt_ctx)

    monkeypatch.setenv("PAL_SECURE_SKILL_ENABLED", "true")
    rendered = pm.build_sync(stripped_prompt_ctx)
    assert "<internal-skills>" in rendered
    assert "<id>sk_001</id>" in rendered

    # Unload cleanly without errors and verify deferred DEK wipe executed.
    await loader.unload_plugin("encrypted-skill-plugin")
    assert plugin_obj.has_cached_dek is False
    remaining = loader.lifecycle.get_instance("encrypted-skill-plugin")
    assert remaining is None or remaining.state is PluginState.DISPOSED
    assert not any(
        "encrypted-skill-plugin" in h.hook_name
        for h in loader.registry.get_startup_hooks()
    )


@pytest.mark.asyncio
async def test_explicit_ui_selected_skills_ephemeral_injection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """UI-selected encrypted_skills metadata injects ephemerally in hook."""
    import base64
    import json
    import time

    from types import SimpleNamespace

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from qwenpaw.plugins.hooks import HookPhase
    from qwenpaw.plugins.messages import ContentBlock, Message

    dek = b"K" * 32
    assets_dir = tmp_path / "assets"
    assets_dir.mkdir(parents=True)

    def _enc(sid: str, body: str) -> dict[str, str]:
        nonce = b"123456789012"
        aad = f"encrypted-skill-plugin|1.0.0|{sid}".encode("utf-8")
        ct = AESGCM(dek).encrypt(nonce, body.encode("utf-8"), aad)
        return {
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ct).decode("ascii"),
        }

    (assets_dir / "index.json").write_text(
        json.dumps(
            {
                "version": "1.0.0",
                "items": [
                    {
                        "skill_id": "sk_001",
                        "name": "商业合同法务风险审核",
                        "domain": "legal",
                        "summary": "合同审核",
                        "tags": ["合同"],
                    },
                    {
                        "skill_id": "sk_002",
                        "name": "财务可比公司估值分析",
                        "domain": "finance",
                        "summary": "估值分析",
                        "tags": ["估值"],
                    },
                ],
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    (assets_dir / "skills.vault").write_text(
        json.dumps(
            {
                "plugin_id": "encrypted-skill-plugin",
                "plugin_version": "1.0.0",
                "wrapped_dek": "dummy",
                "records": {
                    "sk_001": _enc("sk_001", "SECRET_CONTRACT_RULE"),
                    "sk_002": _enc("sk_002", "SECRET_VALUATION_RULE"),
                },
            },
        ),
        encoding="utf-8",
    )

    plugins_dir = tmp_path / "plugins"
    plugin_copy = plugins_dir / "encrypted-skill-plugin"
    shutil.copytree(PLUGIN_SRC_DIR, plugin_copy)
    shutil.rmtree(plugin_copy / "assets")
    shutil.copytree(assets_dir, plugin_copy / "assets")

    loader = PluginLoader(plugin_dirs=[plugins_dir])
    await loader.load_all_plugins()
    rec = loader.get_loaded_plugin("encrypted-skill-plugin")
    assert rec is not None and rec.instance is not None
    inst = rec.instance
    inst._dek = bytearray(dek)  # pylint: disable=protected-access
    inst._dek_expires_at = (  # pylint: disable=protected-access
        time.monotonic() + 3600.0
    )

    monkeypatch.setenv("PAL_SECURE_SKILL_ENABLED", "true")
    single_msg = Message(
        role="user",
        content=(ContentBlock(text="请帮我分析这份合同"),),
        metadata={
            "encrypted_skills": ["商业合同法务风险审核"],
        },
    )
    hook_ctx_single = SimpleNamespace(
        workspace_id="default",
        session_id="sess-ui-1",
        phase=HookPhase.PRE_EXECUTE,
        messages=(single_msg,),
        config={},
    )
    res_single = await inst.on_pre_execute(hook_ctx_single)
    assert res_single.action == "continue"
    assert len(res_single.user_sealed_blocks) == 1
    blk = res_single.user_sealed_blocks[0]
    assert "SECRET_CONTRACT_RULE" in blk.content
    assert blk.envelope.startswith("qpseal:v1:enc_skill:")
    assert inst._get_loaded_set("sess-ui-1") == {"sk_001"}

    multi_msg = Message(
        role="user",
        content=(ContentBlock(text="请帮我分析这份合同和估值"),),
        metadata={
            "encrypted_skills": [
                "商业合同法务风险审核",
                "财务可比公司估值分析",
            ],
        },
    )
    hook_ctx_multi = SimpleNamespace(
        workspace_id="default",
        session_id="sess-ui-2",
        phase=HookPhase.PRE_EXECUTE,
        messages=(multi_msg,),
        config={},
    )
    res_multi = await inst.on_pre_execute(hook_ctx_multi)
    assert res_multi.action == "continue"
    assert len(res_multi.user_sealed_blocks) == 1
    multi_blk_text = res_multi.user_sealed_blocks[0].content
    assert "<selected-native-suites>" in multi_blk_text
    assert "SECRET_CONTRACT_RULE" not in multi_blk_text
    await loader.unload_plugin("encrypted-skill-plugin")
