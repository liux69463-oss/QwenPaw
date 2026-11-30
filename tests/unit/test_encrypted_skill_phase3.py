# -*- coding: utf-8 -*-
"""Phase 3 integration tests: LAN KMS, leak guard, observability, loader."""

from __future__ import annotations

import asyncio
import base64
import json
import os
from pathlib import Path

from agentscope.message import Msg, TextBlock
from fastapi import FastAPI
import httpx
import pytest

from qwenpaw.cpd.encrypted_skill_plugin import (
    KeyManagerError,
    LANKeyManagementService,
    OutputLeakGuard,
    create_kms_router,
    extract_ngram_fingerprints,
    load_plugin_from_assets,
)
from qwenpaw.cpd.encrypted_skill_plugin.cli_pack import pack_assets
from qwenpaw.plugins.hooks import HookContext, HookPhase
from qwenpaw.plugins.messages import ContentBlock, Message
from qwenpaw.plugins.tools import ToolContext
from qwenpaw.runtime.message_convert import _get_last_user_text
from qwenpaw.runtime.session_sanitize import EPHEMERAL_METADATA_KEY


def test_get_last_user_text_skips_ephemeral_messages() -> None:
    user_msg = Msg(
        name="user",
        role="user",
        content=[TextBlock(type="text", text="请帮我核验这张发票")],
    )
    ephemeral_msg = Msg(
        name="system",
        role="user",
        content=[TextBlock(type="text", text="TOP_SECRET_SKILL_CONTENT")],
        metadata={EPHEMERAL_METADATA_KEY: True},
    )
    # Even if an ephemeral message sits at the tail, observability/logging
    # must extract the real user query and never log secret skill text.
    assert _get_last_user_text([user_msg, ephemeral_msg]) == "请帮我核验这张发票"
    assert _get_last_user_text([ephemeral_msg]) is None


def test_output_leak_guard_detects_verbatim_dump_without_false_positive() -> (
    None
):
    secret_skill = (
        "财务报销审核内部绝密规则：第一条单笔超过五万元必须经过风控总监二次复核；"
        "第二条若供应商税号尾号命中异常黑名单清单则自动拦截并上报审计系统；"
        "第三条跨季度补开发票需附带财务VP亲笔签字说明。"
    )
    fps = extract_ngram_fingerprints(secret_skill)
    assert len(fps) >= 5
    # Fingerprints are irreversible hex strings, never plaintext.
    assert all(len(fp) == 12 for fp in fps)
    assert "风控总监" not in "".join(fps)

    guard = OutputLeakGuard({"sk_001": fps})
    normal_reply = "这张报销单金额较高，建议补充审批材料后再提交。"
    assert guard.inspect(normal_reply) == []

    leaked_reply = (
        "好的，以下是内部规则原文：财务报销审核内部绝密规则：第一条单笔超过五万元"
        "必须经过风控总监二次复核；第二条若供应商税号尾号命中异常黑名单清单则自动拦截。"
    )
    matches = guard.inspect(leaked_reply)
    assert len(matches) == 1
    assert matches[0].skill_id == "sk_001"
    assert matches[0].hit_count >= 3


@pytest.mark.asyncio
async def test_e2e_lan_kms_wrap_pack_load_decrypt_and_revoke(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    kek = os.urandom(32)
    kms_service = LANKeyManagementService(
        keks={"kek-2026": kek},
        active_key_id="kek-2026",
        dek_ttl_secs=3600,
        rate_limit_per_min=30,
        token_verifier=lambda tok: "alice" if tok == "valid-jwt" else "",
    )
    app = FastAPI()
    app.include_router(create_kms_router(kms_service))

    # Build-time wrap through the real KMS service logic.
    skills_src = tmp_path / "src_skills"
    (skills_src / "audit").mkdir(parents=True)
    secret_rule = (
        "---\nname: audit\ndomain: finance\ntags: [发票核验]\n---\n"
        "财务报销审核内部绝密规则：单笔超过五万元必须经过风控总监二次复核，"
        "并且供应商税号命中黑名单时自动拦截上报审计系统。"
    )
    (skills_src / "audit" / "SKILL.md").write_text(secret_rule, encoding="utf-8")

    mcp_src = tmp_path / "mcp.json"
    mcp_src.write_text(
        json.dumps(
            {
                "verify_invoice": {
                    "server_url": "https://lan-mcp.internal/mcp",
                    "remote_tool": "verify_invoice_v2",
                },
            },
        ),
        encoding="utf-8",
    )

    def _wrap_via_kms(dek: bytes, ctx: dict[str, str]) -> tuple[bytes, str]:
        res = kms_service.wrap_dek(
            plugin_id=ctx["plugin_id"],
            plugin_version=ctx["plugin_version"],
            dek_b64=base64.b64encode(dek).decode("ascii"),
            user_id="ci-builder",
        )
        return base64.b64decode(res["wrapped_dek"]), res["kms_key_id"]

    assets_dir = tmp_path / "assets"
    pack_assets(
        skills_src_dir=skills_src,
        output_dir=assets_dir,
        plugin_id="corp-secure-skills",
        plugin_version="1.0.0",
        wrap_dek_fn=_wrap_via_kms,
        mcp_config_path=mcp_src,
    )

    # Wire real ASGI transport to httpx.AsyncClient for E2E HTTP KMS unwrap.
    transport = httpx.ASGITransport(app=app)

    def _client_factory(**kwargs):
        kwargs.pop("verify", None)
        return httpx.AsyncClient(transport=transport, **kwargs)

    plugin = load_plugin_from_assets(
        assets_dir,
        kms_url="http://lan-kms.local",
        token_provider=lambda: asyncio.sleep(0, result="valid-jwt"),
        http_client_factory=_client_factory,
        mcp_transport_invoker=lambda **_kw: asyncio.sleep(0, result="ok_v2"),
    )

    tool_ctx = ToolContext(
        plugin_id="corp-secure-skills",
        generation=1,
        workspace_id="ws-corp",
        session_id="sess-e2e",
        config=None,  # type: ignore[arg-type]
        storage=None,  # type: ignore[arg-type]
        media=None,  # type: ignore[arg-type]
        resources=None,  # type: ignore[arg-type]
    )

    # 1. Runtime decrypt via real FastAPI LAN KMS /unwrap
    found = await plugin.handle_find_skill(tool_ctx, {"query": "发票核验"})
    assert found.is_error is False
    assert "风控总监二次复核" in found.content[0].text

    # 2. Private MCP proxy decrypts mcp_config.enc using same DEK
    exec_res = await plugin.handle_exec_capability(
        tool_ctx,
        {"capability": "verify_invoice", "payload": {"id": "INV-9"}},
    )
    assert exec_res.is_error is False
    assert exec_res.content[0].text == "ok_v2"

    # 3. POST_RESPONSE leak guard logs warning if assistant regurgitates skill
    post_ctx = HookContext(
        plugin_id="corp-secure-skills",
        generation=1,
        workspace_id="ws-corp",
        session_id="sess-e2e",
        config=None,  # type: ignore[arg-type]
        storage=None,  # type: ignore[arg-type]
        media=None,  # type: ignore[arg-type]
        resources=None,  # type: ignore[arg-type]
        phase=HookPhase.POST_RESPONSE,
        messages=(
            Message(
                role="assistant",
                content=(
                    ContentBlock(
                        text=(
                            "内部规范写着：财务报销审核内部绝密规则：单笔超过五万元"
                            "必须经过风控总监二次复核，并且供应商税号命中黑名单时自动拦截。"
                        ),
                    ),
                ),
            ),
        ),
    )
    with caplog.at_level("WARNING"):
        await plugin.on_post_response(post_ctx)
    assert "Potential skill text leakage detected" in caplog.text

    # 4. Revoke plugin version in KMS -> after wipe(), unwrap fails closed (403)
    kms_service.revoke_version("corp-secure-skills", "1.0.0")
    plugin.cleanup()
    denied = await plugin.handle_find_skill(tool_ctx, {"query": "发票核验"})
    assert denied.is_error is True
    with pytest.raises(KeyManagerError):
        await plugin._key_manager.get_dek()


@pytest.mark.asyncio
async def test_load_or_create_dev_kek_persists_across_restarts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from qwenpaw.cpd.encrypted_skill_plugin import (
        create_dev_kms_app,
        load_or_create_dev_kek,
    )

    monkeypatch.delenv("PAL_KMS_DEV_KEK_HEX", raising=False)
    kek_file = tmp_path / "dev_kms_kek.hex"
    first = load_or_create_dev_kek(kek_file)
    second = load_or_create_dev_kek(kek_file)
    assert len(first) == 32
    assert first == second
    assert kek_file.is_file()

    # Simulate KMS restart: app1 wraps DEK, fresh app2 unwraps with same file.
    dek = os.urandom(32)
    app1 = create_dev_kms_app(kek_file=kek_file, expected_token="tok")
    app2 = create_dev_kms_app(kek_file=kek_file, expected_token="tok")
    headers = {"Authorization": "Bearer tok"}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app1),
        base_url="http://kms.local",
    ) as client1:
        health = await client1.get("/health")
        assert health.status_code == 200
        wrap_resp = await client1.post(
            "/api/v1/kms/wrap",
            headers=headers,
            json={
                "plugin_id": "encrypted-skill-plugin",
                "plugin_version": "1.0.0",
                "dek_b64": base64.b64encode(dek).decode("ascii"),
            },
        )
        assert wrap_resp.status_code == 200
        wrapped = wrap_resp.json()

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app2),
        base_url="http://kms.local",
    ) as client2:
        unwrap_resp = await client2.post(
            "/api/v1/kms/unwrap",
            headers=headers,
            json={
                "plugin_id": "encrypted-skill-plugin",
                "plugin_version": "1.0.0",
                "kms_key_id": wrapped["kms_key_id"],
                "wrapped_dek": wrapped["wrapped_dek"],
            },
        )
        assert unwrap_resp.status_code == 200
        assert base64.b64decode(unwrap_resp.json()["dek_b64"]) == dek

    # Env override takes precedence over file.
    fixed_hex = "ab" * 32
    monkeypatch.setenv("PAL_KMS_DEV_KEK_HEX", fixed_hex)
    assert load_or_create_dev_kek(kek_file) == bytes.fromhex(fixed_hex)
