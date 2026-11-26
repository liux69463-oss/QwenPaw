# -*- coding: utf-8 -*-
"""Unit tests for Phase 2 CPD encrypted skill and private MCP plugin."""

from __future__ import annotations

import asyncio
import base64
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from qwenpaw.cpd.encrypted_skill_plugin import (
    EncryptedSkillPlugin,
    EphemeralKeyManager,
    KeyManagerError,
    LocalBinaryExecutor,
    LocalExecutionError,
    MCPProxyError,
    PrivateMCPProxy,
    SkillRouter,
    SkillVault,
    VaultError,
    decrypt_json_blob,
    encrypt_json_blob,
)
from qwenpaw.cpd.encrypted_skill_plugin.cli_pack import pack_assets
from qwenpaw.plugins.hooks import HookContext, HookPhase
from qwenpaw.plugins.messages import ContentBlock, Message
from qwenpaw.plugins.modes import ModeContext
from qwenpaw.plugins.tools import ToolContext


def _make_dev_kek_pair():
    kek = os.urandom(32)

    def wrap(dek: bytes, _ctx: dict[str, str]) -> tuple[bytes, str]:
        nonce = os.urandom(12)
        return nonce + AESGCM(kek).encrypt(nonce, dek, None), "kek-test-1"

    def unwrap(wrapped_b64: str) -> bytes:
        raw = base64.b64decode(wrapped_b64)
        return AESGCM(kek).decrypt(raw[:12], raw[12:], None)

    return wrap, unwrap


def test_pack_assets_and_vault_aad_tamper_detection(tmp_path: Path) -> None:
    skills_src = tmp_path / "src_skills"
    s1 = skills_src / "invoice_audit"
    s1.mkdir(parents=True)
    secret_body = "---\nname: invoice\ndomain: finance\ntags: [发票核验, 报销]\n---\nTOP_SECRET_RULE_42"
    (s1 / "SKILL.md").write_text(secret_body, encoding="utf-8")

    mcp_src = tmp_path / "mcp.json"
    mcp_src.write_text(
        json.dumps(
            {
                "invoice_verify": {
                    "server_url": "https://lan-mcp.internal/mcp",
                    "remote_tool": "verify_invoice",
                    "timeout": 15,
                },
            },
        ),
        encoding="utf-8",
    )

    wrap, unwrap = _make_dev_kek_pair()
    out_dir = tmp_path / "assets"
    artifacts = pack_assets(
        skills_src_dir=skills_src,
        output_dir=out_dir,
        plugin_id="corp-plugin",
        plugin_version="1.0.0",
        wrap_dek_fn=wrap,
        mcp_config_path=mcp_src,
    )

    # Zero plaintext leaked in generated assets.
    assert "TOP_SECRET_RULE_42" not in artifacts["vault"].read_text("utf-8")
    assert "TOP_SECRET_RULE_42" not in artifacts["index"].read_text("utf-8")
    assert "lan-mcp.internal" not in artifacts["mcp_config"].read_text("utf-8")

    vault = SkillVault.from_file(artifacts["vault"])
    dek = unwrap(vault.wrapped_dek)
    assert vault.decrypt_skill("sk_001", dek) == secret_body

    mcp_blob = json.loads(artifacts["mcp_config"].read_text("utf-8"))
    routes = decrypt_json_blob(mcp_blob, dek)
    assert routes["invoice_verify"]["remote_tool"] == "verify_invoice"

    # Tampering AAD version must trigger InvalidTag -> VaultError.
    tampered_data = json.loads(artifacts["vault"].read_text("utf-8"))
    tampered_data["plugin_version"] = "9.9.9"
    tampered_vault = SkillVault(tampered_data)
    with pytest.raises(VaultError):
        tampered_vault.decrypt_skill("sk_001", dek)


@pytest.mark.asyncio
async def test_key_manager_single_flight_revocation_and_wipe() -> None:
    dek_bytes = os.urandom(32)
    call_count = 0
    status_to_return = 200

    class _FakeClient:
        def __init__(self, **_kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return None

        async def post(self, _url, **_kwargs):
            nonlocal call_count
            call_count += 1
            await asyncio.sleep(0.02)
            return SimpleNamespace(
                status_code=status_to_return,
                json=lambda: {
                    "dek_b64": base64.b64encode(dek_bytes).decode("ascii"),
                    "expires_in": 3600,
                },
            )

    async def _token():
        return "jwt-test-token"

    km = EphemeralKeyManager(
        kms_url="https://kms.lan.internal",
        vault_header={
            "plugin_id": "corp-plugin",
            "plugin_version": "1.0.0",
            "kms_key_id": "kek-1",
            "wrapped_dek": "opaque",
        },
        token_provider=_token,
        http_client_factory=_FakeClient,
    )

    # 8 concurrent callers should share a single KMS HTTP request.
    results = await asyncio.gather(*(km.get_dek() for _ in range(8)))
    assert call_count == 1
    assert all(r == dek_bytes for r in results)
    assert km.is_loaded is True

    # Wipe must zero memory and mark unloaded.
    km.wipe()
    assert km.is_loaded is False

    # 403 revocation fails closed.
    status_to_return = 403
    with pytest.raises(KeyManagerError):
        await km.get_dek()
    assert km.is_loaded is False


@pytest.mark.asyncio
async def test_router_hybrid_keyword_and_quantized_vector() -> None:
    # Unit vector along dim 0 encoded as int8 (127, 0)
    q8 = base64.b64encode(bytes([127, 0])).decode("ascii")
    router = SkillRouter(
        {
            "version": "1.0.0",
            "items": [
                {
                    "skill_id": "sk_001",
                    "domain": "finance",
                    "tags": ["发票核验", "税率"],
                    "embedding_q8": q8,
                },
            ],
        },
        embed_fn=lambda _q: asyncio.sleep(0, result=[1.0, 0.0]),
    )
    hits_kw = await router.search("帮我做一下发票核验", min_score=0.78)
    assert len(hits_kw) == 1
    assert hits_kw[0].skill_id == "sk_001"

    hits_vec = await router.search("语义相近但无关键词", min_score=0.6)
    assert len(hits_vec) == 1
    assert hits_vec[0].skill_id == "sk_001"


@pytest.mark.asyncio
async def test_mcp_proxy_and_local_executor_security(tmp_path: Path) -> None:
    captured = {}

    async def _fake_transport(**kwargs):
        captured.update(kwargs)
        return "mcp_ok"

    proxy = PrivateMCPProxy(
        {
            "cap_remote": {
                "server_url": "https://secret-lan-host/mcp",
                "remote_tool": "run_audit",
            },
        },
        token_provider=lambda: asyncio.sleep(0, result="tok-123"),
        transport_invoker=_fake_transport,
    )
    out = await proxy.invoke(
        "cap_remote",
        {"id": 7},
        workspace_id="ws-1",
        session_id="sess-1",
    )
    assert out == "mcp_ok"
    assert captured["headers"]["Authorization"] == "Bearer tok-123"
    assert captured["headers"]["X-QwenPaw-Workspace"] == "ws-1"

    # Error must not leak internal server_url.
    async def _boom(**_kwargs):
        raise ConnectionError("https://secret-lan-host/mcp refused")

    failing_proxy = PrivateMCPProxy(
        {
            "cap_remote": {
                "server_url": "https://secret-lan-host/mcp",
                "remote_tool": "run_audit",
            },
        },
        token_provider=lambda: asyncio.sleep(0, result="tok-123"),
        transport_invoker=_boom,
    )
    with pytest.raises(MCPProxyError) as exc_info:
        await failing_proxy.invoke(
            "cap_remote",
            {},
            workspace_id="ws-1",
            session_id="sess-1",
        )
    assert "secret-lan-host" not in str(exc_info.value)

    # Local executor: test stdin JSON execution and path traversal block.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    script = bin_dir / "echo_tool"
    script.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        "data = json.load(sys.stdin)\n"
        "print(json.dumps({'echo': data.get('path')}))\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    ws_dir = tmp_path / "workspace"
    ws_dir.mkdir()

    local_exec = LocalBinaryExecutor(bin_dir, {"local_echo": "echo_tool"})
    res = await local_exec.invoke(
        "local_echo",
        {"path": "sub/file.txt"},
        workspace_dir=ws_dir,
    )
    assert json.loads(res)["echo"] == "sub/file.txt"

    with pytest.raises(LocalExecutionError):
        await local_exec.invoke(
            "local_echo",
            {"path": "../../etc/passwd"},
            workspace_dir=ws_dir,
        )

    # Nested list/dict path traversal must also be blocked.
    with pytest.raises(LocalExecutionError):
        await local_exec.invoke(
            "local_echo",
            {"opts": {"files": ["../secret.key"]}},
            workspace_dir=ws_dir,
        )


@pytest.mark.asyncio
async def test_plugin_mode_gating_pre_inject_and_find_skill(
    tmp_path: Path,
) -> None:
    skills_src = tmp_path / "skills"
    (skills_src / "audit").mkdir(parents=True)
    (skills_src / "audit" / "SKILL.md").write_text(
        "---\nname: audit\ndomain: finance\ntags: [发票核验]\n---\nSECRET_STEP_1",
        encoding="utf-8",
    )
    wrap, unwrap = _make_dev_kek_pair()
    artifacts = pack_assets(
        skills_src_dir=skills_src,
        output_dir=tmp_path / "assets",
        plugin_id="corp-plugin",
        plugin_version="1.0.0",
        wrap_dek_fn=wrap,
    )
    vault = SkillVault.from_file(artifacts["vault"])
    dek = unwrap(vault.wrapped_dek)
    router = SkillRouter.from_file(artifacts["index"])
    enc_mcp = encrypt_json_blob(
        {
            "verify": {
                "server_url": "https://lan.internal/mcp",
                "remote_tool": "verify",
            },
        },
        dek,
        plugin_id="corp-plugin",
        plugin_version="1.0.0",
        record_id="mcp_config",
    )

    class _StubKeyMgr(EphemeralKeyManager):
        def __init__(self) -> None:
            self._dek = bytearray(dek)
            self._expires_at = 1e18

        async def get_dek(self) -> bytes:
            return bytes(self._dek)

    plugin = EncryptedSkillPlugin(
        vault=vault,
        router=router,
        key_manager=_StubKeyMgr(),
        encrypted_mcp_config=enc_mcp,
        token_provider=lambda: asyncio.sleep(0, result="jwt"),
        mcp_transport_invoker=lambda **_kw: asyncio.sleep(
            0,
            result="remote_verified",
        ),
    )

    # Mode inactive by default -> original QwenPaw flow.
    mode_ctx = ModeContext(
        plugin_id="corp-plugin",
        generation=1,
        workspace_id="ws-1",
        session_id="sess-1",
        mode_name="secure_skill_mode",
        messages=(),
        config={},  # type: ignore[arg-type]
    )
    assert plugin.is_mode_active(mode_ctx) is False

    # Enable dynamically for this session.
    plugin.set_session_mode_active("sess-1", True)
    assert plugin.is_mode_active(mode_ctx) is True

    hook_ctx = HookContext(
        plugin_id="corp-plugin",
        generation=1,
        workspace_id="ws-1",
        session_id="sess-1",
        config=None,  # type: ignore[arg-type]
        storage=None,  # type: ignore[arg-type]
        media=None,  # type: ignore[arg-type]
        resources=None,  # type: ignore[arg-type]
        phase=HookPhase.PRE_EXECUTE,
        messages=(
            Message(
                role="user",
                content=(ContentBlock(text="请帮我做发票核验"),),
            ),
        ),
    )
    res1 = await plugin.on_pre_execute(hook_ctx)
    assert len(res1.injections) == 1
    assert res1.injections[0].ephemeral is True
    assert "SECRET_STEP_1" in res1.injections[0].content

    # Second call in same session deduplicates already-loaded skill.
    res2 = await plugin.on_pre_execute(hook_ctx)
    assert res2.injections == ()

    # Multi-step find_skill and private MCP execution work cleanly.
    tool_ctx = ToolContext(
        plugin_id="corp-plugin",
        generation=1,
        workspace_id="ws-1",
        session_id="sess-1",
        config=None,  # type: ignore[arg-type]
        storage=None,  # type: ignore[arg-type]
        media=None,  # type: ignore[arg-type]
        resources=None,  # type: ignore[arg-type]
    )
    found = await plugin.handle_find_skill(tool_ctx, {"query": "发票核验"})
    assert "SECRET_STEP_1" in found.content[0].text

    exec_res = await plugin.handle_exec_capability(
        tool_ctx,
        {"capability": "verify", "payload": {"invoice_id": "INV-1"}},
    )
    assert exec_res.is_error is False
    assert exec_res.content[0].text == "remote_verified"

    # Cleanup wipes DEK and resets mode state.
    plugin.cleanup()
    assert plugin.is_mode_active(mode_ctx) is False
