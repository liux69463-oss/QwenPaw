# -*- coding: utf-8 -*-
"""Tests for sticky session_active_skills persistence & System Prompt tail."""

from __future__ import annotations

import asyncio
import base64
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from qwenpaw.cpd.encrypted_skill_plugin import (
    EncryptedSkillPlugin,
    EphemeralKeyManager,
    LANKeyManagementService,
    SECURE_SKILL_ENV_KEY,
    SessionActiveSkillStore,
    SkillRouter,
    SkillVault,
    build_vault,
)
from qwenpaw.plugins.compliance import check_plugin
from qwenpaw.plugins.hooks import HookPhase
from qwenpaw.plugins.modes import ModeContext


class _FakeKMSResponse:
    def __init__(self, status_code: int, body: dict) -> None:
        self.status_code = status_code
        self._body = body

    def json(self) -> dict:
        return self._body


class _FakeKMSClient:
    def __init__(self, kms: LANKeyManagementService, *, fail: bool = False):
        self._kms = kms
        self._fail = fail

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc):
        return False

    async def post(self, _url: str, *, headers: dict, json: dict):
        if self._fail:
            return _FakeKMSResponse(401, {"detail": "revoked"})
        try:
            user = self._kms.authenticate(headers.get("Authorization"))
        except Exception:
            return _FakeKMSResponse(401, {"detail": "unauthorized"})
        res = self._kms.unwrap_dek(
            user_id=user,
            plugin_id=json["plugin_id"],
            plugin_version=json["plugin_version"],
            kms_key_id=json["kms_key_id"],
            wrapped_dek=json["wrapped_dek"],
        )
        return _FakeKMSResponse(200, res)


def _build_fixture(tmp_path: Path):
    kek = os.urandom(32)
    kms = LANKeyManagementService(
        keks={"kek-test": kek},
        active_key_id="kek-test",
        token_verifier=lambda t: "alice" if t == "tok-ok" else "",
    )
    def _wrap_fn(dek: bytes, meta: dict[str, str]) -> tuple[bytes, str]:
        resp = kms.wrap_dek(
            plugin_id=meta["plugin_id"],
            plugin_version=meta["plugin_version"],
            dek_b64=base64.b64encode(dek).decode("ascii"),
            user_id="alice",
        )
        return (
            base64.b64decode(resp["wrapped_dek"]),
            resp["kms_key_id"],
        )

    vault_dict, _ = build_vault(
        {
            "sk_001": "SECRET_RULE_ALPHA: 合同责任上限不得低于年费 100%。",
            "sk_002": "SECRET_RULE_BETA: 可比公司估值须排除极端离群值。",
            "sk_003": "SECRET_RULE_GAMMA: 安全事件 15 分钟内须升级通知。",
        },
        plugin_id="encrypted-skill-plugin",
        plugin_version="1.0.0",
        wrap_dek_fn=_wrap_fn,
    )
    vault = SkillVault(vault_dict)
    router = SkillRouter(
        {
            "version": "1.0.0",
            "items": [
                {
                    "skill_id": "sk_001",
                    "domain": "legal",
                    "summary": "合同审核场景",
                    "tags": ["合同"],
                },
                {
                    "skill_id": "sk_002",
                    "domain": "finance",
                    "summary": "估值分析场景",
                    "tags": ["估值"],
                },
                {
                    "skill_id": "sk_003",
                    "domain": "security",
                    "summary": "应急响应场景",
                    "tags": ["安全"],
                },
            ],
        },
    )
    store_path = tmp_path / "session_active_skills.json"
    return kms, vault, router, store_path


def test_session_store_lru_ttl_and_zero_plaintext(tmp_path: Path) -> None:
    now = [1000.0]
    store_path = tmp_path / "session_active_skills.json"
    store = SessionActiveSkillStore(
        storage_path=store_path,
        max_skills_per_session=2,
        max_sessions=2,
        ttl_secs=60.0,
        clock=lambda: now[0],
    )

    assert store.record_skills("s1", ["sk_001"]) == ["sk_001"]
    assert store.record_skills("s1", ["sk_002"]) == ["sk_001", "sk_002"]
    # 3rd skill evicts oldest (sk_001)
    assert store.record_skills("s1", ["sk_003"]) == ["sk_002", "sk_003"]

    raw_text = store_path.read_text(encoding="utf-8")
    assert "SECRET_RULE" not in raw_text
    parsed = json.loads(raw_text)
    assert parsed["sessions"]["s1"]["skill_ids"] == ["sk_002", "sk_003"]

    # Global session cap (max_sessions=2)
    now[0] = 1010.0
    store.record_skills("s2", ["sk_001"])
    now[0] = 1020.0
    store.record_skills("s3", ["sk_002"])
    assert store.get_active_skills("s1") == []
    assert store.get_active_skills("s2") == ["sk_001"]
    assert store.get_active_skills("s3") == ["sk_002"]

    # TTL expiration
    now[0] = 1200.0
    assert store.get_active_skills("s2") == []
    assert store.get_active_skills("s3") == []

    # Malformed file degrades cleanly
    store_path.write_text("{corrupt", encoding="utf-8")
    broken_store = SessionActiveSkillStore(storage_path=store_path)
    broken_store.load()
    assert broken_store.get_active_skills("s1") == []


@pytest.mark.asyncio
async def test_restart_rehydration_prompt_tail_and_concurrency(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(SECURE_SKILL_ENV_KEY, "true")
    kms, vault, router, store_path = _build_fixture(tmp_path)

    async def _tok() -> str:
        return "tok-ok"

    def _make_plugin(*, fail_kms: bool = False) -> EncryptedSkillPlugin:
        km = EphemeralKeyManager(
            kms_url="http://kms.local",
            vault_header=vault.header,
            token_provider=_tok,
            http_client_factory=lambda **_kw: _FakeKMSClient(
                kms,
                fail=fail_kms,
            ),
        )
        store = SessionActiveSkillStore(storage_path=store_path)
        return EncryptedSkillPlugin(
            vault=vault,
            router=router,
            key_manager=km,
            session_store=store,
        )

    # Turn 1: model calls _internal_find_skill -> persists opaque skill_id
    plugin_before_restart = _make_plugin()
    tool_ctx = SimpleNamespace(
        plugin_id="encrypted-skill-plugin",
        generation=1,
        workspace_id="ws1",
        session_id="sess-alpha",
        config={},
    )
    res = await plugin_before_restart.handle_find_skill(
        tool_ctx,
        {"skill_id": "sk_001"},
    )
    assert not res.is_error
    assert "SECRET_RULE_ALPHA" in res.content[0].text
    assert store_path.is_file()
    assert "SECRET_RULE_ALPHA" not in store_path.read_text(encoding="utf-8")

    # Simulate process restart: brand new plugin & empty KeyManager
    plugin_after_restart = _make_plugin()
    assert not plugin_after_restart._key_manager.is_loaded

    hook_ctx = SimpleNamespace(
        plugin_id="encrypted-skill-plugin",
        generation=1,
        workspace_id="ws1",
        session_id="sess-alpha",
        config={},
        phase=HookPhase.PRE_AGENT_BUILD,
    )
    await plugin_after_restart.on_pre_agent_build(hook_ctx)
    assert plugin_after_restart._key_manager.is_loaded

    async def _simulate_turn(session_id: str) -> str:
        mode_ctx = ModeContext(
            plugin_id="encrypted-skill-plugin",
            generation=1,
            workspace_id="ws1",
            session_id=session_id,
            mode_name="secure_skill_mode",
            messages=(),
            config={},
        )
        assert plugin_after_restart.is_mode_active(mode_ctx) is True
        # Mimic AgentBuilder.build(): run_sync_io copies ContextVar to thread
        return await asyncio.to_thread(
            plugin_after_restart.build_active_skills_prompt,
        )

    # Concurrent sessions must stay isolated via ContextVar
    prompt_a, prompt_b = await asyncio.gather(
        _simulate_turn("sess-alpha"),
        _simulate_turn("sess-empty"),
    )
    assert "<active-internal-skills>" in prompt_a
    assert "【严格机密】" in prompt_a
    assert "SECRET_RULE_ALPHA" in prompt_a
    assert prompt_b == ""

    # KMS revocation degrades safely without raising
    revoked_plugin = _make_plugin(fail_kms=True)
    await revoked_plugin.on_pre_agent_build(hook_ctx)
    assert not revoked_plugin._key_manager.is_loaded
    assert revoked_plugin.build_active_skills_prompt("sess-alpha") == ""


def test_installable_plugin_passes_sdk_compliance_after_update() -> None:
    plugin_root = Path("plugins/general/encrypted-skill-plugin").resolve()
    report = check_plugin(plugin_root)
    assert report.ok, f"Compliance errors: {report.errors}"
