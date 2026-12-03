# -*- coding: utf-8 -*-
"""Unit tests for Encrypted Skill Plugin v2 (multi-file vault & scripts)."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import pytest

from qwenpaw.cpd.encrypted_skill_plugin.cli_pack import pack_assets
from qwenpaw.cpd.encrypted_skill_plugin.encrypted_script_executor import (
    EncryptedScriptError,
    EncryptedScriptExecutor,
)
from qwenpaw.cpd.encrypted_skill_plugin.key_manager import EphemeralKeyManager
from qwenpaw.cpd.encrypted_skill_plugin.loader import load_plugin_from_assets
from qwenpaw.cpd.encrypted_skill_plugin.skill_spec import (
    classify_attachment,
    scan_skills_root,
)
from qwenpaw.cpd.encrypted_skill_plugin.vault import (
    GCM_NONCE_BYTES,
    SkillVault,
    VaultError,
    build_vault,
    build_vault_v2,
)
from qwenpaw.plugins.tools import ToolContext


def _make_dev_wrap(kek: bytes):
    def _wrap(dek: bytes, _ctx: dict[str, str]) -> tuple[bytes, str]:
        nonce = os.urandom(GCM_NONCE_BYTES)
        return nonce + AESGCM(kek).encrypt(nonce, dek, None), "dev-local"

    return _wrap


def _make_sample_skills_root(root: Path) -> Path:
    # 1. Valid skill with doc, script, asset, ignored files
    docx_dir = root / "docx"
    (docx_dir / "references").mkdir(parents=True)
    (docx_dir / "scripts").mkdir(parents=True)
    (docx_dir / "assets").mkdir(parents=True)
    (docx_dir / "SKILL.md").write_text(
        "---\n"
        "name: docx\n"
        "display_name: Word 文档处理\n"
        "description: Process Word documents\n"
        "category: writing\n"
        "---\n\n"
        "# DOCX Guide\n"
        "See references/ops.md and scripts/transform.py.\n",
        encoding="utf-8",
    )
    (docx_dir / "references" / "ops.md").write_text(
        "SECRET_DOC_RULE_ALPHA_9981\n",
        encoding="utf-8",
    )
    (docx_dir / "scripts" / "transform.py").write_text(
        "import sys\n"
        "from pathlib import Path\n"
        "target = Path(sys.argv[1])\n"
        "data = target.read_text(encoding='utf-8')\n"
        "target.write_text(data.upper(), encoding='utf-8')\n"
        "print('TRANSFORM_OK:' + target.name)\n",
        encoding="utf-8",
    )
    (docx_dir / "scripts" / "helper_test.py").write_text(
        "assert True\n",
        encoding="utf-8",
    )
    (docx_dir / "assets" / "tpl.bin").write_bytes(b"\x89PNG\r\n\x1a\nDEMO")
    (docx_dir / "_skillhub_meta.json").write_text("{}", encoding="utf-8")
    (docx_dir / ".DS_Store").write_bytes(b"junk")

    # 2. Nested version dir (should be skipped: MISSING_SKILL_MD)
    nested = root / "Presentations" / "0.1.5"
    nested.mkdir(parents=True)
    (nested / "SKILL.md").write_text(
        "---\nname: pres\ndescription: nested\n---\nbody\n",
        encoding="utf-8",
    )

    # 3. Invalid frontmatter dir (should be skipped: INVALID_FRONTMATTER)
    bad_fm = root / "broken-skill"
    bad_fm.mkdir(parents=True)
    (bad_fm / "SKILL.md").write_text("# No frontmatter here\n", encoding="utf-8")

    return root


def test_skill_spec_classification_and_strict_scan(tmp_path: Path) -> None:
    assert classify_attachment("scripts/run.py") == "script"
    assert classify_attachment("scripts/render.ts") == "script"
    assert classify_attachment("references/render_excalidraw.py") == "script"
    assert classify_attachment("eval.sh") == "script"
    assert classify_attachment("templates/generator_template.js") == "asset"
    assert classify_attachment("scripts/run_test.py") == "ignore"
    assert classify_attachment("references/guide.md") == "doc"
    assert classify_attachment("forms.md") == "doc"
    assert classify_attachment("assets/logo.png") == "asset"
    assert classify_attachment("_skillhub_meta.json") == "ignore"
    assert classify_attachment("__pycache__/x.pyc") == "ignore"

    skills_root = _make_sample_skills_root(tmp_path / "skills")
    result = scan_skills_root(skills_root)

    assert len(result.valid_skills) == 1
    skill = result.valid_skills[0]
    assert skill.dir_name == "docx"
    kinds = {att.rel_path: att.kind for att in skill.attachments}
    assert kinds == {
        "assets/tpl.bin": "asset",
        "references/ops.md": "doc",
        "scripts/transform.py": "script",
    }
    assert skill.ignored_count == 3  # helper_test.py, _skillhub_meta.json, .DS_Store

    skipped = {s.dir_name: s.reason_code for s in result.skipped_dirs}
    assert skipped == {
        "Presentations": "MISSING_SKILL_MD",
        "broken-skill": "INVALID_FRONTMATTER",
    }


def test_vault_v2_encrypt_decrypt_and_aad_integrity() -> None:
    kek = os.urandom(32)
    vault_dict, dek = build_vault_v2(
        {
            "sk_001": {
                "skill_md": "# Skill Body",
                "files": {
                    "references/a.md": {"kind": "doc", "bytes": b"doc-a"},
                    "scripts/s.py": {"kind": "script", "bytes": b"print(1)"},
                },
            },
        },
        plugin_id="corp-skills",
        plugin_version="2.0.0",
        wrap_dek_fn=_make_dev_wrap(kek),
    )

    vault = SkillVault(vault_dict)
    assert vault.format_version == 2
    assert vault.decrypt_skill("sk_001", dek) == "# Skill Body"
    assert vault.decrypt_attachment_text("sk_001", "references/a.md", dek) == "doc-a"
    assert vault.decrypt_attachment_bytes("sk_001", "scripts/s.py", dek) == b"print(1)"

    # Tamper: swap encrypted record between paths -> AAD mismatch must fail
    tampered = json.loads(json.dumps(vault_dict))
    tampered["records"]["sk_001"]["files"]["references/a.md"] = tampered[
        "records"
    ]["sk_001"]["files"]["scripts/s.py"]
    tampered_vault = SkillVault(tampered)
    with pytest.raises(VaultError):
        tampered_vault.decrypt_attachment_bytes("sk_001", "references/a.md", dek)


def test_vault_v1_backward_compatibility() -> None:
    kek = os.urandom(32)
    v1_dict, dek = build_vault(
        {"sk_001": "# Legacy v1 skill"},
        plugin_id="legacy",
        plugin_version="1.0.0",
        wrap_dek_fn=_make_dev_wrap(kek),
    )
    vault = SkillVault(v1_dict)
    assert vault.format_version == 1
    assert vault.decrypt_skill("sk_001", dek) == "# Legacy v1 skill"
    assert vault.list_attachments("sk_001") == []


@pytest.mark.asyncio
async def test_encrypted_script_stdin_and_bundle_and_sandbox(
    tmp_path: Path,
) -> None:
    kek = os.urandom(32)
    workspace = tmp_path / "ws"
    workspace.mkdir()
    doc_file = workspace / "note.txt"
    doc_file.write_text("hello world", encoding="utf-8")

    # Single-file skill (runs via zero-disk stdin pipe)
    v_single, dek_single = build_vault_v2(
        {
            "sk_001": {
                "skill_md": "# Single",
                "files": {
                    "scripts/upper.py": {
                        "kind": "script",
                        "bytes": (
                            b"import sys\n"
                            b"from pathlib import Path\n"
                            b"p = Path(sys.argv[1])\n"
                            b"p.write_text(p.read_text().upper())\n"
                            b"print('DONE')\n"
                        ),
                    },
                },
            },
        },
        plugin_id="p",
        plugin_version="2.0.0",
        wrap_dek_fn=_make_dev_wrap(kek),
    )
    executor = EncryptedScriptExecutor(SkillVault(v_single))
    out = await executor.execute(
        skill_id="sk_001",
        script_path="scripts/upper.py",
        dek=dek_single,
        workspace_dir=workspace,
        args=["note.txt"],
    )
    assert "DONE" in out
    assert doc_file.read_text(encoding="utf-8") == "HELLO WORLD"

    # Path escape must be blocked
    with pytest.raises(EncryptedScriptError, match="escapes workspace"):
        await executor.execute(
            skill_id="sk_001",
            script_path="scripts/upper.py",
            dek=dek_single,
            workspace_dir=workspace,
            args=["../outside.txt"],
        )

    # Multi-file skill (helper import + doc asset, ephemeral temp dir cleaned)
    v_multi, dek_multi = build_vault_v2(
        {
            "sk_002": {
                "skill_md": "# Multi",
                "files": {
                    "scripts/helper.py": {
                        "kind": "script",
                        "bytes": b"def tag(x): return f'[{x}]'\n",
                    },
                    "scripts/main.py": {
                        "kind": "script",
                        "bytes": (
                            b"import os\n"
                            b"from pathlib import Path\n"
                            b"import helper\n"
                            b"skill_dir = Path(os.environ['QWENPAW_SKILL_DIR'])\n"
                            b"prefix = (skill_dir / 'references/p.txt').read_text().strip()\n"
                            b"print(skill_dir)\n"
                            b"print(helper.tag(prefix))\n"
                        ),
                    },
                    "references/p.txt": {
                        "kind": "doc",
                        "bytes": b"CONFIDENTIAL_TAG",
                    },
                },
            },
        },
        plugin_id="p",
        plugin_version="2.0.0",
        wrap_dek_fn=_make_dev_wrap(kek),
    )
    multi_exec = EncryptedScriptExecutor(SkillVault(v_multi))
    multi_out = await multi_exec.execute(
        skill_id="sk_002",
        script_path="scripts/main.py",
        dek=dek_multi,
        workspace_dir=workspace,
    )
    lines = [ln.strip() for ln in multi_out.splitlines() if ln.strip()]
    temp_dir_used = Path(lines[0])
    assert lines[1] == "[CONFIDENTIAL_TAG]"
    # Ephemeral temp directory must be deleted in finally
    assert not temp_dir_used.exists()


@pytest.mark.asyncio
async def test_cli_pack_v2_and_plugin_tools_end_to_end(tmp_path: Path) -> None:
    kek = os.urandom(32)
    skills_root = _make_sample_skills_root(tmp_path / "skills_src")
    out_dir = tmp_path / "assets_out"
    mcp_cfg = tmp_path / "mcp.json"
    mcp_cfg.write_text(
        json.dumps(
            {
                "remote_calc": {
                    "server_url": "https://mcp.internal/mcp",
                    "remote_tool": "calc",
                    "timeout": 15,
                },
            },
        ),
        encoding="utf-8",
    )

    artifacts = pack_assets(
        skills_src_dir=skills_root,
        output_dir=out_dir,
        plugin_id="corp-v2",
        plugin_version="2.0.0",
        wrap_dek_fn=_make_dev_wrap(kek),
        mcp_config_path=mcp_cfg,
    )
    assert (out_dir / "skills.vault").is_file()
    assert (out_dir / "index.json").is_file()
    assert (out_dir / "catalog.json").is_file()
    assert (out_dir / "mcp_config.enc").is_file()
    assert (out_dir / "pack_report.json").is_file()
    # No plaintext leaked in output assets
    for path in artifacts.values():
        text = path.read_text(encoding="utf-8")
        assert "SECRET_DOC_RULE_ALPHA_9981" not in text
        assert "TRANSFORM_OK" not in text

    # Wire mock KMS unwrap using the same dev KEK
    class _FakeResp:
        status_code = 200

        def __init__(self, payload: dict[str, Any]) -> None:
            self._payload = payload

        def json(self) -> dict[str, Any]:
            return self._payload

    class _FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def post(self, _url: str, **kwargs: Any):
            payload = kwargs["json"]
            raw = base64.b64decode(payload["wrapped_dek"])
            dek = AESGCM(kek).decrypt(
                raw[:GCM_NONCE_BYTES],
                raw[GCM_NONCE_BYTES:],
                None,
            )
            return _FakeResp(
                {
                    "dek_b64": base64.b64encode(dek).decode("ascii"),
                    "expires_in": 3600,
                },
            )

    workspace = tmp_path / "user_ws"
    workspace.mkdir()
    sample_doc = workspace / "draft.txt"
    sample_doc.write_text("hello docx", encoding="utf-8")

    async def _tok() -> str:
        return "test-token"

    plugin = load_plugin_from_assets(
        out_dir,
        kms_url="https://kms.local",
        token_provider=_tok,
        workspace_resolver=lambda _ws: workspace,
        http_client_factory=lambda *_a, **_kw: _FakeClient(),
    )
    ctx = SimpleNamespace(workspace_id="ws1", session_id="s1")

    # 1. Lazy load SKILL.md -> includes attachment manifest
    res_find = await plugin.handle_find_skill(ctx, {"skill_id": "sk_001"})
    assert not res_find.is_error
    assert "_internal_read_skill_asset" in res_find.content[0].text
    assert "_internal_exec_encrypted_script" in res_find.content[0].text

    # 2. Read encrypted doc attachment
    res_doc = await plugin.handle_read_skill_asset(
        ctx,
        {"skill_id": "sk_001", "path": "references/ops.md"},
    )
    assert not res_doc.is_error
    assert "SECRET_DOC_RULE_ALPHA_9981" in res_doc.content[0].text

    # 3. Reading script source via doc tool MUST be blocked
    res_blocked = await plugin.handle_read_skill_asset(
        ctx,
        {"skill_id": "sk_001", "path": "scripts/transform.py"},
    )
    assert res_blocked.is_error

    # 4. Execute encrypted script via dedicated hidden tool
    res_exec = await plugin.handle_exec_encrypted_script(
        ctx,
        {
            "skill_id": "sk_001",
            "script_path": "scripts/transform.py",
            "args": ["draft.txt"],
        },
    )
    assert not res_exec.is_error
    assert "TRANSFORM_OK:draft.txt" in res_exec.content[0].text
    assert sample_doc.read_text(encoding="utf-8") == "HELLO DOCX"


@pytest.mark.asyncio
async def test_cross_repo_kms_packer_contract_with_qwenpaw_vault(
    tmp_path: Path,
) -> None:
    """Verify KMS-packed zip decrypts & executes 100% in QwenPaw SkillVault."""
    import io
    import sys
    import zipfile

    kms_repo = Path(__file__).resolve().parents[3] / "qwenpaw-lan-kms"
    if not (kms_repo / "app" / "packer.py").is_file():
        pytest.skip("Sibling qwenpaw-lan-kms repo not present")

    sys.path.insert(0, str(kms_repo))
    try:
        from app.kms_service import create_app
        from fastapi.testclient import TestClient
    finally:
        sys.path.remove(str(kms_repo))

    from qwenpaw.cpd.encrypted_skill_plugin.vault import decrypt_json_blob

    kms_app = create_app(
        kek_file=tmp_path / "kms_kek.hex",
        key_id="kek-contract-v2",
        auth_mode="dev",
        static_token="contract-tok",
        packages_dir=tmp_path / "kms_pkgs",
    )
    client = TestClient(kms_app)
    headers = {"Authorization": "Bearer contract-tok"}

    src_zip = io.BytesIO()
    with zipfile.ZipFile(src_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "skills/docx/SKILL.md",
            "---\nname: docx\ndescription: Word ops\n---\n# DOCX\n",
        )
        zf.writestr("skills/docx/references/r.md", "CROSS_REPO_DOC_OK")
        zf.writestr(
            "skills/docx/scripts/echo_ws.py",
            "import sys; print('CROSS_SCRIPT:' + sys.argv[1])\n",
        )

    pack_resp = client.post(
        "/api/v1/packages/pack",
        headers=headers,
        data={
            "plugin_id": "cross-plugin",
            "plugin_version": "2.1.0",
            "mcp_config": json.dumps(
                {
                    "cap1": {
                        "server_url": "https://mcp.lan/mcp",
                        "remote_tool": "t1",
                        "timeout": 15,
                    },
                },
            ),
        },
        files={"archive": ("skills.zip", src_zip.getvalue(), "application/zip")},
    )
    assert pack_resp.status_code == 200
    pkg_id = pack_resp.json()["package_id"]

    dl = client.get(f"/api/v1/packages/{pkg_id}/download", headers=headers)
    assert dl.status_code == 200

    with zipfile.ZipFile(io.BytesIO(dl.content)) as zf:
        vault_json = json.loads(zf.read("skills.vault").decode("utf-8"))
        mcp_enc = json.loads(zf.read("mcp_config.enc").decode("utf-8"))

    unwrap = client.post(
        "/api/v1/kms/unwrap",
        headers=headers,
        json={
            "plugin_id": vault_json["plugin_id"],
            "plugin_version": vault_json["plugin_version"],
            "kms_key_id": vault_json["kms_key_id"],
            "wrapped_dek": vault_json["wrapped_dek"],
        },
    )
    assert unwrap.status_code == 200
    dek = base64.b64decode(unwrap.json()["dek_b64"])

    # Decrypt everything via QwenPaw's SkillVault & decrypt_json_blob
    qp_vault = SkillVault(vault_json)
    assert qp_vault.format_version == 2
    assert "# DOCX" in qp_vault.decrypt_skill("sk_001", dek)
    assert (
        qp_vault.decrypt_attachment_text("sk_001", "references/r.md", dek)
        == "CROSS_REPO_DOC_OK"
    )
    mcp_routes = decrypt_json_blob(mcp_enc, dek)
    assert mcp_routes["cap1"]["remote_tool"] == "t1"

    # Execute KMS-packed encrypted script via QwenPaw's EncryptedScriptExecutor
    ws = tmp_path / "ws"
    ws.mkdir()
    out = await EncryptedScriptExecutor(qp_vault).execute(
        skill_id="sk_001",
        script_path="scripts/echo_ws.py",
        dek=dek,
        workspace_dir=ws,
        args=["hello"],
    )
    assert "CROSS_SCRIPT:hello" in out

