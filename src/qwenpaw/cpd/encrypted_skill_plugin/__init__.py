# -*- coding: utf-8 -*-
"""Encrypted built-in skill and private MCP plugin (CPD module)."""

from .encrypted_script_executor import (
    EncryptedScriptError,
    EncryptedScriptExecutor,
)
from .key_manager import EphemeralKeyManager, KeyManagerError
from .kms_server import (
    LANKeyManagementService,
    create_dev_kms_app,
    create_kms_router,
    load_or_create_dev_kek,
)
from .leak_guard import (
    LeakMatch,
    OutputLeakGuard,
    extract_ngram_fingerprints,
)
from .loader import load_plugin_from_assets
from .local_executor import LocalBinaryExecutor, LocalExecutionError
from .mcp_proxy import MCPProxyError, PrivateMCPProxy
from .plugin import (
    DIRECT_INJECT_SKILL_THRESHOLD,
    EXEC_SCRIPT_TOOL_NAME,
    EncryptedSkillPlugin,
    READ_ASSET_TOOL_NAME,
    SECURE_SKILL_ENV_KEY,
    SECURE_SKILL_MODE_NAME,
    is_secure_skill_env_enabled,
)
from .router import CatalogEntry, SkillHit, SkillRouter, SuiteEntry
from .sealed_codec import (
    SEALED_CODEC_ID,
    SEALED_ENVELOPE_PREFIX,
    VERSION_UPDATED_PLACEHOLDER,
    VaultSealedCodec,
)
from .skill_spec import (
    SkillAttachment,
    SkillScanResult,
    SkippedSkillDir,
    ValidatedSkill,
    classify_attachment,
    scan_skills_root,
)
from .vault import (
    SkillVault,
    VaultError,
    build_vault,
    build_vault_v2,
    decrypt_json_blob,
    encrypt_json_blob,
)

__all__ = [
    "CatalogEntry",
    "DIRECT_INJECT_SKILL_THRESHOLD",
    "EXEC_SCRIPT_TOOL_NAME",
    "EncryptedScriptError",
    "EncryptedScriptExecutor",
    "EncryptedSkillPlugin",
    "EphemeralKeyManager",
    "KeyManagerError",
    "LANKeyManagementService",
    "LeakMatch",
    "LocalBinaryExecutor",
    "LocalExecutionError",
    "MCPProxyError",
    "OutputLeakGuard",
    "PrivateMCPProxy",
    "READ_ASSET_TOOL_NAME",
    "SEALED_CODEC_ID",
    "SEALED_ENVELOPE_PREFIX",
    "SECURE_SKILL_ENV_KEY",
    "SECURE_SKILL_MODE_NAME",
    "SkillAttachment",
    "SkillHit",
    "SkillRouter",
    "SkillScanResult",
    "SkillVault",
    "SkippedSkillDir",
    "SuiteEntry",
    "VERSION_UPDATED_PLACEHOLDER",
    "ValidatedSkill",
    "VaultError",
    "VaultSealedCodec",
    "build_vault",
    "build_vault_v2",
    "classify_attachment",
    "create_dev_kms_app",
    "create_kms_router",
    "decrypt_json_blob",
    "encrypt_json_blob",
    "extract_ngram_fingerprints",
    "is_secure_skill_env_enabled",
    "load_or_create_dev_kek",
    "load_plugin_from_assets",
    "scan_skills_root",
]
