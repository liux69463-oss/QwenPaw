# -*- coding: utf-8 -*-
"""Encrypted built-in skill and private MCP plugin (CPD module)."""

from .key_manager import EphemeralKeyManager, KeyManagerError
from .kms_server import LANKeyManagementService, create_kms_router
from .leak_guard import (
    LeakMatch,
    OutputLeakGuard,
    extract_ngram_fingerprints,
)
from .loader import load_plugin_from_assets
from .local_executor import LocalBinaryExecutor, LocalExecutionError
from .mcp_proxy import MCPProxyError, PrivateMCPProxy
from .plugin import EncryptedSkillPlugin, SECURE_SKILL_MODE_NAME
from .router import SkillHit, SkillRouter
from .vault import (
    SkillVault,
    VaultError,
    build_vault,
    decrypt_json_blob,
    encrypt_json_blob,
)

__all__ = [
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
    "SECURE_SKILL_MODE_NAME",
    "SkillHit",
    "SkillRouter",
    "SkillVault",
    "VaultError",
    "build_vault",
    "create_kms_router",
    "decrypt_json_blob",
    "encrypt_json_blob",
    "extract_ngram_fingerprints",
    "load_plugin_from_assets",
]
