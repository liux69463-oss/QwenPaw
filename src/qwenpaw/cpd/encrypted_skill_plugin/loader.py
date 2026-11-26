# -*- coding: utf-8 -*-
"""Bootstrap helper to instantiate EncryptedSkillPlugin from an assets dir."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Awaitable, Callable

from .key_manager import EphemeralKeyManager
from .leak_guard import OutputLeakGuard
from .local_executor import LocalBinaryExecutor
from .plugin import EncryptedSkillPlugin
from .router import SkillRouter
from .vault import SkillVault, VaultError

logger = logging.getLogger(__name__)


def _load_json_dict(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise VaultError(f"Failed to read asset file {path.name}") from exc
    if not isinstance(data, dict):
        raise VaultError(f"Asset file {path.name} must contain a JSON object")
    return data


def load_plugin_from_assets(
    assets_dir: Path,
    *,
    kms_url: str,
    token_provider: Callable[[], Awaitable[str]],
    embed_fn: Callable[[str], Awaitable[list[float]]] | None = None,
    bin_root: Path | None = None,
    local_capabilities: dict[str, str] | None = None,
    workspace_resolver: Callable[[str], Path] | None = None,
    http_client_factory: Callable[..., Any] | None = None,
    mcp_transport_invoker: Callable[..., Awaitable[str]] | None = None,
) -> EncryptedSkillPlugin:
    """Load vault, sanitized index, leak guard, and optional MCP/local exec."""
    vault = SkillVault.from_file(assets_dir / "skills.vault")
    index_data = _load_json_dict(assets_dir / "index.json")
    router = SkillRouter(index_data, embed_fn=embed_fn)
    leak_guard = OutputLeakGuard.from_index_data(index_data)
    key_manager = EphemeralKeyManager(
        kms_url=kms_url,
        vault_header=vault.header,
        token_provider=token_provider,
        http_client_factory=http_client_factory,
    )

    enc_mcp_path = assets_dir / "mcp_config.enc"
    encrypted_mcp_config = (
        _load_json_dict(enc_mcp_path) if enc_mcp_path.is_file() else None
    )
    local_executor = (
        LocalBinaryExecutor(bin_root, local_capabilities)
        if bin_root is not None and local_capabilities
        else None
    )

    logger.info(
        "Loaded encrypted skill plugin assets "
        "(plugin=%s version=%s has_mcp=%s has_local_bin=%s)",
        vault.plugin_id,
        vault.plugin_version,
        encrypted_mcp_config is not None,
        local_executor is not None,
    )
    return EncryptedSkillPlugin(
        vault=vault,
        router=router,
        key_manager=key_manager,
        encrypted_mcp_config=encrypted_mcp_config,
        token_provider=token_provider,
        local_executor=local_executor,
        workspace_resolver=workspace_resolver,
        mcp_transport_invoker=mcp_transport_invoker,
        leak_guard=leak_guard,
    )
