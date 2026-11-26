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

    # Confirm zero plaintext skill content in shipped assets.
    assets = PLUGIN_SRC_DIR / "assets"
    assert (assets / "skills.vault").is_file()
    assert (assets / "index.json").is_file()
    assert (assets / "mcp_config.enc").is_file()
    assert "风控总监复核" not in (assets / "skills.vault").read_text("utf-8")
    assert "风控总监复核" not in (assets / "index.json").read_text("utf-8")
    assert "lan-mcp.internal" not in (assets / "mcp_config.enc").read_text(
        "utf-8",
    )


@pytest.mark.asyncio
async def test_qwenpaw_plugin_loader_loads_and_unloads_plugin(
    tmp_path: Path,
) -> None:
    plugins_dir = tmp_path / "plugins"
    target = plugins_dir / "encrypted-skill-plugin"
    shutil.copytree(PLUGIN_SRC_DIR, target)

    loader = PluginLoader(plugin_dirs=[plugins_dir])
    await loader.load_all_plugins()

    inst = loader.lifecycle.get_instance("encrypted-skill-plugin")
    assert inst is not None
    assert inst.state is PluginState.ACTIVE

    # Verify /secure-skill, hidden tools, and secure_skill_mode are scheduled.
    hook_names = {h.hook_name for h in loader.registry.get_startup_hooks()}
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

    # Unload cleanly without errors.
    await loader.unload_plugin("encrypted-skill-plugin")
    remaining = loader.lifecycle.get_instance("encrypted-skill-plugin")
    assert remaining is None or remaining.state is PluginState.DISPOSED
    assert not any(
        "encrypted-skill-plugin" in h.hook_name
        for h in loader.registry.get_startup_hooks()
    )
