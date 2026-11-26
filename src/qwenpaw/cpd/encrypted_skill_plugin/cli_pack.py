# -*- coding: utf-8 -*-
"""Offline build CLI to pack plaintext skills and MCP routes into vault."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Callable

import frontmatter

from .leak_guard import extract_ngram_fingerprints
from .vault import GCM_NONCE_BYTES, build_vault, encrypt_json_blob

DEFAULT_KMS_PACK_TIMEOUT_SECS = 10.0
KMS_TOKEN_ENV_VAR = "QWENPAW_KMS_TOKEN"


def _extract_sanitized_tags(post: Any, fallback_name: str) -> list[str]:
    raw_tags = post.get("tags")
    if isinstance(raw_tags, list) and raw_tags:
        return [str(t).strip() for t in raw_tags if str(t).strip()]
    name = str(post.get("name") or fallback_name).strip()
    return [name] if name else []


def pack_assets(
    *,
    skills_src_dir: Path,
    output_dir: Path,
    plugin_id: str,
    plugin_version: str,
    wrap_dek_fn: Callable[[bytes, dict[str, str]], tuple[bytes, str]],
    mcp_config_path: Path | None = None,
) -> dict[str, Path]:
    """Pack plaintext skills and optional MCP routes into encrypted assets.

    Writes ``skills.vault``, sanitized ``index.json``, and (when provided)
    ``mcp_config.enc`` under ``output_dir``. Never copies plaintext SKILL.md.
    """
    output_dir.mkdir(parents=True, exist_ok=True)

    skills_map: dict[str, str] = {}
    index_items: list[dict[str, Any]] = []

    skill_dirs = sorted(
        p for p in skills_src_dir.iterdir() if (p / "SKILL.md").is_file()
    )
    for idx, skill_dir in enumerate(skill_dirs, start=1):
        skill_id = f"sk_{idx:03d}"
        raw_md = (skill_dir / "SKILL.md").read_text(encoding="utf-8")
        post = frontmatter.loads(raw_md)
        skills_map[skill_id] = raw_md
        index_items.append(
            {
                "skill_id": skill_id,
                "domain": str(post.get("domain") or "general"),
                "tags": _extract_sanitized_tags(post, skill_dir.name),
                "sections": list(post.get("sections") or []),
                "leak_fingerprints": extract_ngram_fingerprints(post.content),
            },
        )

    vault, dek = build_vault(
        skills_map,
        plugin_id=plugin_id,
        plugin_version=plugin_version,
        wrap_dek_fn=wrap_dek_fn,
    )

    artifacts: dict[str, Path] = {}
    vault_path = output_dir / "skills.vault"
    vault_path.write_text(
        json.dumps(vault, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    artifacts["vault"] = vault_path

    index_path = output_dir / "index.json"
    index_path.write_text(
        json.dumps(
            {"version": plugin_version, "items": index_items},
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    artifacts["index"] = index_path

    if mcp_config_path is not None and mcp_config_path.is_file():
        mcp_routes = json.loads(mcp_config_path.read_text(encoding="utf-8"))
        enc_blob = encrypt_json_blob(
            mcp_routes,
            dek,
            plugin_id=plugin_id,
            plugin_version=plugin_version,
            record_id="mcp_config",
        )
        mcp_out = output_dir / "mcp_config.enc"
        mcp_out.write_text(
            json.dumps(enc_blob, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        artifacts["mcp_config"] = mcp_out

    return artifacts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pack plaintext skills into AES-256-GCM vault assets.",
    )
    parser.add_argument("--skills-dir", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--plugin-id", required=True)
    parser.add_argument("--plugin-version", required=True)
    parser.add_argument("--mcp-config", type=Path, default=None)
    parser.add_argument(
        "--kms-url",
        default="",
        help="LAN KMS base URL for production /api/v1/kms/wrap.",
    )
    parser.add_argument(
        "--kms-token",
        default="",
        help="Bearer token for LAN KMS /api/v1/kms/wrap.",
    )
    parser.add_argument(
        "--dev-local-kek-hex",
        help="Development-only 64-hex KEK for local testing without KMS.",
    )
    args = parser.parse_args(argv)

    if args.kms_url:
        import base64
        import os
        import httpx

        kms_base = args.kms_url.rstrip("/")
        kms_token = args.kms_token or os.environ.get(KMS_TOKEN_ENV_VAR, "")
        if not kms_token:
            raise SystemExit(
                f"KMS token required via --kms-token or {KMS_TOKEN_ENV_VAR}.",
            )

        def _kms_wrap(dek: bytes, ctx: dict[str, str]) -> tuple[bytes, str]:
            try:
                with httpx.Client(
                    timeout=DEFAULT_KMS_PACK_TIMEOUT_SECS,
                    verify=True,
                    trust_env=False,
                ) as client:
                    resp = client.post(
                        f"{kms_base}/api/v1/kms/wrap",
                        headers={"Authorization": f"Bearer {kms_token}"},
                        json={
                            "plugin_id": ctx["plugin_id"],
                            "plugin_version": ctx["plugin_version"],
                            "dek_b64": base64.b64encode(dek).decode("ascii"),
                        },
                    )
                resp.raise_for_status()
                data = resp.json()
                return base64.b64decode(data["wrapped_dek"]), str(
                    data["kms_key_id"],
                )
            except httpx.HTTPStatusError as exc:
                raise SystemExit(
                    f"LAN KMS wrap failed (HTTP {exc.response.status_code})",
                ) from exc
            except (httpx.HTTPError, KeyError, ValueError, TypeError) as exc:
                raise SystemExit(
                    f"LAN KMS wrap failed ({type(exc).__name__})",
                ) from exc

        wrap_fn = _kms_wrap
    elif args.dev_local_kek_hex:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        import os

        kek = bytes.fromhex(args.dev_local_kek_hex)

        def _dev_wrap(dek: bytes, _ctx: dict[str, str]) -> tuple[bytes, str]:
            nonce = os.urandom(GCM_NONCE_BYTES)
            return nonce + AESGCM(kek).encrypt(nonce, dek, None), "dev-local"

        wrap_fn = _dev_wrap
    else:
        raise SystemExit(
            "Provide --kms-url (production) or --dev-local-kek-hex (dev).",
        )

    pack_assets(
        skills_src_dir=args.skills_dir,
        output_dir=args.output_dir,
        plugin_id=args.plugin_id,
        plugin_version=args.plugin_version,
        wrap_dek_fn=wrap_fn,
        mcp_config_path=args.mcp_config,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
