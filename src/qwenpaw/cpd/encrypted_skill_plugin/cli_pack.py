# -*- coding: utf-8 -*-
"""Offline build CLI to pack plaintext skills and MCP routes into vault v2."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Callable

from .leak_guard import extract_ngram_fingerprints
from .router import build_default_summary
from .skill_spec import scan_skills_root
from .vault import (
    AES_256_KEY_BYTES,
    GCM_NONCE_BYTES,
    VAULT_FORMAT_VERSION_V2,
    build_vault_v2,
    encrypt_json_blob,
)

DEFAULT_KMS_PACK_TIMEOUT_SECS = 10.0
KMS_TOKEN_ENV_VAR = "QWENPAW_KMS_TOKEN"
MAX_SUMMARY_CHARS = 160
MAX_STANDALONE_SUITE_TAGS = 5

_DOMAIN_CATEGORY_LABELS = {
    "writing": "办公文档",
    "document": "办公文档",
    "office": "办公文档",
    "data": "数据分析",
    "analytics": "数据分析",
    "design": "架构与图表",
    "diagram": "架构与图表",
    "architecture": "架构与图表",
    "frontend": "软件研发",
    "backend": "软件研发",
    "development": "软件研发",
    "engineering": "软件研发",
    "productivity": "效率协作",
    "research": "效率协作",
    "general": "通用能力",
}


def _default_category_for_domain(domain: str) -> str:
    key = (domain or "general").strip().lower()
    return _DOMAIN_CATEGORY_LABELS.get(key, domain.strip() or "通用能力")


def build_suite_mappings(
    skill_entries: list[dict[str, Any]],
    suites_config: dict[str, Any] | None = None,
    mcp_routes: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Group packed skills into public catalog suites and internal index maps.

    Returns ``(public_suites, index_suites, categories)``.
    ``public_suites`` is safe for frontend ``catalog.json`` (no internal
    ``skill_id``). ``index_suites`` is written into ``index.json`` for exact
    ``suite_id -> skill_ids`` runtime lookup without display-name collisions.
    """
    by_dir = {s["dir_name"]: s for s in skill_entries}
    by_name = {s["name"]: s for s in skill_entries}
    available_mcp = (
        set(mcp_routes.keys()) if isinstance(mcp_routes, dict) else set()
    )

    public_suites: list[dict[str, Any]] = []
    index_suites: list[dict[str, Any]] = []
    assigned_dirs: set[str] = set()
    seen_suite_ids: set[str] = set()

    raw_suites = (
        suites_config.get("suites")
        if isinstance(suites_config, dict)
        and isinstance(suites_config.get("suites"), list)
        else []
    )
    for idx, raw in enumerate(raw_suites, start=1):
        if not isinstance(raw, dict):
            continue
        suite_name = str(raw.get("name") or "").strip()
        if not suite_name:
            continue
        raw_members = raw.get("skills")
        if raw_members is None:
            raw_members = []
        if not isinstance(raw_members, list):
            raise ValueError(
                f"Suite '{suite_name}' field 'skills' must be a list",
            )
        members: list[dict[str, str]] = []
        member_skill_ids: list[str] = []
        seen_member_dirs: set[str] = set()
        for ref in raw_members:
            key = str(ref or "").strip()
            matched = by_dir.get(key) or by_name.get(key)
            if matched is None or matched["dir_name"] in seen_member_dirs:
                continue
            seen_member_dirs.add(matched["dir_name"])
            assigned_dirs.add(matched["dir_name"])
            members.append(
                {
                    "name": matched["name"],
                    "summary": matched["summary"],
                },
            )
            sid = str(matched.get("skill_id") or "").strip()
            if sid and sid not in member_skill_ids:
                member_skill_ids.append(sid)
        if not members:
            continue
        raw_mcp = raw.get("mcp_capabilities")
        if raw_mcp is None:
            raw_mcp = []
        if not isinstance(raw_mcp, list):
            raise ValueError(
                f"Suite '{suite_name}' field 'mcp_capabilities' must be a list",
            )
        mcp_caps = [
            str(c).strip()
            for c in raw_mcp
            if str(c or "").strip()
            and (not available_mcp or str(c).strip() in available_mcp)
        ]
        category = str(raw.get("category") or "").strip() or "通用能力"
        summary = (
            str(raw.get("summary") or "").strip() or members[0]["summary"]
        )
        raw_tags = raw.get("tags")
        if raw_tags is None:
            raw_tags = []
        if not isinstance(raw_tags, list):
            raise ValueError(
                f"Suite '{suite_name}' field 'tags' must be a list",
            )
        tags = [str(t).strip() for t in raw_tags if str(t or "").strip()]
        suite_id = str(raw.get("id") or f"suite_{idx:03d}").strip()
        norm_sid = suite_id.lower()
        if norm_sid in seen_suite_ids:
            raise ValueError(f"Duplicate suite_id in suites_config: {suite_id}")
        seen_suite_ids.add(norm_sid)
        public_suites.append(
            {
                "id": suite_id,
                "name": suite_name,
                "category": category,
                "summary": summary,
                "tags": tags,
                "mcp_capabilities": mcp_caps,
                "has_mcp": bool(mcp_caps),
                "skill_count": len(members),
                "skills": members,
            },
        )
        index_suites.append(
            {
                "suite_id": suite_id,
                "name": suite_name,
                "category": category,
                "summary": summary,
                "skill_ids": member_skill_ids,
                "mcp_capabilities": mcp_caps,
            },
        )

    for entry in skill_entries:
        if entry["dir_name"] in assigned_dirs:
            continue
        suite_id = f"suite_{entry['dir_name']}"
        norm_sid = suite_id.lower()
        suffix = 2
        while norm_sid in seen_suite_ids:
            suite_id = f"suite_{entry['dir_name']}_{suffix}"
            norm_sid = suite_id.lower()
            suffix += 1
        seen_suite_ids.add(norm_sid)
        category = _default_category_for_domain(entry["domain"])
        sid = str(entry.get("skill_id") or "").strip()
        public_suites.append(
            {
                "id": suite_id,
                "name": entry["name"],
                "category": category,
                "summary": entry["summary"],
                "tags": list(entry.get("tags") or [])[
                    :MAX_STANDALONE_SUITE_TAGS
                ],
                "mcp_capabilities": [],
                "has_mcp": False,
                "skill_count": 1,
                "skills": [
                    {
                        "name": entry["name"],
                        "summary": entry["summary"],
                    },
                ],
            },
        )
        index_suites.append(
            {
                "suite_id": suite_id,
                "name": entry["name"],
                "category": category,
                "summary": entry["summary"],
                "skill_ids": [sid] if sid else [],
                "mcp_capabilities": [],
            },
        )

    categories: list[str] = []
    for suite in public_suites:
        cat = suite["category"]
        if cat and cat not in categories:
            categories.append(cat)
    return public_suites, index_suites, categories


def build_public_suites(
    skill_entries: list[dict[str, Any]],
    suites_config: dict[str, Any] | None = None,
    mcp_routes: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Group packed skills into public suite catalog entries.

    Each suite represents 1+ skills plus optional MCP capability names.
    Skills not referenced by ``suites_config`` become standalone suites.
    """
    public_suites, _, categories = build_suite_mappings(
        skill_entries,
        suites_config=suites_config,
        mcp_routes=mcp_routes,
    )
    return public_suites, categories


def _extract_sanitized_tags(
    metadata: dict[str, Any],
    fallback_name: str,
) -> list[str]:
    raw_tags = metadata.get("tags")
    if isinstance(raw_tags, list) and raw_tags:
        return [str(t).strip() for t in raw_tags if str(t).strip()]
    name = str(metadata.get("name") or fallback_name).strip()
    return [name] if name else []


def _extract_sanitized_summary(
    metadata: dict[str, Any],
    domain: str,
    tags: list[str],
) -> str:
    """Extract a single-line trigger summary strictly from frontmatter.

    Never reads markdown body content so internal rules cannot leak into
    ``index.json``.
    """
    raw = (
        metadata.get("trigger")
        or metadata.get("description_zh")
        or metadata.get("description")
        or ""
    )
    cleaned = " ".join(str(raw).split()).strip()
    if cleaned:
        return cleaned[:MAX_SUMMARY_CHARS]
    return build_default_summary(domain, tags)[:MAX_SUMMARY_CHARS]


def pack_assets(
    *,
    skills_src_dir: Path,
    output_dir: Path,
    plugin_id: str,
    plugin_version: str,
    wrap_dek_fn: Callable[[bytes, dict[str, str]], tuple[bytes, str]],
    mcp_config_path: Path | None = None,
    suites_config_path: Path | None = None,
) -> dict[str, Path]:
    """Pack validated skills and optional MCP routes into vault v2 assets.

    Writes ``skills.vault`` (v2), sanitized ``index.json``, ``catalog.json``,
    ``pack_report.json``, and (when provided) ``mcp_config.enc`` under
    ``output_dir``. Never copies plaintext SKILL.md or scripts.
    """
    scan_result = scan_skills_root(skills_src_dir)
    if not scan_result.valid_skills:
        raise ValueError(f"No valid SKILL.md found under: {skills_src_dir}")

    output_dir.mkdir(parents=True, exist_ok=True)

    skills_v2_map: dict[str, dict[str, Any]] = {}
    index_items: list[dict[str, Any]] = []
    public_catalog_items: list[dict[str, str]] = []
    suite_source_entries: list[dict[str, Any]] = []
    packed_skill_reports: list[dict[str, Any]] = []

    for idx, skill in enumerate(scan_result.valid_skills, start=1):
        skill_id = f"sk_{idx:03d}"
        meta = skill.metadata
        domain = str(meta.get("domain") or meta.get("category") or "general")
        tags = _extract_sanitized_tags(meta, skill.dir_name)
        summary = _extract_sanitized_summary(meta, domain, tags)
        display_name = str(
            meta.get("display_name") or meta.get("name") or skill.dir_name,
        ).strip()

        files_payload: dict[str, dict[str, Any]] = {}
        attachment_meta: list[dict[str, Any]] = []
        counts = {"doc": 0, "script": 0, "asset": 0}
        for att in skill.attachments:
            files_payload[att.rel_path] = {
                "kind": att.kind,
                "bytes": att.raw_bytes,
            }
            attachment_meta.append(
                {
                    "path": att.rel_path,
                    "kind": att.kind,
                    "size": att.size,
                },
            )
            if att.kind in counts:
                counts[att.kind] += 1

        skills_v2_map[skill_id] = {
            "skill_md": skill.raw_skill_md,
            "files": files_payload,
        }
        index_items.append(
            {
                "skill_id": skill_id,
                "name": display_name,
                "domain": domain,
                "summary": summary,
                "tags": tags,
                "sections": list(meta.get("sections") or []),
                "attachments": attachment_meta,
                "leak_fingerprints": extract_ngram_fingerprints(skill.body),
            },
        )
        public_catalog_items.append(
            {
                "name": display_name,
                "summary": summary,
            },
        )
        suite_source_entries.append(
            {
                "skill_id": skill_id,
                "dir_name": skill.dir_name,
                "name": display_name,
                "domain": domain,
                "summary": summary,
                "tags": tags,
            },
        )
        packed_skill_reports.append(
            {
                "skill_id": skill_id,
                "dir_name": skill.dir_name,
                "display_name": display_name,
                "doc_count": counts["doc"],
                "script_count": counts["script"],
                "asset_count": counts["asset"],
                "ignored_count": skill.ignored_count,
                "warnings": list(skill.warnings),
            },
        )

    vault, dek = build_vault_v2(
        skills_v2_map,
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

    mcp_routes: dict[str, Any] | None = None
    has_mcp = False
    if mcp_config_path is not None:
        if not mcp_config_path.is_file():
            raise FileNotFoundError(
                f"MCP config file not found: {mcp_config_path}",
            )
        mcp_routes = json.loads(mcp_config_path.read_text(encoding="utf-8"))
        if not isinstance(mcp_routes, dict):
            raise ValueError("MCP config root must be a JSON object")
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
        has_mcp = True

    suites_config: dict[str, Any] | None = None
    if suites_config_path is not None:
        if not suites_config_path.is_file():
            raise FileNotFoundError(
                f"Suites config file not found: {suites_config_path}",
            )
        parsed_suites = json.loads(
            suites_config_path.read_text(encoding="utf-8"),
        )
        if not isinstance(parsed_suites, dict):
            raise ValueError("Suites config root must be a JSON object")
        suites_config = parsed_suites

    public_suites, index_suites, public_categories = build_suite_mappings(
        suite_source_entries,
        suites_config=suites_config,
        mcp_routes=mcp_routes,
    )
    index_path = output_dir / "index.json"
    index_path.write_text(
        json.dumps(
            {
                "version": plugin_version,
                "items": index_items,
                "suites": index_suites,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    artifacts["index"] = index_path

    catalog_path = output_dir / "catalog.json"
    catalog_path.write_text(
        json.dumps(
            {
                "version": plugin_version,
                "categories": public_categories,
                "suites": public_suites,
                "items": public_catalog_items,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    artifacts["catalog"] = catalog_path

    pack_report = {
        "plugin_id": plugin_id,
        "plugin_version": plugin_version,
        "packed_at": datetime.now(timezone.utc).isoformat(),
        "vault_format_version": VAULT_FORMAT_VERSION_V2,
        "has_mcp_config": has_mcp,
        "packed_count": len(packed_skill_reports),
        "skipped_count": len(scan_result.skipped_dirs),
        "packed_skills": packed_skill_reports,
        "skipped_dirs": [
            {
                "dir_name": item.dir_name,
                "reason_code": item.reason_code,
                "detail": item.detail,
            }
            for item in scan_result.skipped_dirs
        ],
    }
    report_path = output_dir / "pack_report.json"
    report_path.write_text(
        json.dumps(pack_report, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    artifacts["report"] = report_path

    return artifacts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pack plaintext skills into AES-256-GCM vault v2 assets.",
    )
    parser.add_argument("--skills-dir", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--plugin-id", required=True)
    parser.add_argument("--plugin-version", required=True)
    parser.add_argument("--mcp-config", type=Path, default=None)
    parser.add_argument("--suites-config", type=Path, default=None)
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

        try:
            kek = bytes.fromhex(args.dev_local_kek_hex)
        except ValueError as exc:
            raise SystemExit(
                "--dev-local-kek-hex must be valid hexadecimal",
            ) from exc
        if len(kek) != AES_256_KEY_BYTES:
            raise SystemExit(
                "--dev-local-kek-hex must decode to 32 bytes (64 hex chars)",
            )

        def _dev_wrap(dek: bytes, _ctx: dict[str, str]) -> tuple[bytes, str]:
            nonce = os.urandom(GCM_NONCE_BYTES)
            return nonce + AESGCM(kek).encrypt(nonce, dek, None), "dev-local"

        wrap_fn = _dev_wrap
    else:
        raise SystemExit(
            "Provide --kms-url (production) or --dev-local-kek-hex (dev).",
        )

    try:
        pack_assets(
            skills_src_dir=args.skills_dir,
            output_dir=args.output_dir,
            plugin_id=args.plugin_id,
            plugin_version=args.plugin_version,
            wrap_dek_fn=wrap_fn,
            mcp_config_path=args.mcp_config,
            suites_config_path=args.suites_config,
        )
    except (OSError, ValueError) as exc:
        raise SystemExit(f"Asset packing failed: {exc}") from exc
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
