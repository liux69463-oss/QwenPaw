# -*- coding: utf-8 -*-
"""AES-256-GCM envelope-encrypted skill vault (v1/v2) and MCP container."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
from pathlib import Path
from typing import Any, Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

logger = logging.getLogger(__name__)

VAULT_FORMAT_VERSION = 1
VAULT_FORMAT_VERSION_V2 = 2
SUPPORTED_VAULT_VERSIONS = frozenset(
    {VAULT_FORMAT_VERSION, VAULT_FORMAT_VERSION_V2},
)
AES_256_KEY_BYTES = 32
GCM_NONCE_BYTES = 12
FINGERPRINT_HEX_LEN = 8


class VaultError(RuntimeError):
    """Raised when vault format, integrity, or decryption fails."""


def _build_aad(plugin_id: str, plugin_version: str, record_id: str) -> bytes:
    return f"{plugin_id}|{plugin_version}|{record_id}".encode("utf-8")


def _build_attachment_aad(
    plugin_id: str,
    plugin_version: str,
    skill_id: str,
    rel_path: str,
) -> bytes:
    return f"{plugin_id}|{plugin_version}|{skill_id}|{rel_path}".encode(
        "utf-8",
    )


def _encrypt_record_bytes(
    aesgcm: AESGCM,
    plain_bytes: bytes,
    aad: bytes,
) -> dict[str, str]:
    nonce = os.urandom(GCM_NONCE_BYTES)
    ct = aesgcm.encrypt(nonce, plain_bytes, aad)
    digest = hashlib.sha256(plain_bytes).hexdigest()[:FINGERPRINT_HEX_LEN]
    return {
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ct).decode("ascii"),
        "sha256_prefix": digest,
    }


def encrypt_json_blob(
    payload: dict[str, Any],
    dek: bytes,
    *,
    plugin_id: str,
    plugin_version: str,
    record_id: str,
) -> dict[str, Any]:
    """Encrypt a JSON-serializable dict with AES-256-GCM + AAD."""
    if len(dek) != AES_256_KEY_BYTES:
        raise VaultError("DEK must be 32 bytes for AES-256-GCM")
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    nonce = os.urandom(GCM_NONCE_BYTES)
    aad = _build_aad(plugin_id, plugin_version, record_id)
    ct = AESGCM(dek).encrypt(nonce, raw, aad)
    return {
        "format_version": VAULT_FORMAT_VERSION,
        "plugin_id": plugin_id,
        "plugin_version": plugin_version,
        "record_id": record_id,
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ct).decode("ascii"),
    }


def decrypt_json_blob(blob: dict[str, Any], dek: bytes) -> dict[str, Any]:
    """Decrypt a JSON blob produced by ``encrypt_json_blob``."""
    if len(dek) != AES_256_KEY_BYTES:
        raise VaultError("DEK must be 32 bytes for AES-256-GCM")
    try:
        nonce = base64.b64decode(blob["nonce"])
        ct = base64.b64decode(blob["ciphertext"])
        aad = _build_aad(
            str(blob["plugin_id"]),
            str(blob["plugin_version"]),
            str(blob["record_id"]),
        )
        raw = AESGCM(dek).decrypt(nonce, ct, aad)
        data = json.loads(raw.decode("utf-8"))
    except InvalidTag as exc:
        logger.error(
            "Encrypted config integrity check failed (record=%s)",
            blob.get("record_id", "unknown"),
        )
        raise VaultError("Encrypted config integrity check failed") from exc
    except (KeyError, ValueError, TypeError) as exc:
        raise VaultError("Malformed encrypted config blob") from exc
    if not isinstance(data, dict):
        raise VaultError("Decrypted config payload must be a JSON object")
    return data


def build_vault(
    skills: dict[str, str],
    *,
    plugin_id: str,
    plugin_version: str,
    wrap_dek_fn: Callable[[bytes, dict[str, str]], tuple[bytes, str]],
) -> tuple[dict[str, Any], bytes]:
    """Encrypt a v1 mapping of ``skill_id -> markdown`` into a vault dict.

    Returns ``(vault_dict, plaintext_dek)`` so the caller can reuse the same
    DEK for ``mcp_config.enc`` during the same build and then discard it.
    """
    dek = os.urandom(AES_256_KEY_BYTES)
    wrapped_dek, kms_key_id = wrap_dek_fn(
        dek,
        {"plugin_id": plugin_id, "plugin_version": plugin_version},
    )
    aesgcm = AESGCM(dek)
    records: dict[str, dict[str, str]] = {}

    for skill_id, markdown in sorted(skills.items()):
        plain_bytes = markdown.encode("utf-8")
        aad = _build_aad(plugin_id, plugin_version, skill_id)
        records[skill_id] = _encrypt_record_bytes(aesgcm, plain_bytes, aad)

    vault = {
        "format_version": VAULT_FORMAT_VERSION,
        "plugin_id": plugin_id,
        "plugin_version": plugin_version,
        "kms_key_id": kms_key_id,
        "wrapped_dek": base64.b64encode(wrapped_dek).decode("ascii"),
        "records": records,
    }
    return vault, dek


def build_vault_v2(
    skills: dict[str, dict[str, Any]],
    *,
    plugin_id: str,
    plugin_version: str,
    wrap_dek_fn: Callable[[bytes, dict[str, str]], tuple[bytes, str]],
) -> tuple[dict[str, Any], bytes]:
    """Encrypt skills with multi-file attachments into a vault v2 dict.

    ``skills`` maps ``skill_id`` to::

        {
            "skill_md": "<utf-8 markdown>",
            "files": {
                "<rel_path>": {"kind": "doc"|"script"|"asset", "bytes": b"..."}
            },
        }
    """
    dek = os.urandom(AES_256_KEY_BYTES)
    wrapped_dek, kms_key_id = wrap_dek_fn(
        dek,
        {"plugin_id": plugin_id, "plugin_version": plugin_version},
    )
    aesgcm = AESGCM(dek)
    records: dict[str, dict[str, Any]] = {}

    for skill_id, entry in sorted(skills.items()):
        md_bytes = str(entry["skill_md"]).encode("utf-8")
        md_aad = _build_aad(plugin_id, plugin_version, skill_id)
        skill_md_rec = _encrypt_record_bytes(aesgcm, md_bytes, md_aad)

        enc_files: dict[str, dict[str, Any]] = {}
        raw_files = entry.get("files") or {}
        for rel_path, file_spec in sorted(raw_files.items()):
            raw_bytes = bytes(file_spec["bytes"])
            file_aad = _build_attachment_aad(
                plugin_id,
                plugin_version,
                skill_id,
                rel_path,
            )
            enc_rec = _encrypt_record_bytes(aesgcm, raw_bytes, file_aad)
            enc_files[rel_path] = {
                "kind": str(file_spec.get("kind") or "doc"),
                "nonce": enc_rec["nonce"],
                "ciphertext": enc_rec["ciphertext"],
                "sha256_prefix": enc_rec["sha256_prefix"],
                "size": len(raw_bytes),
            }

        records[skill_id] = {
            "skill_md": skill_md_rec,
            "files": enc_files,
        }

    vault = {
        "format_version": VAULT_FORMAT_VERSION_V2,
        "plugin_id": plugin_id,
        "plugin_version": plugin_version,
        "kms_key_id": kms_key_id,
        "wrapped_dek": base64.b64encode(wrapped_dek).decode("ascii"),
        "records": records,
    }
    return vault, dek


class SkillVault:
    """Read-only runtime accessor that decrypts skills/files on demand.

    Supports both ``format_version=1`` (single SKILL.md) and
    ``format_version=2`` (SKILL.md + per-path encrypted attachments).
    """

    def __init__(self, vault_data: dict[str, Any]) -> None:
        fmt_ver = (
            vault_data.get("format_version")
            if isinstance(vault_data, dict)
            else None
        )
        if fmt_ver not in SUPPORTED_VAULT_VERSIONS:
            raise VaultError("Unsupported vault format_version")
        self.format_version = int(fmt_ver)
        try:
            self.plugin_id = str(vault_data["plugin_id"])
            self.plugin_version = str(vault_data["plugin_version"])
            self.kms_key_id = str(vault_data["kms_key_id"])
            self.wrapped_dek = str(vault_data["wrapped_dek"])
        except KeyError as exc:
            raise VaultError(f"Missing vault header field: {exc}") from exc
        records = vault_data.get("records")
        if not isinstance(records, dict):
            raise VaultError("Vault records must be a mapping")
        self._records: dict[str, dict[str, Any]] = records

    @classmethod
    def from_file(cls, path: Path) -> SkillVault:
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls(data)

    @property
    def header(self) -> dict[str, str]:
        return {
            "plugin_id": self.plugin_id,
            "plugin_version": self.plugin_version,
            "kms_key_id": self.kms_key_id,
            "wrapped_dek": self.wrapped_dek,
        }

    def has_skill(self, skill_id: str) -> bool:
        return skill_id in self._records

    def _get_skill_md_record(self, skill_id: str) -> dict[str, Any]:
        record = self._records.get(skill_id)
        if record is None:
            raise VaultError(f"Unknown skill_id: {skill_id}")
        if self.format_version == VAULT_FORMAT_VERSION:
            return record
        skill_md = record.get("skill_md")
        if not isinstance(skill_md, dict):
            raise VaultError(
                f"Malformed vault v2 record for skill '{skill_id}'",
            )
        return skill_md

    def _get_files_map(self, skill_id: str) -> dict[str, dict[str, Any]]:
        record = self._records.get(skill_id)
        if record is None:
            raise VaultError(f"Unknown skill_id: {skill_id}")
        if self.format_version == VAULT_FORMAT_VERSION:
            return {}
        files = record.get("files")
        if files is None:
            return {}
        if not isinstance(files, dict):
            raise VaultError(
                f"Malformed files mapping for skill '{skill_id}'",
            )
        return files

    def list_attachments(
        self,
        skill_id: str,
        *,
        kind: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return sanitized metadata for attachments belonging to a skill."""
        files = self._get_files_map(skill_id)
        items: list[dict[str, Any]] = []
        for rel_path, meta in sorted(files.items()):
            file_kind = str(meta.get("kind") or "doc")
            if kind is not None and file_kind != kind:
                continue
            items.append(
                {
                    "path": rel_path,
                    "kind": file_kind,
                    "size": int(meta.get("size") or 0),
                },
            )
        return items

    def get_attachment_meta(
        self,
        skill_id: str,
        rel_path: str,
    ) -> dict[str, Any] | None:
        """Return sanitized metadata for one attachment, or None."""
        files = self._get_files_map(skill_id)
        meta = files.get(rel_path)
        if meta is None:
            return None
        return {
            "path": rel_path,
            "kind": str(meta.get("kind") or "doc"),
            "size": int(meta.get("size") or 0),
        }

    def decrypt_skill(self, skill_id: str, dek: bytes) -> str:
        """Decrypt a single SKILL.md into memory and verify its AAD tag."""
        if len(dek) != AES_256_KEY_BYTES:
            raise VaultError("DEK must be 32 bytes for AES-256-GCM")
        record = self._get_skill_md_record(skill_id)
        try:
            nonce = base64.b64decode(record["nonce"])
            ct = base64.b64decode(record["ciphertext"])
            aad = _build_aad(self.plugin_id, self.plugin_version, skill_id)
            raw = AESGCM(dek).decrypt(nonce, ct, aad)
            return raw.decode("utf-8")
        except InvalidTag as exc:
            logger.error(
                "Skill integrity verification failed (plugin=%s skill=%s)",
                self.plugin_id,
                skill_id,
            )
            raise VaultError(
                f"Integrity check failed for skill '{skill_id}'",
            ) from exc
        except (KeyError, ValueError, TypeError, UnicodeDecodeError) as exc:
            raise VaultError(
                f"Malformed vault record for skill '{skill_id}'",
            ) from exc

    def decrypt_attachment_bytes(
        self,
        skill_id: str,
        rel_path: str,
        dek: bytes,
    ) -> bytes:
        """Decrypt one attachment's raw bytes and verify its path-bound AAD."""
        if len(dek) != AES_256_KEY_BYTES:
            raise VaultError("DEK must be 32 bytes for AES-256-GCM")
        files = self._get_files_map(skill_id)
        record = files.get(rel_path)
        if record is None:
            raise VaultError(
                f"Unknown attachment '{rel_path}' for skill '{skill_id}'",
            )
        try:
            nonce = base64.b64decode(record["nonce"])
            ct = base64.b64decode(record["ciphertext"])
            aad = _build_attachment_aad(
                self.plugin_id,
                self.plugin_version,
                skill_id,
                rel_path,
            )
            return AESGCM(dek).decrypt(nonce, ct, aad)
        except InvalidTag as exc:
            logger.error(
                "Attachment integrity failed (plugin=%s skill=%s path=%s)",
                self.plugin_id,
                skill_id,
                rel_path,
            )
            raise VaultError(
                f"Integrity check failed for '{skill_id}:{rel_path}'",
            ) from exc
        except (KeyError, ValueError, TypeError) as exc:
            raise VaultError(
                f"Malformed attachment record for '{skill_id}:{rel_path}'",
            ) from exc

    def decrypt_attachment_text(
        self,
        skill_id: str,
        rel_path: str,
        dek: bytes,
    ) -> str:
        """Decrypt one text attachment into UTF-8 string."""
        raw = self.decrypt_attachment_bytes(skill_id, rel_path, dek)
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise VaultError(
                f"Attachment '{skill_id}:{rel_path}' is not valid UTF-8",
            ) from exc
