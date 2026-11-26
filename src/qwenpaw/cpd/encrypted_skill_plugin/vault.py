# -*- coding: utf-8 -*-
"""AES-256-GCM envelope-encrypted skill vault and MCP config container."""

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
AES_256_KEY_BYTES = 32
GCM_NONCE_BYTES = 12
FINGERPRINT_HEX_LEN = 8


class VaultError(RuntimeError):
    """Raised when vault format, integrity, or decryption fails."""


def _build_aad(plugin_id: str, plugin_version: str, record_id: str) -> bytes:
    return f"{plugin_id}|{plugin_version}|{record_id}".encode("utf-8")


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
    """Encrypt a mapping of ``skill_id -> markdown`` into a vault dict.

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
        nonce = os.urandom(GCM_NONCE_BYTES)
        aad = _build_aad(plugin_id, plugin_version, skill_id)
        ct = aesgcm.encrypt(nonce, plain_bytes, aad)
        digest = hashlib.sha256(plain_bytes).hexdigest()[:FINGERPRINT_HEX_LEN]
        records[skill_id] = {
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ct).decode("ascii"),
            "sha256_prefix": digest,
        }

    vault = {
        "format_version": VAULT_FORMAT_VERSION,
        "plugin_id": plugin_id,
        "plugin_version": plugin_version,
        "kms_key_id": kms_key_id,
        "wrapped_dek": base64.b64encode(wrapped_dek).decode("ascii"),
        "records": records,
    }
    return vault, dek


class SkillVault:
    """Read-only runtime accessor that decrypts one skill at a time."""

    def __init__(self, vault_data: dict[str, Any]) -> None:
        if (
            not isinstance(vault_data, dict)
            or vault_data.get("format_version") != VAULT_FORMAT_VERSION
        ):
            raise VaultError("Unsupported vault format_version")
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
        self._records: dict[str, dict[str, str]] = records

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

    def decrypt_skill(self, skill_id: str, dek: bytes) -> str:
        """Decrypt a single skill into memory and verify its AAD tag."""
        if len(dek) != AES_256_KEY_BYTES:
            raise VaultError("DEK must be 32 bytes for AES-256-GCM")
        record = self._records.get(skill_id)
        if record is None:
            raise VaultError(f"Unknown skill_id: {skill_id}")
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
        except (KeyError, ValueError, UnicodeDecodeError) as exc:
            raise VaultError(
                f"Malformed vault record for skill '{skill_id}'",
            ) from exc
