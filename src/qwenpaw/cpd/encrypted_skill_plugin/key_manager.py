# -*- coding: utf-8 -*-
"""In-memory DEK lifecycle manager backed by LAN KMS unwrap API."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import time
from typing import Any, Awaitable, Callable

import httpx

from .vault import FINGERPRINT_HEX_LEN

logger = logging.getLogger(__name__)

DEFAULT_KMS_TIMEOUT_SECS = 5.0
DEFAULT_DEK_TTL_SECS = 14400.0
EARLY_REFRESH_WINDOW_SECS = 60.0
EXPECTED_DEK_BYTES = 32
HTTP_AUTH_FAIL_CODES = {401, 403}


class KeyManagerError(RuntimeError):
    """Raised when DEK cannot be obtained or refreshed from LAN KMS."""


class EphemeralKeyManager:
    """Fetch and hold a short-lived DEK exclusively in mutable memory.

    Never writes keys to disk or environment variables, uses a single-flight
    asyncio lock to prevent concurrent refresh storms, fails closed on
    authorization revocation, and zeroes memory bytes on ``wipe()``.
    """

    def __init__(
        self,
        kms_url: str,
        vault_header: dict[str, str],
        token_provider: Callable[[], Awaitable[str]],
        *,
        timeout_secs: float = DEFAULT_KMS_TIMEOUT_SECS,
        http_client_factory: Callable[..., Any] | None = None,
    ) -> None:
        self._kms_url = kms_url.rstrip("/")
        self._header = dict(vault_header)
        self._token_provider = token_provider
        self._timeout_secs = timeout_secs
        self._http_client_factory = http_client_factory or httpx.AsyncClient
        self._lock = asyncio.Lock()
        self._dek: bytearray | None = None
        self._expires_at: float = 0.0

    @property
    def is_loaded(self) -> bool:
        return self._dek is not None and time.monotonic() < self._expires_at

    def peek_valid_dek(self) -> bytes | None:
        """Synchronously return a copy of the cached DEK if still valid."""
        if self._dek is not None and time.monotonic() < self._expires_at:
            return bytes(self._dek)
        return None

    async def get_dek(self) -> bytes:
        """Return a valid 32-byte DEK, refreshing from KMS when needed."""
        now = time.monotonic()
        if (
            self._dek is not None
            and now < self._expires_at - EARLY_REFRESH_WINDOW_SECS
        ):
            return bytes(self._dek)

        async with self._lock:
            now = time.monotonic()
            if (
                self._dek is not None
                and now < self._expires_at - EARLY_REFRESH_WINDOW_SECS
            ):
                return bytes(self._dek)

            try:
                await self._refresh_from_kms()
            except KeyManagerError:
                # Allow using an unexpired DEK during transient LAN glitches
                # unless it was wiped (e.g. 401/403 revocation).
                if self._dek is not None and time.monotonic() < self._expires_at:
                    logger.warning(
                        "KMS refresh failed during early window; using "
                        "unexpired DEK (plugin=%s)",
                        self._header.get("plugin_id", ""),
                    )
                    return bytes(self._dek)
                raise

            if self._dek is None:
                raise KeyManagerError("DEK unavailable after KMS refresh")
            return bytes(self._dek)

    async def _refresh_from_kms(self) -> None:
        plugin_id = self._header.get("plugin_id", "")
        try:
            token = await self._token_provider()
        except Exception as exc:
            logger.warning(
                "Token provider failed for LAN KMS (plugin=%s err=%s)",
                plugin_id,
                type(exc).__name__,
            )
            raise KeyManagerError("Failed to obtain KMS auth token") from exc

        if not token:
            self.wipe()
            logger.warning(
                "Empty auth token for LAN KMS (plugin=%s)",
                plugin_id,
            )
            raise KeyManagerError("Empty authentication token for LAN KMS")

        url = f"{self._kms_url}/api/v1/kms/unwrap"
        payload = {
            "plugin_id": plugin_id,
            "plugin_version": self._header.get("plugin_version", ""),
            "kms_key_id": self._header.get("kms_key_id", ""),
            "wrapped_dek": self._header.get("wrapped_dek", ""),
        }
        try:
            async with self._http_client_factory(
                timeout=self._timeout_secs,
                verify=True,
                trust_env=False,
            ) as client:
                resp = await client.post(
                    url,
                    headers={"Authorization": f"Bearer {token}"},
                    json=payload,
                )
        except Exception as exc:
            logger.warning(
                "LAN KMS request failed (plugin=%s err=%s)",
                plugin_id,
                type(exc).__name__,
            )
            raise KeyManagerError("Failed to reach LAN KMS") from exc

        if resp.status_code in HTTP_AUTH_FAIL_CODES:
            self.wipe()
            logger.warning(
                "LAN KMS denied key unwrap (plugin=%s status=%d)",
                plugin_id,
                resp.status_code,
            )
            raise KeyManagerError(
                f"LAN KMS authorization denied ({resp.status_code})",
            )

        if resp.status_code != 200:
            logger.warning(
                "LAN KMS returned non-200 (plugin=%s status=%d)",
                plugin_id,
                resp.status_code,
            )
            raise KeyManagerError(
                f"LAN KMS returned HTTP {resp.status_code}",
            )

        try:
            body = resp.json()
            raw_dek = base64.b64decode(body["dek_b64"])
            ttl = float(body.get("expires_in", DEFAULT_DEK_TTL_SECS))
        except (KeyError, ValueError, TypeError) as exc:
            logger.error(
                "Malformed LAN KMS unwrap response (plugin=%s err=%s)",
                plugin_id,
                type(exc).__name__,
            )
            raise KeyManagerError("Malformed LAN KMS unwrap response") from exc

        if len(raw_dek) != EXPECTED_DEK_BYTES or ttl <= 0:
            logger.error(
                "Invalid DEK length or TTL from LAN KMS (plugin=%s len=%d)",
                plugin_id,
                len(raw_dek),
            )
            raise KeyManagerError("Invalid DEK length or TTL from LAN KMS")

        self.wipe()
        self._dek = bytearray(raw_dek)
        self._expires_at = time.monotonic() + ttl
        fingerprint = hashlib.sha256(raw_dek).hexdigest()[:FINGERPRINT_HEX_LEN]
        logger.info(
            "DEK refreshed from LAN KMS (plugin=%s fp=%s ttl=%.0fs)",
            plugin_id,
            fingerprint,
            ttl,
        )

    def wipe(self) -> None:
        """Overwrite in-memory DEK bytes with zeroes."""
        if self._dek is not None:
            for idx in range(len(self._dek)):
                self._dek[idx] = 0
            self._dek = None
        self._expires_at = 0.0
