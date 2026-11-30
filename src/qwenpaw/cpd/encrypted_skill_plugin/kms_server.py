# -*- coding: utf-8 -*-
"""Reference LAN KMS service (/api/v1/kms/wrap & /unwrap) with RBAC/audit."""

from __future__ import annotations

import argparse
import asyncio
import base64
from collections import OrderedDict, deque
import hmac
import logging
import os
from pathlib import Path
import time
from typing import Any, Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import APIRouter, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from .vault import AES_256_KEY_BYTES, GCM_NONCE_BYTES

logger = logging.getLogger(__name__)

DEFAULT_DEK_TTL_SECS = 14400
DEFAULT_RATE_LIMIT_PER_MIN = 60
RATE_WINDOW_SECS = 60.0
MAX_RATE_TRACKED_USERS = 4096
DEFAULT_DEV_KEY_ID = "kek-local-dev"
DEFAULT_DEV_KEK_PATH = Path.home() / ".qwenpaw.secret" / "dev_kms_kek.hex"
DEV_KEK_ENV_KEY = "PAL_KMS_DEV_KEK_HEX"
DEFAULT_DEV_PORT = 18080


class WrapRequest(BaseModel):
    plugin_id: str = Field(..., min_length=1)
    plugin_version: str = Field(..., min_length=1)
    dek_b64: str = Field(..., min_length=1)


class UnwrapRequest(BaseModel):
    plugin_id: str = Field(..., min_length=1)
    plugin_version: str = Field(..., min_length=1)
    kms_key_id: str = Field(..., min_length=1)
    wrapped_dek: str = Field(..., min_length=1)


class LANKeyManagementService:
    """In-LAN KMS core holding KEKs exclusively on the server side."""

    def __init__(
        self,
        keks: dict[str, bytes],
        active_key_id: str,
        *,
        dek_ttl_secs: int = DEFAULT_DEK_TTL_SECS,
        rate_limit_per_min: int = DEFAULT_RATE_LIMIT_PER_MIN,
        token_verifier: Callable[[str], str] | None = None,
    ) -> None:
        if active_key_id not in keks:
            raise ValueError("active_key_id must exist in keks")
        for kid, key_bytes in keks.items():
            if len(key_bytes) != AES_256_KEY_BYTES:
                raise ValueError(f"KEK '{kid}' must be 32 bytes")
        self._keks = dict(keks)
        self._active_key_id = active_key_id
        self._dek_ttl_secs = dek_ttl_secs
        self._rate_limit_per_min = rate_limit_per_min
        self._token_verifier = token_verifier
        self._revoked: set[tuple[str, str]] = set()
        self._rate_buckets: OrderedDict[str, deque[float]] = OrderedDict()

    def revoke_version(self, plugin_id: str, plugin_version: str) -> None:
        self._revoked.add((plugin_id, plugin_version))

    def restore_version(self, plugin_id: str, plugin_version: str) -> None:
        self._revoked.discard((plugin_id, plugin_version))

    @staticmethod
    def _aad(plugin_id: str, plugin_version: str, kms_key_id: str) -> bytes:
        return f"{plugin_id}|{plugin_version}|{kms_key_id}".encode("utf-8")

    def authenticate(self, authorization: str | None) -> str:
        if not authorization or not authorization.startswith("Bearer "):
            logger.warning("KMS auth rejected: missing Bearer header")
            raise HTTPException(status_code=401, detail="Missing Bearer token")
        token = authorization[len("Bearer ") :].strip()
        if not token:
            logger.warning("KMS auth rejected: empty Bearer token")
            raise HTTPException(status_code=401, detail="Empty Bearer token")
        if self._token_verifier is None:
            return "anonymous"
        try:
            user_id = self._token_verifier(token)
        except HTTPException:
            raise
        except Exception as exc:
            logger.warning(
                "KMS token verification failed (err=%s)",
                type(exc).__name__,
            )
            raise HTTPException(
                status_code=401,
                detail="Invalid authentication token",
            ) from exc
        if not user_id:
            logger.warning("KMS auth rejected: unauthorized identity")
            raise HTTPException(status_code=403, detail="Unauthorized user")
        return user_id

    def _check_rate_limit(self, user_id: str) -> None:
        now = time.monotonic()
        bucket = self._rate_buckets.get(user_id)
        if bucket is None:
            bucket = deque()
            self._rate_buckets[user_id] = bucket
            while len(self._rate_buckets) > MAX_RATE_TRACKED_USERS:
                self._rate_buckets.popitem(last=False)
        else:
            self._rate_buckets.move_to_end(user_id)

        cutoff = now - RATE_WINDOW_SECS
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= self._rate_limit_per_min:
            logger.warning("KMS rate limit exceeded (user=%s)", user_id)
            raise HTTPException(status_code=429, detail="Rate limit exceeded")
        bucket.append(now)

    def wrap_dek(
        self,
        *,
        plugin_id: str,
        plugin_version: str,
        dek_b64: str,
        user_id: str,
    ) -> dict[str, Any]:
        self._check_rate_limit(user_id)
        try:
            dek = base64.b64decode(dek_b64)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid dek_b64") from exc
        if len(dek) != AES_256_KEY_BYTES:
            raise HTTPException(status_code=400, detail="DEK must be 32 bytes")

        nonce = os.urandom(GCM_NONCE_BYTES)
        aad = self._aad(plugin_id, plugin_version, self._active_key_id)
        ct = AESGCM(self._keks[self._active_key_id]).encrypt(nonce, dek, aad)
        wrapped = base64.b64encode(nonce + ct).decode("ascii")
        logger.info(
            "KMS wrapped DEK (user=%s plugin=%s version=%s kid=%s)",
            user_id,
            plugin_id,
            plugin_version,
            self._active_key_id,
        )
        return {
            "kms_key_id": self._active_key_id,
            "wrapped_dek": wrapped,
        }

    def unwrap_dek(
        self,
        *,
        plugin_id: str,
        plugin_version: str,
        kms_key_id: str,
        wrapped_dek: str,
        user_id: str,
    ) -> dict[str, Any]:
        self._check_rate_limit(user_id)
        if (plugin_id, plugin_version) in self._revoked:
            logger.warning(
                "KMS blocked revoked plugin (user=%s plugin=%s version=%s)",
                user_id,
                plugin_id,
                plugin_version,
            )
            raise HTTPException(
                status_code=403,
                detail="Plugin version has been revoked",
            )

        kek = self._keks.get(kms_key_id)
        if kek is None:
            logger.warning(
                "KMS unwrap rejected unknown key (user=%s plugin=%s kid=%s)",
                user_id,
                plugin_id,
                kms_key_id,
            )
            raise HTTPException(status_code=403, detail="Unknown kms_key_id")

        try:
            raw = base64.b64decode(wrapped_dek)
            if len(raw) <= GCM_NONCE_BYTES:
                raise ValueError("wrapped_dek too short")
            nonce, ct = raw[:GCM_NONCE_BYTES], raw[GCM_NONCE_BYTES:]
            aad = self._aad(plugin_id, plugin_version, kms_key_id)
            dek = AESGCM(kek).decrypt(nonce, ct, aad)
        except (InvalidTag, ValueError) as exc:
            logger.warning(
                "KMS unwrap integrity failed "
                "(user=%s plugin=%s version=%s kid=%s err=%s)",
                user_id,
                plugin_id,
                plugin_version,
                kms_key_id,
                type(exc).__name__,
            )
            raise HTTPException(
                status_code=403,
                detail="Invalid wrapped_dek or mismatched plugin identity",
            ) from exc

        logger.info(
            "KMS unwrapped DEK (user=%s plugin=%s version=%s)",
            user_id,
            plugin_id,
            plugin_version,
        )
        return {
            "dek_b64": base64.b64encode(dek).decode("ascii"),
            "expires_in": self._dek_ttl_secs,
            "kms_key_id": kms_key_id,
        }


def create_kms_router(service: LANKeyManagementService) -> APIRouter:
    """Create a FastAPI router exposing ``/api/v1/kms/wrap`` & ``/unwrap``."""
    router = APIRouter(prefix="/api/v1/kms", tags=["lan-kms"])

    @router.post("/wrap")
    async def wrap_endpoint(
        req: WrapRequest,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        user_id = await asyncio.to_thread(service.authenticate, authorization)
        return service.wrap_dek(
            plugin_id=req.plugin_id,
            plugin_version=req.plugin_version,
            dek_b64=req.dek_b64,
            user_id=user_id,
        )

    @router.post("/unwrap")
    async def unwrap_endpoint(
        req: UnwrapRequest,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        user_id = await asyncio.to_thread(service.authenticate, authorization)
        return service.unwrap_dek(
            plugin_id=req.plugin_id,
            plugin_version=req.plugin_version,
            kms_key_id=req.kms_key_id,
            wrapped_dek=req.wrapped_dek,
            user_id=user_id,
        )

    return router


def load_or_create_dev_kek(kek_file: Path = DEFAULT_DEV_KEK_PATH) -> bytes:
    """Load a stable 32-byte local dev KEK so KMS restarts preserve vaults.

    Checks ``PAL_KMS_DEV_KEK_HEX`` first; otherwise reads or generates a
    persistent 0600 hex file under ``~/.qwenpaw.secret/``.
    """
    env_hex = os.environ.get(DEV_KEK_ENV_KEY, "").strip()
    if env_hex:
        kek = bytes.fromhex(env_hex)
        if len(kek) != AES_256_KEY_BYTES:
            raise ValueError(f"{DEV_KEK_ENV_KEY} must decode to 32 bytes")
        return kek

    if kek_file.is_file():
        kek = bytes.fromhex(kek_file.read_text(encoding="utf-8").strip())
        if len(kek) != AES_256_KEY_BYTES:
            raise ValueError(f"Persisted KEK at {kek_file} must be 32 bytes")
        return kek

    kek_file.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(kek_file.parent, 0o700)
    except OSError:
        pass
    kek = os.urandom(AES_256_KEY_BYTES)
    tmp_file = kek_file.with_suffix(".tmp")
    tmp_file.write_text(kek.hex() + "\n", encoding="utf-8")
    try:
        os.chmod(tmp_file, 0o600)
    except OSError:
        pass
    tmp_file.replace(kek_file)
    logger.info("Generated persistent dev KMS KEK file at %s", kek_file)
    return kek


def create_dev_kms_app(
    *,
    kek_file: Path = DEFAULT_DEV_KEK_PATH,
    key_id: str = DEFAULT_DEV_KEY_ID,
    expected_token: str = "",
) -> FastAPI:
    """Build a standalone FastAPI dev KMS app backed by a persistent KEK."""
    kek = load_or_create_dev_kek(kek_file)

    def _verify_token(token: str) -> str:
        if expected_token and not hmac.compare_digest(token, expected_token):
            return ""
        return "dev-user"

    service = LANKeyManagementService(
        keks={key_id: kek},
        active_key_id=key_id,
        token_verifier=_verify_token,
    )
    app = FastAPI(title="QwenPaw Local Dev KMS")
    app.include_router(create_kms_router(service))

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "active_key_id": key_id}

    return app


def main(argv: list[str] | None = None) -> int:
    """Run local dev KMS with a persistent KEK across restarts."""
    parser = argparse.ArgumentParser(
        description="Run local dev LAN KMS with persistent KEK.",
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=DEFAULT_DEV_PORT)
    parser.add_argument("--key-id", default=DEFAULT_DEV_KEY_ID)
    parser.add_argument("--kek-file", type=Path, default=DEFAULT_DEV_KEK_PATH)
    parser.add_argument(
        "--token",
        default="",
        help="Optional Bearer token (defaults to PAL_KMS_TOKEN / env).",
    )
    args = parser.parse_args(argv)

    token = (
        args.token
        or os.environ.get("PAL_KMS_TOKEN")
        or os.environ.get("QWENPAW_KMS_TOKEN", "")
    )
    app = create_dev_kms_app(
        kek_file=args.kek_file,
        key_id=args.key_id,
        expected_token=token,
    )
    import uvicorn

    uvicorn.run(app, host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
