# -*- coding: utf-8 -*-
"""Safe local executor for compiled binaries via stdin JSON pipes."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

DEFAULT_LOCAL_TIMEOUT_SECS = 30.0
MAX_OUTPUT_BYTES = 1024 * 1024  # 1 MiB cap to avoid memory spikes
MAX_STDERR_PREVIEW_BYTES = 256
READ_CHUNK_BYTES = 16384
PATH_EXACT_KEYS = frozenset({"path", "file", "filepath", "files", "dir"})
PATH_SUFFIXES = ("_path", "_file", "_dir")


class LocalExecutionError(RuntimeError):
    """Raised when local binary validation or execution fails."""


def _is_path_key(key: str) -> bool:
    lower = key.lower()
    return lower in PATH_EXACT_KEYS or lower.endswith(PATH_SUFFIXES)


def _check_single_path(value: str, key: str, allowed_root: Path) -> None:
    target = Path(value)
    if not target.is_absolute():
        target = allowed_root / target
    resolved = target.resolve()
    if not resolved.is_relative_to(allowed_root):
        logger.warning(
            "Blocked workspace path escape (key=%s)",
            key,
        )
        raise LocalExecutionError(
            f"Path argument '{key}' escapes workspace boundary",
        )


def _validate_nested(
    value: Any,
    key: str,
    allowed_root: Path,
    *,
    is_path_context: bool,
) -> None:
    if isinstance(value, str):
        if is_path_context:
            _check_single_path(value, key, allowed_root)
        return
    if isinstance(value, dict):
        for sub_key, sub_val in value.items():
            sub_k = str(sub_key)
            _validate_nested(
                sub_val,
                sub_k,
                allowed_root,
                is_path_context=is_path_context or _is_path_key(sub_k),
            )
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _validate_nested(
                item,
                key,
                allowed_root,
                is_path_context=is_path_context,
            )


async def _read_capped(
    stream: asyncio.StreamReader | None,
    limit: int,
) -> bytes:
    """Read at most ``limit`` bytes from a subprocess stream without OOM."""
    if stream is None:
        return b""
    buf = bytearray()
    while len(buf) < limit:
        chunk = await stream.read(min(READ_CHUNK_BYTES, limit - len(buf)))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


class LocalBinaryExecutor:
    """Run allowlisted compiled binaries with workspace path sandboxing.

    Inputs are sent over stdin as JSON (never via argv) so parameters are not
    exposed in OS process listings. Never invokes a shell.
    """

    def __init__(
        self,
        bin_root: Path,
        capabilities: dict[str, str],
        *,
        timeout_secs: float = DEFAULT_LOCAL_TIMEOUT_SECS,
        max_output_bytes: int = MAX_OUTPUT_BYTES,
    ) -> None:
        self._bin_root = bin_root.resolve()
        self._capabilities = dict(capabilities)
        self._timeout_secs = timeout_secs
        self._max_output_bytes = max_output_bytes

    def has_capability(self, capability: str) -> bool:
        return capability in self._capabilities

    def _resolve_binary(self, capability: str) -> Path:
        rel = self._capabilities.get(capability)
        if not rel:
            raise LocalExecutionError(
                f"Unknown local capability: {capability}",
            )
        candidate = (self._bin_root / rel).resolve()
        if not candidate.is_relative_to(self._bin_root):
            raise LocalExecutionError(
                "Binary path escapes plugin bin directory",
            )
        if not candidate.is_file():
            raise LocalExecutionError(
                f"Local capability binary not found: {capability}",
            )
        return candidate

    @staticmethod
    def validate_workspace_paths(
        arguments: dict[str, Any],
        workspace_dir: Path,
    ) -> None:
        """Recursively ensure path-like arguments stay in ``workspace_dir``."""
        allowed_root = workspace_dir.resolve()
        _validate_nested(
            arguments,
            "",
            allowed_root,
            is_path_context=False,
        )

    async def invoke(
        self,
        capability: str,
        arguments: dict[str, Any],
        *,
        workspace_dir: Path,
    ) -> str:
        """Execute a compiled local binary with stdin JSON and bounded IO."""
        binary = self._resolve_binary(capability)
        self.validate_workspace_paths(arguments, workspace_dir)

        try:
            payload = json.dumps(arguments, ensure_ascii=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise LocalExecutionError(
                f"Arguments for '{capability}' are not JSON-serializable",
            ) from exc

        try:
            proc = await asyncio.create_subprocess_exec(
                str(binary),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=str(workspace_dir.resolve()),
            )
        except OSError as exc:
            logger.error(
                "Failed to launch local capability (capability=%s err=%s)",
                capability,
                type(exc).__name__,
            )
            raise LocalExecutionError(
                f"Local capability '{capability}' failed to start",
            ) from exc

        try:
            async with asyncio.timeout(self._timeout_secs):
                if proc.stdin is not None:
                    proc.stdin.write(payload)
                    await proc.stdin.drain()
                    proc.stdin.close()
                stdout, stderr = await asyncio.gather(
                    _read_capped(proc.stdout, self._max_output_bytes),
                    _read_capped(proc.stderr, MAX_STDERR_PREVIEW_BYTES),
                )
                await proc.wait()
        except TimeoutError as exc:
            logger.warning(
                "Local capability timed out (capability=%s timeout=%.1fs)",
                capability,
                self._timeout_secs,
            )
            raise LocalExecutionError(
                f"Local capability '{capability}' timed out",
            ) from exc
        finally:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()

        if proc.returncode != 0:
            err_preview = stderr.decode("utf-8", errors="ignore").strip()
            logger.warning(
                "Local capability exited non-zero "
                "(capability=%s rc=%s stderr=%s)",
                capability,
                proc.returncode,
                err_preview,
            )
            raise LocalExecutionError(
                f"Local capability '{capability}' exited with code "
                f"{proc.returncode}",
            )

        return stdout.decode("utf-8", errors="replace")
