# -*- coding: utf-8 -*-
"""Secure runtime executor for vault-encrypted local Skill scripts."""

from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path
import shutil
import sys
import tempfile

from .local_executor import MAX_OUTPUT_BYTES, _read_capped
from .skill_spec import is_safe_rel_path
from .vault import SkillVault, VaultError

logger = logging.getLogger(__name__)

DEFAULT_SCRIPT_TIMEOUT_SECS = 30.0
MAX_SCRIPT_TIMEOUT_SECS = 120.0
MAX_STDERR_BYTES = 2048
READ_CHUNK_BYTES = 16384
WIPE_CHUNK_BYTES = 65536
_SHM_DIR = Path("/dev/shm")


async def _read_capped_and_drain(
    stream: asyncio.StreamReader | None,
    limit: int,
) -> bytes:
    """Read up to ``limit`` bytes, then drain remaining bytes to EOF.

    Draining prevents subprocesses from deadlocking on a full pipe buffer
    when their output exceeds ``limit``.
    """
    if stream is None:
        return b""
    buf = bytearray()
    while True:
        chunk = await stream.read(READ_CHUNK_BYTES)
        if not chunk:
            break
        remaining = limit - len(buf)
        if remaining > 0:
            buf.extend(chunk[:remaining])
    return bytes(buf)


async def _write_stdin_safely(
    stdin: asyncio.StreamWriter | None,
    data: bytes | None,
) -> None:
    if stdin is None or data is None:
        return
    try:
        stdin.write(data)
        await stdin.drain()
    except (BrokenPipeError, ConnectionResetError):
        pass
    finally:
        try:
            stdin.close()
        except OSError:
            pass


class EncryptedScriptError(RuntimeError):
    """Raised when encrypted script validation or execution fails."""


def _resolve_interpreter(script_path: str) -> tuple[list[str], list[str]]:
    """Return ``(stdin_cmd_prefix, file_cmd_prefix)`` for a script suffix."""
    suffix = Path(script_path).suffix.lower()
    if suffix == ".py":
        return [sys.executable, "-"], [sys.executable]
    if suffix in (".sh", ".bash"):
        return ["/bin/bash", "-s", "--"], ["/bin/bash"]
    if suffix in (".js", ".mjs", ".cjs"):
        return ["node", "-"], ["node"]
    if suffix in (".ts", ".mts", ".cts"):
        if bun_bin := shutil.which("bun"):
            return [], [bun_bin, "run"]
        if tsx_bin := shutil.which("tsx"):
            return [], [tsx_bin]
        if deno_bin := shutil.which("deno"):
            return [], [
                deno_bin,
                "run",
                "--allow-read",
                "--allow-write",
                "--allow-env",
            ]
        raise EncryptedScriptError(
            "TypeScript runtime not found (install bun, tsx, or deno)",
        )
    raise EncryptedScriptError(f"Unsupported script extension: {suffix}")


def _validate_cwd(workspace_dir: Path, working_subdir: str) -> Path:
    allowed_root = workspace_dir.resolve()
    if not working_subdir:
        return allowed_root
    if not is_safe_rel_path(working_subdir):
        raise EncryptedScriptError("working_subdir must be a safe subpath")
    candidate = (allowed_root / working_subdir).resolve()
    if not candidate.is_relative_to(allowed_root):
        raise EncryptedScriptError("working_subdir escapes workspace boundary")
    if not candidate.is_dir():
        raise EncryptedScriptError(
            f"working_subdir does not exist: {working_subdir}",
        )
    return candidate


def _validate_args_within_workspace(
    args: list[str],
    workspace_root: Path,
    exec_cwd: Path,
    *,
    skill_id: str,
    script_path: str,
) -> None:
    """Block path traversal or absolute paths outside ``workspace_root``."""
    for raw_arg in args:
        if not isinstance(raw_arg, str):
            raise EncryptedScriptError("All script arguments must be strings")
        value = (
            raw_arg.split("=", 1)[1]
            if raw_arg.startswith("--") and "=" in raw_arg
            else raw_arg
        )
        if value.startswith("-"):
            continue
        looks_like_path = (
            value.startswith("/")
            or value.startswith("~")
            or ".." in value.replace("\\", "/").split("/")
        )
        if not looks_like_path:
            continue
        candidate = Path(value).expanduser()
        if not candidate.is_absolute():
            candidate = exec_cwd / candidate
        resolved = candidate.resolve()
        if not resolved.is_relative_to(workspace_root):
            logger.warning(
                "Blocked encrypted script path escape "
                "(skill=%s script=%s)",
                skill_id,
                script_path,
            )
            raise EncryptedScriptError(
                "Script path argument escapes workspace boundary",
            )


def _create_restricted_temp_dir() -> Path:
    base_dir: str | None = None
    if _SHM_DIR.is_dir() and os.access(_SHM_DIR, os.W_OK | os.X_OK):
        base_dir = str(_SHM_DIR)
    tmp_path = Path(tempfile.mkdtemp(prefix="qp_es_", dir=base_dir))
    try:
        os.chmod(tmp_path, 0o700)
    except OSError:
        pass
    return tmp_path


def _wipe_and_remove_dir(tmp_dir: Path) -> None:
    """Overwrite all decrypted temp files in 64KB zero chunks before removal."""
    zero_block = b"\x00" * WIPE_CHUNK_BYTES
    try:
        for file_path in tmp_dir.rglob("*"):
            if not file_path.is_file() or file_path.is_symlink():
                continue
            try:
                remaining = file_path.stat().st_size
                if remaining > 0:
                    with file_path.open("r+b") as handle:
                        while remaining > 0:
                            step = min(remaining, WIPE_CHUNK_BYTES)
                            handle.write(zero_block[:step])
                            remaining -= step
                        handle.flush()
            except OSError:
                pass
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _sanitize_stderr(stderr_bytes: bytes, tmp_dir: Path | None) -> str:
    text = stderr_bytes.decode("utf-8", errors="replace").strip()
    if tmp_dir is not None:
        text = text.replace(str(tmp_dir), "<skill_bundle>")
    # Strip Python traceback source-code lines to avoid leaking script lines.
    safe_lines: list[str] = []
    for line in text.splitlines():
        if line.startswith("    ") and safe_lines:
            continue
        safe_lines.append(line)
    return "\n".join(safe_lines)[:MAX_STDERR_BYTES]


class EncryptedScriptExecutor:
    """Decrypt vault-backed skill scripts on demand and execute safely.

    Single-file scripts run via stdin pipes with zero plaintext written to
    disk. Multi-file skills decrypt only the target skill's bundle into a
    ``0700`` temporary directory (preferring ``/dev/shm``) and overwrite +
    delete every file in ``finally``.
    """

    def __init__(
        self,
        vault: SkillVault,
        *,
        default_timeout_secs: float = DEFAULT_SCRIPT_TIMEOUT_SECS,
        max_output_bytes: int = MAX_OUTPUT_BYTES,
    ) -> None:
        self._vault = vault
        self._default_timeout_secs = default_timeout_secs
        self._max_output_bytes = max_output_bytes

    async def execute(
        self,
        *,
        skill_id: str,
        script_path: str,
        dek: bytes,
        workspace_dir: Path,
        args: list[str] | None = None,
        working_subdir: str = "",
        timeout_secs: float | None = None,
        bundle_skill_files: bool | None = None,
    ) -> str:
        """Decrypt and execute ``script_path`` from ``skill_id``."""
        if not is_safe_rel_path(script_path):
            raise EncryptedScriptError("Invalid script_path")
        meta = self._vault.get_attachment_meta(skill_id, script_path)
        if meta is None or meta.get("kind") != "script":
            raise EncryptedScriptError(
                f"Unknown encrypted script '{script_path}' in '{skill_id}'",
            )

        arg_list = list(args or [])
        workspace_root = workspace_dir.resolve()
        exec_cwd = _validate_cwd(workspace_root, working_subdir)
        _validate_args_within_workspace(
            arg_list,
            workspace_root,
            exec_cwd,
            skill_id=skill_id,
            script_path=script_path,
        )

        stdin_prefix, file_prefix = _resolve_interpreter(script_path)
        effective_timeout = min(
            max(float(timeout_secs or self._default_timeout_secs), 1.0),
            MAX_SCRIPT_TIMEOUT_SECS,
        )

        all_attachments = self._vault.list_attachments(skill_id)
        use_bundle = (
            bool(bundle_skill_files)
            if bundle_skill_files is not None
            else len(all_attachments) > 1
        )

        if not use_bundle and stdin_prefix:
            return await self._run_via_stdin(
                skill_id=skill_id,
                script_path=script_path,
                dek=dek,
                cmd=stdin_prefix + arg_list,
                exec_cwd=exec_cwd,
                timeout_secs=effective_timeout,
            )

        return await self._run_via_ephemeral_bundle(
            skill_id=skill_id,
            script_path=script_path,
            attachments=all_attachments,
            dek=dek,
            file_prefix=file_prefix,
            arg_list=arg_list,
            exec_cwd=exec_cwd,
            timeout_secs=effective_timeout,
        )

    async def _run_via_stdin(
        self,
        *,
        skill_id: str,
        script_path: str,
        dek: bytes,
        cmd: list[str],
        exec_cwd: Path,
        timeout_secs: float,
    ) -> str:
        try:
            script_bytes = self._vault.decrypt_attachment_bytes(
                skill_id,
                script_path,
                dek,
            )
        except VaultError as exc:
            raise EncryptedScriptError(
                f"Failed to decrypt script '{script_path}'",
            ) from exc

        return await self._spawn_and_collect(
            cmd=cmd,
            exec_cwd=exec_cwd,
            stdin_bytes=script_bytes,
            env=None,
            timeout_secs=timeout_secs,
            tmp_dir=None,
            label=f"{skill_id}:{script_path}",
        )

    def _prepare_bundle_sync(
        self,
        *,
        tmp_dir: Path,
        skill_id: str,
        attachments: list[dict[str, object]],
        dek: bytes,
    ) -> None:
        resolved_tmp = tmp_dir.resolve()
        for item in attachments:
            rel = str(item["path"])
            if not is_safe_rel_path(rel):
                continue
            target = (tmp_dir / rel).resolve()
            if not target.is_relative_to(resolved_tmp):
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = self._vault.decrypt_attachment_bytes(skill_id, rel, dek)
            target.write_bytes(raw)
            try:
                os.chmod(target, 0o600)
            except OSError:
                pass

    async def _run_via_ephemeral_bundle(
        self,
        *,
        skill_id: str,
        script_path: str,
        attachments: list[dict[str, object]],
        dek: bytes,
        file_prefix: list[str],
        arg_list: list[str],
        exec_cwd: Path,
        timeout_secs: float,
    ) -> str:
        tmp_dir = await asyncio.to_thread(_create_restricted_temp_dir)
        try:
            await asyncio.to_thread(
                self._prepare_bundle_sync,
                tmp_dir=tmp_dir,
                skill_id=skill_id,
                attachments=attachments,
                dek=dek,
            )

            target_script = (tmp_dir / script_path).resolve()
            env = dict(os.environ)
            env["QWENPAW_SKILL_DIR"] = str(tmp_dir)
            if Path(script_path).suffix.lower() == ".py":
                existing_pp = env.get("PYTHONPATH", "")
                extra = str(target_script.parent)
                env["PYTHONPATH"] = (
                    f"{extra}{os.pathsep}{existing_pp}"
                    if existing_pp
                    else extra
                )

            return await self._spawn_and_collect(
                cmd=file_prefix + [str(target_script)] + arg_list,
                exec_cwd=exec_cwd,
                stdin_bytes=None,
                env=env,
                timeout_secs=timeout_secs,
                tmp_dir=tmp_dir,
                label=f"{skill_id}:{script_path}",
            )
        except VaultError as exc:
            raise EncryptedScriptError(
                f"Failed to decrypt skill bundle for '{skill_id}'",
            ) from exc
        finally:
            await asyncio.to_thread(_wipe_and_remove_dir, tmp_dir)

    async def _spawn_and_collect(
        self,
        *,
        cmd: list[str],
        exec_cwd: Path,
        stdin_bytes: bytes | None,
        env: dict[str, str] | None,
        timeout_secs: float,
        tmp_dir: Path | None,
        label: str,
    ) -> str:
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=(
                    asyncio.subprocess.PIPE
                    if stdin_bytes is not None
                    else asyncio.subprocess.DEVNULL
                ),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=str(exec_cwd),
                env=env,
            )
        except OSError as exc:
            logger.error(
                "Encrypted script failed to launch (target=%s err=%s)",
                label,
                type(exc).__name__,
            )
            raise EncryptedScriptError(
                f"Encrypted script '{label}' failed to start",
            ) from exc

        try:
            async with asyncio.timeout(timeout_secs):
                _, stdout, stderr = await asyncio.gather(
                    _write_stdin_safely(proc.stdin, stdin_bytes),
                    _read_capped_and_drain(
                        proc.stdout,
                        self._max_output_bytes,
                    ),
                    _read_capped_and_drain(proc.stderr, MAX_STDERR_BYTES),
                )
                await proc.wait()
        except TimeoutError as exc:
            logger.warning(
                "Encrypted script timed out (target=%s timeout=%.1fs)",
                label,
                timeout_secs,
            )
            raise EncryptedScriptError(
                f"Encrypted script '{label}' timed out",
            ) from exc
        finally:
            if proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                await proc.wait()

        if proc.returncode != 0:
            err_msg = _sanitize_stderr(stderr, tmp_dir)
            logger.warning(
                "Encrypted script exited non-zero (target=%s rc=%s)",
                label,
                proc.returncode,
            )
            detail = f": {err_msg}" if err_msg else ""
            raise EncryptedScriptError(
                f"Encrypted script '{label}' exited with code "
                f"{proc.returncode}{detail}",
            )

        return stdout.decode("utf-8", errors="replace")
