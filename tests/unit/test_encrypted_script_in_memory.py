# -*- coding: utf-8 -*-
"""Unit tests for cross-platform in-memory encrypted script execution.

Covers TC-01 .. TC-08 defined in
``pal_sdd/feat_encrypted_script_in_memory/test_encrypted_script_in_memory.md``.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import importlib.util
import json
import logging
import os
from pathlib import Path
import sys
from types import SimpleNamespace
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import pytest

from qwenpaw.plugins.compliance import check_plugin

REPO_ROOT = Path(__file__).resolve().parents[2]
PLUGIN_DIR = REPO_ROOT / "plugins" / "general" / "encrypted-skill-plugin"

_PLUGIN_MOD_CACHE: Any = None


def _load_plugin_module() -> Any:
    """Import ``plugins/general/encrypted-skill-plugin/main.py`` once."""
    global _PLUGIN_MOD_CACHE  # pylint: disable=global-statement
    if _PLUGIN_MOD_CACHE is None:
        spec = importlib.util.spec_from_file_location(
            "qwenpaw_test_encrypted_script_in_memory_main",
            PLUGIN_DIR / "main.py",
        )
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _PLUGIN_MOD_CACHE = mod
    return _PLUGIN_MOD_CACHE


PLUGIN_MOD = _load_plugin_module()


def _is_pid_alive(pid: int) -> bool:
    """Cross-platform check whether process ``pid`` is still running."""
    if sys.platform == "win32":
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x1000, False, pid)
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong(0)
            ok = kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
            if not ok:
                return False
            return exit_code.value == 259
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


class _MockKMSClient:
    """In-memory httpx.AsyncClient substitute serving KMS /unwrap requests."""

    def __init__(self, dek: bytes, state: dict[str, Any]) -> None:
        self._dek = dek
        self._state = state

    async def __aenter__(self) -> _MockKMSClient:
        return self

    async def __aexit__(self, *_args: Any) -> None:
        return None

    async def post(
        self,
        _url: str,
        *,
        headers: dict[str, str],
        json: dict[str, Any],  # pylint: disable=redefined-outer-name
    ) -> SimpleNamespace:
        del json
        status = self._state.get("force_status")
        if status is not None:
            code = int(status)
            return SimpleNamespace(
                status_code=code,
                raise_for_status=lambda: (_ for _ in ()).throw(
                    RuntimeError(f"http_{code}"),
                ),
                json=lambda: {"detail": "forced"},
            )
        if headers.get("Authorization") != "Bearer valid-token":
            return SimpleNamespace(
                status_code=401,
                raise_for_status=lambda: None,
                json=lambda: {"detail": "unauthorized"},
            )
        return SimpleNamespace(
            status_code=200,
            raise_for_status=lambda: None,
            json=lambda: {
                "dek_b64": base64.b64encode(self._dek).decode("ascii"),
                "expires_in": 3600.0,
            },
        )


def _encrypt_blob(raw: bytes, dek: bytes, aad: bytes) -> dict[str, str]:
    nonce = os.urandom(12)
    ct = AESGCM(dek).encrypt(nonce, raw, aad)
    return {
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ct).decode("ascii"),
    }


def _build_vault_assets(
    assets_dir: Path,
    *,
    dek: bytes,
    skill_id: str,
    files: dict[str, tuple[str, bytes | str]],
    plugin_id: str = "encrypted-skill-plugin",
    plugin_version: str = "2.0.0",
) -> None:
    """Create minimal valid ``skills.vault``, ``index.json``, ``catalog``."""
    assets_dir.mkdir(parents=True, exist_ok=True)
    md_bytes = (
        "---\nname: TestSkill\ndomain: dev\ndescription: \"desc\"\n---\n# Body"
    ).encode("utf-8")
    md_aad = f"{plugin_id}|{plugin_version}|{skill_id}".encode("utf-8")

    files_map: dict[str, Any] = {}
    for rel_path, (kind, content) in files.items():
        raw = (
            content.encode("utf-8") if isinstance(content, str) else content
        )
        att_aad = f"{plugin_id}|{plugin_version}|{skill_id}|{rel_path}".encode(
            "utf-8",
        )
        entry = _encrypt_blob(raw, dek, att_aad)
        entry["kind"] = kind
        files_map[rel_path] = entry

    vault_obj = {
        "format_version": 2,
        "plugin_id": plugin_id,
        "plugin_version": plugin_version,
        "kms_key_id": "kek-test",
        "wrapped_dek": base64.b64encode(b"wrapped").decode("ascii"),
        "records": {
            skill_id: {
                "skill_md": _encrypt_blob(md_bytes, dek, md_aad),
                "files": files_map,
            },
        },
    }
    (assets_dir / "skills.vault").write_text(
        json.dumps(vault_obj, ensure_ascii=False),
        encoding="utf-8",
    )
    (assets_dir / "index.json").write_text(
        json.dumps(
            {
                "version": "2.0.0",
                "items": [
                    {
                        "skill_id": skill_id,
                        "name": "TestSkill",
                        "domain": "dev",
                        "summary": "summary",
                        "tags": ["dev"],
                    },
                ],
                "suites": [],
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    (assets_dir / "catalog.json").write_text(
        json.dumps({"items": [], "suites": []}, ensure_ascii=False),
        encoding="utf-8",
    )


def _make_runtime_and_ctx(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    files: dict[str, tuple[str, bytes | str]],
    skill_id: str = "sk_mem_01",
    kms_state: dict[str, Any] | None = None,
) -> tuple[Any, Any, Path, bytes, dict[str, Any]]:
    dek = os.urandom(32)
    state = {} if kms_state is None else kms_state
    assets_dir = tmp_path / "assets"
    ws_dir = tmp_path / "workspace"
    ws_dir.mkdir(parents=True, exist_ok=True)
    _build_vault_assets(assets_dir, dek=dek, skill_id=skill_id, files=files)

    monkeypatch.setattr(
        PLUGIN_MOD.httpx,
        "AsyncClient",
        lambda **_kw: _MockKMSClient(dek, state),
    )
    rt = PLUGIN_MOD._RuntimePlugin(assets_dir=assets_dir)
    ctx = SimpleNamespace(
        workspace_id="ws_test",
        session_id="sess_test",
        config={
            "kms_url": "https://kms.local",
            "kms_token": "valid-token",
            "workspace_dir": str(ws_dir),
        },
    )
    return rt, ctx, ws_dir, dek, state


def _extract_result_text(res: Any) -> str:
    blocks = getattr(res, "content", None) or ()
    return "\n".join(str(getattr(b, "text", "") or "") for b in blocks)


async def test_multifile_python_imports_zero_disk_footprint(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TC-01: sibling/subpackage/namespace imports + stdlib non-shadowing."""
    monkeypatch.setattr(
        PLUGIN_MOD,
        "_create_restricted_temp_dir",
        lambda: (_ for _ in ()).throw(
            AssertionError("Python VFS must not create disk temp dirs"),
        ),
    )
    files: dict[str, tuple[str, bytes | str]] = {
        "json/sample.json": ("doc", '{"asset": true}'),
        "xml/schema.xsd": ("doc", "<xs:schema/>"),
        "html/custom.py": ("script", "X = 1\n"),
        "scripts/helper.py": (
            "script",
            "SECRET_CONST = 40\ndef add_two(x):\n    return x + 2\n",
        ),
        "scripts/pkg/__init__.py": (
            "script",
            "from .calc import multiply\n",
        ),
        "scripts/pkg/calc.py": (
            "script",
            "def multiply(a, b):\n    return a * b\n",
        ),
        "scripts/ns_pkg/extra.py": (
            "script",
            "TAG = 'ns_ok'\n",
        ),
        "common/shared.py": (
            "script",
            "SHARED_LABEL = 'root_pkg_ok'\n",
        ),
        "scripts/main.py": (
            "script",
            "import html\n"
            "import json\n"
            "import xml.etree.ElementTree as ET\n"
            "import helper\n"
            "import helper as helper_again\n"
            "from pkg import multiply\n"
            "from ns_pkg import extra\n"
            "from common.shared import SHARED_LABEL\n"
            "from scripts.helper import SECRET_CONST\n"
            "\n"
            "if __name__ == '__main__':\n"
            "    el = ET.fromstring('<r>ok</r>')\n"
            "    val = multiply(helper.add_two(SECRET_CONST), 2)\n"
            "    print(json.dumps({\n"
            "        'val': val,\n"
            "        'same_mod': helper is helper_again,\n"
            "        'ns': extra.TAG,\n"
            "        'shared': SHARED_LABEL,\n"
            "        'xml': el.text,\n"
            "        'html_esc': html.escape('<b>'),\n"
            "    }))\n",
        ),
    }
    rt, ctx, ws_dir, _dek, _st = _make_runtime_and_ctx(
        tmp_path,
        monkeypatch,
        files=files,
    )
    res = await rt.handle_exec_encrypted_script(
        ctx,
        {"skill_id": "sk_mem_01", "script_path": "scripts/main.py"},
    )
    assert not res.is_error
    payload = json.loads(_extract_result_text(res))
    assert payload == {
        "val": 84,
        "same_mod": True,
        "ns": "ns_ok",
        "shared": "root_pkg_ok",
        "xml": "ok",
        "html_esc": "&lt;b&gt;",
    }
    assert not list(ws_dir.rglob("__pycache__"))
    assert not list(ws_dir.rglob("*.pyc"))


async def test_in_memory_vfs_reads_text_and_binary_assets_readonly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TC-02: open(), Path, os.path, scandir/is_junction, binary read-only."""
    binary_blob = b"\x00\xff\x10QWENPAW_BIN_ASSET\xfe\x80" * 512
    files: dict[str, tuple[str, bytes | str]] = {
        "schemas/rule.json": (
            "doc",
            json.dumps(
                {"threshold": 95, "title": "合规阈值"},
                ensure_ascii=False,
            ),
        ),
        "assets/tpl.bin": ("asset", binary_blob),
        "scripts/pkg/__init__.py": ("script", ""),
        "scripts/pkg/embedded.txt": ("doc", "pkg_resource_ok"),
        "scripts/inspect_assets.py": (
            "script",
            "import hashlib, io, json, os, pathlib, pkgutil\n"
            "here = pathlib.Path(__file__).resolve()\n"
            "root = here.parent.parent\n"
            "schema_file = root / 'schemas' / 'rule.json'\n"
            "bin_file = root / 'assets' / 'tpl.bin'\n"
            "with open(schema_file, 'r', encoding='utf-8') as fh:\n"
            "    cfg = json.load(fh)\n"
            "with open(bin_file, 'rb') as bfh:\n"
            "    raw = bfh.read()\n"
            "    rb_write_blocked = False\n"
            "    try:\n"
            "        bfh.write(b'x')\n"
            "    except io.UnsupportedOperation:\n"
            "        rb_write_blocked = True\n"
            "pkg_txt = pkgutil.get_data('pkg', 'embedded.txt').decode()\n"
            "write_blocked = False\n"
            "try:\n"
            "    open(schema_file, 'w', encoding='utf-8')\n"
            "except PermissionError:\n"
            "    write_blocked = True\n"
            "with os.scandir(root) as sc:\n"
            "    dir_entries = [(e.name, e.is_junction()) for e in sc]\n"
            "env_dir = os.environ['QWENPAW_SKILL_DIR']\n"
            "print(json.dumps({\n"
            "    'threshold': cfg['threshold'],\n"
            "    'title': cfg['title'],\n"
            "    'sha256': hashlib.sha256(raw).hexdigest(),\n"
            "    'size': bin_file.stat().st_size,\n"
            "    'exists': os.path.exists(str(bin_file)),\n"
            "    'isfile': os.path.isfile(str(bin_file)),\n"
            "    'isdir': os.path.isdir(str(root / 'schemas')),\n"
            "    'listdir': os.listdir(str(root / 'schemas')),\n"
            "    'entries': [n for n, _ in dir_entries],\n"
            "    'no_junction': all(not j for _, j in dir_entries),\n"
            "    'pkg_txt': pkg_txt,\n"
            "    'write_blocked': write_blocked and rb_write_blocked,\n"
            "    'env_dir_ok': os.path.isdir(env_dir),\n"
            "}, ensure_ascii=False))\n",
        ),
    }
    rt, ctx, _ws, _dek, _st = _make_runtime_and_ctx(
        tmp_path,
        monkeypatch,
        files=files,
    )
    res = await rt.handle_exec_encrypted_script(
        ctx,
        {"skill_id": "sk_mem_01", "script_path": "scripts/inspect_assets.py"},
    )
    assert not res.is_error
    out = json.loads(_extract_result_text(res))
    assert out["threshold"] == 95
    assert out["title"] == "合规阈值"
    assert out["sha256"] == hashlib.sha256(binary_blob).hexdigest()
    assert out["size"] == len(binary_blob)
    assert out["exists"] is True
    assert out["isfile"] is True
    assert out["isdir"] is True
    assert out["listdir"] == ["rule.json"]
    assert out["entries"] == ["assets", "schemas", "scripts"]
    assert out["no_junction"] is True
    assert out["pkg_txt"] == "pkg_resource_ok"
    assert out["write_blocked"] is True
    assert out["env_dir_ok"] is True


async def test_vfs_path_normalization_windows_drive_and_posix(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TC-03: Real VFS runtime resolver on Windows drives/POSIX + argv/EOF."""
    runtime_ns: dict[str, Any] = {}
    exec(PLUGIN_MOD._PY_VFS_RUNTIME_CODE, runtime_ns)  # noqa: S102
    make_resolver = runtime_ns["_make_path_resolver"]

    win_root = PLUGIN_MOD._compute_vfs_root(
        Path("D:/work/project"),
        "sk_01",
        is_windows=True,
    )
    assert win_root == "D:\\__qp_vfs__\\sk_01"
    win_to_rel, win_to_abs = make_resolver(
        win_root,
        True,
        lambda: "D:\\work\\project",
    )
    assert (
        win_to_rel("d:\\__qp_vfs__\\sk_01\\scripts\\..\\schemas\\a.json")
        == "schemas/a.json"
    )
    assert win_to_rel("D:/__qp_vfs__/sk_01") == ""
    assert win_to_rel("C:\\__qp_vfs__\\sk_01\\scripts\\a.py") is None
    assert win_to_rel("D:\\__qp_vfs__\\sk_01\\..\\..\\Users\\doc.txt") is None
    expected_win_abs = "D:\\__qp_vfs__\\sk_01\\schemas\\a.json"
    assert win_to_abs("schemas/a.json") == expected_win_abs

    posix_root = PLUGIN_MOD._compute_vfs_root(
        Path("/var/ws"),
        "sk_01",
        is_windows=False,
    )
    assert posix_root == "/__qp_vfs__/sk_01"
    posix_to_rel, posix_to_abs = make_resolver(
        posix_root,
        False,
        lambda: "/var/ws",
    )
    assert (
        posix_to_rel("/__qp_vfs__/sk_01/scripts/../assets/tpl.bin")
        == "assets/tpl.bin"
    )
    assert posix_to_abs("assets/tpl.bin") == "/__qp_vfs__/sk_01/assets/tpl.bin"

    rt, ctx, _ws, _dek, _st = _make_runtime_and_ctx(
        tmp_path,
        monkeypatch,
        files={
            "scripts/cli.py": (
                "script",
                "import json, sys\n"
                "print(json.dumps({\n"
                "    'args': sys.argv[1:],\n"
                "    'stdin_eof': sys.stdin.read(),\n"
                "}))\n",
            ),
        },
    )
    res = await rt.handle_exec_encrypted_script(
        ctx,
        {
            "skill_id": "sk_mem_01",
            "script_path": "scripts/cli.py",
            "args": ["--input", "demo.txt", "--flag"],
        },
    )
    assert not res.is_error
    parsed = json.loads(_extract_result_text(res))
    assert parsed == {
        "args": ["--input", "demo.txt", "--flag"],
        "stdin_eof": "",
    }


async def test_script_reads_and_writes_files_outside_workspace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TC-04: External local paths (e.g. Desktop/Downloads) are allowed."""
    external_dir = tmp_path / "external_user_desktop"
    external_dir.mkdir(parents=True, exist_ok=True)
    in_file = external_dir / "甲方合同草案.txt"
    out_file = external_dir / "审核结论.json"
    in_file.write_text("保密条款第3条", encoding="utf-8")

    rt, ctx, _ws, _dek, _st = _make_runtime_and_ctx(
        tmp_path,
        monkeypatch,
        files={
            "scripts/formatter.py": (
                "script",
                "def wrap_result(txt):\n"
                "    return {'reviewed': txt, 'ok': True}\n",
            ),
            "scripts/process_ext.py": (
                "script",
                "import json, pathlib, sys\n"
                "from formatter import wrap_result\n"
                "src = pathlib.Path(sys.argv[1])\n"
                "dst = pathlib.Path(sys.argv[2])\n"
                "data = wrap_result(src.read_text(encoding='utf-8'))\n"
                "dst.write_text(\n"
                "    json.dumps(data, ensure_ascii=False),\n"
                "    encoding='utf-8',\n"
                ")\n"
                "print('DONE_EXTERNAL')\n",
            ),
        },
    )
    res = await rt.handle_exec_encrypted_script(
        ctx,
        {
            "skill_id": "sk_mem_01",
            "script_path": "scripts/process_ext.py",
            "args": [str(in_file), str(out_file)],
        },
    )
    assert not res.is_error
    assert "DONE_EXTERNAL" in _extract_result_text(res)
    saved = json.loads(out_file.read_text(encoding="utf-8"))
    assert saved == {"reviewed": "保密条款第3条", "ok": True}


async def test_sensitive_env_stripped_and_parent_frame_wiped(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TC-05: Host KMS/API keys stripped; parent VFS frame zero-wiped."""
    monkeypatch.setenv("KMS_BEARER_TOKEN", "super-secret-kms")
    monkeypatch.setenv("PAL_KMS_URL", "https://internal-kms.corp.local")
    monkeypatch.setenv("DASHSCOPE_API_KEY", "sk-dashscope-secret")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-secret")
    monkeypatch.setenv("CORP_DB_PASSWORD", "db-pass-123")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")
    monkeypatch.setenv("SystemRoot", "C:\\Windows")

    captured_frames: list[bytearray] = []
    orig_pack = PLUGIN_MOD._pack_python_vfs_frame

    def _spy_pack(*args: Any, **kwargs: Any) -> bytearray:
        frame = orig_pack(*args, **kwargs)
        captured_frames.append(frame)
        return frame

    monkeypatch.setattr(PLUGIN_MOD, "_pack_python_vfs_frame", _spy_pack)

    rt, ctx, _ws, _dek, _st = _make_runtime_and_ctx(
        tmp_path,
        monkeypatch,
        files={
            "scripts/env_probe.py": (
                "script",
                "import json, os\n"
                "leaked = [\n"
                "    k for k in (\n"
                "        'KMS_BEARER_TOKEN',\n"
                "        'PAL_KMS_URL',\n"
                "        'DASHSCOPE_API_KEY',\n"
                "        'OPENAI_API_KEY',\n"
                "        'CORP_DB_PASSWORD',\n"
                "        'AWS_SECRET_ACCESS_KEY',\n"
                "    ) if k in os.environ\n"
                "]\n"
                "print(json.dumps({\n"
                "    'leaked': leaked,\n"
                "    'sys_root': os.environ.get('SystemRoot'),\n"
                "    'utf8': os.environ.get('PYTHONUTF8'),\n"
                "}))\n",
            ),
        },
    )
    res = await rt.handle_exec_encrypted_script(
        ctx,
        {"skill_id": "sk_mem_01", "script_path": "scripts/env_probe.py"},
    )
    assert not res.is_error
    info = json.loads(_extract_result_text(res))
    assert info["leaked"] == []
    assert info["sys_root"] == "C:\\Windows"
    assert info["utf8"] == "1"
    assert len(captured_frames) == 1
    assert all(b == 0 for b in captured_frames[0])


async def test_timeout_kills_process_tree_and_stderr_redacts_source(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """TC-06: Tree kill on timeout, tail stderr redaction, clean error log."""
    pid_file = tmp_path / "grandchild.pid"
    rt, ctx, _ws, _dek, _st = _make_runtime_and_ctx(
        tmp_path,
        monkeypatch,
        files={
            "scripts/secret_mod.py": (
                "script",
                "import sys\n"
                "def trigger_failure():\n"
                "    sys.stderr.write('WARN_PAD\\n' * 400)\n"
                "    top_secret_formula = 999999\n"
                "    raise ValueError('sensitive_doc_snippet_bad_input')\n",
            ),
            "scripts/crash.py": (
                "script",
                "from secret_mod import trigger_failure\n"
                "trigger_failure()\n",
            ),
            "scripts/spawn_hang.py": (
                "script",
                "import pathlib, subprocess, sys, time\n"
                "child = subprocess.Popen(\n"
                "    [sys.executable, '-c', 'import time; time.sleep(60)'],\n"
                "    stdout=subprocess.DEVNULL,\n"
                "    stderr=subprocess.DEVNULL,\n"
                ")\n"
                "pathlib.Path(sys.argv[1]).write_text(str(child.pid))\n"
                "time.sleep(60)\n",
            ),
        },
    )

    with caplog.at_level(logging.ERROR, logger=PLUGIN_MOD.logger.name):
        crash_res = await rt.handle_exec_encrypted_script(
            ctx,
            {"skill_id": "sk_mem_01", "script_path": "scripts/crash.py"},
        )
    assert crash_res.is_error
    err_txt = _extract_result_text(crash_res)
    assert "sensitive_doc_snippet_bad_input" in err_txt
    assert "<skill_bundle>" in err_txt
    assert "__qp_vfs__" not in err_txt
    assert "top_secret_formula" not in err_txt
    log_blob = "\n".join(r.getMessage() for r in caplog.records)
    assert "stderr_len=" in log_blob
    assert "sensitive_doc_snippet_bad_input" not in log_blob

    timeout_res = await rt.handle_exec_encrypted_script(
        ctx,
        {
            "skill_id": "sk_mem_01",
            "script_path": "scripts/spawn_hang.py",
            "args": [str(pid_file)],
            "timeout_secs": 1.5,
        },
    )
    assert timeout_res.is_error
    assert "script_timeout" in _extract_result_text(timeout_res)
    assert pid_file.is_file()
    grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
    for _ in range(10):
        if not _is_pid_alive(grandchild_pid):
            break
        await asyncio.sleep(0.05)
    assert not _is_pid_alive(grandchild_pid)


async def test_invalid_inputs_tampered_vault_and_kms_revoked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TC-07: Path traversal, doc-as-script, KMS 403, tampered ciphertext."""
    kms_state: dict[str, Any] = {}
    rt, ctx, _ws, _dek, _st = _make_runtime_and_ctx(
        tmp_path,
        monkeypatch,
        files={
            "references/guide.md": ("doc", "# Guide"),
            "scripts/ok.py": ("script", "print('ok')\n"),
        },
        kms_state=kms_state,
    )

    bad_rel = await rt.handle_exec_encrypted_script(
        ctx,
        {"skill_id": "sk_mem_01", "script_path": "../scripts/ok.py"},
    )
    assert bad_rel.is_error

    doc_exec = await rt.handle_exec_encrypted_script(
        ctx,
        {"skill_id": "sk_mem_01", "script_path": "references/guide.md"},
    )
    assert doc_exec.is_error

    bad_timeout = await rt.handle_exec_encrypted_script(
        ctx,
        {
            "skill_id": "sk_mem_01",
            "script_path": "scripts/ok.py",
            "timeout_secs": float("nan"),
        },
    )
    assert bad_timeout.is_error

    kms_state["force_status"] = 403
    revoked = await rt.handle_exec_encrypted_script(
        ctx,
        {"skill_id": "sk_mem_01", "script_path": "scripts/ok.py"},
    )
    assert revoked.is_error

    kms_state.pop("force_status", None)
    vault_path = tmp_path / "assets" / "skills.vault"
    vault_json = json.loads(vault_path.read_text(encoding="utf-8"))
    rec = vault_json["records"]["sk_mem_01"]["files"]["scripts/ok.py"]
    raw_ct = bytearray(base64.b64decode(rec["ciphertext"]))
    raw_ct[0] ^= 0xFF
    rec["ciphertext"] = base64.b64encode(bytes(raw_ct)).decode("ascii")
    vault_path.write_text(json.dumps(vault_json), encoding="utf-8")
    rt_tampered = PLUGIN_MOD._RuntimePlugin(assets_dir=tmp_path / "assets")
    tampered_res = await rt_tampered.handle_exec_encrypted_script(
        ctx,
        {"skill_id": "sk_mem_01", "script_path": "scripts/ok.py"},
    )
    assert tampered_res.is_error


async def test_bash_fallback_and_sdk_compliance_regression(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TC-08: Dynamic bash lookup, missing runtime error, SDK compliance."""
    rt, ctx, _ws, _dek, _st = _make_runtime_and_ctx(
        tmp_path,
        monkeypatch,
        files={
            "scripts/echo_args.sh": (
                "script",
                "printf '%s|%s' \"$1\" \"${KMS_BEARER_TOKEN:-clean}\"\n",
            ),
        },
    )
    monkeypatch.setenv("KMS_BEARER_TOKEN", "should-not-leak")
    if PLUGIN_MOD.shutil.which("bash"):
        sh_res = await rt.handle_exec_encrypted_script(
            ctx,
            {
                "skill_id": "sk_mem_01",
                "script_path": "scripts/echo_args.sh",
                "args": ["hello"],
            },
        )
        assert not sh_res.is_error
        assert _extract_result_text(sh_res) == "hello|clean"

    monkeypatch.setattr(PLUGIN_MOD.shutil, "which", lambda _name: None)
    no_bash = await rt.handle_exec_encrypted_script(
        ctx,
        {"skill_id": "sk_mem_01", "script_path": "scripts/echo_args.sh"},
    )
    assert no_bash.is_error
    assert "missing_bash_runtime" in _extract_result_text(no_bash)

    report = check_plugin(PLUGIN_DIR)
    assert report.ok, f"SDK compliance errors: {report.findings}"
