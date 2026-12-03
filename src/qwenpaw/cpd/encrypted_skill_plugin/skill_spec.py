# -*- coding: utf-8 -*-
"""Standard Skill directory validation and attachment classification."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import re
from typing import Any

import frontmatter

DEFAULT_MAX_FILE_BYTES = 5 * 1024 * 1024  # 5 MiB per attachment
DEFAULT_MAX_SKILL_BYTES = 20 * 1024 * 1024  # 20 MiB per skill
DEFAULT_MAX_FILES_PER_SKILL = 200

IGNORED_DIR_NAMES = frozenset(
    {
        ".git",
        "__pycache__",
        "node_modules",
        ".venv",
        "venv",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
    },
)

IGNORED_FILE_NAMES = frozenset(
    {
        ".ds_store",
        "thumbs.db",
        "_meta.json",
        "_skillhub_meta.json",
        "_icon.png",
        ".gitignore",
        "readme.md",
        "license",
        "license.txt",
        "license.md",
        "third_party_notices.txt",
    },
)

IGNORED_FILE_SUFFIXES = frozenset({".pyc", ".pyo", ".pyd", ".so", ".dylib"})

SCRIPT_SUFFIXES = frozenset(
    {".py", ".sh", ".bash", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"},
)

NON_SCRIPT_DIR_NAMES = frozenset(
    {"templates", "template", "assets", "examples", "fixtures", "samples"},
)

DOC_SUFFIXES = frozenset(
    {
        ".md",
        ".txt",
        ".json",
        ".yaml",
        ".yml",
        ".xml",
        ".xsd",
        ".csv",
        ".html",
        ".css",
        ".sql",
    },
)

_REF_PATH_RE = re.compile(
    r"(?:@|`)?((?:references|scripts|schemas|templates|assets)/"
    r"[A-Za-z0-9_.\-/]+\.[A-Za-z0-9]+)",
)


@dataclass(frozen=True)
class SkillAttachment:
    """Single non-SKILL.md file classified for vault v2 encryption."""

    rel_path: str
    kind: str  # "doc" | "script" | "asset"
    raw_bytes: bytes

    @property
    def size(self) -> int:
        return len(self.raw_bytes)


@dataclass
class ValidatedSkill:
    """Validated skill directory ready for vault packing."""

    dir_name: str
    raw_skill_md: str
    metadata: dict[str, Any]
    body: str
    attachments: list[SkillAttachment] = field(default_factory=list)
    ignored_count: int = 0
    warnings: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class SkippedSkillDir:
    """Top-level directory skipped during L1 validation."""

    dir_name: str
    reason_code: str
    detail: str


@dataclass
class SkillScanResult:
    """Aggregated L1/L2/L3 scan outcome for a skills root directory."""

    valid_skills: list[ValidatedSkill] = field(default_factory=list)
    skipped_dirs: list[SkippedSkillDir] = field(default_factory=list)


def is_safe_rel_path(rel_path: str) -> bool:
    """Return True if ``rel_path`` is a clean relative POSIX path."""
    if not rel_path or rel_path.startswith("/") or "\\" in rel_path:
        return False
    parts = rel_path.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def _is_ignored_file(rel_parts: tuple[str, ...]) -> bool:
    if any(part in IGNORED_DIR_NAMES for part in rel_parts[:-1]):
        return True
    name_lower = rel_parts[-1].lower()
    if name_lower in IGNORED_FILE_NAMES:
        return True
    if any(name_lower.endswith(sfx) for sfx in IGNORED_FILE_SUFFIXES):
        return True
    if name_lower.endswith("_test.py") or name_lower.startswith("test_"):
        return True
    return False


def classify_attachment(rel_path: str) -> str:
    """Classify a non-SKILL.md relative path into ignore/script/doc/asset."""
    parts = tuple(rel_path.split("/"))
    if _is_ignored_file(parts):
        return "ignore"
    suffix = Path(parts[-1]).suffix.lower()
    if suffix in SCRIPT_SUFFIXES and (
        parts[0] == "scripts"
        or len(parts) == 1
        or parts[0].lower() not in NON_SCRIPT_DIR_NAMES
    ):
        return "script"
    if suffix in DOC_SUFFIXES or parts[-1].lower().startswith("requirements"):
        return "doc"
    return "asset"


def _has_bounded_frontmatter(raw_md: str) -> bool:
    stripped = raw_md.lstrip("\ufeff")
    if not stripped.startswith("---"):
        return False
    lines = stripped.splitlines()
    if len(lines) < 3 or lines[0].strip() != "---":
        return False
    return any(line.strip() in ("---", "...") for line in lines[1:])


def _find_missing_references(
    body: str,
    packed_paths: set[str],
) -> list[str]:
    warnings: list[str] = []
    seen: set[str] = set()
    for match in _REF_PATH_RE.finditer(body):
        ref = match.group(1)
        if ref in seen or ref in packed_paths:
            continue
        seen.add(ref)
        warnings.append(f"Referenced path not found in skill: {ref}")
    return warnings


def _validate_single_skill_dir(
    skill_dir: Path,
    *,
    max_file_bytes: int,
    max_skill_bytes: int,
    max_files_per_skill: int,
) -> ValidatedSkill | SkippedSkillDir:
    dir_name = skill_dir.name
    if not is_safe_rel_path(dir_name) or skill_dir.is_symlink():
        return SkippedSkillDir(
            dir_name=dir_name,
            reason_code="UNSAFE_PATH",
            detail="Unsafe skill directory name or symlink",
        )

    skill_md_path = skill_dir / "SKILL.md"
    if not skill_md_path.is_file() or skill_md_path.is_symlink():
        return SkippedSkillDir(
            dir_name=dir_name,
            reason_code="MISSING_SKILL_MD",
            detail="Missing SKILL.md directly under skill directory",
        )

    try:
        raw_md = skill_md_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return SkippedSkillDir(
            dir_name=dir_name,
            reason_code="EMPTY_SKILL_MD",
            detail="SKILL.md is unreadable or not valid UTF-8",
        )

    if not raw_md.strip():
        return SkippedSkillDir(
            dir_name=dir_name,
            reason_code="EMPTY_SKILL_MD",
            detail="SKILL.md is empty",
        )

    if not _has_bounded_frontmatter(raw_md):
        return SkippedSkillDir(
            dir_name=dir_name,
            reason_code="INVALID_FRONTMATTER",
            detail="SKILL.md is missing bounded YAML frontmatter",
        )

    try:
        post = frontmatter.loads(raw_md)
    except Exception:  # noqa: BLE001
        return SkippedSkillDir(
            dir_name=dir_name,
            reason_code="INVALID_FRONTMATTER",
            detail="SKILL.md YAML frontmatter failed to parse",
        )

    metadata = dict(post.metadata) if isinstance(post.metadata, dict) else {}
    warnings: list[str] = []
    if not any(
        metadata.get(k) for k in ("description", "description_zh", "trigger")
    ):
        warnings.append(
            "Frontmatter missing description/trigger; using default summary",
        )

    resolved_root = skill_dir.resolve()
    attachments: list[SkillAttachment] = []
    ignored_count = 0
    total_bytes = len(raw_md.encode("utf-8"))

    for dirpath, dirnames, filenames in os.walk(skill_dir):
        dirnames[:] = sorted(
            d for d in dirnames if d not in IGNORED_DIR_NAMES
        )
        for fname in sorted(filenames):
            file_path = Path(dirpath) / fname
            if file_path.is_symlink():
                warnings.append(f"Skipped symlink: {file_path.name}")
                ignored_count += 1
                continue
            try:
                resolved_file = file_path.resolve()
            except OSError:
                ignored_count += 1
                continue
            if not resolved_file.is_relative_to(resolved_root):
                return SkippedSkillDir(
                    dir_name=dir_name,
                    reason_code="UNSAFE_PATH",
                    detail="File escapes skill directory boundary",
                )

            rel_path = file_path.relative_to(skill_dir).as_posix()
            if rel_path == "SKILL.md":
                continue
            if not is_safe_rel_path(rel_path):
                return SkippedSkillDir(
                    dir_name=dir_name,
                    reason_code="UNSAFE_PATH",
                    detail=f"Unsafe relative path: {rel_path}",
                )

            kind = classify_attachment(rel_path)
            if kind == "ignore":
                ignored_count += 1
                continue

            if len(attachments) >= max_files_per_skill:
                warnings.append(
                    f"Reached max file limit ({max_files_per_skill}); "
                    f"skipped {rel_path}",
                )
                ignored_count += 1
                continue

            try:
                file_size = file_path.stat().st_size
            except OSError:
                warnings.append(f"Skipped unreadable file: {rel_path}")
                ignored_count += 1
                continue

            if file_size > max_file_bytes:
                warnings.append(
                    f"Skipped oversized file ({file_size}B): {rel_path}",
                )
                ignored_count += 1
                continue

            if total_bytes + file_size > max_skill_bytes:
                warnings.append(
                    f"Reached max skill size ({max_skill_bytes}B); "
                    f"skipped {rel_path}",
                )
                ignored_count += 1
                continue

            try:
                raw_bytes = file_path.read_bytes()
            except OSError:
                warnings.append(f"Skipped unreadable file: {rel_path}")
                ignored_count += 1
                continue

            total_bytes += len(raw_bytes)
            attachments.append(
                SkillAttachment(
                    rel_path=rel_path,
                    kind=kind,
                    raw_bytes=raw_bytes,
                ),
            )

    packed_paths = {att.rel_path for att in attachments}
    warnings.extend(_find_missing_references(post.content, packed_paths))

    return ValidatedSkill(
        dir_name=dir_name,
        raw_skill_md=raw_md,
        metadata=metadata,
        body=post.content,
        attachments=attachments,
        ignored_count=ignored_count,
        warnings=warnings,
    )


def scan_skills_root(
    skills_root: Path,
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_skill_bytes: int = DEFAULT_MAX_SKILL_BYTES,
    max_files_per_skill: int = DEFAULT_MAX_FILES_PER_SKILL,
) -> SkillScanResult:
    """Strictly scan top-level subdirectories under ``skills_root``.

    Only direct child directories containing a valid ``SKILL.md`` are accepted;
    non-compliant directories are skipped with structured reason codes.
    """
    if not skills_root.is_dir():
        raise ValueError(f"Skills directory does not exist: {skills_root}")

    result = SkillScanResult()
    for entry in sorted(skills_root.iterdir(), key=lambda p: p.name):
        if not entry.is_dir():
            continue
        if entry.name in IGNORED_DIR_NAMES or entry.name.startswith("."):
            continue
        outcome = _validate_single_skill_dir(
            entry,
            max_file_bytes=max_file_bytes,
            max_skill_bytes=max_skill_bytes,
            max_files_per_skill=max_files_per_skill,
        )
        if isinstance(outcome, ValidatedSkill):
            result.valid_skills.append(outcome)
        else:
            result.skipped_dirs.append(outcome)
    return result
