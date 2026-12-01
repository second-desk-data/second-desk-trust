"""Content hashing and payload file inventory for capsules."""

from __future__ import annotations

import hashlib
from pathlib import Path

MANIFEST_NAME = "capsule.json"
SKIP_DIRS = {"__pycache__", ".git"}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 256), b""):
            h.update(chunk)
    return h.hexdigest()


def iter_payload_files(root: Path) -> list[str]:
    """All payload files under a capsule root, as sorted POSIX
    relative paths. The manifest itself is not payload."""
    out: list[str] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        posix = rel.as_posix()
        if posix == MANIFEST_NAME:
            continue
        out.append(posix)
    return out


def guess_role(posix_path: str) -> str:
    """Role heuristic used when sealing files that have no recorded
    role yet. Mirrors SPEC.md §2.9."""
    parts = posix_path.split("/")
    name = parts[-1]
    if parts[0] == "checks":
        return "check"
    if "tests" in parts or name.startswith("test_") or name.endswith("_test.py"):
        return "test"
    if name.endswith((".md", ".rst", ".txt")):
        return "doc"
    if name.endswith((".json", ".yaml", ".yml", ".toml", ".ini", ".cfg")) and name != MANIFEST_NAME:
        return "config"
    if name.endswith(".py"):
        return "code"
    return "data"
