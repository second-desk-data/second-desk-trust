"""Inspection: the read only half of the design (SPEC.md §5).

Parses the manifest and returns its claims distilled into one JSON
object. Executes nothing, hashes nothing. An agent inspects first
to decide whether an artifact is relevant, then verifies to decide
whether it is trustworthy.
"""

from __future__ import annotations

from pathlib import Path

from . import __version__
from .model import capsule_root, load_manifest
from .schema import validate_manifest


def inspect_capsule(path: str | Path) -> dict:
    root = capsule_root(path)
    manifest = load_manifest(root)
    identity = manifest.get("identity") or {}
    files = manifest.get("files") or []
    by_role: dict[str, int] = {}
    total_bytes = 0
    for entry in files:
        if isinstance(entry, dict):
            by_role[entry.get("role", "other")] = by_role.get(entry.get("role", "other"), 0) + 1
            if isinstance(entry.get("bytes"), int):
                total_bytes += entry["bytes"]
    return {
        "capsulekit": __version__,
        "format": manifest.get("capsule_format"),
        "identity": {
            "id": identity.get("id"),
            "name": identity.get("name"),
            "version": identity.get("version"),
            "kind": identity.get("kind"),
            "summary": identity.get("summary"),
            "publisher": identity.get("publisher"),
            "license": identity.get("license"),
            "homepage": identity.get("homepage"),
        },
        "purpose": manifest.get("purpose"),
        "capabilities": [
            {
                "id": c.get("id"),
                "description": c.get("description"),
                "inputs": c.get("inputs"),
                "outputs": c.get("outputs"),
            }
            for c in manifest.get("capabilities", [])
            if isinstance(c, dict)
        ],
        "interfaces": manifest.get("interfaces"),
        "data_schemas": [
            {"name": s.get("name"), "format": s.get("format"), "fields": s.get("fields")}
            for s in manifest.get("data_schemas", [])
            if isinstance(s, dict)
        ],
        "requirements": manifest.get("requirements"),
        "provenance": manifest.get("provenance"),
        "proof": [
            {"id": c.get("id"), "file": c.get("file"), "proves": c.get("proves")}
            for c in (manifest.get("proof") or {}).get("checks", [])
            if isinstance(c, dict)
        ],
        "files": {"count": len(files), "total_bytes": total_bytes, "by_role": by_role},
        "digest": (manifest.get("digest") or {}).get("value"),
        "structure_errors": validate_manifest(manifest),
    }
