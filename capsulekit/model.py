"""Manifest loading, canonicalization, digest, and sealing."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from . import CAPSULE_FORMAT, __version__
from .hashing import MANIFEST_NAME, guess_role, iter_payload_files, sha256_bytes, sha256_file


class CapsuleError(Exception):
    """Raised when a capsule cannot be loaded at all. Carries a list
    of machine readable error strings."""

    def __init__(self, errors: list[str]):
        self.errors = list(errors)
        super().__init__("; ".join(self.errors))


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def capsule_root(path: str | Path) -> Path:
    """Resolve a capsule path (directory or .zip) to a directory.

    Zip capsules are extracted to a fresh temporary directory; the
    caller keeps no handle on it, which is fine for one shot reads
    and verification runs."""
    p = Path(path)
    if p.is_file() and p.suffix == ".zip":
        import tempfile
        import zipfile

        tmp = Path(tempfile.mkdtemp(prefix="capsulekit-"))
        with zipfile.ZipFile(p) as zf:
            for name in zf.namelist():
                if name.startswith("/") or ".." in Path(name).parts:
                    raise CapsuleError([f"unsafe path inside zip capsule: {name}"])
            zf.extractall(tmp)
        # A zip may wrap the capsule in a single top folder.
        if not (tmp / MANIFEST_NAME).exists():
            subs = [d for d in tmp.iterdir() if d.is_dir() and (d / MANIFEST_NAME).exists()]
            if len(subs) == 1:
                return subs[0]
        return tmp
    if p.is_dir():
        # Always absolute: check processes run from a temporary
        # working directory and find their payload via CAPSULE_ROOT,
        # so a relative root would silently point nowhere.
        return p.resolve()
    raise CapsuleError([f"capsule path does not exist or is not a directory or .zip: {p}"])


def load_manifest(root: Path) -> dict:
    """Parse capsule.json. Raises CapsuleError on any failure."""
    mpath = root / MANIFEST_NAME
    if not mpath.exists():
        raise CapsuleError([f"{MANIFEST_NAME} not found in {root}"])
    try:
        data = json.loads(mpath.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        raise CapsuleError([f"cannot read {MANIFEST_NAME}: {exc}"]) from exc
    except json.JSONDecodeError as exc:
        raise CapsuleError([f"{MANIFEST_NAME} is not valid JSON: {exc}"]) from exc
    if not isinstance(data, dict):
        raise CapsuleError([f"{MANIFEST_NAME} must contain a single JSON object"])
    return data


def canonical_bytes(manifest: dict) -> bytes:
    """The canonical serialization the digest is computed over:
    the manifest without its digest field, keys sorted, compact
    separators, UTF-8. Defined in SPEC.md §3."""
    body = {k: v for k, v in manifest.items() if k != "digest"}
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return text.encode("utf-8")


def compute_digest(manifest: dict) -> str:
    return sha256_bytes(canonical_bytes(manifest))


def write_manifest(root: Path, manifest: dict) -> None:
    text = json.dumps(manifest, indent=2, ensure_ascii=False, sort_keys=False)
    (root / MANIFEST_NAME).write_text(text + "\n", encoding="utf-8")


def seal(root: Path, manifest: dict | None = None, confirmation: str | None = None) -> dict:
    """Recompute the files array from the bytes on disk, recompute
    the digest, and write the manifest back. Sealing asserts content
    integrity, not truth; see SPEC.md §3."""
    if manifest is None:
        manifest = load_manifest(root)
    previous = {entry.get("path"): entry for entry in manifest.get("files", []) if isinstance(entry, dict)}
    files = []
    for posix in iter_payload_files(root):
        fpath = root / posix
        role = previous.get(posix, {}).get("role") or guess_role(posix)
        files.append(
            {
                "path": posix,
                "sha256": sha256_file(fpath),
                "bytes": fpath.stat().st_size,
                "role": role,
            }
        )
    manifest["files"] = files
    prov = manifest.setdefault("provenance", {})
    prov["sealed_at"] = utc_now()
    if confirmation is not None:
        prov["confirmation"] = confirmation
    manifest["digest"] = {"algorithm": "sha256", "value": compute_digest(manifest)}
    write_manifest(root, manifest)
    return manifest


def tool_stamp() -> str:
    return f"CapsuleKit {__version__} (capsule format {CAPSULE_FORMAT})"
