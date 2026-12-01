"""Verification: structure, digest, hashes, and (in full mode) the
bundled proof checks. Produces the verdict object defined in
SPEC.md §4 — one JSON object an agent can consume in one read."""

from __future__ import annotations

from pathlib import Path

from . import __version__
from .checks import run_check
from .hashing import iter_payload_files, sha256_file
from .model import CapsuleError, capsule_root, compute_digest, load_manifest
from .schema import validate_manifest


def _base_verdict(manifest: dict | None) -> dict:
    verdict = {
        "capsulekit": __version__,
        "format": None,
        "id": None,
        "name": None,
        "version": None,
        "verdict": "INVALID",
        "mode": None,
        "confirmation": None,
        "structure": {"ok": False, "errors": []},
        "digest_ok": False,
        "hashes": {"files": 0, "ok": 0, "mismatches": [], "missing": [], "unlisted": []},
        "checks": [],
        "errors": [],
    }
    if isinstance(manifest, dict):
        verdict["format"] = manifest.get("capsule_format")
        identity = manifest.get("identity") or {}
        verdict["id"] = identity.get("id")
        verdict["name"] = identity.get("name")
        verdict["version"] = identity.get("version")
        verdict["confirmation"] = (manifest.get("provenance") or {}).get("confirmation")
    return verdict


def verify_capsule(path: str | Path, mode: str = "full") -> dict:
    """Verify the capsule at path. mode is "full" (structure,
    hashes, digest, and proof checks) or "static" (no code runs)."""
    if mode not in ("full", "static"):
        raise ValueError(f"mode must be 'full' or 'static', got {mode!r}")
    try:
        root = capsule_root(path)
        manifest = load_manifest(root)
    except CapsuleError as exc:
        verdict = _base_verdict(None)
        verdict["mode"] = mode
        verdict["errors"] = exc.errors
        verdict["structure"] = {"ok": False, "errors": exc.errors}
        return verdict

    verdict = _base_verdict(manifest)
    verdict["mode"] = mode

    structure_errors = validate_manifest(manifest)
    verdict["structure"] = {"ok": not structure_errors, "errors": structure_errors}
    if structure_errors:
        verdict["errors"] = structure_errors
        return verdict

    # Digest: recomputed over the manifest as found on disk.
    stated = (manifest.get("digest") or {}).get("value")
    verdict["digest_ok"] = stated == compute_digest(manifest)

    # Hashes: every listed file present and intact; no unlisted payload.
    listed = {entry["path"]: entry for entry in manifest["files"]}
    mismatches: list[str] = []
    missing: list[str] = []
    ok = 0
    for posix, entry in listed.items():
        fpath = root / posix
        if not fpath.is_file():
            missing.append(posix)
            continue
        if fpath.stat().st_size != entry["bytes"] or sha256_file(fpath) != entry["sha256"]:
            mismatches.append(posix)
            continue
        ok += 1
    unlisted = [p for p in iter_payload_files(root) if p not in listed]
    verdict["hashes"] = {
        "files": len(listed),
        "ok": ok,
        "mismatches": sorted(mismatches),
        "missing": sorted(missing),
        "unlisted": sorted(unlisted),
    }
    hashes_ok = not mismatches and not missing and not unlisted

    checks_ok = True
    if mode == "full":
        results = [run_check(root, check) for check in manifest["proof"]["checks"]]
        verdict["checks"] = results
        checks_ok = all(r["result"] == "pass" for r in results)
    else:
        verdict["checks"] = [
            {"id": c["id"], "result": "skipped", "seconds": 0.0, "detail": "static mode: checks not run"}
            for c in manifest["proof"]["checks"]
        ]

    if verdict["digest_ok"] and hashes_ok and checks_ok:
        verdict["verdict"] = "VERIFIED"
    else:
        verdict["verdict"] = "FAILED"
        if not verdict["digest_ok"]:
            verdict["errors"].append("digest: recomputed digest does not match the manifest digest")
        if mismatches:
            verdict["errors"].append(f"hashes: {len(mismatches)} file(s) do not match their recorded sha256")
        if missing:
            verdict["errors"].append(f"hashes: {len(missing)} listed file(s) are missing")
        if unlisted:
            verdict["errors"].append(f"hashes: {len(unlisted)} payload file(s) are not listed in the manifest")
        failed = [r["id"] for r in verdict["checks"] if r["result"] in ("fail", "error")]
        if failed:
            verdict["errors"].append(f"checks: failed or errored: {', '.join(failed)}")
    return verdict
