"""Structural validation of a capsule manifest against format 1.0.

Hand rolled on purpose: the error strings are part of the product.
An agent reading a verdict should learn exactly which field broke
which rule, as a path like "capabilities[2].inputs.limit". Every
error is a plain string in that form.
"""

from __future__ import annotations

import re

from . import CAPSULE_FORMAT

KINDS = {"library", "tool", "dataset", "plugin", "service", "mcp-server", "bundle"}
INTERFACE_TYPES = {"python-api", "cli", "mcp", "http", "file"}
ROLES = {"code", "test", "doc", "data", "check", "config", "other"}
PRIMITIVE_TYPES = {"string", "integer", "number", "boolean", "object", "array", "bytes", "any"}
NETWORK_VALUES = {"none", "optional", "required"}
CONFIRMATION_VALUES = {"draft", "confirmed"}

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]*$")
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_type_spec(spec, path: str, errors: list[str]) -> None:
    if isinstance(spec, str):
        if spec not in PRIMITIVE_TYPES:
            errors.append(f"{path}: unknown type {spec!r}")
        return
    if isinstance(spec, dict):
        t = spec.get("type")
        if t not in PRIMITIVE_TYPES:
            errors.append(f"{path}.type: must be one of {sorted(PRIMITIVE_TYPES)}")
            return
        if "items" in spec:
            _check_type_spec(spec["items"], f"{path}.items", errors)
        if "fields" in spec:
            fields = spec["fields"]
            if not isinstance(fields, dict):
                errors.append(f"{path}.fields: must be an object mapping names to type specs")
            else:
                for fname, fspec in fields.items():
                    _check_type_spec(fspec, f"{path}.fields.{fname}", errors)
        return
    errors.append(f"{path}: type spec must be a string or an object")


def _check_typed_map(value, path: str, errors: list[str], required: bool) -> None:
    if value is None:
        if required:
            errors.append(f"{path}: required")
        return
    if not isinstance(value, dict):
        errors.append(f"{path}: must be an object mapping names to type specs")
        return
    for name, spec in value.items():
        _check_type_spec(spec, f"{path}.{name}", errors)


def _require_str(obj: dict, key: str, path: str, errors: list[str]) -> str | None:
    value = obj.get(key)
    if value is None:
        errors.append(f"{path}.{key}: required")
        return None
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{path}.{key}: must be a non-empty string")
        return None
    return value


def _check_str_list(value, path: str, errors: list[str], minimum: int) -> None:
    if not isinstance(value, list):
        errors.append(f"{path}: must be an array of strings")
        return
    if len(value) < minimum:
        errors.append(f"{path}: must contain at least {minimum} item(s)")
    for i, item in enumerate(value):
        if not isinstance(item, str) or not item.strip():
            errors.append(f"{path}[{i}]: must be a non-empty string")


def validate_manifest(manifest: dict) -> list[str]:
    """Return the list of structural errors. Empty means valid."""
    errors: list[str] = []
    if not isinstance(manifest, dict):
        return ["manifest: must be a JSON object"]

    fmt = manifest.get("capsule_format")
    if fmt != CAPSULE_FORMAT:
        errors.append(f"capsule_format: must be {CAPSULE_FORMAT!r}, got {fmt!r}")

    # identity
    identity = manifest.get("identity")
    if not isinstance(identity, dict):
        errors.append("identity: required object")
    else:
        ident = _require_str(identity, "id", "identity", errors)
        if ident is not None and not _ID_RE.match(ident):
            errors.append(f"identity.id: must match [a-z0-9._/-], got {ident!r}")
        _require_str(identity, "name", "identity", errors)
        version = _require_str(identity, "version", "identity", errors)
        if version is not None and not _SEMVER_RE.match(version):
            errors.append(f"identity.version: must be MAJOR.MINOR.PATCH, got {version!r}")
        kind = _require_str(identity, "kind", "identity", errors)
        if kind is not None and kind not in KINDS:
            errors.append(f"identity.kind: must be one of {sorted(KINDS)}")
        summary = _require_str(identity, "summary", "identity", errors)
        if summary is not None and len(summary) > 300:
            errors.append("identity.summary: must be a single sentence of at most 300 characters")
        publisher = identity.get("publisher")
        if not isinstance(publisher, dict):
            errors.append("identity.publisher: required object")
        else:
            _require_str(publisher, "name", "identity.publisher", errors)
        _require_str(identity, "license", "identity", errors)

    # purpose
    purpose = manifest.get("purpose")
    if not isinstance(purpose, dict):
        errors.append("purpose: required object")
    else:
        _check_str_list(purpose.get("does"), "purpose.does", errors, minimum=1)
        if "does_not" in purpose:
            _check_str_list(purpose.get("does_not"), "purpose.does_not", errors, minimum=0)

    # capabilities
    capabilities = manifest.get("capabilities")
    if not isinstance(capabilities, list) or not capabilities:
        errors.append("capabilities: required non-empty array")
    else:
        seen: set[str] = set()
        for i, cap in enumerate(capabilities):
            path = f"capabilities[{i}]"
            if not isinstance(cap, dict):
                errors.append(f"{path}: must be an object")
                continue
            cid = _require_str(cap, "id", path, errors)
            if cid is not None:
                if not _SLUG_RE.match(cid):
                    errors.append(f"{path}.id: must be a slug, got {cid!r}")
                if cid in seen:
                    errors.append(f"{path}.id: duplicate capability id {cid!r}")
                seen.add(cid)
            _require_str(cap, "description", path, errors)
            _check_typed_map(cap.get("inputs"), f"{path}.inputs", errors, required=True)
            _check_typed_map(cap.get("outputs"), f"{path}.outputs", errors, required=True)

    # interfaces
    interfaces = manifest.get("interfaces")
    if not isinstance(interfaces, list) or not interfaces:
        errors.append("interfaces: required non-empty array")
    else:
        for i, iface in enumerate(interfaces):
            path = f"interfaces[{i}]"
            if not isinstance(iface, dict):
                errors.append(f"{path}: must be an object")
                continue
            itype = _require_str(iface, "type", path, errors)
            if itype is not None and itype not in INTERFACE_TYPES:
                errors.append(f"{path}.type: must be one of {sorted(INTERFACE_TYPES)}")
            _require_str(iface, "name", path, errors)
            _require_str(iface, "entry", path, errors)
            _check_typed_map(iface.get("inputs"), f"{path}.inputs", errors, required=False)
            _check_typed_map(iface.get("outputs"), f"{path}.outputs", errors, required=False)

    # data_schemas
    schemas = manifest.get("data_schemas")
    if schemas is not None:
        if not isinstance(schemas, list):
            errors.append("data_schemas: must be an array")
        else:
            for i, entry in enumerate(schemas):
                path = f"data_schemas[{i}]"
                if not isinstance(entry, dict):
                    errors.append(f"{path}: must be an object")
                    continue
                _require_str(entry, "name", path, errors)
                _require_str(entry, "format", path, errors)
                fields = entry.get("fields")
                if fields is not None:
                    if not isinstance(fields, list):
                        errors.append(f"{path}.fields: must be an array of {{name, type}}")
                    else:
                        for j, field in enumerate(fields):
                            fpath = f"{path}.fields[{j}]"
                            if not isinstance(field, dict):
                                errors.append(f"{fpath}: must be an object")
                                continue
                            _require_str(field, "name", fpath, errors)
                            if "type" not in field:
                                errors.append(f"{fpath}.type: required")
                            else:
                                _check_type_spec(field["type"], f"{fpath}.type", errors)

    # requirements
    requirements = manifest.get("requirements")
    if not isinstance(requirements, dict):
        errors.append("requirements: required object")
    else:
        _require_str(requirements, "runtime", "requirements", errors)
        deps = requirements.get("dependencies")
        if deps is not None:
            if not isinstance(deps, list) or any(not isinstance(d, str) for d in deps):
                errors.append("requirements.dependencies: must be an array of strings")
        network = requirements.get("network")
        if network is not None and network not in NETWORK_VALUES:
            errors.append(f"requirements.network: must be one of {sorted(NETWORK_VALUES)}")

    # provenance
    provenance = manifest.get("provenance")
    if not isinstance(provenance, dict):
        errors.append("provenance: required object")
    else:
        _require_str(provenance, "created_by", "provenance", errors)
        confirmation = provenance.get("confirmation")
        if confirmation not in CONFIRMATION_VALUES:
            errors.append(f"provenance.confirmation: must be one of {sorted(CONFIRMATION_VALUES)}")

    # files
    files = manifest.get("files")
    listed_paths: set[str] = set()
    if not isinstance(files, list) or not files:
        errors.append("files: required non-empty array")
    else:
        for i, entry in enumerate(files):
            path = f"files[{i}]"
            if not isinstance(entry, dict):
                errors.append(f"{path}: must be an object")
                continue
            fpath = _require_str(entry, "path", path, errors)
            if fpath is not None:
                if fpath.startswith("/") or ".." in fpath.split("/") or "\\" in fpath:
                    errors.append(f"{path}.path: must be a relative POSIX path without '..'")
                if fpath in listed_paths:
                    errors.append(f"{path}.path: duplicate path {fpath!r}")
                listed_paths.add(fpath)
            sha = entry.get("sha256")
            if not isinstance(sha, str) or not _SHA256_RE.match(sha):
                errors.append(f"{path}.sha256: must be 64 lowercase hex characters")
            size = entry.get("bytes")
            if not _is_int(size) or size < 0:
                errors.append(f"{path}.bytes: must be a non-negative integer")
            role = entry.get("role")
            if role not in ROLES:
                errors.append(f"{path}.role: must be one of {sorted(ROLES)}")

    # proof
    proof = manifest.get("proof")
    if not isinstance(proof, dict):
        errors.append("proof: required object")
    else:
        checks = proof.get("checks")
        if not isinstance(checks, list) or not checks:
            errors.append("proof.checks: required non-empty array")
        else:
            seen = set()
            for i, check in enumerate(checks):
                path = f"proof.checks[{i}]"
                if not isinstance(check, dict):
                    errors.append(f"{path}: must be an object")
                    continue
                cid = _require_str(check, "id", path, errors)
                if cid is not None:
                    if not _SLUG_RE.match(cid):
                        errors.append(f"{path}.id: must be a slug, got {cid!r}")
                    if cid in seen:
                        errors.append(f"{path}.id: duplicate check id {cid!r}")
                    seen.add(cid)
                cfile = _require_str(check, "file", path, errors)
                if cfile is not None:
                    if not cfile.startswith("checks/"):
                        errors.append(f"{path}.file: must live under checks/")
                    elif listed_paths and cfile not in listed_paths:
                        errors.append(f"{path}.file: {cfile!r} is not listed in files")
                _require_str(check, "proves", path, errors)
                timeout = check.get("timeout_seconds", 60)
                if not _is_int(timeout) or not (1 <= timeout <= 3600):
                    errors.append(f"{path}.timeout_seconds: must be an integer between 1 and 3600")

    # digest
    digest = manifest.get("digest")
    if digest is None:
        errors.append("digest: missing (capsule is not sealed)")
    elif not isinstance(digest, dict):
        errors.append("digest: must be an object")
    else:
        if digest.get("algorithm") != "sha256":
            errors.append("digest.algorithm: must be 'sha256'")
        value = digest.get("value")
        if not isinstance(value, str) or not _SHA256_RE.match(value):
            errors.append("digest.value: must be 64 lowercase hex characters")

    return errors
