"""The proof check runner.

Runs each bundled check as a separate process per the contract in
SPEC.md §2.10: `python -I <file>`, a scrubbed environment carrying
CAPSULE_ROOT, a temporary working directory, and the check's own
timeout. Process isolation is not a security sandbox; see SPEC.md.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def _clean_env(capsule_root: Path, workdir: str) -> dict:
    env = {
        "CAPSULE_ROOT": str(capsule_root),
        "PYTHONDONTWRITEBYTECODE": "1",
        "HOME": workdir,
        "TMPDIR": workdir,
    }
    for key in ("PATH", "SYSTEMROOT", "LANG", "LC_ALL"):
        if key in os.environ:
            env[key] = os.environ[key]
    return env


def _parse_result_line(stdout: str) -> tuple[str | None, str]:
    """The check contract: the final stdout line may be a JSON
    object {"result": "pass"|"fail", "detail": "..."}."""
    for line in reversed(stdout.strip().splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and obj.get("result") in ("pass", "fail"):
            return obj["result"], str(obj.get("detail", ""))[:500]
    return None, ""


def run_check(capsule_root: Path, check: dict) -> dict:
    """Run one check and return its result record:
    {id, result: pass|fail|error, seconds, detail}."""
    check_id = check.get("id", "?")
    timeout = check.get("timeout_seconds", 60)
    check_path = capsule_root / check.get("file", "")
    started = time.monotonic()
    if not check_path.is_file():
        return {
            "id": check_id,
            "result": "error",
            "seconds": 0.0,
            "detail": f"check file not found: {check.get('file')}",
        }
    workdir = tempfile.mkdtemp(prefix="capsulekit-check-")
    try:
        proc = subprocess.run(
            [sys.executable, "-I", str(check_path)],
            cwd=workdir,
            env=_clean_env(capsule_root, workdir),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return {
            "id": check_id,
            "result": "error",
            "seconds": round(time.monotonic() - started, 3),
            "detail": f"timeout after {timeout}s",
        }
    except OSError as exc:
        return {
            "id": check_id,
            "result": "error",
            "seconds": round(time.monotonic() - started, 3),
            "detail": f"could not start check process: {exc}",
        }
    seconds = round(time.monotonic() - started, 3)
    claimed, detail = _parse_result_line(proc.stdout)
    if proc.returncode == 0:
        if claimed == "fail":
            return {
                "id": check_id,
                "result": "error",
                "seconds": seconds,
                "detail": "check exited 0 but reported fail; contract violation",
            }
        return {
            "id": check_id,
            "result": "pass",
            "seconds": seconds,
            "detail": detail or "exit code 0",
        }
    if claimed == "pass":
        return {
            "id": check_id,
            "result": "error",
            "seconds": seconds,
            "detail": f"check reported pass but exited {proc.returncode}; contract violation",
        }
    tail = (proc.stderr or proc.stdout).strip().splitlines()
    fallback = tail[-1][:500] if tail else f"exit code {proc.returncode}"
    return {
        "id": check_id,
        "result": "fail",
        "seconds": seconds,
        "detail": detail or fallback,
    }
