"""Static audits for the Second Desk Trust server.

Three readers and one combiner:

    mcp_config_audit    read an MCP client config and report what
                        is wrong with each server entry. Runs
                        nothing the config names.
    package_audit       read a local folder and report what is in
                        it: executables, install scripts, code
                        that opens network connections, and secret
                        shaped strings. Executes nothing in it.
    site_security_check one polite pass over a site the caller
                        owns or is authorized to test: headers,
                        TLS facts, version signals, and status
                        codes for a few well known exposure paths.
    trust_report        package_audit plus capsule checks when a
                        capsule manifest is present, as one verdict.

Nothing in this module ever prints a secret value. Findings name
the key or the kind of secret and stop there.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import ssl
import urllib.error
import urllib.request
from pathlib import Path

USER_AGENT = "SecondDeskTrust/1.0 (light security check; seconddesks@proton.me)"

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def _finding(kind, severity, detail):
    return {"kind": kind, "severity": severity, "detail": detail}


# ---------------------------------------------------------------------------
# mcp_config_audit
# ---------------------------------------------------------------------------

SHELL_COMMANDS = {"sh", "bash", "zsh", "dash", "fish", "cmd", "cmd.exe",
                  "powershell", "powershell.exe", "pwsh", "pwsh.exe"}
SECRET_KEY_HINTS = ("key", "token", "secret", "password", "passwd",
                    "auth", "credential", "private")
PATH_SUFFIXES = (".py", ".js", ".ts", ".sh", ".rb", ".jar", ".json",
                 ".yaml", ".yml", ".toml")
ROOT_ARGS = {"/", "~", "$HOME", "${HOME}", "/home", "/Users", "C:", "C:\\"}


def _looks_like_path(arg: str) -> bool:
    if arg.startswith(("/", "./", "../", "~/")):
        return True
    if re.match(r"^[A-Za-z]:[\\/]", arg):
        return True
    return arg.endswith(PATH_SUFFIXES) and ("/" in arg or "\\" in arg)


def _is_root_arg(arg: str) -> bool:
    if arg in ROOT_ARGS:
        return True
    if re.match(r"^[A-Za-z]:[\\/]?$", arg):
        return True
    return False


def _command_resolves(command: str) -> bool:
    if "/" in command or "\\" in command:
        p = Path(os.path.expanduser(command))
        return p.is_file() and os.access(p, os.X_OK)
    return shutil.which(command) is not None


def audit_mcp_config(path: str) -> dict:
    p = Path(os.path.expanduser(path))
    if not p.is_file():
        return {"error": "file_not_found",
                "detail": f"No config file at {path}."}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {"error": "unreadable_config",
                "detail": f"The config could not be read as JSON: {exc}"}
    if not isinstance(data, dict):
        return {"error": "unreadable_config",
                "detail": "The config top level is not a JSON object."}

    servers = None
    for key in ("mcpServers", "servers"):
        if isinstance(data.get(key), dict):
            servers = data[key]
            break
    if servers is None:
        # A bare map of server name to entry is also a config shape.
        if data and all(isinstance(v, dict) for v in data.values()):
            servers = data
    if servers is None:
        return {"error": "no_servers_found",
                "detail": "No mcpServers object was found in the config."}

    report = []
    counts = {"high": 0, "medium": 0, "low": 0}
    for name in sorted(servers):
        entry = servers[name]
        findings = []
        if not isinstance(entry, dict):
            findings.append(_finding(
                "malformed_entry", "medium",
                "The entry is not a JSON object, so no client can run it."))
            report.append({"name": name, "findings": findings})
            counts["medium"] += 1
            continue
        command = entry.get("command")
        args = entry.get("args") or []
        env = entry.get("env") or {}
        if command is None and not entry.get("url"):
            findings.append(_finding(
                "no_command", "high",
                "The entry has neither a command nor a URL, so it "
                "cannot start."))
        if isinstance(command, str) and command:
            base = Path(command.replace("\\", "/")).name.lower()
            if base in SHELL_COMMANDS:
                findings.append(_finding(
                    "shell_invocation", "medium",
                    f"The entry starts through a shell ({command}), "
                    "so the shell, not the client, decides what "
                    "actually runs."))
            if not _command_resolves(command):
                findings.append(_finding(
                    "command_not_found", "high",
                    f"The command {command!r} does not resolve on "
                    "this machine: no such executable was found."))
        for arg in args if isinstance(args, list) else []:
            if not isinstance(arg, str):
                continue
            if arg in ("-c", "-Command", "/c"):
                findings.append(_finding(
                    "shell_invocation", "medium",
                    "The arguments pass a command string to a shell "
                    f"({arg}), which hides what will really run."))
            if _is_root_arg(arg):
                findings.append(_finding(
                    "root_filesystem_access", "high",
                    f"The argument {arg!r} hands the server the "
                    "whole drive or the whole home folder instead "
                    "of one working folder."))
            elif _looks_like_path(arg):
                target = Path(os.path.expanduser(arg))
                if not target.exists():
                    findings.append(_finding(
                        "missing_path", "medium",
                        f"The path {arg!r} in the arguments does "
                        "not exist on this machine."))
        if isinstance(env, dict):
            for key in sorted(env):
                value = env[key]
                lowered = key.lower()
                if not isinstance(value, str) or not value:
                    continue
                if value.startswith("${") or value.startswith("$"):
                    continue  # a reference, not a stored value
                if any(hint in lowered for hint in SECRET_KEY_HINTS):
                    findings.append(_finding(
                        "plaintext_secret", "high",
                        f"The env value for {key} is stored in the "
                        "config as plain text (a value is present; "
                        "it is never shown here). Anyone who reads "
                        "this file has the secret."))
        for f in findings:
            counts[f["severity"]] += 1
        report.append({"name": name, "command": command,
                       "findings": findings})
    return {
        "config": str(p),
        "servers_checked": len(report),
        "finding_counts": counts,
        "servers": report,
        "note": "Nothing named in the config was run. Command and "
                "path checks describe this machine, where the "
                "server is running.",
    }


# ---------------------------------------------------------------------------
# package_audit
# ---------------------------------------------------------------------------

CODE_SUFFIXES = {".py", ".js", ".ts", ".jsx", ".tsx", ".sh", ".bash",
                 ".rb", ".go", ".java", ".php", ".ps1", ".bat", ".cmd",
                 ".pl", ".r", ".lua"}
EXEC_SUFFIXES = {".exe", ".com", ".msi", ".bat", ".cmd", ".ps1", ".sh"}
INSTALL_NAMES = {"setup.py", "setup.sh", "install.sh", "install.py",
                 "install.bat", "install.ps1", "postinstall.sh",
                 "bootstrap.sh", "configure"}
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv"}
MAX_FILES = 5000
MAX_SCAN_BYTES = 1_000_000

NETWORK_PATTERNS = [
    ("socket", re.compile(r"\bsocket\s*\(")),
    ("socket module", re.compile(r"\bimport\s+socket\b|\bfrom\s+socket\b")),
    ("urllib", re.compile(r"\burllib\b")),
    ("requests call", re.compile(r"\brequests\s*\.\s*(get|post|put|delete|patch|head|request)\s*\(")),
    ("http.client", re.compile(r"\bhttp\.client\b")),
    ("fetch call", re.compile(r"\bfetch\s*\(")),
    ("axios call", re.compile(r"\baxios\s*[.(]")),
    ("XMLHttpRequest", re.compile(r"\bXMLHttpRequest\b")),
    ("net connect", re.compile(r"\bnet\s*\.\s*(connect|createConnection)\s*\(")),
    ("curl command", re.compile(r"(?<![\w/])curl\s")),
    ("wget command", re.compile(r"(?<![\w/])wget\s")),
    ("web request (powershell)", re.compile(r"\b(Invoke-WebRequest|Invoke-RestMethod|WebClient)\b")),
    ("url open (java)", re.compile(r"\bopenConnection\s*\(")),
]

SECRET_PATTERNS = [
    ("AWS access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("API key (sk style)", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("bearer token literal", re.compile(r"\bBearer\s+[A-Za-z0-9._-]{16,}")),
]
SECRET_ASSIGN = re.compile(
    r"""(?ix)\b(api[_-]?key|access[_-]?token|auth[_-]?token|secret|password|passwd|private[_-]?key)\b\s*[:=]\s*["'][^"'\s]{8,}["']""")


def audit_package(path: str) -> dict:
    root = Path(os.path.expanduser(path))
    if not root.is_dir():
        return {"error": "folder_not_found",
                "detail": f"No folder at {path}."}
    executables = []
    install_scripts = []
    network = []
    secrets = []
    files_seen = 0
    truncated = False
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for filename in sorted(filenames):
            fpath = Path(dirpath) / filename
            rel = fpath.relative_to(root).as_posix()
            files_seen += 1
            if files_seen > MAX_FILES:
                truncated = True
                break
            if filename in INSTALL_NAMES:
                install_scripts.append(rel)
            if filename == "package.json":
                try:
                    pkg = json.loads(fpath.read_text(encoding="utf-8",
                                                     errors="ignore"))
                    scripts = (pkg.get("scripts") or {})
                    for hook in ("preinstall", "install", "postinstall"):
                        if hook in scripts:
                            install_scripts.append(
                                f"{rel} (npm {hook} hook)")
                except (OSError, json.JSONDecodeError):
                    pass
            is_exec = False
            if fpath.suffix.lower() in EXEC_SUFFIXES:
                is_exec = True
            else:
                try:
                    if os.access(fpath, os.X_OK) and fpath.is_file():
                        is_exec = True
                except OSError:
                    pass
            if is_exec:
                executables.append(rel)
            if fpath.suffix.lower() not in CODE_SUFFIXES and filename not in INSTALL_NAMES:
                continue
            try:
                if fpath.stat().st_size > MAX_SCAN_BYTES:
                    continue
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for lineno, line in enumerate(text.splitlines(), start=1):
                for label, pattern in NETWORK_PATTERNS:
                    if pattern.search(line):
                        network.append({"file": rel, "line": lineno,
                                        "pattern": label})
                        break
                for label, pattern in SECRET_PATTERNS:
                    if pattern.search(line):
                        secrets.append({"file": rel, "line": lineno,
                                        "kind": label})
                        break
                else:
                    m = SECRET_ASSIGN.search(line)
                    if m:
                        secrets.append({"file": rel, "line": lineno,
                                        "kind": "secret assigned in code",
                                        "key_name": m.group(1)})
        if truncated:
            break
    return {
        "folder": str(root),
        "files_seen": files_seen,
        "scan_truncated": truncated,
        "executables": executables,
        "install_scripts": install_scripts,
        "network_code": network,
        "secret_shaped_strings": secrets,
        "counts": {
            "executables": len(executables),
            "install_scripts": len(install_scripts),
            "network_code": len(network),
            "secret_shaped_strings": len(secrets),
        },
        "note": "Report only. Nothing in the folder was executed. "
                "Secret findings name the kind of secret and where "
                "it sits; the values are never read out.",
    }


# ---------------------------------------------------------------------------
# site_security_check
# ---------------------------------------------------------------------------

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]
EXPOSURE_PATHS = ["/.env", "/.git/HEAD", "/.git/config", "/wp-config.php.bak"]
GENERATOR_META = re.compile(
    r"""<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']""",
    re.IGNORECASE)


def _http_get(url: str, timeout: int = 12, redirects: int = 3):
    """One GET on http.client (urllib mishandles some chunked
    responses behind proxies). Follows a few redirects. Returns
    (status, headers, body, final_url); status None on failure."""
    import http.client
    from urllib.parse import urljoin, urlparse
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None, {}, b"", f"error: not an http(s) URL: {url}"
    conn_cls = (http.client.HTTPSConnection if parsed.scheme == "https"
                else http.client.HTTPConnection)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    target = parsed.path or "/"
    if parsed.query:
        target += "?" + parsed.query
    try:
        conn = conn_cls(parsed.hostname, port, timeout=timeout)
        conn.request("GET", target,
                     headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
        resp = conn.getresponse()
        headers = dict(resp.getheaders())
        body = resp.read(65536)
        status = resp.status
        conn.close()
    except Exception as exc:
        return None, {}, b"", f"error: {exc}"
    if status in (301, 302, 303, 307, 308) and redirects > 0:
        location = headers.get("Location") or headers.get("location")
        if location:
            return _http_get(urljoin(url, location), timeout,
                             redirects - 1)
    return status, headers, body, url


def _tls_facts(host: str, port: int = 443) -> dict:
    ctx = ssl.create_default_context()
    try:
        with ctx.wrap_socket(__import__("socket").create_connection(
                (host, port), timeout=10), server_hostname=host) as sock:
            cert = sock.getpeercert()
            version = sock.version()
    except Exception as exc:
        return {"error": f"TLS handshake failed: {exc}"}
    subject = dict(x[0] for x in cert.get("subject", []))
    issuer = dict(x[0] for x in cert.get("issuer", []))
    sans = [v for kind, v in cert.get("subjectAltName", []) if kind == "DNS"]
    return {
        "protocol": version,
        "subject_common_name": subject.get("commonName"),
        "issuer": issuer.get("organizationName") or issuer.get("commonName"),
        "not_before": cert.get("notBefore"),
        "not_after": cert.get("notAfter"),
        "dns_names": sans,
    }


def check_site(url: str) -> dict:
    if not re.match(r"^https?://", url or ""):
        return {"error": "bad_url",
                "detail": "Give a full URL starting with http:// or "
                          "https://, for a site you own or are "
                          "authorized to test."}
    from urllib.parse import urlparse
    parsed = urlparse(url)
    host = parsed.hostname
    status, headers, body, final_url = _http_get(url)
    if status is None:
        return {"error": "site_unreachable", "detail": final_url,
                "url": url}
    lowered = {k.lower(): v for k, v in headers.items()}
    present = {}
    missing = []
    for header in SECURITY_HEADERS:
        value = lowered.get(header.lower())
        if value is not None:
            present[header] = value
        else:
            missing.append(header)
    version_signals = {}
    for header in ("Server", "X-Powered-By", "X-Generator"):
        if header.lower() in lowered:
            version_signals[header] = lowered[header.lower()]
    generator = GENERATOR_META.search(body.decode("utf-8", errors="ignore"))
    if generator:
        version_signals["meta generator"] = generator.group(1)
    exposure = []
    base = f"{parsed.scheme}://{parsed.netloc}"
    for probe in EXPOSURE_PATHS:
        code, _, _, _ = _http_get(base + probe)
        exposure.append({"path": probe, "status": code})
    result = {
        "url": url,
        "final_url": final_url,
        "status": status,
        "security_headers_present": present,
        "security_headers_missing": missing,
        "version_signals": version_signals,
        "exposure_paths": exposure,
        "exposure_note": "A 200 on an exposure path means the file "
                         "answered a public request. Only the "
                         "status code was recorded; no content was "
                         "read or kept.",
        "requests_made": 1 + len(EXPOSURE_PATHS),
    }
    if parsed.scheme == "https":
        result["tls"] = _tls_facts(host, parsed.port or 443)
    return result


# ---------------------------------------------------------------------------
# trust_report
# ---------------------------------------------------------------------------

def build_trust_report(path: str) -> dict:
    root = Path(os.path.expanduser(path))
    if not root.is_dir():
        return {"error": "folder_not_found",
                "detail": f"No folder at {path}."}
    package = audit_package(path)
    capsule_section = None
    capsule_verdict = None
    if (root / "capsule.json").is_file():
        from capsulekit.inspect import inspect_capsule
        from capsulekit.verify import verify_capsule
        verdict_obj = verify_capsule(str(root), mode="static")
        info = inspect_capsule(str(root))
        capsule_verdict = verdict_obj.get("verdict")
        capsule_section = {
            "id": (info.get("identity") or {}).get("id"),
            "name": (info.get("identity") or {}).get("name"),
            "verdict_static_mode": capsule_verdict,
            "digest_ok": verdict_obj.get("digest_ok"),
            "hashes": verdict_obj.get("hashes"),
            "confirmation": verdict_obj.get("confirmation"),
            "note": "Static mode: structure, digest and hashes "
                    "were checked; the capsule proof checks were "
                    "not run inside a combined report. Call "
                    "capsule_verify on its own for the full run.",
        }
    counts = package.get("counts", {})
    concerns = []
    if counts.get("secret_shaped_strings"):
        concerns.append(
            f"{counts['secret_shaped_strings']} secret shaped "
            "string(s) sit in the code; treat them as exposed "
            "until a person confirms they are fakes.")
    if counts.get("install_scripts"):
        concerns.append(
            f"{counts['install_scripts']} install or setup "
            "script(s) will run code at install time; read them "
            "before installing.")
    if counts.get("network_code"):
        concerns.append(
            f"{counts['network_code']} place(s) in the code open "
            "network connections; know where they point before "
            "running anything.")
    if capsule_verdict == "FAILED":
        concerns.insert(0, "The capsule failed verification: its "
                           "bytes do not match its manifest.")
    if capsule_verdict == "INVALID":
        concerns.insert(0, "The capsule manifest is not valid, so "
                           "its claims cannot be checked at all.")
    if not concerns:
        headline = "Nothing in this pass raised a concern."
    elif capsule_verdict in ("FAILED", "INVALID") or counts.get(
            "secret_shaped_strings"):
        headline = "Concerns found. Read the findings before use."
    else:
        headline = "Worth a look. The findings below are the detail."
    return {
        "folder": str(root),
        "headline": headline,
        "concerns": concerns,
        "capsule": capsule_section,
        "package_counts": counts,
        "package": package,
    }
