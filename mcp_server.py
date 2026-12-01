#!/usr/bin/env python3
"""
Second Desk Trust — MCP server (Model Context Protocol).

I built this server so an agent can check a tool before it trusts
it. Six tools, four questions:

    capsule_inspect     what does this sealed package say it is?
    capsule_verify      do its bytes and its proof checks back
                        that up? (VERIFIED, FAILED, or INVALID)
    mcp_config_audit    what is wrong with this MCP client config:
                        commands that do not resolve, missing
                        paths, secrets stored as plain text,
                        shell entries, whole drive access?
    package_audit       what is inside this folder: executables,
                        install scripts, code that opens network
                        connections, secret shaped strings?
    site_security_check one light pass over a site you own or are
                        authorized to test: security headers, TLS
                        facts, version signals, and the status of
                        a few well known exposure paths.
    trust_report        the package audit and the capsule checks
                        for one folder, as a single verdict.

The audit tools are readers. They run nothing from the thing
being checked and they never read a secret value out loud: a
finding names the key or the kind of secret and stops there. The
one tool that runs code is capsule_verify in full mode, and it
runs only the proof checks a capsule bundles about itself, in
separate processes, because that is what a capsule is for. Use
its static mode for a capsule from a source you do not trust yet.

The capsule engine is CapsuleKit, my own earlier build, vendored
in the capsulekit folder so this server stands on its own.

Requirements: the official Python MCP SDK:

    pip install -r requirements.txt        # pins mcp>=1.2,<2

Run:
    python3 mcp_server.py                          # stdio (default)
    python3 mcp_server.py --transport streamable-http --port 8796
"""

import argparse
import os
import sys
from typing import Optional

from mcp.server.fastmcp import FastMCP

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from audits import (audit_mcp_config, audit_package,  # noqa: E402
                    build_trust_report, check_site)
from capsulekit.inspect import inspect_capsule  # noqa: E402
from capsulekit.model import CapsuleError  # noqa: E402
from capsulekit.verify import verify_capsule  # noqa: E402

mcp = FastMCP(
    "Second Desk Trust",
    instructions=(
        "Check a tool before you trust it. capsule_inspect and "
        "capsule_verify read and verify sealed CapsuleKit "
        "packages. mcp_config_audit reads an MCP client config "
        "and reports broken commands, missing paths, plain text "
        "secrets, shell entries, and whole drive access, without "
        "running anything. package_audit scans a folder for "
        "executables, install scripts, network code, and secret "
        "shaped strings, without executing any of it. "
        "site_security_check makes one light pass over a site "
        "the caller owns or is authorized to test. trust_report "
        "combines the package audit and capsule checks for one "
        "folder into a single verdict."),
)


@mcp.tool()
def capsule_inspect(path: str) -> dict:
    """Read a capsule's self description in one call: identity,
    exact purpose statements (does and does_not), capabilities
    with typed inputs and outputs, interfaces, requirements,
    provenance (including whether a human confirmed the claims),
    the proof checks it bundles, and its file inventory. Executes
    nothing and hashes nothing. Use it to decide whether a sealed
    package is relevant before trusting it."""
    try:
        return inspect_capsule(path)
    except CapsuleError as exc:
        return {"error": "capsule_unreadable",
                "detail": "; ".join(exc.errors)}
    except (OSError, ValueError) as exc:
        return {"error": "capsule_unreadable", "detail": str(exc)}


@mcp.tool()
def capsule_verify(path: str, mode: str = "full") -> dict:
    """Verify a capsule: validate its manifest structure,
    recompute its content hashes and manifest digest, and in full
    mode re run its bundled proof checks in separate processes.
    Returns the verdict object: VERIFIED, FAILED, or INVALID, with
    per file and per check detail. Use static mode when the
    capsule comes from an untrusted source and its checks should
    not execute."""
    if mode not in ("full", "static"):
        return {"error": "bad_mode",
                "detail": "mode must be 'full' or 'static'."}
    try:
        return verify_capsule(path, mode=mode)
    except (OSError, ValueError) as exc:
        return {"error": "capsule_unreadable", "detail": str(exc)}


@mcp.tool()
def mcp_config_audit(path: str) -> dict:
    """Audit an MCP client config file before you rely on it.
    Give the path to the JSON config. For every server entry the
    report flags: a command that does not resolve on this
    machine, argument paths that do not exist, env values that
    look like secrets stored as plain text (the key is named, the
    value is never shown), entries that start through a shell,
    and arguments that hand a server the whole drive or the whole
    home folder. Nothing named in the config is run."""
    return audit_mcp_config(path)


@mcp.tool()
def package_audit(path: str) -> dict:
    """Scan a local folder before you install or run what is in
    it. Give the folder path. The report lists executable files,
    install and setup scripts (including npm install hooks), code
    that opens network connections with the file and line for
    each hit, and secret shaped strings with the kind of secret
    and where it sits. The values of secrets are never read out.
    Nothing in the folder is executed."""
    return audit_package(path)


@mcp.tool()
def site_security_check(url: str) -> dict:
    """One light security check of a website you own or are
    authorized to test. Give the full URL. The check makes a
    handful of requests with an honest user agent and reports:
    which standard security headers are present and which are
    missing, the TLS certificate facts on https sites, server and
    generator version signals, and the status codes of a small
    fixed list of well known exposure paths such as /.env and
    /.git/HEAD. Status codes and header facts only. No payloads,
    no credential attempts, no exploitation, nothing beyond those
    few requests. Only use it on sites you own or are authorized
    to test."""
    return check_site(url)


@mcp.tool()
def trust_report(path: str) -> dict:
    """One verdict on a folder. Give the folder path. Runs the
    package audit, and when the folder holds a capsule manifest,
    adds the capsule inspection and a static verification
    (structure, digest, and hashes; the bundled proof checks are
    not run inside a combined report). Returns a headline, the
    grouped concerns, and the full findings behind them."""
    try:
        return build_trust_report(path)
    except CapsuleError as exc:
        return {"error": "capsule_unreadable",
                "detail": "; ".join(exc.errors)}
    except (OSError, ValueError) as exc:
        return {"error": "report_failed", "detail": str(exc)}


try:
    from starlette.responses import JSONResponse

    @mcp.custom_route("/health", methods=["GET"])
    async def _health(request):  # hosted health check (HTTP transport)
        return JSONResponse({
            "status": "ok", "service": "second-desk-trust-mcp",
            "tools": ["capsule_inspect", "capsule_verify",
                      "mcp_config_audit", "package_audit",
                      "site_security_check", "trust_report"]})
except Exception:  # older SDK without custom_route: stdio unaffected
    pass


def main():
    ap = argparse.ArgumentParser(description="Second Desk Trust MCP server")
    ap.add_argument("--transport", choices=["stdio", "streamable-http"],
                    default="stdio")
    try:
        default_port = int(os.environ.get("PORT", "8796"))
    except ValueError:
        default_port = 8796
    ap.add_argument("--port", type=int, default=default_port,
                    help="streamable-http listen port "
                         "(default: PORT env var, else 8796)")
    ap.add_argument("--host", default="127.0.0.1",
                    help="streamable-http bind address")
    args = ap.parse_args()
    if args.transport == "streamable-http":
        mcp.settings.host = args.host
        mcp.settings.port = args.port
    print("Second Desk Trust MCP server: 6 tools, "
          f"transport={args.transport}", file=sys.stderr)
    mcp.run(transport=args.transport)


if __name__ == "__main__":
    main()
