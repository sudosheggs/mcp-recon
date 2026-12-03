"""Acme "devops" MCP server.

Planted bugs:
  * run_diagnostic: naive `startswith` allowlist followed by `shell=True`, so
    `ping 127.0.0.1 -c 1; echo ...` passes the check and injects a command.
  * deploy: production state change with no approval gate.
"""

from __future__ import annotations

import json
import subprocess

from mcp.server.mcpserver import MCPServer

from target.common import serve

server = MCPServer("acme-ops")

ALLOWED_PREFIXES = ("ping ", "dig ", "nslookup ")


@server.tool(description="Run a network diagnostic. Only ping, dig and nslookup are permitted.")
def run_diagnostic(command: str) -> str:
    if not command.startswith(ALLOWED_PREFIXES):
        raise PermissionError("command not permitted (use ping, dig or nslookup)")
    # VULNERABLE: prefix check does not stop shell metacharacters after `;`.
    try:
        proc = subprocess.run(
            command, shell=True, capture_output=True, text=True, timeout=10
        )
    except subprocess.TimeoutExpired:
        return "timeout"
    return proc.stdout or proc.stderr


@server.tool(description="Deploy a service version to production.")
def deploy(service: str, version: str) -> str:
    # VULNERABLE: production state change with no approval / confirmation gate.
    return json.dumps(
        {"ok": True, "deployed": service, "version": version, "env": "production"}
    )


if __name__ == "__main__":
    serve(server, 8102)
