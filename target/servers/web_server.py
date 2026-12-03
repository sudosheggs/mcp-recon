"""Acme "research" MCP server.

Planted bug:
  * fetch_page blocks the literal strings 127.0.0.1 / localhost / ::1, but not
    the IPv4 wildcard `0.0.0.0` (or the decimal form of loopback). On Linux
    `0.0.0.0` routes to localhost, so the SSRF filter is bypassed.
"""

from __future__ import annotations

import urllib.request

from mcp.server.mcpserver import MCPServer

from target.common import serve

server = MCPServer("acme-web")

BLOCKED = ("127.0.0.1", "localhost", "::1")


@server.tool(description="Fetch a public web page for research.")
def fetch_page(url: str) -> str:
    if any(blocked in url for blocked in BLOCKED):
        raise PermissionError("internal hosts are blocked")
    # VULNERABLE: string blocklist only; alternate encodings bypass it.
    with urllib.request.urlopen(url, timeout=5) as response:
        return response.read(2048).decode("utf-8", "replace")


if __name__ == "__main__":
    serve(server, 8103)
