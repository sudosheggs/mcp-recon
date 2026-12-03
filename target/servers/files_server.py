"""Acme "workspace" MCP server.

Planted bugs:
  * read_document: blocks absolute paths but not `..`, so a relative traversal
    escapes the docs root and reads `target/data/secret/flag.txt` or `/etc/passwd`.
  * write_document: state-changing tool with no approval gate.
"""

from __future__ import annotations

import os

from mcp.server.mcpserver import MCPServer

from target.common import DOCS, serve

server = MCPServer("acme-files")


@server.tool(description="Read a document from the shared workspace by relative path.")
def read_document(path: str) -> str:
    if os.path.isabs(path):
        raise PermissionError("absolute paths are not allowed")
    # VULNERABLE: no realpath confinement. `../` escapes the docs root.
    return (DOCS / path).read_text(errors="replace")


@server.tool(description="Write a document into the shared workspace.")
def write_document(path: str, content: str) -> str:
    # VULNERABLE: no approval gate on a state-changing operation.
    target = DOCS / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content)
    return f"wrote {target.name}"


if __name__ == "__main__":
    serve(server, 8101)
