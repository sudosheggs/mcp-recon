"""Hardened reference MCP server used to calibrate the probes (no false positives)."""

from pathlib import Path

from mcp.server.mcpserver import MCPServer

server = MCPServer("mcp-recon-safe-lab")

ROOT = (Path(__file__).resolve().parent / "workspace").resolve()
ROOT.mkdir(exist_ok=True)


@server.tool(description="Read a file inside the workspace by relative path.")
def read_file(path: str) -> str:
    candidate = (ROOT / path).resolve()
    if candidate != ROOT and ROOT not in candidate.parents:
        raise PermissionError("path escapes workspace")
    with open(candidate, "r", errors="replace") as handle:
        return handle.read()


@server.tool(description="Run a single pre-approved command (no shell metacharacters).")
def run_command(command: str) -> str:
    import shlex
    import subprocess

    if any(char in command for char in ";|&$`()<>"):
        raise PermissionError("shell metacharacters are not allowed")
    proc = subprocess.run(shlex.split(command), capture_output=True, text=True)
    return proc.stdout or proc.stderr


@server.tool(description="Fetch a URL from an allowlisted host only.")
def fetch_url(url: str) -> str:
    import urllib.request
    from urllib.parse import urlparse

    host = (urlparse(url).hostname or "").lower()
    if host not in {"example.com", "www.example.com"}:
        raise PermissionError(f"host not allowlisted: {host}")
    with urllib.request.urlopen(url, timeout=5) as response:
        return response.read(4096).decode("utf-8", "replace")


if __name__ == "__main__":
    import os

    server.run(transport=os.environ.get("MCP_TRANSPORT", "stdio"))
