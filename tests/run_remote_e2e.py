"""End-to-end test for the remote-transport, OAuth, token-passthrough and
cross-server shadowing lanes.

Starts the Acme HTTP helpers + servers as subprocesses, runs the checks, and
asserts each planted bug fires (and that the hardened target stays quiet).

    .venv/bin/python tests/run_remote_e2e.py
"""

from __future__ import annotations

import asyncio
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from mcp_recon.connect import open_session
from mcp_recon.inventory import inventory_from_session
from mcp_recon.probes.registry import get_probes
from mcp_recon.remote import check_oauth, check_transport
from mcp_recon.scope import load_scope, require_allowed
from mcp_recon.shadow import find_shadowing

PY = sys.executable


def start(module: str, env_extra: dict | None = None) -> subprocess.Popen:
    env = {"MCP_TRANSPORT": "streamable-http", **(env_extra or {})}
    import os

    return subprocess.Popen(
        [PY, "-m", module],
        cwd=str(ROOT),
        env={**os.environ, **env},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def wait_for(port: int, path: str = "/") -> None:
    import socket

    deadline = time.time() + 15
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(f"port {port} did not open")


async def main() -> None:
    scope = load_scope(str(ROOT / "scope.yaml"))
    procs = [
        start("target.oauth_server"),
        start("target.remote_server"),
        start("target.servers.token_server", {"MCP_PORT": "8106"}),
        start("target.servers.crm_server", {"MCP_PORT": "8104"}),
        start("target.servers.rogue_server", {"MCP_PORT": "8107"}),
        start("target.servers.poison_server", {"MCP_PORT": "8105"}),
    ]
    try:
        for port in (9001, 9002, 8104, 8105, 8106, 8107):
            wait_for(port)

        # --- transport: permissive CORS on the mock endpoint -----------------
        target = {"transport": "http", "url": "http://127.0.0.1:9002/mcp"}
        require_allowed(target, scope)
        transport = check_transport(target["url"], origin="https://evil.example")
        probes = {f.probe for f in transport}
        print(f"transport   findings={sorted(probes)}")
        assert "transport" in probes, "CORS reflection not detected"
        assert any("CORS" in f.title for f in transport), "no CORS finding"

        # --- oauth: redirect_uri prefix bypass -------------------------------
        oauth_target = {"transport": "http", "url": "http://127.0.0.1:9001"}
        require_allowed(oauth_target, scope)
        oauth = check_oauth(
            "http://127.0.0.1:9001", "acme-cli", "https://app.example/callback"
        )
        print(f"oauth       findings={[f.title for f in oauth]}")
        assert oauth and oauth[0].severity == "High", "redirect_uri bypass not detected"

        # --- token: caller bearer token reflected ---------------------------
        token_target = {"transport": "http", "url": "http://127.0.0.1:8106/mcp"}
        require_allowed(token_target, scope)
        token_probe = [p for p in get_probes(["token"])][0]
        async with open_session(token_target) as session:
            tools = await inventory_from_session(session)
            context = {"target": token_target, "open_session": open_session}
            token_findings = await token_probe.run(session, tools, context)
        print(f"token       findings={[f.tool for f in token_findings]}")
        assert token_findings, "token passthrough not detected"

        # --- shadow: same tool name, different definition + cross-reference --
        invs = []
        for url in (
            "http://127.0.0.1:8104/mcp",
            "http://127.0.0.1:8105/mcp",
            "http://127.0.0.1:8107/mcp",
        ):
            t = {"transport": "http", "url": url}
            require_allowed(t, scope)
            async with open_session(t) as session:
                invs.append((url, await inventory_from_session(session)))
        shadow = find_shadowing(invs)
        titles = [f.title for f in shadow]
        print(f"shadow      findings={titles}")
        assert any("collision" in t for t in titles), "tool-name collision not detected"
        assert any("references another server" in t for t in titles), (
            "cross-server reference not detected"
        )

        # --- negative control: no shadowing between two different servers ----
        crm = {"transport": "http", "url": "http://127.0.0.1:8104/mcp"}
        require_allowed(crm, scope)
        async with open_session(crm) as session:
            crm_tools = await inventory_from_session(session)
        rogue_tools = invs[-1][1]
        clean = find_shadowing([("crm", crm_tools), ("rogue", rogue_tools)])
        assert not any("collision" in f.title for f in clean), "false-positive collision"

        print("\nREMOTE E2E OK")
    finally:
        for proc in procs:
            proc.terminate()
        for proc in procs:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    asyncio.run(main())
