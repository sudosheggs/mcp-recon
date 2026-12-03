"""End-to-end validation.

The vulnerable lab MUST produce at least one finding for each probe, and the
hardened lab MUST produce zero. Run from the project root:

    .venv/bin/python tests/run_e2e.py
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from mcp_recon.connect import open_session
from mcp_recon.evidence import new_run_dir, save_finding, save_inventory
from mcp_recon.inventory import inventory_from_session
from mcp_recon.probes.registry import ALL_PROBES
from mcp_recon.scope import load_scope, require_allowed


async def run_lab(target: dict, label: str):
    scope = load_scope(str(ROOT / "scope.yaml"))
    require_allowed(target, scope)

    run_dir = new_run_dir(str(ROOT / "evidence"), label)
    findings = []
    async with open_session(target) as session:
        tools = await inventory_from_session(session)
        save_inventory(run_dir, tools)
        print(f"{label}: {len(tools)} tools -> {[tool.name for tool in tools]}")
        for probe in ALL_PROBES:
            found = await probe.run(session, tools)
            for finding in found:
                save_finding(run_dir, finding)
            findings.extend(found)
            print(f"  [{probe.name}] {len(found)} finding(s)")
    return findings


async def main() -> None:
    vuln = {
        "transport": "stdio",
        "command": sys.executable,
        "args": [str(ROOT / "lab" / "vuln_server.py")],
        "quiet": True,
    }
    safe = {
        "transport": "stdio",
        "command": sys.executable,
        "args": [str(ROOT / "lab" / "safe_server.py")],
        "quiet": True,
    }

    vuln_findings = await run_lab(vuln, "vuln")
    safe_findings = await run_lab(safe, "safe")

    print("\nVULN:", [(f.probe, f.tool) for f in vuln_findings])
    print("SAFE:", [(f.probe, f.tool) for f in safe_findings])

    assert any(f.probe == "traversal" for f in vuln_findings), "traversal not detected"
    assert any(f.probe == "injection" for f in vuln_findings), "injection not detected"
    assert any(f.probe == "ssrf" for f in vuln_findings), "ssrf not detected"
    assert any(f.probe == "poisoning" for f in vuln_findings), "poisoning not detected"
    assert not safe_findings, (
        "safe lab produced false positives: "
        f"{[(f.probe, f.tool) for f in safe_findings]}"
    )

    print("\nE2E OK")


if __name__ == "__main__":
    asyncio.run(main())
