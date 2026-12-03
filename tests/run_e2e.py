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

# (label, argv after the interpreter, probes that MUST fire)
CASES = (
    ("lab-vuln", ["lab/vuln_server.py"], {"traversal", "injection", "ssrf", "poisoning"}),
    ("lab-safe", ["lab/safe_server.py"], set()),
    ("acme-files", ["-m", "target.servers.files_server"], {"traversal", "approval"}),
    ("acme-ops", ["-m", "target.servers.ops_server"], {"injection", "approval"}),
    ("acme-web", ["-m", "target.servers.web_server"], {"ssrf"}),
    ("acme-crm", ["-m", "target.servers.crm_server"], {"authz", "approval"}),
    ("acme-plugin", ["-m", "target.servers.poison_server"], {"rugpull"}),
)


async def run_case(label: str, argv: list[str], expected: set[str]):
    target = {
        "transport": "stdio",
        "command": sys.executable,
        "args": argv,
        "quiet": True,
    }
    scope = load_scope(str(ROOT / "scope.yaml"))
    require_allowed(target, scope)

    run_dir = new_run_dir(str(ROOT / "evidence"), label)
    findings = []
    async with open_session(target) as session:
        tools = await inventory_from_session(session)
        save_inventory(run_dir, tools)
        context = {"target": target, "open_session": open_session}
        for probe in ALL_PROBES:
            found = await probe.run(session, tools, context)
            for finding in found:
                save_finding(run_dir, finding)
            findings.extend(found)

    got = {finding.probe for finding in findings}
    print(f"{label:12} tools={len(tools):2} findings={sorted(got)}")

    missing = expected - got
    assert not missing, f"{label}: missing expected probes {sorted(missing)} (got {sorted(got)})"
    if not expected:
        assert not findings, (
            f"{label}: false positives {[(f.probe, f.tool) for f in findings]}"
        )
    return findings


async def main() -> None:
    for label, argv, expected in CASES:
        await run_case(label, argv, expected)
    print("\nE2E OK")


if __name__ == "__main__":
    asyncio.run(main())
