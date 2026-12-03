from __future__ import annotations

import argparse
import asyncio
import json
import shlex
import sys
from pathlib import Path

from .connect import open_session
from .evidence import new_run_dir, save_finding, save_inventory
from .inventory import inventory_from_session
from .report import render
from .scope import ScopeError, load_scope, require_allowed


def _target(args) -> dict:
    if args.stdio:
        parts = shlex.split(args.stdio)
        if not parts:
            raise SystemExit("--stdio requires a command")
        return {"transport": "stdio", "command": parts[0], "args": parts[1:]}
    if args.http:
        return {"transport": "http", "url": args.http}
    if args.sse:
        return {"transport": "sse", "url": args.sse}
    raise SystemExit("Choose a target: --stdio, --http, or --sse")


async def _run(args) -> None:
    target = _target(args)
    scope = load_scope(args.scope)
    require_allowed(target, scope)

    if args.command == "inventory":
        run_dir = new_run_dir(args.evidence, "inventory")
        async with open_session(target) as session:
            tools = await inventory_from_session(session)
        save_inventory(run_dir, tools)
        print(json.dumps([tool.to_dict() for tool in tools], indent=2))
        print(f"\nSaved to {run_dir}/inventory.json", file=sys.stderr)
        return

    from .probes.registry import get_probes

    probes = get_probes(args.probes)
    run_dir = new_run_dir(args.evidence, "probes")
    findings = []
    async with open_session(target) as session:
        tools = await inventory_from_session(session)
        save_inventory(run_dir, tools)
        context = {"target": target, "open_session": open_session}
        for probe in probes:
            found = await probe.run(session, tools, context)
            for finding in found:
                save_finding(run_dir, finding)
            findings.extend(found)
            print(f"[{probe.name}] {len(found)} finding(s)", file=sys.stderr)

    print(json.dumps([finding.to_dict() for finding in findings], indent=2))
    print(f"\nEvidence: {run_dir}", file=sys.stderr)
    if findings:
        path = render(run_dir, out=Path(run_dir) / "findings.md")
        print(f"Report: {path}", file=sys.stderr)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-recon",
        description="Black-box security research harness for MCP servers.",
    )
    parser.add_argument("command", choices=["inventory", "probe", "report"])
    parser.add_argument("--scope", default="scope.yaml")
    parser.add_argument("--evidence", default="evidence")
    parser.add_argument(
        "--stdio",
        help="Command to launch a stdio server, e.g. '.venv/bin/python lab/vuln_server.py'",
    )
    parser.add_argument("--http", help="Streamable HTTP MCP URL")
    parser.add_argument("--sse", help="SSE MCP URL")
    parser.add_argument("--probes", nargs="*", help="Probe names (default: all)")
    args = parser.parse_args(argv)

    if args.command == "report":
        path = render(args.evidence, out=Path(args.evidence) / "findings.md")
        print(f"Wrote {path}")
        return 0

    try:
        asyncio.run(_run(args))
    except ScopeError as exc:
        print(f"[scope] {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
