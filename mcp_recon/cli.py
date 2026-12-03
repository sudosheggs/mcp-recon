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


def _spec_to_target(spec: str) -> dict:
    """Turn a --target value into a target dict.

    `http(s)://...` means a remote endpoint; anything else is a stdio command.
    """
    if spec.startswith(("http://", "https://")):
        return {"transport": "http", "url": spec}
    parts = shlex.split(spec)
    if not parts:
        raise SystemExit("empty --target")
    return {"transport": "stdio", "command": parts[0], "args": parts[1:]}


def _maybe_sarif(args, findings, run_dir) -> None:
    if not args.sarif:
        return
    from .sarif import to_sarif

    payload = to_sarif([finding.to_dict() for finding in findings])
    Path(args.sarif).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"SARIF: {args.sarif}", file=sys.stderr)


async def _run_probe(args) -> None:
    target = _target(args)
    scope = load_scope(args.scope)
    require_allowed(target, scope)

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
    _maybe_sarif(args, findings, run_dir)


async def _run_remote(args) -> None:
    from .remote import check_oauth, check_transport

    if not args.http:
        raise SystemExit("remote requires --http <MCP endpoint URL>")

    scope = load_scope(args.scope)
    target = {"transport": "http", "url": args.http}
    require_allowed(target, scope)

    run_dir = new_run_dir(args.evidence, "remote")
    findings = list(check_transport(args.http, origin=args.origin))

    if args.oauth_metadata:
        metadata_target = {"transport": "http", "url": args.oauth_metadata}
        require_allowed(metadata_target, scope)
        if not (args.oauth_client_id and args.oauth_redirect_uri):
            raise SystemExit(
                "--oauth-metadata also needs --oauth-client-id and --oauth-redirect-uri"
            )
        findings.extend(
            check_oauth(
                args.oauth_metadata, args.oauth_client_id, args.oauth_redirect_uri
            )
        )

    for finding in findings:
        save_finding(run_dir, finding)
    print(json.dumps([finding.to_dict() for finding in findings], indent=2))
    print(f"\nEvidence: {run_dir}", file=sys.stderr)
    if findings:
        print(f"Report: {render(run_dir, out=Path(run_dir) / 'findings.md')}", file=sys.stderr)
    _maybe_sarif(args, findings, run_dir)


async def _run_shadow(args) -> None:
    from .shadow import find_shadowing

    specs = args.target or []
    if len(specs) < 2:
        raise SystemExit("shadow needs at least two --target values")

    scope = load_scope(args.scope)
    inventories = []
    for spec in specs:
        target = _spec_to_target(spec)
        require_allowed(target, scope)
        async with open_session(target) as session:
            tools = await inventory_from_session(session)
        inventories.append((spec, tools))

    findings = find_shadowing(inventories)
    run_dir = new_run_dir(args.evidence, "shadow")
    save_inventory(run_dir, [tool for _, tools in inventories for tool in tools])
    for finding in findings:
        save_finding(run_dir, finding)
    print(json.dumps([finding.to_dict() for finding in findings], indent=2))
    print(f"\nEvidence: {run_dir}", file=sys.stderr)
    if findings:
        print(f"Report: {render(run_dir, out=Path(run_dir) / 'findings.md')}", file=sys.stderr)
    _maybe_sarif(args, findings, run_dir)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-recon",
        description="Black-box security research harness for MCP servers.",
    )
    parser.add_argument(
        "command", choices=["inventory", "probe", "report", "remote", "shadow"]
    )
    parser.add_argument("--scope", default="scope.yaml")
    parser.add_argument("--evidence", default="evidence")
    parser.add_argument(
        "--stdio",
        help="Command to launch a stdio server, e.g. '.venv/bin/python lab/vuln_server.py'",
    )
    parser.add_argument("--http", help="Streamable HTTP MCP URL")
    parser.add_argument("--sse", help="SSE MCP URL")
    parser.add_argument("--probes", nargs="*", help="Probe names (default: all)")
    parser.add_argument("--sarif", help="Write findings as SARIF 2.1.0 to this path")
    # cross-server shadowing
    parser.add_argument(
        "--target",
        action="append",
        help="Repeatable target for `shadow`: an http(s) URL or a stdio command",
    )
    # remote transport / OAuth
    parser.add_argument(
        "--origin",
        default="https://evil.example",
        help="Origin to test for CORS reflection (default: https://evil.example)",
    )
    parser.add_argument("--oauth-metadata", help="OAuth AS base URL or metadata URL")
    parser.add_argument("--oauth-client-id", help="OAuth client_id for redirect_uri tests")
    parser.add_argument(
        "--oauth-redirect-uri", help="Registered redirect_uri to attempt to bypass"
    )
    args = parser.parse_args(argv)

    if args.command == "report":
        path = render(args.evidence, out=Path(args.evidence) / "findings.md")
        print(f"Wrote {path}")
        return 0

    try:
        if args.command == "inventory":
            asyncio.run(_run_inventory(args))
        elif args.command == "probe":
            asyncio.run(_run_probe(args))
        elif args.command == "remote":
            asyncio.run(_run_remote(args))
        elif args.command == "shadow":
            asyncio.run(_run_shadow(args))
    except ScopeError as exc:
        print(f"[scope] {exc}", file=sys.stderr)
        return 2
    return 0


async def _run_inventory(args) -> None:
    target = _target(args)
    scope = load_scope(args.scope)
    require_allowed(target, scope)
    run_dir = new_run_dir(args.evidence, "inventory")
    async with open_session(target) as session:
        tools = await inventory_from_session(session)
    save_inventory(run_dir, tools)
    print(json.dumps([tool.to_dict() for tool in tools], indent=2))
    print(f"\nSaved to {run_dir}/inventory.json", file=sys.stderr)


if __name__ == "__main__":
    raise SystemExit(main())
