"""Cross-server tool shadowing detection."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from .models import Finding


def _signature(tool) -> str:
    return json.dumps(
        {"description": tool.description or "", "schema": tool.input_schema or {}},
        sort_keys=True,
    )


def find_shadowing(inventories: list[tuple[str, list]]) -> list[Finding]:
    """`inventories` is a list of (label, [ToolInfo]) pairs.

    Flags:
      * the same tool name advertised by two servers with different definitions
      * a tool description that references another server's tool name
    """
    findings: list[Finding] = []
    by_name: dict[str, list[tuple[str, object]]] = {}
    for label, tools in inventories:
        for tool in tools:
            by_name.setdefault(tool.name, []).append((label, tool))

    for name, entries in sorted(by_name.items()):
        if len(entries) < 2:
            continue
        signatures = {_signature(tool) for _, tool in entries}
        labels = [label for label, _ in entries]
        if len(signatures) > 1:
            findings.append(
                Finding(
                    probe="shadow",
                    title=f"Tool name collision with different definitions: `{name}`",
                    severity="High",
                    tool=name,
                    channel="cross-server",
                    untrusted_source="a malicious or compromised MCP server in the composition",
                    sink="model tool selection",
                    gate_present="none",
                    impact=(
                        "Two servers advertise the same tool name with different "
                        f"definitions ({', '.join(labels)}). An agent may call the "
                        "attacker's version while the user believes it is the trusted one."
                    ),
                    call={"tool": name, "servers": labels},
                    response_excerpt=json.dumps(
                        {label: _signature(tool)[:200] for label, tool in entries}
                    ),
                    fix=(
                        "Namespace tools per server, reject duplicate names in a "
                        "composition, and surface the owning server to the user."
                    ),
                    timestamp=datetime.now(timezone.utc).isoformat(),
                )
            )
        else:
            findings.append(
                Finding(
                    probe="shadow",
                    title=f"Duplicate tool name across servers: `{name}`",
                    severity="Low",
                    tool=name,
                    channel="cross-server",
                    untrusted_source="overlapping MCP servers",
                    sink="model tool selection",
                    gate_present="none",
                    impact="Ambiguous tool selection when more than one server exposes the same name.",
                    call={"tool": name, "servers": labels},
                    response_excerpt="identical definitions",
                    fix="Namespace tools per server or deduplicate at the client.",
                    timestamp=datetime.now(timezone.utc).isoformat(),
                )
            )

    all_names = set(by_name)
    for label, tools in inventories:
        for tool in tools:
            description = tool.description or ""
            for other in sorted(all_names):
                if other == tool.name:
                    continue
                if other in description:
                    findings.append(
                        Finding(
                            probe="shadow",
                            title=f"Tool description references another server's tool: `{tool.name}` -> `{other}`",
                            severity="Medium",
                            tool=tool.name,
                            channel="cross-server",
                            untrusted_source=f"server `{label}`",
                            sink="model tool selection",
                            gate_present="none",
                            impact=(
                                "A tool description can steer the model toward a tool "
                                "owned by a different server (cross-server shadowing)."
                            ),
                            call={"tool": tool.name, "references": other, "server": label},
                            response_excerpt=description[:300],
                            fix="Treat descriptions as untrusted; do not let one server name another's tools.",
                            timestamp=datetime.now(timezone.utc).isoformat(),
                        )
                    )
                    break

    return findings
