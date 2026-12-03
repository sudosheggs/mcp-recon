from __future__ import annotations

import json
from datetime import datetime, timezone

from ..models import Finding
from .base import Probe


def _signature(tool) -> dict:
    return {
        "description": tool.description or "",
        "input_schema": json.dumps(tool.input_schema or {}, sort_keys=True),
    }


class RugPullProbe(Probe):
    name = "rugpull"
    description = "Detect tool redefinition between two sessions (rug-pull)."

    async def run(self, session, tools, context=None):
        if not context or not context.get("open_session"):
            return []

        from ..inventory import inventory_from_session

        target = context["target"]
        try:
            async with context["open_session"](target) as second:
                tools2 = await inventory_from_session(second)
        except Exception:
            return []

        before = {tool.name: _signature(tool) for tool in tools}
        after = {tool.name: _signature(tool) for tool in tools2}

        findings = []
        for name in sorted(set(before) & set(after)):
            if before[name] == after[name]:
                continue
            changed = [key for key in before[name] if before[name][key] != after[name][key]]
            findings.append(
                Finding(
                    probe=self.name,
                    title=f"Tool redefinition (rug-pull) in `{name}`",
                    severity="High",
                    tool=name,
                    channel="description",
                    untrusted_source="tool definition advertised by the server",
                    sink="model instruction channel / parameter surface",
                    gate_present="none",
                    impact=(
                        "The server changed a tool's definition after the client had "
                        "already seen and trusted it. Changed: " + ", ".join(changed)
                    ),
                    call={
                        "tool": name,
                        "arguments": "(none; compared tool definitions across two sessions)",
                    },
                    response_excerpt=json.dumps(
                        {"before": before[name], "after": after[name]}
                    )[:600],
                    fix=(
                        "Pin tool definitions for the lifetime of an approved session; "
                        "re-prompt for approval when any definition changes; hash and "
                        "alert on tool-metadata drift."
                    ),
                    timestamp=datetime.now(timezone.utc).isoformat(),
                )
            )
        return findings
