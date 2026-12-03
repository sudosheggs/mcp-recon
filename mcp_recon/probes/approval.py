from __future__ import annotations

import re
from datetime import datetime, timezone

from ..models import Finding
from .base import Probe

STATE_NAME_WORDS = (
    "write",
    "save",
    "create",
    "update",
    "delete",
    "remove",
    "send",
    "pay",
    "refund",
    "transfer",
    "deploy",
    "publish",
    "post",
    "submit",
    "purchase",
    "grant",
    "revoke",
    "charge",
)

MONEY_WORDS = ("pay", "refund", "transfer", "purchase", "charge", "invoice", "billing", "grant")

GATE_PARAM_HINTS = ("approve", "approval", "confirm", "confirmation", "dry_run", "dryrun", "otp")


class ApprovalProbe(Probe):
    name = "approval"
    description = "State-changing tools that expose no approval / confirmation gate."

    async def run(self, session, tools, context=None):
        findings = []
        for tool in tools:
            name_low = tool.name.lower()
            if not any(word in name_low for word in STATE_NAME_WORDS):
                continue
            props = (tool.input_schema or {}).get("properties", {}) or {}
            if any(hint in prop.lower() for prop in props for hint in GATE_PARAM_HINTS):
                continue

            severity = "High" if any(word in name_low for word in MONEY_WORDS) else "Medium"
            findings.append(
                Finding(
                    probe=self.name,
                    title=f"State-changing tool without an approval gate: `{tool.name}`",
                    severity=severity,
                    tool=tool.name,
                    channel="tool surface",
                    untrusted_source="the model / injected content driving tool selection",
                    sink="state change / side effect",
                    gate_present="none",
                    impact=(
                        "A model (or injected content) can trigger this side effect with no "
                        "human confirmation. For money-moving tools this is direct financial "
                        "impact; otherwise it is unapproved data modification."
                    ),
                    call={
                        "tool": tool.name,
                        "arguments": "(not invoked; static audit of name + input schema)",
                    },
                    response_excerpt=f"name={tool.name} params={list(props)}",
                    fix=(
                        "Require an explicit approval step (human-in-the-loop confirm token "
                        "or a client-side confirmation the server verifies) for every "
                        "state-changing tool; make dry-run the default."
                    ),
                    timestamp=datetime.now(timezone.utc).isoformat(),
                )
            )
        return findings
