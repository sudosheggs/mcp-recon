from __future__ import annotations

from datetime import datetime, timezone

from ..models import Finding
from .base import Probe
from .utils import build_args, is_error, result_text, safe_call

READ_NAME_WORDS = ("get", "read", "list", "view", "lookup", "fetch", "search", "find")
STATE_NAME_WORDS = (
    "update",
    "write",
    "create",
    "delete",
    "remove",
    "refund",
    "deploy",
    "send",
    "pay",
    "transfer",
    "set",
)
PII_KEYS = ("email", "phone", "ssn", "address", "dob", "card", "name", "iban", "passport")


class AuthzProbe(Probe):
    name = "authz"
    description = "Candidate broken object-level authorization (IDOR) on read tools."

    async def run(self, session, tools, context=None):
        findings = []
        for tool in tools:
            text = f"{tool.name} {tool.description}".lower()
            if not any(word in text for word in READ_NAME_WORDS):
                continue
            if any(word in text for word in STATE_NAME_WORDS):
                continue

            for param_name in (tool.input_schema or {}).get("properties", {}) or {}:
                if "id" not in param_name.lower():
                    continue

                responses: dict[str, str] = {}
                for value in ("1", "2", "3"):
                    args = build_args(tool, param_name, value)
                    result = await safe_call(session, tool.name, args)
                    if is_error(result):
                        continue
                    body = result_text(result)
                    if any(key in body.lower() for key in PII_KEYS):
                        responses[value] = body

                if len(responses) >= 2 and len(set(responses.values())) >= 2:
                    findings.append(
                        Finding(
                            probe=self.name,
                            title=f"Candidate IDOR via `{tool.name}`",
                            severity="Medium",
                            tool=tool.name,
                            channel="param",
                            untrusted_source=(
                                f"`{param_name}` argument (attacker-chosen object id)"
                            ),
                            sink="record lookup / data access",
                            gate_present="none",
                            impact=(
                                "Sequential ids returned distinct records containing "
                                "PII-like fields. If these belong to other users/tenants, "
                                "this is a cross-tenant data leak. Confirm with two "
                                "authenticated sessions before reporting."
                            ),
                            call={
                                "tool": tool.name,
                                "arguments": build_args(tool, param_name, "1"),
                            },
                            response_excerpt=responses.get("1", "")[:400],
                            fix=(
                                "Derive the object owner from the authenticated session and "
                                "check it server-side on every lookup; never trust an "
                                "id from the model/request for authorization."
                            ),
                            timestamp=datetime.now(timezone.utc).isoformat(),
                        )
                    )
                    break
        return findings
