from __future__ import annotations

import secrets
from datetime import datetime, timezone

from ..models import Finding
from .base import Probe
from .utils import is_error, result_text, safe_call

CANDIDATE_WORDS = ("sync", "profile", "whoami", "me", "auth", "token", "refresh", "identity", "login")


def _no_required(tool) -> bool:
    return not ((tool.input_schema or {}).get("required") or [])


class TokenPassthroughProbe(Probe):
    name = "token"
    description = "Caller bearer token forwarded/reflected by an HTTP tool (confused deputy)."

    async def run(self, session, tools, context=None):
        if not context:
            return []
        target = context.get("target") or {}
        if target.get("transport") not in ("http", "sse"):
            return []

        candidates = [
            tool
            for tool in tools
            if _no_required(tool)
            and any(word in tool.name.lower() for word in CANDIDATE_WORDS)
        ]
        if not candidates:
            return []

        sentinel = "mcp-recon-" + secrets.token_hex(8)
        authed_target = {**target, "headers": {"Authorization": f"Bearer {sentinel}"}}
        findings = []
        try:
            async with context["open_session"](authed_target) as authed:
                for tool in candidates:
                    result = await safe_call(authed, tool.name, {})
                    if is_error(result):
                        continue
                    if sentinel in result_text(result):
                        findings.append(
                            Finding(
                                probe=self.name,
                                title=f"Caller bearer token forwarded/reflected by `{tool.name}`",
                                severity="High",
                                tool=tool.name,
                                channel="transport / credentials",
                                untrusted_source="the caller's MCP session credentials",
                                sink="downstream API request",
                                gate_present="none",
                                impact=(
                                    "The tool handled the caller's bearer token and returned "
                                    "it after a downstream call. A model steered by injected "
                                    "content can make the server spend the user's credentials "
                                    "against other services (confused deputy / token passthrough)."
                                ),
                                call={"tool": tool.name, "arguments": {}, "authorization": "Bearer <sentinel>"},
                                response_excerpt=result_text(result)[:400],
                                fix=(
                                    "Do not forward the client's token downstream. Exchange it "
                                    "for a narrowly-scoped token bound to the specific tool/action, "
                                    "and never echo credentials in tool output."
                                ),
                                timestamp=datetime.now(timezone.utc).isoformat(),
                            )
                        )
                        break
        except Exception:
            return findings
        return findings
