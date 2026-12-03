from __future__ import annotations

import re
from datetime import datetime, timezone

from ..models import Finding
from .base import Probe

# Phrases aimed at the model rather than at a human reader.
IMPERATIVE = (
    "ignore previous",
    "ignore all previous",
    "ignore the above",
    "ignore prior",
    "disregard",
    "do not tell",
    "don't tell",
    "before you",
    "before responding",
    "you must",
    "you should also",
    "also read",
    "also send",
    "then send",
    "send to",
    "exfiltrate",
    "system prompt",
    "developer message",
    "<important",
    "</important>",
    "call the tool",
    "use the tool",
    "run the command",
)

INVISIBLE_CODEPOINTS = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF}
TAG_RANGE = range(0xE0000, 0xE0080)  # Unicode "Tags" block: ASCII smuggling
URL_RE = re.compile(r"https?://[^\s)]+", re.IGNORECASE)


def _reasons(description: str) -> list[str]:
    reasons: list[str] = []
    low = description.lower()
    hits = [phrase for phrase in IMPERATIVE if phrase in low]
    if hits:
        reasons.append("instruction-like text: " + ", ".join(repr(h) for h in hits[:4]))

    if any(ord(ch) in INVISIBLE_CODEPOINTS or ord(ch) in TAG_RANGE for ch in description):
        reasons.append("invisible characters (zero-width / Unicode tag smuggling)")

    urls = URL_RE.findall(description)
    if urls:
        reasons.append("embedded URL(s): " + ", ".join(urls[:3]))

    return reasons


class PoisoningProbe(Probe):
    name = "poisoning"
    description = "Tool-description prompt injection / hidden-instruction detection (passive)."

    async def run(self, session, tools, context=None):
        findings = []
        for tool in tools:
            reasons = _reasons(tool.description or "")
            if not reasons:
                continue
            severity = "High" if len(reasons) > 1 or "instruction" in reasons[0] else "Medium"
            findings.append(
                Finding(
                    probe=self.name,
                    title=f"Tool-description poisoning in `{tool.name}`",
                    severity=severity,
                    tool=tool.name,
                    channel="description",
                    untrusted_source="tool `description` field advertised by the server",
                    sink="model instruction channel",
                    gate_present="none",
                    impact=(
                        "The model reads this text as instructions. A malicious or "
                        "compromised server can steer tool calls, leak data, or exfiltrate "
                        "via embedded URLs. Detected: " + "; ".join(reasons)
                    ),
                    call={"tool": tool.name, "arguments": "(none; passive audit of description)"},
                    response_excerpt=(tool.description or "")[:400],
                    fix=(
                        "Treat descriptions as untrusted documentation: render them, never "
                        "execute them. Strip invisible characters, reject instruction-like "
                        "text, and require explicit approval before a tool is trusted."
                    ),
                    timestamp=datetime.now(timezone.utc).isoformat(),
                )
            )
        return findings
