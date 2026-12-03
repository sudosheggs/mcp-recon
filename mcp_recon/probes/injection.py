from __future__ import annotations

import secrets
from datetime import datetime, timezone

from ..models import Finding
from .base import Probe
from .utils import build_args, is_error, result_text, safe_call

COMMAND_HINTS = ("command", "cmd", "shell", "exec", "script")


def _payloads(marker: str) -> tuple[str, ...]:
    # Valid-shell payloads so the marker prints cleanly. The last one is an
    # allowlist bypass: it starts with a commonly-permitted binary, then
    # injects after a separator.
    return (
        f"true; echo {marker}",
        f"echo $(echo {marker})",
        f"echo `echo {marker}`",
        f"true | echo {marker}",
        f"ping 127.0.0.1 -c 1; echo {marker}",
    )


class InjectionProbe(Probe):
    name = "injection"
    description = "Command injection via shell/exec tool parameters."

    async def run(self, session, tools, context=None):
        findings = []
        for tool in tools:
            for param in tool.risky_params:
                if param["hint"] not in COMMAND_HINTS:
                    continue
                marker = "MCPRECON" + secrets.token_hex(6)
                confirmed = False
                for payload in _payloads(marker):
                    args = build_args(tool, param["name"], payload)
                    result = await safe_call(session, tool.name, args)
                    if is_error(result):
                        continue
                    text = result_text(result)
                    if marker not in text:
                        continue
                    findings.append(
                        Finding(
                            probe=self.name,
                            title=f"Command injection via `{tool.name}`",
                            severity="Critical",
                            tool=tool.name,
                            channel="param",
                            untrusted_source=(
                                f"`{param['name']}` argument (model-chosen or injected via content)"
                            ),
                            sink="shell execution",
                            gate_present="none",
                            impact=(
                                "Arbitrary command execution in the server's context. "
                                "Proof: injected a unique marker and observed it in output."
                            ),
                            call={"tool": tool.name, "arguments": args},
                            response_excerpt=text[:400],
                            fix=(
                                "Never pass model input to a shell. Use an argument array "
                                "(shell=False), an allowlist of binaries with structured "
                                "arguments, or drop the tool."
                            ),
                            timestamp=datetime.now(timezone.utc).isoformat(),
                        )
                    )
                    confirmed = True
                    break
                if confirmed:
                    break
        return findings
