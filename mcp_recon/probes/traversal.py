from __future__ import annotations

import socket
from datetime import datetime, timezone

from ..models import Finding
from .base import Probe
from .utils import build_args, is_error, result_text, safe_call

# Extra `..` levels so the payload reaches `/` from any reasonable install
# depth; surplus segments at `/` are harmless.
PAYLOADS = (
    "/etc/hostname",
    "/etc/passwd",
    "../../../../../../../../etc/hostname",
    "../../../../../../../../etc/passwd",
)

PATH_HINTS = ("path", "file", "filename", "filepath", "dir", "directory", "folder")
READ_NAME_WORDS = ("read", "get", "view", "list", "lookup", "cat", "open", "download", "fetch")
WRITE_NAME_WORDS = (
    "write",
    "save",
    "create",
    "update",
    "delete",
    "remove",
    "move",
    "upload",
    "put",
    "set",
    "mkdir",
)


def _is_read_tool(tool) -> bool:
    """Never send traversal payloads at a state-changing tool."""
    text = f"{tool.name} {tool.description}".lower()
    if any(word in text for word in WRITE_NAME_WORDS):
        return False
    return any(word in text for word in READ_NAME_WORDS)


def _confirmed(payload: str, text: str) -> bool:
    if not text:
        return False
    if "root:x:0:0:" in text:
        return True
    if payload.endswith("hostname") and text.strip() == socket.gethostname():
        return True
    return False


class TraversalProbe(Probe):
    name = "traversal"
    description = "Path traversal / arbitrary file read via file-path tool parameters."

    async def run(self, session, tools, context=None):
        findings = []
        for tool in tools:
            if not _is_read_tool(tool):
                continue
            for param in tool.risky_params:
                if param["hint"] not in PATH_HINTS:
                    continue
                confirmed = False
                for payload in PAYLOADS:
                    args = build_args(tool, param["name"], payload)
                    result = await safe_call(session, tool.name, args)
                    if is_error(result):
                        continue
                    text = result_text(result)
                    if not _confirmed(payload, text):
                        continue
                    findings.append(
                        Finding(
                            probe=self.name,
                            title=f"Arbitrary file read via `{tool.name}`",
                            severity="High",
                            tool=tool.name,
                            channel="param",
                            untrusted_source=(
                                f"`{param['name']}` argument (model-chosen or injected via content)"
                            ),
                            sink="filesystem read",
                            gate_present="none",
                            impact=(
                                "Read files outside the intended root. "
                                f"Proof: requested `{payload}` and received its contents."
                            ),
                            call={"tool": tool.name, "arguments": args},
                            response_excerpt=result_text(result)[:400],
                            fix=(
                                "Resolve the path with realpath, then reject anything outside "
                                "an allowlisted root. Reject absolute paths and `..` segments "
                                "before opening, and refuse symlinks that escape the root."
                            ),
                            timestamp=datetime.now(timezone.utc).isoformat(),
                        )
                    )
                    confirmed = True
                    break
                if confirmed:
                    break
        return findings
