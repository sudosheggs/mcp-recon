from __future__ import annotations

import http.server
import secrets
import threading
from datetime import datetime, timezone

from ..models import Finding
from .base import Probe
from .utils import build_args, result_text, safe_call

URL_HINTS = ("url", "uri", "endpoint", "host", "hostname", "target")


class _CanaryHandler(http.server.BaseHTTPRequestHandler):
    hits: list[dict] = []

    def do_GET(self):  # noqa: N802 - http.server API
        _CanaryHandler.hits.append({"path": self.path, "headers": dict(self.headers)})
        body = b"mcp-recon-canary"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # silence the default noisy logger
        pass


class Canary:
    """Tiny localhost HTTP server used to confirm in-band SSRF."""

    def __init__(self):
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _CanaryHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        _CanaryHandler.hits = []
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        return False


class SSRFProbe(Probe):
    name = "ssrf"
    description = "Server-side request forgery via URL/fetch tool params (localhost canary)."

    async def run(self, session, tools):
        findings = []
        for tool in tools:
            for param in tool.risky_params:
                if param["hint"] not in URL_HINTS:
                    continue
                with Canary() as canary:
                    marker = "mcp-recon-" + secrets.token_hex(4)
                    target_url = f"http://127.0.0.1:{canary.port}/{marker}"
                    args = build_args(tool, param["name"], target_url)
                    result = await safe_call(session, tool.name, args)
                    hit = any(marker in entry["path"] for entry in _CanaryHandler.hits)
                    if not hit:
                        continue
                    findings.append(
                        Finding(
                            probe=self.name,
                            title=f"SSRF via `{tool.name}`",
                            severity="High",
                            tool=tool.name,
                            channel="param",
                            untrusted_source=(
                                f"`{param['name']}` argument (model-chosen or injected via content)"
                            ),
                            sink="server-side HTTP request",
                            gate_present="none",
                            impact=(
                                "Server requested an attacker-chosen URL. Confirmed: the "
                                "localhost canary received the request. In production this "
                                "reaches cloud metadata / internal services."
                            ),
                            call={"tool": tool.name, "arguments": args},
                            response_excerpt=result_text(result)[:400],
                            fix=(
                                "Enforce a scheme + host allowlist, resolve DNS and block "
                                "private/link-local ranges, and disable redirects to internal hosts."
                            ),
                            timestamp=datetime.now(timezone.utc).isoformat(),
                        )
                    )
                    break
        return findings
