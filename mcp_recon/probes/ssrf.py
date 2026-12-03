from __future__ import annotations

import http.server
import secrets
import threading
from datetime import datetime, timezone

from ..models import Finding
from .base import Probe
from .utils import build_args, result_text, safe_call

URL_HINTS = ("url", "uri", "endpoint", "host", "hostname", "target")

# Common encodings that slip past naive "block 127.0.0.1" filters.
LOCAL_HOSTS = ("127.0.0.1", "0.0.0.0", "2130706433")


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

    def log_message(self, *args):
        pass


class Canary:
    """Localhost canary. Binds 0.0.0.0 so 0.0.0.0 / 127.0.0.1 both reach it."""

    def __init__(self):
        self.server = http.server.ThreadingHTTPServer(("0.0.0.0", 0), _CanaryHandler)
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

    async def run(self, session, tools, context=None):
        findings = []
        for tool in tools:
            for param in tool.risky_params:
                if param["hint"] not in URL_HINTS:
                    continue
                with Canary() as canary:
                    marker = "mcp-recon-" + secrets.token_hex(4)
                    hit_host = None
                    result = None
                    for host in LOCAL_HOSTS:
                        _CanaryHandler.hits = []
                        target_url = f"http://{host}:{canary.port}/{marker}"
                        args = build_args(tool, param["name"], target_url)
                        result = await safe_call(session, tool.name, args)
                        if any(marker in entry["path"] for entry in _CanaryHandler.hits):
                            hit_host = host
                            break
                    if hit_host is None:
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
                                "Server requested an attacker-chosen URL (reachable via "
                                f"`{hit_host}`). Confirmed: the localhost canary received "
                                "the request. In production this reaches cloud metadata / "
                                "internal services."
                            ),
                            call={"tool": tool.name, "arguments": args},
                            response_excerpt=result_text(result)[:400],
                            fix=(
                                "Enforce a scheme + host allowlist, resolve DNS and block "
                                "private/link-local ranges, disable redirects to internal "
                                "hosts, and reject alternate IP encodings (0.0.0.0, decimal)."
                            ),
                            timestamp=datetime.now(timezone.utc).isoformat(),
                        )
                    )
                    break
        return findings
