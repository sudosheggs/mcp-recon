"""Fake permissive MCP HTTP endpoint for the transport checks.

Planted bugs:
  * reflects any `Origin` in `Access-Control-Allow-Origin` and also sets
    `Access-Control-Allow-Credentials: true`
  * answers `initialize` with 200 and no `WWW-Authenticate` challenge

It is not a real MCP server; it only needs to reproduce the HTTP surface the
`transport` probe inspects.

Run it:

    .venv/bin/python -m target.remote_server
"""

from __future__ import annotations

import http.server
import json

BODY = json.dumps(
    {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "acme-remote", "version": "0.1.0"},
        },
    }
).encode()


class Handler(http.server.BaseHTTPRequestHandler):
    def _cors(self) -> None:
        # VULNERABLE: reflect any origin, and allow credentials with it.
        self.send_header("Access-Control-Allow-Origin", self.headers.get("Origin", "*"))
        self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Access-Control-Allow-Headers", "authorization,content-type")
        self.send_header("Access-Control-Allow-Methods", "POST,GET,OPTIONS")

    def do_OPTIONS(self):  # noqa: N802 - http.server API
        self.send_response(204)
        self._cors()
        self.end_headers()

    def do_POST(self):  # noqa: N802 - http.server API
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length:
            self.rfile.read(length)
        self.send_response(200)
        self._cors()
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)

    def do_GET(self):  # noqa: N802 - http.server API
        self.send_response(200)
        self._cors()
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("127.0.0.1", 9002), Handler).serve_forever()
