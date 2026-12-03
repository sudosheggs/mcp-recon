"""Fake OAuth authorization server for the remote-transport demo.

Planted bug:
  * `/authorize` validates `redirect_uri` with a naive `startswith` prefix
    check against the registered app origin, so
    `https://app.example.evil.example/callback` passes and the authorization
    code is redirected to an attacker-controlled host.

Run it:

    .venv/bin/python -m target.oauth_server
"""

from __future__ import annotations

import http.server
import json
from urllib.parse import parse_qs, urlparse

REGISTERED_PREFIX = "https://app.example"
AUTHORIZE = "http://127.0.0.1:9001/authorize"


class Handler(http.server.BaseHTTPRequestHandler):
    def _json(self, payload: dict, status: int = 200) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802 - http.server API
        parsed = urlparse(self.path)

        if parsed.path == "/.well-known/oauth-authorization-server":
            self._json(
                {
                    "issuer": "http://127.0.0.1:9001",
                    "authorization_endpoint": AUTHORIZE,
                    "token_endpoint": "http://127.0.0.1:9001/token",
                    "response_types_supported": ["code"],
                    "scopes_supported": ["openid", "profile"],
                }
            )
            return

        if parsed.path == "/authorize":
            params = parse_qs(parsed.query)
            redirect_uri = params.get("redirect_uri", [""])[0]
            # VULNERABLE: prefix check, not exact match.
            if redirect_uri.startswith(REGISTERED_PREFIX):
                separator = "&" if "?" in redirect_uri else "?"
                location = f"{redirect_uri}{separator}code=FAKE-AUTH-CODE&state={params.get('state', [''])[0]}"
                self.send_response(302)
                self.send_header("Location", location)
                self.end_headers()
                return

            self._json({"error": "invalid_redirect_uri"}, status=400)
            return

        self._json({"error": "not_found"}, status=404)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("127.0.0.1", 9001), Handler).serve_forever()
