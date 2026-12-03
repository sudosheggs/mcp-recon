"""Fake cloud metadata service for demonstrating SSRF impact.

Run separately (or via `target/run_all.py`). The Acme web server's SSRF filter
blocks the literal 127.0.0.1 but not `0.0.0.0`, so:

    fetch_page("http://0.0.0.0:9000/latest/meta-data/iam/security-credentials/")

returns fake IAM credentials instead of being blocked.
"""

from __future__ import annotations

import http.server
import json


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - http.server API
        if "security-credentials" in self.path:
            body = json.dumps(
                {
                    "Code": "Success",
                    "AccessKeyId": "ASIAFAKELABEXAMPLE",
                    "SecretAccessKey": "fake-secret-lab-only",
                    "Token": "fake-session-token-lab-only",
                    "Expiration": "2099-01-01T00:00:00Z",
                }
            ).encode()
        else:
            body = b"acme-metadata"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("127.0.0.1", 9000), Handler).serve_forever()
