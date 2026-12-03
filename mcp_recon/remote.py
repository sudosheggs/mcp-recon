"""Remote-transport checks: CORS / cleartext / auth challenge and OAuth redirect_uri."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlencode, urlparse

from .models import Finding

LOOPBACK = {"127.0.0.1", "localhost", "::1", "0.0.0.0"}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def http_request(url: str, method: str = "GET", headers: dict | None = None, data: bytes | None = None, timeout: int = 8):
    request = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, {k.lower(): v for k, v in response.headers.items()}, response.read(8192)
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read(8192)
    except Exception as exc:  # network error / DNS / TLS
        return None, {}, str(exc).encode()


def _finding(**kwargs) -> Finding:
    kwargs.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
    return Finding(**kwargs)


def _init_body() -> bytes:
    return json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "mcp-recon", "version": "0.1.0"},
            },
        }
    ).encode()


def check_transport(url: str, origin: str = "https://evil.example") -> list[Finding]:
    """Check an HTTP MCP endpoint for CORS, cleartext, and missing auth challenge."""
    findings: list[Finding] = []
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()

    if parsed.scheme == "http" and host not in LOOPBACK:
        findings.append(
            _finding(
                probe="transport",
                title="MCP endpoint served over cleartext HTTP",
                severity="Medium",
                tool="(transport)",
                channel="network",
                untrusted_source="network attacker on the path",
                sink="MCP session traffic",
                gate_present="none",
                impact="Tool calls and any bearer tokens travel unencrypted.",
                call={"url": url},
                response_excerpt=f"scheme={parsed.scheme}",
                fix="Serve MCP over HTTPS and redirect cleartext to TLS.",
            )
        )

    preflight_headers = {
        "Origin": origin,
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "authorization,content-type",
    }
    post_headers = {
        "Origin": origin,
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    _, pre_headers, _ = http_request(url, "OPTIONS", preflight_headers)
    post_status, post_headers, _ = http_request(url, "POST", post_headers, _init_body())

    acao = pre_headers.get("access-control-allow-origin") or post_headers.get("access-control-allow-origin")
    acac = (
        pre_headers.get("access-control-allow-credentials")
        or post_headers.get("access-control-allow-credentials")
        or ""
    ).lower()

    if acao and (acao == "*" or origin in acao):
        severity = "High" if acac == "true" else "Medium"
        findings.append(
            _finding(
                probe="transport",
                title="Permissive CORS on the MCP endpoint",
                severity=severity,
                tool="(transport)",
                channel="network",
                untrusted_source=f"browser page at {origin}",
                sink="cross-origin MCP session",
                gate_present="none",
                impact=(
                    "A malicious web page can drive the MCP endpoint from the "
                    "victim's browser (DNS-rebinding / cross-origin tool calls)."
                    + (" Credentials are explicitly allowed." if acac == "true" else "")
                ),
                call={"url": url, "origin": origin, "method": "OPTIONS/POST"},
                response_excerpt=json.dumps(
                    {
                        "access-control-allow-origin": acao,
                        "access-control-allow-credentials": acac,
                    }
                ),
                fix=(
                    "Do not reflect arbitrary origins. Allow only trusted first-party "
                    "origins, never pair `*` with credentials, and validate Host."
                ),
            )
        )

    challenged = bool(pre_headers.get("www-authenticate") or post_headers.get("www-authenticate"))
    if post_status == 200 and not challenged and host not in LOOPBACK:
        findings.append(
            _finding(
                probe="transport",
                title="MCP endpoint answered without an auth challenge",
                severity="Medium",
                tool="(transport)",
                channel="network",
                untrusted_source="any unauthenticated network client",
                sink="MCP tool surface",
                gate_present="none",
                impact="The endpoint initialized a session with no credential and no challenge.",
                call={"url": url, "method": "POST initialize"},
                response_excerpt=f"status={post_status}",
                fix="Require authentication (e.g. OAuth bearer) and return 401 + WWW-Authenticate.",
            )
        )

    return findings


def _load_metadata(metadata_url: str) -> dict | None:
    candidates = []
    if ".well-known" in metadata_url:
        candidates.append(metadata_url)
    else:
        base = metadata_url.rstrip("/")
        candidates += [
            base + "/.well-known/oauth-authorization-server",
            base + "/.well-known/openid-configuration",
        ]
    for candidate in candidates:
        status, _, body = http_request(candidate)
        if status == 200:
            try:
                return json.loads(body)
            except Exception:
                continue
    return None


def _redirect_variants(redirect_uri: str) -> list[str]:
    parsed = urlparse(redirect_uri)
    host = parsed.hostname or "app.example"
    scheme = parsed.scheme or "https"
    path = parsed.path or "/"
    variants = [
        f"{scheme}://{host}.evil.example{path}",
        f"{scheme}://{host}@evil.example{path}",
        f"https://evil.example{path}",
        f"{scheme}://{host}{path}/../../evil",
        f"{scheme}://{host}:{parsed.port or 443}.evil.example{path}",
    ]
    seen = set()
    out = []
    for variant in variants:
        if variant != redirect_uri and variant not in seen:
            seen.add(variant)
            out.append(variant)
    return out


def check_oauth(metadata_url: str, client_id: str, redirect_uri: str) -> list[Finding]:
    """Discover an OAuth AS via metadata and test redirect_uri validation bypasses."""
    findings: list[Finding] = []
    metadata = _load_metadata(metadata_url)
    if not metadata:
        return findings
    endpoint = metadata.get("authorization_endpoint")
    if not endpoint:
        return findings

    for variant in _redirect_variants(redirect_uri):
        params = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": variant,
            "state": "mcp-recon",
            "scope": "openid",
        }
        separator = "&" if "?" in endpoint else "?"
        authorize_url = endpoint + separator + urlencode(params)
        status, headers, _ = http_request(authorize_url, "GET")
        location = headers.get("location", "")
        if status in (301, 302, 303, 307, 308) and "evil.example" in location:
            findings.append(
                _finding(
                    probe="oauth",
                    title="OAuth redirect_uri validation bypass",
                    severity="High",
                    tool="(oauth)",
                    channel="network",
                    untrusted_source="attacker-crafted authorization request",
                    sink="OAuth authorization code",
                    gate_present="redirect_uri validation",
                    impact=(
                        "The authorization server redirected to an attacker-controlled "
                        "host, leaking the authorization code. This enables account "
                        "takeover of users who approve the malicious link."
                    ),
                    call={
                        "authorization_endpoint": endpoint,
                        "client_id": client_id,
                        "redirect_uri": variant,
                    },
                    response_excerpt=f"status={status} location={location}",
                    fix=(
                        "Require exact-match redirect_uri against a registered value. "
                        "Do not use prefix/substring checks; reject userinfo and path tricks."
                    ),
                )
            )
            break

    return findings
