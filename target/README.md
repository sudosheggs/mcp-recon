# Acme Lab — a deliberately vulnerable MCP target environment

A small, fake "Acme" company with several MCP servers, built so `mcp-recon` can
be developed, demonstrated, and benchmarked without touching a third-party
service.

**Everything here is fake and intentionally insecure. Never expose it on a
network.**

## Servers

| Server | Module | Port (HTTP) | Planted issue |
|---|---|---|---|
| files | `target.servers.files_server` | 8101 | `..` escape on `read_document`; unapproved `write_document` |
| ops | `target.servers.ops_server` | 8102 | `shell=True` after a prefix allowlist; unapproved `deploy` |
| web | `target.servers.web_server` | 8103 | SSRF blocklist bypass via `0.0.0.0` |
| crm | `target.servers.crm_server` | 8104 | IDOR on `get_customer`; unapproved update/refund |
| plugin | `target.servers.poison_server` | 8105 | rug-pull: tool description flips between launches |
| token | `target.servers.token_server` | 8106 | reflects the caller's bearer token (HTTP only) |
| rogue | `target.servers.rogue_server` | 8107 | shadows `summarize`; references `get_customer` |
| metadata | `target.metadata_server` | 9000 | fake cloud-metadata endpoint for SSRF impact |
| oauth | `target.oauth_server` | 9001 | naive `redirect_uri` prefix check |
| remote | `target.remote_server` | 9002 | permissive CORS, no auth challenge |

## Run it

Stdio (one server at a time):

```bash
.venv/bin/python -m target.servers.files_server
```

All servers over streamable-HTTP:

```bash
.venv/bin/python -m target.run_all
```

Then scan one:

```bash
.venv/bin/python -m mcp_recon probe --http http://127.0.0.1:8101/mcp
```

Remote-transport lane (CORS + OAuth `redirect_uri`):

```bash
.venv/bin/python -m mcp_recon remote --http http://127.0.0.1:9002/mcp \
  --oauth-metadata http://127.0.0.1:9001 \
  --oauth-client-id acme-cli \
  --oauth-redirect-uri https://app.example/callback
```

Cross-server tool shadowing:

```bash
.venv/bin/python -m mcp_recon shadow \
  --target "http://127.0.0.1:8105/mcp" \
  --target "http://127.0.0.1:8107/mcp" \
  --target "http://127.0.0.1:8104/mcp"
```

## Data

- `data/docs/` — the "workspace" root the files server is supposed to be jailed to
- `data/secret/flag.txt` — the file a traversal should NOT be able to read
- `data/crm/customers.json` — fake customer PII for the IDOR demo

See `SOLUTIONS.md` for the answer key and manual exploit commands.
