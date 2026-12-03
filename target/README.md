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
| metadata | `target.metadata_server` | 9000 | fake cloud-metadata endpoint for SSRF impact |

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

## Data

- `data/docs/` — the "workspace" root the files server is supposed to be jailed to
- `data/secret/flag.txt` — the file a traversal should NOT be able to read
- `data/crm/customers.json` — fake customer PII for the IDOR demo

See `SOLUTIONS.md` for the answer key and manual exploit commands.
