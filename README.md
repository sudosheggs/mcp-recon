# mcp-recon

![Your AI Assistant Can Read /etc/passwd](docs/header-1.png)

Black-box security research harness for **MCP (Model Context Protocol)** servers.

`mcp-recon` connects to an MCP server, inventories its tools, infers which
parameters reach dangerous sinks, and runs **non-destructive** probes that
confirm real bugs with a concrete call. It also ships a realistic vulnerable
target environment ("Acme lab") so the whole thing is reproducible without
touching a third-party service.

Author: [sudosheggs](https://github.com/sudosheggs) · License: MIT

Article: **[Your AI Assistant Can Read /etc/passwd](docs/medium-writeup.md)** · [paste-ready HTML](docs/medium-writeup.html) · [square crop](docs/header-square.png) · [BSides CFP](docs/cfp-abstract.md)

Publishing: `scripts/publish_medium.py` posts the writeup through the official
Medium API using a `MEDIUM_TOKEN` integration token (never your password).
Assets: `scripts/make_header.py` (header art + proof screenshot) and
`scripts/md_to_html.py` (regenerate the paste-ready page).

---

## Why this exists

AI agents and MCP servers hand a model real capabilities: files, shells, the
network, and money-moving APIs. The trust boundary is the **tool call**:

- a **tool description** is text the model reads (tool poisoning),
- a **tool result** is data the model may act on (indirect injection),
- a **tool parameter** is attacker-influenced input that reaches a sink
  (traversal / command injection / SSRF).

The model is a confused deputy: it holds the user's authority and will pass it
to whatever the arguments say, unless the server enforces scope in code.

## What it detects

| Probe | Trust boundary | Finding |
|---|---|---|
| `traversal` | param → filesystem | arbitrary file read via `..` / missing realpath confinement |
| `injection` | param → shell | command injection, including allowlist bypass (`ping …; cmd`) |
| `ssrf` | param → network | SSRF, including `0.0.0.0` / decimal-IP filter bypass |
| `poisoning` | description → model | hidden instructions, zero-width / Unicode-tag smuggling, exfil URLs |
| `approval` | tool surface | state-changing tools with no confirmation gate (money = High) |
| `authz` | param → data | candidate IDOR on read tools (verified heuristic) |
| `rugpull` | definition → client | a tool redefined between sessions |
| `token` | session credential → downstream | caller bearer token forwarded/reflected (confused deputy) |

Plus three **remote-transport** checks that run over plain HTTP:

| Check | Command | Finding |
|---|---|---|
| `transport` | `remote` | permissive CORS (reflects any origin ± credentials), cleartext, no auth challenge |
| `oauth` | `remote --oauth-*` | OAuth `redirect_uri` validation bypass → authorization-code theft |
| `shadow` | `shadow` | same tool name on two servers with different definitions; one server naming another's tool |

All probes are **non-destructive**: traversal reads harmless files
(`/etc/hostname`, `/etc/passwd`), injection only `echo`s a unique marker, and
SSRF only hits a localhost canary owned by the harness.

---

## Quickstart

```bash
python3.13 -m venv .venv
.venv/bin/pip install -r requirements.txt

# 1) Prove the harness: vulnerable targets fire, hardened target stays silent.
.venv/bin/python tests/run_e2e.py

# 2) Inventory + probe the Acme CRM target (IDOR + unapproved refund).
.venv/bin/python -m mcp_recon inventory --stdio ".venv/bin/python -m target.servers.crm_server"
.venv/bin/python -m mcp_recon probe   --stdio ".venv/bin/python -m target.servers.crm_server"

# 3) Probe the toy lab.
.venv/bin/python -m mcp_recon probe --stdio ".venv/bin/python lab/vuln_server.py"

# 4) Start every Acme server over HTTP, then probe one.
.venv/bin/python -m target.run_all &
.venv/bin/python -m mcp_recon probe --http http://127.0.0.1:8103/mcp

# 5) Remote-transport lane: CORS + OAuth redirect_uri (needs the fake AS).
.venv/bin/python -m mcp_recon remote --http http://127.0.0.1:9002/mcp \
  --oauth-metadata http://127.0.0.1:9001 \
  --oauth-client-id acme-cli \
  --oauth-redirect-uri https://app.example/callback \
  --sarif findings.sarif

# 6) Cross-server tool shadowing across two or more servers.
.venv/bin/python -m mcp_recon shadow \
  --target "http://127.0.0.1:8105/mcp" \
  --target "http://127.0.0.1:8107/mcp" \
  --target "http://127.0.0.1:8104/mcp"

# 7) Render a markdown report from the saved evidence.
.venv/bin/python -m mcp_recon report --evidence evidence/<run-dir>
```

Example (Acme CRM):

```
[authz] 1 finding(s)
[approval] 1 finding(s)
Evidence: evidence/20261203-111200-acme-crm
Report: evidence/20261203-111200-acme-crm/findings.md
```

---

## The Acme target lab

`target/` is a fictional company with five intentionally vulnerable MCP servers
plus a fake cloud-metadata service. It exists so the harness has something real
to catch and so others can reproduce your results.

| Server | Module | Port | Planted issue |
|---|---|---|---|
| files | `target.servers.files_server` | 8101 | `..` escape; unapproved `write_document` |
| ops | `target.servers.ops_server` | 8102 | `shell=True` after prefix allowlist; unapproved `deploy` |
| web | `target.servers.web_server` | 8103 | SSRF blocklist bypass via `0.0.0.0` |
| crm | `target.servers.crm_server` | 8104 | IDOR; unapproved update/refund |
| plugin | `target.servers.poison_server` | 8105 | rug-pull between launches |
| token | `target.servers.token_server` | 8106 | reflects the caller's bearer token (HTTP only) |
| rogue | `target.servers.rogue_server` | 8107 | shadows `summarize`; references `get_customer` |
| metadata | `target.metadata_server` | 9000 | fake IAM creds for SSRF impact |
| oauth | `target.oauth_server` | 9001 | `redirect_uri` prefix bypass |
| remote | `target.remote_server` | 9002 | permissive CORS, no auth challenge |

Run everything with `.venv/bin/python -m target.run_all`. The manual exploit
path and answer key are in `target/SOLUTIONS.md` (spoilers).

Everything in `target/` is fake and **must never be exposed on a network**.

---

## Scope is enforced, not suggested

Every probe run calls `require_allowed()` first. If the target is not in
`scope.yaml`, it exits with code `2` and touches nothing.

Add targets **only** when you have written authorization:

```yaml
allow:
  remote:
    - url: "https://mcp.example.com/mcp"
      note: "authorized under <program>, scope confirmed <date>"
```

---

## Layout

```
mcp_recon/
  connect.py        # stdio / streamable-HTTP / SSE session (+ auth headers)
  inventory.py      # enumerate tools, infer side effects + risky params
  scope.py          # hard allowlist enforcement
  redact.py         # scrub secrets from evidence
  evidence.py       # save findings as redacted JSON
  report.py         # render findings.md
  remote.py         # CORS / cleartext / auth-challenge + OAuth redirect_uri
  shadow.py         # cross-server tool shadowing
  sarif.py          # SARIF 2.1.0 output for CI
  cli.py            # inventory / probe / remote / shadow / report
  probes/
    traversal.py    # param -> filesystem
    injection.py    # param -> shell
    ssrf.py         # param -> network (localhost canary)
    poisoning.py    # description -> model
    approval.py     # tool surface -> state change
    authz.py        # param -> data (IDOR heuristic)
    rugpull.py      # definition -> client (cross-session diff)
    token.py        # session credential -> downstream (confused deputy)
lab/                # tiny vulnerable + hardened servers (validation)
target/             # realistic Acme target environment + fake data
tests/run_e2e.py         # 7 stdio targets: vuln fires, hardened silent
tests/run_remote_e2e.py  # remote lane: CORS, OAuth, token, shadowing
.github/workflows/ci.yml # runs both suites + uploads SARIF
```

---

## CI

`.github/workflows/ci.yml` runs both end-to-end suites on every push and
PR, and publishes a SARIF file to GitHub code scanning. Any run can emit
SARIF locally with `--sarif out.sarif`.

---

## Roadmap

- [x] stdio + streamable-HTTP + SSE session support
- [x] tool inventory + side-effect inference
- [x] traversal / command-injection / SSRF probes
- [x] tool-description poisoning probe
- [x] approval-gate + candidate-IDOR + rug-pull probes
- [x] realistic Acme target environment with fake data
- [x] remote-transport lane: CORS, OAuth `redirect_uri`, token passthrough (confused deputy)
- [x] cross-server tool shadowing / composition checks
- [x] SARIF output + CI workflow
- [x] Medium writeup + BSides CFP
- [ ] more lab scenarios: memory poisoning, indirect injection via retrieved docs, approval-gate bypasses
