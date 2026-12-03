# mcp-recon

Black-box security research harness for **MCP (Model Context Protocol)** servers.

`mcp-recon` connects to an MCP server, inventories its tools, infers which
parameters reach dangerous sinks, and runs **non-destructive** probes that
confirm real bugs with a concrete call. It also ships a realistic vulnerable
target environment ("Acme lab") so the whole thing is reproducible without
touching a third-party service.

Author: [sudosheggs](https://github.com/sudosheggs) · License: MIT

Writing: [Medium draft](docs/medium-writeup.md) · [BSides CFP](docs/cfp-abstract.md)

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

# 5) Render a markdown report from the saved evidence.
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
| metadata | `target.metadata_server` | 9000 | fake IAM creds for SSRF impact |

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
  connect.py        # stdio / streamable-HTTP / SSE session
  inventory.py      # enumerate tools, infer side effects + risky params
  scope.py          # hard allowlist enforcement
  redact.py         # scrub secrets from evidence
  evidence.py       # save findings as redacted JSON
  report.py         # render findings.md
  cli.py            # inventory / probe / report
  probes/
    traversal.py    # param -> filesystem
    injection.py    # param -> shell
    ssrf.py         # param -> network (localhost canary)
    poisoning.py    # description -> model
    approval.py     # tool surface -> state change
    authz.py        # param -> data (IDOR heuristic)
    rugpull.py      # definition -> client (cross-session diff)
lab/                # tiny vulnerable + hardened servers (validation)
target/             # realistic Acme target environment + fake data
tests/run_e2e.py    # asserts every expected probe fires, safe lab stays silent
```

---

## Roadmap

- [x] stdio + streamable-HTTP + SSE session support
- [x] tool inventory + side-effect inference
- [x] traversal / command-injection / SSRF probes
- [x] tool-description poisoning probe
- [x] approval-gate + candidate-IDOR + rug-pull probes
- [x] realistic Acme target environment with fake data
- [ ] remote-transport lane: OAuth `redirect_uri`, token passthrough (confused deputy)
- [ ] cross-server tool shadowing / composition checks
- [ ] SARIF / JSON output for CI
- [ ] writeup + conference CFP built from the Acme findings
