# mcp-recon

Black-box security research harness for **MCP (Model Context Protocol)** servers.

`mcp-recon` connects to an MCP server, inventories its tools, infers which
parameters reach dangerous sinks, and runs **non-destructive** probes that
confirm real bugs with a concrete call — path traversal, command injection,
SSRF, and tool-description poisoning.

It is built for authorized research only. Active probes refuse to run against
anything not explicitly listed in `scope.yaml`.

---

## Why this exists

AI agents and MCP servers hand a model real capabilities: files, shells, the
network, and money-moving APIs. The trust boundary is the **tool call**:

- a **tool description** is text the model reads (tool poisoning),
- a **tool result** is data the model may act on (indirect injection),
- a **tool parameter** is attacker-influenced input that reaches a sink
  (traversal / command injection / SSRF).

This harness covers the third channel. The model is a confused deputy: it holds
the user's authority and will pass it to whatever the arguments say, unless the
server enforces scope in code.

---

## Layout

```
mcp_recon/
  connect.py      # stdio / streamable-HTTP / SSE session
  inventory.py    # enumerate tools, infer side effects + risky params
  scope.py        # hard allowlist enforcement
  redact.py       # scrub secrets from evidence
  evidence.py     # save findings as redacted JSON
  report.py       # render findings.md
  cli.py          # inventory / probe / report
  probes/
    traversal.py  # path traversal -> arbitrary file read
    injection.py  # command injection -> RCE
    ssrf.py       # SSRF confirmed with a localhost canary
    poisoning.py  # tool-description instructions + hidden unicode
lab/
  vuln_server.py  # intentionally vulnerable (validation target)
  safe_server.py  # hardened reference (false-positive calibration)
tests/
  run_e2e.py      # asserts vuln lab fires, safe lab stays quiet
```

---

## Quickstart

```bash
python3.13 -m venv .venv
.venv/bin/pip install -r requirements.txt

# 1) Validate the harness against the vulnerable lab.
.venv/bin/python tests/run_e2e.py

# 2) Inventory any allowlisted server.
.venv/bin/python -m mcp_recon inventory \
  --stdio ".venv/bin/python lab/vuln_server.py"

# 3) Run probes.
.venv/bin/python -m mcp_recon probe \
  --stdio ".venv/bin/python lab/vuln_server.py"

# 4) Render a markdown report from the saved evidence.
.venv/bin/python -m mcp_recon report --evidence evidence
```

Example output (probe):

```
[traversal] 1 finding(s)
[injection] 1 finding(s)
[ssrf] 1 finding(s)
Evidence: evidence/20261203-141500-probes
Report: evidence/20261203-141500-probes/findings.md
```

---

## Scope is enforced, not suggested

Every probe run calls `require_allowed()` first. If the target is not in
`scope.yaml`, it exits with code `2` and touches nothing.

Add targets **only** when you have written authorization:

```yaml
allow:
  local:
    - command: ".venv/bin/python"
      args: ["lab/vuln_server.py"]
  remote:
    - url: "https://mcp.example.com/mcp"
      note: "authorized under <program>, scope confirmed <date>"
```

---

## Safety rules baked into the probes

- **Non-destructive:** file reads use harmless targets (`/etc/hostname`,
  `/etc/passwd`); command injection only `echo`s a unique marker; SSRF only
  hits a **localhost canary** owned by the harness.
- **Proof or it didn't happen:** a finding is emitted only when the response
  contains the canary/marker or the requested file's contents.
- **Redacted evidence:** tokens/keys are stripped before findings are written.
- **No auto-reporting:** nothing is submitted to a vendor for you.

---

## Status / roadmap

- [x] stdio + streamable-HTTP + SSE session support
- [x] tool inventory + side-effect inference
- [x] traversal / command-injection / SSRF probes
- [x] tool-description poisoning probe (ASCII smuggling, imperative text)
- [x] vulnerable + hardened labs, end-to-end test
- [ ] cross-server rug-pull / shadowing checks at the client layer
- [ ] approval-gate audit for state-changing tools
- [ ] remote-transport lane: OAuth redirect_uri, token passthrough
- [ ] SARIF / JSON output for CI

Next lane per the roadmap: **client-side approval & tool redefinition**, then
**remote transport**. See `RESEARCH_LOG.md`.
