# Research Log

Public, dated notes on what was tried, what worked, and what failed. This file
is itself part of the credibility of the project — keep it honest.

## Format

```
### YYYY-MM-DD — <short title>
- Goal:
- Did:
- Result:
- Next:
```

---

### 2026-12-03 — Remote-transport lane, cross-server shadowing, SARIF/CI
- Goal: cover the network/credential half of MCP security, not just local
  sink bugs.
- Did: added `remote.py` (CORS reflection, cleartext, missing auth challenge,
  OAuth `redirect_uri` bypass via prefix matching), `shadow.py` (same tool name
  with different definitions across servers, and one server naming another's
  tool), and `token.py` (caller bearer token forwarded/reflected — confused
  deputy). Added HTTP auth-header support in `connect.py`, SARIF output
  (`sarif.py`), `remote`/`shadow` CLI commands, a fake OAuth AS, a permissive
  CORS mock, a token-reflecting server, and a rogue plugin server.
- Result: `tests/run_remote_e2e.py` passes — CORS, OAuth bypass, token
  passthrough, and shadowing all fire; a negative control shows no false
  collision. The original stdio suite still passes.
- Next: GitHub Actions + code-scanning SARIF (done in `ci.yml`), then a
  human-voice Medium writeup published from the repo.

---

### 2026-12-03 — Realistic Acme target lab + three new probes
- Goal: remove the dependency on a third-party target and cover more of the
  MCP attack surface.
- Did: built `target/` — five intentionally vulnerable servers (files, ops,
  web, crm, plugin) with fake PII, a flag file, and a fake metadata service.
  Added `approval` (unapproved state changes), `authz` (candidate IDOR), and
  `rugpull` (tool redefinition across sessions). Extended SSRF to try
  `0.0.0.0`/decimal loopback and injection to defeat prefix allowlists.
- Result: `tests/run_e2e.py` passes across 7 targets. Vulnerable labs fire
  their expected probes; the hardened lab produces zero false positives;
  stdio and streamable-HTTP both work.
- Next: remote-transport lane (OAuth `redirect_uri`, token passthrough) and
  cross-server tool shadowing. Then draft the public writeup + CFP from the
  Acme findings.

---

### 2026-12-03 — Project bootstrap
- Goal: stand up the harness and validate it end-to-end.
- Did: built `mcp_recon` (connect / inventory / scope / probes), a vulnerable
  lab server and a hardened reference, plus `tests/run_e2e.py`.
- Result: vulnerable lab fires traversal + injection + SSRF; hardened lab
  produces zero findings.
- Next: add the tool-description poisoning probe, then start the Phase 1
  ecosystem inventory against public registries (passive only).

### 2026-12-03 — Description-poisoning probe + remote transport validated
- Goal: cover the `description -> model` trust boundary and prove the
  streamable-HTTP path works, not just stdio.
- Did: added `probes/poisoning.py` (imperative text, zero-width/Unicode-tag
  smuggling, embedded URLs) and a poisoned tool in the vulnerable lab.
  Started the lab with `MCP_TRANSPORT=streamable-http` and ran inventory +
  probes against `http://127.0.0.1:8000/mcp`.
- Result: vulnerable lab fires all 4 probes over both stdio and HTTP; hardened
  lab stays at zero. Scope guard refuses unlisted targets (exit 2).
- Next: Phase 1 passive inventory of public registries (Smithery, mcp.so,
  Glama, official `servers` repo). `/etc/passwd` was used as a harmless
  read-proof; no third-party targets were contacted.
