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

### 2026-12-03 — Project bootstrap
- Goal: stand up the harness and validate it end-to-end.
- Did: built `mcp_recon` (connect / inventory / scope / probes), a vulnerable
  lab server and a hardened reference, plus `tests/run_e2e.py`.
- Result: vulnerable lab fires traversal + injection + SSRF; hardened lab
  produces zero findings.
- Next: add the tool-description poisoning probe, then start the Phase 1
  ecosystem inventory against public registries (passive only).
