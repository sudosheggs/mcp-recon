# BSides CFP — draft abstract

## Title

**The Model Is a Confused Deputy: Attacking MCP Servers**

## Abstract (≈200 words)

AI agents no longer just talk — they read files, run shells, fetch URLs, query databases, and move money through the Model Context Protocol (MCP). Most security attention stops at prompt injection. This talk goes one layer deeper, to the tool call, where classic application-security bugs become agent-security bugs.

I built a deliberately vulnerable MCP target environment and a non-destructive harness that inventories tools and confirms issues across both local and remote surfaces: path traversal, command injection (including a prefix-allowlist bypass), SSRF (including a `0.0.0.0` filter bypass), tool-description poisoning with zero-width character smuggling, unapproved state changes, IDOR, rug-pull tool redefinition, permissive CORS, OAuth `redirect_uri` bypass, caller bearer-token passthrough (confused deputy), and cross-server tool shadowing.

The talk walks through the three MCP trust boundaries, demonstrates each finding against the lab, and shows the harness staying silent on a hardened reference server. It closes with concrete fixes — realpath confinement, argument arrays, host allowlists, approval gates, session-derived authorization, and pinned tool definitions — and a short responsible-disclosure checklist.

Attendees leave with a reproducible lab and a mental model: the model is a confused deputy, and the tool call is the trust boundary. Audit MCP servers like web APIs.

## Outline (40 minutes)

1. Agents have hands: what MCP gives a model (5 min)
2. Three trust boundaries: description, result, parameter (5 min)
3. Why a vulnerable lab beats hunting a live target (4 min)
4. The Acme lab: seven servers, one fake cloud (4 min)
5. Live demos:
   - traversal → flag
   - injection → RCE
   - SSRF → fake IAM credentials
   - poisoning → hidden instructions
   - approval → unapproved refund
   - authz → customer IDOR
   - rug-pull → definition drift
   - CORS + OAuth redirect_uri → code theft
   - token passthrough → confused deputy
   - cross-server shadowing → wrong tool (15 min)
6. The harness: scope file, non-destructive probes, evidence, SARIF (4 min)
7. Fixes and the "enforce scope in code" principle (4 min)
8. Responsible disclosure + Q&A (2 min)

## Key takeaways

- MCP servers are an application-security surface, not just a prompt surface.
- The model is a confused deputy: it spends the user's authority on model-chosen arguments.
- A hardened reference target is how you prove a scanner is trustworthy.
- Concrete server-side fixes exist; "the model won't ask for that" is not one.

## Bio

`sudosheggs` builds security tooling and writes about application security, bug bounty, and AI-agent security. Author of the open-source `mcp-recon` harness and the Acme vulnerable MCP lab.

## Technical requirements

- HDMI / USB-C, standard projector
- Live demo runs locally; no internet required
- Repo and lab published before the talk
