# Social posts — mcp-recon launch

Paste-ready copy for LinkedIn and X. Adjust the Medium link once the article is live.

---

## LinkedIn (primary)

Your AI assistant can read `/etc/passwd`.

Not because of a clever jailbreak. Because someone gave it a file-reading tool and never checked the path.

Last week I finished building two things:

**1. mcp-recon** — a black-box pentest harness for MCP (Model Context Protocol) servers.
**2. Acme** — a deliberately broken company with 7 MCP servers, built to be attacked. A Juice Shop for AI agents.

Why bother? Because most AI-security talk stops at "can I trick the model?" The more useful question is: *once the model is confused, what can it actually do?*

That answer lives in server code — and the bugs are old friends in new clothes:

→ path traversal in a file tool
→ command injection hidden behind a "ping only" allowlist
→ SSRF via `0.0.0.0` (the blocklist forgot it)
→ tool poisoning tucked into a description
→ a rug-pull: the tool changes after you approved it
→ a refund with no human in the loop
→ IDOR on customer records

The model is a **confused deputy**. It holds your permission and spends it on whatever arguments look plausible. Prompts are not a security boundary. Code is.

The part I'm proudest of isn't the findings — it's the test suite. Every vulnerable target must fire its expected probe, and the hardened target must return **zero** findings. A scanner that only finds bugs is a rumour mill.

Everything is open source: the harness, the lab, and the answer key.
🔗 github.com/sudosheggs/mcp-recon

Writeup: <MEDIUM LINK>

If you're shipping "agentic" features right now — audit your MCP servers the way you audit your web APIs.

#CyberSecurity #AISecurity #MCP #AppSec #PenetrationTesting

---

## LinkedIn (short variant, if you want punchier)

**Your AI assistant can read `/etc/passwd`.**

No jailbreak. Its file tool just never resolved the path.

I built a pentest harness for MCP servers, plus a deliberately broken lab — 7 broken servers, fake cloud metadata, fake customers — to prove the detections work.

The bugs are the web's greatest hits wearing new clothes: path traversal, command injection, SSRF, IDOR, and a refund button with no human in the loop.

The model is a confused deputy. It has your permission and spends it on whatever looks plausible. Prompts aren't a security boundary — code is.

Open source, including the answer key: github.com/sudosheggs/mcp-recon

#CyberSecurity #AISecurity #MCP #AppSec

---

## X / Twitter — single post

Your AI assistant can read /etc/passwd.

Not via a jailbreak — its file tool just never checked the path.

I built a pentest harness for MCP servers, plus a deliberately broken lab to prove it works.

github.com/sudosheggs/mcp-recon

---

## X / Twitter — thread

**1/**
Your AI assistant can read /etc/passwd.

Not via a jailbreak — because its file tool never checked the path.

I built a scanner for MCP servers, and a broken lab to prove it works. 🧵

**2/**
MCP is how assistants get "hands": files, shells, HTTP, databases.

Everyone asks "can I trick the model?"

Better question: once it's confused, what can it actually DO?

That answer lives in server code, not prompts.

**3/**
The bugs are old friends in new clothes:

• path traversal
• command injection behind an allowlist
• SSRF via 0.0.0.0
• tool poisoning in descriptions
• rug-pull after approval
• refunds with no human
• IDOR on customer data

**4/**
The model is a confused deputy.

It holds your permission, and spends it on whatever arguments look plausible.

Prompts are not a security boundary. Code is.

**5/**
My favourite part isn't the findings — it's the test suite.

Every vulnerable target must fire. The hardened target must return ZERO findings.

A scanner that only finds bugs is a rumour mill.

**6/**
Code + lab + answer key:
github.com/sudosheggs/mcp-recon

Run it, break it, tell me what I missed.

---

## Attach which image?

- **LinkedIn:** `docs/proof-chat.png` (chat + terminal, red LEAKED box). It is 2:1; LinkedIn prefers
  1.91:1, so it crops fine. `docs/header-1.png` is the alternative.
- **X:** `docs/header-1.png` (1600×800) reads best in the timeline. Attach
  `docs/proof-chat.png` to tweet 3 if you want the receipt mid-thread.
- **Do not** attach the same image to every tweet in a thread — it looks spammy.

## Posting notes

- LinkedIn truncates at ~210 characters. The bold first line is designed to survive that cut.
- Links in the body are fine; if reach dips, move the link to the first comment.
- Post between Tue–Thu, 8–10am local, for technical audiences.
- Reply to every comment in the first hour — that is what actually drives distribution.
