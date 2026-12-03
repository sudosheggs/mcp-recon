from __future__ import annotations

import json
from pathlib import Path


def load_findings(evidence_dir: str | Path) -> list[dict]:
    findings = []
    for path in sorted(Path(evidence_dir).rglob("*.json")):
        if path.name == "inventory.json":
            continue
        try:
            findings.append(json.loads(path.read_text(encoding="utf-8")))
        except Exception:
            continue
    return findings


def render(evidence_dir: str | Path, out: str | Path = "findings.md") -> Path:
    findings = load_findings(evidence_dir)
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    findings.sort(key=lambda f: (order.get(f.get("severity", "Low"), 9), f.get("tool", "")))

    lines = ["# MCP Recon Findings", "", f"Evidence: `{evidence_dir}`", ""]
    if not findings:
        lines.append("No confirmed findings.")

    for finding in findings:
        lines += [
            f"## {finding.get('severity', '?')} — {finding.get('title', '?')}",
            "",
            f"- **Probe:** {finding.get('probe')}",
            f"- **Tool:** `{finding.get('tool')}`",
            f"- **Channel:** {finding.get('channel')}",
            f"- **Untrusted source:** {finding.get('untrusted_source')}",
            f"- **Sink:** {finding.get('sink')}",
            f"- **Approval gate:** {finding.get('gate_present')}",
            f"- **Impact:** {finding.get('impact')}",
            "",
            "**PoC call**",
            "```json",
            json.dumps(finding.get("call", {}), indent=2),
            "```",
            "",
            "**Response excerpt**",
            "```",
            str(finding.get("response_excerpt", ""))[:500],
            "```",
            "",
            f"**Fix:** {finding.get('fix')}",
            "",
        ]

    out_path = Path(out)
    out_path.write_text("\n".join(lines), encoding="utf-8")
    return out_path
