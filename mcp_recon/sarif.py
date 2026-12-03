"""Convert mcp-recon findings to SARIF 2.1.0 for code-scanning / CI."""

from __future__ import annotations

_LEVELS = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note"}

# Map each probe/check to a real file in the repository so SARIF locations use
# a relative `file` URI that GitHub code scanning accepts.
_PROBE_FILES = {
    "transport": "mcp_recon/remote.py",
    "oauth": "mcp_recon/remote.py",
    "shadow": "mcp_recon/shadow.py",
}


def _artifact_uri(finding: dict) -> str:
    probe = finding.get("probe", "unknown")
    return _PROBE_FILES.get(probe, f"mcp_recon/probes/{probe}.py")


def to_sarif(findings: list[dict], tool_name: str = "mcp-recon") -> dict:
    rules: dict[str, dict] = {}
    results = []
    for finding in findings:
        rule_id = finding.get("probe", "unknown")
        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": finding.get("title", rule_id)},
                "help": {"text": finding.get("fix", "")},
            },
        )
        results.append(
            {
                "ruleId": rule_id,
                "level": _LEVELS.get(finding.get("severity", ""), "warning"),
                "message": {
                    "text": f"{finding.get('title', '')}: {finding.get('impact', '')}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": _artifact_uri(finding)},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {
                    "severity": finding.get("severity"),
                    "channel": finding.get("channel"),
                    "tool": finding.get("tool"),
                    "fix": finding.get("fix"),
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "informationUri": "https://github.com/sudosheggs/mcp-recon",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
