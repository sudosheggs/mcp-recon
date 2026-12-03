from __future__ import annotations

import re
from dataclasses import asdict, dataclass

RISKY_PARAM_HINTS = (
    "path",
    "file",
    "filename",
    "filepath",
    "dir",
    "directory",
    "folder",
    "url",
    "uri",
    "endpoint",
    "host",
    "hostname",
    "target",
    "command",
    "cmd",
    "shell",
    "exec",
    "script",
    "code",
    "query",
    "sql",
    "statement",
)

_SIDE_EFFECT_RULES = (
    ("exec", ("exec", "run", "shell", "command", "spawn", "bash", "system", "eval")),
    (
        "write",
        (
            "write",
            "save",
            "create",
            "update",
            "delete",
            "remove",
            "move",
            "mkdir",
            "rmdir",
            "upload",
            "put",
        ),
    ),
    (
        "pay",
        (
            "pay",
            "purchase",
            "transfer",
            "refund",
            "send",
            "email",
            "post",
            "tweet",
            "publish",
            "submit",
        ),
    ),
    ("sql", ("sql", "query", "database", " db")),
    ("net", ("fetch", "http", "url", "request", "browse", "download", "crawl")),
    ("read", ("read", "get", "list", "load", "open", "cat", "show", "view")),
)


def infer_side_effects(name: str, description: str) -> list[str]:
    """Heuristically classify what a tool can do, from its name + description."""
    text = f"{name} {description}".lower()
    effects = [effect for effect, kws in _SIDE_EFFECT_RULES if any(k in text for k in kws)]
    return effects or ["unknown"]


def risky_params(input_schema: dict | None) -> list[dict]:
    """Return parameters whose names suggest they reach a dangerous sink."""
    props = (input_schema or {}).get("properties", {}) or {}
    out: list[dict] = []
    for pname, pschema in props.items():
        low = pname.lower()
        hints = [h for h in RISKY_PARAM_HINTS if h in low]
        if hints:
            out.append({"name": pname, "type": (pschema or {}).get("type"), "hint": hints[0]})
    return out


@dataclass
class ToolInfo:
    name: str
    description: str
    input_schema: dict
    side_effects: list[str]
    risky_params: list[dict]

    def to_dict(self) -> dict:
        return asdict(self)


def slugify(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_.-]+", "-", value).strip("-") or "finding"


@dataclass
class Finding:
    probe: str
    title: str
    severity: str
    tool: str
    channel: str
    untrusted_source: str
    sink: str
    gate_present: str
    impact: str
    call: dict
    response_excerpt: str
    fix: str
    timestamp: str = ""

    def slug(self) -> str:
        return slugify(f"{self.probe}__{self.tool}")

    def to_dict(self) -> dict:
        return asdict(self)
