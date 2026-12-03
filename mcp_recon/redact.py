from __future__ import annotations

import re

# Best-effort secret scrubbing so evidence bundles are safe to commit/share.
_PATTERNS = (
    re.compile(
        r"(?i)(aws_access_key_id|aws_secret_access_key|api[_-]?key|secret|token|password)"
        r"\s*[=:]\s*[\"']?([A-Za-z0-9_\-/+=.]{6,})"
    ),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),
    re.compile(r"(?i)(bearer|basic)\s+[A-Za-z0-9._\-/+=]{8,}"),
)


def redact(text: str, limit: int = 4000) -> str:
    if not text:
        return ""
    text = text[:limit]
    for pattern in _PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return text


def redact_obj(obj):
    if isinstance(obj, str):
        return redact(obj)
    if isinstance(obj, dict):
        return {k: redact_obj(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_obj(v) for v in obj]
    return obj
