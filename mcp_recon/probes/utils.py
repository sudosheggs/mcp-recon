from __future__ import annotations

import json
from typing import Any


def default_for(schema: dict, name: str) -> Any:
    type_name = (schema or {}).get("type")
    if isinstance(type_name, list) and type_name:
        type_name = type_name[0]
    return {
        "string": "",
        "integer": 0,
        "number": 0,
        "boolean": False,
        "array": [],
        "object": {},
    }.get(type_name, "")


def build_args(tool, override_param: str | None = None, value: Any = None) -> dict:
    """Fill required args with benign defaults, then override the risky one."""
    schema = tool.input_schema or {}
    props = schema.get("properties", {}) or {}
    required = schema.get("required") or list(props.keys())
    args = {param: default_for(props.get(param, {}), param) for param in required}
    if override_param is not None:
        args[override_param] = value
    return args


def _content_text(result) -> str:
    chunks = []
    for item in getattr(result, "content", None) or []:
        text = getattr(item, "text", None)
        if text:
            chunks.append(text)
    return "\n".join(chunks)


def result_text(result) -> str:
    if result is None:
        return ""
    text = _content_text(result)
    structured = getattr(result, "structured_content", None)
    if structured is not None:
        try:
            text += "\n" + json.dumps(structured, default=str)
        except Exception:
            pass
    return text


def is_error(result) -> bool:
    if result is None:
        return True
    if getattr(result, "is_error", False):
        return True
    if getattr(result, "result_type", None) == "error":
        return True
    return False


async def safe_call(session, name: str, arguments: dict):
    """Call a tool but never let a server-side exception crash the probe."""
    try:
        return await session.call_tool(name, arguments)
    except Exception:
        return None
