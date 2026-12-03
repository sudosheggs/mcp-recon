from __future__ import annotations

import os
from urllib.parse import urlparse

import yaml


class ScopeError(Exception):
    """Raised when a target is not explicitly allowlisted."""


def load_scope(path: str = "scope.yaml") -> dict:
    with open(path, "r", encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


def _base(value: str) -> str:
    return os.path.basename(str(value))


def is_allowed(target: dict, scope: dict) -> bool:
    """True only if the target exactly matches an allowlist entry."""
    allow = scope.get("allow", {}) or {}
    transport = target.get("transport")

    if transport == "stdio":
        command = _base(target.get("command", ""))
        args = [_base(a) for a in target.get("args", [])]
        for entry in allow.get("local", []) or []:
            if _base(entry.get("command", "")) != command:
                continue
            entry_args = [_base(a) for a in entry.get("args", [])]
            if entry_args == args[: len(entry_args)]:
                return True
        return False

    if transport in ("http", "sse"):
        url = urlparse(target.get("url", ""))
        for entry in allow.get("remote", []) or []:
            allowed = urlparse(entry.get("url", ""))
            if (url.scheme, url.hostname, url.port, url.path.rstrip("/")) == (
                allowed.scheme,
                allowed.hostname,
                allowed.port,
                allowed.path.rstrip("/"),
            ):
                return True
        return False

    return False


def require_allowed(target: dict, scope: dict) -> None:
    if not is_allowed(target, scope):
        raise ScopeError(
            "Target is not listed in scope.yaml. Refusing to run. "
            "Add it under allow.local / allow.remote only when you have written "
            "authorization to test it."
        )
