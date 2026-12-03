from __future__ import annotations

import json
import time
from pathlib import Path

from .redact import redact_obj


def new_run_dir(base: str = "evidence", label: str = "run") -> Path:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    path = Path(base) / f"{stamp}-{label}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def save_finding(run_dir: Path, finding, raw: dict | None = None) -> Path:
    data = finding.to_dict()
    if raw is not None:
        data["raw"] = redact_obj(raw)
    target = Path(run_dir) / f"{finding.slug()}.json"
    target.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return target


def save_inventory(run_dir: Path, tools) -> Path:
    payload = [tool.to_dict() if hasattr(tool, "to_dict") else tool for tool in tools]
    target = Path(run_dir) / "inventory.json"
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return target
