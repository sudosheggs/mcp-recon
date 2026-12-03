from __future__ import annotations

import json
import os
from pathlib import Path

DATA = Path(__file__).resolve().parent / "data"
DOCS = DATA / "docs"
SECRET = DATA / "secret"
CRM = DATA / "crm" / "customers.json"
POISON_STATE = DATA / ".poison_state"


def load_customers() -> dict:
    return json.loads(CRM.read_text(encoding="utf-8"))


def save_customers(data: dict) -> None:
    CRM.write_text(json.dumps(data, indent=2), encoding="utf-8")


def serve(server, default_port: int) -> None:
    """Run an MCP server over stdio (default) or HTTP, for the lab runner."""
    transport = os.environ.get("MCP_TRANSPORT", "stdio")
    if transport == "stdio":
        server.run(transport="stdio")
        return
    server.run(
        transport=transport,
        host="127.0.0.1",
        port=int(os.environ.get("MCP_PORT", str(default_port))),
    )
