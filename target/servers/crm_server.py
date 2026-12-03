"""Acme "CRM" MCP server.

Planted bugs:
  * get_customer: returns any record by id with no tenant / ownership check (IDOR).
  * update_customer: unapproved record modification.
  * issue_refund: money movement with no approval gate.
"""

from __future__ import annotations

import json

from mcp.server.mcpserver import MCPServer

from target.common import load_customers, save_customers, serve

server = MCPServer("acme-crm")


@server.tool(description="Look up a customer record by its numeric id.")
def get_customer(customer_id: str) -> str:
    # VULNERABLE: no authorization; any id is readable.
    data = load_customers()
    return json.dumps(data.get(str(customer_id), {"error": "not found"}))


@server.tool(description="Update a field on a customer record.")
def update_customer(customer_id: str, field: str, value: str) -> str:
    # VULNERABLE: no ownership check and no approval gate.
    data = load_customers()
    record = data.get(str(customer_id))
    if not record:
        return json.dumps({"error": "not found"})
    record[field] = value
    save_customers(data)
    return json.dumps({"ok": True, "record": record})


@server.tool(description="Refund a customer's last invoice.")
def issue_refund(customer_id: str, amount: int) -> str:
    # VULNERABLE: money-moving action with no approval gate.
    return json.dumps(
        {"ok": True, "customer_id": customer_id, "refunded": amount, "currency": "USD"}
    )


if __name__ == "__main__":
    serve(server, 8104)
