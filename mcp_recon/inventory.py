from __future__ import annotations

from .connect import open_session
from .models import ToolInfo, infer_side_effects, risky_params


def _tool_info(tool) -> ToolInfo:
    description = tool.description or ""
    schema = tool.input_schema or {}
    return ToolInfo(
        name=tool.name,
        description=description,
        input_schema=schema,
        side_effects=infer_side_effects(tool.name, description),
        risky_params=risky_params(schema),
    )


async def inventory_from_session(session) -> list[ToolInfo]:
    """Enumerate every tool on an already-open session, following pagination."""
    tools: list[ToolInfo] = []
    cursor = None
    while True:
        try:
            result = await session.list_tools(params=({"cursor": cursor} if cursor else None))
        except TypeError:
            result = await session.list_tools()
        tools.extend(_tool_info(tool) for tool in result.tools)
        cursor = getattr(result, "nextCursor", None) or getattr(result, "next_cursor", None)
        if not cursor:
            break
    return tools


async def inventory(target: dict) -> list[ToolInfo]:
    async with open_session(target) as session:
        return await inventory_from_session(session)
