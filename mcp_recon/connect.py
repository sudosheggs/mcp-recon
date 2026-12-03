from __future__ import annotations

import os
import sys
from contextlib import asynccontextmanager

from mcp import ClientSession, StdioServerParameters
from mcp.client.sse import sse_client
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client


@asynccontextmanager
async def open_session(target: dict):
    """Open an initialized MCP client session for a stdio / HTTP / SSE target."""
    transport = target.get("transport")

    if transport == "stdio":
        params = StdioServerParameters(
            command=target["command"],
            args=target.get("args", []),
            env=target.get("env"),
            cwd=target.get("cwd"),
        )
        devnull = None
        errlog = sys.stderr
        if target.get("quiet"):
            devnull = open(os.devnull, "w")
            errlog = devnull
        try:
            async with stdio_client(params, errlog=errlog) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    yield session
        finally:
            if devnull is not None:
                devnull.close()
        return

    headers = target.get("headers")

    if transport == "http":
        if headers:
            import httpx2

            async with httpx2.AsyncClient(headers=headers) as http_client:
                async with streamable_http_client(
                    target["url"], http_client=http_client
                ) as (read, write):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        yield session
        else:
            async with streamable_http_client(target["url"]) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    yield session
        return

    if transport == "sse":
        async with sse_client(target["url"], headers=headers) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                yield session
        return

    raise ValueError(f"Unsupported transport: {transport!r}")
