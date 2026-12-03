from __future__ import annotations

from abc import ABC, abstractmethod


class Probe(ABC):
    """Base class for a non-destructive MCP attack probe."""

    name: str = "base"
    description: str = ""

    @abstractmethod
    async def run(self, session, tools, context=None) -> list:
        """Run against an open session and a list of ToolInfo. Return Findings.

        `context` carries {"target": ..., "open_session": ...} so probes that
        need a second connection (e.g. rug-pull detection) can get one.
        """
        raise NotImplementedError
