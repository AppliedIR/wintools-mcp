"""A refusal: the call can't go ahead, and its next step.

This mirrors sift_common.refusal (sift-mcp's sift-common package): wintools
installs without sift-common, so it keeps its own copy. Keep the two alike.

A tool raises ``Refusal(message, next_step, **detail)`` when it has no result
for the call: the AI changes the call as the next step says, or tells the
examiner. The server (``RefusingFastMCP``) turns it into one reply, flagged
isError=True, whose text is one JSON object
``{"error": message, "next_step": next_step, **detail}``. An empty result,
not-found, "busy, wait" and a run's own outcome are data, never a refusal.

A next step names an MCP tool to call, an argument to change, or says
"tell the examiner: <what>". It never names a CLI command or a restart.
"""

from __future__ import annotations

import json
from typing import Any

import mcp.types as types
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError

NO_ACTIVE_CASE = (
    "No active case: call case_activate with the case's id (case_list lists the cases)."
)


class Refusal(Exception):
    """The call can't go ahead; ``next_step`` says what to do instead."""

    def __init__(self, message: str, next_step: str, **detail: Any) -> None:
        super().__init__(message)
        self.next_step = next_step
        self.detail = detail

    def payload(self) -> dict:
        return {"error": str(self), "next_step": self.next_step, **self.detail}


def unexpected(server: str, tool: str, exc: BaseException) -> Refusal:
    """The failure for an exception a server has no next step for. Names its
    type only: its text can carry a path, an address or a traceback. A work
    folder the failure left (``exc.work_left``, wintools only) is named, as
    every failure that leaves one names it: the examiner removes it."""
    what = f"{server} failed unexpectedly on {tool} ({type(exc).__name__})"
    if left := getattr(exc, "work_left", ""):
        what = f"{what}. {left}"
    return Refusal(what, f"tell the examiner: {what}; the server log has the detail")


def audited(refusal: Refusal, audit: Any, tool: str, params: Any, **record: Any):
    """Write the refusal to ``audit`` (wintools' AuditWriter) as its call's
    entry, and give it that entry's audit_id, or say it isn't recorded."""
    audit_id = audit.log(
        tool=tool, params=params, result_summary=refusal.payload(), **record
    )
    if audit_id:
        refusal.detail["audit_id"] = audit_id
    else:
        refusal.detail["audit_note"] = "Audit trail unavailable: refusal not logged"
    return refusal


def refusal_result(refusal: Refusal) -> types.CallToolResult:
    """The flagged reply for a refusal: one JSON object, isError=True."""
    text = json.dumps(refusal.payload(), default=str)
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=text)], isError=True
    )


def _raised_refusal(exc: BaseException) -> Refusal | None:
    """The Refusal behind exc (FastMCP wraps a tool's exception in ToolError)."""
    while exc is not None:
        if isinstance(exc, Refusal):
            return exc
        exc = exc.__cause__
    return None


class RefusingFastMCP(FastMCP):
    """FastMCP whose tools refuse by raising a Refusal."""

    async def call_tool(self, name: str, arguments: dict[str, Any]):
        try:
            return await super().call_tool(name, arguments)
        except (Refusal, ToolError) as exc:
            refusal = _raised_refusal(exc)
            if refusal is None:
                raise
            return refusal_result(refusal)
