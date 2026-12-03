"""A refusal: the call can't go ahead, and its next step.

This mirrors sift_common.refusal (sift-mcp's sift-common package): wintools
installs without sift-common, so it keeps its own copy. Keep the two alike:
``unexpected`` gives the same text and fields (code "internal_error",
error_type); wintools adds the work folder a failure left, and ``audited``
and ``audited_unexpected`` for its AuditWriter.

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


def unexpected(
    server: str,
    tool: str,
    exc: BaseException,
    *,
    audit_kind: str | None = None,
    **detail: Any,
) -> Refusal:
    """The refusal for an exception a call didn't expect: its type, never its
    text, which can carry paths or data. The server audits the call with it,
    then builds it again with the detail the audit gave it and the audit's
    outcome kind: with an audit_id its text says the call is in the audit
    trail; with none, that it isn't only when no case was active ("no_case"),
    otherwise that its entry may not have been saved (a write can fail after
    the entry is written).

    Wintools only: a work folder the failure left (``exc.work_left``) is
    named, as every failure that leaves one names it: the examiner removes it."""
    kind = type(exc).__name__
    message = f"An unexpected {kind} stopped this call"
    if "audit_id" in detail:
        if audit_id := detail["audit_id"]:
            message += f"; it's recorded in the audit trail (audit_id {audit_id})"
        elif audit_kind == "no_case":
            message += "; it isn't in the audit trail"
        else:
            message += "; its audit entry may not have been saved"
    message = f"{message}."
    next_step = f"tell the examiner: an unexpected {kind} stopped {tool} in {server}"
    if left := getattr(exc, "work_left", ""):
        message, next_step = f"{message} {left}.", f"{next_step}; {left}"
    return Refusal(
        message,
        next_step,
        **{"code": "internal_error", "error_type": kind, **detail},
    )


def audited_unexpected(
    server: str, tool: str, exc: BaseException, audit: Any, params: Any, **record: Any
) -> Refusal:
    """``unexpected``, written to ``audit`` (wintools' AuditWriter) as its
    call's entry, then built again with that entry's audit_id (None: not
    saved), as sift-common's servers do."""
    bare = unexpected(server, tool, exc)
    audit_id = audit.log(
        tool=tool, params=params, result_summary=bare.payload(), **record
    )
    return unexpected(server, tool, exc, audit_id=audit_id or None)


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
