"""A run's caller can name what produced the files it lists: ``produced_by``.

opensearch-mcp names the steps that staged a file (their audit ids) when it
runs a tool on that file. The ids go on each input record whose path is one
the caller listed in ``input_files``, whether the command names that file too
or not; an input the caller didn't list carries none. A bad ``produced_by``
is refused, and nothing runs: a wrong type by the MCP layer's argument check,
with no audit entry, as for any typed parameter; a list of strings that breaks
a cap (256 ids, each 1 to 256 characters, no NUL) by the tool, audited. A string
that parses as a JSON list is taken by the MCP layer as that list. A call
without one records what it always did.

The share is a local folder that is the active case; the tool is a stand-in
file, and Popen is replaced. No process starts. Values are synthetic.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import anyio
import pytest
from mcp.server.fastmcp.exceptions import ToolError
from test_run_records import (  # noqa: F401  (fixtures)
    _csv,
    _entries,
    _evtx,
    _popen,
    _refused,
    _run,
    case,
    tools,
)

from wintools_mcp import server as srv

IDS = ["sift-x-001", "opensearch-x-002"]


def _tool():
    return srv.create_server()._tool_manager._tools["run_windows_command"]


def _by_name(inputs: list[dict]) -> dict:
    return {Path(i["path"]).name: i for i in inputs}


def test_the_tool_offers_produced_by_and_keeps_it():
    assert "produced_by" in _tool().parameters["properties"]
    args = {"command": ["EvtxECmd"], "purpose": "p", "produced_by": IDS}
    kw = _tool().fn_metadata.arg_model.model_validate(args).model_dump_one_level()
    assert kw["produced_by"] == IDS


def test_an_input_the_command_names_and_the_caller_lists_carries_it(case, tools):  # noqa: F811
    """opensearch-mcp's call: the file by the tool's input flag and in input_files."""
    ev = _evtx(case)
    resp = _run(
        tools,
        "evtxecmd",
        _csv,
        command=["EvtxECmd", "-f", str(ev)],
        input_files=[str(ev)],
        produced_by=IDS,
    )
    assert resp["success"] is True, resp
    (entry,) = _entries(case)
    for inputs in (entry["inputs"], resp["inputs"]):
        (record,) = inputs
        assert record["found"] == "catalog"
        assert record["produced_by"] == IDS


def test_a_listed_path_in_another_form_still_matches(case, tools):  # noqa: F811
    ev = _evtx(case)
    other_form = str(case / "evidence" / ".." / "evidence" / ev.name)
    _run(
        tools,
        "evtxecmd",
        _csv,
        command=["EvtxECmd", "-f", str(ev)],
        input_files=[other_form],
        produced_by=IDS,
    )
    (entry,) = _entries(case)
    (record,) = entry["inputs"]
    assert record["produced_by"] == IDS


def test_a_declared_listed_input_carries_it_an_unlisted_one_none(case, tools):  # noqa: F811
    ev = _evtx(case)
    other = case / "evidence" / "other.evtx"
    other.write_bytes(b"other")
    resp = _run(
        tools,
        "evtxecmd",
        _csv,
        command=["EvtxECmd", "-f", str(ev)],
        input_files=[str(other)],
        produced_by=IDS,
    )
    (entry,) = _entries(case)
    for inputs in (entry["inputs"], resp["inputs"]):
        by_name = _by_name(inputs)
        assert by_name["other.evtx"]["found"] == "declared"
        assert by_name["other.evtx"]["produced_by"] == IDS
        assert by_name["Security.evtx"]["found"] == "catalog"
        assert "produced_by" not in by_name["Security.evtx"]


@pytest.mark.parametrize(
    "bad",
    ["sift-x-001", ["sift-x-001", 7]],  # a string, not a list; an item not a string
    ids=["string", "not-a-string"],
)
def test_a_wrong_type_is_refused_by_the_mcp_layer_and_nothing_runs(case, tools, bad):  # noqa: F811
    ev = _evtx(case)
    calls: list = []
    args = {
        "command": ["EvtxECmd", "-f", str(ev)],
        "purpose": "row",
        "input_files": [str(ev)],
        "produced_by": bad,
    }
    server = srv.create_server()
    with (
        patch(
            "wintools_mcp.tools.generic.find_tool",
            side_effect=lambda name: tools["evtxecmd"],
        ),
        patch(
            "wintools_mcp.executor.subprocess.Popen",
            side_effect=_popen(_csv, calls=calls),
        ),
        pytest.raises(ToolError, match="produced_by"),
    ):
        anyio.run(server.call_tool, "run_windows_command", args)
    assert calls == []
    assert [e for e in _entries(case) if e["tool"] == "run_windows_command"] == []


def test_a_json_list_string_through_the_mcp_layer_is_taken_as_the_list(case, tools):  # noqa: F811
    """The MCP layer parses a string that is a JSON list (spec Rev 3.1)."""
    ev = _evtx(case)
    calls: list = []
    args = {
        "command": ["EvtxECmd", "-f", str(ev)],
        "purpose": "row",
        "input_files": [str(ev)],
        "produced_by": json.dumps(IDS),
    }
    server = srv.create_server()
    with (
        patch(
            "wintools_mcp.tools.generic.find_tool",
            side_effect=lambda name: tools["evtxecmd"],
        ),
        patch(
            "wintools_mcp.executor.subprocess.Popen",
            side_effect=_popen(_csv, calls=calls),
        ),
    ):
        result = anyio.run(server.call_tool, "run_windows_command", args)
    resp = json.loads(result[0].text)
    assert resp["success"] is True, resp
    assert len(calls) == 1
    (entry,) = [e for e in _entries(case) if e["tool"] == "run_windows_command"]
    assert entry["params"]["produced_by"] == IDS
    for inputs in (entry["inputs"], resp["inputs"]):
        (record,) = inputs
        assert record["produced_by"] == IDS


@pytest.mark.parametrize(
    "good",
    [[f"sift-x-{i:03}" for i in range(256)], ["x" * 256]],
    ids=["256-ids", "256-chars"],
)
def test_produced_by_at_each_cap_is_taken(case, tools, good):  # noqa: F811
    ev = _evtx(case)
    resp = _run(
        tools,
        "evtxecmd",
        _csv,
        command=["EvtxECmd", "-f", str(ev)],
        input_files=[str(ev)],
        produced_by=good,
    )
    assert resp["success"] is True, resp
    (entry,) = _entries(case)
    assert entry["params"]["produced_by"] == good
    for inputs in (entry["inputs"], resp["inputs"]):
        (record,) = inputs
        assert record["produced_by"] == good


@pytest.mark.parametrize(
    "bad",
    [
        "sift-x-001",  # a string, not a list (a direct caller; MCP refuses it first)
        ["sift-x-001", 7],  # an item that is not a string (likewise)
        ["x" * 257],  # one over the id length cap, 256
        [f"sift-x-{i:03}" for i in range(257)],  # one over the count cap, 256
        ["sift-x-001", ""],  # an empty id
        ["sift-x\x00-001"],  # a NUL in an id
    ],
    ids=["string", "not-a-string", "257-chars", "257-ids", "empty-id", "nul"],
)
def test_a_bad_produced_by_is_refused_and_nothing_runs(case, tools, bad):  # noqa: F811
    ev = _evtx(case)
    calls: list = []
    resp = _refused(
        tools,
        "evtxecmd",
        _csv,
        calls=calls,
        command=["EvtxECmd", "-f", str(ev)],
        input_files=[str(ev)],
        produced_by=bad,
    )
    assert "produced_by" in resp["error"]
    assert resp["next_step"].startswith("send produced_by as a list")
    assert calls == []
    (entry,) = _entries(case)
    assert "produced_by" in entry["result_summary"]["error"]
    assert "produced_by" in entry["params"]


def test_a_call_without_produced_by_records_none(case, tools):  # noqa: F811
    ev = _evtx(case)
    other = case / "evidence" / "other.evtx"
    other.write_bytes(b"other")
    resp = _run(
        tools,
        "evtxecmd",
        _csv,
        command=["EvtxECmd", "-f", str(ev)],
        input_files=[str(ev), str(other)],
    )
    assert resp["success"] is True, resp
    (entry,) = _entries(case)
    assert "produced_by" not in entry["params"]
    for inputs in (entry["inputs"], resp["inputs"]):
        assert len(inputs) == 2
        assert all("produced_by" not in i for i in inputs)
