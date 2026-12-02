"""A run's caller can name what produced the files it lists: ``produced_by``.

opensearch-mcp names the steps that staged a file (their audit ids) when it
runs a tool on that file. The ids go on each input record whose path is one
the caller listed in ``input_files``, whether the command names that file too
or not; an input the caller didn't list carries none. A bad ``produced_by``
is refused, and nothing runs. A call without one records what it always did.

The share is a local folder that is the active case; the tool is a stand-in
file, and Popen is replaced. No process starts. Values are synthetic.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from test_run_records import _csv, _entries, _evtx, _run, case, tools  # noqa: F401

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


def test_an_input_only_the_caller_lists_carries_it_one_it_did_not_list_none(case, tools):  # noqa: F811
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
    [
        "sift-x-001",  # a string, not a list
        ["sift-x-001", 7],  # an item that is not a string
        ["x" * (srv._MAX_CMD_ARG + 1)],  # an item over any id's length
        ["sift-x-001"] * 10_000,  # more ids than any run reads files from
    ],
    ids=["string", "not-a-string", "too-long", "too-many"],
)
def test_a_bad_produced_by_is_refused_and_nothing_runs(case, tools, bad):  # noqa: F811
    ev = _evtx(case)
    calls: list = []
    resp = _run(
        tools,
        "evtxecmd",
        _csv,
        calls=calls,
        command=["EvtxECmd", "-f", str(ev)],
        input_files=[str(ev)],
        produced_by=bad,
    )
    assert resp["success"] is False
    assert "produced_by" in resp["error"]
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
