"""A tool is known by its catalog name or by its binary, wherever it's named.

`list_windows_tools` shows names (strings, procdump), and a name runs as its
binary (strings64.exe). A caller that names the binary (PECmd.exe, as the
ingest does) gets the tool's catalog behaviour, its --csv output folder
included, so the CSVs are made. Popen is replaced; no process starts.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
from test_run_records import _evtx, _popen, case  # noqa: F401  (fixture)

from wintools_mcp import server as srv
from wintools_mcp.refusal import Refusal
from wintools_mcp.tools import generic


@pytest.fixture(autouse=True)
def _eula_accepted(monkeypatch):
    """Every Sysinternals EULA reads as accepted, whatever ran before: these
    rows are about names, and an unread EULA would run whoami first."""
    monkeypatch.setattr(generic, "eula_accepted", lambda key: True)


def _call(tmp_path, command, write=None):
    """run_windows_command with a stand-in for every tool: (response, the
    names find_tool was asked for, the argv that ran). A call refused before
    anything ran answers its refusal, marked refused."""
    exe = tmp_path / "Tools" / "tool.exe"
    exe.parent.mkdir(exist_ok=True)
    exe.write_bytes(b"MZ-tool")
    asked: list = []
    calls: list = []
    run = srv.create_server()._tool_manager._tools["run_windows_command"].fn.__wrapped__
    with (
        patch(
            "wintools_mcp.tools.generic.find_tool",
            side_effect=lambda name: asked.append(name) or str(exe),
        ),
        patch(
            "wintools_mcp.executor.subprocess.Popen",
            side_effect=_popen(write, calls=calls),
        ),
    ):
        try:
            resp = run(purpose="row", command=command)
        except Refusal as e:
            resp = {"refused": True, **e.payload()}
    return resp, asked, [c[0] for c in calls]


def _csv(cmd, kw):
    """The tool writes a CSV into its --csv folder (a relative one is in its run's folder)."""
    if "--csv" in cmd:
        folder = Path(kw["cwd"], cmd[cmd.index("--csv") + 1])
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "out.csv").write_text("a,b\n")


@pytest.mark.parametrize(
    "name, binary",
    [("strings", "strings64.exe")],
)
def test_a_catalog_name_runs_as_its_binary(case, tmp_path, name, binary):  # noqa: F811
    args = ["-accepteula", "-nobanner"]
    resp, asked, ran = _call(tmp_path, [name, *args])
    assert resp["success"] is True, resp
    assert asked == [binary] and ran[0][1:] == args


@pytest.mark.parametrize(
    "binary, flag",
    [("PECmd.exe", "-d"), ("SrumECmd.exe", "-f")],
)
def test_a_tool_named_by_its_binary_gets_its_csv_folder(case, tmp_path, binary, flag):  # noqa: F811
    """The ingest's own call form: the tool writes its CSVs into the run's
    folder, which the response names."""
    ev = _evtx(case)
    resp, asked, ran = _call(tmp_path, [binary, flag, str(ev)], write=_csv)
    assert resp["success"] is True, resp
    argv = ran[0]
    assert "--csv" in argv, argv  # without its catalog entry, no CSV folder
    assert argv[argv.index("--csv") + 1] == str(case / resp["op_folder"])
    assert resp["csv_output_dir"] == resp["op_folder"]


def test_the_catalog_resolves_a_name_or_a_binary_in_any_folder():
    from wintools_mcp.catalog import get_tool_def

    assert get_tool_def("strings").binary == "strings64.exe"
    assert get_tool_def("strings64.exe").name == "strings"
    assert get_tool_def("C:\\Tools\\EZ\\PECmd.exe").name == "PECmd"
    assert get_tool_def("powershell.exe") is None  # a script's interpreter is no tool


def test_a_former_script_tool_is_not_in_the_catalog(case, tmp_path):  # noqa: F811
    resp, asked, ran = _call(tmp_path, ["Get-InjectedThreadEx", "-Aggressive"])
    assert resp["refused"] and asked == [] and ran == [], resp
    assert "not in the approved tool catalog" in resp["error"], resp
    assert "list_windows_tools" in resp["next_step"]
