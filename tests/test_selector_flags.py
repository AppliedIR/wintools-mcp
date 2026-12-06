"""A flag that picks what a tool scans (autorunsc's -a categories) takes
no path: its value isn't an input file, so it
isn't refused as one that can't be found, and the tool runs. Popen is
replaced; no process starts.
"""

from __future__ import annotations

import pytest
from test_csv_switch import _offline_system
from test_run_records import _entries, _run, case, tools  # noqa: F401  (fixtures)


@pytest.fixture
def more_tools(tools, tmp_path):  # noqa: F811
    out = dict(tools)
    for name in ("autorunsc",):
        exe = tmp_path / "Tools" / f"{name}.exe"
        exe.write_bytes(b"MZ-" + name.encode())
        out[name] = str(exe)
    return out


@pytest.mark.parametrize(
    "tool, args",
    [
        ("autorunsc", ["-accepteula", "-a", "*", "-c", "-h", "-z", "WIN", "USER"]),
    ],
)
def test_a_selector_flags_value_is_not_an_input(
    case,  # noqa: F811
    more_tools,
    tool,
    args,
    monkeypatch,
):
    # the account has accepted the EULA: otherwise the EULA note runs whoami
    # through the replaced Popen first, subprocess.run can't unpack the fake's
    # communicate(), and the tool's own call never happens
    from wintools_mcp.tools import generic

    monkeypatch.setattr(generic, "eula_accepted", lambda key: True)
    system = _offline_system(case)
    args = [system.get(a, a) for a in args]
    calls: list = []
    resp = _run(more_tools, tool, calls=calls, command=[tool, *args])
    assert resp["success"] is True and len(calls) == 1, resp
    ((argv, _),) = calls
    assert argv[1:] == args  # exactly as given, -a's "*" included
    (entry,) = _entries(case)
    # -z's two folders are what autorunsc reads (Sysinternals' Autoruns page):
    # parsed inputs (0.6.6.3, item 2); -a's "*" is a selector, not a path
    assert [(i["sift_path"], i["found"]) for i in entry["inputs"]] == [
        ("evidence/Windows", "parsed"),
        ("evidence/Users/u", "parsed"),
    ]
