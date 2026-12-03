"""A call that can't go ahead is refused, with its next step; a started run's
failure is that run's data.

- A refused call's reply is flagged isError and is one JSON object: the
  error, the next step, and the audit id it is recorded under. In a case it
  is answered before the run's job starts, so no job is left to poll.
- A run that started and failed answers as a failed run: an unexpected
  failure names its type only (its text can carry a path) and says to tell
  the examiner; a refusal raised in the run keeps its next step.
- An unexpected failure has sift-common's text and fields (code
  internal_error, error_type). A list or check tool, or KAPE's module
  listing, that fails unexpectedly is refused that way, and recorded; with
  no case active it is refused the same way, with no audit id, and nothing
  is written. So is a run whose checks raise unexpectedly (a folder or path
  it can't read, the tool's lookup): in a case before its job starts.
- A tool with nothing to say for its arguments (suggest_windows_tools,
  list_kape_targets) refuses with the argument to change, or what to tell
  the examiner.

The share is a local folder that is the active case; no process starts.
Values are synthetic.
"""

from __future__ import annotations

import json
import pathlib
import shutil
import subprocess

import anyio
import pytest
from test_run_records import _entries, case  # noqa: F401  (fixture)

from wintools_mcp import jobs, security
from wintools_mcp import server as srv
from wintools_mcp.refusal import Refusal, unexpected
from wintools_mcp.tools import discovery, generic


@pytest.fixture(autouse=True)
def _no_jobs():
    jobs.clear()
    yield
    jobs.clear()


def test_a_refused_run_is_flagged_recorded_and_never_a_job(case):  # noqa: F811
    server = srv.create_server()
    args = {"command": ["strings", r"\\evilhost\share\x.bin"], "purpose": "row"}
    result = anyio.run(server.call_tool, "run_windows_command", args)
    assert result.isError is True
    sent = json.loads(result.content[0].text)
    assert "another system (evilhost)" in sent["error"], sent
    assert sent["next_step"] == "change command as the error says"
    assert jobs._jobs == {}  # answered before the job started
    (entry,) = _entries(case)
    assert entry["audit_id"] == sent["audit_id"]
    assert entry["result_summary"]["error"] == sent["error"]
    assert entry["result_summary"]["next_step"] == sent["next_step"]


def _finished(work) -> dict:
    """jobs.start on ``work``: its reply, and the job's state."""

    async def main():
        reply = await jobs.start("strings", "r1", "op", work)
        return reply, jobs._jobs["r1"].state

    return anyio.run(main)


def test_a_started_runs_unexpected_failure_is_its_data():
    async def work(began):
        began()
        raise RuntimeError("cannot read C:\\case\\secret-name.bin")

    reply, state = _finished(work)
    assert state == "failed" and reply["success"] is False
    assert reply["error"] == "An unexpected RuntimeError stopped this call."
    assert reply["code"] == "internal_error" and reply["error_type"] == "RuntimeError"
    assert "secret-name" not in json.dumps(reply)
    assert reply["next_step"].startswith("tell the examiner:")


def test_a_refusal_raised_in_a_started_run_keeps_its_next_step():
    async def work(began):
        began()
        raise Refusal("the run's folder is gone", "call run_windows_command again")

    reply, state = _finished(work)
    assert state == "failed" and reply == {
        "success": False,
        "error": "the run's folder is gone",
        "next_step": "call run_windows_command again",
    }


def test_suggest_with_no_artifact_type_names_the_argument(monkeypatch):
    monkeypatch.setattr(discovery, "fk_loader", object())
    with pytest.raises(Refusal) as refused:
        discovery.suggest_tools("")
    assert refused.value.next_step.startswith("send artifact_type")


def test_suggest_without_forensic_knowledge_tells_the_examiner(monkeypatch):
    monkeypatch.setattr(discovery, "fk_loader", None)
    with pytest.raises(Refusal) as refused:
        discovery.suggest_tools("evtx")
    assert refused.value.next_step.startswith("tell the examiner:")


def test_kape_targets_are_refused_with_the_listing_to_ask_for():
    fn = srv.create_server()._tool_manager._tools["list_kape_targets"].fn.__wrapped__
    with pytest.raises(Refusal) as refused:
        fn(list_type="targets")
    assert refused.value.next_step == 'send list_type "modules"'


# --- an unexpected failure, in sift-common's form ----------------------------------


SHARED = {  # row: (unexpected()'s keywords, its error)
    "bare": ({}, "An unexpected RuntimeError stopped this call."),
    "recorded": (
        {"audit_id": "a-1"},
        "An unexpected RuntimeError stopped this call; it's recorded in the "
        "audit trail (audit_id a-1).",
    ),
    "not-saved": (
        {"audit_id": None},
        "An unexpected RuntimeError stopped this call; its audit entry may not "
        "have been saved.",
    ),
    "no-case": (
        {"audit_id": None, "audit_kind": "no_case"},
        "An unexpected RuntimeError stopped this call; it isn't in the audit trail.",
    ),
}


@pytest.mark.parametrize("row", SHARED)
def test_an_unexpected_failure_has_sift_commons_text_and_fields(row):
    kw, error = SHARED[row]
    exc = RuntimeError("C:\\case\\secret-name")
    sent = unexpected("srv", "a_tool", exc, **kw).payload()
    assert "secret-name" not in json.dumps(sent)
    assert sent.pop("error") == error
    assert sent.pop("next_step") == (
        "tell the examiner: an unexpected RuntimeError stopped a_tool in srv"
    )
    assert sent.pop("code") == "internal_error"
    assert sent.pop("error_type") == "RuntimeError"
    assert sent == {k: v for k, v in kw.items() if k != "audit_kind"}


LISTS = {  # tool: (the discovery function it calls, its arguments)
    "list_windows_tools": ("list_available_tools", {}),
    "list_missing_windows_tools": ("list_missing_tools", {}),
    "check_windows_tools": ("check_tools", {"tool_names": ["strings"]}),
}


def _unexpected_reply(case, server, name, args, kind) -> dict:  # noqa: F811
    """The flagged reply to a call that failed unexpectedly: sift-common's
    form, recorded under its audit id, naming the type only. One that
    escapes as an exception is that reply missing: an assert names it."""
    try:
        result = anyio.run(server.call_tool, name, args)
    except Exception as e:  # noqa: BLE001 - unstructured: not the reply asked for
        result = e
    assert not isinstance(result, Exception), (
        f"{name} raised {type(result).__name__}, not a flagged reply: {result}"
    )
    assert result.isError is True, result
    sent = json.loads(result.content[0].text)
    assert sent["code"] == "internal_error" and sent["error_type"] == kind, sent
    assert sent["error"] == (
        f"An unexpected {kind} stopped this call; it's recorded in the audit "
        f"trail (audit_id {sent['audit_id']})."
    )
    assert sent["next_step"] == (
        f"tell the examiner: an unexpected {kind} stopped {name} in wintools-mcp"
    )
    (entry,) = _entries(case)
    assert entry["audit_id"] == sent["audit_id"] and entry["tool"] == name
    return sent


@pytest.mark.parametrize("name", LISTS)
def test_a_list_or_check_tool_that_raises_answers_with_its_type_only(
    case,  # noqa: F811
    monkeypatch,
    name,
):
    fn_name, args = LISTS[name]

    def fails(*a, **k):
        raise PermissionError(13, "Access is denied", "C:\\Tools\\secret-name")

    monkeypatch.setattr(discovery, fn_name, fails)
    server = srv.create_server()
    sent = _unexpected_reply(case, server, name, args, "PermissionError")
    assert "secret-name" not in json.dumps(sent) and "denied" not in json.dumps(sent)


KAPE = "C:\\Tools\\secret-name\\kape.exe"
MLIST_FAILS = {  # how KAPE's module listing fails: what its start raises
    "timeout": lambda argv: subprocess.TimeoutExpired(argv, 30),
    "denied": lambda argv: PermissionError(13, "Access is denied", KAPE),
}


@pytest.mark.parametrize("how", MLIST_FAILS)
def test_a_kape_listing_that_fails_answers_with_its_type_only(
    case,  # noqa: F811
    monkeypatch,
    how,
):
    exc = MLIST_FAILS[how]([KAPE, "--mlist"])
    kind = type(exc).__name__
    real_which, real_run = shutil.which, subprocess.run

    def which(name, *a, **k):
        return KAPE if name.startswith("kape") else real_which(name, *a, **k)

    def run(argv, *a, **k):
        if argv == [KAPE, "--mlist"]:
            raise exc
        return real_run(argv, *a, **k)

    monkeypatch.setattr(shutil, "which", which)
    monkeypatch.setattr(subprocess, "run", run)
    server = srv.create_server()
    sent = _unexpected_reply(case, server, "list_kape_targets", {}, kind)
    assert "secret-name" not in json.dumps(sent) and "--mlist" not in json.dumps(sent)
    assert "denied" not in json.dumps(sent)


def _denied(*a, **k):
    raise OSError(5, "Access is denied", "C:\\case\\secret-name")


def _exists_denied(monkeypatch):
    """Path.exists raises for the listed input only."""
    real = pathlib.Path.exists

    def exists(self, *a, **k):
        if self.name == "probe.bin":
            _denied()
        return real(self, *a, **k)

    monkeypatch.setattr(pathlib.Path, "exists", exists)


RUN = "run_windows_command"
CHECK_RAISES = {  # row: (the tool, its arguments, what makes its check raise)
    "tool-lookup": (
        RUN,
        {"command": ["strings", "-a"], "purpose": "row"},
        lambda mp: mp.setattr(generic, "check_command", _denied),
    ),
    "run-folder": (
        RUN,
        {"command": ["strings", "-a"], "purpose": "row"},
        lambda mp: mp.setattr(generic, "free_folder", _denied),
    ),
    "relative-path": (
        RUN,
        {"command": ["strings", "x.bin"], "purpose": "row"},
        lambda mp: mp.setattr(srv, "_seen", _denied),
    ),
    "listed-input": (
        RUN,
        {"command": ["strings", "-a"], "purpose": "row", "input_files": ["probe.bin"]},
        _exists_denied,
    ),
    "scan-directory": (
        "batch_scan",
        {"tool": "strings"},
        lambda mp: mp.setattr(security, "validate_input_path", _denied),
    ),
}


@pytest.mark.parametrize("row", CHECK_RAISES)
def test_a_check_that_raises_answers_with_its_type_only_and_starts_no_run(
    case,  # noqa: F811
    monkeypatch,
    row,
):
    """A check before the run that fails unexpectedly is refused in
    sift-common's form, recorded under the run's audit id; no run starts."""
    name, args, raises = CHECK_RAISES[row]
    if name == "batch_scan":
        args = {**args, "directory": str(case / "evidence")}
    raises(monkeypatch)
    server = srv.create_server()
    sent = _unexpected_reply(case, server, name, args, "OSError")
    assert "secret-name" not in json.dumps(sent) and "denied" not in json.dumps(sent)
    assert jobs._jobs == {}  # answered before the job started


def test_without_a_case_a_failing_tool_says_so_and_writes_no_entry(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    for name in ("VHIR_CASE_DIR", "VHIR_SHARE_ROOT", "VHIR_ACTIVE_CASE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("VHIR_AUDIT_DIR", raising=False)

    def fails(*a, **k):
        raise PermissionError(13, "Access is denied", "C:\\Tools\\secret-name")

    monkeypatch.setattr(discovery, "list_available_tools", fails)
    server = srv.create_server()
    result = anyio.run(server.call_tool, "list_windows_tools", {})
    assert result.isError is True, result
    sent = json.loads(result.content[0].text)
    assert sent["code"] == "internal_error" and sent["error_type"] == "PermissionError"
    assert sent["audit_id"] is None, sent
    assert sent["error"].startswith("An unexpected PermissionError stopped this call")
    assert "recorded in the audit trail" not in sent["error"], sent
    assert sent["next_step"] == (
        "tell the examiner: an unexpected PermissionError stopped "
        "list_windows_tools in wintools-mcp"
    )
    assert "secret-name" not in json.dumps(sent) and "denied" not in json.dumps(sent)
    assert list(tmp_path.rglob("*.jsonl")) == []  # no case: no entry anywhere
