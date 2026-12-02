"""A call that can't go ahead is refused, with its next step; a started run's
failure is that run's data.

- A refused call's reply is flagged isError and is one JSON object: the
  error, the next step, and the audit id it is recorded under. In a case it
  is answered before the run's job starts, so no job is left to poll.
- A run that started and failed answers as a failed run: an unexpected
  failure names its type only (its text can carry a path) and says to tell
  the examiner; a refusal raised in the run keeps its next step.
- A tool with nothing to say for its arguments (suggest_windows_tools,
  list_kape_targets) refuses with the argument to change, or what to tell
  the examiner.

The share is a local folder that is the active case; no process starts.
Values are synthetic.
"""

from __future__ import annotations

import json

import anyio
import pytest
from test_run_records import _entries, case  # noqa: F401  (fixture)

from wintools_mcp import jobs
from wintools_mcp import server as srv
from wintools_mcp.refusal import Refusal
from wintools_mcp.tools import discovery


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
    what = "wintools-mcp failed unexpectedly on strings (RuntimeError)"
    assert reply["error"] == what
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
