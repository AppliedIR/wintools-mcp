"""A long run in a case: answered within a wait, then polled with
get_windows_run; its result is kept in wintools' memory.

- A run longer than the wait answers {state: running, run_id, op_folder,
  message}; get_windows_run(run_id) gives its reply once done, under the
  run's own audit id. A run done within the wait answers as before. The
  checks before a run count against the same wait; one that never ends
  fails the run at the run's own time limit, the run's one audit entry.
  The failed run leaves the queue at once; its audit write gets a fixed
  bound (RECORD_SECONDS, 30 s), whatever the run's limit, even 0, and past
  it the reply has no audit_id and says the entry was not written in time
  but may still be, under the run id. A check still recording its refusal
  holds the run and the call no longer. The limit is checked only once the
  call's wait ends, so each tool's description says the failure can take up
  to the longer of its limit and that wait, plus that bound, to report.
- With the queue full, a check's refusal still being written as the wait
  ends gets the same fixed bound: on a share that answers, the reply is
  that refusal with its audit_id, and a poll of the run id gives it; on a
  stalled share the call answers within the wait plus that bound. A refusal
  that was its call's reply counts as delivered, so it never costs an
  unpolled run its reply.
- Checks are counted from the call that reserves them, before their threads
  start, and while those threads live (a call let go of them): at the worker
  thread limit a new run is refused, starts none, and the refusal is one
  line in wintools' own log. Calls arriving together never pass the limit.
- A done run gives its reply whatever the wait, even one that ends just as
  the wait runs out.
- A poll after a gateway reconnect still gets the reply. After a wintools
  restart, or once the run is no longer kept, the poll says wintools has no
  record of it. Finished runs are kept up to a cap, counted as a run
  finishes and as a reply is delivered: delivered ones go first, then the
  oldest finished. A run a call is waiting on is never let go before its
  reply is given, and callers that give up never keep more than the cap.
- Polls write nothing to the audit; only the run's own entry is there. The
  pending-hash markers come with the first delivery only.
- Runs go one at a time: a second is queued, a poll answers at once while
  the first runs, and a run past the queue's limit is refused and never
  runs: its check is cancelled, and nothing is recorded under its run id.
- A catalog tool's own time limit (KAPE's 1800 s) is the run's.
Tools are stand-ins that sleep; values are synthetic.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import anyio
import pytest
from test_batch_scan import _entries, case  # noqa: F401 - fixtures

from wintools_mcp import jobs, operation, security
from wintools_mcp import server as srv
from wintools_mcp.audit import AuditWriter
from wintools_mcp.refusal import Refusal
from wintools_mcp.tools import generic


@pytest.fixture(autouse=True)
def _short_wait(monkeypatch):
    monkeypatch.setattr(jobs, "WAIT_SECONDS", 0.5)
    jobs.clear()
    yield
    jobs.clear()


@pytest.fixture
def runs(monkeypatch):
    """Each run sleeps `seconds[tag]` (default 1.5) in its thread and writes
    one output file; spans and timeouts are recorded per tag."""
    state = {"seconds": {}, "spans": {}, "timeouts": {}, "lock": threading.Lock()}
    monkeypatch.setattr(generic, "find_tool", lambda name: f"C:/Tools/{name}")
    monkeypatch.setattr(generic, "eula_accepted", lambda key: True, raising=False)

    def execute(command, **k):
        tag = command[-1]
        state["timeouts"][tag] = k.get("timeout")
        start = time.monotonic()
        time.sleep(state["seconds"].get(tag, 1.5))
        if k.get("save_dir"):
            (Path(k["save_dir"]) / f"{tag}.out").write_bytes(b"x" * 100)
        with state["lock"]:
            state["spans"][tag] = (start, time.monotonic())
        out = f"ran {tag}\n"
        return {"exit_code": 0, "stdout": out, "stderr": "", "command": list(command),
                "stdout_total_bytes": len(out)}  # fmt: skip

    monkeypatch.setattr(generic, "execute", execute)
    return state


def _text(result):
    return json.loads(result[0].text)


async def _run(server, tag, tool="strings"):
    return _text(await server.call_tool(
        "run_windows_command", {"command": [tool, tag], "purpose": "run"}))  # fmt: skip


async def _poll(server, run_id, wait=5):
    return _text(
        await server.call_tool("get_windows_run", {"run_id": run_id, "wait": wait})
    )


# A poll's state while the run's reply is not in yet ("failing": failed, its
# audit entry still being written)
PENDING = ("queued", "running", "failing")


async def _done(server, run_id):
    """Poll (each waits at most jobs.WAIT_SECONDS) until the reply is in."""
    for _ in range(40):
        got = await _poll(server, run_id)
        if got.get("state") not in PENDING:
            return got
    raise AssertionError(f"{run_id} never finished")


def test_a_long_run_answers_running_then_its_reply(case, runs):  # noqa: F811
    server = srv.create_server()
    seen = {}

    async def main():
        seen["first"] = await _run(server, "A")
        seen["final"] = await _done(server, seen["first"]["run_id"])

    anyio.run(main)
    first, final = seen["first"], seen["final"]
    assert first["state"] == "running" and first["op_folder"].endswith(first["run_id"])
    assert (
        "get_windows_run" in first["message"]
        and "survives a gateway restart" in first["message"]
    )
    assert final["success"] is True and final["audit_id"] == first["run_id"]
    (entry,) = [e for e in _entries(case) if e["tool"] == "run_windows_command"]
    assert entry["audit_id"] == first["run_id"]


def test_a_check_that_stalls_never_holds_the_reply(case, monkeypatch):  # noqa: F811
    """A check before the run that takes longer than the wait (a share that
    stalls, a slow tool lookup) counts against that same wait: the call
    answers with the run id, and the check's refusal is that run's reply."""
    release = threading.Event()

    def stalls(command, op_dir=None):
        release.wait(3)
        raise Refusal("the tool lookup stalled", "change command")

    monkeypatch.setattr(generic, "check_command", stalls)
    server = srv.create_server()
    seen = {}

    async def main():
        began = time.monotonic()
        try:
            result = await server.call_tool(
                "run_windows_command", {"command": ["strings", "A"], "purpose": "run"}
            )
        finally:
            seen["took"] = time.monotonic() - began
            release.set()
        assert seen["took"] < 2, seen  # the wait is 0.5 s; the check, 3 s
        seen["first"] = _text(result)
        seen["final"] = await _done(server, seen["first"]["run_id"])

    anyio.run(main)
    first = seen["first"]
    assert first["state"] == "queued" and first["op_folder"].endswith(first["run_id"])
    assert seen["final"] == {
        "success": False,
        "error": "the tool lookup stalled",
        "next_step": "change command",
    }
    assert jobs._jobs[first["run_id"]].state == "failed"


NEVER_ENDS = {  # tool: (its arguments, with a 1 s time limit; the check that hangs)
    "run_windows_command": (
        {"command": ["strings", "A"], "purpose": "run", "timeout": 1},
        lambda mp, hang: mp.setattr(generic, "check_command", hang),
    ),
    "batch_scan": (
        {"tool": "strings", "timeout": 1},
        lambda mp, hang: mp.setattr(security, "validate_input_path", hang),
    ),
}


def _never_ends(case_dir, monkeypatch, name, raises=ValueError):
    """The tool's arguments, with its check hung until the returned release
    is set; ended is set once the check's thread has ended. Released, the
    check raises ``raises``: a ValueError refuses as run_windows_command's
    records a refusal; a RuntimeError is one no check expects, recorded by
    preflight."""
    release, ended = threading.Event(), threading.Event()

    def hang(*a, **k):
        release.wait(30)
        raise raises("released")

    real = srv._job_run

    def job_run(*a, **k):
        try:
            return real(*a, **k)
        finally:
            ended.set()

    args, stall = NEVER_ENDS[name]
    if name == "batch_scan":
        folder = case_dir / "evidence"
        folder.mkdir()
        args = {**args, "directory": str(folder)}
    monkeypatch.setattr(generic, "find_tool", lambda binary: f"C:/Tools/{binary}")
    monkeypatch.setattr(srv, "_job_run", job_run)
    stall(monkeypatch, hang)
    return args, release, ended


@pytest.mark.parametrize("name", NEVER_ENDS)
def test_a_check_that_never_ends_fails_the_run_at_its_time_limit(
    case,  # noqa: F811
    monkeypatch,
    name,
):
    """A check before the run that never returns (a share that never
    answers) holds the run no longer than the run's own time limit: a poll
    then shows the run failed, with why and a next step, never queued. That
    failure is the run's one audit entry, under its run id: the check's own
    refusal, once it ends, is not recorded."""
    args, release, ended = _never_ends(case, monkeypatch, name)
    server = srv.create_server()
    seen = {}

    async def main():
        began = time.monotonic()
        try:
            seen["first"] = _text(await server.call_tool(name, args))
            seen["final"] = await _done(server, seen["first"]["run_id"])
        finally:
            seen["took"] = time.monotonic() - began
            release.set()

    anyio.run(main)
    assert ended.wait(5), "the check's thread never ended"
    first, final = seen["first"], seen["final"]
    run_id = first["run_id"]
    assert first["state"] == "queued", first
    assert seen["took"] < 5, seen  # the limit is 1 s; the check, 30 s
    assert final["success"] is False, final
    assert set(final) == {"success", "error", "next_step", "audit_id"}, final
    assert final["audit_id"] == run_id, final
    assert "1-second time limit" in final["error"], final
    assert final["next_step"].startswith("tell the examiner:"), final
    assert jobs._jobs[run_id].state == "failed"
    assert jobs.waiting() == 0  # it no longer counts toward the queue's limit
    recorded = [(e["tool"], e["audit_id"], e["result_summary"]) for e in _entries(case)]
    assert recorded == [
        (name, run_id, {"error": final["error"], "next_step": final["next_step"]})
    ]


@pytest.mark.parametrize("name", NEVER_ENDS)
def test_a_time_limit_failure_reports_failing_until_its_entry_is_written(
    case,  # noqa: F811
    monkeypatch,
    name,
):
    """At the run's time limit the run is failed and out of the queue, and
    its audit entry is still being written (held here): a poll then says
    "failing", with no success and a message to poll again, never "failed",
    a word for a run that is done. Once the entry is written, a poll gives
    the run's reply: why it failed, under its audit id."""
    args, release, ended = _never_ends(case, monkeypatch, name, raises=RuntimeError)
    held, real = threading.Event(), AuditWriter.log

    def log(self, *a, **entry):
        held.wait(30)
        return real(self, *a, **entry)

    monkeypatch.setattr(AuditWriter, "log", log)
    server = srv.create_server()
    seen = {}

    async def main():
        try:
            seen["first"] = _text(await server.call_tool(name, args))
            job = jobs._jobs[seen["first"]["run_id"]]
            for _ in range(100):  # the run's 1 s time limit comes
                if job.state == "failed":
                    break
                await asyncio.sleep(0.05)
            seen["mid"] = await _poll(server, job.run_id, wait=0)
            held.set()
            seen["final"] = await _done(server, job.run_id)
        finally:
            held.set()
            release.set()

    anyio.run(main)
    assert ended.wait(5), "the check's thread never ended"
    run_id, mid, final = seen["first"]["run_id"], seen["mid"], seen["final"]
    assert mid["state"] == "failing" and "success" not in mid, mid
    assert mid["run_id"] == run_id, mid
    assert "get_windows_run(run_id) again" in mid["message"], mid
    assert final["success"] is False and final["audit_id"] == run_id, final
    assert "1-second time limit" in final["error"], final


def test_the_running_message_and_get_windows_runs_description_name_failing():
    """A client following a run reads its state: "failing" is named as not
    done yet, beside queued and running, wherever the states are listed."""
    server = srv.create_server()
    tools = {t.name: t for t in anyio.run(server.list_tools)}
    said = " ".join(tools["get_windows_run"].description.split())
    assert "failing" in said, said
    running = jobs.Job("r1", "strings", "op", state="running")
    assert "failing" in jobs.running_reply(running)["message"]


def test_a_run_runs_the_file_its_check_found(case, runs, monkeypatch):  # noqa: F811
    """A case run looks its tool up when it is asked for and again when it
    starts, never a third time: the file that runs is the one the start's
    check found, whatever a later lookup would answer."""
    asked = []

    def find_tool(name):
        asked.append(name)
        return f"C:/Tools{len(asked)}/{name}"

    monkeypatch.setattr(generic, "find_tool", find_tool)
    ran = []
    execute = generic.execute
    monkeypatch.setattr(
        generic,
        "execute",
        lambda command, **k: ran.append(command[0]) or execute(command, **k),
    )
    runs["seconds"]["one"] = 0.1
    seen = {}

    async def main():
        server = srv.create_server()
        first = await _run(server, "one")
        seen["final"] = (
            await _done(server, first["run_id"]) if "run_id" in first else first
        )

    anyio.run(main)
    assert seen["final"]["success"] is True, seen["final"]
    assert asked == ["strings64.exe", "strings64.exe"], asked
    assert ran == ["C:/Tools2/strings64.exe"], ran


def test_a_batch_runs_one_tool_file_for_every_file_and_records_it(
    case,  # noqa: F811
    runs,
    monkeypatch,
):
    """A case batch looks its tool up when it is asked for and again when it
    starts, never per file: every file runs the file the start's check
    found, and the reply records that file."""
    asked = []

    def find_tool(name):
        asked.append(name)
        return f"C:/Tools{len(asked)}/{name}"

    monkeypatch.setattr(generic, "find_tool", find_tool)
    ran = []
    execute = generic.execute
    monkeypatch.setattr(
        generic,
        "execute",
        lambda command, **k: ran.append(command[0]) or execute(command, **k),
    )
    folder = case / "evidence" / "dlls"
    folder.mkdir(parents=True)
    for name in ("a.dll", "b.dll", "c.dll"):
        (folder / name).write_bytes(b"MZ" + name.encode())
        runs["seconds"][str(folder / name)] = 0.05
    seen = {}

    async def main():
        server = srv.create_server()
        first = _text(await server.call_tool(
            "batch_scan", {"tool": "sigcheck", "directory": str(folder)}))  # fmt: skip
        seen["final"] = (
            await _done(server, first["run_id"]) if "run_id" in first else first
        )

    anyio.run(main)
    final = seen["final"]
    assert len(final["results"]) == 3 and not final.get("errors"), final
    assert asked == ["sigcheck.exe", "sigcheck.exe"], asked
    assert ran == ["C:/Tools2/sigcheck.exe"] * 3, ran
    assert final["resolved_path"] == "C:/Tools2/sigcheck.exe", final


class _RecordedFutures:
    """server's asyncio, recording each future ensure_future makes."""

    def __init__(self):
        self.made = []

    def __getattr__(self, name):
        return getattr(asyncio, name)

    def ensure_future(self, aw):
        future = asyncio.ensure_future(aw)
        self.made.append(future)
        return future


@pytest.mark.parametrize("name", NEVER_ENDS)
def test_a_call_refused_with_the_queue_full_records_nothing_and_its_check_is_cancelled(
    case,  # noqa: F811
    monkeypatch,
    name,
):
    """A call whose check is still going as the wait ends, with the queue
    full, is refused: that refusal names no run, so nothing is recorded under
    the run id it was given, even once the check ends; the check's task is
    cancelled."""
    args, release, ended = _never_ends(case, monkeypatch, name)
    monkeypatch.setattr(jobs, "QUEUE_LIMIT", 0)
    futures = _RecordedFutures()
    monkeypatch.setattr(srv, "asyncio", futures)
    server = srv.create_server()
    seen = {}

    async def main():
        try:
            seen["reply"] = _text(await server.call_tool(name, args))
            await asyncio.sleep(0.1)  # a cancel is done by the next steps
            seen["cancelled"] = [f.cancelled() for f in futures.made]
        finally:
            release.set()

    anyio.run(main)
    assert ended.wait(5), "the check's thread never ended"
    assert seen["reply"] == {
        "success": False,
        "state": "failed",
        "error": "0 runs are waiting already: try again once one is done "
        "(get_windows_run tells when)",
    }
    assert seen["cancelled"] == [True]  # the check's task, and only it
    assert _entries(case) == []  # nothing under a run id no reply named
    assert jobs._jobs == {}


def _unwritten(run_id):
    """True whether or not the write given up on lands later."""
    return (
        "the audit entry was not written in time (the case share did not "
        "answer); if the share recovers it may still be written under run_id "
        f"{run_id}"
    )


def _time_limit_failure(name, run_id):
    return (
        f"The checks before this {name} run didn't end within its 1-second time "
        f"limit: a folder or share it reads didn't answer; {_unwritten(run_id)}"
    )


def _stalled_writes(monkeypatch):
    """The audit writer stalled, as on a case share that doesn't answer: each
    write is noted (its tool and audit id), then waits for the returned
    release and saves nothing."""
    writes, release = [], threading.Event()

    def log(self, *args, **entry):
        writes.append((entry.get("tool"), entry.get("audit_id")))
        release.wait(30)

    monkeypatch.setattr(AuditWriter, "log", log)
    return writes, release


async def _failed_in_time(server, name, args):
    """Call, then note the run at 1.5 s (its time limit is 1 s, and its audit
    write gets RECORD_SECONDS more, set to 1 s by the caller): its state, the
    queue's count, and whether its reply is in; then its reply, once in
    (within 3 s more)."""
    seen = {}
    began = time.monotonic()
    seen["first"] = _text(await server.call_tool(name, args))
    job = jobs._jobs[seen["first"]["run_id"]]
    await asyncio.sleep(1.5 - (time.monotonic() - began))
    seen["mid"] = (job.state, jobs.waiting(), job.done.is_set())
    try:
        await asyncio.wait_for(job.done.wait(), 3)
    except asyncio.TimeoutError:
        pass
    seen["took"] = time.monotonic() - began
    seen["final"] = await _poll(server, job.run_id, wait=0)
    return seen


@pytest.mark.parametrize("name", NEVER_ENDS)
def test_a_time_limit_failure_whose_audit_write_stalls_leaves_the_queue_and_says_so(
    case,  # noqa: F811
    monkeypatch,
    name,
):
    """At the run's time limit the run is failed and out of the queue at
    once, before its audit entry is written. That write, to the case share
    the checks stalled on, gets RECORD_SECONDS (1 s here, as the limit, to
    keep this row short): past it, the reply has no audit_id and says the
    entry was not written in time but may still be, under the run id. The
    check, once it ends (an error no check expects, recorded by preflight),
    records nothing under the run id."""
    args, release, ended = _never_ends(case, monkeypatch, name, raises=RuntimeError)
    writes, release_writes = _stalled_writes(monkeypatch)
    monkeypatch.setattr(jobs, "RECORD_SECONDS", 1.0)
    server = srv.create_server()
    seen = {}

    async def main():
        try:
            seen.update(await _failed_in_time(server, name, args))
        finally:
            release.set()
            release_writes.set()

    anyio.run(main)
    assert seen["mid"] == ("failed", 0, False), seen["mid"]
    assert ended.wait(5), "the check's thread never ended"
    final = seen["final"]
    assert set(final) == {"success", "error", "next_step"}, final  # no audit_id
    assert final["error"] == _time_limit_failure(name, seen["first"]["run_id"])
    assert final["next_step"].startswith("tell the examiner:"), final
    assert seen["took"] < 2.8, seen
    assert writes == [(name, seen["first"]["run_id"])]  # the run's, not the check's


REFUSES_AT_ONCE = {  # the check's own recorded refusal: the write taking the gate
    "run_windows_command": ValueError,  # run_checks' refused()
    "batch_scan": RuntimeError,  # preflight's, for an error no check expects
}


def _refusing(case_dir, monkeypatch, name):
    """The tool's arguments, its check refusing at once and its audit write
    stalled: the check holds the gate as the wait ends."""
    args, release, ended = _never_ends(
        case_dir, monkeypatch, name, raises=REFUSES_AT_ONCE[name]
    )
    release.set()
    writes, release_writes = _stalled_writes(monkeypatch)
    return args, ended, writes, release_writes


@pytest.mark.parametrize("name", NEVER_ENDS)
def test_a_check_recording_its_refusal_at_the_time_limit_fails_the_run_within_it(
    case,  # noqa: F811
    monkeypatch,
    name,
):
    """A check whose refusal is still being recorded as the run's time limit
    comes (its write stalled on the case share) holds the gate, so the call
    writes nothing. The run is failed and out of the queue at once, and the
    check's write gets RECORD_SECONDS (1 s here, to keep this row short):
    past it, the reply has no audit_id and says the entry was not written in
    time but may still be, under the run id."""
    args, ended, writes, release_writes = _refusing(case, monkeypatch, name)
    monkeypatch.setattr(jobs, "RECORD_SECONDS", 1.0)
    server = srv.create_server()
    seen = {}

    async def main():
        try:
            seen.update(await _failed_in_time(server, name, args))
        finally:
            release_writes.set()

    anyio.run(main)
    assert seen["mid"] == ("failed", 0, False), seen["mid"]
    assert ended.wait(5), "the check's thread never ended"
    final = seen["final"]
    assert set(final) == {"success", "error", "next_step"}, final  # no audit_id
    assert final["error"] == _time_limit_failure(name, seen["first"]["run_id"])
    assert seen["took"] < 2.8, seen
    assert writes == [(name, seen["first"]["run_id"])]  # the check's, the only one


@pytest.mark.parametrize("name", NEVER_ENDS)
def test_a_check_recording_its_refusal_with_the_queue_full_answers_within_its_limit(
    case,  # noqa: F811
    monkeypatch,
    name,
):
    """The queue is full and the check is still recording its refusal as the
    wait ends (its write stalled): the write gets the fixed bound for a
    refusal's entry, not the run's own limit, then the call answers, naming
    the run id the entry may yet be recorded under, with no audit_id, and
    says the entry was not written in time but may still be. A poll of that
    run id gives the check's refusal once its write ends."""
    args, ended, writes, release_writes = _refusing(case, monkeypatch, name)
    args = {**args, "timeout": 5}  # the run's limit: 5 s, past the 2 s waited
    monkeypatch.setattr(jobs, "QUEUE_LIMIT", 0)
    monkeypatch.setattr(jobs, "RECORD_SECONDS", 0.2, raising=False)
    server = srv.create_server()
    seen = {}

    async def main():
        call = asyncio.ensure_future(server.call_tool(name, args))
        try:
            # the wait is 0.5 s, then the write gets the fixed bound, 0.2 s
            done, _ = await asyncio.wait({call}, timeout=2)
            seen["answered"] = bool(done)
        finally:
            release_writes.set()
        seen["result"] = await call
        if writes:
            seen["poll"] = await _poll(server, writes[0][1], wait=5)

    anyio.run(main)
    assert seen["answered"], "the call waited on the stalled write"
    assert ended.wait(5), "the check's thread never ended"
    assert len(writes) == 1 and writes[0][0] == name, writes  # the check's
    result = seen["result"]
    assert result.isError is True, result
    assert json.loads(result.content[0].text) == {
        "error": f"This {name} call's checks refused it, and "
        f"{_unwritten(writes[0][1])}",
        "next_step": "tell the examiner: the case share did not answer; once it "
        f"does, call {name} again",
        "run_id": writes[0][1],
    }
    poll = seen["poll"]  # the check's refusal, its write given up by the stub
    assert "state" not in poll and poll["success"] is False, poll
    assert not poll.get("audit_id") and "did not answer" not in poll["error"], poll
    assert jobs.waiting() == 0


def _slow_writes(monkeypatch, seconds):
    """The audit writer slow but answering, as on a busy case share that is
    healthy: each write takes ``seconds``, then is saved."""
    real = AuditWriter.log

    def log(self, *args, **entry):
        time.sleep(seconds)
        return real(self, *args, **entry)

    monkeypatch.setattr(AuditWriter, "log", log)


@pytest.mark.parametrize("name", NEVER_ENDS)
def test_a_refusal_written_slowly_with_the_queue_full_gives_its_audit_id(
    case,  # noqa: F811
    monkeypatch,
    name,
):
    """The queue is full and the check's refusal is still being written as
    the wait ends, on a share that answers: the write takes 2.5 s, the wait
    0.5 s, the run's limit 1 s. The write gets the fixed bound for a
    refusal's entry, whatever the run's limit, so the reply is the check's
    refusal with its audit_id, never that the share did not answer, and
    get_windows_run gives it under that id."""
    args, release, _ = _never_ends(
        case, monkeypatch, name, raises=REFUSES_AT_ONCE[name]
    )
    release.set()
    _slow_writes(monkeypatch, 2.5)
    monkeypatch.setattr(jobs, "QUEUE_LIMIT", 0)
    server = srv.create_server()
    seen = {}

    async def main():
        seen["result"] = await server.call_tool(name, args)
        reply = json.loads(seen["result"].content[0].text)
        if reply.get("audit_id"):
            seen["poll"] = await _poll(server, reply["audit_id"])

    anyio.run(main)
    result = seen["result"]
    assert result.isError is True, result
    text = result.content[0].text
    assert "did not answer" not in text, text
    reply = json.loads(text)
    assert reply.get("audit_id"), reply
    assert [e["audit_id"] for e in _entries(case)] == [reply["audit_id"]]
    assert seen["poll"] == {"success": False, **reply}, seen


def test_refusals_that_were_their_calls_reply_never_cost_an_unpolled_run_its_reply(
    case,  # noqa: F811
    monkeypatch,
):
    """With the queue full, a check's refusal still being written as the
    wait ends, on a share that answers, is its call's reply: it counts as
    delivered, so it goes before any reply no caller has had. KEEP runs
    answered "running" and never polled, then KEEP + 1 such refusals: every
    one of those runs still gives its reply."""
    args, release, _ = _never_ends(
        case, monkeypatch, "run_windows_command", raises=ValueError
    )
    release.set()
    _slow_writes(monkeypatch, 0.4)  # past the 0.2 s wait: the check holds the gate
    server = srv.create_server()
    seen = {}

    async def main():
        monkeypatch.setattr(jobs, "WAIT_SECONDS", 0.0)
        await _unpolled_runs()
        monkeypatch.setattr(jobs, "WAIT_SECONDS", 0.2)
        monkeypatch.setattr(jobs, "QUEUE_LIMIT", 0)
        seen["refusals"] = []
        for _ in range(jobs.KEEP + 1):
            result = await server.call_tool("run_windows_command", args)
            seen["refusals"].append((result.isError, result.content[0].text))
        seen["kept"] = set(jobs._jobs)
        seen["polls"] = [await jobs.poll(f"q{i}", 0) for i in range(jobs.KEEP)]

    try:
        anyio.run(main)
    finally:
        jobs.clear()
    for is_error, text in seen["refusals"]:  # each the check's, with its audit_id
        assert is_error is True and "did not answer" not in text, text
        assert json.loads(text).get("audit_id"), text
    assert {f"q{i}" for i in range(jobs.KEEP)} <= seen["kept"], seen["kept"]
    assert [p.get("run") for p in seen["polls"]] == list(range(jobs.KEEP))


def test_a_batch_scan_with_no_time_left_records_its_failure_on_a_share_that_answers(
    case,  # noqa: F811
    monkeypatch,
):
    """batch_scan's timeout is its time limit: at timeout=0 a check still
    going fails the run at once. Its audit entry, written to a share that
    answers (each write takes 0.3 s), gets RECORD_SECONDS, not the run's
    limit of 0, so the reply has the entry's audit_id, the run id, and never
    says the entry was not written in time."""
    args, release, ended = _never_ends(
        case, monkeypatch, "batch_scan", raises=RuntimeError
    )
    args = {**args, "timeout": 0}
    _slow_writes(monkeypatch, 0.3)
    server = srv.create_server()
    seen = {}

    async def main():
        try:
            seen["first"] = _text(await server.call_tool("batch_scan", args))
            job = jobs._jobs[seen["first"]["run_id"]]
            await asyncio.wait_for(job.done.wait(), 5)
            seen["final"] = await _poll(server, job.run_id, wait=0)
        finally:
            release.set()

    anyio.run(main)
    assert ended.wait(5), "the check's thread never ended"
    run_id, final = seen["first"]["run_id"], seen["final"]
    assert final["audit_id"] == run_id, final
    assert "0-second time limit" in final["error"], final
    assert "did not answer" not in final["error"], final
    assert [e["audit_id"] for e in _entries(case)] == [run_id]


def test_every_audit_write_after_a_run_is_bounded_at_30_seconds():
    """The fixed bound on a run's entry written after it failed or was
    refused, whatever the run's own limit."""
    assert jobs.RECORD_SECONDS == 30.0


def test_calls_arriving_together_at_the_thread_limit_never_pass_it(
    case,  # noqa: F811
    monkeypatch,
):
    """A check counts against the thread limit from the moment its call
    reserves it, before its thread starts: of three calls arriving together
    at a limit of 2, two start a check and exactly one is refused."""
    args, release, _ = _never_ends(case, monkeypatch, "run_windows_command")
    monkeypatch.setattr(jobs, "QUEUE_LIMIT", 0)
    hang, started, ended = generic.check_command, [], []

    def counted(*a, **k):
        started.append(1)
        try:
            return hang(*a, **k)
        finally:
            ended.append(1)

    monkeypatch.setattr(generic, "check_command", counted)
    server = srv.create_server()
    seen = {}

    async def main():
        anyio.to_thread.current_default_thread_limiter().total_tokens = 2
        try:
            seen["replies"] = await asyncio.gather(
                *(server.call_tool("run_windows_command", args) for _ in range(3))
            )
        finally:
            release.set()

    anyio.run(main)
    for _ in range(100):  # the released checks end
        if len(ended) == len(started):
            break
        time.sleep(0.05)
    refused = [r for r in seen["replies"] if getattr(r, "isError", False)]
    assert len(refused) == 1, seen["replies"]
    error = json.loads(refused[0].content[0].text)["error"]
    assert error.startswith("2 checks of earlier runs are still waiting"), error
    assert len(started) == 2, started


def test_checks_still_going_at_the_thread_limit_refuse_new_runs(
    case,  # noqa: F811
    monkeypatch,
    caplog,
):
    """Checks a call let go (the queue was full) keep their threads while a
    share stalls. Once as many checks are still going as there are worker
    threads, a new run is refused, saying the case share did not answer, and
    starts no check: hung threads never grow without bound. No case entry
    can be written; the refusal is one line in wintools' own log."""
    caplog.set_level(logging.WARNING, logger="wintools_mcp")
    args, release, _ = _never_ends(case, monkeypatch, "run_windows_command")
    monkeypatch.setattr(jobs, "QUEUE_LIMIT", 0)
    hang, started, ended = generic.check_command, [], []

    def counted(*a, **k):
        started.append(1)
        try:
            return hang(*a, **k)
        finally:
            ended.append(1)

    monkeypatch.setattr(generic, "check_command", counted)
    server = srv.create_server()
    seen = {}

    async def main():
        anyio.to_thread.current_default_thread_limiter().total_tokens = 2
        try:
            seen["let go"] = [
                _text(await server.call_tool("run_windows_command", args))
                for _ in range(2)
            ]
            seen["third"] = await server.call_tool("run_windows_command", args)
        finally:
            release.set()

    anyio.run(main)
    for _ in range(100):  # the released checks end
        if len(ended) == len(started):
            break
        time.sleep(0.05)
    assert len(started) == 2, started  # the third call started no check
    assert all("waiting already" in r["error"] for r in seen["let go"]), seen
    third = seen["third"]
    assert getattr(third, "isError", False) is True, third
    assert json.loads(third.content[0].text) == {
        "error": "2 checks of earlier runs are still waiting on a folder or "
        "share they read: the case share did not answer",
        "next_step": "tell the examiner: the case share did not answer; once it "
        "does, call run_windows_command again",
    }
    assert _entries(case) == []
    assert jobs._jobs == {}
    logged = [
        (r.name, r.levelno, r.getMessage())
        for r in caplog.records
        if r.name.startswith("wintools_mcp") and "still waiting" in r.getMessage()
    ]
    assert logged == [
        (
            "wintools_mcp.server",
            logging.WARNING,
            "run_windows_command refused a new run: 2 checks of earlier runs are "
            "still waiting on a folder or share they read (the worker thread "
            "limit is 2)",
        )
    ]


LIMIT_PLUS = (
    "In a case, checks still going at this limit fail the run; while the case "
    "share does not answer, that failure can take up to the longer of this "
    "limit and the call's wait (60 seconds unless WINTOOLS_WAIT_SECONDS sets "
    "it), plus "
    f"{jobs.RECORD_SECONDS:g} seconds, to report."
)


@pytest.mark.parametrize("name", NEVER_ENDS)
def test_each_long_tool_says_its_failure_can_take_the_limit_or_wait_plus_the_bound(
    case,  # noqa: F811
    name,
):
    """The call waits up to WAIT_SECONDS (60 s) before the run's limit is
    checked, and a run failed then waits up to RECORD_SECONDS more for its
    audit entry: each tool's description says so, in seconds."""
    server = srv.create_server()
    tools = {t.name: t for t in anyio.run(server.list_tools)}
    said = " ".join(tools[name].description.split())  # as one line
    assert LIMIT_PLUS in said, said
    assert "this limit plus" not in said, said
    assert "twice" not in said, said


@pytest.mark.parametrize("name", NEVER_ENDS)
def test_a_limit_shorter_than_the_wait_fails_after_the_wait_plus_the_bound(
    case,  # noqa: F811
    monkeypatch,
    name,
):
    """The call first waits up to WAIT_SECONDS for the checks; only then is
    the run's limit checked, and its entry, on a share that doesn't answer,
    gets RECORD_SECONDS more. With a 1 s limit, a 2 s wait and a 0.5 s bound
    (60 s and 30 s, scaled), the failure comes after the longer of the limit
    and the wait, plus the bound: never within the limit plus the bound."""
    args, release, ended = _never_ends(case, monkeypatch, name, raises=RuntimeError)
    writes, release_writes = _stalled_writes(monkeypatch)
    monkeypatch.setattr(jobs, "WAIT_SECONDS", 2.0)
    monkeypatch.setattr(jobs, "RECORD_SECONDS", 0.5)
    server = srv.create_server()
    seen = {}

    async def main():
        began = time.monotonic()
        try:
            seen["run_id"] = _text(await server.call_tool(name, args))["run_id"]
            job = jobs._jobs[seen["run_id"]]
            await asyncio.wait_for(job.done.wait(), 5)
            seen["took"] = time.monotonic() - began
            seen["final"] = await _poll(server, job.run_id, wait=0)
        finally:
            release.set()
            release_writes.set()

    anyio.run(main)
    assert ended.wait(5), "the check's thread never ended"
    limit, run_id = args["timeout"], seen["run_id"]
    claimed = limit + jobs.RECORD_SECONDS  # the limit plus the bound: 1.5 s
    bound = max(limit, jobs.WAIT_SECONDS) + jobs.RECORD_SECONDS  # 2.5 s
    assert claimed + 0.5 < seen["took"] < bound + 1, seen
    assert seen["final"]["error"] == _time_limit_failure(name, run_id), seen
    assert writes == [(name, run_id)]  # the run's failure, its write given up


def test_a_short_run_answers_as_before(case, runs):  # noqa: F811
    runs["seconds"]["A"] = 0.05
    server = srv.create_server()
    got = anyio.run(_run, server, "A")
    assert got["success"] is True and "state" not in got and "run_id" not in got
    assert got["data"]["stdout"] == "ran A\n"


def test_a_gateway_reconnect_gets_the_reply_and_a_wintools_restart_is_named(
    case,  # noqa: F811
    runs,
):
    server = srv.create_server()
    seen = {}

    async def main():
        seen["first"] = await _run(server, "A")
        run_id = seen["first"]["run_id"]
        await jobs._jobs[run_id].done.wait()
        seen["reconnect"] = await _poll(srv.create_server(), run_id)
        jobs.clear()  # wintools restarted
        seen["restart"] = await _poll(srv.create_server(), run_id)

    anyio.run(main)
    run_id = seen["first"]["run_id"]
    message = seen["first"]["message"]
    assert "survives a gateway restart, but not a wintools restart" in message
    assert seen["reconnect"].get("success") is True
    assert seen["reconnect"]["audit_id"] == run_id
    assert seen["restart"]["state"] == "unknown" and seen["restart"]["error"] == (
        "wintools has no record of this run. It may have restarted, or it let "
        f"the run's reply go after {jobs.KEEP} newer runs finished. "
        f"Check extractions/{run_id}/ and re-run if needed."
    )
    assert not list((case / "extractions").glob("*.state.json"))


def test_a_done_run_gives_its_reply_even_with_no_wait(case, runs):  # noqa: F811
    server = srv.create_server()
    seen = {}

    async def main():
        seen["first"] = await _run(server, "A")
        await jobs._jobs[seen["first"]["run_id"]].done.wait()
        seen["poll"] = await _poll(server, seen["first"]["run_id"], wait=0)

    anyio.run(main)
    assert seen["first"]["state"] == "running"
    assert seen["poll"].get("success") is True
    assert seen["poll"]["audit_id"] == seen["first"]["run_id"]


def test_a_run_ending_as_the_wait_runs_out_gives_its_reply(case, runs, monkeypatch):  # noqa: F811
    server = srv.create_server()
    seen = {}
    real = jobs.asyncio

    async def wait_for(aw, timeout):  # the run ends just as the wait's time is up
        await aw
        raise real.TimeoutError

    async def main():
        seen["first"] = await _run(server, "A")
        monkeypatch.setattr(jobs, "asyncio", SimpleNamespace(
            wait_for=wait_for, shield=real.shield, TimeoutError=real.TimeoutError))  # fmt: skip
        seen["poll"] = await _poll(server, seen["first"]["run_id"])

    anyio.run(main)
    assert seen["first"]["state"] == "running"
    assert seen["poll"].get("success") is True, seen["poll"]
    assert seen["poll"]["audit_id"] == seen["first"]["run_id"]


def test_finished_runs_are_kept_up_to_a_cap_delivered_ones_go_first(
    case,  # noqa: F811
    runs,
    monkeypatch,
):
    monkeypatch.setattr(jobs, "KEEP", 2)
    runs["seconds"].update(A=0.05, C=0.05)
    server = srv.create_server()
    seen = {}

    async def main():
        seen["B"] = await _run(server, "B")  # running: its reply not delivered yet
        await jobs._jobs[seen["B"]["run_id"]].done.wait()
        seen["A"] = await _run(server, "A")  # done within the wait: delivered
        seen["C"] = await _run(server, "C")
        seen["kept"] = set(jobs._jobs)
        seen["A again"] = await _poll(server, seen["A"]["audit_id"])
        seen["B2"] = await _poll(server, seen["B"]["run_id"])

    anyio.run(main)
    b, c = seen["B"]["run_id"], seen["C"]["audit_id"]
    assert seen["kept"] == {b, c}  # A, delivered, went before the older B
    assert seen["A again"]["state"] == "unknown"
    assert "no record of this run" in seen["A again"]["error"]
    assert seen["B2"].get("success") is True and seen["B2"]["audit_id"] == b


async def _unpolled_runs():
    """KEEP runs q0, q1, ... that finish (in that order) after their calls
    answered "running", and are never polled."""
    release = jobs.asyncio.Event()
    for i in range(jobs.KEEP):

        async def quick(began, i=i):
            began()
            await release.wait()
            return {"success": True, "run": i}

        await jobs.start("strings", f"q{i}", "op", quick)
    release.set()
    for i in range(jobs.KEEP):
        await jobs._jobs[f"q{i}"].done.wait()
    assert not any(j.delivered for j in jobs._jobs.values() if j.done.is_set())


def test_a_long_run_ending_with_the_cap_full_still_gives_its_reply(monkeypatch):
    monkeypatch.setattr(jobs, "WAIT_SECONDS", 0.0)
    jobs.clear()
    seen = {}

    async def main():
        gate = jobs.asyncio.Event()

        async def slow(began):
            began()
            await gate.wait()
            return {"success": True, "run": "slow"}

        await jobs.start("strings", "slow", "op", slow)
        await _unpolled_runs()
        monkeypatch.setattr(jobs, "WAIT_SECONDS", 5.0)
        polling = jobs.asyncio.ensure_future(jobs.poll("slow", 5))
        await jobs.asyncio.sleep(0)  # its caller is polling as it ends
        gate.set()
        seen["slow"] = await polling
        seen["kept"] = set(jobs._jobs)

    try:
        anyio.run(main)
    finally:
        jobs.clear()
    assert seen["slow"] == {"success": True, "run": "slow"}
    assert seen["kept"] == {f"q{i}" for i in range(jobs.KEEP)}  # none unpolled lost


def test_a_short_run_with_the_cap_full_of_unpolled_runs_loses_none(monkeypatch):
    jobs.clear()
    seen = {}

    async def main():
        monkeypatch.setattr(jobs, "WAIT_SECONDS", 0.0)
        await _unpolled_runs()
        monkeypatch.setattr(jobs, "WAIT_SECONDS", 5.0)

        async def short(began):
            began()
            return {"success": True, "run": "short"}

        seen["short"] = await jobs.start("strings", "short", "op", short)
        seen["polls"] = [await jobs.poll(f"q{i}", 0) for i in range(jobs.KEEP)]

    try:
        anyio.run(main)
    finally:
        jobs.clear()
    assert seen["short"] == {"success": True, "run": "short"}
    assert [p.get("run") for p in seen["polls"]] == list(range(jobs.KEEP))


def test_callers_that_give_up_never_keep_more_than_the_cap(monkeypatch):
    """256 runs whose callers are cancelled before the reply: each finishes
    after its caller is gone, and at most KEEP are kept."""
    monkeypatch.setattr(jobs, "WAIT_SECONDS", 5.0)
    seen = {}

    async def main():
        for i in range(256):
            gate = jobs.asyncio.Event()

            async def work(began, gate=gate, i=i):
                began()
                await gate.wait()
                return {"success": True, "run": i}

            caller = jobs.asyncio.ensure_future(
                jobs.start("strings", f"c{i}", "op", work)
            )
            await jobs.asyncio.sleep(0)  # the caller is waiting
            job = jobs._jobs[f"c{i}"]
            caller.cancel()
            with pytest.raises(jobs.asyncio.CancelledError):
                await caller
            gate.set()
            await job.done.wait()
        seen["kept"] = sorted(jobs._jobs, key=lambda r: int(r[1:]))

    anyio.run(main)
    assert seen["kept"] == [f"c{i}" for i in range(256 - jobs.KEEP, 256)]


def test_a_run_whose_caller_is_cancelled_as_it_ends_keeps_its_reply(monkeypatch):
    """KEEP unpolled runs are kept; a polled run ends and its caller is
    cancelled in the same tick: a later poll still gets its reply."""
    seen = {}

    async def main():
        monkeypatch.setattr(jobs, "WAIT_SECONDS", 0.0)
        gate = jobs.asyncio.Event()

        async def watched(began):
            began()
            await gate.wait()
            return {"success": True, "run": "watched"}

        await jobs.start("strings", "watched", "op", watched)
        await _unpolled_runs()
        monkeypatch.setattr(jobs, "WAIT_SECONDS", 5.0)
        caller = jobs.asyncio.ensure_future(jobs.poll("watched", 5))
        await jobs.asyncio.sleep(0)  # the caller is polling
        gate.set()
        caller.cancel()
        with pytest.raises(jobs.asyncio.CancelledError):
            await caller
        await jobs.asyncio.sleep(0.05)
        seen["later"] = await jobs.poll("watched", 0)

    anyio.run(main)
    assert seen["later"] == {"success": True, "run": "watched"}


def test_polls_write_no_entries_and_pending_hashes_come_once(case, runs, monkeypatch):  # noqa: F811
    monkeypatch.setattr(operation, "HASH_LIMIT", 10)  # the 100-byte output is "pending"
    server = srv.create_server()
    seen = {}

    async def main():
        seen["first"] = await _run(server, "A")
        seen["first_final"] = await _done(server, seen["first"]["run_id"])
        seen["polls"] = [await _poll(server, seen["first"]["run_id"]) for _ in range(4)]

    anyio.run(main)
    first = seen["first_final"]
    assert [o.get("hash_state") for o in first["outputs"]] == ["pending"]
    marks = [[o.get("hash_state") for o in p["outputs"]] for p in seen["polls"]]
    assert all(m == [jobs.DELIVERED] for m in marks), marks
    tools = [e["tool"] for e in _entries(case)]
    assert tools == ["run_windows_command"]  # the run's own entry, no poll's


def test_runs_queue_never_overlap_and_a_poll_answers_at_once(case, runs):  # noqa: F811
    server = srv.create_server()
    seen = {}

    async def main():
        seen["A"] = await _run(server, "A")  # running after the wait
        seen["B"] = await _run(server, "B")  # queued behind A
        start = time.monotonic()
        seen["poll"] = await _poll(server, seen["B"]["run_id"], wait=0)
        seen["poll_seconds"] = time.monotonic() - start
        seen["A2"] = await _done(server, seen["A"]["run_id"])
        seen["B2"] = await _done(server, seen["B"]["run_id"])

    anyio.run(main)
    assert seen["A"]["state"] == "running" and seen["B"]["state"] == "queued"
    assert seen["poll"]["state"] in ("queued", "running") and seen["poll_seconds"] < 1
    a, b = runs["spans"]["A"], runs["spans"]["B"]
    assert b[0] >= a[1]  # never overlapping
    assert seen["A2"]["success"] is True and seen["B2"]["success"] is True


def test_a_run_past_the_queues_limit_is_refused_and_never_runs(case, runs, monkeypatch):  # noqa: F811
    monkeypatch.setattr(jobs, "QUEUE_LIMIT", 1)
    server = srv.create_server()
    seen = {}

    async def main():
        seen["A"] = await _run(server, "A")
        seen["B"] = await _run(server, "B")
        seen["C"] = await _run(server, "C")
        await _done(server, seen["A"]["run_id"])
        await _done(server, seen["B"]["run_id"])

    anyio.run(main)
    assert seen["C"]["state"] == "failed" and "waiting already" in seen["C"]["error"]
    assert "C" not in runs["spans"]  # reported failed: never ran


@pytest.mark.parametrize(
    "reply, state",
    [({"success": True}, "finished"), ({"success": False, "error": "x"}, "failed"),
     ({"success": False, "stopped": "output limit"}, "stopped"),
     ({"results": [], "files_processed": 0}, "finished")],
)  # fmt: skip
def test_a_runs_state_from_its_reply(reply, state):
    assert jobs.outcome(reply) == state


def test_a_catalog_tools_own_time_limit_is_the_runs(case, runs):  # noqa: F811
    runs["seconds"]["C:\\"] = 0.05
    server = srv.create_server()
    anyio.run(_run, server, "C:\\", "kape")
    assert runs["timeouts"]["C:\\"] == 1800


def test_a_long_batch_is_a_job_too(case, runs):  # noqa: F811
    from test_batch_scan import _files

    runs["seconds"]["a.exe"] = 0.4
    runs["seconds"]["b.exe"] = 0.4
    folder = _files(case / "evidence" / "two", ["a.exe", "b.exe"])
    server = srv.create_server()
    seen = {}

    async def main():
        seen["first"] = _text(await server.call_tool(
            "batch_scan", {"tool": "strings", "directory": str(folder)}))  # fmt: skip
        seen["final"] = await _done(server, seen["first"]["run_id"])

    anyio.run(main)
    assert seen["first"]["state"] == "running"
    assert seen["final"]["files_processed"] == 2
    assert seen["final"]["audit_id"] == seen["first"]["run_id"]


def test_without_a_case_a_long_run_answers_when_done(case, runs, monkeypatch):  # noqa: F811
    from wintools_mcp.config import get_config

    monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
    get_config().case_dir = ""
    server = srv.create_server()
    got = anyio.run(_run, server, "A")  # 1.5 s, past the 0.5 s wait
    assert got["success"] is True and "state" not in got
