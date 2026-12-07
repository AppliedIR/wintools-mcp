"""Long runs in a case: started, answered within a wait, and polled after.

run_windows_command and batch_scan, in an active case, run as jobs. The call
waits up to WAIT_SECONDS: a run done by then gets its reply as before. A
longer one answers {state: running, run_id, op_folder, message}, keeps
running, and get_windows_run(run_id, wait) returns its reply once it's done
(or running, queued, stopped, failed). Runs go one at a time, as every tool
does; a call that finds QUEUE_LIMIT runs waiting is refused, its checks
cancelled, and nothing is recorded under the run id no reply named (Gate);
a check already recording its refusal then is kept as a failed run, never
queued, so a poll gives that refusal once written (refused); the call waits
RECORD_SECONDS at most for that write, and a refusal written by then is the
call's reply, so it counts as delivered (answer_refusal). A run failed
before its reply is ready (its audit entry is being written) is out of the
queue at once; that entry, too, is waited on RECORD_SECONDS at most. A
cancelled check's thread runs on: checks are counted from the call that
reserves them until their threads end (CheckSlot), and a call refuses a new
run while as many are counted as there are worker threads.

Jobs live in this process only. A gateway restart doesn't touch them; a
wintools restart forgets them, and a poll then answers that wintools has no
record of the run. At most KEEP finished jobs are kept, counted as a run
finishes and as a reply is delivered: delivered ones go first, then
undelivered ones, each oldest finished first. A job a call is waiting on is
neither counted nor let go, so a run that just finished is never let go
before its waiting caller has its reply; once delivered it is the first to
go. A caller that times out or is cancelled stops waiting, and its job counts
again. A run let go is answered as an unknown one: its reply and its
pending-hash markers are lost, as they are when wintools restarts.

The pending-hash markers (files over the hash limit) are delivered with the
first delivery of a finished reply only, so the gateway hashes them once.
"""

from __future__ import annotations

import asyncio
import contextvars
import copy
import itertools
import logging
import os
import threading
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)

WAIT_SECONDS = float(os.environ.get("WINTOOLS_WAIT_SECONDS", "60"))
QUEUE_LIMIT = 4
KEEP = 32  # finished jobs kept for polls
# Every audit entry written after a run failed or was refused (a time-limit
# failure, or a check's refusal as the queue is full): a small write, so a
# fixed bound, whatever the run's limit, even 0; a healthy share takes
# milliseconds
RECORD_SECONDS = 30.0
POLL_EVERY = "30 seconds"
DELIVERED = "pending, recorded at this result's first delivery"
SHARE_SILENT = "the case share did not answer"


def unwritten(run_id: str) -> str:
    """An entry given up on: true whether or not its write lands later."""
    return (
        f"the audit entry was not written in time ({SHARE_SILENT}); if the "
        f"share recovers it may still be written under run_id {run_id}"
    )


@dataclass
class Job:
    run_id: str
    tool: str
    op_folder: str
    state: str = "queued"  # queued, running, finished, stopped, failed
    reply: dict | None = None
    done: asyncio.Event = field(default_factory=asyncio.Event)
    delivered: bool = False
    task: Any = None
    finished: int = 0  # finish order
    waiters: int = 0  # wait() calls blocked on it now


_jobs: dict[str, Job] = {}
_finish_order = itertools.count(1)

# The run id a job's tool body takes as its audit id (set in its thread)
RUN_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "wintools_run_id", default=None
)


class Gate:
    """Who records under a run id while the run's checks go on: the checks
    (they record only as they refuse, and that refusal is then the reply),
    or the call that asked for the run, ending it without them (the queue
    was full, and no reply names the run; or its time limit came, and that
    failure is the run's one entry). Whichever asks first holds it. The
    checks run in a thread and the call on the loop: taken under a lock."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._holder = ""

    def _take(self, who: str) -> bool:
        with self._lock:
            self._holder = self._holder or who
            return self._holder == who

    def checks_record(self) -> bool:
        """The checks may write their entry under the run id."""
        return self._take("checks")

    def call_ends(self) -> bool:
        """The call ends the run; its checks write nothing under its id."""
        return self._take("call")


# The gate of the run whose checks run in this thread (set in that thread)
GATE: contextvars.ContextVar[Gate | None] = contextvars.ContextVar(
    "wintools_run_gate", default=None
)

_live_checks = 0
_live_lock = threading.Lock()


class CheckSlot:
    """A run's check, counted from its call's reservation (reserve_check),
    before its thread starts, so calls arriving together never pass the cap;
    then while its thread lives, a cancelled call's too: anyio lets a
    cancelled thread call's token go while its thread runs on. A check whose
    task ends before its thread starts is let go then, and its thread, if it
    starts after all, does nothing."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._state = "reserved"  # reserved, running, ended

    def _end(self, was: str) -> None:
        global _live_checks
        with self._lock:
            if self._state != was:
                return
            self._state = "ended"
        with _live_lock:
            _live_checks -= 1

    def started(self) -> bool:
        """In the check's thread as it starts: False if its task ended first
        (nobody reads it, and it is no longer counted)."""
        with self._lock:
            if self._state != "reserved":
                return False
            self._state = "running"
            return True

    def ended(self) -> None:
        """In the check's thread as it ends."""
        self._end("running")

    def task_done(self, _task: Any = None) -> None:
        """On the loop as the check's task ends: lets go of a check whose
        thread never started."""
        self._end("reserved")


def reserve_check(cap: int) -> tuple[CheckSlot | None, int]:
    """A slot for a new run's check, and the checks counted with it; no slot
    while ``cap`` are counted already, and the checks counted."""
    global _live_checks
    with _live_lock:
        if _live_checks >= cap:
            return None, _live_checks
        _live_checks += 1
        return CheckSlot(), _live_checks


def live_checks() -> int:
    """Checks reserved or still going."""
    return _live_checks


def clear() -> None:
    """Forget every job (tests; a wintools restart does the same)."""
    _jobs.clear()


def waiting() -> int:
    return sum(1 for j in _jobs.values() if j.state == "queued")


def _evict() -> None:
    """Keep at most KEEP finished jobs that no call is waiting on: delivered
    ones go first, then undelivered ones, each oldest finished first. Called
    as a run finishes and once a reply is marked delivered."""
    finished = [j for j in _jobs.values() if j.done.is_set() and not j.waiters]
    extra = len(finished) - KEEP
    if extra > 0:
        for job in sorted(finished, key=lambda j: (not j.delivered, j.finished))[
            :extra
        ]:
            del _jobs[job.run_id]


def queue_full() -> dict | None:
    """The reply refusing a run while QUEUE_LIMIT runs wait, else None."""
    if waiting() < QUEUE_LIMIT:
        return None
    return {
        "success": False,
        "state": "failed",
        "error": f"{waiting()} runs are waiting already: try again once one is done "
        "(get_windows_run tells when)",
    }


def outcome(reply: dict) -> str:
    """finished, stopped (wintools stopped it) or failed (it didn't run)."""
    if reply.get("stopped"):
        return "stopped"
    return (
        "finished"
        if reply.get("success") or reply.get("results") is not None
        else "failed"
    )


def deliver(job_reply: dict, first: bool) -> dict:
    """The finished reply; after its first delivery, the pending-hash markers
    say they were delivered already, so they're recorded once."""
    if first:
        return job_reply
    reply = copy.deepcopy(job_reply)
    for key in ("inputs", "outputs"):
        for f in reply.get(key) or []:
            if isinstance(f, dict) and f.get("hash_state") == "pending":
                f["hash_state"] = DELIVERED
    return reply


def running_reply(job: Job) -> dict:
    """A poll's answer while the job's reply is not in: queued, running, or
    failing (failed, out of the queue, its audit entry still being written).
    "failed" is never said here: the job is not done until its reply is in."""
    state = "failing" if job.state == "failed" else job.state
    if state == "failing":
        message = (
            f"The {job.tool} run is failing; its reply, with why, comes once its "
            "audit entry is written or can't be. Call get_windows_run(run_id) "
            f"again in {POLL_EVERY} for it."
        )
    else:
        message = (
            f"The {job.tool} run is {state}. Call get_windows_run(run_id) every "
            f"{POLL_EVERY} to follow it, and report its progress to the examiner, "
            "until it is finished, stopped or failed (failing: its reply, with "
            "why, is still coming; keep polling). Its result survives a gateway "
            "restart, but not a wintools restart."
        )
    return {
        "state": state,
        "run_id": job.run_id,
        "op_folder": job.op_folder,
        "message": message,
    }


def unknown_reply(run_id: str) -> dict:
    return {
        "success": False,
        "state": "unknown",
        "run_id": run_id,
        "error": (
            "wintools has no record of this run. It may have restarted, or it let "
            f"the run's reply go after {KEEP} newer runs finished. Check "
            f"extractions/{run_id}/ and re-run if needed."
        ),
    }


async def start(
    tool: str, run_id: str, op_folder: str, work, seconds: float | None = None
) -> dict:
    """Run ``work`` (an async callable giving the reply) as a job, and answer
    within WAIT_SECONDS, or the ``seconds`` left of it: its reply, or that it
    is still running or queued."""
    if (full := queue_full()) is not None:
        return full
    job = Job(run_id, tool, op_folder)
    _jobs[run_id] = job

    def began(state: str = "running") -> None:
        """Called in the run's thread as it starts; or with "failed" on the
        loop, as the run fails before its reply is ready (out of the queue)."""
        job.state = state

    job.task = asyncio.get_running_loop().create_task(_settle(job, work(began)))
    return await wait(job, WAIT_SECONDS if seconds is None else seconds)


async def _settle(job: Job, reply_of) -> None:
    """The job's reply, once ``reply_of`` (awaited) gives it or fails."""
    try:
        reply = await reply_of
    except Exception as e:  # noqa: BLE001 - the run failed: its reply says so
        from wintools_mcp.refusal import Refusal, unexpected

        failure = e
        if not isinstance(failure, Refusal):
            logger.error("%s run %s failed", job.tool, job.run_id, exc_info=True)
            failure = unexpected("wintools-mcp", job.tool, e)
        # a started run's failure is its data, with the next step in it
        reply = {"success": False, **failure.payload()}
    job.reply, job.state = reply, outcome(reply)
    job.finished = next(_finish_order)
    job.done.set()
    _evict()


def refused(tool: str, run_id: str, op_folder: str, recording) -> Job:
    """A run its checks refused as the queue was full, their refusal (the
    call's reply, naming the run id) still being written: kept as failed,
    never queued, and get_windows_run(run_id) gives that refusal once
    ``recording`` (the checks' task) ends."""
    job = Job(run_id, tool, op_folder, state="failed")
    _jobs[run_id] = job
    job.task = asyncio.get_running_loop().create_task(_settle(job, recording))
    return job


async def answer_refusal(job: Job, recording, seconds: float) -> None:
    """The call of a refused() job waits up to ``seconds`` for ``recording``
    to end. Ended, its refusal is the call's reply, so the job counts as
    delivered: it goes first and never costs an undelivered reply its place
    (a poll still gives it while it is kept). While this waits the job is
    never let go."""
    job.waiters += 1
    try:
        await asyncio.wait({recording}, timeout=max(0.0, seconds))
    finally:
        job.waiters -= 1
    if recording.done():
        job.delivered = True
    _evict()


async def wait(job: Job, seconds: float) -> dict:
    """The job's reply once it's done, waiting up to ``seconds``; else that it
    is queued or running. A done job always gives its reply, whatever the wait,
    and so does one that ends as the wait runs out: while this waits, the job
    is never let go."""
    job.waiters += 1
    try:
        if not job.done.is_set():
            try:
                await asyncio.wait_for(
                    asyncio.shield(job.done.wait()), timeout=max(0.0, seconds)
                )
            except asyncio.TimeoutError:
                pass
    finally:
        job.waiters -= 1
    if not job.done.is_set():
        return running_reply(job)
    first = not job.delivered
    job.delivered = True
    _evict()
    return deliver(job.reply or {}, first=first)


async def poll(run_id: str, seconds: float) -> dict:
    """get_windows_run: this process's job, waited on up to ``seconds`` (at
    most WAIT_SECONDS); a run it has no record of is named so."""
    job = _jobs.get(run_id)
    if job is None:
        return unknown_reply(run_id)
    return await wait(job, min(seconds, WAIT_SECONDS))
