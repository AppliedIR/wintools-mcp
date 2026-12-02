"""A folder a run reads is recorded the way sift's tracer reads it: `folder:
{files, bytes, sha256}`, the digest by the same formula as sift-common's
file_identity.folder_digest; over a limit, as before (`folder: true`). And a
folder the command names after a flag that isn't the catalog's file flag is
the command's input, not one the AI declared (0.6.6.3, item 2).

The share is a local folder that is the active case; tools are stand-ins and
no process starts (test_run_records' fixtures). Values are synthetic."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest
from test_run_records import _entries, _run, case, sha, tools  # noqa: F401 - fixtures

from wintools_mcp import operation
from wintools_mcp.config import get_config

# R5: the shared vector, asserted in sift-common's tests too
VECTOR = [("a.pf", "aa" * 32), ("b.pf", "bb" * 32), ("sub/c.pf", "cc" * 32)]
VECTOR_HEX = "a66c8a027f0d0b941b3b182e5226a918c4aba831115bc22f47086b47be3179eb"


def test_r5_the_shared_folder_digest_vector():
    assert operation.folder_digest(VECTOR) == VECTOR_HEX
    assert operation.folder_digest(list(reversed(VECTOR))) == VECTOR_HEX


def _prefetch(root: Path) -> tuple[Path, list]:
    """Three files, one in a sub-folder; the pairs sift's formula takes."""
    folder = root / "extractions" / "stage1"
    for rel in ("A.pf", "B.pf", "sub/C.pf"):
        p = folder / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(f"prefetch {rel}".encode())
    return folder, [(rel, sha(folder / rel)) for rel in ("A.pf", "B.pf", "sub/C.pf")]


def _formula(pairs) -> str:  # sift-common file_identity.folder_digest, written out
    data = json.dumps(sorted(map(list, pairs)), separators=(",", ":"))
    return hashlib.sha256(data.encode()).hexdigest()


def _hayabusa(case, tools, folder: Path) -> dict:  # noqa: F811
    """hayabusa -d <folder>: the catalog flag finds the folder."""
    out = case / "work" / "hayabusa.csv"
    out.parent.mkdir(exist_ok=True)

    def write(cmd, kw):
        Path(cmd[cmd.index("-o") + 1]).write_text("Timestamp,RuleTitle\n")

    _run(tools, "hayabusa", write,
         command=["hayabusa", "dfir-timeline", "-d", str(folder), "-o", str(out), "-w"])  # fmt: skip
    (entry,) = _entries(case)
    return {Path(i["path"]).name: i for i in entry["inputs"]}[folder.name]


# R3: the folder's record carries the digest and counts
def test_r3_a_folder_input_carries_its_digest_and_counts(case, tools):  # noqa: F811
    folder, pairs = _prefetch(case)
    rec = _hayabusa(case, tools, folder)
    size = sum((folder / rel).stat().st_size for rel, _ in pairs)
    assert rec["folder"] == {"files": 3, "bytes": size, "sha256": _formula(pairs)}
    assert rec["sift_path"] == "extractions/stage1" and "sha256" not in rec


@pytest.mark.parametrize("limit", [
    ("FOLDER_FILES", 2),  # more files than the limit
    ("FOLDER_BYTES", 10),  # more bytes than the limit
    ("HASH_LIMIT", 5),  # a member over the per-file hash limit
], ids=["files", "bytes", "member"])  # fmt: skip
def test_r3_over_a_limit_it_is_recorded_as_before(case, tools, monkeypatch, limit):  # noqa: F811
    monkeypatch.setattr(operation, *limit)
    folder, _pairs = _prefetch(case)
    rec = _hayabusa(case, tools, folder)
    assert rec["folder"] is True and "sha256" not in rec


# R3 RED: over a limit, the walk stops at the entry that passes it (limit + 1
# files, or the file that takes the bytes over); not the whole tree first
@pytest.mark.parametrize("limit, seen", [
    (("FOLDER_FILES", 3), 4),  # the 4th file passes 3 files
    (("FOLDER_BYTES", 25), 3),  # 10-byte files: the 3rd passes 25 bytes
], ids=["files", "bytes"])  # fmt: skip
def test_r3_over_a_limit_the_walk_stops(tmp_path, monkeypatch, limit, seen):
    folder = tmp_path / "big"
    folder.mkdir()
    for i in range(10):
        (folder / f"{i}.pf").write_bytes(b"x" * 10)
    monkeypatch.setattr(operation, *limit)
    lstat, walked = os.lstat, []

    def counted(p, *a, **kw):
        if str(p).startswith(str(folder)):
            walked.append(p)
        return lstat(p, *a, **kw)

    monkeypatch.setattr(operation.os, "lstat", counted)
    assert operation.folder_record(folder) is True
    assert len(walked) == seen


def _odd(folder: Path, kind: str) -> None:
    """A folder whose bytes a digest of its regular files would not pin: what
    the tool reads through a link or a special file, or a member the walk
    can't see, is outside the pairs."""
    if kind == "empty":
        for f in sorted(folder.rglob("*"), reverse=True):
            f.rmdir() if f.is_dir() else f.unlink()
    elif kind == "file-link":
        (folder / "L.pf").symlink_to(folder / "A.pf")
    elif kind == "dir-link":
        (folder / "linked").symlink_to(folder / "sub", target_is_directory=True)
    elif kind == "special":
        os.mkfifo(folder / "fifo")
    elif kind == "unreadable":
        (folder / "sub").chmod(0)


# R3 CONTROL: no digest unless every member is a regular file the walk saw
@pytest.mark.parametrize(
    "kind", ["empty", "file-link", "dir-link", "special", "unreadable"]
)
def test_r3_what_a_digest_cannot_pin_keeps_the_old_record(case, tools, kind):  # noqa: F811
    folder, _pairs = _prefetch(case)
    _odd(folder, kind)
    try:
        rec = _hayabusa(case, tools, folder)
    finally:  # so tmp_path can be removed
        if (folder / "sub").exists():
            (folder / "sub").chmod(0o755)
    assert rec["folder"] is True and "sha256" not in rec


# R3 CONTROL: a member the walk saw but can't then be read (removed or locked
# in between) gives no digest: the old record
def test_r3_a_member_that_fails_to_hash_keeps_the_old_record(tmp_path, monkeypatch):
    folder, _pairs = _prefetch(tmp_path)
    assert isinstance(operation.folder_record(folder), dict)  # readable: a digest

    def unreadable(p):
        raise OSError(13, "locked", str(p))

    monkeypatch.setattr(operation, "_chunked_sha256", unreadable)
    assert operation.folder_record(folder) is True  # True: no digest


def _lstat_fails_for(monkeypatch, member: Path) -> None:
    """os.lstat fails for one member (removed or denied after the walk listed
    it); every other path is read as usual."""
    lstat = os.lstat

    def failing(p, *a, **kw):
        if os.fspath(p) == str(member):
            raise OSError(13, "denied", str(p))
        return lstat(p, *a, **kw)

    monkeypatch.setattr(operation.os, "lstat", failing)


# R3 RED (after CR): a member the walk listed but can't then lstat gives the
# old record, `folder: true`, as on the base; not an exception
def test_r3_a_member_that_fails_to_lstat_keeps_the_old_record(tmp_path, monkeypatch):
    folder, _pairs = _prefetch(tmp_path)
    _lstat_fails_for(monkeypatch, folder / "B.pf")
    assert operation.folder_record(folder) is True


# R3 RED (after CR): through the server, the folder's record keeps its share
# and SIFT paths with `folder: true`, not {path, error}
def test_r3_a_member_that_fails_to_lstat_keeps_the_folder_record(case, tools, monkeypatch):  # noqa: F811
    folder, _pairs = _prefetch(case)
    _lstat_fails_for(monkeypatch, folder / "B.pf")
    rec = _hayabusa(case, tools, folder)
    assert "error" not in rec, rec
    assert rec.get("folder") is True and "sha256" not in rec
    assert rec["sift_path"] == "extractions/stage1"
    assert rec["share_path"].replace("\\", "/").lstrip("/") == "extractions/stage1"


def _pecmd(tools, case, *args) -> dict:  # noqa: F811
    """PECmd (catalog file flag -f, output flag --csv) with a CSV written."""
    exe = Path(tools["hayabusa"]).parent.parent / "PECmd.exe"
    exe.write_bytes(b"MZ-pecmd")
    tools = {**tools, "pecmd": str(exe)}

    def write(cmd, kw):
        out = Path(cmd[cmd.index("--csv") + 1])
        out.mkdir(parents=True, exist_ok=True)
        (out / "PECmd_Output.csv").write_text("SourceFilename,RunCount\n")

    _run(tools, "pecmd", write, command=["PECmd.exe", *args])
    (entry,) = _entries(case)
    return entry


# R4 RED: a folder named after a flag that isn't the catalog's, with the caller
# listing it too (as the ingest does): parsed, not declared; the output not an input
def test_r4_a_folder_the_command_names_is_parsed_not_declared(case, tools):  # noqa: F811
    folder, pairs = _prefetch(case)
    out = case / "work" / "pecmd"
    out.mkdir(parents=True)
    entry = _pecmd(tools, case, "-d", str(folder), "--csv", str(out))
    by_name = {Path(i["path"]).name: i for i in entry["inputs"]}
    assert set(by_name) == {"stage1"}
    assert by_name["stage1"]["found"] == "parsed"
    assert by_name["stage1"]["folder"]["sha256"] == _formula(pairs)


def test_r4_the_callers_listing_of_it_does_not_make_it_declared(case, tools):  # noqa: F811
    folder, _pairs = _prefetch(case)
    out = case / "work" / "pecmd"
    out.mkdir(parents=True)
    exe = Path(tools["hayabusa"]).parent.parent / "PECmd.exe"
    exe.write_bytes(b"MZ-pecmd")

    def write(cmd, kw):
        (Path(cmd[cmd.index("--csv") + 1]) / "PECmd_Output.csv").write_text("x\n")

    _run({**tools, "pecmd": str(exe)}, "pecmd", write,
         command=["PECmd.exe", "-d", str(folder), "--csv", str(out)],
         input_files=[str(folder)])  # fmt: skip
    (entry,) = _entries(case)
    assert [(Path(i["path"]).name, i["found"]) for i in entry["inputs"]] == [
        ("stage1", "parsed")
    ]


def test_r4_one_folder_named_twice_is_one_input(case, tools):  # noqa: F811
    folder, _pairs = _prefetch(case)
    out = case / "work" / "pecmd"
    out.mkdir(parents=True)
    entry = _pecmd(
        tools, case, "-d", str(folder), "-d", str(folder) + "/", "--csv", str(out)
    )
    assert [Path(i["path"]).name for i in entry["inputs"]] == ["stage1"]


# R4b CONTROL: the catalog flag finds the input: the list is as today, and a
# folder after a non-output flag is not added (test_local_work_folder's exact
# lists are the other half of this row, unchanged)
def test_r4b_a_catalog_call_keeps_its_input_list(case, tools):  # noqa: F811
    folder, _pairs = _prefetch(case)
    out = case / "work" / "pecmd"
    out.mkdir(parents=True)
    pf = folder / "A.pf"
    entry = _pecmd(tools, case, "-f", str(pf), "--maps", str(folder), "--csv", str(out))
    assert [(i["sift_path"], i["found"]) for i in entry["inputs"]] == [
        ("extractions/stage1/A.pf", "catalog")
    ]
    assert entry["inputs"][0]["sha256"] == sha(pf)


# Amendment 1 (:43, option (a)): the fallback's file rule is base's, relative
# or absolute; a folder only from an absolute token; an output flag's value
# never. A relative token is read from where the tool runs: with no case, the
# working folder (in a case, the run's own new folder, which holds nothing yet)
def _no_case(case, monkeypatch, cwd: Path) -> None:  # noqa: F811
    """No case dir, as test_relative_case_path's no-case row; the share keeps
    its marker and the audit its folder, so the run is recorded."""
    monkeypatch.delenv("VHIR_CASE_DIR")
    get_config().case_dir = ""
    monkeypatch.setenv("VHIR_AUDIT_DIR", str(case / "audit"))
    monkeypatch.chdir(cwd)


# CONTROL (green on base): a relative token naming a file is recorded
def test_amend_a_relative_file_is_recorded(case, tools, monkeypatch):  # noqa: F811
    folder, _pairs = _prefetch(case)
    _no_case(case, monkeypatch, folder)
    out = case / "work" / "pecmd"
    out.mkdir(parents=True)
    entry = _pecmd(tools, case, "-d", "A.pf", "--csv", str(out))
    assert [(Path(i["path"]).name, i["found"]) for i in entry["inputs"]] == [
        ("A.pf", "parsed")
    ]
    assert entry["inputs"][0]["sha256"] == sha(folder / "A.pf")


# CONTROL: a relative token naming a folder is not taken
def test_amend_a_relative_folder_is_not_recorded(case, tools, monkeypatch):  # noqa: F811
    folder, _pairs = _prefetch(case)
    _no_case(case, monkeypatch, folder.parent)
    out = case / "work" / "pecmd"
    out.mkdir(parents=True)
    entry = _pecmd(tools, case, "-d", "stage1", "--csv", str(out))
    assert entry["inputs"] == []


# CONTROL: an output flag's value that is an existing folder is not an input,
# named before the input or after it
@pytest.mark.parametrize("first", ["output", "input"])
def test_amend_an_output_flag_folder_is_not_recorded(case, tools, first):  # noqa: F811
    folder, _pairs = _prefetch(case)
    out = case / "work" / "pecmd"
    out.mkdir(parents=True)
    (out / "old.csv").write_text("left\n")
    named = [["--csv", str(out)], ["-d", str(folder)]]
    if first == "input":
        named.reverse()
    entry = _pecmd(tools, case, *named[0], *named[1])
    assert all(Path(i["path"]).name != "pecmd" for i in entry["inputs"])


# RED: an existing file an output flag names is what the run writes over, not
# an input (base records it as a parsed input, with its old bytes' hash)
def test_amend_an_existing_file_an_output_flag_names_is_not_an_input(case, tools):  # noqa: F811
    folder, _pairs = _prefetch(case)
    out = case / "work" / "pecmd"
    out.mkdir(parents=True)
    old = case / "work" / "old.json"
    old.write_text("{}\n")
    entry = _pecmd(tools, case, "-d", str(folder), "-o", str(old), "--csv", str(out))
    assert [(Path(i["path"]).name, i["found"]) for i in entry["inputs"]] == [
        ("stage1", "parsed")
    ]
