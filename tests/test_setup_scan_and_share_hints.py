"""Two install-screen hints. The tool scan's [MISSING] lines are printed once:
the line after the scan counts them instead of listing them again. The case
share is mapped inside the installer's PowerShell (New-SmbMapping), so its
password is on no process's command line, where 4688 and Sysmon 1 would log
it; a failure it reports without stopping still fails the mapping. When it
can't be mapped, the manual net use line has net ask for the
password (*), says where it is kept (smb_password in config.yaml) and never
prints it. The installer's own lines run under PowerShell; the scan, the
join's password, net and New-SmbMapping are stand-ins.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "setup-windows.ps1"
TEXT = SCRIPT.read_text(encoding="utf-8")

pytestmark = pytest.mark.skipif(
    shutil.which("pwsh") is None, reason="PowerShell isn't installed"
)

STUBS = r"""
$ErrorActionPreference = "Stop"
function Write-Info { param($m) Write-Host "INFO $m" }
function Write-Ok { param($m) Write-Host "OK $m" }
function Write-Warn { param($m) Write-Host "WARN $m" }
function Read-Host { param($m) Write-Host "PROMPT $m"; "" }
"""


def _between(start: str, end: str) -> str:
    i = TEXT.index(start)
    return TEXT[i : TEXT.index(end, i)]


def _pwsh(tmp_path: Path, body: str, env: dict) -> tuple[int, str]:
    run = tmp_path / "run.ps1"
    run.write_text(STUBS + body, encoding="utf-8")
    r = subprocess.run(
        ["pwsh", "-NoProfile", "-File", str(run)],
        capture_output=True,
        text=True,
        env={**os.environ, **env},
        timeout=120,
    )
    return r.returncode, r.stdout + r.stderr


SCAN = [
    "wintools-mcp Tool Inventory",
    "Category: registry (2 tools)",
    "  [OK] RECmd.exe                 C:\\Tools\\RECmd.exe",
    "  [MISSING] AmcacheParser.exe   Install: winget install EricZimmerman.Tools",
    "  [MISSING] hayabusa.exe        Install: https://github.com/Yamato-Security",
    "Summary: 1/3 tools available, 2 missing",
]

SCAN_BLOCK = (
    "$NonInteractive = [bool]$env:NONINTERACTIVE\n"
    '$scanOutput = $env:SCAN -split "\\n"\n'
    + _between(
        "$missingCount = 0\n$extraToolPaths = @()",
        "\n# Generate TOOLS_OVERVIEW.md",
    )
)


@pytest.mark.parametrize(
    "noninteractive", ["", "1"], ids=["interactive", "-NonInteractive"]
)
def test_missing_tools_are_listed_once(tmp_path, noninteractive):
    rc, out = _pwsh(
        tmp_path,
        SCAN_BLOCK,
        {"SCAN": "\n".join(SCAN), "NONINTERACTIVE": noninteractive},
    )
    assert rc == 0, out
    for line in SCAN:
        assert out.count(line) == 1, (line, out)
    assert "    - AmcacheParser.exe" not in out
    counted = (
        "  2 tool(s) marked [MISSING] above weren't found in the default search paths."
    )
    assert (counted in out) == (not noninteractive)
    assert ("PROMPT" in out) == (not noninteractive)


PASSWORD = "Derived-Secret-Value-1"

SHARE_BLOCK = (
    r"""
if ($env:EAP) { $ErrorActionPreference = $env:EAP }
function Derive-SMBPassword { param($JoinCode) $env:PW }
function Get-PreviousShareRoot { param($p) $null }
function Select-ShareLetter { param($SmbHost, $PreviousShareRoot)
    if ($env:LETTER) { @{ Letter = $env:LETTER } }
    else { @{ Letter = $null; Why = "every letter from S: to Z: is in use" } } }
function net { Add-Content -Path $env:NET_LOG -Value ($args -join " ")
    $global:LASTEXITCODE = 0 }
function New-SmbMapping { [CmdletBinding()] param($LocalPath, $RemotePath,
    $UserName, $Password, $Persistent)
    Add-Content -Path $env:MAP_LOG -Value "$LocalPath $RemotePath $UserName $Password $Persistent"
    if ($env:MAP_FAILS -eq "write-error") { Write-Error "The network path was not found." }
    elseif ($env:MAP_FAILS) { throw "The network path was not found." } }
$joinSucceeded = $true; $joinCodeValue = "ABCD-EFGH"
$joinData = [pscustomobject]@{ smb_share = "cases"; smb_host = "10.0.1.91"; smb_user = "vhir" }
$wintoolsConfigPath = "C:\Tools\vhir\wintools-mcp\config.yaml"
$smbMapped = $false
"""
    + _between(
        "    # Drive mapping -- only if join succeeded",
        "\n    $derivedPw = $null",
    )
    + '\n"MAPPED $smbMapped"\n'
)

UNC = "\\\\10.0.1.91\\cases"
WHERE = (
    "  At its password prompt, give smb_password from "
    "C:\\Tools\\vhir\\wintools-mcp\\config.yaml."
)


def _share(
    tmp_path: Path, letter: str, fails: str = "", eap: str = ""
) -> tuple[int, str, list]:
    """The mapping step: its exit code and output, and each mapping it made in
    this PowerShell. What net was asked never holds the password."""
    maps, nets = tmp_path / "maps.log", tmp_path / "net.log"
    env = {"PW": PASSWORD, "LETTER": letter, "MAP_FAILS": fails, "EAP": eap}
    rc, out = _pwsh(
        tmp_path, SHARE_BLOCK, {**env, "MAP_LOG": str(maps), "NET_LOG": str(nets)}
    )
    assert not nets.exists() or PASSWORD not in nets.read_text(), nets.read_text()
    return rc, out, maps.read_text().splitlines() if maps.exists() else []


@pytest.mark.parametrize(
    ("letter", "fails", "hint"),
    [
        ("", "", f"  net use <LETTER>: {UNC} /user:vhir * /persistent:yes"),
        ("S", "1", f"  Map manually: net use S: {UNC} /user:vhir * /persistent:yes"),
    ],
    ids=["no-free-letter", "mapping-failed"],
)
def test_the_manual_hint_has_net_ask_for_the_password(tmp_path, letter, fails, hint):
    rc, out, _ = _share(tmp_path, letter, fails)
    assert rc == 0, out
    lines = out.splitlines()
    assert hint in lines, out
    assert lines[lines.index(hint) + 1] == WHERE, out
    assert PASSWORD not in out
    assert "MAPPED False" in out


def test_a_mapping_error_that_does_not_stop_the_call_still_fails_the_mapping(
    tmp_path,
):
    """New-SmbMapping can report its failure without stopping (a
    non-terminating error). -ErrorAction Stop makes it one the catch sees under
    any error preference, so the share is never said to be mapped."""
    rc, out, maps = _share(tmp_path, "S", "write-error", eap="Continue")
    assert rc == 0, out
    assert maps == [f"S: {UNC} vhir {PASSWORD} True"], out
    assert "WARN Drive mapping failed: The network path was not found." in out
    lines = out.splitlines()
    hint = f"  Map manually: net use S: {UNC} /user:vhir * /persistent:yes"
    assert hint in lines, out
    assert lines[lines.index(hint) + 1] == WHERE, out
    assert "OK Mapped" not in out and "MAPPED False" in out, out
    assert PASSWORD not in out


def test_the_share_is_mapped_in_this_powershell_never_on_a_command_line(tmp_path):
    rc, out, maps = _share(tmp_path, "S")
    assert rc == 0, out
    assert maps == [f"S: {UNC} vhir {PASSWORD} True"], out
    assert f"OK Mapped S: to {UNC}" in out and "MAPPED True" in out
    assert "net use" not in out and PASSWORD not in out
