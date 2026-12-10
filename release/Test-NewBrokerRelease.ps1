# Test-NewBrokerRelease.ps1
# The arms of New-BrokerRelease.ps1. Each refusal arm feeds one bad input and asserts the refusal's text AND that the
# output folder was not created, because every check runs before anything is written.
#
# The positive control passes every check with a stand-in for cargo. The stand-in is compiled here from a few lines of
# C# with the .NET Framework compiler that ships with Windows. It writes the CARGO*, RUST* and IBB_* variables it
# received to a file beside itself, and fails at once. Before the runs, the test plants a compiler wrapper, a linker, a
# CARGO_HOME and RUSTFLAGS in its own environment, where every child inherits them. The control then shows three things:
#   - none of the planted variables reached cargo;
#   - RUSTC was the rustc.exe beside the pinned cargo;
#   - CARGO_HOME was the new folder inside -Out.
#
# Three sabotaged copies of the script must each let through what their arm watches: a wrong runtime, the planted
# wrapper, and a build under a `.cargo` folder.
#
# With -BuildOut, one more arm runs a REAL release build into that new folder and keeps it. It is a heavy job of about a
# minute, and it uses the network for `cargo fetch`. The planted variables stay set during it: the wrapper names a
# program that does not exist, so the build succeeds only if the wrapper never reached cargo. The arm also asserts that
# every registry crate of Cargo.lock was downloaded into the new CARGO_HOME, and that the planted CARGO_HOME was never
# created.
#
# It installs nothing. It writes only under a new folder in -ScratchRoot, removed at the end, and in -BuildOut.
#
#   pwsh -NoProfile -File <repo>\release\Test-NewBrokerRelease.ps1 -ScratchRoot <folder outside the user profile>
#     -NodeZip <node-v24.22.3-win-x64.zip> -PythonNupkg <python.3.13.17.nupkg> [-BuildOut <new folder>]
#
# Exit 0 when every arm holds, 1 when one fails, 2 when -ScratchRoot has a `.cargo` in it or above it, since the release
# script would refuse every run there for that reason and no arm could be judged.
param(
  [Parameter(Mandatory)][string]$NodeZip,
  [Parameter(Mandatory)][string]$PythonNupkg,
  # A folder outside the user profile, with no `.cargo` in it or in any parent.
  [Parameter(Mandatory)][string]$ScratchRoot,
  [string]$Repo = (Split-Path -Parent $PSScriptRoot),
  [string]$Git = 'C:\Program Files\Git\cmd\git.exe',
  [string]$Cargo = 'C:\Program Files\Rust stable MSVC 1.98\bin\cargo.exe',
  # When given, the real build arm runs into this new folder and leaves it there.
  [string]$BuildOut
)
$ErrorActionPreference = 'Stop'
$releaseScript = Join-Path $PSScriptRoot 'New-BrokerRelease.ps1'

$ScratchRoot = (Resolve-Path -LiteralPath $ScratchRoot).ProviderPath
for ($dir = $ScratchRoot; $dir; $dir = [IO.Path]::GetDirectoryName($dir)) {
  if (Test-Path -LiteralPath (Join-Path $dir '.cargo')) {
    "VOID: $(Join-Path $dir '.cargo') exists, so the release script would refuse every run under $ScratchRoot."
    exit 2
  }
}

$scratch = Join-Path $ScratchRoot "ibb-release-arms-$([Guid]::NewGuid().ToString('N'))"
[void][IO.Directory]::CreateDirectory($scratch)
$head = (& $Git -C $Repo rev-parse HEAD).Trim()
$results = [Collections.Generic.List[object]]::new()

# The variables planted in this process, which every child inherits. Each one would change the build if it reached cargo.
$plantedHome = Join-Path $scratch 'planted-cargo-home'
$planted = [ordered]@{
  RUSTC_WRAPPER                          = (Join-Path $scratch 'planted-wrapper-does-not-exist.exe')
  RUSTC_WORKSPACE_WRAPPER                = (Join-Path $scratch 'planted-wrapper-does-not-exist.exe')
  CARGO_HOME                             = $plantedHome
  CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER = (Join-Path $scratch 'planted-linker-does-not-exist.exe')
  RUSTFLAGS                              = '-C opt-level=0'
  RUSTDOCFLAGS                           = '-C opt-level=0'
}
$saved = @{}

function Add-Arm([string]$Name, [bool]$Held, [string]$Detail) {
  $results.Add([pscustomobject]@{ Arm = $Name; Held = $Held; Detail = $Detail })
}

# Runs the script (or a copy of it) in a child, so a throw is its exit code and its message; returns @{ Code; Text; Out }.
function Invoke-Release([string]$Script, [hashtable]$Overrides) {
  $a = [ordered]@{ Ref = $head; Out = (Join-Path $scratch "out-$([Guid]::NewGuid().ToString('N'))"); NodeZip = $NodeZip; PythonNupkg = $PythonNupkg; Repo = $Repo; Cargo = $standinCargo; Git = $Git }
  foreach ($k in $Overrides.Keys) { $a[$k] = $Overrides[$k] }
  $argv = @('-NoProfile', '-File', $Script)
  foreach ($k in $a.Keys) { $argv += "-$k"; $argv += "$($a[$k])" }
  Get-ChildItem -LiteralPath $standinBin -Filter 'env-*.txt' | Remove-Item -Force
  $text = & pwsh @argv 2>&1 | Out-String
  [pscustomobject]@{ Code = $LASTEXITCODE; Text = $text; Out = $a.Out }
}

# The variables the stand-in cargo received in the last run, by upper-case name, and its arguments under ARGS; $null
# when it never ran. A run reached cargo when ARGS is there: the script's error text cannot show it, because pwsh wraps
# that text at the console width and can split any phrase in it.
function Get-StandinEnv {
  $files = @(Get-ChildItem -LiteralPath $standinBin -Filter 'env-*.txt')
  if ($files.Count -ne 1) { return $null }
  $e = @{}
  foreach ($l in [IO.File]::ReadAllLines($files[0].FullName)) { $i = $l.IndexOf('='); $e[$l.Substring(0, $i)] = $l.Substring($i + 1) }
  $e
}

# A refusal arm holds when the run failed, its text carries $Expect, and nothing was written: no output folder, or,
# when the arm hands an existing one, that folder still empty.
function Test-Refusal([string]$Name, [hashtable]$Overrides, [string]$Expect, [string]$Script = $releaseScript) {
  $r = Invoke-Release $Script $Overrides
  $given = $Overrides.ContainsKey('Out') -and (Test-Path -LiteralPath $Overrides.Out)
  $written = if ($given) { @(Get-ChildItem -LiteralPath $r.Out -Force).Count -gt 0 } else { Test-Path -LiteralPath $r.Out }
  $held = $r.Code -ne 0 -and $r.Text.Contains($Expect) -and -not $written
  Add-Arm $Name $held "exit $($r.Code), output written: $written, text: $(($r.Text -replace '\s+', ' ').Trim())"
  $r
}

# Writes a copy of the release script with one line removed, or records the arm as failed when the line is gone.
function New-Sabotaged([string]$Name, [string]$Line) {
  $text = [IO.File]::ReadAllText($releaseScript)
  if (-not $text.Contains($Line)) { Add-Arm "sabotage-$Name-applies" $false 'the line was not found in the script'; return $null }
  $copy = Join-Path $scratch "New-BrokerRelease.$Name.ps1"
  [IO.File]::WriteAllText($copy, $text.Replace($Line, ''), [Text.UTF8Encoding]::new($false))
  $copy
}

try {
  # --- The stand-in cargo, and a rustc beside it -------------------------------------------------------------------
  $standinBin = Join-Path $scratch 'standin-bin'
  [void][IO.Directory]::CreateDirectory($standinBin)
  $src = Join-Path $scratch 'standin.cs'
  [IO.File]::WriteAllText($src, @'
using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
class StandinCargo {
  static int Main(string[] args) {
    var lines = new List<string>();
    foreach (DictionaryEntry e in Environment.GetEnvironmentVariables()) {
      var name = ((string)e.Key).ToUpperInvariant();
      if (name.StartsWith("CARGO") || name.StartsWith("RUST") || name.StartsWith("IBB_")) { lines.Add(name + "=" + e.Value); }
    }
    lines.Sort(StringComparer.Ordinal);
    lines.Add("ARGS=" + string.Join(" ", args));
    var pid = System.Diagnostics.Process.GetCurrentProcess().Id;
    File.WriteAllLines(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "env-" + pid + ".txt"), lines.ToArray());
    Console.Error.WriteLine("stand-in cargo: " + string.Join(" ", args));
    return 3;
  }
}
'@)
  $csc = Join-Path ([Environment]::GetFolderPath('Windows')) 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
  $standinCargo = Join-Path $standinBin 'cargo.exe'
  $cscOut = & $csc /nologo /target:exe "/out:$standinCargo" $src 2>&1 | Out-String
  if ($LASTEXITCODE -ne 0) { throw "the stand-in did not compile: $cscOut" }
  Copy-Item -LiteralPath $standinCargo -Destination (Join-Path $standinBin 'rustc.exe')
  $loneBin = Join-Path $scratch 'lone-cargo-bin'
  [void][IO.Directory]::CreateDirectory($loneBin)
  Copy-Item -LiteralPath $standinCargo -Destination $loneBin

  foreach ($kv in $planted.GetEnumerator()) {
    $saved[$kv.Key] = [Environment]::GetEnvironmentVariable($kv.Key)
    [Environment]::SetEnvironmentVariable($kv.Key, $kv.Value)
  }

  # --- Refusals ----------------------------------------------------------------------------------------------------
  $junkDir = Join-Path $scratch 'junk'
  [void][IO.Directory]::CreateDirectory($junkDir)
  $junkNode = Join-Path $junkDir 'node-v24.22.3-win-x64.zip'
  [IO.File]::WriteAllText($junkNode, 'not the pinned runtime')
  $existing = Join-Path $scratch 'existing'
  [void][IO.Directory]::CreateDirectory($existing)
  $dotcargoParent = Join-Path $scratch 'dotcargo'
  [void][IO.Directory]::CreateDirectory((Join-Path $dotcargoParent '.cargo'))
  $underDotcargo = Join-Path $dotcargoParent 'deeper\out'

  [void](Test-Refusal 'out-exists' @{ Out = $existing } 'already exists')
  [void](Test-Refusal 'ref-branch-name' @{ Ref = 'main' } 'neither a version tag')
  [void](Test-Refusal 'ref-short-commit' @{ Ref = $head.Substring(0, 12) } 'neither a version tag')
  [void](Test-Refusal 'ref-unknown-tag' @{ Ref = 'v999.999.999' } 'does not name a commit')
  [void](Test-Refusal 'ref-unknown-commit' @{ Ref = ('0' * 40) } 'does not name a commit')
  [void](Test-Refusal 'cargo-missing' @{ Cargo = (Join-Path $scratch 'no-cargo.exe') } 'cargo not found')
  [void](Test-Refusal 'rustc-missing-beside-cargo' @{ Cargo = (Join-Path $loneBin 'cargo.exe') } 'rustc not found beside the pinned cargo')
  [void](Test-Refusal 'git-by-name' @{ Git = 'git' } '-Git must be the absolute path')
  [void](Test-Refusal 'dotcargo-above-out' @{ Out = $underDotcargo } 'exists above -Out')
  [void](Test-Refusal 'node-wrong-name' @{ NodeZip = $PythonNupkg } 'is not node-v24.22.3-win-x64.zip')
  [void](Test-Refusal 'node-missing' @{ NodeZip = (Join-Path $scratch 'node-v24.22.3-win-x64.zip') } 'not found')
  [void](Test-Refusal 'node-wrong-bytes' @{ NodeZip = $junkNode } 'and this release pins')
  [void](Test-Refusal 'python-missing' @{ PythonNupkg = (Join-Path $scratch 'python.3.13.17.nupkg') } 'not found')

  # --- Positive control: every check passes, the ref is exported, and cargo is reached with a clean environment -----
  $r = Invoke-Release $releaseScript @{}
  $exported = Test-Path -LiteralPath (Join-Path $r.Out 'source\Cargo.toml') -PathType Leaf
  $seen = Get-StandinEnv
  $reached = $null -ne $seen -and $seen['ARGS'] -ceq 'fetch --locked'
  Add-Arm 'control-reaches-fetch' ($r.Code -ne 0 -and $exported -and $reached) "exit $($r.Code), tree exported: $exported, fetch reached: $reached"
  if ($reached) {
    $leaked = @($planted.Keys | Where-Object { $seen.ContainsKey($_) -and $seen[$_] -ceq $planted[$_] })
    Add-Arm 'planted-variables-do-not-reach-cargo' ($leaked.Count -eq 0) "leaked: $($leaked -join ', ')"
    $wantRustc = Join-Path $standinBin 'rustc.exe'
    Add-Arm 'rustc-is-beside-cargo' ($seen['RUSTC'] -ceq $wantRustc) "RUSTC = $($seen['RUSTC'])"
    $wantHome = Join-Path $r.Out 'cargo-home'
    Add-Arm 'cargo-home-is-the-new-folder' ($seen['CARGO_HOME'] -ceq $wantHome) "CARGO_HOME = $($seen['CARGO_HOME'])"
  }

  # --- Sabotages ---------------------------------------------------------------------------------------------------
  $copy = New-Sabotaged 'pin' 'if ($got -cne $pin.Sha256) { throw "$from hashes $got, and this release pins $($pin.Sha256)" }'
  if ($copy) {
    [void](Invoke-Release $copy @{ NodeZip = $junkNode })
    $seen = Get-StandinEnv
    $caught = $null -ne $seen -and $seen['ARGS'] -ceq 'fetch --locked'
    Add-Arm 'sabotage-pin-removed-is-caught' $caught "the sabotaged copy went past the pin to cargo: $caught"
  }
  $copy = New-Sabotaged 'env' "if (`$v -match '^(CARGO_|RUSTC|IBB_RELEASE_)' -or `$v -in 'RUSTFLAGS', 'RUSTDOCFLAGS') { [void]`$psi.Environment.Remove(`$v) }"
  if ($copy) {
    [void](Invoke-Release $copy @{})
    $seen = Get-StandinEnv
    $caught = $null -ne $seen -and $seen['RUSTC_WRAPPER'] -ceq $planted.RUSTC_WRAPPER
    Add-Arm 'sabotage-env-removal-is-caught' $caught "the planted wrapper reached cargo through the sabotaged copy: $caught"
  }
  $copy = New-Sabotaged 'dotcargo' "if (Test-Path -LiteralPath `$found) { throw `"`$found exists above -Out; cargo would read its config, so build in a folder with no .cargo above it`" }"
  if ($copy) {
    [void](Invoke-Release $copy @{ Out = (Join-Path $dotcargoParent 'sabotaged\out') })
    $seen = Get-StandinEnv
    $caught = $null -ne $seen -and $seen['ARGS'] -ceq 'fetch --locked'
    Add-Arm 'sabotage-dotcargo-check-removed-is-caught' $caught "the sabotaged copy went under the .cargo to cargo: $caught"
  }

  # --- The real build, only with -BuildOut -------------------------------------------------------------------------
  if ($BuildOut) {
    $r = Invoke-Release $releaseScript @{ Out = $BuildOut; Cargo = $Cargo }
    $record = Join-Path $BuildOut 'release-record.json'
    $built = $r.Code -eq 0 -and (Test-Path -LiteralPath $record -PathType Leaf)
    Add-Arm 'build-succeeds-with-planted-variables' $built "exit $($r.Code), record written: $(Test-Path -LiteralPath $record)$(if (-not $built) { ", text: $(($r.Text -replace '\s+', ' ').Trim())" })"
    $lockCrates = @(Select-String -LiteralPath (Join-Path $Repo 'Cargo.lock') -Pattern '^source = "registry\+').Count
    $cache = Join-Path $BuildOut 'cargo-home\registry\cache'
    $fetched = if (Test-Path -LiteralPath $cache) { @(Get-ChildItem -LiteralPath $cache -Recurse -File -Filter '*.crate').Count } else { 0 }
    Add-Arm 'build-crates-come-from-the-new-cargo-home' ($lockCrates -gt 0 -and $fetched -eq $lockCrates) "Cargo.lock registry crates: $lockCrates, .crate files in $cache`: $fetched"
    Add-Arm 'build-never-used-the-planted-cargo-home' (-not (Test-Path -LiteralPath $plantedHome)) "planted CARGO_HOME exists: $(Test-Path -LiteralPath $plantedHome)"
    if ($built) { "release record of the build:"; Get-Content -LiteralPath $record -Raw }
  }
} finally {
  foreach ($k in $saved.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k]) }
  Remove-Item -LiteralPath $scratch -Recurse -Force
}

$results | Format-Table -AutoSize -Wrap | Out-String -Width 200
$failed = @($results | Where-Object { -not $_.Held }).Count
"$($results.Count - $failed) of $($results.Count) arms hold."
exit ([int]($failed -gt 0))
