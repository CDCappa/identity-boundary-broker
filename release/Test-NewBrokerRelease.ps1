# Test-NewBrokerRelease.ps1
# The arms of New-BrokerRelease.ps1. Each refusal arm feeds one bad input and asserts the refusal's text AND that the
# output folder was not created, because every check runs before anything is written.
#
# The positive control passes every check with a stand-in for cargo. The stand-in is compiled here from a few lines of
# C# with the .NET Framework compiler that ships with Windows. It writes to a file beside itself the NAMES of every
# variable it received, the values of the few the arms read, and its arguments, and then fails at once. Before the runs,
# the test plants in its own environment, where every child inherits them: a compiler wrapper, a linker, VCINSTALLDIR,
# a CARGO_HOME, RUSTFLAGS, and a folder at the front of PATH holding a fake link.exe. The control then shows:
#   - the child got exactly the variables the script names, and nothing planted;
#   - RUSTC was the rustc.exe beside the pinned cargo, and CARGO_HOME the new folder inside -Out.
#
# Two arms run the script against local clones of the repository, made here:
#   - one clone has a smudge filter on every file (its own .git\config and .git\info\attributes) and a replace ref that
#     swaps the exported commit for its parent. A control shows both plants change what `git archive` and `rev-parse`
#     see. The exported tree must still equal the commit's own blobs, path for path and byte for byte;
#   - the other has its objects unpacked and one blob's loose object rewritten with other content. The run must refuse.
#
# Sabotaged copies of the script must each let through what their arm watches: a wrong runtime, the caller's
# environment, a build under a `.cargo` folder, a tampered object, and a replace ref.
#
# With -BuildOut, one more arm runs a REAL release build into that new folder and keeps it. It is a heavy job of about a
# minute, and it uses the network for `cargo fetch`. The planted variables stay set during it: the wrapper and the
# linker name programs that do not exist, and the fake link.exe on PATH fails, so the build succeeds only if none of
# them reached it. The arm also asserts that every registry crate of Cargo.lock was downloaded into the new CARGO_HOME,
# and that the planted CARGO_HOME was never created.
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
$parent = (& $Git -C $Repo rev-parse 'HEAD~1').Trim()
$results = [Collections.Generic.List[object]]::new()

# The only variables the release script gives a cargo child: its $BaseEnv and its cargo variables, by upper-case name.
$expectedNames = @('CARGO_HOME', 'NUMBER_OF_PROCESSORS', 'PATH', 'PATHEXT', 'PROCESSOR_ARCHITECTURE', 'PROGRAMDATA',
  'RUSTC', 'SYSTEMDRIVE', 'SYSTEMROOT', 'TEMP', 'TMP', 'WINDIR') | Sort-Object

# The variables planted in this process, which every child inherits. Each one would change the build if it reached cargo.
$plantedHome = Join-Path $scratch 'planted-cargo-home'
$plantedPath = Join-Path $scratch 'planted-path'
$planted = [ordered]@{
  RUSTC_WRAPPER                              = (Join-Path $scratch 'planted-wrapper-does-not-exist.exe')
  RUSTC_WORKSPACE_WRAPPER                    = (Join-Path $scratch 'planted-wrapper-does-not-exist.exe')
  CARGO_HOME                                 = $plantedHome
  CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER = (Join-Path $scratch 'planted-linker-does-not-exist.exe')
  RUSTFLAGS                                  = '-C opt-level=0'
  RUSTDOCFLAGS                               = '-C opt-level=0'
  VCINSTALLDIR                               = (Join-Path $scratch 'planted-vc')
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

# What the stand-in cargo received in the last run: NAMES (every variable name, sorted, upper case), ARGS, and the values
# it records; $null when it never ran. A run reached cargo when ARGS is there: the script's error text cannot show it,
# because pwsh wraps that text at the console width and can split any phrase in it.
function Get-StandinEnv {
  $files = @(Get-ChildItem -LiteralPath $standinBin -Filter 'env-*.txt')
  if ($files.Count -ne 1) { return $null }
  $e = @{}
  foreach ($l in [IO.File]::ReadAllLines($files[0].FullName)) { $i = $l.IndexOf('='); $e[$l.Substring(0, $i)] = $l.Substring($i + 1) }
  $e
}
function Test-ReachedFetch { $s = Get-StandinEnv; $null -ne $s -and $s['ARGS'] -ceq 'fetch --locked' }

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

# Writes a copy of the release script with each given text removed, or records the arm as failed when one is gone.
function New-Sabotaged([string]$Name, [string[]]$Texts) {
  $text = [IO.File]::ReadAllText($releaseScript)
  foreach ($t in $Texts) {
    if (-not $text.Contains($t)) { Add-Arm "sabotage-$Name-applies" $false "not found in the script: $t"; return $null }
    $text = $text.Replace($t, '')
  }
  $copy = Join-Path $scratch "New-BrokerRelease.$Name.ps1"
  [IO.File]::WriteAllText($copy, $text, [Text.UTF8Encoding]::new($false))
  $copy
}

# Git's id of a file's bytes as a blob, computed here, independently of the script.
function Get-BlobId([string]$Path) {
  $bytes = [IO.File]::ReadAllBytes($Path)
  $h = [Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA1)
  $h.AppendData([Text.Encoding]::ASCII.GetBytes("blob $($bytes.Length)`0")); $h.AppendData($bytes)
  $id = [Convert]::ToHexString($h.GetHashAndReset()).ToLowerInvariant(); $h.Dispose(); $id
}

# Compares an exported tree with the commit's own listing, read from the ORIGINAL repository; returns '' when equal,
# else the first differences.
function Compare-ExportedTree([string]$TreeDir, [string]$Commit) {
  $want = @{}
  foreach ($e in (& $Git --no-replace-objects -C $Repo ls-tree -r -z --full-tree $Commit) -split "`0") {
    if ($e -match '^\d{6} blob ([0-9a-f]{40})\t(.+)\z') { $want[$Matches[2]] = $Matches[1] }
  }
  $got = @{}
  if (Test-Path -LiteralPath $TreeDir) {
    foreach ($f in Get-ChildItem -LiteralPath $TreeDir -Recurse -File -Force) {
      $got[[IO.Path]::GetRelativePath($TreeDir, $f.FullName).Replace('\', '/')] = Get-BlobId $f.FullName
    }
  }
  $diff = @(@($want.Keys) + @($got.Keys) | Sort-Object -Unique | Where-Object { $want[$_] -cne $got[$_] })
  if ($want.Count -eq 0) { return 'the listing of the commit is empty' }
  ($diff | Select-Object -First 3 | ForEach-Object { "$_ want=$($want[$_]) got=$($got[$_])" }) -join '; '
}

try {
  # --- The stand-in cargo, a rustc beside it, and a fake link.exe ---------------------------------------------------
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
    var names = new List<string>();
    var lines = new List<string>();
    foreach (DictionaryEntry e in Environment.GetEnvironmentVariables()) {
      var name = ((string)e.Key).ToUpperInvariant();
      names.Add(name);
      if (name.StartsWith("CARGO") || name.StartsWith("RUST") || name.StartsWith("IBB_") || name == "PATH" || name == "VCINSTALLDIR") {
        lines.Add(name + "=" + e.Value);
      }
    }
    names.Sort(StringComparer.Ordinal);
    lines.Add("NAMES=" + string.Join(",", names.ToArray()));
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
  # A link.exe that fails, at the front of PATH: with VCINSTALLDIR set, rustc runs the first link.exe on PATH.
  [void][IO.Directory]::CreateDirectory($plantedPath)
  Copy-Item -LiteralPath $standinCargo -Destination (Join-Path $plantedPath 'link.exe')

  # --- The two clones, made before anything is planted ---------------------------------------------------------------
  $filterClone = Join-Path $scratch 'clone-filter-replace'
  $tamperClone = Join-Path $scratch 'clone-tampered-object'
  & $Git clone --quiet --no-local $Repo $filterClone
  if ($LASTEXITCODE -ne 0) { throw 'the filter clone failed' }
  & $Git clone --quiet --no-local $Repo $tamperClone
  if ($LASTEXITCODE -ne 0) { throw 'the tamper clone failed' }

  # A smudge filter on every file, from the clone's own config and attributes, and a replace ref on the exported commit.
  [IO.File]::AppendAllText((Join-Path $filterClone '.git\config'), "[filter `"probe`"]`n`tsmudge = echo smudged-by-the-probe`n")
  [IO.File]::WriteAllText((Join-Path $filterClone '.git\info\attributes'), "* filter=probe`n")
  & $Git -C $filterClone replace $head $parent
  if ($LASTEXITCODE -ne 0) { throw 'git replace failed in the filter clone' }
  $archived = & $Git -C $filterClone archive --format=tar $head README.md | Out-String
  $replacedTree = (& $Git -C $filterClone rev-parse "$head^{tree}").Trim()
  $ownTree = (& $Git --no-replace-objects -C $filterClone rev-parse "$head^{tree}").Trim()
  Add-Arm 'control-plants-change-git-archive-and-rev-parse' ($archived.Contains('smudged-by-the-probe') -and $replacedTree -cne $ownTree) "archive smudged: $($archived.Contains('smudged-by-the-probe')), replaced tree $replacedTree vs own $ownTree"

  # Unpack the tamper clone's objects, then rewrite README.md's loose object with other content under the same id.
  $packDir = Join-Path $tamperClone '.git\objects\pack'
  $moved = Join-Path $scratch 'moved-packs'
  [void][IO.Directory]::CreateDirectory($moved)
  # Git writes packs read-only, and Start-Process opens a redirected input file with write access.
  foreach ($f in Get-ChildItem -LiteralPath $packDir -File) { $f.IsReadOnly = $false; Move-Item -LiteralPath $f.FullName -Destination $moved }
  foreach ($pack in Get-ChildItem -LiteralPath $moved -Filter '*.pack') {
    $u = Start-Process -FilePath $Git -ArgumentList @('-C', "`"$tamperClone`"", 'unpack-objects', '-q') -RedirectStandardInput $pack.FullName -NoNewWindow -Wait -PassThru
    if ($u.ExitCode -ne 0) { throw "unpack-objects failed with $($u.ExitCode)" }
  }
  $readmeId = (& $Git -C $tamperClone rev-parse "${head}:README.md").Trim()
  $loose = Join-Path $tamperClone ".git\objects\$($readmeId.Substring(0, 2))\$($readmeId.Substring(2))"
  if (-not (Test-Path -LiteralPath $loose)) { throw "README.md's object $readmeId is not a loose object after unpacking" }
  $content = [Text.Encoding]::ASCII.GetBytes("tampered`n")
  $raw = [byte[]]([Text.Encoding]::ASCII.GetBytes("blob $($content.Length)`0") + $content)
  $ms = [IO.MemoryStream]::new()
  $z = [IO.Compression.ZLibStream]::new($ms, [IO.Compression.CompressionLevel]::Optimal, $true)
  $z.Write($raw, 0, $raw.Length); $z.Dispose()
  (Get-Item -LiteralPath $loose).IsReadOnly = $false
  [IO.File]::WriteAllBytes($loose, $ms.ToArray())

  # --- Plant the caller's environment --------------------------------------------------------------------------------
  foreach ($kv in $planted.GetEnumerator()) {
    $saved[$kv.Key] = [Environment]::GetEnvironmentVariable($kv.Key)
    [Environment]::SetEnvironmentVariable($kv.Key, $kv.Value)
  }
  $saved['PATH'] = $env:PATH
  $env:PATH = "$plantedPath;$env:PATH"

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

  # --- Positive control: every check passes, the commit is exported, and cargo gets only the named variables --------
  $r = Invoke-Release $releaseScript @{}
  $exportDiff = Compare-ExportedTree (Join-Path $r.Out 'source') $head
  $reached = Test-ReachedFetch
  Add-Arm 'control-reaches-fetch' ($r.Code -ne 0 -and $reached -and -not $exportDiff) "exit $($r.Code), fetch reached: $reached, export differences: '$exportDiff'"
  $seen = Get-StandinEnv
  if ($reached) {
    $names = $seen['NAMES']
    Add-Arm 'child-environment-is-exactly-the-named-set' ($names -ceq ($expectedNames -join ',')) "got: $names"
    $leaked = @($planted.Keys | Where-Object { $seen.ContainsKey($_) -and $seen[$_] -ceq $planted[$_] })
    Add-Arm 'planted-variables-do-not-reach-cargo' ($leaked.Count -eq 0 -and -not $seen['PATH'].Contains($plantedPath)) "leaked: $($leaked -join ', '), PATH = $($seen['PATH'])"
    Add-Arm 'rustc-is-beside-cargo' ($seen['RUSTC'] -ceq (Join-Path $standinBin 'rustc.exe')) "RUSTC = $($seen['RUSTC'])"
    Add-Arm 'cargo-home-is-the-new-folder' ($seen['CARGO_HOME'] -ceq (Join-Path $r.Out 'cargo-home')) "CARGO_HOME = $($seen['CARGO_HOME'])"
  }

  # --- The export: a filter and a replace ref change nothing; a tampered object refuses --------------------------------
  $r = Invoke-Release $releaseScript @{ Repo = $filterClone }
  $exportDiff = Compare-ExportedTree (Join-Path $r.Out 'source') $head
  Add-Arm 'filter-and-replace-ref-do-not-change-the-export' ((Test-ReachedFetch) -and -not $exportDiff) "fetch reached: $(Test-ReachedFetch), export differences: '$exportDiff'"
  # This refusal comes after -Out is created, during the export, so the arm asserts that cargo was never reached.
  $r = Invoke-Release $releaseScript @{ Repo = $tamperClone }
  # Whitespace and the error view's `|` gutters removed, so a wrap inside the phrase cannot hide it.
  $flat = ($r.Text -replace '[\s|]+', '')
  $held = $r.Code -ne 0 -and $flat.Contains("object$($readmeId)doesnothashtoitsid") -and -not (Test-ReachedFetch)
  Add-Arm 'tampered-object-refuses' $held "exit $($r.Code), fetch reached: $(Test-ReachedFetch), text: $(($r.Text -replace '\s+', ' ').Trim())"

  # --- Sabotages ---------------------------------------------------------------------------------------------------
  $copy = New-Sabotaged 'pin' @('if ($got -cne $pin.Sha256) { throw "$from hashes $got, and this release pins $($pin.Sha256)" }')
  if ($copy) {
    [void](Invoke-Release $copy @{ NodeZip = $junkNode })
    Add-Arm 'sabotage-pin-removed-is-caught' (Test-ReachedFetch) "the sabotaged copy went past the pin to cargo: $(Test-ReachedFetch)"
  }
  $copy = New-Sabotaged 'env' @('$psi.Environment.Clear()')
  if ($copy) {
    [void](Invoke-Release $copy @{})
    $seen = Get-StandinEnv
    $caught = $null -ne $seen -and $seen['VCINSTALLDIR'] -ceq $planted.VCINSTALLDIR -and $seen['RUSTC_WRAPPER'] -ceq $planted.RUSTC_WRAPPER
    Add-Arm 'sabotage-env-clear-removed-is-caught' $caught "the planted VCINSTALLDIR and wrapper reached cargo through the sabotaged copy: $caught"
  }
  $copy = New-Sabotaged 'dotcargo' @("if (Test-Path -LiteralPath `$found) { throw `"`$found exists above -Out; cargo would read its config, so build in a folder with no .cargo above it`" }")
  if ($copy) {
    [void](Invoke-Release $copy @{ Out = (Join-Path $dotcargoParent 'sabotaged\out') })
    Add-Arm 'sabotage-dotcargo-check-removed-is-caught' (Test-ReachedFetch) "the sabotaged copy went under the .cargo to cargo: $(Test-ReachedFetch)"
  }
  $hashLine = 'if ($got -cne $id) { throw "object $id does not hash to its id (its content hashes to $got)" }'
  $copy = New-Sabotaged 'object-hash' @($hashLine)
  if ($copy) {
    $r = Invoke-Release $copy @{ Repo = $tamperClone }
    $readme = Join-Path $r.Out 'source\README.md'
    $caught = (Test-ReachedFetch) -and (Test-Path -LiteralPath $readme) -and [IO.File]::ReadAllText($readme) -ceq "tampered`n"
    Add-Arm 'sabotage-object-hash-removed-is-caught' $caught "the tampered README reached the build through the sabotaged copy: $caught"
  }
  $copy = New-Sabotaged 'replace' @($hashLine, "'--no-replace-objects', ")
  if ($copy) {
    $r = Invoke-Release $copy @{ Repo = $filterClone }
    $exportDiff = Compare-ExportedTree (Join-Path $r.Out 'source') $head
    $caught = (Test-ReachedFetch) -and [bool]$exportDiff
    Add-Arm 'sabotage-no-replace-objects-removed-is-caught' $caught "the replaced commit's tree reached the build through the sabotaged copy: $caught ($exportDiff)"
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
  # The clones' loose objects are read-only, as git writes them.
  Get-ChildItem -LiteralPath $scratch -Recurse -File -Force | Where-Object IsReadOnly | ForEach-Object { $_.IsReadOnly = $false }
  Remove-Item -LiteralPath $scratch -Recurse -Force
}

$results | Format-Table -AutoSize -Wrap | Out-String -Width 200
$failed = @($results | Where-Object { -not $_.Held }).Count
"$($results.Count - $failed) of $($results.Count) arms hold."
exit ([int]($failed -gt 0))
