# Test-NewBrokerRelease.ps1
# The arms of New-BrokerRelease.ps1 that need no build. Each refusal arm feeds one bad input and asserts the refusal's
# text AND that the output folder was not created, because every check runs before anything is written. The positive
# control passes every check with a stand-in for cargo that fails at once, so it shows the export ran and the build was
# reached. A sabotaged copy of the script, with the runtime pin check removed, must let a wrong runtime through, which
# proves the pin arm watches that line.
#
# It builds nothing and installs nothing. It writes only under a new folder in the temp folder, removed at the end.
#
#   pwsh -NoProfile -File <repo>\release\Test-NewBrokerRelease.ps1 -NodeZip <node-v24.22.3-win-x64.zip>
#     -PythonNupkg <python.3.13.17.nupkg>
#
# Exit 0 when every arm holds, 1 when one fails.
param(
  [Parameter(Mandatory)][string]$NodeZip,
  [Parameter(Mandatory)][string]$PythonNupkg,
  [string]$Repo = (Split-Path -Parent $PSScriptRoot)
)
$ErrorActionPreference = 'Stop'
$releaseScript = Join-Path $PSScriptRoot 'New-BrokerRelease.ps1'
$scratch = Join-Path ([IO.Path]::GetTempPath()) "ibb-release-arms-$([Guid]::NewGuid().ToString('N'))"
[void][IO.Directory]::CreateDirectory($scratch)
# A stand-in for cargo that exits non-zero at once on any argument list, and never reads its standard input.
$fakeCargo = Join-Path ([Environment]::SystemDirectory) 'where.exe'
$head = (git -C $Repo rev-parse HEAD).Trim()
$results = [Collections.Generic.List[object]]::new()

# Runs the script (or a copy of it) in a child, so a throw is its exit code and its message; returns @{ Code; Text }.
function Invoke-Release([string]$Script, [hashtable]$Overrides) {
  $a = [ordered]@{ Ref = $head; Out = (Join-Path $scratch "out-$([Guid]::NewGuid().ToString('N'))"); NodeZip = $NodeZip; PythonNupkg = $PythonNupkg; Repo = $Repo; Cargo = $fakeCargo }
  foreach ($k in $Overrides.Keys) { $a[$k] = $Overrides[$k] }
  $argv = @('-NoProfile', '-File', $Script)
  foreach ($k in $a.Keys) { $argv += "-$k"; $argv += "$($a[$k])" }
  $text = & pwsh @argv 2>&1 | Out-String
  [pscustomobject]@{ Code = $LASTEXITCODE; Text = $text; Out = $a.Out }
}

function Add-Arm([string]$Name, [bool]$Held, [string]$Detail) {
  $results.Add([pscustomobject]@{ Arm = $Name; Held = $Held; Detail = $Detail })
}

# A refusal arm holds when the run failed, its text carries $Expect, and nothing was written: no output folder, or,
# when the arm hands an existing one, that folder still empty.
function Test-Refusal([string]$Name, [hashtable]$Overrides, [string]$Expect, [string]$Script = $releaseScript) {
  $r = Invoke-Release $Script $Overrides
  $given = $Overrides.ContainsKey('Out')
  $written = if ($given) { @(Get-ChildItem -LiteralPath $r.Out -Force).Count -gt 0 } else { Test-Path -LiteralPath $r.Out }
  $held = $r.Code -ne 0 -and $r.Text.Contains($Expect) -and -not $written
  Add-Arm $Name $held "exit $($r.Code), output written: $written, text: $(($r.Text -replace '\s+', ' ').Trim())"
  $r
}

try {
  $junkDir = Join-Path $scratch 'junk'
  [void][IO.Directory]::CreateDirectory($junkDir)
  $junkNode = Join-Path $junkDir 'node-v24.22.3-win-x64.zip'
  [IO.File]::WriteAllText($junkNode, 'not the pinned runtime')
  $existing = Join-Path $scratch 'existing'
  [void][IO.Directory]::CreateDirectory($existing)

  [void](Test-Refusal 'out-exists' @{ Out = $existing } 'already exists')
  [void](Test-Refusal 'ref-branch-name' @{ Ref = 'main' } 'neither a version tag')
  [void](Test-Refusal 'ref-short-commit' @{ Ref = $head.Substring(0, 12) } 'neither a version tag')
  [void](Test-Refusal 'ref-unknown-tag' @{ Ref = 'v999.999.999' } 'does not name a commit')
  [void](Test-Refusal 'ref-unknown-commit' @{ Ref = ('0' * 40) } 'does not name a commit')
  [void](Test-Refusal 'cargo-missing' @{ Cargo = (Join-Path $scratch 'no-cargo.exe') } 'cargo not found')
  [void](Test-Refusal 'node-wrong-name' @{ NodeZip = $PythonNupkg } 'is not node-v24.22.3-win-x64.zip')
  [void](Test-Refusal 'node-missing' @{ NodeZip = (Join-Path $scratch 'node-v24.22.3-win-x64.zip') } 'not found')
  [void](Test-Refusal 'node-wrong-bytes' @{ NodeZip = $junkNode } 'and this release pins')
  [void](Test-Refusal 'python-missing' @{ PythonNupkg = (Join-Path $scratch 'python.3.13.17.nupkg') } 'not found')

  # Positive control: every check passes, the ref is exported, and the stand-in cargo fails the first build.
  $r = Invoke-Release $releaseScript @{}
  $exported = Test-Path -LiteralPath (Join-Path $r.Out 'source\Cargo.toml') -PathType Leaf
  $reached = $r.Text.Contains('where.exe build --release')
  Add-Arm 'control-reaches-build' ($r.Code -ne 0 -and $exported -and $reached) "exit $($r.Code), tree exported: $exported, build reached: $reached"

  # Sabotage: the same script with its runtime pin comparison removed must NOT refuse the wrong runtime.
  $sabotaged = Join-Path $scratch 'New-BrokerRelease.sabotaged.ps1'
  $text = [IO.File]::ReadAllText($releaseScript)
  $line = 'if ($got -cne $pin.Sha256) { throw "$from hashes $got, and this release pins $($pin.Sha256)" }'
  if (-not $text.Contains($line)) { Add-Arm 'sabotage-applies' $false 'the pin line was not found in the script' }
  else {
    [IO.File]::WriteAllText($sabotaged, $text.Replace($line, ''), [Text.UTF8Encoding]::new($false))
    $r = Invoke-Release $sabotaged @{ NodeZip = $junkNode }
    $caught = -not $r.Text.Contains('and this release pins') -and $r.Text.Contains('where.exe build --release')
    Add-Arm 'sabotage-pin-removed-is-caught' $caught "the sabotaged copy went past the pin to the build: $caught"
  }
} finally {
  Remove-Item -LiteralPath $scratch -Recurse -Force
}

$results | Format-Table -AutoSize -Wrap | Out-String -Width 200
$failed = @($results | Where-Object { -not $_.Held }).Count
"$($results.Count - $failed) of $($results.Count) arms hold."
exit ([int]($failed -gt 0))
