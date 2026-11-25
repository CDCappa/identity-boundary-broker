# Test-ReleaseBaselineArms.ps1
# Arms for Test-ReleaseBaseline.ps1, on a three-file synthetic source in a scratch folder. Each case asserts the exit
# code AND the verdict line, never the exit code alone. The last case runs a sabotaged copy that skips the comparison
# with the baseline; it must PASS where the real one fails, or the arm that should catch it is blind.
#
#   pwsh -NoProfile -File <repo>\release\Test-ReleaseBaselineArms.ps1
$ErrorActionPreference = 'Stop'
$under = Join-Path $PSScriptRoot 'Test-ReleaseBaseline.ps1'
$scratch = Join-Path ([IO.Path]::GetTempPath()) ("release-baseline-arms-" + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($scratch)

function Write-Source([string]$Dir, [hashtable]$Files) {
  if (Test-Path $Dir) { Remove-Item -LiteralPath $Dir -Recurse -Force }
  [void][IO.Directory]::CreateDirectory($Dir)
  $lines = foreach ($k in ($Files.Keys | Sort-Object)) {
    $full = Join-Path $Dir $k
    [void][IO.Directory]::CreateDirectory((Split-Path $full))
    [IO.File]::WriteAllText($full, $Files[$k])
    $h = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes($full))).ToLowerInvariant()
    "$h  $k"
  }
  [IO.File]::WriteAllText((Join-Path $Dir 'SHA256SUMS'), (($lines -join "`n") + "`n"))
}

$files = @{ 'relay.exe' = 'r'; 'backends\a.conf' = 'a'; 'backends\b\x.py' = 'x' }
$src = Join-Path $scratch 'src'
$base = Join-Path $scratch 'baseline'
$results = [Collections.Generic.List[string]]::new()
$bad = 0

function Invoke-Case([string]$Name, [int]$WantExit, [string]$WantText, [string]$Script = $under) {
  $out = & pwsh -NoProfile -File $Script -Source $src -Baseline $base 2>&1 | Out-String
  $ok = ($LASTEXITCODE -eq $WantExit) -and ($out -like "*$WantText*")
  $script:results.Add(("{0,-5} {1} (exit {2})" -f $(if ($ok) { 'ok' } else { 'BAD' }), $Name, $LASTEXITCODE))
  if (-not $ok) { $script:bad++; $script:results.Add($out) }
}

# A positive control first: the destination of every write is the scratch folder.
Write-Source $src $files
if (-not [IO.File]::Exists((Join-Path $scratch 'src\backends\b\x.py'))) { 'VOID: the scratch source was not written'; exit 2 }

Copy-Item (Join-Path $src 'SHA256SUMS') $base
Invoke-Case 'equal source and baseline' 0 'PASS:'

Write-Source $src $files; Copy-Item (Join-Path $src 'SHA256SUMS') $base
[IO.File]::WriteAllText((Join-Path $src 'backends\a.conf'), 'tampered')
Invoke-Case 'a file differs from its own manifest' 1 'hash differs from its own manifest: backends\a.conf'

Write-Source $src $files; Copy-Item (Join-Path $src 'SHA256SUMS') $base
[IO.File]::WriteAllText((Join-Path $src 'backends\planted.py'), 'p')
Invoke-Case 'a file outside the manifest' 1 'file outside the manifest: backends\planted.py'

Write-Source $src $files
$changed = @{} + $files; $changed['backends\a.conf'] = 'other'
Write-Source (Join-Path $scratch 'other') $changed
Copy-Item (Join-Path $scratch 'other\SHA256SUMS') $base -Force
Invoke-Case 'the baseline hashes a file differently' 1 'hashed differently: backends\a.conf'

$fewer = @{} + $files; $fewer.Remove('relay.exe')
Write-Source (Join-Path $scratch 'other') $fewer
Copy-Item (Join-Path $scratch 'other\SHA256SUMS') $base -Force
Invoke-Case 'the source has a file the baseline lacks' 1 'extra in the source: relay.exe'

$lines = [IO.File]::ReadAllLines((Join-Path $src 'SHA256SUMS')); [array]::Reverse($lines)
[IO.File]::WriteAllText($base, (($lines -join "`n") + "`n"))
Invoke-Case 'same entries in another order' 1 'same entries, different bytes'

[IO.File]::WriteAllText($base, "not a manifest line`n")
Invoke-Case 'a malformed baseline line' 1 'is not'

Remove-Item -LiteralPath $base -Force
Invoke-Case 'the baseline is missing' 2 'VOID:'

# The sabotage: a copy that never compares with the baseline. The real one fails on this baseline; the copy must pass,
# which proves the 'hashed differently' case above is what catches a generator drift.
Write-Source (Join-Path $scratch 'other') $changed
Copy-Item (Join-Path $scratch 'other\SHA256SUMS') $base -Force
$sab = Join-Path $scratch 'sabotaged.ps1'
$text = [IO.File]::ReadAllText($under).Replace('if (-not $sameBytes) {', 'if ($false) {')
if ($text -eq [IO.File]::ReadAllText($under)) { 'VOID: the sabotage did not apply'; exit 2 }
[IO.File]::WriteAllText($sab, $text)
Invoke-Case 'SABOTAGED copy without the baseline comparison passes (blind)' 0 'PASS:' $sab
Invoke-Case 'the real script fails the same baseline' 1 'hashed differently'

# Generated-files mode: the baseline is a source FOLDER, and only the paths matching -Paths are compared.
function Invoke-PathsCase([string]$Name, [int]$WantExit, [string]$WantText, [string[]]$Paths) {
  $out = & pwsh -NoProfile -File $under -Source $src -Baseline (Join-Path $scratch 'basesrc') -Paths $Paths 2>&1 | Out-String
  $ok = ($LASTEXITCODE -eq $WantExit) -and ($out -like "*$WantText*")
  $script:results.Add(("{0,-5} {1} (exit {2})" -f $(if ($ok) { 'ok' } else { 'BAD' }), $Name, $LASTEXITCODE))
  if (-not $ok) { $script:bad++; $script:results.Add($out) }
}
Write-Source (Join-Path $scratch 'basesrc') $files
$copiedMoved = @{} + $files; $copiedMoved['relay.exe'] = 'rebuilt'
Write-Source $src $copiedMoved
Invoke-PathsCase 'generated equal while a COPIED file moved (the reason for this mode)' 0 'PASS:' @('backends\*.conf')
Invoke-PathsCase 'the copied file is caught when it is in the patterns' 1 'hashed differently: relay.exe' @('relay.exe')
Write-Source $src $changed
Invoke-PathsCase 'a generated file differs' 1 'hashed differently: backends\a.conf' @('backends\*.conf')
Invoke-PathsCase 'a pattern that matches nothing' 1 'matches nothing in either manifest' @('backends\*.toml')
Invoke-PathsCase 'two patterns as the command line passes them, one string' 1 'hashed differently: backends\a.conf' @("'relay.exe','backends\*.conf'")
[IO.File]::WriteAllText((Join-Path $scratch 'basesrc\backends\a.conf'), 'tampered')
Invoke-PathsCase 'a baseline folder that is not whole' 1 'baseline: hash differs from its own manifest' @('relay.exe')

Remove-Item -LiteralPath $scratch -Recurse -Force
$results
if ($bad) { "FAIL: $bad case(s)"; exit 1 }
"PASS: $($results.Count) cases"
exit 0
