# Test-ReleaseBaseline.ps1
# The regression baseline of the release generator. It answers one question: did the generator, given a profile and
# the same inputs, produce exactly the install source that was installed before?
#
# It judges two things, in this order:
#   1. The source is whole: every file the source's own SHA256SUMS lists exists and hashes to its line, and no file
#      outside SHA256SUMS sits in the source (the report file excepted, which install never reads).
#   2. The source equals the baseline: its SHA256SUMS equals the baseline manifest byte for byte. On a difference it
#      names each path that is missing, extra or hashed differently, so a failure says where the generator drifted.
#
# The whole-source mode holds only while nothing the source copies has moved: a `-FromInstalled` source copies the
# install, which every elevated install step changes, and a re-stage or a rebuild is not byte-identical. So a second mode compares
# only the files the generator writes itself:
#   -Paths <wildcards>: step 2 compares, for every manifest path matching one of the wildcards, the hash in the source's
#   manifest with the hash in the baseline's. The baseline is then a source FOLDER, judged whole first, and a pattern that
#   matches nothing in either manifest fails, so a typo cannot pass as an empty comparison.
#
# Exit 0 PASS, 1 FAIL, 2 VOID (an input is missing or unreadable, so nothing was judged).
#
#   pwsh -NoProfile -File <repo>\release\Test-ReleaseBaseline.ps1 -Source <install source folder> -Baseline <SHA256SUMS copy>
#   pwsh -NoProfile -File <repo>\release\Test-ReleaseBaseline.ps1 -Source <new source> -Baseline <installed source folder> -Paths 'backends\*.conf','backends\*.json'
param(
  [Parameter(Mandatory)] [string]$Source,
  [Parameter(Mandatory)] [string]$Baseline,
  [string[]]$Paths
)
$ErrorActionPreference = 'Stop'
# Through `pwsh -File`, a list arrives as ONE string with its commas and quotes (measured: the pattern list matched
# nothing). Split it here so the command line and a direct call mean the same patterns.
if ($Paths) { $Paths = @($Paths | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().Trim("'", '"') } | Where-Object { $_ }) }

# The one file install never reads; the generator writes it beside the manifest for the human.
$NotInstalled = @('SHA256SUMS', 'install-source-report.txt')

function Read-Manifest([string]$Path) {
  # Lines are "<64 lowercase hex>  <relative path>". A line of any other shape is a broken manifest, never skipped.
  $map = [ordered]@{}
  $n = 0
  foreach ($line in [IO.File]::ReadAllLines($Path)) {
    $n++
    if ($line -cnotmatch '^([0-9a-f]{64})  (.+)$') { throw "$Path line $n is not '<sha256>  <path>'" }
    if ($map.Contains($Matches[2])) { throw "$Path line $n repeats $($Matches[2])" }
    $map[$Matches[2]] = $Matches[1]
  }
  $map
}

$fail = [Collections.Generic.List[string]]::new()

# 1. A source folder is whole: every listed file present at its hash, nothing outside the manifest.
function Test-Whole([string]$Folder, [string]$Label) {
  $m = Read-Manifest (Join-Path $Folder 'SHA256SUMS')
  foreach ($rel in $m.Keys) {
    $full = Join-Path $Folder $rel
    if (-not [IO.File]::Exists($full)) { $fail.Add("${Label}: listed but absent: $rel"); continue }
    $h = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes($full))).ToLowerInvariant()
    if ($h -cne $m[$rel]) { $fail.Add("${Label}: hash differs from its own manifest: $rel") }
  }
  $root = [IO.Path]::GetFullPath($Folder).TrimEnd('\') + '\'
  foreach ($f in [IO.Directory]::EnumerateFiles($Folder, '*', [IO.SearchOption]::AllDirectories)) {
    $rel = $f.Substring($root.Length)
    if ($NotInstalled -contains $rel) { continue }
    if (-not $m.Contains($rel)) { $fail.Add("${Label}: file outside the manifest: $rel") }
  }
  $m
}

$manifestPath = Join-Path $Source 'SHA256SUMS'
$baseManifest = if ($Paths) { Join-Path $Baseline 'SHA256SUMS' } else { $Baseline }
foreach ($p in $manifestPath, $baseManifest) {
  if (-not [IO.File]::Exists($p)) { "VOID: $p does not exist"; exit 2 }
}
$listed = Test-Whole $Source 'source'

if ($Paths) {
  # 2, generated-files mode: the matching paths, hash for hash.
  $base = Test-Whole $Baseline 'baseline'
  foreach ($pat in $Paths) {
    $mine = @($listed.Keys | Where-Object { $_ -like $pat })
    $theirs = @($base.Keys | Where-Object { $_ -like $pat })
    if ($mine.Count -eq 0 -and $theirs.Count -eq 0) { $fail.Add("pattern matches nothing in either manifest: $pat"); continue }
    foreach ($rel in $theirs) {
      if (-not $listed.Contains($rel)) { $fail.Add("generated: missing from the source: $rel") }
      elseif ($listed[$rel] -cne $base[$rel]) { $fail.Add("generated: hashed differently: $rel") }
    }
    foreach ($rel in $mine) { if (-not $base.Contains($rel)) { $fail.Add("generated: extra in the source: $rel") } }
  }
  "source:   $Source ($($listed.Count) files)"
  "baseline: $Baseline ($($base.Count) files), paths: $($Paths -join ', ')"
  if ($fail.Count) { $fail | ForEach-Object { "  $_" }; "FAIL: $($fail.Count) difference(s)"; exit 1 }
  'PASS: both sources are whole and every generated file matches the baseline'
  exit 0
}

# 2, whole-source mode: the source equals the baseline.
$sameBytes = [Linq.Enumerable]::SequenceEqual([IO.File]::ReadAllBytes($manifestPath), [IO.File]::ReadAllBytes($Baseline))
if (-not $sameBytes) {
  $base = Read-Manifest $Baseline
  foreach ($rel in $base.Keys) {
    if (-not $listed.Contains($rel)) { $fail.Add("baseline: missing from the source: $rel") }
    elseif ($listed[$rel] -cne $base[$rel]) { $fail.Add("baseline: hashed differently: $rel") }
  }
  foreach ($rel in $listed.Keys) { if (-not $base.Contains($rel)) { $fail.Add("baseline: extra in the source: $rel") } }
  # Same set and same hashes but different bytes means only the order or the line endings moved.
  if ($fail.Count -eq 0) { $fail.Add('baseline: same entries, different bytes (order or line endings)') }
}

"source:   $Source ($($listed.Count) files)"
"baseline: $Baseline"
if ($fail.Count) {
  $fail | ForEach-Object { "  $_" }
  "FAIL: $($fail.Count) difference(s)"
  exit 1
}
'PASS: the source is whole and equals the baseline byte for byte'
exit 0
