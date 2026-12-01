# Test-BrokerSourceChain.ps1
# surface: none checker - judges a CHAIN of install sources for successive `broker backend add` calls against the live
# install, NON-elevated and read-only, the same comparison `others_match_installed` makes at each add, run on the
# manifest digests a signer approved (library `Test-BrokerSourceChain`). From the second link on it also requires every
# root file of the link before (relay.exe, handout.exe) at the same digest, which that comparison never sees.
#
# Run it twice: once before the chain is signed, and once right before the elevated session that adds it. Each run
# prints its time and the install tree's digest, so the two runs compare in one value; when the second differs from the
# first, the install moved after the signature, and the session does not start.
#
# The chain file holds one line per link, in the order the adds run:
#   <manifest SHA-256>  <backend the link adds>  <source folder>
# Blank lines and lines starting with `#` are skipped.
#
#   pwsh -NoProfile -File <repo>\release\Test-BrokerSourceChain.ps1 -ProfilePath <profile.json> -ChainFile <chain.txt>
# -InstallRoot replaces the install root the profile names; the arms point it at a scratch copy.
# Exit 0 every link fits, 1 a mismatch or a refusal.

[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$ProfilePath,
  [Parameter(Mandatory)][string]$ChainFile,
  [string]$InstallRoot
)

$ErrorActionPreference = 'Stop'
$BrokerProfilePath = $ProfilePath
. (Join-Path $PSScriptRoot 'BrokerInstallSource.ps1')
if (-not $InstallRoot) { $InstallRoot = (Get-BrokerRoots).Install }

$links = foreach ($raw in [IO.File]::ReadAllLines($ChainFile)) {
  $line = $raw.Trim()
  if (-not $line -or $line.StartsWith('#')) { continue }
  $m = [regex]::Match($line, '^([0-9A-Fa-f]{64})\s+(\S+)\s+(.+)$')
  if (-not $m.Success) { throw (Get-BrokerMessage 'chainfile.line' "$line") }
  [pscustomobject]@{ Sha256 = $m.Groups[1].Value; Backend = $m.Groups[2].Value; Source = $m.Groups[3].Value.Trim() }
}
if (-not @($links).Count) { throw (Get-BrokerMessage 'chainfile.empty' "$ChainFile") }

(Get-BrokerMessage 'chainfile.header' "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')" "$(@($links).Count)" "$ChainFile")
$r = Test-BrokerSourceChain $InstallRoot @($links)
$r.Lines
if ($r.Refusals.Count) {
  (Get-BrokerMessage 'chainfile.mismatch' "$($r.Refusals.Count)")
  $r.Refusals | ForEach-Object { "  $_" }
  exit 1
}
(Get-BrokerMessage 'chainfile.fits')
exit 0
