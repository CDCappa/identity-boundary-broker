# New-BrokerInstallSource.ps1
# surface: none actor - ASSEMBLE a machine's install source for the credential broker (`broker install --source`) from
# its profile, NON-elevated, and refuse it unless the ACCOUNT CHECK passes on the bytes its manifest pins (library
# `BrokerInstallSource.ps1`). It writes only under -Out, a folder that must not exist.
#
# Steps: `broker stage` builds the one interpreter tree (`backends\google-workspace\`); the relay is copied from the
# hash folder `-RelaySha256` names; the two backend `.conf` and the shared parameter file are GENERATED from the ambit table; `broker
# manifest` writes `SHA256SUMS`; the check re-reads every top-level backend file the manifest pins and judges those
# bytes; then the broker's own `--check-config` loads the configuration from a scratch root (`Invoke-BrokerLoadPreflight`),
# because the install's manifest check is laxer than the load it runs after creating the service. A refusal of either
# deletes `SHA256SUMS`, so a refused source cannot be installed. The report (`install-source-report.txt`,
# outside `backends\`, never installed) carries the manifest hash the administrator types, the binaries' hashes and the secret lines.
#
# The folder is agent-writable; that is sound because install reads each file once and checks it against the manifest
# whose hash the administrator types, and that hash is the one THIS run judged.
#
# `-PythonProgram <backend>` adds that Python program backend of the profile's `BrokerPythonPrograms` list: a second
# `broker stage` from the entry's pinned lock (with its wheel folder when it names one) and its pinned modules, its
# pinned files placed beside them, and its clone at the pinned commit through `git archive`, only the paths it names.
# Every pinned input is read once and checked before anything is written, and the source is written from those bytes.
# Leave it out until its secrets can be in the service's store: the broker starts no backend at all while one
# configured secret is missing.
#
# `-SshAgent <backend>` adds that `ssh-agent` backend of the profile (`backends\<backend>.conf` only: no program, no
# folder, no parameter file), every value in it a pin from its table in the profile's `BrokerSshAgents` list.
# Leave it out until every imported seed can be in the service's
# store (the S6 import): the service does not start while one is missing. A generated key needs nothing handed in;
# `backend enable` creates `status\` for it.
#
# `-NodeProgram <backend>` adds that Node program backend of the profile's `BrokerNodePrograms` list: the pinned
# `node.exe` and the app closure built from the entry's pinned lock and the registry tarballs in its inputs folder, each
# checked against the lock's sha512. The check rebuilds that tree and the manifest must pin exactly it. Leave it out
# until its secrets can be in the service's store: the service does not start while one is missing.
#
# `-ApiKey <backend>` adds that one-key PROGRAM backend of the profile's `BrokerApiKeyBackends` list:
# its one program, read once from `broker-programs\<backend>\<pin>\` in the work folder and checked against
# its pin, and its `.conf` generated from the entry. Leave it out until its key can be in the service's store, for the
# same reason as a Node program.
#
# `-Handout <name> -HandoutSha256 <h>` adds that hand-out conf of the profile's `BrokerHandouts` list (`backends\<name>.conf`
# only), generated from its entry, and carries `handout.exe` from its hash folder. `-HandoutSha256` alone carries the
# client without a conf. Leave a hand-out out until its value can be in the service's store, for the same reason.
#
# `-FromSource <previous source> -FromSourceSha256 <its manifest digest>` builds the next link of a CHAIN of adds: the
# other backends are copied from the previous source's `backends\`, the tree the install holds once that source is
# enabled, because `backend add` demands the installed backends byte for byte. The previous folder is never trusted:
# its SHA256SUMS must hash to the signed digest, and the copy is judged against those pins before anything is added.
#
# `-Probe` builds the rollback arm's source: the installed backends COPIED as
# `-FromInstalled` copies them, plus the `probe` backend fixed in the library, which `broker backend add` accepts and the
# service's load refuses. Its load is judged both ways: refused for the probe's reason only, and passing without it.
#
#   pwsh -NoProfile -File <repo>\release\New-BrokerInstallSource.ps1 -ProfilePath <profile.json> -ToolSha256 <h> -RelaySha256 <h> -PythonNupkg <nupkg> [-PythonProgram <backend>]
# Every mode takes `-ProfilePath` and `-ToolSha256`, and Build and Probe take `-RelaySha256`: the binaries come from
# `broker-tools\<hash>\` in the work folder, so copy a fresh build there before naming it. The work folder is
# `%LOCALAPPDATA%\<WorkFolder>`, the profile naming the folder; the source is written there too unless `-Out` names one.
# `-Replace <backend>` builds the source for `broker backend add --replace`: the whole
# installed `backends\` COPIED as `-FromInstalled` copies it, so every other backend is byte-equal to what serves, and
# then `<backend>.conf` regenerated from the library and the entry's pinned Modules and Files placed over the copied
# tree. The interpreter and its packages are never re-staged, so the trio that serves and the trio that replaces it
# differ only in those files, and the entry's lock must still match the installed packages. A replace changes a Python
# program backend.
#
#   pwsh -NoProfile -File <repo>\release\New-BrokerInstallSource.ps1 -ProfilePath <p> -ToolSha256 <h> -RelaySha256 <h> -Probe
#   pwsh -NoProfile -File <repo>\release\New-BrokerInstallSource.ps1 -ProfilePath <p> -ToolSha256 <h> -Replace <backend>
#   pwsh -NoProfile -File <repo>\release\New-BrokerInstallSource.ps1 -ProfilePath <p> -ToolSha256 <h> -CheckOnly <source folder>

[CmdletBinding(DefaultParameterSetName = 'Build')]
param(
  # Needed only when the interpreter tree is staged; a source built -FromInstalled copies it instead.
  [Parameter(ParameterSetName = 'Build')][string]$PythonNupkg,
  [Parameter(ParameterSetName = 'Probe', Mandatory)][switch]$Probe,
  [Parameter(ParameterSetName = 'Replace', Mandatory)][string]$Replace,
  # The broker tool every mode runs (stage, manifest, the load preflight), read from
  # `broker-tools\<hash>\broker.exe` in the work folder and re-hashed. Every binary is bound by hash, never
  # by build time against the repo's HEAD: HEAD moves on after a signature, and a rebuild is never the same bytes.
  [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$ToolSha256,
  # The relay.exe a new source carries, from its own hash folder the same way. A replace source carries the installed
  # relay instead, so it takes none.
  [Parameter(ParameterSetName = 'Build', Mandatory)][Parameter(ParameterSetName = 'Probe', Mandatory)]
  [ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$RelaySha256,
  [Parameter(ParameterSetName = 'Build')][Parameter(ParameterSetName = 'Probe')][Parameter(ParameterSetName = 'Replace')][string]$Out,
  # The name of the Python program backend to add, one of the profile's `BrokerPythonPrograms` entries.
  [Parameter(ParameterSetName = 'Build')][string]$PythonProgram,
  # The name of the Node program backend to add, one of the profile's `BrokerNodePrograms` entries.
  [Parameter(ParameterSetName = 'Build')][string]$NodeProgram,
  # The name of the ssh-agent backend to add, one of the profile's `BrokerSshAgents` tables.
  [Parameter(ParameterSetName = 'Build')][string]$SshAgent,
  # The name of the one-key program backend to add, one of the profile's `BrokerApiKeyBackends` entries.
  [Parameter(ParameterSetName = 'Build')][string]$ApiKey,
  # The name of the hand-out conf to add, one of the profile's `BrokerHandouts` entries. It needs -HandoutSha256.
  [Parameter(ParameterSetName = 'Build')][string]$Handout,
  # The handout.exe a new source carries, from its own hash folder like the relay. `broker backend add` places it beside
  # the relay when the install has none, and never replaces one the install holds.
  [Parameter(ParameterSetName = 'Build')][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$HandoutSha256,
  # A source for `broker backend add` over the LIVE install: the installed backends are COPIED from the install tree,
  # never re-staged, because a re-stage is not byte-identical (the interpreter's .pyc, pip's launchers and RECORD files
  # differ per run, measured 2026-11-10: 527 of 9181 files) and add refuses any difference in a serving backend.
  [Parameter(ParameterSetName = 'Build')][switch]$FromInstalled,
  # A source for the NEXT `broker backend add` of a chain: the other backends are copied from the PREVIOUS source's
  # `backends\` rather than from the install, because the install will hold exactly that tree once the previous one is
  # enabled. -FromSourceSha256 is the previous source's manifest digest, the value the signer approved: the previous
  # folder is agent-writable, so its SHA256SUMS must hash to it, and the copy is judged file by file against its pins.
  [Parameter(ParameterSetName = 'Build')][string]$FromSource,
  [Parameter(ParameterSetName = 'Build')][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$FromSourceSha256,
  # Backends of this source that ship as OPTIONAL packages (`packages\<b>\`, added later by `ibb-setup --add`), never
  # installed with the core. The whole source is judged first, so the account check covers the core and every package
  # together; then each named backend's trio moves out, gets its own manifest, and the core is judged again alone.
  [Parameter(ParameterSetName = 'Build')][string[]]$Packages,
  # The machine's profile (JSON, data only), which the library loads; see `BrokerInstallSource.ps1`.
  [Parameter(Mandatory)][string]$ProfilePath,
  [Parameter(ParameterSetName = 'Check', Mandatory)][string]$CheckOnly
)

$ErrorActionPreference = 'Stop'
# The repo this script lives in still gives files a staged source carries (the Google lock and modules), so a source is
# built from a commit and the report names it. The binaries never come from here.
$Repo = Split-Path -Parent $PSScriptRoot
$BrokerProfilePath = $ProfilePath
. (Join-Path $PSScriptRoot 'BrokerInstallSource.ps1')

function Show-Result($r, [string]$Source) {
  (Get-BrokerMessage 'gen.result-source' "$Source")
  (Get-BrokerMessage 'gen.result-manifest' "$($r.ManifestSha256)")
  foreach ($k in $r.Files.Keys) { "  $($r.Files[$k])  $k" }
  if ($r.Copied.Count) {
    (Get-BrokerMessage 'gen.result-copied')
    foreach ($c in $r.Copied) { "  $c" }
  }
  (Get-BrokerMessage 'gen.result-secret-lines')
  foreach ($l in $r.SecretLines) { "  $l" }
  if ($r.Refusals.Count) { (Get-BrokerMessage 'gen.result-refused' "$($r.Refusals.Count)"); foreach ($x in $r.Refusals) { "  $x" } }
  else { (Get-BrokerMessage 'gen.result-pass') }
}

if ($PSCmdlet.ParameterSetName -eq 'Check') {
  # A source with packages lists them in packages\PACKAGES.txt; those backends may be absent from the core.
  $listPath = Join-Path $CheckOnly 'packages\PACKAGES.txt'
  $packaged = if (Test-Path -LiteralPath $listPath) {
    @([IO.File]::ReadAllLines($listPath) | Where-Object { $_.Trim() } | ForEach-Object { $_.Substring(66).Trim() })
  } else { @() }
  $r = Test-BrokerInstallSource $CheckOnly -Packaged $packaged
  Show-Result $r $CheckOnly
  $load = Test-BrokerSourceLoad $CheckOnly (Get-PinnedBrokerBinary 'broker.exe' $ToolSha256)
  $load.Lines
  exit ([int]($r.Refusals.Count -gt 0 -or -not $load.Ok))
}

$roots = Get-BrokerRoots
# The table of the ssh-agent backend this source adds, read before anything is written: an unknown name throws here.
$sshPins = if ($SshAgent) { Get-BrokerSshAgentTable $SshAgent }
# The same for the one-key backend, and its program's bytes, read and checked before anything is written.
$apiPins = if ($ApiKey) { Get-BrokerApiKeyTable $ApiKey }
$apiProgram = if ($ApiKey) { Read-BrokerApiKeyProgram $apiPins }
# The same for the Python program: its entry, and every pinned input read once and checked.
$pyPins = if ($PythonProgram) { Get-BrokerPythonProgramTable $PythonProgram }
$pyInputs = if ($PythonProgram) { Read-BrokerPythonProgramInputs $pyPins }
# The Node program's entry; its tree builder reads every pinned input once when it writes the tree.
$nodePins = if ($NodeProgram) { Get-BrokerNodeProgramTable $NodeProgram }
# The hand-out's entry. A hand-out without its client would serve a pipe nobody on this machine can ask.
$hoPins = if ($Handout) { Get-BrokerHandoutTable $Handout }
if ($Handout -and -not $HandoutSha256) { throw (Get-BrokerMessage 'gen.handout-needs-sha') }
if ($FromSource -and $FromInstalled) { throw (Get-BrokerMessage 'gen.base-exclusive') }
if ([bool]$FromSource -ne [bool]$FromSourceSha256) { throw (Get-BrokerMessage 'gen.fromsource-needs-sha') }
# The previous source's pins, read and checked against the signed digest before anything is written.
$basePins = if ($FromSource) { Read-BrokerSourceBasePins $FromSource $FromSourceSha256 }
$fromBase = [bool]$FromInstalled -or [bool]$FromSource
$stagesPython = $PSCmdlet.ParameterSetName -eq 'Build' -and (-not $fromBase -or $PythonProgram)
if ($stagesPython -and -not $PythonNupkg) { throw (Get-BrokerMessage 'gen.nupkg-missing') }
if (-not $Out) {
  $Out = [IO.Path]::Combine((Get-BrokerWorkRoot), "broker-install-source-$(Get-Date -Format 'yyyyMMdd-HHmmss')")
}
if (Test-Path -LiteralPath $Out) { throw (Get-BrokerMessage 'gen.out-exists' "$Out") }
$head = (git -C $Repo rev-parse HEAD).Trim()
$dirty = git -C $Repo status --porcelain --untracked-files=no
if ($dirty) { throw (Get-BrokerMessage 'gen.repo-dirty' "$Repo") }
$broker = Get-PinnedBrokerBinary 'broker.exe' $ToolSha256
# The relay a replace source carries is the INSTALLED one: add ignores the relay, and this way every byte of the
# source but one .conf is a byte that already serves.
$relay = if ($PSCmdlet.ParameterSetName -eq 'Replace') { Join-Path $roots.Install 'relay.exe' } else { Get-PinnedBrokerBinary 'relay.exe' $RelaySha256 }

[void][IO.Directory]::CreateDirectory((Split-Path -Parent $Out))
$utf8 = New-Object Text.UTF8Encoding($false)
$replacing = $PSCmdlet.ParameterSetName -eq 'Replace'
# The backends whose replace this generator can produce: the Python programs, each conf regenerated from its entry.
if ($replacing -and $BrokerPythonProgramNames -cnotcontains $Replace) {
  throw (Get-BrokerMessage 'gen.replace-unsupported' "$Replace" "$($BrokerPythonProgramNames -join ', ')")
}
$copyInstalled = $fromBase -or $Probe -or $replacing
$copied = @()
if ($copyInstalled) {
  $newOnes = @(@{ PythonProgram = [bool]$PythonProgram; NodeProgram = [bool]$NodeProgram; SshAgent = [bool]$SshAgent; ApiKey = [bool]$ApiKey; Handout = [bool]$Handout }.GetEnumerator() | Where-Object { $_.Value } | ForEach-Object Key)
  if ($fromBase -and $newOnes.Count -eq 0) { throw (Get-BrokerMessage 'gen.base-needs-backend') }
  # `broker backend add` takes one backend at a time (its pending folder holds one).
  if ($fromBase -and $newOnes.Count -gt 1) { throw (Get-BrokerMessage 'gen.base-one-backend' "$($newOnes -join ', ')") }
  $installed = if ($FromSource) { Join-Path $FromSource 'backends' } else { Join-Path $roots.Install 'backends' }
  if ($replacing) {
    # The broker's own rule (`add_mode`): --replace changes a SERVING backend, which its .conf in backends\ marks.
    foreach ($n in $Replace, "$Replace.conf") {
      if (-not (Test-Path -LiteralPath (Join-Path $installed $n))) { throw (Get-BrokerMessage 'gen.replace-not-serving' "$Replace" "$n") }
    }
  } else {
    $adding = if ($Probe) { $BrokerProbeBackend } elseif ($SshAgent) { $sshPins.Backend } elseif ($ApiKey) { $apiPins.Backend } elseif ($NodeProgram) { $nodePins.Backend } elseif ($Handout) { $hoPins.Backend } else { $pyPins.Backend }
    foreach ($n in $adding, "$adding.conf") {
      if (Test-Path -LiteralPath (Join-Path $installed $n)) { throw (Get-BrokerMessage 'gen.backend-installed' "$adding" "$n") }
    }
  }
  [void][IO.Directory]::CreateDirectory($Out)
  $rc = & (Join-Path ([Environment]::SystemDirectory) 'robocopy.exe') $installed (Join-Path $Out 'backends') /E /COPY:D /XJ /R:0 /W:0 /NJH /NJS /NDL /NFL /NP
  if ($LASTEXITCODE -ge 8) { throw (Get-BrokerMessage 'gen.robocopy-installed' "$LASTEXITCODE") }
  # The copy of a previous source is judged here, before the new backend writes anything into backends\: these bytes,
  # not the previous folder, are what the next steps read.
  if ($FromSource) {
    $baseRefusals = @(Get-BrokerCopyBaseRefusals $Out $basePins)
    if ($baseRefusals.Count) {
      $baseRefusals | ForEach-Object { "  $_" }
      throw (Get-BrokerMessage 'gen.base-copy-refused' "$FromSource" "$FromSourceSha256")
    }
  }
  # The top-level backend files this run COPIED, enumerated from the install tree (never from the source): the check
  # judges them by byte equality with what serves. A replace regenerates its one .conf, so that file
  # is generated, not copied, and stays judged by the library.
  $copied = @(Get-ChildItem -LiteralPath $installed -File | Where-Object { $_.Extension -in '.conf', '.json' } |
    ForEach-Object { "backends\$($_.Name)" } | Where-Object { -not ($replacing -and (Test-SamePath $_ "backends\$Replace.conf")) })
} else {
  $stageLog = & $broker stage $Out --backend $BrokerProgramBackend --python $PythonNupkg --python-sha256 $BrokerPythonSha256 `
    --lock (Join-Path $Repo 'backends\google-workspace.lock.txt') --modules (Join-Path $Repo 'backends\google-workspace') 2>&1
  if ($LASTEXITCODE -ne 0) { $stageLog | Select-Object -Last 20; throw (Get-BrokerMessage 'gen.stage-failed' "$LASTEXITCODE") }
  foreach ($b in $BrokerAmbits.Keys) {
    [IO.File]::WriteAllText((Join-Path $Out "backends\$b.conf"), (New-BrokerBackendConf $b $roots), $utf8)
  }
}
Copy-Item -LiteralPath $relay -Destination (Join-Path $Out 'relay.exe')
$handoutExe = if ($HandoutSha256) { Get-PinnedBrokerBinary 'handout.exe' $HandoutSha256 }
if ($handoutExe) { Copy-Item -LiteralPath $handoutExe -Destination (Join-Path $Out 'handout.exe') }

if ($Probe) {
  $tree = Join-Path $Out "backends\$BrokerProbeBackend"
  foreach ($name in $BrokerProbeFiles.Keys) {
    $path = Join-Path $tree $name
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $path))
    [IO.File]::WriteAllText($path, $BrokerProbeFiles[$name], $utf8)
  }
  [IO.File]::WriteAllText((Join-Path $Out "backends\$BrokerProbeBackend.conf"), (New-BrokerProbeConf $roots), $utf8)
}

$pythonStage = @()
if ($PythonProgram) {
  # The inputs were read once and checked above; the work folder and the source are written from those bytes.
  $work = "$Out-python-work"
  $w = Write-BrokerPythonProgramInputs $pyInputs $work
  try {
    $stageArgs = @('stage', (Join-Path $work 'stage'), '--backend', $pyPins.Backend, '--python', $PythonNupkg,
      '--python-sha256', $BrokerPythonSha256, '--lock', $w.Lock, '--modules', $w.Modules)
    if ($null -ne $pyPins.Wheels) { $stageArgs += '--wheels', (Resolve-BrokerProfileFile $pyPins.Wheels) }
    $pythonStage = & $broker @stageArgs 2>&1 | ForEach-Object { "$_" }
    if ($LASTEXITCODE -ne 0) { $pythonStage | Select-Object -Last 20; throw (Get-BrokerMessage 'gen.stage-program-failed' "$($pyPins.Backend)" "$LASTEXITCODE") }
    $tree = Join-Path $Out "backends\$($pyPins.Backend)"
    Move-Item -LiteralPath (Join-Path $work "stage\backends\$($pyPins.Backend)") -Destination $tree
    foreach ($name in $pyInputs.Files.Keys) { [IO.File]::WriteAllBytes((Join-Path $tree $name), [byte[]]$pyInputs.Files[$name]) }
    if ($null -ne $pyPins.Clone) {
      # The clone at its pinned commit, whatever its working tree holds: `git archive` reads the commit's objects.
      $c = $pyPins.Clone
      $gitArgs = Get-BrokerCloneGitArgs (Resolve-BrokerProfileFile $c.Repo)
      $commit = (git @gitArgs rev-parse --verify "$($c.Commit)^{commit}").Trim()
      if ($LASTEXITCODE -ne 0 -or $commit -ne $c.Commit) { throw (Get-BrokerMessage 'gen.clone-commit-missing' "$($c.Commit)") }
      $zip = Join-Path $work 'clone.zip'
      git @gitArgs archive --format=zip "--output=$zip" $c.Commit -- @($c.Paths)
      if ($LASTEXITCODE -ne 0) { throw (Get-BrokerMessage 'gen.archive-failed' "$LASTEXITCODE") }
      $cloneDir = Join-Path $tree $c.Folder
      Expand-Archive -LiteralPath $zip -DestinationPath $cloneDir
      foreach ($p in $c.Paths) { if (-not (Test-Path -LiteralPath (Join-Path $cloneDir $p))) { throw (Get-BrokerMessage 'gen.clone-path-missing' "$p") } }
    }
  } finally {
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
  }
  [IO.File]::WriteAllText((Join-Path $Out "backends\$($pyPins.Backend).conf"), (New-BrokerPythonProgramConf $pyPins $roots), $utf8)
}
if ($SshAgent) {
  [IO.File]::WriteAllText((Join-Path $Out "backends\$($sshPins.Backend).conf"), (New-BrokerSshAgentConf $sshPins), $utf8)
}
if ($ApiKey) {
  $apiTree = Join-Path $Out "backends\$($apiPins.Backend)"
  [void][IO.Directory]::CreateDirectory($apiTree)
  [IO.File]::WriteAllBytes((Join-Path $apiTree $apiPins.Program), $apiProgram)
  [IO.File]::WriteAllText((Join-Path $Out "backends\$($apiPins.Backend).conf"), (New-BrokerApiKeyConf $apiPins $roots), $utf8)
}
if ($Handout) {
  [IO.File]::WriteAllText((Join-Path $Out "backends\$($hoPins.Backend).conf"), (New-BrokerHandoutConf $hoPins), $utf8)
}
$nodePackages = 0
if ($NodeProgram) {
  $nodePackages = New-BrokerNodeProgramTree $nodePins (Join-Path $Out "backends\$($nodePins.Backend)")
  [IO.File]::WriteAllText((Join-Path $Out "backends\$($nodePins.Backend).conf"), (New-BrokerNodeProgramConf $nodePins $roots), $utf8)
}
$replaceLines = @()
if ($replacing) {
  # A replacement regenerates the .conf and places the entry's pinned Modules and Files over the copied tree, each read
  # once and checked against its pin. The interpreter and its packages stay the installed ones, since a replacement
  # never re-stages, so the entry's lock must still describe them: every package it pins must be installed at that
  # version, or the replacement is refused and the change needs a full add. The clone folder, when the entry has one,
  # is copied as installed and never re-archived.
  $rpPins = Get-BrokerPythonProgramTable $Replace
  $rpInputs = Read-BrokerPythonProgramInputs $rpPins
  $tree = Join-Path $Out "backends\$Replace"
  $notInstalled = @(Get-BrokerLockedPackagesNotInstalled ([byte[]]$rpInputs.Lock) (Join-Path $tree 'Lib\site-packages'))
  if ($notInstalled.Count) { throw (Get-BrokerMessage 'gen.replace-lock-differs' "$Replace" "$($notInstalled -join ', ')") }
  $confPath = Join-Path $Out "backends\$Replace.conf"
  $sha = { param([byte[]]$b) [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($b)) }
  $oldConf = [IO.File]::ReadAllBytes($confPath)
  $newConf = $utf8.GetBytes((New-BrokerPythonProgramConf $rpPins $roots))
  $fileLines = [Collections.Generic.List[string]]::new()
  foreach ($set in $rpInputs.Modules, $rpInputs.Files) {
    foreach ($name in $set.Keys) {
      $path = Join-Path $tree $name
      $new = [byte[]]$set[$name]
      # Assigned inside each branch: an `if` used as a value enumerates the array into object[].
      [byte[]]$old = [byte[]]::new(0)
      if (Test-Path -LiteralPath $path) { $old = [IO.File]::ReadAllBytes($path) }
      if (-not [Linq.Enumerable]::SequenceEqual($old, $new)) {
        [IO.File]::WriteAllBytes($path, $new)
        $fileLines.Add((Get-BrokerMessage 'gen.replace-file' "$Replace" "$name" "$(if ($old.Length) { & $sha $old } else { '-' })" "$(& $sha $new)"))
      }
    }
  }
  $confSame = [Linq.Enumerable]::SequenceEqual($oldConf, $newConf)
  if ($confSame -and $fileLines.Count -eq 0) { throw (Get-BrokerMessage 'gen.replace-same' "$Replace") }
  if (-not $confSame) { [IO.File]::WriteAllBytes($confPath, $newConf) }
  $replaceLines = @(
    (Get-BrokerMessage 'gen.replace-header' "$Replace" "$Replace")
    (Get-BrokerMessage 'gen.replace-old' "$Replace" "$(& $sha $oldConf)")
    (Get-BrokerMessage 'gen.replace-new' "$Replace" "$(& $sha $newConf)")
  ) + $fileLines
}
if (-not $copyInstalled) {
  [IO.File]::WriteAllText((Join-Path $Out "backends\$BrokerParamsBackend.json"), (New-BrokerParamsJson $roots), $utf8)
}

$printed = & $broker manifest $Out 2>&1
if ($LASTEXITCODE -ne 0) { $printed; throw (Get-BrokerMessage 'gen.manifest-failed' "$LASTEXITCODE") }

$r = Test-BrokerInstallSource $Out $roots -Copied $copied -CopiedPins $basePins
if ($r.Refusals.Count) {
  Remove-Item -LiteralPath (Join-Path $Out 'SHA256SUMS') -Force
  Show-Result $r $Out
  throw (Get-BrokerMessage 'gen.ambit-refused')
}
$load = Test-BrokerSourceLoad $Out $broker $roots
if (-not $load.Ok) {
  Remove-Item -LiteralPath (Join-Path $Out 'SHA256SUMS') -Force
  $load.Lines
  throw (Get-BrokerMessage 'gen.load-refused')
}
$packageLines = @()
if ($Packages) {
  # The union was judged above. Each package now leaves the core with exactly its trio, which `broker manifest
  # --package` refuses to write over anything else; the core's own manifest, account check and load run again alone.
  $listLines = @()
  foreach ($b in $Packages) {
    $conf = Join-Path $Out "backends\$b.conf"
    if (-not (Test-Path -LiteralPath $conf -PathType Leaf)) { throw (Get-BrokerMessage 'gen.package-no-conf' "${b}" "$b") }
    $pkgBackends = Join-Path $Out "packages\$b\backends"
    [void][IO.Directory]::CreateDirectory($pkgBackends)
    foreach ($rel in "$b.conf", "$b.json", $b) {
      $from = Join-Path $Out "backends\$rel"
      if (Test-Path -LiteralPath $from) { Move-Item -LiteralPath $from -Destination (Join-Path $pkgBackends $rel) }
    }
    $printedPkg = & $broker manifest (Join-Path $Out "packages\$b") --package $b 2>&1
    if ($LASTEXITCODE -ne 0) { $printedPkg; throw (Get-BrokerMessage 'gen.package-manifest-failed' "$b" "$LASTEXITCODE") }
    $pkgSha = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes((Join-Path $Out "packages\$b\SHA256SUMS")))).ToLowerInvariant()
    $listLines += "$pkgSha  $b"
  }
  # The list ibb-setup embeds (IBB_RELEASE_PACKAGES), outside backends\. The same bytes go into the core source as
  # reviewed-packages.txt, which the manifest names, install copies into the admin-only tree, and `backend add
  # --package` reads: only a package on it may run outside an AppContainer.
  [IO.File]::WriteAllText((Join-Path $Out 'packages\PACKAGES.txt'), (($listLines + '') -join "`n"), $utf8)
  [IO.File]::WriteAllText((Join-Path $Out 'reviewed-packages.txt'), (($listLines + '') -join "`n"), $utf8)
  $printed = & $broker manifest $Out 2>&1
  if ($LASTEXITCODE -ne 0) { $printed; throw (Get-BrokerMessage 'gen.core-manifest-failed' "$LASTEXITCODE") }
  $r = Test-BrokerInstallSource $Out $roots -Copied $copied -Packaged $Packages
  if ($r.Refusals.Count) {
    Remove-Item -LiteralPath (Join-Path $Out 'SHA256SUMS') -Force
    Show-Result $r $Out
    throw (Get-BrokerMessage 'gen.core-ambit-refused')
  }
  $load = Test-BrokerSourceLoad $Out $broker $roots
  if (-not $load.Ok) {
    Remove-Item -LiteralPath (Join-Path $Out 'SHA256SUMS') -Force
    $load.Lines
    throw (Get-BrokerMessage 'gen.core-load-refused')
  }
  $packageLines = @('', (Get-BrokerMessage 'report.packages')) + ($listLines | ForEach-Object { "  $_" })
}
$hash = { param($p) [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes($p))) }
$report = @(
  if ($replacing) {
    (Get-BrokerMessage 'report.replace-header' "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')" "$Repo" "$head")
    (Get-BrokerMessage 'report.replace-broker' "$(& $hash $broker)")
    (Get-BrokerMessage 'report.replace-relay' "$(& $hash $relay)")
  } else {
    (Get-BrokerMessage 'report.header' "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')" "$Repo" "$head")
    (Get-BrokerMessage 'report.broker' "$(& $hash $broker)")
    "relay.exe: $(& $hash $relay)"
  }
  if ($handoutExe) { (Get-BrokerMessage 'report.handout' "$(& $hash $handoutExe)") }
  if ($FromSource) {
    (Get-BrokerMessage 'report.base' "$FromSource" "$($FromSourceSha256.ToUpperInvariant())")
    (Get-BrokerMessage 'report.base-judged' "$($basePins.Count)")
  }
  ''
  Show-Result $r $Out
  ''
  (Get-BrokerMessage 'report.load')
  $load.Lines | ForEach-Object { "  $_" }
  if ($Probe) {
    ''
    (Get-BrokerMessage 'report.probe-1' "$BrokerProbeBackend")
    (Get-BrokerMessage 'report.probe-2')
    (Get-BrokerMessage 'report.probe-3')
    (Get-BrokerMessage 'report.probe-4')
  }
  if ($replacing) { ''; $replaceLines }
  $packageLines
  if ($PythonProgram) {
    ''
    $cloneNote = if ($null -ne $pyPins.Clone) { Get-BrokerMessage 'report.python-clone' "$($pyPins.Clone.Commit)" "$($pyPins.Clone.Paths -join ', ')" } else { '' }
    Get-BrokerMessage 'report.python' "$($pyPins.Backend)" "$($pyPins.Module)" "$($pyPins.Lock.Sha256)" "$cloneNote"
    foreach ($p in @($pyPins.Modules) + @($pyPins.Files)) { "  $($p.As) $($p.Sha256)" }
    $pythonStage | ForEach-Object { "  $_" }
  }
  if ($SshAgent) {
    ''
    (Get-BrokerMessage 'report.ssh' "$($sshPins.Backend)")
    foreach ($k in $sshPins.Keys) { (Get-BrokerMessage 'report.ssh-key' "$($k.Fingerprint)" "$($k.Comment)" "$($k.Store)") }
    foreach ($k in $sshPins.GeneratedKeys) { (Get-BrokerMessage 'report.ssh-generated' "$($k.Comment)" "$($k.Store)") }
    foreach ($h in $sshPins.HostKeys) { "  host-key $($h.Type) $($h.Fingerprint)" }
  }
  if ($NodeProgram) {
    ''
    (Get-BrokerMessage 'report.node' "$($nodePins.Backend)" "$($nodePins.Node.ZipSha256)" "$($nodePins.Node.ExeSha256)")
    (Get-BrokerMessage 'report.node-app' "$nodePackages" "$($nodePins.Lock.Sha256)" "$($nodePins.PackageJson.Sha256)")
  }
  if ($ApiKey) {
    ''
    (Get-BrokerMessage 'report.apikey' "$($apiPins.Backend)" "$($apiPins.Program)" "$($apiPins.ProgramSha256)" "$($apiPins.SecretEnv)" "$($apiPins.SecretStore)")
    (Get-BrokerMessage 'report.apikey-host' "$($apiPins.ReviewedHost)")
  }
) -join "`n"
[IO.File]::WriteAllText((Join-Path $Out 'install-source-report.txt'), $report + "`n", $utf8)
$report
