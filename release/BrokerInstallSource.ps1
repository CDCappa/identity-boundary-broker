# BrokerInstallSource.ps1
# surface: none library (dot-source) - a machine's install source for the credential broker, built from that machine's
# profile: the account table, the files generated from it, and the ACCOUNT CHECK that refuses a source whose backends
# cross accounts.
#
# Why a check and not only a generator: the wall between the Google accounts lives in two configuration files, and the
# broker's code is right whichever stored names they carry. One account's backend reading another's `GW_<OTHER>_*`
# secrets would run on the other account's OAuth client, and no test of the code would see it. So the check reads the
# bytes the MANIFEST pins (the manifest whose SHA-256 the administrator types at install) and judges each backend
# against the table:
#   - every stored secret name carries the backend's own prefix (case-insensitive: the store is `NAME.dpapi` files on
#     a case-insensitive file system), so a bare `secret = NAME` stored under the role name refuses too;
#   - its `--context` argument is given once, as `--context <value>`, and is the table's context for that backend;
#   - the parameter file it names is in the source, declares that context, and every context there keeps its
#     attachments in its OWN backend's data folder; ports are distinct;
#   - the backends in the source are exactly the table's, plus, each only when the source carries it: each of the
#     profile's Python program backends, whose conf must equal the one generated from its entry and whose pinned files
#     must sit at their pins; each of the profile's `ssh-agent` backends, whose conf must equal the one generated from its
#     table; each of the profile's Node program backends, whose conf must equal the one generated from its entry and whose
#     tree must be exactly the one its pins make; and the rollback arm's probe, whose conf and every file are fixed here.
# A key spelled `secret` in another letter case refuses here even though the broker would refuse it too: the check never
# lets a line through that its own reading and the broker's could disagree on.
#
# Account names and domains are NOT here: they live in the admin-only rules file the administrator installs.
#
# What a machine adds to this generator is DATA, never code. The rule has two halves:
#   - The generator never dot-sources, imports or evaluates a file named by the profile, whether it sits beside the
#     profile or is pinned where it lives elsewhere.
#   - Code a profile names reaches an install only as bytes staged under the signed source manifest, or runs as a
#     separate pinned program. It never runs inside the generator.

# Every text the generator prints (a refusal, a progress line, a report line) is a MESSAGE: a stable id in
# `messages.en.json` beside this file, with its English text and numbered placeholders `{0}`, `{1}`... Code names the id
# and never carries the text, so a message added later is English by design. A profile may name a catalog (`Messages`,
# pinned like its other files) that gives some ids in another language; an id the catalog lacks falls back to English.
# A placeholder is replaced as a literal token, never through `-f`, so a brace in a text is only a character, and each
# argument arrives already a string (a call site passes "$x"), so an array never unrolls into several arguments.
$BrokerMessageIdPattern = '^[a-z0-9]+(\.[a-z0-9-]+)+\z'

# The placeholder numbers a text holds, sorted and distinct, as one comparable string ("0,1,2").
function Get-BrokerMessageHoles([string]$Text) {
  @([regex]::Matches($Text, '\{(\d+)\}') | ForEach-Object { [int]$_.Groups[1].Value } | Sort-Object -Unique) -join ','
}

# The English table. It is part of this repo, so a defect in it stops the load with a fixed English text: there is no
# table yet to render a message from.
$BrokerMessagesEnPath = [IO.Path]::Combine($PSScriptRoot, 'messages.en.json')
$BrokerMessagesEn = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
$BrokerMessageArity = [Collections.Generic.Dictionary[string, int]]::new([StringComparer]::Ordinal)
& {
  $doc = [Text.UTF8Encoding]::new($false, $true).GetString([IO.File]::ReadAllBytes($BrokerMessagesEnPath)) | ConvertFrom-Json -AsHashtable
  if ($doc -isnot [Collections.IDictionary]) { throw "${BrokerMessagesEnPath}: the message table is not a JSON object" }
  foreach ($id in $doc.Keys) {
    if ($id -cnotmatch $BrokerMessageIdPattern -or $doc[$id] -isnot [string]) { throw "${BrokerMessagesEnPath}: '$id' is not a message id with a text" }
    # The placeholders of an English text are exactly 0 to n-1, so n is the number of arguments the message takes.
    $holes = Get-BrokerMessageHoles $doc[$id]
    $n = if ($holes) { @($holes -split ',').Count } else { 0 }
    if ($holes -cne ((0..($n - 1) | Where-Object { $n -gt 0 }) -join ',')) { throw "${BrokerMessagesEnPath}: the placeholders of '$id' are not {0} to {n-1}" }
    $BrokerMessagesEn[$id] = $doc[$id]; $BrokerMessageArity[$id] = $n
  }
  # The reader's own refusals render through the table, so their absence would turn a refusal into a recursion.
  foreach ($id in 'messages.unknown-id', 'messages.argument-count') {
    if (-not $BrokerMessagesEn.ContainsKey($id)) { throw "${BrokerMessagesEnPath}: the message table lacks '$id'" }
  }
}
$BrokerMessages = $BrokerMessagesEn

# The text of message $Id with each placeholder replaced by its argument. Throws on an id the English table lacks and on
# a number of arguments that is not the message's.
function Get-BrokerMessage {
  param(
    [Parameter(Mandatory, Position = 0)][string]$Id,
    # One string per placeholder, in order. A call site passes "$x", so each argument is already the text it shows.
    [Parameter(Position = 1, ValueFromRemainingArguments)][object[]]$Arguments
  )
  if (-not $BrokerMessagesEn.ContainsKey($Id)) { throw (Get-BrokerMessage 'messages.unknown-id' "$Id") }
  $given = if ($null -eq $Arguments) { 0 } else { $Arguments.Count }
  if ($given -ne $BrokerMessageArity[$Id]) { throw (Get-BrokerMessage 'messages.argument-count' "$Id" "$($BrokerMessageArity[$Id])" "$given") }
  $text = if ($BrokerMessages.ContainsKey($Id)) { $BrokerMessages[$Id] } else { $BrokerMessagesEn[$Id] }
  # One pass over the text, so an argument that itself holds "{1}" is never replaced again.
  $sb = [Text.StringBuilder]::new(); $at = 0
  foreach ($m in [regex]::Matches($text, '\{(\d+)\}')) {
    [void]$sb.Append($text, $at, $m.Index - $at)
    [void]$sb.Append("$($Arguments[[int]$m.Groups[1].Value])")
    $at = $m.Index + $m.Length
  }
  [void]$sb.Append($text, $at, $text.Length - $at)
  $sb.ToString()
}

# Reads a file once and checks it against its pin; returns the bytes. Throws on a mismatch.
function Read-PinnedBytes([string]$File, [string]$Pin) {
  $bytes = [IO.File]::ReadAllBytes($File)
  $got = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))
  if ($got -ne $Pin) { throw (Get-BrokerMessage 'pin.changed' "$File" "$got" "$Pin") }
  ,$bytes
}

function ConvertFrom-StrictUtf8([byte[]]$Bytes, [string]$Name) {
  if ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) {
    throw (Get-BrokerMessage 'text.bom' "${Name}")
  }
  try { (New-Object Text.UTF8Encoding($false, $true)).GetString($Bytes) } catch { throw (Get-BrokerMessage 'text.not-utf8' "${Name}") }
}

# Judges a message catalog's bytes ($Name only names them in refusals) against the English table: a JSON object whose
# every id is in the English table, whose every value is text, and whose every text holds exactly the placeholders of
# its English one. Returns @{ Table; Refusals }; the table holds the ids that passed.
function ConvertFrom-BrokerMessageCatalog([string]$Name, [byte[]]$Bytes) {
  $out = [Collections.Generic.List[string]]::new()
  $table = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
  $doc = $null
  try { $doc = (ConvertFrom-StrictUtf8 $Bytes $Name) | ConvertFrom-Json -AsHashtable } catch { $out.Add("$($_.Exception.Message)") }
  if ($null -ne $doc -and $doc -isnot [Collections.IDictionary]) { $out.Add((Get-BrokerMessage 'messages.catalog-not-object' "$Name")) }
  elseif ($null -ne $doc) {
    foreach ($id in $doc.Keys) {
      if (-not $BrokerMessagesEn.ContainsKey($id)) { $out.Add((Get-BrokerMessage 'messages.catalog-unknown-id' "$Name" "$id")); continue }
      if ($doc[$id] -isnot [string]) { $out.Add((Get-BrokerMessage 'messages.catalog-not-text' "$Name" "$id")); continue }
      $mine = Get-BrokerMessageHoles $doc[$id]; $english = Get-BrokerMessageHoles $BrokerMessagesEn[$id]
      if ($mine -cne $english) { $out.Add((Get-BrokerMessage 'messages.catalog-placeholders' "$Name" "$id" "$mine" "$english")); continue }
      $table[$id] = $doc[$id]
    }
  }
  [pscustomobject]@{ Table = $table; Refusals = $out.ToArray() }
}

. (Join-Path $PSScriptRoot 'NpmClosure.ps1')

# What is true only of one machine comes from a PROFILE, a JSON file holding data only. JSON and not a .psd1 because the
# generated files follow the key order, and `ConvertFrom-Json -AsHashtable` keeps it at every level (measured on pwsh
# 7.6.10). The caller sets `$BrokerProfilePath` before dot-sourcing. There is no default: this repo is meant to be
# published, and a machine's profile ties its accounts together, so it lives with that machine. A missing key throws,
# so a profile cannot leave a value unset.
if (-not $BrokerProfilePath) { throw (Get-BrokerMessage 'profile.unset') }
$BrokerProfile = [Text.UTF8Encoding]::new($false, $true).GetString([IO.File]::ReadAllBytes($BrokerProfilePath)) | ConvertFrom-Json -AsHashtable
function Get-BrokerProfileValue([string]$Name) {
  if (-not $BrokerProfile.Contains($Name)) { throw (Get-BrokerMessage 'profile.key-missing' "${BrokerProfilePath}" "$Name") }
  $BrokerProfile[$Name]
}

# A file the profile names takes a path RELATIVE to the profile's own folder, never a rooted one, so a profile and the
# files beside it move together. `..` may still reach a file that lives elsewhere and is pinned where it is.
function Resolve-BrokerProfileFile([string]$Rel) {
  if ([string]::IsNullOrWhiteSpace($Rel) -or [IO.Path]::IsPathRooted($Rel)) { throw (Get-BrokerMessage 'profile.path-not-relative' "${BrokerProfilePath}" "$Rel") }
  [IO.Path]::GetFullPath([IO.Path]::Combine([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($BrokerProfilePath)), $Rel))
}

# The bytes of a file the profile pins (`{ Path, Sha256 }`), read ONCE and checked against the pin. The caller parses
# these bytes and never reads the file again, so a file swapped after the check is never the one used. The profile is
# signed by digest, so a change to a pinned file is a change to the profile.
function Read-BrokerProfileFile($Entry) {
  if ($Entry -isnot [Collections.IDictionary] -or "$($Entry['Sha256'])" -cnotmatch '^[0-9A-F]{64}\z') { throw (Get-BrokerMessage 'profile.pin-shape' "${BrokerProfilePath}") }
  $path = Resolve-BrokerProfileFile $Entry['Path']
  if (-not [IO.File]::Exists($path)) { throw (Get-BrokerMessage 'profile.pinned-file-missing' "${path}") }
  Read-PinnedBytes $path $Entry['Sha256']
}

# The profile's message catalog, when it names one. It is judged whole before any of it is used, so a catalog with one
# bad entry stops the load and the generator never prints a mix of a half-read catalog and English.
if ($BrokerProfile.Contains('Messages')) {
  $BrokerMessagesBytes = Read-BrokerProfileFile $BrokerProfile['Messages']
  $BrokerMessagesPath = Resolve-BrokerProfileFile $BrokerProfile['Messages']['Path']
  $BrokerMessagesCatalog = ConvertFrom-BrokerMessageCatalog $BrokerMessagesPath $BrokerMessagesBytes
  if ($BrokerMessagesCatalog.Refusals.Count) {
    throw (Get-BrokerMessage 'messages.catalog-refused' "$BrokerMessagesPath" "$($BrokerMessagesCatalog.Refusals -join ' | ')")
  }
  $BrokerMessages = $BrokerMessagesCatalog.Table
}

$BrokerName = 'identity-boundary-broker'

# The folder under `%LOCALAPPDATA%` that holds this machine's broker work: the binaries by hash (`broker-tools\`), the
# one-key programs by hash (`broker-programs\`) and the install sources the generator writes. The profile gives one
# folder NAME, never a path, so a profile names no user's home folder and a source built on one account cannot point at
# another's. A name ending in a dot or a space is refused because Windows drops those, and two names would then reach one
# folder.
$BrokerWorkFolder = Get-BrokerProfileValue 'WorkFolder'
if ("$BrokerWorkFolder" -cnotmatch '^[A-Za-z0-9]([A-Za-z0-9._-]{0,62}[A-Za-z0-9])?\z' -or "$BrokerWorkFolder".Contains('..')) {
  throw (Get-BrokerMessage 'profile.workfolder-invalid' "${BrokerProfilePath}" "$BrokerWorkFolder")
}
function Get-BrokerWorkRoot { [IO.Path]::Combine([Environment]::GetFolderPath('LocalApplicationData'), $BrokerWorkFolder) }
# The staged interpreter tree both backends run, and the one parameter file both name, carry a backend's name because
# the broker accepts nothing else under `backends\`: `config::load` refuses a folder or a `.json` with no `.conf` of its
# name (`config.rs:329`), and the install's own manifest check does not, so a tree named otherwise passes the manifest
# and fails the install AFTER the service exists (measured 2026-11-02 14:47, rolled back by the installer). One file
# because the gate refuses a rules file that names a context its table does not declare, and the rules carry both.
$BrokerProgramBackend = Get-BrokerProfileValue 'BrokerProgramBackend'
$BrokerParamsBackend = Get-BrokerProfileValue 'BrokerParamsBackend'
$BrokerPythonSha256 = Get-BrokerProfileValue 'BrokerPythonSha256'

# The Google ambits come from ONE table, which the profile names with its SHA-256 (`GoogleContextsTable`). A machine whose
# Google proxy already runs from such a table pins that file where it is, so the broker and the proxy read one copy.
# Mode, port, tools and attachment retention are READ from it, never typed here: a second typed copy is what drifts.
# What stays in the profile is only what the broker adds - which backend folder carries which context, and the
# stored-name prefix of its secrets - and the table's own credential names must carry that prefix, so a prefix in the
# profile cannot disagree with the table.
$BrokerGoogleContextsTable = Get-BrokerProfileValue 'GoogleContextsTable'
$BrokerGoogleContextsPath = Resolve-BrokerProfileFile $BrokerGoogleContextsTable['Path']
$BrokerBackends = Get-BrokerProfileValue 'BrokerBackends'

# The rollback arm's PROBE backend: a backend that
# `broker backend add` accepts and the service's load refuses, so `broker backend enable` must roll back and bring the
# serving backends back as they were. It works BECAUSE the two checks read different things: add's `checked_source`
# judges only the FILES the manifest installs, while the service's `config::load` lists the program's folder from disk,
# folders included - so a FOLDER named `pyvenv.cfg` beside the program passes add and fails the load. A broker cut that
# aligns those two checks needs a new failure for this probe. Its program never runs: the load refuses before any
# backend starts, the conf names no secret (so enable's store check passes), and the tree carries no login module (so
# `broker backend login` refuses it). Every file is fixed here, and the check pins the manifest to these bytes.
$BrokerProbeBackend = 'probe'
$BrokerProbeFiles = [ordered]@{
  'python.exe'            = "stub: the probe backend's program, never executed; the service's load refuses this tree first`n"
  'python313.dll'         = "stub: marks the folder as a CPython program, so the probe is judged as the staged layout is`n"
  'python313._pth'        = "stub: the ._pth the staged layout carries beside its interpreter`n"
  'pyvenv.cfg\README.txt' = "The folder holding this file is the probe's failure: config::load lists it beside python.exe and refuses the tree.`n"
}

function New-BrokerProbeConf($Roots) {
  (@(
    "# $BrokerProbeBackend - the rollback arm's probe, generated by the install source; it never serves."
    "program = $([IO.Path]::Combine($Roots.Install, 'backends', $BrokerProbeBackend, 'python.exe'))"
    'arg = -I'
  ) + '') -join "`n"
}

# The probe's manifest paths with the digest each must have: exactly the files above, nothing else in its tree.
function Get-BrokerProbePins {
  $pins = [ordered]@{}
  foreach ($name in $BrokerProbeFiles.Keys) {
    $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($BrokerProbeFiles[$name])
    $pins["backends\$BrokerProbeBackend\$name"] = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))
  }
  $pins
}

# Judges a probe `.conf`: its program, `-I` as its one argument, and no other key (no secret, no env). Returns the refusals.
function Get-BrokerProbeConfRefusals([string]$Rel, [string]$Text, $Roots) {
  $out = [Collections.Generic.List[string]]::new()
  $program = [IO.Path]::Combine($Roots.Install, 'backends', $BrokerProbeBackend, 'python.exe')
  $args_ = [Collections.Generic.List[string]]::new(); $programs = 0
  foreach ($p in (Get-BrokerConfPairs $Text)) {
    $where = "${Rel}:$($p.Line)"
    if ($null -eq $p.Key) { $out.Add((Get-BrokerMessage 'conf.not-key-value' "${where}")); continue }
    switch -CaseSensitive ($p.Key) {
      'program' { $programs++; if (-not (Test-SamePath $p.Value $program)) { $out.Add((Get-BrokerMessage 'probe.program-wrong' "${where}" "$($p.Value)" "$program")) } }
      'arg' { $args_.Add($p.Value) }
      default { $out.Add((Get-BrokerMessage 'probe.key-not-allowed' "${where}" "$($p.Key)")) }
    }
  }
  if ($programs -ne 1) { $out.Add((Get-BrokerMessage 'probe.program-count' "${Rel}" "$programs")) }
  if (($args_ -join ' ') -cne '-I') { $out.Add((Get-BrokerMessage 'probe.args-wrong' "${Rel}" "$($args_ -join ' ')")) }
  ,$out
}

# The ambit table this source is built from: the profile's pinned Google table, read once and checked against its pin.
function New-BrokerAmbitTable($Backends = $BrokerBackends) {
  ConvertTo-BrokerAmbitTable (Read-BrokerProfileFile $BrokerGoogleContextsTable) $BrokerGoogleContextsPath $Backends
}

# Validates a Google table's bytes ($Path only names them in messages), then joins it with $Backends. Throws on anything
# it does not expect: a context the broker does not install, a backend the table lacks, a credential name without its
# backend's prefix, a field of the wrong shape. Returns the ambit table the rest of this file uses (Context, Prefix,
# Mode, Port, Tools, RetentionS).
function ConvertTo-BrokerAmbitTable([byte[]]$Bytes, [string]$Path, $Backends = $BrokerBackends) {
  $doc = (ConvertFrom-StrictUtf8 $Bytes $Path) | ConvertFrom-Json -AsHashtable
  if ($doc['schema'] -ne 1) { throw (Get-BrokerMessage 'table.schema' "${Path}" "$($doc['schema'])") }
  $ctxs = $doc['contexts']; $creds = $doc['credentials']
  if ($ctxs -isnot [Collections.IDictionary] -or $creds -isnot [Collections.IDictionary]) { throw (Get-BrokerMessage 'table.sections-missing' "${Path}") }
  $byContext = @{}
  foreach ($b in $Backends.Keys) { $byContext[$Backends[$b].Context] = $b }
  foreach ($c in $ctxs.Keys) { if (-not $byContext.ContainsKey($c)) { throw (Get-BrokerMessage 'table.context-without-backend' "${Path}" "$c") } }
  $table = [ordered]@{}
  foreach ($b in $Backends.Keys) {
    $ctx = $Backends[$b].Context; $prefix = $Backends[$b].Prefix
    $c = $ctxs[$ctx]
    if ($c -isnot [Collections.IDictionary]) { throw (Get-BrokerMessage 'table.context-undeclared' "${Path}" "$ctx" "$b") }
    $cr = $creds[$ctx]
    if ($cr -isnot [Collections.IDictionary] -or $cr['client_id'] -cne "${prefix}CLIENT_ID" -or $cr['client_secret'] -cne "${prefix}CLIENT_SECRET") {
      throw (Get-BrokerMessage 'table.credentials-wrong' "${Path}" "$ctx" "${prefix}" "${prefix}")
    }
    if ($c['mode'] -isnot [string] -or $c['mode'] -notin 'domain', 'exact') { throw (Get-BrokerMessage 'table.mode-unexpected' "${Path}" "$ctx" "$($c['mode'])") }
    if ($c['port'] -isnot [string] -or $c['port'] -notmatch '^\d{1,5}$') { throw (Get-BrokerMessage 'table.port-unexpected' "${Path}" "$ctx" "$($c['port'])") }
    $tools = @($c['tools'])
    if ($tools.Count -eq 0 -or @($tools | Where-Object { $_ -isnot [string] -or $_ -notmatch '^[a-z_]+$' }).Count) { throw (Get-BrokerMessage 'table.tools-unexpected' "${Path}" "$ctx") }
    $ret = $c['attachment_retention_s']
    if ($null -ne $ret -and ($ret -isnot [long] -and $ret -isnot [int] -or $ret -le 0)) { throw (Get-BrokerMessage 'table.retention-unexpected' "${Path}" "$ctx" "$ret") }
    $table[$b] = [ordered]@{ Context = $ctx; Prefix = $prefix; Mode = $c['mode']; Port = $c['port']; Tools = $tools; RetentionS = $ret }
  }
  $table
}

function Get-BrokerRoots {
  # Known folders, never environment variables.
  [pscustomobject]@{
    Install = [IO.Path]::Combine([Environment]::GetFolderPath('ProgramFiles'), $BrokerName)
    State   = [IO.Path]::Combine([Environment]::GetFolderPath('CommonApplicationData'), $BrokerName)
  }
}

function Get-BrokerDataDir([string]$Backend, $Roots) { [IO.Path]::Combine($Roots.State, 'data', $Backend) }

function Get-BrokerParamsPath($Roots) { [IO.Path]::Combine($Roots.Install, 'backends', "$BrokerParamsBackend.json") }

function New-BrokerBackendConf([string]$Backend, $Roots) {
  $a = $BrokerAmbits[$Backend]
  if (-not $a) { throw (Get-BrokerMessage 'ambit.backend-unknown' "$Backend") }
  $program = [IO.Path]::Combine($Roots.Install, 'backends', $BrokerProgramBackend, 'python.exe')
  @(
    "# $Backend - generated from the install source's ambit table; change the table, never this file."
    "program = $program"
    'arg = -I'
    'arg = -m'
    'arg = workspace_write_proxy'
    'arg = --context'
    "arg = $($a.Context)"
    'arg = --broker-config'
    "arg = $(Get-BrokerParamsPath $Roots)"
    '# Tools that take a local path refuse one: the server would read it from the service''s files, not the client''s.'
    'env = WORKSPACE_MCP_DISABLE_LOCAL_FILES=true'
    "secret = GOOGLE_OAUTH_CLIENT_ID from $($a.Prefix)CLIENT_ID public"
    "secret = GOOGLE_OAUTH_CLIENT_SECRET from $($a.Prefix)CLIENT_SECRET"
    ''
  ) -join "`n"
}

function New-BrokerParamsJson($Roots) {
  $contexts = [ordered]@{}
  foreach ($b in $BrokerAmbits.Keys) {
    $a = $BrokerAmbits[$b]
    $c = [ordered]@{ mode = $a.Mode; port = $a.Port; attachments = (Get-BrokerDataDir $b $Roots) }
    if ($null -ne $a.RetentionS) { $c.attachment_retention_s = $a.RetentionS }
    $c.tools = $a.Tools
    $contexts[$a.Context] = $c
  }
  $doc = [ordered]@{
    schema   = 1
    log_dir  = [IO.Path]::Combine($Roots.State, 'logs')
    contexts = $contexts
    child    = @([IO.Path]::Combine($Roots.Install, 'backends', $BrokerProgramBackend, 'python.exe'), '-I', '-m', 'main')
  }
  ($doc | ConvertTo-Json -Depth 6) + "`n"
}

# The `ssh-agent` backends: no program, no folder and no parameter file. Every value in a conf is a PIN, taken from
# that backend's table in the profile's `BrokerSshAgents` list and generated whole, so the check judges each conf by
# equality with its generated bytes. A profile holds one table per account and host, because a backend's keys sign only
# for its own pinned hosts, and keeping each account's keys in its own backend is the wall between them. Each table
# holds:
# - `Backend`, the backend's name, and `StorePrefix`, the prefix every stored name of its seeds carries.
# - `Keys`: imported keys, each with the fingerprint its seed must derive. The seeds arrive by the elevated seed import.
# - `GeneratedKeys`: slots whose seed the service generates on its first start. They carry no fingerprint, because none
#   exists when the conf is reviewed; the service's ledger pins them.
# - `HostKeys`: the server's published host keys, each with the fingerprint its publisher documents. They come from two
#   published sources that agree, never from `ssh-keyscan` or a first connection. The generator refuses a blob whose
#   computed fingerprint is not its documented one, so a pin edited without its fingerprint stops it.
# - `KeysNote` and `HostKeysNote`, the two comment lines the conf carries, which say where its pins came from.
# - `MaxSessions`: no child process per connection, so each session costs a thread.
# Where a machine's pins came from is that profile's own record, in its two note lines.
$BrokerSshAgents = @(Get-BrokerProfileValue 'BrokerSshAgents')
$BrokerSshAgentBackends = @($BrokerSshAgents | ForEach-Object { $_.Backend })

# The table of one ssh-agent backend of the profile, by its name. Throws when the profile has no such backend.
function Get-BrokerSshAgentTable([string]$Backend) {
  $t = @($BrokerSshAgents | Where-Object { $_.Backend -ceq $Backend })
  if ($t.Count -ne 1) { throw (Get-BrokerMessage 'ssh.backend-unknown' "$Backend" "$($BrokerSshAgentBackends -join ', ')") }
  $t[0]
}

# The OpenSSH fingerprint of a base64 wire blob, and the key type the blob names. Throws on a blob that is not base64.
function Get-SshBlobFacts([string]$Blob) {
  $bytes = [Convert]::FromBase64String($Blob)
  $n = (([int]$bytes[0]) -shl 24) -bor (([int]$bytes[1]) -shl 16) -bor (([int]$bytes[2]) -shl 8) -bor ([int]$bytes[3])
  [pscustomobject]@{
    Type        = [Text.Encoding]::ASCII.GetString($bytes, 4, [Math]::Min($n, $bytes.Length - 4))
    Fingerprint = 'SHA256:' + [Convert]::ToBase64String([Security.Cryptography.SHA256]::HashData($bytes)).TrimEnd('=')
  }
}

# The refusals of the pin table itself: a host blob whose type or computed fingerprint is not the documented one, a key
# pin that is not a fingerprint, a stored name without the table's prefix or given twice across both kinds, a comment
# the broker would refuse, a table with no key or no host key. Against the profile's other ssh-agent tables: a backend
# name two tables share, and a store prefix that is a prefix of another's, since one stored name could then belong to
# two backends (the store is case-insensitive). None means the table holds.
function Get-BrokerSshAgentPinRefusals([Parameter(Mandatory)]$Pins) {
  $out = [Collections.Generic.List[string]]::new()
  # Every field is required: an absent list must never read as an empty one.
  $missing = @('Backend', 'StorePrefix', 'KeysNote', 'HostKeysNote', 'Keys', 'GeneratedKeys', 'HostKeys', 'MaxSessions') |
    Where-Object { -not $Pins.ContainsKey($_) }
  if ($missing.Count) { $out.Add((Get-BrokerMessage 'ssh.fields-missing' "$($missing -join ', ')")); return ,$out }
  # `\z`, never `$`: in .NET `$` also matches before a final newline, which would let "name`n" through.
  if ($Pins.Backend -cnotmatch '^[a-z0-9][a-z0-9-]{0,63}\z') { $out.Add((Get-BrokerMessage 'entry.backend-invalid' "$($Pins.Backend)")) }
  # One conf, one rule: the ssh-agent backend never takes the name of another fixed backend or of an ambit backend, or
  # its conf would be judged under two rules.
  $taken = @($BrokerProbeBackend, $BrokerProgramBackend, $BrokerParamsBackend) +
    @(if ($BrokerAmbits) { $BrokerAmbits.Keys }) + $BrokerApiKeyBackendNames + $BrokerPythonProgramNames + $BrokerNodeProgramNames
  if ($taken -ccontains $Pins.Backend) { $out.Add((Get-BrokerMessage 'entry.backend-taken' "$($Pins.Backend)")) }
  if ($Pins.StorePrefix -cnotmatch '^[A-Z][A-Z0-9_]*_\z') { $out.Add((Get-BrokerMessage 'entry.prefix-invalid' "$($Pins.StorePrefix)")) }
  if (@($BrokerSshAgents | Where-Object { $_.Backend -ceq $Pins.Backend }).Count -gt 1) { $out.Add((Get-BrokerMessage 'ssh.table-duplicate' "$($Pins.Backend)")) }
  foreach ($other in @($BrokerSshAgents | Where-Object { $_.Backend -cne $Pins.Backend })) {
    $a = "$($Pins.StorePrefix)".ToUpperInvariant(); $b = "$($other.StorePrefix)".ToUpperInvariant()
    if ($a.StartsWith($b, [StringComparison]::Ordinal) -or $b.StartsWith($a, [StringComparison]::Ordinal)) {
      $out.Add((Get-BrokerMessage 'ssh.prefix-overlaps' "$($Pins.StorePrefix)" "$($other.Backend)" "$($other.StorePrefix)"))
    }
  }
  foreach ($note in @($Pins.KeysNote, $Pins.HostKeysNote)) {
    if ([string]::IsNullOrWhiteSpace($note) -or $note -match '[\r\n]') { $out.Add((Get-BrokerMessage 'ssh.note-invalid')) }
  }
  foreach ($h in $Pins.HostKeys) {
    try { $f = Get-SshBlobFacts $h.Blob } catch { $out.Add((Get-BrokerMessage 'ssh.hostkey-not-base64' "$($h.Type)")); continue }
    if ($f.Type -cne $h.Type) { $out.Add((Get-BrokerMessage 'ssh.hostkey-type' "$($h.Type)" "$($f.Type)")) }
    if ($f.Fingerprint -cne $h.Fingerprint) { $out.Add((Get-BrokerMessage 'ssh.hostkey-fingerprint' "$($h.Type)" "$($f.Fingerprint)" "$($h.Fingerprint)")) }
  }
  if (@($Pins.HostKeys).Count -eq 0) { $out.Add((Get-BrokerMessage 'ssh.hostkeys-none')) }
  if (@($Pins.HostKeys | ForEach-Object Type | Sort-Object -Unique).Count -ne @($Pins.HostKeys).Count) { $out.Add((Get-BrokerMessage 'ssh.hostkey-type-twice')) }
  foreach ($k in $Pins.Keys) {
    if ($k.Fingerprint -cnotmatch '^SHA256:[A-Za-z0-9+/]{43}\z') { $out.Add((Get-BrokerMessage 'ssh.key-fingerprint-invalid' "$($k.Comment)" "$($k.Fingerprint)")) }
  }
  $all = @($Pins.Keys) + @($Pins.GeneratedKeys)
  if ($all.Count -eq 0) { $out.Add((Get-BrokerMessage 'ssh.keys-none')) }
  foreach ($k in $all) {
    # The broker's own shape for a stored name (`is_env_name`), so the generator refuses what the service would.
    if ($k.Store -cnotmatch '^[A-Za-z_][A-Za-z0-9_]{0,127}\z') { $out.Add((Get-BrokerMessage 'ssh.key-store-invalid' "$($k.Comment)" "$($k.Store)")) }
    if (-not $k.Store.StartsWith($Pins.StorePrefix, [StringComparison]::Ordinal)) { $out.Add((Get-BrokerMessage 'ssh.key-store-prefix' "$($k.Comment)" "$($k.Store)" "$($Pins.StorePrefix)")) }
    if ($k.Comment -cnotmatch '^[!-~]+\z') { $out.Add((Get-BrokerMessage 'ssh.key-comment-invalid' "$($k.Comment)")) }
  }
  if (@($all | ForEach-Object { $_.Store.ToUpperInvariant() } | Sort-Object -Unique).Count -ne $all.Count) { $out.Add((Get-BrokerMessage 'ssh.store-twice')) }
  ,$out
}

function New-BrokerSshAgentConf([Parameter(Mandatory)]$Pins) {
  $bad = Get-BrokerSshAgentPinRefusals $Pins
  if ($bad.Count) { throw (Get-BrokerMessage 'ssh.pins-refused' "$($Pins.Backend)" "$($bad -join '; ')") }
  $lines = @(
    "# $($Pins.Backend) - generated by the install source; change BrokerInstallSource.ps1, never this file."
    "kind = ssh-agent"
    "# $($Pins.KeysNote)"
  )
  foreach ($k in $Pins.Keys) { $lines += "key = $($k.Store) $($k.Fingerprint) $($k.Comment)" }
  foreach ($k in $Pins.GeneratedKeys) { $lines += "generated-key = $($k.Store) $($k.Comment)" }
  $lines += "# $($Pins.HostKeysNote)"
  foreach ($h in $Pins.HostKeys) { $lines += "# $($h.Type) $($h.Fingerprint)"; $lines += "host-key = $($h.Blob)" }
  $lines += "max-sessions = $($Pins.MaxSessions)"
  ($lines + '') -join "`n"
}

# Judges an ssh-agent backend's `.conf` against its table: it must be exactly the generated one, since every value in it
# is a pin. Returns the refusals.
function Get-BrokerSshAgentConfRefusals([string]$Rel, [string]$Text, [Parameter(Mandatory)]$Pins) {
  $out = [Collections.Generic.List[string]]::new()
  try { $want = New-BrokerSshAgentConf $Pins } catch { $out.Add("${Rel}: $($_.Exception.Message)"); return ,$out }
  if ($Text -cne $want) {
    $got = @($Text -split "`n"); $exp = @($want -split "`n")
    $i = 0; while ($i -lt [Math]::Min($got.Count, $exp.Count) -and $got[$i] -ceq $exp[$i]) { $i++ }
    $out.Add((Get-BrokerMessage 'ssh.conf-differs' "${Rel}" "$($i + 1)" "$(if ($i -lt $exp.Count) { $exp[$i] })"))
  }
  ,$out
}

# A broker binary a source carries or runs, taken from the folder named by its SHA-256 and re-hashed before use. Never
# `target\release`: the next build overwrites it, and the MSVC linker stamps every build,
# so a source built from there cannot be rebuilt byte for byte once anything is recompiled.
function Get-PinnedBrokerBinary([string]$Name, [string]$Sha256) {
  $sha = $Sha256.ToUpperInvariant()
  if ($sha -cnotmatch '^[0-9A-F]{64}$') { throw (Get-BrokerMessage 'binary.sha-invalid' "$Sha256") }
  $path = [IO.Path]::Combine((Get-BrokerWorkRoot), 'broker-tools', $sha, $Name)
  if (-not [IO.File]::Exists($path)) { throw (Get-BrokerMessage 'binary.missing' "$path") }
  $got = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes($path)))
  if ($got -cne $sha) { throw (Get-BrokerMessage 'binary.hash-mismatch' "$path" "$got" "$sha") }
  $path
}

# The one-key PROGRAM backends, so a person can add a one-key provider quickly: each is ONE reviewed program file the
# service runs with ONE stored key in its environment. The class is unified here, in the generator and the check, never
# in the review: every program is reviewed and pinned by hash, and each new one gets its own review. Each entry of the
# profile's `BrokerApiKeyBackends` list holds:
# - `Backend`, its name, and `StorePrefix`, the prefix its stored key carries; no other prefix of the profile overlaps it.
# - `Program`, the one file name under `backends\<Backend>\`, and `ProgramSha256`, its pin.
# - `Args`, the program's arguments in order, and `Env`, fixed non-secret variables (name to value).
# - `SecretEnv`, the variable the program reads its key from, and `SecretStore`, the one stored blob that feeds it.
# - `ReviewedHost`: the provider host the program was REVIEWED to reach. It is review data. The broker does not enforce
#   it; the binding is the reviewed code. An unreviewed program never enters this list as-is.
$BrokerApiKeyBackends = @(Get-BrokerProfileValue 'BrokerApiKeyBackends')
$BrokerApiKeyBackendNames = @($BrokerApiKeyBackends | ForEach-Object { $_.Backend })

# The table of one one-key backend of the profile, by its name. Throws when the profile has no such backend.
function Get-BrokerApiKeyTable([string]$Backend) {
  $t = @($BrokerApiKeyBackends | Where-Object { $_.Backend -ceq $Backend })
  if ($t.Count -ne 1) { throw (Get-BrokerMessage 'apikey.backend-unknown' "$Backend" "$($BrokerApiKeyBackendNames -join ', ')") }
  $t[0]
}

# Every stored-name prefix the profile already gives another backend, so a one-key backend's prefix overlaps none.
function Get-BrokerOtherStorePrefixes([string]$Except) {
  @(@($BrokerBackends.Values | ForEach-Object { $_.Prefix }) +
    @($BrokerSshAgents | ForEach-Object { $_.StorePrefix }) +
    @($BrokerApiKeyBackends | Where-Object { $_.Backend -cne $Except } | ForEach-Object { $_.StorePrefix }) +
    @($BrokerPythonPrograms | Where-Object { $_.Backend -cne $Except } | ForEach-Object { $_.StorePrefix }) +
    @($BrokerNodePrograms | Where-Object { $_.Backend -cne $Except } | ForEach-Object { $_.StorePrefix }) | Where-Object { $_ })
}

# The refusals of one entry. None means the entry holds.
function Get-BrokerApiKeyPinRefusals([Parameter(Mandatory)]$Pins) {
  $out = [Collections.Generic.List[string]]::new()
  $missing = @('Backend', 'StorePrefix', 'Program', 'ProgramSha256', 'Args', 'Env', 'SecretEnv', 'SecretStore', 'ReviewedHost') |
    Where-Object { -not $Pins.ContainsKey($_) }
  if ($missing.Count) { $out.Add((Get-BrokerMessage 'entry.fields-missing' "$($missing -join ', ')")); return ,$out }
  $b = $Pins.Backend
  if ($b -cnotmatch '^[a-z0-9][a-z0-9-]{0,63}\z') { $out.Add((Get-BrokerMessage 'entry.backend-invalid' "$b")) }
  $taken = @($BrokerProbeBackend, $BrokerProgramBackend, $BrokerParamsBackend) +
    @(if ($BrokerAmbits) { $BrokerAmbits.Keys }) + $BrokerSshAgentBackends + $BrokerPythonProgramNames + $BrokerNodeProgramNames
  if ($taken -ccontains $b) { $out.Add((Get-BrokerMessage 'entry.backend-taken' "$b")) }
  if (@($BrokerApiKeyBackends | Where-Object { $_.Backend -ceq $b }).Count -gt 1) { $out.Add((Get-BrokerMessage 'apikey.entry-duplicate' "$b")) }
  if ($Pins.StorePrefix -cnotmatch '^[A-Z][A-Z0-9_]*_\z') { $out.Add((Get-BrokerMessage 'entry.prefix-invalid' "$($Pins.StorePrefix)")) }
  else {
    $mine = $Pins.StorePrefix.ToUpperInvariant()
    foreach ($o in (Get-BrokerOtherStorePrefixes $b)) {
      $other = "$o".ToUpperInvariant()
      if ($mine.StartsWith($other, [StringComparison]::Ordinal) -or $other.StartsWith($mine, [StringComparison]::Ordinal)) { $out.Add((Get-BrokerMessage 'entry.prefix-overlaps' "$($Pins.StorePrefix)" "$o")) }
    }
  }
  if ($Pins.Program -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.exe\z') { $out.Add((Get-BrokerMessage 'apikey.program-name' "$($Pins.Program)")) }
  if ($Pins.ProgramSha256 -cnotmatch '^[0-9A-F]{64}\z') { $out.Add((Get-BrokerMessage 'apikey.program-pin' "$($Pins.ProgramSha256)")) }
  foreach ($a in @($Pins.Args)) { if ($a -isnot [string] -or $a -match '[\r\n]') { $out.Add((Get-BrokerMessage 'entry.arg-not-single-line')) } }
  foreach ($k in @($Pins.Env.Keys)) {
    if ($k -cnotmatch '^[A-Z_][A-Z0-9_]{0,127}\z') { $out.Add((Get-BrokerMessage 'apikey.env-invalid' "$k")) }
    if ("$($Pins.Env[$k])" -match '[\r\n]') { $out.Add((Get-BrokerMessage 'apikey.env-line-break' "$k")) }
    if ($k -ceq $Pins.SecretEnv) { $out.Add((Get-BrokerMessage 'apikey.env-is-key' "$k")) }
  }
  if ($Pins.SecretEnv -cnotmatch '^[A-Z_][A-Z0-9_]{0,127}\z') { $out.Add((Get-BrokerMessage 'apikey.key-env-invalid' "$($Pins.SecretEnv)")) }
  # The broker's own shape for a stored name (`is_env_name`), and the entry's own prefix.
  if ($Pins.SecretStore -cnotmatch '^[A-Za-z_][A-Za-z0-9_]{0,127}\z') { $out.Add((Get-BrokerMessage 'apikey.store-invalid' "$($Pins.SecretStore)")) }
  elseif (-not $Pins.SecretStore.StartsWith($Pins.StorePrefix, [StringComparison]::Ordinal)) { $out.Add((Get-BrokerMessage 'apikey.store-prefix' "$($Pins.SecretStore)" "$($Pins.StorePrefix)")) }
  # One stored key feeds one backend: no other entry names the same blob.
  $same = @($BrokerApiKeyBackends | Where-Object { $_.Backend -cne $b -and "$($_.SecretStore)".ToUpperInvariant() -ceq "$($Pins.SecretStore)".ToUpperInvariant() })
  if ($same.Count) { $out.Add((Get-BrokerMessage 'apikey.store-shared' "$($Pins.SecretStore)" "$($same[0].Backend)")) }
  if ($Pins.ReviewedHost -cnotmatch '^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?)+\z') { $out.Add((Get-BrokerMessage 'apikey.host-invalid' "$($Pins.ReviewedHost)")) }
  ,$out
}

function New-BrokerApiKeyConf([Parameter(Mandatory)]$Pins, $Roots) {
  $bad = Get-BrokerApiKeyPinRefusals $Pins
  if ($bad.Count) { throw (Get-BrokerMessage 'entry.refused' "$($Pins.Backend)" "$($bad -join '; ')") }
  $tree = [IO.Path]::Combine($Roots.Install, 'backends', $Pins.Backend)
  $lines = @(
    "# $($Pins.Backend) - generated by the install source; change BrokerInstallSource.ps1, never this file."
    "# Reviewed to reach $($Pins.ReviewedHost) only. The broker does not enforce that host; the reviewed program does."
    "program = $([IO.Path]::Combine($tree, $Pins.Program))"
  )
  foreach ($a in @($Pins.Args)) { $lines += "arg = $a" }
  foreach ($k in @($Pins.Env.Keys)) { $lines += "env = $k=$($Pins.Env[$k])" }
  $lines += "secret = $($Pins.SecretEnv) from $($Pins.SecretStore)"
  ($lines + '') -join "`n"
}

# Judges a one-key backend's `.conf` against its entry: it must be exactly the generated one. Returns the refusals.
function Get-BrokerApiKeyConfRefusals([string]$Rel, [string]$Text, [Parameter(Mandatory)]$Pins, $Roots) {
  $out = [Collections.Generic.List[string]]::new()
  try { $want = New-BrokerApiKeyConf $Pins $Roots } catch { $out.Add("${Rel}: $($_.Exception.Message)"); return ,$out }
  if ($Text -cne $want) {
    $got = @($Text -split "`n"); $exp = @($want -split "`n")
    $i = 0; while ($i -lt [Math]::Min($got.Count, $exp.Count) -and $got[$i] -ceq $exp[$i]) { $i++ }
    $out.Add((Get-BrokerMessage 'conf.differs' "${Rel}" "$($i + 1)" "$(if ($i -lt $exp.Count) { $exp[$i] })"))
  }
  ,$out
}

# Judges a one-key backend's tree in the manifest: exactly one file, its program, at its pin in the manifest AND on disk.
function Get-BrokerApiKeyTreeRefusals([Parameter(Mandatory)]$Pins, $Manifested, [string]$Source) {
  $out = [Collections.Generic.List[string]]::new()
  $tree = "backends\$($Pins.Backend)\"
  $exe = "$tree$($Pins.Program)"
  foreach ($rel in @($Manifested.Keys | Where-Object { $_.StartsWith($tree, [StringComparison]::OrdinalIgnoreCase) })) {
    if (-not (Test-SamePath $rel $exe)) { $out.Add((Get-BrokerMessage 'apikey.tree-extra' "${rel}" "$($Pins.Backend)")) }
  }
  if (-not $Manifested.Contains($exe)) { $out.Add((Get-BrokerMessage 'manifest.unpinned' "${exe}")); return ,$out }
  if ($Manifested[$exe] -ne $Pins.ProgramSha256) { $out.Add((Get-BrokerMessage 'manifest.pin-mismatch' "${exe}" "$($Manifested[$exe])" "$($Pins.ProgramSha256)")); return ,$out }
  try { $got = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes((Join-Path $Source $exe)))) }
  catch { $out.Add((Get-BrokerMessage 'file.unreadable' "${exe}" "$($_.Exception.Message)")); return ,$out }
  if ($got -ne $Pins.ProgramSha256) { $out.Add((Get-BrokerMessage 'file.pin-mismatch' "${exe}" "$got" "$($Pins.ProgramSha256)")) }
  ,$out
}

# The bytes of a one-key backend's program, read ONCE from the folder named by its pin and checked against it; the
# source is written from these bytes, never from a second read. The folder is the same per-hash layout as the broker's
# own binaries, so a later build cannot replace a program a signature names: `<backend>\<pin>\<Program>` under
# `broker-programs\` in the profile's work folder.
function Read-BrokerApiKeyProgram(
  [Parameter(Mandatory)]$Pins,
  # The folder above the per-backend folders. Only the arms pass another, a scratch one, so no fixture writes here.
  [string]$ProgramsRoot = [IO.Path]::Combine((Get-BrokerWorkRoot), 'broker-programs')
) {
  $bad = Get-BrokerApiKeyPinRefusals $Pins
  if ($bad.Count) { throw (Get-BrokerMessage 'entry.refused' "$($Pins.Backend)" "$($bad -join '; ')") }
  $path = [IO.Path]::Combine($ProgramsRoot, $Pins.Backend, $Pins.ProgramSha256, $Pins.Program)
  if (-not [IO.File]::Exists($path)) { throw (Get-BrokerMessage 'apikey.program-missing' "$path") }
  $bytes = [IO.File]::ReadAllBytes($path)
  $got = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))
  if ($got -cne $Pins.ProgramSha256) { throw (Get-BrokerMessage 'binary.hash-mismatch' "$path" "$got" "$($Pins.ProgramSha256)") }
  ,$bytes
}

# The prefixes of the variables a program's runtime acts on before the program's own code runs. A
# prefix, because the runtime adds variables under it. Every variable a Python or Node program's conf sets is checked
# against its kind's list: `Env`, `ArmedEnv`, the clone's variable and each secret's variable.
# - Node: `NODE_OPTIONS` loads code, `NODE_TLS_REJECT_UNAUTHORIZED=0` turns certificate checks off, and its OpenSSL reads
#   `OPENSSL_CONF` and `SSL_CERT_*`.
# - Python: `-I` ignores only `PYTHON*`, and the `ssl` module's OpenSSL reads the other two. Measured 2026-11-20 on the
#   installed telegram backend's interpreter (OpenSSL 3.5.9), against a loopback server with a self-signed certificate:
#   the handshake failed with no variable and passed with `SSL_CERT_FILE` or `SSL_CERT_DIR` naming it, each ADDED to the
#   Windows store's CAs; `OPENSSL_CONF` cut the TLS 1.3 suites from three to the one its file named.
$BrokerNodeRuntimePrefixes = @('NODE_', 'OPENSSL_', 'SSL_CERT_')
$BrokerPythonRuntimePrefixes = @('OPENSSL_', 'SSL_CERT_')

# The refusal of a variable named under one of $Prefixes, or nothing. $Field names where the variable came from.
function Get-BrokerRuntimeVariableRefusals([string]$Field, [string]$Name, [string[]]$Prefixes, [string]$Kind) {
  foreach ($rp in $Prefixes) {
    if ($Name.ToUpperInvariant().StartsWith($rp, [StringComparison]::Ordinal)) { (Get-BrokerMessage 'runtime.variable' "${Field}" "$Name" "$rp" "$Kind") }
  }
}

# The PYTHON PROGRAM backends: each is a Python MCP server the broker stages from pinned inputs, entirely described by
# one entry of the profile's `BrokerPythonPrograms` list. The generator never imports, dot-sources or evaluates any of
# those inputs: they reach an install only as bytes staged under the signed source manifest. Each entry holds:
# - `Backend`, its name, and `StorePrefix`, the prefix of every stored name its secrets carry.
# - `Lock`: the pinned requirements lock `broker stage` installs from, with every wheel's hash in it. `Wheels`, when not
#   null, is a folder of wheels offered at stage time for packages with no index wheel; the lock's hashes judge them.
# - `Modules`: pinned files staged as the program's own modules, and `Files`: pinned files placed beside them. Each is
#   `{ Path, Sha256, As }`, where `As` is the file's name at the root of the backend's tree.
# - `Clone`: null, or a git repository the program imports from, taken at a pinned commit through `git archive`
#   (`Repo`, `Commit`, the `Paths` that cross, the `Folder` it lands in, and the `Env` variable that receives that folder).
# - `Module`, run as `python -I -m <Module>`, then `Args`; `Env` and `ArmedEnv`, fixed variables and the values an
#   elevated `broker arm` window gives them; `MaxSessions`, null for the broker's default; `Secrets`, each variable the
#   program reads mapped to the stored name that feeds it.
# - `Comments`: the comment lines the conf prints before a field (`Clone`, `Env`, `ArmedEnv`, `MaxSessions`).
# No variable the conf sets may fall under `$BrokerPythonRuntimePrefixes`, the ones the interpreter's OpenSSL reads.
# Every value is a pin: the conf is generated whole from the entry and judged by equality with those bytes, so a value
# that was a rule in code (a read-only mode, a single session) is a value in the profile, and the profile is signed by
# digest. A change to one of them is a profile change.
$BrokerPythonPrograms = @(Get-BrokerProfileValue 'BrokerPythonPrograms')
$BrokerPythonProgramNames = @($BrokerPythonPrograms | ForEach-Object { $_.Backend })
$BrokerPythonProgramFields = @('Backend', 'StorePrefix', 'Lock', 'Wheels', 'Modules', 'Files', 'Clone', 'Module', 'Args', 'Env', 'ArmedEnv', 'MaxSessions', 'Secrets', 'Comments')

# The entry of one Python program backend of the profile, by its name. Throws when the profile has no such backend.
function Get-BrokerPythonProgramTable([string]$Backend) {
  $t = @($BrokerPythonPrograms | Where-Object { $_.Backend -ceq $Backend })
  if ($t.Count -ne 1) { throw (Get-BrokerMessage 'python.backend-unknown' "$Backend" "$($BrokerPythonProgramNames -join ', ')") }
  $t[0]
}

# The refusals of a `{ Path, Sha256 }` pin (with `As` when $WithAs). None means it holds.
function Get-BrokerFilePinRefusals($Pin, [string]$Where, [switch]$WithAs) {
  $out = [Collections.Generic.List[string]]::new()
  if ($Pin -isnot [Collections.IDictionary]) { $out.Add((Get-BrokerMessage 'python.pin-shape' "${Where}" "$(if ($WithAs) { ', As' })")); return ,$out }
  $want = @('Path', 'Sha256') + @(if ($WithAs) { 'As' })
  foreach ($k in $Pin.Keys) { if ($want -cnotcontains $k) { $out.Add((Get-BrokerMessage 'python.pin-field' "${Where}" "$k")) } }
  if ("$($Pin['Path'])" -eq '' -or [IO.Path]::IsPathRooted("$($Pin['Path'])")) { $out.Add((Get-BrokerMessage 'python.pin-path' "${Where}")) }
  if ("$($Pin['Sha256'])" -cnotmatch '^[0-9A-F]{64}\z') { $out.Add((Get-BrokerMessage 'python.pin-sha' "${Where}")) }
  if ($WithAs -and "$($Pin['As'])" -cnotmatch '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\z') { $out.Add((Get-BrokerMessage 'python.pin-as' "${Where}" "$($Pin['As'])")) }
  ,$out
}

# The refusals of one entry. None means the entry holds. Same refusals as the one-key template, plus the inputs' pins.
function Get-BrokerPythonProgramPinRefusals([Parameter(Mandatory)]$Pins) {
  $out = [Collections.Generic.List[string]]::new()
  $missing = @($BrokerPythonProgramFields | Where-Object { -not $Pins.Contains($_) })
  if ($missing.Count) { $out.Add((Get-BrokerMessage 'entry.fields-missing' "$($missing -join ', ')")); return ,$out }
  foreach ($k in $Pins.Keys) { if ($BrokerPythonProgramFields -cnotcontains $k) { $out.Add((Get-BrokerMessage 'python.field-unknown' "$k")) } }
  $b = $Pins.Backend
  if ($b -cnotmatch '^[a-z0-9][a-z0-9-]{0,63}\z') { $out.Add((Get-BrokerMessage 'entry.backend-invalid' "$b")) }
  $taken = @($BrokerProbeBackend, $BrokerProgramBackend, $BrokerParamsBackend) +
    @(if ($BrokerAmbits) { $BrokerAmbits.Keys }) + $BrokerSshAgentBackends + $BrokerApiKeyBackendNames + $BrokerNodeProgramNames
  if ($taken -ccontains $b) { $out.Add((Get-BrokerMessage 'entry.backend-taken' "$b")) }
  if (@($BrokerPythonPrograms | Where-Object { $_.Backend -ceq $b }).Count -gt 1) { $out.Add((Get-BrokerMessage 'python.entry-duplicate' "$b")) }
  if ($Pins.StorePrefix -cnotmatch '^[A-Z][A-Z0-9_]*_\z') { $out.Add((Get-BrokerMessage 'entry.prefix-invalid' "$($Pins.StorePrefix)")) }
  else {
    $mine = $Pins.StorePrefix.ToUpperInvariant()
    foreach ($o in (Get-BrokerOtherStorePrefixes $b)) {
      $other = "$o".ToUpperInvariant()
      if ($mine.StartsWith($other, [StringComparison]::Ordinal) -or $other.StartsWith($mine, [StringComparison]::Ordinal)) { $out.Add((Get-BrokerMessage 'entry.prefix-overlaps' "$($Pins.StorePrefix)" "$o")) }
    }
  }
  foreach ($r in (Get-BrokerFilePinRefusals $Pins.Lock 'Lock')) { $out.Add($r) }
  if ($null -ne $Pins.Wheels -and ("$($Pins.Wheels)" -eq '' -or [IO.Path]::IsPathRooted("$($Pins.Wheels)"))) { $out.Add((Get-BrokerMessage 'python.wheels-invalid')) }
  $names = [Collections.Generic.List[string]]::new()
  foreach ($list in 'Modules', 'Files') {
    $items = @($Pins[$list])
    if ($list -ceq 'Modules' -and $items.Count -eq 0) { $out.Add((Get-BrokerMessage 'python.modules-empty')) }
    for ($i = 0; $i -lt $items.Count; $i++) {
      foreach ($r in (Get-BrokerFilePinRefusals $items[$i] "$list[$i]" -WithAs)) { $out.Add($r) }
      if ($items[$i] -is [Collections.IDictionary]) { $names.Add("$($items[$i]['As'])".ToLowerInvariant()) }
    }
  }
  if (@($names | Sort-Object -Unique).Count -ne $names.Count) { $out.Add((Get-BrokerMessage 'python.names-collide')) }
  if ($Pins.Module -cnotmatch '^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*\z') { $out.Add((Get-BrokerMessage 'python.module-invalid' "$($Pins.Module)")) }
  foreach ($a in @($Pins.Args)) { if ($a -isnot [string] -or $a -match '[\r\n]') { $out.Add((Get-BrokerMessage 'entry.arg-not-single-line')) } }
  $secretVars = @(if ($Pins.Secrets -is [Collections.IDictionary]) { $Pins.Secrets.Keys })
  $cloneEnv = $null
  if ($null -ne $Pins.Clone) {
    $c = $Pins.Clone
    if ($c -isnot [Collections.IDictionary]) { $out.Add((Get-BrokerMessage 'python.clone-shape')) }
    else {
      foreach ($k in $c.Keys) { if (@('Repo', 'Commit', 'Paths', 'Folder', 'Env') -cnotcontains $k) { $out.Add((Get-BrokerMessage 'python.clone-field' "$k")) } }
      if ("$($c['Repo'])" -eq '' -or [IO.Path]::IsPathRooted("$($c['Repo'])")) { $out.Add((Get-BrokerMessage 'python.clone-repo')) }
      if ("$($c['Commit'])" -cnotmatch '^[0-9a-f]{40}\z') { $out.Add((Get-BrokerMessage 'python.clone-commit' "$($c['Commit'])")) }
      $paths = @($c['Paths'])
      if ($paths.Count -eq 0 -or @($paths | Where-Object { "$_" -cnotmatch '^[A-Za-z0-9_][A-Za-z0-9_./-]{0,127}\z' -or "$_" -like '*..*' }).Count) { $out.Add((Get-BrokerMessage 'python.clone-paths')) }
      if ("$($c['Folder'])" -cnotmatch '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\z') { $out.Add((Get-BrokerMessage 'python.clone-folder' "$($c['Folder'])")) }
      if (@($names) -contains "$($c['Folder'])".ToLowerInvariant()) { $out.Add((Get-BrokerMessage 'python.clone-folder-collides')) }
      $cloneEnv = "$($c['Env'])"
      if ($cloneEnv -cnotmatch '^[A-Z_][A-Z0-9_]{0,127}\z') { $out.Add((Get-BrokerMessage 'python.clone-env' "$cloneEnv")) }
      foreach ($r in (Get-BrokerRuntimeVariableRefusals 'Clone' $cloneEnv $BrokerPythonRuntimePrefixes 'Python')) { $out.Add($r) }
    }
  }
  foreach ($field in 'Env', 'ArmedEnv') {
    $map = $Pins[$field]
    if ($map -isnot [Collections.IDictionary]) { $out.Add((Get-BrokerMessage 'env.not-map' "$field")); continue }
    foreach ($k in $map.Keys) {
      if ($k -cnotmatch '^[A-Z_][A-Z0-9_]{0,127}\z') { $out.Add((Get-BrokerMessage 'env.name-invalid' "${field}" "$k")) }
      if ("$($map[$k])" -match '[\r\n]') { $out.Add((Get-BrokerMessage 'env.line-break' "${field}" "$k")) }
      if ($secretVars -ccontains $k) { $out.Add((Get-BrokerMessage 'env.is-secret' "${field}" "$k")) }
      if ($k -ceq $cloneEnv) { $out.Add((Get-BrokerMessage 'env.is-clone' "${field}" "$k")) }
      foreach ($r in (Get-BrokerRuntimeVariableRefusals $field $k $BrokerPythonRuntimePrefixes 'Python')) { $out.Add($r) }
    }
  }
  # Arming changes a variable the program already has; a variable only an armed window sets would be a new behaviour.
  if ($Pins.ArmedEnv -is [Collections.IDictionary] -and $Pins.Env -is [Collections.IDictionary]) {
    foreach ($k in $Pins.ArmedEnv.Keys) { if (-not $Pins.Env.Contains($k)) { $out.Add((Get-BrokerMessage 'python.armed-not-in-env' "$k")) } }
  }
  if ($null -ne $Pins.MaxSessions -and ($Pins.MaxSessions -isnot [long] -and $Pins.MaxSessions -isnot [int] -or $Pins.MaxSessions -lt 1 -or $Pins.MaxSessions -gt 64)) { $out.Add((Get-BrokerMessage 'python.max-sessions' "$($Pins.MaxSessions)")) }
  if ($Pins.Secrets -isnot [Collections.IDictionary] -or $Pins.Secrets.Count -eq 0) { $out.Add((Get-BrokerMessage 'secrets.not-map')) }
  else {
    foreach ($k in $Pins.Secrets.Keys) {
      $s = "$($Pins.Secrets[$k])"
      if ($k -cnotmatch '^[A-Z_][A-Z0-9_]{0,127}\z') { $out.Add((Get-BrokerMessage 'secrets.name-invalid' "$k")) }
      foreach ($r in (Get-BrokerRuntimeVariableRefusals 'Secrets' $k $BrokerPythonRuntimePrefixes 'Python')) { $out.Add($r) }
      if ($s -cnotmatch '^[A-Za-z_][A-Za-z0-9_]{0,127}\z') { $out.Add((Get-BrokerMessage 'secrets.store-invalid' "$s")) }
      elseif ($Pins.StorePrefix -is [string] -and -not $s.StartsWith($Pins.StorePrefix, [StringComparison]::Ordinal)) { $out.Add((Get-BrokerMessage 'secrets.store-prefix' "$s" "$($Pins.StorePrefix)")) }
    }
  }
  if ($Pins.Comments -isnot [Collections.IDictionary]) { $out.Add((Get-BrokerMessage 'comments.not-map')) }
  else {
    foreach ($k in $Pins.Comments.Keys) {
      if (@('Clone', 'Env', 'ArmedEnv', 'MaxSessions') -cnotcontains $k) { $out.Add((Get-BrokerMessage 'comments.field-invalid' "$k")) }
      foreach ($l in @($Pins.Comments[$k])) { if ($l -isnot [string] -or $l -match '[\r\n]') { $out.Add((Get-BrokerMessage 'comments.line-invalid' "$k")) } }
    }
  }
  ,$out
}

# The git arguments that every call into a clone the profile names starts with. The clone's config belongs to that
# repository, and a config can name programs for git to run (`core.fsmonitor`, hooks). Measured 2026-11-20 on git
# 2.54.0: `rev-parse` and `archive` start neither, while `status` starts both. The flags hold for any call added later.
function Get-BrokerCloneGitArgs([Parameter(Mandatory)][string]$RepoDir) {
  @('-c', 'core.hooksPath=NUL', '-c', 'core.fsmonitor=false', '-C', $RepoDir)
}

function Get-BrokerPythonProgramCloneDir([Parameter(Mandatory)]$Pins, $Roots) {
  [IO.Path]::Combine($Roots.Install, 'backends', $Pins.Backend, $Pins.Clone.Folder)
}

function New-BrokerPythonProgramConf([Parameter(Mandatory)]$Pins, $Roots) {
  $bad = Get-BrokerPythonProgramPinRefusals $Pins
  if ($bad.Count) { throw (Get-BrokerMessage 'entry.refused' "$($Pins.Backend)" "$($bad -join '; ')") }
  $note = { param($f) foreach ($l in @($Pins.Comments[$f] | Where-Object { $null -ne $_ })) { "# $l" } }
  $lines = @(
    "# $($Pins.Backend) - generated by the install source from its profile entry; change the entry, never this file."
    "program = $([IO.Path]::Combine($Roots.Install, 'backends', $Pins.Backend, 'python.exe'))"
    'arg = -I'
    'arg = -m'
    "arg = $($Pins.Module)"
  )
  foreach ($a in @($Pins.Args)) { $lines += "arg = $a" }
  if ($null -ne $Pins.Clone) { $lines += & $note 'Clone'; $lines += "env = $($Pins.Clone.Env)=$(Get-BrokerPythonProgramCloneDir $Pins $Roots)" }
  if ($Pins.Env.Count) { $lines += & $note 'Env' }
  foreach ($k in $Pins.Env.Keys) { $lines += "env = $k=$($Pins.Env[$k])" }
  if ($Pins.ArmedEnv.Count) { $lines += & $note 'ArmedEnv' }
  foreach ($k in $Pins.ArmedEnv.Keys) { $lines += "armed-env = $k=$($Pins.ArmedEnv[$k])" }
  if ($null -ne $Pins.MaxSessions) { $lines += & $note 'MaxSessions'; $lines += "max-sessions = $($Pins.MaxSessions)" }
  foreach ($k in $Pins.Secrets.Keys) { $lines += "secret = $k from $($Pins.Secrets[$k])" }
  ($lines + '') -join "`n"
}

# Judges a Python program backend's `.conf` against its entry: it must be exactly the generated one. Returns the refusals.
function Get-BrokerPythonProgramConfRefusals([string]$Rel, [string]$Text, [Parameter(Mandatory)]$Pins, $Roots) {
  $out = [Collections.Generic.List[string]]::new()
  try { $want = New-BrokerPythonProgramConf $Pins $Roots } catch { $out.Add("${Rel}: $($_.Exception.Message)"); return ,$out }
  if ($Text -cne $want) {
    $got = @($Text -split "`n"); $exp = @($want -split "`n")
    $i = 0; while ($i -lt [Math]::Min($got.Count, $exp.Count) -and $got[$i] -ceq $exp[$i]) { $i++ }
    $out.Add((Get-BrokerMessage 'conf.differs' "${Rel}" "$($i + 1)" "$(if ($i -lt $exp.Count) { $exp[$i] })"))
  }
  ,$out
}

# Every pinned input of an entry, each read ONCE and checked against its pin: `Lock` and the bytes of each `Modules` and
# `Files` item by its `As` name. The source is written from these bytes and never from a second read by path, so a file
# changed after the check is never the one staged. Throws on a refused entry, a missing file or a digest mismatch.
function Read-BrokerPythonProgramInputs([Parameter(Mandatory)]$Pins) {
  $bad = Get-BrokerPythonProgramPinRefusals $Pins
  if ($bad.Count) { throw (Get-BrokerMessage 'entry.refused' "$($Pins.Backend)" "$($bad -join '; ')") }
  $inputs = [ordered]@{ Lock = (Read-BrokerProfileFile $Pins.Lock); Modules = [ordered]@{}; Files = [ordered]@{} }
  foreach ($m in @($Pins.Modules)) { $inputs.Modules[$m.As] = Read-BrokerProfileFile $m }
  foreach ($f in @($Pins.Files)) { $inputs.Files[$f.As] = Read-BrokerProfileFile $f }
  $inputs
}

# The packages a pip requirements lock pins that are NOT installed in $SitePackages at that version, as `name==version`.
# Every line of the lock is classified: blank, a comment, an option (`--`), or a pin `name==version` with at most a
# trailing `\`. Any other line throws, naming it, because a line skipped unread could be a pin the kept tree does not
# hold (extras, markers, a URL). Installed means a `<name>-<version>.dist-info` folder, whose name pip writes with every
# run of `-`, `_` and `.` in the project name as one `_`; both names are compared in that form and case-insensitively,
# and the versions exactly. A replacement uses it to refuse an entry whose lock no longer describes the interpreter tree
# it would keep.
function Get-BrokerLockedPackagesNotInstalled([Parameter(Mandatory)][byte[]]$Lock, [Parameter(Mandatory)][string]$SitePackages) {
  $norm = { param([string]$n) ([regex]::Replace($n, '[-_.]+', '_')).ToLowerInvariant() }
  $installed = [Collections.Generic.HashSet[string]]::new()
  if (Test-Path -LiteralPath $SitePackages) {
    foreach ($d in [IO.Directory]::GetDirectories($SitePackages, '*.dist-info')) {
      $stem = [IO.Path]::GetFileName($d) -replace '\.dist-info$', ''
      $cut = $stem.IndexOf('-')
      if ($cut -gt 0) { [void]$installed.Add("$(& $norm $stem.Substring(0, $cut))==$($stem.Substring($cut + 1))") }
    }
  }
  $lineNo = 0
  foreach ($line in ([Text.Encoding]::UTF8.GetString($Lock) -split "`r?`n")) {
    $lineNo++
    $t = $line.Trim()
    if ($t.Length -eq 0 -or $t.StartsWith('#') -or $t.StartsWith('--')) { continue }
    $m = [regex]::Match($line, '^([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9][A-Za-z0-9.+!_-]*)\s*\\?\s*$')
    if (-not $m.Success) { throw (Get-BrokerMessage 'lock.line-unread' "$lineNo" "$t") }
    $want = "$(& $norm $m.Groups[1].Value)==$($m.Groups[2].Value)"
    if (-not $installed.Contains($want)) { "$($m.Groups[1].Value)==$($m.Groups[2].Value)" }
  }
}

# Writes the inputs read by Read-BrokerPythonProgramInputs into $Work (a folder that must not exist): the lock as
# `lock.txt` and each module under `modules\`, the shape `broker stage` takes. Returns the two paths.
function Write-BrokerPythonProgramInputs([Parameter(Mandatory)]$Inputs, [string]$Work) {
  if (Test-Path -LiteralPath $Work) { throw (Get-BrokerMessage 'path.exists' "$Work") }
  $modules = Join-Path $Work 'modules'
  [void][IO.Directory]::CreateDirectory($modules)
  $lock = Join-Path $Work 'lock.txt'
  [IO.File]::WriteAllBytes($lock, [byte[]]$Inputs.Lock)
  foreach ($name in $Inputs.Modules.Keys) { [IO.File]::WriteAllBytes((Join-Path $modules $name), [byte[]]$Inputs.Modules[$name]) }
  [pscustomobject]@{ Lock = $lock; Modules = $modules }
}

# Judges a Python program backend's tree in the manifest: each `Modules` and `Files` item at its pin in the manifest AND
# on disk, and the clone folder present when the entry has one. Returns the refusals.
function Get-BrokerPythonProgramTreeRefusals([Parameter(Mandatory)]$Pins, $Manifested, [string[]]$Paths, [string]$Source) {
  $out = [Collections.Generic.List[string]]::new()
  $tree = "backends\$($Pins.Backend)\"
  foreach ($p in @($Pins.Modules) + @($Pins.Files)) {
    $rel = "$tree$($p.As)"
    if (-not $Manifested.ContainsKey($rel)) { $out.Add((Get-BrokerMessage 'manifest.unpinned' "${rel}")); continue }
    if ($Manifested[$rel] -ne $p.Sha256) { $out.Add((Get-BrokerMessage 'manifest.pin-mismatch' "${rel}" "$($Manifested[$rel])" "$($p.Sha256)")); continue }
    try { $got = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes((Join-Path $Source $rel)))) }
    catch { $out.Add((Get-BrokerMessage 'file.unreadable' "${rel}" "$($_.Exception.Message)")); continue }
    if ($got -ne $p.Sha256) { $out.Add((Get-BrokerMessage 'file.pin-mismatch' "${rel}" "$got" "$($p.Sha256)")) }
  }
  if ($null -ne $Pins.Clone) {
    $clone = "$tree$($Pins.Clone.Folder)\"
    if (-not @($Paths | Where-Object { $_.StartsWith($clone, [StringComparison]::OrdinalIgnoreCase) }).Count) { $out.Add((Get-BrokerMessage 'python.clone-unpinned' "${clone}")) }
  }
  ,$out
}

# The NODE PROGRAM backends: each is a Node MCP server the broker runs from a tree built WITHOUT npm, entirely described
# by one entry of the profile's `BrokerNodePrograms` list. Like the Python programs, nothing named here runs inside the
# generator: the tree is unpacked from pinned bytes (`NpmClosure.ps1`). Each entry holds:
# - `Backend`, its name, and `StorePrefix`, the prefix of every stored name its secrets carry.
# - `Node`: the official Node zip by name and SHA-256, and the `node.exe` and license entries inside it, the exe pinned.
# - `Lock` and `PackageJson`: the admitted npm lock and its package file, pinned like any profile file.
# - `Inputs`: the folder, relative to the profile, holding `node\<zip>` and `tarballs\`, which every tarball's sha512
#   in the lock judges.
# - `AppFolder` and `Entry`: where the app lands in the tree and the script Node runs.
# - `Env`, fixed variables; `Secrets`, each variable the program reads mapped to its stored name; `Comments`, the comment
#   lines the conf prints before `Env`.
# The conf is generated whole from the entry and judged by equality; the tree is judged by rebuilding it from the pins.
# What keeps a Node program inside what its pins say once it runs under the service:
# - Node walks every parent `node_modules` for a module it does not find, up to `C:\node_modules`.
#   That folder is created protected by its own elevated step, and its owner and DACL are read before enabling.
# - The broker clears the environment (`broker.rs` `built_environment`) and builds it from `config::BUILT_ENV` plus the
#   conf's own `env` and `secret` lines. Those come from the entry's `Env` and `Secrets`, so the kind refuses there every
#   variable under the runtime's own prefixes, `$BrokerNodeRuntimePrefixes`: nobody reviews another
#   person's profile, so the refusal is the control.
# - A server that reads `.env` from its working directory reads the service account's profile, where the broker starts
#   every backend and which no agent writes.
# - A server that writes a log beside its package finds the install tree unwritable. A `logs` folder in a source
#   refuses, because no pin makes it, so no file a server would append to is ever installed.
$BrokerNodePrograms = @(Get-BrokerProfileValue 'BrokerNodePrograms')
$BrokerNodeProgramNames = @($BrokerNodePrograms | ForEach-Object { $_.Backend })
$BrokerNodeProgramFields = @('Backend', 'StorePrefix', 'Node', 'Lock', 'PackageJson', 'Inputs', 'AppFolder', 'Entry', 'Env', 'Secrets', 'Comments')

# The entry of one Node program backend of the profile, by its name. Throws when the profile has no such backend.
function Get-BrokerNodeProgramTable([string]$Backend) {
  $t = @($BrokerNodePrograms | Where-Object { $_.Backend -ceq $Backend })
  if ($t.Count -ne 1) { throw (Get-BrokerMessage 'node.backend-unknown' "$Backend" "$($BrokerNodeProgramNames -join ', ')") }
  $t[0]
}

# The refusals of one entry. None means the entry holds.
function Get-BrokerNodeProgramPinRefusals([Parameter(Mandatory)]$Pins) {
  $out = [Collections.Generic.List[string]]::new()
  $missing = @($BrokerNodeProgramFields | Where-Object { -not $Pins.Contains($_) })
  if ($missing.Count) { $out.Add((Get-BrokerMessage 'entry.fields-missing' "$($missing -join ', ')")); return ,$out }
  foreach ($k in $Pins.Keys) { if ($BrokerNodeProgramFields -cnotcontains $k) { $out.Add((Get-BrokerMessage 'node.field-unknown' "$k")) } }
  $b = $Pins.Backend
  if ($b -cnotmatch '^[a-z0-9][a-z0-9-]{0,63}\z') { $out.Add((Get-BrokerMessage 'entry.backend-invalid' "$b")) }
  $taken = @($BrokerProbeBackend, $BrokerProgramBackend, $BrokerParamsBackend) +
    @(if ($BrokerAmbits) { $BrokerAmbits.Keys }) + $BrokerSshAgentBackends + $BrokerApiKeyBackendNames + $BrokerPythonProgramNames
  if ($taken -ccontains $b) { $out.Add((Get-BrokerMessage 'entry.backend-taken' "$b")) }
  if (@($BrokerNodePrograms | Where-Object { $_.Backend -ceq $b }).Count -gt 1) { $out.Add((Get-BrokerMessage 'node.entry-duplicate' "$b")) }
  if ($Pins.StorePrefix -cnotmatch '^[A-Z][A-Z0-9_]*_\z') { $out.Add((Get-BrokerMessage 'entry.prefix-invalid' "$($Pins.StorePrefix)")) }
  else {
    $mine = $Pins.StorePrefix.ToUpperInvariant()
    foreach ($o in (Get-BrokerOtherStorePrefixes $b)) {
      $other = "$o".ToUpperInvariant()
      if ($mine.StartsWith($other, [StringComparison]::Ordinal) -or $other.StartsWith($mine, [StringComparison]::Ordinal)) { $out.Add((Get-BrokerMessage 'entry.prefix-overlaps' "$($Pins.StorePrefix)" "$o")) }
    }
  }
  $n = $Pins.Node
  if ($n -isnot [Collections.IDictionary]) { $out.Add((Get-BrokerMessage 'node.node-shape')) }
  else {
    foreach ($k in $n.Keys) { if (@('ZipName', 'ZipSha256', 'ExeEntry', 'ExeSha256', 'LicenseEntry') -cnotcontains $k) { $out.Add((Get-BrokerMessage 'node.node-field' "$k")) } }
    if ("$($n['ZipName'])" -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.zip\z') { $out.Add((Get-BrokerMessage 'node.zip-name' "$($n['ZipName'])")) }
    foreach ($k in 'ZipSha256', 'ExeSha256') { if ("$($n[$k])" -cnotmatch '^[0-9A-F]{64}\z') { $out.Add((Get-BrokerMessage 'node.sha-invalid' "$k")) } }
    foreach ($k in 'ExeEntry', 'LicenseEntry') { if ("$($n[$k])" -cnotmatch '^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*\z' -or "$($n[$k])" -like '*..*') { $out.Add((Get-BrokerMessage 'node.zip-entry' "$k")) } }
  }
  foreach ($r in (Get-BrokerFilePinRefusals $Pins.Lock 'Lock')) { $out.Add($r) }
  foreach ($r in (Get-BrokerFilePinRefusals $Pins.PackageJson 'PackageJson')) { $out.Add($r) }
  if ("$($Pins.Inputs)" -eq '' -or [IO.Path]::IsPathRooted("$($Pins.Inputs)")) { $out.Add((Get-BrokerMessage 'node.inputs-invalid')) }
  if ("$($Pins.AppFolder)" -cnotmatch '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\z') { $out.Add((Get-BrokerMessage 'node.app-folder' "$($Pins.AppFolder)")) }
  if ("$($Pins.Entry)" -cnotmatch '^[A-Za-z0-9@_][A-Za-z0-9@_.\\-]{0,255}\z' -or "$($Pins.Entry)" -like '*..*') { $out.Add((Get-BrokerMessage 'node.entry-path' "$($Pins.Entry)")) }
  $secretVars = @(if ($Pins.Secrets -is [Collections.IDictionary]) { $Pins.Secrets.Keys })
  if ($Pins.Env -isnot [Collections.IDictionary]) { $out.Add((Get-BrokerMessage 'node.env-not-map')) }
  else {
    foreach ($k in $Pins.Env.Keys) {
      if ($k -cnotmatch '^[A-Z_][A-Z0-9_]{0,127}\z') { $out.Add((Get-BrokerMessage 'node.env-name' "$k")) }
      if ("$($Pins.Env[$k])" -match '[\r\n]') { $out.Add((Get-BrokerMessage 'node.env-line-break' "$k")) }
      if ($secretVars -ccontains $k) { $out.Add((Get-BrokerMessage 'node.env-is-secret' "$k")) }
      foreach ($r in (Get-BrokerRuntimeVariableRefusals 'Env' $k $BrokerNodeRuntimePrefixes 'Node')) { $out.Add($r) }
    }
  }
  if ($Pins.Secrets -isnot [Collections.IDictionary] -or $Pins.Secrets.Count -eq 0) { $out.Add((Get-BrokerMessage 'secrets.not-map')) }
  else {
    foreach ($k in $Pins.Secrets.Keys) {
      $s = "$($Pins.Secrets[$k])"
      if ($k -cnotmatch '^[A-Z_][A-Z0-9_]{0,127}\z') { $out.Add((Get-BrokerMessage 'secrets.name-invalid' "$k")) }
      foreach ($r in (Get-BrokerRuntimeVariableRefusals 'Secrets' $k $BrokerNodeRuntimePrefixes 'Node')) { $out.Add($r) }
      if ($s -cnotmatch '^[A-Za-z_][A-Za-z0-9_]{0,127}\z') { $out.Add((Get-BrokerMessage 'secrets.store-invalid' "$s")) }
      elseif ($Pins.StorePrefix -is [string] -and -not $s.StartsWith($Pins.StorePrefix, [StringComparison]::Ordinal)) { $out.Add((Get-BrokerMessage 'secrets.store-prefix' "$s" "$($Pins.StorePrefix)")) }
    }
  }
  if ($Pins.Comments -isnot [Collections.IDictionary]) { $out.Add((Get-BrokerMessage 'comments.not-map')) }
  else {
    foreach ($k in $Pins.Comments.Keys) {
      if ($k -cne 'Env') { $out.Add((Get-BrokerMessage 'comments.field-invalid' "$k")) }
      foreach ($l in @($Pins.Comments[$k])) { if ($l -isnot [string] -or $l -match '[\r\n]') { $out.Add((Get-BrokerMessage 'comments.line-invalid' "$k")) } }
    }
  }
  ,$out
}

function New-BrokerNodeProgramConf([Parameter(Mandatory)]$Pins, $Roots) {
  $bad = Get-BrokerNodeProgramPinRefusals $Pins
  if ($bad.Count) { throw (Get-BrokerMessage 'entry.refused' "$($Pins.Backend)" "$($bad -join '; ')") }
  $tree = [IO.Path]::Combine($Roots.Install, 'backends', $Pins.Backend)
  $lines = @(
    "# $($Pins.Backend) - generated by the install source from its profile entry; change the entry, never this file."
    "program = $([IO.Path]::Combine($tree, 'node.exe'))"
    "arg = $([IO.Path]::Combine($tree, $Pins.AppFolder, $Pins.Entry))"
  )
  if ($Pins.Env.Count) { foreach ($l in @($Pins.Comments['Env'] | Where-Object { $null -ne $_ })) { $lines += "# $l" } }
  foreach ($k in $Pins.Env.Keys) { $lines += "env = $k=$($Pins.Env[$k])" }
  # A variable read under its own stored name takes the broker's short form.
  foreach ($k in $Pins.Secrets.Keys) { $lines += $(if ($Pins.Secrets[$k] -ceq $k) { "secret = $k" } else { "secret = $k from $($Pins.Secrets[$k])" }) }
  ($lines + '') -join "`n"
}

# Judges a Node program backend's `.conf` against its entry: it must be exactly the generated one. Returns the refusals.
function Get-BrokerNodeProgramConfRefusals([string]$Rel, [string]$Text, [Parameter(Mandatory)]$Pins, $Roots) {
  $out = [Collections.Generic.List[string]]::new()
  try { $want = New-BrokerNodeProgramConf $Pins $Roots } catch { $out.Add("${Rel}: $($_.Exception.Message)"); return ,$out }
  if ($Text -cne $want) {
    $got = @($Text -split "`n"); $exp = @($want -split "`n")
    $i = 0; while ($i -lt [Math]::Min($got.Count, $exp.Count) -and $got[$i] -ceq $exp[$i]) { $i++ }
    $out.Add((Get-BrokerMessage 'conf.differs' "${Rel}" "$($i + 1)" "$(if ($i -lt $exp.Count) { $exp[$i] })"))
  }
  ,$out
}

# Writes a Node program's tree under $Tree (a folder that must not exist): `node.exe` and Node's license from the pinned
# zip, and the app closure from the pinned lock and the tarballs in the entry's inputs folder. Every pinned input is read
# once and the tree is written from those bytes. Returns the number of packages.
function New-BrokerNodeProgramTree([Parameter(Mandatory)]$Pins, [string]$Tree) {
  $bad = Get-BrokerNodeProgramPinRefusals $Pins
  if ($bad.Count) { throw (Get-BrokerMessage 'entry.refused' "$($Pins.Backend)" "$($bad -join '; ')") }
  if (Test-Path -LiteralPath $Tree) { throw (Get-BrokerMessage 'path.exists' "$Tree") }
  $inputs = Resolve-BrokerProfileFile $Pins.Inputs
  $zip = Read-PinnedBytes ([IO.Path]::Combine($inputs, 'node', $Pins.Node.ZipName)) $Pins.Node.ZipSha256
  $exe = Get-BrokerNodeZipEntry $zip $Pins.Node.ExeEntry
  $exeGot = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($exe))
  if ($exeGot -ne $Pins.Node.ExeSha256) { throw (Get-BrokerMessage 'node.exe-pin' "$exeGot" "$($Pins.Node.ExeSha256)") }
  $license = Get-BrokerNodeZipEntry $zip $Pins.Node.LicenseEntry
  $lock = Read-BrokerProfileFile $Pins.Lock
  $pkg = Read-BrokerProfileFile $Pins.PackageJson
  [void][IO.Directory]::CreateDirectory($Tree)
  [IO.File]::WriteAllBytes((Join-Path $Tree 'node.exe'), $exe)
  [IO.File]::WriteAllBytes((Join-Path $Tree 'node-LICENSE'), $license)
  New-NpmClosure (Join-Path $Tree $Pins.AppFolder) $pkg $lock ([IO.Path]::Combine($inputs, 'tarballs'))
}

# Judges the tree a manifest pins for a Node program against the tree its pins make: New-BrokerNodeProgramTree rebuilds
# it into a scratch folder, and the manifest must name exactly those files at exactly their digests, and nothing else
# (no `logs`, no `.bin`). Returns the refusals.
function Get-BrokerNodeProgramTreeRefusals([Parameter(Mandatory)]$Pins, [hashtable]$Manifested) {
  $out = [Collections.Generic.List[string]]::new()
  $prefix = "backends\$($Pins.Backend)\"
  $scratch = [IO.Path]::Combine([IO.Path]::GetTempPath(), "broker-node-check-$PID-$([Guid]::NewGuid().ToString('N').Substring(0, 8))")
  try {
    try { [void](New-BrokerNodeProgramTree $Pins $scratch) } catch { $out.Add((Get-BrokerMessage 'node.tree-rebuild' "$($Pins.Backend)" "$($_.Exception.Message)")); return ,$out }
    $want = @{}
    foreach ($f in (Get-ChildItem -LiteralPath $scratch -Recurse -Force -File)) {
      $rel = $prefix + $f.FullName.Substring($scratch.Length + 1)
      $want[$rel.ToLowerInvariant()] = @($rel, [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes($f.FullName))))
    }
    $have = @{}
    foreach ($rel in $Manifested.Keys) { if ($rel.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { $have[$rel.ToLowerInvariant()] = @($rel, $Manifested[$rel]) } }
    foreach ($k in $have.Keys) {
      if (-not $want.ContainsKey($k)) { $out.Add((Get-BrokerMessage 'node.file-unmade' "$($have[$k][0])")) }
      elseif ($have[$k][1] -ne $want[$k][1]) { $out.Add((Get-BrokerMessage 'node.manifest-mismatch' "$($have[$k][0])" "$($have[$k][1])" "$($want[$k][1])")) }
    }
    foreach ($k in $want.Keys) { if (-not $have.ContainsKey($k)) { $out.Add((Get-BrokerMessage 'node.manifest-missing' "$($want[$k][0])")) } }
  } finally {
    if (Test-Path -LiteralPath $scratch) { Remove-Item -LiteralPath $scratch -Recurse -Force }
  }
  ,$out
}

# The HAND-OUT confs: a `kind = handout` conf names one stored value the broker hands out through `handout.exe`, either
# to ONE program the client starts, in one variable of that program's environment, or to ONE Windows service, on the
# client's standard output. No program, no folder and no parameter file. Each entry of the profile's `BrokerHandouts`
# list holds:
# - `Backend`, the conf's name, which is also the name the client asks for.
# - `SecretStore`, the stored name of the value. It may never be a value a backend runs on: a store that starts with any
#   other backend's stored-name prefix, in any letter case, refuses here, as the service refuses it at its start
#   (`config::load`). So the refusal comes before an install rather than after it.
# - EITHER `Env`, the one variable the started program receives the value in, OR `Service`, the Windows service whose
#   virtual account `NT SERVICE\<Service>` alone may ask (`config::is_service_name`: lowercase letters, digits and
#   dashes, starting with a letter, at most 64). Never both.
# - `ArmCeilingMinutes`: `$null` for a value handed out whenever the client asks, or the longest window `broker arm
#   --handout` may open. A window may not outlast a backend's own: the generator writes no `broker.conf`, so every
#   install it builds for runs the broker's default ceiling, `$BrokerHandoutMaxCeiling`. A `Service` entry takes
#   `$null`: a service restarts unattended, and a window an operator must open would stop it.
# The conf is generated whole from the entry and judged by equality.
$BrokerHandouts = @(Get-BrokerProfileValue 'BrokerHandouts')
$BrokerHandoutNames = @($BrokerHandouts | ForEach-Object { $_.Backend })
$BrokerHandoutFields = @('Backend', 'SecretStore', 'Env', 'Service', 'ArmCeilingMinutes')
$BrokerHandoutRequired = @('Backend', 'SecretStore', 'ArmCeilingMinutes')
# `arm::DEFAULT_CEILING_MINUTES`, the ceiling an install whose `broker.conf` names none runs.
$BrokerHandoutMaxCeiling = 120
# `config::BUILT_ENV`: the variables the broker builds for every program it starts, which no conf may set.
$BrokerBuiltEnv = @('SYSTEMROOT', 'WINDIR', 'SYSTEMDRIVE', 'PATH', 'USERPROFILE', 'HOME', 'APPDATA', 'LOCALAPPDATA', 'TEMP', 'TMP', 'TMPDIR')

# The entry of one hand-out of the profile, by its name. Throws when the profile has no such hand-out.
function Get-BrokerHandoutTable([string]$Backend) {
  $t = @($BrokerHandouts | Where-Object { $_.Backend -ceq $Backend })
  if ($t.Count -ne 1) { throw (Get-BrokerMessage 'handout.backend-unknown' "$Backend" "$($BrokerHandoutNames -join ', ')") }
  $t[0]
}

# The refusals of one entry. None means the entry holds.
function Get-BrokerHandoutPinRefusals([Parameter(Mandatory)]$Pins) {
  $out = [Collections.Generic.List[string]]::new()
  if ($Pins -isnot [Collections.IDictionary]) { $out.Add((Get-BrokerMessage 'handout.entry-not-map')); return ,$out }
  $missing = @($BrokerHandoutRequired | Where-Object { -not $Pins.Contains($_) })
  if ($missing.Count) { $out.Add((Get-BrokerMessage 'entry.fields-missing' "$($missing -join ', ')")); return ,$out }
  foreach ($k in $Pins.Keys) { if ($BrokerHandoutFields -cnotcontains $k) { $out.Add((Get-BrokerMessage 'handout.field-unknown' "$k")) } }
  $b = $Pins.Backend
  if ("$b" -cnotmatch '^[a-z0-9][a-z0-9-]{0,63}\z') { $out.Add((Get-BrokerMessage 'handout.name-invalid' "$b")) }
  $taken = @($BrokerProbeBackend, $BrokerProgramBackend, $BrokerParamsBackend) + @(if ($BrokerAmbits) { $BrokerAmbits.Keys }) +
    $BrokerSshAgentBackends + $BrokerApiKeyBackendNames + $BrokerPythonProgramNames + $BrokerNodeProgramNames
  if ($taken -ccontains $b) { $out.Add((Get-BrokerMessage 'handout.name-taken' "$b")) }
  if (@($BrokerHandouts | Where-Object { $_.Backend -ceq $b }).Count -gt 1) { $out.Add((Get-BrokerMessage 'handout.duplicate' "$b")) }
  $s = "$($Pins.SecretStore)"
  # The broker's own shape for a stored name (`is_env_name`).
  if ($s -cnotmatch '^[A-Za-z_][A-Za-z0-9_]{0,127}\z') { $out.Add((Get-BrokerMessage 'handout.store-invalid' "$s")) }
  else {
    # No backend's secret or seed. Every stored name of a backend carries its prefix, so a store under
    # any prefix of the profile is refused, compared in upper case because the store is case-insensitive.
    $upper = $s.ToUpperInvariant()
    foreach ($p in (Get-BrokerOtherStorePrefixes '')) {
      if ($upper.StartsWith("$p".ToUpperInvariant(), [StringComparison]::Ordinal)) { $out.Add((Get-BrokerMessage 'handout.store-foreign' "$s" "$p")) }
    }
    # One conf per stored value: the broker hands a value out only when ONE hand-out names it.
    $same = @($BrokerHandouts | Where-Object { "$($_.SecretStore)".ToUpperInvariant() -ceq $upper })
    if ($same.Count -gt 1) { $out.Add((Get-BrokerMessage 'handout.store-shared' "$s")) }
  }
  $c = $Pins.ArmCeilingMinutes
  if ($Pins.Contains('Env') -eq $Pins.Contains('Service')) { $out.Add((Get-BrokerMessage 'handout.receiver')) }
  elseif ($Pins.Contains('Env')) {
    $e = "$($Pins.Env)"
    if ($e -cnotmatch '^[A-Za-z_][A-Za-z0-9_]{0,127}\z') { $out.Add((Get-BrokerMessage 'handout.env-invalid' "$e")) }
    elseif ($BrokerBuiltEnv -contains $e.ToUpperInvariant()) { $out.Add((Get-BrokerMessage 'handout.env-reserved' "$e")) }
  } else {
    $v = "$($Pins.Service)"
    if ($v -cnotmatch '^[a-z][a-z0-9-]{0,63}\z') { $out.Add((Get-BrokerMessage 'handout.service-invalid' "$v")) }
    if ($null -ne $c) { $out.Add((Get-BrokerMessage 'handout.service-window' "$v")) }
  }
  if ($null -ne $c) {
    if (-not ($c -is [int] -or $c -is [long]) -or $c -lt 1 -or $c -gt $BrokerHandoutMaxCeiling) {
      $out.Add((Get-BrokerMessage 'handout.ceiling' "$c" "$BrokerHandoutMaxCeiling"))
    }
  }
  ,$out
}

function New-BrokerHandoutConf([Parameter(Mandatory)]$Pins) {
  $bad = Get-BrokerHandoutPinRefusals $Pins
  if ($bad.Count) { throw (Get-BrokerMessage 'handout.refused' "$($Pins.Backend)" "$($bad -join '; ')") }
  $lines = @(
    "# $($Pins.Backend) - generated by the install source from its profile entry; change the entry, never this file."
    'kind = handout'
    "secret = $($Pins.SecretStore)"
    $(if ($Pins.Contains('Service')) { "service = $($Pins.Service)" } else { "env = $($Pins.Env)" })
  )
  if ($null -ne $Pins.ArmCeilingMinutes) { $lines += 'armed = yes'; $lines += "arm-ceiling-minutes = $($Pins.ArmCeilingMinutes)" }
  ($lines + '') -join "`n"
}

# Judges a hand-out's `.conf` against its entry: it must be exactly the generated one. Returns the refusals.
function Get-BrokerHandoutConfRefusals([string]$Rel, [string]$Text, [Parameter(Mandatory)]$Pins) {
  $out = [Collections.Generic.List[string]]::new()
  try { $want = New-BrokerHandoutConf $Pins } catch { $out.Add("${Rel}: $($_.Exception.Message)"); return ,$out }
  if ($Text -cne $want) {
    $got = @($Text -split "`n"); $exp = @($want -split "`n")
    $i = 0; while ($i -lt [Math]::Min($got.Count, $exp.Count) -and $got[$i] -ceq $exp[$i]) { $i++ }
    $out.Add((Get-BrokerMessage 'conf.differs' "${Rel}" "$($i + 1)" "$(if ($i -lt $exp.Count) { $exp[$i] })"))
  }
  ,$out
}

# One entry of the pinned Node zip, from the zip's own bytes (checked against their pin by the caller).
function Get-BrokerNodeZipEntry([byte[]]$Zip, [string]$Entry) {
  $ms = [IO.MemoryStream]::new($Zip)
  $z = [IO.Compression.ZipArchive]::new($ms, [IO.Compression.ZipArchiveMode]::Read)
  try {
    $e = $z.GetEntry($Entry)
    if ($null -eq $e) { throw (Get-BrokerMessage 'node.zip-missing-entry' "$Entry") }
    $s = $e.Open(); $buf = [IO.MemoryStream]::new()
    try { $s.CopyTo($buf) } finally { $s.Dispose() }
    ,$buf.ToArray()
  } finally { $z.Dispose(); $ms.Dispose() }
}

# The broker's line grammar (`config.rs` `lines`): trimmed, empty and `#` lines skipped, split on the FIRST `=`.
function Get-BrokerConfPairs([string]$Text) {
  $n = 0
  foreach ($raw in ($Text -split "`r?`n")) {
    $n++
    $line = $raw.Trim()
    if ($line -eq '' -or $line.StartsWith('#')) { continue }
    $i = $line.IndexOf('=')
    if ($i -le 0 -or $line.Substring(0, $i).Trim() -eq '') { [pscustomobject]@{ Line = $n; Key = $null; Value = $line }; continue }
    [pscustomobject]@{ Line = $n; Key = $line.Substring(0, $i).Trim(); Value = $line.Substring($i + 1).Trim() }
  }
}

function Test-SamePath([string]$A, [string]$B) { [string]::Equals($A, $B, [StringComparison]::OrdinalIgnoreCase) }

# Judges the manifest-pinned files of a source: $Files maps 'backends\<name>.conf' / '.json' to their bytes, and
# $ManifestPaths is every path the manifest names (the program trees are judged by name only).
# Returns the refusals; none means the source holds the ambit wall.
#
# $Copied names the files that Test-BrokerInstallSource has ALREADY found byte-equal to the installed tree.
# Their content is not judged again here: they were judged by the library of their own day when they were
# installed, and today's library describes what a NEW generation must look like, not what serves. Their presence still
# counts for every structural rule below. Pass nothing and every file is judged against the library.
#
# $Packaged names the backends that ship as optional packages beside this source: each may be absent from it, because
# the generator judged the core and every package together before it moved them out.
function Get-BrokerAmbitRefusals([hashtable]$Files, $Roots, [string[]]$ManifestPaths = @(), [string[]]$Copied = @(), [string[]]$Packaged = @()) {
  $out = [Collections.Generic.List[string]]::new()
  $copy = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
  foreach ($c in $Copied) { [void]$copy.Add($c) }
  $confs = @{}; $jsons = @{}
  foreach ($rel in $Files.Keys) {
    if ($rel -match '^backends\\([^\\]+)\.conf$') { $confs[$Matches[1]] = $rel }
    elseif ($rel -match '^backends\\([^\\]+)\.json$') { $jsons[$Matches[1]] = $rel }
  }
  # `config::load`'s rule, which the install's manifest check lacks: every folder and .json under backends\ has its .conf.
  $companions = @($jsons.Keys) + @($ManifestPaths | ForEach-Object { if ($_ -match '^backends\\([^\\]+)\\') { $Matches[1] } }) | Sort-Object -Unique
  foreach ($c in $companions) { if (-not $confs.ContainsKey($c)) { $out.Add((Get-BrokerMessage 'source.tree-without-conf' "${c}" "$c")) } }
  foreach ($b in $confs.Keys) {
    if ($b -ceq $BrokerProbeBackend -or $BrokerSshAgentBackends -ccontains $b -or $BrokerApiKeyBackendNames -ccontains $b -or $BrokerPythonProgramNames -ccontains $b -or $BrokerNodeProgramNames -ccontains $b -or $BrokerHandoutNames -ccontains $b) { continue }
    if (-not $BrokerAmbits.Contains($b)) { $out.Add((Get-BrokerMessage 'source.conf-not-in-table' "$b")) }
  }
  foreach ($b in $BrokerAmbits.Keys) { if (-not $confs.ContainsKey($b) -and $Packaged -cnotcontains $b) { $out.Add((Get-BrokerMessage 'source.conf-missing' "$b")) } }
  # Each ssh-agent backend is optional like a Python program: the service stops when one of its imported seeds is missing, so it
  # goes in with the elevated seed import (a generated key needs none). Present, its conf is the one generated from its own table,
  # and it has no parameter file and no folder.
  foreach ($pins in $BrokerSshAgents) {
    $sb = $pins.Backend
    if (-not $confs.ContainsKey($sb)) { continue }
    $rel = $confs[$sb]
    if (-not $copy.Contains($rel)) {
      try { $gtext = ConvertFrom-StrictUtf8 $Files[$rel] $rel; foreach ($r in (Get-BrokerSshAgentConfRefusals $rel $gtext $pins)) { $out.Add($r) } }
      catch { $out.Add($_.Exception.Message) }
    }
    if ($jsons.ContainsKey($sb)) { $out.Add((Get-BrokerMessage 'source.ssh-params' "$sb")) }
    $tree = "backends\$sb\"
    if (@($ManifestPaths | Where-Object { $_.StartsWith($tree, [StringComparison]::OrdinalIgnoreCase) }).Count) {
      $out.Add((Get-BrokerMessage 'source.ssh-folder' "${tree}"))
    }
  }
  # Each one-key backend is optional too: the service stops when its key is missing from the store, so it
  # goes in with its key's hand-in. Present, its conf is the one generated from its own entry, and it has no parameter
  # file; its tree is judged against the program pin by Test-BrokerInstallSource.
  foreach ($pins in $BrokerApiKeyBackends) {
    $kb = $pins.Backend
    if (-not $confs.ContainsKey($kb)) { continue }
    $rel = $confs[$kb]
    if (-not $copy.Contains($rel)) {
      try { $ktext = ConvertFrom-StrictUtf8 $Files[$rel] $rel; foreach ($r in (Get-BrokerApiKeyConfRefusals $rel $ktext $pins $Roots)) { $out.Add($r) } }
      catch { $out.Add($_.Exception.Message) }
    }
    if ($jsons.ContainsKey($kb)) { $out.Add((Get-BrokerMessage 'source.apikey-params' "$kb")) }
  }
  # Each Python program backend is optional the same way: the service stops when one of its secrets is missing from the
  # store. Present, its conf is the one generated from its own entry, and it has no parameter file; its tree is judged
  # against the entry's pins by Test-BrokerInstallSource.
  foreach ($pins in $BrokerPythonPrograms) {
    $pb = $pins.Backend
    if (-not $confs.ContainsKey($pb)) { continue }
    $rel = $confs[$pb]
    if (-not $copy.Contains($rel)) {
      try { $ptext = ConvertFrom-StrictUtf8 $Files[$rel] $rel; foreach ($r in (Get-BrokerPythonProgramConfRefusals $rel $ptext $pins $Roots)) { $out.Add($r) } }
      catch { $out.Add($_.Exception.Message) }
    }
    if ($jsons.ContainsKey($pb)) { $out.Add((Get-BrokerMessage 'source.python-params' "$pb")) }
  }
  # Each Node program backend the same way; its tree is rebuilt from its pins by Test-BrokerInstallSource.
  foreach ($pins in $BrokerNodePrograms) {
    $nb = $pins.Backend
    if (-not $confs.ContainsKey($nb)) { continue }
    $rel = $confs[$nb]
    if (-not $copy.Contains($rel)) {
      try { $ntext = ConvertFrom-StrictUtf8 $Files[$rel] $rel; foreach ($r in (Get-BrokerNodeProgramConfRefusals $rel $ntext $pins $Roots)) { $out.Add($r) } }
      catch { $out.Add($_.Exception.Message) }
    }
    if ($jsons.ContainsKey($nb)) { $out.Add((Get-BrokerMessage 'source.node-params' "$nb")) }
  }
  # Each hand-out is optional the same way: the service stops when its value is missing from the store. Present, its conf
  # is the one generated from its own entry, and it has no parameter file and no folder.
  foreach ($pins in $BrokerHandouts) {
    $hb = $pins.Backend
    if (-not $confs.ContainsKey($hb)) { continue }
    $rel = $confs[$hb]
    if (-not $copy.Contains($rel)) {
      try { $htext = ConvertFrom-StrictUtf8 $Files[$rel] $rel; foreach ($r in (Get-BrokerHandoutConfRefusals $rel $htext $pins)) { $out.Add($r) } }
      catch { $out.Add($_.Exception.Message) }
    }
    if ($jsons.ContainsKey($hb)) { $out.Add((Get-BrokerMessage 'source.handout-params' "$hb")) }
    $tree = "backends\$hb\"
    if (@($ManifestPaths | Where-Object { $_.StartsWith($tree, [StringComparison]::OrdinalIgnoreCase) }).Count) {
      $out.Add((Get-BrokerMessage 'source.handout-folder' "${tree}"))
    }
  }
  # The probe, when present: its conf judged here, its tree pinned by Test-BrokerInstallSource. That the rest of the
  # source is exactly the install is `backend add`'s own check (`others_match_installed`), not this one's.
  if ($confs.ContainsKey($BrokerProbeBackend)) {
    $rel = $confs[$BrokerProbeBackend]
    if (-not $copy.Contains($rel)) {
      try { $ptext = ConvertFrom-StrictUtf8 $Files[$rel] $rel; foreach ($r in (Get-BrokerProbeConfRefusals $rel $ptext $Roots)) { $out.Add($r) } }
      catch { $out.Add($_.Exception.Message) }
    }
    if ($jsons.ContainsKey($BrokerProbeBackend)) { $out.Add((Get-BrokerMessage 'source.probe-params' "$BrokerProbeBackend")) }
  }

  $ctxOwner = @{}
  foreach ($b in $BrokerAmbits.Keys) { $ctxOwner[$BrokerAmbits[$b].Context] = $b }

  $namedJson = @{}
  foreach ($b in @($confs.Keys | Where-Object { $BrokerAmbits.Contains($_) })) {
    $rel = $confs[$b]; $a = $BrokerAmbits[$b]
    if ($copy.Contains($rel)) { continue }
    try { $text = ConvertFrom-StrictUtf8 $Files[$rel] $rel } catch { $out.Add($_.Exception.Message); continue }
    $args_ = [Collections.Generic.List[string]]::new()
    $secrets = 0
    foreach ($p in (Get-BrokerConfPairs $text)) {
      $where = "${rel}:$($p.Line)"
      if ($null -eq $p.Key) { $out.Add((Get-BrokerMessage 'conf.not-key-value' "${where}")); continue }
      # Case-sensitive like the broker's `match k`: PowerShell's -eq/-ne ignore case and would let `Secret` slip by.
      if ($p.Key -cne 'secret' -and $p.Key -ieq 'secret') { $out.Add((Get-BrokerMessage 'conf.secret-case' "${where}" "$($p.Key)")); continue }
      if ($p.Key -cne 'arg' -and $p.Key -ieq 'arg') { $out.Add((Get-BrokerMessage 'conf.arg-case' "${where}" "$($p.Key)")); continue }
      if ($p.Key -ceq 'arg') { $args_.Add($p.Value); continue }
      if ($p.Key -cne 'secret') { continue }
      $secrets++
      $w = [Collections.Generic.List[string]]@($p.Value -split '\s+' | Where-Object { $_ -ne '' })
      # A trailing `public` (the broker's own spelling, case-sensitive) marks a value its protocol publishes; the
      # broker itself refuses it on a name not ending in _CLIENT_ID and on a value without a client ID's shape.
      if ($w.Count -in 2, 4 -and $w[$w.Count - 1] -ceq 'public') { $w.RemoveAt($w.Count - 1) }
      if ($w.Count -eq 1) { $store = $w[0] }
      elseif ($w.Count -eq 3 -and $w[1] -ceq 'from') { $store = $w[2] }
      else { $out.Add((Get-BrokerMessage 'conf.secret-shape' "${where}")); continue }
      $ownPrefix = $store.StartsWith($a.Prefix, [StringComparison]::OrdinalIgnoreCase)
      if (-not $ownPrefix) { $out.Add((Get-BrokerMessage 'conf.secret-prefix' "${where}" "$store" "$($a.Prefix)")) }
    }
    if ($secrets -eq 0) { $out.Add((Get-BrokerMessage 'conf.no-secret' "${rel}")) }
    $ci = @(for ($i = 0; $i -lt $args_.Count; $i++) { if ($args_[$i] -ceq '--context') { $i } })
    if (@($args_ | Where-Object { $_ -like '--context=*' }).Count) { $out.Add((Get-BrokerMessage 'conf.context-equals' "${rel}")) }
    if ($ci.Count -ne 1 -or $ci[0] + 1 -ge $args_.Count) { $out.Add((Get-BrokerMessage 'conf.context-count' "${rel}" "$($ci.Count)")) }
    elseif ($args_[$ci[0] + 1] -cne $a.Context) { $out.Add((Get-BrokerMessage 'conf.context-wrong' "${rel}" "$($args_[$ci[0] + 1])" "$($a.Context)")) }
    $bi = @(for ($i = 0; $i -lt $args_.Count; $i++) { if ($args_[$i] -ceq '--broker-config') { $i } })
    if ($bi.Count -ne 1 -or $bi[0] + 1 -ge $args_.Count) { $out.Add((Get-BrokerMessage 'conf.broker-config-count' "${rel}" "$($bi.Count)")); continue }
    $cfg = $args_[$bi[0] + 1]
    $jb = $null
    foreach ($k in $jsons.Keys) { if (Test-SamePath $cfg ([IO.Path]::Combine($Roots.Install, 'backends', "$k.json"))) { $jb = $k } }
    if (-not $jb) { $out.Add((Get-BrokerMessage 'conf.params-missing' "${rel}" "$cfg")); continue }
    if (-not $namedJson.ContainsKey($jb)) { $namedJson[$jb] = [Collections.Generic.List[string]]::new() }
    $namedJson[$jb].Add($a.Context)
  }

  foreach ($k in $jsons.Keys) {
    $rel = $jsons[$k]
    if ($copy.Contains($rel)) { continue }
    try { $doc = (ConvertFrom-StrictUtf8 $Files[$rel] $rel) | ConvertFrom-Json -AsHashtable } catch { $out.Add("${rel}: $($_.Exception.Message)"); continue }
    $ctxs = $doc['contexts']
    if ($ctxs -isnot [Collections.IDictionary]) { $out.Add((Get-BrokerMessage 'params.no-contexts' "${rel}")); continue }
    $ports = @{}
    foreach ($c in $ctxs.Keys) {
      $owner = $ctxOwner[$c]
      if (-not $owner) { $out.Add((Get-BrokerMessage 'params.context-unknown' "${rel}" "$c")); continue }
      $att = [string]$ctxs[$c]['attachments']
      if (-not (Test-SamePath $att (Get-BrokerDataDir $owner $Roots))) { $out.Add((Get-BrokerMessage 'params.attachments-foreign' "${rel}" "$c" "$att" "$owner")) }
      $port = [string]$ctxs[$c]['port']
      if ($ports.ContainsKey($port)) { $out.Add((Get-BrokerMessage 'params.port-shared' "${rel}" "$c" "$($ports[$port])" "$port")) } else { $ports[$port] = $c }
    }
    foreach ($c in @($namedJson[$k] | Where-Object { $_ })) { if (-not $ctxs.Contains($c)) { $out.Add((Get-BrokerMessage 'params.context-undeclared' "${rel}" "$c")) } }
  }
  ,$out
}

# The broker's OWN load over the source, unelevated: `broker --check-config` reads the configuration of the install
# root it runs from (`config::load`: the backends\ shape, every .conf, the isolated-Python check on disk). A scratch
# root under temp gets broker.exe, a broker.conf naming this user, the source's .conf files with the install root
# rewritten to the scratch root (byte-for-byte otherwise), its .json files as they are, and the program tree copied.
# What it cannot reach: the install's ACL steps, the service and the rules-file check, which need elevation.
# -Exclude leaves out the named backends (their .conf, .json and folder), so a source can be loaded without its probe.
function Invoke-BrokerLoadPreflight([string]$Source, [string]$BrokerExe, $Roots = (Get-BrokerRoots), [string[]]$Exclude = @()) {
  $p = [IO.Path]::Combine([IO.Path]::GetTempPath(), "broker-load-preflight-$PID-$([Guid]::NewGuid().ToString('N').Substring(0, 8))")
  if (Test-Path -LiteralPath $p) { throw (Get-BrokerMessage 'path.exists' "$p") }
  [void][IO.Directory]::CreateDirectory((Join-Path $p 'backends'))
  try {
    Copy-Item -LiteralPath $BrokerExe -Destination (Join-Path $p 'broker.exe')
    $utf8 = New-Object Text.UTF8Encoding($false)
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    [IO.File]::WriteAllText((Join-Path $p 'broker.conf'), "client-sid = $sid`n", $utf8)
    foreach ($f in (Get-ChildItem -LiteralPath (Join-Path $Source 'backends') -File)) {
      if ($f.BaseName -in $Exclude) { continue }
      $dest = Join-Path $p "backends\$($f.Name)"
      if ($f.Extension -eq '.conf') {
        $text = ConvertFrom-StrictUtf8 ([IO.File]::ReadAllBytes($f.FullName)) $f.Name
        # A backend the service answers itself (`kind = ...`, the ssh-agent) names no path, so it is loaded as it is.
        $served = @(Get-BrokerConfPairs $text | Where-Object { $_.Key -ceq 'kind' }).Count -gt 0
        if ($served) { Copy-Item -LiteralPath $f.FullName -Destination $dest; continue }
        if (-not $text.Contains($Roots.Install)) { throw (Get-BrokerMessage 'load.root-mismatch' "$($f.Name)" "$($Roots.Install)") }
        [IO.File]::WriteAllText($dest, $text.Replace($Roots.Install, $p), $utf8)
      } else { Copy-Item -LiteralPath $f.FullName -Destination $dest }
    }
    foreach ($d in (Get-ChildItem -LiteralPath (Join-Path $Source 'backends') -Directory)) {
      if ($d.Name -in $Exclude) { continue }
      $rc = & (Join-Path ([Environment]::SystemDirectory) 'robocopy.exe') $d.FullName (Join-Path $p "backends\$($d.Name)") /E /COPY:D /R:0 /W:0 /NJH /NJS /NDL /NFL /NP
      if ($LASTEXITCODE -ge 8) { throw (Get-BrokerMessage 'load.robocopy' "$($d.Name)" "$LASTEXITCODE") }
    }
    $out = & (Join-Path $p 'broker.exe') --check-config 2>&1 | ForEach-Object { "$_" }
    [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = @($out); Root = $p }
  } finally {
    Remove-Item -LiteralPath $p -Recurse -Force
  }
}

# The broker's own load over a source, JUDGED. Without a probe the load must pass. With one, it must refuse for the
# probe's reason only - exit 2 and one line naming the probe's conf with the virtual-environment refusal - AND the same
# source without the probe must load: a probe that fails for another reason, or a source whose other backends no longer
# load, refuses here instead of rolling an enable back for a reason nobody intended. Returns Ok and the lines to report.
function Test-BrokerSourceLoad([string]$Source, [string]$BrokerExe, $Roots = (Get-BrokerRoots)) {
  $lines = [Collections.Generic.List[string]]::new()
  $pf = Invoke-BrokerLoadPreflight $Source $BrokerExe $Roots
  $lines.Add((Get-BrokerMessage 'load.result' "$($pf.ExitCode)"))
  foreach ($l in $pf.Output) { $lines.Add("  $l") }
  if (-not (Test-Path -LiteralPath (Join-Path $Source "backends\$BrokerProbeBackend.conf"))) {
    return [pscustomobject]@{ Ok = ($pf.ExitCode -eq 0); Lines = $lines }
  }
  $b = [regex]::Escape($BrokerProbeBackend)
  $pattern = '^' + [regex]::Escape($BrokerName) + ": .*\\backends\\$b\.conf: .*\\backends\\$b\\python\.exe belongs to a virtual environment"
  $expected = $pf.ExitCode -eq 2 -and $pf.Output.Count -eq 1 -and $pf.Output[0] -match $pattern
  $lines.Add($(if ($expected) { (Get-BrokerMessage 'load.probe-expected') }
    else { (Get-BrokerMessage 'load.probe-unexpected') }))
  $base = Invoke-BrokerLoadPreflight $Source $BrokerExe $Roots -Exclude $BrokerProbeBackend
  $lines.Add((Get-BrokerMessage 'load.result-without-probe' "$($base.ExitCode)"))
  foreach ($l in $base.Output) { $lines.Add("  $l") }
  [pscustomobject]@{ Ok = ($expected -and $base.ExitCode -eq 0); Lines = $lines }
}

# The signed manifest of a source, split in two pin sets (relative path -> SHA-256): `Backends`, its `backends\` lines,
# and `Root`, every other line (the files at the source's root, such as relay.exe). `SHA256SUMS` is read ONCE and must
# hash to the digest the signer approved, so both sets come from the same signed bytes; reading the folder a second time
# could meet a different manifest, since the folder is agent-writable.
function Read-BrokerSourceManifestPins([string]$Base, [string]$Sha256) {
  $manifestPath = Join-Path $Base 'SHA256SUMS'
  if (-not [IO.File]::Exists($manifestPath)) { throw (Get-BrokerMessage 'base.no-manifest' "$Base") }
  $mbytes = [IO.File]::ReadAllBytes($manifestPath)
  $msha = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($mbytes))
  if ($msha -ne $Sha256.ToUpperInvariant()) { throw (Get-BrokerMessage 'base.manifest-digest' "$msha" "$($Sha256.ToUpperInvariant())") }
  $pins = @{}; $root = @{}
  foreach ($line in ((ConvertFrom-StrictUtf8 $mbytes 'SHA256SUMS') -split "`r?`n")) {
    if ($line.Trim() -eq '') { continue }
    if ($line.IndexOf('  ') -ne 64) { throw (Get-BrokerMessage 'base.manifest-line' "$line") }
    $rel = $line.Substring(66).TrimEnd().Replace('/', '\')
    if ($rel -like 'backends\*') { $pins[$rel] = $line.Substring(0, 64).ToUpperInvariant() }
    else { $root[$rel] = $line.Substring(0, 64).ToUpperInvariant() }
  }
  if ($pins.Count -eq 0) { throw (Get-BrokerMessage 'base.no-backends') }
  [pscustomobject]@{ Backends = $pins; Root = $root }
}

# The pins of a previous source that a new one is built on (`-FromSource`): the `backends\` half of its signed manifest.
# The folder itself is never trusted: it is agent-writable, so the COPY is what gets judged against these pins
# (Get-BrokerCopyBaseRefusals).
function Read-BrokerSourceBasePins([string]$Base, [string]$Sha256) {
  (Read-BrokerSourceManifestPins $Base $Sha256).Backends
}

# Judges a COPIED `backends\` tree against a base's pins: the same set of files, no more and no fewer, each at its pin,
# and no reparse point anywhere. A file the new backend adds is written after this judgement, so it never reaches it.
function Get-BrokerCopyBaseRefusals([string]$Source, [hashtable]$Pins) {
  $refusals = [Collections.Generic.List[string]]::new()
  $root = Join-Path $Source 'backends'
  $seen = @{}
  foreach ($item in (Get-ChildItem -LiteralPath $root -Recurse -Force)) {
    $rel = 'backends\' + $item.FullName.Substring($root.Length).TrimStart('\')
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { $refusals.Add((Get-BrokerMessage 'copy.link' "${rel}")); continue }
    if ($item.PSIsContainer) { continue }
    # A PowerShell hashtable compares keys without regard to case, as the broker compares paths; a lookup per file
    # keeps the judgement linear on a tree of thousands of files.
    if (-not $Pins.ContainsKey($rel)) { $refusals.Add((Get-BrokerMessage 'copy.unpinned' "${rel}")); continue }
    $seen[$rel] = $true
    $got = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes($item.FullName)))
    if ($got -ne $Pins[$rel]) { $refusals.Add((Get-BrokerMessage 'copy.differs' "${rel}" "$got" "$($Pins[$rel])")) }
  }
  foreach ($k in $Pins.Keys) { if (-not $seen.ContainsKey($k)) { $refusals.Add((Get-BrokerMessage 'copy.missing' "${k}")) } }
  $refusals.ToArray()
}

# The files under `<Root>\backends\`, relative path -> SHA-256, read without following links: a reparse point is a
# refusal, never a file to hash. Used on the install tree, where `backend add` reads the serving backends.
function Get-BrokerTreePins([string]$Root) {
  $pins = @{}; $refusals = [Collections.Generic.List[string]]::new()
  $dir = Join-Path $Root 'backends'
  if (-not [IO.Directory]::Exists($dir)) { $refusals.Add((Get-BrokerMessage 'tree.missing' "$dir")); return [pscustomobject]@{ Pins = $pins; Refusals = $refusals.ToArray() } }
  foreach ($item in (Get-ChildItem -LiteralPath $dir -Recurse -Force)) {
    $rel = 'backends\' + $item.FullName.Substring($dir.Length).TrimStart('\')
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { $refusals.Add((Get-BrokerMessage 'copy.link' "${rel}")); continue }
    if ($item.PSIsContainer) { continue }
    $pins[$rel] = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes($item.FullName)))
  }
  [pscustomobject]@{ Pins = $pins; Refusals = $refusals.ToArray() }
}

# The mismatches between two pin sets (relative path -> SHA-256), compared without regard to case as the broker does.
function Compare-BrokerPinSets([hashtable]$Want, [hashtable]$Have, [string]$WantLabel, [string]$HaveLabel) {
  $out = [Collections.Generic.List[string]]::new()
  # Both sets are PowerShell hashtables, whose keys compare without regard to case, so each lookup is direct.
  foreach ($k in ($Want.Keys | Sort-Object)) {
    if (-not $Have.ContainsKey($k)) { $out.Add((Get-BrokerMessage 'pinset.only-in' "${k}" "$WantLabel" "$HaveLabel")); continue }
    if ($Want[$k] -ne $Have[$k]) { $out.Add((Get-BrokerMessage 'pinset.differs' "${k}" "$WantLabel" "$($Want[$k])" "$HaveLabel" "$($Have[$k])")) }
  }
  foreach ($k in ($Have.Keys | Sort-Object)) {
    if (-not $Want.ContainsKey($k)) { $out.Add((Get-BrokerMessage 'pinset.only-in' "${k}" "$HaveLabel" "$WantLabel")) }
  }
  $out.ToArray()
}

# A chain of sources for successive `broker backend add` calls, judged as `others_match_installed` will judge each one,
# on the signed values only. Each link is @{ Source; Sha256; Backend }: its SHA256SUMS must hash to Sha256, and the trio
# it adds is the one its DECLARED backend names (`<b>`, `<b>.conf`, `<b>.json`), never inferred from which files are
# new. Link 1's other backends must equal the install tree under -InstallRoot, re-hashed now; link k+1's must equal link
# k's whole `backends\`. From link 2 on, every ROOT file of link k (a manifest line outside `backends\`, such as
# relay.exe or handout.exe) must be in link k+1 at the same digest: a link that drops or changes one is refused, because
# the backend comparison never sees the root and such a link would pass it. A root file a link ADDS is allowed and named
# in the lines, since a later link may carry a client the earlier ones lacked. Returns @{ Lines; Refusals; InstallCount;
# InstallDigest }: the install's digest is the SHA-256 of its sorted `hash  path` lines, so two runs of the check compare
# in one value.
function Test-BrokerSourceChain([string]$InstallRoot, [object[]]$Links) {
  $lines = [Collections.Generic.List[string]]::new(); $refusals = [Collections.Generic.List[string]]::new()
  $tree = Get-BrokerTreePins $InstallRoot
  foreach ($r in $tree.Refusals) { $refusals.Add((Get-BrokerMessage 'chain.installed-refusal' "$r")) }
  $sorted = ($tree.Pins.Keys | Sort-Object | ForEach-Object { "$($tree.Pins[$_])  $_" }) -join "`n"
  $installDigest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($sorted)))
  $lines.Add((Get-BrokerMessage 'chain.installed' "$InstallRoot" "$($tree.Pins.Count)" "$installDigest"))
  $previous = $tree.Pins; $previousLabel = (Get-BrokerMessage 'chain.label-installed'); $previousRoot = $null
  for ($i = 0; $i -lt $Links.Count; $i++) {
    $l = $Links[$i]; $n = $i + 1
    if ("$($l.Backend)" -cnotmatch '^[a-z0-9][a-z0-9-]{0,63}\z') { $refusals.Add((Get-BrokerMessage 'chain.link-backend-invalid' "${n}" "$($l.Backend)")); break }
    try { $manifest = Read-BrokerSourceManifestPins $l.Source $l.Sha256 } catch { $refusals.Add((Get-BrokerMessage 'chain.link-refusal' "${n}" "$_")); break }
    $pins = $manifest.Backends
    if ($null -ne $previousRoot) {
      # Both sets are PowerShell hashtables, so a root path compares without regard to case, as the broker compares paths.
      foreach ($k in ($previousRoot.Keys | Sort-Object)) {
        if (-not $manifest.Root.ContainsKey($k)) { $refusals.Add((Get-BrokerMessage 'chain.root-dropped' "${n}" "$k" "$($n - 1)" "$($previousRoot[$k])")) }
        elseif ($manifest.Root[$k] -ne $previousRoot[$k]) { $refusals.Add((Get-BrokerMessage 'chain.root-differs' "${n}" "$k" "$($manifest.Root[$k])" "$($n - 1)" "$($previousRoot[$k])")) }
      }
      foreach ($k in ($manifest.Root.Keys | Sort-Object)) {
        if (-not $previousRoot.ContainsKey($k)) { $lines.Add((Get-BrokerMessage 'chain.root-added' "${n}" "$k" "$($manifest.Root[$k])")) }
      }
    }
    $previousRoot = $manifest.Root
    $trio = @{}; $others = @{}
    foreach ($k in $pins.Keys) {
      $inTrio = (Test-SamePath $k "backends\$($l.Backend).conf") -or (Test-SamePath $k "backends\$($l.Backend).json") -or
        $k.StartsWith("backends\$($l.Backend)\", [StringComparison]::OrdinalIgnoreCase)
      if ($inTrio) { $trio[$k] = $pins[$k] } else { $others[$k] = $pins[$k] }
    }
    if (-not @($trio.Keys | Where-Object { Test-SamePath $_ "backends\$($l.Backend).conf" }).Count) { $refusals.Add((Get-BrokerMessage 'chain.link-no-conf' "${n}" "$($l.Backend)")); break }
    $diff = @(Compare-BrokerPinSets $others $previous (Get-BrokerMessage 'chain.label-others' "$n") $previousLabel)
    foreach ($d in $diff) { $refusals.Add((Get-BrokerMessage 'chain.link-refusal' "${n}" "$d")) }
    $verdict = if ($diff.Count) { Get-BrokerMessage 'chain.differences' "$($diff.Count)" } else { Get-BrokerMessage 'chain.equal' }
    $lines.Add((Get-BrokerMessage 'chain.link-summary' "$n" "$($l.Sha256.ToUpperInvariant())" "$($l.Backend)" "$($trio.Count)" "$previousLabel" "$verdict"))
    $previous = $pins; $previousLabel = (Get-BrokerMessage 'chain.label-link' "$n")
  }
  [pscustomobject]@{ Lines = $lines.ToArray(); Refusals = $refusals.ToArray(); InstallCount = $tree.Pins.Count; InstallDigest = $installDigest }
}

# Reads the manifest of a source, re-hashes each top-level backend file it pins and judges those bytes.
# -Copied lists the top-level backend files the generator COPIED from the install tree (`backends\<name>.conf|.json`).
# Each must be in the manifest and byte-equal to its installed counterpart, which is read unelevated from the
# admin-owned install tree, so that read cannot be steered; only one that passes is exempt from the library's content
# judgement. A listed path with no installed counterpart, or one differing by a byte, is REFUSED and stays judged by the
# library too. An absent or empty list judges every file against the library.
# The list is written from an agent seat, which is why every one of those failures is a refusal and never a pass.
# -CopiedPins (relative path -> SHA-256, from Read-BrokerSourceBasePins) replaces the installed tree as the counterpart
# when the source was built on a signed previous source rather than on the install: a copy is then equal when it hashes
# to its pin.
# Returns @{ ManifestSha256; Files (rel -> sha256); Copied; SecretLines; Refusals }.
function Test-BrokerInstallSource([string]$Source, $Roots = (Get-BrokerRoots), [string[]]$Copied = @(), [string[]]$Packaged = @(), [hashtable]$CopiedPins) {
  $manifestPath = Join-Path $Source 'SHA256SUMS'
  $mbytes = [IO.File]::ReadAllBytes($manifestPath)
  $msha = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($mbytes))
  $refusals = [Collections.Generic.List[string]]::new()
  $files = @{}; $hashes = [ordered]@{}; $paths = [Collections.Generic.List[string]]::new(); $manifested = @{}
  foreach ($line in ((ConvertFrom-StrictUtf8 $mbytes 'SHA256SUMS') -split "`r?`n")) {
    if ($line.Trim() -eq '') { continue }
    $i = $line.IndexOf('  ')
    if ($i -ne 64) { $refusals.Add((Get-BrokerMessage 'manifest.line-malformed' "$line")); continue }
    $want = $line.Substring(0, 64).ToUpperInvariant(); $rel = $line.Substring(66).TrimEnd().Replace('/', '\')
    $paths.Add($rel)
    $manifested[$rel] = $want
    if ($rel -notmatch '^backends\\[^\\]+\.(conf|json)$') { continue }
    try { $bytes = [IO.File]::ReadAllBytes((Join-Path $Source $rel)) } catch { $refusals.Add((Get-BrokerMessage 'file.unreadable' "${rel}" "$($_.Exception.Message)")); continue }
    $got = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))
    if ($got -ne $want) { $refusals.Add((Get-BrokerMessage 'manifest.mismatch' "${rel}" "$got")); continue }
    $files[$rel] = $bytes; $hashes[$rel] = $got
  }
  $equalCopies = [Collections.Generic.List[string]]::new()
  foreach ($c in @($Copied | Where-Object { $_ })) {
    $rel = $c.Replace('/', '\')
    if ($rel -notmatch '^backends\\[^\\]+\.(conf|json)$') { $refusals.Add((Get-BrokerMessage 'copied.not-top-level' "${rel}")); continue }
    $key = @($files.Keys | Where-Object { Test-SamePath $_ $rel })
    if ($key.Count -ne 1) { $refusals.Add((Get-BrokerMessage 'copied.unpinned' "${rel}")); continue }
    if ($CopiedPins) {
      $pin = @($CopiedPins.Keys | Where-Object { Test-SamePath $_ $key[0] })
      if ($pin.Count -ne 1) { $refusals.Add((Get-BrokerMessage 'copied.base-unpinned' "${rel}")); continue }
      if ($hashes[$key[0]] -ne $CopiedPins[$pin[0]]) { $refusals.Add((Get-BrokerMessage 'copied.base-differs' "${rel}")); continue }
      $equalCopies.Add($key[0])
      continue
    }
    $installed = Join-Path $Roots.Install $key[0]
    if (-not [IO.File]::Exists($installed)) { $refusals.Add((Get-BrokerMessage 'copied.nothing-to-compare' "${rel}" "$installed")); continue }
    try { $ibytes = [IO.File]::ReadAllBytes($installed) } catch { $refusals.Add((Get-BrokerMessage 'copied.unreadable' "${rel}" "$installed" "$($_.Exception.Message)")); continue }
    if (-not [Linq.Enumerable]::SequenceEqual([byte[]]$files[$key[0]], [byte[]]$ibytes)) { $refusals.Add((Get-BrokerMessage 'copied.differs' "${rel}" "$installed")); continue }
    $equalCopies.Add($key[0])
  }
  foreach ($r in (Get-BrokerAmbitRefusals $files $Roots $paths.ToArray() $equalCopies.ToArray() $Packaged)) { $refusals.Add($r) }
  # Each one-key backend's tree is its one program at its pin. A tree COPIED from the install is left to `backend add`.
  foreach ($pins in $BrokerApiKeyBackends) {
    $kConf = "backends\$($pins.Backend).conf"
    if ($files.ContainsKey($kConf) -and -not @($equalCopies | Where-Object { Test-SamePath $_ $kConf }).Count) {
      foreach ($r in (Get-BrokerApiKeyTreeRefusals $pins $manifested $Source)) { $refusals.Add($r) }
    }
  }
  # Each Python program's pinned modules and files, and its clone. A tree COPIED from the install is left to `backend add`.
  foreach ($pins in $BrokerPythonPrograms) {
    $pConf = "backends\$($pins.Backend).conf"
    if ($files.ContainsKey($pConf) -and -not @($equalCopies | Where-Object { Test-SamePath $_ $pConf }).Count) {
      foreach ($r in (Get-BrokerPythonProgramTreeRefusals $pins $manifested $paths.ToArray() $Source)) { $refusals.Add($r) }
    }
  }
  # Each Node program's tree is exactly what its pins make. A tree COPIED from the install is not rebuilt here: `backend
  # add` itself refuses a source whose serving backends differ from what is installed (`others_match_installed`).
  foreach ($pins in $BrokerNodePrograms) {
    $nConf = "backends\$($pins.Backend).conf"
    if ($files.ContainsKey($nConf) -and -not @($equalCopies | Where-Object { Test-SamePath $_ $nConf }).Count) {
      foreach ($r in (Get-BrokerNodeProgramTreeRefusals $pins $manifested)) { $refusals.Add($r) }
    }
  }
  # The probe's tree is exactly its fixed files at their digests, on disk and in the manifest: the pyvenv.cfg folder is
  # what makes the load refuse, and nothing in it may be a program that could run.
  if ($files.ContainsKey("backends\$BrokerProbeBackend.conf")) {
    $pins = Get-BrokerProbePins
    $tree = "backends\$BrokerProbeBackend\"
    foreach ($rel in @($paths | Where-Object { $_.StartsWith($tree, [StringComparison]::OrdinalIgnoreCase) })) {
      if (-not @($pins.Keys | Where-Object { Test-SamePath $_ $rel }).Count) { $refusals.Add((Get-BrokerMessage 'probe.file-unknown' "${rel}")) }
    }
    foreach ($rel in $pins.Keys) {
      if (-not $manifested.ContainsKey($rel)) { $refusals.Add((Get-BrokerMessage 'manifest.unpinned' "${rel}")); continue }
      if ($manifested[$rel] -ne $pins[$rel]) { $refusals.Add((Get-BrokerMessage 'manifest.pin-mismatch' "${rel}" "$($manifested[$rel])" "$($pins[$rel])")); continue }
      try { $got = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes((Join-Path $Source $rel)))) }
      catch { $refusals.Add((Get-BrokerMessage 'file.unreadable' "${rel}" "$($_.Exception.Message)")); continue }
      if ($got -ne $pins[$rel]) { $refusals.Add((Get-BrokerMessage 'file.pin-mismatch' "${rel}" "$got" "$($pins[$rel])")) }
      $hashes[$rel] = $got
    }
  }
  $secretLines = foreach ($rel in ($files.Keys | Where-Object { $_ -like '*.conf' } | Sort-Object)) {
    foreach ($p in (Get-BrokerConfPairs ([Text.Encoding]::UTF8.GetString($files[$rel])))) { if ($p.Key -ieq 'secret') { "${rel}: secret = $($p.Value)" } }
  }
  [pscustomobject]@{ ManifestSha256 = $msha; Files = $hashes; Copied = $equalCopies.ToArray(); SecretLines = @($secretLines); Refusals = $refusals }
}

# Built last, once every function it needs is defined. A table that does not validate stops the dot-source.
$BrokerAmbits = New-BrokerAmbitTable
