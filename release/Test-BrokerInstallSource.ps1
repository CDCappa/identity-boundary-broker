# Test-BrokerInstallSource.ps1
# surface: none - exercises the AMBIT CHECK of `BrokerInstallSource.ps1` on synthetic install sources in a scratch folder
# under the user's temp (no stage, no broker binary, no write outside that folder). Run after every cut of the library.
#
# A clean source generated from the table must pass; each sabotage must be refused by the arm it targets; and a copy of
# the library with the prefix comparison neutered must let the ambit swap THROUGH, which proves the swap arm reaches the
# check rather than tripping on something else. Exit 0 all arms as expected, 1 an arm failed, 2 a control did not fire.
#
#   pwsh -NoProfile -File <repo>\release\Test-BrokerInstallSource.ps1
# The arms write their own neutral profile into the scratch folder and load the library from it, so they read no
# machine's recipe. A machine's own profile is checked by arms that live beside that profile.

$ErrorActionPreference = 'Stop'
$lib = Join-Path $PSScriptRoot 'BrokerInstallSource.ps1'

$scratch = [IO.Path]::Combine([IO.Path]::GetTempPath(), "broker-install-source-test-$PID-$([Guid]::NewGuid().ToString('N').Substring(0, 8))")
[void][IO.Directory]::CreateDirectory($scratch)
# Positive control on the destination: the scratch exists, is under temp, and is nowhere near the repository's tree.
if (-not (Test-Path -LiteralPath $scratch) -or $scratch.StartsWith((Split-Path -Parent $PSScriptRoot), [StringComparison]::OrdinalIgnoreCase)) {
  Write-Output "CONTROL: the scratch $scratch is not a new folder outside the repository"; exit 2
}
$roots = [pscustomobject]@{ Install = 'C:\Program Files\identity-boundary-broker'; State = 'C:\ProgramData\identity-boundary-broker' }
$utf8 = New-Object Text.UTF8Encoding($false)
$failed = 0; $n = 0

# Host keys in the SSH wire format, built here so no table pins a real host. The ed25519 keys are the public keys of
# RFC 8032's test vectors 1 to 3, which are valid curve points; the ECDSA P-256 and RSA-3072 keys are generated per run.
# Each fingerprint is computed from its blob the way OpenSSH computes it.
function ConvertTo-SshField([byte[]]$Bytes) {
  $n4 = $Bytes.Length
  [byte[]](@([byte](($n4 -shr 24) -band 255), [byte](($n4 -shr 16) -band 255), [byte](($n4 -shr 8) -band 255), [byte]($n4 -band 255)) + $Bytes)
}
function ConvertTo-SshMpint([byte[]]$Bytes) {
  if ($Bytes[0] -band 0x80) { $Bytes = [byte[]](@([byte]0) + $Bytes) }
  ConvertTo-SshField $Bytes
}
function New-SshHostKey([string]$Type, [byte[]]$Blob) {
  [ordered]@{ Type = $Type; Fingerprint = 'SHA256:' + [Convert]::ToBase64String([Security.Cryptography.SHA256]::HashData($Blob)).TrimEnd('='); Blob = [Convert]::ToBase64String($Blob) }
}
function New-Ed25519HostKey([string]$Hex) {
  New-SshHostKey 'ssh-ed25519' ([byte[]]((ConvertTo-SshField ([Text.Encoding]::ASCII.GetBytes('ssh-ed25519'))) + (ConvertTo-SshField ([Convert]::FromHexString($Hex)))))
}
function New-EcdsaHostKey {
  $q = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256).ExportParameters($false).Q
  $point = [byte[]](@([byte]4) + $q.X + $q.Y)
  New-SshHostKey 'ecdsa-sha2-nistp256' ([byte[]]((ConvertTo-SshField ([Text.Encoding]::ASCII.GetBytes('ecdsa-sha2-nistp256'))) + (ConvertTo-SshField ([Text.Encoding]::ASCII.GetBytes('nistp256'))) + (ConvertTo-SshField $point)))
}
function New-RsaHostKey {
  $p = [Security.Cryptography.RSA]::Create(3072).ExportParameters($false)
  New-SshHostKey 'ssh-rsa' ([byte[]]((ConvertTo-SshField ([Text.Encoding]::ASCII.GetBytes('ssh-rsa'))) + (ConvertTo-SshMpint $p.Exponent) + (ConvertTo-SshMpint $p.Modulus)))
}
# A blob that is no table's: the stand-in for a foreign host key. It is never loaded as a key, so it need not be a point.
function Get-LabelHex([string]$Label) { [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::ASCII.GetBytes($Label))) }
$hostA = @((New-Ed25519HostKey 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'), (New-EcdsaHostKey), (New-RsaHostKey))
$hostB = @((New-Ed25519HostKey '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c'), (New-EcdsaHostKey), (New-RsaHostKey))
$hostG = @((New-Ed25519HostKey 'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025'), (New-EcdsaHostKey), (New-RsaHostKey))
$foreignBlob = (New-Ed25519HostKey (Get-LabelHex 'example foreign host')).Blob

# The neutral profile: a Google contexts table with two contexts, the two backends that serve them, two ssh-agent tables
# (one with two imported keys, one with a generated key) and no program entries; the program arms bring their own.
$profileDir = Join-Path $scratch 'profile'
[void][IO.Directory]::CreateDirectory($profileDir)
$contextsDoc = [ordered]@{
  schema      = 1
  contexts    = [ordered]@{
    example_a = [ordered]@{ mode = 'domain'; port = '8001'; attachment_retention_s = 600; tools = @('docs', 'drive', 'sheets', 'forms') }
    example_b = [ordered]@{ mode = 'exact'; port = '8002'; tools = @('docs', 'drive', 'sheets') }
  }
  credentials = [ordered]@{
    example_a = [ordered]@{ client_id = 'EX_A_CLIENT_ID'; client_secret = 'EX_A_CLIENT_SECRET' }
    example_b = [ordered]@{ client_id = 'EX_B_CLIENT_ID'; client_secret = 'EX_B_CLIENT_SECRET' }
  }
}
$contextsPath = Join-Path $profileDir 'example-contexts.json'
[IO.File]::WriteAllText($contextsPath, ($contextsDoc | ConvertTo-Json -Depth 6), $utf8)
$profileDoc = [ordered]@{
  profile              = 'example'
  WorkFolder           = 'example-broker-work'
  BrokerProgramBackend = 'example-gw-a'
  BrokerParamsBackend  = 'example-gw-a'
  BrokerPythonSha256   = Get-LabelHex 'example python package'
  GoogleContextsTable  = [ordered]@{ Path = 'example-contexts.json'; Sha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes($contextsPath))) }
  BrokerBackends       = [ordered]@{
    'example-gw-a' = [ordered]@{ Context = 'example_a'; Prefix = 'EX_A_' }
    'example-gw-b' = [ordered]@{ Context = 'example_b'; Prefix = 'EX_B_' }
  }
  BrokerSshAgents      = @(
    [ordered]@{
      Backend = 'example-ssh-a'; StorePrefix = 'EX_SSH_A_'
      KeysNote = 'Two imported keys; each seed is stored under its name and must derive its fingerprint.'
      HostKeysNote = "The example host's published host keys, each checked against its documented fingerprint."
      GeneratedKeys = @()
      Keys = @(
        [ordered]@{ Store = 'EX_SSH_A_ONE_SEED'; Fingerprint = (New-Ed25519HostKey (Get-LabelHex 'example key one')).Fingerprint; Comment = 'example-one' }
        [ordered]@{ Store = 'EX_SSH_A_TWO_SEED'; Fingerprint = (New-Ed25519HostKey (Get-LabelHex 'example key two')).Fingerprint; Comment = 'example-two' }
      )
      HostKeys = $hostA; MaxSessions = 16
    }
    [ordered]@{
      Backend = 'example-ssh-b'; StorePrefix = 'EX_SSH_B_'
      KeysNote = 'One key the service generates on its first start; broker ssh-key show prints its public half.'
      HostKeysNote = "The second example host's published host keys, each checked against its documented fingerprint."
      Keys = @()
      GeneratedKeys = @([ordered]@{ Store = 'EX_SSH_B_DEPLOY_SEED'; Comment = 'example-deploy' })
      HostKeys = $hostB; MaxSessions = 16
    }
  )
  BrokerApiKeyBackends = @()
  BrokerPythonPrograms = @()
  BrokerNodePrograms   = @()
  BrokerHandouts       = @(
    [ordered]@{ Backend = 'example-db'; SecretStore = 'EXAMPLE_DB_PASSWORD'; Env = 'PGPASSWORD'; ArmCeilingMinutes = $null }
    [ordered]@{ Backend = 'example-token'; SecretStore = 'EXAMPLE_REPO_TOKEN'; Env = 'GH_TOKEN'; ArmCeilingMinutes = 15 }
    [ordered]@{ Backend = 'example-bot'; SecretStore = 'EXAMPLE_BOT_TOKEN'; Service = 'example-bot-service'; ArmCeilingMinutes = $null }
  )
}
$BrokerProfilePath = Join-Path $profileDir 'example-profile.json'
[IO.File]::WriteAllText($BrokerProfilePath, ($profileDoc | ConvertTo-Json -Depth 10), $utf8)
. $lib

function Add-ProbeFiles($Files, [string]$Dir, $Roots) {
  [void][IO.Directory]::CreateDirectory((Join-Path $Dir "backends\$BrokerProbeBackend\pyvenv.cfg"))
  foreach ($name in $BrokerProbeFiles.Keys) { $Files["backends\$BrokerProbeBackend\$name"] = $BrokerProbeFiles[$name] }
  $Files["backends\$BrokerProbeBackend.conf"] = New-BrokerProbeConf $Roots
}

function New-Source([string]$Name, [scriptblock]$Mutate, [scriptblock]$AfterManifest, [switch]$WithProbe, [switch]$WithSshAgent, [switch]$WithPythonProgram, [switch]$WithNodeProgram, $R = $script:roots) {
  $roots = $R
  $d = Join-Path $scratch $Name
  [void][IO.Directory]::CreateDirectory((Join-Path $d "backends\$BrokerProgramBackend"))
  [IO.File]::WriteAllBytes((Join-Path $d 'relay.exe'), [byte[]](0x4D, 0x5A))
  foreach ($stub in 'python.exe', 'python313.dll', 'python313._pth') {
    [IO.File]::WriteAllBytes((Join-Path $d "backends\$BrokerProgramBackend\$stub"), [byte[]](0x4D, 0x5A))
  }
  $files = [ordered]@{}
  foreach ($b in $BrokerAmbits.Keys) { $files["backends\$b.conf"] = New-BrokerBackendConf $b $roots }
  $files["backends\$BrokerParamsBackend.json"] = New-BrokerParamsJson $roots
  if ($WithPythonProgram) {
    # Every Python program entry of the run: its interpreter stubs, its pinned modules and files by their real bytes,
    # and one file inside its clone folder when it has one.
    foreach ($pp in $BrokerPythonPrograms) {
      $ppDir = "backends\$($pp.Backend)"
      [void][IO.Directory]::CreateDirectory((Join-Path $d $ppDir))
      foreach ($stub in 'python.exe', 'python313.dll', 'python313._pth') { [IO.File]::WriteAllBytes((Join-Path $d "$ppDir\$stub"), [byte[]](0x4D, 0x5A)) }
      foreach ($m in @($pp.Modules) + @($pp.Files)) { $files["$ppDir\$($m.As)"] = [IO.File]::ReadAllBytes((Resolve-BrokerProfileFile $m.Path)) }
      if ($null -ne $pp.Clone) { $files["$ppDir\$($pp.Clone.Folder)\pkg\__init__.py"] = [byte[]]@() }
      $files["backends\$($pp.Backend).conf"] = New-BrokerPythonProgramConf $pp $roots
    }
  }
  if ($WithNodeProgram) {
    # Every Node program entry of the run: the tree its pins make, written by the library's own builder.
    foreach ($np in $BrokerNodePrograms) {
      [void](New-BrokerNodeProgramTree $np (Join-Path $d "backends\$($np.Backend)"))
      $files["backends\$($np.Backend).conf"] = New-BrokerNodeProgramConf $np $roots
    }
  }
  if ($WithProbe) { Add-ProbeFiles $files $d $roots }
  if ($WithSshAgent) { foreach ($t in $BrokerSshAgents) { $files["backends\$($t.Backend).conf"] = New-BrokerSshAgentConf $t } }
  if ($Mutate) { & $Mutate $files }
  foreach ($k in $files.Keys) {
    if ($null -eq $files[$k]) { continue }
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent (Join-Path $d $k)))
    if ($files[$k] -is [byte[]]) { [IO.File]::WriteAllBytes((Join-Path $d $k), $files[$k]) }
    else { [IO.File]::WriteAllText((Join-Path $d $k), $files[$k], $utf8) }
  }
  $lines = foreach ($f in (Get-ChildItem -LiteralPath $d -Recurse -File | Sort-Object FullName)) {
    $rel = $f.FullName.Substring($d.Length + 1)
    "$([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes($f.FullName))).ToLowerInvariant())  $rel"
  }
  [IO.File]::WriteAllText((Join-Path $d 'SHA256SUMS'), (($lines -join "`n") + "`n"), $utf8)
  if ($AfterManifest) { & $AfterManifest $d }
  $d
}

function Assert-Arm([string]$Name, [scriptblock]$Mutate, [string]$Expect, [scriptblock]$AfterManifest, [switch]$WithProbe, [switch]$WithSshAgent, [switch]$WithPythonProgram, [switch]$WithNodeProgram, [string[]]$Packaged = @()) {
  $script:n++
  $r = Test-BrokerInstallSource (New-Source $Name $Mutate $AfterManifest -WithProbe:$WithProbe -WithSshAgent:$WithSshAgent -WithPythonProgram:$WithPythonProgram -WithNodeProgram:$WithNodeProgram) $roots -Packaged $Packaged
  $joined = $r.Refusals -join ' | '
  $ok = if ($Expect -eq '') { $r.Refusals.Count -eq 0 } else { $r.Refusals.Count -gt 0 -and $joined -like "*$Expect*" }
  if (-not $ok) { $script:failed++ }
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $(if ($joined) { $joined } else { 'passes' })
}

$gwB = 'backends\example-gw-b.conf'; $gwA = 'backends\example-gw-a.conf'
$json = "backends\$BrokerParamsBackend.json"

Assert-Arm 'clean'                       $null ''
# A backend of the table may be missing from the core only when it ships as a package, and only that one.
Assert-Arm 'package-absent-undeclared'  { param($f) $f[$gwB] = $null } 'example-gw-b.conf: missing from the source'
Assert-Arm 'package-absent-declared'     { param($f) $f[$gwB] = $null } '' -Packaged 'example-gw-b'
Assert-Arm 'package-exempts-no-other'       { param($f) $f[$gwB] = $null; $f[$gwA] = $null } 'example-gw-a.conf: missing from the source' -Packaged 'example-gw-b'
Assert-Arm 'b-reads-secrets-of-a'          { param($f) $f[$gwB] = $f[$gwB] -replace 'EX_B_', 'EX_A_' } 'does not carry the prefix EX_B_'
Assert-Arm 'foreign-prefix-lowercase'  { param($f) $f[$gwB] = $f[$gwB] -replace 'EX_B_CLIENT_ID', 'ex_a_client_id' } 'does not carry the prefix EX_B_'
Assert-Arm 'own-prefix-lowercase' { param($f) $f[$gwB] = $f[$gwB] -replace 'EX_B_CLIENT_ID', 'ex_b_client_id' } ''
Assert-Arm 'secret-stored-under-the-role' { param($f) $f[$gwA] = $f[$gwA] -replace 'GOOGLE_OAUTH_CLIENT_ID from EX_A_CLIENT_ID', 'GOOGLE_OAUTH_CLIENT_ID' } 'does not carry the prefix EX_A_'
Assert-Arm 'secret-other-letter-case'    { param($f) $f[$gwA] = $f[$gwA] -creplace '(?m)^secret = GOOGLE_OAUTH_CLIENT_SECRET', 'Secret = GOOGLE_OAUTH_CLIENT_SECRET' } "is not the key 'secret'"
Assert-Arm 'arg-other-letter-case'       { param($f) $f[$gwA] = $f[$gwA] -creplace '(?m)^arg = --context', 'Arg = --context' } "is not the key 'arg'"
Assert-Arm 'secret-malformed'          { param($f) $f[$gwA] = $f[$gwA] -replace ' from EX_A_CLIENT_ID', ' to EX_A_CLIENT_ID' } "nor 'NAME from STORED_NAME'"
Assert-Arm 'no-secrets'                 { param($f) $f[$gwA] = ($f[$gwA] -split "`n" | Where-Object { $_ -notlike 'secret*' }) -join "`n" } 'injects no secret'
Assert-Arm 'context-crossed'             { param($f) $f[$gwB] = $f[$gwB] -replace 'arg = example_b', 'arg = example_a' } "its ambit is 'example_b'"
Assert-Arm 'context-twice'           { param($f) $f[$gwA] = $f[$gwA] + "arg = --context`narg = example_a`n" } '--context appears 2 times'
Assert-Arm 'context-with-equals'           { param($f) $f[$gwA] = $f[$gwA] -replace "arg = --context`narg = example_a", 'arg = --context=example_a' } '--context=value'
Assert-Arm 'attachments-crossed'            { param($f) $f[$json] = $f[$json] -replace 'data\\\\example-gw-b', 'data\\example-gw-a' } "not in the data folder of example-gw-b"
Assert-Arm 'port-shared'            { param($f) $f[$json] = $f[$json] -replace '"8002"', '"8001"' } 'share the port 8001'
Assert-Arm 'foreign-context-in-parameters' { param($f) $f[$json] = $f[$json] -replace 'example_b', 'other_context' } "is not in the ambit table"
Assert-Arm 'backend-extra'               { param($f) $f['backends\example-gw-other.conf'] = $f[$gwA] } 'example-gw-other.conf: that backend is not'
Assert-Arm 'backend-missing'             { param($f) $f[$gwB] = $null } 'example-gw-b.conf: missing'
Assert-Arm 'conf-with-bom'                 { param($f) $f[$gwA] = [char]0xFEFF + $f[$gwA] } 'starts with a BOM'
Assert-Arm 'change-after-the-manifest' $null 'does not match the manifest' { param($d) [IO.File]::AppendAllText((Join-Path $d $gwB), "secret = X from EX_A_CLIENT_ID`n") }

Assert-Arm 'tree-without-its-conf'            $null 'has no backends\google-workspace.conf' { param($d)
  Rename-Item -LiteralPath (Join-Path $d "backends\$BrokerProgramBackend") -NewName 'google-workspace'
  $lines = foreach ($f in (Get-ChildItem -LiteralPath $d -Recurse -File | Where-Object Name -ne 'SHA256SUMS' | Sort-Object FullName)) {
    "$([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes($f.FullName))).ToLowerInvariant())  $($f.FullName.Substring($d.Length + 1))"
  }
  [IO.File]::WriteAllText((Join-Path $d 'SHA256SUMS'), (($lines -join "`n") + "`n"), $utf8) }

# A PYTHON PROGRAM backend with neutral names. Its inputs are files written to the scratch folder and pinned from the
# profile's folder by relative path, so these arms read no recipe of any machine. The run's own entries are set aside
# while they run, as the one-key arms do.
$savedPy = $BrokerPythonPrograms; $savedPyNames = $BrokerPythonProgramNames
$pyIn = Join-Path $scratch 'py-inputs'
[void][IO.Directory]::CreateDirectory($pyIn)
$profileDir = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($BrokerProfilePath))
function New-PyPin([string]$Name, [string]$Text, [string]$As) {
  $p = Join-Path $pyIn $Name
  [IO.File]::WriteAllText($p, $Text, $utf8)
  $pin = [ordered]@{ Path = [IO.Path]::GetRelativePath($profileDir, $p); Sha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes($p))) }
  if ($As) { $pin['As'] = $As }
  $pin
}
function New-PyEntry {
  [ordered]@{
    Backend = 'example-py'; StorePrefix = 'EXAMPLE_PY_'
    Lock = (New-PyPin 'lock.txt' "example==1.0 --hash=sha256:00`n" $null)
    Wheels = $null
    Modules = @((New-PyPin 'example_launcher.py' "print('example')`n" 'example_launcher.py'))
    Files = @((New-PyPin 'example_allowlist.json' "[]`n" 'example_allowlist.json'))
    Clone = [ordered]@{ Repo = '..\example-repo'; Commit = ('a' * 40); Paths = @('pkg'); Folder = 'example-repo'; Env = 'EXAMPLE_CLONE_DIR' }
    Module = 'example_launcher'; Args = @()
    Env = [ordered]@{ EXAMPLE_MODE = 'read' }; ArmedEnv = [ordered]@{ EXAMPLE_MODE = 'write' }; MaxSessions = 1
    Secrets = [ordered]@{ EXAMPLE_TOKEN = 'EXAMPLE_PY_TOKEN' }
    Comments = [ordered]@{ Env = @('Read mode unless armed.'); MaxSessions = @('One connection at a time.') }
  }
}
function Assert-PyPins([string]$Name, [scriptblock]$Mutate, [string]$Expect) {
  $script:n++
  $e = New-PyEntry
  if ($Mutate) { & $Mutate $e }
  $bad = Get-BrokerPythonProgramPinRefusals $e; $joined = $bad -join ' | '
  $ok = if ($Expect -eq '') { $bad.Count -eq 0 } else { $bad.Count -gt 0 -and $joined -like "*$Expect*" }
  if (-not $ok) { $script:failed++ }
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $(if ($joined) { $joined } else { 'passes' })
}
function Write-Cell([string]$Name, [bool]$Ok, [string]$Text) {
  $script:n++
  if (-not $Ok) { $script:failed++ }
  '{0,-4} {1,-44} {2}' -f ($(if ($Ok) { 'ok' } else { 'FAIL' })), $Name, $Text
}
Assert-PyPins 'python-entry-clean'          $null ''
Assert-PyPins 'python-field-unknown'       { param($e) $e['Extra'] = 1 } "the field 'Extra' does not belong"
Assert-PyPins 'python-field-missing'          { param($e) $e.Remove('Comments') } 'is missing the fields Comments'
Assert-PyPins 'python-env-is-secret'          { param($e) $e.Env['EXAMPLE_TOKEN'] = 'x' } 'is the variable of a secret'
Assert-PyPins 'python-env-is-clone'            { param($e) $e.Env['EXAMPLE_CLONE_DIR'] = 'x' } 'is the clone''s variable'
Assert-PyPins 'python-secret-outside-the-prefix' { param($e) $e.Secrets['EXAMPLE_TOKEN'] = 'EX_A_CLIENT_SECRET' } 'does not carry the prefix EXAMPLE_PY_'
Assert-PyPins 'python-armed-without-env'          { param($e) $e.ArmedEnv['OTHER'] = '1' } 'is not in Env'
Assert-PyPins 'python-max-sessions-zero'       { param($e) $e.MaxSessions = 0 } "MaxSessions '0'"
Assert-PyPins 'python-module-invalid'         { param($e) $e.Module = 'x;y' } 'is not a Python module name'
Assert-PyPins 'python-names-repeated'       { param($e) $e.Files[0]['As'] = 'example_launcher.py' } 'same name'
Assert-PyPins 'python-lock-absolute-path'      { param($e) $e.Lock['Path'] = 'C:\x\lock.txt' } 'Path must be a path relative'
Assert-PyPins 'python-prefix-overlapped'          { param($e) $e.StorePrefix = 'EX_' } 'overlaps'
Assert-PyPins 'python-name-taken'           { param($e) $e.Backend = $BrokerProgramBackend } 'is already the name of another backend'
Assert-PyPins 'python-commit-short'            { param($e) $e.Clone['Commit'] = 'abc' } 'is not a full commit'
Assert-PyPins 'python-comment-multiline'   { param($e) $e.Comments['Env'] = @("a`nb") } 'is not single-line text'
Assert-PyPins 'python-env-openssl-conf'        { param($e) $e.Env['OPENSSL_CONF'] = 'x.cnf' } "Env: 'OPENSSL_CONF' is a variable of the runtime itself (OPENSSL_*)"
Assert-PyPins 'python-env-ssl-cert-file'       { param($e) $e.Env['SSL_CERT_FILE'] = 'x.pem' } "Env: 'SSL_CERT_FILE' is a variable of the runtime itself (SSL_CERT_*)"
Assert-PyPins 'python-armed-ssl-cert-dir'     { param($e) $e.Env['SSL_CERT_DIR'] = 'a'; $e.ArmedEnv['SSL_CERT_DIR'] = 'b' } "ArmedEnv: 'SSL_CERT_DIR' is a variable of the runtime itself (SSL_CERT_*)"
Assert-PyPins 'python-clone-ssl-cert-dir'      { param($e) $e.Clone['Env'] = 'SSL_CERT_DIR' } "Clone: 'SSL_CERT_DIR' is a variable of the runtime itself (SSL_CERT_*)"
Assert-PyPins 'python-secret-openssl-conf'    { param($e) $e.Secrets.Remove('EXAMPLE_TOKEN'); $e.Secrets['OPENSSL_CONF'] = 'EXAMPLE_PY_TOKEN' } "Secrets: 'OPENSSL_CONF' is a variable of the runtime itself (OPENSSL_*)"
Assert-PyPins 'python-env-node-options-passes'   { param($e) $e.Env['NODE_OPTIONS'] = 'x' } ''

$BrokerPythonPrograms = @(New-PyEntry); $BrokerPythonProgramNames = @('example-py')
$pyC = 'backends\example-py.conf'; $pyM = 'backends\example-py\example_launcher.py'
Assert-Arm 'python-clean'                     $null '' -WithPythonProgram
Assert-Arm 'python-conf-changed'              { param($f) $f[$pyC] = $f[$pyC] -replace 'EXAMPLE_MODE=read', 'EXAMPLE_MODE=write' } 'differs from the generated one' -WithPythonProgram
Assert-Arm 'python-module-regenerated'          { param($f) $f[$pyM] = [byte[]]($f[$pyM] + [byte]0x0A) } 'the pin is' -WithPythonProgram
Assert-Arm 'python-module-missing'            { param($f) $f[$pyM] = $null } 'the manifest does not pin it' -WithPythonProgram
Assert-Arm 'python-module-after-manifest'     $null 'the pin is' { param($d) [IO.File]::AppendAllText((Join-Path $d $pyM), "`n") } -WithPythonProgram
Assert-Arm 'python-without-clone'                  { param($f) $f['backends\example-py\example-repo\pkg\__init__.py'] = $null } 'the clone is not in the manifest' -WithPythonProgram
Assert-Arm 'python-with-parameters'             { param($f) $f['backends\example-py.json'] = '{}' } 'carries no parameter file' -WithPythonProgram

# The three controls of a pinned input, on the inputs of the same entry:
# - a file in the inputs folder that no pin names is never staged, because nothing lists that folder;
# - a pinned file changed AFTER the read is never the one written, because the writer uses the bytes it was handed;
# - a pinned file changed BEFORE the read is refused.
$e = New-PyEntry
[IO.File]::WriteAllText((Join-Path $pyIn 'planted.py'), "print('planted')`n", $utf8)
$in = Read-BrokerPythonProgramInputs $e
$launcher = Resolve-BrokerProfileFile $e.Modules[0].Path
$orig = [IO.File]::ReadAllBytes($launcher)
[IO.File]::AppendAllText($launcher, "# changed after the check`n")
if ([Linq.Enumerable]::SequenceEqual([byte[]][IO.File]::ReadAllBytes($launcher), [byte[]]$orig)) { Write-Output 'CONTROL: the module did not change on disk'; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
$w = Write-BrokerPythonProgramInputs $in (Join-Path $scratch 'py-work')
$staged = @(Get-ChildItem -LiteralPath $w.Modules -File | ForEach-Object Name)
Write-Cell 'python-planted-file-ignored' (($staged -join ',') -ceq 'example_launcher.py') "modulos escritos: $($staged -join ', ')"
$written = [IO.File]::ReadAllBytes((Join-Path $w.Modules 'example_launcher.py'))
Write-Cell 'python-change-after-the-check' ([Linq.Enumerable]::SequenceEqual([byte[]]$written, [byte[]]$orig)) 'what the check read is written, not what is on disk now'
$msg = $null; try { [void](Read-BrokerPythonProgramInputs $e) } catch { $msg = $_.Exception.Message }
Write-Cell 'python-byte-changed-before' ($null -ne $msg -and $msg -like '*the pin is*') $(if ($msg) { $msg } else { 'passes' })
$BrokerPythonPrograms = $savedPy; $BrokerPythonProgramNames = $savedPyNames

# Re-writes a source's manifest over every file it holds, so a change made after the first manifest is pinned and only
# a judgement of the tree itself (never the manifest's own check) can refuse it.
function Update-Manifest([string]$D) {
  $lines = foreach ($f in (Get-ChildItem -LiteralPath $D -Recurse -File | Where-Object Name -ne 'SHA256SUMS' | Sort-Object FullName)) {
    "$([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes($f.FullName))).ToLowerInvariant())  $($f.FullName.Substring($D.Length + 1))"
  }
  [IO.File]::WriteAllText((Join-Path $D 'SHA256SUMS'), (($lines -join "`n") + "`n"), $utf8)
}

# A NODE PROGRAM backend with neutral names. Its inputs are made in the scratch folder: a Node zip holding a stand-in
# `node.exe` and license, one npm tarball with its sha512 in a v3 lock, and that lock and its package file pinned from
# the profile's folder by relative path. So these arms read no recipe of any machine and fetch nothing. The run's own
# entries are set aside while they run, as the Python arms do.
$savedNode = $BrokerNodePrograms; $savedNodeNames = $BrokerNodeProgramNames
$nodeIn = Join-Path $scratch 'node-inputs'
[void][IO.Directory]::CreateDirectory((Join-Path $nodeIn 'node'))
[void][IO.Directory]::CreateDirectory((Join-Path $nodeIn 'tarballs'))
$sha256 = { param([byte[]]$b) [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($b)) }
# An npm tarball: each file under `package/`, written by .NET's tar writer into a gzip stream.
function New-Tgz([Collections.IDictionary]$Files) {
  $ms = [IO.MemoryStream]::new()
  $gz = [IO.Compression.GZipStream]::new($ms, [IO.Compression.CompressionMode]::Compress, $true)
  $w = [Formats.Tar.TarWriter]::new($gz, [Formats.Tar.TarEntryFormat]::Pax, $true)
  foreach ($k in $Files.Keys) {
    $e = [Formats.Tar.PaxTarEntry]::new([Formats.Tar.TarEntryType]::RegularFile, "package/$k")
    $e.DataStream = [IO.MemoryStream]::new($utf8.GetBytes($Files[$k]))
    $w.WriteEntry($e)
  }
  $w.Dispose(); $gz.Dispose()
  ,$ms.ToArray()
}
$nodeExe = [byte[]](0x4D, 0x5A, 0x6E, 0x6F, 0x64, 0x65)
$zipMs = [IO.MemoryStream]::new()
$zipW = [IO.Compression.ZipArchive]::new($zipMs, [IO.Compression.ZipArchiveMode]::Create, $true)
foreach ($pair in @(@('node-v0.0.0-win-x64/node.exe', $nodeExe), @('node-v0.0.0-win-x64/LICENSE', $utf8.GetBytes("example license`n")))) {
  $s = $zipW.CreateEntry($pair[0]).Open(); $s.Write([byte[]]$pair[1], 0, $pair[1].Length); $s.Dispose()
}
$zipW.Dispose()
$nodeZip = Join-Path $nodeIn 'node\node-v0.0.0-win-x64.zip'
[IO.File]::WriteAllBytes($nodeZip, $zipMs.ToArray())
$tgz = New-Tgz ([ordered]@{ 'package.json' = "{ `"name`": `"example-server`", `"version`": `"1.0.0`" }`n"; 'index.js' = "console.log('example')`n" })
$nodeTgz = Join-Path $nodeIn 'tarballs\example-server+example-server-1.0.0.tgz'
[IO.File]::WriteAllBytes($nodeTgz, $tgz)
$integrity = 'sha512-' + [Convert]::ToBase64String([Security.Cryptography.SHA512]::HashData($tgz))
$lockText = @"
{
  "name": "example-node-app", "version": "1.0.0", "lockfileVersion": 3, "requires": true,
  "packages": {
    "": { "name": "example-node-app", "version": "1.0.0", "dependencies": { "example-server": "1.0.0" } },
    "node_modules/example-server": { "version": "1.0.0", "resolved": "https://registry.npmjs.org/example-server/-/example-server-1.0.0.tgz", "integrity": "$integrity" }
  }
}
"@
# The zip's pin is taken ONCE, here: an entry that hashed the zip each time it was built would follow a changed zip and
# never refuse it.
$nodeZipSha = & $sha256 ([IO.File]::ReadAllBytes($nodeZip))
$nodeLockPin = New-PyPin 'node-package-lock.json' $lockText $null
$nodePkgPin = New-PyPin 'node-package.json' "{ `"name`": `"example-node-app`", `"dependencies`": { `"example-server`": `"1.0.0`" } }`n" $null
function New-NodeEntry {
  [ordered]@{
    Backend = 'example-node'; StorePrefix = 'EXAMPLE_NODE_'
    Node = [ordered]@{ ZipName = 'node-v0.0.0-win-x64.zip'; ZipSha256 = $nodeZipSha; ExeEntry = 'node-v0.0.0-win-x64/node.exe'
      ExeSha256 = (& $sha256 $nodeExe); LicenseEntry = 'node-v0.0.0-win-x64/LICENSE' }
    Lock = [ordered]@{ Path = $nodeLockPin.Path; Sha256 = $nodeLockPin.Sha256 }
    PackageJson = [ordered]@{ Path = $nodePkgPin.Path; Sha256 = $nodePkgPin.Sha256 }
    Inputs = [IO.Path]::GetRelativePath($profileDir, $nodeIn)
    AppFolder = 'app'; Entry = 'node_modules\example-server\index.js'
    Env = [ordered]@{ EXAMPLE_TRANSPORT = 'stdio' }
    Secrets = [ordered]@{ EXAMPLE_KEY = 'EXAMPLE_NODE_KEY' }
    Comments = [ordered]@{ Env = @('Served over stdio only.') }
  }
}
function Assert-NodePins([string]$Name, [scriptblock]$Mutate, [string]$Expect) {
  $script:n++
  $e = New-NodeEntry
  if ($Mutate) { & $Mutate $e }
  $bad = Get-BrokerNodeProgramPinRefusals $e; $joined = $bad -join ' | '
  $ok = if ($Expect -eq '') { $bad.Count -eq 0 } else { $bad.Count -gt 0 -and $joined -like "*$Expect*" }
  if (-not $ok) { $script:failed++ }
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $(if ($joined) { $joined } else { 'passes' })
}
Assert-NodePins 'node-entry-clean'            $null ''
Assert-NodePins 'node-field-unknown'         { param($e) $e['Extra'] = 1 } "the field 'Extra' does not belong"
Assert-NodePins 'node-field-missing'            { param($e) $e.Remove('Comments') } 'is missing the fields Comments'
Assert-NodePins 'node-env-is-secret'            { param($e) $e.Env['EXAMPLE_KEY'] = 'x' } 'is the variable of a secret'
Assert-NodePins 'node-secret-outside-the-prefix' { param($e) $e.Secrets['EXAMPLE_KEY'] = 'EX_A_CLIENT_SECRET' } 'does not carry the prefix EXAMPLE_NODE_'
Assert-NodePins 'node-env-node-options'          { param($e) $e.Env['NODE_OPTIONS'] = '--require x.js' } "Env: 'NODE_OPTIONS' is a variable of the runtime itself (NODE_*)"
Assert-NodePins 'node-env-openssl-conf'          { param($e) $e.Env['OPENSSL_CONF'] = 'x.cnf' } "Env: 'OPENSSL_CONF' is a variable of the runtime itself (OPENSSL_*)"
Assert-NodePins 'node-env-ssl-cert-file'         { param($e) $e.Env['SSL_CERT_FILE'] = 'x.pem' } "Env: 'SSL_CERT_FILE' is a variable of the runtime itself (SSL_CERT_*)"
Assert-NodePins 'node-secret-node-options'      { param($e) $e.Secrets.Remove('EXAMPLE_KEY'); $e.Secrets['NODE_OPTIONS'] = 'EXAMPLE_NODE_KEY' } "Secrets: 'NODE_OPTIONS' is a variable of the runtime itself (NODE_*)"
Assert-NodePins 'node-no-secrets'            { param($e) $e.Secrets = [ordered]@{} } 'Secrets is not a map with at least one secret'
Assert-NodePins 'node-prefix-overlapped'            { param($e) $e.StorePrefix = 'EX_' } 'overlaps'
Assert-NodePins 'node-name-taken'             { param($e) $e.Backend = $BrokerProgramBackend } 'is already the name of another backend'
Assert-NodePins 'node-zip-sha-lowercase'        { param($e) $e.Node['ZipSha256'] = $e.Node['ZipSha256'].ToLowerInvariant() } 'ZipSha256 is not an uppercase SHA-256'
Assert-NodePins 'node-foreign-node-field'       { param($e) $e.Node['Url'] = 'https://example.invalid/' } "Node: the field 'Url' does not belong"
Assert-NodePins 'node-zip-entry-climbs-up'      { param($e) $e.Node['ExeEntry'] = '../node.exe' } 'ExeEntry is not an entry of the zip'
Assert-NodePins 'node-inputs-absolute'           { param($e) $e.Inputs = 'C:\inputs' } 'Inputs must be a folder relative'
Assert-NodePins 'node-lock-absolute-path'        { param($e) $e.Lock['Path'] = 'C:\x\package-lock.json' } 'Lock: Path must be a path relative'
Assert-NodePins 'node-entry-leaves-the-app'      { param($e) $e.Entry = '..\outside.js' } 'is not a path inside the app'
Assert-NodePins 'node-comment-multiline'     { param($e) $e.Comments['Env'] = @("a`nb") } 'is not single-line text'
Assert-NodePins 'node-comment-of-another-field'  { param($e) $e.Comments['Secrets'] = @('x') } "Comments: 'Secrets' is not a field that takes a comment"

$BrokerNodePrograms = @(New-NodeEntry); $BrokerNodeProgramNames = @('example-node')
$ndC = 'backends\example-node.conf'; $ndApp = 'backends\example-node\app\node_modules\example-server'
Assert-Arm 'node-clean'                       $null '' -WithNodeProgram
Assert-Arm 'node-conf-changed'                { param($f) $f[$ndC] = $f[$ndC] -replace 'EXAMPLE_TRANSPORT=stdio', 'EXAMPLE_TRANSPORT=http' } 'differs from the generated one' -WithNodeProgram
Assert-Arm 'node-node-options'                 { param($f) $f[$ndC] = $f[$ndC] + "env = NODE_OPTIONS=--require x.js`n" } 'differs from the generated one' -WithNodeProgram
Assert-Arm 'node-with-parameters'               { param($f) $f['backends\example-node.json'] = '{}' } 'a Node program carries no parameter file' -WithNodeProgram
Assert-Arm 'node-change-after-manifest'       $null 'does not match the manifest' { param($d) [IO.File]::AppendAllText((Join-Path $d $ndC), "env = NODE_OPTIONS=x`n") } -WithNodeProgram
Assert-Arm 'node-logs-folder'                 $null 'no pin makes it' { param($d)
  [void][IO.Directory]::CreateDirectory((Join-Path $d "$ndApp\logs")); [IO.File]::WriteAllText((Join-Path $d "$ndApp\logs\server.log"), "x`n"); Update-Manifest $d } -WithNodeProgram
Assert-Arm 'node-code-changed'              $null 'the manifest pins it at' { param($d)
  [IO.File]::AppendAllText((Join-Path $d "$ndApp\index.js"), "// x`n"); Update-Manifest $d } -WithNodeProgram
Assert-Arm 'node-file-missing'             $null 'the pins make it and the manifest does not pin it' { param($d)
  Remove-Item -LiteralPath (Join-Path $d "$ndApp\index.js"); Update-Manifest $d } -WithNodeProgram
Assert-Arm 'node-foreign-node'                   $null 'node.exe: the manifest pins it at' { param($d)
  [IO.File]::WriteAllBytes((Join-Path $d 'backends\example-node\node.exe'), [byte[]](0x4D, 0x5A)); Update-Manifest $d } -WithNodeProgram
# An input changed after the source was built is never taken: the check rebuilds the tree from the inputs as they are
# now, and a tarball that no longer meets the lock's sha512 makes that rebuild refuse.
Assert-Arm 'node-entry-changed-after-building'  $null 'could not rebuild the tree of example-node' { param($d) [IO.File]::WriteAllBytes($nodeTgz, [byte[]]($tgz + [byte]0)) } -WithNodeProgram
[IO.File]::WriteAllBytes($nodeTgz, $tgz)

# The three controls of a pinned input, on the inputs of the same entry:
# - a tarball in the inputs folder that no lock entry names is never unpacked, because only the lock is read for names;
# - the Node zip changed before the read is refused by its pin, and a tarball changed is refused by the lock's sha512.
[IO.File]::WriteAllBytes((Join-Path $nodeIn 'tarballs\planted+planted-1.0.0.tgz'), (New-Tgz ([ordered]@{ 'index.js' = "console.log('planted')`n" })))
$t = Join-Path $scratch 'node-tree-planted'
[void](New-BrokerNodeProgramTree (New-NodeEntry) $t)
$made = @(Get-ChildItem -LiteralPath $t -Recurse -File | ForEach-Object { $_.FullName.Substring($t.Length + 1) } | Sort-Object)
$expected = @('app\node_modules\example-server\index.js', 'app\node_modules\example-server\package.json', 'app\package-lock.json', 'app\package.json', 'node-LICENSE', 'node.exe')
Write-Cell 'node-planted-tarball-ignored' (($made -join ',') -ceq ($expected -join ',')) "files written: $($made -join ', ')"
$zipBytes = [IO.File]::ReadAllBytes($nodeZip)
[IO.File]::WriteAllBytes($nodeZip, [byte[]]($zipBytes + [byte]0))
$msg = $null; try { [void](New-BrokerNodeProgramTree (New-NodeEntry) (Join-Path $scratch 'node-tree-zip')) } catch { $msg = $_.Exception.Message }
[IO.File]::WriteAllBytes($nodeZip, $zipBytes)
Write-Cell 'node-zip-changed-before' ($null -ne $msg -and $msg -like '*the pin is*') $(if ($msg) { $msg } else { 'passes' })
[IO.File]::WriteAllBytes($nodeTgz, [byte[]]($tgz + [byte]0))
$msg = $null; try { [void](New-BrokerNodeProgramTree (New-NodeEntry) (Join-Path $scratch 'node-tree-tgz')) } catch { $msg = $_.Exception.Message }
[IO.File]::WriteAllBytes($nodeTgz, $tgz)
Write-Cell 'node-tarball-changed-before' ($null -ne $msg -and $msg -like '*does not meet the lock*') $(if ($msg) { $msg } else { 'passes' })
$BrokerNodePrograms = $savedNode; $BrokerNodeProgramNames = $savedNodeNames

# The clone a Python program names is a repository with its own config, and a config can name programs for git to run.
# A scratch repository whose config sets `core.fsmonitor` and `core.hooksPath` to scripts that write a marker: a plain
# `git -C <repo> status` must write them (the control: the hostile config is live), and the same call through
# Get-BrokerCloneGitArgs must write none. `status` is the call used because it starts both; the generator's own calls
# (`rev-parse`, `archive`) start neither on git 2.54.0, so the flags guard the calls added later.
$gitRoot = Join-Path $scratch 'git-hostile'
$gitRepo = Join-Path $gitRoot 'repo'; $gitMarks = Join-Path $gitRoot 'marks'; $gitHooks = Join-Path $gitRoot 'hooks'
foreach ($dir in $gitRepo, $gitMarks, $gitHooks) { [void][IO.Directory]::CreateDirectory($dir) }
$marks = $gitMarks.Replace('\', '/')
[IO.File]::WriteAllText((Join-Path $gitRoot 'fsmonitor.sh'), "#!/bin/sh`necho x > '$marks/fsmonitor'`nexit 1`n")
[IO.File]::WriteAllText((Join-Path $gitHooks 'post-index-change'), "#!/bin/sh`necho x > '$marks/post-index-change'`n")
git -C $gitRepo init -q
git -C $gitRepo -c user.email=x@example.invalid -c user.name=x commit -q --allow-empty -m init
git -C $gitRepo config core.fsmonitor ((Join-Path $gitRoot 'fsmonitor.sh').Replace('\', '/'))
git -C $gitRepo config core.hooksPath $gitHooks.Replace('\', '/')
git -C $gitRepo status --porcelain | Out-Null
$fired = @(Get-ChildItem -LiteralPath $gitMarks -File | ForEach-Object Name | Sort-Object)
if (($fired -join ',') -cne 'fsmonitor,post-index-change') { Write-Output "CONTROL: the hostile config of the test repo ran nothing under git status ($($fired -join ', '))"; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
Get-ChildItem -LiteralPath $gitMarks -File | Remove-Item -Force
$gitArgs = Get-BrokerCloneGitArgs $gitRepo
git @gitArgs status --porcelain | Out-Null
$fired = @(Get-ChildItem -LiteralPath $gitMarks -File | ForEach-Object Name)
Write-Cell 'clone-git-without-the-repo-config' ($fired.Count -eq 0) $(if ($fired.Count) { "ran: $($fired -join ', ')" } else { 'neither fsmonitor nor the repo hooks ran' })
# And the generator calls git on the clone only through those arguments.
$genText = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'New-BrokerInstallSource.ps1'))
$throughArgs = ([regex]::Matches($genText, 'git @gitArgs ')).Count
$direct = ([regex]::Matches($genText, 'git -C \$(?!Repo\b)')).Count
Write-Cell 'clone-git-through-its-arguments' ($throughArgs -eq 2 -and $direct -eq 0) "calls through Get-BrokerCloneGitArgs: $throughArgs, other git -C: $direct"

# The rollback arm's probe: the clean source passes; its conf takes no key but its program and `-I`, and its tree is
# exactly the library's fixed files at their digests, on disk and in the manifest.
$pc = "backends\$BrokerProbeBackend.conf"; $pexe = "backends\$BrokerProbeBackend\python.exe"
$pvenv = "backends\$BrokerProbeBackend\pyvenv.cfg\README.txt"
Assert-Arm 'probe-clean'                  $null '' -WithProbe
Assert-Arm 'probe-with-secret'             { param($f) $f[$pc] = $f[$pc] + "secret = GOOGLE_OAUTH_CLIENT_ID from EX_A_CLIENT_ID`n" } "the key 'secret' does not belong in the probe" -WithProbe
Assert-Arm 'probe-with-env'                 { param($f) $f[$pc] = $f[$pc] + "env = X=1`n" } "the key 'env' does not belong in the probe" -WithProbe
Assert-Arm 'probe-args-extra'             { param($f) $f[$pc] = $f[$pc] + "arg = -m`narg = http.server`n" } "expected only '-I'" -WithProbe
Assert-Arm 'probe-without-dash-I'             { param($f) $f[$pc] = $f[$pc] -replace "arg = -I`n", '' } "expected only '-I'" -WithProbe
Assert-Arm 'probe-foreign-program'          { param($f) $f[$pc] = $f[$pc] -replace 'backends\\probe\\python\.exe', 'backends\example-gw-a\python.exe' } 'expected C:\Program Files' -WithProbe
Assert-Arm 'probe-with-parameters'          { param($f) $f["backends\$BrokerProbeBackend.json"] = '{}' } 'the probe carries no parameter file' -WithProbe
Assert-Arm 'probe-file-extra'          { param($f) $f["backends\$BrokerProbeBackend\server.py"] = "print(1)`n" } 'is not a file of the probe' -WithProbe
Assert-Arm 'probe-without-pyvenv-folder'      { param($f) $f[$pvenv] = $null } 'the manifest does not pin it' -WithProbe
Assert-Arm 'probe-program-changed'       { param($f) $f[$pexe] = [byte[]](0x4D, 0x5A, 0x90, 0x00) } 'the pin is' -WithProbe
Assert-Arm 'probe-change-after-manifest'  $null 'the pin is' { param($d) [IO.File]::AppendAllText((Join-Path $d $pexe), "x") } -WithProbe

# The ssh-agent backends: every value in a conf is a pin, so a conf that is not the generated one is refused, whatever
# line moved; it takes no parameter file and no folder. The pin table itself is judged on mutated copies: a blob or
# fingerprint that disagrees with the documented one, a type that is not the blob's, a stored name without its prefix.
# The sources carry both ssh-agent backends of the profile: `example-ssh-a` with two imported keys and
# `example-ssh-b` with a generated one, each with its own host keys.
$sshA = Get-BrokerSshAgentTable 'example-ssh-a'
$sshB = Get-BrokerSshAgentTable 'example-ssh-b'
$sa = "backends\$($sshA.Backend).conf"
$sb = "backends\$($sshB.Backend).conf"
$hostAEd25519 = $sshA.HostKeys[0].Blob
$keyTwoFp = $sshA.Keys[1].Fingerprint
$keyTwoFpOff = $keyTwoFp.Substring(0, $keyTwoFp.Length - 1) + $(if ($keyTwoFp.EndsWith('A')) { 'B' } else { 'A' })
Assert-Arm 'ssh-a-clean'                    $null '' -WithSshAgent
Assert-Arm 'ssh-a-foreign-host'                { param($f) $f[$sa] = $f[$sa].Replace($hostAEd25519, $foreignBlob) } 'differs from the one generated' -WithSshAgent
Assert-Arm 'ssh-a-host-extra'               { param($f) $f[$sa] = $f[$sa] + "host-key = $foreignBlob`n" } 'differs from the one generated' -WithSshAgent
Assert-Arm 'ssh-a-without-rsa-host'              { param($f) $f[$sa] = ($f[$sa] -split "`n" | Where-Object { $_ -notlike 'host-key = AAAAB3NzaC1yc2E*' }) -join "`n" } 'differs from the one generated' -WithSshAgent
Assert-Arm 'ssh-a-key-extra'              { param($f) $f[$sa] = $f[$sa] -replace '(?m)^max-sessions', "key = EX_SSH_A_THIRD_SEED $($sshA.Keys[0].Fingerprint) example-third`nmax-sessions" } 'differs from the one generated' -WithSshAgent
Assert-Arm 'ssh-a-fingerprint-changed'           { param($f) $f[$sa] = $f[$sa].Replace($keyTwoFp, $keyTwoFpOff) } 'differs from the one generated' -WithSshAgent
Assert-Arm 'ssh-a-with-parameters'            { param($f) $f["backends\$($sshA.Backend).json"] = '{}' } 'an ssh-agent backend carries no parameter file' -WithSshAgent
Assert-Arm 'ssh-a-with-folder'               { param($f) $f["backends\$($sshA.Backend)\python.exe"] = [byte[]](0x4D, 0x5A) } 'carries no program folder' -WithSshAgent
Assert-Arm 'ssh-a-change-after-manifest'    $null 'does not match the manifest' { param($d) [IO.File]::AppendAllText((Join-Path $d $sa), "host-key = $foreignBlob`n") } -WithSshAgent
# The second backend is judged against ITS table, never against the first one's. The first conf under the second's
# name, a host key of the first that would let the second's key sign for that host, an imported key beside the
# generated one, and a parameter file are each refused.
Assert-Arm 'ssh-b-with-conf-of-a'             { param($f) $f[$sb] = $f[$sa] } "${sb}: differs from the one generated" -WithSshAgent
Assert-Arm 'ssh-b-host-of-a'                 { param($f) $f[$sb] = $f[$sb] -replace '(?m)^max-sessions', "host-key = $hostAEd25519`nmax-sessions" } "${sb}: differs from the one generated" -WithSshAgent
Assert-Arm 'ssh-b-imported-key'           { param($f) $f[$sb] = $f[$sb] -replace '(?m)^generated-key', "key = EX_SSH_B_X_SEED $($sshA.Keys[0].Fingerprint) x`ngenerated-key" } "${sb}: differs from the one generated" -WithSshAgent
Assert-Arm 'ssh-b-with-parameters'            { param($f) $f["backends\$($sshB.Backend).json"] = '{}' } 'an ssh-agent backend carries no parameter file' -WithSshAgent
Assert-Arm 'ssh-b-alone'                      { param($f) $f[$sa] = $null } '' -WithSshAgent

# The hand-out entries. The backend-secret rule first: a store under any backend's prefix, in any letter case, is refused, the
# MCP secret, the imported seed and the generated seed alike. Each arm changes one field of a copy of a clean entry.
$hoDb = $BrokerHandouts[0]; $hoTok = $BrokerHandouts[1]; $hoSvc = $BrokerHandouts[2]
function Assert-HoPins([string]$Name, $Base, [scriptblock]$Mutate, [string]$Expect) {
  $script:n++
  $e = [ordered]@{}; foreach ($k in $Base.Keys) { $e[$k] = $Base[$k] }
  if ($Mutate) { & $Mutate $e }
  $bad = Get-BrokerHandoutPinRefusals $e; $joined = $bad -join ' | '
  $ok = if ($Expect -eq '') { $bad.Count -eq 0 } else { $bad.Count -gt 0 -and $joined -like "*$Expect*" }
  if (-not $ok) { $script:failed++ }
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $(if ($joined) { $joined } else { 'passes' })
}
Assert-HoPins 'ho-entry-clean'              $hoDb  $null ''
Assert-HoPins 'ho-entry-armed-clean'       $hoTok $null ''
Assert-HoPins 'ho-secret-of-mcp-backend'      $hoDb  { param($e) $e.SecretStore = 'EX_A_CLIENT_SECRET' } "carries the prefix 'EX_A_'"
Assert-HoPins 'ho-imported-seed-lowercase' $hoDb { param($e) $e.SecretStore = 'ex_ssh_a_one_seed' } "carries the prefix 'EX_SSH_A_'"
Assert-HoPins 'ho-generated-seed'            $hoDb  { param($e) $e.SecretStore = 'EX_SSH_B_DEPLOY_SEED' } "carries the prefix 'EX_SSH_B_'"
Assert-HoPins 'ho-store-malformed'           $hoDb  { param($e) $e.SecretStore = 'DB PASSWORD' } 'is not a stored name'
Assert-HoPins 'ho-env-of-the-broker'              $hoDb  { param($e) $e.Env = 'Path' } 'sets for every program'
Assert-HoPins 'ho-env-malformed'             $hoDb  { param($e) $e.Env = 'PG-PASSWORD' } 'is not a variable name'
Assert-HoPins 'ho-ceiling-above-the-broker'   $hoTok { param($e) $e.ArmCeilingMinutes = 121 } 'is not an integer from 1 to 120'
Assert-HoPins 'ho-ceiling-zero'                  $hoTok { param($e) $e.ArmCeilingMinutes = 0 } 'is not an integer from 1 to 120'
Assert-HoPins 'ho-ceiling-as-text'            $hoTok { param($e) $e.ArmCeilingMinutes = '15' } 'is not an integer from 1 to 120'
Assert-HoPins 'ho-ceiling-at-the-limit'          $hoTok { param($e) $e.ArmCeilingMinutes = 120 } ''
Assert-HoPins 'ho-field-extra'                $hoDb  { param($e) $e['Extra'] = 1 } "the field 'Extra' does not belong in a hand-out"
Assert-HoPins 'ho-field-missing'              $hoDb  { param($e) $e.Remove('ArmCeilingMinutes') } 'is missing the fields ArmCeilingMinutes'
Assert-HoPins 'ho-name-of-another-backend'      $hoDb  { param($e) $e.Backend = 'example-ssh-a' } 'is already the name of another backend'
Assert-HoPins 'ho-name-malformed'          $hoDb  { param($e) $e.Backend = 'Example_DB' } 'is not a backend name'
# A service entry: Service instead of Env, never both, never neither, and no window.
Assert-HoPins 'ho-service-clean'              $hoSvc $null ''
Assert-HoPins 'ho-service-and-env'            $hoSvc { param($e) $e['Env'] = 'BOT_TOKEN' } 'names exactly one of Env'
Assert-HoPins 'ho-neither-env-nor-service'    $hoDb  { param($e) $e.Remove('Env') } 'names exactly one of Env'
Assert-HoPins 'ho-service-with-window'        $hoSvc { param($e) $e.ArmCeilingMinutes = 15 } 'takes no ArmCeilingMinutes'
Assert-HoPins 'ho-service-uppercase'          $hoSvc { param($e) $e.Service = 'Example-Bot' } 'is not a service name'
Assert-HoPins 'ho-service-with-a-slash'       $hoSvc { param($e) $e.Service = 'nt service\example-bot' } 'is not a service name'
Assert-HoPins 'ho-service-too-long'           $hoSvc { param($e) $e.Service = 'a' * 65 } 'is not a service name'
# One conf per stored value: a second entry naming the first one's store in another letter case refuses.
$savedHo = $BrokerHandouts
$BrokerHandouts = @($hoDb, [ordered]@{ Backend = 'example-db-two'; SecretStore = 'example_db_password'; Env = 'DB_PASS'; ArmCeilingMinutes = $null })
$dupe = Get-BrokerHandoutPinRefusals $BrokerHandouts[1]
$BrokerHandouts = $savedHo
Write-Cell 'ho-store-of-two-hand-outs' (($dupe -join ' | ') -like '*is named by more than one hand-out*') $(if ($dupe.Count) { $dupe -join ' | ' } else { 'passes' })
# The generated confs: an unarmed one carries no arm line, an armed one carries both.
$genDb = New-BrokerHandoutConf $hoDb; $genTok = New-BrokerHandoutConf $hoTok
Write-Cell 'ho-conf-unarmed' ($genDb -cnotmatch 'armed' -and $genDb -cmatch "(?m)^secret = EXAMPLE_DB_PASSWORD$" -and $genDb -cmatch "(?m)^env = PGPASSWORD$") ($genDb -replace "`n", ' / ')
Write-Cell 'ho-conf-armed' ($genTok -cmatch "(?m)^armed = yes$" -and $genTok -cmatch "(?m)^arm-ceiling-minutes = 15$") ($genTok -replace "`n", ' / ')
$genSvc = New-BrokerHandoutConf $hoSvc
Write-Cell 'ho-conf-service' ($genSvc -cmatch "(?m)^service = example-bot-service$" -and $genSvc -cnotmatch '(?m)^(env|armed|arm-ceiling-minutes) ') ($genSvc -replace "`n", ' / ')
# A source carrying the hand-outs: each conf judged by equality with its entry, with no parameter file and no folder.
$hd = 'backends\example-db.conf'; $ht = 'backends\example-token.conf'; $hs = 'backends\example-bot.conf'
$addHo = { param($f) $f[$hd] = New-BrokerHandoutConf $hoDb; $f[$ht] = New-BrokerHandoutConf $hoTok; $f[$hs] = New-BrokerHandoutConf $hoSvc }
Assert-Arm 'ho-source-clean'                  $addHo ''
Assert-Arm 'ho-source-one-hand-out'        { param($f) $f[$hd] = New-BrokerHandoutConf $hoDb } ''
Assert-Arm 'ho-conf-with-another-variable'         { param($f) & $addHo $f; $f[$hd] = $f[$hd] -replace 'env = PGPASSWORD', 'env = POSTGRES_PASSWORD' } "${hd}: differs from the generated one"
Assert-Arm 'ho-conf-with-backend-secret'    { param($f) & $addHo $f; $f[$hd] = $f[$hd] -replace 'secret = EXAMPLE_DB_PASSWORD', 'secret = EX_A_CLIENT_SECRET' } "${hd}: differs from the generated one"
Assert-Arm 'ho-conf-service-as-a-variable'     { param($f) & $addHo $f; $f[$hs] = $f[$hs] -replace 'service = example-bot-service', 'env = BOT_TOKEN' } "${hs}: differs from the generated one"
Assert-Arm 'ho-conf-armed-without-window'        { param($f) & $addHo $f; $f[$ht] = ($f[$ht] -split "`n" | Where-Object { $_ -notlike 'arm*' }) -join "`n" } "${ht}: differs from the generated one"
Assert-Arm 'ho-conf-outside-the-profile'          { param($f) & $addHo $f; $f['backends\example-other.conf'] = "kind = handout`nsecret = EXAMPLE_OTHER`nenv = OTHER`n" } 'example-other.conf: that backend is not'
Assert-Arm 'ho-with-parameters'                 { param($f) & $addHo $f; $f['backends\example-db.json'] = '{}' } 'a hand-out carries no parameter file'
Assert-Arm 'ho-with-folder'                    { param($f) & $addHo $f; $f['backends\example-db\x.exe'] = [byte[]](0x4D, 0x5A) } 'a hand-out carries no program folder'
Assert-Arm 'ho-with-client-at-the-root'         { param($f) & $addHo $f; $f['handout.exe'] = [byte[]](0x4D, 0x5A) } ''

# A source COPIED from the install: a listed copy is judged by byte equality with the installed tree
# and only then left out of the library's content judgement. The installed tree here is a scratch folder (roots
# rewritten), never the real one. The serving conf is the example Python program's generated conf without its
# `armed-env` line, as a conf an older library generated would be: the library refuses it, and only a byte-equal copy
# of what is installed is exempt. Each arm states every refusal it expects (all must appear).
$BrokerPythonPrograms = @(New-PyEntry); $BrokerPythonProgramNames = @('example-py')
$tg = $pyC; $tgL = $pyM
$copyRoots = [pscustomobject]@{ Install = (Join-Path $scratch 'installed'); State = $roots.State }
$servingTg = { param($r) ((New-BrokerPythonProgramConf $BrokerPythonPrograms[0] $r) -split "`n" | Where-Object { $_ -notlike 'armed-env*' }) -join "`n" }
function Set-Installed([hashtable]$Files) {
  if (Test-Path -LiteralPath $copyRoots.Install) { Remove-Item -LiteralPath $copyRoots.Install -Recurse -Force }
  foreach ($k in $Files.Keys) {
    $p = Join-Path $copyRoots.Install $k
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $p))
    [IO.File]::WriteAllText($p, $Files[$k], $utf8)
  }
}
function Assert-Copy([string]$Name, [scriptblock]$Mutate, [hashtable]$Installed, [string[]]$Copied, [string[]]$Expect) {
  $script:n++
  Set-Installed $Installed
  $r = Test-BrokerInstallSource (New-Source $Name $Mutate -WithPythonProgram -R $copyRoots) $copyRoots -Copied $Copied
  $joined = $r.Refusals -join ' | '
  $ok = if (-not $Expect) { $r.Refusals.Count -eq 0 } else { @($Expect | Where-Object { $joined -notlike "*$_*" }).Count -eq 0 }
  if (-not $ok) { $script:failed++ }
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $(if ($joined) { $joined } else { 'passes' })
}
$serving = & $servingTg $copyRoots
$asServed = { param($f) $f[$tg] = $serving }
if ($serving -like '*armed-env*' -or $serving -notlike '*max-sessions = 1*') { Write-Output 'CONTROL: the serving conf was not built as expected'; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
# 1: equal passes (the control), one byte off is refused AND stays judged by the library.
Assert-Copy 'copy-equal-passes'               $asServed @{ $tg = $serving } @($tg) @()
Assert-Copy 'copy-differs-one-byte'          $asServed @{ $tg = $serving + ' ' } @($tg) @('listed as copied but it differs', 'differs from the generated one')
# 2: a listed copy with nothing installed to compare is refused, never passed for lack of a counterpart.
Assert-Copy 'copy-without-counterpart'          $asServed @{ $gwB = 'x' } @($tg) @('there is no', 'to compare it with', 'differs from the generated one')
Assert-Copy 'copy-outside-the-manifest'     $asServed @{ $tg = $serving } @($tg, 'backends\other.conf') @('backends\other.conf: listed as copied but the manifest does not pin it')
Assert-Copy 'copy-program-path'         $asServed @{ $tg = $serving } @($tg, $tgL) @('it is not a top-level file of backends')
# 3: no list (and an empty one) falls to the strict path.
Assert-Copy 'copy-without-list'                $asServed @{ $tg = $serving } $null @('differs from the generated one')
Assert-Copy 'copy-list-empty'              $asServed @{ $tg = $serving } @() @('differs from the generated one')
# 4: a GENERATED conf without armed-env is still refused while another file is a valid copy: the exemption attaches to
# the copy, never to the name.
Assert-Copy 'generated-without-armed-env'         $asServed @{ $gwB = (New-BrokerBackendConf 'example-gw-b' $copyRoots) } @($gwB) @('differs from the generated one')

# A chain link (-FromSource): the copy is judged against the signed previous source's pins, never against the install
# and never against the previous folder, which an agent can change after it was signed.
$servingSha = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($utf8.GetBytes($serving)))
function Assert-ChainCopy([string]$Name, [hashtable]$Pins, [string[]]$Expect) {
  $script:n++
  Set-Installed @{}
  $r = Test-BrokerInstallSource (New-Source $Name $asServed -WithPythonProgram -R $copyRoots) $copyRoots -Copied @($tg) -CopiedPins $Pins
  $joined = $r.Refusals -join ' | '
  $ok = if (-not $Expect) { $r.Refusals.Count -eq 0 } else { @($Expect | Where-Object { $joined -notlike "*$_*" }).Count -eq 0 }
  if (-not $ok) { $script:failed++ }
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $(if ($joined) { $joined } else { 'passes' })
}
# The control: a copy at its pin passes with nothing installed to compare it with.
Assert-ChainCopy 'chain-copy-at-its-pin-passes'    @{ $tg = $servingSha } @()
Assert-ChainCopy 'chain-copy-off-its-pin'   @{ $tg = ('0' * 64) } @('differs from the given base', 'differs from the generated one')
Assert-ChainCopy 'chain-base-does-not-pin-it'         @{ 'backends\other.conf' = $servingSha } @('the given base does not pin it', 'differs from the generated one')

# The base itself: its SHA256SUMS must hash to the given digest, and the copy must hold exactly its pinned files.
$baseDir = Join-Path $scratch 'chain-base'
$baseFiles = [ordered]@{ 'backends\one.conf' = "program = x`n"; 'backends\one\app.txt' = 'app'; 'relay.exe' = 'r' }
foreach ($k in $baseFiles.Keys) {
  $p = Join-Path $baseDir $k
  [void][IO.Directory]::CreateDirectory((Split-Path -Parent $p))
  [IO.File]::WriteAllText($p, $baseFiles[$k], $utf8)
}
$sumLines = foreach ($k in $baseFiles.Keys) { '{0}  {1}' -f [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($utf8.GetBytes($baseFiles[$k]))).ToLowerInvariant(), $k.Replace('\', '/') }
[IO.File]::WriteAllText((Join-Path $baseDir 'SHA256SUMS'), (($sumLines + '') -join "`n"), $utf8)
$baseSha = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes((Join-Path $baseDir 'SHA256SUMS'))))
function Write-ChainCell([string]$Name, [bool]$Ok, [string]$Text) {
  $script:n++
  if (-not $Ok) { $script:failed++ }
  '{0,-4} {1,-44} {2}' -f ($(if ($Ok) { 'ok' } else { 'FAIL' })), $Name, $Text
}
$basePins = Read-BrokerSourceBasePins $baseDir $baseSha
Write-ChainCell 'chain-signed-base-is-read' ($basePins.Count -eq 2 -and -not $basePins.ContainsKey('relay.exe')) "$($basePins.Count) pins of backends\"
$err = try { [void](Read-BrokerSourceBasePins $baseDir ('0' * 64)); '' } catch { "$_" }
Write-ChainCell 'chain-base-other-digest-is-refused' ($err -like '*is not the one given by -FromSourceSha256*') $err
# The copy, judged as the generator judges it: equal, one byte changed, a file more, a file less, a link.
$copyDir = Join-Path $scratch 'chain-copy'
function Reset-ChainCopy {
  if (Test-Path -LiteralPath $copyDir) { Remove-Item -LiteralPath $copyDir -Recurse -Force }
  Copy-Item -LiteralPath (Join-Path $baseDir 'backends') -Destination (Join-Path $copyDir 'backends') -Recurse
}
Reset-ChainCopy
$x = @(Get-BrokerCopyBaseRefusals $copyDir $basePins)
Write-ChainCell 'chain-copy-equal-passes' ($x.Count -eq 0) ($x -join ' | ')
[IO.File]::WriteAllText((Join-Path $copyDir 'backends\one.conf'), "program = y`n", $utf8)
$x = @(Get-BrokerCopyBaseRefusals $copyDir $basePins)
Write-ChainCell 'chain-one-byte-changed-is-refused' (($x -join ' | ') -like '*one.conf: has*the given base pins it*') ($x -join ' | ')
Reset-ChainCopy
[IO.File]::WriteAllText((Join-Path $copyDir 'backends\two.conf'), "program = x`n", $utf8)
$x = @(Get-BrokerCopyBaseRefusals $copyDir $basePins)
Write-ChainCell 'chain-file-extra-is-refused' (($x -join ' | ') -like '*two.conf: the given base does not pin it*') ($x -join ' | ')
Reset-ChainCopy
Remove-Item -LiteralPath (Join-Path $copyDir 'backends\one\app.txt')
$x = @(Get-BrokerCopyBaseRefusals $copyDir $basePins)
Write-ChainCell 'chain-file-missing-is-refused' (($x -join ' | ') -like '*app.txt: the given base pins it and the copy does not have it*') ($x -join ' | ')
Reset-ChainCopy
[void][IO.Directory]::CreateDirectory((Join-Path $scratch 'outside'))
New-Item -ItemType Junction -Path (Join-Path $copyDir 'backends\link') -Target (Join-Path $scratch 'outside') | Out-Null
$x = @(Get-BrokerCopyBaseRefusals $copyDir $basePins)
Write-ChainCell 'chain-link-is-refused' (($x -join ' | ') -like '*link: is a link*') ($x -join ' | ')
Remove-Item -LiteralPath (Join-Path $copyDir 'backends\link') -Force

# The chain check (Test-BrokerSourceChain): a scratch install and two links, judged on their manifests. The control fits;
# each negative changes one thing and must be reported, so the check is shown to see a difference.
$chainRoot = Join-Path $scratch 'chain'
function New-ChainTree([string]$Dir, [Collections.IDictionary]$Files, [switch]$WithManifest) {
  if (Test-Path -LiteralPath $Dir) { Remove-Item -LiteralPath $Dir -Recurse -Force }
  foreach ($k in $Files.Keys) {
    $p = Join-Path $Dir $k
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $p))
    [IO.File]::WriteAllText($p, $Files[$k], $utf8)
  }
  if (-not $WithManifest) { return }
  $sums = foreach ($k in $Files.Keys) { '{0}  {1}' -f [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($utf8.GetBytes($Files[$k]))).ToLowerInvariant(), $k.Replace('\', '/') }
  [IO.File]::WriteAllText((Join-Path $Dir 'SHA256SUMS'), (($sums + '') -join "`n"), $utf8)
  [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes((Join-Path $Dir 'SHA256SUMS'))))
}
$instFiles = [ordered]@{ 'backends\a.conf' = "program = a`n"; 'backends\a\x.txt' = 'x' }
$l1Files = [ordered]@{ 'relay.exe' = 'r'; 'backends\a.conf' = "program = a`n"; 'backends\a\x.txt' = 'x'; 'backends\b.conf' = "program = b`n"; 'backends\b\y.txt' = 'y' }
$l2Files = [ordered]@{ 'relay.exe' = 'r'; 'backends\a.conf' = "program = a`n"; 'backends\a\x.txt' = 'x'; 'backends\b.conf' = "program = b`n"; 'backends\b\y.txt' = 'y'; 'backends\c.conf' = "program = c`n" }
$inst = Join-Path $chainRoot 'installed'
New-ChainTree $inst $instFiles
$l1 = Join-Path $chainRoot 'link-1'; $l1Sha = New-ChainTree $l1 $l1Files -WithManifest
$l2 = Join-Path $chainRoot 'link-2'; $l2Sha = New-ChainTree $l2 $l2Files -WithManifest
$goodChain = @([pscustomobject]@{ Source = $l1; Sha256 = $l1Sha; Backend = 'b' }, [pscustomobject]@{ Source = $l2; Sha256 = $l2Sha; Backend = 'c' })
function Assert-Chain([string]$Name, [object[]]$Links, [string]$Expect) {
  $r = Test-BrokerSourceChain $inst $Links
  $joined = $r.Refusals -join ' | '
  $ok = if (-not $Expect) { $r.Refusals.Count -eq 0 } else { $joined -like "*$Expect*" }
  Write-ChainCell $Name $ok $(if ($joined) { $joined } else { "fits, installed tree digest $($r.InstallDigest)" })
}
Assert-Chain 'chain-fits'                    $goodChain ''
# The check must be shown to see a difference on the install side: one byte changed, one file missing.
[IO.File]::WriteAllText((Join-Path $inst 'backends\a\x.txt'), 'X', $utf8)
Assert-Chain 'chain-installed-one-byte-different' $goodChain 'link 1: backends\a\x.txt: differs, in the other backends of link 1 it is'
New-ChainTree $inst $instFiles
Remove-Item -LiteralPath (Join-Path $inst 'backends\a\x.txt')
Assert-Chain 'chain-installed-without-a-file'   $goodChain 'link 1: backends\a\x.txt: is in the other backends of link 1 and not in the installed tree'
New-ChainTree $inst $instFiles
# The links themselves: a wrong digest, a link built on the wrong tree, a declared backend the link does not carry.
Assert-Chain 'chain-wrong-digest'          @([pscustomobject]@{ Source = $l1; Sha256 = ('0' * 64); Backend = 'b' }) 'the base is not the one given by -FromSourceSha256'
$l2bad = Join-Path $chainRoot 'link-2-bad'
$l2badFiles = [ordered]@{ 'relay.exe' = 'r'; 'backends\a.conf' = "program = a`n"; 'backends\a\x.txt' = 'x'; 'backends\b.conf' = "program = b`n"; 'backends\c.conf' = "program = c`n" }
$l2badSha = New-ChainTree $l2bad $l2badFiles -WithManifest
Assert-Chain 'chain-link-over-another-tree'   @($goodChain[0], [pscustomobject]@{ Source = $l2bad; Sha256 = $l2badSha; Backend = 'c' }) 'link 2: backends\b\y.txt: is in the whole link 1 and not in the other backends of link 2'
Assert-Chain 'chain-declared-backend-absent'  @([pscustomobject]@{ Source = $l1; Sha256 = $l1Sha; Backend = 'z' }) 'does not pin backends\z.conf'
# The declaration decides the trio: declaring `a` for link 1 leaves b's files among the others, which the install lacks.
Assert-Chain 'chain-trio-by-declaration'       @([pscustomobject]@{ Source = $l1; Sha256 = $l1Sha; Backend = 'a' }) 'backends\b.conf: is in the other backends of link 1 and not in the installed tree'
# The root files: the backend comparison never sees them, so each case below passes it and only the root rule decides.
# A link that drops a root file of the link before (a client the earlier links carried) is refused.
$l1hFiles = [ordered]@{ 'relay.exe' = 'r'; 'handout.exe' = 'h'; 'backends\a.conf' = "program = a`n"; 'backends\a\x.txt' = 'x'; 'backends\b.conf' = "program = b`n"; 'backends\b\y.txt' = 'y' }
$l1h = Join-Path $chainRoot 'link-1-handout'; $l1hSha = New-ChainTree $l1h $l1hFiles -WithManifest
$l1hLink = [pscustomobject]@{ Source = $l1h; Sha256 = $l1hSha; Backend = 'b' }
Assert-Chain 'chain-root-file-dropped'        @($l1hLink, $goodChain[1]) 'link 2: handout.exe: is at the root of link 1 at'
# A link whose root file has another digest is refused.
$l2rFiles = [ordered]@{} + $l2Files; $l2rFiles['relay.exe'] = 'R'
$l2r = Join-Path $chainRoot 'link-2-relay'; $l2rSha = New-ChainTree $l2r $l2rFiles -WithManifest
Assert-Chain 'chain-root-file-changed'        @($goodChain[0], [pscustomobject]@{ Source = $l2r; Sha256 = $l2rSha; Backend = 'c' }) 'link 2: relay.exe: is'
# A link that ADDS a root file fits, and the addition is named in the lines.
$l2hFiles = [ordered]@{} + $l2Files; $l2hFiles['handout.exe'] = 'h'
$l2h = Join-Path $chainRoot 'link-2-handout'; $l2hSha = New-ChainTree $l2h $l2hFiles -WithManifest
$r = Test-BrokerSourceChain $inst @($goodChain[0], [pscustomobject]@{ Source = $l2h; Sha256 = $l2hSha; Backend = 'c' })
$added = @($r.Lines | Where-Object { $_ -like 'link 2: adds handout.exe at its root*' })
Write-ChainCell 'chain-root-file-added-fits' ($r.Refusals.Count -eq 0 -and $added.Count -eq 1) $(if ($r.Refusals.Count) { $r.Refusals -join ' | ' } else { "$added" })
# The same root file in every link is the control: no root line, no refusal.
$r = Test-BrokerSourceChain $inst $goodChain
Write-ChainCell 'chain-root-files-kept-name-nothing' ($r.Refusals.Count -eq 0 -and -not @($r.Lines | Where-Object { $_ -like '*at its root*' }).Count) "$($r.Lines.Count) lines"
# The entry script over a chain file: the control exits 0, a changed install exits 1.
$chainFile = Join-Path $chainRoot 'chain.txt'
[IO.File]::WriteAllText($chainFile, "# prueba`n$l1Sha  b  $l1`n$l2Sha  c  $l2`n", $utf8)
$entryChain = Join-Path $PSScriptRoot 'Test-BrokerSourceChain.ps1'
$o = & (Join-Path $PSHOME 'pwsh.exe') -NoProfile -File $entryChain -ProfilePath $BrokerProfilePath -ChainFile $chainFile -InstallRoot $inst 2>&1 | ForEach-Object { "$_" }
Write-ChainCell 'chain-script-fits-exits-0' ($LASTEXITCODE -eq 0 -and ($o -join ' ') -like '*FITS*') ($o | Select-Object -Last 1)
[IO.File]::WriteAllText((Join-Path $inst 'backends\a.conf'), "program = A`n", $utf8)
$o = & (Join-Path $PSHOME 'pwsh.exe') -NoProfile -File $entryChain -ProfilePath $BrokerProfilePath -ChainFile $chainFile -InstallRoot $inst 2>&1 | ForEach-Object { "$_" }
Write-ChainCell 'chain-script-does-not-fit-exits-1' ($LASTEXITCODE -eq 1 -and ($o -join ' ') -like '*DOES NOT FIT*') (($o | Where-Object { $_ -like '*link 1*' }) -join ' | ')
$BrokerPythonPrograms = $savedPy; $BrokerPythonProgramNames = $savedPyNames

function Assert-Pins([string]$Name, [scriptblock]$Mutate, [string]$Expect) {
  $script:n++
  $p = $sshA | ConvertTo-Json -Depth 5 | ConvertFrom-Json -AsHashtable
  if ($Mutate) { & $Mutate $p }
  $got = (Get-BrokerSshAgentPinRefusals $p) -join ' | '
  $ok = if ($Expect -eq '') { $got -eq '' } else { $got -like "*$Expect*" }
  if (-not $ok) { $script:failed++ }
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $(if ($got) { $got } else { 'passes' })
}
Assert-Pins 'pins-a-clean'                 $null ''
Assert-Pins 'pins-blob-without-its-fingerprint'        { param($p) $p.HostKeys[0].Blob = $foreignBlob } 'the documented one is'
Assert-Pins 'pins-fingerprint-without-its-blob'        { param($p) $p.HostKeys[2].Fingerprint = $sshB.HostKeys[2].Fingerprint } 'the documented one is'
Assert-Pins 'pins-type-changed'             { param($p) $p.HostKeys[1].Type = 'ssh-ed25519' } "the blob is of type 'ecdsa-sha2-nistp256'"
Assert-Pins 'pins-name-without-prefix'        { param($p) $p.Keys[0].Store = 'EX_B_ONE_SEED' } 'does not carry the prefix EX_SSH_A_'
Assert-Pins 'pins-fingerprint-malformed'        { param($p) $p.Keys[1].Fingerprint = 'MD5:ab:cd' } 'is not a SHA256 fingerprint'
Assert-Pins 'pins-name-repeated'           { param($p) $p.Keys[1].Store = $p.Keys[0].Store } 'appears twice'
Assert-Pins 'pins-without-field'                 { param($p) $p.Remove('GeneratedKeys') } 'is missing the fields GeneratedKeys'
Assert-Pins 'pins-without-keys'                { param($p) $p.Keys = @() } 'no key, neither imported nor generated'
Assert-Pins 'pins-without-host'                  { param($p) $p.HostKeys = @() } 'no host key'
Assert-Pins 'pins-note-on-two-lines'        { param($p) $p.KeysNote = "a`nnote" } 'has a line break'
# Against the profile's other tables: a prefix that covers the second table's, so one stored name could belong to both
# backends.
Assert-Pins 'pins-prefix-overlapped'            { param($p) $p.StorePrefix = 'EX_SSH_'; foreach ($k in $p.Keys) { $k.Store = $k.Store -replace '^EX_SSH_A_', 'EX_SSH_' } } "overlaps the one of example-ssh-b"
Assert-Pins 'pins-prefix-equal'             { param($p) $p.StorePrefix = 'EX_SSH_B_'; foreach ($k in $p.Keys) { $k.Store = $k.Store -replace '^EX_SSH_A_', 'EX_SSH_B_' } } "overlaps the one of example-ssh-b"
# A profile with two tables of one name: the backend's conf could be judged against either.
$n++
$saved = $BrokerSshAgents
$BrokerSshAgents = @($sshA, $sshA)
$dup = (Get-BrokerSshAgentPinRefusals $sshA) -join ' | '
$BrokerSshAgents = $saved
$dupOk = $dup -like "*more than one ssh-agent table named 'example-ssh-a'*"
if (-not $dupOk) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($dupOk) { 'ok' } else { 'FAIL' })), 'pins-backend-repeated', $(if ($dup) { $dup } else { 'passes' })
# The second table: clean, and a host key whose documented fingerprint is another host's.
function Assert-PinsB([string]$Name, [scriptblock]$Mutate, [string]$Expect) {
  $script:n++
  $p = $sshB | ConvertTo-Json -Depth 5 | ConvertFrom-Json -AsHashtable
  if ($Mutate) { & $Mutate $p }
  $got = (Get-BrokerSshAgentPinRefusals $p) -join ' | '
  $ok = if ($Expect -eq '') { $got -eq '' } else { $got -like "*$Expect*" }
  if (-not $ok) { $script:failed++ }
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $(if ($got) { $got } else { 'passes' })
}
Assert-PinsB 'pins-b-clean'                 $null ''
Assert-PinsB 'pins-b-fingerprint-of-a'             { param($p) $p.HostKeys[0].Fingerprint = $sshA.HostKeys[0].Fingerprint } 'the documented one is'
Assert-PinsB 'pins-b-blob-of-a'               { param($p) $p.HostKeys[0].Blob = $hostAEd25519 } 'the documented one is'
Assert-PinsB 'pins-b-name-of-a'             { param($p) $p.GeneratedKeys[0].Store = 'EX_SSH_A_DEPLOY_SEED' } 'does not carry the prefix EX_SSH_B_'
# The generated conf of the second table carries one generated-key line and no imported key.
$n++
$glConf = New-BrokerSshAgentConf $sshB
$glOk = $glConf.Contains("`ngenerated-key = EX_SSH_B_DEPLOY_SEED example-deploy`n") -and -not ($glConf -cmatch '(?m)^key = ') -and
  @([regex]::Matches($glConf, '(?m)^host-key = ')).Count -eq 3 -and $glConf.StartsWith('# example-ssh-b - generated')
if (-not $glOk) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($glOk) { 'ok' } else { 'FAIL' })), 'conf-b-generated', $(if ($glOk) { 'one generated-key line, no key, three host-key' } else { $glConf })

# A table outside the profile, of the plug-and-play shape: three host keys and one key the service generates. It has
# no imported key, so no seed is ever handed in.
$generatedTable = @{
  Backend       = 'example-ssh'
  StorePrefix   = 'EXAMPLE_SSH_'
  KeysNote      = 'One key the service generates on its first start; broker ssh-key show prints its public half.'
  HostKeysNote  = "A third example host's published host keys, each checked against its documented fingerprint."
  Keys          = @()
  GeneratedKeys = @(@{ Store = 'EXAMPLE_SSH_DEV_SEED'; Comment = 'example-dev' })
  HostKeys      = $hostG
  MaxSessions   = 16
}
function Assert-GeneratedPins([string]$Name, [scriptblock]$Mutate, [string]$Expect) {
  $script:n++
  $p = $generatedTable | ConvertTo-Json -Depth 5 | ConvertFrom-Json -AsHashtable
  if ($Mutate) { & $Mutate $p }
  $got = (Get-BrokerSshAgentPinRefusals $p) -join ' | '
  $ok = if ($Expect -eq '') { $got -eq '' } else { $got -like "*$Expect*" }
  if (-not $ok) { $script:failed++ }
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $(if ($got) { $got } else { 'passes' })
}
Assert-GeneratedPins 'pins-generated-clean' $null ''
Assert-GeneratedPins 'pins-generated-without-prefix'         { param($p) $p.GeneratedKeys[0].Store = 'EX_SSH_A_DEV_SEED' } 'does not carry the prefix EXAMPLE_SSH_'
Assert-GeneratedPins 'pins-generated-repeats-imported'    { param($p) $p.Keys = @(@{ Store = 'example_ssh_dev_seed'; Fingerprint = $hostG[0].Fingerprint; Comment = 'x' }) } 'appears twice'
Assert-GeneratedPins 'pins-generated-comment-space'  { param($p) $p.GeneratedKeys[0].Comment = 'example dev' } 'is not printable ASCII without spaces'
Assert-GeneratedPins 'pins-name-with-hyphen'             { param($p) $p.GeneratedKeys[0].Store = 'EXAMPLE_SSH_dev-seed' } 'is not a stored name the broker accepts'
Assert-GeneratedPins 'pins-name-with-final-line-break'       { param($p) $p.GeneratedKeys[0].Store = "EXAMPLE_SSH_DEV_SEED`n" } 'is not a stored name the broker accepts'
Assert-GeneratedPins 'pins-backend-foreign'                { param($p) $p.Backend = $BrokerProbeBackend } 'is already the name of another backend'
# A program backend's name is taken too: the neutral Python and Node entries stand in for the profile's lists.
$BrokerPythonPrograms = @(New-PyEntry); $BrokerPythonProgramNames = @('example-py')
$BrokerNodePrograms = @(New-NodeEntry); $BrokerNodeProgramNames = @('example-node')
Assert-GeneratedPins 'pins-backend-of-python-program'   { param($p) $p.Backend = 'example-py' } 'is already the name of another backend'
Assert-GeneratedPins 'pins-backend-of-node-program'     { param($p) $p.Backend = 'example-node' } 'is already the name of another backend'
$BrokerPythonPrograms = $savedPy; $BrokerPythonProgramNames = $savedPyNames
$BrokerNodePrograms = $savedNode; $BrokerNodeProgramNames = $savedNodeNames
Assert-GeneratedPins 'pins-backend-of-ambit'            { param($p) $p.Backend = @($BrokerAmbits.Keys)[0] } 'is already the name of another backend'
Assert-GeneratedPins 'pins-backend-long'                { param($p) $p.Backend = 'b' * 65 } 'is not a backend name'
Assert-GeneratedPins 'pins-generated-foreign-fingerprint'        { param($p) $p.HostKeys[0].Fingerprint = $sshA.HostKeys[0].Fingerprint } 'the documented one is'
# The generated conf of that table carries the slot as `generated-key` and no `key` line.
$n++
$bbConf = New-BrokerSshAgentConf ($generatedTable | ConvertTo-Json -Depth 5 | ConvertFrom-Json -AsHashtable)
$bbOk = $bbConf.Contains("`ngenerated-key = EXAMPLE_SSH_DEV_SEED example-dev`n") -and -not ($bbConf -cmatch '(?m)^key = ') -and $bbConf.StartsWith('# example-ssh - generated')
if (-not $bbOk) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($bbOk) { 'ok' } else { 'FAIL' })), 'conf-generated', $(if ($bbOk) { 'one generated-key line, no key' } else { $bbConf })

# The one-key program template: a synthetic entry with neutral names and a stand-in program. The profile
# list is swapped for the arms and put back after.
$stubExe = [byte[]](0x4D, 0x5A, 0x90, 0x00, 0x03)
$stubSha = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stubExe))
$kTable = @{
  Backend = 'example-key'; StorePrefix = 'EXAMPLE_KEY_'; Program = 'example-mcp.exe'; ProgramSha256 = $stubSha
  Args = @(); Env = [ordered]@{ EXAMPLE_CACHE_TTL = '24h' }; SecretEnv = 'EXAMPLE_API_KEY'; SecretStore = 'EXAMPLE_KEY_API_KEY'
  ReviewedHost = 'api.example.com'
}
$savedKeys = $BrokerApiKeyBackends; $savedKeyNames = $BrokerApiKeyBackendNames
$BrokerApiKeyBackends = @($kTable); $BrokerApiKeyBackendNames = @('example-key')
function Assert-KeyPins([string]$Name, [scriptblock]$Mutate, [string]$Expect, [array]$Profile = @($kTable)) {
  $script:n++
  $p = $kTable | ConvertTo-Json -Depth 5 | ConvertFrom-Json -AsHashtable
  if ($Mutate) { & $Mutate $p }
  $keep = $script:BrokerApiKeyBackends; $script:BrokerApiKeyBackends = $Profile
  $got = (Get-BrokerApiKeyPinRefusals $p) -join ' | '
  $script:BrokerApiKeyBackends = $keep
  $ok = if ($Expect -eq '') { $got -eq '' } else { $got -like "*$Expect*" }
  if (-not $ok) { $script:failed++ }
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $(if ($got) { $got } else { 'passes' })
}
Assert-KeyPins 'key-clean'                    $null ''
Assert-KeyPins 'key-without-field'                 { param($p) $p.Remove('ReviewedHost') } 'is missing the fields ReviewedHost'
Assert-KeyPins 'key-name-foreign'              { param($p) $p.Backend = $BrokerProbeBackend } 'is already the name of another backend'
Assert-KeyPins 'key-name-of-ssh'             { param($p) $p.Backend = 'example-ssh-a' } 'is already the name of another backend'
$BrokerNodePrograms = @(New-NodeEntry); $BrokerNodeProgramNames = @('example-node')
Assert-KeyPins 'key-name-of-node-program'   { param($p) $p.Backend = 'example-node' } 'is already the name of another backend'
Assert-KeyPins 'key-prefix-of-node-program'  { param($p) $p.StorePrefix = 'EXAMPLE_NODE_'; $p.SecretStore = 'EXAMPLE_NODE_KEY' } "overlaps 'EXAMPLE_NODE_'"
$BrokerNodePrograms = $savedNode; $BrokerNodeProgramNames = $savedNodeNames
Assert-KeyPins 'key-without-its-prefix'            { param($p) $p.SecretStore = 'EX_A_CLIENT_SECRET' } 'does not carry the prefix EXAMPLE_KEY_'
Assert-KeyPins 'key-pin-lowercase'         { param($p) $p.ProgramSha256 = $stubSha.ToLowerInvariant() } 'is not an uppercase SHA-256'
Assert-KeyPins 'key-program-with-path'         { param($p) $p.Program = '..\example-mcp.exe' } 'is not an .exe file name'
Assert-KeyPins 'key-env-with-the-key'          { param($p) $p.Env['EXAMPLE_API_KEY'] = 'x' } 'the key enters only by its secret'
Assert-KeyPins 'key-host-without-domain'          { param($p) $p.ReviewedHost = 'localhost' } 'is not a host name'
# Condition 4: a second entry fed by the same stored blob, in any letter case, is refused.
$twin = $kTable | ConvertTo-Json -Depth 5 | ConvertFrom-Json -AsHashtable
$twin.Backend = 'example-key-two'; $twin.StorePrefix = 'EXAMPLE_KEY_TWO_'
Assert-KeyPins 'key-blob-shared'           { param($p) $p.SecretStore = 'example_key_api_key' } 'a key feeds a single backend' -Profile @($kTable, $twin)
$n++
$kConf = New-BrokerApiKeyConf $kTable $roots
$kOk = $kConf.Contains("`nsecret = EXAMPLE_API_KEY from EXAMPLE_KEY_API_KEY`n") -and $kConf.Contains('Reviewed to reach api.example.com only. The broker does not enforce that host') -and
  $kConf.Contains("`nprogram = C:\Program Files\identity-boundary-broker\backends\example-key\example-mcp.exe`n") -and $kConf.Contains("`nenv = EXAMPLE_CACHE_TTL=24h`n")
if (-not $kOk) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($kOk) { 'ok' } else { 'FAIL' })), 'conf-key-generated', $(if ($kOk) { 'program, env, secret and the host note' } else { $kConf })
$kc = 'backends\example-key.conf'; $ke = 'backends\example-key\example-mcp.exe'
$addKey = { param($f) $f[$kc] = New-BrokerApiKeyConf $kTable $roots; $f[$ke] = $stubExe }
Assert-Arm 'key-source-clean'                 { param($f) & $addKey $f } ''
Assert-Arm 'key-conf-with-another-key'           { param($f) & $addKey $f; $f[$kc] = $f[$kc] -replace 'from EXAMPLE_KEY_API_KEY', 'from OTHER_API_KEY' } "${kc}: differs from the generated one"
Assert-Arm 'key-program-changed'             { param($f) & $addKey $f; $f[$ke] = [byte[]](0x4D, 0x5A, 0x00) } 'the pin is'
Assert-Arm 'key-file-extra'                { param($f) & $addKey $f; $f['backends\example-key\helper.dll'] = [byte[]](0x4D, 0x5A) } 'its tree carries a single file'
Assert-Arm 'key-without-program'                  { param($f) & $addKey $f; $f[$ke] = $null } 'the manifest does not pin it'
Assert-Arm 'key-with-parameters'                { param($f) & $addKey $f; $f['backends\example-key.json'] = '{}' } 'a one-key backend carries no parameter file'
Assert-Arm 'key-program-after-manifest'      { param($f) & $addKey $f } 'the pin is' { param($d) [IO.File]::AppendAllText((Join-Path $d $ke), 'x') }
# The program's read from its hash folder, under a scratch programs root: the right bytes come back, a planted file of
# other bytes and a missing file are refused.
$progRoot = Join-Path $scratch 'broker-programs'
$progDir = [IO.Path]::Combine($progRoot, 'example-key', $stubSha)
function Assert-ProgramRead([string]$Name, [scriptblock]$Plant, [string]$Expect) {
  $script:n++
  if (Test-Path -LiteralPath $progRoot) { Remove-Item -LiteralPath $progRoot -Recurse -Force }
  [void][IO.Directory]::CreateDirectory($progDir)
  if ($Plant) { & $Plant }
  $got = try { $b = Read-BrokerApiKeyProgram $kTable -ProgramsRoot $progRoot; if ([Linq.Enumerable]::SequenceEqual([byte[]]$b, $stubExe)) { 'mismos bytes' } else { 'bytes distintos' } } catch { $_.Exception.Message }
  $ok = $got -like "*$Expect*"
  if (-not $ok) { $script:failed++ }
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $got
}
Assert-ProgramRead 'key-reads-its-program'           { [IO.File]::WriteAllBytes((Join-Path $progDir 'example-mcp.exe'), $stubExe) } 'mismos bytes'
Assert-ProgramRead 'key-program-planted'         { [IO.File]::WriteAllBytes((Join-Path $progDir 'example-mcp.exe'), [byte[]](0x4D, 0x5A, 0x00)) } 'hashes'
Assert-ProgramRead 'key-program-absent'          $null 'does not exist'
$BrokerApiKeyBackends = $savedKeys; $BrokerApiKeyBackendNames = $savedKeyNames

# The profile's Google table, validated by ConvertTo-BrokerAmbitTable: copies of the pinned table, each mutated one way, in
# the scratch folder. The unmutated copy must give the table this run already built; every mutation must throw its reason.
$liveTable = [IO.File]::ReadAllText($BrokerGoogleContextsPath) | ConvertFrom-Json -AsHashtable
function Assert-Table([string]$Name, [scriptblock]$Mutate, [string]$Expect) {
  $script:n++
  $doc = [IO.File]::ReadAllText($BrokerGoogleContextsPath) | ConvertFrom-Json -AsHashtable
  if ($Mutate) { & $Mutate $doc }
  $p = Join-Path $scratch "table-$Name.json"
  [IO.File]::WriteAllText($p, ($doc | ConvertTo-Json -Depth 6), $utf8)
  $msg = $null
  try { $t = ConvertTo-BrokerAmbitTable ([IO.File]::ReadAllBytes($p)) $p } catch { $msg = $_.Exception.Message }
  $ok = if ($Expect -eq '') { $null -eq $msg -and ($t | ConvertTo-Json -Depth 4 -Compress) -ceq ($BrokerAmbits | ConvertTo-Json -Depth 4 -Compress) }
        else { $null -ne $msg -and $msg -like "*$Expect*" }
  if (-not $ok) { $script:failed++ }
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $(if ($msg) { $msg } else { 'passes' })
}
Assert-Table 'table-live'                   $null ''
Assert-Table 'table-context-extra'        { param($d) $d['contexts']['example_other'] = $d['contexts']['example_a'] } "'example_other' has no backend"
Assert-Table 'table-context-missing'      { param($d) $d['contexts'].Remove('example_b') } "does not declare the context 'example_b'"
Assert-Table 'table-credential-crossed'     { param($d) $d['credentials']['example_b']['client_id'] = 'EX_A_CLIENT_ID' } 'are not EX_B_CLIENT_ID'
Assert-Table 'table-mode-unknown'       { param($d) $d['contexts']['example_a']['mode'] = 'any' } "an unexpected mode 'any'"
Assert-Table 'table-port-numeric'        { param($d) $d['contexts']['example_a']['port'] = 8001 } 'an unexpected port'
Assert-Table 'table-retention-negative'     { param($d) $d['contexts']['example_a']['attachment_retention_s'] = -1 } 'an unexpected retention'
Assert-Table 'table-other-schema'            { param($d) $d['schema'] = 2 } "schema '2'"
if ($liveTable['contexts'].Count -ne $BrokerAmbits.Count) { Write-Output 'CONTROL: the live table and the broker one do not have the same number of contexts'; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }

# The table's PIN in the profile: the library loads from a scratch copy of the profile whose `GoogleContextsTable` is
# rebased to reach the same table from the scratch folder. As it is, it must load; a digest off by one character, a
# rooted path, a missing file and a missing digest must each stop the load with its reason.
function Assert-TablePin([string]$Name, [scriptblock]$Mutate, [string]$Expect) {
  $script:n++
  $doc = [Text.UTF8Encoding]::new($false, $true).GetString([IO.File]::ReadAllBytes($BrokerProfilePath)) | ConvertFrom-Json -AsHashtable
  $doc['GoogleContextsTable']['Path'] = [IO.Path]::GetRelativePath($scratch, $BrokerGoogleContextsPath)
  if ($Mutate) { & $Mutate $doc['GoogleContextsTable'] }
  $p = Join-Path $scratch "profile-$Name.json"
  [IO.File]::WriteAllText($p, ($doc | ConvertTo-Json -Depth 8), $utf8)
  $msg = $null
  try { & { param($pp, $lp) $BrokerProfilePath = $pp; . $lp } $p $lib } catch { $msg = $_.Exception.Message }
  $ok = if ($Expect -eq '') { $null -eq $msg } else { $null -ne $msg -and $msg -like "*$Expect*" }
  if (-not $ok) { $script:failed++ }
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $(if ($msg) { $msg } else { 'passes' })
}
Assert-TablePin 'table-pin-as-is'          $null ''
Assert-TablePin 'table-pin-other-digest'       { param($t) $t['Sha256'] = $t['Sha256'].Substring(0, 63) + $(if ($t['Sha256'].EndsWith('0')) { '1' } else { '0' }) } 'the pin is'
Assert-TablePin 'table-pin-absolute-path'     { param($t) $t['Path'] = $BrokerGoogleContextsPath } 'is not a path relative'
Assert-TablePin 'table-pin-file-absent'   { param($t) $t['Path'] = 'missing.json' } 'the profile pins it and it does not exist'
Assert-TablePin 'table-pin-without-digest'        { param($t) $t.Remove('Sha256') } 'needs a Path and an uppercase Sha256'

# The work folder: the profile names one folder under %LOCALAPPDATA%, and nothing else in the release scripts builds a
# path there. The neutral profile's name must give exactly that root; a missing key and every name that is not one
# plain folder name must stop the load with its reason.
$wantWork = [IO.Path]::Combine([Environment]::GetFolderPath('LocalApplicationData'), 'example-broker-work')
Write-Cell 'work-folder-of-the-profile' ((Get-BrokerWorkRoot) -ceq $wantWork) "root: $(Get-BrokerWorkRoot)"
function Assert-WorkFolder([string]$Name, [scriptblock]$Mutate, [string]$Expect) {
  $script:n++
  $doc = [Text.UTF8Encoding]::new($false, $true).GetString([IO.File]::ReadAllBytes($BrokerProfilePath)) | ConvertFrom-Json -AsHashtable
  $doc['GoogleContextsTable']['Path'] = [IO.Path]::GetRelativePath($scratch, $BrokerGoogleContextsPath)
  & $Mutate $doc
  $p = Join-Path $scratch "profile-$Name.json"
  [IO.File]::WriteAllText($p, ($doc | ConvertTo-Json -Depth 8), $utf8)
  $msg = $null
  try { & { param($pp, $lp) $BrokerProfilePath = $pp; . $lp } $p $lib } catch { $msg = $_.Exception.Message }
  $ok = $null -ne $msg -and $msg -like "*$Expect*"
  if (-not $ok) { $script:failed++ }
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $(if ($msg) { $msg } else { 'passes' })
}
Assert-WorkFolder 'work-folder-absent'      { param($d) $d.Remove('WorkFolder') } "does not declare 'WorkFolder'"
Assert-WorkFolder 'work-folder-subfolder'   { param($d) $d['WorkFolder'] = 'example\work' } 'is not a folder name'
Assert-WorkFolder 'work-folder-absolute'     { param($d) $d['WorkFolder'] = 'C:\example-work' } 'is not a folder name'
Assert-WorkFolder 'work-folder-parent'        { param($d) $d['WorkFolder'] = '..' } 'is not a folder name'
Assert-WorkFolder 'work-folder-two-dots'   { param($d) $d['WorkFolder'] = 'example..work' } 'is not a folder name'
Assert-WorkFolder 'work-folder-final-dot'  { param($d) $d['WorkFolder'] = 'example-work.' } 'is not a folder name'
Assert-WorkFolder 'work-folder-empty'        { param($d) $d['WorkFolder'] = '' } 'is not a folder name'
# Every path under %LOCALAPPDATA% goes through Get-BrokerWorkRoot: the library builds it once, the generator never.
$libText = [IO.File]::ReadAllText($lib)
$libLocal = ([regex]::Matches($libText, "GetFolderPath\('LocalApplicationData'\)")).Count
$genLocal = ([regex]::Matches($genText, "GetFolderPath\('LocalApplicationData'\)")).Count
Write-Cell 'work-folder-one-place' ($libLocal -eq 1 -and $genLocal -eq 0) "in the library: $libLocal, in the generator: $genLocal"

# The broker's own load (`--check-config`) on a rebased scratch root, with the real release binary. The old layout
# (program tree named for no backend) is the positive control: it must reproduce the refusal of the 2026-11-02 install.
$brokerExe = [IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'target', 'release', 'broker.exe')
if (-not (Test-Path -LiteralPath $brokerExe)) { Write-Output "CONTROL: there is no $brokerExe for the load"; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
$installRoots = [pscustomobject]@{ Install = (Get-BrokerRoots).Install; State = (Get-BrokerRoots).State }
function Assert-Load([string]$Name, [scriptblock]$Mutate, [bool]$ExpectPass, [string]$Expect) {
  $script:n++
  $d = Join-Path $scratch $Name
  [void][IO.Directory]::CreateDirectory((Join-Path $d "backends\$BrokerProgramBackend"))
  foreach ($stub in 'python.exe', 'python313.dll', 'python313._pth') { [IO.File]::WriteAllBytes((Join-Path $d "backends\$BrokerProgramBackend\$stub"), [byte[]](0x4D, 0x5A)) }
  foreach ($b in $BrokerAmbits.Keys) { [IO.File]::WriteAllText((Join-Path $d "backends\$b.conf"), (New-BrokerBackendConf $b $installRoots), $utf8) }
  [IO.File]::WriteAllText((Join-Path $d "backends\$BrokerParamsBackend.json"), (New-BrokerParamsJson $installRoots), $utf8)
  if ($Mutate) { & $Mutate $d }
  $pf = Invoke-BrokerLoadPreflight $d $brokerExe $installRoots
  $text = $pf.Output -join ' | '
  $ok = if ($ExpectPass) { $pf.ExitCode -eq 0 } else { $pf.ExitCode -ne 0 -and $text -like "*$Expect*" }
  if (-not $ok) { $script:failed++ }
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, "sale $($pf.ExitCode): $(if ($text.Length -gt 150) { $text.Substring(0, 150) } else { $text })"
}
Assert-Load 'load-clean' $null $true ''
Assert-Load 'load-old-layout' { param($d)
  Rename-Item -LiteralPath (Join-Path $d "backends\$BrokerProgramBackend") -NewName 'google-workspace'
  foreach ($f in (Get-ChildItem -LiteralPath (Join-Path $d 'backends') -Filter *.conf)) {
    $t = [IO.File]::ReadAllText($f.FullName)
    [IO.File]::WriteAllText($f.FullName, $t.Replace("backends\$BrokerProgramBackend\python.exe", 'backends\google-workspace\python.exe'), $utf8)
  } } $false 'has no google-workspace.conf beside it'
Assert-Load 'load-without-dash-I' { param($d)
  foreach ($f in (Get-ChildItem -LiteralPath (Join-Path $d 'backends') -Filter *.conf)) {
    $t = [IO.File]::ReadAllText($f.FullName)
    [IO.File]::WriteAllText($f.FullName, $t.Replace("arg = -I`n", ''), $utf8)
  } } $false 'first arg must be -I'
# The broker's own parser on the first generated ssh-agent conf: it loads (host-key types, fingerprints and stored names
# as `parse_ssh_agent` reads them), and a host key under 2048 bits is refused by the broker itself.
Assert-Load 'load-ssh-a' { param($d)
  [IO.File]::WriteAllText((Join-Path $d "backends\$($sshA.Backend).conf"), (New-BrokerSshAgentConf $sshA), $utf8) } $true ''
# Both ssh-agent backends of the profile load side by side, each on its own pipe.
Assert-Load 'load-ssh-a-and-b' { param($d)
  foreach ($t in $BrokerSshAgents) { [IO.File]::WriteAllText((Join-Path $d "backends\$($t.Backend).conf"), (New-BrokerSshAgentConf $t), $utf8) } } $true ''
Assert-Load 'load-ssh-a-short-host' { param($d)
  # A well-formed RSA blob with a 1024-bit modulus (129 bytes with its sign byte), so the refusal is the size's.
  $str = { param([byte[]]$b) [byte[]]((, [byte]0) * 3 + [byte]$b.Length) + $b }
  $blob = (& $str ([Text.Encoding]::ASCII.GetBytes('ssh-rsa'))) + (& $str ([byte[]](1, 0, 1))) + (& $str ([byte[]](, [byte]0) + [byte[]](, [byte]0xC5) * 128))
  $short = [Convert]::ToBase64String([byte[]]$blob)
  [IO.File]::WriteAllText((Join-Path $d "backends\$($sshA.Backend).conf"), "kind = ssh-agent`nkey = EX_SSH_A_ONE_SEED $($sshA.Keys[0].Fingerprint) example-one`nhost-key = $short`n", $utf8) } $false 'host-key: an RSA modulus under 2048 bits'
# The broker's own parser on the generated conf of the table outside the profile, with a generated key: it loads, so
# the conf syntax the generator writes for a generated slot is the one the service reads.
Assert-Load 'load-ssh-generated' { param($d)
  [IO.File]::WriteAllText((Join-Path $d 'backends\example-ssh.conf'), (New-BrokerSshAgentConf ($generatedTable | ConvertTo-Json -Depth 5 | ConvertFrom-Json -AsHashtable)), $utf8) } $true ''
# The broker's own parser on a Node program's generated conf and the tree its pins make (the neutral entry's stand-in
# node.exe): a program with no CPython mark keeps its own arguments, so the load passes with node.exe as the program
# and the entry as its one arg.
Assert-Load 'load-node-program' { param($d)
  [void](New-BrokerNodeProgramTree (New-NodeEntry) (Join-Path $d 'backends\example-node'))
  [IO.File]::WriteAllText((Join-Path $d 'backends\example-node.conf'), (New-BrokerNodeProgramConf (New-NodeEntry) $installRoots), $utf8) } $true ''

# The probe's load, judged both ways by Test-BrokerSourceLoad on the real binary: with its pyvenv.cfg FOLDER the load
# refuses for that reason only and the source loads without it (Ok). The folder removed, the load passes, so the folder
# IS the cause (not Ok); and a probe source whose other backends no longer load is not Ok either.
function Assert-SourceLoad([string]$Name, [scriptblock]$Mutate, [bool]$ExpectOk) {
  $script:n++
  $d = Join-Path $scratch $Name
  [void][IO.Directory]::CreateDirectory((Join-Path $d "backends\$BrokerProgramBackend"))
  foreach ($stub in 'python.exe', 'python313.dll', 'python313._pth') { [IO.File]::WriteAllBytes((Join-Path $d "backends\$BrokerProgramBackend\$stub"), [byte[]](0x4D, 0x5A)) }
  foreach ($b in $BrokerAmbits.Keys) { [IO.File]::WriteAllText((Join-Path $d "backends\$b.conf"), (New-BrokerBackendConf $b $installRoots), $utf8) }
  [IO.File]::WriteAllText((Join-Path $d "backends\$BrokerParamsBackend.json"), (New-BrokerParamsJson $installRoots), $utf8)
  $pf = [ordered]@{}; Add-ProbeFiles $pf $d $installRoots
  foreach ($k in $pf.Keys) { [IO.File]::WriteAllText((Join-Path $d $k), $pf[$k], $utf8) }
  if ($Mutate) { & $Mutate $d }
  $load = Test-BrokerSourceLoad $d $brokerExe $installRoots
  $ok = $load.Ok -eq $ExpectOk
  if (-not $ok) { $script:failed++ }
  $text = ($load.Lines | ForEach-Object { $_.Trim() }) -join ' | '
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, "Ok=$($load.Ok): $(if ($text.Length -gt 220) { $text.Substring(0, 220) } else { $text })"
}
Assert-SourceLoad 'load-probe' $null $true
Assert-SourceLoad 'load-probe-without-pyvenv-folder' { param($d) Remove-Item -LiteralPath (Join-Path $d "backends\$BrokerProbeBackend\pyvenv.cfg") -Recurse -Force } $false
Assert-SourceLoad 'load-probe-with-another-broken-backend' { param($d)
  $f = Join-Path $d "backends\$BrokerProgramBackend.conf"
  [IO.File]::WriteAllText($f, ([IO.File]::ReadAllText($f)).Replace("arg = -I`n", ''), $utf8) } $false

# Sabotaged copy: the prefix comparison always true. The swap must then pass - else the arm never reached the check.
# Every sabotaged copy is loaded from the scratch, so the library's own dot-source finds its dependency and its message
# table there too.
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'NpmClosure.ps1'), (Join-Path $PSScriptRoot 'messages.en.json') -Destination $scratch
$text = [IO.File]::ReadAllText($lib)
$needle = '$ownPrefix = $store.StartsWith($a.Prefix, [StringComparison]::OrdinalIgnoreCase)'
if (-not $text.Contains($needle)) { Write-Output "CONTROL: the prefix comparison is not in $lib as expected"; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
$sabotaged = Join-Path $scratch 'BrokerInstallSource.sabotaged.ps1'
[IO.File]::WriteAllText($sabotaged, $text.Replace($needle, '$ownPrefix = $true'), $utf8)
. $sabotaged
$r = Test-BrokerInstallSource (New-Source 'sabotaged-lets-the-crossing-through' { param($f) $f[$gwB] = $f[$gwB] -replace 'EX_B_', 'EX_A_' }) $roots
$caught = $r.Refusals.Count -eq 0
$n++; if (-not $caught) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($caught) { 'ok' } else { 'FAIL' })), 'sabotaged-lets-the-crossing-through', $(if ($caught) { 'the crossing passed with the comparison neutered' } else { $r.Refusals -join ' | ' })
. $lib

# Second sabotaged copy: the Python program's conf judge never called. The example's write mode must then pass - else
# that arm never reached the judge. Dot-sourcing a copy reloads the profile's entries, so the example is set again.
$needle = 'foreach ($r in (Get-BrokerPythonProgramConfRefusals $rel $ptext $pins $Roots)) { $out.Add($r) }'
if (-not $text.Contains($needle)) { Write-Output "CONTROL: the conf judge of the Python programs is not in $lib as expected"; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
$sabotaged = Join-Path $scratch 'BrokerInstallSource.sabotaged-mode.ps1'
[IO.File]::WriteAllText($sabotaged, $text.Replace($needle, ''), $utf8)
. $sabotaged
$BrokerPythonPrograms = @(New-PyEntry); $BrokerPythonProgramNames = @('example-py')
$r = Test-BrokerInstallSource (New-Source 'sabotaged-lets-the-write-through' { param($f) $f[$pyC] = $f[$pyC] -replace 'EXAMPLE_MODE=read', 'EXAMPLE_MODE=write' } -WithPythonProgram) $roots
$caught = $r.Refusals.Count -eq 0
$n++; if (-not $caught) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($caught) { 'ok' } else { 'FAIL' })), 'sabotaged-lets-the-write-through', $(if ($caught) { 'the write passed with the check neutered' } else { $r.Refusals -join ' | ' })
. $lib

# Third sabotaged copy: the ssh-agent conf's equality judge neutered. A foreign host key must then pass.
$needle = 'if ($Text -cne $want) {'
if (-not $text.Contains($needle)) { Write-Output "CONTROL: the ssh-agent conf judge is not in $lib as expected"; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
$sabotaged = Join-Path $scratch 'BrokerInstallSource.sabotaged-ssh-agent.ps1'
[IO.File]::WriteAllText($sabotaged, $text.Replace($needle, 'if ($false) {'), $utf8)
. $sabotaged
$r = Test-BrokerInstallSource (New-Source 'sabotaged-lets-a-foreign-host-through' { param($f) $f[$sa] = $f[$sa].Replace($hostAEd25519, $foreignBlob) } -WithSshAgent) $roots
$caught = $r.Refusals.Count -eq 0
$n++; if (-not $caught) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($caught) { 'ok' } else { 'FAIL' })), 'sabotaged-lets-a-foreign-host-through', $(if ($caught) { 'the foreign host passed with the judge neutered' } else { $r.Refusals -join ' | ' })
. $lib

# Fourth sabotaged copy: the copy's byte equality neutered. The one-byte-off copy must then pass as a copy.
$needle = 'if (-not [Linq.Enumerable]::SequenceEqual([byte[]]$files[$key[0]], [byte[]]$ibytes)) {'
if (-not $text.Contains($needle)) { Write-Output "CONTROL: the equality of the copies is not in $lib as expected"; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
$sabotaged = Join-Path $scratch 'BrokerInstallSource.sabotaged-copy.ps1'
[IO.File]::WriteAllText($sabotaged, $text.Replace($needle, 'if ($false) {'), $utf8)
. $sabotaged
$BrokerPythonPrograms = @(New-PyEntry); $BrokerPythonProgramNames = @('example-py')
Set-Installed @{ $tg = $serving + ' ' }
$r = Test-BrokerInstallSource (New-Source 'sabotaged-lets-a-different-copy-through' $asServed -WithPythonProgram -R $copyRoots) $copyRoots -Copied @($tg)
$caught = $r.Refusals.Count -eq 0
$n++; if (-not $caught) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($caught) { 'ok' } else { 'FAIL' })), 'sabotaged-lets-a-different-copy-through', $(if ($caught) { 'the different copy passed with the equality neutered' } else { $r.Refusals -join ' | ' })
. $lib

# Fifth sabotaged copy: the one-key program's hash check neutered. The planted program must then be read.
$needle = 'if ($got -cne $Pins.ProgramSha256) { throw (Get-BrokerMessage ''binary.hash-mismatch'' "$path" "$got" "$($Pins.ProgramSha256)") }'
if (-not $text.Contains($needle)) { Write-Output "CONTROL: the check of the one-key program is not in $lib as expected"; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
$sabotaged = Join-Path $scratch 'BrokerInstallSource.sabotaged-key-program.ps1'
[IO.File]::WriteAllText($sabotaged, $text.Replace($needle, ''), $utf8)
. $sabotaged
if (Test-Path -LiteralPath $progRoot) { Remove-Item -LiteralPath $progRoot -Recurse -Force }
[void][IO.Directory]::CreateDirectory($progDir)
[IO.File]::WriteAllBytes((Join-Path $progDir 'example-mcp.exe'), [byte[]](0x4D, 0x5A, 0x00))
$got = try { [void](Read-BrokerApiKeyProgram $kTable -ProgramsRoot $progRoot); 'read' } catch { $_.Exception.Message }
$caught = $got -eq 'read'
$n++; if (-not $caught) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($caught) { 'ok' } else { 'FAIL' })), 'sabotaged-lets-a-planted-program-through', $(if ($caught) { 'the planted program was read with the check neutered' } else { $got })
. $lib

# Sixth sabotaged copy: the Node program's tree judgement never called. A planted `logs` folder must then pass.
$needle = 'foreach ($r in (Get-BrokerNodeProgramTreeRefusals $pins $manifested)) { $refusals.Add($r) }'
if (-not $text.Contains($needle)) { Write-Output "CONTROL: the tree judgement of the Node programs is not in $lib as expected"; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
$sabotaged = Join-Path $scratch 'BrokerInstallSource.sabotaged-node-tree.ps1'
[IO.File]::WriteAllText($sabotaged, $text.Replace($needle, ''), $utf8)
. $sabotaged
$BrokerNodePrograms = @(New-NodeEntry); $BrokerNodeProgramNames = @('example-node')
$r = Test-BrokerInstallSource (New-Source 'sabotaged-lets-node-logs-through' $null { param($d)
  [void][IO.Directory]::CreateDirectory((Join-Path $d "$ndApp\logs")); [IO.File]::WriteAllText((Join-Path $d "$ndApp\logs\x.log"), "x`n"); Update-Manifest $d } -WithNodeProgram) $roots
$caught = $r.Refusals.Count -eq 0
$n++; if (-not $caught) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($caught) { 'ok' } else { 'FAIL' })), 'sabotaged-lets-node-logs-through', $(if ($caught) { 'the logs folder passed with the tree judgement neutered' } else { $r.Refusals -join ' | ' })
. $lib

# Seventh sabotaged copy: the clone's git arguments without the two flags. The hostile repo's config must then run.
$needle = "@('-c', 'core.hooksPath=NUL', '-c', 'core.fsmonitor=false', '-C', `$RepoDir)"
if (-not $text.Contains($needle)) { Write-Output "CONTROL: the git arguments of the clone are not in $lib as expected"; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
$sabotaged = Join-Path $scratch 'BrokerInstallSource.sabotaged-clone-git.ps1'
[IO.File]::WriteAllText($sabotaged, $text.Replace($needle, "@('-C', `$RepoDir)"), $utf8)
. $sabotaged
Get-ChildItem -LiteralPath $gitMarks -File | Remove-Item -Force
$gitArgs = Get-BrokerCloneGitArgs $gitRepo
git @gitArgs status --porcelain | Out-Null
$fired = @(Get-ChildItem -LiteralPath $gitMarks -File | ForEach-Object Name)
$caught = $fired.Count -gt 0
$n++; if (-not $caught) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($caught) { 'ok' } else { 'FAIL' })), 'sabotaged-clone-git-without-flags', $(if ($caught) { "the repo config ran: $($fired -join ', ')" } else { 'nothing ran, so the arm does not tell the flags apart' })
. $lib

# Eighth sabotaged copy: the hand-out's prefix comparison never true. A backend's secret must then pass as a hand-out's
# store - else the arm never reached the backend-secret rule.
$needle = 'if ($upper.StartsWith("$p".ToUpperInvariant(), [StringComparison]::Ordinal)) {'
if (-not $text.Contains($needle)) { Write-Output "CONTROL: the prefix condition of the hand-outs is not in $lib as expected"; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
$sabotaged = Join-Path $scratch 'BrokerInstallSource.sabotaged-handout-prefix.ps1'
[IO.File]::WriteAllText($sabotaged, $text.Replace($needle, 'if ($false) {'), $utf8)
. $sabotaged
$e = [ordered]@{}; foreach ($k in $hoDb.Keys) { $e[$k] = $hoDb[$k] }; $e.SecretStore = 'EX_A_CLIENT_SECRET'
$bad = Get-BrokerHandoutPinRefusals $e
$caught = $bad.Count -eq 0
$n++; if (-not $caught) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($caught) { 'ok' } else { 'FAIL' })), 'sabotaged-lets-a-backend-secret-through', $(if ($caught) { 'the secret of a backend passed as a hand-out with the condition neutered' } else { $bad -join ' | ' })
. $lib

# Ninth sabotaged copy: the hand-out conf's equality judge never called. A conf with another variable must then pass.
$needle = 'foreach ($r in (Get-BrokerHandoutConfRefusals $rel $htext $pins)) { $out.Add($r) }'
if (-not $text.Contains($needle)) { Write-Output "CONTROL: the conf judge of the hand-outs is not in $lib as expected"; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
$sabotaged = Join-Path $scratch 'BrokerInstallSource.sabotaged-handout-conf.ps1'
[IO.File]::WriteAllText($sabotaged, $text.Replace($needle, ''), $utf8)
. $sabotaged
$r = Test-BrokerInstallSource (New-Source 'sabotaged-lets-a-hand-out-conf-through' { param($f) & $addHo $f; $f[$hd] = $f[$hd] -replace 'env = PGPASSWORD', 'env = POSTGRES_PASSWORD' }) $roots
$caught = $r.Refusals.Count -eq 0
$n++; if (-not $caught) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($caught) { 'ok' } else { 'FAIL' })), 'sabotaged-lets-a-hand-out-conf-through', $(if ($caught) { 'the changed conf passed with the judge neutered' } else { $r.Refusals -join ' | ' })
. $lib

# THE MESSAGE TABLE. Every text the release scripts print is an id of `messages.en.json`, and a profile's catalog may
# give some ids in another language. Statically, every Get-BrokerMessage call names a literal id of the table with as
# many arguments as its placeholders, and every id of the table is named by some call. The refusals of one set of
# script texts; the caller checks the ids left unnamed.
function Get-MessageCallRefusals([Collections.IDictionary]$Texts, [Collections.Generic.HashSet[string]]$Used) {
  $bad = [Collections.Generic.List[string]]::new()
  foreach ($name in $Texts.Keys) {
    $tk = $null; $er = $null
    $tree = [Management.Automation.Language.Parser]::ParseInput($Texts[$name], [ref]$tk, [ref]$er)
    if ($er.Count) { $bad.Add("${name}: does not parse"); continue }
    foreach ($c in $tree.FindAll({ param($a) $a -is [Management.Automation.Language.CommandAst] -and $a.GetCommandName() -eq 'Get-BrokerMessage' }, $true)) {
      $elements = @($c.CommandElements | Select-Object -Skip 1)
      $at = "${name}:$($c.Extent.StartLineNumber)"
      if ($elements.Count -eq 0 -or $elements[0] -isnot [Management.Automation.Language.StringConstantExpressionAst]) { $bad.Add("${at}: the id is not a literal"); continue }
      $id = $elements[0].Value; [void]$Used.Add($id)
      if (-not $BrokerMessagesEn.ContainsKey($id)) { $bad.Add("${at}: '$id' is not in the table"); continue }
      if (@($elements | Where-Object { $_ -is [Management.Automation.Language.CommandParameterAst] }).Count) { $bad.Add("${at}: '$id' takes no named parameter"); continue }
      if ($elements.Count - 1 -ne $BrokerMessageArity[$id]) { $bad.Add("${at}: '$id' takes $($BrokerMessageArity[$id]) argument(s), given $($elements.Count - 1)") }
    }
  }
  ,$bad
}
$releaseTexts = [ordered]@{}
foreach ($name in 'BrokerInstallSource.ps1', 'New-BrokerInstallSource.ps1', 'NpmClosure.ps1', 'Test-BrokerSourceChain.ps1') {
  $releaseTexts[$name] = [IO.File]::ReadAllText((Join-Path $PSScriptRoot $name))
}
$usedIds = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$callBad = Get-MessageCallRefusals $releaseTexts $usedIds
foreach ($id in $BrokerMessagesEn.Keys) { if (-not $usedIds.Contains($id)) { $callBad.Add("'$id' is named by no call") } }
Write-Cell 'messages-calls-match-the-table' ($callBad.Count -eq 0 -and $usedIds.Count -gt 0) $(if ($callBad.Count) { $callBad -join ' | ' } else { "$($usedIds.Count) ids, every call matches" })
# Its control: a call with one argument short and a call to an id the table lacks are both refused.
$ctlBad = Get-MessageCallRefusals ([ordered]@{ 'control.ps1' = "Get-BrokerMessage 'profile.key-missing' ""x""`nGet-BrokerMessage 'example.no-such-id'" }) ([Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal))
Write-Cell 'messages-calls-control' ($ctlBad.Count -eq 2) ($ctlBad -join ' | ')

# The reader, with the neutral profile, which names no catalog: English, each placeholder replaced once, and a wrong
# number of arguments or an unknown id refused.
Write-Cell 'messages-english-by-default' ((Get-BrokerMessage 'profile.key-missing' 'p' 'k') -ceq "p: the profile does not declare 'k'") (Get-BrokerMessage 'profile.key-missing' 'p' 'k')
$once = Get-BrokerMessage 'table.mode-unexpected' '{1}' 'x' 'y'
Write-Cell 'messages-argument-is-not-a-template' ($once -ceq "{1}: 'x' has an unexpected mode 'y'") $once
# The scripts know a base or a tool only by the digest the caller gave, and they never read a signature, so no text of
# the table may call anything signed. A key that states a requirement on the caller would be listed by name here; none
# needs it today. Its control is the old wording of `report.base`, which the same test refuses.
$saysSigned = { param($t) $t -match '(?i)\bsigned\b' }
$signedAllowed = @()
$signedKeys = @($BrokerMessagesEn.Keys | Where-Object { $_ -notin $signedAllowed -and (& $saysSigned $BrokerMessagesEn[$_]) })
Write-Cell 'messages-claim-no-signature' ($signedKeys.Count -eq 0 -and $BrokerMessagesEn.Count -gt 0) $(if ($signedKeys.Count) { $signedKeys -join ', ' } else { "$($BrokerMessagesEn.Count) texts, none says signed" })
Write-Cell 'messages-claim-no-signature-control' (& $saysSigned 'BASE: ... (the previous source of the chain, signed);') 'the old wording is caught'
$baseText = Get-BrokerMessage 'report.base' 'p' 'd'
Write-Cell 'report-base-names-the-given-digest' ($baseText.Contains('-FromSourceSha256')) $baseText
$msg = $null; try { [void](Get-BrokerMessage 'profile.key-missing' 'p') } catch { $msg = $_.Exception.Message }
Write-Cell 'messages-wrong-arity-refused' ($null -ne $msg -and $msg -ceq (Get-BrokerMessage 'messages.argument-count' 'profile.key-missing' '2' '1')) "$msg"
$msg = $null; try { [void](Get-BrokerMessage 'example.no-such-id') } catch { $msg = $_.Exception.Message }
Write-Cell 'messages-unknown-id-refused' ($null -ne $msg -and $msg -ceq (Get-BrokerMessage 'messages.unknown-id' 'example.no-such-id')) "$msg"

# A profile's catalog, loaded from a scratch copy of the profile that pins it. $Mutate edits the profile document after
# the pin is written, and gets the catalog's path. A refusal is matched with Contains, never -like: the placeholder
# refusal prints its sets in brackets, which -like reads as a wildcard class.
function Invoke-CatalogLoad([string]$Name, [string]$CatalogText, [string]$Library = $lib, [scriptblock]$Mutate) {
  $cat = Join-Path $scratch "catalog-$Name.json"
  [IO.File]::WriteAllText($cat, $CatalogText, $utf8)
  $doc = [Text.UTF8Encoding]::new($false, $true).GetString([IO.File]::ReadAllBytes($BrokerProfilePath)) | ConvertFrom-Json -AsHashtable
  $doc['GoogleContextsTable']['Path'] = [IO.Path]::GetRelativePath($scratch, $BrokerGoogleContextsPath)
  $doc['Messages'] = [ordered]@{ Path = "catalog-$Name.json"; Sha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes($cat))) }
  if ($Mutate) { & $Mutate $doc $cat }
  $p = Join-Path $scratch "profile-catalog-$Name.json"
  [IO.File]::WriteAllText($p, ($doc | ConvertTo-Json -Depth 8), $utf8)
  $err = $null; $texts = @()
  try { $texts = @(& { param($pp, $lp) $BrokerProfilePath = $pp; . $lp; Get-BrokerMessage 'profile.key-missing' 'p' 'k'; Get-BrokerMessage 'table.schema' 'p' 's' } $p $Library) }
  catch { $err = $_.Exception.Message }
  [pscustomobject]@{ Texts = $texts; Error = $err; Catalog = $cat }
}
$c = Invoke-CatalogLoad 'override' '{ "profile.key-missing": "{0}: OVERRIDDEN ''{1}''" }'
Write-Cell 'messages-catalog-applied' ($null -eq $c.Error -and $c.Texts.Count -eq 2 -and $c.Texts[0] -ceq "p: OVERRIDDEN 'k'" -and $c.Texts[1] -ceq "p: schema 's', expected 1") "$($c.Error)$($c.Texts -join ' | ')"
$c = Invoke-CatalogLoad 'unknown-id' '{ "example.no-such-id": "x" }'
$want = Get-BrokerMessage 'messages.catalog-unknown-id' $c.Catalog 'example.no-such-id'
Write-Cell 'messages-catalog-unknown-id-refused' ($null -ne $c.Error -and $c.Error.Contains($want)) "$($c.Error)"
$mismatch = '{ "profile.key-missing": "{0}: OVERRIDDEN" }'
$c = Invoke-CatalogLoad 'placeholders' $mismatch
$want = Get-BrokerMessage 'messages.catalog-placeholders' $c.Catalog 'profile.key-missing' '0' '0,1'
Write-Cell 'messages-catalog-placeholders-refused' ($null -ne $c.Error -and $c.Error.Contains($want)) "$($c.Error)"
$c = Invoke-CatalogLoad 'not-text' '{ "profile.key-missing": 7 }'
$want = Get-BrokerMessage 'messages.catalog-not-text' $c.Catalog 'profile.key-missing'
Write-Cell 'messages-catalog-not-text-refused' ($null -ne $c.Error -and $c.Error.Contains($want)) "$($c.Error)"
$c = Invoke-CatalogLoad 'changed-after-pin' '{ "profile.key-missing": "{0}: OVERRIDDEN ''{1}''" }' -Mutate { param($d, $cat) [IO.File]::AppendAllText($cat, ' ') }
Write-Cell 'messages-catalog-pin-refused' ($null -ne $c.Error -and $c.Error -like '*the pin is*') "$($c.Error)"
$c = Invoke-CatalogLoad 'rooted' '{ }' -Mutate { param($d, $cat) $d['Messages']['Path'] = $cat }
Write-Cell 'messages-catalog-rooted-path-refused' ($null -ne $c.Error -and $c.Error -like '*is not a path relative*') "$($c.Error)"

# The English table itself: a text whose placeholders are not 0 to n-1 stops the load. The library and its dependency
# are copied beside a table with one such text.
$tableDir = Join-Path $scratch 'table-gap'
[void][IO.Directory]::CreateDirectory($tableDir)
Copy-Item -LiteralPath $lib, (Join-Path $PSScriptRoot 'NpmClosure.ps1') -Destination $tableDir
$gapTable = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'messages.en.json')) | ConvertFrom-Json -AsHashtable
$gapTable['profile.key-missing'] = "{0}: the profile does not declare '{2}'"
[IO.File]::WriteAllText((Join-Path $tableDir 'messages.en.json'), ($gapTable | ConvertTo-Json -EscapeHandling Default), $utf8)
$msg = $null; try { & { param($lp) . $lp } (Join-Path $tableDir 'BrokerInstallSource.ps1') } catch { $msg = $_.Exception.Message }
Write-Cell 'messages-table-placeholders-contiguous' ($null -ne $msg -and $msg -like "*the placeholders of 'profile.key-missing' are not*") "$msg"

# Sabotaged copy: the catalog's placeholder comparison never true. The mismatched catalog must then load - else the
# placeholder arm never reached the comparison.
$needle = 'if ($mine -cne $english) {'
if (-not $text.Contains($needle)) { Write-Output "CONTROL: the placeholder comparison of the catalog is not in $lib as expected"; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
$sabotaged = Join-Path $scratch 'BrokerInstallSource.sabotaged-messages.ps1'
[IO.File]::WriteAllText($sabotaged, $text.Replace($needle, 'if ($false) {'), $utf8)
$c = Invoke-CatalogLoad 'placeholders-sabotaged' $mismatch -Library $sabotaged
$caught = $null -eq $c.Error
$n++; if (-not $caught) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($caught) { 'ok' } else { 'FAIL' })), 'sabotaged-lets-a-placeholder-mismatch-through', $(if ($caught) { 'the mismatched catalog loaded with the comparison neutered' } else { $c.Error })

# A replacement keeps the installed packages, so the entry's lock must still describe them. A scratch site-packages
# holds three dist-info folders in pip's spelling; the lock is in uv's, with hashes, comments and a `via` block.
$site = Join-Path $scratch 'replace-site-packages'
foreach ($d in 'annotated_types-0.8.0.dist-info', 'mcp-2.2.0.dist-info', 'PyJWT-2.14.0.dist-info') { [void][IO.Directory]::CreateDirectory((Join-Path $site $d)) }
$lockText = @(
  '# This file was autogenerated by uv'
  'annotated-types==0.8.0 \'
  '    --hash=sha256:13b2beaad985e05e2d6407ee4c4f35590b11f8d693a258a561055cac8f64cab7'
  '    # via'
  '    #   pydantic'
  'mcp==2.2.0 \'
  '    --hash=sha256:6152fdbbf9a77fdec97731721bebf7c4c44f7c29b424b0065826173efc7ed101'
  'pyjwt==2.14.0'
) -join "`n"
$miss = @(Get-BrokerLockedPackagesNotInstalled $utf8.GetBytes($lockText) $site)
Write-Cell 'replace-lock-matches-installed' ($miss.Count -eq 0) "$($miss -join ', ')"
$miss = @(Get-BrokerLockedPackagesNotInstalled $utf8.GetBytes($lockText.Replace('mcp==2.2.0', 'mcp==2.3.0')) $site)
Write-Cell 'replace-lock-version-moved-refused' ($miss.Count -eq 1 -and $miss[0] -ceq 'mcp==2.3.0') "$($miss -join ', ')"
$miss = @(Get-BrokerLockedPackagesNotInstalled $utf8.GetBytes("$lockText`nhttpx==0.28.1") $site)
Write-Cell 'replace-lock-package-added-refused' ($miss.Count -eq 1 -and $miss[0] -ceq 'httpx==0.28.1') "$($miss -join ', ')"
$miss = @(Get-BrokerLockedPackagesNotInstalled $utf8.GetBytes($lockText) (Join-Path $scratch 'no-such-site-packages'))
Write-Cell 'replace-lock-no-site-packages-refused' ($miss.Count -eq 3) "$($miss -join ', ')"
# A line the check cannot read is refused, never skipped: a pin with extras, and one with an environment marker.
$unread = 'the lock''s line 9 is neither blank'
$msg = $null; try { $null = Get-BrokerLockedPackagesNotInstalled $utf8.GetBytes("$lockText`nmcp[cli]==2.2.0") $site } catch { $msg = $_.Exception.Message }
Write-Cell 'replace-lock-extras-pin-refused' ($null -ne $msg -and $msg.StartsWith($unread) -and $msg.EndsWith('mcp[cli]==2.2.0')) "$msg"
$msg = $null; try { $null = Get-BrokerLockedPackagesNotInstalled $utf8.GetBytes("$lockText`npywin32==312 ; sys_platform == 'win32'") $site } catch { $msg = $_.Exception.Message }
Write-Cell 'replace-lock-marker-pin-refused' ($null -ne $msg -and $msg.StartsWith($unread)) "$msg"

# Sabotaged copy: the version left out of the comparison. A moved version must then pass - else the arm above never
# reached the version.
$needle = '$want = "$(& $norm $m.Groups[1].Value)==$($m.Groups[2].Value)"'
if (-not $text.Contains($needle)) { Write-Output "CONTROL: the lock comparison is not in $lib as expected"; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
$sabotaged = Join-Path $scratch 'BrokerInstallSource.sabotaged-lock.ps1'
[IO.File]::WriteAllText($sabotaged, $text.Replace($needle, '$want = (@($installed) | Where-Object { $_.StartsWith("$(& $norm $m.Groups[1].Value)==") } | Select-Object -First 1)'), $utf8)
$miss = & { param($l, $lk, $s) . $l; @(Get-BrokerLockedPackagesNotInstalled $lk $s) } $sabotaged $utf8.GetBytes($lockText.Replace('mcp==2.2.0', 'mcp==2.3.0')) $site
$caught = $miss.Count -eq 0
$n++; if (-not $caught) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($caught) { 'ok' } else { 'FAIL' })), 'sabotaged-lets-a-moved-version-through', $(if ($caught) { 'the moved version passed with the version comparison neutered' } else { $miss -join ', ' })

# Sabotaged copy: an unread line skipped instead of refused. The extras pin must then pass - else the arm above never
# reached the refusal.
$needle = "if (-not `$m.Success) { throw (Get-BrokerMessage 'lock.line-unread' `"`$lineNo`" `"`$t`") }"
if (-not $text.Contains($needle)) { Write-Output "CONTROL: the lock's unread-line refusal is not in $lib as expected"; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
$sabotaged = Join-Path $scratch 'BrokerInstallSource.sabotaged-lock-skip.ps1'
[IO.File]::WriteAllText($sabotaged, $text.Replace($needle, 'if (-not $m.Success) { continue }'), $utf8)
$miss = & { param($l, $lk, $s) . $l; @(Get-BrokerLockedPackagesNotInstalled $lk $s) } $sabotaged $utf8.GetBytes("$lockText`nmcp[cli]==2.2.0") $site
$caught = $miss.Count -eq 0
$n++; if (-not $caught) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($caught) { 'ok' } else { 'FAIL' })), 'sabotaged-skips-an-unread-lock-line', $(if ($caught) { 'the extras pin passed unread with the refusal neutered' } else { $miss -join ', ' })

Remove-Item -LiteralPath $scratch -Recurse -Force
"$($n - $failed)/$n as expected"
exit ([int]($failed -gt 0))
