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
  Write-Output "CONTROL: el scratch $scratch no es una carpeta nueva fuera del repositorio"; exit 2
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
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $(if ($joined) { $joined } else { 'pasa' })
}

$gwB = 'backends\example-gw-b.conf'; $gwA = 'backends\example-gw-a.conf'
$json = "backends\$BrokerParamsBackend.json"

Assert-Arm 'limpia'                       $null ''
# A backend of the table may be missing from the core only when it ships as a package, and only that one.
Assert-Arm 'paquete-ausente-sin-declarar'  { param($f) $f[$gwB] = $null } 'example-gw-b.conf: falta en la fuente'
Assert-Arm 'paquete-ausente-declarado'     { param($f) $f[$gwB] = $null } '' -Packaged 'example-gw-b'
Assert-Arm 'paquete-no-exime-a-otro'       { param($f) $f[$gwB] = $null; $f[$gwA] = $null } 'example-gw-a.conf: falta en la fuente' -Packaged 'example-gw-b'
Assert-Arm 'b-lee-secretos-de-a'          { param($f) $f[$gwB] = $f[$gwB] -replace 'EX_B_', 'EX_A_' } 'no lleva el prefijo EX_B_'
Assert-Arm 'prefijo-ajeno-en-minusculas'  { param($f) $f[$gwB] = $f[$gwB] -replace 'EX_B_CLIENT_ID', 'ex_a_client_id' } 'no lleva el prefijo EX_B_'
Assert-Arm 'prefijo-propio-en-minusculas' { param($f) $f[$gwB] = $f[$gwB] -replace 'EX_B_CLIENT_ID', 'ex_b_client_id' } ''
Assert-Arm 'secreto-guardado-bajo-el-rol' { param($f) $f[$gwA] = $f[$gwA] -replace 'GOOGLE_OAUTH_CLIENT_ID from EX_A_CLIENT_ID', 'GOOGLE_OAUTH_CLIENT_ID' } 'no lleva el prefijo EX_A_'
Assert-Arm 'secret-con-otra-mayuscula'    { param($f) $f[$gwA] = $f[$gwA] -creplace '(?m)^secret = GOOGLE_OAUTH_CLIENT_SECRET', 'Secret = GOOGLE_OAUTH_CLIENT_SECRET' } "no es la clave 'secret'"
Assert-Arm 'arg-con-otra-mayuscula'       { param($f) $f[$gwA] = $f[$gwA] -creplace '(?m)^arg = --context', 'Arg = --context' } "no es la clave 'arg'"
Assert-Arm 'secret-mal-formado'          { param($f) $f[$gwA] = $f[$gwA] -replace ' from EX_A_CLIENT_ID', ' to EX_A_CLIENT_ID' } "ni 'NAME from STORED_NAME'"
Assert-Arm 'sin-secretos'                 { param($f) $f[$gwA] = ($f[$gwA] -split "`n" | Where-Object { $_ -notlike 'secret*' }) -join "`n" } 'no inyecta ningun secreto'
Assert-Arm 'contexto-cruzado'             { param($f) $f[$gwB] = $f[$gwB] -replace 'arg = example_b', 'arg = example_a' } "su ambito es 'example_b'"
Assert-Arm 'contexto-dos-veces'           { param($f) $f[$gwA] = $f[$gwA] + "arg = --context`narg = example_a`n" } '--context aparece 2 veces'
Assert-Arm 'contexto-con-igual'           { param($f) $f[$gwA] = $f[$gwA] -replace "arg = --context`narg = example_a", 'arg = --context=example_a' } '--context=valor'
Assert-Arm 'adjuntos-cruzados'            { param($f) $f[$json] = $f[$json] -replace 'data\\\\example-gw-b', 'data\\example-gw-a' } "no en la carpeta de datos de example-gw-b"
Assert-Arm 'puerto-compartido'            { param($f) $f[$json] = $f[$json] -replace '"8002"', '"8001"' } 'comparten el puerto 8001'
Assert-Arm 'contexto-ajeno-en-parametros' { param($f) $f[$json] = $f[$json] -replace 'example_b', 'otro_contexto' } "no esta en la tabla de ambitos"
Assert-Arm 'backend-de-mas'               { param($f) $f['backends\example-gw-otro.conf'] = $f[$gwA] } 'example-gw-otro.conf: ese backend no esta'
Assert-Arm 'backend-faltante'             { param($f) $f[$gwB] = $null } 'example-gw-b.conf: falta'
Assert-Arm 'conf-con-bom'                 { param($f) $f[$gwA] = [char]0xFEFF + $f[$gwA] } 'empieza con BOM'
Assert-Arm 'cambio-despues-del-manifiesto' $null 'no coincide con el manifiesto' { param($d) [IO.File]::AppendAllText((Join-Path $d $gwB), "secret = X from EX_A_CLIENT_ID`n") }

Assert-Arm 'arbol-sin-su-conf'            $null 'no tiene backends\google-workspace.conf' { param($d)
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
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $(if ($joined) { $joined } else { 'pasa' })
}
function Write-Cell([string]$Name, [bool]$Ok, [string]$Text) {
  $script:n++
  if (-not $Ok) { $script:failed++ }
  '{0,-4} {1,-44} {2}' -f ($(if ($Ok) { 'ok' } else { 'FAIL' })), $Name, $Text
}
Assert-PyPins 'python-entrada-limpia'          $null ''
Assert-PyPins 'python-campo-desconocido'       { param($e) $e['Extra'] = 1 } "el campo 'Extra' no va"
Assert-PyPins 'python-campo-faltante'          { param($e) $e.Remove('Comments') } 'le faltan los campos Comments'
Assert-PyPins 'python-env-es-secreto'          { param($e) $e.Env['EXAMPLE_TOKEN'] = 'x' } 'es la variable de un secreto'
Assert-PyPins 'python-env-es-clone'            { param($e) $e.Env['EXAMPLE_CLONE_DIR'] = 'x' } 'es la variable del clone'
Assert-PyPins 'python-secreto-fuera-del-prefijo' { param($e) $e.Secrets['EXAMPLE_TOKEN'] = 'EX_A_CLIENT_SECRET' } 'no lleva el prefijo EXAMPLE_PY_'
Assert-PyPins 'python-armado-sin-env'          { param($e) $e.ArmedEnv['OTHER'] = '1' } 'no esta en Env'
Assert-PyPins 'python-max-sessions-cero'       { param($e) $e.MaxSessions = 0 } "MaxSessions '0'"
Assert-PyPins 'python-modulo-invalido'         { param($e) $e.Module = 'x;y' } 'no es un nombre de modulo'
Assert-PyPins 'python-nombres-repetidos'       { param($e) $e.Files[0]['As'] = 'example_launcher.py' } 'mismo nombre'
Assert-PyPins 'python-lock-ruta-absoluta'      { param($e) $e.Lock['Path'] = 'C:\x\lock.txt' } 'Path debe ser una ruta relativa'
Assert-PyPins 'python-prefijo-pisado'          { param($e) $e.StorePrefix = 'EX_' } 'se pisa con'
Assert-PyPins 'python-nombre-tomado'           { param($e) $e.Backend = $BrokerProgramBackend } 'ya es el nombre de otro backend'
Assert-PyPins 'python-commit-corto'            { param($e) $e.Clone['Commit'] = 'abc' } 'no es un commit completo'
Assert-PyPins 'python-comentario-multilinea'   { param($e) $e.Comments['Env'] = @("a`nb") } 'no es texto de una linea'
Assert-PyPins 'python-env-openssl-conf'        { param($e) $e.Env['OPENSSL_CONF'] = 'x.cnf' } "Env: 'OPENSSL_CONF' es una variable del propio runtime (OPENSSL_*)"
Assert-PyPins 'python-env-ssl-cert-file'       { param($e) $e.Env['SSL_CERT_FILE'] = 'x.pem' } "Env: 'SSL_CERT_FILE' es una variable del propio runtime (SSL_CERT_*)"
Assert-PyPins 'python-armado-ssl-cert-dir'     { param($e) $e.Env['SSL_CERT_DIR'] = 'a'; $e.ArmedEnv['SSL_CERT_DIR'] = 'b' } "ArmedEnv: 'SSL_CERT_DIR' es una variable del propio runtime (SSL_CERT_*)"
Assert-PyPins 'python-clone-ssl-cert-dir'      { param($e) $e.Clone['Env'] = 'SSL_CERT_DIR' } "Clone: 'SSL_CERT_DIR' es una variable del propio runtime (SSL_CERT_*)"
Assert-PyPins 'python-secreto-openssl-conf'    { param($e) $e.Secrets.Remove('EXAMPLE_TOKEN'); $e.Secrets['OPENSSL_CONF'] = 'EXAMPLE_PY_TOKEN' } "Secrets: 'OPENSSL_CONF' es una variable del propio runtime (OPENSSL_*)"
Assert-PyPins 'python-env-node-options-pasa'   { param($e) $e.Env['NODE_OPTIONS'] = 'x' } ''

$BrokerPythonPrograms = @(New-PyEntry); $BrokerPythonProgramNames = @('example-py')
$pyC = 'backends\example-py.conf'; $pyM = 'backends\example-py\example_launcher.py'
Assert-Arm 'python-limpia'                     $null '' -WithPythonProgram
Assert-Arm 'python-conf-cambiada'              { param($f) $f[$pyC] = $f[$pyC] -replace 'EXAMPLE_MODE=read', 'EXAMPLE_MODE=write' } 'difiere del generado' -WithPythonProgram
Assert-Arm 'python-modulo-regenerado'          { param($f) $f[$pyM] = [byte[]]($f[$pyM] + [byte]0x0A) } 'el pin es' -WithPythonProgram
Assert-Arm 'python-modulo-faltante'            { param($f) $f[$pyM] = $null } 'el manifiesto no lo fija' -WithPythonProgram
Assert-Arm 'python-modulo-tras-manifiesto'     $null 'el pin es' { param($d) [IO.File]::AppendAllText((Join-Path $d $pyM), "`n") } -WithPythonProgram
Assert-Arm 'python-sin-clone'                  { param($f) $f['backends\example-py\example-repo\pkg\__init__.py'] = $null } 'el clone no esta en el manifiesto' -WithPythonProgram
Assert-Arm 'python-con-parametros'             { param($f) $f['backends\example-py.json'] = '{}' } 'no lleva archivo de parametros' -WithPythonProgram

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
if ([Linq.Enumerable]::SequenceEqual([byte[]][IO.File]::ReadAllBytes($launcher), [byte[]]$orig)) { Write-Output 'CONTROL: el modulo no cambio en disco'; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
$w = Write-BrokerPythonProgramInputs $in (Join-Path $scratch 'py-work')
$staged = @(Get-ChildItem -LiteralPath $w.Modules -File | ForEach-Object Name)
Write-Cell 'python-archivo-plantado-ignorado' (($staged -join ',') -ceq 'example_launcher.py') "modulos escritos: $($staged -join ', ')"
$written = [IO.File]::ReadAllBytes((Join-Path $w.Modules 'example_launcher.py'))
Write-Cell 'python-cambio-tras-el-chequeo' ([Linq.Enumerable]::SequenceEqual([byte[]]$written, [byte[]]$orig)) 'se escribe lo leido en el chequeo, no lo que hay ahora en disco'
$msg = $null; try { [void](Read-BrokerPythonProgramInputs $e) } catch { $msg = $_.Exception.Message }
Write-Cell 'python-byte-cambiado-antes' ($null -ne $msg -and $msg -like '*el pin es*') $(if ($msg) { $msg } else { 'pasa' })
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
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $(if ($joined) { $joined } else { 'pasa' })
}
Assert-NodePins 'node-entrada-limpia'            $null ''
Assert-NodePins 'node-campo-desconocido'         { param($e) $e['Extra'] = 1 } "el campo 'Extra' no va"
Assert-NodePins 'node-campo-faltante'            { param($e) $e.Remove('Comments') } 'le faltan los campos Comments'
Assert-NodePins 'node-env-es-secreto'            { param($e) $e.Env['EXAMPLE_KEY'] = 'x' } 'es la variable de un secreto'
Assert-NodePins 'node-secreto-fuera-del-prefijo' { param($e) $e.Secrets['EXAMPLE_KEY'] = 'EX_A_CLIENT_SECRET' } 'no lleva el prefijo EXAMPLE_NODE_'
Assert-NodePins 'node-env-node-options'          { param($e) $e.Env['NODE_OPTIONS'] = '--require x.js' } "Env: 'NODE_OPTIONS' es una variable del propio runtime (NODE_*)"
Assert-NodePins 'node-env-openssl-conf'          { param($e) $e.Env['OPENSSL_CONF'] = 'x.cnf' } "Env: 'OPENSSL_CONF' es una variable del propio runtime (OPENSSL_*)"
Assert-NodePins 'node-env-ssl-cert-file'         { param($e) $e.Env['SSL_CERT_FILE'] = 'x.pem' } "Env: 'SSL_CERT_FILE' es una variable del propio runtime (SSL_CERT_*)"
Assert-NodePins 'node-secreto-node-options'      { param($e) $e.Secrets.Remove('EXAMPLE_KEY'); $e.Secrets['NODE_OPTIONS'] = 'EXAMPLE_NODE_KEY' } "Secrets: 'NODE_OPTIONS' es una variable del propio runtime (NODE_*)"
Assert-NodePins 'node-sin-secretos'            { param($e) $e.Secrets = [ordered]@{} } 'Secrets no es un mapa con al menos un secreto'
Assert-NodePins 'node-prefijo-pisado'            { param($e) $e.StorePrefix = 'EX_' } 'se pisa con'
Assert-NodePins 'node-nombre-tomado'             { param($e) $e.Backend = $BrokerProgramBackend } 'ya es el nombre de otro backend'
Assert-NodePins 'node-zip-sha-minusculas'        { param($e) $e.Node['ZipSha256'] = $e.Node['ZipSha256'].ToLowerInvariant() } 'ZipSha256 no es un SHA-256 en mayusculas'
Assert-NodePins 'node-campo-de-node-ajeno'       { param($e) $e.Node['Url'] = 'https://example.invalid/' } "Node: el campo 'Url' no va"
Assert-NodePins 'node-entrada-del-zip-sube'      { param($e) $e.Node['ExeEntry'] = '../node.exe' } 'ExeEntry no es una entrada del zip'
Assert-NodePins 'node-inputs-absoluta'           { param($e) $e.Inputs = 'C:\inputs' } 'Inputs debe ser una carpeta relativa'
Assert-NodePins 'node-lock-ruta-absoluta'        { param($e) $e.Lock['Path'] = 'C:\x\package-lock.json' } 'Lock: Path debe ser una ruta relativa'
Assert-NodePins 'node-entry-sale-de-la-app'      { param($e) $e.Entry = '..\outside.js' } 'no es una ruta dentro de la app'
Assert-NodePins 'node-comentario-multilinea'     { param($e) $e.Comments['Env'] = @("a`nb") } 'no es texto de una linea'
Assert-NodePins 'node-comentario-de-otro-campo'  { param($e) $e.Comments['Secrets'] = @('x') } "Comments: 'Secrets' no es un campo que lleve comentario"

$BrokerNodePrograms = @(New-NodeEntry); $BrokerNodeProgramNames = @('example-node')
$ndC = 'backends\example-node.conf'; $ndApp = 'backends\example-node\app\node_modules\example-server'
Assert-Arm 'node-limpia'                       $null '' -WithNodeProgram
Assert-Arm 'node-conf-cambiada'                { param($f) $f[$ndC] = $f[$ndC] -replace 'EXAMPLE_TRANSPORT=stdio', 'EXAMPLE_TRANSPORT=http' } 'difiere del generado' -WithNodeProgram
Assert-Arm 'node-node-options'                 { param($f) $f[$ndC] = $f[$ndC] + "env = NODE_OPTIONS=--require x.js`n" } 'difiere del generado' -WithNodeProgram
Assert-Arm 'node-con-parametros'               { param($f) $f['backends\example-node.json'] = '{}' } 'un programa Node no lleva archivo de parametros' -WithNodeProgram
Assert-Arm 'node-cambio-tras-manifiesto'       $null 'no coincide con el manifiesto' { param($d) [IO.File]::AppendAllText((Join-Path $d $ndC), "env = NODE_OPTIONS=x`n") } -WithNodeProgram
Assert-Arm 'node-carpeta-logs'                 $null 'no lo hace ningun pin' { param($d)
  [void][IO.Directory]::CreateDirectory((Join-Path $d "$ndApp\logs")); [IO.File]::WriteAllText((Join-Path $d "$ndApp\logs\server.log"), "x`n"); Update-Manifest $d } -WithNodeProgram
Assert-Arm 'node-codigo-cambiado'              $null 'el manifiesto lo fija en' { param($d)
  [IO.File]::AppendAllText((Join-Path $d "$ndApp\index.js"), "// x`n"); Update-Manifest $d } -WithNodeProgram
Assert-Arm 'node-archivo-faltante'             $null 'lo hacen los pines y el manifiesto no lo fija' { param($d)
  Remove-Item -LiteralPath (Join-Path $d "$ndApp\index.js"); Update-Manifest $d } -WithNodeProgram
Assert-Arm 'node-node-ajeno'                   $null 'node.exe: el manifiesto lo fija en' { param($d)
  [IO.File]::WriteAllBytes((Join-Path $d 'backends\example-node\node.exe'), [byte[]](0x4D, 0x5A)); Update-Manifest $d } -WithNodeProgram
# An input changed after the source was built is never taken: the check rebuilds the tree from the inputs as they are
# now, and a tarball that no longer meets the lock's sha512 makes that rebuild refuse.
Assert-Arm 'node-entrada-cambiada-tras-armar'  $null 'no se pudo rehacer el arbol de example-node' { param($d) [IO.File]::WriteAllBytes($nodeTgz, [byte[]]($tgz + [byte]0)) } -WithNodeProgram
[IO.File]::WriteAllBytes($nodeTgz, $tgz)

# The three controls of a pinned input, on the inputs of the same entry:
# - a tarball in the inputs folder that no lock entry names is never unpacked, because only the lock is read for names;
# - the Node zip changed before the read is refused by its pin, and a tarball changed is refused by the lock's sha512.
[IO.File]::WriteAllBytes((Join-Path $nodeIn 'tarballs\planted+planted-1.0.0.tgz'), (New-Tgz ([ordered]@{ 'index.js' = "console.log('planted')`n" })))
$t = Join-Path $scratch 'node-tree-plantado'
[void](New-BrokerNodeProgramTree (New-NodeEntry) $t)
$made = @(Get-ChildItem -LiteralPath $t -Recurse -File | ForEach-Object { $_.FullName.Substring($t.Length + 1) } | Sort-Object)
$expected = @('app\node_modules\example-server\index.js', 'app\node_modules\example-server\package.json', 'app\package-lock.json', 'app\package.json', 'node-LICENSE', 'node.exe')
Write-Cell 'node-tarball-plantado-ignorado' (($made -join ',') -ceq ($expected -join ',')) "archivos escritos: $($made -join ', ')"
$zipBytes = [IO.File]::ReadAllBytes($nodeZip)
[IO.File]::WriteAllBytes($nodeZip, [byte[]]($zipBytes + [byte]0))
$msg = $null; try { [void](New-BrokerNodeProgramTree (New-NodeEntry) (Join-Path $scratch 'node-tree-zip')) } catch { $msg = $_.Exception.Message }
[IO.File]::WriteAllBytes($nodeZip, $zipBytes)
Write-Cell 'node-zip-cambiado-antes' ($null -ne $msg -and $msg -like '*el pin es*') $(if ($msg) { $msg } else { 'pasa' })
[IO.File]::WriteAllBytes($nodeTgz, [byte[]]($tgz + [byte]0))
$msg = $null; try { [void](New-BrokerNodeProgramTree (New-NodeEntry) (Join-Path $scratch 'node-tree-tgz')) } catch { $msg = $_.Exception.Message }
[IO.File]::WriteAllBytes($nodeTgz, $tgz)
Write-Cell 'node-tarball-cambiado-antes' ($null -ne $msg -and $msg -like '*no cumple la integridad*') $(if ($msg) { $msg } else { 'pasa' })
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
if (($fired -join ',') -cne 'fsmonitor,post-index-change') { Write-Output "CONTROL: la config hostil del repo de prueba no corrio nada con git status ($($fired -join ', '))"; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
Get-ChildItem -LiteralPath $gitMarks -File | Remove-Item -Force
$gitArgs = Get-BrokerCloneGitArgs $gitRepo
git @gitArgs status --porcelain | Out-Null
$fired = @(Get-ChildItem -LiteralPath $gitMarks -File | ForEach-Object Name)
Write-Cell 'clone-git-sin-config-del-repo' ($fired.Count -eq 0) $(if ($fired.Count) { "corrio: $($fired -join ', ')" } else { 'ni fsmonitor ni hooks del repo corrieron' })
# And the generator calls git on the clone only through those arguments.
$genText = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'New-BrokerInstallSource.ps1'))
$throughArgs = ([regex]::Matches($genText, 'git @gitArgs ')).Count
$direct = ([regex]::Matches($genText, 'git -C \$(?!Repo\b)')).Count
Write-Cell 'clone-git-por-sus-argumentos' ($throughArgs -eq 2 -and $direct -eq 0) "llamadas por Get-BrokerCloneGitArgs: $throughArgs, otras git -C: $direct"

# The rollback arm's probe: the clean source passes; its conf takes no key but its program and `-I`, and its tree is
# exactly the library's fixed files at their digests, on disk and in the manifest.
$pc = "backends\$BrokerProbeBackend.conf"; $pexe = "backends\$BrokerProbeBackend\python.exe"
$pvenv = "backends\$BrokerProbeBackend\pyvenv.cfg\README.txt"
Assert-Arm 'sonda-limpia'                  $null '' -WithProbe
Assert-Arm 'sonda-con-secreto'             { param($f) $f[$pc] = $f[$pc] + "secret = GOOGLE_OAUTH_CLIENT_ID from EX_A_CLIENT_ID`n" } "la clave 'secret' no va en la sonda" -WithProbe
Assert-Arm 'sonda-con-env'                 { param($f) $f[$pc] = $f[$pc] + "env = X=1`n" } "la clave 'env' no va en la sonda" -WithProbe
Assert-Arm 'sonda-args-de-mas'             { param($f) $f[$pc] = $f[$pc] + "arg = -m`narg = http.server`n" } "se espera solo '-I'" -WithProbe
Assert-Arm 'sonda-sin-menos-I'             { param($f) $f[$pc] = $f[$pc] -replace "arg = -I`n", '' } "se espera solo '-I'" -WithProbe
Assert-Arm 'sonda-programa-ajeno'          { param($f) $f[$pc] = $f[$pc] -replace 'backends\\probe\\python\.exe', 'backends\example-gw-a\python.exe' } 'se espera C:\Program Files' -WithProbe
Assert-Arm 'sonda-con-parametros'          { param($f) $f["backends\$BrokerProbeBackend.json"] = '{}' } 'la sonda no lleva archivo de parametros' -WithProbe
Assert-Arm 'sonda-archivo-de-mas'          { param($f) $f["backends\$BrokerProbeBackend\server.py"] = "print(1)`n" } 'no es un archivo de la sonda' -WithProbe
Assert-Arm 'sonda-sin-carpeta-pyvenv'      { param($f) $f[$pvenv] = $null } 'el manifiesto no lo fija' -WithProbe
Assert-Arm 'sonda-programa-cambiado'       { param($f) $f[$pexe] = [byte[]](0x4D, 0x5A, 0x90, 0x00) } 'el pin es' -WithProbe
Assert-Arm 'sonda-cambio-tras-manifiesto'  $null 'el pin es' { param($d) [IO.File]::AppendAllText((Join-Path $d $pexe), "x") } -WithProbe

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
Assert-Arm 'ssh-a-limpia'                    $null '' -WithSshAgent
Assert-Arm 'ssh-a-host-ajeno'                { param($f) $f[$sa] = $f[$sa].Replace($hostAEd25519, $foreignBlob) } 'difiere del generado' -WithSshAgent
Assert-Arm 'ssh-a-host-de-mas'               { param($f) $f[$sa] = $f[$sa] + "host-key = $foreignBlob`n" } 'difiere del generado' -WithSshAgent
Assert-Arm 'ssh-a-sin-host-rsa'              { param($f) $f[$sa] = ($f[$sa] -split "`n" | Where-Object { $_ -notlike 'host-key = AAAAB3NzaC1yc2E*' }) -join "`n" } 'difiere del generado' -WithSshAgent
Assert-Arm 'ssh-a-clave-de-mas'              { param($f) $f[$sa] = $f[$sa] -replace '(?m)^max-sessions', "key = EX_SSH_A_THIRD_SEED $($sshA.Keys[0].Fingerprint) example-third`nmax-sessions" } 'difiere del generado' -WithSshAgent
Assert-Arm 'ssh-a-huella-cambiada'           { param($f) $f[$sa] = $f[$sa].Replace($keyTwoFp, $keyTwoFpOff) } 'difiere del generado' -WithSshAgent
Assert-Arm 'ssh-a-con-parametros'            { param($f) $f["backends\$($sshA.Backend).json"] = '{}' } 'un backend ssh-agent no lleva archivo de parametros' -WithSshAgent
Assert-Arm 'ssh-a-con-carpeta'               { param($f) $f["backends\$($sshA.Backend)\python.exe"] = [byte[]](0x4D, 0x5A) } 'no lleva carpeta de programa' -WithSshAgent
Assert-Arm 'ssh-a-cambio-tras-manifiesto'    $null 'no coincide con el manifiesto' { param($d) [IO.File]::AppendAllText((Join-Path $d $sa), "host-key = $foreignBlob`n") } -WithSshAgent
# The second backend is judged against ITS table, never against the first one's. The first conf under the second's
# name, a host key of the first that would let the second's key sign for that host, an imported key beside the
# generated one, and a parameter file are each refused.
Assert-Arm 'ssh-b-con-conf-de-a'             { param($f) $f[$sb] = $f[$sa] } "${sb}: difiere del generado" -WithSshAgent
Assert-Arm 'ssh-b-host-de-a'                 { param($f) $f[$sb] = $f[$sb] -replace '(?m)^max-sessions', "host-key = $hostAEd25519`nmax-sessions" } "${sb}: difiere del generado" -WithSshAgent
Assert-Arm 'ssh-b-clave-importada'           { param($f) $f[$sb] = $f[$sb] -replace '(?m)^generated-key', "key = EX_SSH_B_X_SEED $($sshA.Keys[0].Fingerprint) x`ngenerated-key" } "${sb}: difiere del generado" -WithSshAgent
Assert-Arm 'ssh-b-con-parametros'            { param($f) $f["backends\$($sshB.Backend).json"] = '{}' } 'un backend ssh-agent no lleva archivo de parametros' -WithSshAgent
Assert-Arm 'ssh-b-solo'                      { param($f) $f[$sa] = $null } '' -WithSshAgent

# The hand-out entries. The backend-secret rule first: a store under any backend's prefix, in any letter case, is refused, the
# MCP secret, the imported seed and the generated seed alike. Each arm changes one field of a copy of a clean entry.
$hoDb = $BrokerHandouts[0]; $hoTok = $BrokerHandouts[1]
function Assert-HoPins([string]$Name, $Base, [scriptblock]$Mutate, [string]$Expect) {
  $script:n++
  $e = [ordered]@{}; foreach ($k in $Base.Keys) { $e[$k] = $Base[$k] }
  if ($Mutate) { & $Mutate $e }
  $bad = Get-BrokerHandoutPinRefusals $e; $joined = $bad -join ' | '
  $ok = if ($Expect -eq '') { $bad.Count -eq 0 } else { $bad.Count -gt 0 -and $joined -like "*$Expect*" }
  if (-not $ok) { $script:failed++ }
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $(if ($joined) { $joined } else { 'pasa' })
}
Assert-HoPins 'ho-entrada-limpia'              $hoDb  $null ''
Assert-HoPins 'ho-entrada-armada-limpia'       $hoTok $null ''
Assert-HoPins 'ho-secreto-de-backend-mcp'      $hoDb  { param($e) $e.SecretStore = 'EX_A_CLIENT_SECRET' } "lleva el prefijo 'EX_A_'"
Assert-HoPins 'ho-semilla-importada-minusculas' $hoDb { param($e) $e.SecretStore = 'ex_ssh_a_one_seed' } "lleva el prefijo 'EX_SSH_A_'"
Assert-HoPins 'ho-semilla-generada'            $hoDb  { param($e) $e.SecretStore = 'EX_SSH_B_DEPLOY_SEED' } "lleva el prefijo 'EX_SSH_B_'"
Assert-HoPins 'ho-store-mal-formado'           $hoDb  { param($e) $e.SecretStore = 'DB PASSWORD' } 'no es un nombre guardado'
Assert-HoPins 'ho-env-del-broker'              $hoDb  { param($e) $e.Env = 'Path' } 'arma para cada programa'
Assert-HoPins 'ho-env-mal-formado'             $hoDb  { param($e) $e.Env = 'PG-PASSWORD' } 'no es un nombre de variable'
Assert-HoPins 'ho-techo-sobre-el-del-broker'   $hoTok { param($e) $e.ArmCeilingMinutes = 121 } 'no es un entero de 1 a 120'
Assert-HoPins 'ho-techo-cero'                  $hoTok { param($e) $e.ArmCeilingMinutes = 0 } 'no es un entero de 1 a 120'
Assert-HoPins 'ho-techo-como-texto'            $hoTok { param($e) $e.ArmCeilingMinutes = '15' } 'no es un entero de 1 a 120'
Assert-HoPins 'ho-techo-en-el-limite'          $hoTok { param($e) $e.ArmCeilingMinutes = 120 } ''
Assert-HoPins 'ho-campo-de-mas'                $hoDb  { param($e) $e['Extra'] = 1 } "el campo 'Extra' no va en un hand-out"
Assert-HoPins 'ho-campo-faltante'              $hoDb  { param($e) $e.Remove('ArmCeilingMinutes') } 'le faltan los campos ArmCeilingMinutes'
Assert-HoPins 'ho-nombre-de-otro-backend'      $hoDb  { param($e) $e.Backend = 'example-ssh-a' } 'ya es el nombre de otro backend'
Assert-HoPins 'ho-nombre-mal-formado'          $hoDb  { param($e) $e.Backend = 'Example_DB' } 'no es un nombre de backend'
# One conf per stored value: a second entry naming the first one's store in another letter case refuses.
$savedHo = $BrokerHandouts
$BrokerHandouts = @($hoDb, [ordered]@{ Backend = 'example-db-two'; SecretStore = 'example_db_password'; Env = 'DB_PASS'; ArmCeilingMinutes = $null })
$dupe = Get-BrokerHandoutPinRefusals $BrokerHandouts[1]
$BrokerHandouts = $savedHo
Write-Cell 'ho-store-de-dos-hand-outs' (($dupe -join ' | ') -like '*lo nombra mas de un hand-out*') $(if ($dupe.Count) { $dupe -join ' | ' } else { 'pasa' })
# The generated confs: an unarmed one carries no arm line, an armed one carries both.
$genDb = New-BrokerHandoutConf $hoDb; $genTok = New-BrokerHandoutConf $hoTok
Write-Cell 'ho-conf-sin-armar' ($genDb -cnotmatch 'armed' -and $genDb -cmatch "(?m)^secret = EXAMPLE_DB_PASSWORD$" -and $genDb -cmatch "(?m)^env = PGPASSWORD$") ($genDb -replace "`n", ' / ')
Write-Cell 'ho-conf-armada' ($genTok -cmatch "(?m)^armed = yes$" -and $genTok -cmatch "(?m)^arm-ceiling-minutes = 15$") ($genTok -replace "`n", ' / ')
# A source carrying the hand-outs: each conf judged by equality with its entry, with no parameter file and no folder.
$hd = 'backends\example-db.conf'; $ht = 'backends\example-token.conf'
$addHo = { param($f) $f[$hd] = New-BrokerHandoutConf $hoDb; $f[$ht] = New-BrokerHandoutConf $hoTok }
Assert-Arm 'ho-fuente-limpia'                  $addHo ''
Assert-Arm 'ho-fuente-un-solo-hand-out'        { param($f) $f[$hd] = New-BrokerHandoutConf $hoDb } ''
Assert-Arm 'ho-conf-con-otra-variable'         { param($f) & $addHo $f; $f[$hd] = $f[$hd] -replace 'env = PGPASSWORD', 'env = POSTGRES_PASSWORD' } "${hd}: difiere del generado"
Assert-Arm 'ho-conf-con-secreto-de-backend'    { param($f) & $addHo $f; $f[$hd] = $f[$hd] -replace 'secret = EXAMPLE_DB_PASSWORD', 'secret = EX_A_CLIENT_SECRET' } "${hd}: difiere del generado"
Assert-Arm 'ho-conf-armada-sin-ventana'        { param($f) & $addHo $f; $f[$ht] = ($f[$ht] -split "`n" | Where-Object { $_ -notlike 'arm*' }) -join "`n" } "${ht}: difiere del generado"
Assert-Arm 'ho-conf-fuera-del-perfil'          { param($f) & $addHo $f; $f['backends\example-other.conf'] = "kind = handout`nsecret = EXAMPLE_OTHER`nenv = OTHER`n" } 'example-other.conf: ese backend no esta'
Assert-Arm 'ho-con-parametros'                 { param($f) & $addHo $f; $f['backends\example-db.json'] = '{}' } 'un hand-out no lleva archivo de parametros'
Assert-Arm 'ho-con-carpeta'                    { param($f) & $addHo $f; $f['backends\example-db\x.exe'] = [byte[]](0x4D, 0x5A) } 'un hand-out no lleva carpeta de programa'
Assert-Arm 'ho-con-cliente-en-la-raiz'         { param($f) & $addHo $f; $f['handout.exe'] = [byte[]](0x4D, 0x5A) } ''

# A source COPIED from the install: a listed copy is judged by byte equality with the installed tree
# and only then left out of the library's content judgement. The installed tree here is a scratch folder (roots
# rewritten), never the real one. The serving conf is the example Python program's generated conf without its
# `armed-env` line, as a conf an older library generated would be: the library refuses it, and only a byte-equal copy
# of what is installed is exempt. Each arm states every refusal it expects (all must appear).
$BrokerPythonPrograms = @(New-PyEntry); $BrokerPythonProgramNames = @('example-py')
$tg = $pyC; $tgL = $pyM
$copyRoots = [pscustomobject]@{ Install = (Join-Path $scratch 'instalado'); State = $roots.State }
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
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $(if ($joined) { $joined } else { 'pasa' })
}
$serving = & $servingTg $copyRoots
$asServed = { param($f) $f[$tg] = $serving }
if ($serving -like '*armed-env*' -or $serving -notlike '*max-sessions = 1*') { Write-Output 'CONTROL: el conf que sirve no se armo como se espera'; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
# 1: equal passes (the control), one byte off is refused AND stays judged by the library.
Assert-Copy 'copia-igual-pasa'               $asServed @{ $tg = $serving } @($tg) @()
Assert-Copy 'copia-difiere-un-byte'          $asServed @{ $tg = $serving + ' ' } @($tg) @('figura como copiado pero difiere', 'difiere del generado')
# 2: a listed copy with nothing installed to compare is refused, never passed for lack of a counterpart.
Assert-Copy 'copia-sin-contraparte'          $asServed @{ $gwB = 'x' } @($tg) @('no hay', 'con que compararlo', 'difiere del generado')
Assert-Copy 'copia-fuera-del-manifiesto'     $asServed @{ $tg = $serving } @($tg, 'backends\otro.conf') @('backends\otro.conf: figura como copiado pero el manifiesto no lo fija')
Assert-Copy 'copia-ruta-de-programa'         $asServed @{ $tg = $serving } @($tg, $tgL) @('no es un archivo de primer nivel de backends')
# 3: no list (and an empty one) falls to the strict path.
Assert-Copy 'copia-sin-lista'                $asServed @{ $tg = $serving } $null @('difiere del generado')
Assert-Copy 'copia-lista-vacia'              $asServed @{ $tg = $serving } @() @('difiere del generado')
# 4: a GENERATED conf without armed-env is still refused while another file is a valid copy: the exemption attaches to
# the copy, never to the name.
Assert-Copy 'generado-sin-armed-env'         $asServed @{ $gwB = (New-BrokerBackendConf 'example-gw-b' $copyRoots) } @($gwB) @('difiere del generado')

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
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $(if ($joined) { $joined } else { 'pasa' })
}
# The control: a copy at its pin passes with nothing installed to compare it with.
Assert-ChainCopy 'cadena-copia-en-su-pin-pasa'    @{ $tg = $servingSha } @()
Assert-ChainCopy 'cadena-copia-fuera-de-su-pin'   @{ $tg = ('0' * 64) } @('difiere de la base firmada', 'difiere del generado')
Assert-ChainCopy 'cadena-base-no-la-fija'         @{ 'backends\otro.conf' = $servingSha } @('la base firmada no lo fija', 'difiere del generado')

# The base itself: its SHA256SUMS must hash to the signed digest, and the copy must hold exactly its pinned files.
$baseDir = Join-Path $scratch 'base-de-cadena'
$baseFiles = [ordered]@{ 'backends\uno.conf' = "program = x`n"; 'backends\uno\app.txt' = 'app'; 'relay.exe' = 'r' }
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
Write-ChainCell 'cadena-base-firmada-se-lee' ($basePins.Count -eq 2 -and -not $basePins.ContainsKey('relay.exe')) "$($basePins.Count) pines de backends\"
$err = try { [void](Read-BrokerSourceBasePins $baseDir ('0' * 64)); '' } catch { "$_" }
Write-ChainCell 'cadena-base-otra-huella-se-rechaza' ($err -like '*no es la firmada*') $err
# The copy, judged as the generator judges it: equal, one byte changed, a file more, a file less, a link.
$copyDir = Join-Path $scratch 'copia-de-cadena'
function Reset-ChainCopy {
  if (Test-Path -LiteralPath $copyDir) { Remove-Item -LiteralPath $copyDir -Recurse -Force }
  Copy-Item -LiteralPath (Join-Path $baseDir 'backends') -Destination (Join-Path $copyDir 'backends') -Recurse
}
Reset-ChainCopy
$x = @(Get-BrokerCopyBaseRefusals $copyDir $basePins)
Write-ChainCell 'cadena-copia-igual-pasa' ($x.Count -eq 0) ($x -join ' | ')
[IO.File]::WriteAllText((Join-Path $copyDir 'backends\uno.conf'), "program = y`n", $utf8)
$x = @(Get-BrokerCopyBaseRefusals $copyDir $basePins)
Write-ChainCell 'cadena-un-byte-cambiado-se-rechaza' (($x -join ' | ') -like '*uno.conf: tiene*la base firmada lo fija*') ($x -join ' | ')
Reset-ChainCopy
[IO.File]::WriteAllText((Join-Path $copyDir 'backends\dos.conf'), "program = x`n", $utf8)
$x = @(Get-BrokerCopyBaseRefusals $copyDir $basePins)
Write-ChainCell 'cadena-archivo-de-mas-se-rechaza' (($x -join ' | ') -like '*dos.conf: la base firmada no lo fija*') ($x -join ' | ')
Reset-ChainCopy
Remove-Item -LiteralPath (Join-Path $copyDir 'backends\uno\app.txt')
$x = @(Get-BrokerCopyBaseRefusals $copyDir $basePins)
Write-ChainCell 'cadena-archivo-de-menos-se-rechaza' (($x -join ' | ') -like '*app.txt: la base firmada lo fija y la copia no lo tiene*') ($x -join ' | ')
Reset-ChainCopy
[void][IO.Directory]::CreateDirectory((Join-Path $scratch 'fuera'))
New-Item -ItemType Junction -Path (Join-Path $copyDir 'backends\enlace') -Target (Join-Path $scratch 'fuera') | Out-Null
$x = @(Get-BrokerCopyBaseRefusals $copyDir $basePins)
Write-ChainCell 'cadena-enlace-se-rechaza' (($x -join ' | ') -like '*enlace: es un enlace*') ($x -join ' | ')
Remove-Item -LiteralPath (Join-Path $copyDir 'backends\enlace') -Force

# The chain check (Test-BrokerSourceChain): a scratch install and two links, judged on their manifests. The control fits;
# each negative changes one thing and must be reported, so the check is shown to see a difference.
$chainRoot = Join-Path $scratch 'cadena'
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
$inst = Join-Path $chainRoot 'instalado'
New-ChainTree $inst $instFiles
$l1 = Join-Path $chainRoot 'eslabon-1'; $l1Sha = New-ChainTree $l1 $l1Files -WithManifest
$l2 = Join-Path $chainRoot 'eslabon-2'; $l2Sha = New-ChainTree $l2 $l2Files -WithManifest
$goodChain = @([pscustomobject]@{ Source = $l1; Sha256 = $l1Sha; Backend = 'b' }, [pscustomobject]@{ Source = $l2; Sha256 = $l2Sha; Backend = 'c' })
function Assert-Chain([string]$Name, [object[]]$Links, [string]$Expect) {
  $r = Test-BrokerSourceChain $inst $Links
  $joined = $r.Refusals -join ' | '
  $ok = if (-not $Expect) { $r.Refusals.Count -eq 0 } else { $joined -like "*$Expect*" }
  Write-ChainCell $Name $ok $(if ($joined) { $joined } else { "encaja; huella del instalado $($r.InstallDigest)" })
}
Assert-Chain 'cadena-encaja'                    $goodChain ''
# The check must be shown to see a difference on the install side: one byte changed, one file missing.
[IO.File]::WriteAllText((Join-Path $inst 'backends\a\x.txt'), 'X', $utf8)
Assert-Chain 'cadena-instalado-un-byte-distinto' $goodChain 'eslabon 1: backends\a\x.txt: difiere, en los demas backends del eslabon 1 es'
New-ChainTree $inst $instFiles
Remove-Item -LiteralPath (Join-Path $inst 'backends\a\x.txt')
Assert-Chain 'cadena-instalado-sin-un-archivo'   $goodChain 'eslabon 1: backends\a\x.txt: esta en los demas backends del eslabon 1 y no en el arbol instalado'
New-ChainTree $inst $instFiles
# The links themselves: a wrong digest, a link built on the wrong tree, a declared backend the link does not carry.
Assert-Chain 'cadena-huella-equivocada'          @([pscustomobject]@{ Source = $l1; Sha256 = ('0' * 64); Backend = 'b' }) 'la base no es la firmada'
$l2bad = Join-Path $chainRoot 'eslabon-2-mal'
$l2badFiles = [ordered]@{ 'relay.exe' = 'r'; 'backends\a.conf' = "program = a`n"; 'backends\a\x.txt' = 'x'; 'backends\b.conf' = "program = b`n"; 'backends\c.conf' = "program = c`n" }
$l2badSha = New-ChainTree $l2bad $l2badFiles -WithManifest
Assert-Chain 'cadena-eslabon-sobre-otro-arbol'   @($goodChain[0], [pscustomobject]@{ Source = $l2bad; Sha256 = $l2badSha; Backend = 'c' }) 'eslabon 2: backends\b\y.txt: esta en el eslabon 1 entero y no en los demas backends del eslabon 2'
Assert-Chain 'cadena-backend-declarado-ausente'  @([pscustomobject]@{ Source = $l1; Sha256 = $l1Sha; Backend = 'z' }) 'no fija backends\z.conf'
# The declaration decides the trio: declaring `a` for link 1 leaves b's files among the others, which the install lacks.
Assert-Chain 'cadena-trio-por-declaracion'       @([pscustomobject]@{ Source = $l1; Sha256 = $l1Sha; Backend = 'a' }) 'backends\b.conf: esta en los demas backends del eslabon 1 y no en el arbol instalado'
# The entry script over a chain file: the control exits 0, a changed install exits 1.
$chainFile = Join-Path $chainRoot 'cadena.txt'
[IO.File]::WriteAllText($chainFile, "# prueba`n$l1Sha  b  $l1`n$l2Sha  c  $l2`n", $utf8)
$entryChain = Join-Path $PSScriptRoot 'Test-BrokerSourceChain.ps1'
$o = & (Join-Path $PSHOME 'pwsh.exe') -NoProfile -File $entryChain -ProfilePath $BrokerProfilePath -ChainFile $chainFile -InstallRoot $inst 2>&1 | ForEach-Object { "$_" }
Write-ChainCell 'cadena-script-encaja-sale-0' ($LASTEXITCODE -eq 0 -and ($o -join ' ') -like '*ENCAJA*') ($o | Select-Object -Last 1)
[IO.File]::WriteAllText((Join-Path $inst 'backends\a.conf'), "program = A`n", $utf8)
$o = & (Join-Path $PSHOME 'pwsh.exe') -NoProfile -File $entryChain -ProfilePath $BrokerProfilePath -ChainFile $chainFile -InstallRoot $inst 2>&1 | ForEach-Object { "$_" }
Write-ChainCell 'cadena-script-no-encaja-sale-1' ($LASTEXITCODE -eq 1 -and ($o -join ' ') -like '*NO ENCAJA*') (($o | Where-Object { $_ -like '*eslabon 1*' }) -join ' | ')
$BrokerPythonPrograms = $savedPy; $BrokerPythonProgramNames = $savedPyNames

function Assert-Pins([string]$Name, [scriptblock]$Mutate, [string]$Expect) {
  $script:n++
  $p = $sshA | ConvertTo-Json -Depth 5 | ConvertFrom-Json -AsHashtable
  if ($Mutate) { & $Mutate $p }
  $got = (Get-BrokerSshAgentPinRefusals $p) -join ' | '
  $ok = if ($Expect -eq '') { $got -eq '' } else { $got -like "*$Expect*" }
  if (-not $ok) { $script:failed++ }
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $(if ($got) { $got } else { 'pasa' })
}
Assert-Pins 'pines-a-limpios'                 $null ''
Assert-Pins 'pines-blob-sin-su-huella'        { param($p) $p.HostKeys[0].Blob = $foreignBlob } 'la documentada es'
Assert-Pins 'pines-huella-sin-su-blob'        { param($p) $p.HostKeys[2].Fingerprint = $sshB.HostKeys[2].Fingerprint } 'la documentada es'
Assert-Pins 'pines-tipo-cambiado'             { param($p) $p.HostKeys[1].Type = 'ssh-ed25519' } "el blob es de tipo 'ecdsa-sha2-nistp256'"
Assert-Pins 'pines-nombre-sin-prefijo'        { param($p) $p.Keys[0].Store = 'EX_B_ONE_SEED' } 'no lleva el prefijo EX_SSH_A_'
Assert-Pins 'pines-huella-mal-formada'        { param($p) $p.Keys[1].Fingerprint = 'MD5:ab:cd' } 'no es una huella SHA256'
Assert-Pins 'pines-nombre-repetido'           { param($p) $p.Keys[1].Store = $p.Keys[0].Store } 'aparece dos veces'
Assert-Pins 'pines-sin-campo'                 { param($p) $p.Remove('GeneratedKeys') } 'le faltan los campos GeneratedKeys'
Assert-Pins 'pines-sin-claves'                { param($p) $p.Keys = @() } 'ninguna clave, ni importada ni generada'
Assert-Pins 'pines-sin-host'                  { param($p) $p.HostKeys = @() } 'ninguna clave de host'
Assert-Pins 'pines-nota-en-dos-lineas'        { param($p) $p.KeysNote = "una`nnota" } 'tiene un salto de linea'
# Against the profile's other tables: a prefix that covers the second table's, so one stored name could belong to both
# backends.
Assert-Pins 'pines-prefijo-pisado'            { param($p) $p.StorePrefix = 'EX_SSH_'; foreach ($k in $p.Keys) { $k.Store = $k.Store -replace '^EX_SSH_A_', 'EX_SSH_' } } "se pisa con el de example-ssh-b"
Assert-Pins 'pines-prefijo-igual'             { param($p) $p.StorePrefix = 'EX_SSH_B_'; foreach ($k in $p.Keys) { $k.Store = $k.Store -replace '^EX_SSH_A_', 'EX_SSH_B_' } } "se pisa con el de example-ssh-b"
# A profile with two tables of one name: the backend's conf could be judged against either.
$n++
$saved = $BrokerSshAgents
$BrokerSshAgents = @($sshA, $sshA)
$dup = (Get-BrokerSshAgentPinRefusals $sshA) -join ' | '
$BrokerSshAgents = $saved
$dupOk = $dup -like "*mas de una tabla ssh-agent llamada 'example-ssh-a'*"
if (-not $dupOk) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($dupOk) { 'ok' } else { 'FAIL' })), 'pines-backend-repetido', $(if ($dup) { $dup } else { 'pasa' })
# The second table: clean, and a host key whose documented fingerprint is another host's.
function Assert-PinsB([string]$Name, [scriptblock]$Mutate, [string]$Expect) {
  $script:n++
  $p = $sshB | ConvertTo-Json -Depth 5 | ConvertFrom-Json -AsHashtable
  if ($Mutate) { & $Mutate $p }
  $got = (Get-BrokerSshAgentPinRefusals $p) -join ' | '
  $ok = if ($Expect -eq '') { $got -eq '' } else { $got -like "*$Expect*" }
  if (-not $ok) { $script:failed++ }
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $(if ($got) { $got } else { 'pasa' })
}
Assert-PinsB 'pines-b-limpios'                 $null ''
Assert-PinsB 'pines-b-huella-de-a'             { param($p) $p.HostKeys[0].Fingerprint = $sshA.HostKeys[0].Fingerprint } 'la documentada es'
Assert-PinsB 'pines-b-blob-de-a'               { param($p) $p.HostKeys[0].Blob = $hostAEd25519 } 'la documentada es'
Assert-PinsB 'pines-b-nombre-de-a'             { param($p) $p.GeneratedKeys[0].Store = 'EX_SSH_A_DEPLOY_SEED' } 'no lleva el prefijo EX_SSH_B_'
# The generated conf of the second table carries one generated-key line and no imported key.
$n++
$glConf = New-BrokerSshAgentConf $sshB
$glOk = $glConf.Contains("`ngenerated-key = EX_SSH_B_DEPLOY_SEED example-deploy`n") -and -not ($glConf -cmatch '(?m)^key = ') -and
  @([regex]::Matches($glConf, '(?m)^host-key = ')).Count -eq 3 -and $glConf.StartsWith('# example-ssh-b - generated')
if (-not $glOk) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($glOk) { 'ok' } else { 'FAIL' })), 'conf-b-generada', $(if ($glOk) { 'una linea generated-key, ninguna key, tres host-key' } else { $glConf })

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
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $(if ($got) { $got } else { 'pasa' })
}
Assert-GeneratedPins 'pines-generada-limpios' $null ''
Assert-GeneratedPins 'pines-generada-sin-prefijo'         { param($p) $p.GeneratedKeys[0].Store = 'EX_SSH_A_DEV_SEED' } 'no lleva el prefijo EXAMPLE_SSH_'
Assert-GeneratedPins 'pines-generada-repite-importada'    { param($p) $p.Keys = @(@{ Store = 'example_ssh_dev_seed'; Fingerprint = $hostG[0].Fingerprint; Comment = 'x' }) } 'aparece dos veces'
Assert-GeneratedPins 'pines-generada-comentario-espacio'  { param($p) $p.GeneratedKeys[0].Comment = 'example dev' } 'no es ASCII imprimible sin espacios'
Assert-GeneratedPins 'pines-nombre-con-guion'             { param($p) $p.GeneratedKeys[0].Store = 'EXAMPLE_SSH_dev-seed' } 'no es un nombre guardado que el broker acepte'
Assert-GeneratedPins 'pines-nombre-con-salto-final'       { param($p) $p.GeneratedKeys[0].Store = "EXAMPLE_SSH_DEV_SEED`n" } 'no es un nombre guardado que el broker acepte'
Assert-GeneratedPins 'pines-backend-ajeno'                { param($p) $p.Backend = $BrokerProbeBackend } 'ya es el nombre de otro backend'
# A program backend's name is taken too: the neutral Python and Node entries stand in for the profile's lists.
$BrokerPythonPrograms = @(New-PyEntry); $BrokerPythonProgramNames = @('example-py')
$BrokerNodePrograms = @(New-NodeEntry); $BrokerNodeProgramNames = @('example-node')
Assert-GeneratedPins 'pines-backend-de-programa-python'   { param($p) $p.Backend = 'example-py' } 'ya es el nombre de otro backend'
Assert-GeneratedPins 'pines-backend-de-programa-node'     { param($p) $p.Backend = 'example-node' } 'ya es el nombre de otro backend'
$BrokerPythonPrograms = $savedPy; $BrokerPythonProgramNames = $savedPyNames
$BrokerNodePrograms = $savedNode; $BrokerNodeProgramNames = $savedNodeNames
Assert-GeneratedPins 'pines-backend-de-ambito'            { param($p) $p.Backend = @($BrokerAmbits.Keys)[0] } 'ya es el nombre de otro backend'
Assert-GeneratedPins 'pines-backend-largo'                { param($p) $p.Backend = 'b' * 65 } 'no es un nombre de backend'
Assert-GeneratedPins 'pines-generada-huella-ajena'        { param($p) $p.HostKeys[0].Fingerprint = $sshA.HostKeys[0].Fingerprint } 'la documentada es'
# The generated conf of that table carries the slot as `generated-key` and no `key` line.
$n++
$bbConf = New-BrokerSshAgentConf ($generatedTable | ConvertTo-Json -Depth 5 | ConvertFrom-Json -AsHashtable)
$bbOk = $bbConf.Contains("`ngenerated-key = EXAMPLE_SSH_DEV_SEED example-dev`n") -and -not ($bbConf -cmatch '(?m)^key = ') -and $bbConf.StartsWith('# example-ssh - generated')
if (-not $bbOk) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($bbOk) { 'ok' } else { 'FAIL' })), 'conf-generada', $(if ($bbOk) { 'una linea generated-key, ninguna key' } else { $bbConf })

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
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $(if ($got) { $got } else { 'pasa' })
}
Assert-KeyPins 'clave-limpia'                    $null ''
Assert-KeyPins 'clave-sin-campo'                 { param($p) $p.Remove('ReviewedHost') } 'le faltan los campos ReviewedHost'
Assert-KeyPins 'clave-nombre-ajeno'              { param($p) $p.Backend = $BrokerProbeBackend } 'ya es el nombre de otro backend'
Assert-KeyPins 'clave-nombre-de-ssh'             { param($p) $p.Backend = 'example-ssh-a' } 'ya es el nombre de otro backend'
$BrokerNodePrograms = @(New-NodeEntry); $BrokerNodeProgramNames = @('example-node')
Assert-KeyPins 'clave-nombre-de-programa-node'   { param($p) $p.Backend = 'example-node' } 'ya es el nombre de otro backend'
Assert-KeyPins 'clave-prefijo-de-programa-node'  { param($p) $p.StorePrefix = 'EXAMPLE_NODE_'; $p.SecretStore = 'EXAMPLE_NODE_KEY' } "se pisa con 'EXAMPLE_NODE_'"
$BrokerNodePrograms = $savedNode; $BrokerNodeProgramNames = $savedNodeNames
Assert-KeyPins 'clave-sin-su-prefijo'            { param($p) $p.SecretStore = 'EX_A_CLIENT_SECRET' } 'no lleva el prefijo EXAMPLE_KEY_'
Assert-KeyPins 'clave-pin-en-minusculas'         { param($p) $p.ProgramSha256 = $stubSha.ToLowerInvariant() } 'no es un SHA-256 en mayusculas'
Assert-KeyPins 'clave-programa-con-ruta'         { param($p) $p.Program = '..\example-mcp.exe' } 'no es un nombre de archivo .exe'
Assert-KeyPins 'clave-env-con-la-clave'          { param($p) $p.Env['EXAMPLE_API_KEY'] = 'x' } 'la clave entra solo por su secreto'
Assert-KeyPins 'clave-host-sin-dominio'          { param($p) $p.ReviewedHost = 'localhost' } 'no es un nombre de host'
# Condition 4: a second entry fed by the same stored blob, in any letter case, is refused.
$twin = $kTable | ConvertTo-Json -Depth 5 | ConvertFrom-Json -AsHashtable
$twin.Backend = 'example-key-two'; $twin.StorePrefix = 'EXAMPLE_KEY_TWO_'
Assert-KeyPins 'clave-blob-compartido'           { param($p) $p.SecretStore = 'example_key_api_key' } 'una clave alimenta un solo backend' -Profile @($kTable, $twin)
$n++
$kConf = New-BrokerApiKeyConf $kTable $roots
$kOk = $kConf.Contains("`nsecret = EXAMPLE_API_KEY from EXAMPLE_KEY_API_KEY`n") -and $kConf.Contains('Reviewed to reach api.example.com only. The broker does not enforce that host') -and
  $kConf.Contains("`nprogram = C:\Program Files\identity-boundary-broker\backends\example-key\example-mcp.exe`n") -and $kConf.Contains("`nenv = EXAMPLE_CACHE_TTL=24h`n")
if (-not $kOk) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($kOk) { 'ok' } else { 'FAIL' })), 'conf-clave-generada', $(if ($kOk) { 'programa, env, secreto y la nota del host' } else { $kConf })
$kc = 'backends\example-key.conf'; $ke = 'backends\example-key\example-mcp.exe'
$addKey = { param($f) $f[$kc] = New-BrokerApiKeyConf $kTable $roots; $f[$ke] = $stubExe }
Assert-Arm 'clave-fuente-limpia'                 { param($f) & $addKey $f } ''
Assert-Arm 'clave-conf-con-otra-clave'           { param($f) & $addKey $f; $f[$kc] = $f[$kc] -replace 'from EXAMPLE_KEY_API_KEY', 'from OTHER_API_KEY' } "${kc}: difiere del generado"
Assert-Arm 'clave-programa-cambiado'             { param($f) & $addKey $f; $f[$ke] = [byte[]](0x4D, 0x5A, 0x00) } 'el pin es'
Assert-Arm 'clave-archivo-de-mas'                { param($f) & $addKey $f; $f['backends\example-key\helper.dll'] = [byte[]](0x4D, 0x5A) } 'su arbol lleva un solo archivo'
Assert-Arm 'clave-sin-programa'                  { param($f) & $addKey $f; $f[$ke] = $null } 'el manifiesto no lo fija'
Assert-Arm 'clave-con-parametros'                { param($f) & $addKey $f; $f['backends\example-key.json'] = '{}' } 'un backend de una clave no lleva archivo de parametros'
Assert-Arm 'clave-programa-tras-manifiesto'      { param($f) & $addKey $f } 'el pin es' { param($d) [IO.File]::AppendAllText((Join-Path $d $ke), 'x') }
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
Assert-ProgramRead 'clave-lee-su-programa'           { [IO.File]::WriteAllBytes((Join-Path $progDir 'example-mcp.exe'), $stubExe) } 'mismos bytes'
Assert-ProgramRead 'clave-programa-plantado'         { [IO.File]::WriteAllBytes((Join-Path $progDir 'example-mcp.exe'), [byte[]](0x4D, 0x5A, 0x00)) } 'hashea'
Assert-ProgramRead 'clave-programa-ausente'          $null 'no existe'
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
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $(if ($msg) { $msg } else { 'pasa' })
}
Assert-Table 'tabla-viva'                   $null ''
Assert-Table 'tabla-contexto-de-mas'        { param($d) $d['contexts']['example_otro'] = $d['contexts']['example_a'] } "'example_otro' no tiene backend"
Assert-Table 'tabla-contexto-faltante'      { param($d) $d['contexts'].Remove('example_b') } "no declara el contexto 'example_b'"
Assert-Table 'tabla-credencial-cruzada'     { param($d) $d['credentials']['example_b']['client_id'] = 'EX_A_CLIENT_ID' } 'no son EX_B_CLIENT_ID'
Assert-Table 'tabla-modo-desconocido'       { param($d) $d['contexts']['example_a']['mode'] = 'any' } "modo inesperado 'any'"
Assert-Table 'tabla-puerto-numerico'        { param($d) $d['contexts']['example_a']['port'] = 8001 } 'puerto inesperado'
Assert-Table 'tabla-retencion-negativa'     { param($d) $d['contexts']['example_a']['attachment_retention_s'] = -1 } 'retencion inesperada'
Assert-Table 'tabla-otro-schema'            { param($d) $d['schema'] = 2 } "schema '2'"
if ($liveTable['contexts'].Count -ne $BrokerAmbits.Count) { Write-Output 'CONTROL: la tabla viva y la del intermediario no tienen la misma cantidad de contextos'; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }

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
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $(if ($msg) { $msg } else { 'pasa' })
}
Assert-TablePin 'tabla-pin-tal-cual'          $null ''
Assert-TablePin 'tabla-pin-otro-digest'       { param($t) $t['Sha256'] = $t['Sha256'].Substring(0, 63) + $(if ($t['Sha256'].EndsWith('0')) { '1' } else { '0' }) } 'el pin es'
Assert-TablePin 'tabla-pin-ruta-absoluta'     { param($t) $t['Path'] = $BrokerGoogleContextsPath } 'no es una ruta relativa'
Assert-TablePin 'tabla-pin-archivo-ausente'   { param($t) $t['Path'] = 'no-existe.json' } 'el perfil lo fija y no existe'
Assert-TablePin 'tabla-pin-sin-digest'        { param($t) $t.Remove('Sha256') } 'necesita Path y un Sha256'

# The work folder: the profile names one folder under %LOCALAPPDATA%, and nothing else in the release scripts builds a
# path there. The neutral profile's name must give exactly that root; a missing key and every name that is not one
# plain folder name must stop the load with its reason.
$wantWork = [IO.Path]::Combine([Environment]::GetFolderPath('LocalApplicationData'), 'example-broker-work')
Write-Cell 'carpeta-de-trabajo-del-perfil' ((Get-BrokerWorkRoot) -ceq $wantWork) "raiz: $(Get-BrokerWorkRoot)"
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
  '{0,-4} {1,-44} {2}' -f ($(if ($ok) { 'ok' } else { 'FAIL' })), $Name, $(if ($msg) { $msg } else { 'pasa' })
}
Assert-WorkFolder 'carpeta-de-trabajo-ausente'      { param($d) $d.Remove('WorkFolder') } "no declara 'WorkFolder'"
Assert-WorkFolder 'carpeta-de-trabajo-subcarpeta'   { param($d) $d['WorkFolder'] = 'example\work' } 'no es un nombre de carpeta'
Assert-WorkFolder 'carpeta-de-trabajo-absoluta'     { param($d) $d['WorkFolder'] = 'C:\example-work' } 'no es un nombre de carpeta'
Assert-WorkFolder 'carpeta-de-trabajo-padre'        { param($d) $d['WorkFolder'] = '..' } 'no es un nombre de carpeta'
Assert-WorkFolder 'carpeta-de-trabajo-dos-puntos'   { param($d) $d['WorkFolder'] = 'example..work' } 'no es un nombre de carpeta'
Assert-WorkFolder 'carpeta-de-trabajo-punto-final'  { param($d) $d['WorkFolder'] = 'example-work.' } 'no es un nombre de carpeta'
Assert-WorkFolder 'carpeta-de-trabajo-vacia'        { param($d) $d['WorkFolder'] = '' } 'no es un nombre de carpeta'
# Every path under %LOCALAPPDATA% goes through Get-BrokerWorkRoot: the library builds it once, the generator never.
$libText = [IO.File]::ReadAllText($lib)
$libLocal = ([regex]::Matches($libText, "GetFolderPath\('LocalApplicationData'\)")).Count
$genLocal = ([regex]::Matches($genText, "GetFolderPath\('LocalApplicationData'\)")).Count
Write-Cell 'carpeta-de-trabajo-un-solo-lugar' ($libLocal -eq 1 -and $genLocal -eq 0) "en la libreria: $libLocal, en el generador: $genLocal"

# The broker's own load (`--check-config`) on a rebased scratch root, with the real release binary. The old layout
# (program tree named for no backend) is the positive control: it must reproduce the refusal of the 2026-11-02 install.
$brokerExe = [IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'target', 'release', 'broker.exe')
if (-not (Test-Path -LiteralPath $brokerExe)) { Write-Output "CONTROL: no hay $brokerExe para la carga"; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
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
Assert-Load 'carga-limpia' $null $true ''
Assert-Load 'carga-layout-viejo' { param($d)
  Rename-Item -LiteralPath (Join-Path $d "backends\$BrokerProgramBackend") -NewName 'google-workspace'
  foreach ($f in (Get-ChildItem -LiteralPath (Join-Path $d 'backends') -Filter *.conf)) {
    $t = [IO.File]::ReadAllText($f.FullName)
    [IO.File]::WriteAllText($f.FullName, $t.Replace("backends\$BrokerProgramBackend\python.exe", 'backends\google-workspace\python.exe'), $utf8)
  } } $false 'has no google-workspace.conf beside it'
Assert-Load 'carga-sin-menos-I' { param($d)
  foreach ($f in (Get-ChildItem -LiteralPath (Join-Path $d 'backends') -Filter *.conf)) {
    $t = [IO.File]::ReadAllText($f.FullName)
    [IO.File]::WriteAllText($f.FullName, $t.Replace("arg = -I`n", ''), $utf8)
  } } $false 'first arg must be -I'
# The broker's own parser on the first generated ssh-agent conf: it loads (host-key types, fingerprints and stored names
# as `parse_ssh_agent` reads them), and a host key under 2048 bits is refused by the broker itself.
Assert-Load 'carga-ssh-a' { param($d)
  [IO.File]::WriteAllText((Join-Path $d "backends\$($sshA.Backend).conf"), (New-BrokerSshAgentConf $sshA), $utf8) } $true ''
# Both ssh-agent backends of the profile load side by side, each on its own pipe.
Assert-Load 'carga-ssh-a-y-b' { param($d)
  foreach ($t in $BrokerSshAgents) { [IO.File]::WriteAllText((Join-Path $d "backends\$($t.Backend).conf"), (New-BrokerSshAgentConf $t), $utf8) } } $true ''
Assert-Load 'carga-ssh-a-host-corto' { param($d)
  # A well-formed RSA blob with a 1024-bit modulus (129 bytes with its sign byte), so the refusal is the size's.
  $str = { param([byte[]]$b) [byte[]]((, [byte]0) * 3 + [byte]$b.Length) + $b }
  $blob = (& $str ([Text.Encoding]::ASCII.GetBytes('ssh-rsa'))) + (& $str ([byte[]](1, 0, 1))) + (& $str ([byte[]](, [byte]0) + [byte[]](, [byte]0xC5) * 128))
  $short = [Convert]::ToBase64String([byte[]]$blob)
  [IO.File]::WriteAllText((Join-Path $d "backends\$($sshA.Backend).conf"), "kind = ssh-agent`nkey = EX_SSH_A_ONE_SEED $($sshA.Keys[0].Fingerprint) example-one`nhost-key = $short`n", $utf8) } $false 'host-key: an RSA modulus under 2048 bits'
# The broker's own parser on the generated conf of the table outside the profile, with a generated key: it loads, so
# the conf syntax the generator writes for a generated slot is the one the service reads.
Assert-Load 'carga-ssh-generada' { param($d)
  [IO.File]::WriteAllText((Join-Path $d 'backends\example-ssh.conf'), (New-BrokerSshAgentConf ($generatedTable | ConvertTo-Json -Depth 5 | ConvertFrom-Json -AsHashtable)), $utf8) } $true ''
# The broker's own parser on a Node program's generated conf and the tree its pins make (the neutral entry's stand-in
# node.exe): a program with no CPython mark keeps its own arguments, so the load passes with node.exe as the program
# and the entry as its one arg.
Assert-Load 'carga-programa-node' { param($d)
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
Assert-SourceLoad 'carga-sonda' $null $true
Assert-SourceLoad 'carga-sonda-sin-carpeta-pyvenv' { param($d) Remove-Item -LiteralPath (Join-Path $d "backends\$BrokerProbeBackend\pyvenv.cfg") -Recurse -Force } $false
Assert-SourceLoad 'carga-sonda-con-otro-backend-roto' { param($d)
  $f = Join-Path $d "backends\$BrokerProgramBackend.conf"
  [IO.File]::WriteAllText($f, ([IO.File]::ReadAllText($f)).Replace("arg = -I`n", ''), $utf8) } $false

# Sabotaged copy: the prefix comparison always true. The swap must then pass - else the arm never reached the check.
# Every sabotaged copy is loaded from the scratch, so the library's own dot-source finds its dependency there too.
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'NpmClosure.ps1') -Destination $scratch
$text = [IO.File]::ReadAllText($lib)
$needle = '$ownPrefix = $store.StartsWith($a.Prefix, [StringComparison]::OrdinalIgnoreCase)'
if (-not $text.Contains($needle)) { Write-Output "CONTROL: la comparacion de prefijo no esta en $lib como se espera"; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
$sabotaged = Join-Path $scratch 'BrokerInstallSource.sabotaged.ps1'
[IO.File]::WriteAllText($sabotaged, $text.Replace($needle, '$ownPrefix = $true'), $utf8)
. $sabotaged
$r = Test-BrokerInstallSource (New-Source 'saboteado-deja-pasar-el-cruce' { param($f) $f[$gwB] = $f[$gwB] -replace 'EX_B_', 'EX_A_' }) $roots
$caught = $r.Refusals.Count -eq 0
$n++; if (-not $caught) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($caught) { 'ok' } else { 'FAIL' })), 'saboteado-deja-pasar-el-cruce', $(if ($caught) { 'el cruce paso con la comparacion anulada' } else { $r.Refusals -join ' | ' })
. $lib

# Second sabotaged copy: the Python program's conf judge never called. The example's write mode must then pass - else
# that arm never reached the judge. Dot-sourcing a copy reloads the profile's entries, so the example is set again.
$needle = 'foreach ($r in (Get-BrokerPythonProgramConfRefusals $rel $ptext $pins $Roots)) { $out.Add($r) }'
if (-not $text.Contains($needle)) { Write-Output "CONTROL: el juez del conf de los programas Python no esta en $lib como se espera"; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
$sabotaged = Join-Path $scratch 'BrokerInstallSource.sabotaged-mode.ps1'
[IO.File]::WriteAllText($sabotaged, $text.Replace($needle, ''), $utf8)
. $sabotaged
$BrokerPythonPrograms = @(New-PyEntry); $BrokerPythonProgramNames = @('example-py')
$r = Test-BrokerInstallSource (New-Source 'saboteado-deja-pasar-escritura' { param($f) $f[$pyC] = $f[$pyC] -replace 'EXAMPLE_MODE=read', 'EXAMPLE_MODE=write' } -WithPythonProgram) $roots
$caught = $r.Refusals.Count -eq 0
$n++; if (-not $caught) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($caught) { 'ok' } else { 'FAIL' })), 'saboteado-deja-pasar-escritura', $(if ($caught) { 'la escritura paso con el chequeo anulado' } else { $r.Refusals -join ' | ' })
. $lib

# Third sabotaged copy: the ssh-agent conf's equality judge neutered. A foreign host key must then pass.
$needle = 'if ($Text -cne $want) {'
if (-not $text.Contains($needle)) { Write-Output "CONTROL: el juez del conf ssh-agent no esta en $lib como se espera"; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
$sabotaged = Join-Path $scratch 'BrokerInstallSource.sabotaged-ssh-agent.ps1'
[IO.File]::WriteAllText($sabotaged, $text.Replace($needle, 'if ($false) {'), $utf8)
. $sabotaged
$r = Test-BrokerInstallSource (New-Source 'saboteado-deja-pasar-host-ajeno' { param($f) $f[$sa] = $f[$sa].Replace($hostAEd25519, $foreignBlob) } -WithSshAgent) $roots
$caught = $r.Refusals.Count -eq 0
$n++; if (-not $caught) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($caught) { 'ok' } else { 'FAIL' })), 'saboteado-deja-pasar-host-ajeno', $(if ($caught) { 'el host ajeno paso con el juez anulado' } else { $r.Refusals -join ' | ' })
. $lib

# Fourth sabotaged copy: the copy's byte equality neutered. The one-byte-off copy must then pass as a copy.
$needle = 'if (-not [Linq.Enumerable]::SequenceEqual([byte[]]$files[$key[0]], [byte[]]$ibytes)) {'
if (-not $text.Contains($needle)) { Write-Output "CONTROL: la igualdad de las copias no esta en $lib como se espera"; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
$sabotaged = Join-Path $scratch 'BrokerInstallSource.sabotaged-copy.ps1'
[IO.File]::WriteAllText($sabotaged, $text.Replace($needle, 'if ($false) {'), $utf8)
. $sabotaged
$BrokerPythonPrograms = @(New-PyEntry); $BrokerPythonProgramNames = @('example-py')
Set-Installed @{ $tg = $serving + ' ' }
$r = Test-BrokerInstallSource (New-Source 'saboteado-deja-pasar-copia-distinta' $asServed -WithPythonProgram -R $copyRoots) $copyRoots -Copied @($tg)
$caught = $r.Refusals.Count -eq 0
$n++; if (-not $caught) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($caught) { 'ok' } else { 'FAIL' })), 'saboteado-deja-pasar-copia-distinta', $(if ($caught) { 'la copia distinta paso con la igualdad anulada' } else { $r.Refusals -join ' | ' })
. $lib

# Fifth sabotaged copy: the one-key program's hash check neutered. The planted program must then be read.
$needle = 'if ($got -cne $Pins.ProgramSha256) { throw "$path hashea $got, no $($Pins.ProgramSha256)" }'
if (-not $text.Contains($needle)) { Write-Output "CONTROL: el chequeo del programa de una clave no esta en $lib como se espera"; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
$sabotaged = Join-Path $scratch 'BrokerInstallSource.sabotaged-key-program.ps1'
[IO.File]::WriteAllText($sabotaged, $text.Replace($needle, ''), $utf8)
. $sabotaged
if (Test-Path -LiteralPath $progRoot) { Remove-Item -LiteralPath $progRoot -Recurse -Force }
[void][IO.Directory]::CreateDirectory($progDir)
[IO.File]::WriteAllBytes((Join-Path $progDir 'example-mcp.exe'), [byte[]](0x4D, 0x5A, 0x00))
$got = try { [void](Read-BrokerApiKeyProgram $kTable -ProgramsRoot $progRoot); 'leido' } catch { $_.Exception.Message }
$caught = $got -eq 'leido'
$n++; if (-not $caught) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($caught) { 'ok' } else { 'FAIL' })), 'saboteado-deja-pasar-programa-plantado', $(if ($caught) { 'el programa plantado se leyo con el chequeo anulado' } else { $got })
. $lib

# Sixth sabotaged copy: the Node program's tree judgement never called. A planted `logs` folder must then pass.
$needle = 'foreach ($r in (Get-BrokerNodeProgramTreeRefusals $pins $manifested)) { $refusals.Add($r) }'
if (-not $text.Contains($needle)) { Write-Output "CONTROL: el juicio del arbol de los programas Node no esta en $lib como se espera"; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
$sabotaged = Join-Path $scratch 'BrokerInstallSource.sabotaged-node-tree.ps1'
[IO.File]::WriteAllText($sabotaged, $text.Replace($needle, ''), $utf8)
. $sabotaged
$BrokerNodePrograms = @(New-NodeEntry); $BrokerNodeProgramNames = @('example-node')
$r = Test-BrokerInstallSource (New-Source 'saboteado-deja-pasar-logs-node' $null { param($d)
  [void][IO.Directory]::CreateDirectory((Join-Path $d "$ndApp\logs")); [IO.File]::WriteAllText((Join-Path $d "$ndApp\logs\x.log"), "x`n"); Update-Manifest $d } -WithNodeProgram) $roots
$caught = $r.Refusals.Count -eq 0
$n++; if (-not $caught) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($caught) { 'ok' } else { 'FAIL' })), 'saboteado-deja-pasar-logs-node', $(if ($caught) { 'la carpeta logs paso con el juicio del arbol anulado' } else { $r.Refusals -join ' | ' })
. $lib

# Seventh sabotaged copy: the clone's git arguments without the two flags. The hostile repo's config must then run.
$needle = "@('-c', 'core.hooksPath=NUL', '-c', 'core.fsmonitor=false', '-C', `$RepoDir)"
if (-not $text.Contains($needle)) { Write-Output "CONTROL: los argumentos de git del clone no estan en $lib como se espera"; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
$sabotaged = Join-Path $scratch 'BrokerInstallSource.sabotaged-clone-git.ps1'
[IO.File]::WriteAllText($sabotaged, $text.Replace($needle, "@('-C', `$RepoDir)"), $utf8)
. $sabotaged
Get-ChildItem -LiteralPath $gitMarks -File | Remove-Item -Force
$gitArgs = Get-BrokerCloneGitArgs $gitRepo
git @gitArgs status --porcelain | Out-Null
$fired = @(Get-ChildItem -LiteralPath $gitMarks -File | ForEach-Object Name)
$caught = $fired.Count -gt 0
$n++; if (-not $caught) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($caught) { 'ok' } else { 'FAIL' })), 'saboteado-git-del-clone-sin-banderas', $(if ($caught) { "la config del repo corrio: $($fired -join ', ')" } else { 'no corrio nada; el brazo no distingue las banderas' })
. $lib

# Eighth sabotaged copy: the hand-out's prefix comparison never true. A backend's secret must then pass as a hand-out's
# store - else the arm never reached the backend-secret rule.
$needle = 'if ($upper.StartsWith("$p".ToUpperInvariant(), [StringComparison]::Ordinal)) {'
if (-not $text.Contains($needle)) { Write-Output "CONTROL: la condicion de prefijo de los hand-outs no esta en $lib como se espera"; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
$sabotaged = Join-Path $scratch 'BrokerInstallSource.sabotaged-handout-prefix.ps1'
[IO.File]::WriteAllText($sabotaged, $text.Replace($needle, 'if ($false) {'), $utf8)
. $sabotaged
$e = [ordered]@{}; foreach ($k in $hoDb.Keys) { $e[$k] = $hoDb[$k] }; $e.SecretStore = 'EX_A_CLIENT_SECRET'
$bad = Get-BrokerHandoutPinRefusals $e
$caught = $bad.Count -eq 0
$n++; if (-not $caught) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($caught) { 'ok' } else { 'FAIL' })), 'saboteado-deja-pasar-secreto-de-backend', $(if ($caught) { 'el secreto de un backend paso como hand-out con la condicion anulada' } else { $bad -join ' | ' })
. $lib

# Ninth sabotaged copy: the hand-out conf's equality judge never called. A conf with another variable must then pass.
$needle = 'foreach ($r in (Get-BrokerHandoutConfRefusals $rel $htext $pins)) { $out.Add($r) }'
if (-not $text.Contains($needle)) { Write-Output "CONTROL: el juez del conf de los hand-outs no esta en $lib como se espera"; Remove-Item -LiteralPath $scratch -Recurse -Force; exit 2 }
$sabotaged = Join-Path $scratch 'BrokerInstallSource.sabotaged-handout-conf.ps1'
[IO.File]::WriteAllText($sabotaged, $text.Replace($needle, ''), $utf8)
. $sabotaged
$r = Test-BrokerInstallSource (New-Source 'saboteado-deja-pasar-conf-de-hand-out' { param($f) & $addHo $f; $f[$hd] = $f[$hd] -replace 'env = PGPASSWORD', 'env = POSTGRES_PASSWORD' }) $roots
$caught = $r.Refusals.Count -eq 0
$n++; if (-not $caught) { $failed++ }
'{0,-4} {1,-44} {2}' -f ($(if ($caught) { 'ok' } else { 'FAIL' })), 'saboteado-deja-pasar-conf-de-hand-out', $(if ($caught) { 'el conf cambiado paso con el juez anulado' } else { $r.Refusals -join ' | ' })
. $lib

Remove-Item -LiteralPath $scratch -Recurse -Force
"$($n - $failed)/$n como se esperaba"
exit ([int]($failed -gt 0))
