# New-BrokerRelease.ps1
# Builds the public release zip of the broker from ONE committed ref (a version tag, or a full commit for a test build).
#
# The ref's tree is exported into a new folder and built there, so nothing uncommitted reaches a released binary, and
# the README, SECURITY.md and LICENSE in the zip are the ref's own.
#
# What the zip carries:
#   - broker.exe, relay.exe and handout.exe, built together in one target folder;
#   - ibb-setup.exe, built AFTER them in a second target folder with the install manifest, broker.exe's SHA-256 and the
#     runtime list embedded in its image (build.rs). Two folders because the MSVC link stamps every build: rebuilding
#     broker.exe in the same cargo run as ibb-setup would change the digest ibb-setup carries;
#   - one ssh-agent backend, `github-ssh`, whose key the service GENERATES on its first start, pinned to GitHub's
#     published ed25519 host key. No secret enters the release;
#   - the two runtimes a server outside the reviewed list is prepared with (`ibb-setup --prepare`), verbatim under
#     `runtimes\`, each checked against its pin below before it is copied, and their license files under `licenses\`,
#     read from inside the archives;
#   - README.md, SECURITY.md, LICENSE, and SHA256SUMS over every member, for the reader. The setup trusts only the copy
#     embedded in its own image.
# It carries no Google Workspace backend and no reviewed list: neither has anything a stranger can use yet.
#
# Every check runs BEFORE anything is written, so a refusal costs no build. Cargo runs from the exported tree, because
# cargo reads `.cargo\config.toml` (the DLL-planting link flag) only from a working folder inside the tree.
#
# Nothing of the calling account reaches the build:
#   - Every git and cargo child starts from an EMPTY environment and gets only the variables $BaseEnv names, each with
#     its reason, plus the cargo variables. A list of names to remove would miss the next one: rustc's MSVC discovery
#     alone reads VCINSTALLDIR, and with it set runs the first link.exe on PATH. The values come from the system's own
#     folder APIs, never from the caller's variables. RUSTC is the rustc.exe beside the pinned cargo, so the compiler is
#     found by path and not by PATH.
#   - The tree cargo builds is byte for byte the tree of the commit the record names. It is not exported with
#     `git archive`, which runs smudge filters and line-end conversions from configs the user can write, and follows
#     replace refs. Instead `git cat-file --batch` reads the commit, every tree and every blob, each one is hashed here
#     and must hash to its own object id, and the blobs are written as read. Every git call takes
#     --no-replace-objects, so the commit id the record names and the objects read are the same objects.
#   - CARGO_HOME is a new folder inside -Out. The default, %USERPROFILE%\.cargo, holds a config and unpacked crate
#     sources that any program of the user can edit, and cargo does not re-check a crate it finds already unpacked.
#   - Cargo also reads `.cargo\config.toml` from every parent of its working folder, so the run refuses when any parent
#     of -Out holds a `.cargo`. -Out therefore cannot be inside the user profile, whose root holds the default one.
#   - The crates are downloaded in this run by `cargo fetch --locked` into the new CARGO_HOME, which checks each one
#     against the checksum in Cargo.lock. That is the only step that uses the network; both builds run --offline.
#
#   pwsh -NoProfile -File <repo>\release\New-BrokerRelease.ps1 -Ref v0.1.0 -Out <new folder outside the profile>
#     -NodeZip <path to node-v24.22.3-win-x64.zip> -PythonNupkg <path to python.3.13.17.nupkg>
#
# Exit 0 with the zip and `release-record.json` in -Out; any refusal throws and leaves -Out for inspection.
[CmdletBinding()]
param(
  # A version tag (`v<major>.<minor>.<patch>`, equal to Cargo.toml's version) or a full 40-hex commit for a test build.
  [Parameter(Mandatory)][string]$Ref,
  # Where the build, the release folder and the zip are written. Must not exist.
  [Parameter(Mandatory)][string]$Out,
  # The official Node.js zip for Windows x64, as nodejs.org publishes it. Checked against $NodePin.
  [Parameter(Mandatory)][string]$NodeZip,
  # The official python.org NuGet package for Windows x64. Checked against $PythonPin.
  [Parameter(Mandatory)][string]$PythonNupkg,
  [string]$Repo = (Split-Path -Parent $PSScriptRoot),
  [string]$Cargo = 'C:\Program Files\Rust stable MSVC 1.98\bin\cargo.exe',
  # By absolute path, like cargo, so the program run is not chosen by PATH.
  [string]$Git = 'C:\Program Files\Git\cmd\git.exe'
)
$ErrorActionPreference = 'Stop'

# The runtimes this release ships. A new version changes these lines and nothing else.
$NodePin = [ordered]@{
  File = 'node-v24.22.3-win-x64.zip'; Sha256 = 'E612AF99F626AB415EA225AF6BCE5C971FEB448CB5CAE250BB1C3FA50C5F7D9F'
  License = 'node-v24.22.3-win-x64/LICENSE'; LicenseAs = 'node-LICENSE.txt'
}
$PythonPin = [ordered]@{
  File = 'python.3.13.17.nupkg'; Sha256 = 'DCE409744B088F94C6E37BA41F8100C384C27E029E843237364C602D30D475E5'
  License = 'tools/LICENSE.txt'; LicenseAs = 'python-LICENSE.txt'
}

# GitHub's published ed25519 host key (docs.github.com, "GitHub's SSH key fingerprints"), the one value the backend's
# conf needs. The key's seed is made by the service on the user's machine and never leaves it.
$GitHubHostKey = 'AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl' # gitleaks:allow - GitHub's published ssh host key, public by design
$SshBackend = 'github-ssh'
$SshConf = (@(
    'kind = ssh-agent'
    'generated-key = GITHUB_SSH_KEY identity-boundary-broker'
    "host-key = $GitHubHostKey"
    'max-sessions = 4'
    ''
  ) -join "`n")

$utf8 = [Text.UTF8Encoding]::new($false)
Add-Type -AssemblyName System.IO.Compression.FileSystem
function Get-Sha256([string]$Path) { [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes($Path))).ToLowerInvariant() }

# The whole environment of every child, before the cargo variables are added. Each value comes from a system API.
$WinDir = [Environment]::GetFolderPath('Windows')
$BaseEnv = [ordered]@{
  SystemRoot             = $WinDir                                         # Windows' own DLLs and the TLS stack resolve it
  windir                 = $WinDir                                         # read by older system components
  SystemDrive            = [IO.Path]::GetPathRoot($WinDir).TrimEnd('\')   # without it ProgramData resolves empty
  ProgramData            = [Environment]::GetFolderPath('CommonApplicationData') # where Visual Studio records its installs
  PATHEXT                = '.COM;.EXE;.BAT;.CMD'                           # git's wrapper starts its programs by bare name
  NUMBER_OF_PROCESSORS   = [string][Environment]::ProcessorCount           # cargo's default number of parallel jobs
  PROCESSOR_ARCHITECTURE = 'AMD64'                                         # the MSVC discovery picks the host tools by it
  PATH                   = "$([Environment]::SystemDirectory);$WinDir;$(Split-Path -Parent $Cargo)"
}

# Starts a program with its arguments as a list (no shell parsing) and ONLY the variables of $BaseEnv and $Env: a variable
# left from the caller's console would change what is compiled, how, or what ibb-setup embeds, without appearing in the
# command. Returns the started process.
function Start-Clean([string]$Program, [string[]]$Arguments, [string]$WorkDir, [hashtable]$Env, [bool]$Stdin) {
  $psi = [Diagnostics.ProcessStartInfo]::new($Program)
  foreach ($a in $Arguments) { $psi.ArgumentList.Add($a) }
  $psi.WorkingDirectory = $WorkDir
  $psi.UseShellExecute = $false
  $psi.RedirectStandardInput = $Stdin
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $psi.StandardOutputEncoding = $utf8
  $psi.Environment.Clear()
  foreach ($kv in $BaseEnv.GetEnumerator()) { $psi.Environment[$kv.Key] = $kv.Value }
  foreach ($kv in $Env.GetEnumerator()) { $psi.Environment[$kv.Key] = $kv.Value }
  [Diagnostics.Process]::Start($psi)
}

# Runs a program through Start-Clean and returns its standard output as text; throws on a non-zero exit with the
# program's own error text.
function Invoke-Checked([string]$Program, [string[]]$Arguments, [string]$WorkDir, [hashtable]$Env = @{}) {
  $p = Start-Clean $Program $Arguments $WorkDir $Env $false
  $errTask = $p.StandardError.ReadToEndAsync()
  $stdout = $p.StandardOutput.ReadToEnd()
  $p.WaitForExit()
  $stderr = $errTask.Result
  if ($p.ExitCode -ne 0) { throw "$Program $($Arguments -join ' ') exited with $($p.ExitCode): $stderr" }
  $stdout
}

# Every git call goes through here: no replace refs, so an object id names that object and no other.
function Invoke-Git([string[]]$Arguments) { Invoke-Checked $Git (@('--no-replace-objects', '-C', $Repo) + $Arguments) $Repo }

# Reads objects with `git cat-file --batch`, which applies no filter and no conversion, and returns a dictionary of
# object id -> @{ Type; Bytes }. Each object must exist, be of the expected type, and hash to its own id.
function Read-GitObjects([string[]]$Ids, [string]$ExpectType) {
  $p = Start-Clean $Git @('--no-replace-objects', '-C', $Repo, 'cat-file', '--batch') $Repo @{} $true
  $errTask = $p.StandardError.ReadToEndAsync()
  $buffer = [IO.MemoryStream]::new()
  $copyTask = $p.StandardOutput.BaseStream.CopyToAsync($buffer)
  $p.StandardInput.Write(($Ids -join "`n") + "`n")
  $p.StandardInput.Close()
  $copyTask.Wait()
  $p.WaitForExit()
  if ($p.ExitCode -ne 0) { throw "git cat-file --batch exited with $($p.ExitCode): $($errTask.Result)" }
  $data = $buffer.ToArray()
  $objects = @{}
  $at = 0
  foreach ($id in $Ids) {
    $nl = [Array]::IndexOf($data, [byte]10, $at)
    if ($nl -lt 0) { throw "git cat-file --batch ended before $id" }
    $header = [Text.Encoding]::ASCII.GetString($data, $at, $nl - $at)
    $m = [regex]::Match($header, '^([0-9a-f]{40}) (blob|tree|commit|tag) (\d+)\z')
    if (-not $m.Success -or $m.Groups[1].Value -cne $id) { throw "git cat-file --batch answered '$header' for $id" }
    $type = $m.Groups[2].Value
    if ($type -cne $ExpectType) { throw "object $id is a $type, and a $ExpectType was expected" }
    $size = [int]$m.Groups[3].Value
    if ($nl + 1 + $size -gt $data.Length) { throw "git cat-file --batch ended inside $id" }
    $bytes = [byte[]]::new($size)
    [Array]::Copy($data, $nl + 1, $bytes, 0, $size)
    $at = $nl + 1 + $size + 1
    # Git's object id is the SHA-1 of "<type> <size>\0" followed by the content.
    $sha1 = [Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA1)
    $sha1.AppendData([Text.Encoding]::ASCII.GetBytes("$type $size`0"))
    $sha1.AppendData($bytes)
    $got = [Convert]::ToHexString($sha1.GetHashAndReset()).ToLowerInvariant()
    $sha1.Dispose()
    if ($got -cne $id) { throw "object $id does not hash to its id (its content hashes to $got)" }
    $objects[$id] = @{ Type = $type; Bytes = $bytes }
  }
  $objects
}

# --- Checks, before any build -------------------------------------------------------------------------------------

# Resolved once, against the console's location, so the parents checked below are the parents cargo will run under.
$Out = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($Out)
if (Test-Path -LiteralPath $Out) { throw "$Out already exists; the release is built into a new folder" }
if (-not (Test-Path -LiteralPath $Cargo -PathType Leaf)) { throw "cargo not found at $Cargo" }
$Rustc = Join-Path (Split-Path -Parent $Cargo) 'rustc.exe'
if (-not (Test-Path -LiteralPath $Rustc -PathType Leaf)) { throw "rustc not found beside the pinned cargo, at $Rustc" }
if (-not [IO.Path]::IsPathFullyQualified($Git) -or -not (Test-Path -LiteralPath $Git -PathType Leaf)) { throw "-Git must be the absolute path of git.exe; got '$Git'" }

# Cargo merges `.cargo\config.toml` from its working folder and every parent up to the drive root. The tree's own config
# is the only one this build may read, so a `.cargo` of any kind above -Out refuses.
for ($dir = [IO.Path]::GetDirectoryName($Out); $dir; $dir = [IO.Path]::GetDirectoryName($dir)) {
  $found = Join-Path $dir '.cargo'
  if (Test-Path -LiteralPath $found) { throw "$found exists above -Out; cargo would read its config, so build in a folder with no .cargo above it" }
}

$isTag = $Ref -cmatch '^v(\d+)\.(\d+)\.(\d+)\z'
$isCommit = $Ref -cmatch '^[0-9a-f]{40}\z'
if (-not ($isTag -or $isCommit)) { throw "-Ref '$Ref' is neither a version tag (v1.2.3) nor a full 40-hex commit" }
# `^{commit}` peels an annotated tag; a ref that names nothing fails here, before anything is written.
try { $commit = (Invoke-Git @('rev-parse', '--verify', '--quiet', "$Ref^{commit}")).Trim() }
catch { $commit = '' }
if ($commit -cnotmatch '^[0-9a-f]{40}\z') { throw "-Ref '$Ref' does not name a commit in $Repo" }

# Each runtime is read once: the bytes checked are the bytes copied.
$runtimeBytes = [ordered]@{}
foreach ($pair in @(@{ Pin = $NodePin; From = $NodeZip }, @{ Pin = $PythonPin; From = $PythonNupkg })) {
  $pin = $pair.Pin; $from = $pair.From
  if ([IO.Path]::GetFileName($from) -cne $pin.File) { throw "$from is not $($pin.File)" }
  if (-not (Test-Path -LiteralPath $from -PathType Leaf)) { throw "$from not found" }
  $bytes = [IO.File]::ReadAllBytes($from)
  $got = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))
  if ($got -cne $pin.Sha256) { throw "$from hashes $got, and this release pins $($pin.Sha256)" }
  $runtimeBytes[$pin.File] = $bytes
}

# --- Export the ref -------------------------------------------------------------------------------------------------

[void][IO.Directory]::CreateDirectory($Out)
$tree = Join-Path $Out 'source'
[void][IO.Directory]::CreateDirectory($tree)

# The commit, hashed, names its root tree on its first line.
$commitObject = (Read-GitObjects @($commit) 'commit')[$commit]
$rootTree = [regex]::Match([Text.Encoding]::UTF8.GetString($commitObject.Bytes), '\Atree ([0-9a-f]{40})\n').Groups[1].Value
if (-not $rootTree) { throw "commit $commit does not start with a tree line" }

# Every entry under the root tree. Only regular files and folders are accepted: a link or a submodule would make the
# built tree depend on something outside the commit.
$entries = @((Invoke-Git @('ls-tree', '-r', '-t', '-z', '--full-tree', $rootTree)).Split([char]0, [StringSplitOptions]::RemoveEmptyEntries))
$treeIds = [Collections.Generic.List[string]]::new(); $treeIds.Add($rootTree)
$blobs = [Collections.Generic.List[object]]::new()
foreach ($e in $entries) {
  $m = [regex]::Match($e, '^(\d{6}) (blob|tree|commit) ([0-9a-f]{40})\t(.+)\z')
  if (-not $m.Success) { throw "git ls-tree printed an entry this script cannot read: '$e'" }
  $mode = $m.Groups[1].Value; $id = $m.Groups[3].Value; $path = $m.Groups[4].Value
  # Each name must be a plain Windows file name, so that writing it cannot leave the tree or reach a stream or device.
  foreach ($part in $path.Split('/')) {
    if ($part -in '', '.', '..' -or $part -ieq '.git' -or $part -match '[\\:*?"<>|\x00-\x1f]' -or $part -match '[ .]\z') {
      throw "the tree of $Ref holds a path this script will not write: '$path'"
    }
  }
  switch ($mode) {
    '040000' { $treeIds.Add($id) }
    { $_ -in '100644', '100755' } { $blobs.Add([pscustomobject]@{ Id = $id; Path = $path }) }
    default { throw "the tree of $Ref holds '$path' with mode $mode; only regular files are exported" }
  }
}
# The trees are hashed too, so the listing above came from objects that are what their ids say.
[void](Read-GitObjects $treeIds 'tree')
$seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($b in $blobs) { if (-not $seen.Add($b.Path)) { throw "the tree of $Ref holds two paths that are one file on Windows: '$($b.Path)'" } }
$blobObjects = Read-GitObjects @($blobs | ForEach-Object Id | Sort-Object -Unique) 'blob'
foreach ($b in $blobs) {
  $to = Join-Path $tree ($b.Path.Replace('/', '\'))
  [void][IO.Directory]::CreateDirectory((Split-Path -Parent $to))
  [IO.File]::WriteAllBytes($to, $blobObjects[$b.Id].Bytes)
}

if ($isTag) {
  $version = $Ref.Substring(1)
  $declared = [regex]::Match([IO.File]::ReadAllText((Join-Path $tree 'Cargo.toml')), '(?m)^version = "([^"]+)"').Groups[1].Value
  if ($declared -cne $version) { throw "the tag says $version and the tree's Cargo.toml says '$declared'" }
} else {
  $version = "0.0.0-$($commit.Substring(0, 12))"
}
foreach ($f in 'README.md', 'SECURITY.md', 'LICENSE', '.cargo\config.toml', 'Cargo.lock') {
  if (-not (Test-Path -LiteralPath (Join-Path $tree $f) -PathType Leaf)) { throw "the tree of $Ref has no $f" }
}

# --- Build ----------------------------------------------------------------------------------------------------------

$binTarget = Join-Path $Out 'target-bins'
$setupTarget = Join-Path $Out 'target-setup'
$release = Join-Path $Out 'release'
$cargoHome = Join-Path $Out 'cargo-home'
[void][IO.Directory]::CreateDirectory((Join-Path $release 'backends'))
[void][IO.Directory]::CreateDirectory($cargoHome)
$buildTemp = Join-Path $Out 'temp'
[void][IO.Directory]::CreateDirectory($buildTemp)
# The variables every cargo child gets on top of $BaseEnv. TEMP and TMP point inside -Out, where the linker and the
# build scripts write their scratch files.
$cargoEnv = @{ RUSTC = $Rustc; CARGO_HOME = $cargoHome; TEMP = $buildTemp; TMP = $buildTemp }
function Get-CargoEnv([hashtable]$More = @{}) { $e = $cargoEnv.Clone(); foreach ($kv in $More.GetEnumerator()) { $e[$kv.Key] = $kv.Value }; $e }

[void](Invoke-Checked $Cargo @('fetch', '--locked') $tree (Get-CargoEnv))
[void](Invoke-Checked $Cargo @('build', '--release', '--locked', '--offline', '--bin', 'broker', '--bin', 'relay', '--bin', 'handout') $tree (Get-CargoEnv @{ CARGO_TARGET_DIR = $binTarget }))
foreach ($b in 'broker.exe', 'relay.exe', 'handout.exe') {
  Copy-Item -LiteralPath (Join-Path $binTarget "release\$b") -Destination $release
}
[IO.File]::WriteAllText((Join-Path $release "backends\$SshBackend.conf"), $SshConf, $utf8)

# The install manifest, the text ibb-setup carries: every file install copies, the service binary aside (it travels as
# the setup's separate digest).
$manifest = (@(
    "$(Get-Sha256 (Join-Path $release 'relay.exe'))  relay.exe"
    "$(Get-Sha256 (Join-Path $release 'handout.exe'))  handout.exe"
    "$(Get-Sha256 (Join-Path $release "backends\$SshBackend.conf"))  backends\$SshBackend.conf"
    ''
  ) -join "`n")
$manifestPath = Join-Path $Out 'install-manifest.txt'
[IO.File]::WriteAllText($manifestPath, $manifest, $utf8)

$runtimeDir = Join-Path $release 'runtimes'
$licenseDir = Join-Path $release 'licenses'
[void][IO.Directory]::CreateDirectory($runtimeDir)
[void][IO.Directory]::CreateDirectory($licenseDir)
$runtimeLines = @()
foreach ($pin in $NodePin, $PythonPin) {
  $to = Join-Path $runtimeDir $pin.File
  [IO.File]::WriteAllBytes($to, $runtimeBytes[$pin.File])
  $runtimeLines += "$($pin.Sha256.ToLowerInvariant())  $($pin.File)"
  # The license is read from inside the archive that ships, so the notice and the runtime cannot come from two versions.
  $zip = [IO.Compression.ZipFile]::OpenRead($to)
  try {
    $entry = $zip.GetEntry($pin.License)
    if ($null -eq $entry) { throw "$($pin.File) has no entry $($pin.License)" }
    $s = $entry.Open()
    try {
      $fs = [IO.File]::Create((Join-Path $licenseDir $pin.LicenseAs))
      try { $s.CopyTo($fs) } finally { $fs.Dispose() }
    } finally { $s.Dispose() }
  } finally { $zip.Dispose() }
}
$runtimesPath = Join-Path $Out 'runtimes.txt'
[IO.File]::WriteAllText($runtimesPath, (($runtimeLines + '') -join "`n"), $utf8)

$brokerSha = Get-Sha256 (Join-Path $release 'broker.exe')
[void](Invoke-Checked $Cargo @('build', '--release', '--locked', '--offline', '--bin', 'ibb-setup') $tree (Get-CargoEnv @{
      CARGO_TARGET_DIR = $setupTarget; IBB_RELEASE_MANIFEST = $manifestPath; IBB_RELEASE_BROKER_SHA256 = $brokerSha
      IBB_RELEASE_RUNTIMES = $runtimesPath
    }))
Copy-Item -LiteralPath (Join-Path $setupTarget 'release\ibb-setup.exe') -Destination $release
if ((Get-Sha256 (Join-Path $release 'broker.exe')) -cne $brokerSha) { throw 'broker.exe changed after its digest went into ibb-setup' }

foreach ($f in 'README.md', 'SECURITY.md', 'LICENSE') { Copy-Item -LiteralPath (Join-Path $tree $f) -Destination $release }

# --- The reader's SHA256SUMS, the zip and the record ----------------------------------------------------------------

$members = @(Get-ChildItem -LiteralPath $release -Recurse -File | ForEach-Object { [IO.Path]::GetRelativePath($release, $_.FullName) } | Sort-Object -CaseSensitive)
$sums = (@($members | ForEach-Object { "$(Get-Sha256 (Join-Path $release $_))  $_" }) + '') -join "`n"
[IO.File]::WriteAllText((Join-Path $release 'SHA256SUMS'), $sums, $utf8)

$zipName = "identity-boundary-broker-$version-win-x64.zip"
$zipPath = Join-Path $Out $zipName
[IO.Compression.ZipFile]::CreateFromDirectory($release, $zipPath, [IO.Compression.CompressionLevel]::Optimal, $false)

$record = [ordered]@{
  ref            = $Ref
  commit         = $commit
  version        = $version
  zip            = $zipName
  zipSha256      = (Get-Sha256 $zipPath)
  manifestSha256 = (Get-Sha256 $manifestPath)
  binaries       = [ordered]@{}
  files          = [ordered]@{}
}
foreach ($b in 'broker.exe', 'relay.exe', 'handout.exe', 'ibb-setup.exe') { $record.binaries[$b] = Get-Sha256 (Join-Path $release $b) }
foreach ($m in $members + 'SHA256SUMS') { $record.files[$m] = Get-Sha256 (Join-Path $release $m) }
$recordJson = $record | ConvertTo-Json -Depth 4
[IO.File]::WriteAllText((Join-Path $Out 'release-record.json'), $recordJson + "`n", $utf8)
$recordJson
