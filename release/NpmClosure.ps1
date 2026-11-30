# NpmClosure.ps1
# surface: none library (dot-source) - builds a Node package closure from a lockfile WITHOUT npm: each registry
# tarball is checked against the lock's sha512 `integrity`, then unpacked by .NET's tar reader into the lock's own
# folder layout. No npm, no install script and no package code runs.
#
# Why not `npm ci`: npm is a program of its own, it reads the user's `.npmrc` and environment, and it runs lifecycle
# scripts unless told not to. The broker's backends are built from bytes whose origin is checked, by code in this
# repo, so a registry tarball's bytes are the unit of trust here: a published npm version cannot be replaced, and its
# sha512 is in the admitted lock that the profile pins by digest.
#
# What an unpacked tarball may hold: regular files and folders only. A link of any kind, a path that leaves its
# package folder, or a name the broker's manifest refuses (`install.rs` `is_plain_component`) refuses the whole build,
# because the install copies every file it is given and a refused name would only fail later, after the service exists.

# A path component the broker's manifest accepts: printable ASCII, none of `<>:"/\|?*`, not `.` or `..`, not ending in
# a dot or a space, and not a device name. A port of `install.rs` `is_plain_component`; keep the two equal.
function Test-NpmPlainComponent([string]$C) {
  if ([string]::IsNullOrEmpty($C) -or $C.Length -gt 255 -or $C -eq '.' -or $C -eq '..' -or $C.EndsWith('.') -or $C.EndsWith(' ')) { return $false }
  foreach ($ch in $C.ToCharArray()) {
    $b = [int]$ch
    if ($b -lt 0x20 -or $b -ge 0x7f -or '<>:"/\|?*'.IndexOf($ch) -ge 0) { return $false }
  }
  $stem = $C.Split('.')[0].TrimEnd().ToUpperInvariant()
  if ($stem -in 'CON', 'PRN', 'AUX', 'NUL', 'CONIN$', 'CONOUT$') { return $false }
  if (($stem.StartsWith('COM') -or $stem.StartsWith('LPT')) -and $stem.Length -eq 4 -and [char]::IsDigit($stem[3])) { return $false }
  $true
}

# The packages of a lockfile v3, each with its folder, tarball URL and sha512. Refuses (throws) a lock that is not v3,
# an entry that is a link, has an install script, resolves outside registry.npmjs.org over HTTPS, carries anything but
# a sha512 integrity, or names a folder that is not a chain of `node_modules\<name>` with plain components.
function Get-NpmLockPackages([byte[]]$LockBytes) {
  $text = (New-Object Text.UTF8Encoding($false, $true)).GetString($LockBytes)
  $lock = $text | ConvertFrom-Json -AsHashtable
  if ($lock['lockfileVersion'] -ne 3) { throw (Get-BrokerMessage 'npm.lock-version' "$($lock['lockfileVersion'])") }
  $out = [Collections.Generic.List[object]]::new()
  foreach ($key in $lock['packages'].Keys) {
    if ($key -eq '') { continue }
    $e = $lock['packages'][$key]
    if ($e['link']) { throw (Get-BrokerMessage 'npm.link' "${key}") }
    if ($e['hasInstallScript']) { throw (Get-BrokerMessage 'npm.install-script' "${key}") }
    if ($e['dev'] -or $e['optional'] -or $e['inBundle']) { throw (Get-BrokerMessage 'npm.dev' "${key}") }
    $resolved = [string]$e['resolved']
    if (-not $resolved.StartsWith('https://registry.npmjs.org/', [StringComparison]::Ordinal) -or -not $resolved.EndsWith('.tgz', [StringComparison]::Ordinal)) {
      throw (Get-BrokerMessage 'npm.resolved' "${key}" "$resolved")
    }
    $integrity = [string]$e['integrity']
    if ($integrity -cnotmatch '^sha512-[A-Za-z0-9+/]{86}==$') { throw (Get-BrokerMessage 'npm.integrity' "${key}" "$integrity") }
    $parts = $key.Split('/')
    $ok = $parts.Count -ge 2 -and $parts[0] -ceq 'node_modules'
    $i = 0
    while ($ok -and $i -lt $parts.Count) {
      if ($parts[$i] -cne 'node_modules') { $ok = $false; break }
      $i++
      if ($i -ge $parts.Count) { $ok = $false; break }
      if ($parts[$i].StartsWith('@')) { if (-not (Test-NpmPlainComponent $parts[$i])) { $ok = $false; break }; $i++; if ($i -ge $parts.Count) { $ok = $false; break } }
      if (-not (Test-NpmPlainComponent $parts[$i])) { $ok = $false; break }
      $i++
    }
    if (-not $ok) { throw (Get-BrokerMessage 'npm.folder' "${key}") }
    $out.Add([pscustomobject]@{ Folder = $key.Replace('/', '\'); Resolved = $resolved; Integrity = $integrity })
  }
  if ($out.Count -eq 0) { throw (Get-BrokerMessage 'npm.empty') }
  ,$out
}

# The file a tarball is kept under in an inputs folder: its registry path with `/` turned to `+`, so a scoped package
# and an unscoped one of the same base name never share a file.
function Get-NpmTarballFileName([string]$Resolved) {
  $rel = $Resolved.Substring('https://registry.npmjs.org/'.Length)
  $name = $rel.Replace('/-/', '+').Replace('/', '+')
  if (-not (Test-NpmPlainComponent $name)) { throw (Get-BrokerMessage 'npm.file-name' "$Resolved" "$name") }
  $name
}

function Test-NpmIntegrity([byte[]]$Bytes, [string]$Integrity) {
  $want = $Integrity.Substring('sha512-'.Length)
  $got = [Convert]::ToBase64String([Security.Cryptography.SHA512]::HashData($Bytes))
  $got -ceq $want
}

# Unpacks one tarball into $Dest (a folder that must not exist), dropping the first path component as npm does
# (`package/` in nearly every tarball, another name in a few). Pax and GNU long-name headers are folded into the next
# entry by the reader. Refuses (throws) any entry that is neither a file nor a folder, a path that is empty after the
# first component, a component the manifest would refuse, and the same path twice in any letter case.
function Expand-NpmTarball([byte[]]$Tgz, [string]$Dest) {
  if (Test-Path -LiteralPath $Dest) { throw (Get-BrokerMessage 'path.exists' "$Dest") }
  [void][IO.Directory]::CreateDirectory($Dest)
  $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
  $ms = [IO.MemoryStream]::new($Tgz)
  $gz = [IO.Compression.GZipStream]::new($ms, [IO.Compression.CompressionMode]::Decompress)
  $reader = [Formats.Tar.TarReader]::new($gz)
  try {
    while ($null -ne ($entry = $reader.GetNextEntry())) {
      $type = $entry.EntryType
      $isFile = $type -in [Formats.Tar.TarEntryType]::RegularFile, [Formats.Tar.TarEntryType]::V7RegularFile
      $isDir = $type -eq [Formats.Tar.TarEntryType]::Directory
      if (-not ($isFile -or $isDir)) { throw (Get-BrokerMessage 'npm.entry-type' "$($entry.Name)" "$type") }
      $parts = @($entry.Name.Replace('\', '/').Split('/') | Where-Object { $_ -ne '' })
      if ($parts.Count -lt 2) {
        if ($isDir) { continue }
        throw (Get-BrokerMessage 'npm.no-root' "$($entry.Name)")
      }
      $rest = $parts[1..($parts.Count - 1)]
      foreach ($c in $rest) { if (-not (Test-NpmPlainComponent $c)) { throw (Get-BrokerMessage 'npm.component' "$($entry.Name)" "$c") } }
      $rel = $rest -join '\'
      $path = [IO.Path]::Combine($Dest, $rel)
      if ($isDir) { [void][IO.Directory]::CreateDirectory($path); continue }
      if (-not $seen.Add($rel)) { throw (Get-BrokerMessage 'npm.duplicate' "$($entry.Name)" "$rel") }
      [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
      $fs = [IO.FileStream]::new($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
      try { if ($null -ne $entry.DataStream) { $entry.DataStream.CopyTo($fs) } } finally { $fs.Dispose() }
    }
  } finally {
    $reader.Dispose(); $gz.Dispose(); $ms.Dispose()
  }
}

# Builds the closure under $Root (a folder that must not exist): $Root\package.json and $Root\package-lock.json from
# the given bytes, then every lock package unpacked from $TarballDir into its folder. Each tarball is read once,
# checked against its integrity on those bytes and unpacked from them. Returns the number of packages.
function New-NpmClosure([string]$Root, [byte[]]$PackageJson, [byte[]]$LockBytes, [string]$TarballDir) {
  if (Test-Path -LiteralPath $Root) { throw (Get-BrokerMessage 'path.exists' "$Root") }
  $pkgs = Get-NpmLockPackages $LockBytes
  [void][IO.Directory]::CreateDirectory($Root)
  [IO.File]::WriteAllBytes((Join-Path $Root 'package.json'), $PackageJson)
  [IO.File]::WriteAllBytes((Join-Path $Root 'package-lock.json'), $LockBytes)
  # A nested package's folder sits inside its parent's, and Expand-NpmTarball refuses a folder that already exists, so
  # parents go first: shallower folders before deeper ones, whatever order the lock lists them in.
  $ordered = $pkgs | Sort-Object { $_.Folder.Split('\').Count }, Folder
  foreach ($p in $ordered) {
    $file = Join-Path $TarballDir (Get-NpmTarballFileName $p.Resolved)
    $bytes = [IO.File]::ReadAllBytes($file)
    if (-not (Test-NpmIntegrity $bytes $p.Integrity)) { throw (Get-BrokerMessage 'npm.integrity-mismatch' "$file" "$($p.Folder)") }
    Expand-NpmTarball $bytes (Join-Path $Root $p.Folder)
  }
  $pkgs.Count
}

# Compares two trees file by file (relative paths, case-insensitive) and returns the differences: a file only on one
# side, or different bytes. Paths matching any regex in $Exclude (against the relative path) are left out on both sides.
function Compare-NpmTree([string]$A, [string]$B, [string[]]$Exclude = @()) {
  $list = {
    param([string]$Base)
    $m = @{}
    foreach ($f in (Get-ChildItem -LiteralPath $Base -Recurse -Force -File)) {
      $rel = $f.FullName.Substring($Base.TrimEnd('\').Length + 1)
      if (@($Exclude | Where-Object { $rel -match $_ }).Count) { continue }
      $m[$rel.ToLowerInvariant()] = $f.FullName
    }
    $m
  }
  $ma = & $list $A; $mb = & $list $B
  $out = [Collections.Generic.List[string]]::new()
  foreach ($k in $ma.Keys) {
    if (-not $mb.ContainsKey($k)) { $out.Add((Get-BrokerMessage 'npm.only-in' "${A}" "$k")); continue }
    $ha = [Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes($ma[$k]))
    $hb = [Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes($mb[$k]))
    if (-not [Linq.Enumerable]::SequenceEqual([byte[]]$ha, [byte[]]$hb)) { $out.Add((Get-BrokerMessage 'npm.differs' "$k")) }
  }
  foreach ($k in $mb.Keys) { if (-not $ma.ContainsKey($k)) { $out.Add((Get-BrokerMessage 'npm.only-in' "${B}" "$k")) } }
  [pscustomobject]@{ FilesA = $ma.Count; FilesB = $mb.Count; Differences = $out }
}
