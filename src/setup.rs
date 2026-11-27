//! `ibb-setup`: the first install on a developer's machine, elevated.
//!
//! The developer checks the SHA-256 of `ibb-setup.exe` that reached them by a channel other than the zip, extracts the
//! release, and runs `ibb-setup.exe` from that folder in an administrator's console. The setup then:
//!
//! 1. restricts every later DLL load to System32 before it loads anything (the binary's `main` does it first);
//! 2. reads the release it carries inside its own image, never a file beside it: the install manifest (`SHA256SUMS`,
//!    byte for byte what the release generator wrote) and the SHA-256 of `broker.exe`;
//! 3. derives the client from the one interactive session, prints the account and its SID, and goes on only when the
//!    administrator types `yes`; with no interactive session, or more than one, it refuses and says why;
//! 4. creates a stage under Program Files, born admin-only, copies into it every file the manifest names and
//!    `broker.exe`, then reads each copy back and compares it with the release; the extracted folder is not read again;
//! 5. runs the staged `broker.exe install` with that client. The staged copy is the verified one and sits in an
//!    admin-only folder, so it passes the install's own trusted-copy check. The stage is removed afterwards.
//!
//! `broker.exe` is a member of the release rather than the setup's own image because a running executable can be
//! renamed and replaced by any process of the same user, so re-reading "this executable" from `Downloads` could
//! install bytes nobody checked.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::null_mut;

use windows_sys::Win32::System::RemoteDesktop::{
    WTSDomainName, WTSEnumerateSessionsW, WTSFreeMemory, WTSQuerySessionInformationW, WTSUserName, WTS_INFO_CLASS,
    WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW,
};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows_sys::Win32::UI::Shell::FOLDERID_ProgramFiles;

use crate::acl::judge_writers;
use crate::digest::{parse_sha256, sha256, to_hex};
use crate::install::{self, FILE_CHANGING, MANIFEST};
use crate::{from_wide_ptr, known_folder, system_path, tree, NAME};

/// The executable the stage runs: the service's binary, whose `install` verb does the install itself.
pub const BROKER: &str = "broker.exe";

/// The stage: owned by Administrators, not inheriting, and only SYSTEM and Administrators hold any right on it. No user
/// right at all, because nothing but this elevated setup and its child reads it.
pub const STAGE_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// The release a setup image carries.
#[derive(Debug)]
pub struct Release<'a> {
    /// The install manifest's text, exactly as the generator wrote it.
    pub manifest: &'a str,
    pub manifest_sha256: [u8; 32],
    /// Every file the stage receives, relative to the release folder, with its SHA-256: `broker.exe` first, then each
    /// file the manifest names.
    pub files: Vec<([u8; 32], PathBuf)>,
}

/// The release from the text a setup image carries. An empty manifest means a build made without a release, which
/// never installs.
pub fn parse_release<'a>(manifest: &'a str, broker_sha256: &str) -> Result<Release<'a>, String> {
    if manifest.is_empty() && broker_sha256.is_empty() {
        return Err("this build of ibb-setup carries no release; only a release build installs".into());
    }
    let broker = parse_sha256(broker_sha256.trim())
        .ok_or("the release's broker.exe digest is not 64 hexadecimal digits")?;
    let mut files = vec![(broker, PathBuf::from(BROKER))];
    // `parse_manifest` admits only relay.exe, handout.exe, reviewed-packages.txt and backends\..., so no manifest entry
    // can also be broker.exe.
    for (hash, entry) in install::parse_manifest(manifest)? {
        files.push((hash, entry.relative()));
    }
    Ok(Release { manifest, manifest_sha256: sha256(manifest.as_bytes())?, files })
}

/// A Windows session with a signed-in user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionUser {
    pub session: u32,
    pub domain: String,
    pub user: String,
}

impl SessionUser {
    /// `DOMAIN\user`, the form `LookupAccountNameW` resolves.
    pub fn account(&self) -> String {
        if self.domain.is_empty() {
            self.user.clone()
        } else {
            format!(r"{}\{}", self.domain, self.user)
        }
    }
}

/// The client the broker will serve: the one signed-in session's user. The broker serves exactly one account, so with
/// two sessions (an RDP session beside the console, or a second user) there is no single answer, and it refuses.
pub fn pick_client(sessions: &[SessionUser]) -> Result<&SessionUser, String> {
    match sessions {
        [] => Err("no user is signed in to this PC; sign in and run this again".into()),
        [one] => Ok(one),
        many => Err(format!(
            "{} sessions have a signed-in user ({}); the broker serves one Windows account, so sign out every session \
             but the developer's (an RDP session beside the console, another user) and run this again",
            many.len(),
            many.iter().map(|s| format!("session {}: {}", s.session, s.account())).collect::<Vec<_>>().join(", ")
        )),
    }
}

/// Every session of this machine with a signed-in user, whatever its state: a disconnected session still runs that
/// user's programs. Session 0 and the listener sessions carry no user name, so they are not counted.
pub fn interactive_sessions() -> Result<Vec<SessionUser>, String> {
    let mut list: *mut WTS_SESSION_INFOW = null_mut();
    let mut count = 0u32;
    if unsafe { WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut list, &mut count) } == 0 {
        return Err(format!("cannot list this PC's sessions (error {})", unsafe {
            windows_sys::Win32::Foundation::GetLastError()
        }));
    }
    let sessions: Vec<u32> =
        unsafe { std::slice::from_raw_parts(list, count as usize) }.iter().map(|s| s.SessionId).collect();
    unsafe { WTSFreeMemory(list as *mut core::ffi::c_void) };
    let mut out = Vec::new();
    for id in sessions {
        let user = session_string(id, WTSUserName)?;
        if user.is_empty() {
            continue;
        }
        out.push(SessionUser { session: id, domain: session_string(id, WTSDomainName)?, user });
    }
    Ok(out)
}

fn session_string(session: u32, class: WTS_INFO_CLASS) -> Result<String, String> {
    let mut p: windows_sys::core::PWSTR = null_mut();
    let mut bytes = 0u32;
    if unsafe { WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session, class, &mut p, &mut bytes) } == 0 {
        return Err(format!("cannot read session {session} (error {})", unsafe {
            windows_sys::Win32::Foundation::GetLastError()
        }));
    }
    let s = if p.is_null() { String::new() } else { unsafe { from_wide_ptr(p) } };
    unsafe { WTSFreeMemory(p as *mut core::ffi::c_void) };
    Ok(s)
}

/// Whether the administrator confirmed: the word `yes`, in any letter case, and nothing else.
pub fn is_yes(answer: &str) -> bool {
    answer.trim().eq_ignore_ascii_case("yes")
}

/// `<Program Files>\<NAME>-setup`.
pub fn stage_dir() -> Result<PathBuf, String> {
    Ok(known_folder(&FOLDERID_ProgramFiles)?.join(format!("{NAME}-setup")))
}

/// Removes a stage an earlier run left behind, only when nobody but SYSTEM, Administrators and TrustedInstaller could
/// have changed it. Anything else is refused and left in place for a person to read.
pub fn clear_stale_stage(stage: &Path) -> Result<(), String> {
    if fs::symlink_metadata(stage).is_err() {
        return Ok(());
    }
    let (owner, aces) = tree::read_dir_security(stage)?;
    judge_writers(&owner, aces.as_deref(), FILE_CHANGING).map_err(|e| {
        format!("{}: an earlier run left this folder and it is not admin-only ({e}); read it, then remove it", stage.display())
    })?;
    fs::remove_dir_all(stage).map_err(|e| format!("{}: cannot remove the earlier run's stage ({e})", stage.display()))
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut f| f.write_all(bytes).and_then(|_| f.sync_all()))
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Creates `stage`, born with `sddl`, copies every file of `release` from `source` into it with the manifest, and then
/// verifies the copies (`verify_stage`). Subfolders inherit the stage's descriptor.
pub fn stage_release(source: &Path, stage: &Path, sddl: &str, release: &Release) -> Result<(), String> {
    stage_mapped(stage, sddl, release, |rel| source.join(rel))
}

/// `stage_release` with each file read from where `from` says, so one stage can take files from two folders.
pub fn stage_mapped(stage: &Path, sddl: &str, release: &Release, from: impl Fn(&Path) -> PathBuf) -> Result<(), String> {
    tree::create_dir_with(stage, sddl)?;
    for (_, rel) in &release.files {
        let from = from(rel);
        let bytes = fs::read(&from).map_err(|e| format!("{}: {e} (is the whole release extracted here?)", from.display()))?;
        let to = stage.join(rel);
        if let Some(parent) = to.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        write_new(&to, &bytes)?;
    }
    write_new(&stage.join(MANIFEST), release.manifest.as_bytes())?;
    verify_stage(stage, release)
}

/// Reads every staged copy back and compares it with the release this setup carries, the manifest included.
pub fn verify_stage(stage: &Path, release: &Release) -> Result<(), String> {
    for (hash, rel) in &release.files {
        let path = stage.join(rel);
        let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if sha256(&bytes)? != *hash {
            return Err(format!(
                "{}: does not match the release this setup carries; the extracted files are not that release",
                rel.display()
            ));
        }
    }
    let path = stage.join(MANIFEST);
    let manifest = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    if sha256(&manifest)? != release.manifest_sha256 {
        return Err(format!("{}: the staged manifest is not the one this setup carries", path.display()));
    }
    Ok(())
}

/// The environment the elevated child gets, and nothing of the console's: `SystemRoot`, `windir` and `SystemDrive`,
/// all derived from the Windows directory the system reports. `SystemDrive` is needed because known-folder resolution
/// expands it: without it `ProgramData` resolves to nothing (measured 2026-11-17, and the install failed with
/// `SHGetKnownFolderPath` error 3 in the sandbox run).
pub fn child_environment(windows: &str) -> Result<Vec<(&'static str, String)>, String> {
    let drive = windows
        .get(..2)
        .filter(|d| d.as_bytes()[0].is_ascii_alphabetic() && d.as_bytes()[1] == b':')
        .ok_or_else(|| format!("the Windows directory `{windows}` does not start with a drive letter"))?;
    Ok(vec![("SystemRoot", windows.to_string()), ("windir", windows.to_string()), ("SystemDrive", drive.to_string())])
}

/// The staged `broker.exe` with `args`, the stage as its current folder and the environment of `child_environment`, so
/// nothing of the console's environment reaches the elevated child. The staged copy is the verified one in an
/// admin-only folder, which is what the broker's elevated verbs require of the copy they run from.
fn run_staged(stage: &Path, args: &[&str], what: &str) -> Result<(), String> {
    let windows = system_path(GetSystemWindowsDirectoryW)?;
    let status = Command::new(stage.join(BROKER))
        .args(args)
        .current_dir(stage)
        .env_clear()
        .envs(child_environment(&windows)?)
        .status()
        .map_err(|e| format!("cannot start the staged {BROKER} ({e})"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("the {what} failed (exit {}); its messages are above", status.code().unwrap_or(-1)))
    }
}

/// The staged `broker.exe install`, with the derived client.
pub fn run_staged_install(stage: &Path, release: &Release, client_sid: &str) -> Result<(), String> {
    let source = stage.to_string_lossy();
    let hash = to_hex(&release.manifest_sha256);
    run_staged(stage, &["install", "--source", &source, "--manifest-sha256", &hash, "--client-sid", client_sid], "install")
}

/// The staged `broker.exe uninstall --provider-revoked`. The administrator states the revocation: the broker
/// cannot tell whether a grant was revoked at its provider, so the setup asks and passes the answer on.
pub fn run_staged_uninstall(stage: &Path) -> Result<(), String> {
    run_staged(stage, &["uninstall", "--provider-revoked"], "uninstall")
}

/// The command that connects Claude Code to one installed MCP backend, at user scope, for the developer to run in an
/// ordinary (not elevated) console. The setup never writes the user's Claude Code configuration itself: that file is
/// the user's and Claude Code's, and an elevated write into a user-writable profile can be redirected by whoever writes that profile. The
/// syntax is the vendor's (`claude mcp add [options] <name> -- <command> [args...]`, code.claude.com/docs/en/mcp), and the
/// double-quoted path reads the same in cmd and PowerShell.
pub fn claude_add_line(relay: &Path, backend: &str) -> String {
    format!("claude mcp add --scope user --transport stdio {backend} -- \"{}\" {backend}", relay.display())
}

/// What the developer does after the install: one Claude Code command per MCP backend, and the names of the ssh-agent
/// backends whose generated key's public line the setup prints. Read from the installed tree's own configuration.
pub fn next_steps(root: &Path) -> Result<(Vec<String>, Vec<String>), String> {
    let (_, backends, agents, _) = crate::config::load(root)?;
    let relay = root.join(install::RELAY);
    let lines = backends.iter().map(|(name, _)| claude_add_line(&relay, name)).collect();
    let keys = agents.iter().filter(|(_, a)| !a.generated.is_empty()).map(|(name, _)| name.clone()).collect();
    Ok((lines, keys))
}

/// Where a release keeps its optional backends: `packages\<backend>\`, each with its own manifest and its trio under
/// `backends\`, exactly what `broker backend add --package` reads.
pub const PACKAGES: &str = "packages";

/// An optional backend a release carries, anchored by its package manifest's SHA-256, which the setup image embeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    pub backend: String,
    pub manifest_sha256: [u8; 32],
}

/// The package list a setup image carries: `<package manifest SHA-256>  <backend>` per line. Empty text is a release
/// with no optional backend.
pub fn parse_packages(text: &str) -> Result<Vec<Package>, String> {
    let mut out: Vec<Package> = Vec::new();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.trim_end();
        if line.is_empty() {
            continue;
        }
        let (hash, backend) = line.split_once("  ").ok_or(format!("package line {}: expected `<sha256>  <backend>`", n + 1))?;
        let manifest_sha256 = parse_sha256(hash).ok_or(format!("package line {}: not a SHA-256 digest", n + 1))?;
        if !crate::is_valid_backend(backend) {
            return Err(format!("package line {}: `{backend}` is not a valid backend name", n + 1));
        }
        if out.iter().any(|p| p.backend == backend) {
            return Err(format!("package line {}: {backend} is named twice", n + 1));
        }
        out.push(Package { backend: backend.to_string(), manifest_sha256 });
    }
    Ok(out)
}

/// The folder of the extracted release that holds the runtime archives a server outside the reviewed list is prepared
/// with.
pub const RUNTIMES: &str = "runtimes";

/// Which interpreter a runtime archive carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeKind {
    /// Node.js's own Windows zip, `node-v<version>-win-x64.zip`: `node.exe` and `npm`.
    Node,
    /// Python's NuGet package, `python.<version>.nupkg`: `tools\python.exe` and `pip`.
    Python,
}

/// A runtime archive a release carries under `RUNTIMES`, anchored by the SHA-256 the setup image embeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Runtime {
    pub kind: RuntimeKind,
    pub file: String,
    pub sha256: [u8; 32],
}

/// The runtime list a setup image carries: `<SHA-256>  <archive file name>` per line, at most one archive of each kind.
/// A name that is not a plain file name, or that names no known kind, is an error. Empty text is a release that
/// prepares no server outside its reviewed list.
pub fn parse_runtimes(text: &str) -> Result<Vec<Runtime>, String> {
    let mut out: Vec<Runtime> = Vec::new();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.trim_end();
        if line.is_empty() {
            continue;
        }
        let (hash, file) = line.split_once("  ").ok_or(format!("runtime line {}: expected `<sha256>  <file>`", n + 1))?;
        let sha256 = parse_sha256(hash).ok_or(format!("runtime line {}: not a SHA-256 digest", n + 1))?;
        if !crate::install::is_plain_component(file) {
            return Err(format!("runtime line {}: `{file}` is not a plain file name", n + 1));
        }
        let kind = if file.starts_with("node-v") && file.ends_with("-win-x64.zip") {
            RuntimeKind::Node
        } else if file.starts_with("python.") && file.ends_with(".nupkg") {
            RuntimeKind::Python
        } else {
            return Err(format!("runtime line {}: `{file}` is neither node-v<version>-win-x64.zip nor python.<version>.nupkg", n + 1));
        };
        if out.iter().any(|r| r.kind == kind) {
            return Err(format!("runtime line {}: a second {kind:?} runtime", n + 1));
        }
        out.push(Runtime { kind, file: file.to_string(), sha256 });
    }
    Ok(out)
}

/// What staging one package needs, read from the extracted release: the package manifest (its SHA-256 must equal the
/// embedded one, so the text is anchored by the image) and, from it, every file with its digest, `broker.exe` first.
/// The paths are relative to the release folder and the stage alike.
pub fn package_release(source: &Path, package: &Package, broker_sha256: &str) -> Result<(String, Vec<([u8; 32], PathBuf)>), String> {
    let dir = Path::new(PACKAGES).join(&package.backend);
    let path = source.join(&dir).join(MANIFEST);
    let manifest = fs::read(&path).map_err(|e| format!("{}: {e} (is the whole release extracted here?)", path.display()))?;
    let digest = sha256(&manifest)?;
    if digest != package.manifest_sha256 {
        return Err(format!("{}: does not match the package this setup carries", path.display()));
    }
    let text = String::from_utf8(manifest).map_err(|_| format!("{}: not UTF-8", path.display()))?;
    let broker = parse_sha256(broker_sha256.trim()).ok_or("the release's broker.exe digest is not 64 hexadecimal digits")?;
    let mut files = vec![(broker, PathBuf::from(BROKER)), (digest, dir.join(MANIFEST))];
    for (hash, entry) in install::parse_package_manifest(&text, &package.backend)? {
        files.push((hash, dir.join(entry.relative())));
    }
    Ok((text, files))
}

/// A package `ibb-setup --prepare` built, read from the folder the administrator names: its manifest, which must hash
/// to the digest the administrator pasted, and the one backend it names. The text is read once; the stage copies every
/// file it names and checks each copy against it.
pub fn read_unreviewed_package(folder: &Path, digest: [u8; 32]) -> Result<(String, Package), String> {
    let path = folder.join(MANIFEST);
    let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    if sha256(&bytes)? != digest {
        return Err(format!("{}: does not hash to the digest given; the package changed after it was prepared, or the \
                            digest is not the one --prepare printed", path.display()));
    }
    let text = String::from_utf8(bytes).map_err(|_| format!("{}: not UTF-8", path.display()))?;
    let confs: Vec<String> = text
        .lines()
        .filter_map(|l| l.split_once("  ").map(|(_, p)| p.replace('/', "\\")))
        .filter_map(|p| {
            let (dir, rest) = p.split_once('\\')?;
            (dir.eq_ignore_ascii_case("backends") && !rest.contains('\\')).then(|| rest.strip_suffix(".conf").map(str::to_string))?
        })
        .collect();
    let [backend] = confs.as_slice() else {
        return Err(format!("{}: a package names exactly one backends\\<name>.conf, this one names {}", path.display(), confs.len()));
    };
    install::parse_package_manifest(&text, backend)?;
    Ok((text.clone(), Package { backend: backend.clone(), manifest_sha256: digest }))
}

/// The files of an unreviewed package's stage, relative to the stage: `broker.exe`, then the package's manifest and
/// every file it names under `packages\<backend>\`, the layout `run_staged_add_package` reads.
pub fn unreviewed_files(text: &str, package: &Package, broker_sha256: &str) -> Result<Vec<([u8; 32], PathBuf)>, String> {
    let broker = parse_sha256(broker_sha256.trim()).ok_or("the release's broker.exe digest is not 64 hexadecimal digits")?;
    let dir = Path::new(PACKAGES).join(&package.backend);
    let mut files = vec![(broker, PathBuf::from(BROKER)), (package.manifest_sha256, dir.join(MANIFEST))];
    for (hash, entry) in install::parse_package_manifest(text, &package.backend)? {
        files.push((hash, dir.join(entry.relative())));
    }
    Ok(files)
}

/// Refuses unless standard input is a console. The key prompt reads the console itself, and a key that arrives
/// through a pipe, a script or a redirected file has already passed through something that may keep it.
pub fn require_console_input() -> Result<(), String> {
    use windows_sys::Win32::System::Console::{GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE};
    let mut mode = 0u32;
    let input = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if input.is_null() || unsafe { GetConsoleMode(input, &mut mode) } == 0 {
        return Err("standard input is not a console; a key is typed or pasted into this console, never piped or \
                    redirected, so nothing was done"
            .into());
    }
    Ok(())
}

/// Overwrites `bytes` with zeros through volatile writes, so the compiler cannot drop the clearing of a buffer nobody
/// reads again.
pub fn wipe(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
}

fn wipe_wide(units: &mut [u16]) {
    for u in units.iter_mut() {
        unsafe { std::ptr::write_volatile(u, 0) };
    }
}

/// Prints `prompt` and reads one line from the console (`CONIN$`) with echo off, as UTF-8 bytes without the line
/// break or surrounding blanks. Every buffer the line passed through is cleared before this returns. An empty line, or
/// one that fills the buffer, is refused.
pub fn read_console_secret(prompt: &str) -> Result<Vec<u8>, String> {
    use std::io::Write as _;
    use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, ReadConsoleW, SetConsoleMode, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT,
    };
    require_console_input()?;
    let name = crate::wide("CONIN$");
    let console = unsafe {
        CreateFileW(name.as_ptr(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, null_mut(), OPEN_EXISTING, 0, null_mut())
    };
    if console == INVALID_HANDLE_VALUE {
        return Err(format!("cannot open the console (error {})", unsafe { windows_sys::Win32::Foundation::GetLastError() }));
    }
    let mut mode = 0u32;
    if unsafe { GetConsoleMode(console, &mut mode) } == 0 {
        unsafe { CloseHandle(console) };
        return Err("cannot read the console's mode".into());
    }
    let quiet = (mode | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT) & !ENABLE_ECHO_INPUT;
    if unsafe { SetConsoleMode(console, quiet) } == 0 {
        unsafe { CloseHandle(console) };
        return Err("cannot turn the console's echo off, so the key was not asked".into());
    }
    print!("{prompt} ");
    let _ = std::io::stdout().flush();
    let mut buf = vec![0u16; 4096];
    let mut read = 0u32;
    let ok = unsafe { ReadConsoleW(console, buf.as_mut_ptr() as *mut core::ffi::c_void, buf.len() as u32, &mut read, null_mut()) };
    let restored = unsafe { SetConsoleMode(console, mode) };
    unsafe { CloseHandle(console) };
    println!();
    let n = (read as usize).min(buf.len());
    let outcome = if ok == 0 {
        Err("cannot read the console".to_string())
    } else if n == buf.len() {
        Err("the line is longer than any key this setup takes".to_string())
    } else {
        let line = &buf[..n];
        let start = line.iter().position(|&c| !matches!(c, 0x20 | 0x09 | 0x0d | 0x0a)).unwrap_or(n);
        let end = line.iter().rposition(|&c| !matches!(c, 0x20 | 0x09 | 0x0d | 0x0a)).map_or(start, |e| e + 1);
        if start >= end {
            Err("nothing was typed".to_string())
        } else {
            String::from_utf16(&line[start..end]).map(String::into_bytes).map_err(|_| "the line is not valid text".to_string())
        }
    };
    wipe_wide(&mut buf);
    if restored == 0 {
        eprintln!("note: the console's echo could not be turned back on; close this console when done");
    }
    outcome
}

/// The staged `broker.exe backend add --package` for one package.
pub fn run_staged_add_package(stage: &Path, package: &Package) -> Result<(), String> {
    let dir = stage.join(PACKAGES).join(&package.backend);
    let dir = dir.to_string_lossy();
    let hash = to_hex(&package.manifest_sha256);
    run_staged(stage, &["backend", "add", "--package", &dir, "--manifest-sha256", &hash, "--backend", &package.backend], "add")
}

/// The staged `broker.exe backend enable`, which refuses before it stops the service when a secret is missing.
pub fn run_staged_enable(stage: &Path, backend: &str) -> Result<(), String> {
    run_staged(stage, &["backend", "enable", "--backend", backend], "enable")
}

/// The staged `broker.exe backend discard`, which empties `pending\` of a backend whose add was not completed.
pub fn run_staged_discard(stage: &Path, backend: &str) -> Result<(), String> {
    run_staged(stage, &["backend", "discard", "--backend", backend], "discard")
}

/// The installed `broker.exe ssh-key show` for one backend, with the same confined environment as the install.
pub fn show_generated_key(root: &Path, backend: &str) -> Result<(), String> {
    let windows = system_path(GetSystemWindowsDirectoryW)?;
    let status = Command::new(root.join(BROKER))
        .args(["ssh-key", "show", "--backend", backend])
        .current_dir(root)
        .env_clear()
        .envs(child_environment(&windows)?)
        .status()
        .map_err(|e| format!("cannot start the installed {BROKER} ({e})"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("ssh-key show for {backend} failed (exit {})", status.code().unwrap_or(-1)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    fn manifest(relay: &[u8], conf: &[u8]) -> String {
        format!(
            "{}  relay.exe\n{}  backends\\g.conf\n",
            to_hex(&sha256(relay).unwrap()),
            to_hex(&sha256(conf).unwrap())
        )
    }

    fn scratch(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("ibb-setup-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn an_unreviewed_package_is_read_only_at_its_digest_and_names_one_backend() {
        let dir = scratch("unreviewed");
        fs::create_dir_all(&dir).unwrap();
        let text = format!("{H}  backends\\srv.conf\n{H}  backends\\srv\\node.exe\n");
        fs::write(dir.join(MANIFEST), &text).unwrap();
        let digest = sha256(text.as_bytes()).unwrap();
        let (read, package) = read_unreviewed_package(&dir, digest).unwrap();
        assert_eq!((read.as_str(), package.backend.as_str()), (text.as_str(), "srv"));
        let files = unreviewed_files(&read, &package, H).unwrap();
        let rels: Vec<String> = files.iter().map(|(_, p)| p.display().to_string()).collect();
        assert_eq!(rels, ["broker.exe", r"packages\srv\SHA256SUMS", r"packages\srv\backends\srv.conf", r"packages\srv\backends\srv\node.exe"]);

        // Another digest: refused, whatever the folder holds.
        assert!(read_unreviewed_package(&dir, [0u8; 32]).unwrap_err().contains("does not hash"));
        // Two confs, or none: refused.
        for bad in [format!("{H}  backends\\a.conf\n{H}  backends\\b.conf\n"), format!("{H}  backends\\a\\x.js\n")] {
            fs::write(dir.join(MANIFEST), &bad).unwrap();
            let e = read_unreviewed_package(&dir, sha256(bad.as_bytes()).unwrap()).unwrap_err();
            assert!(e.contains("exactly one"), "{e}");
        }
        // A path outside its own backend: refused by the package allowlist.
        let bad = format!("{H}  backends\\a.conf\n{H}  relay.exe\n");
        fs::write(dir.join(MANIFEST), &bad).unwrap();
        assert!(read_unreviewed_package(&dir, sha256(bad.as_bytes()).unwrap()).unwrap_err().contains("outside the package"));
        let _ = fs::remove_dir_all(&dir);
    }

    /// Unelevated, the owner a test may set is its own user, so the stage's descriptor names that SID.
    fn user_stage_sddl() -> String {
        // Tests run in parallel, so each probe folder needs its own name.
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let probe = scratch(&format!("owner-{}", NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
        fs::create_dir(&probe).unwrap();
        let user = tree::read_dir_security(&probe).unwrap().0;
        fs::remove_dir(&probe).unwrap();
        STAGE_SDDL.replace("O:BA", &format!("O:{user}")).replace(";;;BA)", &format!(";;;{user})"))
    }

    fn release_folder(tag: &str, broker: &[u8], relay: &[u8], conf: &[u8]) -> PathBuf {
        let src = scratch(tag);
        fs::create_dir_all(src.join("backends")).unwrap();
        fs::write(src.join(BROKER), broker).unwrap();
        fs::write(src.join("relay.exe"), relay).unwrap();
        fs::write(src.join("backends").join("g.conf"), conf).unwrap();
        src
    }

    #[test]
    fn a_runtime_list_names_one_archive_of_each_kind() {
        assert!(parse_runtimes("").unwrap().is_empty());
        let r = parse_runtimes(&format!("{H}  node-v24.22.3-win-x64.zip\n{H}  python.3.13.17.nupkg\n")).unwrap();
        assert_eq!(r.iter().map(|r| r.kind).collect::<Vec<_>>(), [RuntimeKind::Node, RuntimeKind::Python]);
        assert_eq!(r[0].file, "node-v24.22.3-win-x64.zip");
        for bad in [
            format!("{H}  node-v24.22.3-win-x64.zip\n{H}  node-v22.0.0-win-x64.zip\n"),
            format!("{H}  python.exe\n"),
            format!("{H}  ..\\python.3.13.17.nupkg\n"),
            format!("{H}  runtimes\\node-v24.22.3-win-x64.zip\n"),
            format!("{H}  node-v24.22.3-win-x64.zip:x\n"),
            format!("{H} node-v24.22.3-win-x64.zip\n"),
            "xyz  python.3.13.17.nupkg\n".to_string(),
        ] {
            assert!(parse_runtimes(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_package_list_names_each_backend_once() {
        assert!(parse_packages("").unwrap().is_empty());
        let p = parse_packages(&format!("{H}  virustotal\n{H}  nexus-mods\n")).unwrap();
        assert_eq!(p.iter().map(|p| p.backend.as_str()).collect::<Vec<_>>(), ["virustotal", "nexus-mods"]);
        for bad in [format!("{H}  vt\n{H}  vt\n"), format!("{H} vt\n"), format!("xyz  vt\n"), format!("{H}  ../vt\n")] {
            assert!(parse_packages(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_package_is_anchored_by_the_digest_the_image_carries() {
        let src = scratch("pkg");
        let dir = src.join(PACKAGES).join("vt");
        fs::create_dir_all(dir.join("backends").join("vt")).unwrap();
        fs::write(dir.join("backends").join("vt.conf"), b"c").unwrap();
        fs::write(dir.join("backends").join("vt").join("node.exe"), b"n").unwrap();
        let digest = install::write_package_manifest(&dir, "vt").unwrap();
        let package = Package { backend: "vt".into(), manifest_sha256: parse_sha256(&digest).unwrap() };
        let broker = to_hex(&sha256(b"b").unwrap());
        let (_, files) = package_release(&src, &package, &broker).unwrap();
        let paths: Vec<String> = files.iter().map(|(_, p)| p.to_string_lossy().into_owned()).collect();
        assert_eq!(paths[0], BROKER);
        assert!(paths.contains(&r"packages\vt\SHA256SUMS".to_string()));
        assert!(paths.contains(&r"packages\vt\backends\vt\node.exe".to_string()));
        // A package manifest changed after the image was built is refused before any file is read.
        let other = Package { backend: "vt".into(), manifest_sha256: [7u8; 32] };
        assert!(package_release(&src, &other, &broker).unwrap_err().contains("does not match the package"));
        fs::remove_dir_all(&src).unwrap();
    }

    #[test]
    fn a_secret_name_is_the_stores_spelling() {
        for ok in ["VIRUSTOTAL_API_KEY", "A", "X1_2"] {
            assert!(install::is_secret_name(ok), "{ok}");
        }
        for bad in ["", "lower", "1ABC", "A-B", "A.B", r"..\X", &"A".repeat(65)] {
            assert!(!install::is_secret_name(bad), "{bad}");
        }
    }

    #[test]
    fn a_build_without_a_release_never_installs() {
        let e = parse_release("", "").unwrap_err();
        assert!(e.contains("carries no release"), "{e}");
    }

    #[test]
    fn half_a_release_or_a_bad_digest_is_refused() {
        let m = manifest(b"r", b"c");
        assert!(parse_release(&m, "").is_err());
        assert!(parse_release(&m, "xyz").is_err());
        assert!(parse_release("", H).is_err());
        // A manifest naming broker.exe is not an install manifest.
        assert!(parse_release(&format!("{H}  broker.exe\n{m}"), H).is_err());
    }

    #[test]
    fn the_release_puts_the_broker_first_and_hashes_the_manifest_as_written() {
        let m = manifest(b"r", b"c");
        let r = parse_release(&m, &format!(" {H}\n")).unwrap();
        assert_eq!(r.files[0], ([0u8; 32], PathBuf::from(BROKER)));
        assert_eq!(r.files[1].1, PathBuf::from("relay.exe"));
        assert_eq!(r.files[2].1, Path::new("backends").join("g.conf"));
        assert_eq!(r.manifest_sha256, sha256(m.as_bytes()).unwrap());
    }

    fn user(session: u32, name: &str) -> SessionUser {
        SessionUser { session, domain: "PC".into(), user: name.into() }
    }

    #[test]
    fn exactly_one_signed_in_session_names_the_client() {
        assert!(pick_client(&[]).unwrap_err().contains("no user is signed in"));
        assert_eq!(pick_client(&[user(1, "dev")]).unwrap().account(), r"PC\dev");
        let e = pick_client(&[user(1, "dev"), user(3, "dev")]).unwrap_err();
        assert!(e.contains("2 sessions") && e.contains(r"session 3: PC\dev"), "{e}");
        assert_eq!(SessionUser { session: 1, domain: String::new(), user: "dev".into() }.account(), "dev");
    }

    #[test]
    fn this_machine_lists_at_least_the_session_running_the_test() {
        // The test runs in a signed-in session, so the list cannot be empty and every entry carries a user.
        let s = interactive_sessions().unwrap();
        assert!(!s.is_empty());
        assert!(s.iter().all(|u| !u.user.is_empty() && u.session != 0), "{s:?}");
    }

    #[test]
    fn the_child_environment_is_three_system_values_with_the_drive_derived() {
        let env = child_environment(r"C:\Windows").unwrap();
        assert_eq!(
            env,
            vec![("SystemRoot", r"C:\Windows".into()), ("windir", r"C:\Windows".into()), ("SystemDrive", "C:".into())]
        );
        assert_eq!(child_environment(r"D:\WIN").unwrap()[2].1, "D:");
        assert!(child_environment(r"\\server\share").is_err());
        assert!(child_environment("").is_err());
    }

    #[test]
    fn a_child_with_that_environment_sees_the_system_drive() {
        // The measured failure: known-folder resolution expands %SystemDrive%, so a child given exactly this
        // environment must see it. The resolution itself is exercised by the setup's sandbox run.
        let windows = system_path(GetSystemWindowsDirectoryW).unwrap();
        let out = Command::new(Path::new(&windows).join("System32").join("cmd.exe"))
            .args(["/d", "/c", "echo %SystemDrive%"])
            .env_clear()
            .envs(child_environment(&windows).unwrap())
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), &windows[..2]);
    }

    #[test]
    fn the_claude_code_line_names_the_backend_twice_and_quotes_the_relay() {
        let relay = Path::new(r"C:\Program Files\identity-boundary-broker\relay.exe");
        assert_eq!(
            claude_add_line(relay, "example-gw"),
            "claude mcp add --scope user --transport stdio example-gw -- \
             \"C:\\Program Files\\identity-boundary-broker\\relay.exe\" example-gw"
        );
    }

    #[test]
    fn only_the_word_yes_confirms() {
        for a in ["yes", "YES\r\n", " Yes \n"] {
            assert!(is_yes(a), "{a:?}");
        }
        for a in ["", "y", "si", "yes please", "no"] {
            assert!(!is_yes(a), "{a:?}");
        }
    }

    #[test]
    fn a_matching_release_is_staged_and_verified() {
        let (broker, relay, conf) = (b"broker image".as_slice(), b"relay image".as_slice(), b"program = x\n".as_slice());
        let src = release_folder("ok-src", broker, relay, conf);
        let m = manifest(relay, conf);
        let bh = to_hex(&sha256(broker).unwrap());
        let r = parse_release(&m, &bh).unwrap();
        let stage = scratch("ok-stage");
        let outcome = stage_release(&src, &stage, &user_stage_sddl(), &r);
        let staged_manifest = fs::read_to_string(stage.join(MANIFEST));
        let protected = tree::read_security(&stage, true).map(|s| s.protected);
        let _ = fs::remove_dir_all(&stage);
        fs::remove_dir_all(&src).unwrap();
        outcome.unwrap();
        assert_eq!(staged_manifest.unwrap(), m);
        assert!(protected.unwrap());
    }

    #[test]
    fn a_changed_member_or_a_missing_one_is_refused() {
        let (broker, relay, conf) = (b"broker image".as_slice(), b"relay image".as_slice(), b"program = x\n".as_slice());
        let m = manifest(relay, conf);
        let bh = to_hex(&sha256(broker).unwrap());
        let r = parse_release(&m, &bh).unwrap();
        let sddl = user_stage_sddl();

        // Sabotage: a relay.exe that is not the release's.
        let src = release_folder("bad-src", broker, b"planted relay", conf);
        let stage = scratch("bad-stage");
        let e = stage_release(&src, &stage, &sddl, &r).unwrap_err();
        let _ = fs::remove_dir_all(&stage);
        assert!(e.starts_with("relay.exe: does not match"), "{e}");

        // Sabotage: a broker.exe that is not the release's.
        fs::write(src.join(BROKER), b"planted broker").unwrap();
        fs::write(src.join("relay.exe"), relay).unwrap();
        let e = stage_release(&src, &stage, &sddl, &r).unwrap_err();
        let _ = fs::remove_dir_all(&stage);
        assert!(e.starts_with("broker.exe: does not match"), "{e}");

        // A member missing from the extracted folder.
        fs::write(src.join(BROKER), broker).unwrap();
        fs::remove_file(src.join("backends").join("g.conf")).unwrap();
        let e = stage_release(&src, &stage, &sddl, &r).unwrap_err();
        let _ = fs::remove_dir_all(&stage);
        fs::remove_dir_all(&src).unwrap();
        assert!(e.contains("is the whole release extracted here"), "{e}");
    }

    #[test]
    fn a_copy_changed_after_staging_is_caught_by_the_verification() {
        let (broker, relay, conf) = (b"broker image".as_slice(), b"relay image".as_slice(), b"program = x\n".as_slice());
        let src = release_folder("late-src", broker, relay, conf);
        let m = manifest(relay, conf);
        let r = parse_release(&m, &to_hex(&sha256(broker).unwrap())).unwrap();
        let stage = scratch("late-stage");
        stage_release(&src, &stage, &user_stage_sddl(), &r).unwrap();
        fs::write(stage.join("relay.exe"), b"swapped").unwrap();
        let swapped = verify_stage(&stage, &r);
        fs::write(stage.join("relay.exe"), relay).unwrap();
        fs::write(stage.join(MANIFEST), b"other manifest").unwrap();
        let other_manifest = verify_stage(&stage, &r);
        let _ = fs::remove_dir_all(&stage);
        fs::remove_dir_all(&src).unwrap();
        assert!(swapped.unwrap_err().starts_with("relay.exe: does not match"));
        assert!(other_manifest.unwrap_err().contains("staged manifest is not the one"));
    }

    #[test]
    fn an_existing_stage_is_never_adopted_and_a_stale_one_a_user_could_change_is_kept() {
        let m = manifest(b"r", b"c");
        let r = parse_release(&m, H).unwrap();
        let stage = scratch("exists");
        fs::create_dir(&stage).unwrap();
        let e = stage_release(Path::new("unused"), &stage, &user_stage_sddl(), &r).unwrap_err();
        // A folder the test's own user owns is what an unprivileged writer would leave: it is refused and kept.
        let stale = clear_stale_stage(&stage);
        let kept = stage.exists();
        fs::remove_dir_all(&stage).unwrap();
        assert!(e.contains("already exists"), "{e}");
        assert!(stale.unwrap_err().contains("not admin-only"));
        assert!(kept);
        assert_eq!(clear_stale_stage(&stage), Ok(()));
    }
}
