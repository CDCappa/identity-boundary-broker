//! `broker install` and `broker uninstall`: each one elevated act, run from a copy of `broker.exe` outside the install
//! tree.
//!
//! Install takes a source directory holding `relay.exe`, an optional `handout.exe`, `backends\<backend>.conf`, an optional
//! `backends\<backend>.json`, each backend's program tree under `backends\<backend>\`, and a manifest, `SHA256SUMS`
//! (one `<sha256>  <path>` line per file), whose own SHA-256 the administrator gives on the command line. Every file
//! is read once, checked against the manifest, and the checked bytes are written. `broker.exe` is not in the manifest:
//! the installer copies its own image. `broker manifest <dir>` writes the manifest and prints its hash.
//!
//! Install steps, in order:
//! 1. the client is the installing token's user;
//! 2. the install tree, `<Program Files>\<NAME>`, is created with its descriptor and read back, then the files land;
//! 3. the service is created as its virtual account and its DACL is read back;
//! 4. the state tree, `<ProgramData>\<NAME>`, is created with `logs`, `secrets`, `secrets\incoming` and a
//!    `data\<backend>` folder per backend, and judged by the check the service runs at every start;
//! 5. the service is started.
//!
//! An install that fails before the service starts removes what it created. Neither tree may exist beforehand.
//!
//! A backend is added to a live install in two elevated acts: `backend add` checks a source exactly
//! as install does, refuses unless every OTHER backend in it equals the installed one byte for byte, and lands only the
//! named backend under `<install>\pending\` with its data folder (and the source's `handout.exe` beside the relay when
//! the install has none, never replacing one; `client replace` is the verb that replaces it); `backend enable` refuses
//! unless every secret its
//! configuration names is stored or incoming, then stops the service, moves it into `backends\`, starts the service and
//! requires RUNNING, moving it back and restarting the service on any failure.
//!
//! Uninstall refuses unless the administrator states, with `--provider-revoked`, that every backend's grant was
//! revoked at its provider. It then deletes the service, the state tree, the service account's profile and the
//! install tree. The profile is named by the SID derived from the service name, so a second run after the service is
//! gone still finds it; it is deleted through `DeleteProfileW` only when `ProfileList` records it at the service's own
//! profile path, and while its hive is still in use the deletion is retried a bounded number of times, then reported as
//! a failure naming the path and the SID.

use std::ffi::c_void;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_SERVICE_DOES_NOT_EXIST,
    ERROR_SERVICE_NOT_ACTIVE, ERROR_SHARING_VIOLATION,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetVolumePathNameW, DELETE, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
    FILE_WRITE_EA, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::Registry::{
    RegGetValueW, HKEY_LOCAL_MACHINE, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW,
    QueryServiceObjectSecurity, QueryServiceStatus, StartServiceW, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_CREATE_SERVICE, SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG, SERVICE_CONTROL_STOP,
    SERVICE_ERROR_NORMAL, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START, SERVICE_STATUS, SERVICE_STOP, SERVICE_STOPPED,
    SERVICE_WIN32_OWN_PROCESS,
};
use windows_sys::Win32::System::SystemInformation::{GetSystemDirectoryW, GetSystemWindowsDirectoryW};
use windows_sys::Win32::UI::Shell::{
    DeleteProfileW, FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_System, FOLDERID_Windows,
};

use crate::acl::{judge_writers, read_acl};
use crate::config::{self, parse_backend};
use crate::digest::{parse_sha256, sha256, to_hex};
use crate::{
    account_sid, is_valid_backend, known_folder, rules, service_account, sid_to_string, system_path, token_is_elevated,
    token_user_sid, tree, wide, NAME,
};

pub const MANIFEST: &str = "SHA256SUMS";
pub const RELAY: &str = "relay.exe";
/// The hand-out client, optional in a manifest. It lands beside the relay, in the tree only administrators write, so
/// no process of the user can replace the program that receives a value between two windows.
pub const HANDOUT: &str = "handout.exe";
/// The release's reviewed packages, `<package manifest SHA-256>  <backend>` per line, the list `ibb-setup` embeds. The
/// install copies it into the admin-only install tree, where `backend add --package` reads it: only a package on it may
/// run outside an AppContainer.
pub const REVIEWED_PACKAGES: &str = "reviewed-packages.txt";
const START_TIMEOUT: Duration = Duration::from_secs(30);

/// What an unprivileged principal must never hold on the install tree or a file in it: any right that writes,
/// deletes or re-permissions.
pub const FILE_CHANGING: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_DELETE_CHILD
    | FILE_WRITE_ATTRIBUTES
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER;

/// What nobody else may hold on a folder above the install's own: the rights that rename or replace what is under it.
/// Creating a subfolder (the right `C:\` grants every user) is not one of them.
pub const ANCESTOR_CHANGING: u32 = DELETE | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER;

/// What nobody else may hold on `dir`, a folder above a protected object: `ANCESTOR_CHANGING`, without `DELETE` when
/// `dir` is a real volume root.
///
/// `DELETE` is refused on an ancestor because its holder could rename that folder away and put another in its place.
/// A volume root has no parent to be renamed in. Measured in Windows Sandbox on 2026-11-17, as its administrator at
/// High integrity, on a `C:\` whose DACL grants Authenticated Users Modify: a `DELETE` handle on the root opened, yet
/// renaming the root failed with error 5 and deleting it with error 145, while the same calls on a child folder of the
/// root succeeded. Some imaged machines carry that grant on the root, and refusing them for `DELETE` alone would refuse
/// the install for a right that renames nothing. `FILE_DELETE_CHILD`, `WRITE_DAC` and `WRITE_OWNER` on the root still
/// refuse, because they rename or re-permission what is under it.
pub(crate) fn ancestor_forbidden(dir: &Path) -> u32 {
    if is_volume_root(dir) {
        ANCESTOR_CHANGING & !DELETE
    } else {
        ANCESTOR_CHANGING
    }
}

/// True only when `dir` has the shape `<letter>:\` and the volume path `GetVolumePathNameW` reports for it is `dir`
/// itself. A folder that hosts a mounted volume never has that shape. A `subst` drive is a letter over an ordinary
/// folder, which can be renamed, and the call fails on it (error 87, measured in the same sandbox run), so it is not
/// exempt either.
pub(crate) fn is_volume_root(dir: &Path) -> bool {
    let Some(s) = dir.to_str() else { return false };
    let b = s.as_bytes();
    if !(b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\') {
        return false;
    }
    let path = wide(s);
    let mut buf = [0u16; 261];
    if unsafe { GetVolumePathNameW(path.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } == 0 {
        return false;
    }
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..n]).eq_ignore_ascii_case(s)
}

/// What the client user must never hold on the service: reconfigure, stop, delete, re-permission, take ownership.
pub const SERVICE_CHANGING: u32 = SERVICE_CHANGE_CONFIG | SERVICE_STOP | DELETE | WRITE_DAC | WRITE_OWNER;

/// The install tree: owned by Administrators, not inheriting, written only by SYSTEM and Administrators; Users read
/// and execute, so the relay runs for anyone.
pub const INSTALL_TREE_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)";

/// A directory inside a tree this package created: owned by Administrators, and no DACL of its own, so the system
/// builds it from the parent's inheritable ACEs.
pub const INHERITING_SDDL: &str = "O:BA";

/// The descriptor a folder of the program tree is born with. `rel` is the folder relative to the root, and `files` the
/// files being placed with it, relative to the same root. A contained backend's own folder, `backends\<b>` or
/// `pending\<b>` beside a `.conf` marked `isolation = lpac`, inherits like every other folder and adds one grant: read
/// and execute for that backend's package, passed to everything inside. The service's start-time check accepts no
/// other package ACE in the tree (`contain::TreeRule`).
fn program_dir_sddl(root: &Path, rel: &Path, files: &[(PathBuf, Vec<u8>)]) -> Result<String, String> {
    let parts: Vec<_> = rel.components().collect();
    let top = parts.first().map(|p| p.as_os_str());
    if parts.len() != 2 || !top.is_some_and(|t| t.eq_ignore_ascii_case("backends") || t.eq_ignore_ascii_case(PENDING)) {
        return Ok(INHERITING_SDDL.into());
    }
    let backend = parts[1].as_os_str().to_string_lossy().into_owned();
    let conf = rel.with_file_name(format!("{backend}.conf"));
    let Some((_, bytes)) = files.iter().find(|(p, _)| p.as_path() == conf.as_path()) else {
        return Ok(INHERITING_SDDL.into());
    };
    let text = std::str::from_utf8(bytes).map_err(|_| format!("{}: is not UTF-8", conf.display()))?;
    if config::kind_of(text).map_err(|e| format!("{}: {e}", conf.display()))?.is_some() {
        return Ok(INHERITING_SDDL.into());
    }
    if !parse_backend(text, root).map_err(|e| format!("{}: {e}", conf.display()))?.contained {
        return Ok(INHERITING_SDDL.into());
    }
    let sid = crate::contain::derive_sid(&crate::contain::profile_name(&backend)?)?.to_string_form()?;
    Ok(format!("O:BA{}", granting_dacl(INSTALL_TREE_SDDL, &sid)))
}

/// The DACL of a folder under a parent whose descriptor is `parent` (a protected DACL of inheritable ACEs only): the
/// package's read and execute as its own ACE, then the parent's ACEs marked inherited. A folder born with a DACL of its
/// own takes nothing from its parent (measured), so the inherited ACEs are written out.
pub fn granting_dacl(parent: &str, package: &str) -> String {
    let aces = parent.split_once("D:P").map(|(_, a)| a).unwrap_or_default().replace(";OICI;", ";OICIID;");
    format!("D:(A;OICI;0x{:x};;;{package}){aces}", crate::contain::READ_EXECUTE)
}

/// The state tree: owned by Administrators, not inheriting; SYSTEM and Administrators full, the service account
/// modify (read, write, execute, delete), and what the service creates owned by the service.
pub fn state_tree_sddl(service_sid: &str) -> String {
    format!("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{service_sid})(A;OICIIO;FA;;;CO)")
}

/// A file the manifest names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    Relay,
    /// `handout.exe` (`HANDOUT`), optional.
    Handout,
    /// `reviewed-packages.txt` (`REVIEWED_PACKAGES`), optional.
    ReviewedPackages,
    /// `backends\<backend>.conf`.
    Backend(String),
    /// `backends\<backend>.json`: a parameter file the backend's own program reads; it lands born protected.
    BackendParams(String),
    /// `backends\<backend>\<path>`: a file of the program a backend runs (an interpreter and its libraries, say).
    BackendFile { backend: String, path: String },
}

impl Entry {
    /// Where it lands, relative to the install root.
    pub fn relative(&self) -> PathBuf {
        match self {
            Entry::Relay => PathBuf::from(RELAY),
            Entry::Handout => PathBuf::from(HANDOUT),
            Entry::ReviewedPackages => PathBuf::from(REVIEWED_PACKAGES),
            Entry::Backend(name) => Path::new("backends").join(format!("{name}.conf")),
            Entry::BackendParams(name) => Path::new("backends").join(format!("{name}.json")),
            Entry::BackendFile { backend, path } => Path::new("backends").join(backend).join(path),
        }
    }
}

/// A path component Windows stores as written: printable ASCII, none of `<>:"/\|?*`, not `.` or `..`, not ending in a
/// dot or a space, and not a device name (`NUL`, `COM1`, ...).
pub fn is_plain_component(c: &str) -> bool {
    const DEVICES: &[&str] = &["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];
    if c.is_empty() || c.len() > 255 || c == "." || c == ".." || c.ends_with('.') || c.ends_with(' ') {
        return false;
    }
    if !c.bytes().all(|b| (0x20..0x7f).contains(&b) && !b"<>:\"/\\|?*".contains(&b)) {
        return false;
    }
    let stem = c.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    let numbered =
        (stem.starts_with("COM") || stem.starts_with("LPT")) && stem.len() == 4 && stem.as_bytes()[3].is_ascii_digit();
    !DEVICES.contains(&stem.as_str()) && !numbered
}

fn parse_entry(path: &str) -> Option<Entry> {
    if path.eq_ignore_ascii_case(RELAY) {
        return Some(Entry::Relay);
    }
    if path.eq_ignore_ascii_case(HANDOUT) {
        return Some(Entry::Handout);
    }
    if path.eq_ignore_ascii_case(REVIEWED_PACKAGES) {
        return Some(Entry::ReviewedPackages);
    }
    let (dir, rest) = path.split_once('\\')?;
    if !dir.eq_ignore_ascii_case("backends") {
        return None;
    }
    match rest.split_once('\\') {
        None => {
            if let Some(n) = rest.strip_suffix(".conf").filter(|n| is_valid_backend(n)) {
                return Some(Entry::Backend(n.to_string()));
            }
            rest.strip_suffix(".json").filter(|n| is_valid_backend(n)).map(|n| Entry::BackendParams(n.to_string()))
        }
        Some((backend, file)) => (is_valid_backend(backend) && file.split('\\').all(is_plain_component))
            .then(|| Entry::BackendFile { backend: backend.to_string(), path: file.to_string() }),
    }
}

/// Parses a manifest: `<64 hex digits>  <path>` per line, `/` or `\` in the path. It must name the relay once and at
/// least one backend; a path that is none of `relay.exe`, `handout.exe`, `reviewed-packages.txt`,
/// `backends\<backend>.conf`, `backends\<backend>.json` and `backends\<backend>\<path>`, one named twice in any letter
/// case, or a `.json` with no `.conf` of its backend, is an error.
pub fn parse_manifest(text: &str) -> Result<Vec<([u8; 32], Entry)>, String> {
    let out = parse_manifest_lines(text)?;
    if !out.iter().any(|(_, e)| *e == Entry::Relay) {
        return Err(format!("the manifest does not name {RELAY}"));
    }
    if !out.iter().any(|(_, e)| matches!(e, Entry::Backend(_))) {
        return Err("the manifest names no backend".into());
    }
    require_conf_per_params(&out)?;
    Ok(out)
}

/// Parses a PACKAGE manifest: one optional backend shipped beside a release, added after install by
/// `backend add --package`. It is an allowlist: every line is `backends\<backend>.conf`, `backends\<backend>.json` or a
/// file under `backends\<backend>\`, the conf is named once, and any other path is an error, the relay and a path that
/// belongs to no backend included. A package carries a change to nothing else.
pub fn parse_package_manifest(text: &str, backend: &str) -> Result<Vec<([u8; 32], Entry)>, String> {
    if !is_valid_backend(backend) {
        return Err(format!("`{backend}` is not a valid backend name"));
    }
    let out = parse_manifest_lines(text)?;
    for (_, e) in &out {
        let own = match e {
            Entry::Backend(n) | Entry::BackendParams(n) | Entry::BackendFile { backend: n, .. } => n == backend,
            Entry::Relay | Entry::Handout | Entry::ReviewedPackages => false,
        };
        if !own {
            return Err(format!(
                "`{}` is outside the package of {backend}: a package holds only backends\\{backend}.conf, \
                 backends\\{backend}.json and files under backends\\{backend}\\",
                e.relative().display()
            ));
        }
    }
    if !out.iter().any(|(_, e)| matches!(e, Entry::Backend(_))) {
        return Err(format!("the package names no backends\\{backend}.conf"));
    }
    require_conf_per_params(&out)?;
    Ok(out)
}

/// A `.json` parameter file whose backend has no `.conf` is an error.
fn require_conf_per_params(out: &[([u8; 32], Entry)]) -> Result<(), String> {
    for (_, e) in out {
        if let Entry::BackendParams(name) = e {
            if !out.iter().any(|(_, c)| matches!(c, Entry::Backend(b) if b.eq_ignore_ascii_case(name))) {
                return Err(format!("backends\\{name}.json has no backends\\{name}.conf"));
            }
        }
    }
    Ok(())
}

/// The lines of a manifest, each a known kind of path, none named twice in any letter case.
fn parse_manifest_lines(text: &str) -> Result<Vec<([u8; 32], Entry)>, String> {
    let mut out: Vec<([u8; 32], Entry)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (n, raw) in text.lines().enumerate() {
        let n = n + 1;
        let line = raw.trim_end();
        if line.is_empty() {
            continue;
        }
        let (hash, path) = line.split_once("  ").ok_or(format!("line {n}: expected `<sha256>  <path>`"))?;
        let hash = parse_sha256(hash).ok_or(format!("line {n}: not a SHA-256 digest"))?;
        let path = path.replace('/', "\\");
        let entry = parse_entry(&path).ok_or(format!(
            "line {n}: `{path}` is none of {RELAY}, {HANDOUT}, {REVIEWED_PACKAGES}, backends\\<backend>.conf, \
             backends\\<backend>.json and backends\\<backend>\\<path>"
        ))?;
        if !seen.insert(entry.relative().to_string_lossy().to_ascii_lowercase()) {
            return Err(format!("line {n}: `{path}` is named twice"));
        }
        out.push((hash, entry));
    }
    Ok(out)
}

/// Every file under `dir`, relative to `base`; a link or junction is an error, never followed.
fn files_under(base: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    for entry in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(format!("{}: is a link or junction; a source tree holds only files and folders", path.display()));
        }
        if meta.is_dir() {
            files_under(base, &path, out)?;
        } else {
            let rel = path.strip_prefix(base).map_err(|_| format!("{}: outside {}", path.display(), base.display()))?;
            out.push(rel.to_path_buf());
        }
    }
    Ok(())
}

/// The manifest for `dir`: the relay, the hand-out client and the reviewed package list when the release has them, and
/// everything under `backends\`, in a stable order.
pub fn write_manifest(dir: &Path) -> Result<String, String> {
    let mut files = vec![PathBuf::from(RELAY)];
    if exists(&dir.join(HANDOUT)) {
        files.push(PathBuf::from(HANDOUT));
    }
    if exists(&dir.join(REVIEWED_PACKAGES)) {
        files.push(PathBuf::from(REVIEWED_PACKAGES));
    }
    let mut under = Vec::new();
    files_under(dir, &dir.join("backends"), &mut under)?;
    under.sort();
    files.extend(under);
    let mut text = String::new();
    for f in &files {
        let bytes = fs::read(dir.join(f)).map_err(|e| format!("{}: {e}", dir.join(f).display()))?;
        text.push_str(&format!("{}  {}\n", to_hex(&sha256(&bytes)?), f.display()));
    }
    // What was written must be what install accepts.
    parse_manifest(&text)?;
    let path = dir.join(MANIFEST);
    fs::write(&path, &text).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(to_hex(&sha256(text.as_bytes())?))
}

/// The package manifest for `dir`, a folder holding only `backends\<backend>.conf`, its `.json` and `backends\<backend>\`;
/// anything else under `dir\backends` makes it refuse, as `add --package` would.
pub fn write_package_manifest(dir: &Path, backend: &str) -> Result<String, String> {
    let mut files = Vec::new();
    files_under(dir, &dir.join("backends"), &mut files)?;
    files.sort();
    let mut text = String::new();
    for f in &files {
        let bytes = fs::read(dir.join(f)).map_err(|e| format!("{}: {e}", dir.join(f).display()))?;
        text.push_str(&format!("{}  {}\n", to_hex(&sha256(&bytes)?), f.display()));
    }
    parse_package_manifest(&text, backend)?;
    let path = dir.join(MANIFEST);
    fs::write(&path, &text).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(to_hex(&sha256(text.as_bytes())?))
}

/// The manifest in `source`, as text, after its SHA-256 is found equal to the one given.
fn read_pinned_manifest(source: &Path, manifest_sha256: &str) -> Result<String, String> {
    let expected = parse_sha256(manifest_sha256).ok_or("--manifest-sha256 is not 64 hexadecimal digits")?;
    let manifest_path = source.join(MANIFEST);
    let manifest = fs::read(&manifest_path).map_err(|e| format!("{}: {e}", manifest_path.display()))?;
    if sha256(&manifest)? != expected {
        return Err(format!(
            "{}: its SHA-256 is {}, not the one given",
            manifest_path.display(),
            to_hex(&sha256(&manifest)?)
        ));
    }
    String::from_utf8(manifest).map_err(|_| format!("{}: not UTF-8", manifest_path.display()))
}

/// Every file of the install, read once and checked: (where it lands, its bytes). Each backend's `program` must be
/// one of the files the manifest brings.
fn checked_source(source: &Path, manifest_sha256: &str, root: &Path) -> Result<Vec<(PathBuf, Vec<u8>)>, String> {
    let text = read_pinned_manifest(source, manifest_sha256)?;
    let mut files = checked_files(source, parse_manifest(&text)?, root)?;
    let own = std::env::current_exe().map_err(|e| format!("cannot locate this executable ({e})"))?;
    let image = fs::read(&own).map_err(|e| format!("{}: {e}", own.display()))?;
    files.push((PathBuf::from("broker.exe"), image));
    Ok(files)
}

/// The files of one package, read once and checked like a source's: (where it lands under `backends\`, its bytes).
fn checked_package(source: &Path, manifest_sha256: &str, backend: &str, root: &Path) -> Result<Vec<(PathBuf, Vec<u8>)>, String> {
    let text = read_pinned_manifest(source, manifest_sha256)?;
    checked_files(source, parse_package_manifest(&text, backend)?, root)
}

/// Reads each manifest entry from `source`, requires its SHA-256, and judges each conf: an MCP backend's program must
/// be among the files brought, inside the isolated-Python shape; an ssh-agent conf is parsed whole.
fn checked_files(source: &Path, entries: Vec<([u8; 32], Entry)>, root: &Path) -> Result<Vec<(PathBuf, Vec<u8>)>, String> {
    let mut files = Vec::new();
    let mut programs = Vec::new();
    for (hash, entry) in entries {
        let rel = entry.relative();
        let path = source.join(&rel);
        let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if sha256(&bytes)? != hash {
            return Err(format!("{}: does not match the manifest", path.display()));
        }
        if entry == Entry::ReviewedPackages {
            let text = std::str::from_utf8(&bytes).map_err(|_| format!("{}: not UTF-8", path.display()))?;
            crate::setup::parse_packages(text).map_err(|e| format!("{}: {e}", path.display()))?;
        }
        if let Entry::Backend(_) = entry {
            let text = std::str::from_utf8(&bytes).map_err(|_| format!("{}: not UTF-8", path.display()))?;
            match config::kind_of(text).map_err(|e| format!("{}: {e}", path.display()))?.as_deref() {
                // An ssh-agent backend has no program to find among the installed files; its conf is judged whole.
                Some(config::SSH_AGENT_KIND) => {
                    config::parse_ssh_agent(text).map_err(|e| format!("{}: {e}", path.display()))?;
                }
                // A hand-out conf names no program either; it is judged whole too.
                Some(config::HANDOUT_KIND) => {
                    config::parse_handout(text).map_err(|e| format!("{}: {e}", path.display()))?;
                }
                None => {
                    let cfg = parse_backend(text, root).map_err(|e| format!("{}: {e}", path.display()))?;
                    programs.push((path, cfg));
                }
                Some(other) => return Err(format!("{}: kind `{other}` is not served", path.display())),
            }
        }
        files.push((rel, bytes));
    }
    let installed: Vec<PathBuf> = files.iter().map(|(rel, _)| root.join(rel)).collect();
    let lower = |p: &Path| p.to_string_lossy().to_ascii_lowercase();
    for (conf, cfg) in programs {
        if !installed.iter().any(|p| lower(p) == lower(&cfg.program)) {
            return Err(format!(
                "{}: its program {} is not among the files the manifest installs",
                conf.display(),
                cfg.program.display()
            ));
        }
        let folder = cfg.program.parent();
        let names_in = |dir: Option<&Path>| {
            let dir = dir.map(lower);
            installed
                .iter()
                .filter(|p| p.parent().map(lower) == dir)
                .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                .collect::<Vec<_>>()
        };
        let siblings = names_in(folder);
        let parent_siblings = names_in(folder.and_then(Path::parent));
        config::check_isolated_python(
            &cfg.program,
            &cfg.args,
            siblings.iter().map(String::as_str),
            parent_siblings.iter().map(String::as_str),
        )
        .map_err(|e| format!("{}: {e}", conf.display()))?;
    }
    Ok(files)
}

/// Elevated, and run from a copy nobody but SYSTEM, Administrators and TrustedInstaller can change: its image file,
/// the folder holding it and every ancestor (`trusted_copy`).
pub(crate) fn require_elevated_trusted_copy() -> Result<(), String> {
    match token_is_elevated() {
        Ok(true) => {}
        Ok(false) => return Err("this runs only elevated (an administrator's console)".into()),
        Err(e) => return Err(format!("cannot read this process's elevation (error {e})")),
    }
    let own = std::env::current_exe().map_err(|e| format!("cannot locate this executable ({e})"))?;
    trusted_copy(&own).map_err(|e| format!("{e}; run this from a copy in a folder only administrators can write"))
}

/// `Ok` when only SYSTEM, Administrators and TrustedInstaller can change `image` and the folder holding it, or rename
/// or replace anything on the way to it: every ancestor folder up to the volume root, judged with `ancestor_forbidden`.
fn trusted_copy(image: &Path) -> Result<(), String> {
    let folder = image.parent().ok_or("this executable has no parent folder")?;
    let (owner, aces) = tree::read_file_security(image)?;
    judge_writers(&owner, aces.as_deref(), FILE_CHANGING).map_err(|e| format!("{}: {e}", image.display()))?;
    let (owner, aces) = tree::read_dir_security(folder)?;
    judge_writers(&owner, aces.as_deref(), FILE_CHANGING).map_err(|e| format!("{}: {e}", folder.display()))?;
    for dir in folder.ancestors().skip(1) {
        let (owner, aces) = tree::read_dir_security(dir)?;
        judge_writers(&owner, aces.as_deref(), ancestor_forbidden(dir))
            .map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    Ok(())
}

/// Owns a service control manager handle.
pub(crate) struct Sc(pub(crate) SC_HANDLE);

impl Drop for Sc {
    fn drop(&mut self) {
        unsafe { CloseServiceHandle(self.0) };
    }
}

pub(crate) fn open_scm(access: u32) -> Result<Sc, String> {
    let h = unsafe { OpenSCManagerW(null(), null(), access) };
    if h.is_null() {
        return Err(format!("cannot open the service control manager (error {})", unsafe { GetLastError() }));
    }
    Ok(Sc(h))
}

/// The service, `None` when it does not exist.
pub(crate) fn open_service(scm: &Sc, access: u32) -> Result<Option<Sc>, String> {
    let name = wide(NAME);
    let h = unsafe { OpenServiceW(scm.0, name.as_ptr(), access) };
    if h.is_null() {
        let e = unsafe { GetLastError() };
        return if e == ERROR_SERVICE_DOES_NOT_EXIST { Ok(None) } else { Err(format!("cannot open the service (error {e})")) };
    }
    Ok(Some(Sc(h)))
}

fn status(service: &Sc) -> Result<SERVICE_STATUS, String> {
    let mut s: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    if unsafe { QueryServiceStatus(service.0, &mut s) } == 0 {
        return Err(format!("cannot read the service's status (error {})", unsafe { GetLastError() }));
    }
    Ok(s)
}

/// Waits until the service reaches `state` or stops; returns the last status read.
fn wait_for(service: &Sc, state: u32) -> Result<SERVICE_STATUS, String> {
    let start = Instant::now();
    loop {
        let s = status(service)?;
        if s.dwCurrentState == state || s.dwCurrentState == SERVICE_STOPPED || start.elapsed() > START_TIMEOUT {
            return Ok(s);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// The service's owner and DACL, judged: the default already keeps the client out, and it is asserted, not assumed.
pub(crate) fn verify_service_security(service: &Sc) -> Result<(), String> {
    let info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    unsafe {
        let mut needed = 0u32;
        QueryServiceObjectSecurity(service.0, info, null_mut(), 0, &mut needed);
        let e = GetLastError();
        if e != ERROR_INSUFFICIENT_BUFFER {
            return Err(format!("cannot size the service's security descriptor (error {e})"));
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        let sd = buf.as_mut_ptr() as *mut c_void;
        if QueryServiceObjectSecurity(service.0, info, sd, needed, &mut needed) == 0 {
            return Err(format!("cannot read the service's security descriptor (error {})", GetLastError()));
        }
        let mut owner: *mut c_void = null_mut();
        let mut defaulted = 0;
        if GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted) == 0 {
            return Err(format!("cannot read the service's owner (error {})", GetLastError()));
        }
        let mut present = 0;
        let mut dacl: *mut ACL = null_mut();
        if GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) == 0 {
            return Err(format!("cannot read the service's DACL (error {})", GetLastError()));
        }
        let owner = if owner.is_null() { "<none>".to_string() } else { crate::sid_ptr_to_string(owner) };
        let aces = if present == 0 { None } else { read_acl(dacl)? };
        judge_writers(&owner, aces.as_deref(), SERVICE_CHANGING).map_err(|e| format!("the service is {e}"))
    }
}

/// True for a backend's parameter file, `backends\<backend>.json`, by where it lands.
fn is_params(rel: &Path) -> bool {
    matches!(parse_entry(&rel.to_string_lossy()), Some(Entry::BackendParams(_)))
}

/// The install tree as created: owned by Administrators, and nobody else may change it.
pub(crate) fn verify_install_tree(root: &Path) -> Result<(), String> {
    let (owner, aces) = tree::read_dir_security(root)?;
    judge_writers(&owner, aces.as_deref(), FILE_CHANGING).map_err(|e| format!("{}: {e}", root.display()))
}

/// How many times uninstall asks `DeleteProfileW` while the profile's hive is still in use, and how long it waits
/// between asks. The hive of a stopped service can stay loaded for a while after the stop, or until the next boot.
const PROFILE_DELETE_ATTEMPTS: u32 = 30;
const PROFILE_RETRY_EVERY: Duration = Duration::from_secs(2);

/// True when `recorded`, a `ProfileImagePath` as stored, is the service profile of `name` and nothing else:
/// `%SystemRoot%\ServiceProfiles\<name>`, or the same with `%SystemRoot%` expanded to `windows_dir`. Exact, either case.
fn is_service_profile(recorded: &str, windows_dir: &str, name: &str) -> bool {
    let tail = format!(r"\ServiceProfiles\{name}");
    recorded.eq_ignore_ascii_case(&format!("%SystemRoot%{tail}"))
        || recorded.eq_ignore_ascii_case(&format!("{}{tail}", windows_dir.trim_end_matches('\\')))
}

/// Calls `delete` until it succeeds, waiting between calls only while it fails with a sharing violation, at most
/// `attempts` calls. Returns the number of calls made, or the last error with that number.
fn delete_retrying_sharing(
    mut delete: impl FnMut() -> Result<(), u32>,
    mut wait: impl FnMut(),
    attempts: u32,
) -> Result<u32, (u32, u32)> {
    let mut n = 0;
    loop {
        n += 1;
        match delete() {
            Ok(()) => return Ok(n),
            Err(e) if e == ERROR_SHARING_VIOLATION && n < attempts => wait(),
            Err(e) => return Err((e, n)),
        }
    }
}

/// The service-profile step of uninstall. `recorded` is what `ProfileList` holds for `sid`; `delete` removes the
/// profile through `DeleteProfileW` and nothing else. It ends in one of two states: the profile deleted (or never
/// recorded), or a failure naming the path and the SID.
fn delete_service_profile(
    sid: &str,
    recorded: Result<Option<String>, String>,
    windows_dir: &str,
    delete: impl FnMut() -> Result<(), u32>,
    wait: impl FnMut(),
) -> Result<String, String> {
    let Some(path) = recorded? else {
        return Ok(format!("none recorded for {sid}"));
    };
    if !is_service_profile(&path, windows_dir, NAME) {
        return Err(format!("ProfileList records {path} for {sid}, which is not {NAME}'s service profile; nothing was deleted"));
    }
    match delete_retrying_sharing(delete, wait, PROFILE_DELETE_ATTEMPTS) {
        Ok(1) => Ok(format!("deleted ({path})")),
        Ok(n) => Ok(format!("deleted ({path}) after {n} attempts")),
        Err((e, n)) if e == ERROR_SHARING_VIOLATION => Err(format!(
            "the profile at {path} ({sid}) was still in use after {n} attempts (error {e}) and remains. Run `broker \
             uninstall --provider-revoked` again after the next boot: the SID comes from the service name, so that run \
             finds and deletes it"
        )),
        Err((e, n)) => Err(format!("DeleteProfileW({sid}) failed (error {e}) on attempt {n}; the profile at {path} remains")),
    }
}

/// The profile directory Windows recorded for `sid`, `None` when it has none.
fn profile_of(sid: &str) -> Result<Option<String>, String> {
    hklm_string(&format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}"), "ProfileImagePath")
        .map_err(|e| format!("cannot read the profile of {sid} (error {e})"))
}

/// `ImagePath` as the service control manager stored it for `NAME`, judged against `expected`, the quoted command line
/// install passed to `CreateServiceW`. Equality implies the leading quote: an unquoted path with a space lets
/// `C:\Program.exe` run in place of the service when a filtered token can create files at the volume root, which some
/// imaged machines allow and which the ancestor rule accepts for the root (`ancestor_forbidden`).
pub(crate) fn verify_service_image_path(expected: &str) -> Result<(), String> {
    let recorded = hklm_string(&format!(r"SYSTEM\CurrentControlSet\Services\{NAME}"), "ImagePath")
        .map_err(|e| format!("cannot read the service's ImagePath (error {e})"))?;
    judge_image_path(recorded.as_deref(), expected)
}

fn judge_image_path(recorded: Option<&str>, expected: &str) -> Result<(), String> {
    match recorded {
        None => Err("the service has no ImagePath".into()),
        Some(r) if !r.starts_with('"') => Err(format!("the service's ImagePath is not quoted: {r}")),
        Some(r) if r != expected => Err(format!("the service's ImagePath is {r}, not {expected}")),
        Some(_) => Ok(()),
    }
}

/// A string value under `HKEY_LOCAL_MACHINE\<key>`, unexpanded; `None` when the key or the value does not exist. The
/// error is the Win32 code.
fn hklm_string(key: &str, value: &str) -> Result<Option<String>, u32> {
    let key = wide(key);
    let value = wide(value);
    let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND;
    unsafe {
        let mut len = 0u32;
        let e = RegGetValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), value.as_ptr(), flags, null_mut(), null_mut(), &mut len);
        if e == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if e != 0 {
            return Err(e);
        }
        let mut buf = vec![0u16; (len as usize).div_ceil(2)];
        let e = RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            flags,
            null_mut(),
            buf.as_mut_ptr() as *mut c_void,
            &mut len,
        );
        if e != 0 {
            return Err(e);
        }
        let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Ok(Some(String::from_utf16_lossy(&buf[..n])))
    }
}

pub fn roots() -> Result<(PathBuf, PathBuf), String> {
    Ok((known_folder(&FOLDERID_ProgramFiles)?.join(NAME), known_folder(&FOLDERID_ProgramData)?.join(NAME)))
}

fn exists(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok()
}

/// What an install has created so far, removed in reverse if it fails before the service starts.
#[derive(Default)]
struct Created {
    root: Option<PathBuf>,
    service: bool,
    state: Option<PathBuf>,
}

impl Created {
    fn undo(&self) {
        if let Some(state) = &self.state {
            report_step("remove the state tree", fs::remove_dir_all(state).map_err(|e| e.to_string()));
        }
        if self.service {
            report_step("delete the service", delete_service());
        }
        if let Some(root) = &self.root {
            report_step("remove the install tree", fs::remove_dir_all(root).map_err(|e| e.to_string()));
        }
    }
}

fn report_step(what: &str, r: Result<(), String>) {
    match r {
        Ok(()) => eprintln!("{NAME}: undone: {what}"),
        Err(e) => eprintln!("{NAME}: could NOT {what}: {e}"),
    }
}

/// The names one backend occupies in a folder of the install tree: its program tree, its `.conf` and its `.json`.
pub fn trio(backend: &str) -> [String; 3] {
    [backend.to_string(), format!("{backend}.conf"), format!("{backend}.json")]
}

/// A manifest of one backend's trio inside `folder` (`backends\` or `pending\`), in `SHA256SUMS` form with paths
/// relative to `folder`, and its SHA-256. The same trio in either folder gives the same digest, so the serving copy and
/// the pending one compare directly.
pub fn trio_digest(folder: &Path, backend: &str) -> Result<String, String> {
    let mut files = Vec::new();
    for name in trio(backend) {
        let p = folder.join(&name);
        if p.is_dir() {
            files_under(folder, &p, &mut files)?;
        } else if exists(&p) {
            files.push(PathBuf::from(name));
        }
    }
    if files.is_empty() {
        return Err(format!("nothing of {backend} is in {}", folder.display()));
    }
    files.sort();
    let mut text = String::new();
    for f in &files {
        let bytes = fs::read(folder.join(f)).map_err(|e| format!("{}: {e}", folder.join(f).display()))?;
        text.push_str(&format!("{}  {}\n", to_hex(&sha256(&bytes)?), f.display()));
    }
    Ok(to_hex(&sha256(text.as_bytes())?))
}

/// Renames each `(from, to)` in order, then runs `start`. If a rename fails, or `start` does, it runs `stop`, undoes
/// every rename that was made in reverse order, and runs `restart`. The error names the cause and the state it left:
/// every rename undone and the restart up, or exactly which undo or restart did not happen. A failure BETWEEN two
/// renames is the case this exists for: the old copy has left and the new one is not in place, so only a complete
/// reversal leaves anything serving.
pub fn swap_with_rollback(
    steps: &[(PathBuf, PathBuf)],
    start: impl FnOnce() -> Result<(), String>,
    stop: impl FnOnce() -> Result<(), String>,
    restart: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let mut done: Vec<&(PathBuf, PathBuf)> = Vec::new();
    let mut failure = None;
    for step in steps {
        if let Err(e) = fs::rename(&step.0, &step.1) {
            failure = Some(format!("cannot move {} to {} ({e})", step.0.display(), step.1.display()));
            break;
        }
        done.push(step);
    }
    let cause = match failure {
        Some(e) => e,
        None => match start() {
            Ok(()) => return Ok(()),
            Err(e) => {
                if let Err(s) = stop() {
                    eprintln!("{NAME}: could NOT stop the service before rolling back: {s}");
                }
                e
            }
        },
    };
    let mut not_undone = Vec::new();
    for (from, to) in done.iter().rev() {
        let r = fs::rename(to, from).map_err(|e| e.to_string());
        if let Err(e) = &r {
            not_undone.push(format!("{} is still at {} ({e})", from.display(), to.display()));
        }
        report_step(&format!("move {} back", to.display()), r);
    }
    let restarted = restart();
    match (not_undone.is_empty(), restarted) {
        (true, Ok(())) => Err(format!("rolled back ({cause}); every move was undone and the service runs what it ran before")),
        (true, Err(e)) => Err(format!("rolled back ({cause}); every move was undone, but the service did NOT come back: {e}")),
        (false, r) => Err(format!(
            "rolled back INCOMPLETELY ({cause}): {}; the service {}",
            not_undone.join("; "),
            match r {
                Ok(()) => "was started".to_string(),
                Err(e) => format!("did NOT come back: {e}"),
            }
        )),
    }
}

/// The folders of the state tree every install has, parents first: `logs`, `secrets`, `secrets\incoming`, `data`.
pub fn state_dirs(state: &Path) -> Vec<PathBuf> {
    let secrets = state.join("secrets");
    vec![state.join("logs"), secrets.clone(), secrets.join("incoming"), state.join("data")]
}

/// `data\<backend>`: the one folder of the state tree a backend's own program may keep files in.
pub fn data_dir(state: &Path, backend: &str) -> PathBuf {
    state.join("data").join(backend)
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut f| f.write_all(bytes).and_then(|_| f.sync_all()))
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// The client a `--client-sid` names, in its canonical string form. Only a SID that resolves to a user ACCOUNT is
/// accepted, judged by its type (`is_user_account`), so no group can become the one account the pipes admit: neither a
/// well-known one such as Everyone nor a machine or domain group that shares an account's prefix.
pub fn given_client(sid: &str) -> Result<String, String> {
    let bytes = crate::sid_from_string(sid)?;
    let canonical = sid_to_string(&bytes);
    if !crate::is_user_account(&bytes).map_err(|e| format!("--client-sid: {e}"))? {
        return Err(format!("--client-sid {canonical} is not a user account's SID"));
    }
    Ok(canonical)
}

/// `client`: the SID `ibb-setup` derived from the signed-in session and the administrator confirmed.
/// Without it, the client is the user who elevated this install, as it was before the setup existed.
pub fn install(source: &Path, manifest_sha256: &str, client: Option<&str>) -> Result<(), String> {
    require_elevated_trusted_copy()?;
    let (root, state) = roots()?;
    for p in [&root, &state] {
        if exists(p) {
            return Err(format!("{} already exists; an install never adopts a tree it did not create", p.display()));
        }
    }
    let scm = open_scm(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
    if open_service(&scm, SERVICE_QUERY_STATUS)?.is_some() {
        return Err(format!("the service {NAME} already exists"));
    }
    let (client, origin) = match client {
        Some(sid) => (given_client(sid)?, "derived by ibb-setup from the signed-in session, confirmed by the administrator"),
        None => (sid_to_string(&token_user_sid()?), "the user who elevated this install"),
    };
    let files = checked_source(source, manifest_sha256, &root)?;
    println!("client: {client} ({origin})");

    let mut created = Created::default();
    let result = install_steps(&scm, &root, &state, &client, &files, &mut created);
    if let Err(e) = result {
        eprintln!("{NAME}: install failed: {e}");
        created.undo();
        return Err("the install was undone".into());
    }

    let service = open_service(&scm, SERVICE_QUERY_STATUS)?.ok_or("the service vanished after its creation")?;
    let s = wait_for(&service, SERVICE_RUNNING)?;
    if s.dwCurrentState != SERVICE_RUNNING {
        return Err(format!(
            "installed, but the service did not reach running (state {}, exit {}, service exit {}); its reason is in {}",
            s.dwCurrentState,
            s.dwWin32ExitCode,
            s.dwServiceSpecificExitCode,
            state.join("logs").join("broker.log").display()
        ));
    }
    println!("running: {}", service_account());
    let service_sid = sid_to_string(&account_sid(&service_account()).map_err(|e| format!("error {e}"))?);
    match profile_of(&service_sid)? {
        Some(p) => println!("service profile: {p}"),
        None => println!("service profile: none recorded for {service_sid}"),
    }
    Ok(())
}

fn install_steps(
    scm: &Sc,
    root: &Path,
    state: &Path,
    client: &str,
    files: &[(PathBuf, Vec<u8>)],
    created: &mut Created,
) -> Result<(), String> {
    // 2. The install tree, born with its descriptor, then its files.
    tree::create_dir_with(root, INSTALL_TREE_SDDL)?;
    created.root = Some(root.to_path_buf());
    verify_install_tree(root)?;
    // Protected, not inheriting: a backend's parameter file is checked with its folder.
    tree::create_dir_with(&root.join("backends"), INSTALL_TREE_SDDL)?;
    let mut params = Vec::new();
    for (rel, bytes) in files {
        // The tree is new and only administrators write it, so a folder that exists here was made by this loop.
        let mut dir = root.to_path_buf();
        for part in rel.parent().into_iter().flat_map(Path::components) {
            dir.push(part);
            if !exists(&dir) {
                let sddl = program_dir_sddl(root, dir.strip_prefix(root).unwrap_or(&dir), files)?;
                tree::create_dir_with(&dir, &sddl)?;
            }
        }
        if is_params(rel) {
            tree::create_file_with(&root.join(rel), rules::FILE_SDDL, bytes)?;
            params.push(root.join(rel));
        } else {
            write_new(&root.join(rel), bytes)?;
        }
    }
    for file in &params {
        rules::check(file)?;
    }
    write_new(&root.join("broker.conf"), format!("client-sid = {client}\n").as_bytes())?;
    println!("install tree: {}", root.display());

    // 3. The service, as its virtual account, and its DACL asserted.
    let name = wide(NAME);
    let image_path = format!("\"{}\"", root.join("broker.exe").display());
    let binary = wide(&image_path);
    let account = wide(&service_account());
    let h = unsafe {
        CreateServiceW(
            scm.0,
            name.as_ptr(),
            name.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            binary.as_ptr(),
            null(),
            null_mut(),
            null(),
            account.as_ptr(),
            null(),
        )
    };
    if h.is_null() {
        return Err(format!("CreateServiceW failed (error {})", unsafe { GetLastError() }));
    }
    let service = Sc(h);
    created.service = true;
    verify_service_security(&service)?;
    verify_service_image_path(&image_path)?;
    println!("service: {NAME} as {}", service_account());

    // 4. The state tree, now that the service's SID resolves, with a data folder for each backend the installed
    // configuration serves.
    // An ssh-agent backend keeps no state of its own, so it gets no data folder.
    let (_, backends, agents, _) = config::load(root)?;
    let service_sid = sid_to_string(
        &account_sid(&service_account()).map_err(|e| format!("{} does not resolve (error {e})", service_account()))?,
    );
    tree::create_dir_with(state, &state_tree_sddl(&service_sid))?;
    created.state = Some(state.to_path_buf());
    let mut dirs = state_dirs(state);
    dirs.extend(backends.iter().map(|(name, _)| data_dir(state, name)));
    for dir in &dirs {
        tree::create_dir_with(dir, INHERITING_SDDL)?;
    }
    tree::verify_dir(state, &service_sid)?;
    for dir in &dirs {
        tree::verify_dir(dir, &service_sid)?;
    }
    // A generated key is recorded in `status\` before it exists, and without that folder the service generates
    // nothing and does not start. `backend enable` creates it for a key added later; a first install
    // that already declares one creates it here, through the same creation.
    if agents.iter().any(|(_, a)| !a.generated.is_empty()) {
        crate::armctl::ensure_status_dir(state, &service_sid, client)?;
    }
    println!("state tree: {}", state.display());

    // 5. The start.
    if unsafe { StartServiceW(service.0, 0, null()) } == 0 {
        return Err(format!("StartServiceW failed (error {})", unsafe { GetLastError() }));
    }
    Ok(())
}

fn delete_service() -> Result<(), String> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let Some(service) = open_service(&scm, SERVICE_ALL_ACCESS)? else {
        return Err("it does not exist".into());
    };
    request_stop(&service).map_err(|e| format!("cannot stop it (error {e})"))?;
    let s = wait_for(&service, SERVICE_STOPPED)?;
    if s.dwCurrentState != SERVICE_STOPPED {
        return Err(format!("it did not stop (state {})", s.dwCurrentState));
    }
    if unsafe { DeleteService(service.0) } == 0 {
        return Err(format!("DeleteService failed (error {})", unsafe { GetLastError() }));
    }
    Ok(())
}

/// Where pending backends wait between `backend add` and `backend enable`: inside the install tree, never read by
/// `config::load`, which reads `backends\` only.
pub const PENDING: &str = "pending";

/// Where a replace keeps the trio it took out of `backends\`: born admin-only like `pending\`, never
/// read by `config::load`, emptied of a backend by its next replace or by `backend discard --previous`.
pub const PREVIOUS: &str = "previous";

/// The files of `backend` in a checked source, mapped from where install would land them (`backends\<b>.conf`,
/// `backends\<b>.json`, `backends\<b>\...`) to where `add` lands them under `pending\`; and every OTHER backend file.
/// The relay and the installer's own image are in neither: a new cut may carry a newer relay, and `add` changes
/// neither.
pub fn split_backend(
    files: &[(PathBuf, Vec<u8>)],
    backend: &str,
) -> Result<(Vec<(PathBuf, Vec<u8>)>, Vec<(PathBuf, Vec<u8>)>), String> {
    let (mut mine, mut others) = (Vec::new(), Vec::new());
    for (rel, bytes) in files {
        let entry = parse_entry(&rel.to_string_lossy());
        let name = match &entry {
            Some(Entry::Backend(n)) | Some(Entry::BackendParams(n)) | Some(Entry::BackendFile { backend: n, .. }) => n,
            _ => continue,
        };
        if name.eq_ignore_ascii_case(backend) {
            let under = rel.strip_prefix("backends").map_err(|_| format!("{}: not under backends", rel.display()))?;
            mine.push((Path::new(PENDING).join(under), bytes.clone()));
        } else {
            others.push((rel.clone(), bytes.clone()));
        }
    }
    let conf = Path::new(PENDING).join(format!("{backend}.conf"));
    if !mine.iter().any(|(p, _)| p.to_string_lossy().eq_ignore_ascii_case(&conf.to_string_lossy())) {
        return Err(format!("the source has no backends\\{backend}.conf"));
    }
    Ok((mine, others))
}

/// `Ok` when the installed `backends\` holds exactly `others`, byte for byte: `add` never carries a change to a backend
/// that is already serving.
pub fn others_match_installed(root: &Path, others: &[(PathBuf, Vec<u8>)], replacing: Option<&str>) -> Result<(), String> {
    let mut installed = Vec::new();
    files_under(root, &root.join("backends"), &mut installed)?;
    // A replace carries a change to exactly one serving backend; its installed files are the ones being replaced.
    if let Some(b) = replacing {
        installed.retain(|p| {
            !matches!(
                parse_entry(&p.to_string_lossy()),
                Some(Entry::Backend(n)) | Some(Entry::BackendParams(n)) | Some(Entry::BackendFile { backend: n, .. })
                    if n.eq_ignore_ascii_case(b)
            )
        });
    }
    let lower = |p: &Path| p.to_string_lossy().to_ascii_lowercase();
    let mut want: Vec<String> = others.iter().map(|(p, _)| lower(p)).collect();
    let mut have: Vec<String> = installed.iter().map(|p| lower(p)).collect();
    want.sort();
    have.sort();
    if want != have {
        let extra: Vec<&String> = want.iter().filter(|w| !have.contains(w)).collect();
        let missing: Vec<&String> = have.iter().filter(|h| !want.contains(h)).collect();
        return Err(format!(
            "the source's other backends are not the installed ones (only in the source: {extra:?}; only installed: {missing:?})"
        ));
    }
    for (rel, bytes) in others {
        let on_disk = fs::read(root.join(rel)).map_err(|e| format!("{}: {e}", root.join(rel).display()))?;
        if &on_disk != bytes {
            return Err(format!("{}: differs from the installed file; add never changes a serving backend", rel.display()));
        }
    }
    Ok(())
}

/// Whether `add` may run on `backend` given `backends\`: a plain add refuses a backend that is serving (its `.conf` or
/// its program tree is there), and `--replace` refuses one that is not, so the flag never turns into an add and an add
/// never into a replace.
pub fn add_mode(backends: &Path, backend: &str, replace: bool) -> Result<(), String> {
    let conf = backends.join(format!("{backend}.conf"));
    let tree = backends.join(backend);
    match (replace, exists(&conf)) {
        (false, true) => Err(format!("{} exists: {backend} is already a serving backend (to change it, add with --replace)", conf.display())),
        (false, false) if exists(&tree) => Err(format!("{} exists: {backend} is already a serving backend", tree.display())),
        (true, false) => Err(format!("{backend} is not serving; --replace changes a serving backend, never adds one")),
        _ => Ok(()),
    }
}

/// `broker backend add`: one backend of a checked source into `<install>\pending\`, and its data folder. The service
/// is not touched.
pub fn backend_add(source: &Path, manifest_sha256: &str, backend: &str, replace: bool) -> Result<(), String> {
    let (root, state, pending) = add_preamble(backend, replace)?;
    let files = checked_source(source, manifest_sha256, &root)?;
    let (mine, others) = split_backend(&files, backend)?;
    others_match_installed(&root, &others, replace.then_some(backend))?;
    let landed = land_handout_if_absent(&root, &files)?;
    if let Err(e) = add_to_pending(&root, &state, &pending, backend, replace, mine) {
        if let Some(p) = &landed {
            report_step(&format!("remove {}", p.display()), fs::remove_file(p).map_err(|e| e.to_string()));
        }
        return Err(e);
    }
    if let Some(p) = landed {
        println!("placed {}: the install had no hand-out client", p.display());
    }
    Ok(())
}

/// The hand-out client a checked source carries, written beside the relay when the install has none, so an install
/// made before the client existed receives it with its next `add`. A client the install already holds is never
/// replaced, as `add` never replaces the relay. The written file is read back and compared with the checked bytes.
/// Returns the path it created, so a later failure of the same `add` removes it.
pub fn land_handout_if_absent(root: &Path, files: &[(PathBuf, Vec<u8>)]) -> Result<Option<PathBuf>, String> {
    let Some((_, bytes)) = files.iter().find(|(p, _)| p.as_path() == Path::new(HANDOUT)) else {
        return Ok(None);
    };
    let target = root.join(HANDOUT);
    if exists(&target) {
        return Ok(None);
    }
    write_new(&target, bytes)?;
    let back = fs::read(&target).map_err(|e| format!("{}: {e}", target.display()));
    match back.and_then(|b| Ok(sha256(&b)? == sha256(bytes)?)) {
        Ok(true) => Ok(Some(target)),
        Ok(false) => {
            report_step(&format!("remove {}", target.display()), fs::remove_file(&target).map_err(|e| e.to_string()));
            Err(format!("{}: does not hold the checked bytes after the write", target.display()))
        }
        Err(e) => {
            report_step(&format!("remove {}", target.display()), fs::remove_file(&target).map_err(|e| e.to_string()));
            Err(e)
        }
    }
}

/// `broker backend add --package`: one optional backend of a release, shipped as its own package (`parse_package_manifest`),
/// into `<install>\pending\`. It never replaces: a serving backend changes through a full source with `--replace`. It
/// refuses a package whose conf names a stored name already taken (`taken_stores`), so one backend can never be handed
/// another one's secret. The release checks its own packages together; this covers a package added after the install
/// moved.
pub fn backend_add_package(source: &Path, manifest_sha256: &str, backend: &str) -> Result<(), String> {
    let (root, state, pending) = add_preamble(backend, false)?;
    let files = checked_package(source, manifest_sha256, backend, &root)?;
    let mine: Vec<(PathBuf, Vec<u8>)> = files
        .into_iter()
        .map(|(rel, bytes)| {
            let under = rel.strip_prefix("backends").map_err(|_| format!("{}: not under backends", rel.display()))?;
            Ok((Path::new(PENDING).join(under), bytes))
        })
        .collect::<Result<_, String>>()?;
    let conf = Path::new(PENDING).join(format!("{backend}.conf"));
    let text = mine
        .iter()
        .find(|(p, _)| p.as_path() == conf.as_path())
        .and_then(|(_, b)| std::str::from_utf8(b).ok())
        .ok_or(format!("the package's backends\\{backend}.conf is not UTF-8"))?;
    let list = root.join(REVIEWED_PACKAGES);
    let reviewed = if exists(&list) {
        Some(fs::read_to_string(&list).map_err(|e| format!("{}: {e}", list.display()))?)
    } else {
        None
    };
    unreviewed_must_be_contained(text, &root, manifest_sha256, backend, reviewed.as_deref())?;
    let wanted = conf_stores(text, &root)?;
    let taken = taken_stores(&root, &state)?;
    shared_stores(&wanted, &taken).map_err(|e| format!("{backend}: {e}"))?;
    add_to_pending(&root, &state, &pending, backend, false, mine)
}

/// A package whose conf does not say `isolation = lpac` is refused unless its manifest digest is on the reviewed list
/// `reviewed`, the text of `REVIEWED_PACKAGES` in the install tree (`None` when the release has none). That tree only
/// administrators write, so a same-user agent cannot add a package to the list. A line it hands an administrator to
/// paste can therefore lock only a contained backend: an uncontained one runs as the service, which reads every secret.
fn unreviewed_must_be_contained(
    text: &str,
    root: &Path,
    manifest_sha256: &str,
    backend: &str,
    reviewed: Option<&str>,
) -> Result<(), String> {
    // An ssh-agent conf has no isolation setting, so only the list admits one.
    if config::kind_of(text)?.is_none() && parse_backend(text, root)?.contained {
        return Ok(());
    }
    let digest = parse_sha256(manifest_sha256).ok_or(format!("`{manifest_sha256}` is not a SHA-256 digest"))?;
    let list = crate::setup::parse_packages(reviewed.unwrap_or(""))
        .map_err(|e| format!("{}: {e}", root.join(REVIEWED_PACKAGES).display()))?;
    if list.iter().any(|p| p.backend == backend && p.manifest_sha256 == digest) {
        return Ok(());
    }
    Err(format!(
        "{backend}: the package is not on the release's reviewed list ({}), so its conf must say isolation = {}",
        root.join(REVIEWED_PACKAGES).display(),
        config::ISOLATION_LPAC
    ))
}

/// Who holds a stored name that no serving conf declares: a backend that was removed or discarded leaves its secret in
/// the store on purpose (`backend remove`, `backend discard`), and only the census retires it.
const ORPHAN_HOLDER: &str = "no serving backend; it stays in the store until the census retires it, and only then can the name be used again";

/// Every stored name that is taken, with who holds it: each name a serving conf in `<install>\backends\` declares, each
/// `<NAME>.dpapi` in `secrets\` and each file waiting in `secrets\incoming\`. The store counts as well as the confs
/// because a removed backend's secret outlives its conf, and a package naming it would start with a secret nobody
/// handed it.
fn taken_stores(root: &Path, state: &Path) -> Result<Vec<(String, String)>, String> {
    let mut out = installed_stores(root)?;
    let secrets = state.join("secrets");
    let names_in = |dir: &Path, suffix: &str| -> Result<Vec<String>, String> {
        let mut names = Vec::new();
        for entry in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
            let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else { continue };
            if let Some(stem) = if suffix.is_empty() { Some(name.as_str()) } else { name.strip_suffix(suffix) } {
                names.push(stem.to_string());
            }
        }
        Ok(names)
    };
    for name in names_in(&secrets, ".dpapi")?.into_iter().chain(names_in(&secrets.join("incoming"), "")?) {
        if !out.iter().any(|(t, _)| t.eq_ignore_ascii_case(&name)) {
            out.push((name, ORPHAN_HOLDER.to_string()));
        }
    }
    Ok(out)
}

/// The stored secret names every serving conf in `<install>\backends\` declares, with the conf that declares each.
fn installed_stores(root: &Path) -> Result<Vec<(String, String)>, String> {
    let backends = root.join("backends");
    let mut out = Vec::new();
    for entry in fs::read_dir(&backends).map_err(|e| format!("{}: {e}", backends.display()))? {
        let path = entry.map_err(|e| format!("{}: {e}", backends.display()))?.path();
        let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else { continue };
        let Some(b) = name.strip_suffix(".conf") else { continue };
        if !path.is_file() {
            continue;
        }
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        for s in conf_stores(&text, root).map_err(|e| format!("{}: {e}", path.display()))? {
            out.push((s, b.to_string()));
        }
    }
    Ok(out)
}

/// `Ok` when none of `wanted` is a stored name in `taken`, compared without letter case because the store is a folder
/// of `<NAME>.dpapi` files on a case-insensitive file system.
pub fn shared_stores(wanted: &[String], taken: &[(String, String)]) -> Result<(), String> {
    let clash: Vec<String> = wanted
        .iter()
        .filter_map(|w| taken.iter().find(|(t, _)| t.eq_ignore_ascii_case(w)).map(|(t, b)| format!("{t} (held by {b})")))
        .collect();
    if clash.is_empty() {
        Ok(())
    } else {
        Err(format!("its conf names stored secrets another backend already holds: {}", clash.join(", ")))
    }
}

/// What every add checks before reading a source: elevated from a trusted copy, a valid name, an existing install
/// whose tree is sound, the add or replace mode right for that name, and an empty `pending\`.
fn add_preamble(backend: &str, replace: bool) -> Result<(PathBuf, PathBuf, PathBuf), String> {
    require_elevated_trusted_copy()?;
    if !is_valid_backend(backend) {
        return Err(format!("`{backend}` is not a valid backend name"));
    }
    let (root, state) = roots()?;
    if !exists(&root) || !exists(&state) {
        return Err("the broker is not installed; add extends an install, it never makes one".into());
    }
    verify_install_tree(&root)?;
    add_mode(&root.join("backends"), backend, replace)?;
    let pending = root.join(PENDING);
    if exists(&pending) && fs::read_dir(&pending).map_err(|e| format!("{}: {e}", pending.display()))?.next().is_some() {
        return Err(format!("{} is not empty: one backend waits at a time; `backend enable` or `backend discard` empties it, whether it holds a new backend or a replacement of a serving one", pending.display()));
    }
    Ok((root, state, pending))
}

/// Writes one backend's checked files into `pending\` and makes its data folder; on any failure, undoes both.
fn add_to_pending(
    root: &Path,
    state: &Path,
    pending: &Path,
    backend: &str,
    replace: bool,
    mine: Vec<(PathBuf, Vec<u8>)>,
) -> Result<(), String> {
    let (root, state, pending) = (root.to_path_buf(), state.to_path_buf(), pending.to_path_buf());
    let data = data_dir(&state, backend);
    // An ssh-agent backend and a hand-out conf keep no state of their own, so they get no data folder, as in a full
    // install.
    let conf = Path::new(PENDING).join(format!("{backend}.conf"));
    let agent = mine.iter().any(|(p, b)| p.as_path() == conf.as_path() && std::str::from_utf8(b).is_ok_and(keeps_no_state));
    let made_pending = !exists(&pending);
    let made_data = !agent && !exists(&data);
    let result = (|| {
        if made_pending {
            tree::create_dir_with(&pending, INSTALL_TREE_SDDL)?;
        }
        let (owner, aces) = tree::read_dir_security(&pending)?;
        judge_writers(&owner, aces.as_deref(), FILE_CHANGING).map_err(|e| format!("{}: {e}", pending.display()))?;
        let mut params = Vec::new();
        for (rel, bytes) in &mine {
            let mut dir = root.clone();
            for part in rel.parent().into_iter().flat_map(Path::components) {
                dir.push(part);
                if !exists(&dir) {
                    let sddl = program_dir_sddl(&root, dir.strip_prefix(&root).unwrap_or(&dir), &mine)?;
                    tree::create_dir_with(&dir, &sddl)?;
                }
            }
            if rel.extension().is_some_and(|e| e.eq_ignore_ascii_case("json")) && rel.parent() == Some(Path::new(PENDING)) {
                tree::create_file_with(&root.join(rel), rules::FILE_SDDL, bytes)?;
                params.push(root.join(rel));
            } else {
                write_new(&root.join(rel), bytes)?;
            }
        }
        for file in &params {
            rules::check(file)?;
        }
        if made_data {
            let service_sid = sid_to_string(
                &account_sid(&service_account()).map_err(|e| format!("{} does not resolve (error {e})", service_account()))?,
            );
            tree::create_dir_with(&data, INHERITING_SDDL)?;
            tree::verify_dir(&data, &service_sid)?;
        }
        Ok::<(), String>(())
    })();
    if let Err(e) = result {
        eprintln!("{NAME}: backend add failed: {e}");
        for p in [pending.join(backend), pending.join(format!("{backend}.conf")), pending.join(format!("{backend}.json"))] {
            if exists(&p) {
                let r = if p.is_dir() { fs::remove_dir_all(&p) } else { fs::remove_file(&p) };
                report_step(&format!("remove {}", p.display()), r.map_err(|e| e.to_string()));
            }
        }
        if made_data && exists(&data) {
            report_step("remove the data folder", fs::remove_dir_all(&data).map_err(|e| e.to_string()));
        }
        return Err("the add was undone".into());
    }
    println!("pending: {} ({} files); the service was not touched", pending.join(backend).display(), mine.len());
    if !agent {
        println!("data folder: {}", data.display());
    }
    if replace {
        println!("serving {backend}: manifest {}", trio_digest(&root.join("backends"), backend)?);
        println!("pending {backend}: manifest {}", trio_digest(&pending, backend)?);
        println!("next: broker backend enable --backend {backend} (replaces the serving copy; the old one goes to {PREVIOUS}\\)");
    }
    Ok(())
}

/// `broker backend discard`: empties `pending\` of one backend so a corrected source can be added.
/// Removes `pending\<b>`, `<b>.conf` and `<b>.json`, each judged first as `pending\` is judged. When the name is not
/// serving, it also removes the backend's data folder if that folder is empty (a folder holding anything belongs to a
/// backend that ran). When the name IS serving, the pending trio is a replacement staged by `backend add --replace` or
/// returned there by a rolled-back enable: only that trio goes, and the serving trio and the data folder are never
/// touched, because the data folder belongs to the serving backend whether or not it holds anything yet. Never touches
/// `secrets\` or `incoming\`: those are minted values, and their removal is the census's act.
pub fn backend_discard(backend: &str, previous: bool) -> Result<(), String> {
    require_elevated_trusted_copy()?;
    if !is_valid_backend(backend) {
        return Err(format!("`{backend}` is not a valid backend name"));
    }
    let (root, state) = roots()?;
    verify_install_tree(&root)?;
    if previous {
        let targets: Vec<PathBuf> = trio(backend).iter().map(|n| root.join(PREVIOUS).join(n)).filter(|p| exists(p)).collect();
        if targets.is_empty() {
            return Err(format!("nothing of {backend} is in {PREVIOUS}\\"));
        }
        for p in &targets {
            let r = if p.is_dir() { fs::remove_dir_all(p) } else { fs::remove_file(p) };
            r.map_err(|e| format!("{}: {e}", p.display()))?;
            println!("removed: {}", p.display());
        }
        return Ok(());
    }
    let serving = [root.join("backends").join(backend), root.join("backends").join(format!("{backend}.conf"))]
        .iter()
        .any(|p| exists(p));
    let pending = root.join(PENDING);
    let targets: Vec<PathBuf> = trio(backend).iter().map(|n| pending.join(n)).filter(|p| exists(p)).collect();
    if targets.is_empty() {
        return Err(if serving {
            format!("nothing of {backend} is pending; it is serving, and `backend remove` is what takes it out of service")
        } else {
            format!("nothing of {backend} is pending")
        });
    }
    judge_entry(&pending)?;
    for p in &targets {
        judge_entry(p)?;
    }
    for p in &targets {
        let r = if p.is_dir() { fs::remove_dir_all(p) } else { fs::remove_file(p) };
        r.map_err(|e| format!("{}: {e}", p.display()))?;
        println!("removed: {}", p.display());
    }
    if serving {
        println!("kept: the serving {backend} and its data folder; the service was not touched");
        return Ok(());
    }
    let data = data_dir(&state, backend);
    if exists(&data) {
        if fs::read_dir(&data).map_err(|e| format!("{}: {e}", data.display()))?.next().is_none() {
            fs::remove_dir(&data).map_err(|e| format!("{}: {e}", data.display()))?;
            println!("removed: {} (empty)", data.display());
        } else {
            println!("kept: {} (not empty)", data.display());
        }
    }
    Ok(())
}

/// `broker backend remove`: takes one SERVING backend out of service and back into `pending\`, the inverse of `backend
/// enable`, for a backend that holds the only copy of its keys and misbehaves. Everything that can refuse runs
/// before the stop. Then the trio moves, and the service must reach RUNNING without it; any failure undoes every move
/// and restarts what was serving (`swap_with_rollback`). The secrets store and the data folder are never touched, so
/// `backend enable` puts the same backend back with the keys it had, and `backend discard` removes the pending copy for
/// good. Deleting a stored secret stays the census's act.
pub fn backend_remove(backend: &str) -> Result<(), String> {
    require_elevated_trusted_copy()?;
    if !is_valid_backend(backend) {
        return Err(format!("`{backend}` is not a valid backend name"));
    }
    let (root, state) = roots()?;
    verify_install_tree(&root)?;
    let (backends, pending) = (root.join("backends"), root.join(PENDING));
    let steps = remove_steps(&backends, &pending, backend)?;
    let digest = trio_digest(&backends, backend)?;
    if !exists(&pending) {
        tree::create_dir_with(&pending, INSTALL_TREE_SDDL)?;
    }
    judge_entry(&pending)?;
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let service = open_service(&scm, SERVICE_QUERY_STATUS | SERVICE_STOP | SERVICE_START)?
        .ok_or(format!("the service {NAME} does not exist"))?;
    stop_and_wait(&service)?;
    swap_with_rollback(&steps, || start_and_wait(&service), || stop_and_wait(&service), || start_and_wait(&service))
        .map_err(|e| format!("remove of {backend} {e}"))?;
    let line = format!("{} remove {backend}: manifest {digest}, now in {PENDING}\n", crate::clock::iso(crate::clock::now()));
    let log = state.join("logs").join("broker.log");
    if let Err(e) = OpenOptions::new().append(true).open(&log).and_then(|mut f| f.write_all(line.as_bytes())) {
        eprintln!("{NAME}: the remove is done, but its line could NOT be written to {} ({e})", log.display());
    }
    println!("removed from service: {backend}; the service is running without it");
    println!("manifest {digest}, now in {}; its stored secrets and data folder are kept", pending.display());
    println!("next: broker backend enable --backend {backend} to serve it again, or broker backend discard --backend {backend}");
    Ok(())
}

/// The moves a remove makes: each part of `backend`'s trio in `backends` to the same name in `pending`. Refuses when
/// the backend's `.conf` is not serving (a program tree alone is not a backend), when `pending` holds anything (one
/// backend waits at a time), and when no other backend's `.conf` is serving, because the service refuses to start with
/// no backend (`config::load`) and the last one leaves only by `uninstall`.
fn remove_steps(backends: &Path, pending: &Path, backend: &str) -> Result<Vec<(PathBuf, PathBuf)>, String> {
    let conf = format!("{backend}.conf");
    if !exists(&backends.join(&conf)) {
        return Err(format!("{backend} is not serving: {} does not exist", backends.join(&conf).display()));
    }
    if exists(pending) && fs::read_dir(pending).map_err(|e| format!("{}: {e}", pending.display()))?.next().is_some() {
        return Err(format!("{} is not empty: one backend waits at a time; `backend enable` or `backend discard` empties it, whether it holds a new backend or a replacement of a serving one", pending.display()));
    }
    let mut others = 0;
    for entry in fs::read_dir(backends).map_err(|e| format!("{}: {e}", backends.display()))? {
        let name = entry.map_err(|e| format!("{}: {e}", backends.display()))?.file_name();
        let name = name.to_string_lossy();
        if name.to_ascii_lowercase().ends_with(".conf") && !name.eq_ignore_ascii_case(&conf) {
            others += 1;
        }
    }
    if others == 0 {
        return Err(format!("{backend} is the only serving backend; the service cannot run without one, so use uninstall"));
    }
    Ok(trio(backend)
        .into_iter()
        .filter(|n| exists(&backends.join(n)))
        .map(|n| (backends.join(&n), pending.join(&n)))
        .collect())
}

/// The module a pending backend's login step runs, beside its interpreter (`<install>\pending\<b>\session_login.py`).
pub const LOGIN_MODULE: &str = "session_login";

/// `broker backend login`: runs the pending backend's own login module, in this administrator's console, so a value
/// the provider mints at login lands straight in the service's `secrets\incoming`. The interpreter
/// is judged as this executable is (`trusted_copy`: the file, its folder and every ancestor), it starts isolated
/// (`-I`), with an environment built here from the system's own folders and the backend's data folder as its scratch,
/// and the console is inherited so the operator answers its prompts. It is never the backend's configured program.
pub fn backend_login(backend: &str, creds: &Path) -> Result<(), String> {
    require_elevated_trusted_copy()?;
    if !is_valid_backend(backend) {
        return Err(format!("`{backend}` is not a valid backend name"));
    }
    if !creds.is_absolute() {
        return Err("--creds must be an absolute path".into());
    }
    let (root, state) = roots()?;
    let tree = root.join(PENDING).join(backend);
    let program = tree.join("python.exe");
    let module = tree.join(format!("{LOGIN_MODULE}.py"));
    for p in [&program, &module] {
        if !p.is_file() {
            return Err(format!("{} does not exist; run backend add first", p.display()));
        }
    }
    trusted_copy(&program).map_err(|e| format!("the login's interpreter: {e}"))?;
    let (owner, aces) = tree::read_file_security(&module)?;
    judge_writers(&owner, aces.as_deref(), FILE_CHANGING).map_err(|e| format!("{}: {e}", module.display()))?;
    let scratch = data_dir(&state, backend);
    if !scratch.is_dir() {
        return Err(format!("{} does not exist; run backend add first", scratch.display()));
    }
    let system = known_folder(&FOLDERID_System)?;
    let windows = known_folder(&FOLDERID_Windows)?;
    let status = std::process::Command::new(&program)
        .args(["-I", "-m", LOGIN_MODULE, "--creds"])
        .arg(creds)
        .arg("--secrets")
        .arg(state.join("secrets"))
        .env_clear()
        .env("SystemRoot", &windows)
        .env("PATH", &system)
        .env("TEMP", &scratch)
        .env("TMP", &scratch)
        .current_dir(&tree)
        .status()
        .map_err(|e| format!("{}: {e}", program.display()))?;
    if !status.success() {
        return Err(format!("the login stopped ({status}); nothing is enabled until it completes"));
    }
    let incoming = state.join("secrets").join("incoming");
    println!("login done; {} holds what it wrote; next: broker backend enable --backend {backend}", incoming.display());
    Ok(())
}

/// The stored names a backend's conf needs in the store, by its kind: an MCP backend's `secret` lines, an ssh-agent
/// backend's `key` lines (its imported seeds), a hand-out conf's one `secret`. A `generated-key` slot is not among
/// them: the service creates its seed, so nothing has to be handed in first. A conf of any other kind is refused.
pub fn conf_stores(text: &str, root: &Path) -> Result<Vec<String>, String> {
    match config::kind_of(text)?.as_deref() {
        None => Ok(parse_backend(text, root)?.secrets.into_iter().map(|s| s.store).collect()),
        Some(config::SSH_AGENT_KIND) => Ok(config::parse_ssh_agent(text)?.keys.into_iter().map(|k| k.store).collect()),
        Some(config::HANDOUT_KIND) => Ok(vec![config::parse_handout(text)?.store]),
        Some(other) => Err(format!("kind `{other}` is not served")),
    }
}

/// Whether a conf's text declares an `ssh-agent` backend with at least one `generated-key` slot.
fn declares_generated_key(text: &str) -> bool {
    is_ssh_agent_conf(text) && config::parse_ssh_agent(text).is_ok_and(|c| !c.generated.is_empty())
}

/// The serving ssh-agent conf of `backend`, for the `ssh-key` verbs.
fn serving_agent(root: &Path, backend: &str) -> Result<config::SshAgentConfig, String> {
    if !is_valid_backend(backend) {
        return Err(format!("`{backend}` is not a valid backend name"));
    }
    let conf = root.join("backends").join(format!("{backend}.conf"));
    let text = fs::read_to_string(&conf).map_err(|e| format!("{}: {e} (is {backend} a serving backend?)", conf.display()))?;
    if !is_ssh_agent_conf(&text) {
        return Err(format!("{backend} is not an {} backend", config::SSH_AGENT_KIND));
    }
    config::parse_ssh_agent(&text).map_err(|e| format!("{}: {e}", conf.display()))
}

/// `broker ssh-key show --backend <name>` (elevated, from a trusted copy): prints each generated key's public line, only
/// when it agrees with the ledger. Elevated because the public half must come from a file the user cannot write: an
/// agent that swapped it would get its own key accepted as the developer's at the server.
pub fn ssh_key_show(backend: &str) -> Result<(), String> {
    require_elevated_trusted_copy()?;
    let (root, state) = roots()?;
    verify_install_tree(&root)?;
    let agent = serving_agent(&root, backend)?;
    if agent.generated.is_empty() {
        return Err(format!("{backend} declares no generated key"));
    }
    for (store, fp, line) in crate::genkeys::show(&state.join("secrets"), &agent.generated)? {
        println!("{store}");
        println!("  fingerprint: {fp}");
        println!("  {line}");
    }
    println!("Paste the line at the server, then check that the fingerprint the server shows is the one above.");
    Ok(())
}

/// `broker ssh-key regenerate --backend <name> --key <STORED_NAME>` (elevated, from a trusted copy): records the
/// retirement, removes the key's seed, ledger line and public line, and restarts the service, which generates a new key
/// and records it. The old key stays registered at its server until the developer removes it there.
pub fn ssh_key_regenerate(backend: &str, store: &str) -> Result<(), String> {
    require_elevated_trusted_copy()?;
    let (root, state) = roots()?;
    verify_install_tree(&root)?;
    let agent = serving_agent(&root, backend)?;
    if !agent.generated.iter().any(|g| g.store.eq_ignore_ascii_case(store)) {
        return Err(format!("{backend} has no generated key {store}; an imported key is replaced by a new import"));
    }
    let broker = config::parse_broker(
        &fs::read_to_string(root.join("broker.conf")).map_err(|e| format!("{}: {e}", root.join("broker.conf").display()))?,
    )?;
    let status = crate::armctl::status_dir(&state);
    if !crate::armctl::verify_status_dir(&status, &crate::service_sid(NAME)?, &broker.client_sid)? {
        return Err(format!("{} does not exist; a key change is never made without its record", status.display()));
    }
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let service = open_service(&scm, SERVICE_QUERY_STATUS | SERVICE_STOP | SERVICE_START)?
        .ok_or(format!("the service {NAME} does not exist"))?;
    stop_and_wait(&service)?;
    let retired = crate::genkeys::retire(&state.join("secrets"), &status, backend, store, &crate::clock::iso(crate::clock::now()));
    let started = start_and_wait(&service);
    // Each failure is named, and a service that did not come back is named whichever step failed first.
    let retired = match (retired, started) {
        (Ok(fp), Ok(())) => fp,
        (Ok(fp), Err(e)) => return Err(format!("retired {store} ({fp}), and the service did not come back: {e}")),
        (Err(e), Ok(())) => return Err(format!("{store} was not retired: {e}; the service runs with the key it had")),
        (Err(e), Err(e2)) => {
            return Err(format!("{store} was not retired: {e}; and the service did not come back: {e2}"))
        }
    };
    println!("retired: {store} ({retired}); remove it at its server");
    ssh_key_show(backend)
}

/// Whether a conf's text declares an `ssh-agent` backend.
fn is_ssh_agent_conf(text: &str) -> bool {
    matches!(config::kind_of(text).ok().flatten().as_deref(), Some(config::SSH_AGENT_KIND))
}

/// Whether a conf's text declares a kind the service answers itself (an `ssh-agent` backend or a hand-out), which
/// starts no program, keeps no state and so gets no data folder.
fn keeps_no_state(text: &str) -> bool {
    matches!(config::kind_of(text).ok().flatten().as_deref(), Some(config::SSH_AGENT_KIND | config::HANDOUT_KIND))
}

/// The stored names among `stores` that are neither in the store (`<NAME>.dpapi`) nor waiting in `incoming\`.
pub fn missing_secrets(stores: &[String], secrets: &Path) -> Vec<String> {
    stores
        .iter()
        .filter(|s| !exists(&secrets.join(format!("{s}.dpapi"))) && !exists(&secrets.join("incoming").join(s)))
        .cloned()
        .collect()
}

/// A stored secret's name as the store spells it: `A`-`Z`, `0`-`9` and `_`, up to 64, starting with a letter.
pub fn is_secret_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.as_bytes()[0].is_ascii_uppercase()
        && name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Hands one secret value to the service: a new file `secrets\incoming\<name>` holding `value`, which the service
/// protects at its next start and removes from `incoming\`. The folder is judged first exactly as the service judges it
/// at start (`tree::verify_dir` against the service's SID), and the file is created new, so it inherits that folder's
/// descriptor and no existing file is ever written through. The whole state tree is admin-only, so no unelevated
/// process can swap the folder between the judgement and the create. A name already stored or waiting is refused.
pub fn write_incoming_secret(name: &str, value: &[u8]) -> Result<(), String> {
    if !is_secret_name(name) {
        return Err(format!("`{name}` is not a stored secret's name"));
    }
    let (_, state) = roots()?;
    let secrets = state.join("secrets");
    let incoming = secrets.join("incoming");
    tree::verify_dir(&secrets, &crate::service_sid(NAME)?)?;
    tree::verify_dir(&incoming, &crate::service_sid(NAME)?)?;
    if exists(&secrets.join(format!("{name}.dpapi"))) {
        return Err(format!("{name} is already stored; a stored secret is changed by retiring it, never overwritten"));
    }
    let path = incoming.join(name);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let written = file.write_all(value).and_then(|_| file.sync_all());
    drop(file);
    if let Err(e) = written {
        let removed = fs::remove_file(&path).map_err(|r| format!("; it could not be removed ({r})")).err().unwrap_or_default();
        return Err(format!("{}: {e}{removed}", path.display()));
    }
    Ok(())
}

/// Sends STOP to the service. The caller then waits for SERVICE_STOPPED, and that wait is what confirms the stop, so
/// two failures of the send are not errors: the service was not running (ERROR_SERVICE_NOT_ACTIVE), or its process
/// ended before it answered (ERROR_BROKEN_PIPE, the service manager's pipe to the process closed). A service that
/// reports SERVICE_STOPPED and exits at once can produce the second, and the process is gone either way.
fn request_stop(service: &Sc) -> Result<(), u32> {
    let mut s: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    if unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut s) } == 0 {
        let e = unsafe { GetLastError() };
        if e != ERROR_SERVICE_NOT_ACTIVE && e != ERROR_BROKEN_PIPE {
            return Err(e);
        }
    }
    Ok(())
}

fn stop_and_wait(service: &Sc) -> Result<(), String> {
    request_stop(service).map_err(|e| format!("cannot stop the service (error {e})"))?;
    let s = wait_for(service, SERVICE_STOPPED)?;
    if s.dwCurrentState != SERVICE_STOPPED {
        return Err(format!("the service did not stop (state {})", s.dwCurrentState));
    }
    Ok(())
}

fn start_and_wait(service: &Sc) -> Result<(), String> {
    if unsafe { StartServiceW(service.0, 0, null()) } == 0 {
        return Err(format!("StartServiceW failed (error {})", unsafe { GetLastError() }));
    }
    let s = wait_for(service, SERVICE_RUNNING)?;
    if s.dwCurrentState != SERVICE_RUNNING {
        return Err(format!(
            "the service did not reach running (state {}, exit {}, service exit {})",
            s.dwCurrentState, s.dwWin32ExitCode, s.dwServiceSpecificExitCode
        ));
    }
    Ok(())
}

/// `broker backend enable`: the pending backend moved into `backends\` with the service stopped, then the service
/// started and required RUNNING; on any failure after the stop, the move is undone and the service started again, so
/// the backends that were serving come back as they were.
pub fn backend_enable(backend: &str) -> Result<(), String> {
    require_elevated_trusted_copy()?;
    if !is_valid_backend(backend) {
        return Err(format!("`{backend}` is not a valid backend name"));
    }
    let (root, state) = roots()?;
    verify_install_tree(&root)?;
    let pending = root.join(PENDING);
    let conf = pending.join(format!("{backend}.conf"));
    let text = fs::read_to_string(&conf).map_err(|e| format!("{}: {e} (run backend add first)", conf.display()))?;
    let stores = conf_stores(&text, &root).map_err(|e| format!("{}: {e}", conf.display()))?;
    let missing = missing_secrets(&stores, &state.join("secrets"));
    if !missing.is_empty() {
        return Err(format!("the store lacks {missing:?}; the service would stop every backend without them"));
    }
    // A generated key is recorded in `status\` at every change, and the service refuses to generate without it
    //, so the folder is made here, before the stop.
    if declares_generated_key(&text) {
        let broker = config::parse_broker(
            &fs::read_to_string(root.join("broker.conf")).map_err(|e| format!("{}: {e}", root.join("broker.conf").display()))?,
        )?;
        crate::armctl::ensure_status_dir(&state, &crate::service_sid(NAME)?, &broker.client_sid)?;
    }
    if exists(&root.join("backends").join(format!("{backend}.conf"))) {
        return backend_replace(&root, &state, backend);
    }
    let moves: Vec<(PathBuf, PathBuf)> = [backend.to_string(), format!("{backend}.conf"), format!("{backend}.json")]
        .into_iter()
        .map(|n| (pending.join(&n), root.join("backends").join(&n)))
        .filter(|(from, _)| exists(from))
        .collect();
    for (_, to) in &moves {
        if exists(to) {
            return Err(format!("{} exists: {backend} is already a serving backend", to.display()));
        }
    }
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let service = open_service(&scm, SERVICE_QUERY_STATUS | SERVICE_STOP | SERVICE_START)?
        .ok_or(format!("the service {NAME} does not exist"))?;
    stop_and_wait(&service)?;
    let mut moved = Vec::new();
    let mut result = Ok(());
    for (from, to) in &moves {
        if let Err(e) = fs::rename(from, to) {
            result = Err(format!("cannot move {} to {} ({e})", from.display(), to.display()));
            break;
        }
        moved.push((from.clone(), to.clone()));
    }
    if result.is_ok() {
        result = start_and_wait(&service);
    }
    if let Err(e) = result {
        eprintln!("{NAME}: backend enable failed: {e}; rolling back");
        let _ = stop_and_wait(&service);
        for (from, to) in moved.iter().rev() {
            report_step(&format!("move {} back", to.display()), fs::rename(to, from).map_err(|e| e.to_string()));
        }
        return match start_and_wait(&service) {
            Ok(()) => Err(format!("enable rolled back ({e}); the service runs the backends it had before")),
            Err(e2) => Err(format!("enable rolled back ({e}), and the service did NOT come back: {e2}")),
        };
    }
    println!("enabled: {backend}; the service is running");
    Ok(())
}

/// Judges an existing entry of the install tree as `pending\` is judged: nobody but the install's owners may change it.
fn judge_entry(p: &Path) -> Result<(), String> {
    let (owner, aces) = if p.is_dir() { tree::read_dir_security(p)? } else { tree::read_file_security(p)? };
    judge_writers(&owner, aces.as_deref(), FILE_CHANGING).map_err(|e| format!("{}: {e}", p.display()))
}

/// `backend enable` on a backend that is serving: the replace. Everything that can refuse runs
/// before the stop: `previous\` and any trio already in it are judged, the superseded trio is removed, `previous\` is
/// created admin-only when absent. Then the serving trio moves to `previous\`, the pending one into `backends\`, and the
/// service must reach RUNNING; any failure undoes every move (`swap_with_rollback`). The data folder and the secrets
/// store are never touched, so the backend keeps its session and its grants.
fn backend_replace(root: &Path, state: &Path, backend: &str) -> Result<(), String> {
    let (backends, pending, previous) = (root.join("backends"), root.join(PENDING), root.join(PREVIOUS));
    if exists(&previous) {
        judge_entry(&previous)?;
    }
    for n in trio(backend) {
        let p = previous.join(&n);
        if exists(&p) {
            judge_entry(&p)?;
        }
    }
    let old = trio_digest(&backends, backend)?;
    let new = trio_digest(&pending, backend)?;
    for n in trio(backend) {
        let p = previous.join(&n);
        if exists(&p) {
            let r = if p.is_dir() { fs::remove_dir_all(&p) } else { fs::remove_file(&p) };
            r.map_err(|e| format!("cannot remove the superseded {} ({e}); nothing was stopped", p.display()))?;
            println!("removed the superseded {}", p.display());
        }
    }
    if !exists(&previous) {
        tree::create_dir_with(&previous, INSTALL_TREE_SDDL)?;
        judge_entry(&previous)?;
    }
    let mut steps = Vec::new();
    for n in trio(backend) {
        if exists(&backends.join(&n)) {
            steps.push((backends.join(&n), previous.join(&n)));
        }
    }
    for n in trio(backend) {
        if exists(&pending.join(&n)) {
            steps.push((pending.join(&n), backends.join(&n)));
        }
    }
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let service = open_service(&scm, SERVICE_QUERY_STATUS | SERVICE_STOP | SERVICE_START)?
        .ok_or(format!("the service {NAME} does not exist"))?;
    stop_and_wait(&service)?;
    swap_with_rollback(&steps, || start_and_wait(&service), || stop_and_wait(&service), || start_and_wait(&service))
        .map_err(|e| format!("replace of {backend} {e}"))?;
    let line = format!("{} replace {backend}: old manifest {old}, new manifest {new}\n", crate::clock::iso(crate::clock::now()));
    let log = state.join("logs").join("broker.log");
    if let Err(e) = OpenOptions::new().append(true).open(&log).and_then(|mut f| f.write_all(line.as_bytes())) {
        eprintln!("{NAME}: the replace is done, but its line could NOT be written to {} ({e})", log.display());
    }
    println!("replaced: {backend}; the service is running");
    println!("old manifest {old} (now in {}), new manifest {new}", previous.display());
    Ok(())
}

/// The service binary, the copy a service replace stages beside it, and the name the replaced one keeps under
/// `previous\`. `previous\broker.exe` lies outside the backend namespace: a backend's trio is `<b>`, `<b>.conf` and
/// `<b>.json`, and a backend name holds no dot, so no backend replace or discard ever names it.
pub const SERVICE_IMAGE: &str = "broker.exe";
pub const SERVICE_STAGED: &str = "broker.exe.new";
/// The copy a client replace stages beside `handout.exe`. The replaced client keeps its own name under `previous\`, which
/// a backend's trio can never name either, since `handout.exe` holds a dot.
pub const CLIENT_STAGED: &str = "handout.exe.new";

/// What a binary replace has made ready before anything moves.
struct ServiceSwap {
    old: String,
    new: String,
    staged: PathBuf,
    steps: Vec<(PathBuf, PathBuf)>,
}

/// Everything a service replace does BEFORE the stop: `prepare_binary_replace` on the service binary.
fn prepare_service_replace(
    root: &Path,
    image: &[u8],
    expected: &str,
    judge: impl Fn(&Path) -> Result<(), String>,
    make_previous: impl FnOnce(&Path) -> Result<(), String>,
    preflight: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<ServiceSwap, String> {
    prepare_binary_replace(root, SERVICE_IMAGE, SERVICE_STAGED, image, expected, judge, make_previous, preflight)
}

/// Everything a client replace does before its two renames: `prepare_binary_replace` on `handout.exe`, with no
/// preflight, because the client loads no configuration of the install. An install without a client is refused: it
/// receives one from the next `backend add` whose source carries it, and a replace of nothing would be that add.
fn prepare_client_replace(
    root: &Path,
    image: &[u8],
    expected: &str,
    judge: impl Fn(&Path) -> Result<(), String>,
    make_previous: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<ServiceSwap, String> {
    if !exists(&root.join(HANDOUT)) {
        return Err(format!(
            "{} does not exist, so there is no client to replace; a `backend add` whose source carries {HANDOUT} places it; nothing was changed",
            root.join(HANDOUT).display()
        ));
    }
    prepare_binary_replace(root, HANDOUT, CLIENT_STAGED, image, expected, judge, make_previous, |_| Ok(()))
}

/// Everything a binary replace does BEFORE anything is stopped or moved, on `root`, refusing with "nothing was stopped"
/// on any failure: `image` hashes to `expected`; no `<staged_name>` is already there (an earlier run's copy is refused
/// by name, never overwritten); `previous\` and an existing `previous\<serving_name>` pass `judge`; the copy is created
/// new beside the serving file and hashed again; `preflight` runs that copy (for the service binary, so the new bytes
/// load THIS install's serving configuration); only then is a superseded `previous\<serving_name>` removed and
/// `previous\` made if absent. The copy is removed again on every refusal after it exists. `pending\` is not judged
/// here: `config::load` reads `broker.conf` and `backends\` only, and a pending backend is judged by its own
/// `backend enable`.
#[allow(clippy::too_many_arguments)]
fn prepare_binary_replace(
    root: &Path,
    serving_name: &str,
    staged_name: &str,
    image: &[u8],
    expected: &str,
    judge: impl Fn(&Path) -> Result<(), String>,
    make_previous: impl FnOnce(&Path) -> Result<(), String>,
    preflight: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<ServiceSwap, String> {
    let want = parse_sha256(expected).ok_or("--sha256 is not 64 hexadecimal digits")?;
    let got = sha256(image)?;
    if got != want {
        return Err(format!("the binary's SHA-256 is {}, not the one given; nothing was stopped", to_hex(&got)));
    }
    let (serving, staged, previous) = (root.join(serving_name), root.join(staged_name), root.join(PREVIOUS));
    let kept = previous.join(serving_name);
    if exists(&staged) {
        return Err(format!(
            "{} already exists (left by an earlier run) and is never overwritten; remove it and run again; nothing was stopped",
            staged.display()
        ));
    }
    if exists(&previous) {
        judge(&previous)?;
    }
    if exists(&kept) {
        judge(&kept)?;
    }
    let old_bytes = fs::read(&serving).map_err(|e| format!("{}: {e}", serving.display()))?;
    let (old, new) = (to_hex(&sha256(&old_bytes)?), to_hex(&got));
    if old == new {
        return Err(format!("{} already is {new}; nothing to replace, nothing was stopped", serving.display()));
    }
    write_new(&staged, image)?;
    let discard = |why: String| match fs::remove_file(&staged) {
        Ok(()) => format!("{why}; {} removed, nothing was stopped", staged.display()),
        Err(e) => format!("{why}; {} could NOT be removed ({e}), nothing was stopped", staged.display()),
    };
    match fs::read(&staged).map_err(|e| format!("{}: {e}", staged.display())).and_then(|b| sha256(&b)) {
        Ok(h) if h == got => {}
        Ok(h) => return Err(discard(format!("{} hashes {} after the copy, not {new}", staged.display(), to_hex(&h)))),
        Err(e) => return Err(discard(e)),
    }
    if let Err(e) = preflight(&staged) {
        return Err(discard(format!("the new binary does not load this install's serving configuration: {e}")));
    }
    if exists(&kept) {
        if let Err(e) = fs::remove_file(&kept) {
            return Err(discard(format!("cannot remove the superseded {} ({e})", kept.display())));
        }
        println!("removed the superseded {}", kept.display());
    }
    if !exists(&previous) {
        if let Err(e) = make_previous(&previous) {
            return Err(discard(e));
        }
    }
    let steps = vec![(serving.clone(), kept), (staged.clone(), serving)];
    Ok(ServiceSwap { old, new, staged, steps })
}

/// Runs the staged copy as `--check-config`. It takes its install root from its own location, so beside the serving
/// binary it loads the real install with the bytes that will serve. Elevated, so the child gets no inherited
/// environment: only `SystemRoot`, `SystemDrive` and a `PATH` of the system directory, and the install root as its
/// current directory (an inherited `TEMP` or `PATH` is the user's, and any agent seat can set it).
fn preflight_check_config(staged: &Path) -> Result<(), String> {
    let system = system_path(GetSystemDirectoryW)?;
    let windows = system_path(GetSystemWindowsDirectoryW)?;
    let drive: String = windows.chars().take(2).collect();
    let root = staged.parent().ok_or("the staged copy has no parent folder")?;
    let out = std::process::Command::new(staged)
        .arg("--check-config")
        .env_clear()
        .env("SystemRoot", &windows)
        .env("SystemDrive", &drive)
        .env("PATH", &system)
        .current_dir(root)
        .output()
        .map_err(|e| format!("cannot run {} --check-config ({e})", staged.display()))?;
    if !out.status.success() {
        return Err(format!(
            "{} --check-config exited {}: {}",
            staged.display(),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    println!("the new binary loads this install's serving configuration (broker.conf and backends\\; pending\\ is judged by its own enable):");
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        println!("  {line}");
    }
    Ok(())
}

/// `broker service replace --binary <file> --sha256 <hash>`: the service's own binary replaced
/// without uninstalling, so `backends\`, `data\`, the secrets store, `relay.exe` and the service entry stay as they
/// are. `<file>` must sit where only administrators can change it. Everything that can refuse runs before the stop
/// (`prepare_service_replace`); then the serving binary moves to `previous\broker.exe`, the staged copy takes its
/// name, and the service must reach RUNNING, or every move is undone and the old binary started again. The revert is
/// the same verb pointed at `previous\broker.exe` and its digest.
pub fn service_replace(binary: &Path, expected: &str) -> Result<(), String> {
    require_elevated_trusted_copy()?;
    let (root, state) = roots()?;
    verify_install_tree(&root)?;
    trusted_copy(binary).map_err(|e| format!("{e}; the new binary must sit in a folder only administrators can write"))?;
    let image = fs::read(binary).map_err(|e| format!("{}: {e}", binary.display()))?;
    let make_previous = |p: &Path| {
        tree::create_dir_with(p, INSTALL_TREE_SDDL)?;
        judge_entry(p)
    };
    let swap = prepare_service_replace(&root, &image, expected, judge_entry, make_previous, preflight_check_config)?;
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let service = open_service(&scm, SERVICE_QUERY_STATUS | SERVICE_STOP | SERVICE_START)?
        .ok_or(format!("the service {NAME} does not exist"))?;
    if let Err(e) = stop_and_wait(&service) {
        return Err(match fs::remove_file(&swap.staged) {
            Ok(()) => format!("{e}; {} removed, nothing was moved", swap.staged.display()),
            Err(r) => format!("{e}; {} could NOT be removed ({r}), nothing was moved", swap.staged.display()),
        });
    }
    if let Err(e) =
        swap_with_rollback(&swap.steps, || start_and_wait(&service), || stop_and_wait(&service), || start_and_wait(&service))
    {
        // A complete rollback puts the new copy back under its staged name; it is removed so the next run starts clean.
        let tail = if exists(&swap.staged) {
            match fs::remove_file(&swap.staged) {
                Ok(()) => format!("; {} removed", swap.staged.display()),
                Err(r) => format!("; {} could NOT be removed ({r}): remove it before the next run", swap.staged.display()),
            }
        } else {
            String::new()
        };
        return Err(format!("service replace {e}{tail}"));
    }
    let (old, new) = (&swap.old, &swap.new);
    let line = format!("{} replace service: old sha256 {old}, new sha256 {new}\n", crate::clock::iso(crate::clock::now()));
    let log = state.join("logs").join("broker.log");
    if let Err(e) = OpenOptions::new().append(true).open(&log).and_then(|mut f| f.write_all(line.as_bytes())) {
        eprintln!("{NAME}: the replace is done, but its line could NOT be written to {} ({e})", log.display());
    }
    println!("replaced: the service binary; the service is running");
    println!("old sha256 {old} (now in {}), new sha256 {new}", root.join(PREVIOUS).join(SERVICE_IMAGE).display());
    Ok(())
}

/// `broker client replace --binary <file> --sha256 <hash>`: the hand-out client replaced in a live install. `backend add`
/// places a client only where none exists, never over one, so this is the one verb that lands a newer client. The
/// service is neither stopped nor started: the client is a separate program, each run of it a new process, so a run
/// that started before the rename keeps the old image and the next one gets the new. `<file>` must sit where only
/// administrators can change it. Everything that can refuse runs before the first rename; then the serving client
/// moves to `previous\handout.exe` and the staged copy takes its name, every rename undone if the second one fails. The
/// revert is the same verb pointed at `previous\handout.exe` and its digest.
pub fn client_replace(binary: &Path, expected: &str) -> Result<(), String> {
    require_elevated_trusted_copy()?;
    let (root, state) = roots()?;
    verify_install_tree(&root)?;
    trusted_copy(binary).map_err(|e| format!("{e}; the new client must sit in a folder only administrators can write"))?;
    let image = fs::read(binary).map_err(|e| format!("{}: {e}", binary.display()))?;
    let make_previous = |p: &Path| {
        tree::create_dir_with(p, INSTALL_TREE_SDDL)?;
        judge_entry(p)
    };
    let swap = prepare_client_replace(&root, &image, expected, judge_entry, make_previous)?;
    if let Err(e) = swap_with_rollback(&swap.steps, || Ok(()), || Ok(()), || Ok(())) {
        let tail = if exists(&swap.staged) {
            match fs::remove_file(&swap.staged) {
                Ok(()) => format!("; {} removed", swap.staged.display()),
                Err(r) => format!("; {} could NOT be removed ({r}): remove it before the next run", swap.staged.display()),
            }
        } else {
            String::new()
        };
        return Err(format!("client replace {e}{tail}"));
    }
    let (old, new) = (&swap.old, &swap.new);
    let line = format!("{} replace client: old sha256 {old}, new sha256 {new}\n", crate::clock::iso(crate::clock::now()));
    let log = state.join("logs").join("broker.log");
    if let Err(e) = OpenOptions::new().append(true).open(&log).and_then(|mut f| f.write_all(line.as_bytes())) {
        eprintln!("{NAME}: the replace is done, but its line could NOT be written to {} ({e})", log.display());
    }
    println!("replaced: the hand-out client; the service was not touched");
    println!("old sha256 {old} (now in {}), new sha256 {new}", root.join(PREVIOUS).join(HANDOUT).display());
    Ok(())
}

pub fn uninstall(provider_revoked: bool) -> Result<(), String> {
    require_elevated_trusted_copy()?;
    let (root, state) = roots()?;
    if !provider_revoked {
        let mut lines = vec![
            "uninstall deletes every local copy of the credentials, and a grant still live at its provider outlives them."
                .to_string(),
            "Revoke each backend's grant at its provider first, then run `broker uninstall --provider-revoked`.".to_string(),
        ];
        if let Ok((_, backends, agents, handouts)) = config::load(&root) {
            // A handed-out value's grant is whatever its provider issued; the broker only held it.
            for (name, h) in &handouts {
                lines.push(format!("  hand-out {name}: secret {}, issued by its provider", h.store));
            }
            for (name, b) in backends {
                lines.push(format!("  backend {name}: secrets {:?}, and any token it obtained itself", b.secrets));
            }
            // An ssh key's "grant" is its public half in the server's key list: removing it there is the revocation.
            for (name, a) in agents {
                for k in &a.keys {
                    lines.push(format!("  backend {name}: key {} ({}), registered at its server", k.fingerprint, k.comment));
                }
                for g in &a.generated {
                    lines.push(format!(
                        "  backend {name}: generated key {} ({}), registered at its server; `broker ssh-key show --backend {name}` prints its fingerprint",
                        g.store, g.comment
                    ));
                }
            }
        }
        return Err(lines.join("\n"));
    }
    let own = std::env::current_exe().map_err(|e| format!("cannot locate this executable ({e})"))?;
    if config::is_under(&root, &own) {
        return Err(format!("run uninstall from a copy outside {}: an executable cannot delete itself", root.display()));
    }

    // The SID comes from the service name, so a run after the service is gone still names the profile. While the
    // service exists, the system's own resolution of its account must agree, or nothing is deleted.
    let service_sid = crate::service_sid(NAME)?;
    let windows_dir = system_path(GetSystemWindowsDirectoryW)?;
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let present = open_service(&scm, SERVICE_QUERY_STATUS)?.is_some();
    drop(scm);
    if present {
        let resolved = account_sid(&service_account())
            .map(|s| sid_to_string(&s))
            .map_err(|e| format!("the service exists but its account does not resolve (error {e}); nothing was deleted"))?;
        if resolved != service_sid {
            return Err(format!(
                "the service's account resolves to {resolved} but its name derives {service_sid}; nothing was deleted"
            ));
        }
    }

    let mut failed = false;
    let mut step = |what: &str, r: Result<String, String>| match r {
        Ok(outcome) => println!("{what}: {outcome}"),
        Err(e) => {
            eprintln!("{NAME}: {what}: FAILED: {e}");
            failed = true;
        }
    };

    step("service", if present { delete_service().map(|_| "stopped and deleted".into()) } else { Ok("absent".into()) });
    step(
        "state tree",
        if exists(&state) { fs::remove_dir_all(&state).map(|_| "deleted".into()).map_err(|e| e.to_string()) } else { Ok("absent".into()) },
    );
    let w = wide(&service_sid);
    step(
        "service profile",
        delete_service_profile(
            &service_sid,
            profile_of(&service_sid),
            &windows_dir,
            || if unsafe { DeleteProfileW(w.as_ptr(), null(), null()) } == 0 { Err(unsafe { GetLastError() }) } else { Ok(()) },
            || std::thread::sleep(PROFILE_RETRY_EVERY),
        ),
    );
    step(
        "install tree",
        if exists(&root) { fs::remove_dir_all(&root).map(|_| "deleted".into()).map_err(|e| e.to_string()) } else { Ok("absent".into()) },
    );
    if failed {
        return Err("uninstall is incomplete; see the failed steps above".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn only_a_reviewed_package_runs_outside_a_container() {
        let root = Path::new(r"C:\Program Files\identity-boundary-broker");
        let plain = format!("program = {}\\backends\\tool\\tool.exe\nsecret = TOOL_KEY\n", root.display());
        let contained = format!("{plain}isolation = lpac\n");
        let agent = "kind = ssh-agent\nkey = git from GIT_SEED SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU\n";
        let other = "0".repeat(64);
        let listed = format!("{H}  tool\n");
        // A contained conf passes with no list, an empty one, or a list that does not name it.
        for list in [None, Some(""), Some(listed.as_str())] {
            assert_eq!(unreviewed_must_be_contained(&contained, root, &other, "tool", list), Ok(()));
        }
        // An uncontained conf passes only when its digest is listed for its own name.
        assert_eq!(unreviewed_must_be_contained(&plain, root, H, "tool", Some(&listed)), Ok(()));
        assert_eq!(unreviewed_must_be_contained(&plain, root, &H.to_uppercase(), "tool", Some(&listed)), Ok(()));
        for (digest, backend, list) in [
            (H, "tool", None),
            (H, "tool", Some("")),
            (other.as_str(), "tool", Some(listed.as_str())),
            (H, "other", Some(listed.as_str())),
        ] {
            let e = unreviewed_must_be_contained(&plain, root, digest, backend, list).unwrap_err();
            assert!(e.contains("reviewed list") && e.contains("isolation = lpac"), "{e}");
        }
        // An ssh-agent conf has no isolation setting, so only the list admits it.
        assert_eq!(config::kind_of(agent).unwrap().as_deref(), Some(config::SSH_AGENT_KIND));
        assert!(unreviewed_must_be_contained(agent, root, H, "tool", None).is_err());
        assert_eq!(unreviewed_must_be_contained(agent, root, H, "tool", Some(&listed)), Ok(()));
        // A list that does not parse refuses rather than reading as empty.
        assert!(unreviewed_must_be_contained(&plain, root, H, "tool", Some("garbage")).unwrap_err().contains(REVIEWED_PACKAGES));
    }

    #[test]
    fn the_reviewed_list_is_a_manifest_entry_of_a_source_only() {
        let text = format!("{H}  relay.exe\n{H}  reviewed-packages.txt\n{H}  backends/tool.conf\n");
        let entries: Vec<Entry> = parse_manifest(&text).unwrap().into_iter().map(|(_, e)| e).collect();
        assert_eq!(entries, [Entry::Relay, Entry::ReviewedPackages, Entry::Backend("tool".into())]);
        assert_eq!(Entry::ReviewedPackages.relative(), PathBuf::from(REVIEWED_PACKAGES));
        // A package never carries it: a package changes one backend and nothing else.
        let package = format!("{H}  backends/tool.conf\n{H}  reviewed-packages.txt\n");
        assert!(parse_package_manifest(&package, "tool").unwrap_err().contains("outside the package"));
    }

    #[test]
    fn only_a_contained_backends_own_folder_is_born_with_its_package_grant() {
        let root = Path::new(r"C:\Program Files\identity-boundary-broker");
        let conf = |contained: bool| {
            let mut t = format!("program = {}\\backends\\tool\\tool.exe\n", root.display());
            if contained {
                t.push_str("isolation = lpac\n");
            }
            t.into_bytes()
        };
        let sid = crate::contain::derive_sid("ibb.tool").unwrap().to_string_form().unwrap();
        let grant = format!("O:BAD:(A;OICI;0x1200a9;;;{sid})(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FRFX;;;BU)");
        for top in ["backends", PENDING] {
            let files = vec![(Path::new(top).join("tool.conf"), conf(true))];
            assert_eq!(program_dir_sddl(root, &Path::new(top).join("tool"), &files).unwrap(), grant);
            // A folder inside the backend's folder inherits the grant; it carries none of its own.
            assert_eq!(program_dir_sddl(root, &Path::new(top).join(r"tool\lib"), &files).unwrap(), INHERITING_SDDL);
            let plain = vec![(Path::new(top).join("tool.conf"), conf(false))];
            assert_eq!(program_dir_sddl(root, &Path::new(top).join("tool"), &plain).unwrap(), INHERITING_SDDL);
        }
        // Without its `.conf` among the files, or for any other folder, nothing is granted.
        assert_eq!(program_dir_sddl(root, Path::new(r"backends\tool"), &[]).unwrap(), INHERITING_SDDL);
        let files = vec![(PathBuf::from(r"backends\tool.conf"), conf(true))];
        assert_eq!(program_dir_sddl(root, Path::new(r"other\tool"), &files).unwrap(), INHERITING_SDDL);
    }

    fn f(p: &str, b: &[u8]) -> (PathBuf, Vec<u8>) {
        (PathBuf::from(p), b.to_vec())
    }

    /// A scratch install with a serving `t` (program tree and `.conf`) and a pending `t` with a different `.conf` and a
    /// `.json`, plus the steps a replace takes: serving out to `previous\`, then pending in.
    fn replace_scratch(tag: &str) -> (PathBuf, Vec<(PathBuf, PathBuf)>) {
        let root = std::env::temp_dir().join(format!("swap-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for d in ["backends/t", "pending/t", "previous"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        fs::write(root.join("backends/t/program.exe"), b"old program").unwrap();
        fs::write(root.join("backends/t.conf"), b"old conf").unwrap();
        fs::write(root.join("pending/t/program.exe"), b"new program").unwrap();
        fs::write(root.join("pending/t.conf"), b"new conf").unwrap();
        fs::write(root.join("pending/t.json"), b"{}").unwrap();
        let (b, p, v) = (root.join("backends"), root.join("pending"), root.join("previous"));
        let mut steps = Vec::new();
        for n in trio("t") {
            if exists(&b.join(&n)) {
                steps.push((b.join(&n), v.join(&n)));
            }
        }
        for n in trio("t") {
            if exists(&p.join(&n)) {
                steps.push((p.join(&n), b.join(&n)));
            }
        }
        (root, steps)
    }

    fn read(root: &Path, rel: &str) -> Option<Vec<u8>> {
        fs::read(root.join(rel)).ok()
    }

    #[test]
    fn remove_moves_only_a_serving_trio_and_never_the_last_backend() {
        let root = std::env::temp_dir().join(format!("remove-steps-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let (b, p) = (root.join("backends"), root.join("pending"));
        fs::create_dir_all(b.join("t")).unwrap();
        fs::write(b.join("t/program.exe"), b"t").unwrap();
        fs::write(b.join("t.conf"), b"t").unwrap();
        fs::write(b.join("t.json"), b"{}").unwrap();
        fs::write(b.join("agent.conf"), b"kind = ssh-agent").unwrap();
        fs::create_dir_all(b.join("orphan")).unwrap();
        let serving = remove_steps(&b, &p, "t");
        let agent = remove_steps(&b, &p, "agent");
        let tree_only = remove_steps(&b, &p, "orphan");
        let absent = remove_steps(&b, &p, "n");
        fs::create_dir_all(&p).unwrap();
        fs::write(p.join("w.conf"), b"w").unwrap();
        let busy = remove_steps(&b, &p, "t");
        fs::remove_file(p.join("w.conf")).unwrap();
        fs::remove_file(b.join("agent.conf")).unwrap();
        let last = remove_steps(&b, &p, "t");
        let _ = fs::remove_dir_all(&root);
        let steps = serving.unwrap();
        assert_eq!(steps.len(), 3);
        for (n, (from, to)) in trio("t").iter().zip(&steps) {
            assert_eq!(from, &b.join(n));
            assert_eq!(to, &p.join(n));
        }
        assert_eq!(agent.unwrap(), vec![(b.join("agent.conf"), p.join("agent.conf"))]);
        assert!(tree_only.unwrap_err().contains("orphan is not serving"));
        assert!(absent.unwrap_err().contains("n is not serving"));
        assert!(busy.unwrap_err().contains("one backend waits at a time"));
        assert!(last.unwrap_err().contains("the only serving backend"));
    }

    #[test]
    fn replace_and_add_never_stand_in_for_each_other() {
        let root = std::env::temp_dir().join(format!("add-mode-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("t")).unwrap();
        fs::write(root.join("t.conf"), b"t").unwrap();
        fs::create_dir_all(root.join("orphan")).unwrap();
        let plain_on_serving = add_mode(&root, "t", false);
        let replace_on_serving = add_mode(&root, "t", true);
        let plain_on_new = add_mode(&root, "n", false);
        let replace_on_new = add_mode(&root, "n", true);
        let plain_on_tree_only = add_mode(&root, "orphan", false);
        let _ = fs::remove_dir_all(&root);
        assert!(plain_on_serving.unwrap_err().contains("add with --replace"));
        assert!(replace_on_serving.is_ok());
        assert!(plain_on_new.is_ok());
        assert!(replace_on_new.unwrap_err().contains("never adds one"));
        assert!(plain_on_tree_only.unwrap_err().contains("already a serving backend"));
    }

    #[test]
    fn a_replace_that_starts_leaves_the_new_serving_and_the_old_in_previous() {
        let (root, steps) = replace_scratch("good");
        let old = trio_digest(&root.join("backends"), "t").unwrap();
        let new = trio_digest(&root.join("pending"), "t").unwrap();
        assert_ne!(old, new);
        swap_with_rollback(&steps, || Ok(()), || panic!("no stop on success"), || panic!("no restart on success")).unwrap();
        assert_eq!(read(&root, "backends/t.conf").as_deref(), Some(&b"new conf"[..]));
        assert_eq!(read(&root, "backends/t.json").as_deref(), Some(&b"{}"[..]));
        assert_eq!(read(&root, "previous/t.conf").as_deref(), Some(&b"old conf"[..]));
        assert_eq!(read(&root, "previous/t/program.exe").as_deref(), Some(&b"old program"[..]));
        assert_eq!(trio_digest(&root.join("backends"), "t").unwrap(), new);
        assert_eq!(trio_digest(&root.join("previous"), "t").unwrap(), old);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_replace_the_service_refuses_puts_both_copies_back() {
        let (root, steps) = replace_scratch("refused");
        let (old, new) = (trio_digest(&root.join("backends"), "t").unwrap(), trio_digest(&root.join("pending"), "t").unwrap());
        let (stopped, restarted) = (std::cell::Cell::new(false), std::cell::Cell::new(false));
        let e = swap_with_rollback(
            &steps,
            || Err("the service did not reach running".into()),
            || {
                stopped.set(true);
                Ok(())
            },
            || {
                restarted.set(true);
                Ok(())
            },
        )
        .unwrap_err();
        assert!(stopped.get() && restarted.get());
        assert!(e.contains("did not reach running") && e.contains("every move was undone"), "{e}");
        assert_eq!(trio_digest(&root.join("backends"), "t").unwrap(), old);
        assert_eq!(trio_digest(&root.join("pending"), "t").unwrap(), new);
        assert!(trio_digest(&root.join("previous"), "t").is_err());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_move_that_fails_after_the_old_copy_left_is_undone_completely() {
        use std::os::windows::fs::OpenOptionsExt;
        let (root, steps) = replace_scratch("midmove");
        let old = trio_digest(&root.join("backends"), "t").unwrap();
        // The second pending move (t.conf) fails: a handle without FILE_SHARE_DELETE on it refuses the rename. By then
        // the old program tree and conf are in previous\ and the new program tree is in backends\.
        let held = OpenOptions::new().read(true).share_mode(1).open(root.join("pending/t.conf")).unwrap();
        let restarted = std::cell::Cell::new(false);
        let e = swap_with_rollback(
            &steps,
            || panic!("start must not run when a move failed"),
            || panic!("the service was never started, so it is not stopped again"),
            || {
                restarted.set(true);
                Ok(())
            },
        )
        .unwrap_err();
        drop(held);
        assert!(restarted.get());
        assert!(e.contains("cannot move") && e.contains("t.conf") && e.contains("every move was undone"), "{e}");
        assert_eq!(trio_digest(&root.join("backends"), "t").unwrap(), old);
        assert_eq!(read(&root, "pending/t/program.exe").as_deref(), Some(&b"new program"[..]));
        assert!(trio_digest(&root.join("previous"), "t").is_err());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_undo_that_fails_is_named_and_never_reported_as_a_clean_rollback() {
        use std::os::windows::fs::OpenOptionsExt;
        let (root, steps) = replace_scratch("badundo");
        let mut held = None;
        let e = swap_with_rollback(
            &steps,
            || {
                // Hold the conf now serving, so moving it back to pending\ fails.
                held = Some(OpenOptions::new().read(true).share_mode(1).open(root.join("backends/t.conf")).unwrap());
                Err("the service did not reach running".into())
            },
            || Ok(()),
            || Ok(()),
        )
        .unwrap_err();
        drop(held);
        assert!(e.contains("INCOMPLETELY") && e.contains("t.conf"), "{e}");
        assert!(!e.contains("every move was undone"), "{e}");
        fs::remove_dir_all(&root).unwrap();
    }

    /// A scratch install root with a serving `broker.exe` and nothing under `previous\`.
    fn service_scratch(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("svc-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join(SERVICE_IMAGE), b"old service").unwrap();
        root
    }

    fn hex_of(b: &[u8]) -> String {
        to_hex(&sha256(b).unwrap())
    }

    fn ok(_: &Path) -> Result<(), String> {
        Ok(())
    }

    fn mkdir(p: &Path) -> Result<(), String> {
        fs::create_dir(p).map_err(|e| e.to_string())
    }

    #[test]
    fn the_service_image_names_can_never_be_a_backend() {
        assert!(!crate::is_valid_backend(SERVICE_IMAGE));
        assert!(!crate::is_valid_backend(SERVICE_STAGED));
    }

    #[test]
    fn a_service_replace_that_starts_serves_the_new_binary_and_keeps_the_old() {
        let root = service_scratch("good");
        let swap = prepare_service_replace(&root, b"new service", &hex_of(b"new service"), ok, mkdir, ok).unwrap();
        assert_eq!((swap.old.as_str(), swap.new.as_str()), (hex_of(b"old service").as_str(), hex_of(b"new service").as_str()));
        assert_eq!(read(&root, SERVICE_STAGED).as_deref(), Some(&b"new service"[..]));
        swap_with_rollback(&swap.steps, || Ok(()), || panic!("no stop on success"), || panic!("no restart on success")).unwrap();
        assert_eq!(read(&root, SERVICE_IMAGE).as_deref(), Some(&b"new service"[..]));
        assert_eq!(read(&root, r"previous\broker.exe").as_deref(), Some(&b"old service"[..]));
        assert!(!exists(&root.join(SERVICE_STAGED)));
        // The revert: the same preparation pointed at the kept copy supersedes it and serves the old bytes again.
        let kept = fs::read(root.join(r"previous\broker.exe")).unwrap();
        let back = prepare_service_replace(&root, &kept, &hex_of(&kept), ok, mkdir, ok).unwrap();
        swap_with_rollback(&back.steps, || Ok(()), || panic!("no stop"), || panic!("no restart")).unwrap();
        assert_eq!(read(&root, SERVICE_IMAGE).as_deref(), Some(&b"old service"[..]));
        assert_eq!(read(&root, r"previous\broker.exe").as_deref(), Some(&b"new service"[..]));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_new_binary_that_fails_its_preflight_is_refused_before_any_stop() {
        let root = service_scratch("preflight");
        let preflight_saw = std::cell::RefCell::new(None);
        let e = prepare_service_replace(&root, b"new service", &hex_of(b"new service"), ok, |_| panic!("no previous\\ yet"), |p| {
            *preflight_saw.borrow_mut() = Some((p.to_path_buf(), fs::read(p).unwrap()));
            Err("broker.conf: unknown key".into())
        })
        .err()
        .unwrap();
        // The preflight ran the copy INSIDE the root, with the new bytes.
        let (path, bytes) = preflight_saw.into_inner().unwrap();
        assert_eq!((path, bytes), (root.join(SERVICE_STAGED), b"new service".to_vec()));
        assert!(e.contains("does not load") && e.contains("nothing was stopped") && e.contains("removed"), "{e}");
        assert_eq!(read(&root, SERVICE_IMAGE).as_deref(), Some(&b"old service"[..]));
        assert!(!exists(&root.join(SERVICE_STAGED)) && !exists(&root.join(PREVIOUS)));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_stale_staged_copy_is_refused_by_name_and_never_overwritten() {
        let root = service_scratch("stale");
        fs::write(root.join(SERVICE_STAGED), b"left by an earlier run").unwrap();
        let e = prepare_service_replace(&root, b"new service", &hex_of(b"new service"), ok, mkdir, |_| panic!("no preflight"))
            .err()
            .unwrap();
        assert!(e.contains(SERVICE_STAGED) && e.contains("never overwritten") && e.contains("nothing was stopped"), "{e}");
        assert_eq!(read(&root, SERVICE_STAGED).as_deref(), Some(&b"left by an earlier run"[..]));
        assert_eq!(read(&root, SERVICE_IMAGE).as_deref(), Some(&b"old service"[..]));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_wrong_digest_or_the_serving_bytes_are_refused_before_any_copy() {
        let root = service_scratch("digest");
        let wrong = prepare_service_replace(&root, b"new service", &hex_of(b"other"), ok, mkdir, |_| panic!("no preflight"));
        let same = prepare_service_replace(&root, b"old service", &hex_of(b"old service"), ok, mkdir, |_| panic!("no preflight"));
        let staged = exists(&root.join(SERVICE_STAGED));
        fs::remove_dir_all(&root).unwrap();
        assert!(wrong.err().unwrap().contains("not the one given"));
        assert!(same.err().unwrap().contains("nothing to replace"));
        assert!(!staged);
    }

    #[test]
    fn a_kept_copy_any_non_administrator_can_change_is_refused_before_any_copy() {
        // Unelevated, the scratch file is owned by the test's own user: the real judge must refuse it as it would any
        // owner but the install's.
        let root = service_scratch("foreign");
        fs::create_dir(root.join(PREVIOUS)).unwrap();
        fs::write(root.join(r"previous\broker.exe"), b"planted").unwrap();
        let e = prepare_service_replace(&root, b"new service", &hex_of(b"new service"), judge_entry, mkdir, |_| {
            panic!("no preflight")
        })
        .err()
        .unwrap();
        let staged = exists(&root.join(SERVICE_STAGED));
        let kept = read(&root, r"previous\broker.exe");
        fs::remove_dir_all(&root).unwrap();
        assert!(e.contains("previous"), "{e}");
        assert!(!staged);
        assert_eq!(kept.as_deref(), Some(&b"planted"[..]));
    }

    #[test]
    fn a_service_swap_that_fails_after_the_old_binary_left_puts_it_back() {
        use std::os::windows::fs::OpenOptionsExt;
        let root = service_scratch("midswap");
        let swap = prepare_service_replace(&root, b"new service", &hex_of(b"new service"), ok, mkdir, ok).unwrap();
        // The staged copy is held without FILE_SHARE_DELETE, so its rename fails after broker.exe already left.
        let held = OpenOptions::new().read(true).share_mode(1).open(root.join(SERVICE_STAGED)).unwrap();
        let restarted = std::cell::Cell::new(false);
        let e = swap_with_rollback(
            &swap.steps,
            || panic!("start must not run when a move failed"),
            || panic!("the service was never started, so it is not stopped again"),
            || {
                restarted.set(true);
                Ok(())
            },
        )
        .unwrap_err();
        drop(held);
        assert!(restarted.get());
        assert!(e.contains("cannot move") && e.contains(SERVICE_STAGED) && e.contains("every move was undone"), "{e}");
        assert_eq!(read(&root, SERVICE_IMAGE).as_deref(), Some(&b"old service"[..]));
        assert!(!exists(&root.join(r"previous\broker.exe")));
        fs::remove_dir_all(&root).unwrap();
    }

    /// A scratch install root with a serving `handout.exe` and nothing under `previous\`.
    fn client_scratch(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("cli-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join(HANDOUT), b"old client").unwrap();
        root
    }

    #[test]
    fn the_client_names_can_never_be_a_backend() {
        assert!(!crate::is_valid_backend(HANDOUT));
        assert!(!crate::is_valid_backend(CLIENT_STAGED));
    }

    #[test]
    fn a_client_replace_serves_the_new_client_keeps_the_old_and_reverts_the_same_way() {
        let root = client_scratch("good");
        fs::write(root.join(SERVICE_IMAGE), b"serving broker").unwrap();
        let swap = prepare_client_replace(&root, b"new client", &hex_of(b"new client"), ok, mkdir).unwrap();
        assert_eq!((swap.old.as_str(), swap.new.as_str()), (hex_of(b"old client").as_str(), hex_of(b"new client").as_str()));
        assert_eq!(read(&root, CLIENT_STAGED).as_deref(), Some(&b"new client"[..]));
        swap_with_rollback(&swap.steps, || Ok(()), || panic!("no stop on success"), || panic!("no restart on success")).unwrap();
        assert_eq!(read(&root, HANDOUT).as_deref(), Some(&b"new client"[..]));
        assert_eq!(read(&root, r"previous\handout.exe").as_deref(), Some(&b"old client"[..]));
        assert!(!exists(&root.join(CLIENT_STAGED)));
        // The service binary and its kept name are never touched by a client replace.
        assert_eq!(read(&root, SERVICE_IMAGE).as_deref(), Some(&b"serving broker"[..]));
        assert!(!exists(&root.join(r"previous\broker.exe")));
        let kept = fs::read(root.join(r"previous\handout.exe")).unwrap();
        let back = prepare_client_replace(&root, &kept, &hex_of(&kept), ok, mkdir).unwrap();
        swap_with_rollback(&back.steps, || Ok(()), || panic!("no stop"), || panic!("no restart")).unwrap();
        assert_eq!(read(&root, HANDOUT).as_deref(), Some(&b"old client"[..]));
        assert_eq!(read(&root, r"previous\handout.exe").as_deref(), Some(&b"new client"[..]));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_client_replace_on_an_install_without_a_client_is_refused_and_creates_nothing() {
        let root = client_scratch("absent");
        fs::remove_file(root.join(HANDOUT)).unwrap();
        let e = prepare_client_replace(&root, b"new client", &hex_of(b"new client"), ok, |_| panic!("no previous\\"))
            .err()
            .unwrap();
        let (staged, client, previous) =
            (exists(&root.join(CLIENT_STAGED)), exists(&root.join(HANDOUT)), exists(&root.join(PREVIOUS)));
        fs::remove_dir_all(&root).unwrap();
        assert!(e.contains("no client to replace") && e.contains("backend add") && e.contains("nothing was changed"), "{e}");
        assert!(!staged && !client && !previous);
    }

    #[test]
    fn a_client_replace_refuses_a_stale_copy_a_wrong_digest_and_the_serving_bytes() {
        let root = client_scratch("refusals");
        let wrong = prepare_client_replace(&root, b"new client", &hex_of(b"other"), ok, mkdir);
        let same = prepare_client_replace(&root, b"old client", &hex_of(b"old client"), ok, mkdir);
        let none_staged = !exists(&root.join(CLIENT_STAGED));
        fs::write(root.join(CLIENT_STAGED), b"left by an earlier run").unwrap();
        let stale = prepare_client_replace(&root, b"new client", &hex_of(b"new client"), ok, mkdir);
        let stale_kept = read(&root, CLIENT_STAGED);
        let serving = read(&root, HANDOUT);
        fs::remove_dir_all(&root).unwrap();
        assert!(wrong.err().unwrap().contains("not the one given"));
        assert!(same.err().unwrap().contains("nothing to replace"));
        assert!(none_staged);
        let e = stale.err().unwrap();
        assert!(e.contains(CLIENT_STAGED) && e.contains("never overwritten"), "{e}");
        assert_eq!(stale_kept.as_deref(), Some(&b"left by an earlier run"[..]));
        assert_eq!(serving.as_deref(), Some(&b"old client"[..]));
    }

    #[test]
    fn a_kept_client_any_non_administrator_can_change_is_refused_before_any_copy() {
        let root = client_scratch("foreign");
        fs::create_dir(root.join(PREVIOUS)).unwrap();
        fs::write(root.join(r"previous\handout.exe"), b"planted").unwrap();
        let e = prepare_client_replace(&root, b"new client", &hex_of(b"new client"), judge_entry, mkdir).err().unwrap();
        let staged = exists(&root.join(CLIENT_STAGED));
        let kept = read(&root, r"previous\handout.exe");
        fs::remove_dir_all(&root).unwrap();
        assert!(e.contains("previous"), "{e}");
        assert!(!staged);
        assert_eq!(kept.as_deref(), Some(&b"planted"[..]));
    }

    #[test]
    fn add_takes_only_its_backend_into_pending() {
        let files = vec![
            f("relay.exe", b"r"),
            f(r"backends\g.conf", b"g"),
            f(r"backends\g.json", b"{}"),
            f(r"backends\g\python.exe", b"p"),
            f(r"backends\telegram.conf", b"t"),
            f(r"backends\telegram\python.exe", b"tp"),
            f(r"backends\telegram\Lib\x.py", b"x"),
            f("broker.exe", b"img"),
        ];
        let (mine, others) = split_backend(&files, "telegram").unwrap();
        let mine: Vec<String> = mine.iter().map(|(p, _)| p.display().to_string()).collect();
        assert_eq!(mine, [r"pending\telegram.conf", r"pending\telegram\python.exe", r"pending\telegram\Lib\x.py"]);
        let others: Vec<String> = others.iter().map(|(p, _)| p.display().to_string()).collect();
        assert_eq!(others, [r"backends\g.conf", r"backends\g.json", r"backends\g\python.exe"]);
        // A name the source does not configure is refused, even when it has a tree.
        assert!(split_backend(&files[..4], "telegram").unwrap_err().contains("no backends\\telegram.conf"));
        assert!(split_backend(&[f(r"backends\telegram\python.exe", b"tp")], "telegram").is_err());
    }

    #[test]
    fn add_refuses_a_source_that_would_change_a_serving_backend() {
        let root = std::env::temp_dir().join(format!("backend-add-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join(r"backends\g")).unwrap();
        fs::write(root.join(r"backends\g.conf"), b"g").unwrap();
        fs::write(root.join(r"backends\g\python.exe"), b"p").unwrap();
        let same = [f(r"backends\g.conf", b"g"), f(r"backends\g\python.exe", b"p")];
        let same_ok = others_match_installed(&root, &same, None);
        let changed = others_match_installed(&root, &[f(r"backends\g.conf", b"G"), f(r"backends\g\python.exe", b"p")], None);
        let extra = others_match_installed(&root, &[same[0].clone(), same[1].clone(), f(r"backends\h.conf", b"h")], None);
        let fewer = others_match_installed(&root, &same[..1], None);
        let case = others_match_installed(&root, &[f(r"BACKENDS\G.CONF", b"g"), f(r"backends\g\python.exe", b"p")], None);
        // A replace of t: t's installed files are out of the comparison, g's are still required byte for byte.
        fs::create_dir_all(root.join(r"backends\t")).unwrap();
        fs::write(root.join(r"backends\t.conf"), b"old t").unwrap();
        fs::write(root.join(r"backends\t\python.exe"), b"tp").unwrap();
        let replacing_t = others_match_installed(&root, &same, Some("t"));
        let replacing_t_g_changed =
            others_match_installed(&root, &[f(r"backends\g.conf", b"G"), f(r"backends\g\python.exe", b"p")], Some("t"));
        let not_replacing = others_match_installed(&root, &same, None);
        let _ = fs::remove_dir_all(&root);
        assert!(same_ok.is_ok(), "{same_ok:?}");
        assert!(changed.unwrap_err().contains("differs from the installed file"));
        assert!(extra.unwrap_err().contains("only in the source"));
        assert!(fewer.unwrap_err().contains("only installed"));
        assert!(case.is_ok(), "{case:?}");
        assert!(replacing_t.is_ok(), "{replacing_t:?}");
        assert!(replacing_t_g_changed.unwrap_err().contains("differs from the installed file"));
        assert!(not_replacing.unwrap_err().contains("only installed"));
    }

    #[test]
    fn enable_names_every_secret_the_store_lacks() {
        let root = std::env::temp_dir().join(format!("backend-enable-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("incoming")).unwrap();
        fs::write(root.join("A_KEY.dpapi"), b"x").unwrap();
        fs::write(root.join("incoming").join("B_KEY"), b"x").unwrap();
        fs::write(root.join("EXAMPLE_SEED.dpapi"), b"x").unwrap();
        let install = Path::new(r"C:\Program Files\identity-boundary-broker");
        let mcp = conf_stores(
            "program = C:\\Program Files\\identity-boundary-broker\\x.exe\nsecret = A from A_KEY\nsecret = B from B_KEY\nsecret = C from C_KEY\n",
            install,
        )
        .unwrap();
        let fp = format!("SHA256:{}", "A".repeat(43));
        // 43 characters carry 258 bits for 256, so the last one's low bits must be zero, as `B...BA` has them.
        let fp2 = format!("SHA256:{}A", "B".repeat(42));
        let hostkey = crate::b64::encode_unpadded(&[b"\0\0\0\x0bssh-ed25519\0\0\0\x20".as_slice(), &[7u8; 32]].concat());
        let agent_text =
            format!("kind = ssh-agent\nkey = EXAMPLE_SEED {fp} example\nkey = PERSONAL_SEED {fp2} personal\nhost-key = {hostkey}\n");
        let agent = conf_stores(&agent_text, install).unwrap();
        let other = conf_stores("kind = socks\n", install);
        let missing_mcp = missing_secrets(&mcp, &root);
        let missing_agent = missing_secrets(&agent, &root);
        let _ = fs::remove_dir_all(&root);
        assert_eq!(missing_mcp, ["C_KEY"]);
        // An ssh-agent backend's stores are its seeds, never read as MCP `secret` lines.
        assert_eq!(agent, ["EXAMPLE_SEED", "PERSONAL_SEED"]);
        assert_eq!(missing_agent, ["PERSONAL_SEED"]);
        assert!(other.unwrap_err().contains("kind `socks` is not served"));
        assert!(is_ssh_agent_conf(&agent_text) && !is_ssh_agent_conf("program = x\n"));
    }

    /// This service's SID as Windows records it in `ProfileList`, where it stays after the service is deleted.
    const RECORDED_SID: &str = "S-1-5-80-3999979153-2988389542-3593155072-886880794-28474305";

    #[test]
    fn a_service_sid_is_derived_from_its_name_as_windows_does() {
        // The specification's own example, and the SID this service carried on this machine.
        assert_eq!(crate::service_sid("ALG").unwrap(), "S-1-5-80-2387347252-3645287876-2469496166-3824418187-3586569773");
        assert_eq!(crate::service_sid("alg").unwrap(), crate::service_sid("ALG").unwrap());
        assert_eq!(crate::service_sid(NAME).unwrap(), RECORDED_SID);
        assert!(crate::service_sid("").is_err());
        assert!(crate::service_sid("dnscaché").is_err());
    }

    #[test]
    fn the_derived_sid_equals_the_one_the_system_resolves_for_an_installed_service() {
        // Dnscache is installed on every Windows host; its virtual account resolves while it exists.
        let resolved = sid_to_string(&account_sid(r"NT SERVICE\Dnscache").expect("NT SERVICE\\Dnscache resolves"));
        assert_eq!(crate::service_sid("Dnscache").unwrap(), resolved);
    }

    #[test]
    fn only_the_service_profile_path_is_accepted() {
        let win = r"C:\Windows";
        assert!(is_service_profile(&format!(r"%SystemRoot%\ServiceProfiles\{NAME}"), win, NAME));
        assert!(is_service_profile(&format!(r"%systemroot%\serviceprofiles\{NAME}"), win, NAME));
        assert!(is_service_profile(&format!(r"C:\Windows\ServiceProfiles\{NAME}"), r"C:\Windows\", NAME));
        assert!(!is_service_profile(&format!(r"%SystemRoot%\ServiceProfiles\{NAME}2"), win, NAME));
        assert!(!is_service_profile(&format!(r"%SystemRoot%\ServiceProfiles\{NAME}\x"), win, NAME));
        assert!(!is_service_profile(r"%SystemRoot%\ServiceProfiles\LocalService", win, NAME));
        assert!(!is_service_profile(r"C:\Users\someone", win, NAME));
        assert!(!is_service_profile(&format!(r"D:\Windows\ServiceProfiles\{NAME}"), win, NAME));
    }

    /// A `DeleteProfileW` stand-in that fails with the given errors in order, then succeeds.
    fn scripted(errors: Vec<u32>) -> (impl FnMut() -> Result<(), u32>, std::rc::Rc<std::cell::Cell<u32>>) {
        let calls = std::rc::Rc::new(std::cell::Cell::new(0u32));
        let seen = calls.clone();
        let mut it = errors.into_iter();
        (
            move || {
                seen.set(seen.get() + 1);
                it.next().map_or(Ok(()), Err)
            },
            calls,
        )
    }

    #[test]
    fn a_sharing_violation_is_retried_up_to_the_bound_and_nothing_else_is() {
        let mut waits = 0;
        let (d, _) = scripted(vec![]);
        assert_eq!(delete_retrying_sharing(d, || waits += 1, 5), Ok(1));
        assert_eq!(waits, 0);

        let (d, _) = scripted(vec![ERROR_SHARING_VIOLATION, ERROR_SHARING_VIOLATION]);
        assert_eq!(delete_retrying_sharing(d, || waits += 1, 5), Ok(3));
        assert_eq!(waits, 2);

        waits = 0;
        let (d, calls) = scripted(vec![ERROR_SHARING_VIOLATION; 10]);
        assert_eq!(delete_retrying_sharing(d, || waits += 1, 5), Err((ERROR_SHARING_VIOLATION, 5)));
        assert_eq!((calls.get(), waits), (5, 4));

        waits = 0;
        let (d, calls) = scripted(vec![5, ERROR_SHARING_VIOLATION]);
        assert_eq!(delete_retrying_sharing(d, || waits += 1, 5), Err((5, 1)));
        assert_eq!((calls.get(), waits), (1, 0));
    }

    #[test]
    fn a_second_run_after_the_service_is_gone_still_deletes_the_profile() {
        // The measured defect: the first run deleted the service and left the profile. Nothing the step takes depends
        // on the service existing: the SID comes from the name, the path from ProfileList.
        let own = format!(r"%SystemRoot%\ServiceProfiles\{NAME}");
        let (d, calls) = scripted(vec![]);
        let sid = crate::service_sid(NAME).unwrap();
        let r = delete_service_profile(&sid, Ok(Some(own.clone())), r"C:\Windows", d, || {});
        assert_eq!(r, Ok(format!("deleted ({own})")));
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn the_profile_step_refuses_or_fails_loudly_and_never_reports_success_over_a_profile_left() {
        let own = format!(r"%SystemRoot%\ServiceProfiles\{NAME}");

        let (d, calls) = scripted(vec![]);
        assert_eq!(delete_service_profile(RECORDED_SID, Ok(None), r"C:\Windows", d, || {}), Ok(format!("none recorded for {RECORDED_SID}")));
        assert_eq!(calls.get(), 0);

        let (d, calls) = scripted(vec![]);
        let e = delete_service_profile(RECORDED_SID, Ok(Some(r"C:\Users\someone".into())), r"C:\Windows", d, || {}).unwrap_err();
        assert!(e.contains("nothing was deleted"), "{e}");
        assert_eq!(calls.get(), 0);

        let (d, calls) = scripted(vec![]);
        assert!(delete_service_profile(RECORDED_SID, Err("cannot read".into()), r"C:\Windows", d, || {}).is_err());
        assert_eq!(calls.get(), 0);

        let (d, _) = scripted(vec![ERROR_SHARING_VIOLATION; 100]);
        let e = delete_service_profile(RECORDED_SID, Ok(Some(own.clone())), r"C:\Windows", d, || {}).unwrap_err();
        assert!(e.contains(&own) && e.contains(RECORDED_SID) && e.contains("next boot"), "{e}");
        assert!(e.contains(&format!("after {PROFILE_DELETE_ATTEMPTS} attempts")), "{e}");

        let (d, _) = scripted(vec![ERROR_SHARING_VIOLATION]);
        assert_eq!(
            delete_service_profile(RECORDED_SID, Ok(Some(own.clone())), r"C:\Windows", d, || {}),
            Ok(format!("deleted ({own}) after 2 attempts"))
        );
    }

    #[test]
    fn a_given_client_is_a_user_account_by_type_and_never_a_group() {
        // The test's own user resolves as a user account, in whatever letter case its SID is written.
        let user = sid_to_string(&token_user_sid().unwrap());
        assert_eq!(given_client(&user).unwrap(), user);
        assert_eq!(given_client(&user.to_ascii_lowercase()).unwrap(), user);
        // The machine's (or domain's) own `-513` group shares the account prefix and must still refuse: on a workgroup
        // machine it is the local group None, in a domain it is Domain Users.
        let rid = user.rsplit_once('-').unwrap().0;
        let users_group = format!("{rid}-513");
        assert!(given_client(&users_group).unwrap_err().contains("not a user account"), "{users_group}");
        for group in ["S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-32-544"] {
            assert!(given_client(group).unwrap_err().contains("not a user account"), "{group}");
        }
        // A SID that resolves to nothing, and text that is no SID, refuse too.
        assert!(given_client("S-1-5-21-1-2-3-1001").unwrap_err().contains("does not resolve"));
        assert!(given_client("not a sid").is_err());
    }

    #[test]
    fn a_manifest_names_the_relay_and_its_backends() {
        let m = parse_manifest(&format!("{H}  relay.exe\n{H}  backends/google.conf\n{H}  backends\\files.conf\n")).unwrap();
        let entries: Vec<_> = m.into_iter().map(|(_, e)| e).collect();
        assert_eq!(entries, [Entry::Relay, Entry::Backend("google".into()), Entry::Backend("files".into())]);
        assert_eq!(Entry::Backend("google".into()).relative(), Path::new(r"backends\google.conf"));
    }

    #[test]
    fn a_manifest_may_name_the_handout_client_once_and_never_needs_it() {
        let m = parse_manifest(&format!("{H}  relay.exe\n{H}  handout.exe\n{H}  backends/g.conf\n")).unwrap();
        let entries: Vec<_> = m.into_iter().map(|(_, e)| e).collect();
        assert_eq!(entries, [Entry::Relay, Entry::Handout, Entry::Backend("g".into())]);
        assert_eq!(Entry::Handout.relative(), Path::new("handout.exe"));
        // Optional: a manifest without it parses, as every source made before the client did.
        assert!(parse_manifest(&format!("{H}  relay.exe\n{H}  backends/g.conf\n")).is_ok());
        // Named twice in any letter case, or under backends\, it is refused.
        assert!(parse_manifest(&format!("{H}  relay.exe\n{H}  handout.exe\n{H}  HANDOUT.EXE\n{H}  backends/g.conf\n")).is_err());
        assert!(parse_manifest(&format!("{H}  relay.exe\n{H}  backends/handout.exe\n{H}  backends/g.conf\n")).is_err());
    }

    #[test]
    fn add_places_the_handout_client_only_where_the_install_has_none() {
        let root = std::env::temp_dir().join(format!("land-handout-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let with = vec![(PathBuf::from(HANDOUT), b"client v2".to_vec()), (PathBuf::from(r"backends\g.conf"), b"x".to_vec())];
        let without = vec![(PathBuf::from(r"backends\g.conf"), b"x".to_vec())];
        // A source without the client places nothing.
        let none = land_handout_if_absent(&root, &without);
        let none_exists = exists(&root.join(HANDOUT));
        // An install without the client receives the source's bytes.
        let placed = land_handout_if_absent(&root, &with);
        let placed_bytes = fs::read(root.join(HANDOUT)).ok();
        // An install that holds one keeps it: add never replaces the client, as it never replaces the relay.
        fs::write(root.join(HANDOUT), b"client v1").unwrap();
        let kept = land_handout_if_absent(&root, &with);
        let kept_bytes = fs::read(root.join(HANDOUT)).ok();
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(none, Ok(None));
        assert!(!none_exists);
        assert_eq!(placed, Ok(Some(root.join(HANDOUT))));
        assert_eq!(placed_bytes.as_deref(), Some(&b"client v2"[..]));
        assert_eq!(kept, Ok(None));
        assert_eq!(kept_bytes.as_deref(), Some(&b"client v1"[..]));
    }

    #[test]
    fn a_package_holds_its_own_trio_and_nothing_else() {
        let ok = parse_package_manifest(
            &format!("{H}  backends/vt.conf\n{H}  backends/vt.json\n{H}  backends/vt/node.exe\n{H}  backends/vt/lib/a.js\n"),
            "vt",
        )
        .unwrap();
        assert_eq!(ok.len(), 4);
        // Each path outside the trio is refused, the ones that belong to no backend included.
        for bad in [
            format!("{H}  backends/vt.conf\n{H}  relay.exe\n"),
            format!("{H}  backends/vt.conf\n{H}  handout.exe\n"),
            format!("{H}  backends/vt.conf\n{H}  backends/other.conf\n"),
            format!("{H}  backends/vt.conf\n{H}  backends/other/x.dll\n"),
            format!("{H}  backends/vt.conf\n{H}  backends/other.json\n"),
            format!("{H}  backends/vt.conf\n{H}  broker.exe\n"),
            format!("{H}  backends/vt.conf\n{H}  x.txt\n"),
            format!("{H}  backends/vt/node.exe\n"),
            format!("{H}  backends/vt.json\n"),
            format!("{H}  backends/vt.conf\n{H}  backends/VT/node.exe\n"),
            format!("{H}  backends/vt.conf\n{H}  backends/vt.conf\n"),
        ] {
            assert!(parse_package_manifest(&bad, "vt").is_err(), "{bad}");
        }
        assert!(parse_package_manifest(&format!("{H}  backends/vt.conf\n"), "../vt").is_err());
        // A source manifest is no package: it names the relay.
        assert!(parse_package_manifest(&format!("{H}  relay.exe\n{H}  backends/vt.conf\n"), "vt").is_err());
    }

    #[test]
    fn a_package_naming_a_held_secret_is_refused() {
        let taken = vec![("GW_A_CLIENT_SECRET".to_string(), "gw-a".to_string()), ("VT_KEY".to_string(), "vt".to_string())];
        assert!(shared_stores(&["NEXUS_KEY".to_string()], &taken).is_ok());
        assert!(shared_stores(&[], &taken).is_ok());
        let e = shared_stores(&["NEXUS_KEY".to_string(), "vt_key".to_string()], &taken).unwrap_err();
        assert!(e.contains("VT_KEY (held by vt)"), "{e}");
        assert!(!e.contains("NEXUS_KEY"), "{e}");
    }

    #[test]
    fn a_stored_secret_no_conf_names_is_still_taken() {
        let dir = std::env::temp_dir().join(format!("ibb-taken-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let (root, state) = (dir.join("install"), dir.join("state"));
        fs::create_dir_all(root.join("backends")).unwrap();
        fs::create_dir_all(state.join("secrets").join("incoming")).unwrap();
        fs::write(state.join("secrets").join("OLD_KEY.dpapi"), b"x").unwrap();
        fs::write(state.join("secrets").join("incoming").join("WAIT_KEY"), b"x").unwrap();
        fs::create_dir(state.join("secrets").join("NOT_A_FILE.dpapi")).unwrap();
        let taken = taken_stores(&root, &state).unwrap();
        let names: Vec<&str> = taken.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.contains(&"OLD_KEY") && names.contains(&"WAIT_KEY"), "{names:?}");
        assert!(!names.contains(&"NOT_A_FILE"), "{names:?}");
        // A removed backend's secret refuses a package that names it, in any letter case.
        let e = shared_stores(&["old_key".to_string()], &taken).unwrap_err();
        assert!(e.contains("OLD_KEY (held by no serving backend"), "{e}");
        assert!(shared_stores(&["NEW_KEY".to_string()], &taken).is_ok());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_written_package_manifest_is_one_add_accepts() {
        let dir = std::env::temp_dir().join(format!("ibb-pkg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("backends").join("vt")).unwrap();
        fs::write(dir.join("backends").join("vt.conf"), b"c").unwrap();
        fs::write(dir.join("backends").join("vt").join("node.exe"), b"n").unwrap();
        let hash = write_package_manifest(&dir, "vt").unwrap();
        let text = read_pinned_manifest(&dir, &hash).unwrap();
        assert_eq!(parse_package_manifest(&text, "vt").unwrap().len(), 2);
        // A stray file of another backend makes the writer refuse, as add would.
        fs::write(dir.join("backends").join("other.conf"), b"o").unwrap();
        assert!(write_package_manifest(&dir, "vt").is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_manifest_carries_a_backends_program_tree() {
        let m = parse_manifest(&format!(
            "{H}  relay.exe\n{H}  backends/google.conf\n{H}  backends/google/python.exe\n{H}  backends/google/Lib/site-packages/x/__init__.py\n"
        ))
        .unwrap();
        let e = &m[3].1;
        assert_eq!(*e, Entry::BackendFile { backend: "google".into(), path: r"Lib\site-packages\x\__init__.py".into() });
        assert_eq!(e.relative(), Path::new(r"backends\google\Lib\site-packages\x\__init__.py"));
        for ok in ["python.exe", "python313._pth", "a b.txt", "COMPAT.py", "con_x.py", "LPT10"] {
            assert!(is_plain_component(ok), "{ok}");
        }
        for bad in ["", ".", "..", "x.", "x ", "a:b", "a*b", "con", "CON.txt", "aux.py", "com3.dll", "lpt9", "\u{e9}.py"] {
            assert!(!is_plain_component(bad), "{bad}");
        }
    }

    #[test]
    fn a_manifest_refuses_anything_else() {
        for bad in [
            format!("{H}  backends/google.conf\n"),
            format!("{H}  relay.exe\n"),
            format!("{H}  relay.exe\n{H}  broker.exe\n{H}  backends/g.conf\n"),
            format!("{H}  relay.exe\n{H}  backends/../g.conf\n"),
            format!("{H}  relay.exe\n{H}  backends/G.conf\n"),
            format!("{H}  relay.exe\n{H}  backends/g.conf\n{H}  backends/g/../x.dll\n"),
            format!("{H}  relay.exe\n{H}  backends/g.conf\n{H}  backends/g/nul.txt\n"),
            format!("{H}  relay.exe\n{H}  backends/g.conf\n{H}  backends/g/Lib/COM1\n"),
            format!("{H}  relay.exe\n{H}  backends/g.conf\n{H}  backends/g/a:stream\n"),
            format!("{H}  relay.exe\n{H}  backends/g.conf\n{H}  backends/g/trailing.\n"),
            format!("{H}  relay.exe\n{H}  backends/g.conf\n{H}  backends/G/x.dll\n"),
            format!("{H}  relay.exe\n{H}  backends/g.conf\n{H}  backends/g/x.dll\n{H}  backends/g/X.DLL\n"),
            format!("{H}  relay.exe\n{H}  relay.exe\n{H}  backends/g.conf\n"),
            format!("{H} relay.exe\n{H}  backends/g.conf\n"),
            format!("abc  relay.exe\n{H}  backends/g.conf\n"),
            format!("{H}  relay.exe\n{H}  backends/g.conf\n{H}  backends/h.json\n"),
            format!("{H}  relay.exe\n{H}  backends/g.conf\n{H}  backends/g.json\n{H}  backends/G.JSON\n"),
        ] {
            assert!(parse_manifest(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_parameter_file_is_born_protected_where_an_ordinary_file_inherits() {
        // Unelevated, the owner the test may set is its own user, so the descriptors name that SID.
        let probe = std::env::temp_dir().join(format!("params-owner-{}", std::process::id()));
        fs::create_dir(&probe).unwrap();
        let user = tree::read_dir_security(&probe).unwrap().0;
        fs::remove_dir(&probe).unwrap();
        let dir_sddl = INSTALL_TREE_SDDL.replace("O:BA", &format!("O:{user}")).replace(";;;BA)", &format!(";;;{user})"));
        let file_sddl = rules::FILE_SDDL.replace("O:BA", &format!("O:{user}")).replace(";;;BA)", &format!(";;;{user})"));
        let root = std::env::temp_dir().join(format!("params-root-{}", std::process::id()));
        let backends = root.join("backends");
        tree::create_dir_with(&root, &dir_sddl).unwrap();
        tree::create_dir_with(&backends, &dir_sddl).unwrap();
        tree::create_file_with(&backends.join("g.json"), &file_sddl, b"{}").unwrap();
        write_new(&backends.join("g.conf"), b"program = x\n").unwrap();
        let folder = tree::read_security(&backends, true);
        let params = tree::read_security(&backends.join("g.json"), false);
        let conf = tree::read_security(&backends.join("g.conf"), false);
        fs::remove_dir_all(&root).unwrap();
        assert!(folder.unwrap().protected);
        assert!(params.unwrap().protected);
        assert!(!conf.unwrap().protected);
    }

    #[test]
    fn a_manifest_carries_a_backends_parameter_file_beside_its_conf() {
        let m = parse_manifest(&format!("{H}  relay.exe\n{H}  backends/g.conf\n{H}  backends/g.json\n")).unwrap();
        let params = Entry::BackendParams("g".into());
        assert_eq!(m[2].1, params);
        assert_eq!(params.relative(), Path::new(r"backends\g.json"));
        assert!(is_params(&params.relative()));
        assert!(!is_params(&Entry::Backend("g".into()).relative()));
        assert!(!is_params(Path::new(r"backends\g\x.json")));
    }

    #[test]
    fn the_descriptors_parse_and_the_install_tree_writes_only_for_administrators() {
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        for sddl in [INSTALL_TREE_SDDL.to_string(), INHERITING_SDDL.to_string(), state_tree_sddl("S-1-5-80-1-2-3-4-5")] {
            let w = wide(&sddl);
            let mut sd: *mut c_void = null_mut();
            let ok = unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) };
            assert_ne!(ok, 0, "{sddl}");
            unsafe { windows_sys::Win32::Foundation::LocalFree(sd) };
        }
    }

    #[test]
    fn an_inheriting_child_carries_its_parents_aces() {
        // Unelevated, the owner the test may set is its own user, so both descriptors name that SID.
        let probe = std::env::temp_dir().join(format!("install-owner-{}", std::process::id()));
        fs::create_dir(&probe).unwrap();
        let user = tree::read_dir_security(&probe).unwrap().0;
        fs::remove_dir(&probe).unwrap();
        let parent = std::env::temp_dir().join(format!("install-parent-{}", std::process::id()));
        // The creator holds full control on the parent, as Administrators do on the real trees.
        tree::create_dir_with(&parent, &format!("O:{user}D:P(A;OICI;FRFX;;;SY)(A;OICI;FA;;;{user})")).unwrap();
        let child = parent.join("child");
        let made = tree::create_dir_with(&child, &format!("O:{user}"));
        let read = made.and_then(|_| tree::read_dir_security(&child));
        fs::remove_dir_all(&parent).unwrap();
        let (owner, aces) = read.unwrap();
        assert_eq!(owner, user);
        let aces: Vec<_> = aces.unwrap().into_iter().map(|a| (a.allows, a.sid, a.mask)).collect();
        assert_eq!(aces, vec![(true, crate::acl::SYSTEM.to_string(), 0x1200a9), (true, user, 0x1f01ff)]);
    }

    #[test]
    fn the_install_tree_shape_passes_and_a_user_writer_does_not() {
        use crate::acl::{Ace, ADMINISTRATORS, SYSTEM};
        let a = |sid: &str, mask| Ace { allows: true, inherit_only: false, inherited: false, mask, sid: sid.into() };
        let tree = [a(SYSTEM, 0x1f01ff), a(ADMINISTRATORS, 0x1f01ff), a("S-1-5-32-545", 0x1200a9)];
        assert_eq!(judge_writers(ADMINISTRATORS, Some(&tree), FILE_CHANGING), Ok(()));
        // C:\'s grant to Authenticated Users: create folders, which is FILE_APPEND_DATA's bit on a directory.
        assert!(judge_writers(SYSTEM, Some(&[a("S-1-5-11", 0x4)]), FILE_CHANGING).is_err());
        // Interactive users with CCLCSWLOCRRC (query config and status, enumerate dependents, interrogate, user
        // control, read control) change nothing; the same plus SERVICE_STOP does.
        let svc = [a(SYSTEM, 0xf01ff), a(ADMINISTRATORS, 0xf01ff), a("S-1-5-4", 0x2018d)];
        assert_eq!(judge_writers(SYSTEM, Some(&svc), SERVICE_CHANGING), Ok(()));
        assert!(judge_writers(SYSTEM, Some(&[a("S-1-5-4", 0x2018d | SERVICE_STOP)]), SERVICE_CHANGING).is_err());
    }

    #[test]
    fn a_real_services_descriptor_is_read_and_judged() {
        // The print spooler is in every Windows install and readable unelevated; reading it exercises the same path
        // the install takes on its own service. Its verdict is printed, not asserted: it is a vendor's DACL.
        use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;
        let scm = open_scm(SC_MANAGER_CONNECT).unwrap();
        let name = wide("Spooler");
        let h = unsafe { OpenServiceW(scm.0, name.as_ptr(), READ_CONTROL) };
        assert!(!h.is_null(), "error {}", unsafe { GetLastError() });
        let verdict = verify_service_security(&Sc(h));
        println!("Spooler: {verdict:?}");
        assert!(verdict.is_ok() || verdict.unwrap_err().starts_with("the service is "));
    }

    #[test]
    fn a_copy_in_system32_is_trusted_and_one_in_temp_is_not() {
        let system = crate::known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_System).unwrap();
        assert_eq!(trusted_copy(&system.join("notepad.exe")), Ok(()));
        let dir = std::env::temp_dir().join(format!("install-copy-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let copy = dir.join("broker.exe");
        fs::write(&copy, b"MZ").unwrap();
        let verdict = trusted_copy(&copy);
        fs::remove_dir_all(&dir).unwrap();
        let e = verdict.unwrap_err();
        assert!(e.contains("owned by") || e.contains("grants"), "{e}");
    }

    #[test]
    fn a_copy_under_program_files_is_trusted_through_its_whole_chain() {
        // Its folder, `Program Files` and the volume root are all walked; the root grants every user the right to
        // create folders, which is not a right over what is under it.
        let pf = crate::known_folder(&FOLDERID_ProgramFiles).unwrap();
        assert_eq!(trusted_copy(&pf.join("Windows Defender").join("MpCmdRun.exe")), Ok(()));
    }

    #[test]
    fn an_ancestor_someone_else_can_rename_under_is_refused() {
        use crate::acl::{Ace, ADMINISTRATORS, SYSTEM, TRUSTED_INSTALLER};
        let a = |sid: &str, mask| Ace { allows: true, inherit_only: false, inherited: false, mask, sid: sid.into() };
        // A user's profile folder: owned by the user, who holds full control.
        let user = "S-1-5-21-1-2-3-1001";
        assert!(judge_writers(user, Some(&[a(SYSTEM, 0x1f01ff), a(user, 0x1f01ff)]), ANCESTOR_CHANGING).is_err());
        // Owned by an administrator but granting a user delete-child: anything under it can be renamed away.
        assert!(judge_writers(ADMINISTRATORS, Some(&[a(user, FILE_DELETE_CHILD)]), ANCESTOR_CHANGING).is_err());
        // The volume root's grant to Authenticated Users: create folders and read, nothing that renames.
        let root = [a(TRUSTED_INSTALLER, 0x1f01ff), a(SYSTEM, 0x1f01ff), a("S-1-5-11", 0x1200ad)];
        assert_eq!(judge_writers(TRUSTED_INSTALLER, Some(&root), ANCESTOR_CHANGING), Ok(()));
    }

    #[test]
    fn an_image_path_must_be_the_quoted_line_install_wrote() {
        let expected = r#""C:\Program Files\identity-boundary-broker\broker.exe""#;
        assert_eq!(judge_image_path(Some(expected), expected), Ok(()));
        let unquoted = r"C:\Program Files\identity-boundary-broker\broker.exe";
        assert!(judge_image_path(Some(unquoted), expected).unwrap_err().contains("not quoted"));
        assert!(judge_image_path(Some(r#""C:\other\broker.exe""#), expected).unwrap_err().contains("not "));
        assert!(judge_image_path(None, expected).unwrap_err().contains("no ImagePath"));
    }

    #[test]
    fn a_service_image_path_reads_from_the_registry_unexpanded() {
        // A service every Windows has, read the way the install reads its own: the value as stored, `%` intact.
        let p = hklm_string(r"SYSTEM\CurrentControlSet\Services\EventLog", "ImagePath").unwrap().unwrap();
        assert!(p.to_ascii_lowercase().contains("svchost.exe"), "{p}");
        assert!(p.contains('%'), "{p}");
        assert_eq!(hklm_string(r"SYSTEM\CurrentControlSet\Services\no-such-service-x", "ImagePath"), Ok(None));
    }

    #[test]
    fn only_a_real_volume_root_drops_delete() {
        let root = std::env::var("SystemDrive").unwrap() + "\\";
        assert!(is_volume_root(Path::new(&root)));
        assert_eq!(ancestor_forbidden(Path::new(&root)), FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER);
        // A folder, the bare drive, a verbatim spelling and a letter with no volume behind it all keep DELETE.
        let windows = crate::known_folder(&FOLDERID_Windows).unwrap();
        for p in [windows.to_str().unwrap(), &root[..2], &format!(r"\\?\{root}"), r"C:/"] {
            assert!(!is_volume_root(Path::new(p)), "{p}");
            assert_eq!(ancestor_forbidden(Path::new(p)), ANCESTOR_CHANGING, "{p}");
        }
        let unused = (b'D'..=b'Z')
            .map(|c| format!("{}:\\", c as char))
            .find(|d| !Path::new(d).exists())
            .expect("a free drive letter");
        assert!(!is_volume_root(Path::new(&unused)), "{unused}");
    }

    #[test]
    fn a_written_manifest_is_one_install_accepts() {
        let dir = std::env::temp_dir().join(format!("install-manifest-{}", std::process::id()));
        fs::create_dir_all(dir.join("backends")).unwrap();
        fs::write(dir.join(RELAY), b"relay").unwrap();
        fs::write(dir.join("backends").join("files.conf"), b"program = C:\\x\\y.exe\n").unwrap();
        fs::create_dir_all(dir.join("backends").join("files").join("bin")).unwrap();
        fs::write(dir.join("backends").join("files").join("bin").join("y.exe"), b"MZ").unwrap();
        let hash = write_manifest(&dir);
        let text = fs::read_to_string(dir.join(MANIFEST));
        fs::remove_dir_all(&dir).unwrap();
        let (hash, text) = (hash.unwrap(), text.unwrap());
        assert_eq!(hash, to_hex(&sha256(text.as_bytes()).unwrap()));
        assert!(text.lines().any(|l| l.ends_with(r"  backends\files\bin\y.exe")), "{text}");
        assert!(!text.lines().any(|l| l.ends_with("  handout.exe")), "{text}");
    }

    #[test]
    fn a_written_manifest_pins_the_handout_client_when_the_source_has_it() {
        let dir = std::env::temp_dir().join(format!("install-manifest-handout-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("backends")).unwrap();
        fs::write(dir.join(RELAY), b"relay").unwrap();
        fs::write(dir.join(HANDOUT), b"client").unwrap();
        fs::write(dir.join("backends").join("db.conf"), b"kind = handout\nsecret = DB_PASSWORD\nenv = PGPASSWORD\n").unwrap();
        let hash = write_manifest(&dir);
        let text = fs::read_to_string(dir.join(MANIFEST));
        let checked = hash.clone().and_then(|h| checked_source(&dir, &h, Path::new(r"C:\Program Files\x")));
        fs::remove_dir_all(&dir).unwrap();
        let text = text.unwrap();
        let client = format!("{}  handout.exe", to_hex(&sha256(b"client").unwrap()));
        assert!(text.lines().any(|l| l == client), "{text}");
        let files = checked.unwrap();
        assert!(files.iter().any(|(p, b)| p.as_path() == Path::new(HANDOUT) && b.as_slice() == b"client"));
    }

    #[test]
    fn a_staged_python_installs_only_when_it_starts_isolated() {
        let root = Path::new(r"C:\Program Files\identity-boundary-broker");
        let program = root.join(r"backends\g\python.exe");
        let check = |args: &str| {
            let dir = std::env::temp_dir().join(format!("install-isolated-{}-{}", std::process::id(), args.len()));
            fs::create_dir_all(dir.join("backends").join("g")).unwrap();
            fs::write(dir.join(RELAY), b"relay").unwrap();
            fs::write(dir.join("backends").join("g.conf"), format!("program = {}\n{args}", program.display())).unwrap();
            fs::write(dir.join("backends").join("g").join("python.exe"), b"MZ").unwrap();
            fs::write(dir.join("backends").join("g").join("python313._pth"), b"Lib\r\n").unwrap();
            let result = write_manifest(&dir).and_then(|hash| checked_source(&dir, &hash, root));
            fs::remove_dir_all(&dir).unwrap();
            result
        };
        assert!(check("arg = -I\narg = -m\narg = x\n").is_ok());
        assert!(check("arg = -m\narg = x\n").unwrap_err().contains("-I"));
    }

    #[test]
    fn a_virtual_environment_never_installs() {
        let root = Path::new(r"C:\Program Files\identity-boundary-broker");
        let dir = std::env::temp_dir().join(format!("install-venv-{}", std::process::id()));
        let tree = dir.join("backends").join("g");
        fs::create_dir_all(tree.join("Scripts")).unwrap();
        fs::write(dir.join(RELAY), b"relay").unwrap();
        let program = root.join(r"backends\g\Scripts\python.exe");
        fs::write(dir.join("backends").join("g.conf"), format!("program = {}\narg = -I\n", program.display())).unwrap();
        fs::write(tree.join("Scripts").join("python.exe"), b"MZ").unwrap();
        fs::write(tree.join("pyvenv.cfg"), b"home = C:\\x\r\n").unwrap();
        let result = write_manifest(&dir).and_then(|hash| checked_source(&dir, &hash, root));
        fs::remove_dir_all(&dir).unwrap();
        assert!(result.unwrap_err().contains("virtual environment"));
    }
}
