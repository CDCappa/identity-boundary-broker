//! The files and the verbs of the write window (the `arm` module holds its rules): reading and writing an arm file,
//! the service's ledger and status files, and
//!
//! - `broker service grant-control` (elevated): creates `arm\` and `status\` in the state tree, born with their
//!   descriptors, and gives the client user the right to send the service its user-defined controls;
//!   `broker service revoke-control` takes that right back;
//! - `broker arm --backend <name> --minutes <n>` (elevated, from the install tree): writes a new arm file and sends 128;
//! - `broker disarm` (not elevated): sends 129, which ends every open window;
//! - `broker status --backend <name>` (not elevated): prints the backend's status file.

use std::collections::HashSet;
use std::ffi::c_void;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{GetLastError, LocalFree, ERROR_INSUFFICIENT_BUFFER};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
use windows_sys::Win32::Security::{GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION};
use windows_sys::Win32::Storage::FileSystem::{READ_CONTROL, WRITE_DAC};
use windows_sys::Win32::System::Services::{
    ControlService, QueryServiceObjectSecurity, SetServiceObjectSecurity, SC_MANAGER_CONNECT, SERVICE_STATUS,
};

use crate::acl::{read_acl, Ace, ADMINISTRATORS, SYSTEM};
use crate::arm::{
    self, arm_dir_sddl, judge_arm_dir, judge_status_dir, service_dacl_sddl, until_for, ArmFile, ARM_DIR,
    CONTROL_ARM, CONTROL_DISARM, LEDGER, STATUS_DIR, USER_DEFINED_CONTROL,
};
use crate::clock::{iso, now};
use crate::install::{open_scm, open_service, require_elevated_trusted_copy, roots, verify_install_tree, verify_service_security, Sc};
use crate::{config, is_valid_backend, service_sid, tree, wide, NAME};

/// How long `broker arm` waits for the service to write the window it asked for into the status file.
const CONFIRM_TIMEOUT: Duration = Duration::from_secs(10);

pub fn arm_dir(state: &Path) -> PathBuf {
    state.join(ARM_DIR)
}

pub fn status_dir(state: &Path) -> PathBuf {
    state.join(STATUS_DIR)
}

pub fn ledger_path(state: &Path) -> PathBuf {
    state.join(LEDGER)
}

/// `arm\` as found, judged: `Ok(false)` when it does not exist.
pub fn verify_arm_dir(dir: &Path, service: &str) -> Result<bool, String> {
    if fs::symlink_metadata(dir).is_err() {
        return Ok(false);
    }
    let s = tree::read_security(dir, true)?;
    judge_arm_dir(&s.owner, s.aces.as_deref(), s.protected, service).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(true)
}

/// `status\` as found, judged: `Ok(false)` when it does not exist.
pub fn verify_status_dir(dir: &Path, service: &str, client: &str) -> Result<bool, String> {
    if fs::symlink_metadata(dir).is_err() {
        return Ok(false);
    }
    let s = tree::read_security(dir, true)?;
    judge_status_dir(&s.owner, s.aces.as_deref(), s.protected, service, client)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(true)
}

/// `status\` judged, and created born with its descriptor when absent. The one creation shared by
/// `grant-control` and by `backend enable` of a conf that declares a generated key, elevated in both.
pub fn ensure_status_dir(state: &Path, service: &str, client: &str) -> Result<PathBuf, String> {
    let statuses = status_dir(state);
    if !verify_status_dir(&statuses, service, client)? {
        tree::create_dir_with(&statuses, &arm::status_dir_sddl(service, client))?;
        if !verify_status_dir(&statuses, service, client)? {
            return Err(format!("{} was created and does not read back", statuses.display()));
        }
        println!("created: {}", statuses.display());
    }
    Ok(statuses)
}

/// The arm file of `backend`, `None` when there is none. A file not owned by SYSTEM or Administrators, a link, or
/// one that does not parse is an error, which the service reads as no new arm.
pub fn read_arm_file(dir: &Path, backend: &str) -> Result<Option<ArmFile>, String> {
    let path = dir.join(backend);
    if fs::symlink_metadata(&path).is_err() {
        return Ok(None);
    }
    let (owner, _) = tree::read_file_security(&path)?;
    if owner != ADMINISTRATORS && owner != SYSTEM {
        return Err(format!("{}: owned by {owner}, not by Administrators or SYSTEM", path.display()));
    }
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    ArmFile::parse(&text).map(Some).map_err(|e| format!("{}: {e}", path.display()))
}

/// The ledger's nonces; an absent ledger is empty.
pub fn read_ledger(path: &Path) -> Result<HashSet<String>, String> {
    match fs::read_to_string(path) {
        Ok(text) => arm::parse_ledger(&text).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HashSet::new()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Appends nonces to the ledger and flushes them to disk before returning.
pub fn append_ledger(path: &Path, nonces: &[String]) -> Result<(), String> {
    if nonces.is_empty() {
        return Ok(());
    }
    let text: String = nonces.iter().map(|n| format!("{n}\n")).collect();
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut f| f.write_all(text.as_bytes()).and_then(|_| f.sync_all()))
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Replaces `<dir>\<backend>.json` whole: written beside it, then renamed over it, so a reader never sees half a file.
pub fn write_status(dir: &Path, backend: &str, json: &str) -> Result<(), String> {
    let path = dir.join(format!("{backend}.json"));
    let tmp = dir.join(format!("{backend}.json.new"));
    fs::write(&tmp, format!("{json}\n"))
        .and_then(|_| fs::rename(&tmp, &path))
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// 16 bytes from the system's preferred random generator, as 32 lowercase hexadecimal digits.
pub fn new_nonce() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    let status = unsafe { BCryptGenRandom(null_mut(), bytes.as_mut_ptr(), bytes.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    if status != 0 {
        return Err(format!("BCryptGenRandom failed (0x{status:08x})"));
    }
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Sends one user-defined control to the service, with a handle that holds only the right to send it.
fn send_control(code: u32) -> Result<(), String> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let service = open_service(&scm, USER_DEFINED_CONTROL)?.ok_or(format!("the service {NAME} does not exist"))?;
    let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    if unsafe { ControlService(service.0, code, &mut status) } == 0 {
        return Err(format!("the service refused control {code} (error {})", unsafe { GetLastError() }));
    }
    Ok(())
}

/// `broker arm --backend <b> --minutes <n>`: elevated, from a copy only administrators can change (the install tree's
/// own `broker.exe`, which the button launches with fixed arguments). Refuses a backend without `armed-env` and a
/// window above the ceiling; writes a new arm file with a new nonce, sends 128, and waits for the service to write the
/// window into the status file.
pub fn arm_backend(backend: &str, minutes: &str) -> Result<(), String> {
    require_elevated_trusted_copy()?;
    if !is_valid_backend(backend) {
        return Err(format!("`{backend}` is not a backend name"));
    }
    let minutes: u64 = minutes.parse().map_err(|_| format!("`{minutes}` is not a whole number of minutes"))?;
    let (root, state) = roots()?;
    verify_install_tree(&root)?;
    let (broker, backends, _, _) = config::load(&root)?;
    let cfg = backends
        .iter()
        .find(|(name, _)| name == backend)
        .map(|(_, c)| c)
        .ok_or(format!("{backend} is not a serving backend of this install"))?;
    if cfg.armed_env.is_none() {
        return Err(format!("{backend} has no armed-env, so it cannot be armed"));
    }
    write_arm(&state, backend, minutes, broker.arm_ceiling_minutes)?;
    println!("armed: {backend} writes for {minutes} minutes; a live session, if any, was ended");
    Ok(())
}

/// The arm file name of a `handout` conf, `handout-<name>`: a name no backend can take (`is_valid_backend`).
pub fn handout_target(name: &str) -> String {
    format!("{}{name}", crate::HANDOUT_ARM_PREFIX)
}

/// `broker arm --handout <name> --minutes <n>`: elevated, from the install tree's copy, as `arm --backend`. Refuses a
/// conf without `armed = yes` and a window above that conf's own ceiling; writes `arm\handout-<name>` with a new nonce,
/// sends 128, and waits for the service to show the window. It opens this target only: a backend's write window and
/// another hand-out stay as they were.
pub fn arm_handout(name: &str, minutes: &str) -> Result<(), String> {
    require_elevated_trusted_copy()?;
    if !is_valid_backend(name) {
        return Err(format!("`{name}` is not a hand-out name"));
    }
    let minutes: u64 = minutes.parse().map_err(|_| format!("`{minutes}` is not a whole number of minutes"))?;
    let (root, state) = roots()?;
    verify_install_tree(&root)?;
    let (_, _, _, handouts) = config::load(&root)?;
    let cfg = handouts
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, c)| c)
        .ok_or(format!("{name} is not a serving {} conf of this install", config::HANDOUT_KIND))?;
    let ceiling = cfg.arm_ceiling_minutes.ok_or(format!("{name} has no armed = yes, so it is never armed"))?;
    write_arm(&state, &handout_target(name), minutes, ceiling)?;
    println!("armed: {name} is handed out for {minutes} minutes");
    Ok(())
}

/// Writes a new arm file for `target` under `<state>\arm\`, sends 128, and waits until the service writes the window
/// into `<state>\status\<target>.json`.
fn write_arm(state: &Path, target: &str, minutes: u64, ceiling_minutes: u64) -> Result<(), String> {
    let service = service_sid(NAME)?;
    let dir = arm_dir(state);
    if !verify_arm_dir(&dir, &service)? {
        return Err(format!("{} does not exist; `broker service grant-control` creates it", dir.display()));
    }
    let until = until_for(now(), minutes, ceiling_minutes)?;
    let file = ArmFile { until, nonce: new_nonce()? };
    let backend = target;

    let path = dir.join(backend);
    let staged = dir.join(format!("{backend}.new"));
    if fs::symlink_metadata(&staged).is_ok() {
        fs::remove_file(&staged).map_err(|e| format!("{}: a stale copy could not be removed ({e})", staged.display()))?;
    }
    // Born with no DACL of its own, it takes the folder's inheritable grants: the service reads, nobody else does.
    tree::create_file_with(&staged, crate::install::INHERITING_SDDL, file.format().as_bytes())?;
    fs::rename(&staged, &path).map_err(|e| format!("{}: {e}", path.display()))?;
    if read_arm_file(&dir, backend)? != Some(file.clone()) {
        return Err(format!("{}: read back different from what was written", path.display()));
    }
    send_control(CONTROL_ARM)?;

    let want = format!(r#""mode":"write","until":"{}""#, iso(until));
    let status = status_dir(state).join(format!("{backend}.json"));
    let start = Instant::now();
    loop {
        if fs::read_to_string(&status).is_ok_and(|t| t.contains(&want)) {
            println!("window: {backend} until {}", iso(until));
            return Ok(());
        }
        if start.elapsed() > CONFIRM_TIMEOUT {
            return Err(format!(
                "the arm file was written and 128 sent, but {} did not show the window within {}s",
                status.display(),
                CONFIRM_TIMEOUT.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// `broker disarm`: not elevated. Ends every open write window.
pub fn disarm() -> Result<(), String> {
    send_control(CONTROL_DISARM)?;
    println!("disarm sent: every open write window ends, and a backend that was writing returns to read");
    Ok(())
}

/// `broker status --backend <b>` and `--handout <name>` (as `handout-<name>`): not elevated. Prints the status file the
/// service wrote.
pub fn print_status(backend: &str) -> Result<(), String> {
    let plain = backend.strip_prefix(crate::HANDOUT_ARM_PREFIX).unwrap_or(backend);
    if !is_valid_backend(plain) {
        return Err(format!("`{backend}` is not a backend name"));
    }
    let (_, state) = roots()?;
    let path = status_dir(&state).join(format!("{backend}.json"));
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    print!("{text}");
    Ok(())
}

/// The service's DACL as plain ACEs.
fn service_aces(service: &Sc) -> Result<Vec<Ace>, String> {
    unsafe {
        let mut needed = 0u32;
        QueryServiceObjectSecurity(service.0, DACL_SECURITY_INFORMATION, null_mut(), 0, &mut needed);
        let e = GetLastError();
        if e != ERROR_INSUFFICIENT_BUFFER {
            return Err(format!("cannot size the service's security descriptor (error {e})"));
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        let sd = buf.as_mut_ptr() as *mut c_void;
        if QueryServiceObjectSecurity(service.0, DACL_SECURITY_INFORMATION, sd, needed, &mut needed) == 0 {
            return Err(format!("cannot read the service's security descriptor (error {})", GetLastError()));
        }
        let (mut present, mut defaulted) = (0, 0);
        let mut dacl: *mut ACL = null_mut();
        if GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) == 0 {
            return Err(format!("cannot read the service's DACL (error {})", GetLastError()));
        }
        if present == 0 {
            return Err("the service has no DACL".into());
        }
        read_acl(dacl)?.ok_or("the service has a null DACL".into())
    }
}

/// Writes a DACL given as SDDL onto the service.
fn set_service_dacl(service: &Sc, sddl: &str) -> Result<(), String> {
    let text = wide(sddl);
    unsafe {
        let mut sd: *mut c_void = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) == 0 {
            return Err(format!("`{sddl}` is not a security descriptor (error {})", GetLastError()));
        }
        let ok = SetServiceObjectSecurity(service.0, DACL_SECURITY_INFORMATION, sd);
        let err = GetLastError();
        LocalFree(sd);
        if ok == 0 {
            return Err(format!("cannot write the service's DACL (error {err})"));
        }
    }
    Ok(())
}

/// The client's allowing ACEs on the service, as masks.
fn client_grants(aces: &[Ace], client: &str) -> Vec<u32> {
    aces.iter().filter(|a| a.allows && a.sid == client).map(|a| a.mask).collect()
}

/// `broker service grant-control` (`grant`) and `revoke-control`: elevated, from a copy only administrators can change.
/// Grant creates `arm\` and `status\` when absent (born with their descriptors) and judges them when present, then adds
/// the client's `SERVICE_USER_DEFINED_CONTROL` ACE; revoke removes it and leaves the folders. Either way the service's
/// DACL is read back: the client holds exactly that one right or none, and still nothing that changes the service.
pub fn service_control_right(grant: bool) -> Result<(), String> {
    require_elevated_trusted_copy()?;
    let (root, state) = roots()?;
    verify_install_tree(&root)?;
    let broker = config::parse_broker(
        &fs::read_to_string(root.join("broker.conf")).map_err(|e| format!("{}: {e}", root.join("broker.conf").display()))?,
    )?;
    let client = broker.client_sid;
    let service_id = service_sid(NAME)?;

    if grant {
        let arms = arm_dir(&state);
        if !verify_arm_dir(&arms, &service_id)? {
            tree::create_dir_with(&arms, &arm_dir_sddl(&service_id))?;
            verify_arm_dir(&arms, &service_id)?;
            println!("created: {}", arms.display());
        }
        ensure_status_dir(&state, &service_id, &client)?;
    }

    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let service = open_service(&scm, READ_CONTROL | WRITE_DAC)?
        .ok_or(format!("the service {NAME} does not exist"))?;
    let before = service_aces(&service)?;
    set_service_dacl(&service, &service_dacl_sddl(&before, &client, grant)?)?;
    let after = service_aces(&service)?;
    verify_service_security(&service)?;
    let expected: Vec<u32> = if grant { vec![USER_DEFINED_CONTROL] } else { Vec::new() };
    let found = client_grants(&after, &client);
    if found != expected {
        return Err(format!("the service's DACL reads back with the client granted {found:x?}, not {expected:x?}"));
    }
    if after.len() != before.len() - client_grants(&before, &client).len() + expected.len() {
        return Err("the service's DACL reads back with other ACEs changed".into());
    }
    println!(
        "{}: {client} {} send the service its user-defined controls",
        if grant { "granted" } else { "revoked" },
        if grant { "may" } else { "may no longer" }
    );
    Ok(())
}
