//! Starting a backend inside its own less-privileged AppContainer (LPAC).
//!
//! The stable `std::process::Command` takes no process attribute list, so this module calls `CreateProcessW` with
//! three attributes:
//! - the security capabilities: the container's SID with `internetClient` and `registryRead`. LPAC without
//!   `registryRead` dies in `WSAStartup` (error 10107), and without `internetClient` it reaches no host;
//! - the LPAC policy, under which the token ignores grants to `ALL APPLICATION PACKAGES`;
//! - a handle list naming only the child's three stream ends, so no other inheritable handle of the service reaches
//!   the backend.
//!
//! The environment block is exactly the one the caller gives. `CreateProcessW` refuses an AppContainer child whose
//! block lacks `LOCALAPPDATA` (error 203), and Windows then adds `TEMP` and `TMP` inside the container's own folder.

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, SetHandleInformation, ERROR_ALREADY_EXISTS, HANDLE, HANDLE_FLAG_INHERIT, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    DeriveCapabilitySidsFromName, FreeSid, PSID, SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess, InitializeProcThreadAttributeList,
    UpdateProcThreadAttribute, WaitForSingleObject, CREATE_NO_WINDOW, INFINITE, CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

use crate::wide;

/// The well-known SID of the `internetClient` capability.
const INTERNET_CLIENT: &str = "S-1-15-3-1";
/// The capability that lets an LPAC process start Winsock, by name.
const REGISTRY_READ: &str = "registryRead";
/// `SE_GROUP_ENABLED`: a capability counts only when enabled.
const SE_GROUP_ENABLED: u32 = 0x4;
/// `PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT`: the value of the LPAC policy attribute.
const LPAC_OPT_OUT: u32 = 0x1;

/// An AppContainer's SID, freed with `FreeSid` as both the create and the derive calls require.
pub struct ContainerSid(PSID);

impl ContainerSid {
    /// The SID in its string form, for logs and for grants on the backend's own folders.
    pub fn to_string_form(&self) -> Result<String, String> {
        let s = unsafe { crate::sid_ptr_to_string(self.0) };
        if s.starts_with("S-1-15-2-") { Ok(s) } else { Err(format!("an AppContainer SID read as `{s}`")) }
    }
}

impl Drop for ContainerSid {
    fn drop(&mut self) {
        unsafe { FreeSid(self.0) };
    }
}

// The SID is written once by the create or derive call and only read afterwards, until the single free in `drop`, so
// sessions on several threads may share it.
unsafe impl Send for ContainerSid {}
unsafe impl Sync for ContainerSid {}

/// The longest AppContainer name Windows takes.
const MAX_PROFILE_NAME: usize = 64;

/// The AppContainer profile name of a backend: a fixed prefix and the backend's name, which is lowercase ASCII.
pub fn profile_name(backend: &str) -> Result<String, String> {
    let name = format!("ibb.{backend}");
    if name.len() > MAX_PROFILE_NAME {
        return Err(format!("backend {backend}: a contained backend's name has at most {} characters", MAX_PROFILE_NAME - 4));
    }
    Ok(name)
}

/// Creates the AppContainer profile `name` for the calling account, or finds it if it exists, and returns its SID.
/// The profile lives under the caller's own profile: for the broker's virtual account, under its `ServiceProfiles`
/// folder, never inside a user's profile.
pub fn ensure_profile(name: &str) -> Result<ContainerSid, String> {
    let n = wide(name);
    let mut sid: PSID = null_mut();
    let hr = unsafe { CreateAppContainerProfile(n.as_ptr(), n.as_ptr(), n.as_ptr(), null(), 0, &mut sid) };
    if hr == 0 {
        return Ok(ContainerSid(sid));
    }
    if hr != hresult_from_win32(ERROR_ALREADY_EXISTS) {
        return Err(format!("AppContainer profile {name}: CreateAppContainerProfile 0x{hr:08X}"));
    }
    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(n.as_ptr(), &mut sid) };
    if hr != 0 {
        return Err(format!("AppContainer profile {name}: DeriveAppContainerSidFromAppContainerName 0x{hr:08X}"));
    }
    Ok(ContainerSid(sid))
}

/// Deletes the AppContainer profile `name` of the calling account. A profile that does not exist is not an error.
pub fn delete_profile(name: &str) -> Result<(), String> {
    let n = wide(name);
    let hr = unsafe { DeleteAppContainerProfile(n.as_ptr()) };
    if hr == 0 || hr == hresult_from_win32(2) {
        return Ok(());
    }
    Err(format!("AppContainer profile {name}: DeleteAppContainerProfile 0x{hr:08X}"))
}

/// A backend started inside its container: its process, its pid, and the service's ends of its three streams.
pub struct Contained {
    pub process: OwnedHandle,
    pub pid: u32,
    pub stdin: File,
    pub stdout: File,
    pub stderr: File,
}

/// Starts `program` with `args` inside the LPAC container `container`, with exactly the environment `env`, in `cwd`.
/// `program` is an absolute path and is never searched for.
pub fn spawn(
    container: &ContainerSid,
    program: &Path,
    args: &[String],
    env: &[(String, String)],
    cwd: &Path,
) -> io::Result<Contained> {
    if !program.is_absolute() {
        return Err(io::Error::other(format!("{}: a contained program is named by an absolute path", program.display())));
    }
    let caps = Capabilities::new()?;
    let mut attrs = caps.as_attributes();
    let security = SECURITY_CAPABILITIES {
        AppContainerSid: container.0,
        Capabilities: attrs.as_mut_ptr(),
        CapabilityCount: attrs.len() as u32,
        Reserved: 0,
    };
    let lpac: u32 = LPAC_OPT_OUT;

    // Each pipe's child end is created inheritable and its service end is made non-inheritable at once; the handle
    // list then limits inheritance to the three child ends even while another thread holds inheritable handles.
    let (child_in, parent_in) = pipe()?;
    let (parent_out, child_out) = pipe()?;
    let (parent_err, child_err) = pipe()?;
    for h in [&parent_in, &parent_out, &parent_err] {
        if unsafe { SetHandleInformation(raw(h), HANDLE_FLAG_INHERIT, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let handles: [HANDLE; 3] = [raw(&child_in), raw(&child_out), raw(&child_err)];

    let list = AttributeList::new(3)?;
    list.update(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &security as *const _ as *const c_void, size_of_val(&security))?;
    list.update(PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY, &lpac as *const _ as *const c_void, size_of_val(&lpac))?;
    list.update(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles.as_ptr() as *const c_void, size_of_val(&handles))?;

    let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = handles[0];
    si.StartupInfo.hStdOutput = handles[1];
    si.StartupInfo.hStdError = handles[2];
    si.lpAttributeList = list.ptr();

    let application = os_wide(program.as_os_str());
    let mut command_line = wide(&command_line(program, args));
    let block = environment_block(env);
    let directory = os_wide(cwd.as_os_str());
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        CreateProcessW(
            application.as_ptr(),
            command_line.as_mut_ptr(),
            null(),
            null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
            block.as_ptr() as *const c_void,
            directory.as_ptr(),
            &si.StartupInfo,
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    unsafe { CloseHandle(pi.hThread) };
    // The child ends close here, in the service, when they drop: the child holds its own copies.
    drop((child_in, child_out, child_err));
    Ok(Contained {
        process: unsafe { OwnedHandle::from_raw_handle(pi.hProcess as _) },
        pid: pi.dwProcessId,
        stdin: File::from(parent_in),
        stdout: File::from(parent_out),
        stderr: File::from(parent_err),
    })
}

/// The capability SIDs a contained backend is started with, each freed the way its source requires.
struct Capabilities {
    internet: PSID,
    derived: Vec<PSID>,
}

impl Capabilities {
    fn new() -> io::Result<Self> {
        let mut internet: PSID = null_mut();
        let s = wide(INTERNET_CLIENT);
        if unsafe { ConvertStringSidToSidW(s.as_ptr(), &mut internet) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut caps = Capabilities { internet, derived: Vec::new() };
        let name = wide(REGISTRY_READ);
        let (mut groups, mut group_count, mut sids, mut sid_count) = (null_mut(), 0u32, null_mut(), 0u32);
        if unsafe { DeriveCapabilitySidsFromName(name.as_ptr(), &mut groups, &mut group_count, &mut sids, &mut sid_count) } == 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            // The group SIDs are not used; every SID and both arrays were allocated with LocalAlloc.
            for i in 0..group_count as usize {
                LocalFree(*groups.add(i));
            }
            LocalFree(groups as *mut c_void);
            for i in 0..sid_count as usize {
                caps.derived.push(*sids.add(i));
            }
            LocalFree(sids as *mut c_void);
        }
        Ok(caps)
    }

    fn as_attributes(&self) -> Vec<SID_AND_ATTRIBUTES> {
        std::iter::once(self.internet)
            .chain(self.derived.iter().copied())
            .map(|sid| SID_AND_ATTRIBUTES { Sid: sid, Attributes: SE_GROUP_ENABLED })
            .collect()
    }
}

impl Drop for Capabilities {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.internet);
            for sid in &self.derived {
                LocalFree(*sid);
            }
        }
    }
}

/// A process thread attribute list, deleted when it drops. The values it points to must outlive `CreateProcessW`.
struct AttributeList {
    buffer: Vec<usize>,
}

impl AttributeList {
    fn new(count: u32) -> io::Result<Self> {
        let mut size = 0usize;
        unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &mut size) };
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut list = AttributeList { buffer: vec![0usize; size.div_ceil(size_of::<usize>())] };
        if unsafe { InitializeProcThreadAttributeList(list.ptr(), count, 0, &mut size) } == 0 {
            return Err(io::Error::last_os_error());
        }
        list.buffer.shrink_to_fit();
        Ok(list)
    }

    fn ptr(&self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buffer.as_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST
    }

    fn update(&self, attribute: u32, value: *const c_void, size: usize) -> io::Result<()> {
        if unsafe { UpdateProcThreadAttribute(self.ptr(), 0, attribute as usize, value, size, null_mut(), null()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for AttributeList {
    fn drop(&mut self) {
        unsafe { DeleteProcThreadAttributeList(self.ptr()) };
    }
}

/// An anonymous pipe as (read end, write end), both inheritable; the caller makes its own end non-inheritable.
fn pipe() -> io::Result<(OwnedHandle, OwnedHandle)> {
    let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: null_mut(), bInheritHandle: 1 };
    let (mut read, mut write): (HANDLE, HANDLE) = (null_mut(), null_mut());
    if unsafe { CreatePipe(&mut read, &mut write, &sa, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { (OwnedHandle::from_raw_handle(read as _), OwnedHandle::from_raw_handle(write as _)) })
}

fn raw(h: &OwnedHandle) -> HANDLE {
    use std::os::windows::io::AsRawHandle;
    h.as_raw_handle() as HANDLE
}

fn os_wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn hresult_from_win32(code: u32) -> i32 {
    ((code & 0xFFFF) | 0x8007_0000) as i32
}

/// Waits for `process` to exit and returns its exit code.
pub fn wait_exit_code(process: &OwnedHandle) -> io::Result<u32> {
    if unsafe { WaitForSingleObject(raw(process), INFINITE) } != WAIT_OBJECT_0 {
        return Err(io::Error::last_os_error());
    }
    let mut code = 0u32;
    if unsafe { GetExitCodeProcess(raw(process), &mut code) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(code)
}

/// The command line `CreateProcessW` parses back into `program` and `args` by the `CommandLineToArgvW` rules.
pub fn command_line(program: &Path, args: &[String]) -> String {
    let mut line = quote(&program.to_string_lossy());
    for a in args {
        line.push(' ');
        line.push_str(&quote(a));
    }
    line
}

/// One argument quoted so `CommandLineToArgvW` returns it unchanged: backslashes count only before a quote.
fn quote(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\u{b}', '"']) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut slashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(slashes * 2 + 1));
                out.push('"');
                slashes = 0;
            }
            _ => {
                out.push_str(&"\\".repeat(slashes));
                out.push(c);
                slashes = 0;
            }
        }
    }
    out.push_str(&"\\".repeat(slashes * 2));
    out.push('"');
    out
}

/// A Unicode environment block holding exactly `env`, sorted by name without letter case as Windows expects.
fn environment_block(env: &[(String, String)]) -> Vec<u16> {
    let mut entries: Vec<&(String, String)> = env.iter().collect();
    entries.sort_by_key(|(k, _)| k.to_uppercase());
    let mut block = Vec::new();
    for (k, v) in entries {
        block.extend(format!("{k}={v}").encode_utf16());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn quoting_survives_the_argv_rules() {
        assert_eq!(quote("plain"), "plain");
        assert_eq!(quote(""), "\"\"");
        assert_eq!(quote("a b"), "\"a b\"");
        assert_eq!(quote(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(quote(r"C:\dir with space\"), r#""C:\dir with space\\""#);
        assert_eq!(quote(r"a\\b c"), r#""a\\b c""#);
    }

    #[test]
    fn a_profile_name_fits_the_windows_limit() {
        assert_eq!(profile_name("tool").unwrap(), "ibb.tool");
        assert_eq!(profile_name(&"a".repeat(60)).unwrap().len(), 64);
        assert!(profile_name(&"a".repeat(61)).is_err());
    }

    #[test]
    fn the_block_holds_exactly_the_entries_sorted() {
        let block = environment_block(&[("b".into(), "2".into()), ("A".into(), "1".into())]);
        assert_eq!(String::from_utf16(&block).unwrap(), "A=1\0b=2\0\0");
        assert_eq!(environment_block(&[]), [0, 0]);
    }

    fn system(name: &str) -> std::path::PathBuf {
        Path::new(&std::env::var("SystemRoot").unwrap()).join("System32").join(name)
    }

    fn base_env() -> Vec<(String, String)> {
        vec![
            ("LOCALAPPDATA".into(), std::env::var("LOCALAPPDATA").unwrap()),
            ("SystemRoot".into(), std::env::var("SystemRoot").unwrap()),
        ]
    }

    fn run(profile: &str, args: &[&str]) -> (u32, String) {
        let sid = ensure_profile(profile).unwrap();
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let mut c = spawn(&sid, &system("cmd.exe"), &args, &base_env(), &std::env::temp_dir()).unwrap();
        drop(c.stdin);
        let mut out = String::new();
        c.stdout.read_to_string(&mut out).unwrap();
        let code = wait_exit_code(&c.process).unwrap();
        delete_profile(profile).unwrap();
        (code, out)
    }

    #[test]
    fn a_contained_child_runs_and_speaks_through_its_streams() {
        let (code, out) = run("ibb-contain-test-echo", &["/d", "/c", "echo contained"]);
        assert_eq!(code, 0);
        assert_eq!(out.trim(), "contained");
    }

    #[test]
    fn a_contained_child_cannot_read_what_its_user_can() {
        // A file in the user's temp folder: the user reads it, a container named by no ACE does not.
        let file = std::env::temp_dir().join("ibb-contain-test-planted.txt");
        std::fs::write(&file, "planted").unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "planted");
        let (code, out) = run("ibb-contain-test-deny", &["/d", "/c", "type", &file.to_string_lossy()]);
        std::fs::remove_file(&file).unwrap();
        assert_ne!(code, 0);
        assert!(!out.contains("planted"));
    }
}
