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
use std::fs::{self, File};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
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

use crate::acl::Ace;
use crate::tree::read_security;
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

/// The SID of the AppContainer `name`, derived from the name alone: nothing is created and no profile need exist.
pub fn derive_sid(name: &str) -> Result<ContainerSid, String> {
    let n = wide(name);
    let mut sid: PSID = null_mut();
    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(n.as_ptr(), &mut sid) };
    if hr != 0 {
        return Err(format!("AppContainer {name}: DeriveAppContainerSidFromAppContainerName 0x{hr:08X}"));
    }
    Ok(ContainerSid(sid))
}

/// `FILE_GENERIC_READ | FILE_GENERIC_EXECUTE`: the most a contained backend's own folder may grant its package.
pub const READ_EXECUTE: u32 = 0x0012_00A9;

/// Every SID an application package can carry starts here: `ALL APPLICATION PACKAGES`, `ALL RESTRICTED APPLICATION
/// PACKAGES`, each package's own SID and every capability.
const PACKAGE_AUTHORITY: &str = "S-1-15-";

/// The judgement on one object of the program tree. No ACE may name an application package, with one exception: an
/// allow ACE of read and execute at most, naming the package SID of the contained backend whose own folder holds the
/// object, on that folder itself or inherited from it. `own` is that SID and whether the object is the folder itself,
/// `None` anywhere else in the tree. `aces` is `None` for a null DACL, which grants every package everything.
pub fn judge_package_aces(aces: Option<&[Ace]>, own: Option<(&str, bool)>) -> Result<(), String> {
    let aces = aces.ok_or("has a null DACL, which grants every application package full control")?;
    for ace in aces.iter().filter(|a| a.sid.starts_with(PACKAGE_AUTHORITY)) {
        let exception = match own {
            Some((sid, is_folder)) => {
                ace.allows && ace.sid == sid && (is_folder || ace.inherited) && ace.mask & !READ_EXECUTE == 0
            }
            None => false,
        };
        if !exception {
            return Err(format!(
                "an {} ACE names the application package {} with the rights 0x{:08x}",
                if ace.allows { "allow" } else { "deny" },
                ace.sid,
                ace.mask
            ));
        }
    }
    Ok(())
}

/// The program tree's rule for application packages, checked when the service starts and again before every start of
/// a contained backend, because an ACE added after the install is the case it exists for.
pub struct TreeRule {
    root: PathBuf,
    /// Each contained backend's name and its package SID, derived from the name at the check.
    contained: Vec<(String, String)>,
}

impl TreeRule {
    /// The rule for the program tree `root` and the contained backends `names`.
    pub fn new(root: &Path, names: &[&str]) -> Result<TreeRule, String> {
        let mut contained = Vec::new();
        for name in names {
            contained.push((name.to_string(), derive_sid(&profile_name(name)?)?.to_string_form()?));
        }
        Ok(TreeRule { root: root.to_path_buf(), contained })
    }

    /// Judges every folder and file of the tree, the root included, through handles that do not follow a reparse
    /// point. A link anywhere in the tree refuses, as does any object that cannot be read.
    pub fn verify(&self) -> Result<(), String> {
        self.walk(&self.root)
    }

    fn walk(&self, dir: &Path) -> Result<(), String> {
        self.judge(dir, true)?;
        let entries = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
            let kind = entry.file_type().map_err(|e| format!("{}: {e}", entry.path().display()))?;
            if kind.is_dir() {
                self.walk(&entry.path())?;
            } else {
                self.judge(&entry.path(), false)?;
            }
        }
        Ok(())
    }

    fn judge(&self, path: &Path, directory: bool) -> Result<(), String> {
        let security = read_security(path, directory)?;
        judge_package_aces(security.aces.as_deref(), self.own(path)).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// The package SID of the contained backend whose own folder `backends\<backend>\` holds `path`, and whether `path`
    /// is that folder itself.
    fn own(&self, path: &Path) -> Option<(&str, bool)> {
        let parts: Vec<_> = path.strip_prefix(&self.root).ok()?.components().collect();
        if parts.len() < 2 || !parts[0].as_os_str().eq_ignore_ascii_case("backends") {
            return None;
        }
        let folder = parts[1].as_os_str();
        self.contained
            .iter()
            .find(|(name, _)| folder.eq_ignore_ascii_case(name.as_str()))
            .map(|(_, sid)| (sid.as_str(), parts.len() == 2))
    }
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

    const OWN: &str = "S-1-15-2-11-22-33-44-55-66-77";
    const OTHER: &str = "S-1-15-2-99-88-77-66-55-44-33";

    fn ace(allows: bool, inherited: bool, mask: u32, sid: &str) -> Ace {
        Ace { allows, inherit_only: false, inherited, mask, sid: sid.into() }
    }

    #[test]
    fn only_the_own_package_reading_its_own_folder_passes() {
        let base = [ace(true, false, 0x1F01FF, "S-1-5-18"), ace(true, false, 0x1200A9, "S-1-5-32-545")];
        // Control: the own SID, read and execute, on the own folder and inherited inside it.
        let mut on_folder = base.to_vec();
        on_folder.push(ace(true, false, READ_EXECUTE, OWN));
        assert_eq!(judge_package_aces(Some(&on_folder), Some((OWN, true))), Ok(()));
        let inside = [ace(true, true, READ_EXECUTE, OWN)];
        assert_eq!(judge_package_aces(Some(&inside), Some((OWN, false))), Ok(()));
        // ALL APPLICATION PACKAGES and ALL RESTRICTED APPLICATION PACKAGES refuse, in the own folder too.
        for sid in ["S-1-15-2-1", "S-1-15-2-2"] {
            assert!(judge_package_aces(Some(&[ace(true, true, 0x1200A9, sid)]), None).is_err());
            assert!(judge_package_aces(Some(&[ace(true, false, 0x1200A9, sid)]), Some((OWN, true))).is_err());
        }
        // The own SID outside its folder: on its `.conf`, the tree's root, another folder.
        assert!(judge_package_aces(Some(&[ace(true, false, READ_EXECUTE, OWN)]), None).is_err());
        // Another backend's SID on this backend's folder.
        assert!(judge_package_aces(Some(&[ace(true, false, READ_EXECUTE, OTHER)]), Some((OWN, true))).is_err());
        // The own SID with any write bit, or with an unmapped generic right.
        for extra in [0x2, 0x4, 0x10000, 0x40000, 0x80000, 0x4000_0000, 0x1000_0000] {
            assert!(judge_package_aces(Some(&[ace(true, false, READ_EXECUTE | extra, OWN)]), Some((OWN, true))).is_err());
        }
        // An explicit grant set on an object inside the folder is not one inherited from it.
        assert!(judge_package_aces(Some(&[ace(true, false, READ_EXECUTE, OWN)]), Some((OWN, false))).is_err());
        // A deny naming a package, a capability SID, and a null DACL.
        assert!(judge_package_aces(Some(&[ace(false, false, 0x2, OWN)]), Some((OWN, true))).is_err());
        assert!(judge_package_aces(Some(&[ace(true, false, 0x1200A9, "S-1-15-3-1")]), None).is_err());
        assert!(judge_package_aces(None, Some((OWN, true))).is_err());
    }

    #[test]
    fn the_rule_places_each_object() {
        let root = Path::new(r"C:\x");
        let rule = TreeRule { root: root.into(), contained: vec![("tool".into(), OWN.into())] };
        assert_eq!(rule.own(&root.join(r"backends\tool")), Some((OWN, true)));
        assert_eq!(rule.own(&root.join(r"backends\Tool\lib\a.js")), Some((OWN, false)));
        assert_eq!(rule.own(&root.join(r"backends\tool.conf")), None);
        assert_eq!(rule.own(&root.join(r"backends\tool.json")), None);
        assert_eq!(rule.own(&root.join(r"backends\other\x")), None);
        assert_eq!(rule.own(&root.join("backends")), None);
        assert_eq!(rule.own(&root.join("relay.exe")), None);
        assert_eq!(rule.own(root), None);
    }

    /// A scratch program tree as the install makes it, with the unelevated user as owner: a protected root, `backends\`
    /// inheriting, and `backends\tool\` born with its own package's read and execute, as `install::program_dir_sddl`
    /// writes it, holding a file and a folder.
    fn scratch_tree(tag: &str, mask: u32) -> (PathBuf, String, String) {
        let root = std::env::temp_dir().join(format!("ibb-tree-rule-{tag}-{}", std::process::id()));
        let probe = std::env::temp_dir().join(format!("ibb-tree-owner-{tag}-{}", std::process::id()));
        fs::create_dir(&probe).unwrap();
        let user = read_security(&probe, true).unwrap().owner;
        fs::remove_dir(&probe).unwrap();
        let root_sddl = format!("O:{user}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{user})");
        crate::tree::create_dir_with(&root, &root_sddl).unwrap();
        crate::tree::create_dir_with(&root.join("backends"), &format!("O:{user}")).unwrap();
        let own = derive_sid(&profile_name("tool").unwrap()).unwrap().to_string_form().unwrap();
        let tool = root.join(r"backends\tool");
        let dacl = crate::install::granting_dacl(&root_sddl, &own).replace(&format!("0x{READ_EXECUTE:x}"), &format!("0x{mask:x}"));
        crate::tree::create_dir_with(&tool, &format!("O:{user}{dacl}")).unwrap();
        // The folder keeps what its parent passes down: the user still writes inside it.
        fs::write(tool.join("a.js"), "a").unwrap();
        fs::create_dir(tool.join("lib")).unwrap();
        fs::write(tool.join(r"lib\b.js"), "b").unwrap();
        fs::write(root.join(r"backends\tool.conf"), "c").unwrap();
        (root, user, own)
    }

    #[test]
    fn the_rule_judges_a_real_tree() {
        // Control (arm 5): the own package reads its own folder, inherited by everything inside.
        let (root, user, own) = scratch_tree("control", READ_EXECUTE);
        let rule = TreeRule::new(&root, &["tool"]).unwrap();
        assert_eq!(rule.verify(), Ok(()));
        let inside = read_security(&root.join(r"backends\tool\lib\b.js"), false).unwrap().aces.unwrap();
        assert!(inside.iter().any(|a| a.sid == own && a.inherited), "{inside:?}");
        // Arm 1: ALL APPLICATION PACKAGES on `backends\`.
        crate::tree::create_dir_with(&root.join(r"backends\aap"), &format!("O:{user}D:(A;OICI;0x1200a9;;;AC)(A;OICIID;FA;;;SY)(A;OICIID;FA;;;{user})")).unwrap();
        let e = rule.verify().unwrap_err();
        assert!(e.contains("S-1-15-2-1"), "{e}");
        fs::remove_dir(root.join(r"backends\aap")).unwrap();
        // Arm 2: the own package on its `.json`, beside the folder.
        let json = root.join(r"backends\tool.json");
        crate::tree::create_file_with(&json, &format!("O:{user}D:(A;;0x1200a9;;;{own})(A;ID;FA;;;SY)(A;ID;FA;;;{user})"), b"{}").unwrap();
        let e = rule.verify().unwrap_err();
        assert!(e.contains("tool.json") && e.contains(&own), "{e}");
        fs::remove_file(&json).unwrap();
        // Arm 3: another contained backend's package on this backend's folder.
        let two = TreeRule::new(&root, &["tool", "other"]).unwrap();
        let other = two.contained[1].1.clone();
        crate::tree::create_dir_with(&root.join(r"backends\tool\x"), &format!("O:{user}D:(A;OICI;0x1200a9;;;{other})(A;OICIID;FA;;;SY)(A;OICIID;FA;;;{user})")).unwrap();
        assert!(two.verify().unwrap_err().contains(&other));
        fs::remove_dir(root.join(r"backends\tool\x")).unwrap();
        assert_eq!(rule.verify(), Ok(()));
        fs::remove_dir_all(&root).unwrap();
        // Arm 4: the own package on its own folder with a write bit.
        let (root, _, _) = scratch_tree("write", 0x1201bf);
        let e = TreeRule::new(&root, &["tool"]).unwrap().verify().unwrap_err();
        assert!(e.contains("0x001201bf"), "{e}");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_derived_sid_is_the_profile_sid() {
        let name = "ibb-contain-test-derive";
        let created = ensure_profile(name).unwrap().to_string_form().unwrap();
        delete_profile(name).unwrap();
        assert_eq!(derive_sid(name).unwrap().to_string_form().unwrap(), created);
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
