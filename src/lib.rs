//! Names shared by the relay and the broker service. The service name is the one constant everything else derives
//! from: the virtual service account, the pipe namespace, the install tree and the state tree.

pub mod acl;
pub mod agent;
pub mod arm;
pub mod armctl;
pub mod b64;
pub mod client;
pub mod clock;
pub mod config;
pub mod contain;
pub mod digest;
pub mod framing;
pub mod genkeys;
pub mod handout;
pub mod hostkey;
pub mod install;
pub mod jsonrpc;
pub mod policy;
pub mod prepare;
pub mod redact;
pub mod rules;
pub mod seedkeys;
pub mod setup;
pub mod stage;
pub mod tree;

use std::ffi::c_void;
use std::path::PathBuf;
use std::ptr::{null, null_mut};

use windows_sys::core::{GUID, PWSTR};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, LocalFree, ERROR_INSUFFICIENT_BUFFER, HANDLE};
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::{
    CopySid, GetLengthSid, GetTokenInformation, IsValidSid, LookupAccountNameW, TokenUser, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_READ_EA, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA,
    READ_CONTROL, SYNCHRONIZE,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;

pub const NAME: &str = "identity-boundary-broker";

/// What a client may do with the broker's pipe, and all the relay asks for: read, write, read the owner. Never
/// `FILE_APPEND_DATA`, which on a pipe is `FILE_CREATE_PIPE_INSTANCE`.
pub const CLIENT_ACCESS: u32 = FILE_READ_DATA | FILE_WRITE_DATA | READ_CONTROL | SYNCHRONIZE;

/// What the broker's pipe grants a client: `CLIENT_ACCESS` plus `FILE_READ_ATTRIBUTES`, which `CreateFileW` adds to
/// every open it makes. A grant without it refuses every client, whatever the client asks for.
pub const CLIENT_GRANT: u32 = CLIENT_ACCESS | FILE_READ_ATTRIBUTES;

/// What an `ssh-agent` backend's pipe grants a client: `CLIENT_GRANT` plus the extended-attribute
/// and attribute-write rights. The system ssh client opens the agent with `GENERIC_READ | GENERIC_WRITE`, which on a
/// named pipe maps to these and WITHOUT `FILE_CREATE_PIPE_INSTANCE` (measured 2026-11-12: each right alone and each
/// pair refused the open, all three admitted it). Only this pipe grants them.
pub const AGENT_CLIENT_GRANT: u32 = CLIENT_GRANT | FILE_READ_EA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES;

/// The service's virtual account, `NT SERVICE\<NAME>`.
pub fn service_account() -> String {
    format!(r"NT SERVICE\{NAME}")
}

/// The SID of the service named `name`, derived from the name alone, so it is known whether or not the service exists
/// (a virtual account resolves only while its service is installed). Windows defines it as `S-1-5-80-` followed by the
/// SHA-1 of the uppercase UTF-16LE name, read as five little-endian 32-bit subauthorities; `sc.exe showsid` computes
/// the same for any name. Only ASCII names are accepted, so the uppercasing here and Windows' cannot differ.
pub fn service_sid(name: &str) -> Result<String, String> {
    if name.is_empty() || !name.is_ascii() {
        return Err(format!("a service SID is derived here only from a non-empty ASCII name, not {name:?}"));
    }
    let utf16: Vec<u8> = name.to_ascii_uppercase().encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let h = digest::sha1(&utf16)?;
    let parts: Vec<String> =
        h.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]).to_string()).collect();
    Ok(format!("S-1-5-80-{}", parts.join("-")))
}

/// A path a system call writes into a caller's buffer, such as `GetSystemWindowsDirectoryW`.
pub fn system_path(f: unsafe extern "system" fn(PWSTR, u32) -> u32) -> Result<String, String> {
    let mut buf = vec![0u16; 512];
    let n = unsafe { f(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() {
        return Err(format!("cannot read a system directory (error {})", unsafe { GetLastError() }));
    }
    Ok(String::from_utf16_lossy(&buf[..n]))
}

/// The pipe serving one backend, `\\.\pipe\<NAME>\<backend>`.
pub fn pipe_path(backend: &str) -> String {
    format!(r"\\.\pipe\{NAME}\{backend}")
}

/// The pipe serving one `handout` conf, `\\.\pipe\<NAME>-handout\<name>`. A namespace of its own: the relay builds only
/// `<NAME>\<backend>`, so no relay can reach a hand-out, whatever name it is given.
pub fn handout_pipe_path(name: &str) -> String {
    format!(r"\\.\pipe\{NAME}-handout\{name}")
}

/// The prefix of a `handout` conf's arm file, `arm\handout-<name>`. No backend may take a name that starts with it, so
/// a backend's arm file `arm\<backend>` can never be a hand-out's.
pub const HANDOUT_ARM_PREFIX: &str = "handout-";

/// A backend name is lowercase ASCII letters, digits and dashes, so it can never add a path component to the pipe, and
/// never starts with [`HANDOUT_ARM_PREFIX`].
pub fn is_valid_backend(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with(HANDOUT_ARM_PREFIX)
}

/// A NUL-terminated UTF-16 copy of `s`, for the wide Win32 calls.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// A NUL-terminated UTF-16 string from a Win32 call, as a Rust string.
///
/// # Safety
/// `p` points to a NUL-terminated UTF-16 string.
pub unsafe fn from_wide_ptr(p: *const u16) -> String {
    let mut len = 0;
    while *p.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
}

/// A SID as its string form (`S-1-5-...`).
///
/// # Safety
/// `sid` points to a valid SID.
pub unsafe fn sid_ptr_to_string(sid: *mut c_void) -> String {
    let mut s: windows_sys::core::PWSTR = null_mut();
    if windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW(sid, &mut s) == 0 {
        return "<unreadable SID>".into();
    }
    let out = from_wide_ptr(s);
    windows_sys::Win32::Foundation::LocalFree(s as *mut c_void);
    out
}

/// Whether this process runs with an elevated token. An error reading it is returned, never read as either answer.
pub fn token_is_elevated() -> Result<bool, u32> {
    use windows_sys::Win32::Security::{TokenElevation, TOKEN_ELEVATION};
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(GetLastError());
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        let err = GetLastError();
        CloseHandle(token);
        if ok == 0 {
            return Err(err);
        }
        Ok(elevation.TokenIsElevated != 0)
    }
}

/// The SID of an account, looked up by name on this machine.
pub fn account_sid(account: &str) -> Result<Vec<u8>, u32> {
    let account = wide(account);
    unsafe {
        let mut sid_len = 0u32;
        let mut dom_len = 0u32;
        let mut use_ = 0;
        LookupAccountNameW(null(), account.as_ptr(), null_mut(), &mut sid_len, null_mut(), &mut dom_len, &mut use_);
        let err = GetLastError();
        if err != ERROR_INSUFFICIENT_BUFFER {
            return Err(err);
        }
        let mut sid = vec![0u8; sid_len as usize];
        let mut dom = vec![0u16; dom_len as usize];
        if LookupAccountNameW(
            null(),
            account.as_ptr(),
            sid.as_mut_ptr() as *mut c_void,
            &mut sid_len,
            dom.as_mut_ptr(),
            &mut dom_len,
            &mut use_,
        ) == 0
        {
            return Err(GetLastError());
        }
        Ok(sid)
    }
}

/// Whether `sid` names a user ACCOUNT on this machine, decided by the type `LookupAccountSidW` reports and never by the
/// SID's spelling: `S-1-5-21-` also starts every local and domain group (`None`, `Domain Users`, `docker-users`).
/// A SID that does not resolve is an error.
pub fn is_user_account(sid: &[u8]) -> Result<bool, String> {
    use windows_sys::Win32::Security::{LookupAccountSidW, SidTypeUser};
    let mut name = [0u16; 256];
    let mut domain = [0u16; 256];
    let (mut name_len, mut domain_len) = (name.len() as u32, domain.len() as u32);
    let mut kind = 0;
    let ok = unsafe {
        LookupAccountSidW(
            null(),
            sid.as_ptr() as *const c_void as *mut c_void,
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        )
    };
    if ok == 0 {
        return Err(format!("{} does not resolve to an account (error {})", sid_to_string(sid), unsafe { GetLastError() }));
    }
    Ok(kind == SidTypeUser)
}

/// The user SID of this process's token.
pub fn token_user_sid() -> Result<Vec<u8>, String> {
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(format!("cannot open this process's token (error {})", GetLastError()));
        }
        let user = token_handle_user(token);
        CloseHandle(token);
        user
    }
}

/// The user SID of an open token. The handle stays open; the caller closes it.
///
/// # Safety
/// `token` is a token handle opened with `TOKEN_QUERY`.
pub unsafe fn token_handle_user(token: HANDLE) -> Result<Vec<u8>, String> {
    let mut len = 0u32;
    GetTokenInformation(token, TokenUser, null_mut(), 0, &mut len);
    let err = GetLastError();
    if err != ERROR_INSUFFICIENT_BUFFER {
        return Err(format!("cannot size a token's user (error {err})"));
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    if GetTokenInformation(token, TokenUser, buf.as_mut_ptr() as *mut c_void, len, &mut len) == 0 {
        return Err(format!("cannot read a token's user (error {})", GetLastError()));
    }
    let user = &*(buf.as_ptr() as *const TOKEN_USER);
    copy_sid(user.User.Sid)
}

/// A copy of a SID.
///
/// # Safety
/// `sid` points to readable memory.
pub unsafe fn copy_sid(sid: *mut c_void) -> Result<Vec<u8>, String> {
    if IsValidSid(sid) == 0 {
        return Err("not a valid SID".into());
    }
    let len = GetLengthSid(sid);
    let mut out = vec![0u8; len as usize];
    if CopySid(len, out.as_mut_ptr() as *mut c_void, sid) == 0 {
        return Err(format!("cannot copy a SID (error {})", GetLastError()));
    }
    Ok(out)
}

/// A SID from its string form.
pub fn sid_from_string(s: &str) -> Result<Vec<u8>, String> {
    let w = wide(s);
    unsafe {
        let mut sid: *mut c_void = null_mut();
        if ConvertStringSidToSidW(w.as_ptr(), &mut sid) == 0 {
            return Err(format!("`{s}` is not a SID (error {})", GetLastError()));
        }
        let out = copy_sid(sid);
        LocalFree(sid);
        out
    }
}

/// A SID as its string form.
pub fn sid_to_string(sid: &[u8]) -> String {
    unsafe { sid_ptr_to_string(sid.as_ptr() as *mut c_void) }
}

/// A known folder's path, as the shell resolves it for this process's token.
pub fn known_folder(id: &GUID) -> Result<PathBuf, String> {
    unsafe {
        let mut p: PWSTR = null_mut();
        let hr = SHGetKnownFolderPath(id, 0, null_mut(), &mut p);
        if hr < 0 {
            if !p.is_null() {
                CoTaskMemFree(p as *const c_void);
            }
            return Err(format!("SHGetKnownFolderPath failed (0x{hr:08x})"));
        }
        let s = from_wide_ptr(p);
        CoTaskMemFree(p as *const c_void);
        Ok(PathBuf::from(s))
    }
}
