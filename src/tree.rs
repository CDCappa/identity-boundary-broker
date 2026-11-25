//! The judgement on a directory of the service's state tree, from its owner and its DACL as SID strings.
//!
//! Every directory of the tree must be owned by Administrators or SYSTEM, and every ACE that allows anything must name
//! SYSTEM, Administrators, the service account or CREATOR OWNER.

use std::ffi::c_void;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ALREADY_EXISTS, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, READ_CONTROL,
};

pub use crate::acl::{Ace, ADMINISTRATORS, CREATOR_OWNER, SYSTEM};
use crate::acl::read_acl;
use crate::{sid_ptr_to_string, wide};

/// `Ok` when a directory with this owner and these ACEs may hold the service's state. `aces` is `None` for a null
/// DACL, which grants everyone everything.
pub fn judge(owner: &str, aces: Option<&[Ace]>, service: &str) -> Result<(), String> {
    if owner != ADMINISTRATORS && owner != SYSTEM {
        return Err(format!("owned by {owner}, not by Administrators or SYSTEM"));
    }
    let aces = aces.ok_or("has a null DACL, which grants everyone full control")?;
    for ace in aces.iter().filter(|a| a.allows) {
        if ![SYSTEM, ADMINISTRATORS, CREATOR_OWNER, service].contains(&ace.sid.as_str()) {
            return Err(format!("grants access to {}", ace.sid));
        }
    }
    Ok(())
}

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

/// Owns a security descriptor allocated with `LocalAlloc`, by `GetSecurityInfo` or by an SDDL conversion.
pub(crate) struct Descriptor(pub(crate) *mut c_void);

impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

/// The self-relative security descriptor that `sddl` describes.
pub(crate) fn descriptor_from_sddl(sddl: &str) -> Result<Descriptor, String> {
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    let text = wide(sddl);
    let mut sd: *mut c_void = null_mut();
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) } == 0 {
        return Err(format!("`{sddl}` is not a security descriptor (error {})", unsafe { GetLastError() }));
    }
    Ok(Descriptor(sd))
}

/// Checks one directory of the state tree: `read_dir_security`, then `judge`.
pub fn verify_dir(path: &Path, service: &str) -> Result<(), String> {
    let (owner, aces) = read_dir_security(path)?;
    judge(&owner, aces.as_deref(), service).map_err(|e| format!("{}: {e}", path.display()))
}

/// Creates a directory that is born with the descriptor `sddl`, never given one afterwards. Refuses a directory that
/// already exists.
pub fn create_dir_with(path: &Path, sddl: &str) -> Result<(), String> {
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
    let text = wide(sddl);
    let name = wide(&path.to_string_lossy());
    unsafe {
        let mut sd: *mut c_void = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) == 0 {
            return Err(format!("`{sddl}` is not a security descriptor (error {})", GetLastError()));
        }
        let _descriptor = Descriptor(sd);
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        if CreateDirectoryW(name.as_ptr(), &sa) == 0 {
            let e = GetLastError();
            return Err(if e == ERROR_ALREADY_EXISTS {
                format!("{}: already exists, and an existing directory is refused", path.display())
            } else {
                format!("{}: cannot create (error {e})", path.display())
            });
        }
    }
    Ok(())
}

/// Creates a file that is BORN with the descriptor `sddl` and holds `bytes`. Refuses a file that already exists, and
/// leaves no file behind when the bytes cannot be written.
pub fn create_file_with(path: &Path, sddl: &str, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    create_file_writing(path, sddl, |file| file.write_all(bytes).and_then(|_| file.sync_all()))
}

/// `create_file_with` with the write handed in, so a test can make it fail after the file exists. On a failed write the
/// file is deleted through the handle that created it, never by path.
pub(crate) fn create_file_writing(
    path: &Path,
    sddl: &str,
    write: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
) -> Result<(), String> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use windows_sys::Win32::Foundation::ERROR_FILE_EXISTS;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        FileDispositionInfo, SetFileInformationByHandle, CREATE_NEW, DELETE, FILE_ATTRIBUTE_NORMAL,
        FILE_DISPOSITION_INFO, FILE_GENERIC_WRITE,
    };
    let text = wide(sddl);
    let name = wide(&path.to_string_lossy());
    let file = unsafe {
        let mut sd: *mut c_void = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) == 0 {
            return Err(format!("`{sddl}` is not a security descriptor (error {})", GetLastError()));
        }
        let _descriptor = Descriptor(sd);
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let access = FILE_GENERIC_WRITE | DELETE;
        let h = CreateFileW(name.as_ptr(), access, 0, &sa, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, null_mut());
        if h == INVALID_HANDLE_VALUE {
            let e = GetLastError();
            return Err(if e == ERROR_FILE_EXISTS {
                format!("{}: already exists, and an existing file is refused", path.display())
            } else {
                format!("{}: cannot create (error {e})", path.display())
            });
        }
        std::fs::File::from_raw_handle(h as _)
    };
    let mut file = file;
    let Err(e) = write(&mut file) else { return Ok(()) };
    let mut failure = format!("{}: {e}", path.display());
    let delete = FILE_DISPOSITION_INFO { DeleteFile: true };
    let marked = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle() as HANDLE,
            FileDispositionInfo,
            &delete as *const FILE_DISPOSITION_INFO as *const c_void,
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if marked == 0 {
        let code = unsafe { GetLastError() };
        failure.push_str(&format!("; the half-written file could not be removed (error {code})"));
    }
    drop(file);
    Err(failure)
}

/// The owner and the DACL of a directory as SID strings, read through a handle that does not follow a reparse point.
/// It must be a real directory. The attributes and the descriptor are read from that same handle, so the object
/// described is the object opened. The DACL is `None` when it is null.
pub fn read_dir_security(path: &Path) -> Result<(String, Option<Vec<Ace>>), String> {
    read_security(path, true).map(|s| (s.owner, s.aces))
}

/// The same reading for a file, which must not be a directory or a reparse point.
pub fn read_file_security(path: &Path) -> Result<(String, Option<Vec<Ace>>), String> {
    read_security(path, false).map(|s| (s.owner, s.aces))
}

/// What `read_security` reads: the owner, the ACEs (`None` for a null DACL) and whether the DACL is protected, that is,
/// takes nothing from the folder above it.
pub struct Security {
    pub owner: String,
    pub aces: Option<Vec<Ace>>,
    pub protected: bool,
}

/// The full reading of a directory (`directory`) or a file, from one handle that does not follow a reparse point.
pub fn read_security(path: &Path, directory: bool) -> Result<Security, String> {
    use windows_sys::Win32::Security::{GetSecurityDescriptorControl, SE_DACL_PROTECTED};
    let name = wide(&path.to_string_lossy());
    unsafe {
        let h = CreateFileW(
            name.as_ptr(),
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        );
        if h == INVALID_HANDLE_VALUE {
            return Err(format!("{}: cannot open (error {})", path.display(), GetLastError()));
        }
        let handle = Handle(h);
        let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
        if GetFileInformationByHandle(handle.0, &mut info) == 0 {
            return Err(format!("{}: cannot read its attributes (error {})", path.display(), GetLastError()));
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(format!("{}: is a reparse point (a link or junction)", path.display()));
        }
        let is_dir = info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
        if is_dir != directory {
            return Err(format!("{}: is {}", path.display(), if directory { "not a directory" } else { "a directory" }));
        }
        let mut owner: *mut c_void = null_mut();
        let mut dacl: *mut ACL = null_mut();
        let mut sd: *mut c_void = null_mut();
        let err = GetSecurityInfo(
            handle.0,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd,
        );
        if err != 0 {
            return Err(format!("{}: cannot read its security descriptor (error {err})", path.display()));
        }
        let _descriptor = Descriptor(sd);
        let mut control = 0u16;
        let mut revision = 0u32;
        if GetSecurityDescriptorControl(sd, &mut control, &mut revision) == 0 {
            return Err(format!("{}: cannot read its descriptor's control (error {})", path.display(), GetLastError()));
        }
        let owner = if owner.is_null() { "<none>".to_string() } else { sid_ptr_to_string(owner) };
        let aces = read_acl(dacl).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Security { owner, aces, protected: control & SE_DACL_PROTECTED != 0 })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVICE: &str = "S-1-5-80-1-2-3-4-5";

    #[test]
    fn real_directories_are_read_and_judged() {
        // ProgramData is owned by SYSTEM and grants Users: the reading must reach the ACEs and name that grant.
        let program_data = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
        let e = verify_dir(Path::new(&program_data), SERVICE).unwrap_err();
        assert!(e.contains("grants access to S-1-5-32-545"), "{e}");
        // A directory this test creates is owned by the user running it.
        let mine = std::env::temp_dir().join(format!("tree-test-{}", std::process::id()));
        std::fs::create_dir(&mine).unwrap();
        let e = verify_dir(&mine, SERVICE).unwrap_err();
        std::fs::remove_dir(&mine).unwrap();
        assert!(e.contains("not by Administrators or SYSTEM"), "{e}");
        // A file is not a directory.
        let e = verify_dir(&std::env::current_exe().unwrap(), SERVICE).unwrap_err();
        assert!(e.contains("not a directory"), "{e}");
    }

    #[test]
    fn a_directory_is_born_with_exactly_its_descriptor() {
        // Unelevated, the owner the test may set is its own user, so the descriptor names that SID.
        let me = std::env::temp_dir().join(format!("tree-born-{}", std::process::id()));
        let probe = std::env::temp_dir().join(format!("tree-owner-{}", std::process::id()));
        std::fs::create_dir(&probe).unwrap();
        let user = read_dir_security(&probe).unwrap().0;
        std::fs::remove_dir(&probe).unwrap();
        let sddl = format!("O:{user}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{user})");
        create_dir_with(&me, &sddl).unwrap();
        let (owner, aces) = read_dir_security(&me).unwrap();
        // A second create over the same path is refused.
        let again = create_dir_with(&me, &sddl);
        std::fs::remove_dir(&me).unwrap();
        assert_eq!(owner, user);
        let sids: Vec<_> = aces.unwrap().into_iter().map(|a| (a.allows, a.sid)).collect();
        // Protected: the temp folder's inherited ACEs did not land.
        assert_eq!(sids, vec![(true, SYSTEM.to_string()), (true, user.clone())]);
        assert!(again.unwrap_err().contains("an existing directory is refused"));
    }

    fn allow(sid: &str) -> Ace {
        Ace { allows: true, inherit_only: false, inherited: false, mask: 0x1f01ff, sid: sid.into() }
    }

    #[test]
    fn the_installed_shape_passes() {
        let aces = [allow(SYSTEM), allow(ADMINISTRATORS), allow(SERVICE), allow(CREATOR_OWNER)];
        assert_eq!(judge(ADMINISTRATORS, Some(&aces), SERVICE), Ok(()));
        assert_eq!(judge(SYSTEM, Some(&aces[..2]), SERVICE), Ok(()));
    }

    #[test]
    fn a_tree_the_user_created_is_refused() {
        let user = "S-1-5-21-1-2-3-1001";
        assert!(judge(user, Some(&[allow(SYSTEM)]), SERVICE).is_err());
        assert!(judge(SERVICE, Some(&[allow(SYSTEM)]), SERVICE).is_err());
    }

    #[test]
    fn any_other_grant_is_refused_and_a_deny_is_not() {
        for sid in ["S-1-5-32-545", "S-1-5-11", "S-1-1-0", "S-1-5-21-1-2-3-1001"] {
            assert!(judge(ADMINISTRATORS, Some(&[allow(SYSTEM), allow(sid)]), SERVICE).is_err(), "{sid}");
        }
        let deny = Ace { allows: false, inherit_only: false, inherited: false, mask: 0x1f01ff, sid: "S-1-1-0".into() };
        assert_eq!(judge(ADMINISTRATORS, Some(&[allow(SYSTEM), deny]), SERVICE), Ok(()));
    }

    #[test]
    fn a_null_dacl_is_refused() {
        assert!(judge(ADMINISTRATORS, None, SERVICE).is_err());
    }
}
