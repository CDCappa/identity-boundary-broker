//! Reading an access control list into plain values, and the one judgement the installer makes on the objects it
//! creates: nobody but SYSTEM and Administrators may hold a right that changes them.

use std::ffi::c_void;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{GetLastError, GENERIC_ALL, GENERIC_WRITE};
use windows_sys::Win32::Security::{GetAce, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, INHERITED_ACE, INHERIT_ONLY_ACE};
use windows_sys::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE};

use crate::sid_ptr_to_string;

pub const SYSTEM: &str = "S-1-5-18";
pub const ADMINISTRATORS: &str = "S-1-5-32-544";
pub const CREATOR_OWNER: &str = "S-1-3-0";
/// The servicing account of Windows (`NT SERVICE\TrustedInstaller`), which holds full control on `Program Files` and
/// what is created under it.
pub const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// One ACE: whether it allows (as opposed to denies), whether it only passes to children (and so does not apply to the
/// object that holds it), whether the object holds it because it inherited it from a folder above, its access mask
/// and the SID it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ace {
    pub allows: bool,
    pub inherit_only: bool,
    pub inherited: bool,
    pub mask: u32,
    pub sid: String,
}

/// The ACEs of `dacl`, or `None` for a null DACL, which grants everyone everything.
///
/// # Safety
/// `dacl` is null or points to a valid ACL.
pub unsafe fn read_acl(dacl: *const ACL) -> Result<Option<Vec<Ace>>, String> {
    if dacl.is_null() {
        return Ok(None);
    }
    let mut list = Vec::new();
    for i in 0..u32::from((*dacl).AceCount) {
        let mut ace: *mut c_void = null_mut();
        if GetAce(dacl, i, &mut ace) == 0 {
            return Err(format!("cannot read ACE {i} (error {})", GetLastError()));
        }
        let header = &*(ace as *const ACE_HEADER);
        let kind = u32::from(header.AceType);
        if kind != ACCESS_ALLOWED_ACE_TYPE && kind != ACCESS_DENIED_ACE_TYPE {
            // Object and callback ACEs have another layout; nothing this package creates carries one.
            return Err(format!("carries an ACE of type {kind}, which this check does not read"));
        }
        // The allowed and denied ACEs share one layout: header, mask, then the SID.
        let a = &*(ace as *const ACCESS_ALLOWED_ACE);
        let sid = &a.SidStart as *const u32 as *mut c_void;
        list.push(Ace {
            allows: kind == ACCESS_ALLOWED_ACE_TYPE,
            inherit_only: u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0,
            inherited: u32::from(header.AceFlags) & INHERITED_ACE != 0,
            mask: a.Mask,
            sid: sid_ptr_to_string(sid),
        });
    }
    Ok(Some(list))
}

/// The generic rights that, mapped, include writing: an ACE may carry them unmapped.
pub const GENERIC_WRITING: u32 = GENERIC_ALL | GENERIC_WRITE;

/// `Ok` when the object is owned by SYSTEM, Administrators or TrustedInstaller and every ACE that applies to it and allows any bit of
/// `forbidden` names SYSTEM, Administrators or TrustedInstaller. An owner has an implicit right to change the DACL, so
/// the owner is judged too. An inherit-only ACE grants nothing on the object itself.
pub fn judge_writers(owner: &str, aces: Option<&[Ace]>, forbidden: u32) -> Result<(), String> {
    if ![SYSTEM, ADMINISTRATORS, TRUSTED_INSTALLER].contains(&owner) {
        return Err(format!("owned by {owner}, not by SYSTEM, Administrators or TrustedInstaller"));
    }
    let aces = aces.ok_or("has a null DACL, which grants everyone full control")?;
    for ace in aces.iter().filter(|a| a.allows && !a.inherit_only && a.mask & (forbidden | GENERIC_WRITING) != 0) {
        if ![SYSTEM, ADMINISTRATORS, TRUSTED_INSTALLER].contains(&ace.sid.as_str()) {
            return Err(format!("grants {} the rights 0x{:08x}", ace.sid, ace.mask & (forbidden | GENERIC_WRITING)));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const USERS: &str = "S-1-5-32-545";

    fn allow(sid: &str, mask: u32) -> Ace {
        Ace { allows: true, inherit_only: false, inherited: false, mask, sid: sid.into() }
    }

    #[test]
    fn only_system_and_administrators_may_write() {
        let ok = [allow(SYSTEM, 0x1f01ff), allow(ADMINISTRATORS, 0x1f01ff), allow(USERS, 0x1200a9)];
        assert_eq!(judge_writers(ADMINISTRATORS, Some(&ok), 0x2), Ok(()));
        let e = judge_writers(ADMINISTRATORS, Some(&[allow(USERS, 0x1200ab)]), 0x2).unwrap_err();
        assert!(e.contains(USERS) && e.contains("0x00000002"), "{e}");
        // An unmapped generic right is a write too.
        assert!(judge_writers(SYSTEM, Some(&[allow(USERS, GENERIC_WRITE)]), 0x2).is_err());
        // A deny carrying the right is not a grant.
        let deny = Ace { allows: false, inherit_only: false, inherited: false, mask: 0x2, sid: USERS.into() };
        assert_eq!(judge_writers(SYSTEM, Some(&[deny]), 0x2), Ok(()));
    }

    #[test]
    fn an_admin_made_folder_under_program_files_passes() {
        // The ACEs of a folder an elevated `mkdir` makes under `C:\Program Files` on Windows 11: TrustedInstaller
        // full control, and inherit-only grants (CREATOR OWNER among them) that apply only to children.
        let io = |sid: &str, mask| Ace { allows: true, inherit_only: true, inherited: false, mask, sid: sid.into() };
        let aces = [
            allow(TRUSTED_INSTALLER, 0x1f01ff),
            io(TRUSTED_INSTALLER, GENERIC_ALL),
            allow(SYSTEM, 0x1f01ff),
            io(SYSTEM, GENERIC_ALL),
            allow(ADMINISTRATORS, 0x1f01ff),
            io(ADMINISTRATORS, GENERIC_ALL),
            allow(USERS, 0x1200a9),
            io(CREATOR_OWNER, GENERIC_ALL),
            allow("S-1-15-2-1", 0x1200a9),
        ];
        assert_eq!(judge_writers(ADMINISTRATORS, Some(&aces), 0x2), Ok(()));
        // The same CREATOR OWNER grant applying to the object itself is a writer that is not allowed.
        assert!(judge_writers(ADMINISTRATORS, Some(&[allow(CREATOR_OWNER, GENERIC_ALL)]), 0x2).is_err());
    }

    #[test]
    fn the_owner_and_a_null_dacl_are_judged() {
        assert!(judge_writers("S-1-5-21-1-2-3-1001", Some(&[]), 0x2).is_err());
        assert!(judge_writers(ADMINISTRATORS, None, 0x2).is_err());
    }
}
