//! A backend's rules file: data the backend's own code reads at start, such as the accounts and domains a policy
//! decides on. It belongs to the installation; the package ships only an example.
//!
//! It lives at `<ProgramData>\identity-boundary-rules\<backend>.json`, outside both trees `install` creates and
//! `uninstall` removes. Only administrators can change it; everyone can read it.
//!
//! `broker rules install` creates the folder with its descriptor and refuses one that already exists. `check` is what
//! a reader runs at every start: the file and its folder owned by Administrators or SYSTEM, protected, with no write
//! of any kind for anyone else, and no folder above them that anyone else can rename, delete in or re-permission.

use std::fs;
use std::path::{Path, PathBuf};

use windows_sys::Win32::UI::Shell::FOLDERID_ProgramData;

use crate::acl::judge_writers;
use crate::digest::{parse_sha256, sha256, to_hex};
use crate::install::{ancestor_forbidden, require_elevated_trusted_copy, FILE_CHANGING};
use crate::tree::{self, Security};
use crate::{is_valid_backend, known_folder};

/// The folder's name under `ProgramData`.
pub const DIR_NAME: &str = "identity-boundary-rules";
/// The folder: owned by Administrators, protected, SYSTEM and Administrators full control, Users read and list.
pub const DIR_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)";
/// A rules file: the same, without inheritance flags, and Users read only.
pub const FILE_SDDL: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)";

/// The folder on this machine.
pub fn dir() -> Result<PathBuf, String> {
    Ok(known_folder(&FOLDERID_ProgramData)?.join(DIR_NAME))
}

/// The file name of `backend`'s rules.
pub fn file_name(backend: &str) -> Result<String, String> {
    if !is_valid_backend(backend) {
        return Err(format!("`{backend}` is not a valid backend name"));
    }
    Ok(format!("{backend}.json"))
}

/// `Ok` when a rules file or its folder, as read, may be trusted: owned by SYSTEM, Administrators or TrustedInstaller,
/// with a protected DACL, and no write, delete or re-permission for anyone else.
pub fn judge_object(s: &Security) -> Result<(), String> {
    judge_writers(&s.owner, s.aces.as_deref(), FILE_CHANGING)?;
    if !s.protected {
        return Err("its DACL is not protected, so it takes rights from the folder above it".into());
    }
    Ok(())
}

/// `Ok` when `dir`, a folder above the rules folder, as read, lets nobody else rename or replace what is under it.
/// The volume root is judged without `DELETE`, as the install judges it (`ancestor_forbidden`).
pub fn judge_ancestor(dir: &Path, s: &Security) -> Result<(), String> {
    judge_writers(&s.owner, s.aces.as_deref(), ancestor_forbidden(dir))
}

/// The check a reader runs on `file` at start. Every object is read through a handle that does not follow a
/// reparse point, and a reparse point anywhere on the path is refused.
pub fn check(file: &Path) -> Result<(), String> {
    let folder = file.parent().ok_or_else(|| format!("{} has no parent folder", file.display()))?;
    judge_object(&tree::read_security(file, false)?).map_err(|e| format!("{}: {e}", file.display()))?;
    judge_object(&tree::read_security(folder, true)?).map_err(|e| format!("{}: {e}", folder.display()))?;
    check_ancestors(folder)
}

fn check_ancestors(folder: &Path) -> Result<(), String> {
    for dir in folder.ancestors().skip(1) {
        judge_ancestor(dir, &tree::read_security(dir, true)?).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    Ok(())
}

/// Creates `folder` with `dir_sddl` and `folder\name` with `file_sddl` holding `bytes`. Refuses a folder that already
/// exists. When the file cannot be written, `create_file_with` removes it and this removes the folder, so a retry
/// starts clean and no reader meets a truncated file; a removal that fails is part of the error.
pub fn place(folder: &Path, name: &str, bytes: &[u8], dir_sddl: &str, file_sddl: &str) -> Result<PathBuf, String> {
    use std::io::Write;
    place_writing(folder, name, dir_sddl, file_sddl, |f| f.write_all(bytes).and_then(|_| f.sync_all()))
}

/// `place` with the write handed in, so a test can make it fail after the file exists.
fn place_writing(
    folder: &Path,
    name: &str,
    dir_sddl: &str,
    file_sddl: &str,
    write: impl FnOnce(&mut fs::File) -> std::io::Result<()>,
) -> Result<PathBuf, String> {
    tree::create_dir_with(folder, dir_sddl)?;
    let file = folder.join(name);
    if let Err(e) = tree::create_file_writing(&file, file_sddl, write) {
        return Err(match fs::remove_dir(folder) {
            Ok(()) => e,
            Err(r) => format!("{e}; the folder {} could not be removed: {r}", folder.display()),
        });
    }
    Ok(file)
}

/// `broker rules install`: elevated, from a trusted copy of this program. Reads `source` once, checks it against the
/// SHA-256 the administrator typed, places it as `backend`'s rules and runs the reader's check on the result.
pub fn install(backend: &str, source: &Path, source_sha256: &str) -> Result<PathBuf, String> {
    require_elevated_trusted_copy()?;
    let name = file_name(backend)?;
    let expected = parse_sha256(source_sha256).ok_or("--sha256 is not 64 hexadecimal digits")?;
    let bytes = fs::read(source).map_err(|e| format!("{}: {e}", source.display()))?;
    let got = sha256(&bytes)?;
    if got != expected {
        return Err(format!("{} has SHA-256 {}, not the one given", source.display(), to_hex(&got)));
    }
    std::str::from_utf8(&bytes).map_err(|_| format!("{}: not UTF-8 text", source.display()))?;
    let folder = dir()?;
    // Checked before anything is created: a folder above that someone else can rename makes the new one replaceable.
    check_ancestors(&folder)?;
    let file = place(&folder, &name, &bytes, DIR_SDDL, FILE_SDDL)?;
    check(&file)?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::{Ace, ADMINISTRATORS, SYSTEM};

    const USERS: &str = "S-1-5-32-545";
    const USER: &str = "S-1-5-21-1-2-3-1001";

    fn allow(sid: &str, mask: u32) -> Ace {
        Ace { allows: true, inherit_only: false, inherited: false, mask, sid: sid.into() }
    }

    fn sec(owner: &str, aces: Vec<Ace>, protected: bool) -> Security {
        Security { owner: owner.into(), aces: Some(aces), protected }
    }

    #[test]
    fn the_shape_the_step_creates_passes() {
        let aces = vec![allow(SYSTEM, 0x1f01ff), allow(ADMINISTRATORS, 0x1f01ff), allow(USERS, 0x120089)];
        assert_eq!(judge_object(&sec(ADMINISTRATORS, aces, true)), Ok(()));
    }

    #[test]
    fn a_rules_object_is_refused_when_the_user_owns_it_can_write_it_or_it_inherits() {
        let admin_only = || vec![allow(SYSTEM, 0x1f01ff), allow(ADMINISTRATORS, 0x1f01ff)];
        assert!(judge_object(&sec(USER, admin_only(), true)).unwrap_err().contains("owned by"));
        let mut writable = admin_only();
        writable.push(allow(USERS, 0x2));
        assert!(judge_object(&sec(ADMINISTRATORS, writable, true)).unwrap_err().contains(USERS));
        assert!(judge_object(&sec(ADMINISTRATORS, admin_only(), false)).unwrap_err().contains("not protected"));
    }

    #[test]
    fn an_ancestor_with_a_user_delete_child_is_refused_and_create_folder_is_not() {
        // ProgramData's default grant: Users may add files and folders (0x116), which is not replacing.
        let pd = Path::new(r"C:\ProgramData");
        let create = vec![allow(SYSTEM, 0x1f01ff), allow(ADMINISTRATORS, 0x1f01ff), allow(USERS, 0x116)];
        assert_eq!(judge_ancestor(pd, &sec(SYSTEM, create, false)), Ok(()));
        let delete_child = vec![allow(SYSTEM, 0x1f01ff), allow(USERS, 0x40)];
        assert!(judge_ancestor(pd, &sec(SYSTEM, delete_child, false)).unwrap_err().contains(USERS));
        assert!(judge_ancestor(pd, &sec(USER, vec![], false)).unwrap_err().contains("owned by"));
    }

    #[test]
    fn delete_on_the_volume_root_is_accepted_and_on_any_other_ancestor_refused() {
        // Windows Sandbox's root: Authenticated Users hold Modify (0x1301bf), which carries DELETE and no delete-child.
        let modify = || vec![allow(SYSTEM, 0x1f01ff), allow(ADMINISTRATORS, 0x1f01ff), allow(USERS, 0x1301bf)];
        let root = std::env::var("SystemDrive").unwrap() + "\\";
        assert_eq!(judge_ancestor(Path::new(&root), &sec(SYSTEM, modify(), false)), Ok(()));
        assert!(judge_ancestor(&Path::new(&root).join("ProgramData"), &sec(SYSTEM, modify(), false))
            .unwrap_err()
            .contains(USERS));
        // The root keeps every other ancestor right: delete-child, re-permission and take ownership still refuse.
        for right in [0x40, 0x40000, 0x80000] {
            let granted = vec![allow(SYSTEM, 0x1f01ff), allow(USERS, right)];
            assert!(judge_ancestor(Path::new(&root), &sec(SYSTEM, granted, false)).unwrap_err().contains(USERS));
        }
    }

    #[test]
    fn the_folders_above_program_data_let_nobody_replace_the_rules_folder() {
        // The real ancestors of the place the step creates: ProgramData and the volume root.
        let folder = dir().unwrap();
        check_ancestors(&folder).unwrap();
    }

    #[test]
    fn a_folder_the_user_made_is_refused_at_read() {
        let folder = std::env::temp_dir().join(format!("rules-user-{}", std::process::id()));
        fs::create_dir(&folder).unwrap();
        let file = folder.join("g.json");
        fs::write(&file, b"{}").unwrap();
        let result = check(&file);
        fs::remove_dir_all(&folder).unwrap();
        assert!(result.unwrap_err().contains("owned by"));
    }

    /// The user's SID and the step's two descriptors with that SID as owner: unelevated, the owner the test may set is
    /// its own user.
    fn user_descriptors(tag: &str) -> (String, String, String) {
        let probe = std::env::temp_dir().join(format!("rules-owner-{tag}-{}", std::process::id()));
        fs::create_dir(&probe).unwrap();
        let user = tree::read_dir_security(&probe).unwrap().0;
        fs::remove_dir(&probe).unwrap();
        let dir_sddl = format!("O:{user}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{user})(A;OICI;FRFX;;;BU)");
        let file_sddl = format!("O:{user}D:P(A;;FA;;;SY)(A;;FA;;;{user})(A;;FR;;;BU)");
        (user, dir_sddl, file_sddl)
    }

    #[test]
    fn a_write_that_fails_leaves_nothing_behind() {
        let (_, dir_sddl, file_sddl) = user_descriptors("fail");
        let folder = std::env::temp_dir().join(format!("rules-fail-{}", std::process::id()));
        let failed = place_writing(&folder, "g.json", &dir_sddl, &file_sddl, |f| {
            use std::io::Write;
            f.write_all(b"{\"k\":")?;
            Err(std::io::Error::other("injected write failure"))
        });
        let left = folder.exists();
        if left {
            fs::remove_dir_all(&folder).unwrap();
        }
        let e = failed.unwrap_err();
        assert!(e.contains("injected write failure"), "{e}");
        assert!(!e.contains("could not be removed"), "{e}");
        assert!(!left, "the folder or the half-written file is still there");
    }

    #[test]
    fn the_step_creates_once_and_refuses_an_existing_folder() {
        let (user, dir_sddl, file_sddl) = user_descriptors("place");
        let folder = std::env::temp_dir().join(format!("rules-place-{}", std::process::id()));
        let placed = place(&folder, "g.json", b"{\"k\":1}", &dir_sddl, &file_sddl);
        let again = place(&folder, "g.json", b"{}", &dir_sddl, &file_sddl);
        let file = folder.join("g.json");
        let content = fs::read(&file);
        let file_sec = tree::read_security(&file, false);
        let dir_sec = tree::read_security(&folder, true);
        fs::remove_dir_all(&folder).unwrap();
        assert_eq!(placed.unwrap(), file);
        assert_eq!(content.unwrap(), b"{\"k\":1}");
        assert!(again.unwrap_err().contains("an existing directory is refused"));
        let (f, d) = (file_sec.unwrap(), dir_sec.unwrap());
        assert!(f.protected && d.protected);
        assert_eq!(f.owner, user);
        let sids: Vec<_> = f.aces.unwrap().into_iter().map(|a| a.sid).collect();
        assert_eq!(sids, vec![SYSTEM.to_string(), user.clone(), USERS.to_string()]);
    }

    #[test]
    fn backend_names_are_validated() {
        assert_eq!(file_name("google-workspace").unwrap(), "google-workspace.json");
        assert!(file_name("..\\x").is_err());
    }
}
