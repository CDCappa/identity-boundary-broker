//! The write window of a backend that can be armed: one
//! session, whose mode is chosen when it starts. An elevated `broker arm` writes an ARM FILE and sends the service the
//! user-defined control 128; while the window is open, sessions start with the backend's `armed-env`. A disarm (129),
//! the window's end, or a service start returns the backend to read, and each change of mode ends the live session.
//!
//! Every user process holds the right to send 128 and 129 (`broker service grant-control`), so the rules below hold
//! against any caller:
//!
//! 1. A 129 while disarmed changes nothing and ends no session.
//! 2. A 128 that finds no NEW arm changes nothing and ends no session.
//! 3. An arm that was disarmed or that expired never comes back through a control code. The arm file carries an
//!    absolute `until` and a nonce; the service records every nonce it retires and never honours one again. Only a new
//!    elevated `broker arm`, which writes a new nonce, can arm.
//!
//! A service start retires the arm file it finds, so a restart always ends a write window. This keeps rule 3 true even
//! when a retirement could not be recorded before the service stopped.
//!
//! Arm file, `<state>\arm\<backend>`, written only by SYSTEM and Administrators:
//!
//! ```text
//! until = 1794850000                    # Unix seconds, already clamped to the ceiling by `broker arm`
//! nonce = 0123456789abcdef0123456789abcdef
//! ```
//!
//! This module holds no I/O: the service and the verbs read and write the files, and pass their contents here.

use std::collections::HashSet;

use crate::acl::{Ace, ADMINISTRATORS, SYSTEM};

/// The arm files' folder in the state tree. Born with [`arm_dir_sddl`] by `broker service grant-control`.
pub const ARM_DIR: &str = "arm";
/// The status files' folder in the state tree, one `<backend>.json` each, which the button and `broker status` read.
pub const STATUS_DIR: &str = "status";
/// The service's record of every nonce it retired, in the state tree.
pub const LEDGER: &str = "arm-ledger";

/// The user-defined control that asks the service to read the arm files.
pub const CONTROL_ARM: u32 = 128;
/// The user-defined control that ends every open write window.
pub const CONTROL_DISARM: u32 = 129;

/// `SERVICE_USER_DEFINED_CONTROL`: the one right on the service `grant-control` gives the client.
pub const USER_DEFINED_CONTROL: u32 = 0x100;

/// `FILE_GENERIC_READ`, and `GENERIC_READ` unmapped: everything a read-only principal may hold.
pub const READ_ONLY: u32 = 0x0012_0089 | 0x8000_0000;
/// What the state tree grants the service (`install::state_tree_sddl`): read, write, execute, delete. Never
/// `FILE_DELETE_CHILD`, `WRITE_DAC` or `WRITE_OWNER`.
pub const SERVICE_MODIFY: u32 = 0x0013_01bf;

/// `arm\`: SYSTEM and Administrators write, the service only reads, so the service account can neither write an arm
/// nor delete one, and nothing is inherited from the state tree, which grants the service modify.
pub fn arm_dir_sddl(service_sid: &str) -> String {
    format!("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;{service_sid})")
}

/// `status\`: the service writes, the client user only reads, so no agent can plant a link where the
/// service writes.
pub fn status_dir_sddl(service_sid: &str, client_sid: &str) -> String {
    format!("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{service_sid})(A;OICI;FR;;;{client_sid})")
}

/// Every allowing ACE, inherit-only ones included (they are what the files in the folder receive), names SYSTEM or
/// Administrators, or a SID in `limits` and no right beyond its limit. The owner is SYSTEM or Administrators, the DACL
/// is present and protected.
fn judge_dir(owner: &str, aces: Option<&[Ace]>, protected: bool, limits: &[(&str, u32)]) -> Result<(), String> {
    if owner != ADMINISTRATORS && owner != SYSTEM {
        return Err(format!("owned by {owner}, not by Administrators or SYSTEM"));
    }
    if !protected {
        return Err("inherits from the folder above it".into());
    }
    let aces = aces.ok_or("has a null DACL, which grants everyone full control")?;
    for ace in aces.iter().filter(|a| a.allows) {
        if ace.sid == SYSTEM || ace.sid == ADMINISTRATORS {
            continue;
        }
        match limits.iter().find(|(sid, _)| *sid == ace.sid) {
            Some((_, limit)) if ace.mask & !limit == 0 => {}
            Some((_, limit)) => {
                return Err(format!("grants {} the rights 0x{:08x} beyond its limit", ace.sid, ace.mask & !limit))
            }
            None => return Err(format!("grants access to {}", ace.sid)),
        }
    }
    Ok(())
}

/// The judgement on `arm\` as found.
pub fn judge_arm_dir(owner: &str, aces: Option<&[Ace]>, protected: bool, service_sid: &str) -> Result<(), String> {
    judge_dir(owner, aces, protected, &[(service_sid, READ_ONLY)])
}

/// The judgement on `status\` as found.
pub fn judge_status_dir(
    owner: &str,
    aces: Option<&[Ace]>,
    protected: bool,
    service_sid: &str,
    client_sid: &str,
) -> Result<(), String> {
    judge_dir(owner, aces, protected, &[(service_sid, SERVICE_MODIFY), (client_sid, READ_ONLY)])
}

/// The service's DACL as SDDL, rebuilt from its ACEs with the client's user-defined-control ACE added (`grant`) or
/// removed. A service's DACL carries no inheritance, so an inherit-only ACE, or a client ACE granting anything else, is
/// refused rather than rewritten.
pub fn service_dacl_sddl(aces: &[Ace], client_sid: &str, grant: bool) -> Result<String, String> {
    let mut out = String::from("D:");
    for a in aces {
        if a.inherit_only {
            return Err(format!("the service's DACL carries an inherit-only ACE for {}, which is not expected", a.sid));
        }
        if a.sid == client_sid && a.allows {
            if a.mask != USER_DEFINED_CONTROL {
                return Err(format!("the service already grants the client 0x{:08x}; nothing was changed", a.mask));
            }
            continue;
        }
        out.push_str(&format!("({};;0x{:x};;;{})", if a.allows { "A" } else { "D" }, a.mask, a.sid));
    }
    if grant {
        out.push_str(&format!("(A;;0x{USER_DEFINED_CONTROL:x};;;{client_sid})"));
    }
    Ok(out)
}

/// The status file's contents: the backend, its mode, when the window ends, whether arming is available here, and when
/// the file was written.
pub fn status_json(backend: &str, mode: Mode, until: Option<i64>, arming: &str, changed: i64) -> String {
    use crate::clock::iso;
    use crate::jsonrpc::quote;
    let until = until.map(|u| quote(&iso(u))).unwrap_or_else(|| "null".into());
    format!(
        r#"{{"backend":{},"mode":{},"until":{},"arming":{},"changed":{}}}"#,
        quote(backend),
        quote(mode.name()),
        until,
        quote(arming),
        quote(&iso(changed)),
    )
}

/// A nonce is 16 random bytes as 32 lowercase hexadecimal digits.
pub const NONCE_HEX: usize = 32;

/// The longest window anyone may ask for, in minutes, whatever the ceiling says: one day.
pub const MAX_CEILING_MINUTES: u64 = 24 * 60;

/// The ceiling when `broker.conf` names none: two hours. A `broker.conf` may name another, up to `MAX_CEILING_MINUTES`.
pub const DEFAULT_CEILING_MINUTES: u64 = 120;

/// True for exactly 32 lowercase hexadecimal digits.
pub fn is_nonce(s: &str) -> bool {
    s.len() == NONCE_HEX && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The contents of an arm file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArmFile {
    /// When the window ends, in Unix seconds.
    pub until: i64,
    pub nonce: String,
}

impl ArmFile {
    /// Parses an arm file: exactly the two keys, each once, nothing else. A malformed file arms nothing.
    pub fn parse(text: &str) -> Result<ArmFile, String> {
        let mut until = None;
        let mut nonce = None;
        for (n, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            let n = n + 1;
            let (k, v) = line.split_once('=').ok_or(format!("line {n}: expected `key = value`"))?;
            let (k, v) = (k.trim(), v.trim());
            match k {
                "until" => {
                    if until.is_some() {
                        return Err(format!("line {n}: until given twice"));
                    }
                    match v.parse::<i64>() {
                        Ok(t) if t > 0 => until = Some(t),
                        _ => return Err(format!("line {n}: until must be a positive count of Unix seconds")),
                    }
                }
                "nonce" => {
                    if nonce.is_some() {
                        return Err(format!("line {n}: nonce given twice"));
                    }
                    if !is_nonce(v) {
                        return Err(format!("line {n}: nonce must be {NONCE_HEX} lowercase hexadecimal digits"));
                    }
                    nonce = Some(v.to_string());
                }
                _ => return Err(format!("line {n}: unknown key `{k}`")),
            }
        }
        Ok(ArmFile { until: until.ok_or("until is missing")?, nonce: nonce.ok_or("nonce is missing")? })
    }

    pub fn format(&self) -> String {
        format!("until = {}\nnonce = {}\n", self.until, self.nonce)
    }
}

/// The `until` that `broker arm` writes: `now` plus the minutes asked, refused above the ceiling rather than cut, so
/// the caller learns what it was given. The service clamps again when it honours the file.
pub fn until_for(now: i64, minutes: u64, ceiling_minutes: u64) -> Result<i64, String> {
    if minutes == 0 {
        return Err("a window of zero minutes arms nothing".into());
    }
    if minutes > ceiling_minutes {
        return Err(format!("{minutes} minutes is above this install's ceiling of {ceiling_minutes}"));
    }
    Ok(now + (minutes as i64) * 60)
}

/// Whether an arm file for one target carries a nonce another target already holds, open or retired. `broker arm`
/// writes a new nonce into each target's own file, so a nonce found in two files was copied, and only the target it was
/// first seen for may honour it.
pub fn known_elsewhere<'a>(nonce: &str, others: impl IntoIterator<Item = &'a ArmState>) -> bool {
    others.into_iter().any(|s| s.knows(nonce))
}

/// The nonces retired so far, one per line in the service's ledger. A line that is not a nonce makes the whole ledger
/// unreadable: the service then refuses every arm until the ledger is repaired, because a lost line could be a
/// retired arm.
pub fn parse_ledger(text: &str) -> Result<HashSet<String>, String> {
    let mut out = HashSet::new();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if !is_nonce(line) {
            return Err(format!("arm ledger line {}: not a nonce", n + 1));
        }
        out.insert(line.to_string());
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Read,
    Write,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Mode::Read => "read",
            Mode::Write => "write",
        }
    }
}

/// What one event did: whether the live session must end (the mode changed), the nonces to append to the ledger, and
/// a line for the service log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub end_session: bool,
    pub retired: Vec<String>,
    pub note: String,
}

impl Step {
    fn nothing(note: impl Into<String>) -> Step {
        Step { end_session: false, retired: Vec::new(), note: note.into() }
    }
}

/// One backend's arm state: the open window, if any, and every nonce retired.
#[derive(Debug, Clone, Default)]
pub struct ArmState {
    active: Option<(String, i64)>,
    retired: HashSet<String>,
}

impl ArmState {
    /// A backend in read mode that knows the nonces already retired (the ledger).
    pub fn new(retired: HashSet<String>) -> ArmState {
        ArmState { active: None, retired }
    }

    pub fn mode(&self) -> Mode {
        if self.active.is_some() {
            Mode::Write
        } else {
            Mode::Read
        }
    }

    /// When the open window ends, if one is open.
    pub fn until(&self) -> Option<i64> {
        self.active.as_ref().map(|(_, u)| *u)
    }

    /// The nonce of the open window, if one is open.
    pub fn nonce(&self) -> Option<&str> {
        self.active.as_ref().map(|(n, _)| n.as_str())
    }

    /// Whether `nonce` is this target's open window or one it retired.
    pub fn knows(&self, nonce: &str) -> bool {
        self.retired.contains(nonce) || self.nonce() == Some(nonce)
    }

    /// Records a nonce another target retired. Every target of one service shares one ledger, so a nonce retired
    /// anywhere is never honoured here either.
    pub fn note_retired(&mut self, nonce: &str) {
        self.retired.insert(nonce.to_string());
    }

    fn retire(&mut self, nonce: &str, retired: &mut Vec<String>) {
        if self.retired.insert(nonce.to_string()) {
            retired.push(nonce.to_string());
        }
    }

    /// The service starts: the arm file it finds, if any, is retired unhonoured.
    pub fn on_start(&mut self, file: Option<&ArmFile>) -> Step {
        let mut retired = Vec::new();
        match file {
            Some(f) => {
                self.retire(&f.nonce, &mut retired);
                Step { end_session: false, retired, note: "the arm file present at start was retired unhonoured".into() }
            }
            None => Step::nothing("no arm file at start"),
        }
    }

    /// A 128 arrived, and `file` is what the arm file holds now (`None`: absent or unreadable). Honoured only when it
    /// carries a nonce never seen before and its window is still open; the window is clamped to `ceiling_secs` from
    /// now.
    pub fn on_arm(&mut self, file: Option<&ArmFile>, now: i64, ceiling_secs: i64) -> Step {
        let Some(f) = file else {
            return Step::nothing("arm request with no readable arm file: nothing changed");
        };
        if self.retired.contains(&f.nonce) {
            return Step::nothing("arm request for a retired arm: nothing changed");
        }
        if self.active.as_ref().is_some_and(|(n, _)| *n == f.nonce) {
            return Step::nothing("arm request for the arm already open: nothing changed");
        }
        let mut retired = Vec::new();
        if f.until <= now {
            self.retire(&f.nonce, &mut retired);
            return Step { end_session: false, retired, note: "arm request for an arm already expired: retired".into() };
        }
        let until = f.until.min(now + ceiling_secs);
        let was_read = self.active.is_none();
        if let Some((old, _)) = self.active.take() {
            self.retire(&old, &mut retired);
        }
        self.active = Some((f.nonce.clone(), until));
        let note = if was_read { "armed: write" } else { "re-armed with a new arm: write, new window" };
        Step { end_session: was_read, retired, note: note.into() }
    }

    /// A 129 arrived.
    pub fn on_disarm(&mut self) -> Step {
        let Some((nonce, _)) = self.active.take() else {
            return Step::nothing("disarm request while disarmed: nothing changed");
        };
        let mut retired = Vec::new();
        self.retire(&nonce, &mut retired);
        Step { end_session: true, retired, note: "disarmed: read".into() }
    }

    /// The clock ticked.
    pub fn on_tick(&mut self, now: i64) -> Step {
        match &self.active {
            Some((_, until)) if now >= *until => {
                let (nonce, _) = self.active.take().expect("checked above");
                let mut retired = Vec::new();
                self.retire(&nonce, &mut retired);
                Step { end_session: true, retired, note: "the window expired: read".into() }
            }
            _ => Step::nothing(""),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const N1: &str = "0123456789abcdef0123456789abcdef";
    const N2: &str = "fedcba9876543210fedcba9876543210";
    const CEILING: i64 = 120 * 60;

    fn file(nonce: &str, until: i64) -> ArmFile {
        ArmFile { until, nonce: nonce.into() }
    }

    #[test]
    fn an_arm_file_round_trips_and_a_malformed_one_is_refused() {
        let f = file(N1, 1_794_850_000);
        assert_eq!(ArmFile::parse(&f.format()), Ok(f));
        for bad in [
            "",
            "until = 1\n",
            "nonce = 0123456789abcdef0123456789abcdef\n",
            "until = 0\nnonce = 0123456789abcdef0123456789abcdef\n",
            "until = -5\nnonce = 0123456789abcdef0123456789abcdef\n",
            "until = 1\nnonce = 0123456789ABCDEF0123456789ABCDEF\n",
            "until = 1\nnonce = 0123\n",
            "until = 1\nuntil = 2\nnonce = 0123456789abcdef0123456789abcdef\n",
            "until = 1\nnonce = 0123456789abcdef0123456789abcdef\nminutes = 5\n",
        ] {
            assert!(ArmFile::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_verb_refuses_above_the_ceiling_and_zero() {
        assert_eq!(until_for(1000, 30, 120), Ok(1000 + 1800));
        assert_eq!(until_for(1000, 120, 120), Ok(1000 + 7200));
        assert!(until_for(1000, 121, 120).is_err());
        assert!(until_for(1000, 0, 120).is_err());
    }

    #[test]
    fn the_ledger_reads_nonces_and_refuses_anything_else() {
        let l = parse_ledger(&format!("{N1}\n\n{N2}\n")).unwrap();
        assert!(l.contains(N1) && l.contains(N2));
        assert!(parse_ledger(&format!("{N1}\nnot a nonce\n")).is_err());
    }

    // Arm 1: a 129 while disarmed leaves the session up.
    #[test]
    fn a_disarm_while_disarmed_ends_nothing() {
        let mut s = ArmState::new(HashSet::new());
        let step = s.on_disarm();
        assert!(!step.end_session);
        assert!(step.retired.is_empty());
        assert_eq!(s.mode(), Mode::Read);
    }

    // Arm 2: a 128 with an unchanged arm file leaves the session up.
    #[test]
    fn an_arm_request_with_the_same_file_ends_nothing() {
        let mut s = ArmState::new(HashSet::new());
        let f = file(N1, 10_000);
        assert!(s.on_arm(Some(&f), 1000, CEILING).end_session);
        let again = s.on_arm(Some(&f), 1001, CEILING);
        assert!(!again.end_session);
        assert_eq!(s.mode(), Mode::Write);
        // With no file at all, also nothing.
        let mut r = ArmState::new(HashSet::new());
        assert!(!r.on_arm(None, 1000, CEILING).end_session);
        assert_eq!(r.mode(), Mode::Read);
    }

    // Arm 3: arm, disarm, then a user 128 stays read.
    #[test]
    fn a_disarmed_arm_never_returns() {
        let mut s = ArmState::new(HashSet::new());
        let f = file(N1, 10_000);
        s.on_arm(Some(&f), 1000, CEILING);
        let d = s.on_disarm();
        assert!(d.end_session);
        assert_eq!(d.retired, vec![N1.to_string()]);
        let back = s.on_arm(Some(&f), 1100, CEILING);
        assert!(!back.end_session);
        assert_eq!(s.mode(), Mode::Read);
        // A service that restarts with the retired nonce in its ledger refuses it too.
        let mut restarted = ArmState::new(parse_ledger(&d.retired.join("\n")).unwrap());
        assert!(!restarted.on_arm(Some(&f), 1200, CEILING).end_session);
        assert_eq!(restarted.mode(), Mode::Read);
    }

    // Arm 4: arm, expiry, then a user 128 stays read.
    #[test]
    fn an_expired_arm_never_returns() {
        let mut s = ArmState::new(HashSet::new());
        let f = file(N1, 2000);
        s.on_arm(Some(&f), 1000, CEILING);
        assert!(!s.on_tick(1999).end_session);
        assert_eq!(s.mode(), Mode::Write);
        let e = s.on_tick(2000);
        assert!(e.end_session);
        assert_eq!(e.retired, vec![N1.to_string()]);
        assert_eq!(s.mode(), Mode::Read);
        // Even if the clock were set back inside the old window, the nonce is retired.
        assert!(!s.on_arm(Some(&f), 1500, CEILING).end_session);
        assert_eq!(s.mode(), Mode::Read);
    }

    #[test]
    fn the_service_clamps_a_window_above_its_ceiling() {
        let mut s = ArmState::new(HashSet::new());
        s.on_arm(Some(&file(N1, 1000 + 10 * CEILING)), 1000, CEILING);
        assert_eq!(s.until(), Some(1000 + CEILING));
    }

    #[test]
    fn an_arm_file_already_expired_is_retired_and_arms_nothing() {
        let mut s = ArmState::new(HashSet::new());
        let step = s.on_arm(Some(&file(N1, 1000)), 1000, CEILING);
        assert!(!step.end_session);
        assert_eq!(step.retired, vec![N1.to_string()]);
        assert_eq!(s.mode(), Mode::Read);
    }

    #[test]
    fn a_new_arm_over_an_open_window_replaces_it_without_ending_the_session() {
        let mut s = ArmState::new(HashSet::new());
        s.on_arm(Some(&file(N1, 5000)), 1000, CEILING);
        let step = s.on_arm(Some(&file(N2, 6000)), 2000, CEILING);
        assert!(!step.end_session);
        assert_eq!(step.retired, vec![N1.to_string()]);
        assert_eq!(s.until(), Some(6000));
        // The replaced arm cannot come back either.
        s.on_disarm();
        assert!(!s.on_arm(Some(&file(N1, 5000)), 2100, CEILING).end_session);
        assert_eq!(s.mode(), Mode::Read);
    }

    const SERVICE: &str = "S-1-5-80-1-2-3-4-5";
    const CLIENT: &str = "S-1-5-21-1-2-3-1001";

    fn ace(sid: &str, mask: u32) -> Ace {
        Ace { allows: true, inherit_only: false, inherited: false, mask, sid: sid.into() }
    }

    #[test]
    fn the_arm_folder_lets_the_service_read_and_nothing_more() {
        let good = [ace(SYSTEM, 0x1f01ff), ace(ADMINISTRATORS, 0x1f01ff), ace(SERVICE, 0x120089)];
        assert_eq!(judge_arm_dir(ADMINISTRATORS, Some(&good), true, SERVICE), Ok(()));
        // Inheriting, owned by the service, the service able to write, the client present, a null DACL: refused.
        assert!(judge_arm_dir(ADMINISTRATORS, Some(&good), false, SERVICE).unwrap_err().contains("inherits"));
        assert!(judge_arm_dir(SERVICE, Some(&good), true, SERVICE).is_err());
        let writes = [ace(SYSTEM, 0x1f01ff), ace(SERVICE, SERVICE_MODIFY)];
        assert!(judge_arm_dir(ADMINISTRATORS, Some(&writes), true, SERVICE).unwrap_err().contains("beyond its limit"));
        let client = [ace(SYSTEM, 0x1f01ff), ace(CLIENT, 0x120089)];
        assert!(judge_arm_dir(ADMINISTRATORS, Some(&client), true, SERVICE).unwrap_err().contains(CLIENT));
        assert!(judge_arm_dir(ADMINISTRATORS, None, true, SERVICE).is_err());
        // An inherit-only grant is what a new arm file gets, so it is judged too.
        let io = Ace { allows: true, inherit_only: true, inherited: false, mask: SERVICE_MODIFY, sid: SERVICE.into() };
        assert!(judge_arm_dir(ADMINISTRATORS, Some(&[io]), true, SERVICE).is_err());
    }

    #[test]
    fn the_status_folder_lets_the_client_only_read() {
        let good = [ace(SYSTEM, 0x1f01ff), ace(ADMINISTRATORS, 0x1f01ff), ace(SERVICE, SERVICE_MODIFY), ace(CLIENT, 0x120089)];
        assert_eq!(judge_status_dir(ADMINISTRATORS, Some(&good), true, SERVICE, CLIENT), Ok(()));
        let client_writes = [ace(SERVICE, SERVICE_MODIFY), ace(CLIENT, 0x1200ab)];
        assert!(judge_status_dir(ADMINISTRATORS, Some(&client_writes), true, SERVICE, CLIENT).is_err());
        let users = [ace(SERVICE, SERVICE_MODIFY), ace("S-1-5-32-545", 0x120089)];
        assert!(judge_status_dir(ADMINISTRATORS, Some(&users), true, SERVICE, CLIENT).is_err());
        let redacl = [ace(SERVICE, SERVICE_MODIFY | 0x40000)];
        assert!(judge_status_dir(ADMINISTRATORS, Some(&redacl), true, SERVICE, CLIENT).is_err());
    }

    #[test]
    fn the_service_dacl_gains_and_loses_only_the_clients_control_ace() {
        let base = [ace(SYSTEM, 0xf01ff), ace(ADMINISTRATORS, 0xf01ff), ace("S-1-5-4", 0x2008d)];
        let granted = service_dacl_sddl(&base, CLIENT, true).unwrap();
        assert_eq!(granted, format!("D:(A;;0xf01ff;;;{SYSTEM})(A;;0xf01ff;;;{ADMINISTRATORS})(A;;0x2008d;;;S-1-5-4)(A;;0x100;;;{CLIENT})"));
        // Granting twice adds one ACE, not two; revoking removes it and leaves the rest.
        let with = [&base[..], &[ace(CLIENT, USER_DEFINED_CONTROL)]].concat();
        assert_eq!(service_dacl_sddl(&with, CLIENT, true).unwrap(), granted);
        assert_eq!(service_dacl_sddl(&with, CLIENT, false).unwrap(), service_dacl_sddl(&base, CLIENT, false).unwrap());
        // A deny is kept as a deny; any other grant to the client, or an inherit-only ACE, is refused.
        let deny = Ace { allows: false, inherit_only: false, inherited: false, mask: 0x20, sid: CLIENT.into() };
        assert!(service_dacl_sddl(&[deny], CLIENT, true).unwrap().starts_with(&format!("D:(D;;0x20;;;{CLIENT})")));
        assert!(service_dacl_sddl(&[ace(CLIENT, 0x10)], CLIENT, true).is_err());
        let io = Ace { allows: true, inherit_only: true, inherited: false, mask: 0x1, sid: SYSTEM.into() };
        assert!(service_dacl_sddl(&[io], CLIENT, true).is_err());
    }

    #[test]
    fn the_status_file_names_mode_and_window() {
        let w = status_json("telegram", Mode::Write, Some(1_700_000_000), "available", 1_699_999_000);
        assert_eq!(
            w,
            r#"{"backend":"telegram","mode":"write","until":"2023-11-14T22:13:20Z","arming":"available","changed":"2023-11-14T21:56:40Z"}"#
        );
        assert!(status_json("telegram", Mode::Read, None, "available", 0).contains(r#""until":null"#));
    }

    // Two targets, a backend's write window and a hand-out's window, each honour only their own file's nonce.
    #[test]
    fn an_arm_opens_one_target_and_a_nonce_is_honoured_only_where_it_was_written() {
        let mut backend = ArmState::new(HashSet::new());
        let mut handout = ArmState::new(HashSet::new());
        // Arming the hand-out leaves the backend in read mode, and the reverse.
        assert!(handout.on_arm(Some(&file(N1, 5000)), 1000, CEILING).end_session);
        assert_eq!(handout.mode(), Mode::Write);
        assert_eq!(backend.mode(), Mode::Read);
        // The same nonce copied into the backend's file is known elsewhere, so the service never hands it to on_arm.
        assert!(known_elsewhere(N1, [&handout]));
        assert!(!known_elsewhere(N2, [&handout]));
        backend.on_arm(Some(&file(N2, 5000)), 1000, CEILING);
        assert_eq!(backend.mode(), Mode::Write);
        assert_eq!(handout.nonce(), Some(N1));
        // A disarm reaches every target; each retired nonce is noted in the other, and never comes back there either.
        let a = handout.on_disarm();
        let b = backend.on_disarm();
        for n in &a.retired {
            backend.note_retired(n);
        }
        for n in &b.retired {
            handout.note_retired(n);
        }
        assert!(!backend.on_arm(Some(&file(N1, 5000)), 1100, CEILING).end_session);
        assert!(!handout.on_arm(Some(&file(N2, 5000)), 1100, CEILING).end_session);
        assert_eq!((backend.mode(), handout.mode()), (Mode::Read, Mode::Read));
        // Each target clamps to its own ceiling: a short one for the hand-out.
        let mut short = ArmState::new(HashSet::new());
        short.on_arm(Some(&file("00000000000000000000000000000001", 1000 + CEILING)), 1000, 15 * 60);
        assert_eq!(short.until(), Some(1000 + 15 * 60));
    }

    #[test]
    fn a_start_retires_the_arm_it_finds() {
        let mut s = ArmState::new(HashSet::new());
        let f = file(N1, 10_000);
        let step = s.on_start(Some(&f));
        assert_eq!(step.retired, vec![N1.to_string()]);
        assert!(!s.on_arm(Some(&f), 1000, CEILING).end_session);
        assert_eq!(s.mode(), Mode::Read);
        assert!(s.on_start(None).retired.is_empty());
    }
}
