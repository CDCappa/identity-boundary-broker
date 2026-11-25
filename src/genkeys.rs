//! Keys the service generates itself.
//!
//! An ssh-agent backend's conf may name a `generated-key` slot instead of an imported `key`. Nobody knows a generated
//! key's fingerprint when the conf is signed, so its pin cannot live in the conf. The generation writes the pin into
//! `secrets\generated-keys` (the ledger), and every later start checks the seed against it. Four rules hold:
//!
//! - a seed is generated only when neither its blob nor its ledger line exists; any other combination refuses, so a
//!   key never changes silently between starts, and a key that was imported into a generated slot never loads;
//! - an unreadable or unparseable ledger refuses, and is never read as "no ledger";
//! - a failed call to the system's random generator refuses, with no fallback source;
//! - the ledger, the blob and the public lines are each written beside their target and renamed over it.
//!
//! Every generation and every retirement appends one line to `status\<backend>.keys`, the one folder the client user
//! can read. The line is written BEFORE the key, so a crash can leave a record of a key
//! that never took effect, never a key with no record. Without that folder nothing is generated and the backend does
//! not start. The record is for the developer: the service, SYSTEM and Administrators can rewrite it, and they are the
//! principals who can already replace the key.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::Path;
use std::ptr::null_mut;

use windows_sys::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};

use crate::config::{is_env_name, is_fingerprint, GeneratedSlot};
use crate::seedkeys::{fingerprint, public_blob, public_key_of, wipe};

/// The ledger, in `secrets\`: one `STORED_NAME SHA256:<fingerprint>` line per generated key.
pub const LEDGER: &str = "generated-keys";
/// The public halves, in `secrets\`: one `STORED_NAME ssh-ed25519 <base64> <comment>` line per generated key.
pub const PUBLIC: &str = "generated-keys.pub";

/// One ledger line: the stored name and the fingerprint its seed must derive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerEntry {
    pub store: String,
    pub fingerprint: String,
}

/// What the start does with one slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    /// Neither the blob nor the ledger line exists: generate the key.
    Generate,
    /// Both exist: load the blob and require this fingerprint.
    Load(String),
}

/// The ledger's text, judged whole: a malformed line, a bad stored name or fingerprint, or a stored name given twice
/// refuses the whole file.
pub fn parse_ledger(text: &str) -> Result<Vec<LedgerEntry>, String> {
    let mut out: Vec<LedgerEntry> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        let words: Vec<&str> = line.split(' ').collect();
        let [store, fp] = words[..] else {
            return Err(format!("ledger line {n} is not `STORED_NAME SHA256:<fingerprint>`"));
        };
        if !is_env_name(store) || !is_fingerprint(fp) {
            return Err(format!("ledger line {n} is not `STORED_NAME SHA256:<fingerprint>`"));
        }
        if out.iter().any(|e| e.store.eq_ignore_ascii_case(store)) {
            return Err(format!("ledger line {n}: the stored name {store} is given twice"));
        }
        out.push(LedgerEntry { store: store.into(), fingerprint: fp.into() });
    }
    Ok(out)
}

pub fn format_ledger(entries: &[LedgerEntry]) -> String {
    entries.iter().map(|e| format!("{} {}\n", e.store, e.fingerprint)).collect()
}

/// The ledger as found. Only a file that does not exist reads as empty; a file that exists and cannot be read, is not
/// UTF-8 or does not parse refuses (condition 1).
pub fn read_ledger(secrets: &Path) -> Result<Vec<LedgerEntry>, String> {
    let path = secrets.join(LEDGER);
    match fs::read(&path) {
        Ok(bytes) => {
            let text = String::from_utf8(bytes).map_err(|_| format!("{}: the ledger is not UTF-8", path.display()))?;
            parse_ledger(&text).map_err(|e| format!("{}: {e}; refusing to start", path.display()))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("{}: the ledger exists and cannot be read ({e}); refusing to start", path.display())),
    }
}

/// The plan for one slot, from whether its blob exists and what the ledger holds.
pub fn plan(store: &str, blob_exists: bool, ledger: &[LedgerEntry]) -> Result<Plan, String> {
    let line = ledger.iter().find(|e| e.store.eq_ignore_ascii_case(store));
    match (line, blob_exists) {
        (Some(e), true) => Ok(Plan::Load(e.fingerprint.clone())),
        (None, false) => Ok(Plan::Generate),
        (Some(e), false) => Err(format!(
            "generated key {store} ({}) is lost: the ledger names it and its seed is gone; refusing to start. \
             An administrator runs `broker ssh-key regenerate --backend <name> --key {store}`, then replaces the \
             key at its server",
            e.fingerprint
        )),
        (None, true) => Err(format!(
            "generated key {store}: a seed is stored under that name and the ledger has no line for it; a generated \
             slot holds only a key this service generated, never an imported one; refusing to start"
        )),
    }
}

/// Fills `buf` from the system's preferred random generator. Anything but success refuses (condition 2).
pub fn system_random(buf: &mut [u8]) -> Result<(), String> {
    let status = unsafe { BCryptGenRandom(null_mut(), buf.as_mut_ptr(), buf.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    if status != 0 {
        return Err(format!("BCryptGenRandom failed (0x{status:08x}); no key is generated"));
    }
    Ok(())
}

/// Standard base64 with its padding, as an OpenSSH public key line carries it.
fn b64_padded(data: &[u8]) -> String {
    let mut s = crate::b64::encode_unpadded(data);
    while s.len() % 4 != 0 {
        s.push('=');
    }
    s
}

/// A key's public line as `authorized_keys` and Bitbucket take it, and its fingerprint.
pub fn public_line(public: &[u8; 32], comment: &str) -> Result<(String, String), String> {
    let blob = public_blob(public);
    Ok((format!("ssh-ed25519 {} {comment}", b64_padded(&blob)), fingerprint(&blob)?))
}

/// Writes `bytes` beside `dir\name` and renames it over the target, so a crash never leaves half a file (condition 3).
pub fn write_replacing(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), String> {
    let target = dir.join(name);
    let staged = dir.join(format!("{name}.new"));
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&staged)
        .and_then(|mut f| f.write_all(bytes).and_then(|_| f.sync_all()))
        .map_err(|e| format!("{}: {e}", staged.display()))?;
    fs::rename(&staged, &target).map_err(|e| format!("{}: {e}", target.display()))
}

/// Appends one record line to `status\<backend>.keys`: the time, the act, the stored name and the fingerprint.
pub fn append_record(status: &Path, backend: &str, when: &str, act: &str, store: &str, fp: &str) -> Result<(), String> {
    let path = status.join(format!("{backend}.keys"));
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .and_then(|mut f| f.write_all(format!("{when} {act} {store} {fp}\n").as_bytes()).and_then(|_| f.sync_all()))
        .map_err(|e| format!("{}: cannot write the key record ({e}); no key is changed", path.display()))
}

/// The public lines of every generated key, from `secrets\generated-keys.pub`: `(store, line)`. A missing file reads
/// as empty; a malformed one refuses.
pub fn read_public(secrets: &Path) -> Result<Vec<(String, String)>, String> {
    let path = secrets.join(PUBLIC);
    let text = match fs::read(&path) {
        Ok(b) => String::from_utf8(b).map_err(|_| format!("{}: not UTF-8", path.display()))?,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    text.lines()
        .map(|l| match l.split_once(' ') {
            Some((store, line)) if is_env_name(store) => Ok((store.to_string(), line.to_string())),
            _ => Err(format!("{}: a line is not `STORED_NAME <public key line>`", path.display())),
        })
        .collect()
}

fn format_public(lines: &[(String, String)]) -> String {
    lines.iter().map(|(s, l)| format!("{s} {l}\n")).collect()
}

/// The fingerprint of an OpenSSH `ssh-ed25519 <base64> <comment>` line, so `show` can hold it against the ledger.
pub fn fingerprint_of_line(line: &str) -> Result<String, String> {
    let mut parts = line.split(' ');
    let (Some("ssh-ed25519"), Some(b64)) = (parts.next(), parts.next()) else {
        return Err("a public line is not `ssh-ed25519 <base64> <comment>`".into());
    };
    let blob = crate::b64::decode(b64.trim_end_matches('=')).map_err(|e| format!("a public line: {e}"))?;
    fingerprint(&blob)
}

/// What a start needs to hand the store: protect a seed's 64 hex digits with the service's key.
pub type Protect<'a> = &'a dyn Fn(&[u8]) -> Result<Vec<u8>, String>;
/// The random source; `system_random` in the service, a failing one in a test.
pub type Random<'a> = &'a dyn Fn(&mut [u8]) -> Result<(), String>;

/// Brings every generated slot of `backend` to a loadable state and returns the pin each one must meet.
///
/// `status` is the verified `status\` folder, `None` when it is absent or failed its judge: then nothing is generated
/// and the backend does not start. Every slot is planned before anything is written, so one refusing
/// slot writes nothing for the others. `lifecycle` receives one line per generation for `broker.log`.
#[allow(clippy::too_many_arguments)]
pub fn prepare(
    secrets: &Path,
    status: Option<&Path>,
    backend: &str,
    slots: &[GeneratedSlot],
    when: &str,
    protect: Protect,
    random: Random,
    lifecycle: &mut dyn FnMut(&str),
) -> Result<Vec<LedgerEntry>, String> {
    if slots.is_empty() {
        return Ok(Vec::new());
    }
    let status = status.ok_or_else(|| {
        format!(
            "backend {backend} declares a generated key and the status folder, where every key change is recorded, \
             is missing or failed its check; nothing is generated and the backend does not start"
        )
    })?;
    let mut ledger = read_ledger(secrets)?;
    let plans: Vec<Plan> = slots
        .iter()
        .map(|s| blob_exists(secrets, &s.store).and_then(|exists| plan(&s.store, exists, &ledger)))
        .collect::<Result<_, _>>()?;

    let mut public = read_public(secrets)?;
    let mut pins = Vec::new();
    for (slot, p) in slots.iter().zip(plans) {
        match p {
            Plan::Load(fp) => pins.push(LedgerEntry { store: slot.store.clone(), fingerprint: fp }),
            Plan::Generate => {
                let mut seed = [0u8; 32];
                let drawn = draw_key(slot, protect, random, &mut seed);
                wipe(&mut seed);
                let (fp, line, blob) = drawn?;
                // The writes run in the order whose every crash point has a remedy: a crash before the
                // ledger leaves nothing to load and the next start generates; a crash after the ledger and before the
                // blob reads as "lost", which `regenerate` repairs. The blob goes last.
                append_record(status, backend, when, "generated", &slot.store, &fp)?;
                ledger.retain(|e| !e.store.eq_ignore_ascii_case(&slot.store));
                ledger.push(LedgerEntry { store: slot.store.clone(), fingerprint: fp.clone() });
                write_replacing(secrets, LEDGER, format_ledger(&ledger).as_bytes())?;
                public.retain(|(s, _)| !s.eq_ignore_ascii_case(&slot.store));
                public.push((slot.store.clone(), line));
                write_replacing(secrets, PUBLIC, format_public(&public).as_bytes())?;
                write_replacing(secrets, &format!("{}.dpapi", slot.store), &blob)?;
                lifecycle(&format!("generated key {} ({fp}) for backend {backend}", slot.store));
                pins.push(LedgerEntry { store: slot.store.clone(), fingerprint: fp });
            }
        }
    }
    Ok(pins)
}

/// Whether a slot's blob exists. Only `NotFound` reads as absent: a blob that exists and cannot be queried refuses,
/// or the plan would generate over it: the same rule as the unreadable ledger, on the other input.
fn blob_exists(secrets: &Path, store: &str) -> Result<bool, String> {
    let path = secrets.join(format!("{store}.dpapi"));
    path.try_exists().map_err(|e| format!("{}: cannot tell whether it exists ({e}); refusing to start", path.display()))
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// One key drawn in memory, nothing written: the random seed, its public line and fingerprint, and the blob its 64 hex
/// digits protect into. A DPAPI failure therefore happens before any write. The caller wipes `seed` on every path.
fn draw_key(slot: &GeneratedSlot, protect: Protect, random: Random, seed: &mut [u8; 32]) -> Result<(String, String, Vec<u8>), String> {
    random(seed)?;
    let (line, fp) = public_line(&public_key_of(seed)?, &slot.comment)?;
    // Encoded into one preallocated buffer, so no short-lived string holds a piece of the seed.
    let mut hex = Vec::with_capacity(64);
    for b in seed.iter() {
        hex.push(HEX[(b >> 4) as usize]);
        hex.push(HEX[(b & 0x0f) as usize]);
    }
    let blob = protect(&hex);
    wipe(&mut hex);
    Ok((fp, line, blob?))
}

/// Retires one generated key (the elevated `broker ssh-key regenerate`): records it, then removes its blob, its ledger
/// line and its public line, so the next start generates a new one. Returns the retired fingerprint.
pub fn retire(secrets: &Path, status: &Path, backend: &str, store: &str, when: &str) -> Result<String, String> {
    let mut ledger = read_ledger(secrets)?;
    let fp = ledger
        .iter()
        .find(|e| e.store.eq_ignore_ascii_case(store))
        .map(|e| e.fingerprint.clone())
        .ok_or_else(|| format!("the ledger has no generated key {store}"))?;
    append_record(status, backend, when, "retired", store, &fp)?;
    let blob = secrets.join(format!("{store}.dpapi"));
    match fs::remove_file(&blob) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", blob.display())),
    }
    ledger.retain(|e| !e.store.eq_ignore_ascii_case(store));
    write_replacing(secrets, LEDGER, format_ledger(&ledger).as_bytes())?;
    let mut public = read_public(secrets)?;
    public.retain(|(s, _)| !s.eq_ignore_ascii_case(store));
    write_replacing(secrets, PUBLIC, format_public(&public).as_bytes())?;
    Ok(fp)
}

/// The public line of every generated key in `slots`, each checked against the ledger: a missing or disagreeing line
/// refuses, so `show` never prints a key the ledger does not pin.
pub fn show(secrets: &Path, slots: &[GeneratedSlot]) -> Result<Vec<(String, String, String)>, String> {
    let ledger = read_ledger(secrets)?;
    let public = read_public(secrets)?;
    slots
        .iter()
        .map(|s| {
            let pin = ledger
                .iter()
                .find(|e| e.store.eq_ignore_ascii_case(&s.store))
                .ok_or_else(|| format!("generated key {} has not been generated yet; start the service first", s.store))?;
            let line = public
                .iter()
                .find(|(st, _)| st.eq_ignore_ascii_case(&s.store))
                .map(|(_, l)| l.clone())
                .ok_or_else(|| format!("generated key {}: no public line; refusing to print one", s.store))?;
            let fp = fingerprint_of_line(&line)?;
            if fp != pin.fingerprint {
                return Err(format!(
                    "generated key {}: the public line derives {fp} and the ledger pins {}; refusing to print it",
                    s.store, pin.fingerprint
                ));
            }
            Ok((s.store.clone(), fp, line))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    // RFC 8032 section 7.1, TEST 1, and its fingerprint computed outside this crate (see `seedkeys`).
    const T1_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const T1_FINGERPRINT: &str = "SHA256:bbXpuKG6zhzdmnxq256TlqzFBzRl2f6OOg722cYNbU8";

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    struct Scratch {
        root: PathBuf,
    }
    impl Scratch {
        fn new(tag: &str) -> Scratch {
            let root = std::env::temp_dir().join(format!("ibb-genkeys-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(root.join("secrets")).unwrap();
            fs::create_dir_all(root.join("status")).unwrap();
            Scratch { root }
        }
        fn secrets(&self) -> PathBuf {
            self.root.join("secrets")
        }
        fn status(&self) -> PathBuf {
            self.root.join("status")
        }
        fn record(&self) -> String {
            fs::read_to_string(self.status().join("dev.keys")).unwrap_or_default()
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    /// A stand-in for DPAPI: reverses the bytes, so a test can read the seed back and see it is not stored plain.
    fn protect(b: &[u8]) -> Result<Vec<u8>, String> {
        Ok(b.iter().rev().copied().collect())
    }
    fn fixed(seed: &'static str) -> impl Fn(&mut [u8]) -> Result<(), String> {
        move |buf: &mut [u8]| {
            buf.copy_from_slice(&hex(seed));
            Ok(())
        }
    }
    fn slot() -> Vec<GeneratedSlot> {
        vec![GeneratedSlot { store: "DEV_SEED".into(), comment: "example-dev".into() }]
    }
    /// Runs one start over the scratch store; returns the pins and the lifecycle lines it wrote.
    fn run_logged(s: &Scratch, status: bool, random: Random) -> (Result<Vec<LedgerEntry>, String>, Vec<String>) {
        let st = s.status();
        let mut lines = Vec::new();
        let r = prepare(&s.secrets(), status.then_some(st.as_path()), "dev", &slot(), "T", &protect, random, &mut |l| {
            lines.push(l.to_string())
        });
        (r, lines)
    }
    fn run(s: &Scratch, status: bool, random: Random) -> Result<Vec<LedgerEntry>, String> {
        run_logged(s, status, random).0
    }

    #[test]
    fn a_first_start_generates_records_and_pins_and_a_second_loads_the_same_key() {
        let s = Scratch::new("first");
        let (pins, lines) = run_logged(&s, true, &fixed(T1_SEED));
        let pins = pins.unwrap();
        assert_eq!(lines, vec![format!("generated key DEV_SEED ({T1_FINGERPRINT}) for backend dev")]);
        assert_eq!(pins, vec![LedgerEntry { store: "DEV_SEED".into(), fingerprint: T1_FINGERPRINT.into() }]);
        assert_eq!(fs::read_to_string(s.secrets().join(LEDGER)).unwrap(), format!("DEV_SEED {T1_FINGERPRINT}\n"));
        assert_eq!(s.record(), format!("T generated DEV_SEED {T1_FINGERPRINT}\n"));
        // The blob is the protected hex, never the plain hex.
        let blob = fs::read(s.secrets().join("DEV_SEED.dpapi")).unwrap();
        assert_ne!(blob, T1_SEED.as_bytes());
        assert_eq!(blob.iter().rev().copied().collect::<Vec<u8>>(), T1_SEED.as_bytes());
        // No staged file is left behind.
        for e in fs::read_dir(s.secrets()).unwrap() {
            assert!(!e.unwrap().file_name().to_string_lossy().ends_with(".new"));
        }

        let never = |_: &mut [u8]| -> Result<(), String> { panic!("a second start generated") };
        let (again, lines) = run_logged(&s, true, &never);
        assert_eq!(again.unwrap(), pins);
        assert!(lines.is_empty(), "a load writes no lifecycle line");
        assert_eq!(s.record().lines().count(), 1, "a load writes no record");
    }

    #[test]
    fn show_prints_the_line_only_when_it_agrees_with_the_ledger() {
        let s = Scratch::new("show");
        run(&s, true, &fixed(T1_SEED)).unwrap();
        let shown = show(&s.secrets(), &slot()).unwrap();
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0].1, T1_FINGERPRINT);
        assert!(shown[0].2.starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI") && shown[0].2.ends_with(" example-dev"));
        assert_eq!(fingerprint_of_line(&shown[0].2).unwrap(), T1_FINGERPRINT);

        // A swapped public line (another key) is refused, never printed.
        let (other, _) = public_line(&[9u8; 32], "example-dev").unwrap();
        fs::write(s.secrets().join(PUBLIC), format!("DEV_SEED {other}\n")).unwrap();
        assert!(show(&s.secrets(), &slot()).unwrap_err().contains("refusing to print"));
    }

    #[test]
    fn without_the_status_folder_nothing_is_generated_and_the_start_refuses() {
        let s = Scratch::new("nostatus");
        let e = run(&s, false, &fixed(T1_SEED)).unwrap_err();
        assert!(e.contains("status folder"), "{e}");
        assert!(!s.secrets().join("DEV_SEED.dpapi").exists(), "a blob was written");
        assert!(!s.secrets().join(LEDGER).exists());
    }

    #[test]
    fn an_unreadable_ledger_refuses_and_never_reads_as_absent() {
        let s = Scratch::new("badledger");
        // Exists, does not parse, and the blob is gone: the case that would silently issue a new key.
        fs::write(s.secrets().join(LEDGER), "DEV_SEED not-a-fingerprint\n").unwrap();
        let e = run(&s, true, &fixed(T1_SEED)).unwrap_err();
        assert!(e.contains("refusing to start"), "{e}");
        assert!(!s.secrets().join("DEV_SEED.dpapi").exists());
        assert_eq!(s.record(), "");
        // Not UTF-8 refuses too.
        fs::write(s.secrets().join(LEDGER), [0xff, 0xfe]).unwrap();
        assert!(run(&s, true, &fixed(T1_SEED)).unwrap_err().contains("not UTF-8"));
        // A directory where the ledger should be cannot be read: refused, not taken for absent.
        fs::remove_file(s.secrets().join(LEDGER)).unwrap();
        fs::create_dir(s.secrets().join(LEDGER)).unwrap();
        assert!(run(&s, true, &fixed(T1_SEED)).unwrap_err().contains("cannot be read"));
    }

    #[test]
    fn a_failed_random_generator_refuses_with_no_fallback() {
        let s = Scratch::new("rng");
        let broken = |_: &mut [u8]| -> Result<(), String> { Err("BCryptGenRandom failed (0xc0000001)".into()) };
        let e = run(&s, true, &broken).unwrap_err();
        assert!(e.contains("BCryptGenRandom failed"), "{e}");
        assert!(!s.secrets().join("DEV_SEED.dpapi").exists());
        assert!(!s.secrets().join(LEDGER).exists());
        assert_eq!(s.record(), "");
    }

    #[test]
    fn a_lost_key_refuses_and_an_imported_seed_in_a_generated_slot_refuses() {
        let s = Scratch::new("lost");
        run(&s, true, &fixed(T1_SEED)).unwrap();
        fs::remove_file(s.secrets().join("DEV_SEED.dpapi")).unwrap();
        assert!(run(&s, true, &fixed(T1_SEED)).unwrap_err().contains("is lost"));

        let t = Scratch::new("imported");
        fs::write(t.secrets().join("DEV_SEED.dpapi"), b"x").unwrap();
        assert!(run(&t, true, &fixed(T1_SEED)).unwrap_err().contains("never an imported one"));
    }

    #[test]
    fn a_blob_write_that_fails_after_the_ledger_reads_as_lost_and_regenerate_repairs_it() {
        let s = Scratch::new("crash");
        // A directory where the blob's staged copy goes makes the blob's write fail after the ledger and the public
        // line are written: the crash point between the ledger and the blob.
        let staged = s.secrets().join("DEV_SEED.dpapi.new");
        fs::create_dir(&staged).unwrap();
        assert!(run(&s, true, &fixed(T1_SEED)).is_err());
        assert_eq!(fs::read_to_string(s.secrets().join(LEDGER)).unwrap(), format!("DEV_SEED {T1_FINGERPRINT}\n"));
        assert!(!s.secrets().join("DEV_SEED.dpapi").exists());
        fs::remove_dir(&staged).unwrap();

        assert!(run(&s, true, &fixed(T1_SEED)).unwrap_err().contains("is lost"));
        assert_eq!(retire(&s.secrets(), &s.status(), "dev", "DEV_SEED", "U").unwrap(), T1_FINGERPRINT);
        let other = "0000000000000000000000000000000000000000000000000000000000000002";
        let pins = run(&s, true, &fixed(other)).unwrap();
        assert_ne!(pins[0].fingerprint, T1_FINGERPRINT);
        assert!(s.secrets().join("DEV_SEED.dpapi").exists());
    }

    #[test]
    fn a_failed_protect_writes_nothing() {
        let s = Scratch::new("dpapi");
        let st = s.status();
        let failing = |_: &[u8]| -> Result<Vec<u8>, String> { Err("CryptProtectData failed (error 5)".into()) };
        let e = prepare(&s.secrets(), Some(st.as_path()), "dev", &slot(), "T", &failing, &fixed(T1_SEED), &mut |_| {})
            .unwrap_err();
        assert!(e.contains("CryptProtectData"), "{e}");
        assert!(fs::read_dir(s.secrets()).unwrap().next().is_none(), "something was written before the protect");
        assert_eq!(s.record(), "");
    }

    #[test]
    fn regenerate_records_retires_and_the_next_start_makes_a_different_key() {
        let s = Scratch::new("regen");
        run(&s, true, &fixed(T1_SEED)).unwrap();
        assert_eq!(retire(&s.secrets(), &s.status(), "dev", "DEV_SEED", "U").unwrap(), T1_FINGERPRINT);
        assert!(!s.secrets().join("DEV_SEED.dpapi").exists());
        assert_eq!(fs::read_to_string(s.secrets().join(LEDGER)).unwrap(), "");
        let other = "0000000000000000000000000000000000000000000000000000000000000001";
        let pins = run(&s, true, &fixed(other)).unwrap();
        assert_ne!(pins[0].fingerprint, T1_FINGERPRINT);
        let record: Vec<String> = s.record().lines().map(String::from).collect();
        assert_eq!(record[0], format!("T generated DEV_SEED {T1_FINGERPRINT}"));
        assert_eq!(record[1], format!("U retired DEV_SEED {T1_FINGERPRINT}"));
        assert_eq!(record[2], format!("T generated DEV_SEED {}", pins[0].fingerprint));
        assert!(retire(&s.secrets(), &s.status(), "dev", "NOT_THERE", "V").unwrap_err().contains("no generated key"));
    }

    #[test]
    fn the_ledger_parser_refuses_what_it_cannot_judge() {
        assert_eq!(parse_ledger("").unwrap(), vec![]);
        for bad in [
            "DEV_SEED".to_string(),
            format!("DEV_SEED {T1_FINGERPRINT} extra"),
            format!("dev-seed {T1_FINGERPRINT}"),
            "DEV_SEED SHA256:short".to_string(),
            format!("DEV_SEED {T1_FINGERPRINT}\ndev_seed {T1_FINGERPRINT}"),
            format!("DEV_SEED  {T1_FINGERPRINT}"),
        ] {
            assert!(parse_ledger(&bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn the_system_random_generator_fills_the_buffer() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        system_random(&mut a).unwrap();
        system_random(&mut b).unwrap();
        assert_ne!(a, [0u8; 32]);
        assert_ne!(a, b);
    }
}
