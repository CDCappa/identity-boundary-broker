//! The broker's configuration, read from the install tree, which only administrators can write.
//!
//! `<root>\broker.conf`:
//!
//! ```text
//! client-sid = S-1-5-21-...        # the one user whose processes may connect (written by the installer)
//! arm-ceiling-minutes = 120         # optional: the longest write window `broker arm` may open (the `arm` module)
//! ```
//!
//! `<root>\backends\<backend>.conf`, one per pipe:
//!
//! ```text
//! program = <absolute path under the install root>
//! arg = -I                          # repeated, in order
//! env = NAME=value                  # repeated; the names the broker builds itself are refused
//! secret = NAME                     # repeated; injected from the service's own store
//! secret = NAME from STORED_NAME    # the same, from the value stored under another name
//! secret = NAME from STORED_NAME public  # a value its protocol publishes: injected, but free to cross the pipe
//! allow-method = resources/list     # repeated; added to the default method list
//! deny-tool = share_drive_file      # repeated
//! max-sessions = 4                  # concurrent clients, each with its own backend process
//! max-line-bytes = 33554432         # the largest single message accepted in either direction
//! armed-env = NAME=value            # optional: while armed, sessions start with this value of an `env` NAME
//! ```
//!
//! A backend with `armed-env` can be armed (the `arm` module): its `env` must name the same variable, which holds the
//! value sessions start with while disarmed, and it serves one session at a time (`max-sessions = 1`), because the
//! mode is chosen when a session starts and one backend credential serves one connection.
//!
//! `<root>\backends\<backend>.json`, optional, is a parameter file for the backend's own program, named to it by an
//! `arg`; it is not read here.
//!
//! A line is `key = value`; `#` starts a comment only at the start of a line. Unknown keys, duplicates of
//! single-valued keys and malformed values are errors.

use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::policy::Policy;

/// Environment variables the broker sets for every backend; a backend configuration cannot set them. All but the
/// last three (`TEMP_ENV`) come from the service's own profile.
pub const BUILT_ENV: &[&str] = &[
    "SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "PATH", "USERPROFILE", "HOME", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP",
    "TMPDIR",
];

/// The tail of `BUILT_ENV` that names a temporary folder. Each backend's is its own data folder, never the service
/// profile's `Temp`, which every backend would share: a file a program writes there and moves into its own folder only
/// once complete would otherwise sit outside that folder, where another backend can reach it, whenever the program
/// dies in between. `TMPDIR` is set too because Python's `tempfile` prefers it to the other two.
pub const TEMP_ENV: &[&str] = &["TEMP", "TMP", "TMPDIR"];

pub const DEFAULT_MAX_SESSIONS: usize = 4;
pub const MAX_MAX_SESSIONS: usize = 64;
pub const DEFAULT_MAX_LINE_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_MAX_LINE_BYTES: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerConfig {
    pub client_sid: String,
    /// The longest write window, in minutes (`crate::arm::DEFAULT_CEILING_MINUTES` when not given).
    pub arm_ceiling_minutes: u64,
}

/// A secret injected into a backend: the environment variable `var` receives the value stored as `store`.
///
/// `public` marks a value its own protocol publishes, so it may cross the pipe: an OAuth client ID travels in every
/// consent URL the user is sent to (RFC 6749 section 4.1.1). Only a name ending in [`PUBLIC_SUFFIX`] may carry it,
/// and the broker refuses to start when the stored value does not have that identifier's shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Secret {
    pub var: String,
    pub store: String,
    pub public: bool,
}

/// The one name ending a `public` secret may have, on both the variable and the stored name.
pub const PUBLIC_SUFFIX: &str = "_CLIENT_ID";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendConfig {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub secrets: Vec<Secret>,
    pub policy: Policy,
    pub max_sessions: usize,
    pub max_line_bytes: usize,
    /// `armed-env`: the variable and the value it takes while the backend is armed. `None`: it cannot be armed.
    pub armed_env: Option<(String, String)>,
    /// `isolation = lpac`: the backend starts inside its own less-privileged AppContainer, with an environment built
    /// from nothing (its `env` and secrets, `LOCALAPPDATA` and `SystemRoot`) and no handle but its three streams. It
    /// is the shape for a backend the machine's administrator admitted without a review of its code.
    pub contained: bool,
}

impl BackendConfig {
    /// The `env` entries a session starts with in write mode: `env` with the armed variable's value replaced.
    pub fn armed_env_entries(&self) -> Option<Vec<(String, String)>> {
        let (name, value) = self.armed_env.as_ref()?;
        Some(
            self.env
                .iter()
                .map(|(k, v)| if k.eq_ignore_ascii_case(name) { (k.clone(), value.clone()) } else { (k.clone(), v.clone()) })
                .collect(),
        )
    }
}

fn lines(text: &str) -> impl Iterator<Item = (usize, Result<(&str, &str), String>)> {
    text.lines().enumerate().filter_map(|(n, raw)| {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            return None;
        }
        let n = n + 1;
        Some((
            n,
            match line.split_once('=') {
                Some((k, v)) if !k.trim().is_empty() => Ok((k.trim(), v.trim())),
                _ => Err(format!("line {n}: expected `key = value`")),
            },
        ))
    })
}

/// An environment variable name: ASCII letters, digits and underscores, not starting with a digit.
pub fn is_env_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.as_bytes()[0].is_ascii_digit()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_built(name: &str) -> bool {
    BUILT_ENV.iter().any(|b| b.eq_ignore_ascii_case(name))
}

/// True when `p` is absolute, has no `.` or `..` component, and lies under `root`, compared case-insensitively as
/// Windows compares paths.
pub fn is_under(root: &Path, p: &Path) -> bool {
    if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
        return false;
    }
    let mut pc = p.components();
    for rc in root.components() {
        match pc.next() {
            Some(c) if c.as_os_str().to_string_lossy().eq_ignore_ascii_case(&rc.as_os_str().to_string_lossy()) => {}
            _ => return false,
        }
    }
    pc.next().is_some()
}

fn number(n: usize, key: &str, v: &str, max: usize) -> Result<usize, String> {
    match v.parse::<usize>() {
        Ok(x) if (1..=max).contains(&x) => Ok(x),
        _ => Err(format!("line {n}: {key} must be a whole number from 1 to {max}")),
    }
}

pub fn parse_broker(text: &str) -> Result<BrokerConfig, String> {
    let mut client_sid = None;
    let mut ceiling = None;
    for (n, kv) in lines(text) {
        let (k, v) = kv?;
        match k {
            "client-sid" => {
                if client_sid.is_some() {
                    return Err(format!("line {n}: client-sid given twice"));
                }
                if !v.starts_with("S-1-") || !v[4..].bytes().all(|b| b.is_ascii_digit() || b == b'-') {
                    return Err(format!("line {n}: client-sid is not a SID string"));
                }
                client_sid = Some(v.to_string());
            }
            "arm-ceiling-minutes" => {
                if ceiling.is_some() {
                    return Err(format!("line {n}: arm-ceiling-minutes given twice"));
                }
                ceiling = Some(number(n, k, v, crate::arm::MAX_CEILING_MINUTES as usize)? as u64);
            }
            _ => return Err(format!("line {n}: unknown key `{k}`")),
        }
    }
    Ok(BrokerConfig {
        client_sid: client_sid.ok_or("client-sid is missing")?,
        arm_ceiling_minutes: ceiling.unwrap_or(crate::arm::DEFAULT_CEILING_MINUTES),
    })
}

pub fn parse_backend(text: &str, root: &Path) -> Result<BackendConfig, String> {
    let mut program = None;
    let mut args = Vec::new();
    let mut env: Vec<(String, String)> = Vec::new();
    let mut secrets: Vec<Secret> = Vec::new();
    let mut policy = Policy::default();
    let mut max_sessions = None;
    let mut max_line_bytes = None;
    let mut armed_env: Option<(String, String)> = None;
    let mut contained = None;

    for (n, kv) in lines(text) {
        let (k, v) = kv?;
        match k {
            "program" => {
                if program.is_some() {
                    return Err(format!("line {n}: program given twice"));
                }
                let p = PathBuf::from(v);
                if !is_under(root, &p) {
                    return Err(format!("line {n}: program must be an absolute path under {}", root.display()));
                }
                program = Some(p);
            }
            "arg" => args.push(v.to_string()),
            "env" => {
                let (name, value) = v.split_once('=').ok_or(format!("line {n}: env must be NAME=value"))?;
                let name = name.trim();
                if !is_env_name(name) {
                    return Err(format!("line {n}: `{name}` is not an environment variable name"));
                }
                if is_built(name) {
                    return Err(format!("line {n}: {name} is set by the broker and cannot be configured"));
                }
                if env.iter().any(|(e, _)| e.eq_ignore_ascii_case(name)) || secrets.iter().any(|s| s.var.eq_ignore_ascii_case(name)) {
                    return Err(format!("line {n}: {name} is given twice"));
                }
                env.push((name.to_string(), value.trim().to_string()));
            }
            "secret" => {
                let words: Vec<&str> = v.split_whitespace().collect();
                let (var, store, public) = match words[..] {
                    [var] => (var, var, false),
                    [var, "public"] => (var, var, true),
                    [var, "from", store] => (var, store, false),
                    [var, "from", store, "public"] => (var, store, true),
                    _ => {
                        return Err(format!(
                            "line {n}: secret must be NAME or NAME from STORED_NAME, optionally followed by public"
                        ))
                    }
                };
                for name in [var, store] {
                    if !is_env_name(name) {
                        return Err(format!("line {n}: `{name}` is not an environment variable name"));
                    }
                    if public && !name.ends_with(PUBLIC_SUFFIX) {
                        return Err(format!("line {n}: only a name ending in {PUBLIC_SUFFIX} may be public, not {name}"));
                    }
                }
                if is_built(var) {
                    return Err(format!("line {n}: {var} is set by the broker and cannot be a secret"));
                }
                if env.iter().any(|(e, _)| e.eq_ignore_ascii_case(var)) || secrets.iter().any(|s| s.var.eq_ignore_ascii_case(var)) {
                    return Err(format!("line {n}: {var} is given twice"));
                }
                secrets.push(Secret { var: var.to_string(), store: store.to_string(), public });
            }
            "allow-method" => {
                if v.is_empty() || v.contains(char::is_whitespace) {
                    return Err(format!("line {n}: allow-method needs one method name"));
                }
                policy.allow_methods.push(v.to_string());
            }
            "deny-tool" => {
                if v.is_empty() || v.contains(char::is_whitespace) {
                    return Err(format!("line {n}: deny-tool needs one tool name"));
                }
                policy.deny_tools.push(v.to_string());
            }
            "max-sessions" => {
                if max_sessions.is_some() {
                    return Err(format!("line {n}: max-sessions given twice"));
                }
                max_sessions = Some(number(n, k, v, MAX_MAX_SESSIONS)?);
            }
            "max-line-bytes" => {
                if max_line_bytes.is_some() {
                    return Err(format!("line {n}: max-line-bytes given twice"));
                }
                max_line_bytes = Some(number(n, k, v, MAX_MAX_LINE_BYTES)?);
            }
            "armed-env" => {
                if armed_env.is_some() {
                    return Err(format!("line {n}: armed-env given twice"));
                }
                let (name, value) = v.split_once('=').ok_or(format!("line {n}: armed-env must be NAME=value"))?;
                let name = name.trim();
                if !is_env_name(name) {
                    return Err(format!("line {n}: `{name}` is not an environment variable name"));
                }
                armed_env = Some((name.to_string(), value.trim().to_string()));
            }
            "isolation" => {
                if contained.is_some() {
                    return Err(format!("line {n}: isolation given twice"));
                }
                if v != ISOLATION_LPAC {
                    return Err(format!("line {n}: isolation takes one value, {ISOLATION_LPAC}"));
                }
                contained = Some(true);
            }
            _ => return Err(format!("line {n}: unknown key `{k}`")),
        }
    }
    let contained = contained.unwrap_or(false);
    // Arming opens a backend's write path, which only a reviewed backend has.
    if contained && armed_env.is_some() {
        return Err("a backend with isolation cannot have armed-env".into());
    }
    if let Some((name, value)) = &armed_env {
        match env.iter().find(|(e, _)| e.eq_ignore_ascii_case(name)) {
            None => return Err(format!("armed-env names {name}, which no env line sets; the disarmed value must be explicit")),
            Some((_, read)) if read == value => {
                return Err(format!("armed-env gives {name} the value its env line already has, so arming changes nothing"))
            }
            Some(_) => {}
        }
        if max_sessions != Some(1) {
            return Err("a backend with armed-env must set max-sessions = 1".into());
        }
    }
    Ok(BackendConfig {
        program: program.ok_or("program is missing")?,
        args,
        env,
        secrets,
        policy,
        max_sessions: max_sessions.unwrap_or(DEFAULT_MAX_SESSIONS),
        max_line_bytes: max_line_bytes.unwrap_or(DEFAULT_MAX_LINE_BYTES),
        armed_env,
        contained,
    })
}

/// The one value `isolation` takes: a less-privileged AppContainer, which also ignores grants to
/// `ALL APPLICATION PACKAGES`.
pub const ISOLATION_LPAC: &str = "lpac";

/// The `kind` value of a backend that the service answers itself, the ssh-agent protocol.
pub const SSH_AGENT_KIND: &str = "ssh-agent";

/// An `ssh-agent` backend starts no process, so a session costs a thread and a buffer.
pub const DEFAULT_AGENT_SESSIONS: usize = 16;

/// One key an `ssh-agent` backend signs with: the stored name of its seed, the fingerprint its public key must have,
/// and the comment clients see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPin {
    pub store: String,
    pub fingerprint: String,
    pub comment: String,
}

/// One key the service generates itself: the stored name of its seed and the comment clients see.
/// The conf carries no fingerprint for it, because none exists when the conf is signed; the generation writes the pin
/// into the state tree's ledger (the `genkeys` module).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedSlot {
    pub store: String,
    pub comment: String,
}

/// `<root>\backends\<backend>.conf` with `kind = ssh-agent`:
///
/// ```text
/// kind = ssh-agent
/// key = STORED_NAME SHA256:<fingerprint> <comment>   # repeated; the seed imported under STORED_NAME
/// generated-key = STORED_NAME <comment>              # repeated; a seed the service generates under STORED_NAME
/// host-key = <base64 wire blob>                      # repeated; every host key the server publishes
/// max-sessions = 16
/// ```
///
/// An imported key's pin lives here, in the admin-only conf the typed manifest covers, so it changes only through a
/// signed install. A generated key's slot lives here too, so the set of keys stays a signed fact; its pin does not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshAgentConfig {
    pub keys: Vec<KeyPin>,
    pub generated: Vec<GeneratedSlot>,
    pub host_keys: Vec<Vec<u8>>,
    pub max_sessions: usize,
}

impl SshAgentConfig {
    /// Every stored name the backend's seeds live under, imported ones first.
    pub fn stores(&self) -> Vec<String> {
        self.keys.iter().map(|k| k.store.clone()).chain(self.generated.iter().map(|g| g.store.clone())).collect()
    }
}

/// The `kind` value of a conf that hands one stored value to a program the caller starts (the `handout` module).
pub const HANDOUT_KIND: &str = "handout";

/// `<root>\backends\<name>.conf` with `kind = handout`:
///
/// ```text
/// kind = handout
/// secret = STORED_NAME          # the one stored value this conf hands out
/// env = VARIABLE                # the one variable the started program receives it in
/// armed = yes                   # optional: handed out only while an elevated `broker arm --handout` window is open
/// arm-ceiling-minutes = 15      # required with `armed = yes`: the longest window that arm may open
/// ```
///
/// or, for a Windows service that reads the value at its own start:
///
/// ```text
/// kind = handout
/// secret = STORED_NAME
/// service = some-service        # the service whose virtual account `NT SERVICE\some-service` alone may ask
/// ```
///
/// The conf is the signed policy: a stored name is handed out only when one `kind = handout` conf names it, and the
/// variable, or the service, comes from here, never from the caller. A service conf takes no `env` and no window: the
/// value goes to the client's standard output, read by the service that started it, and a service restarts unattended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoutConfig {
    pub store: String,
    pub receiver: Receiver,
    /// `Some(ceiling in minutes)` when the value is handed out only inside an arm window.
    pub arm_ceiling_minutes: Option<u64>,
}

/// Who may ask for a hand-out, and how the value reaches the program that uses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Receiver {
    /// The install's client user; `handout.exe` starts one program with the value in this variable.
    Program { env: String },
    /// The virtual account of this Windows service alone; `handout.exe --name <n> --stdout` writes the value to its standard
    /// output for the service that started it.
    Service { name: String },
}

/// A service name a `service =` line may give: lowercase letters, digits and dashes, starting with a letter, at most
/// 64 characters. Narrower than Windows allows on purpose, so the name needs no quoting anywhere it is written.
pub fn is_service_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

pub fn parse_handout(text: &str) -> Result<HandoutConfig, String> {
    let (mut kind, mut store, mut env, mut service, mut armed, mut ceiling) = (false, None, None, None, None, None);
    for (n, kv) in lines(text) {
        let (k, v) = kv?;
        match k {
            "kind" => {
                if kind || v != HANDOUT_KIND {
                    return Err(format!("line {n}: kind must be given once, as {HANDOUT_KIND}"));
                }
                kind = true;
            }
            "secret" => {
                if store.is_some() {
                    return Err(format!("line {n}: a {HANDOUT_KIND} conf hands out one secret"));
                }
                if !is_env_name(v) {
                    return Err(format!("line {n}: `{v}` is not a stored name"));
                }
                store = Some(v.to_string());
            }
            "env" => {
                if env.is_some() {
                    return Err(format!("line {n}: env given twice"));
                }
                if !is_env_name(v) || is_built(v) {
                    return Err(format!("line {n}: `{v}` is not a variable the started program may receive"));
                }
                env = Some(v.to_string());
            }
            "service" => {
                if service.is_some() {
                    return Err(format!("line {n}: service given twice"));
                }
                if !is_service_name(v) {
                    return Err(format!("line {n}: `{v}` is not a service name (lowercase letters, digits and dashes)"));
                }
                service = Some(v.to_string());
            }
            "armed" => {
                if armed.is_some() || v != "yes" {
                    return Err(format!("line {n}: armed is given once, as yes"));
                }
                armed = Some(());
            }
            "arm-ceiling-minutes" => {
                if ceiling.is_some() {
                    return Err(format!("line {n}: arm-ceiling-minutes given twice"));
                }
                ceiling = Some(number(n, k, v, crate::arm::MAX_CEILING_MINUTES as usize)? as u64);
            }
            _ => return Err(format!("line {n}: `{k}` is not a key of a {HANDOUT_KIND} conf")),
        }
    }
    if !kind {
        return Err(format!("kind = {HANDOUT_KIND} is missing"));
    }
    let store = store.ok_or("secret is missing")?;
    let arm_ceiling_minutes = match (armed, ceiling) {
        (Some(()), Some(c)) => Some(c),
        (Some(()), None) => return Err("armed = yes needs arm-ceiling-minutes".into()),
        (None, Some(_)) => return Err("arm-ceiling-minutes without armed = yes arms nothing".into()),
        (None, None) => None,
    };
    let receiver = match (env, service) {
        (Some(env), None) => Receiver::Program { env },
        (None, Some(name)) => {
            // A service restarts by itself at any hour, so a window an operator must open would stop it.
            if arm_ceiling_minutes.is_some() {
                return Err("a service conf has no arm window: the service restarts unattended".into());
            }
            Receiver::Service { name }
        }
        (Some(_), Some(_)) => return Err("a conf names env or service, never both".into()),
        (None, None) => return Err("env is missing".into()),
    };
    Ok(HandoutConfig { store, receiver, arm_ceiling_minutes })
}

/// The `kind` a backend file declares, or `None` when it has no `kind` line (an MCP backend).
pub fn kind_of(text: &str) -> Result<Option<String>, String> {
    let mut kind = None;
    for (n, kv) in lines(text) {
        let (k, v) = kv?;
        if k == "kind" {
            if kind.is_some() {
                return Err(format!("line {n}: kind given twice"));
            }
            kind = Some(v.to_string());
        }
    }
    Ok(kind)
}

/// `SHA256:` and the unpadded base64 of 32 bytes, as `ssh-keygen -l` prints it.
pub(crate) fn is_fingerprint(s: &str) -> bool {
    s.strip_prefix("SHA256:").is_some_and(|b| b.len() == 43 && crate::b64::decode(b).is_ok_and(|d| d.len() == 32))
}

/// A host key blob of a type the `Binder` verifies, with exactly the fields that type has.
fn check_host_key(blob: &[u8]) -> Result<(), String> {
    let mut r = crate::agent::Reader::new(blob);
    match r.string()? {
        b"ssh-ed25519" => {
            if r.string()?.len() != 32 {
                return Err("an ssh-ed25519 key is not 32 bytes".into());
            }
        }
        b"ecdsa-sha2-nistp256" => {
            if r.string()? != b"nistp256" {
                return Err("an ecdsa-sha2-nistp256 key on another curve".into());
            }
            let q = r.string()?;
            if q.len() != 65 || q[0] != 4 {
                return Err("a P-256 point that is not 65 uncompressed bytes".into());
            }
        }
        b"ssh-rsa" => {
            r.string()?;
            if r.string()?.len() < 257 {
                return Err("an RSA modulus under 2048 bits".into());
            }
        }
        t => return Err(format!("host key type {:?} has no verifier", String::from_utf8_lossy(t))),
    }
    r.end()
}

pub fn parse_ssh_agent(text: &str) -> Result<SshAgentConfig, String> {
    let mut kind = false;
    let mut keys: Vec<KeyPin> = Vec::new();
    let mut generated: Vec<GeneratedSlot> = Vec::new();
    let mut host_keys: Vec<Vec<u8>> = Vec::new();
    let store_taken = |keys: &[KeyPin], generated: &[GeneratedSlot], store: &str| {
        keys.iter().any(|p| p.store.eq_ignore_ascii_case(store))
            || generated.iter().any(|g| g.store.eq_ignore_ascii_case(store))
    };
    let mut max_sessions = None;
    for (n, kv) in lines(text) {
        let (k, v) = kv?;
        match k {
            "kind" => {
                if kind || v != SSH_AGENT_KIND {
                    return Err(format!("line {n}: kind must be given once, as {SSH_AGENT_KIND}"));
                }
                kind = true;
            }
            "key" => {
                let words: Vec<&str> = v.split_whitespace().collect();
                let [store, fingerprint, comment] = words[..] else {
                    return Err(format!("line {n}: key must be STORED_NAME SHA256:<fingerprint> <comment>"));
                };
                if !is_env_name(store) {
                    return Err(format!("line {n}: `{store}` is not a stored name"));
                }
                if !is_fingerprint(fingerprint) {
                    return Err(format!("line {n}: `{fingerprint}` is not a SHA256 fingerprint"));
                }
                if !comment.bytes().all(|b| b.is_ascii_graphic()) {
                    return Err(format!("line {n}: a comment is printable ASCII without spaces"));
                }
                if store_taken(&keys, &generated, store) || keys.iter().any(|p| p.fingerprint == fingerprint) {
                    return Err(format!("line {n}: that stored name or fingerprint is given twice"));
                }
                keys.push(KeyPin { store: store.into(), fingerprint: fingerprint.into(), comment: comment.into() });
            }
            "generated-key" => {
                let words: Vec<&str> = v.split_whitespace().collect();
                let [store, comment] = words[..] else {
                    return Err(format!("line {n}: generated-key must be STORED_NAME <comment>"));
                };
                if !is_env_name(store) {
                    return Err(format!("line {n}: `{store}` is not a stored name"));
                }
                if !comment.bytes().all(|b| b.is_ascii_graphic()) {
                    return Err(format!("line {n}: a comment is printable ASCII without spaces"));
                }
                if store_taken(&keys, &generated, store) {
                    return Err(format!("line {n}: that stored name is given twice"));
                }
                generated.push(GeneratedSlot { store: store.into(), comment: comment.into() });
            }
            "host-key" => {
                let blob = crate::b64::decode(v).map_err(|e| format!("line {n}: host-key: {e}"))?;
                check_host_key(&blob).map_err(|e| format!("line {n}: host-key: {e}"))?;
                if host_keys.contains(&blob) {
                    return Err(format!("line {n}: that host key is given twice"));
                }
                host_keys.push(blob);
            }
            "max-sessions" => {
                if max_sessions.is_some() {
                    return Err(format!("line {n}: max-sessions given twice"));
                }
                max_sessions = Some(number(n, k, v, MAX_MAX_SESSIONS)?);
            }
            _ => return Err(format!("line {n}: `{k}` is not a key of an {SSH_AGENT_KIND} backend")),
        }
    }
    if !kind {
        return Err(format!("kind = {SSH_AGENT_KIND} is missing"));
    }
    if (keys.is_empty() && generated.is_empty()) || host_keys.is_empty() {
        return Err("an ssh-agent backend needs at least one key or generated-key, and one host-key".into());
    }
    Ok(SshAgentConfig { keys, generated, host_keys, max_sessions: max_sessions.unwrap_or(DEFAULT_AGENT_SESSIONS) })
}

/// True for a `._pth` file, which `broker stage` writes beside the interpreter's DLL.
pub fn is_pth_file(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with("._pth")
}

/// True for CPython's own DLL - `python3NN.dll`, `python3NNt.dll` for a free-threaded build, either with `_d` for a
/// debug build: the mark of a CPython program whatever else lies beside it. The stable-ABI `python3.dll` is not one.
pub fn is_cpython_dll(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let Some(rest) = name.strip_prefix("python3").and_then(|r| r.strip_suffix(".dll")) else {
        return false;
    };
    let rest = rest.strip_suffix("_d").unwrap_or(rest);
    let digits = rest.strip_suffix('t').unwrap_or(rest);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

/// True for `pyvenv.cfg`, the file that makes a folder a virtual environment.
pub fn is_venv_config(name: &str) -> bool {
    name.eq_ignore_ascii_case("pyvenv.cfg")
}

/// A program with a CPython DLL or a `._pth` among `siblings` must have the `._pth` (so no registry module paths) and
/// start with `-I` (so no user site directory); any other program keeps its own arguments. A `pyvenv.cfg` among
/// `siblings` or `parent_siblings` is refused: only the layout `broker stage` builds is accepted.
pub fn check_isolated_python<'a>(
    program: &Path,
    args: &[String],
    siblings: impl IntoIterator<Item = &'a str>,
    parent_siblings: impl IntoIterator<Item = &'a str>,
) -> Result<(), String> {
    let (mut dll, mut pth, mut venv) = (false, false, false);
    for name in siblings {
        dll |= is_cpython_dll(name);
        pth |= is_pth_file(name);
        venv |= is_venv_config(name);
    }
    venv |= parent_siblings.into_iter().any(is_venv_config);
    if venv {
        return Err(format!(
            "{} belongs to a virtual environment (a pyvenv.cfg beside it or one folder up); only a staged Python is accepted",
            program.display()
        ));
    }
    if !dll && !pth {
        return Ok(());
    }
    if !pth {
        return Err(format!(
            "{} is a CPython with no ._pth file beside it, so it would read module paths from the registry",
            program.display()
        ));
    }
    if args.first().map(String::as_str) != Some("-I") {
        return Err(format!("{} is a CPython, so its first arg must be -I", program.display()));
    }
    Ok(())
}

/// The names in `dir`, read from disk.
fn names_in(dir: &Path) -> Result<Vec<String>, String> {
    fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()).map_err(|e| format!("{}: {e}", dir.display())))
        .collect()
}

/// What an install tree configures: the broker, its MCP backends, its `ssh-agent` backends and its `handout` confs.
pub type Loaded =
    (BrokerConfig, Vec<(String, BackendConfig)>, Vec<(String, SshAgentConfig)>, Vec<(String, HandoutConfig)>);

/// Reads `broker.conf` and every `backends\<backend>.conf`. Besides those, `backends\` may hold only a
/// `<backend>.json` and a `<backend>` folder per configured MCP backend; anything else is an error, and an `ssh-agent`
/// backend or a `handout` conf has neither. Two `handout` confs never name the same stored value.
pub fn load(root: &Path) -> Result<Loaded, String> {
    let broker_file = root.join("broker.conf");
    let text = fs::read_to_string(&broker_file).map_err(|e| format!("{}: {e}", broker_file.display()))?;
    let broker = parse_broker(&text).map_err(|e| format!("{}: {e}", broker_file.display()))?;
    crate::sid_from_string(&broker.client_sid).map_err(|e| format!("{}: client-sid: {e}", broker_file.display()))?;

    let dir = root.join("backends");
    let mut confs = Vec::new();
    let mut companions = Vec::new();
    for entry in fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        let path = entry.path();
        let file = entry.file_name().to_string_lossy().into_owned();
        let kind = entry.file_type().map_err(|e| format!("{}: {e}", path.display()))?;
        match (file.strip_suffix(".conf"), file.strip_suffix(".json")) {
            (Some(n), _) if crate::is_valid_backend(n) && kind.is_file() => confs.push((n.to_string(), path)),
            (_, Some(n)) if crate::is_valid_backend(n) && kind.is_file() => companions.push((n.to_string(), path)),
            _ if crate::is_valid_backend(&file) && kind.is_dir() => companions.push((file, path)),
            _ => {
                return Err(format!(
                    "{}: not a backend file (expected <backend>.conf, <backend>.json or a <backend> folder)",
                    path.display()
                ))
            }
        }
    }
    for (name, path) in &companions {
        if !confs.iter().any(|(n, _)| n.eq_ignore_ascii_case(name)) {
            return Err(format!("{}: has no {name}.conf beside it", path.display()));
        }
    }
    let mut backends = Vec::new();
    let mut agents = Vec::new();
    let mut handouts: Vec<(String, HandoutConfig)> = Vec::new();
    for (name, path) in confs {
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        match kind_of(&text).map_err(|e| format!("{}: {e}", path.display()))?.as_deref() {
            None => {}
            Some(SSH_AGENT_KIND) => {
                let cfg = parse_ssh_agent(&text).map_err(|e| format!("{}: {e}", path.display()))?;
                if let Some((_, p)) = companions.iter().find(|(n, _)| n.eq_ignore_ascii_case(&name)) {
                    return Err(format!("{}: an {SSH_AGENT_KIND} backend has no program folder or parameter file", p.display()));
                }
                agents.push((name, cfg));
                continue;
            }
            Some(HANDOUT_KIND) => {
                let cfg = parse_handout(&text).map_err(|e| format!("{}: {e}", path.display()))?;
                if let Some((_, p)) = companions.iter().find(|(n, _)| n.eq_ignore_ascii_case(&name)) {
                    return Err(format!("{}: a {HANDOUT_KIND} conf has no program folder or parameter file", p.display()));
                }
                // The store is a case-insensitive folder of files, so two spellings of one name are one value.
                if let Some((other, _)) = handouts.iter().find(|(_, h)| h.store.eq_ignore_ascii_case(&cfg.store)) {
                    return Err(format!("{}: {} is already handed out by {other}", path.display(), cfg.store));
                }
                handouts.push((name, cfg));
                continue;
            }
            Some(other) => return Err(format!("{}: kind `{other}` is not served", path.display())),
        }
        let cfg = parse_backend(&text, root).map_err(|e| format!("{}: {e}", path.display()))?;
        let folder = cfg.program.parent().ok_or_else(|| format!("{}: program has no parent directory", path.display()))?;
        let siblings = names_in(folder).map_err(|e| format!("{}: {e}", path.display()))?;
        let parent_siblings = match folder.parent() {
            Some(up) => names_in(up).map_err(|e| format!("{}: {e}", path.display()))?,
            None => Vec::new(),
        };
        check_isolated_python(
            &cfg.program,
            &cfg.args,
            siblings.iter().map(String::as_str),
            parent_siblings.iter().map(String::as_str),
        )
        .map_err(|e| format!("{}: {e}", path.display()))?;
        backends.push((name, cfg));
    }
    if backends.is_empty() && agents.is_empty() && handouts.is_empty() {
        return Err(format!("{}: no backend is configured", dir.display()));
    }
    // A hand-out releases its value to any process of the user while it is served. The values MCP backends inject and
    // the seeds ssh-agent backends sign with are built never to leave the service, so no hand-out may name one; checked
    // once every conf is read, so the order of the files does not matter.
    for (name, h) in &handouts {
        let mcp = backends.iter().find(|(_, b)| b.secrets.iter().any(|s| s.store.eq_ignore_ascii_case(&h.store))).map(|(n, _)| n);
        let agent = agents.iter().find(|(_, a)| a.stores().iter().any(|s| s.eq_ignore_ascii_case(&h.store))).map(|(n, _)| n);
        if let Some(other) = mcp.or(agent) {
            return Err(format!(
                "{}: {name}.conf hands out {}, which {other} uses; a hand-out never releases a backend's secret or seed",
                dir.display(),
                h.store
            ));
        }
    }
    backends.sort_by(|a, b| a.0.cmp(&b.0));
    agents.sort_by(|a, b| a.0.cmp(&b.0));
    handouts.sort_by(|a, b| a.0.cmp(&b.0));
    Ok((broker, backends, agents, handouts))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = r"C:\Program Files\identity-boundary-broker";

    fn backend(text: &str) -> Result<BackendConfig, String> {
        parse_backend(text, Path::new(ROOT))
    }

    #[test]
    fn a_full_backend_parses() {
        let c = backend(
            "# google\nprogram = C:\\Program Files\\identity-boundary-broker\\backends\\google\\python.exe\n\
             arg = -I\narg = -m\narg = workspace_mcp\nenv = WORKSPACE_MCP_DISABLE_LOCAL_FILES=true\n\
             secret = GOOGLE_OAUTH_CLIENT_SECRET\ndeny-tool = share_drive_file\nmax-sessions = 8\n",
        )
        .unwrap();
        assert_eq!(c.args, ["-I", "-m", "workspace_mcp"]);
        assert_eq!(c.env, [("WORKSPACE_MCP_DISABLE_LOCAL_FILES".to_string(), "true".to_string())]);
        let vars: Vec<&str> = c.secrets.iter().map(|s| s.var.as_str()).collect();
        assert_eq!(vars, ["GOOGLE_OAUTH_CLIENT_SECRET"]);
        assert_eq!(c.secrets[0].store, "GOOGLE_OAUTH_CLIENT_SECRET");
        assert_eq!(c.policy.deny_tools, ["share_drive_file"]);
        assert_eq!(c.max_sessions, 8);
        assert_eq!(c.max_line_bytes, DEFAULT_MAX_LINE_BYTES);
    }

    #[test]
    fn a_program_outside_the_root_is_refused() {
        assert!(backend(r"program = C:\Users\someone\python.exe").is_err());
        assert!(backend(r"program = C:\Program Files\identity-boundary-broker\..\other\x.exe").is_err());
        assert!(backend(r"program = python.exe").is_err());
        assert!(backend(r"program = C:\Program Files\identity-boundary-broker").is_err());
        assert!(backend(r"program = c:\program files\IDENTITY-BOUNDARY-BROKER\b\x.exe").is_ok());
        assert!(backend(r"program = C:\Program Files\identity-boundary-broker-evil\x.exe").is_err());
    }

    #[test]
    fn the_built_environment_cannot_be_configured() {
        let p = "program = C:\\Program Files\\identity-boundary-broker\\x.exe\n";
        assert!(backend(&format!("{p}env = Path=C:\\Users")).is_err());
        assert!(backend(&format!("{p}env = home=x")).is_err());
        assert!(backend(&format!("{p}secret = TEMP")).is_err());
        assert!(backend(&format!("{p}env = TMPDIR=C:\\Users\\Public")).is_err());
        assert!(backend(&format!("{p}env = A=1\nsecret = a")).is_err());
    }

    #[test]
    fn the_temporary_folder_variables_end_the_built_environment() {
        assert!(BUILT_ENV.ends_with(TEMP_ENV));
    }

    #[test]
    fn an_armable_backend_names_its_disarmed_value_and_serves_one_session() {
        let p = "program = C:\\Program Files\\identity-boundary-broker\\x.exe\n";
        let ok = format!("{p}env = VOX_TELEGRAM_MODE=read\nenv = OTHER=1\nmax-sessions = 1\narmed-env = VOX_TELEGRAM_MODE=write\n");
        let c = backend(&ok).unwrap();
        assert_eq!(c.armed_env, Some(("VOX_TELEGRAM_MODE".to_string(), "write".to_string())));
        assert_eq!(
            c.armed_env_entries().unwrap(),
            [("VOX_TELEGRAM_MODE".to_string(), "write".to_string()), ("OTHER".to_string(), "1".to_string())]
        );
        // The order of the lines does not matter.
        assert!(backend(&format!("{p}armed-env = M=write\nmax-sessions = 1\nenv = M=read\n")).is_ok());
        // Refused: no env line for it, the same value, more than one session, twice, a bad name, no `=`.
        assert!(backend(&format!("{p}max-sessions = 1\narmed-env = M=write\n")).unwrap_err().contains("no env line"));
        assert!(backend(&format!("{p}env = M=w\nmax-sessions = 1\narmed-env = M=w\n")).unwrap_err().contains("changes nothing"));
        assert!(backend(&format!("{p}env = M=r\narmed-env = M=w\n")).unwrap_err().contains("max-sessions = 1"));
        assert!(backend(&format!("{p}env = M=r\nmax-sessions = 2\narmed-env = M=w\n")).is_err());
        assert!(backend(&format!("{p}env = M=r\nmax-sessions = 1\narmed-env = M=w\narmed-env = M=x\n")).is_err());
        assert!(backend(&format!("{p}env = M=r\nmax-sessions = 1\narmed-env = 1M=w\n")).is_err());
        assert!(backend(&format!("{p}env = M=r\nmax-sessions = 1\narmed-env = M\n")).is_err());
        // A backend without it cannot be armed.
        let plain = backend(&format!("{p}env = M=r\n")).unwrap();
        assert_eq!(plain.armed_env, None);
        assert_eq!(plain.armed_env_entries(), None);
    }

    #[test]
    fn isolation_takes_lpac_once_and_never_with_arming() {
        let p = "program = C:\\Program Files\\identity-boundary-broker\\x.exe\n";
        assert!(backend(&format!("{p}isolation = lpac\nsecret = KEY\n")).unwrap().contained);
        assert!(!backend(p).unwrap().contained);
        // Refused: another value, an empty one, twice, and together with armed-env.
        assert!(backend(&format!("{p}isolation = appcontainer\n")).unwrap_err().contains("one value, lpac"));
        assert!(backend(&format!("{p}isolation =\n")).is_err());
        assert!(backend(&format!("{p}isolation = lpac\nisolation = lpac\n")).unwrap_err().contains("twice"));
        let armed = format!("{p}isolation = lpac\nenv = M=r\nmax-sessions = 1\narmed-env = M=w\n");
        assert!(backend(&armed).unwrap_err().contains("cannot have armed-env"));
    }

    #[test]
    fn the_arm_ceiling_defaults_and_is_bounded() {
        let sid = "client-sid = S-1-5-21-1-2-3-1001\n";
        assert_eq!(parse_broker(sid).unwrap().arm_ceiling_minutes, crate::arm::DEFAULT_CEILING_MINUTES);
        assert_eq!(parse_broker(&format!("{sid}arm-ceiling-minutes = 30")).unwrap().arm_ceiling_minutes, 30);
        assert!(parse_broker(&format!("{sid}arm-ceiling-minutes = 0")).is_err());
        assert!(parse_broker(&format!("{sid}arm-ceiling-minutes = 1441")).is_err());
        assert!(parse_broker(&format!("{sid}arm-ceiling-minutes = 30\narm-ceiling-minutes = 30")).is_err());
    }

    #[test]
    fn a_secret_may_come_from_another_stored_name() {
        let p = "program = C:\\Program Files\\identity-boundary-broker\\x.exe\n";
        let c = backend(&format!("{p}secret = GOOGLE_OAUTH_CLIENT_ID from WORK_CLIENT_ID\nsecret = OTHER")).unwrap();
        assert_eq!(
            c.secrets[0],
            Secret { var: "GOOGLE_OAUTH_CLIENT_ID".into(), store: "WORK_CLIENT_ID".into(), public: false }
        );
        assert_eq!(c.secrets[1], Secret { var: "OTHER".into(), store: "OTHER".into(), public: false });
        assert!(backend(&format!("{p}secret = A from")).is_err());
        assert!(backend(&format!("{p}secret = A to B")).is_err());
        assert!(backend(&format!("{p}secret = A from B C")).is_err());
        assert!(backend(&format!("{p}secret = A from ..\\x")).is_err());
        assert!(backend(&format!("{p}secret = TEMP from B")).is_err());
        assert!(backend(&format!("{p}secret = A from B\nsecret = a")).is_err());
        assert!(backend(&format!("{p}env = A=1\nsecret = A from B")).is_err());
    }

    #[test]
    fn only_a_client_id_may_be_public() {
        let p = "program = C:\\Program Files\\identity-boundary-broker\\x.exe\n";
        let c = backend(&format!("{p}secret = GOOGLE_OAUTH_CLIENT_ID from GW_WORK_CLIENT_ID public")).unwrap();
        assert_eq!(
            c.secrets[0],
            Secret { var: "GOOGLE_OAUTH_CLIENT_ID".into(), store: "GW_WORK_CLIENT_ID".into(), public: true }
        );
        assert!(backend(&format!("{p}secret = APP_CLIENT_ID public")).unwrap().secrets[0].public);
        // Both names are judged: a secret stored under another name cannot be published by renaming the variable.
        assert!(backend(&format!("{p}secret = GOOGLE_OAUTH_CLIENT_SECRET from GW_WORK_CLIENT_SECRET public")).is_err());
        assert!(backend(&format!("{p}secret = GOOGLE_OAUTH_CLIENT_ID from GW_WORK_CLIENT_SECRET public")).is_err());
        assert!(backend(&format!("{p}secret = GOOGLE_OAUTH_CLIENT_SECRET from GW_WORK_CLIENT_ID public")).is_err());
        assert!(backend(&format!("{p}secret = GOOGLE_OAUTH_client_id public")).is_err());
        assert!(backend(&format!("{p}secret = A_CLIENT_ID from B_CLIENT_ID Public")).is_err());
        assert!(backend(&format!("{p}secret = A_CLIENT_ID public public")).is_err());
    }

    #[test]
    fn unknown_keys_and_duplicates_are_refused() {
        let p = "program = C:\\Program Files\\identity-boundary-broker\\x.exe\n";
        assert!(backend(&format!("{p}allow-tool = x")).is_err());
        assert!(backend(&format!("{p}{p}")).is_err());
        assert!(backend(&format!("{p}max-sessions = 0")).is_err());
        assert!(backend(&format!("{p}max-sessions = 2\nmax-sessions = 3")).is_err());
        assert!(backend("arg = x").is_err());
    }

    #[test]
    fn the_broker_file_needs_one_sid() {
        assert_eq!(parse_broker("client-sid = S-1-5-21-1-2-3-1001").unwrap().client_sid, "S-1-5-21-1-2-3-1001");
        assert!(parse_broker("").is_err());
        assert!(parse_broker("client-sid = someone").is_err());
        assert!(parse_broker("client-sid = S-1-5-18\nclient-sid = S-1-5-18").is_err());
    }

    #[test]
    fn a_staged_python_must_start_isolated() {
        let python = Path::new(r"C:\Program Files\identity-boundary-broker\backends\g\python.exe");
        let staged = ["python.exe", "python313.dll", "python313._PTH", "Lib"];
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let up = ["g.conf", "g"];
        let check = |a: &[&str], here: &[&str], above: &[&str]| {
            check_isolated_python(python, &args(a), here.iter().copied(), above.iter().copied())
        };
        assert!(check(&["-I", "-m", "x"], &staged, &up).is_ok());
        assert!(check(&["-m", "x"], &staged, &up).is_err());
        assert!(check(&["-m", "x", "-I"], &staged, &up).is_err());
        assert!(check(&["-s", "-m", "x"], &staged, &up).is_err());
        assert!(check(&[], &staged, &up).is_err());
        // A CPython without its `._pth` is refused even with `-I`: it would read the registry's module paths.
        let bare = ["python.exe", "Python313.DLL"];
        assert!(check(&["-I", "-m", "x"], &bare, &up).unwrap_err().contains("no ._pth"));
        assert!(check(&["-m", "x"], &bare, &up).is_err());
        assert!(check(&["-I", "-m", "x"], &["python.exe", "python313t.dll"], &up).unwrap_err().contains("no ._pth"));
        // A virtual environment's launcher carries no mark beside it; its pyvenv.cfg is one folder up, or beside it.
        let scripts = ["python.exe", "pythonw.exe"];
        let venv = ["pyvenv.cfg", "Lib", "Scripts"];
        assert!(check(&["-I", "-m", "x"], &scripts, &venv).unwrap_err().contains("virtual environment"));
        assert!(check(&["-I", "-m", "x"], &["python.exe", "PyVenv.cfg"], &up).unwrap_err().contains("virtual environment"));
        assert!(check(&["-I", "-m", "x"], &["python.exe", "python313._pth", "python313.dll"], &venv).is_err());
        // A program with no mark of either kind keeps its own arguments.
        assert!(check(&["-m", "x"], &["tool.exe", "python3.dll", "python3x.dll"], &up).is_ok());
    }

    #[test]
    fn only_a_versioned_python_dll_marks_cpython() {
        assert!(is_cpython_dll("python313.dll"));
        assert!(is_cpython_dll("PYTHON310.DLL"));
        assert!(is_cpython_dll("python313t.dll"));
        assert!(is_cpython_dll("python313_d.dll"));
        assert!(is_cpython_dll("python313t_d.dll"));
        assert!(!is_cpython_dll("python3.dll"));
        assert!(!is_cpython_dll("python3t.dll"));
        assert!(!is_cpython_dll("python3_d.dll"));
        assert!(!is_cpython_dll("python313_dt.dll"));
        assert!(!is_cpython_dll("python3x.dll"));
        assert!(!is_cpython_dll("python313.dll.bak"));
        assert!(!is_cpython_dll("vcruntime140.dll"));
    }

    #[test]
    fn the_shipped_google_example_parses_under_the_install_root() {
        let root = Path::new(r"C:\Program Files\identity-boundary-broker");
        let cfg = parse_backend(include_str!("../examples/backends/google-workspace.conf"), root).unwrap();
        assert_eq!(cfg.program, root.join(r"backends\google-workspace\python.exe"));
        assert_eq!(cfg.args[..3], ["-I", "-m", "workspace_write_proxy"]);
        let params = root.join(r"backends\google-workspace.json").display().to_string();
        assert_eq!(cfg.args.last(), Some(&params));
        let vars: Vec<&str> = cfg.secrets.iter().map(|s| s.var.as_str()).collect();
        assert_eq!(vars, ["GOOGLE_OAUTH_CLIENT_ID", "GOOGLE_OAUTH_CLIENT_SECRET"]);
        assert!(cfg.env.iter().any(|(k, v)| k == "WORKSPACE_MCP_DISABLE_LOCAL_FILES" && v == "true"), "{:?}", cfg.env);
    }

    #[test]
    fn an_installed_tree_loads_with_its_backend_folders() {
        let root = std::env::temp_dir().join(format!("config-load-{}", std::process::id()));
        let backends = root.join("backends");
        let tree = backends.join("g");
        fs::create_dir_all(&tree).unwrap();
        fs::write(root.join("broker.conf"), "client-sid = S-1-5-18\n").unwrap();
        fs::write(tree.join("python.exe"), b"MZ").unwrap();
        fs::write(tree.join("python313._pth"), b"Lib\r\n").unwrap();
        let program = tree.join("python.exe");
        let conf = backends.join("g.conf");
        fs::write(&conf, format!("program = {}\narg = -I\narg = -m\narg = x\n", program.display())).unwrap();
        let loaded = load(&root);

        fs::write(backends.join("g.json"), b"{}").unwrap();
        let with_params = load(&root);
        let stray_params = backends.join("h.json");
        fs::write(&stray_params, b"{}").unwrap();
        let with_stray_params = load(&root);
        fs::remove_file(&stray_params).unwrap();

        let stray = backends.join("h");
        fs::create_dir(&stray).unwrap();
        let with_stray = load(&root);
        fs::remove_dir(&stray).unwrap();

        fs::write(&conf, format!("program = {}\narg = -m\narg = x\n", program.display())).unwrap();
        let not_isolated = load(&root);
        fs::remove_dir_all(&root).unwrap();

        let (_, b, agents, handouts) = loaded.unwrap();
        assert!(agents.is_empty() && handouts.is_empty());
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].0, "g");
        assert_eq!(with_params.unwrap().1.len(), 1);
        assert!(with_stray_params.unwrap_err().contains("no h.conf"));
        assert!(with_stray.unwrap_err().contains("no h.conf"));
        assert!(not_isolated.unwrap_err().contains("-I"));
    }
}

#[cfg(test)]
mod ssh_agent_tests {
    use super::*;
    use crate::b64::encode_unpadded;
    use crate::seedkeys::{fingerprint, public_blob};

    fn host() -> String {
        encode_unpadded(&public_blob(&[1u8; 32]))
    }

    fn fp(seed_byte: u8) -> String {
        fingerprint(&public_blob(&[seed_byte; 32])).unwrap()
    }

    fn conf(extra: &str) -> String {
        format!("kind = ssh-agent\nkey = EXAMPLE_SEED {} example-account\nhost-key = {}\n{extra}", fp(2), host())
    }

    #[test]
    fn a_full_ssh_agent_backend_parses() {
        let c = parse_ssh_agent(&conf(&format!("key = PERSONAL_SEED {} id_github_personal\nmax-sessions = 8\n", fp(3)))).unwrap();
        assert_eq!(c.keys.len(), 2);
        assert_eq!(c.keys[0], KeyPin { store: "EXAMPLE_SEED".into(), fingerprint: fp(2), comment: "example-account".into() });
        assert_eq!(c.host_keys, vec![public_blob(&[1u8; 32])]);
        assert_eq!(c.max_sessions, 8);
        assert_eq!(parse_ssh_agent(&conf("")).unwrap().max_sessions, DEFAULT_AGENT_SESSIONS);
        assert_eq!(kind_of(&conf("")).unwrap().as_deref(), Some(SSH_AGENT_KIND));
    }

    #[test]
    fn what_an_ssh_agent_backend_refuses() {
        let short_rsa = {
            let mut b = Vec::new();
            crate::agent::put_string(&mut b, b"ssh-rsa");
            crate::agent::put_string(&mut b, &[1, 0, 1]);
            crate::agent::put_string(&mut b, &[0x55; 128]);
            encode_unpadded(&b)
        };
        let dss = {
            let mut b = Vec::new();
            crate::agent::put_string(&mut b, b"ssh-dss");
            encode_unpadded(&b)
        };
        let cases: Vec<(String, &str)> = vec![
            (conf("program = C:\\x\\python.exe\n"), "not a key of an ssh-agent backend"),
            (conf("secret = X\n"), "not a key of an ssh-agent backend"),
            (conf("deny-tool = t\n"), "not a key of an ssh-agent backend"),
            (conf("kind = ssh-agent\n"), "kind must be given once"),
            (conf("key = OTHER SHA256:short c\n"), "not a SHA256 fingerprint"),
            (conf(&format!("key = OTHER {} two words\n", fp(4))), "key must be"),
            (conf(&format!("key = EXAMPLE_SEED {} again\n", fp(4))), "given twice"),
            (conf(&format!("key = OTHER {} again\n", fp(2))), "given twice"),
            (conf(&format!("host-key = {}\n", host())), "given twice"),
            (conf(&format!("host-key = {short_rsa}\n")), "under 2048 bits"),
            (conf(&format!("host-key = {dss}\n")), "has no verifier"),
            (conf("host-key = not base64!\n"), "host-key"),
            ("kind = ssh-agent\nhost-key = ".to_string() + &host() + "\n", "at least one key or generated-key"),
            (format!("key = EXAMPLE_SEED {} c\nhost-key = {}\n", fp(2), host()), "kind = ssh-agent is missing"),
        ];
        for (text, why) in cases {
            let e = parse_ssh_agent(&text).err().unwrap_or_else(|| panic!("accepted:\n{text}"));
            assert!(e.contains(why), "{why}: {e}");
        }
        assert!(parse_backend(&conf(""), Path::new(r"C:\Program Files\identity-boundary-broker")).unwrap_err().contains("unknown key `kind`"));
    }

    /// Bitbucket Cloud's three host keys as `https://bitbucket.org/site/ssh` published them on 2026-11-17, cross-checked
    /// against the SHA256 fingerprints Atlassian's Bitbucket Cloud documentation publishes.
    const BITBUCKET_HOST_KEYS: [(&str, &str); 3] = [
        (
            "AAAAB3NzaC1yc2EAAAADAQABAAABgQDQeJzhupRu0u0cdegZIa8e86EG2qOCsIsD1Xw0xSeiPDlCr7kq97NLmMbpKTX6Esc30NuoqEEHCuc7yWtwp8dI76EEEB1VqY9QJq6vk+aySyboD5QF61I/1WeTwu+deCbgKMGbUijeXhtfbxSxm6JwGrXrhBdofTsbKRUsrN1WoNgUa8uqN1Vx6WAJw1JHPhglEGGHea6QICwJOAr/6mrui/oB7pkaWKHj3z7d1IC4KWLtY47elvjbaTlkN04Kc/5LFEirorGYVbt15kAUlqGM65pk6ZBxtaO3+30LVlORZkxOh+LKL/BvbZ/iRNhItLqNyieoQj/uh/7Iv4uyH/cV/0b4WDSd3DptigWq84lJubb9t/DnZlrJazxyDCulTmKdOR7vs9gMTo+uoIrPSb8ScTtvw65+odKAlBj59dhnVp9zd7QUojOpXlL62Aw56U4oO+FALuevvMjiWeavKhJqlR7i5n9srYcrNV7ttmDw7kf/97P5zauIhxcjX+xHv4M=",
            "SHA256:46OSHA1Rmj8E8ERTC6xkNcmGOw9oFxYr0WF6zWW8l1E",
        ),
        (
            "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBPIQmuzMBuKdWeF4+a2sjSSpBK0iqitSQ+5BM9KhpexuGt20JpTVM7u5BDZngncgrqDMbWdxMWWOGtZ9UgbqgZE=",
            "SHA256:FC73VB6C4OQLSCrjEayhMp9UMxS97caD/Yyi2bhW/J0",
        ),
        ("AAAAC3NzaC1lZDI1NTE5AAAAIIazEu89wgQZ4bqs3d63QSMzYVa0MuJ2e2gKTKqu+UUO", "SHA256:ybgmFkzwOSotHTHLJgHO0QN8L0xErw6vd0VhFA9m3SM"),
    ];

    #[test]
    fn bitbucket_published_host_keys_parse_and_match_their_published_fingerprints() {
        let text = format!(
            "kind = ssh-agent\ngenerated-key = EXAMPLE_DEV_SEED example-dev\n{}",
            BITBUCKET_HOST_KEYS.iter().map(|(k, _)| format!("host-key = {k}\n")).collect::<String>()
        );
        let c = parse_ssh_agent(&text).unwrap();
        assert_eq!(c.host_keys.len(), 3);
        for (blob, (_, fp)) in c.host_keys.iter().zip(BITBUCKET_HOST_KEYS) {
            assert_eq!(fingerprint(blob).unwrap(), fp);
        }
    }

    #[test]
    fn generated_keys_parse_alone_or_beside_imported_ones() {
        let alone = format!("kind = ssh-agent\ngenerated-key = DEV_SEED example-dev\nhost-key = {}\n", host());
        let c = parse_ssh_agent(&alone).unwrap();
        assert!(c.keys.is_empty());
        assert_eq!(c.generated, vec![GeneratedSlot { store: "DEV_SEED".into(), comment: "example-dev".into() }]);
        assert_eq!(c.stores(), vec!["DEV_SEED".to_string()]);

        let both = parse_ssh_agent(&conf("generated-key = DEV_SEED example-dev\n")).unwrap();
        assert_eq!(both.stores(), vec!["EXAMPLE_SEED".to_string(), "DEV_SEED".to_string()]);
    }

    #[test]
    fn what_a_generated_key_line_refuses() {
        let cases: Vec<(String, &str)> = vec![
            (conf("generated-key = DEV_SEED\n"), "generated-key must be"),
            (conf(&format!("generated-key = DEV_SEED {} c\n", fp(5))), "generated-key must be"),
            (conf("generated-key = dev-seed c\n"), "not a stored name"),
            (conf("generated-key = DEV_SEED caf\u{e9}\n"), "printable ASCII"),
            // A stored name is unique across both kinds, whatever the case.
            (conf("generated-key = example_seed c\n"), "given twice"),
            (conf("generated-key = DEV_SEED c\ngenerated-key = DEV_SEED d\n"), "given twice"),
            (
                format!("kind = ssh-agent\ngenerated-key = DEV_SEED c\nkey = DEV_SEED {} d\nhost-key = {}\n", fp(5), host()),
                "given twice",
            ),
            ("kind = ssh-agent\ngenerated-key = DEV_SEED c\n".to_string(), "one host-key"),
        ];
        for (text, why) in cases {
            let e = parse_ssh_agent(&text).err().unwrap_or_else(|| panic!("accepted:\n{text}"));
            assert!(e.contains(why), "{why}: {e}");
        }
    }

    #[test]
    fn load_serves_an_ssh_agent_backend_without_a_folder_and_refuses_one_beside_it() {
        let root = std::env::temp_dir().join(format!("broker-agent-load-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("backends")).unwrap();
        fs::write(root.join("broker.conf"), "client-sid = S-1-5-21-1-2-3-1001\n").unwrap();
        fs::write(root.join(r"backends\github-ssh.conf"), conf("")).unwrap();
        let (_, mcp, agents, _) = load(&root).unwrap();
        assert!(mcp.is_empty());
        assert_eq!(agents.len(), 1);
        assert_eq!(agents[0].0, "github-ssh");
        fs::create_dir(root.join(r"backends\github-ssh")).unwrap();
        assert!(load(&root).unwrap_err().contains("no program folder or parameter file"));
        fs::remove_dir(root.join(r"backends\github-ssh")).unwrap();
        fs::write(root.join(r"backends\github-ssh.conf"), conf("").replace("ssh-agent", "smtp")).unwrap();
        assert!(load(&root).unwrap_err().contains("kind `smtp` is not served"));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_handout_conf_names_one_secret_one_variable_and_an_optional_window() {
        let plain = parse_handout("kind = handout\nsecret = DB_PASSWORD\nenv = PGPASSWORD\n").unwrap();
        assert_eq!(
            plain,
            HandoutConfig {
                store: "DB_PASSWORD".into(),
                receiver: Receiver::Program { env: "PGPASSWORD".into() },
                arm_ceiling_minutes: None
            }
        );
        let service = parse_handout("kind = handout\nsecret = BOT_TOKEN\nservice = some-bot\n").unwrap();
        assert_eq!(service.receiver, Receiver::Service { name: "some-bot".into() });
        assert_eq!(service.arm_ceiling_minutes, None);
        for (text, why) in [
            ("kind = handout\nsecret = S\nservice = some-bot\nenv = V\n", "never both"),
            ("kind = handout\nsecret = S\nservice = some-bot\narmed = yes\narm-ceiling-minutes = 15\n", "no arm window"),
            ("kind = handout\nsecret = S\nservice = Some-Bot\n", "not a service name"),
            ("kind = handout\nsecret = S\nservice = 1bot\n", "not a service name"),
            ("kind = handout\nsecret = S\nservice = NT SERVICE\\bot\n", "not a service name"),
            ("kind = handout\nsecret = S\nservice = a\nservice = b\n", "service given twice"),
        ] {
            let e = parse_handout(text).err().unwrap_or_else(|| panic!("accepted:\n{text}"));
            assert!(e.contains(why), "{text}: {e}");
        }
        let armed =
            parse_handout("kind = handout\nsecret = GH_TOKEN_STORE\nenv = GH_TOKEN\narmed = yes\narm-ceiling-minutes = 15\n")
                .unwrap();
        assert_eq!(armed.arm_ceiling_minutes, Some(15));
        assert_eq!(kind_of("kind = handout\n").unwrap().as_deref(), Some(HANDOUT_KIND));
        let base = "kind = handout\nsecret = S_ONE\nenv = V_ONE\n";
        let cases: Vec<(String, &str)> = vec![
            ("secret = S\nenv = V\n".into(), "kind = handout is missing"),
            ("kind = handout\nenv = V\n".into(), "secret is missing"),
            ("kind = handout\nsecret = S\n".into(), "env is missing"),
            (format!("{base}secret = S_TWO\n"), "hands out one secret"),
            (format!("{base}env = V_TWO\n"), "env given twice"),
            ("kind = handout\nsecret = s-x\nenv = V\n".into(), "not a stored name"),
            ("kind = handout\nsecret = S\nenv = PATH\n".into(), "may receive"),
            ("kind = handout\nsecret = S\nenv = 1V\n".into(), "may receive"),
            (format!("{base}armed = yes\n"), "needs arm-ceiling-minutes"),
            (format!("{base}arm-ceiling-minutes = 15\n"), "arms nothing"),
            (format!("{base}armed = no\narm-ceiling-minutes = 15\n"), "as yes"),
            (format!("{base}armed = yes\narm-ceiling-minutes = 0\n"), "whole number"),
            (format!("{base}armed = yes\narm-ceiling-minutes = 1441\n"), "whole number"),
            (format!("{base}program = C:\\x.exe\n"), "not a key of a handout conf"),
            (format!("{base}kind = handout\n"), "kind must be given once"),
        ];
        for (text, why) in cases {
            let e = parse_handout(&text).err().unwrap_or_else(|| panic!("accepted:\n{text}"));
            assert!(e.contains(why), "{why}: {e}");
        }
    }

    #[test]
    fn load_serves_handout_confs_alone_and_refuses_two_that_hand_out_one_value() {
        let root = std::env::temp_dir().join(format!("broker-handout-load-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("backends")).unwrap();
        fs::write(root.join("broker.conf"), "client-sid = S-1-5-21-1-2-3-1001\n").unwrap();
        fs::write(root.join(r"backends\db.conf"), "kind = handout\nsecret = DB_PASSWORD\nenv = PGPASSWORD\n").unwrap();
        let (_, mcp, agents, handouts) = load(&root).unwrap();
        assert!(mcp.is_empty() && agents.is_empty());
        assert_eq!(handouts.len(), 1);
        assert_eq!(handouts[0].0, "db");
        fs::write(root.join(r"backends\db2.conf"), "kind = handout\nsecret = db_password\nenv = OTHER\n").unwrap();
        assert!(load(&root).unwrap_err().contains("already handed out"));
        fs::remove_file(root.join(r"backends\db2.conf")).unwrap();
        fs::create_dir(root.join(r"backends\db")).unwrap();
        assert!(load(&root).unwrap_err().contains("no program folder or parameter file"));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_handout_never_names_a_backend_secret_or_an_agent_seed() {
        let root = std::env::temp_dir().join(format!("broker-handout-other-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let backends = root.join("backends");
        let tree = backends.join("g");
        fs::create_dir_all(&tree).unwrap();
        fs::write(root.join("broker.conf"), "client-sid = S-1-5-21-1-2-3-1001\n").unwrap();
        fs::write(tree.join("python.exe"), b"MZ").unwrap();
        fs::write(tree.join("python313._pth"), b"Lib\r\n").unwrap();
        let program = tree.join("python.exe");
        fs::write(
            backends.join("g.conf"),
            format!("program = {}\narg = -I\narg = -m\narg = x\nsecret = EXAMPLE_API_KEY\n", program.display()),
        )
        .unwrap();
        fs::write(
            backends.join("a.conf"),
            format!("kind = ssh-agent\ngenerated-key = EXAMPLE_DEPLOY_SEED example-deploy\nhost-key = {}\n", host()),
        )
        .unwrap();
        // The control: a hand-out on a value of its own loads beside both backends.
        fs::write(backends.join("z.conf"), "kind = handout\nsecret = DB_PASSWORD\nenv = PGPASSWORD\n").unwrap();
        let (_, mcp, agents, handouts) = load(&root).unwrap();
        assert_eq!((mcp.len(), agents.len(), handouts.len()), (1, 1, 1));
        // An agent's seed, in another spelling, and an MCP backend's secret are both refused. The hand-out's file sorts
        // before and after the backend it names, so the order the folder lists them in does not decide.
        for (file, store) in [("z.conf", "example_deploy_seed"), ("b.conf", "EXAMPLE_API_KEY")] {
            fs::remove_file(backends.join("z.conf")).ok();
            fs::remove_file(backends.join("b.conf")).ok();
            fs::write(backends.join(file), format!("kind = handout\nsecret = {store}\nenv = OUT\n")).unwrap();
            let e = load(&root).unwrap_err();
            assert!(e.contains("never releases a backend's secret or seed"), "{store}: {e}");
        }
        fs::remove_dir_all(&root).unwrap();
    }
}
