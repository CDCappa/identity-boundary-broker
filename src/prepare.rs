//! `ibb-setup --prepare`: builds the package of an MCP server outside the release's reviewed list, WITHOUT elevation,
//! for `ibb-setup --add-unreviewed` to add behind the manifest digest an administrator pastes.
//!
//! A server given as an MCP Bundle (an `.mcpb` file) already holds its dependencies: the helper unzips it with plain
//! names only and maps its manifest onto the release's runtime, accepting `${__dirname}` as the one template and the
//! key variable as the one environment entry (plus `PYTHONPATH` for a python bundle, which the conf turns into
//! `sys.path`). A node bundle's options never reach node: only the script comes before its arguments.
//!
//! The server comes from npm (`npm:<name>@<exact version>`) or PyPI (`pypi:<name>==<exact version>`). Every tool that
//! touches it is the release's own runtime, checked against the digest the setup image embeds and named by absolute
//! path: npm resolves a lock with `--package-lock-only --ignore-scripts` and builds the tree with `npm ci
//! --ignore-scripts`; pip resolves wheels only with a dry run and installs them by hash (`stage::stage`). Both run in an
//! environment built here from nothing, with their configuration given on the command line, so nothing the user or
//! another process planted in a configuration file or a variable reaches them. Between the resolve and the build, a
//! check run by the release's Python (`prepare_helper.py`) refuses a lock or a report this cut does not accept: an
//! install script, a link, a source other than the public registry, a missing hash.
//!
//! No package code runs here. The tree that lands is then judged by this module, which is the anchor: any reparse
//! point, and any name the install manifest refuses, refuses the whole server. The conf is always `isolation = lpac`,
//! with one secret, the key the server takes. The package lands in a new folder under the user's temp folder.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::config::{self, is_env_name, BUILT_ENV, ISOLATION_LPAC};
use crate::digest::{sha256, to_hex};
use crate::install::{self, is_plain_component, MANIFEST};
use crate::setup::{Runtime, RuntimeKind, RUNTIMES};
use crate::stage::{self, PYPI_INDEX};
use crate::{is_valid_backend, known_folder, token_is_elevated};
use windows_sys::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
use windows_sys::Win32::UI::Shell::{FOLDERID_System, FOLDERID_Windows};

/// The checks on what npm and pip resolved, run by the release's Python from this text, never from a file.
const HELPER: &str = include_str!("prepare_helper.py");

/// The one registry npm is pointed at.
pub const NPM_REGISTRY: &str = "https://registry.npmjs.org/";

/// Where a server comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    Npm { name: String, version: String },
    Pypi { name: String, version: String },
    /// An MCP Bundle file, named by its absolute path.
    Mcpb { path: PathBuf },
}

/// What `--prepare` was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub source: Source,
    pub backend: String,
    pub key_var: String,
    pub entry: Option<String>,
}

/// What `--prepare` built.
#[derive(Debug)]
pub struct Prepared {
    pub package: PathBuf,
    pub manifest_sha256: [u8; 32],
    pub files: usize,
    /// What was prepared, in one line: the number of packages resolved, or the bundle's name, version and digest.
    pub summary: String,
    pub command: String,
}

/// An exact semantic version: `MAJOR.MINOR.PATCH` with an optional pre-release and build, never a range.
fn is_exact_semver(v: &str) -> bool {
    let (core, rest) = match v.find(['-', '+']) {
        Some(i) => (&v[..i], &v[i..]),
        None => (v, ""),
    };
    let nums: Vec<&str> = core.split('.').collect();
    nums.len() == 3
        && nums.iter().all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'+')
        && rest != "-"
        && rest != "+"
}

/// An npm package name: lower case letters, digits, `-`, `.`, `_` and `~`, optionally under one `@scope/`.
fn is_npm_name(n: &str) -> bool {
    let part = |p: &str| {
        !p.is_empty()
            && !p.starts_with('.')
            && !p.starts_with('_')
            && p.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-._~".contains(&b))
    };
    if n.len() > 214 {
        return false;
    }
    match n.strip_prefix('@') {
        Some(scoped) => matches!(scoped.split_once('/'), Some((s, p)) if part(s) && part(p)),
        None => part(n),
    }
}

/// A PyPI distribution name (PEP 508's plain form) and an exact version with no local part.
fn is_pypi_name(n: &str) -> bool {
    n.len() <= 128
        && n.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && n.bytes().last().is_some_and(|b| b.is_ascii_alphanumeric())
        && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
}

fn is_pypi_version(v: &str) -> bool {
    v.bytes().next().is_some_and(|b| b.is_ascii_digit()) && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"!.-".contains(&b))
}

/// `npm:<name>@<exact version>`, `pypi:<name>==<exact version>`, or the absolute path of an `.mcpb` file.
pub fn parse_source(s: &str) -> Result<Source, String> {
    if s.to_ascii_lowercase().ends_with(".mcpb") {
        let path = PathBuf::from(s);
        if !path.is_absolute() || s.starts_with(r"\\") {
            return Err(format!("`{s}`: a bundle is named by its absolute path on a local drive"));
        }
        return Ok(Source::Mcpb { path });
    }
    if let Some(spec) = s.strip_prefix("npm:") {
        let (name, version) = spec.rsplit_once('@').filter(|(n, _)| !n.is_empty()).ok_or(format!(
            "`{s}`: an npm server is npm:<name>@<exact version>"
        ))?;
        if !is_npm_name(name) {
            return Err(format!("`{name}` is not an npm package name"));
        }
        if !is_exact_semver(version) {
            return Err(format!("`{version}` is not an exact version (a range or a tag is never taken)"));
        }
        return Ok(Source::Npm { name: name.into(), version: version.into() });
    }
    if let Some(spec) = s.strip_prefix("pypi:") {
        let (name, version) = spec.split_once("==").ok_or(format!("`{s}`: a PyPI server is pypi:<name>==<exact version>"))?;
        if !is_pypi_name(name) {
            return Err(format!("`{name}` is not a PyPI distribution name"));
        }
        if !is_pypi_version(version) {
            return Err(format!("`{version}` is not an exact version"));
        }
        return Ok(Source::Pypi { name: name.into(), version: version.into() });
    }
    Err(format!("`{s}` is neither npm:<name>@<version>, pypi:<name>==<version> nor the path of an .mcpb file"))
}

/// `--prepare <source> --backend <name> --key-var <VAR> [--entry <name>]`, the options in any order, each once.
pub fn parse_request(args: &[&str]) -> Result<Request, String> {
    let [source, rest @ ..] = args else {
        return Err("--prepare needs a source".into());
    };
    let source = parse_source(source)?;
    let (mut backend, mut key_var, mut entry) = (None, None, None);
    let mut rest = rest;
    while let [flag, value, more @ ..] = rest {
        let slot = match *flag {
            "--backend" => &mut backend,
            "--key-var" => &mut key_var,
            "--entry" => &mut entry,
            _ => return Err(format!("--prepare: unknown option `{flag}`")),
        };
        if slot.is_some() {
            return Err(format!("--prepare: {flag} given twice"));
        }
        if value.starts_with("--") {
            return Err(format!("--prepare: {flag} needs a value, not `{value}`"));
        }
        *slot = Some(value.to_string());
        rest = more;
    }
    if let [extra] = rest {
        return Err(format!("--prepare: `{extra}` has no value or is not an option"));
    }
    let backend = backend.ok_or("--prepare needs --backend <name>")?;
    let key_var = key_var.ok_or("--prepare needs --key-var <the variable the server reads its key from>")?;
    if !is_valid_backend(&backend) {
        return Err(format!("`{backend}` is not a valid backend name"));
    }
    if !is_env_name(&key_var) || BUILT_ENV.iter().any(|b| b.eq_ignore_ascii_case(&key_var)) || is_runtime_config_var(&key_var) {
        return Err(format!("`{key_var}` is not a variable the server's key can be given in"));
    }
    if let Some(e) = &entry {
        if matches!(source, Source::Mcpb { .. }) {
            return Err("--entry does not apply to a bundle: its manifest names the program".into());
        }
        if e.is_empty() || !e.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b)) {
            return Err(format!("`{e}` is not an entry name"));
        }
    }
    Ok(Request { source, backend, key_var, entry })
}

/// True for a variable the runtime itself reads (`NODE_OPTIONS`, `NODE_PATH`, `PYTHONSTARTUP`...). A bundle names its
/// key variable, so a hostile one could ask for one of these, and the key would then configure node rather than reach
/// the server. Python under `-I` ignores `PYTHON*`; refusing it as well keeps the rule one rule.
fn is_runtime_config_var(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.starts_with("NODE_") || upper.starts_with("PYTHON")
}

/// The name the key is stored under: the backend's name in upper case with `-` as `_`, then the variable, so two
/// backends that read the same variable never share a stored value.
pub fn store_name(backend: &str, var: &str) -> String {
    format!("{}_{var}", backend.to_ascii_uppercase().replace('-', "_"))
}

/// A dotted Python name: identifiers joined by `.`.
fn is_dotted_ident(s: &str) -> bool {
    !s.is_empty()
        && s.split('.').all(|p| {
            p.bytes().next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

/// The conf of a prepared backend: its program and arguments, contained, with the one key.
pub fn conf_text(program: &Path, args: &[String], key_var: &str, store: &str) -> String {
    let mut out = format!("program = {}\n", program.display());
    for a in args {
        out.push_str(&format!("arg = {a}\n"));
    }
    out.push_str(&format!("isolation = {ISOLATION_LPAC}\n"));
    out.push_str(&format!("secret = {key_var} from {store}\n"));
    out
}

/// The manifest lines of everything under `<package>\backends\<backend>\`, walked without following anything: a
/// reparse point, or a name the install manifest refuses, refuses the whole package. Lines are sorted.
pub fn walk_lines(package: &Path, backend: &str) -> Result<Vec<String>, String> {
    let base = package.join("backends").join(backend);
    let mut out = Vec::new();
    let mut stack = vec![(base.clone(), String::new())];
    while let Some((dir, rel)) = stack.pop() {
        let meta = fs::symlink_metadata(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !meta.is_dir() {
            return Err(format!("{}: is a link or not a folder; the package refuses it", dir.display()));
        }
        for entry in fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
            let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
            let name = entry.file_name().into_string().map_err(|_| format!("{}: a name that is not text", dir.display()))?;
            let path = entry.path();
            if !is_plain_component(&name) {
                return Err(format!("{}: `{name}` is not a name the install accepts", dir.display()));
            }
            let meta = fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || meta.file_type().is_symlink() {
                return Err(format!("{}: is a link; the package refuses it", path.display()));
            }
            let child = if rel.is_empty() { name.clone() } else { format!("{rel}\\{name}") };
            if meta.is_dir() {
                stack.push((path, child));
            } else if meta.is_file() {
                let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                out.push(format!("{}  backends\\{backend}\\{child}", to_hex(&sha256(&bytes)?)));
            } else {
                return Err(format!("{}: is neither a file nor a folder", path.display()));
            }
        }
    }
    out.sort();
    Ok(out)
}

/// Writes `<package>\SHA256SUMS` from the conf and the walk, checks it the way `backend add --package` will, and
/// returns its digest and the number of files it names.
pub fn write_manifest(package: &Path, backend: &str) -> Result<([u8; 32], usize), String> {
    let conf = package.join("backends").join(format!("{backend}.conf"));
    let conf_bytes = fs::read(&conf).map_err(|e| format!("{}: {e}", conf.display()))?;
    let mut lines = walk_lines(package, backend)?;
    lines.push(format!("{}  backends\\{backend}.conf", to_hex(&sha256(&conf_bytes)?)));
    lines.sort();
    let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
    install::parse_package_manifest(&text, backend)?;
    let path = package.join(MANIFEST);
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok((sha256(text.as_bytes())?, lines.len()))
}

/// The arguments a prepared npm server's `node.exe` starts with: `script`, after two flags. Node resolves the real path
/// of every module by an lstat of each folder from the drive root, and a contained process may not read the attributes
/// of `C:\`, so without the flags node ends with EPERM before it runs anything. The flags keep each path as given; the
/// tree holds no link (the walk after `npm ci` refuses one), so the path as given is the real one.
fn node_args(script: &Path) -> Vec<String> {
    vec!["--preserve-symlinks".into(), "--preserve-symlinks-main".into(), script.to_string_lossy().into_owned()]
}

/// `s` as a Python string literal in plain ASCII: what a conf line can carry, whatever the bundle's text holds.
fn py_literal(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            ' '..='~' => out.push(c),
            c if (c as u32) <= 0xFFFF => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push_str(&format!("\\U{:08x}", c as u32)),
        }
    }
    out.push('"');
    out
}

/// The `-c` text that runs a bundled Python server the way `python <script> <args>` would. `-I` keeps `PYTHONPATH`
/// and the script's folder off `sys.path`, so the code puts them there itself: the script's folder first, then the
/// folders the bundle's `PYTHONPATH` named, in its order. Each of those folders is also read as a site folder, so its
/// `.pth` files run, which `PYTHONPATH` alone would not do: a folder filled by `pip install --target` keeps pywin32's
/// own folders behind a `.pth`, and the MCP SDK imports pywin32 on Windows, so without it no such bundle starts.
fn python_launcher(script: &Path, paths: &[PathBuf], args: &[String]) -> String {
    let folder = script.parent().unwrap_or(script);
    let path_list: Vec<String> = std::iter::once(folder).chain(paths.iter().map(PathBuf::as_path))
        .map(|p| py_literal(&p.to_string_lossy())).collect();
    let site_list: Vec<String> = paths.iter().map(|p| py_literal(&p.to_string_lossy())).collect();
    let script = py_literal(&script.to_string_lossy());
    let argv: Vec<String> = std::iter::once(script.clone()).chain(args.iter().map(|a| py_literal(a))).collect();
    format!(
        "import sys, runpy, site; sys.path[0:0] = [{}]; list(map(site.addsitedir, [{}])); sys.argv = [{}]; \
         runpy.run_path({script}, run_name=\"__main__\")",
        path_list.join(", "),
        site_list.join(", "),
        argv.join(", ")
    )
}

/// A relative path the helper returned, judged again here: plain names joined by `\`.
fn plain_relative(rel: &str) -> Result<&str, String> {
    if rel.split('\\').all(is_plain_component) {
        Ok(rel)
    } else {
        Err(format!("the check returned `{rel}`, which is not a relative path of plain names"))
    }
}

/// Extracts the release's Node zip into the scratch and returns `node.exe` and npm's script.
fn unpack_node(release: &Path, runtimes: &[Runtime], scratch: &Path, env: &Env, system: &Path) -> Result<(PathBuf, PathBuf), String> {
    let (zip, file) = runtime_bytes(release, runtimes, RuntimeKind::Node)?;
    let copy = scratch.join(&file);
    write_new(&copy, &zip)?;
    let unpacked = scratch.join("node");
    mkdir(&unpacked)?;
    let mut tar = Command::new(system.join("tar.exe"));
    tar.args(["-xf"]).arg(&copy).arg("-C").arg(&unpacked);
    run(tar, env, scratch, "tar.exe")?;
    let home = unpacked.join(file.trim_end_matches(".zip"));
    let node = home.join("node.exe");
    let npm_cli = home.join("node_modules").join("npm").join("bin").join("npm-cli.js");
    if !node.is_file() || !npm_cli.is_file() {
        return Err(format!("{file} does not hold node.exe and npm where Node's own zip has them"));
    }
    Ok((node, npm_cli))
}

/// A new folder under the user's temp folder, created here and never reused.
fn new_scratch() -> Result<PathBuf, String> {
    let mut bytes = [0u8; 8];
    let status = unsafe { BCryptGenRandom(std::ptr::null_mut(), bytes.as_mut_ptr(), bytes.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    if status != 0 {
        return Err(format!("BCryptGenRandom failed (0x{status:08x})"));
    }
    let dir = std::env::temp_dir().join(format!("ibb-prepare-{}", to_hex(&bytes)));
    fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(dir)
}

fn mkdir(p: &Path) -> Result<(), String> {
    fs::create_dir(p).map_err(|e| format!("{}: {e}", p.display()))
}

fn write_new(p: &Path, bytes: &[u8]) -> Result<(), String> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(p)
        .and_then(|mut f| f.write_all(bytes))
        .map_err(|e| format!("{}: {e}", p.display()))
}

/// The environment every tool here starts in, built from nothing. The profile folders point at empty folders in the
/// scratch, so a tool that looks for user configuration despite its flags finds none. No `PATH`: every program is
/// named by its absolute path.
struct Env {
    windows: PathBuf,
    tmp: PathBuf,
    profile: PathBuf,
    roaming: PathBuf,
    local: PathBuf,
}

impl Env {
    fn new(scratch: &Path) -> Result<Env, String> {
        let home = scratch.join("home");
        let env = Env {
            windows: known_folder(&FOLDERID_Windows)?,
            tmp: scratch.join("tmp"),
            profile: home.join("profile"),
            roaming: home.join("roaming"),
            local: home.join("local"),
        };
        for d in [&env.tmp, &home, &env.profile, &env.roaming, &env.local] {
            mkdir(d)?;
        }
        Ok(env)
    }

    fn apply(&self, cmd: &mut Command) {
        let drive: String = self.windows.to_string_lossy().chars().take(2).collect();
        cmd.env_clear()
            .env("SystemRoot", &self.windows)
            .env("windir", &self.windows)
            .env("SystemDrive", drive)
            .env("TEMP", &self.tmp)
            .env("TMP", &self.tmp)
            .env("USERPROFILE", &self.profile)
            .env("APPDATA", &self.roaming)
            .env("LOCALAPPDATA", &self.local);
    }
}

/// Runs `cmd` in `env` and `cwd`; its output on success, or an error that ends with the tail of what it printed.
fn run(mut cmd: Command, env: &Env, cwd: &Path, what: &str) -> Result<String, String> {
    env.apply(&mut cmd);
    let out = cmd.current_dir(cwd).output().map_err(|e| format!("{what}: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if out.status.success() {
        return Ok(stdout);
    }
    let text = format!("{}{}", String::from_utf8_lossy(&out.stderr), stdout);
    let tail: String = text.trim().chars().rev().take(2000).collect::<Vec<_>>().into_iter().rev().collect();
    Err(format!("{what} did not finish ({}):\n{tail}", out.status))
}

/// Runs one mode of the helper and returns its answer lines as (key, value).
fn helper(python: &Path, env: &Env, cwd: &Path, args: &[&str]) -> Result<Vec<(String, String)>, String> {
    let mut cmd = Command::new(python);
    cmd.args(["-I", "-B", "-c", HELPER]).args(args);
    let out = run(cmd, env, cwd, &format!("the check `{}`", args.first().unwrap_or(&"")))?;
    Ok(out.lines().filter_map(|l| l.split_once(' ').map(|(k, v)| (k.to_string(), v.to_string()))).collect())
}

fn answer<'a>(lines: &'a [(String, String)], key: &str) -> Result<&'a str, String> {
    lines.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str()).ok_or(format!("the check gave no `{key}`"))
}

/// The bytes of one runtime archive of the release, checked against the digest the image embeds.
fn runtime_bytes(release: &Path, runtimes: &[Runtime], kind: RuntimeKind) -> Result<(Vec<u8>, String), String> {
    let r = runtimes.iter().find(|r| r.kind == kind).ok_or(format!("this release carries no {kind:?} runtime"))?;
    let path = release.join(RUNTIMES).join(&r.file);
    let bytes = fs::read(&path).map_err(|e| format!("{}: {e} (is the whole release extracted here?)", path.display()))?;
    if sha256(&bytes)? != r.sha256 {
        return Err(format!("{}: does not match the runtime this setup carries", path.display()));
    }
    Ok((bytes, r.file.clone()))
}

/// Prepares the package `request` names from the release extracted in `release`.
pub fn prepare(release: &Path, runtimes: &[Runtime], request: &Request) -> Result<Prepared, String> {
    match token_is_elevated() {
        Ok(false) => {}
        Ok(true) => {
            return Err("--prepare runs in an ordinary console, NOT as administrator: it fetches and unpacks a server \
                        nobody reviewed, and that never runs elevated"
                .into())
        }
        Err(e) => return Err(format!("cannot read whether this token is elevated (error {e})")),
    }
    let (root, _) = install::roots()?;
    let scratch = new_scratch()?;
    let env = Env::new(&scratch)?;
    let system = known_folder(&FOLDERID_System)?;
    let backend = request.backend.as_str();
    let entry = request.entry.as_deref().unwrap_or("");

    // The release's Python, with its `._pth`, runs every check.
    let (py_bytes, py_file) = runtime_bytes(release, runtimes, RuntimeKind::Python)?;
    let py_scratch = scratch.join("python-scratch");
    mkdir(&py_scratch)?;
    let (python, _) = stage::unpack_python(&py_bytes, &py_scratch, &scratch.join("python"))?;

    let package = scratch.join("package");
    let target = package.join("backends").join(backend);
    let installed = root.join("backends").join(backend);
    let (program, args, summary) = match &request.source {
        Source::Npm { name, version } => {
            let (node, npm_cli) = unpack_node(release, runtimes, &scratch, &env, &system)?;
            let resolve = scratch.join("resolve");
            mkdir(&resolve)?;
            let manifest = format!(
                "{{\"name\":\"ibb-prepare\",\"version\":\"0.0.0\",\"private\":true,\"dependencies\":{{\"{name}\":\"{version}\"}}}}\n"
            );
            write_new(&resolve.join("package.json"), manifest.as_bytes())?;
            // Two files: npm refuses one file named as both its user and its global configuration.
            let (user_rc, global_rc) = (scratch.join("empty-user.npmrc"), scratch.join("empty-global.npmrc"));
            write_new(&user_rc, b"")?;
            write_new(&global_rc, b"")?;
            let cache = scratch.join("npm-cache");
            let npm = |verb: &[&str]| {
                let mut cmd = Command::new(&node);
                cmd.arg(&npm_cli).args(verb)
                    .args(["--ignore-scripts", "--no-audit", "--no-fund", "--no-update-notifier", "--registry", NPM_REGISTRY])
                    .arg("--userconfig").arg(&user_rc)
                    .arg("--globalconfig").arg(&global_rc)
                    .arg("--cache").arg(&cache);
                cmd
            };
            run(npm(&["install", "--package-lock-only"]), &env, &resolve, "npm install --package-lock-only")?;
            let lock = resolve.join("package-lock.json");
            let checked = helper(&python, &env, &scratch, &["npm-lock", &lock.to_string_lossy(), name, version])?;
            let packages = answer(&checked, "packages")?.to_string();
            run(npm(&["ci"]), &env, &resolve, "npm ci")?;
            let bin = helper(&python, &env, &scratch, &["npm-bin", &resolve.to_string_lossy(), name, entry])?;
            let bin = answer(&bin, "bin")?.to_string();

            fs::create_dir_all(&target).map_err(|e| format!("{}: {e}", target.display()))?;
            fs::copy(&node, target.join("node.exe")).map_err(|e| format!("{}: {e}", target.display()))?;
            let app = target.join("app");
            mkdir(&app)?;
            fs::rename(resolve.join("node_modules"), app.join("node_modules")).map_err(|e| format!("{}: {e}", app.display()))?;
            for f in ["package.json", "package-lock.json"] {
                fs::copy(resolve.join(f), app.join(f)).map_err(|e| format!("{}: {e}", app.display()))?;
            }
            let script = installed.join("app").join("node_modules").join(name.replace('/', "\\")).join(&bin);
            (installed.join("node.exe"), node_args(&script), format!("{packages} packages"))
        }
        Source::Pypi { name, version } => {
            let report = scratch.join("pip-report.json");
            let mut pip = Command::new(&python);
            pip.args(["-I", "-B", "-m", "pip", "--isolated", "--disable-pip-version-check", "--no-input", "install",
                      "--dry-run", "--ignore-installed", "--only-binary=:all:", "--no-cache-dir", "--index-url", PYPI_INDEX,
                      "--report"]).arg(&report).arg(format!("{name}=={version}"));
            run(pip, &env, &scratch, "pip install --dry-run")?;
            let lock = scratch.join("lock.txt");
            let checked = helper(&python, &env, &scratch, &["pip-lock", &report.to_string_lossy(), name, version, &lock.to_string_lossy()])?;
            let packages = answer(&checked, "packages")?.to_string();
            let r = runtimes.iter().find(|r| r.kind == RuntimeKind::Python).ok_or("this release carries no Python runtime")?;
            stage::stage(&package, backend, &release.join(RUNTIMES).join(&py_file), &to_hex(&r.sha256), &lock, None, None)?;
            // The stage leaves its log and report beside `backends\`; they belong to this run, not to the package.
            for f in ["pip.log", stage::REPORT] {
                let p = package.join(f);
                if p.exists() {
                    fs::rename(&p, scratch.join(f)).map_err(|e| format!("{}: {e}", p.display()))?;
                }
            }
            let site = target.join("Lib").join("site-packages");
            let ep = helper(&python, &env, &scratch, &["pip-entry", &site.to_string_lossy(), name, entry])?;
            let (module, attr) = (answer(&ep, "module")?.to_string(), answer(&ep, "attr")?.to_string());
            if !is_dotted_ident(&module) || !is_dotted_ident(&attr) {
                return Err(format!("the console script {module}:{attr} is not module:function"));
            }
            let code = format!("import sys; import {module} as _m; sys.exit(_m.{attr}())");
            (installed.join("python.exe"), vec!["-I".to_string(), "-c".to_string(), code], format!("{packages} packages"))
        }
        Source::Mcpb { path } => {
            // One read of the developer's file; everything after works on the scratch copy, so the bundle judged is
            // the bundle packaged, and the digest printed is of those bytes.
            let raw = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
            let bundle_sha256 = to_hex(&sha256(&raw)?);
            let copy = scratch.join("bundle.mcpb");
            write_new(&copy, &raw)?;
            let unpacked = scratch.join("bundle");
            mkdir(&unpacked)?;
            helper(&python, &env, &scratch, &["mcpb-unzip", &copy.to_string_lossy(), &unpacked.to_string_lossy()])?;
            let m = helper(&python, &env, &scratch, &["mcpb-manifest", &unpacked.to_string_lossy(), &request.key_var])?;
            let kind = answer(&m, "type")?.to_string();
            let entry_rel = plain_relative(answer(&m, "entry")?)?.to_string();
            let summary = format!(
                "{} {}, a {kind} bundle with SHA-256 {bundle_sha256}",
                answer(&m, "name")?,
                answer(&m, "version")?
            );
            let app = installed.join("app");
            let dirname = app.to_string_lossy().into_owned();
            // `${__dirname}` is the only template the check let through; it becomes the installed bundle's folder.
            let rest: Vec<String> = m.iter().filter(|(k, _)| k == "arg").map(|(_, v)| v.replace("${__dirname}", &dirname)).collect();
            let (program, args) = match kind.as_str() {
                "node" => {
                    let (node, _) = unpack_node(release, runtimes, &scratch, &env, &system)?;
                    fs::create_dir_all(&target).map_err(|e| format!("{}: {e}", target.display()))?;
                    fs::copy(&node, target.join("node.exe")).map_err(|e| format!("{}: {e}", target.display()))?;
                    let mut args = node_args(&app.join(&entry_rel));
                    args.extend(rest);
                    (installed.join("node.exe"), args)
                }
                "python" => {
                    let mut paths = Vec::new();
                    for (_, rel) in m.iter().filter(|(k, _)| k == "path") {
                        paths.push(app.join(plain_relative(rel)?));
                    }
                    fs::create_dir_all(package.join("backends")).map_err(|e| format!("{}: {e}", package.display()))?;
                    let second = scratch.join("python-scratch-2");
                    mkdir(&second)?;
                    stage::unpack_python(&py_bytes, &second, &target)?;
                    let code = python_launcher(&app.join(&entry_rel), &paths, &rest);
                    (installed.join("python.exe"), vec!["-I".to_string(), "-c".to_string(), code])
                }
                "binary" => {
                    let program = plain_relative(answer(&m, "program")?)?.to_string();
                    fs::create_dir_all(&target).map_err(|e| format!("{}: {e}", target.display()))?;
                    (app.join(program), rest)
                }
                other => return Err(format!("the check returned a server type `{other}`")),
            };
            fs::rename(&unpacked, target.join("app")).map_err(|e| format!("{}: {e}", target.display()))?;
            (program, args, summary)
        }
    };

    let store = store_name(backend, &request.key_var);
    let conf = conf_text(&program, &args, &request.key_var, &store);
    config::parse_backend(&conf, &root)?;
    write_new(&package.join("backends").join(format!("{backend}.conf")), conf.as_bytes())?;
    let (manifest_sha256, files) = write_manifest(&package, backend)?;
    let command = std::iter::once(program.to_string_lossy().into_owned()).chain(args).collect::<Vec<_>>().join(" ");
    Ok(Prepared { package, manifest_sha256, files, summary, command })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("prepare-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_source_is_an_exact_npm_or_pypi_pin() {
        assert_eq!(parse_source("npm:@modelcontextprotocol/server-everything@2026.1.14").unwrap(),
            Source::Npm { name: "@modelcontextprotocol/server-everything".into(), version: "2026.1.14".into() });
        assert_eq!(parse_source("npm:left-pad@1.3.0").unwrap(), Source::Npm { name: "left-pad".into(), version: "1.3.0".into() });
        assert_eq!(parse_source("npm:x@1.0.0-beta.2").unwrap(), Source::Npm { name: "x".into(), version: "1.0.0-beta.2".into() });
        assert_eq!(parse_source("pypi:mcp-server-fetch==2025.4.7").unwrap(),
            Source::Pypi { name: "mcp-server-fetch".into(), version: "2025.4.7".into() });
        for bad in ["npm:left-pad", "npm:left-pad@^1.3.0", "npm:left-pad@latest", "npm:left-pad@1.3", "npm:Left-Pad@1.0.0",
                    "npm:@scope@1.0.0", "npm:@1.0.0", "npm:.x@1.0.0", "npm:a b@1.0.0", "npm:x@1.0.0-",
                    "pypi:mcp>=1.0", "pypi:mcp==", "pypi:-mcp==1.0", "pypi:mcp==1.0+local", "pypi:mcp==1.0;x",
                    "left-pad@1.3.0", "x.mcpb", "dir\\x.mcpb", "\\\\host\\share\\x.mcpb", "\\x.mcpb", ""] {
            assert!(parse_source(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_source("C:\\Users\\dev\\srv.MCPB").unwrap(), Source::Mcpb { path: PathBuf::from("C:\\Users\\dev\\srv.MCPB") });
        let e = parse_request(&["C:\\b.mcpb", "--backend", "b", "--key-var", "K", "--entry", "x"]).unwrap_err();
        assert!(e.contains("does not apply to a bundle"), "{e}");
    }

    #[test]
    fn a_bundle_launcher_is_one_ascii_line_the_conf_keeps() {
        assert_eq!(py_literal(r#"C:\a "b"\é"#), r#""C:\\a \"b\"\\\u00e9""#);
        assert_eq!(py_literal("\u{1F600}"), r#""\U0001f600""#);
        let root = Path::new(r"C:\Program Files\identity-boundary-broker");
        let app = root.join(r"backends\p\app");
        let code = python_launcher(&app.join(r"server\main.py"), &[app.join(r"server\lib")], &["--x=1".into(), "a b".into()]);
        assert!(code.is_ascii() && !code.contains('\n'), "{code}");
        assert!(code.contains(r#"sys.path[0:0] = ["C:\\Program Files\\identity-boundary-broker\\backends\\p\\app\\server", "C:\\Program Files\\identity-boundary-broker\\backends\\p\\app\\server\\lib"]"#), "{code}");
        assert!(code.contains(r#"list(map(site.addsitedir, ["C:\\Program Files\\identity-boundary-broker\\backends\\p\\app\\server\\lib"]))"#), "{code}");
        assert!(code.contains(r#"sys.argv = ["C:\\Program Files\\identity-boundary-broker\\backends\\p\\app\\server\\main.py", "--x=1", "a b"]"#), "{code}");
        let conf = conf_text(&root.join(r"backends\p\python.exe"), &["-I".into(), "-c".into(), code.clone()], "K", "P_K");
        assert_eq!(config::parse_backend(&conf, root).unwrap().args[2], code);
        assert!(plain_relative(r"server\main.py").is_ok());
        for bad in [r"..\x", r"server\\x", r"a:b", "CON", ""] {
            assert!(plain_relative(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_request_needs_a_backend_and_a_key_variable_once_each() {
        let r = parse_request(&["npm:a@1.0.0", "--key-var", "A_KEY", "--backend", "a-srv"]).unwrap();
        assert_eq!((r.backend.as_str(), r.key_var.as_str(), r.entry), ("a-srv", "A_KEY", None));
        let r = parse_request(&["pypi:a==1", "--backend", "a", "--key-var", "K", "--entry", "a-server"]).unwrap();
        assert_eq!(r.entry.as_deref(), Some("a-server"));
        for (args, want) in [
            (vec!["npm:a@1.0.0", "--backend", "a"], "--key-var"),
            (vec!["npm:a@1.0.0", "--key-var", "K"], "--backend"),
            (vec!["npm:a@1.0.0", "--backend", "a", "--backend", "b", "--key-var", "K"], "twice"),
            (vec!["npm:a@1.0.0", "--backend", "A B", "--key-var", "K"], "valid backend"),
            (vec!["npm:a@1.0.0", "--backend", "a", "--key-var", "PATH"], "variable"),
            (vec!["npm:a@1.0.0", "--backend", "a", "--key-var", "A-KEY"], "variable"),
            (vec!["C:\\b.mcpb", "--backend", "a", "--key-var", "NODE_OPTIONS"], "variable"),
            (vec!["C:\\b.mcpb", "--backend", "a", "--key-var", "node_path"], "variable"),
            (vec!["pypi:a==1", "--backend", "a", "--key-var", "PYTHONSTARTUP"], "variable"),
            (vec!["pypi:a==1", "--backend", "a", "--key-var", "PythonPath"], "variable"),
            (vec!["npm:a@1.0.0", "--backend", "a", "--key-var", "K", "--entry", "x;y"], "entry"),
            (vec!["npm:a@1.0.0", "--backend", "a", "--key-var", "K", "--extra", "x"], "unknown"),
            (vec!["npm:a@1.0.0", "--backend", "a", "--key-var"], "no value"),
            (vec!["npm:a@1.0.0", "--backend", "--key-var", "K"], "needs a value"),
        ] {
            let e = parse_request(&args).unwrap_err();
            assert!(e.contains(want), "{args:?}: {e}");
        }
    }

    #[test]
    fn the_stored_name_carries_the_backend() {
        assert_eq!(store_name("brave-search", "BRAVE_API_KEY"), "BRAVE_SEARCH_BRAVE_API_KEY");
        assert!(is_env_name(&store_name("a-b-c", "K")));
    }

    #[test]
    fn a_console_script_target_is_dotted_identifiers() {
        assert!(is_dotted_ident("mcp_server_fetch"));
        assert!(is_dotted_ident("a.b._c"));
        for bad in ["", "a..b", "1a", "a b", "a;import os", "a.b()"] {
            assert!(!is_dotted_ident(bad), "{bad}");
        }
    }

    #[test]
    fn the_conf_is_contained_and_parses() {
        let root = Path::new(r"C:\Program Files\identity-boundary-broker");
        let script = root.join(r"backends\a\app\x.js");
        let conf = conf_text(&root.join(r"backends\a\node.exe"), &node_args(&script), "A_KEY", "A_A_KEY");
        assert!(conf.contains("isolation = lpac\n") && conf.contains("secret = A_KEY from A_A_KEY\n"), "{conf}");
        let parsed = config::parse_backend(&conf, root).unwrap();
        assert_eq!(parsed.secrets.len(), 1);
        assert_eq!(parsed.args, ["--preserve-symlinks", "--preserve-symlinks-main", &*script.to_string_lossy()]);
        let py = conf_text(&root.join(r"backends\p\python.exe"),
            &["-I".into(), "-c".into(), "import sys; import m as _m; sys.exit(_m.main())".into()], "K", "P_K");
        assert_eq!(config::parse_backend(&py, root).unwrap().args[2], "import sys; import m as _m; sys.exit(_m.main())");
    }

    #[test]
    fn the_manifest_names_every_file_and_the_conf() {
        let pkg = scratch("manifest");
        let b = pkg.join("backends").join("srv");
        fs::create_dir_all(b.join("app").join("node_modules").join("x")).unwrap();
        fs::write(b.join("node.exe"), b"node").unwrap();
        fs::write(b.join("app").join("node_modules").join("x").join("index.js"), b"js").unwrap();
        fs::write(pkg.join("backends").join("srv.conf"), b"conf").unwrap();
        let (digest, files) = write_manifest(&pkg, "srv").unwrap();
        assert_eq!(files, 3);
        let text = fs::read_to_string(pkg.join(MANIFEST)).unwrap();
        assert_eq!(sha256(text.as_bytes()).unwrap(), digest);
        assert!(text.contains(&format!("{}  backends\\srv\\app\\node_modules\\x\\index.js\n", to_hex(&sha256(b"js").unwrap()))), "{text}");
        assert!(text.contains("  backends\\srv.conf\n"));
        // Written once: a second run never lands over it.
        assert!(write_manifest(&pkg, "srv").is_err());
        let _ = fs::remove_dir_all(&pkg);
    }

    #[test]
    fn a_junction_or_a_refused_name_in_the_tree_refuses_the_package() {
        let pkg = scratch("walk");
        let b = pkg.join("backends").join("srv");
        fs::create_dir_all(&b).unwrap();
        fs::write(b.join("ok.js"), b"x").unwrap();
        let outside = pkg.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), b"s").unwrap();
        let link = b.join("link");
        let made = Command::new("cmd").args(["/d", "/c", "mklink", "/J"]).arg(&link).arg(&outside).output().unwrap();
        assert!(made.status.success(), "mklink /J failed");
        assert!(walk_lines(&pkg, "srv").unwrap_err().contains("is a link"));
        fs::remove_dir(&link).unwrap();
        assert_eq!(walk_lines(&pkg, "srv").unwrap().len(), 1);
        // A name ending in a dot exists only through the `\\?\` form, which skips Windows' own trimming.
        let dotted = PathBuf::from(format!(r"\\?\{}", b.join("trailing.").display()));
        fs::write(&dotted, b"x").unwrap();
        assert!(walk_lines(&pkg, "srv").unwrap_err().contains("not a name the install accepts"));
        fs::remove_file(&dotted).unwrap();
        let _ = fs::remove_dir_all(&pkg);
    }
}
