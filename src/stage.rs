//! `broker stage`: builds a Python backend's program tree, WITHOUT elevation, for `broker install` to copy.
//!
//! The interpreter is the NuGet `python` package, pinned by its SHA-256 and extracted by the system's `tar.exe`.
//! Beside its DLL the stage writes a `._pth` file ending with `import site`, so the interpreter ignores the registry
//! and the environment and still processes `site-packages`.
//!
//! The wheels go into the interpreter's own `site-packages` through its own pip, from a lock that pins every package
//! by hash: binary packages only, no dependency resolution, no cache, `PIP_CONFIG_FILE` naming the null device and an
//! environment built here. The stage refuses unless every distribution the lock names is present at its version and
//! nothing else is, except the pip the package ships, and it reports every `.pth` file the wheels brought.
//!
//! `--modules <folder>` copies that folder's top-level `.py` files beside `python.exe` and reports each one's SHA-256.
//! A module named like anything importable from another entry of the staged interpreter's `sys.path` is refused.
//!
//! `--wheels <folder>` offers that folder's `.whl` files to pip as a local source, for a locked package no index
//! serves as a wheel (one reviewed and built once by the lock's owner). The folder must hold plain `.whl` files and
//! nothing else; each is read once into the stage and pip reads that copy, so the bytes hashed in the report are the
//! bytes pip saw. The lock's hashes still decide: a wheel the lock does not pin by hash is never installed.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use std::process::Command;

use crate::digest::{parse_sha256, sha256, to_hex};
use crate::{is_valid_backend, known_folder, token_is_elevated};
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
use windows_sys::Win32::UI::Shell::{FOLDERID_System, FOLDERID_Windows};

/// The report the stage leaves beside `backends\`.
pub const REPORT: &str = "stage-report.txt";

/// The one index pip is pointed at, named explicitly so nothing pip might read can choose another.
pub const PYPI_INDEX: &str = "https://pypi.org/simple";

/// `name==version` per package of a pip requirements lock, names normalised; options and comments skipped.
pub fn parse_lock(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('-') {
            continue;
        }
        let spec = line.split_whitespace().next().unwrap_or("");
        let Some((name, version)) = spec.split_once("==") else {
            return Err(format!("lock line is not name==version: {line}"));
        };
        if name.is_empty() || version.is_empty() || name.contains('[') || version.contains(';') {
            return Err(format!("lock line is not a plain pin: {line}"));
        }
        if out.insert(normalise(name), version.to_string()).is_some() {
            return Err(format!("the lock pins {name} twice"));
        }
    }
    if out.is_empty() {
        return Err("the lock pins nothing".into());
    }
    Ok(out)
}

/// A distribution name the way PEP 503 compares it: lower case, runs of `-`, `_` and `.` as one `-`.
pub fn normalise(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut sep = false;
    for c in name.chars() {
        if c == '-' || c == '_' || c == '.' {
            sep = true;
        } else {
            if sep && !out.is_empty() {
                out.push('-');
            }
            sep = false;
            out.extend(c.to_lowercase());
        }
    }
    out
}

/// `name-version.dist-info` as (normalised name, version); the version never holds a `-`.
pub fn parse_dist_info(dir_name: &str) -> Option<(String, String)> {
    let stem = dir_name.strip_suffix(".dist-info")?;
    let (name, version) = stem.rsplit_once('-')?;
    (!name.is_empty() && !version.is_empty()).then(|| (normalise(name), version.to_string()))
}

/// The `._pth` the stage writes: the standard library, the extension modules, the prefix, then `site`.
pub fn pth_text(dll_stem: &str) -> String {
    format!("{dll_stem}.zip\r\nDLLs\r\nLib\r\n.\r\nimport site\r\n")
}

/// The module a file name holds, when it is a `.py` file whose stem Python can import by name.
pub fn module_name(file_name: &str) -> Option<&str> {
    let stem = file_name.strip_suffix(".py")?;
    let mut bytes = stem.bytes();
    let first = bytes.next()?;
    ((first.is_ascii_alphabetic() || first == b'_') && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        .then_some(stem)
}

/// Every top-level name importable from `dirs`: a file or a folder, up to its first dot, lower case (the file system
/// compares names without case, so the import system can find either spelling).
fn importable_names(dirs: &[&Path]) -> Result<std::collections::BTreeSet<String>, String> {
    let mut names = std::collections::BTreeSet::new();
    for dir in dirs {
        for entry in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
            let name = entry.map_err(|e| e.to_string())?.file_name().to_string_lossy().into_owned();
            names.insert(name.split('.').next().unwrap_or("").to_ascii_lowercase());
        }
    }
    Ok(names)
}

/// The folders whose names a module at `root` must not take: every entry of `sys_path` (one per line, as the staged
/// interpreter prints it) other than `root` itself. An entry that does not exist holds nothing; one that exists and is
/// not a folder is refused.
pub fn shadowing_dirs(sys_path: &str, root: &Path) -> Result<Vec<std::path::PathBuf>, String> {
    let root = fs::canonicalize(root).map_err(|e| format!("{}: {e}", root.display()))?;
    let mut dirs = Vec::new();
    for line in sys_path.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let entry = Path::new(line);
        let Ok(meta) = fs::metadata(entry) else { continue };
        if !meta.is_dir() {
            return Err(format!("{line}: is on the interpreter's path and is not a folder, so its names cannot be read"));
        }
        if fs::canonicalize(entry).map_err(|e| format!("{line}: {e}"))? != root {
            dirs.push(entry.to_path_buf());
        }
    }
    Ok(dirs)
}

/// Copies the top-level `.py` files of `source` into `target`, refusing a module that would replace a name importable
/// from `shadowed`, a link, any other file, and a folder holding no module. Subfolders (tests, say) are not copied.
/// Each file is read once and written from those bytes. Returns each module's file name and SHA-256.
pub fn copy_modules(source: &Path, target: &Path, shadowed: &[&Path]) -> Result<Vec<(String, [u8; 32])>, String> {
    let taken = importable_names(shadowed)?;
    let mut copied = Vec::new();
    let mut entries = fs::read_dir(source)
        .map_err(|e| format!("{}: {e}", source.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", source.display()))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if meta.file_type().is_symlink() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(format!("{}: is a link, and a module is copied only from a plain file", path.display()));
        }
        if meta.is_dir() {
            continue;
        }
        let module = module_name(&name)
            .ok_or_else(|| format!("{}: is not a module (a `.py` file named like one)", path.display()))?;
        if taken.contains(&module.to_ascii_lowercase()) {
            return Err(format!(
                "{}: `{module}` is already importable from the interpreter or its wheels, and this would replace it",
                path.display()
            ));
        }
        let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let dest = target.join(&name);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)
            .and_then(|mut f| f.write_all(&bytes))
            .map_err(|e| format!("{}: {e}", dest.display()))?;
        copied.push((name, sha256(&bytes)?));
    }
    if copied.is_empty() {
        return Err(format!("{} holds no module", source.display()));
    }
    Ok(copied)
}

/// The optional tail of `broker stage`: `--modules <folder>` and `--wheels <folder>`, each at most once, in any order.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StageOptions<'a> {
    pub modules: Option<&'a Path>,
    pub wheels: Option<&'a Path>,
}

pub fn parse_stage_options<'a>(tail: &[&'a str]) -> Result<StageOptions<'a>, String> {
    let mut o = StageOptions::default();
    let mut rest = tail;
    while let [flag, value, more @ ..] = rest {
        let slot = match *flag {
            "--modules" => &mut o.modules,
            "--wheels" => &mut o.wheels,
            _ => return Err(format!("stage: unknown option `{flag}`")),
        };
        if slot.is_some() {
            return Err(format!("stage: {flag} given twice"));
        }
        if value.starts_with("--") {
            return Err(format!("stage: {flag} needs a folder, not `{value}`"));
        }
        *slot = Some(Path::new(*value));
        rest = more;
    }
    if let [extra] = rest {
        return Err(format!("stage: `{extra}` has no value or is not an option"));
    }
    Ok(o)
}

/// Copies every `.whl` file of `source` into `target` (which must not exist), refusing a link, a folder, any other
/// file and a source holding no wheel. Each file is read once and written from those bytes. Returns each wheel's file
/// name and SHA-256.
pub fn copy_wheels(source: &Path, target: &Path) -> Result<Vec<(String, [u8; 32])>, String> {
    let meta = fs::symlink_metadata(source).map_err(|e| format!("{}: {e}", source.display()))?;
    if meta.file_type().is_symlink() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !meta.is_dir() {
        return Err(format!("{}: --wheels must be a plain folder", source.display()));
    }
    let mut entries = fs::read_dir(source)
        .map_err(|e| format!("{}: {e}", source.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", source.display()))?;
    entries.sort_by_key(|e| e.file_name());
    fs::create_dir(target).map_err(|e| format!("{}: {e}", target.display()))?;
    let mut copied = Vec::new();
    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if meta.file_type().is_symlink() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(format!("{}: is a link, and a wheel is copied only from a plain file", path.display()));
        }
        if meta.is_dir() || !name.to_ascii_lowercase().ends_with(".whl") {
            return Err(format!("{}: is not a wheel, and --wheels holds wheels only", path.display()));
        }
        let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let dest = target.join(&name);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)
            .and_then(|mut f| f.write_all(&bytes))
            .map_err(|e| format!("{}: {e}", dest.display()))?;
        copied.push((name, sha256(&bytes)?));
    }
    if copied.is_empty() {
        return Err(format!("{} holds no wheel", source.display()));
    }
    Ok(copied)
}

/// Unpacks the `tools\` folder of a NuGet `python` package, given as bytes already checked by the caller, into
/// `target` (which must not exist), and writes the `._pth` beside its DLL. Returns `python.exe` and the DLL's stem.
/// The bytes are written once into `scratch` and the system's `tar.exe` extracts that copy, never the caller's path.
/// Without the `._pth`, the interpreter would read module paths from the registry, which the user can write.
pub fn unpack_python(package: &[u8], scratch: &Path, target: &Path) -> Result<(std::path::PathBuf, String), String> {
    let system = known_folder(&FOLDERID_System)?;
    let windows = known_folder(&FOLDERID_Windows)?;
    let copy = scratch.join("python.nupkg");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&copy)
        .and_then(|mut f| f.write_all(package))
        .map_err(|e| format!("{}: {e}", copy.display()))?;
    let unpacked = scratch.join("python-package");
    fs::create_dir(&unpacked).map_err(|e| format!("{}: {e}", unpacked.display()))?;
    let tar = Command::new(system.join("tar.exe"))
        .args(["-xf"]).arg(&copy).arg("-C").arg(&unpacked).arg("tools")
        .env_clear().env("SystemRoot", &windows)
        .current_dir(scratch)
        .status().map_err(|e| format!("tar.exe: {e}"))?;
    if !tar.success() {
        return Err(format!("tar.exe could not extract the package ({tar})"));
    }
    fs::rename(unpacked.join("tools"), target).map_err(|e| format!("{}: {e}", target.display()))?;
    let python = target.join("python.exe");
    let dll_stem = fs::read_dir(target).map_err(|e| format!("{}: {e}", target.display()))?
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter_map(|n| n.strip_suffix(".dll").map(str::to_string))
        .find(|s| s.len() > "python3".len() && s.starts_with("python3") && s["python3".len()..].bytes().all(|b| b.is_ascii_digit()))
        .ok_or("the package holds no python3NN.dll")?;
    if !python.is_file() {
        return Err("the package holds no python.exe".into());
    }
    let pth = target.join(format!("{dll_stem}._pth"));
    fs::write(&pth, pth_text(&dll_stem)).map_err(|e| format!("{}: {e}", pth.display()))?;
    Ok((python, dll_stem))
}

pub fn stage(
    out: &Path,
    backend: &str,
    python_package: &Path,
    python_sha256: &str,
    lock: &Path,
    modules: Option<&Path>,
    wheels: Option<&Path>,
) -> Result<(), String> {
    match token_is_elevated() {
        Ok(false) => {}
        Ok(true) => return Err("stage runs WITHOUT elevation: a package manager never runs elevated here".into()),
        Err(e) => return Err(format!("cannot read whether this token is elevated (error {e})")),
    }
    if !is_valid_backend(backend) {
        return Err(format!("`{backend}` is not a valid backend name"));
    }
    let expected = parse_sha256(python_sha256).ok_or("--python-sha256 is not 64 hexadecimal digits")?;
    if out.exists() && fs::read_dir(out).map_err(|e| format!("{}: {e}", out.display()))?.next().is_some() {
        return Err(format!("{} exists and is not empty", out.display()));
    }
    let lock_bytes = fs::read(lock).map_err(|e| format!("{}: {e}", lock.display()))?;
    let pins = parse_lock(std::str::from_utf8(&lock_bytes).map_err(|_| "the lock is not UTF-8")?)?;

    let package = fs::read(python_package).map_err(|e| format!("{}: {e}", python_package.display()))?;
    let got = sha256(&package)?;
    if got != expected {
        return Err(format!("{} has SHA-256 {}, not {}", python_package.display(), to_hex(&got), to_hex(&expected)));
    }
    let backends = out.join("backends");
    let target = backends.join(backend);
    let scratch = out.join("scratch");
    for d in [&backends, &scratch] {
        fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    let system = known_folder(&FOLDERID_System)?;
    let windows = known_folder(&FOLDERID_Windows)?;
    let (python, dll_stem) = unpack_python(&package, &scratch, &target)?;
    let pth = target.join(format!("{dll_stem}._pth"));

    let local_wheels = match wheels {
        Some(dir) => {
            let copy = scratch.join("wheels");
            Some((copy_wheels(dir, &copy)?, copy))
        }
        None => None,
    };
    let log = out.join("pip.log");
    let mut pip = Command::new(&python);
    // `-B`: pip's own modules are imported from the target's site-packages, and without it their bytecode, which
    // carries a timestamp, would land in the tree and change its digest from one stage to the next.
    pip.args(["-I", "-B", "-m", "pip", "--isolated", "--disable-pip-version-check", "--no-input", "install",
              "--index-url", PYPI_INDEX,
              "--only-binary=:all:", "--require-hashes", "--no-deps", "--no-compile", "--no-cache-dir",
              "--no-warn-script-location", "--log"]).arg(&log);
    if let Some((_, copy)) = &local_wheels {
        pip.arg("--find-links").arg(copy);
    }
    let status = pip.arg("-r").arg(lock)
        .env_clear()
        .env("SystemRoot", &windows)
        .env("PATH", &system)
        .env("TEMP", &scratch)
        .env("TMP", &scratch)
        .env("PIP_CONFIG_FILE", "nul")
        .current_dir(&scratch)
        .status().map_err(|e| format!("{}: {e}", python.display()))?;
    if !status.success() {
        return Err(format!("pip did not finish ({status}); its log is {}", log.display()));
    }

    let site = target.join("Lib").join("site-packages");
    let mut found: BTreeMap<String, String> = BTreeMap::new();
    let mut pth_files = Vec::new();
    for entry in fs::read_dir(&site).map_err(|e| format!("{}: {e}", site.display()))? {
        let name = entry.map_err(|e| e.to_string())?.file_name().to_string_lossy().into_owned();
        if let Some((n, v)) = parse_dist_info(&name) {
            found.insert(n, v);
        } else if name.to_ascii_lowercase().ends_with(".pth") {
            pth_files.push(name);
        }
    }
    let pip_version = found.remove("pip").ok_or("the interpreter's own pip is gone from site-packages")?;
    let mut problems = Vec::new();
    for (n, v) in &pins {
        match found.get(n) {
            Some(have) if have == v => {}
            Some(have) => problems.push(format!("{n}: {have} installed, {v} locked")),
            None => problems.push(format!("{n}=={v} is locked and not installed")),
        }
    }
    for (n, v) in &found {
        if !pins.contains_key(n) {
            problems.push(format!("{n}=={v} is installed and not locked"));
        }
    }
    if !problems.is_empty() {
        return Err(format!("site-packages does not match the lock: {}", problems.join("; ")));
    }
    let copied = match modules {
        Some(dir) => {
            // The path as the backend will see it: the same interpreter, `-I`, after `site` ran every `.pth`.
            let printed = Command::new(&python)
                .args(["-I", "-c", "import sys; sys.stdout.buffer.write('\\n'.join(sys.path).encode('utf-8'))"])
                .env_clear()
                .env("SystemRoot", &windows)
                .env("PATH", &system)
                .env("TEMP", &scratch)
                .env("TMP", &scratch)
                .current_dir(&scratch)
                .output().map_err(|e| format!("{}: {e}", python.display()))?;
            if !printed.status.success() {
                return Err(format!("the staged interpreter could not print its path ({})", printed.status));
            }
            let sys_path = String::from_utf8(printed.stdout).map_err(|_| "the interpreter's path is not UTF-8")?;
            let dirs = shadowing_dirs(&sys_path, &target)?;
            copy_modules(dir, &target, &dirs.iter().map(|d| d.as_path()).collect::<Vec<_>>())?
        }
        None => Vec::new(),
    };
    fs::remove_dir_all(&scratch).map_err(|e| format!("{}: {e}", scratch.display()))?;

    let mut report = String::new();
    report.push_str(&format!("backend: {backend}\r\n"));
    report.push_str(&format!("python package: {} SHA-256 {}\r\n", python_package.display(), to_hex(&got)));
    report.push_str(&format!("interpreter: {} with {}\r\n", dll_stem, pth.file_name().unwrap_or_default().to_string_lossy()));
    report.push_str(&format!("program: backends\\{backend}\\python.exe, whose configuration must start `arg = -I`\r\n"));
    report.push_str(&format!("pip: {pip_version}\r\n"));
    report.push_str(&format!("lock: {} SHA-256 {}, {} packages, all installed at their pins\r\n",
        lock.display(), to_hex(&sha256(&lock_bytes)?), pins.len()));
    report.push_str(&format!(".pth files in site-packages: {}\r\n",
        if pth_files.is_empty() { "none".to_string() } else { pth_files.join(", ") }));
    if let (Some(dir), Some((offered, _))) = (wheels, &local_wheels) {
        report.push_str(&format!("local wheels offered to pip from {}:\r\n", dir.display()));
        for (name, hash) in offered {
            report.push_str(&format!("  {name} SHA-256 {}\r\n", to_hex(hash)));
        }
    }
    if let Some(dir) = modules {
        report.push_str(&format!("modules from {}:\r\n", dir.display()));
        for (name, hash) in &copied {
            report.push_str(&format!("  backends\\{backend}\\{name} SHA-256 {}\r\n", to_hex(hash)));
        }
    }
    let report_path = out.join(REPORT);
    fs::write(&report_path, &report).map_err(|e| format!("{}: {e}", report_path.display()))?;
    print!("{}", report.replace("\r\n", "\n"));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_uv_lock_reads_as_its_pins() {
        let lock = "# generated\naiofile==3.12.3 \\\n    --hash=sha256:5c1b \\\n    --hash=sha256:caa6\n    # via x\nPydantic_Core==2.46.5 \\\n    --hash=sha256:ab\n";
        let pins = parse_lock(lock).unwrap();
        assert_eq!(pins.get("aiofile").map(String::as_str), Some("3.12.3"));
        assert_eq!(pins.get("pydantic-core").map(String::as_str), Some("2.46.5"));
        assert_eq!(pins.len(), 2);
    }

    #[test]
    fn a_lock_that_is_not_plain_pins_is_refused() {
        assert!(parse_lock("requests>=2\n").is_err());
        assert!(parse_lock("a==1\nA==1\n").is_err());
        assert!(parse_lock("# only comments\n").is_err());
        assert!(parse_lock("x[extra]==1\n").is_err());
    }

    #[test]
    fn names_compare_the_pep_503_way() {
        assert_eq!(normalise("Pydantic_Core"), "pydantic-core");
        assert_eq!(normalise("zope.interface"), "zope-interface");
        assert_eq!(normalise("a--b__c"), "a-b-c");
    }

    #[test]
    fn dist_info_names_split_at_the_last_dash() {
        assert_eq!(parse_dist_info("pydantic_core-2.46.5.dist-info"), Some(("pydantic-core".into(), "2.46.5".into())));
        assert_eq!(parse_dist_info("pywin32-312.dist-info"), Some(("pywin32".into(), "312".into())));
        assert_eq!(parse_dist_info("pywin32_system32"), None);
    }

    #[test]
    fn only_an_importable_py_stem_is_a_module() {
        assert_eq!(module_name("workspace_write_proxy.py"), Some("workspace_write_proxy"));
        assert_eq!(module_name("_private.py"), Some("_private"));
        for bad in ["README.md", "a-b.py", "1st.py", ".py", "x.py.bak", "x.pyc", "pkg"] {
            assert_eq!(module_name(bad), None, "{bad}");
        }
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("stage-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn the_stage_options_come_in_any_order_once_each() {
        let o = parse_stage_options(&["--wheels", "w", "--modules", "m"]).unwrap();
        assert_eq!(o, StageOptions { modules: Some(Path::new("m")), wheels: Some(Path::new("w")) });
        assert_eq!(parse_stage_options(&[]).unwrap(), StageOptions::default());
        assert_eq!(parse_stage_options(&["--modules", "m"]).unwrap().wheels, None);
        assert!(parse_stage_options(&["--wheels", "a", "--wheels", "b"]).unwrap_err().contains("twice"));
        assert!(parse_stage_options(&["--wheels"]).is_err());
        assert!(parse_stage_options(&["--wheels", "--modules"]).is_err());
        assert!(parse_stage_options(&["--index", "x"]).unwrap_err().contains("unknown"));
        assert!(parse_stage_options(&["--modules", "m", "extra"]).is_err());
    }

    #[test]
    fn wheels_are_copied_with_their_digests_and_nothing_else_is_accepted() {
        let root = scratch("wheels");
        let source = root.join("source");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("pyaes-1.6.1-py3-none-any.whl"), b"PK wheel").unwrap();
        let copied = copy_wheels(&source, &root.join("copy")).unwrap();
        assert_eq!(copied.len(), 1);
        assert_eq!(copied[0].1, sha256(b"PK wheel").unwrap());
        assert_eq!(fs::read(root.join("copy").join("pyaes-1.6.1-py3-none-any.whl")).unwrap(), b"PK wheel");

        fs::write(source.join("pyaes-1.6.1.tar.gz"), b"sdist").unwrap();
        assert!(copy_wheels(&source, &root.join("copy2")).unwrap_err().contains("not a wheel"));
        fs::remove_file(source.join("pyaes-1.6.1.tar.gz")).unwrap();
        fs::create_dir(source.join("sub.whl")).unwrap();
        assert!(copy_wheels(&source, &root.join("copy3")).unwrap_err().contains("not a wheel"));
        fs::remove_dir(source.join("sub.whl")).unwrap();

        let empty = root.join("empty");
        fs::create_dir(&empty).unwrap();
        assert!(copy_wheels(&empty, &root.join("copy4")).unwrap_err().contains("holds no wheel"));
        assert!(copy_wheels(&source.join("pyaes-1.6.1-py3-none-any.whl"), &root.join("copy5")).is_err());
        // The target is created fresh: a copy never lands over an existing folder.
        assert!(copy_wheels(&source, &root.join("copy")).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_junction_as_the_wheel_folder_is_refused() {
        let root = scratch("wheels-junction");
        let real = root.join("real");
        fs::create_dir_all(&real).unwrap();
        fs::write(real.join("a-1-py3-none-any.whl"), b"x").unwrap();
        let link = root.join("link");
        let made = Command::new("cmd").args(["/d", "/c", "mklink", "/J"]).arg(&link).arg(&real).output().unwrap();
        assert!(made.status.success(), "mklink /J failed");
        assert!(copy_wheels(&link, &root.join("copy")).unwrap_err().contains("plain folder"));
        let _ = fs::remove_dir(&link);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn modules_land_beside_the_interpreter_with_their_digests_and_subfolders_stay_behind() {
        let root = scratch("modules");
        let (source, target, site) = (root.join("source"), root.join("target"), root.join("site"));
        for d in [&source, &target, &site, &source.join("tests")] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(source.join("gate.py"), b"A = 1\n").unwrap();
        fs::write(source.join("proxy.py"), b"import gate\n").unwrap();
        fs::write(source.join("tests").join("test_gate.py"), b"").unwrap();
        fs::write(site.join("main.py"), b"").unwrap();
        let copied = copy_modules(&source, &target, &[&site]).unwrap();
        assert_eq!(copied.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), ["gate.py", "proxy.py"]);
        assert_eq!(copied[0].1, sha256(b"A = 1\n").unwrap());
        assert_eq!(fs::read(target.join("proxy.py")).unwrap(), b"import gate\n");
        assert!(!target.join("tests").exists() && !target.join("test_gate.py").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_module_that_would_replace_an_importable_name_is_refused() {
        let root = scratch("shadow");
        let (source, target, lib, site) = (root.join("source"), root.join("target"), root.join("Lib"), root.join("site"));
        for d in [&source, &target, &lib, &site, &site.join("Pkg")] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(lib.join("json.py"), b"").unwrap();
        fs::write(site.join("main.py"), b"").unwrap();
        fs::write(site.join("_speed.cp313-win_amd64.pyd"), b"").unwrap();
        for name in ["main.py", "JSON.py", "pkg.py", "_speed.py"] {
            let only = source.join(name);
            fs::write(&only, b"").unwrap();
            let e = copy_modules(&source, &target, &[&lib, &site]).unwrap_err();
            assert!(e.contains("would replace it"), "{name}: {e}");
            fs::remove_file(&only).unwrap();
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_module_named_like_a_file_in_a_folder_a_pth_adds_is_refused() {
        let root = scratch("pth");
        let target = root.join("program");
        let site = target.join("Lib").join("site-packages");
        let added = site.join("win32").join("lib");
        let source = root.join("source");
        for d in [&target.join("DLLs"), &added, &source] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(added.join("win32con.py"), b"").unwrap();
        fs::write(source.join("win32con.py"), b"").unwrap();
        // As the staged interpreter prints it: a missing zip, the standard folders, the root, then what a `.pth` added.
        let printed = [
            target.join("python313.zip"), target.join("DLLs"), target.join("Lib"), target.clone(), site.clone(),
            site.join("win32"), added.clone(),
        ]
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join("\n");
        let dirs = shadowing_dirs(&printed, &target).unwrap();
        assert!(!dirs.iter().any(|d| fs::canonicalize(d).unwrap() == fs::canonicalize(&target).unwrap()));
        assert!(!dirs.iter().any(|d| d.ends_with("python313.zip")));
        let e = copy_modules(&source, &target, &dirs.iter().map(|d| d.as_path()).collect::<Vec<_>>()).unwrap_err();
        assert!(e.contains("would replace it"), "{e}");
        assert!(!target.join("win32con.py").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_path_entry_that_is_a_file_stops_the_stage() {
        let root = scratch("zip");
        fs::create_dir_all(&root).unwrap();
        let zip = root.join("python313.zip");
        fs::write(&zip, b"PK").unwrap();
        let e = shadowing_dirs(&format!("{}\n{}", zip.display(), root.display()), &root).unwrap_err();
        assert!(e.contains("is not a folder"), "{e}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_folder_with_anything_but_modules_or_with_none_is_refused() {
        let root = scratch("other");
        let (source, target) = (root.join("source"), root.join("target"));
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&target).unwrap();
        assert!(copy_modules(&source, &target, &[]).unwrap_err().contains("holds no module"));
        fs::write(source.join("README.md"), b"").unwrap();
        assert!(copy_modules(&source, &target, &[]).unwrap_err().contains("is not a module"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_junction_in_the_module_folder_is_refused_not_skipped() {
        let root = scratch("junction");
        let (source, target, elsewhere) = (root.join("source"), root.join("target"), root.join("elsewhere"));
        for d in [&source, &target, &elsewhere] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(source.join("gate.py"), b"").unwrap();
        let link = source.join("linked");
        let made = Command::new(known_folder(&FOLDERID_System).unwrap().join("cmd.exe"))
            .args(["/d", "/c", "mklink", "/J"]).arg(&link).arg(&elsewhere)
            .output().unwrap();
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stdout));
        let e = copy_modules(&source, &target, &[]).unwrap_err();
        assert!(e.contains("is a link"), "{e}");
        let _ = fs::remove_dir(&link);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_module_already_in_the_target_is_never_overwritten() {
        let root = scratch("twice");
        let (source, target) = (root.join("source"), root.join("target"));
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&target).unwrap();
        fs::write(source.join("gate.py"), b"new\n").unwrap();
        fs::write(target.join("gate.py"), b"old\n").unwrap();
        assert!(copy_modules(&source, &target, &[]).is_err());
        assert_eq!(fs::read(target.join("gate.py")).unwrap(), b"old\n");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn the_pth_ends_by_importing_site() {
        let t = pth_text("python313");
        assert!(t.starts_with("python313.zip\r\n"));
        assert!(t.ends_with("import site\r\n"));
        assert_eq!(t.lines().filter(|l| l.starts_with("import")).count(), 1);
    }
}
