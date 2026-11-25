//! `ibb-setup.exe`: installs the broker on a developer's machine from the release extracted beside it. The steps and
//! their reasons are in the library's `setup` module.

use std::io::{self, Write};
use std::process::ExitCode;

use identity_boundary_broker::digest::{parse_sha256, to_hex};
use identity_boundary_broker::{
    account_sid, config, install, is_user_account, prepare, setup, sid_to_string, token_is_elevated, token_user_sid, NAME,
};
use windows_sys::Win32::System::LibraryLoader::{SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32};

/// The release this image carries (`build.rs`): empty in a build made without one.
const MANIFEST: &str = include_str!(concat!(env!("OUT_DIR"), "/release-manifest.txt"));
const BROKER_SHA256: &str = include_str!(concat!(env!("OUT_DIR"), "/release-broker-sha256.txt"));
/// The release's optional backends, `<package manifest SHA-256>  <backend>` per line (`build.rs`); empty when it has none.
const PACKAGES: &str = include_str!(concat!(env!("OUT_DIR"), "/release-packages.txt"));
/// The release's runtime archives, `<SHA-256>  <archive file name>` per line (`build.rs`); empty when it has none.
const RUNTIMES: &str = include_str!(concat!(env!("OUT_DIR"), "/release-runtimes.txt"));

fn main() -> ExitCode {
    // From here on, a DLL loads from System32 only. An installer run from `Downloads` is the
    // classic DLL-planting position, so this is the first act, before anything can load a library.
    if unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) } == 0 {
        eprintln!("{NAME} setup: cannot restrict DLL loading to System32; nothing was done");
        return ExitCode::from(1);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let outcome = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [] => run(),
        ["--uninstall"] => uninstall(),
        ["--add"] => list_packages(),
        ["--add", backend] => add(backend),
        ["--prepare", rest @ ..] => prepare(rest),
        ["--add-unreviewed", folder, "--manifest-sha256", digest] => add_unreviewed(folder, digest),
        _ => {
            eprintln!("usage: ibb-setup [--uninstall | --add [<backend>]]   (in an administrator's console, from the extracted release)");
            eprintln!("       ibb-setup --prepare <npm:<name>@<version> | pypi:<name>==<version>> --backend <name> --key-var <VAR> [--entry <name>]");
            eprintln!("                 (in an ordinary console, NOT as administrator)");
            eprintln!("       ibb-setup --add-unreviewed <package folder> --manifest-sha256 <digest>   (as administrator)");
            return ExitCode::from(2);
        }
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{NAME} setup: {e}");
            ExitCode::from(1)
        }
    }
}

fn require_elevated() -> Result<(), String> {
    match token_is_elevated() {
        Ok(true) => Ok(()),
        Ok(false) => Err("run this in an administrator's console (Run as administrator)".into()),
        Err(e) => Err(format!("cannot read this process's elevation (error {e})")),
    }
}

fn ask_yes(question: &str) -> Result<bool, String> {
    print!("{question} ");
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer).map_err(|e| format!("cannot read the answer ({e})"))?;
    Ok(setup::is_yes(&answer))
}

/// The release staged and verified, `act` run on the stage, and the stage removed whatever `act` returned.
fn with_stage(release: &setup::Release, act: impl FnOnce(&std::path::Path) -> Result<(), String>) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate this executable ({e})"))?;
    let source = exe.parent().ok_or("this executable has no parent folder")?;
    let stage = setup::stage_dir()?;
    setup::clear_stale_stage(&stage)?;
    let outcome = setup::stage_release(source, &stage, setup::STAGE_SDDL, release).and_then(|()| act(&stage));
    let cleared = std::fs::remove_dir_all(&stage);
    outcome?;
    if let Err(e) = cleared {
        eprintln!("note: {} could not be removed ({e}); it holds only verified copies", stage.display());
    }
    Ok(())
}

fn uninstall() -> Result<(), String> {
    let release = setup::parse_release(MANIFEST, BROKER_SHA256)?;
    require_elevated()?;
    println!("This removes the broker: its service, its install folder and its state, every stored credential included.");
    println!("Revoke each grant at its provider FIRST (for example the Google account's third-party access, and the");
    println!("generated SSH key at your git server), because a credential removed here is not revoked there.");
    if !ask_yes("Is every grant revoked at its provider? Type yes to uninstall:")? {
        return Err("not confirmed; nothing was removed".into());
    }
    // The service account's profile can stay in use for a while after the service stops; the broker then reports it
    // and a second run after a restart deletes it (the SID comes from the service name).
    with_stage(&release, setup::run_staged_uninstall).map_err(|e| {
        format!("{e}\nIf only the service profile remains, restart Windows and run `ibb-setup --uninstall` again.")
    })?;
    println!("Uninstalled.");
    Ok(())
}

fn run() -> Result<(), String> {
    let release = setup::parse_release(MANIFEST, BROKER_SHA256)?;
    println!("release manifest SHA-256: {}", to_hex(&release.manifest_sha256));
    require_elevated()?;
    let (root, state) = install::roots()?;
    for p in [&root, &state] {
        if std::fs::symlink_metadata(p).is_ok() {
            return Err(format!("{} already exists: the broker is installed, or an install left it", p.display()));
        }
    }

    // Ruling 4: the client is the signed-in session's user, derived and shown, never typed.
    let sessions = setup::interactive_sessions()?;
    let client = setup::pick_client(&sessions)?;
    let account = client.account();
    let sid_bytes =
        account_sid(&account).map_err(|e| format!("the account {account} does not resolve to a SID (error {e})"))?;
    // By the account's type, never its spelling: a group would admit every member as the client.
    if !is_user_account(&sid_bytes)? {
        return Err(format!("{account} resolves to something that is not a user account; nothing was installed"));
    }
    let sid = sid_to_string(&sid_bytes);
    let elevated_as = sid_to_string(&token_user_sid()?);
    println!();
    println!("The broker will serve ONE Windows account: {account} ({sid}).");
    println!("Only that account's programs reach the credentials the broker holds.");
    if elevated_as != sid {
        println!("Note: this console was elevated as another account ({elevated_as}); that account is NOT the client.");
    }
    if !ask_yes(&format!("Is {account} the developer's account? Type yes to install:"))? {
        return Err("not confirmed; nothing was installed".into());
    }
    with_stage(&release, |stage| setup::run_staged_install(stage, &release, &sid))?;
    println!();
    println!("Installed. The broker runs as a Windows service and serves {account}.");
    let (claude, keys) = setup::next_steps(&root)?;
    for backend in &keys {
        println!();
        println!("SSH key of {backend}, generated inside the broker; add the line below at your git server:");
        setup::show_generated_key(&root, backend)?;
    }
    if !claude.is_empty() {
        println!();
        println!("Connect Claude Code: in an ordinary terminal (NOT as administrator), run:");
        for line in &claude {
            println!("  {line}");
        }
    }
    let packages = setup::parse_packages(PACKAGES)?;
    if !packages.is_empty() {
        println!();
        println!("This release also carries MCP servers that take an API key. Each is added on its own, now or later.");
        for package in &packages {
            if ask_yes(&format!("Add {} now? Type yes to add it:", package.backend))? {
                add_package(package)?;
            }
        }
        println!("To add one later: ibb-setup --add <name>, in an administrator's console.");
    }
    Ok(())
}

/// `ibb-setup --prepare`: a server outside the reviewed list, built into a package for `--add-unreviewed`. The
/// steps and their reasons are in the library's `prepare` module.
fn prepare(args: &[&str]) -> Result<(), String> {
    let request = prepare::parse_request(args)?;
    setup::parse_release(MANIFEST, BROKER_SHA256)?;
    let runtimes = setup::parse_runtimes(RUNTIMES)?;
    if runtimes.is_empty() {
        return Err("this release carries no runtime, so it prepares no server outside its reviewed list".into());
    }
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate this executable ({e})"))?;
    let release = exe.parent().ok_or("this executable has no parent folder")?;
    if packages_named(&request.backend)? {
        return Err(format!("{} is the name of a server this release reviewed; add it with ibb-setup --add {}", request.backend, request.backend));
    }
    println!("Preparing {}. This fetches the server and its dependencies; nothing of it runs here.", request.backend);
    let p = prepare::prepare(release, &runtimes, &request)?;
    println!();
    println!("Prepared {}: {} packages, {} files.", request.backend, p.packages, p.files);
    println!("It will run, contained: {}", p.command);
    println!("Package folder: {}", p.package.display());
    println!("Package manifest SHA-256: {}", to_hex(&p.manifest_sha256));
    println!();
    println!("To add it, in an administrator's console:");
    println!("  ibb-setup --add-unreviewed \"{}\" --manifest-sha256 {}", p.package.display(), to_hex(&p.manifest_sha256));
    Ok(())
}

/// True when `backend` names one of the release's reviewed packages.
fn packages_named(backend: &str) -> Result<bool, String> {
    Ok(setup::parse_packages(PACKAGES)?.iter().any(|p| p.backend == backend))
}

/// `ibb-setup --add`: the optional backends this release carries.
fn list_packages() -> Result<(), String> {
    let packages = setup::parse_packages(PACKAGES)?;
    if packages.is_empty() {
        println!("This release carries no optional backend.");
    }
    for p in &packages {
        println!("{}", p.backend);
    }
    Ok(())
}

/// `ibb-setup --add <backend>`: one optional backend into an installed broker.
fn add(backend: &str) -> Result<(), String> {
    // Before anything is read: a key is never taken from a pipe or a redirected file, which may keep a copy.
    setup::require_console_input()?;
    // A build made without a release carries no package either; this refuses it with the install's own words.
    setup::parse_release(MANIFEST, BROKER_SHA256)?;
    require_elevated()?;
    let packages = setup::parse_packages(PACKAGES)?;
    let package = packages.iter().find(|p| p.backend == backend).ok_or(format!(
        "this release carries no package named {backend} (run ibb-setup --add to list them)"
    ))?;
    add_package(package)
}

/// Stages the package and `broker.exe`, verifies both against this image, asks for each secret its conf names that
/// the broker does not hold yet, then adds and enables it. A key lives only in this process's memory until it is written
/// into `secrets\incoming\`, and is cleared right after.
fn add_package(package: &setup::Package) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate this executable ({e})"))?;
    let source = exe.parent().ok_or("this executable has no parent folder")?.to_path_buf();
    let (text, files) = setup::package_release(&source, package, BROKER_SHA256)?;
    add_staged(package, &text, files, |rel| source.join(rel), false)
}

/// `ibb-setup --add-unreviewed <folder> --manifest-sha256 <digest>`: a package `--prepare` built, added behind the
/// digest the administrator pastes. It must be contained, and it may not carry the name of a reviewed package.
fn add_unreviewed(folder: &str, digest: &str) -> Result<(), String> {
    setup::require_console_input()?;
    setup::parse_release(MANIFEST, BROKER_SHA256)?;
    require_elevated()?;
    let digest = parse_sha256(digest).ok_or("--manifest-sha256 is not 64 hexadecimal digits")?;
    let folder = std::path::PathBuf::from(folder);
    let (text, package) = setup::read_unreviewed_package(&folder, digest)?;
    if packages_named(&package.backend)? {
        return Err(format!("{} is the name of a server this release reviewed; add it with ibb-setup --add {}", package.backend, package.backend));
    }
    let files = setup::unreviewed_files(&text, &package, BROKER_SHA256)?;
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate this executable ({e})"))?;
    let release = exe.parent().ok_or("this executable has no parent folder")?.to_path_buf();
    let prefix = std::path::Path::new(setup::PACKAGES).join(&package.backend);
    println!("Adding {}, a server outside this release's reviewed list. It runs contained.", package.backend);
    add_staged(&package, &text, files, |rel| match rel.strip_prefix(&prefix) {
        Ok(inside) => folder.join(inside),
        Err(_) => release.join(rel),
    }, true)
}

/// Stages `files` (each read from where `from` says) with `broker.exe`, verifies every copy, asks for each secret the
/// conf names that the broker does not hold yet, then adds and enables the backend. With `contained`, the STAGED conf
/// must carry `isolation = lpac`, or nothing is added.
fn add_staged(
    package: &setup::Package,
    text: &str,
    files: Vec<([u8; 32], std::path::PathBuf)>,
    from: impl Fn(&std::path::Path) -> std::path::PathBuf,
    contained: bool,
) -> Result<(), String> {
    setup::require_console_input()?;
    let (root, state) = install::roots()?;
    if std::fs::symlink_metadata(&root).is_err() {
        return Err("the broker is not installed; run ibb-setup first".into());
    }
    let staged = setup::Release { manifest: text, manifest_sha256: package.manifest_sha256, files };
    let stage = setup::stage_dir()?;
    setup::clear_stale_stage(&stage)?;
    let outcome = setup::stage_mapped(&stage, setup::STAGE_SDDL, &staged, from).and_then(|()| {
        let conf = stage.join(setup::PACKAGES).join(&package.backend).join("backends").join(format!("{}.conf", package.backend));
        let conf_text = std::fs::read_to_string(&conf).map_err(|e| format!("{}: {e}", conf.display()))?;
        if contained && !config::parse_backend(&conf_text, &root)?.contained {
            return Err(format!("{}'s conf is not isolation = lpac; a server outside the reviewed list is added contained or not at all", package.backend));
        }
        let stores = install::conf_stores(&conf_text, &root)?;
        let missing = install::missing_secrets(&stores, &state.join("secrets"));
        let mut keys: Vec<(String, Vec<u8>)> = Vec::new();
        // The add runs first, so a package the broker refuses is refused before anything is typed; a prompt that fails
        // after it discards the pending add.
        let asked = (|| {
            setup::run_staged_add_package(&stage, package)?;
            for name in &missing {
                match setup::read_console_secret(&format!("Paste the {} value {name}, then press Enter (it is not shown):", package.backend)) {
                    Ok(value) => keys.push((name.clone(), value)),
                    Err(e) => {
                        let _ = setup::run_staged_discard(&stage, &package.backend);
                        return Err(format!("{e}; the add was discarded"));
                    }
                }
            }
            for (name, value) in &keys {
                if let Err(e) = install::write_incoming_secret(name, value) {
                    let _ = setup::run_staged_discard(&stage, &package.backend);
                    return Err(format!("{e}; the add was discarded"));
                }
                println!("stored for the service: {name}");
            }
            setup::run_staged_enable(&stage, &package.backend)
        })();
        for (_, value) in keys.iter_mut() {
            setup::wipe(value);
        }
        asked
    });
    let cleared = std::fs::remove_dir_all(&stage);
    outcome?;
    if let Err(e) = cleared {
        eprintln!("note: {} could not be removed ({e}); it holds only verified copies", stage.display());
    }
    println!();
    println!("Added {}. Clear the clipboard if you pasted the key (Windows key + V lists what it keeps).", package.backend);
    println!("Connect Claude Code: in an ordinary terminal (NOT as administrator), run:");
    println!("  {}", setup::claude_add_line(&root.join(install::RELAY), &package.backend));
    Ok(())
}
