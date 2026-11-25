//! `ibb-setup.exe`: installs the broker on a developer's machine from the release extracted beside it. The steps and
//! their reasons are in the library's `setup` module.

use std::io::{self, Write};
use std::process::ExitCode;

use identity_boundary_broker::digest::to_hex;
use identity_boundary_broker::{
    account_sid, install, is_user_account, setup, sid_to_string, token_is_elevated, token_user_sid, NAME,
};
use windows_sys::Win32::System::LibraryLoader::{SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32};

/// The release this image carries (`build.rs`): empty in a build made without one.
const MANIFEST: &str = include_str!(concat!(env!("OUT_DIR"), "/release-manifest.txt"));
const BROKER_SHA256: &str = include_str!(concat!(env!("OUT_DIR"), "/release-broker-sha256.txt"));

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
        _ => {
            eprintln!("usage: ibb-setup [--uninstall]   (in an administrator's console, from the extracted release)");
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
    Ok(())
}
