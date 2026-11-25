//! A release build of `ibb-setup` carries its release inside its own image: the install
//! manifest the file `IBB_RELEASE_MANIFEST` names, byte for byte, and the SHA-256 of the release's `broker.exe` in
//! `IBB_RELEASE_BROKER_SHA256`. With neither, the image carries empty text and refuses to install. With only one, the
//! build stops, because a setup that carries half a release would be refused only at the developer's machine.
//! `IBB_RELEASE_PACKAGES`, optional, names the list of the release's optional backends and their package digests.
//! `IBB_RELEASE_RUNTIMES`, optional, names the list of the runtime archives a server outside that list is prepared with.

use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=IBB_RELEASE_MANIFEST");
    println!("cargo:rerun-if-env-changed=IBB_RELEASE_BROKER_SHA256");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("cargo sets OUT_DIR for a build script"));
    let (text, hash) = match (env::var_os("IBB_RELEASE_MANIFEST"), env::var("IBB_RELEASE_BROKER_SHA256").ok()) {
        (Some(path), Some(hash)) => {
            let path = PathBuf::from(path);
            println!("cargo:rerun-if-changed={}", path.display());
            let text = fs::read(&path).unwrap_or_else(|e| panic!("IBB_RELEASE_MANIFEST {}: {e}", path.display()));
            (text, hash.into_bytes())
        }
        (None, None) => (Vec::new(), Vec::new()),
        _ => panic!("IBB_RELEASE_MANIFEST and IBB_RELEASE_BROKER_SHA256 are set together or not at all"),
    };
    // The release's optional backends: `IBB_RELEASE_PACKAGES` names a file of `<package manifest SHA-256>  <backend>`
    // lines, embedded byte for byte. It belongs to a release, so it is refused without one.
    println!("cargo:rerun-if-env-changed=IBB_RELEASE_PACKAGES");
    let packages = match env::var_os("IBB_RELEASE_PACKAGES") {
        Some(_) if text.is_empty() => panic!("IBB_RELEASE_PACKAGES is set without a release (IBB_RELEASE_MANIFEST)"),
        Some(path) => {
            let path = PathBuf::from(path);
            println!("cargo:rerun-if-changed={}", path.display());
            fs::read(&path).unwrap_or_else(|e| panic!("IBB_RELEASE_PACKAGES {}: {e}", path.display()))
        }
        None => Vec::new(),
    };
    // The release's runtimes for a server outside the reviewed list: `IBB_RELEASE_RUNTIMES` names a file of
    // `<SHA-256>  <archive file name>` lines for the archives under the release's `runtimes\`, embedded byte for byte.
    // It belongs to a release, so it is refused without one.
    println!("cargo:rerun-if-env-changed=IBB_RELEASE_RUNTIMES");
    let runtimes = match env::var_os("IBB_RELEASE_RUNTIMES") {
        Some(_) if text.is_empty() => panic!("IBB_RELEASE_RUNTIMES is set without a release (IBB_RELEASE_MANIFEST)"),
        Some(path) => {
            let path = PathBuf::from(path);
            println!("cargo:rerun-if-changed={}", path.display());
            fs::read(&path).unwrap_or_else(|e| panic!("IBB_RELEASE_RUNTIMES {}: {e}", path.display()))
        }
        None => Vec::new(),
    };
    fs::write(out.join("release-manifest.txt"), text).expect("write the embedded manifest");
    fs::write(out.join("release-broker-sha256.txt"), hash).expect("write the embedded broker digest");
    fs::write(out.join("release-packages.txt"), packages).expect("write the embedded package list");
    fs::write(out.join("release-runtimes.txt"), runtimes).expect("write the embedded runtime list");
}
