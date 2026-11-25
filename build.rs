//! A release build of `ibb-setup` carries its release inside its own image: the install
//! manifest the file `IBB_RELEASE_MANIFEST` names, byte for byte, and the SHA-256 of the release's `broker.exe` in
//! `IBB_RELEASE_BROKER_SHA256`. With neither, the image carries empty text and refuses to install. With only one, the
//! build stops, because a setup that carries half a release would be refused only at the developer's machine.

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
    fs::write(out.join("release-manifest.txt"), text).expect("write the embedded manifest");
    fs::write(out.join("release-broker-sha256.txt"), hash).expect("write the embedded broker digest");
}
