//! The relay: the stdio command an MCP client starts. It holds nothing. It refuses to run elevated, opens the
//! backend's pipe at identification level, checks that the pipe object is owned by the broker's service account,
//! and only then copies stdin to the pipe and the pipe to stdout.
//!
//! Usage: `relay <backend>`
//!
//! The pipe handle is overlapped, so a pending read never blocks a write in the other direction.

use std::io::{Read, Write};
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;

use identity_boundary_broker::client::open_owned;
use identity_boundary_broker::{is_valid_backend, pipe_path, token_is_elevated, NAME};

const CHUNK: usize = 64 * 1024;

fn refuse(why: &str) -> ExitCode {
    eprintln!("{NAME} relay: {why}");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let backend = match args.as_slice() {
        [_, b] if is_valid_backend(b) => b.clone(),
        _ => return refuse("usage: relay <backend> (lowercase letters, digits and dashes)"),
    };

    // An elevated process can read what the broker keeps, so the relay refuses to run elevated.
    match token_is_elevated() {
        Ok(false) => {}
        Ok(true) => {
            return refuse(
                "this process runs ELEVATED. Start the MCP client from a normal, non-administrator console; \
                 an elevated client can read what the broker exists to keep from it.",
            )
        }
        Err(e) => return refuse(&format!("could not read this process's elevation (error {e}); refusing")),
    }

    let pipe = match open_owned(&pipe_path(&backend)) {
        Ok(p) => Arc::new(p),
        Err(e) => return refuse(&e),
    };

    // stdin -> pipe. When the client closes stdin the session is over.
    let to_pipe = Arc::clone(&pipe);
    thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        let mut buf = vec![0u8; CHUNK];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) => std::process::exit(0),
                Err(e) => {
                    eprintln!("{NAME} relay: reading stdin failed ({e})");
                    std::process::exit(1);
                }
                Ok(n) => {
                    if let Err(e) = to_pipe.write_all(&buf[..n]) {
                        eprintln!("{NAME} relay: write to the broker failed (error {e})");
                        std::process::exit(1);
                    }
                }
            }
        }
    });

    // pipe -> stdout, on this thread. The broker closing the pipe ends the relay.
    let mut stdout = std::io::stdout().lock();
    let mut buf = vec![0u8; CHUNK];
    loop {
        match pipe.io(buf.as_mut_ptr(), buf.len(), false) {
            Ok(0) => return ExitCode::SUCCESS,
            Ok(n) => {
                if stdout.write_all(&buf[..n]).and_then(|_| stdout.flush()).is_err() {
                    return ExitCode::from(1);
                }
            }
            Err(e) => {
                eprintln!("{NAME} relay: read from the broker failed (error {e})");
                return ExitCode::from(1);
            }
        }
    }
}
