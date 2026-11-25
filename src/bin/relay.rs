//! The relay: the stdio command an MCP client starts. It holds nothing. It refuses to run elevated, opens the
//! backend's pipe at identification level, checks that the pipe object is owned by the broker's service account,
//! and only then copies stdin to the pipe and the pipe to stdout.
//!
//! Usage: `relay <backend>`
//!
//! The pipe handle is overlapped, so a pending read never blocks a write in the other direction.

use std::ffi::c_void;
use std::io::{Read, Write};
use std::process::ExitCode;
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::thread;

use identity_boundary_broker::{
    account_sid, is_valid_backend, pipe_path, service_account, token_is_elevated, wide, CLIENT_ACCESS, NAME,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_PIPE_BUSY, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
use windows_sys::Win32::Security::{EqualSid, OWNER_SECURITY_INFORMATION};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::WaitNamedPipeW;
use windows_sys::Win32::System::Threading::CreateEventW;
use windows_sys::Win32::System::IO::{GetOverlappedResult, OVERLAPPED};

const BUSY_WAIT_MS: u32 = 5_000;
const CHUNK: usize = 64 * 1024;

fn refuse(why: &str) -> ExitCode {
    eprintln!("{NAME} relay: {why}");
    ExitCode::from(2)
}

struct Pipe(HANDLE);
// The handle is only used through overlapped calls, each with its own OVERLAPPED and event.
unsafe impl Send for Pipe {}
unsafe impl Sync for Pipe {}

impl Drop for Pipe {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

impl Pipe {
    /// Opens the pipe at SecurityIdentification, so the server can learn who connected but cannot act as them.
    ///
    /// The access asked for is exactly what the broker's pipe grants a client (`CLIENT_ACCESS`).
    fn open(path: &str) -> Result<Pipe, u32> {
        let name = wide(path);
        for _ in 0..2 {
            let h = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    CLIENT_ACCESS,
                    0,
                    null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    null_mut(),
                )
            };
            if h != INVALID_HANDLE_VALUE {
                return Ok(Pipe(h));
            }
            let err = unsafe { GetLastError() };
            if err != ERROR_PIPE_BUSY || unsafe { WaitNamedPipeW(name.as_ptr(), BUSY_WAIT_MS) } == 0 {
                return Err(err);
            }
        }
        Err(ERROR_PIPE_BUSY)
    }

    /// True only when the pipe object's owner is exactly `expected`.
    fn owned_by(&self, expected: &[u8]) -> Result<bool, u32> {
        unsafe {
            let mut owner: *mut c_void = null_mut();
            let mut sd: *mut c_void = null_mut();
            let err = GetSecurityInfo(
                self.0,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sd,
            );
            if err != 0 {
                return Err(err);
            }
            let same = !owner.is_null() && EqualSid(owner, expected.as_ptr() as *mut c_void) != 0;
            LocalFree(sd);
            Ok(same)
        }
    }

    /// One overlapped read or write, waited to completion. A broken pipe on read is end of stream.
    fn io(&self, buf: *mut u8, len: usize, write: bool) -> Result<usize, u32> {
        unsafe {
            let event = CreateEventW(null(), 1, 0, null());
            if event.is_null() {
                return Err(GetLastError());
            }
            let mut ov: OVERLAPPED = std::mem::zeroed();
            ov.hEvent = event;
            let mut done = 0u32;
            let ok = if write {
                WriteFile(self.0, buf as *const u8, len as u32, null_mut(), &mut ov)
            } else {
                ReadFile(self.0, buf, len as u32, null_mut(), &mut ov)
            };
            let mut result = Ok(());
            if ok == 0 {
                let err = GetLastError();
                if err != ERROR_IO_PENDING {
                    result = Err(err);
                }
            }
            if result.is_ok() && GetOverlappedResult(self.0, &ov, &mut done, 1) == 0 {
                result = Err(GetLastError());
            }
            CloseHandle(event);
            match result {
                Ok(()) => Ok(done as usize),
                Err(e) if e == ERROR_BROKEN_PIPE && !write => Ok(0),
                Err(e) => Err(e),
            }
        }
    }

    fn write_all(&self, mut data: &[u8]) -> Result<(), u32> {
        while !data.is_empty() {
            let n = self.io(data.as_ptr() as *mut u8, data.len(), true)?;
            if n == 0 {
                return Err(ERROR_BROKEN_PIPE);
            }
            data = &data[n..];
        }
        Ok(())
    }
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

    // A lookup that fails means the service is not installed.
    let expected = match account_sid(&service_account()) {
        Ok(sid) => sid,
        Err(e) => {
            return refuse(&format!(
                "the service account {} does not resolve (error {e}); is the broker installed?",
                service_account()
            ))
        }
    };

    let path = pipe_path(&backend);
    let pipe = match Pipe::open(&path) {
        Ok(p) => Arc::new(p),
        Err(e) => return refuse(&format!("cannot open {path} (error {e}); is the broker running?")),
    };
    match pipe.owned_by(&expected) {
        Ok(true) => {}
        Ok(false) => {
            return refuse(&format!(
                "{path} is NOT owned by {}; something else holds that name. Nothing was sent.",
                service_account()
            ))
        }
        Err(e) => return refuse(&format!("cannot read the owner of {path} (error {e}); nothing was sent")),
    }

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
