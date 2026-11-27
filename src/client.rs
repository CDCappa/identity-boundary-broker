//! The client side of a broker pipe, shared by `relay` and `handout`: an open at identification level, the check that
//! the pipe object is owned by the broker's service account, and overlapped reads and writes.

use std::ffi::c_void;
use std::ptr::{null, null_mut};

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

use crate::{account_sid, service_account, wide, CLIENT_ACCESS};

const BUSY_WAIT_MS: u32 = 5_000;

pub struct Pipe(HANDLE);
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
    pub fn open(path: &str) -> Result<Pipe, u32> {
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
    pub fn owned_by(&self, expected: &[u8]) -> Result<bool, u32> {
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
    pub fn io(&self, buf: *mut u8, len: usize, write: bool) -> Result<usize, u32> {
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

    pub fn write_all(&self, mut data: &[u8]) -> Result<(), u32> {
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

/// Opens `path` and checks that the broker's service account owns it, before anything is sent. A pipe created first by
/// any other process under that name answers its client itself, so the owner check is what keeps a squatter from
/// learning what the client asks and from answering it.
pub fn open_owned(path: &str) -> Result<Pipe, String> {
    // A lookup that fails means the service is not installed.
    let expected = account_sid(&service_account()).map_err(|e| {
        format!("the service account {} does not resolve (error {e}); is the broker installed?", service_account())
    })?;
    let pipe = Pipe::open(path).map_err(|e| format!("cannot open {path} (error {e}); is the broker running?"))?;
    match pipe.owned_by(&expected) {
        Ok(true) => Ok(pipe),
        Ok(false) => Err(format!(
            "{path} is NOT owned by {}; something else holds that name. Nothing was sent.",
            service_account()
        )),
        Err(e) => Err(format!("cannot read the owner of {path} (error {e}); nothing was sent")),
    }
}
