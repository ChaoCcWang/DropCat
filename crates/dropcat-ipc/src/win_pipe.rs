use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_PIPE_BUSY,
    ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, WaitNamedPipeW, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::CreateEventW;
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

struct EventGuard(HANDLE);

impl EventGuard {
    fn new_manual_reset() -> io::Result<Self> {
        let ev = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if ev.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(ev))
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for EventGuard {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// Owned Windows Named Pipe handle opened with `FILE_FLAG_OVERLAPPED`.
/// Safe to share across a reader thread and a writer thread simultaneously.
pub(crate) struct PipeHandle {
    raw: HANDLE,
    is_server: bool,
}

unsafe impl Send for PipeHandle {}
unsafe impl Sync for PipeHandle {}

impl PipeHandle {
    pub(crate) fn from_raw(raw: HANDLE, is_server: bool) -> Arc<Self> {
        Arc::new(Self { raw, is_server })
    }

    pub(crate) fn raw(&self) -> HANDLE {
        self.raw
    }

    pub(crate) fn cancel_io(&self) {
        unsafe {
            let _ = CancelIoEx(self.raw, std::ptr::null());
        }
    }
}

impl Drop for PipeHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CancelIoEx(self.raw, std::ptr::null());
            if self.is_server {
                let _ = DisconnectNamedPipe(self.raw);
            }
            let _ = CloseHandle(self.raw);
        }
    }
}

/// Full-duplex overlapped Named Pipe endpoint implementing `Read` and `Write`.
/// Clone the wrapper to obtain independent reader and writer handles that can
/// run concurrently on separate threads without Win32 synchronous pipe deadlocks.
#[derive(Clone)]
pub(crate) struct OverlappedPipe {
    handle: Arc<PipeHandle>,
}

impl OverlappedPipe {
    pub(crate) fn new(handle: Arc<PipeHandle>) -> Self {
        Self { handle }
    }
}

impl Read for OverlappedPipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let len = buf.len().min(u32::MAX as usize) as u32;
        let event = EventGuard::new_manual_reset()?;
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = event.raw();
        let mut read_bytes: u32 = 0;

        let ok = unsafe {
            ReadFile(
                self.handle.raw(),
                buf.as_mut_ptr(),
                len,
                &mut read_bytes,
                &mut ov,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_IO_PENDING {
                let done = unsafe {
                    GetOverlappedResult(self.handle.raw(), &ov, &mut read_bytes, 1)
                };
                if done == 0 {
                    let err2 = unsafe { GetLastError() };
                    if err2 == ERROR_BROKEN_PIPE || err2 == ERROR_PIPE_NOT_CONNECTED {
                        return Ok(0);
                    }
                    return Err(io::Error::from_raw_os_error(err2 as i32));
                }
            } else if err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED {
                return Ok(0);
            } else {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
        }
        Ok(read_bytes as usize)
    }
}

impl Write for OverlappedPipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let len = buf.len().min(u32::MAX as usize) as u32;
        let event = EventGuard::new_manual_reset()?;
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = event.raw();
        let mut written: u32 = 0;

        let ok = unsafe {
            WriteFile(
                self.handle.raw(),
                buf.as_ptr(),
                len,
                &mut written,
                &mut ov,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_IO_PENDING {
                let done = unsafe {
                    GetOverlappedResult(self.handle.raw(), &ov, &mut written, 1)
                };
                if done == 0 {
                    let err2 = unsafe { GetLastError() };
                    return Err(io::Error::from_raw_os_error(err2 as i32));
                }
            } else {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
        }
        Ok(written as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn encode_wide_null(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub(crate) fn create_server_pipe(wide_name: &[u16]) -> io::Result<HANDLE> {
    let pipe = unsafe {
        CreateNamedPipeW(
            wide_name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            64 * 1024,
            64 * 1024,
            0,
            std::ptr::null(),
        )
    };
    if pipe == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(pipe)
}

pub(crate) fn connect_server_pipe(pipe: HANDLE) -> io::Result<()> {
    let event = EventGuard::new_manual_reset()?;
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    ov.hEvent = event.raw();
    let ok = unsafe { ConnectNamedPipe(pipe, &mut ov) };
    if ok != 0 {
        return Ok(());
    }
    let err = unsafe { GetLastError() };
    if err == ERROR_PIPE_CONNECTED {
        return Ok(());
    }
    if err == ERROR_IO_PENDING {
        let mut transferred: u32 = 0;
        let done = unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, 1) };
        if done != 0 {
            return Ok(());
        }
        return Err(io::Error::last_os_error());
    }
    Err(io::Error::from_raw_os_error(err as i32))
}

pub(crate) fn connect_client_pipe(
    path: &Path,
    timeout: Option<Duration>,
) -> io::Result<OverlappedPipe> {
    let wide = encode_wide_null(path);
    let deadline = Instant::now() + timeout.unwrap_or(Duration::from_secs(5));
    loop {
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            )
        };
        if raw != INVALID_HANDLE_VALUE {
            return Ok(OverlappedPipe::new(PipeHandle::from_raw(raw, false)));
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_PIPE_BUSY {
            let now = Instant::now();
            if now >= deadline {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            let remaining_ms = deadline
                .saturating_duration_since(now)
                .as_millis()
                .clamp(1, 500) as u32;
            unsafe {
                let _ = WaitNamedPipeW(wide.as_ptr(), remaining_ms);
            }
            continue;
        }
        return Err(io::Error::from_raw_os_error(err as i32));
    }
}
