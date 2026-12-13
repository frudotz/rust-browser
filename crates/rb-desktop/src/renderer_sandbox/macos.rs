use super::MacosKernelProof;

use std::ffi::{c_char, c_int, c_void};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

unsafe extern "C" {
    fn sandbox_check(pid: c_int, operation: *const c_char, filter: c_int, ...) -> c_int;
    fn proc_pidpath(pid: c_int, path: *mut c_void, size: u32) -> c_int;
}

pub fn process_start_time(pid: u32) -> Result<u64, &'static str> {
    let target = i32::try_from(pid).map_err(|_| "invalid PID")?;
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::uninit();
    let size = size_of::<libc::proc_bsdinfo>() as i32;
    // SAFETY: the flavor matches the writable buffer. Require an entire record.
    let info = unsafe {
        if libc::proc_pidinfo(
            target,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        ) != size
        {
            return Err("cannot inspect process identity");
        }
        info.assume_init()
    };
    const SZOMB: u32 = 5;
    if info.pbi_pid != pid || info.pbi_status == SZOMB || info.pbi_start_tvusec >= 1_000_000 {
        return Err("invalid or exited process");
    }
    info.pbi_start_tvsec
        .checked_mul(1_000_000)
        .and_then(|s| s.checked_add(info.pbi_start_tvusec))
        .filter(|t| *t != 0)
        .ok_or("invalid start time")
}

fn image(pid: i32) -> Result<Vec<u8>, &'static str> {
    let mut buffer = vec![0u8; 4096];
    // SAFETY: writable buffer of the documented PROC_PIDPATHINFO_MAXSIZE.
    let n = unsafe { proc_pidpath(pid, buffer.as_mut_ptr().cast(), buffer.len() as u32) };
    if n <= 0 {
        return Err("cannot read process image");
    }
    buffer.truncate(n as usize);
    Ok(buffer)
}

pub fn inspect_pid(
    pid: u32,
    _browser: Option<u32>,
    expected: Option<&Path>,
) -> Result<MacosKernelProof, &'static str> {
    let target = i32::try_from(pid).map_err(|_| "invalid PID")?;
    let start_time = process_start_time(pid)?;
    let exe = image(target)?;
    if let Some(path) = expected
        && path
            .canonicalize()
            .map_err(|_| "invalid expected executable")?
            .as_os_str()
            .as_encoded_bytes()
            != exe
    {
        return Err("unexpected executable");
    }
    let query = |operation, flags| {
        // SAFETY: null or static C string with SANDBOX_FILTER_NONE (no variadic arguments).
        match unsafe { sandbox_check(target, operation, flags) } {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err("sandbox_check failed"),
        }
    };
    const NO_REPORT: i32 = 0x40000000;
    let proof = MacosKernelProof {
        start_time,
        pid,
        seatbelt_profile_applied: query(std::ptr::null(), 0)?,
        network_outbound_denied: query(c"network-outbound".as_ptr(), NO_REPORT)?,
        file_write_data_denied: query(c"file-write-data".as_ptr(), NO_REPORT)?,
        process_fork_denied: query(c"process-fork".as_ptr(), NO_REPORT)?,
    };
    if image(target)? != exe || process_start_time(pid)? != start_time {
        return Err("process changed during inspection");
    }
    Ok(proof)
}

pub(super) fn controls() -> Result<(MacosKernelProof, MacosKernelProof), &'static str> {
    let mut command = Command::new("/usr/bin/sandbox-exec");
    command.env_clear().args([
        "-p",
        "(version 1)(allow default)(deny network*)(deny file-write*)(deny process-fork)",
        "/bin/sleep",
        "10",
    ]);
    let positive = super::sample_child(command, |pid| {
        let deadline = Instant::now() + Duration::from_secs(3);
        while image(pid as i32)? != b"/bin/sleep" {
            if Instant::now() >= deadline {
                return Err("sandbox-exec did not launch child");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        inspect_pid(pid, None, Some(Path::new("/bin/sleep")))
    })?;
    let negative = inspect_pid(std::process::id(), None, None)?;
    if negative.seatbelt_profile_applied {
        return Err("expected unsandboxed host");
    }
    Ok((positive, negative))
}
