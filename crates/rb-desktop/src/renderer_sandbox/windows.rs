use super::WindowsRendererSandboxProof;

use std::ffi::{OsString, c_void};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::ptr;

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const SYNCHRONIZE: u32 = 0x00100000;
const WAIT_TIMEOUT: u32 = 258;
const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
const TOKEN_QUERY: u32 = 8;
const TOKEN_INTEGRITY_LEVEL: u32 = 25;
const TOKEN_IS_APP_CONTAINER: u32 = 29;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> RawHandle;
    fn QueryFullProcessImageNameW(
        process: RawHandle,
        flags: u32,
        name: *mut u16,
        len: *mut u32,
    ) -> i32;
    fn GetProcessMitigationPolicy(
        process: RawHandle,
        policy: u32,
        buf: *mut c_void,
        size: usize,
    ) -> i32;
    fn GetProcessTimes(
        process: RawHandle,
        creation: *mut u64,
        exit: *mut u64,
        kernel: *mut u64,
        user: *mut u64,
    ) -> i32;
    fn WaitForSingleObject(handle: RawHandle, milliseconds: u32) -> u32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(process: RawHandle, access: u32, token: *mut RawHandle) -> i32;
    fn GetTokenInformation(
        token: RawHandle,
        class: u32,
        data: *mut c_void,
        size: u32,
        used: *mut u32,
    ) -> i32;
    fn IsTokenRestricted(token: RawHandle) -> i32;
}

fn open_process(pid: u32, access: u32) -> Result<OwnedHandle, &'static str> {
    // SAFETY: successful OpenProcess returns a fresh handle owned by the caller.
    unsafe {
        let process = OpenProcess(access, 0, pid);
        if process.is_null() {
            return Err("OpenProcess failed");
        }
        Ok(OwnedHandle::from_raw_handle(process))
    }
}

fn creation_time(process: &OwnedHandle) -> Result<u64, &'static str> {
    let handle = process.as_raw_handle();
    let (mut creation, mut exit, mut kernel, mut user) = (0, 0, 0, 0);
    // SAFETY: each u64 holds one little-endian FILETIME. The handle has SYNCHRONIZE.
    unsafe {
        if GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) == 0
            || creation == 0
            || WaitForSingleObject(handle, 0) != WAIT_TIMEOUT
        {
            return Err("cannot confirm live process identity");
        }
    }
    Ok(creation)
}

pub fn process_start_time(pid: u32) -> Result<u64, &'static str> {
    creation_time(&open_process(
        pid,
        PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
    )?)
}

fn token_fields(process: &OwnedHandle) -> Result<(u32, bool, bool), &'static str> {
    let mut raw = ptr::null_mut();
    // SAFETY: the process handle is live and the token out pointer is writable.
    let token = unsafe {
        if OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut raw) == 0 {
            return Err("OpenProcessToken failed");
        }
        OwnedHandle::from_raw_handle(raw)
    };
    let query = |class, data, size| {
        let mut used = 0;
        // SAFETY: both callers provide aligned output buffers of the specified size.
        if unsafe { GetTokenInformation(token.as_raw_handle(), class, data, size, &mut used) } == 0
            || used > size
        {
            return Err("GetTokenInformation failed");
        }
        Ok(used as usize)
    };
    // TOKEN_MANDATORY_LABEL begins with a pointer to an inline S-1-16-RID SID.
    // Validate its range and authority without dereferencing a returned pointer.
    let mut label = [0usize; 32];
    let used = query(
        TOKEN_INTEGRITY_LEVEL,
        label.as_mut_ptr().cast(),
        size_of_val(&label) as u32,
    )?;
    let offset = label[0]
        .checked_sub(label.as_ptr() as usize)
        .ok_or("invalid integrity SID")?;
    // SAFETY: the initialized, aligned buffer outlives this bounded byte view.
    let bytes = unsafe { std::slice::from_raw_parts(label.as_ptr().cast::<u8>(), used) };
    let sid = bytes
        .get(offset..)
        .filter(|s| s.len() >= 12)
        .ok_or("short integrity SID")?;
    if sid[..8] != [1, 1, 0, 0, 0, 0, 0, 16] {
        return Err("unexpected integrity SID authority");
    }
    let rid = u32::from_le_bytes(sid[8..12].try_into().unwrap());
    let mut app = 0u32;
    if query(TOKEN_IS_APP_CONTAINER, ptr::from_mut(&mut app).cast(), 4)? != 4 {
        return Err("invalid TokenIsAppContainer");
    }
    // SAFETY: the token remains open with TOKEN_QUERY.
    Ok((
        rid,
        app != 0,
        unsafe { IsTokenRestricted(token.as_raw_handle()) } != 0,
    ))
}

pub fn inspect_pid(
    pid: u32,
    _browser: Option<u32>,
    expected: Option<&Path>,
) -> Result<WindowsRendererSandboxProof, &'static str> {
    let process = open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE)?;
    let start_time = creation_time(&process)?;
    if let Some(path) = expected {
        let mut name = vec![0u16; 32768];
        let mut len = name.len() as u32;
        // SAFETY: len is in UTF-16 elements and name is writable for that length.
        if unsafe {
            QueryFullProcessImageNameW(process.as_raw_handle(), 0, name.as_mut_ptr(), &mut len)
        } == 0
        {
            return Err("cannot query executable");
        }
        let exe = PathBuf::from(OsString::from_wide(&name[..len as usize]));
        if exe
            .canonicalize()
            .map_err(|_| "cannot resolve executable")?
            != path
                .canonicalize()
                .map_err(|_| "invalid expected executable")?
        {
            return Err("unexpected executable");
        }
    }
    let (integrity_rid, app_container, restricted_token) = token_fields(&process)?;
    // Mitigations require the stronger query right. Unsupported queries are unknown.
    let full = open_process(pid, PROCESS_QUERY_INFORMATION | SYNCHRONIZE).ok();
    if let Some(handle) = &full
        && creation_time(handle)? != start_time
    {
        return Err("mitigation query process changed");
    }
    let policy = |class| {
        let handle = full.as_ref()?.as_raw_handle();
        let mut data = [0u32; 2];
        // DEP includes a BOOLEAN and padding after Flags. Others are one DWORD.
        let size = if class == 0 { 8 } else { 4 };
        // SAFETY: the buffer covers both policy layouts.
        (unsafe { GetProcessMitigationPolicy(handle, class, data.as_mut_ptr().cast(), size) } != 0)
            .then_some(data[0])
    };
    let enabled = |flags| flags & 1u32 != 0;
    let proof = WindowsRendererSandboxProof {
        start_time,
        integrity_restricted: matches!(integrity_rid, 0x0000 | 0x1000),
        token_restricted_or_app_container: app_container || restricted_token,
        pid,
        integrity_rid,
        app_container,
        restricted_token,
        dep_enabled: policy(0).map(enabled),
        aslr_flags: policy(1),
        prohibit_dynamic_code: policy(2).map(enabled),
        disable_win32k_system_calls: policy(4).map(enabled),
    };
    if creation_time(&process)? != start_time {
        return Err("process changed during inspection");
    }
    Ok(proof)
}

pub fn verify_windows_renderer_pid(pid: u32) -> Result<WindowsRendererSandboxProof, &'static str> {
    let proof = inspect_pid(pid, None, None)?;
    proof.verify()?;
    Ok(proof)
}

pub(super) fn controls()
-> Result<(WindowsRendererSandboxProof, WindowsRendererSandboxProof), &'static str> {
    let negative = inspect_pid(std::process::id(), None, None)?;
    let positive =
        rb_parser_worker::sandbox::inspect_appcontainer_probe(|pid| inspect_pid(pid, None, None))
            .map_err(|_| "AppContainer launch failed")??;
    if !positive.app_container || negative.integrity_rid < 0x2000 {
        return Err("expected AppContainer child and Medium or higher host");
    }
    Ok((positive, negative))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_code_259_is_not_a_live_process() {
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "exit 259"])
            .spawn()
            .unwrap();
        use std::os::windows::io::AsHandle;
        let handle = child.as_handle().try_clone_to_owned().unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(259));
        assert!(creation_time(&handle).is_err());
    }
}
