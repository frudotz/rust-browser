//! Windows OS kernel sandbox for `rb-parser-worker` (`AppContainer` + `Job Object` +
//! `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`).
//!
//! Guarantees:
//! - **Zero-Capability AppContainer** (`CreateAppContainerProfile` / `DeriveAppContainerSidFromAppContainerName`
//!   with `CapabilityCount = 0`): kernel denies outbound/inbound TCP/UDP sockets (`WSAEACCES`),
//!   arbitrary host filesystem reads, and filesystem writes (`ERROR_ACCESS_DENIED`).
//! - **Strict Handle Hygiene** (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`): kernel duplicates ONLY the
//!   explicit child `[stdin, stdout, stderr]` handles; any leaked parent inheritable handle is
//!   strictly blocked from crossing into the worker.
//! - **Job Object Containment** (assigned while `CREATE_SUSPENDED` prior to `ResumeThread`):
//!   `JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 1` (forbids subprocess spawning),
//!   `JOB_OBJECT_LIMIT_PROCESS_MEMORY = 512 MiB`, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`,
//!   `JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION`, and `JOB_OBJECT_UILIMIT_ALL`.
//! - **Empty Environment & Read-Only Staged Image**: clears environment (`\0\0`) and grants
//!   `FILE_GENERIC_READ | FILE_GENERIC_EXECUTE` ONLY to the exact AppContainer SID on an ephemeral
//!   staged copy of the canonical worker binary (never mutates the original binary's ACL).
//! - **Unified Wall-Clock Deadline & Output Cap**: non-blocking `PeekNamedPipe` + `ReadFile` +
//!   `WaitForSingleObject` loop kills the entire job tree via `TerminateJobObject` on timeout or
//!   output overflow.

use crate::sandbox::SandboxError;
use rb_core::crypto::SecretToken;
use std::ffi::c_void;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

type Handle = *mut c_void;
type Bool = i32;
type Dword = u32;
type Hresult = i32;

const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;
const HANDLE_FLAG_INHERIT: Dword = 0x0000_0001;
const STARTF_USESTDHANDLES: Dword = 0x0000_0100;
const CREATE_SUSPENDED: Dword = 0x0000_0004;
const CREATE_UNICODE_ENVIRONMENT: Dword = 0x0000_0400;
const EXTENDED_STARTUPINFO_PRESENT: Dword = 0x0008_0000;
const CREATE_NO_WINDOW: Dword = 0x0800_0000;
const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x0002_0002;
const PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES: usize = 0x0002_0009;
const HRESULT_ERROR_ALREADY_EXISTS: Hresult = 0x8007_00B7u32 as Hresult;
const ERROR_BROKEN_PIPE: Dword = 109;
const ERROR_INSUFFICIENT_BUFFER: Dword = 122;
const WAIT_OBJECT_0: Dword = 0;

const GENERIC_WRITE: Dword = 0x4000_0000;
const READ_CONTROL: Dword = 0x0002_0000;
const WRITE_DAC: Dword = 0x0004_0000;
const FILE_SHARE_READ: Dword = 0x0000_0001;
const FILE_SHARE_WRITE: Dword = 0x0000_0002;
const OPEN_EXISTING: Dword = 3;
const FILE_ATTRIBUTE_NORMAL: Dword = 0x0000_0080;

const SE_FILE_OBJECT: Dword = 1;
const DACL_SECURITY_INFORMATION: Dword = 0x0000_0004;
const FILE_GENERIC_READ_EXECUTE: Dword = 0x0012_00A9; // FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
const GRANT_ACCESS: Dword = 1;
const NO_INHERITANCE: Dword = 0;
const NO_MULTIPLE_TRUSTEE: Dword = 0;
const TRUSTEE_IS_SID: Dword = 0;
const TRUSTEE_IS_UNKNOWN: Dword = 0;

const JOB_OBJECT_BASIC_UI_RESTRICTIONS_CLASS: Dword = 4;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: Dword = 9;
const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: Dword = 0x0000_0008;
const JOB_OBJECT_LIMIT_PROCESS_MEMORY: Dword = 0x0000_0100;
const JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION: Dword = 0x0000_0400;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: Dword = 0x0000_2000;
const JOB_OBJECT_UILIMIT_ALL: Dword = 0x0000_00FF;
const WORKER_MEMORY_LIMIT_BYTES: usize = 512 * 1024 * 1024; // 512 MiB

const APPCONTAINER_NAME: &str = "RustBrowser.ParserWorker.Sandbox.v1";
const APPCONTAINER_DISPLAY_NAME: &str = "RustBrowser Parser Worker Sandbox";
const APPCONTAINER_DESCRIPTION: &str =
    "Zero-capability AppContainer isolating rb-parser-worker HTML5 parsing";

#[repr(C)]
struct SecurityAttributes {
    n_length: Dword,
    lp_security_descriptor: *mut c_void,
    b_inherit_handle: Bool,
}

#[repr(C)]
struct SecurityCapabilities {
    app_container_sid: *mut c_void,
    capabilities: *mut c_void,
    capability_count: Dword,
    reserved: Dword,
}

#[repr(C)]
struct StartupInfoW {
    cb: Dword,
    lp_reserved: *mut u16,
    lp_desktop: *mut u16,
    lp_title: *mut u16,
    dw_x: Dword,
    dw_y: Dword,
    dw_x_size: Dword,
    dw_y_size: Dword,
    dw_x_count_chars: Dword,
    dw_y_count_chars: Dword,
    dw_fill_attribute: Dword,
    dw_flags: Dword,
    w_show_window: u16,
    cb_reserved2: u16,
    lp_reserved2: *mut u8,
    h_std_input: Handle,
    h_std_output: Handle,
    h_std_error: Handle,
}

#[repr(C)]
struct StartupInfoExW {
    startup_info: StartupInfoW,
    lp_attribute_list: *mut c_void,
}

#[repr(C)]
struct ProcessInformation {
    h_process: Handle,
    h_thread: Handle,
    dw_process_id: Dword,
    dw_thread_id: Dword,
}

#[repr(C)]
struct JobObjectBasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: Dword,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: Dword,
    affinity: usize,
    priority_class: Dword,
    scheduling_class: Dword,
}

#[repr(C)]
struct IoCounters {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
struct JobObjectExtendedLimitInformation {
    basic_limit_information: JobObjectBasicLimitInformation,
    io_info: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

#[repr(C)]
struct JobObjectBasicUiRestrictions {
    ui_restrictions_class: Dword,
}

#[repr(C)]
struct TrusteeW {
    p_multiple_trustee: *mut c_void,
    multiple_trustee_operation: Dword,
    trustee_form: Dword,
    trustee_type: Dword,
    ptstr_name: *mut u16,
}

#[repr(C)]
struct ExplicitAccessW {
    grf_access_permissions: Dword,
    grf_access_mode: Dword,
    grf_inheritance: Dword,
    trustee: TrusteeW,
}

#[link(name = "userenv")]
unsafe extern "system" {
    fn CreateAppContainerProfile(
        psz_app_container_name: *const u16,
        psz_display_name: *const u16,
        psz_description: *const u16,
        p_capabilities: *mut c_void,
        dw_capability_count: Dword,
        pp_sid_app_container_sid: *mut *mut c_void,
    ) -> Hresult;

    fn DeriveAppContainerSidFromAppContainerName(
        psz_app_container_name: *const u16,
        ppsid_app_container_sid: *mut *mut c_void,
    ) -> Hresult;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn FreeSid(p_sid: *mut c_void) -> *mut c_void;

    fn GetSecurityInfo(
        handle: Handle,
        object_type: Dword,
        security_info: Dword,
        ppsid_owner: *mut *mut c_void,
        ppsid_group: *mut *mut c_void,
        pp_dacl: *mut *mut c_void,
        pp_sacl: *mut *mut c_void,
        pp_security_descriptor: *mut *mut c_void,
    ) -> Dword;

    fn SetEntriesInAclW(
        c_count_of_explicit_entries: Dword,
        p_list_of_explicit_entries: *const ExplicitAccessW,
        old_acl: *mut c_void,
        new_acl: *mut *mut c_void,
    ) -> Dword;

    fn SetSecurityInfo(
        handle: Handle,
        object_type: Dword,
        security_info: Dword,
        psid_owner: *mut c_void,
        psid_group: *mut c_void,
        p_dacl: *mut c_void,
        p_sacl: *mut c_void,
    ) -> Dword;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLastError() -> Dword;
    fn CloseHandle(h_object: Handle) -> Bool;
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    fn CreatePipe(
        h_read_pipe: *mut Handle,
        h_write_pipe: *mut Handle,
        lp_pipe_attributes: *const SecurityAttributes,
        n_size: Dword,
    ) -> Bool;
    fn SetHandleInformation(h_object: Handle, dw_mask: Dword, dw_flags: Dword) -> Bool;
    fn CreateFileW(
        lp_file_name: *const u16,
        dw_desired_access: Dword,
        dw_share_mode: Dword,
        lp_security_attributes: *const SecurityAttributes,
        dw_creation_disposition: Dword,
        dw_flags_and_attributes: Dword,
        h_template_file: Handle,
    ) -> Handle;
    fn InitializeProcThreadAttributeList(
        lp_attribute_list: *mut c_void,
        dw_attribute_count: Dword,
        dw_flags: Dword,
        lp_size: *mut usize,
    ) -> Bool;
    fn UpdateProcThreadAttribute(
        lp_attribute_list: *mut c_void,
        dw_flags: Dword,
        attribute: usize,
        lp_value: *mut c_void,
        cb_size: usize,
        lp_previous_value: *mut c_void,
        lp_return_size: *mut usize,
    ) -> Bool;
    fn DeleteProcThreadAttributeList(lp_attribute_list: *mut c_void);
    fn CreateProcessW(
        lp_application_name: *const u16,
        lp_command_line: *mut u16,
        lp_process_attributes: *const SecurityAttributes,
        lp_thread_attributes: *const SecurityAttributes,
        b_inherit_handles: Bool,
        dw_creation_flags: Dword,
        lp_environment: *mut c_void,
        lp_current_directory: *const u16,
        lp_startup_info: *mut StartupInfoW,
        lp_process_information: *mut ProcessInformation,
    ) -> Bool;
    fn CreateJobObjectW(
        lp_job_attributes: *const SecurityAttributes,
        lp_name: *const u16,
    ) -> Handle;
    fn SetInformationJobObject(
        h_job: Handle,
        job_object_information_class: Dword,
        lp_job_object_information: *const c_void,
        cb_job_object_information_length: Dword,
    ) -> Bool;
    fn AssignProcessToJobObject(h_job: Handle, h_process: Handle) -> Bool;
    fn TerminateJobObject(h_job: Handle, u_exit_code: Dword) -> Bool;
    fn TerminateProcess(h_process: Handle, u_exit_code: Dword) -> Bool;
    fn ResumeThread(h_thread: Handle) -> Dword;
    fn WaitForSingleObject(h_handle: Handle, dw_milliseconds: Dword) -> Dword;
    fn GetExitCodeProcess(h_process: Handle, lp_exit_code: *mut Dword) -> Bool;
    fn PeekNamedPipe(
        h_named_pipe: Handle,
        lp_buffer: *mut c_void,
        n_buffer_size: Dword,
        lp_bytes_read: *mut Dword,
        lp_total_bytes_avail: *mut Dword,
        lp_bytes_left_this_message: *mut Dword,
    ) -> Bool;
    fn ReadFile(
        h_file: Handle,
        lp_buffer: *mut c_void,
        n_number_of_bytes_to_read: Dword,
        lp_number_of_bytes_read: *mut Dword,
        lp_overlapped: *mut c_void,
    ) -> Bool;
}

struct OwnedSid(*mut c_void);
impl Drop for OwnedSid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `OwnedSid` exclusively owns the SID allocated by userenv.
            unsafe { FreeSid(self.0) };
        }
    }
}

struct OwnedLocalAlloc(*mut c_void);
impl Drop for OwnedLocalAlloc {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `OwnedLocalAlloc` exclusively owns a LocalAlloc buffer (SD or ACL).
            unsafe { LocalFree(self.0) };
        }
    }
}

struct OwnedWinHandle(Handle);
impl OwnedWinHandle {
    fn new(h: Handle) -> Result<Self, SandboxError> {
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return Err(SandboxError::Launch(io::Error::last_os_error().to_string()));
        }
        Ok(Self(h))
    }

    fn raw(&self) -> Handle {
        self.0
    }
}
impl Drop for OwnedWinHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
}

struct ProcThreadAttrList {
    buf: Vec<u8>,
}

impl ProcThreadAttrList {
    fn new(attr_count: Dword) -> Result<Self, SandboxError> {
        let mut size: usize = 0;
        let ok =
            unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), attr_count, 0, &mut size) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err != ERROR_INSUFFICIENT_BUFFER || size == 0 {
                return Err(SandboxError::Launch(format!(
                    "InitializeProcThreadAttributeList size query failed (err={err})"
                )));
            }
        }
        let mut buf = vec![0u8; size];
        let ok = unsafe {
            InitializeProcThreadAttributeList(buf.as_mut_ptr().cast(), attr_count, 0, &mut size)
        };
        if ok == 0 {
            return Err(SandboxError::Launch(format!(
                "InitializeProcThreadAttributeList failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(Self { buf })
    }

    fn as_mut_ptr(&mut self) -> *mut c_void {
        self.buf.as_mut_ptr().cast()
    }
}

impl Drop for ProcThreadAttrList {
    fn drop(&mut self) {
        unsafe { DeleteProcThreadAttributeList(self.buf.as_mut_ptr().cast()) };
    }
}

struct StagedWorkerDir(PathBuf);
impl Drop for StagedWorkerDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct WinJobGuard {
    job: OwnedWinHandle,
    process: OwnedWinHandle,
}

impl Drop for WinJobGuard {
    fn drop(&mut self) {
        unsafe {
            TerminateJobObject(self.job.raw(), 1);
            WaitForSingleObject(self.process.raw(), 2000);
        }
    }
}

fn to_wide_null(s: &str) -> Result<Vec<u16>, SandboxError> {
    if s.contains('\0') {
        return Err(SandboxError::Launch("NUL byte in Windows string".into()));
    }
    let mut v: Vec<u16> = std::ffi::OsStr::new(s).encode_wide().collect();
    v.push(0);
    Ok(v)
}

fn path_to_wide_null(p: &Path) -> Result<Vec<u16>, SandboxError> {
    let v: Vec<u16> = p.as_os_str().encode_wide().collect();
    if v.contains(&0) {
        return Err(SandboxError::InvalidWorkerPath(
            "NUL byte in worker path".into(),
        ));
    }
    let mut out = v;
    out.push(0);
    Ok(out)
}

/// Microsoft C/C++ command-line argument quoting for `CreateProcessW`.
fn quote_windows_arg(arg: &str) -> Result<String, SandboxError> {
    if arg.contains('\0') {
        return Err(SandboxError::Launch(
            "NUL byte in worker command argument".into(),
        ));
    }
    if !arg.is_empty()
        && !arg
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '"'))
    {
        return Ok(arg.to_string());
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            backslashes = 0;
            out.push('"');
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    Ok(out)
}

fn ensure_appcontainer_sid() -> Result<OwnedSid, SandboxError> {
    let name_w = to_wide_null(APPCONTAINER_NAME)?;
    let display_w = to_wide_null(APPCONTAINER_DISPLAY_NAME)?;
    let desc_w = to_wide_null(APPCONTAINER_DESCRIPTION)?;
    let mut sid: *mut c_void = ptr::null_mut();

    let hr = unsafe {
        CreateAppContainerProfile(
            name_w.as_ptr(),
            display_w.as_ptr(),
            desc_w.as_ptr(),
            ptr::null_mut(),
            0,
            &mut sid,
        )
    };
    if hr == 0 && !sid.is_null() {
        return Ok(OwnedSid(sid));
    }
    if hr == HRESULT_ERROR_ALREADY_EXISTS {
        let hr2 = unsafe { DeriveAppContainerSidFromAppContainerName(name_w.as_ptr(), &mut sid) };
        if hr2 == 0 && !sid.is_null() {
            return Ok(OwnedSid(sid));
        }
        return Err(SandboxError::Launch(format!(
            "DeriveAppContainerSidFromAppContainerName failed (hr=0x{:08x})",
            hr2 as u32
        )));
    }
    Err(SandboxError::Launch(format!(
        "CreateAppContainerProfile failed (hr=0x{:08x})",
        hr as u32
    )))
}

/// Copy the canonical worker binary into an ephemeral directory and grant `FILE_GENERIC_READ |
/// FILE_GENERIC_EXECUTE` ONLY to `app_container_sid` on that staged handle (never mutating the
/// original executable's ACL and granting ZERO write rights to the AppContainer).
fn stage_readonly_appcontainer_image(
    canonical_worker: &Path,
    app_container_sid: &OwnedSid,
) -> Result<(StagedWorkerDir, PathBuf), SandboxError> {
    let token = SecretToken::generate().map_err(|e| SandboxError::Launch(e.to_string()))?;
    let nonce = &token.as_str()[..16];
    let stage_dir = std::env::temp_dir().join(format!("rb-ac-worker-{nonce}"));
    fs::create_dir(&stage_dir).map_err(|e| SandboxError::Launch(e.to_string()))?;
    let dir_guard = StagedWorkerDir(stage_dir.clone());
    let staged_exe = stage_dir.join("rb-parser-worker.exe");

    let mut src = File::open(canonical_worker).map_err(|e| SandboxError::Launch(e.to_string()))?;
    let mut dst = OpenOptions::new()
        .create_new(true)
        .write(true)
        .access_mode(GENERIC_WRITE | WRITE_DAC | READ_CONTROL)
        .open(&staged_exe)
        .map_err(|e| SandboxError::Launch(e.to_string()))?;
    io::copy(&mut src, &mut dst).map_err(|e| SandboxError::Launch(e.to_string()))?;
    dst.sync_all()
        .map_err(|e| SandboxError::Launch(e.to_string()))?;

    let mut old_dacl: *mut c_void = ptr::null_mut();
    let mut sd: *mut c_void = ptr::null_mut();
    let rc = unsafe {
        GetSecurityInfo(
            dst.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut old_dacl,
            ptr::null_mut(),
            &mut sd,
        )
    };
    let _sd_guard = OwnedLocalAlloc(sd);
    if rc != 0 {
        return Err(SandboxError::Launch(format!(
            "GetSecurityInfo on staged worker failed (err={rc})"
        )));
    }

    let ea = ExplicitAccessW {
        grf_access_permissions: FILE_GENERIC_READ_EXECUTE,
        grf_access_mode: GRANT_ACCESS,
        grf_inheritance: NO_INHERITANCE,
        trustee: TrusteeW {
            p_multiple_trustee: ptr::null_mut(),
            multiple_trustee_operation: NO_MULTIPLE_TRUSTEE,
            trustee_form: TRUSTEE_IS_SID,
            trustee_type: TRUSTEE_IS_UNKNOWN,
            ptstr_name: app_container_sid.0.cast(),
        },
    };
    let mut new_dacl: *mut c_void = ptr::null_mut();
    let rc2 = unsafe { SetEntriesInAclW(1, &ea, old_dacl, &mut new_dacl) };
    let _acl_guard = OwnedLocalAlloc(new_dacl);
    if rc2 != 0 || new_dacl.is_null() {
        return Err(SandboxError::Launch(format!(
            "SetEntriesInAclW for AppContainer SID failed (err={rc2})"
        )));
    }
    let rc3 = unsafe {
        SetSecurityInfo(
            dst.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            new_dacl,
            ptr::null_mut(),
        )
    };
    if rc3 != 0 {
        return Err(SandboxError::Launch(format!(
            "SetSecurityInfo on staged worker failed (err={rc3})"
        )));
    }
    // Close write handle BEFORE CreateProcessW so the image can be mapped cleanly.
    drop(dst);
    Ok((dir_guard, staged_exe))
}

fn create_inheritable_pipe() -> Result<(OwnedWinHandle, OwnedWinHandle), SandboxError> {
    let sa = SecurityAttributes {
        n_length: std::mem::size_of::<SecurityAttributes>() as Dword,
        lp_security_descriptor: ptr::null_mut(),
        b_inherit_handle: 1,
    };
    let mut read_h: Handle = ptr::null_mut();
    let mut write_h: Handle = ptr::null_mut();
    let ok = unsafe { CreatePipe(&mut read_h, &mut write_h, &sa, 0) };
    if ok == 0 {
        return Err(SandboxError::Launch(format!(
            "CreatePipe failed: {}",
            io::Error::last_os_error()
        )));
    }
    Ok((OwnedWinHandle::new(read_h)?, OwnedWinHandle::new(write_h)?))
}

fn configure_hardened_job() -> Result<OwnedWinHandle, SandboxError> {
    let job_raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    let job = OwnedWinHandle::new(job_raw)?;

    let mut ext: JobObjectExtendedLimitInformation = unsafe { std::mem::zeroed() };
    ext.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_PROCESS_MEMORY
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
        | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    ext.basic_limit_information.active_process_limit = 1;
    ext.process_memory_limit = WORKER_MEMORY_LIMIT_BYTES;

    let ok1 = unsafe {
        SetInformationJobObject(
            job.raw(),
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            (&ext as *const JobObjectExtendedLimitInformation).cast(),
            std::mem::size_of::<JobObjectExtendedLimitInformation>() as Dword,
        )
    };
    if ok1 == 0 {
        return Err(SandboxError::Launch(format!(
            "SetInformationJobObject(ExtendedLimit) failed: {}",
            io::Error::last_os_error()
        )));
    }

    let ui = JobObjectBasicUiRestrictions {
        ui_restrictions_class: JOB_OBJECT_UILIMIT_ALL,
    };
    let ok2 = unsafe {
        SetInformationJobObject(
            job.raw(),
            JOB_OBJECT_BASIC_UI_RESTRICTIONS_CLASS,
            (&ui as *const JobObjectBasicUiRestrictions).cast(),
            std::mem::size_of::<JobObjectBasicUiRestrictions>() as Dword,
        )
    };
    if ok2 == 0 {
        return Err(SandboxError::Launch(format!(
            "SetInformationJobObject(UIRestrictions) failed: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(job)
}

/// Launch `worker_bin` inside a zero-capability Windows AppContainer + hardened Job Object +
/// strict `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, enforcing a unified wall-clock deadline and output cap.
pub(crate) fn run_windows_appcontainer_bounded(
    worker_bin: &Path,
    extra_args: &[&str],
    stdin_payload: Option<Vec<u8>>,
    timeout: Duration,
    max_stdout_bytes: u64,
) -> Result<Vec<u8>, SandboxError> {
    let canonical =
        fs::canonicalize(worker_bin).map_err(|e| SandboxError::InvalidWorkerPath(e.to_string()))?;
    if !canonical.is_file() {
        return Err(SandboxError::InvalidWorkerPath("not a regular file".into()));
    }

    let ac_sid = ensure_appcontainer_sid()?;
    let (_stage_dir_guard, staged_exe) = stage_readonly_appcontainer_image(&canonical, &ac_sid)?;
    let job = configure_hardened_job()?;

    // Build pipe pairs and mark parent ends non-inheritable.
    let (child_stdin, parent_stdin) = create_inheritable_pipe()?;
    let (parent_stdout, child_stdout) = create_inheritable_pipe()?;
    unsafe {
        if SetHandleInformation(parent_stdin.raw(), HANDLE_FLAG_INHERIT, 0) == 0
            || SetHandleInformation(parent_stdout.raw(), HANDLE_FLAG_INHERIT, 0) == 0
        {
            return Err(SandboxError::Launch(format!(
                "SetHandleInformation failed: {}",
                io::Error::last_os_error()
            )));
        }
    }

    // Open inheritable NUL handle for stderr.
    let nul_w = to_wide_null("NUL")?;
    let sa_inherit = SecurityAttributes {
        n_length: std::mem::size_of::<SecurityAttributes>() as Dword,
        lp_security_descriptor: ptr::null_mut(),
        b_inherit_handle: 1,
    };
    let child_stderr = OwnedWinHandle::new(unsafe {
        CreateFileW(
            nul_w.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &sa_inherit,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    })?;

    // Configure PROC_THREAD_ATTRIBUTE_LIST with:
    //   1) PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES (zero-capability AppContainer)
    //   2) PROC_THREAD_ATTRIBUTE_HANDLE_LIST (ONLY child stdin/stdout/stderr!)
    let mut attr_list = ProcThreadAttrList::new(2)?;
    let mut sec_caps = SecurityCapabilities {
        app_container_sid: ac_sid.0,
        capabilities: ptr::null_mut(),
        capability_count: 0,
        reserved: 0,
    };
    let ok_cap = unsafe {
        UpdateProcThreadAttribute(
            attr_list.as_mut_ptr(),
            0,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
            (&mut sec_caps as *mut SecurityCapabilities).cast(),
            std::mem::size_of::<SecurityCapabilities>(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if ok_cap == 0 {
        return Err(SandboxError::Launch(format!(
            "UpdateProcThreadAttribute(SECURITY_CAPABILITIES) failed: {}",
            io::Error::last_os_error()
        )));
    }

    let mut allowed_handles: [Handle; 3] =
        [child_stdin.raw(), child_stdout.raw(), child_stderr.raw()];
    let ok_hl = unsafe {
        UpdateProcThreadAttribute(
            attr_list.as_mut_ptr(),
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            allowed_handles.as_mut_ptr().cast(),
            std::mem::size_of_val(&allowed_handles),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if ok_hl == 0 {
        return Err(SandboxError::Launch(format!(
            "UpdateProcThreadAttribute(HANDLE_LIST) failed: {}",
            io::Error::last_os_error()
        )));
    }

    let app_name_w = path_to_wide_null(&staged_exe)?;
    let mut cmd_str = quote_windows_arg(&staged_exe.to_string_lossy())?;
    for arg in extra_args {
        cmd_str.push(' ');
        cmd_str.push_str(&quote_windows_arg(arg)?);
    }
    let mut cmd_line_w = to_wide_null(&cmd_str)?;
    // Empty Unicode environment block (`\0\0`) — zero inherited parent secrets.
    let mut empty_env: [u16; 2] = [0, 0];
    let sys32_w = to_wide_null(r"C:\Windows\System32")?;

    let mut si: StartupInfoExW = unsafe { std::mem::zeroed() };
    si.startup_info.cb = std::mem::size_of::<StartupInfoExW>() as Dword;
    si.startup_info.dw_flags = STARTF_USESTDHANDLES;
    si.startup_info.h_std_input = child_stdin.raw();
    si.startup_info.h_std_output = child_stdout.raw();
    si.startup_info.h_std_error = child_stderr.raw();
    si.lp_attribute_list = attr_list.as_mut_ptr();

    let mut pi: ProcessInformation = unsafe { std::mem::zeroed() };
    let created = {
        let _spawn_guard = rb_core::acquire_spawn_fd_lock();
        unsafe {
            CreateProcessW(
                app_name_w.as_ptr(),
                cmd_line_w.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                1, // bInheritHandles = TRUE (strictly filtered by HANDLE_LIST!)
                EXTENDED_STARTUPINFO_PRESENT
                    | CREATE_SUSPENDED
                    | CREATE_NO_WINDOW
                    | CREATE_UNICODE_ENVIRONMENT,
                empty_env.as_mut_ptr().cast(),
                sys32_w.as_ptr(),
                &mut si.startup_info,
                &mut pi,
            )
        }
    };
    if created == 0 {
        return Err(SandboxError::Launch(format!(
            "CreateProcessW(AppContainer) failed: {}",
            io::Error::last_os_error()
        )));
    }

    // Close child-side pipe ends in parent immediately so EOF works properly.
    drop(child_stdin);
    drop(child_stdout);
    drop(child_stderr);

    let process_h = OwnedWinHandle::new(pi.h_process)?;
    let thread_h = OwnedWinHandle::new(pi.h_thread)?;

    // Assign suspended child to Job Object BEFORE resuming execution!
    let assigned = unsafe { AssignProcessToJobObject(job.raw(), process_h.raw()) };
    if assigned == 0 {
        let err = io::Error::last_os_error();
        unsafe {
            TerminateProcess(process_h.raw(), 1);
            WaitForSingleObject(process_h.raw(), 2000);
        }
        return Err(SandboxError::Launch(format!(
            "AssignProcessToJobObject failed: {err}"
        )));
    }
    let job_guard = WinJobGuard {
        job,
        process: process_h,
    };

    if unsafe { ResumeThread(thread_h.raw()) } == u32::MAX {
        return Err(SandboxError::Launch(format!(
            "ResumeThread failed: {}",
            io::Error::last_os_error()
        )));
    }
    drop(thread_h);

    // Feed stdin asynchronously (if non-empty) and close parent_stdin so worker sees EOF.
    // On timeout/overflow, `TerminateJobObject` breaks the pipe immediately; we never perform
    // an unbounded join after timeout.
    match stdin_payload {
        Some(payload) if !payload.is_empty() => {
            let raw = parent_stdin.raw();
            std::mem::forget(parent_stdin);
            let owned = unsafe { OwnedHandle::from_raw_handle(raw) };
            thread::spawn(move || {
                let mut f = File::from(owned);
                let _ = f.write_all(&payload);
                let _ = f.flush();
            });
        }
        _ => drop(parent_stdin),
    }

    // Unified single-deadline non-blocking stdout drain + exit wait loop.
    let deadline = Instant::now() + timeout;
    let mut stdout_bytes = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut stdout_open = true;
    let mut exit_code: Option<Dword> = None;

    while stdout_open || exit_code.is_none() {
        if Instant::now() >= deadline {
            drop(job_guard);
            return Err(SandboxError::Timeout(timeout));
        }

        let mut progressed = false;
        if stdout_open {
            let mut avail: Dword = 0;
            let peek_ok = unsafe {
                PeekNamedPipe(
                    parent_stdout.raw(),
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                    &mut avail,
                    ptr::null_mut(),
                )
            };
            if peek_ok == 0 {
                let err = unsafe { GetLastError() };
                if err == ERROR_BROKEN_PIPE {
                    stdout_open = false;
                    progressed = true;
                } else {
                    return Err(SandboxError::Launch(format!(
                        "PeekNamedPipe failed (err={err})"
                    )));
                }
            } else if avail > 0 {
                let to_read = (avail as usize).min(chunk.len()) as Dword;
                let mut nread: Dword = 0;
                let read_ok = unsafe {
                    ReadFile(
                        parent_stdout.raw(),
                        chunk.as_mut_ptr().cast(),
                        to_read,
                        &mut nread,
                        ptr::null_mut(),
                    )
                };
                if read_ok == 0 {
                    let err = unsafe { GetLastError() };
                    if err == ERROR_BROKEN_PIPE {
                        stdout_open = false;
                    } else {
                        return Err(SandboxError::Launch(format!(
                            "ReadFile on worker stdout failed (err={err})"
                        )));
                    }
                } else if nread == 0 {
                    stdout_open = false;
                } else {
                    stdout_bytes.extend_from_slice(&chunk[..nread as usize]);
                    if (stdout_bytes.len() as u64) > max_stdout_bytes {
                        drop(job_guard);
                        return Err(SandboxError::OutputLimitExceeded);
                    }
                    progressed = true;
                }
            }
        }

        if exit_code.is_none() {
            let wait_rc = unsafe { WaitForSingleObject(job_guard.process.raw(), 0) };
            if wait_rc == WAIT_OBJECT_0 {
                let mut code: Dword = 1;
                if unsafe { GetExitCodeProcess(job_guard.process.raw(), &mut code) } == 0 {
                    return Err(SandboxError::Launch(format!(
                        "GetExitCodeProcess failed: {}",
                        io::Error::last_os_error()
                    )));
                }
                exit_code = Some(code);
                progressed = true;
            }
        }

        if !progressed {
            let rem = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(10));
            if !rem.is_zero() {
                thread::sleep(rem);
            }
        }
    }

    drop(job_guard);
    let code = exit_code.unwrap_or(1);
    if code != 0 {
        return Err(SandboxError::WorkerFailed {
            code: Some(code as i32),
        });
    }
    Ok(stdout_bytes)
}
