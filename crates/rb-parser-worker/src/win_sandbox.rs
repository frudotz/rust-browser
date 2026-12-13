//! Windows OS kernel sandbox for `rb-parser-worker` (ephemeral zero-capability `AppContainer` +
//! hardened `Job Object` + strict `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`).
//!
//! Guarantees:
//! - **Ephemeral Zero-Capability AppContainer** (`CreateAppContainerProfile` with unique per-run
//!   profile name and `CapabilityCount = 0`, deleted on exit via `DeleteAppContainerProfile`):
//!   kernel blocks outbound/inbound TCP/UDP sockets (`WSAEACCES`), host filesystem reads/writes
//!   outside the isolated ephemeral AppContainer package state (`ERROR_ACCESS_DENIED`), and leaves
//!   zero cross-invocation persistent state.
//! - **Protected Staging & Pinned Image Identity**: creates a per-run staging directory with a
//!   protected DACL (`PROTECTED_DACL_SECURITY_INFORMATION`, zero inherited ACEs from `%TEMP%`),
//!   stages the worker executable with `FILE_SHARE_READ`-only sharing and a protected DACL granting
//!   `FILE_GENERIC_READ | FILE_GENERIC_EXECUTE` solely to the ephemeral AppContainer SID (and
//!   `GENERIC_ALL` solely to the current user SID), and holds a read-only pinning handle (`share_mode
//!   = FILE_SHARE_READ`, no write/delete) across `CreateProcessW`.
//! - **Strict Handle Hygiene (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`)**: entire lifetime of child-side
//!   inheritable pipe handles is guarded by `rb_core::acquire_spawn_fd_lock()`, and the kernel
//!   duplicates ONLY `[child_stdin, child_stdout, child_stderr]` into the worker.
//! - **Nested-Safe Job Object Containment** (assigned while `CREATE_SUSPENDED` prior to `ResumeThread`):
//!   mandatory `JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 1`, `JOB_OBJECT_LIMIT_PROCESS_MEMORY = 512 MiB`,
//!   `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, and `JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION`
//!   (compatible with both standalone and nested job hosts such as Cargo); additionally enforces
//!   `JOB_OBJECT_UILIMIT_ALL` whenever not already nested inside a parent job (AppContainer itself
//!   enforces UIPI/desktop isolation in all cases).
//! - **Unified Wall-Clock Deadline & Cancellable I/O**: `WaitForSingleObject` + `mpsc::recv_timeout`
//!   govern both execution and pipe I/O; on timeout or output overflow, `TerminateJobObject` +
//!   `CancelSynchronousIo` immediately abort blocked pipe operations and cleanly join both I/O threads.

use crate::sandbox::SandboxError;
use rb_core::crypto::SecretToken;
use std::ffi::c_void;
use std::fs::{self, File, OpenOptions};
use std::io::{self};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::mpsc;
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
const ERROR_BROKEN_PIPE: Dword = 109;
const ERROR_INSUFFICIENT_BUFFER: Dword = 122;
const ERROR_ACCESS_DENIED: Dword = 5;
const WAIT_OBJECT_0: Dword = 0;

const GENERIC_ALL: Dword = 0x1000_0000;
const GENERIC_READ: Dword = 0x8000_0000;
const GENERIC_WRITE: Dword = 0x4000_0000;
const READ_CONTROL: Dword = 0x0002_0000;
const FILE_LIST_DIRECTORY: Dword = 0x0000_0001;
const FILE_READ_ATTRIBUTES: Dword = 0x0000_0080;
const FILE_SHARE_READ: Dword = 0x0000_0001;
const FILE_SHARE_WRITE: Dword = 0x0000_0002;
const CREATE_NEW: Dword = 1;
const OPEN_EXISTING: Dword = 3;
const FILE_ATTRIBUTE_DIRECTORY: Dword = 0x0000_0010;
const FILE_ATTRIBUTE_NORMAL: Dword = 0x0000_0080;
const FILE_ATTRIBUTE_REPARSE_POINT: Dword = 0x0000_0400;
const FILE_FLAG_BACKUP_SEMANTICS: Dword = 0x0200_0000;
const FILE_FLAG_OPEN_REPARSE_POINT: Dword = 0x0020_0000;

const SE_FILE_OBJECT: Dword = 1;
const OWNER_SECURITY_INFORMATION: Dword = 0x0000_0001;
const DACL_SECURITY_INFORMATION: Dword = 0x0000_0004;
const SECURITY_DESCRIPTOR_REVISION: Dword = 1;
const SE_DACL_PROTECTED: u16 = 0x1000;
const FILE_GENERIC_READ_EXECUTE: Dword = 0x0012_00A9; // FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
const GRANT_ACCESS: Dword = 1;
const NO_INHERITANCE: Dword = 0;
const NO_MULTIPLE_TRUSTEE: Dword = 0;
const TRUSTEE_IS_SID: Dword = 0;
const TRUSTEE_IS_UNKNOWN: Dword = 0;

const TOKEN_DUPLICATE: Dword = 0x0002;
const TOKEN_QUERY: Dword = 0x0008;
const TOKEN_INFORMATION_CLASS_USER: Dword = 1;
const TOKEN_INFORMATION_CLASS_OWNER: Dword = 4;

const JOB_OBJECT_BASIC_UI_RESTRICTIONS_CLASS: Dword = 4;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: Dword = 9;
const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: Dword = 0x0000_0008;
const JOB_OBJECT_LIMIT_PROCESS_MEMORY: Dword = 0x0000_0100;
const JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION: Dword = 0x0000_0400;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: Dword = 0x0000_2000;
const JOB_OBJECT_UILIMIT_ALL: Dword = 0x0000_00FF;
const WORKER_MEMORY_LIMIT_BYTES: usize = 512 * 1024 * 1024; // 512 MiB

const APPCONTAINER_DISPLAY_NAME: &str = "RustBrowser Parser Worker Sandbox";
const APPCONTAINER_DESCRIPTION: &str =
    "Ephemeral zero-capability AppContainer isolating rb-parser-worker HTML5 parsing";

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

#[repr(C)]
struct SidAndAttributes {
    sid: *mut c_void,
    attributes: Dword,
}

#[repr(C)]
struct ByHandleFileInformation {
    dw_file_attributes: Dword,
    ft_creation_time: [Dword; 2],
    ft_last_access_time: [Dword; 2],
    ft_last_write_time: [Dword; 2],
    dw_volume_serial_number: Dword,
    n_file_size_high: Dword,
    n_file_size_low: Dword,
    n_number_of_links: Dword,
    n_file_index_high: Dword,
    n_file_index_low: Dword,
}

#[allow(dead_code)]
#[repr(C)]
struct SecurityDescriptor {
    revision: u8,
    sbz1: u8,
    control: u16,
    owner: *mut c_void,
    group: *mut c_void,
    sacl: *mut c_void,
    dacl: *mut c_void,
}

#[repr(C)]
struct TokenUser {
    user: SidAndAttributes,
}

#[repr(C)]
struct TokenOwner {
    owner: *mut c_void,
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

    fn DeleteAppContainerProfile(psz_app_container_name: *const u16) -> Hresult;

    fn GetAppContainerFolderPath(
        psz_app_container_sid: *const u16,
        ppsz_path: *mut *mut u16,
    ) -> Hresult;

    fn CreateEnvironmentBlock(
        lp_environment: *mut *mut c_void,
        h_token: Handle,
        b_inherit: Bool,
    ) -> Bool;

    fn DestroyEnvironmentBlock(lp_environment: *mut c_void) -> Bool;
}

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoTaskMemFree(pv: *mut c_void);
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn FreeSid(p_sid: *mut c_void) -> *mut c_void;

    fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> Bool;

    fn OpenProcessToken(
        process_handle: Handle,
        desired_access: Dword,
        token_handle: *mut Handle,
    ) -> Bool;

    fn GetTokenInformation(
        token_handle: Handle,
        token_information_class: Dword,
        token_information: *mut c_void,
        token_information_length: Dword,
        return_length: *mut Dword,
    ) -> Bool;

    fn SetEntriesInAclW(
        c_count_of_explicit_entries: Dword,
        p_list_of_explicit_entries: *const ExplicitAccessW,
        old_acl: *mut c_void,
        new_acl: *mut *mut c_void,
    ) -> Dword;

    fn InitializeSecurityDescriptor(p_security_descriptor: *mut c_void, dw_revision: Dword)
    -> Bool;

    fn SetSecurityDescriptorDacl(
        p_security_descriptor: *mut c_void,
        b_dacl_present: Bool,
        p_dacl: *mut c_void,
        b_dacl_defaulted: Bool,
    ) -> Bool;

    fn SetSecurityDescriptorControl(
        p_security_descriptor: *mut c_void,
        control_bits_of_interest: u16,
        control_bits_to_set: u16,
    ) -> Bool;

    fn GetSecurityDescriptorControl(
        p_security_descriptor: *mut c_void,
        p_control: *mut u16,
        lpdw_revision: *mut Dword,
    ) -> Bool;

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

    fn EqualSid(p_sid1: *mut c_void, p_sid2: *mut c_void) -> Bool;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLastError() -> Dword;
    fn GetCurrentProcess() -> Handle;
    fn CloseHandle(h_object: Handle) -> Bool;
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    fn GetSystemWindowsDirectoryW(lp_buffer: *mut u16, u_size: Dword) -> Dword;
    fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: Dword) -> Dword;
    fn IsProcessInJob(process_handle: Handle, job_handle: Handle, result: *mut Bool) -> Bool;
    fn CreatePipe(
        h_read_pipe: *mut Handle,
        h_write_pipe: *mut Handle,
        lp_pipe_attributes: *const SecurityAttributes,
        n_size: Dword,
    ) -> Bool;
    fn SetHandleInformation(h_object: Handle, dw_mask: Dword, dw_flags: Dword) -> Bool;
    fn CreateDirectoryW(
        lp_path_name: *const u16,
        lp_security_attributes: *const SecurityAttributes,
    ) -> Bool;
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
    fn GetFileInformationByHandle(
        h_file: Handle,
        lp_file_information: *mut ByHandleFileInformation,
    ) -> Bool;
    fn CancelSynchronousIo(h_thread: Handle) -> Bool;
    fn ReadFile(
        h_file: Handle,
        lp_buffer: *mut c_void,
        n_number_of_bytes_to_read: Dword,
        lp_number_of_bytes_read: *mut Dword,
        lp_overlapped: *mut c_void,
    ) -> Bool;
    fn WriteFile(
        h_file: Handle,
        lp_buffer: *const c_void,
        n_number_of_bytes_to_write: Dword,
        lp_number_of_bytes_written: *mut Dword,
        lp_overlapped: *mut c_void,
    ) -> Bool;
}

struct OwnedAppContainerProfile {
    name_w: Vec<u16>,
    sid: *mut c_void,
}

impl Drop for OwnedAppContainerProfile {
    fn drop(&mut self) {
        // Delete ephemeral AppContainer profile folder & registry state so zero cross-invocation
        // persistent state remains (M3), then free the userenv SID via FreeSid.
        unsafe {
            let _ = DeleteAppContainerProfile(self.name_w.as_ptr());
            if !self.sid.is_null() {
                FreeSid(self.sid);
            }
        }
    }
}

struct OwnedLocalAlloc(*mut c_void);
impl Drop for OwnedLocalAlloc {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { LocalFree(self.0) };
        }
    }
}

struct OwnedCoTaskMem(*mut c_void);
impl Drop for OwnedCoTaskMem {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CoTaskMemFree(self.0) };
        }
    }
}

struct OwnedEnvBlock(*mut c_void);
impl Drop for OwnedEnvBlock {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = DestroyEnvironmentBlock(self.0);
            }
        }
    }
}

struct OwnedWinHandle(Handle);
// SAFETY: Win32 kernel pipe/file/job/process handles are safe to transfer across threads.
unsafe impl Send for OwnedWinHandle {}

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

/// Pointer-aligned (`Vec<usize>`) storage for `PROC_THREAD_ATTRIBUTE_LIST` (M4).
struct ProcThreadAttrList {
    words: Vec<usize>,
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
        let word_count = size.div_ceil(std::mem::size_of::<usize>());
        let mut words = vec![0usize; word_count];
        let mut actual_size = word_count * std::mem::size_of::<usize>();
        let ok = unsafe {
            InitializeProcThreadAttributeList(
                words.as_mut_ptr().cast(),
                attr_count,
                0,
                &mut actual_size,
            )
        };
        if ok == 0 {
            return Err(SandboxError::Launch(format!(
                "InitializeProcThreadAttributeList failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(Self { words })
    }

    fn as_mut_ptr(&mut self) -> *mut c_void {
        self.words.as_mut_ptr().cast()
    }
}

impl Drop for ProcThreadAttrList {
    fn drop(&mut self) {
        unsafe { DeleteProcThreadAttributeList(self.words.as_mut_ptr().cast()) };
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

impl WinJobGuard {
    fn terminate_and_wait(&self) {
        unsafe {
            let _ = TerminateJobObject(self.job.raw(), 1);
            let _ = WaitForSingleObject(self.process.raw(), 2000);
        }
    }
}

impl Drop for WinJobGuard {
    fn drop(&mut self) {
        self.terminate_and_wait();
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

/// Resolve the real OS Windows and System32 directories via Win32 APIs (never hardcoding C:\Windows).
fn query_windows_system_dirs() -> Result<(String, String), SandboxError> {
    let mut win_buf = vec![0u16; 32768];
    let n_win = unsafe { GetSystemWindowsDirectoryW(win_buf.as_mut_ptr(), win_buf.len() as Dword) };
    if n_win == 0 || (n_win as usize) >= win_buf.len() {
        return Err(SandboxError::Launch(format!(
            "GetSystemWindowsDirectoryW failed: {}",
            io::Error::last_os_error()
        )));
    }
    let win_dir = String::from_utf16(&win_buf[..n_win as usize])
        .map_err(|_| SandboxError::Launch("non-UTF16 Windows directory".into()))?;

    let mut sys_buf = vec![0u16; 32768];
    let n_sys = unsafe { GetSystemDirectoryW(sys_buf.as_mut_ptr(), sys_buf.len() as Dword) };
    if n_sys == 0 || (n_sys as usize) >= sys_buf.len() {
        return Err(SandboxError::Launch(format!(
            "GetSystemDirectoryW failed: {}",
            io::Error::last_os_error()
        )));
    }
    let sys_dir = String::from_utf16(&sys_buf[..n_sys as usize])
        .map_err(|_| SandboxError::Launch("non-UTF16 System32 directory".into()))?;

    Ok((win_dir, sys_dir))
}

/// Strict non-secret Windows OS baseline variable allowlist for AppContainer startup.
/// `PATH` is intentionally excluded here and clamped explicitly to `<System32>` so no user or CI
/// tool paths or credentials ever enter the sandboxed worker environment.
const ALLOWED_OS_ENV_KEYS: &[&str] = &[
    "ALLUSERSPROFILE",
    "APPDATA",
    "COMMONPROGRAMFILES",
    "COMMONPROGRAMFILES(X86)",
    "COMMONPROGRAMW6432",
    "COMPUTERNAME",
    "COMSPEC",
    "DRIVERDATA",
    "HOMEDRIVE",
    "HOMEPATH",
    "LOCALAPPDATA",
    "NUMBER_OF_PROCESSORS",
    "OS",
    "PATHEXT",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMW6432",
    "PUBLIC",
    "SYSTEMDRIVE",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "USERDOMAIN",
    "USERNAME",
    "USERPROFILE",
    "WINDIR",
];

unsafe fn decode_wide_null_bounded(
    ptr: *const u16,
    max_units: usize,
) -> Result<String, SandboxError> {
    if ptr.is_null() {
        return Err(SandboxError::Launch("null wide string pointer".into()));
    }
    let mut len = 0usize;
    while len < max_units {
        // SAFETY: caller guarantees `ptr` points to a NUL-terminated UTF-16 buffer.
        if unsafe { *ptr.add(len) } == 0 {
            break;
        }
        len += 1;
    }
    if len == max_units {
        return Err(SandboxError::Launch(
            "unterminated wide string from Win32 API".into(),
        ));
    }
    // SAFETY: `len` UTF-16 code units precede the observed NUL terminator.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16(slice)
        .map_err(|_| SandboxError::Launch("non-UTF16 string from Win32 API".into()))
}

fn query_appcontainer_folder_path(ac_sid: *mut c_void) -> Result<String, SandboxError> {
    let mut sid_str_ptr: *mut u16 = ptr::null_mut();
    let ok = unsafe { ConvertSidToStringSidW(ac_sid, &mut sid_str_ptr) };
    let _sid_guard = OwnedLocalAlloc(sid_str_ptr.cast());
    if ok == 0 || sid_str_ptr.is_null() {
        return Err(SandboxError::Launch(format!(
            "ConvertSidToStringSidW failed: {}",
            io::Error::last_os_error()
        )));
    }
    let mut folder_ptr: *mut u16 = ptr::null_mut();
    let hr = unsafe { GetAppContainerFolderPath(sid_str_ptr, &mut folder_ptr) };
    let _folder_guard = OwnedCoTaskMem(folder_ptr.cast());
    if hr != 0 || folder_ptr.is_null() {
        return Err(SandboxError::Launch(format!(
            "GetAppContainerFolderPath failed (hr=0x{:08x})",
            hr as u32
        )));
    }
    unsafe { decode_wide_null_bounded(folder_ptr, 32_768) }
}

unsafe fn parse_wide_env_block(env_ptr: *const u16) -> Result<Vec<(String, String)>, SandboxError> {
    if env_ptr.is_null() {
        return Ok(Vec::new());
    }
    const MAX_CODE_UNITS: usize = 1_048_576;
    let mut entries = Vec::new();
    let mut offset = 0usize;
    while offset < MAX_CODE_UNITS {
        // SAFETY: `CreateEnvironmentBlock` returns a double-NUL-terminated UTF-16 block.
        let first = unsafe { *env_ptr.add(offset) };
        if first == 0 {
            return Ok(entries);
        }
        let start = offset;
        while offset < MAX_CODE_UNITS && unsafe { *env_ptr.add(offset) } != 0 {
            offset += 1;
        }
        if offset >= MAX_CODE_UNITS {
            return Err(SandboxError::Launch(
                "unterminated Windows environment block".into(),
            ));
        }
        let slice = unsafe { std::slice::from_raw_parts(env_ptr.add(start), offset - start) };
        offset += 1; // advance past entry NUL
        if let Ok(entry) = String::from_utf16(slice)
            && let Some((k, v)) = entry.split_once('=')
            && !k.is_empty()
        {
            entries.push((k.to_string(), v.to_string()));
        }
    }
    Err(SandboxError::Launch(
        "Windows environment block exceeded safety bound".into(),
    ))
}

/// Filter OS-provided environment entries down to `ALLOWED_OS_ENV_KEYS`, clamp `PATH` to
/// `<System32>`, guarantee baseline system & AppContainer profile variables required by
/// `CreateProcessInternalW` / `BasepAppContainerEnvironmentExtension`, sort case-insensitively,
/// and encode as a double-NUL-terminated UTF-16 environment block (C1).
fn filter_os_environment_entries(
    raw_entries: Vec<(String, String)>,
    win_dir: &str,
    sys_dir: &str,
    ac_folder: Option<&str>,
) -> Result<Vec<u16>, SandboxError> {
    use std::collections::BTreeMap;

    // BTreeMap keyed by ASCII uppercase guarantees case-insensitive sorted order and deduplication.
    let mut filtered: BTreeMap<String, (String, String)> = BTreeMap::new();
    for (k, v) in raw_entries {
        if k.contains('\0') || v.contains('\0') || k.contains('=') {
            continue;
        }
        let upper = k.to_ascii_uppercase();
        if ALLOWED_OS_ENV_KEYS.contains(&upper.as_str()) {
            filtered.insert(upper, (k, v));
        }
    }

    let sys_drive = win_dir.get(..2).unwrap_or("C:");
    // Always pin deterministic OS system variables and minimal System32-only PATH.
    filtered.insert("PATH".into(), ("PATH".into(), sys_dir.to_string()));
    filtered.insert(
        "SYSTEMDRIVE".into(),
        ("SystemDrive".into(), sys_drive.to_string()),
    );
    filtered.insert(
        "SYSTEMROOT".into(),
        ("SystemRoot".into(), win_dir.to_string()),
    );
    filtered.insert("WINDIR".into(), ("WINDIR".into(), win_dir.to_string()));
    filtered
        .entry("OS".into())
        .or_insert_with(|| ("OS".into(), "Windows_NT".to_string()));
    filtered
        .entry("COMSPEC".into())
        .or_insert_with(|| ("ComSpec".into(), format!("{sys_dir}\\cmd.exe")));

    // Ensure AppContainer profile redirection variables exist even on headless accounts without
    // registry user-profile environment defaults so BasepAppContainerEnvironmentExtension succeeds.
    if let Some(ac) = ac_folder {
        let ac_temp = format!("{ac}\\Temp");
        filtered
            .entry("LOCALAPPDATA".into())
            .or_insert_with(|| ("LOCALAPPDATA".into(), ac.to_string()));
        filtered
            .entry("APPDATA".into())
            .or_insert_with(|| ("APPDATA".into(), ac.to_string()));
        filtered
            .entry("USERPROFILE".into())
            .or_insert_with(|| ("USERPROFILE".into(), ac.to_string()));
        filtered
            .entry("TEMP".into())
            .or_insert_with(|| ("TEMP".into(), ac_temp.clone()));
        filtered
            .entry("TMP".into())
            .or_insert_with(|| ("TMP".into(), ac_temp));
    }

    let mut block = Vec::new();
    for (k, v) in filtered.into_values() {
        let entry = format!("{k}={v}");
        if entry.contains('\0') {
            return Err(SandboxError::Launch(
                "NUL byte in Windows environment entry".into(),
            ));
        }
        block.extend(std::ffi::OsStr::new(&entry).encode_wide());
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

/// Build a zero-secret, deterministic Unicode environment block for `CreateProcessW(AppContainer)`
/// by querying `CreateEnvironmentBlock(user_token, bInherit = FALSE)` (zero parent process
/// environment inheritance) and filtering strictly against `ALLOWED_OS_ENV_KEYS` (C1).
fn build_sanitized_appcontainer_env(
    ac_sid: *mut c_void,
    win_dir: &str,
    sys_dir: &str,
) -> Result<Vec<u16>, SandboxError> {
    let mut raw_tok: Handle = ptr::null_mut();
    let ok = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_DUPLICATE,
            &mut raw_tok,
        )
    };
    if ok == 0 {
        return Err(SandboxError::Launch(format!(
            "OpenProcessToken(env) failed: {}",
            io::Error::last_os_error()
        )));
    }
    let tok = OwnedWinHandle::new(raw_tok)?;

    let mut raw_env: *mut c_void = ptr::null_mut();
    let ok_env = unsafe { CreateEnvironmentBlock(&mut raw_env, tok.raw(), 0) };
    let _env_guard = OwnedEnvBlock(raw_env);
    let raw_entries = if ok_env != 0 && !raw_env.is_null() {
        unsafe { parse_wide_env_block(raw_env.cast::<u16>())? }
    } else {
        Vec::new()
    };

    let ac_folder = query_appcontainer_folder_path(ac_sid).ok();
    filter_os_environment_entries(raw_entries, win_dir, sys_dir, ac_folder.as_deref())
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

/// Query a token information buffer (e.g. `TokenUser` or `TokenOwner`) from the current process.
fn current_process_token_info(info_class: Dword) -> Result<Vec<usize>, SandboxError> {
    let mut raw_tok: Handle = ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_tok) };
    if ok == 0 {
        return Err(SandboxError::Launch(format!(
            "OpenProcessToken failed: {}",
            io::Error::last_os_error()
        )));
    }
    let tok = OwnedWinHandle::new(raw_tok)?;
    let mut needed: Dword = 0;
    let _ = unsafe { GetTokenInformation(tok.raw(), info_class, ptr::null_mut(), 0, &mut needed) };
    if needed == 0 {
        return Err(SandboxError::Launch(format!(
            "GetTokenInformation(class={info_class}) size query failed: {}",
            io::Error::last_os_error()
        )));
    }
    let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
    let mut buf = vec![0usize; words];
    let mut actual: Dword = 0;
    let ok2 = unsafe {
        GetTokenInformation(
            tok.raw(),
            info_class,
            buf.as_mut_ptr().cast(),
            (words * std::mem::size_of::<usize>()) as Dword,
            &mut actual,
        )
    };
    if ok2 == 0 {
        return Err(SandboxError::Launch(format!(
            "GetTokenInformation(class={info_class}) failed: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(buf)
}

fn create_ephemeral_appcontainer_profile() -> Result<OwnedAppContainerProfile, SandboxError> {
    let token = SecretToken::generate().map_err(|e| SandboxError::Launch(e.to_string()))?;
    // Max AppContainer profile name length is 64 chars; 25 + 16 = 41 chars.
    let name = format!("RustBrowser.ParserWorker.{}", &token.as_str()[..16]);
    let name_w = to_wide_null(&name)?;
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
    if hr != 0 || sid.is_null() {
        return Err(SandboxError::Launch(format!(
            "CreateAppContainerProfile failed (hr=0x{:08x})",
            hr as u32
        )));
    }
    Ok(OwnedAppContainerProfile { name_w, sid })
}

/// Owned absolute `SECURITY_DESCRIPTOR` with `SE_DACL_PROTECTED` set before object creation so
/// neither `CreateDirectoryW` nor `CreateFileW` ever inherits permissive parent ACEs (M2).
struct ProtectedSecurityDescriptor {
    sd: Box<SecurityDescriptor>,
    _dacl: OwnedLocalAlloc,
}

impl ProtectedSecurityDescriptor {
    fn new(entries: &[ExplicitAccessW]) -> Result<Self, SandboxError> {
        let mut dacl: *mut c_void = ptr::null_mut();
        let rc = unsafe {
            SetEntriesInAclW(
                entries.len() as Dword,
                entries.as_ptr(),
                ptr::null_mut(), // NULL old_acl -> zero inherited/residual ACEs!
                &mut dacl,
            )
        };
        let dacl_guard = OwnedLocalAlloc(dacl);
        if rc != 0 || dacl.is_null() {
            return Err(SandboxError::Launch(format!(
                "SetEntriesInAclW(protected DACL) failed (err={rc})"
            )));
        }
        let mut sd = Box::new(SecurityDescriptor {
            revision: 0,
            sbz1: 0,
            control: 0,
            owner: ptr::null_mut(),
            group: ptr::null_mut(),
            sacl: ptr::null_mut(),
            dacl: ptr::null_mut(),
        });
        let sd_ptr: *mut c_void = (&mut *sd as *mut SecurityDescriptor).cast();
        if unsafe { InitializeSecurityDescriptor(sd_ptr, SECURITY_DESCRIPTOR_REVISION) } == 0 {
            return Err(SandboxError::Launch(format!(
                "InitializeSecurityDescriptor failed: {}",
                io::Error::last_os_error()
            )));
        }
        if unsafe { SetSecurityDescriptorDacl(sd_ptr, 1, dacl, 0) } == 0 {
            return Err(SandboxError::Launch(format!(
                "SetSecurityDescriptorDacl failed: {}",
                io::Error::last_os_error()
            )));
        }
        if unsafe { SetSecurityDescriptorControl(sd_ptr, SE_DACL_PROTECTED, SE_DACL_PROTECTED) }
            == 0
        {
            return Err(SandboxError::Launch(format!(
                "SetSecurityDescriptorControl(SE_DACL_PROTECTED) failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(Self {
            sd,
            _dacl: dacl_guard,
        })
    }

    fn as_security_attributes(&mut self) -> SecurityAttributes {
        SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as Dword,
            lp_security_descriptor: (&mut *self.sd as *mut SecurityDescriptor).cast(),
            b_inherit_handle: 0,
        }
    }
}

/// Verify that an opened handle is owned by the current process (`TokenOwner` or `TokenUser`,
/// accounting for elevated tokens whose default owner is `BUILTIN\Administrators`) and has
/// `SE_DACL_PROTECTED` enforced.
fn verify_owner_and_protected_dacl(
    handle: Handle,
    user_sid: *mut c_void,
    token_owner_sid: *mut c_void,
    label: &str,
) -> Result<(), SandboxError> {
    let mut owner_sid: *mut c_void = ptr::null_mut();
    let mut sd_out: *mut c_void = ptr::null_mut();
    let rc = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner_sid,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd_out,
        )
    };
    let _sd_guard = OwnedLocalAlloc(sd_out);
    if rc != 0 || owner_sid.is_null() || sd_out.is_null() {
        return Err(SandboxError::Launch(format!(
            "GetSecurityInfo({label}) failed (err={rc})"
        )));
    }
    let owner_matches =
        unsafe { EqualSid(owner_sid, token_owner_sid) != 0 || EqualSid(owner_sid, user_sid) != 0 };
    if !owner_matches {
        return Err(SandboxError::Launch(format!("{label} owner SID mismatch")));
    }
    let mut control: u16 = 0;
    let mut revision: Dword = 0;
    if unsafe { GetSecurityDescriptorControl(sd_out, &mut control, &mut revision) } == 0 {
        return Err(SandboxError::Launch(format!(
            "GetSecurityDescriptorControl({label}) failed: {}",
            io::Error::last_os_error()
        )));
    }
    if (control & SE_DACL_PROTECTED) == 0 {
        return Err(SandboxError::Launch(format!(
            "{label} does not have SE_DACL_PROTECTED enforced"
        )));
    }
    Ok(())
}

#[derive(PartialEq, Eq)]
struct FileIdentity {
    volume: Dword,
    index_high: Dword,
    index_low: Dword,
    size_high: Dword,
    size_low: Dword,
    links: Dword,
    reparse: Dword,
}

fn query_file_identity(h: Handle) -> Result<FileIdentity, SandboxError> {
    let mut info: ByHandleFileInformation = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(h, &mut info) } == 0 {
        return Err(SandboxError::Launch(format!(
            "GetFileInformationByHandle on staged worker failed: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(FileIdentity {
        volume: info.dw_volume_serial_number,
        index_high: info.n_file_index_high,
        index_low: info.n_file_index_low,
        size_high: info.n_file_size_high,
        size_low: info.n_file_size_low,
        links: info.n_number_of_links,
        reparse: info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT,
    })
}

/// Stage the worker binary into an atomically protected per-run directory (`CreateDirectoryW` with
/// `SE_DACL_PROTECTED` = current user ONLY, validated and pinned via retained `dir_handle`),
/// create the staged executable atomically with `SE_DACL_PROTECTED` granting ONLY `GENERIC_ALL`
/// (current user) + `FILE_GENERIC_READ | FILE_GENERIC_EXECUTE` (ephemeral AppContainer SID), and
/// return both `dir_handle` and a read-only `pin_handle` (`share_mode = FILE_SHARE_READ`, no
/// write/delete) to keep both the directory and executable identity pinned across `CreateProcessW`
/// (M2).
fn stage_protected_appcontainer_image(
    canonical_worker: &Path,
    ac_profile: &OwnedAppContainerProfile,
) -> Result<(StagedWorkerDir, OwnedWinHandle, PathBuf, File), SandboxError> {
    let user_buf = current_process_token_info(TOKEN_INFORMATION_CLASS_USER)?;
    let user_sid = unsafe { (&*(user_buf.as_ptr().cast::<TokenUser>())).user.sid };
    if user_sid.is_null() {
        return Err(SandboxError::Launch("TokenUser SID was null".into()));
    }
    let owner_buf = current_process_token_info(TOKEN_INFORMATION_CLASS_OWNER)?;
    let token_owner_sid = unsafe { (&*(owner_buf.as_ptr().cast::<TokenOwner>())).owner };
    if token_owner_sid.is_null() {
        return Err(SandboxError::Launch("TokenOwner SID was null".into()));
    }

    let token = SecretToken::generate().map_err(|e| SandboxError::Launch(e.to_string()))?;
    let nonce = &token.as_str()[..16];
    let stage_dir = std::env::temp_dir().join(format!("rb-ac-worker-{nonce}"));
    let dir_w = path_to_wide_null(&stage_dir)?;

    // Create the staging directory ATOMICALLY with a protected (non-inheriting) DACL granting
    // ONLY current-user GENERIC_ALL so it never inherits permissive parent ACEs (M2).
    let dir_ea = [ExplicitAccessW {
        grf_access_permissions: GENERIC_ALL,
        grf_access_mode: GRANT_ACCESS,
        grf_inheritance: NO_INHERITANCE,
        trustee: TrusteeW {
            p_multiple_trustee: ptr::null_mut(),
            multiple_trustee_operation: NO_MULTIPLE_TRUSTEE,
            trustee_form: TRUSTEE_IS_SID,
            trustee_type: TRUSTEE_IS_UNKNOWN,
            ptstr_name: user_sid.cast(),
        },
    }];
    let mut dir_sd = ProtectedSecurityDescriptor::new(&dir_ea)?;
    let dir_sa = dir_sd.as_security_attributes();
    if unsafe { CreateDirectoryW(dir_w.as_ptr(), &dir_sa) } == 0 {
        return Err(SandboxError::Launch(format!(
            "CreateDirectoryW(protected staging dir) failed: {}",
            io::Error::last_os_error()
        )));
    }
    let dir_guard = StagedWorkerDir(stage_dir.clone());

    // Open and RETAIN a non-delete-sharing handle to the staging directory through CreateProcessW,
    // including `FILE_LIST_DIRECTORY` so NTFS sharing-mode checks enforce the omitted
    // `FILE_SHARE_DELETE` (MS-FSA), and validate attributes (non-reparse), owner SID, and
    // `SE_DACL_PROTECTED`!
    let dir_handle = OwnedWinHandle::new(unsafe {
        CreateFileW(
            dir_w.as_ptr(),
            FILE_LIST_DIRECTORY | READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    })?;
    let mut dir_info: ByHandleFileInformation = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(dir_handle.raw(), &mut dir_info) } == 0 {
        return Err(SandboxError::Launch(format!(
            "GetFileInformationByHandle(staging dir) failed: {}",
            io::Error::last_os_error()
        )));
    }
    if (dir_info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) == 0
        || (dir_info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Err(SandboxError::Launch(
            "staging directory failed non-reparse directory check".into(),
        ));
    }
    verify_owner_and_protected_dacl(
        dir_handle.raw(),
        user_sid,
        token_owner_sid,
        "staging directory",
    )?;

    // Create the staged executable ATOMICALLY with a protected (non-inheriting) DACL granting
    // ONLY current-user GENERIC_ALL + ephemeral AppContainer RX and FILE_SHARE_READ-only sharing!
    let staged_exe = stage_dir.join("rb-parser-worker.exe");
    let exe_w = path_to_wide_null(&staged_exe)?;
    let file_eas = [
        ExplicitAccessW {
            grf_access_permissions: GENERIC_ALL,
            grf_access_mode: GRANT_ACCESS,
            grf_inheritance: NO_INHERITANCE,
            trustee: TrusteeW {
                p_multiple_trustee: ptr::null_mut(),
                multiple_trustee_operation: NO_MULTIPLE_TRUSTEE,
                trustee_form: TRUSTEE_IS_SID,
                trustee_type: TRUSTEE_IS_UNKNOWN,
                ptstr_name: user_sid.cast(),
            },
        },
        ExplicitAccessW {
            grf_access_permissions: FILE_GENERIC_READ_EXECUTE,
            grf_access_mode: GRANT_ACCESS,
            grf_inheritance: NO_INHERITANCE,
            trustee: TrusteeW {
                p_multiple_trustee: ptr::null_mut(),
                multiple_trustee_operation: NO_MULTIPLE_TRUSTEE,
                trustee_form: TRUSTEE_IS_SID,
                trustee_type: TRUSTEE_IS_UNKNOWN,
                ptstr_name: ac_profile.sid.cast(),
            },
        },
    ];
    let mut file_sd = ProtectedSecurityDescriptor::new(&file_eas)?;
    let file_sa = file_sd.as_security_attributes();
    let raw_dst = unsafe {
        CreateFileW(
            exe_w.as_ptr(),
            GENERIC_WRITE | READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ,
            &file_sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if raw_dst.is_null() || raw_dst == INVALID_HANDLE_VALUE {
        return Err(SandboxError::Launch(format!(
            "CreateFileW(protected staged exe) failed: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: `raw_dst` is a newly created, valid, exclusively owned Win32 file handle.
    let mut dst = unsafe { File::from_raw_handle(raw_dst) };
    let mut src = File::open(canonical_worker).map_err(|e| SandboxError::Launch(e.to_string()))?;
    io::copy(&mut src, &mut dst).map_err(|e| SandboxError::Launch(e.to_string()))?;
    dst.sync_all()
        .map_err(|e| SandboxError::Launch(e.to_string()))?;

    let expected_id = query_file_identity(dst.as_raw_handle())?;
    drop(dst);

    let pin_handle = OpenOptions::new()
        .read(true)
        .access_mode(GENERIC_READ | READ_CONTROL | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&staged_exe)
        .map_err(|e| SandboxError::Launch(e.to_string()))?;
    let pinned_id = query_file_identity(pin_handle.as_raw_handle())?;
    if pinned_id != expected_id || pinned_id.links != 1 || pinned_id.reparse != 0 {
        return Err(SandboxError::Launch(
            "staged worker file identity changed before launch".into(),
        ));
    }
    verify_owner_and_protected_dacl(
        pin_handle.as_raw_handle(),
        user_sid,
        token_owner_sid,
        "staged worker",
    )?;

    Ok((dir_guard, dir_handle, staged_exe, pin_handle))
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
    Ok(job)
}

/// Apply `JOB_OBJECT_UILIMIT_ALL` after job assignment; in nested job environments (such as
/// `cargo test`), Windows forbids nested UI restrictions (`ERROR_ACCESS_DENIED`), while
/// AppContainer already enforces UIPI/desktop isolation (M1).
fn apply_optional_nested_ui_restrictions(job: &OwnedWinHandle) -> Result<(), SandboxError> {
    let mut in_parent_job: Bool = 0;
    let queried =
        unsafe { IsProcessInJob(GetCurrentProcess(), ptr::null_mut(), &mut in_parent_job) };
    let ui = JobObjectBasicUiRestrictions {
        ui_restrictions_class: JOB_OBJECT_UILIMIT_ALL,
    };
    let ok = unsafe {
        SetInformationJobObject(
            job.raw(),
            JOB_OBJECT_BASIC_UI_RESTRICTIONS_CLASS,
            (&ui as *const JobObjectBasicUiRestrictions).cast(),
            std::mem::size_of::<JobObjectBasicUiRestrictions>() as Dword,
        )
    };
    if ok != 0 {
        return Ok(());
    }
    let err = unsafe { GetLastError() };
    if queried != 0 && in_parent_job != 0 && err == ERROR_ACCESS_DENIED {
        // Expected Windows nested-job restriction; mandatory ExtendedLimit + AppContainer remain active.
        return Ok(());
    }
    Err(SandboxError::Launch(format!(
        "SetInformationJobObject(UIRestrictions) failed (err={err})"
    )))
}

// Drop the job (and wait for the process) before deleting its image and profile.
struct SuspendedWorker {
    pid: u32,
    job_guard: WinJobGuard,
    thread_h: OwnedWinHandle,
    parent_stdin: OwnedWinHandle,
    parent_stdout: OwnedWinHandle,
    _stage_dir_guard: StagedWorkerDir,
    _profile: OwnedAppContainerProfile,
}

fn spawn_suspended(
    worker_bin: &Path,
    extra_args: &[&str],
) -> Result<SuspendedWorker, SandboxError> {
    let canonical =
        fs::canonicalize(worker_bin).map_err(|e| SandboxError::InvalidWorkerPath(e.to_string()))?;
    if !canonical.is_file() {
        return Err(SandboxError::InvalidWorkerPath("not a regular file".into()));
    }

    let (win_dir, sys_dir) = query_windows_system_dirs()?;
    let sys_dir_w = to_wide_null(&sys_dir)?;

    // Declaration order guarantees reverse Drop order:
    //   1) `job_guard` terminates & waits for worker first
    //   2) `pin_handle` & `dir_handle` close before `_stage_dir_guard` removes the staging dir
    //   3) `ac_profile` deletes the ephemeral AppContainer profile & frees SID last!
    let ac_profile = create_ephemeral_appcontainer_profile()?;
    let mut minimal_env = build_sanitized_appcontainer_env(ac_profile.sid, &win_dir, &sys_dir)?;
    let (_stage_dir_guard, dir_handle, staged_exe, pin_handle) =
        stage_protected_appcontainer_image(&canonical, &ac_profile)?;
    let job = configure_hardened_job()?;

    let app_name_w = path_to_wide_null(&staged_exe)?;
    let mut cmd_str = quote_windows_arg(&staged_exe.to_string_lossy())?;
    for arg in extra_args {
        cmd_str.push(' ');
        cmd_str.push_str(&quote_windows_arg(arg)?);
    }
    let mut cmd_line_w = to_wide_null(&cmd_str)?;
    let nul_w = to_wide_null("NUL")?;

    // Guard the ENTIRE inheritable-handle creation -> CreateProcessW -> child-handle close window
    // with `acquire_spawn_fd_lock()` so concurrent spawns cannot inherit these pipe handles (M5).
    let (parent_stdin, parent_stdout, process_h, thread_h, pid) = {
        let _spawn_guard = rb_core::acquire_spawn_fd_lock();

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

        // Declare attribute backing values BEFORE `attr_list` so reverse drop order guarantees
        // `DeleteProcThreadAttributeList` always runs while backing storage is still alive (M4)!
        let mut sec_caps = SecurityCapabilities {
            app_container_sid: ac_profile.sid,
            capabilities: ptr::null_mut(),
            capability_count: 0,
            reserved: 0,
        };
        let mut allowed_handles: [Handle; 3] =
            [child_stdin.raw(), child_stdout.raw(), child_stderr.raw()];
        let mut attr_list = ProcThreadAttrList::new(2)?;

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

        let mut si: StartupInfoExW = unsafe { std::mem::zeroed() };
        si.startup_info.cb = std::mem::size_of::<StartupInfoExW>() as Dword;
        si.startup_info.dw_flags = STARTF_USESTDHANDLES;
        si.startup_info.h_std_input = child_stdin.raw();
        si.startup_info.h_std_output = child_stdout.raw();
        si.startup_info.h_std_error = child_stderr.raw();
        si.lp_attribute_list = attr_list.as_mut_ptr();

        let mut pi: ProcessInformation = unsafe { std::mem::zeroed() };
        let created = unsafe {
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
                minimal_env.as_mut_ptr().cast(),
                sys_dir_w.as_ptr(),
                &mut si.startup_info,
                &mut pi,
            )
        };
        let create_err = if created == 0 {
            Some(io::Error::last_os_error())
        } else {
            None
        };

        // Explicitly destroy attribute list BEFORE backing storage & close child pipe handles
        // BEFORE releasing `_spawn_guard` (M4, M5).
        drop(attr_list);
        drop(child_stdin);
        drop(child_stdout);
        drop(child_stderr);

        if let Some(err) = create_err {
            return Err(SandboxError::Launch(format!(
                "CreateProcessW(AppContainer) failed: {err}"
            )));
        }

        (
            parent_stdin,
            parent_stdout,
            OwnedWinHandle::new(pi.h_process)?,
            OwnedWinHandle::new(pi.h_thread)?,
            pi.dw_process_id,
        )
    };

    // Staged executable is now mapped into the suspended worker process; release pin and directory
    // handles so cleanup after job exit can delete the staging directory cleanly.
    drop(pin_handle);
    drop(dir_handle);

    // Assign suspended child to Job Object BEFORE resuming execution!
    let assigned = unsafe { AssignProcessToJobObject(job.raw(), process_h.raw()) };
    if assigned == 0 {
        let err = io::Error::last_os_error();
        unsafe {
            let _ = TerminateProcess(process_h.raw(), 1);
            let _ = WaitForSingleObject(process_h.raw(), 2000);
        }
        return Err(SandboxError::Launch(format!(
            "AssignProcessToJobObject failed: {err}"
        )));
    }
    let job_guard = WinJobGuard {
        job,
        process: process_h,
    };
    apply_optional_nested_ui_restrictions(&job_guard.job)?;

    Ok(SuspendedWorker {
        pid,
        job_guard,
        thread_h,
        parent_stdin,
        parent_stdout,
        _stage_dir_guard,
        _profile: ac_profile,
    })
}

/// Inspect a real AppContainer process with a stable PID and token. Its main thread
/// is never resumed. Dropping the worker terminates the job even on probe failure.
pub fn inspect_appcontainer_probe<T>(inspect: impl FnOnce(u32) -> T) -> Result<T, SandboxError> {
    let image = std::env::current_exe().map_err(|e| SandboxError::Launch(e.to_string()))?;
    let worker = spawn_suspended(&image, &[])?;
    Ok(inspect(worker.pid))
}

/// Launch `worker_bin` inside an ephemeral zero-capability Windows AppContainer + hardened Job
/// Object + strict `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, enforcing a unified wall-clock deadline
/// and output cap.
pub(crate) fn run_windows_appcontainer_bounded(
    worker_bin: &Path,
    extra_args: &[&str],
    stdin_payload: Option<Vec<u8>>,
    timeout: Duration,
    max_stdout_bytes: u64,
) -> Result<Vec<u8>, SandboxError> {
    let worker = spawn_suspended(worker_bin, extra_args)?;
    // Keep the staging directory and profile on the worker until after job cleanup.
    let job_guard = worker.job_guard;
    let thread_h = worker.thread_h;
    let parent_stdin = worker.parent_stdin;
    let parent_stdout = worker.parent_stdout;

    if unsafe { ResumeThread(thread_h.raw()) } == u32::MAX {
        return Err(SandboxError::Launch(format!(
            "ResumeThread failed: {}",
            io::Error::last_os_error()
        )));
    }
    drop(thread_h);

    // Spawn bounded cancellable I/O threads (aborted via TerminateJobObject + CancelSynchronousIo
    // on deadline or output overflow, then cleanly joined — M5).
    let writer_handle = match stdin_payload {
        Some(payload) if !payload.is_empty() => Some(thread::spawn(move || {
            let mut offset = 0usize;
            while offset < payload.len() {
                let slice = &payload[offset..];
                let to_write = slice.len().min(65536) as Dword;
                let mut written: Dword = 0;
                let ok = unsafe {
                    WriteFile(
                        parent_stdin.raw(),
                        slice.as_ptr().cast(),
                        to_write,
                        &mut written,
                        ptr::null_mut(),
                    )
                };
                if ok == 0 || written == 0 {
                    break;
                }
                offset += written as usize;
            }
            // Drop closes parent_stdin so worker receives EOF on stdin.
            drop(parent_stdin);
        })),
        _ => {
            drop(parent_stdin);
            None
        }
    };

    let (tx, rx) = mpsc::sync_channel::<Result<Vec<u8>, SandboxError>>(1);
    let reader_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let res = loop {
            let mut nread: Dword = 0;
            let ok = unsafe {
                ReadFile(
                    parent_stdout.raw(),
                    chunk.as_mut_ptr().cast(),
                    chunk.len() as Dword,
                    &mut nread,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err == ERROR_BROKEN_PIPE {
                    break Ok(buf);
                }
                break Err(SandboxError::Launch(format!(
                    "ReadFile on worker stdout failed (err={err})"
                )));
            }
            if nread == 0 {
                break Ok(buf);
            }
            buf.extend_from_slice(&chunk[..nread as usize]);
            if (buf.len() as u64) > max_stdout_bytes {
                break Err(SandboxError::OutputLimitExceeded);
            }
        };
        drop(parent_stdout);
        let _ = tx.send(res);
    });

    let cancel_and_join =
        |jg: WinJobGuard, rh: thread::JoinHandle<()>, wh: Option<thread::JoinHandle<()>>| {
            jg.terminate_and_wait();
            unsafe {
                let _ = CancelSynchronousIo(rh.as_raw_handle());
                if let Some(ref w) = wh {
                    let _ = CancelSynchronousIo(w.as_raw_handle());
                }
            }
            let _ = rh.join();
            if let Some(w) = wh {
                let _ = w.join();
            }
            drop(jg);
        };

    let deadline = Instant::now() + timeout;
    let mut exit_code: Option<Dword> = None;
    let mut stdout_res: Option<Result<Vec<u8>, SandboxError>> = None;

    while exit_code.is_none() || stdout_res.is_none() {
        let now = Instant::now();
        if now >= deadline {
            cancel_and_join(job_guard, reader_handle, writer_handle);
            return Err(SandboxError::Timeout(timeout));
        }
        if stdout_res.is_none() {
            match rx.try_recv() {
                Ok(Err(SandboxError::OutputLimitExceeded)) => {
                    cancel_and_join(job_guard, reader_handle, writer_handle);
                    return Err(SandboxError::OutputLimitExceeded);
                }
                Ok(res) => stdout_res = Some(res),
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    cancel_and_join(job_guard, reader_handle, writer_handle);
                    return Err(SandboxError::Launch(
                        "stdout reader thread terminated unexpectedly".into(),
                    ));
                }
            }
        }
        if exit_code.is_none() {
            let step_ms = deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(20) as Dword;
            let wait_rc = unsafe { WaitForSingleObject(job_guard.process.raw(), step_ms) };
            if wait_rc == WAIT_OBJECT_0 {
                let mut code: Dword = 1;
                if unsafe { GetExitCodeProcess(job_guard.process.raw(), &mut code) } == 0 {
                    let err = io::Error::last_os_error();
                    cancel_and_join(job_guard, reader_handle, writer_handle);
                    return Err(SandboxError::Launch(format!(
                        "GetExitCodeProcess failed: {err}"
                    )));
                }
                exit_code = Some(code);
            }
        } else if stdout_res.is_none() {
            let rem = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(rem) {
                Ok(res) => stdout_res = Some(res),
                Err(_) => {
                    cancel_and_join(job_guard, reader_handle, writer_handle);
                    return Err(SandboxError::Timeout(timeout));
                }
            }
        }
    }

    // Terminate job (cleaning any stray state) and cleanly join both I/O threads.
    cancel_and_join(job_guard, reader_handle, writer_handle);

    let stdout_bytes = stdout_res.expect("stdout_res populated")?;
    let code = exit_code.expect("exit_code populated");
    if code != 0 {
        return Err(SandboxError::WorkerFailed {
            code: Some(code as i32),
        });
    }
    Ok(stdout_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitized_env_strips_secrets_clamps_path_and_sorts_double_null() {
        let raw = vec![
            ("GITHUB_TOKEN".into(), "ghp_secret123".into()),
            ("AWS_SECRET_ACCESS_KEY".into(), "supersecret".into()),
            ("PATH".into(), r"C:\Users\dev\bin;C:\Tools".into()),
            ("USERPROFILE".into(), r"C:\Users\runner".into()),
            (
                "LOCALAPPDATA".into(),
                r"C:\Users\runner\AppData\Local".into(),
            ),
            ("windir".into(), r"C:\Wrong".into()),
        ];
        let block = filter_os_environment_entries(
            raw,
            r"C:\Windows",
            r"C:\Windows\System32",
            Some(r"C:\Users\runner\AppData\Local\Packages\Test\AC"),
        )
        .expect("sanitized env block");
        assert!(block.ends_with(&[0, 0]), "must end with double NUL");
        let parsed = unsafe { parse_wide_env_block(block.as_ptr()) }.expect("parse back");
        assert!(
            !parsed
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("GITHUB_TOKEN"))
        );
        assert!(
            !parsed
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("AWS_SECRET_ACCESS_KEY"))
        );
        assert!(
            parsed
                .iter()
                .any(|(k, v)| k == "PATH" && v == r"C:\Windows\System32")
        );
        assert!(
            parsed
                .iter()
                .any(|(k, v)| k == "SystemRoot" && v == r"C:\Windows")
        );
        assert!(
            parsed
                .iter()
                .any(|(k, v)| k == "WINDIR" && v == r"C:\Windows")
        );
        assert!(parsed.iter().any(|(k, _)| k == "TEMP"));
        assert!(parsed.iter().any(|(k, _)| k == "TMP"));
        // Verify case-insensitive ascending sort required by CreateProcessW
        let keys: Vec<String> = parsed.iter().map(|(k, _)| k.to_ascii_uppercase()).collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
    }

    #[test]
    fn windows_arg_quoting_handles_spaces_quotes_and_backslashes() {
        assert_eq!(quote_windows_arg("plain").unwrap(), "plain");
        assert_eq!(
            quote_windows_arg(r#"C:\Program Files\a "b"\"#).unwrap(),
            r#""C:\Program Files\a \"b\"\\""#
        );
        assert!(quote_windows_arg("bad\0arg").is_err());
    }
}
