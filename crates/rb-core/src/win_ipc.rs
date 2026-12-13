//! Hardened, pure-Win32 authenticated Named Pipe IPC (`rb-core::win_ipc`).
//!
//! Security guarantees:
//! 1. Strict local namespace allowlist (`\\.\pipe\rust-browser-<suffix>`), rejecting remote pipes.
//! 2. `FILE_FLAG_FIRST_PIPE_INSTANCE` on initial server bind (blocks pipe-squatting / MitM).
//! 3. `PIPE_REJECT_REMOTE_CLIENTS` on every instance (kernel blocks all SMB/remote network clients).
//! 4. Atomic `SE_DACL_PROTECTED` `SECURITY_DESCRIPTOR` granting `GENERIC_ALL` solely to `TokenUser`
//!    (zero inherited ACEs, zero `Everyone`/`Authenticated Users`).
//! 5. Client opens with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` (prevents malicious
//!    server impersonation) and verifies server owner SID, `SE_DACL_PROTECTED`, non-null DACL,
//!    and exact `TokenUser`-only ACEs BEFORE sending any bearer token bytes.
//! 6. Server verifies connected client's exact kernel token SID (`TokenUser`) and rejects
//!    AppContainer tokens (`TokenIsAppContainer == 0`) via `ImpersonateNamedPipeClient` +
//!    `OpenThreadToken` + fail-abort `RevertToSelf` (zero PID-reuse race).
//! 7. Overlapped bounded I/O with per-frame absolute deadlines (`CancelIoEx` + mandatory
//!    `GetOverlappedResult(..., TRUE)` wait before returning so kernel IRPs never touch freed
//!    stack buffers; zero blocking `FlushFileBuffers` in `Drop`).

use crate::ipc::{IpcError, validate_windows_pipe_name};
use std::ffi::c_void;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use std::ptr;
use std::time::{Duration, Instant};

type Handle = *mut c_void;
type Bool = i32;
type Dword = u32;

const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;
const PIPE_ACCESS_DUPLEX: Dword = 0x0000_0003;
const FILE_FLAG_FIRST_PIPE_INSTANCE: Dword = 0x0008_0000;
const FILE_FLAG_OVERLAPPED: Dword = 0x4000_0000;
const FILE_FLAG_BACKUP_SEMANTICS: Dword = 0x0200_0000;
const FILE_FLAG_OPEN_REPARSE_POINT: Dword = 0x0020_0000;
const PIPE_TYPE_BYTE: Dword = 0x0000_0000;
const PIPE_READMODE_BYTE: Dword = 0x0000_0000;
const PIPE_WAIT: Dword = 0x0000_0000;
const PIPE_REJECT_REMOTE_CLIENTS: Dword = 0x0000_0008;
const PIPE_BUFFER_BYTES: Dword = 64 * 1024;
const PIPE_DEFAULT_TIMEOUT_MS: Dword = 5000;
// 16 active connections (`MAX_CONCURRENT_CONNECTIONS`) + 1 armed listening instance.
const PIPE_MAX_INSTANCES: Dword = 17;

const GENERIC_ALL: Dword = 0x1000_0000;
const GENERIC_READ: Dword = 0x8000_0000;
const GENERIC_WRITE: Dword = 0x4000_0000;
const READ_CONTROL: Dword = 0x0002_0000;
const FILE_READ_ATTRIBUTES: Dword = 0x0000_0080;
const FILE_SHARE_READ: Dword = 0x0000_0001;
const FILE_SHARE_WRITE: Dword = 0x0000_0002;
const FILE_SHARE_DELETE: Dword = 0x0000_0004;
const CREATE_NEW: Dword = 1;
const OPEN_EXISTING: Dword = 3;
const FILE_ATTRIBUTE_NORMAL: Dword = 0x0000_0080;
const FILE_ATTRIBUTE_DIRECTORY: Dword = 0x0000_0010;
const FILE_ATTRIBUTE_REPARSE_POINT: Dword = 0x0000_0400;
const SECURITY_SQOS_PRESENT: Dword = 0x0010_0000;
const SECURITY_IDENTIFICATION: Dword = 0x0001_0000;

const SE_FILE_OBJECT: Dword = 1;
const SE_KERNEL_OBJECT: Dword = 6;
const OWNER_SECURITY_INFORMATION: Dword = 0x0000_0001;
const DACL_SECURITY_INFORMATION: Dword = 0x0000_0004;
const SECURITY_DESCRIPTOR_REVISION: Dword = 1;
const SE_DACL_PROTECTED: u16 = 0x1000;
const GRANT_ACCESS: Dword = 1;
const NO_INHERITANCE: Dword = 0;
const NO_MULTIPLE_TRUSTEE: Dword = 0;
const TRUSTEE_IS_SID: Dword = 0;
const TRUSTEE_IS_UNKNOWN: Dword = 0;

const TOKEN_QUERY: Dword = 0x0008;
const TOKEN_INFORMATION_CLASS_USER: Dword = 1;
const TOKEN_INFORMATION_CLASS_OWNER: Dword = 4;
const TOKEN_INFORMATION_CLASS_IS_APP_CONTAINER: Dword = 29;

const ERROR_ACCESS_DENIED: Dword = 5;
const ERROR_BROKEN_PIPE: Dword = 109;
const ERROR_ALREADY_EXISTS: Dword = 183;
const ERROR_PIPE_BUSY: Dword = 231;
const ERROR_NO_DATA: Dword = 232;
const ERROR_PIPE_CONNECTED: Dword = 535;
const ERROR_OPERATION_ABORTED: Dword = 995;
const ERROR_IO_PENDING: Dword = 997;

const WAIT_OBJECT_0: Dword = 0;
const WAIT_TIMEOUT: Dword = 258;

#[repr(C)]
struct SecurityAttributes {
    n_length: Dword,
    lp_security_descriptor: *mut c_void,
    b_inherit_handle: Bool,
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
struct TokenUser {
    user: SidAndAttributes,
}

#[repr(C)]
struct TokenOwner {
    owner: *mut c_void,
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

#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: Dword,
    offset_high: Dword,
    h_event: Handle,
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(
        process_handle: Handle,
        desired_access: Dword,
        token_handle: *mut Handle,
    ) -> Bool;
    fn OpenThreadToken(
        thread_handle: Handle,
        desired_access: Dword,
        open_as_self: Bool,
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
    fn GetExplicitEntriesFromAclW(
        pacl: *mut c_void,
        pc_count_of_explicit_entries: *mut Dword,
        p_list_of_explicit_entries: *mut *mut ExplicitAccessW,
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
    fn ImpersonateNamedPipeClient(h_named_pipe: Handle) -> Bool;
    fn RevertToSelf() -> Bool;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLastError() -> Dword;
    fn GetCurrentProcess() -> Handle;
    fn GetCurrentThread() -> Handle;
    fn CloseHandle(h_object: Handle) -> Bool;
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    fn CreateDirectoryW(
        lp_path_name: *const u16,
        lp_security_attributes: *const SecurityAttributes,
    ) -> Bool;
    fn GetFileInformationByHandle(
        h_file: Handle,
        lp_file_information: *mut ByHandleFileInformation,
    ) -> Bool;
    fn CreateEventW(
        lp_event_attributes: *const SecurityAttributes,
        b_manual_reset: Bool,
        b_initial_state: Bool,
        lp_name: *const u16,
    ) -> Handle;
    fn WaitForSingleObject(h_handle: Handle, dw_milliseconds: Dword) -> Dword;
    fn CancelIoEx(h_file: Handle, lp_overlapped: *mut Overlapped) -> Bool;
    fn GetOverlappedResult(
        h_file: Handle,
        lp_overlapped: *mut Overlapped,
        lp_number_of_bytes_transferred: *mut Dword,
        b_wait: Bool,
    ) -> Bool;
    fn CreateNamedPipeW(
        lp_name: *const u16,
        dw_open_mode: Dword,
        dw_pipe_mode: Dword,
        n_max_instances: Dword,
        n_out_buffer_size: Dword,
        n_in_buffer_size: Dword,
        n_default_time_out: Dword,
        lp_security_attributes: *const SecurityAttributes,
    ) -> Handle;
    fn ConnectNamedPipe(h_named_pipe: Handle, lp_overlapped: *mut Overlapped) -> Bool;
    fn DisconnectNamedPipe(h_named_pipe: Handle) -> Bool;
    fn GetNamedPipeClientProcessId(pipe: Handle, client_process_id: *mut Dword) -> Bool;
    fn WaitNamedPipeW(lp_named_pipe_name: *const u16, n_time_out: Dword) -> Bool;
    fn CreateFileW(
        lp_file_name: *const u16,
        dw_desired_access: Dword,
        dw_share_mode: Dword,
        lp_security_attributes: *const SecurityAttributes,
        dw_creation_disposition: Dword,
        dw_flags_and_attributes: Dword,
        h_template_file: Handle,
    ) -> Handle;
    fn ReadFile(
        h_file: Handle,
        lp_buffer: *mut c_void,
        n_number_of_bytes_to_read: Dword,
        lp_number_of_bytes_read: *mut Dword,
        lp_overlapped: *mut Overlapped,
    ) -> Bool;
    fn WriteFile(
        h_file: Handle,
        lp_buffer: *const c_void,
        n_number_of_bytes_to_write: Dword,
        lp_number_of_bytes_written: *mut Dword,
        lp_overlapped: *mut Overlapped,
    ) -> Bool;
}

struct OwnedLocalAlloc(*mut c_void);
impl Drop for OwnedLocalAlloc {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { LocalFree(self.0) };
        }
    }
}

struct OwnedHandle(Handle);
// SAFETY: Win32 kernel pipe and event handles are safe to transfer across threads.
unsafe impl Send for OwnedHandle {}

impl OwnedHandle {
    fn new(h: Handle) -> io::Result<Self> {
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(h))
    }

    fn raw(&self) -> Handle {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
}

struct ProtectedSecurityDescriptor {
    sd: Box<SecurityDescriptor>,
    _dacl: OwnedLocalAlloc,
}

impl ProtectedSecurityDescriptor {
    fn current_user_only() -> Result<Self, IpcError> {
        let user_buf = current_process_token_info(TOKEN_INFORMATION_CLASS_USER)?;
        let user_sid = unsafe { (&*(user_buf.as_ptr().cast::<TokenUser>())).user.sid };
        if user_sid.is_null() {
            return Err(IpcError::Io(io::Error::other("TokenUser SID was null")));
        }
        let ea = [ExplicitAccessW {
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
        let mut dacl: *mut c_void = ptr::null_mut();
        let rc = unsafe { SetEntriesInAclW(1, ea.as_ptr(), ptr::null_mut(), &mut dacl) };
        let dacl_guard = OwnedLocalAlloc(dacl);
        if rc != 0 || dacl.is_null() {
            return Err(IpcError::Io(io::Error::from_raw_os_error(rc as i32)));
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
        if unsafe { InitializeSecurityDescriptor(sd_ptr, SECURITY_DESCRIPTOR_REVISION) } == 0
            || unsafe { SetSecurityDescriptorDacl(sd_ptr, 1, dacl, 0) } == 0
            || unsafe { SetSecurityDescriptorControl(sd_ptr, SE_DACL_PROTECTED, SE_DACL_PROTECTED) }
                == 0
        {
            return Err(IpcError::Io(io::Error::last_os_error()));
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

fn to_wide_null(s: &str) -> Result<Vec<u16>, IpcError> {
    if s.contains('\0') {
        return Err(IpcError::UnsafeSocketPath(
            "NUL byte in Windows IPC string".into(),
        ));
    }
    let mut v: Vec<u16> = std::ffi::OsStr::new(s).encode_wide().collect();
    v.push(0);
    Ok(v)
}

fn path_to_wide_null(p: &Path) -> Result<Vec<u16>, IpcError> {
    let mut v: Vec<u16> = p.as_os_str().encode_wide().collect();
    if v.contains(&0) {
        return Err(IpcError::UnsafeSocketPath(
            "NUL byte in Windows IPC path".into(),
        ));
    }
    v.push(0);
    Ok(v)
}

fn token_info_from_handle(tok: Handle, info_class: Dword) -> Result<Vec<usize>, IpcError> {
    let mut needed: Dword = 0;
    let _ = unsafe { GetTokenInformation(tok, info_class, ptr::null_mut(), 0, &mut needed) };
    if needed == 0 {
        return Err(IpcError::Io(io::Error::last_os_error()));
    }
    let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
    let mut buf = vec![0usize; words];
    let mut actual: Dword = 0;
    if unsafe {
        GetTokenInformation(
            tok,
            info_class,
            buf.as_mut_ptr().cast(),
            (words * std::mem::size_of::<usize>()) as Dword,
            &mut actual,
        )
    } == 0
    {
        return Err(IpcError::Io(io::Error::last_os_error()));
    }
    Ok(buf)
}

fn current_process_token_info(info_class: Dword) -> Result<Vec<usize>, IpcError> {
    let mut raw_tok: Handle = ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_tok) } == 0 {
        return Err(IpcError::Io(io::Error::last_os_error()));
    }
    let tok = OwnedHandle::new(raw_tok)?;
    token_info_from_handle(tok.raw(), info_class)
}

fn create_pipe_instance(pipe_w: &[u16], first_instance: bool) -> Result<OwnedHandle, IpcError> {
    let mut sd = ProtectedSecurityDescriptor::current_user_only()?;
    let sa = sd.as_security_attributes();
    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first_instance {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let raw = unsafe {
        CreateNamedPipeW(
            pipe_w.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_MAX_INSTANCES,
            PIPE_BUFFER_BYTES,
            PIPE_BUFFER_BYTES,
            PIPE_DEFAULT_TIMEOUT_MS,
            &sa,
        )
    };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        let err = unsafe { GetLastError() };
        if first_instance && err == ERROR_ACCESS_DENIED {
            return Err(IpcError::AlreadyRunning);
        }
        return Err(IpcError::Io(io::Error::from_raw_os_error(err as i32)));
    }
    Ok(OwnedHandle::new(raw)?)
}

/// Bound private Windows Named Pipe server enforcing `FILE_FLAG_FIRST_PIPE_INSTANCE`,
/// `PIPE_REJECT_REMOTE_CLIENTS`, and atomic `SE_DACL_PROTECTED` current-user-only DACL.
pub struct BoundPrivateNamedPipe {
    pipe_name: String,
    pipe_w: Vec<u16>,
    pending: Option<OwnedHandle>,
}

impl BoundPrivateNamedPipe {
    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// Accept the next local client connection and immediately arm the next listening instance.
    pub fn accept(&mut self) -> Result<WindowsNamedPipeStream, IpcError> {
        loop {
            let listening = match self.pending.take() {
                Some(h) => h,
                None => match create_pipe_instance(&self.pipe_w, false) {
                    Ok(h) => h,
                    Err(IpcError::Io(ref e))
                        if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) =>
                    {
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    Err(e) => return Err(e),
                },
            };

            let event = OwnedHandle::new(unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) })?;
            let mut ov = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event: event.raw(),
            };

            let ok = unsafe { ConnectNamedPipe(listening.raw(), &mut ov) };
            let mut client_disconnected_early = false;
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err == ERROR_IO_PENDING {
                    let mut transferred: Dword = 0;
                    if unsafe { GetOverlappedResult(listening.raw(), &mut ov, &mut transferred, 1) }
                        == 0
                    {
                        let res_err = unsafe { GetLastError() };
                        if res_err == ERROR_NO_DATA || res_err == ERROR_BROKEN_PIPE {
                            client_disconnected_early = true;
                        } else {
                            return Err(IpcError::Io(io::Error::from_raw_os_error(res_err as i32)));
                        }
                    }
                } else if err == ERROR_NO_DATA || err == ERROR_BROKEN_PIPE {
                    client_disconnected_early = true;
                } else if err != ERROR_PIPE_CONNECTED {
                    return Err(IpcError::Io(io::Error::from_raw_os_error(err as i32)));
                }
            }

            if client_disconnected_early {
                unsafe {
                    let _ = DisconnectNamedPipe(listening.raw());
                }
                drop(listening);
                continue;
            }

            // Arm the next listening instance immediately so concurrent clients do not race.
            self.pending = create_pipe_instance(&self.pipe_w, false).ok();

            return Ok(WindowsNamedPipeStream {
                handle: listening,
                is_server_end: true,
                read_timeout: Some(Duration::from_secs(5)),
                write_timeout: Some(Duration::from_secs(5)),
                read_deadline: None,
                write_deadline: None,
            });
        }
    }
}

/// Bind the first exclusive instance of a private Windows Named Pipe.
pub fn bind_private_named_pipe(pipe_name: &str) -> Result<BoundPrivateNamedPipe, IpcError> {
    validate_windows_pipe_name(pipe_name)?;
    let pipe_w = to_wide_null(pipe_name)?;
    let first = create_pipe_instance(&pipe_w, true)?;
    Ok(BoundPrivateNamedPipe {
        pipe_name: pipe_name.to_string(),
        pipe_w,
        pending: Some(first),
    })
}

/// Atomically create or verify a dedicated Windows runtime directory with `SE_DACL_PROTECTED`
/// current-user-only DACL (rejecting junctions/symlinks/reparse points and loose inherited ACLs).
pub fn ensure_private_runtime_dir(dir: &Path) -> Result<(), IpcError> {
    let dir_w = path_to_wide_null(dir)?;
    let mut sd = ProtectedSecurityDescriptor::current_user_only()?;
    let sa = sd.as_security_attributes();
    let created = unsafe { CreateDirectoryW(dir_w.as_ptr(), &sa) };
    if created == 0 {
        let err = unsafe { GetLastError() };
        if err != ERROR_ALREADY_EXISTS {
            return Err(IpcError::Io(io::Error::from_raw_os_error(err as i32)));
        }
    }
    let raw = unsafe {
        CreateFileW(
            dir_w.as_ptr(),
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    let handle = OwnedHandle::new(raw)?;
    let mut info = ByHandleFileInformation {
        dw_file_attributes: 0,
        ft_creation_time: [0; 2],
        ft_last_access_time: [0; 2],
        ft_last_write_time: [0; 2],
        dw_volume_serial_number: 0,
        n_file_size_high: 0,
        n_file_size_low: 0,
        n_number_of_links: 0,
        n_file_index_high: 0,
        n_file_index_low: 0,
    };
    if unsafe { GetFileInformationByHandle(handle.raw(), &mut info) } == 0 {
        return Err(IpcError::Io(io::Error::last_os_error()));
    }
    if (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) == 0
    {
        return Err(IpcError::UnsafeSocketPath(
            "runtime directory is not a real non-reparse directory".into(),
        ));
    }
    verify_object_owner_and_dacl(handle.raw(), SE_FILE_OBJECT, "runtime directory")?;
    Ok(())
}

/// Write a bearer token atomically into a `SE_DACL_PROTECTED` current-user-only Windows file,
/// rejecting symlinks/junctions/reparse points on both the file and its immediate parent.
pub fn write_private_token_file(path: &Path, token: &str) -> Result<(), IpcError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let pmeta = fs::symlink_metadata(parent)?;
        if pmeta.file_type().is_symlink()
            || (pmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || !pmeta.file_type().is_dir()
        {
            return Err(IpcError::UnsafeSocketPath(
                "token file parent is a reparse point or not a directory".into(),
            ));
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            return Err(IpcError::UnsafeSocketPath(
                "token file path is a symlink or reparse point".into(),
            ));
        }
        fs::remove_file(path)?;
    }
    let path_w = path_to_wide_null(path)?;
    let mut sd = ProtectedSecurityDescriptor::current_user_only()?;
    let sa = sd.as_security_attributes();
    let raw = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            GENERIC_WRITE,
            0,
            &sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(IpcError::Io(io::Error::last_os_error()));
    }
    // SAFETY: `raw` is a freshly created, exclusively owned Win32 file handle.
    let mut f = unsafe { File::from_raw_handle(raw) };
    f.write_all(token.as_bytes())?;
    f.flush()?;
    f.sync_all()?;
    Ok(())
}

/// Connected Windows Named Pipe stream with overlapped timeout/deadline enforcement and kernel
/// peer identity checks.
pub struct WindowsNamedPipeStream {
    handle: OwnedHandle,
    is_server_end: bool,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    read_deadline: Option<Instant>,
    write_deadline: Option<Instant>,
}

impl Drop for WindowsNamedPipeStream {
    fn drop(&mut self) {
        if self.is_server_end {
            // Never call `FlushFileBuffers` here: on a Windows named pipe server handle it blocks
            // indefinitely if a malicious or stalled client stops reading!
            unsafe {
                let _ = DisconnectNamedPipe(self.handle.raw());
            }
        }
    }
}

impl WindowsNamedPipeStream {
    /// Connect to a local private Windows Named Pipe with `SECURITY_IDENTIFICATION` (blocking
    /// server impersonation) and verify the pipe server's owner SID, `SE_DACL_PROTECTED`,
    /// non-null DACL, and exact `TokenUser`-only ACEs BEFORE sending any bearer token bytes!
    pub fn connect(pipe_name: &str, timeout: Duration) -> Result<Self, IpcError> {
        validate_windows_pipe_name(pipe_name)?;
        let pipe_w = to_wide_null(pipe_name)?;
        let deadline = Instant::now() + timeout;

        let handle = loop {
            let raw = unsafe {
                CreateFileW(
                    pipe_w.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
                    0,
                    ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    ptr::null_mut(),
                )
            };
            if !raw.is_null() && raw != INVALID_HANDLE_VALUE {
                break OwnedHandle::new(raw)?;
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_PIPE_BUSY {
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    return Err(IpcError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out waiting for busy named pipe",
                    )));
                };
                let wait_ms = rem.as_millis().clamp(1, 200) as Dword;
                unsafe {
                    let _ = WaitNamedPipeW(pipe_w.as_ptr(), wait_ms);
                }
                continue;
            }
            return Err(IpcError::Io(io::Error::from_raw_os_error(err as i32)));
        };

        verify_object_owner_and_dacl(handle.raw(), SE_KERNEL_OBJECT, "named pipe server")?;

        Ok(Self {
            handle,
            is_server_end: false,
            read_timeout: Some(timeout),
            write_timeout: Some(timeout),
            read_deadline: None,
            write_deadline: None,
        })
    }

    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) {
        self.read_timeout = timeout;
    }

    pub fn set_write_timeout(&mut self, timeout: Option<Duration>) {
        self.write_timeout = timeout;
    }

    pub fn set_read_deadline(&mut self, deadline: Option<Instant>) {
        self.read_deadline = deadline;
    }

    pub fn set_write_deadline(&mut self, deadline: Option<Instant>) {
        self.write_deadline = deadline;
    }

    fn effective_timeout(
        timeout: Option<Duration>,
        deadline: Option<Instant>,
    ) -> io::Result<Option<Duration>> {
        if let Some(dl) = deadline {
            let Some(rem) = dl.checked_duration_since(Instant::now()) else {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "named pipe absolute I/O deadline exceeded",
                ));
            };
            Ok(Some(match timeout {
                Some(t) => t.min(rem),
                None => rem,
            }))
        } else {
            Ok(timeout)
        }
    }

    /// Server-side kernel peer verification AFTER reading the first request frame:
    /// uses `ImpersonateNamedPipeClient` + `OpenThreadToken` + fail-abort `RevertToSelf` to
    /// verify the connected client's exact `TokenUser` SID matches our process `TokenUser` SID
    /// and is NOT an AppContainer token (zero PID-reuse race), returning the client PID for audit.
    pub fn verify_connected_client_identity(&self) -> Result<u32, IpcError> {
        let my_user_buf = current_process_token_info(TOKEN_INFORMATION_CLASS_USER)?;
        let my_user_sid = unsafe { (&*(my_user_buf.as_ptr().cast::<TokenUser>())).user.sid };
        if my_user_sid.is_null() {
            return Err(IpcError::Io(io::Error::other("TokenUser SID was null")));
        }

        struct RevertGuard;
        impl Drop for RevertGuard {
            fn drop(&mut self) {
                // Microsoft security best practice: if RevertToSelf fails, never continue executing
                // thread code while impersonating an untrusted client token.
                if unsafe { RevertToSelf() } == 0 {
                    std::process::abort();
                }
            }
        }

        if unsafe { ImpersonateNamedPipeClient(self.handle.raw()) } == 0 {
            return Err(IpcError::Io(io::Error::last_os_error()));
        }
        let _revert = RevertGuard;

        let mut raw_client_tok: Handle = ptr::null_mut();
        if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut raw_client_tok) } == 0
        {
            return Err(IpcError::Io(io::Error::last_os_error()));
        }
        let client_tok = OwnedHandle::new(raw_client_tok)?;
        let client_user_buf =
            token_info_from_handle(client_tok.raw(), TOKEN_INFORMATION_CLASS_USER)?;
        let client_user_sid =
            unsafe { (&*(client_user_buf.as_ptr().cast::<TokenUser>())).user.sid };
        if client_user_sid.is_null() || unsafe { EqualSid(client_user_sid, my_user_sid) } == 0 {
            return Err(IpcError::PeerUidMismatch {
                peer: 0,
                expected: 1,
            });
        }
        let mut is_app_container: Dword = 1;
        let mut ret_len: Dword = 0;
        if unsafe {
            GetTokenInformation(
                client_tok.raw(),
                TOKEN_INFORMATION_CLASS_IS_APP_CONTAINER,
                (&mut is_app_container as *mut Dword).cast(),
                std::mem::size_of::<Dword>() as Dword,
                &mut ret_len,
            )
        } == 0
            || is_app_container != 0
        {
            return Err(IpcError::PeerUidMismatch {
                peer: 0,
                expected: 1,
            });
        }
        drop(_revert);

        let mut client_pid: Dword = 0;
        if unsafe { GetNamedPipeClientProcessId(self.handle.raw(), &mut client_pid) } == 0 {
            return Err(IpcError::Io(io::Error::last_os_error()));
        }
        Ok(client_pid)
    }

    fn wait_overlapped(
        &self,
        ov: &mut Overlapped,
        timeout: Option<Duration>,
        is_read: bool,
    ) -> io::Result<usize> {
        let wait_ms = timeout
            .map(|d| d.as_millis().min(Dword::MAX as u128).max(1) as Dword)
            .unwrap_or(Dword::MAX);
        let rc = unsafe { WaitForSingleObject(ov.h_event, wait_ms) };
        if rc == WAIT_TIMEOUT {
            // Cancel pending IRP and MANDATORILY wait for `GetOverlappedResult(..., TRUE)` before
            // returning so the kernel never accesses our stack `OVERLAPPED` or buffer after return!
            unsafe {
                let _ = CancelIoEx(self.handle.raw(), ov);
            }
            let mut transferred: Dword = 0;
            if unsafe { GetOverlappedResult(self.handle.raw(), ov, &mut transferred, 1) } != 0 {
                return Ok(transferred as usize);
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_OPERATION_ABORTED {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "named pipe I/O timed out",
                ));
            }
            if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA {
                return if is_read {
                    Ok(0)
                } else {
                    Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe broken"))
                };
            }
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        if rc != WAIT_OBJECT_0 {
            return Err(io::Error::last_os_error());
        }
        let mut transferred: Dword = 0;
        if unsafe { GetOverlappedResult(self.handle.raw(), ov, &mut transferred, 1) } == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA {
                return if is_read {
                    Ok(0)
                } else {
                    Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe broken"))
                };
            }
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        Ok(transferred as usize)
    }
}

fn verify_object_owner_and_dacl(
    handle: Handle,
    object_type: Dword,
    label: &str,
) -> Result<(), IpcError> {
    let user_buf = current_process_token_info(TOKEN_INFORMATION_CLASS_USER)?;
    let user_sid = unsafe { (&*(user_buf.as_ptr().cast::<TokenUser>())).user.sid };
    let owner_buf = current_process_token_info(TOKEN_INFORMATION_CLASS_OWNER)?;
    let token_owner_sid = unsafe { (&*(owner_buf.as_ptr().cast::<TokenOwner>())).owner };

    let mut obj_owner_sid: *mut c_void = ptr::null_mut();
    let mut dacl: *mut c_void = ptr::null_mut();
    let mut sd_out: *mut c_void = ptr::null_mut();
    let rc = unsafe {
        GetSecurityInfo(
            handle,
            object_type,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut obj_owner_sid,
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut sd_out,
        )
    };
    let _sd_guard = OwnedLocalAlloc(sd_out);
    if rc != 0 || obj_owner_sid.is_null() || sd_out.is_null() {
        return Err(IpcError::UnsafeSocketPath(format!(
            "GetSecurityInfo({label}) failed (err={rc})"
        )));
    }
    let owner_ok = unsafe {
        EqualSid(obj_owner_sid, token_owner_sid) != 0 || EqualSid(obj_owner_sid, user_sid) != 0
    };
    if !owner_ok {
        return Err(IpcError::PeerUidMismatch {
            peer: 0,
            expected: 1,
        });
    }
    let mut control: u16 = 0;
    let mut revision: Dword = 0;
    if unsafe { GetSecurityDescriptorControl(sd_out, &mut control, &mut revision) } == 0
        || (control & SE_DACL_PROTECTED) == 0
    {
        return Err(IpcError::UnsafeSocketPath(format!(
            "{label} does not enforce SE_DACL_PROTECTED"
        )));
    }
    // Reject NULL DACLs (which grant Everyone full access even with SE_DACL_PROTECTED)!
    if dacl.is_null() {
        return Err(IpcError::UnsafeSocketPath(format!(
            "{label} has a NULL DACL"
        )));
    }
    let mut entry_count: Dword = 0;
    let mut entries_ptr: *mut ExplicitAccessW = ptr::null_mut();
    let acl_rc = unsafe { GetExplicitEntriesFromAclW(dacl, &mut entry_count, &mut entries_ptr) };
    let _entries_guard = OwnedLocalAlloc(entries_ptr.cast());
    if acl_rc != 0 || entry_count == 0 || entries_ptr.is_null() {
        return Err(IpcError::UnsafeSocketPath(format!(
            "{label} DACL inspection failed (err={acl_rc}, count={entry_count})"
        )));
    }
    let entries = unsafe { std::slice::from_raw_parts(entries_ptr, entry_count as usize) };
    for entry in entries {
        let trustee_sid = entry.trustee.ptstr_name.cast::<c_void>();
        if entry.grf_access_mode != GRANT_ACCESS
            || entry.trustee.trustee_form != TRUSTEE_IS_SID
            || trustee_sid.is_null()
            || unsafe { EqualSid(trustee_sid, user_sid) } == 0
        {
            return Err(IpcError::UnsafeSocketPath(format!(
                "{label} DACL contains non-owner or unexpected ACE"
            )));
        }
    }
    Ok(())
}

impl Read for WindowsNamedPipeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let eff_timeout = Self::effective_timeout(self.read_timeout, self.read_deadline)?;
        let to_read = buf.len().min(Dword::MAX as usize) as Dword;
        let event = OwnedHandle::new(unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) })?;
        let mut ov = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event: event.raw(),
        };
        let mut nread: Dword = 0;
        let ok = unsafe {
            ReadFile(
                self.handle.raw(),
                buf.as_mut_ptr().cast(),
                to_read,
                &mut nread,
                &mut ov,
            )
        };
        if ok != 0 {
            return Ok(nread as usize);
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_IO_PENDING {
            return self.wait_overlapped(&mut ov, eff_timeout, true);
        }
        if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA {
            return Ok(0);
        }
        Err(io::Error::from_raw_os_error(err as i32))
    }
}

impl Write for WindowsNamedPipeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let eff_timeout = Self::effective_timeout(self.write_timeout, self.write_deadline)?;
        let to_write = buf.len().min(Dword::MAX as usize) as Dword;
        let event = OwnedHandle::new(unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) })?;
        let mut ov = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event: event.raw(),
        };
        let mut written: Dword = 0;
        let ok = unsafe {
            WriteFile(
                self.handle.raw(),
                buf.as_ptr().cast(),
                to_write,
                &mut written,
                &mut ov,
            )
        };
        if ok != 0 {
            return Ok(written as usize);
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_IO_PENDING {
            return self.wait_overlapped(&mut ov, eff_timeout, false);
        }
        if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe broken"));
        }
        Err(io::Error::from_raw_os_error(err as i32))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
