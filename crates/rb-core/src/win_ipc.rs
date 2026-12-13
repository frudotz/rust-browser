//! Hardened, pure-Win32 authenticated Named Pipe IPC (`rb-core::win_ipc`).
//!
//! Security guarantees & trust boundary:
//! - Same-user trust boundary: matches Unix `0600` UDS (`uid == geteuid()`). Any non-AppContainer
//!   process running as the exact same Windows `TokenUser` SID shares the OS user boundary; remote
//!   SMB clients, other local users, shared `BUILTIN\Administrators` ownership, and AppContainer
//!   sandboxes are unconditionally blocked.
//! 1. Strict local namespace allowlist (`\\.\pipe\rust-browser-<suffix>`), rejecting remote pipes,
//!    leading/trailing dots, traversal, and control bytes.
//! 2. `FILE_FLAG_FIRST_PIPE_INSTANCE` on initial server bind (blocks pipe-squatting / MitM) and
//!    continuous >= 1 server handle ownership across early disconnects and accept cycles (or
//!    permanent listener invalidation on unrecoverable OS failure).
//! 3. `PIPE_REJECT_REMOTE_CLIENTS` on every instance (kernel blocks all SMB/remote network clients).
//! 4. Atomic `SE_DACL_PROTECTED` `SECURITY_DESCRIPTOR` with explicit `Owner = TokenUser` and a
//!    single `NO_INHERITANCE` `GRANT_ACCESS` ACE granting `FILE_ALL_ACCESS` solely to `TokenUser`
//!    (zero inherited ACEs, zero shared `BUILTIN\Administrators` owner fallback).
//! 5. Atomic handle-relative directory traversal (`NtCreateFile` with `OBJ_DONT_REPARSE` from the
//!    volume root through every ancestor to the leaf `BoundPrivateRuntimeDir`, pinned without
//!    `FILE_SHARE_DELETE`), exclusive `daemon.lock` lease preventing multi-daemon token overwrite
//!    across distinct pipe names, and `NtCreateFile` directory-relative token creation verified
//!    before writing secret bytes.
//! 6. Client opens with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` (preventing server
//!    impersonation) and verifies server owner `TokenUser` SID, `SE_DACL_PROTECTED`, non-null
//!    single-ACE DACL, `NO_INHERITANCE`, and exact `FILE_ALL_ACCESS` mask BEFORE sending bytes.
//! 7. Server verifies connected client's exact kernel `TokenUser` SID via `ImpersonateNamedPipeClient`
//!    + `OpenThreadToken` + fail-abort `RevertToSelf` (handle-bound, no PID lookup) AND verifies
//!    `TokenIsAppContainer == 0` on the live client's `TokenPrimary` process token
//!    (`GetNamedPipeClientProcessId` + `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` +
//!    `OpenProcessToken` + `TokenUser` SID match, avoiding Microsoft's `SecurityIdentification`
//!    impersonation caveat while the client awaits the RPC reply).
//! 8. Overlapped bounded I/O (`ReadFile`/`WriteFile` with NULL count parameter + `GetOverlappedResult`)
//!    with centralized `CancelIoEx` + mandatory completion drain on EVERY failure/timeout path
//!    (aborting if completion cannot be established so stack `OVERLAPPED`/buffers never dangle).

use crate::ipc::{IpcError, validate_windows_pipe_name};
use crate::profile::win_dir::ByHandleFileInformation;
use std::ffi::c_void;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr;
use std::time::{Duration, Instant};

type Handle = *mut c_void;
type Bool = i32;
type Dword = u32;
type NtStatus = i32;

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
// 16 active workers (`MAX_CONCURRENT_CONNECTIONS`) + 1 in-flight accept + 1 armed listener.
const PIPE_MAX_INSTANCES: Dword = 18;

// Exact non-generic Win32 `FILE_ALL_ACCESS` mask preserved verbatim across NTFS and NPFS ACEs.
const FILE_ALL_ACCESS: Dword = 0x001F_01FF;
const GENERIC_READ: Dword = 0x8000_0000;
const GENERIC_WRITE: Dword = 0x4000_0000;
const DELETE: Dword = 0x0001_0000;
const READ_CONTROL: Dword = 0x0002_0000;
const SYNCHRONIZE: Dword = 0x0010_0000;
const FILE_LIST_DIRECTORY: Dword = 0x0000_0001;
const FILE_WRITE_DATA: Dword = 0x0000_0002;
const FILE_READ_ATTRIBUTES: Dword = 0x0000_0080;
const FILE_SHARE_READ: Dword = 0x0000_0001;
const FILE_SHARE_WRITE: Dword = 0x0000_0002;
const FILE_SHARE_DELETE: Dword = 0x0000_0004;
const OPEN_EXISTING: Dword = 3;
const FILE_ATTRIBUTE_NORMAL: Dword = 0x0000_0080;
const FILE_ATTRIBUTE_DIRECTORY: Dword = 0x0000_0010;
const FILE_ATTRIBUTE_REPARSE_POINT: Dword = 0x0000_0400;
const SECURITY_SQOS_PRESENT: Dword = 0x0010_0000;
const SECURITY_IDENTIFICATION: Dword = 0x0001_0000;
const FILE_DISPOSITION_INFO: Dword = 4;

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

const PROCESS_QUERY_LIMITED_INFORMATION: Dword = 0x1000;
const TOKEN_QUERY: Dword = 0x0008;
const TOKEN_INFORMATION_CLASS_USER: Dword = 1;
const TOKEN_INFORMATION_CLASS_TYPE: Dword = 8;
const TOKEN_INFORMATION_CLASS_IMPERSONATION_LEVEL: Dword = 9;
const TOKEN_INFORMATION_CLASS_IS_APP_CONTAINER: Dword = 29;
const TOKEN_TYPE_PRIMARY: Dword = 1;
const TOKEN_TYPE_IMPERSONATION: Dword = 2;
const SECURITY_IMPERSONATION_LEVEL_IMPERSONATION: Dword = 2;

const OBJ_CASE_INSENSITIVE: Dword = 0x0000_0040;
const OBJ_DONT_REPARSE: Dword = 0x0000_1000;
const FILE_OPEN: Dword = 1;
const FILE_CREATE: Dword = 2;
const FILE_OPEN_IF: Dword = 3;
const FILE_CREATED_INFORMATION: usize = 2;
const FILE_DIRECTORY_FILE: Dword = 0x0000_0001;
const FILE_SYNCHRONOUS_IO_NONALERT: Dword = 0x0000_0020;
const FILE_NON_DIRECTORY_FILE: Dword = 0x0000_0040;
const FILE_DELETE_ON_CLOSE: Dword = 0x0000_1000;
const FILE_OPEN_REPARSE_POINT: Dword = 0x0020_0000;

const FILE_FS_DEVICE_INFORMATION: Dword = 4;
const FILE_DEVICE_DISK: Dword = 0x0000_0007;
const FILE_DEVICE_DISK_FILE_SYSTEM: Dword = 0x0000_0008;
const FILE_REMOTE_DEVICE: Dword = 0x0000_0010;

const STATUS_OBJECT_NAME_NOT_FOUND: NtStatus = 0xC000_0034u32 as NtStatus;
const STATUS_SHARING_VIOLATION: NtStatus = 0xC000_0043u32 as NtStatus;
const STATUS_DELETE_PENDING: NtStatus = 0xC000_0056u32 as NtStatus;
const STATUS_REPARSE_POINT_ENCOUNTERED: NtStatus = 0xC000_050Bu32 as NtStatus;

const ERROR_ACCESS_DENIED: Dword = 5;
const ERROR_HANDLE_EOF: Dword = 38;
const ERROR_BROKEN_PIPE: Dword = 109;
const ERROR_PIPE_BUSY: Dword = 231;
const ERROR_NO_DATA: Dword = 232;
const ERROR_PIPE_CONNECTED: Dword = 535;
const ERROR_OPERATION_ABORTED: Dword = 995;
const ERROR_IO_INCOMPLETE: Dword = 996;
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
struct FileDispositionInfo {
    delete_file: u8,
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: Dword,
    root_directory: Handle,
    object_name: *mut UnicodeString,
    attributes: Dword,
    security_descriptor: *mut c_void,
    security_quality_of_service: *mut c_void,
}

#[repr(C)]
struct IoStatusBlock {
    status_or_ptr: usize,
    information: usize,
}

#[repr(C)]
struct FileFsDeviceInformation {
    device_type: Dword,
    characteristics: Dword,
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
    fn SetSecurityDescriptorOwner(
        p_security_descriptor: *mut c_void,
        p_owner: *mut c_void,
        b_owner_defaulted: Bool,
    ) -> Bool;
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

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtCreateFile(
        file_handle: *mut Handle,
        desired_access: Dword,
        object_attributes: *mut ObjectAttributes,
        io_status_block: *mut IoStatusBlock,
        allocation_size: *mut i64,
        file_attributes: Dword,
        share_access: Dword,
        create_disposition: Dword,
        create_options: Dword,
        ea_buffer: *mut c_void,
        ea_length: Dword,
    ) -> NtStatus;
    fn NtQueryVolumeInformationFile(
        file_handle: Handle,
        io_status_block: *mut IoStatusBlock,
        fs_information: *mut c_void,
        length: Dword,
        fs_information_class: Dword,
    ) -> NtStatus;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLastError() -> Dword;
    fn GetCurrentProcess() -> Handle;
    fn GetCurrentThread() -> Handle;
    fn OpenProcess(
        dw_desired_access: Dword,
        b_inherit_handle: Bool,
        dw_process_id: Dword,
    ) -> Handle;
    fn CloseHandle(h_object: Handle) -> Bool;
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    fn GetFileInformationByHandle(
        h_file: Handle,
        lp_file_information: *mut ByHandleFileInformation,
    ) -> Bool;
    fn SetFileInformationByHandle(
        h_file: Handle,
        file_information_class: Dword,
        lp_file_information: *const c_void,
        dw_buffer_size: Dword,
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
        lp_security_attributes: *const c_void,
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
// SAFETY: Win32 kernel pipe, file, directory, token, and event handles are safe to transfer across threads.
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

    fn into_raw(self) -> Handle {
        let h = self.0;
        std::mem::forget(self);
        h
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// Atomic `SE_DACL_PROTECTED` security descriptor with explicit `Owner = TokenUser` and a single
/// `NO_INHERITANCE` `GRANT_ACCESS` ACE granting `FILE_ALL_ACCESS` solely to `TokenUser`.
struct ProtectedSecurityDescriptor {
    sd: Box<SecurityDescriptor>,
    _dacl: OwnedLocalAlloc,
    // Kept alive because `sd.owner` points directly into `TokenUser.user.sid` inside this buffer.
    _user_buf: Vec<usize>,
}

impl ProtectedSecurityDescriptor {
    fn current_user_only() -> Result<Self, IpcError> {
        let user_buf = current_process_token_info(TOKEN_INFORMATION_CLASS_USER)?;
        let user_sid = unsafe { (&*(user_buf.as_ptr().cast::<TokenUser>())).user.sid };
        if user_sid.is_null() {
            return Err(IpcError::Io(io::Error::other("TokenUser SID was null")));
        }
        let ea = [ExplicitAccessW {
            grf_access_permissions: FILE_ALL_ACCESS,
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
            || unsafe { SetSecurityDescriptorOwner(sd_ptr, user_sid, 0) } == 0
            || unsafe { SetSecurityDescriptorDacl(sd_ptr, 1, dacl, 0) } == 0
            || unsafe { SetSecurityDescriptorControl(sd_ptr, SE_DACL_PROTECTED, SE_DACL_PROTECTED) }
                == 0
        {
            return Err(IpcError::Io(io::Error::last_os_error()));
        }
        Ok(Self {
            sd,
            _dacl: dacl_guard,
            _user_buf: user_buf,
        })
    }

    fn as_sd_ptr(&mut self) -> *mut c_void {
        (&mut *self.sd as *mut SecurityDescriptor).cast()
    }

    fn as_security_attributes(&mut self) -> SecurityAttributes {
        SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as Dword,
            lp_security_descriptor: self.as_sd_ptr(),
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

fn validate_single_child_wide(name: &std::ffi::OsStr) -> Result<Vec<u16>, IpcError> {
    let mut wide: Vec<u16> = name.encode_wide().collect();
    if wide.is_empty() || wide.len() > 255 || wide.contains(&0) {
        return Err(IpcError::UnsafeSocketPath(
            "invalid path component in Windows runtime directory".into(),
        ));
    }
    if wide
        .iter()
        .any(|&c| c == b'\\' as u16 || c == b'/' as u16 || c == b':' as u16)
        || wide == [b'.' as u16]
        || wide == [b'.' as u16, b'.' as u16]
    {
        return Err(IpcError::UnsafeSocketPath(
            "invalid path separator or traversal component in Windows runtime directory".into(),
        ));
    }
    wide.push(0);
    Ok(wide)
}

fn validate_single_child_filename(name: &str) -> Result<Vec<u16>, IpcError> {
    if name.len() > 128 {
        return Err(IpcError::UnsafeSocketPath(
            "invalid relative filename in Windows runtime directory".into(),
        ));
    }
    validate_single_child_wide(std::ffi::OsStr::new(name))
}

#[allow(clippy::too_many_arguments)]
fn nt_create_entry_relative_wide(
    root_dir: Handle,
    child_wide_null: &mut [u16],
    desired_access: Dword,
    file_attributes: Dword,
    share_access: Dword,
    create_disposition: Dword,
    create_options: Dword,
    sd_ptr: *mut c_void,
) -> Result<OwnedHandle, NtStatus> {
    nt_create_entry_relative_wide_with_information(
        root_dir,
        child_wide_null,
        desired_access,
        file_attributes,
        share_access,
        create_disposition,
        create_options,
        sd_ptr,
    )
    .map(|(handle, _)| handle)
}

fn nt_create_entry_relative_wide_with_information(
    root_dir: Handle,
    child_wide_null: &mut [u16],
    desired_access: Dword,
    file_attributes: Dword,
    share_access: Dword,
    create_disposition: Dword,
    create_options: Dword,
    sd_ptr: *mut c_void,
) -> Result<(OwnedHandle, usize), NtStatus> {
    let byte_len = (child_wide_null.len() - 1) * std::mem::size_of::<u16>();
    let max_byte_len = child_wide_null.len() * std::mem::size_of::<u16>();
    let mut ustr = UnicodeString {
        length: byte_len as u16,
        maximum_length: max_byte_len as u16,
        buffer: child_wide_null.as_mut_ptr(),
    };
    let mut oa = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as Dword,
        root_directory: root_dir,
        object_name: &mut ustr,
        // Enforce kernel-level `OBJ_DONT_REPARSE` on every handle-relative lookup/creation!
        attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        security_descriptor: sd_ptr,
        security_quality_of_service: ptr::null_mut(),
    };
    let mut iosb = IoStatusBlock {
        status_or_ptr: 0,
        information: 0,
    };
    let mut raw: Handle = ptr::null_mut();
    let status = unsafe {
        NtCreateFile(
            &mut raw,
            desired_access,
            &mut oa,
            &mut iosb,
            ptr::null_mut(),
            file_attributes,
            share_access,
            create_disposition,
            create_options,
            ptr::null_mut(),
            0,
        )
    };
    if status < 0 {
        return Err(status);
    }
    OwnedHandle::new(raw)
        .map(|handle| (handle, iosb.information))
        .map_err(|_| -1i32)
}

fn nt_create_file_relative(
    root_dir: Handle,
    child_name: &str,
    desired_access: Dword,
    share_access: Dword,
    create_disposition: Dword,
    create_options: Dword,
    sd_ptr: *mut c_void,
) -> Result<OwnedHandle, NtStatus> {
    let mut wide = validate_single_child_filename(child_name).map_err(|_| -1i32)?;
    nt_create_entry_relative_wide(
        root_dir,
        &mut wide,
        desired_access,
        FILE_ATTRIBUTE_NORMAL,
        share_access,
        create_disposition,
        create_options,
        sd_ptr,
    )
}

fn validate_local_volume_device_info(
    device_type: Dword,
    characteristics: Dword,
) -> Result<(), IpcError> {
    if (characteristics & FILE_REMOTE_DEVICE) != 0 {
        return Err(IpcError::UnsafeSocketPath(
            "Windows runtime directory cannot reside on a remote/network-mapped filesystem".into(),
        ));
    }
    if device_type != FILE_DEVICE_DISK && device_type != FILE_DEVICE_DISK_FILE_SYSTEM {
        return Err(IpcError::UnsafeSocketPath(format!(
            "Windows runtime directory must reside on a local disk volume (device_type=0x{device_type:x})"
        )));
    }
    Ok(())
}

fn verify_local_root_handle(handle: Handle) -> Result<(), IpcError> {
    let mut info = ByHandleFileInformation::default();
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(IpcError::Io(io::Error::last_os_error()));
    }
    if (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) == 0
    {
        return Err(IpcError::UnsafeSocketPath(
            "Windows drive root handle is not a real non-reparse directory".into(),
        ));
    }
    let mut iosb = IoStatusBlock {
        status_or_ptr: 0,
        information: 0,
    };
    let mut dev_info = FileFsDeviceInformation {
        device_type: 0,
        characteristics: 0,
    };
    let status = unsafe {
        NtQueryVolumeInformationFile(
            handle,
            &mut iosb,
            (&mut dev_info as *mut FileFsDeviceInformation).cast(),
            std::mem::size_of::<FileFsDeviceInformation>() as Dword,
            FILE_FS_DEVICE_INFORMATION,
        )
    };
    if status < 0 {
        return Err(IpcError::UnsafeSocketPath(format!(
            "failed to query Windows volume locality (NTSTATUS=0x{:08x})",
            status as u32
        )));
    }
    validate_local_volume_device_info(dev_info.device_type, dev_info.characteristics)
}

/// Atomically traverse from the verified local drive root down to `dir` using strictly
/// handle-relative `NtCreateFile(RootDirectory, OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE)` (zero
/// full-pathname re-resolution) and open/create the leaf directory with `ProtectedSecurityDescriptor`
/// and without `FILE_SHARE_DELETE`.
fn open_or_create_pinned_dir_no_reparse_with_hook(
    dir: &Path,
    on_leaf_ready: impl FnOnce(bool),
) -> Result<(PathBuf, OwnedHandle), IpcError> {
    let abs = std::path::absolute(dir)?;
    let mut drive_letter: Option<char> = None;
    let mut segments: Vec<Vec<u16>> = Vec::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => match p.kind() {
                Prefix::Disk(d) | Prefix::VerbatimDisk(d) => {
                    drive_letter = Some(d as char);
                }
                _ => {
                    return Err(IpcError::UnsafeSocketPath(
                        "Windows runtime directory must reside on a local drive".into(),
                    ));
                }
            },
            Component::RootDir => {}
            Component::Normal(seg) => {
                segments.push(validate_single_child_wide(seg)?);
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(IpcError::UnsafeSocketPath(
                    "parent traversal component in Windows runtime directory path".into(),
                ));
            }
        }
    }
    let Some(drive) = drive_letter else {
        return Err(IpcError::UnsafeSocketPath(
            "Windows runtime directory requires an explicit local drive root".into(),
        ));
    };
    if segments.is_empty() {
        return Err(IpcError::UnsafeSocketPath(
            "Windows runtime directory cannot be a bare drive root".into(),
        ));
    }

    let root_str = format!("{drive}:\\");
    let root_w = to_wide_null(&root_str)?;
    let root_raw = unsafe {
        CreateFileW(
            root_w.as_ptr(),
            FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    let mut cur_dir = OwnedHandle::new(root_raw)?;
    // Verify the opened root handle is a genuine non-reparse directory on a local disk volume
    // (blocks mapped network drives / remote filesystems via MS-FSCC `FILE_REMOTE_DEVICE`).
    verify_local_root_handle(cur_dir.raw())?;

    let last_idx = segments.len() - 1;
    for seg in &mut segments[..last_idx] {
        let next = nt_create_entry_relative_wide(
            cur_dir.raw(),
            seg,
            FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_ATTRIBUTE_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN,
            FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            ptr::null_mut(),
        )
        .map_err(|status| {
            if status == STATUS_REPARSE_POINT_ENCOUNTERED {
                IpcError::UnsafeSocketPath(
                    "reparse point encountered during atomic Windows ancestor traversal".into(),
                )
            } else {
                IpcError::UnsafeSocketPath(format!(
                    "failed to traverse Windows runtime directory ancestor (NTSTATUS=0x{:08x})",
                    status as u32
                ))
            }
        })?;
        let created = create_information == FILE_CREATED_INFORMATION;
        on_leaf_ready(created);
        let mut info = ByHandleFileInformation::default();
        if unsafe { GetFileInformationByHandle(next.raw(), &mut info) } == 0 {
            return Err(IpcError::Io(io::Error::last_os_error()));
        }
        if (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) == 0
        {
            return Err(IpcError::UnsafeSocketPath(
                "ancestor component is a reparse point or not a directory".into(),
            ));
        }
        cur_dir = next;
    }

    // Create or open the leaf runtime directory atomically relative to the verified parent handle
    // with `OBJ_DONT_REPARSE`, `ProtectedSecurityDescriptor`, and WITHOUT `FILE_SHARE_DELETE`!
    let mut sd = ProtectedSecurityDescriptor::current_user_only()?;
    let (pinned_dir, create_information) = nt_create_entry_relative_wide_with_information(
        cur_dir.raw(),
        &mut segments[last_idx],
        FILE_LIST_DIRECTORY | READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_ATTRIBUTE_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        FILE_OPEN_IF,
        FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
        sd.as_sd_ptr(),
    )
    .map_err(|status| {
        if status == STATUS_REPARSE_POINT_ENCOUNTERED {
            IpcError::UnsafeSocketPath(
                "reparse point encountered at Windows runtime directory leaf".into(),
            )
        } else {
            IpcError::UnsafeSocketPath(format!(
                "failed to open or create pinned Windows runtime directory (NTSTATUS=0x{:08x})",
                status as u32
            ))
        }
    })?;
    let mut info = ByHandleFileInformation::default();
    if unsafe { GetFileInformationByHandle(pinned_dir.raw(), &mut info) } == 0 {
        return Err(IpcError::Io(io::Error::last_os_error()));
    }
    if (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) == 0
    {
        return Err(IpcError::UnsafeSocketPath(
            "runtime directory is not a real non-reparse directory".into(),
        ));
    }
    verify_object_owner_and_dacl(
        pinned_dir.raw(),
        SE_FILE_OBJECT,
        FILE_ALL_ACCESS,
        "runtime directory",
    )?;
    Ok((abs, pinned_dir))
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

fn token_dword_info(tok: Handle, info_class: Dword) -> Result<Dword, IpcError> {
    let mut val: Dword = 0;
    let mut ret_len: Dword = 0;
    if unsafe {
        GetTokenInformation(
            tok,
            info_class,
            (&mut val as *mut Dword).cast(),
            std::mem::size_of::<Dword>() as Dword,
            &mut ret_len,
        )
    } == 0
        || ret_len != std::mem::size_of::<Dword>() as Dword
    {
        return Err(IpcError::Io(io::Error::last_os_error()));
    }
    Ok(val)
}

fn current_process_token_info(info_class: Dword) -> Result<Vec<usize>, IpcError> {
    let mut raw_tok: Handle = ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_tok) } == 0 {
        return Err(IpcError::Io(io::Error::last_os_error()));
    }
    let tok = OwnedHandle::new(raw_tok)?;
    token_info_from_handle(tok.raw(), info_class)
}

/// Authoritatively verify that `tok` is NOT an AppContainer token.
///
/// Per Microsoft's `GetTokenInformation(TokenIsAppContainer)` documentation, an impersonation
/// token at `SecurityIdentification` level or below can return 0 even for an AppContainer client.
/// Therefore this helper ONLY accepts `TokenIsAppContainer == 0` when `tok` is either a primary
/// token (`TokenPrimary`) OR an impersonation token with `TokenImpersonationLevel >= SecurityImpersonation`.
fn verify_token_not_app_container(tok: Handle) -> Result<(), IpcError> {
    let token_type = token_dword_info(tok, TOKEN_INFORMATION_CLASS_TYPE)?;
    if token_type == TOKEN_TYPE_IMPERSONATION {
        let imp_level = token_dword_info(tok, TOKEN_INFORMATION_CLASS_IMPERSONATION_LEVEL)?;
        if imp_level < SECURITY_IMPERSONATION_LEVEL_IMPERSONATION {
            return Err(IpcError::PeerUidMismatch {
                peer: 0,
                expected: 1,
            });
        }
    } else if token_type != TOKEN_TYPE_PRIMARY {
        return Err(IpcError::PeerUidMismatch {
            peer: 0,
            expected: 1,
        });
    }
    let is_app_container = token_dword_info(tok, TOKEN_INFORMATION_CLASS_IS_APP_CONTAINER)?;
    if is_app_container != 0 {
        return Err(IpcError::PeerUidMismatch {
            peer: 0,
            expected: 1,
        });
    }
    Ok(())
}

/// Cancel a pending overlapped IRP and deterministically drain its completion before returning.
///
/// Per Microsoft's `CancelIoEx` contract, stack-allocated `OVERLAPPED` and caller buffers MUST
/// remain valid until `GetOverlappedResult(..., TRUE)` establishes completion. If completion
/// somehow still cannot be established (`ERROR_IO_INCOMPLETE`/`ERROR_IO_PENDING`), abort rather
/// than returning into a use-after-return memory-safety violation.
fn cancel_and_drain_overlapped(
    handle: Handle,
    ov: &mut Overlapped,
    is_read: bool,
) -> Result<usize, io::Error> {
    unsafe {
        let _ = CancelIoEx(handle, ov);
    }
    let mut transferred: Dword = 0;
    if unsafe { GetOverlappedResult(handle, ov, &mut transferred, 1) } != 0 {
        return Ok(transferred as usize);
    }
    let err = unsafe { GetLastError() };
    if err == ERROR_IO_INCOMPLETE || err == ERROR_IO_PENDING {
        // Cannot safely establish IRP completion; abort to prevent kernel DMA/write to freed stack!
        std::process::abort();
    }
    if err == ERROR_OPERATION_ABORTED {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "named pipe I/O cancelled after timeout",
        ));
    }
    if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA || err == ERROR_HANDLE_EOF {
        return if is_read {
            Ok(0)
        } else {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe broken"))
        };
    }
    Err(io::Error::from_raw_os_error(err as i32))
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
/// `PIPE_REJECT_REMOTE_CLIENTS`, atomic `SE_DACL_PROTECTED` `TokenUser`-only DACL, and
/// continuous >= 1 server-handle ownership across every return path (or permanent invalidation
/// on unrecoverable OS failure).
pub struct BoundPrivateNamedPipe {
    pipe_name: String,
    pipe_w: Vec<u16>,
    pending: Option<OwnedHandle>,
    invalidated: bool,
}

impl BoundPrivateNamedPipe {
    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// Accept the next local client connection while guaranteeing that `self.pending` ALWAYS
    /// retains a valid server-owned handle on every non-invalidated return path (reusing the
    /// listening instance on early client disconnect, arming the replacement BEFORE handing off
    /// the connected stream, and permanently invalidating the listener on unrecoverable failure).
    pub fn accept(&mut self) -> Result<WindowsNamedPipeStream, IpcError> {
        if self.invalidated {
            return Err(IpcError::UnsafeSocketPath(
                "named pipe listener permanently invalidated after unrecoverable OS error".into(),
            ));
        }
        loop {
            // Allocate the overlapped event BEFORE taking `self.pending` so a `CreateEventW`
            // failure can never drop the server's listening handle!
            let event = OwnedHandle::new(unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) })?;
            let Some(listening) = self.pending.take() else {
                self.invalidated = true;
                return Err(IpcError::UnsafeSocketPath(
                    "named pipe listener lost pending instance and was invalidated".into(),
                ));
            };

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
                        if res_err == ERROR_IO_INCOMPLETE || res_err == ERROR_IO_PENDING {
                            let _ = cancel_and_drain_overlapped(listening.raw(), &mut ov, true);
                            self.pending = Some(listening);
                            return Err(IpcError::Io(io::Error::from_raw_os_error(res_err as i32)));
                        }
                        if res_err == ERROR_NO_DATA || res_err == ERROR_BROKEN_PIPE {
                            client_disconnected_early = true;
                        } else {
                            self.pending = Some(listening);
                            return Err(IpcError::Io(io::Error::from_raw_os_error(res_err as i32)));
                        }
                    }
                } else if err == ERROR_NO_DATA || err == ERROR_BROKEN_PIPE {
                    client_disconnected_early = true;
                } else if err != ERROR_PIPE_CONNECTED {
                    self.pending = Some(listening);
                    return Err(IpcError::Io(io::Error::from_raw_os_error(err as i32)));
                }
            }

            if client_disconnected_early {
                // Reuse the exact same server instance via `DisconnectNamedPipe` so we NEVER close
                // the last server handle or relinquish ownership of the pipe name!
                if unsafe { DisconnectNamedPipe(listening.raw()) } == 0 {
                    let disc_err = io::Error::last_os_error();
                    // Arm replacement BEFORE dropping the failed handle so pipe ownership holds.
                    match create_pipe_instance(&self.pipe_w, false) {
                        Ok(next) => {
                            self.pending = Some(next);
                            drop(listening);
                            return Err(IpcError::Io(disc_err));
                        }
                        Err(repl_err) => {
                            // Unrecoverable: permanently invalidate listener and report both errors!
                            self.invalidated = true;
                            drop(listening);
                            return Err(IpcError::UnsafeSocketPath(format!(
                                "DisconnectNamedPipe failed ({disc_err}) and replacement pipe creation failed ({repl_err}); listener invalidated"
                            )));
                        }
                    }
                }
                self.pending = Some(listening);
                continue;
            }

            // Arm the next listening instance BEFORE returning `listening` so `self.pending` is
            // NEVER `None` when returning a stream. Retry transiently on `ERROR_PIPE_BUSY`; if
            // capacity remains exhausted, disconnect and restore `listening` instead of returning
            // without an armed replacement handle!
            let mut next_inst = None;
            for attempt in 0..20 {
                match create_pipe_instance(&self.pipe_w, false) {
                    Ok(next) => {
                        next_inst = Some(next);
                        break;
                    }
                    Err(IpcError::Io(ref e))
                        if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && attempt < 19 =>
                    {
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    Err(e) => {
                        if unsafe { DisconnectNamedPipe(listening.raw()) } == 0 {
                            self.invalidated = true;
                            drop(listening);
                        } else {
                            self.pending = Some(listening);
                        }
                        return Err(e);
                    }
                }
            }
            let Some(next) = next_inst else {
                if unsafe { DisconnectNamedPipe(listening.raw()) } == 0 {
                    self.invalidated = true;
                    drop(listening);
                } else {
                    self.pending = Some(listening);
                }
                return Err(IpcError::Io(io::Error::from_raw_os_error(
                    ERROR_PIPE_BUSY as i32,
                )));
            };
            self.pending = Some(next);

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
        invalidated: false,
    })
}

/// Pinned, non-deletable private Windows runtime directory holding an exclusive `daemon.lock`
/// lease preventing concurrent replacement or multi-daemon token overwrite across distinct pipes.
pub struct BoundPrivateRuntimeDir {
    dir_path: PathBuf,
    // Drop the exclusive DELETE_ON_CLOSE lease BEFORE releasing the pinned directory handle.
    _lease_file: OwnedHandle,
    pinned_dir: OwnedHandle,
}

impl BoundPrivateRuntimeDir {
    /// Atomically traverse from the local drive root with kernel `OBJ_DONT_REPARSE`, create or
    /// verify the dedicated `SE_DACL_PROTECTED` (`TokenUser`-only) Windows runtime directory
    /// without `FILE_SHARE_DELETE` (MS-FSA §2.1.5.1.2.2), and acquire an exclusive
    /// directory-relative `daemon.lock` lease (`IpcError::AlreadyRunning` if held).
    pub fn open_or_create(dir: &Path) -> Result<Self, IpcError> {
        Self::open_or_create_with_directory_hook(dir, |_| {})
    }

    /// Invoke `on_directory_ready` immediately after the leaf is created/opened, before further
    /// verification and lease acquisition. The boolean indicates whether this call created it.
    pub fn open_or_create_with_directory_hook(
        dir: &Path,
        on_directory_ready: impl FnOnce(bool),
    ) -> Result<Self, IpcError> {
        let (abs, pinned_dir) =
            open_or_create_pinned_dir_no_reparse_with_hook(dir, on_directory_ready)?;

        // Acquire exclusive directory-relative `daemon.lock` lease via `NtCreateFile(RootDirectory)`.
        let mut lock_sd = ProtectedSecurityDescriptor::current_user_only()?;
        let lease_file = match nt_create_file_relative(
            pinned_dir.raw(),
            "daemon.lock",
            FILE_WRITE_DATA | READ_CONTROL | FILE_READ_ATTRIBUTES | DELETE | SYNCHRONIZE,
            0, // Exclusive share mode: second daemon fails closed with STATUS_SHARING_VIOLATION!
            FILE_OPEN_IF,
            FILE_NON_DIRECTORY_FILE
                | FILE_OPEN_REPARSE_POINT
                | FILE_DELETE_ON_CLOSE
                | FILE_SYNCHRONOUS_IO_NONALERT,
            lock_sd.as_sd_ptr(),
        ) {
            Ok(h) => h,
            Err(status)
                if status == STATUS_SHARING_VIOLATION || status == STATUS_DELETE_PENDING =>
            {
                return Err(IpcError::AlreadyRunning);
            }
            Err(status) => {
                return Err(IpcError::UnsafeSocketPath(format!(
                    "failed to acquire exclusive Windows runtime lease (NTSTATUS=0x{:08x})",
                    status as u32
                )));
            }
        };
        verify_private_file_handle(lease_file.raw())?;

        Ok(Self {
            dir_path: abs,
            pinned_dir,
            _lease_file: lease_file,
        })
    }

    pub fn path(&self) -> &Path {
        &self.dir_path
    }

    /// Create and verify a `SE_DACL_PROTECTED` token file strictly relative to the pinned runtime
    /// directory handle (`NtCreateFile(RootDirectory)`), verifying handle security BEFORE writing
    /// any bearer secret bytes.
    pub fn write_token_file(&self, filename: &str, token: &str) -> Result<PathBuf, IpcError> {
        let _ = validate_single_child_filename(filename)?;

        // Remove any existing non-reparse token file relative to `self.pinned_dir`.
        match nt_create_file_relative(
            self.pinned_dir.raw(),
            filename,
            DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            0,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            ptr::null_mut(),
        ) {
            Ok(existing) => {
                let mut info = ByHandleFileInformation::default();
                if unsafe { GetFileInformationByHandle(existing.raw(), &mut info) } == 0 {
                    return Err(IpcError::Io(io::Error::last_os_error()));
                }
                if (info.dw_file_attributes
                    & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
                    != 0
                {
                    return Err(IpcError::UnsafeSocketPath(
                        "existing token entry is a reparse point or directory".into(),
                    ));
                }
                let disp = FileDispositionInfo { delete_file: 1 };
                if unsafe {
                    SetFileInformationByHandle(
                        existing.raw(),
                        FILE_DISPOSITION_INFO,
                        (&disp as *const FileDispositionInfo).cast(),
                        std::mem::size_of::<FileDispositionInfo>() as Dword,
                    )
                } == 0
                {
                    return Err(IpcError::Io(io::Error::last_os_error()));
                }
                drop(existing);
            }
            Err(status) if status == STATUS_OBJECT_NAME_NOT_FOUND => {}
            Err(status) => {
                return Err(IpcError::UnsafeSocketPath(format!(
                    "failed to inspect existing token file (NTSTATUS=0x{:08x})",
                    status as u32
                )));
            }
        }

        let mut file_sd = ProtectedSecurityDescriptor::current_user_only()?;
        let created = nt_create_file_relative(
            self.pinned_dir.raw(),
            filename,
            FILE_WRITE_DATA | READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            0,
            FILE_CREATE,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            file_sd.as_sd_ptr(),
        )
        .map_err(|status| {
            IpcError::UnsafeSocketPath(format!(
                "failed to create directory-relative token file (NTSTATUS=0x{:08x})",
                status as u32
            ))
        })?;

        // Verify the freshly created file handle's attributes, link count, owner, and DACL BEFORE
        // writing a single byte of the bearer token!
        verify_private_file_handle(created.raw())?;

        // SAFETY: `created` is a freshly created, exclusively owned Win32 file handle.
        let mut f = unsafe { File::from_raw_handle(created.into_raw()) };
        f.write_all(token.as_bytes())?;
        f.flush()?;
        f.sync_all()?;
        Ok(self.dir_path.join(filename))
    }
}

/// Verify an already-opened Windows file handle (opened with `READ_CONTROL | FILE_READ_ATTRIBUTES`
/// and `FILE_FLAG_OPEN_REPARSE_POINT`) is a real non-reparse regular file with link count 1,
/// owned by `TokenUser`, and protected by a single `NO_INHERITANCE` `TokenUser`-only DACL.
pub fn verify_private_file_handle(handle: RawHandle) -> Result<(), IpcError> {
    let mut info = ByHandleFileInformation::default();
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(IpcError::Io(io::Error::last_os_error()));
    }
    if (info.dw_file_attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0 {
        return Err(IpcError::UnsafeSocketPath(
            "private file handle is a reparse point or directory".into(),
        ));
    }
    if info.n_number_of_links != 1 {
        return Err(IpcError::UnsafeSocketPath(format!(
            "private file handle has unexpected hard-link count ({})",
            info.n_number_of_links
        )));
    }
    verify_object_owner_and_dacl(handle, SE_FILE_OBJECT, FILE_ALL_ACCESS, "private file")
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
    /// server impersonation) and verify the pipe server's exact `TokenUser` owner SID,
    /// `SE_DACL_PROTECTED`, non-null single-ACE DACL, `NO_INHERITANCE`, and `FILE_ALL_ACCESS`
    /// BEFORE sending any bearer token bytes!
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

        verify_object_owner_and_dacl(
            handle.raw(),
            SE_KERNEL_OBJECT,
            FILE_ALL_ACCESS,
            "named pipe server",
        )?;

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
                    "named pipe I/O deadline exceeded",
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

    /// Server-side kernel peer verification AFTER reading the minimal 4-byte frame length header
    /// (BEFORE allocating or parsing the request body):
    /// 1. Uses `ImpersonateNamedPipeClient` + `OpenThreadToken` + fail-abort `RevertToSelf` to
    ///    verify the connected client's exact `TokenUser` SID directly from the pipe handle.
    /// 2. Opens the live client process via `GetNamedPipeClientProcessId` +
    ///    `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `OpenProcessToken(TOKEN_QUERY)`,
    ///    re-verifies `TokenUser` SID, and verifies `TokenIsAppContainer == 0` on the client's
    ///    `TokenPrimary` process token (reconciling client `SECURITY_IDENTIFICATION` with
    ///    Microsoft's `GetTokenInformation` AppContainer contract while the client awaits the RPC
    ///    reply; PID validity is scoped to the live client process lifetime).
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
        // Fail fast if the thread token itself already reports AppContainer.
        if token_dword_info(client_tok.raw(), TOKEN_INFORMATION_CLASS_IS_APP_CONTAINER)? != 0 {
            return Err(IpcError::PeerUidMismatch {
                peer: 0,
                expected: 1,
            });
        }
        drop(_revert);

        let mut client_pid: Dword = 0;
        if unsafe { GetNamedPipeClientProcessId(self.handle.raw(), &mut client_pid) } == 0
            || client_pid == 0
        {
            return Err(IpcError::Io(io::Error::last_os_error()));
        }

        // Authoritative primary-token check: `TokenIsAppContainer` on a `TokenPrimary` handle is
        // immune to the `SecurityIdentification` impersonation caveat documented by Microsoft.
        let proc_handle = OwnedHandle::new(unsafe {
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, client_pid)
        })?;
        let mut raw_proc_tok: Handle = ptr::null_mut();
        if unsafe { OpenProcessToken(proc_handle.raw(), TOKEN_QUERY, &mut raw_proc_tok) } == 0 {
            return Err(IpcError::Io(io::Error::last_os_error()));
        }
        let proc_tok = OwnedHandle::new(raw_proc_tok)?;
        let proc_user_buf = token_info_from_handle(proc_tok.raw(), TOKEN_INFORMATION_CLASS_USER)?;
        let proc_user_sid = unsafe { (&*(proc_user_buf.as_ptr().cast::<TokenUser>())).user.sid };
        if proc_user_sid.is_null() || unsafe { EqualSid(proc_user_sid, my_user_sid) } == 0 {
            return Err(IpcError::PeerUidMismatch {
                peer: 0,
                expected: 1,
            });
        }
        verify_token_not_app_container(proc_tok.raw())?;

        Ok(client_pid)
    }

    fn finish_overlapped(
        &self,
        ov: &mut Overlapped,
        immediate_ok: bool,
        timeout: Option<Duration>,
        is_read: bool,
    ) -> io::Result<usize> {
        if immediate_ok {
            let mut transferred: Dword = 0;
            if unsafe { GetOverlappedResult(self.handle.raw(), ov, &mut transferred, 1) } != 0 {
                return Ok(transferred as usize);
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_IO_INCOMPLETE || err == ERROR_IO_PENDING {
                return cancel_and_drain_overlapped(self.handle.raw(), ov, is_read);
            }
            if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA || err == ERROR_HANDLE_EOF {
                return if is_read {
                    Ok(0)
                } else {
                    Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe broken"))
                };
            }
            return Err(io::Error::from_raw_os_error(err as i32));
        }

        let wait_ms = timeout
            .map(|d| d.as_millis().min(Dword::MAX as u128).max(1) as Dword)
            .unwrap_or(Dword::MAX);
        let rc = unsafe { WaitForSingleObject(ov.h_event, wait_ms) };
        if rc == WAIT_OBJECT_0 {
            let mut transferred: Dword = 0;
            if unsafe { GetOverlappedResult(self.handle.raw(), ov, &mut transferred, 1) } != 0 {
                return Ok(transferred as usize);
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_IO_INCOMPLETE || err == ERROR_IO_PENDING {
                return cancel_and_drain_overlapped(self.handle.raw(), ov, is_read);
            }
            if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA || err == ERROR_HANDLE_EOF {
                return if is_read {
                    Ok(0)
                } else {
                    Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe broken"))
                };
            }
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        if rc == WAIT_TIMEOUT {
            return cancel_and_drain_overlapped(self.handle.raw(), ov, is_read);
        }

        // ANY other wait failure (`WAIT_FAILED`, `WAIT_ABANDONED`, etc.): capture original OS error,
        // ALWAYS cancel and drain the pending IRP before returning so stack storage cannot dangle!
        let orig_err = io::Error::last_os_error();
        let _ = cancel_and_drain_overlapped(self.handle.raw(), ov, is_read);
        Err(orig_err)
    }
}

fn verify_object_owner_and_dacl(
    handle: Handle,
    object_type: Dword,
    expected_access_mask: Dword,
    label: &str,
) -> Result<(), IpcError> {
    let user_buf = current_process_token_info(TOKEN_INFORMATION_CLASS_USER)?;
    let user_sid = unsafe { (&*(user_buf.as_ptr().cast::<TokenUser>())).user.sid };
    if user_sid.is_null() {
        return Err(IpcError::Io(io::Error::other("TokenUser SID was null")));
    }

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
    // Require exact `TokenUser` SID ownership (never accept shared `BUILTIN\Administrators` group).
    if unsafe { EqualSid(obj_owner_sid, user_sid) } == 0 {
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
    if acl_rc != 0 || entry_count != 1 || entries_ptr.is_null() {
        return Err(IpcError::UnsafeSocketPath(format!(
            "{label} DACL must contain exactly 1 explicit ACE (err={acl_rc}, count={entry_count})"
        )));
    }
    let entry = unsafe { &*entries_ptr };
    let trustee_sid = entry.trustee.ptstr_name.cast::<c_void>();
    if entry.grf_access_mode != GRANT_ACCESS
        || entry.grf_inheritance != NO_INHERITANCE
        || entry.grf_access_permissions != expected_access_mask
        || entry.trustee.trustee_form != TRUSTEE_IS_SID
        || trustee_sid.is_null()
        || unsafe { EqualSid(trustee_sid, user_sid) } == 0
    {
        return Err(IpcError::UnsafeSocketPath(format!(
            "{label} DACL ACE mismatch (mode={}, inherit=0x{:x}, mask=0x{:x})",
            entry.grf_access_mode, entry.grf_inheritance, entry.grf_access_permissions
        )));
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
        // Microsoft overlapped `ReadFile` contract: pass NULL for `lpNumberOfBytesRead` and
        // retrieve transferred byte count via `GetOverlappedResult`.
        let ok = unsafe {
            ReadFile(
                self.handle.raw(),
                buf.as_mut_ptr().cast(),
                to_read,
                ptr::null_mut(),
                &mut ov,
            )
        };
        if ok != 0 {
            return self.finish_overlapped(&mut ov, true, eff_timeout, true);
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_IO_PENDING {
            return self.finish_overlapped(&mut ov, false, eff_timeout, true);
        }
        if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA || err == ERROR_HANDLE_EOF {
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
        // Microsoft overlapped `WriteFile` contract: pass NULL for `lpNumberOfBytesWritten` and
        // retrieve transferred byte count via `GetOverlappedResult`.
        let ok = unsafe {
            WriteFile(
                self.handle.raw(),
                buf.as_ptr().cast(),
                to_write,
                ptr::null_mut(),
                &mut ov,
            )
        };
        if ok != 0 {
            return self.finish_overlapped(&mut ov, true, eff_timeout, false);
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_IO_PENDING {
            return self.finish_overlapped(&mut ov, false, eff_timeout, false);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SecretToken;
    use std::fs;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;

    const TOKEN_ASSIGN_PRIMARY: Dword = 0x0001;
    const TOKEN_DUPLICATE: Dword = 0x0002;
    const TOKEN_ADJUST_DEFAULT: Dword = 0x0080;
    const SECURITY_IMPERSONATION_LEVEL_IDENTIFICATION: Dword = 1;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn DuplicateTokenEx(
            h_existing_token: Handle,
            dw_desired_access: Dword,
            lp_token_attributes: *const SecurityAttributes,
            impersonation_level: Dword,
            token_type: Dword,
            ph_new_token: *mut Handle,
        ) -> Bool;
        fn FreeSid(p_sid: *mut c_void) -> *mut c_void;
    }

    #[link(name = "userenv")]
    unsafe extern "system" {
        fn DeriveAppContainerSidFromAppContainerName(
            psz_app_container_name: *const u16,
            ppsid_app_container_sid: *mut *mut c_void,
        ) -> i32;
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtCreateLowBoxToken(
            token_handle: *mut Handle,
            existing_token_handle: Handle,
            desired_access: Dword,
            object_attributes: *mut ObjectAttributes,
            package_sid: *mut c_void,
            capability_count: Dword,
            capabilities: *const SidAndAttributes,
            handle_count: Dword,
            handles: *mut Handle,
        ) -> NtStatus;
    }

    #[test]
    fn app_container_and_identification_tokens_are_rejected_while_primary_token_passes() {
        let mut raw_proc_tok: Handle = ptr::null_mut();
        assert_ne!(
            unsafe {
                OpenProcessToken(
                    GetCurrentProcess(),
                    TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT,
                    &mut raw_proc_tok,
                )
            },
            0
        );
        let proc_tok = OwnedHandle::new(raw_proc_tok).unwrap();

        // 1. Live non-AppContainer primary token succeeds.
        assert!(verify_token_not_app_container(proc_tok.raw()).is_ok());

        // 2. Identification-level impersonation token MUST fail closed (Microsoft caveat M2).
        let mut raw_ident_tok: Handle = ptr::null_mut();
        assert_ne!(
            unsafe {
                DuplicateTokenEx(
                    proc_tok.raw(),
                    TOKEN_QUERY,
                    ptr::null(),
                    SECURITY_IMPERSONATION_LEVEL_IDENTIFICATION,
                    TOKEN_TYPE_IMPERSONATION,
                    &mut raw_ident_tok,
                )
            },
            0
        );
        let ident_tok = OwnedHandle::new(raw_ident_tok).unwrap();
        assert!(matches!(
            verify_token_not_app_container(ident_tok.raw()),
            Err(IpcError::PeerUidMismatch { .. })
        ));

        // 3. Genuine Windows kernel primary AppContainer lowbox token MUST fail closed!
        let app_name_w = to_wide_null("rust-browser-win-ipc-test-appcontainer").unwrap();
        let mut pkg_sid: *mut c_void = ptr::null_mut();
        let hr =
            unsafe { DeriveAppContainerSidFromAppContainerName(app_name_w.as_ptr(), &mut pkg_sid) };
        assert_eq!(hr, 0, "DeriveAppContainerSidFromAppContainerName failed");
        assert!(!pkg_sid.is_null());

        let mut raw_lowbox: Handle = ptr::null_mut();
        let mut oa = ObjectAttributes {
            length: std::mem::size_of::<ObjectAttributes>() as Dword,
            root_directory: ptr::null_mut(),
            object_name: ptr::null_mut(),
            attributes: 0,
            security_descriptor: ptr::null_mut(),
            security_quality_of_service: ptr::null_mut(),
        };
        let status = unsafe {
            NtCreateLowBoxToken(
                &mut raw_lowbox,
                proc_tok.raw(),
                TOKEN_QUERY,
                &mut oa,
                pkg_sid,
                0,
                ptr::null(),
                0,
                ptr::null_mut(),
            )
        };
        unsafe {
            let _ = FreeSid(pkg_sid);
        }
        assert!(
            status >= 0,
            "NtCreateLowBoxToken failed: 0x{:08x}",
            status as u32
        );
        let lowbox_tok = OwnedHandle::new(raw_lowbox).unwrap();
        assert!(matches!(
            verify_token_not_app_container(lowbox_tok.raw()),
            Err(IpcError::PeerUidMismatch { .. })
        ));
    }

    #[test]
    fn runtime_dir_pins_directory_enforces_exclusive_lease_and_verifies_token_dacl() {
        let tmp = tempfile::tempdir().unwrap();
        let runtime_path = tmp.path().join("rt-locked");
        let mut created = None;
        let bound_rt = BoundPrivateRuntimeDir::open_or_create_with_directory_hook(
            &runtime_path,
            |was_created| created = Some(was_created),
        )
        .unwrap();
        assert_eq!(created, Some(true));

        // Duplicate runtime directory open MUST fail with AlreadyRunning (M7).
        let mut existing = None;
        assert!(matches!(
            BoundPrivateRuntimeDir::open_or_create_with_directory_hook(
                &runtime_path,
                |was_created| existing = Some(was_created)
            ),
            Err(IpcError::AlreadyRunning)
        ));
        assert_eq!(existing, Some(false));

        // Renaming the pinned runtime directory while held MUST fail (M3).
        let renamed = tmp.path().join("rt-hijacked");
        assert!(
            fs::rename(&runtime_path, &renamed).is_err(),
            "pinned runtime directory without FILE_SHARE_DELETE must resist rename"
        );

        // Directory-relative token provisioning succeeds and passes strict handle/DACL verification.
        let tok = SecretToken::generate().unwrap();
        let token_path = bound_rt
            .write_token_file("daemon.token", tok.as_str())
            .unwrap();
        let opened = fs::OpenOptions::new()
            .read(true)
            .access_mode(GENERIC_READ | READ_CONTROL)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&token_path)
            .unwrap();
        verify_private_file_handle(opened.as_raw_handle()).unwrap();
        drop(opened);

        // A default inherited-ACL file MUST fail `verify_private_file_handle`!
        let loose_file = tmp.path().join("loose.token");
        fs::write(&loose_file, tok.as_str()).unwrap();
        let loose_opened = fs::OpenOptions::new()
            .read(true)
            .access_mode(GENERIC_READ | READ_CONTROL)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&loose_file)
            .unwrap();
        assert!(verify_private_file_handle(loose_opened.as_raw_handle()).is_err());

        // Releasing the bound runtime dir releases the exclusive lease cleanly.
        drop(bound_rt);
        let rebound = BoundPrivateRuntimeDir::open_or_create(&runtime_path).unwrap();
        drop(rebound);

        // Atomic `OBJ_DONT_REPARSE` traversal MUST reject a symlink or junction ancestor
        // (unconditionally executed — never silently skipped!).
        let real_target = tmp.path().join("real-target");
        fs::create_dir(&real_target).unwrap();
        let sym_ancestor = tmp.path().join("sym-ancestor");
        if std::os::windows::fs::symlink_dir(&real_target, &sym_ancestor).is_err() {
            // Unprivileged fallback: NTFS directory junction requires zero elevation.
            let status = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    sym_ancestor.to_str().unwrap(),
                    real_target.to_str().unwrap(),
                ])
                .status()
                .expect("spawn cmd mklink /J");
            assert!(status.success(), "must create test reparse ancestor");
        }
        let via_reparse = sym_ancestor.join("rt-via-reparse");
        assert!(
            matches!(
                BoundPrivateRuntimeDir::open_or_create(&via_reparse),
                Err(IpcError::UnsafeSocketPath(_))
            ),
            "OBJ_DONT_REPARSE traversal must reject runtime directory behind a reparse ancestor"
        );

        // Locality validator MUST reject remote/network-mapped devices and non-disk device types.
        assert!(validate_local_volume_device_info(FILE_DEVICE_DISK, 0).is_ok());
        assert!(validate_local_volume_device_info(FILE_DEVICE_DISK_FILE_SYSTEM, 0).is_ok());
        assert!(matches!(
            validate_local_volume_device_info(FILE_DEVICE_DISK, FILE_REMOTE_DEVICE),
            Err(IpcError::UnsafeSocketPath(_))
        ));
        assert!(matches!(
            validate_local_volume_device_info(
                0x0000_0014, /* FILE_DEVICE_NETWORK_FILE_SYSTEM */
                0
            ),
            Err(IpcError::UnsafeSocketPath(_))
        ));
    }

    #[test]
    fn named_pipe_recovers_from_early_disconnect_without_losing_exclusivity_and_enforces_deadlines()
    {
        let nonce = SecretToken::generate().unwrap();
        let pipe_name = format!(r"\\.\pipe\rust-browser-rec-{}", &nonce.as_str()[..16]);
        let mut bound = bind_private_named_pipe(&pipe_name).unwrap();

        // Spawn a client that connects and IMMEDIATELY closes without writing (early disconnect),
        // followed by a stalled client that triggers overlapped read deadline cancellation.
        let p_client = pipe_name.clone();
        let client_thread = std::thread::spawn(move || {
            let early = WindowsNamedPipeStream::connect(&p_client, Duration::from_secs(2)).unwrap();
            drop(early);

            // While early disconnect is recovering, duplicate first-instance bind MUST still fail!
            assert!(matches!(
                bind_private_named_pipe(&p_client),
                Err(IpcError::AlreadyRunning)
            ));

            // Stalled client: connects and sleeps 600ms without writing so server hits 150ms deadline.
            let stalled =
                WindowsNamedPipeStream::connect(&p_client, Duration::from_secs(2)).unwrap();
            std::thread::sleep(Duration::from_millis(600));
            drop(stalled);
        });

        // Server accepts (transparently handles early disconnect OR accepts the second client).
        let mut s1 = bound.accept().unwrap();
        let mut probe = [0u8; 4];
        s1.set_read_deadline(Some(Instant::now() + Duration::from_millis(150)));
        let r1 = s1.read_exact(&mut probe);
        if let Err(ref e) = r1
            && e.kind() == io::ErrorKind::UnexpectedEof
        {
            // Early disconnect finished ConnectNamedPipe before closing; accept the stalled client!
            drop(s1);
            assert!(matches!(
                bind_private_named_pipe(&pipe_name),
                Err(IpcError::AlreadyRunning)
            ));
            let mut s2 = bound.accept().unwrap();
            s2.set_read_deadline(Some(Instant::now() + Duration::from_millis(150)));
            let t0 = Instant::now();
            let err = s2.read_exact(&mut probe).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(t0.elapsed() < Duration::from_secs(1));
        } else {
            let err = r1.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        }

        client_thread.join().unwrap();
    }
}
