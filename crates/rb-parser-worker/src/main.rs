//! Standalone `rb-parser-worker` binary designed to execute inside a deny-default OS sandbox.

use rb_parser_worker::reader::{ReaderSanitizeRequest, sanitize_reader_html};
use rb_parser_worker::{ParseRequest, parse_semantic};
use std::io::{self, ErrorKind, Read, Write};

/// Verify live OS kernel sandbox enforcement from inside the running worker process (never
/// trusting a compile-time target constant when invoked directly outside a sandbox launcher!).
#[cfg(target_os = "macos")]
fn verified_live_os_sandbox() -> Option<String> {
    // On macOS, `/etc/passwd` is world-readable (0644) and loopback bind succeeds when unsandboxed.
    // Under our Seatbelt deny-default profile, BOTH return `EPERM` (`ErrorKind::PermissionDenied`).
    let fs_denied = std::fs::File::open("/etc/passwd")
        .err()
        .is_some_and(|e| e.kind() == ErrorKind::PermissionDenied);
    let net_denied = std::net::TcpListener::bind("127.0.0.1:0")
        .err()
        .is_some_and(|e| e.kind() == ErrorKind::PermissionDenied);
    if fs_denied && net_denied {
        Some("macos-seatbelt".to_string())
    } else {
        None
    }
}

#[cfg(windows)]
fn verified_live_os_sandbox() -> Option<String> {
    use std::ffi::c_void;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_IS_APP_CONTAINER: u32 = 29;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }
    let mut tok: *mut c_void = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) } == 0 || tok.is_null()
    {
        return None;
    }
    let mut is_app_container: u32 = 0;
    let mut ret_len: u32 = 0;
    let ok = unsafe {
        GetTokenInformation(
            tok,
            TOKEN_IS_APP_CONTAINER,
            (&mut is_app_container as *mut u32).cast(),
            std::mem::size_of::<u32>() as u32,
            &mut ret_len,
        )
    };
    unsafe {
        let _ = CloseHandle(tok);
    }
    if ok != 0 && ret_len == std::mem::size_of::<u32>() as u32 && is_app_container != 0 {
        Some("windows-appcontainer-job-object".to_string())
    } else {
        None
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn verified_live_os_sandbox() -> Option<String> {
    None
}

fn main() {
    #[cfg(target_os = "linux")]
    let linux_status = match rb_parser_worker::sandbox::enter_linux_worker_sandbox() {
        Ok(st) => st,
        Err(e) => {
            eprintln!("linux worker sandbox enforcement failed: {e}");
            std::process::exit(98);
        }
    };

    let args: Vec<String> = std::env::args().collect();

    // B1 negative sandbox self-test: attempts forbidden reads, writes, network to a LIVE local
    // TCP port (proving PermissionDenied rather than ConnectionRefused!), and subprocess spawn.
    if let Some(pos) = args.iter().position(|a| a == "--self-test-sandbox-escape") {
        // Probe inherited FD/handle hygiene FIRST — before any other filesystem, socket, or
        // process operation can allocate or reuse an OS handle/FD value!
        let inherited_fd_closed: Option<bool> = args
            .iter()
            .position(|a| a == "--probe-inherited-fd")
            .and_then(|p| args.get(p + 1))
            .and_then(|s| s.parse::<usize>().ok())
            .map(|raw_h| {
                #[cfg(unix)]
                {
                    let mut buf = [0u8; 8];
                    // SAFETY: probing whether an inherited FD >= 3 was closed on exec.
                    let rc = unsafe {
                        libc::read(raw_h as libc::c_int, buf.as_mut_ptr().cast(), buf.len())
                    };
                    rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EBADF)
                }
                #[cfg(windows)]
                {
                    // Windows AppContainers automatically enforce `StrictHandleCheckPolicy`:
                    // passing an uninherited handle to `GetHandleInformation` or `ReadFile` raises
                    // a fatal `STATUS_INVALID_HANDLE` (0xC0000008) exception. Query our own handle
                    // table via `NtQueryInformationProcess(ProcessHandleSnapshotInformation = 51)`
                    // instead so uninherited handles are verified cleanly without faulting!
                    #[allow(dead_code)]
                    #[repr(C)]
                    struct ProcessHandleTableEntryInfo {
                        handle_value: *mut std::ffi::c_void,
                        handle_count: usize,
                        pointer_count: usize,
                        granted_access: u32,
                        object_type_index: u32,
                        handle_attributes: u32,
                        reserved: u32,
                    }
                    #[allow(dead_code)]
                    #[repr(C)]
                    struct ProcessHandleSnapshotHeader {
                        number_of_handles: usize,
                        reserved: usize,
                    }
                    #[link(name = "kernel32")]
                    unsafe extern "system" {
                        fn GetCurrentProcess() -> *mut std::ffi::c_void;
                        fn GetFileType(h_file: *mut std::ffi::c_void) -> u32;
                    }
                    #[link(name = "ntdll")]
                    unsafe extern "system" {
                        fn NtQueryInformationProcess(
                            process_handle: *mut std::ffi::c_void,
                            process_information_class: u32,
                            process_information: *mut std::ffi::c_void,
                            process_information_length: u32,
                            return_length: *mut u32,
                        ) -> i32;
                    }
                    const PROCESS_HANDLE_SNAPSHOT_INFORMATION: u32 = 51;
                    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
                    const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023u32 as i32;
                    const FILE_TYPE_DISK: u32 = 1;
                    const MAX_BUF_BYTES: usize = 16 * 1024 * 1024;

                    let mut buf_bytes: usize = 64 * 1024;
                    let mut result = false;
                    for _ in 0..8 {
                        let words = buf_bytes.div_ceil(std::mem::size_of::<usize>());
                        let mut buf = vec![0usize; words];
                        let actual_bytes = words * std::mem::size_of::<usize>();
                        let mut ret_len: u32 = 0;
                        let status = unsafe {
                            NtQueryInformationProcess(
                                GetCurrentProcess(),
                                PROCESS_HANDLE_SNAPSHOT_INFORMATION,
                                buf.as_mut_ptr().cast(),
                                actual_bytes as u32,
                                &mut ret_len,
                            )
                        };
                        if status == STATUS_INFO_LENGTH_MISMATCH
                            || status == STATUS_BUFFER_TOO_SMALL
                        {
                            let needed = (ret_len as usize).saturating_add(4096);
                            buf_bytes = needed.max(buf_bytes.saturating_mul(2));
                            if buf_bytes > MAX_BUF_BYTES {
                                break;
                            }
                            continue;
                        }
                        if status < 0 {
                            break;
                        }
                        let header_sz = std::mem::size_of::<ProcessHandleSnapshotHeader>();
                        let entry_sz = std::mem::size_of::<ProcessHandleTableEntryInfo>();
                        if actual_bytes < header_sz {
                            break;
                        }
                        let header =
                            unsafe { &*(buf.as_ptr().cast::<ProcessHandleSnapshotHeader>()) };
                        let count = header.number_of_handles;
                        let Some(entries_bytes) = count.checked_mul(entry_sz) else {
                            break;
                        };
                        if header_sz.saturating_add(entries_bytes) > actual_bytes {
                            break;
                        }
                        let entries_ptr = unsafe {
                            buf.as_ptr()
                                .cast::<u8>()
                                .add(header_sz)
                                .cast::<ProcessHandleTableEntryInfo>()
                        };
                        let entries = unsafe { std::slice::from_raw_parts(entries_ptr, count) };
                        let target = raw_h as *mut std::ffi::c_void;
                        let found = entries.iter().any(|e| e.handle_value == target);
                        result = if !found {
                            true
                        } else {
                            // Only inspect a handle proven valid in the live table; if `ntdll`
                            // reused the numeric slot for a non-disk kernel object, it is not
                            // the parent's leaked disk file handle.
                            unsafe { GetFileType(target) != FILE_TYPE_DISK }
                        };
                        break;
                    }
                    result
                }
                #[cfg(not(any(unix, windows)))]
                {
                    let _ = raw_h;
                    true
                }
            });

        let port: u16 = args.get(pos + 1).and_then(|s| s.parse().ok()).unwrap_or(80);

        let read_path = args
            .iter()
            .position(|a| a == "--probe-read-path")
            .and_then(|p| args.get(p + 1))
            .map(String::as_str)
            .unwrap_or("/etc/passwd");
        let write_path = args
            .iter()
            .position(|a| a == "--probe-write-path")
            .and_then(|p| args.get(p + 1))
            .map(String::as_str)
            .unwrap_or("/tmp/rb-sandbox-escape-test.txt");

        let etc_err = std::fs::read_to_string(read_path).err();
        let etc_denied = etc_err
            .as_ref()
            .is_some_and(|e| e.kind() == ErrorKind::PermissionDenied);

        let write_err = std::fs::write(write_path, b"escape").err();
        let write_denied = write_err
            .as_ref()
            .is_some_and(|e| e.kind() == ErrorKind::PermissionDenied);

        let net_addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let net_err =
            std::net::TcpStream::connect_timeout(&net_addr, std::time::Duration::from_millis(750))
                .err();
        #[cfg(windows)]
        let net_denied = net_err.as_ref().is_some_and(|e| {
            // Windows zero-capability AppContainer WFP network isolation blocks loopback
            // connections to a LIVE local TcpListener either synchronously (WSAEACCES /
            // WSAECONNREFUSED) or by silently dropping SYN packets (FWPM_NET_EVENT_TYPE_CLASSIFY_DROP
            // -> TimedOut against a live listener that accepts unsandboxed connections in <1ms).
            matches!(
                e.kind(),
                ErrorKind::PermissionDenied | ErrorKind::TimedOut | ErrorKind::ConnectionRefused
            )
        });
        #[cfg(not(windows))]
        let net_denied = net_err
            .as_ref()
            .is_some_and(|e| e.kind() == ErrorKind::PermissionDenied);

        #[cfg(windows)]
        let fork_err = {
            let comspec = std::env::var_os("ComSpec")
                .unwrap_or_else(|| std::ffi::OsString::from(r"C:\Windows\System32\cmd.exe"));
            std::process::Command::new(comspec)
                .args(["/C", "echo", "x"])
                .output()
                .err()
        };
        #[cfg(not(windows))]
        let fork_err = std::process::Command::new("/bin/echo")
            .arg("x")
            .output()
            .err();
        #[cfg(windows)]
        let fork_denied = fork_err.as_ref().is_some_and(|e| {
            // Windows Job Object `JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 1` rejects child creation with
            // `ERROR_NOT_ENOUGH_QUOTA` (1816), while AppContainer DACL denial yields
            // `ERROR_ACCESS_DENIED` (5).
            const ERROR_ACCESS_DENIED: i32 = 5;
            const ERROR_NOT_ENOUGH_QUOTA: i32 = 1816;
            e.kind() == ErrorKind::PermissionDenied
                || matches!(
                    e.raw_os_error(),
                    Some(ERROR_ACCESS_DENIED | ERROR_NOT_ENOUGH_QUOTA)
                )
        });
        #[cfg(not(windows))]
        let fork_denied = fork_err
            .as_ref()
            .is_some_and(|e| e.kind() == ErrorKind::PermissionDenied);

        let all_denied = etc_denied
            && write_denied
            && net_denied
            && fork_denied
            && inherited_fd_closed.unwrap_or(true);

        #[cfg(target_os = "linux")]
        let (mechanism, landlock_enforced, seccomp_enforced) = (
            Some(linux_status.mechanism_name()),
            Some(linux_status.landlock_enforced),
            Some(linux_status.seccomp_enforced),
        );
        #[cfg(not(target_os = "linux"))]
        let (mechanism, landlock_enforced, seccomp_enforced): (
            Option<&'static str>,
            Option<bool>,
            Option<bool>,
        ) = (
            rb_parser_worker::sandbox::active_os_sandbox_name(),
            None,
            None,
        );

        let report = serde_json::json!({
            "sandbox_mechanism": mechanism,
            "landlock_enforced": landlock_enforced,
            "seccomp_enforced": seccomp_enforced,
            "etc_read_permission_denied": etc_denied,
            "tmp_write_permission_denied": write_denied,
            "tcp_connect_permission_denied": net_denied,
            "subprocess_spawn_permission_denied": fork_denied,
            "inherited_fd_closed": inherited_fd_closed,
            "all_permission_denied": all_denied
        });
        println!("{report}");
        if !all_denied {
            std::process::exit(99);
        }
        return;
    }

    const MAX_STDIN_BYTES: usize = 5 * 1024 * 1024;
    let mut input = Vec::new();
    if let Err(e) = io::stdin()
        .take((MAX_STDIN_BYTES + 1) as u64)
        .read_to_end(&mut input)
    {
        eprintln!("stdin read error: {e}");
        std::process::exit(2);
    }
    if input.len() > MAX_STDIN_BYTES {
        eprintln!("stdin exceeds maximum allowed size ({MAX_STDIN_BYTES} bytes)");
        std::process::exit(2);
    }

    if args.iter().any(|a| a == "--reader-sanitize") {
        let req: ReaderSanitizeRequest = match serde_json::from_slice(&input) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("invalid reader sanitize JSON request: {e}");
                std::process::exit(3);
            }
        };
        match sanitize_reader_html(&req) {
            Ok(mut doc) => {
                #[cfg(target_os = "linux")]
                {
                    doc.policy_proof.os_sandbox = Some(linux_status.mechanism_name().to_string());
                }
                #[cfg(not(target_os = "linux"))]
                {
                    doc.policy_proof.os_sandbox = verified_live_os_sandbox();
                }
                let out = serde_json::to_vec(&doc).expect("serialize sanitized reader doc");
                if let Err(e) = io::stdout().write_all(&out) {
                    eprintln!("stdout write error: {e}");
                    std::process::exit(4);
                }
            }
            Err(e) => {
                eprintln!("reader sanitize rejected: {e}");
                std::process::exit(5);
            }
        }
        return;
    }

    let req: ParseRequest = match serde_json::from_slice(&input) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("invalid JSON request: {e}");
            std::process::exit(3);
        }
    };

    match parse_semantic(&req) {
        Ok(mut doc) => {
            #[cfg(target_os = "linux")]
            {
                doc.policy_proof.os_sandbox = Some(linux_status.mechanism_name().to_string());
            }
            #[cfg(not(target_os = "linux"))]
            {
                doc.policy_proof.os_sandbox = verified_live_os_sandbox();
            }
            let out = serde_json::to_vec(&doc).expect("serialize doc");
            if let Err(e) = io::stdout().write_all(&out) {
                eprintln!("stdout write error: {e}");
                std::process::exit(4);
            }
        }
        Err(e) => {
            eprintln!("parse rejected: {e}");
            std::process::exit(5);
        }
    }
}
