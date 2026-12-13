//! Standalone `rb-parser-worker` binary designed to execute inside a deny-default OS sandbox.

use rb_parser_worker::{ParseRequest, parse_semantic};
use std::io::{self, ErrorKind, Read, Write};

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
        let port: u16 = args.get(pos + 1).and_then(|s| s.parse().ok()).unwrap_or(80);

        let etc_err = std::fs::read_to_string("/etc/passwd").err();
        let etc_denied = etc_err
            .as_ref()
            .is_some_and(|e| e.kind() == ErrorKind::PermissionDenied);

        let write_err = std::fs::write("/tmp/rb-sandbox-escape-test.txt", b"escape").err();
        let write_denied = write_err
            .as_ref()
            .is_some_and(|e| e.kind() == ErrorKind::PermissionDenied);

        let net_err = std::net::TcpStream::connect(("127.0.0.1", port)).err();
        let net_denied = net_err
            .as_ref()
            .is_some_and(|e| e.kind() == ErrorKind::PermissionDenied);

        let fork_err = std::process::Command::new("/bin/echo")
            .arg("x")
            .output()
            .err();
        let fork_denied = fork_err
            .as_ref()
            .is_some_and(|e| e.kind() == ErrorKind::PermissionDenied);

        let inherited_fd_closed: Option<bool> = args
            .iter()
            .position(|a| a == "--probe-inherited-fd")
            .and_then(|p| args.get(p + 1))
            .and_then(|s| s.parse::<i32>().ok())
            .map(|fd| {
                #[cfg(unix)]
                {
                    let mut buf = [0u8; 8];
                    // SAFETY: probing whether an inherited FD >= 3 was closed on exec.
                    let rc = unsafe {
                        libc::read(fd as libc::c_int, buf.as_mut_ptr().cast(), buf.len())
                    };
                    rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EBADF)
                }
                #[cfg(not(unix))]
                {
                    let _ = fd;
                    true
                }
            });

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

    let mut input = Vec::new();
    if let Err(e) = io::stdin().take(5 * 1024 * 1024).read_to_end(&mut input) {
        eprintln!("stdin read error: {e}");
        std::process::exit(2);
    }

    let req: ParseRequest = match serde_json::from_slice(&input) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("invalid JSON request: {e}");
            std::process::exit(3);
        }
    };

    match parse_semantic(&req) {
        Ok(doc) => {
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
