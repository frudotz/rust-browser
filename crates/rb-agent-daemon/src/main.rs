//! Standalone `rb-agent-daemon` binary supporting `--mcp-stdio`, `--socket <path>` (Unix),
//! and `--pipe <\\.\pipe\rust-browser-...> --runtime-dir <dir>` (Windows).

use std::io;
#[cfg(any(unix, windows))]
use std::path::PathBuf;
#[cfg(any(unix, windows))]
use std::sync::Arc;

#[cfg(any(unix, windows))]
use rb_agent_daemon::DaemonState;
#[cfg(unix)]
use rb_agent_daemon::bind_and_serve_unix_socket;
#[cfg(windows)]
use rb_agent_daemon::bind_and_serve_windows_pipe;
#[cfg(any(unix, windows))]
use rb_core::crypto::SecretToken;
#[cfg(any(unix, windows))]
use rb_core::ipc::{AuthContext, Capability};
#[cfg(unix)]
use rb_core::ipc::{bind_private_unix_socket, write_private_token_file};
#[cfg(windows)]
use rb_core::win_ipc::{BoundPrivateRuntimeDir, bind_private_named_pipe};
use rb_mcp_server::McpServer;
use rb_parser_worker::sandbox::find_sibling_worker_binary;

fn main() {
    let args: Vec<String> = std::env::args().collect();

    if args.iter().any(|a| a == "--mcp-stdio") {
        let server = McpServer {
            worker_bin: find_sibling_worker_binary(),
            ..Default::default()
        };
        let stdin = io::stdin();
        let stdout = io::stdout();
        if let Err(e) = server.serve_stdio(stdin.lock(), stdout.lock()) {
            eprintln!("MCP stdio error: {e}");
            std::process::exit(1);
        }
        return;
    }

    #[cfg(unix)]
    if let Some(pos) = args.iter().position(|a| a == "--socket") {
        let sock = args
            .get(pos + 1)
            .map(PathBuf::from)
            .expect("--socket requires a path inside a dedicated 0700 directory");
        let parent = sock
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .expect("socket must live inside a dedicated directory");

        // Bind & lock the private 0700/0600 socket BEFORE printing readiness or writing token!
        let bound = match bind_private_unix_socket(&sock) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("failed to bind private socket: {e}");
                std::process::exit(1);
            }
        };

        let tok = SecretToken::generate().expect("CSPRNG failure");
        let token_file = parent.join("daemon.token");
        if let Err(e) = write_private_token_file(&token_file, tok.as_str()) {
            eprintln!("failed to provision 0600 token file: {e}");
            std::process::exit(1);
        }

        let auth = AuthContext::new(
            tok,
            [
                Capability::GovernorRead,
                Capability::ParseSemantic,
                Capability::ReaderSanitize,
                Capability::WorkflowRun,
                Capability::SessionManage,
            ],
        );
        let state = Arc::new(
            DaemonState::new(auth, parent.join("profiles"), find_sibling_worker_binary())
                .expect("failed to initialize daemon state"),
        );

        eprintln!(
            "rb-agent-daemon ready: socket={} token_file={}",
            sock.display(),
            token_file.display()
        );
        if let Err(e) = bind_and_serve_unix_socket(bound, state, None) {
            eprintln!("daemon socket error: {e}");
            std::process::exit(1);
        }
        return;
    }

    #[cfg(windows)]
    if let Some(pos) = args.iter().position(|a| a == "--pipe") {
        let pipe_name = args
            .get(pos + 1)
            .cloned()
            .expect(r"--pipe requires a local \\.\pipe\rust-browser-<suffix> name");
        let runtime_dir = args
            .iter()
            .position(|a| a == "--runtime-dir")
            .and_then(|p| args.get(p + 1))
            .map(PathBuf::from)
            .expect("--pipe requires --runtime-dir <dir>");

        // Pin the private `SE_DACL_PROTECTED` runtime directory and retain its exclusive
        // `daemon.lock` lease for the entire lifetime of the daemon (prevents replacement &
        // multi-daemon token overwrite across distinct pipe names).
        let bound_runtime = match BoundPrivateRuntimeDir::open_or_create(&runtime_dir) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("failed to acquire exclusive protected runtime directory: {e}");
                std::process::exit(1);
            }
        };

        let bound = match bind_private_named_pipe(&pipe_name) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("failed to bind private named pipe: {e}");
                std::process::exit(1);
            }
        };

        let tok = SecretToken::generate().expect("CSPRNG failure");
        let token_file = match bound_runtime.write_token_file("daemon.token", tok.as_str()) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("failed to provision directory-relative protected token file: {e}");
                std::process::exit(1);
            }
        };

        let auth = AuthContext::new(
            tok,
            [
                Capability::GovernorRead,
                Capability::ParseSemantic,
                Capability::ReaderSanitize,
                Capability::WorkflowRun,
                Capability::SessionManage,
            ],
        );
        let state = Arc::new(
            DaemonState::new(
                auth,
                bound_runtime.path().join("profiles"),
                find_sibling_worker_binary(),
            )
            .expect("failed to initialize daemon state"),
        );

        eprintln!(
            "rb-agent-daemon ready: pipe={} token_file={}",
            bound.pipe_name(),
            token_file.display()
        );
        if let Err(e) = bind_and_serve_windows_pipe(bound, state, None) {
            eprintln!("daemon named pipe error: {e}");
            std::process::exit(1);
        }
        drop(bound_runtime);
        return;
    }

    eprintln!(
        "Usage: rb-agent-daemon [--mcp-stdio | --socket <0700_dir/daemon.sock> | --pipe <\\\\.\\pipe\\rust-browser-id> --runtime-dir <dir>]"
    );
}
