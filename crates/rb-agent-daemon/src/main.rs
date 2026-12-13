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

#[cfg(any(unix, windows))]
fn configured_cdp_browser_binary(args: &[String]) -> Result<Option<PathBuf>, String> {
    let mut cli_binary = None;
    for (index, arg) in args.iter().enumerate() {
        if arg == "--cdp-browser-binary" {
            if cli_binary.is_some() {
                return Err("--cdp-browser-binary may be specified only once".into());
            }
            cli_binary = Some(
                args.get(index + 1)
                    .filter(|value| !value.is_empty() && !value.starts_with("--"))
                    .map(PathBuf::from)
                    .ok_or_else(|| "--cdp-browser-binary requires a path".to_string())?,
            );
        }
    }
    let binary =
        cli_binary.or_else(|| std::env::var_os("RB_DAEMON_CDP_BROWSER_BINARY").map(PathBuf::from));
    if binary
        .as_ref()
        .is_some_and(|path| path.as_os_str().is_empty())
    {
        return Err("RB_DAEMON_CDP_BROWSER_BINARY must not be empty".into());
    }
    // Fail closed on bare/relative names: a bare `chrome` would resolve through PATH at spawn time.
    if let Some(path) = binary.as_ref()
        && !path.is_absolute()
    {
        return Err(format!(
            "CDP browser binary must be an absolute path: {}",
            path.display()
        ));
    }
    Ok(binary)
}

#[cfg(any(unix, windows))]
fn daemon_auth(token: SecretToken, cdp_configured: bool) -> AuthContext {
    let mut capabilities = vec![
        Capability::GovernorRead,
        Capability::ParseSemantic,
        Capability::ReaderSanitize,
        Capability::WorkflowRun,
        Capability::SessionManage,
    ];
    if cdp_configured {
        capabilities.push(Capability::CdpNavigate);
    }
    AuthContext::new(token, capabilities)
}

#[cfg(any(unix, windows))]
fn daemon_state(
    auth: AuthContext,
    profile_root: PathBuf,
    worker_bin: Option<PathBuf>,
    cdp_browser_binary: Option<PathBuf>,
) -> Result<DaemonState, rb_core::profile::ProfileError> {
    match cdp_browser_binary {
        Some(binary) => DaemonState::new_with_cdp_launcher(auth, profile_root, worker_bin, binary),
        None => DaemonState::new(auth, profile_root, worker_bin),
    }
}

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

    #[cfg(any(unix, windows))]
    let cdp_browser_binary = match configured_cdp_browser_binary(&args) {
        Ok(binary) => binary,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    };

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

        let auth = daemon_auth(tok, cdp_browser_binary.is_some());
        let state = Arc::new(
            daemon_state(
                auth,
                parent.join("profiles"),
                find_sibling_worker_binary(),
                cdp_browser_binary.clone(),
            )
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

        let auth = daemon_auth(tok, cdp_browser_binary.is_some());
        let state = Arc::new(
            daemon_state(
                auth,
                bound_runtime.path().join("profiles"),
                find_sibling_worker_binary(),
                cdp_browser_binary.clone(),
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
        "Usage: rb-agent-daemon [--mcp-stdio | --socket <0700_dir/daemon.sock> | --pipe <\\\\.\\pipe\\rust-browser-id> --runtime-dir <dir>] [--cdp-browser-binary <path>]"
    );
}

#[cfg(all(test, any(unix, windows)))]
mod tests {
    use super::*;

    #[test]
    fn cdp_capability_is_added_only_for_configured_browser() {
        let token = SecretToken::generate().unwrap();
        assert!(!daemon_auth(token, false).has_capability(Capability::CdpNavigate));

        let token = SecretToken::generate().unwrap();
        assert!(daemon_auth(token, true).has_capability(Capability::CdpNavigate));
    }

    #[test]
    fn cdp_browser_argument_requires_one_path() {
        let path = if cfg!(windows) {
            r"C:\opt\chrome.exe"
        } else {
            "/opt/chrome"
        };
        assert_eq!(
            configured_cdp_browser_binary(&[
                "rb-agent-daemon".into(),
                "--cdp-browser-binary".into(),
                path.into()
            ])
            .unwrap(),
            Some(PathBuf::from(path))
        );
        assert!(
            configured_cdp_browser_binary(&[
                "rb-agent-daemon".into(),
                "--cdp-browser-binary".into()
            ])
            .is_err()
        );
    }

    #[test]
    fn cdp_browser_argument_rejects_bare_relative_name() {
        assert!(
            configured_cdp_browser_binary(&[
                "rb-agent-daemon".into(),
                "--cdp-browser-binary".into(),
                "chrome".into()
            ])
            .is_err()
        );
        assert!(
            configured_cdp_browser_binary(&[
                "rb-agent-daemon".into(),
                "--cdp-browser-binary".into(),
                "bin/chrome".into()
            ])
            .is_err()
        );
    }
}
