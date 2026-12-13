//! Standalone `rb-agent-daemon` binary supporting `--mcp-stdio` and `--socket <path>`.

use std::io;
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::Arc;

#[cfg(unix)]
use rb_agent_daemon::{bind_and_serve_unix_socket, DaemonState};
#[cfg(unix)]
use rb_core::crypto::SecretToken;
#[cfg(unix)]
use rb_core::ipc::{bind_private_unix_socket, write_private_token_file, AuthContext, Capability};
use rb_mcp_server::McpServer;

fn find_sibling_worker() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let candidate = exe.parent()?.join("rb-parser-worker");
    candidate.is_file().then_some(candidate)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();

    if args.iter().any(|a| a == "--mcp-stdio") {
        let server = McpServer {
            worker_bin: find_sibling_worker(),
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
                Capability::SessionManage,
            ],
        );
        let state = Arc::new(
            DaemonState::new(auth, parent.join("profiles"), find_sibling_worker())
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

    eprintln!("Usage: rb-agent-daemon [--mcp-stdio | --socket <0700_dir/daemon.sock>]");
}
