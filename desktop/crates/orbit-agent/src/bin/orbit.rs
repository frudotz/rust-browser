//! `orbit`: lets an agent use the Orbit that is open on this Mac.
//!
//!     orbit mcp                     an MCP server on stdin and stdout
//!     orbit call <tool> [json]      one call, for trying things by hand
//!     orbit tools                   what the tools are
//!
//! Orbit has to be running, with Settings › Agents › Let agents use Orbit on.

use std::process::ExitCode;

#[cfg(unix)]
use orbit_agent::{client::Client, mcp, protocol, tools};

const USAGE: &str = "\
Lets an agent use the Orbit that is open on this Mac.

Usage:
  orbit mcp                  Serve MCP on stdin and stdout. Add it to Claude Code with
                             claude mcp add orbit -- \"<path to this>\" mcp
  orbit call <tool> [json]   Call one tool, with its arguments as a JSON object
  orbit tools                List the tools
  orbit --version

Orbit has to be running, with Settings › Agents › Let agents use Orbit on.";

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match arguments.as_slice() {
        ["mcp"] => serve(),
        ["call", tool] => call(tool, "{}"),
        ["call", tool, json] => call(tool, json),
        ["tools"] => list(),
        ["--version" | "-V"] => {
            println!("orbit {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        ["help" | "--help" | "-h"] => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

#[cfg(unix)]
fn socket() -> Result<std::path::PathBuf, ExitCode> {
    protocol::socket_path().ok_or_else(|| {
        eprintln!("orbit: HOME isn't set, so Orbit's folder can't be found");
        ExitCode::FAILURE
    })
}

#[cfg(unix)]
fn serve() -> ExitCode {
    let socket = match socket() {
        Ok(socket) => socket,
        Err(code) => return code,
    };
    mcp::serve(socket, std::io::stdin().lock(), std::io::stdout());
    ExitCode::SUCCESS
}

#[cfg(unix)]
fn call(tool: &str, json: &str) -> ExitCode {
    let Some(found) = tools::find(tool) else {
        eprintln!("orbit: there is no tool called {tool:?}; `orbit tools` lists them");
        return ExitCode::from(2);
    };
    let arguments: serde_json::Value = match serde_json::from_str(json) {
        Ok(arguments @ serde_json::Value::Object(_)) => arguments,
        _ => {
            eprintln!("orbit: the arguments must be a JSON object, such as '{{\"url\": \"https://example.com\"}}'");
            return ExitCode::from(2);
        }
    };
    let socket = match socket() {
        Ok(socket) => socket,
        Err(code) => return code,
    };
    let outcome = Client::connect(&socket, "orbit call", env!("CARGO_PKG_VERSION"))
        .and_then(|client| client.call(found.name, arguments, found.timeout()));
    match outcome {
        Ok(answer) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&answer).unwrap_or_default()
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("orbit: {} ({})", error.message, error.code);
            ExitCode::FAILURE
        }
    }
}

#[cfg(unix)]
fn list() -> ExitCode {
    for tool in tools::TOOLS {
        println!("{:<13} {}", tool.name, tool.description);
    }
    ExitCode::SUCCESS
}

#[cfg(not(unix))]
fn serve() -> ExitCode {
    unsupported()
}

#[cfg(not(unix))]
fn call(_tool: &str, _json: &str) -> ExitCode {
    unsupported()
}

#[cfg(not(unix))]
fn list() -> ExitCode {
    unsupported()
}

#[cfg(not(unix))]
fn unsupported() -> ExitCode {
    eprintln!("orbit: Orbit runs on macOS");
    ExitCode::FAILURE
}
