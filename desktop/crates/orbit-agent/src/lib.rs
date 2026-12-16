//! How an agent outside Orbit reaches the browser.
//!
//! Orbit has no AI in it. When the person turns on Settings › Agents, it
//! listens on a Unix socket in its profile folder, and an agent such as
//! Claude Code runs `orbit mcp`, which speaks MCP to the agent and this
//! crate's [`protocol`] to Orbit. See `docs/agents.md`.
//!
//! - [`protocol`]: the lines both ends exchange, and where the socket is.
//! - [`socket`]: the checks both ends make on the socket and on each other.
//! - [`client`]: one connection to Orbit, for `orbit mcp` and `orbit call`.
//! - [`mcp`] and [`tools`]: the MCP server, and the tools it offers.

#[cfg(unix)]
pub mod client;
#[cfg(unix)]
pub mod mcp;
pub mod protocol;
#[cfg(unix)]
pub mod socket;
pub mod tools;
