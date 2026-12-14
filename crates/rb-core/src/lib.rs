//! Core security primitives, network/SSRF policy, strict profile isolation,
//! external authorization policy, and authenticated capability-scoped IPC.

pub mod crypto;
pub mod engine_router;
pub mod ipc;
pub mod net_policy;
pub mod policy;
pub mod profile;
#[cfg(windows)]
pub mod win_ipc;

use serde::{Deserialize, Serialize};

/// Functional optimization class tag required for all benchmark & telemetry reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FunctionalClass {
    /// Strict functional equivalence (zero user-visible state loss).
    ClassE,
    /// State-discarding / reload-based optimization (e.g., protected discard / Hot-Pool).
    ClassK,
    /// Network content/ad filtering (e.g., MV3 DNR / adblock-rust).
    ClassKFilter,
    /// Read-only lightweight document engine (Tier 1 Blitz, non-JS).
    ClassKReader,
}

/// Execution tier in the adaptive 3-tier architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EngineTier {
    /// Tier 0: OS-sandboxed semantic HTTP/HTML parser worker (no JS, no GPU).
    Tier0SemanticParser,
    /// Tier 1: OS-sandboxed lightweight document engine (Blitz; B4 gated).
    Tier1LightweightDoc,
    /// Tier 2: Sandboxed Chromium / CEF multi-process engine (default compatibility mode).
    Tier2Chromium,
}

/// Hard-coded safety invariants carried forward from Phase 0.2/0.3 security audits.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityInvariants {
    /// B2: K2 form/state snapshot protocol remains strictly DISABLED.
    pub k2_snapshots_enabled: bool,
    /// B3: E3 (--process-per-site) remains DISABLED by default.
    pub e3_process_per_site_default: bool,
    /// ADR-0007: Third-party Alloy shim extensions remain DISABLED.
    pub alloy_shim_extensions_enabled: bool,
    /// B4: Network-facing Blitz document engine remains DISABLED until B4 passes.
    pub network_blitz_enabled: bool,
    /// Production remote debugging TCP port must remain DISABLED.
    pub remote_debugging_tcp_port_enabled: bool,
}

/// Process-wide mutex serializing non-atomic pipe/FD creation (`pipe()` + `FD_CLOEXEC`)
/// with subprocess spawning across all workspace crates on Unix platforms without `pipe2`.
static SPAWN_FD_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Acquire the workspace-wide FD creation / subprocess spawn serialization lock.
///
/// Must be held around any non-atomic `pipe()` + `FD_CLOEXEC` sequence and around every
/// `std::process::Command::spawn()` call in the workspace so concurrent spawns across crates
/// (e.g. `rb-cdp` and `rb-parser-worker` inside `rb-agent-daemon`) cannot inherit private
/// descriptors before `FD_CLOEXEC` is applied.
pub fn acquire_spawn_fd_lock() -> std::sync::MutexGuard<'static, ()> {
    SPAWN_FD_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
