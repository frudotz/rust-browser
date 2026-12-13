//! Core security primitives, network/SSRF policy, strict profile isolation,
//! external authorization policy, and authenticated capability-scoped IPC.

pub mod crypto;
pub mod ipc;
pub mod net_policy;
pub mod policy;
pub mod profile;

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

impl Default for SecurityInvariants {
    fn default() -> Self {
        Self {
            k2_snapshots_enabled: false,
            e3_process_per_site_default: false,
            alloy_shim_extensions_enabled: false,
            network_blitz_enabled: false,
            remote_debugging_tcp_port_enabled: false,
        }
    }
}
