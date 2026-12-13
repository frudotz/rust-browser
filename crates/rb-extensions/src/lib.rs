//! ADR-0007 Extension Runtime Security Policy & Chrome Replacement Index (CRI) Scorer.
//!
//! Enforces:
//! - Strict `CEF_RUNTIME_STYLE_CHROME` extension parity (zero permission-broadening Alloy shims).
//! - Manifest V3 only (`manifest_version == 3`); rejects MV2 and unapproved high-risk permissions.
//! - Deterministic SHA-256 directory digest over sorted relative paths (rejecting symlinks & traversal).
//! - Per-profile isolation: `ProfileKind::Human` only (`Agent` and `Ephemeral` profiles forbidden).
//! - Integrity-verified registry lockfile with constant-time MAC check (no unsigned `installed.json`).
//! - Update permission-diff quarantine gate (new host/API permissions require explicit human approval).
//! - Chrome Replacement Index (CRI) scoring with mandatory external security pass/fail gate.

pub mod cri;
pub mod crx3;
pub mod manifest;
pub mod registry;

use serde::{Deserialize, Serialize};

/// Runtime mode allowed for loading third-party browser extensions (ADR-0007).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExtensionRuntimeMode {
    /// Native CEF Chrome Style (`CEF_RUNTIME_STYLE_CHROME`) without manifest rewriting.
    CefChromeStyleNative,
    /// Disabled (mandatory for Agent & Ephemeral profiles).
    Disabled,
}
