//! Profile-verified CEF 158 Chrome Style launch contract (ADR-0007 + ADR-0008).
//!
//! - `build_cef_launch_plan`: dry-run / inspection plan builder (accepts declarative `CefLaunchConfig`).
//! - `prepare_verified_cef_launch`: live launch preparation requiring an opaque
//!   `BoundEnforcementProxy` constructed from a real live `rb_net_proxy::EnforcementProxy` for
//!   `Agent`/`Ephemeral` profiles (M5), validating ALL arguments BEFORE materialization (MINOR #4),
//!   and materializing descriptor-pinned `0700`-dir / `0400`-file session copies on Unix while
//!   failing closed on unsupported non-Unix targets (M4).

use rb_core::net_policy::NetworkPolicy;
use rb_core::profile::{ProfileError, ProfileHandle, ProfileKind, ProfileManager};
use rb_extensions::ExtensionRuntimeMode;
use rb_extensions::registry::{ExtensionRegistry, RegistryError};
use rb_net_proxy::LocalEnforcementProxy;
use rb_storage::session::{
    ActiveSessionLease, RecoveryMode, SAFE_MODE_CRASH_THRESHOLD, SessionReadonlySummary,
    SessionStartupDecision, SessionStore,
};
use rb_storage::vault::{MasterKeyProvider, ProfileKeyFileProvider, VaultError};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;
use url::Url;

#[derive(Debug, Error)]
pub enum DesktopLaunchError {
    #[error("profile error: {0}")]
    Profile(#[from] ProfileError),
    #[error("extension registry error: {0}")]
    Registry(#[from] RegistryError),
    #[error("session storage error: {0}")]
    Storage(#[from] VaultError),
    #[error("extensions are strictly forbidden on {0:?} profiles (Human profiles only)")]
    ExtensionsForbiddenOnProfile(ProfileKind),
    #[error("extension registry profile does not match target launch profile")]
    RegistryProfileMismatch,
    #[error("non-Human profile {0:?} requires a live bound rb-net-proxy EnforcementProxy")]
    MissingProxyForNonHumanProfile(ProfileKind),
    #[error("invalid or disallowed start URL `{0}`")]
    InvalidStartUrl(String),
    #[error("disallowed Chromium launch argument `{0}`")]
    ForbiddenArgument(String),
    #[error("unsafe path for Chromium command line `{0}`")]
    UnsafePath(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Opaque handle holding a strong reference to a live `rb_net_proxy::LocalEnforcementProxy` (M5).
/// Cannot be fabricated from a port integer and keeps the proxy alive through launch & execution.
#[derive(Clone)]
pub struct BoundEnforcementProxy {
    proxy: Arc<LocalEnforcementProxy>,
}

impl std::fmt::Debug for BoundEnforcementProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoundEnforcementProxy")
            .field("port", &self.proxy.addr().port())
            .finish()
    }
}

impl BoundEnforcementProxy {
    /// Construct a verified proxy binding retaining ownership of a live `LocalEnforcementProxy`.
    pub fn from_live_proxy(proxy: Arc<LocalEnforcementProxy>) -> Self {
        Self { proxy }
    }

    pub fn port(&self) -> u16 {
        self.proxy.addr().port()
    }

    pub fn proxy(&self) -> &LocalEnforcementProxy {
        &self.proxy
    }
}

fn default_recovery_mode() -> RecoveryMode {
    RecoveryMode::Normal
}

/// Declarative configuration for dry-run launch plan inspection (`build_cef_launch_plan`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CefLaunchConfig {
    pub start_url: String,
    pub proxy_loopback_port: Option<u16>,
    pub lang: Option<String>,
    #[serde(default = "default_recovery_mode")]
    pub recovery_mode: RecoveryMode,
}

impl Default for CefLaunchConfig {
    fn default() -> Self {
        Self {
            start_url: "about:blank".to_string(),
            proxy_loopback_port: None,
            lang: None,
            recovery_mode: RecoveryMode::Normal,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CefLaunchPlan {
    /// `CefChromeStyleNative` for normal `Human` profiles; `Disabled` for `Agent`/`Ephemeral`
    /// OR when `recovery_mode == RecoveryMode::SafeModeLazyRestore` (MAJOR #2).
    pub runtime_mode: ExtensionRuntimeMode,
    pub recovery_mode: RecoveryMode,
    pub profile_kind: ProfileKind,
    pub user_data_dir: PathBuf,
    pub start_url: String,
    pub verified_extension_dirs: Vec<PathBuf>,
    pub args: Vec<String>,
}

/// Privacy-safe summary of session recovery metadata suitable for CLI JSON & Debug output
/// (strictly omits persisted tab URLs and page titles).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RedactedSessionSummary {
    pub session_generation: u64,
    pub recovery_mode: RecoveryMode,
    pub consecutive_unclean_exits: u32,
    pub saved_tab_count: usize,
}

impl RedactedSessionSummary {
    fn from_decision(decision: &SessionStartupDecision) -> Self {
        Self {
            session_generation: decision.session_generation,
            recovery_mode: decision.recovery_mode,
            consecutive_unclean_exits: decision.consecutive_unclean_exits,
            saved_tab_count: decision.tabs.len(),
        }
    }
}

/// One-shot staged CEF launch artifacts produced WITHOUT acquiring a live exclusive session lease
/// (intended for short-lived staging helpers that cannot supervise an external browser process).
/// Reads authenticated crash state read-only so repeated invocations never record false crashes.
#[derive(Debug, Clone, Serialize)]
pub struct StagedCefLaunch {
    pub plan: CefLaunchPlan,
    pub runtime_session_dir: Option<PathBuf>,
    pub readonly_session_summary: Option<SessionReadonlySummary>,
    pub session_lease_held: bool,
}

impl StagedCefLaunch {
    pub fn cleanup(&self) -> std::io::Result<()> {
        cleanup_runtime_session_dir(self.runtime_session_dir.as_deref())
    }
}

#[derive(Serialize)]
pub struct PreparedCefLaunch {
    pub plan: CefLaunchPlan,
    /// Per-session materialized runtime extensions directory (`0700` dirs / `0400` immutable files)
    /// isolating Chromium `_metadata/generated_indexed_rulesets/` writes from the immutable golden
    /// store. Note: writable by the same OS UID for Chromium `_metadata` creation.
    pub runtime_session_dir: Option<PathBuf>,
    /// Privacy-redacted crash-recovery summary safe for JSON & Debug output (zero tab URLs/titles).
    pub session_summary: Option<RedactedSessionSummary>,
    /// True when this launch holds an active exclusive OS session lease (`ProfileKind::Human`).
    pub session_lease_held: bool,
    /// Full authenticated crash-recovery startup decision for in-process shell restoration ONLY.
    /// Explicitly excluded from `Serialize` and `Debug` to prevent leaking private tab URLs/titles.
    #[serde(skip)]
    session_startup: Option<SessionStartupDecision>,
    /// Retained strong reference to the live enforcement proxy so it stays bound throughout
    /// browser execution until `PreparedCefLaunch` is dropped (M5).
    #[serde(skip)]
    _bound_proxy: Option<BoundEnforcementProxy>,
    /// Exclusive live session lease held for the lifetime of a `Human` browser process.
    /// Dropping without calling [`Self::mark_clean_shutdown`] records an unclean exit on next start.
    #[serde(skip)]
    session_lease: Option<ActiveSessionLease>,
    /// Original already-authenticated [`SessionStore`] bound to this launch's `MasterKeyProvider`
    /// so [`Self::mark_clean_shutdown`] can never reopen storage under a different provider (M5).
    #[serde(skip)]
    session_store: Option<SessionStore>,
}

impl std::fmt::Debug for PreparedCefLaunch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedCefLaunch")
            .field("runtime_mode", &self.plan.runtime_mode)
            .field("recovery_mode", &self.plan.recovery_mode)
            .field("profile_kind", &self.plan.profile_kind)
            .field(
                "start_url",
                &NetworkPolicy::default().sanitize_url_for_log(&self.plan.start_url),
            )
            .field("extension_count", &self.plan.verified_extension_dirs.len())
            .field("arg_count", &self.plan.args.len())
            .field(
                "has_runtime_session_dir",
                &self.runtime_session_dir.is_some(),
            )
            .field("session_summary", &self.session_summary)
            .field("has_bound_proxy", &self._bound_proxy.is_some())
            .field("session_lease_held", &self.session_lease_held)
            .finish()
    }
}

fn cleanup_runtime_session_dir(dir: Option<&Path>) -> std::io::Result<()> {
    let Some(dir) = dir else {
        return Ok(());
    };
    if !dir.exists() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700));
            if let Ok(rd) = std::fs::read_dir(&d) {
                for e in rd.flatten() {
                    let p = e.path();
                    if let Ok(md) = std::fs::symlink_metadata(&p) {
                        if md.file_type().is_symlink() {
                            continue;
                        }
                        if md.is_dir() {
                            stack.push(p);
                        } else {
                            let _ = std::fs::set_permissions(
                                &p,
                                std::fs::Permissions::from_mode(0o600),
                            );
                        }
                    }
                }
            }
        }
    }
    std::fs::remove_dir_all(dir)
}

impl PreparedCefLaunch {
    pub fn bound_proxy(&self) -> Option<&LocalEnforcementProxy> {
        self._bound_proxy.as_ref().map(BoundEnforcementProxy::proxy)
    }

    pub fn session_lease(&self) -> Option<&ActiveSessionLease> {
        self.session_lease.as_ref()
    }

    /// Access the full authenticated startup decision (including restored tab metadata) in-process.
    pub fn session_startup(&self) -> Option<&SessionStartupDecision> {
        self.session_startup.as_ref()
    }

    /// Persist a clean browser exit, resetting the crash-loop counter and releasing the exclusive
    /// session lease through the ORIGINAL already-authenticated [`SessionStore`] bound at launch
    /// (prevents switching [`MasterKeyProvider`] or creating unwanted keyfiles at shutdown — M5).
    pub fn mark_clean_shutdown(
        mut self,
        profile: &ProfileHandle,
    ) -> Result<(), DesktopLaunchError> {
        if let (Some(store), Some(lease)) = (self.session_store.take(), self.session_lease.take()) {
            self.session_lease_held = false;
            ProfileManager::authorize_access(profile, store.profile())?;
            store.mark_clean_shutdown(lease)?;
        }
        Ok(())
    }

    /// Explicitly remove the per-session materialized runtime extensions directory after CEF exits.
    pub fn cleanup(&self) -> std::io::Result<()> {
        cleanup_runtime_session_dir(self.runtime_session_dir.as_deref())
    }
}

fn validate_start_url(raw: &str) -> Result<String, DesktopLaunchError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(DesktopLaunchError::InvalidStartUrl(raw.to_string()));
    }
    if trimmed == "about:blank" {
        return Ok("about:blank".to_string());
    }
    let parsed =
        Url::parse(trimmed).map_err(|_| DesktopLaunchError::InvalidStartUrl(raw.to_string()))?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return Err(DesktopLaunchError::InvalidStartUrl(raw.to_string()));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DesktopLaunchError::InvalidStartUrl(raw.to_string()));
    }
    if parsed.host_str().is_none() {
        return Err(DesktopLaunchError::InvalidStartUrl(raw.to_string()));
    }
    Ok(parsed.to_string())
}

fn validate_lang_tag(lang: &str) -> Result<String, DesktopLaunchError> {
    let trimmed = lang.trim();
    if trimmed.is_empty()
        || trimmed.len() > 16
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(DesktopLaunchError::ForbiddenArgument(format!(
            "--lang={lang}"
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_cli_path(path: &Path, forbid_comma: bool) -> Result<String, DesktopLaunchError> {
    let Some(s) = path.to_str() else {
        return Err(DesktopLaunchError::UnsafePath(path.display().to_string()));
    };
    if s.is_empty() || s.bytes().any(|b| b < 0x20 || b == 0x7f) || (forbid_comma && s.contains(','))
    {
        return Err(DesktopLaunchError::UnsafePath(s.to_string()));
    }
    Ok(s.to_string())
}

fn build_plan_from_validated(
    profile: &ProfileHandle,
    user_data_str: &str,
    mut start_url: String,
    safe_lang: Option<String>,
    proxy_port: Option<u16>,
    mut verified_extension_dirs: Vec<PathBuf>,
    recovery_mode: RecoveryMode,
) -> Result<CefLaunchPlan, DesktopLaunchError> {
    let mut args = vec![
        format!("--user-data-dir={user_data_str}"),
        "--rb-runtime-style=chrome".to_string(),
        "--enable-strict-mixed-content-checking".to_string(),
        "--no-first-run".to_string(),
        "--no-default-browser-check".to_string(),
    ];

    if let Some(lang) = safe_lang {
        args.push(format!("--lang={lang}"));
    }

    let runtime_mode = match profile.kind() {
        ProfileKind::Human => {
            if let Some(port) = proxy_port {
                args.push(format!("--proxy-server=http://127.0.0.1:{port}"));
                args.push("--proxy-bypass-list=<-loopback>".to_string());
            }
            if recovery_mode == RecoveryMode::SafeModeLazyRestore {
                // Enforce crash-loop safe mode: suppress extension loading AND prevent auto-loading
                // crashing startup URLs (tabs remain explicitly suspended until human selection).
                verified_extension_dirs.clear();
                start_url = "about:blank".to_string();
                args.push("--disable-extensions".to_string());
                ExtensionRuntimeMode::Disabled
            } else {
                if !verified_extension_dirs.is_empty() {
                    let mut joined = Vec::with_capacity(verified_extension_dirs.len());
                    for d in &verified_extension_dirs {
                        joined.push(validate_cli_path(d, true)?);
                    }
                    args.push(format!("--load-extension={}", joined.join(",")));
                }
                ExtensionRuntimeMode::CefChromeStyleNative
            }
        }
        kind @ (ProfileKind::Agent | ProfileKind::Ephemeral) => {
            let Some(port) = proxy_port.filter(|&p| p != 0) else {
                return Err(DesktopLaunchError::MissingProxyForNonHumanProfile(kind));
            };
            // Exact rb-cdp B1 #2 proxy + DNS + QUIC + WebRTC + DoH escape lockdown parity (M5):
            args.push("--disable-extensions".to_string());
            args.push(format!("--proxy-server=http://127.0.0.1:{port}"));
            args.push("--proxy-bypass-list=<-loopback>".to_string());
            args.push("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".to_string());
            args.push("--disable-quic".to_string());
            args.push("--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_string());
            args.push("--disable-features=AsyncDns,DnsOverHttps".to_string());
            args.push("--disable-background-networking".to_string());
            args.push("--disable-component-update".to_string());
            args.push("--disable-sync".to_string());
            args.push("--disable-domain-reliability".to_string());
            ExtensionRuntimeMode::Disabled
        }
    };

    Ok(CefLaunchPlan {
        runtime_mode,
        recovery_mode,
        profile_kind: profile.kind(),
        user_data_dir: profile.data_dir().to_path_buf(),
        start_url,
        verified_extension_dirs,
        args,
    })
}

/// Build a read-only dry-run CEF 158 Chrome Style launch plan for inspection.
/// For live launches, use [`prepare_verified_cef_launch`] which requires a live [`BoundEnforcementProxy`]
/// for non-Human profiles and materializes per-session runtime extension copies.
pub fn build_cef_launch_plan(
    profile: &ProfileHandle,
    registry: Option<&ExtensionRegistry>,
    cfg: &CefLaunchConfig,
) -> Result<CefLaunchPlan, DesktopLaunchError> {
    profile.verify_directory_identity()?;
    let start_url = validate_start_url(&cfg.start_url)?;
    let user_data_str = validate_cli_path(profile.data_dir(), false)?;
    let safe_lang = cfg.lang.as_deref().map(validate_lang_tag).transpose()?;
    if cfg.proxy_loopback_port == Some(0) {
        return Err(DesktopLaunchError::ForbiddenArgument(
            "--proxy-server port 0".into(),
        ));
    }

    let verified_dirs = match profile.kind() {
        ProfileKind::Human => {
            if cfg.recovery_mode == RecoveryMode::SafeModeLazyRestore {
                Vec::new()
            } else if let Some(reg) = registry {
                if reg.profile().kind() != ProfileKind::Human
                    || reg.profile().data_dir() != profile.data_dir()
                {
                    return Err(DesktopLaunchError::RegistryProfileMismatch);
                }
                reg.verified_active_dirs()?
            } else {
                Vec::new()
            }
        }
        kind @ (ProfileKind::Agent | ProfileKind::Ephemeral) => {
            if registry.is_some() {
                return Err(DesktopLaunchError::ExtensionsForbiddenOnProfile(kind));
            }
            if cfg.proxy_loopback_port.is_none() {
                return Err(DesktopLaunchError::MissingProxyForNonHumanProfile(kind));
            }
            Vec::new()
        }
    };
    build_plan_from_validated(
        profile,
        &user_data_str,
        start_url,
        safe_lang,
        cfg.proxy_loopback_port,
        verified_dirs,
        cfg.recovery_mode,
    )
}

fn combine_recovery_mode(authenticated: RecoveryMode, requested: RecoveryMode) -> RecoveryMode {
    match (authenticated, requested) {
        (RecoveryMode::SafeModeLazyRestore, _) | (_, RecoveryMode::SafeModeLazyRestore) => {
            RecoveryMode::SafeModeLazyRestore
        }
        (RecoveryMode::CrashRestore, _) | (_, RecoveryMode::CrashRestore) => {
            RecoveryMode::CrashRestore
        }
        (RecoveryMode::Normal, RecoveryMode::Normal) => RecoveryMode::Normal,
    }
}

/// Prepare a live CEF 158 Chrome Style launch session:
/// - For `ProfileKind::Human`, automatically opens [`SessionStore`] and invokes
///   [`SessionStore::begin_session`] so the authenticated crash-loop circuit breaker cannot be
///   bypassed by live callers (MAJOR #2).
/// - Holds the exclusive [`ActiveSessionLease`] on [`PreparedCefLaunch`] until
///   [`PreparedCefLaunch::mark_clean_shutdown`] is invoked (or drop records an unclean exit).
pub fn prepare_verified_cef_launch(
    profile: &ProfileHandle,
    registry: Option<&ExtensionRegistry>,
    start_url_raw: &str,
    lang: Option<&str>,
    bound_proxy: Option<&BoundEnforcementProxy>,
) -> Result<PreparedCefLaunch, DesktopLaunchError> {
    prepare_verified_cef_launch_with_recovery(
        profile,
        registry,
        start_url_raw,
        lang,
        bound_proxy,
        RecoveryMode::Normal,
    )
}

/// Prepare a live CEF 158 Chrome Style launch session with an optional explicit recovery floor:
/// - For `ProfileKind::Human`, always executes [`SessionStore::begin_session`] and enforces the
///   stricter of the authenticated recovery decision and `requested_recovery_mode` (so callers
///   can request safe mode explicitly, e.g. via CLI/Shift, but can NEVER downgrade an
///   authenticated `SafeModeLazyRestore` decision).
/// - When effective recovery is `SafeModeLazyRestore`, suppresses extension materialization and
///   loading (`--disable-extensions`, `ExtensionRuntimeMode::Disabled`) and forces
///   `start_url = "about:blank"` so crashed tabs/extensions cannot auto-loop.
pub fn prepare_verified_cef_launch_with_recovery(
    profile: &ProfileHandle,
    registry: Option<&ExtensionRegistry>,
    start_url_raw: &str,
    lang: Option<&str>,
    bound_proxy: Option<&BoundEnforcementProxy>,
    requested_recovery_mode: RecoveryMode,
) -> Result<PreparedCefLaunch, DesktopLaunchError> {
    prepare_verified_cef_launch_with_provider(
        profile,
        registry,
        start_url_raw,
        lang,
        bound_proxy,
        requested_recovery_mode,
        &ProfileKeyFileProvider,
    )
}

/// Prepare a live CEF 158 Chrome Style launch session using an explicit [`MasterKeyProvider`]
/// (e.g. `OsProtectedKeyProvider` / `WindowsDpapiKeyProvider` / `MacOsKeychainKeyProvider`).
pub fn prepare_verified_cef_launch_with_provider(
    profile: &ProfileHandle,
    registry: Option<&ExtensionRegistry>,
    start_url_raw: &str,
    lang: Option<&str>,
    bound_proxy: Option<&BoundEnforcementProxy>,
    requested_recovery_mode: RecoveryMode,
    key_provider: &dyn MasterKeyProvider,
) -> Result<PreparedCefLaunch, DesktopLaunchError> {
    // 1. Validate EVERY input BEFORE opening session state or creating any session directory (MINOR #4).
    profile.verify_directory_identity()?;
    let start_url = validate_start_url(start_url_raw)?;
    let user_data_str = validate_cli_path(profile.data_dir(), false)?;
    let safe_lang = lang.map(validate_lang_tag).transpose()?;
    let proxy_port = bound_proxy.map(BoundEnforcementProxy::port);
    if proxy_port == Some(0) {
        return Err(DesktopLaunchError::ForbiddenArgument(
            "--proxy-server port 0".into(),
        ));
    }

    match profile.kind() {
        ProfileKind::Human => {
            if let Some(reg) = registry
                && (reg.profile().kind() != ProfileKind::Human
                    || reg.profile().data_dir() != profile.data_dir())
            {
                return Err(DesktopLaunchError::RegistryProfileMismatch);
            }
        }
        kind @ (ProfileKind::Agent | ProfileKind::Ephemeral) => {
            if registry.is_some() {
                return Err(DesktopLaunchError::ExtensionsForbiddenOnProfile(kind));
            }
            if proxy_port.is_none() {
                return Err(DesktopLaunchError::MissingProxyForNonHumanProfile(kind));
            }
        }
    }

    // 2. For Human profiles, acquire the exclusive authenticated SessionStore lease and enforce
    //    the crash-loop circuit breaker (never downgrade SafeModeLazyRestore!).
    let (session_store, session_lease, session_startup, session_summary, effective_recovery) =
        if profile.kind() == ProfileKind::Human {
            let store = SessionStore::open(profile.clone(), key_provider)?;
            let (lease, mut decision) = store.begin_session()?;
            let effective = combine_recovery_mode(decision.recovery_mode, requested_recovery_mode);
            // Synchronize the startup decision's recovery_mode with the effective mode so
            // downstream shell restoration (e.g. CompanionShellState::restore_from_session_startup)
            // never eagerly restores tabs when SafeModeLazyRestore was explicitly requested!
            decision.recovery_mode = effective;
            let summary = RedactedSessionSummary::from_decision(&decision);
            (
                Some(store),
                Some(lease),
                Some(decision),
                Some(summary),
                effective,
            )
        } else {
            (None, None, None, None, requested_recovery_mode)
        };

    // 3. Materialize verified runtime extensions (suppressed completely in SafeModeLazyRestore!).
    let (session_dir, runtime_dirs) = match (profile.kind(), registry, effective_recovery) {
        (ProfileKind::Human, Some(reg), mode) if mode != RecoveryMode::SafeModeLazyRestore => {
            reg.materialize_verified_runtime_extensions()?
        }
        _ => (None, Vec::new()),
    };

    // 4. Build final plan; clean up session directory if any post-materialization check fails.
    match build_plan_from_validated(
        profile,
        &user_data_str,
        start_url,
        safe_lang,
        proxy_port,
        runtime_dirs,
        effective_recovery,
    ) {
        Ok(plan) => Ok(PreparedCefLaunch {
            plan,
            runtime_session_dir: session_dir,
            session_summary,
            session_lease_held: session_lease.is_some(),
            session_startup,
            _bound_proxy: bound_proxy.cloned(),
            session_lease,
            session_store,
        }),
        Err(e) => {
            let _ = cleanup_runtime_session_dir(session_dir.as_deref());
            Err(e)
        }
    }
}

/// Stage verified CEF launch artifacts for a short-lived one-shot helper WITHOUT acquiring or
/// mutating the live `SessionStore` lease.
///
/// Inspects authenticated crash state read-only via [`SessionStore::inspect_readonly_summary`] so:
/// - Repeated staging calls NEVER record false crashes;
/// - Profiles already in `SafeModeLazyRestore` still suppress extensions and force `about:blank`.
pub fn stage_cef_launch_without_lease(
    profile: &ProfileHandle,
    registry: Option<&ExtensionRegistry>,
    start_url_raw: &str,
    lang: Option<&str>,
    bound_proxy: Option<&BoundEnforcementProxy>,
    requested_recovery_mode: RecoveryMode,
) -> Result<StagedCefLaunch, DesktopLaunchError> {
    profile.verify_directory_identity()?;
    let start_url = validate_start_url(start_url_raw)?;
    let user_data_str = validate_cli_path(profile.data_dir(), false)?;
    let safe_lang = lang.map(validate_lang_tag).transpose()?;
    let proxy_port = bound_proxy.map(BoundEnforcementProxy::port);
    if proxy_port == Some(0) {
        return Err(DesktopLaunchError::ForbiddenArgument(
            "--proxy-server port 0".into(),
        ));
    }

    match profile.kind() {
        ProfileKind::Human => {
            if let Some(reg) = registry
                && (reg.profile().kind() != ProfileKind::Human
                    || reg.profile().data_dir() != profile.data_dir())
            {
                return Err(DesktopLaunchError::RegistryProfileMismatch);
            }
        }
        kind @ (ProfileKind::Agent | ProfileKind::Ephemeral) => {
            if registry.is_some() {
                return Err(DesktopLaunchError::ExtensionsForbiddenOnProfile(kind));
            }
            if proxy_port.is_none() {
                return Err(DesktopLaunchError::MissingProxyForNonHumanProfile(kind));
            }
        }
    }

    let (readonly_summary, effective_recovery) = if profile.kind() == ProfileKind::Human {
        let summary = SessionStore::inspect_readonly_summary(profile, &ProfileKeyFileProvider)?;
        let projected_unclean = if summary.startup_in_progress {
            summary.consecutive_unclean_exits.saturating_add(1)
        } else {
            summary.consecutive_unclean_exits
        };
        let inspected_mode =
            if summary.safe_mode_active || projected_unclean >= SAFE_MODE_CRASH_THRESHOLD {
                RecoveryMode::SafeModeLazyRestore
            } else if projected_unclean > 0 {
                RecoveryMode::CrashRestore
            } else {
                RecoveryMode::Normal
            };
        (
            Some(summary),
            combine_recovery_mode(inspected_mode, requested_recovery_mode),
        )
    } else {
        (None, requested_recovery_mode)
    };

    let (session_dir, runtime_dirs) = match (profile.kind(), registry, effective_recovery) {
        (ProfileKind::Human, Some(reg), mode) if mode != RecoveryMode::SafeModeLazyRestore => {
            reg.materialize_verified_runtime_extensions()?
        }
        _ => (None, Vec::new()),
    };

    match build_plan_from_validated(
        profile,
        &user_data_str,
        start_url,
        safe_lang,
        proxy_port,
        runtime_dirs,
        effective_recovery,
    ) {
        Ok(plan) => Ok(StagedCefLaunch {
            plan,
            runtime_session_dir: session_dir,
            readonly_session_summary: readonly_summary,
            session_lease_held: false,
        }),
        Err(e) => {
            let _ = cleanup_runtime_session_dir(session_dir.as_deref());
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rb_core::net_policy::NetworkPolicy;
    use rb_core::profile::ProfileManager;
    use rb_extensions::manifest::ManifestPolicy;
    use rb_net_proxy::ProxyConfig;
    use rb_net_proxy::filter::ContentFilter;
    use std::fs;

    #[test]
    fn wires_verified_human_extensions_and_locks_down_agent_profiles() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path()).unwrap();

        let human = mgr.open_or_create(ProfileKind::Human, "primary").unwrap();
        let human_other = mgr.open_or_create(ProfileKind::Human, "secondary").unwrap();
        let agent = mgr.open_or_create(ProfileKind::Agent, "bot1").unwrap();

        let key = ExtensionRegistry::load_or_create_profile_key(&human).unwrap();
        let mut reg = ExtensionRegistry::open(human.clone(), key).unwrap();

        let ext_src = tmp.path().join("dnr-ext");
        fs::create_dir_all(&ext_src).unwrap();
        fs::write(
            ext_src.join("manifest.json"),
            r#"{"manifest_version":3,"name":"Dnr","version":"1.0.0","permissions":["declarativeNetRequest"]}"#,
        )
        .unwrap();
        let staged = reg
            .install("dnr-ext", &ext_src, &ManifestPolicy::default())
            .unwrap();
        let digest = match &staged.state {
            rb_extensions::registry::InstallState::QuarantinedPendingHumanApproval(q) => {
                q.staged_digest.clone()
            }
            other => panic!("expected initial install quarantine, got {other:?}"),
        };
        let installed = reg.approve_quarantined_update("dnr-ext", &digest).unwrap();

        // 1. Human dry-run plan wires verified extension path and Chrome Style
        let plan = build_cef_launch_plan(
            &human,
            Some(&reg),
            &CefLaunchConfig {
                start_url: "https://example.com".into(),
                proxy_loopback_port: None,
                lang: Some("tr".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            plan.runtime_mode,
            ExtensionRuntimeMode::CefChromeStyleNative
        );
        assert_eq!(plan.verified_extension_dirs, vec![installed.dir.clone()]);
        assert!(plan.args.iter().any(|a| a == "--rb-runtime-style=chrome"));
        assert!(plan.args.iter().any(|a| a.starts_with("--load-extension=")));
        assert!(!plan.args.iter().any(|a| a.contains("--no-sandbox")));

        // 2. Cross-profile registry mismatch MUST fail closed!
        assert!(matches!(
            build_cef_launch_plan(&human_other, Some(&reg), &CefLaunchConfig::default()),
            Err(DesktopLaunchError::RegistryProfileMismatch)
        ));

        // 3. Agent profile with registry MUST fail closed!
        assert!(matches!(
            build_cef_launch_plan(
                &agent,
                Some(&reg),
                &CefLaunchConfig {
                    proxy_loopback_port: Some(18080),
                    ..Default::default()
                }
            ),
            Err(DesktopLaunchError::ExtensionsForbiddenOnProfile(
                ProfileKind::Agent
            ))
        ));

        // 4. Agent profile without proxy MUST fail closed!
        assert!(matches!(
            prepare_verified_cef_launch(&agent, None, "https://example.com", None, None),
            Err(DesktopLaunchError::MissingProxyForNonHumanProfile(
                ProfileKind::Agent
            ))
        ));

        // 5. Agent live launch with REAL BoundEnforcementProxy retains live Arc + full rb-cdp parity (M5, MINOR #6)
        let live_proxy = Arc::new(
            LocalEnforcementProxy::start(
                ProxyConfig {
                    net_policy: NetworkPolicy::default(),
                    ..Default::default()
                },
                ContentFilter::empty(),
            )
            .unwrap(),
        );
        let bound = BoundEnforcementProxy::from_live_proxy(Arc::clone(&live_proxy));
        let agent_prepared =
            prepare_verified_cef_launch(&agent, None, "https://example.com", None, Some(&bound))
                .unwrap();
        drop(bound);
        drop(live_proxy);
        assert!(agent_prepared.bound_proxy().is_some());
        assert_eq!(
            agent_prepared.plan.runtime_mode,
            ExtensionRuntimeMode::Disabled
        );
        assert!(agent_prepared.plan.verified_extension_dirs.is_empty());
        assert!(
            agent_prepared
                .plan
                .args
                .iter()
                .any(|a| a == "--disable-extensions")
        );
        assert!(
            agent_prepared
                .plan
                .args
                .iter()
                .any(|a| a == "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1")
        );
        assert!(
            agent_prepared
                .plan
                .args
                .iter()
                .any(|a| a == "--force-webrtc-ip-handling-policy=disable_non_proxied_udp")
        );
        assert!(
            agent_prepared
                .plan
                .args
                .iter()
                .any(|a| a == "--disable-features=AsyncDns,DnsOverHttps")
        );
        let expected_port = agent_prepared.bound_proxy().unwrap().addr().port();
        assert!(
            agent_prepared
                .plan
                .args
                .iter()
                .any(|a| a == &format!("--proxy-server=http://127.0.0.1:{expected_port}"))
        );

        // 6. Invalid start URL rejected BEFORE materialization (zero leaked session dirs — MINOR #4)!
        assert!(matches!(
            prepare_verified_cef_launch(&human, Some(&reg), "file:///etc/passwd", None, None),
            Err(DesktopLaunchError::InvalidStartUrl(_))
        ));
        assert!(!human.data_dir().join("runtime_extensions").exists());

        // 7. Live materialized launch on Unix isolates Chromium _metadata writes & cleans up cleanly!
        #[cfg(unix)]
        {
            let prepared = prepare_verified_cef_launch(
                &human,
                Some(&reg),
                "https://example.com",
                Some("en"),
                None,
            )
            .unwrap();
            assert!(prepared.runtime_session_dir.is_some());
            let rt_ext_dir = &prepared.plan.verified_extension_dirs[0];
            assert_ne!(rt_ext_dir, &installed.dir);
            fs::create_dir_all(rt_ext_dir.join("_metadata/generated_indexed_rulesets")).unwrap();
            fs::write(
                rt_ext_dir.join("_metadata/generated_indexed_rulesets/_ruleset1"),
                b"indexed",
            )
            .unwrap();
            assert_eq!(reg.verified_active_dirs().unwrap(), vec![installed.dir]);
            prepared.cleanup().unwrap();
            assert!(!prepared.runtime_session_dir.as_ref().unwrap().exists());
            prepared.mark_clean_shutdown(&human).unwrap();
        }

        // 8. SafeModeLazyRestore MUST suppress Human extension loading and force about:blank (MAJOR #2)!
        let safe_prepared = prepare_verified_cef_launch_with_recovery(
            &human,
            Some(&reg),
            "https://crashing.example/",
            Some("tr"),
            None,
            RecoveryMode::SafeModeLazyRestore,
        )
        .unwrap();
        assert_eq!(
            safe_prepared.plan.runtime_mode,
            ExtensionRuntimeMode::Disabled
        );
        assert_eq!(
            safe_prepared.plan.recovery_mode,
            RecoveryMode::SafeModeLazyRestore
        );
        assert_eq!(safe_prepared.plan.start_url, "about:blank");
        assert!(safe_prepared.plan.verified_extension_dirs.is_empty());
        assert!(safe_prepared.runtime_session_dir.is_none());
        assert!(
            safe_prepared
                .plan
                .args
                .iter()
                .any(|a| a == "--disable-extensions")
        );
        assert!(
            !safe_prepared
                .plan
                .args
                .iter()
                .any(|a| a.starts_with("--load-extension="))
        );
        safe_prepared.mark_clean_shutdown(&human).unwrap();

        // On non-Unix, live runtime materialization fails closed explicitly (M4)!
        #[cfg(not(unix))]
        {
            assert!(matches!(
                prepare_verified_cef_launch(
                    &human,
                    Some(&reg),
                    "https://example.com",
                    Some("en"),
                    None,
                ),
                Err(DesktopLaunchError::Registry(
                    RegistryError::UnsupportedPlatform(_)
                ))
            ));
        }
    }

    #[test]
    fn live_prepare_automatically_enters_safe_mode_after_three_crashes() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path()).unwrap();
        let human = mgr.open_or_create(ProfileKind::Human, "crash-e2e").unwrap();
        let key = ExtensionRegistry::load_or_create_profile_key(&human).unwrap();
        let mut reg = ExtensionRegistry::open(human.clone(), key).unwrap();

        let ext_src = tmp.path().join("crash-ext");
        fs::create_dir_all(&ext_src).unwrap();
        fs::write(
            ext_src.join("manifest.json"),
            r#"{"manifest_version":3,"name":"CrashExt","version":"1.0.0","permissions":["declarativeNetRequest"]}"#,
        )
        .unwrap();
        let staged = reg
            .install("crash-ext", &ext_src, &ManifestPolicy::default())
            .unwrap();
        let digest = match staged.state {
            rb_extensions::registry::InstallState::QuarantinedPendingHumanApproval(q) => {
                q.staged_digest.clone()
            }
            other => panic!("expected initial install quarantine, got {other:?}"),
        };
        reg.approve_quarantined_update("crash-ext", &digest)
            .unwrap();

        // Simulate 3 consecutive crashes on live Human launches (dropping PreparedCefLaunch
        // without calling mark_clean_shutdown), saving a sensitive tab on launch #1 to verify
        // both privacy redaction and explicit safe-mode tab suspension!
        for attempt in 1..=3 {
            let launched = prepare_verified_cef_launch(
                &human,
                None,
                "https://crashing.example/",
                Some("en"),
                None,
            )
            .unwrap();
            assert_eq!(
                launched
                    .session_startup()
                    .unwrap()
                    .consecutive_unclean_exits,
                attempt - 1
            );
            assert!(launched.session_lease().is_some());
            assert!(launched.session_lease_held);
            if attempt == 1 {
                let store = SessionStore::open(human.clone(), &ProfileKeyFileProvider).unwrap();
                store
                    .save_tabs(
                        launched.session_lease().unwrap(),
                        &[(
                            "https://private.example/secret-report",
                            "Confidential Medical Record",
                            false,
                        )],
                        Some(0),
                    )
                    .unwrap();
            }
            // Concurrent second live launch on the SAME profile MUST fail closed with SessionAlreadyActive!
            assert!(matches!(
                prepare_verified_cef_launch(&human, None, "https://example.com/", None, None),
                Err(DesktopLaunchError::Storage(
                    VaultError::SessionAlreadyActive
                ))
            ));
            // Drop without clean shutdown -> simulates sudden crash.
            drop(launched);
        }

        // 4th live launch via standard prepare_verified_cef_launch (even with an active extension
        // registry AND a non-blank URL!) MUST automatically escalate to SafeModeLazyRestore,
        // suppress extension materialization & loading, and force start_url = "about:blank"!
        let fourth = prepare_verified_cef_launch(
            &human,
            Some(&reg),
            "https://crashing.example/",
            Some("tr"),
            None,
        )
        .unwrap();
        let startup = fourth.session_startup().unwrap();
        assert_eq!(startup.consecutive_unclean_exits, 3);
        assert_eq!(startup.recovery_mode, RecoveryMode::SafeModeLazyRestore);
        assert_eq!(startup.tabs.len(), 1);
        assert_eq!(fourth.plan.recovery_mode, RecoveryMode::SafeModeLazyRestore);
        assert_eq!(fourth.plan.runtime_mode, ExtensionRuntimeMode::Disabled);
        assert_eq!(fourth.plan.start_url, "about:blank");
        assert!(fourth.plan.verified_extension_dirs.is_empty());
        assert!(fourth.runtime_session_dir.is_none());
        assert!(fourth.plan.args.iter().any(|a| a == "--disable-extensions"));
        assert!(
            !fourth
                .plan
                .args
                .iter()
                .any(|a| a.starts_with("--load-extension="))
        );
        // Privacy redaction check: NEITHER JSON serialization NOR Debug output may expose saved
        // tab URLs or titles!
        let serialized_json = serde_json::to_string(&fourth).unwrap();
        let debug_str = format!("{fourth:?}");
        for forbidden in ["private.example", "secret-report", "Confidential"] {
            assert!(
                !serialized_json.contains(forbidden),
                "JSON leaked `{forbidden}`"
            );
            assert!(
                !debug_str.contains(forbidden),
                "Debug output leaked `{forbidden}`"
            );
        }
        assert_eq!(fourth.session_summary.as_ref().unwrap().saved_tab_count, 1);

        // Clean shutdown resets the crash counter so the subsequent launch returns to Normal.
        fourth.mark_clean_shutdown(&human).unwrap();

        // Explicit SafeModeLazyRestore over a normal startup (consecutive_unclean_exits == 0)
        // MUST synchronize decision.recovery_mode so CompanionShellState keeps every restored tab
        // explicitly suspended instead of eagerly restoring tabs!
        let explicit_safe = prepare_verified_cef_launch_with_recovery(
            &human,
            Some(&reg),
            "https://example.com/",
            Some("tr"),
            None,
            RecoveryMode::SafeModeLazyRestore,
        )
        .unwrap();
        let explicit_decision = explicit_safe.session_startup().unwrap();
        assert_eq!(explicit_decision.consecutive_unclean_exits, 0);
        assert_eq!(
            explicit_decision.recovery_mode,
            RecoveryMode::SafeModeLazyRestore
        );
        let mut shell = crate::shell::CompanionShellState::new(crate::shell::Locale::Tr);
        shell.restore_from_session_startup(explicit_decision);
        assert!(shell.safe_mode_notice().is_some());
        assert_eq!(shell.tabs().len(), 1);
        assert!(shell.tabs()[0].is_suspended);
        assert!(!shell.tabs()[0].is_loading);
        explicit_safe.mark_clean_shutdown(&human).unwrap();

        // Repeated one-shot stage_cef_launch_without_lease calls MUST NEVER record false crashes!
        for _ in 0..4 {
            let staged = stage_cef_launch_without_lease(
                &human,
                None,
                "https://example.com/",
                Some("tr"),
                None,
                RecoveryMode::Normal,
            )
            .unwrap();
            assert!(!staged.session_lease_held);
            assert_eq!(staged.plan.recovery_mode, RecoveryMode::Normal);
            assert_eq!(
                staged
                    .readonly_session_summary
                    .as_ref()
                    .unwrap()
                    .consecutive_unclean_exits,
                0
            );
        }

        let recovered =
            prepare_verified_cef_launch(&human, None, "https://example.com/", Some("tr"), None)
                .unwrap();
        assert_eq!(recovered.plan.recovery_mode, RecoveryMode::Normal);
        assert_eq!(
            recovered
                .session_startup()
                .unwrap()
                .consecutive_unclean_exits,
            0
        );
        recovered.mark_clean_shutdown(&human).unwrap();
    }
}
