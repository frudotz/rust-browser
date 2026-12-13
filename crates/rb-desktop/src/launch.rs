//! Profile-verified CEF 158 Chrome Style launch contract (ADR-0007 + ADR-0008).
//!
//! Bridges `rb_extensions::registry::ExtensionRegistry::verified_active_dirs()` directly into
//! CEF `--load-extension` for `ProfileKind::Human` ONLY, while guaranteeing:
//! - Zero Alloy shims (`ExtensionRuntimeMode::CefChromeStyleNative` always enforced).
//! - Zero sandbox-disabling or security-weakening Chromium flags.
//! - Strict `ProfileKind::Agent` / `Ephemeral` lockdown (`--disable-extensions` + `rb-net-proxy`).

use rb_core::profile::{ProfileError, ProfileHandle, ProfileKind};
use rb_extensions::ExtensionRuntimeMode;
use rb_extensions::registry::{ExtensionRegistry, RegistryError};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;
use url::Url;

#[derive(Debug, Error)]
pub enum DesktopLaunchError {
    #[error("profile error: {0}")]
    Profile(#[from] ProfileError),
    #[error("extension registry error: {0}")]
    Registry(#[from] RegistryError),
    #[error("extensions are strictly forbidden on {0:?} profiles (Human profiles only)")]
    ExtensionsForbiddenOnProfile(ProfileKind),
    #[error("extension registry profile does not match target launch profile")]
    RegistryProfileMismatch,
    #[error("non-Human profile {0:?} requires a bound rb-net-proxy loopback port")]
    MissingProxyForNonHumanProfile(ProfileKind),
    #[error("invalid or disallowed start URL `{0}`")]
    InvalidStartUrl(String),
    #[error("disallowed Chromium launch argument `{0}`")]
    ForbiddenArgument(String),
    #[error("unsafe path for Chromium command line `{0}`")]
    UnsafePath(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CefLaunchConfig {
    pub start_url: String,
    pub proxy_loopback_port: Option<u16>,
    pub lang: Option<String>,
}

impl Default for CefLaunchConfig {
    fn default() -> Self {
        Self {
            start_url: "about:blank".to_string(),
            proxy_loopback_port: None,
            lang: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CefLaunchPlan {
    pub runtime_mode: ExtensionRuntimeMode,
    pub profile_kind: ProfileKind,
    pub user_data_dir: PathBuf,
    pub start_url: String,
    pub verified_extension_dirs: Vec<PathBuf>,
    pub args: Vec<String>,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedCefLaunch {
    pub plan: CefLaunchPlan,
    /// Per-session materialized runtime extensions directory (0700 dirs / 0400 files) so Chromium
    /// can write `_metadata/generated_indexed_rulesets/` without mutating the immutable golden store.
    pub runtime_session_dir: Option<PathBuf>,
}

fn build_plan_with_dirs(
    profile: &ProfileHandle,
    cfg: &CefLaunchConfig,
    verified_extension_dirs: Vec<PathBuf>,
) -> Result<CefLaunchPlan, DesktopLaunchError> {
    let start_url = validate_start_url(&cfg.start_url)?;
    let user_data_str = validate_cli_path(profile.data_dir(), false)?;

    let mut args = vec![
        format!("--user-data-dir={user_data_str}"),
        "--rb-runtime-style=chrome".to_string(),
        "--enable-strict-mixed-content-checking".to_string(),
        "--no-first-run".to_string(),
        "--no-default-browser-check".to_string(),
    ];

    if let Some(lang) = &cfg.lang {
        let safe_lang = validate_lang_tag(lang)?;
        args.push(format!("--lang={safe_lang}"));
    }

    match profile.kind() {
        ProfileKind::Human => {
            if let Some(port) = cfg.proxy_loopback_port {
                if port == 0 {
                    return Err(DesktopLaunchError::ForbiddenArgument(
                        "--proxy-server port 0".into(),
                    ));
                }
                args.push(format!("--proxy-server=http://127.0.0.1:{port}"));
                args.push("--proxy-bypass-list=<-loopback>".to_string());
            }
            if !verified_extension_dirs.is_empty() {
                let mut joined = Vec::with_capacity(verified_extension_dirs.len());
                for d in &verified_extension_dirs {
                    joined.push(validate_cli_path(d, true)?);
                }
                args.push(format!("--load-extension={}", joined.join(",")));
            }
        }
        kind @ (ProfileKind::Agent | ProfileKind::Ephemeral) => {
            let Some(port) = cfg.proxy_loopback_port.filter(|&p| p != 0) else {
                return Err(DesktopLaunchError::MissingProxyForNonHumanProfile(kind));
            };
            args.push("--disable-extensions".to_string());
            args.push(format!("--proxy-server=http://127.0.0.1:{port}"));
            args.push("--proxy-bypass-list=<-loopback>".to_string());
            args.push("--disable-background-networking".to_string());
            args.push("--disable-sync".to_string());
        }
    }

    Ok(CefLaunchPlan {
        runtime_mode: ExtensionRuntimeMode::CefChromeStyleNative,
        profile_kind: profile.kind(),
        user_data_dir: profile.data_dir().to_path_buf(),
        start_url,
        verified_extension_dirs,
        args,
    })
}

/// Build a read-only verified CEF 158 Chrome Style launch plan (for inspection/dry-run).
pub fn build_cef_launch_plan(
    profile: &ProfileHandle,
    registry: Option<&ExtensionRegistry>,
    cfg: &CefLaunchConfig,
) -> Result<CefLaunchPlan, DesktopLaunchError> {
    profile.verify_directory_identity()?;
    let verified_dirs = match profile.kind() {
        ProfileKind::Human => {
            if let Some(reg) = registry {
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
            Vec::new()
        }
    };
    build_plan_with_dirs(profile, cfg, verified_dirs)
}

/// Prepare a live CEF 158 Chrome Style launch session: verifies the profile & HMAC registry,
/// materializes a per-session runtime extension copy (`0700` dirs / `0400` immutable files) so
/// Chromium's `UnpackedInstaller` can compile `_metadata/generated_indexed_rulesets/` without
/// mutating the `0500/0400` golden store, and binds `--load-extension=` strictly to that session.
pub fn prepare_verified_cef_launch(
    profile: &ProfileHandle,
    registry: Option<&ExtensionRegistry>,
    cfg: &CefLaunchConfig,
) -> Result<PreparedCefLaunch, DesktopLaunchError> {
    profile.verify_directory_identity()?;
    let (session_dir, runtime_dirs) = match profile.kind() {
        ProfileKind::Human => {
            if let Some(reg) = registry {
                if reg.profile().kind() != ProfileKind::Human
                    || reg.profile().data_dir() != profile.data_dir()
                {
                    return Err(DesktopLaunchError::RegistryProfileMismatch);
                }
                reg.materialize_verified_runtime_extensions()?
            } else {
                (None, Vec::new())
            }
        }
        kind @ (ProfileKind::Agent | ProfileKind::Ephemeral) => {
            if registry.is_some() {
                return Err(DesktopLaunchError::ExtensionsForbiddenOnProfile(kind));
            }
            (None, Vec::new())
        }
    };
    let plan = build_plan_with_dirs(profile, cfg, runtime_dirs)?;
    Ok(PreparedCefLaunch {
        plan,
        runtime_session_dir: session_dir,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rb_core::profile::ProfileManager;
    use rb_extensions::manifest::ManifestPolicy;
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
        let installed = reg
            .install("dnr-ext", &ext_src, &ManifestPolicy::default())
            .unwrap();

        // 1. Human launch wires verified extension path and Chrome Style
        let plan = build_cef_launch_plan(
            &human,
            Some(&reg),
            &CefLaunchConfig {
                start_url: "https://example.com".into(),
                proxy_loopback_port: None,
                lang: Some("tr".into()),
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
            build_cef_launch_plan(&agent, None, &CefLaunchConfig::default()),
            Err(DesktopLaunchError::MissingProxyForNonHumanProfile(
                ProfileKind::Agent
            ))
        ));

        // 5. Agent profile with proxy gets --disable-extensions and proxy lockdown
        let agent_plan = build_cef_launch_plan(
            &agent,
            None,
            &CefLaunchConfig {
                start_url: "https://example.com".into(),
                proxy_loopback_port: Some(18080),
                lang: None,
            },
        )
        .unwrap();
        assert!(agent_plan.verified_extension_dirs.is_empty());
        assert!(agent_plan.args.iter().any(|a| a == "--disable-extensions"));
        assert!(
            agent_plan
                .args
                .iter()
                .any(|a| a == "--proxy-server=http://127.0.0.1:18080")
        );

        // 6. Disallowed start URL schemes rejected
        assert!(matches!(
            build_cef_launch_plan(
                &human,
                None,
                &CefLaunchConfig {
                    start_url: "file:///etc/passwd".into(),
                    ..Default::default()
                }
            ),
            Err(DesktopLaunchError::InvalidStartUrl(_))
        ));

        // 7. Live materialized launch isolates Chromium _metadata writes from the golden store!
        let prepared = prepare_verified_cef_launch(
            &human,
            Some(&reg),
            &CefLaunchConfig {
                start_url: "https://example.com".into(),
                proxy_loopback_port: None,
                lang: Some("en".into()),
            },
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
        // Golden store SHA-256 verification STILL succeeds after Chromium writes _metadata!
        assert_eq!(reg.verified_active_dirs().unwrap(), vec![installed.dir]);
    }
}
