//! Renderer sandbox observations. A successful PID probe alone never attests CEF.
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProofScope {
    #[default]
    KernelHarnessOnly,
    LiveCefRenderer,
}

#[derive(Debug, Default, Clone, Copy, Serialize)]
pub struct PlatformSandboxEvidence {
    pub scope: ProofScope,
    pub sandbox_verified: bool,
    pub negative_control_detected: bool,
}

impl PlatformSandboxEvidence {
    fn verified(self) -> bool {
        self.scope == ProofScope::LiveCefRenderer
            && self.sandbox_verified
            && self.negative_control_detected
    }
}

#[derive(Debug, Default, Serialize)]
pub struct CrossPlatformRendererSandboxMatrix {
    pub macos: PlatformSandboxEvidence,
    pub linux: PlatformSandboxEvidence,
    pub windows: PlatformSandboxEvidence,
}

impl CrossPlatformRendererSandboxMatrix {
    pub fn all_tier1_verified(&self) -> bool {
        [self.macos, self.linux, self.windows]
            .into_iter()
            .all(PlatformSandboxEvidence::verified)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcStatusSandboxFields {
    /// Linux SECCOMP_MODE_DISABLED (0), STRICT (1), or FILTER (2).
    pub seccomp: u8,
    pub no_new_privs: bool,
    pub cap_eff: u64,
    /// Real, effective, saved and filesystem IDs, in procfs order.
    pub uid: [u32; 4],
    pub gid: [u32; 4],
}

impl ProcStatusSandboxFields {
    pub fn verify(&self) -> Result<(), &'static str> {
        if self.seccomp != 2 {
            return Err("Seccomp filter mode (2) required");
        }
        if !self.no_new_privs {
            return Err("NoNewPrivs must be 1");
        }
        if self.cap_eff != 0 {
            return Err("CapEff must be zero");
        }
        if self.uid.contains(&0) || self.gid.contains(&0) {
            return Err("root Uid or Gid");
        }
        Ok(())
    }
}

fn field<'a>(status: &'a str, key: &str) -> Result<&'a str, &'static str> {
    let mut values = status.lines().filter_map(|line| {
        let (name, value) = line.split_once(':')?;
        (name == key).then(|| value.trim())
    });
    let value = values.next().ok_or("missing proc status field")?;
    if values.next().is_some() {
        return Err("duplicate proc status field");
    }
    Ok(value)
}

pub fn parse_proc_status_sandbox_fields(
    status: &str,
) -> Result<ProcStatusSandboxFields, &'static str> {
    let ids = |key| {
        let mut parts = field(status, key)?.split_ascii_whitespace();
        let mut ids = [0; 4];
        for id in &mut ids {
            *id = parts
                .next()
                .ok_or("missing ID")?
                .parse()
                .map_err(|_| "invalid ID")?;
        }
        if parts.next().is_some() {
            return Err("extra ID");
        }
        Ok(ids)
    };
    let caps = field(status, "CapEff")?;
    if caps.len() != 16 || !caps.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid CapEff");
    }
    Ok(ProcStatusSandboxFields {
        seccomp: match field(status, "Seccomp")? {
            "0" => 0,
            "1" => 1,
            "2" => 2,
            _ => return Err("invalid Seccomp"),
        },
        no_new_privs: match field(status, "NoNewPrivs")? {
            "0" => false,
            "1" => true,
            _ => return Err("invalid NoNewPrivs"),
        },
        cap_eff: u64::from_str_radix(caps, 16).map_err(|_| "invalid CapEff")?,
        uid: ids("Uid")?,
        gid: ids("Gid")?,
    })
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::{LinuxRendererSandboxProof as NativeProof, *};
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{WindowsRendererSandboxProof as NativeProof, *};
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::{MacosKernelProof as NativeProof, *};

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn sample_child<T>(
    mut command: std::process::Command,
    inspect: impl FnOnce(u32) -> Result<T, &'static str>,
) -> Result<T, &'static str> {
    let mut child = command.spawn().map_err(|_| "probe launch failed")?;
    let result = inspect(child.id());
    let _ = child.kill();
    child.wait().map_err(|_| "failed to reap probe child")?;
    result
}

#[cfg(any(target_os = "linux", windows, target_os = "macos"))]
#[derive(Debug, Serialize)]
pub struct KernelSelfTest {
    pub scope: ProofScope,
    pub positive: NativeProof,
    pub negative: NativeProof,
    pub negative_reason: &'static str,
    pub sandbox_verified: bool,
    pub negative_control_detected: bool,
}

#[cfg(any(target_os = "linux", windows, target_os = "macos"))]
pub fn kernel_self_test() -> Result<KernelSelfTest, &'static str> {
    let (positive, negative) = controls()?;
    positive.verify()?;
    let negative_reason = negative
        .verify()
        .err()
        .ok_or("unsandboxed control passed verification")?;
    Ok(KernelSelfTest {
        scope: ProofScope::KernelHarnessOnly,
        positive,
        negative,
        negative_reason,
        sandbox_verified: true,
        negative_control_detected: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str =
        "Uid:\t1 2 3 4\nGid:\t5 6 7 8\nCapEff:\t0000000000000000\nSeccomp:\t2\nNoNewPrivs:\t1\n";

    #[test]
    fn proc_status_is_strict() {
        let parsed = parse_proc_status_sandbox_fields(STATUS).unwrap();
        assert_eq!(parsed.uid, [1, 2, 3, 4]);
        assert_eq!(parsed.gid, [5, 6, 7, 8]);
        parsed.verify().unwrap();
        for malformed in [
            STATUS.replace("Seccomp:", "Seccomp_filters:"),
            STATUS.replace("NoNewPrivs:", "NoNewPrivs: 1\nNoNewPrivs:"),
            STATUS.replace("5 6 7 8", "5 6 7"),
            STATUS.replace("0000000000000000", "0"),
            STATUS.replace("Seccomp:\t2", "Seccomp: 3"),
        ] {
            assert!(parse_proc_status_sandbox_fields(&malformed).is_err());
        }
        for (old, new) in [
            ("Seccomp:\t2", "Seccomp: 0"),
            ("Seccomp:\t2", "Seccomp: 1"),
            ("NoNewPrivs:\t1", "NoNewPrivs: 0"),
            ("0000", "0001"),
            ("3 4", "0 4"),
            ("7 8", "7 0"),
        ] {
            assert!(
                parse_proc_status_sandbox_fields(&STATUS.replace(old, new))
                    .unwrap()
                    .verify()
                    .is_err()
            );
        }
    }

    #[test]
    fn every_platform_requires_both_live_controls() {
        let live = PlatformSandboxEvidence {
            scope: ProofScope::LiveCefRenderer,
            sandbox_verified: true,
            negative_control_detected: true,
        };
        let mut matrix = CrossPlatformRendererSandboxMatrix {
            macos: live,
            linux: live,
            windows: live,
        };
        assert!(matrix.all_tier1_verified());
        for incomplete in [
            PlatformSandboxEvidence {
                scope: ProofScope::KernelHarnessOnly,
                ..live
            },
            PlatformSandboxEvidence {
                sandbox_verified: false,
                ..live
            },
            PlatformSandboxEvidence {
                negative_control_detected: false,
                ..live
            },
        ] {
            for platform in 0..3 {
                let entry = |i| if i == platform { incomplete } else { live };
                matrix = CrossPlatformRendererSandboxMatrix {
                    macos: entry(0),
                    linux: entry(1),
                    windows: entry(2),
                };
                assert!(!matrix.all_tier1_verified());
            }
        }
    }
}
