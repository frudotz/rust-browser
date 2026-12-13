use serde_json::Value;
use std::process::Command;

fn run(args: &[&str], code: i32) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_rb-cli"))
        .args(["verify-renderer-sandbox", "--json"])
        .args(args)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(code), "{out:?}");
    let result: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(result["platform"], std::env::consts::OS);
    result
}

#[test]
fn invalid_requests_cannot_count_as_negative_evidence() {
    for args in [
        &[][..],
        &["--pid", "0"],
        &["--self-test", "--pid", "1"],
        &["--pid", "4294967295"],
        &["--pid", "1", "--pid", "2"],
    ] {
        let error = run(args, 2);
        assert!(error["error"].is_string());
        assert_eq!(error["negative_control_detected"], false);
    }
}

#[cfg(target_os = "linux")]
struct StableProbeTarget {
    child: std::process::Child,
}

#[cfg(target_os = "linux")]
impl StableProbeTarget {
    fn spawn() -> Self {
        let child = Command::new("sleep").arg("30").spawn().expect(
            "spawn single-threaded sleep child for stable Linux /proc/<pid>/task inspection",
        );
        Self { child }
    }

    fn pid_string(&self) -> String {
        self.child.id().to_string()
    }
}

#[cfg(target_os = "linux")]
impl Drop for StableProbeTarget {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(any(windows, target_os = "macos"))]
struct StableProbeTarget;

#[cfg(any(windows, target_os = "macos"))]
impl StableProbeTarget {
    fn spawn() -> Self {
        Self
    }

    fn pid_string(&self) -> String {
        std::process::id().to_string()
    }
}

#[cfg(any(target_os = "linux", windows, target_os = "macos"))]
#[test]
fn live_kernel_pair_does_not_attest_cef() {
    let proof = run(&["--self-test"], 0);
    assert_eq!(proof["scope"], "KernelHarnessOnly");
    assert_eq!(proof["sandbox_verified"], true);
    assert_eq!(proof["negative_control_detected"], true);
    assert!(proof["negative_reason"].is_string());
    assert_ne!(proof["positive"]["pid"], proof["negative"]["pid"]);
    let target = StableProbeTarget::spawn();
    let pid = target.pid_string();
    let rejected = run(&["--pid", &pid], 1);
    assert!(rejected["rejection_reason"].is_string());
    assert_eq!(rejected["sandbox_verified"], false);
    assert_eq!(rejected["negative_control_detected"], false);
    let mismatch = run(&["--pid", &pid, "--executable", "missing-image"], 2);
    assert!(mismatch["error"].is_string());
}

#[cfg(any(target_os = "linux", windows, target_os = "macos"))]
#[test]
fn changed_process_identity_fails_closed() {
    let target = StableProbeTarget::spawn();
    let pid = target.pid_string();
    let identity = run(&["--pid", &pid, "--identity-only"], 0);
    assert!(identity.get("sandbox_verified").is_none());
    let start = identity["start_time"].as_u64().unwrap();
    assert!(start > 0);
    let result = run(&["--pid", &pid, "--start-time", &start.to_string()], 1);
    assert_eq!(result["observation"]["start_time"], start);
    let mismatch = run(
        &["--pid", &pid, "--start-time", &(start + 1).to_string()],
        2,
    );
    assert_eq!(mismatch["error"], "process identity changed");
}

#[test]
fn cri_requires_live_linux_and_windows_pairs_but_accepts_reviewed_macos() {
    let out = Command::new(env!("CARGO_BIN_EXE_rb-cli"))
        .arg("cri-report")
        .output()
        .unwrap();
    assert!(out.status.success());
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let matrix = &report["renderer_sandbox_matrix"];
    assert_eq!(matrix["macos"]["scope"], "LiveCefRenderer");
    assert_eq!(matrix["macos"]["sandbox_verified"], true);
    assert_eq!(matrix["macos"]["negative_control_detected"], true);
    for os in ["linux", "windows"] {
        assert_eq!(matrix[os]["scope"], "KernelHarnessOnly");
    }
    assert_eq!(report["security_gates"]["seatbelt_sandbox_100pct"], false);
    assert_eq!(report["renderer_sandbox_100pct"], false);
    assert_eq!(report["report"]["verdict"], "BlockedSecurityGate");
}
