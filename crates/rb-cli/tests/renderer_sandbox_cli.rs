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

#[cfg(any(target_os = "linux", windows, target_os = "macos"))]
#[test]
fn live_kernel_pair_does_not_attest_cef() {
    let proof = run(&["--self-test"], 0);
    assert_eq!(proof["scope"], "KernelHarnessOnly");
    assert_eq!(proof["sandbox_verified"], true);
    assert_eq!(proof["negative_control_detected"], true);
    assert!(proof["negative_reason"].is_string());
    assert_ne!(proof["positive"]["pid"], proof["negative"]["pid"]);
    let pid = std::process::id().to_string();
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
    let pid = std::process::id().to_string();
    let mismatch = run(&["--pid", &pid, "--start-time", "0"], 2);
    assert_eq!(mismatch["error"], "process identity changed");
}

#[test]
fn cri_requires_live_linux_and_windows_pairs() {
    let out = Command::new(env!("CARGO_BIN_EXE_rb-cli"))
        .arg("cri-report")
        .output()
        .unwrap();
    assert!(out.status.success());
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let matrix = &report["renderer_sandbox_matrix"];
    assert_eq!(matrix["macos"]["scope"], "KernelHarnessOnly");
    assert_eq!(matrix["macos"]["sandbox_verified"], false);
    assert_eq!(matrix["macos"]["negative_control_detected"], false);
    for os in ["linux", "windows"] {
        assert_eq!(matrix[os]["scope"], "KernelHarnessOnly");
    }
    assert_eq!(report["security_gates"]["seatbelt_sandbox_100pct"], false);
    assert_eq!(report["renderer_sandbox_100pct"], false);
    assert_eq!(report["report"]["verdict"], "BlockedSecurityGate");
}
