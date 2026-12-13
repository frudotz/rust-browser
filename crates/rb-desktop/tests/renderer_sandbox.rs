#![cfg(any(target_os = "linux", windows, target_os = "macos"))]
use rb_desktop::renderer_sandbox::{ProofScope, kernel_self_test};

#[test]
fn live_positive_and_unsandboxed_negative() {
    let pair = kernel_self_test().unwrap();
    assert_eq!(pair.scope, ProofScope::KernelHarnessOnly);
    pair.positive.verify().unwrap();
    assert_eq!(pair.negative.verify().unwrap_err(), pair.negative_reason);
    #[cfg(target_os = "linux")]
    {
        assert!(pair.positive.socket_denied);
        assert!(!pair.negative.socket_denied);
        assert!(pair.positive.observation.verify().is_err());
        assert_eq!(pair.positive.observation.status.seccomp, 2);
        assert!(pair.positive.observation.status.no_new_privs);
        assert_eq!(pair.positive.observation.status.cap_eff, 0);
        assert_eq!(pair.positive.observation.parent_pid, std::process::id());
        assert!(
            pair.negative_reason.contains("Seccomp") || pair.negative_reason.contains("NoNewPrivs")
        );
    }
    #[cfg(windows)]
    {
        assert!(pair.positive.app_container);
        assert!(matches!(pair.positive.integrity_rid, 0 | 0x1000));
        assert_eq!(pair.negative.pid, std::process::id());
        assert!(pair.negative.integrity_rid >= 0x2000);
        assert!(pair.negative_reason.contains("integrity"));
    }
    #[cfg(target_os = "macos")]
    {
        assert!(pair.positive.seatbelt_profile_applied);
        assert!(!pair.negative.seatbelt_profile_applied);
    }
}
