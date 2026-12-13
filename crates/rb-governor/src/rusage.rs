//! Properly aligned macOS `proc_pid_rusage` physical footprint sampling (Codex #15).

/// Returns physical memory footprint in bytes for `pid` on macOS (`ri_phys_footprint`).
#[cfg(target_os = "macos")]
pub fn process_footprint_bytes(pid: i32) -> Option<u64> {
    // SAFETY: `libc::rusage_info_v4` is a plain C struct with proper alignment.
    let mut info: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::proc_pid_rusage(
            pid,
            libc::RUSAGE_INFO_V4,
            (&mut info as *mut libc::rusage_info_v4).cast::<libc::rusage_info_t>(),
        )
    };
    if rc != 0 {
        return None;
    }
    Some(info.ri_phys_footprint)
}

#[cfg(not(target_os = "macos"))]
pub fn process_footprint_bytes(_pid: i32) -> Option<u64> {
    None
}

pub fn current_process_footprint_mib() -> Option<f64> {
    let pid = std::process::id() as i32;
    process_footprint_bytes(pid).map(|b| (b as f64) / 1_048_576.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn reads_current_process_physical_footprint() {
        let mib = current_process_footprint_mib().expect("proc_pid_rusage should succeed on macOS");
        assert!(mib > 0.1 && mib < 2048.0, "unexpected footprint: {mib} MiB");
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn non_macos_footprint_returns_none() {
        assert!(current_process_footprint_mib().is_none());
    }
}
