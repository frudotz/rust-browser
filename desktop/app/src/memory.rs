//! The browser's memory, for the memory saver and for measurement.
//!
//! The footprint is that of the whole process tree (the browser and every
//! helper it started), read with the governor's `proc_pid_rusage` sampler.
//! Only macOS has a reading; elsewhere there is none and pressure stays
//! normal. `RB_MEM_LOG=1` logs a line once a minute, to measure with.

/// Total physical footprint of this process and all its descendants, in bytes.
pub fn tree_footprint_bytes() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        let mut total = 0u64;
        let mut seen = 0usize;
        let mut stack = vec![std::process::id() as i32];
        while let Some(pid) = stack.pop() {
            seen += 1;
            if seen > 512 {
                break;
            }
            total += rb_governor::rusage::process_footprint_bytes(pid).unwrap_or(0);
            stack.extend(children(pid));
        }
        Some(total)
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

#[cfg(target_os = "macos")]
fn children(pid: i32) -> Vec<i32> {
    // SAFETY: a null buffer asks for the size; then the buffer is as big as
    // told and the call only writes within it.
    unsafe {
        let bytes = libc::proc_listchildpids(pid, std::ptr::null_mut(), 0);
        if bytes <= 0 {
            return Vec::new();
        }
        let mut pids = vec![0i32; bytes as usize / std::mem::size_of::<i32>() + 8];
        let written = libc::proc_listchildpids(
            pid,
            pids.as_mut_ptr().cast(),
            (pids.len() * std::mem::size_of::<i32>()) as libc::c_int,
        );
        if written <= 0 {
            return Vec::new();
        }
        pids.truncate(written as usize / std::mem::size_of::<i32>());
        pids.retain(|pid| *pid > 0);
        pids
    }
}

/// Whether `RB_MEM_LOG=1` asks for the once-a-minute line.
pub fn logging_enabled() -> bool {
    std::env::var("RB_MEM_LOG").is_ok_and(|value| value == "1")
}

pub fn log_line(footprint: Option<u64>, sleeping: usize, loaded: usize) -> String {
    let mib = footprint.map_or_else(
        || "unavailable".to_string(),
        |b| (b / 1_048_576).to_string(),
    );
    format!("tree_footprint_mib={mib} sleeping_tabs={sleeping} loaded_tabs={loaded}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_line_names_what_it_measures() {
        assert_eq!(
            log_line(Some(3 * 1_048_576), 2, 5),
            "tree_footprint_mib=3 sleeping_tabs=2 loaded_tabs=5"
        );
        assert!(log_line(None, 0, 0).contains("unavailable"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_tree_includes_this_process() {
        assert!(tree_footprint_bytes().unwrap() > 0);
    }
}
