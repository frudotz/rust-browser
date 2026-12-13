use super::{
    LinuxRendererSandboxProof, LinuxThreadObservation, NamespaceDifferences, field,
    parse_proc_status_sandbox_fields,
};

use std::ffi::CString;
use std::fs::{self, File};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

// Pin the proc directory so later reads cannot resolve to a recycled PID.
struct Process(File);

impl Process {
    fn open(pid: u32) -> Result<Self, &'static str> {
        File::open(format!("/proc/{pid}"))
            .map(Self)
            .map_err(|_| "cannot open proc PID")
    }

    fn path(&self, name: &str) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.0.as_raw_fd())).join(name)
    }

    fn open_at(&self, name: &str) -> Result<File, &'static str> {
        let name = CString::new(name).map_err(|_| "invalid proc entry")?;
        // SAFETY: both fd and C string remain live. Only a fresh fd is adopted.
        let fd = unsafe {
            libc::openat(
                self.0.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err("cannot open proc entry");
        }
        // SAFETY: openat above transferred ownership of this new descriptor.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn status(&self) -> Result<String, &'static str> {
        let mut status = String::new();
        self.open_at("status")?
            .read_to_string(&mut status)
            .map_err(|_| "cannot read proc status")?;
        Ok(status)
    }

    fn start_time(&self) -> Result<u64, &'static str> {
        let mut stat = Vec::new();
        self.open_at("stat")?
            .read_to_end(&mut stat)
            .map_err(|_| "cannot read proc stat")?;
        parse_start_time(&stat)
    }

    fn tasks(
        &self,
        pid: u32,
        parent: &Process,
    ) -> Result<Vec<LinuxThreadObservation>, &'static str> {
        let task_dir = Process(self.open_at("task")?);
        let mut tasks = Vec::new();
        for entry in fs::read_dir(task_dir.path("")).map_err(|_| "cannot enumerate tasks")? {
            let tid: u32 = entry
                .map_err(|_| "cannot read task")?
                .file_name()
                .to_str()
                .ok_or("invalid task name")?
                .parse()
                .map_err(|_| "invalid TID")?;
            let task = Process(task_dir.open_at(&tid.to_string())?);
            let start_time = task.start_time()?;
            let task_net_before = task.link("ns/net")?;
            let parent_net_before = parent.link("ns/net")?;
            let status = task.status()?;
            let task_net_after = task.link("ns/net")?;
            let parent_net_after = parent.link("ns/net")?;
            if id(&status, "Tgid")? != pid
                || id(&status, "Pid")? != tid
                || task.start_time()? != start_time
                || task_net_before != task_net_after
                || parent_net_before != parent_net_after
            {
                return Err("task changed during inspection");
            }
            tasks.push(LinuxThreadObservation {
                tid,
                start_time,
                status: parse_proc_status_sandbox_fields(&status)?,
                different_net_namespace: task_net_before != parent_net_before,
            });
        }
        tasks.sort_unstable_by_key(|t| t.tid);
        if !tasks.iter().any(|t| t.tid == pid) {
            return Err("missing process leader in task set");
        }
        Ok(tasks)
    }

    fn link(&self, name: &str) -> Result<PathBuf, &'static str> {
        fs::read_link(self.path(name)).map_err(|_| "cannot inspect proc executable or namespace")
    }
}

// comm (field 2) may contain spaces, parentheses and non-UTF-8 bytes.
fn parse_start_time(stat: &[u8]) -> Result<u64, &'static str> {
    let end = stat
        .iter()
        .rposition(|b| *b == b')')
        .ok_or("invalid proc stat")?;
    let mut fields = std::str::from_utf8(&stat[end + 1..])
        .map_err(|_| "invalid proc stat")?
        .split_ascii_whitespace();
    match fields.next() {
        None | Some("X" | "x" | "Z") => return Err("process is no longer active"),
        _ => {}
    }
    fields
        .nth(22 - 4)
        .and_then(|s| s.parse().ok())
        .ok_or("invalid process start time")
}

pub fn process_start_time(pid: u32) -> Result<u64, &'static str> {
    Process::open(pid)?.start_time()
}

fn id(status: &str, key: &str) -> Result<u32, &'static str> {
    field(status, key)?.parse().map_err(|_| "invalid proc PID")
}

pub fn inspect_pid(
    pid: u32,
    browser: Option<u32>,
    expected: Option<&Path>,
) -> Result<LinuxRendererSandboxProof, &'static str> {
    let process = Process::open(pid)?;
    let start_time = process.start_time()?;
    let before = process.status()?;
    if id(&before, "Pid")? != pid || id(&before, "Tgid")? != pid {
        return Err("not a process leader");
    }
    let exe = process.link("exe")?;
    if let Some(path) = expected
        && path
            .canonicalize()
            .map_err(|_| "invalid expected executable")?
            != exe
    {
        return Err("unexpected executable");
    }
    // Chromium may put a zygote between the browser and renderer.
    let direct = id(&before, "PPid")?;
    let parent_pid = browser.unwrap_or(direct);
    let parent = Process::open(parent_pid)?;
    let parent_start = parent.start_time()?;
    let mut ancestor = direct;
    for _ in 0..64 {
        if ancestor == parent_pid || ancestor == 0 {
            break;
        }
        ancestor = id(&Process::open(ancestor)?.status()?, "PPid")?;
    }
    if ancestor != parent_pid || parent_pid == 0 || parent_pid == pid {
        return Err("browser is not an ancestor");
    }
    let differs = |ns| Ok::<_, &'static str>(process.link(ns)? != parent.link(ns)?);
    let threads = process.tasks(pid, &parent)?;
    let namespaces = || {
        Ok::<_, &'static str>(NamespaceDifferences {
            pid: differs("ns/pid")?,
            net: differs("ns/net")?,
            mnt: differs("ns/mnt")?,
            user: differs("ns/user")?,
        })
    };
    let different_namespaces = namespaces()?;
    let status = parse_proc_status_sandbox_fields(&before)?;
    let after = process.status()?;
    if process.tasks(pid, &parent)? != threads
        || namespaces()? != different_namespaces
        || process.link("exe")? != exe
        || id(&after, "PPid")? != direct
        || parse_proc_status_sandbox_fields(&after)? != status
        || id(&parent.status()?, "Pid")? != parent_pid
        || parent.start_time()? != parent_start
        || process.start_time()? != start_time
    {
        return Err("process changed during inspection");
    }
    Ok(LinuxRendererSandboxProof {
        start_time,
        threads,
        pid,
        parent_pid,
        status,
        different_namespaces,
    })
}

pub fn verify_linux_renderer_pid(
    pid: u32,
    parent_pid: u32,
) -> Result<LinuxRendererSandboxProof, &'static str> {
    let proof = inspect_pid(pid, Some(parent_pid), None)?;
    proof.verify()?;
    Ok(proof)
}

// A small probe filter denies socket(2). This does not emulate Chromium's policy.
fn probe_socket(sandboxed: bool) -> std::io::Result<()> {
    // Both controls must allow a socket before the positive installs its filter.
    // SAFETY: socket takes integer arguments and we own any descriptor it returns.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        libc::close(fd);
    }
    if !sandboxed {
        return Ok(());
    }
    let insn = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    let mut filter = [
        insn(0x20, 0, 0, 0), // BPF_LD | BPF_W | BPF_ABS, seccomp_data.nr
        insn(0x15, 0, 1, libc::SYS_socket as u32), // BPF_JMP | BPF_JEQ | BPF_K
        insn(0x06, 0, 0, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32),
        insn(0x06, 0, 0, libc::SECCOMP_RET_ALLOW),
    ];
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: kernel copies the stack-backed program synchronously before exec.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1usize, 0usize, 0usize, 0usize) != 0
            || libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER as usize,
                &program,
                0usize,
                0usize,
            ) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        if fd >= 0 {
            libc::close(fd);
            return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EPERM) {
            return Err(err);
        }
    }
    Ok(())
}

/// The probe worker shares namespaces and can only attest the kernel control.
#[derive(Debug, serde::Serialize)]
pub struct LinuxKernelControl {
    #[serde(flatten)]
    pub observation: LinuxRendererSandboxProof,
    pub socket_denied: bool,
}

impl LinuxKernelControl {
    pub fn verify(&self) -> Result<(), &'static str> {
        self.observation.verify_threads()?;
        if !self.socket_denied {
            return Err("missing socket denial");
        }
        Ok(())
    }
}

pub(super) fn controls() -> Result<(LinuxKernelControl, LinuxKernelControl), &'static str> {
    let sample = |sandboxed| {
        let mut command = Command::new("/bin/sleep");
        command.env_clear().arg("10");
        // SAFETY: only socket, close and prctl syscalls and allocation-free errors after fork.
        unsafe {
            if libc::geteuid() == 0 {
                command.gid(65534).uid(65534);
            }
            command.pre_exec(move || probe_socket(sandboxed));
        }
        super::sample_child(command, |pid| {
            // spawn succeeds only if the socket result matched the requested control.
            Ok::<_, &'static str>(LinuxKernelControl {
                observation: inspect_pid(
                    pid,
                    Some(std::process::id()),
                    Some(Path::new("/bin/sleep")),
                )?,
                socket_denied: sandboxed,
            })
        })
    };
    let positive = sample(true)?;
    let negative = sample(false)?;
    negative
        .observation
        .verify_threads()
        .err()
        .ok_or("unfiltered control already constrained")?;
    Ok((positive, negative))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_stat_handles_embedded_parentheses_and_rejects_dead_tasks() {
        let stat = b"10 (a ) b) S 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 765 23";
        assert_eq!(parse_start_time(stat), Ok(765));
        assert!(parse_start_time(b"10 (gone) Z 4 5").is_err());
        assert!(parse_start_time(b"truncated").is_err());
    }
}
