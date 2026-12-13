use super::{ProcStatusSandboxFields, field, parse_proc_status_sandbox_fields};
use serde::Serialize;
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Serialize)]
pub struct NamespaceDifferences {
    pub pid: bool,
    pub net: bool,
    pub mnt: bool,
    pub user: bool,
}

#[derive(Debug, Serialize)]
pub struct LinuxRendererSandboxProof {
    pub pid: u32,
    pub parent_pid: u32,
    pub status: ProcStatusSandboxFields,
    pub different_namespaces: NamespaceDifferences,
}

impl LinuxRendererSandboxProof {
    pub fn verify(&self) -> Result<(), &'static str> {
        self.status.verify()
    }
}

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

    fn status(&self) -> Result<String, &'static str> {
        fs::read_to_string(self.path("status")).map_err(|_| "cannot read proc status")
    }

    fn link(&self, name: &str) -> Result<PathBuf, &'static str> {
        fs::read_link(self.path(name)).map_err(|_| "cannot inspect proc executable or namespace")
    }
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
    let different_namespaces = NamespaceDifferences {
        pid: differs("ns/pid")?,
        net: differs("ns/net")?,
        mnt: differs("ns/mnt")?,
        user: differs("ns/user")?,
    };
    let status = parse_proc_status_sandbox_fields(&before)?;
    let after = process.status()?;
    if process.link("exe")? != exe
        || id(&after, "PPid")? != direct
        || parse_proc_status_sandbox_fields(&after)? != status
        || id(&parent.status()?, "Pid")? != parent_pid
    {
        return Err("process changed during inspection");
    }
    Ok(LinuxRendererSandboxProof {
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
fn install_probe_filter() -> std::io::Result<()> {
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
    }
    Ok(())
}

pub(super) fn controls()
-> Result<(LinuxRendererSandboxProof, LinuxRendererSandboxProof), &'static str> {
    let sample = |sandboxed| {
        let mut command = Command::new("/bin/sleep");
        command.env_clear().arg("10");
        // SAFETY: no allocation or locking after fork, only prctl calls.
        unsafe {
            if libc::geteuid() == 0 {
                command.gid(65534).uid(65534);
            }
            if sandboxed {
                command.pre_exec(install_probe_filter);
            }
        }
        super::sample_child(command, |pid| {
            inspect_pid(pid, Some(std::process::id()), Some(Path::new("/bin/sleep")))
        })
    };
    let positive = sample(true)?;
    let negative = sample(false)?;
    Ok((positive, negative))
}
