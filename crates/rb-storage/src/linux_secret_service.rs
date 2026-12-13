//! Native pure-Rust Linux Freedesktop Secret Service (`org.freedesktop.secrets`) master key
//! provider over local Unix-domain D-Bus sockets (`rb-storage::linux_secret_service`).
//!
//! Security properties:
//! - **Zero external CLI subprocesses (`secret-tool`)** and **zero new external crates**: speaks
//!   D-Bus SASL `EXTERNAL` + binary wire protocol directly over `AF_UNIX` (`SOCK_CLOEXEC`).
//! - **Strict Local Transport & Peer Identity Pinning**: accepts ONLY pure-local `unix:path=...`
//!   or `unix:abstract=...` session bus addresses (rejecting any mixed or remote list containing
//!   `tcp:`/`nonce-tcp:`/etc.), connects non-blocking under a unified operation deadline, and
//!   verifies `SO_PEERCRED` (`ucred.uid == geteuid()`) prior to SASL authentication.
//! - **Lossless Cross-Profile Binding**: binds each keyring entry to a versioned SHA-256 digest of
//!   the raw canonical Unix path bytes (`OsStrExt::as_bytes()`), profile kind, and profile name so
//!   distinct non-UTF-8 profile roots can never collide.
//! - **Same-UID Boundary Disclosure**: uses Secret Service `"plain"` session transport over the
//!   `SO_PEERCRED`-verified same-UID local Unix socket (consistent with the documented same-UID
//!   boundary in `vault.rs` and `os_key.rs`); a same-UID debugger or `dbus-monitor` is outside the
//!   unprivileged user-process threat boundary.
//! - **Fail-Closed Everywhere**: missing bus, non-local bus, peer UID mismatch, locked items or
//!   locked default collection (`Locked == true` or `Prompt != "/"`), duplicate items, wrong
//!   reply signatures, trailing payload bytes, or non-32-byte secrets all fail closed without ever
//!   falling back to plaintext disk keyfiles.

use crate::dbus_wire::{
    DBUS_MAX_BODY_BYTES, DBUS_MAX_FIELDS_BYTES, DbusDecoder, DbusEncoder, DbusMessage,
    MSG_TYPE_ERROR, MSG_TYPE_METHOD_RETURN, MSG_TYPE_SIGNAL, UnixBusAddress, decode_dbus_message,
    decode_get_secrets_reply, encode_method_call, is_safe_unix_socket_path,
    parse_message_header_prefix, parse_unix_dbus_address,
};
use crate::vault::{MasterKey, MasterKeyProvider, PinnedProfileDir, VaultError};
use rb_core::profile::{ProfileHandle, ProfileKind};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const DEFAULT_SERVICE_NAME: &str = "rust-browser";
const KEY_SCHEMA: &str = "net.rust-browser.storage.master-key.v1";
const SECRET_SERVICE_LOCK_NAME: &str = ".storage.masterkey.secretservice.lock";
const DBUS_OPERATION_DEADLINE: Duration = Duration::from_secs(5);
const MAX_SKIPPED_SIGNALS: usize = 64;

/// Lossless, versioned, domain-separated SHA-256 binding over profile kind and raw canonical Unix
/// path bytes (`OsStrExt::as_bytes()`) so distinct non-UTF-8 profile roots never collide (MAJOR #1).
fn lossless_linux_profile_binding(profile: &ProfileHandle) -> String {
    let mut h = Sha256::new();
    h.update(b"rust-browser-linux-ss-profile-binding-v1\0");
    h.update(match profile.kind() {
        ProfileKind::Human => b"human\0".as_slice(),
        ProfileKind::Agent => b"agent\0".as_slice(),
        ProfileKind::Ephemeral => b"ephemeral\0".as_slice(),
    });
    let path_bytes = profile.data_dir().as_os_str().as_bytes();
    h.update((path_bytes.len() as u64).to_le_bytes());
    h.update(path_bytes);
    format!("v1:sha256:{}", hex::encode(h.finalize()))
}

/// Linux `org.freedesktop.secrets` D-Bus master key provider.
#[derive(Debug, Clone)]
pub struct LinuxSecretServiceKeyProvider {
    bus_address_override: Option<String>,
    service_name: String,
}

impl Default for LinuxSecretServiceKeyProvider {
    fn default() -> Self {
        Self {
            bus_address_override: None,
            service_name: DEFAULT_SERVICE_NAME.to_string(),
        }
    }
}

impl LinuxSecretServiceKeyProvider {
    /// Create a provider targeting an explicit local Unix D-Bus address and application label
    /// (used for isolated integration testing without mutating the desktop session keyring).
    pub fn with_bus_address_and_service(
        bus_address: impl Into<String>,
        service_name: impl Into<String>,
    ) -> Self {
        Self {
            bus_address_override: Some(bus_address.into()),
            service_name: service_name.into(),
        }
    }

    fn resolve_bus_address(&self) -> Result<UnixBusAddress, VaultError> {
        if let Some(ref explicit) = self.bus_address_override {
            return parse_unix_dbus_address(explicit);
        }
        if let Ok(env_addr) = std::env::var("DBUS_SESSION_BUS_ADDRESS")
            && !env_addr.is_empty()
        {
            return parse_unix_dbus_address(&env_addr);
        }
        // Standard Freedesktop fallback when `DBUS_SESSION_BUS_ADDRESS` is unset: `$XDG_RUNTIME_DIR/bus`.
        if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR")
            && runtime_dir.starts_with('/')
            && !runtime_dir.contains('\0')
            && !runtime_dir.split('/').any(|seg| seg == "..")
        {
            let bus_path = format!("{}/bus", runtime_dir.trim_end_matches('/'));
            if is_safe_unix_socket_path(&bus_path) && std::path::Path::new(&bus_path).exists() {
                return Ok(UnixBusAddress::Path(bus_path));
            }
        }
        Err(VaultError::OsKeychainUnavailable(
            "linux_dbus_session_bus_unset",
        ))
    }

    fn item_attributes(&self, profile: &ProfileHandle) -> Vec<(String, String)> {
        vec![
            ("application".to_string(), self.service_name.clone()),
            ("schema".to_string(), KEY_SCHEMA.to_string()),
            (
                "profile_binding".to_string(),
                lossless_linux_profile_binding(profile),
            ),
        ]
    }

    /// Delete the single profile master key from the unlocked Secret Service collection.
    /// Serialized with `load_or_create` and fails closed on locked items or ambiguous duplicates
    /// (never deletes when multiple unlocked items match — MAJOR #3).
    pub fn delete_key(&self, profile: &ProfileHandle) -> Result<bool, VaultError> {
        if profile.kind() != ProfileKind::Human {
            return Err(VaultError::ForbiddenProfileKind(profile.kind()));
        }
        profile.verify_directory_identity()?;
        let addr = self.resolve_bus_address()?;
        let mut client = SecretServiceClient::connect(&addr)?;
        let attrs = self.item_attributes(profile);
        let attr_refs: Vec<(&str, &str)> = attrs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        // Pre-check before acquiring the profile lock so locked/missing/duplicate states leave
        // zero lockfile side effects!
        let (unlocked_pre, locked_pre) = client.search_items(&attr_refs)?;
        if !locked_pre.is_empty() {
            return Err(VaultError::OsKeychainUnavailable(
                "linux_secret_service_locked",
            ));
        }
        if unlocked_pre.len() > 1 {
            return Err(VaultError::IntegrityCheckFailed);
        }
        if unlocked_pre.is_empty() {
            return Ok(false);
        }

        let dir = PinnedProfileDir::open(profile)?;
        let _lock = dir.acquire_lock(SECRET_SERVICE_LOCK_NAME)?;

        // Re-verify inside the lock to serialize cleanly against concurrent `load_or_create`.
        let (unlocked, locked) = client.search_items(&attr_refs)?;
        if !locked.is_empty() {
            return Err(VaultError::OsKeychainUnavailable(
                "linux_secret_service_locked",
            ));
        }
        if unlocked.len() > 1 {
            return Err(VaultError::IntegrityCheckFailed);
        }
        let Some(item_path) = unlocked.first() else {
            return Ok(false);
        };
        client.delete_item(item_path)?;
        Ok(true)
    }
}

impl MasterKeyProvider for LinuxSecretServiceKeyProvider {
    fn load_or_create(&self, profile: &ProfileHandle) -> Result<MasterKey, VaultError> {
        if profile.kind() != ProfileKind::Human {
            return Err(VaultError::ForbiddenProfileKind(profile.kind()));
        }
        profile.verify_directory_identity()?;

        // Connect, search, and verify the default collection is unlocked BEFORE acquiring any
        // profile lockfile so unavailable/locked keyrings or already-existing keys create ZERO
        // filesystem entries (MAJOR #2).
        let addr = self.resolve_bus_address()?;
        let mut client = SecretServiceClient::connect(&addr)?;

        let attrs = self.item_attributes(profile);
        let attr_refs: Vec<(&str, &str)> = attrs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        let (unlocked_pre, locked_pre) = client.search_items(&attr_refs)?;
        if !locked_pre.is_empty() {
            return Err(VaultError::OsKeychainUnavailable(
                "linux_secret_service_locked",
            ));
        }
        if unlocked_pre.len() > 1 {
            return Err(VaultError::IntegrityCheckFailed);
        }
        if let Some(item_path) = unlocked_pre.first() {
            return client.get_secret(item_path);
        }
        if client.is_default_collection_locked()? {
            return Err(VaultError::OsKeychainUnavailable(
                "linux_secret_service_locked",
            ));
        }

        // Only acquire the per-profile creation lock once the keyring is confirmed unlocked and
        // creation is actually required.
        let dir = PinnedProfileDir::open(profile)?;
        let _lock = dir.acquire_lock(SECRET_SERVICE_LOCK_NAME)?;

        let (unlocked, locked) = client.search_items(&attr_refs)?;
        if !locked.is_empty() {
            return Err(VaultError::OsKeychainUnavailable(
                "linux_secret_service_locked",
            ));
        }
        if unlocked.len() > 1 {
            return Err(VaultError::IntegrityCheckFailed);
        }
        if let Some(item_path) = unlocked.first() {
            return client.get_secret(item_path);
        }

        let fresh = MasterKey::generate()?;
        client.create_item(&attr_refs, &fresh)?;
        Ok(fresh)
    }

    fn load_existing(&self, profile: &ProfileHandle) -> Result<Option<MasterKey>, VaultError> {
        if profile.kind() != ProfileKind::Human {
            return Err(VaultError::ForbiddenProfileKind(profile.kind()));
        }
        profile.verify_directory_identity()?;

        let addr = self.resolve_bus_address()?;
        let mut client = SecretServiceClient::connect(&addr)?;

        let attrs = self.item_attributes(profile);
        let attr_refs: Vec<(&str, &str)> = attrs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        let (unlocked, locked) = client.search_items(&attr_refs)?;
        if !locked.is_empty() {
            return Err(VaultError::OsKeychainUnavailable(
                "linux_secret_service_locked",
            ));
        }
        if unlocked.len() > 1 {
            return Err(VaultError::IntegrityCheckFailed);
        }
        match unlocked.first() {
            Some(item_path) => Ok(Some(client.get_secret(item_path)?)),
            None => Ok(None),
        }
    }
}

fn remaining_timeout(deadline: Instant) -> Result<Duration, VaultError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(VaultError::OsKeychainUnavailable(
            "linux_dbus_deadline_exceeded",
        ))
}

/// Connect to a local Linux Unix-domain socket atomically with `SOCK_CLOEXEC | SOCK_NONBLOCK`,
/// enforce bounded `connect()` via `poll(POLLOUT)` under `deadline`, verify peer UID via
/// `SO_PEERCRED`, and restore blocking mode with bounded socket timeouts (MINOR #5).
fn connect_verified_unix_socket(
    addr: &UnixBusAddress,
    deadline: Instant,
) -> Result<UnixStream, VaultError> {
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if raw_fd < 0 {
        return Err(VaultError::OsKeychainUnavailable(
            "linux_dbus_socket_create_failed",
        ));
    }
    // SAFETY: `raw_fd` is a freshly created, owned file descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut sun: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    sun.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let sun_path_bytes = unsafe {
        std::slice::from_raw_parts_mut(sun.sun_path.as_mut_ptr().cast::<u8>(), sun.sun_path.len())
    };
    let addr_len: libc::socklen_t = match addr {
        UnixBusAddress::Path(p) => {
            let b = p.as_bytes();
            if b.len() >= sun_path_bytes.len() {
                return Err(VaultError::OsKeychainUnavailable(
                    "linux_dbus_path_too_long",
                ));
            }
            sun_path_bytes[..b.len()].copy_from_slice(b);
            sun_path_bytes[b.len()] = 0;
            (std::mem::offset_of!(libc::sockaddr_un, sun_path) + b.len() + 1) as libc::socklen_t
        }
        UnixBusAddress::Abstract(name) => {
            if name.is_empty() || name.len() + 1 > sun_path_bytes.len() {
                return Err(VaultError::OsKeychainUnavailable(
                    "linux_dbus_abstract_name_invalid",
                ));
            }
            sun_path_bytes[0] = 0;
            sun_path_bytes[1..1 + name.len()].copy_from_slice(name);
            (std::mem::offset_of!(libc::sockaddr_un, sun_path) + 1 + name.len()) as libc::socklen_t
        }
    };

    let rc = unsafe {
        libc::connect(
            raw_fd,
            (&sun as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
            addr_len,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error().raw_os_error();
        if err == Some(libc::EINPROGRESS) || err == Some(libc::EAGAIN) {
            loop {
                let rem = remaining_timeout(deadline)?;
                let ms = rem.as_millis().min(i32::MAX as u128).max(1) as libc::c_int;
                let mut pfd = libc::pollfd {
                    fd: raw_fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                let prc = unsafe { libc::poll(&mut pfd, 1, ms) };
                if prc < 0 {
                    if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    return Err(VaultError::OsKeychainUnavailable(
                        "linux_dbus_connect_failed",
                    ));
                }
                if prc == 0 {
                    return Err(VaultError::OsKeychainUnavailable(
                        "linux_dbus_deadline_exceeded",
                    ));
                }
                let mut so_err: libc::c_int = 0;
                let mut so_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                let grc = unsafe {
                    libc::getsockopt(
                        raw_fd,
                        libc::SOL_SOCKET,
                        libc::SO_ERROR,
                        (&mut so_err as *mut libc::c_int).cast(),
                        &mut so_len,
                    )
                };
                if grc != 0 || so_err != 0 {
                    return Err(VaultError::OsKeychainUnavailable(
                        "linux_dbus_connect_failed",
                    ));
                }
                break;
            }
        } else {
            return Err(VaultError::OsKeychainUnavailable(
                "linux_dbus_connect_failed",
            ));
        }
    }

    // Clear `O_NONBLOCK` now that connect completed within the bounded deadline.
    let flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(raw_fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
        return Err(VaultError::OsKeychainUnavailable(
            "linux_dbus_socket_flags_failed",
        ));
    }

    // Mandatory kernel peer-credential check: bus daemon MUST run as our exact effective UID!
    let mut ucred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut ucred_len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let opt_rc = unsafe {
        libc::getsockopt(
            raw_fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut ucred as *mut libc::ucred).cast(),
            &mut ucred_len,
        )
    };
    if opt_rc != 0 || ucred_len as usize != std::mem::size_of::<libc::ucred>() {
        return Err(VaultError::OsKeychainUnavailable(
            "linux_dbus_peercred_failed",
        ));
    }
    let my_uid = unsafe { libc::geteuid() };
    if ucred.uid != my_uid {
        return Err(VaultError::OsKeychainUnavailable(
            "linux_dbus_peer_uid_mismatch",
        ));
    }

    let stream = UnixStream::from(fd);
    let rem = remaining_timeout(deadline)?;
    stream
        .set_read_timeout(Some(rem))
        .map_err(|_| VaultError::OsKeychainUnavailable("linux_dbus_timeout_config_failed"))?;
    stream
        .set_write_timeout(Some(rem))
        .map_err(|_| VaultError::OsKeychainUnavailable("linux_dbus_timeout_config_failed"))?;
    Ok(stream)
}

fn read_exact_before(
    stream: &mut UnixStream,
    mut buf: &mut [u8],
    deadline: Instant,
    err_tag: &'static str,
) -> Result<(), VaultError> {
    while !buf.is_empty() {
        let rem = remaining_timeout(deadline)?;
        stream
            .set_read_timeout(Some(rem))
            .map_err(|_| VaultError::OsKeychainUnavailable("linux_dbus_timeout_config_failed"))?;
        match stream.read(buf) {
            Ok(0) => return Err(VaultError::OsKeychainUnavailable(err_tag)),
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(VaultError::OsKeychainUnavailable(
                    "linux_dbus_deadline_exceeded",
                ));
            }
            Err(_) => return Err(VaultError::OsKeychainUnavailable(err_tag)),
        }
    }
    Ok(())
}

fn write_all_before(
    stream: &mut UnixStream,
    mut buf: &[u8],
    deadline: Instant,
    err_tag: &'static str,
) -> Result<(), VaultError> {
    while !buf.is_empty() {
        let rem = remaining_timeout(deadline)?;
        stream
            .set_write_timeout(Some(rem))
            .map_err(|_| VaultError::OsKeychainUnavailable("linux_dbus_timeout_config_failed"))?;
        match stream.write(buf) {
            Ok(0) => return Err(VaultError::OsKeychainUnavailable(err_tag)),
            Ok(n) => buf = &buf[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(VaultError::OsKeychainUnavailable(
                    "linux_dbus_deadline_exceeded",
                ));
            }
            Err(_) => return Err(VaultError::OsKeychainUnavailable(err_tag)),
        }
    }
    let rem = remaining_timeout(deadline)?;
    stream
        .set_write_timeout(Some(rem))
        .map_err(|_| VaultError::OsKeychainUnavailable("linux_dbus_timeout_config_failed"))?;
    stream
        .flush()
        .map_err(|_| VaultError::OsKeychainUnavailable(err_tag))
}

fn read_crlf_line_bounded(
    stream: &mut UnixStream,
    max_len: usize,
    deadline: Instant,
) -> Result<String, VaultError> {
    let mut buf = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    while buf.len() < max_len {
        let rem = remaining_timeout(deadline)?;
        stream
            .set_read_timeout(Some(rem))
            .map_err(|_| VaultError::OsKeychainUnavailable("linux_dbus_timeout_config_failed"))?;
        match stream.read(&mut byte) {
            Ok(0) => return Err(VaultError::OsKeychainUnavailable("linux_dbus_auth_eof")),
            Ok(_) => {
                buf.push(byte[0]);
                if buf.ends_with(b"\r\n") {
                    buf.truncate(buf.len() - 2);
                    return String::from_utf8(buf).map_err(|_| {
                        VaultError::OsKeychainUnavailable("linux_dbus_auth_non_utf8")
                    });
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(VaultError::OsKeychainUnavailable(
                    "linux_dbus_deadline_exceeded",
                ));
            }
            Err(_) => {
                return Err(VaultError::OsKeychainUnavailable(
                    "linux_dbus_auth_io_failed",
                ));
            }
        }
    }
    Err(VaultError::OsKeychainUnavailable(
        "linux_dbus_auth_line_too_long",
    ))
}

struct SecretServiceClient {
    stream: UnixStream,
    next_serial: u32,
    session_path: Option<String>,
    deadline: Instant,
}

impl Drop for SecretServiceClient {
    fn drop(&mut self) {
        if let Some(session_path) = self.session_path.take() {
            let serial = self.alloc_serial();
            if let Ok(frame) = encode_method_call(
                serial,
                "org.freedesktop.secrets",
                &session_path,
                "org.freedesktop.Secret.Session",
                "Close",
                "",
                &[],
            ) {
                let _ = self
                    .stream
                    .set_write_timeout(Some(Duration::from_millis(250)));
                let _ = self.stream.write_all(&frame);
                let _ = self.stream.flush();
            }
        }
    }
}

impl SecretServiceClient {
    fn connect(addr: &UnixBusAddress) -> Result<Self, VaultError> {
        Self::connect_with_timeout(addr, DBUS_OPERATION_DEADLINE)
    }

    fn connect_with_timeout(addr: &UnixBusAddress, timeout: Duration) -> Result<Self, VaultError> {
        let deadline = Instant::now() + timeout;
        let mut stream = connect_verified_unix_socket(addr, deadline)?;

        // D-Bus SASL EXTERNAL authentication with hex-encoded decimal effective UID.
        let uid_str = unsafe { libc::geteuid() }.to_string();
        let uid_hex = hex::encode(uid_str.as_bytes());
        let auth_cmd = format!("\0AUTH EXTERNAL {uid_hex}\r\n");
        write_all_before(
            &mut stream,
            auth_cmd.as_bytes(),
            deadline,
            "linux_dbus_auth_write_failed",
        )?;

        let resp = read_crlf_line_bounded(&mut stream, 1024, deadline)?;
        // Per D-Bus SASL specification, `OK <guid>` carries a 16-byte (32 ASCII hex digit) GUID.
        let Some(guid) = resp.strip_prefix("OK ") else {
            return Err(VaultError::OsKeychainUnavailable(
                "linux_dbus_auth_rejected",
            ));
        };
        if guid.len() != 32 || !guid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(VaultError::OsKeychainUnavailable(
                "linux_dbus_auth_invalid_guid",
            ));
        }

        write_all_before(
            &mut stream,
            b"BEGIN\r\n",
            deadline,
            "linux_dbus_begin_failed",
        )?;

        let mut client = Self {
            stream,
            next_serial: 1,
            session_path: None,
            deadline,
        };
        client.hello()?;
        let session_path = client.open_session_plain()?;
        client.session_path = Some(session_path);
        Ok(client)
    }

    fn alloc_serial(&mut self) -> u32 {
        let s = self.next_serial;
        self.next_serial = self.next_serial.saturating_add(1).max(1);
        s
    }

    fn read_message(&mut self) -> Result<DbusMessage, VaultError> {
        let mut prefix = [0u8; 16];
        read_exact_before(
            &mut self.stream,
            &mut prefix,
            self.deadline,
            "linux_dbus_read_failed",
        )?;
        let (_, _, _, body_len, fields_len) = parse_message_header_prefix(&prefix)?;
        if fields_len > DBUS_MAX_FIELDS_BYTES || (body_len as usize) > DBUS_MAX_BODY_BYTES {
            return Err(VaultError::IntegrityCheckFailed);
        }
        let header_unpadded = 16 + fields_len;
        let header_pad = (8 - (header_unpadded % 8)) % 8;
        let header_total = header_unpadded + header_pad;

        let mut header_bytes = vec![0u8; header_total];
        header_bytes[..16].copy_from_slice(&prefix);
        if header_total > 16 {
            read_exact_before(
                &mut self.stream,
                &mut header_bytes[16..],
                self.deadline,
                "linux_dbus_read_header_failed",
            )?;
        }

        let mut body = Zeroizing::new(vec![0u8; body_len as usize]);
        if !body.is_empty() {
            read_exact_before(
                &mut self.stream,
                &mut body,
                self.deadline,
                "linux_dbus_read_body_failed",
            )?;
        }
        decode_dbus_message(&header_bytes, body)
    }

    #[allow(clippy::too_many_arguments)]
    fn call(
        &mut self,
        destination: &str,
        path: &str,
        interface: &str,
        member: &str,
        signature: &str,
        body: &[u8],
        expected_reply_sig: &str,
    ) -> Result<DbusMessage, VaultError> {
        let serial = self.alloc_serial();
        let frame = encode_method_call(
            serial,
            destination,
            path,
            interface,
            member,
            signature,
            body,
        )?;
        write_all_before(
            &mut self.stream,
            &frame,
            self.deadline,
            "linux_dbus_write_failed",
        )?;
        drop(frame);

        for _ in 0..=MAX_SKIPPED_SIGNALS {
            let msg = self.read_message()?;
            if msg.msg_type == MSG_TYPE_SIGNAL {
                continue;
            }
            if msg.reply_serial != Some(serial) {
                continue;
            }
            if msg.msg_type == MSG_TYPE_ERROR {
                return Err(classify_dbus_error(msg.error_name.as_deref()));
            }
            if msg.msg_type == MSG_TYPE_METHOD_RETURN {
                if msg.signature.as_deref().unwrap_or("") != expected_reply_sig {
                    return Err(VaultError::IntegrityCheckFailed);
                }
                return Ok(msg);
            }
            return Err(VaultError::IntegrityCheckFailed);
        }
        Err(VaultError::OsKeychainUnavailable(
            "linux_dbus_reply_not_received",
        ))
    }

    fn hello(&mut self) -> Result<(), VaultError> {
        let reply = self.call(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "Hello",
            "",
            &[],
            "s",
        )?;
        let mut dec = DbusDecoder::new(&reply.body, reply.little_endian);
        let unique_name = dec.read_string()?;
        if unique_name.is_empty() || dec.remaining() != 0 {
            return Err(VaultError::IntegrityCheckFailed);
        }
        Ok(())
    }

    fn open_session_plain(&mut self) -> Result<String, VaultError> {
        let mut body = DbusEncoder::new();
        body.write_string("plain")?;
        body.write_variant_string("")?;
        let raw = body.into_zeroizing();

        let reply = self.call(
            "org.freedesktop.secrets",
            "/org/freedesktop/secrets",
            "org.freedesktop.Secret.Service",
            "OpenSession",
            "sv",
            &raw,
            "vo",
        )?;
        let mut dec = DbusDecoder::new(&reply.body, reply.little_endian);
        dec.skip_value("v", 0)?;
        let session_path = dec.read_object_path()?;
        if dec.remaining() != 0 {
            return Err(VaultError::IntegrityCheckFailed);
        }
        if session_path == "/" {
            return Err(VaultError::OsKeychainUnavailable(
                "linux_secret_service_invalid_session",
            ));
        }
        Ok(session_path)
    }

    fn is_default_collection_locked(&mut self) -> Result<bool, VaultError> {
        let mut body = DbusEncoder::new();
        body.write_string("org.freedesktop.Secret.Collection")?;
        body.write_string("Locked")?;
        let raw = body.into_zeroizing();

        let reply = self.call(
            "org.freedesktop.secrets",
            "/org/freedesktop/secrets/aliases/default",
            "org.freedesktop.DBus.Properties",
            "Get",
            "ss",
            &raw,
            "v",
        )?;
        let mut dec = DbusDecoder::new(&reply.body, reply.little_endian);
        let vsig = dec.read_signature()?;
        if vsig != "b" {
            return Err(VaultError::IntegrityCheckFailed);
        }
        let locked = dec.read_bool()?;
        if dec.remaining() != 0 {
            return Err(VaultError::IntegrityCheckFailed);
        }
        Ok(locked)
    }

    fn search_items(
        &mut self,
        attrs: &[(&str, &str)],
    ) -> Result<(Vec<String>, Vec<String>), VaultError> {
        let mut body = DbusEncoder::new();
        body.write_dict_ss(attrs)?;
        let raw = body.into_zeroizing();

        let reply = self.call(
            "org.freedesktop.secrets",
            "/org/freedesktop/secrets",
            "org.freedesktop.Secret.Service",
            "SearchItems",
            "a{ss}",
            &raw,
            "aoao",
        )?;
        let mut dec = DbusDecoder::new(&reply.body, reply.little_endian);
        let unlocked = dec.read_object_path_array()?;
        let locked = dec.read_object_path_array()?;
        if dec.remaining() != 0 {
            return Err(VaultError::IntegrityCheckFailed);
        }
        Ok((unlocked, locked))
    }

    fn get_secret(&mut self, item_path: &str) -> Result<MasterKey, VaultError> {
        let session_path = self
            .session_path
            .clone()
            .ok_or(VaultError::OsKeychainUnavailable(
                "linux_secret_service_no_session",
            ))?;
        let mut body = DbusEncoder::new();
        body.write_object_path_array(&[item_path])?;
        body.write_object_path(&session_path)?;
        let raw = body.into_zeroizing();

        let reply = self.call(
            "org.freedesktop.secrets",
            "/org/freedesktop/secrets",
            "org.freedesktop.Secret.Service",
            "GetSecrets",
            "aoo",
            &raw,
            "a{o(oayays)}",
        )?;
        let map = decode_get_secrets_reply(&reply)?;
        if map.len() != 1 {
            return Err(VaultError::IntegrityCheckFailed);
        }
        let entry = map.get(item_path).ok_or(VaultError::IntegrityCheckFailed)?;
        if entry.session_path != session_path || !entry.params.is_empty() || entry.value.len() != 32
        {
            return Err(VaultError::IntegrityCheckFailed);
        }
        let mut raw_key = Zeroizing::new([0u8; 32]);
        raw_key.copy_from_slice(&entry.value);
        Ok(MasterKey::from_bytes(*raw_key))
    }

    fn create_item(&mut self, attrs: &[(&str, &str)], key: &MasterKey) -> Result<(), VaultError> {
        let session_path = self
            .session_path
            .clone()
            .ok_or(VaultError::OsKeychainUnavailable(
                "linux_secret_service_no_session",
            ))?;
        // Pre-reserve exact upper-bound capacity BEFORE writing the 32-byte key so the
        // `Zeroizing<Vec<u8>>` never reallocates and leaves an unwiped copy on the heap (MINOR #7).
        let attr_bytes: usize = attrs.iter().map(|(k, v)| k.len() + v.len() + 24).sum();
        let estimated_cap = 512 + attr_bytes + session_path.len() + 64;
        let mut body = DbusEncoder::with_capacity(estimated_cap);
        // `a{sv}` properties
        body.write_array(8, |enc| {
            enc.pad_to(8);
            enc.write_string("org.freedesktop.Secret.Item.Label")?;
            enc.write_variant_string("Rust Browser Profile Master Key")?;
            enc.pad_to(8);
            enc.write_string("org.freedesktop.Secret.Item.Attributes")?;
            enc.write_variant_dict_ss(attrs)?;
            Ok(())
        })?;
        // `(oayays)` secret struct
        body.pad_to(8);
        body.write_object_path(&session_path)?;
        body.write_byte_array(&[])?;
        body.write_byte_array(key.as_bytes())?;
        body.write_string("application/octet-stream")?;
        // `b` replace = false
        body.write_bool(false);
        let raw = body.into_zeroizing();

        let reply = self.call(
            "org.freedesktop.secrets",
            "/org/freedesktop/secrets/aliases/default",
            "org.freedesktop.Secret.Collection",
            "CreateItem",
            "a{sv}(oayays)b",
            &raw,
            "oo",
        )?;
        drop(raw);

        let mut dec = DbusDecoder::new(&reply.body, reply.little_endian);
        let item_path = dec.read_object_path()?;
        let prompt_path = dec.read_object_path()?;
        if dec.remaining() != 0 {
            return Err(VaultError::IntegrityCheckFailed);
        }
        if prompt_path != "/" {
            return Err(VaultError::OsKeychainUnavailable(
                "linux_secret_service_locked",
            ));
        }
        if item_path == "/" {
            return Err(VaultError::OsKeychainUnavailable(
                "linux_secret_service_create_failed",
            ));
        }
        Ok(())
    }

    fn delete_item(&mut self, item_path: &str) -> Result<(), VaultError> {
        let reply = self.call(
            "org.freedesktop.secrets",
            item_path,
            "org.freedesktop.Secret.Item",
            "Delete",
            "",
            &[],
            "o",
        )?;
        let mut dec = DbusDecoder::new(&reply.body, reply.little_endian);
        let prompt_path = dec.read_object_path()?;
        if dec.remaining() != 0 {
            return Err(VaultError::IntegrityCheckFailed);
        }
        if prompt_path != "/" {
            return Err(VaultError::OsKeychainUnavailable(
                "linux_secret_service_locked",
            ));
        }
        Ok(())
    }
}

fn classify_dbus_error(error_name: Option<&str>) -> VaultError {
    match error_name {
        Some("org.freedesktop.Secret.Error.IsLocked") => {
            VaultError::OsKeychainUnavailable("linux_secret_service_locked")
        }
        Some(
            "org.freedesktop.DBus.Error.ServiceUnknown"
            | "org.freedesktop.DBus.Error.NameHasNoOwner",
        ) => VaultError::OsKeychainUnavailable("linux_secret_service_unavailable"),
        Some(
            "org.freedesktop.Secret.Error.NoSession"
            | "org.freedesktop.Secret.Error.NoSuchObject"
            | "org.freedesktop.DBus.Error.UnknownObject",
        ) => VaultError::OsKeychainUnavailable("linux_secret_service_collection_unavailable"),
        _ => VaultError::OsKeychainUnavailable("linux_secret_service_dbus_error"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dbus_wire::{
        HDR_INTERFACE, HDR_MEMBER, HDR_PATH, HDR_SIGNATURE, MSG_TYPE_SIGNAL, encode_error_reply,
        encode_method_return,
    };
    use crate::vault::{CredentialVault, OriginKey, StoredSecret};
    use rb_core::profile::ProfileManager;
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;

    #[derive(Clone)]
    struct MockItem {
        path: String,
        attrs: BTreeMap<String, String>,
        secret: Vec<u8>,
        locked: bool,
    }

    struct MockSecretServiceState {
        items: Vec<MockItem>,
        collection_locked: bool,
        next_id: usize,
        closed_sessions: usize,
    }

    fn read_server_msg(stream: &mut UnixStream) -> Option<DbusMessage> {
        let mut prefix = [0u8; 16];
        stream.read_exact(&mut prefix).ok()?;
        let (_, _, _, body_len, fields_len) = parse_message_header_prefix(&prefix).ok()?;
        let unpadded = 16 + fields_len;
        let pad = (8 - (unpadded % 8)) % 8;
        let total = unpadded + pad;
        let mut hdr = vec![0u8; total];
        hdr[..16].copy_from_slice(&prefix);
        if total > 16 {
            stream.read_exact(&mut hdr[16..]).ok()?;
        }
        let mut body = Zeroizing::new(vec![0u8; body_len as usize]);
        if !body.is_empty() {
            stream.read_exact(&mut body).ok()?;
        }
        decode_dbus_message(&hdr, body).ok()
    }

    fn encode_signal_name_acquired(serial: u32) -> Vec<u8> {
        let mut body = DbusEncoder::new();
        body.write_string(":1.42").unwrap();
        let raw_body = body.into_zeroizing();
        let mut enc = DbusEncoder::new();
        enc.write_u8(b'l');
        enc.write_u8(MSG_TYPE_SIGNAL);
        enc.write_u8(0);
        enc.write_u8(1);
        enc.write_u32(raw_body.len() as u32);
        enc.write_u32(serial);
        enc.write_array(8, |e| {
            e.pad_to(8);
            e.write_u8(HDR_PATH);
            e.write_signature("o")?;
            e.write_object_path("/org/freedesktop/DBus")?;
            e.pad_to(8);
            e.write_u8(HDR_INTERFACE);
            e.write_signature("s")?;
            e.write_string("org.freedesktop.DBus")?;
            e.pad_to(8);
            e.write_u8(HDR_MEMBER);
            e.write_signature("s")?;
            e.write_string("NameAcquired")?;
            e.pad_to(8);
            e.write_u8(HDR_SIGNATURE);
            e.write_signature("g")?;
            e.write_signature("s")?;
            Ok(())
        })
        .unwrap();
        enc.pad_to(8);
        let mut out = enc.into_zeroizing().to_vec();
        out.extend_from_slice(&raw_body);
        out
    }

    fn spawn_mock_secret_service(
        sock_path: &std::path::Path,
        state: Arc<Mutex<MockSecretServiceState>>,
        stop: Arc<AtomicBool>,
    ) -> thread::JoinHandle<()> {
        let listener = UnixListener::bind(sock_path).expect("bind mock dbus socket");
        thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let mut nul = [0u8; 1];
                if stream.read_exact(&mut nul).is_err() || nul[0] != 0 {
                    continue;
                }
                let test_deadline = Instant::now() + Duration::from_secs(5);
                let Ok(auth_line) = read_crlf_line_bounded(&mut stream, 512, test_deadline) else {
                    continue;
                };
                assert!(auth_line.starts_with("AUTH EXTERNAL "));
                let _ = stream.write_all(b"OK 0123456789abcdef0123456789abcdef\r\n");
                let Ok(begin_line) = read_crlf_line_bounded(&mut stream, 128, test_deadline) else {
                    continue;
                };
                assert_eq!(begin_line, "BEGIN");

                let mut srv_serial = 100u32;
                let session_path = "/org/freedesktop/secrets/session/s1".to_string();

                while let Some(msg) = read_server_msg(&mut stream) {
                    srv_serial += 1;
                    match msg.member.as_deref() {
                        Some("Hello") => {
                            let sig = encode_signal_name_acquired(srv_serial);
                            srv_serial += 1;
                            let _ = stream.write_all(&sig);
                            let mut b = DbusEncoder::new();
                            b.write_string(":1.42").unwrap();
                            let raw = b.into_zeroizing();
                            let reply =
                                encode_method_return(srv_serial, msg.serial, "s", &raw).unwrap();
                            let _ = stream.write_all(&reply);
                        }
                        Some("OpenSession") => {
                            let mut b = DbusEncoder::new();
                            b.write_variant_string("").unwrap();
                            b.write_object_path(&session_path).unwrap();
                            let raw = b.into_zeroizing();
                            let reply =
                                encode_method_return(srv_serial, msg.serial, "vo", &raw).unwrap();
                            let _ = stream.write_all(&reply);
                        }
                        Some("Get") => {
                            let st = state.lock().unwrap();
                            let mut b = DbusEncoder::new();
                            b.write_signature("b").unwrap();
                            b.write_bool(st.collection_locked);
                            let raw = b.into_zeroizing();
                            let reply =
                                encode_method_return(srv_serial, msg.serial, "v", &raw).unwrap();
                            let _ = stream.write_all(&reply);
                        }
                        Some("SearchItems") => {
                            let mut dec = DbusDecoder::new(&msg.body, msg.little_endian);
                            let end = dec.read_array_bounds(8).unwrap();
                            let mut query = BTreeMap::new();
                            while dec.pos() < end {
                                dec.align(8).unwrap();
                                let k = dec.read_string().unwrap();
                                let v = dec.read_string().unwrap();
                                query.insert(k, v);
                            }
                            let st = state.lock().unwrap();
                            let mut unlocked = Vec::new();
                            let mut locked = Vec::new();
                            for item in &st.items {
                                if query.iter().all(|(k, v)| item.attrs.get(k) == Some(v)) {
                                    if item.locked {
                                        locked.push(item.path.clone());
                                    } else {
                                        unlocked.push(item.path.clone());
                                    }
                                }
                            }
                            let u_refs: Vec<&str> = unlocked.iter().map(String::as_str).collect();
                            let l_refs: Vec<&str> = locked.iter().map(String::as_str).collect();
                            let mut b = DbusEncoder::new();
                            b.write_object_path_array(&u_refs).unwrap();
                            b.write_object_path_array(&l_refs).unwrap();
                            let raw = b.into_zeroizing();
                            let reply =
                                encode_method_return(srv_serial, msg.serial, "aoao", &raw).unwrap();
                            let _ = stream.write_all(&reply);
                        }
                        Some("GetSecrets") => {
                            let mut dec = DbusDecoder::new(&msg.body, msg.little_endian);
                            let requested = dec.read_object_path_array().unwrap();
                            let req_sess = dec.read_object_path().unwrap();
                            let st = state.lock().unwrap();
                            let mut b = DbusEncoder::new();
                            b.write_array(8, |enc| {
                                for p in &requested {
                                    if let Some(item) = st.items.iter().find(|it| &it.path == p) {
                                        enc.pad_to(8);
                                        enc.write_object_path(&item.path)?;
                                        enc.pad_to(8);
                                        enc.write_object_path(&req_sess)?;
                                        enc.write_byte_array(&[])?;
                                        enc.write_byte_array(&item.secret)?;
                                        enc.write_string("application/octet-stream")?;
                                    }
                                }
                                Ok(())
                            })
                            .unwrap();
                            let raw = b.into_zeroizing();
                            let reply =
                                encode_method_return(srv_serial, msg.serial, "a{o(oayays)}", &raw)
                                    .unwrap();
                            let _ = stream.write_all(&reply);
                        }
                        Some("CreateItem") => {
                            let mut dec = DbusDecoder::new(&msg.body, msg.little_endian);
                            let props_end = dec.read_array_bounds(8).unwrap();
                            let mut attrs = BTreeMap::new();
                            while dec.pos() < props_end {
                                dec.align(8).unwrap();
                                let k = dec.read_string().unwrap();
                                let vsig = dec.read_signature().unwrap();
                                if k == "org.freedesktop.Secret.Item.Attributes" && vsig == "a{ss}"
                                {
                                    let aend = dec.read_array_bounds(8).unwrap();
                                    while dec.pos() < aend {
                                        dec.align(8).unwrap();
                                        let ak = dec.read_string().unwrap();
                                        let av = dec.read_string().unwrap();
                                        attrs.insert(ak, av);
                                    }
                                } else {
                                    dec.skip_value(&vsig, 0).unwrap();
                                }
                            }
                            dec.align(8).unwrap();
                            let _sess = dec.read_object_path().unwrap();
                            let _params = dec.read_byte_array_zeroizing().unwrap();
                            let secret = dec.read_byte_array_zeroizing().unwrap();
                            let _ctype = dec.read_string().unwrap();
                            let _replace = dec.read_bool().unwrap();

                            let mut st = state.lock().unwrap();
                            if st.collection_locked {
                                let mut b = DbusEncoder::new();
                                b.write_object_path("/").unwrap();
                                b.write_object_path("/org/freedesktop/secrets/prompt/p1")
                                    .unwrap();
                                let raw = b.into_zeroizing();
                                let reply =
                                    encode_method_return(srv_serial, msg.serial, "oo", &raw)
                                        .unwrap();
                                let _ = stream.write_all(&reply);
                            } else {
                                st.next_id += 1;
                                let path = format!(
                                    "/org/freedesktop/secrets/collection/default/{}",
                                    st.next_id
                                );
                                st.items.push(MockItem {
                                    path: path.clone(),
                                    attrs,
                                    secret: secret.to_vec(),
                                    locked: false,
                                });
                                let mut b = DbusEncoder::new();
                                b.write_object_path(&path).unwrap();
                                b.write_object_path("/").unwrap();
                                let raw = b.into_zeroizing();
                                let reply =
                                    encode_method_return(srv_serial, msg.serial, "oo", &raw)
                                        .unwrap();
                                let _ = stream.write_all(&reply);
                            }
                        }
                        Some("Delete") => {
                            let target = msg.path.clone().unwrap_or_default();
                            let mut st = state.lock().unwrap();
                            st.items.retain(|it| it.path != target);
                            let mut b = DbusEncoder::new();
                            b.write_object_path("/").unwrap();
                            let raw = b.into_zeroizing();
                            let reply =
                                encode_method_return(srv_serial, msg.serial, "o", &raw).unwrap();
                            let _ = stream.write_all(&reply);
                        }
                        Some("Close") => {
                            state.lock().unwrap().closed_sessions += 1;
                            break;
                        }
                        _ => {
                            let err = encode_error_reply(
                                srv_serial,
                                msg.serial,
                                "org.freedesktop.DBus.Error.UnknownMethod",
                                "unknown method",
                            )
                            .unwrap();
                            let _ = stream.write_all(&err);
                        }
                    }
                }
            }
        })
    }

    #[test]
    fn non_utf8_profile_roots_produce_distinct_lossless_bindings() {
        let tmp = tempfile::tempdir().unwrap();
        let root_a = tmp.path().join(OsString::from_vec(b"root-\xfe".to_vec()));
        let root_b = tmp.path().join(OsString::from_vec(b"root-\xff".to_vec()));
        let mgr_a = ProfileManager::new(&root_a).unwrap();
        let mgr_b = ProfileManager::new(&root_b).unwrap();
        let prof_a = mgr_a.open_or_create(ProfileKind::Human, "same").unwrap();
        let prof_b = mgr_b.open_or_create(ProfileKind::Human, "same").unwrap();
        assert_ne!(
            lossless_linux_profile_binding(&prof_a),
            lossless_linux_profile_binding(&prof_b),
            "distinct non-UTF-8 profile roots must never collide"
        );
    }

    #[test]
    fn linux_secret_service_round_trips_isolates_profiles_and_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path().join("profiles")).unwrap();
        let human_a = mgr.open_or_create(ProfileKind::Human, "ss-a").unwrap();
        let human_b = mgr.open_or_create(ProfileKind::Human, "ss-b").unwrap();
        let human_locked = mgr.open_or_create(ProfileKind::Human, "ss-locked").unwrap();
        let agent = mgr.open_or_create(ProfileKind::Agent, "ss-agent").unwrap();

        // 1. Remote `tcp:` bus address MUST fail closed without creating any profile files!
        let bad_provider = LinuxSecretServiceKeyProvider::with_bus_address_and_service(
            "tcp:host=127.0.0.1,port=1234",
            "rust-browser-test",
        );
        assert!(matches!(
            bad_provider.load_or_create(&human_a),
            Err(VaultError::OsKeychainUnavailable(_))
        ));
        assert!(!human_a.data_dir().join(SECRET_SERVICE_LOCK_NAME).exists());
        assert!(!human_a.data_dir().join("storage.master.key").exists());

        // 2. Live Unix-socket mock `org.freedesktop.secrets` server (SO_PEERCRED + SASL EXTERNAL)
        let sock_path = tmp.path().join("dbus.sock");
        let state = Arc::new(Mutex::new(MockSecretServiceState {
            items: Vec::new(),
            collection_locked: false,
            next_id: 0,
            closed_sessions: 0,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let srv = spawn_mock_secret_service(&sock_path, Arc::clone(&state), Arc::clone(&stop));
        let provider = LinuxSecretServiceKeyProvider::with_bus_address_and_service(
            format!("unix:path={}", sock_path.display()),
            "rust-browser-test",
        );

        // Agent profile rejected before touching D-Bus!
        assert!(matches!(
            provider.load_or_create(&agent),
            Err(VaultError::ForbiddenProfileKind(ProfileKind::Agent))
        ));

        // Locked collection MUST fail closed with ZERO lockfile created in `human_locked`!
        state.lock().unwrap().collection_locked = true;
        assert!(matches!(
            provider.load_or_create(&human_locked),
            Err(VaultError::OsKeychainUnavailable(
                "linux_secret_service_locked"
            ))
        ));
        assert!(
            !human_locked
                .data_dir()
                .join(SECRET_SERVICE_LOCK_NAME)
                .exists(),
            "locked keyring must never create a persistent lockfile"
        );
        state.lock().unwrap().collection_locked = false;

        // Read-only load_existing before creation returns None.
        assert!(provider.load_existing(&human_a).unwrap().is_none());

        // Create key for human_a, verify round-trip + distinct key for human_b + CredentialVault.
        let key_a1 = provider.load_or_create(&human_a).unwrap();
        let key_a2 = provider.load_existing(&human_a).unwrap().unwrap();
        assert_eq!(key_a1.as_bytes(), key_a2.as_bytes());
        assert!(!human_a.data_dir().join("storage.master.key").exists());

        let key_b1 = provider.load_or_create(&human_b).unwrap();
        assert_ne!(key_a1.as_bytes(), key_b1.as_bytes());

        let vault = CredentialVault::open(human_a.clone(), &provider).unwrap();
        let origin = OriginKey::parse_https("https://vault.example/login").unwrap();
        let secret = StoredSecret::new("linux-ss-pw").unwrap();
        vault.put(&origin, "carol", &secret).unwrap();
        let got = vault
            .get_for_exact_origin(&OriginKey::parse_https("https://vault.example/app").unwrap())
            .unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].secret.expose(), "linux-ss-pw");

        // 3. Locked item MUST fail closed!
        state.lock().unwrap().items[0].locked = true;
        assert!(matches!(
            provider.load_existing(&human_a),
            Err(VaultError::OsKeychainUnavailable(
                "linux_secret_service_locked"
            ))
        ));
        state.lock().unwrap().items[0].locked = false;

        // 4. Truncated/corrupted secret length (!= 32 bytes) MUST fail closed!
        let saved_secret = state.lock().unwrap().items[0].secret.clone();
        state.lock().unwrap().items[0].secret = vec![0x11; 16];
        assert!(matches!(
            provider.load_existing(&human_a),
            Err(VaultError::IntegrityCheckFailed)
        ));
        state.lock().unwrap().items[0].secret = saved_secret;

        // 5. Delete single key cleanly!
        assert!(provider.delete_key(&human_a).unwrap());
        assert!(provider.load_existing(&human_a).unwrap().is_none());

        // 6. Duplicate unlocked items for human_b MUST fail closed on BOTH load AND delete (MAJOR #3)!
        let dup = state.lock().unwrap().items[0].clone();
        state.lock().unwrap().items.push(MockItem {
            path: "/org/freedesktop/secrets/collection/default/99".into(),
            ..dup
        });
        assert!(matches!(
            provider.load_existing(&human_b),
            Err(VaultError::IntegrityCheckFailed)
        ));
        assert!(matches!(
            provider.delete_key(&human_b),
            Err(VaultError::IntegrityCheckFailed)
        ));
        assert_eq!(
            state.lock().unwrap().items.len(),
            2,
            "duplicate-key deletion must fail closed without destroying either key"
        );

        stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&sock_path);
        srv.join().unwrap();
        assert!(state.lock().unwrap().closed_sessions >= 8);
    }

    #[test]
    fn slow_drip_peer_hits_absolute_operation_deadline_during_partial_io() {
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("slow-drip.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind slow-drip socket");
        let srv = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut drain = [0u8; 64];
                let _ = stream.read(&mut drain);
                // Drip 1 byte every 60ms (never completing a CRLF within the 250ms absolute deadline).
                for &b in b"OK 0123456789abcdef0123456789abcdef\r\n" {
                    thread::sleep(Duration::from_millis(60));
                    if stream.write_all(&[b]).is_err() {
                        break;
                    }
                }
            }
        });

        let addr = UnixBusAddress::Path(sock_path.to_string_lossy().into_owned());
        let start = Instant::now();
        let res = SecretServiceClient::connect_with_timeout(&addr, Duration::from_millis(250));
        let elapsed = start.elapsed();
        assert!(matches!(
            res,
            Err(VaultError::OsKeychainUnavailable(
                "linux_dbus_deadline_exceeded"
            ))
        ));
        assert!(
            elapsed < Duration::from_secs(1),
            "slow-drip peer stretched past absolute deadline ({elapsed:?})"
        );
        let _ = srv.join();
    }
}
