//! Mandatory local pinned-IP HTTP/1.1 + CONNECT enforcement proxy for Chromium (B1 #2).
//!
//! Security properties:
//! - Binds strictly to `127.0.0.1:0` (ephemeral loopback port).
//! - Requires per-launch CSPRNG `Proxy-Authorization: Basic` credentials verified in constant time
//!   BEFORE any DNS lookup or outbound connection (`407 Proxy Authentication Required`).
//! - Uses mature `httparse` (RFC 9112) for BOTH client request and upstream response header parsing
//!   with absolute header deadlines (slowloris defense).
//! - Plaintext HTTP forwarding accepts STRICTLY `http://` (NEVER writes plaintext HTTP to an
//!   `https://` URL!) and enforces an explicit destination port allowlist.
//! - Rejects request smuggling (TE+CL, duplicate `Host`/`Proxy-Authorization`/`Location`, obs-fold,
//!   malformed/mismatched `Host` on both HTTP and CONNECT, `Connection` tokens targeting framing
//!   headers, truncated request bodies).
//! - Strips `Proxy-Authorization` and RFC 9110 hop-by-hop headers before forwarding upstream, and
//!   reconstructs canonical framing (`Host`, `Connection: close`, exact `Content-Length`).
//! - Handles leading `1xx` informational responses (rejecting `101 Switching Protocols` on plain
//!   HTTP), validates upstream response framing (`TE+CL` / conflicting `CL` -> `502`), strips
//!   response-side hop-by-hop headers, and validates `3xx` `Location` redirects BEFORE forwarding.
//! - Resolves DNS once via `NetworkPolicy` (validating ALL A/AAAA records against IANA IPv4/IPv6
//!   special-purpose ranges + `allowed_loopback_ports`) and dials strictly pre-validated pinned IPs.
//! - Applies Class K-Filter content blocking (`adblock-rust`, MPL-2.0) before outbound dial.

pub mod fetch;
pub mod filter;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use filter::ContentFilter;
use rb_core::crypto::{CryptoError, SecretToken, ct_eq};
use rb_core::net_policy::{NetPolicyError, NetworkPolicy, canonical_host, is_blocked_ip};
use std::collections::HashMap;
use std::io::{self, BufReader, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use thiserror::Error;
use url::{Host, Url};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const MAX_HEADER_BYTES: usize = 32 * 1024;
pub const MAX_HEADER_COUNT: usize = 128;
pub const MAX_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_INFO_RESPONSES: usize = 4;
pub const DEFAULT_MAX_ACTIVE_CONNECTIONS: usize = 64;
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_GLOBAL_ACTIVE_PROXY_WORKERS: usize = 128;
const MAX_GLOBAL_ACTIVE_PROXY_TASKS: usize = 128;
const MAX_GLOBAL_ACTIVE_DNS_LOOKUPS: usize = 16;
const PROXY_SHUTDOWN_WAIT: Duration = Duration::from_secs(2);
static GLOBAL_ACTIVE_PROXY_WORKERS: AtomicUsize = AtomicUsize::new(0);
static GLOBAL_ACTIVE_PROXY_TASKS: AtomicUsize = AtomicUsize::new(0);
static GLOBAL_ACTIVE_DNS_LOOKUPS: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("network policy error: {0}")]
    Policy(#[from] NetPolicyError),
    #[error("CSPRNG error: {0}")]
    Crypto(#[from] CryptoError),
}

/// Per-launch CSPRNG Basic proxy credentials (zeroized on drop; redacted `Debug`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ProxyCredentials {
    username: String,
    password: SecretToken,
    expected_basic_header: Vec<u8>,
}

impl std::fmt::Debug for ProxyCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProxyCredentials(<redacted>)")
    }
}

impl ProxyCredentials {
    pub fn generate() -> Result<Self, CryptoError> {
        let user_tok = SecretToken::generate()?;
        let pass_tok = SecretToken::generate()?;
        let username = format!("rb-{}", &user_tok.as_str()[..16]);
        let mut raw_pair = format!("{username}:{}", pass_tok.as_str());
        let encoded = format!("Basic {}", BASE64.encode(raw_pair.as_bytes())).into_bytes();
        raw_pair.zeroize();
        Ok(Self {
            username,
            password: pass_tok,
            expected_basic_header: encoded,
        })
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn password(&self) -> &str {
        self.password.as_str()
    }

    /// Raw `Basic <base64>` header value for authenticated test clients.
    pub fn basic_header_value(&self) -> &str {
        std::str::from_utf8(&self.expected_basic_header).expect("valid ASCII Basic header")
    }

    /// Constant-time verification of `Proxy-Authorization` header value.
    pub fn verify_header(&self, supplied: &str) -> bool {
        ct_eq(&self.expected_basic_header, supplied.trim().as_bytes())
    }
}

/// Atomic proxy telemetry counters (no URLs, headers, or tokens retained).
#[derive(Debug, Default)]
pub struct ProxyStats {
    pub allowed_http: AtomicUsize,
    pub allowed_connect: AtomicUsize,
    pub blocked_auth: AtomicUsize,
    pub blocked_policy: AtomicUsize,
    pub blocked_redirect: AtomicUsize,
    pub blocked_adblock: AtomicUsize,
    pub blocked_malformed: AtomicUsize,
    pub rejected_capacity: AtomicUsize,
}

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub net_policy: NetworkPolicy,
    /// When `net_policy.allow_loopback_for_tests == true` and this list is non-empty,
    /// loopback destinations (`127.0.0.1`, `::1`, `localhost`) are permitted ONLY on these ports.
    /// Ignored (loopback always blocked) when `net_policy.allow_loopback_for_tests == false`.
    pub allowed_loopback_ports: Vec<u16>,
    /// Allowed destination TCP ports for `CONNECT` tunnels (defaults to `[443, 8443]`, plus
    /// `[80, 8080]` when `net_policy.allow_http == true`, plus `allowed_loopback_ports` in tests).
    pub allowed_connect_ports: Option<Vec<u16>>,
    /// Allowed destination TCP ports for plaintext `http://` forwarding (defaults to `[80, 8080]`,
    /// plus `allowed_loopback_ports` in tests).
    pub allowed_http_ports: Option<Vec<u16>>,
    pub max_active_connections: usize,
    pub io_timeout: Duration,
    pub connect_timeout: Duration,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            net_policy: NetworkPolicy::default(),
            allowed_loopback_ports: Vec::new(),
            allowed_connect_ports: None,
            allowed_http_ports: None,
            max_active_connections: DEFAULT_MAX_ACTIVE_CONNECTIONS,
            io_timeout: DEFAULT_IO_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        }
    }
}

// Private to this crate. The N3 example compiles this source as a module
// with its own crate root. No Cargo feature or runtime setting can replace
// the production endpoint.
pub(crate) struct Endpoint;

impl Endpoint {
    pub(crate) fn bind() -> io::Result<(Self, TcpListener)> {
        Ok((Self, TcpListener::bind("127.0.0.1:0")?))
    }

    pub(crate) fn authorized(
        &self,
        creds: &ProxyCredentials,
        header: Option<&str>,
        _method: &str,
    ) -> bool {
        header.is_some_and(|value| creds.verify_header(value))
    }
}

struct ProxyRuntime {
    endpoint: crate::Endpoint,
    cfg: ProxyConfig,
    creds: Arc<ProxyCredentials>,
    filter: ContentFilter,
    stats: Arc<ProxyStats>,
    active_conns: AtomicUsize,
    next_stream_id: AtomicUsize,
    active_streams: Mutex<HashMap<usize, TcpStream>>,
    shutdown: Arc<AtomicBool>,
}

struct ActiveConnGuard {
    runtime: Arc<ProxyRuntime>,
    stream_id: usize,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.runtime
            .active_streams
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.stream_id);
        self.runtime.active_conns.fetch_sub(1, Ordering::AcqRel);
        GLOBAL_ACTIVE_PROXY_WORKERS.fetch_sub(1, Ordering::AcqRel);
    }
}

struct TrackedStreamGuard<'a> {
    runtime: &'a ProxyRuntime,
    stream_id: usize,
}

struct ProxyTaskGuard;

impl Drop for ProxyTaskGuard {
    fn drop(&mut self) {
        GLOBAL_ACTIVE_PROXY_TASKS.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_proxy_task() -> Option<ProxyTaskGuard> {
    let mut active = GLOBAL_ACTIVE_PROXY_TASKS.load(Ordering::Acquire);
    loop {
        if active >= MAX_GLOBAL_ACTIVE_PROXY_TASKS {
            return None;
        }
        match GLOBAL_ACTIVE_PROXY_TASKS.compare_exchange_weak(
            active,
            active + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return Some(ProxyTaskGuard),
            Err(observed) => active = observed,
        }
    }
}

struct DnsLookupGuard<'a> {
    active_count: &'a AtomicUsize,
}

impl Drop for DnsLookupGuard<'_> {
    fn drop(&mut self) {
        self.active_count.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_dns_lookup_from(
    active_count: &AtomicUsize,
    capacity: usize,
) -> Option<DnsLookupGuard<'_>> {
    try_acquire_bounded_slot(active_count, capacity).then(|| DnsLookupGuard { active_count })
}

fn try_acquire_dns_lookup() -> Option<DnsLookupGuard<'static>> {
    try_acquire_dns_lookup_from(&GLOBAL_ACTIVE_DNS_LOOKUPS, MAX_GLOBAL_ACTIVE_DNS_LOOKUPS)
}

fn try_acquire_bounded_slot(active_count: &AtomicUsize, capacity: usize) -> bool {
    let mut active = active_count.load(Ordering::Acquire);
    loop {
        if active >= capacity {
            return false;
        }
        match active_count.compare_exchange_weak(
            active,
            active + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(observed) => active = observed,
        }
    }
}

fn set_relay_timeout(
    stream: &TcpStream,
    writing: bool,
    deadline: Instant,
    idle_timeout: Duration,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    if shutdown.load(Ordering::Acquire) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "proxy is shutting down",
        ));
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "proxy relay deadline exceeded",
        ));
    }
    let timeout = idle_timeout.min(remaining);
    if writing {
        stream.set_write_timeout(Some(timeout))
    } else {
        stream.set_read_timeout(Some(timeout))
    }
}

fn write_all_until(
    stream: &mut TcpStream,
    mut bytes: &[u8],
    deadline: Instant,
    idle_timeout: Duration,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    while !bytes.is_empty() {
        set_relay_timeout(stream, true, deadline, idle_timeout, shutdown)?;
        match stream.write(bytes) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "proxy relay wrote zero bytes",
                ));
            }
            Ok(written) => bytes = &bytes[written..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn relay_stream_until(
    reader: &mut TcpStream,
    writer: &mut TcpStream,
    deadline: Instant,
    idle_timeout: Duration,
    shutdown: &AtomicBool,
) -> io::Result<u64> {
    let mut buffer = [0u8; 16 * 1024];
    let mut copied = 0u64;
    loop {
        set_relay_timeout(reader, false, deadline, idle_timeout, shutdown)?;
        let count = match reader.read(&mut buffer) {
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if count == 0 {
            return Ok(copied);
        }
        write_all_until(writer, &buffer[..count], deadline, idle_timeout, shutdown)?;
        copied = copied.saturating_add(count as u64);
    }
}

fn copy_reader_until<R: Read>(
    reader: &mut R,
    source: &TcpStream,
    writer: &mut TcpStream,
    limit: Option<u64>,
    deadline: Instant,
    idle_timeout: Duration,
    shutdown: &AtomicBool,
) -> io::Result<u64> {
    let mut buffer = [0u8; 16 * 1024];
    let mut copied = 0u64;
    loop {
        let read_len = match limit {
            Some(limit) if copied >= limit => return Ok(copied),
            Some(limit) => buffer
                .len()
                .min(usize::try_from(limit - copied).unwrap_or(usize::MAX)),
            None => buffer.len(),
        };
        set_relay_timeout(source, false, deadline, idle_timeout, shutdown)?;
        let count = match reader.read(&mut buffer[..read_len]) {
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if count == 0 {
            return Ok(copied);
        }
        write_all_until(writer, &buffer[..count], deadline, idle_timeout, shutdown)?;
        copied = copied.saturating_add(count as u64);
    }
}

fn read_exact_from_buf_until(
    reader: &mut BufReader<TcpStream>,
    mut bytes: &mut [u8],
    deadline: Instant,
    idle_timeout: Duration,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    while !bytes.is_empty() {
        set_relay_timeout(reader.get_ref(), false, deadline, idle_timeout, shutdown)?;
        match reader.read(bytes) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "proxy relay body ended early",
                ));
            }
            Ok(read) => {
                let remaining = bytes;
                bytes = &mut remaining[read..];
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn read_crlf_line_until(
    reader: &mut BufReader<TcpStream>,
    source: &TcpStream,
    line: &mut Vec<u8>,
    max_bytes: usize,
    deadline: Instant,
    idle_timeout: Duration,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    line.clear();
    loop {
        if line.len() >= max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "proxy relay line exceeded limit",
            ));
        }
        set_relay_timeout(source, false, deadline, idle_timeout, shutdown)?;
        let mut byte = [0u8; 1];
        match reader.read(&mut byte) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "proxy relay line ended early",
                ));
            }
            Ok(_) => line.push(byte[0]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
        if line.ends_with(b"\r\n") {
            return Ok(());
        }
        if byte[0] == b'\n' || (line.len() >= 2 && line[line.len() - 2] == b'\r') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "proxy relay line contained a bare LF or CR",
            ));
        }
    }
}

fn run_cancellable_proxy_task<T: Send + 'static>(
    deadline: Instant,
    shutdown: Arc<AtomicBool>,
    task: impl FnOnce(Instant, Arc<AtomicBool>) -> Result<T, u16> + Send + 'static,
) -> Result<T, u16> {
    let guard = try_acquire_proxy_task().ok_or(503u16)?;
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    let task_shutdown = Arc::clone(&shutdown);
    thread::Builder::new()
        .name("rb-net-proxy-task".into())
        .spawn(move || {
            let _guard = guard;
            let _ = sender.send(task(deadline, task_shutdown));
        })
        .map_err(|_| 503u16)?;

    loop {
        if shutdown.load(Ordering::Acquire) {
            return Err(503);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(504);
        }
        match receiver.recv_timeout(remaining.min(Duration::from_millis(10))) {
            Ok(result) => return result,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return Err(502),
        }
    }
}

impl Drop for TrackedStreamGuard<'_> {
    fn drop(&mut self) {
        self.runtime
            .active_streams
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.stream_id);
    }
}

/// Running local enforcement proxy handle. Shuts down cleanly when dropped.
pub struct LocalEnforcementProxy {
    addr: SocketAddr,
    creds: Arc<ProxyCredentials>,
    stats: Arc<ProxyStats>,
    runtime: Arc<ProxyRuntime>,
    accept_thread: Option<thread::JoinHandle<()>>,
}

impl LocalEnforcementProxy {
    /// Start the local enforcement proxy bound strictly to `127.0.0.1:0`.
    pub fn start(cfg: ProxyConfig, filter: ContentFilter) -> Result<Self, ProxyError> {
        let (endpoint, listener) = crate::Endpoint::bind()?;
        let addr = listener.local_addr()?;
        let creds = Arc::new(ProxyCredentials::generate()?);
        let stats = Arc::new(ProxyStats::default());
        let runtime = Arc::new(ProxyRuntime {
            endpoint,
            cfg,
            creds: Arc::clone(&creds),
            filter,
            stats: Arc::clone(&stats),
            active_conns: AtomicUsize::new(0),
            next_stream_id: AtomicUsize::new(1),
            active_streams: Mutex::new(HashMap::new()),
            shutdown: Arc::new(AtomicBool::new(false)),
        });

        let rt = Arc::clone(&runtime);
        let accept_thread = thread::Builder::new()
            .name("rb-net-proxy-accept".into())
            .spawn(move || accept_loop(listener, rt))?;

        Ok(Self {
            addr,
            creds,
            stats,
            runtime,
            accept_thread: Some(accept_thread),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn proxy_server_arg(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    pub fn credentials(&self) -> &ProxyCredentials {
        &self.creds
    }

    pub fn stats(&self) -> &Arc<ProxyStats> {
        &self.stats
    }

    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.runtime.shutdown.store(true, Ordering::Release);
        {
            let streams = self
                .runtime
                .active_streams
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for stream in streams.values() {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
        let deadline = Instant::now() + PROXY_SHUTDOWN_WAIT;
        while self.runtime.active_conns.load(Ordering::Acquire) > 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for LocalEnforcementProxy {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn accept_loop(listener: TcpListener, rt: Arc<ProxyRuntime>) {
    while !rt.shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                if rt.shutdown.load(Ordering::Acquire) {
                    break;
                }
                if !try_acquire_slot(&rt) {
                    rt.stats.rejected_capacity.fetch_add(1, Ordering::Relaxed);
                    let mut s = stream;
                    let _ = write_error_response(&mut s, 503, "Service Unavailable", None);
                    continue;
                }
                let guard = ActiveConnGuard {
                    runtime: Arc::clone(&rt),
                    stream_id: rt.next_stream_id.fetch_add(1, Ordering::Relaxed),
                };
                let tracked_stream = match stream.try_clone() {
                    Ok(stream) => stream,
                    Err(_) => {
                        drop(guard);
                        continue;
                    }
                };
                rt.active_streams
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .insert(guard.stream_id, tracked_stream);
                let rt_worker = Arc::clone(&rt);
                let _ = thread::Builder::new()
                    .name("rb-net-proxy-conn".into())
                    .spawn(move || {
                        let _guard = guard;
                        handle_client(stream, &rt_worker);
                    });
            }
            Err(_) => {
                if rt.shutdown.load(Ordering::Acquire) {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

fn try_acquire_slot(rt: &ProxyRuntime) -> bool {
    let limit = rt.cfg.max_active_connections.max(1);
    let mut global = GLOBAL_ACTIVE_PROXY_WORKERS.load(Ordering::Acquire);
    loop {
        if global >= MAX_GLOBAL_ACTIVE_PROXY_WORKERS {
            return false;
        }
        match GLOBAL_ACTIVE_PROXY_WORKERS.compare_exchange_weak(
            global,
            global + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => break,
            Err(observed) => global = observed,
        }
    }
    let mut cur = rt.active_conns.load(Ordering::Acquire);
    loop {
        if cur >= limit {
            GLOBAL_ACTIVE_PROXY_WORKERS.fetch_sub(1, Ordering::AcqRel);
            return false;
        }
        match rt.active_conns.compare_exchange_weak(
            cur,
            cur + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(observed) => cur = observed,
        }
    }
}

fn track_proxy_stream<'a>(
    runtime: &'a ProxyRuntime,
    stream: &TcpStream,
) -> io::Result<TrackedStreamGuard<'a>> {
    let stream_id = runtime.next_stream_id.fetch_add(1, Ordering::Relaxed);
    runtime
        .active_streams
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(stream_id, stream.try_clone()?);
    Ok(TrackedStreamGuard { runtime, stream_id })
}

/// Read raw header bytes up to `\r\n\r\n` with BOTH byte limit AND true per-syscall absolute deadline.
fn read_raw_header_bytes(
    reader: &mut BufReader<TcpStream>,
    deadline: Instant,
    shutdown: Option<&AtomicBool>,
) -> Result<Vec<u8>, u16> {
    let mut raw = Vec::new();
    let mut single = [0u8; 1];
    loop {
        if shutdown.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            return Err(503);
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(408);
        }
        let remaining = deadline.saturating_duration_since(now);
        let timeout = (if shutdown.is_some() {
            remaining.min(Duration::from_millis(100))
        } else {
            remaining
        })
        .max(Duration::from_millis(1));
        let _ = reader.get_ref().set_read_timeout(Some(timeout));

        let n = match reader.read(&mut single) {
            Ok(n) => n,
            Err(error)
                if shutdown.is_some()
                    && matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
            {
                continue;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(408);
            }
            Err(_) => return Err(400),
        };
        if n == 0 {
            return Err(400);
        }
        raw.push(single[0]);
        if raw.len() > MAX_HEADER_BYTES {
            return Err(431);
        }
        if raw.ends_with(b"\r\n\r\n") {
            return Ok(raw);
        }
        // Reject bare `\n\n` (strict RFC 9112 CRLF delimiter prevents line-ending smuggling).
        if raw.ends_with(b"\n\n") {
            return Err(400);
        }
    }
}

struct ParsedRequest {
    method: String,
    target: String,
    version: u8,
    headers: Vec<(String, String)>,
}

fn parse_http_request(
    reader: &mut BufReader<TcpStream>,
    deadline: Instant,
    shutdown: &AtomicBool,
) -> Result<ParsedRequest, u16> {
    let raw = read_raw_header_bytes(reader, deadline, Some(shutdown))?;
    let mut hdr_buf = [httparse::EMPTY_HEADER; MAX_HEADER_COUNT];
    let mut req = httparse::Request::new(&mut hdr_buf);
    match req.parse(&raw) {
        Ok(httparse::Status::Complete(consumed)) if consumed == raw.len() => {}
        Ok(_) => return Err(400),
        Err(httparse::Error::TooManyHeaders) => return Err(431),
        Err(_) => return Err(400),
    }

    let method = req.method.ok_or(400u16)?.to_string();
    let target = req.path.ok_or(400u16)?.to_string();
    let version = req.version.ok_or(400u16)?;

    let mut headers = Vec::with_capacity(req.headers.len());
    for h in req.headers.iter() {
        let val = std::str::from_utf8(h.value).map_err(|_| 400u16)?.trim();
        if val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err(400);
        }
        headers.push((h.name.to_string(), val.to_string()));
    }

    Ok(ParsedRequest {
        method,
        target,
        version,
        headers,
    })
}

struct ParsedResponse {
    version: u8,
    code: u16,
    reason: String,
    headers: Vec<(String, String)>,
}

fn parse_http_response(
    reader: &mut BufReader<TcpStream>,
    deadline: Instant,
    shutdown: &AtomicBool,
) -> Result<ParsedResponse, u16> {
    let raw = read_raw_header_bytes(reader, deadline, Some(shutdown)).map_err(|_| 502u16)?;
    let mut hdr_buf = [httparse::EMPTY_HEADER; MAX_HEADER_COUNT];
    let mut resp = httparse::Response::new(&mut hdr_buf);
    match resp.parse(&raw) {
        Ok(httparse::Status::Complete(consumed)) if consumed == raw.len() => {}
        _ => return Err(502),
    }
    let version = resp.version.ok_or(502u16)?;
    let code = resp.code.ok_or(502u16)?;
    let reason = resp.reason.unwrap_or("").to_string();

    let mut headers = Vec::with_capacity(resp.headers.len());
    for h in resp.headers.iter() {
        let val = std::str::from_utf8(h.value).map_err(|_| 502u16)?.trim();
        if val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err(502);
        }
        headers.push((h.name.to_string(), val.to_string()));
    }

    Ok(ParsedResponse {
        version,
        code,
        reason,
        headers,
    })
}

fn count_header(headers: &[(String, String)], key: &str) -> usize {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(key))
        .count()
}

fn find_header<'a>(headers: &'a [(String, String)], key: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

fn extract_dynamic_connection_tokens(headers: &[(String, String)]) -> Result<Vec<String>, u16> {
    let mut tokens = Vec::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("connection") {
            for tok in v.split(',') {
                let t = tok.trim().to_ascii_lowercase();
                if t.is_empty() {
                    continue;
                }
                // Reject smuggling attempts using `Connection` to strip framing/routing headers!
                if matches!(t.as_str(), "host" | "content-length" | "transfer-encoding") {
                    return Err(400);
                }
                tokens.push(t);
            }
        }
    }
    Ok(tokens)
}

fn handle_client(stream: TcpStream, rt: &ProxyRuntime) {
    let _ = stream.set_read_timeout(Some(rt.cfg.io_timeout));
    let _ = stream.set_write_timeout(Some(rt.cfg.io_timeout));
    let operation_deadline = Instant::now() + rt.cfg.io_timeout + rt.cfg.connect_timeout;

    let Ok(mut writer_stream) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);
    let header_deadline = Instant::now() + rt.cfg.io_timeout;

    let parsed = match parse_http_request(&mut reader, header_deadline, &rt.shutdown) {
        Ok(p) => p,
        Err(code) => {
            rt.stats.blocked_malformed.fetch_add(1, Ordering::Relaxed);
            let _ = write_error_response(&mut writer_stream, code, "Bad Request", None);
            return;
        }
    };

    if parsed.version > 1 {
        rt.stats.blocked_malformed.fetch_add(1, Ordering::Relaxed);
        let _ = write_error_response(&mut writer_stream, 505, "HTTP Version Not Supported", None);
        return;
    }

    // Anti-smuggling: reject duplicate Host or Proxy-Authorization headers, and validate
    // dynamic Connection tokens + framing BEFORE dispatching CONNECT or HTTP!
    if count_header(&parsed.headers, "host") > 1
        || count_header(&parsed.headers, "proxy-authorization") > 1
    {
        rt.stats.blocked_malformed.fetch_add(1, Ordering::Relaxed);
        let _ = write_error_response(&mut writer_stream, 400, "Bad Request", Some("dup-header"));
        return;
    }
    if parsed.version == 1 && find_header(&parsed.headers, "host").is_none() {
        rt.stats.blocked_malformed.fetch_add(1, Ordering::Relaxed);
        let _ = write_error_response(&mut writer_stream, 400, "Bad Request", Some("missing-host"));
        return;
    }
    let dynamic_hop_by_hop = match extract_dynamic_connection_tokens(&parsed.headers) {
        Ok(t) => t,
        Err(code) => {
            rt.stats.blocked_malformed.fetch_add(1, Ordering::Relaxed);
            let _ = write_error_response(
                &mut writer_stream,
                code,
                "Bad Request",
                Some("smuggling-connection-token"),
            );
            return;
        }
    };
    let body_len = match validate_client_framing(&parsed.headers) {
        Ok(n) => n,
        Err(code) => {
            rt.stats.blocked_malformed.fetch_add(1, Ordering::Relaxed);
            let _ = write_error_response(&mut writer_stream, code, "Bad Request", None);
            return;
        }
    };

    // 1. Constant-time Proxy-Authorization check BEFORE ANY DNS or outbound socket work!
    if !rt.endpoint.authorized(
        &rt.creds,
        find_header(&parsed.headers, "proxy-authorization"),
        &parsed.method,
    ) {
        rt.stats.blocked_auth.fetch_add(1, Ordering::Relaxed);
        let _ = write_proxy_auth_required(&mut writer_stream);
        return;
    }

    if parsed.method == "CONNECT" {
        // RFC 9110 §9.3.6: CONNECT has no defined payload; reject non-zero Content-Length.
        if body_len > 0 {
            rt.stats.blocked_malformed.fetch_add(1, Ordering::Relaxed);
            let _ =
                write_error_response(&mut writer_stream, 400, "Bad Request", Some("connect-body"));
            return;
        }
        handle_connect(
            &parsed.target,
            &parsed.headers,
            reader,
            &mut writer_stream,
            rt,
            operation_deadline,
        );
    } else {
        handle_http_forward(
            &parsed.method,
            &parsed.target,
            &parsed.headers,
            body_len,
            &dynamic_hop_by_hop,
            &mut reader,
            &mut writer_stream,
            rt,
            operation_deadline,
        );
    }
}

fn is_connect_port_allowed(port: u16, cfg: &ProxyConfig) -> bool {
    if port == 0 {
        return false;
    }
    if let Some(explicit) = &cfg.allowed_connect_ports {
        return explicit.contains(&port);
    }
    if port == 443 || port == 8443 {
        return true;
    }
    if cfg.net_policy.allow_http && (port == 80 || port == 8080) {
        return true;
    }
    if cfg.net_policy.allow_loopback_for_tests && cfg.allowed_loopback_ports.contains(&port) {
        return true;
    }
    false
}

fn is_http_port_allowed(port: u16, cfg: &ProxyConfig) -> bool {
    if port == 0 {
        return false;
    }
    if let Some(explicit) = &cfg.allowed_http_ports {
        return explicit.contains(&port);
    }
    if port == 80 || port == 8080 {
        return true;
    }
    if cfg.net_policy.allow_loopback_for_tests && cfg.allowed_loopback_ports.contains(&port) {
        return true;
    }
    false
}

fn parse_authority(authority: &str) -> Option<(String, u16)> {
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('@')
        || authority.bytes().any(|b| b.is_ascii_whitespace())
    {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (ip_str, port_part) = rest.split_once("]:")?;
        let port: u16 = port_part.parse().ok()?;
        let _: std::net::Ipv6Addr = ip_str.parse().ok()?;
        return Some((format!("[{ip_str}]"), port));
    }
    let (host, port_str) = authority.rsplit_once(':')?;
    if host.is_empty() || host.contains(':') {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    Some((host.to_string(), port))
}

fn parse_host_header_optional_port(host_hdr: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = host_hdr.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('@')
        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
    {
        return None;
    }
    if let Some(parsed) = parse_authority(trimmed) {
        return Some(parsed);
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let ip_str = rest.strip_suffix(']')?;
        let _: std::net::Ipv6Addr = ip_str.parse().ok()?;
        return Some((format!("[{ip_str}]"), default_port));
    }
    if trimmed.contains(':') {
        return None;
    }
    Some((trimmed.to_string(), default_port))
}

fn enforce_loopback_port_restriction(ip: IpAddr, port: u16, cfg: &ProxyConfig) -> bool {
    let is_loopback = match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    };
    if !is_loopback {
        return true;
    }
    if !cfg.net_policy.allow_loopback_for_tests {
        return false;
    }
    // Fail-closed: even in test mode, loopback ports MUST be explicitly allowlisted.
    cfg.allowed_loopback_ports.contains(&port)
}

fn resolve_and_pin_url(
    raw_url: &str,
    rt: &ProxyRuntime,
    deadline: Instant,
    shutdown: Arc<AtomicBool>,
) -> Result<(Url, Vec<SocketAddr>), u16> {
    let cfg = &rt.cfg;
    if shutdown.load(Ordering::Acquire) {
        return Err(503);
    }
    if Instant::now() >= deadline {
        return Err(504);
    }
    let url = cfg
        .net_policy
        .validate_url_syntax(raw_url)
        .map_err(|_| 403u16)?;
    let port = url.port_or_known_default().ok_or(403u16)?;

    rt.endpoint.resolve(url, port, cfg, deadline, shutdown)
}

impl Endpoint {
    pub(crate) fn resolve(
        &self,
        url: Url,
        port: u16,
        cfg: &ProxyConfig,
        deadline: Instant,
        shutdown: Arc<AtomicBool>,
    ) -> Result<(Url, Vec<SocketAddr>), u16> {
        resolve_standard(url, port, cfg, deadline, shutdown)
    }
}

fn resolve_standard(
    url: Url,
    port: u16,
    cfg: &ProxyConfig,
    deadline: Instant,
    shutdown: Arc<AtomicBool>,
) -> Result<(Url, Vec<SocketAddr>), u16> {
    match url.host() {
        Some(Host::Ipv4(v4)) => {
            if !enforce_loopback_port_restriction(IpAddr::V4(v4), port, cfg) {
                return Err(403);
            }
            Ok((url, vec![SocketAddr::new(IpAddr::V4(v4), port)]))
        }
        Some(Host::Ipv6(v6)) => {
            if !enforce_loopback_port_restriction(IpAddr::V6(v6), port, cfg) {
                return Err(403);
            }
            Ok((url, vec![SocketAddr::new(IpAddr::V6(v6), port)]))
        }
        Some(Host::Domain(dom)) => {
            let h = canonical_host(dom);
            if (h == "localhost" || h.ends_with(".localhost"))
                && (!cfg.net_policy.allow_loopback_for_tests
                    || (!cfg.allowed_loopback_ports.is_empty()
                        && !cfg.allowed_loopback_ports.contains(&port)))
            {
                return Err(403);
            }
            let domain = dom.to_string();
            let dns_slot = try_acquire_dns_lookup().ok_or(503u16)?;
            let addrs: Vec<IpAddr> =
                run_cancellable_proxy_task(deadline, shutdown, move |deadline, shutdown| {
                    let _dns_slot = dns_slot;
                    if shutdown.load(Ordering::Acquire) || Instant::now() >= deadline {
                        return Err(504);
                    }
                    (domain.as_str(), port)
                        .to_socket_addrs()
                        .map(|addresses| addresses.map(|address| address.ip()).collect())
                        .map_err(|_| 502u16)
                })?;
            if addrs.is_empty() {
                return Err(502);
            }
            // Validate EVERY returned A/AAAA record before allowing any connection.
            for &ip in &addrs {
                if is_blocked_ip(ip, cfg.net_policy.allow_loopback_for_tests)
                    || !enforce_loopback_port_restriction(ip, port, cfg)
                {
                    return Err(403);
                }
            }
            let pinned: Vec<SocketAddr> = addrs
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect();
            Ok((url, pinned))
        }
        None => Err(403),
    }
}

fn connect_pinned_any(
    addrs: &[SocketAddr],
    deadline: Instant,
    shutdown: Arc<AtomicBool>,
) -> Result<TcpStream, u16> {
    let addrs = addrs.to_vec();
    run_cancellable_proxy_task(deadline, shutdown, move |deadline, shutdown| {
        let mut last_err = io::Error::new(io::ErrorKind::NotConnected, "no pinned addresses");
        for addr in addrs {
            if shutdown.load(Ordering::Acquire) {
                return Err(503);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(504);
            }
            match TcpStream::connect_timeout(&addr, remaining) {
                Ok(stream) => return Ok(stream),
                Err(error) => last_err = error,
            }
        }
        if last_err.kind() == io::ErrorKind::TimedOut {
            Err(504)
        } else {
            Err(502)
        }
    })
}

fn handle_connect(
    authority: &str,
    headers: &[(String, String)],
    client_reader: BufReader<TcpStream>,
    client_writer: &mut TcpStream,
    rt: &ProxyRuntime,
    deadline: Instant,
) {
    let Some((host_display, port)) = parse_authority(authority) else {
        rt.stats.blocked_malformed.fetch_add(1, Ordering::Relaxed);
        let _ = write_error_response(client_writer, 400, "Bad Request", None);
        return;
    };

    // Strict CONNECT Host validation: if present, MUST parse cleanly AND match authority.
    if let Some(host_hdr) = find_header(headers, "host") {
        let Some((hh, hp)) = parse_host_header_optional_port(host_hdr, 443) else {
            rt.stats.blocked_malformed.fetch_add(1, Ordering::Relaxed);
            let _ = write_error_response(client_writer, 400, "Bad Request", Some("host-malformed"));
            return;
        };
        if canonical_host(&hh) != canonical_host(&host_display) || hp != port {
            rt.stats.blocked_malformed.fetch_add(1, Ordering::Relaxed);
            let _ = write_error_response(client_writer, 400, "Bad Request", Some("host-mismatch"));
            return;
        }
    }

    if !is_connect_port_allowed(port, &rt.cfg) {
        rt.stats.blocked_policy.fetch_add(1, Ordering::Relaxed);
        let _ = write_error_response(client_writer, 403, "Forbidden", Some("port-policy"));
        return;
    }

    let synthetic_url = format!("https://{host_display}:{port}/");

    // 1. Class K-Filter adblock check BEFORE DNS resolution.
    if rt
        .filter
        .is_blocked(&synthetic_url, &synthetic_url, "other", "GET")
    {
        rt.stats.blocked_adblock.fetch_add(1, Ordering::Relaxed);
        let _ = write_error_response(client_writer, 403, "Forbidden", Some("adblock"));
        return;
    }

    // 2. NetworkPolicy syntax + DNS + all-IP validation + pinned IP dial!
    let (_url, pinned_addrs) =
        match resolve_and_pin_url(&synthetic_url, rt, deadline, Arc::clone(&rt.shutdown)) {
            Ok(v) => v,
            Err(code) => {
                if code == 403 {
                    rt.stats.blocked_policy.fetch_add(1, Ordering::Relaxed);
                }
                let _ = write_error_response(client_writer, code, "Forbidden", Some("net-policy"));
                return;
            }
        };

    if rt.shutdown.load(Ordering::Acquire) {
        return;
    }
    let Ok(mut upstream) = connect_pinned_any(&pinned_addrs, deadline, Arc::clone(&rt.shutdown))
    else {
        let _ = write_error_response(client_writer, 502, "Bad Gateway", None);
        return;
    };
    let Ok(_upstream_guard) = track_proxy_stream(rt, &upstream) else {
        let _ = write_error_response(client_writer, 502, "Bad Gateway", None);
        return;
    };

    rt.stats.allowed_connect.fetch_add(1, Ordering::Relaxed);
    if write_all_until(
        client_writer,
        b"HTTP/1.1 200 Connection Established\r\n\r\n",
        deadline,
        rt.cfg.io_timeout,
        &rt.shutdown,
    )
    .is_err()
    {
        return;
    }

    let buffered = client_reader.buffer().to_vec();
    if !buffered.is_empty()
        && write_all_until(
            &mut upstream,
            &buffered,
            deadline,
            rt.cfg.io_timeout,
            &rt.shutdown,
        )
        .is_err()
    {
        return;
    }
    let mut client_in = client_reader.into_inner();
    let Ok(mut upstream_in) = upstream.try_clone() else {
        return;
    };
    let Ok(mut client_out) = client_writer.try_clone() else {
        return;
    };
    let shutdown = Arc::clone(&rt.shutdown);
    let idle_timeout = rt.cfg.io_timeout;

    let rev = thread::Builder::new()
        .name("rb-net-proxy-tunnel".into())
        .spawn(move || {
            let _ = relay_stream_until(
                &mut upstream_in,
                &mut client_out,
                deadline,
                idle_timeout,
                &shutdown,
            );
            let _ = client_out.shutdown(Shutdown::Write);
        });

    let _ = relay_stream_until(
        &mut client_in,
        &mut upstream,
        deadline,
        idle_timeout,
        &rt.shutdown,
    );
    let _ = upstream.shutdown(Shutdown::Write);
    if let Ok(h) = rev {
        let _ = h.join();
    }
}

fn is_hop_by_hop_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn validate_client_framing(headers: &[(String, String)]) -> Result<usize, u16> {
    let has_te = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"));
    let cl_values: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map(|(_, v)| v.as_str())
        .collect();

    if has_te && !cl_values.is_empty() {
        return Err(400);
    }
    if has_te {
        return Err(501);
    }
    if cl_values.is_empty() {
        return Ok(0);
    }
    let first: usize = cl_values[0].parse().map_err(|_| 400u16)?;
    for v in &cl_values[1..] {
        let parsed: usize = v.parse().map_err(|_| 400u16)?;
        if parsed != first {
            return Err(400);
        }
    }
    if first > MAX_REQUEST_BODY_BYTES {
        return Err(413);
    }
    Ok(first)
}

enum UpstreamBodyFraming {
    None,
    ContentLength(u64),
    Chunked,
    CloseDelimited,
}

fn validate_upstream_response_framing(
    method: &str,
    code: u16,
    headers: &[(String, String)],
) -> Result<UpstreamBodyFraming, u16> {
    let te_values: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
        .map(|(_, v)| v.as_str())
        .collect();
    let cl_values: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map(|(_, v)| v.as_str())
        .collect();

    // RFC 9112 §6.3: ALWAYS validate conflicting TE+CL / CL headers (even on HEAD/204/304!).
    if !te_values.is_empty() && !cl_values.is_empty() {
        return Err(502);
    }
    if !te_values.is_empty()
        && !(te_values.len() == 1 && te_values[0].eq_ignore_ascii_case("chunked"))
    {
        return Err(502);
    }
    let parsed_cl = if !cl_values.is_empty() {
        let first: u64 = cl_values[0].parse().map_err(|_| 502u16)?;
        for v in &cl_values[1..] {
            let parsed: u64 = v.parse().map_err(|_| 502u16)?;
            if parsed != first {
                return Err(502);
            }
        }
        Some(first)
    } else {
        None
    };

    if method == "HEAD" || matches!(code, 204 | 304) {
        return Ok(UpstreamBodyFraming::None);
    }
    if !te_values.is_empty() {
        return Ok(UpstreamBodyFraming::Chunked);
    }
    if let Some(len) = parsed_cl {
        return Ok(UpstreamBodyFraming::ContentLength(len));
    }
    Ok(UpstreamBodyFraming::CloseDelimited)
}

/// Strictly validate and relay an RFC 9112 §7.1 `Transfer-Encoding: chunked` response body.
/// Rejects chunk extensions (`;...`) and validates any trailer section with `httparse::parse_headers`
/// (rejecting obs-fold, invalid header names, control characters, and framing/routing trailers).
fn copy_validated_chunked(
    reader: &mut BufReader<TcpStream>,
    source: &TcpStream,
    writer: &mut TcpStream,
    deadline: Instant,
    idle_timeout: Duration,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    let mut line = Vec::new();
    loop {
        read_crlf_line_until(
            reader,
            source,
            &mut line,
            4096,
            deadline,
            idle_timeout,
            shutdown,
        )?;
        let hex_part = std::str::from_utf8(&line[..line.len() - 2])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-utf8 chunk line"))?;
        // Strictly reject chunk extensions (`;`) and whitespace around chunk size.
        if hex_part.is_empty()
            || hex_part.len() > 16
            || !hex_part.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid chunk size hex or disallowed chunk extension",
            ));
        }
        let chunk_size = u64::from_str_radix(hex_part, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chunk size overflow"))?;

        write_all_until(
            writer,
            format!("{chunk_size:x}\r\n").as_bytes(),
            deadline,
            idle_timeout,
            shutdown,
        )?;
        if chunk_size == 0 {
            // Read complete trailer section up to empty `\r\n` and validate via `httparse`.
            let mut trailer_buf = Vec::new();
            let mut trailer_lines = 0usize;
            loop {
                read_crlf_line_until(
                    reader,
                    source,
                    &mut line,
                    4096,
                    deadline,
                    idle_timeout,
                    shutdown,
                )?;
                if trailer_buf.len() + line.len() > MAX_HEADER_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "oversized chunk trailers",
                    ));
                }
                trailer_buf.extend_from_slice(&line);
                if line == b"\r\n" {
                    break;
                }
                trailer_lines += 1;
                if trailer_lines > MAX_HEADER_COUNT {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "too many chunk trailers",
                    ));
                }
            }
            if trailer_buf != b"\r\n" {
                let mut hdrs = [httparse::EMPTY_HEADER; MAX_HEADER_COUNT];
                match httparse::parse_headers(&trailer_buf, &mut hdrs) {
                    Ok(httparse::Status::Complete((consumed, parsed_hdrs)))
                        if consumed == trailer_buf.len() =>
                    {
                        for h in parsed_hdrs {
                            let val = std::str::from_utf8(h.value).map_err(|_| {
                                io::Error::new(io::ErrorKind::InvalidData, "invalid trailer utf8")
                            })?;
                            if val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "control char in trailer",
                                ));
                            }
                            if h.name.eq_ignore_ascii_case("transfer-encoding")
                                || h.name.eq_ignore_ascii_case("content-length")
                                || h.name.eq_ignore_ascii_case("host")
                                || h.name.eq_ignore_ascii_case("trailer")
                            {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "forbidden framing trailer",
                                ));
                            }
                        }
                    }
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "malformed chunk trailer headers",
                        ));
                    }
                }
            }
            write_all_until(writer, b"\r\n", deadline, idle_timeout, shutdown)?;
            return Ok(());
        }

        let copied = copy_reader_until(
            &mut reader.by_ref().take(chunk_size),
            source,
            writer,
            Some(chunk_size),
            deadline,
            idle_timeout,
            shutdown,
        )?;
        if copied != chunk_size {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated chunk data",
            ));
        }
        let mut crlf = [0u8; 2];
        read_exact_from_buf_until(reader, &mut crlf, deadline, idle_timeout, shutdown)?;
        if &crlf != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing chunk CRLF terminator",
            ));
        }
        write_all_until(writer, b"\r\n", deadline, idle_timeout, shutdown)?;
    }
}

fn host_matches_url(host_header: &str, url: &Url) -> bool {
    let Some(url_host) = url.host_str() else {
        return false;
    };
    let url_port = url.port_or_known_default().unwrap_or(0);
    let default_port = if url.scheme() == "https" { 443 } else { 80 };
    let Some((h, p)) = parse_host_header_optional_port(host_header, default_port) else {
        return false;
    };
    canonical_host(&h) == canonical_host(url_host) && p == url_port
}

#[allow(clippy::too_many_arguments)]
fn handle_http_forward(
    method: &str,
    target_raw: &str,
    headers: &[(String, String)],
    body_len: usize,
    dynamic_hop_by_hop: &[String],
    client_reader: &mut BufReader<TcpStream>,
    client_writer: &mut TcpStream,
    rt: &ProxyRuntime,
    deadline: Instant,
) {
    if !matches!(
        method,
        "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "PATCH" | "OPTIONS"
    ) {
        rt.stats.blocked_malformed.fetch_add(1, Ordering::Relaxed);
        let _ = write_error_response(client_writer, 405, "Method Not Allowed", None);
        return;
    }

    // 1. Validate URL syntax BEFORE any DNS lookup.
    let parsed_url = match rt.cfg.net_policy.validate_url_syntax(target_raw) {
        Ok(u) => u,
        Err(_) => {
            rt.stats.blocked_policy.fetch_add(1, Ordering::Relaxed);
            let _ = write_error_response(client_writer, 403, "Forbidden", Some("net-policy"));
            return;
        }
    };

    // Plaintext HTTP forwarding MUST ONLY accept `http://` (NEVER send plaintext HTTP to `https://`!).
    if parsed_url.scheme() != "http" {
        rt.stats.blocked_policy.fetch_add(1, Ordering::Relaxed);
        let _ = write_error_response(client_writer, 403, "Forbidden", Some("scheme-transport"));
        return;
    }

    // Enforce explicit destination port allowlist on plaintext HTTP forwarding.
    let dest_port = parsed_url.port_or_known_default().unwrap_or(0);
    if !is_http_port_allowed(dest_port, &rt.cfg) {
        rt.stats.blocked_policy.fetch_add(1, Ordering::Relaxed);
        let _ = write_error_response(client_writer, 403, "Forbidden", Some("port-policy"));
        return;
    }

    // Anti-smuggling: Host header, if present, MUST parse cleanly and match request-target.
    if let Some(host_hdr) = find_header(headers, "host")
        && !host_matches_url(host_hdr, &parsed_url)
    {
        rt.stats.blocked_malformed.fetch_add(1, Ordering::Relaxed);
        let _ = write_error_response(client_writer, 400, "Bad Request", Some("host-mismatch"));
        return;
    }

    // 2. Class K-Filter adblock check BEFORE DNS lookup.
    let referer = find_header(headers, "referer").unwrap_or(parsed_url.as_str());
    let req_type = infer_request_type(headers, &parsed_url);
    if rt
        .filter
        .is_blocked(parsed_url.as_str(), referer, req_type, method)
    {
        rt.stats.blocked_adblock.fetch_add(1, Ordering::Relaxed);
        let _ = write_error_response(client_writer, 403, "Forbidden", Some("adblock"));
        return;
    }

    // 3. Resolve DNS ONCE, validate ALL IPs + loopback port policy, and connect to pinned IP!
    let (url, pinned_addrs) =
        match resolve_and_pin_url(parsed_url.as_str(), rt, deadline, Arc::clone(&rt.shutdown)) {
            Ok(v) => v,
            Err(code) => {
                if code == 403 {
                    rt.stats.blocked_policy.fetch_add(1, Ordering::Relaxed);
                }
                let _ = write_error_response(client_writer, code, "Forbidden", Some("net-policy"));
                return;
            }
        };

    // Read exact declared client request body length (reject truncated EOF!).
    let mut req_body = vec![0u8; body_len];
    if body_len > 0
        && read_exact_from_buf_until(
            client_reader,
            &mut req_body,
            deadline,
            rt.cfg.io_timeout,
            &rt.shutdown,
        )
        .is_err()
    {
        rt.stats.blocked_malformed.fetch_add(1, Ordering::Relaxed);
        let _ = write_error_response(client_writer, 400, "Bad Request", Some("truncated-body"));
        return;
    }

    if rt.shutdown.load(Ordering::Acquire) {
        return;
    }
    let Ok(mut upstream) = connect_pinned_any(&pinned_addrs, deadline, Arc::clone(&rt.shutdown))
    else {
        let _ = write_error_response(client_writer, 502, "Bad Gateway", None);
        return;
    };
    let Ok(_upstream_guard) = track_proxy_stream(rt, &upstream) else {
        let _ = write_error_response(client_writer, 502, "Bad Gateway", None);
        return;
    };

    // Reconstruct canonical origin-form HTTP/1.1 request, stripping Proxy-Authorization & hop-by-hop headers.
    let mut path_and_query = url.path().to_string();
    if path_and_query.is_empty() {
        path_and_query.push('/');
    }
    if let Some(q) = url.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }
    let host_value = match url.port() {
        Some(p) => format!("{}:{p}", url.host_str().unwrap_or("")),
        None => url.host_str().unwrap_or("").to_string(),
    };

    let mut out = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: {host_value}\r\nConnection: close\r\n"
    );
    if body_len > 0 || matches!(method, "POST" | "PUT" | "PATCH") {
        out.push_str(&format!("Content-Length: {body_len}\r\n"));
    }
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("content-length")
            || is_hop_by_hop_header(k)
            || dynamic_hop_by_hop
                .iter()
                .any(|dyn_h| k.eq_ignore_ascii_case(dyn_h))
        {
            continue;
        }
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");

    if write_all_until(
        &mut upstream,
        out.as_bytes(),
        deadline,
        rt.cfg.io_timeout,
        &rt.shutdown,
    )
    .is_err()
        || (!req_body.is_empty()
            && write_all_until(
                &mut upstream,
                &req_body,
                deadline,
                rt.cfg.io_timeout,
                &rt.shutdown,
            )
            .is_err())
    {
        let _ = write_error_response(client_writer, 502, "Bad Gateway", None);
        return;
    }

    // Parse upstream response headers (looping past valid 1xx informational responses; rejecting 101).
    let mut up_reader = BufReader::new(upstream);
    let response_header_deadline = Instant::now() + rt.cfg.io_timeout;
    let resp_deadline = deadline.min(response_header_deadline);
    let mut info_count = 0usize;
    let resp_headers = loop {
        let parsed = match parse_http_response(&mut up_reader, resp_deadline, &rt.shutdown) {
            Ok(h) => h,
            Err(_) => {
                let _ = write_error_response(client_writer, 502, "Bad Gateway", None);
                return;
            }
        };
        if parsed.code == 101 {
            // Plain HTTP forwarding MUST NOT smuggle protocol upgrades (WebSockets use CONNECT).
            let _ = write_error_response(client_writer, 502, "Bad Gateway", Some("upgrade-denied"));
            return;
        }
        if (100..200).contains(&parsed.code) {
            info_count += 1;
            if info_count > MAX_INFO_RESPONSES {
                let _ = write_error_response(client_writer, 502, "Bad Gateway", None);
                return;
            }
            continue;
        }
        break parsed;
    };

    let Ok(resp_dyn_hop) = extract_dynamic_connection_tokens(&resp_headers.headers) else {
        let _ = write_error_response(client_writer, 502, "Bad Gateway", None);
        return;
    };
    let Ok(resp_framing) =
        validate_upstream_response_framing(method, resp_headers.code, &resp_headers.headers)
    else {
        let _ = write_error_response(client_writer, 502, "Bad Gateway", None);
        return;
    };

    // Enforce redirect policy BEFORE forwarding 3xx headers to Chromium!
    if matches!(resp_headers.code, 300 | 301 | 302 | 303 | 307 | 308) {
        let locations: Vec<&str> = resp_headers
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.as_str())
            .collect();
        if locations.len() > 1 {
            rt.stats.blocked_redirect.fetch_add(1, Ordering::Relaxed);
            let _ =
                write_error_response(client_writer, 403, "Forbidden", Some("redirect-ambiguous"));
            return;
        }
        if let Some(&loc) = locations.first() {
            let next_url = match url.join(loc) {
                Ok(u) => u,
                Err(_) => {
                    rt.stats.blocked_redirect.fetch_add(1, Ordering::Relaxed);
                    let _ = write_error_response(
                        client_writer,
                        403,
                        "Forbidden",
                        Some("redirect-invalid"),
                    );
                    return;
                }
            };
            if url.scheme() == "https" && next_url.scheme() == "http" {
                rt.stats.blocked_redirect.fetch_add(1, Ordering::Relaxed);
                let _ = write_error_response(
                    client_writer,
                    403,
                    "Forbidden",
                    Some("redirect-downgrade"),
                );
                return;
            }
            if rt
                .filter
                .is_blocked(next_url.as_str(), url.as_str(), "document", "GET")
            {
                rt.stats.blocked_adblock.fetch_add(1, Ordering::Relaxed);
                let _ = write_error_response(client_writer, 403, "Forbidden", Some("adblock"));
                return;
            }
            if resolve_and_pin_url(next_url.as_str(), rt, deadline, Arc::clone(&rt.shutdown))
                .is_err()
            {
                rt.stats.blocked_redirect.fetch_add(1, Ordering::Relaxed);
                let _ =
                    write_error_response(client_writer, 403, "Forbidden", Some("redirect-policy"));
                return;
            }
        }
    }

    rt.stats.allowed_http.fetch_add(1, Ordering::Relaxed);

    // Reconstruct clean HTTP/1.1 response headers stripping hop-by-hop + dynamic Connection headers.
    let ver_str = if resp_headers.version == 0 {
        "HTTP/1.0"
    } else {
        "HTTP/1.1"
    };
    let mut resp_wire = format!(
        "{ver_str} {} {}\r\n",
        resp_headers.code, resp_headers.reason
    );
    for (k, v) in &resp_headers.headers {
        let keep_chunked = matches!(resp_framing, UpstreamBodyFraming::Chunked)
            && k.eq_ignore_ascii_case("transfer-encoding");
        if (!keep_chunked && is_hop_by_hop_header(k))
            || resp_dyn_hop.iter().any(|dh| k.eq_ignore_ascii_case(dh))
        {
            continue;
        }
        resp_wire.push_str(k);
        resp_wire.push_str(": ");
        resp_wire.push_str(v);
        resp_wire.push_str("\r\n");
    }
    resp_wire.push_str("Connection: close\r\n\r\n");

    if write_all_until(
        client_writer,
        resp_wire.as_bytes(),
        deadline,
        rt.cfg.io_timeout,
        &rt.shutdown,
    )
    .is_err()
    {
        return;
    }

    let Ok(upstream_source) = up_reader.get_ref().try_clone() else {
        return;
    };
    match resp_framing {
        UpstreamBodyFraming::None => {}
        UpstreamBodyFraming::ContentLength(len) => {
            if !matches!(
                copy_reader_until(
                    &mut up_reader,
                    &upstream_source,
                    client_writer,
                    Some(len),
                    deadline,
                    rt.cfg.io_timeout,
                    &rt.shutdown,
                ),
                Ok(copied) if copied == len
            ) {
                let _ = client_writer.shutdown(Shutdown::Both);
                return;
            }
        }
        UpstreamBodyFraming::Chunked => {
            if copy_validated_chunked(
                &mut up_reader,
                &upstream_source,
                client_writer,
                deadline,
                rt.cfg.io_timeout,
                &rt.shutdown,
            )
            .is_err()
            {
                let _ = client_writer.shutdown(Shutdown::Both);
                return;
            }
        }
        UpstreamBodyFraming::CloseDelimited => {
            let _ = copy_reader_until(
                &mut up_reader,
                &upstream_source,
                client_writer,
                None,
                deadline,
                rt.cfg.io_timeout,
                &rt.shutdown,
            );
        }
    }
    let _ = client_writer.flush();
}

fn infer_request_type(headers: &[(String, String)], url: &Url) -> &'static str {
    if let Some(dest) = find_header(headers, "sec-fetch-dest") {
        return match dest.to_ascii_lowercase().as_str() {
            "document" | "iframe" => "document",
            "script" => "script",
            "image" => "image",
            "style" => "stylesheet",
            "font" => "font",
            "media" | "audio" | "video" => "media",
            _ => "other",
        };
    }
    let path = url.path().to_ascii_lowercase();
    if path.ends_with(".js") {
        "script"
    } else if path.ends_with(".css") {
        "stylesheet"
    } else if path.ends_with(".png") || path.ends_with(".jpg") || path.ends_with(".gif") {
        "image"
    } else {
        "other"
    }
}

fn write_proxy_auth_required(stream: &mut TcpStream) -> io::Result<()> {
    let body = b"Proxy Authentication Required\n";
    let resp = format!(
        "HTTP/1.1 407 Proxy Authentication Required\r\n\
         Proxy-Authenticate: Basic realm=\"rb-net-proxy\"\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(resp.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn write_error_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    blocked_by: Option<&str>,
) -> io::Result<()> {
    let body = format!("{code} {reason}\n");
    let mut resp = format!("HTTP/1.1 {code} {reason}\r\n");
    if let Some(tag) = blocked_by {
        resp.push_str(&format!("X-RB-Blocked-By: {tag}\r\n"));
    }
    resp.push_str(&format!(
        "Content-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{}",
        body.len(),
        body
    ));
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_lookup_slot_tracker_enforces_its_capacity() {
        let active = AtomicUsize::new(0);
        assert!(try_acquire_bounded_slot(&active, 2));
        assert!(try_acquire_bounded_slot(&active, 2));
        assert!(!try_acquire_bounded_slot(&active, 2));
        active.fetch_sub(1, Ordering::AcqRel);
        assert!(try_acquire_bounded_slot(&active, 2));
        assert_eq!(active.load(Ordering::Acquire), 2);
    }

    #[test]
    fn dns_lookup_guard_saturation_never_underflows_active_count() {
        let active = AtomicUsize::new(0);
        let mut guards = vec![
            try_acquire_dns_lookup_from(&active, 2).unwrap(),
            try_acquire_dns_lookup_from(&active, 2).unwrap(),
        ];
        assert_eq!(active.load(Ordering::Acquire), 2);
        for _ in 0..3 {
            assert!(try_acquire_dns_lookup_from(&active, 2).is_none());
            assert_eq!(active.load(Ordering::Acquire), 2);
        }
        drop(guards.pop());
        assert_eq!(active.load(Ordering::Acquire), 1);
        guards.push(try_acquire_dns_lookup_from(&active, 2).unwrap());
        assert_eq!(active.load(Ordering::Acquire), 2);
        drop(guards);
        assert_eq!(active.load(Ordering::Acquire), 0);
    }

    #[test]
    fn rejects_bare_lf_in_chunk_trailer() {
        let source_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut source_writer = TcpStream::connect(source_listener.local_addr().unwrap()).unwrap();
        let (source, _) = source_listener.accept().unwrap();
        source_writer
            .write_all(b"0\r\nX-Test: first\nsecond\r\n\r\n")
            .unwrap();
        let mut reader = BufReader::new(source.try_clone().unwrap());

        let sink_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut sink_writer = TcpStream::connect(sink_listener.local_addr().unwrap()).unwrap();
        let (_sink_reader, _) = sink_listener.accept().unwrap();

        let error = copy_validated_chunked(
            &mut reader,
            &source,
            &mut sink_writer,
            Instant::now() + Duration::from_secs(1),
            Duration::from_secs(1),
            &AtomicBool::new(false),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn proxy_relays_stop_at_the_absolute_deadline_or_cancellation() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut writer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut reader, _) = listener.accept().unwrap();
        let shutdown = AtomicBool::new(false);
        let expired = relay_stream_until(
            &mut reader,
            &mut writer,
            Instant::now(),
            Duration::from_secs(1),
            &shutdown,
        )
        .unwrap_err();
        assert_eq!(expired.kind(), io::ErrorKind::TimedOut);

        shutdown.store(true, Ordering::Release);
        let cancelled = relay_stream_until(
            &mut reader,
            &mut writer,
            Instant::now() + Duration::from_secs(1),
            Duration::from_secs(1),
            &shutdown,
        )
        .unwrap_err();
        assert_eq!(cancelled.kind(), io::ErrorKind::Interrupted);
    }

    fn spawn_test_http_server(
        hits: Arc<AtomicUsize>,
        responder: impl Fn(&str) -> String + Send + Sync + 'static,
    ) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let responder = Arc::new(responder);
        thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                hits.fetch_add(1, Ordering::SeqCst);
                let resp_fn = Arc::clone(&responder);
                thread::spawn(move || {
                    let mut stream = conn;
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let resp = resp_fn(&req);
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                });
            }
        });
        port
    }

    fn send_raw(addr: SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let _ = s.shutdown(Shutdown::Write);
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    #[test]
    fn proxy_shutdown_cancels_tracked_workers_and_releases_capacity() {
        let proxy =
            LocalEnforcementProxy::start(ProxyConfig::default(), ContentFilter::empty()).unwrap();
        let runtime = Arc::clone(&proxy.runtime);
        let mut client = TcpStream::connect(proxy.addr()).unwrap();
        client.write_all(b"G").unwrap();
        for _ in 0..50 {
            if runtime.active_conns.load(Ordering::Acquire) > 0 {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(runtime.active_conns.load(Ordering::Acquire), 1);
        drop(proxy);
        assert_eq!(runtime.active_conns.load(Ordering::Acquire), 0);
        assert!(runtime.active_streams.lock().unwrap().is_empty());
    }

    #[test]
    fn proxy_task_wait_observes_shared_shutdown_before_deadline() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&shutdown);
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            stop.store(true, Ordering::Release);
        });
        let started = Instant::now();
        let result: Result<(), u16> = run_cancellable_proxy_task(
            started + Duration::from_secs(1),
            shutdown,
            |_, shutdown| loop {
                if shutdown.load(Ordering::Acquire) {
                    return Err(503);
                }
                thread::sleep(Duration::from_millis(1));
            },
        );
        assert_eq!(result, Err(503));
        assert!(started.elapsed() < Duration::from_millis(250));
    }

    #[test]
    fn enforces_auth_ssrf_redirects_adblock_framing_and_strips_proxy_credentials() {
        let fixture_hits = Arc::new(AtomicUsize::new(0));
        let secret_hits = Arc::new(AtomicUsize::new(0));
        let saw_proxy_auth_upstream = Arc::new(AtomicBool::new(false));

        let secret_port = spawn_test_http_server(Arc::clone(&secret_hits), |_| {
            "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nSECRET".into()
        });

        let saw_flag = Arc::clone(&saw_proxy_auth_upstream);
        let fixture_port = spawn_test_http_server(Arc::clone(&fixture_hits), move |req| {
            if req.to_ascii_lowercase().contains("proxy-authorization") {
                saw_flag.store(true, Ordering::SeqCst);
            }
            if req.starts_with("GET /redirect-secret ") {
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{secret_port}/steal\r\nContent-Length: 0\r\n\r\n"
                )
            } else if req.starts_with("GET /redirect-imds ") {
                "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\n\r\n".into()
            } else if req.starts_with("GET /redirect-dup ") {
                "HTTP/1.1 302 Found\r\nLocation: /ok\r\nLocation: http://169.254.169.254/\r\nContent-Length: 0\r\n\r\n".into()
            } else if req.starts_with("GET /info-100 ") {
                "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nINFO"
                    .into()
            } else if req.starts_with("GET /bad-101 ") {
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n".into()
            } else if req.starts_with("GET /bad-framing ") || req.starts_with("HEAD /bad-framing ")
            {
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\nOK"
                    .into()
            } else if req.starts_with("GET /chunked ") {
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                    .into()
            } else {
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".into()
            }
        });

        let cfg = ProxyConfig {
            net_policy: NetworkPolicy {
                allow_http: true,
                allow_loopback_for_tests: true,
                ..Default::default()
            },
            allowed_loopback_ports: vec![fixture_port],
            ..Default::default()
        };
        let filter = ContentFilter::from_rules(["/ads/banner.js", "||tracker.example^"]);
        let proxy = LocalEnforcementProxy::start(cfg, filter).unwrap();
        let auth = proxy.credentials().basic_header_value().to_string();

        // 1. Missing Proxy-Authorization -> 407 before any upstream hit!
        let r1 = send_raw(
            proxy.addr(),
            &format!(
                "GET http://127.0.0.1:{fixture_port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{fixture_port}\r\n\r\n"
            ),
        );
        assert!(r1.starts_with("HTTP/1.1 407 "), "got: {r1}");
        assert_eq!(fixture_hits.load(Ordering::SeqCst), 0);

        // 2. Valid request to allowed fixture -> 200 OK, Proxy-Authorization stripped upstream!
        let r2 = send_raw(
            proxy.addr(),
            &format!(
                "GET http://127.0.0.1:{fixture_port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{fixture_port}\r\nProxy-Authorization: {auth}\r\n\r\n"
            ),
        );
        assert!(r2.starts_with("HTTP/1.1 200 OK"), "got: {r2}");
        assert!(r2.ends_with("OK"), "got: {r2}");
        assert!(!saw_proxy_auth_upstream.load(Ordering::SeqCst));

        // 3. Plaintext GET to `https://` URL MUST be rejected (Codex PR #2 MAJOR #2)!
        let r_https_plain = send_raw(
            proxy.addr(),
            &format!(
                "GET https://127.0.0.1:{fixture_port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{fixture_port}\r\nProxy-Authorization: {auth}\r\n\r\n"
            ),
        );
        assert!(
            r_https_plain.starts_with("HTTP/1.1 403 "),
            "got: {r_https_plain}"
        );

        // 4. Direct SSRF to secret_port & IMDS & IPv6 loopback -> 403, ZERO secret hits!
        for (bad_url, host_hdr) in [
            (
                format!("http://127.0.0.1:{secret_port}/steal"),
                format!("127.0.0.1:{secret_port}"),
            ),
            (
                "http://169.254.169.254/latest/meta-data/".to_string(),
                "169.254.169.254".to_string(),
            ),
            (
                format!("http://[::1]:{secret_port}/steal"),
                format!("[::1]:{secret_port}"),
            ),
            ("http://10.0.0.1/admin".to_string(), "10.0.0.1".to_string()),
            (
                "http://93.184.216.34:25/smtp".to_string(),
                "93.184.216.34:25".to_string(),
            ),
        ] {
            let resp = send_raw(
                proxy.addr(),
                &format!(
                    "GET {bad_url} HTTP/1.1\r\nHost: {host_hdr}\r\nProxy-Authorization: {auth}\r\n\r\n"
                ),
            );
            assert!(
                resp.starts_with("HTTP/1.1 403 "),
                "expected 403 for {bad_url}, got: {resp}"
            );
        }

        // 5. Redirects (secret_port, IMDS, duplicate Location) -> 403!
        for path in ["/redirect-secret", "/redirect-imds", "/redirect-dup"] {
            let resp = send_raw(
                proxy.addr(),
                &format!(
                    "GET http://127.0.0.1:{fixture_port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{fixture_port}\r\nProxy-Authorization: {auth}\r\n\r\n"
                ),
            );
            assert!(
                resp.starts_with("HTTP/1.1 403 "),
                "expected 403 for {path}, got: {resp}"
            );
        }
        assert_eq!(proxy.stats().blocked_redirect.load(Ordering::Relaxed), 3);

        // 6. RFC 9112 upstream response handling (100 Continue -> 200 OK; 101 & TE+CL -> 502)!
        let r_100 = send_raw(
            proxy.addr(),
            &format!(
                "GET http://127.0.0.1:{fixture_port}/info-100 HTTP/1.1\r\nHost: 127.0.0.1:{fixture_port}\r\nProxy-Authorization: {auth}\r\n\r\n"
            ),
        );
        assert!(r_100.starts_with("HTTP/1.1 200 OK"), "got: {r_100}");
        assert!(r_100.ends_with("INFO"), "got: {r_100}");

        let r_101 = send_raw(
            proxy.addr(),
            &format!(
                "GET http://127.0.0.1:{fixture_port}/bad-101 HTTP/1.1\r\nHost: 127.0.0.1:{fixture_port}\r\nProxy-Authorization: {auth}\r\n\r\n"
            ),
        );
        assert!(r_101.starts_with("HTTP/1.1 502 "), "got: {r_101}");

        let r_tecl = send_raw(
            proxy.addr(),
            &format!(
                "GET http://127.0.0.1:{fixture_port}/bad-framing HTTP/1.1\r\nHost: 127.0.0.1:{fixture_port}\r\nProxy-Authorization: {auth}\r\n\r\n"
            ),
        );
        assert!(r_tecl.starts_with("HTTP/1.1 502 "), "got: {r_tecl}");

        let r_head_tecl = send_raw(
            proxy.addr(),
            &format!(
                "HEAD http://127.0.0.1:{fixture_port}/bad-framing HTTP/1.1\r\nHost: 127.0.0.1:{fixture_port}\r\nProxy-Authorization: {auth}\r\n\r\n"
            ),
        );
        assert!(
            r_head_tecl.starts_with("HTTP/1.1 502 "),
            "got: {r_head_tecl}"
        );

        let r_chunked = send_raw(
            proxy.addr(),
            &format!(
                "GET http://127.0.0.1:{fixture_port}/chunked HTTP/1.1\r\nHost: 127.0.0.1:{fixture_port}\r\nProxy-Authorization: {auth}\r\n\r\n"
            ),
        );
        assert!(r_chunked.starts_with("HTTP/1.1 200 OK"), "got: {r_chunked}");
        assert!(
            r_chunked.ends_with("5\r\nhello\r\n0\r\n\r\n"),
            "got: {r_chunked}"
        );

        // 7. Adblock blocks /ads/banner.js BEFORE dialing fixture!
        let hits_before = fixture_hits.load(Ordering::SeqCst);
        let r_ad = send_raw(
            proxy.addr(),
            &format!(
                "GET http://127.0.0.1:{fixture_port}/ads/banner.js HTTP/1.1\r\nHost: 127.0.0.1:{fixture_port}\r\nProxy-Authorization: {auth}\r\n\r\n"
            ),
        );
        assert!(r_ad.starts_with("HTTP/1.1 403 "), "got: {r_ad}");
        assert!(r_ad.contains("X-RB-Blocked-By: adblock"), "got: {r_ad}");
        assert_eq!(fixture_hits.load(Ordering::SeqCst), hits_before);

        // 8. Smuggling & framing defenses (Codex PR #2 MAJOR #3):
        // 8a. Truncated body (Content-Length: 10, only 2 bytes) -> 400!
        let r_trunc = send_raw(
            proxy.addr(),
            &format!(
                "POST http://127.0.0.1:{fixture_port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{fixture_port}\r\nContent-Length: 10\r\nProxy-Authorization: {auth}\r\n\r\nhi"
            ),
        );
        assert!(r_trunc.starts_with("HTTP/1.1 400 "), "got: {r_trunc}");

        // 8b. Connection header attempting to strip Content-Length -> 400!
        let r_conn_strip = send_raw(
            proxy.addr(),
            &format!(
                "POST http://127.0.0.1:{fixture_port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{fixture_port}\r\nConnection: content-length\r\nContent-Length: 2\r\nProxy-Authorization: {auth}\r\n\r\nhi"
            ),
        );
        assert!(
            r_conn_strip.starts_with("HTTP/1.1 400 "),
            "got: {r_conn_strip}"
        );

        // 8c. Malformed Host header on CONNECT, missing HTTP/1.1 Host, & CONNECT with body -> 400!
        let r_conn_badhost = send_raw(
            proxy.addr(),
            &format!(
                "CONNECT 127.0.0.1:{fixture_port} HTTP/1.1\r\nHost: bad/host:999\r\nProxy-Authorization: {auth}\r\n\r\n"
            ),
        );
        assert!(
            r_conn_badhost.starts_with("HTTP/1.1 400 "),
            "got: {r_conn_badhost}"
        );

        let r_no_host = send_raw(
            proxy.addr(),
            &format!(
                "GET http://127.0.0.1:{fixture_port}/ok HTTP/1.1\r\nProxy-Authorization: {auth}\r\n\r\n"
            ),
        );
        assert!(r_no_host.starts_with("HTTP/1.1 400 "), "got: {r_no_host}");

        let r_conn_body = send_raw(
            proxy.addr(),
            &format!(
                "CONNECT 127.0.0.1:{fixture_port} HTTP/1.1\r\nHost: 127.0.0.1:{fixture_port}\r\nContent-Length: 4\r\nProxy-Authorization: {auth}\r\n\r\ntest"
            ),
        );
        assert!(
            r_conn_body.starts_with("HTTP/1.1 400 "),
            "got: {r_conn_body}"
        );

        // 9. Secret server received literally ZERO connections!
        assert_eq!(secret_hits.load(Ordering::SeqCst), 0);

        proxy.shutdown();
    }
}
