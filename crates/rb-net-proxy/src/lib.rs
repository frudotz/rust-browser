//! Mandatory local pinned-IP HTTP/1.1 + CONNECT enforcement proxy for Chromium (B1 #2).
//!
//! Security properties:
//! - Binds strictly to `127.0.0.1:0` (ephemeral loopback port).
//! - Requires per-launch CSPRNG `Proxy-Authorization: Basic` credentials verified in constant time
//!   BEFORE any DNS lookup or outbound connection (`407 Proxy Authentication Required`).
//! - Strips `Proxy-Authorization` and hop-by-hop headers before forwarding upstream.
//! - Resolves DNS once via `rb_core::net_policy::NetworkPolicy` (rejecting any non-global IANA
//!   IPv4/IPv6 address across ALL A/AAAA records) and connects directly to the pinned `SocketAddr`
//!   (`TcpStream::connect_timeout(&target.pinned_addr, ...)`), eliminating DNS-rebinding TOCTOU.
//! - Validates `3xx` `Location` redirects upstream before forwarding them to Chromium.
//! - Applies Class K-Filter content blocking (`adblock-rust`, MPL-2.0) before outbound dial.
//! - Bounds concurrency with an RAII connection guard and detached worker threads (no unbounded
//!   `JoinHandle` retention).

pub mod filter;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use filter::ContentFilter;
use rb_core::crypto::{CryptoError, SecretToken, ct_eq};
use rb_core::net_policy::{NetPolicyError, NetworkPolicy, canonical_host, is_blocked_ip};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;
use thiserror::Error;
use url::{Host, Url};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const MAX_HEADER_BYTES: usize = 32 * 1024;
pub const MAX_HEADER_COUNT: usize = 128;
pub const MAX_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_MAX_ACTIVE_CONNECTIONS: usize = 64;
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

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
            max_active_connections: DEFAULT_MAX_ACTIVE_CONNECTIONS,
            io_timeout: DEFAULT_IO_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        }
    }
}

struct ProxyRuntime {
    cfg: ProxyConfig,
    creds: Arc<ProxyCredentials>,
    filter: ContentFilter,
    stats: Arc<ProxyStats>,
    active_conns: AtomicUsize,
    shutdown: AtomicBool,
}

struct ActiveConnGuard {
    runtime: Arc<ProxyRuntime>,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.runtime.active_conns.fetch_sub(1, Ordering::AcqRel);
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
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let creds = Arc::new(ProxyCredentials::generate()?);
        let stats = Arc::new(ProxyStats::default());
        let runtime = Arc::new(ProxyRuntime {
            cfg,
            creds: Arc::clone(&creds),
            filter,
            stats: Arc::clone(&stats),
            active_conns: AtomicUsize::new(0),
            shutdown: AtomicBool::new(false),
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
        // Wake blocking `TcpListener::accept()` cleanly across all platforms.
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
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
                };
                let rt_worker = Arc::clone(&rt);
                if thread::Builder::new()
                    .name("rb-net-proxy-conn".into())
                    .spawn(move || {
                        let _guard = guard;
                        handle_client(stream, &rt_worker);
                    })
                    .is_err()
                {
                    // Guard drops automatically on spawn failure, releasing slot.
                }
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
    let mut cur = rt.active_conns.load(Ordering::Acquire);
    loop {
        if cur >= limit {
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

struct ParsedHeaders {
    first_line: String,
    headers: Vec<(String, String)>,
}

fn read_header_block(reader: &mut BufReader<TcpStream>) -> Result<ParsedHeaders, u16> {
    let mut raw = Vec::new();
    loop {
        let mut line = Vec::new();
        let n = reader
            .by_ref()
            .take((MAX_HEADER_BYTES - raw.len() + 1) as u64)
            .read_until(b'\n', &mut line)
            .map_err(|_| 400u16)?;
        if n == 0 {
            return Err(400);
        }
        if raw.len() + line.len() > MAX_HEADER_BYTES {
            return Err(431);
        }
        raw.extend_from_slice(&line);
        if raw.ends_with(b"\r\n\r\n") || raw.ends_with(b"\n\n") {
            break;
        }
    }

    let text = std::str::from_utf8(&raw).map_err(|_| 400u16)?;
    let mut lines = text.split('\n');
    let first_line = lines
        .next()
        .ok_or(400u16)?
        .trim_end_matches('\r')
        .to_string();
    if first_line.is_empty() || first_line.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(400);
    }

    let mut headers = Vec::new();
    for line in lines {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADER_COUNT {
            return Err(431);
        }
        // Reject obs-fold (header line starting with whitespace) to prevent request smuggling.
        if trimmed.starts_with(' ') || trimmed.starts_with('\t') {
            return Err(400);
        }
        let (name, val) = trimmed.split_once(':').ok_or(400u16)?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return Err(400);
        }
        let val_trimmed = val.trim();
        if val_trimmed
            .bytes()
            .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(400);
        }
        headers.push((name.to_string(), val_trimmed.to_string()));
    }

    Ok(ParsedHeaders {
        first_line,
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

fn handle_client(stream: TcpStream, rt: &ProxyRuntime) {
    let _ = stream.set_read_timeout(Some(rt.cfg.io_timeout));
    let _ = stream.set_write_timeout(Some(rt.cfg.io_timeout));

    let Ok(mut writer_stream) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);

    let parsed = match read_header_block(&mut reader) {
        Ok(p) => p,
        Err(code) => {
            rt.stats.blocked_malformed.fetch_add(1, Ordering::Relaxed);
            let _ = write_error_response(&mut writer_stream, code, "Bad Request", None);
            return;
        }
    };

    // Anti-smuggling: reject duplicate Host or Proxy-Authorization headers.
    if count_header(&parsed.headers, "host") > 1
        || count_header(&parsed.headers, "proxy-authorization") > 1
    {
        rt.stats.blocked_malformed.fetch_add(1, Ordering::Relaxed);
        let _ = write_error_response(&mut writer_stream, 400, "Bad Request", Some("dup-header"));
        return;
    }

    // 1. Constant-time Proxy-Authorization check BEFORE ANY DNS or outbound socket work!
    let Some(proxy_auth) = find_header(&parsed.headers, "proxy-authorization") else {
        rt.stats.blocked_auth.fetch_add(1, Ordering::Relaxed);
        let _ = write_proxy_auth_required(&mut writer_stream);
        return;
    };
    if !rt.creds.verify_header(proxy_auth) {
        rt.stats.blocked_auth.fetch_add(1, Ordering::Relaxed);
        let _ = write_proxy_auth_required(&mut writer_stream);
        return;
    }

    // 2. Parse HTTP/1.1 request line strictly (`METHOD SP REQUEST-TARGET SP HTTP/1.1`).
    let mut parts = parsed.first_line.split(' ');
    let (Some(method), Some(target_raw), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        rt.stats.blocked_malformed.fetch_add(1, Ordering::Relaxed);
        let _ = write_error_response(&mut writer_stream, 400, "Bad Request", None);
        return;
    };
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        rt.stats.blocked_malformed.fetch_add(1, Ordering::Relaxed);
        let _ = write_error_response(&mut writer_stream, 505, "HTTP Version Not Supported", None);
        return;
    }

    if method == "CONNECT" {
        handle_connect(target_raw, &parsed.headers, reader, &mut writer_stream, rt);
    } else {
        handle_http_forward(
            method,
            target_raw,
            &parsed.headers,
            &mut reader,
            &mut writer_stream,
            rt,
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

fn parse_authority(authority: &str) -> Option<(String, u16)> {
    if authority.is_empty() || authority.contains('/') || authority.contains('@') {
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
    if cfg.allowed_loopback_ports.is_empty() {
        return true;
    }
    cfg.allowed_loopback_ports.contains(&port)
}

fn resolve_and_pin_url(raw_url: &str, cfg: &ProxyConfig) -> Result<(Url, Vec<SocketAddr>), u16> {
    let url = cfg
        .net_policy
        .validate_url_syntax(raw_url)
        .map_err(|_| 403u16)?;
    let port = url.port_or_known_default().ok_or(403u16)?;

    // If URL host is a literal IP, enforce loopback port restriction BEFORE any socket call.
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
            let addrs: Vec<IpAddr> = (dom, port)
                .to_socket_addrs()
                .map_err(|_| 502u16)?
                .map(|sa| sa.ip())
                .collect();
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

/// Connect strictly to one of the pre-validated pinned `SocketAddr`s (supports dual-stack
/// IPv6/IPv4 fallback without performing a second DNS lookup).
fn connect_pinned_any(addrs: &[SocketAddr], timeout: Duration) -> io::Result<TcpStream> {
    let mut last_err = io::Error::new(io::ErrorKind::NotConnected, "no pinned addresses");
    for addr in addrs {
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

fn handle_connect(
    authority: &str,
    headers: &[(String, String)],
    client_reader: BufReader<TcpStream>,
    client_writer: &mut TcpStream,
    rt: &ProxyRuntime,
) {
    let Some((host_display, port)) = parse_authority(authority) else {
        rt.stats.blocked_malformed.fetch_add(1, Ordering::Relaxed);
        let _ = write_error_response(client_writer, 400, "Bad Request", None);
        return;
    };

    // If a Host header is present on CONNECT, verify it matches the CONNECT authority.
    if let Some(host_hdr) = find_header(headers, "host")
        && let Some((hh, hp)) = parse_authority(host_hdr.trim())
        && (canonical_host(&hh) != canonical_host(&host_display) || hp != port)
    {
        rt.stats.blocked_malformed.fetch_add(1, Ordering::Relaxed);
        let _ = write_error_response(client_writer, 400, "Bad Request", Some("host-mismatch"));
        return;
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
    let (_url, pinned_addrs) = match resolve_and_pin_url(&synthetic_url, &rt.cfg) {
        Ok(v) => v,
        Err(code) => {
            if code == 403 {
                rt.stats.blocked_policy.fetch_add(1, Ordering::Relaxed);
            }
            let _ = write_error_response(client_writer, code, "Forbidden", Some("net-policy"));
            return;
        }
    };

    let Ok(mut upstream) = connect_pinned_any(&pinned_addrs, rt.cfg.connect_timeout) else {
        let _ = write_error_response(client_writer, 502, "Bad Gateway", None);
        return;
    };
    let _ = upstream.set_read_timeout(Some(rt.cfg.io_timeout));
    let _ = upstream.set_write_timeout(Some(rt.cfg.io_timeout));

    rt.stats.allowed_connect.fetch_add(1, Ordering::Relaxed);
    if client_writer
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
        || client_writer.flush().is_err()
    {
        return;
    }

    // Flush any bytes already buffered in `BufReader` into upstream before raw bidirectional relay.
    let buffered = client_reader.buffer().to_vec();
    if !buffered.is_empty() && upstream.write_all(&buffered).is_err() {
        return;
    }
    let mut client_in = client_reader.into_inner();
    let Ok(mut upstream_in) = upstream.try_clone() else {
        return;
    };
    let Ok(mut client_out) = client_writer.try_clone() else {
        return;
    };

    // Bidirectional relay with clean half-close.
    let rev = thread::Builder::new()
        .name("rb-net-proxy-tunnel".into())
        .spawn(move || {
            let _ = io::copy(&mut upstream_in, &mut client_out);
            let _ = client_out.shutdown(Shutdown::Write);
        });

    let _ = io::copy(&mut client_in, &mut upstream);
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

    // Anti-smuggling: reject TE+CL or multiple conflicting CL headers.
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

fn host_matches_url(host_header: &str, url: &Url) -> bool {
    let Some(url_host) = url.host_str() else {
        return false;
    };
    let url_port = url.port_or_known_default().unwrap_or(0);
    let trimmed = host_header.trim();
    if let Some((h, p)) = parse_authority(trimmed) {
        canonical_host(&h) == canonical_host(url_host) && p == url_port
    } else {
        canonical_host(trimmed) == canonical_host(url_host)
            && url.port().is_none_or(|p| p == url_port)
    }
}

fn handle_http_forward(
    method: &str,
    target_raw: &str,
    headers: &[(String, String)],
    client_reader: &mut BufReader<TcpStream>,
    client_writer: &mut TcpStream,
    rt: &ProxyRuntime,
) {
    if !matches!(
        method,
        "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "PATCH" | "OPTIONS"
    ) {
        rt.stats.blocked_malformed.fetch_add(1, Ordering::Relaxed);
        let _ = write_error_response(client_writer, 405, "Method Not Allowed", None);
        return;
    }

    let body_len = match validate_client_framing(headers) {
        Ok(n) => n,
        Err(code) => {
            rt.stats.blocked_malformed.fetch_add(1, Ordering::Relaxed);
            let _ = write_error_response(client_writer, code, "Bad Request", None);
            return;
        }
    };

    // 1. Validate URL syntax BEFORE any DNS lookup.
    let parsed_url = match rt.cfg.net_policy.validate_url_syntax(target_raw) {
        Ok(u) => u,
        Err(_) => {
            rt.stats.blocked_policy.fetch_add(1, Ordering::Relaxed);
            let _ = write_error_response(client_writer, 403, "Forbidden", Some("net-policy"));
            return;
        }
    };

    // Anti-smuggling: Host header, if present, MUST match request-target host & port.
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
    let (url, pinned_addrs) = match resolve_and_pin_url(parsed_url.as_str(), &rt.cfg) {
        Ok(v) => v,
        Err(code) => {
            if code == 403 {
                rt.stats.blocked_policy.fetch_add(1, Ordering::Relaxed);
            }
            let _ = write_error_response(client_writer, code, "Forbidden", Some("net-policy"));
            return;
        }
    };

    // Read bounded client request body if present.
    let mut req_body = Vec::with_capacity(body_len.min(64 * 1024));
    if body_len > 0
        && client_reader
            .by_ref()
            .take(body_len as u64)
            .read_to_end(&mut req_body)
            .is_err()
    {
        let _ = write_error_response(client_writer, 400, "Bad Request", None);
        return;
    }

    let Ok(mut upstream) = connect_pinned_any(&pinned_addrs, rt.cfg.connect_timeout) else {
        let _ = write_error_response(client_writer, 502, "Bad Gateway", None);
        return;
    };
    let _ = upstream.set_read_timeout(Some(rt.cfg.io_timeout));
    let _ = upstream.set_write_timeout(Some(rt.cfg.io_timeout));

    // Reconstruct origin-form HTTP/1.1 request, stripping Proxy-Authorization & hop-by-hop headers.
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

    // Collect any RFC 9110 §7.6.1 dynamic hop-by-hop header names listed in `Connection`.
    let dynamic_hop_by_hop: Vec<String> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("connection"))
        .flat_map(|(_, v)| v.split(','))
        .map(|tok| tok.trim().to_ascii_lowercase())
        .filter(|tok| !tok.is_empty())
        .collect();

    let mut out = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: {host_value}\r\nConnection: close\r\n"
    );
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("host")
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

    if upstream.write_all(out.as_bytes()).is_err()
        || (!req_body.is_empty() && upstream.write_all(&req_body).is_err())
        || upstream.flush().is_err()
    {
        let _ = write_error_response(client_writer, 502, "Bad Gateway", None);
        return;
    }

    // Read upstream response headers so we can enforce redirect & scheme-downgrade policy BEFORE forwarding!
    let mut up_reader = BufReader::new(upstream);
    let resp_headers = match read_header_block(&mut up_reader) {
        Ok(h) => h,
        Err(_) => {
            let _ = write_error_response(client_writer, 502, "Bad Gateway", None);
            return;
        }
    };

    let status_code = resp_headers
        .first_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(502);

    if matches!(status_code, 300 | 301 | 302 | 303 | 307 | 308) {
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
            if resolve_and_pin_url(next_url.as_str(), &rt.cfg).is_err() {
                rt.stats.blocked_redirect.fetch_add(1, Ordering::Relaxed);
                let _ =
                    write_error_response(client_writer, 403, "Forbidden", Some("redirect-policy"));
                return;
            }
        }
    }

    rt.stats.allowed_http.fetch_add(1, Ordering::Relaxed);

    // Forward upstream response headers (forcing `Connection: close`) + stream body.
    let mut resp_wire = format!("{}\r\n", resp_headers.first_line);
    for (k, v) in &resp_headers.headers {
        if k.eq_ignore_ascii_case("connection") || k.eq_ignore_ascii_case("proxy-connection") {
            continue;
        }
        resp_wire.push_str(k);
        resp_wire.push_str(": ");
        resp_wire.push_str(v);
        resp_wire.push_str("\r\n");
    }
    resp_wire.push_str("Connection: close\r\n\r\n");

    if client_writer.write_all(resp_wire.as_bytes()).is_err() {
        return;
    }
    if method != "HEAD" {
        let _ = io::copy(&mut up_reader, client_writer);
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
        s.flush().unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    #[test]
    fn enforces_auth_ssrf_redirects_adblock_and_strips_proxy_credentials() {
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
        assert!(
            !saw_proxy_auth_upstream.load(Ordering::SeqCst),
            "Proxy-Authorization leaked upstream!"
        );

        // 3. Direct SSRF to secret_port & IMDS & IPv6 loopback -> 403, ZERO secret hits!
        for bad_url in [
            format!("http://127.0.0.1:{secret_port}/steal"),
            "http://169.254.169.254/latest/meta-data/".to_string(),
            format!("http://[::1]:{secret_port}/steal"),
            "http://10.0.0.1/admin".to_string(),
        ] {
            let resp = send_raw(
                proxy.addr(),
                &format!("GET {bad_url} HTTP/1.1\r\nProxy-Authorization: {auth}\r\n\r\n"),
            );
            assert!(
                resp.starts_with("HTTP/1.1 403 "),
                "expected 403 for {bad_url}, got: {resp}"
            );
        }

        // 4. Redirect to secret_port & IMDS -> 403 blocked before reaching client!
        for path in ["/redirect-secret", "/redirect-imds"] {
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
        assert_eq!(proxy.stats().blocked_redirect.load(Ordering::Relaxed), 2);

        // 5. Adblock blocks /ads/banner.js BEFORE dialing fixture!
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

        // 6. CONNECT to secret_port and SMTP port 25 -> 403, ZERO secret hits!
        let r_conn_bad = send_raw(
            proxy.addr(),
            &format!(
                "CONNECT 127.0.0.1:{secret_port} HTTP/1.1\r\nProxy-Authorization: {auth}\r\n\r\n"
            ),
        );
        assert!(r_conn_bad.starts_with("HTTP/1.1 403 "), "got: {r_conn_bad}");
        let r_conn_smtp = send_raw(
            proxy.addr(),
            &format!("CONNECT 93.184.216.34:25 HTTP/1.1\r\nProxy-Authorization: {auth}\r\n\r\n"),
        );
        assert!(
            r_conn_smtp.starts_with("HTTP/1.1 403 "),
            "got: {r_conn_smtp}"
        );

        // 7. Request smuggling (Host mismatch + TE/CL conflict) -> 400!
        let r_smug = send_raw(
            proxy.addr(),
            &format!(
                "POST http://127.0.0.1:{fixture_port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{fixture_port}\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\nProxy-Authorization: {auth}\r\n\r\n"
            ),
        );
        assert!(r_smug.starts_with("HTTP/1.1 400 "), "got: {r_smug}");

        // 8. Secret server received literally ZERO connections!
        assert_eq!(secret_hits.load(Ordering::SeqCst), 0);

        proxy.shutdown();
    }
}
