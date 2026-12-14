//! N3 synthetic HTTP fixture only. Never ship this unauthenticated listener.
//! Compile the same proxy with an example-local crate::Endpoint. The library
//! has its own private, unconditional implementation, even with all features.
#[path = "../src/lib.rs"]
pub mod proxy;
pub use proxy::{LocalEnforcementProxy, ProxyConfig, ProxyError, filter};

use filter::ContentFilter;
use proxy::{ProxyCredentials, ProxyStats};
use rb_core::net_policy::NetworkPolicy;
use sha2::{Digest, Sha256};
use signal_hook::consts::{SIGINT, SIGTERM};
use std::{
    cell::RefCell,
    error::Error,
    fs,
    io::{self, Write},
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use url::Url;

struct Args {
    listen: SocketAddr,
    upstreams: Vec<SocketAddr>,
    list: PathBuf,
    stats: PathBuf,
    disabled: bool,
}

impl Args {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Self, String> {
        let (mut listen, mut list, mut stats) = (None, None, None);
        let mut upstreams = Vec::new();
        let mut disabled = false;
        while let Some(key) = args.next() {
            if key == "--disable-filter" && !disabled {
                disabled = true;
                continue;
            }
            let value = args
                .next()
                .ok_or_else(|| format!("missing value for {key}"))?;
            match key.as_str() {
                "--listen" if listen.is_none() => {
                    let addr: SocketAddr = value.parse().map_err(|_| "invalid listener")?;
                    if !addr.ip().is_loopback() {
                        return Err("listener must be loopback".into());
                    }
                    listen = Some(addr);
                }
                "--allow-loopback-upstream" => {
                    let addr: SocketAddr = value.parse().map_err(|_| "expected literal IP:port")?;
                    if !addr.ip().is_loopback() || addr.port() == 0 {
                        return Err("expected exact loopback IP and nonzero port".into());
                    }
                    upstreams.push(addr);
                }
                "--list" if list.is_none() => list = Some(value.into()),
                "--stats-file" if stats.is_none() => stats = Some(value.into()),
                _ => return Err(format!("unexpected argument {key}")),
            }
        }
        if upstreams.is_empty() {
            return Err("missing --allow-loopback-upstream".into());
        }
        Ok(Self {
            listen: listen.ok_or("missing --listen")?,
            upstreams,
            list: list.ok_or("missing --list")?,
            stats: stats.ok_or("missing --stats-file")?,
            disabled,
        })
    }

    fn start(&self, rules: &str) -> Result<LocalEnforcementProxy, ProxyError> {
        let filter = if self.disabled {
            ContentFilter::empty()
        } else {
            ContentFilter::from_rules(rules.lines())
        };
        let mut ports = vec![80];
        ports.extend(self.upstreams.iter().map(SocketAddr::port));
        let cfg = ProxyConfig {
            net_policy: NetworkPolicy {
                allow_http: true,
                allow_loopback_for_tests: true,
                ..Default::default()
            },
            allowed_http_ports: Some(ports),
            allowed_connect_ports: Some(vec![]),
            allowed_loopback_ports: self.upstreams.iter().map(SocketAddr::port).collect(),
            ..Default::default()
        };
        NEXT.with(|slot| slot.replace(Some((self.listen, self.upstreams.clone()))));
        LocalEnforcementProxy::start(cfg, filter)
    }
}

// Consumed synchronously by start, then owned by that proxy's workers.
// Other starts (including the shared library tests) retain production policy.
thread_local! {
    static NEXT: RefCell<Option<(SocketAddr,Vec<SocketAddr>)>> = const { RefCell::new(None) };
}
enum Endpoint {
    Standard(proxy::Endpoint),
    Fixture(Vec<SocketAddr>),
}
impl Endpoint {
    fn bind() -> io::Result<(Self, TcpListener)> {
        if let Some((listen, upstreams)) = NEXT.take() {
            return Ok((Self::Fixture(upstreams), TcpListener::bind(listen)?));
        }
        proxy::Endpoint::bind().map(|(endpoint, l)| (Self::Standard(endpoint), l))
    }
    fn authorized(&self, creds: &ProxyCredentials, header: Option<&str>, method: &str) -> bool {
        match self {
            Self::Standard(endpoint) => endpoint.authorized(creds, header, method),
            Self::Fixture(_) => matches!(method, "GET" | "HEAD") && header.is_none(),
        }
    }
    fn resolve(
        &self,
        url: Url,
        port: u16,
        cfg: &ProxyConfig,
        deadline: Instant,
        shutdown: Arc<AtomicBool>,
    ) -> Result<(Url, Vec<SocketAddr>), u16> {
        let upstreams = match self {
            Self::Standard(endpoint) => {
                return endpoint.resolve(url, port, cfg, deadline, shutdown);
            }
            Self::Fixture(addrs) => addrs,
        };
        if url.scheme() != "http" {
            return Err(403);
        }
        // The synthetic HTML omits ports. Route its default port to the
        // first explicit pair, preserving the original URL and Host.
        let addr = match url.host() {
            Some(url::Host::Domain(
                "publisher.test"
                | "ads.example-ads.test"
                | "track.example-metrics.test"
                | "cdn.example-adnet.test",
            )) => upstreams.iter().find(|a| port == 80 || a.port() == port),
            Some(url::Host::Ipv4(ip)) => {
                upstreams.iter().find(|a| a.ip() == ip && a.port() == port)
            }
            Some(url::Host::Ipv6(ip)) => {
                upstreams.iter().find(|a| a.ip() == ip && a.port() == port)
            }
            _ => None,
        }
        .ok_or(403u16)?;
        Ok((url, vec![*addr]))
    }
}

fn snapshot(path: &Path, s: &ProxyStats, enabled: bool, hash: &str) -> io::Result<()> {
    let blocked = s.blocked_adblock.load(Ordering::Relaxed);
    let total = blocked
        + [
            &s.allowed_http,
            &s.allowed_connect,
            &s.blocked_auth,
            &s.blocked_policy,
            &s.blocked_redirect,
            &s.blocked_malformed,
        ]
        .iter()
        .map(|n| n.load(Ordering::Relaxed))
        .sum::<usize>();
    let mut file = tempfile::NamedTempFile::new_in(path.parent().unwrap_or(Path::new(".")))?;
    writeln!(
        file,
        "{}",
        serde_json::json!({"requests_total":total,"blocked_adblock":blocked,"filter_enabled":enabled,"list_sha256":hash})
    )?;
    file.persist(path)?;
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let args = Args::parse(std::env::args().skip(1))?;
    let rules = fs::read_to_string(&args.list)?;
    let hash = hex::encode(Sha256::digest(rules.as_bytes()));
    let stop = Arc::new(AtomicBool::new(false));
    for sig in [SIGINT, SIGTERM] {
        signal_hook::flag::register(sig, stop.clone())?;
    }
    let proxy = args.start(&rules)?;
    let stats = proxy.stats().clone();
    let write = || snapshot(&args.stats, &stats, !args.disabled, &hash);
    write()?;
    println!("N3_PROXY_READY {}", proxy.addr().port());
    io::stdout().flush()?;
    let mut last = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(50));
        if last.elapsed() >= Duration::from_secs(2) {
            write()?;
            last = Instant::now();
        }
    }
    proxy.shutdown();
    write()?;
    Ok(())
}

#[cfg(test)]
mod n3_tests {
    use super::*;
    use std::{io::Read, net::TcpStream};

    fn args(addr: &str, disabled: bool) -> Result<Args, String> {
        Args::parse(
            [
                "--listen",
                "127.0.0.1:0",
                "--list",
                "rules",
                "--stats-file",
                "stats",
                "--allow-loopback-upstream",
                addr,
            ]
            .into_iter()
            .chain(disabled.then_some("--disable-filter"))
            .map(String::from),
        )
    }

    #[test]
    fn require_literal_loopback_and_preserve_defaults() {
        for invalid in [
            "localhost:80",
            "0.0.0.0:80",
            "127.0.0.1:0",
            "127.0.0.0/8:80",
            "10.0.0.1:80",
            "[::]:80",
        ] {
            assert!(args(invalid, false).is_err());
        }
        let cfg = rb_net_proxy::ProxyConfig::default();
        assert!(!cfg.net_policy.allow_http && !cfg.net_policy.allow_loopback_for_tests);
        assert!(cfg.allowed_loopback_ports.is_empty());
        assert!(cfg.allowed_http_ports.is_none() && cfg.allowed_connect_ports.is_none());
        assert_eq!(cfg.max_active_connections, 64);
        assert_eq!(cfg.io_timeout, Duration::from_secs(15));
        assert_eq!(cfg.connect_timeout, Duration::from_secs(10));
    }

    fn get(addr: SocketAddr, host: &str) -> String {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        write!(
            stream,
            "GET http://{host}/a.js HTTP/1.1\r\nHost: {host}\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        response
    }

    #[test]
    fn filter_and_pin_fixture() {
        const HOST: &str = "ads.example-ads.test";
        let fixture = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream = fixture.local_addr().unwrap();
        let other = TcpListener::bind("127.0.0.1:0").unwrap();
        let rules = include_str!("../../../benchmarks/n3_blocking/lists/frozen.txt");
        let on = args(&upstream.to_string(), false)
            .unwrap()
            .start(rules)
            .unwrap();
        let denied = get(on.addr(), HOST);
        assert!(
            denied.starts_with("HTTP/1.1 403") && denied.contains("X-RB-Blocked-By: adblock"),
            "{denied}"
        );
        assert_eq!(on.stats().blocked_adblock.load(Ordering::Relaxed), 1);
        let off = args(&upstream.to_string(), true)
            .unwrap()
            .start(rules)
            .unwrap();
        for host in [
            other.local_addr().unwrap().to_string(),
            format!("127.0.0.2:{}", upstream.port()),
            "unknown.test".into(),
            "169.254.169.254".into(),
        ] {
            assert!(get(off.addr(), &host).starts_with("HTTP/1.1 403"), "{host}");
        }
        let worker = thread::spawn(move || {
            let (mut stream, _) = fixture.accept().unwrap();
            let mut request = String::new();
            let mut reader = io::BufReader::new(&stream);
            while !request.ends_with("\r\n\r\n") {
                assert_ne!(
                    io::BufRead::read_line(&mut reader, &mut request).unwrap(),
                    0
                );
            }
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains("host: ads.example-ads.test")
            );
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .unwrap();
        });
        let allowed = get(off.addr(), HOST);
        assert!(allowed.starts_with("HTTP/1.1 200"), "{allowed}");
        worker.join().unwrap();
        assert_eq!(off.stats().blocked_adblock.load(Ordering::Relaxed), 0);
    }
}
