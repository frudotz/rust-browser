//! SSRF, DNS-rebinding, scheme, canonical host, and redirect validation policy (B1).

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use thiserror::Error;
use url::{Host, Url};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum NetPolicyError {
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("disallowed scheme `{0}`")]
    DisallowedScheme(String),
    #[error("credentials in URL userinfo are forbidden")]
    UserinfoForbidden,
    #[error("missing host in URL")]
    MissingHost,
    #[error("blocked local/private/metadata hostname `{0}`")]
    BlockedHostname(String),
    #[error("blocked non-global IP address `{0}` (SSRF / DNS rebinding defense)")]
    BlockedIp(IpAddr),
    #[error("DNS resolution returned no addresses for `{0}`")]
    DnsEmpty(String),
    #[error("DNS resolution error for `{0}`: {1}")]
    DnsError(String, String),
    #[error("redirect hop limit ({0}) exceeded")]
    TooManyRedirects(usize),
    #[error("HTTPS downgrade to HTTP on redirect is forbidden")]
    HttpsDowngrade,
    #[error("URL exceeds max length ({0} bytes)")]
    UrlTooLong(usize),
}

/// Canonicalize a hostname (lowercase, strip trailing DNS root dots).
pub fn canonical_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkPolicy {
    /// Allow plaintext `http://` (default: false; HTTPS-only in production).
    pub allow_http: bool,
    /// Allow loopback (`127.0.0.1`, `::1`, `localhost`) ONLY for explicit local test fixtures.
    pub allow_loopback_for_tests: bool,
    /// Maximum HTTP redirect hops before failing closed.
    pub max_redirects: usize,
    /// Maximum URL length accepted.
    pub max_url_bytes: usize,
    /// Strip query/fragment secrets from logs & audit trails.
    pub redact_query_and_fragment: bool,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            allow_http: false,
            allow_loopback_for_tests: false,
            max_redirects: 5,
            max_url_bytes: 4096,
            redact_query_and_fragment: true,
        }
    }
}

/// Validated navigation target with DNS-pinned socket address to prevent DNS rebinding TOCTOU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedTarget {
    pub url: Url,
    pub host: String,
    pub port: u16,
    pub pinned_addr: SocketAddr,
}

/// Returns true if `ip` is non-global per IANA IPv4 & IPv6 Special-Purpose Address Registries.
pub fn is_blocked_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4, allow_loopback),
        IpAddr::V6(v6) => is_blocked_v6(v6, allow_loopback),
    }
}

fn is_blocked_v4(v4: Ipv4Addr, allow_loopback: bool) -> bool {
    let o = v4.octets();
    if v4.is_loopback() {
        return !allow_loopback;
    }
    v4.is_private()
        || v4.is_link_local() // 169.254.0.0/16 (IMDS)
        || v4.is_unspecified()
        || o[0] == 0 // 0.0.0.0/8
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF protocol
        || (o[0] == 192 && o[1] == 88 && o[2] == 99) // 192.88.99.0/24 6to4 Relay Anycast (deprecated)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmarking
        || o[0] >= 240 // 240.0.0.0/4 reserved & 255.255.255.255/32
}

fn is_blocked_v6(v6: Ipv6Addr, allow_loopback: bool) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_blocked_v4(mapped, allow_loopback);
    }
    if v6.is_loopback() {
        return !allow_loopback;
    }
    let segs = v6.segments();
    // Deprecated IPv4-compatible ::/96 (anything with first 96 bits zero)
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        return true;
    }
    // IPv4-translated ::ffff:0:0:0/96 (RFC 2765)
    if segs[0..4] == [0, 0, 0, 0] && segs[4] == 0xffff && segs[5] == 0 {
        return true;
    }
    v6.is_unspecified()
        || v6.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 Unique Local
        || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 Link-Local
        || (segs[0] & 0xffc0) == 0xfec0 // fec0::/10 deprecated Site-Local
        || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0) // 100::/64 discard
        || (segs[0] == 0x0064 && segs[1] == 0xff9b) // 64:ff9b::/96 & 64:ff9b:1::/48 NAT64
        || (segs[0] == 0x2001 && (segs[1] & 0xfe00) == 0x0000) // 2001::/23 IETF protocol / Teredo / benchmarking / ORCHID
        || (segs[0] == 0x2001 && segs[1] == 0x0db8) // 2001:db8::/32 documentation
        || segs[0] == 0x2002 // 2002::/16 6to4
        || (segs[0] == 0x2620 && segs[1] == 0x004f && segs[2] == 0x8000) // 2620:4f:8000::/48 Direct Delegation AS112
        || (segs[0] == 0x3fff && (segs[1] & 0xf000) == 0x0000) // 3fff::/20 documentation (RFC 9637)
        || segs[0] == 0x5f00 // 5f00::/16 SRv6 SIDs (RFC 9602)
}

fn is_blocked_hostname(host: &str, allow_loopback: bool) -> bool {
    let h = canonical_host(host);
    if h.is_empty() {
        return true;
    }
    if h == "localhost" || h.ends_with(".localhost") {
        return !allow_loopback;
    }
    h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".home.arpa")
        || h.ends_with(".localdomain")
        || h == "metadata.google.internal"
        || h == "metadata"
}

impl NetworkPolicy {
    /// Validate syntax, scheme, userinfo, and typed host BEFORE any DNS or socket call.
    pub fn validate_url_syntax(&self, raw: &str) -> Result<Url, NetPolicyError> {
        if raw.len() > self.max_url_bytes {
            return Err(NetPolicyError::UrlTooLong(self.max_url_bytes));
        }
        let parsed = Url::parse(raw).map_err(|e| NetPolicyError::InvalidUrl(e.to_string()))?;
        match parsed.scheme() {
            "https" => {}
            "http" if self.allow_http => {}
            other => return Err(NetPolicyError::DisallowedScheme(other.to_string())),
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(NetPolicyError::UserinfoForbidden);
        }
        match parsed.host() {
            None => return Err(NetPolicyError::MissingHost),
            Some(Host::Ipv4(v4)) => {
                if is_blocked_v4(v4, self.allow_loopback_for_tests) {
                    return Err(NetPolicyError::BlockedIp(IpAddr::V4(v4)));
                }
            }
            Some(Host::Ipv6(v6)) => {
                if is_blocked_v6(v6, self.allow_loopback_for_tests) {
                    return Err(NetPolicyError::BlockedIp(IpAddr::V6(v6)));
                }
            }
            Some(Host::Domain(dom)) => {
                if is_blocked_hostname(dom, self.allow_loopback_for_tests) {
                    return Err(NetPolicyError::BlockedHostname(dom.to_string()));
                }
            }
        }
        Ok(parsed)
    }

    /// Validate a resolved list of IPs (pure/deterministic; usable with custom resolvers & tests).
    pub fn validate_resolved_ips(
        &self,
        raw: &str,
        resolved: &[IpAddr],
    ) -> Result<ValidatedTarget, NetPolicyError> {
        let url = self.validate_url_syntax(raw)?;
        let host = canonical_host(url.host_str().ok_or(NetPolicyError::MissingHost)?);
        let port = url
            .port_or_known_default()
            .ok_or(NetPolicyError::MissingHost)?;
        if resolved.is_empty() {
            return Err(NetPolicyError::DnsEmpty(host));
        }
        for &ip in resolved {
            if is_blocked_ip(ip, self.allow_loopback_for_tests) {
                return Err(NetPolicyError::BlockedIp(ip));
            }
        }
        let pinned_addr = SocketAddr::new(resolved[0], port);
        Ok(ValidatedTarget {
            url,
            host,
            port,
            pinned_addr,
        })
    }

    /// Resolve host via system DNS and validate ALL returned A/AAAA records before pinning one IP.
    pub fn resolve_and_validate(&self, raw: &str) -> Result<ValidatedTarget, NetPolicyError> {
        let url = self.validate_url_syntax(raw)?;
        let host = url.host_str().ok_or(NetPolicyError::MissingHost)?;
        let port = url
            .port_or_known_default()
            .ok_or(NetPolicyError::MissingHost)?;
        let addrs: Vec<IpAddr> = (host, port)
            .to_socket_addrs()
            .map_err(|e| NetPolicyError::DnsError(host.to_string(), e.to_string()))?
            .map(|sa| sa.ip())
            .collect();
        self.validate_resolved_ips(raw, &addrs)
    }

    /// Validate a single redirect hop from `current` to `location` (supports relative redirects).
    pub fn validate_redirect_hop(
        &self,
        current: &Url,
        location: &str,
        hop_index: usize,
        resolved_next_ips: &[IpAddr],
    ) -> Result<ValidatedTarget, NetPolicyError> {
        if hop_index >= self.max_redirects {
            return Err(NetPolicyError::TooManyRedirects(self.max_redirects));
        }
        let next = current
            .join(location)
            .map_err(|e| NetPolicyError::InvalidUrl(e.to_string()))?;
        if current.scheme() == "https" && next.scheme() == "http" {
            return Err(NetPolicyError::HttpsDowngrade);
        }
        self.validate_resolved_ips(next.as_str(), resolved_next_ips)
    }

    /// Redact query parameters, fragments, and userinfo before writing any URL to logs.
    pub fn sanitize_url_for_log(&self, raw: &str) -> String {
        match Url::parse(raw) {
            Ok(mut u) => {
                let _ = u.set_username("");
                let _ = u.set_password(None);
                if self.redact_query_and_fragment {
                    u.set_query(None);
                    u.set_fragment(None);
                }
                u.to_string()
            }
            Err(_) => "<invalid-url>".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_dangerous_schemes_and_userinfo() {
        let pol = NetworkPolicy::default();
        for bad in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,<h1>x</h1>",
            "chrome://settings",
            "chrome-extension://abc/host.js",
            "http://example.com/",
            "https://user:secret@example.com/",
            "https://localhost./",
        ] {
            assert!(
                pol.validate_url_syntax(bad).is_err(),
                "expected block for {bad}"
            );
        }
    }

    #[test]
    fn blocks_ssrf_and_iana_special_ipv6_ranges() {
        let pol = NetworkPolicy::default();
        let blocked_ips = [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "100::1",
            "2001:2::1",
            "2002:7f00:1::1",
            "64:ff9b:1::1",
        ];
        for ip_s in blocked_ips {
            let ip: IpAddr = ip_s.parse().unwrap();
            let res = pol.validate_resolved_ips(
                "https://attacker.example/path",
                &["93.184.216.34".parse().unwrap(), ip],
            );
            assert!(
                matches!(res, Err(NetPolicyError::BlockedIp(_))),
                "expected BlockedIp for {ip_s}, got {res:?}"
            );
        }
    }

    #[test]
    fn blocks_redirect_to_metadata_and_https_downgrade() {
        let pol = NetworkPolicy {
            allow_http: true,
            ..Default::default()
        };
        let cur = Url::parse("https://public.example/start").unwrap();
        assert_eq!(
            pol.validate_redirect_hop(
                &cur,
                "http://public.example/next",
                0,
                &["93.184.216.34".parse().unwrap()]
            ),
            Err(NetPolicyError::HttpsDowngrade)
        );
        assert!(matches!(
            pol.validate_redirect_hop(
                &cur,
                "https://169.254.169.254/latest/meta-data/",
                0,
                &["169.254.169.254".parse().unwrap()]
            ),
            Err(NetPolicyError::BlockedIp(_))
        ));
    }

    #[test]
    fn sanitizes_secrets_from_logged_urls() {
        let pol = NetworkPolicy::default();
        let s = pol.sanitize_url_for_log("https://u:p@example.com/a?token=SECRET#api=KEY");
        assert_eq!(s, "https://example.com/a");
    }
}
