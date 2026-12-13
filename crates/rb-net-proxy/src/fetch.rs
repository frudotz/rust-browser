use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use rb_core::net_policy::NetworkPolicy;
use rb_core::{acquire_spawn_fd_lock, crypto::SecretToken};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::filter::ContentFilter;
use crate::{LocalEnforcementProxy, ProxyConfig, ProxyError};

pub const MAX_AGENT_FETCH_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_AGENT_FETCH_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedHtml {
    pub html: String,
    pub effective_url: String,
}

#[derive(Debug, Error)]
pub enum FetchError {
    #[error("fetch URL rejected by network policy")]
    PolicyRejected,
    #[error("local enforcement proxy failed")]
    Proxy(#[from] ProxyError),
    #[error("HTTPS client unavailable")]
    ClientUnavailable,
    #[error("HTTPS client could not be started")]
    Launch,
    #[error("HTTPS fetch timed out")]
    Timeout,
    #[error("HTTPS response exceeded byte limit")]
    TooLarge,
    #[error("HTTPS fetch failed")]
    RequestFailed,
    #[error("HTTPS response was not valid UTF-8")]
    InvalidUtf8,
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn curl_binary() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let system_root = std::env::var_os("SystemRoot")?;
        let path = PathBuf::from(system_root).join("System32").join("curl.exe");
        path.is_file().then_some(path)
    }
    #[cfg(not(windows))]
    {
        ["/usr/bin/curl", "/bin/curl"]
            .into_iter()
            .map(PathBuf::from)
            .find(|path| path.is_file())
    }
}

fn curl_config(
    url: &str,
    proxy: &LocalEnforcementProxy,
    timeout: Duration,
    max_redirects: usize,
    result_marker: &str,
) -> Result<String, FetchError> {
    let credentials = proxy.credentials();
    let escape = |value: &str| {
        if value.contains(['\n', '\r', '\0']) {
            return Err(FetchError::PolicyRejected);
        }
        Ok(value.replace('\\', "\\\\").replace('"', "\\\""))
    };
    Ok(format!(
        "url = \"{}\"\n\
         proxy = \"{}\"\n\
         proxy-user = \"{}:{}\"\n\
         proxy-basic = true\n\
         noproxy = \"\"\n\
         proto = \"=https\"\n\
         proto-redir = \"=https\"\n\
         location = true\n\
         max-redirs = {max_redirects}\n\
         max-time = {}\n\
         fail = true\n\
         silent = true\n\
         compressed = true\n\
         output = \"-\"\n",
        escape(url)?,
        proxy.proxy_server_arg(),
        credentials.username(),
        credentials.password(),
        timeout.as_secs_f64()
    ) + &format!("write-out = \"\\n{result_marker}:%{{url_effective}}\"\n"))
}

fn curl_command(binary: PathBuf) -> Command {
    let mut command = Command::new(binary);
    command
        .arg("-q")
        .arg("-g")
        .arg("--config")
        .arg("-")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    command
}

fn decode_curl_output(
    bytes: &[u8],
    marker: &str,
    max_bytes: usize,
    net_policy: &NetworkPolicy,
) -> Result<FetchedHtml, FetchError> {
    let trailer = format!("\n{marker}:");
    let trailer_start = bytes
        .windows(trailer.len())
        .rposition(|window| window == trailer.as_bytes())
        .ok_or(FetchError::RequestFailed)?;
    let body = &bytes[..trailer_start];
    if body.len() > max_bytes {
        return Err(FetchError::TooLarge);
    }
    let effective_url = std::str::from_utf8(&bytes[trailer_start + trailer.len()..])
        .map_err(|_| FetchError::RequestFailed)?;
    let effective_url = net_policy
        .validate_url_syntax(effective_url)
        .map_err(|_| FetchError::PolicyRejected)?;
    if effective_url.scheme() != "https" {
        return Err(FetchError::PolicyRejected);
    }
    Ok(FetchedHtml {
        html: String::from_utf8(body.to_vec()).map_err(|_| FetchError::InvalidUtf8)?,
        effective_url: effective_url.to_string(),
    })
}

fn run_curl_bounded(
    binary: PathBuf,
    config: &str,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Vec<u8>, FetchError> {
    let spawn_lock = acquire_spawn_fd_lock();
    let spawned = curl_command(binary).spawn();
    drop(spawn_lock);
    let mut child = spawned.map(ChildGuard).map_err(|_| FetchError::Launch)?;
    let mut stdout = child.0.stdout.take().ok_or(FetchError::Launch)?;
    let (sender, receiver) = mpsc::sync_channel(1);
    let output_exceeded = Arc::new(AtomicBool::new(false));
    let reader_exceeded = Arc::clone(&output_exceeded);
    thread::spawn(move || {
        let mut output = Vec::with_capacity(max_bytes.min(64 * 1024));
        let mut exceeded = false;
        let mut buffer = [0u8; 8192];
        let result = loop {
            match stdout.read(&mut buffer) {
                Ok(0) => break Ok((output, exceeded)),
                Ok(read) => {
                    let remaining = max_bytes.saturating_sub(output.len());
                    let retained = read.min(remaining);
                    output.extend_from_slice(&buffer[..retained]);
                    if retained < read {
                        exceeded = true;
                        reader_exceeded.store(true, Ordering::Release);
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => break Err(error),
            }
        };
        let _ = sender.send(result);
    });

    let mut stdin = child.0.stdin.take().ok_or(FetchError::Launch)?;
    stdin
        .write_all(config.as_bytes())
        .map_err(|_| FetchError::RequestFailed)?;
    drop(stdin);

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.0.try_wait().map_err(|_| FetchError::RequestFailed)? {
            Some(status) => break status,
            None if output_exceeded.load(Ordering::Acquire) => {
                let _ = child.0.kill();
                let _ = child.0.wait();
                return Err(FetchError::TooLarge);
            }
            None if Instant::now() >= deadline => return Err(FetchError::Timeout),
            None => thread::sleep(Duration::from_millis(10)),
        }
    };
    if !status.success() {
        return Err(FetchError::RequestFailed);
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    let (output, exceeded) = receiver
        .recv_timeout(remaining.max(Duration::from_millis(100)))
        .map_err(|_| FetchError::Timeout)?
        .map_err(|_| FetchError::RequestFailed)?;
    if exceeded {
        return Err(FetchError::TooLarge);
    }
    Ok(output)
}

/// Fetch an HTTPS document through the authenticated local policy proxy.
///
/// The proxy resolves and pins destinations, validates every CONNECT target, and rejects
/// private/loopback/metadata addresses. Redirects are restricted to HTTPS and bounded by policy.
pub fn fetch_html_via_proxy(
    raw_url: &str,
    net_policy: &NetworkPolicy,
    max_bytes: usize,
    timeout: Duration,
) -> Result<FetchedHtml, FetchError> {
    if max_bytes > MAX_AGENT_FETCH_BYTES
        || max_bytes == 0
        || timeout.is_zero()
        || timeout > MAX_AGENT_FETCH_TIMEOUT
    {
        return Err(FetchError::PolicyRejected);
    }
    let url = net_policy
        .validate_url_syntax(raw_url)
        .map_err(|_| FetchError::PolicyRejected)?;
    if url.scheme() != "https" {
        return Err(FetchError::PolicyRejected);
    }
    let binary = curl_binary().ok_or(FetchError::ClientUnavailable)?;
    let proxy = LocalEnforcementProxy::start(
        ProxyConfig {
            net_policy: net_policy.clone(),
            ..ProxyConfig::default()
        },
        ContentFilter::empty(),
    )?;
    let marker = SecretToken::generate()
        .map_err(|_| FetchError::RequestFailed)?
        .as_str()
        .to_string();
    let config = Zeroizing::new(curl_config(
        url.as_str(),
        &proxy,
        timeout,
        net_policy.max_redirects.min(5),
        &marker,
    )?);
    let output_limit = max_bytes
        .saturating_add(net_policy.max_url_bytes)
        .saturating_add(marker.len() + 16);
    let bytes = run_curl_bounded(binary, &config, output_limit, timeout)?;
    decode_curl_output(&bytes, &marker, max_bytes, net_policy)
}

#[cfg(test)]
pub fn fetch_html_via_test_fixture(
    raw_url: &str,
    net_policy: &NetworkPolicy,
    fixture_html: &str,
) -> Result<String, FetchError> {
    if net_policy.allow_loopback_for_tests || net_policy.allow_http {
        return Err(FetchError::PolicyRejected);
    }
    let url = net_policy
        .validate_url_syntax(raw_url)
        .map_err(|_| FetchError::PolicyRejected)?;
    if url.scheme() != "https" {
        return Err(FetchError::PolicyRejected);
    }
    let bytes = fixture_html.as_bytes();
    if bytes.len() > MAX_AGENT_FETCH_BYTES {
        return Err(FetchError::TooLarge);
    }
    String::from_utf8(bytes.to_vec()).map_err(|_| FetchError::InvalidUtf8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fetch_rejects_non_https_and_private_targets_before_proxy_start() {
        let policy = NetworkPolicy::default();
        for url in [
            "http://127.0.0.1/",
            "https://127.0.0.1/",
            "http://169.254.169.254/latest/meta-data",
            "file:///etc/passwd",
        ] {
            assert!(matches!(
                fetch_html_via_proxy(url, &policy, MAX_AGENT_FETCH_BYTES, MAX_AGENT_FETCH_TIMEOUT),
                Err(FetchError::PolicyRejected)
            ));
        }
    }

    #[test]
    fn fetch_limits_cannot_be_relaxed_past_hard_bounds() {
        let policy = NetworkPolicy::default();
        assert!(matches!(
            fetch_html_via_proxy(
                "https://example.com/",
                &policy,
                MAX_AGENT_FETCH_BYTES + 1,
                MAX_AGENT_FETCH_TIMEOUT
            ),
            Err(FetchError::PolicyRejected)
        ));
        assert!(matches!(
            fetch_html_via_proxy(
                "https://example.com/",
                &policy,
                MAX_AGENT_FETCH_BYTES,
                MAX_AGENT_FETCH_TIMEOUT + Duration::from_secs(1)
            ),
            Err(FetchError::PolicyRejected)
        ));
    }

    #[test]
    fn controlled_fixture_fetch_is_bounded_and_stays_fail_closed() {
        let policy = NetworkPolicy::default();
        let html = "<html><body><h1>Fixture</h1></body></html>";
        assert_eq!(
            fetch_html_via_test_fixture("https://example.com/fixture", &policy, html).unwrap(),
            html
        );
        assert!(matches!(
            fetch_html_via_test_fixture(
                "https://example.com/fixture",
                &policy,
                &"x".repeat(MAX_AGENT_FETCH_BYTES + 1),
            ),
            Err(FetchError::TooLarge)
        ));
        for url in [
            "http://169.254.169.254/latest/meta-data",
            "http://127.0.0.1/",
            "https://127.0.0.1/",
            "file:///etc/passwd",
        ] {
            assert!(matches!(
                fetch_html_via_test_fixture(url, &policy, html),
                Err(FetchError::PolicyRejected)
            ));
        }
    }

    #[test]
    fn curl_config_handles_bracketed_query_urls_without_globbing() {
        let proxy =
            LocalEnforcementProxy::start(ProxyConfig::default(), ContentFilter::empty()).unwrap();
        let config = curl_config(
            "https://example.com/?a[0]=1",
            &proxy,
            Duration::from_secs(3),
            2,
            "marker",
        )
        .unwrap();
        assert!(
            curl_command(PathBuf::from("curl"))
                .get_args()
                .any(|arg| arg == "-g")
        );
        assert!(config.contains("url = \"https://example.com/?a[0]=1\""));
        assert!(config.contains("proxy-user = \""));
        assert!(config.contains("write-out = \"\\nmarker:%{url_effective}\""));
    }

    #[test]
    fn curl_output_returns_policy_validated_effective_url() {
        let output = b"<p>redirected</p>\nmarker:https://example.com/final?secret=1";
        let fetched =
            decode_curl_output(output, "marker", 1024, &NetworkPolicy::default()).unwrap();
        assert_eq!(fetched.html, "<p>redirected</p>");
        assert_eq!(fetched.effective_url, "https://example.com/final?secret=1");
        assert!(matches!(
            decode_curl_output(
                b"<p>x</p>\nmarker:file:///etc/passwd",
                "marker",
                1024,
                &NetworkPolicy::default()
            ),
            Err(FetchError::RequestFailed) | Err(FetchError::PolicyRejected)
        ));
    }
}
