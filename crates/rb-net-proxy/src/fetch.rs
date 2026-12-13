use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use rb_core::net_policy::NetworkPolicy;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::filter::ContentFilter;
use crate::{LocalEnforcementProxy, ProxyConfig, ProxyError};

pub const MAX_AGENT_FETCH_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_AGENT_FETCH_TIMEOUT: Duration = Duration::from_secs(15);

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
) -> String {
    let credentials = proxy.credentials();
    format!(
        "url = \"{url}\"\n\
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
        proxy.proxy_server_arg(),
        credentials.username(),
        credentials.password(),
        timeout.as_secs_f64()
    )
}

fn run_curl_bounded(
    binary: PathBuf,
    config: &str,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Vec<u8>, FetchError> {
    let mut child = Command::new(binary)
        .arg("-q")
        .arg("--config")
        .arg("-")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map(ChildGuard)
        .map_err(|_| FetchError::Launch)?;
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
) -> Result<String, FetchError> {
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
    let config = Zeroizing::new(curl_config(
        url.as_str(),
        &proxy,
        timeout,
        net_policy.max_redirects.min(5),
    ));
    let bytes = run_curl_bounded(binary, &config, max_bytes, timeout)?;
    String::from_utf8(bytes).map_err(|_| FetchError::InvalidUtf8)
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
}
