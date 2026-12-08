//! Transport and DNS seams.
//!
//! The client talks to the network only through [`Http`] and [`Dns`], so a
//! test can run whole federations in memory and an embedding server can bring
//! its own HTTP stack.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;

/// An outgoing HTTP request. `url` is absolute (`https://host[:port]/path`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// Method, upper case.
    pub method: String,
    /// Absolute URL.
    pub url: String,
    /// Header names and values.
    pub headers: Vec<(String, String)>,
    /// Body.
    pub body: Vec<u8>,
}

/// An HTTP answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// Status code.
    pub status: u16,
    /// Header names (lower case) and values.
    pub headers: Vec<(String, String)>,
    /// Body.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// First header with this name, case insensitive.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Sends HTTPS requests. Implementations MUST NOT follow redirects and MUST
/// check that the certificate is valid for the host in the URL (spec/04).
#[async_trait]
pub trait Http: Send + Sync {
    /// Sends one request.
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, String>;
}

/// One SRV record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrvRecord {
    /// Lower is tried first.
    pub priority: u16,
    /// Share among records of the same priority.
    pub weight: u16,
    /// Port.
    pub port: u16,
    /// Target host, without the trailing dot.
    pub target: String,
}

/// Answer of an SRV lookup.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SrvAnswer {
    /// Records.
    pub records: Vec<SrvRecord>,
    /// Smallest TTL, seconds.
    pub ttl_s: u64,
}

/// DNS lookups used by discovery.
#[async_trait]
pub trait Dns: Send + Sync {
    /// `SRV` records of `name` (such as `_hail._tcp.example.com`). Empty when there are none.
    async fn srv(&self, name: &str) -> Result<SrvAnswer, String>;
    /// Addresses of `host`.
    async fn addresses(&self, host: &str) -> Result<Vec<IpAddr>, String>;
}

/// Milliseconds since the Unix epoch. Swappable so tests can move time.
pub trait Clock: Send + Sync {
    /// Now, in milliseconds.
    fn now_ms(&self) -> u64;
}

/// The system clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

/// A clock that moves only when told to.
#[derive(Debug, Default)]
pub struct ManualClock(AtomicU64);

impl ManualClock {
    /// A clock at `now_ms`.
    pub fn new(now_ms: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(now_ms)))
    }

    /// Moves the clock forward.
    pub fn advance(&self, ms: u64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }

    /// Sets the clock.
    pub fn set(&self, now_ms: u64) {
        self.0.store(now_ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// True for addresses Hail refuses to connect to: loopback, link local,
/// private (RFC 1918, RFC 4193) and other ranges that are not public.
pub fn is_non_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xC0) == 64) // 100.64.0.0/10 shared address space
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 protocol assignments
                || (o[0] == 198 && (o[1] & 0xFE) == 18) // 198.18.0.0/15 benchmarking
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_public(IpAddr::V4(v4));
            }
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xFE00) == 0xFC00 // fc00::/7 unique local, RFC 4193
                || (s[0] & 0xFFC0) == 0xFE80 // fe80::/10 link local
                || (s[0] == 0x2001 && s[1] == 0x0DB8) // documentation
                || (s[0] == 0x0064 && s[1] == 0xFF9B) // NAT64
        }
    }
}

#[cfg(feature = "reqwest")]
mod reqwest_impl {
    use super::{Http, HttpRequest, HttpResponse};
    use async_trait::async_trait;

    /// [`Http`] on reqwest with rustls. Redirects are never followed.
    #[derive(Debug, Clone)]
    pub struct ReqwestHttp {
        client: reqwest::Client,
    }

    impl ReqwestHttp {
        /// A client with a 30 second timeout and no redirects.
        pub fn new() -> Result<Self, String> {
            let client = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .map_err(|e| e.to_string())?;
            Ok(Self { client })
        }
    }

    #[async_trait]
    impl Http for ReqwestHttp {
        async fn send(&self, request: HttpRequest) -> Result<HttpResponse, String> {
            let method = reqwest::Method::from_bytes(request.method.as_bytes())
                .map_err(|e| e.to_string())?;
            let mut builder = self.client.request(method, &request.url);
            for (name, value) in &request.headers {
                builder = builder.header(name, value);
            }
            let answer = builder
                .body(request.body)
                .send()
                .await
                .map_err(|e| e.to_string())?;
            let status = answer.status().as_u16();
            let headers = answer
                .headers()
                .iter()
                .filter_map(|(n, v)| Some((n.as_str().to_owned(), v.to_str().ok()?.to_owned())))
                .collect();
            let body = answer.bytes().await.map_err(|e| e.to_string())?.to_vec();
            Ok(HttpResponse {
                status,
                headers,
                body,
            })
        }
    }
}

#[cfg(feature = "reqwest")]
pub use reqwest_impl::ReqwestHttp;

#[cfg(feature = "hickory")]
mod hickory_impl {
    use std::net::IpAddr;
    use std::time::Instant;

    use async_trait::async_trait;
    use hickory_resolver::TokioResolver;
    use hickory_resolver::proto::rr::{RData, RecordType};

    use super::{Dns, SrvAnswer, SrvRecord};

    /// [`Dns`] on hickory-resolver with the system configuration.
    pub struct HickoryDns {
        resolver: TokioResolver,
    }

    impl std::fmt::Debug for HickoryDns {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("HickoryDns").finish_non_exhaustive()
        }
    }

    impl HickoryDns {
        /// A resolver from the system configuration.
        pub fn from_system() -> Result<Self, String> {
            let resolver = TokioResolver::builder_tokio()
                .and_then(|b| b.build())
                .map_err(|e| e.to_string())?;
            Ok(Self { resolver })
        }
    }

    #[async_trait]
    impl Dns for HickoryDns {
        async fn srv(&self, name: &str) -> Result<SrvAnswer, String> {
            match self.resolver.lookup(name, RecordType::SRV).await {
                Ok(lookup) => {
                    let ttl_s = lookup
                        .valid_until()
                        .saturating_duration_since(Instant::now())
                        .as_secs();
                    let records = lookup
                        .answers()
                        .iter()
                        .filter_map(|r| match &r.data {
                            RData::SRV(srv) => Some(SrvRecord {
                                priority: srv.priority,
                                weight: srv.weight,
                                port: srv.port,
                                target: srv.target.to_ascii().trim_end_matches('.').to_owned(),
                            }),
                            _ => None,
                        })
                        .collect();
                    Ok(SrvAnswer { records, ttl_s })
                }
                Err(e) if e.is_no_records_found() || e.is_nx_domain() => Ok(SrvAnswer::default()),
                Err(e) => Err(e.to_string()),
            }
        }

        async fn addresses(&self, host: &str) -> Result<Vec<IpAddr>, String> {
            let lookup = self
                .resolver
                .lookup_ip(host)
                .await
                .map_err(|e| e.to_string())?;
            Ok(lookup.iter().collect())
        }
    }
}

#[cfg(feature = "hickory")]
pub use hickory_impl::HickoryDns;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_public() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(is_non_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["34.1.2.3", "2606:4700::1"] {
            assert!(!is_non_public(ip.parse().unwrap()), "{ip}");
        }
    }
}
