//! An in memory network for tests: HTTPS hosts backed by axum routers and a
//! fake DNS with address and SRV records.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use hailprotocol_client::{Dns, Http, HttpRequest, HttpResponse, SrvAnswer, SrvRecord};
use tower::ServiceExt;

/// Hosts, addresses and SRV records, all in memory.
#[derive(Default)]
pub struct MemoryNet {
    hosts: Mutex<HashMap<String, Router>>,
    addresses: Mutex<HashMap<String, Vec<IpAddr>>>,
    srv: Mutex<HashMap<String, SrvAnswer>>,
    log: Mutex<Vec<String>>,
}

impl std::fmt::Debug for MemoryNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryNet").finish_non_exhaustive()
    }
}

impl MemoryNet {
    /// An empty network.
    pub fn new() -> Self {
        Self::default()
    }

    /// Serves `router` at `authority` (`host` or `host:port`) with address `ip`.
    pub fn serve(&self, authority: &str, ip: &str, router: Router) {
        let host = authority.split(':').next().unwrap_or(authority).to_owned();
        self.hosts
            .lock()
            .expect("hosts")
            .insert(authority.to_owned(), router);
        self.set_address(&host, ip);
    }

    /// Sets the address of a host.
    pub fn set_address(&self, host: &str, ip: &str) {
        let ip: IpAddr = ip.parse().expect("IP address");
        self.addresses
            .lock()
            .expect("addresses")
            .insert(host.to_owned(), vec![ip]);
    }

    /// Adds an SRV record set.
    pub fn set_srv(&self, name: &str, records: Vec<SrvRecord>, ttl_s: u64) {
        self.srv
            .lock()
            .expect("srv")
            .insert(name.to_owned(), SrvAnswer { records, ttl_s });
    }

    /// Every request sent so far, as `METHOD url`.
    pub fn log(&self) -> Vec<String> {
        self.log.lock().expect("log").clone()
    }
}

#[async_trait]
impl Http for MemoryNet {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, String> {
        self.log
            .lock()
            .expect("log")
            .push(format!("{} {}", request.method, request.url));
        let rest = request.url.strip_prefix("https://").ok_or("only https")?;
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let authority = authority.strip_suffix(":443").unwrap_or(authority);
        let router = self
            .hosts
            .lock()
            .expect("hosts")
            .get(authority)
            .cloned()
            .ok_or_else(|| format!("connection refused: {authority}"))?;
        let mut builder = http::Request::builder()
            .method(request.method.as_str())
            .uri(path)
            .header("host", authority);
        for (name, value) in &request.headers {
            builder = builder.header(name, value);
        }
        let req = builder
            .body(Body::from(request.body))
            .map_err(|e| e.to_string())?;
        let Ok(answer) = router.oneshot(req).await;
        let status = answer.status().as_u16();
        let headers = answer
            .headers()
            .iter()
            .filter_map(|(n, v)| Some((n.as_str().to_owned(), v.to_str().ok()?.to_owned())))
            .collect();
        let body = axum::body::to_bytes(answer.into_body(), 16 * 1024 * 1024)
            .await
            .map_err(|e| e.to_string())?
            .to_vec();
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

#[async_trait]
impl Dns for MemoryNet {
    async fn srv(&self, name: &str) -> Result<SrvAnswer, String> {
        Ok(self
            .srv
            .lock()
            .expect("srv")
            .get(name)
            .cloned()
            .unwrap_or_default())
    }

    async fn addresses(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        self.addresses
            .lock()
            .expect("addresses")
            .get(host)
            .cloned()
            .ok_or_else(|| format!("NXDOMAIN {host}"))
    }
}
