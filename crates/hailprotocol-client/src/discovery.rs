//! From a server name to the host and port of its federation API (spec/04 Section 1).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use hailprotocol_core::ServerName;
use hailprotocol_core::WELL_KNOWN_PATH;
use hailprotocol_core::wire::WellKnown;

use crate::error::ClientError;
use crate::net::{Clock, Dns, Http, HttpRequest, is_non_public};

/// Shortest time a success is cached.
pub const MIN_CACHE_MS: u64 = 60 * 60 * 1000;
/// Longest time a success is cached.
pub const MAX_CACHE_MS: u64 = 48 * 60 * 60 * 1000;
/// How long a failure is cached.
pub const FAILURE_CACHE_MS: u64 = 10 * 60 * 1000;

/// Where the federation API of a server lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Host to connect to; the TLS certificate must be valid for it.
    pub host: String,
    /// Port.
    pub port: u16,
    /// Which step found it.
    pub via: Found,
}

impl Target {
    /// `https://host[:port]`, without the port when it is 443.
    pub fn base_url(&self) -> String {
        if self.port == 443 {
            format!("https://{}", self.host)
        } else {
            format!("https://{}:{}", self.host, self.port)
        }
    }
}

/// Which discovery step produced a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found {
    /// The server name carried a port.
    ExplicitPort,
    /// `/.well-known/hail/server`.
    WellKnown,
    /// `_hail._tcp` SRV record.
    Srv,
    /// `S:443`.
    Default,
}

enum Cached {
    Hit(Target, u64),
    Miss(String, u64),
}

/// Discovery with the cache rules of spec/04.
pub struct Discovery {
    http: Arc<dyn Http>,
    dns: Arc<dyn Dns>,
    clock: Arc<dyn Clock>,
    cache: Mutex<HashMap<ServerName, Cached>>,
    allow_non_public: HashSet<String>,
}

impl std::fmt::Debug for Discovery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Discovery")
            .field("allow_non_public", &self.allow_non_public)
            .finish_non_exhaustive()
    }
}

fn max_age_ms(cache_control: Option<&str>) -> Option<u64> {
    cache_control?.split(',').find_map(|item| {
        let (name, value) = item.trim().split_once('=')?;
        if name.eq_ignore_ascii_case("max-age") {
            value
                .trim()
                .parse::<u64>()
                .ok()
                .map(|s| s.saturating_mul(1000))
        } else {
            None
        }
    })
}

fn clamp(ms: u64) -> u64 {
    ms.clamp(MIN_CACHE_MS, MAX_CACHE_MS)
}

/// Orders SRV records by priority, then by weight, highest weight first.
/// RFC 2782 picks within a priority at random by weight; a fixed order keeps
/// the result reproducible and still favours heavier records.
fn order_srv(records: &mut [crate::net::SrvRecord]) {
    records.sort_by(|a, b| a.priority.cmp(&b.priority).then(b.weight.cmp(&a.weight)));
}

impl Discovery {
    /// Discovery over the given transport, DNS and clock.
    pub fn new(http: Arc<dyn Http>, dns: Arc<dyn Dns>, clock: Arc<dyn Clock>) -> Self {
        Self {
            http,
            dns,
            clock,
            cache: Mutex::new(HashMap::new()),
            allow_non_public: HashSet::new(),
        }
    }

    /// Operator exception for testing: allows `host` to resolve to a non
    /// public address (spec/04 rule 3).
    pub fn allow_non_public_host(mut self, host: impl Into<String>) -> Self {
        self.allow_non_public.insert(host.into());
        self
    }

    /// Forgets every cached answer.
    pub fn clear_cache(&self) {
        self.cache.lock().expect("cache").clear();
    }

    /// Refuses a host that resolves to a non public address.
    pub async fn check_public(&self, host: &str) -> Result<(), ClientError> {
        if self.allow_non_public.contains(host) {
            return Ok(());
        }
        let addresses = self
            .dns
            .addresses(host)
            .await
            .map_err(|e| ClientError::Discovery(format!("{host}: {e}")))?;
        if addresses.is_empty() {
            return Err(ClientError::Discovery(format!("{host} has no address")));
        }
        if let Some(ip) = addresses.into_iter().find(|ip| is_non_public(*ip)) {
            return Err(ClientError::NonPublicAddress(format!(
                "{host} resolves to {ip}"
            )));
        }
        Ok(())
    }

    /// The federation API host of `server`.
    pub async fn locate(&self, server: &ServerName) -> Result<Target, ClientError> {
        let now = self.clock.now_ms();
        if let Some(entry) = self.cache.lock().expect("cache").get(server) {
            match entry {
                Cached::Hit(target, until) if now < *until => return Ok(target.clone()),
                Cached::Miss(reason, until) if now < *until => {
                    return Err(ClientError::Discovery(reason.clone()));
                }
                _ => {}
            }
        }
        let result = self.lookup(server).await;
        let entry = match &result {
            Ok((target, ttl)) => Cached::Hit(target.clone(), now + ttl),
            Err(e) => Cached::Miss(e.to_string(), now + FAILURE_CACHE_MS),
        };
        self.cache
            .lock()
            .expect("cache")
            .insert(server.clone(), entry);
        result.map(|(target, _)| target)
    }

    async fn lookup(&self, server: &ServerName) -> Result<(Target, u64), ClientError> {
        let host = server.host().to_owned();
        if let Some(port) = server.port() {
            self.check_public(&host).await?;
            let target = Target {
                host,
                port,
                via: Found::ExplicitPort,
            };
            return Ok((target, MIN_CACHE_MS));
        }
        // Step 1: well-known, fetched from S itself with no redirects.
        if self.check_public(&host).await.is_ok()
            && let Some((target, ttl)) = self.well_known(&host).await
        {
            self.check_public(&target.host).await?;
            return Ok((target, ttl));
        }
        // Step 2: SRV.
        let srv_name = format!("_hail._tcp.{host}");
        if let Ok(mut answer) = self.dns.srv(&srv_name).await
            && !answer.records.is_empty()
        {
            order_srv(&mut answer.records);
            let mut last = None;
            for record in &answer.records {
                match self.check_public(&record.target).await {
                    Ok(()) => {
                        let target = Target {
                            host: record.target.clone(),
                            port: record.port,
                            via: Found::Srv,
                        };
                        return Ok((target, clamp(answer.ttl_s.saturating_mul(1000))));
                    }
                    Err(e) => last = Some(e),
                }
            }
            return Err(last.expect("at least one record"));
        }
        // Step 3: S:443.
        self.check_public(&host).await?;
        Ok((
            Target {
                host,
                port: 443,
                via: Found::Default,
            },
            MIN_CACHE_MS,
        ))
    }

    async fn well_known(&self, host: &str) -> Option<(Target, u64)> {
        let request = HttpRequest {
            method: "GET".into(),
            url: format!("https://{host}{WELL_KNOWN_PATH}"),
            headers: vec![("Accept".into(), "application/json".into())],
            body: Vec::new(),
        };
        let answer = self.http.send(request).await.ok()?;
        // A 3xx is not followed: anything but 200 means no delegation.
        if answer.status != 200 {
            return None;
        }
        let doc: WellKnown = serde_json::from_slice(&answer.body).ok()?;
        let ttl = clamp(max_age_ms(answer.header("cache-control")).unwrap_or(0));
        let target = Target {
            host: doc.server.host().to_owned(),
            port: doc.server.port().unwrap_or(443),
            via: Found::WellKnown,
        };
        Some((target, ttl))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_control() {
        assert_eq!(max_age_ms(Some("public, max-age=7200")), Some(7_200_000));
        assert_eq!(clamp(10), MIN_CACHE_MS);
        assert_eq!(clamp(u64::MAX), MAX_CACHE_MS);
    }
}
