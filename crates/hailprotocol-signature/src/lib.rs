//! RFC 9421 HTTP message signatures with the Hail profile (spec/05 Section 3).
//!
//! Signing: [`sign_request`] gives the five headers to add to a request.
//!
//! Verifying follows the eight steps of spec/05 Section 3.1 in order. It is
//! split in two because steps 7 and 8 need the origin's key document, which
//! the caller may have to fetch: [`precheck`] runs steps 1 to 6 and returns
//! a [`Pending`] that names the server and key, and [`Pending::finish`] runs
//! steps 7 and 8 and then records the nonce.

use std::collections::HashMap;
use std::sync::Mutex;

use hailprotocol_core::b64;
use hailprotocol_core::keys::{ServerKeys, SigningKey, verify_raw};
use hailprotocol_core::{KeyRef, ServerName};

/// Signature label.
pub const LABEL: &str = "hail";
/// Covered components, in order.
pub const COVERED: [&str; 5] = [
    "@method",
    "@target-uri",
    "content-digest",
    "hail-origin",
    "hail-destination",
];
/// Longest allowed `expires - created`, seconds.
pub const MAX_LIFETIME_S: u64 = 300;
/// Allowed clock skew before `created`, seconds.
pub const CLOCK_SKEW_S: u64 = 60;
/// How long a nonce is remembered, seconds.
pub const NONCE_WINDOW_S: u64 = 600;

/// The headers a signed request carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHeaders {
    /// `Content-Digest`.
    pub content_digest: String,
    /// `Hail-Origin`.
    pub origin: String,
    /// `Hail-Destination`.
    pub destination: String,
    /// `Signature-Input`.
    pub signature_input: String,
    /// `Signature`.
    pub signature: String,
}

impl SignedHeaders {
    /// Header names and values, ready to add to a request.
    pub fn pairs(&self) -> [(&'static str, &str); 5] {
        [
            ("Content-Digest", &self.content_digest),
            ("Hail-Origin", &self.origin),
            ("Hail-Destination", &self.destination),
            ("Signature-Input", &self.signature_input),
            ("Signature", &self.signature),
        ]
    }
}

/// Signature parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Params {
    /// Unix seconds.
    pub created: u64,
    /// Unix seconds.
    pub expires: u64,
    /// At least 16 of `[A-Za-z0-9_-]`.
    pub nonce: String,
    /// `<origin>#<key ID>`.
    pub keyid: String,
    /// `ed25519`.
    pub alg: String,
}

impl Params {
    /// The `@signature-params` value (the part after `hail=`).
    pub fn serialize(&self) -> String {
        let list = COVERED.map(|c| format!("\"{c}\"")).join(" ");
        format!(
            "({list});created={};expires={};nonce=\"{}\";keyid=\"{}\";alg=\"{}\"",
            self.created, self.expires, self.nonce, self.keyid, self.alg
        )
    }
}

/// RFC 9530 `Content-Digest` with `sha-256`.
pub fn content_digest(body: &[u8]) -> String {
    format!("sha-256=:{}:", b64::std_encode(b64::sha256(body)))
}

/// The RFC 9421 signature base.
pub fn signature_base(
    method: &str,
    target_uri: &str,
    content_digest: &str,
    origin: &str,
    destination: &str,
    params: &Params,
) -> String {
    format!(
        "\"@method\": {method}\n\"@target-uri\": {target_uri}\n\"content-digest\": {content_digest}\n\"hail-origin\": {origin}\n\"hail-destination\": {destination}\n\"@signature-params\": {}",
        params.serialize()
    )
}

/// A fresh nonce: 22 base64url characters from 16 random bytes.
pub fn new_nonce() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("operating system randomness");
    b64::url_encode(bytes)
}

/// Validity window and nonce of one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window<'a> {
    /// Unix seconds.
    pub created: u64,
    /// Unix seconds, at most 300 after `created`.
    pub expires: u64,
    /// At least 16 of `[A-Za-z0-9_-]`.
    pub nonce: &'a str,
}

/// Signs a request with an explicit window and nonce (used by tests and vectors).
pub fn sign_with(
    key: &SigningKey,
    method: &str,
    target_uri: &str,
    destination: &ServerName,
    body: &[u8],
    window: Window<'_>,
) -> SignedHeaders {
    let params = Params {
        created: window.created,
        expires: window.expires,
        nonce: window.nonce.to_owned(),
        keyid: key.key_ref().to_string(),
        alg: "ed25519".into(),
    };
    let digest = content_digest(body);
    let origin = key.server().to_string();
    let base = signature_base(
        method,
        target_uri,
        &digest,
        &origin,
        destination.as_str(),
        &params,
    );
    let sig = key.sign(base.as_bytes());
    SignedHeaders {
        content_digest: digest,
        origin,
        destination: destination.to_string(),
        signature_input: format!("{LABEL}={}", params.serialize()),
        signature: format!("{LABEL}=:{}:", b64::std_encode(sig)),
    }
}

/// Signs a request created at `now_s`, valid for 300 seconds, with a fresh nonce.
pub fn sign_request(
    key: &SigningKey,
    method: &str,
    target_uri: &str,
    destination: &ServerName,
    body: &[u8],
    now_s: u64,
) -> SignedHeaders {
    let nonce = new_nonce();
    let window = Window {
        created: now_s,
        expires: now_s + MAX_LIFETIME_S,
        nonce: &nonce,
    };
    sign_with(key, method, target_uri, destination, body, window)
}

/// Which of the eight checks failed. Every case answers 401 `HAIL_UNAUTHORIZED`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignatureError {
    /// Step 1: no `hail` entry, or not exactly the covered components.
    #[error("step 1: Signature-Input has no hail entry with the Hail components")]
    Input,
    /// Step 2: `alg` is not `ed25519` or `keyid` is not the origin's.
    #[error("step 2: alg or keyid does not match Hail-Origin")]
    KeyId,
    /// Step 3: `Hail-Destination` is not this server.
    #[error("step 3: Hail-Destination is not this server")]
    Destination,
    /// Step 4: outside the time window.
    #[error("step 4: request is outside its time window")]
    Time,
    /// Step 5: nonce seen recently, or malformed.
    #[error("step 5: nonce was seen before or is malformed")]
    Replay,
    /// Step 6: `Content-Digest` does not match the body.
    #[error("step 6: Content-Digest does not match the body")]
    Digest,
    /// Step 7: key unknown, expired before `created`, or revoked.
    #[error("step 7: {0}")]
    Key(String),
    /// Step 8: the signature does not verify.
    #[error("step 8: signature does not verify")]
    Signature,
}

/// The parts of an incoming request the verifier reads.
#[derive(Debug, Clone, Copy)]
pub struct Incoming<'a> {
    /// Method, upper case.
    pub method: &'a str,
    /// Full target URI as the sender addressed it.
    pub target_uri: &'a str,
    /// Body bytes.
    pub body: &'a [u8],
    /// `Content-Digest`.
    pub content_digest: Option<&'a str>,
    /// `Hail-Origin`.
    pub origin: Option<&'a str>,
    /// `Hail-Destination`.
    pub destination: Option<&'a str>,
    /// `Signature-Input`.
    pub signature_input: Option<&'a str>,
    /// `Signature`.
    pub signature: Option<&'a str>,
}

/// Remembers nonces per origin for [`NONCE_WINDOW_S`].
#[derive(Debug, Default)]
pub struct NonceStore {
    seen: Mutex<HashMap<(String, String), u64>>,
}

impl NonceStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// True if `nonce` came from `origin` within the window before `now_s`.
    pub fn seen(&self, origin: &str, nonce: &str, now_s: u64) -> bool {
        let seen = self.seen.lock().expect("nonce store");
        seen.get(&(origin.to_owned(), nonce.to_owned()))
            .is_some_and(|&at| now_s.saturating_sub(at) < NONCE_WINDOW_S)
    }

    /// Records a nonce and forgets old ones.
    pub fn record(&self, origin: &str, nonce: &str, now_s: u64) {
        let mut seen = self.seen.lock().expect("nonce store");
        seen.retain(|_, at| now_s.saturating_sub(*at) < NONCE_WINDOW_S);
        seen.insert((origin.to_owned(), nonce.to_owned()), now_s);
    }
}

/// A request that passed steps 1 to 6.
#[derive(Debug, Clone)]
pub struct Pending {
    /// Origin server, as named in `Hail-Origin` and `keyid`.
    pub origin: ServerName,
    /// Key that signed.
    pub key_ref: KeyRef,
    /// Parameters.
    pub params: Params,
    base: String,
    signature: Vec<u8>,
}

fn parse_params(text: &str) -> Option<Params> {
    let rest = text.strip_prefix(&format!("{LABEL}="))?;
    let expected = format!("({})", COVERED.map(|c| format!("\"{c}\"")).join(" "));
    let rest = rest.strip_prefix(&expected)?;
    let mut created = None;
    let mut expires = None;
    let mut nonce = None;
    let mut keyid = None;
    let mut alg = None;
    for item in rest.split(';').skip(1) {
        let (name, value) = item.split_once('=')?;
        let unquote = || {
            value
                .strip_prefix('"')?
                .strip_suffix('"')
                .map(str::to_owned)
        };
        let slot = match name {
            "created" => {
                created = Some(value.parse().ok()?);
                continue;
            }
            "expires" => {
                expires = Some(value.parse().ok()?);
                continue;
            }
            "nonce" => &mut nonce,
            "keyid" => &mut keyid,
            "alg" => &mut alg,
            _ => return None,
        };
        if slot.is_some() {
            return None;
        }
        *slot = Some(unquote()?);
    }
    if !rest.is_empty() && !rest.starts_with(';') {
        return None;
    }
    Some(Params {
        created: created?,
        expires: expires?,
        nonce: nonce?,
        keyid: keyid?,
        alg: alg?,
    })
}

fn find_entry<'a>(header: &'a str, label: &str) -> Option<&'a str> {
    // One signature per request in Hail; also accept a list and pick ours.
    header
        .split(", ")
        .find(|entry| entry.starts_with(&format!("{label}=")))
}

fn nonce_ok(nonce: &str) -> bool {
    nonce.len() >= 16
        && nonce
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// Steps 1 to 6 of spec/05 Section 3.1.
pub fn precheck(
    req: &Incoming<'_>,
    this_server: &ServerName,
    now_s: u64,
    nonces: &NonceStore,
) -> Result<Pending, SignatureError> {
    // Step 1.
    let input = req
        .signature_input
        .and_then(|h| find_entry(h, LABEL))
        .ok_or(SignatureError::Input)?;
    let params = parse_params(input).ok_or(SignatureError::Input)?;
    // Step 2.
    if params.alg != "ed25519" {
        return Err(SignatureError::KeyId);
    }
    let key_ref = KeyRef::parse(&params.keyid).map_err(|_| SignatureError::KeyId)?;
    let origin_header = req.origin.ok_or(SignatureError::KeyId)?;
    if key_ref.server.as_str() != origin_header {
        return Err(SignatureError::KeyId);
    }
    // Step 3.
    if req.destination != Some(this_server.as_str()) {
        return Err(SignatureError::Destination);
    }
    // Step 4.
    if now_s + CLOCK_SKEW_S < params.created
        || now_s > params.expires
        || params.expires < params.created
        || params.expires - params.created > MAX_LIFETIME_S
    {
        return Err(SignatureError::Time);
    }
    // Step 5.
    if !nonce_ok(&params.nonce) || nonces.seen(origin_header, &params.nonce, now_s) {
        return Err(SignatureError::Replay);
    }
    // Step 6.
    let digest = content_digest(req.body);
    if req.content_digest != Some(digest.as_str()) {
        return Err(SignatureError::Digest);
    }
    let signature = req
        .signature
        .and_then(|h| find_entry(h, LABEL))
        .and_then(|e| e.strip_prefix(&format!("{LABEL}=:")))
        .and_then(|e| e.strip_suffix(':'))
        .and_then(|s| b64::std_decode(s).ok())
        .ok_or(SignatureError::Signature)?;
    let base = signature_base(
        req.method,
        req.target_uri,
        &digest,
        origin_header,
        this_server.as_str(),
        &params,
    );
    Ok(Pending {
        origin: key_ref.server.clone(),
        key_ref,
        params,
        base,
        signature,
    })
}

impl Pending {
    /// Steps 7 and 8, then records the nonce. `keys` is the origin's key
    /// document, already checked with [`ServerKeys::verify`].
    ///
    /// The nonce is recorded only after the signature verifies, so a forged
    /// request cannot use up a nonce of a genuine one.
    pub fn finish(
        self,
        keys: &ServerKeys,
        nonces: &NonceStore,
        now_s: u64,
    ) -> Result<ServerName, SignatureError> {
        if keys.server_name != self.origin {
            return Err(SignatureError::Key(
                "key document is for another server".into(),
            ));
        }
        let key = keys
            .key_for(
                &self.key_ref.key_id,
                self.params.created.saturating_mul(1000),
            )
            .map_err(|e| SignatureError::Key(e.to_string()))?;
        if !verify_raw(&key, self.base.as_bytes(), &self.signature) {
            return Err(SignatureError::Signature);
        }
        if nonces.seen(self.origin.as_str(), &self.params.nonce, now_s) {
            return Err(SignatureError::Replay);
        }
        nonces.record(self.origin.as_str(), &self.params.nonce, now_s);
        Ok(self.origin)
    }
}
