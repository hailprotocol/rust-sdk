//! Server signing keys and the self signed key document (spec/05 Section 2).

use std::collections::BTreeMap;

use ed25519_dalek::{Signer, Verifier};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::b64;
use crate::id::{KeyId, KeyRef, ServerName};
use crate::jcs;

pub use ed25519_dalek::{Signature, VerifyingKey};

/// Longest lifetime of a key document: 7 days.
pub const MAX_KEYS_VALIDITY_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// An Ed25519 signing key of a homeserver.
#[derive(Clone)]
pub struct SigningKey {
    server: ServerName,
    key_id: KeyId,
    inner: ed25519_dalek::SigningKey,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("server", &self.server)
            .field("key_id", &self.key_id)
            .field("public", &self.public_b64())
            .finish_non_exhaustive()
    }
}

impl SigningKey {
    /// Builds a key from a 32 byte seed.
    pub fn from_seed(server: ServerName, key_id: KeyId, seed: [u8; 32]) -> Self {
        Self {
            server,
            key_id,
            inner: ed25519_dalek::SigningKey::from_bytes(&seed),
        }
    }

    /// A fresh random key.
    pub fn generate(server: ServerName, key_id: KeyId) -> Self {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).expect("operating system randomness");
        Self::from_seed(server, key_id, seed)
    }

    /// The public test key of the specification: seed = SHA-256 of the UTF-8 label.
    /// Never use these keys outside tests; the seeds are public.
    pub fn test_key(server: ServerName, key_id: KeyId, label: &str) -> Self {
        Self::from_seed(server, key_id, b64::sha256(label.as_bytes()))
    }

    /// Server that owns the key.
    pub fn server(&self) -> &ServerName {
        &self.server
    }

    /// Key ID.
    pub fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    /// Full reference `<server>#<key ID>`.
    pub fn key_ref(&self) -> KeyRef {
        KeyRef {
            server: self.server.clone(),
            key_id: self.key_id.clone(),
        }
    }

    /// Public key.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.inner.verifying_key()
    }

    /// Public key as raw 32 bytes in base64url.
    pub fn public_b64(&self) -> String {
        b64::url_encode(self.verifying_key().as_bytes())
    }

    /// Signs bytes and returns the 64 byte signature.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.inner.sign(message).to_bytes()
    }
}

/// Parses a base64url public key.
pub fn parse_public_key(text: &str) -> Option<VerifyingKey> {
    let bytes: [u8; 32] = b64::url_decode(text).ok()?.try_into().ok()?;
    VerifyingKey::from_bytes(&bytes).ok()
}

/// Verifies a raw signature over `message`.
pub fn verify_raw(key: &VerifyingKey, message: &[u8], signature: &[u8]) -> bool {
    let Ok(bytes) = <[u8; 64]>::try_from(signature) else {
        return false;
    };
    key.verify(message, &Signature::from_bytes(&bytes)).is_ok()
}

/// A current key in `verifyKeys`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerifyKey {
    /// Raw public key, base64url.
    pub key: String,
    /// Unknown fields.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// A retired key in `oldVerifyKeys`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OldVerifyKey {
    /// Raw public key, base64url.
    pub key: String,
    /// Objects signed before this time stay valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expired_ts: Option<u64>,
    /// The key was compromised; nothing it signed is trusted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_ts: Option<u64>,
    /// Unknown fields.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// The key document served at `GET keys`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerKeys {
    /// Server the keys belong to.
    pub server_name: ServerName,
    /// Keys that sign now.
    pub verify_keys: BTreeMap<KeyId, VerifyKey>,
    /// Keys that no longer sign.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub old_verify_keys: BTreeMap<KeyId, OldVerifyKey>,
    /// Refetch after this time.
    pub valid_until_ts: u64,
    /// One signature per key in `verifyKeys`, over JCS of the document without `signatures`.
    pub signatures: BTreeMap<KeyId, String>,
    /// Unknown fields.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Why a key or key document cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyProblem {
    /// The document names another server than the one asked.
    #[error("key document is for {found}, expected {expected}")]
    WrongServer {
        /// Server asked.
        expected: String,
        /// Server named in the document.
        found: String,
    },
    /// A signature is missing or does not verify.
    #[error("key document signature by {0} does not verify")]
    BadSignature(String),
    /// The document is past `validUntilTs`.
    #[error("key document expired")]
    Expired,
    /// The key is not in the document.
    #[error("unknown key {0}")]
    UnknownKey(String),
    /// The key was retired before the object was signed.
    #[error("key {0} expired before the signature time")]
    KeyExpired(String),
    /// The key was revoked.
    #[error("key {0} is revoked")]
    KeyRevoked(String),
    /// The key bytes are not a valid Ed25519 public key.
    #[error("key {0} is not a valid Ed25519 key")]
    BadKey(String),
}

impl ServerKeys {
    /// Builds and signs a key document with `keys` as current keys.
    pub fn build(
        keys: &[&SigningKey],
        old: BTreeMap<KeyId, OldVerifyKey>,
        valid_until_ts: u64,
    ) -> Self {
        let server_name = keys.first().expect("at least one key").server().clone();
        let verify_keys = keys
            .iter()
            .map(|k| {
                (
                    k.key_id().clone(),
                    VerifyKey {
                        key: k.public_b64(),
                        extra: Map::new(),
                    },
                )
            })
            .collect();
        let mut doc = Self {
            server_name,
            verify_keys,
            old_verify_keys: old,
            valid_until_ts,
            signatures: BTreeMap::new(),
            extra: Map::new(),
        };
        let input = doc.signing_input();
        for key in keys {
            doc.signatures.insert(
                key.key_id().clone(),
                b64::url_encode(key.sign(input.as_bytes())),
            );
        }
        doc
    }

    /// JCS of the document without `signatures`.
    pub fn signing_input(&self) -> String {
        let mut value = serde_json::to_value(self).expect("key document serializes");
        value.as_object_mut().expect("object").remove("signatures");
        jcs::canonicalize(&value)
    }

    /// Checks the document as a fetcher must: it names `expected`, every key in
    /// `verifyKeys` signed it, and it is not past `validUntilTs` at `now_ms`.
    pub fn verify(&self, expected: &ServerName, now_ms: u64) -> Result<(), KeyProblem> {
        if &self.server_name != expected {
            return Err(KeyProblem::WrongServer {
                expected: expected.to_string(),
                found: self.server_name.to_string(),
            });
        }
        let input = self.signing_input();
        for (key_id, entry) in &self.verify_keys {
            let key = parse_public_key(&entry.key)
                .ok_or_else(|| KeyProblem::BadKey(key_id.to_string()))?;
            let sig = self
                .signatures
                .get(key_id)
                .and_then(|s| b64::url_decode(s).ok())
                .ok_or_else(|| KeyProblem::BadSignature(key_id.to_string()))?;
            if !verify_raw(&key, input.as_bytes(), &sig) {
                return Err(KeyProblem::BadSignature(key_id.to_string()));
            }
        }
        if now_ms > self.valid_until_ts {
            return Err(KeyProblem::Expired);
        }
        Ok(())
    }

    /// The public key `key_id` if it may verify an object signed at `signed_at_ms`:
    /// current, or old with `expiredTs` after that time, and never revoked.
    pub fn key_for(&self, key_id: &KeyId, signed_at_ms: u64) -> Result<VerifyingKey, KeyProblem> {
        let name = || key_id.to_string();
        if let Some(entry) = self.verify_keys.get(key_id) {
            return parse_public_key(&entry.key).ok_or_else(|| KeyProblem::BadKey(name()));
        }
        let old = self
            .old_verify_keys
            .get(key_id)
            .ok_or_else(|| KeyProblem::UnknownKey(name()))?;
        if old.revoked_ts.is_some() {
            return Err(KeyProblem::KeyRevoked(name()));
        }
        match old.expired_ts {
            Some(expired) if signed_at_ms < expired => {
                parse_public_key(&old.key).ok_or_else(|| KeyProblem::BadKey(name()))
            }
            _ => Err(KeyProblem::KeyExpired(name())),
        }
    }
}
