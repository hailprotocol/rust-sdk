//! Agent Cards with the Hail extension (spec/10) and their signatures
//! (spec/05 Section 5, A2A v1.0 Section 8.4).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::EXTENSION_URI;
use crate::b64;
use crate::id::{Handle, KeyRef, PrincipalId, SkillId};
use crate::jcs;
use crate::keys::{ServerKeys, SigningKey, verify_raw};
use crate::wire::{ContactPolicy, PrincipalKind};

/// `params` of the Hail card extension.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HailParams {
    /// Permanent ID.
    pub principal_id: PrincipalId,
    /// Current handle.
    pub handle: Handle,
    /// When the principal got `handle`, by its homeserver clock (spec/10 Section 1).
    pub handle_changed_ts: u64,
    /// Kind.
    pub kind: PrincipalKind,
    /// Owner, required for agents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<PrincipalId>,
    /// Contact policy.
    pub contact_policy: ContactPolicy,
    /// Skills anyone may call without a grant when the policy is `open`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_skills: Option<Vec<SkillId>>,
    /// Set by a bridge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub badge: Option<String>,
    /// Unknown fields.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// The extension entry in `capabilities.extensions`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CardExtension {
    /// Always [`EXTENSION_URI`].
    pub uri: String,
    /// Description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// SHOULD be false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required: Option<bool>,
    /// Hail data.
    pub params: HailParams,
    /// Unknown fields.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl CardExtension {
    /// The extension with `required: false`.
    pub fn new(params: HailParams) -> Self {
        Self {
            uri: EXTENSION_URI.into(),
            description: Some("Hail address, owner and contact policy.".into()),
            required: Some(false),
            params,
            extra: Map::new(),
        }
    }
}

/// Why a card cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CardError {
    /// The Hail extension is missing, repeated or malformed.
    #[error("card has no single valid Hail extension")]
    Extension,
    /// No signature, or none that verifies with the server key.
    #[error("card signature does not verify")]
    Signature,
    /// The protected header is not usable.
    #[error("card protected header: {0}")]
    Header(&'static str),
    /// The principal is not on the server that signed.
    #[error("principal is not on the signing server")]
    WrongServer,
    /// The key is not usable.
    #[error("{0}")]
    Key(String),
}

/// An A2A Agent Card as JSON, so fields this crate does not know are kept.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AgentCard(pub Value);

impl AgentCard {
    /// The Hail extension params, if the card has exactly one valid extension.
    pub fn hail(&self) -> Result<HailParams, CardError> {
        let list = self.0["capabilities"]["extensions"]
            .as_array()
            .ok_or(CardError::Extension)?;
        let mut found = list
            .iter()
            .filter(|e| e.get("uri").and_then(Value::as_str) == Some(EXTENSION_URI));
        let first = found.next().ok_or(CardError::Extension)?;
        if found.next().is_some() {
            return Err(CardError::Extension);
        }
        let ext: CardExtension =
            serde_json::from_value(first.clone()).map_err(|_| CardError::Extension)?;
        if ext.params.kind == PrincipalKind::Agent && ext.params.owner.is_none() {
            return Err(CardError::Extension);
        }
        Ok(ext.params)
    }

    /// Skill IDs listed in `skills`.
    pub fn skill_ids(&self) -> Vec<String> {
        self.0["skills"]
            .as_array()
            .map(|list| {
                list.iter()
                    .filter_map(|s| s.get("id").and_then(Value::as_str).map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// JCS of the card without `signatures`: the detached JWS payload.
    pub fn canonical_payload(&self) -> String {
        let mut value = self.0.clone();
        if let Some(map) = value.as_object_mut() {
            map.remove("signatures");
        }
        jcs::canonicalize(&value)
    }

    /// Signs the card with `alg: Ed25519` and replaces `signatures`.
    pub fn sign(&mut self, key: &SigningKey) {
        let header = json!({ "alg": "Ed25519", "kid": key.key_ref().to_string(), "typ": "JOSE" });
        let protected = b64::url_encode(jcs::canonicalize(&header));
        let input = format!("{protected}.{}", b64::url_encode(self.canonical_payload()));
        let signature = b64::url_encode(key.sign(input.as_bytes()));
        if let Some(map) = self.0.as_object_mut() {
            map.insert(
                "signatures".into(),
                json!([{ "protected": protected, "signature": signature }]),
            );
        }
    }

    /// Verifies the card as spec/05 Section 5 asks and returns its Hail params.
    ///
    /// One signature must have a `kid` of the server in `keys`, `alg`
    /// `Ed25519` or `EdDSA`, and verify with a current key. `jku` is ignored.
    /// The principal in the extension must be on that server.
    pub fn verify(&self, keys: &ServerKeys, now_ms: u64) -> Result<HailParams, CardError> {
        let params = self.hail()?;
        if params.principal_id.server_name() != keys.server_name {
            return Err(CardError::WrongServer);
        }
        let payload = b64::url_encode(self.canonical_payload());
        let list = self.0["signatures"]
            .as_array()
            .ok_or(CardError::Signature)?;
        let mut last = CardError::Signature;
        for entry in list {
            match verify_one(entry, &payload, keys, now_ms) {
                Ok(()) => return Ok(params),
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}

fn verify_one(
    entry: &Value,
    payload: &str,
    keys: &ServerKeys,
    now_ms: u64,
) -> Result<(), CardError> {
    let protected = entry["protected"]
        .as_str()
        .ok_or(CardError::Header("missing"))?;
    let header_bytes =
        b64::url_decode(protected).map_err(|_| CardError::Header("not base64url"))?;
    let header: Value =
        serde_json::from_slice(&header_bytes).map_err(|_| CardError::Header("not JSON"))?;
    match header["alg"].as_str() {
        Some("Ed25519" | "EdDSA") => {}
        _ => return Err(CardError::Header("alg must be Ed25519 or EdDSA")),
    }
    let kid = header["kid"].as_str().ok_or(CardError::Header("no kid"))?;
    let key_ref =
        KeyRef::parse(kid).map_err(|_| CardError::Header("kid is not a key reference"))?;
    if key_ref.server != keys.server_name {
        return Err(CardError::WrongServer);
    }
    let key = keys
        .key_for(&key_ref.key_id, now_ms)
        .map_err(|e| CardError::Key(e.to_string()))?;
    let sig = entry["signature"]
        .as_str()
        .and_then(|s| b64::url_decode(s).ok())
        .ok_or(CardError::Signature)?;
    let input = format!("{protected}.{payload}");
    if verify_raw(&key, input.as_bytes(), &sig) {
        Ok(())
    } else {
        Err(CardError::Signature)
    }
}
