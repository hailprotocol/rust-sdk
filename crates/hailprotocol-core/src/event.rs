//! Events: content hash, redaction, origin and host signatures and the event
//! ID (spec/06 Sections 2, 5 and 6).
//!
//! An [`Event`] wraps the JSON object as it travels, so unknown top level
//! fields and unknown content survive storage and forwarding and stay in the
//! content hash, as spec/03 and spec/06 require.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::b64;
use crate::chain::Chain;
use crate::id::{ConversationId, EventId, KeyId, PrincipalId, ServerName};
use crate::jcs;
use crate::keys::{ServerKeys, SigningKey, verify_raw};

/// Top level fields kept by redaction.
pub const ENVELOPE_KEEP: [&str; 11] = [
    "type",
    "conversation",
    "sender",
    "onBehalfOf",
    "originTs",
    "depth",
    "chain",
    "hashes",
    "eventId",
    "signatures",
    "content",
];

/// Content fields kept by redaction for each core type. Any other type keeps nothing.
pub fn redaction_keep(event_type: &str) -> &'static [&'static str] {
    match event_type {
        "hail.conversation.create" => &["version", "kind", "creator"],
        "hail.conversation.config" => &["joinRule", "historyVisibility"],
        "hail.conversation.tombstone" => &["successor"],
        "hail.member" => &["membership", "principal"],
        "hail.task.request" => &["taskId", "skill", "performer"],
        "hail.task.status" => &["taskId", "state"],
        "hail.task.artifact" | "hail.task.cancel" => &["taskId"],
        "hail.redaction" => &["redacts"],
        _ => &[],
    }
}

/// Persistent core event types (spec/06 Section 3.1).
pub const PERSISTENT_TYPES: [&str; 10] = [
    "hail.conversation.create",
    "hail.conversation.config",
    "hail.conversation.tombstone",
    "hail.member",
    "hail.message",
    "hail.task.request",
    "hail.task.status",
    "hail.task.artifact",
    "hail.task.cancel",
    "hail.redaction",
];

/// Ephemeral core signal types (spec/06 Section 3.2).
pub const EPHEMERAL_TYPES: [&str; 3] = ["hail.receipt", "hail.typing", "hail.task.progress"];

/// Which of the two event signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The server of the sender, over the redacted event without `depth`.
    Origin,
    /// The conversation host, over the redacted event with `depth`.
    Host,
}

impl Role {
    fn key(self) -> &'static str {
        match self {
            Self::Origin => "origin",
            Self::Host => "host",
        }
    }
}

/// Why an event is not acceptable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EventError {
    /// A required field is missing or has the wrong form.
    #[error("event field {0} is missing or malformed")]
    Field(&'static str),
    /// `hashes.sha256` does not match the content.
    #[error("content hash does not match")]
    Hash,
    /// A signature is missing, made by the wrong server or does not verify.
    #[error("{0} signature is missing or does not verify")]
    Signature(&'static str),
    /// The signing key is unknown, expired or revoked.
    #[error("{0}")]
    Key(String),
    /// `eventId` is not the hash of the host signing input.
    #[error("event ID does not match")]
    EventId,
}

/// An event as a JSON object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Event(Map<String, Value>);

impl Event {
    /// Wraps an object. Fails if the value is not an object.
    pub fn from_value(value: Value) -> Result<Self, EventError> {
        match value {
            Value::Object(map) => Ok(Self(map)),
            _ => Err(EventError::Field("(object)")),
        }
    }

    /// Starts a new unsigned event.
    pub fn new(
        event_type: &str,
        conversation: &ConversationId,
        sender: &PrincipalId,
        on_behalf_of: Option<&PrincipalId>,
        origin_ts: u64,
        content: Value,
    ) -> Self {
        let mut map = Map::new();
        map.insert("type".into(), json!(event_type));
        map.insert("conversation".into(), json!(conversation));
        map.insert("sender".into(), json!(sender));
        if let Some(owner) = on_behalf_of {
            map.insert("onBehalfOf".into(), json!(owner));
        }
        map.insert("originTs".into(), json!(origin_ts));
        map.insert("content".into(), content);
        Self(map)
    }

    /// Sets `chain`.
    pub fn with_chain(mut self, chain: &Chain) -> Self {
        self.0
            .insert("chain".into(), serde_json::to_value(chain).expect("chain"));
        self
    }

    /// The JSON object.
    pub fn as_map(&self) -> &Map<String, Value> {
        &self.0
    }

    /// The JSON object, mutable. Changing a signed event breaks its signatures.
    pub fn as_map_mut(&mut self) -> &mut Map<String, Value> {
        &mut self.0
    }

    /// The event as a JSON value.
    pub fn to_value(&self) -> Value {
        Value::Object(self.0.clone())
    }

    /// The event as a JSON value, by value.
    pub fn into_value(self) -> Value {
        Value::Object(self.0)
    }

    fn str_field(&self, name: &'static str) -> Result<&str, EventError> {
        self.0
            .get(name)
            .and_then(Value::as_str)
            .ok_or(EventError::Field(name))
    }

    /// `type`.
    pub fn event_type(&self) -> &str {
        self.0
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default()
    }

    /// `conversation`.
    pub fn conversation(&self) -> Result<ConversationId, EventError> {
        ConversationId::parse(self.str_field("conversation")?)
            .map_err(|_| EventError::Field("conversation"))
    }

    /// `sender`.
    pub fn sender(&self) -> Result<PrincipalId, EventError> {
        PrincipalId::parse(self.str_field("sender")?).map_err(|_| EventError::Field("sender"))
    }

    /// `onBehalfOf`, if present.
    pub fn on_behalf_of(&self) -> Result<Option<PrincipalId>, EventError> {
        match self.0.get("onBehalfOf") {
            None => Ok(None),
            Some(v) => v
                .as_str()
                .and_then(|s| PrincipalId::parse(s).ok())
                .map(Some)
                .ok_or(EventError::Field("onBehalfOf")),
        }
    }

    /// `originTs`.
    pub fn origin_ts(&self) -> Result<u64, EventError> {
        self.0
            .get("originTs")
            .and_then(Value::as_u64)
            .ok_or(EventError::Field("originTs"))
    }

    /// `depth`, if sequenced.
    pub fn depth(&self) -> Option<u64> {
        self.0.get("depth").and_then(Value::as_u64)
    }

    /// `content`, or an empty object.
    pub fn content(&self) -> &Map<String, Value> {
        static EMPTY: std::sync::OnceLock<Map<String, Value>> = std::sync::OnceLock::new();
        self.0
            .get("content")
            .and_then(Value::as_object)
            .unwrap_or_else(|| EMPTY.get_or_init(Map::new))
    }

    /// A string field of `content`.
    pub fn content_str(&self, name: &str) -> Option<&str> {
        self.content().get(name).and_then(Value::as_str)
    }

    /// `chain`, if present and well formed.
    pub fn chain(&self) -> Result<Option<Chain>, EventError> {
        match self.0.get("chain") {
            None => Ok(None),
            Some(v) => serde_json::from_value(v.clone())
                .map(Some)
                .map_err(|_| EventError::Field("chain")),
        }
    }

    /// `eventId`, if sequenced.
    pub fn event_id(&self) -> Option<EventId> {
        self.0
            .get("eventId")
            .and_then(Value::as_str)
            .and_then(|s| EventId::parse(s).ok())
    }

    /// JCS of the event without `signatures`, `unsigned`, `eventId`, `hashes` and `depth`.
    pub fn content_hash_input(&self) -> String {
        let mut map = self.0.clone();
        for key in ["signatures", "unsigned", "eventId", "hashes", "depth"] {
            map.remove(key);
        }
        jcs::canonicalize(&Value::Object(map))
    }

    /// base64url SHA-256 of [`Self::content_hash_input`].
    pub fn compute_content_hash(&self) -> String {
        b64::sha256_url(self.content_hash_input())
    }

    /// Sets `hashes.sha256`.
    pub fn set_content_hash(&mut self) {
        let hash = self.compute_content_hash();
        self.0.insert("hashes".into(), json!({ "sha256": hash }));
    }

    /// True if `hashes.sha256` matches the content. A redacted event cannot be checked.
    pub fn content_hash_matches(&self) -> bool {
        self.0
            .get("hashes")
            .and_then(|h| h.get("sha256"))
            .and_then(Value::as_str)
            == Some(self.compute_content_hash().as_str())
    }

    /// The redacted form: envelope fields and the kept content fields only.
    pub fn redacted(&self) -> Self {
        let mut out = Map::new();
        for key in ENVELOPE_KEEP {
            if let Some(v) = self.0.get(key) {
                out.insert(key.to_owned(), v.clone());
            }
        }
        let mut content = Map::new();
        let source = self.content();
        for key in redaction_keep(self.event_type()) {
            if let Some(v) = source.get(*key) {
                content.insert((*key).to_owned(), v.clone());
            }
        }
        out.insert("content".into(), Value::Object(content));
        Self(out)
    }

    /// JCS of the redacted event without `signatures` and `eventId`, and
    /// without `depth` for the origin role.
    pub fn signing_input(&self, role: Role) -> String {
        let mut map = self.redacted().0;
        map.remove("signatures");
        map.remove("eventId");
        if role == Role::Origin {
            map.remove("depth");
        }
        jcs::canonicalize(&Value::Object(map))
    }

    /// `$` and base64url SHA-256 of the host signing input.
    pub fn compute_event_id(&self) -> EventId {
        EventId::parse(format!(
            "${}",
            b64::sha256_url(self.signing_input(Role::Host))
        ))
        .expect("43 base64url characters")
    }

    /// Adds one signature.
    pub fn sign(&mut self, role: Role, key: &SigningKey) {
        let input = self.signing_input(role);
        let sig = b64::url_encode(key.sign(input.as_bytes()));
        let entry = json!({ "server": key.server(), "keyId": key.key_id(), "sig": sig });
        let signatures = self
            .0
            .entry("signatures")
            .or_insert_with(|| Value::Object(Map::new()));
        if !signatures.is_object() {
            *signatures = Value::Object(Map::new());
        }
        signatures
            .as_object_mut()
            .expect("object")
            .insert(role.key().into(), entry);
    }

    /// Origin side: sets the content hash and signs as origin.
    pub fn seal_origin(&mut self, key: &SigningKey) {
        self.0.remove("depth");
        self.0.remove("eventId");
        self.0.remove("signatures");
        self.set_content_hash();
        self.sign(Role::Origin, key);
    }

    /// Host side: sets `depth`, signs as host and sets `eventId`.
    pub fn sequence(&mut self, depth: u64, key: &SigningKey) -> EventId {
        self.0.insert("depth".into(), json!(depth));
        self.0.remove("eventId");
        self.sign(Role::Host, key);
        let id = self.compute_event_id();
        self.0.insert("eventId".into(), json!(id));
        id
    }

    /// Server and key ID that made a signature.
    pub fn signer(&self, role: Role) -> Option<(ServerName, KeyId)> {
        let sig = self.0.get("signatures")?.get(role.key())?;
        let server = ServerName::parse(sig.get("server")?.as_str()?).ok()?;
        let key_id = KeyId::parse(sig.get("keyId")?.as_str()?).ok()?;
        Some((server, key_id))
    }

    /// Verifies one signature against the key document of `expected_server`.
    ///
    /// The key must be valid at `originTs` (spec/05 Section 2). The signer
    /// must be `expected_server`: the sender's server for the origin
    /// signature, the conversation host for the host signature.
    pub fn verify_signature(
        &self,
        role: Role,
        expected_server: &ServerName,
        keys: &ServerKeys,
    ) -> Result<(), EventError> {
        let label = role.key();
        let (server, key_id) = self.signer(role).ok_or(EventError::Signature(label))?;
        if &server != expected_server || &keys.server_name != expected_server {
            return Err(EventError::Signature(label));
        }
        let key = keys
            .key_for(&key_id, self.origin_ts()?)
            .map_err(|e| EventError::Key(e.to_string()))?;
        let sig = self.0["signatures"][label]["sig"]
            .as_str()
            .and_then(|s| b64::url_decode(s).ok())
            .ok_or(EventError::Signature(label))?;
        if verify_raw(&key, self.signing_input(role).as_bytes(), &sig) {
            Ok(())
        } else {
            Err(EventError::Signature(label))
        }
    }

    /// Checks a sequenced event: event ID, host signature by the conversation
    /// host and origin signature by the sender's server. The content hash is
    /// checked too unless the event is redacted.
    pub fn verify_sequenced(
        &self,
        origin_keys: &ServerKeys,
        host_keys: &ServerKeys,
        redacted: bool,
    ) -> Result<(), EventError> {
        let sender_server = self.sender()?.server_name();
        let host_server = self.conversation()?.server_name();
        if self.depth().is_none() {
            return Err(EventError::Field("depth"));
        }
        if !redacted && !self.content_hash_matches() {
            return Err(EventError::Hash);
        }
        self.verify_signature(Role::Origin, &sender_server, origin_keys)?;
        self.verify_signature(Role::Host, &host_server, host_keys)?;
        if self.event_id() != Some(self.compute_event_id()) {
            return Err(EventError::EventId);
        }
        Ok(())
    }
}
