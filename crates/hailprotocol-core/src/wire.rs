//! JSON objects of the federation API (spec/04, spec/08, spec/09).
//!
//! Objects whose schema allows extra members keep unknown fields in `extra`,
//! so a value read and written again is unchanged. Objects whose schema has
//! `additionalProperties: false` reject unknown fields.
//!
//! Deserializing checks types and identifier forms. The remaining rules of
//! the JSON Schemas (lengths, counts, conditional members) are checked by
//! [`crate::schema::check`].

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::ErrorBody;
use crate::event::Event;
use crate::id::{ConversationId, EventId, GrantId, Handle, Opaque, PrincipalId, Scope, ServerName};

/// `GET /.well-known/hail/server`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WellKnown {
    /// Host and optional port of the federation API.
    #[serde(rename = "hail.server")]
    pub server: ServerName,
    /// Unknown fields.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Software name and version in `GET server`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Software {
    /// Product name.
    pub name: String,
    /// Product version.
    pub version: String,
    /// Unknown fields.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// `GET server`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerInfo {
    /// Server name.
    pub server_name: ServerName,
    /// Software.
    pub software: Software,
    /// Specification versions such as `1.0`.
    pub spec_versions: Vec<String>,
    /// Conversation rule sets such as `1`.
    pub conversation_versions: Vec<String>,
    /// Extension URIs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<Vec<String>>,
    /// Server names grouped with this one for the contact policy `organization`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization: Option<Vec<ServerName>>,
    /// Unknown fields.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Kind of principal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrincipalKind {
    /// A person.
    Person,
    /// An agent with an owner.
    Agent,
    /// A service.
    Service,
}

/// Contact policy (spec/08 Section 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContactPolicy {
    /// Only the owner. Default for agents; invisible to other servers.
    Owner,
    /// The same server name and listed servers.
    Organization,
    /// Principals the owner marked as contacts.
    Contacts,
    /// Anyone may knock; work needs a grant.
    Knock,
    /// Anyone may send messages; tasks need a grant unless the skill is public.
    Open,
}

/// `GET resolve/{handle}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Resolve {
    /// The handle asked for.
    pub handle: Handle,
    /// When the principal got `handle`, by its homeserver clock.
    pub handle_changed_ts: u64,
    /// Permanent ID.
    pub principal_id: PrincipalId,
    /// Kind.
    pub kind: PrincipalKind,
    /// HTTPS URL of the Agent Card.
    pub card_url: String,
    /// Unknown fields.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// `POST principals/{principalId}/handle` body (spec/09 Section 6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HandleUpdate {
    /// The renamed principal.
    pub principal_id: PrincipalId,
    /// Its new handle.
    pub handle: Handle,
    /// The handle it had before, for display.
    pub previous_handle: Handle,
    /// When it was renamed, Unix milliseconds. Larger wins.
    pub changed_ts: u64,
}

/// `POST knock` body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Knock {
    /// Principal knocking, on the origin server.
    pub from: PrincipalId,
    /// Target principal.
    pub to: PrincipalId,
    /// Owner of `from` when `from` is an agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_behalf_of: Option<PrincipalId>,
    /// Why, shown to the owner as untrusted text. 1 to 1000 characters.
    pub reason: String,
    /// Scopes asked for, 1 to 20, no repeats.
    pub requested_scopes: Vec<Scope>,
    /// When the knock expires, at most 7 days ahead.
    pub expires_ts: u64,
}

/// Status of a knock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KnockState {
    /// Waiting for the owner.
    Pending,
    /// A grant exists.
    Accepted,
    /// Declined (or blocked; the two look the same).
    Declined,
    /// Past `expiresTs`.
    Expired,
}

/// Owner answer to a knock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum KnockAnswer {
    /// Grant with the requested scopes.
    Accept,
    /// Grant with fewer scopes or tighter constraints.
    AcceptModified,
    /// Grant that expires after one task.
    AcceptOnce,
    /// Nothing.
    Decline,
}

/// `GET knock/{knockId}` and the answer to `POST knock`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KnockStatus {
    /// Knock ID.
    pub knock_id: Opaque,
    /// State.
    pub status: KnockState,
    /// Answer, once there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<KnockAnswer>,
    /// Grant ID, when accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<GrantId>,
    /// Scopes granted, when accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub granted_scopes: Option<Vec<Scope>>,
    /// Conversation the target invited the sender into.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation: Option<ConversationId>,
}

/// When a granted scope may run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Approval {
    /// Runs without asking.
    Auto,
    /// Waits in `TASK_STATE_AUTH_REQUIRED` until the owner approves.
    Ask,
    /// Runs and tells the owner.
    Notify,
}

/// One scope of a grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantScope {
    /// Scope.
    pub scope: Scope,
    /// Approval mode.
    pub approval: Approval,
}

/// Money as a decimal string (spec/05 keeps amounts out of doubles).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Money {
    /// Up to 15 digits and up to 6 decimals.
    pub amount: String,
    /// ISO 4217 code.
    pub currency: String,
}

/// Period a grant cost cap applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CostPeriod {
    /// Per task.
    Task,
    /// Per day.
    Day,
    /// Per month.
    Month,
}

/// `constraints.maxCost` of a grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantCost {
    /// Amount.
    pub amount: String,
    /// Currency.
    pub currency: String,
    /// Period.
    pub per: CostPeriod,
}

/// `constraints.activeHours` of a grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveHours {
    /// IANA time zone.
    pub tz: String,
    /// Start, `HH:MM`.
    pub from: String,
    /// End, `HH:MM`.
    pub to: String,
}

/// Optional limits of a grant.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Constraints {
    /// Grant ends at this time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_ts: Option<u64>,
    /// Tasks per day.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tasks_per_day: Option<u64>,
    /// Automatic turns per conversation, 1 to 30.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_turns_per_conversation: Option<u64>,
    /// Cost cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cost: Option<GrantCost>,
    /// Hours when the grant works.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_hours: Option<ActiveHours>,
}

/// A grant, stored on the issuer's server only (spec/08 Section 5).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Grant {
    /// Grant ID.
    pub grant_id: GrantId,
    /// Owner who granted.
    pub issuer: PrincipalId,
    /// Principal let in.
    pub grantee: PrincipalId,
    /// The issuer's agent the grant opens.
    pub agent: PrincipalId,
    /// Scopes.
    pub scopes: Vec<GrantScope>,
    /// Limits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constraints: Option<Constraints>,
    /// When it was made.
    pub created_ts: u64,
    /// When the owner took it back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_ts: Option<u64>,
    /// Unknown fields.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// `PUT send/{txnId}` body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Transaction {
    /// Sending server.
    pub origin: ServerName,
    /// When it was sent.
    pub origin_ts: u64,
    /// Persistent events, at most 50.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events: Option<Vec<Event>>,
    /// Ephemeral signals, at most 50.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral: Option<Vec<Value>>,
    /// Unknown fields.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// One entry of a transaction result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum SendResult {
    /// The event was sequenced (or, for a blocked sender, looks like it was).
    Ok {
        /// Event ID.
        #[serde(rename = "eventId")]
        event_id: EventId,
    },
    /// The event was refused.
    Err {
        /// Why.
        error: ErrorBody,
    },
}

/// Answer to `PUT send/{txnId}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TransactionResult {
    /// One result per event, in request order.
    pub results: Vec<SendResult>,
    /// Unknown fields.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// `GET conversations/{id}/events`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConversationEvents {
    /// Conversation.
    pub conversation: ConversationId,
    /// Events by depth.
    pub events: Vec<Event>,
    /// Depth to ask for next, or `null` at the end.
    pub next: Option<u64>,
    /// Unknown fields.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// `GET conversations/{id}/state`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConversationState {
    /// Conversation.
    pub conversation: ConversationId,
    /// Current depth.
    pub depth: u64,
    /// Latest create, config, tombstone and member events.
    pub state: Vec<Event>,
    /// Unknown fields.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
