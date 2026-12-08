//! Core building blocks of Hail Core 1.0.
//!
//! This crate holds everything that does not need a network: identifier
//! parsing (spec/02), RFC 8785 canonical JSON (spec/05), event hashes,
//! signatures and IDs (spec/06), server key documents and Agent Card
//! signatures (spec/05, spec/10), error codes (spec/14) and the JSON objects
//! of the federation API with checks that give the same verdict as the JSON
//! Schemas in the specification repository.

pub mod b64;
pub mod card;
pub mod chain;
pub mod content;
pub mod error;
pub mod event;
pub mod id;
pub mod jcs;
pub mod keys;
pub mod schema;
pub mod validate;
pub mod wire;

pub use card::{AgentCard, CardError, CardExtension, HailParams};
pub use chain::{Chain, ChainError};
pub use error::{ErrorBody, ErrorCode};
pub use event::{Event, EventError, Role};
pub use id::{
    ConversationAlias, ConversationId, EventId, GrantId, Handle, HailUri, IdError, KeyId, KeyRef,
    Opaque, PrincipalId, Scope, ServerName, SkillId, TaskId,
};
pub use keys::{KeyProblem, ServerKeys, SigningKey};
pub use validate::Invalid;

/// Version of this specification that the crate implements.
pub const SPEC_VERSION: &str = "1.0";
/// Conversation rule set implemented here (`version` in `hail.conversation.create`).
pub const CONVERSATION_VERSION: &str = "1";
/// Hail extension URI for Agent Cards and Part metadata.
pub const EXTENSION_URI: &str = "https://hailprotocol.org/ext/v1";
/// Path prefix of the federation API.
pub const FEDERATION_PREFIX: &str = "/_hail/federation/v1";
/// Path of the well-known delegation file.
pub const WELL_KNOWN_PATH: &str = "/.well-known/hail/server";
