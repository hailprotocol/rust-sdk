//! Hail Core 1.0 in Rust.
//!
//! This crate re-exports the parts:
//!
//! | Module | Crate | What |
//! |---|---|---|
//! | [`core`] | `hailprotocol-core` | Identifiers, canonical JSON, events, keys, cards, errors, wire types |
//! | [`signature`] | `hailprotocol-signature` | RFC 9421 request signatures |
//! | [`client`] | `hailprotocol-client` | Discovery and signed federation requests |
//! | [`server`] | `hailprotocol-server` | axum homeserver with access control and conversation hosting |

pub use hailprotocol_core as core;
pub use hailprotocol_signature as signature;

#[cfg(feature = "client")]
pub use hailprotocol_client as client;
#[cfg(feature = "server")]
pub use hailprotocol_server as server;

pub use hailprotocol_core::{
    ConversationId, ErrorBody, ErrorCode, Event, EventId, GrantId, Handle, PrincipalId, Scope,
    ServerName, SigningKey, TaskId,
};
