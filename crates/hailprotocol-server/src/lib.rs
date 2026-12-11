//! A Hail homeserver on axum.
//!
//! [`Homeserver`] holds the identity, runs access control in the order of
//! spec/08 Section 1, hosts conversations (depth, second signature, event
//! ID, fan out), stores knocks and grants and enforces budgets. [`router()`]
//! exposes it under `/_hail/federation/v1`. [`Store`] abstracts storage;
//! [`MemoryStore`] keeps everything in memory. [`MemoryNet`] runs whole
//! federations in one process for tests.
//!
//! Not covered yet: retry queues for failed deliveries, media storage,
//! redaction handling, group conversations with more than two servers and
//! the full A2A surface.

pub mod agent;
pub mod homeserver;
pub mod memory_net;
pub mod router;
pub mod store;

pub use agent::{Agent, TaskInput, TaskOutput};
pub use homeserver::{
    APPROVAL_WAIT_MS, Config, Error, HANDLE_CLOCK_SKEW_MS, HandleOutbox, Homeserver,
    MOVED_HANDLE_MS, MergeHook, MergeResult, OwnerAnswer, OwnerAnswerKind,
};
pub use memory_net::MemoryNet;
pub use router::{router, well_known_router};
pub use store::{
    BlockTarget, Conversation, HandleRename, MemoryStore, MergeRecord, MergeState, MovedHandle,
    PeerHandle, Principal, SkillDef, Store,
};
