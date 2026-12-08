//! Talking to other Hail homeservers.
//!
//! [`Discovery`] finds the federation API of a server name with well-known,
//! SRV and the default port, caches the answer as spec/04 says and refuses
//! non public addresses. [`Client`] signs every request with the homeserver
//! key, fetches and caches key documents, and wraps each federation endpoint:
//! resolve, card, knock, send, events and state.

pub mod client;
pub mod discovery;
pub mod error;
pub mod net;

pub use client::{Client, encode_path};
pub use discovery::{Discovery, Found, Target};
pub use error::ClientError;
pub use net::{
    Clock, Dns, Http, HttpRequest, HttpResponse, ManualClock, SrvAnswer, SrvRecord, SystemClock,
};
