//! Client errors.

use hailprotocol_core::ErrorBody;
use hailprotocol_core::card::CardError;
use hailprotocol_core::keys::KeyProblem;

/// What went wrong talking to another server.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum ClientError {
    /// The other server answered with a Hail error.
    #[error("{status} {body}")]
    Remote {
        /// HTTP status.
        status: u16,
        /// Error body.
        body: ErrorBody,
    },
    /// Discovery failed.
    #[error("discovery: {0}")]
    Discovery(String),
    /// The target resolves to a loopback, private or other non public address.
    #[error("refused non public address: {0}")]
    NonPublicAddress(String),
    /// Connection or transport failure.
    #[error("transport: {0}")]
    Transport(String),
    /// The answer does not have the expected form.
    #[error("bad answer: {0}")]
    BadAnswer(String),
    /// The key document cannot be used.
    #[error("keys: {0}")]
    Keys(#[from] KeyProblem),
    /// The Agent Card does not verify.
    #[error("card: {0}")]
    Card(#[from] CardError),
}

impl ClientError {
    /// The Hail error code if the other server sent one.
    pub fn code(&self) -> Option<&hailprotocol_core::ErrorCode> {
        match self {
            Self::Remote { body, .. } => Some(&body.code),
            _ => None,
        }
    }

    /// True for answers worth retrying later: transport failures, 5xx and 429 (spec/09 Section 4).
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Transport(_) => true,
            Self::Remote { status, .. } => *status == 429 || *status >= 500,
            _ => false,
        }
    }
}
