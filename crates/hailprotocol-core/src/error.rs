//! Error codes and the error body (spec/14).

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// An error code: one of the thirteen core codes, a proposal code or an
/// extension code.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// 400: the body is not valid JSON or does not match the schema.
    BadRequest,
    /// 400: an event fails validation.
    BadEvent,
    /// 400: unsupported API, spec or conversation version.
    UnknownVersion,
    /// 401: missing or invalid request signature.
    Unauthorized,
    /// 403: server ACL, not a member, not allowed to send this event type.
    Forbidden,
    /// 403: the target accepts contact only after a knock.
    KnockRequired,
    /// 403: no live grant covers the skill or resource.
    GrantRequired,
    /// 403: more than 4 hops, or a principal appears twice in the chain.
    ChainTooDeep,
    /// 404: missing, or hidden from this caller.
    NotFound,
    /// 410: the handle was renamed within 90 days.
    HandleMoved,
    /// 413: transaction over 50 events, 50 signals or 1 MiB.
    TooLarge,
    /// 429: the task or grant budget is used up.
    BudgetExceeded,
    /// 429: too many requests or knocks.
    RateLimited,
    /// `HAIL_HIP<N>_<NAME>` or a reverse domain extension code such as `AX_ARA_QUOTA`.
    Other(String),
}

const CORE: [(ErrorCode, &str, u16); 13] = [
    (ErrorCode::BadRequest, "HAIL_BAD_REQUEST", 400),
    (ErrorCode::BadEvent, "HAIL_BAD_EVENT", 400),
    (ErrorCode::UnknownVersion, "HAIL_UNKNOWN_VERSION", 400),
    (ErrorCode::Unauthorized, "HAIL_UNAUTHORIZED", 401),
    (ErrorCode::Forbidden, "HAIL_FORBIDDEN", 403),
    (ErrorCode::KnockRequired, "HAIL_KNOCK_REQUIRED", 403),
    (ErrorCode::GrantRequired, "HAIL_GRANT_REQUIRED", 403),
    (ErrorCode::ChainTooDeep, "HAIL_CHAIN_TOO_DEEP", 403),
    (ErrorCode::NotFound, "HAIL_NOT_FOUND", 404),
    (ErrorCode::HandleMoved, "HAIL_HANDLE_MOVED", 410),
    (ErrorCode::TooLarge, "HAIL_TOO_LARGE", 413),
    (ErrorCode::BudgetExceeded, "HAIL_BUDGET_EXCEEDED", 429),
    (ErrorCode::RateLimited, "HAIL_RATE_LIMITED", 429),
];

/// Why a string is not an error code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a Hail error code: {0}")]
pub struct BadCode(pub String);

fn is_upper_word(word: &str) -> bool {
    !word.is_empty()
        && word
            .bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

impl ErrorCode {
    /// Parses a code, rejecting invented `HAIL_` codes and lower case.
    pub fn parse(text: &str) -> Result<Self, BadCode> {
        if let Some((code, _, _)) = CORE.iter().find(|(_, name, _)| *name == text) {
            return Ok(code.clone());
        }
        if let Some(rest) = text.strip_prefix("HAIL_HIP") {
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            let tail = &rest[digits..];
            if digits > 0
                && let Some(name) = tail.strip_prefix('_')
                && !name.is_empty()
                && name
                    .bytes()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
            {
                return Ok(Self::Other(text.to_owned()));
            }
            return Err(BadCode(text.to_owned()));
        }
        if text.starts_with("HAIL_") {
            return Err(BadCode(text.to_owned()));
        }
        let mut words = text.split('_');
        let first = words.next().unwrap_or_default();
        let first_ok =
            first.as_bytes().first().is_some_and(u8::is_ascii_uppercase) && is_upper_word(first);
        let rest: Vec<&str> = words.collect();
        if first_ok && !rest.is_empty() && rest.iter().all(|w| is_upper_word(w)) {
            Ok(Self::Other(text.to_owned()))
        } else {
            Err(BadCode(text.to_owned()))
        }
    }

    /// The wire string.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Other(text) => text,
            known => CORE
                .iter()
                .find(|(code, _, _)| code == known)
                .map(|(_, name, _)| *name)
                .expect("core code is in the table"),
        }
    }

    /// HTTP status for a core code; `None` for proposal and extension codes.
    pub fn http_status(&self) -> Option<u16> {
        CORE.iter()
            .find(|(code, _, _)| code == self)
            .map(|(_, _, status)| *status)
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for ErrorCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ErrorCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// The body of every error answer, and of `results[].error` in a transaction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorBody {
    /// Stable machine readable code.
    pub code: ErrorCode,
    /// Text for logs, at most 1024 characters. Never names hidden principals.
    pub message: String,
    /// When to retry, for 429 and some 5xx answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
    /// Fields this crate does not know, kept as they came.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

impl ErrorBody {
    /// An error with a code and a message.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retry_after_ms: None,
            extra: serde_json::Map::new(),
        }
    }

    /// Adds `retryAfterMs`.
    pub fn retry_after(mut self, ms: u64) -> Self {
        self.retry_after_ms = Some(ms);
        self
    }

    /// HTTP status to answer with: the core status, or 400 for codes this crate does not know.
    pub fn http_status(&self) -> u16 {
        self.code.http_status().unwrap_or(400)
    }
}

impl fmt::Display for ErrorBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ErrorBody {}
