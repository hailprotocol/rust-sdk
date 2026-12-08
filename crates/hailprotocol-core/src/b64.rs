//! Base64 and SHA-256 helpers.
//!
//! Hail uses base64url without padding for keys, signatures and hashes inside
//! JSON, and standard base64 with padding where RFC 9421 and RFC 9530 ask for
//! it (HTTP headers).

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};

pub use base64::DecodeError;

/// Base64url without padding.
pub fn url_encode(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Strict base64url decoding: no padding, no stray trailing bits.
pub fn url_decode(text: &str) -> Result<Vec<u8>, DecodeError> {
    URL_SAFE_NO_PAD.decode(text)
}

/// Standard base64 with padding.
pub fn std_encode(bytes: impl AsRef<[u8]>) -> String {
    STANDARD.encode(bytes)
}

/// Standard base64 decoding with padding.
pub fn std_decode(text: &str) -> Result<Vec<u8>, DecodeError> {
    STANDARD.decode(text)
}

/// SHA-256 digest.
pub fn sha256(data: impl AsRef<[u8]>) -> [u8; 32] {
    Sha256::digest(data.as_ref()).into()
}

/// SHA-256 digest in base64url without padding, as used in `hashes.sha256`.
pub fn sha256_url(data: impl AsRef<[u8]>) -> String {
    url_encode(sha256(data))
}
