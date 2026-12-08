//! Identifiers (spec/02) and the other validated strings of the wire format.
//!
//! Every type here is a string that was checked against the ABNF when it was
//! built, so holding one means the value is well formed. Comparison is exact
//! octet comparison; nothing is case folded.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A string that is not a valid identifier of the expected kind.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid {kind}: {reason}")]
pub struct IdError {
    /// Kind of identifier that was expected.
    pub kind: &'static str,
    /// What was wrong.
    pub reason: &'static str,
}

/// Longest complete identifier in octets (spec/02 rule 1).
pub const MAX_ID_LEN: usize = 255;

type Check = fn(&str) -> Result<(), &'static str>;

macro_rules! string_id {
    ($(#[$meta:meta])* $name:ident, $kind:literal, $check:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(String);

        impl $name {
            /// Parses and checks the string.
            pub fn parse(text: impl Into<String>) -> Result<Self, IdError> {
                let text = text.into();
                let check: Check = $check;
                check(&text).map_err(|reason| IdError { kind: $kind, reason })?;
                Ok(Self(text))
            }

            /// The checked string.
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// The checked string, owned.
            pub fn into_string(self) -> String {
                self.0
            }

            /// True if the string would parse.
            pub fn is_valid(text: &str) -> bool {
                let check: Check = $check;
                check(text).is_ok()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = IdError;
            fn from_str(text: &str) -> Result<Self, IdError> {
                Self::parse(text)
            }
        }

        impl TryFrom<String> for $name {
            type Error = IdError;
            fn try_from(text: String) -> Result<Self, IdError> {
                Self::parse(text)
            }
        }

        impl TryFrom<&str> for $name {
            type Error = IdError;
            fn try_from(text: &str) -> Result<Self, IdError> {
                Self::parse(text)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl PartialEq<str> for $name {
            fn eq(&self, other: &str) -> bool {
                self.0 == other
            }
        }

        impl PartialEq<&str> for $name {
            fn eq(&self, other: &&str) -> bool {
                self.0 == *other
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = String::deserialize(deserializer)?;
                Self::parse(text).map_err(serde::de::Error::custom)
            }
        }
    };
}

fn is_lc_alpha(c: u8) -> bool {
    c.is_ascii_lowercase()
}

fn is_let_dig(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit()
}

fn check_label(label: &[u8], top: bool) -> bool {
    if label.is_empty() || label.len() > 63 {
        return false;
    }
    let first = label[0];
    let last = label[label.len() - 1];
    let first_ok = if top {
        is_lc_alpha(first)
    } else {
        is_let_dig(first)
    };
    first_ok && is_let_dig(last) && label.iter().all(|&c| is_let_dig(c) || c == b'-')
}

fn check_server_name(text: &str) -> Result<(), &'static str> {
    if text.len() > MAX_ID_LEN {
        return Err("longer than 255 octets");
    }
    let (host, port) = match text.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (text, None),
    };
    if let Some(port) = port {
        if port.is_empty() || port.len() > 5 || !port.bytes().all(|c| c.is_ascii_digit()) {
            return Err("port must be 1 to 5 digits");
        }
        let value: u32 = port.parse().map_err(|_| "bad port")?;
        if value == 0 || value > 65535 {
            return Err("port must be 1 to 65535");
        }
    }
    let labels: Vec<&str> = host.split('.').collect();
    let (top, rest) = labels.split_last().ok_or("empty server name")?;
    for label in rest {
        if !check_label(label.as_bytes(), false) {
            return Err("bad label");
        }
    }
    if !check_label(top.as_bytes(), true) {
        return Err("last label must start with a-z");
    }
    Ok(())
}

fn check_localpart(text: &str) -> Result<(), &'static str> {
    let ok = (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|c| is_let_dig(c) || matches!(c, b'.' | b'_' | b'-'));
    if ok {
        Ok(())
    } else {
        Err("localpart must be 1 to 64 of a-z 0-9 . _ -")
    }
}

fn is_crockford(c: u8) -> bool {
    c.is_ascii_digit() || (c.is_ascii_uppercase() && !matches!(c, b'I' | b'L' | b'O' | b'U'))
}

fn check_opaque(text: &str) -> Result<(), &'static str> {
    let ulid = text
        .strip_prefix('~')
        .ok_or("opaque value must start with ~")?;
    let b = ulid.as_bytes();
    if b.len() != 26 {
        return Err("ULID must have 26 characters");
    }
    if !(b'0'..=b'7').contains(&b[0]) {
        return Err("ULID must start with 0 to 7");
    }
    if !b[1..].iter().all(|&c| is_crockford(c)) {
        return Err("ULID must be upper case Crockford base32");
    }
    Ok(())
}

fn split_sigil(text: &str, sigil: char) -> Result<(&str, &str), &'static str> {
    if text.len() > MAX_ID_LEN {
        return Err("longer than 255 octets");
    }
    let rest = text.strip_prefix(sigil).ok_or("wrong sigil")?;
    let (body, server) = rest.split_once(':').ok_or("missing server name")?;
    check_server_name(server)?;
    Ok((body, server))
}

fn check_handle(text: &str) -> Result<(), &'static str> {
    let (localpart, _) = split_sigil(text, '@')?;
    check_localpart(localpart)
}

fn check_principal(text: &str) -> Result<(), &'static str> {
    let (opaque, _) = split_sigil(text, '@')?;
    check_opaque(opaque)
}

fn check_conversation(text: &str) -> Result<(), &'static str> {
    let (opaque, _) = split_sigil(text, '!')?;
    check_opaque(opaque)
}

fn check_alias(text: &str) -> Result<(), &'static str> {
    let (localpart, _) = split_sigil(text, '#')?;
    check_localpart(localpart)
}

fn check_task(text: &str) -> Result<(), &'static str> {
    let (opaque, _) = split_sigil(text, '^')?;
    check_opaque(opaque)
}

fn check_grant(text: &str) -> Result<(), &'static str> {
    let (opaque, _) = split_sigil(text, '%')?;
    check_opaque(opaque)
}

fn is_b64url(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'-' || c == b'_'
}

fn check_event_id(text: &str) -> Result<(), &'static str> {
    let body = text.strip_prefix('$').ok_or("event ID must start with $")?;
    if body.len() == 43 && body.bytes().all(is_b64url) {
        Ok(())
    } else {
        Err("event ID must be $ and 43 base64url characters")
    }
}

fn check_key_id(text: &str) -> Result<(), &'static str> {
    let name = text
        .strip_prefix("ed25519:")
        .ok_or("key ID must start with ed25519:")?;
    if (1..=32).contains(&name.len())
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
    {
        Ok(())
    } else {
        Err("key ID name must be 1 to 32 of A-Z a-z 0-9 _")
    }
}

fn check_skill_id(text: &str) -> Result<(), &'static str> {
    if (1..=128).contains(&text.len())
        && text
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
    {
        Ok(())
    } else {
        Err("skill ID must be 1 to 128 of A-Z a-z 0-9 . _ -")
    }
}

/// Reverse domain name: two or more dot separated segments of `[a-z][a-z0-9_]*`.
pub(crate) fn is_reverse_domain(text: &str) -> bool {
    let mut count = 0;
    for segment in text.split('.') {
        let b = segment.as_bytes();
        if b.is_empty()
            || !b[0].is_ascii_lowercase()
            || !b
                .iter()
                .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        {
            return false;
        }
        count += 1;
    }
    count >= 2
}

/// Actions a resource scope can name (spec/08 Section 4).
pub const SCOPE_ACTIONS: [&str; 5] = ["read", "propose", "write", "delete", "send"];

fn check_scope(text: &str) -> Result<(), &'static str> {
    if text.chars().count() > 256 {
        return Err("scope longer than 256 characters");
    }
    if let Some(skill) = text.strip_prefix("skill:") {
        return check_skill_id(skill);
    }
    let (resource, action) = text.rsplit_once(':').ok_or("scope needs an action")?;
    if !is_reverse_domain(resource) {
        return Err("resource must be a reverse domain name");
    }
    if !SCOPE_ACTIONS.contains(&action) {
        return Err("unknown scope action");
    }
    Ok(())
}

string_id!(
    /// Server name: lower case DNS name in A-labels with an optional port.
    ServerName,
    "server name",
    check_server_name
);
string_id!(
    /// Handle such as `@krisamin.assistant:ara.ax`. Handles can be renamed; store principal IDs.
    Handle,
    "handle",
    check_handle
);
string_id!(
    /// Permanent principal ID such as `@~01KC5Z9A1B2C3D4E5F6G7H8J9K:ara.ax`.
    PrincipalId,
    "principal ID",
    check_principal
);
string_id!(
    /// Conversation ID such as `!~01KC61A0B1C2D3E4F5G6H7J8K9:example.com`.
    ConversationId,
    "conversation ID",
    check_conversation
);
string_id!(
    /// Conversation alias such as `#team.design:ara.ax`.
    ConversationAlias,
    "conversation alias",
    check_alias
);
string_id!(
    /// Event ID: `$` and the base64url SHA-256 of the host signing input.
    EventId,
    "event ID",
    check_event_id
);
string_id!(
    /// Task ID such as `^~01KC61M0N1P2Q3R4S5T6V7W8X9:ara.ax`.
    TaskId,
    "task ID",
    check_task
);
string_id!(
    /// Grant ID such as `%~01KC60Z0Y1X2W3V4T5S6R7Q8P9:example.com`.
    GrantId,
    "grant ID",
    check_grant
);
string_id!(
    /// Server generated opaque value (`~` and a ULID): knock IDs and media IDs.
    Opaque,
    "opaque ID",
    check_opaque
);
string_id!(
    /// Server key ID such as `ed25519:2026a`.
    KeyId,
    "key ID",
    check_key_id
);
string_id!(
    /// A2A skill ID.
    SkillId,
    "skill ID",
    check_skill_id
);
string_id!(
    /// Grant scope: `skill:<id>` or `<reverse domain resource>:<action>`.
    Scope,
    "scope",
    check_scope
);

fn server_part(text: &str) -> ServerName {
    let (_, server) = text
        .split_once(':')
        .expect("checked identifier has a server name");
    ServerName(server.to_owned())
}

impl ServerName {
    /// Host part, without the port.
    pub fn host(&self) -> &str {
        self.0
            .split_once(':')
            .map_or(self.0.as_str(), |(host, _)| host)
    }

    /// Explicit port, if the name carries one.
    pub fn port(&self) -> Option<u16> {
        self.0
            .split_once(':')
            .and_then(|(_, port)| port.parse().ok())
    }
}

impl Handle {
    /// The localpart, between `@` and `:`.
    pub fn localpart(&self) -> &str {
        &self.0[1..self.0.find(':').expect("checked")]
    }

    /// The server name.
    pub fn server_name(&self) -> ServerName {
        server_part(&self.0)
    }

    /// Builds a handle from a localpart and a server name.
    pub fn new(localpart: &str, server: &ServerName) -> Result<Self, IdError> {
        Self::parse(format!("@{localpart}:{server}"))
    }
}

macro_rules! opaque_id {
    ($name:ident, $sigil:literal) => {
        impl $name {
            /// The server name.
            pub fn server_name(&self) -> ServerName {
                server_part(&self.0)
            }

            /// The opaque part, `~` and the ULID.
            pub fn opaque(&self) -> &str {
                &self.0[1..self.0.find(':').expect("checked")]
            }

            /// Mints a new ID on `server` from the current time and fresh randomness.
            pub fn generate(server: &ServerName, now_ms: u64) -> Self {
                Self(format!("{}{}:{}", $sigil, Opaque::generate(now_ms), server))
            }
        }
    };
}

opaque_id!(PrincipalId, "@");
opaque_id!(ConversationId, "!");
opaque_id!(TaskId, "^");
opaque_id!(GrantId, "%");

impl ConversationAlias {
    /// The server name.
    pub fn server_name(&self) -> ServerName {
        server_part(&self.0)
    }
}

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

impl Opaque {
    /// Mints `~` and a new ULID: 48 bits of milliseconds and 80 random bits.
    pub fn generate(now_ms: u64) -> Self {
        let mut random = [0u8; 10];
        getrandom::fill(&mut random).expect("operating system randomness");
        let mut value: u128 = u128::from(now_ms & 0xFFFF_FFFF_FFFF) << 80;
        for (i, byte) in random.iter().enumerate() {
            value |= u128::from(*byte) << (72 - 8 * i);
        }
        let mut out = [0u8; 26];
        for (i, slot) in out.iter_mut().enumerate() {
            let shift = 5 * (25 - i);
            *slot = CROCKFORD[((value >> shift) & 31) as usize];
        }
        let mut text = String::with_capacity(27);
        text.push('~');
        text.push_str(std::str::from_utf8(&out).expect("ASCII"));
        Self(text)
    }
}

impl Scope {
    /// The scope `skill:<id>`.
    pub fn skill(id: &SkillId) -> Self {
        Self(format!("skill:{id}"))
    }

    /// The skill ID if this is a skill scope.
    pub fn as_skill(&self) -> Option<&str> {
        self.0.strip_prefix("skill:")
    }

    /// The action if this is a resource scope.
    pub fn action(&self) -> Option<&str> {
        if self.as_skill().is_some() {
            return None;
        }
        self.0.rsplit_once(':').map(|(_, action)| action)
    }
}

/// Full key reference `<server name>#<key ID>`, used as RFC 9421 `keyid` and JWS `kid`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KeyRef {
    /// Server that owns the key.
    pub server: ServerName,
    /// Key ID on that server.
    pub key_id: KeyId,
}

impl KeyRef {
    /// Parses `server#ed25519:name`.
    pub fn parse(text: &str) -> Result<Self, IdError> {
        let (server, key_id) = text.split_once('#').ok_or(IdError {
            kind: "key reference",
            reason: "missing #",
        })?;
        Ok(Self {
            server: ServerName::parse(server)?,
            key_id: KeyId::parse(key_id)?,
        })
    }
}

impl fmt::Display for KeyRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}#{}", self.server, self.key_id)
    }
}

/// A `hail:` URI (spec/02 Section 4).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HailUri {
    /// `hail:@localpart:server`
    Handle(Handle),
    /// `hail:@~ULID:server`
    Principal(PrincipalId),
    /// `hail:!~ULID:server`
    Conversation(ConversationId),
    /// `hail:#localpart:server`
    Alias(ConversationAlias),
    /// `hail://server/media/~ULID`
    Media {
        /// Server that stores the file.
        server: ServerName,
        /// Media ID on that server.
        media_id: Opaque,
    },
}

const URI_ERROR: IdError = IdError {
    kind: "hail URI",
    reason: "not a hail: URI of a known form",
};

impl HailUri {
    /// Parses a `hail:` URI.
    pub fn parse(text: &str) -> Result<Self, IdError> {
        if text.len() > 512 {
            return Err(URI_ERROR);
        }
        if let Some(rest) = text.strip_prefix("hail://") {
            let (server, media) = rest.split_once("/media/").ok_or(URI_ERROR)?;
            return Ok(Self::Media {
                server: ServerName::parse(server).map_err(|_| URI_ERROR)?,
                media_id: Opaque::parse(media).map_err(|_| URI_ERROR)?,
            });
        }
        let rest = text.strip_prefix("hail:").ok_or(URI_ERROR)?;
        if rest.starts_with("@~") {
            return PrincipalId::parse(rest)
                .map(Self::Principal)
                .map_err(|_| URI_ERROR);
        }
        match rest.chars().next() {
            Some('@') => Handle::parse(rest).map(Self::Handle),
            Some('!') => ConversationId::parse(rest).map(Self::Conversation),
            Some('#') => ConversationAlias::parse(rest).map(Self::Alias),
            _ => Err(URI_ERROR),
        }
        .map_err(|_| URI_ERROR)
    }

    /// True if the string parses.
    pub fn is_valid(text: &str) -> bool {
        Self::parse(text).is_ok()
    }
}

impl fmt::Display for HailUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Handle(h) => write!(f, "hail:{h}"),
            Self::Principal(p) => write!(f, "hail:{p}"),
            Self::Conversation(c) => write!(f, "hail:{c}"),
            Self::Alias(a) => write!(f, "hail:{a}"),
            Self::Media { server, media_id } => write!(f, "hail://{server}/media/{media_id}"),
        }
    }
}

impl Serialize for HailUri {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for HailUri {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_ids_parse() {
        let server = ServerName::parse("ara.ax").unwrap();
        let p = PrincipalId::generate(&server, 1_796_709_605_000);
        assert!(PrincipalId::is_valid(p.as_str()), "{p}");
        assert_eq!(p.server_name(), server);
        let o = Opaque::generate(u64::MAX);
        assert!(Opaque::is_valid(o.as_str()), "{o}");
    }

    #[test]
    fn ports() {
        assert!(ServerName::is_valid("a.b:65535"));
        assert!(!ServerName::is_valid("a.b:65536"));
        assert!(!ServerName::is_valid("a.b:0"));
        assert_eq!(
            ServerName::parse("hail.example.com:8448").unwrap().port(),
            Some(8448)
        );
    }
}
