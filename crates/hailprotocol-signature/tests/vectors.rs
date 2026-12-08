//! `spec/vectors/request-signatures.json` byte for byte, and one failing
//! request for each of the eight verification steps.

use std::path::PathBuf;

use hailprotocol_core::keys::{OldVerifyKey, ServerKeys, SigningKey};
use hailprotocol_core::{KeyId, ServerName};
use hailprotocol_signature::{
    Incoming, NonceStore, SignatureError, SignedHeaders, Window, content_digest, precheck,
    sign_with,
};
use serde_json::Value;

fn vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec/vectors/request-signatures.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn key(server: &str, key_id: &str) -> SigningKey {
    SigningKey::test_key(
        ServerName::parse(server).unwrap(),
        KeyId::parse(key_id).unwrap(),
        &format!("hailprotocol test vector key: {server} {key_id}"),
    )
}

fn parse_params(input: &str) -> (u64, u64, String) {
    let field = |name: &str| {
        let start = input.find(&format!(";{name}=")).unwrap() + name.len() + 2;
        let rest = &input[start..];
        rest[..rest.find(';').unwrap_or(rest.len())]
            .trim_matches('"')
            .to_owned()
    };
    (
        field("created").parse().unwrap(),
        field("expires").parse().unwrap(),
        field("nonce"),
    )
}

#[test]
fn request_signatures_json() {
    let v = vectors();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 2);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let (server, key_id) = c["key"].as_str().unwrap().split_once(' ').unwrap();
        let signer = key(server, key_id);
        let h = &c["headers"];
        let (created, expires, nonce) = parse_params(h["Signature-Input"].as_str().unwrap());
        let body = c["body"].as_str().unwrap().as_bytes();
        let destination = ServerName::parse(h["Hail-Destination"].as_str().unwrap()).unwrap();
        let method = c["method"].as_str().unwrap();
        let uri = c["targetUri"].as_str().unwrap();
        let got = sign_with(
            &signer,
            method,
            uri,
            &destination,
            body,
            Window {
                created,
                expires,
                nonce: &nonce,
            },
        );
        assert_eq!(got.content_digest, h["Content-Digest"], "{name}");
        assert_eq!(got.origin, h["Hail-Origin"], "{name}");
        assert_eq!(got.destination, h["Hail-Destination"], "{name}");
        assert_eq!(got.signature_input, h["Signature-Input"], "{name}");
        assert_eq!(got.signature, h["Signature"], "{name}");
        let params = hailprotocol_signature::Params {
            created,
            expires,
            nonce: nonce.clone(),
            keyid: signer.key_ref().to_string(),
            alg: "ed25519".into(),
        };
        let base = hailprotocol_signature::signature_base(
            method,
            uri,
            &content_digest(body),
            server,
            destination.as_str(),
            &params,
        );
        assert_eq!(base, c["signatureBase"], "{name}");

        // The vector verifies with all eight steps.
        let keys = ServerKeys::build(&[&signer], Default::default(), u64::MAX / 4);
        let nonces = NonceStore::new();
        let req = incoming(method, uri, body, &got);
        let pending = precheck(&req, &destination, created + 1, &nonces).unwrap();
        assert_eq!(
            pending
                .finish(&keys, &nonces, created + 1)
                .unwrap()
                .as_str(),
            server
        );
    }
}

fn incoming<'a>(
    method: &'a str,
    uri: &'a str,
    body: &'a [u8],
    h: &'a SignedHeaders,
) -> Incoming<'a> {
    Incoming {
        method,
        target_uri: uri,
        body,
        content_digest: Some(&h.content_digest),
        origin: Some(&h.origin),
        destination: Some(&h.destination),
        signature_input: Some(&h.signature_input),
        signature: Some(&h.signature),
    }
}

struct Setup {
    signer: SigningKey,
    keys: ServerKeys,
    dest: ServerName,
    now: u64,
}

fn setup() -> Setup {
    let signer = key("ara.ax", "ed25519:2026a");
    let keys = ServerKeys::build(&[&signer], Default::default(), u64::MAX / 4);
    Setup {
        signer,
        keys,
        dest: ServerName::parse("example.com").unwrap(),
        now: 1_796_709_545,
    }
}

const URI: &str = "https://hail.example.com/_hail/federation/v1/knock";
const BODY: &[u8] = b"{\"a\":1}";

fn run(
    s: &Setup,
    h: &SignedHeaders,
    body: &[u8],
    now: u64,
    nonces: &NonceStore,
) -> Result<(), SignatureError> {
    let req = incoming("POST", URI, body, h);
    precheck(&req, &s.dest, now, nonces)?
        .finish(&s.keys, nonces, now)
        .map(|_| ())
}

fn good(s: &Setup) -> SignedHeaders {
    sign_with(
        &s.signer,
        "POST",
        URI,
        &s.dest,
        BODY,
        Window {
            created: s.now,
            expires: s.now + 300,
            nonce: "nonce-0123456789ab",
        },
    )
}

#[test]
fn good_request_passes() {
    let s = setup();
    run(&s, &good(&s), BODY, s.now, &NonceStore::new()).unwrap();
}

#[test]
fn step1_components() {
    let s = setup();
    let mut h = good(&s);
    h.signature_input = h.signature_input.replace(" \"hail-destination\"", "");
    assert_eq!(
        run(&s, &h, BODY, s.now, &NonceStore::new()),
        Err(SignatureError::Input)
    );
    let mut h = good(&s);
    h.signature_input = h.signature_input.replacen("hail=", "other=", 1);
    assert_eq!(
        run(&s, &h, BODY, s.now, &NonceStore::new()),
        Err(SignatureError::Input)
    );
}

#[test]
fn step2_keyid_and_alg() {
    let s = setup();
    let mut h = good(&s);
    h.origin = "evil.example".into();
    assert_eq!(
        run(&s, &h, BODY, s.now, &NonceStore::new()),
        Err(SignatureError::KeyId)
    );
    let mut h = good(&s);
    h.signature_input = h
        .signature_input
        .replace("alg=\"ed25519\"", "alg=\"rsa-v1_5-sha256\"");
    assert_eq!(
        run(&s, &h, BODY, s.now, &NonceStore::new()),
        Err(SignatureError::KeyId)
    );
}

#[test]
fn step3_destination() {
    let s = setup();
    let other = ServerName::parse("other.example").unwrap();
    let h = sign_with(
        &s.signer,
        "POST",
        URI,
        &other,
        BODY,
        Window {
            created: s.now,
            expires: s.now + 300,
            nonce: "nonce-0123456789ab",
        },
    );
    assert_eq!(
        run(&s, &h, BODY, s.now, &NonceStore::new()),
        Err(SignatureError::Destination)
    );
}

#[test]
fn step4_time() {
    let s = setup();
    let h = good(&s);
    assert_eq!(
        run(&s, &h, BODY, s.now + 301, &NonceStore::new()),
        Err(SignatureError::Time)
    );
    assert_eq!(
        run(&s, &h, BODY, s.now - 61, &NonceStore::new()),
        Err(SignatureError::Time)
    );
    run(&s, &h, BODY, s.now - 60, &NonceStore::new()).unwrap();
    let long = sign_with(
        &s.signer,
        "POST",
        URI,
        &s.dest,
        BODY,
        Window {
            created: s.now,
            expires: s.now + 301,
            nonce: "nonce-0123456789ab",
        },
    );
    assert_eq!(
        run(&s, &long, BODY, s.now, &NonceStore::new()),
        Err(SignatureError::Time)
    );
}

#[test]
fn step5_replayed_nonce() {
    let s = setup();
    let nonces = NonceStore::new();
    let h = good(&s);
    run(&s, &h, BODY, s.now, &nonces).unwrap();
    assert_eq!(
        run(&s, &h, BODY, s.now + 1, &nonces),
        Err(SignatureError::Replay)
    );
    let short = sign_with(
        &s.signer,
        "POST",
        URI,
        &s.dest,
        BODY,
        Window {
            created: s.now,
            expires: s.now + 300,
            nonce: "short",
        },
    );
    assert_eq!(
        run(&s, &short, BODY, s.now, &NonceStore::new()),
        Err(SignatureError::Replay)
    );
}

#[test]
fn forged_request_does_not_burn_nonce() {
    let s = setup();
    let nonces = NonceStore::new();
    let mut forged = good(&s);
    forged.signature = format!("hail=:{}:", hailprotocol_core::b64::std_encode([7u8; 64]));
    assert_eq!(
        run(&s, &forged, BODY, s.now, &nonces),
        Err(SignatureError::Signature)
    );
    run(&s, &good(&s), BODY, s.now, &nonces).unwrap();
}

#[test]
fn step6_digest() {
    let s = setup();
    let h = good(&s);
    assert_eq!(
        run(&s, &h, b"{\"a\":2}", s.now, &NonceStore::new()),
        Err(SignatureError::Digest)
    );
}

#[test]
fn step7_expired_and_revoked_keys() {
    let s = setup();
    let old = key("ara.ax", "ed25519:2025a");
    let mut retired = std::collections::BTreeMap::new();
    retired.insert(
        old.key_id().clone(),
        OldVerifyKey {
            key: old.public_b64(),
            expired_ts: Some(s.now * 1000 - 1),
            revoked_ts: None,
            extra: Default::default(),
        },
    );
    let keys = ServerKeys::build(&[&s.signer], retired.clone(), u64::MAX / 4);
    let h = sign_with(
        &old,
        "POST",
        URI,
        &s.dest,
        BODY,
        Window {
            created: s.now,
            expires: s.now + 300,
            nonce: "nonce-0123456789ab",
        },
    );
    let nonces = NonceStore::new();
    let req = incoming("POST", URI, BODY, &h);
    let err = precheck(&req, &s.dest, s.now, &nonces)
        .unwrap()
        .finish(&keys, &nonces, s.now);
    assert!(matches!(err, Err(SignatureError::Key(_))), "{err:?}");

    // Signed before expiredTs is still fine.
    retired.get_mut(old.key_id()).unwrap().expired_ts = Some(s.now * 1000 + 1);
    let keys = ServerKeys::build(&[&s.signer], retired.clone(), u64::MAX / 4);
    precheck(&req, &s.dest, s.now, &nonces)
        .unwrap()
        .finish(&keys, &nonces, s.now)
        .unwrap();

    // Revoked is never fine.
    let entry = retired.get_mut(old.key_id()).unwrap();
    entry.revoked_ts = Some(1);
    let keys = ServerKeys::build(&[&s.signer], retired, u64::MAX / 4);
    let h = sign_with(
        &old,
        "POST",
        URI,
        &s.dest,
        BODY,
        Window {
            created: s.now,
            expires: s.now + 300,
            nonce: "nonce-zzzzzzzzzzzz",
        },
    );
    let req = incoming("POST", URI, BODY, &h);
    let err = precheck(&req, &s.dest, s.now, &nonces)
        .unwrap()
        .finish(&keys, &nonces, s.now);
    assert!(matches!(err, Err(SignatureError::Key(_))), "{err:?}");
}

#[test]
fn step8_signature() {
    let s = setup();
    let mut h = good(&s);
    let other_uri = "https://hail.example.com/_hail/federation/v1/send/1";
    let req = Incoming {
        target_uri: other_uri,
        ..incoming("POST", URI, BODY, &h)
    };
    let nonces = NonceStore::new();
    let err = precheck(&req, &s.dest, s.now, &nonces)
        .unwrap()
        .finish(&s.keys, &nonces, s.now);
    assert_eq!(err, Err(SignatureError::Signature));
    let impostor = SigningKey::generate(
        ServerName::parse("ara.ax").unwrap(),
        KeyId::parse("ed25519:2026a").unwrap(),
    );
    h = sign_with(
        &impostor,
        "POST",
        URI,
        &s.dest,
        BODY,
        Window {
            created: s.now,
            expires: s.now + 300,
            nonce: "nonce-0123456789ab",
        },
    );
    assert_eq!(
        run(&s, &h, BODY, s.now, &NonceStore::new()),
        Err(SignatureError::Signature)
    );
}
