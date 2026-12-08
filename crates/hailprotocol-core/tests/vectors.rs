//! Reproduces every file in `spec/vectors/` byte for byte.

use std::path::PathBuf;

use hailprotocol_core::card::AgentCard;
use hailprotocol_core::event::{Event, Role};
use hailprotocol_core::keys::{ServerKeys, SigningKey};
use hailprotocol_core::schema::check_common;
use hailprotocol_core::{KeyId, ServerName, b64, jcs};
use serde_json::Value;

fn spec() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec")
}

fn vector(name: &str) -> Value {
    let path = spec().join("vectors").join(name);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e}. Run git submodule update --init", path.display()));
    serde_json::from_str(&text).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().expect("string")
}

/// Test key from a `"server keyId"` reference used in the vector files.
fn key(reference: &str) -> SigningKey {
    let (server, key_id) = reference.split_once(' ').unwrap();
    SigningKey::test_key(
        ServerName::parse(server).unwrap(),
        KeyId::parse(key_id).unwrap(),
        &format!("hailprotocol test vector key: {server} {key_id}"),
    )
}

#[test]
fn keys_json() {
    let v = vector("keys.json");
    let list = v["keys"].as_array().unwrap();
    assert!(!list.is_empty());
    for k in list {
        let label = s(&k["label"]);
        assert_eq!(
            label,
            format!(
                "hailprotocol test vector key: {} {}",
                s(&k["server"]),
                s(&k["keyId"])
            )
        );
        let seed = b64::sha256(label.as_bytes());
        let hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, s(&k["seedHex"]), "{label}");
        let signing = key(&format!("{} {}", s(&k["server"]), s(&k["keyId"])));
        assert_eq!(signing.public_b64(), s(&k["publicKey"]), "{label}");
    }
}

#[test]
fn jcs_json() {
    let v = vector("jcs.json");
    let cases = v["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for c in cases {
        let input = s(&c["input"]);
        let out = jcs::canonicalize_text(input).unwrap();
        assert_eq!(out, s(&c["canonical"]), "case {}", s(&c["name"]));
        // Canonical form is a fixed point.
        assert_eq!(jcs::canonicalize_text(&out).unwrap(), out);
    }
}

#[test]
fn identifiers_json() {
    let v = vector("identifiers.json");
    let mut count = 0;
    for (verdict, expect) in [("valid", true), ("invalid", false)] {
        for (kind, list) in v[verdict].as_object().unwrap() {
            for item in list.as_array().unwrap() {
                let ok = check_common(kind, item).is_ok();
                assert_eq!(ok, expect, "{kind} {item} should be {verdict}");
                count += 1;
            }
        }
    }
    assert!(count > 40, "only {count} identifier cases");
}

#[test]
fn events_json() {
    let v = vector("events.json");
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 2);
    for c in cases {
        let name = s(&c["name"]);
        let origin = key(s(&c["originKey"]));
        let host = key(s(&c["hostKey"]));
        let unsigned = Event::from_value(c["unsignedEvent"].clone()).unwrap();

        assert_eq!(
            unsigned.content_hash_input(),
            s(&c["contentHashInput"]),
            "{name}"
        );
        assert_eq!(
            unsigned.compute_content_hash(),
            s(&c["contentHash"]),
            "{name}"
        );

        let mut ev = unsigned.clone();
        ev.seal_origin(&origin);
        assert_eq!(
            ev.signing_input(Role::Origin),
            s(&c["originSigningInput"]),
            "{name}"
        );
        assert_eq!(
            ev.as_map()["signatures"]["origin"]["sig"],
            c["originSignature"],
            "{name}"
        );
        assert_eq!(ev.to_value(), c["proposedEvent"], "{name} proposed");
        assert_eq!(
            jcs::canonicalize(&ev.to_value()),
            jcs::canonicalize(&c["proposedEvent"])
        );

        let depth = c["depth"].as_u64().unwrap();
        let id = ev.sequence(depth, &host);
        assert_eq!(
            ev.signing_input(Role::Host),
            s(&c["hostSigningInput"]),
            "{name}"
        );
        assert_eq!(
            ev.as_map()["signatures"]["host"]["sig"],
            c["hostSignature"],
            "{name}"
        );
        assert_eq!(id.as_str(), s(&c["eventId"]), "{name}");
        assert_eq!(
            jcs::canonicalize(&ev.to_value()),
            jcs::canonicalize(&c["finalEvent"]),
            "{name} final"
        );

        let redacted = ev.redacted();
        assert_eq!(redacted.to_value(), c["redactedEvent"], "{name} redacted");
        let same = redacted.compute_event_id() == id;
        assert_eq!(
            same,
            c["redactedEventIdMatches"].as_bool().unwrap(),
            "{name}"
        );

        // The final event verifies with the published key documents.
        let origin_keys = ServerKeys::build(&[&origin], Default::default(), u64::MAX / 4);
        let host_keys = ServerKeys::build(&[&host], Default::default(), u64::MAX / 4);
        let final_event = Event::from_value(c["finalEvent"].clone()).unwrap();
        final_event
            .verify_sequenced(&origin_keys, &host_keys, false)
            .unwrap();
        redacted
            .verify_sequenced(&origin_keys, &host_keys, true)
            .unwrap();
    }
}

#[test]
fn server_keys_json() {
    let v = vector("server-keys.json");
    let doc: ServerKeys = serde_json::from_value(v["document"].clone()).unwrap();
    assert_eq!(doc.signing_input(), s(&v["signingInput"]));
    let server = doc.server_name.clone();
    doc.verify(&server, doc.valid_until_ts).unwrap();
    assert!(doc.verify(&server, doc.valid_until_ts + 1).is_err());

    // Rebuild the document from the test keys and compare every byte.
    let current: Vec<SigningKey> = doc
        .verify_keys
        .keys()
        .map(|id| key(&format!("{server} {id}")))
        .collect();
    let refs: Vec<&SigningKey> = current.iter().collect();
    let rebuilt = ServerKeys::build(&refs, doc.old_verify_keys.clone(), doc.valid_until_ts);
    assert_eq!(
        jcs::canonicalize(&serde_json::to_value(&rebuilt).unwrap()),
        jcs::canonicalize(&v["document"])
    );
    // Round trip keeps the document unchanged.
    assert_eq!(serde_json::to_value(&doc).unwrap(), v["document"]);
}

#[test]
fn card_signature_json() {
    let v = vector("card-signature.json");
    let signer = key(s(&v["key"]));
    let header = jcs::canonicalize(&v["protectedHeader"]);
    assert_eq!(b64::url_encode(&header), s(&v["protected"]));

    let mut card = AgentCard(v["card"].clone());
    assert_eq!(card.canonical_payload(), s(&v["canonicalPayload"]));
    let input = format!(
        "{}.{}",
        s(&v["protected"]),
        b64::url_encode(card.canonical_payload())
    );
    assert_eq!(input, s(&v["signingInput"]));
    assert_eq!(
        b64::url_encode(signer.sign(input.as_bytes())),
        s(&v["signature"])
    );

    card.sign(&signer);
    assert_eq!(card.0, v["signedCard"]);

    let keys_doc: ServerKeys =
        serde_json::from_value(vector("server-keys.json")["document"].clone()).unwrap();
    let params = AgentCard(v["signedCard"].clone())
        .verify(&keys_doc, keys_doc.valid_until_ts)
        .unwrap();
    assert_eq!(params.principal_id.server_name(), keys_doc.server_name);
}
