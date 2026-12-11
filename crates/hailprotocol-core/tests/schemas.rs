//! Gives the same verdict as the JSON Schemas for every example in
//! `spec/examples/`, every vector object and every typed JSON block in the
//! specification text, both with the schema checks and with the Rust types.

use std::path::{Path, PathBuf};

use hailprotocol_core::card::{AgentCard, CardExtension};
use hailprotocol_core::content;
use hailprotocol_core::error::ErrorBody;
use hailprotocol_core::event::Event;
use hailprotocol_core::keys::ServerKeys;
use hailprotocol_core::schema::{self, NAMES};
use hailprotocol_core::wire::{
    ConversationEvents, ConversationState, Grant, HandleUpdate, Knock, KnockStatus, Resolve,
    ServerInfo, Transaction, TransactionResult, WellKnown,
};
use serde::de::DeserializeOwned;
use serde_json::Value;

fn spec() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec")
}

fn read(path: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn typed<T: DeserializeOwned>(v: &Value) -> Result<(), String> {
    serde_json::from_value::<T>(v.clone())
        .map(|_| ())
        .map_err(|e| e.to_string())
}

fn content_typed(ev: &Event) -> Result<(), String> {
    fn read_as<T: DeserializeOwned>(ev: &Event) -> Result<(), String> {
        content::from_event::<T>(ev)
            .map(|_| ())
            .ok_or_else(|| "content does not decode".into())
    }
    match ev.event_type() {
        "hail.conversation.create" => read_as::<content::Create>(ev),
        "hail.member" => read_as::<content::Member>(ev),
        "hail.message" => read_as::<content::Message>(ev),
        "hail.task.request" => read_as::<content::TaskRequest>(ev),
        "hail.task.status" => read_as::<content::TaskStatus>(ev),
        "hail.task.artifact" => read_as::<content::TaskArtifact>(ev),
        "hail.task.cancel" => read_as::<content::TaskCancel>(ev),
        _ => Ok(()),
    }
}

/// Rust type decoding for a schema name.
fn decode(name: &str, v: &Value) -> Result<(), String> {
    match name {
        "agent-card" => {
            typed::<AgentCard>(v)?;
            AgentCard(v.clone())
                .hail()
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
        "card-extension" => typed::<CardExtension>(v),
        "conversation-events" => typed::<ConversationEvents>(v),
        "conversation-state" => typed::<ConversationState>(v),
        "error" => typed::<ErrorBody>(v),
        "event" | "proposed-event" => {
            let ev = Event::from_value(v.clone()).map_err(|e| e.to_string())?;
            ev.sender().map_err(|e| e.to_string())?;
            ev.conversation().map_err(|e| e.to_string())?;
            ev.chain().map_err(|e| e.to_string())?;
            content_typed(&ev)
        }
        "grant" => typed::<Grant>(v),
        "handle-update" => typed::<HandleUpdate>(v),
        "keys" => typed::<ServerKeys>(v),
        "knock" => typed::<Knock>(v),
        "knock-status" => typed::<KnockStatus>(v),
        "resolve" => typed::<Resolve>(v),
        "server" => typed::<ServerInfo>(v),
        "transaction" => typed::<Transaction>(v),
        "transaction-result" => typed::<TransactionResult>(v),
        "well-known" => typed::<WellKnown>(v),
        "ephemeral" => Ok(()),
        other => Err(format!("no type for {other}")),
    }
}

fn files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(files(&path));
        } else if path.extension().is_some_and(|e| e == "json") {
            out.push(path);
        }
    }
    out.sort();
    out
}

#[test]
fn examples() {
    let mut checked = 0;
    let mut failures = Vec::new();
    for (kind, expect) in [("valid", true), ("invalid", false)] {
        let dir = spec().join("examples").join(kind);
        for schema_dir in std::fs::read_dir(&dir).unwrap() {
            let schema_dir = schema_dir.unwrap().path();
            let name = schema_dir.file_name().unwrap().to_str().unwrap().to_owned();
            assert!(NAMES.contains(&name.as_str()), "unknown schema {name}");
            for file in files(&schema_dir) {
                let value = read(&file);
                let by_schema = schema::check(&name, &value);
                let by_type = decode(&name, &value);
                let rel = file.strip_prefix(spec()).unwrap().display().to_string();
                if expect {
                    if let Err(e) = &by_schema {
                        failures.push(format!("{rel}: should pass the schema check: {e}"));
                    }
                    if let Err(e) = &by_type {
                        failures.push(format!("{rel}: should decode: {e}"));
                    }
                } else if by_schema.is_ok() {
                    failures.push(format!("{rel}: should fail the schema check"));
                }
                checked += 1;
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(checked >= 60, "only {checked} examples");
}

#[test]
fn vector_objects() {
    let v = read(&spec().join("vectors/events.json"));
    for c in v["cases"].as_array().unwrap() {
        schema::check("event", &c["finalEvent"]).unwrap();
        schema::check("proposed-event", &c["proposedEvent"]).unwrap();
        decode("event", &c["finalEvent"]).unwrap();
        assert!(schema::check("event", &c["proposedEvent"]).is_err());
        assert!(schema::check("proposed-event", &c["finalEvent"]).is_err());
    }
    let v = read(&spec().join("vectors/request-signatures.json"));
    for c in v["cases"].as_array().unwrap() {
        let body = c["body"].as_str().unwrap();
        if !body.is_empty() {
            let t: Value = serde_json::from_str(body).unwrap();
            schema::check("transaction", &t).unwrap();
            decode("transaction", &t).unwrap();
        }
    }
    let v = read(&spec().join("vectors/card-signature.json"));
    schema::check("agent-card", &v["card"]).unwrap();
    schema::check("agent-card", &v["signedCard"]).unwrap();
    let v = read(&spec().join("vectors/server-keys.json"));
    schema::check("keys", &v["document"]).unwrap();
}

/// Markdown files of the specification, recursively.
fn docs() -> Vec<PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for e in entries {
            let path = e.unwrap().path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|x| x == "md") {
                out.push(path);
            }
        }
    }
    let mut out = Vec::new();
    for dir in ["spec", "ko/spec", "hips", "ko/hips"] {
        walk(&spec().join(dir), &mut out);
    }
    out.sort();
    out
}

/// JSON blocks in the specification marked `<!-- schema: name -->`, the same
/// set `scripts/check-schemas.mjs` checks.
#[test]
fn document_blocks() {
    let mut typed_blocks = 0;
    let mut failures = Vec::new();
    for path in docs() {
        let text = std::fs::read_to_string(&path).unwrap();
        let rel = path.strip_prefix(spec()).unwrap().display().to_string();
        let mut rest = text.as_str();
        while let Some(start) = rest.find("<!-- schema:") {
            rest = &rest[start + 12..];
            let end = rest.find("-->").unwrap();
            let marker = rest[..end].trim();
            let name = marker.split(';').next().unwrap().trim().to_owned();
            let after = &rest[end + 3..];
            let after = after.trim_start_matches([' ', '\t']);
            let Some(body) = after.strip_prefix("\n```json\n") else {
                failures.push(format!("{rel} {name}: marker not followed by a json block"));
                continue;
            };
            let close = body.find("\n```").unwrap();
            let value: Value = serde_json::from_str(&body[..close]).unwrap();
            if let Err(e) = schema::check(&name, &value) {
                failures.push(format!("{rel} {name}: {e}"));
            }
            if !name.starts_with("content/")
                && let Err(e) = decode(&name, &value)
            {
                failures.push(format!("{rel} {name} decode: {e}"));
            }
            typed_blocks += 1;
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(typed_blocks >= 10, "only {typed_blocks} typed blocks");
}
