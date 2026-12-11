//! Checks that give the same verdict as the JSON Schemas in
//! `schemas/v1/` of the specification repository.
//!
//! Each public function mirrors one schema file. [`check`] picks one by the
//! schema name used in the specification (`event`, `knock-status` and so on).
//! The checks are written by hand against the schema text; the test suite runs
//! them over every valid and invalid example and every vector object.

use serde_json::{Map, Value};

use crate::EXTENSION_URI;
use crate::error::ErrorCode;
use crate::event::EPHEMERAL_TYPES;
use crate::event::PERSISTENT_TYPES;
use crate::id::{
    ConversationId, EventId, GrantId, HailUri, Handle, KeyId, Opaque, PrincipalId, Scope,
    ServerName, SkillId, TaskId, is_reverse_domain,
};
use crate::validate::{
    Check, Invalid, array, at, boolean, fail, idx, integer, number, object, one_of, only, opt,
    required, string, string_with, unique,
};

/// Names of the schemas this module knows.
pub const NAMES: [&str; 18] = [
    "agent-card",
    "card-extension",
    "conversation-events",
    "conversation-state",
    "ephemeral",
    "error",
    "event",
    "grant",
    "handle-update",
    "keys",
    "knock",
    "knock-status",
    "proposed-event",
    "resolve",
    "server",
    "transaction",
    "transaction-result",
    "well-known",
];

/// Checks `value` against the schema called `name`. Content schemas are
/// named `content/<event type>`, as in `schemas/v1/content/`.
pub fn check(name: &str, value: &Value) -> Check {
    let p = "";
    match name {
        "agent-card" => agent_card(value, p),
        "card-extension" => card_extension(value, p),
        "conversation-events" => conversation_events(value, p),
        "conversation-state" => conversation_state(value, p),
        "ephemeral" => ephemeral(value, p),
        "error" => error(value, p),
        "event" => event(value, p),
        "grant" => grant(value, p),
        "handle-update" => handle_update(value, p),
        "keys" => keys(value, p),
        "knock" => knock(value, p),
        "knock-status" => knock_status(value, p),
        "proposed-event" => proposed_event(value, p),
        "resolve" => resolve(value, p),
        "server" => server(value, p),
        "transaction" => transaction(value, p),
        "transaction-result" => transaction_result(value, p),
        "well-known" => well_known(value, p),
        other => match other.strip_prefix("content/") {
            Some(t) if PERSISTENT_TYPES.contains(&t) => content_for(t, value, p),
            _ => fail(p, format!("unknown schema {other}")),
        },
    }
}

/// Checks a string against one definition of `common.json` by name, for the
/// identifier vectors.
pub fn check_common(def: &str, value: &Value) -> Check {
    let p = "";
    match def {
        "serverName" => id(value, p, "a server name", ServerName::is_valid),
        "handle" => id(value, p, "a handle", Handle::is_valid),
        "principalId" => id(value, p, "a principal ID", PrincipalId::is_valid),
        "conversationId" => id(value, p, "a conversation ID", ConversationId::is_valid),
        "conversationAlias" => id(
            value,
            p,
            "a conversation alias",
            crate::id::ConversationAlias::is_valid,
        ),
        "eventId" => id(value, p, "an event ID", EventId::is_valid),
        "taskId" => id(value, p, "a task ID", TaskId::is_valid),
        "grantId" => id(value, p, "a grant ID", GrantId::is_valid),
        "hailUri" => id(value, p, "a hail URI", HailUri::is_valid),
        "opaque" => id(value, p, "an opaque ID", Opaque::is_valid),
        "keyId" => id(value, p, "a key ID", KeyId::is_valid),
        "skillId" => id(value, p, "a skill ID", SkillId::is_valid),
        "scope" => id(value, p, "a scope", Scope::is_valid),
        other => fail(p, format!("unknown definition {other}")),
    }
}

fn id(v: &Value, path: &str, what: &str, ok: fn(&str) -> bool) -> Check {
    string_with(v, path, what, ok)
}

fn server_name(v: &Value, p: &str) -> Check {
    id(v, p, "a server name", ServerName::is_valid)
}
fn principal(v: &Value, p: &str) -> Check {
    id(v, p, "a principal ID", PrincipalId::is_valid)
}
fn handle(v: &Value, p: &str) -> Check {
    id(v, p, "a handle", Handle::is_valid)
}
fn conversation_id(v: &Value, p: &str) -> Check {
    id(v, p, "a conversation ID", ConversationId::is_valid)
}
fn event_id(v: &Value, p: &str) -> Check {
    id(v, p, "an event ID", EventId::is_valid)
}
fn task_id(v: &Value, p: &str) -> Check {
    id(v, p, "a task ID", TaskId::is_valid)
}
fn grant_id(v: &Value, p: &str) -> Check {
    id(v, p, "a grant ID", GrantId::is_valid)
}
fn opaque(v: &Value, p: &str) -> Check {
    id(v, p, "an opaque ID", Opaque::is_valid)
}
fn key_id(v: &Value, p: &str) -> Check {
    id(v, p, "a key ID", KeyId::is_valid)
}
fn skill_id(v: &Value, p: &str) -> Check {
    id(v, p, "a skill ID", SkillId::is_valid)
}
fn scope(v: &Value, p: &str) -> Check {
    id(v, p, "a scope", Scope::is_valid)
}
fn ts(v: &Value, p: &str) -> Check {
    integer(v, p, 0, i128::MAX).map(|_| ())
}

fn b64url_len(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}
fn b64url_key(v: &Value, p: &str) -> Check {
    string_with(v, p, "43 base64url characters", |s| b64url_len(s, 43))
}
fn b64url_sig(v: &Value, p: &str) -> Check {
    string_with(v, p, "86 base64url characters", |s| b64url_len(s, 86))
}
fn sha256(v: &Value, p: &str) -> Check {
    b64url_key(v, p)
}

fn str_any(v: &Value, p: &str) -> Check {
    string(v, p, 0, usize::MAX).map(|_| ())
}
fn str_max(max: usize) -> impl Fn(&Value, &str) -> Check {
    move |v, p| string(v, p, 0, max).map(|_| ())
}
fn obj_any(v: &Value, p: &str) -> Check {
    object(v, p).map(|_| ())
}
fn str_list(v: &Value, p: &str) -> Check {
    for (i, item) in array(v, p, 0, usize::MAX)?.iter().enumerate() {
        str_any(item, &idx(p, i))?;
    }
    Ok(())
}

fn is_amount(s: &str) -> bool {
    let (whole, frac) = match s.split_once('.') {
        Some((w, f)) => (w, Some(f)),
        None => (s, None),
    };
    let digits =
        |t: &str, max: usize| (1..=max).contains(&t.len()) && t.bytes().all(|c| c.is_ascii_digit());
    digits(whole, 15) && frac.is_none_or(|f| digits(f, 6))
}

fn is_currency(s: &str) -> bool {
    s.len() == 3 && s.bytes().all(|c| c.is_ascii_uppercase())
}

fn money(v: &Value, p: &str) -> Check {
    let m = object(v, p)?;
    required(m, p, &["amount", "currency"])?;
    only(m, p, &["amount", "currency"])?;
    string_with(
        &m["amount"],
        &at(p, "amount"),
        "a decimal amount",
        is_amount,
    )?;
    string_with(
        &m["currency"],
        &at(p, "currency"),
        "a currency code",
        is_currency,
    )
}

fn chain(v: &Value, p: &str) -> Check {
    let m = object(v, p)?;
    required(m, p, &["hops", "root", "via"])?;
    only(m, p, &["hops", "root", "via"])?;
    // Shape only: the limits are judged at access control step 7 (spec/08).
    integer(&m["hops"], &at(p, "hops"), 0, 32)?;
    principal(&m["root"], &at(p, "root"))?;
    let vp = at(p, "via");
    let via = array(&m["via"], &vp, 0, 32)?;
    for (i, item) in via.iter().enumerate() {
        principal(item, &idx(&vp, i))?;
    }
    Ok(())
}

fn is_media_uri(s: &str) -> bool {
    matches!(HailUri::parse(s), Ok(HailUri::Media { .. }))
}

fn media_ref(v: &Value, p: &str) -> Check {
    let m = object(v, p)?;
    required(m, p, &["sha256", "size"])?;
    sha256(&m["sha256"], &at(p, "sha256"))?;
    integer(&m["size"], &at(p, "size"), 0, i128::MAX).map(|_| ())
}

fn is_std_b64(s: &str) -> bool {
    let body = s.trim_end_matches('=');
    s.len() - body.len() <= 2
        && body
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
}

fn part(v: &Value, p: &str) -> Check {
    let m = object(v, p)?;
    opt(m, p, "text", str_any)?;
    opt(m, p, "raw", |v, p| string_with(v, p, "base64", is_std_b64))?;
    opt(m, p, "url", str_any)?;
    opt(m, p, "metadata", obj_any)?;
    opt(m, p, "filename", str_any)?;
    opt(m, p, "mediaType", str_any)?;
    let kinds = ["text", "raw", "url", "data"]
        .iter()
        .filter(|k| m.contains_key(**k))
        .count();
    if kinds != 1 {
        return fail(p, "must have exactly one of text, raw, url, data");
    }
    if let Some(url) = m.get("url").and_then(Value::as_str)
        && url.starts_with("hail://")
    {
        if !is_media_uri(url) {
            return fail(&at(p, "url"), "must be a hail media URI");
        }
        let mp = at(p, "metadata");
        let meta = m.get("metadata").ok_or_else(|| Invalid {
            path: p.to_owned(),
            reason: "a hail:// Part needs metadata with its hash and size".into(),
        })?;
        let meta = object(meta, &mp)?;
        required(meta, &mp, &[EXTENSION_URI])?;
        media_ref(&meta[EXTENSION_URI], &at(&mp, EXTENSION_URI))?;
    }
    Ok(())
}

fn parts(v: &Value, p: &str) -> Check {
    for (i, item) in array(v, p, 1, 64)?.iter().enumerate() {
        part(item, &idx(p, i))?;
    }
    Ok(())
}

/// `eventType` of `common.json`.
pub fn is_event_type(s: &str) -> bool {
    if s.chars().count() > 128 || !is_reverse_domain(s) {
        return false;
    }
    if PERSISTENT_TYPES.contains(&s) || EPHEMERAL_TYPES.contains(&s) {
        return true;
    }
    if let Some(rest) = s.strip_prefix("hail.hip") {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        return digits > 0 && rest[digits..].starts_with('.');
    }
    !s.starts_with("hail.")
}

fn event_type(v: &Value, p: &str) -> Check {
    string_with(
        v,
        p,
        "a known core type, a proposal type or a non core type",
        is_event_type,
    )
}

fn error_code(v: &Value, p: &str) -> Check {
    string_with(v, p, "a Hail error code", |s| ErrorCode::parse(s).is_ok())
}

fn error_object(v: &Value, p: &str) -> Check {
    let m = object(v, p)?;
    required(m, p, &["code", "message"])?;
    error_code(&m["code"], &at(p, "code"))?;
    string(&m["message"], &at(p, "message"), 0, 1024)?;
    opt(m, p, "retryAfterMs", ts)
}

/// `error.json`.
pub fn error(v: &Value, p: &str) -> Check {
    error_object(v, p)
}

fn signature(v: &Value, p: &str) -> Check {
    let m = object(v, p)?;
    required(m, p, &["server", "keyId", "sig"])?;
    only(m, p, &["server", "keyId", "sig"])?;
    server_name(&m["server"], &at(p, "server"))?;
    key_id(&m["keyId"], &at(p, "keyId"))?;
    b64url_sig(&m["sig"], &at(p, "sig"))
}

fn content_for(event_type: &str, v: &Value, p: &str) -> Check {
    let m = object(v, p)?;
    match event_type {
        "hail.conversation.create" => {
            required(m, p, &["version", "kind", "creator"])?;
            string_with(&m["version"], &at(p, "version"), "digits", |s| {
                !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())
            })?;
            one_of(&m["kind"], &at(p, "kind"), &["direct", "group", "task"])?;
            principal(&m["creator"], &at(p, "creator"))?;
            opt(m, p, "predecessor", |v, p| {
                let pm = object(v, p)?;
                required(pm, p, &["conversation", "eventId"])?;
                conversation_id(&pm["conversation"], &at(p, "conversation"))?;
                event_id(&pm["eventId"], &at(p, "eventId"))
            })
        }
        "hail.conversation.config" => {
            if m.is_empty() {
                return fail(p, "must have at least one member");
            }
            opt(m, p, "name", str_max(255))?;
            opt(m, p, "topic", str_max(1024))?;
            opt(m, p, "joinRule", |v, p| {
                one_of(v, p, &["invite", "knock", "open"])
            })?;
            opt(m, p, "historyVisibility", |v, p| {
                one_of(v, p, &["joined", "shared"])
            })
        }
        "hail.conversation.tombstone" => {
            required(m, p, &["successor"])?;
            conversation_id(&m["successor"], &at(p, "successor"))?;
            opt(m, p, "reason", str_max(1024))
        }
        "hail.member" => {
            required(m, p, &["membership", "principal"])?;
            one_of(
                &m["membership"],
                &at(p, "membership"),
                &["invite", "join", "leave", "remove"],
            )?;
            principal(&m["principal"], &at(p, "principal"))?;
            opt(m, p, "reason", str_max(1024))
        }
        "hail.message" => {
            required(m, p, &["parts"])?;
            parts(&m["parts"], &at(p, "parts"))?;
            opt(m, p, "replyTo", event_id)?;
            opt(m, p, "taskId", task_id)
        }
        "hail.task.request" => {
            required(m, p, &["taskId", "skill", "input"])?;
            task_id(&m["taskId"], &at(p, "taskId"))?;
            skill_id(&m["skill"], &at(p, "skill"))?;
            parts(&m["input"], &at(p, "input"))?;
            opt(m, p, "performer", principal)?;
            opt(m, p, "grantId", grant_id)?;
            opt(m, p, "budget", |v, p| {
                let b = object(v, p)?;
                only(b, p, &["maxTurns", "maxCost", "deadlineTs"])?;
                opt(b, p, "maxTurns", |v, p| integer(v, p, 1, 30).map(|_| ()))?;
                opt(b, p, "maxCost", money)?;
                opt(b, p, "deadlineTs", ts)
            })
        }
        "hail.task.status" => {
            required(m, p, &["taskId", "state"])?;
            task_id(&m["taskId"], &at(p, "taskId"))?;
            one_of(
                &m["state"],
                &at(p, "state"),
                &[
                    "TASK_STATE_SUBMITTED",
                    "TASK_STATE_WORKING",
                    "TASK_STATE_COMPLETED",
                    "TASK_STATE_FAILED",
                    "TASK_STATE_CANCELED",
                    "TASK_STATE_INPUT_REQUIRED",
                    "TASK_STATE_REJECTED",
                    "TASK_STATE_AUTH_REQUIRED",
                ],
            )?;
            opt(m, p, "reason", |v, p| {
                one_of(v, p, &["ownerApproval", "grantMissing", "budget"])
            })?;
            opt(m, p, "message", parts)?;
            let auth = m["state"] == "TASK_STATE_AUTH_REQUIRED";
            match (auth, m.contains_key("reason")) {
                (true, false) => fail(p, "TASK_STATE_AUTH_REQUIRED needs a reason"),
                (false, true) => fail(
                    &at(p, "reason"),
                    "only TASK_STATE_AUTH_REQUIRED has a reason",
                ),
                _ => Ok(()),
            }
        }
        "hail.task.artifact" => {
            required(m, p, &["taskId", "artifact"])?;
            task_id(&m["taskId"], &at(p, "taskId"))?;
            let ap = at(p, "artifact");
            let a = object(&m["artifact"], &ap)?;
            required(a, &ap, &["artifactId", "parts"])?;
            string(&a["artifactId"], &at(&ap, "artifactId"), 1, 128)?;
            opt(a, &ap, "name", str_any)?;
            opt(a, &ap, "description", str_any)?;
            parts(&a["parts"], &at(&ap, "parts"))?;
            opt(a, &ap, "metadata", obj_any)?;
            opt(a, &ap, "extensions", str_list)?;
            opt(m, p, "append", boolean)?;
            opt(m, p, "lastChunk", boolean)
        }
        "hail.task.cancel" => {
            required(m, p, &["taskId"])?;
            task_id(&m["taskId"], &at(p, "taskId"))?;
            opt(m, p, "reason", str_max(1024))
        }
        "hail.redaction" => {
            required(m, p, &["redacts"])?;
            event_id(&m["redacts"], &at(p, "redacts"))?;
            opt(m, p, "reason", str_max(1024))
        }
        _ => Ok(()),
    }
}

fn envelope<'a>(v: &'a Value, p: &str) -> Result<&'a Map<String, Value>, Invalid> {
    let m = object(v, p)?;
    required(
        m,
        p,
        &[
            "type",
            "conversation",
            "sender",
            "originTs",
            "content",
            "hashes",
            "signatures",
        ],
    )?;
    event_type(&m["type"], &at(p, "type"))?;
    conversation_id(&m["conversation"], &at(p, "conversation"))?;
    principal(&m["sender"], &at(p, "sender"))?;
    opt(m, p, "onBehalfOf", principal)?;
    ts(&m["originTs"], &at(p, "originTs"))?;
    opt(m, p, "depth", |v, p| {
        integer(v, p, 0, i128::MAX).map(|_| ())
    })?;
    let cp = at(p, "content");
    object(&m["content"], &cp)?;
    opt(m, p, "chain", chain)?;
    let hp = at(p, "hashes");
    let hashes = object(&m["hashes"], &hp)?;
    required(hashes, &hp, &["sha256"])?;
    sha256(&hashes["sha256"], &at(&hp, "sha256"))?;
    opt(m, p, "eventId", event_id)?;
    let sp = at(p, "signatures");
    let sigs = object(&m["signatures"], &sp)?;
    required(sigs, &sp, &["origin"])?;
    opt(sigs, &sp, "origin", signature)?;
    opt(sigs, &sp, "host", signature)?;
    opt(m, p, "unsigned", obj_any)?;
    if let Some(t) = m["type"].as_str() {
        content_for(t, &m["content"], &cp)?;
    }
    Ok(m)
}

/// `event.json`: a sequenced event.
pub fn event(v: &Value, p: &str) -> Check {
    let m = envelope(v, p)?;
    required(m, p, &["depth", "eventId"])?;
    required(
        m["signatures"].as_object().expect("checked"),
        &at(p, "signatures"),
        &["origin", "host"],
    )
}

/// `proposed-event.json`: an event before sequencing.
pub fn proposed_event(v: &Value, p: &str) -> Check {
    let m = envelope(v, p)?;
    for key in ["depth", "eventId"] {
        if m.contains_key(key) {
            return fail(&at(p, key), "a proposed event has no depth or event ID");
        }
    }
    if m["signatures"].get("host").is_some() {
        return fail(
            &at(&at(p, "signatures"), "host"),
            "a proposed event has no host signature",
        );
    }
    Ok(())
}

/// `ephemeral.json`.
pub fn ephemeral(v: &Value, p: &str) -> Check {
    let m = object(v, p)?;
    required(m, p, &["type", "conversation", "sender", "content"])?;
    event_type(&m["type"], &at(p, "type"))?;
    conversation_id(&m["conversation"], &at(p, "conversation"))?;
    principal(&m["sender"], &at(p, "sender"))?;
    let cp = at(p, "content");
    let c = object(&m["content"], &cp)?;
    match m["type"].as_str() {
        Some("hail.receipt") => {
            required(c, &cp, &["eventId", "ts"])?;
            event_id(&c["eventId"], &at(&cp, "eventId"))?;
            ts(&c["ts"], &at(&cp, "ts"))
        }
        Some("hail.typing") => {
            required(c, &cp, &["typing"])?;
            boolean(&c["typing"], &at(&cp, "typing"))?;
            opt(c, &cp, "timeoutMs", |v, p| {
                integer(v, p, 0, 30_000).map(|_| ())
            })
        }
        Some("hail.task.progress") => {
            required(c, &cp, &["taskId"])?;
            task_id(&c["taskId"], &at(&cp, "taskId"))?;
            opt(c, &cp, "text", str_max(1024))?;
            opt(c, &cp, "percent", |v, p| number(v, p, 0.0, 100.0))
        }
        _ => Ok(()),
    }
}

/// `transaction.json`.
pub fn transaction(v: &Value, p: &str) -> Check {
    let m = object(v, p)?;
    required(m, p, &["origin", "originTs"])?;
    server_name(&m["origin"], &at(p, "origin"))?;
    ts(&m["originTs"], &at(p, "originTs"))?;
    if !m.contains_key("events") && !m.contains_key("ephemeral") {
        return fail(p, "needs events or ephemeral");
    }
    opt(m, p, "events", |v, p| {
        for (i, e) in array(v, p, 0, 50)?.iter().enumerate() {
            let ip = idx(p, i);
            if event(e, &ip).is_err() {
                proposed_event(e, &ip)?;
            }
        }
        Ok(())
    })?;
    opt(m, p, "ephemeral", |v, p| {
        for (i, e) in array(v, p, 0, 50)?.iter().enumerate() {
            ephemeral(e, &idx(p, i))?;
        }
        Ok(())
    })
}

/// `transaction-result.json`.
pub fn transaction_result(v: &Value, p: &str) -> Check {
    let m = object(v, p)?;
    required(m, p, &["results"])?;
    let rp = at(p, "results");
    for (i, r) in array(&m["results"], &rp, 0, usize::MAX)?.iter().enumerate() {
        let ip = idx(&rp, i);
        let o = object(r, &ip)?;
        if o.contains_key("eventId") {
            only(o, &ip, &["eventId"])?;
            event_id(&o["eventId"], &at(&ip, "eventId"))?;
        } else if o.contains_key("error") {
            only(o, &ip, &["error"])?;
            error_object(&o["error"], &at(&ip, "error"))?;
        } else {
            return fail(&ip, "needs eventId or error");
        }
    }
    Ok(())
}

/// `conversation-events.json`.
pub fn conversation_events(v: &Value, p: &str) -> Check {
    let m = object(v, p)?;
    required(m, p, &["conversation", "events", "next"])?;
    conversation_id(&m["conversation"], &at(p, "conversation"))?;
    let ep = at(p, "events");
    for (i, e) in array(&m["events"], &ep, 0, 500)?.iter().enumerate() {
        event(e, &idx(&ep, i))?;
    }
    if !m["next"].is_null() {
        integer(&m["next"], &at(p, "next"), 0, i128::MAX)?;
    }
    Ok(())
}

/// `conversation-state.json`.
pub fn conversation_state(v: &Value, p: &str) -> Check {
    let m = object(v, p)?;
    required(m, p, &["conversation", "depth", "state"])?;
    conversation_id(&m["conversation"], &at(p, "conversation"))?;
    integer(&m["depth"], &at(p, "depth"), 0, i128::MAX)?;
    let sp = at(p, "state");
    for (i, e) in array(&m["state"], &sp, 0, usize::MAX)?.iter().enumerate() {
        event(e, &idx(&sp, i))?;
    }
    Ok(())
}

/// `knock.json`.
pub fn knock(v: &Value, p: &str) -> Check {
    let m = object(v, p)?;
    let keys = [
        "from",
        "to",
        "onBehalfOf",
        "reason",
        "requestedScopes",
        "expiresTs",
    ];
    required(
        m,
        p,
        &["from", "to", "reason", "requestedScopes", "expiresTs"],
    )?;
    only(m, p, &keys)?;
    principal(&m["from"], &at(p, "from"))?;
    principal(&m["to"], &at(p, "to"))?;
    opt(m, p, "onBehalfOf", principal)?;
    string(&m["reason"], &at(p, "reason"), 1, 1000)?;
    let sp = at(p, "requestedScopes");
    let list = array(&m["requestedScopes"], &sp, 1, 20)?;
    unique(list, &sp)?;
    for (i, s) in list.iter().enumerate() {
        scope(s, &idx(&sp, i))?;
    }
    ts(&m["expiresTs"], &at(p, "expiresTs"))
}

/// `knock-status.json`.
pub fn knock_status(v: &Value, p: &str) -> Check {
    let m = object(v, p)?;
    let keys = [
        "knockId",
        "status",
        "answer",
        "grantId",
        "grantedScopes",
        "conversation",
    ];
    required(m, p, &["knockId", "status"])?;
    only(m, p, &keys)?;
    opaque(&m["knockId"], &at(p, "knockId"))?;
    one_of(
        &m["status"],
        &at(p, "status"),
        &["pending", "accepted", "declined", "expired"],
    )?;
    opt(m, p, "answer", |v, p| {
        one_of(v, p, &["accept", "acceptModified", "acceptOnce", "decline"])
    })?;
    opt(m, p, "grantId", grant_id)?;
    opt(m, p, "grantedScopes", |v, p| {
        let list = array(v, p, 0, usize::MAX)?;
        unique(list, p)?;
        for (i, s) in list.iter().enumerate() {
            scope(s, &idx(p, i))?;
        }
        Ok(())
    })?;
    opt(m, p, "conversation", conversation_id)?;
    let has = |k: &str| m.contains_key(k);
    match m["status"].as_str() {
        Some("accepted") => {
            required(m, p, &["answer", "grantedScopes"])?;
            one_of(
                &m["answer"],
                &at(p, "answer"),
                &["accept", "acceptModified", "acceptOnce"],
            )
        }
        Some("declined") => {
            opt(m, p, "answer", |v, p| one_of(v, p, &["decline"]))?;
            if has("grantId") || has("grantedScopes") {
                return fail(p, "a declined knock has no grant");
            }
            Ok(())
        }
        _ => {
            if has("answer") || has("grantId") || has("grantedScopes") {
                return fail(p, "a pending or expired knock has no answer or grant");
            }
            Ok(())
        }
    }
}

fn is_hhmm(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 5
        && b[2] == b':'
        && matches!(b[0], b'0'..=b'2')
        && b[1].is_ascii_digit()
        && (b[0] != b'2' || b[1] <= b'3')
        && matches!(b[3], b'0'..=b'5')
        && b[4].is_ascii_digit()
}

fn is_tz(s: &str) -> bool {
    let mut segments = s.split('/');
    let first = segments.next().unwrap_or_default();
    !first.is_empty()
        && first.bytes().all(|c| c.is_ascii_alphabetic() || c == b'_')
        && segments.all(|seg| {
            !seg.is_empty()
                && seg
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'+' | b'-'))
        })
}

/// `grant.json`.
pub fn grant(v: &Value, p: &str) -> Check {
    let m = object(v, p)?;
    required(
        m,
        p,
        &[
            "grantId",
            "issuer",
            "grantee",
            "agent",
            "scopes",
            "createdTs",
        ],
    )?;
    grant_id(&m["grantId"], &at(p, "grantId"))?;
    principal(&m["issuer"], &at(p, "issuer"))?;
    principal(&m["grantee"], &at(p, "grantee"))?;
    principal(&m["agent"], &at(p, "agent"))?;
    let sp = at(p, "scopes");
    for (i, s) in array(&m["scopes"], &sp, 1, usize::MAX)?.iter().enumerate() {
        let ip = idx(&sp, i);
        let o = object(s, &ip)?;
        required(o, &ip, &["scope", "approval"])?;
        only(o, &ip, &["scope", "approval"])?;
        scope(&o["scope"], &at(&ip, "scope"))?;
        one_of(
            &o["approval"],
            &at(&ip, "approval"),
            &["auto", "ask", "notify"],
        )?;
    }
    opt(m, p, "constraints", |v, p| {
        let c = object(v, p)?;
        only(
            c,
            p,
            &[
                "expiresTs",
                "maxTasksPerDay",
                "maxTurnsPerConversation",
                "maxCost",
                "activeHours",
            ],
        )?;
        opt(c, p, "expiresTs", ts)?;
        opt(c, p, "maxTasksPerDay", ts)?;
        opt(c, p, "maxTurnsPerConversation", |v, p| {
            integer(v, p, 1, 30).map(|_| ())
        })?;
        opt(c, p, "maxCost", |v, p| {
            let o = object(v, p)?;
            required(o, p, &["amount", "currency", "per"])?;
            only(o, p, &["amount", "currency", "per"])?;
            string_with(
                &o["amount"],
                &at(p, "amount"),
                "a decimal amount",
                is_amount,
            )?;
            string_with(
                &o["currency"],
                &at(p, "currency"),
                "a currency code",
                is_currency,
            )?;
            one_of(&o["per"], &at(p, "per"), &["task", "day", "month"])
        })?;
        opt(c, p, "activeHours", |v, p| {
            let o = object(v, p)?;
            required(o, p, &["tz", "from", "to"])?;
            only(o, p, &["tz", "from", "to"])?;
            string_with(&o["tz"], &at(p, "tz"), "an IANA time zone name", is_tz)?;
            string_with(&o["from"], &at(p, "from"), "HH:MM", is_hhmm)?;
            string_with(&o["to"], &at(p, "to"), "HH:MM", is_hhmm)
        })
    })?;
    ts(&m["createdTs"], &at(p, "createdTs"))?;
    opt(m, p, "revokedTs", ts)
}

fn key_map(v: &Value, p: &str, min: usize, each: impl Fn(&Value, &str) -> Check) -> Check {
    let m = object(v, p)?;
    if m.len() < min {
        return fail(p, format!("must have at least {min} members"));
    }
    for (k, item) in m {
        let ip = at(p, k);
        if !KeyId::is_valid(k) {
            return fail(&ip, "member name must be a key ID");
        }
        each(item, &ip)?;
    }
    Ok(())
}

/// `keys.json`.
pub fn keys(v: &Value, p: &str) -> Check {
    let m = object(v, p)?;
    required(
        m,
        p,
        &["serverName", "verifyKeys", "validUntilTs", "signatures"],
    )?;
    server_name(&m["serverName"], &at(p, "serverName"))?;
    key_map(&m["verifyKeys"], &at(p, "verifyKeys"), 1, |v, p| {
        let o = object(v, p)?;
        required(o, p, &["key"])?;
        b64url_key(&o["key"], &at(p, "key"))
    })?;
    opt(m, p, "oldVerifyKeys", |v, p| {
        key_map(v, p, 0, |v, p| {
            let o = object(v, p)?;
            required(o, p, &["key"])?;
            b64url_key(&o["key"], &at(p, "key"))?;
            opt(o, p, "expiredTs", ts)?;
            opt(o, p, "revokedTs", ts)?;
            if !o.contains_key("expiredTs") && !o.contains_key("revokedTs") {
                return fail(p, "an old key needs expiredTs or revokedTs");
            }
            Ok(())
        })
    })?;
    ts(&m["validUntilTs"], &at(p, "validUntilTs"))?;
    key_map(&m["signatures"], &at(p, "signatures"), 1, b64url_sig)
}

/// `handle-update.json`.
pub fn handle_update(v: &Value, p: &str) -> Check {
    let m = object(v, p)?;
    let keys = ["principalId", "handle", "previousHandle", "changedTs"];
    required(m, p, &keys)?;
    only(m, p, &keys)?;
    principal(&m["principalId"], &at(p, "principalId"))?;
    handle(&m["handle"], &at(p, "handle"))?;
    handle(&m["previousHandle"], &at(p, "previousHandle"))?;
    ts(&m["changedTs"], &at(p, "changedTs"))
}

/// `resolve.json`.
pub fn resolve(v: &Value, p: &str) -> Check {
    let m = object(v, p)?;
    required(
        m,
        p,
        &[
            "handle",
            "handleChangedTs",
            "principalId",
            "kind",
            "cardUrl",
        ],
    )?;
    handle(&m["handle"], &at(p, "handle"))?;
    ts(&m["handleChangedTs"], &at(p, "handleChangedTs"))?;
    principal(&m["principalId"], &at(p, "principalId"))?;
    one_of(&m["kind"], &at(p, "kind"), &["person", "agent", "service"])?;
    string_with(&m["cardUrl"], &at(p, "cardUrl"), "an https URL", |s| {
        s.starts_with("https://")
    })
}

/// `server.json`.
pub fn server(v: &Value, p: &str) -> Check {
    let m = object(v, p)?;
    required(
        m,
        p,
        &[
            "serverName",
            "software",
            "specVersions",
            "conversationVersions",
        ],
    )?;
    server_name(&m["serverName"], &at(p, "serverName"))?;
    let sp = at(p, "software");
    let s = object(&m["software"], &sp)?;
    required(s, &sp, &["name", "version"])?;
    str_any(&s["name"], &at(&sp, "name"))?;
    str_any(&s["version"], &at(&sp, "version"))?;
    let digits = |t: &str| !t.is_empty() && t.bytes().all(|c| c.is_ascii_digit());
    let vp = at(p, "specVersions");
    for (i, item) in array(&m["specVersions"], &vp, 1, usize::MAX)?
        .iter()
        .enumerate()
    {
        string_with(item, &idx(&vp, i), "MAJOR.MINOR", |s| {
            s.split_once('.')
                .is_some_and(|(a, b)| digits(a) && digits(b))
        })?;
    }
    let cp = at(p, "conversationVersions");
    for (i, item) in array(&m["conversationVersions"], &cp, 1, usize::MAX)?
        .iter()
        .enumerate()
    {
        string_with(item, &idx(&cp, i), "digits", digits)?;
    }
    opt(m, p, "extensions", |v, p| {
        let list = array(v, p, 0, usize::MAX)?;
        unique(list, p)?;
        for (i, item) in list.iter().enumerate() {
            string_with(item, &idx(p, i), "an https URI", |s| {
                s.strip_prefix("https://")
                    .is_some_and(|rest| !rest.is_empty() && !rest.chars().any(char::is_whitespace))
            })?;
        }
        Ok(())
    })?;
    opt(m, p, "organization", |v, p| {
        let list = array(v, p, 0, usize::MAX)?;
        unique(list, p)?;
        for (i, item) in list.iter().enumerate() {
            server_name(item, &idx(p, i))?;
        }
        Ok(())
    })
}

/// `well-known.json`.
pub fn well_known(v: &Value, p: &str) -> Check {
    let m = object(v, p)?;
    required(m, p, &["hail.server"])?;
    server_name(&m["hail.server"], &at(p, "hail.server"))
}

/// `card-extension.json`.
pub fn card_extension(v: &Value, p: &str) -> Check {
    let m = object(v, p)?;
    required(m, p, &["uri", "params"])?;
    if m["uri"] != EXTENSION_URI {
        return fail(&at(p, "uri"), format!("must be {EXTENSION_URI}"));
    }
    opt(m, p, "description", str_any)?;
    opt(m, p, "required", boolean)?;
    let pp = at(p, "params");
    let params = object(&m["params"], &pp)?;
    required(
        params,
        &pp,
        &[
            "principalId",
            "handle",
            "handleChangedTs",
            "kind",
            "contactPolicy",
        ],
    )?;
    ts(&params["handleChangedTs"], &at(&pp, "handleChangedTs"))?;
    principal(&params["principalId"], &at(&pp, "principalId"))?;
    handle(&params["handle"], &at(&pp, "handle"))?;
    one_of(
        &params["kind"],
        &at(&pp, "kind"),
        &["person", "agent", "service"],
    )?;
    opt(params, &pp, "owner", principal)?;
    one_of(
        &params["contactPolicy"],
        &at(&pp, "contactPolicy"),
        &["owner", "organization", "contacts", "knock", "open"],
    )?;
    opt(params, &pp, "publicSkills", |v, p| {
        let list = array(v, p, 0, usize::MAX)?;
        unique(list, p)?;
        for (i, item) in list.iter().enumerate() {
            skill_id(item, &idx(p, i))?;
        }
        Ok(())
    })?;
    opt(params, &pp, "badge", |v, p| {
        one_of(v, p, &["verified", "card-only", "local"])
    })?;
    if params["kind"] == "agent" {
        required(params, &pp, &["owner"])?;
    }
    Ok(())
}

/// `agent-card.json`: the parts of an A2A v1.0 card Hail relies on.
pub fn agent_card(v: &Value, p: &str) -> Check {
    let m = object(v, p)?;
    required(
        m,
        p,
        &[
            "name",
            "description",
            "supportedInterfaces",
            "version",
            "capabilities",
            "defaultInputModes",
            "defaultOutputModes",
            "skills",
        ],
    )?;
    for key in ["name", "description", "version"] {
        str_any(&m[key], &at(p, key))?;
    }
    let ip = at(p, "supportedInterfaces");
    for (i, item) in array(&m["supportedInterfaces"], &ip, 1, usize::MAX)?
        .iter()
        .enumerate()
    {
        let ep = idx(&ip, i);
        let o = object(item, &ep)?;
        required(o, &ep, &["url", "protocolBinding", "protocolVersion"])?;
        for key in ["url", "protocolBinding", "protocolVersion"] {
            str_any(&o[key], &at(&ep, key))?;
        }
    }
    let cp = at(p, "capabilities");
    let caps = object(&m["capabilities"], &cp)?;
    required(caps, &cp, &["extensions"])?;
    let xp = at(&cp, "extensions");
    let list = array(&caps["extensions"], &xp, 0, usize::MAX)?;
    let matching = list
        .iter()
        .filter(|e| card_extension(e, "").is_ok())
        .count();
    if matching != 1 {
        return fail(&xp, "must contain exactly one valid Hail extension");
    }
    str_list(&m["defaultInputModes"], &at(p, "defaultInputModes"))?;
    str_list(&m["defaultOutputModes"], &at(p, "defaultOutputModes"))?;
    let kp = at(p, "skills");
    for (i, item) in array(&m["skills"], &kp, 0, usize::MAX)?.iter().enumerate() {
        let ep = idx(&kp, i);
        let o = object(item, &ep)?;
        required(o, &ep, &["id", "name", "description", "tags"])?;
        for key in ["id", "name", "description"] {
            str_any(&o[key], &at(&ep, key))?;
        }
        str_list(&o["tags"], &at(&ep, "tags"))?;
    }
    opt(m, p, "signatures", |v, p| {
        let b64 = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        };
        for (i, item) in array(v, p, 0, usize::MAX)?.iter().enumerate() {
            let ep = idx(p, i);
            let o = object(item, &ep)?;
            required(o, &ep, &["protected", "signature"])?;
            string_with(&o["protected"], &at(&ep, "protected"), "base64url", b64)?;
            string_with(&o["signature"], &at(&ep, "signature"), "base64url", b64)?;
            opt(o, &ep, "header", obj_any)?;
        }
        Ok(())
    })
}
