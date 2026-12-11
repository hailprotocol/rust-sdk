//! The axum router: `/.well-known/hail/server`, `/_hail/federation/v1/*` and
//! the A2A entry point `/_hail/a2a/v1/{principalId}`.

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{OriginalUri, Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use hailprotocol_core::{ErrorBody, ErrorCode, ServerName, WELL_KNOWN_PATH};
use serde::Serialize;
use serde_json::{Value, json};

use crate::homeserver::{Homeserver, fail};

/// Largest transaction body (spec/09 Section 2).
pub const MAX_BODY: usize = 1024 * 1024;

fn ok<T: Serialize>(status: StatusCode, value: &T) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::to_vec(value).expect("serializes"),
    )
        .into_response()
}

fn error(body: ErrorBody) -> Response {
    let status = StatusCode::from_u16(body.http_status()).unwrap_or(StatusCode::BAD_REQUEST);
    let mut response = ok(status, &body);
    if let Some(ms) = body.retry_after_ms {
        let secs = ms.div_ceil(1000).to_string();
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, secs.parse().expect("digits"));
    }
    response
}

fn reply<T: Serialize>(status: StatusCode, result: Result<T, ErrorBody>) -> Response {
    match result {
        Ok(v) => ok(status, &v),
        Err(e) => error(e),
    }
}

struct Signed {
    origin: ServerName,
}

fn host_of(headers: &HeaderMap, hs: &Homeserver) -> String {
    headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .map_or_else(|| hs.config().api_host.clone(), str::to_owned)
}

async fn signed(
    hs: &Homeserver,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Signed, Response> {
    let path = uri.path_and_query().map_or(uri.path(), |p| p.as_str());
    hs.authenticate(method.as_str(), &host_of(headers, hs), path, headers, body)
        .await
        .map(|origin| Signed { origin })
        .map_err(error)
}

fn parse_json(body: &[u8]) -> Result<Value, Response> {
    serde_json::from_slice(body).map_err(|e| error(fail(ErrorCode::BadRequest, e.to_string())))
}

type Hs = State<Arc<Homeserver>>;

async fn well_known(State(hs): Hs) -> Response {
    let mut response = ok(
        StatusCode::OK,
        &json!({ "hail.server": hs.config().api_host }),
    );
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        "max-age=86400".parse().expect("ascii"),
    );
    response
}

async fn server(State(hs): Hs) -> Response {
    ok(StatusCode::OK, &hs.server_info())
}

async fn keys(State(hs): Hs) -> Response {
    ok(StatusCode::OK, &hs.keys_document())
}

async fn resolve(
    State(hs): Hs,
    Path(handle): Path<String>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let s = match signed(&hs, &method, &uri, &headers, &body).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    reply(StatusCode::OK, hs.answer_resolve(&handle, &s.origin))
}

async fn card(
    State(hs): Hs,
    Path(principal): Path<String>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // Signature is optional; a bad one is still an error.
    let origin = if headers.contains_key("signature") {
        match signed(&hs, &method, &uri, &headers, &body).await {
            Ok(s) => Some(s.origin),
            Err(r) => return r,
        }
    } else {
        None
    };
    reply(StatusCode::OK, hs.answer_card(&principal, origin.as_ref()))
}

async fn handle_update(
    State(hs): Hs,
    Path(principal): Path<String>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let s = match signed(&hs, &method, &uri, &headers, &body).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let value = match parse_json(&body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    reply(
        StatusCode::OK,
        hs.receive_handle_update(&s.origin, &principal, &value),
    )
}

async fn knock(
    State(hs): Hs,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let s = match signed(&hs, &method, &uri, &headers, &body).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let value = match parse_json(&body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    reply(
        StatusCode::ACCEPTED,
        hs.receive_knock(&s.origin, &value).await,
    )
}

async fn knock_status(
    State(hs): Hs,
    Path(id): Path<String>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let s = match signed(&hs, &method, &uri, &headers, &body).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    reply(StatusCode::OK, hs.answer_knock_status(&s.origin, &id))
}

fn txn_id_ok(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'~' | b'-'))
}

async fn send(
    State(hs): Hs,
    Path(txn): Path<String>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if body.len() > MAX_BODY {
        return error(fail(ErrorCode::TooLarge, "Body over 1 MiB"));
    }
    let s = match signed(&hs, &method, &uri, &headers, &body).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !txn_id_ok(&txn) {
        return error(fail(
            ErrorCode::BadRequest,
            "txnId must be 1 to 64 of A-Z a-z 0-9 . _ ~ -",
        ));
    }
    let value = match parse_json(&body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    reply(
        StatusCode::OK,
        hs.receive_transaction(&s.origin, &txn, &value).await,
    )
}

#[derive(serde::Deserialize)]
struct Page {
    from: Option<u64>,
    limit: Option<u64>,
}

async fn events(
    State(hs): Hs,
    Path(id): Path<String>,
    Query(page): Query<Page>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let s = match signed(&hs, &method, &uri, &headers, &body).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    reply(
        StatusCode::OK,
        hs.answer_events(
            &s.origin,
            &id,
            page.from.unwrap_or(0),
            page.limit.unwrap_or(100),
        ),
    )
}

async fn state(
    State(hs): Hs,
    Path(id): Path<String>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let s = match signed(&hs, &method, &uri, &headers, &body).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    reply(StatusCode::OK, hs.answer_state(&s.origin, &id))
}

async fn media(
    State(hs): Hs,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = signed(&hs, &method, &uri, &headers, &body).await {
        return r;
    }
    // This crate keeps no files yet.
    error(fail(ErrorCode::NotFound, "Not found"))
}

async fn a2a(
    State(hs): Hs,
    Path(principal): Path<String>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // A request that claims to come from a Hail server must prove it; it never
    // falls back to a bare caller (spec/10 Section 3.1).
    if (headers.contains_key("hail-origin") || headers.contains_key("signature"))
        && let Err(r) = signed(&hs, &method, &uri, &headers, &body).await
    {
        return r;
    }
    let value = match parse_json(&body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    reply(StatusCode::OK, hs.a2a_send(&principal, &value))
}

async fn not_found() -> Response {
    error(fail(ErrorCode::NotFound, "Not found"))
}

/// The router of a homeserver. Serve it on the API host over HTTPS; serve
/// [`well_known_router`] on the server name if the two differ.
pub fn router(hs: Arc<Homeserver>) -> Router {
    let api = Router::new()
        .route("/server", get(server))
        .route("/keys", get(keys))
        .route("/resolve/{handle}", get(resolve))
        .route("/principals/{principal}/card", get(card))
        .route("/principals/{principal}/handle", post(handle_update))
        .route("/knock", post(knock))
        .route("/knock/{id}", get(knock_status))
        .route("/send/{txn}", put(send))
        .route("/conversations/{id}/events", get(events))
        .route("/conversations/{id}/state", get(state))
        .route("/media/{server}/{id}", get(media));
    Router::new()
        .route(WELL_KNOWN_PATH, get(well_known))
        .nest(hailprotocol_core::FEDERATION_PREFIX, api)
        .route("/_hail/a2a/v1/{principal}", post(a2a))
        .fallback(not_found)
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY + 1))
        .with_state(hs)
}

/// Only `/.well-known/hail/server`, for the server name host when the API
/// lives on another host.
pub fn well_known_router(hs: Arc<Homeserver>) -> Router {
    Router::new()
        .route(WELL_KNOWN_PATH, get(well_known))
        .fallback(not_found)
        .with_state(hs)
}
