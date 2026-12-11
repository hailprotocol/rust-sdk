//! Signed federation requests (spec/09).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use hailprotocol_core::card::{AgentCard, HailParams};
use hailprotocol_core::keys::{ServerKeys, SigningKey};
use hailprotocol_core::wire::{
    ConversationEvents, ConversationState, HandleUpdate, Knock, KnockStatus, Resolve, ServerInfo,
    Transaction, TransactionResult,
};
use hailprotocol_core::{
    ConversationId, ErrorBody, ErrorCode, FEDERATION_PREFIX, Handle, Opaque, PrincipalId,
    ServerName,
};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::de::DeserializeOwned;

use crate::discovery::Discovery;
use crate::error::ClientError;
use crate::net::{Clock, Http, HttpRequest, HttpResponse};

/// Everything but RFC 3986 unreserved characters is encoded.
const PATH: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Percent encodes one path segment (`@` becomes `%40`, `:` becomes `%3A`).
pub fn encode_path(segment: &str) -> String {
    utf8_percent_encode(segment, PATH).to_string()
}

/// Longest time a handle to principal mapping is kept (spec/04 Section 2).
pub const RESOLVE_CACHE_MS: u64 = 60 * 60 * 1000;

/// A homeserver's client for the federation API of other servers.
pub struct Client {
    key: SigningKey,
    http: Arc<dyn Http>,
    discovery: Arc<Discovery>,
    clock: Arc<dyn Clock>,
    keys: Mutex<HashMap<ServerName, ServerKeys>>,
    resolved: Mutex<HashMap<Handle, (Resolve, u64)>>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

fn decode<T: DeserializeOwned>(answer: &HttpResponse) -> Result<T, ClientError> {
    serde_json::from_slice(&answer.body).map_err(|e| ClientError::BadAnswer(e.to_string()))
}

fn remote_error(answer: &HttpResponse) -> ClientError {
    let body = serde_json::from_slice::<ErrorBody>(&answer.body).unwrap_or_else(|_| {
        ErrorBody::new(
            hailprotocol_core::ErrorCode::Other("X_UNPARSED_ERROR".into()),
            String::from_utf8_lossy(&answer.body)
                .chars()
                .take(200)
                .collect::<String>(),
        )
    });
    ClientError::Remote {
        status: answer.status,
        body,
    }
}

impl Client {
    /// A client that signs with `key`.
    pub fn new(
        key: SigningKey,
        http: Arc<dyn Http>,
        discovery: Arc<Discovery>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            key,
            http,
            discovery,
            clock,
            keys: Mutex::new(HashMap::new()),
            resolved: Mutex::new(HashMap::new()),
        }
    }

    /// This server's name.
    pub fn server_name(&self) -> &ServerName {
        self.key.server()
    }

    /// The discovery in use.
    pub fn discovery(&self) -> &Discovery {
        &self.discovery
    }

    /// Sends a request to `server` and returns the raw answer.
    ///
    /// `path` is relative to `/_hail/federation/v1/` and already encoded.
    /// Signed requests carry the five headers of spec/05 Section 3, with
    /// `Hail-Destination` set to the server name, not the delegated host.
    pub async fn request(
        &self,
        server: &ServerName,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
        signed: bool,
    ) -> Result<HttpResponse, ClientError> {
        let target = self.discovery.locate(server).await?;
        let url = format!("{}{FEDERATION_PREFIX}/{path}", target.base_url());
        let body = body.unwrap_or_default();
        let mut headers = vec![("Accept".to_owned(), "application/json".to_owned())];
        if !body.is_empty() {
            headers.push(("Content-Type".into(), "application/json".into()));
        }
        if signed {
            let now_s = self.clock.now_ms() / 1000;
            let signed =
                hailprotocol_signature::sign_request(&self.key, method, &url, server, &body, now_s);
            headers.extend(signed.pairs().map(|(n, v)| (n.to_owned(), v.to_owned())));
        }
        self.http
            .send(HttpRequest {
                method: method.into(),
                url,
                headers,
                body,
            })
            .await
            .map_err(ClientError::Transport)
    }

    async fn call<T: DeserializeOwned>(
        &self,
        server: &ServerName,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
        signed: bool,
    ) -> Result<T, ClientError> {
        let answer = self.request(server, method, path, body, signed).await?;
        if (200..300).contains(&answer.status) {
            decode(&answer)
        } else {
            Err(remote_error(&answer))
        }
    }

    /// `GET server`.
    pub async fn server_info(&self, server: &ServerName) -> Result<ServerInfo, ClientError> {
        self.call(server, "GET", "server", None, false).await
    }

    /// The verified key document of `server`, from cache until `validUntilTs`.
    pub async fn keys(&self, server: &ServerName) -> Result<ServerKeys, ClientError> {
        let now = self.clock.now_ms();
        if let Some(doc) = self.keys.lock().expect("keys").get(server)
            && now <= doc.valid_until_ts
        {
            return Ok(doc.clone());
        }
        let doc: ServerKeys = self.call(server, "GET", "keys", None, false).await?;
        doc.verify(server, now)?;
        self.keys
            .lock()
            .expect("keys")
            .insert(server.clone(), doc.clone());
        Ok(doc)
    }

    /// Drops a cached key document, so the next use fetches it again.
    pub fn forget_keys(&self, server: &ServerName) {
        self.keys.lock().expect("keys").remove(server);
    }

    /// `GET resolve/{handle}`, cached for at most an hour. A moved handle is
    /// [`ClientError::Remote`] with `HAIL_HANDLE_MOVED` and the new handle in
    /// the body field `handle`; a new handle on another server, or the same
    /// handle, is treated as `HAIL_NOT_FOUND` (spec/04 Section 2). Errors are
    /// never cached.
    pub async fn resolve(&self, handle: &Handle) -> Result<Resolve, ClientError> {
        let now = self.clock.now_ms();
        {
            let mut cache = self.resolved.lock().expect("resolve");
            if let Some((answer, until)) = cache.get(handle) {
                if now < *until {
                    return Ok(answer.clone());
                }
                cache.remove(handle);
            }
        }
        let server = handle.server_name();
        let path = format!("resolve/{}", encode_path(handle.as_str()));
        let answer: Resolve = match self.call(&server, "GET", &path, None, true).await {
            Ok(a) => a,
            Err(ClientError::Remote { body, .. }) if body.code == ErrorCode::HandleMoved => {
                let moved_to = body
                    .extra
                    .get("handle")
                    .and_then(|v| v.as_str())
                    .and_then(|s| Handle::parse(s).ok());
                return match moved_to {
                    Some(h) if h.server_name() == server && &h != handle => {
                        Err(ClientError::Remote { status: 410, body })
                    }
                    _ => Err(ClientError::Remote {
                        status: 404,
                        body: ErrorBody::new(ErrorCode::NotFound, "Not found"),
                    }),
                };
            }
            Err(e) => return Err(e),
        };
        if &answer.handle != handle || answer.principal_id.server_name() != handle.server_name() {
            return Err(ClientError::BadAnswer(
                "resolve answer names another principal".into(),
            ));
        }
        self.resolved
            .lock()
            .expect("resolve")
            .insert(handle.clone(), (answer.clone(), now + RESOLVE_CACHE_MS));
        Ok(answer)
    }

    /// Drops the cached `resolve` answer of `handle`.
    pub fn forget(&self, handle: &Handle) {
        self.resolved.lock().expect("resolve").remove(handle);
    }

    /// Drops every cached `resolve` answer that names `principal`.
    pub fn forget_principal(&self, principal: &PrincipalId) {
        self.resolved
            .lock()
            .expect("resolve")
            .retain(|_, (answer, _)| &answer.principal_id != principal);
    }

    /// `POST principals/{id}/handle` (spec/09 Section 6).
    pub async fn handle_update(
        &self,
        server: &ServerName,
        update: &HandleUpdate,
    ) -> Result<(), ClientError> {
        let body = serde_json::to_vec(update).expect("handle update serializes");
        let path = format!(
            "principals/{}/handle",
            encode_path(update.principal_id.as_str())
        );
        let _: serde_json::Value = self.call(server, "POST", &path, Some(body), true).await?;
        Ok(())
    }

    /// `GET principals/{id}/card`, signed, and checked against the server key.
    pub async fn card(
        &self,
        principal: &PrincipalId,
    ) -> Result<(AgentCard, HailParams), ClientError> {
        let server = principal.server_name();
        let path = format!("principals/{}/card", encode_path(principal.as_str()));
        let card: AgentCard = self.call(&server, "GET", &path, None, true).await?;
        let keys = self.keys(&server).await?;
        let params = card.verify(&keys, self.clock.now_ms())?;
        if &params.principal_id != principal {
            return Err(ClientError::BadAnswer(
                "card names another principal".into(),
            ));
        }
        Ok((card, params))
    }

    /// `POST knock` on the server of `knock.to`.
    pub async fn knock(&self, knock: &Knock) -> Result<KnockStatus, ClientError> {
        let body = serde_json::to_vec(knock).expect("knock serializes");
        self.call(&knock.to.server_name(), "POST", "knock", Some(body), true)
            .await
    }

    /// `GET knock/{knockId}`.
    pub async fn knock_status(
        &self,
        server: &ServerName,
        knock_id: &Opaque,
    ) -> Result<KnockStatus, ClientError> {
        let path = format!("knock/{}", encode_path(knock_id.as_str()));
        self.call(server, "GET", &path, None, true).await
    }

    /// `PUT send/{txnId}`.
    pub async fn send(
        &self,
        server: &ServerName,
        txn_id: &str,
        transaction: &Transaction,
    ) -> Result<TransactionResult, ClientError> {
        let body = serde_json::to_vec(transaction).expect("transaction serializes");
        let path = format!("send/{}", encode_path(txn_id));
        self.call(server, "PUT", &path, Some(body), true).await
    }

    /// `GET conversations/{id}/events?from=&limit=` on the conversation host.
    pub async fn events(
        &self,
        conversation: &ConversationId,
        from: u64,
        limit: u32,
    ) -> Result<ConversationEvents, ClientError> {
        let path = format!(
            "conversations/{}/events?from={from}&limit={limit}",
            encode_path(conversation.as_str())
        );
        self.call(&conversation.server_name(), "GET", &path, None, true)
            .await
    }

    /// `GET conversations/{id}/state` on the conversation host.
    pub async fn state(
        &self,
        conversation: &ConversationId,
    ) -> Result<ConversationState, ClientError> {
        let path = format!("conversations/{}/state", encode_path(conversation.as_str()));
        self.call(&conversation.server_name(), "GET", &path, None, true)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_encoding_matches_the_vector() {
        assert_eq!(
            encode_path("@jeamxn.assistant:example.com"),
            "%40jeamxn.assistant%3Aexample.com"
        );
        assert_eq!(encode_path("!~01M9:example.com"), "%21~01M9%3Aexample.com");
    }
}
