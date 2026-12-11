//! The homeserver: identity, access control in the order of spec/08
//! Section 1, conversation hosting with the second signature, knocks, grants,
//! budgets and the owner actions that answer them.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use hailprotocol_client::{Client, ClientError, Clock, Discovery, Dns, Http, encode_path};
use hailprotocol_core::card::{AgentCard, CardExtension, HailParams};
use hailprotocol_core::chain::Chain;
use hailprotocol_core::content::{
    self, Artifact, AuthReason, Budget, ConversationKind, Create, Member, Membership, Part,
    TaskRequest, TaskState, TaskStatus,
};
use hailprotocol_core::event::{Event, Role};
use hailprotocol_core::keys::{OldVerifyKey, ServerKeys, SigningKey};
use hailprotocol_core::schema;
use hailprotocol_core::wire::{
    Approval, Constraints, ContactPolicy, ConversationEvents, ConversationState, Grant, GrantScope,
    HandleUpdate, Knock, KnockAnswer, KnockState, KnockStatus, PrincipalKind, Resolve, SendResult,
    ServerInfo, Software, Transaction, TransactionResult,
};
use hailprotocol_core::{
    CONVERSATION_VERSION, ConversationId, ErrorBody, ErrorCode, EventId, FEDERATION_PREFIX,
    GrantId, Handle, Opaque, PrincipalId, SPEC_VERSION, Scope, ServerName, SkillId, TaskId,
};
use hailprotocol_signature::{Incoming, NonceStore, precheck};
use serde_json::{Map, Value, json};

use crate::agent::{Agent, TaskInput};
use crate::store::{
    BlockTarget, Conversation, GrantRecord, HandleRename, KnockRecord, MergeRecord, MergeState,
    PeerHandle, Principal, SkillDef, Store, TaskRecord,
};

/// Automatic turns per conversation (spec/08 Section 6).
pub const MAX_TURNS: u64 = 30;
/// Knocks per day for one pair of `from` and `to`.
pub const KNOCKS_PER_PAIR_PER_DAY: usize = 3;
/// Knocks per day from one origin server to this server.
pub const KNOCKS_PER_SERVER_PER_DAY: usize = 100;
const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// How long an old handle stays reserved after a rename (spec/02 Section 3).
pub const MOVED_HANDLE_MS: u64 = 90 * DAY_MS;
/// How far ahead of this clock a handle update may be (spec/09 Section 6).
pub const HANDLE_CLOCK_SKEW_MS: u64 = 60 * 1000;

/// Where a homeserver puts handle updates for other servers (spec/09
/// Section 6). An embedding server writes them to its outbox in the same
/// transaction as [`Store::rename_handle`]; a worker later calls
/// [`Homeserver::deliver_handle_now`] and retries. Without one, the
/// homeserver sends right away and only records failures.
pub trait HandleOutbox: Send + Sync + 'static {
    /// Queues one update for `server`.
    fn queue(&self, server: &ServerName, update: &HandleUpdate);
}
const WEEK_MS: u64 = 7 * DAY_MS;

/// Builds an error body.
pub fn fail(code: ErrorCode, message: impl Into<String>) -> ErrorBody {
    ErrorBody::new(code, message)
}

fn not_found() -> ErrorBody {
    // One body for missing and hidden, so contact policies do not leak (spec/04).
    fail(ErrorCode::NotFound, "Not found")
}

/// Errors of the local API.
#[derive(Debug, Clone, PartialEq)]
pub enum Error {
    /// A Hail error, from this server or another one.
    Hail(ErrorBody),
    /// Talking to another server failed before it answered with a Hail error.
    Client(ClientError),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Hail(b) => b.fmt(f),
            Self::Client(c) => c.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

impl Error {
    /// The Hail error code, if any.
    pub fn code(&self) -> Option<&ErrorCode> {
        match self {
            Self::Hail(b) => Some(&b.code),
            Self::Client(c) => c.code(),
        }
    }
}

impl From<ErrorBody> for Error {
    fn from(b: ErrorBody) -> Self {
        Self::Hail(b)
    }
}

impl From<ClientError> for Error {
    fn from(e: ClientError) -> Self {
        match e {
            ClientError::Remote { body, .. } => Self::Hail(body),
            other => Self::Client(other),
        }
    }
}

/// Configuration of a homeserver.
#[derive(Debug, Clone)]
pub struct Config {
    /// Server name used in identifiers, such as `example.com`.
    pub server_name: ServerName,
    /// Host (and port) that serves the federation API, such as `hail.example.com`.
    pub api_host: String,
    /// Current signing key.
    pub key: SigningKey,
    /// Retired keys and their `expiredTs`.
    pub old_keys: Vec<(SigningKey, u64)>,
    /// Software name and version for `GET server`.
    pub software: (String, String),
    /// Servers the operator lists as one organization.
    pub organization: Vec<ServerName>,
    /// Operator deny list (step 1).
    pub deny: Vec<ServerName>,
    /// Federation switch (step 1).
    pub federation: bool,
}

impl Config {
    /// A configuration with defaults for everything but the names and key.
    pub fn new(server_name: ServerName, api_host: impl Into<String>, key: SigningKey) -> Self {
        Self {
            server_name,
            api_host: api_host.into(),
            key,
            old_keys: Vec::new(),
            software: ("hailprotocol-rust".into(), env!("CARGO_PKG_VERSION").into()),
            organization: Vec::new(),
            deny: Vec::new(),
            federation: true,
        }
    }
}

/// How an owner answers a knock.
#[derive(Debug, Clone, PartialEq)]
pub struct OwnerAnswer {
    /// Answer.
    pub kind: OwnerAnswerKind,
    /// Scopes to grant; `None` grants what was asked.
    pub scopes: Option<Vec<Scope>>,
    /// Approval mode of every granted scope.
    pub approval: Approval,
    /// Limits.
    pub constraints: Option<Constraints>,
}

impl OwnerAnswer {
    /// `accept` with the given approval mode.
    pub fn accept(approval: Approval) -> Self {
        Self {
            kind: OwnerAnswerKind::Accept,
            scopes: None,
            approval,
            constraints: None,
        }
    }

    /// An answer of the given kind with automatic approval.
    pub fn of(kind: OwnerAnswerKind) -> Self {
        Self {
            kind,
            scopes: None,
            approval: Approval::Auto,
            constraints: None,
        }
    }
}

/// The five owner answers of spec/08 Section 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerAnswerKind {
    /// Grant what was asked.
    Accept,
    /// Grant less.
    AcceptModified,
    /// Grant for one task.
    AcceptOnce,
    /// Nothing.
    Decline,
    /// Nothing, and drop the sender from now on.
    Block,
}

/// Told when a `direct` conversation was merged into another (spec/06
/// Section 1.1): on the host right after it stored the merge tombstone, on a
/// participant right after it stored the one it received, under the
/// sequencing lock. Move what the server keeps about `merged` to `successor`;
/// the signed events stay as they are.
pub trait MergeHook: Send + Sync + 'static {
    /// `merged` now points at `successor`.
    fn merged(&self, merged: &ConversationId, successor: &ConversationId);
}

/// What [`Homeserver::merge_directs`] did for one pair.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MergeResult {
    /// The live `direct` conversation of the pair, if there is one.
    pub survivor: Option<ConversationId>,
    /// Conversations tombstoned here now.
    pub merged: Vec<ConversationId>,
    /// Conversations hosted here that wait for a task to end.
    pub waiting: Vec<ConversationId>,
}

/// Work to do after a sequencing step released the host lock.
enum After {
    FanOut(ConversationId, Vec<Event>),
    RunTask(ConversationId, TaskId),
    Merge(ConversationId),
    PerformHere(ConversationId, TaskId),
}

/// A Hail homeserver.
pub struct Homeserver {
    config: Config,
    store: Arc<dyn Store>,
    client: Client,
    clock: Arc<dyn Clock>,
    nonces: NonceStore,
    seq: tokio::sync::Mutex<()>,
    agents: Mutex<HashMap<PrincipalId, Arc<dyn Agent>>>,
    owners: Mutex<HashMap<PrincipalId, Option<PrincipalId>>>,
    approvals: Mutex<BTreeMap<TaskId, Waiting>>,
    failures: Mutex<Vec<String>>,
    handle_outbox: Mutex<Option<Arc<dyn HandleOutbox>>>,
    merge_hook: Mutex<Option<Arc<dyn MergeHook>>>,
}

impl std::fmt::Debug for Homeserver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Homeserver")
            .field("server_name", &self.config.server_name)
            .finish_non_exhaustive()
    }
}

/// How long a task waits for owner approval when the request sets no deadline (spec/07 Section 4, rule 6).
pub const APPROVAL_WAIT_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// A task waiting for owner approval.
#[derive(Debug, Clone)]
struct Waiting {
    conversation: ConversationId,
    until_ts: u64,
}

fn approval_of(grant: &Grant, skill: &SkillId) -> Approval {
    grant
        .scopes
        .iter()
        .find(|s| s.scope.as_skill() == Some(skill.as_str()))
        .map_or(Approval::Auto, |s| s.approval)
}

impl Homeserver {
    /// A homeserver over the given storage, transport, DNS and clock.
    pub fn new(
        config: Config,
        store: Arc<dyn Store>,
        http: Arc<dyn Http>,
        dns: Arc<dyn Dns>,
        clock: Arc<dyn Clock>,
    ) -> Arc<Self> {
        let discovery = Arc::new(Discovery::new(http.clone(), dns, clock.clone()));
        Self::with_discovery(config, store, http, discovery, clock)
    }

    /// Like [`Self::new`] with a prepared [`Discovery`] (for operator exceptions).
    pub fn with_discovery(
        config: Config,
        store: Arc<dyn Store>,
        http: Arc<dyn Http>,
        discovery: Arc<Discovery>,
        clock: Arc<dyn Clock>,
    ) -> Arc<Self> {
        let client = Client::new(config.key.clone(), http, discovery, clock.clone());
        Arc::new(Self {
            config,
            store,
            client,
            clock,
            nonces: NonceStore::new(),
            seq: tokio::sync::Mutex::new(()),
            agents: Mutex::new(HashMap::new()),
            owners: Mutex::new(HashMap::new()),
            approvals: Mutex::new(BTreeMap::new()),
            failures: Mutex::new(Vec::new()),
            handle_outbox: Mutex::new(None),
            merge_hook: Mutex::new(None),
        })
    }

    /// Server name.
    pub fn server_name(&self) -> &ServerName {
        &self.config.server_name
    }

    /// Client used for outgoing requests.
    pub fn client(&self) -> &Client {
        &self.client
    }

    /// Storage.
    pub fn store(&self) -> &Arc<dyn Store> {
        &self.store
    }

    /// Configuration.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Deliveries to other servers that failed (no retry queue in this crate).
    pub fn delivery_failures(&self) -> Vec<String> {
        self.failures.lock().expect("failures").clone()
    }

    fn now(&self) -> u64 {
        self.clock.now_ms()
    }

    fn is_local(&self, p: &PrincipalId) -> bool {
        &p.server_name() == self.server_name()
    }

    // ---- identity --------------------------------------------------------

    /// The key document, valid for 7 days from now.
    pub fn keys_document(&self) -> ServerKeys {
        let old: BTreeMap<_, _> = self
            .config
            .old_keys
            .iter()
            .map(|(k, expired)| {
                (
                    k.key_id().clone(),
                    OldVerifyKey {
                        key: k.public_b64(),
                        expired_ts: Some(*expired),
                        revoked_ts: None,
                        extra: Map::new(),
                    },
                )
            })
            .collect();
        ServerKeys::build(&[&self.config.key], old, self.now() + WEEK_MS)
    }

    /// `GET server`.
    pub fn server_info(&self) -> ServerInfo {
        ServerInfo {
            server_name: self.server_name().clone(),
            software: Software {
                name: self.config.software.0.clone(),
                version: self.config.software.1.clone(),
                extra: Map::new(),
            },
            spec_versions: vec![SPEC_VERSION.into()],
            conversation_versions: vec![CONVERSATION_VERSION.into()],
            extensions: Some(vec![hailprotocol_core::EXTENSION_URI.into()]),
            organization: (!self.config.organization.is_empty())
                .then(|| self.config.organization.clone()),
            extra: Map::new(),
        }
    }

    async fn keys_of(&self, server: &ServerName) -> Result<ServerKeys, ClientError> {
        if server == self.server_name() {
            Ok(self.keys_document())
        } else {
            self.client.keys(server).await
        }
    }

    /// Step 1 and step 2 (request part) for an incoming request. Returns the origin.
    pub async fn authenticate(
        &self,
        method: &str,
        host: &str,
        path_and_query: &str,
        headers: &http::HeaderMap,
        body: &[u8],
    ) -> Result<ServerName, ErrorBody> {
        let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
        let origin = header("hail-origin");
        // Step 1: server ACL.
        if !self.config.federation
            || origin.is_some_and(|o| self.config.deny.iter().any(|d| d.as_str() == o))
        {
            return Err(fail(
                ErrorCode::Forbidden,
                "Federation with this server is not allowed",
            ));
        }
        // Step 2: request signature, spec/05 Section 3.1.
        let target_uri = format!("https://{host}{path_and_query}");
        let incoming = Incoming {
            method,
            target_uri: &target_uri,
            body,
            content_digest: header("content-digest"),
            origin,
            destination: header("hail-destination"),
            signature_input: header("signature-input"),
            signature: header("signature"),
        };
        let now_s = self.now() / 1000;
        let unauthorized = |e: String| fail(ErrorCode::Unauthorized, e);
        let pending = precheck(&incoming, self.server_name(), now_s, &self.nonces)
            .map_err(|e| unauthorized(e.to_string()))?;
        let keys = self
            .keys_of(&pending.origin)
            .await
            .map_err(|e| unauthorized(format!("step 7: {e}")))?;
        pending
            .finish(&keys, &self.nonces, now_s)
            .map_err(|e| unauthorized(e.to_string()))
    }

    // ---- principals ------------------------------------------------------

    fn new_principal(
        &self,
        localpart: &str,
        kind: PrincipalKind,
        owner: Option<PrincipalId>,
        name: &str,
    ) -> Result<PrincipalId, Error> {
        let handle = self.free_handle(localpart, None)?;
        let id = PrincipalId::generate(self.server_name(), self.now());
        let contact_policy = match kind {
            PrincipalKind::Agent => ContactPolicy::Owner,
            _ => ContactPolicy::Knock,
        };
        self.store.put_principal(Principal {
            id: id.clone(),
            handle,
            handle_changed_ts: self.now(),
            kind,
            owner,
            name: name.into(),
            contact_policy,
            public_skills: Vec::new(),
            skills: Vec::new(),
            contacts: Vec::new(),
            blocks: Vec::new(),
            contacted: Vec::new(),
        });
        Ok(id)
    }

    /// Creates a person. Fails when the handle is taken or reserved.
    pub fn create_person(&self, localpart: &str, name: &str) -> Result<PrincipalId, Error> {
        self.new_principal(localpart, PrincipalKind::Person, None, name)
    }

    /// Creates an agent with contact policy `owner` (spec/08 Section 2).
    /// Fails when the handle is taken or reserved.
    pub fn create_agent(
        &self,
        localpart: &str,
        owner: &PrincipalId,
        name: &str,
        skills: Vec<SkillDef>,
    ) -> Result<PrincipalId, Error> {
        let id = self.new_principal(localpart, PrincipalKind::Agent, Some(owner.clone()), name)?;
        self.update_principal(&id, |p| p.skills = skills);
        Ok(id)
    }

    /// The handle for `localpart` when no principal but `this` has it or
    /// holds its reservation.
    fn free_handle(&self, localpart: &str, this: Option<&PrincipalId>) -> Result<Handle, Error> {
        let handle = Handle::new(localpart, self.server_name())
            .map_err(|e| fail(ErrorCode::BadRequest, e.to_string()))?;
        let taken = self
            .store
            .principal_by_handle(&handle)
            .is_some_and(|p| Some(&p.id) != this)
            || self
                .store
                .moved_handle(&handle)
                .is_some_and(|m| Some(&m.principal) != this && m.until_ts > self.now());
        if taken {
            return Err(fail(
                ErrorCode::BadRequest,
                format!("{handle} is taken or reserved"),
            )
            .into());
        }
        Ok(handle)
    }

    /// Sets where handle updates go; see [`HandleOutbox`].
    pub fn set_handle_outbox(&self, outbox: Arc<dyn HandleOutbox>) {
        *self.handle_outbox.lock().expect("handle outbox") = Some(outbox);
    }

    /// Renames a local principal (spec/02 Section 3): the old handle is
    /// reserved for 90 days and every server that holds the principal gets a
    /// signed handle update (spec/09 Section 6). Renaming an owner does not
    /// rename its agents; rename each of them with its own call.
    pub async fn rename_handle(
        &self,
        principal: &PrincipalId,
        localpart: &str,
    ) -> Result<HandleUpdate, Error> {
        let p = self.store.principal(principal).ok_or_else(not_found)?;
        let handle = self.free_handle(localpart, Some(&p.id))?;
        if handle == p.handle {
            return Err(fail(ErrorCode::BadRequest, "the handle is the same").into());
        }
        let now = self.now();
        let rename = HandleRename {
            principal: p.id.clone(),
            handle: handle.clone(),
            previous_handle: p.handle.clone(),
            changed_ts: now.max(p.handle_changed_ts + 1),
            moved_until_ts: now + MOVED_HANDLE_MS,
        };
        let update = HandleUpdate {
            principal_id: p.id.clone(),
            handle,
            previous_handle: rename.previous_handle.clone(),
            changed_ts: rename.changed_ts,
        };
        self.store.rename_handle(rename);
        self.client.forget(&update.previous_handle);
        let outbox = self.handle_outbox.lock().expect("handle outbox").clone();
        for server in self.peers_of(&p.id) {
            match &outbox {
                Some(o) => o.queue(&server, &update),
                None => {
                    if let Err(e) = self.deliver_handle_now(&server, &update).await {
                        self.failures
                            .lock()
                            .expect("failures")
                            .push(format!("{server}: {e}"));
                    }
                }
            }
        }
        Ok(update)
    }

    /// Sends one handle update now. Outbox workers call this.
    pub async fn deliver_handle_now(
        &self,
        server: &ServerName,
        update: &HandleUpdate,
    ) -> Result<(), ClientError> {
        self.client.handle_update(server, update).await
    }

    /// Other servers that hold `principal` by this server's records, sorted:
    /// the other side of its grants and knocks, the servers it reached out
    /// to, and the servers with a member in a conversation it is a member of.
    pub fn peers_of(&self, principal: &PrincipalId) -> Vec<ServerName> {
        let mut ids: Vec<PrincipalId> = Vec::new();
        let mut servers = BTreeSet::new();
        let mut add = |id: &PrincipalId| ids.push(id.clone());
        for g in self.store.grants_of(principal) {
            add(&g.grant.issuer);
            add(&g.grant.grantee);
            add(&g.grant.agent);
        }
        for k in self.store.knocks() {
            let k = k.knock;
            if k.from == *principal
                || k.to == *principal
                || k.on_behalf_of.as_ref() == Some(principal)
            {
                add(&k.from);
                add(&k.to);
                if let Some(o) = &k.on_behalf_of {
                    add(o);
                }
            }
        }
        for id in self.store.conversation_ids() {
            let Some(conv) = self.store.conversation(&id) else {
                continue;
            };
            let members = conv.members();
            if !members.contains_key(principal) {
                continue;
            }
            for m in members.keys() {
                add(m);
            }
            if &id.server_name() != self.server_name() {
                servers.insert(id.server_name());
            }
        }
        for id in &ids {
            if !self.is_local(id) {
                servers.insert(id.server_name());
            }
        }
        if let Some(p) = self.store.principal(principal) {
            for s in p.contacted {
                if &s != self.server_name() {
                    servers.insert(s);
                }
            }
        }
        servers.into_iter().collect()
    }

    /// True when this server keeps anything about a principal of another server.
    fn holds(&self, principal: &PrincipalId) -> bool {
        self.store.peer_handle(principal).is_some()
            || !self.store.grants_of(principal).is_empty()
            || self.store.knocks().iter().any(|k| {
                k.knock.from == *principal
                    || k.knock.to == *principal
                    || k.knock.on_behalf_of.as_ref() == Some(principal)
            })
            || self.store.conversation_ids().iter().any(|id| {
                self.store
                    .conversation(id)
                    .is_some_and(|c| c.members().contains_key(principal))
            })
    }

    /// Keeps `handle` for a principal of another server when it is newer
    /// than the one kept (spec/02 Section 3, rule 8). Returns true when it changed.
    fn learn_handle(&self, principal: &PrincipalId, handle: &Handle, changed_ts: u64) -> bool {
        if self.is_local(principal) || handle.server_name() != principal.server_name() {
            return false;
        }
        let kept = self.store.peer_handle(principal);
        if kept
            .as_ref()
            .is_some_and(|k| k.changed_ts >= changed_ts || &k.handle == handle)
        {
            return false;
        }
        self.store.put_peer_handle(PeerHandle {
            principal: principal.clone(),
            handle: handle.clone(),
            changed_ts,
        });
        self.client.forget_principal(principal);
        true
    }

    /// The handle shown for a principal: its own for a local one, the kept
    /// one for a remote one.
    pub fn handle_of(&self, principal: &PrincipalId) -> Option<Handle> {
        if self.is_local(principal) {
            self.store.principal(principal).map(|p| p.handle)
        } else {
            self.store.peer_handle(principal).map(|p| p.handle)
        }
    }

    /// Fetches the signed card of a principal of another server and catches
    /// up its handle (spec/02 Section 3, rule 8).
    pub async fn peer_card(
        &self,
        principal: &PrincipalId,
    ) -> Result<(AgentCard, HailParams), ClientError> {
        let (card, params) = self.client.card(principal).await?;
        self.learn_handle(principal, &params.handle, params.handle_changed_ts);
        Ok((card, params))
    }

    /// Resolves a handle of another server and catches up the handle kept
    /// for the principal it names (spec/02 Section 3, rule 8).
    pub async fn resolve_handle(&self, handle: &Handle) -> Result<Resolve, ClientError> {
        let answer = self.client.resolve(handle).await?;
        self.learn_handle(
            &answer.principal_id,
            &answer.handle,
            answer.handle_changed_ts,
        );
        Ok(answer)
    }

    /// `POST principals/{id}/handle` from an authenticated origin (spec/09 Section 6).
    pub fn receive_handle_update(
        &self,
        origin: &ServerName,
        principal: &str,
        body: &Value,
    ) -> Result<Value, ErrorBody> {
        schema::handle_update(body, "").map_err(|e| fail(ErrorCode::BadRequest, e.to_string()))?;
        let update: HandleUpdate = serde_json::from_value(body.clone())
            .map_err(|e| fail(ErrorCode::BadRequest, e.to_string()))?;
        if update.principal_id.as_str() != principal {
            return Err(fail(
                ErrorCode::BadRequest,
                "principalId does not match the path",
            ));
        }
        let server = update.principal_id.server_name();
        if &server != origin {
            return Err(fail(
                ErrorCode::Forbidden,
                "the principal is not on the origin server",
            ));
        }
        if update.handle.server_name() != server
            || update.previous_handle.server_name() != server
            || update.handle == update.previous_handle
        {
            return Err(fail(
                ErrorCode::BadRequest,
                "handles must be two different handles of the principal's server",
            ));
        }
        if update.changed_ts > self.now() + HANDLE_CLOCK_SKEW_MS {
            return Err(fail(ErrorCode::BadRequest, "changedTs is in the future"));
        }
        if self.holds(&update.principal_id) {
            self.learn_handle(&update.principal_id, &update.handle, update.changed_ts);
        }
        Ok(json!({}))
    }

    /// Registers the code that performs tasks for a local agent.
    pub fn set_agent(&self, agent: &PrincipalId, handler: Arc<dyn Agent>) {
        self.agents
            .lock()
            .expect("agents")
            .insert(agent.clone(), handler);
    }

    fn update_principal(&self, id: &PrincipalId, f: impl FnOnce(&mut Principal)) {
        if let Some(mut p) = self.store.principal(id) {
            f(&mut p);
            self.store.put_principal(p);
        }
    }

    fn require_owner(&self, owner: &PrincipalId, of: &PrincipalId) -> Result<Principal, Error> {
        let p = self.store.principal(of).ok_or_else(not_found)?;
        let allowed = p.owner.as_ref() == Some(owner) || (&p.id == owner && p.owner.is_none());
        if allowed {
            Ok(p)
        } else {
            Err(fail(ErrorCode::Forbidden, "Only the owner may do this").into())
        }
    }

    /// Owner action: sets the contact policy and public skills of an agent.
    pub fn set_contact_policy(
        &self,
        owner: &PrincipalId,
        agent: &PrincipalId,
        policy: ContactPolicy,
        public_skills: Vec<SkillId>,
    ) -> Result<(), Error> {
        self.require_owner(owner, agent)?;
        self.update_principal(agent, |p| {
            p.contact_policy = policy;
            p.public_skills = public_skills;
        });
        Ok(())
    }

    /// Owner action: marks a contact.
    pub fn add_contact(
        &self,
        owner: &PrincipalId,
        of: &PrincipalId,
        contact: &PrincipalId,
    ) -> Result<(), Error> {
        self.require_owner(owner, of)?;
        self.update_principal(of, |p| p.contacts.push(contact.clone()));
        Ok(())
    }

    /// Owner action: blocks a principal or a server for `owner` and its agents.
    pub fn block(&self, owner: &PrincipalId, target: BlockTarget) {
        self.update_principal(owner, |p| p.blocks.push(target));
    }

    /// Step 3: has `target` or its owner blocked the sender, its owner or its server?
    fn is_blocked(
        &self,
        target: &PrincipalId,
        sender: &PrincipalId,
        sender_owner: Option<&PrincipalId>,
    ) -> bool {
        let Some(t) = self.store.principal(target) else {
            return false;
        };
        let mut blocks = t.blocks.clone();
        if let Some(owner) = t.owner.as_ref().and_then(|o| self.store.principal(o)) {
            blocks.extend(owner.blocks);
        }
        blocks.iter().any(|b| match b {
            BlockTarget::Principal(p) => p == sender || Some(p) == sender_owner,
            BlockTarget::Server(s) => *s == sender.server_name(),
        })
    }

    /// Who may see a local principal (spec/08 Section 2). `origin` is `None`
    /// for an unsigned request.
    fn visible_to(&self, p: &Principal, origin: Option<&ServerName>) -> bool {
        let contacted = origin.is_some_and(|o| p.contacted.contains(o));
        match p.contact_policy {
            ContactPolicy::Owner => contacted,
            ContactPolicy::Organization => {
                contacted
                    || origin.is_some_and(|o| {
                        o == self.server_name() || self.config.organization.contains(o)
                    })
            }
            ContactPolicy::Contacts | ContactPolicy::Knock | ContactPolicy::Open => true,
        }
    }

    fn note_contact(&self, principal: &PrincipalId, server: &ServerName) {
        if server == self.server_name() {
            return;
        }
        self.update_principal(principal, |p| {
            if !p.contacted.contains(server) {
                p.contacted.push(server.clone());
            }
        });
    }

    /// The owner of any principal: local from storage, remote from its signed card.
    async fn owner_of(&self, p: &PrincipalId) -> Result<Option<PrincipalId>, ClientError> {
        if self.is_local(p) {
            return Ok(self.store.principal(p).and_then(|x| x.owner));
        }
        if let Some(o) = self.owners.lock().expect("owners").get(p) {
            return Ok(o.clone());
        }
        let (_, params) = self.client.card(p).await?;
        self.learn_handle(p, &params.handle, params.handle_changed_ts);
        let owner = match params.kind {
            PrincipalKind::Agent => params.owner,
            _ => None,
        };
        self.owners
            .lock()
            .expect("owners")
            .insert(p.clone(), owner.clone());
        Ok(owner)
    }

    // ---- discovery answers -------------------------------------------------

    /// `GET resolve/{handle}` for a signed caller.
    pub fn answer_resolve(&self, handle: &str, origin: &ServerName) -> Result<Resolve, ErrorBody> {
        let handle = Handle::parse(handle).map_err(|_| not_found())?;
        let Some(p) = self.store.principal_by_handle(&handle) else {
            let moved = self
                .store
                .moved_handle(&handle)
                .filter(|m| m.until_ts > self.now())
                .ok_or_else(not_found)?;
            let now = self
                .store
                .principal(&moved.principal)
                .filter(|p| self.visible_to(p, Some(origin)))
                .ok_or_else(not_found)?;
            let mut body = fail(
                ErrorCode::HandleMoved,
                format!("{handle} is now {}", now.handle),
            );
            body.extra
                .insert("handle".into(), Value::String(now.handle.as_str().into()));
            return Err(body);
        };
        if !self.visible_to(&p, Some(origin)) {
            return Err(not_found());
        }
        Ok(Resolve {
            handle: p.handle.clone(),
            handle_changed_ts: p.handle_changed_ts,
            principal_id: p.id.clone(),
            kind: p.kind,
            card_url: format!(
                "https://{}{FEDERATION_PREFIX}/principals/{}/card",
                self.config.api_host,
                encode_path(p.id.as_str())
            ),
            extra: Map::new(),
        })
    }

    /// The signed Agent Card of a local principal.
    pub fn card_of(&self, p: &Principal) -> AgentCard {
        let ext = CardExtension::new(HailParams {
            principal_id: p.id.clone(),
            handle: p.handle.clone(),
            handle_changed_ts: p.handle_changed_ts,
            kind: p.kind,
            owner: p.owner.clone(),
            contact_policy: p.contact_policy,
            public_skills: (!p.public_skills.is_empty()).then(|| p.public_skills.clone()),
            badge: None,
            extra: Map::new(),
        });
        let skills: Vec<Value> = p
            .skills
            .iter()
            .map(|s| json!({ "id": s.id, "name": s.name, "description": s.description, "tags": s.tags }))
            .collect();
        let mut card = AgentCard(json!({
            "name": p.name,
            "description": format!("{} on {}", p.name, self.server_name()),
            "supportedInterfaces": [{
                "url": format!("https://{}/_hail/a2a/v1/{}", self.config.api_host, encode_path(p.id.as_str())),
                "protocolBinding": "HTTP+JSON",
                "protocolVersion": "1.0"
            }],
            "version": "1.0.0",
            "capabilities": { "streaming": false, "extensions": [ext] },
            "defaultInputModes": ["text/plain"],
            "defaultOutputModes": ["text/plain"],
            "skills": skills
        }));
        card.sign(&self.config.key);
        card
    }

    /// `GET principals/{id}/card`. `origin` is `None` for unsigned requests.
    pub fn answer_card(
        &self,
        principal: &str,
        origin: Option<&ServerName>,
    ) -> Result<AgentCard, ErrorBody> {
        let id = PrincipalId::parse(principal).map_err(|_| not_found())?;
        let p = self.store.principal(&id).ok_or_else(not_found)?;
        if !self.visible_to(&p, origin) {
            return Err(not_found());
        }
        Ok(self.card_of(&p))
    }

    // ---- knocks ------------------------------------------------------------

    /// `POST knock` from an authenticated origin. Answers 202 with the status.
    pub async fn receive_knock(
        &self,
        origin: &ServerName,
        body: &Value,
    ) -> Result<KnockStatus, ErrorBody> {
        schema::knock(body, "").map_err(|e| fail(ErrorCode::BadRequest, e.to_string()))?;
        let knock: Knock = serde_json::from_value(body.clone())
            .map_err(|e| fail(ErrorCode::BadRequest, e.to_string()))?;
        if &knock.from.server_name() != origin {
            return Err(fail(
                ErrorCode::Forbidden,
                "from is not on the origin server",
            ));
        }
        let now = self.now();
        if knock.expires_ts <= now || knock.expires_ts > now + WEEK_MS {
            return Err(fail(
                ErrorCode::BadRequest,
                "expiresTs must be within the next 7 days",
            ));
        }
        let target = self.store.principal(&knock.to).ok_or_else(not_found)?;
        let owner = self.owner_of(&knock.from).await.map_err(|e| {
            fail(
                ErrorCode::Forbidden,
                format!("cannot read the card of from: {e}"),
            )
        })?;
        if owner.is_some() && knock.on_behalf_of != owner {
            return Err(fail(
                ErrorCode::Forbidden,
                "onBehalfOf must be the owner of from",
            ));
        }
        let today: Vec<KnockRecord> = self
            .store
            .knocks()
            .into_iter()
            .filter(|k| now.saturating_sub(k.received_ts) < DAY_MS)
            .collect();
        let pair = today
            .iter()
            .filter(|k| k.knock.from == knock.from && k.knock.to == knock.to)
            .count();
        let server = today.iter().filter(|k| &k.origin == origin).count();
        if pair >= KNOCKS_PER_PAIR_PER_DAY || server >= KNOCKS_PER_SERVER_PER_DAY {
            let oldest = today.iter().map(|k| k.received_ts).min().unwrap_or(now);
            return Err(
                fail(ErrorCode::RateLimited, "Too many knocks").retry_after(oldest + DAY_MS - now)
            );
        }
        let id = Opaque::generate(now);
        let mut record = KnockRecord {
            id: id.clone(),
            origin: origin.clone(),
            knock: knock.clone(),
            received_ts: now,
            state: KnockState::Pending,
            answer: None,
            grant_id: None,
            granted_scopes: None,
            conversation: None,
            silently_declined: false,
        };
        // Step 3: block. The sender sees a normal answer, then a decline.
        if self.is_blocked(&knock.to, &knock.from, knock.on_behalf_of.as_ref()) {
            record.silently_declined = true;
            record.state = KnockState::Declined;
            record.answer = Some(KnockAnswer::Decline);
            self.store.put_knock(record);
            return Ok(pending_status(id));
        }
        // Step 4: contact policy.
        match target.contact_policy {
            ContactPolicy::Owner => return Err(not_found()),
            ContactPolicy::Organization if !self.visible_to(&target, Some(origin)) => {
                return Err(not_found());
            }
            _ => {}
        }
        self.store.put_knock(record);
        Ok(pending_status(id))
    }

    /// `GET knock/{id}`: only the server that sent the knock may read it.
    pub fn answer_knock_status(
        &self,
        origin: &ServerName,
        knock_id: &str,
    ) -> Result<KnockStatus, ErrorBody> {
        let id = Opaque::parse(knock_id).map_err(|_| not_found())?;
        let mut k = self.store.knock(&id).ok_or_else(not_found)?;
        if &k.origin != origin {
            return Err(not_found());
        }
        if k.state == KnockState::Pending && self.now() > k.knock.expires_ts {
            k.state = KnockState::Expired;
            self.store.put_knock(k.clone());
        }
        Ok(KnockStatus {
            knock_id: k.id,
            status: k.state,
            answer: k.answer,
            grant_id: k.grant_id,
            granted_scopes: k.granted_scopes,
            conversation: k.conversation.map(|c| self.follow_merges(c)),
        })
    }

    /// Owner inbox: pending knocks to the owner's agents.
    pub fn pending_knocks(&self, owner: &PrincipalId) -> Vec<KnockRecord> {
        self.store
            .knocks()
            .into_iter()
            .filter(|k| k.state == KnockState::Pending && !k.silently_declined)
            .filter(|k| self.require_owner(owner, &k.knock.to).is_ok())
            .collect()
    }

    /// Owner action: answers a knock. An accept makes a grant and puts the
    /// sender in the direct conversation of the pair: the live one when there
    /// is one, whichever side started it, otherwise a new one hosted here
    /// (spec/06 Section 1.1, spec/08 Section 3).
    pub async fn answer_knock(
        &self,
        owner: &PrincipalId,
        knock_id: &Opaque,
        answer: OwnerAnswer,
    ) -> Result<KnockStatus, Error> {
        let mut k = self.store.knock(knock_id).ok_or_else(not_found)?;
        let agent = self.require_owner(owner, &k.knock.to)?;
        let now = self.now();
        let once = answer.kind == OwnerAnswerKind::AcceptOnce;
        let wire_answer = match answer.kind {
            OwnerAnswerKind::Accept => KnockAnswer::Accept,
            OwnerAnswerKind::AcceptModified => KnockAnswer::AcceptModified,
            OwnerAnswerKind::AcceptOnce => KnockAnswer::AcceptOnce,
            OwnerAnswerKind::Decline | OwnerAnswerKind::Block => KnockAnswer::Decline,
        };
        if matches!(
            answer.kind,
            OwnerAnswerKind::Decline | OwnerAnswerKind::Block
        ) {
            if answer.kind == OwnerAnswerKind::Block {
                self.block(owner, BlockTarget::Principal(k.knock.from.clone()));
            }
            k.state = KnockState::Declined;
            k.answer = Some(wire_answer);
            self.store.put_knock(k.clone());
            return Ok(self.answer_knock_status(&k.origin, k.id.as_str())?);
        }
        let scopes = answer
            .scopes
            .clone()
            .unwrap_or_else(|| k.knock.requested_scopes.clone());
        let issuer = agent.owner.clone().unwrap_or_else(|| agent.id.clone());
        let grant = Grant {
            grant_id: GrantId::generate(self.server_name(), now),
            issuer,
            grantee: k.knock.from.clone(),
            agent: agent.id.clone(),
            scopes: scopes
                .iter()
                .map(|s| GrantScope {
                    scope: s.clone(),
                    approval: answer.approval,
                })
                .collect(),
            constraints: answer.constraints.clone(),
            created_ts: now,
            revoked_ts: None,
            extra: Map::new(),
        };
        self.store.put_grant(GrantRecord {
            grant: grant.clone(),
            once,
            used: false,
            task_times: Vec::new(),
        });
        let conversation = match self.reuse_direct(&agent.id, &k.knock.from).await? {
            Some(c) => c,
            None => self.create_direct(&agent.id, &k.knock.from).await?,
        };
        k.state = KnockState::Accepted;
        k.answer = Some(wire_answer);
        k.grant_id = Some(grant.grant_id);
        k.granted_scopes = Some(scopes);
        k.conversation = Some(conversation);
        self.store.put_knock(k.clone());
        Ok(self.answer_knock_status(&k.origin, k.id.as_str())?)
    }

    /// Owner action: revokes a grant at once and cancels the tasks that relied on it.
    pub async fn revoke_grant(&self, owner: &PrincipalId, grant_id: &GrantId) -> Result<(), Error> {
        let mut g = self.store.grant(grant_id).ok_or_else(not_found)?;
        if &g.grant.issuer != owner {
            return Err(fail(ErrorCode::Forbidden, "Only the issuer may revoke").into());
        }
        g.grant.revoked_ts = Some(self.now());
        self.store.put_grant(g);
        for conv_id in self.store.conversation_ids() {
            let Some(conv) = self.store.conversation(&conv_id) else {
                continue;
            };
            if conv_id.server_name() != *self.server_name() {
                continue;
            }
            for task in conv.tasks.values() {
                if task.grant_id.as_ref() == Some(grant_id) && !task.state.is_terminal() {
                    let status = TaskStatus {
                        task_id: task.id.clone(),
                        state: TaskState::Canceled,
                        reason: None,
                        message: Some(vec![Part::text("The grant was revoked.")]),
                        extra: Map::new(),
                    };
                    self.send_event(
                        &task.performer,
                        &conv_id,
                        "hail.task.status",
                        content::to_content(&status),
                        None,
                    )
                    .await?;
                }
            }
        }
        Ok(())
    }

    /// Live grant that lets `sender` (or its owner) ask `performer` for `skill`.
    fn find_grant(
        &self,
        performer: &PrincipalId,
        sender: &PrincipalId,
        on_behalf_of: Option<&PrincipalId>,
        skill: &SkillId,
        grant_id: Option<&GrantId>,
    ) -> Option<GrantRecord> {
        let now = self.now();
        self.store
            .grants_for_agent(performer)
            .into_iter()
            .find(|g| {
                let c = g.grant.constraints.clone().unwrap_or_default();
                let tasks_today = g
                    .task_times
                    .iter()
                    .filter(|t| now.saturating_sub(**t) < DAY_MS)
                    .count() as u64;
                g.grant.revoked_ts.is_none()
                    && !(g.once && g.used)
                    && c.expires_ts.is_none_or(|t| now < t)
                    && c.max_tasks_per_day.is_none_or(|n| tasks_today < n)
                    && (&g.grant.grantee == sender || Some(&g.grant.grantee) == on_behalf_of)
                    && grant_id.is_none_or(|id| id == &g.grant.grant_id)
                    && g.grant
                        .scopes
                        .iter()
                        .any(|s| s.scope.as_skill() == Some(skill.as_str()))
            })
    }

    // ---- conversations -----------------------------------------------------

    fn build_event(
        &self,
        sender: &PrincipalId,
        conversation: &ConversationId,
        event_type: &str,
        content: Value,
        chain: Option<&Chain>,
    ) -> Result<Event, Error> {
        let p = self.store.principal(sender).ok_or_else(not_found)?;
        let mut ev = Event::new(
            event_type,
            conversation,
            sender,
            p.owner.as_ref(),
            self.now(),
            content,
        );
        if let Some(chain) = chain {
            ev = ev.with_chain(chain);
        }
        ev.seal_origin(&self.config.key);
        Ok(ev)
    }

    /// Sets the hook told about merges.
    pub fn set_merge_hook(&self, hook: Arc<dyn MergeHook>) {
        *self.merge_hook.lock().expect("merge hook") = Some(hook);
    }

    fn tell_merged(&self, merged: &ConversationId, successor: &ConversationId) {
        let hook = self.merge_hook.lock().expect("merge hook").clone();
        if let Some(h) = hook {
            h.merged(merged, successor);
        }
    }

    /// The live `direct` conversations of a pair, survivor first.
    fn live_directs(&self, a: &PrincipalId, b: &PrincipalId) -> Vec<Conversation> {
        let mut live: Vec<Conversation> = self
            .store
            .directs_of(a, b)
            .iter()
            .filter_map(|id| self.store.conversation(id))
            .filter(|c| c.is_live_direct() && c.is_pair(a, b))
            .collect();
        live.sort_by(Conversation::survivor_order);
        live
    }

    /// The live direct conversation of the pair, with both of them back in it.
    async fn reuse_direct(
        &self,
        agent: &PrincipalId,
        other: &PrincipalId,
    ) -> Result<Option<ConversationId>, Error> {
        let Some(conv) = self.live_directs(agent, other).into_iter().next() else {
            return Ok(None);
        };
        if &conv.id.server_name() == self.server_name() {
            if !conv.is_joined(other) && !conv.is_invited(other) && conv.is_joined(agent) {
                let member = Member {
                    membership: Membership::Invite,
                    principal: other.clone(),
                    reason: None,
                    extra: Map::new(),
                };
                self.send_event(
                    agent,
                    &conv.id,
                    "hail.member",
                    content::to_content(&member),
                    None,
                )
                .await?;
            }
        } else if !conv.is_joined(agent) && conv.is_invited(agent) {
            self.join(agent, &conv.id).await?;
        }
        Ok(Some(conv.id))
    }

    /// Follows merge tombstones to the live conversation, at most 8 steps.
    fn follow_merges(&self, id: ConversationId) -> ConversationId {
        let mut cur = id;
        for _ in 0..8 {
            match self.store.conversation(&cur).and_then(|c| c.merged_into()) {
                Some(next) => cur = next,
                None => break,
            }
        }
        cur
    }

    /// Merges the live `direct` conversations of a pair into one (spec/06
    /// Section 1.1, rules 3 and 4). Only conversations hosted here are
    /// tombstoned here; one with a running task waits and is finished when
    /// that task ends or by [`Homeserver::retry_merges`].
    pub async fn merge_directs(
        &self,
        a: &PrincipalId,
        b: &PrincipalId,
    ) -> Result<MergeResult, Error> {
        let live = self.live_directs(a, b);
        let mut out = MergeResult::default();
        let Some(survivor) = live.first() else {
            return Ok(out);
        };
        out.survivor = Some(survivor.id.clone());
        let mut after = Vec::new();
        for loser in live.iter().skip(1) {
            if &loser.id.server_name() != self.server_name() {
                continue;
            }
            if self
                .tombstone_merged(&loser.id, &survivor.id, &mut after)
                .await?
            {
                out.merged.push(loser.id.clone());
            } else {
                out.waiting.push(loser.id.clone());
            }
        }
        self.run_after(after).await;
        Ok(out)
    }

    /// Finishes the merges that waited for a task.
    pub async fn retry_merges(&self) -> Result<Vec<MergeResult>, Error> {
        let mut out = Vec::new();
        for m in self.store.merges() {
            if m.state != MergeState::Waiting {
                continue;
            }
            if let Some((a, b)) = self
                .store
                .conversation(&m.conversation)
                .and_then(|c| c.pair())
            {
                out.push(self.merge_directs(&a, &b).await?);
            }
        }
        Ok(out)
    }

    async fn merge_check(&self, id: &ConversationId) -> Result<(), Error> {
        if let Some((a, b)) = self.store.conversation(id).and_then(|c| c.pair()) {
            Box::pin(self.merge_directs(&a, &b)).await?;
        }
        Ok(())
    }

    /// Posts the merge tombstone in a hosted conversation, or records that it waits.
    async fn tombstone_merged(
        &self,
        id: &ConversationId,
        successor: &ConversationId,
        after: &mut Vec<After>,
    ) -> Result<bool, Error> {
        let Some((creator, _)) = self.store.conversation(id).and_then(|c| c.pair()) else {
            return Ok(false);
        };
        let ev = self.build_event(
            &creator,
            id,
            "hail.conversation.tombstone",
            json!({ "successor": successor, "reason": "merged" }),
            None,
        )?;
        let _guard = self.seq.lock().await;
        let Some(mut conv) = self.store.conversation(id) else {
            return Ok(false);
        };
        if conv.tombstone().is_some() {
            return Ok(conv.merged_into().is_some());
        }
        let since_ts = self.store.merge(id).map_or(self.now(), |m| m.since_ts);
        let mut record = MergeRecord {
            conversation: id.clone(),
            successor: successor.clone(),
            state: MergeState::Waiting,
            since_ts,
        };
        if conv.tasks.values().any(|t| !t.state.is_terminal()) {
            self.store.put_merge(record);
            return Ok(false);
        }
        self.sequence_into(&mut conv, ev)?;
        let stored = conv.events.last().expect("just added").clone();
        self.store.put_conversation(conv);
        record.state = MergeState::Done;
        self.store.put_merge(record);
        self.tell_merged(id, successor);
        after.push(After::FanOut(id.clone(), vec![stored]));
        Ok(true)
    }

    /// True when `ev` ended the last running task of a hosted conversation whose merge waits.
    fn merge_waits(&self, conv: &Conversation, ev: &Event) -> bool {
        matches!(ev.event_type(), "hail.task.status" | "hail.task.cancel")
            && !conv.tasks.values().any(|t| !t.state.is_terminal())
            && self
                .store
                .merge(&conv.id)
                .is_some_and(|m| m.state == MergeState::Waiting)
    }

    async fn create_direct(
        &self,
        creator: &PrincipalId,
        invitee: &PrincipalId,
    ) -> Result<ConversationId, Error> {
        let id = ConversationId::generate(self.server_name(), self.now());
        let create = Create {
            version: CONVERSATION_VERSION.into(),
            kind: ConversationKind::Direct,
            creator: creator.clone(),
            predecessor: None,
            extra: Map::new(),
        };
        let member = |m: Membership, p: &PrincipalId| {
            content::to_content(&Member {
                membership: m,
                principal: p.clone(),
                reason: None,
                extra: Map::new(),
            })
        };
        let events = vec![
            self.build_event(
                creator,
                &id,
                "hail.conversation.create",
                content::to_content(&create),
                None,
            )?,
            self.build_event(
                creator,
                &id,
                "hail.member",
                member(Membership::Join, creator),
                None,
            )?,
            self.build_event(
                creator,
                &id,
                "hail.member",
                member(Membership::Invite, invitee),
                None,
            )?,
        ];
        self.store.put_conversation(Conversation::new(id.clone()));
        let mut after = Vec::new();
        {
            let _guard = self.seq.lock().await;
            let mut conv = self.store.conversation(&id).expect("just stored");
            for ev in events {
                self.sequence_into(&mut conv, ev)?;
            }
            let new = conv.events.clone();
            self.store.put_conversation(conv);
            after.push(After::FanOut(id.clone(), new));
        }
        after.push(After::Merge(id.clone()));
        self.run_after(after).await;
        Ok(id)
    }

    /// A grant this server stores, issued here or received.
    pub fn grant(&self, id: &GrantId) -> Option<GrantRecord> {
        self.store.grant(id)
    }

    /// Every conversation hosted or held here.
    pub fn conversation_ids(&self) -> Vec<ConversationId> {
        self.store.conversation_ids()
    }

    /// The merge record of a hosted conversation that loses a merge.
    pub fn merge_record(&self, id: &ConversationId) -> Option<MergeRecord> {
        self.store.merge(id)
    }

    /// The participant copy or hosted log of a conversation.
    pub fn conversation(&self, id: &ConversationId) -> Option<Conversation> {
        self.store.conversation(id)
    }

    /// The performer of a task request (spec/07 Section 5): the `performer`
    /// it names, or in a `direct` conversation the other member.
    fn performer_of(
        conv: &Conversation,
        sender: &PrincipalId,
        req: &TaskRequest,
    ) -> Result<PrincipalId, ErrorBody> {
        let bad = |m: &str| fail(ErrorCode::BadEvent, m);
        match &req.performer {
            Some(p) if p == sender => Err(bad("performer must not be the sender")),
            Some(p) if !conv.is_joined(p) => Err(bad("performer is not a joined member")),
            Some(p) => Ok(p.clone()),
            None if conv.kind() == Some(ConversationKind::Direct) => conv
                .members()
                .into_iter()
                .find(|(m, s)| m != sender && *s == Membership::Join)
                .map(|(m, _)| m)
                .ok_or_else(|| bad("no other member to perform the task")),
            None => Err(bad("performer is required outside direct conversations")),
        }
    }

    /// Default performer when the requester names none: another joined
    /// member, a local agent with the skill first.
    fn performer_for(
        &self,
        conv: &Conversation,
        sender: &PrincipalId,
        skill: &SkillId,
    ) -> Option<PrincipalId> {
        let others: Vec<PrincipalId> = conv
            .members()
            .into_iter()
            .filter(|(p, m)| p != sender && *m == Membership::Join)
            .map(|(p, _)| p)
            .collect();
        others
            .iter()
            .find(|p| {
                self.store
                    .principal(p)
                    .is_some_and(|x| x.skills.iter().any(|s| &s.id == skill))
            })
            .or_else(|| others.first())
            .cloned()
    }

    /// Keeps the task table of a conversation in step with an event.
    fn track_task(&self, conv: &mut Conversation, ev: &Event) {
        match ev.event_type() {
            "hail.task.request" => {
                if let (Some(req), Ok(sender)) =
                    (content::from_event::<TaskRequest>(ev), ev.sender())
                {
                    let performer =
                        Self::performer_of(conv, &sender, &req).unwrap_or_else(|_| sender.clone());
                    conv.tasks.insert(
                        req.task_id.clone(),
                        TaskRecord {
                            id: req.task_id,
                            requester: sender,
                            performer,
                            skill: req.skill,
                            grant_id: req.grant_id,
                            state: TaskState::Submitted,
                            request: ev.clone(),
                        },
                    );
                }
            }
            "hail.task.status" => {
                if let Some(st) = content::from_event::<TaskStatus>(ev)
                    && let Some(t) = conv.tasks.get_mut(&st.task_id)
                {
                    t.state = st.state;
                }
            }
            _ => {}
        }
    }

    /// Host rules that hold for every event, then depth, host signature and event ID.
    fn sequence_into(&self, conv: &mut Conversation, mut ev: Event) -> Result<EventId, ErrorBody> {
        let sender = ev
            .sender()
            .map_err(|e| fail(ErrorCode::BadEvent, e.to_string()))?;
        let depth = conv.next_depth();
        if let Some(merged) = conv.merged_into() {
            return Err(fail(
                ErrorCode::Forbidden,
                format!("the conversation was merged into {merged}"),
            ));
        }
        match ev.event_type() {
            "hail.conversation.tombstone" if conv.kind() == Some(ConversationKind::Direct) => {
                if conv.pair().map(|p| p.0) != Some(sender.clone()) {
                    return Err(fail(
                        ErrorCode::Forbidden,
                        "only the creator tombstones a direct conversation",
                    ));
                }
                if ev.content_str("successor") == Some(conv.id.as_str()) {
                    return Err(fail(
                        ErrorCode::BadEvent,
                        "a conversation cannot succeed itself",
                    ));
                }
            }
            "hail.conversation.create" if depth != 0 => {
                return Err(fail(
                    ErrorCode::Forbidden,
                    "create is only allowed at depth 0",
                ));
            }
            "hail.task.status" | "hail.task.artifact" => {
                let task_id = ev.content_str("taskId").and_then(|t| TaskId::parse(t).ok());
                let task = task_id
                    .and_then(|t| conv.tasks.get(&t))
                    .ok_or_else(|| fail(ErrorCode::BadEvent, "unknown task"))?;
                if task.performer != sender {
                    return Err(fail(
                        ErrorCode::Forbidden,
                        "only the performer reports on a task",
                    ));
                }
                if task.state.is_terminal() {
                    return Err(fail(ErrorCode::BadEvent, "the task already ended"));
                }
            }
            "hail.task.cancel" => {
                let task_id = ev.content_str("taskId").and_then(|t| TaskId::parse(t).ok());
                let task = task_id
                    .and_then(|t| conv.tasks.get(&t))
                    .ok_or_else(|| fail(ErrorCode::BadEvent, "unknown task"))?;
                let owner_of = |p: &PrincipalId| self.store.principal(p).and_then(|x| x.owner);
                let on_behalf = ev.on_behalf_of().ok().flatten();
                let allowed = task.requester == sender
                    || on_behalf.is_some_and(|o| {
                        Some(&o) == owner_of(&task.performer).as_ref()
                            || Some(&o) == owner_of(&task.requester).as_ref()
                    });
                if !allowed {
                    return Err(fail(
                        ErrorCode::Forbidden,
                        "only the requester or an owner may cancel",
                    ));
                }
            }
            _ => {}
        }
        let id = ev.sequence(depth, &self.config.key);
        self.track_task(conv, &ev);
        conv.events.push(ev);
        Ok(id)
    }

    /// Sends an event as a local principal. On this server's conversations the
    /// event is sequenced here; otherwise it goes to the host with `PUT send`.
    pub async fn send_event(
        &self,
        sender: &PrincipalId,
        conversation: &ConversationId,
        event_type: &str,
        content: Value,
        chain: Option<&Chain>,
    ) -> Result<EventId, Error> {
        let ev = self.build_event(sender, conversation, event_type, content, chain)?;
        let host = conversation.server_name();
        if &host == self.server_name() {
            let mut after = Vec::new();
            let id = {
                let _guard = self.seq.lock().await;
                let mut conv = self
                    .store
                    .conversation(conversation)
                    .ok_or_else(not_found)?;
                let joining = ev.event_type() == "hail.member"
                    && ev.content_str("membership") == Some("join");
                if !(conv.is_joined(sender) || (joining && conv.is_invited(sender))) {
                    return Err(fail(ErrorCode::Forbidden, "not a member").into());
                }
                if ev.event_type() == "hail.task.request" {
                    let req = content::from_event::<TaskRequest>(&ev)
                        .ok_or_else(|| fail(ErrorCode::BadEvent, "bad task request"))?;
                    Self::performer_of(&conv, sender, &req)?;
                }
                let id = self.sequence_into(&mut conv, ev.clone())?;
                let stored = conv.events.last().expect("just added").clone();
                if let Some(req) = content::from_event::<TaskRequest>(&stored)
                    .filter(|_| stored.event_type() == "hail.task.request")
                {
                    after.push(After::RunTask(conversation.clone(), req.task_id));
                }
                if self.merge_waits(&conv, &stored) {
                    after.push(After::Merge(conversation.clone()));
                }
                self.store.put_conversation(conv);
                after.insert(0, After::FanOut(conversation.clone(), vec![stored]));
                id
            };
            self.run_after(after).await;
            return Ok(id);
        }
        self.note_contact(sender, &host);
        let txn = Transaction {
            origin: self.server_name().clone(),
            origin_ts: self.now(),
            events: Some(vec![ev]),
            ephemeral: None,
            extra: Map::new(),
        };
        let answer = self
            .client
            .send(&host, Opaque::generate(self.now()).as_str(), &txn)
            .await?;
        match answer.results.into_iter().next() {
            Some(SendResult::Ok { event_id }) => Ok(event_id),
            Some(SendResult::Err { error }) => Err(Error::Hail(error)),
            None => Err(Error::Client(ClientError::BadAnswer("no result".into()))),
        }
    }

    /// Joins a conversation the principal was invited to.
    pub async fn join(
        &self,
        principal: &PrincipalId,
        conversation: &ConversationId,
    ) -> Result<EventId, Error> {
        let member = Member {
            membership: Membership::Join,
            principal: principal.clone(),
            reason: None,
            extra: Map::new(),
        };
        self.send_event(
            principal,
            conversation,
            "hail.member",
            content::to_content(&member),
            None,
        )
        .await
    }

    /// Sends a text message.
    pub async fn send_text(
        &self,
        sender: &PrincipalId,
        conversation: &ConversationId,
        text: &str,
    ) -> Result<EventId, Error> {
        let msg = content::Message {
            parts: vec![Part::text(text)],
            reply_to: None,
            task_id: None,
            extra: Map::new(),
        };
        self.send_event(
            sender,
            conversation,
            "hail.message",
            content::to_content(&msg),
            None,
        )
        .await
    }

    /// Asks for a task. The task ID is minted here (spec/07 rule 1). The
    /// performer is another joined member, a local agent with the skill first;
    /// use [`Self::request_task_to`] to name it.
    #[allow(clippy::too_many_arguments)]
    pub async fn request_task(
        &self,
        sender: &PrincipalId,
        conversation: &ConversationId,
        skill: &SkillId,
        input: Vec<Part>,
        grant_id: Option<GrantId>,
        budget: Option<Budget>,
        chain: Option<&Chain>,
    ) -> (TaskId, Result<EventId, Error>) {
        let performer = self
            .store
            .conversation(conversation)
            .and_then(|c| self.performer_for(&c, sender, skill));
        self.request_task_to(
            sender,
            conversation,
            performer.as_ref(),
            skill,
            input,
            grant_id,
            budget,
            chain,
        )
        .await
    }

    /// Asks a named performer for a task (spec/07 Section 5). `None` leaves
    /// `performer` out, which only a `direct` conversation accepts.
    #[allow(clippy::too_many_arguments)]
    pub async fn request_task_to(
        &self,
        sender: &PrincipalId,
        conversation: &ConversationId,
        performer: Option<&PrincipalId>,
        skill: &SkillId,
        input: Vec<Part>,
        grant_id: Option<GrantId>,
        budget: Option<Budget>,
        chain: Option<&Chain>,
    ) -> (TaskId, Result<EventId, Error>) {
        let task_id = TaskId::generate(self.server_name(), self.now());
        let req = TaskRequest {
            task_id: task_id.clone(),
            skill: skill.clone(),
            input,
            performer: performer.cloned(),
            grant_id,
            budget,
            extra: Map::new(),
        };
        let result = self
            .send_event(
                sender,
                conversation,
                "hail.task.request",
                content::to_content(&req),
                chain,
            )
            .await;
        (task_id, result)
    }

    /// Knocks on a remote principal as a local one.
    pub async fn knock(
        &self,
        from: &PrincipalId,
        to: &PrincipalId,
        reason: &str,
        scopes: Vec<Scope>,
    ) -> Result<KnockStatus, Error> {
        let p = self.store.principal(from).ok_or_else(not_found)?;
        self.note_contact(from, &to.server_name());
        let knock = Knock {
            from: from.clone(),
            to: to.clone(),
            on_behalf_of: p.owner.clone(),
            reason: reason.into(),
            requested_scopes: scopes,
            expires_ts: self.now() + WEEK_MS,
        };
        Ok(self.client.knock(&knock).await?)
    }

    // ---- tasks -------------------------------------------------------------

    /// Owner inbox: tasks waiting for approval.
    pub fn pending_approvals(&self, owner: &PrincipalId) -> Vec<TaskId> {
        let list: Vec<(TaskId, ConversationId)> = self
            .approvals
            .lock()
            .expect("approvals")
            .iter()
            .map(|(t, w)| (t.clone(), w.conversation.clone()))
            .collect();
        list.into_iter()
            .filter(|(t, c)| {
                self.store
                    .conversation(c)
                    .and_then(|conv| conv.tasks.get(t).cloned())
                    .is_some_and(|task| self.require_owner(owner, &task.performer).is_ok())
            })
            .map(|(t, _)| t)
            .collect()
    }

    /// Owner action: approves a task waiting in `TASK_STATE_AUTH_REQUIRED`.
    pub async fn approve_task(&self, owner: &PrincipalId, task_id: &TaskId) -> Result<(), Error> {
        let conv_id = self
            .approvals
            .lock()
            .expect("approvals")
            .get(task_id)
            .map(|w| w.conversation.clone())
            .ok_or_else(not_found)?;
        let conv = self.store.conversation(&conv_id).ok_or_else(not_found)?;
        let task = conv.tasks.get(task_id).cloned().ok_or_else(not_found)?;
        self.require_owner(owner, &task.performer)?;
        self.approvals.lock().expect("approvals").remove(task_id);
        self.execute(&conv_id, &task).await
    }

    /// Owner action: declines a task waiting for approval; the performer sends `TASK_STATE_REJECTED`.
    pub async fn decline_task(&self, owner: &PrincipalId, task_id: &TaskId) -> Result<(), Error> {
        let conv_id = self
            .approvals
            .lock()
            .expect("approvals")
            .get(task_id)
            .map(|w| w.conversation.clone())
            .ok_or_else(not_found)?;
        let conv = self.store.conversation(&conv_id).ok_or_else(not_found)?;
        let task = conv.tasks.get(task_id).cloned().ok_or_else(not_found)?;
        self.require_owner(owner, &task.performer)?;
        self.approvals.lock().expect("approvals").remove(task_id);
        self.end_waiting(
            &conv_id,
            &task,
            TaskState::Rejected,
            "The owner declined this task.",
        )
        .await
    }

    /// Ends every task whose approval wait ran out with `TASK_STATE_FAILED`
    /// (spec/07 Section 4, rule 6). Call it from a timer; it returns the tasks it ended.
    pub async fn expire_approvals(&self) -> Result<Vec<TaskId>, Error> {
        let now = self.now();
        let due: Vec<(TaskId, ConversationId)> = {
            let mut map = self.approvals.lock().expect("approvals");
            let due: Vec<(TaskId, ConversationId)> = map
                .iter()
                .filter(|(_, w)| w.until_ts <= now)
                .map(|(t, w)| (t.clone(), w.conversation.clone()))
                .collect();
            for (t, _) in &due {
                map.remove(t);
            }
            due
        };
        let mut ended = Vec::new();
        for (task_id, conv_id) in due {
            let Some(task) = self
                .store
                .conversation(&conv_id)
                .and_then(|c| c.tasks.get(&task_id).cloned())
            else {
                continue;
            };
            if task.state.is_terminal() {
                continue;
            }
            self.end_waiting(
                &conv_id,
                &task,
                TaskState::Failed,
                "The owner did not answer in time.",
            )
            .await?;
            ended.push(task_id);
        }
        Ok(ended)
    }

    async fn end_waiting(
        &self,
        conv_id: &ConversationId,
        task: &TaskRecord,
        state: TaskState,
        why: &str,
    ) -> Result<(), Error> {
        let status = TaskStatus {
            task_id: task.id.clone(),
            state,
            reason: None,
            message: Some(vec![Part::text(why)]),
            extra: Map::new(),
        };
        self.send_event(
            &task.performer,
            conv_id,
            "hail.task.status",
            content::to_content(&status),
            None,
        )
        .await?;
        Ok(())
    }

    /// A task for a local agent asked in a conversation hosted elsewhere: this
    /// server is the performer's homeserver, so it runs access control here
    /// (spec/07 Section 1, rule 2). A request that fails it ends with
    /// `TASK_STATE_REJECTED`; a blocked sender gets nothing.
    async fn perform_here(&self, conv_id: &ConversationId, task_id: &TaskId) -> Result<(), Error> {
        let Some(conv) = self.store.conversation(conv_id) else {
            return Ok(());
        };
        let Some(task) = conv.tasks.get(task_id).cloned() else {
            return Ok(());
        };
        if task.state.is_terminal() {
            return Ok(());
        }
        let ev = task.request.clone();
        let sender = task.requester.clone();
        let on_behalf = ev.on_behalf_of().ok().flatten();
        let performer = task.performer.clone();
        if self.is_blocked(&performer, &sender, on_behalf.as_ref()) {
            return Ok(());
        }
        let target = self.store.principal(&performer);
        let mut problem: Option<String> = None;
        if target.as_ref().is_some_and(|p| {
            p.contact_policy == ContactPolicy::Owner && p.owner.as_ref() != on_behalf.as_ref()
        }) {
            problem = Some("HAIL_NOT_FOUND: no such agent".into());
        }
        let req = content::from_event::<TaskRequest>(&ev).ok_or_else(not_found)?;
        let public = target.as_ref().is_some_and(|p| {
            p.contact_policy == ContactPolicy::Open && p.public_skills.contains(&req.skill)
        });
        let grant = self.find_grant(
            &performer,
            &sender,
            on_behalf.as_ref(),
            &req.skill,
            req.grant_id.as_ref(),
        );
        if problem.is_none() && grant.is_none() && !public {
            problem = Some(format!(
                "HAIL_GRANT_REQUIRED: No grant covers skill:{}",
                req.skill
            ));
        }
        if problem.is_none()
            && let Some(Err(e)) = ev.chain().ok().flatten().map(|c| c.check())
        {
            problem = Some(format!("HAIL_CHAIN_TOO_DEEP: {e}"));
        }
        if let Some(message) = problem {
            let status = TaskStatus {
                task_id: task_id.clone(),
                state: TaskState::Rejected,
                reason: None,
                message: Some(vec![Part::text(message)]),
                extra: Map::new(),
            };
            self.send_event(
                &performer,
                conv_id,
                "hail.task.status",
                content::to_content(&status),
                None,
            )
            .await?;
            return Ok(());
        }
        if let Some(g) = grant {
            let _guard = self.seq.lock().await;
            if let Some(mut c) = self.store.conversation(conv_id)
                && let Some(t) = c.tasks.get_mut(task_id)
            {
                t.grant_id = Some(g.grant.grant_id);
                self.store.put_conversation(c);
            }
        }
        self.run_task(conv_id, task_id).await
    }

    async fn run_task(&self, conv_id: &ConversationId, task_id: &TaskId) -> Result<(), Error> {
        let conv = self.store.conversation(conv_id).ok_or_else(not_found)?;
        let task = conv.tasks.get(task_id).cloned().ok_or_else(not_found)?;
        if !self.is_local(&task.performer) || task.performer == task.requester {
            return Ok(());
        }
        let approval = task
            .grant_id
            .as_ref()
            .and_then(|g| self.store.grant(g))
            .map_or(Approval::Auto, |g| approval_of(&g.grant, &task.skill));
        if approval == Approval::Ask {
            let deadline = content::from_event::<TaskRequest>(&task.request)
                .and_then(|r| r.budget)
                .and_then(|b| b.deadline_ts);
            let until_ts = deadline.unwrap_or_else(|| self.now() + APPROVAL_WAIT_MS);
            self.approvals.lock().expect("approvals").insert(
                task_id.clone(),
                Waiting {
                    conversation: conv_id.clone(),
                    until_ts,
                },
            );
            let status = TaskStatus {
                task_id: task_id.clone(),
                state: TaskState::AuthRequired,
                reason: Some(AuthReason::OwnerApproval),
                message: Some(vec![Part::text("The owner needs to approve this task.")]),
                extra: Map::new(),
            };
            self.send_event(
                &task.performer,
                conv_id,
                "hail.task.status",
                content::to_content(&status),
                None,
            )
            .await?;
            return Ok(());
        }
        self.execute(conv_id, &task).await
    }

    /// Step 8: runs the agent and reports status and artifacts as the performer.
    async fn execute(&self, conv_id: &ConversationId, task: &TaskRecord) -> Result<(), Error> {
        let status = |state: TaskState, message: Option<Vec<Part>>| TaskStatus {
            task_id: task.id.clone(),
            state,
            reason: None,
            message,
            extra: Map::new(),
        };
        let p = &task.performer;
        self.send_event(
            p,
            conv_id,
            "hail.task.status",
            content::to_content(&status(TaskState::Working, None)),
            None,
        )
        .await?;
        if let Some(g) = task.grant_id.as_ref().and_then(|g| self.store.grant(g)) {
            let mut g = g;
            g.task_times.push(self.now());
            if g.once {
                g.used = true;
            }
            self.store.put_grant(g);
        }
        let handler = self.agents.lock().expect("agents").get(p).cloned();
        let req: TaskRequest = content::from_event(&task.request)
            .ok_or_else(|| fail(ErrorCode::BadEvent, "bad request"))?;
        let output = match handler {
            Some(h) => h.perform(&TaskInput {
                task_id: task.id.clone(),
                skill: task.skill.clone(),
                input: req.input,
                requester: task.requester.clone(),
                root: task.request.chain().ok().flatten().map(|c| c.root),
                grant_id: task.grant_id.clone(),
            }),
            None => crate::agent::TaskOutput {
                artifacts: Vec::new(),
                state: TaskState::Failed,
                message: Some(vec![Part::text("No agent is running.")]),
            },
        };
        for artifact in output.artifacts {
            let content = content::TaskArtifact {
                task_id: task.id.clone(),
                artifact,
                append: None,
                last_chunk: Some(true),
                extra: Map::new(),
            };
            self.send_event(
                p,
                conv_id,
                "hail.task.artifact",
                content::to_content(&content),
                None,
            )
            .await?;
        }
        self.send_event(
            p,
            conv_id,
            "hail.task.status",
            content::to_content(&status(output.state, output.message)),
            None,
        )
        .await?;
        Ok(())
    }

    async fn run_after(&self, after: Vec<After>) {
        for item in after {
            match item {
                After::FanOut(conv, events) => self.fan_out(&conv, events).await,
                After::Merge(conv) => {
                    if let Err(e) = self.merge_check(&conv).await {
                        self.failures
                            .lock()
                            .expect("failures")
                            .push(format!("merge {conv}: {e}"));
                    }
                }
                After::PerformHere(conv, task) => {
                    if let Err(e) = Box::pin(self.perform_here(&conv, &task)).await {
                        self.failures
                            .lock()
                            .expect("failures")
                            .push(format!("task {task}: {e}"));
                    }
                }
                After::RunTask(conv, task) => {
                    if let Err(e) = Box::pin(self.run_task(&conv, &task)).await {
                        self.failures
                            .lock()
                            .expect("failures")
                            .push(format!("task {task}: {e}"));
                    }
                }
            }
        }
    }

    /// Sends sequenced events to every participant server, the origin included (spec/06 Section 4).
    async fn fan_out(&self, conv_id: &ConversationId, events: Vec<Event>) {
        let Some(conv) = self.store.conversation(conv_id) else {
            return;
        };
        let servers: BTreeSet<ServerName> = conv
            .members()
            .into_iter()
            .filter(|(_, m)| matches!(m, Membership::Join | Membership::Invite))
            .map(|(p, _)| p.server_name())
            .filter(|s| s != self.server_name())
            .collect();
        for server in servers {
            let txn = Transaction {
                origin: self.server_name().clone(),
                origin_ts: self.now(),
                events: Some(events.clone()),
                ephemeral: None,
                extra: Map::new(),
            };
            let txn_id = Opaque::generate(self.now());
            if let Err(e) = self.client.send(&server, txn_id.as_str(), &txn).await {
                self.failures
                    .lock()
                    .expect("failures")
                    .push(format!("{server}: {e}"));
            }
        }
    }

    // ---- incoming events ---------------------------------------------------

    /// `PUT send/{txnId}` from an authenticated origin.
    pub async fn receive_transaction(
        &self,
        origin: &ServerName,
        txn_id: &str,
        body: &Value,
    ) -> Result<TransactionResult, ErrorBody> {
        if let Some(stored) = self.store.transaction(origin, txn_id) {
            return serde_json::from_value(stored)
                .map_err(|e| fail(ErrorCode::BadRequest, e.to_string()));
        }
        let events = body
            .get("events")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let ephemeral = body
            .get("ephemeral")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        if events.len() > 50 || ephemeral > 50 {
            return Err(fail(
                ErrorCode::TooLarge,
                "At most 50 events and 50 signals",
            ));
        }
        if body.get("origin").and_then(Value::as_str) != Some(origin.as_str()) {
            return Err(fail(
                ErrorCode::BadRequest,
                "origin does not match Hail-Origin",
            ));
        }
        let mut results = Vec::new();
        let mut after = Vec::new();
        for value in events {
            let result = self.receive_event(origin, &value, &mut after).await;
            results.push(match result {
                Ok(event_id) => SendResult::Ok { event_id },
                Err(error) => SendResult::Err { error },
            });
        }
        let answer = TransactionResult {
            results,
            extra: Map::new(),
        };
        self.store.put_transaction(
            origin,
            txn_id,
            serde_json::to_value(&answer).expect("result serializes"),
        );
        self.run_after(after).await;
        Ok(answer)
    }

    async fn receive_event(
        &self,
        origin: &ServerName,
        value: &Value,
        after: &mut Vec<After>,
    ) -> Result<EventId, ErrorBody> {
        let conv_id = value
            .get("conversation")
            .and_then(Value::as_str)
            .and_then(|c| ConversationId::parse(c).ok())
            .ok_or_else(|| fail(ErrorCode::BadEvent, "conversation is missing"))?;
        if &conv_id.server_name() == self.server_name() {
            self.receive_proposed(origin, value, after).await
        } else {
            self.receive_sequenced(origin, value, after).await
        }
    }

    /// Schema check with the chain limits left to step 7, so a deep or looping
    /// chain answers `HAIL_CHAIN_TOO_DEEP` as spec/08 asks.
    fn check_shape(value: &Value, sequenced: bool) -> Result<Event, ErrorBody> {
        let mut shape = value.clone();
        if let Some(map) = shape.as_object_mut() {
            map.remove("chain");
        }
        let checked = if sequenced {
            schema::event(&shape, "")
        } else {
            schema::proposed_event(&shape, "")
        };
        checked.map_err(|e| fail(ErrorCode::BadEvent, e.to_string()))?;
        let ev = Event::from_value(value.clone())
            .map_err(|e| fail(ErrorCode::BadEvent, e.to_string()))?;
        ev.chain()
            .map_err(|e| fail(ErrorCode::BadEvent, e.to_string()))?;
        Ok(ev)
    }

    async fn receive_proposed(
        &self,
        origin: &ServerName,
        value: &Value,
        after: &mut Vec<After>,
    ) -> Result<EventId, ErrorBody> {
        let bad = |m: String| fail(ErrorCode::BadEvent, m);
        // Step 2, events: shape, origin, content hash, origin signature, owner.
        let ev = Self::check_shape(value, false)?;
        let sender = ev.sender().map_err(|e| bad(e.to_string()))?;
        if &sender.server_name() != origin {
            return Err(bad("sender is not on the origin server".into()));
        }
        if !ev.content_hash_matches() {
            return Err(bad("content hash does not match".into()));
        }
        let keys = self.keys_of(origin).await.map_err(|e| bad(e.to_string()))?;
        ev.verify_signature(Role::Origin, origin, &keys)
            .map_err(|e| bad(e.to_string()))?;
        let on_behalf = ev.on_behalf_of().map_err(|e| bad(e.to_string()))?;
        let owner = self
            .owner_of(&sender)
            .await
            .map_err(|e| bad(format!("cannot read the sender card: {e}")))?;
        if owner.is_some() && on_behalf != owner {
            return Err(bad("onBehalfOf must be the owner of the sender".into()));
        }
        let conv_id = ev.conversation().map_err(|e| bad(e.to_string()))?;
        let _guard = self.seq.lock().await;
        let mut conv = self.store.conversation(&conv_id).ok_or_else(not_found)?;
        let request = (ev.event_type() == "hail.task.request")
            .then(|| content::from_event::<TaskRequest>(&ev))
            .flatten();
        if ev.event_type() == "hail.task.request" && request.is_none() {
            return Err(bad("bad task request".into()));
        }
        // Step 2, task requests: a performer the host can check (spec/07 Section 5).
        let performer = match &request {
            Some(r) => Some(Self::performer_of(&conv, &sender, r)?),
            None => None,
        };
        // Step 3: block. Look like success, keep nothing.
        let blocked = conv
            .members()
            .keys()
            .filter(|m| self.is_local(m) && *m != &sender)
            .any(|m| self.is_blocked(m, &sender, on_behalf.as_ref()));
        if blocked {
            let mut ghost = ev.clone();
            return Ok(ghost.sequence(conv.next_depth(), &self.config.key));
        }
        // Step 4: contact policy of the target.
        if let Some(p) = performer.as_ref().and_then(|p| self.store.principal(p))
            && p.contact_policy == ContactPolicy::Owner
            && p.owner.as_ref() != on_behalf.as_ref()
        {
            return Err(not_found());
        }
        // Step 5: membership.
        let joining =
            ev.event_type() == "hail.member" && ev.content_str("membership") == Some("join");
        if !(conv.is_joined(&sender) || (joining && conv.is_invited(&sender))) {
            return Err(fail(
                ErrorCode::Forbidden,
                "not a member of the conversation",
            ));
        }
        if joining && ev.content_str("principal") != Some(sender.as_str()) {
            return Err(fail(
                ErrorCode::Forbidden,
                "only the invited principal may join",
            ));
        }
        // Step 6: grant and scope.
        let mut grant = None;
        if let Some(req) = &request {
            let performer = performer
                .clone()
                .ok_or_else(|| fail(ErrorCode::GrantRequired, "no performer for this skill"))?;
            let public = self.store.principal(&performer).is_some_and(|p| {
                p.contact_policy == ContactPolicy::Open && p.public_skills.contains(&req.skill)
            });
            grant = self.find_grant(
                &performer,
                &sender,
                on_behalf.as_ref(),
                &req.skill,
                req.grant_id.as_ref(),
            );
            if grant.is_none() && !public {
                return Err(fail(
                    ErrorCode::GrantRequired,
                    format!("No grant covers skill:{}", req.skill),
                ));
            }
        }
        // Step 7: chain, budget and rate.
        if let Some(chain) = ev.chain().ok().flatten() {
            chain
                .check()
                .map_err(|e| fail(ErrorCode::ChainTooDeep, e.to_string()))?;
        }
        if on_behalf.is_some()
            && !matches!(ev.event_type(), "hail.member" | "hail.conversation.create")
        {
            let turns = conv
                .events
                .iter()
                .filter(|e| e.as_map().contains_key("onBehalfOf"))
                .filter(|e| e.sender().is_ok_and(|s| !self.is_local(&s)))
                .filter(|e| !matches!(e.event_type(), "hail.member" | "hail.conversation.create"))
                .count() as u64;
            let grant_limit = conv
                .members()
                .keys()
                .filter(|m| self.is_local(m))
                .flat_map(|m| self.store.grants_for_agent(m))
                .filter(|g| {
                    g.grant.grantee == sender || Some(&g.grant.grantee) == on_behalf.as_ref()
                })
                .filter_map(|g| {
                    g.grant
                        .constraints
                        .and_then(|c| c.max_turns_per_conversation)
                })
                .min();
            let limit = grant_limit.map_or(MAX_TURNS, |g| g.min(MAX_TURNS));
            if turns >= limit {
                return Err(fail(
                    ErrorCode::BudgetExceeded,
                    format!("Turn limit {limit} reached in this conversation"),
                ));
            }
        }
        let id = self.sequence_into(&mut conv, ev)?;
        let stored = conv.events.last().expect("just added").clone();
        if let Some(req) = request {
            if let (Some(g), Some(t)) = (grant, conv.tasks.get_mut(&req.task_id)) {
                t.grant_id = Some(g.grant.grant_id);
            }
            after.push(After::FanOut(conv_id.clone(), vec![stored]));
            after.push(After::RunTask(conv_id.clone(), req.task_id));
        } else {
            if self.merge_waits(&conv, &stored) {
                after.push(After::Merge(conv_id.clone()));
            }
            after.push(After::FanOut(conv_id.clone(), vec![stored]));
        }
        self.store.put_conversation(conv);
        Ok(id)
    }

    async fn verify_sequenced(&self, ev: &Event) -> Result<(), ErrorBody> {
        let bad = |m: String| fail(ErrorCode::BadEvent, m);
        let sender = ev.sender().map_err(|e| bad(e.to_string()))?;
        let host = ev
            .conversation()
            .map_err(|e| bad(e.to_string()))?
            .server_name();
        let origin_keys = self
            .keys_of(&sender.server_name())
            .await
            .map_err(|e| bad(e.to_string()))?;
        let host_keys = self.keys_of(&host).await.map_err(|e| bad(e.to_string()))?;
        ev.verify_sequenced(&origin_keys, &host_keys, false)
            .map_err(|e| bad(e.to_string()))
    }

    /// A sequenced event from the conversation host for the participant copy.
    async fn receive_sequenced(
        &self,
        origin: &ServerName,
        value: &Value,
        after: &mut Vec<After>,
    ) -> Result<EventId, ErrorBody> {
        let ev = Self::check_shape(value, true)?;
        let conv_id = ev
            .conversation()
            .map_err(|e| fail(ErrorCode::BadEvent, e.to_string()))?;
        if &conv_id.server_name() != origin {
            return Err(fail(
                ErrorCode::Forbidden,
                "only the host sends sequenced events",
            ));
        }
        self.verify_sequenced(&ev).await?;
        let id = ev.event_id().expect("checked");
        let depth = ev.depth().expect("checked");
        let _guard = self.seq.lock().await;
        let mut conv = self
            .store
            .conversation(&conv_id)
            .unwrap_or_else(|| Conversation::new(conv_id.clone()));
        if conv.has_event(&id) || depth < conv.next_depth() {
            return Ok(id);
        }
        if depth > conv.next_depth() {
            // Fill the gap from the host before applying (spec/06 Section 4).
            let mut from = conv.next_depth();
            while from < depth {
                let page =
                    self.client.events(&conv_id, from, 500).await.map_err(|e| {
                        fail(ErrorCode::BadEvent, format!("cannot fill the gap: {e}"))
                    })?;
                for missing in page.events {
                    let d = missing.depth().unwrap_or(u64::MAX);
                    if d != conv.next_depth() || d >= depth {
                        continue;
                    }
                    self.verify_sequenced(&missing).await?;
                    self.track_task(&mut conv, &missing);
                    conv.events.push(missing);
                }
                if conv.next_depth() == from {
                    return Err(fail(ErrorCode::BadEvent, "the host did not fill the gap"));
                }
                from = conv.next_depth();
            }
        }
        self.track_task(&mut conv, &ev);
        let membership = ev.event_type() == "hail.member";
        let here = content::from_event::<TaskRequest>(&ev)
            .filter(|_| ev.event_type() == "hail.task.request")
            .and_then(|r| conv.tasks.get(&r.task_id).cloned())
            .filter(|t| self.is_local(&t.performer) && !self.is_local(&t.requester));
        conv.events.push(ev);
        let merged = conv.merged_into();
        let direct = conv.kind() == Some(ConversationKind::Direct);
        self.store.put_conversation(conv);
        if let Some(successor) = merged.filter(|_| !membership) {
            self.tell_merged(&conv_id, &successor);
        } else if direct && membership {
            after.push(After::Merge(conv_id.clone()));
        }
        if let Some(t) = here {
            after.push(After::PerformHere(conv_id.clone(), t.id));
        }
        Ok(id)
    }

    // ---- history -----------------------------------------------------------

    fn history_start(&self, conv: &Conversation, origin: &ServerName) -> Result<u64, ErrorBody> {
        let first = conv.events.iter().find(|e| {
            e.event_type() == "hail.member"
                && e.content_str("principal")
                    .and_then(|p| PrincipalId::parse(p).ok())
                    .is_some_and(|p| &p.server_name() == origin)
        });
        let first = first.ok_or_else(not_found)?;
        Ok(if conv.history_visibility() == "joined" {
            first.depth().unwrap_or(0)
        } else {
            0
        })
    }

    /// `GET conversations/{id}/events`.
    pub fn answer_events(
        &self,
        origin: &ServerName,
        conversation: &str,
        from: u64,
        limit: u64,
    ) -> Result<ConversationEvents, ErrorBody> {
        let id = ConversationId::parse(conversation).map_err(|_| not_found())?;
        if &id.server_name() != self.server_name() {
            return Err(not_found());
        }
        let conv = self.store.conversation(&id).ok_or_else(not_found)?;
        let start = self.history_start(&conv, origin)?.max(from);
        let limit = limit.clamp(1, 500);
        let events: Vec<Event> = conv
            .events
            .iter()
            .skip(start as usize)
            .take(limit as usize)
            .cloned()
            .collect();
        let end = start + events.len() as u64;
        Ok(ConversationEvents {
            conversation: id,
            events,
            next: (end < conv.next_depth()).then_some(end),
            extra: Map::new(),
        })
    }

    /// `GET conversations/{id}/state`.
    pub fn answer_state(
        &self,
        origin: &ServerName,
        conversation: &str,
    ) -> Result<ConversationState, ErrorBody> {
        let id = ConversationId::parse(conversation).map_err(|_| not_found())?;
        if &id.server_name() != self.server_name() {
            return Err(not_found());
        }
        let conv = self.store.conversation(&id).ok_or_else(not_found)?;
        self.history_start(&conv, origin)?;
        let mut latest: BTreeMap<String, Event> = BTreeMap::new();
        for ev in &conv.events {
            let key = match ev.event_type() {
                "hail.conversation.create"
                | "hail.conversation.config"
                | "hail.conversation.tombstone" => ev.event_type().to_owned(),
                "hail.member" => {
                    format!("member {}", ev.content_str("principal").unwrap_or_default())
                }
                _ => continue,
            };
            latest.insert(key, ev.clone());
        }
        let mut state: Vec<Event> = latest.into_values().collect();
        state.sort_by_key(|e| e.depth());
        Ok(ConversationState {
            conversation: id,
            depth: conv.next_depth().saturating_sub(1),
            state,
            extra: Map::new(),
        })
    }

    /// Minimal A2A entry point: plain A2A callers may use public skills of
    /// agents with contact policy `open`; everything else needs Hail.
    pub fn a2a_send(&self, principal: &str, body: &Value) -> Result<Value, ErrorBody> {
        let id = PrincipalId::parse(principal).map_err(|_| not_found())?;
        let p = self.store.principal(&id).ok_or_else(not_found)?;
        if !self.visible_to(&p, None) {
            return Err(not_found());
        }
        let wanted = body["metadata"][hailprotocol_core::EXTENSION_URI]["skill"]
            .as_str()
            .and_then(|s| SkillId::parse(s).ok())
            .or_else(|| p.public_skills.first().cloned());
        let skill = match wanted {
            Some(s) if p.contact_policy == ContactPolicy::Open && p.public_skills.contains(&s) => s,
            _ => {
                return Err(fail(
                    ErrorCode::GrantRequired,
                    "Plain A2A callers may only use public skills",
                ));
            }
        };
        let parts: Vec<Part> = serde_json::from_value(body["message"]["parts"].clone())
            .map_err(|e| fail(ErrorCode::BadRequest, e.to_string()))?;
        let handler = self
            .agents
            .lock()
            .expect("agents")
            .get(&id)
            .cloned()
            .ok_or_else(not_found)?;
        let task_id = TaskId::generate(self.server_name(), self.now());
        let out = handler.perform(&TaskInput {
            task_id: task_id.clone(),
            skill,
            input: parts,
            requester: id.clone(),
            root: None,
            grant_id: None,
        });
        let artifacts: Vec<Artifact> = out.artifacts;
        Ok(
            json!({ "task": { "id": task_id, "contextId": task_id, "status": { "state": out.state }, "artifacts": artifacts } }),
        )
    }
}

fn pending_status(id: Opaque) -> KnockStatus {
    KnockStatus {
        knock_id: id,
        status: KnockState::Pending,
        answer: None,
        grant_id: None,
        granted_scopes: None,
        conversation: None,
    }
}
