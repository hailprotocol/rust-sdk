//! What a homeserver keeps, and the storage trait with an in memory implementation.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use hailprotocol_core::content::{Membership, TaskState};
use hailprotocol_core::event::Event;
use hailprotocol_core::wire::{
    ContactPolicy, Grant, Knock, KnockAnswer, KnockState, PrincipalKind,
};
use hailprotocol_core::{
    ConversationId, GrantId, Handle, Opaque, PrincipalId, ServerName, SkillId, TaskId,
};
use serde_json::Value;

/// A skill as listed in an Agent Card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillDef {
    /// A2A skill ID.
    pub id: SkillId,
    /// Name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Tags.
    pub tags: Vec<String>,
}

/// Who a block names.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum BlockTarget {
    /// A principal (also matches when it is the sender's owner).
    Principal(PrincipalId),
    /// Every principal of a server.
    Server(ServerName),
}

/// A local principal.
#[derive(Debug, Clone, PartialEq)]
pub struct Principal {
    /// Permanent ID.
    pub id: PrincipalId,
    /// Current handle.
    pub handle: Handle,
    /// Kind.
    pub kind: PrincipalKind,
    /// Owner, for agents.
    pub owner: Option<PrincipalId>,
    /// Display name for the card.
    pub name: String,
    /// Contact policy.
    pub contact_policy: ContactPolicy,
    /// Skills anyone may call when the policy is `open`.
    pub public_skills: Vec<SkillId>,
    /// Skills in the card.
    pub skills: Vec<SkillDef>,
    /// Principals the owner marked as contacts.
    pub contacts: Vec<PrincipalId>,
    /// Blocks set by this principal (an owner's blocks cover its agents).
    pub blocks: Vec<BlockTarget>,
    /// Servers this principal has reached out to. They may read its card
    /// even when it is hidden, so they can check its owner.
    pub contacted: Vec<ServerName>,
}

/// A knock received by this server.
#[derive(Debug, Clone, PartialEq)]
pub struct KnockRecord {
    /// Knock ID.
    pub id: Opaque,
    /// Server that sent it.
    pub origin: ServerName,
    /// The knock.
    pub knock: Knock,
    /// When it arrived.
    pub received_ts: u64,
    /// State.
    pub state: KnockState,
    /// Answer seen by the sender.
    pub answer: Option<KnockAnswer>,
    /// Grant made.
    pub grant_id: Option<GrantId>,
    /// Scopes granted.
    pub granted_scopes: Option<Vec<hailprotocol_core::Scope>>,
    /// Conversation the sender was invited to.
    pub conversation: Option<ConversationId>,
    /// The sender was blocked; it sees a decline.
    pub silently_declined: bool,
}

/// A grant and its bookkeeping.
#[derive(Debug, Clone, PartialEq)]
pub struct GrantRecord {
    /// The grant.
    pub grant: Grant,
    /// Expires after one task (`acceptOnce`).
    pub once: bool,
    /// A task already used a once grant.
    pub used: bool,
    /// Task start times, for `maxTasksPerDay`.
    pub task_times: Vec<u64>,
}

/// A task seen in a conversation.
#[derive(Debug, Clone, PartialEq)]
pub struct TaskRecord {
    /// Task ID.
    pub id: TaskId,
    /// Who asked.
    pub requester: PrincipalId,
    /// Who performs.
    pub performer: PrincipalId,
    /// Skill.
    pub skill: SkillId,
    /// Grant relied on.
    pub grant_id: Option<GrantId>,
    /// Latest state.
    pub state: TaskState,
    /// The request event, kept for the agent.
    pub request: Event,
}

/// A conversation: hosted here, or a participant copy.
#[derive(Debug, Clone, PartialEq)]
pub struct Conversation {
    /// ID; the host is its server name.
    pub id: ConversationId,
    /// Events by depth.
    pub events: Vec<Event>,
    /// Tasks by ID.
    pub tasks: BTreeMap<TaskId, TaskRecord>,
}

impl Conversation {
    /// An empty conversation.
    pub fn new(id: ConversationId) -> Self {
        Self {
            id,
            events: Vec::new(),
            tasks: BTreeMap::new(),
        }
    }

    /// Depth the next event gets.
    pub fn next_depth(&self) -> u64 {
        self.events.len() as u64
    }

    /// Latest membership of every principal.
    pub fn members(&self) -> BTreeMap<PrincipalId, Membership> {
        let mut out = BTreeMap::new();
        for ev in &self.events {
            if ev.event_type() == "hail.member"
                && let Some(m) =
                    hailprotocol_core::content::from_event::<hailprotocol_core::content::Member>(ev)
            {
                out.insert(m.principal, m.membership);
            }
        }
        out
    }

    /// Kind from `hail.conversation.create`, if it is known.
    pub fn kind(&self) -> Option<hailprotocol_core::content::ConversationKind> {
        self.events
            .iter()
            .find(|e| e.event_type() == "hail.conversation.create")
            .and_then(hailprotocol_core::content::from_event::<hailprotocol_core::content::Create>)
            .map(|c| c.kind)
    }

    /// True if the principal has joined and not left.
    pub fn is_joined(&self, p: &PrincipalId) -> bool {
        self.members().get(p) == Some(&Membership::Join)
    }

    /// True if the principal is invited and has not joined yet.
    pub fn is_invited(&self, p: &PrincipalId) -> bool {
        self.members().get(p) == Some(&Membership::Invite)
    }

    /// `historyVisibility`, `shared` unless configured.
    pub fn history_visibility(&self) -> String {
        self.events
            .iter()
            .rev()
            .filter(|e| e.event_type() == "hail.conversation.config")
            .find_map(|e| e.content_str("historyVisibility").map(str::to_owned))
            .unwrap_or_else(|| "shared".into())
    }

    /// True if an event with this ID is stored.
    pub fn has_event(&self, id: &hailprotocol_core::EventId) -> bool {
        self.events
            .iter()
            .any(|e| e.event_id().as_ref() == Some(id))
    }
}

/// Storage of a homeserver. Every method is short; implementations use interior mutability.
pub trait Store: Send + Sync + 'static {
    /// A local principal.
    fn principal(&self, id: &PrincipalId) -> Option<Principal>;
    /// A local principal by handle.
    fn principal_by_handle(&self, handle: &Handle) -> Option<Principal>;
    /// Saves a principal.
    fn put_principal(&self, principal: Principal);
    /// A received knock.
    fn knock(&self, id: &Opaque) -> Option<KnockRecord>;
    /// Saves a knock.
    fn put_knock(&self, knock: KnockRecord);
    /// Every stored knock.
    fn knocks(&self) -> Vec<KnockRecord>;
    /// A grant.
    fn grant(&self, id: &GrantId) -> Option<GrantRecord>;
    /// Saves a grant.
    fn put_grant(&self, grant: GrantRecord);
    /// Grants that open `agent`.
    fn grants_for_agent(&self, agent: &PrincipalId) -> Vec<GrantRecord>;
    /// A conversation.
    fn conversation(&self, id: &ConversationId) -> Option<Conversation>;
    /// Saves a conversation.
    fn put_conversation(&self, conversation: Conversation);
    /// Every conversation ID.
    fn conversation_ids(&self) -> Vec<ConversationId>;
    /// Stored answer of a transaction.
    fn transaction(&self, origin: &ServerName, txn_id: &str) -> Option<Value>;
    /// Saves the answer of a transaction.
    fn put_transaction(&self, origin: &ServerName, txn_id: &str, answer: Value);
}

#[derive(Default)]
struct State {
    principals: HashMap<PrincipalId, Principal>,
    knocks: HashMap<Opaque, KnockRecord>,
    grants: HashMap<GrantId, GrantRecord>,
    conversations: HashMap<ConversationId, Conversation>,
    transactions: HashMap<(ServerName, String), Value>,
}

/// A [`Store`] in memory.
#[derive(Default)]
pub struct MemoryStore {
    state: Mutex<State>,
}

impl std::fmt::Debug for MemoryStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryStore").finish_non_exhaustive()
    }
}

impl MemoryStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.state.lock().expect("memory store"))
    }
}

impl Store for MemoryStore {
    fn principal(&self, id: &PrincipalId) -> Option<Principal> {
        self.with(|s| s.principals.get(id).cloned())
    }
    fn principal_by_handle(&self, handle: &Handle) -> Option<Principal> {
        self.with(|s| s.principals.values().find(|p| &p.handle == handle).cloned())
    }
    fn put_principal(&self, principal: Principal) {
        self.with(|s| s.principals.insert(principal.id.clone(), principal));
    }
    fn knock(&self, id: &Opaque) -> Option<KnockRecord> {
        self.with(|s| s.knocks.get(id).cloned())
    }
    fn put_knock(&self, knock: KnockRecord) {
        self.with(|s| s.knocks.insert(knock.id.clone(), knock));
    }
    fn knocks(&self) -> Vec<KnockRecord> {
        self.with(|s| s.knocks.values().cloned().collect())
    }
    fn grant(&self, id: &GrantId) -> Option<GrantRecord> {
        self.with(|s| s.grants.get(id).cloned())
    }
    fn put_grant(&self, grant: GrantRecord) {
        self.with(|s| s.grants.insert(grant.grant.grant_id.clone(), grant));
    }
    fn grants_for_agent(&self, agent: &PrincipalId) -> Vec<GrantRecord> {
        self.with(|s| {
            s.grants
                .values()
                .filter(|g| &g.grant.agent == agent)
                .cloned()
                .collect()
        })
    }
    fn conversation(&self, id: &ConversationId) -> Option<Conversation> {
        self.with(|s| s.conversations.get(id).cloned())
    }
    fn put_conversation(&self, conversation: Conversation) {
        self.with(|s| {
            s.conversations
                .insert(conversation.id.clone(), conversation)
        });
    }
    fn conversation_ids(&self) -> Vec<ConversationId> {
        self.with(|s| s.conversations.keys().cloned().collect())
    }
    fn transaction(&self, origin: &ServerName, txn_id: &str) -> Option<Value> {
        self.with(|s| {
            s.transactions
                .get(&(origin.clone(), txn_id.to_owned()))
                .cloned()
        })
    }
    fn put_transaction(&self, origin: &ServerName, txn_id: &str, answer: Value) {
        self.with(|s| {
            s.transactions
                .insert((origin.clone(), txn_id.to_owned()), answer)
        });
    }
}
