//! Two homeservers in one process: `ara.ax` serves its API on its own name,
//! `example.com` delegates to `hail.example.com` with a well-known file.
//! The agents of krisamin and jeamxn find each other, knock, get a grant,
//! talk in a direct conversation and run one task with owner approval.

use std::sync::Arc;

use hailprotocol_client::{Clock, Http, HttpRequest, HttpResponse, ManualClock};
use hailprotocol_core::chain::Chain;
use hailprotocol_core::content::{self, Artifact, AuthReason, Budget, Part, TaskState, TaskStatus};
use hailprotocol_core::keys::SigningKey;
use hailprotocol_core::wire::{Approval, ContactPolicy, KnockAnswer, KnockState, PrincipalKind};
use hailprotocol_core::{
    ConversationId, ErrorBody, ErrorCode, FEDERATION_PREFIX, Handle, KeyId, PrincipalId, Scope,
    ServerName, SkillId,
};
use hailprotocol_server::{
    Agent, BlockTarget, Config, Homeserver, MemoryNet, MemoryStore, MergeHook, MergeResult,
    MergeState, OwnerAnswer, SkillDef, Store, TaskInput, TaskOutput, router, well_known_router,
};
use hailprotocol_signature::{Window, sign_with};

const T0: u64 = 1_796_709_545_000;
const SKILL: &str = "schedule.find-time";

fn name(s: &str) -> ServerName {
    ServerName::parse(s).unwrap()
}

fn key(server: &str, id: &str) -> SigningKey {
    SigningKey::test_key(
        name(server),
        KeyId::parse(id).unwrap(),
        &format!("hailprotocol test vector key: {server} {id}"),
    )
}

struct Scheduler;

impl Agent for Scheduler {
    fn perform(&self, task: &TaskInput) -> TaskOutput {
        let asked = task
            .input
            .iter()
            .filter_map(|p| p.text.clone())
            .collect::<Vec<_>>()
            .join(" ");
        TaskOutput {
            artifacts: vec![Artifact {
                artifact_id: "slot-1".into(),
                name: Some("Proposed slot".into()),
                description: None,
                parts: vec![Part::text(format!(
                    "Tuesday 15:00 works. You asked: {asked}"
                ))],
                metadata: None,
                extensions: None,
                extra: Default::default(),
            }],
            state: TaskState::Completed,
            message: Some(vec![Part::text("Done.")]),
        }
    }
}

struct World {
    net: Arc<MemoryNet>,
    clock: Arc<ManualClock>,
    ara: Arc<Homeserver>,
    example: Arc<Homeserver>,
    krisamin: PrincipalId,
    krisamin_agent: PrincipalId,
    jeamxn: PrincipalId,
    jeamxn_agent: PrincipalId,
}

fn world() -> World {
    world_with(Arc::new(MemoryStore::new()), Arc::new(MemoryStore::new()))
}

fn world_with(ara_store: Arc<dyn Store>, example_store: Arc<dyn Store>) -> World {
    let net = Arc::new(MemoryNet::new());
    let clock = ManualClock::new(T0);
    let http: Arc<dyn Http> = net.clone();
    let c: Arc<dyn Clock> = clock.clone();

    let mut ara_config = Config::new(name("ara.ax"), "ara.ax", key("ara.ax", "ed25519:2026a"));
    // The 2025 key retired an hour before the test starts.
    ara_config.old_keys = vec![(key("ara.ax", "ed25519:2025a"), T0 - 3_600_000)];
    let ara = Homeserver::new(ara_config, ara_store, http.clone(), net.clone(), c.clone());
    let example_config = Config::new(
        name("example.com"),
        "hail.example.com",
        key("example.com", "ed25519:2026a"),
    );
    let example = Homeserver::new(example_config, example_store, http, net.clone(), c);

    net.serve("ara.ax", "34.64.10.1", router(ara.clone()));
    net.serve(
        "example.com",
        "34.64.20.1",
        well_known_router(example.clone()),
    );
    net.serve("hail.example.com", "34.64.20.2", router(example.clone()));

    let krisamin = ara.create_person("krisamin", "krisamin").unwrap();
    let krisamin_agent = ara
        .create_agent(
            "krisamin.assistant",
            &krisamin,
            "Assistant of krisamin",
            vec![],
        )
        .unwrap();
    let jeamxn = example.create_person("jeamxn", "jeamxn").unwrap();
    let jeamxn_agent = example
        .create_agent(
            "jeamxn.assistant",
            &jeamxn,
            "Assistant of jeamxn",
            vec![SkillDef {
                id: SkillId::parse(SKILL).unwrap(),
                name: "Find a meeting time".into(),
                description: "Finds a free slot in the calendar of jeamxn.".into(),
                tags: vec!["calendar".into()],
            }],
        )
        .unwrap();
    example.set_agent(&jeamxn_agent, Arc::new(Scheduler));
    // The owner opens the agent to knocks.
    example
        .set_contact_policy(&jeamxn, &jeamxn_agent, ContactPolicy::Knock, vec![])
        .unwrap();
    World {
        net,
        clock,
        ara,
        example,
        krisamin,
        krisamin_agent,
        jeamxn,
        jeamxn_agent,
    }
}

fn skill_scope() -> Scope {
    Scope::parse(format!("skill:{SKILL}")).unwrap()
}

/// Resolve, knock and accept: returns the grant and the direct conversation.
async fn connect(w: &World, approval: Approval) -> (hailprotocol_core::GrantId, ConversationId) {
    let handle = Handle::parse("@jeamxn.assistant:example.com").unwrap();
    let resolved = w.ara.client().resolve(&handle).await.unwrap();
    assert_eq!(resolved.principal_id, w.jeamxn_agent);
    assert_eq!(resolved.kind, PrincipalKind::Agent);
    let (_, params) = w.ara.client().card(&resolved.principal_id).await.unwrap();
    assert_eq!(params.owner.as_ref(), Some(&w.jeamxn));

    let status = w
        .ara
        .knock(
            &w.krisamin_agent,
            &resolved.principal_id,
            "krisamin wants to find a meeting time.",
            vec![skill_scope()],
        )
        .await
        .unwrap();
    assert_eq!(status.status, KnockState::Pending);

    let inbox = w.example.pending_knocks(&w.jeamxn);
    assert_eq!(inbox.len(), 1);
    w.example
        .answer_knock(&w.jeamxn, &inbox[0].id, OwnerAnswer::accept(approval))
        .await
        .unwrap();

    let status = w
        .ara
        .client()
        .knock_status(&name("example.com"), &status.knock_id)
        .await
        .unwrap();
    assert_eq!(status.status, KnockState::Accepted);
    assert_eq!(status.answer, Some(KnockAnswer::Accept));
    assert_eq!(status.granted_scopes, Some(vec![skill_scope()]));
    let conversation = status.conversation.unwrap();
    assert_eq!(conversation.server_name(), name("example.com"));

    // The invite reached ara.ax; the agent joins through the host.
    let copy = w.ara.conversation(&conversation).expect("participant copy");
    assert!(copy.is_invited(&w.krisamin_agent));
    w.ara.join(&w.krisamin_agent, &conversation).await.unwrap();
    (status.grant_id.unwrap(), conversation)
}

fn chain(w: &World) -> Chain {
    Chain::start(w.krisamin.clone(), w.krisamin_agent.clone())
}

fn statuses(hs: &Homeserver, conv: &ConversationId) -> Vec<TaskStatus> {
    hs.conversation(conv)
        .unwrap()
        .events
        .iter()
        .filter(|e| e.event_type() == "hail.task.status")
        .filter_map(content::from_event::<TaskStatus>)
        .collect()
}

fn code(e: &hailprotocol_server::Error) -> ErrorCode {
    e.code()
        .cloned()
        .unwrap_or_else(|| panic!("no Hail code: {e}"))
}

#[tokio::test]
async fn knock_grant_and_task_with_owner_approval() {
    let w = world();
    let (grant_id, conv) = connect(&w, Approval::Ask).await;

    // Discovery went through the well-known file of example.com.
    let target = w
        .ara
        .client()
        .discovery()
        .locate(&name("example.com"))
        .await
        .unwrap();
    assert_eq!(target.host, "hail.example.com");
    assert!(
        w.net
            .log()
            .iter()
            .any(|l| l == "GET https://example.com/.well-known/hail/server")
    );

    w.ara
        .send_text(&w.krisamin_agent, &conv, "Hello from krisamin's assistant.")
        .await
        .unwrap();
    let (task_id, sent) = w
        .ara
        .request_task(
            &w.krisamin_agent,
            &conv,
            &SkillId::parse(SKILL).unwrap(),
            vec![Part::text("30 minutes next Tuesday afternoon.")],
            Some(grant_id),
            None,
            Some(&chain(&w)),
        )
        .await;
    sent.unwrap();

    // The grant says ask: the task waits for jeamxn.
    let st = statuses(&w.ara, &conv);
    assert_eq!(st.len(), 1, "{st:?}");
    assert_eq!(st[0].state, TaskState::AuthRequired);
    assert_eq!(st[0].reason, Some(AuthReason::OwnerApproval));
    assert_eq!(
        w.example.pending_approvals(&w.jeamxn),
        vec![task_id.clone()]
    );
    // Nobody else can approve.
    assert!(
        w.example
            .approve_task(&w.jeamxn_agent, &task_id)
            .await
            .is_err()
    );

    w.example.approve_task(&w.jeamxn, &task_id).await.unwrap();

    let states: Vec<TaskState> = statuses(&w.ara, &conv)
        .into_iter()
        .map(|s| s.state)
        .collect();
    assert_eq!(
        states,
        vec![
            TaskState::AuthRequired,
            TaskState::Working,
            TaskState::Completed
        ]
    );
    let host = w.example.conversation(&conv).unwrap();
    let copy = w.ara.conversation(&conv).unwrap();
    assert_eq!(
        host.events, copy.events,
        "participant copy equals the host log"
    );
    let artifact = copy
        .events
        .iter()
        .find(|e| e.event_type() == "hail.task.artifact")
        .expect("artifact");
    let art: content::TaskArtifact = content::from_event(artifact).unwrap();
    assert!(
        art.artifact.parts[0]
            .text
            .as_deref()
            .unwrap()
            .starts_with("Tuesday 15:00")
    );
    assert_eq!(host.tasks[&task_id].state, TaskState::Completed);

    // Depths have no gaps and every event verifies on its own.
    for (i, ev) in copy.events.iter().enumerate() {
        assert_eq!(ev.depth(), Some(i as u64));
        hailprotocol_core::schema::event(&ev.to_value(), "").unwrap();
    }
    // Every request crossed the network signed, and nothing failed on the way.
    assert!(
        w.ara.delivery_failures().is_empty(),
        "{:?}",
        w.ara.delivery_failures()
    );
    assert!(
        w.example.delivery_failures().is_empty(),
        "{:?}",
        w.example.delivery_failures()
    );

    // The history endpoint pages the same log.
    let page = w.ara.client().events(&conv, 0, 3).await.unwrap();
    assert_eq!(page.events.len(), 3);
    assert_eq!(page.next, Some(3));
    let state = w.ara.client().state(&conv).await.unwrap();
    assert_eq!(state.depth, host.next_depth() - 1);
}

#[tokio::test]
async fn auto_grant_runs_at_once_and_terminal_state_is_final() {
    let w = world();
    let (grant_id, conv) = connect(&w, Approval::Auto).await;
    let skill = SkillId::parse(SKILL).unwrap();
    let (task_id, sent) = w
        .ara
        .request_task(
            &w.krisamin_agent,
            &conv,
            &skill,
            vec![Part::text("Friday?")],
            Some(grant_id),
            None,
            Some(&chain(&w)),
        )
        .await;
    sent.unwrap();
    let states: Vec<TaskState> = statuses(&w.ara, &conv)
        .into_iter()
        .map(|s| s.state)
        .collect();
    assert_eq!(states, vec![TaskState::Working, TaskState::Completed]);
    // Only the performer may report, and not after a terminal state.
    let late = TaskStatus {
        task_id,
        state: TaskState::Working,
        reason: None,
        message: None,
        extra: Default::default(),
    };
    let err = w
        .ara
        .send_event(
            &w.krisamin_agent,
            &conv,
            "hail.task.status",
            content::to_content(&late),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(code(&err), ErrorCode::Forbidden);
}

// ---- negative tests --------------------------------------------------------

async fn raw(
    net: &MemoryNet,
    method: &str,
    url: &str,
    body: &[u8],
    headers: Vec<(String, String)>,
) -> HttpResponse {
    net.send(HttpRequest {
        method: method.into(),
        url: url.into(),
        headers,
        body: body.to_vec(),
    })
    .await
    .unwrap()
}

fn error_code(answer: &HttpResponse) -> ErrorCode {
    serde_json::from_slice::<ErrorBody>(&answer.body)
        .unwrap()
        .code
}

const RESOLVE: &str =
    "https://hail.example.com/_hail/federation/v1/resolve/%40jeamxn.assistant%3Aexample.com";

fn signed_resolve(
    w: &World,
    signer: &SigningKey,
    destination: &str,
    nonce: &str,
) -> Vec<(String, String)> {
    let now = w.clock.now_ms() / 1000;
    sign_with(
        signer,
        "GET",
        RESOLVE,
        &name(destination),
        b"",
        Window {
            created: now,
            expires: now + 300,
            nonce,
        },
    )
    .pairs()
    .iter()
    .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
    .collect()
}

#[tokio::test]
async fn request_signature_failures_answer_401() {
    let w = world();
    let good = key("ara.ax", "ed25519:2026a");

    // Baseline: a correct request passes.
    let h = signed_resolve(&w, &good, "example.com", "nonce-baseline-0001");
    let ok = raw(&w.net, "GET", RESOLVE, b"", h.clone()).await;
    assert_eq!(ok.status, 200, "{}", String::from_utf8_lossy(&ok.body));

    // Replayed nonce.
    let replay = raw(&w.net, "GET", RESOLVE, b"", h).await;
    assert_eq!(
        (replay.status, error_code(&replay)),
        (401, ErrorCode::Unauthorized)
    );

    // Broken signature: one byte of the signature changed.
    let mut h = signed_resolve(&w, &good, "example.com", "nonce-broken-00001");
    let sig = h.iter_mut().find(|(n, _)| n == "Signature").unwrap();
    let flipped = if sig.1.as_bytes()[8] == b'A' {
        'B'
    } else {
        'A'
    };
    sig.1.replace_range(8..9, &flipped.to_string());
    let broken = raw(&w.net, "GET", RESOLVE, b"", h).await;
    assert_eq!(
        (broken.status, error_code(&broken)),
        (401, ErrorCode::Unauthorized)
    );
    assert!(String::from_utf8_lossy(&broken.body).contains("step 8"));

    // Expired key: the 2025 key retired before this request was made.
    let old = key("ara.ax", "ed25519:2025a");
    let h = signed_resolve(&w, &old, "example.com", "nonce-oldkey-00001");
    let expired = raw(&w.net, "GET", RESOLVE, b"", h).await;
    assert_eq!(
        (expired.status, error_code(&expired)),
        (401, ErrorCode::Unauthorized)
    );
    assert!(String::from_utf8_lossy(&expired.body).contains("step 7"));

    // Destination names another server.
    let h = signed_resolve(&w, &good, "other.example", "nonce-dest-0000001");
    let wrong = raw(&w.net, "GET", RESOLVE, b"", h).await;
    assert_eq!(
        (wrong.status, error_code(&wrong)),
        (401, ErrorCode::Unauthorized)
    );
    assert!(String::from_utf8_lossy(&wrong.body).contains("step 3"));

    // A forged request with someone else's nonce did not burn it.
    let h = signed_resolve(&w, &good, "example.com", "nonce-broken-00001");
    assert_eq!(raw(&w.net, "GET", RESOLVE, b"", h).await.status, 200);
}

#[tokio::test]
async fn owner_policy_hides_the_agent() {
    let w = world();
    let hidden = w
        .example
        .create_agent("jeamxn.private", &w.jeamxn, "Private assistant", vec![])
        .unwrap();
    let handle = Handle::parse("@jeamxn.private:example.com").unwrap();
    let err = w.ara.client().resolve(&handle).await.unwrap_err();
    assert_eq!(err.code(), Some(&ErrorCode::NotFound));
    // Hidden looks exactly like missing.
    let missing = w
        .ara
        .client()
        .resolve(&Handle::parse("@nobody:example.com").unwrap())
        .await
        .unwrap_err();
    assert_eq!(err, missing);
    // Knocks on it get the same 404.
    let err = w
        .ara
        .knock(&w.krisamin_agent, &hidden, "hello", vec![skill_scope()])
        .await
        .unwrap_err();
    assert_eq!(code(&err), ErrorCode::NotFound);
}

fn deep_chain(w: &World, hops: usize, repeat: bool) -> Chain {
    let mut c = chain(w);
    for i in 1..hops {
        let next = if repeat && i == hops - 1 {
            w.krisamin_agent.clone()
        } else {
            PrincipalId::generate(&name("ara.ax"), T0 + i as u64)
        };
        c = c.extend(next);
    }
    c
}

#[tokio::test]
async fn chain_limits() {
    let w = world();
    let (grant_id, conv) = connect(&w, Approval::Auto).await;
    let skill = SkillId::parse(SKILL).unwrap();
    let ask = |c: Chain| {
        let w = &w;
        let skill = skill.clone();
        let grant = grant_id.clone();
        let conv = conv.clone();
        async move {
            w.ara
                .request_task(
                    &w.krisamin_agent,
                    &conv,
                    &skill,
                    vec![Part::text("x")],
                    Some(grant),
                    None,
                    Some(&c),
                )
                .await
                .1
        }
    };
    // Four hops are fine.
    ask(deep_chain(&w, 4, false)).await.unwrap();
    // Five hops.
    let err = ask(deep_chain(&w, 5, false)).await.unwrap_err();
    assert_eq!(code(&err), ErrorCode::ChainTooDeep);
    // A principal twice in via.
    let err = ask(deep_chain(&w, 3, true)).await.unwrap_err();
    assert_eq!(code(&err), ErrorCode::ChainTooDeep);
}

#[tokio::test]
async fn revoked_grant_stops_tasks() {
    let w = world();
    let (grant_id, conv) = connect(&w, Approval::Auto).await;
    w.example.revoke_grant(&w.jeamxn, &grant_id).await.unwrap();
    let skill = SkillId::parse(SKILL).unwrap();
    let (_, sent) = w
        .ara
        .request_task(
            &w.krisamin_agent,
            &conv,
            &skill,
            vec![Part::text("x")],
            Some(grant_id),
            None,
            Some(&chain(&w)),
        )
        .await;
    assert_eq!(code(&sent.unwrap_err()), ErrorCode::GrantRequired);
    // Messages still pass: the conversation stays, the grant is gone.
    w.ara
        .send_text(&w.krisamin_agent, &conv, "ok, no more tasks")
        .await
        .unwrap();
}

#[tokio::test]
async fn revoking_cancels_a_waiting_task() {
    let w = world();
    let (grant_id, conv) = connect(&w, Approval::Ask).await;
    let skill = SkillId::parse(SKILL).unwrap();
    let (_, sent) = w
        .ara
        .request_task(
            &w.krisamin_agent,
            &conv,
            &skill,
            vec![Part::text("x")],
            Some(grant_id.clone()),
            None,
            Some(&chain(&w)),
        )
        .await;
    sent.unwrap();
    w.example.revoke_grant(&w.jeamxn, &grant_id).await.unwrap();
    let states: Vec<TaskState> = statuses(&w.ara, &conv)
        .into_iter()
        .map(|s| s.state)
        .collect();
    assert_eq!(states, vec![TaskState::AuthRequired, TaskState::Canceled]);
}

#[tokio::test]
async fn blocked_sender_is_dropped_silently() {
    let w = world();
    let (_, conv) = connect(&w, Approval::Auto).await;
    let before = w.example.conversation(&conv).unwrap().events.len();
    w.example
        .block(&w.jeamxn, BlockTarget::Principal(w.krisamin_agent.clone()));
    // The sender sees a normal success answer with an event ID.
    let id = w
        .ara
        .send_text(&w.krisamin_agent, &conv, "are you there?")
        .await
        .unwrap();
    let host = w.example.conversation(&conv).unwrap();
    assert_eq!(host.events.len(), before, "nothing was stored");
    assert!(!host.has_event(&id));
    // A new knock is answered pending, then declined, never "blocked".
    let status = w
        .ara
        .knock(
            &w.krisamin_agent,
            &w.jeamxn_agent,
            "again",
            vec![skill_scope()],
        )
        .await
        .unwrap();
    assert_eq!(status.status, KnockState::Pending);
    let later = w
        .ara
        .client()
        .knock_status(&name("example.com"), &status.knock_id)
        .await
        .unwrap();
    assert_eq!(
        (later.status, later.answer),
        (KnockState::Declined, Some(KnockAnswer::Decline))
    );
    assert!(w.example.pending_knocks(&w.jeamxn).is_empty());
}

#[tokio::test]
async fn turn_limit_of_thirty() {
    let w = world();
    let (_, conv) = connect(&w, Approval::Auto).await;
    for i in 0..30 {
        w.ara
            .send_text(&w.krisamin_agent, &conv, &format!("turn {i}"))
            .await
            .unwrap();
    }
    let err = w
        .ara
        .send_text(&w.krisamin_agent, &conv, "turn 31")
        .await
        .unwrap_err();
    assert_eq!(code(&err), ErrorCode::BudgetExceeded);
}

#[tokio::test]
async fn knock_rate_limit_and_unsigned_requests() {
    let w = world();
    for _ in 0..3 {
        w.ara
            .knock(
                &w.krisamin_agent,
                &w.jeamxn_agent,
                "hello",
                vec![skill_scope()],
            )
            .await
            .unwrap();
    }
    let err = w
        .ara
        .knock(
            &w.krisamin_agent,
            &w.jeamxn_agent,
            "hello",
            vec![skill_scope()],
        )
        .await
        .unwrap_err();
    assert_eq!(code(&err), ErrorCode::RateLimited);
    // A day later the pair may knock again.
    w.clock.advance(24 * 3_600_000 + 1);
    w.ara
        .knock(
            &w.krisamin_agent,
            &w.jeamxn_agent,
            "hello",
            vec![skill_scope()],
        )
        .await
        .unwrap();

    // Resolve without a signature is refused.
    let answer = raw(&w.net, "GET", RESOLVE, b"", vec![]).await;
    assert_eq!(
        (answer.status, error_code(&answer)),
        (401, ErrorCode::Unauthorized)
    );
    // Public endpoints need none.
    let url = format!("https://hail.example.com{FEDERATION_PREFIX}/server");
    assert_eq!(raw(&w.net, "GET", &url, b"", vec![]).await.status, 200);
}

#[tokio::test]
async fn discovery_refuses_private_addresses_and_falls_back() {
    let w = world();
    // A server whose name points into a private network.
    w.net.set_address("internal.example", "10.0.0.5");
    let err = w
        .ara
        .client()
        .server_info(&name("internal.example"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, hailprotocol_client::ClientError::NonPublicAddress(_)),
        "{err:?}"
    );
    // SRV fallback when there is no well-known file.
    w.net.serve(
        "api.srv.example:8448",
        "34.64.30.2",
        router(w.example.clone()),
    );
    w.net.set_address("srv.example", "34.64.30.1");
    w.net.set_srv(
        "_hail._tcp.srv.example",
        vec![hailprotocol_client::SrvRecord {
            priority: 10,
            weight: 5,
            port: 8448,
            target: "api.srv.example".into(),
        }],
        7200,
    );
    let target = w
        .ara
        .client()
        .discovery()
        .locate(&name("srv.example"))
        .await
        .unwrap();
    assert_eq!(
        (target.host.as_str(), target.port),
        ("api.srv.example", 8448)
    );
}

#[tokio::test]
async fn task_request_names_a_performer_the_host_checks() {
    // spec/07 Section 5: a joined member other than the sender; left out
    // only in a direct conversation.
    let w = world();
    let (grant_id, conv) = connect(&w, Approval::Auto).await;
    let skill = SkillId::parse(SKILL).unwrap();
    let ask = |performer: Option<PrincipalId>| {
        let w = &w;
        let skill = skill.clone();
        let grant = grant_id.clone();
        let conv = conv.clone();
        async move {
            w.ara
                .request_task_to(
                    &w.krisamin_agent,
                    &conv,
                    performer.as_ref(),
                    &skill,
                    vec![Part::text("x")],
                    Some(grant),
                    None,
                    Some(&chain(w)),
                )
                .await
                .1
        }
    };
    let err = ask(Some(w.krisamin_agent.clone())).await.unwrap_err();
    assert_eq!(code(&err), ErrorCode::BadEvent);
    let err = ask(Some(w.jeamxn.clone())).await.unwrap_err();
    assert_eq!(code(&err), ErrorCode::BadEvent);
    ask(Some(w.jeamxn_agent.clone())).await.unwrap();
    // Direct: the other member performs.
    ask(None).await.unwrap();
    let named: Vec<Option<PrincipalId>> = w
        .example
        .conversation(&conv)
        .unwrap()
        .events
        .iter()
        .filter(|e| e.event_type() == "hail.task.request")
        .filter_map(content::from_event::<content::TaskRequest>)
        .map(|r| r.performer)
        .collect();
    assert_eq!(named, vec![Some(w.jeamxn_agent.clone()), None]);
    let done = statuses(&w.example, &conv)
        .into_iter()
        .filter(|s| s.state == TaskState::Completed)
        .count();
    assert_eq!(done, 2);
}

// ---- draft 3 ----------------------------------------------------------------

#[tokio::test]
async fn persons_start_with_knock_and_agents_with_owner() {
    let w = world();
    let person = w.ara.store().principal(&w.krisamin).unwrap();
    assert_eq!(person.contact_policy, ContactPolicy::Knock);
    let agent = w.ara.store().principal(&w.krisamin_agent).unwrap();
    assert_eq!(agent.contact_policy, ContactPolicy::Owner);
}

#[tokio::test]
async fn server_info_lists_the_organization() {
    let w = world();
    let plain = serde_json::to_value(w.ara.server_info()).unwrap();
    assert!(plain.get("organization").is_none());
    assert!(hailprotocol_core::schema::check("server", &plain).is_ok());

    let mut config = Config::new(
        name("example.org"),
        "example.org",
        key("example.org", "ed25519:2026a"),
    );
    config.organization = vec![name("example.net")];
    let net = Arc::new(MemoryNet::new());
    let http: Arc<dyn Http> = net.clone();
    let c: Arc<dyn Clock> = w.clock.clone();
    let hs = Homeserver::new(config, Arc::new(MemoryStore::new()), http, net, c);
    let info = serde_json::to_value(hs.server_info()).unwrap();
    assert_eq!(info["organization"], serde_json::json!(["example.net"]));
    assert!(hailprotocol_core::schema::check("server", &info).is_ok());
}

async fn waiting_task(
    w: &World,
    budget: Option<Budget>,
) -> (ConversationId, hailprotocol_core::TaskId) {
    let (grant_id, conv) = connect(w, Approval::Ask).await;
    let (task_id, sent) = w
        .ara
        .request_task(
            &w.krisamin_agent,
            &conv,
            &SkillId::parse(SKILL).unwrap(),
            vec![Part::text("x")],
            Some(grant_id),
            budget,
            Some(&chain(w)),
        )
        .await;
    sent.unwrap();
    assert_eq!(
        w.example.pending_approvals(&w.jeamxn),
        vec![task_id.clone()]
    );
    (conv, task_id)
}

fn states(hs: &Homeserver, conv: &ConversationId) -> Vec<TaskState> {
    statuses(hs, conv).into_iter().map(|s| s.state).collect()
}

#[tokio::test]
async fn declined_approval_ends_rejected() {
    let w = world();
    let (conv, task_id) = waiting_task(&w, None).await;
    w.example.decline_task(&w.jeamxn, &task_id).await.unwrap();
    assert_eq!(
        states(&w.ara, &conv),
        vec![TaskState::AuthRequired, TaskState::Rejected]
    );
    assert!(w.example.pending_approvals(&w.jeamxn).is_empty());
}

#[tokio::test]
async fn approval_wait_runs_out_after_seven_days() {
    let w = world();
    let (conv, task_id) = waiting_task(&w, None).await;
    w.clock.advance(hailprotocol_server::APPROVAL_WAIT_MS - 1);
    assert!(w.example.expire_approvals().await.unwrap().is_empty());
    w.clock.advance(1);
    assert_eq!(w.example.expire_approvals().await.unwrap(), vec![task_id]);
    assert_eq!(
        states(&w.ara, &conv),
        vec![TaskState::AuthRequired, TaskState::Failed]
    );
}

#[tokio::test]
async fn approval_wait_ends_at_the_request_deadline() {
    let w = world();
    let budget = Budget {
        max_turns: None,
        max_cost: None,
        deadline_ts: Some(T0 + 60_000),
    };
    let (conv, task_id) = waiting_task(&w, Some(budget)).await;
    w.clock.advance(59_000);
    assert!(w.example.expire_approvals().await.unwrap().is_empty());
    w.clock.advance(1_000);
    assert_eq!(w.example.expire_approvals().await.unwrap(), vec![task_id]);
    assert_eq!(
        states(&w.ara, &conv),
        vec![TaskState::AuthRequired, TaskState::Failed]
    );
}

#[tokio::test]
async fn bare_a2a_callers_follow_the_order_of_checks() {
    let w = world();
    let url = |p: &PrincipalId| {
        format!(
            "https://hail.example.com/_hail/a2a/v1/{}",
            hailprotocol_client::encode_path(p.as_str())
        )
    };
    let body = serde_json::to_vec(&serde_json::json!({
        "message": { "role": "ROLE_USER", "parts": [{ "text": "hi" }] },
        "metadata": { "https://hailprotocol.org/ext/v1": { "skill": SKILL } }
    }))
    .unwrap();
    // knock: a bare caller cannot knock, so the skill needs a grant.
    let a = raw(&w.net, "POST", &url(&w.jeamxn_agent), &body, vec![]).await;
    assert_eq!((a.status, error_code(&a)), (403, ErrorCode::GrantRequired));
    // owner: the agent is hidden.
    w.example
        .set_contact_policy(&w.jeamxn, &w.jeamxn_agent, ContactPolicy::Owner, vec![])
        .unwrap();
    let a = raw(&w.net, "POST", &url(&w.jeamxn_agent), &body, vec![]).await;
    assert_eq!((a.status, error_code(&a)), (404, ErrorCode::NotFound));
    // open with the skill public: it runs.
    w.example
        .set_contact_policy(
            &w.jeamxn,
            &w.jeamxn_agent,
            ContactPolicy::Open,
            vec![SkillId::parse(SKILL).unwrap()],
        )
        .unwrap();
    let a = raw(&w.net, "POST", &url(&w.jeamxn_agent), &body, vec![]).await;
    assert_eq!(a.status, 200);
    // A request that says it comes from a Hail server but carries no valid
    // signature is refused, not served as a bare caller.
    let a = raw(
        &w.net,
        "POST",
        &url(&w.jeamxn_agent),
        &body,
        vec![("hail-origin".into(), "ara.ax".into())],
    )
    .await;
    assert_eq!((a.status, error_code(&a)), (401, ErrorCode::Unauthorized));
}

// ---- handle renames (spec/02 Section 3, spec/04 Section 2, spec/09 Section 6) ----

const OLD: &str = "@krisamin.assistant:ara.ax";
const NEW: &str = "@krisamin.helper:ara.ax";

fn h(s: &str) -> Handle {
    Handle::parse(s).unwrap()
}

fn remote(e: hailprotocol_client::ClientError) -> (u16, ErrorBody) {
    match e {
        hailprotocol_client::ClientError::Remote { status, body } => (status, body),
        other => panic!("not a remote error: {other}"),
    }
}

fn handle_body(w: &World, over: &[(&str, serde_json::Value)]) -> serde_json::Value {
    let mut v = serde_json::json!({
        "principalId": w.krisamin_agent.as_str(),
        "handle": NEW,
        "previousHandle": OLD,
        "changedTs": w.clock.now_ms(),
    });
    for (k, x) in over {
        v[*k] = x.clone();
    }
    v
}

async fn post_handle(
    w: &World,
    signer: &SigningKey,
    path_principal: &str,
    body: &serde_json::Value,
    nonce: &str,
) -> HttpResponse {
    let url = format!(
        "https://hail.example.com/_hail/federation/v1/principals/{}/handle",
        hailprotocol_client::encode_path(path_principal)
    );
    let bytes = serde_json::to_vec(body).unwrap();
    let now = w.clock.now_ms() / 1000;
    let mut headers: Vec<(String, String)> = sign_with(
        signer,
        "POST",
        &url,
        &name("example.com"),
        &bytes,
        Window {
            created: now,
            expires: now + 300,
            nonce,
        },
    )
    .pairs()
    .iter()
    .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
    .collect();
    headers.push(("content-type".into(), "application/json".into()));
    raw(&w.net, "POST", &url, &bytes, headers).await
}

#[derive(Default)]
struct Queue(std::sync::Mutex<Vec<(ServerName, hailprotocol_core::wire::HandleUpdate)>>);

impl hailprotocol_server::HandleOutbox for Queue {
    fn queue(&self, server: &ServerName, update: &hailprotocol_core::wire::HandleUpdate) {
        self.0
            .lock()
            .unwrap()
            .push((server.clone(), update.clone()));
    }
}

#[tokio::test]
async fn a_peer_that_holds_the_principal_gets_the_new_handle_and_keeps_every_right() {
    let w = world();
    let (grant_id, conv) = connect(&w, Approval::Auto).await;
    assert_eq!(w.example.handle_of(&w.krisamin_agent), Some(h(OLD)));
    w.clock.advance(1000);
    let sent = w
        .ara
        .rename_handle(&w.krisamin_agent, "krisamin.helper")
        .await
        .unwrap();
    assert_eq!(sent.handle, h(NEW));
    assert_eq!(sent.previous_handle, h(OLD));
    assert_eq!(sent.changed_ts, w.clock.now_ms());
    assert!(w.ara.delivery_failures().is_empty());
    assert_eq!(w.example.handle_of(&w.krisamin_agent), Some(h(NEW)));
    let g = w.example.store().grant(&grant_id).unwrap();
    assert_eq!(g.grant.grantee, w.krisamin_agent);
    w.ara
        .send_text(&w.krisamin_agent, &conv, "still here")
        .await
        .unwrap();
    let host = w.example.conversation(&conv).unwrap();
    assert!(
        host.events
            .iter()
            .any(|e| e.sender().ok().as_ref() == Some(&w.krisamin_agent)
                && e.event_type() == "hail.message"
                && serde_json::Value::Object(e.content().clone())
                    .to_string()
                    .contains("still here")),
        "the renamed agent still sends"
    );
}

#[tokio::test]
async fn resolve_on_the_old_handle_answers_410_for_90_days() {
    let w = world();
    connect(&w, Approval::Auto).await;
    w.ara
        .rename_handle(&w.krisamin_agent, "krisamin.helper")
        .await
        .unwrap();
    let (status, body) = remote(w.example.client().resolve(&h(OLD)).await.unwrap_err());
    assert_eq!((status, body.code.clone()), (410, ErrorCode::HandleMoved));
    assert_eq!(body.extra.get("handle"), Some(&serde_json::json!(NEW)));
    assert!(body.message.contains("krisamin.helper"));
    let now = w.example.client().resolve(&h(NEW)).await.unwrap();
    assert_eq!(now.principal_id, w.krisamin_agent);

    let taken = w
        .ara
        .create_agent("krisamin.assistant", &w.krisamin, "Another", vec![])
        .unwrap_err();
    assert_eq!(code(&taken), ErrorCode::BadRequest);
    w.clock.advance(hailprotocol_server::MOVED_HANDLE_MS);
    let (status, _) = remote(w.example.client().resolve(&h(OLD)).await.unwrap_err());
    assert_eq!(status, 404);
    let other = w
        .ara
        .create_agent("krisamin.assistant", &w.krisamin, "Another", vec![])
        .unwrap();
    assert_ne!(other, w.krisamin_agent);
}

#[tokio::test]
async fn a_moved_handle_of_a_hidden_principal_answers_the_same_404() {
    let w = world();
    let hidden = w
        .ara
        .create_agent("krisamin.private", &w.krisamin, "Private", vec![])
        .unwrap();
    w.ara
        .rename_handle(&hidden, "krisamin.quiet")
        .await
        .unwrap();
    let (a_status, a) = remote(
        w.example
            .client()
            .resolve(&h("@krisamin.private:ara.ax"))
            .await
            .unwrap_err(),
    );
    let (b_status, b) = remote(
        w.example
            .client()
            .resolve(&h("@nobody:ara.ax"))
            .await
            .unwrap_err(),
    );
    assert_eq!((a_status, &a), (b_status, &b));
    assert_eq!(a.code, ErrorCode::NotFound);
    assert!(a.extra.get("handle").is_none());
}

#[tokio::test]
async fn the_client_does_not_cache_a_moved_answer_and_forgets_renamed_handles() {
    let w = world();
    connect(&w, Approval::Auto).await;
    let first = w.example.client().resolve(&h(OLD)).await.unwrap();
    assert_eq!(first.principal_id, w.krisamin_agent);
    w.ara
        .rename_handle(&w.krisamin_agent, "krisamin.helper")
        .await
        .unwrap();
    for _ in 0..2 {
        let (status, _) = remote(w.example.client().resolve(&h(OLD)).await.unwrap_err());
        assert_eq!(status, 410);
    }
}

#[tokio::test]
async fn a_rename_reaches_only_servers_that_hold_the_principal_through_the_outbox() {
    let w = world();
    let queue = Arc::new(Queue::default());
    w.ara.set_handle_outbox(queue.clone());
    let lonely = w
        .ara
        .create_agent("krisamin.lonely", &w.krisamin, "Lonely", vec![])
        .unwrap();
    w.ara
        .rename_handle(&lonely, "krisamin.alone")
        .await
        .unwrap();
    assert!(queue.0.lock().unwrap().is_empty());
    connect(&w, Approval::Auto).await;
    let u = w
        .ara
        .rename_handle(&w.krisamin_agent, "krisamin.helper")
        .await
        .unwrap();
    assert_eq!(
        queue.0.lock().unwrap().clone(),
        vec![(name("example.com"), u.clone())]
    );
    assert_eq!(w.example.handle_of(&w.krisamin_agent), Some(h(OLD)));
    w.ara
        .deliver_handle_now(&name("example.com"), &u)
        .await
        .unwrap();
    assert_eq!(w.example.handle_of(&w.krisamin_agent), Some(h(NEW)));
}

#[tokio::test]
async fn a_server_that_missed_the_update_catches_up_from_the_card() {
    let w = world();
    w.ara.set_handle_outbox(Arc::new(Queue::default()));
    connect(&w, Approval::Auto).await;
    w.ara
        .rename_handle(&w.krisamin_agent, "krisamin.helper")
        .await
        .unwrap();
    assert_eq!(w.example.handle_of(&w.krisamin_agent), Some(h(OLD)));
    w.clock.advance(1000);
    let (_, params) = w.example.peer_card(&w.krisamin_agent).await.unwrap();
    assert_eq!(params.principal_id, w.krisamin_agent);
    assert_eq!(w.example.handle_of(&w.krisamin_agent), Some(h(NEW)));
    w.clock.advance(1000);
    let late = handle_body(
        &w,
        &[
            ("handle", serde_json::json!(OLD)),
            ("previousHandle", serde_json::json!(NEW)),
            ("changedTs", serde_json::json!(w.clock.now_ms() - 5000)),
        ],
    );
    let answer = post_handle(
        &w,
        &key("ara.ax", "ed25519:2026a"),
        w.krisamin_agent.as_str(),
        &late,
        "nonce-handle-late-0001",
    )
    .await;
    assert_eq!(answer.status, 200);
    assert_eq!(w.example.handle_of(&w.krisamin_agent), Some(h(NEW)));
}

#[tokio::test]
async fn put_principal_keeps_the_stored_handle() {
    let w = world();
    let before = w.ara.store().principal(&w.krisamin_agent).unwrap();
    w.ara
        .rename_handle(&w.krisamin_agent, "krisamin.helper")
        .await
        .unwrap();
    let mut stale = before.clone();
    stale.name = "Renamed while stale".into();
    w.ara.store().put_principal(stale);
    let after = w.ara.store().principal(&w.krisamin_agent).unwrap();
    assert_eq!(after.handle, h(NEW));
    assert_eq!(after.name, "Renamed while stale");
    assert!(w.ara.store().principal_by_handle(&h(OLD)).is_none());
    assert_eq!(
        w.ara.store().moved_handle(&h(OLD)).unwrap().principal,
        w.krisamin_agent
    );
}

#[tokio::test]
async fn a_handle_update_checks_path_origin_handles_and_clock() {
    let w = world();
    connect(&w, Approval::Auto).await;
    let ara_key = key("ara.ax", "ed25519:2026a");
    let cases: Vec<(&str, SigningKey, String, serde_json::Value, u16, ErrorCode)> = vec![
        (
            "path",
            ara_key.clone(),
            w.krisamin.as_str().into(),
            handle_body(&w, &[]),
            400,
            ErrorCode::BadRequest,
        ),
        (
            "origin",
            key("example.com", "ed25519:2026a"),
            w.krisamin_agent.as_str().into(),
            handle_body(&w, &[]),
            403,
            ErrorCode::Forbidden,
        ),
        (
            "other principal",
            ara_key.clone(),
            w.jeamxn_agent.as_str().into(),
            handle_body(
                &w,
                &[
                    ("principalId", serde_json::json!(w.jeamxn_agent.as_str())),
                    ("handle", serde_json::json!("@jeamxn.helper:example.com")),
                    (
                        "previousHandle",
                        serde_json::json!("@jeamxn.assistant:example.com"),
                    ),
                ],
            ),
            403,
            ErrorCode::Forbidden,
        ),
        (
            "handle elsewhere",
            ara_key.clone(),
            w.krisamin_agent.as_str().into(),
            handle_body(
                &w,
                &[("handle", serde_json::json!("@krisamin.helper:example.com"))],
            ),
            400,
            ErrorCode::BadRequest,
        ),
        (
            "same handles",
            ara_key.clone(),
            w.krisamin_agent.as_str().into(),
            handle_body(&w, &[("handle", serde_json::json!(OLD))]),
            400,
            ErrorCode::BadRequest,
        ),
        (
            "future",
            ara_key.clone(),
            w.krisamin_agent.as_str().into(),
            handle_body(
                &w,
                &[("changedTs", serde_json::json!(w.clock.now_ms() + 61_000))],
            ),
            400,
            ErrorCode::BadRequest,
        ),
        (
            "shape",
            ara_key.clone(),
            w.krisamin_agent.as_str().into(),
            handle_body(&w, &[("extra", serde_json::json!(1))]),
            400,
            ErrorCode::BadRequest,
        ),
    ];
    for (i, (label, signer, path, body, status, code)) in cases.into_iter().enumerate() {
        let answer = post_handle(
            &w,
            &signer,
            &path,
            &body,
            &format!("nonce-handle-case-{i:04}"),
        )
        .await;
        assert_eq!(
            (answer.status, error_code(&answer)),
            (status, code),
            "{label}"
        );
    }
    assert_eq!(w.example.handle_of(&w.krisamin_agent), Some(h(OLD)));
    let ok = post_handle(
        &w,
        &ara_key,
        w.krisamin_agent.as_str(),
        &handle_body(
            &w,
            &[("changedTs", serde_json::json!(w.clock.now_ms() + 60_000))],
        ),
        "nonce-handle-ok-0001",
    )
    .await;
    assert_eq!(ok.status, 200);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&ok.body).unwrap(),
        serde_json::json!({})
    );
    assert_eq!(w.example.handle_of(&w.krisamin_agent), Some(h(NEW)));
}

#[tokio::test]
async fn a_handle_update_with_a_broken_signature_answers_401() {
    let w = world();
    connect(&w, Approval::Auto).await;
    let url = format!(
        "https://hail.example.com/_hail/federation/v1/principals/{}/handle",
        hailprotocol_client::encode_path(w.krisamin_agent.as_str())
    );
    let bytes = serde_json::to_vec(&handle_body(&w, &[])).unwrap();
    let now = w.clock.now_ms() / 1000;
    let mut headers: Vec<(String, String)> = sign_with(
        &key("ara.ax", "ed25519:2026a"),
        "POST",
        &url,
        &name("example.com"),
        &bytes,
        Window {
            created: now,
            expires: now + 300,
            nonce: "nonce-handle-broken1",
        },
    )
    .pairs()
    .iter()
    .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
    .collect();
    for (n, v) in headers.iter_mut() {
        if n.eq_ignore_ascii_case("signature") {
            let c = if v.as_bytes()[8] == b'A' { "B" } else { "A" };
            v.replace_range(8..9, c);
        }
    }
    headers.push(("content-type".into(), "application/json".into()));
    let answer = raw(&w.net, "POST", &url, &bytes, headers).await;
    assert_eq!(answer.status, 401);
    assert_eq!(w.example.handle_of(&w.krisamin_agent), Some(h(OLD)));
}

#[tokio::test]
async fn an_older_or_equal_handle_update_is_ignored_and_an_unknown_principal_stores_nothing() {
    let w = world();
    connect(&w, Approval::Auto).await;
    let k = key("ara.ax", "ed25519:2026a");
    w.clock.advance(1000);
    let t = w.clock.now_ms();
    let send = |body: serde_json::Value, nonce: &'static str| {
        let w = &w;
        let k = k.clone();
        async move {
            post_handle(w, &k, w.krisamin_agent.as_str(), &body, nonce)
                .await
                .status
        }
    };
    assert_eq!(
        send(
            handle_body(&w, &[("changedTs", serde_json::json!(t))]),
            "nonce-handle-mono-0001"
        )
        .await,
        200
    );
    assert_eq!(w.example.handle_of(&w.krisamin_agent), Some(h(NEW)));
    let older = |ts: u64| {
        handle_body(
            &w,
            &[
                ("handle", serde_json::json!("@krisamin.older:ara.ax")),
                ("previousHandle", serde_json::json!(NEW)),
                ("changedTs", serde_json::json!(ts)),
            ],
        )
    };
    assert_eq!(send(older(t - 1), "nonce-handle-mono-0002").await, 200);
    assert_eq!(send(older(t), "nonce-handle-mono-0003").await, 200);
    assert_eq!(w.example.handle_of(&w.krisamin_agent), Some(h(NEW)));

    let stranger = "@~01M9ZZZZZZZZZZZZZZZZZZZZZZ:ara.ax";
    let answer = post_handle(
        &w,
        &k,
        stranger,
        &handle_body(
            &w,
            &[
                ("principalId", serde_json::json!(stranger)),
                ("handle", serde_json::json!("@x.new:ara.ax")),
                ("previousHandle", serde_json::json!("@x:ara.ax")),
            ],
        ),
        "nonce-handle-mono-0004",
    )
    .await;
    assert_eq!(answer.status, 200);
    assert_eq!(
        w.example.handle_of(&PrincipalId::parse(stranger).unwrap()),
        None
    );
}

#[tokio::test]
async fn a_moved_answer_pointing_to_another_server_or_another_principal_is_refused() {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    let w = world();
    let krisamin = w.krisamin.as_str().to_owned();
    let router = axum::Router::new().fallback(move |uri: axum::http::Uri| {
        let krisamin = krisamin.clone();
        async move {
            let path = uri.path().to_owned();
            let (status, body) = if path.ends_with("/resolve/%40moved%3Aother.example.com") {
                (
                    StatusCode::GONE,
                    serde_json::json!({"code": "HAIL_HANDLE_MOVED", "message": "moved", "handle": "@krisamin:ara.ax"}),
                )
            } else if path.ends_with("/resolve/%40self%3Aother.example.com") {
                (
                    StatusCode::GONE,
                    serde_json::json!({"code": "HAIL_HANDLE_MOVED", "message": "moved", "handle": "@self:other.example.com"}),
                )
            } else if path.ends_with("/resolve/%40taken%3Aother.example.com") {
                (
                    StatusCode::OK,
                    serde_json::json!({
                        "handle": "@taken:other.example.com",
                        "handleChangedTs": 1,
                        "principalId": krisamin,
                        "kind": "person",
                        "cardUrl": "https://ara.ax/x"
                    }),
                )
            } else {
                (
                    StatusCode::NOT_FOUND,
                    serde_json::json!({"code": "HAIL_NOT_FOUND", "message": "Not found"}),
                )
            };
            (
                status,
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                body.to_string(),
            )
                .into_response()
        }
    });
    w.net.serve("other.example.com", "34.64.30.1", router);
    for moved in ["@moved:other.example.com", "@self:other.example.com"] {
        let (status, body) = remote(w.ara.client().resolve(&h(moved)).await.unwrap_err());
        assert_eq!(
            (status, body.code.clone()),
            (404, ErrorCode::NotFound),
            "{moved}"
        );
        assert!(body.extra.get("handle").is_none());
    }
    let taken = w
        .ara
        .client()
        .resolve(&h("@taken:other.example.com"))
        .await
        .unwrap_err();
    assert!(
        matches!(taken, hailprotocol_client::ClientError::BadAnswer(_)),
        "{taken}"
    );
}

#[tokio::test]
async fn a_card_read_just_before_a_rename_does_not_hide_the_update() {
    let w = world();
    let queue = Arc::new(Queue::default());
    w.ara.set_handle_outbox(queue.clone());
    connect(&w, Approval::Auto).await;
    // example.com misses the first rename and catches up from the card.
    let first = w
        .ara
        .rename_handle(&w.krisamin_agent, "krisamin.helper")
        .await
        .unwrap();
    w.clock.advance(5000);
    let (_, params) = w.example.peer_card(&w.krisamin_agent).await.unwrap();
    assert_eq!(
        (params.handle.clone(), params.handle_changed_ts),
        (h(NEW), first.changed_ts)
    );
    assert_eq!(w.example.handle_of(&w.krisamin_agent), Some(h(NEW)));
    // The next rename has a time of ara.ax no later than when example.com
    // read the card, and still wins.
    let second = w
        .ara
        .rename_handle(&w.krisamin_agent, "krisamin.third")
        .await
        .unwrap();
    w.ara
        .deliver_handle_now(&name("example.com"), &second)
        .await
        .unwrap();
    assert_eq!(
        w.example.handle_of(&w.krisamin_agent),
        Some(h("@krisamin.third:ara.ax"))
    );
    let r = w
        .example
        .resolve_handle(&h("@krisamin.third:ara.ax"))
        .await
        .unwrap();
    assert_eq!(r.handle_changed_ts, second.changed_ts);
    assert_eq!(queue.0.lock().unwrap().len(), 2);
}

// One direct conversation per pair (spec/06 Section 1.1, spec/08 Section 3).

mod pair {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hailprotocol_core::{GrantId, Opaque};
    use hailprotocol_server::store::{
        Conversation, GrantRecord, HandleRename, KnockRecord, MergeRecord, MovedHandle, PeerHandle,
        Principal,
    };
    use serde_json::Value;

    use super::*;

    /// A store that does not find direct conversations by pair for `blind` calls,
    /// like a server from before draft 5.
    pub struct OldStore {
        inner: MemoryStore,
        pub blind: AtomicUsize,
    }

    impl OldStore {
        pub fn new(blind: usize) -> Arc<Self> {
            Arc::new(Self {
                inner: MemoryStore::new(),
                blind: AtomicUsize::new(blind),
            })
        }
    }

    impl Store for OldStore {
        fn principal(&self, id: &PrincipalId) -> Option<Principal> {
            self.inner.principal(id)
        }
        fn principal_by_handle(&self, h: &Handle) -> Option<Principal> {
            self.inner.principal_by_handle(h)
        }
        fn put_principal(&self, p: Principal) {
            self.inner.put_principal(p)
        }
        fn rename_handle(&self, r: HandleRename) {
            self.inner.rename_handle(r)
        }
        fn moved_handle(&self, h: &Handle) -> Option<MovedHandle> {
            self.inner.moved_handle(h)
        }
        fn peer_handle(&self, p: &PrincipalId) -> Option<PeerHandle> {
            self.inner.peer_handle(p)
        }
        fn put_peer_handle(&self, p: PeerHandle) {
            self.inner.put_peer_handle(p)
        }
        fn knock(&self, id: &Opaque) -> Option<KnockRecord> {
            self.inner.knock(id)
        }
        fn put_knock(&self, k: KnockRecord) {
            self.inner.put_knock(k)
        }
        fn knocks(&self) -> Vec<KnockRecord> {
            self.inner.knocks()
        }
        fn grant(&self, id: &GrantId) -> Option<GrantRecord> {
            self.inner.grant(id)
        }
        fn put_grant(&self, g: GrantRecord) {
            self.inner.put_grant(g)
        }
        fn grants_for_agent(&self, a: &PrincipalId) -> Vec<GrantRecord> {
            self.inner.grants_for_agent(a)
        }
        fn grants_of(&self, p: &PrincipalId) -> Vec<GrantRecord> {
            self.inner.grants_of(p)
        }
        fn conversation(&self, id: &ConversationId) -> Option<Conversation> {
            self.inner.conversation(id)
        }
        fn put_conversation(&self, c: Conversation) {
            self.inner.put_conversation(c)
        }
        fn conversation_ids(&self) -> Vec<ConversationId> {
            self.inner.conversation_ids()
        }
        fn directs_of(&self, a: &PrincipalId, b: &PrincipalId) -> Vec<ConversationId> {
            if self
                .blind
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
            {
                return vec![];
            }
            self.inner.directs_of(a, b)
        }
        fn merge(&self, c: &ConversationId) -> Option<MergeRecord> {
            self.inner.merge(c)
        }
        fn merges(&self) -> Vec<MergeRecord> {
            self.inner.merges()
        }
        fn put_merge(&self, m: MergeRecord) {
            self.inner.put_merge(m)
        }
        fn transaction(&self, o: &ServerName, id: &str) -> Option<Value> {
            self.inner.transaction(o, id)
        }
        fn put_transaction(&self, o: &ServerName, id: &str, a: Value) {
            self.inner.put_transaction(o, id, a)
        }
    }

    #[derive(Default)]
    struct Log(Mutex<Vec<(ConversationId, ConversationId)>>);
    impl MergeHook for Log {
        fn merged(&self, merged: &ConversationId, successor: &ConversationId) {
            self.0
                .lock()
                .unwrap()
                .push((merged.clone(), successor.clone()));
        }
    }
    impl Log {
        fn all(&self) -> Vec<(ConversationId, ConversationId)> {
            self.0.lock().unwrap().clone()
        }
    }

    fn notes() -> Scope {
        Scope::parse("skill:notes.read").unwrap()
    }

    /// jeamxn's agent knocks krisamin's agent and krisamin accepts.
    async fn knock_back(w: &World) -> (Opaque, GrantId, ConversationId) {
        w.ara
            .set_contact_policy(&w.krisamin, &w.krisamin_agent, ContactPolicy::Knock, vec![])
            .unwrap();
        let sent = w
            .example
            .knock(
                &w.jeamxn_agent,
                &w.krisamin_agent,
                "jeamxn wants notes.",
                vec![notes()],
            )
            .await
            .unwrap();
        let inbox = w.ara.pending_knocks(&w.krisamin);
        w.ara
            .answer_knock(
                &w.krisamin,
                &inbox[0].id,
                OwnerAnswer::accept(Approval::Auto),
            )
            .await
            .unwrap();
        let status = w
            .example
            .client()
            .knock_status(&name("ara.ax"), &sent.knock_id)
            .await
            .unwrap();
        assert_eq!(status.status, KnockState::Accepted);
        (
            sent.knock_id,
            status.grant_id.unwrap(),
            status.conversation.unwrap(),
        )
    }

    fn tombstone(hs: &Homeserver, conv: &ConversationId) -> Option<Value> {
        hs.conversation(conv)?
            .events
            .iter()
            .find(|e| e.event_type() == "hail.conversation.tombstone")
            .map(|e| e.to_value()["content"].clone())
    }

    #[tokio::test]
    async fn knock_back_reuses_the_conversation_and_both_grants_stay() {
        let w = world();
        let (first_grant, conv) = connect(&w, Approval::Auto).await;
        w.clock.advance(1000);
        let (_, back_grant, back) = knock_back(&w).await;
        assert_eq!(back, conv);
        assert!(w.example.grant(&first_grant).is_some());
        let g = w.ara.grant(&back_grant).expect("second grant");
        assert_eq!(g.grant.grantee, w.jeamxn_agent);
        w.example
            .send_text(&w.jeamxn_agent, &conv, "Back on the same line.")
            .await
            .unwrap();
        let last = w
            .ara
            .conversation(&conv)
            .unwrap()
            .events
            .last()
            .unwrap()
            .to_value();
        assert_eq!(
            last["content"]["parts"][0]["text"],
            "Back on the same line."
        );
    }

    #[tokio::test]
    async fn two_old_conversations_merge_into_the_earlier_one() {
        let old = OldStore::new(usize::MAX);
        let w = world_with(old.clone(), Arc::new(MemoryStore::new()));
        let ara_log = Arc::new(Log::default());
        let ex_log = Arc::new(Log::default());
        w.ara.set_merge_hook(ara_log.clone());
        w.example.set_merge_hook(ex_log.clone());
        let (first_grant, first) = connect(&w, Approval::Auto).await;
        w.clock.advance(1000);
        let (knock_id, back_grant, back) = knock_back(&w).await;
        assert_ne!(back, first);
        assert_eq!(back.server_name(), name("ara.ax"));
        w.example.join(&w.jeamxn_agent, &back).await.unwrap();
        w.ara
            .send_text(&w.krisamin_agent, &back, "In the second one.")
            .await
            .unwrap();

        old.blind.store(0, Ordering::SeqCst);
        let r = w
            .ara
            .merge_directs(&w.krisamin_agent, &w.jeamxn_agent)
            .await
            .unwrap();
        assert_eq!(
            r,
            MergeResult {
                survivor: Some(first.clone()),
                merged: vec![back.clone()],
                waiting: vec![]
            }
        );
        let t = tombstone(&w.example, &back).expect("participant copy has it");
        assert_eq!(t["successor"], first.as_str());
        assert_eq!(t["reason"], "merged");
        assert_eq!(ara_log.all(), vec![(back.clone(), first.clone())]);
        assert_eq!(ex_log.all(), vec![(back.clone(), first.clone())]);
        let e = w
            .ara
            .send_text(&w.krisamin_agent, &back, "late")
            .await
            .unwrap_err();
        assert_eq!(code(&e), ErrorCode::Forbidden);
        let e = w
            .example
            .send_text(&w.jeamxn_agent, &back, "late")
            .await
            .unwrap_err();
        assert_eq!(code(&e), ErrorCode::Forbidden);
        let copy = w.example.conversation(&back).unwrap();
        assert_eq!(
            copy.events
                .iter()
                .filter(|e| e.event_type() == "hail.message")
                .count(),
            1
        );
        assert!(w.ara.grant(&back_grant).is_some());
        assert!(w.example.grant(&first_grant).is_some());
        let status = w
            .example
            .client()
            .knock_status(&name("ara.ax"), &knock_id)
            .await
            .unwrap();
        assert_eq!(status.conversation, Some(first.clone()));
        let again = w
            .ara
            .merge_directs(&w.jeamxn_agent, &w.krisamin_agent)
            .await
            .unwrap();
        assert_eq!(
            again,
            MergeResult {
                survivor: Some(first),
                merged: vec![],
                waiting: vec![]
            }
        );
        assert_eq!(ara_log.all().len(), 1);
    }

    #[tokio::test]
    async fn a_merge_waits_for_a_running_task() {
        let old = OldStore::new(usize::MAX);
        let w = world_with(Arc::new(MemoryStore::new()), old.clone());
        let (_, _, back) = knock_back(&w).await;
        w.example.join(&w.jeamxn_agent, &back).await.unwrap();
        w.clock.advance(1000);
        let (later, task_id) = waiting_task(&w, None).await;
        assert_ne!(later, back);

        old.blind.store(0, Ordering::SeqCst);
        let r = w
            .example
            .merge_directs(&w.jeamxn_agent, &w.krisamin_agent)
            .await
            .unwrap();
        assert_eq!(
            r,
            MergeResult {
                survivor: Some(back.clone()),
                merged: vec![],
                waiting: vec![later.clone()]
            }
        );
        assert_eq!(
            w.example.merge_record(&later).map(|m| m.state),
            Some(MergeState::Waiting)
        );
        assert!(tombstone(&w.ara, &later).is_none());

        w.example.approve_task(&w.jeamxn, &task_id).await.unwrap();
        assert_eq!(states(&w.ara, &later).last(), Some(&TaskState::Completed));
        assert_eq!(
            w.example.merge_record(&later).map(|m| m.state),
            Some(MergeState::Done)
        );
        assert_eq!(
            tombstone(&w.ara, &later).unwrap()["successor"],
            back.as_str()
        );
    }

    #[tokio::test]
    async fn a_conversation_made_in_a_race_merges_on_its_own() {
        let old = OldStore::new(0);
        let w = world_with(Arc::new(MemoryStore::new()), old.clone());
        let (_, _, back) = knock_back(&w).await;
        w.example.join(&w.jeamxn_agent, &back).await.unwrap();
        w.clock.advance(1000);
        let sent = w
            .ara
            .knock(
                &w.krisamin_agent,
                &w.jeamxn_agent,
                "again",
                vec![skill_scope()],
            )
            .await
            .unwrap();
        let inbox = w.example.pending_knocks(&w.jeamxn);
        old.blind.store(1, Ordering::SeqCst);
        w.example
            .answer_knock(&w.jeamxn, &inbox[0].id, OwnerAnswer::accept(Approval::Auto))
            .await
            .unwrap();
        let made = w
            .example
            .conversation_ids()
            .into_iter()
            .find(|c| c.server_name() == name("example.com"))
            .expect("a second conversation");
        assert_eq!(
            w.example.conversation(&made).unwrap().merged_into(),
            Some(back.clone())
        );
        let status = w
            .ara
            .client()
            .knock_status(&name("example.com"), &sent.knock_id)
            .await
            .unwrap();
        assert_eq!(status.conversation, Some(back));
    }

    #[tokio::test]
    async fn only_the_creator_tombstones_a_direct_conversation() {
        let w = world();
        let (_, conv) = connect(&w, Approval::Auto).await;
        let e = w
            .ara
            .send_event(
                &w.krisamin_agent,
                &conv,
                "hail.conversation.tombstone",
                serde_json::json!({ "successor": "!~01M95SJ22CCRV4T91Z5ACM02MZ:ara.ax", "reason": "merged" }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(code(&e), ErrorCode::Forbidden);
    }

    #[tokio::test]
    async fn a_performer_that_does_not_host_checks_the_grant_and_runs_the_task() {
        let w = world();
        let (_, conv) = connect(&w, Approval::Auto).await;
        w.ara.set_agent(&w.krisamin_agent, Arc::new(Scheduler));
        let (_, back_grant, back) = knock_back(&w).await;
        assert_eq!(back, conv);
        assert_eq!(conv.server_name(), name("example.com"));
        let (ok, sent) = w
            .example
            .request_task(
                &w.jeamxn_agent,
                &conv,
                &SkillId::parse("notes.read").unwrap(),
                vec![Part::text("Monday")],
                Some(back_grant),
                None,
                None,
            )
            .await;
        sent.unwrap();
        let mine: Vec<TaskState> = statuses(&w.example, &conv)
            .into_iter()
            .filter(|s| s.task_id == ok)
            .map(|s| s.state)
            .collect();
        assert_eq!(mine, vec![TaskState::Working, TaskState::Completed]);

        let (no, sent) = w
            .example
            .request_task(
                &w.jeamxn_agent,
                &conv,
                &SkillId::parse("files.delete").unwrap(),
                vec![Part::text("all")],
                None,
                None,
                None,
            )
            .await;
        sent.unwrap();
        let rejected: Vec<TaskStatus> = statuses(&w.example, &conv)
            .into_iter()
            .filter(|s| s.task_id == no)
            .collect();
        assert_eq!(rejected.len(), 1);
        assert_eq!(rejected[0].state, TaskState::Rejected);
        assert!(format!("{:?}", rejected[0].message).contains("HAIL_GRANT_REQUIRED"));
    }
}
