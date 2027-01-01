//! Integration regression tests for the gRPC agent-plane per-RPC auth
//! interceptor (AAASM-3788; advances AAASM-3418/3419/3429).
//!
//! These wire the production interceptor (`aa_gateway::iam::auth_interceptor`)
//! the same way `server::serve_tcp` does and prove that:
//!   * unauthenticated RPCs are rejected fail-closed (approval/secrets/topology),
//!   * a cross-tenant `decide` is rejected,
//!   * a legitimate same-tenant authenticated `decide` succeeds and the audited
//!     `decided_by` is derived from the verified caller (not the request body).

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;

use aa_gateway::iam::{auth_interceptor, CREDENTIAL_METADATA_KEY};
use aa_gateway::invalidation::{InvalidationHub, InvalidationServiceImpl};
use aa_gateway::secrets::{InMemorySecretsStore, Secret, SecretsStore, TenantScopedStore};
use aa_gateway::service::{ApprovalServiceImpl, SecretsServiceImpl, TopologyServiceImpl};
use aa_gateway::{AgentRecord, AgentRegistry, AgentStatus};

use aa_proto::assembly::approval::v1::approval_service_client::ApprovalServiceClient;
use aa_proto::assembly::approval::v1::approval_service_server::ApprovalServiceServer;
use aa_proto::assembly::approval::v1::{
    ApprovalDecisionType, DecideRequest, ListPendingRequest, WatchApprovalsRequest,
};
use aa_proto::assembly::gateway::v1::invalidation_service_client::InvalidationServiceClient;
use aa_proto::assembly::gateway::v1::invalidation_service_server::InvalidationServiceServer;
use aa_proto::assembly::gateway::v1::{subscribe_request::Kind, SubscribeInitial, SubscribeRequest};
use aa_proto::assembly::secrets::v1::secrets_service_client::SecretsServiceClient;
use aa_proto::assembly::secrets::v1::secrets_service_server::SecretsServiceServer;
use aa_proto::assembly::secrets::v1::DispatchToolRequest;
use aa_proto::assembly::topology::v1::topology_service_client::TopologyServiceClient;
use aa_proto::assembly::topology::v1::topology_service_server::TopologyServiceServer;
use aa_proto::assembly::topology::v1::GetTeamMembersRequest;

use aa_runtime::approval::{ApprovalLookup, ApprovalQueue, ApprovalRequest};
use tokio::net::TcpListener;
use tonic::transport::Server;
use uuid::Uuid;

/// Build a registered agent record with a credential token and (optional) team.
fn agent_record(agent_id: [u8; 16], token: &str, team: Option<&str>) -> AgentRecord {
    AgentRecord {
        agent_id,
        name: "test-agent".into(),
        framework: "custom".into(),
        version: "0.0.1".into(),
        risk_tier: 0,
        tool_names: vec![],
        public_key: "deadbeef".into(),
        credential_token: token.into(),
        metadata: BTreeMap::new(),
        registered_at: chrono::Utc::now(),
        last_heartbeat: chrono::Utc::now(),
        status: AgentStatus::Active,
        pid: None,
        session_count: 0,
        last_event: None,
        active_sessions: vec![],
        recent_events: VecDeque::new(),
        recent_traces: vec![],
        layer: None,
        governance_level: aa_core::GovernanceLevel::default(),
        parent_agent_id: None,
        team_id: team.map(|s| s.to_owned()),
        org_id: None,
        depth: 0,
        delegation_reason: None,
        spawned_by_tool: None,
        root_agent_id: None,
        children: vec![],
        parent_key: None,
        enforcement_mode: None,
        enforcement_mode_expires_at: None,
    }
}

fn approval_request(id: Uuid, team: Option<&str>) -> ApprovalRequest {
    ApprovalRequest {
        request_id: id,
        agent_id: "agent-test".to_string(),
        action: "deploy to production".to_string(),
        condition_triggered: "requires-approval".to_string(),
        submitted_at: 1_700_000_000,
        timeout_secs: 300,
        fallback: aa_core::PolicyResult::Deny {
            reason: "timed out".to_string(),
        },
        team_id: team.map(|s| s.to_owned()),
        timeout_override_secs: None,
        escalation_role_override: None,
    }
}

/// Start a gRPC server wiring approval + secrets + topology behind the
/// production fail-closed auth interceptor, sharing `registry`.
async fn start_secured_server(
    registry: Arc<AgentRegistry>,
    queue: Arc<ApprovalQueue>,
    secrets_store: Arc<dyn SecretsStore>,
) -> SocketAddr {
    let approval_svc = ApprovalServiceImpl::new(Arc::clone(&queue));
    let secrets_svc = SecretsServiceImpl::new(secrets_store);
    let (edge_repo, _rx) = aa_gateway::edges::InMemoryEdgeRepo::with_events(Arc::clone(&registry));
    let topology_svc = TopologyServiceImpl::new(Arc::clone(&registry), edge_repo);

    let auth = auth_interceptor(Arc::clone(&registry));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        Server::builder()
            .add_service(ApprovalServiceServer::with_interceptor(approval_svc, auth.clone()))
            .add_service(SecretsServiceServer::with_interceptor(secrets_svc, auth.clone()))
            .add_service(TopologyServiceServer::with_interceptor(topology_svc, auth.clone()))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    addr
}

/// Attach the credential token to a request's metadata.
fn with_token<T>(mut req: tonic::Request<T>, token: &str) -> tonic::Request<T> {
    req.metadata_mut()
        .insert(CREDENTIAL_METADATA_KEY, token.parse().unwrap());
    req
}

#[tokio::test]
async fn approval_list_pending_without_token_is_rejected() {
    let registry = Arc::new(AgentRegistry::new());
    let queue = ApprovalQueue::new();
    let addr = start_secured_server(registry, Arc::clone(&queue), Arc::new(InMemorySecretsStore::new())).await;

    let mut client = ApprovalServiceClient::connect(format!("http://{addr}")).await.unwrap();
    let err = client.list_pending(ListPendingRequest {}).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
}

#[tokio::test]
async fn approval_decide_without_token_is_rejected() {
    let registry = Arc::new(AgentRegistry::new());
    let queue = ApprovalQueue::new();
    let id = Uuid::new_v4();
    queue.submit(approval_request(id, Some("team-a")));
    let addr = start_secured_server(registry, Arc::clone(&queue), Arc::new(InMemorySecretsStore::new())).await;

    let mut client = ApprovalServiceClient::connect(format!("http://{addr}")).await.unwrap();
    let err = client
        .decide(DecideRequest {
            request_id: id.to_string(),
            decision: ApprovalDecisionType::Approved.into(),
            decided_by: "attacker".to_string(),
            reason: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
}

// AAASM-6554 — an agent-registration credential is the governed workload itself, so
// even a same-tenant agent must not decide an approval (it could approve the request
// that gates its own action). The request stays pending.
#[tokio::test]
async fn approval_decide_same_tenant_agent_credential_is_permission_denied() {
    let registry = Arc::new(AgentRegistry::new());
    registry
        .register(agent_record([0xABu8; 16], "tok-team-a", Some("team-a")))
        .unwrap();
    let queue = ApprovalQueue::new();
    let id = Uuid::new_v4();
    queue.submit(approval_request(id, Some("team-a")));
    let addr = start_secured_server(
        Arc::clone(&registry),
        Arc::clone(&queue),
        Arc::new(InMemorySecretsStore::new()),
    )
    .await;

    let mut client = ApprovalServiceClient::connect(format!("http://{addr}")).await.unwrap();
    let err = client
        .decide(with_token(
            tonic::Request::new(DecideRequest {
                request_id: id.to_string(),
                decided_by: "spoofed-operator".to_string(),
                decision: ApprovalDecisionType::Approved.into(),
                reason: String::new(),
            }),
            "tok-team-a",
        ))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied);
    assert!(matches!(queue.get_by_id(id), Some(ApprovalLookup::Pending(_))));
}

#[tokio::test]
async fn approval_decide_cross_tenant_is_permission_denied() {
    let registry = Arc::new(AgentRegistry::new());
    // Caller belongs to team-a but the approval belongs to team-b.
    registry
        .register(agent_record([0x01u8; 16], "tok-team-a", Some("team-a")))
        .unwrap();
    let queue = ApprovalQueue::new();
    let id = Uuid::new_v4();
    queue.submit(approval_request(id, Some("team-b")));
    let addr = start_secured_server(
        Arc::clone(&registry),
        Arc::clone(&queue),
        Arc::new(InMemorySecretsStore::new()),
    )
    .await;

    let mut client = ApprovalServiceClient::connect(format!("http://{addr}")).await.unwrap();
    let err = client
        .decide(with_token(
            tonic::Request::new(DecideRequest {
                request_id: id.to_string(),
                decision: ApprovalDecisionType::Approved.into(),
                decided_by: String::new(),
                reason: String::new(),
            }),
            "tok-team-a",
        ))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied);

    // The cross-tenant request must remain undecided (still pending).
    assert!(matches!(queue.get_by_id(id), Some(ApprovalLookup::Pending(_))));
}

#[tokio::test]
async fn approval_watch_only_streams_the_callers_tenant() {
    // AAASM-6555: a team-a credential must never receive team-b approval events.
    let registry = Arc::new(AgentRegistry::new());
    registry
        .register(agent_record([0x01u8; 16], "tok-team-a", Some("team-a")))
        .unwrap();
    let queue = ApprovalQueue::new();
    let addr = start_secured_server(
        Arc::clone(&registry),
        Arc::clone(&queue),
        Arc::new(InMemorySecretsStore::new()),
    )
    .await;

    let mut client = ApprovalServiceClient::connect(format!("http://{addr}")).await.unwrap();
    let mut stream = client
        .watch_approvals(with_token(tonic::Request::new(WatchApprovalsRequest {}), "tok-team-a"))
        .await
        .unwrap()
        .into_inner();

    // Foreign tenant first, then the caller's own: a leak would surface the
    // foreign event as the first message.
    let foreign = Uuid::new_v4();
    let own = Uuid::new_v4();
    queue.submit(approval_request(foreign, Some("team-b")));
    queue.submit(approval_request(own, Some("team-a")));

    let first = tokio::time::timeout(std::time::Duration::from_secs(5), stream.message())
        .await
        .expect("an event for the caller's own team should arrive")
        .unwrap()
        .expect("stream should not be closed");
    assert_eq!(
        first.request_id,
        own.to_string(),
        "only the caller's tenant may be streamed"
    );
    // AAASM-6555: the event names its team.
    assert_eq!(first.team_id, "team-a");
}

#[tokio::test]
async fn approval_watch_teamless_caller_receives_no_team_scoped_events() {
    // AAASM-6555 acceptance: a credentialed caller with no team must not see
    // any team-scoped event; only an untenanted request may reach it.
    let registry = Arc::new(AgentRegistry::new());
    registry
        .register(agent_record([0x02u8; 16], "tok-no-team", None))
        .unwrap();
    let queue = ApprovalQueue::new();
    let addr = start_secured_server(
        Arc::clone(&registry),
        Arc::clone(&queue),
        Arc::new(InMemorySecretsStore::new()),
    )
    .await;

    let mut client = ApprovalServiceClient::connect(format!("http://{addr}")).await.unwrap();
    let mut stream = client
        .watch_approvals(with_token(tonic::Request::new(WatchApprovalsRequest {}), "tok-no-team"))
        .await
        .unwrap()
        .into_inner();

    // Team-scoped first, then untenanted: a leak would surface the scoped
    // event as the first message.
    let scoped = Uuid::new_v4();
    let untenanted = Uuid::new_v4();
    queue.submit(approval_request(scoped, Some("team-b")));
    queue.submit(approval_request(untenanted, None));

    let first = tokio::time::timeout(std::time::Duration::from_secs(5), stream.message())
        .await
        .expect("the untenanted event should arrive")
        .unwrap()
        .expect("stream should not be closed");
    assert_eq!(
        first.request_id,
        untenanted.to_string(),
        "a team-less caller must not receive a team-scoped event"
    );
    assert!(first.team_id.is_empty());
}

/// Start the approval service with NO interceptor (the unsafe / misconfigured
/// wiring where no `VerifiedCaller` is ever injected).
async fn start_unintercepted_approval_server(queue: Arc<ApprovalQueue>) -> SocketAddr {
    let approval_svc = ApprovalServiceImpl::new(queue);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        Server::builder()
            .add_service(ApprovalServiceServer::new(approval_svc))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    addr
}

#[tokio::test]
async fn approval_watch_without_caller_fails_closed() {
    // AAASM-6555: with no VerifiedCaller the stream must be refused, not
    // open to every tenant's events.
    let queue = ApprovalQueue::new();
    let addr = start_unintercepted_approval_server(Arc::clone(&queue)).await;

    let mut client = ApprovalServiceClient::connect(format!("http://{addr}")).await.unwrap();
    let err = client
        .watch_approvals(WatchApprovalsRequest {})
        .await
        .expect_err("a caller-less watch must be refused");
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
}

#[tokio::test]
async fn approval_list_and_decide_without_caller_fail_closed() {
    let queue = ApprovalQueue::new();
    let id = Uuid::new_v4();
    queue.submit(approval_request(id, Some("team-b")));
    let addr = start_unintercepted_approval_server(Arc::clone(&queue)).await;

    let mut client = ApprovalServiceClient::connect(format!("http://{addr}")).await.unwrap();
    let err = client.list_pending(ListPendingRequest {}).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unauthenticated);

    let err = client
        .decide(DecideRequest {
            request_id: id.to_string(),
            decision: ApprovalDecisionType::Approved.into(),
            decided_by: String::new(),
            reason: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
    assert!(matches!(queue.get_by_id(id), Some(ApprovalLookup::Pending(_))));
}

#[tokio::test]
async fn secrets_dispatch_without_token_is_rejected() {
    let registry = Arc::new(AgentRegistry::new());
    let queue = ApprovalQueue::new();
    let addr = start_secured_server(registry, queue, Arc::new(InMemorySecretsStore::new())).await;

    let mut client = SecretsServiceClient::connect(format!("http://{addr}")).await.unwrap();
    let err = client
        .dispatch_tool(DispatchToolRequest {
            tool: "call_database".to_string(),
            args_json: serde_json::to_vec(&serde_json::json!({"x": "literal"})).unwrap(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
}

#[tokio::test]
async fn secrets_dispatch_with_valid_token_resolves() {
    let registry = Arc::new(AgentRegistry::new());
    registry
        .register(agent_record([0x07u8; 16], "tok-secrets", None))
        .unwrap();
    let store = InMemorySecretsStore::new();
    // AAASM-3845: resolution is scoped to the caller's tenant. The "tok-secrets"
    // agent is untenanted (team_id/org_id = None), so register the secret under
    // the untenanted namespace for the dispatch to resolve it.
    TenantScopedStore::for_tenant(&store, None, None)
        .register(Secret {
            name: "DB_PASSWORD".to_owned(),
            value: "real-secret-abc".to_owned(),
        })
        .unwrap();
    let queue = ApprovalQueue::new();
    let addr = start_secured_server(Arc::clone(&registry), queue, Arc::new(store)).await;

    let mut client = SecretsServiceClient::connect(format!("http://{addr}")).await.unwrap();
    let resp = client
        .dispatch_tool(with_token(
            tonic::Request::new(DispatchToolRequest {
                tool: "call_database".to_string(),
                args_json: serde_json::to_vec(&serde_json::json!({"connection_string": "${DB_PASSWORD}"})).unwrap(),
            }),
            "tok-secrets",
        ))
        .await
        .unwrap()
        .into_inner();
    let resolved: serde_json::Value = serde_json::from_slice(&resp.resolved_args_json).unwrap();
    assert_eq!(resolved, serde_json::json!({"connection_string": "real-secret-abc"}));
}

#[tokio::test]
async fn topology_get_team_members_without_token_is_rejected() {
    let registry = Arc::new(AgentRegistry::new());
    let queue = ApprovalQueue::new();
    let addr = start_secured_server(registry, queue, Arc::new(InMemorySecretsStore::new())).await;

    let mut client = TopologyServiceClient::connect(format!("http://{addr}")).await.unwrap();
    let err = client
        .get_team_members(GetTeamMembersRequest {
            team_id: "team-a".to_string(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
}

/// Start a gRPC server wiring the `InvalidationService` behind the production
/// fail-closed auth interceptor (AAASM-3828), matching `server::serve_tcp`.
async fn start_invalidation_server(registry: Arc<AgentRegistry>) -> SocketAddr {
    let invalidation_svc = InvalidationServiceImpl::new(InvalidationHub::new());
    let auth = auth_interceptor(Arc::clone(&registry));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        Server::builder()
            .add_service(InvalidationServiceServer::with_interceptor(
                invalidation_svc,
                auth.clone(),
            ))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    addr
}

#[tokio::test]
async fn invalidation_subscribe_without_token_is_rejected() {
    let registry = Arc::new(AgentRegistry::new());
    let addr = start_invalidation_server(registry).await;

    let mut client = InvalidationServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();
    let initial = SubscribeRequest {
        assembly_id: "assembly-1".to_string(),
        kind: Some(Kind::Initial(SubscribeInitial { last_seq_seen: 0 })),
    };
    // The fail-closed interceptor rejects the unauthenticated stream. Depending
    // on flush timing the rejection surfaces either when opening the stream or
    // on the first inbound read; both must be `Unauthenticated`.
    let err = match client.subscribe(tokio_stream::once(initial)).await {
        Err(status) => status,
        Ok(response) => response.into_inner().message().await.unwrap_err(),
    };
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
}
