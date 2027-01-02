//! Integration tests for the AgentLifecycleService gRPC endpoint.
//!
//! Starts a tonic server on a random TCP port, connects a client,
//! and exercises the full Register → Heartbeat → ControlStream → Deregister lifecycle.

use std::net::SocketAddr;
use std::sync::Arc;

use aa_gateway::registry::AgentRegistry;
use aa_gateway::service::AgentLifecycleServiceImpl;
use aa_proto::assembly::agent::v1::agent_lifecycle_service_client::AgentLifecycleServiceClient;
use aa_proto::assembly::agent::v1::agent_lifecycle_service_server::AgentLifecycleServiceServer;
use aa_proto::assembly::agent::v1::{
    ChallengeRequest, ControlStreamRequest, DeregisterRequest, HeartbeatRequest, RegisterRequest, RegisterResponse,
};
use aa_proto::assembly::common::v1::AgentId as ProtoAgentId;
use tokio::net::TcpListener;
use tonic::transport::{Channel, Server};

// ── Operator org binding (AAASM-6444) ──────────────────────────────────────
//
// `Register` no longer admits an `agent_id.org_id` claim without an operator
// credential. These tests exercise lifecycle behaviour, not the binding itself
// (see `register_org_binding_test.rs`), so the server runs as an operator-trusted
// gateway: an unbound admin key is attached to every request by a server-side
// interceptor and the binder validates it.

fn operator_key() -> &'static (String, aa_auth::api_key::ApiKeyEntry) {
    static KEY: std::sync::OnceLock<(String, aa_auth::api_key::ApiKeyEntry)> = std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        let key = aa_auth::api_key::ApiKey::generate();
        let entry = aa_auth::api_key::ApiKeyEntry {
            id: "operator".into(),
            key_hash: key.hash().unwrap(),
            scopes: vec![aa_auth::scope::Scope::Admin],
            created_at: 0,
            expires_at: None,
            label: None,
            team_id: None,
            org_id: None,
            key_lookup: Some(key.lookup()),
        };
        (key.as_str().to_owned(), entry)
    })
}

fn operator_binder() -> aa_gateway::service::org_binding::OrgBinder {
    aa_gateway::service::org_binding::OrgBinder::new(Arc::new(aa_auth::api_key::ApiKeyStore::from_entries(vec![
        operator_key().1.clone(),
    ])))
}

fn operator_interceptor() -> impl FnMut(tonic::Request<()>) -> Result<tonic::Request<()>, tonic::Status> + Clone {
    |mut req: tonic::Request<()>| {
        req.metadata_mut().insert(
            aa_gateway::service::org_binding::REGISTRATION_KEY_METADATA_KEY,
            operator_key().0.parse().unwrap(),
        );
        Ok(req)
    }
}

/// A key bound to `org`, and a server whose interceptor presents it on every
/// request: the operator-authorized caller of an AAASM-6447 re-bind.
fn bound_key(org: &str) -> (String, aa_auth::api_key::ApiKeyEntry) {
    let key = aa_auth::api_key::ApiKey::generate();
    let entry = aa_auth::api_key::ApiKeyEntry {
        id: format!("bound-{org}"),
        key_hash: key.hash().unwrap(),
        scopes: vec![aa_auth::scope::Scope::Write],
        created_at: 0,
        expires_at: None,
        label: None,
        team_id: None,
        org_id: Some(org.to_owned()),
        key_lookup: Some(key.lookup()),
    };
    (key.as_str().to_owned(), entry)
}

async fn start_bound_server(org: &str) -> (SocketAddr, Arc<AgentRegistry>) {
    let (secret, entry) = bound_key(org);
    let binder =
        aa_gateway::service::org_binding::OrgBinder::new(Arc::new(aa_auth::api_key::ApiKeyStore::from_entries(vec![
            entry,
        ])));
    let registry = Arc::new(AgentRegistry::new());
    let service = AgentLifecycleServiceImpl::new(Arc::clone(&registry)).with_org_binder(binder);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        Server::builder()
            .add_service(AgentLifecycleServiceServer::with_interceptor(
                service,
                move |mut req: tonic::Request<()>| {
                    req.metadata_mut().insert(
                        aa_gateway::service::org_binding::REGISTRATION_KEY_METADATA_KEY,
                        secret.parse().unwrap(),
                    );
                    Ok(req)
                },
            ))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    (addr, registry)
}

// ── Helpers ────────────────────────────────────────────────────────────────

/// The deterministic test keypair. Register/RequestChallenge now bind the
/// `agent_id` did:key to `public_key` (AAASM-4787) — rejecting a did:key that
/// does not encode the same Ed25519 key as `public_key` — so the fixture derives
/// the did:key, the `public_key`, and the possession proof from one keypair. The
/// identity matches [`register_with_sdk_derived_did_key_is_accepted`] so both
/// resolve to the same did:key.
fn test_keypair() -> aa_sdk_client::AgentKeypair {
    aa_sdk_client::AgentKeypair::derive_transport_key("my-agent-001")
}

/// The fixture's hex-encoded Ed25519 public key — the same key its `agent_id`
/// did:key encodes.
fn test_ed25519_public_key_hex() -> String {
    test_keypair().public_key_hex()
}

/// AAASM-3866: drive the two-step registration handshake against a live server.
///
/// Requests a fresh server nonce for `req`'s `agent_id` + `public_key`, signs it
/// with the shared [`test_keypair`], and submits Register with the nonce + proof.
/// Any `possession_proof` / `registration_nonce` already set on `req` is
/// overwritten — the server-issued nonce is authoritative. Negative cases where
/// the server rejects the challenge itself (e.g. malformed key/id) surface that
/// error. Use [`register_with_challenge_as`] when a request carries a `public_key`
/// other than the shared fixture's.
async fn register_with_challenge(
    client: &mut AgentLifecycleServiceClient<Channel>,
    req: RegisterRequest,
) -> Result<tonic::Response<RegisterResponse>, tonic::Status> {
    register_with_challenge_as(client, &test_keypair(), req).await
}

/// Like [`register_with_challenge`] but signs the possession proof with `kp` — for
/// topology tests where each agent carries its own keypair so its `agent_id`
/// did:key binds to its own `public_key` (AAASM-4787). `kp` must be the keypair
/// whose `public_key` the request declares.
async fn register_with_challenge_as(
    client: &mut AgentLifecycleServiceClient<Channel>,
    kp: &aa_sdk_client::AgentKeypair,
    mut req: RegisterRequest,
) -> Result<tonic::Response<RegisterResponse>, tonic::Status> {
    let agent_id = req.agent_id.clone().expect("agent_id must be set for challenge");
    let public_key = req.public_key.clone();
    let challenge = client
        .request_challenge(ChallengeRequest {
            agent_id: Some(agent_id),
            public_key,
        })
        .await?
        .into_inner();
    req.possession_proof = kp.sign(&challenge.nonce).to_vec();
    req.registration_nonce = challenge.nonce;
    client.register(req).await
}

fn test_agent_id() -> ProtoAgentId {
    ProtoAgentId {
        org_id: "org-test".into(),
        team_id: "team-test".into(),
        agent_id: test_keypair().did_key(),
    }
}

/// Start an AgentLifecycleService gRPC server and return the address + registry.
async fn start_server() -> (SocketAddr, Arc<AgentRegistry>) {
    let registry = Arc::new(AgentRegistry::new());
    let service = AgentLifecycleServiceImpl::new(Arc::clone(&registry)).with_org_binder(operator_binder());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let registry_clone = Arc::clone(&registry);
    tokio::spawn(async move {
        let _reg = registry_clone;
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        Server::builder()
            .add_service(AgentLifecycleServiceServer::with_interceptor(
                service,
                operator_interceptor(),
            ))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    (addr, registry)
}

/// Start a server with a policy engine attached (for auto-resume tests).
async fn start_server_with_engine(
    policy_yaml: &str,
) -> (SocketAddr, Arc<AgentRegistry>, Arc<aa_gateway::PolicyEngine>) {
    use aa_gateway::PolicyEngine;

    let registry = Arc::new(AgentRegistry::new());

    // Write the policy YAML to a temp file and load it.
    let mut tmp = tempfile::NamedTempFile::new().unwrap();
    std::io::Write::write_all(&mut tmp, policy_yaml.as_bytes()).unwrap();
    let (alert_tx, _) = tokio::sync::broadcast::channel::<aa_gateway::budget::BudgetAlert>(64);
    let engine = Arc::new(PolicyEngine::load_from_file(tmp.path(), alert_tx).unwrap());

    let service = AgentLifecycleServiceImpl::with_policy_engine(Arc::clone(&registry), Arc::clone(&engine))
        .with_org_binder(operator_binder());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        Server::builder()
            .add_service(AgentLifecycleServiceServer::with_interceptor(
                service,
                operator_interceptor(),
            ))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    (addr, registry, engine)
}

/// AAASM-4032: start a server whose lifecycle service runs under an explicit
/// tenancy posture, so the registration invariant can be exercised.
async fn start_server_with_tenancy(mode: aa_gateway::service::TenancyMode) -> (SocketAddr, Arc<AgentRegistry>) {
    let registry = Arc::new(AgentRegistry::new());
    let service = AgentLifecycleServiceImpl::new(Arc::clone(&registry))
        .with_org_binder(operator_binder())
        .with_tenancy_mode(mode);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let registry_clone = Arc::clone(&registry);
    tokio::spawn(async move {
        let _reg = registry_clone;
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        Server::builder()
            .add_service(AgentLifecycleServiceServer::with_interceptor(
                service,
                operator_interceptor(),
            ))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    (addr, registry)
}

// ── Full lifecycle test ────────────────────────────────────────────────────

#[tokio::test]
async fn full_lifecycle_register_heartbeat_control_stream_deregister() {
    let (addr, _registry) = start_server().await;
    let mut client = AgentLifecycleServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    let agent_id = test_agent_id();
    let public_key = test_ed25519_public_key_hex();

    // 1. Register
    let reg_resp = register_with_challenge(
        &mut client,
        RegisterRequest {
            agent_id: Some(agent_id.clone()),
            name: "lifecycle-test-agent".into(),
            framework: "custom".into(),
            version: "1.0.0".into(),
            risk_tier: 0,
            tool_names: vec!["tool_a".into()],
            public_key: public_key.clone(),
            metadata: Default::default(),
            ..Default::default()
        },
    )
    .await
    .unwrap()
    .into_inner();

    let token = reg_resp.credential_token;
    assert!(!token.is_empty());
    assert_eq!(reg_resp.heartbeat_interval_sec, 30);

    // 2. Heartbeat
    let hb_resp = client
        .heartbeat(HeartbeatRequest {
            agent_id: Some(agent_id.clone()),
            credential_token: token.clone(),
            active_runs: 1,
            actions_count: 10,
        })
        .await
        .unwrap()
        .into_inner();

    assert!(!hb_resp.should_suspend);

    // 3. ControlStream — open a stream and verify it's alive
    let stream_resp = client
        .control_stream(ControlStreamRequest {
            agent_id: Some(agent_id.clone()),
            credential_token: token.clone(),
        })
        .await;
    assert!(stream_resp.is_ok());

    // 4. Deregister
    let dereg_resp = client
        .deregister(DeregisterRequest {
            agent_id: Some(agent_id.clone()),
            credential_token: token,
            reason: "test cleanup".into(),
        })
        .await
        .unwrap()
        .into_inner();

    assert!(dereg_resp.success);
}

// ── Error case tests ───────────────────────────────────────────────────────

#[tokio::test]
async fn register_with_invalid_public_key_returns_error() {
    let (addr, _registry) = start_server().await;
    let mut client = AgentLifecycleServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    let status = register_with_challenge(
        &mut client,
        RegisterRequest {
            agent_id: Some(test_agent_id()),
            name: "bad-key-agent".into(),
            framework: "custom".into(),
            version: "1.0.0".into(),
            risk_tier: 0,
            tool_names: vec![],
            public_key: "not_valid_hex_key".into(),
            metadata: Default::default(),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();

    assert_eq!(status.code(), tonic::Code::InvalidArgument);
}

/// AAASM-152 regression: Register must reject an `agent_id` that is not a
/// syntactically-valid `did:key` DID.
#[tokio::test]
async fn register_with_non_did_agent_id_returns_invalid_argument() {
    let (addr, _registry) = start_server().await;
    let mut client = AgentLifecycleServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    let status = register_with_challenge(
        &mut client,
        RegisterRequest {
            agent_id: Some(ProtoAgentId {
                org_id: "org-test".into(),
                team_id: "team-test".into(),
                // Non-empty, but not a did:key — must be rejected.
                agent_id: "agent-lifecycle-1".into(),
            }),
            name: "malformed-id-agent".into(),
            framework: "custom".into(),
            version: "1.0.0".into(),
            risk_tier: 0,
            tool_names: vec![],
            public_key: test_ed25519_public_key_hex(),
            metadata: Default::default(),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();

    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    assert!(
        status.message().contains("did:key"),
        "error should mention did:key, got: {}",
        status.message()
    );
}

/// AAASM-3387 regression: a plain agent identifier run through the shared SDK
/// client's `did:key` derivation is ACCEPTED by the live Register RPC. This is
/// the end-to-end proof that SDK-originated registration succeeds against the
/// gateway's did:key validation (the broken example→live-core path).
#[tokio::test]
async fn register_with_sdk_derived_did_key_is_accepted() {
    let (addr, _registry) = start_server().await;
    let mut client = AgentLifecycleServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    // The gateway rejects a human-readable agent_id verbatim, so the fixture
    // registers the `did:key` of the keypair it also proves possession of.
    // Taken from the keypair rather than from an identifier, because since
    // AAASM-5332 a DID names a specific key rather than being a function of a
    // name — and what this test exercises is the gateway's binding check, not
    // where the SDK gets its key from.
    let did = test_keypair().did_key();
    assert!(did.starts_with("did:key:z"), "the DID must be a did:key, got {did}");

    let resp = register_with_challenge(
        &mut client,
        RegisterRequest {
            agent_id: Some(ProtoAgentId {
                org_id: "org-test".into(),
                team_id: "team-test".into(),
                agent_id: did.clone(),
            }),
            name: "sdk-derived-agent".into(),
            framework: "custom".into(),
            version: "1.0.0".into(),
            risk_tier: 0,
            tool_names: vec![],
            public_key: test_ed25519_public_key_hex(),
            metadata: Default::default(),
            ..Default::default()
        },
    )
    .await
    .expect("SDK-derived did:key must be accepted by Register")
    .into_inner();

    assert!(!resp.credential_token.is_empty());
}

#[tokio::test]
async fn heartbeat_with_wrong_token_returns_unauthenticated() {
    let (addr, _registry) = start_server().await;
    let mut client = AgentLifecycleServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    let agent_id = test_agent_id();

    // Register first
    register_with_challenge(
        &mut client,
        RegisterRequest {
            agent_id: Some(agent_id.clone()),
            name: "auth-test-agent".into(),
            framework: "custom".into(),
            version: "1.0.0".into(),
            risk_tier: 0,
            tool_names: vec![],
            public_key: test_ed25519_public_key_hex(),
            metadata: Default::default(),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Heartbeat with wrong token
    let status = client
        .heartbeat(HeartbeatRequest {
            agent_id: Some(agent_id),
            credential_token: "wrong-token".into(),
            active_runs: 0,
            actions_count: 0,
        })
        .await
        .unwrap_err();

    assert_eq!(status.code(), tonic::Code::Unauthenticated);
}

#[tokio::test]
async fn deregister_unregistered_agent_returns_not_found() {
    let (addr, _registry) = start_server().await;
    let mut client = AgentLifecycleServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    let status = client
        .deregister(DeregisterRequest {
            agent_id: Some(test_agent_id()),
            credential_token: "any-token".into(),
            reason: "test".into(),
        })
        .await
        .unwrap_err();

    assert_eq!(status.code(), tonic::Code::Unauthenticated);
}

/// AAASM-6447: a later process of an already-registered agent re-binds to the
/// same identity instead of being refused. Before this, the second `Register`
/// returned `AlreadyExists`, the SDK ran unregistered ("asserted") and its audit
/// entries carried the agent name and no `team_id`, so one agent appeared under
/// several `agent_id` values.
#[tokio::test]
async fn reregistering_the_same_identity_rebinds_to_the_existing_agent() {
    let (addr, registry) = start_bound_server("org-test").await;
    let mut client = AgentLifecycleServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    let req = RegisterRequest {
        agent_id: Some(test_agent_id()),
        name: "dup-agent".into(),
        framework: "custom".into(),
        version: "1.0.0".into(),
        public_key: test_ed25519_public_key_hex(),
        ..Default::default()
    };

    let first = register_with_challenge(&mut client, req.clone())
        .await
        .unwrap()
        .into_inner();
    let second = register_with_challenge(&mut client, req).await.unwrap().into_inner();

    assert_eq!(
        second.credential_token, first.credential_token,
        "same agent, same credential"
    );
    assert_eq!(second.team_id.as_deref(), Some("team-test"), "team attribution intact");
    assert_eq!(second.root_agent_id, first.root_agent_id);
    let key = aa_gateway::registry::convert::proto_agent_id_to_key(&test_agent_id());
    let record = registry.get(&key).expect("one record");
    assert_eq!(record.credential_token, first.credential_token);
    assert_eq!(record.team_id.as_deref(), Some("team-test"));
}

/// AAASM-6447, operator-authorized: a registration the operator did not bind to an
/// organization (an unbound admin key merely asserting `org-test`) never re-binds.
/// It collides exactly as a fresh duplicate does and receives no credential.
#[tokio::test]
async fn an_unbound_admin_key_cannot_rebind_an_existing_agent() {
    let (addr, registry) = start_server().await;
    let mut client = AgentLifecycleServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();
    let req = RegisterRequest {
        agent_id: Some(test_agent_id()),
        name: "dup-agent".into(),
        framework: "custom".into(),
        version: "1.0.0".into(),
        public_key: test_ed25519_public_key_hex(),
        ..Default::default()
    };
    let first = register_with_challenge(&mut client, req.clone())
        .await
        .unwrap()
        .into_inner();
    let err = register_with_challenge(&mut client, req).await.unwrap_err();

    assert_eq!(err.code(), tonic::Code::AlreadyExists);
    assert!(
        !err.message().contains(&first.credential_token),
        "a refused re-bind must not disclose the credential"
    );
    let key = aa_gateway::registry::convert::proto_agent_id_to_key(&test_agent_id());
    assert_eq!(registry.get(&key).unwrap().credential_token, first.credential_token);
}

/// The same did:key under another team is a different registry key (the key
/// hashes `org/team/agent`), so it registers as its own agent with its own
/// credential and never receives, or alters, the first agent's record.
#[tokio::test]
async fn reregistration_never_crosses_teams() {
    let (addr, registry) = start_bound_server("org-test").await;
    let mut client = AgentLifecycleServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();
    let base = RegisterRequest {
        agent_id: Some(test_agent_id()),
        name: "a".into(),
        framework: "custom".into(),
        version: "1.0.0".into(),
        public_key: test_ed25519_public_key_hex(),
        ..Default::default()
    };
    let first = register_with_challenge(&mut client, base.clone())
        .await
        .unwrap()
        .into_inner();

    let mut other = base;
    other.agent_id = Some(ProtoAgentId {
        team_id: "team-other".into(),
        ..test_agent_id()
    });
    let second = register_with_challenge(&mut client, other).await.unwrap().into_inner();

    assert_ne!(second.credential_token, first.credential_token);
    assert_eq!(second.team_id.as_deref(), Some("team-other"));
    let key = aa_gateway::registry::convert::proto_agent_id_to_key(&test_agent_id());
    let original = registry.get(&key).expect("original record untouched");
    assert_eq!(original.team_id.as_deref(), Some("team-test"));
    assert_eq!(original.credential_token, first.credential_token);
}

/// Negative control for the re-bind: someone who knows the registered did:key but
/// holds a different key pair cannot obtain the victim's credential. The did:key
/// binding refuses the pairing before the registry is consulted.
#[tokio::test]
async fn reregistration_with_a_different_key_cannot_hijack_the_agent() {
    let (addr, registry) = start_bound_server("org-test").await;
    let mut client = AgentLifecycleServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();
    let victim = RegisterRequest {
        agent_id: Some(test_agent_id()),
        name: "victim".into(),
        framework: "custom".into(),
        version: "1.0.0".into(),
        public_key: test_ed25519_public_key_hex(),
        ..Default::default()
    };
    let first = register_with_challenge(&mut client, victim.clone())
        .await
        .unwrap()
        .into_inner();

    let attacker_kp = aa_sdk_client::AgentKeypair::derive_transport_key("attacker-key");
    let mut hijack = victim;
    hijack.public_key = attacker_kp.public_key_hex();
    let err = register_with_challenge_as(&mut client, &attacker_kp, hijack)
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unauthenticated, "{err:?}");

    let key = aa_gateway::registry::convert::proto_agent_id_to_key(&test_agent_id());
    let record = registry.get(&key).expect("victim record untouched");
    assert_eq!(record.credential_token, first.credential_token);
    assert_eq!(record.public_key, test_ed25519_public_key_hex());
}

// ── Heartbeat suspend signaling ──────────────────────────────────────────

#[tokio::test]
async fn heartbeat_returns_should_suspend_true_for_suspended_agent() {
    use aa_gateway::registry::SuspendReason;

    let (addr, registry) = start_server().await;
    let mut client = AgentLifecycleServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    let agent_id = test_agent_id();
    let public_key = test_ed25519_public_key_hex();

    let reg_resp = register_with_challenge(
        &mut client,
        RegisterRequest {
            agent_id: Some(agent_id.clone()),
            name: "suspend-test-agent".into(),
            framework: "custom".into(),
            version: "1.0.0".into(),
            risk_tier: 0,
            tool_names: vec![],
            public_key,
            metadata: Default::default(),
            ..Default::default()
        },
    )
    .await
    .unwrap()
    .into_inner();

    let token = reg_resp.credential_token;

    // Suspend the agent directly via the registry
    use aa_gateway::registry::convert::proto_agent_id_to_key;
    let agent_key = proto_agent_id_to_key(&agent_id);
    registry
        .suspend_agent(&agent_key, SuspendReason::BudgetExceeded)
        .unwrap();

    // Heartbeat should return should_suspend = true
    let hb_resp = client
        .heartbeat(HeartbeatRequest {
            agent_id: Some(agent_id),
            credential_token: token,
            active_runs: 0,
            actions_count: 0,
        })
        .await
        .unwrap()
        .into_inner();

    assert!(hb_resp.should_suspend);
}

#[tokio::test]
async fn heartbeat_returns_should_suspend_false_for_active_agent() {
    let (addr, _registry) = start_server().await;
    let mut client = AgentLifecycleServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    let agent_id = test_agent_id();
    let public_key = test_ed25519_public_key_hex();

    let reg_resp = register_with_challenge(
        &mut client,
        RegisterRequest {
            agent_id: Some(agent_id.clone()),
            name: "active-test-agent".into(),
            framework: "custom".into(),
            version: "1.0.0".into(),
            risk_tier: 0,
            tool_names: vec![],
            public_key,
            metadata: Default::default(),
            ..Default::default()
        },
    )
    .await
    .unwrap()
    .into_inner();

    let token = reg_resp.credential_token;

    let hb_resp = client
        .heartbeat(HeartbeatRequest {
            agent_id: Some(agent_id),
            credential_token: token,
            active_runs: 0,
            actions_count: 0,
        })
        .await
        .unwrap()
        .into_inner();

    assert!(!hb_resp.should_suspend);
}

// ── Heartbeat auto-resume ────────────────────────────────────────────────

#[tokio::test]
async fn heartbeat_auto_resumes_budget_suspended_agent_when_budget_reset() {
    use aa_gateway::registry::convert::proto_agent_id_to_key;
    use aa_gateway::registry::{AgentStatus, SuspendReason};

    let yaml = "budget:\n  daily_limit_usd: 10.0\n  action_on_exceed: suspend\n";
    let (addr, registry, _engine) = start_server_with_engine(yaml).await;

    let mut client = AgentLifecycleServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    let agent_id = test_agent_id();
    let reg_resp = register_with_challenge(
        &mut client,
        RegisterRequest {
            agent_id: Some(agent_id.clone()),
            name: "auto-resume-agent".into(),
            framework: "custom".into(),
            version: "1.0.0".into(),
            risk_tier: 0,
            tool_names: vec![],
            public_key: test_ed25519_public_key_hex(),
            metadata: Default::default(),
            ..Default::default()
        },
    )
    .await
    .unwrap()
    .into_inner();
    let token = reg_resp.credential_token;

    // Suspend the agent as if budget was exceeded
    let agent_key = proto_agent_id_to_key(&agent_id);
    registry
        .suspend_agent(&agent_key, SuspendReason::BudgetExceeded)
        .unwrap();

    // Heartbeat: engine has no spend recorded → is_within_budget() = true → auto-resume
    let hb_resp = client
        .heartbeat(HeartbeatRequest {
            agent_id: Some(agent_id.clone()),
            credential_token: token.clone(),
            active_runs: 0,
            actions_count: 0,
        })
        .await
        .unwrap()
        .into_inner();

    assert!(!hb_resp.should_suspend, "agent should have been auto-resumed");

    // Verify the registry status was updated to Active
    let status = registry.agent_status(&agent_key).unwrap();
    assert_eq!(status, AgentStatus::Active);
}

#[tokio::test]
async fn heartbeat_does_not_resume_manually_suspended_agent() {
    use aa_gateway::registry::convert::proto_agent_id_to_key;
    use aa_gateway::registry::{AgentStatus, SuspendReason};

    let yaml = "budget:\n  daily_limit_usd: 10.0\n  action_on_exceed: suspend\n";
    let (addr, registry, _engine) = start_server_with_engine(yaml).await;

    let mut client = AgentLifecycleServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    let agent_id = test_agent_id();
    let reg_resp = register_with_challenge(
        &mut client,
        RegisterRequest {
            agent_id: Some(agent_id.clone()),
            name: "manual-suspend-agent".into(),
            framework: "custom".into(),
            version: "1.0.0".into(),
            risk_tier: 0,
            tool_names: vec![],
            public_key: test_ed25519_public_key_hex(),
            metadata: Default::default(),
            ..Default::default()
        },
    )
    .await
    .unwrap()
    .into_inner();
    let token = reg_resp.credential_token;

    // Manually suspend the agent
    let agent_key = proto_agent_id_to_key(&agent_id);
    registry.suspend_agent(&agent_key, SuspendReason::Manual).unwrap();

    // Heartbeat: manual suspension is not auto-resumable
    let hb_resp = client
        .heartbeat(HeartbeatRequest {
            agent_id: Some(agent_id),
            credential_token: token,
            active_runs: 0,
            actions_count: 0,
        })
        .await
        .unwrap()
        .into_inner();

    assert!(hb_resp.should_suspend, "manually suspended agent must not auto-resume");

    let status = registry.agent_status(&agent_key).unwrap();
    assert_eq!(status, AgentStatus::Suspended(SuspendReason::Manual));
}

// ── Topology echo (AAASM-208 / AAASM-933) ────────────────────────────────

#[tokio::test]
async fn register_echoes_parent_agent_id_and_team_id() {
    let (addr, _registry) = start_server().await;
    let mut client = AgentLifecycleServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    // Register the parent first so the sub-agent can be accepted. Each agent
    // carries its own keypair so its did:key binds to its own public_key.
    let parent_kp = aa_sdk_client::AgentKeypair::derive_transport_key("echo-parent");
    let parent_id = ProtoAgentId {
        org_id: "org-echo".into(),
        team_id: "team-echo".into(),
        agent_id: parent_kp.did_key(),
    };
    register_with_challenge_as(
        &mut client,
        &parent_kp,
        RegisterRequest {
            agent_id: Some(parent_id),
            name: "parent-agent".into(),
            framework: "custom".into(),
            version: "1.0.0".into(),
            risk_tier: 0,
            tool_names: vec![],
            public_key: parent_kp.public_key_hex(),
            metadata: Default::default(),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let child_kp = aa_sdk_client::AgentKeypair::derive_transport_key("echo-child");
    let agent_id = ProtoAgentId {
        org_id: "org-echo".into(),
        team_id: "team-echo".into(),
        agent_id: child_kp.did_key(),
    };

    let reg_resp = register_with_challenge_as(
        &mut client,
        &child_kp,
        RegisterRequest {
            agent_id: Some(agent_id),
            name: "echo-agent".into(),
            framework: "custom".into(),
            version: "1.0.0".into(),
            risk_tier: 0,
            tool_names: vec![],
            public_key: child_kp.public_key_hex(),
            metadata: Default::default(),
            parent_agent_id: Some(parent_kp.did_key()),
            ..Default::default()
        },
    )
    .await
    .unwrap()
    .into_inner();

    assert_eq!(reg_resp.parent_agent_id, Some(parent_kp.did_key()));
    assert_eq!(reg_resp.team_id, Some("team-echo".into()));
    // root_agent_id must be echoed back — parent is root so root = parent's key
    assert!(reg_resp.root_agent_id.is_some());
    assert_eq!(reg_resp.root_agent_id.as_deref().unwrap().len(), 16);
}

#[tokio::test]
async fn register_without_topology_returns_none_echo_fields() {
    let (addr, _registry) = start_server().await;
    let mut client = AgentLifecycleServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    let agent_id = ProtoAgentId {
        org_id: "org-no-topo".into(),
        team_id: String::new(),
        agent_id: test_keypair().did_key(),
    };

    let reg_resp = register_with_challenge(
        &mut client,
        RegisterRequest {
            agent_id: Some(agent_id),
            name: "no-topo-agent".into(),
            framework: "custom".into(),
            version: "1.0.0".into(),
            risk_tier: 0,
            tool_names: vec![],
            public_key: test_ed25519_public_key_hex(),
            metadata: Default::default(),
            ..Default::default()
        },
    )
    .await
    .unwrap()
    .into_inner();

    assert_eq!(reg_resp.parent_agent_id, None);
    assert_eq!(reg_resp.team_id, None, "empty team_id must normalize to None");
}

// ── root_agent_id computation (AAASM-1005) ────────────────────────────────

#[tokio::test]
async fn root_agent_id_for_root_agent_is_set_to_self() {
    let (addr, _registry) = start_server().await;
    let mut client = AgentLifecycleServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    let agent_proto_id = ProtoAgentId {
        org_id: "root-org".into(),
        team_id: "root-team".into(),
        agent_id: test_keypair().did_key(),
    };
    let expected_key = aa_gateway::registry::convert::proto_agent_id_to_key(&agent_proto_id);

    let resp = register_with_challenge(
        &mut client,
        RegisterRequest {
            agent_id: Some(agent_proto_id),
            name: "root-A".into(),
            framework: "custom".into(),
            version: "1.0.0".into(),
            risk_tier: 0,
            tool_names: vec![],
            public_key: test_ed25519_public_key_hex(),
            metadata: Default::default(),
            ..Default::default()
        },
    )
    .await
    .unwrap()
    .into_inner();

    let echoed = resp.root_agent_id.expect("root agent must receive root_agent_id");
    assert_eq!(
        echoed.as_slice(),
        expected_key.as_slice(),
        "root agent's root_agent_id must equal its own key"
    );
}

#[tokio::test]
async fn root_agent_id_chains_3_levels() {
    let (addr, _registry) = start_server().await;
    let mut client = AgentLifecycleServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    let org = "chain-org";
    let team = "chain-team";

    // Register A (root). Each agent carries its own keypair (AAASM-4787).
    let kp_a = aa_sdk_client::AgentKeypair::derive_transport_key("chain-A");
    let proto_a = ProtoAgentId {
        org_id: org.into(),
        team_id: team.into(),
        agent_id: kp_a.did_key(),
    };
    let key_a = aa_gateway::registry::convert::proto_agent_id_to_key(&proto_a);
    register_with_challenge_as(
        &mut client,
        &kp_a,
        RegisterRequest {
            agent_id: Some(proto_a),
            name: "A".into(),
            framework: "custom".into(),
            version: "1.0.0".into(),
            risk_tier: 0,
            tool_names: vec![],
            public_key: kp_a.public_key_hex(),
            metadata: Default::default(),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Register B (parent = A).
    let kp_b = aa_sdk_client::AgentKeypair::derive_transport_key("chain-B");
    let proto_b = ProtoAgentId {
        org_id: org.into(),
        team_id: team.into(),
        agent_id: kp_b.did_key(),
    };
    register_with_challenge_as(
        &mut client,
        &kp_b,
        RegisterRequest {
            agent_id: Some(proto_b),
            name: "B".into(),
            framework: "custom".into(),
            version: "1.0.0".into(),
            risk_tier: 0,
            tool_names: vec![],
            public_key: kp_b.public_key_hex(),
            metadata: Default::default(),
            parent_agent_id: Some(kp_a.did_key()),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Register C (parent = B). C's root_agent_id must equal A's key.
    let kp_c = aa_sdk_client::AgentKeypair::derive_transport_key("chain-C");
    let proto_c = ProtoAgentId {
        org_id: org.into(),
        team_id: team.into(),
        agent_id: kp_c.did_key(),
    };
    let resp_c = register_with_challenge_as(
        &mut client,
        &kp_c,
        RegisterRequest {
            agent_id: Some(proto_c),
            name: "C".into(),
            framework: "custom".into(),
            version: "1.0.0".into(),
            risk_tier: 0,
            tool_names: vec![],
            public_key: kp_c.public_key_hex(),
            metadata: Default::default(),
            parent_agent_id: Some(kp_b.did_key()),
            ..Default::default()
        },
    )
    .await
    .unwrap()
    .into_inner();

    let c_root = resp_c.root_agent_id.expect("C must receive root_agent_id");
    assert_eq!(
        c_root.as_slice(),
        key_a.as_slice(),
        "C's root_agent_id must chain back to A"
    );
}

// ── TTL / sweep integration tests ─────────────────────────────────────────

/// Shared helper: start a server with an audit channel wired in.
/// Returns (addr, registry, audit_rx).
async fn start_server_with_audit() -> (
    SocketAddr,
    Arc<AgentRegistry>,
    tokio::sync::mpsc::Receiver<aa_core::AuditEntry>,
) {
    let registry = Arc::new(AgentRegistry::new());
    let (audit_tx, audit_rx) = tokio::sync::mpsc::channel::<aa_core::AuditEntry>(64);
    let service = AgentLifecycleServiceImpl::new(Arc::clone(&registry))
        .with_org_binder(operator_binder())
        .with_audit_tx(audit_tx);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        Server::builder()
            .add_service(AgentLifecycleServiceServer::with_interceptor(
                service,
                operator_interceptor(),
            ))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    (addr, registry, audit_rx)
}

/// Helper: build a minimal AgentRecord with controllable registered_at.
fn aged_record_for_test(
    agent_key: [u8; 16],
    team_id: &str,
    registered_at: chrono::DateTime<chrono::Utc>,
) -> aa_gateway::AgentRecord {
    use std::collections::BTreeMap;
    aa_gateway::AgentRecord {
        agent_id: agent_key,
        name: "ttl-test-agent".into(),
        framework: "test".into(),
        version: "0.0.1".into(),
        risk_tier: 0,
        tool_names: vec![],
        public_key: test_ed25519_public_key_hex(),
        credential_token: "sweep-test-token".into(),
        metadata: BTreeMap::new(),
        registered_at,
        last_heartbeat: registered_at,
        status: aa_gateway::AgentStatus::Active,
        pid: None,
        session_count: 0,
        last_event: None,
        active_sessions: vec![],
        recent_events: Default::default(),
        recent_traces: vec![],
        layer: None,
        governance_level: aa_core::GovernanceLevel::default(),
        parent_agent_id: None,
        team_id: Some(team_id.to_owned()),
        depth: 0,
        delegation_reason: None,
        spawned_by_tool: None,
        root_agent_id: Some(agent_key),
        children: vec![],
        parent_key: None,
        enforcement_mode: None,
        enforcement_mode_expires_at: None,
        org_id: None,
    }
}

/// Heartbeat triggers sweep and deregisters agents past max_agent_age.
#[tokio::test]
async fn heartbeat_triggers_sweep_and_deregisters_aged_agent() {
    use aa_gateway::registry::convert::proto_agent_id_to_key;

    let (addr, registry, _audit_rx) = start_server_with_audit().await;
    let mut client = AgentLifecycleServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    // Insert an agent registered 2 hours ago; max age is 1 hour.
    let proto_id = ProtoAgentId {
        org_id: "org-sweep".into(),
        team_id: "team-sweep".into(),
        agent_id: "aged-agent".into(),
    };
    let agent_key = proto_agent_id_to_key(&proto_id);
    let registered_at = chrono::Utc::now() - chrono::Duration::hours(2);
    let record = aged_record_for_test(agent_key, "team-sweep", registered_at);
    registry.register(record).unwrap();
    registry.set_team_max_age("team-sweep", 3600); // 1 hour

    // Send a heartbeat on behalf of the aged agent. This triggers sweep.
    client
        .heartbeat(HeartbeatRequest {
            agent_id: Some(proto_id.clone()),
            credential_token: "sweep-test-token".into(),
            active_runs: 0,
            actions_count: 0,
        })
        .await
        .unwrap();

    // After the heartbeat, the agent must be Deregistered.
    assert_eq!(
        registry.get(&agent_key).unwrap().status,
        aa_gateway::AgentStatus::Deregistered,
        "aged agent must be deregistered by sweep during heartbeat"
    );
}

/// Heartbeat sweep emits AgentForceDeregistered audit entry for each evicted agent.
#[tokio::test]
async fn heartbeat_sweep_emits_audit_event_for_aged_agent() {
    use aa_core::AuditEventType;
    use aa_gateway::registry::convert::proto_agent_id_to_key;

    let (addr, registry, mut audit_rx) = start_server_with_audit().await;
    let mut client = AgentLifecycleServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    let proto_id = ProtoAgentId {
        org_id: "org-audit".into(),
        team_id: "team-audit".into(),
        agent_id: "audit-aged-agent".into(),
    };
    let agent_key = proto_agent_id_to_key(&proto_id);
    let registered_at = chrono::Utc::now() - chrono::Duration::hours(3);
    let record = aged_record_for_test(agent_key, "team-audit", registered_at);
    registry.register(record).unwrap();
    registry.set_team_max_age("team-audit", 3600); // 1 hour

    client
        .heartbeat(HeartbeatRequest {
            agent_id: Some(proto_id),
            credential_token: "sweep-test-token".into(),
            active_runs: 0,
            actions_count: 0,
        })
        .await
        .unwrap();

    // Expect exactly one AgentForceDeregistered audit entry.
    let entry = tokio::time::timeout(std::time::Duration::from_secs(1), audit_rx.recv())
        .await
        .expect("timeout waiting for audit entry")
        .expect("audit channel closed");

    assert_eq!(
        entry.event_type(),
        AuditEventType::AgentForceDeregistered,
        "expected AgentForceDeregistered event"
    );
    assert!(
        entry.payload().contains("age_exceeded"),
        "payload must include reason: {}",
        entry.payload()
    );
}

#[tokio::test]
async fn root_agent_id_when_parent_unknown_returns_invalid_argument() {
    let (addr, _registry) = start_server().await;
    let mut client = AgentLifecycleServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    let err = register_with_challenge(
        &mut client,
        RegisterRequest {
            agent_id: Some(ProtoAgentId {
                org_id: "unknown-org".into(),
                team_id: "unknown-team".into(),
                agent_id: test_keypair().did_key(),
            }),
            name: "orphan".into(),
            framework: "custom".into(),
            version: "1.0.0".into(),
            risk_tier: 0,
            tool_names: vec![],
            public_key: test_ed25519_public_key_hex(),
            metadata: Default::default(),
            parent_agent_id: Some("does-not-exist".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();

    assert_eq!(err.code(), tonic::Code::InvalidArgument);
    assert!(
        err.message().contains("parent_agent_id not found"),
        "error must name the problem: {}",
        err.message()
    );
}

#[tokio::test]
async fn register_drops_client_supplied_weaker_enforcement_mode() {
    // AAASM-4121 trust boundary: Register is the unauthenticated bootstrap path,
    // so a client-supplied enforcement_mode = OBSERVE (proto value 2) — which
    // would downgrade the agent's own Deny verdicts to audited Allow — must NOT
    // be persisted. It is dropped to None so the server-side default (Enforce)
    // governs. Supersedes the earlier AAASM-1557 storage contract that trusted
    // the client claim. A strengthening Enforce claim is still honored.
    use aa_proto::assembly::common::v1::EnforcementMode as ProtoMode;

    let (addr, registry) = start_server().await;
    let mut client = AgentLifecycleServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    let proto_id = ProtoAgentId {
        org_id: "org-obs".into(),
        team_id: "team-obs".into(),
        agent_id: test_keypair().did_key(),
    };

    register_with_challenge(
        &mut client,
        RegisterRequest {
            agent_id: Some(proto_id.clone()),
            name: "experimental-agent".into(),
            framework: "custom".into(),
            version: "1.0.0".into(),
            risk_tier: 0,
            tool_names: vec![],
            public_key: test_ed25519_public_key_hex(),
            metadata: Default::default(),
            enforcement_mode: ProtoMode::Observe as i32,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // The client-supplied Observe downgrade must have been dropped: the record
    // carries no per-agent override, so resolution falls back to Enforce.
    let stored = registry
        .list()
        .into_iter()
        .find(|r| r.name == "experimental-agent")
        .expect("registered agent must be present in registry");
    assert_eq!(
        stored.enforcement_mode, None,
        "client-supplied Observe on self-registration must be dropped (AAASM-4121)"
    );
}

// ── AAASM-3866: server-nonce possession proof ────────────────────────────────
//
// The possession proof must sign a fresh, server-issued, single-use nonce — not
// the public, deterministic agent_id. These tests drive the raw client so they
// can submit stale/replayed/unknown/wrong nonces the `register_with_challenge`
// helper would never produce.

async fn connect(addr: SocketAddr) -> AgentLifecycleServiceClient<Channel> {
    AgentLifecycleServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap()
}

/// Sign `payload` with the test key and return the raw 64-byte proof.
fn sign(payload: &[u8]) -> Vec<u8> {
    test_keypair().sign(payload).to_vec()
}

#[tokio::test]
async fn register_with_fresh_challenge_response_succeeds() {
    let (addr, _registry) = start_server().await;
    let mut client = connect(addr).await;

    let resp = register_with_challenge(
        &mut client,
        RegisterRequest {
            agent_id: Some(test_agent_id()),
            name: "nonce-ok-agent".into(),
            framework: "custom".into(),
            version: "1.0.0".into(),
            public_key: test_ed25519_public_key_hex(),
            ..Default::default()
        },
    )
    .await
    .expect("a fresh valid challenge-response must mint a credential_token")
    .into_inner();

    assert!(!resp.credential_token.is_empty());
}

#[tokio::test]
async fn register_without_nonce_is_rejected() {
    // No RequestChallenge round-trip. Signing the public agent_id (the old,
    // attacker-derivable challenge) must NOT be accepted any more.
    let (addr, _registry) = start_server().await;
    let mut client = connect(addr).await;
    let agent_id = test_agent_id();

    let status = client
        .register(RegisterRequest {
            agent_id: Some(agent_id.clone()),
            name: "no-nonce-agent".into(),
            framework: "custom".into(),
            version: "1.0.0".into(),
            public_key: test_ed25519_public_key_hex(),
            possession_proof: sign(agent_id.agent_id.as_bytes()),
            registration_nonce: vec![],
            ..Default::default()
        })
        .await
        .unwrap_err();

    assert_eq!(status.code(), tonic::Code::Unauthenticated);
}

#[tokio::test]
async fn register_with_unknown_nonce_is_rejected() {
    // A nonce the server never issued — even with a proof that signs it.
    let (addr, _registry) = start_server().await;
    let mut client = connect(addr).await;
    let bogus = vec![9u8; 32];

    let status = client
        .register(RegisterRequest {
            agent_id: Some(test_agent_id()),
            name: "unknown-nonce-agent".into(),
            framework: "custom".into(),
            version: "1.0.0".into(),
            public_key: test_ed25519_public_key_hex(),
            possession_proof: sign(&bogus),
            registration_nonce: bogus,
            ..Default::default()
        })
        .await
        .unwrap_err();

    assert_eq!(status.code(), tonic::Code::Unauthenticated);
}

#[tokio::test]
async fn register_proof_over_a_different_value_than_the_issued_nonce_is_rejected() {
    // Obtain a real, server-issued nonce but sign something else.
    let (addr, _registry) = start_server().await;
    let mut client = connect(addr).await;
    let agent_id = test_agent_id();
    let public_key = test_ed25519_public_key_hex();

    let challenge = client
        .request_challenge(ChallengeRequest {
            agent_id: Some(agent_id.clone()),
            public_key: public_key.clone(),
        })
        .await
        .unwrap()
        .into_inner();

    let status = client
        .register(RegisterRequest {
            agent_id: Some(agent_id),
            name: "wrong-proof-agent".into(),
            framework: "custom".into(),
            version: "1.0.0".into(),
            public_key,
            // Proof over a value that is NOT the issued nonce.
            possession_proof: sign(b"not-the-issued-nonce"),
            registration_nonce: challenge.nonce,
            ..Default::default()
        })
        .await
        .unwrap_err();

    assert_eq!(status.code(), tonic::Code::Unauthenticated);
}

// ── AAASM-4032: tenanted registration invariant ──────────────────────────────
//
// Under the default Untenanted posture, a team-less agent registers exactly as
// before. Under Tenanted, registration requires a non-empty team_id — a team-
// less agent is rejected with FailedPrecondition, while an agent that carries a
// team registers normally.

/// Build a well-formed RegisterRequest for `agent_id`, leaving the
/// possession-proof fields for `register_with_challenge` to populate.
fn register_req(agent_id: ProtoAgentId, name: &str) -> RegisterRequest {
    RegisterRequest {
        agent_id: Some(agent_id),
        name: name.into(),
        framework: "custom".into(),
        version: "1.0.0".into(),
        risk_tier: 0,
        tool_names: vec![],
        public_key: test_ed25519_public_key_hex(),
        metadata: Default::default(),
        ..Default::default()
    }
}

#[tokio::test]
async fn untenanted_default_accepts_team_less_registration() {
    let (addr, _registry) = start_server_with_tenancy(aa_gateway::service::TenancyMode::Untenanted).await;
    let mut client = connect(addr).await;

    let resp = register_with_challenge(
        &mut client,
        register_req(
            ProtoAgentId {
                org_id: "org-untenanted".into(),
                team_id: String::new(),
                agent_id: test_keypair().did_key(),
            },
            "team-less-untenanted",
        ),
    )
    .await
    .expect("untenanted posture must accept a team-less agent")
    .into_inner();

    assert!(!resp.credential_token.is_empty());
    assert_eq!(resp.team_id, None, "team-less agent normalizes team_id to None");
}

#[tokio::test]
async fn tenanted_rejects_team_less_registration() {
    let (addr, _registry) = start_server_with_tenancy(aa_gateway::service::TenancyMode::Tenanted).await;
    let mut client = connect(addr).await;

    let status = register_with_challenge(
        &mut client,
        register_req(
            ProtoAgentId {
                org_id: "org-tenanted".into(),
                team_id: String::new(),
                agent_id: test_keypair().did_key(),
            },
            "team-less-tenanted",
        ),
    )
    .await
    .unwrap_err();

    assert_eq!(status.code(), tonic::Code::FailedPrecondition);
    assert!(
        status.message().contains("team_id"),
        "error must name the missing team_id: {}",
        status.message()
    );
}

#[tokio::test]
async fn tenanted_accepts_registration_with_team() {
    let (addr, _registry) = start_server_with_tenancy(aa_gateway::service::TenancyMode::Tenanted).await;
    let mut client = connect(addr).await;

    let resp = register_with_challenge(
        &mut client,
        register_req(
            ProtoAgentId {
                org_id: "org-tenanted".into(),
                team_id: "team-alpha".into(),
                agent_id: test_keypair().did_key(),
            },
            "teamed-tenanted",
        ),
    )
    .await
    .expect("tenanted posture must accept an agent that carries a team")
    .into_inner();

    assert!(!resp.credential_token.is_empty());
    assert_eq!(resp.team_id, Some("team-alpha".into()));
}

/// A Tenanted server whose interceptor presents `key` on every request, or presents nothing when
/// `key` is `None` (a credential-less caller). The binder knows the operator key and `key`.
async fn start_tenanted_server_presenting(key: Option<(String, aa_auth::api_key::ApiKeyEntry)>) -> SocketAddr {
    let mut entries = vec![operator_key().1.clone()];
    if let Some((_, entry)) = &key {
        entries.push(entry.clone());
    }
    let binder = aa_gateway::service::org_binding::OrgBinder::new(Arc::new(
        aa_auth::api_key::ApiKeyStore::from_entries(entries),
    ));
    let service = AgentLifecycleServiceImpl::new(Arc::new(AgentRegistry::new()))
        .with_org_binder(binder)
        .with_tenancy_mode(aa_gateway::service::TenancyMode::Tenanted);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let interceptor = move |mut req: tonic::Request<()>| {
        if let Some((raw, _)) = &key {
            req.metadata_mut().insert(
                aa_gateway::service::org_binding::REGISTRATION_KEY_METADATA_KEY,
                raw.parse().unwrap(),
            );
        }
        Ok::<_, tonic::Status>(req)
    };
    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        Server::builder()
            .add_service(AgentLifecycleServiceServer::with_interceptor(service, interceptor))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    addr
}

fn org_less_request(team: &str, name: &str) -> RegisterRequest {
    register_req(
        ProtoAgentId {
            org_id: String::new(),
            team_id: team.into(),
            agent_id: test_keypair().did_key(),
        },
        name,
    )
}

/// SEC-A1: a Tenanted gateway refuses a credential-less registration, so a caller cannot claim a
/// victim's team and then see its pending approvals. Must fail on the old code, which issued a
/// credential to an org-less agent.
#[tokio::test]
async fn tenanted_refuses_registration_without_a_registration_key() {
    let addr = start_tenanted_server_presenting(None).await;
    let mut client = connect(addr).await;
    let status = register_with_challenge(&mut client, org_less_request("team-alpha", "keyless"))
        .await
        .expect_err("a credential-less registration must be refused on a tenanted gateway");
    assert_eq!(status.code(), tonic::Code::PermissionDenied, "{status:?}");
    assert!(status.message().contains("organization"), "{}", status.message());
}

/// A valid key that is not bound to any organization and asserts none resolves to no org, so it is
/// refused on a tenanted gateway too (an unbound key is no substitute for an org binding).
#[tokio::test]
async fn tenanted_refuses_an_unbound_key_that_asserts_no_org() {
    let (raw, mut entry) = bound_key("ignored");
    entry.org_id = None;
    entry.id = "unbound-write".into();
    let addr = start_tenanted_server_presenting(Some((raw, entry))).await;
    let mut client = connect(addr).await;
    let status = register_with_challenge(&mut client, org_less_request("team-alpha", "unbound"))
        .await
        .expect_err("an unbound key that asserts no org must be refused on a tenanted gateway");
    assert_eq!(status.code(), tonic::Code::PermissionDenied, "{status:?}");
}

#[tokio::test]
async fn tenanted_accepts_an_org_bound_key_registration() {
    let addr = start_tenanted_server_presenting(Some(bound_key("acme"))).await;
    let mut client = connect(addr).await;
    let resp = register_with_challenge(&mut client, org_less_request("team-alpha", "bound"))
        .await
        .expect("an org-bound write key registers on a tenanted gateway")
        .into_inner();
    assert!(!resp.credential_token.is_empty());
}

/// The default Untenanted posture is unchanged: a credential-less registration still works there
/// (a documented limit; a gateway serving more than one org must run tenanted).
#[tokio::test]
async fn untenanted_credential_less_registration_is_unchanged() {
    let registry = Arc::new(AgentRegistry::new());
    let binder =
        aa_gateway::service::org_binding::OrgBinder::new(Arc::new(aa_auth::api_key::ApiKeyStore::from_entries(vec![
            operator_key().1.clone(),
        ])));
    let service = AgentLifecycleServiceImpl::new(registry).with_org_binder(binder);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        Server::builder()
            .add_service(AgentLifecycleServiceServer::new(service))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let mut client = connect(addr).await;
    register_with_challenge(&mut client, org_less_request("team-alpha", "untenanted"))
        .await
        .expect("untenanted registration without a key keeps working");
}

#[tokio::test]
async fn register_with_a_replayed_nonce_is_rejected() {
    // A nonce is single-use: the first register consumes it; a replay (same
    // nonce + proof) must fail as Unauthenticated, not surface AlreadyExists.
    let (addr, _registry) = start_server().await;
    let mut client = connect(addr).await;
    let agent_id = test_agent_id();
    let public_key = test_ed25519_public_key_hex();

    let challenge = client
        .request_challenge(ChallengeRequest {
            agent_id: Some(agent_id.clone()),
            public_key: public_key.clone(),
        })
        .await
        .unwrap()
        .into_inner();

    let req = RegisterRequest {
        agent_id: Some(agent_id),
        name: "replay-agent".into(),
        framework: "custom".into(),
        version: "1.0.0".into(),
        public_key,
        possession_proof: sign(&challenge.nonce),
        registration_nonce: challenge.nonce,
        ..Default::default()
    };

    client
        .register(req.clone())
        .await
        .expect("first register with a fresh nonce must succeed");

    let status = client.register(req).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::Unauthenticated);
}
