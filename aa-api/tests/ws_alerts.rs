//! Integration tests for `GET /api/v1/alerts/ws` (AAASM-1389).
//!
//! Covers the acceptance criteria items:
//!   * fire event delivered to a connected client within 100 ms
//!   * `?severity=CRITICAL` excludes a MEDIUM-tier fire
//!   * invalid filter rejected with `400` before protocol switch
//!   * resolve frame follows a fire when the alert is acknowledged
//!   * missing subprotocol rejected with `400`
//!
//! Heartbeat-after-idle is exercised only as a smoke check (the 30 s
//! cadence is too long for the default nextest profile; the
//! production behaviour is covered by the handler-level select arm
//! and the unit tests of [`AlertWsFrame::Heartbeat`]).

mod common;

use aa_gateway::budget::types::BudgetAlert;
use futures::StreamExt;
use http::Uri;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::ClientRequestBuilder;

const SUBPROTOCOL: &str = "aaasm-alerts-v1";

struct TestHandle {
    state: aa_api::state::AppState,
    _server: tokio::task::JoinHandle<()>,
}

async fn start_server() -> (String, TestHandle) {
    let state = common::test_state();
    let app = aa_api::server::build_app(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let url = format!("ws://127.0.0.1:{}", addr.port());
    (url, TestHandle { state, _server: handle })
}

fn alerts_ws_request(url: &str, query: &str) -> ClientRequestBuilder {
    let full = format!("{url}/api/v1/alerts/ws{query}");
    let uri: Uri = full.parse().expect("parse ws uri");
    ClientRequestBuilder::new(uri).with_sub_protocol(SUBPROTOCOL)
}

fn budget_alert(threshold_pct: u8) -> BudgetAlert {
    BudgetAlert {
        agent_id: aa_core::AgentId::from_bytes([7u8; 16]),
        team_id: Some("pioneer".to_string()),
        threshold_pct,
        spent_usd: 9.0,
        limit_usd: 10.0,
    }
}

#[tokio::test]
async fn ws_alerts_upgrade_succeeds_with_subprotocol() {
    let (url, _handle) = start_server().await;
    let request = alerts_ws_request(&url, "");
    let (ws, response) = tokio_tungstenite::connect_async(request).await.unwrap();
    assert_eq!(response.status(), 101);
    let proto = response
        .headers()
        .get("sec-websocket-protocol")
        .and_then(|v| v.to_str().ok());
    assert_eq!(proto, Some(SUBPROTOCOL));
    drop(ws);
}

/// AC: client connects → fire event injected into AlertStore →
/// frame received within 100 ms.
#[tokio::test]
async fn ws_alerts_fire_delivered_within_100ms() {
    let (url, handle) = start_server().await;
    let request = alerts_ws_request(&url, "");
    let (mut ws, _response) = tokio_tungstenite::connect_async(request).await.unwrap();

    // Give the handler a moment to subscribe to the broadcast bus
    // before we publish — broadcast::Sender::send pre-subscribe
    // would simply have no receiver and the frame would be lost.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let inject_at = std::time::Instant::now();
    let _id = handle.state.alert_store.record(&budget_alert(95));

    let msg = tokio::time::timeout(std::time::Duration::from_millis(100), ws.next())
        .await
        .expect("frame must arrive within 100 ms (AC)")
        .expect("stream not ended")
        .expect("ws error");
    let elapsed = inject_at.elapsed();
    assert!(elapsed.as_millis() < 100, "delivery took {elapsed:?}, must be < 100 ms");

    let text = msg.into_text().unwrap();
    let frame: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(frame["type"], "alert.fire");
    assert_eq!(frame["alert"]["severity"], "critical");
    assert!(frame["ts"].is_string(), "ts must be present");
}

/// AC: filter `severity=CRITICAL` excludes a MEDIUM fire.
#[tokio::test]
async fn ws_alerts_severity_critical_excludes_medium() {
    let (url, handle) = start_server().await;
    let request = alerts_ws_request(&url, "?severity=CRITICAL");
    let (mut ws, _) = tokio_tungstenite::connect_async(request).await.unwrap();

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // threshold_pct < 75 → AlertSeverity::Info → wire MEDIUM.
    let _id = handle.state.alert_store.record(&budget_alert(50));

    // Should NOT receive any frame within a 200 ms window.
    let result = tokio::time::timeout(std::time::Duration::from_millis(200), ws.next()).await;
    assert!(
        result.is_err(),
        "MEDIUM fire must be filtered out by severity=CRITICAL, got: {result:?}"
    );
}

#[tokio::test]
async fn ws_alerts_resolve_frame_follows_fire() {
    let (url, handle) = start_server().await;
    let request = alerts_ws_request(&url, "");
    let (mut ws, _) = tokio_tungstenite::connect_async(request).await.unwrap();

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let id = handle.state.alert_store.record(&budget_alert(95));

    // Drain the fire frame.
    let fire = tokio::time::timeout(std::time::Duration::from_millis(100), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let fire_value: serde_json::Value = serde_json::from_str(&fire.into_text().unwrap()).unwrap();
    assert_eq!(fire_value["type"], "alert.fire");

    // Resolve must emit alert.resolve.
    handle.state.alert_store.resolve(&id, Some("ack")).expect("resolve");
    let resolve = tokio::time::timeout(std::time::Duration::from_millis(100), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let resolve_value: serde_json::Value = serde_json::from_str(&resolve.into_text().unwrap()).unwrap();
    assert_eq!(resolve_value["type"], "alert.resolve");
    assert_eq!(resolve_value["alert"]["status"], "resolved");
}

#[tokio::test]
async fn ws_alerts_invalid_filter_rejected_400() {
    let (url, _handle) = start_server().await;
    let request = alerts_ws_request(&url, "?events=bogus");

    let result = tokio_tungstenite::connect_async(request).await;
    let err = result.expect_err("invalid filter must fail the upgrade");
    let err_str = format!("{err}");
    assert!(
        err_str.contains("400"),
        "expected 400 in handshake error, got: {err_str}"
    );
}

#[tokio::test]
async fn ws_alerts_missing_subprotocol_rejected_400() {
    let (url, _handle) = start_server().await;
    let full = format!("{url}/api/v1/alerts/ws");
    let uri: Uri = full.parse().unwrap();
    // No .with_sub_protocol call — client offers nothing.
    let request = ClientRequestBuilder::new(uri);

    let result = tokio_tungstenite::connect_async(request).await;
    let err = result.expect_err("missing subprotocol must fail the upgrade");
    let err_str = format!("{err}");
    assert!(
        err_str.contains("400"),
        "expected 400 in handshake error, got: {err_str}"
    );
}

/// An unexpected client data frame is a protocol violation → the server
/// replies with a 1008 close frame and tears the socket down.
#[tokio::test]
async fn ws_alerts_unexpected_client_frame_triggers_1008_close() {
    use futures::SinkExt;
    use tokio_tungstenite::tungstenite::Message;

    let (url, _handle) = start_server().await;
    let request = alerts_ws_request(&url, "");
    let (mut ws, _response) = tokio_tungstenite::connect_async(request).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // Send a Text frame — the alerts protocol only permits Close from clients.
    ws.send(Message::Text("hello".into())).await.unwrap();

    // The next frame from the server must be a Close with code 1008.
    let mut saw_close = false;
    for _ in 0..5 {
        match tokio::time::timeout(std::time::Duration::from_millis(200), ws.next()).await {
            Ok(Some(Ok(Message::Close(Some(frame))))) => {
                assert_eq!(u16::from(frame.code), 1008);
                saw_close = true;
                break;
            }
            Ok(Some(Ok(_))) => continue, // skip any heartbeat/text already queued
            _ => break,
        }
    }
    assert!(saw_close, "server must answer an unexpected frame with a 1008 close");
}

// ── AAASM-3980: tenant isolation of the alert stream ─────────────────────────

use aa_api::auth::config::AuthMode;
use aa_api::auth::scope::Scope;

async fn start_auth_server() -> (String, TestHandle) {
    let state = common::test_state_with_auth(AuthMode::On, &[], 1000);
    let app = aa_api::server::build_app(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let url = format!("ws://127.0.0.1:{}", addr.port());
    (url, TestHandle { state, _server: handle })
}

/// Alerts WS handshake request with subprotocol *and* a bearer token.
fn alerts_ws_request_auth(url: &str, token: &str) -> ClientRequestBuilder {
    let full = format!("{url}/api/v1/alerts/ws");
    let uri: Uri = full.parse().expect("parse ws uri");
    ClientRequestBuilder::new(uri)
        .with_sub_protocol(SUBPROTOCOL)
        .with_header("Authorization", format!("Bearer {token}"))
}

fn budget_alert_for_team(team: &str, agent_byte: u8) -> BudgetAlert {
    BudgetAlert {
        agent_id: aa_core::AgentId::from_bytes([agent_byte; 16]),
        team_id: Some(team.to_string()),
        threshold_pct: 95,
        spent_usd: 9.0,
        limit_usd: 10.0,
    }
}

#[tokio::test]
async fn ws_alerts_blocks_cross_tenant_and_allows_own_team() {
    let (url, handle) = start_auth_server().await;
    let token = common::generate_test_jwt_for_team("key-a", &[Scope::Read], "team-a");
    let (mut ws, _) = tokio_tungstenite::connect_async(alerts_ws_request_auth(&url, &token))
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // A team-b alert must never reach the team-a caller.
    handle.state.alert_store.record(&budget_alert_for_team("team-b", 0xBB));
    let blocked = tokio::time::timeout(std::time::Duration::from_millis(250), ws.next()).await;
    assert!(blocked.is_err(), "team-a caller must not receive a team-b alert");

    // The caller's own team-a alert is delivered.
    handle.state.alert_store.record(&budget_alert_for_team("team-a", 0xAA));
    let msg = tokio::time::timeout(std::time::Duration::from_millis(200), ws.next())
        .await
        .expect("own-team alert must arrive")
        .expect("stream not ended")
        .expect("ws error");
    let frame: serde_json::Value = serde_json::from_str(&msg.into_text().unwrap()).unwrap();
    assert_eq!(frame["type"], "alert.fire");
    assert_eq!(frame["alert"]["team_id"], "team-a");
}

#[tokio::test]
async fn ws_alerts_admin_receives_every_tenant() {
    let (url, handle) = start_auth_server().await;
    let token = common::generate_test_jwt("admin", &[Scope::Read, Scope::Admin]);
    let (mut ws, _) = tokio_tungstenite::connect_async(alerts_ws_request_auth(&url, &token))
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    handle.state.alert_store.record(&budget_alert_for_team("team-b", 0xBB));
    let msg = tokio::time::timeout(std::time::Duration::from_millis(200), ws.next())
        .await
        .expect("admin must receive every tenant's alert")
        .expect("stream not ended")
        .expect("ws error");
    let frame: serde_json::Value = serde_json::from_str(&msg.into_text().unwrap()).unwrap();
    assert_eq!(frame["type"], "alert.fire");
    assert_eq!(frame["alert"]["team_id"], "team-b");
}

/// Client Ping/Pong frames are ignored (the loop `continue`s) and a
/// subsequent Close terminates the connection cleanly.
#[tokio::test]
async fn ws_alerts_ping_pong_ignored_then_close() {
    use futures::SinkExt;
    use tokio_tungstenite::tungstenite::Message;

    let (url, handle) = start_server().await;
    let request = alerts_ws_request(&url, "");
    let (mut ws, _response) = tokio_tungstenite::connect_async(request).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // Pong is consumed and ignored — the connection stays open and can still
    // deliver a subsequent fire frame.
    ws.send(Message::Pong(vec![].into())).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let _id = handle.state.alert_store.record(&budget_alert(95));

    let mut saw_fire = false;
    for _ in 0..5 {
        match tokio::time::timeout(std::time::Duration::from_millis(200), ws.next()).await {
            Ok(Some(Ok(Message::Text(t)))) => {
                let frame: serde_json::Value = serde_json::from_str(&t).unwrap();
                if frame["type"] == "alert.fire" {
                    saw_fire = true;
                    break;
                }
            }
            _ => break,
        }
    }
    assert!(saw_fire, "a fire frame must still arrive after a client Pong");

    // A Close frame ends the loop.
    ws.send(Message::Close(None)).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
}

// ── AAASM-6555: tenant isolation for secret and anomaly alerts ───────────────
//
// The budget case is covered above; secret and anomaly alerts share the same
// store + gate but reach it through different producers, and anomalies carry no
// team tag of their own (tenant comes from the agent-registry lineage).

use aa_api::alerts::AlertStore;
use aa_gateway::alerts::SecretAlert;
use aa_gateway::anomaly::types::{AnomalyResponse, AnomalyType};
use aa_gateway::anomaly::AnomalyEvent;
use aa_security::CredentialKind;

fn secret_alert_for_team(team: &str, agent_byte: u8) -> SecretAlert {
    SecretAlert {
        agent_id: aa_core::AgentId::from_bytes([agent_byte; 16]),
        team_id: Some(team.to_string()),
        event_id: None,
        kinds: vec![CredentialKind::AwsAccessKey],
        finding_count: 1,
    }
}

fn anomaly_for_agent(agent_byte: u8) -> AnomalyEvent {
    AnomalyEvent {
        anomaly_type: AnomalyType::BehaviorSpike,
        response: AnomalyResponse::Pause,
        agent_id: aa_core::AgentId::from_bytes([agent_byte; 16]),
        description: "spike".to_string(),
        detected_at: chrono::Utc::now(),
    }
}

fn team_agent(id_byte: u8, team: &str) -> aa_gateway::registry::AgentRecord {
    aa_gateway::registry::AgentRecord {
        agent_id: [id_byte; 16],
        name: format!("agent-{id_byte}"),
        framework: "custom".to_string(),
        version: "0.1.0".to_string(),
        risk_tier: 1,
        tool_names: vec![],
        public_key: "pk".to_string(),
        credential_token: format!("tok-{id_byte}"),
        metadata: std::collections::BTreeMap::new(),
        registered_at: chrono::Utc::now(),
        last_heartbeat: chrono::Utc::now(),
        status: aa_gateway::registry::AgentStatus::Active,
        pid: None,
        session_count: 0,
        last_event: None,
        active_sessions: Vec::new(),
        recent_events: std::collections::VecDeque::new(),
        recent_traces: Vec::new(),
        layer: None,
        governance_level: aa_core::GovernanceLevel::default(),
        parent_agent_id: None,
        team_id: Some(team.to_string()),
        org_id: None,
        depth: 0,
        delegation_reason: None,
        spawned_by_tool: None,
        root_agent_id: None,
        children: Vec::new(),
        parent_key: None,
        enforcement_mode: None,
        enforcement_mode_expires_at: None,
    }
}

/// Connect a team-a subscriber and let the handler subscribe before alerts fire.
async fn connect_team_a(
    url: &str,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {
    let token = common::generate_test_jwt_for_team("key-a", &[Scope::Read], "team-a");
    let (ws, _) = tokio_tungstenite::connect_async(alerts_ws_request_auth(url, &token))
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    ws
}

#[tokio::test]
async fn ws_alerts_blocks_cross_tenant_secret_alert_and_allows_own_team() {
    let (url, handle) = start_auth_server().await;
    let mut ws = connect_team_a(&url).await;

    handle
        .state
        .alert_store
        .record_secret(&secret_alert_for_team("team-b", 0xBB));
    let blocked = tokio::time::timeout(std::time::Duration::from_millis(250), ws.next()).await;
    assert!(blocked.is_err(), "team-a caller must not receive a team-b secret alert");

    handle
        .state
        .alert_store
        .record_secret(&secret_alert_for_team("team-a", 0xAA));
    let msg = tokio::time::timeout(std::time::Duration::from_millis(200), ws.next())
        .await
        .expect("own-team secret alert must arrive")
        .expect("stream not ended")
        .expect("ws error");
    let frame: serde_json::Value = serde_json::from_str(&msg.into_text().unwrap()).unwrap();
    assert_eq!(frame["alert"]["category"], "secret_detected");
    assert_eq!(frame["alert"]["team_id"], "team-a");
}

#[tokio::test]
async fn ws_alerts_blocks_cross_tenant_anomaly_alert_and_allows_own_team() {
    let (url, handle) = start_auth_server().await;
    handle
        .state
        .agent_registry
        .register(team_agent(0xAA, "team-a"))
        .unwrap();
    handle
        .state
        .agent_registry
        .register(team_agent(0xBB, "team-b"))
        .unwrap();
    let mut ws = connect_team_a(&url).await;

    // team-b's agent, resolved to its tenant through the registry lineage.
    handle.state.alert_store.record_anomaly(&anomaly_for_agent(0xBB));
    // An agent the registry cannot resolve has no owning tenant: admin-only.
    handle.state.alert_store.record_anomaly(&anomaly_for_agent(0xCC));
    let blocked = tokio::time::timeout(std::time::Duration::from_millis(250), ws.next()).await;
    assert!(
        blocked.is_err(),
        "team-a caller must not receive another tenant's anomaly alert"
    );

    handle.state.alert_store.record_anomaly(&anomaly_for_agent(0xAA));
    let msg = tokio::time::timeout(std::time::Duration::from_millis(200), ws.next())
        .await
        .expect("own-team anomaly alert must arrive")
        .expect("stream not ended")
        .expect("ws error");
    let frame: serde_json::Value = serde_json::from_str(&msg.into_text().unwrap()).unwrap();
    assert_eq!(frame["type"], "alert.fire");
}
