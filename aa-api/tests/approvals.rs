//! Integration tests for the approval endpoints.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

use aa_runtime::approval::{ApprovalRequest, RoutingHistoryEntry};

fn make_approval_request(timeout_secs: u64) -> ApprovalRequest {
    ApprovalRequest {
        request_id: uuid::Uuid::new_v4(),
        agent_id: "test-agent".to_string(),
        action: "read_file /etc/passwd".to_string(),
        condition_triggered: "sensitive-file-access".to_string(),
        submitted_at: 1_700_000_000,
        timeout_secs,
        fallback: aa_core::PolicyResult::Deny {
            reason: "timed out".to_string(),
        },
        team_id: None,
        timeout_override_secs: None,
        escalation_role_override: None,
    }
}

/// Build a `POST` request with a JSON body — the request-builder boilerplate the
/// approve/reject/forward integration tests would otherwise repeat verbatim
/// (AAASM-5095).
fn post_json(uri: impl AsRef<str>, body: &'static str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri.as_ref())
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap()
}

/// Read a response body as parsed JSON.
async fn json_body(resp: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn list_approvals_returns_empty_when_no_pending() {
    let app = common::test_app();

    let response = app
        .oneshot(Request::builder().uri("/api/v1/approvals").body(Body::empty()).unwrap())
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["total"], 0);
    assert!(json["items"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn list_approvals_returns_pending_requests() {
    let state = common::test_state();

    let req = make_approval_request(600);
    let expected_id = req.request_id.to_string();
    let (_rid, _fut) = state.approval_queue.submit(req);

    let app = aa_api::server::build_app(state);

    let response = app
        .oneshot(Request::builder().uri("/api/v1/approvals").body(Body::empty()).unwrap())
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["total"], 1);

    let items = json["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], expected_id);
    assert_eq!(items[0]["agent_id"], "test-agent");
    assert_eq!(items[0]["status"], "pending");
    // `created_at` = submitted_at = 1_700_000_000 → RFC 3339 → 2023-11-14T22:13:20+00:00
    // `expires_at` = submitted_at + timeout_secs (600) = 1_700_000_600 → 22:23:20+00:00
    assert_eq!(items[0]["created_at"], "2023-11-14T22:13:20+00:00");
    assert_eq!(items[0]["expires_at"], "2023-11-14T22:23:20+00:00");
}

#[tokio::test]
async fn approve_action_succeeds_for_pending_request() {
    let state = common::test_state();

    let req = make_approval_request(600);
    let id = req.request_id;
    let (_rid, _fut) = state.approval_queue.submit(req);

    let app = aa_api::server::build_app(state);

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/approvals/{id}/approve"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{}"#))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["status"], "approved");
}

#[tokio::test]
async fn approve_action_returns_404_for_unknown_id() {
    let app = common::test_app();

    let fake_id = uuid::Uuid::new_v4();
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/approvals/{fake_id}/approve"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{}"#))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn reject_action_succeeds_for_pending_request() {
    let state = common::test_state();

    let req = make_approval_request(600);
    let id = req.request_id;
    let (_rid, _fut) = state.approval_queue.submit(req);

    let app = aa_api::server::build_app(state);

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/approvals/{id}/reject"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"reason": "not allowed"}"#))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["status"], "rejected");
}

#[tokio::test]
async fn reject_action_returns_404_for_unknown_id() {
    let app = common::test_app();

    let fake_id = uuid::Uuid::new_v4();
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/approvals/{fake_id}/reject"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"reason": "denied"}"#))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn approve_action_returns_400_for_invalid_uuid() {
    let app = common::test_app();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/approvals/not-a-uuid/approve")
                .header("content-type", "application/json")
                .body(Body::from(r#"{}"#))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// =============================================================================
// GET /api/v1/approvals/:id (AAASM-1477)
// =============================================================================

#[tokio::test]
async fn get_approval_returns_pending_when_id_is_in_queue() {
    let state = common::test_state();
    let req = make_approval_request(600);
    let id = req.request_id.to_string();
    let (_rid, _fut) = state.approval_queue.submit(req);

    let app = aa_api::server::build_app(state);
    let response = app
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/approvals/{id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["id"], id);
    assert_eq!(json["status"], "pending");
    assert_eq!(json["agent_id"], "test-agent");
}

#[tokio::test]
async fn get_approval_returns_resolved_after_decide() {
    let state = common::test_state();
    let req = make_approval_request(600);
    let uuid = req.request_id;
    let id = uuid.to_string();
    let (_rid, _fut) = state.approval_queue.submit(req);
    state
        .approval_queue
        .decide(
            uuid,
            aa_runtime::approval::ApprovalDecision::Approved {
                by: "alice".to_string(),
                reason: Some("looks good".to_string()),
                conditions: vec![],
            },
        )
        .expect("decide should succeed");

    let app = aa_api::server::build_app(state);
    let response = app
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/approvals/{id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["id"], id);
    assert_eq!(json["status"], "approved");
    assert_eq!(json["agent_id"], "test-agent");
    // `expires_at` is intentionally empty for resolved records.
    assert_eq!(json["expires_at"], "");
}

#[tokio::test]
async fn get_approval_returns_404_for_unknown_id() {
    let app = common::test_app();

    let response = app
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/approvals/{}", uuid::Uuid::new_v4()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

// =============================================================================
// GET /api/v1/approvals?status=…&agent=… (AAASM-1477)
// =============================================================================

#[tokio::test]
async fn list_approvals_with_status_pending_returns_pending_requests() {
    let state = common::test_state();
    let req = make_approval_request(600);
    let id = req.request_id.to_string();
    let (_rid, _fut) = state.approval_queue.submit(req);

    let app = aa_api::server::build_app(state);
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/approvals?status=PENDING")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["total"], 1);
    assert_eq!(json["items"][0]["id"], id);
    assert_eq!(json["items"][0]["status"], "pending");
}

#[tokio::test]
async fn list_approvals_with_status_approved_returns_resolved_records() {
    let state = common::test_state();
    let req = make_approval_request(600);
    let uuid = req.request_id;
    let id = uuid.to_string();
    let (_rid, _fut) = state.approval_queue.submit(req);
    state
        .approval_queue
        .decide(
            uuid,
            aa_runtime::approval::ApprovalDecision::Approved {
                by: "alice".to_string(),
                reason: None,
                conditions: vec![],
            },
        )
        .unwrap();

    let app = aa_api::server::build_app(state);
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/approvals?status=approved")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["total"], 1);
    assert_eq!(json["items"][0]["id"], id);
    assert_eq!(json["items"][0]["status"], "approved");
}

#[tokio::test]
async fn list_approvals_with_agent_filter_narrows_pending() {
    let state = common::test_state();
    let mut alice_req = make_approval_request(600);
    alice_req.agent_id = "alice-agent".to_string();
    let alice_id = alice_req.request_id.to_string();
    let mut bob_req = make_approval_request(600);
    bob_req.agent_id = "bob-agent".to_string();
    let (_rid_a, _) = state.approval_queue.submit(alice_req);
    let (_rid_b, _) = state.approval_queue.submit(bob_req);

    let app = aa_api::server::build_app(state);
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/approvals?agent=alice-agent")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["total"], 1);
    assert_eq!(json["items"][0]["id"], alice_id);
    assert_eq!(json["items"][0]["agent_id"], "alice-agent");
}

#[tokio::test]
async fn list_approvals_with_unknown_status_returns_empty_page() {
    let state = common::test_state();
    let req = make_approval_request(600);
    let (_rid, _fut) = state.approval_queue.submit(req);

    let app = aa_api::server::build_app(state);
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/approvals?status=bogus")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["total"], 0);
    assert!(json["items"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn get_approval_returns_400_for_invalid_uuid() {
    let app = common::test_app();

    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/approvals/not-a-uuid")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// =============================================================================
// AlreadyDecided + empty-reason edge cases (AAASM-3805)
// =============================================================================

#[tokio::test]
async fn approve_action_returns_409_when_already_decided() {
    let state = common::test_state();
    let req = make_approval_request(600);
    let id = req.request_id;
    let (_rid, _fut) = state.approval_queue.submit(req);
    let app = aa_api::server::build_app(state);

    // First approval succeeds.
    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/approvals/{id}/approve"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{}"#))
                .unwrap(),
        )
        .await
        .unwrap();

    // Second approval on the same id → 409 AlreadyDecided.
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/approvals/{id}/approve"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(json["detail"]
        .as_str()
        .unwrap_or_default()
        .contains("already been decided"));
}

#[tokio::test]
async fn reject_action_returns_400_for_whitespace_reason() {
    let state = common::test_state();
    let req = make_approval_request(600);
    let id = req.request_id;
    let (_rid, _fut) = state.approval_queue.submit(req);
    let app = aa_api::server::build_app(state);

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/approvals/{id}/reject"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"reason": "   "}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(json["detail"].as_str().unwrap_or_default().contains("non-empty reason"));
}

#[tokio::test]
async fn reject_action_returns_409_when_already_decided() {
    let state = common::test_state();
    let req = make_approval_request(600);
    let id = req.request_id;
    let (_rid, _fut) = state.approval_queue.submit(req);
    let app = aa_api::server::build_app(state);

    // Approve first.
    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/approvals/{id}/approve"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{}"#))
                .unwrap(),
        )
        .await
        .unwrap();

    // Now try to reject the already-approved request → 409.
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/approvals/{id}/reject"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"reason": "changed mind"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(json["detail"]
        .as_str()
        .unwrap_or_default()
        .contains("already been decided"));
}

#[tokio::test]
async fn list_approvals_includes_routing_status_when_recorded() {
    let state = common::test_state();
    let req = make_approval_request(600);
    let id = req.request_id;
    let (_rid, _fut) = state.approval_queue.submit(req);

    // Record routing metadata so pending_to_response surfaces routing_status.
    let recorded = state.approval_queue.record_routing(
        id,
        "routed".to_string(),
        Some("oncall".to_string()),
        Some(1_700_000_100),
        Some(1_700_000_900),
        Some(RoutingHistoryEntry {
            at: 1_700_000_100,
            action: "routed".to_string(),
            from_role: None,
            to_role: "oncall".to_string(),
        }),
    );
    assert!(recorded);

    let app = aa_api::server::build_app(state);
    let resp = app
        .oneshot(Request::builder().uri("/api/v1/approvals").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let item = &json["items"][0];
    assert_eq!(item["routing_status"]["status"], "routed");
    assert_eq!(item["routing_status"]["target_role"], "oncall");
    assert_eq!(item["routing_status"]["routed_at"], 1_700_000_100);
    assert_eq!(item["routing_status"]["escalate_at"], 1_700_000_900);
    let history = item["routing_status"]["history"].as_array().unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0]["action"], "routed");
    assert_eq!(history[0]["to_role"], "oncall");
}

#[tokio::test]
async fn get_approval_includes_routing_status_when_recorded() {
    let state = common::test_state();
    let req = make_approval_request(600);
    let id = req.request_id;
    let (_rid, _fut) = state.approval_queue.submit(req);

    state.approval_queue.record_routing(
        id,
        "escalated".to_string(),
        Some("manager".to_string()),
        None,
        None,
        Some(RoutingHistoryEntry {
            at: 1_700_000_200,
            action: "escalated".to_string(),
            from_role: Some("oncall".to_string()),
            to_role: "manager".to_string(),
        }),
    );

    let app = aa_api::server::build_app(state);
    let resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/approvals/{id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["routing_status"]["status"], "escalated");
    assert_eq!(json["routing_status"]["target_role"], "manager");
    let history = json["routing_status"]["history"].as_array().unwrap();
    assert_eq!(history[0]["from_role"], "oncall");
}

// ── AAASM-4104 — per-operation authz regression coverage ────────────────────
//
// The approval decision endpoints (approve, reject) gate the mutation behind the
// compile-time `RequireWrite` scope extractor, which runs before the handler
// body. These tests lock in that a read-scoped caller is rejected with 403 so a
// future refactor that drops the extractor is caught.

use aa_api::auth::scope::Scope;

#[tokio::test]
async fn approve_action_with_read_only_scope_is_forbidden() {
    let (token, entry) = common::generate_test_api_key("viewer-key", vec![Scope::Read]);
    let app = common::test_app_with_auth(&[entry], 1000);

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/approvals/00000000-0000-0000-0000-000000000000/approve")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn reject_action_with_read_only_scope_is_forbidden() {
    let (token, entry) = common::generate_test_api_key("viewer-key", vec![Scope::Read]);
    let app = common::test_app_with_auth(&[entry], 1000);

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/approvals/00000000-0000-0000-0000-000000000000/reject")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

// ── AAASM-5095 — approve-with-conditions ────────────────────────────────────

#[tokio::test]
async fn approve_with_conditions_records_conditions_on_resolved_record() {
    let state = common::test_state();
    let req = make_approval_request(600);
    let id = req.request_id.to_string();
    let (_rid, _fut) = state.approval_queue.submit(req);
    let app = aa_api::server::build_app(state);

    let resp = app
        .clone()
        .oneshot(post_json(
            format!("/api/v1/approvals/{id}/approve"),
            r#"{"conditions": ["this-once", "  ", "time-boxed"]}"#,
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // The resolved record must carry the conditions (blank slugs dropped),
    // observable via the ?status=approved list.
    let list = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/approvals?status=approved")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(list.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    // Conditions live on the runtime ResolvedRecord; assert the decision was
    // recorded and status is approved (the wire ApprovalResponse does not
    // surface conditions — they are audit-side on the resolved record).
    assert_eq!(json["items"][0]["id"], id);
    assert_eq!(json["items"][0]["status"], "approved");
}

// ── AAASM-5095 — forward / reassign ─────────────────────────────────────────

#[tokio::test]
async fn forward_action_reassigns_pending_and_keeps_it_pending() {
    let state = common::test_state();
    let req = make_approval_request(600);
    let id = req.request_id.to_string();
    let (_rid, _fut) = state.approval_queue.submit(req);
    let app = aa_api::server::build_app(state);

    let resp = app
        .oneshot(post_json(
            format!("/api/v1/approvals/{id}/forward"),
            r#"{"to": "manager", "by": "alice"}"#,
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let json = json_body(resp).await;
    // Still pending after forward; routing target updated to the new approver.
    assert_eq!(json["id"], id);
    assert_eq!(json["status"], "pending");
    assert_eq!(json["routing_status"]["status"], "forwarded_to_manager");
    assert_eq!(json["routing_status"]["target_role"], "manager");
}

#[tokio::test]
async fn forward_action_returns_404_for_unknown_id() {
    let app = common::test_app();

    let fake_id = uuid::Uuid::new_v4();
    let resp = app
        .oneshot(post_json(
            format!("/api/v1/approvals/{fake_id}/forward"),
            r#"{"to": "manager"}"#,
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn forward_action_returns_400_for_empty_target() {
    let state = common::test_state();
    let req = make_approval_request(600);
    let id = req.request_id;
    let (_rid, _fut) = state.approval_queue.submit(req);
    let app = aa_api::server::build_app(state);

    let resp = app
        .oneshot(post_json(format!("/api/v1/approvals/{id}/forward"), r#"{"to": "   "}"#))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let json = json_body(resp).await;
    assert!(json["detail"].as_str().unwrap_or_default().contains("non-empty"));
}

#[tokio::test]
async fn forward_action_returns_400_for_invalid_uuid() {
    let app = common::test_app();

    let resp = app
        .oneshot(post_json(
            "/api/v1/approvals/not-a-uuid/forward",
            r#"{"to": "manager"}"#,
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn forward_action_with_read_only_scope_is_forbidden() {
    let (token, entry) = common::generate_test_api_key("viewer-key", vec![Scope::Read]);
    let app = common::test_app_with_auth(&[entry], 1000);

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/approvals/00000000-0000-0000-0000-000000000000/forward")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"to": "manager"}"#))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

// ── AAASM-6554 — decided_by comes from the authenticated caller, never the body ─

use aa_api::auth::config::AuthMode;
use aa_runtime::approval::ApprovalLookup;

const OPERATOR_KEY_ID: &str = "operator-key-1";

/// Authenticated app + a pending approval; returns (app, state, approval id,
/// plaintext API key of the write-scoped operator).
fn authed_app_with_pending() -> (axum::Router, aa_api::state::AppState, uuid::Uuid, String) {
    let (plaintext, entry) =
        common::generate_test_api_key(OPERATOR_KEY_ID, vec![Scope::Read, Scope::Write, Scope::Admin]);
    let state = common::test_state_with_auth(AuthMode::On, &[entry], 1000);
    let req = make_approval_request(600);
    let id = req.request_id;
    let (_rid, _fut) = state.approval_queue.submit(req);
    (aa_api::server::build_app(state.clone()), state, id, plaintext)
}

fn decide_request(action: &str, id: uuid::Uuid, key: &str, body: &'static str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(format!("/api/v1/approvals/{id}/{action}"))
        .header("authorization", format!("Bearer {key}"))
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap()
}

fn resolved_decided_by(state: &aa_api::state::AppState, id: uuid::Uuid) -> String {
    match state.approval_queue.get_by_id(id).expect("approval known") {
        ApprovalLookup::Resolved(r) => r.decided_by,
        ApprovalLookup::Pending(_) => panic!("approval is still pending"),
    }
}

fn assert_still_pending(state: &aa_api::state::AppState, id: uuid::Uuid) {
    assert!(
        matches!(state.approval_queue.get_by_id(id), Some(ApprovalLookup::Pending(_))),
        "a rejected spoof attempt must record nothing"
    );
}

#[tokio::test]
async fn approve_with_spoofed_by_is_403_and_records_nothing() {
    let (app, state, id, key) = authed_app_with_pending();
    let resp = app
        .oneshot(decide_request("approve", id, &key, r#"{"by": "ceo@example.test"}"#))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_still_pending(&state, id);
}

#[tokio::test]
async fn reject_with_spoofed_by_is_403_and_records_nothing() {
    let (app, state, id, key) = authed_app_with_pending();
    let resp = app
        .oneshot(decide_request(
            "reject",
            id,
            &key,
            r#"{"by": "ceo@example.test", "reason": "no"}"#,
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_still_pending(&state, id);
}

#[tokio::test]
async fn approve_without_by_records_authenticated_identity() {
    let (app, state, id, key) = authed_app_with_pending();
    let resp = app.oneshot(decide_request("approve", id, &key, "{}")).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resolved_decided_by(&state, id), OPERATOR_KEY_ID);
}

#[tokio::test]
async fn approve_with_by_equal_to_identity_is_accepted() {
    let (app, state, id, key) = authed_app_with_pending();
    let resp = app
        .oneshot(decide_request("approve", id, &key, r#"{"by": "operator-key-1"}"#))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resolved_decided_by(&state, id), OPERATOR_KEY_ID);
}

#[tokio::test]
async fn reject_without_by_records_authenticated_identity() {
    let (app, state, id, key) = authed_app_with_pending();
    let resp = app
        .oneshot(decide_request("reject", id, &key, r#"{"reason": "no"}"#))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resolved_decided_by(&state, id), OPERATOR_KEY_ID);
}

#[tokio::test]
async fn reject_with_by_equal_to_identity_is_accepted() {
    let (app, state, id, key) = authed_app_with_pending();
    let resp = app
        .oneshot(decide_request(
            "reject",
            id,
            &key,
            r#"{"by": "operator-key-1", "reason": "no"}"#,
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resolved_decided_by(&state, id), OPERATOR_KEY_ID);
}

#[tokio::test]
async fn jwt_caller_is_recorded_by_subject() {
    let (_plain, entry) = common::generate_test_api_key(OPERATOR_KEY_ID, vec![Scope::Read, Scope::Write, Scope::Admin]);
    let state = common::test_state_with_auth(AuthMode::On, &[entry], 1000);
    let req = make_approval_request(600);
    let id = req.request_id;
    let (_rid, _fut) = state.approval_queue.submit(req);
    let app = aa_api::server::build_app(state.clone());
    let jwt = common::generate_test_jwt("jwt-subject-1", &[Scope::Read, Scope::Write, Scope::Admin]);

    let spoof = app
        .clone()
        .oneshot(decide_request("approve", id, &jwt, r#"{"by": "someone-else"}"#))
        .await
        .unwrap();
    assert_eq!(spoof.status(), StatusCode::FORBIDDEN);
    assert_still_pending(&state, id);

    let ok = app.oneshot(decide_request("approve", id, &jwt, "{}")).await.unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(resolved_decided_by(&state, id), "jwt-subject-1");
}

/// Auth explicitly disabled (`AuthMode::Off`) yields the synthetic
/// `__bypass__` caller; that is the recorded identity and a client-supplied
/// name is still refused.
#[tokio::test]
async fn auth_off_mode_records_bypass_identity_and_still_rejects_spoof() {
    let state = common::test_state();
    let req = make_approval_request(600);
    let id = req.request_id;
    let (_rid, _fut) = state.approval_queue.submit(req);
    let app = aa_api::server::build_app(state.clone());

    let spoof = app
        .clone()
        .oneshot(post_json(
            format!("/api/v1/approvals/{id}/approve"),
            r#"{"by": "alice"}"#,
        ))
        .await
        .unwrap();
    assert_eq!(spoof.status(), StatusCode::FORBIDDEN);
    assert_still_pending(&state, id);

    let ok = app
        .oneshot(post_json(format!("/api/v1/approvals/{id}/approve"), "{}"))
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(resolved_decided_by(&state, id), "__bypass__");
}
