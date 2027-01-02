//! Integration tests for API key authentication flow.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

use aa_api::auth::scope::Scope;

#[tokio::test]
async fn test_valid_api_key_grants_access() {
    let (plaintext, entry) = common::generate_test_api_key("key-1", vec![Scope::Read, Scope::Write]);
    let app = common::test_app_with_auth(&[entry], 1000);

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/token")
                .header("authorization", format!("Bearer {plaintext}"))
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_invalid_api_key_returns_401() {
    let (_plaintext, entry) = common::generate_test_api_key("key-1", vec![Scope::Read]);
    let app = common::test_app_with_auth(&[entry], 1000);

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/token")
                .header("authorization", "Bearer aa_00000000000000000000000000000000")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["status"], 401);
}

#[tokio::test]
async fn test_missing_auth_header_returns_401() {
    let (_plaintext, entry) = common::generate_test_api_key("key-1", vec![Scope::Read]);
    let app = common::test_app_with_auth(&[entry], 1000);

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/token")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_malformed_bearer_returns_401() {
    let (_plaintext, entry) = common::generate_test_api_key("key-1", vec![Scope::Read]);
    let app = common::test_app_with_auth(&[entry], 1000);

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/token")
                .header("authorization", "Basic dXNlcjpwYXNz")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// SEC-A2 (AAASM-6449): `Scope::Admin` is global, so an API key bound to an organization must not
/// also carry it; it is refused at authentication, which also closes the API-key -> JWT exchange.
/// A bound key without admin, and an unbound admin key, keep working.
#[tokio::test]
async fn org_bound_admin_key_is_refused_while_bound_write_and_unbound_admin_keys_work() {
    async fn exchange(entry: aa_api::auth::api_key::ApiKeyEntry, plaintext: &str) -> StatusCode {
        let app = common::test_app_with_auth(&[entry], 1000);
        app.oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/token")
                .header("authorization", format!("Bearer {plaintext}"))
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
    }

    let (plaintext, mut entry) =
        common::generate_test_api_key("acme-admin", vec![Scope::Read, Scope::Write, Scope::Admin]);
    entry.org_id = Some("acme".to_string());
    assert_eq!(
        exchange(entry, &plaintext).await,
        StatusCode::UNAUTHORIZED,
        "org-bound admin key"
    );

    let (plaintext, mut entry) = common::generate_test_api_key("acme-write", vec![Scope::Read, Scope::Write]);
    entry.org_id = Some("acme".to_string());
    assert_eq!(exchange(entry, &plaintext).await, StatusCode::OK, "org-bound write key");

    let (plaintext, entry) = common::generate_test_api_key("operator-admin", vec![Scope::Admin]);
    assert_eq!(
        exchange(entry, &plaintext).await,
        StatusCode::OK,
        "unbound operator admin key"
    );
}
