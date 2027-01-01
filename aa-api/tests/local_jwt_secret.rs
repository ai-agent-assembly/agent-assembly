//! AAASM-6552 — local mode must not verify JWTs with a secret that is readable
//! from the public source.
//!
//! `local_hardened_at(LocalAuth::ApiKey)` turns the auth gate on, and
//! `AuthenticatedCaller` trusts the scope and tenant claims of any bearer token
//! that is not an `aa_` API key and verifies as a JWT. If the verifier still held
//! a constant, anyone who read the repository could mint an admin token and skip
//! the operator's API key entirely.

use aa_api::auth::jwt::JwtSigner;
use aa_api::auth::scope::Scope;
use aa_api::server::build_app;
use aa_api::state::{AppState, LocalAuth, LocalDurablePaths};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

/// The secret the pre-fix source carried. Kept here only to prove a token signed
/// with it is refused; it must not appear in non-test code.
const RETIRED_SOURCE_SECRET: &[u8] = b"aa-local-mode-jwt-secret-not-for-production-use!!";

async fn hardened_app(key: String) -> (axum::Router, tempfile::TempDir) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = LocalDurablePaths {
        registry_db: tmp.path().join("local.db"),
        audit_jsonl_dir: tmp.path().join("audit-jsonl"),
        audit_db: tmp.path().join("audit.db"),
        policy_history_dir: tmp.path().join("policy-history"),
    };
    let state = AppState::local_hardened_at(LocalAuth::ApiKey { key }, paths)
        .await
        .expect("local_hardened_at");
    (build_app(state), tmp)
}

async fn status_with_bearer(app: &axum::Router, token: &str) -> StatusCode {
    let request = Request::builder()
        .uri("/api/v1/agents")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .expect("request");
    app.clone().oneshot(request).await.expect("response").status()
}

#[tokio::test]
async fn a_token_signed_with_the_retired_source_secret_is_refused() {
    let key = aa_api::auth::api_key::ApiKey::generate().as_str().to_string();
    let (app, _tmp) = hardened_app(key).await;

    let forged = JwtSigner::new(RETIRED_SOURCE_SECRET)
        .sign("attacker", &[Scope::Admin])
        .expect("sign forged admin token");

    assert_eq!(status_with_bearer(&app, &forged).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_operators_api_key_still_authenticates() {
    let key = aa_api::auth::api_key::ApiKey::generate().as_str().to_string();
    let (app, _tmp) = hardened_app(key.clone()).await;

    assert_eq!(status_with_bearer(&app, &key).await, StatusCode::OK);
}

#[tokio::test]
async fn a_token_the_process_issued_itself_still_verifies() {
    // The per-process secret must reach the signer and verifier as one value, or
    // every legitimately issued token would be refused after the fix.
    let key = aa_api::auth::api_key::ApiKey::generate().as_str().to_string();
    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = LocalDurablePaths {
        registry_db: tmp.path().join("local.db"),
        audit_jsonl_dir: tmp.path().join("audit-jsonl"),
        audit_db: tmp.path().join("audit.db"),
        policy_history_dir: tmp.path().join("policy-history"),
    };
    let state = AppState::local_hardened_at(LocalAuth::ApiKey { key }, paths)
        .await
        .expect("local_hardened_at");
    let issued = state
        .jwt_signer
        .sign("operator", &[Scope::Admin])
        .expect("sign with the process signer");
    let app = build_app(state);

    assert_eq!(status_with_bearer(&app, &issued).await, StatusCode::OK);
}
