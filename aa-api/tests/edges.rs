//! Integration tests for the mesh topology edge endpoints.
//!
//! Covers:
//!   POST /topology/edges        — record a new edge
//!   GET  /agents/{id}/edges     — list edges (outgoing/incoming, filter, limit)
//!   GET  /agents/{id}/graph     — BFS subgraph

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{json, Value};
use tower::ServiceExt;

use aa_api::server::build_app;
use aa_core::identity::AgentId;
use aa_core::topology::NewEdge;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn hex(byte: u8) -> String {
    format!("{byte:02x}").repeat(16)
}

fn agent_id(byte: u8) -> AgentId {
    AgentId::from_bytes([byte; 16])
}

async fn post_edge(app: axum::Router, body: Value) -> (StatusCode, Value) {
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/topology/edges")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

// ---------------------------------------------------------------------------
// POST /topology/edges
// ---------------------------------------------------------------------------

#[tokio::test]
async fn report_edge_returns_201_with_id() {
    let app = common::test_app();
    let (status, body) = post_edge(
        app,
        json!({
            "source_agent_id": hex(0x01),
            "target_agent_id": hex(0x02),
            "edge_type": "messages"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(body["id"].is_number(), "expected numeric id in response");
}

#[tokio::test]
async fn report_edge_invalid_source_returns_400() {
    let app = common::test_app();
    let (status, _) = post_edge(
        app,
        json!({
            "source_agent_id": "not-hex",
            "target_agent_id": hex(0x02),
            "edge_type": "messages"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn report_edge_invalid_edge_type_returns_400() {
    let app = common::test_app();
    let (status, _) = post_edge(
        app,
        json!({
            "source_agent_id": hex(0x01),
            "target_agent_id": hex(0x02),
            "edge_type": "unknown_type"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn report_edge_with_metadata_json() {
    let app = common::test_app();
    let (status, body) = post_edge(
        app,
        json!({
            "source_agent_id": hex(0x01),
            "target_agent_id": hex(0x02),
            "edge_type": "delegates_to",
            "metadata_json": r#"{"reason":"subtask"}"#
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(body["id"].is_number());
}

// ---------------------------------------------------------------------------
// GET /agents/{id}/edges
// ---------------------------------------------------------------------------

#[tokio::test]
async fn list_agent_edges_empty_returns_200_with_empty_list() {
    let app = common::test_app();
    let resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/agents/{}/edges", hex(0xAA)))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["count"], 0);
    assert!(json["edges"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn list_agent_edges_outgoing_returns_correct_edges() {
    let state = common::test_state();
    // Insert two outgoing edges from 0x01
    state
        .edge_repo
        .insert(NewEdge {
            source: agent_id(0x01),
            target: agent_id(0x02),
            edge_type: aa_core::topology::EdgeType::Messages,
            metadata: None,
        })
        .await
        .unwrap();
    state
        .edge_repo
        .insert(NewEdge {
            source: agent_id(0x01),
            target: agent_id(0x03),
            edge_type: aa_core::topology::EdgeType::DelegatesTo,
            metadata: None,
        })
        .await
        .unwrap();
    // Insert one edge FROM another agent (should not appear in outgoing for 0x01)
    state
        .edge_repo
        .insert(NewEdge {
            source: agent_id(0x02),
            target: agent_id(0x01),
            edge_type: aa_core::topology::EdgeType::Messages,
            metadata: None,
        })
        .await
        .unwrap();

    let app = build_app(state);
    let resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/agents/{}/edges?direction=outgoing", hex(0x01)))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["count"], 2);
    let edges = json["edges"].as_array().unwrap();
    let types: Vec<&str> = edges.iter().map(|e| e["edge_type"].as_str().unwrap()).collect();
    assert!(types.contains(&"messages"));
    assert!(types.contains(&"delegates_to"));
}

#[tokio::test]
async fn list_agent_edges_incoming_direction() {
    let state = common::test_state();
    state
        .edge_repo
        .insert(NewEdge {
            source: agent_id(0x02),
            target: agent_id(0x01),
            edge_type: aa_core::topology::EdgeType::Messages,
            metadata: None,
        })
        .await
        .unwrap();

    let app = build_app(state);
    let resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/agents/{}/edges?direction=incoming", hex(0x01)))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["count"], 1);
    assert_eq!(json["edges"][0]["source_agent_id"], hex(0x02));
}

#[tokio::test]
async fn list_agent_edges_type_filter() {
    let state = common::test_state();
    state
        .edge_repo
        .insert(NewEdge {
            source: agent_id(0x01),
            target: agent_id(0x02),
            edge_type: aa_core::topology::EdgeType::Messages,
            metadata: None,
        })
        .await
        .unwrap();
    state
        .edge_repo
        .insert(NewEdge {
            source: agent_id(0x01),
            target: agent_id(0x03),
            edge_type: aa_core::topology::EdgeType::DelegatesTo,
            metadata: None,
        })
        .await
        .unwrap();

    let app = build_app(state);
    let resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/agents/{}/edges?type=messages", hex(0x01)))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["count"], 1);
    assert_eq!(json["edges"][0]["edge_type"], "messages");
}

// ---------------------------------------------------------------------------
// GET /agents/{id}/graph — 4-agent subgraph
// ---------------------------------------------------------------------------

#[tokio::test]
async fn get_agent_graph_four_agent_chain() {
    // Build: A -> B -> C -> D (linear chain, depth=3 from A covers all)
    let state = common::test_state();
    for (src, tgt) in [(0x01u8, 0x02u8), (0x02, 0x03), (0x03, 0x04)] {
        state
            .edge_repo
            .insert(NewEdge {
                source: agent_id(src),
                target: agent_id(tgt),
                edge_type: aa_core::topology::EdgeType::Messages,
                metadata: None,
            })
            .await
            .unwrap();
    }

    let app = build_app(state);
    let resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/agents/{}/graph?depth=3", hex(0x01)))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&bytes).unwrap();

    let nodes = json["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 4, "all 4 agents should be in the subgraph");

    let edges = json["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 3, "3 edges in the chain");

    // All edges should have is_cross_team = false (no registry entries)
    for edge in edges {
        assert_eq!(edge["is_cross_team"], false);
    }
}

#[tokio::test]
async fn get_agent_graph_depth_limits_reachability() {
    // A -> B -> C -> D; with depth=1 only B is reachable from A
    let state = common::test_state();
    for (src, tgt) in [(0x01u8, 0x02u8), (0x02, 0x03), (0x03, 0x04)] {
        state
            .edge_repo
            .insert(NewEdge {
                source: agent_id(src),
                target: agent_id(tgt),
                edge_type: aa_core::topology::EdgeType::Messages,
                metadata: None,
            })
            .await
            .unwrap();
    }

    let app = build_app(state);
    let resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/agents/{}/graph?depth=1", hex(0x01)))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&bytes).unwrap();

    // depth=1 means BFS stops at d >= 1, so only A and B are visited
    let nodes = json["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 2);
}

#[tokio::test]
async fn get_agent_graph_root_only_when_no_edges() {
    let app = common::test_app();
    let resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/agents/{}/graph", hex(0x01)))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&bytes).unwrap();

    let nodes = json["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 1, "only the root node when no edges");
    assert!(json["edges"].as_array().unwrap().is_empty());
}

// ── Additional coverage tests (AAASM-3805) ────────────────────────────────────

async fn get_json(app: axum::Router, uri: &str) -> (StatusCode, Value) {
    let resp = app
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

// ── GET /api/v1/topology/edges ───────────────────────────────────────────────

#[tokio::test]
async fn list_topology_edges_returns_200_with_empty_list() {
    let app = common::test_app();
    let (status, body) = get_json(app, "/api/v1/topology/edges").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["edges"].is_array());
    assert_eq!(body["count"], 0);
}

#[tokio::test]
async fn list_topology_edges_returns_recorded_edges() {
    let state = common::test_state();
    // Seed two edges directly via the repo.
    state
        .edge_repo
        .insert(aa_core::topology::NewEdge {
            source: agent_id(0xaa),
            target: agent_id(0xbb),
            edge_type: aa_core::topology::EdgeType::Messages,
            metadata: None,
        })
        .await
        .unwrap();
    state
        .edge_repo
        .insert(aa_core::topology::NewEdge {
            source: agent_id(0xcc),
            target: agent_id(0xdd),
            edge_type: aa_core::topology::EdgeType::DelegatesTo,
            metadata: None,
        })
        .await
        .unwrap();

    let app = build_app(state);
    let (status, body) = get_json(app, "/api/v1/topology/edges").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["count"], 2);
}

// ── report_edge: metadata edge cases ─────────────────────────────────────────

#[tokio::test]
async fn report_edge_empty_metadata_json_is_treated_as_none() {
    let app = common::test_app();
    let (status, body) = post_edge(
        app,
        json!({
            "source_agent_id": hex(0x10),
            "target_agent_id": hex(0x11),
            "edge_type": "messages",
            "metadata_json": ""
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(body["id"].is_number());
}

#[tokio::test]
async fn report_edge_invalid_metadata_json_returns_400() {
    let app = common::test_app();
    let (status, _body) = post_edge(
        app,
        json!({
            "source_agent_id": hex(0x12),
            "target_agent_id": hex(0x13),
            "edge_type": "messages",
            "metadata_json": "{not valid json"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

// ── metadata_json contract (AAASM-6525): flat string-to-string map ───────────

/// POST an edge with the given `metadata_json` text and return status and body.
async fn post_with_metadata(source: u8, target: u8, metadata_json: &str) -> (StatusCode, Value) {
    post_edge(
        common::test_app(),
        json!({
            "source_agent_id": hex(source),
            "target_agent_id": hex(target),
            "edge_type": "messages",
            "metadata_json": metadata_json
        }),
    )
    .await
}

fn detail(body: &Value) -> String {
    body["detail"].as_str().unwrap_or_default().to_string()
}

#[tokio::test]
async fn report_edge_flat_string_metadata_is_accepted_and_read_back() {
    let state = common::test_state();
    let (status, body) = post_edge(
        build_app(state.clone()),
        json!({
            "source_agent_id": hex(0x30),
            "target_agent_id": hex(0x31),
            "edge_type": "delegates_to",
            "metadata_json": r#"{"graph":"order_pipeline","node":"fulfillment"}"#
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, listed) = get_json(build_app(state), "/api/v1/topology/edges").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        listed["edges"][0]["metadata"],
        json!({"graph": "order_pipeline", "node": "fulfillment"})
    );
}

#[tokio::test]
async fn report_edge_empty_object_metadata_is_accepted() {
    let (status, body) = post_with_metadata(0x32, 0x33, "{}").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn report_edge_non_string_values_are_rejected_explicitly() {
    for (name, doc) in [
        ("number", r#"{"weight":2}"#),
        ("bool", r#"{"ok":true}"#),
        ("null", r#"{"k":null}"#),
        ("float", r#"{"w":1.5}"#),
    ] {
        let (status, body) = post_with_metadata(0x34, 0x35, doc).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}: {body}");
        assert!(detail(&body).contains("string keys to string values"), "{name}: {body}");
    }
}

#[tokio::test]
async fn report_edge_nested_values_are_rejected_explicitly() {
    for (name, doc) in [
        ("object", r#"{"k":{"inner":"v"}}"#),
        ("array", r#"{"k":["a","b"]}"#),
        ("empty_object", r#"{"k":{}}"#),
    ] {
        let (status, body) = post_with_metadata(0x36, 0x37, doc).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}: {body}");
        assert!(detail(&body).contains("nested objects or arrays"), "{name}: {body}");
    }
}

#[tokio::test]
async fn report_edge_non_object_documents_are_rejected() {
    for doc in ["[1,2,3]", "42", r#""text""#, "null", "true"] {
        let (status, body) = post_with_metadata(0x38, 0x39, doc).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{doc}: {body}");
    }
}

#[tokio::test]
async fn report_edge_entry_key_and_value_limits_are_enforced() {
    let many: String = (0..33).map(|i| format!(r#""k{i}":"v""#)).collect::<Vec<_>>().join(",");
    let at_limit: String = (0..32).map(|i| format!(r#""k{i}":"v""#)).collect::<Vec<_>>().join(",");
    let cases = [
        (
            "33 entries",
            format!("{{{many}}}"),
            StatusCode::BAD_REQUEST,
            "more than 32 entries",
        ),
        ("32 entries", format!("{{{at_limit}}}"), StatusCode::CREATED, ""),
        (
            "empty key",
            r#"{"":"v"}"#.to_string(),
            StatusCode::BAD_REQUEST,
            "keys must be",
        ),
        (
            "65-byte key",
            format!(r#"{{"{}":"v"}}"#, "k".repeat(65)),
            StatusCode::BAD_REQUEST,
            "keys must be",
        ),
        (
            "64-byte key",
            format!(r#"{{"{}":"v"}}"#, "k".repeat(64)),
            StatusCode::CREATED,
            "",
        ),
        (
            "1025-byte value",
            format!(r#"{{"k":"{}"}}"#, "v".repeat(1025)),
            StatusCode::BAD_REQUEST,
            "longer than 1024 bytes",
        ),
        (
            "1024-byte value",
            format!(r#"{{"k":"{}"}}"#, "v".repeat(1024)),
            StatusCode::CREATED,
            "",
        ),
    ];
    for (name, doc, want, needle) in cases {
        let (status, body) = post_with_metadata(0x3A, 0x3B, &doc).await;
        assert_eq!(status, want, "{name}: {body}");
        if !needle.is_empty() {
            assert!(detail(&body).contains(needle), "{name}: {body}");
        }
    }
}

#[tokio::test]
async fn report_edge_malformed_metadata_json_returns_400() {
    let (status, body) = post_with_metadata(0x3C, 0x3D, "{not json").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn legacy_edges_with_free_form_metadata_remain_readable() {
    // Edges recorded before the flat-string contract (or through the gRPC intake,
    // which still accepts any JSON) must keep listing unchanged: the contract
    // is enforced on the REST write path only, so no migration is needed.
    let state = common::test_state();
    state
        .edge_repo
        .insert(NewEdge {
            source: agent_id(0x3E),
            target: agent_id(0x3F),
            edge_type: aa_core::topology::EdgeType::Messages,
            metadata: Some(json!({"weight": 2, "nested": {"a": [1, 2]}})),
        })
        .await
        .unwrap();
    let (status, listed) = get_json(build_app(state), "/api/v1/topology/edges").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        listed["edges"][0]["metadata"],
        json!({"weight": 2, "nested": {"a": [1, 2]}})
    );
}

#[tokio::test]
async fn report_edge_oversized_metadata_json_returns_400() {
    // AAASM-6525: metadata_json is bounded before it is parsed or stored.
    let app = common::test_app();
    let big = format!(r#"{{"k":"{}"}}"#, "a".repeat(20 * 1024));
    let (status, body) = post_edge(
        app,
        json!({
            "source_agent_id": hex(0x14),
            "target_agent_id": hex(0x15),
            "edge_type": "messages",
            "metadata_json": big
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body["detail"].as_str().unwrap_or_default().contains("exceeds"),
        "{body}"
    );
}

// ── metadata_json limits at their exact edges (AAASM-6525) ───────────────────
//
// A guard that is off by one, or that counts characters instead of bytes, passes
// every test that stays far from its limit. Each limit is pinned at the value
// itself (accepted) and one past it (refused).

/// A flat metadata document of `count` entries whose keys are `key_len` bytes and
/// whose values are `value_len` bytes.
fn flat_metadata(count: usize, key_len: usize, value_len: usize) -> String {
    let map: serde_json::Map<String, Value> = (0..count)
        .map(|i| (format!("{i:0>key_len$}"), Value::String("v".repeat(value_len))))
        .collect();
    serde_json::to_string(&map).unwrap()
}

/// A flat document of exactly `total` bytes: 16 entries with 1000-byte values plus
/// a `last` entry whose value is padded to reach `total`.
fn flat_metadata_of_len(total: usize) -> String {
    let mut map: serde_json::Map<String, Value> = (0..16)
        .map(|i| (format!("k{i:02}"), Value::String("v".repeat(1000))))
        .collect();
    map.insert("last".into(), Value::String(String::new()));
    let base = serde_json::to_string(&map).unwrap().len();
    let pad = total - base;
    assert!(pad <= 1024, "padding {pad} would break the per-value limit");
    map.insert("last".into(), Value::String("p".repeat(pad)));
    let doc = serde_json::to_string(&map).unwrap();
    assert_eq!(doc.len(), total);
    doc
}

#[tokio::test]
async fn report_edge_metadata_total_size_is_accepted_at_the_limit_and_refused_one_byte_over() {
    let (status, body) = post_with_metadata(0xa0, 0xa1, &flat_metadata_of_len(16 * 1024)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = post_with_metadata(0xa2, 0xa3, &flat_metadata_of_len(16 * 1024 + 1)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // "exceeds depth" is the depth guard's text, so name the size guard's own wording.
    assert!(detail(&body).contains("exceeds 16384 bytes"), "{body}");
}

#[tokio::test]
async fn report_edge_metadata_entry_count_is_accepted_at_32_and_refused_at_33() {
    let (status, body) = post_with_metadata(0xa4, 0xa5, &flat_metadata(32, 2, 1)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = post_with_metadata(0xa6, 0xa7, &flat_metadata(33, 2, 1)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(detail(&body).contains("more than 32 entries"), "{body}");
}

#[tokio::test]
async fn report_edge_metadata_key_length_is_accepted_at_64_bytes_and_refused_at_65_or_empty() {
    let (status, body) = post_with_metadata(0xa8, 0xa9, &flat_metadata(1, 64, 1)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    for (name, doc) in [
        ("65 bytes", flat_metadata(1, 65, 1)),
        ("empty", r#"{"":"v"}"#.to_string()),
    ] {
        let (status, body) = post_with_metadata(0xaa, 0xab, &doc).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}: {body}");
        assert!(detail(&body).contains("keys must be 1 to 64 bytes"), "{name}: {body}");
    }
}

#[tokio::test]
async fn report_edge_metadata_value_length_is_accepted_at_1024_bytes_and_refused_at_1025() {
    let (status, body) = post_with_metadata(0xac, 0xad, &flat_metadata(1, 3, 1024)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = post_with_metadata(0xae, 0xaf, &flat_metadata(1, 3, 1025)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(detail(&body).contains("longer than 1024 bytes"), "{body}");
}

#[tokio::test]
async fn report_edge_metadata_limits_count_bytes_not_characters() {
    // 'é' is 2 bytes: 512 of them are exactly 1024 bytes, 513 are 1026 bytes but
    // only 513 characters, so a character-counting guard would wrongly accept it.
    let value_ok = serde_json::to_string(&json!({ "k": "é".repeat(512) })).unwrap();
    let (status, body) = post_with_metadata(0xb0, 0xb1, &value_ok).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let value_over = serde_json::to_string(&json!({ "k": "é".repeat(513) })).unwrap();
    let (status, body) = post_with_metadata(0xb2, 0xb3, &value_over).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(detail(&body).contains("longer than 1024 bytes"), "{body}");
    // The same for keys: 33 'é' are 66 bytes (over 64) though only 33 characters.
    let key_over = serde_json::to_string(&json!({ "é".repeat(33): "v" })).unwrap();
    let (status, body) = post_with_metadata(0xb4, 0xb5, &key_over).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(detail(&body).contains("keys must be 1 to 64 bytes"), "{body}");
}

// ── parse_agent_id: wrong-length hex string ──────────────────────────────────

#[tokio::test]
async fn report_edge_wrong_length_source_hex_returns_400() {
    let app = common::test_app();
    // Valid hex but only 4 chars (2 bytes), not 32 (16 bytes).
    let (status, _body) = post_edge(
        app,
        json!({
            "source_agent_id": "aabb",
            "target_agent_id": hex(0x02),
            "edge_type": "messages"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

// ── GET /agents/{id}/edges?before= ───────────────────────────────────────────

#[tokio::test]
async fn list_agent_edges_with_before_filter_excludes_newer_edges() {
    let state = common::test_state();
    // Seed an edge so there is something to query.
    state
        .edge_repo
        .insert(aa_core::topology::NewEdge {
            source: agent_id(0x30),
            target: agent_id(0x31),
            edge_type: aa_core::topology::EdgeType::Messages,
            metadata: None,
        })
        .await
        .unwrap();

    let app = build_app(state);
    // A `before` timestamp in the past (Unix epoch) → no edges qualify.
    let (status, body) = get_json(
        app,
        &format!("/api/v1/agents/{}/edges?before=1970-01-01T00:00:00Z", hex(0x30)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // All seeded edges were created after epoch, so filter removes them all.
    assert_eq!(body["count"], 0);
}

// ── GET /agents/{id}/edges?before=<invalid> ──────────────────────────────────

#[tokio::test]
async fn list_agent_edges_with_invalid_before_returns_400() {
    let app = common::test_app();
    let (status, body) = get_json(
        app,
        &format!("/api/v1/agents/{}/edges?before=not-a-timestamp", hex(0x01)),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["detail"]
        .as_str()
        .unwrap_or_default()
        .contains("Invalid 'before' timestamp"));
}

// ── GET /agents/{id}/edges?direction=incoming ────────────────────────────────

#[tokio::test]
async fn list_agent_edges_incoming_direction_returns_inbound_edges() {
    let state = common::test_state();
    state
        .edge_repo
        .insert(aa_core::topology::NewEdge {
            source: agent_id(0x02),
            target: agent_id(0x01),
            edge_type: aa_core::topology::EdgeType::Messages,
            metadata: None,
        })
        .await
        .unwrap();
    let app = build_app(state);
    let (status, body) = get_json(app, &format!("/api/v1/agents/{}/edges?direction=incoming", hex(0x01))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["count"], 1);
    assert_eq!(body["edges"][0]["source_agent_id"], hex(0x02));
}

// ── cross-team detection + GET /topology/edges?team_id= ──────────────────────

/// Build a minimal registered `AgentRecord` tagged with a team.
fn team_agent(id_byte: u8, team: &str) -> aa_gateway::registry::AgentRecord {
    aa_gateway::registry::AgentRecord {
        agent_id: [id_byte; 16],
        name: format!("agent-{id_byte}"),
        framework: "langgraph".to_string(),
        version: "0.1.0".to_string(),
        risk_tier: 1,
        tool_names: vec![],
        public_key: "pk".to_string(),
        credential_token: "tok".to_string(),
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
        depth: 0,
        delegation_reason: None,
        spawned_by_tool: None,
        root_agent_id: None,
        children: Vec::new(),
        parent_key: None,
        enforcement_mode: None,
        enforcement_mode_expires_at: None,
        org_id: None,
    }
}

#[tokio::test]
async fn list_agent_edges_marks_cross_team_edges() {
    let state = common::test_state();
    state.agent_registry.register(team_agent(0x01, "alpha")).unwrap();
    state.agent_registry.register(team_agent(0x02, "beta")).unwrap();
    state
        .edge_repo
        .insert(aa_core::topology::NewEdge {
            source: agent_id(0x01),
            target: agent_id(0x02),
            edge_type: aa_core::topology::EdgeType::Messages,
            metadata: None,
        })
        .await
        .unwrap();

    let app = build_app(state);
    let (status, body) = get_json(app, &format!("/api/v1/agents/{}/edges?direction=outgoing", hex(0x01))).await;
    assert_eq!(status, StatusCode::OK);
    // The edge spans two distinct teams → is_cross_team must be true.
    assert_eq!(body["edges"][0]["is_cross_team"], true);
}

#[tokio::test]
async fn list_topology_edges_with_team_filter_keeps_only_team_edges() {
    let state = common::test_state();
    state.agent_registry.register(team_agent(0x01, "alpha")).unwrap();
    state.agent_registry.register(team_agent(0x02, "alpha")).unwrap();
    state.agent_registry.register(team_agent(0x03, "beta")).unwrap();
    state.agent_registry.register(team_agent(0x04, "beta")).unwrap();

    // An alpha→alpha edge and a beta→beta edge.
    state
        .edge_repo
        .insert(aa_core::topology::NewEdge {
            source: agent_id(0x01),
            target: agent_id(0x02),
            edge_type: aa_core::topology::EdgeType::Messages,
            metadata: None,
        })
        .await
        .unwrap();
    state
        .edge_repo
        .insert(aa_core::topology::NewEdge {
            source: agent_id(0x03),
            target: agent_id(0x04),
            edge_type: aa_core::topology::EdgeType::Messages,
            metadata: None,
        })
        .await
        .unwrap();

    let app = build_app(state);
    let (status, body) = get_json(app, "/api/v1/topology/edges?team_id=alpha").await;
    assert_eq!(status, StatusCode::OK);
    let edges = body["edges"].as_array().unwrap();
    // Only the alpha→alpha edge survives the team filter.
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0]["source_agent_id"], hex(0x01));
}

// ── AAASM-4104 — per-operation authz regression coverage ────────────────────
//
// `POST /topology/edges` gates edge creation behind the compile-time
// `RequireWrite` scope extractor, which runs before the handler body. This test
// locks in that a read-scoped caller is rejected with 403 so a future refactor
// that drops the extractor is caught.

use aa_api::auth::scope::Scope;

#[tokio::test]
async fn report_edge_with_read_only_scope_is_forbidden() {
    let (token, entry) = common::generate_test_api_key("viewer-key", vec![Scope::Read]);
    let app = common::test_app_with_auth(&[entry], 1000);

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/topology/edges")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "from_agent_id": hex(0x01),
                        "to_agent_id": hex(0x02),
                        "edge_type": "delegation",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

// ── AAASM-4133 — report_edge authorizes the edge TARGET, not just the source ──
//
// A write-scoped, team-scoped caller may own the source (reporting) agent yet
// still try to point the edge at another team's agent, polluting that team's
// inbound-topology view. The target must be authorized too.

use aa_api::auth::config::AuthMode;

async fn post_edge_auth(app: axum::Router, token: &str, body: Value) -> StatusCode {
    app.oneshot(
        Request::builder()
            .method("POST")
            .uri("/api/v1/topology/edges")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
    .unwrap()
    .status()
}

#[tokio::test]
async fn report_edge_rejects_target_in_another_team() {
    let state = common::test_state_with_auth(AuthMode::On, &[], 1000);
    // Source belongs to the caller's team (alpha); target belongs to beta.
    state.agent_registry.register(team_agent(0x01, "alpha")).unwrap();
    state.agent_registry.register(team_agent(0x02, "beta")).unwrap();
    let app = build_app(state);

    let token = common::generate_test_jwt_for_team("alpha-writer", &[Scope::Read, Scope::Write], "alpha");
    let status = post_edge_auth(
        app,
        &token,
        json!({
            "source_agent_id": hex(0x01),
            "target_agent_id": hex(0x02),
            "edge_type": "messages",
        }),
    )
    .await;

    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "an edge whose target is another team's agent must be rejected",
    );
}

#[tokio::test]
async fn report_edge_allows_target_in_callers_own_team() {
    let state = common::test_state_with_auth(AuthMode::On, &[], 1000);
    // Both source and target belong to the caller's team (alpha).
    state.agent_registry.register(team_agent(0x01, "alpha")).unwrap();
    state.agent_registry.register(team_agent(0x02, "alpha")).unwrap();
    let app = build_app(state);

    let token = common::generate_test_jwt_for_team("alpha-writer", &[Scope::Read, Scope::Write], "alpha");
    let status = post_edge_auth(
        app,
        &token,
        json!({
            "source_agent_id": hex(0x01),
            "target_agent_id": hex(0x02),
            "edge_type": "messages",
        }),
    )
    .await;

    assert_eq!(
        status,
        StatusCode::CREATED,
        "a same-team target must still be accepted (no regression on the legitimate path)",
    );
}

#[tokio::test]
async fn report_edge_allows_team_less_target() {
    let state = common::test_state_with_auth(AuthMode::On, &[], 1000);
    // Source in the caller's team; target is unregistered / team-less, which is
    // not "another team's agent" — SDK emitters legitimately record such edges.
    state.agent_registry.register(team_agent(0x01, "alpha")).unwrap();
    let app = build_app(state);

    let token = common::generate_test_jwt_for_team("alpha-writer", &[Scope::Read, Scope::Write], "alpha");
    let status = post_edge_auth(
        app,
        &token,
        json!({
            "source_agent_id": hex(0x01),
            "target_agent_id": hex(0x09),
            "edge_type": "messages",
        }),
    )
    .await;

    assert_eq!(status, StatusCode::CREATED, "a team-less target must stay allowed");
}
