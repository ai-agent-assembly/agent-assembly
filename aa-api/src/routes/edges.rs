//! Mesh topology edge endpoints.
//!
//! Four endpoints:
//!   POST /topology/edges           — record a new directed edge (intake for SDK emitters)
//!   GET  /topology/edges           — list all edges, optionally filtered by team
//!   GET  /agents/{id}/edges        — paginated edge listing for one agent
//!   GET  /agents/{id}/graph        — BFS subgraph reachable from one agent

use std::collections::{HashMap, HashSet, VecDeque};

use axum::extract::{Path, Query};
use axum::http::StatusCode;
use axum::{Extension, Json};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use aa_core::identity::AgentId;
use aa_core::topology::{Edge, EdgeType, NewEdge};

use crate::bounded_json::{ensure_max_depth, BoundedJsonError};

/// Contract for `metadata_json` (AAASM-6525, founder decision 2026-12-25): a flat
/// JSON object of string keys to string values. Edge metadata is annotation data
/// (graph names, reasons, tool names); bounding it keeps one report from storing
/// an arbitrary blob and keeps the shape a typed value rather than free-form JSON.
const MAX_EDGE_METADATA_BYTES: usize = 16 * 1024;
/// Most key/value pairs accepted in one `metadata_json`.
const MAX_EDGE_METADATA_ENTRIES: usize = 32;
/// Longest accepted key, in bytes.
const MAX_EDGE_METADATA_KEY_BYTES: usize = 64;
/// Longest accepted value, in bytes.
const MAX_EDGE_METADATA_VALUE_BYTES: usize = 1024;
/// A flat object nests exactly one level; anything deeper is refused before parsing.
const MAX_EDGE_METADATA_DEPTH: usize = 1;

fn bad_metadata(detail: impl std::fmt::Display) -> ProblemDetail {
    ProblemDetail::from_status(StatusCode::BAD_REQUEST).with_detail(format!("metadata_json rejected: {detail}"))
}

/// Parse a caller-supplied `metadata_json` document into a flat string map.
///
/// The byte-length bound is compared inline against its named constant, in the
/// same function and on the same variable as the serde call it guards, and the
/// target is a concrete `BTreeMap<String, String>`, not an untyped JSON value.
/// Nested objects/arrays and non-string values are refused explicitly. None of
/// this is a CodeQL barrier: `rust/unsafe-deserialization` still reports the
/// serde call here (the destination parsers are reported on `main` too; a PR
/// analysis only shows alerts on changed lines).
fn parse_edge_metadata(bytes: &[u8]) -> Result<serde_json::Value, ProblemDetail> {
    if bytes.len() > MAX_EDGE_METADATA_BYTES {
        return Err(bad_metadata(BoundedJsonError::TooLarge {
            max_bytes: MAX_EDGE_METADATA_BYTES,
        }));
    }
    if ensure_max_depth(bytes, MAX_EDGE_METADATA_DEPTH).is_err() {
        return Err(bad_metadata(
            "nested objects or arrays are not allowed; send a flat object of string values",
        ));
    }
    let map = serde_json::from_slice::<std::collections::BTreeMap<String, String>>(bytes).map_err(|e| {
        bad_metadata(format!(
            "must be a flat JSON object of string keys to string values ({e})"
        ))
    })?;
    if map.len() > MAX_EDGE_METADATA_ENTRIES {
        return Err(bad_metadata(format!("more than {MAX_EDGE_METADATA_ENTRIES} entries")));
    }
    for (key, value) in &map {
        if key.is_empty() || key.len() > MAX_EDGE_METADATA_KEY_BYTES {
            return Err(bad_metadata(format!(
                "keys must be 1 to {MAX_EDGE_METADATA_KEY_BYTES} bytes"
            )));
        }
        if value.len() > MAX_EDGE_METADATA_VALUE_BYTES {
            return Err(bad_metadata(format!(
                "value for key '{key}' is longer than {MAX_EDGE_METADATA_VALUE_BYTES} bytes"
            )));
        }
    }
    Ok(serde_json::Value::Object(
        map.into_iter()
            .map(|(k, v)| (k, serde_json::Value::String(v)))
            .collect(),
    ))
}

use crate::auth::scope::{RequireRead, RequireWrite, Scope};
use crate::auth::AuthenticatedCaller;
use crate::error::ProblemDetail;
use crate::state::AppState;

/// Owning team of an agent via the registry, if any.
fn agent_team_id(state: &AppState, agent: AgentId) -> Option<String> {
    state
        .agent_registry
        .get(agent.as_bytes())
        .and_then(|r| r.team_id.clone())
}

/// Enforce tenant ownership of an agent for a caller that already cleared the
/// scope gate (AAASM-3790).
///
/// Mirrors `agents::authorize_agent_access`: an admin may act on any agent; a
/// tenant-scoped caller may act only on agents in its own team; a caller with
/// neither admin scope nor a team scope is denied up front. Agents with no team
/// are admin-only.
fn authorize_agent_team_access(
    caller: &AuthenticatedCaller,
    state: &AppState,
    agent: AgentId,
) -> Result<(), ProblemDetail> {
    let is_admin = caller.scopes.contains(&Scope::Admin);
    if !is_admin && caller.tenant.team_id.is_none() {
        return Err(ProblemDetail::from_status(StatusCode::FORBIDDEN)
            .with_detail("This operation requires admin scope or a team scope".to_string()));
    }
    let authorized = match agent_team_id(state, agent) {
        Some(team) => caller.can_access_team(&team),
        None => is_admin,
    };
    if !authorized {
        return Err(ProblemDetail::from_status(StatusCode::FORBIDDEN)
            .with_detail("This operation requires admin scope or membership in the agent's team".to_string()));
    }
    Ok(())
}

/// Reject an edge whose **target** is another team's agent (AAASM-4133).
///
/// `report_edge` already authorizes ownership of the *source* (reporting) agent
/// (AAASM-3790). Without this check a caller could still insert an edge whose
/// target is an agent owned by a different team, polluting that team's
/// inbound-topology view. An admin may target any agent; a team-scoped caller
/// may target only agents in a team it can access. A **team-less** target is
/// not "another team's agent", so it stays allowed — SDK emitters legitimately
/// record edges to as-yet-unregistered or shared/team-less peers.
fn authorize_edge_target(caller: &AuthenticatedCaller, state: &AppState, target: AgentId) -> Result<(), ProblemDetail> {
    if caller.scopes.contains(&Scope::Admin) {
        return Ok(());
    }
    if let Some(team) = agent_team_id(state, target) {
        if !caller.can_access_team(&team) {
            return Err(ProblemDetail::from_status(StatusCode::FORBIDDEN)
                .with_detail("Edge target agent belongs to another team".to_string()));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Parse a hex-encoded agent ID string into an [`AgentId`].
///
/// Decodes via [`hex::decode`] rather than slicing the input by byte index: the
/// previous `&id[i..i + 2]` implementation panicked on an odd-length id (index
/// past the end) or a multibyte path segment (a non-char-boundary slice),
/// turning a malformed `{id}` path parameter into a request-thread panic
/// (AAASM-4018 / AAASM-4150). `hex::decode` rejects odd-length and non-hex input
/// with a clean `Err`, so every malformed id now surfaces as a `400` instead.
fn parse_agent_id(id: &str) -> Result<AgentId, ProblemDetail> {
    let bytes = hex::decode(id).map_err(|_| {
        ProblemDetail::from_status(StatusCode::BAD_REQUEST).with_detail(format!("Invalid agent ID format: {id}"))
    })?;
    let arr: [u8; 16] = bytes.try_into().map_err(|_| {
        ProblemDetail::from_status(StatusCode::BAD_REQUEST)
            .with_detail(format!("Agent ID must be 32 hex characters: {id}"))
    })?;
    Ok(AgentId::from_bytes(arr))
}

fn format_id(id: &AgentId) -> String {
    id.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_edge_type(s: &str) -> Result<EdgeType, ProblemDetail> {
    EdgeType::try_from(s).map_err(|_| {
        ProblemDetail::from_status(StatusCode::BAD_REQUEST).with_detail(format!(
            "Unknown edge_type: {s}. Valid values: delegates_to, calls, reads, writes, approves, messages"
        ))
    })
}

// ---------------------------------------------------------------------------
// Shared response types
// ---------------------------------------------------------------------------

/// A single directed edge between two agents.
#[derive(Debug, Serialize, ToSchema)]
pub struct EdgeResponse {
    /// Auto-assigned edge identifier.
    pub id: i64,
    /// Hex-encoded source agent ID.
    pub source_agent_id: String,
    /// Hex-encoded target agent ID.
    pub target_agent_id: String,
    /// Edge semantic type (snake_case).
    pub edge_type: String,
    /// ISO 8601 timestamp when the edge was recorded.
    pub created_at: String,
    /// Whether the edge crosses team boundaries.
    pub is_cross_team: bool,
    /// Optional freeform metadata attached at emission time.
    #[schema(value_type = Option<serde_json::Value>)]
    pub metadata: Option<serde_json::Value>,
}

fn edge_to_response(edge: &Edge, is_cross_team: bool) -> EdgeResponse {
    EdgeResponse {
        id: edge.id,
        source_agent_id: format_id(&edge.source),
        target_agent_id: format_id(&edge.target),
        edge_type: edge.edge_type.as_str().to_owned(),
        created_at: edge.created_at.to_rfc3339(),
        is_cross_team,
        metadata: edge.metadata.clone(),
    }
}

// ---------------------------------------------------------------------------
// is_cross_team helper
// ---------------------------------------------------------------------------

/// Batch-compute `is_cross_team` for a set of edges by comparing team_id
/// from the agent registry.  Missing agents → treated as team-less (false).
///
/// AAASM-5201 — keys on [`super::topology::team_of`], not the raw `team_id`:
/// a blank id is no team, and this must never disagree with the graph
/// projection's own `is_cross_team` answer for the same edge.
fn compute_cross_team(edges: &[Edge], state: &AppState) -> Vec<bool> {
    // Collect all unique agent IDs
    let mut ids: HashSet<AgentId> = HashSet::new();
    for e in edges {
        ids.insert(e.source);
        ids.insert(e.target);
    }

    // Batch lookup: agent_id → Option<team_id>
    let team_map: HashMap<AgentId, Option<String>> = ids
        .into_iter()
        .map(|id| {
            let team = state
                .agent_registry
                .get(id.as_bytes())
                .and_then(|r| super::topology::team_of(&r).map(str::to_owned));
            (id, team)
        })
        .collect();

    edges
        .iter()
        .map(|e| {
            let src_team = team_map.get(&e.source).and_then(|t| t.as_deref());
            let tgt_team = team_map.get(&e.target).and_then(|t| t.as_deref());
            match (src_team, tgt_team) {
                (Some(a), Some(b)) => a != b,
                _ => false,
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// POST /topology/edges — record a new edge (SDK intake)
// ---------------------------------------------------------------------------

/// Request body for recording a new directed edge.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ReportEdgeRequest {
    /// Hex-encoded source agent ID.
    pub source_agent_id: String,
    /// Hex-encoded target agent ID.
    pub target_agent_id: String,
    /// Edge semantic type (e.g. `"messages"`, `"delegates_to"`).
    pub edge_type: String,
    /// Optional metadata as a JSON-encoded flat object of string keys to string values (at most 32 entries, keys up to 64 bytes, values up to 1024 bytes, 16 KiB in total). Nested objects, arrays, numbers, booleans and null are rejected with 400.
    pub metadata_json: Option<String>,
}

/// Response after recording a new edge.
#[derive(Debug, Serialize, ToSchema)]
pub struct ReportEdgeResponse {
    /// Auto-assigned edge identifier.
    pub id: i64,
}

/// Record a new directed topology edge.
///
/// Used by SDK emitters (Python, Node.js, Go) to push observed
/// agent-to-agent interactions into the gateway edge store.
#[utoipa::path(
    post,
    path = "/api/v1/topology/edges",
    request_body = ReportEdgeRequest,
    responses(
        (status = 201, description = "Edge recorded", body = ReportEdgeResponse),
        (status = 400, description = "Invalid request", body = ProblemDetail),
        (status = 500, description = "Store error", body = ProblemDetail),
    ),
    tag = "topology"
)]
pub async fn report_edge(
    RequireWrite(caller): RequireWrite,
    Extension(state): Extension<AppState>,
    Json(body): Json<ReportEdgeRequest>,
) -> Result<(StatusCode, Json<ReportEdgeResponse>), ProblemDetail> {
    let source = parse_agent_id(&body.source_agent_id)?;
    let target = parse_agent_id(&body.target_agent_id)?;
    let edge_type = parse_edge_type(&body.edge_type)?;

    // AAASM-3790: write-scope + ownership of the source (reporting) agent so a
    // caller cannot poison another team's topology with fabricated edges.
    authorize_agent_team_access(&caller, &state, source)?;
    // AAASM-4133: also authorize the target so a caller cannot pollute another
    // team's inbound topology with an edge pointing at that team's agent.
    authorize_edge_target(&caller, &state, target)?;

    let metadata = if let Some(json_str) = body.metadata_json {
        if json_str.is_empty() {
            None
        } else {
            Some(parse_edge_metadata(json_str.as_bytes())?)
        }
    } else {
        None
    };

    let id = state
        .edge_repo
        .insert(NewEdge {
            source,
            target,
            edge_type,
            metadata,
        })
        .await
        .map_err(|e| {
            // AAASM-4950 (L3): log the underlying store error server-side, but
            // return a generic 500 body — the internal error string may reveal
            // storage paths or implementation detail and must not cross the API
            // boundary to the caller.
            tracing::error!(error = %e, "failed to insert topology edge");
            ProblemDetail::from_status(StatusCode::INTERNAL_SERVER_ERROR)
                .with_detail("Failed to record topology edge".to_string())
        })?;

    Ok((StatusCode::CREATED, Json(ReportEdgeResponse { id })))
}

// ---------------------------------------------------------------------------
// GET /agents/{id}/edges
// ---------------------------------------------------------------------------

/// Query parameters for the edge listing endpoint.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct EdgeListParams {
    /// Filter by edge type (snake_case). Omit for all types.
    #[param(example = "messages")]
    pub r#type: Option<String>,
    /// Direction of edges relative to the agent. Defaults to `outgoing`.
    #[param(example = "outgoing")]
    pub direction: Option<String>,
    /// Maximum number of results. Defaults to 100, capped at 1000.
    #[param(example = 100)]
    pub limit: Option<u32>,
    /// Return only edges recorded before this ISO 8601 timestamp.
    #[param(example = "2026-01-01T00:00:00Z")]
    pub before: Option<String>,
}

/// Paginated list of directed edges for an agent.
#[derive(Debug, Serialize, ToSchema)]
pub struct EdgeListResponse {
    /// The queried agent ID.
    pub agent_id: String,
    /// The list of matching edges, newest first.
    pub edges: Vec<EdgeResponse>,
    /// Total number of edges returned.
    pub count: usize,
}

/// List directed edges for an agent.
///
/// Returns edges ordered newest-first.  `direction` defaults to `outgoing`.
/// `limit` defaults to 100 and is capped at 1000.  `before` filters to edges
/// recorded before the given ISO 8601 timestamp.
#[utoipa::path(
    get,
    path = "/api/v1/agents/{id}/edges",
    params(
        ("id" = String, Path, description = "Hex-encoded agent ID"),
        EdgeListParams,
    ),
    responses(
        (status = 200, description = "Edge list", body = EdgeListResponse),
        (status = 400, description = "Invalid request", body = ProblemDetail),
        (status = 500, description = "Store error", body = ProblemDetail),
    ),
    tag = "agents"
)]
pub async fn list_agent_edges(
    RequireRead(caller): RequireRead,
    Extension(state): Extension<AppState>,
    Path(id): Path<String>,
    Query(params): Query<EdgeListParams>,
) -> Result<(StatusCode, Json<EdgeListResponse>), ProblemDetail> {
    let agent_id = parse_agent_id(&id)?;

    // AAASM-3790: read-scope + tenant ownership of the agent before exposing its
    // topology edges.
    authorize_agent_team_access(&caller, &state, agent_id)?;

    let edge_type: Option<EdgeType> = params.r#type.as_deref().map(parse_edge_type).transpose()?;

    let direction = params.direction.as_deref().unwrap_or("outgoing");
    let limit = params.limit.unwrap_or(100).min(1000);

    let before: Option<DateTime<Utc>> = params
        .before
        .as_deref()
        .map(|s| {
            s.parse::<DateTime<Utc>>().map_err(|_| {
                ProblemDetail::from_status(StatusCode::BAD_REQUEST)
                    .with_detail(format!("Invalid 'before' timestamp: {s}"))
            })
        })
        .transpose()?;

    let raw_edges = match direction {
        "incoming" => state.edge_repo.list_incoming(agent_id, edge_type, limit).await,
        _ => state.edge_repo.list_outgoing(agent_id, edge_type, limit).await,
    }
    .map_err(|e| {
        // AAASM-4950 (L3): log server-side, return a generic 500 body so the
        // internal store error never crosses the API boundary.
        tracing::error!(error = %e, "failed to list agent edges");
        ProblemDetail::from_status(StatusCode::INTERNAL_SERVER_ERROR)
            .with_detail("Failed to list topology edges".to_string())
    })?;

    // Apply optional `before` cursor (best-effort for in-memory store)
    let filtered: Vec<Edge> = if let Some(cutoff) = before {
        raw_edges.into_iter().filter(|e| e.created_at < cutoff).collect()
    } else {
        raw_edges
    };

    let cross_team_flags = compute_cross_team(&filtered, &state);
    let edges: Vec<EdgeResponse> = filtered
        .iter()
        .zip(cross_team_flags.iter())
        .map(|(e, &ct)| edge_to_response(e, ct))
        .collect();

    let count = edges.len();
    Ok((
        StatusCode::OK,
        Json(EdgeListResponse {
            agent_id: id,
            edges,
            count,
        }),
    ))
}

// ---------------------------------------------------------------------------
// GET /agents/{id}/graph
// ---------------------------------------------------------------------------

/// Query parameters for the subgraph endpoint.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct GraphParams {
    /// BFS depth from the root agent. Defaults to 2, capped at 5.
    #[param(example = 2)]
    pub depth: Option<u32>,
}

/// A node in the topology subgraph.
#[derive(Debug, Serialize, ToSchema)]
pub struct GraphNode {
    /// Hex-encoded agent ID.
    pub id: String,
}

/// Subgraph reachable from an agent within a depth bound.
#[derive(Debug, Serialize, ToSchema)]
pub struct GraphResponse {
    /// Root agent ID used for the BFS.
    pub root_agent_id: String,
    /// All unique agent nodes reachable within `depth` hops.
    pub nodes: Vec<GraphNode>,
    /// All edges between nodes in this subgraph.
    pub edges: Vec<EdgeResponse>,
}

/// `edge_repo.list_outgoing` with the route's uniform 500 mapping.
///
/// Factored out so the BFS traversal and the edge-collection pass share one
/// error-mapping site instead of duplicating it.
async fn list_outgoing_or_500(state: &AppState, node: AgentId) -> Result<Vec<Edge>, ProblemDetail> {
    state.edge_repo.list_outgoing(node, None, 1000).await.map_err(|e| {
        // AAASM-4950 (L3): log server-side, return a generic 500 body so the
        // internal store error never crosses the API boundary.
        tracing::error!(error = %e, "failed to list outgoing edges");
        ProblemDetail::from_status(StatusCode::INTERNAL_SERVER_ERROR)
            .with_detail("Failed to list topology edges".to_string())
    })
}

/// BFS outward from `root` up to `depth` hops, returning the set of reachable
/// nodes. A neighbour is admitted only when `node_authorized` returns true, so
/// the walk never crosses a tenant boundary (AAASM-3825). `root` is always
/// included.
async fn collect_reachable_nodes(
    state: &AppState,
    root: AgentId,
    depth: u32,
    node_authorized: impl Fn(AgentId) -> bool,
) -> Result<HashSet<AgentId>, ProblemDetail> {
    let mut visited: HashSet<AgentId> = HashSet::new();
    let mut queue: VecDeque<(AgentId, u32)> = VecDeque::new();
    queue.push_back((root, 0));
    visited.insert(root);

    while let Some((node, d)) = queue.pop_front() {
        if d >= depth {
            continue;
        }
        for edge in list_outgoing_or_500(state, node).await? {
            // Never traverse into another tenant's agent; short-circuit keeps
            // an unauthorized target out of `visited`.
            if node_authorized(edge.target) && visited.insert(edge.target) {
                queue.push_back((edge.target, d + 1));
            }
        }
    }
    Ok(visited)
}

/// Collect every edge whose source and target both lie within `nodes`, i.e.
/// the edges internal to the already-authorized subgraph.
async fn collect_internal_edges(state: &AppState, nodes: &HashSet<AgentId>) -> Result<Vec<Edge>, ProblemDetail> {
    let mut all_edges: Vec<Edge> = Vec::new();
    for &node in nodes {
        for edge in list_outgoing_or_500(state, node).await? {
            if nodes.contains(&edge.target) {
                all_edges.push(edge);
            }
        }
    }
    Ok(all_edges)
}

/// Return the topology subgraph reachable from an agent.
///
/// Performs BFS outward from `id` up to `depth` hops (default 2, max 5).
/// Returns all unique nodes reachable and the edges between them, with
/// `is_cross_team` computed via a batched registry lookup.
#[utoipa::path(
    get,
    path = "/api/v1/agents/{id}/graph",
    params(
        ("id" = String, Path, description = "Hex-encoded root agent ID"),
        GraphParams,
    ),
    responses(
        (status = 200, description = "Subgraph", body = GraphResponse),
        (status = 400, description = "Invalid request", body = ProblemDetail),
        (status = 500, description = "Store error", body = ProblemDetail),
    ),
    tag = "agents"
)]
pub async fn get_agent_graph(
    RequireRead(caller): RequireRead,
    Extension(state): Extension<AppState>,
    Path(id): Path<String>,
    Query(params): Query<GraphParams>,
) -> Result<(StatusCode, Json<GraphResponse>), ProblemDetail> {
    let root_id = parse_agent_id(&id)?;

    // AAASM-3790: read-scope + tenant ownership of the root agent before walking
    // its reachable subgraph.
    authorize_agent_team_access(&caller, &state, root_id)?;

    let depth = params.depth.unwrap_or(2).min(5);

    // AAASM-3825: the BFS must not cross a tenant boundary. The root is already
    // authorized; every other node is admitted to the subgraph only if the
    // caller is authorized for its owning team (admins see all; a team-scoped
    // caller sees only its own team; team-less nodes are admin-only). This keeps
    // both the returned node set and the inter-node edges within the caller's
    // tenant, mirroring `authorize_agent_team_access`.
    let is_admin = caller.scopes.contains(&Scope::Admin);
    let node_authorized = |node: AgentId| -> bool {
        match agent_team_id(&state, node) {
            Some(team) => caller.can_access_team(&team),
            None => is_admin,
        }
    };

    // BFS the tenant-bounded subgraph, then collect the edges internal to it.
    let visited = collect_reachable_nodes(&state, root_id, depth, node_authorized).await?;
    let all_edges = collect_internal_edges(&state, &visited).await?;

    let cross_team_flags = compute_cross_team(&all_edges, &state);
    let edge_responses: Vec<EdgeResponse> = all_edges
        .iter()
        .zip(cross_team_flags.iter())
        .map(|(e, &ct)| edge_to_response(e, ct))
        .collect();

    let nodes: Vec<GraphNode> = visited
        .into_iter()
        .map(|node_id| GraphNode {
            id: format_id(&node_id),
        })
        .collect();

    Ok((
        StatusCode::OK,
        Json(GraphResponse {
            root_agent_id: id,
            nodes,
            edges: edge_responses,
        }),
    ))
}

// ---------------------------------------------------------------------------
// GET /topology/edges — list all edges (optionally filtered by team)
// ---------------------------------------------------------------------------

/// Query parameters for the topology-wide edge listing endpoint.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct TopologyEdgeListParams {
    /// Return only edges where at least one endpoint belongs to this team.
    #[param(example = "team-alpha")]
    pub team_id: Option<String>,
    /// Maximum number of edges to return. Defaults to 500, capped at 1000.
    #[param(example = 500)]
    pub limit: Option<u32>,
}

/// All edges in the topology graph, optionally filtered by team membership.
#[derive(Debug, Serialize, ToSchema)]
pub struct TopologyEdgeListResponse {
    /// Matching edges, sorted newest-first within each edge type.
    pub edges: Vec<EdgeResponse>,
    /// Total number of edges returned.
    pub count: usize,
}

/// List all topology edges, optionally filtered by team.
///
/// Iterates every known edge type and collects up to `limit` edges total
/// (default 500, max 1 000). When `team_id` is provided, only edges where
/// the source **or** target agent belongs to that team are returned.
#[utoipa::path(
    get,
    path = "/api/v1/topology/edges",
    params(TopologyEdgeListParams),
    responses(
        (status = 200, description = "Edge list", body = TopologyEdgeListResponse),
        (status = 500, description = "Store error", body = ProblemDetail),
    ),
    tag = "topology"
)]
pub async fn list_topology_edges(
    RequireRead(caller): RequireRead,
    Extension(state): Extension<AppState>,
    Query(params): Query<TopologyEdgeListParams>,
) -> Result<(StatusCode, Json<TopologyEdgeListResponse>), ProblemDetail> {
    let cap = params.limit.unwrap_or(500).min(1000) as usize;
    // Epoch-0 acts as "no lower time bound" — list_by_type returns all records.
    let epoch = DateTime::<Utc>::from_timestamp(0, 0).unwrap_or_default();

    let mut all_edges: Vec<Edge> = Vec::new();
    for &et in EdgeType::ALL {
        let batch = state.edge_repo.list_by_type(et, epoch, 1000).await.map_err(|e| {
            // AAASM-4950 (L3): log server-side, return a generic 500 body so the
            // internal store error never crosses the API boundary.
            tracing::error!(error = %e, "failed to list topology edges by type");
            ProblemDetail::from_status(StatusCode::INTERNAL_SERVER_ERROR)
                .with_detail("Failed to list topology edges".to_string())
        })?;
        all_edges.extend(batch);
    }

    // AAASM-3790: confine the listing to the caller's tenant. An admin may use
    // the optional `?team_id` filter (or see every team when omitted); a
    // tenant-scoped caller is forced to its own team regardless of `?team_id`,
    // so it cannot dump the whole cross-team topology; a caller with no team
    // scope (and no admin) sees nothing.
    let is_admin = caller.scopes.contains(&Scope::Admin);
    let effective_team: Option<String> = if is_admin {
        params.team_id.clone()
    } else {
        caller.tenant.team_id.clone()
    };

    // Keep edges where source or target belongs to the effective team.
    let team_filter = |state: &AppState, e: &Edge, tid: &str| {
        let src_team = state.agent_registry.get(e.source.as_bytes()).and_then(|r| r.team_id);
        let tgt_team = state.agent_registry.get(e.target.as_bytes()).and_then(|r| r.team_id);
        src_team.as_deref() == Some(tid) || tgt_team.as_deref() == Some(tid)
    };
    let filtered: Vec<Edge> = match (is_admin, effective_team.as_deref()) {
        // Admin with no filter — every edge.
        (true, None) => all_edges,
        // Either an admin's explicit filter or a tenant caller's forced team.
        (_, Some(tid)) => all_edges.into_iter().filter(|e| team_filter(&state, e, tid)).collect(),
        // Non-admin caller with no team scope — sees nothing.
        (false, None) => Vec::new(),
    };

    // Stable newest-first order across types.
    let mut sorted = filtered;
    sorted.sort_by_key(|e| std::cmp::Reverse(e.created_at));
    sorted.truncate(cap);

    let cross_team_flags = compute_cross_team(&sorted, &state);
    let edges: Vec<EdgeResponse> = sorted
        .iter()
        .zip(cross_team_flags.iter())
        .map(|(e, &ct)| edge_to_response(e, ct))
        .collect();

    let count = edges.len();
    Ok((StatusCode::OK, Json(TopologyEdgeListResponse { edges, count })))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_agent_id_rejects_odd_length() {
        // AAASM-4150: an odd-length id previously sliced past the end of the
        // string and panicked; hex::decode must reject it as a clean error.
        assert!(parse_agent_id("abc").is_err());
    }

    #[test]
    fn parse_agent_id_rejects_multibyte() {
        // AAASM-4150: a multibyte segment previously sliced a non-char-boundary
        // and panicked; hex::decode must reject it as a clean error.
        assert!(parse_agent_id("€0").is_err());
    }

    /// AAASM-5201 — a blank `team_id` must not make two agents look like they
    /// belong to different teams. Before the fix, `team_map` here keyed on the
    /// raw `team_id`, so `Some("")` vs. `Some("team-alpha")` compared unequal
    /// and the edge was reported cross-team, disagreeing with the graph
    /// projection's `is_cross_team` for the same pair.
    #[tokio::test]
    async fn a_blank_team_id_is_never_a_cross_team_boundary() {
        use crate::routes::topology::graph_tests::{record, state_with};

        let state = state_with(vec![record(0x01, "a", Some("")), record(0x02, "b", Some("team-alpha"))]);
        state
            .edge_repo
            .insert(NewEdge {
                source: AgentId::from_bytes([0x01; 16]),
                target: AgentId::from_bytes([0x02; 16]),
                edge_type: EdgeType::Calls,
                metadata: None,
            })
            .await
            .expect("edge inserted");

        let edges = state
            .edge_repo
            .list_outgoing(AgentId::from_bytes([0x01; 16]), None, 10)
            .await
            .expect("list edges");

        assert_eq!(compute_cross_team(&edges, &state), vec![false]);
    }
}
