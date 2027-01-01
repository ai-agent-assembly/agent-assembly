//! `ApprovalService` tonic trait implementation wiring gRPC RPCs to `ApprovalQueue`.

use std::pin::Pin;
use std::sync::Arc;

use tokio_stream::Stream;
use tonic::{Request, Response, Status};

use aa_proto::assembly::approval::v1::approval_service_server::ApprovalService;
use aa_proto::assembly::approval::v1::{
    ApprovalEvent, DecideRequest, DecideResponse, ListPendingRequest, ListPendingResponse, WatchApprovalsRequest,
};
use aa_runtime::approval::{ApprovalQueue, ApprovalRequestId};

use crate::approval::db_escalation_scheduler::DbEscalationScheduler;
use crate::approval::escalation::EscalationScheduler;
use crate::iam::{SystemCaller, VerifiedCaller};
use crate::service::convert;

/// Tenant-authorization rule for an approval action (AAASM-3788, AAASM-4021,
/// AAASM-4140).
///
/// A credentialed caller may act on an approval only when the caller and the
/// approval are not in *different* tenants. When both carry a `team_id`, they
/// must match. An untenanted approval (no `team_id`) stays shared/global — the
/// single-tenant / OSS fallback, so zero-config deployments are unaffected.
///
/// AAASM-4140 — the fallback is fail-safe: a *team-less* caller acting on a
/// *tenanted* approval is **always denied**, in every deployment posture. The
/// permissive path survives only where the approval itself is untenanted; it no
/// longer leaks a tenanted approval to an unconfined team-less caller (the
/// AAASM-4133 item-5 residual). The interceptor has already guaranteed the
/// caller is authenticated.
fn caller_may_act_on(caller: &VerifiedCaller, approval_team: Option<&str>) -> bool {
    match (caller.team_id.as_deref(), approval_team) {
        (Some(caller_team), Some(approval_team)) => caller_team == approval_team,
        // Team-less caller vs a tenanted approval: fail safe — deny (AAASM-4140).
        (None, Some(_)) => false,
        // Untenanted approval (shared/global) — unchanged permissive fallback.
        _ => true,
    }
}

/// Who is calling an approval RPC, resolved from the request extensions.
enum Principal {
    /// An agent-credential caller resolved by the auth interceptor; confined to its tenant.
    Agent(VerifiedCaller),
    /// A trusted in-process caller that explicitly carries [`SystemCaller`].
    System,
}

/// Resolve the caller, failing closed (AAASM-6555).
///
/// A request with neither a [`VerifiedCaller`] nor a [`SystemCaller`] is refused
/// with `unauthenticated` — the same code the auth interceptor uses for a missing
/// credential — instead of being treated as unconfined. This holds even when the
/// service is mounted without the interceptor (test / unsafe wiring), so a
/// misconfigured deployment cannot stream or enumerate every tenant's approvals.
fn principal<T>(request: &Request<T>) -> Result<Principal, Status> {
    if let Some(c) = request.extensions().get::<VerifiedCaller>() {
        return Ok(Principal::Agent(c.clone()));
    }
    if request.extensions().get::<SystemCaller>().is_some() {
        return Ok(Principal::System);
    }
    Err(Status::unauthenticated("no verified caller identity"))
}

/// gRPC service implementation wiring approval RPCs to [`ApprovalQueue`].
pub struct ApprovalServiceImpl {
    queue: Arc<ApprovalQueue>,
    escalation_scheduler: Option<Arc<EscalationScheduler>>,
    db_escalation_scheduler: Option<Arc<DbEscalationScheduler>>,
}

impl ApprovalServiceImpl {
    /// Create a new service backed by the given approval queue.
    pub fn new(queue: Arc<ApprovalQueue>) -> Self {
        Self {
            queue,
            escalation_scheduler: None,
            db_escalation_scheduler: None,
        }
    }

    /// Create a new service backed by the given approval queue and escalation scheduler.
    ///
    /// When a scheduler is provided, `decide()` cancels the pending escalation timer.
    pub fn new_with_escalation(
        queue: Arc<ApprovalQueue>,
        escalation_scheduler: Option<Arc<EscalationScheduler>>,
    ) -> Self {
        Self {
            queue,
            escalation_scheduler,
            db_escalation_scheduler: None,
        }
    }

    /// Attach a [`DbEscalationScheduler`] to this service.
    ///
    /// When present, `decide()` also cancels the DB-backed escalation row.
    pub fn with_db_scheduler(mut self, scheduler: Option<Arc<DbEscalationScheduler>>) -> Self {
        self.db_escalation_scheduler = scheduler;
        self
    }

    /// Cancel any pending in-memory escalation timer for a decided request.
    /// Best-effort: logs on failure, never errors the RPC.
    fn cancel_escalation_timer(&self, id: ApprovalRequestId) {
        if let Some(scheduler) = &self.escalation_scheduler {
            match scheduler.cancel(id) {
                Ok(true) => tracing::debug!(approval_id = %id, "escalation timer cancelled"),
                Ok(false) => {} // already fired or never registered
                Err(e) => tracing::warn!(error = %e, approval_id = %id, "failed to cancel escalation timer"),
            }
        }
    }

    /// Cancel any DB-backed escalation row for a decided request.
    /// Best-effort: logs on failure, never errors the RPC.
    async fn cancel_db_escalation_row(&self, id: ApprovalRequestId) {
        if let Some(db_scheduler) = &self.db_escalation_scheduler {
            match db_scheduler.cancel(id).await {
                Ok(true) => tracing::debug!(approval_id = %id, "DB escalation row cancelled"),
                Ok(false) => {}
                Err(e) => tracing::warn!(error = %e, approval_id = %id, "failed to cancel DB escalation row"),
            }
        }
    }
}

#[tonic::async_trait]
impl ApprovalService for ApprovalServiceImpl {
    type WatchApprovalsStream = Pin<Box<dyn Stream<Item = Result<ApprovalEvent, Status>> + Send + 'static>>;

    async fn list_pending(
        &self,
        request: Request<ListPendingRequest>,
    ) -> Result<Response<ListPendingResponse>, Status> {
        // AAASM-3788 — scope the listing to the caller's tenant so one team
        // cannot enumerate another team's pending approvals. AAASM-6555 — no
        // caller identity at all fails closed rather than listing everything.
        let principal = principal(&request)?;
        let pending = self.queue.list();
        let requests = pending
            .iter()
            .filter(|p| match &principal {
                Principal::Agent(c) => caller_may_act_on(c, p.team_id.as_deref()),
                Principal::System => true,
            })
            .map(convert::pending_to_proto)
            .collect();
        Ok(Response::new(ListPendingResponse { requests }))
    }

    async fn decide(&self, request: Request<DecideRequest>) -> Result<Response<DecideResponse>, Status> {
        // AAASM-3788 — read the verified caller (injected by the auth
        // interceptor) before consuming the request. AAASM-6555 — no caller
        // identity fails closed (`unauthenticated`).
        let principal = principal(&request)?;
        let req = request.into_inner();

        if matches!(principal, Principal::Agent(_)) {
            // AAASM-6554 — fail closed. A `VerifiedCaller` is only ever minted from an
            // agent-registration credential, i.e. the governed workload itself. Letting
            // it decide would let an agent approve the request that gates its own action,
            // and the pending request's `agent_id` is SDK-supplied, so no same-requester
            // comparison could tell the cases apart. Operators decide through the
            // authenticated REST API; this gRPC path is reserved for trusted in-process
            // callers that carry no agent credential.
            return Err(Status::permission_denied(
                "agent credentials cannot decide approvals; use the operator API",
            ));
        }

        let (id, decision) =
            convert::decide_request_to_core(&req).map_err(|e| Status::invalid_argument(e.to_string()))?;

        // AAASM-5657: `_persisted` so this decision (whether it originated
        // from a request this queue submitted itself or one it only
        // ingested from another process) is visible to every process
        // sharing the durable store.
        match self.queue.decide_persisted(id, decision).await {
            Ok(()) => {
                // Cancel any pending escalation now that a decision has been made.
                self.cancel_escalation_timer(id);
                self.cancel_db_escalation_row(id).await;
                Ok(Response::new(DecideResponse {
                    success: true,
                    error_message: String::new(),
                }))
            }
            Err(e) => Ok(Response::new(DecideResponse {
                success: false,
                error_message: e.to_string(),
            })),
        }
    }

    async fn watch_approvals(
        &self,
        request: Request<WatchApprovalsRequest>,
    ) -> Result<Response<Self::WatchApprovalsStream>, Status> {
        // AAASM-6555 — scope the live stream exactly like `list_pending`, and
        // fail closed when there is no caller identity: previously a missing
        // `VerifiedCaller` skipped the filter and streamed every tenant's events.
        let principal = principal(&request)?;
        let mut rx = self.queue.subscribe_events();

        let stream = async_stream::stream! {
            loop {
                match rx.recv().await {
                    Ok(approval_request) => {
                        let event = convert::approval_event_to_proto(&approval_request);
                        if let Principal::Agent(c) = &principal {
                            // Filter on the event's own `team_id`; empty means untenanted.
                            let team = (!event.team_id.is_empty()).then_some(event.team_id.as_str());
                            if !caller_may_act_on(c, team) {
                                continue;
                            }
                        }
                        yield Ok(event);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        tracing::warn!(skipped = n, "WatchApprovals subscriber lagged");
                        continue;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        break;
                    }
                }
            }
        };

        Ok(Response::new(Box::pin(stream)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aa_runtime::approval::ApprovalLookup;
    use std::time::Duration;
    use tokio::sync::broadcast;
    use uuid::Uuid;

    use aa_core::PolicyResult;
    use aa_proto::assembly::approval::v1::{
        ApprovalDecisionType, DecideRequest, ListPendingRequest, WatchApprovalsRequest,
    };
    use aa_runtime::approval::{ApprovalQueue, ApprovalRequest};

    use crate::approval::escalation::EscalationScheduler;

    fn temp_path(suffix: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("approval_svc_test_{}_{}.json", suffix, Uuid::new_v4()));
        p
    }

    fn make_scheduler(suffix: &str) -> Arc<EscalationScheduler> {
        let path = temp_path(suffix);
        let (tx, _rx) = broadcast::channel::<crate::approval::escalation::EscalationEvent>(4);
        Arc::new(EscalationScheduler::new(path, tx, Duration::from_millis(50)).unwrap())
    }

    fn make_approval_request(id: Uuid) -> ApprovalRequest {
        ApprovalRequest {
            request_id: id,
            agent_id: "agent-1".to_string(),
            action: "tool_call".to_string(),
            condition_triggered: "requires_approval".to_string(),
            submitted_at: 1_700_000_000,
            timeout_secs: 300,
            fallback: PolicyResult::Deny {
                reason: "timed out".to_string(),
            },
            team_id: None,
            timeout_override_secs: None,
            escalation_role_override: None,
        }
    }

    #[tokio::test]
    async fn decide_without_escalation_scheduler_returns_success() {
        let queue = Arc::new(ApprovalQueue::new());
        let service = ApprovalServiceImpl::new(Arc::clone(&queue));
        let id = Uuid::new_v4();
        queue.submit(make_approval_request(id));

        let req = system(DecideRequest {
            request_id: id.to_string(),
            decision: ApprovalDecisionType::Approved.into(),
            decided_by: "alice".to_string(),
            reason: String::new(),
        });
        let resp = service.decide(req).await.unwrap().into_inner();
        assert!(resp.success);
    }

    #[tokio::test]
    async fn decide_with_escalation_scheduler_cancels_timer_on_success() {
        let queue = Arc::new(ApprovalQueue::new());
        let scheduler = make_scheduler("cancel_path");
        let service = ApprovalServiceImpl::new_with_escalation(Arc::clone(&queue), Some(Arc::clone(&scheduler)));

        let id = Uuid::new_v4();
        queue.submit(make_approval_request(id));
        // Register escalation so cancel has something to remove.
        scheduler.register(id, "team-z".to_string(), vec![], 3600).unwrap();

        let req = system(DecideRequest {
            request_id: id.to_string(),
            decision: ApprovalDecisionType::Approved.into(),
            decided_by: "alice".to_string(),
            reason: String::new(),
        });
        let resp = service.decide(req).await.unwrap().into_inner();
        assert!(resp.success);
        // After decide(), the escalation entry must be gone.
        assert!(
            !scheduler.cancel(id).unwrap(),
            "entry should have been removed by decide()"
        );
    }

    fn make_approval_request_with_team(id: Uuid, team: Option<&str>) -> ApprovalRequest {
        let mut r = make_approval_request(id);
        r.team_id = team.map(|s| s.to_owned());
        r
    }

    /// A request from a trusted in-process caller (carries [`SystemCaller`]).
    fn system<T>(msg: T) -> tonic::Request<T> {
        let mut req = tonic::Request::new(msg);
        req.extensions_mut().insert(SystemCaller);
        req
    }

    fn verified_caller(team: Option<&str>) -> VerifiedCaller {
        VerifiedCaller {
            agent_key: [1u8; 16],
            team_id: team.map(|s| s.to_owned()),
            org_id: None,
        }
    }

    // AAASM-6554 — every agent-credential decide is refused, whatever the tenant:
    // the cross-tenant, same-tenant and team-less cases below all fail closed and
    // leave the approval pending.
    #[tokio::test]
    async fn decide_cross_tenant_is_permission_denied() {
        let queue = Arc::new(ApprovalQueue::new());
        let service = ApprovalServiceImpl::new(Arc::clone(&queue));
        let id = Uuid::new_v4();
        queue.submit(make_approval_request_with_team(id, Some("team-b")));

        let mut req = tonic::Request::new(DecideRequest {
            request_id: id.to_string(),
            decision: ApprovalDecisionType::Approved.into(),
            decided_by: "attacker".to_string(),
            reason: String::new(),
        });
        req.extensions_mut().insert(verified_caller(Some("team-a")));

        let err = service.decide(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    #[tokio::test]
    async fn decide_same_tenant_agent_credential_is_denied() {
        let queue = Arc::new(ApprovalQueue::new());
        let service = ApprovalServiceImpl::new(Arc::clone(&queue));
        let id = Uuid::new_v4();
        queue.submit(make_approval_request_with_team(id, Some("team-a")));

        let mut req = tonic::Request::new(DecideRequest {
            request_id: id.to_string(),
            decision: ApprovalDecisionType::Approved.into(),
            decided_by: "ignored".to_string(),
            reason: String::new(),
        });
        req.extensions_mut().insert(verified_caller(Some("team-a")));

        let err = service.decide(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
        assert!(matches!(queue.get_by_id(id), Some(ApprovalLookup::Pending(_))));
    }

    // The permitted flow: a trusted in-process caller carries no agent credential
    // (no `VerifiedCaller`), so it can still decide.
    #[tokio::test]
    async fn decide_without_agent_credential_is_allowed() {
        let queue = Arc::new(ApprovalQueue::new());
        let service = ApprovalServiceImpl::new(Arc::clone(&queue));
        let id = Uuid::new_v4();
        queue.submit(make_approval_request_with_team(id, Some("team-a")));

        let req = system(DecideRequest {
            request_id: id.to_string(),
            decision: ApprovalDecisionType::Approved.into(),
            decided_by: "operator".to_string(),
            reason: String::new(),
        });

        let resp = service.decide(req).await.unwrap().into_inner();
        assert!(resp.success);
        assert!(matches!(queue.get_by_id(id), Some(ApprovalLookup::Resolved(_))));
    }

    // AAASM-4140 zero-config applies to reading (`list_pending`); AAASM-6554 closes
    // deciding to agent credentials even on an *untenanted* approval.
    #[tokio::test]
    async fn decide_teamless_agent_credential_denied_on_untenanted_approval() {
        let queue = Arc::new(ApprovalQueue::new());
        let service = ApprovalServiceImpl::new(Arc::clone(&queue));
        let id = Uuid::new_v4();
        queue.submit(make_approval_request_with_team(id, None));

        let mut req = tonic::Request::new(DecideRequest {
            request_id: id.to_string(),
            decision: ApprovalDecisionType::Approved.into(),
            decided_by: "ops".to_string(),
            reason: String::new(),
        });
        req.extensions_mut().insert(verified_caller(None));

        let err = service.decide(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    // AAASM-4140 — fail-safe fallback: a registered but team-less caller may not
    // act on a tenanted approval, in the default (Untenanted) posture too.
    #[tokio::test]
    async fn decide_teamless_caller_denied_on_tenanted_approval() {
        let queue = Arc::new(ApprovalQueue::new());
        let service = ApprovalServiceImpl::new(Arc::clone(&queue));
        let id = Uuid::new_v4();
        queue.submit(make_approval_request_with_team(id, Some("team-b")));

        let mut req = tonic::Request::new(DecideRequest {
            request_id: id.to_string(),
            decision: ApprovalDecisionType::Approved.into(),
            decided_by: "teamless".to_string(),
            reason: String::new(),
        });
        req.extensions_mut().insert(verified_caller(None));

        let err = service.decide(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    #[test]
    fn caller_may_act_on_matrix() {
        // Same-tenant match / cross-tenant mismatch.
        assert!(caller_may_act_on(&verified_caller(Some("t")), Some("t")));
        assert!(!caller_may_act_on(&verified_caller(Some("t")), Some("u")));
        // Team-less caller vs a tenanted approval: fail safe — denied (AAASM-4140).
        assert!(!caller_may_act_on(&verified_caller(None), Some("t")));
        // Untenanted approval stays permissive for any caller.
        assert!(caller_may_act_on(&verified_caller(Some("t")), None));
        assert!(caller_may_act_on(&verified_caller(None), None));
    }

    // AAASM-6555 — no caller identity at all is refused, and the approval stays pending.
    #[tokio::test]
    async fn decide_without_any_caller_is_unauthenticated() {
        let queue = Arc::new(ApprovalQueue::new());
        let service = ApprovalServiceImpl::new(Arc::clone(&queue));
        let id = Uuid::new_v4();
        queue.submit(make_approval_request(id));

        let req = tonic::Request::new(DecideRequest {
            request_id: id.to_string(),
            decision: ApprovalDecisionType::Approved.into(),
            decided_by: "anyone".to_string(),
            reason: String::new(),
        });
        let err = service.decide(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
        assert!(matches!(queue.get_by_id(id), Some(ApprovalLookup::Pending(_))));
    }

    #[tokio::test]
    async fn list_pending_without_any_caller_is_unauthenticated() {
        let queue = Arc::new(ApprovalQueue::new());
        let service = ApprovalServiceImpl::new(Arc::clone(&queue));
        queue.submit(make_approval_request_with_team(Uuid::new_v4(), Some("team-b")));

        let err = service
            .list_pending(tonic::Request::new(ListPendingRequest {}))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn watch_without_any_caller_is_unauthenticated() {
        let queue = Arc::new(ApprovalQueue::new());
        let service = ApprovalServiceImpl::new(Arc::clone(&queue));

        let err = service
            .watch_approvals(tonic::Request::new(WatchApprovalsRequest {}))
            .await
            .err()
            .expect("a caller-less watch must be refused");
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn decide_queue_not_found_returns_failure_response() {
        let queue = Arc::new(ApprovalQueue::new());
        let service = ApprovalServiceImpl::new(Arc::clone(&queue));

        let req = system(DecideRequest {
            request_id: Uuid::new_v4().to_string(),
            decision: ApprovalDecisionType::Approved.into(),
            decided_by: "alice".to_string(),
            reason: String::new(),
        });
        let resp = service.decide(req).await.unwrap().into_inner();
        assert!(!resp.success);
        assert!(!resp.error_message.is_empty());
    }
}
