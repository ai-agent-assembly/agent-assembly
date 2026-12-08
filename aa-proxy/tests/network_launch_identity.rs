//! AAASM-6261 (J83) AC2: what the proxy tells the gateway about who is behind a
//! connection, measured against a real second OS process.
//!
//! Two properties are kept apart, and each test is named for the one it measures:
//!
//! * **proxy identity**: this proxy instance is bound to agent X by a
//!   gateway-validated launch grant. The proxy sends the registered triple and
//!   the grant in `launch_grant`, never the registration token and never the
//!   `AA_AGENT_ID` label, and refuses an `Allow` the gateway did not bind.
//! * **connection origin**: whether the process opening a connection belongs to the
//!   launch. AAASM-6496 checks one fact at accept: a same-user process of the launch's
//!   process tree holds the client end of the socket. That is tree membership, not the
//!   caller's identity, and the tests below measure both sides of it with real
//!   processes: a descendant of the launch root is served, a second same-user process
//!   outside the tree is refused and never reaches the gateway.
//!
//! The stub gateway records exactly what each `CheckAction` carried and answers
//! `BOUND` only for a registered `(agent, grant)` pair, so an attribution can only
//! appear in these results if the proxy sent one. Whether the real gateway binds
//! and audits correctly is `aa-integration-tests/tests/proxy_launch_grant.rs`.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use aa_proto::assembly::common::v1::AgentIdentityAssurance;
use aa_proto::assembly::policy::v1::action_context::Action;
use aa_proto::assembly::policy::v1::policy_service_server::{PolicyService, PolicyServiceServer};
use aa_proto::assembly::policy::v1::{
    BatchCheckRequest, BatchCheckResponse, CheckActionRequest, CheckActionResponse, OpControlMessage,
    OpControlSubscribeRequest,
};
use aa_proxy::audit_jsonl::{ConnectionOrigin, ProxyAuditDecision, ProxyAuditEntry, RefusalRule};
use aa_proxy::config::{CredentialAction, ProxyConfig};
use aa_proxy::credentials::LaunchGrant;
use aa_proxy::tls::CaStore;
use aa_runtime::pipeline::PipelineEvent;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc};
use tonic::codegen::tokio_stream::Stream;
use tonic::{Request, Response, Status};

const HOST: &str = "hooks.example.com";
const DID_A: &str = "did:key:launch-a";
const GRANT_A: &str = "grant-launch-a-synthetic";
const DID_B: &str = "did:key:launch-b";
const GRANT_B: &str = "grant-launch-b-synthetic";
/// Labels the launches carry. They must never reach the gateway.
const LABEL_A: &str = "label-of-launch-a";
const LABEL_B: &str = "label-of-launch-b";

/// What one network `CheckAction` carried: `(agent_id, launch_grant, credential_token)`.
type Claim = (String, String, String);

/// A gateway stand-in that knows which `(agent, grant)` pairs are minted.
struct StubGateway {
    minted: Vec<(String, String)>,
    denied_agent: String,
    seen: Arc<Mutex<Vec<Claim>>>,
}

#[tonic::async_trait]
impl PolicyService for StubGateway {
    async fn check_action(&self, req: Request<CheckActionRequest>) -> Result<Response<CheckActionResponse>, Status> {
        let request = req.get_ref();
        let is_network = matches!(
            request.context.as_ref().and_then(|c| c.action.as_ref()),
            Some(Action::NetworkCall(_))
        );
        let agent = request
            .agent_id
            .as_ref()
            .map(|a| a.agent_id.clone())
            .unwrap_or_default();
        if is_network {
            self.seen.lock().unwrap().push((
                agent.clone(),
                request.launch_grant.clone(),
                request.credential_token.clone(),
            ));
        }
        let bound = self.minted.contains(&(agent.clone(), request.launch_grant.clone()));
        let assurance = if bound {
            AgentIdentityAssurance::Bound
        } else if agent.is_empty() {
            AgentIdentityAssurance::Unattributed
        } else {
            AgentIdentityAssurance::Asserted
        };
        let deny = is_network && bound && agent == self.denied_agent;
        Ok(Response::new(CheckActionResponse {
            decision: if deny {
                aa_proto::assembly::common::v1::Decision::Deny as i32
            } else {
                aa_proto::assembly::common::v1::Decision::Allow as i32
            },
            reason: if deny {
                format!("network egress denied for {agent}")
            } else {
                String::new()
            },
            agent_identity_assurance: assurance as i32,
            ..Default::default()
        }))
    }

    async fn batch_check(&self, _req: Request<BatchCheckRequest>) -> Result<Response<BatchCheckResponse>, Status> {
        Err(Status::unimplemented("stub"))
    }

    type OpControlStreamStream = Pin<Box<dyn Stream<Item = Result<OpControlMessage, Status>> + Send + 'static>>;

    async fn op_control_stream(
        &self,
        _req: Request<OpControlSubscribeRequest>,
    ) -> Result<Response<Self::OpControlStreamStream>, Status> {
        Err(Status::unimplemented("stub"))
    }
}

fn minted() -> Vec<(String, String)> {
    vec![
        (DID_A.to_string(), GRANT_A.to_string()),
        (DID_B.to_string(), GRANT_B.to_string()),
    ]
}

async fn spawn_gateway(denied_agent: &str) -> (String, Arc<Mutex<Vec<Claim>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let service = StubGateway {
        minted: minted(),
        denied_agent: denied_agent.to_string(),
        seen: Arc::clone(&seen),
    };
    tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(PolicyServiceServer::new(service))
            .serve(addr)
            .await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    (format!("http://{addr}"), seen)
}

fn grant(did: &str, grant: &str) -> LaunchGrant {
    LaunchGrant::new(String::new(), String::new(), did.to_string(), grant.to_string())
}

async fn start_proxy(
    gateway: &str,
    grant: Option<LaunchGrant>,
    label: Option<&str>,
    ca_dir: &std::path::Path,
) -> (SocketAddr, mpsc::Receiver<ProxyAuditEntry>) {
    start_proxy_with(gateway, grant, label, ca_dir, false).await
}

async fn start_proxy_with(
    gateway: &str,
    grant: Option<LaunchGrant>,
    label: Option<&str>,
    ca_dir: &std::path::Path,
    fail_open: bool,
) -> (SocketAddr, mpsc::Receiver<ProxyAuditEntry>) {
    // AAASM-6496: a governed proxy only serves processes of the launch tree rooted at its
    // parent pid. This test process stands in for `aasm run`, so its own connections are the
    // launch's. An ungoverned proxy has no tree and sets none.
    let launch_root = grant.as_ref().map(|_| std::process::id());
    start_proxy_rooted(gateway, grant, label, ca_dir, fail_open, launch_root).await
}

/// [`start_proxy_with`] with the launch root named by the caller.
async fn start_proxy_rooted(
    gateway: &str,
    grant: Option<LaunchGrant>,
    label: Option<&str>,
    ca_dir: &std::path::Path,
    fail_open: bool,
    launch_root: Option<u32>,
) -> (SocketAddr, mpsc::Receiver<ProxyAuditEntry>) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let ca = CaStore::load_or_create(ca_dir).await.unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let config = ProxyConfig {
        bind_addr: addr,
        ca_dir: ca_dir.to_path_buf(),
        cert_cache_capacity: 8,
        llm_only: true,
        mitm_hosts: vec![HOST.to_string()],
        denied_hosts: Vec::new(),
        network_allowlist: Vec::new(),
        skip_upstream_tls_verify: true,
        credential_action: CredentialAction::AlertOnly,
        upstream_override: None,
        gateway_endpoint: Some(gateway.to_string()),
        mcp_fail_open: fail_open,
        network_fail_open: fail_open,
        agent_id: label.map(str::to_string),
        ready_file: None,
        parent_pid: launch_root,
        allow_private_connect_targets: true,
        trusted_config_path: None,
    };
    let (event_tx, _event_rx) = broadcast::channel::<PipelineEvent>(16);
    let (audit_tx, audit_rx) = mpsc::channel(16);
    let mut server = aa_proxy::proxy::ProxyServer::new_with_audit_sink(config, ca, event_tx, Some(audit_tx));
    if let Some(grant) = grant {
        server = server.with_launch_grant(grant);
    }
    tokio::spawn(async move {
        let _ = server.run().await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    (addr, audit_rx)
}

async fn next_record(rx: &mut mpsc::Receiver<ProxyAuditEntry>) -> ProxyAuditEntry {
    tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
        .await
        .expect("the proxy persisted no audit record within 5 s")
        .expect("audit channel closed")
}

/// Send a CONNECT and return the status line the proxy answered with.
async fn connect_status(proxy: SocketAddr) -> String {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    let connect = format!("CONNECT {HOST}:443 HTTP/1.1\r\nHost: {HOST}:443\r\n\r\n");
    stream.write_all(connect.as_bytes()).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    line
}

/// The CONNECT as a shell script: opens its own `/dev/tcp` connection and prints the status line.
fn connect_script(proxy: SocketAddr) -> String {
    format!(
        "exec 3<>/dev/tcp/127.0.0.1/{port}; printf 'CONNECT {HOST}:443 HTTP/1.1\\r\\nHost: {HOST}:443\\r\\n\\r\\n' >&3; head -n 1 <&3",
        port = proxy.port()
    )
}

/// The same CONNECT, opened by a **separate OS process** (`bash` with its own
/// `/dev/tcp`) that holds no secret and no label: the stand-in for any other
/// process of the same user that can reach the proxy's loopback port.
///
/// It is a child of *this* test process, so it is outside a launch tree only when the
/// proxy's root is some other process (see [`LaunchRoot`]).
async fn connect_status_from_another_process(proxy: SocketAddr) -> String {
    let out = tokio::process::Command::new("bash")
        .args(["-c", &connect_script(proxy)])
        .output()
        .await
        .expect("spawn a second process");
    assert_ne!(out.stdout.len(), 0, "the second process got no answer: {out:?}");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Like [`connect_status_from_another_process`], but reads the whole response. Only for a
/// connection the proxy refuses: a refusal closes the connection, so the read ends at EOF,
/// and the refusal reason is in the body, not the status line. An allowed tunnel stays open,
/// so the read is bounded by a silence timeout instead of waiting for an EOF that never comes.
async fn connect_refusal_from_another_process(proxy: SocketAddr) -> String {
    // Bounded on purpose: reading to EOF hangs forever if the proxy ever admits the
    // connection (an open tunnel never closes), which would hold the test and the heavy
    // lane indefinitely. `read -t` ends the read after a few seconds of silence, and the
    // outer deadline plus `kill_on_drop` backstop a stuck `bash`; either way the
    // assertion that follows fails with what was actually received.
    let script = connect_script(proxy).replace(
        "head -n 1 <&3",
        "while IFS= read -r -t 5 l <&3; do printf '%s\\n' \"$l\"; done; [ -z \"$l\" ] || printf '%s' \"$l\"",
    );
    let child = tokio::process::Command::new("bash")
        .args(["-c", &script])
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(std::time::Duration::from_secs(20), child)
        .await
        .expect("the second process did not finish within 20s")
        .expect("spawn a second process");
    assert_ne!(out.stdout.len(), 0, "the second process got no answer: {out:?}");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A stand-in for the governed launch's root (`aasm run`): a separate long-lived process
/// that runs each script line in a forked subshell, so whatever the script spawns is a
/// real descendant of it, and nothing the test process spawns itself is.
///
/// The root must outlive the proxy, whose parent-watch shuts it down when the root is gone.
struct LaunchRoot {
    child: tokio::process::Child,
    stdin: tokio::process::ChildStdin,
    stdout: BufReader<tokio::process::ChildStdout>,
}

impl LaunchRoot {
    fn spawn() -> Self {
        let mut child = tokio::process::Command::new("bash")
            .args([
                "-c",
                r#"while IFS= read -r line; do ( eval "$line" ); echo __done__; done"#,
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn the launch root");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self { child, stdin, stdout }
    }

    fn pid(&self) -> u32 {
        self.child.id().expect("the launch root is running")
    }

    /// Run one shell line as a descendant of the root; return what it printed.
    async fn run(&mut self, script: &str) -> String {
        self.stdin.write_all(format!("{script}\n").as_bytes()).await.unwrap();
        let mut printed = String::new();
        loop {
            let mut line = String::new();
            let n = tokio::time::timeout(std::time::Duration::from_secs(10), self.stdout.read_line(&mut line))
                .await
                .expect("the launch root did not finish the script in 10 s")
                .unwrap();
            assert_ne!(n, 0, "the launch root exited: {printed:?}");
            if line.trim_end() == "__done__" {
                return printed;
            }
            printed.push_str(&line);
        }
    }
}

/// Each governed proxy sends its own registered triple and grant and nothing else:
/// the labels are swapped against the grants, so a proxy that sent its label would
/// be recorded under the other launch's name, and no registration token appears.
#[tokio::test]
async fn each_launch_sends_its_own_grant_and_never_a_label_or_registration_token() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let (gateway, seen) = spawn_gateway(DID_B).await;
    let (proxy_a, _audit_a) = start_proxy(&gateway, Some(grant(DID_A, GRANT_A)), Some(LABEL_B), dir_a.path()).await;
    let (proxy_b, mut audit_b) = start_proxy(&gateway, Some(grant(DID_B, GRANT_B)), Some(LABEL_A), dir_b.path()).await;

    assert!(
        connect_status(proxy_a).await.contains("200"),
        "A is bound and not denied"
    );
    assert!(
        !connect_status(proxy_b).await.contains("200"),
        "B is the bound agent the stub denies"
    );
    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            (DID_A.to_string(), GRANT_A.to_string(), String::new()),
            (DID_B.to_string(), GRANT_B.to_string(), String::new())
        ]
    );
    let refusal = next_record(&mut audit_b).await;
    assert_eq!(refusal.decision, ProxyAuditDecision::Blocked);
    assert_eq!(refusal.refusal_rule, Some(RefusalRule::GatewayEgressPolicy));
}

/// A proxy with no grant claims nothing, even with a label.
#[tokio::test]
async fn a_proxy_without_a_grant_claims_no_identity() {
    let dir = tempfile::tempdir().unwrap();
    let (gateway, seen) = spawn_gateway(DID_B).await;
    let (standalone, _audit) = start_proxy(&gateway, None, Some("a-label-it-must-not-send"), dir.path()).await;
    assert!(connect_status(standalone).await.contains("200"));
    assert_eq!(
        *seen.lock().unwrap(),
        vec![(String::new(), String::new(), String::new())]
    );
}

/// A governed proxy refuses an `Allow` the gateway did not bind. The stub says
/// `Allow` + `Asserted` for a grant it never minted, which is what an unvalidating
/// or downgraded gateway would say.
#[tokio::test]
async fn a_governed_proxy_refuses_an_allow_the_gateway_did_not_bind() {
    let (dir_ok, dir_bad) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (gateway, seen) = spawn_gateway(DID_B).await;
    let (ok, _a) = start_proxy(&gateway, Some(grant(DID_A, GRANT_A)), None, dir_ok.path()).await;
    assert!(
        connect_status(ok).await.contains("200"),
        "positive control: a minted grant is bound"
    );
    let (bad, _b) = start_proxy(&gateway, Some(grant(DID_A, "grant-never-minted")), None, dir_bad.path()).await;
    let status = connect_status(bad).await;
    assert!(
        !status.contains("200"),
        "an Allow that was only asserted must be refused: {status:?}"
    );
    assert_eq!(
        seen.lock().unwrap().last(),
        Some(&(DID_A.to_string(), "grant-never-minted".to_string(), String::new())),
        "fixture check: the unminted grant reached the gateway, which allowed it"
    );
}

/// MEASURED: connection origin is checked as launch-process-tree membership. With a
/// launch root that is a separate process, a descendant of it is served and attributed
/// to the launch, while a second same-user process outside that tree, which needs no
/// secret to reach the port, is refused before it can reach the gateway.
///
/// The root is not the test process: the outsider below is a child of the test process,
/// and under a test-process root it would be inside the tree and the refusal could not
/// be observed.
#[tokio::test]
async fn a_same_user_process_outside_the_launch_tree_is_refused_and_never_reaches_the_gateway() {
    let dir = tempfile::tempdir().unwrap();
    let (gateway, seen) = spawn_gateway(DID_B).await;
    let mut root = LaunchRoot::spawn();
    let (proxy, mut audit) = start_proxy_rooted(
        &gateway,
        Some(grant(DID_A, GRANT_A)),
        Some(LABEL_A),
        dir.path(),
        false,
        Some(root.pid()),
    )
    .await;

    let from_agent = root.run(&connect_script(proxy)).await;
    let from_other = connect_refusal_from_another_process(proxy).await;
    assert!(
        from_agent.contains("200"),
        "positive control: a descendant of the launch root is served: {from_agent:?}"
    );
    assert!(
        from_other.contains("403") && from_other.contains("connection_origin_not_in_launch_tree"),
        "a same-user process outside the tree is refused: {from_other:?}"
    );
    let claims = seen.lock().unwrap().clone();
    assert_eq!(
        claims,
        vec![(DID_A.to_string(), GRANT_A.to_string(), String::new())],
        "only the descendant's connection reached the gateway; the outsider was refused before any check"
    );
    let refusal = next_record(&mut audit).await;
    assert_eq!(refusal.decision, ProxyAuditDecision::Blocked);
    assert_eq!(refusal.refusal_rule, Some(RefusalRule::ConnectionOriginNotInLaunchTree));
    assert!(refusal.agent_identity.is_none(), "a refusal claims no identity");
}

/// A descendant that was reparented (its parent exited, so its parent is `init` or
/// `launchd`) is no longer in the tree and is refused. This is the documented false
/// refusal; it is asserted so the behaviour is a decision rather than an accident.
#[tokio::test]
async fn a_reparented_descendant_of_the_launch_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let out_dir = tempfile::tempdir().unwrap();
    let out_file = out_dir.path().join("status");
    let (gateway, seen) = spawn_gateway(DID_B).await;
    let mut root = LaunchRoot::spawn();
    let (proxy, _audit) = start_proxy_rooted(
        &gateway,
        Some(grant(DID_A, GRANT_A)),
        None,
        dir.path(),
        false,
        Some(root.pid()),
    )
    .await;

    // The backgrounded shell's parent (the subshell) exits at once, so after the sleep the
    // process has been reparented away from the root before it opens its connection.
    let script = format!(
        "( bash -c 'sleep 1; {}' > {} & )",
        connect_script(proxy).replace('\'', "'\\''"),
        out_file.display()
    );
    root.run(&script).await;
    let mut status = String::new();
    for _ in 0..50 {
        status = std::fs::read_to_string(&out_file).unwrap_or_default();
        if !status.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert!(
        status.contains("403"),
        "a reparented descendant is refused (documented false refusal): {status:?}"
    );
    assert!(seen.lock().unwrap().is_empty(), "it never reached the gateway");
}

/// A raw tunnel to a local listener, to observe the audit record an allowed request leaves.
async fn tunnel_via(proxy: SocketAddr, target: SocketAddr) -> String {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    let connect = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    stream.write_all(connect.as_bytes()).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    line
}

/// The per-request stamp: a governed proxy's allowed record says what was checked for the
/// connection it arrived on. An in-tree client is stamped `launch_process_tree` and the
/// assurance stays `bound`.
#[tokio::test]
async fn an_allowed_record_is_stamped_with_the_origin_checked_for_its_connection() {
    let dir = tempfile::tempdir().unwrap();
    let (gateway, _seen) = spawn_gateway(DID_B).await;
    let upstream = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let target = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let _ = upstream.accept().await;
        }
    });
    let (proxy, mut audit) = start_proxy(&gateway, Some(grant(DID_A, GRANT_A)), None, dir.path()).await;

    let status = tunnel_via(proxy, target).await;
    assert!(status.contains("200"), "{status:?}");
    let record = next_record(&mut audit).await;
    assert_eq!(record.decision, ProxyAuditDecision::Allowed);
    let identity = record
        .agent_identity
        .expect("a governed allowed record carries the identity");
    assert_eq!(identity.assurance, "bound");
    assert_eq!(identity.agent, DID_A);
    assert_eq!(identity.origin, ConnectionOrigin::LaunchProcessTree);
}

/// An ungoverned proxy is unchanged: no tree, no check, any local process is served.
#[tokio::test]
async fn an_ungoverned_proxy_still_serves_any_local_process() {
    let dir = tempfile::tempdir().unwrap();
    let (gateway, _seen) = spawn_gateway(DID_B).await;
    let (standalone, _audit) = start_proxy(&gateway, None, None, dir.path()).await;
    let from_other = connect_status_from_another_process(standalone).await;
    assert!(from_other.contains("200"), "{from_other:?}");
}

/// A governed proxy with no launch root has no tree to check against, so it refuses to
/// start rather than serving everyone.
#[tokio::test]
async fn a_governed_proxy_without_a_launch_root_refuses_to_start() {
    let dir = tempfile::tempdir().unwrap();
    let (gateway, _seen) = spawn_gateway(DID_B).await;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let ca = CaStore::load_or_create(dir.path()).await.unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let config = ProxyConfig {
        bind_addr: addr,
        ca_dir: dir.path().to_path_buf(),
        cert_cache_capacity: 8,
        llm_only: true,
        mitm_hosts: vec![HOST.to_string()],
        denied_hosts: Vec::new(),
        network_allowlist: Vec::new(),
        skip_upstream_tls_verify: true,
        credential_action: CredentialAction::AlertOnly,
        upstream_override: None,
        gateway_endpoint: Some(gateway),
        mcp_fail_open: false,
        network_fail_open: false,
        agent_id: None,
        ready_file: None,
        parent_pid: None,
        allow_private_connect_targets: true,
        trusted_config_path: None,
    };
    let (event_tx, _event_rx) = broadcast::channel::<PipelineEvent>(16);
    let server = aa_proxy::proxy::ProxyServer::new_with_audit_sink(config, ca, event_tx, None)
        .with_launch_grant(grant(DID_A, GRANT_A));
    let err = server
        .run()
        .await
        .expect_err("a governed proxy with no root must not start");
    assert!(err.to_string().contains("launch tree"), "{err}");
}

/// A gateway whose `CheckAction` always errors: the case the fail-open knobs exist for.
struct BrokenGateway;

#[tonic::async_trait]
impl PolicyService for BrokenGateway {
    async fn check_action(&self, _req: Request<CheckActionRequest>) -> Result<Response<CheckActionResponse>, Status> {
        Err(Status::unavailable("gateway down"))
    }

    async fn batch_check(&self, _req: Request<BatchCheckRequest>) -> Result<Response<BatchCheckResponse>, Status> {
        Err(Status::unimplemented("stub"))
    }

    type OpControlStreamStream = Pin<Box<dyn Stream<Item = Result<OpControlMessage, Status>> + Send + 'static>>;

    async fn op_control_stream(
        &self,
        _req: Request<OpControlSubscribeRequest>,
    ) -> Result<Response<Self::OpControlStreamStream>, Status> {
        Err(Status::unimplemented("stub"))
    }
}

async fn spawn_broken_gateway() -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(PolicyServiceServer::new(BrokenGateway))
            .serve(addr)
            .await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    format!("http://{addr}")
}

#[tokio::test]
async fn an_ambient_fail_open_flag_does_not_open_a_governed_launch() {
    let (dir_open, dir_governed) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let gateway = spawn_broken_gateway().await;
    // Positive control: the same fail-open config without a grant does forward
    // when the gateway errors, so the refusal below is the grant's doing.
    let (open, _o) = start_proxy_with(&gateway, None, None, dir_open.path(), true).await;
    assert!(
        connect_status(open).await.contains("200"),
        "positive control: an ungoverned fail-open proxy forwards past a failing gateway"
    );
    let (governed, _g) = start_proxy_with(&gateway, Some(grant(DID_A, GRANT_A)), None, dir_governed.path(), true).await;
    let status = connect_status(governed).await;
    assert!(
        !status.contains("200"),
        "a governed launch must not forward without a bound gateway answer: {status:?}"
    );
}
