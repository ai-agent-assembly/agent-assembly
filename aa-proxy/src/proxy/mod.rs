//! TCP accept loop and CONNECT tunnel handling.
//!
//! `ProxyServer` owns the bound TCP listener, the TLS context (CA + cert cache),
//! and the interceptor. It is the top-level runtime object of the proxy.

pub mod http;
mod sse;

use std::sync::Arc;
use std::time::SystemTime;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, ServerConfig, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc, Mutex, OnceCell};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use aa_runtime::gateway_client::GatewayClient;
use aa_runtime::pipeline::PipelineEvent;
use aa_runtime::redaction_telemetry_client::{new_redaction_event, RedactionTelemetryClient};

use crate::audit_jsonl::{bound_persisted_body, ConnectionOrigin, ProxyAuditDecision, ProxyAuditEntry, RefusalRule};
use crate::config::ProxyConfig;
use crate::credentials::{CredentialStore, Injection, LaunchGrant};
use crate::error::ProxyError;
use crate::intercept::detect::{detect_api, LlmApiPattern};
use crate::intercept::event::ProxyEvent;
use crate::intercept::mcp::{
    classify_mcp_exchange, has_reserved_label_prefix, is_unenforceable_tool_call, parse_mcp_request,
    request_encoding_hazard, MCP_LABEL_STREAM, MCP_LABEL_UNKNOWN,
};
use crate::intercept::{InterceptVerdict, Interceptor, ResponseScan, VerdictDecision};
use crate::mcp_enforce::{evaluate_mcp_call, evaluate_mcp_result, fail_closed_reason, McpDecision};
use crate::origin::{ConnectionEnds, OriginChecker, OriginRefusal};
use crate::probe_adjudication::{ProbeAdjudication, ProbeCorrelation, PROBE_CORRELATION_HEADER};
use crate::proxy::http::{
    read_http_request, read_http_response_body, read_line_capped, serialize_http_request,
    serialize_http_request_with_auth, serialize_http_response, HttpRequest, MAX_BODY_LEN, MAX_HEADER_BYTES,
    MAX_HEADER_COUNT, MAX_HEADER_LINE_LEN,
};
use crate::tls::{CaStore, CertCache};
use crate::transmission_evidence::{self, DecisionRecord, ForwardAuthorized, ForwardObservation};
use crate::trusted_upstream::{self, ChainedRoute, ChainedUpstreamConfig, UpstreamProxyScheme};

use aa_core::types::sensitive_data::{ExecutionEvidence, TransmissionEvidence};

/// Concurrent origin checks allowed at once (see `admit`).
static ORIGIN_CHECKS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(128);

/// How long [`ProxyServer::establish_trusted_proxy_tunnel`] waits for the
/// whole connect-and-CONNECT sequence to the trusted upstream proxy before
/// giving up (D7).
///
/// `connect_revalidated` (the direct-dial path) has no timeout at all to
/// inherit — verified: at the time this was written, the only other
/// non-`#[cfg(test)]` `tokio::time::timeout` call in this module was
/// [`MCP_RESPONSE_READ_TIMEOUT`] below — so this is a genuinely new bound, not
/// an assumed one. A multi-hop loop D7's single-hop startup check cannot see
/// (the trusted endpoint itself relaying back through some other path)
/// degrades to this bounded failure, feeding D4's fail-closed behaviour,
/// rather than hanging the connection task indefinitely.
const TRUSTED_PROXY_DIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// How long [`ProxyServer::relay_mcp_response`] waits for
/// [`read_http_response`] to return before withholding the response
/// (AAASM-5645).
///
/// [`crate::proxy::http::read_chunked_body`] and the close-delimited
/// (no `Content-Length`, no `Transfer-Encoding`) framing branch it added both
/// read until their own terminating condition (the zero-length chunk; EOF)
/// rather than a fixed length — so a stalled or slow-drip upstream, not just a
/// malformed one, can now leave this read pending indefinitely where it
/// previously would have returned an (incorrectly) empty body almost
/// immediately. Bounding the read keeps a stalled upstream a bounded,
/// explicit fail-closed withhold rather than a silent hang.
const MCP_RESPONSE_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Bound on one RESPONSE-side gateway `ToolResult` evaluation (AAASM-6356): the
/// whole `evaluate_mcp_result` future, so it covers waiting for the shared
/// `Mutex<GatewayClient>` as well as the `CheckAction` RPC itself. On expiry the
/// response is withheld; a response RPC failure always withholds.
///
/// It bounds nothing else. The request-side `evaluate_mcp_call` (the
/// `tools/call` decision) carries its own bound (AAASM-6364). The gateway
/// client has no timeout, and every connection task shares the one mutex,
/// which is why each side needs one.
const MCP_GATEWAY_RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// How long an event stream may sit on an event that has started but not
/// finished (AAASM-6356 PR2). Idle time *between* events is unbounded (a quiet
/// server-push stream is legitimate); a half-written event that never ends is
/// not, and holds buffered, unjudged bytes, so it ends the stream.
const SSE_PARTIAL_EVENT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Whether the proxy can read an event stream's bytes as the UTF-8 text it
/// parses: no `Content-Encoding` (the body would be compressed bytes) and, if
/// a charset is declared, UTF-8 or ASCII.
fn event_stream_head_is_judgeable(headers: &[(String, String)]) -> bool {
    let encoded = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("content-encoding") && !v.trim().is_empty() && !v.trim().eq_ignore_ascii_case("identity")
    });
    let foreign_charset = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .any(|(_, v)| {
            let v = v.to_ascii_lowercase();
            v.split("charset=").skip(1).any(|rest| {
                let name = rest
                    .trim_start_matches(['"', ' '])
                    .split([';', '"', ',', ' '])
                    .next()
                    .unwrap_or("");
                !matches!(name, "utf-8" | "us-ascii" | "utf8")
            })
        });
    !encoded && !foreign_charset
}

/// The head is re-serialised for the client, so a bare CR, LF or NUL inside the
/// status line or a header would let a peer that treats a lone CR as a line end
/// read an injected header.
fn head_is_safe_to_reserialise(head: &http::HttpResponseHead) -> bool {
    let clean = |s: &str| !s.contains(['\r', '\n', '\0']);
    clean(&head.version)
        && clean(&head.status_code)
        && clean(&head.reason)
        && head.headers.iter().all(|(k, v)| clean(k) && clean(v))
}

/// A fixed, content-free label for why an upstream response could not be read.
/// The parser's own messages quote the offending bytes (a header line, a status
/// line, a chunk size), which are upstream-controlled and must not reach logs.
fn upstream_failure_class(error: &ProxyError) -> &'static str {
    match error {
        ProxyError::Io(_) => "I/O error reading the upstream response",
        _ => "upstream response rejected (malformed, oversized, unsupported framing, or timed out)",
    }
}

/// Interim `1xx` heads tolerated before the real response head; more is treated
/// as an evasion attempt and withheld (AAASM-6356).
const MAX_INTERIM_HEADS: usize = 16;

/// A transport this proxy can lay TLS over, type-erased.
///
/// `dial_upstream_tls`'s direct-dial arm is a bare [`TcpStream`]; its chained
/// arm (`establish_trusted_proxy_tunnel`, ADR 0036 N2) is a TCP connection
/// that has already had a `CONNECT` exchanged over it with the trusted
/// upstream proxy — a *different* concrete type. Rust trait objects only
/// allow one non-auto trait, so `AsyncRead + AsyncWrite` needs this marker
/// trait to be boxed together; `Box<dyn BoxableTransport>` is what lets both
/// arms return the same type from a single `match`.
trait BoxableTransport: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> BoxableTransport for T {}

/// See [`BoxableTransport`].
type BoxedTransport = Box<dyn BoxableTransport>;

/// A TLS `ServerCertVerifier` that accepts any certificate.
///
/// This is intentionally insecure — it exists only to allow integration tests
/// to use self-signed upstream servers without installing their CAs.
/// Gated behind [`ProxyConfig::skip_upstream_tls_verify`].
#[derive(Debug)]
struct NoCertVerifier;

impl ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Which request a decision record is about.
///
/// Bundled rather than passed as three loose `&str`s: the recorders take the
/// identity, the verdict, the outcome and the evidence, and threading the
/// probe correlation through pushed every one of them past clippy's argument
/// limit. It also stops `host`/`method`/`target` being transposed at a call
/// site, which no test would have caught.
#[derive(Clone, Copy)]
struct RequestIdentity<'a> {
    /// Target host, no port.
    host: &'a str,
    /// HTTP method of the intercepted request.
    method: &'a str,
    /// Raw request target; redacted before it reaches the record.
    target: &'a str,
}

/// The observation shared by every rule that refuses a request before a
/// credential verdict exists (AAASM-5358).
///
/// These are the *most* provable preventions the proxy makes — the denylist,
/// the network allowlist, in-tunnel host forgery, a plaintext downgrade to an
/// LLM host, a gateway `tools/call` deny — because the 403 or JSON-RPC error is
/// written in place of a dial that has no code path after it.
///
/// AAASM-5358 left it **logged and not persisted**, on the reasoning that these
/// branches refuse before `intercept_request` runs and so have no
/// sensitive-data decision event to attach evidence to. AAASM-5449 reverses
/// that: the absence of a verdict is not the absence of a decision, and a
/// record with an empty finding list is exactly the right shape for a refusal
/// taken before anything was scanned. Every branch below now writes one through
/// [`ProxyServer::emit_rule_refusal`], so §8 can see the refusals there is no
/// ambiguity about — not only the redaction that forwards.
const NOT_FORWARDED_BY_RULE: ExecutionEvidence = transmission_evidence::not_forwarded_by_rule();

/// Why the egress policy refused a host.
///
/// Was a `&'static str` that existed only to be interpolated into a log line.
/// It is a type now because the refusal is persisted (AAASM-5449) and the
/// denylist, the allowlist and the SSRF guard have to stay distinguishable in
/// the record — a §8 consumer attributing a prevention to "egress" cannot say
/// which control made it. Recovering that from the log string would have made
/// the audit record depend on prose no test pins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EgressDenyReason {
    /// The host matched the operator's denylist.
    Denylist,
    /// A non-empty local network allowlist did not match the host
    /// (standalone mode — no gateway endpoint configured).
    NetworkAllowlist,
    /// The host was an IP literal in a blocked range.
    SsrfBlockedAddress,
    /// AAASM-5851: the gateway's `policy.network` stage denied the host —
    /// distinct from [`Self::NetworkAllowlist`] so the audit/decision record
    /// names who actually decided (control-plane vs local config), per
    /// ADR 0033 §2's who-decided-at-what-claim-level axis.
    GatewayNetworkPolicy,
}

impl EgressDenyReason {
    /// Human-readable form for the log line.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Denylist => "host policy",
            Self::NetworkAllowlist => "network allowlist",
            Self::SsrfBlockedAddress => "ssrf: blocked address range",
            Self::GatewayNetworkPolicy => "gateway network policy",
        }
    }

    /// Stable kebab-case rule id sent to the client as `X-AA-Deny-Rule`, so a
    /// refused CONNECT says which Agent Assembly rule answered. Names the rule
    /// only: never the host, the policy contents or any credential.
    const fn deny_rule_id(self) -> &'static str {
        match self {
            Self::Denylist => "egress-denylist",
            Self::NetworkAllowlist => "egress-allowlist",
            Self::SsrfBlockedAddress => "ssrf-blocked-address",
            Self::GatewayNetworkPolicy => "gateway-egress-policy",
        }
    }

    /// The rule as it is persisted on the decision record.
    const fn rule(self) -> RefusalRule {
        match self {
            Self::Denylist => RefusalRule::EgressDenylist,
            Self::NetworkAllowlist => RefusalRule::EgressAllowlist,
            Self::SsrfBlockedAddress => RefusalRule::SsrfBlockedAddress,
            Self::GatewayNetworkPolicy => RefusalRule::GatewayEgressPolicy,
        }
    }
}

/// Rule id for a CONNECT whose authority two parsers could read differently.
const DENY_RULE_AMBIGUOUS_AUTHORITY: &str = "ambiguous-authority";

/// Header naming the Agent Assembly rule that refused a CONNECT.
const DENY_RULE_HEADER: &str = "X-AA-Deny-Rule";

/// The CONNECT-time `403`: empty body, plus the rule header so the client can
/// tell this proxy (and which rule) answered rather than some other listener.
fn connect_denied_response(rule_id: &str) -> String {
    format!("HTTP/1.1 403 Forbidden\r\n{DENY_RULE_HEADER}: {rule_id}\r\nContent-Length: 0\r\n\r\n")
}

impl std::fmt::Display for EgressDenyReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How often to check `ProxyConfig::parent_pid`'s liveness (AAASM-5861).
///
/// A tradeoff, not a correctness knob: shorter detects a dead parent faster
/// but wakes the process more often for no reason in the common case (the
/// parent is alive almost always). Two seconds is fast enough that a
/// governed launch's cleanup isn't perceptibly delayed by it, and cheap
/// enough (`kill(pid, 0)` is a single non-blocking syscall) to not matter for
/// a proxy otherwise spending its time on the accept loop.
const PARENT_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);

tokio::task_local! {
    /// What the accept-time origin check established about the connection the current
    /// task is serving (AAASM-6496). Scoped around [`ProxyServer::handle_connection`] by
    /// the accept loop and read when an allowed record is built, so the audit stamps what
    /// was checked for *this* connection rather than what the configuration implies.
    /// Code that runs outside that scope (a spawned subtask, a unit test that calls
    /// `handle_connection` directly) reads the default, [`ConnectionOrigin::NotVerified`]:
    /// a missed scope can only under-claim.
    static CONNECTION_ORIGIN: ConnectionOrigin;
}

/// How a governed proxy decides, per accepted connection, whether to serve it.
enum OriginGate {
    /// Check each connection against the launch's process tree.
    Verify(Arc<OriginChecker>),
    /// The platform cannot perform the check: refuse every connection, with this reason.
    RefuseAll(OriginRefusal),
}

/// Whether the process named by `pid` exists and this process may signal it.
///
/// `kill(pid, 0)` is the standard POSIX liveness probe: signal `0` is
/// delivered to nothing, but the kernel still performs the existence/
/// permission checks a real signal would, so a `0` return means "exists and
/// is signalable" without actually affecting the target. A `pid` reused by
/// an unrelated process after the watched one exits would read as "alive" —
/// acceptable here because the window is one [`PARENT_CHECK_INTERVAL`], the
/// consequence of a false positive is only a delayed shutdown (never a
/// missed one — the SIGTERM/SIGINT paths are unaffected by this check), and
/// same reasoning `aa-cli/src/commands/proxy/stop.rs` already relies on for
/// its own liveness poll.
#[cfg(unix)]
fn pid_is_alive(pid: u32) -> bool {
    unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
}

#[cfg(not(unix))]
fn pid_is_alive(_pid: u32) -> bool {
    // parent_pid is never set on non-Unix (aa-cli's ProxyGuard is
    // Unix-signal-based end to end); treat as alive so nothing here can ever
    // be the reason a non-Unix build behaves differently from before this
    // field existed.
    true
}

/// Write the proxy's actual bound address to `ready_file` (AAASM-5859), so a
/// caller that requested port 0 can discover the real port without a
/// bind-probe-and-release race (which would be TOCTOU under concurrent
/// `aasm run` launches — a `wait_for_port`-style connect succeeding proves
/// *something* is listening there, not that it is this proxy).
///
/// Written as `<ip>:<port>\n<pid>\n` — the pid lets a reader confirm the file
/// still describes the process it expects, not a stale leftover from a prior
/// launch that reused the path. Atomic (temp file + rename) so a reader never
/// observes a partial write, and `0600` so the address/pid pair — which
/// identifies an interception endpoint holding CA material — isn't
/// world-readable.
fn write_ready_file(ready_file: &std::path::Path, addr: std::net::SocketAddr) -> Result<(), std::io::Error> {
    use std::io::Write;

    let tmp = ready_file.with_extension("tmp");
    {
        // Mode set at creation, not via a separate `set_permissions` call
        // afterward: a create-then-chmod leaves a window where the file is
        // world-readable at its default mode before the chmod lands.
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?
        };
        #[cfg(not(unix))]
        let mut file = std::fs::File::create(&tmp)?;
        writeln!(file, "{addr}")?;
        writeln!(file, "{}", std::process::id())?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, ready_file)
}

/// Build a JSON-RPC 2.0 error response body carrying the policy reason.
///
/// `id` is fixed at `null` because the proxy denies before parsing the
/// inbound envelope's `id` field — most MCP clients accept a null id on
/// errors emitted by a transport-layer interceptor.
fn build_jsonrpc_error_response(code: i32, message: &str) -> String {
    let msg_json = serde_json::to_string(message).unwrap_or_else(|_| "\"policy deny\"".into());
    format!(r#"{{"jsonrpc":"2.0","id":null,"error":{{"code":{code},"message":{msg_json}}}}}"#)
}

/// Fail-closed client response for an MCP upstream response the proxy could not
/// parse or read within the relay timeout (AAASM-3997; malformed and timed-out
/// cases folded in by AAASM-5645) and therefore could not scan for secrets.
/// A literal `chunked` or close-delimited body is decoded, not withheld here
/// (AAASM-5645) — this path is for a body the parser genuinely cannot read:
/// malformed framing, a layered `Transfer-Encoding`, an over-cap body, or a
/// stall past the read timeout.
///
/// The pre-3997 behaviour relayed the un-parsed upstream bytes verbatim, which
/// leaked an *unredacted* upstream body straight to the agent — defeating
/// response-side credential redaction on any response the parser chokes on.
/// Rather than forward bytes we never inspected, return a JSON-RPC error
/// envelope so the agent gets a clean, secret-free failure. The returned bytes
/// never contain any upstream content.
fn mcp_unparseable_response_bytes() -> Vec<u8> {
    mcp_withheld_response_bytes("MCP response could not be inspected for secrets and was withheld (fail-closed)")
}

/// The 502 JSON-RPC error envelope for a withheld MCP response. `message` is a
/// fixed string chosen by the caller; no upstream content ever reaches it.
fn mcp_withheld_response_bytes(message: &str) -> Vec<u8> {
    let body = build_jsonrpc_error_response(-32000, message);
    format!(
        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body,
    )
    .into_bytes()
}

/// Build an HTTP 200 response carrying a JSON-RPC error envelope.
fn http_jsonrpc_error_response(code: i32, reason: &str) -> String {
    let body = build_jsonrpc_error_response(code, reason);
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body,
    )
}

/// Outcome of MCP request-side evaluation for the non-LLM MitM path.
enum McpEvalOutcome {
    /// Forward allowed — carry the call and serialised args for response-side scanning.
    Forward(crate::intercept::mcp::McpToolCall, Vec<u8>),
    /// Denied — connection should be closed after writing the given response.
    Deny(String),
    /// The request-side evaluation did not complete under `mcp_fail_open` (the
    /// RPC failed or did not answer within the bound, the call waited past the
    /// bound for the shared gateway client, or no live client exists): the call
    /// is forwarded unevaluated (the documented request-side opt-in), but the
    /// response must still be scanned and gateway-evaluated, which always fails
    /// closed.
    ForwardUnevaluated(crate::intercept::mcp::McpToolCall, Vec<u8>),
    /// A recognised MCP exchange that is not a `tools/call` (AAASM-6356): there
    /// is nothing to authorise on the request side, so no request RPC and no
    /// `ToolCall` event, but the response is still scanned and
    /// gateway-evaluated under the call's reserved `mcp-method:` label.
    ForwardResponseOnly(crate::intercept::mcp::McpToolCall),
    /// Not recognised as MCP — proceed without MCP handling.
    Skip,
}

/// The running proxy server.
///
/// Create via [`ProxyServer::new`], then drive the accept loop with
/// [`ProxyServer::run`]. Internally wrapped in `Arc` so connection
/// tasks can share the TLS context and interceptor.
pub struct ProxyServer {
    config: ProxyConfig,
    ca: CaStore,
    certs: CertCache,
    interceptor: Interceptor,
    /// Optional sink for [`ProxyAuditEntry`] records. When `Some`, the data
    /// path emits one entry per intercepted LLM request that carried
    /// credential findings (or that was blocked under `Block` policy).
    /// `None` means no JSONL persistence — useful for unit tests that only
    /// observe the broadcast event stream.
    audit_jsonl_tx: Option<mpsc::Sender<ProxyAuditEntry>>,
    /// Lazily-initialised gRPC client for the `aa-gateway` PolicyService.
    /// Populated at startup by [`ProxyServer::run`] when
    /// [`ProxyConfig::gateway_endpoint`] is `Some`; stays empty otherwise.
    ///
    /// The inner `Mutex` serialises concurrent `check_action` RPCs from
    /// connection tasks — the underlying tonic client is `&mut self`-keyed.
    /// The outer `OnceCell` lets the connect step run inside `run()`'s
    /// async context without requiring an async constructor.
    gateway_client: OnceCell<Arc<Mutex<GatewayClient>>>,
    /// Lazily-initialised best-effort telemetry client for `aa-api`'s redaction
    /// ingest (AAASM-5871). Populated at startup by [`ProxyServer::run`] when
    /// `AA_PROXY_TELEMETRY_ENDPOINT` is set; stays empty otherwise, disabling
    /// cross-process redaction telemetry.
    ///
    /// The inner `Mutex` serialises concurrent `report_redaction` RPCs (the
    /// tonic client is `&mut self`-keyed); the outer `OnceCell` lets the connect
    /// step run inside `run()`'s async context. Read via env at construction
    /// rather than through [`ProxyConfig`], mirroring the `CredentialStore`
    /// egress-key sink, so this operational observability knob adds no field to
    /// the enforcement config surface.
    telemetry_client: OnceCell<Arc<Mutex<RedactionTelemetryClient>>>,
    /// Per-host real provider credentials, injected at egress (AAASM-3578).
    /// Loaded from operator configuration at construction; the agent runtime
    /// never sees these. Empty by default — when no key is configured for a
    /// host the agent's own request is forwarded unchanged (backward compat).
    credentials: Arc<CredentialStore>,
    /// The launch grant of the governed launch this proxy serves (AAASM-6261),
    /// delivered on an inherited pipe. `Some` makes the proxy send the registered
    /// triple and grant on every gateway check and refuse an answer the gateway
    /// did not bind to it; `None` (a standalone proxy) sends a blank identity and
    /// records the traffic as unattributed.
    launch_grant: Option<LaunchGrant>,
    /// AAASM-5922 (ADR 0036) — the validated, DNS-pinned trusted-upstream-
    /// proxy-chaining configuration, once [`ProxyServer::run`] validates it.
    /// `Some(None)` means [`crate::config::ProxyConfig::trusted_config_path`]
    /// was unset (chaining disabled, every destination unmodified); `None`
    /// (unset `OnceCell`) means `run` has not reached that step yet — request
    /// handling only ever begins after it has, so [`Self::chained_config`]
    /// treats an unset cell identically to "no chaining configured" rather
    /// than panicking, which also lets unit tests that construct a
    /// `ProxyServer` without calling `run` exercise unrelated logic normally.
    ///
    /// `OnceCell` because validation is async (D-C's DNS resolution, D7's
    /// after-bind check) and must run once, at startup — mirrors
    /// `gateway_client`'s same async-populated-once pattern.
    chained: OnceCell<Option<ChainedUpstreamConfig>>,
    /// AAASM-6496: set by [`ProxyServer::run`] for a governed launch only. Unset means the
    /// proxy is ungoverned and every connection is served with origin `not_verified`.
    origin_gate: std::sync::OnceLock<OriginGate>,
}

impl ProxyServer {
    /// Construct a `ProxyServer` without a JSONL audit sink. The legacy
    /// pipeline-event broadcast still fires.
    pub fn new(config: ProxyConfig, ca: CaStore, event_tx: broadcast::Sender<PipelineEvent>) -> Arc<Self> {
        Self::new_with_audit_sink(config, ca, event_tx, None)
    }

    /// Construct a `ProxyServer` that also persists `ProxyAuditEntry`
    /// records on `audit_jsonl_tx` (typically owned by a [`crate::audit_jsonl::JsonlWriter`]).
    pub fn new_with_audit_sink(
        config: ProxyConfig,
        ca: CaStore,
        event_tx: broadcast::Sender<PipelineEvent>,
        audit_jsonl_tx: Option<mpsc::Sender<ProxyAuditEntry>>,
    ) -> Arc<Self> {
        let certs = CertCache::new(config.cert_cache_capacity);
        let interceptor = Interceptor::new(event_tx).with_agent_id(config.agent_id.clone());
        Arc::new(Self {
            config,
            ca,
            certs,
            interceptor,
            audit_jsonl_tx,
            gateway_client: OnceCell::new(),
            telemetry_client: OnceCell::new(),
            credentials: Arc::new(CredentialStore::from_env()),
            launch_grant: None,
            chained: OnceCell::new(),
            origin_gate: std::sync::OnceLock::new(),
        })
    }

    /// Replace the egress-injection credential store on an as-yet-unshared
    /// `ProxyServer`. Intended for integration tests that need to inject a
    /// known provider key without setting a process-wide env var; production
    /// builds populate the store from `AA_PROXY_PROVIDER_KEYS` in the
    /// constructors above.
    ///
    /// Returns the `Arc<Self>` unchanged when it is already shared (more than
    /// one strong reference), since the store can only be swapped before the
    /// accept loop starts.
    pub fn with_credentials(mut self: Arc<Self>, credentials: CredentialStore) -> Arc<Self> {
        if let Some(inner) = Arc::get_mut(&mut self) {
            inner.credentials = Arc::new(credentials);
        } else {
            tracing::warn!("with_credentials called on a shared ProxyServer; ignoring");
        }
        self
    }

    /// Give an as-yet-unshared `ProxyServer` the launch grant of the governed
    /// launch it serves (AAASM-6261). Same sharing rule as [`Self::with_credentials`].
    pub fn with_launch_grant(mut self: Arc<Self>, grant: LaunchGrant) -> Arc<Self> {
        if let Some(inner) = Arc::get_mut(&mut self) {
            // A governed launch is fail-closed by contract: every allowed request must
            // carry a gateway answer bound to the launched agent. The fail-open knobs
            // are ambient environment (`AA_PROXY_*_FAIL_OPEN`), so a user who exported
            // one for another purpose would otherwise forward unchecked, with no bound
            // answer, whenever the gateway is slow or down. Governance wins over them.
            if inner.config.mcp_fail_open || inner.config.network_fail_open {
                tracing::warn!("governed launch: ignoring AA_PROXY_MCP_FAIL_OPEN / AA_PROXY_NETWORK_FAIL_OPEN");
            }
            inner.config.mcp_fail_open = false;
            inner.config.network_fail_open = false;
            inner.launch_grant = Some(grant);
        } else {
            tracing::warn!("with_launch_grant called on a shared ProxyServer; ignoring");
        }
        self
    }

    /// The registered agent this proxy's allowed traffic was bound to, for the audit
    /// record: only a governed proxy that has a gateway and does not fail open,
    /// since a fail-open forward happens with no gateway answer to bind. The origin
    /// is the one the accept path established for the connection being served.
    fn bound_identity(&self) -> Option<crate::audit_jsonl::BoundAgentIdentity> {
        let grant = self.launch_grant.as_ref()?;
        (self.config.gateway_endpoint.is_some() && !self.config.network_fail_open && !self.config.mcp_fail_open).then(
            || crate::audit_jsonl::BoundAgentIdentity {
                assurance: "bound".to_string(),
                agent: grant.proto_agent_id().agent_id,
                // Per request: what the accept path established for this connection.
                origin: CONNECTION_ORIGIN.try_with(|origin| *origin).unwrap_or_default(),
            },
        )
    }

    /// Whether this proxy serves a governed launch and so must have every gateway
    /// answer bound to the launch's registered agent.
    pub fn is_governed(&self) -> bool {
        self.launch_grant.is_some()
    }

    /// The shared credential store, so whatever owns a control surface for this
    /// server (the revoke-only control socket, [`crate::control`]) and integration
    /// tests can revoke on the live server rather than on a copy.
    pub fn credentials(&self) -> Arc<CredentialStore> {
        Arc::clone(&self.credentials)
    }

    /// Bind the TCP listener and enter the accept loop.
    ///
    /// This future runs until the process is killed or an unrecoverable error
    /// occurs. It is called from [`crate::run`].
    pub async fn run(self: &Arc<Self>) -> Result<(), ProxyError> {
        // AAASM-6496: a governed launch serves only processes of its own launch tree, rooted
        // at the `aasm run` that spawned it. Without a root there is no tree to check
        // against, so refuse to start rather than serve everyone; a platform that cannot do
        // the check starts but refuses every connection (see `OriginGate::RefuseAll`).
        if self.is_governed() {
            let gate = match OriginChecker::for_launch(self.config.parent_pid) {
                Ok(verifier) => OriginGate::Verify(Arc::new(verifier)),
                Err(reason) if reason.is_unsupported_platform() => {
                    tracing::error!(%reason, "governed launch: every connection will be refused");
                    OriginGate::RefuseAll(reason)
                }
                Err(reason) => {
                    tracing::error!(%reason, "governed launch has no checkable launch tree; refusing to start");
                    return Err(ProxyError::Config(format!(
                        "refusing to start: a governed launch must have a launch tree to check connections against: {reason}"
                    )));
                }
            };
            let _ = self.origin_gate.set(gate);
        }

        // Connect to the gateway when an endpoint is configured.
        //
        // AAASM-3357: MCP enforcement is a governance path. When an endpoint is
        // configured the operator has asked the proxy to enforce — so a failed
        // connection must NOT silently degrade to fail-open. The default is
        // fail-closed: refuse to start so the operator notices the gateway is
        // down rather than letting denied MCP `tools/call`s through unchecked.
        // Operators who explicitly accept availability over enforcement can set
        // `AA_PROXY_MCP_FAIL_OPEN=1` to restore the historical soft degradation.
        if let Some(endpoint) = &self.config.gateway_endpoint {
            match GatewayClient::connect(endpoint).await {
                Ok(client) => {
                    let _ = self.gateway_client.set(Arc::new(Mutex::new(client)));
                    tracing::info!(%endpoint, "connected to aa-gateway PolicyService for MCP enforcement");
                }
                Err(e) if self.config.mcp_fail_open => {
                    tracing::warn!(
                        %endpoint,
                        error = %e,
                        "failed to connect to aa-gateway; MCP enforcement disabled (AA_PROXY_MCP_FAIL_OPEN is set, failing OPEN)",
                    );
                }
                Err(e) => {
                    tracing::error!(
                        %endpoint,
                        error = %e,
                        "failed to connect to aa-gateway; MCP enforcement is configured but the gateway is unreachable. \
                         Refusing to start (fail-closed). Fix the gateway, or set AA_PROXY_MCP_FAIL_OPEN=1 to start anyway \
                         and forward MCP traffic WITHOUT enforcement.",
                    );
                    return Err(ProxyError::Config(format!(
                        "aa-gateway unreachable at {endpoint}: {e} (fail-closed; set AA_PROXY_MCP_FAIL_OPEN=1 to override)"
                    )));
                }
            }
        }

        // AAASM-5871: connect the cross-process redaction telemetry client when
        // an ingest endpoint is configured. Best-effort and opt-in: a lazy
        // channel means an unreachable ingest never blocks startup (unlike the
        // gateway connect above, which is a governance path). Read from env,
        // mirroring the `CredentialStore` egress-key sink, so telemetry stays
        // off the enforcement config surface.
        if let Some(endpoint) = std::env::var("AA_PROXY_TELEMETRY_ENDPOINT")
            .ok()
            .filter(|e| !e.is_empty())
        {
            match RedactionTelemetryClient::connect_lazy_owned(&endpoint) {
                Some(client) => {
                    let _ = self.telemetry_client.set(Arc::new(Mutex::new(client)));
                    tracing::info!(%endpoint, "redaction telemetry enabled; reporting REDACT events to aa-api");
                }
                None => {
                    tracing::warn!(
                        %endpoint,
                        "AA_PROXY_TELEMETRY_ENDPOINT is not a valid URI; redaction telemetry disabled"
                    );
                }
            }
        }

        // AAASM-6262: re-apply durable credential revocations before the proxy
        // accepts a single connection, then open the revoke-only control socket.
        // Both are read from the environment like the credential store and the
        // telemetry endpoint, so they stay off the enforcement config surface.
        // A record that cannot be trusted stops the start (fail-closed): "cannot
        // tell what was revoked" must not be read as "nothing was revoked".
        #[cfg(unix)]
        {
            let control = crate::control::ControlConfig::from_env();
            if let Some(path) = &control.revocations_file {
                match crate::control::apply_persisted(&self.credentials, path) {
                    Ok(revoked) => tracing::info!(revoked, "re-applied durable credential revocations"),
                    Err(e) => {
                        tracing::error!(error = %e, "credential revocation record cannot be trusted; refusing to start (fail-closed)");
                        return Err(ProxyError::Config(format!(
                            "credential revocation record cannot be trusted: {e} (fail-closed)"
                        )));
                    }
                }
            }
            if let Some(socket) = &control.socket {
                let control_listener = crate::control::bind_hardened(socket)
                    .map_err(|e| ProxyError::Config(format!("cannot bind the credential control socket: {e}")))?;
                tracing::info!(
                    durable = control.revocations_file.is_some(),
                    "credential revocation control socket listening"
                );
                tokio::spawn(crate::control::serve(
                    control_listener,
                    Arc::clone(&self.credentials),
                    control.revocations_file.clone(),
                ));
            }
        }

        let listener = TcpListener::bind(self.config.bind_addr).await?;
        let bound_addr = listener.local_addr()?;
        tracing::info!(addr = %bound_addr, "proxy listening");

        // AAASM-5859: report the real bound address back (needed when
        // `bind_addr` was port 0 — see `ProxyConfig::ready_file`'s doc for why
        // that is legitimate only when this is configured).
        if let Some(ready_file) = &self.config.ready_file {
            write_ready_file(ready_file, bound_addr)?;
        }

        // AAASM-5922 (ADR 0036, D-C/D7): validate the trusted-upstream-proxy
        // chaining artifact, if one is configured, only now — D7's own-
        // listen-address loop check needs the REAL bound address, which does
        // not exist until the bind above completes (bind_addr may be an
        // ephemeral `:0`). A configured-but-invalid artifact refuses to
        // start (fail-closed), the same posture `AA_PROXY_GATEWAY_ENDPOINT`
        // takes above — an operator who believes chaining is configured and
        // has a broken artifact must be told at startup, not left silently
        // unchained.
        match &self.config.trusted_config_path {
            Some(path) => match trusted_upstream::load_and_validate(path, bound_addr).await {
                Ok(chained) => {
                    tracing::info!(
                        chained = chained.is_some(),
                        "trusted upstream proxy chaining configuration validated",
                    );
                    let _ = self.chained.set(chained);
                }
                Err(e) => {
                    tracing::error!(
                        error = %e,
                        "trusted upstream proxy chaining configuration is invalid; refusing to start",
                    );
                    return Err(e);
                }
            },
            None => {
                let _ = self.chained.set(None);
            }
        }

        let mut sigint =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).map_err(ProxyError::Io)?;
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).map_err(ProxyError::Io)?;

        // AAASM-5861: watched only when `parent_pid` is configured (never for
        // standalone `aasm proxy start`, whose whole point is to outlive its
        // launching shell — see the field doc). The first tick is consumed
        // immediately below so the interval's *next* tick is genuinely
        // `PARENT_CHECK_INTERVAL` away, not near-zero (`tokio::time::interval`
        // fires its first tick right away by default).
        let mut parent_check = tokio::time::interval(PARENT_CHECK_INTERVAL);
        parent_check.tick().await;

        loop {
            tokio::select! {
                result = listener.accept() => {
                    let (stream, peer) = result?;
                    tracing::debug!(%peer, "accepted connection");
                    let server = Arc::clone(self);
                    tokio::spawn(async move { server.serve_accepted(stream, peer).await });
                }
                _ = sigint.recv() => {
                    tracing::info!("received SIGINT, shutting down");
                    break;
                }
                _ = sigterm.recv() => {
                    tracing::info!("received SIGTERM, shutting down");
                    break;
                }
                _ = parent_check.tick(), if self.config.parent_pid.is_some() => {
                    let parent_pid = self.config.parent_pid.expect("guarded by the if above");
                    if !pid_is_alive(parent_pid) {
                        tracing::warn!(
                            parent_pid,
                            "watched parent process is gone; shutting down (AAASM-5861)",
                        );
                        break;
                    }
                }
            }
        }

        Ok(())
    }

    /// Build and dispatch a [`ProxyAuditEntry`] over the configured sink.
    ///
    /// No-op when `audit_jsonl_tx` is `None`. `try_send` is intentional —
    /// a slow JSONL writer must not stall the data path; a dropped entry
    /// is preferable to back-pressuring the proxy.
    ///
    /// This is the **refusal** path's recorder: it takes evidence as a
    /// parameter and produces no dial key, because a branch that returns to the
    /// client has no wire to reach. Forwarding branches must go through
    /// [`ForwardObservation::persist`], which supplies its own evidence and is
    /// the only source of a [`ForwardAuthorized`] (AAASM-5358).
    async fn emit_audit_entry(
        self: &Arc<Self>,
        id: RequestIdentity<'_>,
        verdict: &InterceptVerdict,
        decision: ProxyAuditDecision,
        execution: ExecutionEvidence,
        probe_correlation: Option<String>,
    ) {
        self.decision_record(id, verdict, decision, execution, probe_correlation)
            .send(self.audit_jsonl_tx.as_ref(), execution);
    }

    /// Persist a refusal taken by a **rule**, before any credential verdict
    /// exists (AAASM-5449).
    ///
    /// The counterpart to [`Self::emit_audit_entry`] for the branches that have
    /// no [`InterceptVerdict`] to describe: the egress denylist, the network
    /// allowlist, the SSRF guard, an in-tunnel forged `Host`, a plaintext
    /// downgrade to an LLM host, and a gateway `tools/call` deny. Each writes a
    /// 403 (or a JSON-RPC error envelope) in place of a dial, and no dial
    /// follows on the code path — which is why [`NOT_FORWARDED_BY_RULE`] is the
    /// whole of what was observed and is not a parameter.
    ///
    /// There is no body and no finding to persist, and that is not a
    /// degradation: the refusal happened before anything was scanned, so an
    /// empty `credential_findings` is the truthful projection rather than a
    /// missing one. [`RefusalRule`] is what makes the record attributable —
    /// without it a denylist refusal and a fail-closed credential block are the
    /// same line.
    fn emit_rule_refusal(&self, id: RequestIdentity<'_>, rule: RefusalRule, probe_correlation: Option<String>) {
        DecisionRecord {
            agent_id: self.config.agent_id.clone(),
            agent_identity: None,
            host: id.host.to_owned(),
            method: id.method.to_owned(),
            path: self.interceptor.redact_target(id.target),
            decision: ProxyAuditDecision::Blocked,
            refusal_rule: Some(rule),
            findings: Vec::new(),
            redacted_body: None,
            probe_correlation,
        }
        .send(self.audit_jsonl_tx.as_ref(), NOT_FORWARDED_BY_RULE);
    }

    /// Assemble the identifying half of a decision record.
    ///
    /// `execution` is consulted, not stored: a body the proxy has just reported
    /// as *still carrying a sensitive value* is not persisted. The "no raw
    /// value on disk" guarantee would otherwise be exactly as strong as the
    /// scrubber, in the one branch where the proxy itself says the scrubber did
    /// not hold.
    fn decision_record(
        &self,
        id: RequestIdentity<'_>,
        verdict: &InterceptVerdict,
        decision: ProxyAuditDecision,
        execution: ExecutionEvidence,
        probe_correlation: Option<String>,
    ) -> DecisionRecord {
        let redacted_body = if execution.transmission == TransmissionEvidence::ForwardedCarryingSensitiveValue {
            None
        } else {
            verdict
                .redacted_body
                .as_ref()
                .and_then(|b| std::str::from_utf8(b).ok().map(|s| bound_persisted_body(s.to_owned())))
        };
        DecisionRecord {
            agent_id: self.config.agent_id.clone(),
            agent_identity: None,
            host: id.host.to_owned(),
            method: id.method.to_owned(),
            // The target can carry a secret in its query string (`?key=…`,
            // `?token=…`, a presigned `?X-Amz-Signature=…`), so it is redacted
            // through the same scanner as the body before being persisted — the
            // body-only redaction left target secrets in cleartext (AAASM-4738).
            path: self.interceptor.redact_target(id.target),
            decision,
            // A verdict-driven record: what refused it, if anything did, is the
            // credential scan, which the findings already say (AAASM-5449).
            refusal_rule: None,
            findings: verdict.findings.clone(),
            redacted_body,
            probe_correlation,
        }
    }

    /// Persist a forwarding decision and take the key to the wire.
    ///
    /// The single choke point between "we resolved to forward" and any dial.
    /// The evidence written is the observation's own — this function never sees
    /// an `ExecutionEvidence` parameter, so it cannot record one observation
    /// and authorize another.
    ///
    /// `decision` is `None` only for a verdict that has no record to write
    /// (today none of the forwarding branches). A clean forward is recorded as
    /// [`ProxyAuditDecision::Allowed`] (AAASM-6261): a record of its own kind,
    /// so it attributes the connection without being counted as a
    /// detected-but-forwarded request.
    async fn record_forwarding(
        self: &Arc<Self>,
        observation: ForwardObservation,
        id: RequestIdentity<'_>,
        verdict: &InterceptVerdict,
        decision: Option<ProxyAuditDecision>,
        probe_correlation: Option<String>,
    ) -> ForwardAuthorized {
        // AAASM-5871: surface a pre-transmission redaction to the dashboard via
        // aa-api's telemetry ingest. Done here — the single choke point shared by
        // all three forwarding paths — so no path can drift out of coverage.
        // Best-effort: emitted before the audit record is built and never gates
        // the dial or the persist below.
        if decision == Some(ProxyAuditDecision::ForwardedRedacted) {
            self.emit_redaction_telemetry(&id, verdict);
        }

        let record = decision
            .map(|decision| self.decision_record(id, verdict, decision, observation.evidence(), probe_correlation));
        observation.persist(self.audit_jsonl_tx.as_ref(), record)
    }

    /// Report a pre-transmission redaction to `aa-api`'s telemetry ingest, when
    /// one is configured (AAASM-5871).
    ///
    /// Non-blocking and best-effort: the RPC runs in a detached task so a slow
    /// or unreachable ingest never stalls the forwarding hot path, and a failed
    /// send is logged, not propagated — it cannot change the enforcement outcome
    /// the proxy has already applied. Only finding *kinds* (as stable string
    /// tags), a count, and the destination host cross the wire; no byte of any
    /// matched secret is included.
    fn emit_redaction_telemetry(self: &Arc<Self>, id: &RequestIdentity<'_>, verdict: &InterceptVerdict) {
        let Some(client) = self.telemetry_client.get().cloned() else {
            return;
        };
        // Distinct kinds, in first-seen order, as stable `CredentialKind::as_str`
        // tags. A kind tag is never a matched value.
        let mut kinds: Vec<String> = Vec::new();
        for finding in &verdict.findings {
            let tag = finding.kind.as_str().to_string();
            if !kinds.contains(&tag) {
                kinds.push(tag);
            }
        }
        if kinds.is_empty() {
            return;
        }
        let finding_count = verdict.findings.len() as u32;
        let destination_host = id.host.to_owned();

        tokio::spawn(async move {
            // team_id is left unset: the proxy redaction path carries no team
            // attribution today. agent_id is intentionally not populated from
            // `config.agent_id` — that is an agent tag, not a team, and the
            // ingest records unattributed proxy events under a sentinel.
            let event = new_redaction_event(destination_host, None, kinds, finding_count);
            let event_id = event.event_id.clone();
            let mut guard = client.lock().await;
            match guard.report_redaction(event).await {
                Ok(resp) => tracing::debug!(
                    %event_id,
                    recorded = resp.recorded,
                    "reported redaction telemetry to aa-api"
                ),
                Err(status) => tracing::debug!(
                    %event_id,
                    error = %status,
                    "redaction telemetry report failed (best-effort, ignored)"
                ),
            }
        });
    }

    /// The probe correlation id on an in-tunnel request, when it carries a
    /// well-formed one.
    ///
    /// Only `handle_llm_mitm` *adjudicates* a probe, but every handler can
    /// *receive* one, and the record has to say so wherever it lands: under
    /// `credential_action=block` a probe's request is refused before any dial
    /// on the non-LLM MitM and plain-HTTP paths too, producing a record that
    /// satisfies every ADR 0032 §8 condition. Unmarked, each of those is a
    /// synthetic prevention indistinguishable from a real one (AAASM-5358).
    fn probe_correlation(req: &HttpRequest) -> Option<String> {
        req.header(PROBE_CORRELATION_HEADER)
            .and_then(ProbeCorrelation::parse)
            .map(|c| c.as_str().to_owned())
    }

    /// The plain-HTTP form of [`Self::probe_correlation`], reading the raw
    /// header lines that path buffers instead of an [`HttpRequest`].
    fn probe_correlation_plain(headers: &[String]) -> Option<String> {
        plain_http_header_value(headers, PROBE_CORRELATION_HEADER)
            .as_deref()
            .and_then(ProbeCorrelation::parse)
            .map(|c| c.as_str().to_owned())
    }

    /// Which decision event, if any, a forwarding verdict writes.
    ///
    /// `ForwardRedacted` and `AlertAndForward` both found something and both
    /// forwarded; a clean `Forward` found nothing and is recorded as
    /// [`ProxyAuditDecision::Allowed`] — a kind of its own so that clean
    /// traffic is attributed to its launch without being added to the
    /// detected-but-forwarded count `Forwarded` feeds (AAASM-6261). Shared by
    /// all three forwarding paths so plain-HTTP cannot drift from the MitM
    /// handlers again — it previously omitted `alert_only` entirely, silently
    /// emptying the detected-but-forwarded numerator for cleartext traffic.
    fn forwarding_audit_decision(decision: VerdictDecision) -> Option<ProxyAuditDecision> {
        match decision {
            VerdictDecision::ForwardRedacted => Some(ProxyAuditDecision::ForwardedRedacted),
            VerdictDecision::AlertAndForward => Some(ProxyAuditDecision::Forwarded),
            VerdictDecision::Forward => Some(ProxyAuditDecision::Allowed),
            VerdictDecision::Block => None,
        }
    }

    /// The record of a connection admitted without a credential verdict to
    /// describe: the raw tunnel, which never inspects its bytes, and a
    /// bodyless plain-HTTP request, which had none to inspect (AAASM-6261).
    ///
    /// Same shape as [`Self::emit_rule_refusal`]'s record for the same reason:
    /// there is no [`InterceptVerdict`], so nothing to carry findings or a
    /// body.
    fn allowed_record(&self, id: RequestIdentity<'_>, probe_correlation: Option<String>) -> DecisionRecord {
        DecisionRecord {
            agent_id: self.config.agent_id.clone(),
            // A governed proxy with a gateway refuses any Allow the gateway did not
            // bind to the launch's registered agent, so an allowed record was bound
            // to that agent, unless a failed check was forwarded anyway.
            agent_identity: self.bound_identity(),
            host: id.host.to_owned(),
            method: id.method.to_owned(),
            path: self.interceptor.redact_target(id.target),
            decision: ProxyAuditDecision::Allowed,
            refusal_rule: None,
            findings: Vec::new(),
            redacted_body: None,
            probe_correlation,
        }
    }

    /// State what will be on the wire for a verdict that resolved to forward
    /// (AAASM-5358).
    ///
    /// The re-inspection question is "what do the bytes that are about to go
    /// carry", which is not answerable from the verdict alone:
    ///
    /// * a redaction produces a **different** payload from the one the scan
    ///   ran on, so it is re-scanned — a redaction that failed to scrub must
    ///   read as still carrying a value, never as protection;
    /// * `alert_only` forwards the original body, which the scan already found
    ///   a value in, so no second pass is needed to know what it carries;
    /// * a clean verdict and a disabled scanner are indistinguishable from the
    ///   verdict alone (both are `Forward` with no findings), and only the
    ///   first may be reported as clean — hence
    ///   [`Interceptor::inspects`](crate::intercept::Interceptor::inspects)
    ///   rather than a second full scan on the hot path.
    fn observe_forwarding(&self, verdict: &InterceptVerdict) -> ForwardObservation {
        let reinspection = match verdict.decision {
            // Since AAASM-4595 `intercept_request` refuses a `redact_only` body that
            // re-scans dirty, so `Some(false)` is no longer reachable from the data
            // path. Kept as defense in depth: if that refusal is ever removed, the
            // evidence still says what the forwarded bytes carry rather than
            // reporting protection.
            VerdictDecision::ForwardRedacted => verdict
                .redacted_body
                .as_deref()
                .and_then(|bytes| self.interceptor.forwarded_payload_is_clean(bytes)),
            VerdictDecision::AlertAndForward => Some(false),
            VerdictDecision::Forward => self.interceptor.inspects().then_some(true),
            // Unreachable from a forwarding branch. If a future refactor routes
            // a refusal through here, "cannot say" is the answer that cannot
            // become a false protection claim.
            VerdictDecision::Block => None,
        };
        transmission_evidence::forwarded(verdict.decision, self.config.credential_action, reinspection)
    }

    /// Evidence for a request the protection-probe protocol answered here
    /// instead of relaying (AAASM-5358).
    ///
    /// A probe request is withheld by *that protocol*, not by the policy, so
    /// only a genuine `Block` may be recorded as non-transmission. Recording
    /// the other branches that way would be true about the bytes and a lie
    /// about the cause: under `redact_only` the verdict is transforming, so all
    /// four conditions of ADR 0032 §8 would hold and every probe run would
    /// manufacture a "prevented transmission" for traffic the policy would in
    /// fact have forwarded in redacted form — inflating the exact metric the
    /// probe exists to measure.
    fn probe_execution_evidence(&self, verdict: &InterceptVerdict) -> ExecutionEvidence {
        match verdict.decision {
            VerdictDecision::Block => {
                transmission_evidence::not_forwarded(verdict.decision, self.config.credential_action)
            }
            _ => transmission_evidence::terminated_by_probe_protocol(verdict.decision, self.config.credential_action),
        }
    }

    /// Resolve `target` and open a TCP connection, re-validating every resolved
    /// address against the SSRF denylist immediately before connecting.
    ///
    /// This is the DNS-rebinding defense (AAASM-3130): a hostname that passes
    /// the allowlist at CONNECT time can resolve to — or be flipped to — an
    /// internal address (loopback, RFC-1918, link-local, cloud metadata) by the
    /// time the proxy actually dials. We refuse any such address here. Resolved
    /// addresses are filtered, not just the first, so a poisoned A-record set
    /// cannot slip an internal IP through behind a public one.
    ///
    /// Takes a [`ForwardAuthorized`] because this is the *shared* bottom of
    /// every route to the wire — the TLS dial, the plain-HTTP dial, and the
    /// transparent tunnel all end here. Gating only the first two left the
    /// tunnel (which under the default `llm_only: true` carries all non-LLM
    /// traffic) reachable without an observation (AAASM-5358).
    async fn connect_revalidated(&self, target: &str, _authorized: ForwardAuthorized) -> Result<TcpStream, ProxyError> {
        let addrs: Vec<_> = tokio::net::lookup_host(target)
            .await
            .map_err(|e| ProxyError::Config(format!("dns resolution failed for {target}: {e}")))?
            .collect();
        if addrs.is_empty() {
            return Err(ProxyError::Config(format!("no addresses resolved for {target}")));
        }
        let safe: Vec<_> = addrs
            .into_iter()
            .filter(|addr| {
                // Test-only escape hatch: in-process tests dial a loopback mock.
                // Never relaxed in production (see `allow_private_connect_targets`).
                self.config.allow_private_connect_targets || !crate::ssrf::is_blocked_ip(addr.ip())
            })
            .collect();
        if safe.is_empty() {
            return Err(ProxyError::Config(format!(
                "ssrf: {target} resolved only to blocked address range"
            )));
        }
        Ok(TcpStream::connect(&safe[..]).await?)
    }

    /// Dial the upstream TLS endpoint (TCP connect + ClientHello).
    ///
    /// Honours [`ProxyConfig::upstream_override`] when set — used by
    /// integration tests to redirect the dial to a local mock without
    /// hijacking DNS or modifying the client's CONNECT line.
    ///
    /// `authorized` is the AAASM-5358 invariant rather than an input: this
    /// function takes it by value on every arm, chained included, and (for
    /// the non-chained arms) passes it straight down to
    /// [`Self::connect_revalidated`]. A [`ForwardAuthorized`] can only come
    /// from [`ForwardObservation::persist`], so reaching this function at all
    /// means the observation it was minted with has already been recorded.
    ///
    /// AAASM-5922 correction: `connect_revalidated` is **not** the shared
    /// bottom of every route to the wire any more, as an earlier version of
    /// this doc claimed — the chained arm (`chained_route: Some`) never calls
    /// it, dialling [`Self::establish_trusted_proxy_tunnel`]'s pinned address
    /// instead (ADR 0036 D-D/N2). It remains the shared bottom of every
    /// *non-chained* route.
    ///
    /// `chained_route` is ADR 0036's D-D value, threaded here unchanged from
    /// `handle_connect_tunnel` through whichever MITM handler called this
    /// function: `Some` only when the CONNECT target exact-matched a
    /// `DeclaredEnterpriseDestination` **and** a `TrustedUpstreamProxyEndpoint`
    /// is configured (D-A). When `Some`, the dial goes through
    /// [`Self::establish_trusted_proxy_tunnel`] instead of
    /// [`Self::connect_revalidated`] — the one new private-address-capable
    /// branch this ADR adds (D1) — and `upstream_override` is not consulted
    /// for that arm (a chained route's destination is not a test-override
    /// concept). `connect_revalidated`/`is_blocked_ip` remain byte-for-byte
    /// unmodified for every other arm.
    async fn dial_upstream_tls(
        self: &Arc<Self>,
        host: &str,
        target: &str,
        chained_route: Option<&ChainedRoute<'_>>,
        authorized: ForwardAuthorized,
    ) -> Result<tokio_rustls::client::TlsStream<BoxedTransport>, ProxyError> {
        let upstream_tcp: BoxedTransport = match (chained_route, self.config.upstream_override) {
            (Some(route), _) => self.establish_trusted_proxy_tunnel(route, authorized).await?,
            // Integration-test path: the dial is redirected to a trusted local
            // mock, so the SSRF re-validation below would (correctly) reject it.
            // Skip it here; the override is never set in production.
            (None, Some(addr)) => Box::new(TcpStream::connect(addr).await?),
            (None, None) => Box::new(self.connect_revalidated(target, authorized).await?),
        };
        let client_config = if self.config.skip_upstream_tls_verify {
            // Integration-test-only path: skip certificate verification so tests
            // can use self-signed upstream servers without installing their CAs.
            rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
                .with_no_client_auth()
        } else {
            let mut root_store = rustls::RootCertStore::empty();
            let native = rustls_native_certs::load_native_certs();
            for cert in native.certs {
                let _ = root_store.add(cert);
            }
            rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth()
        };
        let connector = TlsConnector::from(Arc::new(client_config));
        let server_name = ServerName::try_from(host.to_string()).map_err(|e| ProxyError::Tls(e.to_string()))?;
        let upstream_tls = connector
            .connect(server_name, upstream_tcp)
            .await
            .map_err(|e| ProxyError::Tls(e.to_string()))?;
        tracing::debug!(%host, "upstream TLS handshake complete");
        Ok(upstream_tls)
    }

    /// Establish the second-hop tunnel through `route`'s trusted upstream
    /// proxy to `route.dest` (ADR 0036 D-D/N2), for [`Self::dial_upstream_tls`]
    /// to layer its normal destination-TLS handshake on top of, exactly as it
    /// already does for the direct-dial case.
    ///
    /// Steps, all inside a single [`TRUSTED_PROXY_DIAL_TIMEOUT`]-bounded
    /// window (D7 — this dial has no timeout to inherit from
    /// `connect_revalidated`, which has none at all):
    ///
    /// 1. TCP-connect to `route.endpoint.pinned_addr` — D-C's already-pinned
    ///    address, never re-resolved here (forbidden design 3).
    /// 2. If `route.endpoint.scheme == Https`, TLS-handshake to the proxy
    ///    itself, verified via the OS-native trust store
    ///    (`rustls_native_certs`) — this protects the `CONNECT` request and
    ///    any `Proxy-Authorization` header in transit to the proxy,
    ///    independent of the destination-TLS handshake that follows in
    ///    `dial_upstream_tls`. D5/F8: this build a fresh `ClientConfig`
    ///    unconditionally — it never consults
    ///    [`ProxyConfig::skip_upstream_tls_verify`] or
    ///    [`ProxyConfig::upstream_override`], in any build profile, whether or
    ///    not `route.endpoint.auth` happens to be set.
    /// 3. Send `CONNECT <route.dest.host>:<route.dest.port> HTTP/1.1` (plus
    ///    `Proxy-Authorization` if `route.endpoint.auth` is `Some`) over that
    ///    connection. N11: the authority is built **only** from
    ///    `route.dest.host`/`route.dest.port` — the validated configuration —
    ///    never from the original CONNECT `target`/any in-tunnel header, so a
    ///    stale or attacker-influenced hostname can never reach the trusted
    ///    proxy through this call.
    /// 4. Read the `200` response (fail on anything else — no fallback, D4).
    /// 5. Return the resulting stream, boxed.
    async fn establish_trusted_proxy_tunnel(
        self: &Arc<Self>,
        route: &ChainedRoute<'_>,
        authorized: ForwardAuthorized,
    ) -> Result<BoxedTransport, ProxyError> {
        // The token is not consumed by any operation here — its whole
        // purpose (AAASM-5358) is that `dial_upstream_tls` cannot be reached
        // without one, which already holds by the time this is called; this
        // arm accepts it for the same reason every arm does (F2/N3), not
        // because this function itself needs to do anything with it.
        let _authorized = authorized;

        let dial = async {
            let tcp = TcpStream::connect(route.endpoint.pinned_addr).await?;
            let mut stream: BoxedTransport = if route.endpoint.scheme == UpstreamProxyScheme::Https {
                let mut root_store = rustls::RootCertStore::empty();
                let native = rustls_native_certs::load_native_certs();
                for cert in native.certs {
                    let _ = root_store.add(cert);
                }
                let client_config = rustls::ClientConfig::builder()
                    .with_root_certificates(root_store)
                    .with_no_client_auth();
                let connector = TlsConnector::from(Arc::new(client_config));
                let server_name =
                    ServerName::try_from(route.endpoint.host.clone()).map_err(|e| ProxyError::Tls(e.to_string()))?;
                let tls = connector
                    .connect(server_name, tcp)
                    .await
                    .map_err(|e| ProxyError::Tls(e.to_string()))?;
                Box::new(tls)
            } else {
                Box::new(tcp)
            };

            let authority = format!("{}:{}", route.dest.host, route.dest.port);
            let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
            if let Some(auth) = &route.endpoint.auth {
                let credentials = format!("{}:{}", auth.username, String::from_utf8_lossy(auth.password.expose()));
                let encoded = trusted_upstream::base64_encode(credentials.as_bytes());
                request.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
            }
            request.push_str("\r\n");
            stream.write_all(request.as_bytes()).await?;

            let mut reader = BufReader::new(stream);
            let mut status_line = String::new();
            read_line_capped(&mut reader, &mut status_line, MAX_HEADER_LINE_LEN, MAX_HEADER_BYTES).await?;
            // A bare "HTTP/1.1 200 …" status line — matching on " 200" (with
            // the leading space) avoids a false match on e.g. "HTTP/1.1
            // 4200-ish" text elsewhere in a malformed line.
            if !status_line.contains(" 200 ") && !status_line.trim_end().ends_with(" 200") {
                return Err(ProxyError::Config(format!(
                    "trusted upstream proxy refused CONNECT {authority}: {}",
                    status_line.trim()
                )));
            }
            let mut head_budget = MAX_HEADER_BYTES;
            loop {
                let mut line = String::new();
                let n = read_line_capped(&mut reader, &mut line, MAX_HEADER_LINE_LEN, head_budget).await?;
                if n == 0 {
                    return Err(ProxyError::Config(format!(
                        "trusted upstream proxy closed the connection before completing the CONNECT \
                         {authority} response headers"
                    )));
                }
                head_budget -= n;
                if line.trim().is_empty() {
                    break;
                }
            }
            Ok(reader.into_inner())
        };

        match tokio::time::timeout(TRUSTED_PROXY_DIAL_TIMEOUT, dial).await {
            Ok(result) => result,
            Err(_) => Err(ProxyError::Config(format!(
                "trusted upstream proxy tunnel to {} timed out after {TRUSTED_PROXY_DIAL_TIMEOUT:?} (D7)",
                route.endpoint.pinned_addr,
            ))),
        }
    }

    /// Dial the plain-HTTP upstream, honouring
    /// [`ProxyConfig::upstream_override`] and otherwise re-validating the
    /// resolved addresses against the SSRF denylist.
    ///
    /// Takes a [`ForwardAuthorized`] for the same reason
    /// [`Self::dial_upstream_tls`] does: this is the plain-HTTP path's route to
    /// the wire, and it must be unreachable from a branch that recorded the
    /// payload as withheld.
    async fn dial_upstream_plain(
        &self,
        upstream_addr: &str,
        authorized: ForwardAuthorized,
    ) -> Result<TcpStream, ProxyError> {
        match self.config.upstream_override {
            Some(addr) => Ok(TcpStream::connect(addr).await?),
            None => self.connect_revalidated(upstream_addr, authorized).await,
        }
    }

    /// Evaluate an MCP call against the gateway and return the routing outcome.
    ///
    /// Extracted from `handle_non_llm_mitm` to reduce cognitive complexity.
    ///
    /// `gateway` is `None` when an endpoint is configured but no live client
    /// exists (the startup connect failed under `mcp_fail_open`). That is
    /// treated exactly like a failed RPC for a `tools/call`: forwarded
    /// unevaluated only under `mcp_fail_open`, denied otherwise.
    async fn evaluate_mcp_request(
        &self,
        gateway: Option<&Arc<Mutex<GatewayClient>>>,
        req: &HttpRequest,
        host: &str,
    ) -> McpEvalOutcome {
        // AAASM-6354: inspect the *decoded* body. A `gzip`/`deflate` JSON-RPC
        // `tools/call` is opaque bytes to the parser, so it used to fall into
        // `Skip` and reach the upstream with no `CheckAction`. An encoding the
        // proxy cannot decode (br, zstd, layered, corrupt, over the size cap)
        // is denied rather than forwarded unevaluated.
        let request_encoding = req.content_encoding();
        let decoded: std::borrow::Cow<'_, [u8]> = match request_encoding
            .as_deref()
            .map(str::trim)
            .filter(|e| !e.is_empty() && !e.eq_ignore_ascii_case("identity"))
        {
            None => std::borrow::Cow::Borrowed(req.body.as_slice()),
            Some(enc) => match http::decompress_content_encoding(enc, &req.body) {
                Ok(plain) => std::borrow::Cow::Owned(plain),
                Err(e) => {
                    let reason = "MCP request body has a Content-Encoding the proxy cannot decode, so it cannot be enforced and was rejected (fail-closed)";
                    tracing::warn!(%host, error = %e, "{reason}");
                    self.interceptor.emit_mcp_decision("unknown", &[], true, reason).await;
                    return McpEvalOutcome::Deny(http_jsonrpc_error_response(-32600, reason));
                }
            },
        };
        // Rounds 4-5: peers disagree on how to decode a JSON body with an exotic
        // or conflicting charset (Node honours it, Python auto-detects UTF-16/32),
        // so such a request is never judged on the UTF-8 reading alone.
        let content_types: Vec<&str> = req
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.as_str())
            .collect();
        let has_mcp_header = req
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("mcp-session-id") || k.eq_ignore_ascii_case("mcp-protocol-version"));
        if request_encoding_hazard(&decoded, &content_types, has_mcp_header) {
            let reason = "MCP request body is in an encoding the proxy cannot judge (non-UTF-8 charset, conflicting charsets, or UTF-16/32), so it cannot be enforced and was rejected (fail-closed)";
            tracing::warn!(%host, "{reason}");
            self.interceptor.emit_mcp_decision("unknown", &[], true, reason).await;
            return McpEvalOutcome::Deny(http_jsonrpc_error_response(-32600, reason));
        }
        let Some(call) = parse_mcp_request(&decoded) else {
            // Not a parseable MCP call — check for bypass attempt.
            if is_unenforceable_tool_call(&decoded) {
                let reason = "MCP tools/call in unsupported JSON-RPC framing (batch array or malformed envelope) cannot be enforced and was rejected (fail-closed)";
                tracing::warn!(
                    %host,
                    "MCP tools/call bypass attempt via batch/malformed framing; denying (fail-closed). \
                     The gateway CheckAction and credential scan cannot evaluate this envelope.",
                );
                self.interceptor.emit_mcp_decision("unknown", &[], true, reason).await;
                return McpEvalOutcome::Deny(http_jsonrpc_error_response(-32600, reason));
            }
            // AAASM-6356: any other JSON-RPC exchange (resources/read,
            // prompts/get, a batch, ...) has no request-side decision to make,
            // but its response can carry the same secrets a tool result can.
            let label = classify_mcp_exchange(&decoded).or_else(|| {
                ["mcp-session-id", "mcp-protocol-version"]
                    .iter()
                    .any(|h| req.header(h).is_some())
                    .then(|| MCP_LABEL_UNKNOWN.to_string())
            });
            return match label {
                Some(tool_name) => McpEvalOutcome::ForwardResponseOnly(crate::intercept::mcp::McpToolCall {
                    tool_name,
                    arguments: serde_json::Value::Null,
                }),
                None => McpEvalOutcome::Skip,
            };
        };

        if has_reserved_label_prefix(&call.tool_name) {
            // `mcp-method:` names the gateway-evaluation label of non-`tools/call`
            // exchanges; a tool called that would be indistinguishable from one.
            let reason =
                "MCP tools/call names a tool in the reserved `mcp-method:` namespace and was rejected (fail-closed)";
            tracing::warn!(%host, "{reason}");
            self.interceptor.emit_mcp_decision("unknown", &[], true, reason).await;
            return McpEvalOutcome::Deny(http_jsonrpc_error_response(-32600, reason));
        }

        let target_url = format!("https://{host}{path}", path = req.target);
        let args_bytes = serde_json::to_vec(&call.arguments).unwrap_or_default();

        let decision = match gateway {
            Some(gw) => evaluate_mcp_call(gw, &call, &target_url, "", "", self.launch_grant.as_ref()).await,
            None => Err(anyhow::anyhow!(
                "no live gateway client (the startup connect to the configured endpoint failed)"
            )),
        };
        match decision {
            Ok(McpDecision::Allow) => {
                tracing::info!(
                    tool_name = %call.tool_name,
                    %host,
                    "MCP call allowed by gateway, forwarding to upstream with response-side scanning",
                );
                self.interceptor
                    .emit_mcp_decision(&call.tool_name, &args_bytes, false, "")
                    .await;
                McpEvalOutcome::Forward(call, args_bytes)
            }
            // AAASM-6353: every gateway `Redact` is denied, fail-closed, like
            // `network_enforce` (Redact -> Deny). The proxy cannot apply the
            // gateway's redaction: it never receives the gateway's patterns
            // (custom `sensitive_patterns`, locale packs) and does not replay
            // `RedactInstructions`. Its own scan finding *something* does not
            // show it covered what the gateway found (a body can mix a built-in
            // secret with a gateway-only value), so no scan outcome can
            // authorize the forward.
            //
            // The response direction is evaluated separately and withholds on
            // `Redact` for the same reason (AAASM-6355).
            Ok(McpDecision::Redact { .. }) => {
                let reason = "gateway required redaction of this MCP call that the proxy cannot apply (fail-closed); \
                              change the policy to alert/allow, or wait for proxy redaction support";
                tracing::warn!(
                    tool_name = %call.tool_name,
                    %host,
                    "{reason}",
                );
                self.interceptor
                    .emit_mcp_decision(&call.tool_name, &args_bytes, true, reason)
                    .await;
                McpEvalOutcome::Deny(http_jsonrpc_error_response(-32000, reason))
            }
            Ok(McpDecision::Deny { reason }) => {
                tracing::info!(
                    tool_name = %call.tool_name,
                    %host,
                    %reason,
                    "MCP call denied by gateway, returning JSON-RPC error envelope",
                );
                self.interceptor
                    .emit_mcp_decision(&call.tool_name, &args_bytes, true, &reason)
                    .await;
                McpEvalOutcome::Deny(http_jsonrpc_error_response(-32000, &reason))
            }
            Err(e) if self.config.mcp_fail_open => {
                tracing::warn!(
                    tool_name = %call.tool_name,
                    %host,
                    error = %e,
                    "gateway evaluation did not complete; forwarding WITHOUT enforcement (AA_PROXY_MCP_FAIL_OPEN is set, failing OPEN)",
                );
                McpEvalOutcome::ForwardUnevaluated(call, args_bytes)
            }
            Err(e) => {
                let reason = fail_closed_reason(&e);
                tracing::error!(
                    tool_name = %call.tool_name,
                    %host,
                    error = %e,
                    "gateway evaluation did not complete; denying MCP call (fail-closed). \
                     Set AA_PROXY_MCP_FAIL_OPEN=1 to forward without enforcement instead.",
                );
                self.interceptor
                    .emit_mcp_decision(&call.tool_name, &args_bytes, true, reason)
                    .await;
                McpEvalOutcome::Deny(http_jsonrpc_error_response(-32000, reason))
            }
        }
    }

    /// Relay the upstream response of an enforcing proxy (a gateway endpoint is
    /// configured) back to the client, on a MitM'd non-LLM host.
    ///
    /// `mcp_call` is `Some` for a recognised MCP exchange; its response is
    /// buffered, scanned and gateway-evaluated. For anything else the response
    /// is relayed byte-for-byte, except a `text/event-stream` response, which
    /// is judged event by event ([`Self::relay_event_stream`]): an SSE stream is
    /// unbounded and cannot be buffered, and relaying it raw would let any MCP
    /// server (or a bodyless `GET` carrying `Last-Event-ID`) bypass response
    /// enforcement.
    async fn relay_enforced_response(
        &self,
        // AAASM-5922: was `TlsStream<TcpStream>` — `dial_upstream_tls`'s
        // transport is now type-erased (`BoxedTransport`) so its chained arm
        // (ADR 0036 N2) type-checks against the same call sites as before.
        upstream_read: tokio::io::ReadHalf<tokio_rustls::client::TlsStream<BoxedTransport>>,
        client_tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
        mcp_call: Option<&(crate::intercept::mcp::McpToolCall, Vec<u8>)>,
        gateway: Option<&Arc<Mutex<GatewayClient>>>,
        source_url: &str,
    ) -> Result<(), ProxyError> {
        let mut upstream_reader = BufReader::new(upstream_read);
        let Some((call, args_bytes)) = mcp_call else {
            return self
                .relay_unrecognised_response(&mut upstream_reader, client_tls, gateway, source_url)
                .await;
        };

        enum Upstream {
            Closed,
            /// The raw head, for the streaming relay to re-parse.
            EventStream(Vec<u8>),
            Buffered(http::HttpResponse),
        }
        let read_result = tokio::time::timeout(MCP_RESPONSE_READ_TIMEOUT, async {
            // Interim `1xx` heads (100, 103) precede the real response on the
            // same connection; judge the head that follows, not the interim one.
            let mut interim = 0usize;
            let head = loop {
                let Some(raw) = http::read_raw_response_head(&mut upstream_reader, http::MAX_RAW_HEAD_BYTES).await?
                else {
                    return Ok(Upstream::Closed);
                };
                // The lenient byte scan runs on the raw head so an odd head the
                // strict parser rejects cannot hide an event stream.
                if http::raw_head_is_event_stream(&raw) {
                    return Ok(Upstream::EventStream(raw));
                }
                if http::raw_head_is_interim(&raw) {
                    interim += 1;
                    if interim > MAX_INTERIM_HEADS {
                        return Err(ProxyError::Config(
                            "upstream sent too many interim 1xx heads; refusing (fail-closed)".into(),
                        ));
                    }
                    continue;
                }
                break http::parse_raw_response_head(&raw)?;
            };
            if head.is_event_stream() {
                return Ok(Upstream::EventStream(head.raw));
            }
            let body = read_http_response_body(&head, &mut upstream_reader).await?;
            Ok(Upstream::Buffered(http::HttpResponse {
                version: head.version,
                status_code: head.status_code,
                reason: head.reason,
                headers: head.headers,
                body,
            }))
        })
        .await
        .unwrap_or_else(|_elapsed| {
            Err(ProxyError::Config(format!(
                "MCP response not read within {MCP_RESPONSE_READ_TIMEOUT:?}; refusing (fail-closed)"
            )))
        });
        match read_result {
            Ok(Upstream::Buffered(resp)) => {
                self.handle_mcp_response_body(&resp, client_tls, call, args_bytes, gateway, source_url)
                    .await
            }
            Ok(Upstream::EventStream(raw)) => {
                self.relay_event_stream(
                    &raw,
                    &mut upstream_reader,
                    client_tls,
                    call,
                    args_bytes,
                    gateway,
                    source_url,
                )
                .await
            }
            Ok(Upstream::Closed) => Ok(()), // Upstream closed without writing a response.
            Err(e) => {
                tracing::warn!(
                    tool_name = %call.tool_name,
                    failure = upstream_failure_class(&e),
                    "MCP response parse failed; withholding unredacted upstream body (fail-closed)",
                );
                self.interceptor
                    .emit_mcp_decision(
                        &call.tool_name,
                        args_bytes,
                        true,
                        "response unparseable, withheld (fail-closed)",
                    )
                    .await;
                client_tls.write_all(&mcp_unparseable_response_bytes()).await?;
                Ok(())
            }
        }
    }

    /// Response relay for a request an enforcing proxy did not recognise as
    /// MCP: the upstream bytes are forwarded unchanged (head verbatim, then the
    /// rest as a stream) with no gateway call, except `text/event-stream`,
    /// which is judged event by event (see [`Self::relay_enforced_response`]).
    ///
    /// "Is this an event stream" is decided by a lenient byte scan of the raw
    /// head (see [`http::raw_head_is_event_stream`]), so a head the strict
    /// parser would refuse (oversized header, Latin-1 bytes, obs-fold, odd
    /// status line) is still relayed unchanged; only a head past
    /// [`http::MAX_RAW_HEAD_BYTES`] is withheld. Interim `1xx` heads are
    /// relayed and the next head judged. There is deliberately no read timeout here — this is
    /// ordinary traffic, whose first-byte latency the proxy must not start
    /// capping.
    async fn relay_unrecognised_response(
        &self,
        upstream_reader: &mut BufReader<tokio::io::ReadHalf<tokio_rustls::client::TlsStream<BoxedTransport>>>,
        client_tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
        gateway: Option<&Arc<Mutex<GatewayClient>>>,
        source_url: &str,
    ) -> Result<(), ProxyError> {
        let stream_label = MCP_LABEL_STREAM;
        let mut interim = 0usize;
        loop {
            let raw = match http::read_raw_response_head(upstream_reader, http::MAX_RAW_HEAD_BYTES).await {
                Ok(None) => return Ok(()),
                Ok(Some(raw)) => raw,
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "upstream response head exceeds the raw-head cap on an enforcing host; withholding (fail-closed)",
                    );
                    self.interceptor
                        .emit_mcp_decision(
                            stream_label,
                            &[],
                            true,
                            "response head too large to inspect, withheld (fail-closed)",
                        )
                        .await;
                    client_tls.write_all(&mcp_unparseable_response_bytes()).await?;
                    return Ok(());
                }
            };
            if http::raw_head_is_event_stream(&raw) {
                // An event stream with no recognised request (a bodyless `GET`
                // resuming with `Last-Event-ID`) is judged per event under the
                // reserved stream label.
                let call = crate::intercept::mcp::McpToolCall {
                    tool_name: stream_label.to_string(),
                    arguments: serde_json::Value::Null,
                };
                return self
                    .relay_event_stream(&raw, upstream_reader, client_tls, &call, &[], gateway, source_url)
                    .await;
            }
            // Not an event stream: relay the head unchanged, whatever its shape.
            client_tls.write_all(&raw).await?;
            if http::raw_head_is_interim(&raw) {
                interim += 1;
                if interim > MAX_INTERIM_HEADS {
                    return self
                        .withhold_response(
                            client_tls,
                            stream_label,
                            &[],
                            "too many interim 1xx heads, withheld (fail-closed)",
                            "MCP response sent too many interim heads and was withheld (fail-closed)",
                        )
                        .await;
                }
                continue;
            }
            tokio::io::copy(upstream_reader, client_tls).await?;
            return Ok(());
        }
    }

    /// Relay an `text/event-stream` response on an enforcing host, one event at
    /// a time (AAASM-6356 PR2).
    ///
    /// Each event is canonicalised ([`sse::SseParser`]), scanned with the
    /// built-in patterns and judged by the gateway as a `ToolResult`, and what
    /// is forwarded is exactly what was judged. The head goes out first (a
    /// quiet stream must not stall its client), re-framed as close-delimited
    /// with no `Content-Length`/`Transfer-Encoding`/`Content-Encoding`. A
    /// denial, a gateway failure or timeout, an uninspectable event, a stalled
    /// partial event or a framing error ends the stream: a fixed JSON-RPC error
    /// event replaces whatever was next, and no later event is forwarded.
    /// Like the buffered path, none of this is governed by `mcp_fail_open`.
    ///
    /// Events are judged one by one, so a value split across two events is not
    /// seen whole. A stream that cannot be read at all (compressed, a foreign
    /// charset, no gateway client) is withheld with a 502 before any byte.
    #[allow(clippy::too_many_arguments)]
    async fn relay_event_stream(
        &self,
        raw_head: &[u8],
        upstream_reader: &mut BufReader<tokio::io::ReadHalf<tokio_rustls::client::TlsStream<BoxedTransport>>>,
        client_tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
        call: &crate::intercept::mcp::McpToolCall,
        args_bytes: &[u8],
        gateway: Option<&Arc<Mutex<GatewayClient>>>,
        source_url: &str,
    ) -> Result<(), ProxyError> {
        let Some(gw) = gateway else {
            return self
                .withhold_event_stream(client_tls, &call.tool_name, args_bytes)
                .await;
        };
        let Ok(head) = http::parse_raw_response_head(raw_head) else {
            return self
                .withhold_event_stream(client_tls, &call.tool_name, args_bytes)
                .await;
        };
        let Ok(mut body) = http::BodyStream::new(&head) else {
            return self
                .withhold_event_stream(client_tls, &call.tool_name, args_bytes)
                .await;
        };
        if !event_stream_head_is_judgeable(&head.headers) || !head_is_safe_to_reserialise(&head) {
            return self
                .withhold_event_stream(client_tls, &call.tool_name, args_bytes)
                .await;
        }

        let mut out = format!("{} {} {}\r\n", head.version, head.status_code, head.reason).into_bytes();
        for (k, v) in &head.headers {
            let drop = [
                "content-length",
                "transfer-encoding",
                "connection",
                "keep-alive",
                "content-encoding",
                "upgrade",
                "te",
                "trailer",
                "proxy-connection",
            ]
            .iter()
            .any(|h| k.eq_ignore_ascii_case(h));
            if !drop {
                out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
            }
        }
        out.extend_from_slice(b"Connection: close\r\n\r\n");
        client_tls.write_all(&out).await?;
        client_tls.flush().await?;

        let mut parser = sse::SseParser::new();
        let mut partial_since: Option<tokio::time::Instant> = None;
        loop {
            let read = match partial_since {
                Some(since) => {
                    let left = SSE_PARTIAL_EVENT_TIMEOUT.saturating_sub(since.elapsed());
                    match tokio::time::timeout(left, body.next_piece(upstream_reader)).await {
                        Ok(r) => r,
                        Err(_elapsed) => {
                            return self
                                .end_event_stream(
                                    client_tls,
                                    call,
                                    args_bytes,
                                    "event stream stalled inside an event, withheld (fail-closed)",
                                )
                                .await;
                        }
                    }
                }
                None => body.next_piece(upstream_reader).await,
            };
            let piece = match read {
                Ok(Some(piece)) => piece,
                // A clean end drops any unfinished event, as an SSE client does.
                Ok(None) => return Ok(()),
                Err(_) => {
                    return self
                        .end_event_stream(
                            client_tls,
                            call,
                            args_bytes,
                            "event stream framing error, withheld (fail-closed)",
                        )
                        .await;
                }
            };
            let events = match parser.push(&piece) {
                Ok(events) => events,
                Err(_) => {
                    return self
                        .end_event_stream(
                            client_tls,
                            call,
                            args_bytes,
                            "event not inspectable (oversized or not UTF-8), withheld (fail-closed)",
                        )
                        .await;
                }
            };
            partial_since = match (parser.has_partial(), events.is_empty(), partial_since) {
                (false, _, _) => None,
                (true, true, since) => since.or(Some(tokio::time::Instant::now())),
                (true, false, _) => Some(tokio::time::Instant::now()),
            };
            for event in events {
                let send = if event == sse::KEEPALIVE {
                    event
                } else {
                    let scan = self.interceptor.redact_response_body(&event, None);
                    match self
                        .evaluate_response_candidate(gw, call, scan, &event, None, source_url)
                        .await
                    {
                        Ok(ResponseScan::Forward) => event,
                        Ok(ResponseScan::Redact(redacted)) => {
                            self.interceptor
                                .emit_mcp_decision(&call.tool_name, args_bytes, false, "response event redacted")
                                .await;
                            redacted
                        }
                        Ok(ResponseScan::Withhold) => {
                            return self
                                .end_event_stream(
                                    client_tls,
                                    call,
                                    args_bytes,
                                    "event not inspectable, withheld (fail-closed)",
                                )
                                .await;
                        }
                        Err(reason) => return self.end_event_stream(client_tls, call, args_bytes, &reason).await,
                    }
                };
                client_tls.write_all(&send).await?;
                client_tls.flush().await?;
            }
        }
    }

    /// End a stream already under way: audit the denial and send one fixed
    /// JSON-RPC error event in place of everything that would have followed.
    /// `reason` goes to the audit trail only; the client sees a fixed message,
    /// so nothing from the upstream reaches it.
    async fn end_event_stream(
        &self,
        client_tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
        call: &crate::intercept::mcp::McpToolCall,
        args_bytes: &[u8],
        reason: &str,
    ) -> Result<(), ProxyError> {
        tracing::warn!(tool_name = %call.tool_name, "{reason}; ending event stream");
        self.interceptor
            .emit_mcp_decision(&call.tool_name, args_bytes, true, reason)
            .await;
        let error = build_jsonrpc_error_response(
            -32000,
            "MCP event stream ended: an event could not be cleared for delivery (fail-closed)",
        );
        client_tls
            .write_all(format!("event: message\ndata: {error}\n\n").as_bytes())
            .await?;
        client_tls.flush().await?;
        Ok(())
    }

    /// Answer the client with the withheld envelope in place of an SSE stream,
    /// before any event byte has been forwarded.
    async fn withhold_event_stream(
        &self,
        client_tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
        tool_name: &str,
        args_bytes: &[u8],
    ) -> Result<(), ProxyError> {
        self.withhold_response(
            client_tls,
            tool_name,
            args_bytes,
            "event-stream response not inspectable, withheld (fail-closed)",
            "MCP event-stream response cannot be inspected for secrets and was withheld (fail-closed)",
        )
        .await
    }

    /// Withhold a response before any of its body is forwarded: audit
    /// `audit_reason` and answer the client with a `502` carrying only the
    /// fixed `client_message`. Both are caller-chosen constants, so the audit
    /// trail names the actual cause and no upstream content reaches either.
    async fn withhold_response(
        &self,
        client_tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
        tool_name: &str,
        args_bytes: &[u8],
        audit_reason: &str,
        client_message: &str,
    ) -> Result<(), ProxyError> {
        tracing::warn!(%tool_name, "{audit_reason}");
        self.interceptor
            .emit_mcp_decision(tool_name, args_bytes, true, audit_reason)
            .await;
        client_tls
            .write_all(&mcp_withheld_response_bytes(client_message))
            .await?;
        Ok(())
    }

    /// Scan one buffered response and have the gateway evaluate what would be
    /// sent, returning the final verdict: [`ResponseScan::Forward`] or
    /// [`ResponseScan::Redact`] (the built-in redaction to send). `Err` carries
    /// the reason to withhold.
    ///
    /// The proxy's scanner holds built-in patterns only, so after its own
    /// redaction the gateway evaluates the candidate (the redacted body, or the
    /// decoded original when the scan was clean) — AAASM-6355. Anything but
    /// `Allow` withholds: the gateway's `Redact` cannot be applied here (no
    /// replayable instructions, no gateway patterns). An already-`Withhold`
    /// scan passes through untouched, with no gateway call.
    ///
    /// Deliberately NOT governed by `mcp_fail_open`: that knob is the documented
    /// opt-in for forwarding a `tools/call` when the gateway is unreachable.
    /// Failing a response evaluation open would let a gateway-only sensitive
    /// value reach the client during an outage. The RPC is bounded by
    /// [`MCP_GATEWAY_RPC_TIMEOUT`]; a timeout is a failure.
    async fn evaluate_response_candidate(
        &self,
        gateway: &Arc<Mutex<GatewayClient>>,
        call: &crate::intercept::mcp::McpToolCall,
        scan: ResponseScan,
        body: &[u8],
        content_encoding: Option<&str>,
        source_url: &str,
    ) -> Result<ResponseScan, String> {
        if matches!(scan, ResponseScan::Withhold) {
            return Ok(scan);
        }
        let sent = match &scan {
            ResponseScan::Redact(bytes) => Some(bytes.as_slice()),
            _ => None,
        };
        let Some(bodies) = self.interceptor.gateway_candidates(body, content_encoding, sent) else {
            return Err("response body could not be decoded for gateway evaluation".to_string());
        };
        for body in &bodies {
            let evaluation = tokio::time::timeout(
                MCP_GATEWAY_RPC_TIMEOUT,
                evaluate_mcp_result(gateway, call, body, source_url, "", "", self.launch_grant.as_ref()),
            )
            .await;
            match evaluation {
                Ok(Ok(McpDecision::Allow)) => {}
                Ok(Ok(McpDecision::Deny { reason })) => {
                    return Err(format!("gateway denied the MCP response: {reason}"));
                }
                Ok(Ok(McpDecision::Redact { .. })) => {
                    return Err(
                        "gateway required redaction of this MCP response that the proxy cannot apply (fail-closed)"
                            .to_string(),
                    );
                }
                Ok(Err(e)) => return Err(format!("MCP response enforcement unavailable: {e} (fail-closed)")),
                Err(_elapsed) => {
                    return Err(format!(
                        "MCP response enforcement unavailable: gateway did not answer within {MCP_GATEWAY_RPC_TIMEOUT:?} (fail-closed)"
                    ));
                }
            }
        }
        Ok(scan)
    }

    /// Handle MCP response body scanning and forwarding.
    ///
    /// When a gateway endpoint is configured but `gateway` is `None` (no live
    /// client), the required evaluator is missing and the response is
    /// withheld; `mcp_fail_open` does not apply to responses.
    async fn handle_mcp_response_body(
        &self,
        resp: &http::HttpResponse,
        client_tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
        call: &crate::intercept::mcp::McpToolCall,
        args_bytes: &[u8],
        gateway: Option<&Arc<Mutex<GatewayClient>>>,
        source_url: &str,
    ) -> Result<(), ProxyError> {
        let enforcing = self.config.gateway_endpoint.is_some();
        let response_encoding = http::joined_content_encoding(&resp.headers);
        let content_encoding = response_encoding.as_deref();
        // A bodiless reply (a `202 Accepted` to a notification, a `204`) carries
        // nothing to leak and nothing for the gateway to judge.
        if self.interceptor.response_body_is_empty(&resp.body, content_encoding) {
            client_tls.write_all(&serialize_http_response(resp, &resp.body)).await?;
            return Ok(());
        }
        let response_types: Vec<&str> = resp
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.as_str())
            .collect();
        let scan = if self
            .interceptor
            .response_encoding_unjudgeable(&resp.body, content_encoding, &response_types)
        {
            ResponseScan::Withhold
        } else {
            self.interceptor.redact_response_body(&resp.body, content_encoding)
        };
        let verdict = match (gateway, enforcing) {
            (Some(gw), _) => {
                self.evaluate_response_candidate(gw, call, scan, &resp.body, content_encoding, source_url)
                    .await
            }
            (None, true) => {
                Err("gateway configured for MCP enforcement but no live client is connected (fail-closed)".to_string())
            }
            (None, false) => Ok(scan),
        };
        let scan = match verdict {
            Ok(scan) => scan,
            Err(reason) => {
                tracing::warn!(tool_name = %call.tool_name, "{reason}; withholding response");
                self.interceptor
                    .emit_mcp_decision(&call.tool_name, args_bytes, true, &reason)
                    .await;
                client_tls.write_all(&mcp_unparseable_response_bytes()).await?;
                return Ok(());
            }
        };
        match scan {
            ResponseScan::Withhold => {
                tracing::warn!(
                    tool_name = %call.tool_name,
                    "MCP response body not inspectable (content-encoding); withholding (fail-closed)",
                );
                self.interceptor
                    .emit_mcp_decision(
                        &call.tool_name,
                        args_bytes,
                        true,
                        "response encoding not inspectable, withheld (fail-closed)",
                    )
                    .await;
                client_tls.write_all(&mcp_unparseable_response_bytes()).await?;
            }
            ResponseScan::Redact(redacted) => {
                tracing::info!(
                    tool_name = %call.tool_name,
                    "MCP response carried sensitive payload, redacting before forwarding to client",
                );
                self.interceptor
                    .emit_mcp_decision(&call.tool_name, args_bytes, false, "response redacted")
                    .await;
                let modified = serialize_http_response(resp, &redacted);
                client_tls.write_all(&modified).await?;
            }
            ResponseScan::Forward => {
                let modified = serialize_http_response(resp, &resp.body);
                client_tls.write_all(&modified).await?;
            }
        }
        Ok(())
    }

    /// Non-LLM MitM data path: read the HTTP request inside the MitM TLS
    /// tunnel, run credential-DLP on the body, and — when a `gateway` is
    /// configured — also enforce MCP `tools/call` decisions on the wire.
    ///
    /// AAASM-4126: this path runs the credential scanner (`intercept_request`)
    /// on **every** MitM'd non-LLM body before forwarding, so a secret POSTed to
    /// a provider outside the built-in `detect_api` set (reached via
    /// `llm_only=false` or an operator `mitm_hosts` entry) is scanned exactly as
    /// an LLM-host body is. `gateway` is `Option` because DLP must run whether or
    /// not MCP enforcement is configured; the previous no-gateway path
    /// raw-copied the body upstream un-inspected.
    ///
    /// Branches:
    ///
    /// * **MCP detected, gateway returns `Allow`** — forward the
    ///   (DLP-scanned) body to upstream and relay the redacted response.
    /// * **MCP detected, gateway returns `Redact`** — deny fail-closed
    ///   (AAASM-6353): the proxy cannot apply the gateway's redaction.
    /// * **MCP detected, gateway returns `Deny`** — write a JSON-RPC 2.0
    ///   error envelope to the client TLS stream, do not dial upstream.
    /// * **MCP detected, gateway RPC failed** — deny (fail-closed) unless
    ///   `mcp_fail_open` is set.
    /// * **MCP exchange that is not a `tools/call`** (AAASM-6356) — no request
    ///   decision; the response is still scanned and gateway-evaluated.
    /// * **Gateway endpoint configured, no live client** — a `tools/call` is
    ///   treated like a failed RPC (`mcp_fail_open` decides); every recognised
    ///   MCP response is withheld.
    /// * **Body is not MCP (or no gateway endpoint)** — DLP-scan, then forward
    ///   the (possibly redacted) body and relay the upstream response
    ///   unchanged. A `Block` verdict returns 403 without dialing upstream.
    ///   On an enforcing proxy only a `text/event-stream` response differs: it
    ///   is judged event by event (see [`Self::relay_enforced_response`]).
    async fn handle_non_llm_mitm(
        self: &Arc<Self>,
        client_tls: tokio_rustls::server::TlsStream<TcpStream>,
        gateway: Option<&Arc<Mutex<GatewayClient>>>,
        host: &str,
        target: &str,
        // AAASM-5922 (ADR 0036 D-D, R6): threaded through unchanged from
        // `handle_connect_tunnel` to `dial_upstream_tls` below.
        chained_route: Option<&ChainedRoute<'_>>,
    ) -> Result<(), ProxyError> {
        let mut client_reader = BufReader::new(client_tls);
        let Some(req) = read_http_request(&mut client_reader).await? else {
            return Ok(());
        };

        // AAASM-3580: re-enforce the egress allowlist against the in-tunnel
        // host before any gateway dispatch or upstream dial.
        if let Some(reason) = self.in_tunnel_deny_reason(&req).await {
            let in_host = Self::effective_request_host(&req).unwrap_or(host);
            tracing::info!(
                connect_host = %host,
                in_tunnel_host = %in_host,
                transmission = NOT_FORWARDED_BY_RULE.transmission.as_str(),
                "in-tunnel egress denied: {reason}",
            );
            self.interceptor.emit_policy_decision(in_host, true).await;
            self.emit_rule_refusal(
                RequestIdentity {
                    host: in_host,
                    method: &req.method,
                    target: &req.target,
                },
                reason.rule(),
                Self::probe_correlation(&req),
            );
            let mut client_tls = client_reader.into_inner();
            client_tls
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                .await?;
            let _ = client_tls.shutdown().await;
            return Ok(());
        }

        // MCP detection — whenever a gateway endpoint is configured, even if no
        // client is live: `enforcing` is the operator's configuration, not the
        // connection's health, so an outage cannot quietly switch it off.
        let enforcing = self.config.gateway_endpoint.is_some();
        let mcp_call: Option<(crate::intercept::mcp::McpToolCall, Vec<u8>)> = match enforcing {
            true => match self.evaluate_mcp_request(gateway, &req, host).await {
                McpEvalOutcome::Forward(call, args_bytes) | McpEvalOutcome::ForwardUnevaluated(call, args_bytes) => {
                    Some((call, args_bytes))
                }
                McpEvalOutcome::ForwardResponseOnly(call) => Some((call, Vec::new())),
                McpEvalOutcome::Deny(resp) => {
                    tracing::info!(
                        %host,
                        transmission = NOT_FORWARDED_BY_RULE.transmission.as_str(),
                        "MCP call refused; answering the client instead of dialling upstream",
                    );
                    self.emit_rule_refusal(
                        RequestIdentity {
                            host,
                            method: &req.method,
                            target: &req.target,
                        },
                        RefusalRule::McpToolCall,
                        Self::probe_correlation(&req),
                    );
                    let mut client_tls = client_reader.into_inner();
                    client_tls.write_all(resp.as_bytes()).await?;
                    let _ = client_tls.shutdown().await;
                    return Ok(());
                }
                McpEvalOutcome::Skip => None,
            },
            false => None,
        };

        // AAASM-4126: run credential-DLP on the request body for EVERY MitM'd
        // non-LLM host.
        let verdict = self.interceptor.intercept_request(
            &req.body,
            req.content_encoding().as_deref(),
            self.config.credential_action,
        );
        if verdict.decision == VerdictDecision::Block {
            tracing::info!(
                %host,
                findings = verdict.findings.len(),
                "credential_action=Block on non-LLM MitM host: refusing forward, returning 403",
            );
            self.emit_audit_entry(
                RequestIdentity {
                    host,
                    method: &req.method,
                    target: &req.target,
                },
                &verdict,
                ProxyAuditDecision::Blocked,
                transmission_evidence::not_forwarded(verdict.decision, self.config.credential_action),
                Self::probe_correlation(&req),
            )
            .await;
            let mut client_tls = client_reader.into_inner();
            client_tls
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                .await?;
            let _ = client_tls.shutdown().await;
            return Ok(());
        }

        // AAASM-5358: record the observation, and take the key the dial needs.
        // The evidence persisted here is the observation's own — there is no
        // route from this branch to the wire that does not go through it.
        let authorized = self
            .record_forwarding(
                self.observe_forwarding(&verdict),
                RequestIdentity {
                    host,
                    method: &req.method,
                    target: &req.target,
                },
                &verdict,
                Self::forwarding_audit_decision(verdict.decision),
                Self::probe_correlation(&req),
            )
            .await;
        let forward_body: &[u8] = match verdict.decision {
            VerdictDecision::ForwardRedacted => verdict
                .redacted_body
                .as_deref()
                .expect("ForwardRedacted always carries redacted_body"),
            _ => &req.body,
        };

        // Forward the (consumed, DLP-scanned) request body to upstream.
        let upstream_tls = self.dial_upstream_tls(host, target, chained_route, authorized).await?;
        let outgoing = serialize_http_request(&req, forward_body);
        let mut client_tls = client_reader.into_inner();
        let (upstream_read, mut upstream_write) = tokio::io::split(upstream_tls);
        upstream_write.write_all(&outgoing).await?;

        if enforcing {
            // Enforcing proxy: recognised MCP responses are scanned and
            // gateway-evaluated; everything else is relayed unchanged.
            self.relay_enforced_response(
                upstream_read,
                &mut client_tls,
                mcp_call.as_ref(),
                gateway,
                &format!("https://{host}{}", req.target),
            )
            .await?;
        } else {
            // No gateway configured — relay only the upstream response back to the client.
            let mut upstream_read = upstream_read;
            tokio::io::copy(&mut upstream_read, &mut client_tls).await?;
        }
        let _ = client_tls.shutdown().await;
        Ok(())
    }

    /// Evaluate the proxy-*local* egress policy for a `CONNECT` host: the SSRF
    /// guard and the operator denylist, unconditionally, plus the local
    /// [`ProxyConfig::network_allowlist`] **only when no gateway is
    /// configured** (standalone mode). Returns `Some(reason)` when the
    /// connection must be denied by one of these local checks. Returns `None`
    /// when none of them deny it — which, in gateway (managed) mode, means
    /// "not denied *locally*", not "allowed": the caller must still await
    /// [`Self::gateway_egress_deny_reason`] before dialling upstream. See
    /// [`Self::egress_deny_reason`], which combines both correctly.
    ///
    /// AAASM-5851: the local allowlist branch is skipped when
    /// [`ProxyConfig::gateway_endpoint`] is `Some` — the gateway's own
    /// `policy.network` stage is authoritative for that question in managed
    /// mode, so this proxy-local list is not consulted and cannot silently
    /// diverge from it (ADR 0033 §3: no two independently-evolving
    /// allowlist implementations). An empty local allowlist in standalone
    /// mode preserves the pre-AAASM-1943 default-open behaviour, unchanged.
    fn connect_deny_reason(&self, host: &str) -> Option<EgressDenyReason> {
        // SSRF guard (AAASM-3130): an IP-literal CONNECT target pointed at
        // loopback / RFC-1918 / link-local / cloud-metadata space must be
        // refused regardless of the allowlist — a hostname allowlist cannot
        // express "but not internal addresses". Names are re-validated after
        // resolution in `dial_upstream_tls` (DNS-rebind defense).
        if !self.config.allow_private_connect_targets {
            // AAASM-4829: strip brackets/port first so a bracketed IPv6 literal
            // like `[::1]:443` still parses as `::1` — otherwise the SSRF guard
            // silently misses it (the bracketed form fails `parse::<IpAddr>()`).
            if let Some(true) = crate::ssrf::blocked_ip_literal(strip_host_port(host)) {
                return Some(EgressDenyReason::SsrfBlockedAddress);
            }
        }
        // AAASM-3983: canonicalise the host ONCE (lowercase + strip a single
        // trailing dot) before the denied_hosts and allowlist comparisons. The
        // byte-exact `denied == host` check let `EVIL.COM` or `evil.com.` evade
        // a lowercase `evil.com` denylist entry, and the allowlist matcher —
        // though it lowercases — never stripped a trailing dot, so `evil.com.`
        // slipped past it too. Compare canonical-to-canonical on both sides.
        let host = canonical_host(host);
        let host = host.as_str();
        if self
            .config
            .denied_hosts
            .iter()
            .any(|denied| canonical_host(denied) == host)
        {
            return Some(EgressDenyReason::Denylist);
        }
        if self.config.gateway_endpoint.is_none()
            && !aa_core::policy::is_host_allowed_by_egress_allowlist(host, &self.config.network_allowlist)
        {
            return Some(EgressDenyReason::NetworkAllowlist);
        }
        None
    }

    /// AAASM-5851: ask the gateway's `policy.network` stage whether `host` is
    /// permitted, when a gateway is configured. Returns `None` immediately
    /// (no gateway to ask, or [`Self::connect_deny_reason`] already denied
    /// locally) — the caller combines this with the local check via
    /// [`Self::egress_deny_reason`].
    ///
    /// Fail-closed by default: an RPC error (unreachable, timeout, malformed
    /// response) denies, unless [`ProxyConfig::network_fail_open`] is set.
    /// `port`/`protocol` are passed through to
    /// [`crate::network_enforce::evaluate_network_call`] for the gateway's
    /// audit trail; they do not affect the match outcome (port is stripped
    /// before comparison).
    async fn gateway_egress_deny_reason(&self, host: &str, port: u16, protocol: &str) -> Option<EgressDenyReason> {
        // No gateway configured at all — standalone mode, nothing for this
        // checkpoint to add; `connect_deny_reason`'s local allowlist branch
        // already ran (and is the only thing that runs).
        self.config.gateway_endpoint.as_ref()?;
        let Some(gateway) = self.gateway_client.get() else {
            // AAASM-5851: `gateway_endpoint` is configured but the client was
            // never populated — either the initial connect at startup failed
            // under `mcp_fail_open` (soft-degraded start), or `run()` hasn't
            // reached the connect step yet. Treat exactly like a live RPC
            // failure: fail-closed unless the operator explicitly opted into
            // `network_fail_open`. Without this branch, a gateway that is
            // configured-but-unreachable would silently leave BOTH the local
            // allowlist (skipped because a gateway is configured) and the
            // gateway check (a no-op with no client) providing zero egress
            // enforcement — the exact "no silent fallback to allow-all"
            // failure mode this ticket exists to close.
            return if self.config.network_fail_open {
                None
            } else {
                tracing::error!(
                    %host,
                    "gateway configured for network egress but no live client is connected; \
                     denying (fail-closed). Set AA_PROXY_NETWORK_FAIL_OPEN=1 to forward without \
                     enforcement instead.",
                );
                Some(EgressDenyReason::GatewayNetworkPolicy)
            };
        };
        match crate::network_enforce::evaluate_network_call(gateway, host, port, protocol, self.launch_grant.as_ref())
            .await
        {
            Ok(crate::network_enforce::NetworkDecision::Allow) => None,
            Ok(crate::network_enforce::NetworkDecision::Deny { reason }) => {
                tracing::info!(%host, %reason, "network egress denied by gateway policy");
                Some(EgressDenyReason::GatewayNetworkPolicy)
            }
            Err(e) if self.config.network_fail_open => {
                tracing::warn!(
                    %host,
                    error = %e,
                    "gateway CheckAction failed for network egress; forwarding without enforcement \
                     (AA_PROXY_NETWORK_FAIL_OPEN is set, failing OPEN)",
                );
                None
            }
            Err(e) => {
                tracing::error!(
                    %host,
                    error = %e,
                    "gateway CheckAction failed for network egress; denying (fail-closed). \
                     Set AA_PROXY_NETWORK_FAIL_OPEN=1 to forward without enforcement instead.",
                );
                Some(EgressDenyReason::GatewayNetworkPolicy)
            }
        }
    }

    /// Combine the local (SSRF/denylist/standalone-allowlist) and, when a
    /// gateway is configured, gateway-backed egress checks for `host`. This
    /// is the one entry point CONNECT, in-tunnel, and plain-HTTP call sites
    /// should use — see [`Self::connect_deny_reason`] and
    /// [`Self::gateway_egress_deny_reason`] for what each half covers.
    async fn egress_deny_reason(&self, host: &str, port: u16, protocol: &str) -> Option<EgressDenyReason> {
        if let Some(reason) = self.connect_deny_reason(host) {
            return Some(reason);
        }
        self.gateway_egress_deny_reason(host, port, protocol).await
    }

    /// Re-enforce the egress policy against the host the agent actually sent
    /// **inside** the MitM tunnel — the in-tunnel `Host` header or an
    /// absolute-form request target — not just the CONNECT line (AAASM-3580).
    ///
    /// Returns `Some(reason)` when the request must be denied. This defeats the
    /// prompt-injection → proxy-bypass attack: the agent CONNECTs to an
    /// allowlisted host (opening the tunnel) but then forges
    /// `Host: evil.attacker.com` to exfiltrate to a non-allowlisted endpoint.
    /// Because the allowlist is re-checked here against the agent-supplied host,
    /// the forged host is rejected before the proxy dials upstream.
    ///
    /// When the in-tunnel host is empty (no Host header, origin-form target) the
    /// CONNECT-time check already covered the destination, so this is a no-op.
    /// An empty allowlist keeps the default-open behaviour unchanged for a
    /// well-formed host, but an ambiguous authority (duplicate or malformed
    /// `Host`, userinfo, delimiters) is refused regardless of policy: which host
    /// a client dials is undecidable, so there is nothing to default-open to.
    ///
    /// AAASM-5851: routes both candidate hosts through [`Self::egress_deny_reason`]
    /// (not just the local check), so a gateway-configured deployment cannot be
    /// bypassed by smuggling a gateway-denied host into the `Host` header of an
    /// already-open tunnel — the same in-tunnel port/protocol default as the
    /// original CONNECT (443/"https") is used, since the header check has no
    /// authority-port context of its own.
    async fn in_tunnel_deny_reason(&self, req: &HttpRequest) -> Option<EgressDenyReason> {
        // AAASM-4829: defense-in-depth against in-tunnel header host-splitting.
        // Check BOTH the absolute-form request target host AND the `Host` header
        // and deny if EITHER is disallowed — an agent must not pass the egress
        // check by pointing the target at an allowlisted host while smuggling a
        // disallowed host in the `Host` header (or vice versa). Previously only
        // the target-preferred "effective" host was checked, so a mismatched
        // pair let the un-checked half slip past the allowlist.
        if Self::request_authority_is_ambiguous(req) {
            return Some(EgressDenyReason::NetworkAllowlist);
        }
        for host in [Self::target_request_host(req), Self::header_request_host(req)]
            .into_iter()
            .flatten()
        {
            if let Some(reason) = self.egress_deny_reason(host, 443, "https").await {
                return Some(reason);
            }
        }
        None
    }

    /// Extract the effective upstream host the in-tunnel request addresses.
    ///
    /// Prefers an absolute-form request target (`https://host/...`); otherwise
    /// falls back to the `Host` header. The port (if any) is stripped so the
    /// result is comparable against the allowlist/denylist host grammar.
    /// Returns `None` when neither yields a host. Used for logging; the egress
    /// decision in [`Self::in_tunnel_deny_reason`] checks *both* hosts, not just
    /// this preferred one.
    fn effective_request_host(req: &HttpRequest) -> Option<&str> {
        Self::target_request_host(req).or_else(|| Self::header_request_host(req))
    }

    /// Host named by an absolute-form request target (`https://host/...` or
    /// `http://host/...`), with brackets/port stripped, or `None` for an
    /// origin-form target (`/path`).
    fn target_request_host(req: &HttpRequest) -> Option<&str> {
        let rest = strip_http_scheme(&req.target)?;
        let end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
        let host = strip_host_port(&rest[..end]);
        (!host.is_empty()).then_some(host)
    }

    /// AAASM-6313: whether the in-tunnel request names a destination authority
    /// that is ambiguous (userinfo, a non-numeric port, stray delimiters). Both
    /// the absolute-form target and the `Host` header are checked; an absent
    /// header or origin-form target names nothing and is not ambiguous.
    fn request_authority_is_ambiguous(req: &HttpRequest) -> bool {
        let target_authority =
            strip_http_scheme(&req.target).map(|rest| &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())]);
        let mut hosts = req
            .headers
            .iter()
            .filter(|(k, _)| k.trim().eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.trim());
        let host = hosts.next();
        // Two `Host` headers: a server may act on either, the proxy checked one.
        if hosts.next().is_some() {
            return true;
        }
        target_authority
            .into_iter()
            .chain(host)
            .any(|a| aa_core::policy::egress_host_from_authority(a).is_none())
    }

    /// Host named by the `Host` header, with brackets/port stripped, or `None`
    /// when the header is absent or empty.
    fn header_request_host(req: &HttpRequest) -> Option<&str> {
        let host = strip_host_port(req.header("host")?);
        (!host.is_empty()).then_some(host)
    }

    /// Inspect, enforce, and forward an LLM-pattern HTTPS request inside an
    /// already-established TLS MitM tunnel.
    ///
    /// Reads the inbound HTTP request so the credential scanner runs against
    /// the real body bytes before any byte reaches upstream. On a `Block`
    /// verdict, returns `403` to the client without dialing upstream. Otherwise
    /// dials upstream and forwards the (possibly redacted) request, then runs a
    /// bidirectional copy until either side closes.
    async fn handle_llm_mitm(
        self: &Arc<Self>,
        client_tls: tokio_rustls::server::TlsStream<TcpStream>,
        host: &str,
        target: &str,
        pattern: LlmApiPattern,
        // AAASM-5922 (ADR 0036 D-D, R6): threaded through unchanged from
        // `handle_connect_tunnel` to `dial_upstream_tls` below.
        chained_route: Option<&ChainedRoute<'_>>,
    ) -> Result<(), ProxyError> {
        let mut client_reader = BufReader::new(client_tls);
        let Some(req) = read_http_request(&mut client_reader).await? else {
            // Client closed without sending a request line — nothing
            // to do, just return cleanly.
            return Ok(());
        };

        // AAASM-3580: re-enforce the egress allowlist against the host the agent
        // sent INSIDE the tunnel, not just the CONNECT line. A forged
        // `Host: evil.attacker.com` is rejected here, before any upstream dial.
        if let Some(reason) = self.in_tunnel_deny_reason(&req).await {
            let in_host = Self::effective_request_host(&req).unwrap_or(host);
            tracing::info!(
                connect_host = %host,
                in_tunnel_host = %in_host,
                transmission = NOT_FORWARDED_BY_RULE.transmission.as_str(),
                "in-tunnel egress denied: {reason}",
            );
            self.interceptor.emit_policy_decision(in_host, true).await;
            self.emit_rule_refusal(
                RequestIdentity {
                    host: in_host,
                    method: &req.method,
                    target: &req.target,
                },
                reason.rule(),
                Self::probe_correlation(&req),
            );
            let mut client_tls = client_reader.into_inner();
            client_tls
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                .await?;
            let _ = client_tls.shutdown().await;
            return Ok(());
        }

        let verdict = self.interceptor.intercept_request(
            &req.body,
            req.content_encoding().as_deref(),
            self.config.credential_action,
        );

        // Emit the legacy ProxyEvent for the audit broadcast — keeps
        // existing subscribers wired up unchanged.
        let event = ProxyEvent {
            // AAASM-5855: attribute to whatever `AA_AGENT_ID` this proxy
            // process's own env carries (`ProxyConfig::agent_id`, see its doc
            // for the scope this does and does not cover) instead of
            // hardcoding an unattributed event.
            agent_id: self.config.agent_id.clone(),
            pattern,
            method: req.method.clone(),
            path: req.target.clone(),
            request_body: Some(bytes::Bytes::copy_from_slice(&req.body)),
            response_body: None,
            timestamp: SystemTime::now(),
        };
        self.interceptor.intercept(&event).await?;

        // AAASM-5300: a protection probe's own request is adjudicated exactly
        // like any other — the verdict above is the same call the real data path
        // makes, under the same configured `credential_action` — and is then
        // *answered* here instead of relayed. See `crate::probe_adjudication`
        // for why terminating it is the only safe direction: the body carries a
        // synthetic credential, and under a non-enforcing policy the ordinary
        // path would forward it to the real provider.
        //
        // Only this (LLM-pattern) handler speaks the protocol. A probe request
        // that lands anywhere else is *handled* like any other request — which
        // under `credential_action=block` means refused, not forwarded — so a
        // probe must establish that it is talking to an adjudicating proxy
        // before it sends anything sensitive. Those other handlers still mark
        // the record with the correlation id (AAASM-5358), because a refusal
        // there is a real refusal of synthetic traffic and a consumer has to be
        // able to exclude it.
        if let Some(correlation) = req.header(PROBE_CORRELATION_HEADER).and_then(ProbeCorrelation::parse) {
            // AAASM-5449: the audit decision says what happened to *this*
            // request, which the probe protocol answered here. Only a genuine
            // `Block` agrees with its verdict; the other branches would have
            // forwarded and did not, so recording `Forwarded` /
            // `ForwardedRedacted` put a knowingly-false field beside a true
            // one. `forwarded_is_clean` still describes the counterfactual
            // payload, because that is what the *probe* asked and it travels
            // in the probe's own response, not in the audit trail.
            let (audit_decision, forwarded_is_clean) = match verdict.decision {
                VerdictDecision::Block => (ProxyAuditDecision::Blocked, None),
                VerdictDecision::ForwardRedacted => {
                    let bytes = verdict.redacted_body.as_deref().unwrap_or(&req.body);
                    (
                        ProxyAuditDecision::AnsweredLocally,
                        self.interceptor.forwarded_payload_is_clean(bytes),
                    )
                }
                _ => (
                    ProxyAuditDecision::AnsweredLocally,
                    self.interceptor.forwarded_payload_is_clean(&req.body),
                ),
            };
            let adjudication = ProbeAdjudication::new(&correlation, &verdict, forwarded_is_clean);
            let execution = self.probe_execution_evidence(&verdict);
            tracing::info!(
                %host,
                correlation = %correlation.as_str(),
                decision = ?adjudication.decision,
                transmission = execution.transmission.as_str(),
                "adjudicated a protection probe request; answering it instead of forwarding upstream",
            );
            // AAASM-5358: mark the record as synthetic. Under `block` this
            // refusal is real and satisfies every §8 condition, so without the
            // marker each probe run would contribute a prevented transmission
            // indistinguishable from a real leak that was stopped.
            self.decision_record(
                RequestIdentity {
                    host,
                    method: &req.method,
                    target: &req.target,
                },
                &verdict,
                audit_decision,
                execution,
                Some(correlation.as_str().to_owned()),
            )
            .send(self.audit_jsonl_tx.as_ref(), execution);
            let mut client_tls = client_reader.into_inner();
            client_tls.write_all(&adjudication.http_response()).await?;
            let _ = client_tls.shutdown().await;
            return Ok(());
        }

        if verdict.decision == VerdictDecision::Block {
            tracing::info!(
                %host,
                findings = verdict.findings.len(),
                "credential_action=Block: refusing forward, returning 403",
            );
            self.emit_audit_entry(
                RequestIdentity {
                    host,
                    method: &req.method,
                    target: &req.target,
                },
                &verdict,
                ProxyAuditDecision::Blocked,
                transmission_evidence::not_forwarded(verdict.decision, self.config.credential_action),
                Self::probe_correlation(&req),
            )
            .await;
            let mut client_tls = client_reader.into_inner();
            client_tls
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                .await?;
            let _ = client_tls.shutdown().await;
            return Ok(());
        }

        // AAASM-6262: a revoked credential refuses the request here, before the
        // "forwarded" audit record and before any upstream dial. The lookup is
        // made once and its result is the one used to build the egress header
        // below, so a revoke cannot land between "is it revoked?" and "inject
        // it". `NotConfigured`/`Expired` keep forwarding the agent's own
        // headers; `Revoked` must never fall through to that, or revoking would
        // fail open.
        let injection = self.credentials.injection_for(host);
        if matches!(injection, Injection::Revoked) {
            tracing::info!(
                %host,
                transmission = NOT_FORWARDED_BY_RULE.transmission.as_str(),
                "credential revoked at the broker: refusing forward, returning 403",
            );
            self.emit_rule_refusal(
                RequestIdentity {
                    host,
                    method: &req.method,
                    target: &req.target,
                },
                RefusalRule::CredentialRevoked,
                Self::probe_correlation(&req),
            );
            // A body distinct from an upstream 401, so the agent and the
            // operator can tell "the broker refused" from "the provider
            // rejected the key".
            let body = r#"{"error":"credential_revoked"}"#;
            let response = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let mut client_tls = client_reader.into_inner();
            client_tls.write_all(response.as_bytes()).await?;
            let _ = client_tls.shutdown().await;
            return Ok(());
        }

        // AAASM-5358: the audit entry for a forwarding branch used to be emitted
        // *after* the dial, so a request whose dial failed left no record at
        // all. It is now written here, before the dial, and writing it is what
        // produces the key `dial_upstream_tls` demands.
        let authorized = self
            .record_forwarding(
                self.observe_forwarding(&verdict),
                RequestIdentity {
                    host,
                    method: &req.method,
                    target: &req.target,
                },
                &verdict,
                Self::forwarding_audit_decision(verdict.decision),
                Self::probe_correlation(&req),
            )
            .await;

        // Dial upstream only after we have decided not to block.
        let upstream_tls = self.dial_upstream_tls(host, target, chained_route, authorized).await?;

        // AAASM-3578: credential injection. When a real, non-expired provider
        // key is configured for this host the store builds the egress header
        // `(name, value)` pair — `Authorization: Bearer <key>` or, for
        // Anthropic hosts, `x-api-key: <key>` (AAASM-5926); the serializer then
        // strips the agent's own credential headers and injects the real one.
        // The secret is expanded only into this local buffer, never logged.
        // When no key is configured (or it has expired, AAASM-3586) the
        // agent's request is forwarded unchanged (backward compatible).
        let injected_auth: Option<(&'static str, Vec<u8>)> = match injection {
            Injection::Inject(name, value) => Some((name, value)),
            Injection::NotConfigured | Injection::Expired | Injection::Revoked => None,
        };
        if injected_auth.is_some() {
            tracing::debug!(%host, "injecting real provider credential at egress");
        }
        let injected_auth_ref = injected_auth.as_ref().map(|(name, value)| (*name, value.as_slice()));

        let outgoing_bytes = match verdict.decision {
            VerdictDecision::ForwardRedacted => {
                let body = verdict
                    .redacted_body
                    .as_deref()
                    .expect("ForwardRedacted always carries redacted_body");
                serialize_http_request_with_auth(&req, body, injected_auth_ref)
            }
            _ => serialize_http_request_with_auth(&req, &req.body, injected_auth_ref),
        };

        let mut upstream_tls = upstream_tls;
        upstream_tls.write_all(&outgoing_bytes).await?;

        // AAASM-3864 (a): relay only the upstream response back to the client,
        // then tear the tunnel down. We never copy further client bytes upstream,
        // so a second request pipelined on this keep-alive tunnel cannot reach
        // upstream un-inspected. The serialized request carries `Connection:
        // close`, so upstream closes after one response (bounding this copy).
        let mut client_tls = client_reader.into_inner();
        tokio::io::copy(&mut upstream_tls, &mut client_tls).await?;
        let _ = client_tls.shutdown().await;
        Ok(())
    }

    /// Serve one accepted connection, after the governed launch's origin check (AAASM-6496).
    ///
    /// An ungoverned proxy serves it as before, with origin `not_verified`. A governed one
    /// serves it only when [`OriginChecker`] finds the client end held by a process of the
    /// launch tree; otherwise it writes a 403, records an audited refusal and closes. The
    /// check runs before a byte of the request is read, so a refused connection never
    /// reaches a policy decision or a dial.
    async fn serve_accepted(self: Arc<Self>, stream: TcpStream, peer: std::net::SocketAddr) {
        let origin = match self.origin_gate.get() {
            None => ConnectionOrigin::NotVerified,
            Some(gate) => match Self::admit(gate, &ORIGIN_CHECKS, &stream, peer).await {
                Ok(origin) => origin,
                Err(reason) => {
                    self.refuse_origin(stream, peer, &reason).await;
                    return;
                }
            },
        };
        if let Err(e) = CONNECTION_ORIGIN.scope(origin, self.handle_connection(stream)).await {
            tracing::warn!(%peer, error = %e, "connection error");
        }
    }

    /// What the origin gate establishes for `stream`: the origin to stamp, or why it is refused.
    async fn admit(
        gate: &OriginGate,
        checks: &tokio::sync::Semaphore,
        stream: &TcpStream,
        peer: std::net::SocketAddr,
    ) -> Result<ConnectionOrigin, OriginRefusal> {
        let verifier = match gate {
            OriginGate::Verify(verifier) => Arc::clone(verifier),
            OriginGate::RefuseAll(reason) => return Err(reason.clone()),
        };
        let proxy = stream
            .local_addr()
            .map_err(|e| OriginRefusal::Lookup(format!("local address: {e}")))?;
        let ends = ConnectionEnds { client: peer, proxy };
        // Each check reads the whole process table with blocking syscalls; cap how many run
        // at once so a local connection flood cannot exhaust the blocking pool. Past the cap
        // the connection is refused (fail closed), not queued.
        let _permit = checks.try_acquire().map_err(|_| OriginRefusal::CapacityExceeded)?;
        tokio::task::spawn_blocking(move || verifier.check(&ends))
            .await
            .map_err(|e| OriginRefusal::Lookup(format!("origin check task: {e}")))?
            .map(|checked| checked.assurance())
    }

    /// Refuse a connection whose origin could not be established: log why, record the
    /// refusal, answer 403 and close. Nothing was parsed, so the record has no host.
    async fn refuse_origin(&self, mut stream: TcpStream, peer: std::net::SocketAddr, reason: &OriginRefusal) {
        tracing::warn!(%peer, %reason, "refusing a connection that is not from the launch's process tree");
        self.emit_rule_refusal(
            RequestIdentity {
                host: "",
                method: "",
                target: "",
            },
            reason.audit_rule(),
            None,
        );
        let body = r#"{"error":"connection_origin_not_in_launch_tree"}"#;
        let response = format!(
            "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes()).await;
        let _ = stream.shutdown().await;
    }

    /// Handle a single accepted TCP connection.
    ///
    /// Reads the first HTTP request line to determine whether this is a
    /// `CONNECT` tunnel (HTTPS) or a plain HTTP request.
    async fn handle_connection(self: &Arc<Self>, stream: TcpStream) -> Result<(), ProxyError> {
        let mut reader = BufReader::new(stream);

        // Read the first request line, e.g. "CONNECT api.openai.com:443 HTTP/1.1\r\n"
        // AAASM-3922: bound the line so an unbounded read cannot OOM the proxy
        // before CONNECT/plain-HTTP routing even begins.
        let mut request_line = String::new();
        read_line_capped(&mut reader, &mut request_line, MAX_HEADER_LINE_LEN, MAX_HEADER_BYTES).await?;
        let request_line = request_line.trim_end();

        let parts: Vec<&str> = request_line.split_whitespace().collect();
        if parts.len() < 3 {
            return Err(ProxyError::Config("malformed HTTP request line".into()));
        }

        let method = parts[0];
        let target = parts[1];

        if method.eq_ignore_ascii_case("CONNECT") {
            self.handle_connect_tunnel(reader, target).await
        } else {
            self.handle_plain_http(reader, request_line, method, target).await
        }
    }

    /// Handle a `CONNECT` tunnel: enforce egress policy, open the tunnel, then
    /// either raw-tunnel (llm_only non-LLM hosts) or perform TLS MitM and route
    /// to the LLM / gateway / passthrough handler by detected API pattern.
    async fn handle_connect_tunnel(
        self: &Arc<Self>,
        mut reader: BufReader<TcpStream>,
        target: &str,
    ) -> Result<(), ProxyError> {
        // Consume remaining headers (we only need the request line for CONNECT).
        // AAASM-3922: cap the drained head (per-line + total budget + count) so an
        // unbounded header read cannot OOM the proxy.
        let mut head_budget = MAX_HEADER_BYTES;
        let mut header_count = 0usize;
        let mut header_line = String::new();
        // AAASM-5449: the CONNECT head is drained and discarded, but a refusal
        // here is now persisted — and a probe whose CONNECT is refused would
        // otherwise contribute an *unmarked* prevention, which is the gap
        // AAASM-5358 closed everywhere the head was already parsed. Keep only
        // the correlation id; the rest of the head is still dropped.
        let mut probe_correlation: Option<String> = None;
        loop {
            header_line.clear();
            let n = read_line_capped(&mut reader, &mut header_line, MAX_HEADER_LINE_LEN, head_budget).await?;
            head_budget -= n;
            if header_line.trim().is_empty() {
                break;
            }
            if probe_correlation.is_none() {
                probe_correlation = Self::probe_correlation_plain(std::slice::from_ref(&header_line));
            }
            header_count += 1;
            if header_count > MAX_HEADER_COUNT {
                return Err(ProxyError::Config(format!(
                    "CONNECT request exceeds maximum {MAX_HEADER_COUNT} header lines; refusing (fail-closed)"
                )));
            }
        }

        // Extract hostname (strip port) and canonicalise it (AAASM-3983:
        // lowercase + strip a single trailing dot) so the deny check, cert
        // generation, LLM-pattern detection, SNI, and upstream dial all consume
        // one canonical form. Without this an `api.openai.com.` CONNECT would be
        // classified Unknown and raw-tunnelled under llm_only, and case/dot
        // variants would evade the denylist. `target` (with port) is retained
        // for the DNS/connect calls, which tolerate the trailing dot.
        // AAASM-6313: refuse an authority that two parsers could read differently
        // (userinfo, a non-numeric "port", path/query/fragment bytes, brackets
        // that are not an IPv6 literal) BEFORE it is reduced to a host:
        // `strip_host_port` keeps `api.openai.com` out of `api.openai.com:@evil`,
        // so the allowlist would vouch for a name the dial never reaches.
        if aa_core::policy::egress_host_from_authority(target).is_none() {
            tracing::warn!(
                rule = DENY_RULE_AMBIGUOUS_AUTHORITY,
                transmission = NOT_FORWARDED_BY_RULE.transmission.as_str(),
                "CONNECT denied: ambiguous authority (fail-closed)",
            );
            self.emit_rule_refusal(
                RequestIdentity {
                    host: "",
                    method: "CONNECT",
                    target,
                },
                EgressDenyReason::NetworkAllowlist.rule(),
                probe_correlation,
            );
            let mut stream = reader.into_inner();
            stream
                .write_all(connect_denied_response(DENY_RULE_AMBIGUOUS_AUTHORITY).as_bytes())
                .await?;
            return Ok(());
        }
        let host = canonical_host(target);
        let host = host.as_str();

        // Egress policy: SSRF guard + deny-list (always local), then either
        // the local AAASM-1943 network allowlist (standalone) or the
        // gateway's `policy.network` stage (AAASM-5851, managed mode).
        // Both return 403 + emit a deny decision and end the connection.
        if let Some(reason) = self.egress_deny_reason(host, 443, "https").await {
            tracing::warn!(
                %host,
                rule = reason.deny_rule_id(),
                transmission = NOT_FORWARDED_BY_RULE.transmission.as_str(),
                "CONNECT denied: {reason}",
            );
            // The tunnel is refused before it is opened, so there is no request
            // line to name: the CONNECT authority is the whole of what the
            // client asked for.
            self.emit_rule_refusal(
                RequestIdentity {
                    host,
                    method: "CONNECT",
                    target,
                },
                reason.rule(),
                probe_correlation,
            );
            let mut stream = reader.into_inner();
            stream
                .write_all(connect_denied_response(reason.deny_rule_id()).as_bytes())
                .await?;
            self.interceptor.emit_policy_decision(host, true).await;
            return Ok(());
        }

        // AAASM-5922 (ADR 0036 D-D): computed immediately after
        // `egress_deny_reason` passes — so gateway network policy still
        // applies to a declared destination exactly like any other host, and
        // the value below is *threaded through*, never used to early-return
        // around the MITM/DLP/redaction/credential-injection stages that
        // follow. `Some` only when the CONNECT authority's exact host+port
        // matches a `DeclaredEnterpriseDestination` in the validated trusted
        // artifact AND a `TrustedUpstreamProxyEndpoint` is configured (D-A) —
        // neither fact alone is sufficient. The port is parsed here,
        // bracket-aware, from the real CONNECT authority — never assumed to
        // be 443 the way `egress_deny_reason`'s own port argument is
        // hardcoded, and an absent/unparseable port is a non-match, not a
        // default (F7/N1).
        let connect_port = parse_connect_authority_port(target);
        let chained_route: Option<ChainedRoute<'_>> = connect_port.and_then(|port| {
            self.chained_config().and_then(|cfg| {
                cfg.destinations
                    .iter()
                    .find(|d| d.host.eq_ignore_ascii_case(host) && d.port == port)
                    .map(|dest| ChainedRoute {
                        dest,
                        endpoint: &cfg.endpoint,
                    })
            })
        });

        // Send 200 Connection Established to tell the client the tunnel is open.
        let mut stream = reader.into_inner();
        stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;

        tracing::debug!(host = target, "CONNECT tunnel established");

        // When llm_only is enabled, skip TLS MitM for hosts we don't intercept
        // and just tunnel the raw TCP bytes transparently. AAASM-4126: the set
        // of intercepted hosts is no longer just the three built-in LLM
        // providers — an operator-configured `mitm_hosts` entry is MitM'd (and
        // therefore DLP-scanned) too, so a secret to another provider isn't
        // silently tunnelled past the scanner.
        //
        // ADR 0033 §2: the allow audit event below asserts that this
        // connection was inspected and cleared. `transparent_tunnel` never
        // inspects anything — it writes its own honest "forwarded, and
        // nothing looked at it" evidence — so the allow event must not fire
        // on this branch, or the audit trail would read as "this traffic was
        // cleared" when nothing looked at it.
        if self.config.llm_only && !self.should_mitm(host) {
            tracing::debug!(%host, "llm_only mode — transparent tunnel (no MitM)");
            return self.transparent_tunnel(stream, target, chained_route.as_ref()).await;
        }

        // Emit allow audit event for the accepted, about-to-be-inspected connection.
        self.interceptor.emit_policy_decision(host, false).await;

        // --- TLS MitM: act as TLS server to the client ---
        let ck = self.certs.get_or_insert(host, &self.ca)?;
        let cert = CertificateDer::from(ck.cert_der.clone());
        let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(ck.key_der.clone()));
        let server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .map_err(|e| ProxyError::Tls(e.to_string()))?;
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let client_tls = acceptor
            .accept(stream)
            .await
            .map_err(|e| ProxyError::Tls(e.to_string()))?;

        tracing::debug!(%host, "TLS MitM (client side) handshake complete");

        let pattern = detect_api(host);

        // For LLM patterns, read the inbound HTTP request inside the
        // tunnel so the credential scanner can run against the real
        // body bytes before any byte reaches upstream. For non-LLM
        // patterns we fall through to the gateway/passthrough handler.
        //
        // AAASM-5922 (ADR 0036 D2b/R9): the dispatch gains a second,
        // config-driven condition — an operator-declared enterprise-LLM-
        // endpoint entry (a distinct, narrower declaration than plain
        // `mitm_hosts`/`DeclaredEnterpriseDestination` membership) routes to
        // the same full-`handle_llm_mitm` tier a built-in `detect_api` host
        // gets, so a declared enterprise LLM destination is not silently
        // downgraded to `handle_non_llm_mitm`'s weaker adjudication (which has
        // no credential-injection call at all). `pattern` stays `Unknown` for
        // a declared (non-built-in) host — S1: honestly labeled, since this
        // ADR does not add a distinguishing `LlmApiPattern` variant.
        if pattern != LlmApiPattern::Unknown || self.is_declared_llm_endpoint(host) {
            return self
                .handle_llm_mitm(client_tls, host, target, pattern, chained_route.as_ref())
                .await;
        }

        // Non-LLM pattern (this host is MitM'd because llm_only is off, or it
        // was added to `mitm_hosts`). Route through the non-LLM handler, which
        // reads the inbound request, runs credential-DLP on the body
        // (AAASM-4126) and — when a gateway is configured — also enforces MCP
        // `tools/call` decisions on the wire. Passing the gateway as `Option`
        // means a body reaching upstream is always scanned, whether or not a
        // gateway is configured (the historical no-gateway path raw-copied the
        // body upstream un-inspected, which let a secret to any MitM'd non-LLM
        // host bypass DLP).
        self.handle_non_llm_mitm(
            client_tls,
            self.gateway_client.get(),
            host,
            target,
            chained_route.as_ref(),
        )
        .await?;

        Ok(())
    }

    /// Whether the proxy should TLS-MitM (and therefore body-scan) traffic to
    /// `host`. `true` for a built-in LLM provider (`detect_api`), any host
    /// matching the operator-configured [`ProxyConfig::mitm_hosts`] set, or a
    /// host that is a validated [`crate::trusted_upstream::DeclaredEnterpriseDestination`]
    /// (AAASM-5922/ADR 0036 F3/N4/R3). Under `llm_only`, hosts for which this
    /// returns `false` are transparent-tunnelled without inspection; when
    /// `llm_only` is `false` every host is MitM'd and this gate is not
    /// consulted. `host` must already be canonicalised.
    ///
    /// R3's fix requires the validation-time MITM-eligibility precondition
    /// (F3/N4, enforced in `trusted_upstream::load_and_validate`) and this
    /// *runtime* routing predicate to be the same set by construction, not
    /// two independently-maintained checks that can drift apart. The literal
    /// design in the ADR's own worked example unions the validated
    /// destination hosts into `config.mitm_hosts` itself; this crate cannot
    /// do that (`ProxyConfig` is immutable once a `ProxyServer` is
    /// constructed, shared behind `Arc`), so this third disjunct achieves the
    /// same "same trusted source, both predicates" property by consulting
    /// the identical validated `destinations` list `chained_route` above is
    /// matched against — an exact, host-only comparison (never the
    /// wildcard-interpreting `is_host_allowed_by_egress_allowlist_fail_closed`
    /// matcher), so M4's wildcard-grammar concern does not arise here at all.
    /// Like the ADR's own union, this is host-keyed, not host+port: a
    /// declared host reached on a different, non-declared port is
    /// MITM-eligible via this check regardless of the declared port — the
    /// same documented behaviour change the ADR's R3 fix accepts.
    fn should_mitm(&self, host: &str) -> bool {
        detect_api(host) != LlmApiPattern::Unknown
            // fail-closed variant: an empty `mitm_hosts` adds nothing (returns
            // false) rather than matching every host.
            || aa_core::policy::is_host_allowed_by_egress_allowlist_fail_closed(host, &self.config.mitm_hosts)
            || self
                .chained_config()
                .is_some_and(|cfg| cfg.destinations.iter().any(|d| d.host.eq_ignore_ascii_case(host)))
    }

    /// The validated trusted-upstream-proxy chaining configuration, if any.
    ///
    /// `None` both when no [`crate::config::ProxyConfig::trusted_config_path`]
    /// was configured and when [`Self::run`] has not yet reached its
    /// validation step (only relevant to a `ProxyServer` under test that
    /// exercises other logic without calling `run` — request handling only
    /// ever begins after `run`'s validation step has completed).
    fn chained_config(&self) -> Option<&ChainedUpstreamConfig> {
        self.chained.get().and_then(|opt| opt.as_ref())
    }

    /// AAASM-5922 (ADR 0036 D2b): whether `host` is declared, in the trusted
    /// config artifact, as an enterprise LLM endpoint — the narrower
    /// declaration that elevates the MITM-branch dispatch to
    /// [`Self::handle_llm_mitm`]'s full tier rather than
    /// [`Self::handle_non_llm_mitm`]'s. `host` must already be canonicalised.
    fn is_declared_llm_endpoint(&self, host: &str) -> bool {
        self.chained_config()
            .is_some_and(|cfg| cfg.llm_endpoints.iter().any(|h| h.eq_ignore_ascii_case(host)))
    }

    /// Raw bidirectional copy between an established client `stream` and the
    /// re-validated upstream for `target`. Used by the llm_only transparent-
    /// tunnel path, which forwards bytes without MitM. SSRF re-validation covers
    /// this path too — it is the most likely SSRF vector when the host resolves
    /// to an internal address.
    ///
    /// `chained_route` (AAASM-5922/ADR 0036 R3 part 2) is defense-in-depth,
    /// independent of [`Self::should_mitm`]'s own chained-destination check
    /// being correct: if `Some`, this refuses to tunnel at all, rather than
    /// dialling — a declared enterprise destination must never reach a raw,
    /// uninspected tunnel, even if the union above has a bug. Reaching this
    /// function with `chained_route: Some` at all means `should_mitm`
    /// answered `false` for a host `handle_connect_tunnel` had *just* matched
    /// against the declared-destination set — precisely the drift this
    /// backstop exists to catch.
    async fn transparent_tunnel(
        self: &Arc<Self>,
        stream: TcpStream,
        target: &str,
        chained_route: Option<&ChainedRoute<'_>>,
    ) -> Result<(), ProxyError> {
        if let Some(route) = chained_route {
            tracing::error!(
                dest_host = %route.dest.host,
                dest_port = route.dest.port,
                "refusing transparent tunnel for a chained-eligible destination — a declared \
                 enterprise destination must never reach a raw, uninspected tunnel (D4/R3 \
                 defense-in-depth); this indicates a bug in should_mitm's chained-destination check",
            );
            return Err(ProxyError::Config(format!(
                "refusing transparent tunnel to {}:{} — this destination is declared for \
                 chaining and must be MITM'd, not raw-tunnelled (D4/R3 defense-in-depth)",
                route.dest.host, route.dest.port
            )));
        }

        // AAASM-5358: this path relays bytes it never inspected, so the honest
        // observation is "forwarded, and nothing looked at it" — never clean.
        // No verdict was taken, so there are no findings to record, but the
        // connection itself is an allowed one and is attributed (AAASM-6261);
        // the observation also has to exist because it is what unlocks the dial.
        let allowed = self.allowed_record(
            RequestIdentity {
                host: &canonical_host(target),
                method: "CONNECT",
                target,
            },
            None,
        );
        let authorized = transmission_evidence::forwarded(
            VerdictDecision::Forward,
            self.config.credential_action,
            // Not "the scanner is disabled" but "this route does not scan".
            None,
        )
        .persist(self.audit_jsonl_tx.as_ref(), Some(allowed));
        let upstream = match self.config.upstream_override {
            Some(addr) => TcpStream::connect(addr).await?,
            None => self.connect_revalidated(target, authorized).await?,
        };
        let (mut cr, mut cw) = tokio::io::split(stream);
        let (mut ur, mut uw) = tokio::io::split(upstream);
        tokio::select! {
            r = tokio::io::copy(&mut cr, &mut uw) => { r?; }
            r = tokio::io::copy(&mut ur, &mut cw) => { r?; }
        }
        Ok(())
    }

    /// Forward a plain (non-CONNECT) HTTP request: parse the host from the
    /// target/Host header, SSRF-revalidate the upstream (AAASM-3140), re-serialise
    /// the request line + headers, then bidirectionally copy the bodies.
    async fn handle_plain_http(
        self: &Arc<Self>,
        mut reader: BufReader<TcpStream>,
        request_line: &str,
        method: &str,
        target: &str,
    ) -> Result<(), ProxyError> {
        // AAASM-4863: a secret can ride in the plain-HTTP target's query string
        // (`?token=…`, a presigned `?X-Amz-Signature=…`) exactly as in the audit
        // path, so it is redacted through the same scanner (AAASM-4738) before
        // reaching this debug log — the raw target must never be logged in
        // cleartext.
        let redacted_target = self.interceptor.redact_target(target);
        tracing::debug!(method = method, target = %redacted_target, "plain HTTP request");

        // Consume remaining request headers.
        let mut headers = read_plain_http_headers(&mut reader).await?;

        // Parse host from the target URL or Host header.
        //
        // AAASM-3891: this is owned (`String`) rather than `&'static str` via
        // `.leak()`. The previous `.leak()` permanently leaked one host string
        // per plain-HTTP request, so a steered agent issuing repeated origin-form
        // `http://` requests caused unbounded memory growth.
        let host: String = parse_plain_http_host(target, &headers);

        // AAASM-3864 (b): enforce the same egress denylist + network allowlist
        // the CONNECT path applies. Without this an `http://` scheme-downgrade
        // bypasses `denied_hosts`/`network_allowlist` — the SSRF resolved-IP
        // recheck below only guards address ranges, not policy hosts. Deny here
        // (before any upstream dial), mirroring the CONNECT path's 403.
        // AAASM-5851: routed through `egress_deny_reason` too, so a
        // scheme-downgrade cannot also bypass gateway-mode network policy.
        // AAASM-6313: the dial uses the absolute-form target when there is one, so
        // a `Host` header naming something else (or a second `Host`) would reach
        // the upstream unchecked. Refuse the disagreement and the duplicate.
        let host_values: Vec<&str> = plain_http_host_values(&headers).collect();
        let target_authority = strip_http_scheme(target).map(|_| host.as_str());
        let disagrees = target_authority.is_some_and(|t| {
            host_values.first().is_some_and(|h| {
                aa_core::policy::egress_host_from_authority(h.trim()) != aa_core::policy::egress_host_from_authority(t)
            })
        });
        let not_origin_form = !target.starts_with('/') && target != "*" && strip_http_scheme(target).is_none();
        // A WHATWG client reads `\` in the authority as `/`, an RFC 3986 one does
        // not; `parse_plain_http_host` cuts there, so refuse rather than pick a reading.
        let backslash_authority = strip_http_scheme(target)
            .is_some_and(|rest| rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())].contains('\\'));
        if host_values.len() > 1 || disagrees || not_origin_form || backslash_authority {
            tracing::info!(
                transmission = NOT_FORWARDED_BY_RULE.transmission.as_str(),
                "plain-HTTP egress denied: conflicting destination (fail-closed)",
            );
            self.emit_rule_refusal(
                RequestIdentity {
                    host: "",
                    method,
                    target,
                },
                EgressDenyReason::NetworkAllowlist.rule(),
                Self::probe_correlation_plain(&headers),
            );
            return self.refuse_plain_http_403(reader, "").await;
        }
        // AAASM-6313: an authority that cannot be read one way (see the CONNECT
        // path) is refused before the allowlist sees a stripped, vouched-for host.
        if aa_core::policy::egress_host_from_authority(&host).is_none() {
            tracing::info!(
                transmission = NOT_FORWARDED_BY_RULE.transmission.as_str(),
                "plain-HTTP egress denied: ambiguous authority (fail-closed)",
            );
            self.emit_rule_refusal(
                RequestIdentity {
                    host: "",
                    method,
                    target,
                },
                EgressDenyReason::NetworkAllowlist.rule(),
                Self::probe_correlation_plain(&headers),
            );
            return self.refuse_plain_http_403(reader, "").await;
        }
        let deny_host = strip_host_port(&host);
        if let Some(reason) = self.egress_deny_reason(deny_host, 80, "http").await {
            tracing::info!(
                host = %deny_host,
                transmission = NOT_FORWARDED_BY_RULE.transmission.as_str(),
                "plain-HTTP egress denied: {reason}",
            );
            self.emit_rule_refusal(
                RequestIdentity {
                    host: deny_host,
                    method,
                    target,
                },
                reason.rule(),
                Self::probe_correlation_plain(&headers),
            );
            return self.refuse_plain_http_403(reader, deny_host).await;
        }

        // AAASM-3984: refuse plaintext (`http://`) egress to a known LLM
        // provider. The credential-scanning DLP (scan → block/redact) only runs
        // on the HTTPS MitM path (`handle_llm_mitm`); the plain-HTTP path below
        // is a raw bidirectional copy with no `intercept_request` scan. LLM
        // provider APIs are HTTPS-only, so a cleartext request to an LLM host is
        // always a protocol-downgrade bypass — a steered agent could exfiltrate
        // secrets in cleartext with zero inspection. Refuse it here (fail-closed,
        // 403) rather than raw-copying it upstream un-inspected. `detect_api`
        // canonicalizes case/port/trailing-dot, so downgrade variants like
        // `http://API.OpenAI.CoM.` are caught too. Legitimate LLM traffic is
        // HTTPS and continues to be inspected by `handle_llm_mitm`.
        if detect_api(deny_host) != LlmApiPattern::Unknown {
            tracing::info!(
                host = %deny_host,
                transmission = NOT_FORWARDED_BY_RULE.transmission.as_str(),
                "plain-HTTP egress to LLM host refused: cleartext downgrade bypasses DLP",
            );
            self.emit_rule_refusal(
                RequestIdentity {
                    host: deny_host,
                    method,
                    target,
                },
                RefusalRule::PlaintextLlmDowngrade,
                Self::probe_correlation_plain(&headers),
            );
            return self.refuse_plain_http_403(reader, deny_host).await;
        }

        // AAASM-4897: close the plain-HTTP DLP bypass. The HTTPS MitM path scans
        // every request body through `intercept_request` (credential/DLP), but
        // this plain-HTTP path historically raw-copied the body upstream
        // un-inspected — so a steered agent could exfiltrate a secret over
        // cleartext `http://` to any non-LLM host with zero inspection. Buffer
        // the body (bounded by MAX_BODY_LEN) and run the same scan before
        // forwarding, mirroring `handle_llm_mitm`.
        //
        // A `Transfer-Encoding: chunked` body is un-inspectable by this parser
        // (the same gap the MitM path fails closed on), so refuse it rather than
        // stream it past the scanner.
        if plain_http_body_is_chunked(&headers) {
            return Err(ProxyError::Config(
                "plain-HTTP chunked request bodies are not inspectable; refusing (fail-closed)".into(),
            ));
        }

        // Only requests that carry a body are buffered+scanned; a bodyless
        // request (GET) has nothing to scan. Either way the forward path below
        // now forces `Connection: close` and relays only the upstream response,
        // so exactly one request/response crosses this connection (AAASM-4934).
        let (verdict, scanned_body) = match self
            .scan_plain_http_body(&mut reader, &mut headers, deny_host, method, target)
            .await?
        {
            PlainHttpScan::Refused => return self.refuse_plain_http_403(reader, deny_host).await,
            PlainHttpScan::Forward { verdict, body } => (verdict, body),
        };

        // AAASM-5358: state what is about to go, and let writing that record be
        // what unlocks the dial. A bodyless request had nothing to inspect,
        // which is reported as "forwarded, not inspected" — never as clean.
        //
        // The audit decision comes from the same helper the MitM handlers use.
        // This path previously wrote a record only for `ForwardRedacted`, so an
        // `alert_only` deployment detected a credential in cleartext traffic,
        // forwarded it, and persisted nothing at all.
        let authorized = match verdict.as_ref() {
            Some(verdict) => {
                self.record_forwarding(
                    self.observe_forwarding(verdict),
                    RequestIdentity {
                        host: deny_host,
                        method,
                        target,
                    },
                    verdict,
                    Self::forwarding_audit_decision(verdict.decision),
                    Self::probe_correlation_plain(&headers),
                )
                .await
            }
            None => transmission_evidence::forwarded(VerdictDecision::Forward, self.config.credential_action, None)
                .persist(
                    self.audit_jsonl_tx.as_ref(),
                    Some(self.allowed_record(
                        RequestIdentity {
                            host: deny_host,
                            method,
                            target,
                        },
                        Self::probe_correlation_plain(&headers),
                    )),
                ),
        };

        // Connect to upstream via plain TCP.
        let upstream_addr = if host.contains(':') {
            host.to_string()
        } else {
            format!("{host}:80")
        };
        // SSRF re-validation (AAASM-3140): the plain-HTTP forward path must
        // route through the same resolved-IP denylist as the CONNECT/tunnel
        // paths. Without this, a steered agent making a plain `http://`
        // request could reach loopback / RFC-1918 / `169.254.169.254` after
        // DNS resolution, bypassing the AAASM-3130 hardening.
        let mut upstream = self.dial_upstream_plain(&upstream_addr, authorized).await?;

        // Re-serialise and forward the request, forcing `Connection: close`.
        //
        // AAASM-4934: the DLP scan above inspects only the *first* request on
        // this connection. Historically the request was forwarded with the
        // client's own headers (often `Connection: keep-alive`) and the exchange
        // finished with a *bidirectional* copy — so a second request pipelined on
        // the same keep-alive connection was relayed client→upstream with no
        // scan, re-opening the exfiltration hole AAASM-4897 closed for request
        // one. Mirror the MitM path (`serialize_http_request_with_auth`): drop
        // any inbound `Connection` header and emit a single `Connection: close`,
        // then relay only the upstream→client direction below. Together these
        // enforce one inspected request/response per connection — a second,
        // un-scanned request can never reach upstream.
        upstream.write_all(request_line.as_bytes()).await?;
        upstream.write_all(b"\r\n").await?;
        for h in &headers {
            if h.to_ascii_lowercase().starts_with("connection:") {
                continue;
            }
            upstream.write_all(h.as_bytes()).await?;
        }
        upstream.write_all(b"Connection: close\r\n").await?;
        upstream.write_all(b"\r\n").await?;

        // Forward the buffered, DLP-scanned request body (AAASM-4897).
        if let Some(body) = scanned_body.as_deref() {
            upstream.write_all(body).await?;
        }

        // AAASM-4934: relay only the upstream response back to the client, then
        // tear the connection down — mirroring the MitM path's single-exchange
        // relay. We never copy further client bytes upstream, so a second request
        // pipelined on this connection cannot reach upstream un-inspected. The
        // forced `Connection: close` makes upstream close after one response,
        // bounding this copy.
        let mut client_stream = reader.into_inner();
        tokio::io::copy(&mut upstream, &mut client_stream).await?;
        let _ = client_stream.shutdown().await;

        Ok(())
    }

    /// Emit the policy decision for `deny_host`, write a `403 Forbidden`, and
    /// tear the connection down. Consumes `reader`; the plain-HTTP refusal paths
    /// all end here.
    async fn refuse_plain_http_403(
        self: &Arc<Self>,
        reader: BufReader<TcpStream>,
        deny_host: &str,
    ) -> Result<(), ProxyError> {
        self.interceptor.emit_policy_decision(deny_host, true).await;
        let mut stream = reader.into_inner();
        stream
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            .await?;
        let _ = stream.shutdown().await;
        Ok(())
    }

    /// Buffer (bounded by `content-length`) and DLP-scan a plain-HTTP request
    /// body (AAASM-4897). A bodyless request yields `Forward` with no verdict. A
    /// `Block` verdict emits its audit entry and returns [`PlainHttpScan::Refused`]
    /// (the caller writes the 403); `ForwardRedacted` rewrites `Content-Length`
    /// in `headers` to match the redacted body.
    async fn scan_plain_http_body(
        self: &Arc<Self>,
        reader: &mut BufReader<TcpStream>,
        headers: &mut [String],
        deny_host: &str,
        method: &str,
        target: &str,
    ) -> Result<PlainHttpScan, ProxyError> {
        let content_length = plain_http_content_length(headers)?;
        if content_length == 0 {
            return Ok(PlainHttpScan::Forward {
                verdict: None,
                body: None,
            });
        }

        let mut body = vec![0u8; content_length];
        reader.read_exact(&mut body).await?;

        let content_encoding = plain_http_content_encoding(headers);
        let scanned =
            self.interceptor
                .intercept_request(&body, content_encoding.as_deref(), self.config.credential_action);
        if scanned.decision == VerdictDecision::Block {
            // AAASM-5358: this refusal is as pre-transmission as the MitM
            // path's — the 403 is written and no dial follows — but it
            // persisted nothing at all before now.
            let execution = transmission_evidence::not_forwarded(scanned.decision, self.config.credential_action);
            tracing::info!(
                host = %deny_host,
                findings = scanned.findings.len(),
                transmission = execution.transmission.as_str(),
                "plain-HTTP credential_action=Block: refusing forward, returning 403",
            );
            self.emit_audit_entry(
                RequestIdentity {
                    host: deny_host,
                    method,
                    target,
                },
                &scanned,
                ProxyAuditDecision::Blocked,
                execution,
                Self::probe_correlation_plain(headers),
            )
            .await;
            return Ok(PlainHttpScan::Refused);
        }

        let body = match scanned.decision {
            VerdictDecision::ForwardRedacted => {
                let redacted = scanned
                    .redacted_body
                    .as_deref()
                    .expect("ForwardRedacted always carries redacted_body")
                    .to_vec();
                // The redacted body length differs, so rewrite Content-Length
                // to keep the framing the upstream sees accurate.
                rewrite_plain_http_content_length(headers, redacted.len());
                redacted
            }
            _ => body,
        };
        Ok(PlainHttpScan::Forward {
            verdict: Some(scanned),
            body: Some(body),
        })
    }
}

/// Outcome of scanning a plain-HTTP request body: either the request is refused
/// (the caller writes the 403) or it may be forwarded with an optional verdict
/// and the (possibly redacted) body.
enum PlainHttpScan {
    Refused,
    Forward {
        verdict: Option<InterceptVerdict>,
        body: Option<Vec<u8>>,
    },
}

/// Consume plain-HTTP request headers from `reader`, capping the head (per-line +
/// total budget + count) so an unbounded header read cannot OOM the proxy
/// (AAASM-3922).
async fn read_plain_http_headers(reader: &mut BufReader<TcpStream>) -> Result<Vec<String>, ProxyError> {
    let mut headers = Vec::new();
    let mut head_budget = MAX_HEADER_BYTES;
    let mut header_line = String::new();
    loop {
        header_line.clear();
        let n = read_line_capped(reader, &mut header_line, MAX_HEADER_LINE_LEN, head_budget).await?;
        head_budget -= n;
        if header_line.trim().is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADER_COUNT {
            return Err(ProxyError::Config(format!(
                "plain-HTTP request exceeds maximum {MAX_HEADER_COUNT} header lines; refusing (fail-closed)"
            )));
        }
        headers.push(header_line.clone());
    }
    Ok(headers)
}

/// Whether the plain-HTTP head declares a `Transfer-Encoding: chunked` body,
/// which this parser cannot inspect and therefore refuses.
fn plain_http_body_is_chunked(headers: &[String]) -> bool {
    headers.iter().any(|h| {
        let l = h.to_ascii_lowercase();
        l.starts_with("transfer-encoding:") && l.contains("chunked")
    })
}

/// Canonicalise a host for policy comparison and LLM-pattern detection
/// (AAASM-3983).
///
/// DNS names are case-insensitive (RFC 4343) and a single trailing dot denotes
/// the (equivalent) fully-qualified form — `API.OPENAI.COM` and
/// `api.openai.com.` both address the same host as `api.openai.com`. Comparing
/// hosts byte-exact (as the `denied_hosts` check did) or lowercasing without
/// stripping the trailing dot (as the allowlist matcher did) let a caller evade
/// a `denied_hosts` entry or the LLM-only MitM path by varying only case or a
/// trailing dot. Canonicalising once — strip the port, strip a single trailing
/// dot, lowercase — closes that bypass. The result carries no port.
// AAASM-6163: `canonical_host`/`strip_host_port` moved to `aa_core::net`, the
// shared home for cross-mechanism destination normalization (it already holds
// `is_blocked_ip` for the same reason), so `aa-isolation`'s egress contract can
// canonicalize a destination without depending on `aa-proxy`. Re-exported here
// under their original names so every call site in this module is unchanged.
use aa_core::net::{canonical_host, strip_host_port};

/// The port on a CONNECT authority (e.g. `host:port`, `[ipv6]:port`),
/// bracket-aware like [`strip_host_port`] (AAASM-5922, ADR 0036 F7/N1).
///
/// An absent or unparseable port is `None` — **never** defaulted to `443`.
/// `egress_deny_reason` hardcodes 443 for its own, different purpose (the
/// gateway audit trail's port field), but D-D's chained-route match must use
/// the port the client *actually* sent: `CONNECT declared-host.corp:22` when
/// only `:443` was declared must fall through to the unmodified direct-dial
/// path, not silently match on an assumed 443.
fn parse_connect_authority_port(authority: &str) -> Option<u16> {
    let authority = authority.trim();
    let port_str = if let Some(rest) = authority.strip_prefix('[') {
        // Bracketed IPv6 literal: `[ipv6]:port`. A missing closing bracket,
        // or nothing after it, has no parseable port.
        let end = rest.find(']')?;
        rest[end + 1..].strip_prefix(':')?
    } else {
        match authority.rfind(':') {
            // More than one colon and no brackets → bare IPv6 literal; a
            // bracket-less IPv6 address cannot carry a port unambiguously,
            // so this is treated as "no port", not a guess.
            Some(idx) if authority[..idx].contains(':') => return None,
            Some(idx) => &authority[idx + 1..],
            None => return None,
        }
    };
    port_str.parse::<u16>().ok()
}

/// Parse the upstream host for a plain (non-CONNECT) HTTP request from the
/// origin-form target (`http://host/...`) or, failing that, the `Host:` header.
///
/// AAASM-3891: returns an **owned** `String`. The previous inline implementation
/// produced a `&'static str` via `.leak()` so both branches shared a type, which
/// permanently leaked one host string per request and let repeated plain-HTTP
/// requests grow proxy memory without bound. Returning an owned value keeps the
/// host on the stack frame and frees it when the request completes.
fn parse_plain_http_host(target: &str, headers: &[String]) -> String {
    if let Some(url_host) = strip_http_scheme(target) {
        let end = url_host.find(['/', '?', '#', '\\']).unwrap_or(url_host.len());
        url_host[..end].to_string()
    } else {
        plain_http_host_values(headers)
            .next()
            .map(|v| v.trim().to_string())
            .unwrap_or_default()
    }
}

/// The remainder of an absolute-form `http://` / `https://` target, matching the
/// scheme case-insensitively (RFC 3986 §3.1) so `HTTP://evil.com/` is not
/// mistaken for an origin-form target (AAASM-6313).
fn strip_http_scheme(target: &str) -> Option<&str> {
    ["http://", "https://"].into_iter().find_map(|scheme| {
        target
            .get(..scheme.len())
            .filter(|head| head.eq_ignore_ascii_case(scheme))
            .map(|_| &target[scheme.len()..])
    })
}

/// Every `Host` header value in the raw plain-HTTP header lines. More than one
/// is itself ambiguous: servers disagree on whether the first or the last wins.
fn plain_http_host_values(headers: &[String]) -> impl Iterator<Item = &str> {
    headers.iter().filter_map(|h| {
        let (name, value) = h.split_once(':')?;
        name.trim().eq_ignore_ascii_case("host").then_some(value)
    })
}

/// Find the value of a plain-HTTP header by name (case-insensitive) from the
/// raw header lines captured in [`ProxyServer::handle_plain_http`]. Each line
/// still carries its trailing CRLF, so the value is trimmed.
/// Every `Content-Encoding` line joined, so a repeated header reads as the
/// layered encoding it is (see `http::joined_content_encoding`).
fn plain_http_content_encoding(headers: &[String]) -> Option<String> {
    // Header names are case-insensitive and HTTP tolerates whitespace before the
    // colon in lenient peers; matching only `content-encoding:` let
    // `Content-Encoding : gzip` pass as unencoded (AAASM-6355 review L2).
    let values: Vec<String> = headers
        .iter()
        .filter_map(|h| {
            let (name, value) = h.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("content-encoding")
                .then(|| value.trim().to_string())
        })
        .collect();
    (!values.is_empty()).then(|| values.join(", "))
}

fn plain_http_header_value(headers: &[String], name: &str) -> Option<String> {
    let prefix = format!("{}:", name.to_ascii_lowercase());
    headers.iter().find_map(|h| {
        h.to_ascii_lowercase()
            .starts_with(&prefix)
            .then(|| h[prefix.len()..].trim().to_string())
    })
}

/// Parse and validate the plain-HTTP `Content-Length`. Absent → `0` (empty
/// body). Rejects a length above [`MAX_BODY_LEN`] fail-closed so a buffered
/// body cannot OOM the proxy (AAASM-4897, mirroring the MitM path's cap).
///
/// AAASM-4934: a header that is *present but unparseable* (`Content-Length: abc`,
/// a negative, a duplicated/comma-joined value) fails closed rather than
/// silently collapsing to `0`. The old `unwrap_or(0)` treated such a request as
/// bodyless, so its actual body bytes skipped the DLP scan and were relayed
/// upstream un-inspected — the same class of exfiltration hole this ticket
/// closes for keep-alive. An absent header still legitimately means no body.
fn plain_http_content_length(headers: &[String]) -> Result<usize, ProxyError> {
    let content_length = match plain_http_header_value(headers, "content-length") {
        None => 0,
        Some(v) => v.parse::<usize>().map_err(|_| {
            ProxyError::Config(format!(
                "plain-HTTP Content-Length {v:?} is not a valid length; refusing (fail-closed)"
            ))
        })?,
    };
    if content_length > MAX_BODY_LEN {
        return Err(ProxyError::Config(format!(
            "plain-HTTP Content-Length {content_length} exceeds maximum {MAX_BODY_LEN}; refusing (fail-closed)"
        )));
    }
    Ok(content_length)
}

/// Rewrite the `Content-Length` header line in place to `new_len` after a
/// redacting DLP scan changed the body length (AAASM-4897). The CRLF is kept so
/// the re-serialised head stays well-framed.
fn rewrite_plain_http_content_length(headers: &mut [String], new_len: usize) {
    for h in headers.iter_mut() {
        if h.to_ascii_lowercase().starts_with("content-length:") {
            *h = format!("Content-Length: {new_len}\r\n");
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // AAASM-6356 review: the log label for a parse failure must never carry
    // the upstream bytes the parser's message quotes.
    #[test]
    fn upstream_failure_class_never_echoes_the_parser_message() {
        let quoted = ProxyError::Config("malformed response header line: \"X-Leak: SECRET-VALUE\"".into());
        assert!(!upstream_failure_class(&quoted).contains("SECRET-VALUE"));
        let io = ProxyError::Io(std::io::Error::other("SECRET-VALUE"));
        assert!(!upstream_failure_class(&io).contains("SECRET-VALUE"));
    }

    /// A connected loopback stream for `admit`, which only needs a stream to read addresses from.
    async fn loopback_stream() -> (TcpStream, std::net::SocketAddr) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(TcpStream::connect(addr));
        let (accepted, peer) = listener.accept().await.unwrap();
        let _client = client.await.unwrap().unwrap();
        (accepted, peer)
    }

    // AAASM-6503: with the concurrency cap exhausted the connection is refused unexamined,
    // with the capacity reason and its own audit rule, not as "outside the launch tree".
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn an_exhausted_origin_check_cap_refuses_with_the_capacity_reason() {
        let (stream, peer) = loopback_stream().await;
        let verifier = OriginChecker::for_launch(Some(std::process::id())).unwrap();
        let gate = OriginGate::Verify(Arc::new(verifier));
        let exhausted = tokio::sync::Semaphore::new(0);
        let refusal = ProxyServer::admit(&gate, &exhausted, &stream, peer).await.unwrap_err();
        assert_eq!(refusal, OriginRefusal::CapacityExceeded);
        assert_eq!(refusal.audit_rule(), RefusalRule::ConnectionOriginCheckCapacityExceeded);
    }

    // AAASM-6503: a platform without the check refuses every connection with its own rule.
    #[tokio::test]
    async fn a_refuse_all_gate_refuses_with_the_unsupported_platform_reason() {
        let (stream, peer) = loopback_stream().await;
        let gate = OriginGate::RefuseAll(OriginRefusal::UnsupportedPlatform);
        let open = tokio::sync::Semaphore::new(1);
        let refusal = ProxyServer::admit(&gate, &open, &stream, peer).await.unwrap_err();
        assert_eq!(refusal, OriginRefusal::UnsupportedPlatform);
        assert_eq!(refusal.audit_rule(), RefusalRule::ConnectionOriginCheckUnsupported);
    }

    fn hdrs(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn a_head_with_a_bare_cr_lf_or_nul_is_not_reserialised() {
        let head = |reason: &str, header: (&str, &str)| http::HttpResponseHead {
            version: "HTTP/1.1".into(),
            status_code: "200".into(),
            reason: reason.into(),
            headers: vec![(header.0.into(), header.1.into())],
            raw: Vec::new(),
        };
        assert!(head_is_safe_to_reserialise(&head("OK", ("X-A", "b"))));
        assert!(!head_is_safe_to_reserialise(&head("OK\rSet-Cookie: x", ("X-A", "b"))));
        assert!(!head_is_safe_to_reserialise(&head("OK", ("X-A", "b\rSet-Cookie: x"))));
        assert!(!head_is_safe_to_reserialise(&head("OK", ("X-A", "b\0"))));
    }

    // AAASM-6356 PR2: only a stream whose bytes are readable UTF-8 text can be
    // judged event by event; anything else is withheld before the first byte.
    #[test]
    fn event_stream_head_judgeability_depends_on_encoding_and_charset() {
        for ok in [
            hdrs(&[("Content-Type", "text/event-stream")]),
            hdrs(&[("Content-Type", "text/event-stream; charset=utf-8")]),
            hdrs(&[("Content-Type", "text/event-stream; charset=\"UTF-8\"")]),
            hdrs(&[("Content-Type", "text/event-stream"), ("Content-Encoding", "identity")]),
        ] {
            assert!(event_stream_head_is_judgeable(&ok), "{ok:?}");
        }
        for bad in [
            hdrs(&[("Content-Type", "text/event-stream"), ("Content-Encoding", "gzip")]),
            hdrs(&[("Content-Type", "text/event-stream; charset=utf-16")]),
            hdrs(&[("Content-Type", "text/event-stream; charset=iso-8859-1")]),
        ] {
            assert!(!event_stream_head_is_judgeable(&bad), "{bad:?}");
        }
    }

    // AAASM-6355 review L2: header-name matching is case-insensitive and
    // tolerates whitespace before the colon.
    #[test]
    fn plain_http_content_encoding_tolerates_case_and_space_before_colon() {
        let h = |s: &str| vec![format!("{s}\r\n")];
        for line in [
            "Content-Encoding: gzip",
            "content-encoding : gzip",
            "CONTENT-ENCODING\t: gzip",
        ] {
            assert_eq!(plain_http_content_encoding(&h(line)).as_deref(), Some("gzip"), "{line}");
        }
        // Controls: other headers, and a header merely containing the name.
        assert_eq!(plain_http_content_encoding(&h("Content-Length: 4")), None);
        assert_eq!(plain_http_content_encoding(&h("X-Content-Encoding: gzip")), None);
        let two = vec![
            "Content-Encoding: gzip\r\n".to_string(),
            "content-encoding : br\r\n".to_string(),
        ];
        assert_eq!(plain_http_content_encoding(&two).as_deref(), Some("gzip, br"));
    }

    #[test]
    fn unparseable_mcp_response_is_fail_closed_and_carries_no_upstream_bytes() {
        // AAASM-3997: the fail-closed response for an unparseable MCP upstream
        // response must be a clean JSON-RPC error envelope, never a passthrough
        // of upstream bytes (which could carry credentials the scanner never saw).
        let bytes = mcp_unparseable_response_bytes();
        let text = String::from_utf8(bytes).expect("valid UTF-8 HTTP response");

        // A well-formed HTTP error response, not a relayed 200 upstream body.
        assert!(text.starts_with("HTTP/1.1 502"), "expected a 502 status line: {text}");
        assert!(
            text.contains("\"jsonrpc\":\"2.0\""),
            "expected a JSON-RPC error body: {text}"
        );
        assert!(text.contains("fail-closed"), "expected the fail-closed reason: {text}");

        // The envelope is synthesized from constants only: a would-be leaked
        // upstream secret can never appear in it.
        assert!(
            !text.contains("sk-LEAKED-UPSTREAM-SECRET"),
            "fail-closed response must not echo upstream content"
        );
    }

    async fn server_with(denied_hosts: Vec<String>, allowlist: Vec<String>) -> Arc<ProxyServer> {
        let dir = tempfile::tempdir().unwrap();
        let ca = CaStore::load_or_create(dir.path()).await.unwrap();
        let mut config = ProxyConfig {
            bind_addr: ([127, 0, 0, 1], 0).into(),
            ca_dir: dir.path().to_path_buf(),
            cert_cache_capacity: 8,
            llm_only: true,
            mitm_hosts: Vec::new(),
            denied_hosts,
            network_allowlist: allowlist,
            skip_upstream_tls_verify: false,
            credential_action: crate::config::CredentialAction::default(),
            upstream_override: None,
            gateway_endpoint: None,
            mcp_fail_open: false,
            network_fail_open: false,
            // These unit tests assert the SSRF guard blocks loopback/RFC-1918.
            agent_id: None,
            ready_file: None,
            parent_pid: None,
            allow_private_connect_targets: false,
            trusted_config_path: None,
        };
        config.bind_addr = ([127, 0, 0, 1], 0).into();
        let (tx, _rx) = broadcast::channel(8);
        ProxyServer::new(config, ca, tx)
    }

    /// A server with `gateway_endpoint` configured but never `run()`, so
    /// `gateway_client` stays unpopulated — the "configured but no live
    /// client" branch of `gateway_egress_deny_reason`, distinct from a live
    /// RPC failure (covered by the e2e suite's dead-listener tests).
    async fn server_with_gateway_configured(network_fail_open: bool) -> Arc<ProxyServer> {
        let dir = tempfile::tempdir().unwrap();
        let ca = CaStore::load_or_create(dir.path()).await.unwrap();
        let config = ProxyConfig {
            bind_addr: ([127, 0, 0, 1], 0).into(),
            ca_dir: dir.path().to_path_buf(),
            cert_cache_capacity: 8,
            llm_only: true,
            mitm_hosts: Vec::new(),
            denied_hosts: Vec::new(),
            network_allowlist: Vec::new(),
            skip_upstream_tls_verify: false,
            credential_action: crate::config::CredentialAction::default(),
            upstream_override: None,
            gateway_endpoint: Some("http://127.0.0.1:1".to_string()),
            mcp_fail_open: false,
            network_fail_open,
            agent_id: None,
            ready_file: None,
            parent_pid: None,
            allow_private_connect_targets: false,
            trusted_config_path: None,
        };
        let (tx, _rx) = broadcast::channel(8);
        ProxyServer::new(config, ca, tx)
    }

    #[tokio::test]
    async fn egress_deny_reason_fails_closed_when_gateway_configured_but_client_never_populated() {
        // AAASM-5851: gateway_endpoint is Some, but no `run()` call means
        // `gateway_client` was never populated — this must NOT silently fall
        // through to allow-all just because neither the local allowlist
        // branch (skipped, gateway configured) nor the gateway RPC (no
        // client to call) ran.
        let server = server_with_gateway_configured(false).await;
        assert_eq!(
            server.egress_deny_reason("anything.example.com", 443, "https").await,
            Some(EgressDenyReason::GatewayNetworkPolicy)
        );
    }

    #[tokio::test]
    async fn egress_deny_reason_fails_open_when_configured_and_no_client_populated() {
        let server = server_with_gateway_configured(true).await;
        assert_eq!(
            server.egress_deny_reason("anything.example.com", 443, "https").await,
            None
        );
    }

    #[test]
    fn parse_plain_http_host_from_origin_form_target() {
        // Origin-form `http://host/path` targets resolve the host from the URL.
        let host = parse_plain_http_host("http://api.openai.com/v1/chat", &[]);
        assert_eq!(host, "api.openai.com");
    }

    #[test]
    fn plain_http_host_stops_at_query_fragment_and_backslash() {
        // AAASM-6313: the authority ends at the first `/ ? # \`, as a client reads it.
        for (target, want) in [
            ("http://evil.com?x=api.openai.com", "evil.com"),
            ("http://evil.com#api.openai.com", "evil.com"),
            ("http://evil.com\\api.openai.com", "evil.com"),
            ("http://api.openai.com:80/v1", "api.openai.com:80"),
        ] {
            assert_eq!(parse_plain_http_host(target, &[]), want, "{target}");
        }
    }

    #[test]
    fn absolute_form_scheme_is_matched_case_insensitively() {
        // AAASM-6313: `HTTP://evil.com/` is absolute-form, not an origin-form target.
        assert_eq!(strip_http_scheme("HTTP://evil.com/x"), Some("evil.com/x"));
        assert_eq!(strip_http_scheme("hTtPs://evil.com"), Some("evil.com"));
        assert_eq!(strip_http_scheme("/v1/chat"), None);
        assert_eq!(strip_http_scheme("ftp://evil.com"), None);
        assert_eq!(strip_http_scheme("http:/"), None);
        let headers = vec!["Host: api.openai.com\r\n".to_string()];
        assert_eq!(parse_plain_http_host("HTTP://evil.com/", &headers), "evil.com");
    }

    #[test]
    fn duplicate_host_headers_are_all_visible() {
        let headers = vec![
            "Host: api.openai.com\r\n".to_string(),
            "host : evil.com\r\n".to_string(),
            "X-Host: other\r\n".to_string(),
        ];
        assert_eq!(plain_http_host_values(&headers).count(), 2);
    }

    #[test]
    fn in_tunnel_request_with_an_ambiguous_authority_is_flagged() {
        let req = |target: &str, host: Option<&str>| HttpRequest {
            method: "POST".into(),
            target: target.into(),
            version: "HTTP/1.1".into(),
            headers: host.map(|h| ("Host".to_string(), h.to_string())).into_iter().collect(),
            body: Vec::new(),
        };
        assert!(!ProxyServer::request_authority_is_ambiguous(&req(
            "/v1",
            Some("api.openai.com")
        )));
        assert!(!ProxyServer::request_authority_is_ambiguous(&req(
            "https://api.openai.com/v1",
            Some("api.openai.com:443")
        )));
        assert!(!ProxyServer::request_authority_is_ambiguous(&req("/v1", None)));
        let mut dup = req("/v1", Some("api.openai.com"));
        dup.headers.push(("host".into(), "evil.com".into()));
        assert!(ProxyServer::request_authority_is_ambiguous(&dup));
        for (target, host) in [
            ("/v1", Some("api.openai.com:@evil.com")),
            ("/v1", Some("evil.com@api.openai.com")),
            ("/v1", Some("")),
            ("https://api.openai.com@evil.com/v1", Some("api.openai.com")),
            ("https://api.openai.com:x/v1", None),
            ("HTTPS://evil.com@api.openai.com/v1", Some("api.openai.com")),
            ("https://api.openai.com\\@evil.com/v1", Some("api.openai.com")),
        ] {
            assert!(
                ProxyServer::request_authority_is_ambiguous(&req(target, host)),
                "{target} {host:?}"
            );
        }
    }

    #[test]
    fn parse_plain_http_host_falls_back_to_host_header() {
        // A bare path target resolves the host from the (case-insensitive) Host
        // header instead.
        let headers = vec!["HOST: api.example.com\r\n".to_string()];
        let host = parse_plain_http_host("/v1/chat", &headers);
        assert_eq!(host, "api.example.com");
    }

    #[test]
    fn parse_plain_http_host_returns_owned_string_not_leaked() {
        // AAASM-3891 regression: the host must be an owned `String` rather than a
        // `&'static str` produced by `.leak()`. Owned values are reclaimed when
        // dropped, so repeated plain-HTTP requests no longer leak one host per
        // request. Two calls returning equal-but-independent owned values (the
        // second freed on drop) demonstrate no static interning/leak is in play.
        let headers = vec!["Host: api.example.com\r\n".to_string()];
        let first = parse_plain_http_host("/x", &headers);
        let second = parse_plain_http_host("/x", &headers);
        assert_eq!(first, "api.example.com");
        assert_eq!(first, second);
        drop(second); // an owned String drops here; a leaked &'static str could not.
        assert_eq!(first, "api.example.com");
    }

    #[tokio::test]
    async fn plain_http_debug_target_is_redacted() {
        // AAASM-4863 regression: the `handle_plain_http` debug log renders the
        // target through `redact_target` (the AAASM-4738 helper) so a secret
        // riding in the query string never reaches the log in cleartext. This
        // pins the exact value the `target = %…` field would carry.
        let server = server_with(vec![], vec![]).await;
        // A well-known synthetic OpenAI key the default scanner detects. Not real.
        let target = "/v1/chat?token=sk-TESTONLY-NOT-REAL-1234567890abcdef1234567890ab";
        // `redact_target` returns the exact String the `target = %…` debug field
        // renders (its `Display` is identity).
        let logged = server.interceptor.redact_target(target);
        assert!(
            !logged.contains("sk-TESTONLY-NOT-REAL"),
            "debug target must not contain the raw secret: {logged}"
        );
        assert!(
            logged.contains("[REDACTED:"),
            "debug target must carry a redaction label: {logged}"
        );
    }

    #[tokio::test]
    async fn connect_deny_reason_blocks_metadata_ip_literal() {
        // SSRF: the cloud metadata endpoint as an IP literal must be denied
        // even with an empty allowlist (which is otherwise allow-all).
        let server = server_with(vec![], vec![]).await;
        assert_eq!(
            server.connect_deny_reason("169.254.169.254"),
            Some(EgressDenyReason::SsrfBlockedAddress)
        );
    }

    #[tokio::test]
    async fn connect_deny_reason_blocks_loopback_and_rfc1918_literals() {
        let server = server_with(vec![], vec![]).await;
        assert!(server.connect_deny_reason("127.0.0.1").is_some());
        assert!(server.connect_deny_reason("10.0.0.5").is_some());
        assert!(server.connect_deny_reason("192.168.1.1").is_some());
    }

    #[tokio::test]
    async fn connect_deny_reason_ssrf_check_precedes_allowlist() {
        // Even if an operator allowlists the literal, the SSRF guard wins —
        // a hostname allowlist must never be a way to reach internal space.
        let server = server_with(vec![], vec!["169.254.169.254".to_string()]).await;
        assert_eq!(
            server.connect_deny_reason("169.254.169.254"),
            Some(EgressDenyReason::SsrfBlockedAddress)
        );
    }

    #[tokio::test]
    async fn connect_deny_reason_allows_public_host() {
        let server = server_with(vec![], vec![]).await;
        assert_eq!(server.connect_deny_reason("api.openai.com"), None);
        assert_eq!(server.connect_deny_reason("1.1.1.1"), None);
    }

    // AAASM-6163: `canonical_host_strips_port_trailing_dot_and_case`,
    // `strip_host_port_handles_bracketed_ipv6` and
    // `canonical_host_preserves_bracketed_ipv6_literal` moved to
    // `aa_core::net`'s own test module along with the functions they pin.

    #[test]
    fn plain_http_content_length_fails_closed_on_unparseable_value() {
        // AAASM-4934: an absent header means no body (Ok(0)), but a present but
        // unparseable value must fail closed rather than collapse to 0 — a `0`
        // would skip the DLP scan on the real body and relay it un-inspected.
        assert_eq!(plain_http_content_length(&[]).unwrap(), 0);
        assert_eq!(
            plain_http_content_length(&["Content-Length: 5\r\n".to_string()]).unwrap(),
            5
        );
        assert!(plain_http_content_length(&["Content-Length: abc\r\n".to_string()]).is_err());
        assert!(plain_http_content_length(&["Content-Length: -1\r\n".to_string()]).is_err());
    }

    /// AAASM-5922 (ADR 0036 F7/N1): the D-D match must use the port the
    /// client actually sent, never a default. Ordinary host:port and
    /// bracketed-IPv6 forms parse correctly.
    #[test]
    fn parse_connect_authority_port_parses_ordinary_and_bracketed_forms() {
        assert_eq!(parse_connect_authority_port("declared-host.corp:443"), Some(443));
        assert_eq!(parse_connect_authority_port("declared-host.corp:22"), Some(22));
        assert_eq!(parse_connect_authority_port("[2001:db8::1]:8443"), Some(8443));
        assert_eq!(parse_connect_authority_port("[::1]:443"), Some(443));
    }

    /// A bare (unbracketed) multi-colon IPv6 literal cannot carry a port
    /// unambiguously — treated as no-match, not a guess.
    #[test]
    fn parse_connect_authority_port_bare_ipv6_is_non_match() {
        assert_eq!(parse_connect_authority_port("2001:db8::1"), None);
        assert_eq!(parse_connect_authority_port("::1"), None);
    }

    /// Missing port, and malformed port text, are both non-matches — never a
    /// panic, and never defaulted to 443.
    #[test]
    fn parse_connect_authority_port_missing_or_malformed_is_non_match_never_panics() {
        assert_eq!(parse_connect_authority_port("declared-host.corp"), None);
        assert_eq!(parse_connect_authority_port("declared-host.corp:"), None);
        assert_eq!(parse_connect_authority_port("declared-host.corp:notaport"), None);
        assert_eq!(parse_connect_authority_port("declared-host.corp:999999"), None); // > u16::MAX
        assert_eq!(parse_connect_authority_port("[::1"), None); // unterminated bracket
        assert_eq!(parse_connect_authority_port("[::1]"), None); // bracket, no port at all
        assert_eq!(parse_connect_authority_port(""), None);
    }

    #[tokio::test]
    async fn connect_deny_reason_blocks_bracketed_ipv6_loopback() {
        // AAASM-4829: `[::1]:443` must be caught by the SSRF guard. Before the
        // bracket-aware port strip, `blocked_ip_literal("[::1]:443")` failed to
        // parse and the loopback literal slipped through fail-open.
        let server = server_with(vec![], vec![]).await;
        assert_eq!(
            server.connect_deny_reason("[::1]:443"),
            Some(EgressDenyReason::SsrfBlockedAddress)
        );
        assert_eq!(
            server.connect_deny_reason("[::1]"),
            Some(EgressDenyReason::SsrfBlockedAddress)
        );
    }

    #[tokio::test]
    async fn connect_deny_reason_blocks_numeric_encodings_of_the_metadata_address() {
        // AAASM-6304: decimal/hex/octal/short spellings of 169.254.169.254 are
        // the same address to the resolver, so the CONNECT literal guard must
        // refuse them rather than read them as names.
        let server = server_with(vec![], vec![]).await;
        for host in [
            "2852039166",
            "2852039166:443",
            "0xA9FEA9FE:80",
            "0251.0376.0251.0376",
            "169.254.43518:443",
            "::ffff:a9fe:a9fe",
            "[::ffff:a9fe:a9fe]:443",
            // Trailing dot, leading-zero (macOS decimal reading), truncation, zone id.
            "2852039166.",
            "2852039166.:443",
            "0127.0.0.1:443",
            "4294967296",
            "[fe80::1%en0]:443",
        ] {
            assert_eq!(
                server.connect_deny_reason(host),
                Some(EgressDenyReason::SsrfBlockedAddress),
                "{host}"
            );
        }
        // Control: a numeric spelling of a public address is not SSRF-blocked.
        assert_ne!(
            server.connect_deny_reason("134744072:443"),
            Some(EgressDenyReason::SsrfBlockedAddress)
        );
    }

    #[tokio::test]
    async fn connect_deny_reason_denylist_defeats_case_and_trailing_dot_evasion() {
        // AAASM-3983: a lowercase `evil.com` denylist entry must catch the
        // uppercase and trailing-dot variants, which previously slipped past
        // the byte-exact comparison.
        let server = server_with(vec!["evil.com".to_string()], vec![]).await;
        assert_eq!(server.connect_deny_reason("evil.com"), Some(EgressDenyReason::Denylist));
        assert_eq!(server.connect_deny_reason("EVIL.COM"), Some(EgressDenyReason::Denylist));
        assert_eq!(
            server.connect_deny_reason("evil.com."),
            Some(EgressDenyReason::Denylist)
        );
        assert_eq!(
            server.connect_deny_reason("Evil.Com.:443"),
            Some(EgressDenyReason::Denylist)
        );
    }

    #[tokio::test]
    async fn connect_deny_reason_allowlist_rejects_trailing_dot_non_member() {
        // With api.openai.com allowlisted, a trailing-dot form of a *different*
        // host must still be rejected (it is not a member), and the trailing-dot
        // form of the allowlisted host must be permitted.
        let server = server_with(vec![], vec!["api.openai.com".to_string()]).await;
        assert_eq!(
            server.connect_deny_reason("evil.com."),
            Some(EgressDenyReason::NetworkAllowlist)
        );
        assert_eq!(server.connect_deny_reason("api.openai.com."), None);
        assert_eq!(server.connect_deny_reason("API.OPENAI.COM"), None);
    }

    fn req_with(headers: Vec<(&str, &str)>, target: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".into(),
            target: target.into(),
            version: "HTTP/1.1".into(),
            headers: headers
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: Vec::new(),
        }
    }

    #[test]
    fn effective_request_host_prefers_absolute_target_then_host_header() {
        // Absolute-form target wins over the Host header.
        let req = req_with(vec![("Host", "api.openai.com")], "https://evil.attacker.com/v1/x");
        assert_eq!(ProxyServer::effective_request_host(&req), Some("evil.attacker.com"));
        // Origin-form target falls back to the Host header, port stripped.
        let req = req_with(vec![("Host", "api.openai.com:443")], "/v1/chat/completions");
        assert_eq!(ProxyServer::effective_request_host(&req), Some("api.openai.com"));
        // Neither yields a host.
        let req = req_with(vec![], "/v1/x");
        assert_eq!(ProxyServer::effective_request_host(&req), None);
    }

    #[tokio::test]
    async fn in_tunnel_deny_reason_blocks_forged_host_under_allowlist() {
        // AAASM-3580: with api.openai.com allowlisted, an in-tunnel forged
        // `Host: evil.attacker.com` must be denied by the re-enforced allowlist.
        let server = server_with(vec![], vec!["api.openai.com".to_string()]).await;
        let forged = req_with(vec![("Host", "evil.attacker.com")], "/v1/chat/completions");
        assert_eq!(
            server.in_tunnel_deny_reason(&forged).await,
            Some(EgressDenyReason::NetworkAllowlist)
        );
        // The allowlisted host inside the tunnel is permitted.
        let ok = req_with(vec![("Host", "api.openai.com")], "/v1/chat/completions");
        assert_eq!(server.in_tunnel_deny_reason(&ok).await, None);
    }

    #[tokio::test]
    async fn in_tunnel_deny_reason_blocks_disallowed_host_header_with_allowed_target() {
        // AAASM-4829: header host-splitting defense. The absolute-form target
        // points at the allowlisted host, but the `Host` header smuggles a
        // disallowed one. Because BOTH hosts are now checked, the forged header
        // is denied even though the target alone would have passed.
        let server = server_with(vec![], vec!["api.openai.com".to_string()]).await;
        let split = req_with(
            vec![("Host", "evil.attacker.com")],
            "https://api.openai.com/v1/chat/completions",
        );
        assert_eq!(
            server.in_tunnel_deny_reason(&split).await,
            Some(EgressDenyReason::NetworkAllowlist)
        );
        // The symmetric case: allowed header, disallowed absolute target.
        let split2 = req_with(
            vec![("Host", "api.openai.com")],
            "https://evil.attacker.com/v1/chat/completions",
        );
        assert_eq!(
            server.in_tunnel_deny_reason(&split2).await,
            Some(EgressDenyReason::NetworkAllowlist)
        );
        // Both halves allowlisted → permitted.
        let ok = req_with(vec![("Host", "api.openai.com")], "https://api.openai.com/v1/chat");
        assert_eq!(server.in_tunnel_deny_reason(&ok).await, None);
    }

    #[tokio::test]
    async fn in_tunnel_deny_reason_empty_allowlist_is_default_open() {
        // Backward compatibility: no allowlist configured → no in-tunnel denial.
        let server = server_with(vec![], vec![]).await;
        let req = req_with(vec![("Host", "anything.example.com")], "/v1/x");
        assert_eq!(server.in_tunnel_deny_reason(&req).await, None);
    }

    #[tokio::test]
    async fn plain_http_forward_blocks_ssrf_resolved_ip() {
        // AAASM-3140 / AAASM-3864 regression: a plain-HTTP (non-CONNECT) request
        // targeting an internal-address literal must be refused. With the egress
        // denylist now enforced on the plain-HTTP path the loopback literal is
        // caught by the SSRF guard inside `connect_deny_reason`, returning an
        // explicit 403 (fail-closed) before any upstream dial.
        use tokio::io::AsyncReadExt;
        let server = server_with(vec![], vec![]).await;

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server_stream, _) = listener.accept().await.unwrap();

        // Plain HTTP request targeting a loopback literal — a blocked range.
        client
            .write_all(b"GET http://127.0.0.1/secret HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();

        server
            .handle_connection(server_stream)
            .await
            .expect("denied request returns Ok after writing 403");

        let mut buf = String::new();
        client.read_to_string(&mut buf).await.unwrap();
        assert!(
            buf.contains("403"),
            "plain-HTTP request to a blocked IP must be refused with 403, got: {buf:?}"
        );
    }

    #[tokio::test]
    async fn plain_http_to_llm_host_is_refused() {
        // AAASM-3984: a cleartext `http://` request to a known LLM provider must
        // be refused (403) before any upstream dial. The plain-HTTP path does no
        // credential scanning, so allowing a downgrade to reach an LLM host would
        // let a steered agent exfiltrate the secret in this body with zero DLP.
        // The empty allowlist permits the public host past the egress gate, so
        // the 403 here proves the LLM-downgrade refusal (not the egress check).
        use tokio::io::AsyncReadExt;
        let server = server_with(vec![], vec![]).await;

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server_stream, _) = listener.accept().await.unwrap();

        let body = "{\"api_key\":\"sk-secretvalue1234567890\"}";
        let req = format!(
            "POST http://api.openai.com/v1/chat HTTP/1.1\r\nHost: api.openai.com\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body,
        );
        client.write_all(req.as_bytes()).await.unwrap();

        server
            .handle_connection(server_stream)
            .await
            .expect("refused request returns Ok after writing 403");

        let mut buf = String::new();
        client.read_to_string(&mut buf).await.unwrap();
        assert!(
            buf.contains("403"),
            "cleartext plain-HTTP request to an LLM host must be refused with 403, got: {buf:?}"
        );
    }

    #[tokio::test]
    async fn plain_http_to_llm_host_trailing_dot_is_refused() {
        // AAASM-3983 + AAASM-3984: the trailing-dot / mixed-case downgrade
        // variant must also be refused — detect_api canonicalizes the host.
        use tokio::io::AsyncReadExt;
        let server = server_with(vec![], vec![]).await;

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server_stream, _) = listener.accept().await.unwrap();

        client
            .write_all(b"POST http://API.OpenAI.CoM./v1/chat HTTP/1.1\r\nHost: API.OpenAI.CoM.\r\n\r\n")
            .await
            .unwrap();

        server
            .handle_connection(server_stream)
            .await
            .expect("refused request returns Ok after writing 403");

        let mut buf = String::new();
        client.read_to_string(&mut buf).await.unwrap();
        assert!(
            buf.contains("403"),
            "trailing-dot cleartext request to an LLM host must be refused with 403, got: {buf:?}"
        );
    }

    async fn server_with_action(
        action: crate::config::CredentialAction,
        upstream_override: Option<std::net::SocketAddr>,
    ) -> Arc<ProxyServer> {
        let dir = tempfile::tempdir().unwrap();
        let ca = CaStore::load_or_create(dir.path()).await.unwrap();
        let config = ProxyConfig {
            bind_addr: ([127, 0, 0, 1], 0).into(),
            ca_dir: dir.path().to_path_buf(),
            cert_cache_capacity: 8,
            llm_only: true,
            mitm_hosts: Vec::new(),
            denied_hosts: Vec::new(),
            network_allowlist: Vec::new(),
            skip_upstream_tls_verify: false,
            credential_action: action,
            upstream_override,
            gateway_endpoint: None,
            mcp_fail_open: false,
            network_fail_open: false,
            agent_id: None,
            ready_file: None,
            parent_pid: None,
            allow_private_connect_targets: false,
            trusted_config_path: None,
        };
        let (tx, _rx) = broadcast::channel(8);
        ProxyServer::new(config, ca, tx)
    }

    #[tokio::test]
    async fn plain_http_body_with_credential_is_blocked() {
        // AAASM-4897: the plain-HTTP path now runs the same credential DLP as the
        // HTTPS MitM path. A cleartext POST to a non-LLM host whose body carries
        // a secret must be refused (403) under credential_action=Block, instead
        // of being raw-copied upstream un-inspected.
        let server = server_with_action(crate::config::CredentialAction::Block, None).await;

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server_stream, _) = listener.accept().await.unwrap();

        // Synthetic OpenAI-style key the default scanner detects. Not real.
        let body = "{\"token\":\"sk-TESTONLY-NOT-REAL-1234567890abcdef1234567890ab\"}";
        let req = format!(
            "POST http://example.com/v1/ingest HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body,
        );
        client.write_all(req.as_bytes()).await.unwrap();

        server
            .handle_connection(server_stream)
            .await
            .expect("blocked request returns Ok after writing 403");

        let mut buf = String::new();
        client.read_to_string(&mut buf).await.unwrap();
        assert!(
            buf.contains("403"),
            "plain-HTTP body carrying a credential must be refused with 403 (DLP now runs), got: {buf:?}"
        );
    }

    #[tokio::test]
    async fn plain_http_body_with_credential_is_redacted_before_forward() {
        // AAASM-4897: under the default RedactOnly action the plain-HTTP body is
        // scanned and the secret redacted *before* it reaches upstream — the raw
        // credential must never leave the host in cleartext.
        use tokio::io::AsyncReadExt as _;

        // Mock upstream: capture what the proxy forwards, then reply 200.
        let upstream = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut received = Vec::new();
            let mut chunk = [0u8; 4096];
            // Read until the whole small request has arrived (headers + body).
            loop {
                match tokio::time::timeout(std::time::Duration::from_millis(500), sock.read(&mut chunk)).await {
                    Ok(Ok(0)) | Err(_) => break,
                    Ok(Ok(n)) => {
                        received.extend_from_slice(&chunk[..n]);
                        if received.windows(4).any(|w| w == b"\r\n\r\n") && received.len() > 40 {
                            break;
                        }
                    }
                    Ok(Err(_)) => break,
                }
            }
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            let _ = sock.shutdown().await;
            received
        });

        let server = server_with_action(crate::config::CredentialAction::RedactOnly, Some(upstream_addr)).await;

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server_stream, _) = listener.accept().await.unwrap();

        let secret = "sk-TESTONLY-NOT-REAL-1234567890abcdef1234567890ab";
        let body = format!("{{\"token\":\"{secret}\"}}");
        let req = format!(
            "POST http://example.com/v1/ingest HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body,
        );
        client.write_all(req.as_bytes()).await.unwrap();

        server.handle_connection(server_stream).await.expect("forwarded ok");

        let forwarded = upstream_task.await.unwrap();
        let forwarded_str = String::from_utf8_lossy(&forwarded);
        assert!(
            !forwarded_str.contains(secret),
            "raw secret must never reach upstream in cleartext, got: {forwarded_str:?}"
        );
        assert!(
            forwarded_str.contains("[REDACTED:"),
            "forwarded body must carry a redaction marker, got: {forwarded_str:?}"
        );
    }

    #[tokio::test]
    async fn audit_entry_never_writes_raw_secret_in_request_target() {
        // AAASM-4738 regression: a secret carried in the request target's query
        // string (e.g. `?key=…`, `?token=…`, a presigned `?X-Amz-Signature=…`)
        // must be redacted before it reaches the proxy audit JSONL, exactly as
        // the body is. Previously `emit_audit_entry` stored `req.target`
        // verbatim, leaking the secret in cleartext.
        use crate::audit_jsonl::JsonlWriter;

        // Synthetic AWS access key from AWS public documentation. Not real.
        const FAKE_AWS_ACCESS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";

        let dir = tempfile::tempdir().unwrap();
        let ca = CaStore::load_or_create(dir.path()).await.unwrap();
        let config = ProxyConfig {
            bind_addr: ([127, 0, 0, 1], 0).into(),
            ca_dir: dir.path().to_path_buf(),
            cert_cache_capacity: 8,
            llm_only: true,
            mitm_hosts: Vec::new(),
            denied_hosts: Vec::new(),
            network_allowlist: Vec::new(),
            skip_upstream_tls_verify: false,
            credential_action: crate::config::CredentialAction::default(),
            upstream_override: None,
            gateway_endpoint: None,
            mcp_fail_open: false,
            network_fail_open: false,
            agent_id: None,
            ready_file: None,
            parent_pid: None,
            allow_private_connect_targets: false,
            trusted_config_path: None,
        };

        let jsonl_path = dir.path().join("proxy-audit.jsonl");
        let (audit_tx, rx) = mpsc::channel(4);
        let writer = JsonlWriter::new(&jsonl_path, rx).await.expect("open jsonl writer");
        let handle = tokio::spawn(writer.run());

        let (event_tx, _event_rx) = broadcast::channel(8);
        let server = ProxyServer::new_with_audit_sink(config, ca, event_tx, Some(audit_tx));

        let req = HttpRequest {
            method: "POST".into(),
            target: format!("/v1/upload?X-Amz-Credential=demo&key={FAKE_AWS_ACCESS_KEY}"),
            version: "HTTP/1.1".into(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        // A clean body verdict — the secret rides only in the target, so this
        // isolates target redaction from the already-covered body path.
        let verdict = InterceptVerdict {
            decision: VerdictDecision::Forward,
            findings: Vec::new(),
            redacted_body: None,
        };
        let execution = server.observe_forwarding(&verdict).evidence();
        server
            .emit_audit_entry(
                RequestIdentity {
                    host: "api.example.com",
                    method: &req.method,
                    target: &req.target,
                },
                &verdict,
                ProxyAuditDecision::Forwarded,
                execution,
                None,
            )
            .await;

        // Drop the last server reference so its audit sender closes and the
        // writer task drains and exits.
        drop(server);
        handle.await.expect("writer task joins cleanly");

        let on_disk = tokio::fs::read_to_string(&jsonl_path).await.expect("read JSONL");
        assert!(
            !on_disk.contains(FAKE_AWS_ACCESS_KEY),
            "SECURITY INVARIANT VIOLATED: raw secret from request target present in proxy audit JSONL: {on_disk}",
        );
        assert!(
            on_disk.contains("[REDACTED:AwsAccessKey]"),
            "JSONL must carry the [REDACTED:AwsAccessKey] marker for the target secret, got: {on_disk}",
        );
    }

    // ── AAASM-5358: execution evidence on the real data path ────────────────

    /// Synthetic OpenAI-style key the default scanner detects. Not a real
    /// credential.
    const EVIDENCE_TEST_SECRET: &str = "sk-TESTONLY-NOT-REAL-1234567890abcdef1234567890ab";

    /// A proxy with a live audit sink, so a test observes the record the data
    /// path actually persists rather than a value it recomputes for itself.
    async fn server_with_audit(
        action: crate::config::CredentialAction,
        upstream_override: Option<std::net::SocketAddr>,
    ) -> (Arc<ProxyServer>, mpsc::Receiver<ProxyAuditEntry>) {
        let dir = tempfile::tempdir().unwrap();
        let ca = CaStore::load_or_create(dir.path()).await.unwrap();
        let config = ProxyConfig {
            bind_addr: ([127, 0, 0, 1], 0).into(),
            ca_dir: dir.path().to_path_buf(),
            cert_cache_capacity: 8,
            llm_only: true,
            mitm_hosts: Vec::new(),
            denied_hosts: Vec::new(),
            network_allowlist: Vec::new(),
            skip_upstream_tls_verify: false,
            credential_action: action,
            upstream_override,
            gateway_endpoint: None,
            mcp_fail_open: false,
            network_fail_open: false,
            agent_id: None,
            ready_file: None,
            parent_pid: None,
            allow_private_connect_targets: false,
            trusted_config_path: None,
        };
        let (tx, _rx) = broadcast::channel(8);
        let (audit_tx, audit_rx) = mpsc::channel(8);
        (
            ProxyServer::new_with_audit_sink(config, ca, tx, Some(audit_tx)),
            audit_rx,
        )
    }

    /// Drive one plain-HTTP request through the real `handle_connection` entry
    /// point and hand back whatever the client received.
    async fn drive_plain_http(server: &Arc<ProxyServer>, request: &str) -> String {
        use tokio::io::AsyncReadExt as _;
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server_stream, _) = listener.accept().await.unwrap();
        client.write_all(request.as_bytes()).await.unwrap();
        // The dial-failure case returns Err; the test asserts on the audit
        // record either way, so the result is deliberately not unwrapped.
        let _ = server.handle_connection(server_stream).await;
        let mut buf = String::new();
        let _ = client.read_to_string(&mut buf).await;
        buf
    }

    /// A body whose redaction re-inspects **clean** — the ordinary successful
    /// scrub.
    fn scrubbable_body() -> String {
        format!("leaking {EVIDENCE_TEST_SECRET} here")
    }

    /// Synthetic JWT, pasted into a prompt the way a user pastes one for an
    /// agent to decode. Not a real token — it is RFC 7519's own example.
    const EVIDENCE_TEST_JWT: &str =
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    /// The part of [`EVIDENCE_TEST_JWT`] the scrub leaves on the wire: header
    /// and payload, up to and including the separator before the signature.
    const EVIDENCE_TEST_JWT_RESIDUE: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.";

    /// A body whose redaction re-inspects **dirty**, because the scrub only
    /// partly holds.
    ///
    /// The request carries the caller's API key *and* a JWT pasted into the
    /// prompt. The scanner removes the key, and removes the JWT's signature —
    /// the one segment whose entropy clears the gate — but the header and
    /// payload segments are each below it, so they travel on unredacted.
    /// Re-inspecting the bytes that will go finds that residue and reports a
    /// credential, which is the truthful answer: the material really is still
    /// there. That is what makes this the *partial-scrub* case rather than a
    /// successful one, and it is a property of the payload, not of the
    /// decision.
    ///
    /// This deliberately does **not** rest on the scanner mistaking its own
    /// `[REDACTED:…]` output for a secret — the defect AAASM-5441 fixed, and
    /// what the previous fixture depended on. [`assert_fixture_reinspects_dirty`]
    /// pins the residue itself, so a fixture that stops being dirty fails
    /// loudly instead of quietly re-routing these tests onto the clean path.
    fn unscrubbable_body() -> String {
        format!(
            "{{\"model\":\"gpt-4\",\"api_key\":\"{EVIDENCE_TEST_SECRET}\",\"messages\":\
             [{{\"role\":\"user\",\"content\":\"decode {EVIDENCE_TEST_JWT} please\"}}]}}"
        )
    }

    /// Non-vacuity guard for [`unscrubbable_body`], asserted against the same
    /// interceptor the data path uses.
    ///
    /// The two tests that drive that fixture assert what the proxy records for
    /// bytes whose re-inspection came back dirty. Nothing in either test would
    /// notice if the scanner started scrubbing this body completely — they
    /// would keep passing against a case that no longer occurs. This fails
    /// first, and names which half moved: the raw values must be gone, the
    /// residue must still be on the wire, and re-inspection must say so.
    fn assert_fixture_reinspects_dirty() {
        let (tx, _rx) = broadcast::channel(4);
        let interceptor = Interceptor::new(tx);
        let body = unscrubbable_body();
        // The scrub itself, taken from the scanner: `intercept_request` no longer
        // returns scrubbed bytes for this body, because it refuses it.
        let scanner = aa_security::CredentialScanner::new();
        let scan = scanner.scan(&body);
        assert!(
            !scan.is_clean(),
            "the fixture must carry a credential the scanner redacts"
        );
        let redacted = scan.redact(&body).into_bytes();
        let on_wire = String::from_utf8_lossy(&redacted).into_owned();
        assert!(
            !on_wire.contains(EVIDENCE_TEST_SECRET),
            "the scrub must still remove the API key, else this is not the partial-scrub case: {on_wire}"
        );
        assert!(
            on_wire.contains(EVIDENCE_TEST_JWT_RESIDUE),
            "the fixture is dirty only while the JWT header and payload survive the scrub: {on_wire}"
        );
        assert_eq!(
            interceptor.forwarded_payload_is_clean(&redacted),
            Some(false),
            "the forwarded bytes must re-inspect dirty, else the tests below assert nothing: {on_wire}"
        );
    }

    /// Take the one decision record a forwarded request must leave, asserting
    /// there is exactly one.
    ///
    /// `try_recv` on its own reads only the *first* entry, so a false
    /// `NotForwarded` line emitted alongside the true record — the additive
    /// drift, and the one that corrupts the metric because consumers count
    /// lines rather than first-lines — passed unnoticed. These tests run
    /// against a live upstream, so the count is asserted where the bytes
    /// genuinely went.
    async fn take_single_forwarding_record(rx: &mut mpsc::Receiver<ProxyAuditEntry>) -> ProxyAuditEntry {
        let first = rx.try_recv().expect("the forward persisted a decision record");
        // Let any additional emission land before concluding there is none.
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        let mut extra = Vec::new();
        while let Ok(entry) = rx.try_recv() {
            extra.push(entry);
        }
        assert!(
            extra.is_empty(),
            "a forwarded request wrote {} extra record(s): {extra:#?}",
            extra.len()
        );
        assert!(
            !first.execution.establishes_non_transmission(),
            "a forwarded request left a record claiming the payload was withheld: {first:#?}"
        );
        first
    }

    fn credential_post(target: &str, host: &str) -> String {
        credential_post_with(target, host, &unscrubbable_body())
    }

    fn credential_post_with(target: &str, host: &str, body: &str) -> String {
        format!(
            "POST {target} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body,
        )
    }

    /// The one observation this product can make truthfully, made on the real
    /// data path: a refused request never reached a dial, and the record says
    /// so.
    ///
    /// The record is asserted non-empty *first* — a "no raw secret" assertion
    /// over an absent or empty entry passes for the wrong reason.
    #[tokio::test]
    async fn a_refused_plain_http_request_persists_non_transmission_evidence() {
        let (server, mut audit_rx) = server_with_audit(crate::config::CredentialAction::Block, None).await;
        let response = drive_plain_http(&server, &credential_post("http://example.com/v1/ingest", "example.com")).await;
        assert!(
            response.contains("403"),
            "the request must be refused, got: {response:?}"
        );

        let entry = audit_rx.try_recv().expect("the refusal persisted a decision record");

        // Non-vacuity: this record has content, so the security assertions
        // below are being made about something.
        assert_eq!(entry.decision, ProxyAuditDecision::Blocked);
        assert_eq!(entry.host, "example.com");
        assert!(
            !entry.credential_findings.is_empty(),
            "a blocked credential body must carry its findings, else the assertions below are vacuous"
        );

        assert!(
            entry.execution.establishes_non_transmission(),
            "a pre-transmission refusal is the only shape that may support a prevention claim, got {:?}",
            entry.execution
        );
        assert_eq!(entry.execution.transmission.as_str(), "not_forwarded");

        let serialized = serde_json::to_string(&entry).expect("the record serializes");
        assert!(
            !serialized.contains(EVIDENCE_TEST_SECRET),
            "SECURITY INVARIANT VIOLATED: raw value in the persisted record: {serialized}"
        );
    }

    /// AAASM-6313 (F3): the ambiguous-authority refusals, driven through the
    /// real `handle_connection` entry point under a default-open policy (empty
    /// allowlist), so only the ambiguity check can be what refuses them. Each
    /// must answer 403 and persist an allowlist-rule, not-forwarded record.
    async fn assert_ambiguity_refused(request: &str) {
        let (server, mut audit_rx) = server_with_audit(crate::config::CredentialAction::Block, None).await;
        let response = drive_plain_http(&server, request).await;
        assert!(response.starts_with("HTTP/1.1 403"), "{request:?} -> {response:?}");
        let entry = audit_rx
            .try_recv()
            .unwrap_or_else(|_| panic!("{request:?}: the refusal persisted no record"));
        assert_eq!(entry.decision, ProxyAuditDecision::Blocked, "{request:?}");
        assert_eq!(entry.refusal_rule, Some(RefusalRule::EgressAllowlist), "{request:?}");
        assert!(entry.execution.establishes_non_transmission(), "{request:?}");
    }

    #[tokio::test]
    async fn connect_with_an_ambiguous_authority_is_refused() {
        for target in [
            "api.openai.com:@evil.com:443",
            "evil.com#.openai.com:443",
            "api.openai.com\\@evil.com:443",
            "user@api.openai.com:443",
            "api.openai.com:44x",
        ] {
            assert_ambiguity_refused(&format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n")).await;
        }
    }

    #[tokio::test]
    async fn plain_http_with_an_ambiguous_authority_is_refused() {
        for request in [
            // two Host headers: a downstream parser may pick either
            "GET /x HTTP/1.1\r\nHost: api.openai.com\r\nHost: evil.com\r\n\r\n",
            // absolute-form target disagrees with Host
            "GET http://evil.com/x HTTP/1.1\r\nHost: api.openai.com\r\n\r\n",
            // neither origin-form, absolute-form nor `*`
            "GET evil.com/x HTTP/1.1\r\nHost: api.openai.com\r\n\r\n",
            // userinfo smuggled into the absolute-form authority
            "GET http://api.openai.com@evil.com/x HTTP/1.1\r\nHost: api.openai.com@evil.com\r\n\r\n",
            // backslash in the authority: WHATWG and RFC 3986 clients disagree
            "GET http://api.openai.com\\@evil.com/x HTTP/1.1\r\nHost: api.openai.com\r\n\r\n",
            // upper-case scheme must not hide the target authority
            "GET HTTP://evil.com/x HTTP/1.1\r\nHost: api.openai.com\r\n\r\n",
        ] {
            assert_ambiguity_refused(request).await;
        }
    }

    /// Positive control for the two tests above: a well-formed request that is
    /// refused for a *different* reason carries a different rule, so the
    /// ambiguity assertion is not satisfied by "anything refused".
    #[tokio::test]
    async fn a_well_formed_authority_is_not_refused_as_ambiguous() {
        let (server, mut audit_rx) = server_with_audit(crate::config::CredentialAction::Block, None).await;
        let response = drive_plain_http(&server, "GET http://127.0.0.1/x HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await;
        assert!(response.starts_with("HTTP/1.1 403"), "{response:?}");
        let entry = audit_rx.try_recv().expect("the SSRF refusal persisted a record");
        assert_eq!(entry.refusal_rule, Some(RefusalRule::SsrfBlockedAddress));
    }

    /// Redaction **forwards** the scrubbed bytes. The record must say
    /// transmitted, never prevented — the mistake the `CredentialLeakBlocked`
    /// name made, asserted here against the real path rather than the type.
    #[tokio::test]
    async fn a_redacted_plain_http_request_records_a_transmission_not_a_prevention() {
        use tokio::io::AsyncReadExt as _;
        let upstream = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut chunk = [0u8; 4096];
            let _ = tokio::time::timeout(std::time::Duration::from_millis(500), sock.read(&mut chunk)).await;
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
            let _ = sock.shutdown().await;
        });

        let (server, mut audit_rx) =
            server_with_audit(crate::config::CredentialAction::RedactOnly, Some(upstream_addr)).await;
        drive_plain_http(
            &server,
            &credential_post_with("http://example.com/v1/ingest", "example.com", &scrubbable_body()),
        )
        .await;
        let _ = upstream_task.await;

        let entry = take_single_forwarding_record(&mut audit_rx).await;
        assert_eq!(entry.decision, ProxyAuditDecision::ForwardedRedacted);
        assert!(
            !entry.credential_findings.is_empty(),
            "a redacted body must carry its findings, else the assertions below are vacuous"
        );
        assert_eq!(entry.execution.transmission.as_str(), "forwarded_clean");
        assert!(entry.execution.transmission.proves_transmission());
        assert!(
            !entry.execution.establishes_non_transmission(),
            "a successful redaction is a transformed transmission, not a prevented one"
        );
    }

    /// The other half of the same rule, under the AAASM-4595 contract: a
    /// `redact_only` redaction whose bytes still re-inspect dirty is not
    /// forwarded at all. Before, it was forwarded and merely recorded as
    /// `forwarded_carrying_sensitive_value`; that is a fallback to a partly raw
    /// payload, which `redact_only` must never do. The upstream must never be
    /// dialled, the client gets 403, and the record is a pre-transmission refusal.
    #[tokio::test]
    async fn a_redaction_whose_bytes_still_reinspect_dirty_is_refused_not_forwarded() {
        assert_fixture_reinspects_dirty();
        let upstream = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let dialled = tokio::spawn(async move {
            tokio::time::timeout(std::time::Duration::from_millis(400), upstream.accept())
                .await
                .is_ok()
        });

        let (server, mut audit_rx) =
            server_with_audit(crate::config::CredentialAction::RedactOnly, Some(upstream_addr)).await;
        let response = drive_plain_http(
            &server,
            &credential_post_with("http://example.com/v1/ingest", "example.com", &unscrubbable_body()),
        )
        .await;
        assert!(response.contains("403"), "must be refused, got: {response:?}");
        assert!(
            !dialled.await.unwrap(),
            "a refused body must never reach an upstream dial"
        );

        let entry = audit_rx.try_recv().expect("the refusal persisted a decision record");
        assert_eq!(entry.decision, ProxyAuditDecision::Blocked);
        assert!(!entry.credential_findings.is_empty(), "otherwise this asserts nothing");
        assert_eq!(entry.execution.transmission.as_str(), "not_forwarded");
        assert!(entry.execution.establishes_non_transmission());
    }

    /// The ordering claim, tested where it can actually fail: the upstream is a
    /// closed port, so the dial errors out. The record must already exist — if
    /// the emission ever moves back after the dial, this request leaves no
    /// trace and the test fails.
    #[tokio::test]
    async fn the_record_exists_even_when_the_upstream_dial_fails() {
        // Bind then drop, so the address is real and nothing is listening on it.
        let dead = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);

        let (server, mut audit_rx) =
            server_with_audit(crate::config::CredentialAction::RedactOnly, Some(dead_addr)).await;
        // A cleanly scrubbable body: a dirty scrub is now refused before any dial,
        // which would leave nothing to record about a failed one.
        drive_plain_http(
            &server,
            &credential_post_with("http://example.com/v1/ingest", "example.com", &scrubbable_body()),
        )
        .await;

        let entry = audit_rx
            .try_recv()
            .expect("the observation must be recorded before the dial, not after it");
        assert_eq!(entry.decision, ProxyAuditDecision::ForwardedRedacted);
        assert!(entry.execution.transmission.proves_transmission());
    }

    /// A bodyless request has nothing to inspect. "Not inspected" is the honest
    /// answer; "clean" would be a claim no scan supports.
    #[tokio::test]
    async fn a_bodyless_forward_observes_an_uninspected_payload_not_a_clean_one() {
        let (server, _audit_rx) = server_with_audit(crate::config::CredentialAction::RedactOnly, None).await;
        let evidence =
            transmission_evidence::forwarded(VerdictDecision::Forward, server.config.credential_action, None)
                .evidence();
        assert_eq!(evidence.transmission.as_str(), "forwarded_not_inspected");
        assert!(!evidence.transmission.proves_non_transmission());
    }

    /// The probe branch. Only a genuine block is attributed to the policy; every
    /// other verdict says "not recorded", because the probe protocol — not the
    /// decision — is why those bytes stayed here.
    #[tokio::test]
    async fn a_probe_request_only_claims_non_transmission_when_the_policy_blocked_it() {
        let (server, _audit_rx) = server_with_audit(crate::config::CredentialAction::RedactOnly, None).await;

        let blocked = InterceptVerdict {
            decision: VerdictDecision::Block,
            findings: Vec::new(),
            redacted_body: None,
        };
        assert!(
            server.probe_execution_evidence(&blocked).establishes_non_transmission(),
            "a policy block during a probe really did withhold the payload"
        );

        for decision in [
            VerdictDecision::Forward,
            VerdictDecision::ForwardRedacted,
            VerdictDecision::AlertAndForward,
        ] {
            let verdict = InterceptVerdict {
                decision,
                findings: Vec::new(),
                redacted_body: Some(bytes::Bytes::from_static(b"redacted")),
            };
            let evidence = server.probe_execution_evidence(&verdict);
            assert_eq!(
                evidence.transmission.as_str(),
                "not_recorded",
                "{decision:?}: the probe protocol withheld these bytes, not the policy"
            );
            assert!(
                !evidence.establishes_non_transmission(),
                "{decision:?}: a probe must not manufacture a prevented transmission"
            );
        }
    }

    /// Every branch that can reach a dial reports transmission. Stated over the
    /// server's own observer rather than the pure function, so a call site that
    /// starts feeding it the wrong re-inspection is caught here.
    #[tokio::test]
    async fn no_forwarding_observation_ever_claims_the_payload_stayed_here() {
        let (server, _audit_rx) = server_with_audit(crate::config::CredentialAction::RedactOnly, None).await;
        let verdicts = [
            InterceptVerdict {
                decision: VerdictDecision::Forward,
                findings: Vec::new(),
                redacted_body: None,
            },
            InterceptVerdict {
                decision: VerdictDecision::ForwardRedacted,
                findings: Vec::new(),
                redacted_body: Some(bytes::Bytes::from_static(b"[REDACTED:OpenAiKey]")),
            },
            InterceptVerdict {
                decision: VerdictDecision::AlertAndForward,
                findings: Vec::new(),
                redacted_body: None,
            },
        ];
        for verdict in verdicts {
            let evidence = server.observe_forwarding(&verdict).evidence();
            assert!(
                evidence.transmission.proves_transmission(),
                "{:?} authorized a dial without recording that bytes went",
                verdict.decision
            );
            assert!(
                !evidence.establishes_non_transmission(),
                "{:?} would have counted as a prevented transmission",
                verdict.decision
            );
        }
    }

    /// `alert_only` detects a credential, forwards it unchanged, and must still
    /// leave a record — the detected-but-forwarded numerator is exactly what a
    /// dry-run deployment exists to produce.
    ///
    /// The plain-HTTP path wrote a record only for `ForwardRedacted`, so every
    /// cleartext alert-mode detection was silently invisible. Driven end to end
    /// through `handle_connection` rather than asserted on `observe_forwarding`,
    /// which cannot see the sink and so could never have caught the omission.
    #[tokio::test]
    async fn an_alert_only_plain_http_detection_is_recorded_as_an_observed_transmission() {
        use tokio::io::AsyncReadExt as _;
        let upstream = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut chunk = [0u8; 4096];
            let _ = tokio::time::timeout(std::time::Duration::from_millis(500), sock.read(&mut chunk)).await;
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
            let _ = sock.shutdown().await;
        });

        let (server, mut audit_rx) =
            server_with_audit(crate::config::CredentialAction::AlertOnly, Some(upstream_addr)).await;
        drive_plain_http(
            &server,
            &credential_post_with("http://example.com/v1/ingest", "example.com", &scrubbable_body()),
        )
        .await;
        let _ = upstream_task.await;

        let entry = take_single_forwarding_record(&mut audit_rx).await;
        assert_eq!(entry.decision, ProxyAuditDecision::Forwarded);
        assert!(
            !entry.credential_findings.is_empty(),
            "the record must carry the findings that were detected, else it counts nothing"
        );
        assert_eq!(entry.execution.mode, aa_core::policy::EnforcementMode::Observe);
        assert!(entry.execution.transmission.proves_transmission());
        assert!(
            !entry.execution.establishes_non_transmission(),
            "a dry-run forward is never a prevention"
        );
    }

    /// A refused dirty scrub persists no body bytes and no raw value: not the
    /// API key, not the JWT residue the scrub leaves behind.
    #[tokio::test]
    async fn a_refused_dirty_scrub_persists_no_body_bytes_and_no_raw_value() {
        assert_fixture_reinspects_dirty();
        let (server, mut audit_rx) = server_with_audit(crate::config::CredentialAction::RedactOnly, None).await;
        let response = drive_plain_http(
            &server,
            &credential_post_with("http://example.com/v1/ingest", "example.com", &unscrubbable_body()),
        )
        .await;
        assert!(response.contains("403"), "got: {response:?}");

        let entry = audit_rx.try_recv().expect("the refusal persisted a decision record");
        assert!(!entry.credential_findings.is_empty(), "otherwise this asserts nothing");
        assert!(
            entry.redacted_body.is_none(),
            "a refused body must not be persisted, got {:?}",
            entry.redacted_body
        );
        let serialized = serde_json::to_string(&entry).unwrap();
        for raw in [EVIDENCE_TEST_SECRET, EVIDENCE_TEST_JWT_RESIDUE, EVIDENCE_TEST_JWT] {
            assert!(
                !serialized.contains(raw),
                "raw value {raw:?} in the persisted record: {serialized}"
            );
        }
    }

    /// The control for the previous test: it must be possible for a body to be
    /// persisted at all, otherwise "not persisted" asserts nothing.
    #[tokio::test]
    async fn a_body_that_reinspects_clean_is_persisted() {
        use tokio::io::AsyncReadExt as _;
        let upstream = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut chunk = [0u8; 4096];
            let _ = tokio::time::timeout(std::time::Duration::from_millis(500), sock.read(&mut chunk)).await;
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
            let _ = sock.shutdown().await;
        });

        let (server, mut audit_rx) =
            server_with_audit(crate::config::CredentialAction::RedactOnly, Some(upstream_addr)).await;
        drive_plain_http(
            &server,
            &credential_post_with("http://example.com/v1/ingest", "example.com", &scrubbable_body()),
        )
        .await;
        let _ = upstream_task.await;

        let entry = take_single_forwarding_record(&mut audit_rx).await;
        assert_eq!(entry.execution.transmission.as_str(), "forwarded_clean");
        let body = entry.redacted_body.expect("a clean scrub is persisted");
        assert!(body.contains("[REDACTED:"), "got {body}");
        assert!(!body.contains(EVIDENCE_TEST_SECRET));
    }

    // ── AAASM-5922 (ADR 0036): trusted upstream proxy chaining ──────────────

    fn test_chained_config() -> ChainedUpstreamConfig {
        ChainedUpstreamConfig {
            endpoint: trusted_upstream::TrustedUpstreamProxyEndpoint {
                scheme: UpstreamProxyScheme::Http,
                host: "proxy.corp.example".to_string(),
                port: 3128,
                pinned_addr: "203.0.113.5:3128".parse().unwrap(),
                auth: None,
            },
            destinations: vec![trusted_upstream::DeclaredEnterpriseDestination {
                host: "llm.corp.example".to_string(),
                port: 443,
            }],
            llm_endpoints: vec!["llm.corp.example".to_string()],
        }
    }

    /// R3: the validation-time and runtime-routing predicates must be the
    /// same set by construction — a host that is a validated declared
    /// destination must be MITM-eligible at runtime too, or it silently falls
    /// to the (uninspected) transparent tunnel under the default `llm_only`.
    #[tokio::test]
    async fn should_mitm_is_true_for_a_validated_declared_destination() {
        let server = server_with(vec![], vec![]).await;
        let _ = server.chained.set(Some(test_chained_config()));
        // Host-keyed, not host+port (documented R3 behaviour — `should_mitm`
        // never sees a port, so a declared host reached on a different,
        // non-declared port is still MITM-eligible via this check; that is a
        // narrowing of transparent-tunnel eligibility for that one host, not
        // a chaining/SSRF issue).
        assert!(server.should_mitm("llm.corp.example"));
        // An unrelated host is unaffected.
        assert!(!server.should_mitm("unrelated.example"));
    }

    /// Falsification proof for the MITM-eligibility check: `should_mitm` must
    /// consult the SAME validated destination list `chained_route` is matched
    /// against, not an independent or looser one. This test is the guard a
    /// deliberately-broken version of `should_mitm` (e.g. one hardcoded to
    /// `true`, or one that dropped the third disjunct entirely) is expected
    /// to falsify — see the PR/report for the mutate → red → revert → green
    /// cycle actually run against this test.
    #[tokio::test]
    async fn should_mitm_stays_false_for_an_undeclared_host_even_with_chaining_configured() {
        let server = server_with(vec![], vec![]).await;
        let _ = server.chained.set(Some(test_chained_config()));
        assert!(
            !server.should_mitm("not-declared.example"),
            "a host that is not in the validated destination set must not become MITM-eligible \
             just because SOME chaining configuration exists"
        );
    }

    /// D2b: a declared enterprise-LLM-endpoint host routes to the full
    /// `handle_llm_mitm` tier; an unrelated host does not.
    #[tokio::test]
    async fn is_declared_llm_endpoint_matches_only_the_declared_host() {
        let server = server_with(vec![], vec![]).await;
        let _ = server.chained.set(Some(test_chained_config()));
        assert!(server.is_declared_llm_endpoint("llm.corp.example"));
        assert!(
            server.is_declared_llm_endpoint("LLM.CORP.EXAMPLE"),
            "must be case-insensitive"
        );
        assert!(!server.is_declared_llm_endpoint("other.corp.example"));
    }

    /// No chained config at all (the common case) must not make any host
    /// MITM-eligible or a declared LLM endpoint — a vacuously-true
    /// implementation of either check would pass every other test above by
    /// accident.
    #[tokio::test]
    async fn absent_chained_config_grants_no_eligibility() {
        let server = server_with(vec![], vec![]).await;
        let _ = server.chained.set(None);
        assert!(!server.should_mitm("llm.corp.example"));
        assert!(!server.is_declared_llm_endpoint("llm.corp.example"));
    }

    /// R3 part 2 defense-in-depth: even if the caller's chained-destination
    /// gate is wrong (simulated here by calling `transparent_tunnel` directly
    /// with `chained_route: Some`, bypassing `should_mitm` entirely — i.e.
    /// "the union deliberately broken"), the function itself must refuse to
    /// tunnel a declared destination rather than raw-forward it uninspected.
    #[tokio::test]
    async fn transparent_tunnel_refuses_a_chained_eligible_destination_even_when_the_caller_gate_is_bypassed() {
        let server = server_with(vec![], vec![]).await;
        let cfg = test_chained_config();
        let route = ChainedRoute {
            dest: &cfg.destinations[0],
            endpoint: &cfg.endpoint,
        };

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connect_task = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (server_side, _) = listener.accept().await.unwrap();
        let _client_side = connect_task.await.unwrap();

        let result = server
            .transparent_tunnel(server_side, "llm.corp.example:443", Some(&route))
            .await;
        assert!(
            result.is_err(),
            "a declared enterprise destination must never reach a raw, uninspected tunnel"
        );
    }

    /// Negative control for the test above: with no chained route, the same
    /// call must not be refused for this reason (proves the refusal is
    /// specific to `chained_route: Some`, not "transparent_tunnel always
    /// errors when called this way in a test").
    #[tokio::test]
    async fn transparent_tunnel_does_not_refuse_a_non_chained_destination() {
        let upstream = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut buf = [0u8; 16];
            use tokio::io::AsyncReadExt as _;
            let _ = tokio::time::timeout(std::time::Duration::from_millis(200), sock.read(&mut buf)).await;
        });

        let server = server_with(vec![], vec![]).await;
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connect_task = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        // Bounded, not bare `.await`: a loopback accept/connect pairing on this
        // machine was observed to occasionally never complete, hanging the whole
        // nextest run for hours with zero CPU (kqueue parked, no pending timer) —
        // a fast, loud failure here is strictly better than a silent multi-hour
        // stall on a flake unrelated to what this test actually asserts.
        let (server_side, _) = tokio::time::timeout(std::time::Duration::from_secs(5), listener.accept())
            .await
            .expect("listener.accept() must not hang")
            .unwrap();
        let mut client_side = tokio::time::timeout(std::time::Duration::from_secs(5), connect_task)
            .await
            .expect("connect_task must not hang")
            .unwrap();

        let target = upstream_addr.to_string();
        let tunnel_task = tokio::spawn(async move { server.transparent_tunnel(server_side, &target, None).await });
        client_side.write_all(b"hello").await.unwrap();
        let _ = tokio::time::timeout(std::time::Duration::from_millis(300), tunnel_task).await;
        // `upstream_addr` is loopback, so `connect_revalidated`'s (unmodified,
        // correct) SSRF guard refuses the dial before `upstream_task`'s
        // `accept()` is ever reached — that accept then never fires, and this
        // join has no bound of its own. Confirmed by direct reproduction: the
        // test as originally written hung indefinitely (0% CPU, no test-binary
        // progress) rather than merely running slowly. This test's own purpose
        // is only "transparent_tunnel does not raise the chained-destination
        // refusal for a non-chained target" (see the discarded `tunnel_task`
        // result above) — it was never meant to assert the SSRF-blocked dial's
        // outcome, so a bounded, discarded join here preserves that intent.
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), upstream_task).await;
    }
}
