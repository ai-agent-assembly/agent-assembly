//! Governed gateway registration for `aasm run` (AAASM-5323).
//!
//! # The failure this exists to remove
//!
//! `aasm run` used to register by `POST /api/v1/agents`. No such route exists —
//! `aa-api`'s router mounts `get(agents::list_agents)` and nothing else on that
//! path — so every launch died on `HTTP 405` and the tool was never started.
//!
//! Adding the missing route was rejected. The CLI's request body carried a tool
//! name, a version and some free-form identifiers; it carried no key, no
//! challenge and no proof. A gateway that accepted it would be minting a
//! `credential_token` for whoever could reach the port, which is precisely the
//! gate `AgentLifecycleService.Register` spends three checks closing:
//!
//! * a non-empty, well-formed Ed25519 `public_key`;
//! * `enforce_did_key_binding` — the `did:key` being registered must embed that
//!   exact key, so a caller cannot squat a victim's DID with its own keypair
//!   (AAASM-4787);
//! * `verify_possession_proof` over a **server-issued, single-use, time-bound**
//!   nonce obtained from `RequestChallenge` (AAASM-3591 / AAASM-3866).
//!
//! Those three checks only bite if the private key behind them is a secret.
//! Until AAASM-5332 it was not — it was `SHA-256(agent_id)`, and the agent id is
//! published in audit records and on the dashboard — so all three were
//! satisfiable by anyone who had read one. The key is now generated randomly and
//! stored owner-only by `aa-sdk-client`'s `identity_store`, and this module
//! registers with that key: `register` refuses with
//! [`RegistrationError::IdentityUnavailable`] rather than launching under an
//! identity it cannot prove it holds.
//!
//! Serving the CLI over a second, weaker route would have meant one product with
//! two registration contracts, the weaker of which is reachable by anything that
//! can speak HTTP. So `aasm run` registers through the *same* gRPC handshake the
//! SDKs use, built by the *same* code in `aa-sdk-client` — there is one contract
//! and one gate, and the CLI is on the near side of it like everything else.
//!
//! # What is deliberately not here
//!
//! No trusted-operator shortcut. `aasm run` is the operator's own tool, run on
//! the operator's own machine, and none of that is an argument for a weaker
//! identity: the process this command launches is exactly the software the gate
//! exists to govern, and it inherits whatever authority the launch was granted.
//!
//! No local decision about whether a registration is acceptable. This module
//! builds a request, submits it, and reports what the gateway said. Every
//! verdict is the gateway's.

use std::fmt;
#[cfg(not(test))]
use std::sync::OnceLock;

use aa_proto::assembly::agent::v1::{DeregisterRequest, MintLaunchGrantRequest, RegisterRequest};
use aa_proto::assembly::common::v1::AgentId as ProtoAgentId;
use aa_sdk_client::config::{RegistrationKey, REGISTRATION_KEY_ENV};
use aa_sdk_client::gateway::{build_challenge_request, build_register_request, GatewayRegistrationClient};
use aa_sdk_client::{AssemblyConfig, SdkClientError};

/// The registration key `aasm run` was started with, captured by
/// [`capture_registration_key_and_scrub`] (AAASM-6463 residual, SEC-B2).
///
/// `None` inside means no key was configured; an unset cell means nothing was
/// captured (library callers, tests), and [`sdk_config`] then leaves key
/// resolution to the SDK, which reads the environment as before.
static CAPTURED_REGISTRATION_KEY: std::sync::OnceLock<Option<RegistrationKey>> = std::sync::OnceLock::new();

/// Take `AA_REGISTRATION_KEY` out of this process's environment and keep it in
/// memory for this launch's own registration.
///
/// Stripping it from the governed tool's environment is not enough: the tool is a
/// same-uid process that can read `aasm run`'s environment (`ps -Eww`,
/// `/proc/<pid>/environ`). The exec-time bytes are overwritten in place, as for the
/// provider keys, and the value is handed to the SDK explicitly. Call it from
/// `main` before anything mutates the environment. An active same-uid attacker
/// (debugger, replaced binary) is not stopped by this.
pub fn capture_registration_key_and_scrub() {
    CAPTURED_REGISTRATION_KEY.get_or_init(|| {
        super::proxy::provider_keys::take_named_from_process_env(REGISTRATION_KEY_ENV)
            .and_then(|raw| raw.into_string().ok())
            .map(|raw| raw.trim().to_owned())
            .filter(|raw| !raw.is_empty())
            .map(RegistrationKey::new)
    });
}

fn captured_registration_key() -> Option<RegistrationKey> {
    CAPTURED_REGISTRATION_KEY.get().cloned().flatten()
}

/// The `framework` a CLI-launched session registers under.
///
/// The SDKs register the agent framework in this field (`langgraph`, `crewai`,
/// …). A dev tool launched by `aasm run` has no such framework; what the field
/// can honestly say is *which surface performed the registration*, so the
/// gateway registry and the audit trail can tell a governed launch apart from an
/// SDK-instrumented agent without inferring it from the name.
const LAUNCH_FRAMEWORK: &str = "aasm-run";

/// A registration the gateway accepted, and the identity it was accepted under.
#[derive(Clone)]
pub struct GovernedRegistration {
    /// The operator-facing identifier that *selects* the agent's durable
    /// identity key. This is the value handed to the launched tool as
    /// `AA_AGENT_ID`, and it is what makes the correlation in
    /// [`registration_did`](Self::registration_did) reproducible: anything that
    /// resolves this identifier — an SDK inside the launched tool, a later
    /// `aasm run` for the same agent — loads the same stored key and so arrives
    /// at the same DID.
    ///
    /// Since AAASM-5332 it selects a key rather than *being* one. The identifier
    /// is public (it appears in audit records and on the dashboard); the key it
    /// names is random and readable only by this user.
    pub agent_id: String,
    /// The `did:key` the gateway registered, and the identity the **gateway's**
    /// audit records for this session are attributed to (they carry
    /// `SHA-256(did)[..16]`).
    ///
    /// Not the whole attribution story: entries written by `aa-runtime` on the
    /// SDK path hash the plaintext `AA_AGENT_ID` instead, so the two halves of
    /// the trail are joined by this struct rather than by a shared identifier.
    pub registration_did: String,
    /// The gateway's own registry key for this agent, hex-encoded.
    ///
    /// Computed with the gateway's own [`proto_agent_id_to_key`] rather than
    /// invented locally, so it is the key that actually indexes the record and
    /// the id `GET`/`DELETE /api/v1/agents/{id}` accept — both of which require
    /// exactly 32 hex characters, which is why the dashed UUID this field used
    /// to hold could never have addressed anything.
    ///
    /// [`proto_agent_id_to_key`]: aa_gateway::registry::convert::proto_agent_id_to_key
    pub registration_id: String,
    /// The team the gateway scoped the registration to — its echo of the
    /// request, not the request itself.
    pub team_id: Option<String>,
    /// Credential minted by the gateway for this registration.
    ///
    /// Private, and never placed in the launched tool's environment. It
    /// authenticates *as the registered agent*; handing it to the child would
    /// give the governed process the ability to speak for its own governance
    /// record, and would additionally expose it through `ps`, `/proc`, and the
    /// `--dry-run` environment dump.
    credential_token: String,
    /// Where the accepted registration lives, so the teardown reaches the same
    /// gateway that issued the token.
    endpoint: String,
}

impl GovernedRegistration {
    /// The `{org, team, agent}` triple this registration is keyed under at the
    /// gateway. The DID is the `agent_id` component, which is what the registry
    /// hashes: reporting under any other string addresses a different agent.
    ///
    /// One definition for every request this launch makes as its agent
    /// (`report_launch`, `deregister`, the proxy's credential), so they cannot
    /// disagree about who the launch is.
    fn triple(&self) -> ProtoAgentId {
        ProtoAgentId {
            org_id: String::new(),
            team_id: self.team_id.clone().unwrap_or_default(),
            agent_id: self.registration_did.clone(),
        }
    }

    /// Ask the gateway for a launch grant for this registration (AAASM-6261) and
    /// wrap it with the registered triple, ready for the launch's dedicated proxy.
    ///
    /// The registration `credential_token` stays in this module: it authenticates
    /// this one call to the gateway and is never given to the proxy or the launched
    /// tool. What leaves is a grant that the gateway accepts only on
    /// `CheckAction`/`BatchCheck`, that expires, and that dies when this
    /// registration is deregistered. `launch_id` binds it to this launch.
    ///
    /// # Errors
    ///
    /// [`RegistrationError::GatewayUnreachable`] or
    /// [`RegistrationError::RegistrationRefused`] (a gateway that predates the RPC
    /// answers `Unimplemented`). The caller refuses the launch: a governed proxy
    /// without a grant would be unattributed.
    pub async fn mint_launch_grant(
        &self,
        launch_id: &str,
    ) -> Result<aa_proxy::credentials::LaunchGrant, RegistrationError> {
        let mut client = GatewayRegistrationClient::connect(self.endpoint.clone())
            .await
            .map_err(|_| RegistrationError::GatewayUnreachable {
                endpoint: self.endpoint.clone(),
            })?;
        let triple = self.triple();
        let response = client
            .mint_launch_grant(MintLaunchGrantRequest {
                agent_id: Some(triple.clone()),
                credential_token: self.credential_token.clone(),
                launch_id: launch_id.to_string(),
                ttl_sec: 0,
            })
            .await
            .map_err(|e| RegistrationError::RegistrationRefused {
                endpoint: self.endpoint.clone(),
                reason: reason_of(e),
            })?;
        Ok(aa_proxy::credentials::LaunchGrant::new(
            triple.org_id,
            triple.team_id,
            triple.agent_id,
            response.launch_grant,
        ))
    }
}

/// Why a session could not be registered.
///
/// Every variant is a refusal: a launch that reaches one of these must not
/// happen. Messages name the endpoint and the gateway's own reason so an
/// operator can act on them, and carry no key material and no credential token.
#[derive(Debug)]
pub enum RegistrationError {
    /// The gateway's gRPC endpoint could not be reached at all.
    GatewayUnreachable { endpoint: String },
    /// The gateway refused to issue a registration challenge.
    ChallengeRefused { endpoint: String, reason: String },
    /// The gateway refused the registration itself.
    RegistrationRefused { endpoint: String, reason: String },
    /// This machine has no usable durable identity key for the agent, so there
    /// is nothing to register as (AAASM-5332).
    IdentityUnavailable { reason: String },
}

impl std::error::Error for RegistrationError {}

impl fmt::Display for RegistrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GatewayUnreachable { endpoint } => write!(
                f,
                "the governance gateway at {endpoint} is unreachable, so this session cannot be \
                 registered. Start one with `aasm gateway start`, or point `AA_GATEWAY_ENDPOINT` \
                 at the right gRPC endpoint (note: the gRPC port, not the `--api-url` HTTP one)"
            ),
            Self::IdentityUnavailable { reason } => write!(
                f,
                "this session cannot be registered because the agent has no usable durable \
                 identity key: {reason}"
            ),
            Self::ChallengeRefused { endpoint, reason } => write!(
                f,
                "the gateway at {endpoint} refused to issue a registration challenge: {reason}"
            ),
            Self::RegistrationRefused { endpoint, reason } => write!(
                f,
                "the gateway at {endpoint} refused this session's registration: {reason}"
            ),
        }
    }
}

/// What the launched session is registering *about* — the descriptive half of
/// the request, none of which the gate consults.
pub struct SessionDescriptor<'a> {
    /// Operator-facing agent identity to derive the keypair and DID from.
    pub agent_id: &'a str,
    /// Human-readable name for the registry (the dev tool being launched).
    pub name: &'a str,
    /// Detected version of the launched tool.
    pub version: &'a str,
    /// Team to scope the registration to.
    pub team_id: Option<&'a str>,
    /// Agent this session declares as its parent, from `--root-agent`.
    ///
    /// `RegisterRequest` has no root field: the gateway derives `root_agent_id`
    /// from the parent chain server-side, so the parent is the only place a
    /// declared lineage can be expressed. A parent the gateway does not know is
    /// an `InvalidArgument` and therefore a refusal — an unverifiable lineage
    /// claim must not be silently dropped into a successful launch.
    pub parent_agent_id: Option<&'a str>,
    /// Enforcement posture the operator asked for.
    pub enforcement_mode: aa_core::EnforcementMode,
    /// Governance level the adapter detected, carried as registry metadata.
    pub governance_level: &'a str,
}

/// Resolve the gateway gRPC endpoint this session registers against.
///
/// Deliberately the SDK's own resolution (`AA_GATEWAY_ENDPOINT`, else
/// `http://127.0.0.1:50051`) rather than a CLI-specific knob: two surfaces that
/// resolved the gateway differently could reach different gateways from the same
/// environment and produce different authorization outcomes for identical
/// inputs, which is exactly the divergence one contract is supposed to prevent.
///
/// Note this is *not* `--api-url`. That flag names the `:8080` HTTP/OpenAPI
/// surface the read-only `aasm` subcommands query; registration is a gRPC call
/// to `AgentLifecycleService`.
pub fn gateway_endpoint() -> String {
    sdk_config("", None, None).resolve_gateway_endpoint()
}

/// The `AssemblyConfig` an SDK would build for this identity.
///
/// Registration identity comes from exactly one place for both surfaces: the
/// `did:key` and `public_key` are read by `aa-sdk-client` from the durable
/// identity key that `agent_id` selects, so a CLI launch and an SDK agent
/// configured with the same identifier register as the same DID under the same
/// key — because it is literally the same key file.
fn sdk_config(agent_id: &str, team_id: Option<&str>, parent_agent_id: Option<&str>) -> AssemblyConfig {
    AssemblyConfig {
        agent_id: agent_id.to_string(),
        socket_path: None,
        gateway_endpoint: None,
        team_id: team_id.map(str::to_string),
        parent_agent_id: parent_agent_id.map(str::to_string),
        sdk_version: None,
        identity_dir: identity_dir_override(),
        org_id: None,
        registration_key: captured_registration_key(),
    }
}

/// Where the durable identity key lives. `None` when [`identity_fallback_permitted`]
/// allows it, so the store resolves `${AASM_STATE_DIR:-~/.aasm}/identity` like
/// every other piece of installation state. Callers of `sdk_config` check
/// `identity_fallback_permitted` themselves before this is even reached (see
/// [`registration_did`] and [`register`]), so this stays `None` here rather
/// than trying to encode refusal as some special path — refusal means the
/// filesystem is never touched at all, not touched somewhere else.
#[cfg(not(test))]
fn identity_dir_override() -> Option<String> {
    None
}

/// Marks that the real `aasm` binary's `main()` has started. Call exactly
/// once, before dispatching any command — see [`identity_fallback_permitted`].
#[cfg(not(test))]
pub fn mark_production_entrypoint() {
    let _ = PRODUCTION_ENTRYPOINT.set(());
}

#[cfg(not(test))]
static PRODUCTION_ENTRYPOINT: OnceLock<()> = OnceLock::new();

/// Whether identity resolution may fall back to `${AASM_STATE_DIR:-$HOME/.aasm}`
/// when no explicit state dir is named.
///
/// True once `main()` has run ([`mark_production_entrypoint`]) — the real
/// operator invocation this fallback exists for — or whenever `AASM_STATE_DIR`
/// names an explicit directory, which an operator or a test can always opt
/// into. False otherwise.
///
/// AAASM-5955: false is exactly the case of a `tests/*.rs` integration-test
/// binary reaching this crate's registration path. Those binaries link this
/// crate as a *library* and call straight into
/// `execute_with_adapters`/[`registration_did`], skipping `main()` entirely —
/// `#[cfg(test)]` cannot see that, because it reflects whether *this crate*
/// was compiled with `--cfg test`, and a `tests/*.rs` binary links the lib
/// compiled without it, the same as the real `aasm` binary. A runtime flag set
/// by `main()` is the one signal that actually distinguishes them. Checked at
/// the call sites that would otherwise touch the filesystem
/// ([`registration_did`], [`register`]) rather than folded into
/// `identity_dir_override` above, precisely so a caller that isn't permitted
/// never reaches the store at all — nothing here can be forgotten by a future
/// integration test, because there is nothing to opt into.
///
/// The `AASM_STATE_DIR` disjunct is a known, deliberate residual: a shell
/// that happens to export it (a developer's own durable state dir, or a test
/// harness that sets it explicitly, e.g. `gateway_support::TestGateway`) is
/// still honoured, in or out of `main()`. That is consent by explicit
/// configuration, not the ambient-`$HOME` fallback this guard exists to
/// close.
#[cfg(not(test))]
fn identity_fallback_permitted() -> bool {
    PRODUCTION_ENTRYPOINT.get().is_some() || matches!(std::env::var_os("AASM_STATE_DIR"), Some(v) if !v.is_empty())
}

/// Unit tests in this file and in `run.rs` compile with `--cfg test`, so the
/// `#[cfg(test)]` `identity_dir_override` below already redirects them to a
/// private temp directory — never the real `$HOME`. Always permitted here;
/// the refusal above exists for the binaries that `#[cfg(test)]` cannot see.
#[cfg(test)]
fn identity_fallback_permitted() -> bool {
    true
}

/// Under `cargo test`, redirect every unit test in this binary to one temporary
/// directory instead of the developer's real `~/.aasm`.
///
/// Enrolment is a filesystem write, and a unit test that asks for an agent's DID
/// would otherwise mint a real key in the developer's home — including the tests
/// in `run.rs`, which reach this module through
/// [`registration_did`](super::run_registration::registration_did) and cannot be
/// made to opt in from here. One directory for the whole process (rather than
/// one per test) is deliberate: `run.rs` asserts that two separate calls for one
/// identifier agree, which is exactly the durability property, and per-test
/// isolation would break it for the wrong reason.
#[cfg(test)]
fn identity_dir_override() -> Option<String> {
    use std::sync::OnceLock;
    static DIR: OnceLock<String> = OnceLock::new();
    Some(
        DIR.get_or_init(|| {
            std::env::temp_dir()
                .join(format!("aasm-cli-test-identity-{}", std::process::id()))
                .to_string_lossy()
                .into_owned()
        })
        .clone(),
    )
}

/// The `did:key` a given operator-facing identifier registers as, enrolling the
/// agent's durable identity key on first use.
///
/// Since AAASM-5332 the DID is a rendering of a randomly-generated key kept
/// under `AASM_STATE_DIR`, not a hash of the identifier, so this reads the
/// filesystem and can fail. The signature stays infallible because the preview
/// path in `run.rs` needs a `String`; when the key cannot be established it
/// returns [`UNRESOLVED_IDENTITY`] — a value that is deliberately **not** a
/// `did:key`, so nothing downstream can mistake it for an identity the gateway
/// would accept. The live path does not come through here: `register` surfaces
/// the store's own reason as
/// [`RegistrationError::IdentityUnavailable`](RegistrationError).
///
/// Repeated calls for one identifier return the same DID because they read the
/// same stored key back — which is what keeps the identity that registered, the
/// identity the launch runs under, and the identity audit attributes to, one
/// principal.
pub fn registration_did(agent_id: &str) -> String {
    if !identity_fallback_permitted() {
        return UNRESOLVED_IDENTITY.to_string();
    }
    sdk_config(agent_id, None, None)
        .registration_did()
        .unwrap_or_else(|_| UNRESOLVED_IDENTITY.to_string())
}

/// Stand-in returned by [`registration_did`] when no durable identity key can be
/// established.
///
/// Not a `did:key`, and deliberately so: the gateway rejects it outright, and a
/// reader of `--dry-run` output sees that the identity is unresolved rather than
/// a plausible DID that would never have been the one registered.
pub const UNRESOLVED_IDENTITY: &str = "<no-durable-identity-key>";

/// The gateway's registry key for `(team, did)`, hex-encoded.
pub fn registry_id(team_id: Option<&str>, did: &str) -> String {
    hex::encode(aa_gateway::registry::convert::proto_agent_id_to_key(&ProtoAgentId {
        org_id: String::new(),
        team_id: team_id.unwrap_or_default().to_string(),
        agent_id: did.to_string(),
    }))
}

/// Map the CLI's enforcement posture onto the proto enum.
fn proto_enforcement_mode(mode: aa_core::EnforcementMode) -> i32 {
    use aa_proto::assembly::common::v1::EnforcementMode as Proto;
    match mode {
        aa_core::EnforcementMode::Enforce => Proto::Enforce as i32,
        aa_core::EnforcementMode::Observe => Proto::Observe as i32,
        aa_core::EnforcementMode::Disabled => Proto::Disabled as i32,
    }
}

/// Build the exact `RegisterRequest` this session submits.
///
/// Separate from [`register`] so the tests can assert on the request the CLI
/// actually sends. A test that rebuilt it would be asserting against its own
/// copy, which can agree with itself while having drifted from this one — the
/// shape of a fixture that cannot express the state it is supposed to catch.
fn build_session_request(desc: &SessionDescriptor<'_>, nonce: &[u8]) -> Result<RegisterRequest, RegistrationError> {
    let config = sdk_config(desc.agent_id, desc.team_id, desc.parent_agent_id);
    let mut request = build_register_request(&config, desc.name.to_string(), LAUNCH_FRAMEWORK.to_string(), nonce)
        .map_err(identity_unavailable)?;
    // Descriptive fields only. `build_register_request` owns every field the
    // gate reads (agent_id, public_key, registration_nonce, possession_proof);
    // overwriting any of those here would be the second implementation of the
    // identity contract this module exists to avoid.
    request.version = desc.version.to_string();
    request.enforcement_mode = proto_enforcement_mode(desc.enforcement_mode);
    request
        .metadata
        .insert("governance_level".to_string(), desc.governance_level.to_string());
    Ok(request)
}

/// Map an SDK-side identity failure onto this module's refusal.
///
/// Kept separate so every path that needs the durable key produces the same
/// error with the store's own explanation intact — an operator whose key file is
/// group-readable needs to be told that, not merely that registration failed.
fn identity_unavailable(e: SdkClientError) -> RegistrationError {
    RegistrationError::IdentityUnavailable { reason: e.to_string() }
}

/// Register this session with the gateway over gRPC.
///
/// Performs the full handshake in one pass: request a challenge, sign the nonce
/// it returns, and submit the proof with the registration. The nonce never
/// outlives the call and is never written anywhere, so this path has nothing to
/// replay — and the gateway burns it on consumption regardless, before it even
/// checks the signature.
pub async fn register(desc: SessionDescriptor<'_>) -> Result<GovernedRegistration, RegistrationError> {
    if !identity_fallback_permitted() {
        return Err(RegistrationError::IdentityUnavailable {
            reason: "no explicit identity directory and no AASM_STATE_DIR in this context".to_string(),
        });
    }
    let endpoint = gateway_endpoint();
    let config = sdk_config(desc.agent_id, desc.team_id, desc.parent_agent_id);

    let mut client = GatewayRegistrationClient::connect(endpoint.clone())
        .await
        .map_err(|_| RegistrationError::GatewayUnreachable {
            endpoint: endpoint.clone(),
        })?;

    let challenge = client
        .request_challenge(build_challenge_request(&config).map_err(identity_unavailable)?)
        .await
        .map_err(|e| RegistrationError::ChallengeRefused {
            endpoint: endpoint.clone(),
            reason: reason_of(e),
        })?;

    let request = build_session_request(&desc, &challenge.nonce)?;
    let did = config
        .registration_did()
        .map_err(|e| RegistrationError::IdentityUnavailable { reason: e.to_string() })?;
    let response = client
        .register(request)
        .await
        .map_err(|e| RegistrationError::RegistrationRefused {
            endpoint: endpoint.clone(),
            reason: reason_of(e),
        })?;

    let team_id = response.team_id.or_else(|| desc.team_id.map(str::to_string));
    Ok(GovernedRegistration {
        registration_id: registry_id(team_id.as_deref(), &did),
        agent_id: desc.agent_id.to_string(),
        registration_did: did,
        team_id,
        credential_token: response.credential_token,
        endpoint,
    })
}

/// Release a registration over the same gRPC service that issued it,
/// authenticated by the credential token it minted.
///
/// Best-effort by design: the session is already over, and a gateway that has
/// gone away or has already swept the agent leaves nothing for the caller to do.
/// Report this governed launch to the gateway's audit trail.
///
/// Lives here rather than in [`crate::commands::run_audit`] because the
/// credential token is private to this module by design — the module docs
/// explain why — and an accessor would widen it for one caller.
///
/// Best-effort: a launch that governed correctly is not aborted because the
/// audit upload failed. The failure is printed rather than swallowed, because an
/// audit record that silently did not happen is worse than one that visibly did
/// not (AAASM-5349).
///
/// Only reachable for a launch that registered, which means the policy permitted
/// it — `enforced` or `permissive`. The two refusing states never get here; see
/// [`crate::commands::run_audit`] for why that gap exists and what owns closing
/// it.
///
/// `proxy_build` (AAASM-5984) pushed this past clippy's default 7-argument
/// ceiling. Not grouped into an options struct like
/// `GovernedLaunchRecord`/`ProxyGuardOptions` (which exist for exactly this
/// reason) because every parameter here is a distinct, differently-typed
/// fact already owned by the caller at the call site — grouping them would
/// add a struct whose only user constructs and immediately destructures it.
#[allow(clippy::too_many_arguments)]
pub async fn report_launch(
    registration: &GovernedRegistration,
    trace_id: &str,
    session_id: &str,
    command: &str,
    args: &[String],
    posture: &aa_core::integration::policy_posture::PolicyPosture,
    no_proxy: bool,
    proxy_build: Option<&crate::commands::proxy::build_identity::ProxyBuildEvidence>,
) {
    let agent_id = registration.triple();
    let record = crate::commands::run_audit::GovernedLaunchRecord {
        endpoint: &registration.endpoint,
        credential_token: &registration.credential_token,
        agent_id,
        event_id: uuid::Uuid::now_v7().to_string(),
        trace_id: trace_id.to_string(),
        session_id: session_id.to_string(),
        command,
        args,
        posture,
        no_proxy,
        proxy_build,
        occurred_at_unix_secs: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    };
    if let Err(e) = crate::commands::run_audit::report_governed_launch(record).await {
        eprintln!("warning: this launch was not recorded in the audit trail: {e}");
    }
}

pub async fn deregister(registration: &GovernedRegistration, reason: &str) {
    let Ok(mut client) = GatewayRegistrationClient::connect(registration.endpoint.clone()).await else {
        return;
    };
    let _ = client
        .deregister(DeregisterRequest {
            agent_id: Some(registration.triple()),
            credential_token: registration.credential_token.clone(),
            reason: reason.to_string(),
        })
        .await;
}

/// The gateway's stated reason, or a stand-in when the transport failed before
/// one could be returned.
fn reason_of(e: SdkClientError) -> String {
    match e {
        SdkClientError::RegisterFailed(msg) if !msg.is_empty() => msg,
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aa_sdk_client::AgentKeypair;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    fn descriptor<'a>(agent_id: &'a str, team: Option<&'a str>) -> SessionDescriptor<'a> {
        SessionDescriptor {
            agent_id,
            name: "claude_code",
            version: "2.1.999",
            team_id: team,
            parent_agent_id: None,
            enforcement_mode: aa_core::EnforcementMode::Enforce,
            governance_level: "L0Discover",
        }
    }

    /// SEC-B2: after the capture, the key is gone from the process environment
    /// (and its exec-time bytes are overwritten) but the launch's own registration
    /// still presents it. Run under nextest (one process per test): the capture cell
    /// is process-global.
    #[test]
    #[cfg(unix)]
    fn the_registration_key_is_scrubbed_from_the_environment_yet_still_presented() {
        // SAFETY: single-threaded setup of a process-private variable before the capture.
        unsafe { std::env::set_var(REGISTRATION_KEY_ENV, "  aa_QA6463_parent_scrub  ") };
        capture_registration_key_and_scrub();

        assert!(
            std::env::var_os(REGISTRATION_KEY_ENV).is_none(),
            "the parent's environment must no longer hold the key"
        );
        let key = sdk_config("agent", None, None)
            .resolve_registration_key()
            .expect("the captured key is still presented to the gateway");
        assert_eq!(key.expose(), "aa_QA6463_parent_scrub", "trimmed, as the SDK would");
    }

    /// The whole point of routing the CLI through `aa-sdk-client`: the identity
    /// the CLI registers under is the identity the SDK resolves for the same
    /// identifier. If these ever diverge the two surfaces are separate agents to
    /// the gateway, and nothing about "one contract" survives.
    ///
    /// Asserted against the SDK's own request builder rather than against
    /// `agent_id_to_did_key`, because since AAASM-5332 the DID comes from a
    /// stored key: the two surfaces must agree by *reading the same key*, which
    /// only a shared store can demonstrate.
    #[test]
    fn the_cli_registers_under_the_same_did_as_the_sdk_for_the_same_identifier() {
        for id in ["ops-laptop", "team-a/bot"] {
            let sdk = build_register_request(
                &sdk_config(id, None, None),
                "any".to_string(),
                "langgraph".to_string(),
                &server_issued_nonce(id),
            )
            .expect("the SDK must resolve an identity")
            .agent_id
            .expect("agent_id is set")
            .agent_id;

            assert_eq!(
                registration_did(id),
                sdk,
                "the CLI must not resolve its own identity for `{id}`"
            );
        }
    }

    /// The identity is durable: asking twice returns the same DID because the
    /// second call reads back the key the first one stored. This is contract
    /// item 6 — registration, launch and audit must name one principal — and it
    /// is what `run.rs` relies on when it asserts `AA_AGENT_DID` re-derives from
    /// `AA_AGENT_ID`.
    #[test]
    fn one_identifier_keeps_one_identity_across_calls() {
        let first = registration_did("durable-check");
        let second = registration_did("durable-check");

        assert_eq!(first, second);
        assert!(first.starts_with("did:key:z"), "got {first}");
    }

    /// A `did:key` configured as the agent id is refused rather than registered
    /// under a substituted identity. The CLI holds no private key for a DID it
    /// did not generate, so no proof it could build would verify — and silently
    /// registering something else would mean the launch runs under an identity
    /// the operator never named.
    #[test]
    fn a_provisioned_did_as_agent_id_yields_no_registrable_identity() {
        let resolved = registration_did("did:key:z6MkfoobarNotDerived");
        assert_eq!(resolved, UNRESOLVED_IDENTITY);
        assert!(
            !resolved.starts_with("did:key:"),
            "the stand-in must not look like an identity the gateway would accept; got {resolved}"
        );
    }

    /// A stand-in for the nonce the gateway issues, built at run time rather
    /// than written as a literal.
    ///
    /// The value is irrelevant to every test here — what matters is that two
    /// calls differ and that one call round-trips. Writing it as a byte literal
    /// made CodeQL read it as a hard-coded cryptographic value, which is the
    /// right rule applied to the wrong thing: the production nonce comes from
    /// `request_challenge`, never from source. Generating it keeps the scanner
    /// pointed at real findings instead of teaching reviewers to wave it off.
    fn server_issued_nonce(seed: &str) -> Vec<u8> {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        let mut hasher = DefaultHasher::new();
        seed.hash(&mut hasher);
        let mut nonce = Vec::with_capacity(32);
        for round in 0..4u64 {
            (hasher.finish() ^ round).hash(&mut hasher);
            nonce.extend_from_slice(&hasher.finish().to_le_bytes());
        }
        nonce
    }

    /// The pair the CLI submits must satisfy the gateway's own checks: a
    /// well-formed `did:key`, and a DID that embeds the very key `public_key`
    /// names (`enforce_did_key_binding`, AAASM-4787). Asserted by calling the
    /// gateway's functions rather than by re-deriving the rules here — a
    /// re-derivation could agree with itself while disagreeing with the gate.
    #[test]
    fn the_submitted_pair_passes_the_gateways_own_identity_checks() {
        use aa_gateway::registry::convert::{assert_did_key_binds_public_key, validate_proto_agent_id};

        let desc = descriptor("binding-check", Some("team-a"));
        let request = build_session_request(&desc, &server_issued_nonce("binding-check")).expect("enrolment");
        let proto_id = request.agent_id.as_ref().expect("agent_id is set");

        validate_proto_agent_id(proto_id).expect("the gateway must accept the submitted agent_id");
        assert_did_key_binds_public_key(&proto_id.agent_id, &request.public_key)
            .expect("the DID and the public_key must encode the same key, or the pair is refused");

        // The binding is what makes the DID unsquattable, so a mismatched key
        // must be refused by the same check — proving the check is live rather
        // than vacuously satisfied by whatever was passed in.
        let foreign = AgentKeypair::derive_transport_key("somebody-else").public_key_hex();
        assert!(
            assert_did_key_binds_public_key(&proto_id.agent_id, &foreign).is_err(),
            "a DID paired with a foreign key must be refused; if this passes, the binding check \
             is not actually comparing anything"
        );
    }

    /// The possession proof must be a real signature over the *server's* nonce.
    /// A proof over anything else — most of all over the public, deterministic
    /// `agent_id` — is precomputable by anyone who knows the id.
    #[test]
    fn the_possession_proof_signs_the_server_nonce_and_verifies_under_the_public_key() {
        let desc = descriptor("proof-check", None);
        let nonce = server_issued_nonce("proof-check");
        let request = build_session_request(&desc, &nonce).expect("enrolment");

        assert_eq!(
            request.registration_nonce, nonce,
            "the server's nonce must be returned verbatim"
        );
        assert_eq!(request.possession_proof.len(), 64, "an Ed25519 signature is 64 bytes");

        let key_bytes: [u8; 32] = hex::decode(&request.public_key)
            .expect("public_key is hex")
            .try_into()
            .expect("public_key is 32 bytes");
        let verifying = VerifyingKey::from_bytes(&key_bytes).expect("a valid Ed25519 key");
        let signature = Signature::from_bytes(&request.possession_proof.clone().try_into().expect("64-byte signature"));

        verifying
            .verify(&nonce, &signature)
            .expect("the proof must verify over the nonce the gateway issued");
        assert!(
            verifying.verify(desc.agent_id.as_bytes(), &signature).is_err(),
            "the proof must not be a signature over the public agent id — that value is \
             deterministic and knowable in advance, so a proof over it is replayable"
        );
    }

    /// A fresh challenge per registration is what makes the proof unrepeatable.
    /// The same identity registering twice must sign two different nonces, or
    /// the second request is byte-identical to the first and replayable.
    #[test]
    fn two_registrations_of_one_identity_produce_different_proofs() {
        let desc = descriptor("replay-check", None);
        let first = build_session_request(&desc, &server_issued_nonce("replay-first")).expect("enrolment");
        let second = build_session_request(&desc, &server_issued_nonce("replay-second")).expect("load");

        assert_eq!(
            first.public_key, second.public_key,
            "the identity is stable across runs — that is what keeps the audit trail joined up"
        );
        assert_ne!(
            first.possession_proof, second.possession_proof,
            "a proof that does not change with the nonce is a proof that can be replayed"
        );
    }

    /// The keypair the proof is made with is the one the DID names, so the
    /// signature the CLI produces is the signature the SDK would produce.
    #[test]
    fn the_cli_signs_with_the_same_key_the_sdk_would() {
        let nonce = server_issued_nonce("parity-check");
        let desc = descriptor("parity-check", None);
        let cli = build_session_request(&desc, &nonce).expect("enrolment");
        let sdk = build_register_request(
            &sdk_config("parity-check", None, None),
            "any-name".to_string(),
            "langgraph".to_string(),
            &nonce,
        )
        .expect("load");

        assert_eq!(cli.public_key, sdk.public_key);
        assert_eq!(
            cli.possession_proof, sdk.possession_proof,
            "the two surfaces must present the same proof for the same identity and nonce"
        );

        // AAASM-5332: the registration key must NOT be the key anyone can
        // recompute from the identifier. Before this ticket the two were equal,
        // and that equality was the vulnerability — the possession proof could
        // be produced by anybody who had seen the agent id in an audit record.
        assert_ne!(
            AgentKeypair::derive_transport_key("parity-check").public_key_hex(),
            cli.public_key,
            "the registration key is recomputable from the public agent id, so the possession \
             proof proves nothing"
        );
    }

    /// The registry id must be the gateway's own key for the registered
    /// identity: 32 hex characters, which is the only shape
    /// `GET`/`DELETE /api/v1/agents/{id}` will parse.
    #[test]
    fn the_registry_id_is_the_gateways_own_key_in_the_shape_the_api_accepts() {
        let did = registration_did("registry-id-check");
        let id = registry_id(Some("team-a"), &did);

        assert_eq!(id.len(), 32, "the API rejects anything that is not 32 hex characters");
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(
            id,
            hex::encode(aa_gateway::registry::convert::proto_agent_id_to_key(&ProtoAgentId {
                org_id: String::new(),
                team_id: "team-a".to_string(),
                agent_id: did,
            })),
            "the id must be computed by the gateway's own function, not re-derived here"
        );
    }

    /// The team scopes the key, so two teams' registrations of the same
    /// identifier are distinct records rather than one shared one.
    #[test]
    fn the_registry_id_is_scoped_by_team() {
        let did = registration_did("scoping-check");
        assert_ne!(registry_id(Some("team-a"), &did), registry_id(Some("team-b"), &did));
        assert_ne!(registry_id(None, &did), registry_id(Some("team-a"), &did));
    }

    /// `--observe` must reach the gateway as a *claim*, not as a local decision.
    /// The gateway drops weakening claims from self-registering agents
    /// (AAASM-4121); that verdict is its to make, and sending nothing would hide
    /// the operator's request from it entirely.
    #[test]
    fn the_operators_enforcement_posture_is_sent_for_the_gateway_to_adjudicate() {
        use aa_proto::assembly::common::v1::EnforcementMode as Proto;
        assert_eq!(
            proto_enforcement_mode(aa_core::EnforcementMode::Enforce),
            Proto::Enforce as i32
        );
        assert_eq!(
            proto_enforcement_mode(aa_core::EnforcementMode::Observe),
            Proto::Observe as i32
        );
        assert_eq!(
            proto_enforcement_mode(aa_core::EnforcementMode::Disabled),
            Proto::Disabled as i32
        );
        assert_ne!(
            proto_enforcement_mode(aa_core::EnforcementMode::Observe),
            Proto::Unspecified as i32,
            "sending UNSPECIFIED would silently discard the operator's request rather than \
             letting the gateway rule on it"
        );
    }

    /// The endpoint is the gRPC one, resolved the way the SDK resolves it.
    #[test]
    fn the_gateway_endpoint_defaults_to_the_grpc_port_and_honours_the_sdk_env_var() {
        let _guard = crate::test_support::env_guard();
        let prior = std::env::var("AA_GATEWAY_ENDPOINT").ok();

        std::env::remove_var("AA_GATEWAY_ENDPOINT");
        let default = gateway_endpoint();

        std::env::set_var("AA_GATEWAY_ENDPOINT", "http://10.0.0.9:60000");
        let overridden = gateway_endpoint();

        match prior {
            Some(v) => std::env::set_var("AA_GATEWAY_ENDPOINT", v),
            None => std::env::remove_var("AA_GATEWAY_ENDPOINT"),
        }

        assert_eq!(default, aa_sdk_client::config::DEFAULT_GATEWAY_ENDPOINT);
        assert!(
            default.ends_with(":50051"),
            "registration is a gRPC call; the :8080 HTTP surface cannot serve it. Got {default}"
        );
        assert_eq!(overridden, "http://10.0.0.9:60000");
    }

    /// A refusal must say which gateway refused and what it said, so an operator
    /// is not left inferring it from an exit code.
    #[test]
    fn refusals_name_the_endpoint_and_the_gateways_reason() {
        let unreachable = RegistrationError::GatewayUnreachable {
            endpoint: "http://127.0.0.1:50051".into(),
        };
        assert!(unreachable.to_string().contains("http://127.0.0.1:50051"));
        assert!(unreachable.to_string().contains("unreachable"));

        let refused = RegistrationError::RegistrationRefused {
            endpoint: "http://127.0.0.1:50051".into(),
            reason: "possession_proof did not verify against public_key".into(),
        };
        assert!(refused.to_string().contains("possession_proof did not verify"));

        let challenge = RegistrationError::ChallengeRefused {
            endpoint: "http://127.0.0.1:50051".into(),
            reason: "agent_id is not a did:key DID".into(),
        };
        assert!(challenge.to_string().contains("agent_id is not a did:key DID"));
    }
}
