//! Direct gateway gRPC client for agent registration (AAASM-3396).
//!
//! Per ADR 0004, the SDK enforcement path is SDK → `aa-sdk-client` → core.
//! `CheckAction` reaches the gateway via the `aa-runtime` UDS forward and stays
//! that way. The one gap this module closes is **registration**: nothing on the
//! SDK path called `AgentLifecycleService.Register`, so the gateway never issued
//! a `credential_token` — and a registered agent's later `CheckAction` would be
//! denied by the gateway's `validate_credential_token` for lacking one.
//!
//! This module gives `aa-sdk-client` a *direct* gRPC client to the gateway's
//! `AgentLifecycleService.Register` RPC. The returned `credential_token` is held
//! by the [`AssemblyClient`](crate::client::AssemblyClient) and attached to
//! subsequent `CheckActionRequest`s (see `query_policy`).

use aa_proto::assembly::agent::v1::agent_lifecycle_service_client::AgentLifecycleServiceClient;
use aa_proto::assembly::agent::v1::{
    ChallengeRequest, ChallengeResponse, DeregisterRequest, DeregisterResponse, MintLaunchGrantRequest,
    MintLaunchGrantResponse, RegisterRequest, RegisterResponse,
};
use aa_proto::assembly::common::v1::AgentId as ProtoAgentId;
use tonic::transport::Channel;

use crate::config::{AssemblyConfig, RegistrationKey};
use crate::error::SdkClientError;
use crate::keypair::AgentKeypair;

/// Thin wrapper over the generated `AgentLifecycleServiceClient`, scoped to the
/// SDK's only direct gateway call: `Register`.
pub struct GatewayRegistrationClient {
    client: AgentLifecycleServiceClient<Channel>,
    /// The endpoint is plain `http://` to a host that is not loopback: a bearer
    /// credential sent over it is readable by anyone on the path (SEC-B3).
    cleartext_remote: bool,
}

/// Whether `endpoint` would carry a bearer credential in clear text across a network.
///
/// Only a loopback host is treated as confidential. **`https://` is not exempt**: this
/// workspace builds tonic with only its `transport` feature, and without a TLS feature
/// tonic does not refuse an `https://` URI, it connects without TLS (pinned by
/// `an_https_endpoint_is_not_tls_in_this_build`). So today an `https://` gateway on another
/// host carries the key in clear text just like `http://`. When a tonic TLS feature is
/// enabled for this crate and the channel is built with a TLS config, exempt `https://`
/// here and replace that test with a handshake test.
///
/// An endpoint that does not parse counts as cleartext-remote, so the check fails closed.
///
/// Scope: this guards the registration key (SEC-B3). The per-registration `credential_token`
/// used by `deregister` and `mint_launch_grant` is a separate bearer credential that is not
/// covered here.
pub fn endpoint_is_cleartext_remote(endpoint: &str) -> bool {
    let Ok(uri) = endpoint.parse::<tonic::transport::Uri>() else {
        return true;
    };
    let Some(host) = uri.host() else {
        return true;
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.eq_ignore_ascii_case("localhost") {
        return false;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => !ip.is_loopback(),
        Err(_) => true,
    }
}

/// Maximum accepted gRPC decode size for gateway responses, in bytes (4 MiB).
///
/// tonic's implicit default is already 4 MiB, but the gateway endpoint is
/// attacker-influenceable and a future codegen/tonic bump could change that
/// implicit default; pin it explicitly so a hostile or misconfigured gateway
/// cannot force an unbounded response buffer (AAASM-3996). A `RegisterResponse`
/// / `ChallengeResponse` is a few hundred bytes, so 4 MiB is comfortably
/// generous.
/// gRPC metadata key the gateway reads the operator registration key from.
const REGISTRATION_KEY_METADATA_KEY: &str = "x-aa-registration-key";

const MAX_DECODING_MESSAGE_SIZE: usize = 4 * 1024 * 1024;

impl GatewayRegistrationClient {
    /// Connect to the gateway gRPC endpoint (e.g. `"http://127.0.0.1:50051"`).
    pub async fn connect(endpoint: String) -> Result<Self, SdkClientError> {
        let endpoint_for_check = endpoint.clone();
        let client = AgentLifecycleServiceClient::connect(endpoint)
            .await
            .map_err(|_| SdkClientError::GatewayUnreachable)?
            .max_decoding_message_size(MAX_DECODING_MESSAGE_SIZE);
        Ok(Self {
            client,
            cleartext_remote: endpoint_is_cleartext_remote(&endpoint_for_check),
        })
    }

    /// Call `AgentLifecycleService.RequestChallenge` to obtain a fresh
    /// server-issued possession-proof nonce (AAASM-3866). The agent signs the
    /// returned `nonce` and submits it via [`build_register_request`] so the
    /// gateway can verify possession over an unpredictable value rather than the
    /// public, deterministic `agent_id`.
    pub async fn request_challenge(&mut self, request: ChallengeRequest) -> Result<ChallengeResponse, SdkClientError> {
        let resp = self
            .client
            .request_challenge(request)
            .await
            .map_err(|status| SdkClientError::RegisterFailed(status.message().to_string()))?;
        Ok(resp.into_inner())
    }

    /// Call `AgentLifecycleService.Register` and return the response.
    pub async fn register(&mut self, request: RegisterRequest) -> Result<RegisterResponse, SdkClientError> {
        self.register_with_key(request, None).await
    }

    /// Like [`register`](Self::register), presenting an operator registration
    /// key in the `x-aa-registration-key` metadata so the gateway can bind the
    /// agent to the key's organization (AAASM-6444). The key travels in metadata,
    /// not the body, so it is never part of the signed registration message.
    ///
    /// The key is a bearer credential. A key is refused, before anything is sent, when the
    /// gateway endpoint is not on loopback (SEC-B3): this build has no TLS for the channel,
    /// so `https://` does not help (see [`endpoint_is_cleartext_remote`]).
    pub async fn register_with_key(
        &mut self,
        request: RegisterRequest,
        key: Option<&RegistrationKey>,
    ) -> Result<RegisterResponse, SdkClientError> {
        let mut request = tonic::Request::new(request);
        if let Some(key) = key {
            if self.cleartext_remote {
                return Err(SdkClientError::RegisterFailed(
                    "registration key refused: the gateway endpoint is not on loopback and this build has no TLS \
                     for the gateway channel, so the key would cross the network in clear text"
                        .to_string(),
                ));
            }
            let mut value = key
                .expose()
                .parse::<tonic::metadata::MetadataValue<tonic::metadata::Ascii>>()
                .map_err(|_| {
                    SdkClientError::RegisterFailed("registration key is not valid gRPC metadata".to_string())
                })?;
            // Keeps the key out of `Debug` output of the request and out of HTTP/2
            // header-compression indexing on the wire.
            value.set_sensitive(true);
            request.metadata_mut().insert(REGISTRATION_KEY_METADATA_KEY, value);
        }
        let resp = self
            .client
            .register(request)
            .await
            .map_err(|status| SdkClientError::RegisterFailed(status.message().to_string()))?;
        Ok(resp.into_inner())
    }

    /// Call `AgentLifecycleService.Deregister` to release the registration this
    /// client obtained.
    ///
    /// Lives here rather than being re-implemented per caller for the same
    /// reason `register` does: deregistration is authenticated by the
    /// `credential_token` `register` minted, so the two halves of one
    /// registration must not be able to drift onto different transports. The
    /// REST `DELETE /api/v1/agents/{id}` route is *not* an equivalent — it is
    /// authenticated by an operator bearer token rather than by the agent's own
    /// credential, so reaching for it would authorise the teardown under a
    /// different principal than the one that registered (AAASM-5323).
    pub async fn deregister(&mut self, request: DeregisterRequest) -> Result<DeregisterResponse, SdkClientError> {
        let resp = self
            .client
            .deregister(request)
            .await
            .map_err(|status| SdkClientError::RegisterFailed(status.message().to_string()))?;
        Ok(resp.into_inner())
    }

    /// Call `AgentLifecycleService.MintLaunchGrant` (AAASM-6261): a short-lived
    /// grant, valid only on `CheckAction`/`BatchCheck`, bound to the calling
    /// agent and one launch, authenticated by the registration `credential_token`
    /// in the request exactly as [`deregister`](Self::deregister) is.
    pub async fn mint_launch_grant(
        &mut self,
        request: MintLaunchGrantRequest,
    ) -> Result<MintLaunchGrantResponse, SdkClientError> {
        let resp = self
            .client
            .mint_launch_grant(request)
            .await
            .map_err(|status| SdkClientError::RegisterFailed(status.message().to_string()))?;
        Ok(resp.into_inner())
    }
}

/// The `ProtoAgentId` triple this config's durable identity registers as:
/// `org_id` (the configured *claim*, empty when none — the gateway decides the
/// authoritative org from the registration key, AAASM-6444),
/// `team_id` from config, and the `did:key` derived from the durable keypair.
///
/// Shared by [`build_challenge_request`] and [`build_register_request`] so the
/// two requests of one possession-proof handshake name the identical triple —
/// and by [`AssemblyClient::register`](crate::client::AssemblyClient::register),
/// which stores this exact value for `query_policy` to substitute later
/// (AAASM-6057). Before AAASM-6057 that substitution re-derived only the DID
/// through a separate call, which is what let `team_id` drift out of sync: the
/// gateway's registry key is the whole triple, so a caller-supplied `team_id`
/// on `CheckActionRequest` (every FFI shim sends an empty one) still missed
/// the registered record even after AAASM-5835 corrected `agent_id` alone.
pub(crate) fn registered_identity(config: &AssemblyConfig, keypair: &AgentKeypair) -> ProtoAgentId {
    ProtoAgentId {
        org_id: config.org_id.clone().unwrap_or_default(),
        team_id: config.team_id.clone().unwrap_or_default(),
        agent_id: keypair.did_key(),
    }
}

/// Build the `ChallengeRequest` for the registration possession-proof handshake
/// (AAASM-3866).
///
/// Loads the same durable [`AgentKeypair`] as [`build_register_request`] so the
/// `agent_id` + `public_key` the challenge is bound to match the ones the agent
/// later registers with — the gateway binds the nonce to that exact pair and
/// `Register` will refuse a proof presented for a different one.
pub fn build_challenge_request(config: &AssemblyConfig) -> Result<ChallengeRequest, SdkClientError> {
    let keypair = identity_keypair(config)?;
    Ok(ChallengeRequest {
        agent_id: Some(registered_identity(config, &keypair)),
        public_key: keypair.public_key_hex(),
    })
}

/// Build the `RegisterRequest` the gateway requires from the SDK config.
///
/// The `did:key`, the `public_key` and the possession proof all come from one
/// load of the agent's **durable identity key** (AAASM-5332), so the DID and the
/// `public_key` encode the same valid Ed25519 key — which is what the gateway's
/// `enforce_did_key_binding` requires — and the signature is made with the
/// private half of that same key.
///
/// The DID is taken from the keypair rather than resolved separately, so the
/// binding the gateway checks holds *by construction*: there is no arrangement
/// of configuration under which this function can emit a DID and a `public_key`
/// that name different keys.
///
/// `nonce` is the server-issued challenge from [`build_challenge_request`] +
/// `request_challenge` (AAASM-3866); the possession proof signs it so the proof
/// cannot be precomputed or replayed. Since AAASM-5332 the signing key is
/// randomly generated and stored owner-only rather than derived from the public
/// agent id, so the proof now demonstrates possession of a secret rather than
/// the ability to hash a published string.
pub fn build_register_request(
    config: &AssemblyConfig,
    name: String,
    framework: String,
    nonce: &[u8],
) -> Result<RegisterRequest, SdkClientError> {
    let keypair = identity_keypair(config)?;

    // AAASM-3591 / AAASM-3866: prove possession of the private key by signing the
    // server-issued nonce. The gateway verifies this over the same nonce before
    // minting a credential_token.
    let possession_proof = keypair.sign(nonce).to_vec();

    Ok(RegisterRequest {
        agent_id: Some(registered_identity(config, &keypair)),
        name,
        framework,
        version: env!("CARGO_PKG_VERSION").to_string(),
        public_key: keypair.public_key_hex(),
        parent_agent_id: config.parent_agent_id.clone(),
        possession_proof,
        registration_nonce: nonce.to_vec(),
        // `identity_keypair` is always the durable store (AAASM-5332), never a key
        // derived from the agent id, so this holds for every request built here.
        // Requests assembled anywhere else leave it unset and so never re-bind.
        durable_identity_key: true,
        ..Default::default()
    })
}

/// Load the agent's durable identity key, mapping the store's refusal onto the
/// SDK's error type.
///
/// A failure here is a refusal to register, never a fallback: an agent whose
/// durable key cannot be established has no identity to present, and presenting
/// a computable stand-in is precisely the defect AAASM-5332 removed.
fn identity_keypair(config: &AssemblyConfig) -> Result<AgentKeypair, SdkClientError> {
    // A `did:key` configured as the agent id names a key this crate does not
    // hold, so no proof it could build would verify. Refuse locally with a
    // message that says so, rather than sending a request the gateway can only
    // reject as `Unauthenticated` for reasons the operator cannot see.
    if config.agent_id.starts_with("did:key:") {
        return Err(SdkClientError::IdentityUnavailable(
            crate::identity_store::IdentityStoreError::ProvisionedDidUnsupported {
                did: config.agent_id.clone(),
            }
            .to_string(),
        ));
    }
    config
        .identity_keypair()
        .map_err(|e| SdkClientError::IdentityUnavailable(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A config whose identity key lives in a directory unique to this test, so
    /// no case can pass by reading a key another case enrolled and none of them
    /// touch the developer's real `~/.aasm`.
    fn cfg(agent_id: &str) -> AssemblyConfig {
        AssemblyConfig {
            agent_id: agent_id.to_string(),
            socket_path: None,
            gateway_endpoint: None,
            team_id: None,
            parent_agent_id: None,
            sdk_version: None,
            identity_dir: Some(
                std::env::temp_dir()
                    .join(format!(
                        "aa-gateway-req-test-{}-{}-{:?}",
                        agent_id,
                        std::process::id(),
                        std::thread::current().id()
                    ))
                    .to_string_lossy()
                    .into_owned(),
            ),
            org_id: None,
            registration_key: None,
        }
    }

    /// SEC-B3: a registration key is a bearer credential, so it must never be attached to a
    /// channel that is plain `http://` to a non-loopback host.
    #[test]
    fn cleartext_remote_endpoints_are_recognised() {
        for remote in [
            "http://203.0.113.7:50051",
            "http://gateway.example.com:50051",
            "http://10.0.0.5:50051",
            "http://[2001:db8::1]:50051",
            "https://gateway.example.com:50051",
            "https://203.0.113.7:50051",
            "gateway.example.com:50051",
            "",
        ] {
            assert!(
                endpoint_is_cleartext_remote(remote),
                "{remote:?} must count as cleartext-remote"
            );
        }
        for fine in [
            "http://127.0.0.1:50051",
            "http://127.9.9.9:50051",
            "http://localhost:50051",
            "http://LOCALHOST:50051",
            "http://[::1]:50051",
            "https://127.0.0.1:50051",
        ] {
            assert!(!endpoint_is_cleartext_remote(fine), "{fine:?} must be allowed");
        }
    }

    #[tokio::test]
    async fn a_registration_key_is_refused_before_any_io_to_a_non_loopback_gateway() {
        // `connect_lazy` builds the channel without connecting, so this proves the refusal
        // happens before a single byte would leave: the TEST-NET address is unroutable.
        let endpoint = "http://203.0.113.7:50051";
        let channel = tonic::transport::Endpoint::from_static(endpoint).connect_lazy();
        let mut client = GatewayRegistrationClient {
            client: AgentLifecycleServiceClient::new(channel),
            cleartext_remote: endpoint_is_cleartext_remote(endpoint),
        };
        let key = RegistrationKey::new("aa_QA_SECB3_not_a_real_key");
        let err = client
            .register_with_key(RegisterRequest::default(), Some(&key))
            .await
            .expect_err("a key to a non-loopback gateway must be refused");
        let msg = err.to_string();
        assert!(msg.contains("refused") && msg.contains("clear text"), "{msg}");
        assert!(!msg.contains("aa_QA_SECB3"), "the error must never echo the key: {msg}");
    }

    /// Pins why `https://` is NOT exempt: with tonic's `transport` feature alone, connecting
    /// to an `https://` URI against a listener that speaks no TLS succeeds, i.e. the channel
    /// is cleartext. If this test starts failing, a TLS feature was enabled: exempt `https://`
    /// in `endpoint_is_cleartext_remote` and test a real TLS handshake instead.
    #[tokio::test]
    async fn an_https_endpoint_is_not_tls_in_this_build() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            // Hold the socket open so the client's handshake can proceed.
            let held = tokio::time::timeout(std::time::Duration::from_secs(5), listener.accept()).await;
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            held
        });
        let connected = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            GatewayRegistrationClient::connect(format!("https://127.0.0.1:{}", addr.port())),
        )
        .await
        .expect("connect must not hang");
        assert!(
            connected.is_ok(),
            "tonic refused the https URI (or a TLS handshake was attempted): TLS may now be enabled, revisit endpoint_is_cleartext_remote"
        );
        drop(accept);
    }

    /// A fresh random challenge nonce, fixed for the test process. The gateway issues a
    /// real nonce per registration, so nothing here may depend on its value: the
    /// tests assert on the request carrying it and on the signature verifying over
    /// it, never on particular bytes. (A literal here is also a hard-coded
    /// cryptographic value to static analysis.)
    fn nonce() -> &'static [u8] {
        static NONCE: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
        NONCE.get_or_init(rand::random::<[u8; 32]>)
    }

    /// AAASM-6444: the configured org rides on the registration `AgentId` as a
    /// claim, and is empty when none is configured (the gateway then derives it
    /// from the registration key or leaves the agent org-less).
    #[test]
    fn register_request_carries_the_org_claim_only_when_configured() {
        let mut config = cfg("org-agent");
        let none = build_register_request(&config, "n".into(), "custom".into(), nonce()).expect("enrolment");
        assert_eq!(none.agent_id.expect("agent_id").org_id, "");
        config.org_id = Some("acme".into());
        let claimed = build_register_request(&config, "n".into(), "custom".into(), nonce()).expect("enrolment");
        assert_eq!(claimed.agent_id.expect("agent_id").org_id, "acme");
    }

    /// AAASM-6447: every registration built here signs with the durable, random
    /// identity key (never one derived from the agent id), and says so, so the
    /// gateway can record that and let a later process holding the same key
    /// re-bind an org-less record.
    #[test]
    fn register_request_declares_the_durable_identity_key() {
        let config = cfg("durable-agent");
        let req = build_register_request(&config, "n".into(), "custom".into(), nonce()).expect("enrolment");
        assert!(req.durable_identity_key);
    }

    #[test]
    fn register_request_carries_did_and_consistent_public_key() {
        let config = cfg("my-agent");
        let req = build_register_request(&config, "My Agent".into(), "custom".into(), nonce()).expect("enrolment");

        let agent_id = req.agent_id.expect("agent_id must be set");
        assert!(agent_id.agent_id.starts_with("did:key:z"), "got {}", agent_id.agent_id);
        assert_eq!(req.name, "My Agent");
        assert_eq!(req.framework, "custom");

        // public_key must be 64 hex chars (32-byte Ed25519 key) — the gateway
        // rejects anything else.
        assert_eq!(req.public_key.len(), 64);

        // The did:key and the public_key must encode the same key.
        let pk_bytes = hex::decode(&req.public_key).unwrap();
        let did_payload = bs58::decode(agent_id.agent_id.strip_prefix("did:key:z").unwrap())
            .into_vec()
            .unwrap();
        assert_eq!(&did_payload[2..], pk_bytes.as_slice());
    }

    #[test]
    fn register_request_signs_the_server_nonce() {
        // AAASM-3866: the proof must verify as an Ed25519 signature over the
        // server-issued nonce (not the agent_id), and the nonce must be echoed
        // back so the gateway can re-derive the signed payload.
        use ed25519_dalek::{Signature, VerifyingKey};

        let config = cfg("my-agent");
        let req = build_register_request(&config, "My Agent".into(), "custom".into(), nonce()).expect("enrolment");

        assert_eq!(req.registration_nonce, nonce());

        let pk_bytes: [u8; 32] = hex::decode(&req.public_key).unwrap().try_into().unwrap();
        let vk = VerifyingKey::from_bytes(&pk_bytes).unwrap();
        let sig = Signature::from_bytes(&req.possession_proof.as_slice().try_into().unwrap());
        // Verifies over the nonce …
        assert!(vk.verify_strict(nonce(), &sig).is_ok());
        // … and NOT over the did:key (the old, replayable challenge).
        let did = req.agent_id.unwrap().agent_id;
        assert!(vk.verify_strict(did.as_bytes(), &sig).is_err());
    }

    #[test]
    fn challenge_request_binds_same_did_and_public_key_as_register() {
        let config = cfg("my-agent");
        let challenge = build_challenge_request(&config).expect("enrolment");
        let req = build_register_request(&config, "My Agent".into(), "custom".into(), nonce()).expect("load");

        assert_eq!(challenge.agent_id, req.agent_id);
        assert_eq!(challenge.public_key, req.public_key);
    }

    #[test]
    fn register_request_forwards_team_id_and_parent_agent_id() {
        let mut config = cfg("child-agent");
        config.team_id = Some("team-payments".into());
        config.parent_agent_id = Some("11111111-2222-3333-4444-555555555555".into());

        let req = build_register_request(&config, "Child".into(), "custom".into(), nonce()).expect("enrolment");

        assert_eq!(req.agent_id.expect("agent_id must be set").team_id, "team-payments");
        assert_eq!(
            req.parent_agent_id.as_deref(),
            Some("11111111-2222-3333-4444-555555555555")
        );
    }

    #[test]
    fn register_request_omits_lineage_when_unset() {
        let config = cfg("root-agent");
        let req = build_register_request(&config, "Root".into(), "custom".into(), nonce()).expect("enrolment");

        assert_eq!(req.agent_id.expect("agent_id must be set").team_id, "");
        assert_eq!(req.parent_agent_id, None);
    }
}
