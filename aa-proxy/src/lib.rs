//! Sidecar traffic interception proxy for Agent Assembly.
//!
//! This crate implements E3, Protocol / Transport Mediation (ADR 0033 §1): a
//! sidecar proxy that sits alongside an AI agent process, intercepting outbound
//! HTTPS traffic and refusing or redacting a request before it leaves the
//! machine. The agent's own code does not change, but the proxy must be
//! installed, started, routed to via `HTTPS_PROXY` and have its CA trusted, and
//! `llm_only` defaults to `true`, so only the built-in LLM hosts are decrypted.
//!
//! ## Architecture
//!
//! ```text
//! TCP accept loop → CONNECT tunnel → TLS termination → intercept → forward
//! ```
//!
//! ## Entry points
//!
//! - **Binary** (`aa-proxy`): standalone sidecar spawned by `aa-runtime` via
//!   `tokio::process::Command::new("aa-proxy")`.
//! - **Library** (`aa_proxy::run()`): embeddable in-process for integration tests
//!   or constrained environments where subprocess spawning is unavailable.

pub mod audit_jsonl;
pub mod config;
#[cfg(unix)]
pub mod control;
pub mod credentials;
pub mod error;
pub mod hardening;
pub mod intercept;
pub mod mcp_enforce;
pub mod network_enforce;
pub mod origin;
pub mod pipeline_log;
pub mod probe_adjudication;
pub mod proxy;
#[cfg(unix)]
pub mod revocations;
pub mod ssrf;
pub mod tls;
pub mod transmission_evidence;
pub mod trusted_upstream;

pub use config::ProxyConfig;
pub use error::ProxyError;

/// Start the proxy with the given configuration.
///
/// Loads or creates the CA from `config.ca_dir`, installs it into the macOS
/// System Keychain if not already trusted **and** `AA_PROXY_SYSTEM_TRUST_INSTALL`
/// hasn't opted the launch out (AAASM-5978 — a launch with its own process-scoped
/// CA trust, e.g. a managed dev-tool integration, sets `never`), constructs a
/// [`proxy::ProxyServer`], and enters the TCP accept loop. Returns only on
/// unrecoverable error.
pub async fn run(
    config: ProxyConfig,
    event_tx: tokio::sync::broadcast::Sender<aa_runtime::pipeline::PipelineEvent>,
) -> anyhow::Result<()> {
    // AAASM-3584: harden the process before any credential is loaded — mark it
    // non-dumpable so a forced crash cannot leave a core dump containing
    // plaintext provider keys, and so same-uid processes cannot ptrace it.
    // Best-effort: a failure is logged, not fatal.
    let _ = hardening::harden_process();

    // AAASM-6395: provider keys delivered on stdin are read here, before anything
    // else can fail, and a bad payload refuses the start. The legacy environment
    // path is left to the server constructor.
    //
    // AAASM-6261: the launch's grant arrives the same way, so it is
    // never in this process's environment or argv either.
    let credentials::StartupSecrets {
        provider_keys: startup_credentials,
        launch_grant,
    } = credentials::StartupSecrets::load().map_err(|e| anyhow::anyhow!("refusing to start: {e}"))?;
    require_gateway_for_grant(launch_grant.is_some(), config.gateway_endpoint.as_deref())?;

    // AAASM-3131: shout if upstream TLS verification is disabled. This is a
    // debug-only test affordance (the env var is ignored in release builds);
    // the banner makes an accidentally-enabled run impossible to miss in logs.
    if config.skip_upstream_tls_verify {
        tracing::warn!(
            "⚠️  AA_PROXY_SKIP_UPSTREAM_TLS_VERIFY is ACTIVE — upstream TLS certificate \
             verification is DISABLED. This is for integration tests only and must NEVER \
             be used against real upstreams."
        );
    }

    let ca = tls::CaStore::load_or_create(&config.ca_dir).await?;

    // AAASM-5978: this governs only whether the CA is added to the macOS
    // System Keychain, never certificate validation — see
    // `config::SystemTrustInstall`. `Never` skips the whole block, including
    // `ca.is_installed()?`'s `security find-certificate` lookup: a launch that
    // already has process-scoped trust for this CA must make zero `security`
    // CLI invocations, not merely skip the install branch.
    #[cfg(target_os = "macos")]
    match config::system_trust_install_from_env()? {
        config::SystemTrustInstall::Never => tracing::info!(
            "system trust install disabled (AA_PROXY_SYSTEM_TRUST_INSTALL=never) — \
             this launch supplies its own process-scoped CA trust; certificate \
             validation is unaffected"
        ),
        config::SystemTrustInstall::Auto => {
            if !ca.is_installed()? {
                tracing::info!("CA not yet trusted — installing into macOS System Keychain");
                ca.install()?;
                tracing::info!("CA installed successfully");
            }
        }
    }

    // AAASM-5358: until now nothing in production ever constructed the JSONL
    // writer — this call site passed `None` unconditionally, so every finding,
    // every block and every redaction the proxy recorded was discarded when the
    // process exited. Persistence stays **opt-in** (an unset
    // `AA_PROXY_AUDIT_JSONL_PATH` reproduces exactly that behaviour), but it is
    // now reachable at all, which is what makes the execution evidence recorded
    // on each entry worth recording. A configured-but-unopenable path is an
    // error rather than a silent `None`: an operator who believes an audit trail
    // exists and has none is the failure mode this work stream is about.
    //
    // AAASM-5660: the retention bounds and the export target come from the same
    // place. A misconfigured retention period is an error rather than a silent
    // fallback to the default, for the same reason the path is: an operator who
    // believes they configured a ninety-day policy and quietly did not is in the
    // state this surface exists to prevent.
    let audit_rotation = config::audit_rotation_policy_from_env()?;
    let audit_export = config::audit_export_target_from_env();
    let audit_jsonl_tx = audit_jsonl::build_audit_sink(
        config::audit_jsonl_path_from_env().as_deref(),
        audit_rotation,
        audit_export.clone(),
    )
    .await?;
    if audit_jsonl_tx.is_some() {
        tracing::info!(
            max_segment_bytes = audit_rotation.max_segment_bytes,
            retained_segments = audit_rotation.retained_segments,
            retention_days = audit_rotation.max_age.map(|d| d.as_secs() / 86_400),
            export = ?audit_export.status(),
            "proxy audit JSONL persistence enabled via AA_PROXY_AUDIT_JSONL_PATH",
        );
        if matches!(audit_export, audit_jsonl::ExportTarget::LocalRingOnly) {
            // Said out loud at startup rather than left to be discovered when
            // the evidence is asked for: this ring is bounded, rotation deletes
            // earlier refusals permanently, and nothing replicates it off this
            // host. Durable retention that outlives the host is a SaaS
            // capability, not an unset flag.
            tracing::warn!(
                "proxy audit evidence is LOCAL-RING-ONLY: rotation permanently deletes earlier                  prevention records and nothing survives loss of this host — set                  AA_PROXY_AUDIT_EXPORT_DIR to hand sealed segments to a collector",
            );
        }
    }

    let mut server = proxy::ProxyServer::new_with_audit_sink(config, ca, event_tx, audit_jsonl_tx);
    if let Some(store) = startup_credentials {
        let expected = store.len();
        server = server.with_credentials(store);
        // `with_credentials` only logs when the server is already shared; a proxy
        // that kept the env-built (empty) store would forward the agent's own
        // credential header, so verify the swap instead of trusting it.
        if server.credentials().len() != expected {
            anyhow::bail!("refusing to start: the delivered provider credentials were not installed");
        }
    }
    if let Some(credential) = launch_grant {
        server = server.with_launch_grant(credential);
        if !server.is_governed() {
            anyhow::bail!("refusing to start: the delivered launch grant was not installed");
        }
        tracing::info!("governed launch: gateway checks carry the launch's grant");
    }
    server.run().await?;
    Ok(())
}

/// A governed launch must have a gateway to ask (AAASM-6483).
///
/// The launch grant exists so every gateway answer is bound to the launch's registered
/// agent. With no `gateway_endpoint` the proxy never connects to a gateway, performs no
/// check, and would forward whatever passes its local rules while still reporting itself
/// governed, so a grant without an endpoint is refused at start rather than left to be
/// noticed in traffic.
fn require_gateway_for_grant(has_grant: bool, gateway_endpoint: Option<&str>) -> anyhow::Result<()> {
    let missing = match gateway_endpoint {
        None => true,
        Some(endpoint) => endpoint.trim().is_empty(),
    };
    if has_grant && missing {
        anyhow::bail!(
            "refusing to start: a launch grant was delivered but no gateway endpoint is configured, \
             so no check could be bound to the launch's agent"
        );
    }
    Ok(())
}

#[cfg(test)]
mod governed_start_tests {
    use super::require_gateway_for_grant;

    #[test]
    fn a_grant_without_a_gateway_endpoint_refuses_the_start() {
        assert!(require_gateway_for_grant(true, None).is_err());
        assert!(require_gateway_for_grant(true, Some("")).is_err());
        assert!(require_gateway_for_grant(true, Some("   ")).is_err());
    }

    #[test]
    fn controls_a_grant_with_an_endpoint_and_an_ungoverned_proxy_both_start() {
        assert!(require_gateway_for_grant(true, Some("http://127.0.0.1:50051")).is_ok());
        assert!(
            require_gateway_for_grant(false, None).is_ok(),
            "no grant: the proxy is not governed, endpoint or not"
        );
    }
}
