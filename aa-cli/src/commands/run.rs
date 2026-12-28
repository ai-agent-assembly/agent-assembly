//! `aasm run` — launch an AI dev tool with governance wiring.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::Args;
use uuid::Uuid;

#[cfg(unix)]
use tokio::signal::unix::SignalKind;

use aa_core::{DevToolAdapter, DevToolInfo, DevToolKind, GovernanceLevel};

use crate::commands::execution_receipt;
use crate::commands::proxy::guard::{ProxyGuard, ProxyGuardOptions};
use crate::commands::proxy::launch_state;
use crate::commands::run_env_sanitize::{self, PROXY_EXCLUSION_VARS, PROXY_ROUTING_VARS};
// AAASM-5349: resolution is shared with the devint service, so it lives in
// `aa-policy` rather than here. Aliased so the call sites read unchanged.
use crate::commands::run_registration::{self, GovernedRegistration};
use crate::commands::status::models::redact_database_url;
use crate::config::ResolvedContext;
use crate::output::OutputFormat;
use crate::sanitize::sanitize_terminal;
use aa_policy::resolve as run_policy;

/// Arguments for the `aasm run <tool> [args...]` subcommand.
#[derive(Debug, Args)]
pub struct RunArgs {
    /// The AI development tool to launch (claude, codex, copilot, windsurf), or
    /// `exec` to launch a program you own yourself.
    ///
    /// The longer ids `aasm integrations list` prints — claude-code,
    /// github-copilot, windsurf-cascade — name the same tools and are accepted
    /// here too (AAASM-5503).
    ///
    /// `exec` takes the program and its arguments after `--`:
    /// `aasm run exec [run-options] -- <program> [args...]` (AAASM-5706). It is
    /// resolved only after every tool id fails, so it cannot shadow one.
    pub tool: String,

    /// Arguments forwarded verbatim to the launched tool, or — after `exec` —
    /// the program to launch and its own arguments.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub tool_args: Vec<String>,

    /// Override the agent identity for this session.
    #[arg(long)]
    pub agent_id: Option<String>,

    /// Team identifier for this session.
    #[arg(long)]
    pub team_id: Option<String>,

    /// Root agent identifier for lineage tracking.
    #[arg(long)]
    pub root_agent: Option<String>,

    /// Override the governance level for this session.
    #[arg(long)]
    pub governance_level: Option<GovernanceLevel>,

    /// Launch WITHOUT routing the tool through the governed proxy.
    ///
    /// This is an explicit opt-out of the sidecar proxy mechanism: the tool's traffic
    /// is not inspected and no egress policy applies to it. Without this flag
    /// `aasm run` refuses to launch unless it can establish a trusted local
    /// proxy endpoint (AAASM-5323) — it never launches unproxied by accident.
    #[arg(long)]
    pub no_proxy: bool,

    /// Policy YAML file this session runs under.
    ///
    /// When absent the policy is resolved from `$AA_POLICY` and the default
    /// locations, in the same order `aasm gateway start` uses. A governed
    /// launch refuses when no effective policy resolves — an unconfigured
    /// policy is not an implicit allow-all (AAASM-5349).
    #[arg(long)]
    pub policy: Option<std::path::PathBuf>,

    /// Directory the launched process starts in.
    ///
    /// Absent, the child inherits this shell's working directory, which is the
    /// pre-existing behaviour. When present it is applied to the command **last**,
    /// so the operator's explicit choice wins over any directory an adapter
    /// selected, and the directory is checked before anything is registered or
    /// started — a launch that cannot start where it was told to is refused, not
    /// silently started somewhere else (AAASM-5706).
    #[arg(long, value_name = "DIR")]
    pub workdir: Option<std::path::PathBuf>,

    /// Run the child inside a materialized transaction over the base
    /// directory (`--workdir`, or this shell's working directory) instead of
    /// the base itself (AAASM-6162).
    ///
    /// The base is never written to while the child runs — it stages a copy,
    /// lets the child write there, and folds the exact change set back onto
    /// the base only if the child exits `0`; any other exit discards the
    /// staged copy and leaves the base untouched. There is no separate
    /// commit mode: the child's own exit code is the entire disposition
    /// rule. This is about durability of the declared surface, not
    /// confinement — it makes no claim about network calls, database
    /// writes, processes started, or a path outside the surface (see the
    /// `workspace_tx.not_transactional` line this launch prints).
    #[arg(long)]
    pub workspace_tx: bool,

    /// A path excluded from the declared surface, relative to the base
    /// directory. Repeatable.
    ///
    /// Not a glob: a path matches when it equals this selector or starts
    /// with `<selector>/`. An excluded path is **absent from the staged
    /// workspace, not shared with the base** — a build inside a transaction
    /// with `target/` excluded rebuilds from scratch. It is also excluded
    /// from the *copy-in* only: a path the child creates inside an excluded
    /// selector is still present in the change set and still applied on
    /// commit.
    #[arg(long = "workspace-tx-exclude", value_name = "PATH", requires = "workspace_tx")]
    pub workspace_tx_exclude: Vec<std::path::PathBuf>,

    /// A protected selector, relative to the base directory. Repeatable.
    ///
    /// A change set that touches a protected selector refuses to commit
    /// unless `--workspace-tx-approve` is also passed — the base is left
    /// untouched either way until that decision is made.
    #[arg(long = "workspace-tx-protect", value_name = "PATH", requires = "workspace_tx")]
    pub workspace_tx_protect: Vec<String>,

    /// Pre-authorize a commit that touches a protected selector.
    #[arg(long, requires = "workspace_tx")]
    pub workspace_tx_approve: bool,

    /// Show the launch command and settings without executing.
    #[arg(long)]
    pub dry_run: bool,

    /// Enforcement posture for this session — overrides the policy default for
    /// this agent. Defaults to `enforce` (live enforcement). When set to
    /// `observe`, policy decisions are recorded but never applied; the launched
    /// tool sees Allow for every action and shadow events land in the audit log.
    #[arg(long, value_enum)]
    pub enforcement_mode: Option<EnforcementModeFlag>,

    /// Shorthand for `--enforcement-mode observe`. Mutually exclusive with
    /// `--enforcement-mode` so the source of truth stays unambiguous.
    #[arg(long, conflicts_with = "enforcement_mode")]
    pub observe: bool,

    /// How much execution isolation this launch requires (AAASM-5711).
    ///
    /// Defaults to `none`, which is the behaviour every `aasm run` had before
    /// this flag existed. That default is deliberate and is not a statement that
    /// isolation does not matter: turning it on by default would sandbox every
    /// existing user's tool in a release they did not read the notes for, and a
    /// governed launch that suddenly cannot write to the operator's own
    /// repository is worse than one that says what it is not doing. Changing the
    /// default is a product decision with its own ticket, not a side effect of
    /// making the mode work.
    ///
    /// `auto` and `process` both **refuse** when no backend can provide the
    /// class on this host. Neither ever falls back to `none`: a launch that
    /// asked for a boundary and silently did not get one is the exact failure
    /// Epic AAASM-5702 exists to prevent.
    #[arg(long, value_enum, default_value_t = IsolationIntent::None)]
    pub isolation: IsolationIntent,

    /// Pin the concrete isolation backend by id. Advanced and diagnostic only.
    ///
    /// Not the product vocabulary and not a policy dimension — ADR 0035 §3 is
    /// explicit that policy describes required isolation *properties*, not a
    /// vendor, so this exists for reproducing a result on a specific mechanism
    /// and for telling two backends apart in a bug report. `--isolation` is what
    /// an operator normally sets.
    ///
    /// Refused alongside `--isolation none`: naming a backend for a launch that
    /// asked for no boundary is a contradiction, and silently ignoring one half
    /// of it would leave the operator believing the other half took effect.
    #[arg(long, value_name = "ID")]
    pub isolation_backend: Option<String>,

    /// Refuse the launch if a backend cannot enforce this many bytes of
    /// resident memory (AAASM-6165).
    ///
    /// Produces its own `prevent(Resource)` requirement, carrying only this
    /// ceiling — never bundled with another one. Each resource ceiling flag
    /// becomes its own requirement so a backend that can enforce one ceiling
    /// but not another refuses with a reason naming the specific ceiling,
    /// rather than gapping every ceiling this launch asked for. See the ADR
    /// this ticket adds (`docs/src/adr/`) for why lowering is all-or-nothing
    /// *per requirement*, not per domain.
    #[arg(long, value_name = "BYTES")]
    pub max_memory_bytes: Option<u64>,

    /// Refuse the launch if a backend cannot enforce this ceiling on the
    /// number of processes in the confined tree (AAASM-6165).
    #[arg(long, value_name = "COUNT")]
    pub max_pids: Option<u32>,

    /// Refuse the launch if a backend cannot enforce this ceiling on the
    /// number of simultaneously open file descriptors (AAASM-6165).
    #[arg(long, value_name = "COUNT")]
    pub max_open_files: Option<u32>,

    /// Refuse the launch if a backend cannot enforce this ceiling on the
    /// size of any single file the agent creates (AAASM-6165).
    #[arg(long, value_name = "BYTES")]
    pub max_file_size_bytes: Option<u64>,

    /// This launch's wall-clock lifetime ceiling, in seconds (AAASM-6165).
    ///
    /// `Optional`, not `Required`: wall-clock is enforced by `aasm run`'s own
    /// supervisor (see `aa_isolation::deadline::requested_wall_clock_ceiling`),
    /// never by a backend mechanism, so a backend that cannot express it as a
    /// lowering must not refuse the launch over it — the supervisor's own
    /// ceiling still fires regardless of what any backend reports.
    #[arg(long, value_name = "SECONDS")]
    pub max_wall_clock_seconds: Option<u64>,

    /// This launch's accumulated CPU-time ceiling, in seconds (AAASM-6165).
    ///
    /// `Optional`, like `--max-wall-clock-seconds`: no backend in this
    /// version enforces this as a *prevention* mechanism (see the ADR),
    /// and a `Required` posture here would refuse every launch that named
    /// it.
    #[arg(long, value_name = "SECONDS")]
    pub max_cpu_seconds: Option<u64>,
}

/// The stable, backend-neutral statement of how much execution isolation a
/// launch requires (ADR 0035 §3, "isolation class is not backend identity").
///
/// Deliberately spelled in isolation *classes* rather than in any mechanism's
/// vocabulary. A class is a property an operator can ask for and a backend can
/// answer; a mechanism name is neither portable nor a promise, and the moment it
/// appears in this enum an ordinary policy stops surviving a backend change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum IsolationIntent {
    /// No execution-isolation boundary is established for this launch.
    ///
    /// Represented explicitly rather than as the absence of a flag, because the
    /// report has to be able to say *why* a run has no boundary, and "nobody
    /// asked for one" is a different fact from "one was asked for and could not
    /// be built".
    #[default]
    None,
    /// Agent Assembly selects a backend by capability (AAASM-5808).
    ///
    /// Walks the compiled-in backends in a fixed order and selects the first
    /// one whose `plan()` can meet this launch's lowered policy requirements
    /// — the same negotiation a real launch uses, not a hand-written
    /// comparison of what each backend is known to cover. It is not a synonym
    /// for "isolate if convenient": when no compiled-in backend can meet the
    /// requirements, this refuses — naming every backend it considered and
    /// why — rather than running unconfined or falling back to a default.
    Auto,
    /// Confine the launch and its descendants within one host's process model.
    Process,
}

/// CLI surface for [`aa_core::EnforcementMode`]. Lives here (not in `aa-core`)
/// to avoid pulling `clap` into the `no_std`-friendly core crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum EnforcementModeFlag {
    /// Default — policy decisions are applied; deny blocks, redact strips.
    Enforce,
    /// Dry-run — decisions computed and audited; no enforcement applied.
    Observe,
    /// Policy evaluation disabled. Only valid in hermetic test environments.
    Disabled,
}

impl From<EnforcementModeFlag> for aa_core::EnforcementMode {
    fn from(flag: EnforcementModeFlag) -> Self {
        match flag {
            EnforcementModeFlag::Enforce => aa_core::EnforcementMode::Enforce,
            EnforcementModeFlag::Observe => aa_core::EnforcementMode::Observe,
            EnforcementModeFlag::Disabled => aa_core::EnforcementMode::Disabled,
        }
    }
}

impl RunArgs {
    /// Resolve the user's intent across `--observe` (boolean shorthand) and
    /// `--enforcement-mode` into a single `EnforcementMode`. Returns the
    /// pre-feature default (`Enforce`) when neither flag is set.
    pub fn resolved_enforcement_mode(&self) -> aa_core::EnforcementMode {
        if self.observe {
            aa_core::EnforcementMode::Observe
        } else {
            self.enforcement_mode
                .map(Into::into)
                .unwrap_or(aa_core::EnforcementMode::Enforce)
        }
    }
}

/// Build this launch's `Resource` ceiling requirements from its `--max-*`
/// flags (AAASM-6165).
///
/// **One requirement per stated ceiling, never a bundled [`aa_isolation::ResourceLimits`]
/// with several fields set.** A backend's lowering is all-or-nothing per
/// requirement (see the ADR this ticket adds), so bundling two ceilings into
/// one requirement would gap the whole bundle the moment either one is
/// unsupported, even if the backend could have honoured the other ceiling on
/// its own. Per-ceiling requirements let each lower, or refuse, independently
/// — and name the specific ceiling in the refusal.
///
/// `--max-memory-bytes`/`--max-pids`/`--max-open-files`/`--max-file-size-bytes`
/// are [`aa_isolation::RequirementPosture::Required`]: a backend that cannot enforce one of
/// these must refuse rather than silently running without it.
/// `--max-wall-clock-seconds`/`--max-cpu-seconds` are
/// [`aa_isolation::RequirementPosture::Optional`]: neither is a backend-lowered prevention
/// mechanism in this version (wall-clock is enforced by `aasm run`'s own
/// supervisor; see `aa_isolation::deadline::requested_wall_clock_ceiling`), so
/// a `Required` posture would refuse every launch that named one.
fn resource_requirements(args: &RunArgs) -> Vec<aa_isolation::ControlRequirement> {
    let mut requirements = Vec::new();
    let mut required = |limits: aa_isolation::ResourceLimits| {
        requirements.push(
            aa_isolation::ControlRequirement::prevent(aa_isolation::CapabilityDomain::Resource)
                .with_posture(aa_isolation::RequirementPosture::Required)
                .with_scope(aa_isolation::RequirementScope::Limits(limits)),
        );
    };
    if let Some(max_memory_bytes) = args.max_memory_bytes {
        required(aa_isolation::ResourceLimits {
            max_memory_bytes: Some(max_memory_bytes),
            ..aa_isolation::ResourceLimits::default()
        });
    }
    if let Some(max_pids) = args.max_pids {
        required(aa_isolation::ResourceLimits {
            max_pids: Some(max_pids),
            ..aa_isolation::ResourceLimits::default()
        });
    }
    if let Some(max_open_files) = args.max_open_files {
        required(aa_isolation::ResourceLimits {
            max_open_files: Some(max_open_files),
            ..aa_isolation::ResourceLimits::default()
        });
    }
    if let Some(max_file_size_bytes) = args.max_file_size_bytes {
        required(aa_isolation::ResourceLimits {
            max_file_size_bytes: Some(max_file_size_bytes),
            ..aa_isolation::ResourceLimits::default()
        });
    }
    if let Some(max_wall_clock_seconds) = args.max_wall_clock_seconds {
        requirements.push(
            aa_isolation::ControlRequirement::observe(aa_isolation::CapabilityDomain::Resource)
                .with_posture(aa_isolation::RequirementPosture::Optional)
                .with_scope(aa_isolation::RequirementScope::Limits(aa_isolation::ResourceLimits {
                    max_wall_clock_seconds: Some(max_wall_clock_seconds),
                    ..aa_isolation::ResourceLimits::default()
                })),
        );
    }
    if let Some(max_cpu_seconds) = args.max_cpu_seconds {
        requirements.push(
            aa_isolation::ControlRequirement::observe(aa_isolation::CapabilityDomain::Resource)
                .with_posture(aa_isolation::RequirementPosture::Optional)
                .with_scope(aa_isolation::RequirementScope::Limits(aa_isolation::ResourceLimits {
                    max_cpu_seconds: Some(max_cpu_seconds),
                    ..aa_isolation::ResourceLimits::default()
                })),
        );
    }
    requirements
}

/// Planning for `aasm run`: what a launch resolves to, before anything runs.
///
/// # The seam
///
/// Everything a launch depends on is resolved **once**, here, into a
/// [`ResolvedRunPlan`]. Execution consumes that plan rather than re-deriving any
/// part of it. `--dry-run` and a live launch then differ in exactly the two
/// places they legitimately must, both named by [`PlanPosture`]: whether an
/// unmet precondition refuses or is merely reported, and whether the identity is
/// registered or synthesized. Every other input — the proxy endpoint, the
/// effective policy, the adapter's launch command, the child environment — is
/// computed by the same code for both.
///
/// That convergence is the whole point. Before it the preview built its own
/// command and its own environment, and the two drifted twice: AAASM-5327
/// dropped the adapter's environment from the *live* launch, AAASM-5329 dropped
/// the adapter entirely from the *preview*. Each time, one side reported a
/// session as protected that the other would not have protected.
///
/// # Why this is a module inside `run.rs` rather than a `run_plan.rs`
///
/// `.ci/strip-for-publish.sh` removes the `aasm run` surface from the published
/// crate by deleting an explicit list of files (`DELETED_FILES`). A sibling
/// `run_plan.rs` would consume `aa-devtool` and `aa-isolation` — both
/// `publish = false` — so it would have to be added to that list or the
/// published build would fail on dependencies its manifest no longer declares.
/// Living inside `run.rs` means this seam ships, and strips, with the command it
/// belongs to and needs no packaging edit at all. Extraction later is
/// mechanical: move this module body to `run_plan.rs` and add one line to
/// `DELETED_FILES`.
mod plan {
    use std::borrow::Cow;
    use std::collections::HashMap;
    use std::ffi::OsString;

    use uuid::Uuid;

    use aa_core::{DevToolAdapter, DevToolInfo};
    use aa_isolation::credential_broker::{credential_gate, CredentialAuthority, CredentialContract};
    use aa_isolation::host_capability::{host_capability_gate, HostCapabilityAuthority, HostCapabilityContract};
    use aa_isolation::lease_lowering::{lower_leases, AuthoredLease, LeaseIssuance};
    use aa_isolation::{
        authority_gate, effective_authority_for_report, egress_gate, Ancestry, BrokeragePosture, CapabilityDomain,
        ControlRequirement, CredentialPosture, DomainAuthoritySummary, EgressAuthority, ExecutionSpec,
        HostCapabilityBinding, HostOperation, IdentityRef, IsolationBackend, IsolationReport, RequirementScope,
        SessionRef, TargetRef, XcodeListRequest,
    };
    use aa_policy::resolve as run_policy;
    use aa_runtime::lease::authored::authored_lease_from;

    use super::{run_registration, RegistrationHandle, RunArgs};
    use crate::commands::run_supervisor;

    /// What a launch is pointed at.
    ///
    /// Two kinds, and the difference is carried in the type rather than in a
    /// pseudo-adapter (AAASM-5706). A dev-tool launch has an adapter behind it and
    /// is *entitled* to generate and apply that tool's managed settings; a generic
    /// command has no adapter, no settings schema and no configuration file of its
    /// own, and must not have one written on its behalf. A fake adapter would have
    /// made that a runtime convention; an enum makes it a case every `match` has
    /// to account for before it compiles.
    ///
    /// Everything else — identity, lineage, proxy, policy, enforcement posture,
    /// registration and deregistration — is deliberately *not* varied by this
    /// enum. Both kinds resolve through the same [`RunPlanner`] and bind through
    /// the same [`ResolvedRunPlan::bind`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) enum RunTarget {
        /// A supported developer tool, named by its canonical registry token.
        ///
        /// Canonical, not as-typed: [`super::canonical_tool_id`] has already
        /// resolved whichever accepted alias the operator used, so nothing
        /// downstream has to know which spelling arrived (AAASM-5503).
        DevTool {
            /// The canonical `aa_devtool::registry` token.
            tool: String,
        },

        /// A program the operator owns, launched exactly as typed after `--`.
        ///
        /// Held as [`OsString`] so that between the CLI boundary and `spawn` there
        /// is no string a shell, a quoter or a splitter could reinterpret: the
        /// child receives these values element for element, and no argument is
        /// ever joined into a command line and re-split. An argument that is not
        /// valid UTF-8 is refused by clap at parse time rather than lossily
        /// converted here — losing the launch is better than running an argv that
        /// differs from the one that was typed.
        Command {
            /// The program to execute. Resolved by the OS through `PATH` exactly
            /// as any other `exec` would resolve it; `aasm run` does not probe it,
            /// rewrite it, or wrap it in a shell.
            program: OsString,
            /// The remaining argv, in order, with nothing added or removed.
            args: Vec<OsString>,
        },
    }

    impl RunTarget {
        /// A launch of the supported developer tool named by `tool`.
        pub(super) fn dev_tool(tool: impl Into<String>) -> Self {
            Self::DevTool { tool: tool.into() }
        }

        /// A generic launch of `argv`, whose first element names the program.
        ///
        /// Refuses an empty `argv`. `aasm run exec` with nothing after `--` names
        /// no program, and the two ways to paper over that — defaulting to a shell
        /// or to `$SHELL` — would both reintroduce the shell reconstruction this
        /// target exists to avoid.
        pub(super) fn command(argv: &[String]) -> anyhow::Result<Self> {
            let (program, args) = argv.split_first().ok_or_else(|| {
                anyhow::anyhow!(
                    "`aasm run {target}` needs a program to launch: \
                     `aasm run {target} [run-options] -- <program> [args...]`",
                    target = super::EXEC_TARGET
                )
            })?;
            Ok(Self::Command {
                program: OsString::from(program),
                args: args.iter().map(OsString::from).collect(),
            })
        }

        /// The name this target is announced and refused under.
        ///
        /// Also the executable a degraded dev-tool preview falls back to, which is
        /// why it has to be the canonical token rather than a display string. For
        /// a generic command it is the program as typed, rendered lossily — this
        /// is a label for humans, never the value handed to `spawn`.
        pub(super) fn label(&self) -> Cow<'_, str> {
            match self {
                Self::DevTool { tool } => Cow::Borrowed(tool),
                Self::Command { program, .. } => program.to_string_lossy(),
            }
        }
    }

    /// Whether a plan is being resolved in order to *launch*, or in order to
    /// *describe a launch*.
    ///
    /// The only two things it changes are the two that legitimately differ:
    ///
    /// * an unmet precondition **refuses** under [`Launch`](Self::Launch) and is
    ///   **reported** under [`Preview`](Self::Preview) — a preview exists to tell
    ///   the operator what a live run would do, and "it would refuse" is the most
    ///   useful thing it can say;
    /// * a *minted* agent id is prefixed `dry-run-` under `Preview`, so nothing
    ///   downstream can mistake a previewed identity for a registered one.
    ///
    /// Nothing else branches on it. Every protection-critical value is derived
    /// the same way under both, which is what stops a preview from describing a
    /// launch that is not the launch.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum PlanPosture {
        /// Resolving in order to start a child process.
        Launch,
        /// Resolving in order to print `--dry-run` output.
        Preview,
    }

    /// Who the launch will be attributed to — the operator's intent, before any
    /// gateway has accepted it.
    ///
    /// Holds intent rather than an identity because at planning time no identity
    /// exists yet: a live launch obtains one by registering, a preview
    /// synthesizes one. Both derive it from *this*, so the identity a preview
    /// prints is the identity a live run would have submitted.
    #[derive(Debug, Clone)]
    pub(super) struct IdentityPlan {
        agent_id: Option<String>,
        team_id: Option<String>,
        root_agent: Option<String>,
    }

    impl IdentityPlan {
        /// The identity intent carried by `args`.
        pub(super) fn of(args: &RunArgs) -> Self {
            Self {
                agent_id: args.agent_id.clone(),
                team_id: args.team_id.clone(),
                root_agent: args.root_agent.clone(),
            }
        }

        /// The agent id this launch presents.
        ///
        /// An operator-supplied `--agent-id` is honored verbatim under both
        /// postures, so a preview shows the id a live run would submit rather
        /// than a stand-in. Only a *minted* id differs, and deliberately: the
        /// `dry-run-` prefix makes it obvious in the printed plan that no
        /// registration occurred.
        pub(super) fn agent_id(&self, posture: PlanPosture) -> String {
            self.agent_id.clone().unwrap_or_else(|| match posture {
                PlanPosture::Launch => Uuid::new_v4().to_string(),
                PlanPosture::Preview => format!("dry-run-{}", Uuid::new_v4()),
            })
        }

        /// The owning team, when the operator named one.
        pub(super) fn team_id(&self) -> Option<&str> {
            self.team_id.as_deref()
        }

        /// The lineage root, when the operator named one.
        pub(super) fn root_agent(&self) -> Option<&str> {
            self.root_agent.as_deref()
        }

        /// The identity a `--dry-run` preview presents, without contacting the
        /// gateway.
        ///
        /// Used by the preview so planning works in CI runners where no AI dev
        /// tool is installed and no gateway is reachable.
        ///
        /// The locally-minted correlation ids are prefixed `dry-run-` for the
        /// same reason a minted agent id is. `registration_did` and
        /// `registration_id`, by contrast, are **not** faked: both are pure
        /// derivations of the identity a live run would present, so the preview
        /// can show the DID that would be registered and the registry key it
        /// would occupy. A `dry-run-` placeholder there would hide the one thing
        /// about the identity worth previewing.
        pub(super) fn preview_handle(&self) -> RegistrationHandle {
            let agent_id = self.agent_id(PlanPosture::Preview);
            let registration_did = run_registration::registration_did(&agent_id);
            RegistrationHandle {
                registration_id: run_registration::registry_id(self.team_id(), &registration_did),
                agent_id,
                registration_did,
                trace_id: format!("dry-run-{}", Uuid::new_v4()),
                session_id: format!("dry-run-{}", Uuid::new_v4()),
                team_id: self.team_id.clone(),
            }
        }

        /// The backend-neutral identity reference an [`ExecutionSpec`] is built
        /// against.
        ///
        /// `--root-agent` becomes an *ancestor* rather than a flat parent field:
        /// ADR 0035 §6 needs lineage in order to check that sub-agent identity
        /// narrows while OS authority does not widen, and a single parent string
        /// cannot express depth.
        ///
        /// `agent_id` is a parameter rather than re-derived so the reference
        /// names the identity this launch actually presented — under `Launch`
        /// that is the one the gateway accepted, which [`Self::agent_id`] cannot
        /// know. The reference is **asserted, not verified**; nothing in
        /// `aa-isolation` authenticates it and no claim derived from it may
        /// present it as verified.
        pub(super) fn identity_ref(&self, agent_id: &str) -> IdentityRef {
            let mut identity = IdentityRef::root(agent_id);
            if let Some(team) = self.team_id() {
                identity = identity.with_team(team);
            }
            if let Some(root) = self.root_agent() {
                identity = identity.with_ancestor(root);
            }
            identity
        }
    }

    /// Where this launch's traffic goes.
    #[derive(Debug, Clone)]
    pub(super) struct NetworkPlan {
        endpoint: Option<String>,
        no_proxy: bool,
    }

    impl NetworkPlan {
        /// This launch's dedicated proxy's bound address (AAASM-5863), or
        /// `None`.
        ///
        /// `None` before `execute_with_adapters` calls [`Self::set_endpoint`]
        /// — every `resolve()`d plan starts this way, since the dedicated
        /// proxy cannot exist before registration has produced the identity
        /// it is configured with — and permanently for [`Self::no_proxy`] or a
        /// preview, neither of which ever starts one. It never means "use
        /// whatever the shell had" — an environment-supplied proxy address is
        /// the class of input this feature exists to stop treating as
        /// authoritative (AAASM-5323).
        pub(super) fn endpoint(&self) -> Option<&str> {
            self.endpoint.as_deref()
        }

        /// Record this launch's dedicated proxy's bound address, once
        /// [`super::ProxyGuard::spawn`] has confirmed it is ready. Called
        /// exactly once per live launch, after registration and before
        /// [`ResolvedRunPlan::bind`] — see `execute_with_adapters`.
        pub(super) fn set_endpoint(&mut self, endpoint: String) {
            self.endpoint = Some(endpoint);
        }

        /// Whether the operator explicitly opted out of interception.
        pub(super) fn no_proxy(&self) -> bool {
            self.no_proxy
        }
    }

    /// Read the same `AA_PROXY_LLM_ONLY` env var `aa_proxy::config::ProxyConfig`
    /// reads for the spawned dedicated proxy (AAASM-6163). Not threaded through
    /// [`ProxyGuardOptions`][super::ProxyGuardOptions] because the spawned
    /// proxy inherits this process's environment directly; read here, at the
    /// one call site that needs it as a typed value, so
    /// [`super::run_egress_broker::report_for_launch`] stays a pure function of
    /// its parameters.
    fn parse_llm_only_env() -> bool {
        match std::env::var("AA_PROXY_LLM_ONLY") {
            Ok(val) => val != "0" && val.to_lowercase() != "false",
            Err(_) => true,
        }
    }

    /// Mirrors `aa_proxy::config`'s `AA_PROXY_MITM_HOSTS` parsing.
    fn mitm_hosts_env() -> Vec<String> {
        match std::env::var("AA_PROXY_MITM_HOSTS") {
            Ok(val) if !val.is_empty() => val
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            _ => Vec::new(),
        }
    }

    /// Mirrors `aa_proxy::config`'s `AA_PROXY_NETWORK_FAIL_OPEN` parsing.
    fn network_fail_open_env() -> bool {
        match std::env::var("AA_PROXY_NETWORK_FAIL_OPEN") {
            Ok(val) => val == "1" || val.to_lowercase() == "true",
            Err(_) => false,
        }
    }

    /// Whether a gateway endpoint is configured for the spawned proxy —
    /// mirrors the presence check `aa_proxy::config`'s own
    /// `AA_PROXY_GATEWAY_ENDPOINT` resolution performs.
    fn gateway_configured_env() -> bool {
        std::env::var("AA_PROXY_GATEWAY_ENDPOINT").is_ok_and(|v| !v.is_empty())
    }

    /// The effective policy this session runs under.
    ///
    /// Carries the whole four-state [`run_policy::PolicyResolution`] rather than
    /// a boolean: the two states that launch (`enforced`, `permissive`) and the
    /// two that refuse (`unconfigured`, `load_failed`) all have to survive as far
    /// as the receipt an operator reads.
    pub(super) struct PolicyPlan {
        resolution: run_policy::PolicyResolution,
        document: Option<aa_core::PolicyDocument>,
    }

    impl PolicyPlan {
        /// The resolution, including the states that would refuse a launch.
        pub(super) fn resolution(&self) -> &run_policy::PolicyResolution {
            &self.resolution
        }
    }

    /// The managed dev-tool integration this launch depends on.
    pub(super) struct IntegrationPlan<'a> {
        adapter: &'a dyn DevToolAdapter,
        detected: Option<DevToolInfo>,
    }

    impl<'a> IntegrationPlan<'a> {
        /// An integration plan for `adapter`, probing this host for whether the
        /// tool is installed.
        ///
        /// `detect()` inspects the host and starts nothing, which is why both a
        /// live launch and a preview can call it.
        pub(super) fn probe(adapter: &'a dyn DevToolAdapter) -> Self {
            Self {
                detected: adapter.detect(),
                adapter,
            }
        }

        /// What `detect()` found on this host, or `None` when the tool is not
        /// installed.
        ///
        /// Always `Some` for a plan resolved under [`PlanPosture::Launch`], which
        /// refuses without it. A preview keeps the `None` and degrades visibly.
        pub(super) fn detected(&self) -> Option<&DevToolInfo> {
            self.detected.as_ref()
        }

        /// Ask the adapter for the command this launch runs.
        ///
        /// The **single** implementation, used by the live launch and by
        /// `--dry-run` alike. Splitting it was the AAASM-5329 defect: the preview
        /// built its own `Command` and so omitted `NODE_EXTRA_CA_CERTS` and the
        /// normalised proxy URL — the two variables whose absence is what makes a
        /// session ungoverned — while reporting the launch as governed.
        ///
        /// Returns three things because the two callers dispose of failure
        /// differently and both dispositions are correct:
        ///
        /// * the command — the adapter's, or a bare fallback naming `label`;
        /// * the [`PreviewFidelity`], which is what a preview prints;
        /// * the adapter's own error, which is what a live launch fails on.
        ///
        /// `--dry-run` deliberately still works when the tool is not installed
        /// (AAASM-5329 AC 3). Requiring installation would be the tidier
        /// contract, but it would break previewing a launch from CI or from a
        /// machine being set up — the case the flag is most useful for. What is
        /// not acceptable is the old behaviour of silently printing a preview
        /// missing the adapter's contribution, so an un-derivable command is
        /// reported as degraded rather than passed off as faithful.
        ///
        /// Nothing here starts, writes or applies anything: `detect()` inspects
        /// the host and `build_launch_command` constructs a `Command` without
        /// running it.
        pub(super) fn launch_command(
            &self,
            args: &RunArgs,
            label: &str,
            handle: &RegistrationHandle,
            proxy: Option<&str>,
        ) -> (std::process::Command, super::PreviewFidelity, Option<String>) {
            let fallback = || {
                let mut cmd = std::process::Command::new(label);
                cmd.args(&args.tool_args);
                cmd
            };

            if self.detected.is_none() {
                return (
                    fallback(),
                    super::PreviewFidelity::Degraded(format!(
                        "{label} is not installed on this host, so the adapter could not be asked \
                         what it would run. The command and environment below omit everything the \
                         adapter contributes — including NODE_EXTRA_CA_CERTS and the normalised \
                         proxy URL, whose absence is what makes a session ungoverned. Install the \
                         tool and re-run to preview the real launch."
                    )),
                    None,
                );
            }

            match self
                .adapter
                .build_launch_command(&args.tool_args, &handle.agent_id, handle.team_id.as_deref(), proxy)
            {
                Ok(cmd) => (cmd, super::PreviewFidelity::FromAdapter, None),
                Err(e) => (
                    fallback(),
                    super::PreviewFidelity::Degraded(format!(
                        "the {label} adapter could not build a launch command ({e}), so the command \
                         and environment below omit everything it contributes. A live `aasm run` \
                         with these flags would fail here."
                    )),
                    Some(e.to_string()),
                ),
            }
        }
    }

    /// Which of the three things happened to this launch's execution boundary.
    ///
    /// Three variants because the alternative — an `Option<EnforcementPlan>` —
    /// makes "nobody asked for a boundary" and "one was asked for and refused"
    /// the same value, and those are opposite security statements. The second
    /// must stop the launch; the first must not change it at all.
    pub(super) enum Boundary {
        /// No boundary. The launch runs exactly as every `aasm run` did before
        /// this flag existed.
        Absent,
        /// A negotiated plan the launch must execute inside, or not at all.
        ///
        /// Boxed only to keep the enum small: an [`EnforcementPlan`] carries the
        /// whole spec plus every planned requirement, and the other two variants
        /// are a unit and a string, so an unboxed variant would make every
        /// `Boundary` the size of the largest one.
        Negotiated(Box<aa_isolation::EnforcementPlan>),
        /// Negotiation refused before anything started, with the operator-facing
        /// reason.
        Refused(String),
    }

    /// One of the concrete backends this build was compiled with, before it
    /// becomes `Arc<dyn IsolationBackend>`.
    ///
    /// # Why an enum and not `Box<dyn IsolationBackend>` here
    ///
    /// Selection is the one place that must name a backend — Rust has no plugin
    /// loader — and two of the three things selection does are *not* on the
    /// trait. `set_child_environment` takes the exact environment the confined
    /// program is to receive, and it cannot be on `IsolationBackend` without
    /// putting a process-environment model into a contract ADR 0035 keeps
    /// platform-free. Adding it there to save this enum would be a contract
    /// change made for a caller's convenience, which the AAASM-5801 amendment
    /// explicitly verified was not needed.
    ///
    /// So the enum lives here, in the module that already names every backend,
    /// and it ends at [`Self::into_arc`]: everything downstream of selection
    /// holds the trait object and cannot tell the concrete backends apart.
    pub(super) enum SelectedBackend {
        /// The backend built on the external `sandlock` supervisor (AAASM-5708).
        Sandlock(aa_isolation_sandlock::SandlockBackend),
        /// The AASM-native backend, whose boundary is installed by a launcher
        /// binary this workspace builds (AAASM-5802).
        Native(aa_isolation_native::NativeBackend),
        /// The macOS backend delegating to `aa-isolation-native` inside a
        /// Virtualization.framework guest (AAASM-5813). `Unavailable` on
        /// every host today — see the crate's own docs for why.
        MacosVm(aa_isolation_macos_vm::MacosVmBackend),
        /// A recording stand-in that lets a test observe exactly what a
        /// launch hands a backend (AAASM-6269). Test-only: a release build has
        /// no variant a selection could ever name.
        #[cfg(test)]
        Recording(confined_launch_value_proof::RecordingIsolation),
    }

    impl SelectedBackend {
        /// What this backend is, and where it came from.
        fn identity(&self) -> aa_isolation::BackendIdentity {
            match self {
                Self::Sandlock(backend) => backend.identity(),
                Self::Native(backend) => backend.identity(),
                Self::MacosVm(backend) => backend.identity(),
                #[cfg(test)]
                Self::Recording(backend) => backend.identity(),
            }
        }

        /// What the selected backend can do on this host, right now.
        fn capabilities(&self) -> aa_isolation::BackendCapabilities {
            match self {
                Self::Sandlock(backend) => backend.capabilities(),
                Self::Native(backend) => backend.capabilities(),
                Self::MacosVm(backend) => backend.capabilities(),
                #[cfg(test)]
                Self::Recording(backend) => backend.capabilities(),
            }
        }

        /// Capabilities narrowed for `spec`, suitable for feeding
        /// [`aa_isolation::planner::evaluate_candidate`] — never this
        /// backend's own raw [`Self::capabilities`].
        ///
        /// [`Self::plan`] always narrows before calling `negotiate`: sandlock
        /// and native each via their own crate's `capability::narrow_for`,
        /// and `aa-isolation-macos-vm` by delegating to the *native* crate's
        /// `narrow_for` as well, because — per that backend's own `plan()`
        /// comment — it "delegates grant computation to the same lowering"
        /// `aa-isolation-native` does. `evaluate_candidate` negotiates
        /// whatever capabilities its `Candidate` carries, narrowed or not, so
        /// this method is what keeps the planner's eligibility decision from
        /// being strictly more permissive than raw capabilities ever are: a
        /// requirement a backend's own `lower` module cannot express (for
        /// example a `max_open_files` ceiling against sandlock, whose
        /// `lower::resource` has no way to express it) must narrow the report
        /// down to ineligible here exactly as it would inside `plan()`,
        /// or `--isolation auto` could select a backend that then refuses
        /// the real launch once `resolve_boundary` narrows for real.
        fn capabilities_for(&self, spec: &ExecutionSpec) -> aa_isolation::BackendCapabilities {
            match self {
                Self::Sandlock(backend) => aa_isolation_sandlock::capability::narrow_for(&backend.capabilities(), spec),
                Self::Native(backend) => aa_isolation_native::capability::narrow_for(&backend.capabilities(), spec),
                Self::MacosVm(backend) => aa_isolation_native::capability::narrow_for(&backend.capabilities(), spec),
                #[cfg(test)]
                Self::Recording(backend) => backend.capabilities(),
            }
        }

        /// Install the exact environment the confined program is to receive.
        fn set_child_environment(&mut self, env: std::collections::BTreeMap<String, String>) {
            match self {
                Self::Sandlock(backend) => backend.set_child_environment(env),
                Self::Native(backend) => backend.set_child_environment(env),
                Self::MacosVm(backend) => backend.set_child_environment(env),
                #[cfg(test)]
                Self::Recording(backend) => backend.record_child_environment(env),
            }
        }

        /// Resolve a spec against this backend's capabilities, before anything
        /// starts.
        #[allow(clippy::result_large_err)]
        fn plan(&self, spec: &ExecutionSpec) -> Result<aa_isolation::EnforcementPlan, aa_isolation::PlanRefusal> {
            match self {
                Self::Sandlock(backend) => backend.plan(spec),
                Self::Native(backend) => backend.plan(spec),
                Self::MacosVm(backend) => backend.plan(spec),
                #[cfg(test)]
                Self::Recording(backend) => backend.plan(spec),
            }
        }

        /// Hand the launch path the trait object it holds for the whole run.
        ///
        /// The last point at which the concrete backend is visible. After this
        /// the supervisor holds `Arc<dyn IsolationBackend>` and has no way to
        /// ask which of the two it got, which is ADR 0035 §3 held structurally.
        pub(super) fn into_arc(self) -> std::sync::Arc<dyn aa_isolation::IsolationBackend> {
            match self {
                Self::Sandlock(backend) => std::sync::Arc::new(backend),
                Self::Native(backend) => std::sync::Arc::new(backend),
                Self::MacosVm(backend) => std::sync::Arc::new(backend),
                #[cfg(test)]
                Self::Recording(backend) => std::sync::Arc::new(backend),
            }
        }
    }

    /// The checked, authored authority inputs this launch carries into
    /// [`IsolationPlan::resolve_boundary`] (AAASM-6277, ADR 0038).
    ///
    /// Collapses what used to be five separately hardcoded
    /// [`IsolationPlan`] fields (`leases`, `ancestry`, `egress`,
    /// `credential_contract`, `host_capability_contract`) into one struct
    /// built, once, by [`resolve_authority`] — so the seven call sites that
    /// used to construct an `IsolationPlan` with five repeated literals now
    /// construct one. `egress`, `credential_contract` and
    /// `host_capability_contract` are unchanged in *behavior* by this
    /// ticket; only `lease_grants` and `ancestry` gain a real source.
    ///
    /// `lease_grants` holds **validated, not-yet-issued** [`AuthoredLease`]s
    /// — never `CapabilityLease`s. AAASM-6276's lease-lowering module
    /// requires a `subject: IdentityRef` to issue against, and no real
    /// subject exists until registration mints one (see
    /// [`resolve_authority`]'s own doc comment for why planning time cannot
    /// issue a real lease). [`IsolationPlan::resolve_boundary`] is where a
    /// real agent id first exists, so that is where this batch is actually
    /// lowered into [`CapabilityLease`]s and attached to the spec.
    #[derive(Debug, Clone, Default)]
    pub(super) struct ResolvedAuthority {
        /// Authored lease grants this launch's effective policy carries,
        /// read from [`run_policy::PolicyResolution::lease_grants`] and
        /// converted by [`authored_lease_from`] — never derived from
        /// `lowering`'s own requirements. See [`authored_lease_from`]'s doc
        /// comment for why that separation is load-bearing rather than
        /// incidental.
        lease_grants: Vec<AuthoredLease>,
        /// This launch's position in an execution ancestry (AAASM-6161/6277,
        /// ADR 0038 amendment). [`Ancestry::Root`] for a genuine root launch
        /// (no parent claimed); [`Ancestry::UnresolvedParent`] when a parent
        /// is claimed (`--root-agent`) and this build has no trusted,
        /// cross-process mechanism to resolve that claim into a real
        /// [`aa_isolation::ParentAuthority`] — which is every launch today.
        /// Resolution is by the tree-root supervisor (AAASM-6273): a launch with
        /// a governed ancestor carries [`ResolvedAuthority::handoff`] instead, so
        /// this stays [`Ancestry::UnresolvedParent`] only for a claim nothing
        /// answers. See [`resolve_authority`]'s doc comment for why that is a
        /// deliberate fail-closed distinction rather than a residual.
        ancestry: Ancestry,
        /// The tree-root supervisor of a governed `aasm run` ancestor, when this
        /// process has one (AAASM-6273). `Some` means this launch is a descendant:
        /// its leases are re-issued, and its lineage verified, by that supervisor at
        /// bind time, and `ancestry` stays [`Ancestry::Root`] because a descendant
        /// cannot hold a [`aa_isolation::ParentAuthority`] (ADR 0038 §27) — the
        /// parent-aware gate ran in the root.
        handoff: Option<run_supervisor::Governor>,
        /// This launch's egress contract (AAASM-6163, ADR 0038 amendment).
        /// Lowered in `resolve_isolation` from the effective policy's
        /// `egress:` node (AAASM-6278) —
        /// [`aa_isolation::EgressContract::broker_required`] when the policy
        /// states `posture: broker_required`,
        /// [`aa_isolation::EgressContract::not_required`] otherwise (absent
        /// section, or no effective policy at all, since both refusing
        /// `PolicyResolution` states read `NotRequired`).
        egress: aa_isolation::EgressContract,
        /// This launch's credential-brokerage contract (AAASM-6164, ADR 0038
        /// amendment), lowered from the effective policy's `credentials:` node
        /// (AAASM-6348): [`CredentialContract::broker_required`] when the
        /// policy states `posture: broker_required`,
        /// [`CredentialContract::not_required`] otherwise. Threaded through
        /// `resolve_boundary` exactly as `egress` is; the posture states a
        /// requirement only and never supplies the explicit credential lease
        /// `credential_gate` also needs.
        credential_contract: CredentialContract,
        /// This launch's host-capability contract (AAASM-6171, ADR 0038
        /// amendment). [`HostCapabilityContract::not_required`] for every
        /// launch today — no policy path issues a stronger contract yet, and
        /// `aasm run` itself never requests a specific `HostOperation` — but
        /// threaded through `resolve_boundary` exactly as `credential_contract`
        /// is, so a future source has one call site to populate.
        host_capability_contract: HostCapabilityContract,
    }

    /// The default lease TTL applied when an authored grant states no
    /// `ttl_seconds` (AAASM-6277). One hour: short enough that a stale grant
    /// does not quietly outlive the session it was authored for, long
    /// enough that an ordinary `aasm run` invocation does not expire mid-launch.
    pub(super) const DEFAULT_LEASE_TTL_SECONDS: u64 = 3_600;

    /// The issuer label recorded on a lease whose authored grant states none
    /// (AAASM-6277). Never a per-launch identity: this is the component that
    /// *decided* to issue the lease (the policy resolution this run went
    /// through), not the operator or the agent.
    const DEFAULT_LEASE_ISSUER: &str = "aasm-run:policy";

    /// Resolve this launch's checked authority inputs (AAASM-6277, ADR 0038).
    ///
    /// Called once, at the top of [`RunPlanner::resolve_isolation`], in
    /// place of the old standalone `egress_contract_for` call — `egress`
    /// itself is unchanged; this just folds it into the wider struct.
    ///
    /// # Why this cannot issue real leases
    ///
    /// `aa_isolation::authority::authority_gate` refuses with
    /// `LeaseSubjectMismatch` unless a lease's subject equals
    /// `spec.identity().agent_id` — and no real agent id exists until
    /// registration mints one (`IdentityPlan::agent_id` under
    /// [`PlanPosture::Launch`]), which happens *after* planning. So this
    /// function reads and validates authored intent — lowering a throwaway
    /// batch (subject `"authority-preflight"`) purely to surface a
    /// structural authoring error (`max_count`, an ambiguous scope, a TTL
    /// overflow, a duplicate-domain grant) before registration, the same way
    /// every other precondition in `resolve_isolation`/`resolve()` refuses
    /// before a registration is created — and defers the real, subject-bound
    /// lowering to [`IsolationPlan::resolve_boundary`], the one place a real
    /// agent id exists.
    ///
    /// # Ancestry (Owner Decision 1, AAASM-6277)
    ///
    /// A launch "claims a parent" exactly when
    /// `IdentityPlan::root_agent().is_some()` — the same field
    /// `IdentityPlan::identity_ref` reads to populate `IdentityRef.lineage`,
    /// so the ancestry decision here and the lineage a spec actually carries
    /// can never disagree. A claim is resolved into a supervisor-verified
    /// [`aa_isolation::ParentAuthority`] only by the tree-root `aasm run` that
    /// launched this process (AAASM-6273, [`resolve_ancestry`]) —
    /// `AuthorityWitness` is not serializable, so nothing else can. A claim with
    /// no governed ancestor behind it stays unresolvable, and is refused.
    ///
    /// Reading an unresolved claim as [`Ancestry::Root`] — the design pass's
    /// original recommendation — would let a claimed-but-unverified lineage
    /// launch with full, unattenuated authority whenever the launch carries
    /// no lease (the exact rc.7 compatibility residual
    /// `attenuation_applies` documents: `Ancestry::Root` only triggers
    /// ancestry checking when the spec is *also* lease-aware). The owner
    /// overrode that recommendation: a parent claim with no trusted
    /// resolution is [`Ancestry::UnresolvedParent`], which
    /// `authority_gate`'s `attenuation_applies` treats as **always**
    /// applying, so the gate refuses it unconditionally — lease or no lease.
    ///
    /// That refusal at the gate is defense in depth, not the primary
    /// mechanism: this function *also* refuses here, at plan time, before
    /// any registration exists — `posture.refuse(...)`, exactly like the
    /// pre-existing `--isolation-backend`/`broker_required` contradiction
    /// checks in `resolve_isolation`'s `IsolationIntent::None` arm. Relying
    /// on the gate alone would leave two gaps: `--isolation none` does not
    /// reach `authority_gate` over the lowered requirements (`resolve_boundary`'s
    /// no-backend arm runs it only when the policy states `credentials:
    /// posture: broker_required`, AAASM-6348, and then over a spec that
    /// carries no lowered requirements), and every other path reaches the gate only
    /// *after* `bind()`, which runs after registration — a gate-only refusal
    /// would abandon a registration `resolve()`'s own contract says must
    /// never be created for a launch that is going to refuse.
    ///
    /// This is a deliberate, owner-authorized behavior change: an existing
    /// `--root-agent` launch — with or without a lease — now refuses where
    /// it previously launched silently as `Ancestry::Root`. See the
    /// migration note this ticket adds to `docs/` for the operator-facing
    /// statement of that change.
    fn resolve_authority(
        args: &RunArgs,
        resolution: &run_policy::PolicyResolution,
        posture: PlanPosture,
    ) -> anyhow::Result<ResolvedAuthority> {
        let egress = egress_contract_for(resolution);

        // AAASM-6277 — read ONLY from `resolution.lease_grants()`, never
        // from `canonical()`/`lowering`. A lease must never be derivable
        // from the same source a `ControlRequirement` comes from — doing so
        // would make `authority_gate`'s lease-vs-requirement check a
        // tautology, which is exactly the hazard
        // `aa_policy::document::LeaseDomain`'s own doc comment warns
        // against.
        let authored: Vec<AuthoredLease> = resolution.lease_grants().iter().map(authored_lease_from).collect();

        // Structural pre-registration check: duplicate-domain grants are not
        // caught by `lower_leases` itself (it validates max_count/scope/TTL
        // per grant, not across the batch), and `authority::EffectiveAuthority`
        // refuses a spec carrying two leases for the same domain with
        // `AuthorityBuildError::DuplicateLeaseDomain` — a refusal this
        // function can and should surface before registration rather than
        // leaving it to the gate.
        let mut seen_domains = std::collections::HashSet::new();
        for (index, grant) in authored.iter().enumerate() {
            if !seen_domains.insert(grant.domain) {
                posture.refuse(anyhow::anyhow!(
                    "authority.leases[{index}] authors a second lease for domain `{domain}`, which \
                     `aa_isolation::authority::EffectiveAuthority` refuses as a duplicate — each domain \
                     may be leased at most once per policy document. Combine the two grants into one.",
                    domain = grant.domain,
                ))?;
            }
        }

        // Throwaway lowering pass: surfaces `max_count`/ambiguous-scope/TTL-
        // overflow authoring errors before registration. The subject is a
        // placeholder — this batch is never attached to any real spec; see
        // this function's own doc comment for why the real, subject-bound
        // lowering happens in `resolve_boundary` instead.
        if let Err(error) = lower_leases(
            &authored,
            &LeaseIssuance {
                subject: IdentityRef::root("authority-preflight"),
                default_issuer: IdentityRef::root(DEFAULT_LEASE_ISSUER),
                issued_at: std::time::SystemTime::now(),
                default_ttl_seconds: DEFAULT_LEASE_TTL_SECONDS,
                id_prefix: "authority-preflight".to_string(),
            },
        ) {
            // `LeaseLoweringError`'s own `Display` already names
            // `authority.leases[i]` — see its own `fmt` impl — so there is
            // no separate index to re-extract here, and `#[non_exhaustive]`
            // means a `match` on its variants would need a wildcard arm
            // anyway.
            posture.refuse(anyhow::anyhow!("{error}"))?;
        }

        // AAASM-6165 — a `Whole` lease can never cover a `Limits`-scoped
        // requirement (what `--max-*` flags lower to), and no `Limits`
        // lease can be authored at all (`aa_policy::document::LeaseScope`
        // has no such variant). Refuse early, by name, rather than letting
        // an operator who combined a lease with a resource ceiling hit a
        // confusing refusal three gates downstream. `--isolation none`
        // does not run this refusal: with no `credentials: broker_required`
        // it checks no requirement at all, and with it the none-arm
        // `authority_gate` (AAASM-6348) can still refuse a `--max-*`
        // `Resource` requirement at bind time, reported with the policy
        // named in the detail.
        if !authored.is_empty()
            && args.isolation != super::IsolationIntent::None
            && !super::resource_requirements(args).is_empty()
        {
            posture.refuse(anyhow::anyhow!(
                "this launch authors at least one capability lease and also sets a `--max-*` resource \
                 ceiling flag. A lease covers a domain `Whole` or by named `Selectors`; a `--max-*` flag \
                 lowers to a `Limits`-scoped `Resource` requirement that no authored lease can cover (the \
                 policy-authoring schema has no `Limits` scope). Author a `Resource` lease once the schema \
                 supports one, or drop the `--max-*` flag."
            ))?;
        }

        // Owner Decision 2 (AAASM-6277): once a policy authors any lease,
        // ADR 0038 requires every domain its own requirements name to carry
        // a covering lease, or `authority_gate` refuses at launch. Surface
        // that as a bounded, non-fatal, named-domain diagnostic here —
        // before the gate — using the same `lower_policy` pass
        // `resolve_isolation` already computed, never a second, independent
        // mapping from `capabilities`/`filesystem`/`network`/`syscalls`
        // sections to domains (that duplication is exactly the kind of
        // drift hazard `aa-policy`'s own `LeaseDomain` doc comment warns
        // against, from the other side of the crate boundary). Advisory
        // only: it names domains, never scope-coverage detail, and never
        // blocks — the actual refusal is `authority_gate`'s alone.
        if let Some(lowering) = resolution
            .canonical()
            .map(|doc| aa_isolation::lower_policy(doc, &aa_isolation::LoweringOptions::strict()))
        {
            warn_on_uncovered_lease_domains(&lowering, &authored, args.isolation != super::IsolationIntent::None);
        }

        let (ancestry, handoff) = resolve_ancestry(args, posture)?;
        Ok(ResolvedAuthority {
            lease_grants: authored,
            ancestry,
            handoff,
            egress,
            credential_contract: credential_contract_for(resolution),
            host_capability_contract: aa_isolation::host_capability::HostCapabilityContract::not_required(),
        })
    }

    /// Resolve this launch's position in an execution ancestry.
    ///
    /// Every live launch walks its OS ancestry looking for a governed tree-root
    /// `aasm run` (AAASM-6273), **with or without `--root-agent`**: a declaration is
    /// a claim to be checked against what the kernel shows, never the thing that
    /// switches the check on, or omitting it would shed the parent's ceiling.
    ///
    /// * a governed ancestor whose supervisor answers: this launch is a descendant
    ///   and is admitted (or refused) by that supervisor at bind time;
    /// * a governed ancestor that cannot be confirmed or reached: refused here,
    ///   before registration;
    /// * no governed ancestor and no `--root-agent`: a root launch, unchanged;
    /// * no governed ancestor but a `--root-agent` claim: refused, as it was before
    ///   the handoff existed (Owner Decision 1, AAASM-6277) — a lineage nobody can
    ///   verify is not quietly dropped into a launch.
    ///
    /// A preview looks for nothing: it starts no process and asks no supervisor.
    fn resolve_ancestry(
        args: &RunArgs,
        posture: PlanPosture,
    ) -> anyhow::Result<(Ancestry, Option<run_supervisor::Governor>)> {
        if posture == PlanPosture::Launch {
            match run_supervisor::locate_governed_ancestor() {
                Ok(Some(governor)) => return Ok((Ancestry::Root, Some(governor))),
                Ok(None) => {}
                Err(detail) => {
                    posture.refuse(anyhow::anyhow!(
                        "this launch has a governed `aasm run` ancestor and cannot reach it, so its place in \
                         the delegation tree cannot be established: {detail}"
                    ))?;
                }
            }
        }

        let Some(claimed) = args.root_agent.clone() else {
            return Ok((Ancestry::Root, None));
        };

        let detail = format!(
            "this launch claims a parent (`--root-agent {claimed}`), but no governed `aasm run` ancestor was \
             found in this process's ancestry, so the claim cannot be resolved into a supervisor-verified \
             parent authority. A parent authority is held only by the tree-root `aasm run` that launched this \
             process and is never accepted from a flag or a file (AAASM-6273, ADR 0038 §27); a claim with \
             nothing behind it is refused rather than treated as a root launch."
        );
        posture.refuse(anyhow::anyhow!("{detail}"))?;
        Ok((
            Ancestry::UnresolvedParent {
                claimed_ancestor: claimed,
                detail,
            },
            None,
        ))
    }

    /// Non-fatal diagnostic for Owner Decision 2 (AAASM-6277): when this
    /// launch authors at least one lease, name every domain `lowering`'s own
    /// requirements touch that has no covering lease grant at all.
    ///
    /// "Has a lease" only — this is a presence check, not a scope-coverage
    /// check (whether a `Selectors` lease actually covers the requirement's
    /// own scope is `authority_gate`'s job, via `covered()`/`ScopeOrder`,
    /// and duplicating that comparison here would be a second, potentially
    /// drifting implementation of it). Never run when `authored` is empty —
    /// ADR 0038's all-or-nothing rule is specifically about a document that
    /// authors *some* lease, not the rc.7 compatibility residual where no
    /// lease exists at all and every domain still reads
    /// `CompatibilityResidual`.
    ///
    /// AAASM-6285 — `isolation_establishes_boundary` must be
    /// `args.isolation != IsolationIntent::None`: under `--isolation none`
    /// no backend arm runs, so `authority_gate` does not check the lowered
    /// domains' requirements. It does run, over a spec with no lowered
    /// requirements, when the policy states `credentials: posture:
    /// broker_required` (AAASM-6348). The warning text is worded differently
    /// for that case rather than claiming a refusal that cannot happen —
    /// see AAASM-6285 for the wording bug this replaced.
    fn warn_on_uncovered_lease_domains(
        lowering: &aa_isolation::PolicyLowering,
        authored: &[AuthoredLease],
        isolation_establishes_boundary: bool,
    ) {
        let missing = missing_lease_domains(lowering, authored);
        if let Some(message) = uncovered_lease_domains_warning(&missing, isolation_establishes_boundary) {
            eprintln!("{message}");
        }
    }

    /// The pure message-building half of [`warn_on_uncovered_lease_domains`]
    /// — split out, like [`missing_lease_domains`], so the exact wording can
    /// be asserted on directly in tests without capturing stderr. Returns
    /// `None` when `missing` is empty (nothing to warn about).
    ///
    /// AAASM-6285 — the two branches must stay behaviorally distinct: the
    /// `true` branch's claim ("refuses this launch at the authority gate")
    /// is only true when an isolation boundary is actually established,
    /// since under `--isolation none` the gate never checks the lowered
    /// domains (it runs only for a `broker_required` credentials posture,
    /// over a spec without them). Collapsing them back into one wording for
    /// both cases would reintroduce this ticket's bug.
    fn uncovered_lease_domains_warning(
        missing: &[CapabilityDomain],
        isolation_establishes_boundary: bool,
    ) -> Option<String> {
        if missing.is_empty() {
            return None;
        }
        let names: Vec<String> = missing.iter().map(|d| d.to_string()).collect();
        Some(if isolation_establishes_boundary {
            format!(
                "warning: this policy authors at least one capability lease, which puts every domain its \
                 own requirements name under ADR 0038's all-or-nothing rule — a domain with no covering \
                 lease refuses this launch at the authority gate. Not covered by any authored lease: {}. \
                 Author a lease for each, or remove every authored lease to opt back into the rc.7 \
                 compatibility residual.",
                names.join(", "),
            )
        } else {
            format!(
                "warning: this policy authors at least one capability lease, which puts every domain its \
                 own requirements name under ADR 0038's all-or-nothing rule. Not covered by any authored \
                 lease: {}. Under `--isolation none`, no execution-isolation boundary is established, so \
                 `authority_gate` does not check these domains and this launch proceeds unconfined despite \
                 the gap (the gate runs under `--isolation none` only for a `credentials: posture: \
                 broker_required` policy, and then only over the credential contract and any `--max-*` \
                 ceilings) — it will refuse once an `--isolation process`/`auto` boundary is established. \
                 Author a lease for each, or remove every authored lease to opt back into the rc.7 \
                 compatibility residual.",
                names.join(", "),
            )
        })
    }

    /// The pure computation behind [`warn_on_uncovered_lease_domains`] —
    /// split out so the diagnostic's domain set can be asserted on directly
    /// in tests, without capturing stderr. Empty when `authored` is empty
    /// (the rc.7 compatibility residual, not in scope for this diagnostic)
    /// or when every domain `lowering`'s requirements name already has a
    /// grant.
    pub(super) fn missing_lease_domains(
        lowering: &aa_isolation::PolicyLowering,
        authored: &[AuthoredLease],
    ) -> Vec<CapabilityDomain> {
        if authored.is_empty() {
            return Vec::new();
        }
        let leased: std::collections::HashSet<CapabilityDomain> = authored.iter().map(|g| g.domain).collect();
        let mut missing: Vec<CapabilityDomain> = lowering
            .requirements()
            .iter()
            .map(|r| r.domain())
            .filter(|d| !leased.contains(d))
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        missing.sort();
        missing
    }

    /// What the execution boundary is required to provide, and who is going to
    /// provide it.
    ///
    /// Backend-neutral where it has to be and concrete where it cannot avoid
    /// being: the requirements are lowered from policy and name no backend
    /// (`aa-isolation` keeps [`BackendIdentity`](aa_isolation::BackendIdentity)
    /// out of [`ControlRequirement`] and [`ExecutionSpec`] for exactly that
    /// reason, ADR 0035 §3), while *selection* has to name one because Rust has
    /// no plugin loader. Everything downstream of selection holds the trait.
    ///
    /// The requirement list is no longer empty (AAASM-5711). It is
    /// [`aa_isolation::lower_policy`] applied to the canonical projection
    /// `aa-policy` now retains — see `PolicyResolution`'s type documentation for
    /// why that projection had to be added before any of this could source a
    /// single requirement.
    #[derive(Default)]
    pub(super) struct IsolationPlan {
        /// What the effective policy asks of the boundary, per domain. `None`
        /// when no policy resolved, which only a preview can reach — a live
        /// launch refuses on that first.
        lowering: Option<aa_isolation::PolicyLowering>,
        /// The selected backend. `None` whenever no boundary is in play, and
        /// [`Self::absent`] then says which of the reasons applies.
        backend: Option<SelectedBackend>,
        /// Why this launch has no boundary, in words an operator can act on.
        absent: Option<String>,
        /// How the backend was selected, and what automatic selection
        /// considered along the way. `None` when selection was not automatic —
        /// there is nothing here for `--dry-run`/live parity to disagree about
        /// on an explicit or default selection.
        selection: Option<aa_isolation::BackendSelection>,
        /// Per-ceiling `Resource` requirements built from this launch's
        /// `--max-*` flags (AAASM-6165). Attached to `base_spec` the same way
        /// `authority.lease_grants` is: CLI provenance, never policy-derived,
        /// which is why these never appear in `lowering`'s own requirement
        /// list — see the ADR this ticket adds for why that is the correct
        /// provenance to record.
        resource_requirements: Vec<ControlRequirement>,
        /// This launch's checked, authored authority inputs (AAASM-6277, ADR
        /// 0038) — leases, ancestry, egress, credential and host-capability
        /// contracts. Built once by [`resolve_authority`]; see
        /// [`ResolvedAuthority`]'s own doc comment for why this collapsed
        /// five separate fields into one.
        authority: ResolvedAuthority,
        /// A stand-in for the kernel's process table, so a test can make the start-marker lookup
        /// fail inside `resolve_boundary` without breaking the host kernel (AAASM-6484). Production
        /// code never sets it and always reads the real kernel.
        #[cfg(test)]
        hop_procs: Option<std::sync::Arc<dyn run_supervisor::Procs>>,
        /// The supervisor seed of a launch that is the root of a delegation tree
        /// (AAASM-6273): its own gated authority and ledger, plus the ids of any of
        /// its leases the ledger could not track. Set by `resolve_boundary` for a
        /// launch that carries leases and has no governed ancestor; `execute` starts
        /// the supervisor from it before the child is spawned.
        tree_root: Option<(run_supervisor::TreeRoot, Vec<aa_isolation::LeaseId>)>,
        /// The channel this launch's own descendants must inherit (AAASM-6273), received from the
        /// supervisor that admitted it. A tree root takes its channel from its supervisor instead.
        child_channel: Option<std::os::fd::OwnedFd>,
    }

    /// Gate `spec` for this launch (AAASM-6273).
    ///
    /// A root launch is gated against its own claimed ancestry as before. A
    /// descendant was already gated against its parent's authority, inside the tree
    /// root that holds it; it cannot hold a `ParentAuthority` itself (ADR 0038 §27),
    /// so what is checked here is that its re-issued leases cover what it requires.
    /// The lineage is blanked for that check only: with it set and no resolved
    /// parent, `authority_gate` correctly refuses `AncestryUnresolved`, and the
    /// verified lineage the root assigned stays on the spec everything else reads.
    fn gate_locally(
        authority: &ResolvedAuthority,
        spec: &ExecutionSpec,
        now: std::time::SystemTime,
    ) -> Result<aa_isolation::AuthorityWitness, aa_isolation::AuthorityRefusal> {
        if authority.handoff.is_none() {
            return authority_gate(spec, &authority.ancestry, now);
        }
        let mut identity = spec.identity().clone();
        identity.lineage.clear();
        authority_gate(&spec.clone().with_identity(identity), &Ancestry::Root, now)
    }

    /// Ask the governed ancestor's supervisor to admit this launch (AAASM-6273).
    ///
    /// `request` is what the launch asks for — the spec with its policy lowering
    /// applied, whatever the backend, so a domain the policy requires is checked
    /// even under `--isolation none`. `effective` is what is returned with its
    /// leases and lineage replaced by the ones the supervisor issued and verified.
    /// Without a governed ancestor this is the identity function.
    fn admit_handoff(
        authority: &ResolvedAuthority,
        declared_root_agent: Option<&str>,
        registration_did: &str,
        request: &ExecutionSpec,
        effective: ExecutionSpec,
    ) -> Result<(ExecutionSpec, Option<std::os::fd::OwnedFd>), String> {
        let Some(governor) = &authority.handoff else {
            return Ok((effective, None));
        };
        let admission = run_supervisor::admit_via(governor, request, declared_root_agent, registration_did)
            .map_err(|r| r.to_string())?;
        let mut verified = effective.identity().clone();
        verified.lineage = admission.lineage;
        Ok((
            effective.with_leases(admission.leases).with_identity(verified),
            admission.channel,
        ))
    }

    impl IsolationPlan {
        /// Hand the admitted launch's descendant channel to the launch path (AAASM-6273).
        pub(super) fn take_child_channel(&mut self) -> Option<std::os::fd::OwnedFd> {
            self.child_channel.take()
        }

        /// Name this hop to its tool (AAASM-6273, M2), or scrub an inherited name.
        ///
        /// A governed hop (a tree root holding leases, or an admitted descendant) tells its tool
        /// which `aasm run` governs it, overwriting its parent's value so the marker always names the
        /// nearest hop. A launch that is neither removes any inherited value: it governs nothing, and a
        /// stale marker would make a later independent root refuse. The marker is never admission
        /// evidence; it can only turn a lost tree into a refusal.
        pub(super) fn tag_governed_hop(&self, env: &mut HashMap<String, String>) {
            match self.governs_a_hop().then(run_supervisor::governed_hop_value).flatten() {
                Some(value) => {
                    env.insert(run_supervisor::GOVERNED_HOP_ENV.to_string(), value);
                }
                None => {
                    env.remove(run_supervisor::GOVERNED_HOP_ENV);
                }
            }
        }

        /// Whether this launch is a governed hop: a tree root holding leases, or an admitted
        /// descendant.
        fn governs_a_hop(&self) -> bool {
            self.authority.handoff.is_some() || !self.authority.lease_grants.is_empty()
        }

        /// Why this launch must be refused because it cannot name its own hop, if it cannot
        /// (AAASM-6484).
        ///
        /// [`Self::tag_governed_hop`] leaves the marker out when the kernel will not report this
        /// process's start marker. For a governed hop that is not a harmless omission: the marker is
        /// what makes a descendant that later loses its authority channel refuse instead of starting
        /// as a fresh root above its parent's ceiling, so a hop that cannot export one must not
        /// start. A launch that governs nothing is unaffected.
        pub(super) fn hop_marker_refusal(&self, procs: &dyn run_supervisor::Procs) -> Option<String> {
            (self.governs_a_hop() && run_supervisor::governed_hop_value_with(procs).is_none()).then(|| {
                format!(
                    "this is a governed launch and the kernel did not report this process's start marker, so it \
                     cannot name itself to its tool as {}: a descendant that later lost its authority channel \
                     would be indistinguishable from a fresh root, so the launch is refused",
                    run_supervisor::GOVERNED_HOP_ENV
                )
            })
        }

        /// Hand the supervisor seed to the launch path (AAASM-6273).
        pub(super) fn take_tree_root(&mut self) -> Option<(run_supervisor::TreeRoot, Vec<aa_isolation::LeaseId>)> {
            self.tree_root.take()
        }

        /// Whether a backend was selected, without taking it.
        pub(super) fn has_backend(&self) -> bool {
            self.backend.is_some()
        }

        /// Take the selected backend, leaving none behind.
        ///
        /// Consuming rather than borrowing because the launch path needs it as
        /// `Arc<dyn IsolationBackend>` and holds it for the whole run, which
        /// outlives the plan.
        pub(super) fn take_backend(&mut self) -> Option<SelectedBackend> {
            self.backend.take()
        }

        /// The reason this launch has no boundary.
        ///
        /// Never a bare "none": every path that produces no boundary sets a
        /// sentence, because [`IsolationReport::no_boundary`] renders it and an
        /// operator reading "no boundary" without a reason cannot tell a default
        /// from a failure.
        fn absent_reason(&self) -> String {
            self.absent.clone().unwrap_or_else(|| {
                "no execution-isolation backend was selected for this launch, and nothing recorded why".to_string()
            })
        }

        /// Attach the recorded selection walk to `report`, when anything was
        /// recorded.
        ///
        /// Mirrors how `with_policy` is threaded onto every report
        /// [`resolve_boundary`](Self::resolve_boundary) produces: `--dry-run`
        /// and a live launch must describe an automatic selection identically,
        /// which only holds if every return point attaches it the same way.
        fn with_selection(&self, report: IsolationReport) -> IsolationReport {
            match &self.selection {
                Some(selection) => report.with_selection(selection.clone()),
                None => report,
            }
        }

        /// The launch as an [`ExecutionSpec`], before any requirement is
        /// attached.
        ///
        /// `None` when the program or any argument is not valid UTF-8.
        /// [`ExecutionSpec`] is explicit that a launch it cannot describe
        /// faithfully must be rejected at the CLI boundary rather than lossily
        /// converted — "losing the launch is better than logging an argv that
        /// differs from the one that ran".
        fn base_spec(
            &self,
            identity: &IdentityPlan,
            handle: &RegistrationHandle,
            command: &std::process::Command,
            credentials: CredentialPosture,
        ) -> Option<ExecutionSpec> {
            // Held so the assembly below can destructure it exhaustively.
            // `&std::process::Command` can't itself be destructured (its
            // fields are private, so the total move AAASM-5777 used for the
            // unconfined path has no equivalent here), and `ExecutionSpec`'s
            // fields are private to `aa_isolation` too, so a struct literal
            // can't stand in for it from this crate either. Naming every
            // field of `BoundLaunchFields` in the `let BoundLaunchFields {
            // .. } = fields` below is what turns a field added here without
            // also being consumed there into a compile error (`E0027`)
            // rather than a silent drop -- the same defect class AAASM-5777
            // closed for `spawn_and_wait`, adapted to this projection's
            // shape.
            struct BoundLaunchFields {
                program: String,
                args: Vec<String>,
                working_dir: Option<std::path::PathBuf>,
                credentials: CredentialPosture,
                resource_requirements: Vec<ControlRequirement>,
            }

            let fields = BoundLaunchFields {
                program: command.get_program().to_str()?.to_string(),
                args: command
                    .get_args()
                    .map(|arg| arg.to_str().map(str::to_string))
                    .collect::<Option<_>>()?,
                working_dir: command.get_current_dir().map(std::path::Path::to_path_buf),
                credentials,
                resource_requirements: self.resource_requirements.clone(),
            };
            let BoundLaunchFields {
                program,
                args,
                working_dir,
                credentials,
                resource_requirements,
            } = fields;

            let mut spec = ExecutionSpec::new(program, identity.identity_ref(&handle.agent_id))
                .with_args(args)
                .with_credentials(credentials);
            if let Some(dir) = working_dir {
                spec = spec.with_working_dir(dir);
            }
            // AAASM-6277: real, subject-bound `CapabilityLease`s are issued
            // and attached in `resolve_boundary`, once a real agent id
            // exists — see `resolve_authority`'s doc comment for why this
            // function (called before that id is final under `Preview`'s
            // minted identity, and before registration under `Launch`)
            // cannot do it itself. Nothing is attached here.
            // AAASM-6165: CLI-provenance `Resource` ceiling requirements,
            // attached here rather than threaded through `lowering` — see
            // `IsolationPlan::resource_requirements`'s own documentation for
            // why the operator's `--max-*` flags are not policy-derived.
            for requirement in resource_requirements {
                spec = spec.with_requirement(requirement);
            }
            Some(spec)
        }

        /// The refusal, if any, that a `credentials: broker_required` policy
        /// raises for a launch that selects no backend (AAASM-6348).
        ///
        /// Runs `authority_gate` and then `credential_gate` over `spec`, the
        /// same two gates `resolve_boundary`'s backend arm runs before it
        /// consults a backend. `spec` carries the launch's issued leases, so
        /// the credential state is `Leased` only for an authored
        /// `credential`/`whole` lease; nothing else — including an egress
        /// posture — can supply one.
        ///
        /// Invariant this relies on: `spec` carries no `Credential`
        /// requirement (lowering marks the domain unrepresentable, and this
        /// path never applies the lowering). A spec that carried one, with no
        /// lease, would read `CompatibilityResidual` and `check_credential_grant`
        /// would admit it; the no-lease refusal is `Denied`, which holds only
        /// because that requirement is absent.
        fn unconfined_credential_refusal(
            &self,
            spec: &ExecutionSpec,
            now: std::time::SystemTime,
            broker: &aa_isolation::CredentialBrokerReport,
            credentials: &CredentialPosture,
        ) -> Option<String> {
            let witness = match gate_locally(&self.authority, spec, now) {
                Ok(witness) => witness,
                Err(refusal) => return Some(refusal.to_string()),
            };
            let authority = CredentialAuthority::from_gated_spec(spec, &witness);
            // `authority_gate` validates a lease only for a domain the spec
            // requires, and this spec requires no `Credential` (see the
            // invariant above), so the credential lease's validity and
            // subject are checked here, as the gate would for a requirement.
            if let Some(lease) = authority.credential_lease() {
                if let Err(reason) = lease.validate_at(now) {
                    return Some(format!("the credential lease is not valid for this launch: {reason:?}"));
                }
                if lease.subject().agent_id != spec.identity().agent_id {
                    return Some(format!(
                        "the credential lease was issued to `{}`, not to this launch",
                        lease.subject().agent_id
                    ));
                }
            }
            let scope = spec
                .requirements()
                .iter()
                .find(|r| r.domain() == CapabilityDomain::Credential)
                .map(|r| r.scope().clone())
                .unwrap_or(RequirementScope::Whole);
            credential_gate(
                &self.authority.credential_contract,
                broker,
                &authority,
                credentials,
                &scope,
            )
            .err()
            .map(|refusal| refusal.to_string())
        }

        /// Resolve this launch's execution boundary: the spec, the canonical
        /// projection of what was asked and achieved, and what execution must do
        /// about it.
        ///
        /// Called from [`ResolvedRunPlan::bind`] and therefore by `--dry-run` and
        /// the live launch alike, which is what makes AC 10 hold: nothing here
        /// prepares, starts or writes anything, so a preview negotiates the same
        /// plan against the same backend and prints it.
        ///
        /// `child_env` is handed to the backend rather than left to be
        /// inherited. The confined program is a different process from this one,
        /// and the governance identity, the proxy address and the adapter's CA
        /// path all live in a map this process holds rather than in its own
        /// environment — see `SandlockBackend::set_child_environment`.
        fn resolve_boundary(
            &mut self,
            identity: &IdentityPlan,
            handle: &RegistrationHandle,
            command: &std::process::Command,
            child_env: &std::collections::BTreeMap<String, String>,
            credentials: CredentialPosture,
            network: &NetworkPlan,
        ) -> (Option<ExecutionSpec>, IsolationReport, Boundary) {
            let session = SessionRef::new(&handle.session_id, &handle.trace_id);
            let identity_ref = identity.identity_ref(&handle.agent_id);
            // AAASM-6277: read once, here — before `base_spec` so lease
            // issuance and `authority_gate`'s own validation below share one
            // instant, never two clock reads that could straddle a boundary
            // (an `issued_at` a hair after the gate's `now` would read as
            // not-yet-valid).
            let now = std::time::SystemTime::now();

            // AAASM-6484: a governed hop that cannot export its marker does not start. Refused here,
            // with no backend consulted, rather than launched with the tripwire silently absent.
            #[cfg(test)]
            let procs: &dyn run_supervisor::Procs = self
                .hop_procs
                .as_deref()
                .unwrap_or(&run_supervisor::Kernel as &dyn run_supervisor::Procs);
            #[cfg(not(test))]
            let procs: &dyn run_supervisor::Procs = &run_supervisor::Kernel;
            if let Some(reason) = self.hop_marker_refusal(procs) {
                let target = TargetRef::new(
                    command.get_program().to_string_lossy().into_owned(),
                    command.get_args().len(),
                );
                let report = self.with_selection(IsolationReport::no_boundary(
                    session,
                    identity_ref,
                    target,
                    credentials,
                    reason.clone(),
                ));
                return (None, report, Boundary::Refused(reason));
            }

            let Some(base) = self.base_spec(identity, handle, command, credentials.clone()) else {
                // The lossy rendering is a label for humans, which is all
                // `TargetRef` is — it deliberately carries no argv.
                let target = TargetRef::new(
                    command.get_program().to_string_lossy().into_owned(),
                    command.get_args().len(),
                );
                let report = self.with_selection(IsolationReport::no_boundary(
                    session,
                    identity_ref,
                    target,
                    credentials,
                    "this launch cannot be described faithfully — its program or an argument is not valid \
                     UTF-8 — so no execution specification exists, no backend was consulted, and nothing \
                     about its isolation is known",
                ));
                // A launch that asked for a boundary cannot get one without a
                // spec, and running it anyway would be an unconfined launch of
                // an untrusted program — the fallback this whole mode exists to
                // rule out. A launch that asked for none is unaffected, which is
                // why the two are not the same answer.
                let boundary = match self.backend {
                    Some(_) => Boundary::Refused(
                        "an execution-isolation boundary was requested and this launch cannot be described \
                         faithfully — its program or an argument is not valid UTF-8 — so no specification \
                         exists to negotiate one against"
                            .to_string(),
                    ),
                    // AAASM-6348: under `credentials: broker_required` the gates
                    // below cannot run without a spec, and launching anyway would
                    // drop the stated requirement silently.
                    None if self.authority.credential_contract.posture() == BrokeragePosture::BrokerRequired => {
                        Boundary::Refused(
                            "the effective policy requires brokered credentials (`credentials: posture: \
                             broker_required`) and this launch cannot be described faithfully — its program \
                             or an argument is not valid UTF-8 — so the credential gate has no specification \
                             to check"
                                .to_string(),
                        )
                    }
                    None => Boundary::Absent,
                };
                return (None, report, boundary);
            };

            // AAASM-6277: lower this launch's authored lease grants into
            // real, subject-bound `CapabilityLease`s now that a real agent
            // id exists (`identity_ref`, above) — see `resolve_authority`'s
            // doc comment for why planning time could not do this.
            // `resolve_authority`'s own throwaway pass already caught every
            // structural authoring error before registration, so this
            // should never fail in practice; the error path is handled
            // rather than `.expect()`-ed regardless.
            let base = match lower_leases(
                &self.authority.lease_grants,
                &LeaseIssuance {
                    subject: identity_ref.clone(),
                    default_issuer: IdentityRef::root(DEFAULT_LEASE_ISSUER),
                    issued_at: now,
                    default_ttl_seconds: DEFAULT_LEASE_TTL_SECONDS,
                    id_prefix: format!("{}-leases", handle.agent_id),
                },
            ) {
                Ok(leases) => leases.into_iter().fold(base, ExecutionSpec::with_lease),
                Err(error) => {
                    let detail = format!("this launch's authored capability leases could not be issued: {error}");
                    let report = self.with_selection(IsolationReport::no_boundary(
                        session,
                        identity_ref,
                        TargetRef::of(&base),
                        credentials,
                        detail.clone(),
                    ));
                    return (Some(base), report, Boundary::Refused(detail));
                }
            };

            // No backend: either nobody asked for one, or a preview met a
            // refusal a live launch would have raised. Either way the boundary
            // is absent, and the report says which — with the policy lowering
            // attached, so every domain states whether the operator left a node
            // unset or whether the schema has no node to set. Without that, all
            // nine read `not_derived`, which is what they read before this
            // ticket and is far more benign than the truth.
            let Some(backend) = self.backend.as_mut() else {
                // AAASM-6273: a descendant is admitted by its governed ancestor
                // on EVERY arm, this one included — `--isolation none` establishes
                // no boundary, but the parent's lease ceiling is a statement about
                // authority, not about confinement. The request is lowered the
                // way the backend arm lowers it, so a domain the policy requires
                // is checked even though nothing here will enforce it.
                let request = self
                    .lowering
                    .as_ref()
                    .and_then(|lowering| lowering.apply_to(base.clone()).ok())
                    .unwrap_or_else(|| base.clone());
                let base = match admit_handoff(
                    &self.authority,
                    identity.root_agent(),
                    &handle.registration_did,
                    &request,
                    base.clone(),
                ) {
                    Ok((admitted, channel)) => {
                        self.child_channel = channel;
                        admitted
                    }
                    Err(why) => {
                        let detail = format!("the launch is refused by its governed ancestor's supervisor: {why}");
                        let report = self.with_selection(IsolationReport::no_boundary(
                            session,
                            identity_ref,
                            TargetRef::of(&base),
                            credentials,
                            detail.clone(),
                        ));
                        return (Some(base), report, Boundary::Refused(detail));
                    }
                };
                let identity_ref = base.identity().clone();
                // AAASM-6273: a launch with leases and no governed ancestor is the
                // root of a delegation tree. Its descendants are gated against a
                // `ParentAuthority` only `authority_gate` can mint, so its leases
                // are gated here even though this arm otherwise runs no gate. The
                // view carries the leases and nothing else: this arm never
                // enforced the launch's requirements and must not start refusing
                // them now.
                if self.authority.handoff.is_none() && !base.leases().is_empty() {
                    let view =
                        ExecutionSpec::new(base.program(), base.identity().clone()).with_leases(base.leases().to_vec());
                    match authority_gate(&view, &Ancestry::Root, now) {
                        Ok(witness) => {
                            self.tree_root = Some(run_supervisor::TreeRoot::seed(
                                &view,
                                &witness,
                                DEFAULT_LEASE_ISSUER,
                                &handle.registration_did,
                            ));
                        }
                        Err(refusal) => {
                            let detail = format!(
                                "the launch is refused: its own capability leases do not pass the authority gate, \
                                 so no descendant could be gated against them: {refusal}"
                            );
                            let report = self.with_selection(IsolationReport::no_boundary(
                                session,
                                identity_ref,
                                TargetRef::of(&base),
                                credentials,
                                detail.clone(),
                            ));
                            return (Some(base), report, Boundary::Refused(detail));
                        }
                    }
                }
                // AAASM-6262: `credential_brokerage` must be attached on this
                // arm too, or `withheld_from_isolation_report` (what the
                // unconfined spawn path reads to decide which ambient names
                // to `env_remove` from the real child) reads this report's
                // default empty list and never strips a withheld provider
                // key from the one launch shape every default `aasm run`
                // actually takes -- `bind`'s `credentials` posture already
                // says the name was removed, but nothing downstream actually
                // removed it from the real child's environment. See
                // `report_for_launch`'s other call sites below in this same
                // function for the identical construction.
                let credential_broker = crate::commands::run_credential_broker::report_for_launch(
                    network.endpoint(),
                    network.no_proxy(),
                    parse_llm_only_env(),
                    &mitm_hosts_env(),
                    &crate::commands::run_credential_broker::provider_key_hosts_env(),
                    network_fail_open_env(),
                );
                // AAASM-6348: a policy that states `credentials: posture:
                // broker_required` is a statement about brokered credentials,
                // not about confinement, so `--isolation none` must not drop
                // it the way it drops every other backend-dependent
                // requirement. Run the same authority and credential gates the
                // backend arm below runs, and refuse rather than launch when
                // they fail. No boundary exists on this path and none is
                // claimed: this admits or refuses a launch on the four facts
                // `credential_gate` checks (a fail-closed broker, a brokered
                // service, an explicit credential lease, brokered env names
                // withheld), and nothing here confines the child or removes
                // an ambient credential the broker does not cover.
                //
                // Timing: this runs at bind time, after registration, the
                // proxy guard and the launch audit record. A refused run
                // therefore still leaves a registered identity and a launch
                // record behind; only the child process is never started.
                if self.authority.credential_contract.posture() == BrokeragePosture::BrokerRequired {
                    if let Some(refusal) =
                        self.unconfined_credential_refusal(&base, now, &credential_broker, &credentials)
                    {
                        let detail = format!(
                            "the launch is refused: the effective policy requires brokered credentials \
                             (`credentials: posture: broker_required`): {refusal}"
                        );
                        let mut report = IsolationReport::no_boundary(
                            session,
                            identity_ref,
                            TargetRef::of(&base),
                            credentials,
                            detail.clone(),
                        );
                        if let Some(lowering) = &self.lowering {
                            report = report.with_policy(lowering);
                        }
                        report = report.with_credential_brokerage(credential_broker.services().to_vec());
                        report = self.with_selection(report);
                        return (Some(base), report, Boundary::Refused(detail));
                    }
                }
                let mut report = IsolationReport::no_boundary(
                    session,
                    identity_ref,
                    TargetRef::of(&base),
                    credentials,
                    self.absent_reason(),
                );
                if let Some(lowering) = &self.lowering {
                    report = report.with_policy(lowering);
                }
                report = report.with_credential_brokerage(credential_broker.services().to_vec());
                report = self.with_selection(report);
                return (Some(base), report, Boundary::Absent);
            };

            // A boundary was asked for, so a policy has to have lowered to
            // something for it to enforce. `apply_to` is fallible on purpose:
            // `negotiate` resolves an empty requirement set to `Ready` against
            // any backend at all, including one that enforces nothing, and
            // "we asked for nothing and got it" must not reach a reader as
            // readiness.
            let Some(lowering) = self.lowering.as_ref() else {
                let report = self.with_selection(IsolationReport::no_boundary(
                    session,
                    identity_ref,
                    TargetRef::of(&base),
                    credentials,
                    "an execution-isolation boundary was requested but no effective policy resolved, so \
                     there is nothing to lower into requirements for it to enforce",
                ));
                return (
                    Some(base),
                    report,
                    Boundary::Refused(
                        "an execution-isolation boundary was requested and no effective policy resolved to \
                         lower into it"
                            .to_string(),
                    ),
                );
            };

            let spec = match lowering.apply_to(base.clone()) {
                Ok(spec) => spec,
                // `apply_to` refuses only when the POLICY document lowered to
                // nothing — it never inspects `base`'s own pre-existing
                // requirements. AAASM-6165's resource-ceiling flags attach
                // their `ControlRequirement`s to `base` directly (CLI
                // provenance, not policy — see the ADR's provenance
                // decision), so a launch that asked for a ceiling and
                // nothing else must not read as "nothing to enforce" just
                // because the policy document itself was silent.
                Err(_nothing) if !base.requirements().is_empty() => base.clone(),
                Err(nothing) => {
                    let detail = nothing.to_string();
                    let mut report = IsolationReport::no_boundary(
                        session,
                        identity_ref,
                        TargetRef::of(&base),
                        credentials,
                        format!("the launch is refused: {detail}"),
                    );
                    report = report.with_policy(lowering);
                    report = self.with_selection(report);
                    return (Some(base), report, Boundary::Refused(detail));
                }
            };

            // AAASM-6160/ADR 0038: `authority_gate` asks a question `negotiate`
            // never asks — was this run explicitly authorized to touch a
            // domain at all — and it must run *before* any backend is
            // consulted, so a domain with no covering grant is refused before
            // backend capability (possession) is ever in the picture. `now`
            // is the same instant lease issuance above used, read once at
            // the top of this function — this is the one live call site, as
            // opposed to this crate's own tests, which inject a fixed
            // instant to keep expiry/not-yet-valid decisions deterministic.
            // AAASM-6273: a descendant is admitted by its governed ancestor before
            // this launch's own gate runs; what the gate then checks is the leases
            // the ancestor issued, never the ones this launch asked for.
            let spec = match admit_handoff(
                &self.authority,
                identity.root_agent(),
                &handle.registration_did,
                &spec,
                spec.clone(),
            ) {
                Ok((admitted, channel)) => {
                    self.child_channel = channel;
                    admitted
                }
                Err(why) => {
                    let detail = format!("the launch is refused by its governed ancestor's supervisor: {why}");
                    let report = self.with_selection(
                        IsolationReport::no_boundary(
                            session,
                            identity_ref,
                            TargetRef::of(&spec),
                            credentials,
                            detail.clone(),
                        )
                        .with_policy(lowering),
                    );
                    return (Some(spec), report, Boundary::Refused(detail));
                }
            };
            let identity_ref = spec.identity().clone();

            let witness = match gate_locally(&self.authority, &spec, now) {
                Ok(witness) => witness,
                Err(refusal) => {
                    let authority = effective_authority_for_report(&spec);
                    let report = self.with_selection(
                        IsolationReport::authority_refused(session, &spec, &refusal)
                            .with_policy(lowering)
                            .with_lease_authority(DomainAuthoritySummary::for_requirements(&spec, &authority)),
                    );
                    return (Some(spec), report, Boundary::Refused(refusal.to_string()));
                }
            };

            // AAASM-6273: a launch with leases and no governed ancestor is the root of
            // a delegation tree; the witness it just earned is what lets its
            // supervisor hold a `ParentAuthority` for it. The supervisor itself is
            // started by `execute`, after the whole boundary is known to launch.
            if self.authority.handoff.is_none() && !spec.leases().is_empty() {
                self.tree_root = Some(run_supervisor::TreeRoot::seed(
                    &spec,
                    &witness,
                    DEFAULT_LEASE_ISSUER,
                    &handle.registration_did,
                ));
            }

            // AAASM-6163/ADR 0038 amendment: the egress contract's gate runs
            // immediately after `authority_gate` — it needs the witness — and
            // before any backend is consulted, so a launch requiring brokered
            // egress this run's mediating component (or explicit authority)
            // cannot actually provide is refused before backend capability is
            // in the picture, exactly as `authority_gate` itself is. `self.authority.egress`
            // is lowered from the effective policy's `egress:` node (AAASM-6278)
            // — `EgressContract::broker_required()` when the policy states
            // `posture: broker_required`, `not_required()` otherwise — so a
            // policy that requires brokered egress now actually reaches this
            // gate. **Caveat**: this whole function returns before this point
            // for `--isolation none` (the `self.backend.as_mut()` `else` branch
            // above) — `egress_gate` itself is simply never reached on that
            // path, for any contract. That is not a silent fail-open, though:
            // `resolve_isolation`'s own `IsolationIntent::None` arm refuses the
            // launch outright (under `PlanPosture::Launch`) when the policy's
            // contract is `broker_required`, specifically because no backend
            // — and so no path to this gate — would otherwise exist to
            // enforce it. Every other way `self.backend` ends up `None` under
            // `Launch` (an unknown or unavailable backend, `auto` finding no
            // eligible candidate) already refuses for its own reason before
            // `resolve_boundary` is ever called, so `--isolation none` is the
            // only backend-absent path this gate's absence could silently
            // widen, and it is the one `resolve_isolation` closes explicitly.
            let egress_authority = EgressAuthority::from_gated_spec(&spec, &witness);
            let egress_scope = spec
                .requirements()
                .iter()
                .find(|r| r.domain() == CapabilityDomain::NetworkEgress)
                .map(|r| r.scope().clone())
                .unwrap_or(RequirementScope::Whole);
            let broker = crate::commands::run_egress_broker::report_for_launch(
                network.endpoint(),
                network.no_proxy(),
                parse_llm_only_env(),
                &mitm_hosts_env(),
                network_fail_open_env(),
                gateway_configured_env(),
            );
            if let Err(refusal) = egress_gate(&self.authority.egress, &broker, &egress_authority, &egress_scope) {
                let authority = effective_authority_for_report(&spec);
                let detail = format!("the launch is refused: {refusal}");
                let mut report = IsolationReport::no_boundary(
                    session,
                    identity_ref,
                    TargetRef::of(&spec),
                    credentials,
                    detail.clone(),
                );
                report = report.with_policy(lowering);
                report = report.with_lease_authority(DomainAuthoritySummary::for_requirements(&spec, &authority));
                report = self.with_selection(report);
                return (Some(spec), report, Boundary::Refused(detail));
            }

            // AAASM-6164/ADR 0038 amendment: the credential-brokerage contract's
            // gate runs immediately after `egress_gate`, before any backend is
            // consulted — a launch requiring brokered credentials this run's
            // mediating component (or explicit authority) cannot actually
            // provide, or whose posture shows a "secretless" name still
            // reaching the child, is refused before backend capability is in
            // the picture. `self.authority.credential_contract` is lowered
            // from the policy's `credentials:` node (AAASM-6348), so this is
            // inert for a policy that does not state `broker_required`.
            let credential_authority = CredentialAuthority::from_gated_spec(&spec, &witness);
            let credential_scope = spec
                .requirements()
                .iter()
                .find(|r| r.domain() == CapabilityDomain::Credential)
                .map(|r| r.scope().clone())
                .unwrap_or(RequirementScope::Whole);
            let credential_broker = crate::commands::run_credential_broker::report_for_launch(
                network.endpoint(),
                network.no_proxy(),
                parse_llm_only_env(),
                &mitm_hosts_env(),
                &crate::commands::run_credential_broker::provider_key_hosts_env(),
                network_fail_open_env(),
            );
            if let Err(refusal) = credential_gate(
                &self.authority.credential_contract,
                &credential_broker,
                &credential_authority,
                &credentials,
                &credential_scope,
            ) {
                let authority = effective_authority_for_report(&spec);
                let detail = format!("the launch is refused: {refusal}");
                let mut report = IsolationReport::no_boundary(
                    session,
                    identity_ref,
                    TargetRef::of(&spec),
                    credentials,
                    detail.clone(),
                );
                report = report.with_policy(lowering);
                report = report.with_lease_authority(DomainAuthoritySummary::for_requirements(&spec, &authority));
                report = report.with_credential_brokerage(credential_broker.services().to_vec());
                report = self.with_selection(report);
                return (Some(spec), report, Boundary::Refused(detail));
            }

            // AAASM-6171/ADR 0038 amendment: the host-capability broker's gate
            // runs immediately after `credential_gate`, before any backend is
            // consulted. `self.authority.host_capability_contract` is
            // `HostCapabilityContract::not_required()` for every launch
            // today — `aasm run` never requests a specific `HostOperation` of
            // its own — so this is inert until a policy source issues a
            // stronger contract. Because `host_capability_gate`'s own first
            // line returns immediately under `NotRequired` without consulting
            // `broker` at all, the (real, subprocess-spawning) toolchain
            // measurement in `crate::commands::run_host_capability::report_for_launch`
            // is skipped here; a placeholder `unavailable` report is passed
            // instead, since it is never read on this path.
            let host_capability_authority = HostCapabilityAuthority::from_gated_spec(&spec, &witness);
            let host_capability_broker = aa_isolation::host_capability::HostCapabilityBrokerReport::unavailable(
                "not measured for this launch: no host-capability contract requires it",
            );
            let host_capability_op = HostOperation::XcodeList(XcodeListRequest::new(std::path::PathBuf::new()));
            if let Err(refusal) = host_capability_gate(
                &self.authority.host_capability_contract,
                &host_capability_broker,
                &host_capability_authority,
                &host_capability_op,
                &[],
                &[],
                &RequirementScope::Whole,
                &[],
                &[],
                std::time::SystemTime::now(),
            ) {
                let authority = effective_authority_for_report(&spec);
                let detail = format!("the launch is refused: {refusal}");
                let mut report = IsolationReport::no_boundary(
                    session,
                    identity_ref,
                    TargetRef::of(&spec),
                    credentials,
                    detail.clone(),
                );
                report = report.with_policy(lowering);
                report = report.with_lease_authority(DomainAuthoritySummary::for_requirements(&spec, &authority));
                report = report.with_credential_brokerage(credential_broker.services().to_vec());
                report = report.with_host_capability(vec![HostCapabilityBinding {
                    kind: host_capability_op.kind(),
                    achieved: false,
                    exit_code: None,
                    refusal_kind: Some(format!("{refusal:?}")),
                }]);
                report = self.with_selection(report);
                return (Some(spec), report, Boundary::Refused(detail));
            }

            backend.set_child_environment(child_env.clone());
            match backend.plan(&spec) {
                Ok(plan) => {
                    let authority = effective_authority_for_report(&spec);
                    let report = self.with_selection(
                        IsolationReport::from_plan(session, &plan)
                            .with_policy(lowering)
                            .with_lease_authority(DomainAuthoritySummary::for_requirements(&spec, &authority))
                            .with_credential_brokerage(credential_broker.services().to_vec()),
                    );
                    (Some(spec), report, Boundary::Negotiated(Box::new(plan)))
                }
                Err(refusal) => {
                    let detail = super::describe_refusal(&refusal);
                    let report = self
                        .with_selection(IsolationReport::from_refusal(session, &spec, &refusal).with_policy(lowering));
                    (Some(spec), report, Boundary::Refused(detail))
                }
            }
        }
    }

    /// How this launch treats the authority the child would otherwise inherit.
    ///
    /// Three fields, three separate factual claims. ADR 0035 §9 requires the
    /// distinction because "the child has this credential because we handed it
    /// one" and "the child has this credential because we could not take it
    /// away" are different security postures with the same observable outcome.
    ///
    /// * `removed` — names the adapter asked to have unset. A fact: the spawn
    ///   path calls `env_remove` for exactly these, and `--dry-run` prints them
    ///   as removals.
    /// * `delegated` — **empty, and that is correct rather than unfinished**.
    ///   `aasm run` deliberately hands the launched tool no credential of its
    ///   own: the gateway's token authenticates *as the registered agent*, and
    ///   the launched tool is the software registration exists to govern (see
    ///   [`RegistrationHandle`]).
    /// * `ambient_unremoved` — inherited names that look like they carry
    ///   credential material and reach the child anyway. `build_child_env` seeds
    ///   the child from the operator's whole environment, so on a real host this
    ///   is normally non-empty — and it must be. An empty list would make
    ///   [`CredentialPosture::has_unremoved_ambient_authority`] answer `false`,
    ///   which reads as a least-authority run, which this is not.
    ///
    /// That last list is a name-shaped **lower bound** — see
    /// [`super::looks_like_credential_name`]. Its emptiness is never evidence
    /// that no ambient authority reached the child.
    fn credential_posture(
        effective: &std::collections::BTreeMap<String, String>,
        removed: &[String],
    ) -> CredentialPosture {
        let ambient_unremoved: Vec<String> = std::env::vars()
            .map(|(name, _)| name)
            .filter(|name| super::looks_like_credential_name(name))
            // Still present after the adapter's own removals were applied.
            .filter(|name| effective.contains_key(name))
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();

        CredentialPosture {
            removed: removed.to_vec(),
            delegated: Vec::new(),
            ambient_unremoved,
        }
    }

    /// The exact command and environment a child will receive under one identity.
    ///
    /// Produced only by [`ResolvedRunPlan::bind`], so there is no way to obtain
    /// one without having gone through the plan.
    pub(super) struct BoundLaunch {
        command: std::process::Command,
        child_env: HashMap<String, String>,
        fidelity: super::PreviewFidelity,
        adapter_error: Option<String>,
        spec: Option<ExecutionSpec>,
        isolation: IsolationReport,
        boundary: Boundary,
    }

    impl BoundLaunch {
        /// The command as the adapter built it, environment included.
        pub(super) fn command(&self) -> &std::process::Command {
            &self.command
        }

        /// This session's governance identity and proxy variables, before the
        /// adapter's own environment is merged over the top of it.
        pub(super) fn child_env(&self) -> &HashMap<String, String> {
            &self.child_env
        }

        /// How faithfully this reflects the launch it describes.
        pub(super) fn fidelity(&self) -> &super::PreviewFidelity {
            &self.fidelity
        }

        /// The adapter's own error, when it could not build a launch command.
        ///
        /// Carried rather than raised so each caller keeps its own disposition: a
        /// preview degrades visibly and still prints, a live launch fails.
        pub(super) fn adapter_error(&self) -> Option<&str> {
            self.adapter_error.as_deref()
        }

        /// The backend-neutral [`ExecutionSpec`] this launch corresponds to,
        /// requirements included.
        #[allow(dead_code)]
        pub(super) fn spec(&self) -> Option<&ExecutionSpec> {
            self.spec.as_ref()
        }

        /// What execution must do about this launch's boundary.
        pub(super) fn boundary(&self) -> &Boundary {
            &self.boundary
        }

        /// What this launch's execution boundary was asked for, and what it got.
        ///
        /// The one projection both `--dry-run` and the live launch render, so
        /// neither can describe a boundary the other would not have (AAASM-5710).
        pub(super) fn isolation(&self) -> &IsolationReport {
            &self.isolation
        }

        /// Consume this into the values execution needs.
        ///
        /// The command and environment travel even for a confined launch: the
        /// unconfined path consumes them directly, and the confined one has
        /// already handed the environment to the backend, so returning them
        /// together keeps one exit from this type rather than two that could
        /// disagree about what was bound.
        pub(super) fn into_execution_parts(
            self,
        ) -> (
            std::process::Command,
            HashMap<String, String>,
            Boundary,
            IsolationReport,
        ) {
            (self.command, self.child_env, self.boundary, self.isolation)
        }
    }

    /// The values a live launch is entitled to assume resolved.
    ///
    /// Exists so `execute_with_adapters` does not have to re-check preconditions
    /// [`PlanPosture::Launch`] already refused without. Absent for a preview,
    /// which by design carries unmet preconditions rather than refusing on them.
    pub(super) struct Launchable<'a> {
        /// The detected tool this launch registers as, or `None` for a generic
        /// command — which has no adapter, so there is nothing to detect and no
        /// managed settings to generate.
        pub(super) info: Option<&'a DevToolInfo>,
        /// The policy document managed settings are generated from.
        pub(super) policy: &'a aa_core::PolicyDocument,
    }

    /// Everything one `aasm run` invocation resolved to, before any child exists.
    pub(super) struct ResolvedRunPlan<'a> {
        args: &'a RunArgs,
        posture: PlanPosture,
        target: RunTarget,
        identity: IdentityPlan,
        /// `None` for a generic command, which by construction has no adapter.
        integration: Option<IntegrationPlan<'a>>,
        network: NetworkPlan,
        policy: PolicyPlan,
        isolation: IsolationPlan,
        enforcement_mode: aa_core::EnforcementMode,
        /// This launch's `--workspace-tx` configuration, when the flag was
        /// passed and every precondition passed. Set once, at `resolve`
        /// time; `workspace_staged` below is the runtime value derived from
        /// it once a transaction has actually been opened.
        pub(super) workspace_tx: Option<crate::commands::run_workspace_tx::WorkspaceTxPlan>,
        /// The staged directory a transaction opened for this launch, set by
        /// [`Self::set_workspace_staged_dir`]. `None` until that call.
        workspace_staged: Option<std::path::PathBuf>,
    }

    impl<'a> ResolvedRunPlan<'a> {
        /// Who the launch is attributed to.
        pub(super) fn identity(&self) -> &IdentityPlan {
            &self.identity
        }

        /// What this launch is pointed at.
        pub(super) fn target(&self) -> &RunTarget {
            &self.target
        }

        /// Where this launch's traffic goes.
        pub(super) fn network(&self) -> &NetworkPlan {
            &self.network
        }

        /// Record this live launch's dedicated proxy address — see
        /// [`NetworkPlan::set_endpoint`]. Must be called, if at all, before
        /// [`Self::bind`]: `bind` is what reads `network.endpoint()` into the
        /// child's `HTTP_PROXY`/`HTTPS_PROXY` and the adapter's launch command.
        pub(super) fn set_endpoint(&mut self, endpoint: String) {
            self.network.set_endpoint(endpoint);
        }

        /// Record this live launch's staged transaction directory — same
        /// contract as [`Self::set_endpoint`]: must be called, if at all,
        /// before [`Self::bind`], because `bind` is what reads it into the
        /// child's working directory (and, through `spec` reading cwd back
        /// off the command, into the `ExecutionSpec`/report/receipt too).
        pub(super) fn set_workspace_staged_dir(&mut self, dir: std::path::PathBuf) {
            self.workspace_staged = Some(dir);
        }

        /// The effective policy.
        pub(super) fn policy(&self) -> &PolicyPlan {
            &self.policy
        }

        /// The exact command and environment a child will receive under
        /// `handle`.
        ///
        /// This is the convergence AAASM-5705 exists for: the **only** place
        /// protection-critical launch state is constructed. `--dry-run` binds a
        /// synthesized identity and renders the result; a live launch binds the
        /// registered one and spawns it. Neither builds a command or an
        /// environment of its own, so the two cannot drift — which they did
        /// twice before, AAASM-5327 dropping the adapter's environment from the
        /// live launch and AAASM-5329 dropping the adapter entirely from the
        /// preview. Each time one side reported a protection the other did not
        /// have.
        ///
        /// Identity is a parameter rather than a field because it is the one
        /// thing the plan legitimately cannot know: a live launch obtains it by
        /// registering, which must happen *after* every refusal here has passed.
        ///
        /// The environment layers lowest to highest — inherited environment,
        /// governance identity, proxy variables, `AA_ENFORCEMENT_MODE`, policy
        /// annotations — and the adapter's own environment is applied last, at
        /// spawn time, so it wins on a collision. It is the layer that knows what
        /// the launched tool actually needs.
        pub(super) fn bind(&mut self, handle: &RegistrationHandle) -> BoundLaunch {
            let mut child_env = super::build_child_env(
                handle,
                self.network.endpoint(),
                self.network.no_proxy(),
                self.enforcement_mode,
            );
            self.isolation.tag_governed_hop(&mut child_env);
            self.policy.resolution.annotate_env(&mut child_env);

            let (mut command, fidelity, adapter_error) = self.launch_command(handle);

            // Applied after the command is built, so an explicit `--workdir` wins
            // over any directory the adapter chose — and applied *here*, in the
            // one place both postures bind through, so the directory the preview
            // prints is the directory the live launch starts in. It also reaches
            // the `ExecutionSpec` below, because `spec` reads it back off the
            // command rather than being told separately.
            if let Some(dir) = &self.args.workdir {
                command.current_dir(dir);
            }

            // AAASM-6162: a transaction's staged directory wins over
            // everything above, including an explicit `--workdir` — the
            // whole point of `--workspace-tx` is that the child never sees
            // the base directory at all. Applied here, in the same place
            // `--workdir` is, for the same reason `--workdir`'s own comment
            // gives: `spec` below reads cwd back off `command` rather than
            // being told separately, so the staged directory has to reach
            // the command before that read happens.
            if let Some(dir) = &self.workspace_staged {
                command.current_dir(dir);
            }

            // Derived through the same merge `spawn_and_wait` applies, so the
            // spec describes the environment the child actually receives —
            // including the names the adapter removes, which a naive union of the
            // two sources would still show as present. `no_proxy` is threaded
            // through so the isolation-boundary path (which never touches
            // `spawn_and_wait`) gets the same D6 sanitization (AAASM-5923/F1).
            // AAASM-6164: withhold a brokered provider credential (names
            // only) before `effective`/`removed` are computed, so
            // `credential_posture`'s `ambient_unremoved` filter and
            // `resolve_boundary`'s `credential_gate` see the same, already-
            // withheld environment every other surface reports.
            let credential_broker_report = crate::commands::run_credential_broker::report_for_launch(
                self.network.endpoint(),
                self.network.no_proxy(),
                parse_llm_only_env(),
                &mitm_hosts_env(),
                &crate::commands::run_credential_broker::provider_key_hosts_env(),
                network_fail_open_env(),
            );
            let withheld = crate::commands::run_credential_broker::withheld_names(&credential_broker_report);
            let (effective, removed) =
                super::effective_child_env(&command, &child_env, self.network.no_proxy(), &withheld);
            let credentials = credential_posture(&effective, &removed);

            // The spec, the canonical projection and the execution decision are
            // resolved together, in the one place both postures bind through, so
            // the isolation section a preview prints is the one a live launch
            // would emit and the plan it names is the plan the live launch runs
            // (AAASM-5710 AC 1, AAASM-5711 AC 10).
            //
            // `effective` rather than `child_env`: it is the merge the child
            // actually receives, adapter values on top and the adapter's
            // removals already applied. Handing over the pre-merge map would put
            // a different environment inside the boundary than the one every
            // other surface reports.
            let (spec, isolation, boundary) = self.isolation.resolve_boundary(
                &self.identity,
                handle,
                &command,
                &effective,
                credentials,
                &self.network,
            );

            BoundLaunch {
                command,
                child_env,
                fidelity,
                adapter_error,
                spec,
                isolation,
                boundary,
            }
        }

        /// Whether an isolation backend was selected (and will confine the tool).
        pub(super) fn has_backend(&self) -> bool {
            self.isolation.has_backend()
        }

        /// Take the selected isolation backend, leaving none behind.
        pub(super) fn take_backend(&mut self) -> Option<SelectedBackend> {
            self.isolation.take_backend()
        }

        /// Take the descendant channel a governed ancestor gave this launch.
        pub(super) fn take_child_channel(&mut self) -> Option<std::os::fd::OwnedFd> {
            self.isolation.take_child_channel()
        }

        /// Take the supervisor seed of a launch that roots a delegation tree.
        pub(super) fn take_tree_root(
            &mut self,
        ) -> Option<(crate::commands::run_supervisor::TreeRoot, Vec<aa_isolation::LeaseId>)> {
            self.isolation.take_tree_root()
        }

        /// The command this launch runs, how faithfully it can be described, and
        /// the adapter's own error when it had one.
        ///
        /// The dev-tool arm delegates to the adapter — the single implementation
        /// a preview and a live launch share. The generic arm builds the command
        /// straight from the argv the operator typed: there is no adapter to ask,
        /// nothing is derived and nothing is reinterpreted, so the result is
        /// verbatim rather than "from the adapter" and there is no error a live
        /// launch could fail on.
        fn launch_command(
            &self,
            handle: &RegistrationHandle,
        ) -> (std::process::Command, super::PreviewFidelity, Option<String>) {
            match (&self.target, &self.integration) {
                (RunTarget::Command { program, args }, _) => {
                    let mut command = std::process::Command::new(program);
                    command.args(args);
                    (command, super::PreviewFidelity::Verbatim, None)
                }
                (target, Some(integration)) => {
                    integration.launch_command(self.args, &target.label(), handle, self.network.endpoint())
                }
                // A dev-tool target is only ever constructed alongside its
                // adapter, so nothing in this binary reaches here. It degrades
                // visibly rather than panicking: a launcher that aborts the
                // process tells the operator less than one that names what it
                // could not derive.
                (target, None) => {
                    let mut command = std::process::Command::new(&*target.label());
                    command.args(&self.args.tool_args);
                    (
                        command,
                        super::PreviewFidelity::Degraded(format!(
                            "no adapter was resolved for {}, so the command and environment below \
                             omit everything one contributes — including NODE_EXTRA_CA_CERTS and \
                             the normalised proxy URL, whose absence is what makes a session \
                             ungoverned.",
                            target.label()
                        )),
                        None,
                    )
                }
            }
        }

        /// The launch-only view of this plan, or `None` for a preview.
        pub(super) fn launchable(&self) -> Option<Launchable<'_>> {
            match self.posture {
                PlanPosture::Preview => None,
                PlanPosture::Launch => Some(Launchable {
                    info: self.integration.as_ref().map(|integration| {
                        integration
                            .detected
                            .as_ref()
                            .expect("a Launch-posture plan refuses when the tool is not installed")
                    }),
                    policy: self
                        .policy
                        .document
                        .as_ref()
                        .expect("a Launch-posture plan refuses when no policy is enforceable"),
                }),
            }
        }
    }

    /// Resolves one `aasm run` invocation into a [`ResolvedRunPlan`].
    pub(super) struct RunPlanner<'a> {
        args: &'a RunArgs,
        target: RunTarget,
        /// `None` for a generic command. Not an unfinished case: a program the
        /// operator owns has no dev-tool adapter, and supplying an inert one would
        /// make "this launch has no managed integration" indistinguishable from
        /// "this launch has one that does nothing".
        adapter: Option<&'a dyn DevToolAdapter>,
    }

    impl<'a> RunPlanner<'a> {
        /// A planner for `args`, launching `target` through `adapter`.
        pub(super) fn new(args: &'a RunArgs, target: RunTarget, adapter: Option<&'a dyn DevToolAdapter>) -> Self {
            Self { args, target, adapter }
        }

        /// Resolve every input this launch depends on, in the order the launch
        /// commits to them.
        ///
        /// The order is load-bearing and unchanged: **detect → proxy →
        /// `--no-proxy` guard → policy**, all of it before the caller registers
        /// anything. A launch that is going to be refused must not first create a
        /// gateway registration it then abandons, and a refusal issued after a
        /// child has started is not a refusal at all.
        ///
        /// Each stage announces itself on stderr where it resolves, so the
        /// operator sees the same trace, in the same order, as before this was
        /// one function. That is also why the planner is not pure: the trace is
        /// interleaved with the refusals, and hoisting it would either reorder
        /// the output or print a `policy=` line for a launch the proxy stage had
        /// already refused.
        ///
        /// Returns `Err` only under [`PlanPosture::Launch`]. A preview resolves
        /// infallibly by construction — every refusal it meets is reported and
        /// recorded rather than raised.
        pub(super) fn resolve(self, posture: PlanPosture) -> anyhow::Result<ResolvedRunPlan<'a>> {
            let enforcement_mode = self.args.resolved_enforcement_mode();

            // 0. Working directory. A pure check of the operator's own argument:
            //    it starts nothing, writes nothing and reaches no network, so it
            //    is free to run before everything else — and running it first is
            //    what keeps a launch that cannot start where it was told to from
            //    creating a gateway registration it then abandons. The relative
            //    order of every stage below is unchanged by it.
            if let Some(dir) = &self.args.workdir {
                if !dir.is_dir() {
                    posture.refuse(anyhow::anyhow!(
                        "--workdir {} is not a directory on this host",
                        dir.display()
                    ))?;
                }
            }

            // 0b. AAASM-6162: `--workspace-tx`'s own preconditions — also a
            //     pure check (no copy, no registration) and also run before
            //     everything below, for the same reason stage 0 is: a launch
            //     that is going to refuse must not create state (a gateway
            //     registration, or here, a materialized staged copy) it then
            //     has to unwind.
            let workspace_tx = match crate::commands::run_workspace_tx::resolve(self.args) {
                None => None,
                Some(Ok(plan)) => Some(plan),
                Some(Err(reason)) => {
                    posture.refuse(anyhow::anyhow!("{reason}"))?;
                    None
                }
            };

            // 1. Integration. A live launch of a tool that is not installed stops
            //    here. A preview does not: previewing a launch from CI, or from a
            //    machine still being set up, is the case `--dry-run` is most
            //    useful for, so it continues and degrades visibly instead
            //    (AAASM-5329 AC 3).
            //
            //    A generic command is not probed at all. `aasm run` has no adapter
            //    for it and no way to detect it, and refusing on a `PATH` lookup
            //    would be a claim about a program it does not manage — the `exec`
            //    itself is the test, and its failure is the operator's own
            //    `No such file or directory`.
            let integration = self.adapter.map(IntegrationPlan::probe);
            if posture == PlanPosture::Launch {
                match &integration {
                    Some(integration) => {
                        let info = integration
                            .detected()
                            .ok_or_else(|| anyhow::anyhow!("{} is not installed", self.target.label()))?;
                        eprintln!(
                            "tool={} version={} path={} governance_level={}",
                            self.target.label(),
                            info.version.as_deref().unwrap_or("unknown"),
                            info.install_path.display(),
                            info.governance_level,
                        );
                    }
                    None => eprintln!("command={}", self.target.label()),
                }
            }

            // 2. Network. Only the `--no-proxy` opt-out is decided here — the
            //    endpoint itself is deliberately left unresolved.
            //
            //    AAASM-5863 (Option 2, AAASM-5857): a governed launch's proxy is
            //    configured with the *registered* agent_id, so it cannot be
            //    started before registration exists — starting one earlier
            //    would mean either configuring it with an unauthenticated
            //    claim, or leaving it unattributed, both of which this
            //    architecture exists to rule out. `execute_with_adapters` fills
            //    `network.endpoint` in once registration has produced a real
            //    identity and the dedicated proxy for this launch is ready, or
            //    refuses the launch before anything is spawned if the proxy
            //    never comes up (see `ProxyGuard::spawn`). Stage 3 below still
            //    needs the `no_proxy` flag itself before registration, so it is
            //    decided here; only the address is deferred.
            if self.args.no_proxy {
                eprintln!(
                    "warning: --no-proxy — launching WITHOUT interception. This session's traffic is \
                     not inspected and no egress policy applies to it."
                );
            } else if super::ambient_proxy_is_set() {
                // AAASM-5892: `build_child_env` always replaces an ambient
                // `HTTPS_PROXY`/`HTTP_PROXY` with the trusted governed endpoint
                // (correctly — an ambient value is not authoritative, see that
                // function's doc comment). That override was previously silent,
                // so an operator whose pre-existing proxy also performed
                // authentication saw only a downstream auth failure with no clue
                // AASM had touched their routing. Name-only: the value itself is
                // never printed.
                eprintln!(
                    "warning: an ambient HTTPS_PROXY/HTTP_PROXY is set and will be replaced by this \
                     launch's governed proxy endpoint. If that proxy also performs authentication for \
                     your environment, this session may fail to authenticate; re-run with --no-proxy \
                     to keep your own proxy instead."
                );
            }

            // 3. AAASM-5350 AC 1: `--no-proxy` is refused where a party other
            //    than the invoking user has already decided this host runs
            //    managed. Checked before the policy resolves and before anything
            //    is registered or started, for the same reason the policy refusal
            //    is: refusing after a launch has begun is not refusing.
            //
            //    Launch-only, and that asymmetry is inherited rather than
            //    introduced here — the preview has never run this guard. It is
            //    now at least visible in one place instead of being an absence,
            //    and extending it to the preview is a behaviour change this
            //    refactor deliberately does not make.
            //
            //    Applied to a generic command too, keyed by the program name as
            //    typed. That catches `aasm run exec --no-proxy -- claude` on a
            //    host where someone else required managed operation of Claude
            //    Code, which is worth catching. It is a **name-shaped lower
            //    bound**, not a barrier: an absolute path, a symlink or a renamed
            //    copy resolves to no dev-tool kind and so meets no refusal here.
            if self.args.no_proxy && posture == PlanPosture::Launch {
                if let Some(refusal) = super::no_proxy_refusal(&self.target.label()) {
                    anyhow::bail!("{refusal}");
                }
            }

            // 4. Policy. A session with no effective policy is refused here,
            //    before any registration exists: a registered session that never
            //    launched is a governed identity with no process behind it, and
            //    an absent policy is not permission (AAASM-5349).
            let resolution = super::resolve_policy(self.args);
            let document = match resolution.clone().into_enforceable() {
                Ok(document) => Some(document),
                Err(e) => {
                    posture.refuse(e)?;
                    None
                }
            };

            // 5. Execution isolation. Last, because it is lowered from the
            //    policy stage 4 resolved and because selecting a backend probes
            //    the host — work a launch already refused should not do. Still
            //    before any registration exists: a boundary that cannot be
            //    provided refuses here, not after a governed identity has been
            //    created for a session that will not run.
            let isolation = Self::resolve_isolation(self.args, posture, &resolution)?;

            Ok(ResolvedRunPlan {
                args: self.args,
                posture,
                target: self.target,
                identity: IdentityPlan::of(self.args),
                integration,
                network: NetworkPlan {
                    endpoint: None,
                    no_proxy: self.args.no_proxy,
                },
                policy: PolicyPlan { resolution, document },
                isolation,
                enforcement_mode,
                workspace_tx,
                workspace_staged: None,
            })
        }

        /// Lower the effective policy onto capability requirements and select a
        /// backend to meet them, or record why there is none.
        ///
        /// The lowering happens for **every** launch, including `--isolation
        /// none`. That is not wasted work: it is what lets the report say, per
        /// domain, whether the operator left a policy node unset or whether the
        /// schema has no node to set. A run with no boundary that also said
        /// nothing about what policy asked for would report all nine domains as
        /// `not_derived`, which reads as "nothing to see" rather than as "no
        /// boundary was established".
        ///
        /// Selection refuses rather than degrading. Every path out of here that
        /// leaves `backend: None` while the operator asked for one has already
        /// gone through [`PlanPosture::refuse`], so under
        /// [`PlanPosture::Launch`] it is unreachable — a preview reports the
        /// refusal and carries on, which is what a preview is for.
        fn resolve_isolation(
            args: &RunArgs,
            posture: PlanPosture,
            resolution: &run_policy::PolicyResolution,
        ) -> anyhow::Result<IsolationPlan> {
            let lowering = resolution
                .canonical()
                .map(|document| aa_isolation::lower_policy(document, &aa_isolation::LoweringOptions::strict()));

            // AAASM-6277: every `IsolationPlan` construction site below once
            // hard-coded five separate authority fields (`leases`,
            // `ancestry`, `egress`, `credential_contract`,
            // `host_capability_contract`) individually. `resolve_authority`
            // resolves all five, once, from the policy resolution and this
            // launch's own `--root-agent`/`--max-*` flags — see its own doc
            // comment.
            let authority = resolve_authority(args, resolution, posture)?;

            if args.isolation == super::IsolationIntent::None {
                // Naming a backend for a launch that asked for no boundary is a
                // contradiction, and honouring one half of it silently would
                // leave the operator believing the other half took effect.
                if let Some(id) = &args.isolation_backend {
                    posture.refuse(anyhow::anyhow!(
                        "--isolation-backend {id} names a backend, but --isolation is `none`, so this launch \
                         establishes no execution-isolation boundary for a backend to provide. Add \
                         `--isolation auto` (or `process`), or drop --isolation-backend."
                    ))?;
                }
                // The same contradiction, one level up: `egress_gate` (AAASM-6163)
                // is only ever reached from `resolve_boundary` once a backend is
                // selected, so a policy requiring brokered egress under
                // `--isolation none` would otherwise carry `broker_required` as
                // inert metadata on the plan while nothing enforces it — a
                // silent fail-open, not merely an unconfined launch the operator
                // asked for. Refuse rather than launch ungoverned on this
                // specific dimension, mirroring the `--isolation-backend` check
                // above.
                if authority.egress == aa_isolation::EgressContract::broker_required() {
                    posture.refuse(anyhow::anyhow!(
                        "the effective policy requires brokered egress (`egress: posture: broker_required`), \
                         but --isolation is `none`, so this launch establishes no execution-isolation \
                         boundary and no backend would be consulted — `egress_gate` is only reached once a \
                         backend is selected, so this requirement would otherwise be carried on the plan \
                         without anything enforcing it. Add `--isolation auto` (or `process`) so a backend \
                         is consulted, or change the policy to `posture: not_required` if this launch \
                         genuinely needs no brokered egress."
                    ))?;
                }
                return Ok(IsolationPlan {
                    lowering,
                    backend: None,
                    absent: Some(
                        "no execution-isolation boundary was requested (`--isolation none`, the default), so \
                         no backend was consulted and nothing was negotiated, prepared or applied. This is \
                         the pre-existing behaviour of `aasm run`, stated rather than left to be inferred \
                         from an absence"
                            .to_string(),
                    ),
                    selection: None,
                    resource_requirements: super::resource_requirements(args),
                    authority,
                    tree_root: None,
                    child_channel: None,
                    #[cfg(test)]
                    hop_procs: None,
                });
            }

            // A named backend always wins, whichever isolation class asked for
            // it: it is the operator overriding selection outright, and
            // `--isolation auto --isolation-backend X` must behave exactly as
            // `--isolation process --isolation-backend X` does, not run
            // automatic selection and then check whether it agreed.
            let resource_requirements = super::resource_requirements(args);

            if let Some(id) = &args.isolation_backend {
                return explicit_backend(id, args.isolation, lowering, posture, resource_requirements, authority);
            }

            if args.isolation == super::IsolationIntent::Auto {
                return auto_select(&lowering, posture, resource_requirements, authority);
            }

            // `--isolation process` with no backend named. The default is
            // unchanged by AAASM-5802 or by this ticket. ADR 0035's AAASM-5801
            // amendment is explicit that which backend a deployment uses by
            // default "is an evidence-based decision to be made later, under
            // AAASM-5805, once both backends have comparable measured evidence —
            // it is not pre-decided by naming the native backend here". So the
            // second backend is reachable only by naming it, and `process`
            // without a name stays hardcoded to `sandlock`.
            explicit_backend(
                aa_isolation_sandlock::BACKEND_ID,
                args.isolation,
                lowering,
                posture,
                resource_requirements,
                authority,
            )
        }
    }

    /// Lower a resolved policy's authored egress posture (AAASM-6278, ADR
    /// 0038 amendment) into the contract type [`IsolationPlan::egress`]
    /// carries.
    ///
    /// The entire mapping from `aa_policy::EgressPosture` into
    /// `aa_isolation::EgressContract` — pulled out of
    /// [`RunPlanner::resolve_isolation`] as its own function so the lowering
    /// is testable without a real policy artifact on disk or a selectable
    /// backend on the host. `aa-isolation` cannot depend on `aa-policy`'s
    /// type (the dependency edge runs the other way), so `aa-cli`, which
    /// already depends on both, is where this conversion has to live — the
    /// same reasoning `aa_isolation::lease_lowering`'s own module docs give
    /// for why a mirrored-by-name authored type is read here rather than
    /// `aa-policy`'s own.
    pub(super) fn egress_contract_for(resolution: &run_policy::PolicyResolution) -> aa_isolation::EgressContract {
        match resolution.egress_posture() {
            aa_policy::EgressPosture::NotRequired => aa_isolation::EgressContract::not_required(),
            aa_policy::EgressPosture::BrokerRequired => aa_isolation::EgressContract::broker_required(),
        }
    }

    /// Lower a resolved policy's authored credentials posture (AAASM-6348,
    /// ADR 0038 amendment) into the contract type
    /// [`IsolationPlan::authority`] carries.
    ///
    /// Only the posture is read. The weakest contract `broker_required()`
    /// builds is used as-is: no required mode, raw-fallback permission or
    /// ceiling is authorable, and the egress posture is never consulted, so
    /// brokered egress can never be read as credential authority.
    pub(super) fn credential_contract_for(resolution: &run_policy::PolicyResolution) -> CredentialContract {
        match resolution.credentials_posture() {
            aa_policy::CredentialBrokeragePosture::NotRequired => CredentialContract::not_required(),
            aa_policy::CredentialBrokeragePosture::BrokerRequired => CredentialContract::broker_required(),
        }
    }

    /// Select the backend named by `requested`, or record why there is none.
    ///
    /// The single path for a backend the operator named directly — by
    /// `--isolation-backend`, or implicitly via `--isolation process`'s
    /// hardcoded default. Both must refuse for an unknown id and for an
    /// unavailable backend in exactly the same words, which is what pulling
    /// this out of [`RunPlanner::resolve_isolation`] guarantees rather than
    /// leaves to two call sites staying in sync by hand.
    fn explicit_backend(
        requested: &str,
        intent: super::IsolationIntent,
        lowering: Option<aa_isolation::PolicyLowering>,
        posture: PlanPosture,
        resource_requirements: Vec<ControlRequirement>,
        authority: ResolvedAuthority,
    ) -> anyhow::Result<IsolationPlan> {
        let backend = match requested {
            id if id == aa_isolation_sandlock::BACKEND_ID => {
                // Discovery measures the host; it starts nothing and confines
                // nothing, so a preview may call it too — and must, or the
                // preview would describe a boundary the live launch could not
                // build.
                SelectedBackend::Sandlock(aa_isolation_sandlock::SandlockBackend::discover())
            }
            id if id == aa_isolation_native::BACKEND_ID => {
                SelectedBackend::Native(aa_isolation_native::NativeBackend::discover())
            }
            id if id == aa_isolation_macos_vm::BACKEND_ID => {
                SelectedBackend::MacosVm(aa_isolation_macos_vm::MacosVmBackend::discover())
            }
            other => {
                posture.refuse(anyhow::anyhow!(
                    "--isolation-backend {other} names no backend this build has. The backends \
                     compiled in are `{}`, `{}` and `{}`. Backend ids are a diagnostic control and are not \
                     portable — `--isolation {}` asks for the isolation class instead, and survives a \
                     backend change.",
                    aa_isolation_sandlock::BACKEND_ID,
                    aa_isolation_native::BACKEND_ID,
                    aa_isolation_macos_vm::BACKEND_ID,
                    match intent {
                        super::IsolationIntent::Auto => "auto",
                        _ => "process",
                    },
                ))?;
                return Ok(IsolationPlan {
                    lowering,
                    backend: None,
                    absent: Some(format!("no backend answers to the id `{other}` in this build")),
                    selection: None,
                    resource_requirements: resource_requirements.clone(),
                    authority: authority.clone(),
                    tree_root: None,
                    child_channel: None,
                    #[cfg(test)]
                    hop_procs: None,
                });
            }
        };

        if let aa_isolation::BackendAvailability::Unavailable { reason } = backend.capabilities().availability().clone()
        {
            posture.refuse(anyhow::anyhow!(
                "refusing to launch: an execution-isolation boundary was requested and the `{requested}` \
                 backend cannot be selected on this host — {reason}.\n\
                 \n\
                 There is no fallback. A launch that asked for a boundary and quietly ran without one \
                 would report as governed while being unconfined, which is the failure this mode \
                 exists to prevent. Install the backend, or re-run with `--isolation none` to launch \
                 unconfined deliberately.",
            ))?;
            return Ok(IsolationPlan {
                lowering,
                backend: None,
                absent: Some(format!(
                    "an execution-isolation boundary was requested and no backend could be selected on \
                     this host: {reason}"
                )),
                selection: None,
                resource_requirements: resource_requirements.clone(),
                authority: authority.clone(),
                tree_root: None,
                child_channel: None,
                #[cfg(test)]
                hop_procs: None,
            });
        }

        Ok(IsolationPlan {
            lowering,
            backend: Some(backend),
            absent: None,
            selection: None,
            resource_requirements: resource_requirements.clone(),
            authority,
            tree_root: None,
            child_channel: None,
            #[cfg(test)]
            hop_procs: None,
        })
    }

    /// A throwaway [`ExecutionSpec`] carrying `lowering`'s requirements, for
    /// probing whether a candidate backend can plan a launch — before any real
    /// launch exists to build one from.
    ///
    /// This is the eligibility oracle the whole design turns on: `narrow_for`
    /// and `negotiate` read only [`ExecutionSpec::requirements`], never the
    /// program, args, identity, working directory or credentials (pinned by
    /// `probe_spec_and_real_spec_produce_the_same_verdict` in
    /// `aa-isolation/tests/negotiation.rs`), so a probe spec built from nothing
    /// but the lowered requirements gets the identical verdict a real launch's
    /// negotiation would reach. `None` when the lowering has nothing to lower —
    /// the existing `NoRequirementsLowered` refusal in
    /// [`IsolationPlan::resolve_boundary`] handles that case; this function
    /// does not duplicate it.
    fn probe_spec(
        lowering: &aa_isolation::PolicyLowering,
        resource_requirements: &[ControlRequirement],
    ) -> Option<ExecutionSpec> {
        let throwaway = ExecutionSpec::new("probe", IdentityRef::root("probe"));
        // AAASM-6165: the eligibility oracle has to see the operator's
        // `--max-*` ceilings too, or `--isolation auto` could select a
        // backend that cannot actually enforce one of them — the policy
        // lowering alone never carries them (see `resource_requirements`'s
        // own documentation for why their provenance is the CLI, not policy).
        let mut spec = lowering.apply_to(throwaway).ok()?;
        for requirement in resource_requirements {
            spec = spec.with_requirement(requirement.clone());
        }
        Some(spec)
    }

    /// The [`aa_isolation::Candidate`] `backend` presents for `probe`,
    /// narrowed the same way a real [`SelectedBackend::plan`] call would
    /// narrow it — see [`SelectedBackend::capabilities_for`] for why that
    /// narrowing has to happen at this construction site rather than being
    /// left to the evaluation call.
    fn candidate_for(backend: &SelectedBackend, probe: &ExecutionSpec) -> aa_isolation::Candidate {
        aa_isolation::Candidate::new(backend.identity(), backend.capabilities_for(probe))
    }

    /// The order `--isolation auto` walks the compiled-in backends, most
    /// established first. It is the ONE definition `auto_select` iterates and the
    /// regression test pins in full (AAASM-6301): a lazy walk stops at the first
    /// eligible backend, so on a host where Sandlock is selected the walk itself
    /// shows only one entry and could not reveal a swap of the other two.
    pub(super) const AUTO_WALK_ORDER: [&str; 3] = [
        aa_isolation_sandlock::BACKEND_ID,
        aa_isolation_native::BACKEND_ID,
        aa_isolation_macos_vm::BACKEND_ID,
    ];

    /// Walk the fixed, ordered candidate list and select the first backend that
    /// can plan this launch's lowered requirements, or refuse naming every
    /// candidate and why it was rejected.
    ///
    /// "Eligible" means [`aa_isolation::planner::evaluate_candidate`] accepts
    /// the candidate built by [`candidate_for`] — the same
    /// `plan()`/`negotiate()` machinery a real launch uses, not a hand-written
    /// comparison of what each backend's capability gaps are known to be. That
    /// is deliberate: sandlock and the native backend's gaps are complementary
    /// rather than nested, so a domain-subset comparison would have to be kept
    /// in step with both backends by hand, and the negotiation machinery
    /// already has to be right for every other code path.
    ///
    /// This calls `evaluate_candidate` directly, never
    /// [`aa_isolation::planner::select`]: `select` forces eager discovery of
    /// every candidate up front, which would break the laziness
    /// `aa-cli/tests/run_isolation.rs` and `aa-isolation/tests/negotiation.rs`
    /// already pin (the second candidate must never be probed when the first
    /// is eligible), and `select`'s generic `PlanRefusal::to_string()` detail
    /// would replace this function's own, more actionable
    /// `super::describe_refusal` wording.
    fn auto_select(
        lowering: &Option<aa_isolation::PolicyLowering>,
        posture: PlanPosture,
        resource_requirements: Vec<ControlRequirement>,
        authority: ResolvedAuthority,
    ) -> anyhow::Result<IsolationPlan> {
        auto_select_with(lowering, posture, resource_requirements, authority, consult_backend)
    }

    /// What consulting one candidate in the walk produced.
    enum Consulted {
        Declined(aa_isolation::ConsideredBackend),
        Selected(aa_isolation::ConsideredBackend, Box<SelectedBackend>),
    }

    /// [`auto_select`] with the per-candidate consultation injected, so a test
    /// can record the order in which the walk consults candidates on any host
    /// (AAASM-6301) instead of depending on which backends this host declines.
    /// The order itself comes only from [`AUTO_WALK_ORDER`].
    fn auto_select_with(
        lowering: &Option<aa_isolation::PolicyLowering>,
        posture: PlanPosture,
        resource_requirements: Vec<ControlRequirement>,
        authority: ResolvedAuthority,
        mut consult: impl FnMut(&str, &ExecutionSpec, &aa_isolation::RuntimeRequirements) -> Consulted,
    ) -> anyhow::Result<IsolationPlan> {
        let Some(probe) = lowering.as_ref().and_then(|l| probe_spec(l, &resource_requirements)) else {
            // Nothing to lower — the existing `NoRequirementsLowered` refusal
            // in `resolve_boundary` fires downstream against today's default
            // candidate. Refusing here as well would duplicate that message
            // under a different name.
            return Ok(IsolationPlan {
                lowering: lowering.clone(),
                backend: Some(SelectedBackend::Sandlock(
                    aa_isolation_sandlock::SandlockBackend::discover(),
                )),
                absent: None,
                selection: None,
                resource_requirements: resource_requirements.clone(),
                authority,
                tree_root: None,
                child_channel: None,
                #[cfg(test)]
                hop_procs: None,
            });
        };

        // Built FROM `probe` rather than hand-assembled a second time, so the
        // two structurally cannot drift: `requirements.probe_spec()` folds
        // this exact confinement list back into an `ExecutionSpec`, which is
        // what makes `evaluate_candidate`'s negotiation below reach the same
        // verdict `backend.plan(&probe)` would for the confinement domains.
        // No evidence minimum is stated here — nothing upstream of this
        // function produces one yet — which is what keeps
        // `unmet_evidence_minimums` returning empty and preserves today's
        // exact eligibility behavior.
        let requirements = probe
            .requirements()
            .iter()
            .cloned()
            .fold(aa_isolation::RuntimeRequirements::new(), |r, c| r.with_confinement(c));

        let mut considered = Vec::new();
        for id in AUTO_WALK_ORDER {
            match consult(id, &probe, &requirements) {
                Consulted::Selected(record, backend) => {
                    considered.push(record);
                    return Ok(IsolationPlan {
                        lowering: lowering.clone(),
                        backend: Some(*backend),
                        absent: None,
                        selection: Some(aa_isolation::BackendSelection {
                            mode: aa_isolation::SelectionMode::Automatic,
                            considered,
                        }),
                        resource_requirements: resource_requirements.clone(),
                        authority: authority.clone(),
                        tree_root: None,
                        child_channel: None,
                        #[cfg(test)]
                        hop_procs: None,
                    });
                }
                Consulted::Declined(record) => considered.push(record),
            }
        }

        let names = considered
            .iter()
            .map(|c| format!("  - {}: {}", c.id, c.detail))
            .collect::<Vec<_>>()
            .join("\n");
        posture.refuse(anyhow::anyhow!(
            "refusing to launch: --isolation auto walked every backend this build has and none of them \
             can plan this launch's lowered requirements.\n{names}\n\
             \n\
             There is no fallback. Use --isolation-backend to see one backend's full refusal, or \
             --isolation none to launch unconfined deliberately.",
        ))?;

        Ok(IsolationPlan {
            lowering: lowering.clone(),
            backend: None,
            absent: Some(format!(
                "--isolation auto found no backend on this host that can plan this launch's lowered \
                 requirements; considered: {}",
                considered.iter().map(|c| c.id.clone()).collect::<Vec<_>>().join(", ")
            )),
            selection: Some(aa_isolation::BackendSelection {
                mode: aa_isolation::SelectionMode::Automatic,
                considered,
            }),
            resource_requirements: resource_requirements.clone(),
            authority,
            tree_root: None,
            child_channel: None,
            #[cfg(test)]
            hop_procs: None,
        })
    }

    /// Discover the backend named `id` and judge it against the lowered
    /// requirements: the real per-candidate step of [`auto_select_with`].
    fn consult_backend(id: &str, probe: &ExecutionSpec, requirements: &aa_isolation::RuntimeRequirements) -> Consulted {
        let backend = if id == aa_isolation_sandlock::BACKEND_ID {
            SelectedBackend::Sandlock(aa_isolation_sandlock::SandlockBackend::discover())
        } else if id == aa_isolation_native::BACKEND_ID {
            SelectedBackend::Native(aa_isolation_native::NativeBackend::discover())
        } else {
            debug_assert_eq!(
                id,
                aa_isolation_macos_vm::BACKEND_ID,
                "AUTO_WALK_ORDER names every arm above"
            );
            SelectedBackend::MacosVm(aa_isolation_macos_vm::MacosVmBackend::discover())
        };

        // The candidate's own advertised identity, not the loop's literal
        // — a considered-backend record must name the backend that was
        // actually probed, not merely the id the walk expected it under.
        let backend_id = backend.identity().id;

        if let aa_isolation::BackendAvailability::Unavailable { reason } = backend.capabilities().availability().clone()
        {
            return Consulted::Declined(aa_isolation::ConsideredBackend {
                id: backend_id,
                verdict: aa_isolation::CandidateVerdict::RejectedUnavailable,
                detail: format!("the backend cannot be selected on this host — {reason}"),
                unmet_domains: Vec::new(),
            });
        }

        let candidate = candidate_for(&backend, probe);
        let verdict = aa_isolation::planner::evaluate_candidate(requirements, &candidate);
        // Pins planner-vs-`plan()` verdict equivalence for every
        // candidate this build actually probes. A future backend added
        // to `AUTO_WALK_ORDER` without its own `SelectedBackend::capabilities_for`
        // arm would fall through to raw, unnarrowed capabilities here and
        // fail this in debug/CI rather than silently selecting a backend
        // that then refuses the real launch.
        debug_assert_eq!(
            verdict.is_ok(),
            backend.plan(probe).is_ok(),
            "auto_select's planner-backed eligibility decision disagreed with {backend_id}'s own \
             plan()/negotiate() verdict"
        );
        match verdict {
            Ok(_) => Consulted::Selected(
                aa_isolation::ConsideredBackend {
                    id: backend_id,
                    verdict: aa_isolation::CandidateVerdict::Selected,
                    detail: "this candidate could plan the launch's lowered requirements".to_string(),
                    unmet_domains: Vec::new(),
                },
                Box::new(backend),
            ),
            Err(refusal) => {
                let unmet_domains = refusal
                    .unmet()
                    .iter()
                    .filter_map(|(_, reason)| reason.domain())
                    .collect();
                Consulted::Declined(aa_isolation::ConsideredBackend {
                    id: backend_id,
                    verdict: aa_isolation::CandidateVerdict::RejectedRequirementsUnmet,
                    detail: super::describe_refusal(&refusal),
                    unmet_domains,
                })
            }
        }
    }

    impl PlanPosture {
        /// Apply this posture's disposition to an unmet precondition: a live
        /// launch stops, a preview reports it and carries on.
        ///
        /// The preview wording is deliberate and unchanged — an operator ran
        /// `--dry-run` to find out what a live run would do, and "it would
        /// refuse" is the most useful answer it can give.
        fn refuse(self, error: anyhow::Error) -> anyhow::Result<()> {
            match self {
                Self::Launch => Err(error),
                Self::Preview => {
                    eprintln!("warning: {error}");
                    eprintln!("warning: a live `aasm run` with these flags would refuse to launch.");
                    Ok(())
                }
            }
        }
    }

    #[cfg(test)]
    mod planner_wiring_tests {
        use super::*;
        use aa_isolation::{
            BackendAvailability, BackendCapabilities, BackendIdentity, Candidate, CapabilityReport, DecisionTiming,
            DescendantCoverage, EvidenceMinimum, FailurePosture, Mediation, PlatformBoundary, Provenance,
            RuntimeRequirements, Synchrony,
        };

        /// Proves capability narrowing is load-bearing, independent of any
        /// particular host's availability — the control this PR's own bug
        /// report names: `aasm run --isolation auto --max-open-files 64` must
        /// not select sandlock, because sandlock's `lower::resource` cannot
        /// express `max_open_files` (`aa_isolation_sandlock::lower::unexpressible_limit`)
        /// even though sandlock's *raw* `Resource` report is
        /// `Enforce`/`Pre`/`Sync` and therefore `can_prevent()`s it. This is
        /// exactly the gap `SelectedBackend::capabilities_for` closes:
        /// without narrowing at the construction site, `evaluate_candidate`
        /// would negotiate the raw report and accept sandlock for a
        /// requirement it cannot actually enforce.
        #[test]
        fn narrowing_a_resource_ceiling_sandlock_cannot_express_disqualifies_it() {
            let facts = aa_isolation_sandlock::host::HostFacts::for_test("/usr/bin/sandlock", "sandlock 0.8.6", None);
            let probe = aa_isolation_sandlock::probe::ConfinementProbe {
                filesystem_read: aa_isolation_sandlock::probe::Observation::Denied,
                filesystem_write: aa_isolation_sandlock::probe::Observation::Denied,
                process_ceiling: aa_isolation_sandlock::probe::Observation::Denied,
                network_egress: aa_isolation_sandlock::probe::Observation::Denied,
            };
            let raw = aa_isolation_sandlock::capability::discover(&facts, &probe, &[]);

            let requirement = ControlRequirement::prevent(CapabilityDomain::Resource).with_scope(
                RequirementScope::Limits(aa_isolation::ResourceLimits {
                    max_open_files: Some(64),
                    ..aa_isolation::ResourceLimits::default()
                }),
            );
            let spec = ExecutionSpec::new("probe", IdentityRef::root("probe")).with_requirement(requirement);
            let identity = BackendIdentity {
                id: "sandlock".to_string(),
                version: "0".to_string(),
                provenance: Provenance {
                    source: "test".to_string(),
                    license: "Apache-2.0".to_string(),
                    modified: false,
                },
            };

            // Control: the raw report is negotiate-eligible for this
            // requirement — the mutation below only proves something if this
            // holds.
            assert!(
                aa_isolation::negotiate(&spec, &identity, &raw, &|_, _| aa_isolation::Lowering::none()).is_ok(),
                "raw capabilities must be negotiate-eligible for the control to mean anything"
            );

            let narrowed = aa_isolation_sandlock::capability::narrow_for(&raw, &spec);
            assert!(
                aa_isolation::negotiate(&spec, &identity, &narrowed, &|_, _| aa_isolation::Lowering::none()).is_err(),
                "narrowing must make sandlock ineligible for a max_open_files ceiling it cannot express"
            );
        }

        /// The two oracles agree for all three real candidates, across a
        /// couple of small probe-spec fixtures.
        ///
        /// On a dev macOS host every one of `SelectedBackend::discover()`'s
        /// three variants reports `Unavailable`, so both sides agree
        /// vacuously there (the same `RejectedUnavailable`-shaped refusal on
        /// both paths, before narrowing or negotiation ever run) — this test
        /// cannot demonstrate the narrowing fix on such a host: a
        /// `capabilities_for` that skipped narrowing entirely would pass this
        /// test identically on macOS, since both sides return `Err` before
        /// narrowing is ever consulted. Its real discriminating value is on a
        /// provisioned Linux CI runner where sandlock and the native backend
        /// are actually `Available`. The host-independent proof that
        /// narrowing matters is
        /// `narrowing_a_resource_ceiling_sandlock_cannot_express_disqualifies_it`
        /// above — that one fails if narrowing is removed, on every host.
        #[test]
        fn evaluate_candidate_and_plan_agree_per_backend() {
            let fixtures: [Vec<ControlRequirement>; 3] = [
                vec![ControlRequirement::prevent(CapabilityDomain::FilesystemWrite)],
                vec![
                    ControlRequirement::prevent(CapabilityDomain::FilesystemWrite),
                    ControlRequirement::prevent(CapabilityDomain::NetworkEgress),
                ],
                vec![
                    ControlRequirement::prevent(CapabilityDomain::Resource).with_scope(RequirementScope::Limits(
                        aa_isolation::ResourceLimits {
                            max_open_files: Some(64),
                            ..aa_isolation::ResourceLimits::default()
                        },
                    )),
                ],
            ];

            for confinement in fixtures {
                let probe = confinement.iter().cloned().fold(
                    ExecutionSpec::new("probe", IdentityRef::root("probe")),
                    |spec, requirement| spec.with_requirement(requirement),
                );
                let requirements = confinement
                    .into_iter()
                    .fold(RuntimeRequirements::new(), |r, c| r.with_confinement(c));

                let backends = [
                    SelectedBackend::Sandlock(aa_isolation_sandlock::SandlockBackend::discover()),
                    SelectedBackend::Native(aa_isolation_native::NativeBackend::discover()),
                    SelectedBackend::MacosVm(aa_isolation_macos_vm::MacosVmBackend::discover()),
                ];
                for backend in backends {
                    let candidate = candidate_for(&backend, &probe);
                    assert_eq!(
                        aa_isolation::planner::evaluate_candidate(&requirements, &candidate).is_ok(),
                        backend.plan(&probe).is_ok(),
                        "evaluate_candidate and plan() disagreed for {}",
                        backend.identity().id
                    );
                }
            }
        }

        /// An `EvidenceMinimum` disqualifies a candidate `negotiate` alone
        /// would accept — mirrors `aa_isolation::planner`'s own
        /// `a_candidate_negotiate_would_accept_is_excluded_by_a_failure_posture_minimum`
        /// mutation test, at this crate's own construction site.
        ///
        /// Built directly against `RuntimeRequirements`/`Candidate` rather
        /// than through `auto_select`: nothing in `aasm run` produces an
        /// `EvidenceMinimum` yet, so there is no end-to-end CLI path this
        /// test exercises, only the library behavior `auto_select` would
        /// inherit automatically if a future caller started stating one.
        #[test]
        fn an_evidence_minimum_disqualifies_a_candidate_negotiate_alone_would_accept() {
            let domain = CapabilityDomain::FilesystemWrite;
            let report = CapabilityReport::new(domain, Mediation::Enforce, DecisionTiming::Pre, Synchrony::Sync)
                .with_descendants(DescendantCoverage::ProcessTree)
                .with_failure_posture(FailurePosture::FailOpenSilent)
                .with_support(aa_isolation::SupportLevel::Full);
            let capabilities = BackendCapabilities::new(
                BackendAvailability::Available,
                PlatformBoundary::SharedHostKernel,
                vec![report],
            )
            .expect("unique domain");
            let identity = BackendIdentity {
                id: "weak".to_string(),
                version: "0".to_string(),
                provenance: Provenance {
                    source: "test".to_string(),
                    license: "Apache-2.0".to_string(),
                    modified: false,
                },
            };
            let candidate = Candidate::new(identity, capabilities);
            let requirements = RuntimeRequirements::new().with_confinement(ControlRequirement::prevent(domain));

            assert!(
                aa_isolation::planner::evaluate_candidate(&requirements, &candidate).is_ok(),
                "negotiate alone must accept this candidate for the mutation to mean anything"
            );

            let requirements = requirements.with_evidence_minimum(
                domain,
                EvidenceMinimum::none().with_min_failure_posture(FailurePosture::FailClosed),
            );
            assert!(
                aa_isolation::planner::evaluate_candidate(&requirements, &candidate).is_err(),
                "a stated evidence minimum must disqualify a candidate negotiate alone would accept"
            );
        }
    }

    /// AAASM-6174 live/adversarial verification for J83 (AAASM-6261, identity-bound
    /// egress broker, implementation AAASM-6163).
    ///
    /// # Honest scope of this coverage
    ///
    /// `egress_gate` and `check_name_resolution_grant` are real, exercised here
    /// through the actual production call chain
    /// (`IsolationPlan::resolve_boundary`, the same private function
    /// `ResolvedRunPlan::bind` calls). As of AAASM-6278, `self.authority.egress` at all
    /// seven production construction sites in this file is lowered from the
    /// effective policy's `egress:` node: `EgressContract::broker_required()`
    /// when the policy states `posture: broker_required`, `not_required()`
    /// otherwise — so `egress_gate` now actually refuses a real `aasm run`
    /// whose policy requires brokered egress and whose host has none, **with
    /// one caveat**: `resolve_boundary` returns before reaching `egress_gate`
    /// at all when `self.backend` is `None` (`--isolation none`). That is not
    /// a silent fail-open, though — `resolve_isolation`'s own
    /// `IsolationIntent::None` arm refuses the launch outright under
    /// `PlanPosture::Launch` when the policy's contract is
    /// `broker_required`, precisely because this gate is unreachable on that
    /// path. This test constructs an `IsolationPlan` directly, inside this
    /// module, with
    /// `egress: EgressContract::broker_required()` so the fixture does not
    /// depend on a real policy file on disk — the policy-to-contract
    /// lowering itself is covered separately by `egress_contract_for`'s own
    /// unit tests and by `egress_policy_wiring_tests` below, neither of
    /// which needs a selectable backend on the host either. See AAASM-6174's
    /// sign-off for history on the inertness finding this comment used to
    /// describe, and the
    /// `--isolation none` caveat above for what is still not covered.
    #[cfg(test)]
    mod egress_broker_adversarial_tests {
        use super::*;
        use aa_isolation::{EgressContract, EgressRefusal};

        /// A minimal `IsolationPlan` with a Sandlock backend selected and a
        /// broker-required egress contract -- every other contract left at
        /// its real-world default (`not_required()`), exactly as every
        /// construction site in this file leaves them today.
        ///
        /// Carries a CLI-provenance `FilesystemWrite` requirement (mirroring
        /// `--max-*`'s `resource_requirements` provenance) plus a matching
        /// `FilesystemWrite` lease grant in *every* fixture this function
        /// builds -- present identically in both the adversarial and control
        /// arms of every test below, so it never discriminates between
        /// them. It exists only so `apply_to` has a non-empty requirement
        /// set to work with (an empty one refuses the launch before
        /// `egress_gate` is ever reached) and so `authority_gate` never
        /// refuses on a domain this test isn't about; the egress-domain
        /// grant passed in via `authored` is the only variable each test
        /// actually moves. Grants are authored, not issued -- `resolve_boundary`
        /// issues the real `CapabilityLease`s against `test_identity_and_handle`'s
        /// fixed agent id once this plan is resolved.
        fn egress_test_plan(mut authored: Vec<AuthoredLease>) -> IsolationPlan {
            let policy = aa_security::policy::PolicyDocument::default();
            let lowering = aa_isolation::lower_policy(&policy, &aa_isolation::LoweringOptions::strict());
            authored.push(egress_lease(CapabilityDomain::FilesystemWrite));
            IsolationPlan {
                lowering: Some(lowering),
                backend: Some(SelectedBackend::Sandlock(
                    aa_isolation_sandlock::SandlockBackend::discover(),
                )),
                resource_requirements: vec![ControlRequirement::prevent(CapabilityDomain::FilesystemWrite)],
                authority: ResolvedAuthority {
                    lease_grants: authored,
                    egress: EgressContract::broker_required(),
                    ..Default::default()
                },
                ..Default::default()
            }
        }

        fn egress_lease(domain: CapabilityDomain) -> AuthoredLease {
            AuthoredLease {
                domain,
                scope: RequirementScope::Whole,
                max_count: None,
                ttl_seconds: Some(3_600),
                delegable: false,
                issuer: Some("issuer".to_string()),
                policy_rule: None,
                approval_ref: None,
                reason: "test fixture: egress broker adversarial".to_string(),
            }
        }

        fn test_identity_and_handle() -> (IdentityPlan, RegistrationHandle) {
            let args = RunArgs {
                tool: "claude".to_string(),
                tool_args: vec![],
                // Pinned rather than minted (`None` would mint a fresh
                // `dry-run-<uuid>` per call): `egress_lease`'s leases are
                // subjected to this exact id, and `authority_gate` now
                // checks a lease's subject against the launch's real
                // identity (AAASM-6279/D-b) — a minted id here would make
                // every lease in this module a subject mismatch unrelated
                // to what each test actually exercises.
                agent_id: Some("agent-under-test".to_string()),
                team_id: None,
                root_agent: None,
                governance_level: None,
                no_proxy: false,
                policy: None,
                workdir: None,
                workspace_tx: false,
                workspace_tx_exclude: vec![],
                workspace_tx_protect: vec![],
                workspace_tx_approve: false,
                dry_run: false,
                enforcement_mode: None,
                observe: false,
                isolation: super::super::IsolationIntent::None,
                isolation_backend: None,
                max_memory_bytes: None,
                max_pids: None,
                max_open_files: None,
                max_file_size_bytes: None,
                max_wall_clock_seconds: None,
                max_cpu_seconds: None,
            };
            let identity = IdentityPlan::of(&args);
            let handle = identity.preview_handle();
            (identity, handle)
        }

        /// Runs `resolve_boundary` with a broker-required egress contract and
        /// returns the resulting `Boundary`'s refusal detail, if any.
        fn resolve(authored: Vec<AuthoredLease>) -> Boundary {
            // `resolve_boundary` reads the proxy environment (AA_PROXY_NETWORK_FAIL_OPEN,
            // through the broker report). Tests elsewhere set it under this same guard, so
            // an unguarded reader here sees their fail-open posture and gets the wrong
            // refusal (AAASM-6392). Callers never hold the guard, so this cannot deadlock.
            let _env = crate::test_support::env_guard();
            let (identity, handle) = test_identity_and_handle();
            let command = std::process::Command::new("echo");
            let child_env = std::collections::BTreeMap::new();
            let credentials = CredentialPosture::default();
            let network = NetworkPlan {
                endpoint: Some("127.0.0.1:9".to_string()),
                no_proxy: false,
            };
            let mut plan = egress_test_plan(authored);
            let (_, _, boundary) =
                plan.resolve_boundary(&identity, &handle, &command, &child_env, credentials, &network);
            boundary
        }

        fn narrow_lease() -> AuthoredLease {
            AuthoredLease {
                domain: CapabilityDomain::NetworkEgress,
                scope: RequirementScope::Selectors(vec![aa_isolation::permit_only_selector("api.example.com")]),
                max_count: None,
                ttl_seconds: Some(3_600),
                delegable: false,
                issuer: Some("issuer".to_string()),
                policy_rule: None,
                approval_ref: None,
                reason: "test fixture: narrower than Whole".to_string(),
            }
        }

        fn refusal_detail(boundary: &Boundary) -> Option<&str> {
            match boundary {
                Boundary::Refused(detail) => Some(detail.as_str()),
                _ => None,
            }
        }

        /// Pair A -- the identity-bound grant arm, the decisive adversarial
        /// check: with no `NetworkEgress` lease at all, the real `egress_gate`
        /// refuses with `EgressRefusal::NoEgressGrant`, and the mandatory
        /// unscoped positive control -- the identical harness, differing only
        /// by the presence of a covering lease -- admits past that specific
        /// refusal.
        #[test]
        fn an_egress_grant_is_required_once_the_broker_is_required_and_a_covering_lease_admits_past_it() {
            let adversarial = resolve(vec![]);
            let adversarial_detail = refusal_detail(&adversarial).unwrap_or_default().to_string();
            assert!(
                adversarial_detail.contains(&EgressRefusal::NoEgressGrant.to_string()),
                "a broker-required launch with no egress grant at all must be refused for \
                 exactly that reason: {adversarial_detail}"
            );

            let control = resolve(vec![egress_lease(CapabilityDomain::NetworkEgress)]);
            let control_detail = refusal_detail(&control).unwrap_or_default().to_string();
            assert!(
                !control_detail.contains(&EgressRefusal::NoEgressGrant.to_string()),
                "positive control: a covering NetworkEgress lease must admit past the \
                 no-grant refusal, or the refusal above proves nothing about the grant \
                 specifically: {control_detail}"
            );
        }

        /// AAASM-6392 regression: `resolve` reads the process environment, so it must wait
        /// for whoever holds `env_guard` and has the fail-open variable set, instead of
        /// seeing their posture. With the guard removed from `resolve` the reader finishes
        /// while the variable is still set, which this test notices deterministically
        /// (a finished reader, not a race to be won).
        #[test]
        fn resolve_waits_for_a_writer_that_holds_the_env_guard() {
            let writer = crate::test_support::env_guard();
            let prior = std::env::var_os("AA_PROXY_NETWORK_FAIL_OPEN");
            std::env::set_var("AA_PROXY_NETWORK_FAIL_OPEN", "1");

            let (tx, rx) = std::sync::mpsc::channel();
            let reader = std::thread::spawn(move || {
                let boundary = resolve(vec![narrow_lease()]);
                let _ = tx.send(refusal_detail(&boundary).unwrap_or_default().to_string());
            });
            let early = rx.recv_timeout(std::time::Duration::from_millis(300));

            match prior {
                Some(v) => std::env::set_var("AA_PROXY_NETWORK_FAIL_OPEN", v),
                None => std::env::remove_var("AA_PROXY_NETWORK_FAIL_OPEN"),
            }
            drop(writer);
            reader.join().unwrap();

            assert!(
                early.is_err(),
                "resolve returned while a writer held env_guard with the fail-open variable set: {early:?}"
            );
            let after = rx.recv().expect("the reader reports once the guard is released");
            assert!(
                after.contains(&EgressRefusal::EgressScopeNotCoveredByGrant.to_string()),
                "after the writer restored the environment the scope refusal must be the one reported: {after}"
            );
        }

        /// Pair B -- the scope arm: a `NetworkEgress` lease exists but is
        /// scoped to specific selectors while the requested scope here is
        /// `Whole` -- `egress_test_plan`'s fixture policy has no
        /// `network.allowlist`, so `egress_scope` defaults to `Whole` in
        /// THIS harness specifically (not a general claim about production:
        /// AAASM-6277's `hostname_egress_admits_with_both_grants_…` test, in
        /// the `authority_collapse_tests` module below, exercises a real
        /// `network.allowlist`-derived `Selectors`-scoped `NetworkEgress`
        /// requirement end to end) -- so the lease does not cover the
        /// request, and `egress_gate` refuses with
        /// `EgressScopeNotCoveredByGrant`. The positive control is the same
        /// lease widened to `Whole`.
        #[test]
        fn a_lease_scoped_narrower_than_the_request_does_not_cover_it() {
            let adversarial = resolve(vec![narrow_lease()]);
            let adversarial_detail = refusal_detail(&adversarial).unwrap_or_default().to_string();
            assert!(
                adversarial_detail.contains(&EgressRefusal::EgressScopeNotCoveredByGrant.to_string()),
                "a Selectors-scoped lease must not cover a Whole-scoped request: {adversarial_detail}"
            );

            let control = resolve(vec![egress_lease(CapabilityDomain::NetworkEgress)]);
            let control_detail = refusal_detail(&control).unwrap_or_default().to_string();
            assert!(
                !control_detail.contains(&EgressRefusal::EgressScopeNotCoveredByGrant.to_string()),
                "positive control: a Whole-scoped lease must cover a Whole-scoped request: \
                 {control_detail}"
            );
        }
    }

    /// AAASM-6278 — pins the AC the adversarial tests above cannot: that
    /// `resolve_isolation` actually reads the policy's authored posture at
    /// every production `IsolationPlan` construction site, not merely that
    /// `egress_contract_for`'s mapping is correct in isolation (the unit
    /// tests in `super::super::tests` already cover that in the other
    /// direction, without a `PolicyResolution` at all).
    ///
    /// Deliberately does not assert a live refusal — this dev host can
    /// select no backend at all (every `aa-cli/tests/run_isolation.rs` test
    /// says so in its own comments), so a real `egress_gate` refusal is not
    /// reachable here. [`PlanPosture::Preview`] is used instead of `Launch`
    /// so every intent below returns a plan rather than an error regardless
    /// of backend availability, and the assertion reads the plan's `egress`
    /// field directly — the one piece of state this ticket's AC is actually
    /// about.
    #[cfg(test)]
    mod egress_policy_wiring_tests {
        use std::path::Path;

        use super::*;
        use aa_isolation::EgressContract;

        /// A validated-document round trip, not a hand-built `PolicyResolution`
        /// literal: this is the one test in the file that exercises the real
        /// `aa_policy::resolve::classify` parse path for the `egress:` node,
        /// in the envelope shape an on-disk artifact actually uses.
        fn broker_required_resolution() -> run_policy::PolicyResolution {
            run_policy::classify(
                Path::new("/egress-wiring-test.yaml"),
                "apiVersion: agent-assembly/v1\nkind: Policy\nmetadata:\n  name: egress-wiring-test\nspec:\n  \
                 tools:\n    bash:\n      allow: true\n  egress:\n    posture: broker_required\n",
            )
        }

        /// The control: the identical document minus the `egress:` section.
        fn not_required_resolution() -> run_policy::PolicyResolution {
            run_policy::classify(
                Path::new("/egress-wiring-control.yaml"),
                "apiVersion: agent-assembly/v1\nkind: Policy\nmetadata:\n  name: egress-wiring-control\nspec:\n  \
                 tools:\n    bash:\n      allow: true\n",
            )
        }

        fn args_with_intent(isolation: super::super::IsolationIntent) -> RunArgs {
            RunArgs {
                tool: "claude".to_string(),
                tool_args: vec![],
                agent_id: None,
                team_id: None,
                root_agent: None,
                governance_level: None,
                no_proxy: false,
                policy: None,
                workdir: None,
                workspace_tx: false,
                workspace_tx_exclude: vec![],
                workspace_tx_protect: vec![],
                workspace_tx_approve: false,
                dry_run: false,
                enforcement_mode: None,
                observe: false,
                isolation,
                isolation_backend: None,
                max_memory_bytes: None,
                max_pids: None,
                max_open_files: None,
                max_file_size_bytes: None,
                max_wall_clock_seconds: None,
                max_cpu_seconds: None,
            }
        }

        /// Every intent that reaches a different `IsolationPlan` construction
        /// site in `resolve_isolation`/`explicit_backend`/`auto_select` must
        /// carry the same authored contract — this is the "all seven sites"
        /// half of the AC.
        #[test]
        fn every_isolation_intent_carries_the_policy_authored_broker_required_contract() {
            let resolution = broker_required_resolution();
            for isolation in [
                super::super::IsolationIntent::None,
                super::super::IsolationIntent::Process,
                super::super::IsolationIntent::Auto,
            ] {
                let args = args_with_intent(isolation);
                let plan = RunPlanner::resolve_isolation(&args, PlanPosture::Preview, &resolution)
                    .unwrap_or_else(|e| panic!("preview must not error for intent {isolation:?}: {e}"));
                assert_eq!(
                    plan.authority.egress,
                    EgressContract::broker_required(),
                    "intent {isolation:?} did not carry the policy-authored contract"
                );
            }

            // A named-but-unknown backend is a fourth, distinct construction
            // site (`explicit_backend`'s "no backend answers to this id" arm)
            // that the three intents above never reach.
            let mut named = args_with_intent(super::super::IsolationIntent::Process);
            named.isolation_backend = Some("no-such-backend".to_string());
            let plan = RunPlanner::resolve_isolation(&named, PlanPosture::Preview, &resolution)
                .expect("preview must not error even for an unknown backend id");
            assert_eq!(plan.authority.egress, EgressContract::broker_required());
        }

        /// The control: a document with no `egress:` section still produces
        /// `not_required()` — the AC is about a policy that states a
        /// requirement reaching the plan, not about every plan defaulting to
        /// `broker_required()` regardless of what was authored.
        #[test]
        fn a_document_with_no_egress_section_still_carries_not_required() {
            let resolution = not_required_resolution();
            let args = args_with_intent(super::super::IsolationIntent::None);
            let plan = RunPlanner::resolve_isolation(&args, PlanPosture::Preview, &resolution)
                .expect("preview must not error");
            assert_eq!(plan.authority.egress, EgressContract::not_required());
        }

        /// The gap `every_isolation_intent_carries_…` above cannot see on its
        /// own: carrying `broker_required` on a plan whose backend is `None`
        /// is only safe because `--isolation none` is refused outright when
        /// the two combine under `Launch`. Without this, the contract would
        /// be inert metadata nothing ever enforces — silent fail-open on
        /// exactly the dimension this epic exists to close.
        #[test]
        fn isolation_none_refuses_a_broker_required_policy_under_launch() {
            let resolution = broker_required_resolution();
            let args = args_with_intent(super::super::IsolationIntent::None);

            let error = match RunPlanner::resolve_isolation(&args, PlanPosture::Launch, &resolution) {
                Ok(_) => panic!("a broker_required policy under --isolation none must refuse to launch"),
                Err(e) => e,
            };
            let text = error.to_string();
            assert!(
                text.contains("broker_required") && text.contains("--isolation"),
                "the refusal must name the contradiction and the remedy: {text}"
            );
        }

        /// The control for the test above: `--isolation none` with no egress
        /// requirement is unaffected — this check must not refuse every
        /// unconfined launch, only the ones whose policy actually asks for
        /// brokered egress.
        #[test]
        fn isolation_none_does_not_refuse_a_not_required_policy_under_launch() {
            let resolution = not_required_resolution();
            let args = args_with_intent(super::super::IsolationIntent::None);

            let plan = RunPlanner::resolve_isolation(&args, PlanPosture::Launch, &resolution)
                .expect("a not_required policy under --isolation none must still launch unconfined");
            assert_eq!(plan.authority.egress, EgressContract::not_required());
        }

        /// AAASM-6301: gVisor, Firecracker and Apple Containerization are
        /// evaluation spikes (AAASM-6168/6169/6170), not backends. Naming one
        /// must refuse in the same words as any unknown id, listing exactly the
        /// compiled-in backends, and must never resolve to a backend -- under
        /// either `--isolation process` or `--isolation auto`. The control is
        /// the compiled-in id, which must still resolve past this arm.
        #[test]
        fn evaluation_spike_backend_ids_are_refused_and_never_selected() {
            let resolution = not_required_resolution();
            let compiled_in = [
                aa_isolation_sandlock::BACKEND_ID,
                aa_isolation_native::BACKEND_ID,
                aa_isolation_macos_vm::BACKEND_ID,
            ];
            for spike in [
                "gvisor",
                "runsc",
                "firecracker",
                "apple-containerization",
                "containerization",
            ] {
                for intent in [
                    super::super::IsolationIntent::Process,
                    super::super::IsolationIntent::Auto,
                ] {
                    let mut args = args_with_intent(intent);
                    args.isolation_backend = Some(spike.to_string());

                    let error = match RunPlanner::resolve_isolation(&args, PlanPosture::Launch, &resolution) {
                        Ok(_) => panic!("`{spike}` under {intent:?} must refuse, not resolve to a backend"),
                        Err(e) => e.to_string(),
                    };
                    assert!(
                        error.contains(&format!("--isolation-backend {spike} names no backend this build has")),
                        "{spike}/{intent:?}: {error}"
                    );
                    for id in compiled_in {
                        assert!(
                            error.contains(&format!("`{id}`")),
                            "{spike}: refusal omits `{id}`: {error}"
                        );
                    }

                    let preview = RunPlanner::resolve_isolation(&args, PlanPosture::Preview, &resolution)
                        .expect("a preview reports the refusal without erroring");
                    assert!(preview.backend.is_none(), "{spike}/{intent:?} resolved to a backend");
                    assert!(preview.absent.is_some(), "{spike}/{intent:?} left no recorded reason");
                }
            }

            // Control: a compiled-in id is NOT refused by that arm, so the
            // assertions above are specific to unknown ids and not to every
            // `--isolation-backend` value.
            for id in compiled_in {
                let mut args = args_with_intent(super::super::IsolationIntent::Process);
                args.isolation_backend = Some(id.to_string());
                let plan = RunPlanner::resolve_isolation(&args, PlanPosture::Preview, &resolution)
                    .expect("a preview never errors");
                // On a host that cannot run the backend the plan is still
                // absent, but for the backend's own reason, never the
                // "no backend answers to the id" arm the spike ids hit.
                let reason = plan.absent.clone().unwrap_or_default();
                assert!(
                    plan.backend.is_some() || !reason.contains("no backend answers to the id"),
                    "compiled-in backend `{id}` was refused as an unknown id: {reason}"
                );
            }
        }

        /// Drives `auto_select_with` with an injected consultation that records
        /// the id of every candidate the walk asks about and selects the one at
        /// `select_at` (or declines them all). Host-independent: no real backend
        /// is probed, so the recorded order is a property of the walk alone.
        fn consulted_order(select_at: Option<usize>) -> (Vec<String>, IsolationPlan) {
            let resolution = run_policy::classify(
                Path::new("/auto-walk-injected.yaml"),
                "apiVersion: agent-assembly/v1\nkind: Policy\nmetadata:\n  name: auto-walk-injected\nspec:\n  tools:\n    bash:\n      allow: true\n  \
                 filesystem:\n    read:\n      allow:\n        - /workspace\n",
            );
            let lowering = resolution
                .canonical()
                .map(|document| aa_isolation::lower_policy(document, &aa_isolation::LoweringOptions::strict()));
            let mut order = Vec::new();
            let plan = auto_select_with(
                &lowering,
                PlanPosture::Preview,
                Vec::new(),
                ResolvedAuthority::default(),
                |id, _probe, _requirements| {
                    let record = |verdict| aa_isolation::ConsideredBackend {
                        id: id.to_string(),
                        verdict,
                        detail: "injected".to_string(),
                        unmet_domains: Vec::new(),
                    };
                    let index = order.len();
                    order.push(id.to_string());
                    if select_at == Some(index) {
                        Consulted::Selected(
                            record(aa_isolation::CandidateVerdict::Selected),
                            Box::new(SelectedBackend::Sandlock(
                                aa_isolation_sandlock::SandlockBackend::discover(),
                            )),
                        )
                    } else {
                        Consulted::Declined(record(aa_isolation::CandidateVerdict::RejectedUnavailable))
                    }
                },
            )
            .expect("a preview never errors");
            (order, plan)
        }

        /// AAASM-6301: the order `auto_select_with` CONSULTS candidates in is
        /// `AUTO_WALK_ORDER` on every host. Unlike the real-backend test below,
        /// this does not depend on which backends the host declines, so a swapped
        /// literal inside the walk cannot hide behind an early Sandlock selection.
        #[test]
        fn auto_walk_consults_candidates_in_auto_walk_order_when_all_decline() {
            let (consulted, plan) = consulted_order(None);
            assert_eq!(consulted, AUTO_WALK_ORDER, "the walk consulted candidates out of order");
            assert!(
                plan.backend.is_none(),
                "every candidate declined, so none may be selected"
            );
            let recorded: Vec<_> = plan
                .selection
                .expect("selection recorded")
                .considered
                .into_iter()
                .map(|c| c.id)
                .collect();
            assert_eq!(
                recorded, AUTO_WALK_ORDER,
                "considered records disagree with the consultation order"
            );
        }

        #[test]
        fn auto_walk_stops_at_first_available_and_never_consults_later_candidates() {
            let (consulted, plan) = consulted_order(Some(0));
            assert_eq!(
                consulted,
                AUTO_WALK_ORDER[..1],
                "later candidates were consulted after the first won"
            );
            assert!(plan.backend.is_some());
        }

        #[test]
        fn auto_walk_stops_at_a_middle_winner() {
            let (consulted, plan) = consulted_order(Some(1));
            assert_eq!(
                consulted,
                AUTO_WALK_ORDER[..2],
                "walk must consult 0 and 1 only, in order"
            );
            let verdicts: Vec<_> = plan
                .selection
                .expect("selection recorded")
                .considered
                .into_iter()
                .map(|c| c.verdict)
                .collect();
            assert_eq!(
                verdicts,
                [
                    aa_isolation::CandidateVerdict::RejectedUnavailable,
                    aa_isolation::CandidateVerdict::Selected
                ]
            );
        }

        /// Lower-cased words of `unit` joined by single spaces and padded with
        /// spaces, so a phrase is matched as whole words. Punctuation and line
        /// wraps are dropped but hyphens are kept (`production-ready`,
        /// `not\nshipped`).
        fn normalize_prose(unit: &str) -> String {
            format!(
                " {} ",
                unit.to_lowercase()
                    .split(|c: char| !(c.is_alphanumeric() || c == '-'))
                    .filter(|w| !w.is_empty())
                    .collect::<Vec<_>>()
                    .join(" ")
            )
        }

        /// Does `unit` talk about the macOS VM backend, under any of its names?
        ///
        /// Words are split on EVERY non-alphanumeric character, so `macos-vm`,
        /// `Apple-silicon` and `Virtualization.framework` tokenise exactly like
        /// their spaced spellings. The backend id is taken from the crate, not
        /// retyped. "Apple Silicon" and "Virtualization.framework" name the
        /// backend only when a `backend`/`vm` word sits within
        /// `NAME_PROXIMITY` words of them, in either order, so unrelated prose
        /// about Apple Silicon hosts is not swept in.
        fn names_macos_vm_backend(unit: &str) -> bool {
            const NAME_PROXIMITY: usize = 3;
            let lowered = unit.to_lowercase();
            let words: Vec<&str> = lowered
                .split(|c: char| !c.is_alphanumeric())
                .filter(|w| !w.is_empty())
                .collect();
            let id_words: Vec<&str> = aa_isolation_macos_vm::BACKEND_ID.split('-').collect();
            let phrase_at = |i: usize, phrase: &[&str]| words.get(i..i + phrase.len()) == Some(phrase);
            let near_head = |start: usize, len: usize| {
                let lo = start.saturating_sub(NAME_PROXIMITY);
                let hi = (start + len + NAME_PROXIMITY).min(words.len());
                words[lo..hi].iter().any(|w| matches!(*w, "backend" | "vm"))
            };
            (0..words.len()).any(|i| {
                phrase_at(i, &id_words)
                    || phrase_at(i, &["macos", "vm"])
                    || (phrase_at(i, &["apple", "silicon"]) && near_head(i, 2))
                    || (phrase_at(i, &["virtualization", "framework"]) && near_head(i, 2))
            })
        }

        /// AAASM-6301: the maturity guard recognises every spelling of the macOS VM
        /// backend's name (positive controls) and leaves unrelated prose alone
        /// (negative controls). Without this, a claim worded "the Apple-silicon
        /// backend ships" would skip the guard entirely.
        #[test]
        fn macos_vm_subject_detection_covers_name_variants_without_flagging_unrelated_prose() {
            for flagged in [
                "The macOS VM backend is production-ready.",
                "The macos-vm backend is production-ready.",
                "The aasm-macos-vm backend ships.",
                "The Apple Silicon backend ships.",
                "The Apple-silicon backend ships.",
                "The APPLE SILICON backend is generally available.",
                "The Apple Silicon VM is fully supported.",
                "The Virtualization.framework backend is production-ready.",
                "The Virtualization framework backend ships.",
                "Our VM backend on Apple Silicon is generally available.",
                "The VM backend on Apple-Silicon ships",
                "Apple's Virtualization.framework VM ships",
            ] {
                assert!(names_macos_vm_backend(flagged), "variant not recognised: {flagged}");
            }
            for ignored in [
                "The Python SDK ships universal wheels and runs natively on Apple Silicon.",
                "Build the CLI on an Apple Silicon laptop; the release ships a signed binary.",
                "Sandlock is the production-ready backend on Linux.",
                "The Virtualization of the build farm is generally available.",
                "The framework ships with Apple Silicon support in the node SDK.",
            ] {
                assert!(!names_macos_vm_backend(ignored), "unrelated prose flagged: {ignored}");
            }
        }

        /// AAASM-6301: the id a backend advertises (what plan and status output
        /// print), the id the walk consults, and the id the operator docs name are
        /// one string per backend, taken from each crate's `BACKEND_ID`.
        #[test]
        fn backend_ids_agree_across_walk_identity_and_docs() {
            let docs = std::fs::read_to_string(
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../docs/src/security/execution-isolation.md"),
            )
            .expect("execution-isolation.md readable");
            for id in AUTO_WALK_ORDER {
                let (Consulted::Declined(record) | Consulted::Selected(record, _)) =
                    consult_backend(id, &probe_for_id_check(), &aa_isolation::RuntimeRequirements::new());
                assert_eq!(record.id, id, "the backend discovered for `{id}` advertises another id");
                assert!(
                    docs.contains(&format!("`{id}`")),
                    "execution-isolation.md never names the backend id `{id}`"
                );
            }
        }

        fn probe_for_id_check() -> ExecutionSpec {
            ExecutionSpec::new("probe", IdentityRef::root("probe"))
        }

        /// AAASM-6301: `--isolation auto` walks all three compiled-in backends,
        /// `aasm-macos-vm` included, on every host. Several docs once said the
        /// macOS VM backend is "not selected by `auto`"; this pins the behavior
        /// those sentences describe. The policy must lower a filesystem
        /// requirement, or `auto_select` short-circuits to Sandlock without
        /// walking anything and proves nothing. The walk is lazy: on a host
        /// where an earlier candidate is `Selected` (e.g. Linux CI with
        /// Sandlock), the macos-vm assertion below is SKIPPED, so the
        /// "macOS VM is reached" claim is only exercised where both Linux
        /// backends decline (e.g. a macOS host).
        #[test]
        fn auto_selection_considers_every_compiled_in_backend_including_macos_vm() {
            let resolution = run_policy::classify(
                Path::new("/auto-walk.yaml"),
                "apiVersion: agent-assembly/v1\nkind: Policy\nmetadata:\n  name: auto-walk\nspec:\n  tools:\n    bash:\n      allow: true\n  \
                 filesystem:\n    read:\n      allow:\n        - /workspace\n    write:\n      allow:\n        - /workspace/build\n",
            );
            let args = args_with_intent(super::super::IsolationIntent::Auto);
            let plan = RunPlanner::resolve_isolation(&args, PlanPosture::Preview, &resolution)
                .expect("a preview never errors");
            let selection = plan
                .selection
                .expect("a policy with a filesystem requirement makes auto walk the candidate list");
            let walked: Vec<String> = selection.considered.iter().map(|c| c.id.to_string()).collect();
            assert!(
                walked.len() <= 3 && walked.contains(&aa_isolation_sandlock::BACKEND_ID.to_string()),
                "unexpected walk: {walked:?}"
            );
            // Pins "auto selection is unchanged": the walk is always an in-order
            // prefix of sandlock, aasm-native, aasm-macos-vm, so the Experimental
            // backend can never be promoted ahead of a Linux one.
            // The full order is pinned from the shared constant, so it holds on
            // every host, not just those where the lazy walk reaches all three.
            let order = AUTO_WALK_ORDER;
            assert_eq!(
                order,
                [
                    aa_isolation_sandlock::BACKEND_ID,
                    aa_isolation_native::BACKEND_ID,
                    aa_isolation_macos_vm::BACKEND_ID,
                ],
                "the auto walk order changed: the Experimental macOS VM backend must never be promoted ahead of a Linux one"
            );
            assert!(
                walked
                    .iter()
                    .map(String::as_str)
                    .eq(order[..walked.len()].iter().copied()),
                "auto no longer walks sandlock, aasm-native, aasm-macos-vm in that order: {walked:?}"
            );
            // On a host where an earlier candidate is eligible the walk stops
            // early (it is lazy), so assert the ORDER-preserving prefix property
            // and that macos-vm is reached whenever both Linux backends declined.
            let linux_declined = selection
                .considered
                .iter()
                .filter(|c| c.id != aa_isolation_macos_vm::BACKEND_ID)
                .all(|c| !matches!(c.verdict, aa_isolation::CandidateVerdict::Selected));
            if linux_declined {
                assert!(
                    walked.contains(&aa_isolation_macos_vm::BACKEND_ID.to_string()),
                    "both Linux backends declined yet auto never considered aasm-macos-vm: {walked:?}"
                );
            }
        }

        /// AAASM-6301: the evaluation spikes are not backends, so no surface an
        /// operator reads may name one as if it were available. Scanned: the
        /// README, every `.md/.json/.toml/.yml/.yaml` under `docs/src` and
        /// `metadata`, and every `.rs` under `aa-cli/src` except this file
        /// (whose token list would match itself). The only places allowed to
        /// name a spike are the ADR and spike write-ups that exist to say it
        /// is not a backend. An unreadable file FAILS the test, and each
        /// scanned root has its own positive control (a token that must be
        /// found there), so an empty result is a measurement and not a broken
        /// walk.
        #[test]
        fn no_operator_facing_surface_names_an_evaluation_spike_backend() {
            use std::path::{Path, PathBuf};

            const TOKENS: [&str; 4] = ["gvisor", "runsc", "firecracker", "containerization"];
            const ALLOWED_PREFIXES: [&str; 3] = [
                "docs/src/adr/0035-",
                "docs/src/research/AAASM-616",
                "docs/src/SUMMARY.md",
            ];

            fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
                let entries = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{} unreadable: {e}", dir.display()));
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        walk(&path, out);
                    } else if matches!(
                        path.extension().and_then(|e| e.to_str()),
                        Some("md" | "json" | "toml" | "yml" | "yaml")
                    ) {
                        out.push(path);
                    }
                }
            }

            fn walk_rs(dir: &Path, out: &mut Vec<PathBuf>) {
                let entries = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{} unreadable: {e}", dir.display()));
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        walk_rs(&path, out);
                    } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                        out.push(path);
                    }
                }
            }

            let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
            let mut files = vec![root.join("README.md")];
            walk(&root.join("docs/src"), &mut files);
            walk(&root.join("metadata"), &mut files);
            let mut sources = Vec::new();
            walk_rs(&root.join("aa-cli/src"), &mut sources);
            files.extend(sources);

            let mut offenders = Vec::new();
            // (relative path suffix, token that must be found in it)
            let mut controls: Vec<(&str, &str, bool)> = vec![
                ("docs/src/adr/0035-", "gvisor", false),
                ("README.md", "assembly", false),
                ("metadata/isolation-backends.json", "sandlock", false),
                ("aa-cli/src/commands/execution_receipt/host.rs", "sandlock", false),
            ];
            for file in &files {
                let relative = file.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
                if relative == "aa-cli/src/commands/run.rs" {
                    continue;
                }
                let text = std::fs::read_to_string(file)
                    .unwrap_or_else(|e| panic!("{relative} could not be read, so it was not scanned: {e}"));
                let lower = text.to_lowercase();
                for (prefix, token, found) in controls.iter_mut() {
                    if relative.starts_with(*prefix) && lower.contains(*token) {
                        *found = true;
                    }
                }
                let allowed = ALLOWED_PREFIXES.iter().any(|p| relative.starts_with(p));
                if !allowed {
                    for token in TOKENS {
                        if lower.contains(token) {
                            offenders.push(format!("{relative} names `{token}`"));
                        }
                    }
                }
            }
            for (prefix, token, found) in &controls {
                assert!(
                    *found,
                    "positive control failed: nothing under `{prefix}` was read containing `{token}`, so the scan of that root proves nothing"
                );
            }
            assert!(
                offenders.is_empty(),
                "an operator-facing surface names an evaluation spike as if it were a backend: {offenders:#?}"
            );

            // The count the support matrix leads with must track the compiled-in set.
            let matrix = std::fs::read_to_string(root.join("docs/src/security/execution-isolation.md")).unwrap();
            assert!(
                matrix.contains("**Three execution-isolation backends are compiled in today.**"),
                "the support matrix no longer states the compiled-in backend count (3: sandlock, aasm-native, \
                 aasm-macos-vm); update the doc and this test together"
            );
        }

        /// AAASM-6301 (founder decision 2026-10-11): `aasm-macos-vm` is
        /// Experimental. Maturity is a separate axis from capability and from
        /// availability, so this ties the three places that state it to one
        /// another and to the backend's real availability: the metadata
        /// record, the docs that an operator reads (support-matrix section,
        /// release notes, CHANGELOG, compatibility), and `discover()` --
        /// which must NOT report the backend ready while its operator-supplied
        /// substrate is missing. Mutating any one of them turns this red.
        #[test]
        fn macos_vm_maturity_is_experimental_in_metadata_docs_and_availability() {
            use std::path::Path;

            let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
            let read =
                |rel: &str| std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("{rel} unreadable: {e}"));

            // 1. Metadata: the recorded maturity.
            let metadata: serde_json::Value = serde_json::from_str(&read("metadata/isolation-backends.json")).unwrap();
            assert_eq!(
                metadata["backend_maturity"][aa_isolation_macos_vm::BACKEND_ID],
                "experimental",
                "metadata/isolation-backends.json no longer records {} as experimental",
                aa_isolation_macos_vm::BACKEND_ID
            );

            // 2. ADR 0035 section 4 still defines the tier the metadata cites.
            assert!(
                read("docs/src/adr/0035-agent-execution-isolation-and-pluggable-enforcement-backends.md")
                    .contains("***Experimental***"),
                "ADR 0035 no longer defines the Experimental tier"
            );

            // 3. Docs an operator reads must say Experimental and must not
            //    say the macOS VM backend simply "ships".
            let iso = read("docs/src/security/execution-isolation.md");
            let vm_section = iso
                .split("### macOS VM runtime prerequisites")
                .nth(1)
                .expect("macOS VM section exists")
                .split("\n## ")
                .next()
                .unwrap();
            assert!(
                vm_section.contains("**Maturity: Experimental**"),
                "execution-isolation.md's macOS VM section no longer states the maturity"
            );
            // Each document that states the macOS VM backend's status must
            // (a) call it Experimental, (b) pin the two facts that qualify it,
            // and (c) carry no paragraph about the macOS VM backend that
            // claims production support, default availability or shipping.
            // A tagged release's ORIGINAL wording ("Three backends ship") may
            // stay only beside the dated erratum.
            const ERRATUM: &str = "Corrected 2026-10-11 (AAASM-6301)";
            let forbidden = [
                "supported for production",
                "production-ready",
                "production ready",
                "production-grade",
                "production quality",
                "production-quality",
                "production use",
                "recommended for production",
                "available by default",
                "generally available",
                "fully supported",
                "is stable",
                "is ga",
                "ga release",
                "general availability",
                "ci-tested",
                "ships",
                "is shipped",
                "are shipped",
                "shipped in",
                "shipped with",
                "shipped as",
                "ship and",
                "ship in",
            ];
            // Negated uses are the truthful wording this test exists to protect.
            let allowed_negations = [
                "not validated for production use", // ADR 0035's own definition
                "not shipped in any release",
                "not shipped",
                "unshipped",
                "does not ship",
                // A conditional about a future artifact, not a claim about today.
                "ships through any aasm channel",
            ];
            // Every paragraph, list item and table row about the macOS VM
            // backend is its own unit, so one cannot hide behind another.
            // Returns how many units were judged (a positive control: a scan
            // that judged nothing proves nothing).
            let judge = |rel: &str, text: &str| -> usize {
                let mut judged_units = 0;
                for unit in text.replace("\n- ", "\n\n- ").replace("\n|", "\n\n|").split("\n\n") {
                    let mut p = normalize_prose(unit);
                    if !names_macos_vm_backend(unit) {
                        continue;
                    }
                    judged_units += 1;
                    for ok in allowed_negations {
                        p = p.replace(&format!(" {ok} "), " ");
                    }
                    for bad in forbidden {
                        assert!(
                            !p.contains(&format!(" {bad} ")),
                            "{rel}: a macOS VM unit contains `{bad}`: {unit}"
                        );
                    }
                }
                judged_units
            };
            let scoped = |rel: &str, text: &str| {
                let lower = text.to_lowercase();
                assert!(
                    lower.contains("experimental"),
                    "{rel} does not describe the macOS VM backend as Experimental"
                );
                assert!(lower.contains("no ci lane"), "{rel} no longer pins `no CI lane`");
                assert!(
                    ["operator-supplied", "operator-built", "operator supplies"]
                        .iter()
                        .any(|f| lower.contains(f)),
                    "{rel} no longer pins that the guest kernel/rootfs are operator-supplied"
                );
                assert!(judge(rel, text) > 0, "{rel}: no macOS VM unit was judged");
            };
            // The whole of the support matrix and the requirements page, not
            // just one section: the lead paragraph and the platform rows are
            // the most operator-visible statements, and each must itself say
            // Experimental (a positive requirement, not only a blacklist).
            assert!(
                judge("execution-isolation.md", &iso) > 0,
                "execution-isolation.md: nothing judged"
            );
            let requirements = read("docs/src/quick-start/requirements.md");
            assert!(
                judge("requirements.md", &requirements) > 0,
                "requirements.md: nothing judged"
            );
            let unit_starting = |text: &str, prefix: &str| -> String {
                text.replace("\n|", "\n\n|")
                    .replace("\n- ", "\n\n- ")
                    .split("\n\n")
                    .find(|u| u.trim_start().starts_with(prefix))
                    .unwrap_or_else(|| panic!("no unit starting with `{prefix}`"))
                    .to_lowercase()
            };
            let changelog = read("CHANGELOG.md");
            for (rel, text, prefix, needle) in [
                (
                    "execution-isolation.md",
                    &iso,
                    "**Three execution-isolation backends are compiled in today.**",
                    "experimental",
                ),
                (
                    "execution-isolation.md",
                    &iso,
                    "| **macOS (Apple Silicon)**",
                    "experimental",
                ),
                (
                    "requirements.md",
                    &requirements,
                    "| macOS (Apple Silicon)",
                    "experimental",
                ),
                // The bullet's own heading carries the label, not only the erratum above it.
                ("CHANGELOG.md", &changelog, "- **macOS VM backend", "(experimental)"),
            ] {
                assert!(
                    unit_starting(text, prefix).contains(needle),
                    "{rel}: the unit starting `{prefix}` does not say `{needle}`"
                );
            }
            scoped("execution-isolation.md macOS VM section", vm_section);
            for rel in [
                "docs/release/v0.0.1-rc.7.md",
                "CHANGELOG.md",
                "docs/src/compatibility.md",
            ] {
                let text = read(rel);
                if rel != "docs/src/compatibility.md" {
                    assert!(text.contains(ERRATUM), "{rel} lost its dated macOS VM erratum");
                }
                // Original (tagged) wording is allowed to remain; scan the text
                // with it removed so only NEW claims are judged.
                let judged = text.replace("Three backends ship", "Three backends [original wording]");
                if rel == "CHANGELOG.md" {
                    // Only the rc.7 programme section is about this backend.
                    let start = judged
                        .find("### Execution isolation programme")
                        .expect("rc.7 programme section");
                    let section = &judged[start..];
                    let end = section[10..].find("\n### ").map(|i| i + 10).unwrap_or(section.len());
                    scoped(rel, &section[..end]);
                } else {
                    scoped(rel, &judged);
                }
            }

            // 4. Availability: with the operator-supplied substrate missing
            //    the backend is Unavailable, never ready. Skipped only on a
            //    host that really has all three variables set.
            let substrate = [
                "AA_ISOLATION_MACOS_VM_HELPER",
                "AA_ISOLATION_MACOS_VM_KERNEL",
                "AA_ISOLATION_MACOS_VM_ROOTFS",
            ];
            if substrate.iter().any(|v| std::env::var_os(v).is_none()) {
                let backend = aa_isolation_macos_vm::MacosVmBackend::discover();
                assert!(
                    !backend.capabilities().availability().is_available(),
                    "an Experimental backend with no substrate must report Unavailable"
                );
            }
        }

        /// The other half of the control: under `Preview`, the same
        /// contradiction warns and carries on (exactly as the pre-existing
        /// `--isolation-backend` contradiction check does) rather than
        /// refusing — a preview that aborted outright could not report what
        /// a live run would do.
        #[test]
        fn isolation_none_warns_but_does_not_refuse_a_broker_required_policy_under_preview() {
            let resolution = broker_required_resolution();
            let args = args_with_intent(super::super::IsolationIntent::None);

            let plan = RunPlanner::resolve_isolation(&args, PlanPosture::Preview, &resolution)
                .expect("a preview must report the refusal and carry on, not error");
            assert_eq!(plan.authority.egress, EgressContract::broker_required());
        }
    }

    /// AAASM-6348 -- the `--isolation none` arm of `resolve_boundary` applies
    /// the credential gate when the plan's contract is `broker_required`.
    ///
    /// Every negative case below differs from the positive case
    /// (`a_fully_satisfied_broker_required_launch_is_admitted_unconfined`) by
    /// exactly one knob, and the same knob under a `not_required` contract is
    /// admitted, so each refusal is the POLICY's credential contract rejecting
    /// the launch -- not a missing backend (there is never a backend on this
    /// path) and not a harness that refuses everything.
    ///
    /// The broker report is read from the process environment by
    /// `report_for_launch`, so every test holds `env_guard` and restores what
    /// it set. Only env var NAMES and a placeholder host list are used; no
    /// credential value is read or formatted.
    #[cfg(test)]
    mod credential_none_arm_tests {
        use super::*;
        use aa_isolation::credential_broker::{BrokerageMode, BrokeredService, CredentialBrokerReport};
        use aa_isolation::{CredentialRefusal, FailurePosture};

        const BROKERED_NAME: &str = "ANTHROPIC_API_KEY";
        const ENV_KEYS: [&str; 4] = [
            "AA_PROXY_PROVIDER_KEYS",
            "AA_PROXY_NETWORK_FAIL_OPEN",
            "AA_PROXY_LLM_ONLY",
            "AA_PROXY_MITM_HOSTS",
        ];

        /// Sets the proxy env the broker report reads and restores the prior
        /// values on drop.
        struct EnvRestore(Vec<(&'static str, Option<std::ffi::OsString>)>);

        impl EnvRestore {
            fn apply(provider_keys: Option<&str>, fail_open: bool) -> Self {
                let prior = ENV_KEYS.iter().map(|k| (*k, std::env::var_os(k))).collect();
                for key in ENV_KEYS {
                    std::env::remove_var(key);
                }
                if let Some(keys) = provider_keys {
                    std::env::set_var("AA_PROXY_PROVIDER_KEYS", keys);
                }
                if fail_open {
                    std::env::set_var("AA_PROXY_NETWORK_FAIL_OPEN", "1");
                }
                Self(prior)
            }
        }

        impl Drop for EnvRestore {
            fn drop(&mut self) {
                for (key, value) in self.0.drain(..) {
                    match value {
                        Some(v) => std::env::set_var(key, v),
                        None => std::env::remove_var(key),
                    }
                }
            }
        }

        /// One launch's worth of variables. `Default` is the fully satisfied
        /// launch; each test moves one field.
        struct Scenario {
            contract: CredentialContract,
            endpoint: Option<&'static str>,
            provider_keys: Option<&'static str>,
            fail_open: bool,
            credential_lease: bool,
            leaked_name: bool,
        }

        impl Default for Scenario {
            fn default() -> Self {
                Self {
                    contract: CredentialContract::broker_required(),
                    endpoint: Some("127.0.0.1:9"),
                    provider_keys: Some("api.anthropic.com=placeholder"),
                    fail_open: false,
                    credential_lease: true,
                    leaked_name: false,
                }
            }
        }

        fn credential_lease() -> AuthoredLease {
            AuthoredLease {
                domain: CapabilityDomain::Credential,
                scope: RequirementScope::Whole,
                max_count: None,
                ttl_seconds: Some(3_600),
                delegable: false,
                issuer: Some("issuer".to_string()),
                policy_rule: None,
                approval_ref: None,
                reason: "test fixture: credential none arm".to_string(),
            }
        }

        fn none_args() -> RunArgs {
            RunArgs {
                tool: "claude".to_string(),
                tool_args: vec![],
                // Pinned: a lease's subject must equal the launch identity.
                agent_id: Some("agent-under-test".to_string()),
                team_id: None,
                root_agent: None,
                governance_level: None,
                no_proxy: false,
                policy: None,
                workdir: None,
                workspace_tx: false,
                workspace_tx_exclude: vec![],
                workspace_tx_protect: vec![],
                workspace_tx_approve: false,
                dry_run: false,
                enforcement_mode: None,
                observe: false,
                isolation: super::super::IsolationIntent::None,
                isolation_backend: None,
                max_memory_bytes: None,
                max_pids: None,
                max_open_files: None,
                max_file_size_bytes: None,
                max_wall_clock_seconds: None,
                max_cpu_seconds: None,
            }
        }

        fn identity_and_handle() -> (IdentityPlan, RegistrationHandle) {
            let args = none_args();
            let identity = IdentityPlan::of(&args);
            let handle = identity.preview_handle();
            (identity, handle)
        }

        fn none_plan(scenario: &Scenario) -> IsolationPlan {
            let policy = aa_security::policy::PolicyDocument::default();
            IsolationPlan {
                lowering: Some(aa_isolation::lower_policy(
                    &policy,
                    &aa_isolation::LoweringOptions::strict(),
                )),
                backend: None,
                absent: Some("no backend: --isolation none".to_string()),
                authority: ResolvedAuthority {
                    lease_grants: if scenario.credential_lease {
                        vec![credential_lease()]
                    } else {
                        vec![]
                    },
                    credential_contract: scenario.contract.clone(),
                    ..Default::default()
                },
                ..Default::default()
            }
        }

        fn posture(leaked: bool) -> CredentialPosture {
            CredentialPosture {
                removed: if leaked {
                    vec![]
                } else {
                    vec![BROKERED_NAME.to_string()]
                },
                delegated: vec![],
                ambient_unremoved: if leaked {
                    vec![BROKERED_NAME.to_string()]
                } else {
                    vec![]
                },
            }
        }

        fn run(scenario: &Scenario, command: &std::process::Command) -> Boundary {
            let _guard = crate::test_support::env_guard();
            let _env = EnvRestore::apply(scenario.provider_keys, scenario.fail_open);
            let (identity, handle) = identity_and_handle();
            let network = NetworkPlan {
                endpoint: scenario.endpoint.map(str::to_string),
                no_proxy: false,
            };
            let mut plan = none_plan(scenario);
            let child_env = std::collections::BTreeMap::new();
            let (_, _, boundary) = plan.resolve_boundary(
                &identity,
                &handle,
                command,
                &child_env,
                posture(scenario.leaked_name),
                &network,
            );
            boundary
        }

        fn launch(scenario: &Scenario) -> Boundary {
            run(scenario, &std::process::Command::new("echo"))
        }

        fn describe(boundary: &Boundary) -> String {
            match boundary {
                Boundary::Absent => "Absent (launch proceeds unconfined)".to_string(),
                Boundary::Refused(detail) => format!("Refused: {detail}"),
                _ => "another boundary".to_string(),
            }
        }

        fn refusal_text(boundary: &Boundary) -> Option<&str> {
            match boundary {
                Boundary::Refused(detail) => Some(detail.as_str()),
                _ => None,
            }
        }

        /// Asserts `scenario` is refused for exactly `reason`, and that the
        /// same scenario under `not_required` is admitted.
        fn assert_policy_refuses(scenario: Scenario, reason: CredentialRefusal) {
            let refused = launch(&scenario);
            let detail = refusal_text(&refused)
                .unwrap_or_else(|| panic!("expected a refusal for `{reason}`, got {}", describe(&refused)));
            assert!(
                detail.contains("credentials: posture: broker_required"),
                "the refusal must name the policy statement that caused it: {detail}"
            );
            assert!(
                detail.contains(&reason.to_string()),
                "refused, but not for `{reason}`: {detail}"
            );
            let control = launch(&Scenario {
                contract: CredentialContract::not_required(),
                ..scenario
            });
            assert!(
                matches!(control, Boundary::Absent),
                "control: the identical launch under a not_required contract must be admitted, so the \
                 refusal above is the credential contract's and not the harness's: {}",
                describe(&control)
            );
        }

        /// The supported positive path: every fact the gate checks holds, so
        /// the unconfined launch proceeds.
        #[test]
        fn a_fully_satisfied_broker_required_launch_is_admitted_unconfined() {
            let boundary = launch(&Scenario::default());
            assert!(matches!(boundary, Boundary::Absent), "{}", describe(&boundary));
        }

        #[test]
        fn no_broker_endpoint_is_refused_by_the_policy() {
            assert_policy_refuses(
                Scenario {
                    endpoint: None,
                    ..Default::default()
                },
                CredentialRefusal::BrokerRequiredButUnavailable {
                    reason: "no governed egress endpoint is bound for this launch".to_string(),
                },
            );
        }

        #[test]
        fn a_fail_open_broker_is_refused_by_the_policy() {
            assert_policy_refuses(
                Scenario {
                    fail_open: true,
                    ..Default::default()
                },
                CredentialRefusal::BrokerRequiredButFailsOpen {
                    posture: FailurePosture::FailOpen,
                },
            );
        }

        #[test]
        fn a_broker_covering_no_service_is_refused_by_the_policy() {
            assert_policy_refuses(
                Scenario {
                    provider_keys: None,
                    ..Default::default()
                },
                CredentialRefusal::NoServiceBrokered,
            );
        }

        #[test]
        fn a_brokered_name_still_reaching_the_child_is_refused_by_the_policy() {
            assert_policy_refuses(
                Scenario {
                    leaked_name: true,
                    ..Default::default()
                },
                CredentialRefusal::BrokeredCredentialStillReachesChild {
                    name: BROKERED_NAME.to_string(),
                    service: "api.anthropic.com".to_string(),
                },
            );
        }

        /// Brokerage alone is not authority: without an explicit credential
        /// lease the gate refuses, even with a healthy broker.
        #[test]
        fn a_broker_without_a_credential_lease_is_refused_by_the_policy() {
            assert_policy_refuses(
                Scenario {
                    credential_lease: false,
                    ..Default::default()
                },
                CredentialRefusal::NoCredentialGrant,
            );
        }

        /// An egress lease must not stand in for credential authority.
        #[test]
        fn an_egress_lease_does_not_supply_credential_authority() {
            let _guard = crate::test_support::env_guard();
            let _env = EnvRestore::apply(Some("api.anthropic.com=placeholder"), false);
            let scenario = Scenario::default();
            let mut plan = none_plan(&scenario);
            plan.authority.lease_grants = vec![AuthoredLease {
                domain: CapabilityDomain::NetworkEgress,
                ..credential_lease()
            }];
            let (identity, handle) = identity_and_handle();
            let network = NetworkPlan {
                endpoint: Some("127.0.0.1:9".to_string()),
                no_proxy: false,
            };
            let (_, _, boundary) = plan.resolve_boundary(
                &identity,
                &handle,
                &std::process::Command::new("echo"),
                &std::collections::BTreeMap::new(),
                posture(false),
                &network,
            );
            let detail = refusal_text(&boundary).unwrap_or_default();
            assert!(
                detail.contains(&CredentialRefusal::NoCredentialGrant.to_string()),
                "{}",
                describe(&boundary)
            );
        }

        /// A spec carrying the fixture credential lease, issued to
        /// `lease_subject` at `issued_at`, for a launch identified as
        /// `spec_agent`. Used to drive `unconfined_credential_refusal`'s
        /// `authority_gate` branch directly, since the live path always
        /// issues a matching, just-issued lease.
        fn leased_spec(spec_agent: &str, lease_subject: &str, issued_at: std::time::SystemTime) -> ExecutionSpec {
            let base = ExecutionSpec::new("echo", IdentityRef::root(spec_agent));
            lower_leases(
                &[credential_lease()],
                &LeaseIssuance {
                    subject: IdentityRef::root(lease_subject),
                    default_issuer: IdentityRef::root(DEFAULT_LEASE_ISSUER),
                    issued_at,
                    default_ttl_seconds: DEFAULT_LEASE_TTL_SECONDS,
                    id_prefix: "authority-gate-test".to_string(),
                },
            )
            .expect("fixture lease lowers")
            .into_iter()
            .fold(base, ExecutionSpec::with_lease)
        }

        fn healthy_broker() -> CredentialBrokerReport {
            CredentialBrokerReport::new(FailurePosture::FailClosed).with_service(BrokeredService {
                service: "api.anthropic.com".to_string(),
                env_names: vec![BROKERED_NAME.to_string()],
                mode: BrokerageMode::BrokerPerformsRequest {
                    mechanism_detail: "test fixture".to_string(),
                },
            })
        }

        /// The `authority_gate` half of the none arm: a `--max-*` ceiling
        /// lowers to a `Resource` requirement no lease covers, so a
        /// `broker_required` launch that otherwise satisfies every credential
        /// fact is refused for the Resource domain; under `not_required` the
        /// identical launch is admitted because no gate runs.
        #[test]
        fn a_max_ceiling_with_a_credential_lease_is_refused_by_the_authority_gate() {
            let run_with_ceiling = |contract: CredentialContract| {
                let scenario = Scenario {
                    contract,
                    ..Default::default()
                };
                let _guard = crate::test_support::env_guard();
                let _env = EnvRestore::apply(scenario.provider_keys, scenario.fail_open);
                let (identity, handle) = identity_and_handle();
                let mut plan = none_plan(&scenario);
                plan.resource_requirements = vec![ControlRequirement::prevent(CapabilityDomain::Resource)];
                let network = NetworkPlan {
                    endpoint: scenario.endpoint.map(str::to_string),
                    no_proxy: false,
                };
                plan.resolve_boundary(
                    &identity,
                    &handle,
                    &std::process::Command::new("echo"),
                    &std::collections::BTreeMap::new(),
                    posture(false),
                    &network,
                )
                .2
            };
            let refused = run_with_ceiling(CredentialContract::broker_required());
            let detail = refusal_text(&refused).unwrap_or_default();
            assert!(
                detail.contains("credentials: posture: broker_required") && detail.contains("resource"),
                "{}",
                describe(&refused)
            );
            let control = run_with_ceiling(CredentialContract::not_required());
            assert!(matches!(control, Boundary::Absent), "{}", describe(&control));
        }

        /// A lease past its TTL, or issued to a different subject than the
        /// launch, is refused by `authority_gate` before the credential gate
        /// runs; the same lease valid and matching is admitted.
        #[test]
        fn an_expired_or_mismatched_credential_lease_is_refused_by_the_authority_gate() {
            let scenario = Scenario::default();
            let plan = none_plan(&scenario);
            let now = std::time::SystemTime::now();
            let broker = healthy_broker();

            let valid = leased_spec("agent-a", "agent-a", now);
            assert_eq!(
                plan.unconfined_credential_refusal(&valid, now, &broker, &posture(false)),
                None,
                "control: a valid, matching lease must be admitted"
            );

            let expired_at = now + std::time::Duration::from_secs(DEFAULT_LEASE_TTL_SECONDS.max(3_600) + 3_600);
            let expired = plan.unconfined_credential_refusal(&valid, expired_at, &broker, &posture(false));
            assert!(expired.is_some(), "an expired lease must be refused");

            let mismatched = leased_spec("agent-a", "agent-b", now);
            let refusal = plan.unconfined_credential_refusal(&mismatched, now, &broker, &posture(false));
            assert!(refusal.is_some(), "a lease issued to another subject must be refused");
        }

        /// The no-lease refusal relies on the none-arm spec carrying no
        /// `Credential` requirement (see `unconfined_credential_refusal`).
        #[test]
        fn lowering_never_produces_a_credential_requirement() {
            let scenario = Scenario::default();
            let plan = none_plan(&scenario);
            let lowering = plan.lowering.as_ref().expect("fixture lowering");
            let carries_credential = match lowering.apply_to(ExecutionSpec::new("echo", IdentityRef::root("agent-a"))) {
                Ok(spec) => spec
                    .requirements()
                    .iter()
                    .any(|r| r.domain() == CapabilityDomain::Credential),
                Err(_) => false,
            };
            assert!(
                !carries_credential,
                "lowering must never produce a Credential requirement"
            );
        }

        /// `report_for_launch` never reports a raw fallback today, so the
        /// raw-fallback refusal is reached by handing the production helper
        /// the report such a broker would produce.
        #[test]
        fn a_raw_fallback_broker_is_refused_by_the_policy() {
            let (identity, handle) = identity_and_handle();
            let scenario = Scenario::default();
            let plan = none_plan(&scenario);
            let now = std::time::SystemTime::now();
            let spec = {
                let base = ExecutionSpec::new("echo", identity.identity_ref(&handle.agent_id));
                lower_leases(
                    &plan.authority.lease_grants,
                    &LeaseIssuance {
                        subject: identity.identity_ref(&handle.agent_id),
                        default_issuer: IdentityRef::root(DEFAULT_LEASE_ISSUER),
                        issued_at: now,
                        default_ttl_seconds: DEFAULT_LEASE_TTL_SECONDS,
                        id_prefix: "raw-fallback-test".to_string(),
                    },
                )
                .expect("fixture lease lowers")
                .into_iter()
                .fold(base, ExecutionSpec::with_lease)
            };
            let service = |mode| {
                CredentialBrokerReport::new(FailurePosture::FailClosed).with_service(BrokeredService {
                    service: "api.anthropic.com".to_string(),
                    env_names: vec![BROKERED_NAME.to_string()],
                    mode,
                })
            };
            let raw = service(BrokerageMode::RawInjectionFallback {
                justification: "test fixture".to_string(),
                tracked_by: None,
            });
            let refusal = plan
                .unconfined_credential_refusal(&spec, now, &raw, &posture(false))
                .expect("a raw fallback must be refused under the default contract");
            assert!(
                refusal.contains(
                    &CredentialRefusal::RawFallbackNotPermitted {
                        service: "api.anthropic.com".to_string()
                    }
                    .to_string()
                ),
                "{refusal}"
            );
            let control = service(BrokerageMode::BrokerPerformsRequest {
                mechanism_detail: "test fixture".to_string(),
            });
            assert_eq!(
                plan.unconfined_credential_refusal(&spec, now, &control, &posture(false)),
                None,
                "control: the same launch with a non-raw mode must be admitted"
            );
        }

        /// A launch the gate cannot describe must not slip past it.
        #[cfg(unix)]
        #[test]
        fn an_undescribable_launch_is_refused_under_broker_required_and_not_otherwise() {
            use std::os::unix::ffi::OsStrExt;
            let mut command = std::process::Command::new("echo");
            command.arg(std::ffi::OsStr::from_bytes(&[0x80]));

            let refused = run(&Scenario::default(), &command);
            assert!(
                refusal_text(&refused).is_some_and(|d| d.contains("broker_required")),
                "{}",
                describe(&refused)
            );
            let control = run(
                &Scenario {
                    contract: CredentialContract::not_required(),
                    ..Default::default()
                },
                &command,
            );
            assert!(matches!(control, Boundary::Absent), "{}", describe(&control));
        }

        /// The policy side end to end: a document whose only content is
        /// `credentials: broker_required` plus the explicit credential lease
        /// resolves through the real parse path into the contract and the
        /// lease, and the launch it describes is admitted; the identical
        /// document minus the lease is refused for exactly that reason.
        #[test]
        fn a_credentials_only_policy_admits_with_a_lease_and_refuses_without_one() {
            let with_lease = run_policy::classify(
                std::path::Path::new("/credentials-only-with-lease.yaml"),
                "credentials:\n  posture: broker_required\nauthority:\n  leases:\n    - domain: credential\n      \
                 scope: whole\n      reason: test\n",
            );
            let without_lease = run_policy::classify(
                std::path::Path::new("/credentials-only-without-lease.yaml"),
                "credentials:\n  posture: broker_required\n",
            );
            let boundary_for = |resolution: &run_policy::PolicyResolution| {
                let _guard = crate::test_support::env_guard();
                let _env = EnvRestore::apply(Some("api.anthropic.com=placeholder"), false);
                let mut plan = RunPlanner::resolve_isolation(&none_args(), PlanPosture::Launch, resolution)
                    .unwrap_or_else(|e| panic!("a credentials-only policy must plan under --isolation none: {e}"));
                assert_eq!(
                    plan.authority.credential_contract,
                    CredentialContract::broker_required()
                );
                let (identity, handle) = identity_and_handle();
                let network = NetworkPlan {
                    endpoint: Some("127.0.0.1:9".to_string()),
                    no_proxy: false,
                };
                plan.resolve_boundary(
                    &identity,
                    &handle,
                    &std::process::Command::new("echo"),
                    &std::collections::BTreeMap::new(),
                    posture(false),
                    &network,
                )
                .2
            };

            let admitted = boundary_for(&with_lease);
            assert!(matches!(admitted, Boundary::Absent), "{}", describe(&admitted));

            let refused = boundary_for(&without_lease);
            assert!(
                refusal_text(&refused).is_some_and(|d| d.contains(&CredentialRefusal::NoCredentialGrant.to_string())),
                "{}",
                describe(&refused)
            );
        }
    }

    /// AAASM-6277 — the authority collapse itself: `resolve_authority`'s
    /// lease wiring, the duplicate-domain/`max_count` preflight, the
    /// Owner-Decision-1 ancestry refusal, the `--max-*`/lease conflict, the
    /// Owner-Decision-2 coverage diagnostic, and an end-to-end hostname-
    /// egress launch that actually succeeds past the name-resolution gate.
    #[cfg(test)]
    mod authority_collapse_tests {
        use super::*;
        use aa_isolation::{EgressContract, EgressRefusal};

        fn expect_refusal(result: anyhow::Result<IsolationPlan>, msg: &str) -> anyhow::Error {
            match result {
                Err(e) => e,
                Ok(_) => panic!("{msg}"),
            }
        }

        fn base_args() -> RunArgs {
            RunArgs {
                tool: "claude".to_string(),
                tool_args: vec![],
                agent_id: None,
                team_id: None,
                root_agent: None,
                governance_level: None,
                no_proxy: false,
                policy: None,
                workdir: None,
                workspace_tx: false,
                workspace_tx_exclude: vec![],
                workspace_tx_protect: vec![],
                workspace_tx_approve: false,
                dry_run: false,
                enforcement_mode: None,
                observe: false,
                isolation: super::super::IsolationIntent::None,
                isolation_backend: None,
                max_memory_bytes: None,
                max_pids: None,
                max_open_files: None,
                max_file_size_bytes: None,
                max_wall_clock_seconds: None,
                max_cpu_seconds: None,
            }
        }

        fn resolution_with_leases(yaml_leases: &str) -> run_policy::PolicyResolution {
            run_policy::classify(
                std::path::Path::new("/authority-collapse-test.yaml"),
                &format!("tools:\n  bash:\n    allow: true\nauthority:\n  leases:\n{yaml_leases}"),
            )
        }

        fn plain_resolution() -> run_policy::PolicyResolution {
            run_policy::classify(
                std::path::Path::new("/authority-collapse-control.yaml"),
                "tools:\n  bash:\n    allow: true\n",
            )
        }

        /// AAASM-6273 (M2): a governed launch (leases held, or admitted by a governor) tags its tool
        /// with its own hop and overwrites an inherited tag; a launch that governs nothing removes an
        /// inherited one. Each arm has the opposite arm as its control.
        #[test]
        fn a_governed_launch_tags_its_tool_with_its_own_hop_and_an_ungoverned_one_scrubs_an_inherited_tag() {
            let name = run_supervisor::GOVERNED_HOP_ENV;
            let stale = || HashMap::from([(name.to_string(), "v1:1:2".to_string())]);
            let args = base_args();
            let with_leases =
                resolution_with_leases("    - domain: network_egress\n      scope: whole\n      reason: tag test\n");
            let holder = RunPlanner::resolve_isolation(&args, PlanPosture::Preview, &with_leases).expect("plan");
            let bare = RunPlanner::resolve_isolation(&args, PlanPosture::Preview, &plain_resolution()).expect("plan");
            let mut admitted =
                RunPlanner::resolve_isolation(&args, PlanPosture::Preview, &plain_resolution()).expect("plan");
            admitted.authority.handoff = Some(run_supervisor::Governor::Inherited(61));

            let own = format!("v1:{}:", std::process::id());
            for (label, plan) in [("tree root with leases", &holder), ("admitted descendant", &admitted)] {
                let mut env = stale();
                plan.tag_governed_hop(&mut env);
                assert!(env[name].starts_with(&own), "{label}: {}", env[name]);
                assert_ne!(env[name], "v1:1:2", "{label}: the parent's tag must be overwritten");
            }

            let mut env = stale();
            bare.tag_governed_hop(&mut env);
            assert!(
                !env.contains_key(name),
                "a launch that governs nothing scrubs the inherited tag"
            );
            let mut env = HashMap::new();
            bare.tag_governed_hop(&mut env);
            assert!(!env.contains_key(name), "and does not invent one");
        }

        /// A kernel that will not report any process's start marker.
        struct NoStartMarker;

        impl run_supervisor::Procs for NoStartMarker {
            fn parent_of(&self, _pid: u32) -> Option<u32> {
                None
            }
            fn start_marker(&self, _pid: u32) -> Option<u64> {
                None
            }
        }

        /// A kernel that reports one.
        struct FixedStartMarker;

        impl run_supervisor::Procs for FixedStartMarker {
            fn parent_of(&self, _pid: u32) -> Option<u32> {
                None
            }
            fn start_marker(&self, _pid: u32) -> Option<u64> {
                Some(7)
            }
        }

        /// AAASM-6484: a governed hop that cannot export its marker is refused rather than launched
        /// with the tripwire silently absent. The controls are the same plans with a kernel that can
        /// report the marker, and a launch that governs nothing, which neither needs nor is refused for one.
        #[test]
        fn a_governed_hop_that_cannot_export_its_marker_is_refused() {
            let args = base_args();
            let with_leases =
                resolution_with_leases("    - domain: network_egress\n      scope: whole\n      reason: tag test\n");
            let holder = RunPlanner::resolve_isolation(&args, PlanPosture::Preview, &with_leases).expect("plan");
            let bare = RunPlanner::resolve_isolation(&args, PlanPosture::Preview, &plain_resolution()).expect("plan");
            let mut admitted =
                RunPlanner::resolve_isolation(&args, PlanPosture::Preview, &plain_resolution()).expect("plan");
            admitted.authority.handoff = Some(run_supervisor::Governor::Inherited(61));

            for (label, plan) in [("tree root with leases", &holder), ("admitted descendant", &admitted)] {
                let reason = plan
                    .hop_marker_refusal(&NoStartMarker)
                    .unwrap_or_else(|| panic!("{label}: must be refused when no marker can be exported"));
                assert!(reason.contains(run_supervisor::GOVERNED_HOP_ENV), "{label}: {reason}");
                assert_eq!(
                    plan.hop_marker_refusal(&FixedStartMarker),
                    None,
                    "{label}: control: the same plan with a reportable marker is not refused"
                );
            }
            assert_eq!(
                bare.hop_marker_refusal(&NoStartMarker),
                None,
                "a launch that governs nothing has no hop to name and is not refused"
            );
        }

        /// AAASM-6484: the refusal is wired into `resolve_boundary`, not only decided by
        /// `hop_marker_refusal`. A governed plan whose kernel cannot report the start marker comes
        /// back refused with no spec built; the same plan with a reportable marker is not refused for
        /// the hop. Deleting the call from `resolve_boundary` turns the first half red.
        #[test]
        fn resolve_boundary_refuses_a_governed_hop_that_cannot_name_itself() {
            let args = base_args();
            let with_leases =
                resolution_with_leases("    - domain: network_egress\n      scope: whole\n      reason: tag test\n");
            let mut plan = RunPlanner::resolve_isolation(&args, PlanPosture::Preview, &with_leases).expect("plan");
            let identity = IdentityPlan::of(&args);
            let handle = identity.preview_handle();
            let network = NetworkPlan {
                endpoint: None,
                no_proxy: false,
            };
            let posture = CredentialPosture {
                removed: vec![],
                delegated: vec![],
                ambient_unremoved: vec![],
            };
            let hop_refusal = |boundary: &Boundary| matches!(boundary, Boundary::Refused(why) if why.contains(run_supervisor::GOVERNED_HOP_ENV));

            plan.hop_procs = Some(std::sync::Arc::new(NoStartMarker));
            let (spec, _report, boundary) = plan.resolve_boundary(
                &identity,
                &handle,
                &std::process::Command::new("echo"),
                &std::collections::BTreeMap::new(),
                posture.clone(),
                &network,
            );
            assert!(spec.is_none(), "no spec is built for a launch refused before it starts");
            assert!(hop_refusal(&boundary), "expected the hop-marker refusal");

            plan.hop_procs = Some(std::sync::Arc::new(FixedStartMarker));
            let (_, _, boundary) = plan.resolve_boundary(
                &identity,
                &handle,
                &std::process::Command::new("echo"),
                &std::collections::BTreeMap::new(),
                posture,
                &network,
            );
            assert!(
                !hop_refusal(&boundary),
                "control: a plan whose kernel reports the marker is not refused for the hop"
            );
        }

        /// Group A: a policy's `authority.leases` grants reach `plan.authority.lease_grants`,
        /// converted exactly as `authored_lease_from` would, across every
        /// `IsolationPlan` construction site this ticket rewired. Control:
        /// a document with no `authority:` section gives empty grants,
        /// `Ancestry::Root`, and `not_required()` contracts — the pre-6277
        /// defaults, unchanged for a policy that authors no lease.
        #[test]
        fn lease_grants_reach_every_construction_site_and_a_bare_policy_gives_the_old_defaults() {
            let resolution =
                resolution_with_leases("    - domain: network_egress\n      scope: whole\n      reason: wiring test\n");
            let expected: Vec<AuthoredLease> = resolution.lease_grants().iter().map(authored_lease_from).collect();
            assert_eq!(expected.len(), 1);

            for isolation in [
                super::super::IsolationIntent::None,
                super::super::IsolationIntent::Process,
                super::super::IsolationIntent::Auto,
            ] {
                let mut args = base_args();
                args.isolation = isolation;
                let plan = RunPlanner::resolve_isolation(&args, PlanPosture::Preview, &resolution)
                    .unwrap_or_else(|e| panic!("preview must not error for intent {isolation:?}: {e}"));
                assert_eq!(
                    plan.authority.lease_grants, expected,
                    "intent {isolation:?} did not carry the policy-authored lease grants"
                );
            }

            // A named-but-unknown backend is a fourth, distinct construction
            // site (`explicit_backend`'s "no backend answers to this id" arm).
            let mut named = base_args();
            named.isolation = super::super::IsolationIntent::Process;
            named.isolation_backend = Some("no-such-backend".to_string());
            let plan = RunPlanner::resolve_isolation(&named, PlanPosture::Preview, &resolution)
                .expect("preview must not error even for an unknown backend id");
            assert_eq!(plan.authority.lease_grants, expected);

            // Control: no `authority:` section.
            let control_args = base_args();
            let control = RunPlanner::resolve_isolation(&control_args, PlanPosture::Preview, &plain_resolution())
                .expect("preview must not error");
            assert!(control.authority.lease_grants.is_empty());
            assert!(matches!(control.authority.ancestry, Ancestry::Root));
            assert_eq!(
                control.authority.credential_contract,
                CredentialContract::not_required()
            );
            assert_eq!(
                control.authority.host_capability_contract,
                HostCapabilityContract::not_required()
            );
        }

        /// Hazard control: a policy's `authority.leases` must never change
        /// what `lower_policy` lowers from the SAME document's requirements
        /// — the two are read from independent fields, never derived from
        /// each other. Pinned by comparing the lowered requirement domains
        /// of two otherwise-identical documents, one with `authority.leases`
        /// and one without.
        #[test]
        fn leases_do_not_change_what_lower_policy_lowers() {
            let without_leases = run_policy::classify(
                std::path::Path::new("/hazard-without.yaml"),
                "tools:\n  bash:\n    allow: true\nnetwork:\n  allowlist:\n    - api.example.com\n",
            );
            let with_leases = run_policy::classify(
                std::path::Path::new("/hazard-with.yaml"),
                "tools:\n  bash:\n    allow: true\nnetwork:\n  allowlist:\n    - api.example.com\n\
                 authority:\n  leases:\n    - domain: network_egress\n      scope: whole\n      reason: hazard\n",
            );

            assert!(without_leases.lease_grants().is_empty());
            assert_eq!(with_leases.lease_grants().len(), 1);

            let lowering_without = aa_isolation::lower_policy(
                without_leases.canonical().unwrap(),
                &aa_isolation::LoweringOptions::strict(),
            );
            let lowering_with = aa_isolation::lower_policy(
                with_leases.canonical().unwrap(),
                &aa_isolation::LoweringOptions::strict(),
            );

            let domains = |l: &aa_isolation::PolicyLowering| -> Vec<CapabilityDomain> {
                l.requirements().iter().map(|r| r.domain()).collect()
            };
            assert_eq!(
                domains(&lowering_without),
                domains(&lowering_with),
                "authoring a lease must never change what the policy's own requirements lower to"
            );
        }

        /// Error C1: `max_count` is caught before registration, naming
        /// `authority.leases[0]`, under `Launch`; under `Preview` it warns
        /// and still carries the (unrepresentable) grant rather than
        /// erroring. Control: no `max_count` is `Ok` under `Launch` too.
        #[test]
        fn an_unrepresentable_max_count_refuses_under_launch_and_warns_under_preview() {
            let resolution = resolution_with_leases(
                "    - domain: filesystem_read\n      scope: whole\n      max_count: 3\n      reason: bad grant\n",
            );
            let args = base_args();

            let err = expect_refusal(
                RunPlanner::resolve_isolation(&args, PlanPosture::Launch, &resolution),
                "an unrepresentable max_count must refuse under Launch",
            );
            assert!(
                err.to_string().contains("authority.leases[0]"),
                "the refusal must name the offending grant: {err}"
            );

            let plan = RunPlanner::resolve_isolation(&args, PlanPosture::Preview, &resolution)
                .expect("a preview must warn and carry on, not error");
            assert_eq!(plan.authority.lease_grants.len(), 1);

            // Control.
            let clean =
                resolution_with_leases("    - domain: filesystem_read\n      scope: whole\n      reason: good grant\n");
            RunPlanner::resolve_isolation(&args, PlanPosture::Launch, &clean).expect("a clean grant must not refuse");
        }

        /// Error C2: two grants for the same domain refuse under `Launch`,
        /// naming the second entry's index — `lower_leases` itself does not
        /// catch this (it validates per grant, not across the batch); it
        /// surfaces only inside `EffectiveAuthority` at the gate otherwise.
        #[test]
        fn a_duplicate_domain_grant_refuses_under_launch_and_warns_under_preview() {
            let resolution = resolution_with_leases(
                "    - domain: filesystem_read\n      scope: whole\n      reason: first\n\
                 \x20   - domain: filesystem_read\n      scope: whole\n      reason: second\n",
            );
            let args = base_args();

            let err = expect_refusal(
                RunPlanner::resolve_isolation(&args, PlanPosture::Launch, &resolution),
                "a duplicate-domain grant must refuse under Launch",
            );
            assert!(
                err.to_string().contains("authority.leases[1]"),
                "the refusal must name the second (duplicate) entry: {err}"
            );

            let plan = RunPlanner::resolve_isolation(&args, PlanPosture::Preview, &resolution)
                .expect("a preview must warn and carry on, not error");
            assert_eq!(plan.authority.lease_grants.len(), 2);
        }

        /// Owner Decision 1: a launch that claims a parent this build
        /// cannot trust-resolve refuses at PLAN TIME, before any
        /// registration — with a lease present and without one (both must
        /// refuse, which is the point of the owner's correction over the
        /// design pass's original "always Root" recommendation). Control:
        /// no parent claim resolves to `Ancestry::Root`, unaffected.
        #[test]
        fn a_claimed_parent_refuses_at_plan_time_with_and_without_a_lease() {
            let leased =
                resolution_with_leases("    - domain: filesystem_read\n      scope: whole\n      reason: present\n");
            let plain = plain_resolution();

            for resolution in [&leased, &plain] {
                let mut args = base_args();
                args.root_agent = Some("unverifiable-parent".to_string());
                let err = expect_refusal(
                    RunPlanner::resolve_isolation(&args, PlanPosture::Launch, resolution),
                    "a claimed-but-unresolved parent must refuse under Launch",
                );
                let text = err.to_string();
                assert!(
                    text.contains("claims a parent") && text.contains("no governed `aasm run` ancestor"),
                    "the refusal must name the claim and say nothing governed stands behind it: {text}"
                );
            }

            // Control: no claim at all.
            let control_args = base_args();
            let plan = RunPlanner::resolve_isolation(&control_args, PlanPosture::Launch, &plain)
                .expect("no parent claim must not refuse");
            assert!(matches!(plan.authority.ancestry, Ancestry::Root));
        }

        /// Defense in depth: even under `Preview` (which warns rather than
        /// refusing at plan time), the `ResolvedAuthority` this produces
        /// still carries `Ancestry::UnresolvedParent`, so `authority_gate`
        /// itself refuses unconditionally if this plan ever reaches
        /// `resolve_boundary` — the gate is not relying on the plan-time
        /// check alone.
        #[test]
        fn preview_still_carries_an_unresolved_ancestry_for_the_gate_to_refuse() {
            let mut args = base_args();
            args.root_agent = Some("unverifiable-parent".to_string());
            let plan = RunPlanner::resolve_isolation(&args, PlanPosture::Preview, &plain_resolution())
                .expect("preview warns and carries on");
            assert!(matches!(plan.authority.ancestry, Ancestry::UnresolvedParent { .. }));
        }

        /// `--max-*` + an authored lease refuses early and by name: a
        /// `Whole`/`Selectors` lease can never cover a `Limits`-scoped
        /// resource-ceiling requirement. Control: `--isolation none` is
        /// NOT refused by this specific check (it has its own separate
        /// contradiction refusal elsewhere).
        #[test]
        fn a_max_flag_combined_with_a_lease_refuses_under_launch() {
            let resolution =
                resolution_with_leases("    - domain: filesystem_read\n      scope: whole\n      reason: present\n");
            let mut args = base_args();
            args.isolation = super::super::IsolationIntent::Process;
            args.max_memory_bytes = Some(64 * 1024 * 1024);

            let err = expect_refusal(
                RunPlanner::resolve_isolation(&args, PlanPosture::Launch, &resolution),
                "a lease plus a --max-* flag must refuse",
            );
            assert!(
                err.to_string().contains("--max-*"),
                "the refusal must name the conflicting mechanism: {err}"
            );

            // Control: --isolation none is unaffected by this specific check.
            let mut none_args = base_args();
            none_args.isolation = super::super::IsolationIntent::None;
            none_args.max_memory_bytes = Some(64 * 1024 * 1024);
            let err = RunPlanner::resolve_isolation(&none_args, PlanPosture::Launch, &resolution);
            if let Err(e) = &err {
                assert!(
                    !e.to_string().contains("--max-*"),
                    "--isolation none must not be refused by the --max-*/lease conflict check: {e}"
                );
            }
        }

        /// Owner Decision 2: the lease-coverage diagnostic names exactly
        /// the domains `lower_policy`'s own requirements touch that have no
        /// covering lease — a drift-check against the gate's own refusal,
        /// never a second, independently-computed judgment. Adversarial:
        /// full coverage gives an empty set, and zero leases authored at
        /// all (the rc.7 compatibility residual) also gives an empty set.
        #[test]
        fn the_coverage_diagnostic_names_exactly_the_uncovered_domains() {
            let policy = aa_security::policy::PolicyDocument {
                capabilities: Some(aa_security::policy::CapabilitySet {
                    deny: [aa_security::policy::Capability::FileWrite].into_iter().collect(),
                    ..Default::default()
                }),
                network: Some(aa_security::policy::NetworkPolicy {
                    allowlist: vec!["api.example.com".to_string()],
                }),
                ..Default::default()
            };
            let lowering = aa_isolation::lower_policy(&policy, &aa_isolation::LoweringOptions::strict());

            // Only `NetworkEgress` is covered; `FilesystemWrite` is not.
            let partial = vec![authored_lease_from(&aa_policy::CanonicalLeaseGrant {
                domain: aa_policy::LeaseDomain::NetworkEgress,
                scope: aa_policy::LeaseScope::Whole,
                max_count: None,
                ttl_seconds: None,
                delegable: false,
                issuer: None,
                policy_rule: None,
                approval_ref: None,
                reason: "partial coverage".to_string(),
            })];
            let missing = missing_lease_domains(&lowering, &partial);
            assert_eq!(missing, vec![CapabilityDomain::FilesystemWrite]);

            // Adversarial: full coverage of both domains the requirements
            // actually name gives an empty set.
            let full = vec![
                partial[0].clone(),
                authored_lease_from(&aa_policy::CanonicalLeaseGrant {
                    domain: aa_policy::LeaseDomain::FilesystemWrite,
                    scope: aa_policy::LeaseScope::Whole,
                    max_count: None,
                    ttl_seconds: None,
                    delegable: false,
                    issuer: None,
                    policy_rule: None,
                    approval_ref: None,
                    reason: "full coverage".to_string(),
                }),
            ];
            assert!(missing_lease_domains(&lowering, &full).is_empty());

            // Adversarial: zero leases authored at all — the rc.7
            // compatibility residual, deliberately out of scope for this
            // diagnostic.
            assert!(missing_lease_domains(&lowering, &[]).is_empty());
        }

        /// AAASM-6285 regression — under an isolation mode that establishes
        /// a real boundary, the warning may truthfully claim a refusal at
        /// `authority_gate`, since that gate is actually reached.
        #[test]
        fn the_coverage_warning_claims_a_gate_refusal_when_isolation_establishes_a_boundary() {
            let message = uncovered_lease_domains_warning(&[CapabilityDomain::FilesystemWrite], true)
                .expect("missing domains must produce a warning");
            assert!(
                message.contains("refuses this launch at the authority gate"),
                "message should claim the real gate refusal when a boundary is established: {message}"
            );
            assert!(message.contains("filesystem_write"));
        }

        /// AAASM-6285 regression (the bug itself) — under `--isolation
        /// none`, `authority_gate` does not check the lowered domains. The warning must not
        /// claim a gate refusal that cannot happen, and must say so
        /// explicitly instead of silently omitting the distinction.
        #[test]
        fn the_coverage_warning_does_not_claim_a_gate_refusal_under_isolation_none() {
            let message = uncovered_lease_domains_warning(&[CapabilityDomain::FilesystemWrite], false)
                .expect("missing domains must still produce a warning under --isolation none");
            assert!(
                !message.contains("refuses this launch at the authority gate"),
                "message must not claim a refusal that cannot happen under --isolation none: {message}"
            );
            assert!(
                message.contains("--isolation none")
                    && message.contains("authority_gate` does not check these domains"),
                "message must explain why the gate is unreachable: {message}"
            );
            assert!(message.contains("filesystem_write"));
        }

        /// Adversarial control for both wording tests above: an empty
        /// `missing` set must never produce a warning, regardless of
        /// isolation mode — otherwise a passing test here could hide a
        /// regression where the diagnostic fires unconditionally.
        #[test]
        fn the_coverage_warning_is_none_when_nothing_is_missing() {
            assert!(uncovered_lease_domains_warning(&[], true).is_none());
            assert!(uncovered_lease_domains_warning(&[], false).is_none());
        }

        fn test_identity_and_handle(agent_id: &str) -> (IdentityPlan, RegistrationHandle) {
            let mut args = base_args();
            args.agent_id = Some(agent_id.to_string());
            let identity = IdentityPlan::of(&args);
            let handle = identity.preview_handle();
            (identity, handle)
        }

        /// A `NetworkEgress`/`NameResolution` grant authored exactly the way
        /// `authored_lease_from` would convert one from policy — the
        /// selector already carries the `permit-only:` prefix, since that
        /// conversion happens before `resolve_boundary` ever sees a grant.
        fn hostname_grant(domain: CapabilityDomain) -> AuthoredLease {
            AuthoredLease {
                domain,
                scope: RequirementScope::Selectors(vec![aa_isolation::permit_only_selector("api.example.com")]),
                max_count: None,
                ttl_seconds: None,
                delegable: false,
                issuer: None,
                policy_rule: None,
                approval_ref: None,
                reason: "hostname egress e2e".to_string(),
            }
        }

        /// Runs `resolve_boundary` for a `broker_required`,
        /// `network.allowlist: [api.example.com]` launch carrying `grants`,
        /// with a bound endpoint (or `EgressBrokerReport::report_for_launch`
        /// reads `Unavailable` and refuses at `check_broker_available`,
        /// before the name-resolution check this test is actually about —
        /// see that function's own doc comment).
        fn resolve_hostname_egress(grants: Vec<AuthoredLease>) -> Boundary {
            let policy = aa_security::policy::PolicyDocument {
                network: Some(aa_security::policy::NetworkPolicy {
                    allowlist: vec!["api.example.com".to_string()],
                }),
                ..Default::default()
            };
            let lowering = aa_isolation::lower_policy(&policy, &aa_isolation::LoweringOptions::strict());
            let (identity, handle) = test_identity_and_handle("hostname-egress-agent");
            let command = std::process::Command::new("echo");
            let child_env = std::collections::BTreeMap::new();
            let credentials = CredentialPosture::default();
            let network = NetworkPlan {
                endpoint: Some("127.0.0.1:9".to_string()),
                no_proxy: false,
            };
            let mut plan = IsolationPlan {
                lowering: Some(lowering),
                backend: Some(SelectedBackend::Sandlock(
                    aa_isolation_sandlock::SandlockBackend::discover(),
                )),
                authority: ResolvedAuthority {
                    lease_grants: grants,
                    egress: EgressContract::broker_required(),
                    ..Default::default()
                },
                ..Default::default()
            };
            let (_, _, boundary) =
                plan.resolve_boundary(&identity, &handle, &command, &child_env, credentials, &network);
            boundary
        }

        /// End-to-end: hostname egress actually works once both the
        /// `NetworkEgress` and `NameResolution` domains carry a covering
        /// lease — closing AAASM-6278's documented limitation ("no
        /// production path ever lowers a NetworkEgress requirement that
        /// reaches the name-resolution check with a real grant"). Negative
        /// 1: drop the `NameResolution` grant -> `NoNameResolutionGrant`.
        #[test]
        fn hostname_egress_admits_with_both_grants_and_refuses_without_the_name_resolution_grant() {
            let admitted = resolve_hostname_egress(vec![
                hostname_grant(CapabilityDomain::NetworkEgress),
                hostname_grant(CapabilityDomain::NameResolution),
            ]);
            let admitted_detail = match &admitted {
                Boundary::Refused(d) => d.clone(),
                _ => String::new(),
            };
            assert!(
                !admitted_detail.contains(&EgressRefusal::NoNameResolutionGrant.to_string())
                    && !admitted_detail.contains("LeaseSubjectMismatch"),
                "both grants present must admit past the name-resolution and subject checks: {admitted_detail}"
            );

            let without_name_resolution =
                resolve_hostname_egress(vec![hostname_grant(CapabilityDomain::NetworkEgress)]);
            let without_detail = match &without_name_resolution {
                Boundary::Refused(d) => d.clone(),
                _ => panic!("dropping the NameResolution grant must refuse"),
            };
            assert!(
                without_detail.contains(&EgressRefusal::NoNameResolutionGrant.to_string()),
                "dropping the NameResolution grant must refuse with NoNameResolutionGrant: {without_detail}"
            );
        }

        /// Mutation-resistance: authoring the `NetworkEgress` grant with
        /// the RAW, unprefixed selector (bypassing `permit_only_selector`,
        /// as if `authored_lease_from`'s conversion had never run) must
        /// refuse as scope-not-covered — proving the prefix is actually
        /// load-bearing, not merely present alongside a working grant.
        #[test]
        fn an_unprefixed_selector_does_not_cover_the_permit_only_requirement() {
            let raw_egress_grant = AuthoredLease {
                domain: CapabilityDomain::NetworkEgress,
                scope: RequirementScope::Selectors(vec!["api.example.com".to_string()]),
                max_count: None,
                ttl_seconds: None,
                delegable: false,
                issuer: None,
                policy_rule: None,
                approval_ref: None,
                reason: "mutation-resistance: raw selector, no permit-only prefix".to_string(),
            };
            let boundary =
                resolve_hostname_egress(vec![raw_egress_grant, hostname_grant(CapabilityDomain::NameResolution)]);
            let detail = match &boundary {
                Boundary::Refused(d) => d.clone(),
                _ => panic!("an unprefixed selector must not admit"),
            };
            // This refuses at `authority_gate` itself (`LeaseScopeInsufficient`)
            // rather than reaching `egress_gate` at all — the lease's raw
            // selector does not cover the `permit-only:`-prefixed scope
            // `lower_policy` lowered from `network.allowlist`, so authority
            // is refused before egress is even considered. Either refusal
            // proves the same point; this is the one that actually fires.
            assert!(
                detail.contains("does not cover the requested scope"),
                "an unprefixed selector must refuse as scope-insufficient, proving the \
                 permit_only_selector prefix is load-bearing: {detail}"
            );
        }
    }

    /// AAASM-6269 AC1 — what a confined launch's backend ACTUALLY receives,
    /// compared against what the operator requested, field for field.
    ///
    /// The earlier evidence for this journey stopped at `base_spec`'s return
    /// value and never reached a backend: a field dropped *after* `base_spec`
    /// (the lease fold, the lowering, `run_confined`'s hand-off to
    /// `prepare`/`spawn`) would have passed it. This drives the real launch
    /// plan — `resolve_boundary` (`base_spec`, lease issuance, policy
    /// lowering, the gates), then `run_confined` (`prepare`, `spawn`) — into a
    /// [`RecordingIsolation`] that keeps the [`ExecutionSpec`] it was handed.
    ///
    /// # What this does NOT prove
    ///
    /// * **AAASM-6269 AC3 is not satisfied by this module.** AAASM-6038's fix
    ///   was a refactor: before it, `working_dir` was already copied
    ///   unconditionally (commit `0cd44922f` records this), so no value-level
    ///   test can fail against the pre-fix code. The only thing that would have
    ///   failed is a *structural* guard, which is what the canary below and
    ///   `aa_isolation`'s `field_sync_tests` are. The AC's premise is for the
    ///   owner to rescope.
    /// * The **environment channel** is recorded at the hand-off
    ///   (`set_child_environment`) only. That the native/sandlock backend then
    ///   applies the map to the real child `Command` is that crate's concern
    ///   and is not exercised here.
    /// * Real backends. A recording backend proves what the launch path hands
    ///   over, not what a mechanism does with it.
    ///
    /// # Product constraint that shapes the scenarios
    ///
    /// A `--max-*` ceiling lowers to a `Limits`-scoped requirement that no
    /// authored lease can cover, and `resolve_authority` refuses the
    /// combination. So no single admitted request can carry both
    /// resource-ceiling requirements and leases. Two scenarios are used; every
    /// `ExecutionSpec` field is non-default in at least one, and each scenario
    /// compares all seven.
    #[cfg(test)]
    pub(super) mod confined_launch_value_proof {
        use super::*;
        use aa_isolation::mock::MockBackend;
        use aa_isolation::{
            BackendCapabilities, BackendIdentity, EnforcementEvidence, EnforcementPlan, ExecutionHandle,
            ExitDisposition, IsolationBackend, PlanRefusal, PreparedExecution, SpawnError, TerminationRequest,
        };
        use std::sync::{Arc, Mutex};

        /// Everything the launch path handed to the backend.
        #[derive(Default)]
        pub(in super::super) struct Captured {
            planned: Vec<ExecutionSpec>,
            prepared: Vec<ExecutionSpec>,
            spawned: Vec<ExecutionSpec>,
            child_env: Option<std::collections::BTreeMap<String, String>>,
        }

        /// A backend that enforces nothing and remembers what it was given.
        ///
        /// Delegates every decision to [`MockBackend`] (which enforces every
        /// domain on paper and starts no process) so negotiation behaves as it
        /// would for a capable backend; the only addition is the recording.
        pub(in super::super) struct RecordingIsolation {
            inner: MockBackend,
            captured: Arc<Mutex<Captured>>,
        }

        impl RecordingIsolation {
            fn new() -> (Self, Arc<Mutex<Captured>>) {
                let captured = Arc::new(Mutex::new(Captured::default()));
                (
                    Self {
                        inner: MockBackend::preventing(CapabilityDomain::ALL),
                        captured: Arc::clone(&captured),
                    },
                    captured,
                )
            }

            pub(in super::super) fn record_child_environment(
                &mut self,
                env: std::collections::BTreeMap<String, String>,
            ) {
                self.captured.lock().unwrap().child_env = Some(env);
            }
        }

        impl IsolationBackend for RecordingIsolation {
            fn identity(&self) -> BackendIdentity {
                self.inner.identity()
            }
            fn capabilities(&self) -> BackendCapabilities {
                self.inner.capabilities()
            }
            fn plan(&self, spec: &ExecutionSpec) -> Result<EnforcementPlan, PlanRefusal> {
                self.captured.lock().unwrap().planned.push(spec.clone());
                self.inner.plan(spec)
            }
            fn prepare(&self, plan: EnforcementPlan) -> Result<PreparedExecution, SpawnError> {
                self.captured.lock().unwrap().prepared.push(plan.spec().clone());
                self.inner.prepare(plan)
            }
            fn spawn(&self, prepared: PreparedExecution) -> Result<ExecutionHandle, SpawnError> {
                self.captured
                    .lock()
                    .unwrap()
                    .spawned
                    .push(prepared.plan().spec().clone());
                self.inner.spawn(prepared)
            }
            fn wait_for_exit(&self, handle: &ExecutionHandle) -> Result<ExitDisposition, SpawnError> {
                self.inner.wait_for_exit(handle)
            }
            fn terminate(&self, handle: &ExecutionHandle, request: TerminationRequest) -> Result<(), SpawnError> {
                self.inner.terminate(handle, request)
            }
            fn evidence(&self, handle: &ExecutionHandle) -> EnforcementEvidence {
                self.inner.evidence(handle)
            }
        }

        /// The request, every `ExecutionSpec` field named. The struct literal
        /// and the destructure in [`assert_received_matches`] list every
        /// field with no `..`, so a field added here without being compared
        /// is a compile error in this test.
        struct Requested {
            program: String,
            args: Vec<String>,
            working_dir: std::path::PathBuf,
            identity: aa_isolation::IdentityRef,
            requirements: Vec<ControlRequirement>,
            credentials: CredentialPosture,
            /// `(domain, scope, ttl_seconds)` per authored lease.
            leases: Vec<(CapabilityDomain, RequirementScope, u64)>,
        }

        const AGENT: &str = "agent-6269-proof";
        const TEAM: &str = "team-6269-proof";
        const ROOT: &str = "root-6269-proof";
        const LEASE_TTL: u64 = 1234;

        fn run_args(root_agent: Option<&str>) -> RunArgs {
            RunArgs {
                tool: "claude".to_string(),
                tool_args: vec![],
                agent_id: Some(AGENT.to_string()),
                team_id: Some(TEAM.to_string()),
                root_agent: root_agent.map(str::to_string),
                governance_level: None,
                no_proxy: false,
                policy: None,
                workdir: None,
                workspace_tx: false,
                workspace_tx_exclude: vec![],
                workspace_tx_protect: vec![],
                workspace_tx_approve: false,
                dry_run: false,
                enforcement_mode: None,
                observe: false,
                isolation: super::super::IsolationIntent::Process,
                isolation_backend: None,
                max_memory_bytes: None,
                max_pids: None,
                max_open_files: None,
                max_file_size_bytes: None,
                max_wall_clock_seconds: None,
                max_cpu_seconds: None,
            }
        }

        fn non_default_credentials() -> CredentialPosture {
            CredentialPosture {
                removed: vec!["OPENAI_API_KEY".to_string()],
                delegated: vec!["AWS_PROFILE".to_string()],
                ambient_unremoved: vec!["SSH_AUTH_SOCK".to_string()],
            }
        }

        fn child_environment() -> std::collections::BTreeMap<String, String> {
            [
                ("AA_AGENT_ID", AGENT),
                ("HTTPS_PROXY", "http://127.0.0.1:9"),
                ("NODE_EXTRA_CA_CERTS", "/state/ca.pem"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
        }

        fn command() -> std::process::Command {
            let mut cmd = std::process::Command::new("/opt/aa-6269/prog");
            cmd.args(["--flag", "value with spaces", "ünïcode", ""]);
            cmd.current_dir("/work/aa-6269-proof");
            cmd
        }

        /// Run the real launch path into a recording backend and return what
        /// the backend received.
        fn launch(plan: IsolationPlan, network: NetworkPlan, root_agent: Option<&str>) -> Captured {
            launch_with_env(plan, network, root_agent, &child_environment())
        }

        fn launch_with_env(
            mut plan: IsolationPlan,
            network: NetworkPlan,
            root_agent: Option<&str>,
            child_env: &std::collections::BTreeMap<String, String>,
        ) -> Captured {
            let _env = crate::test_support::env_guard();
            let state = tempfile::tempdir().unwrap();
            // The receipt `run_confined` writes goes under this, never the
            // operator's real state directory.
            std::env::set_var("AASM_STATE_DIR", state.path());

            let (recording, captured) = RecordingIsolation::new();
            plan.backend = Some(SelectedBackend::Recording(recording));

            let args = run_args(root_agent);
            let identity = IdentityPlan::of(&args);
            let handle = identity.preview_handle();
            let (spec, report, boundary) = plan.resolve_boundary(
                &identity,
                &handle,
                &command(),
                child_env,
                non_default_credentials(),
                &network,
            );
            assert!(spec.is_some(), "the launch must be describable");
            let enforcement = match boundary {
                Boundary::Negotiated(enforcement) => enforcement,
                Boundary::Refused(why) => panic!("the launch must negotiate against the recording backend: {why}"),
                Boundary::Absent => panic!("the launch must negotiate against the recording backend, got no boundary"),
            };
            let backend = plan.take_backend().expect("the recording backend was selected");
            let receipt_inputs = super::super::ReceiptInputs {
                session: aa_isolation::SessionRef::new(handle.session_id.clone(), handle.trace_id.clone()),
                policy: run_policy::classify(
                    std::path::Path::new("/aa-6269-proof.yaml"),
                    "tools:\n  bash:\n    allow: true\n",
                ),
            };
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let outcome = runtime.block_on(super::super::run_confined(
                backend.into_arc(),
                *enforcement,
                report,
                receipt_inputs,
                None,
            ));
            std::env::remove_var("AASM_STATE_DIR");
            outcome.expect("the recording backend 'runs' to a clean disposition");

            let mut guard = captured.lock().unwrap();
            std::mem::take(&mut *guard)
        }

        /// A resource ceiling gives the launch a non-empty requirement set; an empty one is refused as
        /// "an unrestricted boundary is not what an empty requirement set means".
        fn confined_plan() -> IsolationPlan {
            let mut args = run_args(None);
            args.max_pids = Some(64);
            IsolationPlan {
                lowering: Some(empty_lowering()),
                resource_requirements: super::super::resource_requirements(&args),
                ..Default::default()
            }
        }

        /// AAASM-6273 (M2): the hop tag is part of the environment a confined backend is handed, and
        /// no sanitiser strips it on the way. The control is the same launch without the tag.
        #[test]
        fn the_governed_hop_tag_reaches_a_confined_backend_unstripped() {
            let name = run_supervisor::GOVERNED_HOP_ENV;
            let mut env: std::collections::HashMap<String, String> = std::collections::HashMap::new();
            env.insert("UNRELATED_SETTING".to_string(), "kept".to_string());
            let mut governed = IsolationPlan::default();
            governed.authority.handoff = Some(run_supervisor::Governor::Inherited(61));
            governed.tag_governed_hop(&mut env);
            assert!(env.contains_key(name), "a governed plan must tag its tool");

            for no_proxy in [false, true] {
                let command = std::process::Command::new("tool");
                let (effective, removed) = super::super::effective_child_env(&command, &env, no_proxy, &[]);
                assert!(effective.contains_key(name), "no_proxy={no_proxy}: {effective:?}");
                assert!(!removed.iter().any(|n| n == name));
            }

            let (effective, _) =
                super::super::effective_child_env(&std::process::Command::new("tool"), &env, false, &[]);
            let captured = launch_with_env(confined_plan(), network(), None, &effective);
            let received = captured.child_env.expect("the backend was handed an environment");
            assert_eq!(received.get(name), effective.get(name));

            // Control: without the tag the backend's environment has none.
            let (bare, _) =
                super::super::effective_child_env(&std::process::Command::new("tool"), &HashMap::new(), false, &[]);
            let captured = launch_with_env(confined_plan(), network(), None, &bare);
            assert!(!captured.child_env.expect("environment").contains_key(name));
        }

        /// Lineage is exercised only where a parent authority is not needed:
        /// an authority-less spec that claims an ancestor is refused by the
        /// launch (`--root-agent` with no governed tree-root ancestor is refused at
        /// plan time, AAASM-6273), so the lease scenario carries no ancestor.
        fn requested_identity(root_agent: Option<&str>) -> aa_isolation::IdentityRef {
            let identity = aa_isolation::IdentityRef::root(AGENT).with_team(TEAM);
            match root_agent {
                Some(root) => identity.with_ancestor(root),
                None => identity,
            }
        }

        fn requested(
            root_agent: Option<&str>,
            requirements: Vec<ControlRequirement>,
            leases: Vec<(CapabilityDomain, RequirementScope, u64)>,
        ) -> Requested {
            Requested {
                program: "/opt/aa-6269/prog".to_string(),
                args: ["--flag", "value with spaces", "ünïcode", ""]
                    .map(str::to_string)
                    .to_vec(),
                working_dir: std::path::PathBuf::from("/work/aa-6269-proof"),
                identity: requested_identity(root_agent),
                requirements,
                credentials: non_default_credentials(),
                leases,
            }
        }

        /// Compare one received spec to the request, every field.
        fn assert_received_matches(received: &ExecutionSpec, want: &Requested) {
            // Canary: `ExecutionSpec`'s fields are private to `aa_isolation`,
            // so this crate cannot destructure it. Its serialized key set is
            // the next-best structural handle: a field added to the type
            // changes this set and fails here, pointing the author at
            // `base_spec`. (`aa_isolation`'s own `field_sync_tests` is the
            // compile-time guard; this is the one that sits on the launch
            // side.)
            let value = serde_json::to_value(received).expect("ExecutionSpec serializes");
            let keys: std::collections::BTreeSet<&str> = value
                .as_object()
                .expect("a struct serializes as an object")
                .keys()
                .map(String::as_str)
                .collect();
            assert_eq!(
                keys,
                [
                    "program",
                    "args",
                    "working_dir",
                    "identity",
                    "requirements",
                    "credentials",
                    "leases"
                ]
                .into_iter()
                .collect(),
                "ExecutionSpec's field set changed: decide how `IsolationPlan::base_spec` sources the new field \
                 and extend `Requested` and this comparison"
            );

            struct Observed<'a> {
                program: &'a str,
                args: &'a [String],
                working_dir: Option<&'a std::path::Path>,
                identity: &'a aa_isolation::IdentityRef,
                requirements: &'a [ControlRequirement],
                credentials: &'a CredentialPosture,
                leases: &'a [aa_isolation::CapabilityLease],
            }
            let Observed {
                program,
                args,
                working_dir,
                identity,
                requirements,
                credentials,
                leases,
            } = Observed {
                program: received.program(),
                args: received.args(),
                working_dir: received.working_dir(),
                identity: received.identity(),
                requirements: received.requirements(),
                credentials: received.credentials(),
                leases: received.leases(),
            };
            let Requested {
                program: want_program,
                args: want_args,
                working_dir: want_working_dir,
                identity: want_identity,
                requirements: want_requirements,
                credentials: want_credentials,
                leases: want_leases,
            } = want;

            assert_eq!(program, want_program, "program");
            assert_eq!(args, want_args.as_slice(), "args");
            assert_eq!(working_dir, Some(want_working_dir.as_path()), "working_dir");
            assert_eq!(identity, want_identity, "identity");
            assert_eq!(requirements, want_requirements.as_slice(), "requirements");
            assert_eq!(credentials, want_credentials, "credentials");
            // Lease ids and timestamps are minted at launch; everything the
            // operator authored must survive: domain, scope, lifetime, and
            // that each is bound to this launch's identity.
            assert_eq!(leases.len(), want_leases.len(), "lease count");
            for (lease, (domain, scope, ttl)) in leases.iter().zip(want_leases) {
                assert_eq!(lease.domain(), *domain, "lease domain");
                assert_eq!(lease.scope(), scope, "lease scope");
                assert_eq!(lease.subject(), want_identity, "lease subject");
                assert_eq!(
                    lease.expires_at().duration_since(lease.issued_at()).unwrap().as_secs(),
                    *ttl,
                    "lease ttl"
                );
            }
        }

        fn assert_backend_received(captured: &Captured, want: &Requested) {
            for (stage, specs) in [
                ("plan", &captured.planned),
                ("prepare", &captured.prepared),
                ("spawn", &captured.spawned),
            ] {
                assert_eq!(
                    specs.len(),
                    1,
                    "the backend must be handed exactly one spec at `{stage}`"
                );
                assert_received_matches(&specs[0], want);
            }
            // Environment channel: recorded at the hand-off only (see the
            // module documentation for the residual).
            assert_eq!(
                captured.child_env.as_ref(),
                Some(&child_environment()),
                "child environment"
            );
        }

        fn network() -> NetworkPlan {
            NetworkPlan {
                endpoint: Some("127.0.0.1:9".to_string()),
                no_proxy: false,
            }
        }

        fn empty_lowering() -> aa_isolation::PolicyLowering {
            aa_isolation::lower_policy(
                &aa_security::policy::PolicyDocument::default(),
                &aa_isolation::LoweringOptions::strict(),
            )
        }

        /// Scenario 1: every `--max-*` ceiling set, so `requirements` is the
        /// CLI-provenance list `base_spec`'s `with_requirement` loop attaches.
        #[test]
        fn the_backend_receives_the_requested_spec_including_resource_ceilings() {
            let mut args = run_args(Some(ROOT));
            args.max_memory_bytes = Some(512 * 1024 * 1024);
            args.max_pids = Some(64);
            args.max_open_files = Some(256);
            args.max_file_size_bytes = Some(10 * 1024 * 1024);
            args.max_wall_clock_seconds = Some(3600);
            args.max_cpu_seconds = Some(600);
            let ceilings = super::super::resource_requirements(&args);
            assert_eq!(ceilings.len(), 6, "every ceiling flag lowers to its own requirement");

            let plan = IsolationPlan {
                lowering: Some(empty_lowering()),
                resource_requirements: ceilings.clone(),
                ..Default::default()
            };
            let captured = launch(plan, network(), Some(ROOT));
            assert_backend_received(&captured, &requested(Some(ROOT), ceilings, vec![]));
        }

        /// Scenario 2: authored leases and a policy-lowered requirement they
        /// cover, so `leases` and the lowering's requirements reach the
        /// backend too.
        #[test]
        fn the_backend_receives_the_requested_spec_including_leases_and_policy_requirements() {
            let policy = aa_security::policy::PolicyDocument {
                network: Some(aa_security::policy::NetworkPolicy {
                    allowlist: vec!["api.example.com".to_string()],
                }),
                ..Default::default()
            };
            let lowering = aa_isolation::lower_policy(&policy, &aa_isolation::LoweringOptions::strict());
            let selectors = RequirementScope::Selectors(vec![aa_isolation::permit_only_selector("api.example.com")]);
            let grant = |domain| AuthoredLease {
                domain,
                scope: selectors.clone(),
                max_count: None,
                ttl_seconds: Some(LEASE_TTL),
                delegable: false,
                issuer: None,
                policy_rule: None,
                approval_ref: None,
                reason: "AAASM-6269 value proof".to_string(),
            };
            let wanted_requirements = lowering
                .apply_to(ExecutionSpec::new("x", aa_isolation::IdentityRef::root("x")))
                .expect("the allowlist lowers to requirements")
                .requirements()
                .to_vec();
            assert!(!wanted_requirements.is_empty());

            let plan = IsolationPlan {
                lowering: Some(lowering),
                authority: ResolvedAuthority {
                    lease_grants: vec![
                        grant(CapabilityDomain::NetworkEgress),
                        grant(CapabilityDomain::NameResolution),
                    ],
                    egress: aa_isolation::EgressContract::broker_required(),
                    ..Default::default()
                },
                ..Default::default()
            };
            let captured = launch(plan, network(), None);
            assert_backend_received(
                &captured,
                &requested(
                    None,
                    wanted_requirements,
                    vec![
                        (CapabilityDomain::NetworkEgress, selectors.clone(), LEASE_TTL),
                        (CapabilityDomain::NameResolution, selectors, LEASE_TTL),
                    ],
                ),
            );
        }
    }
}

/// Stable string form of an [`aa_core::EnforcementMode`] used on the wire to
/// the gateway and inside the `AA_ENFORCEMENT_MODE` child env var. Matches the
/// `serde(rename_all = "snake_case")` encoding so a round-trip via YAML/JSON
/// produces the same token.
pub(crate) fn enforcement_mode_str(mode: aa_core::EnforcementMode) -> &'static str {
    match mode {
        aa_core::EnforcementMode::Enforce => "enforce",
        aa_core::EnforcementMode::Observe => "observe",
        aa_core::EnforcementMode::Disabled => "disabled",
    }
}

/// Convert a [`DevToolKind`] to the snake_case string sent in the registration request body.
fn dev_tool_kind_str(kind: &DevToolKind) -> String {
    match kind {
        DevToolKind::ClaudeCode => "claude_code".into(),
        DevToolKind::Codex => "codex".into(),
        DevToolKind::GitHubCopilot => "github_copilot".into(),
        DevToolKind::WindsurfCascade => "windsurf_cascade".into(),
        DevToolKind::Custom(s) => s.clone(),
    }
}

/// Identity for a single `aasm run` session, as the launched tool sees it.
///
/// Deliberately carries no proxy address. The gateway used to return one, and
/// `aasm run` used to route the launched tool at it; that made a remote,
/// unauthenticated field the authority on where this machine's traffic goes,
/// and — because nothing ever populated it — meant every launch went out
/// unproxied while reporting as governed. The endpoint is now a host fact
/// resolved by [`crate::commands::proxy::trust`] and is never carried on the
/// registration path (AAASM-5323).
///
/// It also carries no credential token. The token the gateway mints
/// authenticates *as the registered agent*; the launched tool is the software
/// that registration exists to govern, so it is the last process that should be
/// able to speak for its own governance record.
///
/// Which of these values the *server* issued, and which this process minted, is
/// no longer left to guesswork — the three fields that used to be
/// `response.field.unwrap_or_else(Uuid::new_v4)` looked server-issued and never
/// were:
///
/// * `agent_id` / `registration_did` / `registration_id` are identity. They are
///   derived from, and accepted by, the gateway (see
///   [`crate::commands::run_registration`]).
/// * `trace_id` / `session_id` are **locally minted correlation ids**, because
///   the registration contract has no server-side model for either. Naming that
///   plainly is the point: a value the gateway never saw must not be presented
///   as one it issued.
struct RegistrationHandle {
    /// The operator-facing identifier that *selects* the session's identity key.
    ///
    /// It is not key material and nothing is derived from it. Until AAASM-5332 the
    /// private key was `SHA-256(agent_id)`, which is exactly why that changed: the
    /// agent id is published in audit records and on the dashboard, so anyone who
    /// had read one could reconstruct the key. The key is now generated randomly
    /// and stored owner-only by `aa-sdk-client`'s `identity_store`, and this id
    /// only names which stored identity to register under.
    ///
    /// Both halves of that matter here. Nothing may reintroduce derivation from
    /// this field; and because the id is public by design and bears no authority,
    /// it is sound for `VALUE_VISIBLE_ENV_VARS` to preview `AA_AGENT_ID`'s value —
    /// a reader of the stale wording would have concluded the opposite.
    agent_id: String,
    /// The `did:key` the gateway registered this session under — the identity
    /// audit attributes the session's actions to.
    registration_did: String,
    /// The gateway's registry key for this agent, hex-encoded (32 hex chars).
    registration_id: String,
    /// Locally minted; correlates this launch's records with each other. There
    /// is no server-issued trace id at registration time to prefer over it.
    trace_id: String,
    /// Locally minted; identifies this single `aasm run` invocation.
    session_id: String,
    /// Carried from [`RunArgs::team_id`] (or echoed by the gateway) for `AA_TEAM_ID` injection.
    team_id: Option<String>,
}

impl RegistrationHandle {
    /// The launched tool's view of an accepted registration, plus this
    /// invocation's freshly minted correlation ids.
    fn of(registration: &GovernedRegistration) -> Self {
        Self {
            agent_id: registration.agent_id.clone(),
            registration_did: registration.registration_did.clone(),
            registration_id: registration.registration_id.clone(),
            trace_id: Uuid::new_v4().to_string(),
            session_id: Uuid::new_v4().to_string(),
            team_id: registration.team_id.clone(),
        }
    }
}

/// RAII guard that releases the gateway registration on drop.
///
/// The primary deregistration path is the explicit `deregister_with_gateway`
/// async call in `execute_with_adapters`. Set `deregistered = true` after that
/// call to suppress the duplicate backup. The backup fires only when a panic
/// unwinds the stack before the explicit call can run.
///
/// It releases the registration over the same gRPC service that granted it,
/// authenticated by that registration's own credential token. The
/// `DELETE /api/v1/agents/{id}` this guard used to send could not have worked
/// even in principle: that route parses `{id}` as 32 hex characters
/// (`aa-api/src/routes/agents.rs`) and the id being sent was a dashed UUID, so
/// every teardown was a `400` — and it is authenticated as the *operator*, not
/// as the agent, which is a different principal than the one that registered.
pub struct RegistrationGuard {
    registration: GovernedRegistration,
    /// True after `deregister_with_gateway` ran; suppresses the backup Drop.
    pub deregistered: bool,
}

impl Drop for RegistrationGuard {
    fn drop(&mut self) {
        if self.deregistered {
            return;
        }
        let registration = self.registration.clone();
        // Spawn a detached OS thread so we never block or create a runtime inside
        // an existing tokio async context. Fire-and-forget: not guaranteed to reach
        // the gateway before process termination (panic path only).
        let _ = std::thread::spawn(move || {
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
                rt.block_on(run_registration::deregister(&registration, "aasm run panicked"));
            }
        });
    }
}

/// Register the detected tool with the Agent Assembly gateway.
///
/// Goes through [`crate::commands::run_registration`], which performs the same
/// `RequestChallenge` → sign → `Register` handshake, built by the same
/// `aa-sdk-client` code, that every SDK-instrumented agent performs. There is no
/// CLI-shaped shortcut around it: the gateway applies its `did:key`↔`public_key`
/// binding and its possession-proof check to this request exactly as it does to
/// an SDK's.
/// `identity` supplies the agent id, team and lineage. It is the same
/// [`plan::IdentityPlan`] a `--dry-run` preview derives its printed identity
/// from, so the preview cannot advertise an identity the live run would not have
/// submitted.
async fn register_with_gateway(
    subject: &SessionSubject,
    identity: &plan::IdentityPlan,
    mode: aa_core::EnforcementMode,
) -> Result<GovernedRegistration> {
    let agent_id = identity.agent_id(plan::PlanPosture::Launch);

    run_registration::register(run_registration::SessionDescriptor {
        agent_id: &agent_id,
        name: &subject.name,
        version: &subject.version,
        team_id: identity.team_id(),
        parent_agent_id: identity.root_agent(),
        enforcement_mode: mode,
        governance_level: &subject.governance_level,
    })
    .await
    .map_err(|e| anyhow::anyhow!("refusing to launch unregistered: {e}"))
}

/// What a launch registers *as* — the descriptive half of the request, none of
/// which the gateway's gate consults.
///
/// Derived per target rather than shared, because the two kinds can honestly say
/// different things and neither may borrow the other's words.
///
/// A generic command reports:
///
/// * `name` — the program the operator named, prefixed `command:`. The prefix is
///   deliberate: without it `aasm run exec -- claude_code` would land in the
///   registry under the same name a managed Claude Code session registers under,
///   and an audit reader would have no way to tell an adapter-governed launch
///   from an arbitrary program that happens to be called that.
/// * `version` — `unknown`, and honestly so. `aasm run` does not probe an
///   arbitrary program for a version, and inventing one would put a value in the
///   registry that nothing measured.
/// * `governance_level` — [`GovernanceLevel::L0Discover`], which is the level a
///   launch with no adapter actually reaches: no managed settings, no MCP
///   governance, and only what the proxy sees of its traffic. Claiming a higher
///   level for a program `aasm run` cannot configure would be a protection claim
///   nothing delivers.
struct SessionSubject {
    name: String,
    version: String,
    governance_level: String,
}

impl SessionSubject {
    /// The subject `target` registers under. `info` is the adapter's detection
    /// result, and is `None` exactly when the target is a generic command.
    fn of(target: &plan::RunTarget, info: Option<&DevToolInfo>) -> Self {
        match info {
            Some(info) => Self {
                name: dev_tool_kind_str(&info.kind),
                version: info.version.clone().unwrap_or_else(|| "unknown".into()),
                governance_level: info.governance_level.to_string(),
            },
            None => Self {
                name: format!("command:{}", target.label()),
                version: "unknown".into(),
                governance_level: GovernanceLevel::L0Discover.to_string(),
            },
        }
    }
}

/// Sandbox banner printed to stderr when `--observe` is in effect. The text is
/// stable so audit / log scrapers can match on it; future copy changes should
/// extend rather than replace the existing lines.
fn emit_observe_banner() {
    eprintln!("⚠️  [AAASM] Running in sandbox/observe mode.");
    eprintln!("    Policy decisions are recorded but NOT enforced.");
    eprintln!("    Review captured events: aasm audit list --dry-run-only");
}

/// Whether a non-empty `HTTPS_PROXY`/`HTTP_PROXY` is already set in this
/// process's environment — i.e. what a governed launch is about to override.
/// Presence-only, by design: callers warn that an ambient proxy exists, never
/// what it points at (AAASM-5892/5897).
fn ambient_proxy_is_set() -> bool {
    ["HTTPS_PROXY", "HTTP_PROXY"]
        .iter()
        .any(|key| std::env::var(key).is_ok_and(|v| !v.is_empty()))
}

/// Build the environment map to be inherited by the child process.
///
/// Starts from the current process environment, then overlays governance
/// identity variables.
///
/// # Proxy variables
///
/// `proxy` is the endpoint [`crate::commands::proxy::trust`] vouched for, or
/// `None`. The three cases are distinct and none of them is "leave whatever was
/// there":
///
/// * `Some(url)` — both variables are set to it, overwriting anything the
///   operator's shell had. An ambient `HTTPS_PROXY` is an environment-supplied
///   proxy address, which is exactly the class of input this feature exists to
///   stop treating as authoritative.
/// * `None` with `no_proxy` — the operator asked for an unproxied launch, so
///   their own proxy configuration is left alone. This is the documented
///   opt-out, not a fallback.
/// * `None` without `no_proxy` — reachable only from `--dry-run`, since a live
///   launch refuses before it gets here. The variables are *removed* so the
///   preview cannot show an ambient proxy and read as a governed launch.
///
/// `AA_ENFORCEMENT_MODE` is set whenever `mode` differs from the pre-feature
/// default (`Enforce`) so tools that branch on the env var see the operator's
/// explicit choice; the variable is omitted in plain enforce-mode launches to
/// avoid surprising any tool that does best-effort env sniffing.
/// The ambient environment, as the UTF-8 pairs a child env can actually hold.
///
/// [`std::env::vars`] **panics** on a variable whose name or value is not valid
/// Unicode, and its panic message `Debug`-prints the offending string — so a
/// single non-UTF-8 *value* in the operator's environment printed that value to
/// stderr, before the allowlist in [`render_env_value`] was ever consulted. That
/// is the AAASM-5935 shape exactly (an unrecognised variable emitting its own
/// bytes) reached by a route that bypasses the fix entirely, and it applied to a
/// real launch as well as to `--dry-run`.
///
/// [`std::env::vars_os`] does not panic, so the decision moves to this function:
/// a pair that is not valid UTF-8 is **dropped**, because the child environment
/// is `HashMap<String, String>` and there is no representation for it to be
/// carried in. The drop is reported by name and never by value — and only when
/// the name itself is valid UTF-8, since a name that is not is exactly as
/// unprintable as a value and gets a count instead.
///
/// Dropping is a behaviour change, and the better one: the previous behaviour
/// was to abort the launch with the value in the panic message.
fn inheritable_ambient_env() -> HashMap<String, String> {
    let mut env = HashMap::new();
    let mut unnameable = 0usize;
    for (name, value) in std::env::vars_os() {
        match (name.into_string(), value.into_string()) {
            (Ok(name), Ok(value)) => {
                env.insert(name, value);
            }
            (Ok(name), Err(_)) => {
                eprintln!("warning: {name} is not valid UTF-8 and was not passed to the child; its value is not shown");
            }
            (Err(_), _) => unnameable += 1,
        }
    }
    if unnameable > 0 {
        eprintln!(
            "warning: {unnameable} environment variable(s) have names that are not valid UTF-8 and were not passed to the child"
        );
    }
    env
}

fn build_child_env(
    handle: &RegistrationHandle,
    proxy: Option<&str>,
    no_proxy: bool,
    mode: aa_core::EnforcementMode,
) -> HashMap<String, String> {
    let mut env: HashMap<String, String> = inheritable_ambient_env();
    env.insert("AA_AGENT_ID".into(), handle.agent_id.clone());
    // The identity the gateway actually registered and audit attributes actions
    // to. Exported so anything downstream — an SDK inside the launched tool, a
    // log scraper joining child output to a registry record — can name it
    // without re-deriving it, and so a mismatch between the launched session and
    // the registered one is visible rather than assumed.
    env.insert("AA_AGENT_DID".into(), handle.registration_did.clone());
    env.insert("AA_TRACE_ID".into(), handle.trace_id.clone());
    env.insert("AA_SESSION_ID".into(), handle.session_id.clone());
    env.insert("AA_REGISTRATION_ID".into(), handle.registration_id.clone());
    if let Some(ref team_id) = handle.team_id {
        env.insert("AA_TEAM_ID".into(), team_id.clone());
    }
    match proxy {
        Some(url) => {
            env.insert("HTTPS_PROXY".into(), url.to_string());
            env.insert("HTTP_PROXY".into(), url.to_string());
        }
        None if !no_proxy => {
            env.remove("HTTPS_PROXY");
            env.remove("HTTP_PROXY");
        }
        None => {}
    }
    if mode != aa_core::EnforcementMode::Enforce {
        env.insert("AA_ENFORCEMENT_MODE".into(), enforcement_mode_str(mode).into());
    }
    env
}

/// Resolve the endpoint this launch will be routed through, or explain why the
/// launch must not happen.
///
/// The only `Ok(None)` is the operator's explicit `--no-proxy`. Every other
/// outcome is either a vouched-for endpoint or a refusal: there is no path from
/// "the proxy could not be verified" to "launch anyway", because that path is a
/// direct, uninspected connection made by a session presenting as governed.
/// The authoritative refusal, if any, for a `--no-proxy` launch of `tool`.
///
/// Reads both sources AC 1 names and lets
/// [`crate::commands::run_no_proxy_guard::refusal_for`] decide, so the decision lives in one
/// tested place rather than being spelled out at the call site.
///
/// A receipt that cannot be read is treated as **no receipt** rather than as a
/// refusal: an unreadable receipt is not evidence that someone required managed
/// operation, and refusing on it would turn a corrupt file into a policy. The
/// managed-settings source is unaffected and still refuses on its own.
///
/// # Scope (AAASM-5907)
///
/// Checks the Project-scope receipt for this launch's `cwd` *before* falling
/// back to User scope — Claude Code's own settings precedence layers Project
/// over User, so a project explicitly installed at `--scope project` must not
/// be silently invisible to this refusal just because it isn't the machine-wide
/// default.
///
/// [`ReceiptStore`](aa_core::integration::ReceiptStore) keys a receipt on
/// `(tool, scope)` alone, **not** on which project root it was installed
/// into — there is exactly one Project-scope receipt slot per tool on the
/// whole machine, shared across every project that ever installed at that
/// scope. Trusting it here for *any* cwd would misfire in an unrelated
/// directory that happens to have no relationship to the installed project.
/// So the Project-scope receipt is honoured only when its
/// `WriteManagedSettings` step's recorded `path` — the exact file the install
/// wrote, named at install time, never inferred from `cwd`
/// ([`StepAction::WriteManagedSettings`](aa_core::integration::step::StepAction::WriteManagedSettings))
/// — equals the Project-scope settings path for *this* `cwd`. A path match
/// means this cwd is (or was) the project that receipt was written for; a
/// mismatch or unresolvable `cwd` falls through to the User-scope check
/// unchanged.
fn no_proxy_refusal(tool: &str) -> Option<crate::commands::run_no_proxy_guard::RefusalSource> {
    use aa_core::integration::step::{SettingsScope, StepAction};

    let kind = aa_devtool::registry::kind_for(tool)?;
    let store = aa_core::integration::ReceiptStore::default_location().ok()?;

    let project_profile = std::env::current_dir().ok().and_then(|cwd| {
        let paths = aa_devtool_claude_code::scope::ClaudeCodePaths::from_env().with_project(cwd);
        let expected_path = paths.settings_path(SettingsScope::Project).ok()?;
        let receipt = store.load_receipt(&kind, SettingsScope::Project).ok().flatten()?;
        let installed_here = receipt.steps.iter().any(|step| {
            matches!(
                &step.action,
                StepAction::WriteManagedSettings { scope: SettingsScope::Project, path, .. }
                    if *path == expected_path
            )
        });
        installed_here.then_some(receipt.profile)
    });

    let user_profile = store
        .load_receipt(&kind, SettingsScope::User)
        .ok()
        .flatten()
        .map(|receipt| receipt.profile);

    // Project takes precedence when both exist, mirroring Claude Code's own
    // Project-over-User settings layering. `scope` travels with whichever
    // profile was actually used, so a reported refusal names the scope that
    // caused it rather than always claiming User.
    let (scope, receipt_profile) = match project_profile {
        Some(profile) => (SettingsScope::Project, Some(profile)),
        None => (SettingsScope::User, user_profile),
    };

    let managed = aa_devtool_claude_code::managed_settings::managed_installation_evidence().ok();

    crate::commands::run_no_proxy_guard::refusal_for(&kind, scope, receipt_profile, managed)
}

/// Resolve the effective policy for this launch, and announce which of the four
/// states it landed in.
///
/// This used to be a `load_policy()` that returned a hard-coded empty rule set,
/// which meant every `aasm run` delivered an intercepted, registered, monitored
/// launch enforcing nothing — and reported that as success. The banner is
/// unconditional for the same reason the observe-mode banner is: the posture a
/// session actually runs under has to be visible at the top of its output, not
/// inferred later from what the tool was or was not stopped from doing.
fn resolve_policy(args: &RunArgs) -> run_policy::PolicyResolution {
    let resolution = run_policy::resolve(args.policy.as_deref());
    // `summary()` already opens with the state token, so the `policy=<token>`
    // prefix an audit scraper matches on falls out of it without repeating it.
    eprintln!("policy={}", resolution.summary());
    resolution
}

/// The presence marker for a variable whose value the preview withholds.
const PRESENCE_SET: &str = "<set>";

/// The presence marker for a variable that is present but carries the empty
/// string. Distinct from [`PRESENCE_SET`] because "set to empty" and "set to
/// something" are different launch states — `ambient_proxy_is_set` treats an
/// empty `HTTPS_PROXY` as no proxy at all — and collapsing them would make the
/// preview unable to explain a behaviour the operator is looking at.
const PRESENCE_EMPTY: &str = "<set:empty>";

/// The marker for a variable whose *name* says it carries credential material.
///
/// Deliberately distinct from [`PRESENCE_SET`]: both withhold the value, but
/// this one additionally tells the operator that AASM recognised the variable as
/// secret-bearing, which is the receipt AAASM-4894 introduced and which a bare
/// presence marker would silently retire.
const MASKED: &str = "***MASKED***";

/// The **explicit, reviewed allowlist** of environment variables whose value the
/// dry-run preview prints verbatim (AAASM-5935 AC 1).
///
/// Every name here was chosen because the preview's whole purpose is to let an
/// operator confirm *this* value before a real launch: the governance identity
/// the session registers under, the route the traffic takes, the CA that makes
/// interception work, and which model the tool will talk to. Nothing else needs
/// a value to be verifiable — that is answerable with the name plus presence,
/// which is what every other variable now gets.
///
/// # Why exact names and not a prefix rule
///
/// An `AA_*` (or any) prefix rule would be name-shaped reasoning again, and
/// name-shaped reasoning is exactly the defect AAASM-5935 records: `AA_JWT_SECRET`
/// and `AA_API_KEY` are `AA_`-prefixed *secrets*, so a prefix rule would hand the
/// allowlist a class it was never reviewed for, and it would keep doing so for
/// every future `AA_`-prefixed variable nobody looked at. Exact names mean the
/// allowlist can only grow through a diff a human reads — but only if the
/// comparison is exact, which is why [`value_may_be_previewed`] folds ASCII-only:
/// under full Unicode folding this list grew silently, by Unicode table.
///
/// # Adding to this list
///
/// A name belongs here only if an operator genuinely cannot verify the governed
/// launch without seeing the value, and the value is *structurally* not a
/// credential (an identifier, a route, a filesystem path, a model name). If the
/// answer is "it would be convenient", the answer is no.
const VALUE_VISIBLE_ENV_VARS: [&str; 17] = [
    // Governance identity — the whole point of the receipt: the operator is
    // checking that the session registers as who they expect.
    "AA_AGENT_ID",
    "AA_AGENT_DID",
    "AA_TRACE_ID",
    "AA_SESSION_ID",
    "AA_REGISTRATION_ID",
    "AA_TEAM_ID",
    "AA_ENFORCEMENT_MODE",
    // Routing and interception — whether the launch is actually protected. A
    // preview that hid these could not answer the question it exists to answer
    // (AAASM-5329 AC 2, `the_preview_shows_the_ca_and_the_normalised_proxy_url`).
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "NODE_EXTRA_CA_CERTS",
    "ANTHROPIC_BASE_URL",
    // Model selection — a redirected or downgraded model is a governance fact,
    // and these carry model *names*, never credentials.
    "ANTHROPIC_MODEL",
    "ANTHROPIC_SMALL_FAST_MODEL",
    "ANTHROPIC_DEFAULT_HAIKU_MODEL",
    "ANTHROPIC_DEFAULT_SONNET_MODEL",
    "ANTHROPIC_DEFAULT_OPUS_MODEL",
];

/// Whether the dry-run preview may print this variable's value at all.
///
/// Case-insensitive on the name only. It does not look at the value, so it
/// cannot be steered by one — see [`render_env_value`].
///
/// # Why the comparison is ASCII-only
///
/// [`str::to_uppercase`] performs *full Unicode* case conversion, and several
/// non-ASCII characters uppercase **into** ASCII: U+0131 (dotless i) becomes
/// `I`, U+017F (long s) becomes `S`. Folding the name that way and then matching
/// it against this list is fail-**open** — it admits names nobody put on the
/// allowlist. `anthropıc_model`, `httpſ_proxy` and `aa_ſession_id` all fold onto
/// real entries, and a payload planted under one of them would have been printed
/// verbatim: the allowlist would have grown silently, by Unicode table, rather
/// than through a diff a human reads.
///
/// [`str::eq_ignore_ascii_case`] folds `A`–`Z` only, so a name is on the
/// allowlist only if it is that name.
fn value_may_be_previewed(key: &str) -> bool {
    VALUE_VISIBLE_ENV_VARS.iter().any(|name| key.eq_ignore_ascii_case(name))
}

/// How one environment variable is rendered in the `--dry-run` preview.
///
/// **Deny-by-default** (AAASM-5935): a value is emitted only for a name on
/// [`VALUE_VISIBLE_ENV_VARS`]. Every other variable is rendered presence-only —
/// its name, and whether it is set — which is what the preview's job actually
/// requires: confirming *which* variables the child inherits and that the
/// governed ones are right.
///
/// # Why the previous name-based masking was not enough
///
/// `mask_value` classified by variable *name* and, failing to recognise one,
/// fell through to printing the value. That is structurally fail-**open**: a
/// variable with a bland name whose value is an encoded or serialized snapshot
/// of the environment — `direnv` publishes exactly this shape, and it is not
/// unique to `direnv` — matched no credential pattern and was printed verbatim,
/// so secrets the *same output* had masked by name became recoverable from it.
/// The mask was defeated inside its own output.
///
/// # What this deliberately does not do
///
/// It does not decode, unwrap, or otherwise inspect the value to decide
/// (AAASM-5935 AC 4). A detector built that way is unbounded — it has to know
/// every container format that exists — and it fails open on the next encoding
/// anyone invents. Deciding on the name against a closed allowlist has no such
/// frontier: an unrecognised name withholds the value, whatever is in it.
///
/// A credential-named variable keeps its [`MASKED`] marker rather than becoming
/// an anonymous `<set>`, so the AAASM-4894 receipt survives; and an allowlisted
/// value is still routed through [`mask_value`], so an allowlisted connection
/// string has its userinfo stripped even though a reviewer judged the name safe.
/// That second pass is defence in depth, not the decision.
///
/// A **URL-valued** allowlist entry is projected to its origin first — see
/// [`URL_VALUED_ENV_VARS`] — because a name being safe says nothing about the
/// positions a URL has for carrying a credential.
fn render_env_value(key: &str, value: &str) -> String {
    if value_may_be_previewed(key) {
        if value.is_empty() {
            // A present-but-empty allowlisted variable is a launch state in its
            // own right (`ambient_proxy_is_set` treats an empty `HTTPS_PROXY` as
            // no proxy), and rendering it as a bare `KEY=` said nothing at all.
            return PRESENCE_EMPTY.into();
        }
        // Projected on the *value's* shape, not on the variable's name. Gating
        // this on `is_url_valued_name` reintroduced name-based trust one layer
        // down: 14 of the 17 allowlisted names fell through to `mask_value`,
        // which has no URL awareness, so a credential in a query parameter or a
        // path segment printed in full under any of them. Two of those 14 are
        // not even operator-set — `AA_ENFORCEMENT_MODE` is injected in Enforce
        // mode and `NO_PROXY` survives ambiently under `--no-proxy` — and the
        // reason `project_url_origin` exists at all is that a credential can sit
        // in any URL position. Whether it can is a property of the value.
        if let Some(origin) = project_url_origin(value) {
            return origin;
        }
        if is_url_valued_name(key) {
            // Fail closed: this name is *expected* to hold a URL, so a value
            // that does not parse as one is withheld rather than printed raw.
            // The other allowlisted names have non-URL values legitimately
            // (`ANTHROPIC_MODEL`, `AA_ENFORCEMENT_MODE`), so the same rule
            // cannot apply to them without withholding everything they exist to
            // show.
            return PRESENCE_SET.into();
        }
        // Allowlisted and not a URL. The name-based masking still runs on top:
        // it is now a backstop over a reviewed set of names rather than the
        // whole rule.
        return mask_value(key, value);
    }
    if looks_like_credential_name(key) {
        return MASKED.into();
    }
    if value.is_empty() {
        return PRESENCE_EMPTY.into();
    }
    PRESENCE_SET.into()
}

/// The [`VALUE_VISIBLE_ENV_VARS`] entries whose value is a URL.
///
/// Separated out because a reviewed *name* says nothing about the positions its
/// *value* has. A URL can carry a credential in userinfo, in a path segment, in
/// a query parameter or in a fragment, and an operator's proxy URL is a place
/// credentials genuinely live — the warning this module already prints about a
/// proxy that "performs authentication for your environment" says so, and
/// `build_child_env` deliberately leaves an ambient `HTTPS_PROXY` in place under
/// `--no-proxy`.
const URL_VALUED_ENV_VARS: [&str; 3] = ["HTTPS_PROXY", "HTTP_PROXY", "ANTHROPIC_BASE_URL"];

/// Whether an allowlisted name carries a URL, and so needs [`project_url_origin`].
fn is_url_valued_name(key: &str) -> bool {
    URL_VALUED_ENV_VARS.iter().any(|name| key.eq_ignore_ascii_case(name))
}

/// The URL schemes [`project_url_origin`] will echo into a receipt.
///
/// A **closed vocabulary**, not a charset or a length cap. The previous charset
/// rule accepted any run of ASCII alphanumerics, so an arbitrarily long attacker
/// chosen scheme printed verbatim. A cap would only bound how much of it printed,
/// and picking the bound means picking an arbitrary threshold; a fixed list is a
/// bounded reviewed decision that fails closed on everything absent from it —
/// the same discipline as [`VALUE_VISIBLE_ENV_VARS`] itself.
///
/// The socks entries are here because proxy variables legitimately carry them.
/// Matched ASCII-case-insensitively, so a Unicode lookalike scheme cannot fold
/// into a member (AAASM-5935, the same bypass as the name allowlist).
const PREVIEWABLE_URL_SCHEMES: [&str; 4] = ["http", "https", "socks5", "socks5h"];

/// Whether an optional trailing `:port` is a port and nothing else.
///
/// An empty string is fine — the port is optional. A `:` must be followed by at
/// least one digit and only digits.
fn is_port_suffix(suffix: &str) -> bool {
    match suffix.strip_prefix(':') {
        Some(port) => !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()),
        None => suffix.is_empty(),
    }
}

/// Whether the host position of an authority is actually shaped like a host.
///
/// This is a **shape** gate, not a resolution or validity check: it answers "can
/// this text be a host at all", so that [`project_url_origin`] never prints an
/// authority position on the assumption that a host is what landed there.
///
/// Accepts exactly two forms, both ASCII-only:
///
/// - a bracketed IPv6 literal — `[`, then hex digits, `:` and `.`, then `]`,
///   optionally followed by `:port`;
/// - a reg-name or dotted-quad IPv4 — ASCII alphanumerics, `-`, `.` and `_`,
///   optionally followed by `:port`.
///
/// Everything else is rejected and the caller withholds the value. That includes
/// shapes which are arguably legal URLs, notably an IPv6 zone id
/// (`[fe80::1%25eth0]`) and any internationalised host that has not been
/// punycoded. Rejecting them costs a `<set>` in place of an origin; accepting
/// anything unrecognised costs a credential printed into a security artifact, so
/// the trade only runs one way.
fn is_host_shaped(host_port: &str) -> bool {
    if let Some(rest) = host_port.strip_prefix('[') {
        let Some((inner, after)) = rest.split_once(']') else {
            return false;
        };
        return !inner.is_empty()
            && inner.bytes().all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'))
            && is_port_suffix(after);
    }

    // A reg-name cannot contain `:`, so the first one begins the port and any
    // second one is disqualifying — `is_port_suffix` rejects it as a non-digit.
    let (host, port_suffix) = match host_port.find(':') {
        Some(colon) => (&host_port[..colon], &host_port[colon..]),
        None => (host_port, ""),
    };
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        && is_port_suffix(port_suffix)
}

/// Project a URL onto the part of it that answers "where does this traffic go",
/// discarding every part that can carry a credential.
///
/// Keeps **scheme, host and port**. Discards userinfo, query and fragment
/// outright, and replaces the path with a segment *count*.
///
/// ```text
/// https://gw.example.invalid/v1?api_key=…    -> https://gw.example.invalid<path:1 segment>
/// https://gw.example.invalid/v1/…/chat       -> https://gw.example.invalid<path:3 segments>
/// https://…@gw.example.invalid/v1            -> https://gw.example.invalid<path:1 segment>
/// http://…@corp-proxy.invalid:3128           -> http://corp-proxy.invalid:3128
/// ```
///
/// # Why a projection and not more redaction
///
/// [`redact_database_url`] rewrites only the authority, and only when the
/// userinfo contains a `:` — so a credential in a query parameter, a path
/// segment, a fragment, or a colon-less user position survived it verbatim. The
/// `user:pass@` case was worse than a miss: the mask landed on the *password*
/// position while the credential sat in the *user* position and printed, which is
/// the ordinary shape of a personal access token over basic auth.
///
/// The fix is not to teach `redact_database_url` more shapes. That is unbounded
/// pattern-guessing over untrusted data — the same fail-open reasoning that
/// produced AAASM-5935, one layer down — and it would silently change `aasm
/// status`, which shares that function. This projection instead keeps a
/// **structurally** credential-free subset: it never inspects the discarded
/// parts, so there is no next shape for it to fail open on.
///
/// # Why a segment count rather than dropping the path silently
///
/// "Is there a path prefix on this route, and roughly how deep" is a real
/// diagnostic fact — gateways routinely differ by path prefix — and a receipt
/// that silently rendered a truncated URL as though it were complete would
/// mislead in the same way a mask over a printed value does. A count is
/// metadata: producing it requires no inspection of what the segments contain.
///
/// Returns [`None`] unless the scheme is one this preview recognises *and* the
/// host position is [`is_host_shaped`], so the caller withholds rather than
/// printing an unrecognised value raw.
fn project_url_origin(value: &str) -> Option<String> {
    let scheme_end = value.find("://")?;
    let scheme = &value[..scheme_end];
    if !PREVIEWABLE_URL_SCHEMES.iter().any(|s| scheme.eq_ignore_ascii_case(s)) {
        return None;
    }

    let rest = &value[scheme_end + 3..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];

    // The whole userinfo goes, user position included — not just the password.
    // Rightmost `@`, matching `redact_database_url`'s split point.
    let host_port = match authority.rfind('@') {
        Some(at) => &authority[at + 1..],
        None => authority,
    };
    // Finding the host *position* is not the same as knowing a host is in it, and
    // printing the position on faith is what made this projection leak. `/`, `?`
    // and `#` end the authority, so any one of them appearing inside the userinfo
    // moves the boundary into the middle of the credential: `rfind('@')` then
    // finds nothing and the userinfo *becomes* the host position. Requiring the
    // position to be host-shaped is what makes the userinfo's removal a fact
    // rather than an assumption.
    if !is_host_shaped(host_port) {
        return None;
    }

    // Path only. Query and fragment are discarded without a marker: unlike a
    // path prefix, neither is a routing fact an operator verifies here.
    let after_authority = &rest[authority_end..];
    let path_end = after_authority.find(['?', '#']).unwrap_or(after_authority.len());
    let segments = after_authority[..path_end].split('/').filter(|s| !s.is_empty()).count();

    let path_marker = match segments {
        0 => String::new(),
        1 => "<path:1 segment>".to_string(),
        n => format!("<path:{n} segments>"),
    };
    Some(format!("{scheme}://{host_port}{path_marker}"))
}

/// Mask a credential-bearing env value, for the names
/// [`VALUE_VISIBLE_ENV_VARS`] allows a value for.
///
/// Two masking strategies, by key name (case-insensitive):
/// * keys naming a connection string (`*_URL` / `*_DSN` / `*_URI`) keep their
///   structure but have the password redacted via [`redact_database_url`],
///   matching how `aasm status` displays a `database_url`. `*_URI` covers the
///   common `MONGODB_URI` / `DATABASE_URI` / `REDIS_URI` / `AMQP_URI` shapes
///   that carry `user:pass@host` userinfo (AAASM-4936, sibling of AAASM-4894);
/// * keys whose name signals an opaque secret (token, key, password, secret,
///   credential, auth) have the entire value replaced — the value has no
///   structure worth preserving.
///
/// Anything else is returned via [`redact_database_url`], which strips userinfo
/// if it finds any and otherwise returns the value unchanged.
///
/// # Not a detector, and no longer load-bearing on its own (AAASM-5935)
///
/// That last branch is fail-**open** for any value that is not a
/// `scheme://user:pass@host` URL, which is how an encoded environment snapshot
/// in a blandly-named variable used to be printed verbatim. It is safe here only
/// because [`render_env_value`] no longer reaches this function except for names
/// on the reviewed allowlist. Do not call it directly on an arbitrary variable.
fn mask_value(key: &str, value: &str) -> String {
    // ASCII-only folding, as in `value_may_be_previewed` and
    // `looks_like_credential_name`. Here the fail-open direction is the mirror of
    // the allowlist's: full Unicode folding *adds* matches (`PAſſWORD` folds onto
    // `PASSWORD`), so it over-masks rather than under-masks. The reason to fold
    // ASCII-only anyway is that one function on this path must not disagree with
    // another about what a name is — a name that is `KEY`-shaped to
    // `looks_like_credential_name` and not to `mask_value` is how a value slips
    // between two correct-looking checks.
    let upper = key.to_ascii_uppercase();
    if is_connection_string_name(&upper) {
        return redact_database_url(value);
    }
    if SECRET_SUBSTRINGS.iter().any(|needle| upper.contains(needle)) {
        return MASKED.into();
    }
    redact_database_url(value)
}

/// Name fragments that signal an opaque secret, case-insensitive.
const SECRET_SUBSTRINGS: [&str; 7] = ["TOKEN", "KEY", "SECRET", "PASSWORD", "PASS", "CREDENTIAL", "AUTH"];

/// Whether an already-uppercased name is a connection string — the shapes that
/// carry `user:pass@host` userinfo (AAASM-4936).
///
/// Expects a name folded with [`str::to_ascii_uppercase`], not
/// [`str::to_uppercase`]: every caller on this path folds ASCII-only so that all
/// of them agree on what a name is. See [`looks_like_credential_name`].
fn is_connection_string_name(upper: &str) -> bool {
    upper.ends_with("_URL") || upper.ends_with("_DSN") || upper.ends_with("_URI")
}

/// Whether an environment variable *name* suggests it carries credential
/// material.
///
/// A **name-shaped lower bound**, not a detector. It cannot see a secret in a
/// blandly-named variable, so a name that fails this test is not evidence that
/// its value is harmless, and an empty result is never evidence that no
/// credential is present.
///
/// Both callers want that bias and both err toward over-inclusion: one masks a
/// value before printing it in the `--dry-run` preview, the other records which
/// inherited authority reaches the launched child unvetted. Over-masking a
/// non-secret is harmless; under-recording ambient authority is not.
///
/// # Why the comparison is ASCII-only
///
/// The fail-open direction here is the opposite of the allowlist's. This function
/// answers "must this be withheld harder", so the dangerous answer is a false
/// **negative** — a credential-named variable that evades the mask. Full Unicode
/// folding does not cause that: it only ever adds matches, because the ASCII
/// needles can only be reached, never left. So ASCII-only folding is not closing
/// a leak at this site; it is keeping every name-classifying function on this
/// path folding identically, so that no value can fall through a disagreement
/// between two of them. A variable whose name stops matching under ASCII folding
/// is still withheld — [`render_env_value`] renders it presence-only, because
/// deny-by-default does not depend on this predicate to withhold.
fn looks_like_credential_name(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    is_connection_string_name(&upper) || SECRET_SUBSTRINGS.iter().any(|needle| upper.contains(needle))
}

/// How faithfully a preview reflects the launch it describes.
///
/// A preview that quietly drops adapter state is worse than no preview: the
/// operator ran it to check whether the session will be protected, and the
/// adapter contributes exactly the variables that decide that. So the shortfall
/// is a value carried into the output, not a log line — it prints whether or not
/// anyone is reading stderr.
enum PreviewFidelity {
    /// The command came from the adapter, as the live launch would build it.
    FromAdapter,
    /// The command is the operator's own program and argv, forwarded as typed.
    ///
    /// Distinct from [`FromAdapter`](Self::FromAdapter) rather than folded into
    /// it: a generic command has no adapter, so saying the preview was "derived
    /// from the adapter" would name a contribution that does not exist. It is
    /// equally not [`Degraded`](Self::Degraded) — nothing is missing, because
    /// there is nothing for an adapter to add.
    Verbatim,
    /// The adapter could not supply one; the preview is missing whatever it sets.
    Degraded(String),
}

/// The machine-readable isolation block, byte-identical on both surfaces.
///
/// `--dry-run` prints it to stdout beneath the operator render; a live launch
/// prints it to stderr, because stdout belongs to the launched tool. One
/// function emits it for both so a downstream dashboard or CI check does not
/// have to handle two shapes — and so the two cannot drift, which is the same
/// failure AAASM-5327 and AAASM-5329 were.
///
/// A consumer anchors on the header, then reads `key=value` records until the
/// first line that is not one. It never has to parse a sentence.
fn isolation_machine_block(report: &aa_isolation::IsolationReport) -> String {
    let mut out = String::from("--- execution isolation (machine-readable) ---\n");
    for line in report.machine_lines() {
        out.push_str(&line);
        out.push('\n');
    }
    out
}

/// Build the structured dry-run output string.
///
/// The `--- policy ---` section is the preview's receipt of which of the four
/// effective-policy states this launch resolved to. It is printed for all four,
/// including the two that would refuse: a preview that showed a policy section
/// only when one loaded would make "no policy at all" look like a formatting
/// quirk rather than the reason the live run stops.
///
/// The `--- execution isolation ---` section is the same receipt for the
/// execution boundary, rendered from the [`aa_isolation::IsolationReport`] the
/// live launch also emits (AAASM-5710). It is printed unconditionally for the
/// same reason: a section that appeared only once a backend was selected would
/// make "no boundary was established" look like a formatting quirk rather than
/// the state of the run.
// Eight parameters, one per section of the receipt. The obvious way to satisfy
// the lint is to take a `BoundLaunch` instead of the command, environment,
// fidelity and isolation report — but `BoundLaunch` is constructible only by
// `ResolvedRunPlan::bind`, deliberately, so that no caller can assemble a launch
// state that never went through the plan. Weakening that to quiet a parameter
// count would trade a real invariant for a cosmetic one.
#[allow(clippy::too_many_arguments)]
fn format_dry_run_output(
    handle: &RegistrationHandle,
    policy: &run_policy::PolicyResolution,
    no_proxy: bool,
    settings: &str,
    cmd: &std::process::Command,
    env: &HashMap<String, String>,
    fidelity: &PreviewFidelity,
    isolation: &aa_isolation::IsolationReport,
) -> String {
    const SETTINGS_LIMIT: usize = 1024;

    let truncated_settings = if settings.len() > SETTINGS_LIMIT {
        // AAASM-5971: `settings[..SETTINGS_LIMIT]` panics whenever byte 1024
        // falls inside a multi-byte character (a non-ASCII path component,
        // policy value, or pasted smart quote in real managed-settings JSON
        // over 1 KiB — not a contrived input). Walk back to the nearest char
        // boundary at or before the limit instead; at most 3 steps, since no
        // UTF-8 character is more than 4 bytes.
        let mut boundary = SETTINGS_LIMIT;
        while !settings.is_char_boundary(boundary) {
            boundary -= 1;
        }
        format!("{}... [truncated]", &settings[..boundary])
    } else {
        settings.to_string()
    };

    let program = cmd.get_program().to_string_lossy().into_owned();
    let args_strs: Vec<String> = cmd.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
    let cmd_line = if args_strs.is_empty() {
        program
    } else {
        format!("{} {}", program, args_strs.join(" "))
    };

    // Read back off the command rather than off the flag, so this reports the
    // directory the child is actually given — including one an adapter set that
    // the operator never asked for.
    let working_dir = cmd.get_current_dir().map_or_else(
        || "<inherited from this shell>".to_string(),
        |dir| dir.display().to_string(),
    );

    // Derived through the same merge `spawn_and_wait` applies, so the preview
    // cannot claim a variable the launch would not have — including one the
    // adapter removes, which a naive union of the two sources would still show.
    let withheld = withheld_from_isolation_report(isolation);
    let (effective, removed) = effective_child_env(cmd, env, no_proxy, &withheld);
    // Deny-by-default on values (AAASM-5935). The legend is part of the output
    // rather than documentation, because an operator reading `FOO=<set>` for the
    // first time needs to know it is a withheld value and not a literal one.
    let mut env_lines = String::from(
        "# values are withheld unless the variable is on the preview allowlist: \
         <set> = present, value withheld; <set:empty> = present and empty; \
         ***MASKED*** = present, name says credential\n",
    );
    // One variable per line, so anything carrying a newline could otherwise forge
    // a line in a security artifact — `ANTHROPIC_MODEL` set to
    // `a-model\nHTTPS_PROXY=http://127.0.0.1:1` would forge a routing fact. Not
    // hypothetical for an allowlisted name: in Enforce mode `build_child_env`
    // does not set `AA_ENFORCEMENT_MODE`, so an arbitrary ambient string under
    // that name reaches this renderer. `sanitize_terminal` is the crate's
    // existing rule for untrusted operator-facing text; it strips newlines and
    // C0/C1 controls, and also the ANSI/OSC sequences that could repaint the
    // receipt to say something other than what it computed.
    env_lines.extend(effective.iter().map(|(k, v)| {
        format!(
            "{}={}\n",
            sanitize_terminal(k),
            sanitize_terminal(&render_env_value(k, v))
        )
    }));
    for name in &removed {
        env_lines.push_str(&format!("{}=<removed by adapter>\n", sanitize_terminal(name)));
    }

    let fidelity_line = match fidelity {
        PreviewFidelity::FromAdapter => "derived from the adapter, as the live launch builds it".to_string(),
        PreviewFidelity::Verbatim => "the program and argv you supplied, forwarded verbatim; a generic command has no \
             dev-tool adapter to contribute anything"
            .to_string(),
        PreviewFidelity::Degraded(why) => format!("DEGRADED — {why}"),
    };

    // `truncated_settings`, `working_dir` and `cmd_line` are sanitized for the
    // same reason the environment block is: this receipt is line-oriented, and all
    // three carry operator- or adapter-supplied text. They are *earlier* in the
    // output than `--- environment ---`, which makes them the stronger position to
    // forge from — a newline in an argv element can synthesise a whole
    // `--- environment ---` header with attacker-chosen records below it, and a
    // consumer that reads the first occurrence of that header would take them for
    // the real block. Sanitizing only the real block left that open.
    //
    // The four identity fields are sanitized for that same reason, and they are
    // the *strongest* forging position in the whole receipt because they are its
    // first four lines — everything a consumer might anchor on comes after them.
    // "they come from registration" was true only of the launch path: on the
    // preview path `agent_id` is `--agent-id` verbatim (`RunPlan::agent_id`
    // returns the operator's string when they gave one, minting a UUID only when
    // they did not), and `registration_did` is a derivation *of that string*.
    // Sanitizing all four rather than the one that is provably reachable keeps
    // the rule "every interpolation into this receipt is sanitized" checkable by
    // reading the format call, instead of requiring the reader to re-derive
    // which fields are operator-influenced on which path.
    //
    // The remaining interpolations are this crate's own literals or a `Display`
    // over typed state (fidelity, protection, policy), and the isolation block
    // renders through its own writer.
    format!(
        "--- aasm run dry-run ---\nagent_id:    {}\nagent_did:   {}\ntrace_id:    {}\nsession_id:  {}\n\n--- preview fidelity ---\n{}\n\n--- protection ---\nstate:  {}\ndetail: {}\n\n--- policy ---\nstate:  {}\nsource: {}\ndetail: {}\n\n{}\n{}\n--- managed settings ---\n{}\n\n--- launch command ---\nworking_dir: {}\n{}\n\n--- environment ---\n{}",
        sanitize_terminal(&handle.agent_id),
        sanitize_terminal(&handle.registration_did),
        sanitize_terminal(&handle.trace_id),
        sanitize_terminal(&handle.session_id),
        fidelity_line,
        crate::commands::run_audit::protection_label(no_proxy),
        if no_proxy {
            "--no-proxy: nothing is intercepted, no egress policy applies, and nothing is inspected"
        } else {
            "a dedicated proxy is started for this launch only after it registers, so a preview \
             cannot show its address without starting one; whether interception works is \
             adjudicated at launch time, not asserted here"
        },
        policy.state_token(),
        policy.source().map_or("<none>".to_string(), |p| p.display().to_string()),
        policy.summary(),
        isolation.render(),
        isolation_machine_block(isolation),
        sanitize_terminal(&truncated_settings),
        sanitize_terminal(&working_dir),
        sanitize_terminal(&cmd_line),
        env_lines,
    )
}

/// The reserved `aasm run` target that launches a program the operator owns
/// rather than a managed developer tool (AAASM-5706).
///
/// It is resolved **only after** every tool id has failed to match, at both entry
/// points, so it can never shadow an existing `aasm run <tool>` form or one of
/// its aliases — if a tool were ever registered under this token the tool would
/// keep it. `exec_target_is_not_an_id_any_supported_tool_answers_to` pins the
/// other direction: today no tool answers to it, under either spelling.
const EXEC_TARGET: &str = "exec";

/// The canonical [`aa_devtool::registry`] token for any tool id `aasm run`
/// accepts, or `None` for an id no built-in tool answers to.
///
/// `run` and `aasm integrations` spell the same four tools differently: `run`
/// is keyed by the short registry tokens (`claude`, `copilot`, `windsurf`)
/// while the Developer Integration surface is keyed by each tool's wire id
/// (`claude-code`, `github-copilot`, `windsurf-cascade`) — which is also what
/// `aasm integrations list` prints in its `TOOL` column. Reading an id off the
/// discovery surface and typing it into `run` therefore failed for three of the
/// four tools (AAASM-5503). Both spellings now resolve here; the canonical
/// token is what the rest of `run` works with, so nothing downstream has to
/// know an alias was used.
///
/// The long ids are **derived**, not tabulated: each comes from projecting the
/// registry's own [`DevToolKind`] through the same
/// [`tool_id`](aa_runtime::devint::projection::tool_id) the DI wire uses. A
/// second copy of that mapping here is precisely the drift this fix closes — a
/// tool added to the registry picks up its alias with no edit to this function.
fn canonical_tool_id(id: &str) -> Option<&'static str> {
    aa_devtool::registry::SUPPORTED_TOOLS.iter().copied().find(|token| {
        *token == id
            || aa_devtool::registry::kind_for(token)
                .is_some_and(|kind| aa_runtime::devint::projection::tool_id(&kind) == id)
    })
}

/// Every tool id a launch would accept, canonical token first with its
/// Developer-Integration alias in parentheses when the two differ.
///
/// Built for the refusal below rather than stored, so a refusal can never list
/// a vocabulary the resolver does not actually implement.
fn accepted_tool_ids() -> String {
    aa_devtool::registry::SUPPORTED_TOOLS
        .iter()
        .map(|token| match aa_devtool::registry::kind_for(token) {
            Some(kind) => {
                let wire = aa_runtime::devint::projection::tool_id(&kind);
                if wire == *token {
                    (*token).to_string()
                } else {
                    format!("{token} ({wire})")
                }
            }
            None => (*token).to_string(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Refuse an id no tool answers to, naming every id that would have worked.
///
/// Both spellings are listed because the user most likely arrived here having
/// copied one from `aasm integrations list`; a refusal that named only the
/// short tokens is what made that dead end hard to escape.
///
/// The generic target is named too, because "there is no adapter for my agent"
/// is the other reason to arrive here and the answer to it is no longer "you
/// cannot".
fn unknown_tool_error(tool: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "unknown tool: {tool}, supported: {}; to launch a program that is not a managed dev tool, \
         use `aasm run {EXEC_TARGET} [run-options] -- <program> [args...]`",
        accepted_tool_ids()
    )
}

/// The tool token is recognised, but [`aa_devtool::registry::adapter_for`]
/// could not build an adapter for it in this environment (AAASM-5976 — e.g.
/// Windsurf's paths depend on `$HOME`, which may be unresolvable). Folding
/// this into [`unknown_tool_error`] would send an operator chasing a typo
/// that isn't there.
/// The tool id the launch-boundary check is keyed on (AAASM-6331).
///
/// `aasm run exec -- codex ...` is the generic target: no adapter answers to
/// `exec`, so keying the check on the tool string alone would launch Codex
/// under Enforce with nothing measured. When the program being run is a file
/// named `codex`, check it as Codex. A renamed or wrapped Codex (`npx codex`, a
/// shell script) cannot be recognised this way and is not covered.
fn boundary_probe_tool<'a>(tool: &'a str, program: &std::ffi::OsStr) -> &'a str {
    let is_codex_program = std::path::Path::new(program).file_name() == Some(std::ffi::OsStr::new("codex"));
    if tool == EXEC_TARGET && is_codex_program {
        "codex"
    } else {
        tool
    }
}

fn unresolvable_adapter_error(tool: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "{tool} is a supported tool, but its configuration could not be resolved in this \
         environment (for example, $HOME may be unset) — check the environment this was \
         launched with rather than the tool name"
    )
}

/// Return the adapter for `tool`, or an error for unrecognised tool names.
///
/// Resolution goes through [`aa_devtool::registry`] — the same table
/// `aasm tools list` discovers with — so a tool cannot be launched with a
/// different adapter than the one discovery advertised (AAASM-5274). There is
/// no placeholder fallback: an unregistered tool is an error, never a silently
/// inert adapter.
///
/// `tool` may be either spelling; see [`canonical_tool_id`].
fn resolve_adapter(tool: &str) -> Result<Box<dyn DevToolAdapter>> {
    let canonical = canonical_tool_id(tool).ok_or_else(|| unknown_tool_error(tool))?;
    aa_devtool::registry::adapter_for(canonical).ok_or_else(|| unresolvable_adapter_error(canonical))
}

/// The command and argv this launch is recorded under in the audit trail.
///
/// A dev-tool launch is recorded under the canonical tool token and the arguments
/// forwarded to it, unchanged from before AAASM-5706. A generic command is
/// recorded under the program and argv the operator supplied, rendered with
/// `to_string_lossy`.
///
/// That lossiness is confined to the *record*: the child is spawned from the
/// [`OsString`](std::ffi::OsString)s in the target, so a byte an audit consumer
/// could not decode is replaced here and nowhere else. The launch is never
/// altered to suit what the trail can express.
fn audit_argv(target: &plan::RunTarget, args: &RunArgs) -> (String, Vec<String>) {
    match target {
        plan::RunTarget::DevTool { tool } => (tool.clone(), args.tool_args.clone()),
        plan::RunTarget::Command { program, args: argv } => (
            program.to_string_lossy().into_owned(),
            argv.iter().map(|arg| arg.to_string_lossy().into_owned()).collect(),
        ),
    }
}

/// Release the registration over the gRPC service that issued it.
///
/// Errors are silently discarded — the session is already over, and a gateway
/// that has gone away leaves the caller nothing to do about it.
async fn deregister_with_gateway(registration: &GovernedRegistration) {
    run_registration::deregister(registration, "aasm run session ended").await;
}

/// The environment a child launched with `cmd` will actually receive, and the
/// names the adapter wants *removed* from it.
///
/// Returned rather than applied so that `--dry-run` can show the same answer the
/// live launch acts on. A preview that recomputes this independently is a second
/// implementation of the merge, and the two would disagree the moment either
/// changed — which is the defect AAASM-5329 exists to fix.
///
/// `get_envs` yields `None` for a variable the adapter wants removed, which is
/// not the same request as setting it empty: an adapter that unsets a variable
/// to disable a tool behaviour must not have that turned into an
/// empty-but-present variable the tool then honours. Those names come back
/// separately because "absent" cannot be expressed as an entry in the map.
///
/// The adapter is applied **last and therefore wins** on a collision — it is the
/// layer that knows what the launched tool actually needs.
/// The env names an already-resolved [`aa_isolation::IsolationReport`]'s
/// credential brokerage (AAASM-6164) says must be withheld — the secretless
/// half of [`aa_isolation::IsolationReport::credential_brokerage`], names
/// only. Used to re-derive `withheld` at a site that holds the report rather
/// than the launch's network facts (the `--dry-run` env preview and the
/// unconfined `spawn_and_wait` launch), so both stay in agreement with the
/// report `resolve_boundary` already computed rather than re-deriving it from
/// scratch and risking disagreement.
fn withheld_from_isolation_report(isolation: &aa_isolation::IsolationReport) -> Vec<String> {
    isolation
        .credential_brokerage()
        .iter()
        .filter(|s| s.mode.is_secretless())
        .flat_map(|s| s.env_names.iter().cloned())
        .collect()
}

/// Operator credentials that must not reach the governed tool through its
/// inherited environment: the proxy's provider keys (AAASM-6395) and the registration
/// key that lets its holder register agents into an organization (AAASM-6463).
///
/// `effective_child_env` strips them from the child's map when present, and
/// `spawn_and_wait` also `env_remove`s each one unconditionally. The second step is
/// needed because the non-isolated child inherits this process's real environment,
/// and `inheritable_ambient_env` drops a value that is not valid UTF-8: such a value is
/// absent from the map, so the by-presence removal never sees it and the child would
/// inherit it raw.
///
/// This stops accidental inheritance only. `aasm run`'s own process still holds these
/// values, and a hostile same-uid tool on the non-isolated path can read a parent's
/// environment (`/proc/<ppid>/environ` on Linux, `ps eww` or `KERN_PROCARGS2` on
/// macOS). Whether an `--isolation` backend hides it is not claimed here.
const TOOL_WITHHELD_ENV: [&str; 2] = ["AA_PROXY_PROVIDER_KEYS", aa_sdk_client::config::REGISTRATION_KEY_ENV];

fn effective_child_env(
    cmd: &std::process::Command,
    child_env: &HashMap<String, String>,
    no_proxy: bool,
    withheld: &[String],
) -> (BTreeMap<String, String>, Vec<String>) {
    let mut env: BTreeMap<String, String> = child_env.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    let mut removed = Vec::new();
    for (name, value) in cmd.get_envs() {
        let key = name.to_string_lossy().into_owned();
        match value {
            Some(value) => {
                env.insert(key, value.to_string_lossy().into_owned());
            }
            None => {
                env.remove(&key);
                removed.push(key);
            }
        }
    }
    // AAASM-5923/F1: this is the one merge point every caller of this
    // function shares — `spawn_and_wait`'s non-isolated real spawn, AND
    // `RunPlan::bind`'s isolation-boundary path (`resolve_boundary` /
    // `backend.set_child_environment`), which does not go through
    // `spawn_and_wait` at all. Sanitizing only inside `spawn_and_wait`, as
    // this function's own doc comment already warned, left the isolation
    // boundary leaking ambient `ALL_PROXY`/`NO_PROXY`/lowercase-form values
    // straight into a sandboxed child (an independent review of this exact
    // Story caught it — every isolation backend treats this map as the
    // child's *entire* environment, `env_clear()`-equivalent, so a name
    // merely absent from `child_env`'s ambient copy is not enough; it must
    // be actively removed here). `spawn_and_wait`'s own Command-level
    // `env_remove` calls stay in place on top of this — that Command
    // inherits the real ambient process environment unless explicitly
    // stripped, which this map-level pass alone cannot reach.
    if !no_proxy {
        // Captured from `env` — the already-merged map, adapter values
        // already overlaid on top of `child_env` above — not re-derived
        // separately from `child_env`/`cmd.get_envs()`: those two sources
        // disagree by design whenever the adapter normalises a bare
        // `host:port` into a URL (`the adapter's normalised URL must win
        // over the bare host:port`), and re-deriving from the un-merged
        // sources inverted that precedence (independent-review regression,
        // caught by `the_preview_environment_is_the_launch_environment`).
        let trusted_https_proxy = env.get("HTTPS_PROXY").cloned();
        let trusted_http_proxy = env.get("HTTP_PROXY").cloned();
        for name in run_env_sanitize::PROXY_EXCLUSION_AND_ROUTING_VARS {
            env.remove(name);
        }
        // Whatever `HTTPS_PROXY`/`HTTP_PROXY` was present before the removal
        // above — a `build_child_env`-vouched endpoint, or a receipted value
        // the adapter injected onto `cmd` — is the only value trusted enough
        // to survive it, and only under those two exact uppercase names.
        if let Some(v) = trusted_https_proxy {
            env.insert("HTTPS_PROXY".to_string(), v);
        }
        if let Some(v) = trusted_http_proxy {
            env.insert("HTTP_PROXY".to_string(), v);
        }
    }
    // AAASM-6164: withhold a brokered provider credential from the child.
    // Names only, never a value — `withheld` is
    // `run_credential_broker::withheld_names`'s output, which is itself
    // derived from env-var *names* [`BROKERED_PROVIDER_ENV_NAMES`] states,
    // never from anything read out of the environment. Added to `removed`
    // unconditionally so `credential_posture`'s `ambient_unremoved` filter
    // (`effective.contains_key(name)`) reports these names as removed, never
    // as ambient-unremoved or contradictory.
    for name in withheld {
        env.remove(name);
        removed.push(name.clone());
    }
    // AAASM-6395 / AAASM-6463: operator credentials the governed tool is never meant
    // to inherit (see `TOOL_WITHHELD_ENV`). `aasm` scrubs the provider keys at startup,
    // but this merge point is shared by every launch shape (including isolation
    // backends that treat this map as the child's whole environment), so the tool's
    // environment is stripped here too, by name, as a second independent guard.
    for name in TOOL_WITHHELD_ENV {
        if env.remove(name).is_some() {
            removed.push(name.to_string());
        }
    }
    (env, removed)
}

/// Spawn `cmd` as a tokio child process, forward SIGTERM/SIGINT on Unix,
/// and wait for the child to exit. Returns the child's exit code.
///
/// The child's environment is the union of `child_env` (the operator's shell
/// environment plus this session's governance identity) and the environment the
/// adapter set on `cmd`. The adapter is applied **last and therefore wins** on a
/// collision: it is the layer that knows what the launched tool actually needs —
/// `NODE_EXTRA_CA_CERTS` pointing at the proxy CA, without which the tool's
/// runtime refuses the intercepted TLS and the session is ungoverned while
/// looking governed — and it is the layer that normalises the gateway's bare
/// `host:port` proxy address into the `http://host:port` URL an HTTP client
/// accepts (AAASM-5324). Dropping the adapter's environment, as this function
/// did before AAASM-5327, silently defeated both.
///
/// # Env sanitization (ADR 0036 D6)
///
/// `--no-proxy` (`no_proxy`) leaves the ambient environment completely
/// untouched — no removal, no injection — which is the existing, documented
/// opt-out (`build_child_env_leaves_the_ambient_proxy_alone_under_no_proxy`).
/// Otherwise, immediately before spawn: (1) `ALL_PROXY`/`NO_PROXY` and their
/// lowercase forms are removed unconditionally; (2) `HTTPS_PROXY`/`HTTP_PROXY`
/// and their lowercase forms are removed; (3) if a value for `HTTPS_PROXY`/
/// `HTTP_PROXY` survived into `effective` — a vouched-for endpoint from
/// `build_child_env`, or a receipted value the adapter injected onto `cmd`
/// (e.g. the Claude Code launch-env store) — it is set back, uppercase only,
/// **last**, so nothing after it can reintroduce an ambient value. This must
/// happen on the `Command` itself, not only on the `effective`/`child_env`
/// maps: those maps feed `tokio_cmd.envs(...)`, but a name absent from them is
/// still inherited from this process's real environment unless explicitly
/// `env_remove`d (AAASM-5923/F4 — the pre-existing defect this closes).
///
/// Step 3's "value survived into `effective`" check is only a legitimate
/// "supervisor-owned trusted value" predicate because `child_env` reaching
/// this function has, in production, always already been through
/// `build_child_env`'s proxy arms (the sole call site is `RunPlan::bind`,
/// which passes `build_child_env`'s own return value straight through) — an
/// ambient value with no vouched-for endpoint is *removed* from that map
/// before it ever reaches here (`None if !no_proxy` arm), so what remains is
/// either the vouched-for endpoint or nothing, plus whatever the adapter set
/// directly on `cmd`. A future `child_env` built by any other path (e.g. a
/// raw `std::env::vars()` copy) would break this invariant silently; if one
/// is ever introduced, it must go through `build_child_env` too.
///
/// # Why the command is moved, not copied field by field
///
/// Three times now a piece of launch state has been lost crossing from the
/// bound `std::process::Command` into the `tokio` one that actually spawns:
/// program (AAASM-5327), args (AAASM-5329), and the working directory
/// (AAASM-5706, caught by `exec_starts_the_child_in_the_requested_working_directory`
/// only because a test asserted the child actually started where it was told
/// to — the plan and the `--dry-run` output both looked correct while it ran
/// in the launcher's own directory). Each time the fix was to add the missing
/// field to a copy list, which just moves the next omission one field further
/// out. `tokio::process::Command::from(cmd)` moves the whole `std::process::Command`
/// — program, args, cwd, and anything else a `DevToolAdapter` ever sets on it
/// — in one step, so there is no copy list left to fall out of sync. Env is
/// still applied explicitly below because it is *recomputed* here (merged
/// with `child_env` and proxy-sanitized), not carried over verbatim.
/// Reintroducing a `tokio::process::Command::new(..)` + per-field copy here
/// is the regression this guards against.
async fn spawn_and_wait(
    cmd: std::process::Command,
    child_env: &HashMap<String, String>,
    no_proxy: bool,
    withheld: &[String],
) -> Result<i32> {
    let (effective, removed) = effective_child_env(&cmd, child_env, no_proxy, withheld);
    let trusted_https_proxy = effective.get("HTTPS_PROXY").cloned();
    let trusted_http_proxy = effective.get("HTTP_PROXY").cloned();

    let mut tokio_cmd = tokio::process::Command::from(cmd);
    tokio_cmd.envs(&effective);
    for name in &removed {
        tokio_cmd.env_remove(name);
    }
    for name in TOOL_WITHHELD_ENV {
        tokio_cmd.env_remove(name);
    }
    if !no_proxy {
        for name in PROXY_EXCLUSION_VARS.iter().chain(PROXY_ROUTING_VARS.iter()) {
            tokio_cmd.env_remove(name);
        }
        if let Some(v) = trusted_https_proxy {
            tokio_cmd.env("HTTPS_PROXY", v);
        }
        if let Some(v) = trusted_http_proxy {
            tokio_cmd.env("HTTP_PROXY", v);
        }
    }

    let mut child = tokio_cmd.spawn()?;
    let child_pid = child.id().unwrap_or(0) as i32;

    #[cfg(unix)]
    let status = {
        let mut sigterm = tokio::signal::unix::signal(SignalKind::terminate())?;
        let mut sigint = tokio::signal::unix::signal(SignalKind::interrupt())?;
        tokio::select! {
            _ = sigterm.recv() => {
                if child_pid > 0 {
                    // Safety: child_pid is a valid pid we just spawned.
                    unsafe { libc::kill(child_pid, libc::SIGTERM); }
                }
                child.wait().await?
            }
            _ = sigint.recv() => {
                if child_pid > 0 {
                    unsafe { libc::kill(child_pid, libc::SIGTERM); }
                }
                child.wait().await?
            }
            s = child.wait() => s?
        }
    };

    #[cfg(not(unix))]
    let status = child.wait().await?;

    Ok(status.code().unwrap_or(1))
}

/// One operator-facing sentence per reason a backend refused a launch.
///
/// Every reason, not just the first: an operator fixing one at a time and
/// re-running would otherwise discover them serially, which is the reason
/// `PlanRefusal` collects them all rather than short-circuiting.
fn describe_refusal(refusal: &aa_isolation::PlanRefusal) -> String {
    let mut out = format!(
        "the `{}` backend refused this launch before anything started",
        refusal.backend().id
    );
    if let Some(reason) = refusal.backend_unavailable() {
        out.push_str(&format!("\n  - the backend cannot be selected on this host: {reason}"));
    }
    for (requirement, reason) in refusal.unmet() {
        out.push_str(&format!(
            "\n  - {}: {}",
            requirement.domain(),
            describe_refusal_reason(reason)
        ));
    }
    out
}

/// What one unmet requirement means, in words that name the remedy.
///
/// Deliberately per-variant. "Could not enforce filesystem writes" is not
/// actionable; "the backend observes filesystem writes but the requirement needs
/// a decision before the effect" tells an operator whether to change the policy,
/// change the backend, or accept the risk.
fn describe_refusal_reason(reason: &aa_isolation::RefusalReason) -> String {
    use aa_isolation::RefusalReason as R;
    match reason {
        R::BackendUnavailable { reason } => format!("the backend cannot be selected on this host — {reason}"),
        R::NoCapabilityReported { .. } => {
            "the backend reported nothing about this domain. Silence is not a claim that the domain \
             needs no control, so the requirement cannot be treated as met"
                .to_string()
        }
        R::DomainUnsupported { reason, .. } => format!("the backend has no mechanism for this domain — {reason}"),
        R::ObserveOnlyForPreventionRequirement { mediation, .. } => format!(
            "policy asked for the action to be denied before it happens, and this backend's mediation for \
             the domain is `{mediation:?}`. An observed action is not a prevented one and must not be \
             promoted to one"
        ),
        R::DecisionTooLate { timing, .. } => format!(
            "the backend enforces this domain, but its decision timing is `{timing:?}` — after the effect. \
             That is detection, not prevention"
        ),
        R::DecisionNotSynchronous { synchrony, .. } => format!(
            "the backend decides before the effect, but its synchrony is `{synchrony:?}`, so the action does \
             not wait for the decision and can win the race"
        ),
        R::NoEvidenceProduced { .. } => {
            "the requirement asked for evidence and this capability produces none".to_string()
        }
        R::DescendantCoverageInsufficient { offered, .. } => format!(
            "the requirement must reach the whole process tree and this capability covers `{offered:?}`. An \
             agent that escapes by spawning a child has no boundary"
        ),
        R::PrerequisiteUnsatisfied { requirement, .. } => {
            format!("a host precondition this capability depends on is not known to hold: {requirement}")
        }
        // `RefusalReason` is `#[non_exhaustive]`. A reason this build has not
        // been taught is printed rather than swallowed: an unexplained refusal
        // is still a refusal, and hiding it would make the launch look like it
        // stopped for no reason.
        other => format!("{other:?}"),
    }
}

/// Run the launch inside a negotiated boundary, and nowhere else.
///
/// # The one thing this function must never do
///
/// There is no arm here that falls back to [`spawn_and_wait`]. `prepare` and
/// `spawn` failures propagate, and the launch produces no process at all — the
/// backend holds the same property structurally on its side (see
/// `aa_isolation_sandlock::backend`'s "single launch path"), and this is the
/// caller-side half of it. A fallback would turn every host problem into a
/// silently unconfined run of an untrusted program.
///
/// The supervisor stays outside the boundary (ADR 0035 §5). It holds an opaque
/// handle, waits on a thread it owns, and forwards a termination request through
/// the backend — it never acquires a descriptor into, or a process id inside,
/// the confined tree.
/// What `run_confined` needs to emit an execution receipt (AAASM-6166) that
/// `resolve_boundary` already constructed before this function was called —
/// threaded through rather than reconstructed, so a receipt and the report it
/// sits beside can never name a different session or a different policy.
pub(super) struct ReceiptInputs {
    pub(super) session: aa_isolation::SessionRef,
    pub(super) policy: run_policy::PolicyResolution,
}

async fn run_confined(
    backend: std::sync::Arc<dyn aa_isolation::IsolationBackend>,
    plan: aa_isolation::EnforcementPlan,
    report: aa_isolation::IsolationReport,
    receipt_inputs: ReceiptInputs,
    workspace_tx: Option<(
        crate::commands::run_workspace_tx::WorkspaceTxGuard,
        crate::commands::run_workspace_tx::WorkspaceTxPlan,
    )>,
) -> Result<i32> {
    // AAASM-6165: a wall-clock ceiling is enforced here, at the one place every
    // backend's run passes through, rather than inside any one backend — see
    // `aa_isolation::deadline`'s module documentation for why that is
    // backend-neutral and why it can never be reported as a `Resource`
    // *prevention* claim (it is a kill after the process has already run past
    // the ceiling, which is detection, not prevention).
    let wall_clock_ceiling = aa_isolation::deadline::requested_wall_clock_ceiling(plan.spec());
    let launch_started = std::time::Instant::now();
    // AAASM-6166: captured before `plan` moves into `backend.prepare(plan)` —
    // the receipt needs the spec that was actually launched, and this is the
    // last point that owns it by value rather than by the borrow `report`
    // already carries a lossy projection of.
    let receipt_spec = plan.spec().clone();
    let started_at = std::time::SystemTime::now();

    let prepared = backend
        .prepare(plan)
        .map_err(|e| anyhow::anyhow!("refusing to launch: the execution boundary could not be established — {e}"))?;
    let handle = backend.spawn(prepared).map_err(|e| {
        anyhow::anyhow!(
            "refusing to launch: the confined launch failed — {e}. No process was started outside the boundary"
        )
    })?;

    // `wait_for_exit` blocks by contract — `aa-isolation` takes no async runtime
    // — so it runs on a thread this process owns rather than on the executor,
    // which has signal handlers to service.
    let waiter = {
        let backend = std::sync::Arc::clone(&backend);
        let handle = handle.clone();
        tokio::task::spawn_blocking(move || backend.wait_for_exit(&handle))
    };
    tokio::pin!(waiter);

    // A ceiling that never fires in practice when policy stated none, so the
    // `select!` shape below is identical whether or not a ceiling was
    // requested — ten years is safely within `Instant`'s range and this task
    // never outlives the process it is supervising.
    let deadline_duration = wall_clock_ceiling.unwrap_or(std::time::Duration::from_secs(60 * 60 * 24 * 365 * 10));
    let deadline = tokio::time::sleep(deadline_duration);
    tokio::pin!(deadline);
    let mut deadline_termination: Option<Result<(), aa_isolation::SpawnError>> = None;
    // AAASM-6166: recorded so the receipt's termination record is a fact the
    // supervisor observed, not an inference from the exit code alone —
    // `SelfExited` and a forwarded operator signal are not mutually
    // exclusive (the loop forwards and keeps waiting), so this has to be
    // tracked independently rather than derived after the fact.
    let mut operator_requested = false;

    #[cfg(unix)]
    let disposition = {
        let mut sigterm = tokio::signal::unix::signal(SignalKind::terminate())?;
        let mut sigint = tokio::signal::unix::signal(SignalKind::interrupt())?;
        loop {
            tokio::select! {
                // Forwarded, then the wait continues. The pre-isolation path
                // sent SIGTERM to the child and then waited for it, and an
                // operator's Ctrl-C must still mean the same thing here.
                // A failure to deliver is reported and not fatal: the child may
                // already be exiting, and turning that into an error would make
                // a clean shutdown look like a launcher failure.
                _ = sigterm.recv() => { operator_requested = true; forward_termination(backend.as_ref(), &handle) },
                _ = sigint.recv() => { operator_requested = true; forward_termination(backend.as_ref(), &handle) },
                () = &mut deadline, if wall_clock_ceiling.is_some() && deadline_termination.is_none() => {
                    deadline_termination = Some(backend.terminate(&handle, aa_isolation::TerminationRequest::Immediate));
                    if let Some(Err(e)) = &deadline_termination {
                        eprintln!(
                            "warning: the wall-clock ceiling was exceeded, and the termination request could not \
                             be delivered: {e}"
                        );
                    }
                }
                joined = &mut waiter => break joined,
            }
        }
    };

    #[cfg(not(unix))]
    let disposition = loop {
        tokio::select! {
            () = &mut deadline, if wall_clock_ceiling.is_some() && deadline_termination.is_none() => {
                deadline_termination = Some(backend.terminate(&handle, aa_isolation::TerminationRequest::Immediate));
            }
            joined = &mut waiter => break joined,
        }
    };

    let disposition = disposition
        .map_err(|e| anyhow::anyhow!("the thread waiting on the confined launch failed: {e}"))?
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    // AAASM-5869: for a backend whose confined process does not share this
    // supervisor's own stdio (aasm-macos-vm — the guest's stdout/stderr arrive
    // over the control socket, not a local file descriptor), forward it to the
    // operator now. `None` means the backend runs a real host `Command` with
    // inherited stdio instead (aasm-native, sandlock): the operator's terminal
    // already has the output, and printing it again here would duplicate it.
    if let Some((stdout, stderr)) = backend.confined_output(&handle) {
        use std::io::Write as _;
        if !stdout.is_empty() {
            let _ = std::io::stdout().write_all(&stdout);
        }
        if !stderr.is_empty() {
            let _ = std::io::stderr().write_all(&stderr);
        }
    }

    // The evidenced transition (ADR 0035 §10): what the run actually produced,
    // joined to the plan. `with_evidence` may only *lower* a posture, and this
    // backend records no per-decision channel, so nothing here can turn "the
    // program ran" into "a control decided".
    let mut evidence = backend.evidence(&handle);
    // AAASM-6166: captured before `deadline_termination` moves into
    // `WallClockOutcome::DeadlineExceeded` below — the receipt needs the same
    // delivered/detail facts that record carries, and a `Result` is not
    // `Copy`.
    let deadline_fired = deadline_termination.is_some();
    let deadline_delivered = matches!(deadline_termination, Some(Ok(())));
    let deadline_detail = match &deadline_termination {
        Some(Err(e)) => Some(e.to_string()),
        _ => None,
    };
    if let Some(ceiling) = wall_clock_ceiling {
        // Backend-neutral by construction: this record comes from the deadline
        // supervised above, not from `backend.evidence`, because no backend
        // was asked to enforce the ceiling — `aasm run` was.
        let outcome = match deadline_termination {
            Some(termination) => aa_isolation::deadline::WallClockOutcome::DeadlineExceeded {
                ceiling,
                termination,
                final_disposition: Some(disposition.clone()),
            },
            None => aa_isolation::deadline::WallClockOutcome::Completed {
                disposition: disposition.clone(),
                elapsed: launch_started.elapsed(),
            },
        };
        evidence.record(outcome.evidence_record());
    }
    let ended_at = std::time::SystemTime::now();
    let final_report = report.with_evidence(&evidence);
    eprint!("{}", isolation_machine_block(&final_report));

    // AAASM-6162: settled here, after `disposition` is known and before the
    // receipt is assembled, so the receipt's `workspace` binding reflects
    // this exact run's real commit-or-discard decision rather than a
    // placeholder. `close()` happens inside `settle` — the confined process
    // has exited by this point, so the transaction's staged workspace is
    // stable.
    let workspace_outcome = workspace_tx.map(|(mut guard, plan)| {
        let outcome = crate::commands::run_workspace_tx::settle(&mut guard, disposition.code(), &plan);
        eprint!("{}", crate::commands::run_workspace_tx::machine_block(&outcome));
        outcome
    });

    // AAASM-6166: never fail the run because a receipt could not be written —
    // the child already ran, and its exit code is the launcher's existing
    // contract, which predates execution receipts entirely and must not be
    // able to regress because of them.
    let termination = if let (Some(ceiling), true) = (wall_clock_ceiling, deadline_fired) {
        execution_receipt::TerminationInput::WallClockCeilingExceeded {
            ceiling_secs: ceiling.as_secs(),
            termination_delivered: deadline_delivered,
            detail: deadline_detail,
        }
    } else if operator_requested {
        execution_receipt::TerminationInput::OperatorRequested { forwarded: true }
    } else {
        execution_receipt::TerminationInput::SelfExited
    };

    let receipt_ctx = execution_receipt::ReceiptContext {
        session: &receipt_inputs.session,
        spec: &receipt_spec,
        report: &final_report,
        evidence: &evidence,
        backend: backend.as_ref(),
        policy: &receipt_inputs.policy,
        started_at,
        ended_at,
        disposition: &disposition,
        termination,
        workspace: workspace_outcome.as_ref(),
    };
    match execution_receipt::body_for_run(&receipt_ctx).and_then(execution_receipt::ReceiptEnvelope::seal) {
        Ok(envelope) => {
            match execution_receipt::ReceiptStore::default_location().and_then(|store| store.write(&envelope)) {
                Ok(path) => eprintln!("execution receipt: {}", path.display()),
                Err(e) => eprintln!("warning: the execution receipt could not be written: {e}"),
            }
        }
        Err(e) => eprintln!("warning: the execution receipt could not be assembled: {e}"),
    }

    // The launcher's exit code has always been the launched program's, with `1`
    // where no code was observable. That contract predates isolation and is not
    // changed by it: the confinement mechanism passes the program's code
    // through, and this passes the mechanism's through.
    Ok(disposition.code_or(1))
}

/// Deliver a termination request, reporting a failure rather than raising it.
#[cfg(unix)]
fn forward_termination(backend: &dyn aa_isolation::IsolationBackend, handle: &aa_isolation::ExecutionHandle) {
    if let Err(e) = backend.terminate(handle, aa_isolation::TerminationRequest::Graceful) {
        eprintln!("warning: could not forward the termination request to the confined launch: {e}");
    }
}

/// The `--dry-run` lease plan: what the runtime's lease gate would answer for the
/// tools this policy declares (AAASM-6259, ADR 0038 "Plan-time / runtime parity").
///
/// # One decision function, not a second copy
///
/// Every verdict printed here is produced by [`aa_runtime::lease::decide::decide`],
/// the function the runtime's `PolicyLeaseGate` calls, against a
/// [`LeaseGovernance`] built by the same [`LeaseGovernance::from_resolution`] the
/// runtime builds from. This module only (a) builds the request a wrapped tool
/// call would carry and (b) formats the answer. It must not grow a rule of its
/// own: a plan that disagreed with the gate would report a tool as admitted that
/// the runtime refuses, or the reverse, which is worse than printing nothing. The
/// parity tests pin this by comparing each row against the gate's own verdict, and
/// carry a deliberately divergent copy to show the comparison can fail.
///
/// # What a plan is not
///
/// Point-in-time, no state record, revocation not evaluated (the revoked set is
/// empty here by construction; revocation exists only in a running runtime's
/// `aasm lease` state). Leases are issued "now" because no record exists to say
/// otherwise, so a TTL cannot have lapsed at plan time. It is not authorization:
/// the runtime decides, and a `PERMIT` here is neither a promise nor a grant.
///
/// Lives inside `run.rs`, like `mod plan`, so it is stripped from the published
/// crate with the file and needs no packaging edit.
mod lease_plan {
    use std::collections::BTreeSet;
    use std::time::SystemTime;

    use aa_policy::resolve::PolicyResolution;
    use aa_proto::assembly::common::v1::ActionType;
    use aa_proto::assembly::policy::v1::action_context::Action;
    use aa_proto::assembly::policy::v1::{ActionContext, CheckActionRequest, ToolCallContext};
    use aa_runtime::lease::decide::{decide, GovernanceError, GovernedIssuance, LeaseGovernance, RevokedLeases};
    use aa_runtime::pipeline::LeaseVerdict;

    use crate::sanitize::sanitize_terminal;

    /// The launch's own default lease lifetime, applied to a grant that states
    /// no `ttl_seconds`. One definition, shared with `aasm run`'s real launch.
    use super::plan::DEFAULT_LEASE_TTL_SECONDS;

    /// Action types whose verdict the plan reports, in the order printed. Every
    /// value the decision table names other than `TOOL_CALL`, which is reported
    /// per tool.
    const TYPED_ACTIONS: [ActionType; 6] = [
        ActionType::LlmCall,
        ActionType::ToolResult,
        ActionType::FileOperation,
        ActionType::NetworkCall,
        ActionType::ProcessExec,
        ActionType::AgentSpawn,
    ];

    /// A tool name this governance does not declare, for the "undeclared tool"
    /// line. Probed against the governance rather than assumed, because a tool
    /// name is an arbitrary YAML key and any fixed string could be declared.
    pub(super) fn undeclared_probe(governance: &LeaseGovernance) -> String {
        let mut name = "undeclared-tool".to_string();
        while governance.tool(&name).is_some() {
            name.push('_');
        }
        name
    }

    /// The request a wrapped tool call to `name` carries.
    pub(super) fn tool_call(name: &str) -> CheckActionRequest {
        CheckActionRequest {
            action_type: ActionType::ToolCall as i32,
            context: Some(ActionContext {
                action: Some(Action::ToolCall(ToolCallContext {
                    tool_name: name.to_string(),
                    ..Default::default()
                })),
            }),
            ..Default::default()
        }
    }

    /// The request for a typed action that carries no context.
    pub(super) fn typed_action(action_type: ActionType) -> CheckActionRequest {
        CheckActionRequest {
            action_type: action_type as i32,
            ..Default::default()
        }
    }

    /// Governance for a plan: the runtime's own constructor, leases issued at
    /// `issued_at`, nothing revoked.
    pub(super) fn governance_for_plan(
        resolution: &PolicyResolution,
        subject: &str,
        issued_at: SystemTime,
    ) -> Result<LeaseGovernance, GovernanceError> {
        LeaseGovernance::from_resolution(
            resolution,
            subject,
            &GovernedIssuance {
                issued_at,
                default_ttl_seconds: DEFAULT_LEASE_TTL_SECONDS,
                default_issuer: "aasm-run:plan".to_string(),
            },
            &|domain| Ok(format!("plan:{domain}")),
        )
    }

    /// The verdict for one declared or probed tool name.
    pub(super) fn tool_verdict(
        governance: &LeaseGovernance,
        revoked: &dyn RevokedLeases,
        name: &str,
        now: SystemTime,
    ) -> LeaseVerdict {
        decide(governance, revoked, &tool_call(name), now)
    }

    /// The verdict for one typed action type.
    pub(super) fn action_verdict(
        governance: &LeaseGovernance,
        revoked: &dyn RevokedLeases,
        action_type: ActionType,
        now: SystemTime,
    ) -> LeaseVerdict {
        decide(governance, revoked, &typed_action(action_type), now)
    }

    pub(super) fn show(verdict: &LeaseVerdict) -> String {
        match verdict {
            LeaseVerdict::Permit => "PERMIT".to_string(),
            LeaseVerdict::Deny { reason } => format!("DENY ({})", sanitize_terminal(reason)),
        }
    }

    /// The `--- lease plan ---` section, ending in a newline.
    ///
    /// `issued_at` and `now` are separate inputs only so tests can place the
    /// clock past a TTL; `--dry-run` passes the same instant for both.
    pub(super) fn render(
        resolution: &PolicyResolution,
        subject: &str,
        issued_at: SystemTime,
        now: SystemTime,
    ) -> String {
        let mut out = String::from(
            "\n--- lease plan (PLAN: point-in-time, not authorization) ---\n\
             status: PLAN ONLY. These are the verdicts a governed runtime would give a wrapped call under \
             this policy. A runtime is governed only when started with AA_LEASE_POLICY (and a record from \
             `aasm lease init` in AA_LEASE_STATE); without it no lease gate runs and nothing below is in force \
             (ADR 0038 sections 32 and 37). Nothing is recorded, issued or enforced by this preview.\n\
             revocation: not evaluated; revocation exists only in a running runtime's lease state \
             (`aasm lease revoke`), so a plan can never show one.\n\
             enforcement: runtime-only. A PERMIT here is not a grant and a DENY here is not a refusal; \
             the runtime decides, per call, with the clock and revocation state it has then.\n",
        );

        let governance = match governance_for_plan(resolution, subject, issued_at) {
            Ok(g) => g,
            Err(e) => {
                out.push_str(&format!(
                    "plan: not available: {}. Governed lease mode would refuse to start for this policy.\n",
                    sanitize_terminal(&e.to_string())
                ));
                return out;
            }
        };
        let revoked: BTreeSet<String> = BTreeSet::new();

        out.push_str(&format!(
            "issuance: leases from `authority.leases` only (never from tool declarations), issued at plan time, \
             default ttl {DEFAULT_LEASE_TTL_SECONDS}s\n"
        ));
        let grants = resolution.lease_grants();
        if grants.is_empty() {
            out.push_str("leases: none authored\n");
        }
        for grant in grants {
            let scope = match &grant.scope {
                aa_policy::LeaseScope::Whole => "whole".to_string(),
                aa_policy::LeaseScope::Selectors(s) => format!("selectors({})", s.len()),
            };
            let (ttl, source) = match grant.ttl_seconds {
                Some(t) => (t, "authored"),
                None => (DEFAULT_LEASE_TTL_SECONDS, "default"),
            };
            out.push_str(&format!(
                "lease: {} scope={scope} ttl={ttl}s ({source})\n",
                grant.domain.as_str()
            ));
        }

        // `from_resolution` succeeded, so the resolution is enforced and carries
        // a capability map; the empty fallback is unreachable, not a default.
        let mut denied = 0usize;
        let mut total = 0usize;
        if let Some(tools) = resolution.tool_capabilities() {
            for (name, capabilities) in tools {
                let words: Vec<String> = capabilities.iter().map(|c| c.as_str().to_string()).collect();
                let verdict = tool_verdict(&governance, &revoked, name, now);
                total += 1;
                denied += usize::from(matches!(verdict, LeaseVerdict::Deny { .. }));
                out.push_str(&format!(
                    "tool {} [{}]: {}\n",
                    sanitize_terminal(name),
                    words.join(", "),
                    show(&verdict)
                ));
            }
        }
        out.push_str(&format!(
            "summary: {denied} of {total} tools declaring capabilities would be denied\n\
             note: a tool declared without `capabilities` is not listed above; it is covered by the \
             `<undeclared>` line below (a governed runtime denies it)\n"
        ));
        out.push_str(&format!(
            "tool <undeclared>: {}\n",
            show(&tool_verdict(
                &governance,
                &revoked,
                &undeclared_probe(&governance),
                now
            ))
        ));
        for action_type in TYPED_ACTIONS {
            out.push_str(&format!(
                "action {}: {}\n",
                action_type.as_str_name(),
                show(&action_verdict(&governance, &revoked, action_type, now))
            ));
        }
        out
    }
}

/// Render the `--dry-run` preview for `args`.
///
/// Returns the payload instead of printing it so a test can assert on the whole
/// thing — including that it came from the adapter. When this was inlined in
/// `execute_with_adapters`, reverting it to build its own command would have left
/// every test passing, because nothing could observe what the branch produced.
///
/// Nothing here launches, registers, or writes: under
/// [`plan::PlanPosture::Preview`] the planner reports refusals rather than
/// raising them, since the operator ran this to find out what a live run *would*
/// do — and "it would refuse" is only useful if they are shown it.
///
/// The enforcement mode is no longer a parameter. It is derived from `args` by
/// the planner, which is the only way to guarantee a preview and a live launch
/// cannot be handed different postures for the same flags.
fn dry_run_preview(target: plan::RunTarget, adapter: Option<&dyn DevToolAdapter>, args: &RunArgs) -> String {
    // Every refusal a preview meets is reported by the planner and recorded in
    // the plan, so `Preview` resolution cannot fail.
    let mut resolved = plan::RunPlanner::new(args, target, adapter)
        .resolve(plan::PlanPosture::Preview)
        .expect("a preview reports refusals rather than raising them");

    let handle = resolved.identity().preview_handle();

    // The same bind the live launch performs, against a synthesized identity
    // instead of a registered one. Nothing about the command or the environment
    // below is computed here.
    let bound = resolved.bind(&handle);

    // Managed settings are the one thing a preview does not derive: generating
    // them is harmless, but it needs an enforceable policy the preview may not
    // have, and the honest placeholder says so rather than implying the live run
    // would apply nothing.
    //
    // A generic command gets a different placeholder because it describes a
    // different fact. "Not generated in a preview" would imply a live run
    // generates some; a program with no adapter has no settings schema and no
    // file of its own, and none is written for it at any posture.
    let settings = match resolved.target() {
        plan::RunTarget::Command { .. } => {
            "<none: a generic command has no dev-tool managed settings, and none is written for it>".to_string()
        }
        plan::RunTarget::DevTool { .. } => "<dry-run: managed settings not generated>".to_string(),
    };

    let mut output = format_dry_run_output(
        &handle,
        resolved.policy().resolution(),
        resolved.network().no_proxy(),
        &settings,
        bound.command(),
        bound.child_env(),
        bound.fidelity(),
        bound.isolation(),
    );

    // AAASM-6259: the same decision function the runtime's lease gate uses,
    // printed as a point-in-time PLAN. Not enforcement and not authorization.
    let plan_now = std::time::SystemTime::now();
    output.push_str(&lease_plan::render(
        resolved.policy().resolution(),
        &handle.agent_id,
        plan_now,
        plan_now,
    ));

    // AAASM-6162: a preview never opens a transaction (no state directory is
    // created, nothing is copied) — it only names what a live run with these
    // flags would do, matching every other refusal/description this
    // function reports rather than performs.
    if let Some(plan) = &resolved.workspace_tx {
        output.push_str(&format!(
            "\nworkspace transaction: base={} exclusions={} protected={} approval_presented={} \
             (preview only — nothing is materialized; a live run would open a transaction here)\n",
            plan.base_root.display(),
            plan.exclusions.len(),
            plan.protected.len(),
            plan.approved,
        ));
    }

    output
}

/// Testable core of `execute`: detect, register, apply settings, spawn child.
///
/// Returns the child process exit code, or 0 on `--dry-run`.
///
/// `--dry-run` short-circuits *before* `register_with_gateway()` so the planning
/// preview works when no gateway is reachable (e.g. CI runners). It does call
/// `adapter.detect()` and `build_launch_command()` — since AAASM-5329, because a
/// preview that does not ask the adapter cannot show the two variables whose
/// absence means the session is ungoverned. Neither call starts or writes
/// anything. When the tool is not installed the preview still prints, and says
/// so: it degrades visibly rather than silently.
/// `ctx` is deliberately absent. It named the `:8080` HTTP/OpenAPI surface, and
/// registration no longer travels over it — keeping the parameter would suggest
/// `--api-url` still steers where a session registers, which it does not
/// (AAASM-5323). The gateway gRPC endpoint is resolved by
/// [`crate::commands::run_registration::gateway_endpoint`].
pub async fn execute_with_adapters(args: &RunArgs, adapters: &HashMap<&str, Box<dyn DevToolAdapter>>) -> Result<i32> {
    // A registered tool id is resolved **first**. `exec` names the generic target
    // only where no adapter answers to it, so adding the reserved word cannot
    // take an id away from a tool that already had it (AAASM-5706).
    let (target, adapter): (plan::RunTarget, Option<&dyn DevToolAdapter>) = match adapters.get(args.tool.as_str()) {
        Some(adapter) => (plan::RunTarget::dev_tool(&args.tool), Some(adapter.as_ref())),
        None if args.tool == EXEC_TARGET => (plan::RunTarget::command(&args.tool_args)?, None),
        None => return Err(unknown_tool_error(&args.tool)),
    };

    let mode = args.resolved_enforcement_mode();

    // AAASM-1558: surface observe-mode posture before any tool output so an
    // operator immediately sees they're not under live enforcement. Emitted to
    // stderr (stdout is reserved for tool output / dry-run payload). The
    // banner fires whether or not --dry-run is also set — orthogonal flags.
    if mode == aa_core::EnforcementMode::Observe {
        emit_observe_banner();
    }

    for warning in aa_devtool::registry::launch_warnings(&args.tool, &args.tool_args) {
        eprintln!("warning: {warning}");
    }

    if args.dry_run {
        print!("{}", dry_run_preview(target, adapter, args));
        // AAASM-6331: a dry run starts no probe (`codex doctor` writes under
        // CODEX_HOME), so it must not read as a verified boundary.
        if args.tool == "codex" {
            eprintln!(
                "note: Codex's effective sandbox/approval/network boundary was NOT measured (--dry-run runs no probes)"
            );
        }
        return Ok(0);
    }

    // Every precondition this launch depends on, resolved in one place and in
    // the order the launch commits to them: detect → proxy → `--no-proxy` guard
    // → policy. `Launch` posture makes each one fatal, so reaching the next line
    // means all four passed and nothing has been registered or started yet.
    let mut resolved = plan::RunPlanner::new(args, target, adapter).resolve(plan::PlanPosture::Launch)?;
    let launchable = resolved
        .launchable()
        .expect("a Launch-posture plan resolves every precondition or refuses");

    // Fatal on failure, and fatal *before* anything is launched: a session the
    // gateway did not accept has no governed identity, and a tool started under
    // no identity is an ungoverned process wearing a governed launch's name.
    // Identical for both target kinds — a generic command registers, and later
    // deregisters, through the same handshake, so it is a governed identity for
    // exactly as long as it runs.
    let subject = SessionSubject::of(resolved.target(), launchable.info);
    // Cloned out before `bind` takes the plan mutably. The managed-settings
    // policy is the adapter's projection and is used after the bind; keeping the
    // borrow alive across it would be the only thing standing between this
    // function and the boundary resolution `bind` now performs.
    let managed_policy = launchable.policy.clone();
    let registration = register_with_gateway(&subject, resolved.identity(), mode).await?;
    let handle = RegistrationHandle::of(&registration);

    // Created here, immediately after registration succeeds, rather than just
    // before the spawn: from this point on the function has refusal paths —
    // the dedicated-proxy spawn below is one, the boundary refusal further
    // down is another — and a registered session abandoned without
    // deregistration is a governed identity with no process behind it.
    // `deregistered` is still set on the normal path so the Drop does not
    // duplicate the request.
    let mut guard = RegistrationGuard {
        registration: registration.clone(),
        deregistered: false,
    };

    // AAASM-5863 (Option 2, AAASM-5857): start this launch's dedicated proxy
    // now that a real registered identity exists to configure it with. Fails
    // closed — a proxy that cannot start or does not become ready refuses the
    // launch here, before any managed settings are written or any child
    // exists, rather than falling back to an unproxied or shared-proxy
    // connection a session presenting as governed must never make silently.
    // `None` only for `--no-proxy`, which took the same warned, explicit
    // opt-out path before registration existed (`RunPlanner::resolve` stage
    // 2) and reaches here unchanged.
    let proxy_guard = if args.no_proxy {
        None
    } else {
        let state = launch_state::allocate(launch_state::run_state_label(Some(&handle.agent_id))).map_err(|e| {
            anyhow::anyhow!("refusing to launch ungoverned: could not allocate per-launch proxy state: {e}")
        })?;
        // `AA_CA_DIR` is read here, not delegated to `shared_ca_dir()`'s own
        // resolution, so an operator's override is honoured for the proxy
        // this launch actually starts — `shared_ca_dir()` stays a pure
        // function of nothing but the default, which is what its own tests
        // pin down (AAASM-5862 review).
        let ca_dir = std::env::var_os("AA_CA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(launch_state::shared_ca_dir);
        // AAASM-5978: skip the macOS System Keychain CA install only when
        // this specific launch's adapter reports it already gives the tool
        // process-scoped trust in the proxy CA (e.g. Claude Code's installed
        // `NODE_EXTRA_CA_CERTS`). `exec`/generic-command launches (no
        // adapter) and every adapter that hasn't verified this default to
        // `Auto` — today's behaviour, unchanged.
        let system_trust_install = match adapter.and_then(|a| a.process_scoped_ca_trust_var()) {
            Some(_) => aa_proxy::config::SystemTrustInstall::Never,
            None => aa_proxy::config::SystemTrustInstall::Auto,
        };
        // AAASM-6261: the registration token stays here; the proxy gets a grant that
        // only CheckAction/BatchCheck accept, bound to this agent and this launch.
        // Refused rather than degraded: a governed proxy without a grant would be
        // unattributed.
        let launch_grant = registration
            .mint_launch_grant(&handle.session_id)
            .await
            .map_err(|e| anyhow::anyhow!("refusing to launch ungoverned: could not obtain a launch grant: {e}"))?;
        let opts = governed_proxy_options(
            state,
            ca_dir,
            &handle.agent_id,
            system_trust_install,
            resolved.policy().resolution(),
            launch_grant,
        );
        Some(
            ProxyGuard::spawn(opts)
                .map_err(|e| anyhow::anyhow!("refusing to launch ungoverned: dedicated proxy failed to start: {e}"))?,
        )
    };

    // Recorded now, not at exit: an audit trail that only learns about a session
    // when it ends loses every session still running and every one that does not
    // end cleanly. Reachable only for a policy that permitted the launch — the
    // two refusing states are refused above, before any registration exists, so
    // they cannot reach the trail at all (see `run_audit`'s module docs).
    let (audit_command, audit_args) = audit_argv(resolved.target(), args);
    run_registration::report_launch(
        &registration,
        &handle.trace_id,
        &handle.session_id,
        &audit_command,
        &audit_args,
        &resolved.policy().resolution().posture(),
        args.no_proxy,
        proxy_guard.as_ref().map(ProxyGuard::build_evidence),
    )
    .await;

    if let Some(pg) = &proxy_guard {
        resolved.set_endpoint(format!("http://{}", pg.bound_addr()));
    }

    // AAASM-6162: opened immediately before `bind` — the one place that
    // reads `workspace_staged` into the child's cwd — and after registration,
    // so a governed identity exists before anything is materialized. `None`
    // for any launch without `--workspace-tx`. Every refusal path between
    // here and `run_confined`/`spawn_and_wait` (a boundary refusal, an
    // adapter error) drops this guard via its `Drop` impl, discarding the
    // staged copy without ever touching the base (AC 4).
    let mut workspace_tx_guard = match &resolved.workspace_tx {
        Some(plan) => {
            let id = aa_isolation::TransactionId::new(handle.session_id.clone());
            let guard = crate::commands::run_workspace_tx::WorkspaceTxGuard::open(id, plan)
                .map_err(|e| anyhow::anyhow!("refusing to launch: {e}"))?;
            let staged = guard
                .staged_dir()
                .expect("a freshly opened guard always holds a transaction")
                .to_path_buf();
            resolved.set_workspace_staged_dir(staged);
            Some(guard)
        }
        None => None,
    };

    // The same bind `--dry-run` renders, against the identity the gateway just
    // accepted. No `cmd.envs(&child_env)` anywhere: `spawn_and_wait` applies both
    // sources with the adapter's on top, and overlaying `child_env` onto the
    // command first would overwrite the adapter's values inside `cmd` — the merge
    // would then faithfully carry forward the very values it is meant to
    // override.
    let bound = resolved.bind(&handle);

    // The same projection `--dry-run` renders, on the path that actually starts a
    // child (AAASM-5710). Machine-readable and on stderr: stdout is reserved for
    // the launched tool's own output, and a dashboard or CI check watching a live
    // run should not have to parse a receipt written for a human. Emitted before
    // the child exists, so a run that never returns still leaves the record of
    // what its boundary was — and was not.
    eprint!("{}", isolation_machine_block(bound.isolation()));

    // Before the managed settings are written and long before any child exists:
    // a required control the backend cannot provide stops the launch, and it
    // stops it without having changed anything on the host first (AAASM-5711 AC
    // 4). The report above has already said which control and why.
    if let plan::Boundary::Refused(why) = bound.boundary() {
        anyhow::bail!("refusing to launch: {why}");
    }

    // AAASM-6273: a launch that roots a delegation tree serves its descendants
    // before the child exists, and refuses to launch when it cannot — a root that
    // could not serve would leave every `aasm run` below it with no ceiling.
    // Held until the function returns, so the socket and index entry outlive the
    // child and go with it.
    let mut tree_supervisor = match resolved.take_tree_root() {
        Some((root, untracked)) => {
            for lease in &untracked {
                eprintln!(
                    "warning: capability lease `{lease}` names an issuer other than the policy issuer, so a descendant \
                     `aasm run` cannot inherit it and will be refused for that domain"
                );
            }
            Some(
                crate::commands::run_supervisor::TreeSupervisor::start(root)
                    .map_err(|e| anyhow::anyhow!("refusing to launch: cannot serve this launch's descendants: {e}"))?,
            )
        }
        None => None,
    };
    // The channel the child's own descendants inherit: the one the governing supervisor gave a
    // descendant launch, or this root's own (AAASM-6273).
    let child_channel = resolved
        .take_child_channel()
        .or_else(|| tree_supervisor.as_mut().and_then(|s| s.take_root_channel()));

    // A launch the adapter cannot build fails here, before any settings write
    // (AAASM-6297). Copilot is the load-bearing case: a VS Code extension has no
    // launch command, so `build_launch_command` always errors — applying managed
    // settings first would mutate the user's VS Code config, with no receipt and
    // nothing to undo it, on a command that cannot succeed. Raised here rather
    // than at bind time because `bind` also serves `--dry-run`, which must
    // report the error instead of raising it.
    if let Some(e) = bound.adapter_error() {
        anyhow::bail!("failed to build launch command: {e}");
    }

    // Managed settings are a dev-tool artifact, so they are generated and applied
    // only where there is a dev tool. A generic command has no adapter, no
    // settings schema and no configuration file of its own; writing one would put
    // an operator-owned program under some other tool's configuration, changing
    // that tool's behaviour on the host in a way nobody asked for and nothing
    // would undo. `generic_run_writes_no_dev_tool_settings` is the control.
    if let Some(adapter) = adapter {
        let settings = adapter
            .generate_managed_settings(&managed_policy)
            .await
            .map_err(|e| anyhow::anyhow!("failed to generate managed settings: {e}"))?;

        adapter
            .apply_settings(&settings)
            .await
            .map_err(|e| anyhow::anyhow!("failed to apply settings: {e}"))?;
    }

    // AAASM-6331: a managed-settings file is not evidence of the boundary the
    // tool will run under — a `-c` flag, a trusted project config or a profile
    // can override it. Ask the tool itself, after the settings were applied
    // (a trusted project config beats what was just written), and before spawn.
    // Enforce refuses anything short of a verified boundary; Observe launches
    // and says what was not verified. Disabled is hermetic-test-only.
    let probe_tool = boundary_probe_tool(&args.tool, bound.command().get_program());
    if mode == aa_core::EnforcementMode::Disabled && probe_tool == "codex" {
        eprintln!(
            "note: Codex's effective sandbox/approval/network boundary was NOT measured (enforcement is disabled)"
        );
    }
    if mode != aa_core::EnforcementMode::Disabled {
        let launch_ctx = aa_devtool::registry::LaunchContext {
            child_env: Some(bound.child_env()),
            confined_by_backend: resolved.has_backend(),
        };
        if let Some(check) = aa_devtool::registry::verify_launch_boundary_in(
            probe_tool,
            bound.command(),
            &launch_ctx,
            &managed_policy,
            mode == aa_core::EnforcementMode::Enforce,
        ) {
            eprintln!("--- {probe_tool} boundary (machine-readable) ---");
            eprintln!("{}", check.report);
            match check.decision {
                aa_devtool::registry::LaunchDecision::Refuse(why) => {
                    anyhow::bail!("refusing to launch: {why}")
                }
                aa_devtool::registry::LaunchDecision::ProceedDegraded(why) => {
                    eprintln!("warning: boundary NOT verified (degraded coverage): {why}");
                }
                aa_devtool::registry::LaunchDecision::Proceed => {}
            }
        }
    }

    // AAASM-6166: captured before `resolved`/`bound` are consumed below. Mirrors
    // the same two values `IsolationPlan::resolve_boundary` built this report
    // from (`SessionRef::new(&handle.session_id, &handle.trace_id)` at that call
    // site, and `ResolvedRunPlan::policy().resolution()`) — reconstructed here
    // from the same `handle` rather than threaded out of `resolve_boundary`
    // itself, since nothing between there and here exposes it.
    let receipt_session = aa_isolation::SessionRef::new(handle.session_id.clone(), handle.trace_id.clone());
    let receipt_policy = resolved.policy().resolution().clone();

    let backend = resolved.take_backend();
    // AAASM-6162: taken out of `resolved` here, paired with the guard opened
    // above, and threaded into whichever boundary arm below actually runs —
    // `run_confined` settles it once the disposition is known; the `Absent`
    // arm settles it here, right after `spawn_and_wait` returns the child's
    // own exit code, which is the entire disposition rule.
    let workspace_tx_plan = resolved.workspace_tx.take();
    let workspace_tx = match (workspace_tx_guard.take(), workspace_tx_plan) {
        (Some(guard), Some(plan)) => Some((guard, plan)),
        _ => None,
    };
    let (mut cmd, child_env, boundary, isolation) = bound.into_execution_parts();
    let code = match boundary {
        // The launch runs inside the negotiated boundary, or not at all. There
        // is no arm below that reaches `spawn_and_wait` after a boundary was
        // established and then failed.
        plan::Boundary::Negotiated(plan) => {
            let backend = backend.expect("a negotiated plan is only produced by a selected backend");
            let receipt_inputs = ReceiptInputs {
                session: receipt_session,
                policy: receipt_policy,
            };
            run_confined(backend.into_arc(), *plan, isolation, receipt_inputs, workspace_tx).await?
        }
        // Unchanged from every `aasm run` before `--isolation` existed, plus
        // AAASM-6162: the only stderr surface a `--workspace-tx` run's truth
        // reaches on this path, since no execution boundary here means no
        // execution receipt either.
        plan::Boundary::Absent => {
            // AAASM-6273: hand the child its authority channel on a fixed descriptor, so a
            // descendant that double-forks, scrubs its environment or outlives a deleted socket path
            // still holds it. Not wired for a confined backend, which controls the child's fds.
            if let Some(channel) = &child_channel {
                use std::os::fd::AsRawFd;
                use std::os::unix::process::CommandExt;
                let raw = channel.as_raw_fd();
                let target = crate::commands::run_supervisor::CHANNEL_FD;
                // SAFETY: the closure runs between fork and exec and only calls async-signal-safe
                // functions (dup2, fcntl).
                unsafe {
                    cmd.pre_exec(move || {
                        if raw == target {
                            let flags = libc::fcntl(raw, libc::F_GETFD);
                            if flags < 0 || libc::fcntl(raw, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                                return Err(std::io::Error::last_os_error());
                            }
                        } else if libc::dup2(raw, target) < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        Ok(())
                    });
                }
            }
            let withheld = withheld_from_isolation_report(&isolation);
            let code = spawn_and_wait(cmd, &child_env, args.no_proxy, &withheld).await?;
            if let Some((mut guard, plan)) = workspace_tx {
                let outcome = crate::commands::run_workspace_tx::settle(&mut guard, Some(code), &plan);
                eprint!("{}", crate::commands::run_workspace_tx::machine_block(&outcome));
            }
            code
        }
        // Refused above, before the managed settings were written.
        plan::Boundary::Refused(why) => anyhow::bail!("refusing to launch: {why}"),
    };

    // Stop this launch's dedicated proxy before deregistering, not after: its
    // `Drop` is what flushes/finalizes this launch's audit segment, and a
    // governed session should not be reported as ended to the gateway while
    // its own proxy is still writing that session's audit trail. `None` under
    // `--no-proxy`, where there is nothing to stop.
    drop(proxy_guard);

    // Primary deregistration path — async, reliable. Mark the guard first so its
    // Drop does not fire a duplicate request when the function returns normally.
    guard.deregistered = true;
    deregister_with_gateway(&registration).await;

    Ok(code)
}

/// Launch the specified AI dev tool with governance wiring.
///
/// The tool id is normalised to its canonical registry token **once**, here,
/// before anything reads it. `args.tool` is not just a map key: it is also the
/// fallback executable name in a degraded `--dry-run` preview, the subject of
/// the launch warnings and the `--no-proxy` refusal, and the name printed in
/// the session banner. Resolving the alias at the lookup alone would leave all
/// of those talking about an id the rest of the system does not use
/// (AAASM-5503).
pub async fn execute(mut args: RunArgs) -> Result<i32> {
    // Tool ids are resolved first and the generic target only after they all
    // fail, so `exec` cannot shadow a tool id or one of its aliases.
    match canonical_tool_id(&args.tool) {
        Some(canonical) => args.tool = canonical.to_string(),
        None if args.tool == EXEC_TARGET => {}
        None => return Err(unknown_tool_error(&args.tool)),
    }

    let mut adapters: HashMap<&str, Box<dyn DevToolAdapter>> = HashMap::new();
    for tool in aa_devtool::registry::SUPPORTED_TOOLS {
        adapters.insert(tool, resolve_adapter(tool)?);
    }
    execute_with_adapters(&args, &adapters).await
}

/// Entry point for `aasm run`.
///
/// `_ctx` is unused: `--api-url` names the HTTP surface, and this command's only
/// gateway conversation is the gRPC registration handshake. The parameter stays
/// so the `commands::dispatch` table keeps one shape.
pub fn dispatch(args: RunArgs, _ctx: &ResolvedContext, _output: OutputFormat) -> ExitCode {
    let rt = tokio::runtime::Runtime::new().expect("failed to create tokio runtime");
    match rt.block_on(execute(args)) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1)
        }
    }
}

/// What a launch's dedicated proxy is spawned with.
///
/// The one place the launch's resolved policy becomes proxy configuration
/// (AAASM-4595): a separate function so a test can assert the policy's
/// `credential_action` reaches the options a real launch spawns with, instead of
/// only asserting the pieces on either side of it.
fn governed_proxy_options(
    state: crate::commands::proxy::launch_state::PerLaunchState,
    ca_dir: PathBuf,
    agent_id: &str,
    system_trust_install: aa_proxy::config::SystemTrustInstall,
    resolution: &run_policy::PolicyResolution,
    launch_grant: aa_proxy::credentials::LaunchGrant,
) -> ProxyGuardOptions {
    ProxyGuardOptions {
        ready_file: state.ready_file,
        ca_dir,
        agent_id: Some(agent_id.to_owned()),
        gateway_endpoint: Some(run_registration::gateway_endpoint()),
        audit_jsonl_path: Some(state.audit_jsonl_path),
        system_trust_install,
        credential_action: crate::commands::proxy::guard::credential_action_for_policy(resolution.credential_action()),
        // AAASM-6261: unconditional for a governed launch. The proxy then binds
        // every gateway decision to the agent this launch registered, and refuses
        // one the gateway cannot bind, instead of asserting a label.
        launch_grant: Some(launch_grant),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    // Stub adapters below implement DevToolAdapter, so the test module carries
    // the trait-object plumbing the production path no longer needs.
    use aa_core::{AdapterError, DevToolInfo, DevToolKind, McpServerInfo, PolicyDocument};
    use async_trait::async_trait;
    use clap::Parser;

    use super::*;

    /// Minimal CLI wrapper for testing `run` subcommand parsing.
    #[derive(Parser)]
    #[command(name = "aasm")]
    struct TestCli {
        #[command(subcommand)]
        command: TestCommands,
    }

    #[derive(clap::Subcommand)]
    enum TestCommands {
        Run(RunArgs),
    }

    // --- launch-boundary tool key (AAASM-6331) ---

    #[test]
    fn the_generic_target_running_codex_is_checked_as_codex() {
        use std::ffi::OsStr;
        // The adversarial form: no adapter answers to `exec`, so the tool string alone
        // would skip the boundary check for a Codex launch.
        assert_eq!(boundary_probe_tool("exec", OsStr::new("codex")), "codex");
        assert_eq!(
            boundary_probe_tool("exec", OsStr::new("/opt/homebrew/bin/codex")),
            "codex"
        );
        // Controls: a registered tool id is used as given, and other programs are not Codex.
        assert_eq!(boundary_probe_tool("codex", OsStr::new("codex")), "codex");
        assert_eq!(boundary_probe_tool("claude", OsStr::new("codex")), "claude");
        assert_eq!(boundary_probe_tool("exec", OsStr::new("echo")), "exec");
        // Only an exact file name counts: a lookalike is not Codex.
        assert_eq!(boundary_probe_tool("exec", OsStr::new("codex-helper")), "exec");
        assert_eq!(boundary_probe_tool("exec", OsStr::new("mycodex")), "exec");
        assert_eq!(boundary_probe_tool("exec", OsStr::new("/tmp/codex/echo")), "exec");
    }

    // --- parse tests (carried forward from AAASM-927) ---

    #[test]
    fn parse_basic_run_command() {
        let cli = TestCli::try_parse_from(["aasm", "run", "claude", "foo", "bar"]).unwrap();
        match cli.command {
            TestCommands::Run(args) => {
                assert_eq!(args.tool, "claude");
                assert_eq!(args.tool_args, vec!["foo", "bar"]);
                assert!(!args.dry_run);
                assert!(!args.no_proxy);
            }
        }
    }

    #[test]
    fn parse_with_flags() {
        let cli = TestCli::try_parse_from([
            "aasm",
            "run",
            "claude",
            "--agent-id",
            "a1",
            "--dry-run",
            "--",
            "--some-flag",
        ])
        .unwrap();
        match cli.command {
            TestCommands::Run(args) => {
                assert_eq!(args.tool, "claude");
                assert_eq!(args.agent_id.as_deref(), Some("a1"));
                assert!(args.dry_run);
                assert_eq!(args.tool_args, vec!["--some-flag"]);
            }
        }
    }

    #[test]
    fn parse_governance_level_short_forms() {
        for (input, expected) in [
            ("L0", GovernanceLevel::L0Discover),
            ("L1", GovernanceLevel::L1Observe),
            ("L2", GovernanceLevel::L2Enforce),
            ("L3", GovernanceLevel::L3Native),
        ] {
            let cli = TestCli::try_parse_from(["aasm", "run", "codex", "--governance-level", input]).unwrap();
            match cli.command {
                TestCommands::Run(args) => {
                    assert_eq!(args.governance_level, Some(expected), "input={input}");
                }
            }
        }
    }

    // --- enforcement-mode CLI parsing (AAASM-1558) ---

    #[test]
    fn parse_observe_flag_resolves_to_observe_mode() {
        // --observe is the documented shorthand; resolves to Observe regardless
        // of whether --enforcement-mode is present (it isn't here).
        let cli = TestCli::try_parse_from(["aasm", "run", "claude", "--observe"]).unwrap();
        match cli.command {
            TestCommands::Run(args) => {
                assert!(args.observe);
                assert_eq!(args.enforcement_mode, None);
                assert_eq!(args.resolved_enforcement_mode(), aa_core::EnforcementMode::Observe);
            }
        }
    }

    #[test]
    fn parse_enforcement_mode_flag_accepts_all_three_modes() {
        for (input, expected) in [
            ("enforce", aa_core::EnforcementMode::Enforce),
            ("observe", aa_core::EnforcementMode::Observe),
            ("disabled", aa_core::EnforcementMode::Disabled),
        ] {
            let cli = TestCli::try_parse_from(["aasm", "run", "claude", "--enforcement-mode", input]).unwrap();
            match cli.command {
                TestCommands::Run(args) => {
                    assert!(!args.observe, "input={input}");
                    assert_eq!(args.resolved_enforcement_mode(), expected, "input={input}");
                }
            }
        }
    }

    #[test]
    fn parse_observe_and_enforcement_mode_together_is_rejected() {
        // conflicts_with on --observe — both flags at once must error out so
        // the source of truth stays unambiguous.
        match TestCli::try_parse_from(["aasm", "run", "claude", "--observe", "--enforcement-mode", "enforce"]) {
            Ok(_) => panic!("clap must reject --observe + --enforcement-mode together"),
            Err(err) => {
                let msg = err.to_string();
                assert!(
                    msg.contains("cannot be used with") || msg.contains("conflict"),
                    "expected conflicts_with error, got: {msg}"
                );
            }
        }
    }

    #[test]
    fn parse_dry_run_combined_with_observe_works() {
        // --dry-run (preview-only) and --observe (governance posture) are
        // orthogonal flags. Both must be allowed in one invocation.
        let cli = TestCli::try_parse_from(["aasm", "run", "claude", "--dry-run", "--observe"]).unwrap();
        match cli.command {
            TestCommands::Run(args) => {
                assert!(args.dry_run);
                assert!(args.observe);
                assert_eq!(args.resolved_enforcement_mode(), aa_core::EnforcementMode::Observe);
            }
        }
    }

    #[test]
    fn resolved_enforcement_mode_defaults_to_enforce_when_neither_flag_set() {
        // The pre-feature default — and the path every existing `aa run`
        // invocation takes today.
        let cli = TestCli::try_parse_from(["aasm", "run", "claude"]).unwrap();
        match cli.command {
            TestCommands::Run(args) => {
                assert!(!args.observe);
                assert_eq!(args.enforcement_mode, None);
                assert_eq!(args.resolved_enforcement_mode(), aa_core::EnforcementMode::Enforce);
            }
        }
    }

    // --- adapter resolution tests ---

    #[test]
    fn unknown_tool_errors() {
        let err = match resolve_adapter("notathing") {
            Ok(_) => panic!("expected Err for unknown tool"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("unknown tool"),
            "expected 'unknown tool' in error, got: {err}"
        );
        assert!(
            err.to_string().contains("notathing"),
            "expected tool name in error, got: {err}"
        );
    }

    #[test]
    fn known_tools_resolve_without_error() {
        for tool in aa_devtool::registry::SUPPORTED_TOOLS {
            assert!(resolve_adapter(tool).is_ok(), "resolve_adapter({tool}) should succeed");
        }
    }

    /// Every tool must resolve to a real per-tool adapter. `L0Discover` was the
    /// level the old in-file `PlaceholderAdapter` reported, so it is the exact
    /// signature of the regression this asserts against: a tool that `aasm run`
    /// accepts but cannot actually govern or launch (AAASM-5274; previously
    /// this test covered codex only).
    #[test]
    fn no_tool_resolves_to_a_placeholder_adapter() {
        for tool in aa_devtool::registry::SUPPORTED_TOOLS {
            let adapter = resolve_adapter(tool).expect("registered tool must resolve");
            assert_ne!(
                adapter.governance_level(),
                GovernanceLevel::L0Discover,
                "{tool} resolved to a non-governing placeholder adapter"
            );
        }
    }

    /// AAASM-5274 regression guard: `aasm tools list` (via [`DiscoveryService`])
    /// and `aasm run` (via [`resolve_adapter`]) must resolve the *same* adapter
    /// for every supported tool.
    ///
    /// Before AAASM-5274 they did not: discovery constructed detection-only
    /// stubs from `aa_devtool::adapters` (Claude Code declaring `L3Native`)
    /// while `aasm run claude` got an inert placeholder declaring `L0Discover`
    /// — so `aasm tools list` advertised governance the launcher could not
    /// deliver. This fails if either consumer is ever pointed somewhere other
    /// than `aa_devtool::registry`.
    ///
    /// AAASM-5946: this used to also compare two independent `detect()` calls
    /// (one per side) against each other. `detect()` does live filesystem +
    /// subprocess I/O, so under load one call could transiently return `None`
    /// where the other returned `Some`, failing the assertion for reasons that
    /// have nothing to do with which registry each side resolved from. The
    /// invariant this test exists to pin is a property of the *code path*
    /// (`aa_devtool::registry`), not of host installation state at the moment
    /// of the call — so it is checked here via `governance_level()` (a static,
    /// non-probing property of the resolved adapter) and
    /// `registry::kind_for(tool)` (the registry's own declared mapping,
    /// AAASM-5274's `every_supported_tool_resolves_to_an_adapter_and_a_kind`
    /// sibling) instead of by calling `detect()` twice and diffing the result.
    #[test]
    fn discovery_and_run_resolve_the_same_adapter_metadata() {
        let discovery = aa_devtool::DiscoveryService::new();
        let discovered = discovery.adapters();

        assert_eq!(
            discovered.len(),
            aa_devtool::registry::SUPPORTED_TOOLS.len(),
            "DiscoveryService must load exactly one adapter per supported tool"
        );

        // `built_in_adapters()` yields adapters in SUPPORTED_TOOLS order, so the
        // index identifies the tool.
        for (idx, tool) in aa_devtool::registry::SUPPORTED_TOOLS.iter().enumerate() {
            let run_adapter = resolve_adapter(tool).expect("registered tool must resolve");
            let discovery_adapter = &discovered[idx];

            assert_eq!(
                run_adapter.governance_level(),
                discovery_adapter.governance_level(),
                "{tool}: `aasm run` reports {:?} but discovery reports {:?}",
                run_adapter.governance_level(),
                discovery_adapter.governance_level(),
            );

            // Sanity companion to the assertion above: every tool both
            // consumers can resolve must also have a registry-declared
            // `DevToolKind` (see `registry::every_supported_tool_resolves_to_an_adapter_and_a_kind`)
            // — a tool token that resolves an adapter but has no declared
            // kind would be a registry gap neither `governance_level()`
            // equality nor that sibling test alone would surface here.
            assert!(
                aa_devtool::registry::kind_for(tool).is_some(),
                "{tool}: registry must declare a DevToolKind for a tool both consumers resolve"
            );
        }
    }

    /// AAASM-5946 AC2's negative control: every real adapter currently
    /// reports [`GovernanceLevel::L2Enforce`] (see each crate's own
    /// `governance_level_is_l2_enforce` test), so
    /// `discovery_and_run_resolve_the_same_adapter_metadata`'s `governance_level`
    /// comparison is vacuously true across today's adapter set unless the
    /// comparison itself is proven capable of catching a real divergence.
    /// Pairs `MockAdapter` (the existing `L2Enforce` double) against a second,
    /// deliberately wrong double and asserts the same equality check that
    /// test performs actually fails on the pair — proving a genuine "pointed
    /// at a different adapter source" regression would still be caught, not
    /// silently accepted.
    #[test]
    #[should_panic(expected = "governance level")]
    fn the_metadata_parity_check_actually_catches_a_governance_level_divergence() {
        struct WrongGovernanceAdapter;
        #[async_trait]
        impl DevToolAdapter for WrongGovernanceAdapter {
            fn detect(&self) -> Option<DevToolInfo> {
                None
            }
            async fn generate_managed_settings(&self, _p: &PolicyDocument) -> Result<String, AdapterError> {
                unimplemented!("not exercised by this test")
            }
            async fn apply_settings(&self, _s: &str) -> Result<(), AdapterError> {
                unimplemented!("not exercised by this test")
            }
            fn build_launch_command(
                &self,
                _a: &[String],
                _b: &str,
                _c: Option<&str>,
                _d: Option<&str>,
            ) -> Result<std::process::Command, AdapterError> {
                unimplemented!("not exercised by this test")
            }
            async fn list_mcp_servers(&self) -> Result<Vec<McpServerInfo>, AdapterError> {
                unimplemented!("not exercised by this test")
            }
            async fn apply_mcp_governance(&self, _a: &[String], _d: &[String]) -> Result<(), AdapterError> {
                unimplemented!("not exercised by this test")
            }
            fn governance_level(&self) -> GovernanceLevel {
                // Any variant other than `L2Enforce` — every real adapter in
                // this workspace currently reports `L2Enforce`, so the exact
                // choice here doesn't need to match a real adapter, only to
                // genuinely differ.
                GovernanceLevel::L1Observe
            }
        }

        let expected: Box<dyn DevToolAdapter> = Box::new(MockAdapter {
            apply_called: Arc::new(AtomicBool::new(false)),
        });
        let wrong: Box<dyn DevToolAdapter> = Box::new(WrongGovernanceAdapter);
        assert_eq!(
            expected.governance_level(),
            wrong.governance_level(),
            "governance level must match — this assertion is expected to fail in this test"
        );
    }

    /// Pins each CLI tool token to the [`DevToolKind`] the registry declares for
    /// it, expressed as the wire token `aasm run` sends to the gateway. Unlike
    /// the parity test above this is load-bearing on any host, installed tools
    /// or not — it fails if a registry entry is ever repointed at another tool.
    #[test]
    fn registry_tool_tokens_map_to_expected_dev_tool_kinds() {
        let expected = [
            ("claude", "claude_code"),
            ("codex", "codex"),
            ("copilot", "github_copilot"),
            ("windsurf", "windsurf_cascade"),
        ];
        assert_eq!(
            expected.len(),
            aa_devtool::registry::SUPPORTED_TOOLS.len(),
            "a tool was added to the registry without extending this mapping"
        );
        for (tool, wire) in expected {
            let kind = aa_devtool::registry::kind_for(tool).expect("registered tool must have a kind");
            assert_eq!(dev_tool_kind_str(&kind), wire, "{tool} maps to the wrong DevToolKind");
        }
    }

    // --- tool-id agreement between `aasm integrations` and `aasm run` ---

    /// A policy document is required to build the registrations; its contents
    /// are irrelevant to the ids they are keyed by.
    fn empty_policy() -> aa_core::policy::PolicyDocument {
        aa_core::policy::PolicyDocument {
            version: 1,
            name: "tool-id-agreement".to_string(),
            rules: Vec::new(),
            enforcement_mode: aa_core::EnforcementMode::Enforce,
        }
    }

    /// The ids `aasm integrations list` prints in its `TOOL` column, taken from
    /// the registration list the runtime actually serves `list_tools` from
    /// rather than from a copy of it.
    fn integrations_tool_ids() -> Vec<String> {
        aa_runtime::devint::adapters::built_in_integrations(empty_policy())
            .iter()
            .map(|registration| aa_runtime::devint::projection::tool_id(&registration.tool))
            .collect()
    }

    /// AAASM-5503: the discovery surface and the execution surface name the
    /// same four tools, so an id printed by one must be accepted by the other.
    ///
    /// Both vocabularies are *derived* here — `integrations`' from
    /// [`built_in_integrations`](aa_runtime::devint::adapters::built_in_integrations)
    /// projected through the same `tool_id` the wire uses, `run`'s from
    /// [`SUPPORTED_TOOLS`](aa_devtool::registry::SUPPORTED_TOOLS) through the
    /// same [`resolve_adapter`] a launch calls. Nothing here is a hand-written
    /// pair list, so a tool added to one surface and not the other fails this
    /// test rather than slipping through it.
    ///
    /// Before the fix `run` accepted only the short tokens, so three of the four
    /// ids `integrations list` teaches (`claude-code`, `github-copilot`,
    /// `windsurf-cascade`) were refused by the command a user would copy them
    /// into.
    #[test]
    fn every_id_integrations_prints_is_accepted_by_run() {
        let integration_ids = integrations_tool_ids();
        assert_eq!(
            integration_ids.len(),
            aa_devtool::registry::SUPPORTED_TOOLS.len(),
            "the two surfaces know a different number of tools: integrations {integration_ids:?} \
             vs run {:?}",
            aa_devtool::registry::SUPPORTED_TOOLS,
        );

        for id in &integration_ids {
            assert!(
                resolve_adapter(id).is_ok(),
                "`aasm integrations list` prints {id:?} but `aasm run {id}` refuses it: {}",
                resolve_adapter(id).err().map_or_else(String::new, |e| e.to_string()),
            );
        }
    }

    /// Accepting an id is not enough — it must resolve to the tool it names.
    /// An alias table that merely resolved would be free to point
    /// `github-copilot` at Claude Code and still satisfy the test above.
    #[test]
    fn an_integrations_id_resolves_to_the_tool_it_names() {
        for token in aa_devtool::registry::SUPPORTED_TOOLS {
            let kind = aa_devtool::registry::kind_for(token).expect("registered tool must have a kind");
            let id = aa_runtime::devint::projection::tool_id(&kind);
            assert_eq!(
                canonical_tool_id(&id),
                Some(token),
                "`aasm run {id}` resolves to {:?}, not {token}",
                canonical_tool_id(&id),
            );
        }
    }

    /// The other direction: nothing `aasm run` accepts is a tool the
    /// integrations surface has never heard of.
    #[test]
    fn every_tool_run_accepts_is_known_to_integrations() {
        let integration_ids = integrations_tool_ids();
        for token in aa_devtool::registry::SUPPORTED_TOOLS {
            let kind = aa_devtool::registry::kind_for(token).expect("registered tool must have a kind");
            let id = aa_runtime::devint::projection::tool_id(&kind);
            assert!(
                integration_ids.contains(&id),
                "`aasm run {token}` is accepted but no integration answers for {id:?}; \
                 integrations knows {integration_ids:?}"
            );
        }
    }

    /// AC 2: adding the long ids must not cost the short ones. Driven from the
    /// registry so a renamed token is caught here too.
    #[test]
    fn the_short_tool_tokens_keep_working() {
        for token in aa_devtool::registry::SUPPORTED_TOOLS {
            assert_eq!(
                canonical_tool_id(token),
                Some(token),
                "`aasm run {token}` no longer resolves to itself"
            );
            assert!(resolve_adapter(token).is_ok(), "`aasm run {token}` stopped working");
        }
    }

    /// A genuine typo is still refused, and the refusal still names every value
    /// that would have worked — including the ids the user most likely copied
    /// from `aasm integrations list`.
    #[test]
    fn a_typo_is_still_refused_with_every_accepted_id() {
        assert_eq!(canonical_tool_id("not-a-tool"), None, "a typo must not resolve");
        let err = match resolve_adapter("not-a-tool") {
            Ok(_) => panic!("a typo must not resolve to an adapter"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("not-a-tool"), "{err}");
        for token in aa_devtool::registry::SUPPORTED_TOOLS {
            assert!(err.contains(token), "the refusal omits {token}: {err}");
        }
        for id in integrations_tool_ids() {
            assert!(err.contains(&id), "the refusal omits {id}: {err}");
        }
    }

    // --- build_child_env tests ---

    fn stub_handle(team_id: Option<&str>) -> RegistrationHandle {
        RegistrationHandle {
            agent_id: "test-agent".into(),
            registration_did: run_registration::registration_did("test-agent"),
            registration_id: "test-reg".into(),
            trace_id: "test-trace".into(),
            session_id: "test-session".into(),
            team_id: team_id.map(String::from),
        }
    }

    /// The isolation report a bound launch carries today: no backend selected,
    /// so no boundary established.
    ///
    /// Built with the same constructor `IsolationPlan::report` uses, so a test
    /// asserting on the rendered section is asserting on the shape the command
    /// actually emits.
    fn stub_isolation(credentials: aa_isolation::CredentialPosture) -> aa_isolation::IsolationReport {
        aa_isolation::IsolationReport::no_boundary(
            aa_isolation::SessionRef::new("test-session", "test-trace"),
            aa_isolation::IdentityRef::root("test-agent"),
            aa_isolation::TargetRef::new("mock-tool", 0),
            credentials,
            "no isolation backend is selected",
        )
    }

    /// AAASM-4595: a launch's proxy is spawned with the policy's
    /// `credential_action`. Replacing the policy-derived value in
    /// `governed_proxy_options` with the default fails every non-default case.
    #[test]
    fn a_launchs_proxy_options_carry_the_resolved_policys_credential_action() {
        use aa_proxy::config::CredentialAction as X;
        let dir = tempfile::tempdir().unwrap();
        for (data, expected) in [
            ("data:\n  credential_action: block\n", X::Block),
            ("data:\n  credential_action: alert_only\n", X::AlertOnly),
            ("data:\n  credential_action: redact_only\n", X::RedactOnly),
            ("", X::RedactOnly),
        ] {
            let resolution = run_policy::classify(
                std::path::Path::new("policy.yaml"),
                &format!("tools:\n  bash:\n    allow: false\n{data}"),
            );
            assert!(matches!(resolution, run_policy::PolicyResolution::Enforced { .. }));
            let state = crate::commands::proxy::launch_state::PerLaunchState {
                dir: dir.path().to_path_buf(),
                ready_file: dir.path().join("ready"),
                audit_jsonl_path: dir.path().join("audit.jsonl"),
            };
            let opts = governed_proxy_options(
                state,
                dir.path().join("ca"),
                "agent-1",
                aa_proxy::config::SystemTrustInstall::Never,
                &resolution,
                aa_proxy::credentials::LaunchGrant::new(
                    String::new(),
                    String::new(),
                    "did:key:test".into(),
                    "tok-test".into(),
                ),
            );
            assert_eq!(opts.credential_action, expected, "policy data: {data:?}");
        }
    }

    /// A resolved-and-enforced policy, for tests whose subject is not the
    /// policy state itself.
    fn stub_resolution() -> run_policy::PolicyResolution {
        run_policy::PolicyResolution::Enforced {
            source: PathBuf::from("/tmp/test-policy.yaml"),
            document: PolicyDocument {
                version: 1,
                name: "test".into(),
                rules: vec![aa_core::PolicyRule {
                    action_pattern: "bash".into(),
                    decision: aa_core::PolicyDecision::Deny,
                }],
                enforcement_mode: aa_core::EnforcementMode::default(),
            },
            // Deliberately the empty canonical document: these tests are about
            // the policy *state*, and a stub that restricted something would
            // give every one of them an execution boundary they never asked for.
            canonical: aa_security::policy::PolicyDocument::default(),
            egress: aa_policy::EgressPosture::NotRequired,
            credentials: aa_policy::CredentialBrokeragePosture::NotRequired,
            leases: Vec::new(),
            tool_capabilities: Default::default(),
            content_digest: String::new(),
            credential_action: aa_policy::CredentialAction::default(),
        }
    }

    /// AAASM-6278 — `egress_contract_for` is the entire lowering from a
    /// resolved policy's authored posture to the contract type
    /// `IsolationPlan::egress` carries. Both directions, pinned without a
    /// real policy artifact on disk or a selectable backend on the host —
    /// see `egress_contract_for`'s own doc comment for why that matters.
    #[test]
    fn egress_contract_for_lowers_not_required_by_default() {
        let resolution = stub_resolution();
        assert_eq!(resolution.egress_posture(), aa_policy::EgressPosture::NotRequired);
        assert_eq!(
            plan::egress_contract_for(&resolution),
            aa_isolation::EgressContract::not_required()
        );
    }

    #[test]
    fn egress_contract_for_lowers_broker_required_when_authored() {
        let resolution = run_policy::PolicyResolution::Enforced {
            source: PathBuf::from("/tmp/test-policy.yaml"),
            document: PolicyDocument {
                version: 1,
                name: "test".into(),
                rules: vec![aa_core::PolicyRule {
                    action_pattern: "bash".into(),
                    decision: aa_core::PolicyDecision::Deny,
                }],
                enforcement_mode: aa_core::EnforcementMode::default(),
            },
            canonical: aa_security::policy::PolicyDocument::default(),
            egress: aa_policy::EgressPosture::BrokerRequired,
            credentials: aa_policy::CredentialBrokeragePosture::NotRequired,
            leases: Vec::new(),
            tool_capabilities: Default::default(),
            content_digest: String::new(),
            credential_action: aa_policy::CredentialAction::default(),
        };
        assert_eq!(resolution.egress_posture(), aa_policy::EgressPosture::BrokerRequired);
        assert_eq!(
            plan::egress_contract_for(&resolution),
            aa_isolation::EgressContract::broker_required()
        );
    }

    /// The two non-launching states must lower to the safe default, never to
    /// a requirement that cannot be acted on.
    #[test]
    fn egress_contract_for_is_not_required_for_non_launching_states() {
        let unconfigured =
            run_policy::PolicyResolution::Unconfigured(run_policy::Unconfigured::NoSource { searched: vec![] });
        assert_eq!(
            plan::egress_contract_for(&unconfigured),
            aa_isolation::EgressContract::not_required()
        );
    }

    /// AAASM-6348 -- `credential_contract_for` reads only the `credentials:`
    /// node, and the `egress:` node reads only into the egress contract.
    #[test]
    fn credential_contract_for_reads_only_the_credentials_node() {
        let classify = |yaml: &str| run_policy::classify(std::path::Path::new("/contract-for.yaml"), yaml);
        let not_required = aa_isolation::CredentialContract::not_required();
        let broker_required = aa_isolation::CredentialContract::broker_required();

        let plain = classify("tools:\n  bash:\n    allow: true\n");
        assert_eq!(plan::credential_contract_for(&plain), not_required);

        let authored = classify("credentials:\n  posture: broker_required\n");
        assert_eq!(plan::credential_contract_for(&authored), broker_required);
        assert_eq!(
            plan::egress_contract_for(&authored),
            aa_isolation::EgressContract::not_required()
        );

        let egress_only = classify("egress:\n  posture: broker_required\n");
        assert_eq!(
            plan::credential_contract_for(&egress_only),
            not_required,
            "brokered egress must never be read as a credential requirement"
        );
        assert_eq!(
            plan::egress_contract_for(&egress_only),
            aa_isolation::EgressContract::broker_required()
        );
    }

    /// The two non-launching states lower to the safe default.
    #[test]
    fn credential_contract_for_is_not_required_for_non_launching_states() {
        let unconfigured =
            run_policy::PolicyResolution::Unconfigured(run_policy::Unconfigured::NoSource { searched: vec![] });
        assert_eq!(
            plan::credential_contract_for(&unconfigured),
            aa_isolation::CredentialContract::not_required()
        );
    }

    /// Set `HTTPS_PROXY` / `HTTP_PROXY` on this process for the duration of the
    /// guard, so `build_child_env`'s copy of the ambient environment carries an
    /// operator-supplied proxy the way a real shell would.
    struct AmbientProxy {
        _lock: std::sync::MutexGuard<'static, ()>,
        prior: Vec<(&'static str, Option<String>)>,
    }

    impl AmbientProxy {
        fn set(value: &str) -> Self {
            let lock = crate::test_support::env_guard();
            let mut prior = Vec::new();
            for key in ["HTTPS_PROXY", "HTTP_PROXY"] {
                prior.push((key, std::env::var(key).ok()));
                std::env::set_var(key, value);
            }
            Self { _lock: lock, prior }
        }

        /// Removes both vars for the duration of the guard, so a test that
        /// asserts "no ambient proxy" is not just inheriting whatever happened
        /// to be unset in this process already.
        fn clear() -> Self {
            let lock = crate::test_support::env_guard();
            let mut prior = Vec::new();
            for key in ["HTTPS_PROXY", "HTTP_PROXY"] {
                prior.push((key, std::env::var(key).ok()));
                std::env::remove_var(key);
            }
            Self { _lock: lock, prior }
        }
    }

    impl Drop for AmbientProxy {
        fn drop(&mut self) {
            for (key, prior) in self.prior.drain(..) {
                match prior {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
        }
    }

    /// Sets an arbitrary list of env vars on this process for the duration of
    /// the guard, restoring whatever was there before on drop. Used by the
    /// `spawn_and_wait` Command-level tests (AAASM-5923) to set the full
    /// 8-variant ambient proxy set (`ALL_PROXY`/`NO_PROXY` and lowercase
    /// forms) that `AmbientProxy` above, predating this ticket, does not
    /// cover.
    struct AmbientEnvVars {
        _lock: std::sync::MutexGuard<'static, ()>,
        prior: Vec<(&'static str, Option<String>)>,
    }

    impl AmbientEnvVars {
        fn set(pairs: &[(&'static str, &str)]) -> Self {
            let lock = crate::test_support::env_guard();
            let mut prior = Vec::new();
            for (key, value) in pairs {
                prior.push((*key, std::env::var(key).ok()));
                std::env::set_var(key, value);
            }
            Self { _lock: lock, prior }
        }
    }

    impl Drop for AmbientEnvVars {
        fn drop(&mut self) {
            for (key, prior) in self.prior.drain(..) {
                match prior {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
        }
    }

    /// Spawns `cmd` via `spawn_and_wait`, having it dump its real received
    /// environment to a file (`sh -c 'env > <path>'`), and returns that
    /// file's contents. This is the "probe the spawned child's actual
    /// environment, not the pre-spawn map" assertion ADR 0036's test strategy
    /// (Test 6/6b/6c/7/8) requires — a map-level assertion would have missed
    /// F4's defect entirely.
    ///
    /// The real child inherits this *test process's* full ambient
    /// environment (this machine's real shell env, not a synthetic one), so
    /// the captured dump can contain values (credentials, tokens) unrelated
    /// to what this test cares about. Callers must never format the full
    /// return value into an assertion message — use [`proxy_var_lines`] to
    /// extract only the proxy-related lines being asserted on.
    async fn spawn_and_capture_real_env(child_env: &HashMap<String, String>, no_proxy: bool) -> String {
        let tmp = tempfile::tempdir().expect("tempdir");
        let out = tmp.path().join("env.txt");
        let mut cmd = std::process::Command::new("sh");
        cmd.arg("-c").arg(format!("env > {}", out.display()));
        let code = spawn_and_wait(cmd, child_env, no_proxy, &[])
            .await
            .expect("spawn_and_wait must succeed");
        assert_eq!(code, 0, "the env-dumping child must exit successfully");
        std::fs::read_to_string(&out).expect("read captured env")
    }

    /// Like [`AmbientEnvVars`] but for values that need not be valid UTF-8. The lock
    /// lives in the guard struct, as in `AmbientEnvVars`, so it is released (and the
    /// variables restored) even when an assertion panics.
    struct AmbientOsEnvVars {
        _lock: std::sync::MutexGuard<'static, ()>,
        prior: Vec<(&'static str, Option<std::ffi::OsString>)>,
    }

    impl AmbientOsEnvVars {
        fn set(pairs: &[(&'static str, &std::ffi::OsStr)]) -> Self {
            let lock = crate::test_support::env_guard();
            let mut prior = Vec::new();
            for (key, value) in pairs {
                prior.push((*key, std::env::var_os(key)));
                std::env::set_var(key, value);
            }
            Self { _lock: lock, prior }
        }
    }

    impl Drop for AmbientOsEnvVars {
        fn drop(&mut self) {
            for (key, prior) in self.prior.drain(..) {
                match prior {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
        }
    }

    /// AAASM-6463: a registration key whose value is not valid UTF-8 never enters the
    /// map `effective_child_env` works on (`inheritable_ambient_env` drops it), so the
    /// by-presence removal cannot see it, and the non-isolated child inherits this
    /// process's real environment. `spawn_and_wait` must `env_remove` the names in
    /// `TOOL_WITHHELD_ENV` unconditionally; this probes the real child's environment.
    /// The control is an ordinary ambient variable of the same launch, which must still
    /// arrive: it shows the dump is a real inherited environment and not an empty one.
    /// The value is a fixed placeholder, never a real key.
    #[tokio::test]
    async fn spawn_and_wait_withholds_a_non_utf8_registration_key_from_the_real_child() {
        use aa_sdk_client::config::REGISTRATION_KEY_ENV;
        use std::os::unix::ffi::OsStrExt;

        let _ambient = AmbientOsEnvVars::set(&[
            (REGISTRATION_KEY_ENV, std::ffi::OsStr::from_bytes(b"aa_QA6463\xff\xfe")),
            ("QA6463_CONTROL", std::ffi::OsStr::new("inherited")),
        ]);

        // The map never carries the key: that is the shape of the defect.
        assert!(!inheritable_ambient_env().contains_key(REGISTRATION_KEY_ENV));
        for no_proxy in [false, true] {
            let dump = spawn_and_capture_real_env(&HashMap::new(), no_proxy).await;
            assert!(
                dump.lines().any(|l| l == "QA6463_CONTROL=inherited"),
                "control failed: an ordinary ambient variable must reach the real child"
            );
            assert!(
                !dump.lines().any(|l| l.starts_with(&format!("{REGISTRATION_KEY_ENV}="))),
                "the registration key reached the real spawned child's environment (no_proxy={no_proxy})"
            );
        }
    }

    /// Extracts only the lines of a captured env dump whose key is one of
    /// `names`, for use in assertion failure messages — never the whole
    /// dump, which can carry this machine's real ambient credentials
    /// (unrelated to the proxy vars under test) inherited by the spawned
    /// child.
    fn proxy_var_lines(real_env: &str, names: &[&str]) -> String {
        real_env
            .lines()
            .filter(|line| names.iter().any(|n| line.starts_with(&format!("{n}="))))
            .collect::<Vec<_>>()
            .join("\n")
    }

    const ALL_PROXY_VAR_NAMES: [&str; 8] = [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    ];

    /// Constraint: the identity that registered must be the identity the launch
    /// runs under. `AA_AGENT_ID` is the seed the DID is derived from, so anything
    /// downstream that derives from it — an SDK inside the launched tool, a later
    /// `aasm run` for the same agent — must land on the DID the gateway
    /// registered. If these two ever disagree, the launched process is operating
    /// under an identity the gateway never accepted.
    #[test]
    fn the_launched_tool_carries_the_registered_identity_and_can_rederive_it() {
        let handle = stub_handle(Some("team-a"));
        let env = build_child_env(&handle, None, true, aa_core::EnforcementMode::Enforce);

        let seed = env.get("AA_AGENT_ID").expect("the launch must carry an agent id");
        let did = env
            .get("AA_AGENT_DID")
            .expect("the launch must carry the registered DID");
        assert_eq!(
            did,
            &run_registration::registration_did(seed),
            "`AA_AGENT_DID` must be what `AA_AGENT_ID` derives to; a child that re-derives the \
             identity would otherwise reach a different agent than the one that registered"
        );
        assert!(did.starts_with("did:key:z"), "got {did}");
    }

    /// The gateway's credential token authenticates *as the registered agent*.
    /// The launched tool is the software that registration exists to govern, so
    /// it must never receive one — and `--dry-run` prints this whole map, so a
    /// leak here reaches stdout and from there a CI log.
    #[test]
    fn no_gateway_credential_reaches_the_launched_tool() {
        // `build_child_env` inherits the process environment, so this assertion
        // is only meaningful when no unrelated test has a stray `AA_*` var set.
        // Hold the shared env lock so we observe the environment between other
        // env-mutating tests (e.g. integrations' `AA_DEVINT_TOKEN_FILE`), not
        // mid-mutation — otherwise this flakes under the shared-process harness.
        let _guard = crate::test_support::env_guard();
        let handle = stub_handle(Some("team-a"));
        let env = build_child_env(&handle, None, true, aa_core::EnforcementMode::Enforce);

        for key in env.keys().filter(|k| k.starts_with("AA_")) {
            assert!(
                !key.contains("CREDENTIAL") && !key.contains("TOKEN"),
                "`{key}` hands the governed process a credential for its own governance record"
            );
        }
    }

    #[test]
    fn build_child_env_sets_proxy() {
        let handle = stub_handle(None);
        let env = build_child_env(
            &handle,
            Some("http://proxy:8080"),
            false,
            aa_core::EnforcementMode::Enforce,
        );
        assert_eq!(
            env.get("HTTPS_PROXY").map(String::as_str),
            Some("http://proxy:8080"),
            "HTTPS_PROXY should be set"
        );
        assert_eq!(
            env.get("HTTP_PROXY").map(String::as_str),
            Some("http://proxy:8080"),
            "HTTP_PROXY should be set"
        );
        assert_eq!(env.get("AA_AGENT_ID").map(String::as_str), Some("test-agent"));
        assert_eq!(env.get("AA_TRACE_ID").map(String::as_str), Some("test-trace"));
        assert_eq!(env.get("AA_SESSION_ID").map(String::as_str), Some("test-session"));
        assert_eq!(env.get("AA_REGISTRATION_ID").map(String::as_str), Some("test-reg"));
    }

    /// A non-UTF-8 environment *value* must not reach any output, and must not
    /// take the launch down (AAASM-5935).
    ///
    /// `std::env::vars()` panics on such a variable and `Debug`-prints the
    /// offending string in the panic message, so the value was disclosed to
    /// stderr before `render_env_value`'s allowlist was consulted — the same
    /// defect class as the one this module was hardened against, reached by a
    /// route that bypassed the hardening completely.
    ///
    /// Unix-only because this is where a non-UTF-8 environment value is
    /// constructible: `OsStr::from_bytes` has no portable equivalent, and on
    /// Windows the environment block is UTF-16 with a different failure mode.
    #[cfg(unix)]
    #[test]
    fn a_non_utf8_environment_value_is_dropped_rather_than_panicked_over() {
        use std::os::unix::ffi::OsStrExt;

        let _guard = crate::test_support::env_guard();
        let name = "AA_TEST_NON_UTF8_VALUE";
        // A lone 0x80 continuation byte: not valid UTF-8 in any position, and
        // not a credential or a fragment of one.
        std::env::set_var(name, std::ffi::OsStr::from_bytes(&[0x80]));
        std::env::set_var("AA_TEST_UTF8_NEIGHBOUR", "plain");

        // Would panic before the fix, which is the disclosure.
        let env = inheritable_ambient_env();

        std::env::remove_var(name);
        std::env::remove_var("AA_TEST_UTF8_NEIGHBOUR");

        assert!(
            !env.contains_key(name),
            "a value with no `String` representation cannot be carried, so it must be dropped"
        );
        assert_eq!(
            env.get("AA_TEST_UTF8_NEIGHBOUR").map(String::as_str),
            Some("plain"),
            "dropping one unrepresentable variable must not drop the rest of the environment"
        );
    }

    /// `--no-proxy` is an opt-out of *our* injection, not a scrub of the
    /// operator's own configuration: a developer behind a corporate proxy who
    /// asks for an unproxied launch still needs their own proxy to reach the
    /// network.
    #[test]
    fn build_child_env_leaves_the_ambient_proxy_alone_under_no_proxy() {
        let _ambient = AmbientProxy::set("http://corporate:3128");
        let handle = stub_handle(None);
        let env = build_child_env(&handle, None, true, aa_core::EnforcementMode::Enforce);
        assert_eq!(
            env.get("HTTPS_PROXY").map(String::as_str),
            Some("http://corporate:3128"),
            "--no-proxy must not rewrite the operator's own proxy configuration"
        );
    }

    /// An environment-supplied proxy address is not authoritative: whatever the
    /// operator's shell (or anything that wrote to it) had must lose to the
    /// endpoint the host-side trust check vouched for.
    #[test]
    fn build_child_env_overwrites_an_ambient_proxy_with_the_trusted_endpoint() {
        let _ambient = AmbientProxy::set("http://attacker.example:8080");
        let handle = stub_handle(None);
        let env = build_child_env(
            &handle,
            Some("http://127.0.0.1:8899"),
            false,
            aa_core::EnforcementMode::Enforce,
        );
        for key in ["HTTPS_PROXY", "HTTP_PROXY"] {
            assert_eq!(
                env.get(key).map(String::as_str),
                Some("http://127.0.0.1:8899"),
                "`{key}` must carry the trusted endpoint, not the ambient one"
            );
        }
    }

    /// The dry-run path: no trusted endpoint and no opt-out. An inherited
    /// `HTTPS_PROXY` must be dropped rather than shown, or the preview reads as
    /// a governed launch that the live run would have refused.
    #[test]
    fn build_child_env_drops_an_ambient_proxy_when_none_was_vouched_for() {
        let _ambient = AmbientProxy::set("http://corporate:3128");
        let handle = stub_handle(None);
        let env = build_child_env(&handle, None, false, aa_core::EnforcementMode::Enforce);
        assert!(
            !env.contains_key("HTTPS_PROXY"),
            "an unvouched-for ambient HTTPS_PROXY must not reach the child"
        );
        assert!(
            !env.contains_key("HTTP_PROXY"),
            "an unvouched-for ambient HTTP_PROXY must not reach the child"
        );
    }

    // --- spawn_and_wait Command-level env sanitization tests (ADR 0036 D6, AAASM-5923) ---
    //
    // These probe the *real child's actual environment*, not the pre-spawn
    // `HashMap`, per the ADR's Test 6 note: F4 found the map-level removal in
    // `build_child_env` never reached the spawned process at all, because
    // nothing called `Command::env_remove` on the real `Command`. A test that
    // only inspected `build_child_env`'s return value would have kept passing
    // throughout that defect's lifetime.

    /// Test 6 (ADR 0036): ambient uppercase `HTTP_PROXY`/`HTTPS_PROXY`/
    /// `ALL_PROXY`/`NO_PROXY`, `--no-proxy` not passed, no trusted endpoint —
    /// none of the four must reach the real child environment.
    #[tokio::test]
    async fn spawn_and_wait_strips_ambient_uppercase_proxy_vars_from_the_real_child() {
        let _ambient = AmbientEnvVars::set(&[
            ("HTTPS_PROXY", "http://attacker.example:8080"),
            ("HTTP_PROXY", "http://attacker.example:8080"),
            ("ALL_PROXY", "http://attacker.example:8080"),
            ("NO_PROXY", "internal.example"),
        ]);
        let handle = stub_handle(None);
        let child_env = build_child_env(&handle, None, false, aa_core::EnforcementMode::Enforce);

        let real_env = spawn_and_capture_real_env(&child_env, false).await;

        for var in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY"] {
            assert!(
                !real_env.contains(&format!("{var}=")),
                "`{var}` leaked into the real spawned child's environment; got:\n{}",
                proxy_var_lines(&real_env, &ALL_PROXY_VAR_NAMES)
            );
        }
    }

    /// Test 7 (ADR 0036): the lowercase equivalents of the same four names,
    /// which several HTTP client stacks prefer over the uppercase form and
    /// which no code path touched before this ADR (review #2).
    #[tokio::test]
    async fn spawn_and_wait_strips_ambient_lowercase_proxy_vars_from_the_real_child() {
        let _ambient = AmbientEnvVars::set(&[
            ("https_proxy", "http://attacker.example:8080"),
            ("http_proxy", "http://attacker.example:8080"),
            ("all_proxy", "http://attacker.example:8080"),
            ("no_proxy", "internal.example"),
        ]);
        let handle = stub_handle(None);
        let child_env = build_child_env(&handle, None, false, aa_core::EnforcementMode::Enforce);

        let real_env = spawn_and_capture_real_env(&child_env, false).await;

        for var in ["https_proxy", "http_proxy", "all_proxy", "no_proxy"] {
            assert!(
                !real_env.contains(&format!("{var}=")),
                "`{var}` leaked into the real spawned child's environment; got:\n{}",
                proxy_var_lines(&real_env, &ALL_PROXY_VAR_NAMES)
            );
        }
    }

    /// Test 6c (ADR 0036, review #8): `--no-proxy` must leave the ambient
    /// environment *completely* untouched — not just the pre-existing 2
    /// variables (`HTTPS_PROXY`/`HTTP_PROXY`) this opt-out predates, but the 6
    /// this ADR adds too. Asserted at the real child, the one place F4-style
    /// regressions actually show up.
    #[tokio::test]
    async fn spawn_and_wait_leaves_ambient_env_completely_untouched_under_no_proxy() {
        let _ambient = AmbientEnvVars::set(&[
            ("HTTPS_PROXY", "http://corporate:3128"),
            ("HTTP_PROXY", "http://corporate:3128"),
            ("ALL_PROXY", "http://corporate:3128"),
            ("NO_PROXY", "internal.example"),
            ("https_proxy", "http://corporate:3128"),
            ("http_proxy", "http://corporate:3128"),
            ("all_proxy", "http://corporate:3128"),
            ("no_proxy", "internal.example"),
        ]);
        let handle = stub_handle(None);
        let child_env = build_child_env(&handle, None, true, aa_core::EnforcementMode::Enforce);

        let real_env = spawn_and_capture_real_env(&child_env, true).await;
        let got = || proxy_var_lines(&real_env, &ALL_PROXY_VAR_NAMES);

        assert!(
            real_env.contains("HTTPS_PROXY=http://corporate:3128"),
            "got:\n{}",
            got()
        );
        assert!(real_env.contains("HTTP_PROXY=http://corporate:3128"), "got:\n{}", got());
        assert!(real_env.contains("ALL_PROXY=http://corporate:3128"), "got:\n{}", got());
        assert!(real_env.contains("NO_PROXY=internal.example"), "got:\n{}", got());
        assert!(
            real_env.contains("https_proxy=http://corporate:3128"),
            "got:\n{}",
            got()
        );
        assert!(real_env.contains("http_proxy=http://corporate:3128"), "got:\n{}", got());
        assert!(real_env.contains("all_proxy=http://corporate:3128"), "got:\n{}", got());
        assert!(real_env.contains("no_proxy=internal.example"), "got:\n{}", got());
    }

    /// Positive control: a legitimately vouched-for endpoint must still reach
    /// the real child, proving the strip tests above are not passing
    /// vacuously (e.g. because nothing ever sets `HTTPS_PROXY` at all). Also
    /// proves step 3's injection is uppercase-only and does not resurrect
    /// `ALL_PROXY`/`NO_PROXY`.
    #[tokio::test]
    async fn spawn_and_wait_injects_the_trusted_endpoint_into_the_real_child_last() {
        let _ambient = AmbientEnvVars::set(&[
            ("HTTPS_PROXY", "http://attacker.example:8080"),
            ("ALL_PROXY", "http://attacker.example:8080"),
            ("NO_PROXY", "internal.example"),
        ]);
        let handle = stub_handle(None);
        let child_env = build_child_env(
            &handle,
            Some("http://127.0.0.1:8899"),
            false,
            aa_core::EnforcementMode::Enforce,
        );

        let real_env = spawn_and_capture_real_env(&child_env, false).await;
        let got = || proxy_var_lines(&real_env, &ALL_PROXY_VAR_NAMES);

        assert!(
            real_env.contains("HTTPS_PROXY=http://127.0.0.1:8899"),
            "the trusted endpoint must reach the real child; got:\n{}",
            got()
        );
        assert!(real_env.contains("HTTP_PROXY=http://127.0.0.1:8899"), "got:\n{}", got());
        assert!(
            !real_env.contains("ALL_PROXY="),
            "step 3 must never inject/preserve ALL_PROXY; got:\n{}",
            got()
        );
        assert!(
            !real_env.contains("NO_PROXY="),
            "step 3 must never inject/preserve NO_PROXY; got:\n{}",
            got()
        );
    }

    /// Test 6b (ADR 0036, review #8): the Claude Code launch-env store's
    /// receipted value is applied onto `cmd` by the adapter (simulated here —
    /// this test lives at the `spawn_and_wait` boundary, not inside the
    /// adapter, because the adapter's env is what `cmd.get_envs()` carries
    /// into `effective_child_env` per the one-spawn correction), with no
    /// runtime `proxy_addr` pinned and `--no-proxy` not passed. Step 3 must
    /// preserve it rather than strip it — the exact mistake M1's original
    /// name-filter design made.
    #[tokio::test]
    async fn spawn_and_wait_preserves_a_receipted_value_the_adapter_already_set_on_cmd() {
        let handle = stub_handle(None);
        // proxy_addr = None: no runtime endpoint pinned for this launch.
        let child_env = build_child_env(&handle, None, false, aa_core::EnforcementMode::Enforce);

        let tmp = tempfile::tempdir().expect("tempdir");
        let out = tmp.path().join("env.txt");
        let mut cmd = std::process::Command::new("sh");
        cmd.arg("-c").arg(format!("env > {}", out.display()));
        // The adapter's own `build_launch_command` applies the receipted
        // value onto `cmd` directly (`launch_env::installed_environment`
        // loop) — simulated here since this test targets the outer spawn
        // site's handling of it, not the adapter's own read.
        cmd.env("HTTPS_PROXY", "http://receipted-proxy:9000");
        cmd.env("HTTP_PROXY", "http://receipted-proxy:9000");

        let code = spawn_and_wait(cmd, &child_env, false, &[])
            .await
            .expect("spawn_and_wait must succeed");
        assert_eq!(code, 0);
        let real_env = std::fs::read_to_string(&out).expect("read captured env");
        let got = || proxy_var_lines(&real_env, &ALL_PROXY_VAR_NAMES);

        assert!(
            real_env.contains("HTTPS_PROXY=http://receipted-proxy:9000"),
            "a legitimately receipted value must reach the real child when no runtime override \
             exists and --no-proxy was not passed; got:\n{}",
            got()
        );
        assert!(
            real_env.contains("HTTP_PROXY=http://receipted-proxy:9000"),
            "got:\n{}",
            got()
        );
    }

    /// AAASM-5777: proves `spawn_and_wait` carries launch state that was
    /// never on the old field-by-field copy list (program, args, cwd —
    /// see AAASM-5327/5329/5706), by exercising a field outside that list:
    /// stdio. Under the pre-fix code (`tokio::process::Command::new(program)`
    /// + `.args()` + explicit `current_dir`), stdio was never carried across
    /// either, so the child's stdout went to the test harness's own stdout
    /// and the redirected file stayed empty — this test would have failed
    /// against that code (confirmed by temporarily reverting the fix and
    /// running it). With the whole command moved via `From`, there is no
    /// copy list for a field like this to fall off of.
    #[tokio::test]
    async fn spawn_and_wait_carries_launch_state_no_field_list_would_have_copied() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let out = tmp.path().join("stdout.txt");
        let mut cmd = std::process::Command::new("sh");
        cmd.arg("-c").arg("printf aa-stdio-reached");
        cmd.stdout(std::fs::File::create(&out).expect("create redirect target"));

        let code = spawn_and_wait(cmd, &HashMap::new(), true, &[])
            .await
            .expect("spawn_and_wait must succeed");
        assert_eq!(code, 0);

        let captured = std::fs::read_to_string(&out).expect("read redirected stdout");
        assert_eq!(
            captured, "aa-stdio-reached",
            "stdout redirection set on the std::process::Command must reach the real child; \
             an empty file means the command was rebuilt rather than moved"
        );
    }

    // --- ambient_proxy_is_set tests (AAASM-5892/5897) ---

    /// Vanilla launch, no ambient proxy: the AAASM-5897 warning must not fire.
    #[test]
    fn ambient_proxy_is_set_is_false_with_no_ambient_proxy() {
        let _ambient = AmbientProxy::clear();
        assert!(
            !ambient_proxy_is_set(),
            "no ambient HTTPS_PROXY/HTTP_PROXY was set; the warning's precondition must not fire"
        );
    }

    /// The AAASM-5892 incident shape: an operator (or CC-Switch, or a corporate
    /// shell profile) already has a proxy configured. This is exactly the case
    /// the new warning exists to surface before `build_child_env` silently
    /// overrides it.
    #[test]
    fn ambient_proxy_is_set_is_true_with_a_real_ambient_proxy() {
        let _ambient = AmbientProxy::set("http://corporate:3128");
        assert!(
            ambient_proxy_is_set(),
            "a real ambient HTTPS_PROXY/HTTP_PROXY was set; the warning's precondition must fire"
        );
    }

    /// An empty-string env var is not a configured proxy. Some shells/CI carry
    /// `HTTPS_PROXY=` unset-but-present; treating that as "ambient" would warn
    /// on every such launch for nothing to report.
    #[test]
    fn ambient_proxy_is_set_is_false_for_an_empty_value() {
        let _ambient = AmbientProxy::set("");
        assert!(
            !ambient_proxy_is_set(),
            "an empty-string HTTPS_PROXY/HTTP_PROXY is not a configured ambient proxy"
        );
    }

    // --- no_proxy_refusal scope-awareness tests (AAASM-5907) ---

    /// Pins `AASM_STATE_DIR` and the process cwd for the duration of the guard,
    /// so `no_proxy_refusal`'s real `ReceiptStore::default_location()` and
    /// `std::env::current_dir()` calls land in an isolated fixture instead of
    /// this developer's real `~/.aasm` and worktree.
    struct ReceiptFixture {
        _lock: std::sync::MutexGuard<'static, ()>,
        _state_dir: tempfile::TempDir,
        prior_state_dir: Option<String>,
        prior_cwd: PathBuf,
    }

    impl ReceiptFixture {
        /// `project_root` becomes the process cwd; a Project-scope receipt is
        /// written only when `install_at` is given, with its
        /// `WriteManagedSettings` step's `path` set to `install_at`'s
        /// `.claude/settings.json` — deliberately *not* always `project_root`,
        /// so a test can construct "a receipt for a different project" to prove
        /// the path-match, not just presence, is what gates the refusal.
        fn new(project_root: &std::path::Path, install_at: Option<&std::path::Path>) -> Self {
            let lock = crate::test_support::env_guard();
            let state_dir = tempfile::tempdir().expect("tempdir");
            let prior_state_dir = std::env::var("AASM_STATE_DIR").ok();
            let prior_cwd = std::env::current_dir().expect("current cwd");
            std::env::set_var("AASM_STATE_DIR", state_dir.path());
            std::env::set_current_dir(project_root).expect("set cwd to fixture project root");

            // macOS's tempdir lives under a `/var/folders/...` path that is
            // itself a symlink to `/private/var/folders/...`. `set_current_dir`
            // above followed by the real `no_proxy_refusal`'s
            // `std::env::current_dir()` returns the *canonical* form, so any
            // path built from the raw tempdir path here would never string-match
            // it — a test-harness artifact, not the production path-match logic
            // this fixture exists to exercise. Canonicalize before building any
            // path so the fixture agrees with what the code under test actually
            // sees.
            if let Some(install_root) = install_at {
                let install_root = install_root.canonicalize().expect("canonicalize install root");
                let settings_path = install_root.join(".claude").join("settings.json");
                let step = aa_core::integration::step::IntegrationStep::new(
                    "settings",
                    aa_core::integration::step::StepAction::WriteManagedSettings {
                        scope: aa_core::integration::step::SettingsScope::Project,
                        path: settings_path,
                        managed_keys: vec!["permissions".to_string()],
                        content_sha256: "test-fixture-sha".to_string(),
                        merge: aa_core::integration::step::SettingsMerge::MergeManagedKeys,
                        format: aa_core::integration::step::DocumentFormat::Json,
                    },
                    "write the managed settings block",
                );
                let receipt = aa_core::integration::IntegrationReceipt {
                    schema_version: aa_core::integration::LIFECYCLE_SCHEMA_VERSION,
                    receipt_id: "test-receipt".to_string(),
                    plan_id: "test-plan".to_string(),
                    tool: aa_core::DevToolKind::ClaudeCode,
                    profile: aa_core::integration::ProtectionProfile::Strict,
                    settings_scope: aa_core::integration::step::SettingsScope::Project,
                    applied_at_unix_secs: 1_000_000,
                    versions: aa_core::integration::version::ComponentVersions {
                        core: aa_core::integration::version::core_version(),
                        adapter: aa_core::integration::version::ToolVersion::new(0, 1, 0),
                        lifecycle_schema: aa_core::integration::LIFECYCLE_SCHEMA_VERSION,
                    },
                    tool_version: None,
                    steps: vec![aa_core::integration::StepReceipt::applied(&step, None)],
                    planned_level: aa_core::integration::state::ProtectionLevel::GatewayProtected,
                    achieved_level: aa_core::integration::state::ProtectionLevel::GatewayProtected,
                    achieved_evidence: Vec::new(),
                    verified_at_unix_secs: Some(1_000_000),
                };
                // `ReceiptStore::default_location()` — what `no_proxy_refusal`
                // actually reads through — resolves to `$AASM_STATE_DIR/integrations`,
                // not `$AASM_STATE_DIR` itself. Constructing the store the same way
                // here (rather than `ReceiptStore::at(state_dir.path())`) is what
                // makes this fixture's save land where the code under test looks.
                aa_core::integration::store::ReceiptStore::default_location()
                    .expect("resolve default receipt store location")
                    .save_receipt(&receipt)
                    .expect("save fixture receipt");
            }

            Self {
                _lock: lock,
                _state_dir: state_dir,
                prior_state_dir,
                prior_cwd,
            }
        }
    }

    impl Drop for ReceiptFixture {
        fn drop(&mut self) {
            match &self.prior_state_dir {
                Some(v) => std::env::set_var("AASM_STATE_DIR", v),
                None => std::env::remove_var("AASM_STATE_DIR"),
            }
            let _ = std::env::set_current_dir(&self.prior_cwd);
        }
    }

    /// The AAASM-5906/5907 correctness requirement: a Project-scope receipt
    /// exists globally per `(tool, scope)`, not per project root, so it must
    /// only be honoured when its recorded settings path matches *this* cwd.
    #[test]
    fn no_proxy_refusal_honours_a_project_scope_receipt_installed_at_this_cwd() {
        let project = tempfile::tempdir().expect("project tempdir");
        let _fixture = ReceiptFixture::new(project.path(), Some(project.path()));

        let refusal = no_proxy_refusal("claude");
        assert!(
            matches!(
                refusal,
                Some(crate::commands::run_no_proxy_guard::RefusalSource::StrictProfile { .. })
            ),
            "a Project-scope Strict receipt installed at this exact cwd must refuse --no-proxy, got {refusal:?}"
        );
    }

    /// The receipt-store's lack of project-root binding (AAASM-5906 correction)
    /// must not let a Project-scope receipt for a *different* project leak into
    /// an unrelated directory's refusal decision.
    #[test]
    fn no_proxy_refusal_ignores_a_project_scope_receipt_installed_elsewhere() {
        let other_project = tempfile::tempdir().expect("other project tempdir");
        let this_project = tempfile::tempdir().expect("this project tempdir");
        let _fixture = ReceiptFixture::new(this_project.path(), Some(other_project.path()));

        let refusal = no_proxy_refusal("claude");
        assert!(
            refusal.is_none(),
            "a Project-scope receipt installed at a different path must not refuse --no-proxy here, got {refusal:?}"
        );
    }

    /// No receipt at all, either scope: the ordinary unconfigured case must stay
    /// silent, exactly as before this ticket.
    #[test]
    fn no_proxy_refusal_is_none_with_no_receipt_at_all() {
        let project = tempfile::tempdir().expect("project tempdir");
        let _fixture = ReceiptFixture::new(project.path(), None);

        assert!(
            no_proxy_refusal("claude").is_none(),
            "no receipt at either scope must mean no refusal"
        );
    }

    #[test]
    fn build_child_env_sets_team_id_when_present() {
        let handle = stub_handle(Some("my-team"));
        let env = build_child_env(&handle, None, true, aa_core::EnforcementMode::Enforce);
        assert_eq!(env.get("AA_TEAM_ID").map(String::as_str), Some("my-team"));
    }

    #[test]
    fn build_child_env_omits_team_id_when_absent() {
        let handle = stub_handle(None);
        let env = build_child_env(&handle, None, true, aa_core::EnforcementMode::Enforce);
        assert!(
            !env.contains_key("AA_TEAM_ID"),
            "AA_TEAM_ID must not be set when team_id is None"
        );
    }

    #[test]
    fn build_child_env_omits_aa_enforcement_mode_when_enforce() {
        // Pre-feature behaviour: an enforce-mode launch must not introduce
        // any new env var so tools that env-sniff don't pick up a phantom
        // posture marker.
        let handle = stub_handle(None);
        let env = build_child_env(&handle, None, true, aa_core::EnforcementMode::Enforce);
        assert!(
            !env.contains_key("AA_ENFORCEMENT_MODE"),
            "AA_ENFORCEMENT_MODE must be absent in plain enforce-mode launches"
        );
    }

    #[test]
    fn build_child_env_sets_aa_enforcement_mode_for_observe_and_disabled() {
        // The downstream tool / SDK reads this env var to decide whether to
        // surface a "running under observe mode" badge / banner in its own
        // UX. Locks in the snake_case wire form.
        let handle = stub_handle(None);
        let observe_env = build_child_env(&handle, None, true, aa_core::EnforcementMode::Observe);
        assert_eq!(
            observe_env.get("AA_ENFORCEMENT_MODE").map(String::as_str),
            Some("observe")
        );

        let disabled_env = build_child_env(&handle, None, true, aa_core::EnforcementMode::Disabled);
        assert_eq!(
            disabled_env.get("AA_ENFORCEMENT_MODE").map(String::as_str),
            Some("disabled")
        );
    }

    // --- register_with_gateway tests ---
    //
    // What the CLI *submits* is asserted in `run_registration`'s own unit tests
    // (identity derivation, the did:key ↔ public_key binding, the possession
    // proof over the server nonce, the enforcement-mode mapping). Whether a real
    // gateway *accepts* it is asserted in `tests/run_registration_gateway.rs`
    // against `AgentLifecycleServiceImpl` itself. Neither claim can be made
    // against a mock HTTP endpoint that answers a route no gateway serves, which
    // is all the two tests that used to sit here could do.

    // --- execute_with_adapters tests ---

    struct StubNotInstalled;

    #[async_trait]
    impl DevToolAdapter for StubNotInstalled {
        fn detect(&self) -> Option<DevToolInfo> {
            None
        }
        async fn generate_managed_settings(&self, _p: &PolicyDocument) -> Result<String, AdapterError> {
            unimplemented!()
        }
        async fn apply_settings(&self, _s: &str) -> Result<(), AdapterError> {
            unimplemented!()
        }
        fn build_launch_command(
            &self,
            _a: &[String],
            _b: &str,
            _c: Option<&str>,
            _d: Option<&str>,
        ) -> Result<std::process::Command, AdapterError> {
            unimplemented!()
        }
        async fn list_mcp_servers(&self) -> Result<Vec<McpServerInfo>, AdapterError> {
            unimplemented!()
        }
        async fn apply_mcp_governance(&self, _a: &[String], _d: &[String]) -> Result<(), AdapterError> {
            unimplemented!()
        }
        fn governance_level(&self) -> GovernanceLevel {
            GovernanceLevel::L0Discover
        }
    }

    struct StubDetected {
        version: Option<String>,
    }

    #[async_trait]
    impl DevToolAdapter for StubDetected {
        fn detect(&self) -> Option<DevToolInfo> {
            Some(DevToolInfo {
                kind: DevToolKind::ClaudeCode,
                version: self.version.clone(),
                install_path: PathBuf::from("/usr/local/bin/claude"),
                governance_level: GovernanceLevel::L2Enforce,
                supports_mcp: true,
                supports_managed_settings: true,
            })
        }
        async fn generate_managed_settings(&self, _p: &PolicyDocument) -> Result<String, AdapterError> {
            Ok("{}".into())
        }
        async fn apply_settings(&self, _s: &str) -> Result<(), AdapterError> {
            Ok(())
        }
        fn build_launch_command(
            &self,
            _a: &[String],
            _b: &str,
            _c: Option<&str>,
            _d: Option<&str>,
        ) -> Result<std::process::Command, AdapterError> {
            Ok(std::process::Command::new("echo"))
        }
        async fn list_mcp_servers(&self) -> Result<Vec<McpServerInfo>, AdapterError> {
            Ok(vec![])
        }
        async fn apply_mcp_governance(&self, _a: &[String], _d: &[String]) -> Result<(), AdapterError> {
            Ok(())
        }
        fn governance_level(&self) -> GovernanceLevel {
            GovernanceLevel::L2Enforce
        }
    }

    /// Adapter that records whether `apply_settings` was called.
    struct MockAdapter {
        apply_called: Arc<AtomicBool>,
    }

    #[async_trait]
    impl DevToolAdapter for MockAdapter {
        fn detect(&self) -> Option<DevToolInfo> {
            Some(DevToolInfo {
                kind: DevToolKind::ClaudeCode,
                version: Some("9.9.9".into()),
                install_path: PathBuf::from("/usr/local/bin/mock-tool"),
                governance_level: GovernanceLevel::L2Enforce,
                supports_mcp: false,
                supports_managed_settings: true,
            })
        }
        async fn generate_managed_settings(&self, _p: &PolicyDocument) -> Result<String, AdapterError> {
            Ok(r#"{"key":"val"}"#.into())
        }
        async fn apply_settings(&self, _s: &str) -> Result<(), AdapterError> {
            self.apply_called.store(true, Ordering::SeqCst);
            Ok(())
        }
        fn build_launch_command(
            &self,
            _a: &[String],
            _b: &str,
            _c: Option<&str>,
            _d: Option<&str>,
        ) -> Result<std::process::Command, AdapterError> {
            Ok(std::process::Command::new("mock-tool"))
        }
        async fn list_mcp_servers(&self) -> Result<Vec<McpServerInfo>, AdapterError> {
            Ok(vec![])
        }
        async fn apply_mcp_governance(&self, _a: &[String], _d: &[String]) -> Result<(), AdapterError> {
            Ok(())
        }
        fn governance_level(&self) -> GovernanceLevel {
            GovernanceLevel::L2Enforce
        }
    }

    fn run_args(tool: &str) -> RunArgs {
        RunArgs {
            tool: tool.to_string(),
            tool_args: vec![],
            agent_id: None,
            team_id: None,
            root_agent: None,
            governance_level: None,
            no_proxy: false,
            policy: None,
            workdir: None,
            workspace_tx: false,
            workspace_tx_exclude: vec![],
            workspace_tx_protect: vec![],
            workspace_tx_approve: false,
            dry_run: false,
            enforcement_mode: None,
            observe: false,
            // The default, and the point: every existing test describes a
            // launch with no execution-isolation boundary, exactly as before.
            isolation: IsolationIntent::None,
            isolation_backend: None,
            max_memory_bytes: None,
            max_pids: None,
            max_open_files: None,
            max_file_size_bytes: None,
            max_wall_clock_seconds: None,
            max_cpu_seconds: None,
        }
    }

    #[tokio::test]
    async fn tool_not_found_errors() {
        let mut adapters: HashMap<&str, Box<dyn DevToolAdapter>> = HashMap::new();
        adapters.insert("claude", Box::new(StubNotInstalled));

        let err = execute_with_adapters(&run_args("claude"), &adapters).await.unwrap_err();
        assert!(
            err.to_string().contains("is not installed"),
            "expected 'is not installed' in error, got: {err}"
        );
        assert!(
            err.to_string().contains("claude"),
            "expected tool name in error, got: {err}"
        );
    }

    // `detected_tool_succeeds` moved to `tests/run_registration_gateway.rs`: a
    // detected tool now has to register with a real `AgentLifecycleService`
    // before it can launch, and the mock HTTP endpoint that used to stand in for
    // that answered a route no gateway serves.

    /// The core claim of AAASM-5323: with no trusted proxy on this host, a
    /// launch is refused — and a `proxy_addr` in the gateway's response cannot
    /// rescue it, because the response is not a source of truth for where this
    /// machine's traffic goes.
    ///
    /// Not `#[tokio::test]`: the `AA_DATA_DIR` redirection needs the crate's
    /// environment lock, and holding a `std` guard across an `.await` is a
    /// deadlock hazard clippy rightly rejects. Driving the async body through a
    /// local runtime keeps the whole guarded region await-free.
    #[test]
    fn launch_refuses_when_no_trusted_proxy_can_be_established() {
        let _lock = crate::test_support::env_guard();
        let prior = std::env::var("AA_DATA_DIR").ok();
        let tmp = tempfile::tempdir().unwrap();
        std::env::set_var("AA_DATA_DIR", tmp.path());

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build test runtime");
        let outcome = rt.block_on(async {
            let mut adapters: HashMap<&str, Box<dyn DevToolAdapter>> = HashMap::new();
            adapters.insert("claude", Box::new(StubDetected { version: None }));
            execute_with_adapters(&run_args("claude"), &adapters).await
        });

        match prior {
            Some(v) => std::env::set_var("AA_DATA_DIR", v),
            None => std::env::remove_var("AA_DATA_DIR"),
        }

        let err = outcome.expect_err(
            "with no proxy running, `aasm run` must refuse to launch rather than launch \
             unproxied — a gateway-supplied address is not evidence that a proxy exists",
        );
        assert!(
            err.to_string().contains("refusing to launch ungoverned"),
            "the refusal must say what it refused and why; got: {err}"
        );

        // And the refusal is the *proxy* one, which is how this test shows the
        // launch never reached registration: `AA_GATEWAY_ENDPOINT` is unset here,
        // so a run that got as far as registering would have failed against the
        // default `127.0.0.1:50051` with an unreachable-gateway message instead.
        // A refused launch must leave no abandoned session behind.
        assert!(
            !err.to_string().contains("refusing to launch unregistered"),
            "the launch reached registration before the proxy check; the refusal must come \
             first so no session is created for a launch that will not happen. Got: {err}"
        );
    }

    #[tokio::test]
    async fn unknown_tool_in_adapters_errors() {
        let adapters: HashMap<&str, Box<dyn DevToolAdapter>> = HashMap::new();

        let err = execute_with_adapters(&run_args("notathing"), &adapters)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("unknown tool"), "got: {err}");
    }

    // --- dry-run tests ---

    /// `--dry-run` still works on a host where the tool is not installed and no
    /// gateway is reachable — a CI runner, or a machine being set up.
    ///
    /// Since AAASM-5329 it *does* call `detect()`; what it must never do is
    /// register, generate or apply settings. `StubNotInstalled` panics on all
    /// three, so reaching any of them fails here rather than silently.
    #[tokio::test]
    async fn dry_run_needs_neither_an_installed_tool_nor_a_gateway() {
        let mut adapters: HashMap<&str, Box<dyn DevToolAdapter>> = HashMap::new();
        adapters.insert("claude", Box::new(StubNotInstalled));

        let mut args = run_args("claude");
        args.dry_run = true;

        let result = execute_with_adapters(&args, &adapters).await;
        assert!(
            result.is_ok(),
            "--dry-run should succeed without an installed tool or a gateway: {result:?}",
        );
        assert_eq!(result.unwrap(), 0, "--dry-run should exit 0");
    }

    /// Adapter shaped like the real Claude Code one: it contributes the two
    /// variables whose absence makes a session ungoverned, and it *removes* one.
    ///
    /// The removal is the case a naive union of the two environment sources gets
    /// wrong — it would show the variable as present in a preview of a launch
    /// that will not have it.
    struct StubEnvContributing;

    #[async_trait]
    impl DevToolAdapter for StubEnvContributing {
        fn detect(&self) -> Option<DevToolInfo> {
            Some(DevToolInfo {
                kind: DevToolKind::ClaudeCode,
                version: Some("1.2.3".into()),
                install_path: PathBuf::from("/usr/local/bin/claude"),
                governance_level: GovernanceLevel::L2Enforce,
                supports_mcp: true,
                supports_managed_settings: true,
            })
        }
        async fn generate_managed_settings(&self, _p: &PolicyDocument) -> Result<String, AdapterError> {
            Ok("{}".into())
        }
        async fn apply_settings(&self, _s: &str) -> Result<(), AdapterError> {
            Ok(())
        }
        fn build_launch_command(
            &self,
            args: &[String],
            _agent: &str,
            _team: Option<&str>,
            proxy: Option<&str>,
        ) -> Result<std::process::Command, AdapterError> {
            let mut cmd = std::process::Command::new("claude-real-binary");
            cmd.args(args);
            cmd.env("NODE_EXTRA_CA_CERTS", "/tmp/aasm-ca.pem");
            if let Some(proxy) = proxy {
                cmd.env("HTTPS_PROXY", format!("http://{proxy}"));
            }
            cmd.env_remove("ANTHROPIC_API_KEY");
            Ok(cmd)
        }
        async fn list_mcp_servers(&self) -> Result<Vec<McpServerInfo>, AdapterError> {
            Ok(vec![])
        }
        async fn apply_mcp_governance(&self, _a: &[String], _d: &[String]) -> Result<(), AdapterError> {
            Ok(())
        }
        fn governance_level(&self) -> GovernanceLevel {
            GovernanceLevel::L2Enforce
        }
    }

    /// AC 4, and the load-bearing one: the preview's environment is the launch's
    /// environment, because both come from `effective_child_env`.
    ///
    /// Asserted as an equality against the merge the spawn path uses rather than
    /// against a hand-written expected set — a hand-written set would keep
    /// passing if both sides drifted together, which is the failure this guards.
    #[test]
    fn the_preview_environment_is_the_launch_environment() {
        let adapter = StubEnvContributing;
        let mut child_env: HashMap<String, String> = HashMap::new();
        child_env.insert("AA_AGENT_ID".into(), "agent-1".into());
        child_env.insert("HTTPS_PROXY".into(), "127.0.0.1:8080".into());
        child_env.insert("ANTHROPIC_API_KEY".into(), "sk-should-be-removed".into());

        let cmd = adapter
            .build_launch_command(&[], "agent-1", None, Some("127.0.0.1:8080"))
            .expect("command");
        let (effective, removed) = effective_child_env(&cmd, &child_env, false, &[]);

        assert_eq!(
            effective.get("NODE_EXTRA_CA_CERTS").map(String::as_str),
            Some("/tmp/aasm-ca.pem"),
            "the adapter's CA path must reach the child"
        );
        assert_eq!(
            effective.get("HTTPS_PROXY").map(String::as_str),
            Some("http://127.0.0.1:8080"),
            "the adapter's normalised URL must win over the bare host:port"
        );
        assert!(
            !effective.contains_key("ANTHROPIC_API_KEY"),
            "a variable the adapter removes must not be present: {effective:?}"
        );
        assert_eq!(removed, vec!["ANTHROPIC_API_KEY".to_string()]);
    }

    /// AAASM-5923/F1 (independent review): `effective_child_env` is the one
    /// merge point `RunPlan::bind`'s isolation-boundary path shares with
    /// `spawn_and_wait` — `resolve_boundary`/`backend.set_child_environment`
    /// never goes through `spawn_and_wait`'s own Command-level `env_remove`
    /// calls at all, and every isolation backend treats this returned map as
    /// the child's *entire* environment (`env_clear()`-equivalent), so a
    /// leak here is a leak straight into a sandboxed child. Proves the
    /// ambient `ALL_PROXY`/`NO_PROXY` and all four lowercase forms — not
    /// just `HTTPS_PROXY`/`HTTP_PROXY` — are stripped from the returned map
    /// itself, independent of any Command-level step a caller may or may not
    /// also apply.
    #[test]
    fn effective_child_env_never_carries_the_provider_keys_to_the_tool() {
        // AAASM-6395: the governed tool must not receive the operator's provider keys,
        // whatever launch shape built `child_env`. The control is the same call with a
        // variable that must survive.
        let adapter = StubEnvContributing;
        let mut child_env: HashMap<String, String> = HashMap::new();
        child_env.insert("AA_PROXY_PROVIDER_KEYS".to_string(), "api.x.com=sk-QA6395".to_string());
        child_env.insert("UNRELATED_SETTING".to_string(), "kept".to_string());
        let cmd = adapter
            .build_launch_command(&[], "agent-1", None, None)
            .expect("command");
        let (effective, removed) = effective_child_env(&cmd, &child_env, false, &[]);
        assert!(!effective.contains_key("AA_PROXY_PROVIDER_KEYS"), "{effective:?}");
        assert!(removed.iter().any(|n| n == "AA_PROXY_PROVIDER_KEYS"));
        assert_eq!(effective.get("UNRELATED_SETTING").map(String::as_str), Some("kept"));
        // When the variable was never there, it is not reported as something removed.
        let (_, removed_when_absent) = effective_child_env(&cmd, &HashMap::new(), false, &[]);
        assert!(!removed_when_absent.iter().any(|n| n == "AA_PROXY_PROVIDER_KEYS"));
    }

    #[test]
    fn effective_child_env_never_carries_the_registration_key_to_the_tool() {
        // AAASM-6463: the governed tool must not receive the operator registration key,
        // whatever launch shape built `child_env`, and an adapter cannot re-add it. The
        // control is the same call with a variable that must survive.
        use aa_sdk_client::config::REGISTRATION_KEY_ENV;
        let adapter = StubEnvContributing;
        let mut child_env: HashMap<String, String> = HashMap::new();
        child_env.insert(REGISTRATION_KEY_ENV.to_string(), "aa_QA6463".to_string());
        child_env.insert("UNRELATED_SETTING".to_string(), "kept".to_string());
        let cmd = adapter
            .build_launch_command(&[], "agent-1", None, None)
            .expect("command");
        for no_proxy in [false, true] {
            let (effective, removed) = effective_child_env(&cmd, &child_env, no_proxy, &[]);
            assert!(!effective.contains_key(REGISTRATION_KEY_ENV), "{effective:?}");
            assert!(removed.iter().any(|n| n == REGISTRATION_KEY_ENV));
            assert_eq!(effective.get("UNRELATED_SETTING").map(String::as_str), Some("kept"));
        }
        // When the variable was never there, it is not reported as something removed.
        let (_, removed_when_absent) = effective_child_env(&cmd, &HashMap::new(), false, &[]);
        assert!(!removed_when_absent.iter().any(|n| n == REGISTRATION_KEY_ENV));
    }

    #[test]
    fn effective_child_env_strips_all_eight_proxy_variants_for_every_caller() {
        let adapter = StubEnvContributing;
        let mut child_env: HashMap<String, String> = HashMap::new();
        for key in run_env_sanitize::PROXY_EXCLUSION_AND_ROUTING_VARS {
            child_env.insert(key.to_string(), "attacker-controlled".to_string());
        }
        let cmd = adapter
            .build_launch_command(&[], "agent-1", None, None)
            .expect("command");
        let (effective, _removed) = effective_child_env(&cmd, &child_env, false, &[]);
        // ALL_PROXY/NO_PROXY (and lowercase forms of all four names) are never
        // a legitimate injection target — always gone, unconditionally.
        // HTTPS_PROXY/HTTP_PROXY (uppercase) are the one pair step 3 may
        // reinject, so — unlike the six below — a value already present in
        // `child_env` for them is by this layer's own contract a vouched-for
        // one (whatever populated `child_env` decided that, e.g.
        // `build_child_env`'s own SSRF-style trust check), not an ambient
        // leak this function can distinguish; excluded from this assertion
        // for that reason, not because they are exempt from D6.
        for key in [
            "ALL_PROXY",
            "all_proxy",
            "NO_PROXY",
            "no_proxy",
            "https_proxy",
            "http_proxy",
        ] {
            assert!(
                !effective.contains_key(key),
                "{key} must not survive into the map every isolation backend treats as authoritative: {effective:?}"
            );
        }
    }

    /// Negative control for the test above: `--no-proxy` leaves this map
    /// exactly as untouched as it leaves `spawn_and_wait`'s Command — proves
    /// the strip above is conditional on `no_proxy`, not unconditional.
    #[test]
    fn effective_child_env_leaves_ambient_proxy_vars_alone_under_no_proxy() {
        let adapter = StubEnvContributing;
        let mut child_env: HashMap<String, String> = HashMap::new();
        child_env.insert("ALL_PROXY".to_string(), "operators-own-value".to_string());
        let cmd = adapter
            .build_launch_command(&[], "agent-1", None, None)
            .expect("command");
        let (effective, _removed) = effective_child_env(&cmd, &child_env, true, &[]);
        assert_eq!(
            effective.get("ALL_PROXY").map(String::as_str),
            Some("operators-own-value"),
            "--no-proxy must leave even this shared-merge-point map untouched"
        );
    }

    /// AC 2: the two variables that decide whether a session is protected are
    /// visible in the printed preview, not merely present in a struct.
    #[test]
    fn the_preview_shows_the_ca_and_the_normalised_proxy_url() {
        let adapter = StubEnvContributing;
        let handle = stub_handle(None);
        let cmd = adapter
            .build_launch_command(&[], &handle.agent_id, None, Some("127.0.0.1:8080"))
            .expect("command");
        let mut env: HashMap<String, String> = HashMap::new();
        env.insert("HTTPS_PROXY".into(), "127.0.0.1:8080".into());
        env.insert("ANTHROPIC_API_KEY".into(), "sk-removed".into());

        let output = format_dry_run_output(
            &handle,
            &stub_resolution(),
            false,
            "{}",
            &cmd,
            &env,
            &PreviewFidelity::FromAdapter,
            &stub_isolation(Default::default()),
        );

        assert!(
            output.contains("NODE_EXTRA_CA_CERTS=/tmp/aasm-ca.pem"),
            "preview omits the proxy CA: {output}"
        );
        assert!(
            output.contains("HTTPS_PROXY=http://127.0.0.1:8080"),
            "preview omits the normalised proxy URL: {output}"
        );
        assert!(
            output.contains("claude-real-binary"),
            "preview shows its own command, not the adapter's: {output}"
        );
        assert!(
            output.contains("ANTHROPIC_API_KEY=<removed by adapter>"),
            "a removal must be shown as a removal, not hidden or shown as set: {output}"
        );
    }

    /// AAASM-5971: byte 1024 must not be allowed to land inside a multi-byte
    /// character. `settings` is built so the 1024th byte falls exactly inside
    /// the 'é' at bytes 1023..1025 — a settings string that merely *contains*
    /// non-ASCII somewhere else would pass against the pre-fix
    /// `&settings[..SETTINGS_LIMIT]`, since it only panics when the boundary
    /// itself is mid-character.
    #[test]
    fn dry_run_truncation_does_not_split_a_multibyte_char_at_the_limit() {
        let mut settings = "a".repeat(1023);
        settings.push('é'); // 2 bytes: straddles the byte-1024 cut point
        settings.push_str(&"b".repeat(64));
        assert_eq!(&settings.as_bytes()[1023..1025], "é".as_bytes());

        let handle = stub_handle(None);
        let cmd = std::process::Command::new("claude");
        let env: HashMap<String, String> = HashMap::new();

        // Must not panic.
        let output = format_dry_run_output(
            &handle,
            &stub_resolution(),
            false,
            &settings,
            &cmd,
            &env,
            &PreviewFidelity::FromAdapter,
            &stub_isolation(Default::default()),
        );

        assert!(
            output.contains("[truncated]"),
            "settings over the limit must still truncate: {output}"
        );
        // The 'é' must be whole — either included complete or dropped complete,
        // never split into a lone continuation byte the display would corrupt.
        assert!(
            !output.contains('\u{FFFD}'),
            "truncation must never emit a replacement character: {output}"
        );
    }

    /// AC 3: an un-derivable preview degrades **visibly**. Silently printing one
    /// that omits adapter state is the outcome the AC rules out, and it is also
    /// the pre-AAASM-5329 behaviour.
    #[test]
    fn a_preview_that_could_not_ask_the_adapter_says_so() {
        let args = {
            let mut a = run_args("claude");
            a.dry_run = true;
            a
        };
        let handle = stub_handle(None);
        let (cmd, fidelity, _) =
            plan::IntegrationPlan::probe(&StubNotInstalled).launch_command(&args, "claude", &handle, None);

        assert!(
            matches!(fidelity, PreviewFidelity::Degraded(_)),
            "an uninstalled tool must degrade the preview"
        );
        assert_eq!(cmd.get_program().to_string_lossy(), "claude");

        let output = format_dry_run_output(
            &handle,
            &stub_resolution(),
            false,
            "{}",
            &cmd,
            &HashMap::new(),
            &fidelity,
            &stub_isolation(Default::default()),
        );
        assert!(
            output.contains("DEGRADED"),
            "the shortfall must be in the output: {output}"
        );
        assert!(
            output.contains("NODE_EXTRA_CA_CERTS"),
            "it must name what is missing, not just that something is: {output}"
        );
    }

    /// The whole preview — not just the helper — is derived from the adapter.
    ///
    /// This is the test that fails if the dry-run branch is reverted to building
    /// its own `Command`. The unit tests above would all still pass in that
    /// case, because none of them can observe what the branch produced.
    #[test]
    fn the_whole_preview_is_derived_from_the_adapter() {
        let mut args = run_args("claude");
        args.dry_run = true;
        args.no_proxy = true; // keeps the preview off any real proxy resolution

        let output = dry_run_preview(
            plan::RunTarget::dev_tool("claude"),
            Some(&StubEnvContributing as &dyn DevToolAdapter),
            &args,
        );

        assert!(
            output.contains("claude-real-binary"),
            "the preview must show the adapter's command, not `aasm run`'s own: {output}"
        );
        assert!(
            output.contains("NODE_EXTRA_CA_CERTS=/tmp/aasm-ca.pem"),
            "the preview must carry what the adapter contributes: {output}"
        );
        assert!(
            output.contains("--- preview fidelity ---"),
            "every preview states how faithful it is: {output}"
        );
        assert!(
            !output.contains("DEGRADED"),
            "an installed tool yields a faithful preview: {output}"
        );
    }

    /// A faithful preview must not carry the degraded wording — otherwise the
    /// warning becomes noise an operator learns to ignore.
    #[test]
    fn a_faithful_preview_is_not_labelled_degraded() {
        let args = {
            let mut a = run_args("claude");
            a.dry_run = true;
            a
        };
        let handle = stub_handle(None);
        let (_, fidelity, error) = plan::IntegrationPlan::probe(&StubEnvContributing).launch_command(
            &args,
            "claude",
            &handle,
            Some("127.0.0.1:8080"),
        );
        assert!(matches!(fidelity, PreviewFidelity::FromAdapter));
        assert!(error.is_none(), "a faithful command carries no adapter error");
    }

    #[tokio::test]
    async fn dry_run_does_not_apply_settings() {
        // No gateway of any kind: `--dry-run` short-circuits before registration,
        // and a preview that needed one could not run where this test runs.
        let apply_called = Arc::new(AtomicBool::new(false));
        let mut adapters: HashMap<&str, Box<dyn DevToolAdapter>> = HashMap::new();
        adapters.insert(
            "claude",
            Box::new(MockAdapter {
                apply_called: Arc::clone(&apply_called),
            }),
        );

        let mut args = run_args("claude");
        args.dry_run = true;

        let result = execute_with_adapters(&args, &adapters).await;
        assert!(result.is_ok(), "dry-run should succeed: {result:?}");
        assert!(
            !apply_called.load(Ordering::SeqCst),
            "apply_settings must NOT be called when --dry-run is set"
        );
    }

    #[test]
    fn dry_run_prints_command_line() {
        let handle = RegistrationHandle {
            agent_id: "agent-xyz".into(),
            registration_did: run_registration::registration_did("agent-xyz"),
            registration_id: "reg-xyz".into(),
            trace_id: "trace-xyz".into(),
            session_id: "session-xyz".into(),
            team_id: None,
        };
        let settings = r#"{"mode":"strict"}"#;
        let mut cmd = std::process::Command::new("mock-tool");
        cmd.args(["--flag", "value"]);
        let mut env = HashMap::new();
        env.insert("AA_AGENT_ID".into(), "agent-xyz".into());
        env.insert("MY_API_KEY".into(), "secret123".into());
        env.insert("NORMAL_VAR".into(), "hello".into());

        let output = format_dry_run_output(
            &handle,
            &stub_resolution(),
            false,
            settings,
            &cmd,
            &env,
            &PreviewFidelity::FromAdapter,
            &stub_isolation(Default::default()),
        );

        assert!(output.contains("agent_id:"), "missing identity section: {output}");
        assert!(output.contains("agent-xyz"), "missing agent_id value: {output}");
        assert!(output.contains("trace-xyz"), "missing trace_id value: {output}");
        assert!(output.contains("session-xyz"), "missing session_id value: {output}");
        assert!(
            output.contains("--- managed settings ---"),
            "missing settings header: {output}"
        );
        assert!(
            output.contains(r#"{"mode":"strict"}"#),
            "missing settings content: {output}"
        );
        assert!(
            output.contains("--- launch command ---"),
            "missing command header: {output}"
        );
        assert!(
            output.contains("mock-tool"),
            "missing tool name in command line: {output}"
        );
        assert!(
            output.contains("--- environment ---"),
            "missing environment header: {output}"
        );
        assert!(
            output.contains("MY_API_KEY=***MASKED***"),
            "MY_API_KEY value should be masked: {output}"
        );
        // AAASM-5935: a variable off the preview allowlist is rendered
        // presence-only. Its name is still there — which is what the preview is
        // for — but `hello` is not, because deciding by name whether a value is
        // safe to print is the defect this closes.
        assert!(
            output.contains("NORMAL_VAR=<set>"),
            "NORMAL_VAR should be presence-only: {output}"
        );
        assert!(
            !output.contains("hello"),
            "NORMAL_VAR's value must be withheld: {output}"
        );
        assert!(
            output.contains("AA_AGENT_ID=agent-xyz"),
            "an allowlisted governance identifier must still show its value: {output}"
        );
    }

    /// The four effective-policy states must survive as far as the artefact an
    /// operator actually reads.
    ///
    /// This is the assertion that a four-variant enum on its own does not
    /// satisfy: a consumer that renders every state the same way — or that
    /// collapses them into "a policy loaded" / "it did not" — passes the type
    /// checker and fails the contract. So the check is on the rendered receipt,
    /// and it is pairwise: `enforced` and `permissive` both launch, and are the
    /// pair most likely to be flattened into each other.
    #[test]
    fn the_dry_run_receipt_distinguishes_all_four_policy_states() {
        let handle = stub_handle(None);
        let cmd = std::process::Command::new("mock-tool");
        let env = HashMap::new();

        let states = [
            run_policy::PolicyResolution::Enforced {
                source: PathBuf::from("/p.yaml"),
                document: PolicyDocument {
                    version: 1,
                    name: "p".into(),
                    rules: vec![aa_core::PolicyRule {
                        action_pattern: "bash".into(),
                        decision: aa_core::PolicyDecision::Deny,
                    }],
                    enforcement_mode: aa_core::EnforcementMode::default(),
                },
                canonical: aa_security::policy::PolicyDocument::default(),
                egress: aa_policy::EgressPosture::NotRequired,
                credentials: aa_policy::CredentialBrokeragePosture::NotRequired,
                leases: Vec::new(),
                tool_capabilities: Default::default(),
                content_digest: String::new(),
                credential_action: aa_policy::CredentialAction::default(),
            },
            run_policy::PolicyResolution::Permissive {
                source: PathBuf::from("/p.yaml"),
                document: PolicyDocument {
                    version: 1,
                    name: "p".into(),
                    rules: vec![aa_core::PolicyRule {
                        action_pattern: "*".into(),
                        decision: aa_core::PolicyDecision::Allow,
                    }],
                    enforcement_mode: aa_core::EnforcementMode::default(),
                },
                canonical: aa_security::policy::PolicyDocument::default(),
                egress: aa_policy::EgressPosture::NotRequired,
                credentials: aa_policy::CredentialBrokeragePosture::NotRequired,
                leases: Vec::new(),
                tool_capabilities: Default::default(),
                content_digest: String::new(),
                credential_action: aa_policy::CredentialAction::default(),
            },
            run_policy::PolicyResolution::Unconfigured(run_policy::Unconfigured::NoSource { searched: vec![] }),
            run_policy::PolicyResolution::LoadFailed {
                source: PathBuf::from("/p.yaml"),
                detail: "bad".into(),
            },
        ];

        let sections: Vec<String> = states
            .iter()
            .map(|state| {
                let output = format_dry_run_output(
                    &handle,
                    state,
                    false,
                    "{}",
                    &cmd,
                    &env,
                    &PreviewFidelity::FromAdapter,
                    &stub_isolation(Default::default()),
                );
                let start = output
                    .find("--- policy ---")
                    .expect("receipt must carry a policy section");
                let rest = &output[start..];
                let end = rest.find("--- managed settings ---").unwrap_or(rest.len());
                rest[..end].to_string()
            })
            .collect();

        for (state, section) in states.iter().zip(&sections) {
            assert!(
                section.contains(state.state_token()),
                "the receipt must name the state it is reporting; {} is missing from:\n{section}",
                state.state_token()
            );
        }

        for (i, a) in sections.iter().enumerate() {
            for (j, b) in sections.iter().enumerate().skip(i + 1) {
                assert_ne!(
                    a,
                    b,
                    "states {} and {} render an identical policy receipt, so an operator cannot \
                     tell them apart",
                    states[i].state_token(),
                    states[j].state_token()
                );
            }
        }
    }

    #[test]
    fn dry_run_masks_secret_and_connection_url_env_vars() {
        let handle = RegistrationHandle {
            agent_id: "agent-xyz".into(),
            registration_did: run_registration::registration_did("agent-xyz"),
            registration_id: "reg-xyz".into(),
            trace_id: "trace-xyz".into(),
            session_id: "session-xyz".into(),
            team_id: None,
        };
        let cmd = std::process::Command::new("mock-tool");
        let mut env = HashMap::new();
        env.insert("AA_JWT_SECRET".into(), "super-secret-signing-key".into());
        env.insert("DATABASE_URL".into(), "postgresql://aasm:hunter2@db:5432/aasm".into());

        let output = format_dry_run_output(
            &handle,
            &stub_resolution(),
            false,
            "{}",
            &cmd,
            &env,
            &PreviewFidelity::FromAdapter,
            &stub_isolation(Default::default()),
        );

        assert!(
            !output.contains("super-secret-signing-key"),
            "AA_JWT_SECRET value must not appear in cleartext: {output}"
        );
        assert!(
            output.contains("AA_JWT_SECRET=***MASKED***"),
            "AA_JWT_SECRET should be fully masked: {output}"
        );
        assert!(
            !output.contains("hunter2"),
            "DATABASE_URL password must not appear in cleartext: {output}"
        );
        // AAASM-4936 redacted the userinfo and kept the rest of the URL. Since
        // AAASM-5935 the preview withholds the whole value for any name off the
        // allowlist — strictly more than 4936 asked for, and asserted as such so
        // a later change cannot quietly loosen it back to a structural render.
        assert!(
            output.contains("DATABASE_URL=***MASKED***"),
            "DATABASE_URL is off the preview allowlist and must be withheld entirely: {output}"
        );
        assert!(
            !output.contains("db:5432"),
            "not even the surviving URL structure may be emitted: {output}"
        );
    }

    /// AAASM-4936 (sibling of AAASM-4894): `*_URI` connection strings —
    /// `MONGODB_URI` / `REDIS_URI` / `AMQP_URI` / `DATABASE_URI` — carry
    /// `user:pass@host` userinfo just like `*_URL`, but the previous denylist
    /// only matched `_URL` / `_DSN`, so a `MONGODB_URI` password printed in the
    /// clear in the dry-run preview.
    ///
    /// Since AAASM-5935 it is withheld outright rather than structurally
    /// redacted, because `MONGODB_URI` is off the preview allowlist. The
    /// userinfo-stripping behaviour 4936 introduced is still asserted directly
    /// against [`mask_value`] in
    /// `mask_value_strips_userinfo_for_an_allowlisted_connection_string`, which is
    /// where it is still reachable.
    #[test]
    fn dry_run_redacts_uri_connection_strings() {
        let handle = RegistrationHandle {
            agent_id: "agent-xyz".into(),
            registration_did: run_registration::registration_did("agent-xyz"),
            registration_id: "reg-xyz".into(),
            trace_id: "trace-xyz".into(),
            session_id: "session-xyz".into(),
            team_id: None,
        };
        let cmd = std::process::Command::new("mock-tool");
        let mut env = HashMap::new();
        env.insert("MONGODB_URI".into(), "mongodb://user:p4ss@host:27017/db".into());

        let output = format_dry_run_output(
            &handle,
            &stub_resolution(),
            false,
            "{}",
            &cmd,
            &env,
            &PreviewFidelity::FromAdapter,
            &stub_isolation(Default::default()),
        );

        assert!(
            !output.contains("p4ss"),
            "MONGODB_URI password must not appear in cleartext: {output}"
        );
        assert!(
            output.contains("MONGODB_URI=***MASKED***"),
            "MONGODB_URI is off the preview allowlist and must be withheld entirely: {output}"
        );
        assert!(
            !output.contains("host:27017"),
            "not even the surviving URI structure may be emitted: {output}"
        );
    }

    /// AAASM-4936, at the layer where it is still reachable: [`mask_value`] runs
    /// as defence in depth over an allowlisted name, so a value carrying
    /// `user:pass@` userinfo has the password stripped even though a reviewer
    /// judged the name safe to show.
    #[test]
    fn mask_value_strips_userinfo_for_an_allowlisted_connection_string() {
        let masked = mask_value("ANTHROPIC_BASE_URL", "https://svc:s3cr3t@proxy.internal:8443/v1");
        assert!(
            !masked.contains("s3cr3t"),
            "userinfo password must be redacted: {masked}"
        );
        assert_eq!(masked, "https://svc:***@proxy.internal:8443/v1");
    }

    /// The backstop must not mangle an ordinary non-credential value: a plain
    /// value with no `scheme://user:pass@` shape passes through untouched, so an
    /// allowlisted model name or CA path is shown as it is.
    #[test]
    fn mask_value_leaves_plain_value_unchanged() {
        assert_eq!(
            mask_value("NODE_EXTRA_CA_CERTS", "/tmp/aasm-ca.pem"),
            "/tmp/aasm-ca.pem"
        );
        assert_eq!(
            mask_value("ANTHROPIC_BASE_URL", "https://api.example.com/v1"),
            "https://api.example.com/v1"
        );
    }

    // --- AAASM-5935: deny-by-default env value emission ---------------------
    //
    // Every value in this block is synthetic and non-functional. No real
    // credential, and no fragment, length or fingerprint of one, is stored here,
    // decoded here, or read from the host environment — which is regression F,
    // and is a property of the fix rather than a discipline the tests impose on
    // themselves: the classifier is a pure function of the variable *name*.

    /// A synthetic, non-functional stand-in for a token. Not a credential, and
    /// not derived from one.
    const SYNTH_TOKEN: &str = "synthetic-not-a-real-token-AAAA";

    /// A second synthetic stand-in, so a container can hold more than one and the
    /// test can prove *each* is withheld rather than one of them incidentally.
    const SYNTH_TOKEN_2: &str = "synthetic-not-a-real-token-BBBB";

    /// Minimal RFC 4648 base64 encoder, test-only.
    ///
    /// Present so regression C can build its own encoded container from synthetic
    /// input rather than embedding an opaque literal — the test then knows
    /// exactly what the blob would yield if anyone decoded it, which is what
    /// makes "the blob itself must not be emitted" a meaningful assertion.
    ///
    /// Note the direction: the *test* encodes. Nothing in the production path
    /// decodes, which is AAASM-5935 AC 4.
    fn base64_encode(input: &[u8]) -> String {
        const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in input.chunks(3) {
            let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(ALPHABET[((n >> (18 - 6 * i)) & 0x3F) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    /// The **pre-fix** renderer, retained in tests only, as the negative control.
    ///
    /// This is the exact branch structure `format_dry_run_output` used to apply to
    /// every variable: classify by name, and — when no name pattern matches — fall
    /// through to a redactor that returns the value unchanged unless it finds URL
    /// userinfo. The final branch was documented as a "fail-closed backstop" and
    /// is structurally fail-*open*.
    ///
    /// It is kept because a suite that only exercised the new code could keep
    /// passing if the allowlist were widened back to "everything": the negative
    /// controls below assert that this function *does* leak what
    /// [`render_env_value`] withholds, which pins the difference rather than the
    /// implementation.
    fn legacy_name_based_render(key: &str, value: &str) -> String {
        let upper = key.to_uppercase();
        if is_connection_string_name(&upper) {
            return redact_database_url(value);
        }
        if SECRET_SUBSTRINGS.iter().any(|needle| upper.contains(needle)) {
            return "***MASKED***".into();
        }
        // The defect: an unrecognised name reaches here and the value is returned
        // verbatim, because there is no `user:pass@host` userinfo to strip.
        redact_database_url(value)
    }

    /// A synthetic serialized environment snapshot: the shape a tool that
    /// publishes the environment into a single variable produces. Built from the
    /// synthetic tokens above, never from the real environment.
    fn synthetic_env_snapshot() -> String {
        format!("export FORGE_TOKEN={SYNTH_TOKEN};export COVERAGE_TOKEN={SYNTH_TOKEN_2};")
    }

    /// The dry-run environment section for one synthetic `name=value` pair.
    ///
    /// Goes through the real `format_dry_run_output`, so the assertion is about
    /// the artefact an operator reads, not about a helper in isolation.
    fn preview_for(name: &str, value: &str) -> String {
        let handle = stub_handle(None);
        let cmd = std::process::Command::new("mock-tool");
        let mut env = HashMap::new();
        env.insert(name.to_string(), value.to_string());
        format_dry_run_output(
            &handle,
            &stub_resolution(),
            false,
            "{}",
            &cmd,
            &env,
            &PreviewFidelity::FromAdapter,
            &stub_isolation(Default::default()),
        )
    }

    /// **Regression A** — a conventionally-named secret-bearing variable is not
    /// emitted. The AAASM-4894 case, still held.
    #[test]
    fn a_conventionally_named_secret_bearing_variable_is_never_emitted() {
        for name in ["FORGE_TOKEN", "AA_JWT_SECRET", "DB_PASSWORD", "SONAR_CREDENTIAL"] {
            let output = preview_for(name, SYNTH_TOKEN);
            assert!(
                !output.contains(SYNTH_TOKEN),
                "{name}: the synthetic token value reached the preview: {output}"
            );
            assert!(
                output.contains(&format!("{name}=***MASKED***")),
                "{name}: must be reported as a masked credential, not omitted: {output}"
            );
        }
    }

    /// **Regression B** — a container variable holding token values is not
    /// emitted in a form the tokens are recoverable from.
    ///
    /// The container's name matches no credential pattern, which is precisely why
    /// the old logic printed it. Both synthetic tokens are asserted absent
    /// individually, and so is the container payload as a whole: emitting the
    /// payload *is* the exposure, whether or not a reader bothers to parse it.
    #[test]
    fn a_container_variable_holding_token_values_is_not_emitted_in_recoverable_form() {
        let snapshot = synthetic_env_snapshot();
        let output = preview_for("AA_5935_ENV_SNAPSHOT", &snapshot);

        for token in [SYNTH_TOKEN, SYNTH_TOKEN_2] {
            assert!(
                !output.contains(token),
                "a token inside the container reached the preview: {output}"
            );
        }
        assert!(
            !output.contains(&snapshot),
            "the container payload must not be emitted at all: {output}"
        );
        assert!(
            output.contains("AA_5935_ENV_SNAPSHOT=<set>"),
            "the container must still be reported as present — the operator needs to \
             know the child inherits it: {output}"
        );
    }

    /// **Regression C** — encoded container metadata cannot bypass masking through
    /// an unrecognised variable name.
    ///
    /// The exposure this ticket records: an encoded environment snapshot in a
    /// blandly-named variable. The test asserts the encoded blob is absent, not
    /// just its plaintext — a blob in the output is recoverable content, and the
    /// fix must hold *without* the product having decoded anything to find out.
    ///
    /// Each payload form is paired with the sentinels whose presence would mean
    /// recovery **of that form**. Searching a base64 payload's output for the
    /// plaintext token cannot fail — the plaintext is not in the blob — so that
    /// pairing is what keeps every assertion here discriminating rather than
    /// decorative. The exact-line assertion is the strongest of the three: the
    /// rendered value is `<set>` and nothing else, so no transform of the payload
    /// is present in any form.
    #[test]
    fn an_encoded_container_cannot_bypass_masking_through_an_unrecognised_name() {
        let snapshot = synthetic_env_snapshot();
        let encoded = base64_encode(snapshot.as_bytes());

        // (payload, the strings whose presence would mean the payload was recovered)
        let forms: [(&str, Vec<&str>); 2] = [
            ("plaintext", vec![snapshot.as_str(), SYNTH_TOKEN, SYNTH_TOKEN_2]),
            ("base64", vec![encoded.as_str()]),
        ];

        // Names carrying no credential signal whatsoever — the class, not one
        // vendor's spelling. `_WATCHES` and `_STATE` are included because fixing
        // only the one variable that happened to leak would leave the class open.
        for name in ["AA_5935_DIFF", "TOOLING_WATCHES", "SHELL_HOOK_STATE", "XYZZY"] {
            for (form, sentinels) in &forms {
                let payload = if *form == "base64" { &encoded } else { &snapshot };
                let output = preview_for(name, payload);

                for sentinel in sentinels {
                    assert!(
                        !output.contains(sentinel),
                        "{name} ({form}): the container is recoverable from the preview: {output}"
                    );
                }
                // Nothing derived from the payload is present, in any encoding:
                // the whole rendered value is the presence marker.
                assert!(
                    output.contains(&format!("\n{name}={PRESENCE_SET}\n")),
                    "{name} ({form}): the rendered value must be exactly the presence marker: \
                     {output}"
                );
            }
        }
    }

    /// **Regression D** — presence-only diagnostics remain usable.
    ///
    /// AC 3. Withholding values is only acceptable if the preview still answers
    /// the question it exists for: which variables the child inherits. Every name
    /// must be listed, the removals must still read as removals, and the legend
    /// must explain the markers — an operator seeing `FOO=<set>` for the first
    /// time must not have to guess whether that is a literal value.
    #[test]
    fn presence_only_diagnostics_still_name_every_inherited_variable() {
        let handle = stub_handle(None);
        let mut cmd = std::process::Command::new("mock-tool");
        cmd.env_remove("ANTHROPIC_API_KEY");
        let mut env = HashMap::new();
        env.insert("AA_5935_ENV_SNAPSHOT".into(), synthetic_env_snapshot());
        env.insert("EDITOR".into(), "vi".into());
        env.insert("EMPTY_BUT_PRESENT".into(), String::new());
        env.insert("AA_AGENT_ID".into(), "test-agent".into());

        let output = format_dry_run_output(
            &handle,
            &stub_resolution(),
            false,
            "{}",
            &cmd,
            &env,
            &PreviewFidelity::FromAdapter,
            &stub_isolation(Default::default()),
        );

        for name in ["AA_5935_ENV_SNAPSHOT", "EDITOR", "EMPTY_BUT_PRESENT", "AA_AGENT_ID"] {
            assert!(output.contains(name), "{name} must be listed by name: {output}");
        }
        assert!(output.contains("EDITOR=<set>"), "{output}");
        assert!(
            output.contains("EMPTY_BUT_PRESENT=<set:empty>"),
            "present-but-empty is a distinct launch state and must be distinguishable \
             from present-with-a-value: {output}"
        );
        assert!(
            output.contains("ANTHROPIC_API_KEY=<removed by adapter>"),
            "a removal must still read as a removal, not as a withheld value: {output}"
        );
        assert!(
            output.contains("<set> = present, value withheld"),
            "the markers must be explained in the output itself: {output}"
        );
    }

    /// **Regression E** — non-secret diagnostic metadata still works.
    ///
    /// The allowlist is not decoration: the governance identity, the CA, the model
    /// and the route still answer the operator's question, because a preview that
    /// hid them could not verify a governed launch at all.
    ///
    /// `NODE_EXTRA_CA_CERTS` keeps its **full** path deliberately. The directory
    /// is the load-bearing fact, not incidental: `aasm-ca.pem` under a project
    /// state root versus the same basename elsewhere is exactly the distinction
    /// behind "is the project-scope CA wired?". It is also a path to a *public*
    /// certificate, so there is nothing credential-capable to project away.
    #[test]
    fn non_secret_governance_metadata_is_still_shown_verbatim() {
        let verbatim = [
            ("AA_AGENT_ID", "agent-5935"),
            ("AA_SESSION_ID", "session-5935"),
            ("AA_ENFORCEMENT_MODE", "observe"),
            ("NODE_EXTRA_CA_CERTS", "/tmp/aasm-ca.pem"),
            ("ANTHROPIC_MODEL", "a-model-name"),
        ];
        for (name, value) in verbatim {
            let output = preview_for(name, value);
            assert!(
                output.contains(&format!("{name}={value}")),
                "{name} is on the reviewed allowlist and must show its value: {output}"
            );
        }

        // A URL-valued entry shows its origin. The route is still legible — which
        // is the diagnostic the entry exists for — while every position a URL has
        // for carrying a credential is gone. An origin with no path is unchanged,
        // so a normalised proxy URL still reads exactly as it did.
        let projected = [
            ("HTTPS_PROXY", "http://127.0.0.1:8899", "http://127.0.0.1:8899"),
            (
                "ANTHROPIC_BASE_URL",
                "https://api.example.com/v1",
                "https://api.example.com<path:1 segment>",
            ),
        ];
        for (name, value, expected) in projected {
            let output = preview_for(name, value);
            assert!(
                output.contains(&format!("{name}={expected}")),
                "{name}={value} must render as its origin ({expected}): {output}"
            );
        }
    }

    /// **Regression F** — the protection needs neither to store nor to decode a
    /// credential.
    ///
    /// Asserted as the property that makes it true rather than by inspection: the
    /// render of a non-allowlisted variable is a pure function of its *name*, so
    /// three structurally unrelated values render identically. A classifier that
    /// carried any information out of the value could not satisfy this, and one
    /// that decoded the value to decide would have to.
    ///
    /// This is also why the fix has no frontier: there is no encoding it has to
    /// recognise, so there is no next encoding it can fail open on (AC 4).
    #[test]
    fn the_protection_neither_stores_nor_decodes_any_credential() {
        let values = [
            SYNTH_TOKEN.to_string(),
            synthetic_env_snapshot(),
            base64_encode(synthetic_env_snapshot().as_bytes()),
            "plain".to_string(),
            "postgresql://user:synthetic-not-a-real-pw@host:5432/db".to_string(),
        ];

        let rendered: Vec<String> = values
            .iter()
            .map(|v| render_env_value("AA_5935_OPAQUE_CONTAINER", v))
            .collect();
        assert!(
            rendered.iter().all(|r| r == PRESENCE_SET),
            "the render must depend only on the name, so it can carry nothing out of \
             the value: {rendered:?}"
        );

        // And the closed marker set: whatever the value, a withheld render is one
        // of three fixed strings, none of which is derived from the input.
        for value in &values {
            let r = render_env_value("SOME_OPAQUE_NAME", value);
            assert!(
                [PRESENCE_SET, PRESENCE_EMPTY, MASKED].contains(&r.as_str()),
                "unexpected marker {r:?} — a withheld value must render as a constant"
            );
        }
    }

    /// **Negative control**, B and C: the pre-fix name-based logic leaks exactly
    /// what the allowlist withholds.
    ///
    /// Without this, nothing in the suite would show that the regression tests
    /// above are testing a real change rather than a tautology.
    #[test]
    fn the_old_name_based_logic_leaks_what_the_allowlist_withholds() {
        let snapshot = synthetic_env_snapshot();
        let encoded = base64_encode(snapshot.as_bytes());

        // B, under the old logic: the container's plaintext was returned verbatim.
        let old_b = legacy_name_based_render("AA_5935_ENV_SNAPSHOT", &snapshot);
        assert_eq!(
            old_b, snapshot,
            "negative control is not reproducing the defect: the old renderer is \
             expected to return the container unchanged"
        );
        assert!(
            old_b.contains(SYNTH_TOKEN),
            "the old renderer leaked the contained token — that is the defect"
        );

        // C, under the old logic: so was the encoded container.
        let old_c = legacy_name_based_render("AA_5935_DIFF", &encoded);
        assert_eq!(old_c, encoded, "the old renderer emitted the encoded blob verbatim");

        // The new renderer withholds both, and emits neither payload.
        for (name, payload) in [("AA_5935_ENV_SNAPSHOT", &snapshot), ("AA_5935_DIFF", &encoded)] {
            let new = render_env_value(name, payload);
            assert_eq!(new, PRESENCE_SET, "{name} must render presence-only");
            assert!(!new.contains(SYNTH_TOKEN), "{name}: {new}");
        }
    }

    /// **Negative control**, table-driven: for every input the old logic printed,
    /// the new classifier withholds — and the two agree only where the old logic
    /// was already correct.
    ///
    /// Table-driven so the *class* is pinned rather than a handful of names: any
    /// future change that reintroduces value emission for an off-allowlist name
    /// fails here regardless of which name it picks.
    #[test]
    fn the_classifier_rejects_every_input_the_old_name_based_logic_accepted() {
        struct Case {
            name: &'static str,
            value: String,
            /// Whether the old, name-based-only logic emitted the value verbatim.
            old_emitted_verbatim: bool,
        }

        let snapshot = synthetic_env_snapshot();
        let encoded = base64_encode(snapshot.as_bytes());

        let cases = vec![
            // The defect class: bland names, secret-bearing values.
            Case {
                name: "AA_5935_ENV_SNAPSHOT",
                value: snapshot.clone(),
                old_emitted_verbatim: true,
            },
            Case {
                name: "AA_5935_DIFF",
                value: encoded.clone(),
                old_emitted_verbatim: true,
            },
            Case {
                name: "TOOLING_WATCHES",
                value: encoded.clone(),
                old_emitted_verbatim: true,
            },
            Case {
                name: "SHELL_SNAPSHOT",
                value: snapshot.clone(),
                old_emitted_verbatim: true,
            },
            // Bland name, ordinary value — leaked too, and no longer emitted.
            // Harmless in itself, but it is the same branch, so it is the same bug.
            Case {
                name: "EDITOR",
                value: "vi".to_string(),
                old_emitted_verbatim: true,
            },
            // Where the old logic was already right: the name says credential.
            Case {
                name: "FORGE_TOKEN",
                value: SYNTH_TOKEN.to_string(),
                old_emitted_verbatim: false,
            },
            Case {
                name: "AA_JWT_SECRET",
                value: SYNTH_TOKEN.to_string(),
                old_emitted_verbatim: false,
            },
        ];

        for case in &cases {
            let old = legacy_name_based_render(case.name, &case.value);
            assert_eq!(
                old == case.value,
                case.old_emitted_verbatim,
                "{}: the negative control no longer reproduces the old behaviour it \
                 is here to contrast with",
                case.name
            );

            let new = render_env_value(case.name, &case.value);
            assert_ne!(
                new, case.value,
                "{}: the new classifier must not emit an off-allowlist value verbatim",
                case.name
            );
            assert!(
                [PRESENCE_SET, PRESENCE_EMPTY, MASKED].contains(&new.as_str()),
                "{}: expected a constant withholding marker, got {new:?}",
                case.name
            );
        }
    }

    /// The allowlist is the reviewed surface, so its contents are asserted rather
    /// than left to whoever edits the array next.
    ///
    /// Nothing on it may carry a credential-shaped name — which would mean a
    /// reviewer allowlisted a value the masker then has to catch — and it stays
    /// **exactly** its reviewed size, because "small and reviewed" is the whole
    /// security argument and a `<=` bound lets entries accumulate under it.
    ///
    /// `ANTHROPIC_BASE_URL` is the one entry that is `looks_like_credential_name`-
    /// positive, and only by the `_URL` connection-string suffix rather than by any
    /// secret substring. The suffix is not waved away: an entry allowed to be
    /// credential-named that way must also be [`URL_VALUED_ENV_VARS`], so the very
    /// shape that flags it is what gets its value projected to an origin — every
    /// credential-capable position discarded rather than trusted.
    #[test]
    fn the_preview_value_allowlist_stays_small_and_carries_no_credential_names() {
        // Exact, not a ceiling: adding an entry must be a deliberate edit to this
        // number, in the same diff, rather than something that slips in under a
        // bound nobody is watching.
        assert_eq!(
            VALUE_VISIBLE_ENV_VARS.len(),
            17,
            "the allowlist changed size — widening the value-visible set is a trust \
             decision and has to be reviewed as one: {VALUE_VISIBLE_ENV_VARS:?}"
        );
        for name in VALUE_VISIBLE_ENV_VARS {
            assert!(
                !SECRET_SUBSTRINGS.iter().any(|needle| name.contains(needle)),
                "{name} has a credential-shaped name and must not be value-visible"
            );
            assert_eq!(name, name.to_uppercase(), "{name} must be stored uppercased");
            assert!(
                value_may_be_previewed(name) && value_may_be_previewed(&name.to_lowercase()),
                "{name} must match case-insensitively"
            );
            // An entry may be `looks_like_credential_name`-positive only by the
            // connection-string *suffix*, never by a secret substring — and if it
            // is, its value must be origin-projected rather than trusted, so the
            // suffix that flagged it is also what strips its credential positions.
            if looks_like_credential_name(name) {
                assert!(
                    is_connection_string_name(name),
                    "{name} is credential-named by something other than a URL/DSN/URI suffix"
                );
                assert!(
                    is_url_valued_name(name),
                    "{name} is connection-string-shaped, so its value must be projected to an \
                     origin rather than previewed as-is"
                );
            }
        }
        assert!(
            !value_may_be_previewed("ANTHROPIC_API_KEY"),
            "a credential must never be on the allowlist"
        );
        // Every URL-valued entry is on the allowlist it qualifies: a name here
        // that nothing previews would be a projection with no subject.
        for name in URL_VALUED_ENV_VARS {
            assert!(
                VALUE_VISIBLE_ENV_VARS.contains(&name),
                "{name} is URL-valued but not value-visible"
            );
        }
    }

    /// **Regression G** — a name that merely *folds* onto an allowlist entry is
    /// not on the allowlist.
    ///
    /// `str::to_uppercase` performs full Unicode case conversion, and some
    /// non-ASCII characters uppercase into ASCII — so classifying a name that way
    /// let the allowlist grow by Unicode table rather than by review. Asserted on
    /// **recoverability** end to end, not on the presence of a mask token: the
    /// pre-fix code emitted the value verbatim, so an assertion that merely
    /// searched for `***MASKED***` would have passed on it.
    #[test]
    fn a_unicode_lookalike_of_an_allowlisted_name_is_not_value_visible() {
        // U+0131 LATIN SMALL LETTER DOTLESS I uppercases to ASCII `I`.
        // U+017F LATIN SMALL LETTER LONG S uppercases to ASCII `S`.
        let lookalikes = [
            ("anthrop\u{0131}c_base_url", "ANTHROPIC_BASE_URL"),
            ("anthropic_ba\u{017F}e_url", "ANTHROPIC_BASE_URL"),
            ("anthrop\u{0131}c_model", "ANTHROPIC_MODEL"),
            ("http\u{017F}_proxy", "HTTPS_PROXY"),
            ("node_extra_ca_cert\u{017F}", "NODE_EXTRA_CA_CERTS"),
            ("aa_\u{017F}ession_id", "AA_SESSION_ID"),
        ];

        for (lookalike, entry) in lookalikes {
            // The premise of the test, asserted so that a change to Rust's case
            // tables makes this fail loudly rather than pass vacuously.
            assert_eq!(
                lookalike.to_uppercase(),
                entry,
                "{lookalike} no longer folds onto {entry}; this test's premise is stale"
            );
            assert!(
                !value_may_be_previewed(lookalike),
                "{lookalike} folds onto the allowlisted {entry} and was treated as value-visible"
            );
            // And the value is withheld in the real receipt, not merely
            // classified as withheld.
            let output = preview_for(lookalike, SYNTH_TOKEN);
            assert!(
                !output.contains(SYNTH_TOKEN),
                "{lookalike}: a value planted under a Unicode lookalike of {entry} reached the \
                 preview: {output}"
            );
            // Presence is still reported. Either withholding marker is correct:
            // a lookalike ending `_URL` is additionally credential-named by
            // suffix, so it earns the stronger `MASKED` receipt rather than a
            // bare `PRESENCE_SET`.
            assert!(
                output.contains(&format!("{lookalike}={PRESENCE_SET}"))
                    || output.contains(&format!("{lookalike}={MASKED}")),
                "{lookalike}: presence must still be reported: {output}"
            );
        }
    }

    /// **Regression H** — a credential in *any* position of an allowlisted URL is
    /// not recoverable from the receipt.
    ///
    /// A reviewed variable *name* says nothing about the positions its *value*
    /// has. `redact_database_url` rewrote only the authority, and only when the
    /// userinfo carried a `:`, so every other position survived verbatim — and the
    /// `user:pass@` case put the mask on the password while printing the user,
    /// which is where a personal access token actually sits.
    ///
    /// Asserted on **recoverability**: the synthetic sentinel must be absent from
    /// the whole receipt. A test that only looked for `***` would have passed
    /// against the vulnerable rendering, which printed `user:***@host` with the
    /// credential intact beside it.
    ///
    /// Asserted over the **whole allowlist**, not over the URL-*named* subset.
    /// This test first covered only [`URL_VALUED_ENV_VARS`], because projection
    /// was gated on the name — which left the same reasoning unapplied to the
    /// other 14 entries, whose values reached `mask_value` and printed a URL
    /// credential in full. Two of those 14 are not operator-set at all
    /// (`AA_ENFORCEMENT_MODE` is injected in Enforce mode; `NO_PROXY` survives
    /// ambiently under `--no-proxy`), so "that variable would never hold a URL"
    /// was not a property anyone controlled. Projection is now decided by the
    /// value's shape, and the loop below is what holds it to that.
    #[test]
    fn a_credential_in_any_url_position_is_not_recoverable_from_the_receipt() {
        const SENTINEL: &str = "synthetic-not-a-real-credential-CCCC";

        // Every position a URL offers, over every allowlist entry.
        let shapes = [
            format!("https://gw.example.invalid/v1?api_key={SENTINEL}"),
            format!("https://gw.example.invalid/v1/{SENTINEL}/chat"),
            format!("https://{SENTINEL}@gw.example.invalid/v1"),
            format!("https://gw.example.invalid/v1#token={SENTINEL}"),
            format!("http://{SENTINEL}@corp-proxy.invalid:3128"),
            format!("https://{SENTINEL}:x-oauth-basic@gw.example.invalid/v1"),
        ];

        for name in VALUE_VISIBLE_ENV_VARS {
            for shape in &shapes {
                let output = preview_for(name, shape);
                assert!(
                    !output.contains(SENTINEL),
                    "{name}: a credential in this URL position is recoverable from the receipt \
                     ({shape} rendered into): {output}"
                );
                // Some allowlisted names never reach the rendered block at all:
                // `effective_child_env` *removes* every routing variable unless
                // `--no-proxy` was given, and `preview_for` previews the governed
                // path. Absence is a stronger outcome than projection, so it is
                // accepted — but only for a name that is on the removal list, so
                // a variable that vanishes for some other reason still fails
                // rather than quietly skipping its own assertion.
                if !output.contains(&format!("{name}=")) {
                    assert!(
                        run_env_sanitize::PROXY_EXCLUSION_AND_ROUTING_VARS.contains(&name),
                        "{name}: absent from the preview for a reason this test does not account \
                         for: {output}"
                    );
                    continue;
                }

                // The host survives, so the receipt still answers "where does this
                // traffic go" — withholding must not have degenerated into hiding
                // the route.
                let host = if shape.contains("corp-proxy") {
                    "corp-proxy.invalid:3128"
                } else {
                    "gw.example.invalid"
                };
                assert!(
                    output.contains(host),
                    "{name}: the route must stay legible ({host} expected): {output}"
                );
            }
        }

        // Authority-boundary shapes: a `/`, `?` or `#` *inside the userinfo* ends
        // the authority early, so the rightmost `@` is no longer in it and the
        // userinfo lands in the host position. These must be withheld, not
        // printed as though the userinfo were a host — printing one both leaks the
        // credential prefix and states a false routing fact, asserting a host that
        // is not where the traffic goes.
        let malformed = [
            // `?` ends the authority mid-userinfo.
            format!("https://user:{SENTINEL}?tail@gw.example.invalid/v1"),
            // `/` does the same, and is ordinary in a base64-shaped password.
            format!("http://user:{SENTINEL}/tail@corp-proxy.invalid:3128"),
            // `#` likewise.
            format!("http://user:{SENTINEL}#tail@corp-proxy.invalid:3128"),
            // A NUL is not `char::is_whitespace`, so the old whitespace-only guard
            // admitted it; `sanitize_terminal` then strips it and splices the tail
            // onto the host.
            format!("https://gw.example.invalid\0{SENTINEL}"),
            // An `@` inside an IPv6 literal leaves a `]` with no opening bracket.
            format!("https://[::1@{SENTINEL}]/x"),
            // An unrecognised scheme is attacker-chosen text of any length, and
            // the old charset rule echoed it verbatim.
            format!("{SENTINEL}://gw.example.invalid/v1"),
        ];

        for name in URL_VALUED_ENV_VARS {
            for shape in &malformed {
                let output = preview_for(name, shape);
                assert!(
                    !output.contains(SENTINEL),
                    "{name}: a credential in a malformed authority is recoverable from the \
                     receipt ({shape} rendered into): {output}"
                );
                // Fail closed: presence only. Anything unparseable is withheld,
                // never printed raw and never guessed at.
                assert!(
                    output.contains(&format!("{name}={PRESENCE_SET}")),
                    "{name}: an unparseable URL must fall back to presence-only: {output}"
                );
            }
        }
    }

    /// The projection keeps the origin and reports path depth as metadata.
    ///
    /// Pinned separately from the leak test so that a change to the rendering is
    /// a deliberate edit here rather than an incidental side effect.
    #[test]
    fn a_url_value_renders_as_scheme_host_port_and_a_path_segment_count() {
        let cases = [
            (
                "https://gw.example.invalid/v1?api_key=x",
                "https://gw.example.invalid<path:1 segment>",
            ),
            (
                "https://gw.example.invalid/v1/x/chat",
                "https://gw.example.invalid<path:3 segments>",
            ),
            (
                "https://u@gw.example.invalid/v1",
                "https://gw.example.invalid<path:1 segment>",
            ),
            (
                "https://gw.example.invalid/v1#token=x",
                "https://gw.example.invalid<path:1 segment>",
            ),
            ("http://u@corp-proxy.invalid:3128", "http://corp-proxy.invalid:3128"),
            (
                "https://u:p@gw.example.invalid/v1",
                "https://gw.example.invalid<path:1 segment>",
            ),
            // No path, no marker — a normalised proxy URL is unchanged.
            ("http://127.0.0.1:8899", "http://127.0.0.1:8899"),
            // A bare `/` is zero segments, not one empty one.
            ("http://127.0.0.1:8899/", "http://127.0.0.1:8899"),
            // B2's core case. The host-shape gate added for the authority-boundary
            // leak must not cost the ordinary `user:pass@host:port/path` form.
            (
                "https://svc:s3cr3t@proxy.internal:8443/v1",
                "https://proxy.internal:8443<path:1 segment>",
            ),
            // Host forms the shape gate has to keep accepting.
            ("https://api.example.com", "https://api.example.com"),
            (
                "http://proxy_internal-1.example.com:8080",
                "http://proxy_internal-1.example.com:8080",
            ),
            // A bracketed IPv6 literal, with and without a port.
            ("http://[::1]:8080/v1", "http://[::1]:8080<path:1 segment>"),
            ("http://[2001:db8::1]", "http://[2001:db8::1]"),
            // Proxy variables legitimately carry socks schemes.
            ("socks5://127.0.0.1:1080", "socks5://127.0.0.1:1080"),
            ("socks5h://corp-proxy.invalid:1080", "socks5h://corp-proxy.invalid:1080"),
            // The scheme allowlist matches case-insensitively, and the receipt
            // echoes the spelling that was actually set rather than normalising
            // it — the value is now drawn from a closed four-entry vocabulary, so
            // reporting it faithfully costs nothing.
            ("HTTPS://gw.example.invalid", "HTTPS://gw.example.invalid"),
        ];
        for (value, expected) in cases {
            assert_eq!(
                project_url_origin(value).as_deref(),
                Some(expected),
                "projecting {value}"
            );
        }

        // Fail closed: no parseable scheme and host means withhold, never print
        // the value raw.
        for value in [
            "127.0.0.1:8080",
            "not-a-url",
            "://host/v1",
            "https:///v1",
            "https://@/v1",
            // Host position that is not host-shaped: a non-numeric port is the
            // signature of a `user:password` pair sitting where a host belongs.
            "https://user:secret",
            "https://host:80:80",
            "https://host:",
            // Characters no reg-name admits.
            "https://ho st",
            "https://host\0tail",
            "https://ho%73t",
            // A closing bracket with no opening one — what an `@` inside an IPv6
            // literal leaves behind after the userinfo split.
            "https://2]",
            "https://[::1",
            "https://[]",
            "https://[::1]:80x",
            // Not a hex/colon/dot IPv6 body.
            "https://[gw.example.invalid]",
            // Off the closed scheme vocabulary. An unbounded run of alphanumerics
            // used to satisfy the old charset rule and print verbatim.
            "synthetic-not-a-real-scheme-0123456789abcdef://gw.example.invalid",
            "file://gw.example.invalid",
            "javascript://gw.example.invalid",
            "ftp://gw.example.invalid",
            // A Unicode lookalike must not fold into an allowlisted scheme.
            "httpſ://gw.example.invalid",
        ] {
            assert_eq!(
                project_url_origin(value),
                None,
                "{value} must not project to a printable origin"
            );
            assert_eq!(
                render_env_value("HTTPS_PROXY", value),
                PRESENCE_SET,
                "{value} is unparseable and must be withheld, not printed"
            );
        }
    }

    /// An empty allowlisted value reports emptiness, not a bare `KEY=`.
    ///
    /// "Set to empty" and "set to something" are different launch states —
    /// `ambient_proxy_is_set` treats an empty `HTTPS_PROXY` as no proxy at all —
    /// and the entries most likely to be empty are precisely the allowlisted
    /// routing ones. Rendering `HTTPS_PROXY=` left the operator unable to tell an
    /// empty value from a rendering bug.
    ///
    /// Not a disclosure oracle: a credential-named variable returns `MASKED`
    /// before emptiness is ever consulted, which the last case pins.
    #[test]
    fn an_empty_value_reports_emptiness_whether_allowlisted_or_not() {
        for name in [
            "HTTPS_PROXY",
            "ANTHROPIC_BASE_URL",
            "AA_AGENT_ID",
            "NODE_EXTRA_CA_CERTS",
        ] {
            assert_eq!(
                render_env_value(name, ""),
                PRESENCE_EMPTY,
                "{name} is allowlisted and empty, which is a launch state worth naming"
            );
        }
        // Unchanged for the non-allowlisted case.
        assert_eq!(render_env_value("SOME_OTHER_VAR", ""), PRESENCE_EMPTY);
        // A credential-named variable says nothing about its emptiness.
        for name in ["GITHUB_TOKEN", "DB_PASSWORD"] {
            assert_eq!(
                render_env_value(name, ""),
                MASKED,
                "{name} must not reveal emptiness — that would be an oracle"
            );
        }
    }

    /// An env value cannot forge a line in the receipt.
    ///
    /// The environment section is one variable per line, so a value carrying a
    /// newline could otherwise invent a *second* record — and a forged
    /// `HTTPS_PROXY=` line inside a security artifact asserts a routing fact the
    /// launch does not have. Reachable through an allowlisted name: in Enforce
    /// mode `build_child_env` does not set `AA_ENFORCEMENT_MODE`, so an arbitrary
    /// ambient string under that name reaches the renderer.
    #[test]
    fn an_env_value_cannot_forge_a_line_in_the_receipt() {
        let forged = "observe\nHTTPS_PROXY=http://127.0.0.1:8899";
        let output = preview_for("AA_ENFORCEMENT_MODE", forged);

        assert!(
            !output.contains("\nHTTPS_PROXY=http://127.0.0.1:8899"),
            "a newline in an allowlisted value forged a routing line: {output}"
        );
        // The value is still reported, collapsed onto one line. `sanitize_terminal`
        // strips the control character rather than substituting a space, so the
        // two fragments abut — safe, and legible enough that the operator can see
        // the variable carried something unexpected.
        assert!(
            output.contains("AA_ENFORCEMENT_MODE=observeHTTPS_PROXY=http://127.0.0.1:8899\n"),
            "the value must survive on a single line: {output}"
        );

        // Carriage returns and ANSI sequences cannot repaint the receipt either.
        let repainted = preview_for("AA_AGENT_ID", "real-agent\r\u{1b}[2Kdifferent-agent");
        assert!(
            !repainted.contains('\r') && !repainted.contains('\u{1b}'),
            "control characters reached the receipt: {repainted}"
        );

        // A forged line cannot arrive through the variable *name* either.
        let named = preview_for("AA_AGENT_ID\nHTTPS_PROXY", "agent-5935");
        assert!(
            !named.contains("\nHTTPS_PROXY="),
            "a newline in a variable name forged a line: {named}"
        );
    }

    /// The argv, working directory and managed settings cannot forge a line either.
    ///
    /// These three sit *earlier* in the receipt than `--- environment ---`, which
    /// makes them the stronger position to forge from: a newline in an argv element
    /// can synthesise a complete `--- environment ---` header followed by
    /// attacker-chosen records, and a consumer reading the first occurrence of that
    /// header would accept them as the real block. Sanitizing only the real
    /// environment block left that open.
    #[test]
    fn the_argv_working_dir_and_settings_cannot_forge_a_receipt_section() {
        const FORGED_SECTION: &str = "\n--- environment ---\nHTTPS_PROXY=http://127.0.0.1:8899";

        let handle = stub_handle(None);
        let mut cmd = std::process::Command::new("mock-tool");
        cmd.arg(format!("--flag={FORGED_SECTION}"));
        cmd.current_dir(format!("/tmp/wd{FORGED_SECTION}"));
        let output = format_dry_run_output(
            &handle,
            &stub_resolution(),
            false,
            &format!("{{}}{FORGED_SECTION}"),
            &cmd,
            &HashMap::new(),
            &PreviewFidelity::FromAdapter,
            &stub_isolation(Default::default()),
        );

        // Asserted per *line*, which is the unit this receipt is read in and the
        // unit the guarantee is about. `sanitize_terminal` strips the newlines
        // rather than substituting anything, so the forged text survives *inside*
        // the `working_dir` line — abutted, exactly as the environment-value case
        // leaves `observeHTTPS_PROXY=…`. That is the intended outcome: the payload
        // is visible to the operator as something unexpected the field carried,
        // while no parser scanning for a section header or a record can be
        // convinced it found one.
        assert_eq!(
            output
                .lines()
                .filter(|line| line.trim() == "--- environment ---")
                .count(),
            1,
            "a forged environment header reached the receipt as a line: {output}"
        );
        assert!(
            !output.lines().any(|line| line.starts_with("HTTPS_PROXY=")),
            "a forged routing record reached the receipt as a line: {output}"
        );
        assert!(
            !output.contains('\u{1b}') && !output.contains('\r'),
            "control characters reached the receipt: {output}"
        );

        // Withholding must not have degenerated into dropping the fields: an
        // operator still has to be able to read what the launch was given.
        assert!(
            output.contains("mock-tool") && output.contains("/tmp/wd"),
            "the launch command and working dir must still be reported: {output}"
        );
    }

    /// Nor can the identity block, which is the receipt's first four lines.
    ///
    /// `agent_id` is the operator's `--agent-id` verbatim on the preview path —
    /// `RunPlan::agent_id` mints a UUID only when the flag was absent — and
    /// `registration_did` is a derivation of that same string. Being the first
    /// lines of the receipt makes them the strongest forging position in it: a
    /// consumer anchoring on any later header can be shown a forged one first.
    /// The comment above the format call used to assert these fields "come from
    /// registration", which held for the launch path only.
    #[test]
    fn the_identity_block_cannot_forge_a_receipt_section() {
        const FORGED_SECTION: &str = "\n--- environment ---\nHTTPS_PROXY=http://127.0.0.1:8899";

        let handle = RegistrationHandle {
            agent_id: format!("agent{FORGED_SECTION}"),
            registration_did: format!("did:key:zz{FORGED_SECTION}"),
            registration_id: "test-reg".into(),
            trace_id: format!("trace\u{1b}[2J{FORGED_SECTION}"),
            session_id: format!("session{FORGED_SECTION}"),
            team_id: None,
        };
        let output = format_dry_run_output(
            &handle,
            &stub_resolution(),
            false,
            "{}",
            &std::process::Command::new("mock-tool"),
            &HashMap::new(),
            &PreviewFidelity::FromAdapter,
            &stub_isolation(Default::default()),
        );

        assert_eq!(
            output
                .lines()
                .filter(|line| line.trim() == "--- environment ---")
                .count(),
            1,
            "the identity block forged an environment header: {output}"
        );
        assert!(
            !output.lines().any(|line| line.starts_with("HTTPS_PROXY=")),
            "the identity block forged a routing record: {output}"
        );
        assert!(
            !output.contains('\u{1b}') && !output.contains('\r'),
            "control characters reached the receipt: {output}"
        );

        // Still reported, collapsed onto their own lines — the operator has to be
        // able to see what identity the preview was built against, including an
        // unexpected payload it carried.
        for (field, carried) in [
            ("agent_id:", "agent"),
            ("agent_did:", "did:key:zz"),
            ("trace_id:", "trace"),
            ("session_id:", "session"),
        ] {
            let line = output
                .lines()
                .find(|line| line.starts_with(field))
                .unwrap_or_else(|| panic!("{field} is missing from the receipt: {output}"));
            assert!(
                line.contains(carried),
                "{field} dropped what it carried instead of collapsing it: {line}"
            );
        }
    }

    /// AAASM-5350 AC 2, receipt surface: a preview of an unprotected launch has
    /// to *say* it is unprotected. Before this the reader had to notice that
    /// `HTTPS_PROXY` was absent from the environment listing and infer the rest
    /// — an inference, made by the person least placed to make it.
    #[test]
    fn the_dry_run_receipt_states_the_protection_it_previews() {
        let handle = stub_handle(None);
        let cmd = std::process::Command::new("claude");
        let env = HashMap::new();

        let unprotected = format_dry_run_output(
            &handle,
            &stub_resolution(),
            true,
            "{}",
            &cmd,
            &env,
            &PreviewFidelity::FromAdapter,
            &stub_isolation(Default::default()),
        );
        assert!(unprotected.contains("--- protection ---"), "{unprotected}");
        assert!(unprotected.contains("unprotected"), "{unprotected}");
        assert!(
            unprotected.contains("nothing is intercepted"),
            "the consequence, not just the flag: {unprotected}"
        );

        let proxied = format_dry_run_output(
            &handle,
            &stub_resolution(),
            false,
            "{}",
            &cmd,
            &env,
            &PreviewFidelity::FromAdapter,
            &stub_isolation(Default::default()),
        );
        assert!(proxied.contains("proxy_configured"), "{proxied}");
        assert!(
            !proxied.contains("gateway_protected") && !proxied.contains("host_enforced"),
            "a preview must not claim an adjudicated rung: {proxied}"
        );
    }

    /// AAASM-5350 AC 4: an operator-supplied `HTTPS_PROXY` is not AASM
    /// interception, and no surface may report it as though it were.
    ///
    /// The property was documented on `build_child_env` and enforced there, but
    /// never asserted — so nothing would have caught a later change that read
    /// the ambient value back out as evidence of protection. The protection
    /// label derives from what `aasm` resolved, so an ambient proxy cannot
    /// produce `proxy_configured`.
    #[test]
    fn an_ambient_proxy_is_never_reported_as_aasm_interception() {
        let _guard = crate::test_support::env_guard();
        let prior = std::env::var("HTTPS_PROXY").ok();
        std::env::set_var("HTTPS_PROXY", "http://corporate.example:3128");

        // A `--no-proxy` launch with an ambient proxy set is still unprotected:
        // the operator's own route is left alone, and it governs nothing.
        assert_eq!(
            crate::commands::run_audit::protection_label(true),
            "unprotected",
            "an ambient HTTPS_PROXY must not upgrade an unprotected launch"
        );

        // And the child keeps the operator's route rather than having it
        // removed or overwritten — the documented opt-out behaviour.
        let handle = stub_handle(None);
        let env = build_child_env(&handle, None, true, aa_core::EnforcementMode::Enforce);
        assert_eq!(
            env.get("HTTPS_PROXY").map(String::as_str),
            Some("http://corporate.example:3128"),
            "--no-proxy leaves the operator's own proxy configuration alone"
        );

        match prior {
            Some(v) => std::env::set_var("HTTPS_PROXY", v),
            None => std::env::remove_var("HTTPS_PROXY"),
        }
    }

    // --- execution-isolation receipt (AAASM-5710) ---

    /// The lines of `rendered` between the isolation header and the section
    /// after it.
    fn isolation_section(rendered: &str) -> String {
        rendered
            .split("--- execution isolation ---")
            .nth(1)
            .expect("the dry-run receipt carries an execution-isolation section")
            .split("--- managed settings ---")
            .next()
            .expect("the isolation section is followed by managed settings")
            .to_string()
    }

    /// A preview of `tool` under `--no-proxy`, so the resolution never depends on
    /// what is running on this host.
    fn isolation_preview(args: &RunArgs) -> String {
        let adapter = StubDetected { version: None };
        dry_run_preview(plan::RunTarget::dev_tool(&args.tool), Some(&adapter), args)
    }

    /// AC 1 / AC 9: `--dry-run` prints a deterministic execution-isolation
    /// section derived from the canonical plan, and a machine-readable form
    /// beside it.
    ///
    /// AC 7 is the load-bearing assertion here. `aasm run` selects no backend
    /// and lowers no requirement, and `aa_isolation::negotiate` resolves an
    /// empty spec to `Ready` against any backend at all — so the one thing this
    /// section must never say is that the run is ready.
    #[test]
    fn the_dry_run_receipt_states_the_execution_isolation_it_previews() {
        let _guard = crate::test_support::env_guard();
        let mut args = run_args("claude");
        args.no_proxy = true;
        args.agent_id = Some("preview-agent".into());

        let section = isolation_section(&isolation_preview(&args));

        assert!(
            section.contains("schema:           aasm.isolation.report/1"),
            "the section must name the schema it is written in: {section}"
        );
        assert!(
            section.contains("posture:          NO BOUNDARY ESTABLISHED"),
            "a run with no backend and no requirement is not ready: {section}"
        );
        assert!(
            !section.contains("posture:          READY"),
            "`negotiate` calls an empty spec ready; the receipt must not: {section}"
        );
        assert!(
            section.contains("An empty requirement set is not a clean boundary"),
            "the empty requirement set must be named as such: {section}"
        );
        assert!(section.contains("agent_id:         preview-agent"), "{section}");

        // Availability of a backend is never rendered as enforcement.
        assert!(
            section.contains("not about this run"),
            "the backend line must refuse the availability-is-coverage reading: {section}"
        );

        // The machine-readable block a dashboard or CI check consumes.
        assert!(
            section.contains("--- execution isolation (machine-readable) ---"),
            "{section}"
        );
        assert!(section.contains("\nschema=aasm.isolation.report/1\n"), "{section}");
        assert!(section.contains("\nposture=no_boundary\n"), "{section}");
        assert!(section.contains("\ndomain_count=10\n"), "{section}");
        assert!(section.contains("\nbackend_selected=false\n"), "{section}");
        for domain in aa_isolation::CapabilityDomain::ALL {
            assert!(
                section.contains(&format!("\ndomain.{}.claim=unmeasured\n", domain.as_str())),
                "every domain must answer the claim axis: {section}"
            );
        }
    }

    /// AC 1: the same plan renders the same section, byte for byte.
    ///
    /// Bound twice against one handle, so the only way the two could differ is a
    /// non-deterministic iteration inside the report — which is exactly what the
    /// credential lists would introduce if they were not sorted.
    #[test]
    fn the_isolation_section_renders_byte_identically_for_one_plan() {
        let _guard = crate::test_support::env_guard();
        let adapter = StubDetected { version: None };
        let mut args = run_args("claude");
        args.no_proxy = true;
        args.agent_id = Some("preview-agent".into());

        let mut resolved = preview_plan(&adapter, &args);
        let handle = stub_handle(Some("pioneer"));

        let first = resolved.bind(&handle);
        let second = resolved.bind(&handle);
        assert_eq!(first.isolation().render(), second.isolation().render());
        assert_eq!(first.isolation().machine_lines(), second.isolation().machine_lines());
    }

    /// AC 1 anti-drift: `--dry-run` and the live path emit **one** projection.
    ///
    /// The preview's embedded machine block must be byte-identical to what the
    /// live path writes to stderr for the same bound launch. AAASM-5327 and
    /// AAASM-5329 were both this failure in a different field — one side
    /// reporting a protection the other did not have — so it is asserted rather
    /// than assumed.
    #[test]
    fn both_run_paths_emit_one_isolation_projection() {
        let _guard = crate::test_support::env_guard();
        let adapter = StubDetected { version: None };
        let mut args = run_args("claude");
        args.no_proxy = true;
        args.agent_id = Some("preview-agent".into());

        let mut resolved = preview_plan(&adapter, &args);
        let handle = stub_handle(Some("pioneer"));
        let bound = resolved.bind(&handle);

        // What the live path writes to stderr.
        let live = isolation_machine_block(bound.isolation());

        // What the preview embeds in its stdout receipt, for the same bind.
        let preview = format_dry_run_output(
            &handle,
            &stub_resolution(),
            true,
            "{}",
            bound.command(),
            bound.child_env(),
            bound.fidelity(),
            bound.isolation(),
        );

        assert!(
            preview.contains(&live),
            "the preview must embed exactly the block the live path emits.\nlive:\n{live}\npreview:\n{preview}"
        );
    }

    /// AC 11 regression: existing `--dry-run` secret masking survives, and the
    /// new section never prints a credential **value**.
    ///
    /// The two halves are separate claims and both are asserted. The environment
    /// listing must still mask the value; the isolation section must carry the
    /// variable's *name* — which proves the ambient-authority list is live and
    /// not merely empty — while the value appears nowhere in the whole receipt.
    #[test]
    fn the_isolation_section_reports_credential_names_and_never_values() {
        let _guard = crate::test_support::env_guard();
        const NAME: &str = "AA_5710_PROBE_TOKEN";
        const VALUE: &str = "value-that-must-never-be-printed-5710";

        let prior = std::env::var(NAME).ok();
        std::env::set_var(NAME, VALUE);

        let mut args = run_args("claude");
        args.no_proxy = true;
        args.agent_id = Some("preview-agent".into());
        let output = isolation_preview(&args);

        match prior {
            Some(v) => std::env::set_var(NAME, v),
            None => std::env::remove_var(NAME),
        }

        assert!(
            !output.contains(VALUE),
            "no surface of the dry-run receipt may print a credential value: {output}"
        );
        assert!(
            output.contains(&format!("{NAME}=***MASKED***")),
            "the environment listing must still mask the value (AAASM-4894/4936 regression): {output}"
        );

        let section = isolation_section(&output);
        assert!(
            section.contains(NAME),
            "the ambient-authority list must name the variable, or its emptiness would read as \
             least-authority: {section}"
        );
        assert!(!section.contains(VALUE), "{section}");
        assert!(
            section.contains("least_authority:  NO —"),
            "a run holding a credential it could not remove is not least-authority: {section}"
        );
        assert!(
            section.contains("\nleast_authority=false\n"),
            "the machine form must agree with the render: {section}"
        );
    }

    // --- launch planning (AAASM-5705) ---

    /// A plan resolved the way `--dry-run` resolves one.
    ///
    /// `--no-proxy` keeps the resolution off any real proxy trust check, so this
    /// is the same construction the preview performs without depending on what
    /// is running on the host.
    fn preview_plan<'a>(adapter: &'a dyn DevToolAdapter, args: &'a RunArgs) -> plan::ResolvedRunPlan<'a> {
        plan::RunPlanner::new(args, plan::RunTarget::dev_tool(&args.tool), Some(adapter))
            .resolve(plan::PlanPosture::Preview)
            .expect("preview resolution reports refusals rather than raising them")
    }

    fn planning_args(tool: &str) -> RunArgs {
        let mut args = run_args(tool);
        args.no_proxy = true;
        args
    }

    /// AC 8: every supported tool plans a launch, and the plan's two failure
    /// signals agree.
    ///
    /// Driven from the registry rather than a hand-written list of four, so a
    /// tool added to `SUPPORTED_TOOLS` is covered here without an edit — the same
    /// discipline the tool-id agreement tests above use.
    ///
    /// The invariant is the one that matters now that a single `launch_command`
    /// serves both callers: `PreviewFidelity` is what a preview prints and the
    /// adapter error is what a live launch fails on, so a result that is
    /// `FromAdapter` must carry no error, and one that carries an error must not
    /// present itself as faithful. If those two ever disagree, one of the paths
    /// is reporting a launch the other would not perform.
    ///
    /// Copilot is the load-bearing case: its `build_launch_command` always
    /// errors by design, so on a host where it is detected this exercises the
    /// degraded-with-error arm rather than only the happy one.
    #[test]
    fn every_supported_tool_plans_a_launch_with_agreeing_failure_signals() {
        for tool in aa_devtool::registry::SUPPORTED_TOOLS {
            let adapter = resolve_adapter(tool).expect("registered tool must resolve");
            let args = planning_args(tool);
            let handle = stub_handle(None);

            let integration = plan::IntegrationPlan::probe(adapter.as_ref());
            let detected = integration.detected().is_some();
            let (cmd, fidelity, error) = integration.launch_command(&args, tool, &handle, None);

            match (&fidelity, &error) {
                (PreviewFidelity::FromAdapter, Some(e)) => {
                    panic!("{tool}: a faithful command must carry no adapter error, got {e}")
                }
                (PreviewFidelity::Degraded(_), None) if detected => {
                    // The tool is installed but the adapter declined to build a
                    // command and said nothing about why — a live launch would
                    // then fail with no message to fail on.
                    panic!("{tool}: a degraded command from an installed tool must name the error")
                }
                _ => {}
            }

            if !detected {
                assert!(
                    matches!(fidelity, PreviewFidelity::Degraded(_)),
                    "{tool}: an uninstalled tool must degrade rather than claim fidelity"
                );
                assert_eq!(
                    cmd.get_program().to_string_lossy(),
                    *tool,
                    "{tool}: the fallback command must name the tool the operator asked for"
                );
                assert!(
                    error.is_none(),
                    "{tool}: 'not installed' is a detection fact, not an adapter error"
                );
            }
        }
    }

    /// The bound launch composes both layers: what the *plan* contributes (this
    /// session's governance identity) and what the *adapter* contributes (the CA
    /// path and the normalised proxy URL).
    ///
    /// Before AAASM-5705 the preview built these separately from the live launch,
    /// and each drifted in turn — AAASM-5327 lost the adapter's half on the live
    /// path, AAASM-5329 lost it in the preview. Asserting both halves are present
    /// in one bound result is what makes losing either a test failure rather than
    /// a silently ungoverned session.
    #[test]
    fn the_bound_launch_carries_both_the_session_identity_and_the_adapter_environment() {
        let adapter = StubEnvContributing;
        let args = planning_args("claude");
        let mut resolved = preview_plan(&adapter, &args);
        let handle = stub_handle(Some("team-a"));

        let bound = resolved.bind(&handle);
        let (effective, removed) = effective_child_env(bound.command(), bound.child_env(), false, &[]);

        assert_eq!(
            effective.get("AA_AGENT_DID").map(String::as_str),
            Some(run_registration::registration_did("test-agent").as_str()),
            "the plan's governance identity must reach the child"
        );
        assert_eq!(
            effective.get("AA_TEAM_ID").map(String::as_str),
            Some("team-a"),
            "the plan's team must reach the child"
        );
        assert_eq!(
            effective.get("NODE_EXTRA_CA_CERTS").map(String::as_str),
            Some("/tmp/aasm-ca.pem"),
            "the adapter's CA path must reach the child"
        );
        assert_eq!(
            removed,
            vec!["ANTHROPIC_API_KEY".to_string()],
            "the adapter's removal must survive the bind"
        );
    }

    /// The spec describes the command that will actually run, not a
    /// reconstruction of it.
    #[test]
    fn the_execution_spec_describes_the_command_that_will_run() {
        let adapter = StubEnvContributing;
        let mut args = planning_args("claude");
        args.tool_args = vec!["--resume".into(), "session-7".into()];
        let mut resolved = preview_plan(&adapter, &args);
        let handle = stub_handle(None);

        let bound = resolved.bind(&handle);
        let spec = bound.spec().expect("a UTF-8 argv must yield a spec");

        assert_eq!(spec.program(), "claude-real-binary");
        assert_eq!(spec.args(), ["--resume", "session-7"]);
        assert_eq!(
            spec.program(),
            bound.command().get_program().to_string_lossy(),
            "the spec must name the same program the launch will spawn"
        );
    }

    /// AAASM-6038: `base_spec` projects `working_dir` off the bound command
    /// exactly like `program`, `args` and `credentials`.
    ///
    /// **What this test does and does not prove** (AAASM-6269 AC3 follow-up):
    /// this is a value-level assertion that today's projection is correct —
    /// it does not reproduce a pre-`66662927d` failure, because `working_dir`
    /// was already applied unconditionally before that commit too (via the
    /// same `if let Some(dir) = command.get_current_dir())` shape, just
    /// without the `BoundLaunchFields` destructure around it). The actual
    /// defect AAASM-6038 closed was structural, not a value this test's
    /// assertion can observe: a *future* field added to `ExecutionSpec`
    /// with no corresponding consumption here would previously compile
    /// clean and silently never reach a launch. That failure mode is
    /// covered live by the `E0027` exhaustive-destructure guard in this
    /// function's `BoundLaunchFields` (and its `aa_isolation`-side
    /// counterpart, `spec::field_sync_tests`) — verified directly by
    /// temporarily dropping a field from each destructure and observing
    /// the build fail, then reverting; see AAASM-6269. A runtime `#[test]`
    /// cannot exercise a compile-time-only protection, so this test's role
    /// is narrower: pin the currently-correct value, not stand in for the
    /// structural guard. AAASM-5706 found the equivalent gap for
    /// `spawn_and_wait`'s child process; this is the confined path's
    /// analogous control.
    #[test]
    fn the_execution_spec_carries_the_working_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut args = planning_args("claude");
        args.workdir = Some(dir.path().to_path_buf());
        let mut resolved = preview_plan(&StubEnvContributing, &args);
        let bound = resolved.bind(&stub_handle(None));

        let spec = bound.spec().expect("spec");
        assert_eq!(
            spec.working_dir(),
            Some(dir.path()),
            "the spec must carry the same working directory the bound command will start in"
        );
    }

    /// AC 9: this refactor adds no protection claim.
    ///
    /// The spec carries no requirement, because nothing lowers policy into an
    /// isolation requirement yet and no backend is selected. A requirement
    /// appearing here without a backend asked to meet it is exactly the
    /// "planned but never enforced" shape ADR 0035 exists to prevent, so this
    /// fails the moment one is added ahead of the ticket that negotiates it.
    #[test]
    fn the_execution_spec_states_no_isolation_requirement_yet() {
        let adapter = StubEnvContributing;
        let args = planning_args("claude");
        let mut resolved = preview_plan(&adapter, &args);
        let bound = resolved.bind(&stub_handle(None));
        let spec = bound.spec().expect("spec");

        assert!(
            spec.requirements().is_empty(),
            "no backend is active, so a requirement here would be one nothing was asked to meet: {:?}",
            spec.requirements()
        );
        assert_eq!(spec.required().count(), 0);
    }

    /// The identity a spec is built against is the one the launch presented,
    /// with `--root-agent` recorded as lineage rather than flattened away.
    ///
    /// ADR 0035 §6 needs the ancestry in order to check later that sub-agent
    /// identity narrows; a single parent string cannot express depth.
    #[test]
    fn the_execution_spec_identity_carries_the_team_and_the_lineage() {
        let adapter = StubEnvContributing;
        let mut args = planning_args("claude");
        args.team_id = Some("team-a".into());
        args.root_agent = Some("root-agent-1".into());
        let mut resolved = preview_plan(&adapter, &args);

        let bound = resolved.bind(&stub_handle(Some("team-a")));
        let identity = bound.spec().expect("spec").identity();

        assert_eq!(identity.agent_id, "test-agent", "the identity the launch presented");
        assert_eq!(identity.team_id.as_deref(), Some("team-a"));
        assert_eq!(identity.lineage, vec!["root-agent-1".to_string()]);
        assert_eq!(identity.depth(), 1);
    }

    /// The credential posture has to distinguish authority we *removed* from
    /// authority we merely *inherited* — ADR 0035 §9, and the difference between
    /// a least-authority run and one that only looks like one.
    ///
    /// Both halves are asserted against a variable this test plants, so the
    /// assertion does not depend on what the developer's shell happens to carry:
    /// `ANTHROPIC_API_KEY` is credential-shaped *and* removed by the adapter, so
    /// it must be recorded as removed and must not appear as ambient; the planted
    /// token is credential-shaped and not removed, so it must appear as ambient.
    #[test]
    fn the_credential_posture_separates_removed_authority_from_inherited_authority() {
        let _guard = crate::test_support::env_guard();
        let prior_key = std::env::var("ANTHROPIC_API_KEY").ok();
        let prior_token = std::env::var("AASM_TEST_PLANTED_TOKEN").ok();
        std::env::set_var("ANTHROPIC_API_KEY", "sk-inherited");
        std::env::set_var("AASM_TEST_PLANTED_TOKEN", "planted");

        let adapter = StubEnvContributing;
        let args = planning_args("claude");
        let mut resolved = preview_plan(&adapter, &args);
        let bound = resolved.bind(&stub_handle(None));
        let credentials = bound.spec().expect("spec").credentials().clone();

        match prior_key {
            Some(v) => std::env::set_var("ANTHROPIC_API_KEY", v),
            None => std::env::remove_var("ANTHROPIC_API_KEY"),
        }
        match prior_token {
            Some(v) => std::env::set_var("AASM_TEST_PLANTED_TOKEN", v),
            None => std::env::remove_var("AASM_TEST_PLANTED_TOKEN"),
        }

        assert!(
            credentials.removed.contains(&"ANTHROPIC_API_KEY".to_string()),
            "a variable the adapter unsets must be recorded as removed: {credentials:?}"
        );
        assert!(
            !credentials.ambient_unremoved.contains(&"ANTHROPIC_API_KEY".to_string()),
            "a removed variable must not also be reported as reaching the child: {credentials:?}"
        );
        assert!(
            credentials
                .ambient_unremoved
                .contains(&"AASM_TEST_PLANTED_TOKEN".to_string()),
            "an inherited credential-shaped variable reaches the child and must be recorded: \
             {credentials:?}"
        );
        assert!(
            credentials.has_unremoved_ambient_authority(),
            "the child inherits the operator's environment, so this run is not least-authority \
             and must not report itself as one"
        );
        assert!(
            credentials.delegated.is_empty(),
            "`aasm run` hands the launched tool no credential of its own: {credentials:?}"
        );
    }

    /// The name heuristic is a lower bound, and its two callers depend on that
    /// bias in opposite directions — over-masking a preview, over-recording
    /// ambient authority. Pins the shapes it must catch, and that an ordinary
    /// name is not swept in.
    #[test]
    fn the_credential_name_heuristic_catches_secrets_and_connection_strings() {
        for name in [
            "ANTHROPIC_API_KEY",
            "AA_JWT_SECRET",
            "DB_PASSWORD",
            "GITHUB_TOKEN",
            "AWS_SESSION_TOKEN",
            "DATABASE_URL",
            "MONGODB_URI",
            "PG_DSN",
            "some_lowercase_token",
        ] {
            assert!(
                looks_like_credential_name(name),
                "{name} must be treated as credential-shaped"
            );
        }
        for name in ["LOG_LEVEL", "HOME", "PATH", "AA_TRACE_ID"] {
            assert!(!looks_like_credential_name(name), "{name} must not be swept in");
        }
    }

    // --- the generic command target (AAASM-5706) ---

    /// AC 2 at the CLI boundary: the argv a shell would mangle survives parsing.
    ///
    /// Every element here is one a quoting round-trip loses: an embedded space,
    /// a leading hyphen, a second `--`, an empty string, and a glob character a
    /// re-parse would expand. `--agent-id` and `--workdir` sit before the `--`
    /// and must be read as run-options, not as arguments to the program.
    #[test]
    fn parse_exec_target_keeps_run_options_and_forwards_argv_verbatim() {
        let cli = TestCli::try_parse_from([
            "aasm",
            "run",
            "exec",
            "--agent-id",
            "a1",
            "--workdir",
            "/tmp",
            "--",
            "python3",
            "agent.py",
            "--flag",
            "two words",
            "--",
            "",
            "*.py",
        ])
        .unwrap();
        match cli.command {
            TestCommands::Run(args) => {
                assert_eq!(args.tool, EXEC_TARGET);
                assert_eq!(args.agent_id.as_deref(), Some("a1"));
                assert_eq!(args.workdir.as_deref(), Some(std::path::Path::new("/tmp")));
                assert_eq!(
                    args.tool_args,
                    vec!["python3", "agent.py", "--flag", "two words", "--", "", "*.py"],
                    "argv must survive parsing element for element"
                );
            }
        }
    }

    /// The reserved word must not collide with an id a tool already answers to,
    /// under **either** spelling — the short registry token or the longer
    /// Developer-Integration id `aasm integrations list` prints.
    ///
    /// Driven from the registry rather than a hand-written list, so a tool added
    /// later is covered without an edit here.
    #[test]
    fn exec_target_is_not_an_id_any_supported_tool_answers_to() {
        assert!(
            canonical_tool_id(EXEC_TARGET).is_none(),
            "`{EXEC_TARGET}` resolves to a supported tool, so the generic target would shadow it"
        );
        for tool in aa_devtool::registry::SUPPORTED_TOOLS {
            assert_ne!(tool, EXEC_TARGET, "a tool is registered under the reserved word");
        }
    }

    /// `aasm run exec` with nothing after `--` names no program. The two ways to
    /// paper over that — defaulting to `sh` or to `$SHELL` — would reintroduce
    /// the shell reconstruction this target exists to avoid, so it refuses.
    #[test]
    fn a_generic_target_refuses_an_empty_argv() {
        let err = plan::RunTarget::command(&[]).expect_err("no program is not a launchable target");
        assert!(
            err.to_string().contains("needs a program to launch"),
            "the refusal must say what is missing; got: {err}"
        );
    }

    /// The first element is the program; the rest are its argv, in order, with
    /// nothing added, removed, joined or re-split.
    #[test]
    fn a_generic_target_splits_argv_into_a_program_and_its_arguments() {
        let argv: Vec<String> = ["python3", "agent.py", "--flag", "two words", "--"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();

        match plan::RunTarget::command(&argv).expect("a program is present") {
            plan::RunTarget::Command { program, args } => {
                assert_eq!(program, std::ffi::OsString::from("python3"));
                assert_eq!(
                    args,
                    vec![
                        std::ffi::OsString::from("agent.py"),
                        std::ffi::OsString::from("--flag"),
                        std::ffi::OsString::from("two words"),
                        std::ffi::OsString::from("--"),
                    ]
                );
            }
            other => panic!("expected a command target, got {other:?}"),
        }
    }

    /// A generic plan binds the operator's own command **and** this session's
    /// governance identity.
    ///
    /// Both halves matter. The command half is the AC 2 claim at the point the
    /// child is actually constructed; the identity half is the AC 4/5 claim that
    /// a generic launch is governed like any other, and asserting only the first
    /// would let a target that carries no identity pass.
    #[test]
    fn a_generic_plan_binds_the_operators_command_with_the_session_identity() {
        let mut args = planning_args(EXEC_TARGET);
        args.tool_args = ["python3", "agent.py", "--flag", "two words"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();

        let target = plan::RunTarget::command(&args.tool_args).expect("a program is present");
        let mut resolved = plan::RunPlanner::new(&args, target, None)
            .resolve(plan::PlanPosture::Preview)
            .expect("a preview reports refusals rather than raising them");
        let handle = stub_handle(Some("team-a"));
        let bound = resolved.bind(&handle);

        assert_eq!(bound.command().get_program(), std::ffi::OsStr::new("python3"));
        assert_eq!(
            bound.command().get_args().collect::<Vec<_>>(),
            vec![
                std::ffi::OsStr::new("agent.py"),
                std::ffi::OsStr::new("--flag"),
                std::ffi::OsStr::new("two words"),
            ],
            "the bound command must carry the operator's argv unchanged"
        );
        assert_eq!(
            bound.child_env().get("AA_AGENT_ID").map(String::as_str),
            Some("test-agent"),
            "a generic child must be handed the same governance identity a dev-tool child is"
        );
        assert_eq!(
            bound.child_env().get("AA_TEAM_ID").map(String::as_str),
            Some("team-a"),
            "team lineage must reach a generic child too"
        );
        assert!(
            bound.adapter_error().is_none(),
            "there is no adapter behind a generic command, so there is no adapter error"
        );
    }

    /// `--workdir` is applied where both postures bind, so the directory the
    /// preview prints is the directory the launch starts in.
    #[test]
    fn a_generic_preview_shows_the_working_directory_and_no_managed_settings() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut args = planning_args(EXEC_TARGET);
        args.tool_args = ["python3", "agent.py"].iter().map(|s| (*s).to_string()).collect();
        args.workdir = Some(dir.path().to_path_buf());
        args.dry_run = true;

        let target = plan::RunTarget::command(&args.tool_args).expect("a program is present");
        let output = dry_run_preview(target, None, &args);

        assert!(
            output.contains(&format!("working_dir: {}", dir.path().display())),
            "the working directory a live launch would use must be visible in the preview: {output}"
        );
        assert!(
            output.contains("python3 agent.py"),
            "the preview must show the command that would run: {output}"
        );
        assert!(
            output.contains("forwarded verbatim"),
            "a generic command has no adapter, so the preview must not claim adapter fidelity: {output}"
        );
        assert!(
            output.contains("no dev-tool managed settings"),
            "the preview must say no settings file is written for a generic command: {output}"
        );
    }

    /// A dev-tool preview still reports an inherited working directory when the
    /// operator names none — the new line must not turn absence into a claim.
    #[test]
    fn a_preview_without_workdir_reports_an_inherited_working_directory() {
        let mut args = planning_args(EXEC_TARGET);
        args.tool_args = vec!["python3".to_string()];

        let target = plan::RunTarget::command(&args.tool_args).expect("a program is present");
        let output = dry_run_preview(target, None, &args);

        assert!(
            output.contains("working_dir: <inherited from this shell>"),
            "with no --workdir the preview must say the child inherits this shell's directory: {output}"
        );
    }

    /// AAASM-6162 AC 2: a `--dry-run --workspace-tx` preview names the base
    /// root and states that nothing is materialized — and, separately
    /// (asserted by the caller of this function, not here), creates no
    /// state directory on disk.
    #[test]
    fn a_workspace_tx_preview_names_the_base_root_and_materializes_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut args = planning_args(EXEC_TARGET);
        args.tool_args = vec!["python3".to_string()];
        args.workdir = Some(dir.path().to_path_buf());
        args.workspace_tx = true;
        args.dry_run = true;

        let target = plan::RunTarget::command(&args.tool_args).expect("a program is present");
        let output = dry_run_preview(target, None, &args);

        assert!(
            output.contains(&format!("base={}", dir.path().display())),
            "the preview must name the base root: {output}"
        );
        assert!(
            output.contains("nothing is materialized"),
            "the preview must say nothing is materialized: {output}"
        );
    }

    /// The converse control: a preview with no `--workspace-tx` says nothing
    /// about a transaction at all.
    #[test]
    fn a_preview_without_workspace_tx_says_nothing_about_a_transaction() {
        let mut args = planning_args(EXEC_TARGET);
        args.tool_args = vec!["python3".to_string()];

        let target = plan::RunTarget::command(&args.tool_args).expect("a program is present");
        let output = dry_run_preview(target, None, &args);

        assert!(
            !output.contains("workspace transaction"),
            "a preview without --workspace-tx must not mention a transaction: {output}"
        );
    }

    /// Adapter shaped like a real one that does NOT strip the operator's
    /// provider key itself — unlike [`StubEnvContributing`], whose own
    /// `env_remove("ANTHROPIC_API_KEY")` would make a withholding test pass
    /// for the wrong reason. The credential broker is what must withhold it
    /// here, not the adapter.
    struct StubKeyPassthrough;

    #[async_trait]
    impl DevToolAdapter for StubKeyPassthrough {
        fn detect(&self) -> Option<DevToolInfo> {
            Some(DevToolInfo {
                kind: DevToolKind::ClaudeCode,
                version: Some("1.2.3".into()),
                install_path: PathBuf::from("/usr/local/bin/claude"),
                governance_level: GovernanceLevel::L2Enforce,
                supports_mcp: true,
                supports_managed_settings: true,
            })
        }
        async fn generate_managed_settings(&self, _p: &PolicyDocument) -> Result<String, AdapterError> {
            Ok("{}".into())
        }
        async fn apply_settings(&self, _s: &str) -> Result<(), AdapterError> {
            Ok(())
        }
        fn build_launch_command(
            &self,
            args: &[String],
            _agent: &str,
            _team: Option<&str>,
            _proxy: Option<&str>,
        ) -> Result<std::process::Command, AdapterError> {
            let mut cmd = std::process::Command::new("claude-real-binary");
            cmd.args(args);
            Ok(cmd)
        }
        async fn list_mcp_servers(&self) -> Result<Vec<McpServerInfo>, AdapterError> {
            Ok(vec![])
        }
        async fn apply_mcp_governance(&self, _a: &[String], _d: &[String]) -> Result<(), AdapterError> {
            Ok(())
        }
        fn governance_level(&self) -> GovernanceLevel {
            GovernanceLevel::L2Enforce
        }
    }

    /// AAASM-6164/AAASM-6262: the real chain `report_for_launch` ->
    /// `withheld_names` -> `effective_child_env` really does withhold a
    /// brokered provider credential from the bound launch's environment,
    /// and — the mandatory unscoped positive control — the identical
    /// ambient key reaches the child when the broker reports no brokered
    /// service for this launch at all. The only variable that moves between
    /// the two arms is whether `AA_PROXY_PROVIDER_KEYS` configures the host.
    ///
    /// Security-handling: every assertion below is on a *name*
    /// (`"ANTHROPIC_API_KEY"`), never on a value, and the placeholder
    /// ambient value is never read back or formatted — only its key's
    /// presence/absence is.
    #[test]
    fn a_brokered_provider_credentials_ambient_name_is_withheld_from_the_bound_launch_environment() {
        let _guard = crate::test_support::env_guard();
        let prior_key = std::env::var("ANTHROPIC_API_KEY").ok();
        let prior_provider_keys = std::env::var("AA_PROXY_PROVIDER_KEYS").ok();
        let prior_llm_only = std::env::var("AA_PROXY_LLM_ONLY").ok();
        std::env::set_var("ANTHROPIC_API_KEY", "sk-test-placeholder-not-real");
        std::env::remove_var("AA_PROXY_LLM_ONLY"); // deterministic default: true

        let adapter = StubKeyPassthrough;
        let args = run_args("claude");

        // Adversarial arm: the broker is configured for this host, so the
        // ambient key must be withheld.
        std::env::set_var(
            "AA_PROXY_PROVIDER_KEYS",
            "api.anthropic.com=sk-test-placeholder-not-real",
        );
        let mut resolved = preview_plan(&adapter, &args);
        resolved.set_endpoint("127.0.0.1:9".to_string());
        let bound = resolved.bind(&stub_handle(None));
        let credentials = bound.spec().expect("spec").credentials().clone();

        // Control arm: identical launch, identical ambient key, no provider
        // configured for the broker at all.
        std::env::remove_var("AA_PROXY_PROVIDER_KEYS");
        let mut control_resolved = preview_plan(&adapter, &args);
        control_resolved.set_endpoint("127.0.0.1:9".to_string());
        let control_bound = control_resolved.bind(&stub_handle(None));
        let control_credentials = control_bound.spec().expect("spec").credentials().clone();

        match prior_key {
            Some(v) => std::env::set_var("ANTHROPIC_API_KEY", v),
            None => std::env::remove_var("ANTHROPIC_API_KEY"),
        }
        match prior_provider_keys {
            Some(v) => std::env::set_var("AA_PROXY_PROVIDER_KEYS", v),
            None => std::env::remove_var("AA_PROXY_PROVIDER_KEYS"),
        }
        match prior_llm_only {
            Some(v) => std::env::set_var("AA_PROXY_LLM_ONLY", v),
            None => std::env::remove_var("AA_PROXY_LLM_ONLY"),
        }

        assert!(
            credentials.removed.contains(&"ANTHROPIC_API_KEY".to_string()),
            "a brokered provider's ambient key must be recorded as removed"
        );
        assert!(
            !credentials.ambient_unremoved.contains(&"ANTHROPIC_API_KEY".to_string()),
            "a withheld key must not also be reported as reaching the child"
        );
        assert!(
            control_credentials
                .ambient_unremoved
                .contains(&"ANTHROPIC_API_KEY".to_string()),
            "positive control: without a configured broker for this host, the identical ambient \
             key must reach the child, or the withholding above proves nothing about the broker \
             specifically"
        );
        assert!(
            !control_credentials.removed.contains(&"ANTHROPIC_API_KEY".to_string()),
            "positive control: the unconfigured arm must not independently remove the key"
        );
    }

    /// AAASM-6262 regression: the real *unconfined* spawn path
    /// (`--isolation none`, the default and the overwhelming majority of
    /// real invocations) must withhold the same brokered provider
    /// credential `withheld_from_isolation_report` is supposed to report —
    /// before this fix, `IsolationReport::no_boundary` never attached
    /// `credential_brokerage`, so this list was always empty on this path
    /// and the real spawned child still inherited the operator's key from
    /// the ambient process environment despite `credentials.removed`
    /// already (correctly) saying it was removed.
    #[test]
    fn the_unconfined_launch_path_withholds_the_brokered_provider_credential_it_reports_as_removed() {
        let _guard = crate::test_support::env_guard();
        let prior_key = std::env::var("ANTHROPIC_API_KEY").ok();
        let prior_provider_keys = std::env::var("AA_PROXY_PROVIDER_KEYS").ok();
        let prior_llm_only = std::env::var("AA_PROXY_LLM_ONLY").ok();
        std::env::set_var("ANTHROPIC_API_KEY", "sk-test-placeholder-not-real");
        std::env::remove_var("AA_PROXY_LLM_ONLY");
        std::env::set_var(
            "AA_PROXY_PROVIDER_KEYS",
            "api.anthropic.com=sk-test-placeholder-not-real",
        );

        let adapter = StubKeyPassthrough;
        let args = run_args("claude");
        let mut resolved = preview_plan(&adapter, &args);
        resolved.set_endpoint("127.0.0.1:9".to_string());
        let bound = resolved.bind(&stub_handle(None));
        let withheld = withheld_from_isolation_report(bound.isolation());

        match prior_key {
            Some(v) => std::env::set_var("ANTHROPIC_API_KEY", v),
            None => std::env::remove_var("ANTHROPIC_API_KEY"),
        }
        match prior_provider_keys {
            Some(v) => std::env::set_var("AA_PROXY_PROVIDER_KEYS", v),
            None => std::env::remove_var("AA_PROXY_PROVIDER_KEYS"),
        }
        match prior_llm_only {
            Some(v) => std::env::set_var("AA_PROXY_LLM_ONLY", v),
            None => std::env::remove_var("AA_PROXY_LLM_ONLY"),
        }

        assert!(
            withheld.contains(&"ANTHROPIC_API_KEY".to_string()),
            "the unconfined spawn path's own withheld-name list (what it actually passes to \
             spawn_and_wait's env_remove) must name the brokered provider key the bound \
             launch's own credential posture already reports as removed, or the real child \
             process still inherits it from the ambient environment despite the report"
        );
    }

    // ---------------------------------------------------------------------
    // AAASM-6259: plan-time / runtime parity for the `--dry-run` lease plan.
    // ---------------------------------------------------------------------

    mod lease_plan_parity {
        use std::collections::BTreeSet;
        use std::path::Path;
        use std::time::{Duration, SystemTime};

        use aa_policy::resolve::PolicyResolution;
        use aa_proto::assembly::common::v1::ActionType;
        use aa_runtime::lease::decide::{GovernedIssuance, LeaseGovernance};
        use aa_runtime::lease::gate::{PolicyLeaseGate, Snapshot};
        use aa_runtime::pipeline::{LeaseGate, LeaseVerdict};

        use super::super::lease_plan;

        const SUBJECT: &str = "parity-subject";
        const TOOLS: &str = "tools:
  calc: { allow: true, capabilities: [none] }
  reader: { allow: true, capabilities: [filesystem_read] }
  writer: { allow: true, capabilities: [filesystem_write] }
  denied: { allow: false, capabilities: [filesystem_read] }
  spawner: { allow: true, capabilities: [process_creation] }
  undeclared_caps: { allow: true }
";

        fn issued() -> SystemTime {
            SystemTime::UNIX_EPOCH + Duration::from_secs(5_000_000)
        }

        /// One policy, one tool, one clock reading, and the verdict `decide`
        /// is pinned to give. `expect_permit` is hand-written, not derived from
        /// either side, so mutating `decide` moves it out from under BOTH.
        struct Row {
            label: &'static str,
            leases: &'static str,
            tool: &'static str,
            seconds_after_issue: u64,
            expect_permit: bool,
        }

        const READ_WHOLE: &str =
            "authority:\n  leases:\n    - domain: filesystem_read\n      scope: whole\n      reason: t\n";
        const READ_SHORT_TTL: &str =
            "authority:\n  leases:\n    - domain: filesystem_read\n      scope: whole\n      ttl_seconds: 60\n      reason: t\n";
        const READ_SELECTORS: &str =
            "authority:\n  leases:\n    - domain: filesystem_read\n      scope:\n        - /workspace\n      reason: t\n";
        const PROC_WHOLE: &str =
            "authority:\n  leases:\n    - domain: process_creation\n      scope: whole\n      reason: t\n";
        const NET_WHOLE: &str =
            "authority:\n  leases:\n    - domain: network_egress\n      scope: whole\n      reason: t\n";

        fn rows() -> Vec<Row> {
            vec![
                Row {
                    label: "held",
                    leases: READ_WHOLE,
                    tool: "reader",
                    seconds_after_issue: 0,
                    expect_permit: true,
                },
                Row {
                    label: "missing",
                    leases: "",
                    tool: "reader",
                    seconds_after_issue: 0,
                    expect_permit: false,
                },
                Row {
                    label: "expired",
                    leases: READ_SHORT_TTL,
                    tool: "reader",
                    seconds_after_issue: 120,
                    expect_permit: false,
                },
                Row {
                    label: "not yet expired",
                    leases: READ_SHORT_TTL,
                    tool: "reader",
                    seconds_after_issue: 30,
                    expect_permit: true,
                },
                Row {
                    label: "cross-capability",
                    leases: NET_WHOLE,
                    tool: "reader",
                    seconds_after_issue: 0,
                    expect_permit: false,
                },
                Row {
                    label: "selector-scoped",
                    leases: READ_SELECTORS,
                    tool: "reader",
                    seconds_after_issue: 0,
                    expect_permit: false,
                },
                Row {
                    label: "none-declared",
                    leases: "",
                    tool: "calc",
                    seconds_after_issue: 0,
                    expect_permit: true,
                },
                Row {
                    label: "capabilities absent",
                    leases: READ_WHOLE,
                    tool: "undeclared_caps",
                    seconds_after_issue: 0,
                    expect_permit: false,
                },
                Row {
                    label: "unknown tool",
                    leases: READ_WHOLE,
                    tool: "no_such_tool",
                    seconds_after_issue: 0,
                    expect_permit: false,
                },
                Row {
                    label: "allow:false even with lease",
                    leases: READ_WHOLE,
                    tool: "denied",
                    seconds_after_issue: 0,
                    expect_permit: false,
                },
                Row {
                    label: "process_creation",
                    leases: READ_WHOLE,
                    tool: "spawner",
                    seconds_after_issue: 0,
                    expect_permit: false,
                },
                Row {
                    label: "process_creation even with a lease",
                    leases: PROC_WHOLE,
                    tool: "spawner",
                    seconds_after_issue: 0,
                    expect_permit: false,
                },
                Row {
                    label: "lease held, other tool unleased",
                    leases: READ_WHOLE,
                    tool: "writer",
                    seconds_after_issue: 0,
                    expect_permit: false,
                },
            ]
        }

        fn resolve(leases: &str) -> PolicyResolution {
            let resolution = aa_policy::resolve::classify(Path::new("parity.yaml"), &format!("{TOOLS}{leases}"));
            assert_eq!(resolution.state_token(), "enforced", "{resolution:?}");
            resolution
        }

        /// The runtime side, built the way the runtime builds it: its own
        /// `from_resolution` call, its own ids, behind the real `PolicyLeaseGate`.
        fn gate_for(resolution: &PolicyResolution) -> PolicyLeaseGate {
            let governance = LeaseGovernance::from_resolution(
                resolution,
                SUBJECT,
                &GovernedIssuance {
                    issued_at: issued(),
                    default_ttl_seconds: 3_600,
                    default_issuer: "aa-runtime:policy".to_string(),
                },
                &|d| Ok(format!("runtime-run:{d}")),
            )
            .expect("runtime governance builds");
            PolicyLeaseGate::new(Snapshot::governed(governance, BTreeSet::<String>::new(), 1))
        }

        fn gate_verdict(row: &Row) -> LeaseVerdict {
            let now = issued() + Duration::from_secs(row.seconds_after_issue);
            gate_for(&resolve(row.leases)).check(SUBJECT, &lease_plan::tool_call(row.tool), now)
        }

        fn plan_verdict(row: &Row) -> LeaseVerdict {
            let now = issued() + Duration::from_secs(row.seconds_after_issue);
            let governance = lease_plan::governance_for_plan(&resolve(row.leases), SUBJECT, issued())
                .expect("plan governance builds");
            lease_plan::tool_verdict(&governance, &BTreeSet::<String>::new(), row.tool, now)
        }

        /// A deliberately independent re-implementation of "does this tool have
        /// a lease": it looks only at whether some authored grant names the
        /// domain. It is what a dry-run with its own copy of the rules would
        /// look like, and exists only to prove the comparison can fail.
        fn private_copy_verdict(row: &Row) -> LeaseVerdict {
            let resolution = resolve(row.leases);
            let Some(caps) = resolution.tool_capabilities().and_then(|m| m.get(row.tool)) else {
                return LeaseVerdict::Deny {
                    reason: "undeclared".into(),
                };
            };
            let granted: Vec<&str> = resolution.lease_grants().iter().map(|g| g.domain.as_str()).collect();
            let covered = !caps.is_empty()
                && caps
                    .iter()
                    .all(|c| c.as_str() == "none" || granted.contains(&c.as_str()));
            if covered {
                LeaseVerdict::Permit
            } else {
                LeaseVerdict::Deny {
                    reason: "no grant".into(),
                }
            }
        }

        fn is_permit(v: &LeaseVerdict) -> bool {
            matches!(v, LeaseVerdict::Permit)
        }

        #[test]
        fn the_dry_run_plan_gives_the_runtime_gates_verdict_for_every_row() {
            for row in rows() {
                let gate = gate_verdict(&row);
                let plan = plan_verdict(&row);
                assert_eq!(plan, gate, "plan != runtime gate for row `{}`", row.label);
                assert_eq!(
                    is_permit(&gate),
                    row.expect_permit,
                    "pinned verdict for row `{}`: {gate:?}",
                    row.label
                );
            }
        }

        #[test]
        fn typed_action_types_match_the_runtime_gate() {
            let resolution = resolve(READ_WHOLE);
            let gate = gate_for(&resolution);
            let governance = lease_plan::governance_for_plan(&resolution, SUBJECT, issued()).unwrap();
            let expected = [
                (ActionType::LlmCall, false),
                (ActionType::ToolResult, false),
                (ActionType::FileOperation, false),
                (ActionType::NetworkCall, false),
                (ActionType::ProcessExec, false),
                (ActionType::AgentSpawn, false),
                (ActionType::ActionUnspecified, false),
            ];
            for (action_type, permit) in expected {
                let from_gate = gate.check(SUBJECT, &lease_plan::typed_action(action_type), issued());
                let from_plan =
                    lease_plan::action_verdict(&governance, &BTreeSet::<String>::new(), action_type, issued());
                assert_eq!(from_plan, from_gate, "{action_type:?}");
                assert_eq!(is_permit(&from_gate), permit, "{action_type:?}");
            }
        }

        /// Every declared tool's printed line must be the line the gate's own
        /// verdict formats to, for every row's policy and clock — not for one
        /// hand-picked policy. A renderer that substituted or dropped a verdict
        /// for any row (expired, selector-scoped, ...) fails here.
        #[test]
        fn the_rendered_plan_prints_exactly_the_gates_verdict_for_each_declared_tool_in_every_row() {
            for row in rows() {
                let resolution = resolve(row.leases);
                let gate = gate_for(&resolution);
                let now = issued() + Duration::from_secs(row.seconds_after_issue);
                let out = lease_plan::render(&resolution, SUBJECT, issued(), now);
                for (name, caps) in resolution.tool_capabilities().expect("enforced") {
                    let words: Vec<&str> = caps.iter().map(|c| c.as_str()).collect();
                    let verdict = gate.check(SUBJECT, &lease_plan::tool_call(name), now);
                    let line = format!("tool {name} [{}]: {}\n", words.join(", "), lease_plan::show(&verdict));
                    assert!(
                        out.contains(&line),
                        "row `{}`: missing line {line:?} in:\n{out}",
                        row.label
                    );
                }
                let governance = lease_plan::governance_for_plan(&resolution, SUBJECT, issued()).unwrap();
                let undeclared = gate.check(
                    SUBJECT,
                    &lease_plan::tool_call(&lease_plan::undeclared_probe(&governance)),
                    now,
                );
                assert!(
                    out.contains(&format!("tool <undeclared>: {}\n", lease_plan::show(&undeclared))),
                    "row `{}`: {out}",
                    row.label
                );
            }
        }

        #[test]
        fn the_header_says_a_governed_runtime_would_decide_and_names_the_trigger() {
            let out = lease_plan::render(&resolve(READ_WHOLE), SUBJECT, issued(), issued());
            assert!(out.contains("a governed runtime would give"), "{out}");
            assert!(out.contains("only when started with AA_LEASE_POLICY"), "{out}");
            assert!(out.contains("without it no lease gate runs"), "{out}");
            assert!(
                !out.contains("the runtime lease gate would give"),
                "must not read as if every runtime enforces: {out}"
            );
            assert!(
                out.contains("PLAN") && out.contains("revocation: not evaluated"),
                "{out}"
            );
            assert!(out.contains("not authorization"), "{out}");
        }

        #[test]
        fn each_lease_line_states_its_ttl_and_where_it_came_from() {
            let authored = lease_plan::render(&resolve(READ_SHORT_TTL), SUBJECT, issued(), issued());
            assert!(
                authored.contains("lease: filesystem_read scope=whole ttl=60s (authored)\n"),
                "{authored}"
            );
            let default = lease_plan::render(&resolve(READ_WHOLE), SUBJECT, issued(), issued());
            let expected = format!(
                "lease: filesystem_read scope=whole ttl={}s (default)\n",
                super::super::plan::DEFAULT_LEASE_TTL_SECONDS
            );
            assert!(default.contains(&expected), "{default}");
        }

        /// The plan's default lifetime is the launch's, and the launch's is the
        /// value governed mode uses; if either moves, the plan would misreport.
        #[test]
        fn the_default_ttl_is_the_one_governed_mode_uses() {
            assert_eq!(
                super::super::plan::DEFAULT_LEASE_TTL_SECONDS,
                aa_runtime::lease::governed::DEFAULT_LEASE_TTL_SECONDS
            );
        }

        #[test]
        fn the_summary_counts_denied_tools_and_the_note_covers_tools_without_capabilities() {
            let out = lease_plan::render(&resolve(READ_WHOLE), SUBJECT, issued(), issued());
            // Declaring capabilities: calc, reader, writer, denied, spawner. Permitted: calc, reader.
            assert!(
                out.contains("summary: 3 of 5 tools declaring capabilities would be denied\n"),
                "{out}"
            );
            assert!(!out.contains("tool undeclared_caps"), "{out}");
            assert!(
                out.contains("declared without `capabilities` is not listed above"),
                "{out}"
            );
        }

        /// Through the real preview entry point, not `render` directly: the
        /// section is actually appended, and each line is the gate's verdict.
        #[test]
        fn the_dry_run_preview_carries_the_gates_verdicts() {
            let dir = tempfile::tempdir().expect("tempdir");
            let spec: String = format!("{TOOLS}{READ_WHOLE}")
                .lines()
                .map(|l| format!("  {l}\n"))
                .collect();
            let path = dir.path().join("p.yaml");
            std::fs::write(
                &path,
                format!("apiVersion: agent-assembly/v1\nkind: Policy\nmetadata:\n  name: p\nspec:\n{spec}"),
            )
            .expect("write policy");
            let mut args = super::planning_args(super::super::EXEC_TARGET);
            args.tool_args = vec!["/bin/echo".into(), "hi".into()];
            args.policy = Some(path);
            args.dry_run = true;
            let target = super::super::plan::RunTarget::command(&args.tool_args).expect("program");
            let out = super::super::dry_run_preview(target, None, &args);

            let resolution = resolve(READ_WHOLE);
            let gate = gate_for(&resolution);
            for (name, caps) in resolution.tool_capabilities().expect("enforced") {
                let words: Vec<&str> = caps.iter().map(|c| c.as_str()).collect();
                let verdict = gate.check(SUBJECT, &lease_plan::tool_call(name), issued());
                let line = format!("tool {name} [{}]: {}\n", words.join(", "), lease_plan::show(&verdict));
                assert!(out.contains(&line), "preview lacks {line:?}:\n{out}");
            }
            assert!(out.contains("--- lease plan (PLAN"), "{out}");
        }

        /// The falsifier for the comparison itself: an evaluator with its own
        /// rules disagrees with the gate on exactly the rows where the real
        /// rules do something the copy does not. If this stops failing, the
        /// parity test above no longer proves the plan calls `decide`.
        #[test]
        fn a_private_copy_of_the_rules_is_caught_by_the_parity_comparison() {
            let divergent: Vec<&str> = rows()
                .iter()
                .filter(|row| {
                    private_copy_verdict(row) != gate_verdict(row)
                        && is_permit(&private_copy_verdict(row)) != is_permit(&gate_verdict(row))
                })
                .map(|row| row.label)
                .collect();
            for must_catch in [
                "expired",
                "selector-scoped",
                "process_creation even with a lease",
                "allow:false even with lease",
            ] {
                assert!(
                    divergent.contains(&must_catch),
                    "private copy not caught on `{must_catch}`: {divergent:?}"
                );
            }
        }

        #[test]
        fn a_policy_that_is_not_enforced_prints_no_verdicts() {
            let resolution = aa_policy::resolve::classify(Path::new("empty.yaml"), "");
            let out = lease_plan::render(&resolution, SUBJECT, issued(), issued());
            assert!(out.contains("plan: not available"), "{out}");
            assert!(!out.contains("\ntool ") && !out.contains("\naction "), "{out}");
        }
    }
}
