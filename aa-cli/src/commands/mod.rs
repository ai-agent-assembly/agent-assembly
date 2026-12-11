//! Top-level CLI subcommand definitions and dispatch.

use std::process::ExitCode;

use clap::Subcommand;

use crate::config::ResolvedContext;
use crate::output::OutputFormat;

pub mod admin;
pub mod agent;
pub mod alerts;
pub mod approvals;
pub mod audit;
pub mod budget;
pub mod completion;
pub mod config;
pub mod context;
pub mod cost;
pub mod dashboard;
pub mod docs;
pub mod gateway;
pub mod gw_probe;
pub mod lease;
// strip-for-publish:begin devtool
pub mod execution_receipt;
pub mod integrations;
// strip-for-publish:end devtool
pub mod login;
pub mod logout;
pub mod logs;
pub mod permissions;
pub mod pidfile;
pub mod policy;
pub mod proxy;
pub mod run_env_sanitize;
pub mod trusted_upstream_path;
// strip-for-publish:begin devtool
pub mod host;
#[cfg(unix)]
pub mod lease_readiness;
pub mod run;
pub mod run_audit;
pub mod run_credential_broker;
pub mod run_egress_broker;
pub mod run_host_capability;
pub mod run_no_proxy_guard;
pub mod run_registration;
pub mod run_supervisor;
pub mod run_workspace_tx;
// strip-for-publish:end devtool
pub mod sandbox;
pub mod start;
pub mod status;
pub mod stop;
// strip-for-publish:begin devtool
pub mod tools;
// strip-for-publish:end devtool
pub mod topology;
pub mod trace;
pub mod uninstall;
pub mod version;
pub mod whoami;

/// Top-level subcommands for the `aasm` CLI.
#[derive(Subcommand)]
pub enum Commands {
    /// Log in: exchange an API key for a short-lived scoped session token.
    Login(login::LoginArgs),
    /// Log out: end the local session for the active context.
    Logout(logout::LogoutArgs),
    /// Show the active session identity, scopes, and expiry.
    Whoami(whoami::WhoamiArgs),
    /// Gateway administrative operations.
    Admin(admin::AdminArgs),
    /// Manage monitored agent processes.
    Agent(agent::AgentArgs),
    /// Manage governance alerts.
    Alerts(alerts::AlertsArgs),
    /// Query audit log entries and export compliance reports.
    Audit(audit::AuditArgs),
    /// Query and stream audit log events.
    Logs(logs::LogsArgs),
    /// Manage governance policies.
    Policy(policy::PolicyArgs),
    /// Manage named API contexts (connection profiles).
    Context(context::ContextArgs),
    /// Work with `agent-assembly.toml` runtime config (see `validate` and `boot` subcommands).
    Config(config::ConfigArgs),
    /// Generate shell completion scripts.
    Completion(completion::CompletionArgs),
    /// Generate documentation from the live CLI definition.
    Docs(docs::DocsArgs),
    /// Show fleet health, agents, approvals, and budget at a glance.
    Status(status::StatusArgs),
    /// Show CLI and gateway version information.
    Version,
    /// Visualize a session trace (tree or timeline).
    Trace(trace::TraceArgs),
    /// Manage human-in-the-loop approval requests.
    Approvals(approvals::ApprovalsArgs),
    /// Query cost summary and forecast spending.
    Cost(cost::CostArgs),
    /// Open an interactive TUI dashboard for real-time governance monitoring.
    Dashboard(dashboard::DashboardArgs),
    /// Manage the aa-gateway governance daemon — agent registry, policy engine, audit log.
    Gateway(gateway::GatewayArgs),
    // strip-for-publish:begin devtool
    /// Install, verify, repair and remove Developer Integrations for AI dev tools.
    Integrations(integrations::IntegrationsArgs),
    /// Launch an AI dev tool (claude, codex, copilot, windsurf) with governance wiring.
    Run(run::RunArgs),
    /// Verify a locally-stored execution receipt (AAASM-6166).
    Receipt(execution_receipt::ReceiptArgs),
    /// Broker a typed native host operation (Xcode, Simulator) (AAASM-6171).
    Host(host::HostArgs),
    // strip-for-publish:end devtool
    /// Run a WebAssembly tool inside the Agent Assembly sandbox (filesystem + CPU + memory + wall-clock isolation).
    Sandbox(sandbox::SandboxArgs),
    // strip-for-publish:begin devtool
    /// List and manage AI dev tools on this system.
    Tools(tools::ToolsArgs),
    // strip-for-publish:end devtool
    /// Create, revoke and inspect the capability-lease state record.
    Lease(lease::LeaseArgs),
    /// Visualize agent topology, trees, lineage, and statistics.
    Topology(topology::TopologyArgs),
    /// Manage the aa-proxy sidecar — lifecycle, CA trust, and log tailing.
    Proxy(proxy::ProxyArgs),
    /// Start the locally-managed Agent Assembly gateway process.
    Start(start::StartArgs),
    /// Stop the locally-managed Agent Assembly gateway process.
    Stop(stop::StopArgs),
    /// Uninstall Agent Assembly tools installed via the curl installer (safe by
    /// default; `--purge` also removes local data; Homebrew installs redirected).
    Uninstall(uninstall::UninstallArgs),
}

/// Dispatch the parsed CLI command to the appropriate handler.
pub fn dispatch(cmd: Commands, ctx: &ResolvedContext, output: OutputFormat) -> ExitCode {
    match cmd {
        Commands::Login(args) => login::run(args, ctx),
        Commands::Logout(args) => logout::run(args, ctx),
        Commands::Whoami(args) => whoami::run(args, ctx, output),
        Commands::Admin(args) => admin::dispatch(args, ctx, output),
        Commands::Agent(args) => agent::dispatch(args, ctx, output),
        Commands::Alerts(args) => alerts::dispatch(args, ctx, output),
        Commands::Audit(args) => audit::dispatch(args, ctx, output),
        Commands::Logs(args) => logs::dispatch(args, ctx),
        Commands::Policy(args) => policy::dispatch(args, ctx, output),
        Commands::Context(args) => context::dispatch(args),
        Commands::Config(args) => config::dispatch(args),
        Commands::Completion(args) => completion::run(args),
        Commands::Docs(args) => docs::dispatch(args),
        Commands::Status(args) => status::dispatch(args, ctx, output),
        Commands::Version => version::run(ctx, output),
        Commands::Trace(args) => trace::dispatch(args, ctx, output),
        Commands::Approvals(args) => approvals::dispatch(args, ctx, output),
        Commands::Cost(args) => cost::dispatch(args, ctx, output),
        Commands::Dashboard(args) => dashboard::dispatch(args, ctx),
        Commands::Gateway(args) => gateway::dispatch(args),
        // strip-for-publish:begin devtool
        Commands::Integrations(args) => integrations::dispatch(args, output),
        Commands::Run(args) => run::dispatch(args, ctx, output),
        Commands::Receipt(args) => execution_receipt::dispatch(args),
        Commands::Host(args) => host::dispatch(args),
        // strip-for-publish:end devtool
        Commands::Sandbox(args) => sandbox::dispatch(args),
        // strip-for-publish:begin devtool
        Commands::Tools(args) => tools::dispatch(args),
        // strip-for-publish:end devtool
        Commands::Lease(args) => lease::dispatch(args),
        Commands::Topology(args) => topology::dispatch(args, ctx, output),
        Commands::Proxy(args) => proxy::dispatch(args),
        Commands::Start(args) => start::run(args),
        Commands::Stop(args) => stop::run(args),
        Commands::Uninstall(args) => uninstall::dispatch(args),
    }
}
