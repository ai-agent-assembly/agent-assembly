//! `aasm integrations install` — apply an integration, after showing what it
//! will change and what it needs permission to do.
//!
//! # Order of operations, and why it is this order
//!
//! Plan → present → confirm → apply. The plan is authored by the same code path
//! as `aasm integrations plan`, so what the user reviews is the plan that gets
//! applied rather than a second description of it. Presenting *before* asking
//! is the point: a confirmation prompt that appears before the material changes
//! is a rubber stamp.
//!
//! # Idempotence, and how the no-op is reported
//!
//! Applying twice is safe: the engine compares canonical forms and leaves a
//! target that already matches the plan exactly as it is. Since AAASM-5674 the
//! runtime *states* which of the two happened, and this command reports that
//! answer — `changed` or `unchanged` — on the result and as `outcome` in
//! `--output json`.
//!
//! It is reported, never derived. A runtime older than DI-API 5 does not carry
//! the field, and its absence means "this peer cannot say", not "nothing
//! changed": the report then carries `outcome: null` with `outcome_unknown`
//! explaining why. Inventing an answer from the receipt id (reused across a
//! no-op reapply), from `applied_at_unix_secs` (second-granularity and
//! cross-process), from a status read before the apply, or from "a step is
//! recorded as applied" would each report a wrong `changed` or a wrong
//! `unchanged` on some run — and a wrong `unchanged` is a success claim nobody
//! made.

use std::process::ExitCode;

use clap::Args;

use crate::output::OutputFormat;

use aa_core::integration::sha256_hex;

use super::elevation::{self, AdminAuthArg, Elevator, Mode};
use super::model::InstallReport;
use super::plan::PlanArgs;
use super::progress::{self, OperationState};
use super::render::{emit, Report};
use super::session::Failure;
use super::session::SessionOptions;
use super::target::Target;
use super::trusted_upstream::{write_trusted_upstream_config, TrustedUpstreamArgs};
use super::{confirm, exit::Outcome, open, run_blocking, verb_failure, ProfileArg, ScopeArg};

/// What `--yes`/`-y` does and does not skip (AAASM-6085).
const CONSENT_HELP: &str = "\
CONSENT:
    --yes skips Agent Assembly's own confirmation prompt only. It never
    bypasses operating-system administrator authorization or another
    security boundary.

    With --install-managed-settings, administrator authorization is obtained
    by --admin-auth, and --yes never changes it:

        terminal   (default) sudo in the terminal that ran this command. You
                   type your password to sudo directly; aasm and the runtime
                   never see it and never run as root — only a fixed
                   set of commands (install -d, tee, install, rm -f, rmdir) on
                   the one managed-settings file and its directory does, and
                   each such operation asks for the password afresh. Works over
                   SSH and tmux
                   with no desktop session. With no controlling terminal the
                   command exits promptly (9) and changes nothing.
        gui        the macOS authorization dialog. Used only when you pass
                   --admin-auth gui; it needs a logged-in desktop session.

    --yes still lets the step reach that authorization — it is not answered
    for you, and a run with no way to satisfy it fails closed with no partial
    write, exactly as it would without --yes.

    --output json reports `consent_auto_approved: true` when --yes skipped
    this command's own prompt, so automation can tell that apart from a plan
    that had nothing to ask about (`consent_auto_approved: false`, no
    privileged step present) without parsing prose.

    Examples (non-interactive, automation-safe):

        aasm integrations install claude-code --install-managed-settings \\
            --profile strict --yes
        aasm integrations install claude-code --install-managed-settings \\
            --profile strict -y --output json

    Over SSH or tmux (terminal authorization is the default):

        aasm integrations install claude-code --install-managed-settings

    On a machine with a desktop session, to use the macOS dialog instead:

        aasm integrations install claude-code --install-managed-settings \\
            --admin-auth gui
";

/// `aasm integrations install` arguments.
#[derive(Args)]
#[command(after_long_help = CONSENT_HELP)]
pub struct InstallArgs {
    /// The tool to integrate, as `aasm integrations list` reports it.
    pub tool: String,

    /// Which protection profile to install.
    #[arg(long, value_enum, default_value_t = ProfileArg::Recommended)]
    pub profile: ProfileArg,

    /// Which configuration surface to write.
    #[arg(long, value_enum, default_value_t = ScopeArg::User)]
    pub scope: ScopeArg,

    /// The policy profile to resolve, by name.
    #[arg(long, default_value = "")]
    pub policy_profile: String,

    /// Include steps that change host state. Each one states, in the plan
    /// above, exactly what it will do before you are asked.
    #[arg(long)]
    pub allow_privileged_host_steps: bool,

    /// Install the tool's administrator-managed settings file, asking for
    /// administrator authorization for that one file write.
    ///
    /// Off by default; the default install is fully unprivileged and cannot
    /// reach `Host Enforced`. See `aasm integrations plan --help`.
    #[arg(long)]
    pub install_managed_settings: bool,

    /// How administrator authorization is obtained for the managed-settings
    /// write: `terminal` (default; `sudo` in this terminal) or `gui` (the macOS
    /// dialog). `--yes` does not change it.
    #[arg(long, value_enum, default_value_t = AdminAuthArg::Terminal)]
    pub admin_auth: AdminAuthArg,

    /// Apply without asking. Required for non-interactive and `--output json`
    /// runs, which have no way to answer a prompt.
    ///
    /// Skips only this command's own confirmation — it never bypasses a host
    /// authorization prompt a privileged step still requires (AAASM-6085; see
    /// [`CONSENT_HELP`]).
    #[arg(short = 'y', long)]
    pub yes: bool,

    /// Show the plan and stop, exactly as `aasm integrations plan` does.
    #[arg(long)]
    pub dry_run: bool,

    /// ADR 0036 enterprise-proxy-chaining flags (AAASM-5923) — written
    /// directly, outside the plan/apply engine above; see
    /// `trusted_upstream`'s module doc for why.
    #[command(flatten)]
    pub trusted_upstream: TrustedUpstreamArgs,
}

/// Run `aasm integrations install`.
pub fn run(args: InstallArgs, options: SessionOptions, output: OutputFormat) -> ExitCode {
    // Validated and written before the plan/apply engine runs below, and
    // skipped entirely under --dry-run (a dry run must not mutate anything —
    // see this command's own idempotence doc comment for why that principle
    // matters here too). A malformed or wildcarded entry is refused here,
    // synchronously, rather than left for aa-proxy to discover and fail
    // closed on at its own next startup.
    if !args.trusted_upstream.is_empty() && !args.dry_run {
        match write_trusted_upstream_config(&args.trusted_upstream) {
            Ok(path) if progress::json_active() => {
                progress::event("trusted-upstream-config", OperationState::Completed)
                    .detail(format!("wrote trusted-upstream-proxy config: {}", path.display()))
                    .emit();
            }
            Ok(path) => eprintln!("wrote trusted-upstream-proxy config: {}", path.display()),
            Err(e) => {
                progress::error(&e, Outcome::InternalError);
                return ExitCode::FAILURE;
            }
        }
    }

    run_blocking(async move {
        // Before anything is planned or shown: if a terminal cannot be asked,
        // say so now and exit, rather than after the operator has reviewed and
        // confirmed a plan that cannot be applied.
        let terminal_mode = args.install_managed_settings && matches!(args.admin_auth, AdminAuthArg::Terminal);
        if terminal_mode && !args.dry_run {
            elevation::preflight()?;
        }
        let mut session = open(options).await?;
        let plan_args = PlanArgs {
            tool: args.tool.clone(),
            profile: args.profile,
            scope: args.scope,
            policy_profile: args.policy_profile.clone(),
            allow_privileged_host_steps: args.allow_privileged_host_steps,
            install_managed_settings: args.install_managed_settings,
            admin_auth: args.admin_auth,
        };
        let plan = super::plan::author(&mut session, &plan_args).await?;

        if args.dry_run {
            emit(&plan, output);
            return Ok(Outcome::Success);
        }

        // Present before asking. In JSON mode the plan is not printed to stdout
        // here — that stream carries the final report — so the review copy goes
        // to stderr, where a human running `| jq` still sees it.
        match output {
            OutputFormat::Table => print!("{}", plan.render_human()),
            _ => eprint!("{}", plan.render_human()),
        }

        // The runtime's plan states the digest of the privileged document it
        // will stage, but the runtime is a same-user peer nothing here
        // authenticates, so that statement is checked against this binary's own
        // copy of the document for the chosen profile before the operator is
        // asked anything. The same local digest is what the elevation handler
        // later holds the staged bytes to.
        let local_digest = elevation::managed_document_for(args.profile).map(sha256_hex);
        if let Some(planned) = plan.privileged_content_sha256() {
            if !local_digest
                .as_deref()
                .is_some_and(|l| l.eq_ignore_ascii_case(&planned))
            {
                return Err(Failure::new(
                    Outcome::Incompatible,
                    format!(
                        "the plan proposes a managed-settings document (sha256:{planned}) that this aasm build does \
                         not write for the {} profile; nothing was applied",
                        args.profile.as_wire()
                    ),
                    "run an aasm and an aa-runtime from the same release, then retry",
                ));
            }
        }

        // The prompt names what is being authorized. A privileged step that
        // reached the confirmation as an unremarkable "Apply this plan?" would
        // be consent in form and not in substance — the disclosure above is what
        // makes it informed, and this line is what makes it deliberate.
        let prompt = if plan.required_permissions.is_empty() {
            format!("Apply this plan to {}?", args.tool)
        } else {
            format!(
                "Apply this plan to {}, including {} permission(s) that change host state \
                 and will ask for administrator authorization ({})?",
                args.tool,
                plan.required_permissions.len(),
                match args.admin_auth {
                    AdminAuthArg::Terminal => "sudo in this terminal",
                    AdminAuthArg::Gui => "macOS dialog",
                }
            )
        };
        confirm(args.yes, output, &prompt)?;

        // Resolved again here, in this process, rather than carried forward from
        // the plan: the point of naming it is that *this* invocation says where
        // it is, and a value threaded through the report would be one more thing
        // that could arrive stale. It is the same directory the plan named
        // moments ago — same process, same rule (`Target::here`) — so the
        // service's comparison passes for the caller who authored the plan and
        // fails for one presenting it from somewhere else.
        // The same condition the plan used to state the method, so the apply
        // always states what was reviewed.
        let wants_authorization = args.install_managed_settings;
        let record = elevation::new_record();
        if wants_authorization && matches!(args.admin_auth, AdminAuthArg::Terminal) {
            session.client.set_elevation_handler(
                Elevator::new(Mode::Install, local_digest, record.clone())
                    .assuming_yes(args.yes)
                    .into_handler(),
            );
        }
        let target = Target::here()?.with_authorization_method(if wants_authorization {
            args.admin_auth.as_wire()
        } else {
            ""
        });
        progress::event("apply", OperationState::Running)
            .detail("placing the integration and reading it back")
            .emit();
        let applied = session
            .client
            .apply(&args.tool, &plan.plan_id, target.as_request())
            .await
            .map_err(|e| elevation::failure_after(verb_failure(e), &record))?;

        // Read through the negotiated connection, which is where the DI-API
        // version gate lives. An older runtime states no outcome, and this
        // command reports that rather than guessing one (AAASM-5674).
        let mutation = session.client.negotiated().apply_mutation(&applied);
        let (report, outcome) = InstallReport::from_applied(
            super::model::PlanReport { applied: true, ..plan },
            &applied,
            &mutation,
            args.yes,
        );

        // A step that failed is a partial install, and the user has to be told
        // which one — an exit code of 0 here would leave them believing an
        // integration exists that only half does.
        let failed = report.failed_steps();
        // The runtime answered, but a partial install is not a completed apply:
        // a progress consumer that saw `completed` would report success the
        // exit code and report then contradict.
        apply_stage_event(&failed).emit();
        if !failed.is_empty() {
            progress::error(
                format_args!(
                    "the install is partial — {} step(s) failed: {}\n  → run `aasm integrations status {}` \
                 to see what is in place, then `aasm integrations repair {}` or `remove {}`",
                    failed.len(),
                    failed.iter().map(|s| s.step_id.as_str()).collect::<Vec<_>>().join(", "),
                    args.tool,
                    args.tool,
                    args.tool
                ),
                outcome,
            );
        }
        emit(&report, output);
        Ok(outcome)
    })
}

/// The closing event of the `apply` stage: `completed` only when no step failed.
fn apply_stage_event(failed: &[&super::model::StepOutcomeRow]) -> progress::Event {
    if failed.is_empty() {
        return progress::event("apply", OperationState::Completed);
    }
    progress::event("apply", OperationState::Failed).detail(format!(
        "{} step(s) failed: {}",
        failed.len(),
        failed.iter().map(|s| s.step_id.as_str()).collect::<Vec<_>>().join(", ")
    ))
}

#[cfg(test)]
mod apply_stage_tests {
    use super::*;
    use crate::commands::integrations::model::StepOutcomeRow;

    fn line(event: &progress::Event) -> serde_json::Value {
        let reporter = progress::Reporter::new(progress::Mode::Json, Box::new(std::io::sink()));
        serde_json::from_str(&reporter.json_line(event)).expect("json line")
    }

    fn row(step: &str, outcome: &str) -> StepOutcomeRow {
        StepOutcomeRow {
            step_id: step.to_string(),
            outcome: outcome.to_string(),
            fingerprint: None,
        }
    }

    #[test]
    fn a_clean_apply_completes_the_apply_stage() {
        let event = line(&apply_stage_event(&[]));
        assert_eq!(
            (event["stage"].as_str(), event["state"].as_str()),
            (Some("apply"), Some("completed"))
        );
    }

    #[test]
    fn a_partial_install_never_reports_the_apply_stage_completed() {
        let failed = row("managed-settings", "failed");
        let event = line(&apply_stage_event(&[&failed]));
        assert_eq!(event["state"], "failed", "{event}");
        assert!(
            event["detail"].as_str().unwrap().contains("managed-settings"),
            "{event}"
        );
    }
}
