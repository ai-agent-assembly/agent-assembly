//! `aasm integrations recover` — reconcile an install or removal that was
//! interrupted (AAASM-6498).
//!
//! # Why this runs in `aasm`, not through the runtime
//!
//! Recovery has to work when the thing that crashed *is* the runtime, and it
//! never needs the plan, token or DI-API machinery: it reads the intent record
//! the installer left in its own state directory, compares the managed file's
//! digest with the two states that record names, and acts only on a match. The
//! one privileged step it can need (restore a backup, or delete a file nothing
//! else describes) goes through the same [`Elevator`] allowlist as `remove`.
//!
//! # What it will not do
//!
//! A managed file whose digest matches neither the recorded pre-state nor the
//! document the interrupted operation was writing was changed by someone else.
//! It is left exactly as found and the refusal says why (exit 9).
//!
//! The same reconcile runs automatically at the start of `install`, `remove`,
//! `status` and `repair` inside the installer; `status` never elevates, so it
//! reports that this command is needed rather than performing the undo.

use std::process::ExitCode;
use std::sync::Arc;

use aa_core::integration::{AuthorizationMethod, ElevationContext};
use aa_devtool_claude_code::{ClaudeCodeIntegration, ManagedRecoveryOutcome, ManagedSettingsError};
use clap::Args;

use crate::output::OutputFormat;

use super::elevation::{self, AdminAuthArg, Elevator, LocalBroker, Mode};
use super::exit::Outcome;
use super::progress::{self, OperationState};
use super::session::Failure;

/// `aasm integrations recover` arguments.
#[derive(Args)]
pub struct RecoverArgs {
    /// Skip Agent Assembly's own confirmation of a delete. Never skips
    /// administrator authorization.
    #[arg(short = 'y', long)]
    pub yes: bool,

    /// How administrator authorization is obtained when the undo has to restore
    /// or delete the managed-settings file: `terminal` (default; `sudo` in this
    /// terminal) or `gui` (the macOS dialog).
    #[arg(long, value_enum, default_value_t = AdminAuthArg::Terminal)]
    pub admin_auth: AdminAuthArg,
}

/// What recovery did, in words, and as a stable token for `--output json`.
fn describe(outcome: &ManagedRecoveryOutcome) -> (&'static str, &'static str) {
    match outcome {
        ManagedRecoveryOutcome::NothingToRecover => {
            ("nothing_to_recover", "no interrupted install or removal was recorded")
        }
        ManagedRecoveryOutcome::Cleared => (
            "cleared",
            "the managed file never left its prior state; the interrupted-operation record was cleared",
        ),
        ManagedRecoveryOutcome::Completed => (
            "completed",
            "the interrupted install had in fact completed; the interrupted-operation record was cleared",
        ),
        ManagedRecoveryOutcome::RolledBack => (
            "rolled_back",
            "the interrupted install was undone: the file it placed was restored or removed",
        ),
        ManagedRecoveryOutcome::RolledForward => (
            "rolled_forward",
            "the interrupted removal had already restored the file; its bookkeeping was finished",
        ),
        _ => ("recovered", "the interrupted operation was reconciled"),
    }
}

fn failure(error: &ManagedSettingsError) -> Failure {
    // What the host looks like afterwards depends on where recovery stopped, so
    // the remediation says so per case instead of promising "untouched".
    let remediation = match error {
        ManagedSettingsError::RecoveryRefused { .. } => {
            "recovery only deletes or restores a file it can prove is Agent Assembly's own; this refusal left the \
             managed file as it was. Inspect it by hand"
        }
        ManagedSettingsError::PermissionRequired { .. }
        | ManagedSettingsError::AuthorizationUnavailable { .. }
        | ManagedSettingsError::NonInteractive { .. } => {
            "the administrator step did not run to completion, so the managed file may be unchanged or partly \
             changed; run `aasm integrations status claude-code`, then re-run `aasm integrations recover`"
        }
        _ => {
            "recovery stopped part-way, so the managed file may be changed; inspect it by hand, then re-run \
             `aasm integrations recover`"
        }
    };
    Failure::new(Outcome::Aborted, format!("{}: {error}", error.summary()), remediation)
}

/// Run `aasm integrations recover`.
pub fn run(args: RecoverArgs, output: OutputFormat) -> ExitCode {
    let integration = ClaudeCodeIntegration::new();
    let installer = match args.admin_auth {
        AdminAuthArg::Terminal => {
            let broker = Arc::new(LocalBroker::new(
                Elevator::new(Mode::Recover, None, elevation::new_record()).assuming_yes(args.yes),
            ));
            integration.managed_installer_for(
                &ElevationContext {
                    method: AuthorizationMethod::Terminal,
                    broker: Some(broker),
                },
                false,
            )
        }
        AdminAuthArg::Gui => integration.managed_installer(),
    };
    let Some(installer) = installer else {
        let failure = Failure::new(
            Outcome::Unsupported,
            "this host has no managed-settings location Agent Assembly can address",
            "set AASM_STATE_DIR (or HOME) so the installer's state directory can be found",
        );
        progress::error(&failure, failure.outcome);
        return failure.outcome.into();
    };

    progress::event("recover", OperationState::Running).emit();
    match installer.recover() {
        Ok(outcome) => {
            let (token, text) = describe(&outcome);
            if matches!(outcome, ManagedRecoveryOutcome::RolledBack) {
                progress::event("rollback", OperationState::RollingBack)
                    .detail(text)
                    .emit();
            }
            progress::event("recover", OperationState::Completed)
                .detail(token)
                .emit();
            match output {
                OutputFormat::Table => println!("recover: {token}: {text}"),
                _ => println!("{}", serde_json::json!({ "outcome": token, "detail": text })),
            }
            Outcome::Success.into()
        }
        Err(error) => {
            let failure = failure(&error);
            // Under --output json the `failure` line below is the one event for
            // this failure; a second, stage-level one would double-report it.
            if !progress::json_active() {
                progress::event("recover", OperationState::Failed)
                    .detail(failure.detail.clone())
                    .emit();
            }
            progress::error(&failure, failure.outcome);
            failure.outcome.into()
        }
    }
}
