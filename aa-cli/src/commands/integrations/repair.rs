//! `aasm integrations repair` — restore AASM-owned state that drifted.
//!
//! # What repair touches
//!
//! Only the keys the receipt claims — and, as of AAASM-6091, only when
//! nothing else changed them since AASM last wrote them. A user who changed
//! their own editor theme in the same file has drift in the report and an
//! intact integration; repair rewrites the managed keys and leaves theirs
//! alone, as before. But a key AASM itself owns (e.g. `permissionMode`) that
//! was changed externally since AASM last set it is now a **fail-safe
//! refusal by default**, not a silent overwrite: `aa-core::integration::
//! engine::IntegrationEngine::repair`'s `reconcile` parameter is the only way
//! to re-assert AASM's value for a specific, named step, and this command
//! does not yet expose it — that requires a DI-API wire change tracked
//! separately (AAASM-6091 follow-up), so today this command's repair always
//! passes the empty default and an externally-changed owned key surfaces as
//! `unrepairable` here rather than being silently rewritten. That boundary is
//! the engine's, not this command's — which is why `unresolved` below
//! reports what was deliberately not touched rather than omitting it. "We
//! did not change your edits" is information; silence reads as "there was
//! nothing else".
//!
//! # The managed-settings file is not repaired
//!
//! Where the integration owns the administrator-owned managed-settings file,
//! `repair` can only rewrite it **byte for byte as it already is**, and only
//! when the file on disk is intact: an exact copy of one of the two documents
//! this build writes. A successful repair of an intact file therefore changes
//! nothing about it. A managed-settings file that is missing, drifted, edited
//! or not a root-owned, non-writable regular file of reasonable size is
//! **refused**, and `repair` cannot fix it: the profile
//! cannot be told from a file that is not one of those documents, and
//! guessing would let the runtime choose it. Re-run `aasm integrations install
//! --profile <profile> --install-managed-settings` to place the document you
//! want.
//!
//! # Preview first
//!
//! `--dry-run` shows what drifted and stops. Without it the drift is shown and
//! a confirmation is asked for, so the destructive-looking half never happens
//! before the user has seen what it will rewrite.
//!
//! # Repairing nothing exits `0`, and says so (AAASM-5455, AAASM-5499)
//!
//! Two states repair nothing: no receipt accounts for the tool, and the
//! AASM-owned state already matches the receipt it has. Both exit `0`, because
//! [`Outcome::Success`](super::exit::Outcome::Success) means "the command did
//! what it was asked to do" and neither state is a failure of the command —
//! the same reading that makes a second `remove` a success rather than an
//! error.
//!
//! The distinction they need is carried by the output, not the code. Since the
//! contract was ratified (AAASM-5499) that is the
//! [`ChangeOutcome`](super::exit::ChangeOutcome) token `unchanged`, on the
//! report's always-printed first line and as `outcome` in `--output json`;
//! `nothing_to_repair` narrowed to the *reason* half, stating which of the two
//! states happened. They are set in one call — see
//! [`RepairReport::nothing_to_do`](super::model::RepairReport::nothing_to_do)
//! — so no run can report one and not the other.
//!
//! No exit code was minted for the no-op, and no existing one is borrowed for
//! it. `unsupported` is about a tool, mechanism or verb this host does not
//! have, which an uninstalled-but-detected tool is not; `aborted` is about a
//! decision nobody made here; `internal_error` is about a failure that did not
//! happen. The question a caller is really asking — *did the world change?* —
//! is orthogonal to whether the command worked, so it gets its own axis rather
//! than a share of the exit code's.
//!
//! A repair that *ran* is classified from what the service says it restored,
//! not from the drift that went in: a verb that ran and restored nothing
//! reports `unchanged` too.

use std::process::ExitCode;

use clap::Args;

use crate::output::OutputFormat;

use super::elevation::{self, AdminAuthArg, Elevator, Mode};
use super::model::{RepairReport, RuntimeInfo, StatusReport, UnsupportedRow};
use super::render::emit;
use super::session::SessionOptions;
use super::target::Target;
use super::{confirm, exit::Outcome, open, resolve_tool, run_blocking, verb_failure};

/// What `repair` reports, and why `&& echo repaired` is the wrong test.
const OUTCOME_HELP: &str = "\
OUTCOME:
    Repairing nothing is a success and exits 0, so the exit code cannot tell a
    restored integration from one that never needed restoring. What can is the
    outcome on the result's first line, and `outcome` in --output json:

        changed     drifted AASM-owned state was rewritten
        unchanged   nothing needed rewriting — either the state already matched
                    its receipt, or no receipt accounts for this tool at all.
                    `nothing_to_repair` says which.

    So this is wrong, and announces a repair of a tool that was never installed:

        aasm integrations repair claude-code --yes && echo repaired

    and this is right:

        test \"$(aasm integrations repair claude-code --yes --output json \\
                | jq -r .outcome)\" = changed && echo repaired

    A --dry-run that found drift reports no outcome at all: it previewed work
    rather than doing it, and it did not establish that anything already held.

MANAGED SETTINGS:
    `repair` cannot fix a missing, drifted or edited administrator-owned
    managed-settings file. It rewrites the file only when it is already an
    exact copy of one of Agent Assembly's two documents, byte for byte, and
    refuses otherwise. To change or re-establish it, run
    `aasm integrations install --profile <profile> --install-managed-settings`.

CONSENT:
    --yes/-y skips Agent Assembly's own confirmation prompt only. It never
    bypasses operating-system administrator authorization or another
    security boundary. `consent_auto_approved` in --output json says whether
    this run's prompt was skipped that way (AAASM-6085).
";

/// `aasm integrations repair` arguments.
#[derive(Args)]
#[command(after_long_help = OUTCOME_HELP)]
pub struct RepairArgs {
    /// The tool to repair, as `aasm integrations list` reports it.
    pub tool: String,

    /// Show what drifted and stop.
    #[arg(long)]
    pub dry_run: bool,

    /// Repair without asking. Required for non-interactive and `--output json`
    /// runs.
    ///
    /// Skips only this command's own confirmation — never a host
    /// authorization boundary (AAASM-6085; see `--help` CONSENT section).
    #[arg(short = 'y', long)]
    pub yes: bool,

    /// How administrator authorization is obtained when the repair rewrites the
    /// (intact) managed-settings file: `terminal` (default; `sudo` in this
    /// terminal) or `gui` (the macOS dialog).
    #[arg(long, value_enum, default_value_t = AdminAuthArg::Terminal)]
    pub admin_auth: AdminAuthArg,
}

/// Run `aasm integrations repair`.
pub fn run(args: RepairArgs, options: SessionOptions, output: OutputFormat) -> ExitCode {
    run_blocking(async move {
        let mut session = open(options).await?;
        let target = Target::here()?;
        let summary = resolve_tool(&mut session, &args.tool, true).await?;
        let runtime = RuntimeInfo::from_session(&session);

        // Read the drift first, so the preview and the confirmation describe
        // the state that is actually being repaired.
        let before = session
            .client
            .status(&args.tool, target.as_request())
            .await
            .map_err(verb_failure)?;
        let drifted = before.drift_mismatched.clone();

        // Repair can only act on state a receipt accounts for, and the service
        // agrees: the Repair verb refuses outright with "no integration receipt
        // records <tool> at <scope> scope; run an install first". That refusal
        // never used to be seen, because the `drifted.is_empty()` branch below
        // returned success before the verb was ever sent — a tool with no
        // receipt has no drift to report, so "nothing drifted" and "nothing is
        // installed" arrived at this command as the same empty list and left it
        // as the same silent success (AAASM-5455).
        //
        // They are different facts and are answered differently here. Decided
        // from the lifecycle *phase* rather than by spending a round trip on a
        // refusal — the same way `remove` decides it, and for the same reason:
        // prose is for people. The allowlist is closed on purpose, so a phase
        // this build does not recognise is one this mutating command declines
        // to act on rather than guesses about.
        if !matches!(
            before.phase.as_str(),
            "installed" | "partially_installed" | "removal_pending"
        ) {
            let reason = format!(
                "{} has no Agent Assembly integration to repair (lifecycle phase: {})",
                args.tool, before.phase
            );
            eprintln!("{reason}.");
            emit(
                &RepairReport::nothing_to_do(
                    runtime.clone(),
                    &args.tool,
                    args.dry_run,
                    reason,
                    Some(Box::new(StatusReport::from_view(runtime, &before, Some(&summary)))),
                ),
                output,
            );
            return Ok(Outcome::Success);
        }

        // An empty drift list is an established fact about the host — the end
        // state already holds — and stays `unchanged` whether or not this run
        // was a preview. Only a preview that found work to do is a preview in
        // the sense that has no change outcome to report (AAASM-5499).
        if drifted.is_empty() {
            // Nothing to do is a success, and saying so beats performing a
            // no-op rewrite that would churn the receipt for no reason. An
            // installed tool whose state matches its receipt reaches here — a
            // different fact from the uninstalled case handled above, so it
            // carries its own reason rather than sharing that one's wording.
            emit(
                &RepairReport::nothing_to_do(
                    runtime.clone(),
                    &args.tool,
                    args.dry_run,
                    format!("AASM-owned state for {} already matches its receipt", args.tool),
                    Some(Box::new(StatusReport::from_view(runtime, &before, Some(&summary)))),
                ),
                output,
            );
            return Ok(Outcome::Success);
        }

        if args.dry_run {
            emit(
                &RepairReport::preview(
                    runtime.clone(),
                    &args.tool,
                    drifted,
                    Some(Box::new(StatusReport::from_view(runtime, &before, Some(&summary)))),
                ),
                output,
            );
            return Ok(Outcome::Drifted);
        }

        eprintln!("Drifted AASM-owned state for {}:", args.tool);
        for artifact in &drifted {
            eprintln!("  - {artifact}");
        }
        // A repair elevates only when the root-owned managed file is part of
        // the installation; say how before asking, and refuse now if that way
        // is not available (AAASM-6491).
        let privileged = elevation::involves_managed_file(drifted.iter().map(String::as_str));
        // Drift labels that name no path cannot be ruled out as the managed file:
        // refuse them too against a runtime that cannot carry terminal
        // authorization (fail closed).
        let undetermined = elevation::any_unnamed(drifted.iter().map(String::as_str));
        elevation::refuse_terminal_below_v8(
            args.admin_auth,
            privileged || undetermined,
            session.client.negotiated().di_api_version,
        )?;
        if privileged {
            eprintln!("  {}", args.admin_auth.disclosure_line());
            if matches!(args.admin_auth, AdminAuthArg::Terminal) {
                elevation::preflight()?;
            }
        }
        confirm(
            args.yes,
            output,
            &format!("Rewrite the {} AASM-owned artifact(s) above?", drifted.len()),
        )?;

        let record = elevation::new_record();
        let version = session.client.negotiated().di_api_version;
        let method = elevation::method_to_send(args.admin_auth, privileged, version);
        if !method.is_empty() && matches!(args.admin_auth, AdminAuthArg::Terminal) {
            session.client.set_elevation_handler(
                Elevator::new(Mode::Repair, None, record.clone())
                    .assuming_yes(args.yes)
                    .into_handler(),
            );
        }
        let target = target.with_authorization_method(method);
        let view = session
            .client
            .repair(&args.tool, target.as_request())
            .await
            .map_err(|e| elevation::failure_after(verb_failure(e), &record))?;
        let unresolved: Vec<UnsupportedRow> = view.unrepairable.iter().map(UnsupportedRow::from).collect();
        let status = view
            .status
            .as_ref()
            .map(|s| Box::new(StatusReport::from_view(runtime.clone(), s, Some(&summary))));
        // Repair re-established configuration; it did not re-exercise traffic.
        // Whatever the status now says is what the evidence supports, and if
        // something is still degraded the exit code has to say so.
        let outcome = match status.as_ref().map(|s| s.state.as_str()) {
            Some("drifted") => Outcome::Drifted,
            Some("incompatible") => Outcome::Incompatible,
            _ if !unresolved.is_empty() => Outcome::Drifted,
            _ => Outcome::Success,
        };

        emit(
            &RepairReport::ran(
                runtime,
                &args.tool,
                outcome,
                drifted,
                view.repaired.clone(),
                unresolved,
                status,
                args.yes,
            ),
            output,
        );
        Ok(outcome)
    })
}
