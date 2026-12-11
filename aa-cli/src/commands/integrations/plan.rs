//! `aasm integrations plan` — the dry run.
//!
//! # The one property this command has
//!
//! It changes nothing. Not a settings file, not a receipt, not the receipt
//! store's directory. That is a property of the DI-API's `Plan` verb, which
//! reaches an adapter's authoring method and never the engine's executor, and
//! it is pinned by a test that runs this command against a real service and
//! then asserts the filesystem is untouched.
//!
//! Everything `install` shows before applying is produced here, by the same
//! code path — so what a user reviews and what a user approves cannot differ.

use std::process::ExitCode;

use aa_runtime::devint::PlanRequest;
use clap::Args;

use crate::output::OutputFormat;

use super::elevation::AdminAuthArg;
use super::model::{PlanReport, RuntimeInfo};
use super::progress::{self, OperationState};
use super::render::emit;
use super::session::{Failure, Session, SessionOptions};
use super::{exit::Outcome, open, resolve_tool, run_blocking, verb_failure, ProfileArg, ScopeArg};

/// `aasm integrations plan` arguments.
#[derive(Args)]
pub struct PlanArgs {
    /// The tool to plan for, as `aasm integrations list` reports it.
    pub tool: String,

    /// Which protection profile to plan for.
    #[arg(long, value_enum, default_value_t = ProfileArg::Recommended)]
    pub profile: ProfileArg,

    /// Which configuration surface to write.
    ///
    /// Explicit and never inferred from the working directory: a plan that
    /// guessed its destination could write a project's configuration when the
    /// user meant their own.
    #[arg(long, value_enum, default_value_t = ScopeArg::User)]
    pub scope: ScopeArg,

    /// The policy profile to resolve, by name. The document itself never
    /// crosses this boundary.
    #[arg(long, default_value = "")]
    pub policy_profile: String,

    /// Include steps that change host state (trust stores, launch agents).
    ///
    /// Off by default. A privileged step is never implied by a profile, and a
    /// plan that contains one cannot be applied unless it was planned with
    /// this flag — the plan is the record of what was consented to.
    #[arg(long)]
    pub allow_privileged_host_steps: bool,

    /// Install the tool's administrator-managed settings file, asking for
    /// administrator authorization for that one file write.
    ///
    /// **Off by default, and the default install stays fully unprivileged.**
    /// This is the only route to `Host Enforced`: it writes the one settings
    /// surface the tool treats as non-overridable, which is owned by the
    /// administrator. The plan states the exact path, the exact content, the
    /// diff against what is there, any conflict, and the backup and rollback
    /// behaviour — all before you are asked to approve anything.
    ///
    /// Implies `--scope managed` and the privileged-step consent, because that
    /// is precisely what this flag is consent *to*. `aasm integrations remove`
    /// reverses it.
    #[arg(long)]
    pub install_managed_settings: bool,

    /// How administrator authorization is obtained for that one file write.
    ///
    /// `terminal` (the default) runs `sudo` in the terminal that ran this
    /// command, so it works over SSH and tmux with no desktop session: only a fixed
    /// set of commands (`install -d`, `tee`, `install`, `rm -f`, `rmdir`) runs as
    /// root, all on the one managed-settings file and its directory, and `aasm`
    /// and the runtime never do.
    /// `gui` uses the macOS authorization dialog and is used only when you ask
    /// for it. `--yes` never changes this.
    #[arg(long, value_enum, default_value_t = AdminAuthArg::Terminal)]
    pub admin_auth: AdminAuthArg,
}

/// The level a plan asks for, as the wire spells it.
///
/// Empty means "the service's default", which is `GatewayProtected`. Only the
/// explicit managed-settings install asks for higher, and even then the adapter
/// caps the answer at what it can substantiate.
fn requested_level(install_managed_settings: bool) -> &'static str {
    if install_managed_settings {
        "host_enforced"
    } else {
        ""
    }
}

/// Run `aasm integrations plan`.
pub fn run(args: PlanArgs, options: SessionOptions, output: OutputFormat) -> ExitCode {
    run_blocking(async move {
        let mut session = open(options).await?;
        let report = author(&mut session, &args).await?;
        emit(&report, output);
        Ok(Outcome::Success)
    })
}

/// Author a plan and project it, without applying anything.
///
/// Shared with `install` so the preview a user approves is byte-for-byte the
/// plan that gets applied — two independent renderings of "what will change"
/// is how a user ends up consenting to something they were not shown.
pub(crate) async fn author(session: &mut Session, args: &PlanArgs) -> Result<PlanReport, Failure> {
    let scope = resolve_scope(args)?;
    progress::event("plan", OperationState::Running).emit();
    // The method matters only to the managed-settings write, so it is stated
    // only then — which also keeps every other plan working against a runtime
    // older than the field.
    let privileged = args.install_managed_settings;
    let project_root = super::target::project_root_for_plan(scope)?;
    let user_config_home = super::target::user_config_home_for_plan(scope)?;
    resolve_tool(session, &args.tool, true).await?;
    let runtime = RuntimeInfo::from_session(session);
    let view = session
        .client
        .plan(PlanRequest {
            tool_id: &args.tool,
            profile: args.profile.as_wire(),
            settings_scope: scope,
            policy_profile_id: &args.policy_profile,
            // The flag *is* the consent to the one privileged step; requiring a
            // second flag for the same decision would train users to pass both
            // without reading either.
            allow_privileged_host_steps: args.allow_privileged_host_steps || args.install_managed_settings,
            requested_level: requested_level(args.install_managed_settings),
            project_root: &project_root,
            user_config_home: &user_config_home,
            // Stated only when a privileged step is in play: an ordinary
            // unprivileged plan must keep working against a runtime older than
            // the field, which would refuse a stated terminal method.
            authorization_method: if privileged { args.admin_auth.as_wire() } else { "" },
        })
        .await
        .map_err(verb_failure)?;
    let report = PlanReport::from_view(runtime, &view);
    progress::event("plan", OperationState::Completed).emit();
    // The line belongs to the managed-settings write only; other privileged host
    // steps (trust stores, launch agents) are not authorized this way.
    Ok(if privileged {
        report.with_authorization(args.admin_auth.disclosure_line())
    } else {
        report
    })
}

/// The scope this plan writes, refusing the administrator surface unless it was
/// asked for by name.
///
/// `--scope managed` on its own is not the explicit opt-in the privileged write
/// requires: it reads like a third choice alongside `user` and `project`, and
/// nothing about it says "this will ask for your administrator password".
fn resolve_scope(args: &PlanArgs) -> Result<&'static str, Failure> {
    if args.install_managed_settings {
        return Ok(ScopeArg::Managed.as_wire());
    }
    if matches!(args.scope, ScopeArg::Managed) {
        return Err(Failure::new(
            Outcome::Aborted,
            "nothing was changed: writing the administrator-managed settings surface needs an explicit opt-in",
            "re-run with --install-managed-settings, which shows the exact file, its content, the diff and \
             the rollback before asking for administrator authorization",
        ));
    }
    Ok(args.scope.as_wire())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(scope: ScopeArg, install_managed_settings: bool) -> PlanArgs {
        PlanArgs {
            tool: "claude-code".to_string(),
            profile: ProfileArg::Recommended,
            scope,
            policy_profile: String::new(),
            allow_privileged_host_steps: false,
            install_managed_settings,
            admin_auth: AdminAuthArg::Terminal,
        }
    }

    #[test]
    fn the_default_plan_is_unprivileged_and_asks_for_no_particular_level() {
        let args = args(ScopeArg::User, false);
        assert_eq!(resolve_scope(&args).expect("user scope"), "user");
        assert_eq!(requested_level(false), "");
        assert!(
            !args.allow_privileged_host_steps,
            "the default install must consent to nothing"
        );
    }

    #[test]
    fn the_managed_surface_needs_the_flag_that_names_it() {
        // `--scope managed` reads like a third choice next to user and project,
        // and nothing about it says "this asks for your administrator password".
        let failure = resolve_scope(&args(ScopeArg::Managed, false)).expect_err("must refuse");
        assert_eq!(failure.outcome, Outcome::Aborted);
        assert!(failure.remediation.contains("--install-managed-settings"), "{failure}");
        assert!(failure.to_string().contains("nothing was changed"), "{failure}");
    }

    #[test]
    fn the_flag_selects_the_managed_surface_and_asks_for_host_enforcement() {
        assert_eq!(resolve_scope(&args(ScopeArg::User, true)).expect("managed"), "managed");
        assert_eq!(requested_level(true), "host_enforced");
    }
}
