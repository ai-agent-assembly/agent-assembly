//! `aasm` — the Agent Assembly command-line tool.
//!
//! Provides commands for managing agents, policies, and the governance
//! gateway from the terminal.

use std::process::ExitCode;

use aa_cli::{commands, config, Cli};
use clap::Parser;

fn main() -> ExitCode {
    // AAASM-5955: marks that the real `aasm` binary is running, before any
    // command dispatches — see `commands::run_registration::identity_fallback_permitted`.
    // Same `devtool` strip region as `run_registration`'s own declaration in
    // `commands/mod.rs`: the published crate never ships that module (it
    // consumes `aa-sdk-client`, publish = false), so this call has to go with
    // it rather than reference a symbol that won't exist post-strip.
    // strip-for-publish:begin devtool
    commands::run_registration::mark_production_entrypoint();
    // strip-for-publish:end devtool

    let cli = Cli::parse();

    // AAASM-6395: take the operator's provider keys out of this process's
    // environment (`ps -Eww`, `/proc/<pid>/environ`) before anything mutates the
    // environment. Only the commands that start a proxy need them; other commands
    // do not scrub, so an exported variable stays visible to them.
    let starts_proxy = matches!(cli.command, commands::Commands::Proxy(_));
    // `aasm run` is held back from the published crate (the `Run` variant is inside
    // the `devtool` strip region of `commands/mod.rs`), so naming it here has to go
    // with that region or the published `aasm` does not compile (E0599). The published
    // crate still scrubs for `aasm proxy ...`, the only proxy starter it ships.
    // strip-for-publish:begin devtool
    let starts_proxy = starts_proxy || matches!(cli.command, commands::Commands::Run(_));
    // SEC-B2 (AAASM-6463): `aasm run` holds the organization registration key only in
    // memory, so a governed same-uid tool cannot read it from this process's environment.
    if matches!(cli.command, commands::Commands::Run(_)) {
        commands::run_registration::capture_registration_key_and_scrub();
    }
    // strip-for-publish:end devtool
    if starts_proxy {
        commands::proxy::provider_keys::capture_and_scrub();
    }
    // SEC-B2 (AAASM-6463): `aasm proxy ...` (which stays running in the foreground) never needs
    // the organization registration key, so take it out of this process's environment. `aasm run`
    // captures it instead (above), because it may present it.
    if matches!(cli.command, commands::Commands::Proxy(_)) {
        let _ = commands::proxy::provider_keys::take_named_from_process_env("AA_REGISTRATION_KEY");
    }
    // `aasm start` / `aasm gateway start` supervise a daemon in the foreground and hand it
    // neither credential (the launchers also `env_remove` them), so drop both from this process.
    if matches!(
        cli.command,
        commands::Commands::Start(_) | commands::Commands::Gateway(_)
    ) {
        let _ = commands::proxy::provider_keys::take_named_from_process_env("AA_REGISTRATION_KEY");
        let _ = commands::proxy::provider_keys::take_named_from_process_env("AA_PROXY_PROVIDER_KEYS");
    }

    let cfg = match config::load() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error loading config: {e}");
            return ExitCode::FAILURE;
        }
    };

    let resolved = match config::resolve_context(
        &cfg,
        cli.context.as_deref(),
        cli.api_url.as_deref(),
        cli.api_key.as_deref(),
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    commands::dispatch(cli.command, &resolved, cli.output)
}
