#!/usr/bin/env bash
# AAASM-2340: strip held-back surface from aa-cli before `cargo workspaces publish`.
#
# WHY this exists.
# ----------------
# `aa-cli` wires `aasm run`, `aasm tools` and `aasm integrations` to the
# dev-tool subsystem — the first two directly to the `aa-devtool*` adapter
# crates, the third (AAASM-5309) to the runtime's Developer Integration
# API, whose bring-up this script also strips. The subsystem isn't ready to
# ship in v0.0.1-alpha, so the `aa-devtool*` crates are
# `publish = false`. Cargo's publish
# verification rejects every dep with a `version = "..."` literal whose
# target isn't on crates.io — including optional, feature-gated, and
# target-cfg-conditional deps (empirically verified — see PR #843
# discussion).
#
# To keep ALL of aa-cli's dev-tool source code in tree while still
# shipping a `cargo install aasm` flow on crates.io, this script removes
# the held-back surface from the working tree right before publishing,
# then `cargo workspaces publish` runs against the stripped tree. The
# script is idempotent and operates on the working tree only — never on
# committed files — so the same checkout can host both source dev (full
# surface) and a publish run (reduced surface).
#
# What it strips.
# ---------------
# Two mechanisms:
#
#   1. **Region markers** — lines between matching `strip-for-publish:begin <name>`
#      and `strip-for-publish:end <name>` comment markers (inclusive) are
#      removed from the listed files.
#   2. **Explicit file deletions** — the source files that consume the
#      stripped deps are deleted, because their `use` lines would
#      otherwise dangle and fail to compile.
#
# Usage.
# ------
#   bash .ci/strip-for-publish.sh
#
# Set `STRIP_FOR_PUBLISH_VERIFY=0` to skip the trailing `cargo check`s.
# Only `scripts/check-publish-surface.sh` does that: it runs this script on a
# throwaway copy of the tree to *inspect* the stripped result, and the checks
# would cost it several minutes of compilation. The release workflow never sets
# it — the publish path always verifies.
#
# Exits 0 on success, non-zero on any failure. Idempotent: re-running on
# an already-stripped tree is a no-op.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

# ---- Files that carry strip-for-publish:begin / :end markers ----
MARKED_FILES=(
    "${REPO_ROOT}/aa-cli/Cargo.toml"
    "${REPO_ROOT}/aa-cli/src/commands/mod.rs"
    # AAASM-5955: main() marks the production entrypoint via a call into
    # run_registration, which the `devtool` region in commands/mod.rs above
    # already removes from the published crate. This call has to go with it.
    "${REPO_ROOT}/aa-cli/src/main.rs"
    # AAASM-6386: the governed-lease warnings call `aa_runtime::lease::decide`,
    # which is stripped below; their two call sites (and the module, deleted
    # below) go with it so the published `aasm` simply prints none.
    "${REPO_ROOT}/aa-cli/src/commands/policy/validate.rs"
    "${REPO_ROOT}/aa-cli/src/commands/lease.rs"
    # AAASM-6506: the preserved-document report names `aa_devtool_claude_code`
    # (publish = false); it sits in `devtool` regions of these two files.
    "${REPO_ROOT}/aa-cli/src/commands/integrations/elevation.rs"
    "${REPO_ROOT}/aa-cli/src/commands/integrations/remove.rs"
    # AAASM-2388: gateway NATS audit consumer (async-nats + publish=false
    # aa-storage-postgres). Removed so the published gateway has no held-back deps.
    "${REPO_ROOT}/aa-gateway/Cargo.toml"
    "${REPO_ROOT}/aa-gateway/src/lib.rs"
    "${REPO_ROOT}/aa-gateway/src/main.rs"
    # AAASM-2775: aa-integration-tests forwards a feature to aa-gateway's stripped
    # audit-consumer feature. Without this strip, cargo-workspaces resolution
    # fails at publish time on the dangling feature reference (alpha-6 release).
    "${REPO_ROOT}/aa-integration-tests/Cargo.toml"
    # AAASM-5280: the DI-API lifecycle service registers the built-in dev-tool
    # adapters through `aa-devtool` (publish = false). Removed so the published
    # runtime has no held-back deps.
    #
    # AAASM-5309: what is removed here is the WHOLE DI-API bring-up — the
    # `spawn_devint` definition in `runtime.rs` and its only call site — so a
    # published aa-runtime never binds the DI-API socket. Nothing else does:
    # after the strip the only surviving `DevIntServer::bind` is in
    # `devint/testkit.rs`, which is `#[cfg(test)]`. That is precisely why
    # `aasm integrations` — the CLI client of that socket — must be stripped
    # from aa-cli too, and it is (region `devtool` in
    # `aa-cli/src/commands/mod.rs`). Keeping the bind and shipping an honest
    # empty registry was considered and rejected: no built-in adapter crate
    # publishes, so that surface could only ever answer "no tools detected".
    "${REPO_ROOT}/aa-runtime/Cargo.toml"
    "${REPO_ROOT}/aa-runtime/src/devint/mod.rs"
    "${REPO_ROOT}/aa-runtime/src/lease/mod.rs"
    # AAASM-6259: the one call into the stripped gate; the refusal around it stays.
    "${REPO_ROOT}/aa-runtime/src/lease/wiring.rs"
    "${REPO_ROOT}/aa-runtime/src/runtime.rs"
)

# ---- Files to delete outright (they consume held-back deps) ----
DELETED_FILES=(
    "${REPO_ROOT}/aa-cli/src/commands/run.rs"
    # AAASM-6385: builds `LeaseGovernance` (`aa_runtime::lease::decide`, stripped below)
    # to check the worked example in docs/src/cli/lease.md.
    "${REPO_ROOT}/aa-cli/tests/lease_docs_example.rs"
    # AAASM-6386: consumes the stripped `aa_runtime::lease::decide`.
    "${REPO_ROOT}/aa-cli/src/commands/lease_readiness.rs"
    "${REPO_ROOT}/aa-cli/tests/lease_readiness_warnings.rs"
    # AAASM-6166: execution receipts. `mod.rs` only re-exports these; each
    # file consumes `run.rs`'s own types (`ReceiptContext` borrows
    # `aa_isolation::ExecutionSpec`/`IsolationReport` that `run.rs` alone
    # constructs) or `run.rs`'s `ReceiptInputs`, so the whole module goes with
    # `run.rs` rather than being left behind with no caller.
    "${REPO_ROOT}/aa-cli/src/commands/execution_receipt/mod.rs"
    "${REPO_ROOT}/aa-cli/src/commands/execution_receipt/text.rs"
    "${REPO_ROOT}/aa-cli/src/commands/execution_receipt/canonical.rs"
    "${REPO_ROOT}/aa-cli/src/commands/execution_receipt/schema.rs"
    "${REPO_ROOT}/aa-cli/src/commands/execution_receipt/validate.rs"
    "${REPO_ROOT}/aa-cli/src/commands/execution_receipt/host.rs"
    "${REPO_ROOT}/aa-cli/src/commands/execution_receipt/project.rs"
    "${REPO_ROOT}/aa-cli/src/commands/execution_receipt/store.rs"
    "${REPO_ROOT}/aa-cli/src/commands/execution_receipt/verify.rs"
    "${REPO_ROOT}/aa-cli/tests/receipt_verify.rs"
    "${REPO_ROOT}/aa-integration-tests/tests/cli_run_execution_receipt.rs"
    # AAASM-6163: the egress-contract adapter `run.rs` calls at
    # `resolve_boundary`. Only ever used from the module above, so it goes
    # with it rather than being left behind importing `aa-isolation` with no
    # caller.
    "${REPO_ROOT}/aa-cli/src/commands/run_egress_broker.rs"
    # AAASM-6164: the credential-brokerage adapter `run.rs` calls at
    # `resolve_boundary`, same reason as `run_egress_broker.rs` above — only
    # ever used from `run.rs`, consumes `aa-isolation` (publish = false), so it
    # goes with `run.rs` rather than being left behind importing a held-back dep.
    "${REPO_ROOT}/aa-cli/src/commands/run_credential_broker.rs"
    # AAASM-6171: the host-capability broker adapter and `aasm host` front
    # door. Both consume `aa-isolation` (publish = false) and are only ever
    # reached from the `devtool`-region `run.rs`/CLI wiring above, so they go
    # with it rather than being left behind importing a held-back dep — this
    # exact class of omission broke CI on AAASM-6164.
    "${REPO_ROOT}/aa-cli/src/commands/run_host_capability.rs"
    "${REPO_ROOT}/aa-cli/src/commands/host.rs"
    # AAASM-5323: `aasm run`'s gateway registration. Consumes `aa-sdk-client`
    # (publish = false), stripped from aa-cli/Cargo.toml by the `sdkclient`
    # region, so the module that imports it has to go with the dep.
    "${REPO_ROOT}/aa-cli/src/commands/run_registration.rs"
    # AAASM-5349: the audit record a governed launch emits. Consumes `tonic`
    # (stripped by the `sdkclient` region) and only ever runs on the `aasm run`
    # path, so it goes with the two files above rather than being left behind
    # importing a dependency the published manifest no longer declares.
    "${REPO_ROOT}/aa-cli/src/commands/run_audit.rs"
    # AAASM-6162: the --workspace-tx mechanism. Consumes aa-workspace-tx and
    # aa-isolation (both publish = false) and is only ever reached from the
    # devtool-region run.rs/CLI wiring above, so it goes with it rather than
    # being left behind importing a held-back dep.
    "${REPO_ROOT}/aa-cli/src/commands/run_workspace_tx.rs"
    "${REPO_ROOT}/aa-integration-tests/tests/cli_run_workspace_tx.rs"
    # AAASM-6273: the tree-root supervisor and the descendant-side handoff client.
    # Consume aa-isolation (publish = false) and are only reached from run.rs;
    # the process-tree suite drives real `aasm run` descendants.
    "${REPO_ROOT}/aa-cli/src/commands/run_supervisor.rs"
    "${REPO_ROOT}/aa-cli/tests/run_process_tree.rs"
    "${REPO_ROOT}/aa-cli/src/commands/tools.rs"
    "${REPO_ROOT}/aa-cli/tests/run_command.rs"
    # AAASM-6259: drives `aasm run --dry-run`, which the published binary lacks.
    "${REPO_ROOT}/aa-cli/tests/run_lease_plan.rs"
    "${REPO_ROOT}/aa-integration-tests/tests/cli_run.rs"
    # AAASM-5309: the `aasm integrations` CLI suites. `integrations_command.rs`
    # drives the subcommand that no longer exists post-strip;
    # `integrations_claude_code.rs` additionally imports
    # `aa_runtime::devint::adapters`, which is deleted just below — it would
    # fail to compile, not merely fail to pass.
    "${REPO_ROOT}/aa-cli/tests/integrations_command.rs"
    "${REPO_ROOT}/aa-cli/tests/integrations_claude_code.rs"
    # AAASM-6501: `integrations recover` drives the managed-settings recovery in
    # `aa_devtool_claude_code` (publish = false). The module is only reached from
    # the stripped `integrations` command family, so it goes with it rather than
    # being left behind naming a held-back crate.
    "${REPO_ROOT}/aa-cli/src/commands/integrations/recover.rs"
    "${REPO_ROOT}/aa-cli/tests/integrations_recover.rs"
    # AAASM-6506: the remaining `integrations_*` suites drive the same stripped
    # subcommand family against a DI-API fixture server, so they are dead weight
    # in the published tarball (the cargo check above does not compile tests, so
    # nothing else would notice them).
    "${REPO_ROOT}/aa-cli/tests/integrations_outcome_contract.rs"
    "${REPO_ROOT}/aa-cli/tests/integrations_provenance.rs"
    "${REPO_ROOT}/aa-cli/tests/integrations_remove_no_install.rs"
    "${REPO_ROOT}/aa-cli/tests/integrations_repair_no_install.rs"
    "${REPO_ROOT}/aa-cli/tests/integrations_stalled_runtime.rs"
    # AAASM-2388: the audit consumer module + its integration test.
    "${REPO_ROOT}/aa-gateway/src/audit_consumer.rs"
    "${REPO_ROOT}/aa-gateway/tests/audit_consumer_e2e.rs"
    # AAASM-5280: the built-in adapter bridge consumes the stripped aa-devtool dep.
    "${REPO_ROOT}/aa-runtime/src/devint/adapters.rs"
    "${REPO_ROOT}/aa-runtime/src/lease/authored.rs"
    "${REPO_ROOT}/aa-runtime/src/lease/decide.rs"
    "${REPO_ROOT}/aa-runtime/src/lease/gate.rs"
    # AAASM-6259: governed-mode startup + reload task. Names the gate, so it goes
    # with it; `lease/wiring.rs` stays and refuses to start when governed mode was
    # requested but this build has no gate.
    "${REPO_ROOT}/aa-runtime/src/lease/governed.rs"
    "${REPO_ROOT}/aa-runtime/tests/aaasm_6259_lease_gate_wiring.rs"
    "${REPO_ROOT}/aa-runtime/tests/aaasm_6259_policy_lease_gate.rs"
)

# Strip region. Uses awk to drop lines from any
# `strip-for-publish:begin <region>` through its matching
# `strip-for-publish:end <region>` (inclusive), regardless of region name, so a
# single file may carry several independently-named regions. Lines are matched
# anywhere on the line (not just column 0) so both Rust `// ...` and TOML
# `# ...` comment styles work.
strip_regions() {
    local file="$1"
    local tmp
    tmp="$(mktemp)"
    awk '
        BEGIN { in_region = 0 }
        index($0, "strip-for-publish:begin ") > 0 { in_region = 1; next }
        index($0, "strip-for-publish:end ") > 0   { in_region = 0; next }
        in_region == 0 { print }
    ' "$file" > "$tmp"
    mv "$tmp" "$file"
}

echo "AAASM-2340 strip-for-publish: scrubbing held-back surface for crates.io publish"

for f in "${MARKED_FILES[@]}"; do
    if [[ ! -f "$f" ]]; then
        echo "  ! marked file not found: $f" >&2
        exit 1
    fi
    before="$(wc -l < "$f")"
    strip_regions "$f"
    after="$(wc -l < "$f")"
    echo "  - ${f#$REPO_ROOT/}: ${before} → ${after} lines"
done

for f in "${DELETED_FILES[@]}"; do
    if [[ -f "$f" ]]; then
        rm "$f"
        echo "  - deleted ${f#$REPO_ROOT/}"
    fi
done

if [[ "${STRIP_FOR_PUBLISH_VERIFY:-1}" != "1" ]]; then
    echo ""
    echo "strip-for-publish: STRIP_FOR_PUBLISH_VERIFY=0 — skipping the cargo checks"
    exit 0
fi

# Sanity check: aa-cli must still compile without dev-tool surface.
echo ""
echo "AAASM-2340 strip-for-publish: verifying aa-cli still builds after strip"
( cd "$REPO_ROOT" && cargo check -p aa-cli ) >/dev/null
echo "  ✓ aa-cli compiles cleanly without dev-tool surface"

# AAASM-2388: aa-gateway must still compile without the audit-consumer surface.
echo ""
echo "AAASM-2388 strip-for-publish: verifying aa-gateway still builds after strip"
( cd "$REPO_ROOT" && cargo check -p aa-gateway ) >/dev/null
echo "  ✓ aa-gateway compiles cleanly without audit-consumer surface"
