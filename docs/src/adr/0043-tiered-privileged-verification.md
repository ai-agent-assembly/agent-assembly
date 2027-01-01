# ADR 0043: Tiered Privileged Verification and Transactional Host Mutation

- Status: Proposed (founder authorized the redesign and simplified it on 2026-12-09; an independent review of the original text is recorded under "Review record"; the 2026-12-17 amendments A1-A4 and the "Technical review (2026-12-17)" were written by the same author and have had no independent review; acceptance is the founder's and is pending)
- Date: 2026-12-09
- Ticket: AAASM-6499 (privileged QA automation). Related: AAASM-6493, AAASM-6497, AAASM-6498, AAASM-6500. Builds on Core ADR 0035 (isolation backends, for the optional guest tier); amends nothing in it. Amended 2026-12-17 under AAASM-6516 (A1-A4 below).

## Context

The rc.8 J79 verification installed a host-wide Claude Code `managed-settings.json`
on the shared development machine, then waited about nine hours for a manual
step. During that time every new or resumed Claude Code session on the host ran
under the test's managed policy. The operator typed an administrator password
twice, the prompts were hidden by output capture, the four managed-key verdicts
were hand-classified, and cleanup depended on a shell trap that cannot survive
`SIGKILL`, a crash or a reboot.

AASM is a governance product. Its own verification must show the same
properties it sells: isolation, observability and recoverability.

Existing capability (audited 2026-12-09):

- Linux/arm64 guests under Apple Virtualization Framework exist
  (`aa-isolation-macos-vm`, `aa-isolation-macos-vm-poc`, host-guest vsock
  protocol). There is no macOS guest, IPSW or `VZMacOSVirtualMachine` code.
- `AASM_CLAUDE_MANAGED_ROOT` redirects the managed file without root, and a
  debug-only `AASM_TEST_ELEVATION_HELPER` replaces `sudo`. Neither exercises the
  real root-owned path, ownership attestation or the real `sudo` handshake.
- `AASM_STATE_DIR` and `HOME` relocate `~/.aasm` and `~/.aa`, but some tests
  (aa-proxy `from_env_*mitm_hosts*`) do not set them and read live host state.
- `qa-orchestrator` isolates a Codex QA run (clone at a pinned SHA, seatbelt
  profile) but has no privileged capability by design.

## Decision

1. **Four verification tiers, each with a stated purpose.**
   - T1 unprivileged unit and contract tests.
   - T2 isolated integration tests: temporary `HOME`, `AASM_STATE_DIR`, sockets,
     ports, CA dir and proxy config; no read of live host artifacts. A test that
     reads the real home is a defect.
   - T3 privileged end-to-end tests inside a disposable guest, using real root,
     the real `sudo` path and real managed-settings location of that guest.
   - T4 minimal real-host acceptance, only for behavior that needs native
     authorization UI (for example the `--admin-auth gui` dialog). It runs from
     a transactional script that is safe to interrupt (decision 4).
2. **Simplest privileged path first; a guest is optional.** Founder directive
   2026-12-09: no dedicated macOS VM is required, and no new QA framework. Routine
   privileged verification on the development host uses one minimal root-owned QA
   helper installed once by the owner (kept in the QA workspace under
   `qa-orchestrator/qa-helper`, outside this repository): fixed target
   path, allowlisted JSON keys and values, sha-pinned `sudoers` drop-in with `NOPASSWD`,
   `NOSETENV` and three fixed commands, a journal written before the mutation, a
   300 s maximum lease enforced by a 60 s launchd reaper (so a killed driver cannot
   leave the file installed), and an audit log. It never overwrites a managed file
   it did not create and removes only on a digest match. The host administrator
   password is never stored or transmitted and no unrestricted root access is
   granted. A disposable guest is used only where it is already operational at low
   cost. The helper replaces the product's `sudo` prompt, so runs that use it are
   test automation, never evidence of the product's native authorization path;
   that path keeps its real-`sudo` run and the T4 acceptance.
   Residual risk accepted by the owner: any process running as the owner can,
   without a password, install the allowlisted policy for at most 300 s, and new
   Claude Code sessions started in that window obey it. The helper also refuses to
   install over any existing target, including its own stale file; its journal
   records only the written digest and the deadline (the reduced form of decision
   4, which is the product-side design).
3. **Evidence names its platform and mechanism; unobserved is never PASS.**
   - A Linux guest can give real root-boundary and real Claude Code evidence for
     the platform-independent semantics of the managed-only keys. It does not
     prove the macOS path `/Library/Application Support/ClaudeCode`.
   - macOS managed-settings behavior needs a macOS ARM64 guest. Until one is
     provisioned (new image, large download, disk budget, licensing review) the
     macOS rows stay `NOT_VERIFIED`, never inferred from the Linux run, and T4
     carries them.
   - Each verdict is machine-derived from a result schema: exit codes, expected
     refusal output, a positive control (the probe succeeds without the
     setting), a negative control (the probe is refused with it) and a synthetic
     marker that exists only if the override took effect. Missing observation is
     `NOT_VERIFIED`, a skipped step is `SKIPPED`; neither collapses into PASS.
   - Manual input is kept only when the criterion requires human observation or
     native authentication.
4. **Host-mutating operations are transactional.**
   - A durable, fsynced journal is written before the first mutation. It records
     the owner (pid, session, start time), the digest of any pre-existing target,
     a backup of it, and the digest of what was written.
   - Writes are atomic (write, fsync, rename).
   - `aasm integrations recover` restores from the journal; the check at the
     next invocation only detects an interrupted operation, refuses to proceed
     and points at `recover` (it does not restore by itself). Recovery refuses when the target digest matches
     neither the backup nor the written content (another owner changed it), and
     reports instead of overwriting.
   - Unrelated managed keys and resources owned by other sessions are never
     removed. A shell trap is a convenience, not the guarantee.
5. **Long waits in `aasm integrations` are bounded and observable.** The stages
   with a named deadline are: the DI-API handshake, each DI-API verb (a default
   call deadline, longer for a GUI-authorized call because the dialog sends no
   frame while open), runtime start, and terminal administrator authorization.
   Runtime start and terminal authorization report `TIMED_OUT`; a verb or
   handshake deadline surfaces as the client's timeout error, and a verb timeout
   also emits a `timed_out` `request` progress event. A GUI authorization
   that expires is reported by the runtime as `PermissionRequired`, not
   `TIMED_OUT`. Network, subprocess, test and cleanup steps outside those stages
   have no new deadline from this record. Progress uses the states `RUNNING`,
   `WAITING_FOR_USER`, `WAITING_FOR_RESOURCE`, `RETRYING`, `TIMED_OUT`, `FAILED`,
   `ROLLING_BACK`, `COMPLETED`, shows stage and elapsed time, never fabricates a
   percentage, writes prompts to the controlling terminal, and offers a versioned
   JSON-lines form for non-interactive use (AAASM-6497).
6. **Native GUI authorization is accepted once per implementation, not per commit.**
   J79 Run A (functional governance, helper-assisted, fully automated) is separate
   from Run B (`--admin-auth gui`, a real native dialog observed once). The Run B
   record is bound to the git blob hashes of the files that implement the GUI path;
   later commits that leave those files byte-identical reuse it, and a change to any
   of them invalidates it. Helper-based runs are never recorded as native
   authorization evidence. No GUI automation framework is built for Run B.
7. **Security guarantees are not relaxed to make tests easy.** Release builds
   keep the elevation seam compiled out; test-only redirects stay `debug_assertions`
   only. A simulated filesystem or mocked installer is accepted only where the
   criterion does not depend on operating-system behavior.

## Consequences

- Ordinary regression and most privileged verification stop needing the founder.
- A Linux guest harness is buildable now from existing parts. A macOS guest is a
  separate, explicitly approved provisioning step; its blockers are recorded, not
  hidden.
- The recovery journal and `aasm integrations recover` are new product surface
  (AAASM-6498) that needs its own tests, including `SIGKILL` and reboot simulation.
- Rows that depend on the macOS path keep an honest `NOT_VERIFIED` until T3-macOS
  or T4 evidence exists.

## Review record

The review that the original status line asked for was done on the merged text
(PR #2910, merge commit `b9bdd12a7`, head `aaf19a19e`; as recorded in
AAASM-6499 comment 32400 of 2026-12-11, not re-verified in this amendment). It found one High: the record said the QA helper's maximum lease is
900 s while the helper enforces 300 s. The fix, with the residual-risk and scope
wording, is commit `175b41566`. The corrected text was not given a second review
pass (textual change only). One stale `900s` string remains in the helper's
`setup-qa-helper.sh` (line 46, outside this repository, root-installed and
review-hash-pinned); it is fixed with the next helper change. The product-side
journal and `aasm integrations recover` (decision 4) landed in PR #2908 (merge
commit `8895584e5`) with an independent review PASS on head `7a6e977af`
(AAASM-6498 comment of 2026-12-12).

## Amendments (AAASM-6516, 2026-12-17)

**A1. The GUI-path file set for the Run B reuse rule (decision 6).** Decision 6
binds a Run B record to "the files that implement the GUI path" without naming
them. The set is defined conservatively, as these in-repository paths:

- `aa-devtool-claude-code/src/**`
- `aa-runtime/src/devint/**`
- `aa-cli/src/commands/integrations/**`
- `proto/devint.proto`
- `aa-core/src/integration/elevation.rs`

A Run B record is reusable at a later commit only if the git blob hash of every
tracked file under these paths is identical to the one recorded with the
observation; a change to, addition of, or deletion of any file under them
invalidates it. The set is deliberately wider than the code that opens the
dialog: a change that does not touch the dialog still forces a new observation,
which costs one human run and never a false reuse. It is declared in the J79
entry of `qa/golden-journeys.yaml` (`run_b_gui_path`) and enforced by
`scripts/qa/run-b-reuse.py`, which records and compares the blob hash of every
tracked file under it (tests: `scripts/tests/test_run_b_reuse.py`). It does not name files
outside this repository (the QA helper) and does not narrow later if a smaller
set is argued for; narrowing needs a new amendment. Purpose semantics are defined outside the first three paths, so the set
includes their definition sites: `proto/devint.proto` (the wire `ElevationPurpose` enum, line
496, from which `aa_proto::assembly::devint::v1::ElevationPurpose`, the type
`aa-cli/src/commands/integrations/elevation.rs` uses, is generated) and
`aa-core/src/integration/elevation.rs` (the domain enum, line 80;
`aa-devtool-contract/src/lib.rs` only re-exports it). A change to what a purpose
means must invalidate a Run B record.

**A2. What the QA helper accepts, and what it can and cannot show.** The
installed helper (`/usr/local/libexec/aasm-qa-helper`, sha256 prefix
`7115528cc1be`, which is the v2 whose digest AAASM-6499 comment 32151
records; the installed file's digest was read locally on 2026-12-17) refuses any key outside `WRITABLE_KEYS`
and accepts only: the value `true` for each of the four managed booleans
(`allowManagedPermissionRulesOnly`, `allowManagedHooksOnly`,
`disableBypassPermissionsMode`, `allowManagedMcpServersOnly`); `permissionMode`
of `plan` or `default`; `allowedMcpServers` only as `[]`; and `permissions` only
in the empty-list shape the product writes (`allow` and `deny` empty,
`defaultMode` `plan` or `default`, `disableBypassPermissionsMode` `"disable"`).
It never accepts a real allow rule. Consequently a helper run proves how Claude
Code treats those keys at those values; it does not prove the bytes the product
ships. Verdicts about the shipped document (its exact bytes and its install path)
come from the real-`sudo` T4 run of the product's own install path, not from
the helper.

**A3. Recovery trusts an unauthenticated record (residual, AAASM-6505).** The
recovery journal and the intent record live in user-writable state. Recovery
treats them as hints and acts only on a target that passes the own-document,
root-owned, not-group-or-world-writable check, and refuses when the target
digest matches neither the recorded pre-state nor the intended state (PR #2908).
AAASM-6505 (PR #2952, merged) hardens recovery against a forged `prior_record`:
recovery stops copying it back into state, and every restore prompt warns that a
process running as the same user could have forged the records. The residual
remains and is stated here: a same-uid process that writes the intent, the
backup and the install record can still cause a prompted downgrade, because
nothing user-writable can authenticate those records; the operator's answer to
the authorization prompt is the only check. Decision 4's statement that
recovery "refuses when the target digest matches neither" is true; it must not
be read as authenticating the record. The AAASM-6505 pull request states the
same residual.

The independent re-review of 2026-12-18 (`.rc8-evidence/review/adr0043-wp11-2026-12-18.md`)
found further recovery residuals, addressed in the AAASM-6505 follow-up: recovery
now asks for its privileged delete/replace to be pinned to the digest just
checked (it was unpinned), a null `owner_started` no longer skips the liveness
refusal, and the backup is read only from the work directory without following
symlinks. AAASM-6518 carries that pin on both paths: the macOS GUI authority
enforces it inside its privileged shell, and the terminal broker sends it to the
client in the elevation request (`expected_current_sha256`), which re-checks it
before the prompt and again after the operator has answered and refuses when the
target now hashes to something else (an absent target passes). A recovery client
refuses a delete or restore that arrives without the pin. On the terminal path
the re-check is an unprivileged read immediately before the fixed `sudo`
command, not a hash inside the privileged step, so the milliseconds between
that read and root's action remain unpinned. Still residual: the intent's
`backup` field is a hint, not authenticated; the restore
warning does not distinguish every downgrade; and nothing user-writable can
authenticate the records (the operator's answer to the prompt is the last gate).

**A4. Unmet and unbuilt items.** AAASM-6498 acceptance criterion 5 (real-binary
evidence in the isolated guest) is unmet: tier T3 has not been built, and no
guest evidence exists. `SIGKILL` and reboot simulation of recovery on a real
host are likewise not verified (the merged tests cover forged records and the
refuse path). Decision 3's macOS rows therefore stay `NOT_VERIFIED`, and
"A Linux guest harness is buildable now" in Consequences records a possibility,
not a deliverable.

## Technical review (2026-12-17)

Recommendation: keep Proposed; the founder may accept decisions 1, 2, 4, 5 and 7 as the
verification policy on the following evidence, with A3 and A4 stated as limits.
Acceptance of decision 3 and decision 6 (the Run B reuse rule, through A1) should
wait for the final-candidate Run B record: they rest on an observation that does
not exist yet and on the A1 scope.

- Supported by evidence: the product-side transactional recovery (decision 4)
  is merged and independently reviewed (PR #2908, review PASS on `7a6e977af`);
  bounded and observable waits (decision 5) landed with it (AAASM-6497); the
  helper's 300 s lease and 60 s reaper were measured (file removed 315 s after
  install, journal cleared; recorded in AAASM-6499 comment 32151, not
  re-measured here); the four-key
  helper runs executed with positive controls and are recorded as `qa_helper`
  authorization, never as native evidence.
- Authorship: this section and A1-A4 were written by the implementing agent. An
  independent read-only review on 2026-12-18 returned ACCEPT-WITH-CONDITIONS
  (decisions 1, 2, 4, 5, 7 as policy; 3 and 6 as stated intent until Run B and
  the final-candidate record exist); its conditions are applied above.
- Not supported by evidence yet: native GUI authorization (Run B has not been
  observed at the final candidate; A1 defines when an observation is reusable),
  any T3 guest run (A4), `SIGKILL`/reboot recovery on a real host (A4), and
  integrity of the recovery record against a forging same-uid process (A3).
- What acceptance would and would not mean: it would adopt the tier structure
  and the rules for what may be called evidence. It would not turn any
  `NOT_VERIFIED` row into a pass, and it records no exception to a security
  control.
