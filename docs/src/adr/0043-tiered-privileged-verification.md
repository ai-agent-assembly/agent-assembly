# ADR 0043: Tiered Privileged Verification and Transactional Host Mutation

- Status: Proposed (founder authorized the redesign and simplified it on 2026-12-09; this record needs independent review before it is Accepted)
- Date: 2026-12-09
- Ticket: AAASM-6499 (privileged QA automation). Related: AAASM-6493, AAASM-6497, AAASM-6498, AAASM-6500. Builds on ADR 0035 (isolation backends, for the optional guest tier); amends nothing in it.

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
   - `aasm integrations recover` and an automatic check at the next invocation
     restore from the journal. Recovery refuses when the target digest matches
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
