# Changelog

All notable changes to **AI Agent Assembly** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- **gRPC `ApprovalService.Decide` refuses agent credentials (AAASM-6554, SPE-319)** — a caller authenticated by an agent-registration credential (the governed workload) now gets `permission_denied` on `Decide`, same tenant included, and the approval stays pending; previously a same-tenant agent could approve the request gating its own action. Operators decide through the authenticated REST API (`/api/v1/approvals/{id}/approve|reject`, unchanged) and trusted in-process callers that carry no agent credential are unaffected; tenant isolation on `ListPending`/`WatchApprovals` is unchanged. **Compatibility:** a client that called gRPC `Decide` with an agent token must move to the REST API. No such caller exists in agent-assembly, the SDK repos, `cloud` or `agent-assembly-enterprise`; callers outside those repos are NOT_VERIFIED. `agent-assembly-enterprise` authenticates its gRPC plane with API keys (`ApiKeyAuth`), not agent-registration credentials, so this change does not apply to that path. Supersedes the same-tenant-allowed behaviour recorded for AAASM-3788.
- **PEM private-key redaction covers the whole block (AAASM-6553, SPE-466)** — a `-----BEGIN … PRIVATE KEY-----` finding now always spans through its `-----END …-----` marker (or to end of input when the block is unterminated), so a 20+ character final base64 line that the entropy pass missed is no longer left in the clear on redact-and-pass and audit paths; block mode was already unaffected. A key now redacts to one `[REDACTED:<kind>]` label. **Compatibility:** `conformance/vectors/credential_detection/private_keys_{rsa,ec,openssh,pgp,generic}.json` change `expected_redacted` to the single-label form (findings lists unchanged), so SDK repos that pin a `conformance/` revision see those five vectors change when they bump. The END marker must carry the same label as the BEGIN header and is matched case-insensitively, so a decoy `-----END <other>-----` ahead of the body no longer ends the span early; with no matching END the span stops at the first unescaped quote (else end of input), so a lone header cannot erase the rest of a JSON document (AAASM-6553 review follow-up). Accepted residuals, not closed: a matching END in a later string still spans the fields between (over-redaction), and a same-label decoy END, or a quote placed ahead of the body in a block with no END, can end the span early and leave the body to the entropy pass; DLP is one control among several (Core ADR 015).
- **Approval gRPC service fails closed without a caller identity; `ApprovalEvent.team_id` (AAASM-6555, SPE-340)** — `ApprovalService.WatchApprovals`, `ListPending` and `Decide` now return `unauthenticated` when a request carries neither a verified caller nor the explicit in-process `SystemCaller` marker; before, a missing caller skipped tenant filtering and streamed or listed every tenant's approvals. `WatchApprovals` filters each event on its own `team_id`, and `ApprovalEvent` gains an additive `string team_id = 7` (wire-compatible; unaffiliated approvals carry an empty value). **Compatibility:** an embedder that builds `ApprovalServiceImpl` without an auth interceptor must now inject a `VerifiedCaller` (or `SystemCaller` for trusted in-process code); the in-tree gateway already wraps the service in `auth_interceptor`. SDK repos that vendor the proto need a regeneration to read `team_id`. Cross-tenant tests for the secret and anomaly WebSocket alert handlers were added; they found no leak.
- **REST `decided_by` is the authenticated identity (AAASM-6554, SPE-319)** — `POST /api/v1/approvals/{id}/approve` and `/reject` record the authenticated caller (API-key id, JWT `sub`, or the synthetic `__bypass__` caller when auth is explicitly off) as `decided_by`. The request body's `by` is optional and is never trusted: omitted or blank records the caller, equal to the caller is accepted, any other value returns `403` and records nothing (the approval stays pending). The OpenAPI spec documents the `403` (`ProblemDetail`) and the dashboard types were regenerated. **Compatibility:** a client that sends a `by` different from its credential's identity now gets `403`; the `aasm approvals` CLI no longer sends `by`, but an already-released `aasm` binary sends `"by":"cli"` and is refused by a gateway with this change until it is upgraded.
- **PEM redaction: decoy END and stray-quote leaks closed, scan linear (AAASM-6553, SPE-466)** — after a same-label decoy `-----END …-----` mid-body, or a quote between the header and the body of an unterminated block, the span now also absorbs the base64 continuation that follows (a run totalling 16+ characters, or lines leading to a further same-label END), so a low-entropy or short body remainder is no longer left in the clear; a header with no END no longer makes the scan quadratic. Residuals that remain are stated exactly in Core ADR 015 §5.1 (a first line after a decoy END that is not pure base64, or a short run with no later END, stops absorption; a later matching END in another JSON string over-redacts; a 16+ character hash-like line directly after an END is absorbed, fail-safe).

- **Reparented governed descendants no longer run as fresh roots (AAASM-6273, J82 M2)** — a governed descendant that lost its authority channel (Node `child_process` and Python `subprocess` close descriptor 61 by default) and was then reparented (`nohup`, a backgrounded job after its parent shell exited, a daemonizer) ran as a new root above its parent's ceiling. Each governed `aasm run` now exports `AA_GOVERNED_HOP` (its own pid and start marker) to its tool; a launch with no channel and no reachable governed ancestor that carries it is refused, and a path admission is refused with `ParentHopMismatch` unless the parent-pid walk lands on the hop the marker names. The marker is never admission evidence, so it can only cause a refusal. Not closed: a deliberately scrubbed marker with a closed channel and a reparent, processes started outside the tree (`launchctl`, `systemd-run`, `cron`, `ssh`), a different uid, a Linux third-party subreaper with a scrubbed marker, a patched `aasm`, `ptrace`.

### Added

- **`aa-api-server --version` names the build commit (AAASM-6514)** — the binary now prints the same `build-sha:` / `build-identity-source:` banner as `aa-gateway` and `aa-proxy` and logs the build at startup, so a candidate-binding check can tell an installed api-server from one built at another commit. `--version`/`--help` exit before any environment-derived state is touched. **Behaviour change:** `aa-api-server` used to ignore its arguments; it now exits 2 on an unknown argument. No in-repo caller passes any (`aasm start --mode local` sets `AA_API_ADDR` only). The b1 candidate harness (J04, now 16 checks) additionally requires the installed gateway, proxy and api-server to print `build-sha: <candidate_sha>`. Follow-up, not done here: a `--version` smoke loop in `release.yml`.

- **Launch grant: proxy identity for governed launches (AAASM-6261)** — `aasm run` now has the gateway mint a short-lived launch grant for the agent it registered (`MintLaunchGrant`, `CheckActionRequest.launch_grant`) and hands it to the launch's dedicated `aa-proxy` on its stdin pipe; the proxy sends the registered triple and the grant on every network and MCP check, the gateway answers `BOUND` and audits the decision under that agent, and a governed proxy refuses an `Allow` that is not bound. The agent's registration token is never given to the proxy, and a grant is accepted only by `CheckAction`/`BatchCheck`. This is proxy identity, not connection origin: any process of the same user that reaches the proxy's loopback port is attributed to the launch, and one that obtains the grant can call `CheckAction` as the agent until it expires, which lets it burn that agent's budget and rate limits, feed its anomaly state, create approval-queue entries and write audit attributed to it. Behaviour changes: `aasm run` refuses to launch against a gateway that cannot mint a grant; a gateway restart drops grants, so a running launch is refused egress until it is started again; MCP checks move from the synthetic `aa-proxy` agent to the registered agent; benign refusals of an expired grant are audited once per agent per 30 s. Not approved for merge: an open owner decision.

- **Prebuilt macOS `aa-proxy` in release archives (AAASM-4542)** — the release workflow now builds and packages `aa-proxy` on both darwin legs, publishing `aasm-proxy-<tag>-darwin-arm64.tar.gz` and `aasm-proxy-<tag>-darwin-amd64.tar.gz` under the same `SHA256SUMS` and cosign signature as the Linux ones, so `install.sh --profile full` installs it on macOS instead of stopping with `component 'proxy' is not published`. A new archive-set gate (`scripts/release/check_release_archive_set.py`) fails a release whose os/arch legs lack any component tarball, and `check-release-completeness.sh` fails a release build list that is OS-conditional. Certificate trust is unchanged: installing the proxy never trusts its CA; on macOS that is still attempted only at proxy start, behind the System Keychain admin prompt. The Homebrew tap and GHCR still carry no macOS proxy; releases through `0.0.1-rc.7` have no macOS proxy tarball.
- **Release gate: `PUBLICATION_PENDING` / `CANDIDATE_VERIFIED` (AAASM-6419, Core ADR 0042)** — a
  `published_artifact` journey can now be recorded as verified-on-the-candidate with its
  publication-dependent checks still owed, instead of needing a blanket waiver. Pending is never
  PASS: the verdict is `CANDIDATE_VERIFIED`, the evidence checker exits 3 for it, and
  `release.yml`'s evidence gate, `release-tag-guard.sh` and `release-readiness.sh` all keep
  refusing it. No catalog entry declares `publication_checks` yet; that is a follow-up.
- **Cross-process parent-to-child authority handoff for `aasm run` (AAASM-6273, J82)** — a
  launch that carries at least one lease now hosts a supervisor for the `aasm run` processes it
  launches . A descendant is placed in the tree by the authority channel it inherits (fd 61, a datagram
  socketpair the supervisor hands each admitted hop), not from `--root-agent`, the parent-pid chain or
  a path, and receives only leases the root derived for
  it: equal or narrower scope, no later expiry, no larger limits, only delegable parent leases, and
  nothing a middle generation dropped. Revoking the root refuses later admissions below it. A
  `--root-agent` that names no ancestor in the verified chain is refused (`AncestryMismatch`); with
  no governed ancestor it is still refused as before. Roots with no lease are unchanged.
  A double-forking descendant keeps the channel and stays governed; deleting the path index or socket
  does not ungovern it; a process that holds no channel gets no authority; a supervisor that cannot be
  reached refuses the launch. Limits, stated rather than claimed: unmodified `aasm run` only (a patched
  `aasm`, or a descendant that deliberately closes fd 61 and has no governed ancestor on the path
  fallback, is not contained); the channel is not yet wired for confined backends or pid-namespace/VM
  descendants; tested `--isolation none`, same uid; Core ADR 0038 section 28/30 not satisfied. The ADR
  amendment that would allow this without the B3 gate is PROPOSED, not accepted.

## [0.0.1-rc.8] — TBD (pre-release)

> Merged since `0.0.1-rc.7`. The entries below are the ones recorded under *Unreleased*
> while rc.8 was assembled; the user-facing summary of the whole window (Agent Execution
> Runtime 2.0 foundation, first-run fixes, security fixes, known limitations) is
> [`docs/release/v0.0.1-rc.8.md`](docs/release/v0.0.1-rc.8.md). Internal-only tooling and
> dependency bumps are not itemized, per this file's existing convention.
> <!-- TODO(AAASM-6408): replace the TBD date with the tag date when the tag is cut. -->

### Fixed

- **A policy history entry whose YAML was modified is refused (AAASM-6432)** — the history directory is what a restarted server installs its policy from, and an entry's YAML was never checked against the SHA-256 its metadata records, so anyone able to write that directory as the server's user could change the post-restart policy by editing a file. `aasm policy get`, `diff` and `rollback`, and the server's start-up restore, now verify that hash and fail with an integrity error naming the directory and entry file (the server refuses to start; move that entry's `.meta.json` and `.yaml` aside to recover). Entries written by earlier release candidates hash the same way (`save` and `rollback` record the SHA-256 of exactly the stored YAML bytes), so they still verify. This detects a changed YAML only; someone who can rewrite both an entry's YAML and its metadata can still forge a consistent entry.
- **Allowed proxy traffic is now attributed to its launch in the proxy audit file (AAASM-6261)** — a connection the proxy admitted and relayed with nothing to report used to write no audit record, so the file named an agent only for what the proxy refused or changed. Every admitted request now writes an `allowed` record (new, additive `decision` value) carrying the launch's `AA_AGENT_ID`, or `agent_unattributed: true` when the proxy was started without one; the CONNECT allow event on the runtime pipeline carries the id as well. `forwarded` still means "a credential was detected and the request was forwarded anyway", so existing counts of every other decision are unchanged. The id is attribution as the launcher asserted it, not an authenticated identity, and the gateway-bound identity (`aa-proxy`) is untouched. An `allowed` record is written before the SSRF/DNS re-validation and the dial, so it can describe a connection later refused at re-validation (it records the proxy's decision, not that the upstream was reached). The file is a bounded local ring with no priority for refusals, so these records can rotate older segments out sooner (set `AA_PROXY_AUDIT_EXPORT_DIR` or watch `retention_shortfalls` on long runs); a pinned older `aa-proxy` or typed reader fails to parse `"decision":"allowed"` lines and must tolerate that. Persisted paths are uncapped in length and only pattern-shaped secrets are redacted (file mode `0600`).

### Security

- **The installer now requires a cosign signature bound to the exact release tag (AAASM-6467)** — `scripts/install-cli.sh` accepted a signature from *any* `v*` release workflow run and only warned when `cosign` or the bundle was missing. It now verifies `SHA256SUMS` against the identity `release.yml@refs/tags/<the tag being installed>` and refuses to install without `cosign` or a bundle. **Compat break:** installs need `cosign` on `PATH`; releases published before signing (no `SHA256SUMS.cosign.bundle`) can only be installed with `AASM_REQUIRE_SIGNATURE=0`, which prints a warning and falls back to the SHA-256 check.
- **`--workspace-tx` commit can no longer write outside its base through a symlink (AAASM-6412)** — if the base held a directory symlink `d -> /elsewhere`, a confined run could replace `d` with a real directory in the staged copy and the commit would create, write or delete files under `/elsewhere` with your privileges. A commit is now refused (`boundary_escape`, base untouched) when any changed path sits behind a symlinked directory in the base. `--workspace-tx-protect` also refuses selectors that could never match a changed path (`./x`, `x/`, absolute, `..`, empty) instead of silently not protecting. Found by the independent rc.8 security review.
- **`--workspace-tx` commit keeps file modes, refuses case-only renames and folds case for protected paths (AAASM-6418)** — a commit used to write files with the umask default (a `0600` file could become `0644`, an executable lost `+x`); it now keeps the base mode for modified files and the staged bits (minus setuid/setgid/sticky) for added ones, and copy-in preserves modes. A case-only rename (`a.txt` to `A.txt`) silently deleted the file on a case-insensitive volume (reproduced on APFS); any two changed paths, or an added path and an existing base entry, that collide under case/NFC-NFD folding are now refused as `boundary_escape` before anything is applied (also on Linux). The protected-path gate compares case-folded, and `--workspace-tx-protect` refuses a selector that matches an existing entry only through case folding. Folding is NFD + per-character lowercase + NFC, an approximation of full Unicode case folding; rarer fold pairs are a residual. Temp files are created owner-only and chmod'ed to the final mode. `aasm proxy` launch-time revoke check now fails closed when the kernel cannot report the control-socket peer pid.
- **Governed runtime denies `LLM_CALL` / `TOOL_RESULT` policy queries (AAASM-6259)** — in
  lease-governed mode (`AA_LEASE_POLICY` set) the runtime used to admit these two action
  types without a lease, so a client that relabelled a tool call and omitted its tool context
  was answered allow. Only `TOOL_CALL` is admitted now. No shipped SDK sends the other two
  as policy queries; ungoverned runtimes are unchanged.
- **Local state is owner-only (AAASM-6387)** — `~/.aasm`, `~/.aa` and the default audit
  directory were created `0755` and their SQLite databases (`local.db`, `audit.db`,
  `aa_gateway.db` with `-wal`/`-shm`), `budget.json` and the audit JSONL `0644`, readable by
  any local user. They are now created `0700`/`0600` whatever the umask, through one helper
  (`aa_core::private_fs`). **Behaviour change:** an *existing* default location left loose by an
  older version is tightened (group/other bits removed, never added) when you own it and it
  is not a symlink. Nothing outside those defaults is ever touched, so a group-shared
  deployment must keep its data elsewhere (`AA_GATEWAY_DB_PATH`, `AA_AUDIT_DIR`, the configured
  storage path).

### Fixed

- **`aasm policy history` / `get` / `diff` / `rollback` now see what `aasm policy apply` saved, and `rollback` changes the active policy (AAASM-6430)** — the API server kept `apply` history in a per-process temp directory while those commands read `${AA_DATA_DIR:-~/.aa}/policy-history`, so after two applies `history` printed "No policy versions found." and `rollback <version printed by apply>` failed with "version not found"; history was also lost on every server restart. In local mode the server now keeps it at `${AA_DATA_DIR:-~/.aa}/policy-history`, so the CLI and server share one store only when they run on the same host with the same `AA_DATA_DIR`/`HOME` (`aasm start` does not clear the environment, so its daemon inherits them — read from the code, not exercised on release binaries); a remote server reached with `--api-url`, or a daemon launched with a different environment, has a different store. The directory is made `0700` (including a pre-existing one) and files written from now on are `0600`; files written by earlier builds keep their mode until rewritten (the `0700` directory still shields them). Because history now outlives the process, a restarted server re-installs the newest history entry as its active policy (so what `GET /api/v1/policies/active` reports is what is enforced) and refuses to start, with an error naming the history directory and the offending entry file, if that entry cannot be read, no longer validates, or declares a non-global scope (the apply route refuses those too); to recover, move aside only that entry's `.meta.json` and `.yaml` files (the previous entry is then restored) or apply a valid policy. With an operator-set `$AA_POLICY` that policy stays the start-up policy, history is not reinstalled (a warning is logged) and the active-policy view may differ. `aasm policy rollback` takes an unambiguous hex version prefix of at least 6 characters and re-applies the stored version through the running server (`POST /api/v1/policies`); it prints "Rolled back successfully." only when the server's reply to that apply says the same version is active, and otherwise (unknown or ambiguous version, unreachable or refusing server) exits non-zero and writes nothing. Behaviour changes: a rollback is recorded as a new version applied by `api` (the original `applied_by` is not carried and it is no longer flagged as a rollback); the public `LocalDurablePaths` struct gained a `policy_history_dir` field and `LocalStateError` a `NoDurablePolicyHistoryDir` variant, which breaks out-of-tree struct literals and exhaustive matches. Not verified: a restart of the real `aasm start` daemon on release binaries, and behaviour with auth enabled.
- **A policy's `data.credential_action` now reaches the proxy `aasm run` spawns (AAASM-4595)** — the proxy read the mode only from its own environment and nothing set it, so every governed launch ran `redact_only` whatever the policy said. `aasm run` now passes the resolved policy's mode (`block`, `redact_only`, `alert_only`; `alert_and_redact` runs as `redact_only`). A policy that states none is unchanged. **Behaviour change:** a policy with `alert_only` previously ran the proxy as `redact_only` by accident; it now forwards the original body, as `alert_only` is documented to, and still does not override an independent deny. An ambient `AA_PROXY_CREDENTIAL_ACTION` no longer decides an `aasm run` launch. Under `redact_only` the proxy now also refuses (403, nothing forwarded) a body whose scrubbed text still re-scans as carrying a credential, **which includes any request body containing a JWT** (the scrubber redacts only the signature, so the header and payload survive; AWS keys and generic high-entropy tokens are still scrubbed and forwarded; `alert_only` is the opt-out; whole-token JWT redaction is tracked separately), instead of forwarding it and recording `forwarded_carrying_sensitive_value`. The proxy scrubs built-in credential patterns only, and only in the request body; scrub-and-forward of a gateway-decided `Redact` is not implemented and is denied. See the support matrix in `docs/src/policy-reference.md`. The `RedactRule.field_path` proto comment now describes what the gateway sends (`$.<kind>`), no wire change.
- **`aa-proxy` leaf certificates now carry an Authority Key Identifier (AAASM-6413)** — strict X.509 verifiers (Python 3.13+ enables strict verification by default) rejected the proxy's chain with `Missing Authority Key Identifier`, so a governed Python agent on such a version could not complete TLS through the proxy (it failed closed). Existing CAs on disk keep working.
- **`aasm agent kill` now releases the agent's durable record, and the "already registered" error names the agent by its hex id (AAASM-6416)** — `DELETE /api/v1/agents/:id` removed only the in-memory record, so the agent came back at the next boot (the registry is rehydrated from `local.db`) and its id stayed refused. It now deletes the durable row too, before dropping the in-memory record: if that delete fails the call returns 500 (now listed in the OpenAPI spec), the agent stays registered, and the kill can simply be retried. The gRPC `Deregister` reports the same failure as `internal` instead of `not_found`. The refusal itself is unchanged: a second `Register` for a live `agent_id` is still rejected. The error used to print the id as a raw byte list (`[231, 207, ...]`); it now prints the 32-hex id that `aasm agent list` shows. A running standalone `aa-gateway` keeps its own in-memory record until it restarts, so the id is freed there at the gateway's next restart (see the rc.8 release notes).
- **`install.sh` now installs `aa-gateway` and `aa-api-server` (AAASM-6414)** — the `cli`
  component extracted only `aasm` from a tarball that also carries `aa-gateway`, so
  `aasm gateway start` failed with "aa-gateway binary not found" after an install, and there
  was no `api` component for the `aa-api-server` that `aasm start --mode local` launches. `cli`
  now installs both `aasm` and `aa-gateway`; a new `api` component (in the default set and the
  `local`/`full` profiles) installs `aa-api-server`; the install manifest and `--uninstall`
  cover every binary; and all tarballs are verified before any is copied. An implicit `api` is
  skipped with a warning for older releases that publish no api tarball; `--component api` or
  a checksum mismatch fails. The `SHA256SUMS` download error no longer prints a literal `\n`.
- **`--workspace-tx` no longer stages over a half-applied base (AAASM-6305)** — an apply
  that crashed or failed part-way left its journal behind, and the next
  `aasm run --workspace-tx` over the same directory silently re-staged from the
  possibly half-written base. It now refuses to start, naming the journal. A failed apply
  is reported as `workspace_tx.refusal=apply_interrupted` (it used to read as a lock
  error) and tells you the base may be partially modified. **Not recovery:** there is no
  rollback and no `aasm workspace tx` command yet; inspect the journal, verify or restore
  the directory, then delete the named state directory to continue.
  The check only looks in the current state root (`AASM_STATE_DIR`), and also refuses while
  another process is mid-commit over the same directory.

### Known limitations

- **No cross-process attenuation in rc.8 (J82 deferred, AAASM-6273).** Founder-approved
  release-scope deferral; not a pass and not an implementation. Precisely: a launch that
  DECLARES a parent (`--root-agent`) is refused (`AncestryUnresolved`); a launch that omits it
  runs as a root with only what its own policy and leases grant, with no comparison against
  the process that launched it, and nothing detects a child launched that way (AAASM-6273). Core ADR 0038's B3 evidence gate is unchanged.

### Changed

- **`aasm start` first-run fixes (AAASM-6389)** — the daemon (`aa-api-server`) no longer
  inherits the caller's stdout/stderr, so `aasm start | head` returns; its output goes to an
  owner-only (0600) `~/.aasm/aa-api-server.log`, whose path `aasm start` prints. A daemon that
  exits at startup (for example an invalid `AASM_API_KEY`) is now detected immediately and
  reported with the tail of that log (keys redacted). A missing `aa-api-server` /
  `aa-gateway` now names the binary, where `aasm` looked and the `cargo build` command.
  The binary is resolved next to the running `aasm` first, then `$PATH`, then `~/.cargo/bin`
  (a stale `$PATH` copy no longer shadows a sibling build). Docs: source-build steps include
  `cargo build -p aa-api --bin aa-api-server` / `cargo build -p aa-gateway`, and first-run
  explains that a generated admin key is not recoverable and how to start with your own
  `AASM_API_KEY=aa_<32 hex>`.
- **BREAKING: the `aasm` CLI's built-in default API URL is now `http://localhost:7391`
  (was `http://localhost:8080`) (AAASM-6385)** — `aasm start` serves its API on 7391, so a
  bare `aasm status` reported a healthy gateway as unreachable. `aasm start` now also
  records the address it bound in `~/.aasm/gateway.url` (mode 0600, removed by `aasm stop`),
  and the default follows it only while the recorded gateway is alive, on a loopback host,
  and answers the API health signature. To keep targeting something on 8080 pass
  `--api-url http://localhost:8080` or save a context
  (`aasm context set local --api-url http://localhost:8080`); explicit flags and named contexts
  still take precedence. `aasm status` now names the URL it tried when nothing answers.
  `aasm lease init` also prints the exact command that starts a governed runtime.

- **`aasm run` wires real authority inputs into `authority_gate` (AAASM-6277,
  ADR 0038)** — `aa-policy`'s `authority.leases` grants now actually reach
  `aasm run`'s execution boundary: they are converted, validated before
  registration, and lowered into real, subject-bound `CapabilityLease`s once
  a launch has a real agent id. Three behavior changes operators should
  know about:
  - **`--root-agent` now refuses unless the claimed parent can be
    trust-resolved** — and no mechanism to do that exists yet (tracked by
    AAASM-6273). Previously, `--root-agent X` silently ran as a root launch
    (`Ancestry::Root`) with no attenuation check at all. It now refuses at
    plan time, before any gateway registration, naming
    `AncestryUnresolved` — **with or without a capability lease present**.
    If your workflow uses `--root-agent` today, it will start refusing; wait
    for AAASM-6273 (real cross-process ancestry resolution) before relying
    on declared lineage again.
  - **ADR 0038's all-or-nothing-per-domain lease rule is now live**: once a
    policy document authors *any* `authority.leases` grant,
    `authority_gate` requires every domain its own requirements name to
    carry its own covering lease — there is no partial-coverage fallback.
    A policy that already authors a lease for one domain should audit
    whether its other restricted domains (`network`, `capabilities`,
    `filesystem`, `syscalls`) now need a lease too.
  - **A new, non-fatal diagnostic** surfaces this before the gate: if a
    policy authors a lease but leaves another required domain uncovered,
    `aasm run` now prints which domain(s) are missing coverage and why the
    launch will refuse at `authority_gate` — advisory only, never a
    second enforcement path.
  - Hostname-mediated egress (an allowlisted destination resolved by name)
    now actually admits past the name-resolution gate when both the
    `network_egress` and `name_resolution` domains carry a covering lease —
    closing the limitation AAASM-6278 documented but could not close on its
    own (no production path lowered a usable grant until this ticket).

## [0.0.1-rc.7] — 2026-09-08 (pre-release)

> Merged since `0.0.1-rc.6`. The *Developer Integration
> programme* section below (Epic
> [AAASM-5272](https://lightning-dust-mite.atlassian.net/browse/AAASM-5272)) was
> the first work merged after rc.6; three further programmes merged since (execution
> isolation, trusted upstream proxy chaining, and a batch of gateway/proxy security
> fixes) are captured under their own headings further down. Internal-only tooling
> — the release-qa/release-assurance orchestration scripts, dependency bumps, and CI
> plumbing that make up a large share of the raw commit count — is intentionally not
> itemized here at the same narrative depth as product-facing changes; that's this
> file's existing convention, not an omission of anything user- or security-facing.

### Developer Integration programme (Epic AAASM-5272)

> Governing an AI *dev tool* — Claude Code, Codex, Copilot, Windsurf — as a
> first-class lifecycle rather than a one-shot launch wrapper. The whole surface
> is **off by default** and **absent from the published crate**; see *Changed*.

#### Added

- **`install` reports the ratified outcome, over DI-API 5** (AAASM-5674) — the
  runtime now *states* whether an apply modified the host, so `aasm
  integrations install` answers *did the world change?* alongside `repair` and
  `remove` (AAASM-5499). `ApplyView` gains an optional `ApplyOutcomeView`
  (`proto/devint.proto`, field 7) and `DI_API_MAX_SUPPORTED` becomes **5**
  (`DI_API_APPLY_OUTCOME_SINCE`); like v3 and v4 it adds **no verb**, so a
  v1–v4 peer keeps the whole verb space and is never sent the new field.
  **Deliberately not a `bool`.** proto3 gives a scalar no presence, so a `bool
  mutated` would decode to `false` for every runtime older than the field,
  `false` means "nothing was modified", and that is a **success claim** — every
  pre-v5 runtime would have silently announced `unchanged` for every install it
  ever performed. The field is an enum inside a message instead, preserving five
  states — `changed`, `unchanged`, `failed`, `unsupported`, and *unspecified /
  not reported* — with the zero value being the non-committal one. A client may
  consume it only on a connection that negotiated v5 or newer; below that the
  answer is **not reported**, never `unchanged`. `aasm` reports `"outcome":
  null` with an `outcome_unknown` string naming the reason, and still exits `0`
  because the apply itself succeeded — which is exactly why the exit code
  cannot answer this question. Nothing is inferred from the receipt id (reused
  across a no-op reapply), from `applied_at_unix_secs` (second-granularity and
  cross-process), from a status read before the apply, or from the exit code.
  **Source break for out-of-tree implementors:**
  `IntegrationLifecycle::apply` now returns `AppliedIntegration { receipt,
  mutation }`. Documented at `docs/src/devtools/developer-integration-api.md`,
  `docs/src/cli/integrations.md`, ADR 0030 §5.4b and `docs/src/compatibility.md`.
- **`changed`/`unchanged`/`refused`/`failed` outcome on `aasm integrations`**
  (AAASM-5499) — the ratified public contract for telling a no-op from a
  mutation. The exit code answers *did the command succeed?*; a new, separately
  reported **outcome** answers *did the world change?*. **No exit code was
  minted**: a legitimate no-op is a successful idempotent outcome and still
  exits `0`, which is why the distinction had to live somewhere else — `aasm
  integrations repair X && echo repaired` printing "repaired" for a tool that
  was never installed (AAASM-5455) is what overloading one code with both
  questions cost. `repair` and `remove` now report `changed` or `unchanged` on
  the result's first line and as `outcome` in `--output json` / `--output
  yaml`; refusals and failures name `refused` or `failed` on stderr beside
  their existing exit code, and stdout stays empty there so a QA harness has no
  result to record from a run that refused (AAASM-5628). `--dry-run` reports
  `null` rather than guessing, except against a tool with no integration at
  all, whose end state is settled before any plan is previewed. The two ad-hoc
  markers this replaces — `repair`'s `nothing_to_repair` (AAASM-5455) and
  `remove`'s `plan_id: null` (AAASM-5629) — are unchanged in JSON and now set
  by the same constructor call as the outcome, so they cannot contradict it.
  `install` joined the contract in AAASM-5674 below, which is what the wire
  change it needed cost. Documented at `docs/src/cli/integrations.md` and in
  `aasm integrations --help`.
- **`aasm integrations` lifecycle** (AAASM-5280) — seven subcommands (`list`,
  `plan`, `install`, `status`, `verify`, `repair`, `remove`) covering the whole
  journey for an AI dev tool, with an **eleven-value exit-code vocabulary** so a
  wrapper branches on the code rather than on stderr prose (`2` is left to
  `clap`). The CLI is a *client only*: it holds no per-tool knowledge, performs
  no mutation of its own, and never derives a protection state locally.
  Mutating verbs preview the material changes first and refuse to proceed
  without a terminal or `--yes`. Documented at `docs/src/cli/integrations.md`.
- **Developer Integration API (DI-API)** (AAASM-5279) — a second Unix-domain
  socket (`~/.aa/run/devint.sock`, `0700` dir / `0600` socket) and wire schema
  `proto/devint.proto` (`assembly.devint.v1`) carrying the lifecycle verbs. It
  is **opt-in and off by default**: `AA_DEVINT_ENABLED` is read at runtime
  startup and nothing binds the socket without it. It carries no policy
  decisions and no agent-action traffic — those stay on the SDK fast path, on a
  different socket with a different verb space.
- **Capability and protection-state model** (AAASM-5277, ADR 0030) —
  `DevToolIntegration` replaces the all-or-nothing `DevToolAdapter` with a
  declared `IntegrationCapability` set plus optional mechanism surfaces, so a
  tool without MCP or without a launch command implements nothing instead of a
  misleading no-op. Undeclared capabilities are **absent**, never supported, and
  `capability_conformance` makes "declared but not implemented" a test failure.
  Protection state is **derived from evidence on every read**, never set:
  `NotInstalled` → `DetectedNotIntegrated` → `PartiallyIntegrated` →
  `Integrated` → `GatewayProtected` → `HostEnforced`, with `Drifted`,
  `Degraded` and `Incompatible` overriding. Missing evidence lowers the reported
  state and never raises it. `LegacyAdapterShim` bridges unmigrated adapters and
  caps them at `Integrated`.
- **Receipts, drift detection and rollback** (AAASM-5278) — every applied plan
  writes a receipt under `${AASM_STATE_DIR:-~/.aasm}/integrations/` (`0700`
  directory, `0600` files, modes re-asserted on every load). Removal is derived
  from the receipt rather than re-derived from current host state, and anything
  that cannot be undone is declared as a residual action rather than silently
  left behind. **Restore is semantics-exact, not byte-exact**: the settings
  document is reserialised, so non-canonical formatting in a user's file is not
  reproduced verbatim.
- **Probe adjudication** (AAASM-5300) — `AdjudicatingProbe` marks its request
  with a random 32-hex correlation id in `x-agent-assembly-probe`; the proxy
  reads that id back on the request it resolved to forward, re-inspects the
  bytes, and answers on the same connection with what it decided. A client on
  the near side of the proxy cannot see the forwarded body, so `verify` reports
  only what the proxy adjudicated and never guesses. `verify` exits `0` only
  when the protected path was **exercised** and the outcome was protective;
  exit `6` means *not measured*, never *measured and failed*.
- **Claude Code integration** (AAASM-5281) — the first adapter fully migrated to
  the lifecycle. An install applies managed settings (four AASM-owned keys, every
  other key untouched), an AASM-owned proxy CA PEM, **`NODE_EXTRA_CA_CERTS`**
  for every governed launch — without which the interception handshake fails and
  nothing is inspected — proxy routing, and a side-channel scope covering
  Claude Code's telemetry and registry calls, not just `/v1/messages`. Detected
  bypasses (`bypassPermissions`, `ANTHROPIC_BASE_URL` /
  `CLAUDE_CODE_API_BASE_URL`, `CLAUDE_CODE_USE_BEDROCK` / `_VERTEX`,
  `NODE_TLS_REJECT_UNAUTHORIZED`) lower the reported level; undetectable ones are
  stated in every plan rather than left to be inferred from silence.
- **Thin reference client** (AAASM-5282) — `examples/aa-devint-reference-client`,
  a TypeScript DI-API client with socket discovery, capability-token handling and
  the full verb set, demonstrating that the surface is implementable by a plugin
  author with no access to core internals. It deliberately does **not** enrol:
  issuing a token stays an explicit, user-visible step owned by the operator CLI,
  because a client that could mint its own credential would make enrolment a
  formality (`src/credential.ts`).
- **Claude Code lifecycle conformance suite** (AAASM-5283) — an end-to-end suite
  in `aa-integration-tests` with its own harness, probe and proxy fixtures,
  exercising the lifecycle against the real adapter.
- **Developer Integration documentation** (AAASM-5273 / 5275 / 5284) — ADR 0030
  (boundaries and local trust model), the product capability brief, onboarding
  walkthrough, protection-levels reference, the limitations-and-known-bypasses
  page, and the DI-API and CLI references.
- **Runtime provenance on the DI-API handshake — DI-API v4** (AAASM-5628,
  ADR 0030 §5.4a) — `HelloAck` now carries a `RuntimeProvenance`
  (`core_version`, `build_sha`, `build_id_source`, `pid`, `executable_path`,
  `executable_present`, `source_path`, `started_at_unix_secs`), so a client
  knows *which build* answered before it records anything. A reachable socket
  was never evidence that the right thing answered: a runtime from another
  checkout served an entire QA campaign, and a runtime whose worktree had been
  deleted reported a healthy Claude Code as `not_installed`.

  The client comparison is **three-state** — `Match`, `Mismatch`,
  `Unverifiable` — and two `unknown` identities are `Unverifiable`, never a
  match: absence of provenance on both peers proves only that both are unknown.
  An identity counts only when `build_id_source` names a real mechanism
  (`injected`, `checkout`, `packaged`). `pid`, executable name, executable path,
  DI-API version and package version are **not** proof of identical build
  content and cannot upgrade a verdict.

  Two new exit codes: **`10` `runtime_unverified`** when the runtime was shown
  *not* to be this build (a different commit, a deleted executable, or more than
  one listening) — refused by every command; and **`11`
  `runtime_unverifiable`** when its identity could be neither confirmed nor
  refuted — refused by `install`, `verify`, `repair` and `remove`, while `list`,
  `plan` and `status` answer and report the standing on stderr and in
  `--output json`. `Unverifiable` is never rendered as verified, on any surface
  or in JSON. `--allow-unverified-runtime` downgrades the refusal to a warning
  for a deliberately mixed installation without changing what is reported.

  v4 adds **no verb**, so a v1–v3 peer is `SUPPORTED` rather than `DEGRADED` and
  keeps every verb it had; a peer too old to state provenance is told which
  version could not answer, and nothing is invented in the field's place.

#### Changed

- **`aasm integrations` is stripped from the published crate** (AAASM-5309) —
  it joins `aasm run` and `aasm tools` in the `devtool` region removed by
  `.ci/strip-for-publish.sh`. The strip is not cosmetic: the published
  `aa-runtime` never binds the DI-API socket, so the command would have nothing
  to connect to. The strip runs in the `publish-crates` job only, so all three
  exist in a source build, in the GitHub Release tarballs and in a Homebrew
  install, and not in `cargo install aasm`. A published-surface coherence gate
  now runs on PRs.
- **Dev-tool adapters reconciled onto one contract** (AAASM-5274) — one adapter
  per tool, with mechanisms a tool cannot use declared `Unsupported` with a
  reason at plan time instead of failing at run time.
- **Adapters depend on `aa-devtool-contract`, never on `aa-core`** — the
  capability-restricted facade now re-exports the lifecycle contract as well as
  the legacy adapter surface. Every `aa-devtool-*` crate and the facade itself
  are `publish = false`, so out-of-tree adapters are supported **as a source
  crate consumed by a build of AASM** (ADR 0030 §6.3), not as a crates.io
  dependency. `docs/src/devtools/plugins.md` was rewritten accordingly and now
  renders as part of the book.

#### Security

- **Administrator-managed settings write** (AAASM-5298) — the **only**
  privileged, root-owned write the product performs. macOS only, **off by
  default**, and reachable solely through the explicit
  `--install-managed-settings` opt-in; `--scope managed` on its own is refused
  because it says nothing about administrator authorization. It elevates for the
  single file placement and nothing else — `aasm` never runs as root, and no
  other plan step asks for authorization. The plan discloses the exact path, the
  exact content and its SHA-256, the diff, any conflict, and the backup and
  rollback behaviour before consent is requested. It refuses to replace a
  managed-settings file Agent Assembly did not write, fails immediately without a
  terminal rather than waiting for credentials, and rolls the write back if the
  read-back does not match rather than trusting the authorization mechanism's
  word. This is the only route to `Host Enforced` — which means *"the managed
  policy is installed at the OS-managed path, owned as expected and not writable
  by you"*, and **not** *"this bypass has been demonstrated to fail"*: the
  enforcement half of AAASM-5276 condition C6 remains unmeasured on every host,
  and is tracked by AAASM-5308.
- **Adjudication is the only thing that can claim protection** —
  `GatewayProtected` requires adjudicated **exercised** evidence. Read-back of a
  configuration file justifies at most `Integrated`; `ModelPathInterception` is
  the sole mechanism whose evidence can justify `GatewayProtected`, because the
  AAASM-5276 spike measured base-URL redirection (`ModelGatewayBaseUrl`)
  delivering a raw synthetic secret to the provider with no AASM component
  anywhere in the path. `observe_only` is never rendered as protection.
- **Redaction and disclosure boundaries** — no DI-API response type has a field
  able to hold a rendered settings body, an environment-variable value, a policy
  document or a credential, so neither the human nor the `--output json`
  rendering can leak one; a policy is named by reference (id, display name,
  digest), never carried. The verification probe uses a **synthetic** secret
  chosen by the adapter and run by the service — no real credential is read, sent
  or printed.
- **DI-API authentication is two-layer and fails closed** — a `0700` directory,
  a `0600` socket and a peer-credential UID check, plus a per-client capability
  token written `0600`. A token file readable by more than its owner is
  **refused rather than used**, so a filesystem mistake cannot become a silent
  authentication downgrade. There is no anonymous tier and no loopback-TCP
  option.
- **Known bypasses are published as measured versus believed** — three
  demonstrated by the AAASM-5276 harness and eleven inferred but not measured,
  kept as two separate lists so a reader can tell a measurement from a documented
  belief. Neither list is asserted to be exhaustive: "no finding" is not "no
  bypass".

### Execution isolation programme (`aa-isolation*`)

> A new, backend-neutral execution-isolation layer for `aasm run`: the CLI can
> confine a governed launch's descendant processes instead of only intercepting
> their network calls. Three backends ship, each reached only when the host
> actually supports it — an absent backend is reported absent, never silently
> upgraded to a stronger one.
>
> Corrected 2026-10-11 (AAASM-6301): the macOS VM backend is Experimental; guest kernel/rootfs are operator-supplied and not shipped, no CI lane. (The sentence above is the original rc.7 wording, kept for the record.)

#### Added

- **Backend-neutral execution isolation contract** (AAASM-5704, AAASM-5707) — a
  capability-requirements model that lowers AASM policy into concrete execution
  constraints (filesystem scope, network reachability, process confinement) with
  explicit policy gaps named rather than assumed satisfied.
- **Linux `sandlock` backend** (AAASM-5708, AAASM-5709, AAASM-5712) — the first
  isolation backend, built on Landlock, gated on measured denials rather than
  configuration alone; ships with an adversarial process-boundary conformance
  suite and descendant-confinement / minimized-ambient-authority enforcement at
  launch.
- **AASM-native Linux backend** (AAASM-5802, AAASM-5803, AAASM-5804, AAASM-5805) —
  a second Linux backend adding seccomp syscall enforcement and `/proc` scoping so
  a delegated child's environment becomes a real credential boundary, with its own
  adversarial suite and three-arm (unconfined / sandlock / native) benchmark.
- **macOS VM backend (Experimental)** (AAASM-5812, AAASM-5813, AAASM-5814, AAASM-5837) — (corrected
  in place 2026-10-11, AAASM-6301: the label and the next sentence are new, and the original verb was
  softened to "includes") the guest kernel and rootfs are operator-supplied (not shipped) and no CI lane exercises it;
  maturity is Experimental, not a statement about capability or availability. Boots a
  real Linux guest via `Virtualization.framework` (virtiofs + vsock transport,
  Landlock-capable guest kernel) and runs `aa-isolation-launch` unmodified inside
  it; includes a host↔guest launch protocol, guest licensing/adversarial
  coverage, and an informational cold-start benchmark. This backend measures
  rather than assumes its own capability — AAASM-5813 adds a real capability
  probe instead of inferring support from configuration.
- **`aasm run` isolation wiring** (AAASM-5705, AAASM-5706, AAASM-5710, AAASM-5711,
  AAASM-5808) — `aasm run` gains an `--isolation` selector including a
  capability-aware `auto` mode, and reports *requested versus achieved* isolation
  rather than silently downgrading.

#### Fixed

- **`terminal_exec` allow collapsing to a whole-domain deny** (AAASM-5816).
- **Cross-process detached/re-parented descendant scenario** made real and
  un-ignored (AAASM-6041, AAASM-5849).
- **`can_observe()`'s doc claim corrected** to match its actual behavior
  (AAASM-6040).

#### Security

- **Credential exposure refused in confinement argv** (AAASM-5940, Linux
  `sandlock` backend) — a confined launch can no longer leak a credential via its
  own process argv.
- **Cwd-relative `$PATH` entries rejected in launcher lookups** (AAASM-5979) — a
  launcher resolving a binary via a relative `$PATH` entry could be tricked into
  running an attacker-planted binary from the current directory; entries are now
  refused rather than silently resolved.

### Trusted upstream proxy chaining (ADR 0036)

> Lets `aa-proxy` sit in front of an *enterprise's own* upstream proxy instead of
> requiring direct egress, while keeping every existing interception/redaction
> guarantee.

#### Added

- **Core dial path + managed routing** (AAASM-5851, AAASM-5922) — `aa-proxy` can
  chain through a declared, trusted upstream proxy endpoint per ADR 0036, with
  `aasm run` warning when a governed launch overrides an ambient proxy
  (AAASM-5897) rather than silently losing coverage.
- **Per-launch dedicated proxy** (AAASM-5859, AAASM-5860, AAASM-5861, AAASM-5862,
  AAASM-5863) — each `aasm run` now gets its own proxy instance (own audit path,
  ready-file directory, shared CA directory) instead of sharing ambient state
  across launches, wired via a `ProxyGuard` that spawns, waits for readiness, and
  tears down gracefully.
- **Provider-aware credential auth-header injection** (AAASM-5926) — the proxy can
  inject a provider's own auth header for a chained upstream without the agent
  process ever holding that credential.
- **Codex CA-trust support** (AAASM-5856) — Codex joins Claude Code on the
  managed-CA-trust path.

#### Security

- **Full negative-control matrix for enterprise proxy chaining** (AAASM-5924) —
  the chaining path is covered by adversarial tests, not just the happy path,
  plus a Release Assurance golden journey.
- **Ambient proxy-routing env sanitized; enterprise-route install flags locked
  down** (AAASM-5923, ADR 0036).
- **CA cert/key persistence made atomic and lock-safe** (AAASM-5928) — a crash or
  concurrent launch during CA-material persistence could previously leave a
  torn/partial file.
- **`serverAuth` EKU set on minted MitM leaf certs** (AAASM-5931) — MitM'd
  connections now present a certificate whose extended key usage matches what a
  strict TLS client expects.
- **macOS System Keychain CA install made conditional** (AAASM-5978) —
  `AA_PROXY_SYSTEM_TRUST_INSTALL=never` opts a managed launch (e.g. one that
  already trusts the CA via `NODE_EXTRA_CA_CERTS`) out of the admin-authorization
  prompt instead of always requiring it.
- **Chunked and close-delimited MCP response bodies decoded** (AAASM-5645) — a
  response using either transfer encoding was previously not fully captured for
  interception/redaction.

### Sensitive-data analytics and audit correlation

#### Added

- **Sensitive-data analytics and drill-down** (AAASM-5359 API, AAASM-5360
  dashboard) — operator-facing endpoints and dashboard views over what the
  redaction pipeline has caught, not just that it ran.
- **Dashboard secret alerts correlated to their proxy redaction event**
  (AAASM-5871, AAASM-5905, AAASM-5293) — an alert on the dashboard now links back
  to the specific proxy-side redaction record that produced it.
- **`ApprovalStore` / `ApprovalQueue`, SQLite-backed** (AAASM-5657) — pending
  approvals are now persisted (gateway + API wired to a shared SQLite store)
  instead of living only in memory.

#### Security

- **SDK-audit `decision_id` correlation** (AAASM-5002) — an audit record can now
  be tied back to the exact policy decision that produced it, across
  `aa-gateway`, `aa-core`, `aa-cli` and the proto wire format.
- **Audit backpressure loss distinguished from tampering** (AAASM-5626) — a
  dropped-under-load audit record is no longer indistinguishable from a tampered
  one.
- **Two more audit producers' gap-vs-tamper bug fixed** (AAASM-6020) — the same
  class of bug AAASM-5626 fixed, found on two additional producers.

### Gateway, proxy and CLI security fixes

> Fail-closed and non-loopback-bind fixes found and closed this cycle, listed
> individually because each closes a real gap rather than hardening something
> already safe.

#### Fixed

- **`aa-runtime` refuses an unauthenticated non-loopback metrics bind**
  (AAASM-5985).
- **`aa-cli`/`aa-api` refuse an unauthenticated non-loopback bind**, with an
  explicit `--host` override for the operator who wants one (AAASM-6056).
- **`aa-gateway` refuses a non-loopback local-mode bind** without an explicit
  opt-in (AAASM-5011).
- **`aa-gateway` stops logging the full webhook URL at `INFO`** on every startup
  (AAASM-5973) — a webhook URL commonly carries an embedded credential/token.
- **Agent-registry tenant scoping made a type-level property** (AAASM-5648) — a
  tenant boundary that was previously only enforced by convention is now
  enforced by the type system.
- **`CheckAction` returns `Pending` immediately** instead of blocking for the
  full approval hold (AAASM-4986) — a caller waiting on an approval decision no
  longer appears hung.
- **Retention-policy semantics disagreement fixed** across `aa-gateway`,
  `aa-core` and `aa-api` (AAASM-5774) — the three components had drifted to
  different interpretations of the same retention setting.
- **`aa-gateway`/`aa-runtime` emit degradation on budget/eBPF-policy load
  failure** (AAASM-5647) instead of silently running unconstrained.
- **Policy hot-reload gains an operator-observable confirmation** (AAASM-5005) —
  a policy file edit picked up by the gateway now logs the reloaded policy's name
  and version; previously the swap was completely silent. Related reconciler
  correctness fixes: comparing against the live slot instead of a private
  baseline (AAASM-6052), a backing poll for the policy watcher (AAASM-5382), and
  a `Drop` that no longer blocks on the poll interval (AAASM-6033).
- **`aa-gateway` fails boot loudly on a stale sensitive-data table shape**
  (AAASM-5788) instead of starting in a degraded, unstated state.
- **Team/org scoping fixes on the topology API** (AAASM-5202, AAASM-5201,
  AAASM-5204) — `get_team`, `cross_team` and `build_policy_chain` no longer treat
  a blank team id as a real team or ignore an explicit `org_id` filter.

## [0.0.1-rc.6] — 2026-07-16 (pre-release)

> **Not for production use.** Sixth **release candidate** in the v0.0.1 series
> (patch on the `rc` channel). A **test-quality + tooling-hardening** cut:
> dashboard test/quality fixes clearing the outstanding SonarCloud findings,
> a `DOCS_RS` guard so the eBPF crate builds on docs.rs, a handful of
> correctness/authz fixes in the API and CLI surface, and release-process /
> CI-docs improvements. No API, ABI, or wire-protocol stability commitment at
> `0.x.y`; `protocol/v1` unchanged.

### Added

- **`/health` alias endpoint** (`aa-api`) — a `/health` route returning the same
  health JSON as the existing health endpoint, for probes that expect that path.

### Fixed

- **`aasm run` accepts the tool ids `aasm integrations list` prints**
  (AAASM-5503) — the two commands named the same four tools with disjoint
  vocabularies, so copying an id off the discovery surface failed on the
  execution surface for three of the four (`aasm run claude-code` →
  `error: unknown tool: claude-code`). Both spellings now resolve to the same
  tool; the canonical short ids (`claude`, `codex`, `copilot`, `windsurf`) are
  unchanged, so no working invocation changes. The refusal for a genuine typo
  now lists both spellings.
- **Tenant ownership enforced in `register_op`** (`aa-api`) — the op-registration
  path now rejects cross-tenant registration instead of trusting the request's
  tenant, closing a cross-tenant authorization gap (regression test added).
- **`OpsRegistry::register` preserves an existing op** (`aa-gateway`) — registering
  a name that already exists no longer clobbers the prior op.
- **`aa-cli` sends the `Authorization` header on audit/logs requests** — the audit
  and logs subcommands now attach the auth header so they work against an
  authenticated gateway.
- **`aa-ebpf` skips its probe subprocess build under `DOCS_RS`** (AAASM-4715) —
  the read-only docs.rs sandbox cannot run the probe build step, so it is skipped
  when `DOCS_RS` is set, unbreaking the docs.rs build.
- **Dashboard test-quality / SonarCloud fixes** (AAASM-4694) — parameterized the
  `ApprovalAnalyticsPanel`, `FilterBar`, and `FleetHealthPanel` tests (S5976),
  keyed heatmap cells by date rather than index (S6479), named a `useState` setter
  symmetrically (S6754), switched base64url decoding to `replaceAll` (S7781), and
  used `Set.has` for JWT scope validation (S7776).
- **Docs link fixes** — repointed the README architecture/CLI/dashboard links and
  fixed dead introduction/architecture `README.html` links after the docs reorg;
  corrected the `McpDecision::Redact` doc to match the proxy-scanner redaction.

### Changed

- **Release-process & CI-docs improvements** (AAASM-4670 / 4671 / 4674 / 4679 /
  4724) — unified branch naming onto the 3-part `<release-or-phase>/<ticket>/<short_summary>`
  scheme, added a DCO sign-off checkbox to the PR template and a no-ticket
  community contribution path, added an internal README doc-link check in CI,
  reminded `release-tag-cut` to advance the Jira Fix Version ladder, and extended
  `release-docs-sync` to cover the README maturity/version string.
- Dependency bumps: `clap`, `which`, `regex`, `redis`, `toml`,
  `SonarSource/sonarqube-scan-action`, and `actions/setup-node`.
- Workspace version bumped `0.0.1-rc.5` → `0.0.1-rc.6` (all crates inherit via
  `version.workspace = true`; `Cargo.lock` + `sonar.projectVersion` realigned).

## [0.0.1-rc.5] — 2026-07-14 (pre-release)

> **Not for production use.** Fifth **release candidate** in the v0.0.1 series
> (patch on the `rc` channel). A **dashboard-embedding + onboarding-docs** cut:
> the dashboard SPA is now compiled into the `aa-api` binary so local serving no
> longer 404s, `aasm` fails loudly on a missing API key before it claims to be
> serving, and the mdBook docs gain a tabs widget with tabbed, anchor-stable
> installation instructions. No API, ABI, or wire-protocol stability commitment
> at `0.x.y`; `protocol/v1` unchanged.

### Added

- **Embedded dashboard SPA** (AAASM-4517) — the built dashboard is embedded into
  the `aa-api` binary at compile time via a `build.rs` + `include_dir!`, so a
  locally-served gateway ships its UI in-process instead of returning a 404 for
  the dashboard route (the rc.4 dashboard-404 regression).
- **mdBook tabs widget** (AAASM-4566) — a reusable tabbed-content widget for the
  docs site, used to present per-platform / per-tool instructions side by side.
- **Tabbed installation instructions** (AAASM-4567) — `installation.md` reworked
  onto the new tabs widget, with stable per-tab anchors (AAASM-4573 / 4574) so
  deep links to a specific install method survive re-rendering.
- **Homebrew tap via `versions.rb` generator** (AAASM-4520) — the tap formula is
  now produced by a `versions.rb` generator rather than hand-maintained.

### Fixed

- **API-key validated before the serving banner** (AAASM-4572) — `aasm` now
  validates `AASM_API_KEY` up front and fails loudly on a missing/invalid key
  instead of printing a "serving" banner it cannot honor.

### Changed

- Dependency bumps: `rustls`, `tokio-tungstenite`, `uuid`, `open`,
  `EmbarkStudios/cargo-deny-action`, and `softprops/action-gh-release`.
- Workspace version bumped `0.0.1-rc.4` → `0.0.1-rc.5` (all crates inherit via
  `version.workspace = true`; `Cargo.lock` + `sonar.projectVersion` realigned).

## [0.0.1-rc.4] — 2026-07-12 (pre-release)

> **Not for production use.** Fourth **release candidate** in the v0.0.1 series
> (patch on the `rc` channel). Primarily a **release-artifact completeness** cut
> — the `aa-api-server` binary and the `aa-gateway` container image are now part
> of the published release set — folded together with the accumulated
> security-hardening sweeps and the local-mode gRPC registration surface merged
> since `rc.3`. No API, ABI, or wire-protocol stability commitment at `0.x.y`;
> `protocol/v1` unchanged.

### Added

- **Local-mode gRPC agent registration** (AAASM-4447) — `aa-api` now serves the
  gRPC `AgentLifecycleService` on loopback in local mode, backed by a durable
  SQLite registry, so an SDK-registered agent is visible over REST without a
  full gateway. Covered by new conformance registration-surface contract tests.
- **Analytics API + dashboard** (AAASM-4131 / 4138 / 4142 / 4155 / 4158) — seven
  `/api/v1/analytics/*` endpoints (KPIs, cost-breakdown, action-volume,
  tool-usage, approvals, policy-effectiveness, fleet-health) with the dashboard
  Analytics/Costs pages wired to live data, per-panel error isolation, and
  server-side windowed audit reads.
- **`aa-gateway` container image** (AAASM-4480) — distroless `cargo-chef`
  Dockerfile, built on PR validation and published to GHCR on tag.
- **`file_delete` capability governance** (Epic AAASM-4092) — `FileMode::Delete`
  → `Capability::FileDelete`, an allow-write-deny-delete policy example, and
  RBAC-gated mutating dashboard controls.

### Fixed

- **Release-artifact completeness** (the rc.4 driver) — `aa-api-server` is now
  built (`-p aa-api`), verified, and packaged into the `api` component tarball;
  the `components.json` glob includes `aasm-api` (AAASM-4449). A
  release-artifact completeness gate script now runs on PRs (AAASM-4456).
- **Hardcoded error messages** (AAASM-4457) — `aasm start` / `observe` and the
  copilot launch path now name the real `aasm` binary and the actual config
  paths in their error output instead of stale placeholders.
- Dashboard chart/analytics guards against non-finite values, invalid dates, and
  out-of-range time domains; accessibility fixes on scrim/modal elements.

### Security

- **`tools: "*"` wildcard** now honored across all three tool stages (allow /
  rate-limit / approval) on both the single-file and cascade paths (Epics
  AAASM-4149 / 4163) — previously fail-open.
- **Rate-limit bypass fixes** — anonymous shared-bucket path (AAASM-4190),
  multiple-policy application, and per-tenant bucket keying (AAASM-4171 / 4173).
- **Policy loader fails closed** on unknown top-level and nested section keys
  (AAASM-4189 / 4330).
- **Budget fail-closed** — conservative fallback price for unknown LLM models,
  org/team tier caps and ancestor monthly cap enforced in preflight, negative
  raw spend clamped at the accrual boundary, `prompt_tokens<=0` floored
  (Epic AAASM-4092).
- **Cascade allow-list** fails closed when the merged allow-list is empty; the
  capability stage is now enforced on the primary and single-file paths
  (AAASM-4120 / 4123).
- **Panic-DoS hardening** — agent-id parsing uses `hex::decode` (AAASM-4149 /
  4150); gRPC `max_decoding_message_size` set; MitM root CA constrained with
  X.509 NameConstraints.
- **Credential scanner** detects `gho_` / `ghu_` / `ghr_` / `github_pat_` /
  `xapp-` / `xoxr-` / `ASIA` prefixes with redaction; overlapping-finding span
  dedupe.
- **Proxy** decompresses-then-scans (or withholds) request and MCP response
  bodies by `Content-Encoding`; credential-DLP runs on all MitM'd request bodies.
- **Self-registration downgrade** of `enforcement_mode` ignored (AAASM-4121);
  agent-scoped controls bound to the token-derived id.
- **Dashboard auth** moved from `localStorage` to `sessionStorage` via a
  `tokenStorage` helper; identity claim rendered (not the raw token); strict
  Content-Security-Policy; legacy token purged on logout.

### Changed

- Docs repointed at the canonical `docs.agent-assembly.com` host; generated
  docs-metadata snippets with a CI drift check; repo-URL references updated
  after the org prefix rename.
- Dependency bumps: `ed25519-dalek` 3 (major), `reqwest` 0.13 (major),
  `crossbeam-epoch` 0.9.20 (RUSTSEC-2024-0587), plus in-range workspace and
  dashboard updates.
- Workspace version bumped `0.0.1-rc.3` → `0.0.1-rc.4` (all crates inherit via
  `version.workspace = true`; `Cargo.lock` + `sonar.projectVersion` realigned).

## [0.0.1-rc.3] — 2026-07-03 (pre-release)

> **Not for production use.** Third **release candidate** in the v0.0.1 series
> (patch on the `rc` channel). A large security-hardening cut; no API, ABI, or
> wire-protocol stability commitment at `0.x.y`. `protocol/v1` unchanged.

### Security

- **Epic AAASM-3913** (1 High / 7 Med / 4 Low) — invalidation-subscribe caller
  binding, dashboard REST-poll terminal sanitization, eBPF descendant-confinement
  (fork/exec propagation), storage tenant-isolation, SDK fail-open hardening.
- **Epic AAASM-3979** (2 High / 13 Med / 4 Low) — WebSocket event/alert streams
  now tenant-isolated (fail-closed per-frame gate); tool-scoped policies now
  actually evaluated (were dead-loaded); atomic budget reserve (TOCTOU); gateway
  RPC deadline → fail-closed Deny; proxy host-canonicalization + plaintext DLP
  refusal; email-scanner linearization; sandbox table/epoch caps; op-control NATS
  boot posture; SDK codec caps + `resolve_decision` → Deny.
- **Epic AAASM-4010** (1 High / 6 Med / 5 Low) — eBPF Layer 3 wired to the
  privileged loaderd (was dormant in prod; validated on a real kernel); file-io
  attach-list completed; node/python/go SDK enforce fail-closed parity; LangChain
  co-install governance bypass fixed; aa-sandbox memory/table/instance count caps;
  release-job GitHub Environment protection; npm OIDC Trusted Publishing; aa-api
  `parse_agent_id` panic-DoS; tenancy-posture guard; supply-chain CI hardening.
- **Follow-ups AAASM-4031/4032/4033/4034** — is_sensitive propagated to the audit
  event; `TenancyMode` wired from config + tenanted registration invariant;
  runtime→loaderd orchestration e2e (real-kernel validated); langchain-installed
  `__getattr__` contract test.
- **Epic AAASM-3898** — aa-auth crate extraction (leaf crate; gateway guards
  `/admin/status`; zero-config bypass-default preserved).

### Release security posture

Stage-0 `/release-security-gate` (patch tier) **PASS** — see
[`docs/release/security-signoff/v0.0.1-rc.3.md`](docs/release/security-signoff/v0.0.1-rc.3.md).
`cargo deny check advisories` ok; 0 open CodeQL / Dependabot; no unaddressed
Critical/High (every sweep High fixed + adversarially re-verified). Residual items
are deployment-config (GitHub Environments / npmjs Trusted-Publisher) and tracked
out-of-scope follow-ups.

### Changed

- Workspace version bumped `0.0.1-rc.2` → `0.0.1-rc.3` (all crates inherit via
  `version.workspace = true`; `Cargo.lock` + `sonar.projectVersion` realigned).

## [0.0.1-rc.2] — 2026-06-27 (pre-release)

> **Not for production use.** Second **release candidate** in the v0.0.1 series
> (patch on the `rc` channel). Security-hardening + test-coverage + docs; no API,
> ABI, or wire-protocol stability commitment at `0.x.y`.

### Security

- **AAASM-3788** — gRPC per-RPC auth + mTLS scaffold on the agent plane
  (fail-closed interceptor; approval decisions bound to the authenticated caller);
  closes the unauthenticated-gateway gap (AAASM-3416).
- **AAASM-3790 / 3824 / 3825** — REST cross-tenant IDOR hardening: tenant
  ownership + write-scope across agent/alert/op handlers; `get_agent_capabilities`
  gated; `get_agent_graph` traversal tenant-filtered.
- **AAASM-3789** webhook SSRF guard + masked-secret round-trip; **AAASM-3787**
  eval cache key includes action args (prevents wrong-decision cache reuse).

### Documentation

- **AAASM-3774** — every published crate ships a `README.md` (renders on
  crates.io/docs.rs); release-readiness enforces it. Docs use `docs.agent-assembly.com`.

### Build / quality

- **AAASM-3765** versioned container base images; large test-coverage expansion
  (aa-api/aa-cli/aa-gateway/aa-proxy/aa-runtime/dashboard); Rust + dashboard
  coverage stabilisation; SonarCloud smell/deprecation cleanups.

### Changed

- Workspace + inter-crate path-dependency versions bumped `0.0.1-rc.1` → `0.0.1-rc.2`.

## [0.0.1-rc.1] — 2026-06-26 (pre-release)

> **Not for production use.** First **release candidate** in the v0.0.1 series,
> promoting the channel from `0.0.1-beta.4`. A security-hardening + release-QA
> cut; no API, ABI, or wire-protocol stability commitment at `0.x.y`.

### Security

- **AAASM-3726** — REST agent-lifecycle handlers (delete/suspend/resume +
  subtree-burn) gated with write-scope + tenant ownership (IDOR closed).
- **AAASM-3728** — network egress fails closed on an empty allowlist (cascade
  and single-file paths share one fail-closed helper).
- **AAASM-3689** — credential scanner / redaction hardening (case/whitespace
  variant detection, overlapping-finding coalescing, no fragment leaks).
- **AAASM-3751** — policy cascade + budget lineage anchored to the credential
  token's registered owner (defense-in-depth); webhook `secret_header` masked
  in destination responses and preserved on masked round-trip.

### Fixed

- **AAASM-3732** install script, **AAASM-3733** `latest/` channel alias,
  **AAASM-3736** dashboard partial-data guards, **AAASM-3719** SonarCloud
  residuals.

### Changed

- Workspace + inter-crate path-dependency versions bumped `0.0.1-beta.4` →
  `0.0.1-rc.1` (path-dep pins realigned to the release version).

## [0.0.1-beta.4] — 2026-06-24 (pre-release)

> **Not for production use.** Fourth pre-release in the v0.0.1 beta
> channel — a forward-roll cut on top of `0.0.1-beta.3` carrying the
> org-wide security-hardening initiative, the SDK version handshake, and
> the 2026-06-24 pre-release QA pass. No API, ABI, or wire-protocol
> stability commitment.

### Added

- **AAASM-3560** (Epic) — core defense-in-depth security hardening across
  the enforcement stack: eBPF bytecode integrity + least privilege
  (AAASM-3561), proxy credential isolation (AAASM-3562), sandbox
  defense-in-depth (AAASM-3563), multi-tenant Postgres row-level-security
  isolation (AAASM-3564), devtool supply-chain hardening (AAASM-3565),
  and a release-gated security sign-off process (AAASM-3566).
- **AAASM-3567** (Epic) — SDK security hardening: distribution
  supply-chain (AAASM-3568), SDK↔runtime Ed25519 IPC authentication
  (AAASM-3569), token hygiene (AAASM-3570), and bypass observability
  (AAASM-3571).
- **AAASM-3666 / AAASM-3683** — the language-SDK version is now signed
  into the SDK↔runtime handshake and passed through to the gateway.
- **AAASM-3508 / AAASM-3509 / AAASM-3510** — dashboard Overview, Costs,
  and Audit-log pages.
- **AAASM-3519 / AAASM-3517 / AAASM-3521** — limited-function self-host
  Docker Compose example, infra dataflow diagram, and self-host /
  Kubernetes ADR (research-spike only).

### Fixed

- **AAASM-3702 / AAASM-3703** — dashboard defensive guards for
  partial/missing data (mermaid null guard, partial-data guards).
- **AAASM-3506 / AAASM-3507** — dashboard dark-theme heatmap tooltip and
  Monaco theme fixes.
- **AAASM-3526 / AAASM-3527 / AAASM-3467** — Docker registry-org
  correction, runtime image entrypoint fix, and node images.
- **AAASM-3650** — fixed a flaky `healthz` timing test.
- **AAASM-3677** — resolved SonarCloud code smells.
- 2026-06-24 pre-release QA pass — docs accuracy, dashboard defensive
  guards, and example/harness fixes.

### Changed

- **AAASM (release)** — bumped the workspace `[workspace.package].version`
  from `0.0.1-beta.3` to `0.0.1-beta.4` (all crates inherit via
  `version.workspace = true`) and regenerated `Cargo.lock`. Coordinated
  release across agent-assembly + python-sdk + node-sdk + go-sdk; drives
  `@agent-assembly/sdk@0.0.1-beta.4`, `agent-assembly==0.0.1b4`, and
  `github.com/ai-agent-assembly/go-sdk@v0.0.1-beta.4` downstream.

## [0.0.1-beta.2] — 2026-06-15 (pre-release)

> **Not for production use.** Second pre-release in the v0.0.1 beta
> channel — a forward-roll cut on top of `0.0.1-beta.1` carrying the
> AAASM-3000 IPC deadlock fix. No API, ABI, or wire-protocol stability
> commitment.

### Fixed

- **AAASM-3000** — `aa-sdk-client` IPC event reporting is now
  fire-and-forget, closing the deadlock that occurred when the runtime
  accepted but did not ack the event report. `send_event` returns as
  soon as the codec has accepted the frame instead of blocking on a
  runtime ack.

### Changed

- **AAASM-2959** — release pipeline now syncs `aa-ffi-python` and
  `aa-ffi-node` `Cargo.lock` when bumping the workspace SDK pins, so
  the published native bindings always match the tagged
  `aa-sdk-client` revision.
- **AAASM-3004** — bumped workspace + 16 path-dep version literals from
  `0.0.1-beta.1` to `0.0.1-beta.2`. Coordinated release across
  agent-assembly + python-sdk + node-sdk + go-sdk; drives
  `@agent-assembly/sdk@0.0.1-beta.2`, `agent-assembly==0.0.1b2`, and
  `github.com/ai-agent-assembly/go-sdk@v0.0.1-beta.2` downstream.

## [0.0.1-beta.1] — 2026-06-14 (pre-release)

> **Not for production use.** First beta-channel pre-release in the v0.0.1
> series — promotes the channel up from `0.0.1-alpha.9`. No API, ABI, or
> wire-protocol stability commitment.

### Added

- **AAASM-2934** — full multi-page **Examples** sections across the SDK
  docs surfacing the runnable `agent-assembly-examples` demos: node-sdk
  (AAASM-2935), python-sdk (AAASM-2936), go-sdk (AAASM-2937), plus an
  agent-assembly core-docs Examples pointer (AAASM-2938).

### Changed

- **AAASM-2951** — bumped workspace + 16 path-dep version literals from
  `0.0.1-alpha.9` to `0.0.1-beta.1`. Coordinated release across
  agent-assembly + python-sdk + node-sdk + go-sdk; drives
  `@agent-assembly/sdk@0.0.1-beta.1`, `agent-assembly==0.0.1b1`, and
  `github.com/ai-agent-assembly/go-sdk@v0.0.1-beta.1` downstream.

## [0.0.1-alpha.9] — 2026-06-13 (pre-release)

> **Not for production use.** Ninth pre-release in the v0.0.1 dry-run
> series. First coordinated release after the AAASM-2851 SDK release
> decoupling chapter — validates that the `repository_dispatch` fan-out
> still works end-to-end after the restructure.

### What rides this tag

agent-assembly master content since alpha-8:

- **AAASM-2199** — README link to `agent-assembly-examples`
- **AAASM-2827** — docs archive retention (`extra_archived` seed +
  rebuild-every-tag-from-git CI)
- **AAASM-2833** — dynamic GitHub-release badge in README + docs
- **AAASM-2841** — version-selector typography polish
- **AAASM-2858** — SDK runbook cross-link

node-sdk content riding the `@agent-assembly/sdk` npm publish:

- **AAASM-2851 chain** — full SDK release decoupling (AAASM-2852 through
  AAASM-2869 — schema, Resolve, publish_mode gating, version-docs,
  runbooks, dry-run, verification, F1 live, main-only fix, %0A%0A fix,
  README badges)
- **AAASM-2842** — public `GatewayClient` + `createNoopGatewayClient`
  re-exports
- **AAASM-2870** — README badge polish

python-sdk content riding the `agent-assembly` PyPI publish:

- **AAASM-2851 chain** — symmetric python-sdk side (AAASM-2856, 2857
  schema + Resolve refactor + composite action rename)
- **AAASM-2863** — property-test for tag → PEP 440 conversion
- **AAASM-2868** — docs CI gate fix
- **AAASM-2869** — runbook documentation of both publish-release-tag
  and deploy-release-docs gates

### Expected post-tag sequence

1. `release.yml` → builds binaries → GH Release → `publish-crates`
   re-publishes all 14 publishable crates at `0.0.1-alpha.9`.
2. `docker.yml` → ghcr.io images at the new tag.
3. `notify-downstream` → `repository_dispatch` to node-sdk + python-sdk.
4. node-sdk publishes `@agent-assembly/sdk@0.0.1-alpha.9` + 4 sub-packages
   — **live-validates AAASM-2857's refactored Resolve step + composite
   action on the `repository_dispatch` path**.
5. python-sdk publishes `agent-assembly==0.0.1a9`.
6. `update-homebrew-tap` opens a tap PR.

### Behaviour delta on the crates.io `aasm` binary

Unchanged from alpha-5 through alpha-8. The published `aasm` binary
omits the `aasm run <tool>` and `aasm tools` subcommands while the
dev-tool subsystem is being finished. Local source builds
(`cargo build -p aa-cli`) expose the full surface unchanged.

### Refs

- This tag's prep: `AAASM-2849`
- Predecessor: `AAASM-2805` (alpha-8)
- AAASM-2851 chain (closed before this release): AAASM-2852 through AAASM-2870

---

## [0.0.1-alpha.8] — 2026-06-13 (pre-release)

> **Not for production use.** Eighth pre-release in the v0.0.1 dry-run
> series. Re-runs the full release pipeline with the AAASM-2797
> storage-crate path-dep version fix baked into master.

### Why a fresh bump rather than recovering alpha-7

alpha-7 published only `aa-core@0.0.1-alpha.7` to crates.io then
`publish-crates` died: 5 publishable storage/cache crates added
between alpha-3 and alpha-5 (aa-storage, aa-storage-memory,
aa-storage-redis, aa-storage-sqlite-buffer, aa-cache) carried path-
deps without the `version = "..."` literal that cargo publish demands.

`gh run rerun --failed` uses the workflow definition at the time of
the original tag push, so re-running cannot pick up the post-merged
improvement. Bumping to alpha-8 with a fresh tag validates the entire
release flow.

### Recovery fix verified by this tag

* **AAASM-2797 (PR #1024)** — Added `version = "0.0.1-alpha.7"` to 8
  path-dep declarations across 5 storage/cache crates. Pattern matches
  the existing publishable workspace crates.

### What this tag adds to crates.io for the first time

The 5 storage/cache crates publish for the FIRST TIME on this
release. The 9 historical publishable crates (aa-core, aa-proto,
aa-ebpf-common, aa-ebpf, aa-runtime, aa-proxy, aa-sandbox, aa-gateway,
aa-cli) publish at alpha-8 alongside their existing rows.

### Still-open follow-up

* **Homebrew `brew install + test (macOS)`** silent SIGKILL — the
  AAASM-2792 revert to `--release` didn't fix it (post-AAASM-2575,
  `--release` is the fast profile, not size-optimized). Suspect is a
  new transitive dep added since alpha-5. The Homebrew tap formula is
  correct and users can install manually; only the CI gate fails.
  Investigation tracked separately.

### Install

```bash
# Native binaries (Homebrew + GH Release tarballs)
brew install ai-agent-assembly/homebrew-agent-assembly/aasm  # may need --force
curl -L https://github.com/ai-agent-assembly/agent-assembly/releases/download/v0.0.1-alpha.8/aasm-aarch64-apple-darwin.tar.gz | tar xz

# crates.io — first end-to-end validated publish of all 14 crates ever
cargo install aasm --version 0.0.1-alpha.8

# Container images
docker pull ghcr.io/ai-agent-assembly/aa-runtime:v0.0.1-alpha.8

# Language SDKs
pip install --pre agent-assembly==0.0.1a8
npm install @agent-assembly/sdk@0.0.1-alpha.8
```

### Refs

* This tag's prep: `AAASM-2805`
* Predecessor: `AAASM-2786` (alpha-7)
* Recovery fix: `AAASM-2797` (PR #1024)
* Multi-layer chain (4-layer clear-out complete): `AAASM-2346` → `AAASM-2463` → `AAASM-2775` → `AAASM-2797`

---

## [0.0.1-alpha.7] — 2026-06-13 (pre-release)

> **Not for production use.** Seventh pre-release in the v0.0.1 dry-run
> series. Re-runs the full release pipeline with the AAASM-2775
> strip-for-publish fix baked into master.

### Why a fresh bump rather than recovering alpha-6

alpha-6 published 4 of 5 channels (GH Release, Homebrew tap PR, npm,
PyPI, Go module proxy). crates.io ended up unpublished this cycle:
the `publish-crates` job failed with a workspace resolver error
because `aa-integration-tests/Cargo.toml` still referenced
`aa-gateway/audit-consumer` after the strip script removed that
feature from `aa-gateway/Cargo.toml`. `aa-integration-tests` is
`publish = false`, but cargo-workspaces walks the full workspace
graph during publish and resolution fails on the dangling reference.

`gh run rerun --failed` uses the workflow definition at the time of
the original tag push (pre-AAASM-2775 fix), so re-running cannot pick
up the post-merged improvement. Bumping to alpha-7 with a fresh tag
validates the entire release flow end-to-end with the fix in place.

### Recovery fix verified by this tag

* **AAASM-2775 (PR #1021)** — strip-for-publish now also wraps
  `aa-integration-tests/Cargo.toml`'s `audit-consumer` feature
  forward with `strip-for-publish:begin audit-consumer` / `:end`
  markers, and the file is added to `MARKED_FILES` in
  `.ci/strip-for-publish.sh`. The published workspace graph no
  longer references the stripped feature.

### Companion SDK-workflow fixes (settings-only, no code change)

The alpha-6 fan-out also surfaced two SDK-release-workflow
breakages that have been resolved via repo / org settings:

* **node-sdk `release-node.yml`** — "Open docs-version PR" step
  failed with `GitHub Actions is not permitted to create or
  approve pull requests`. Org-level setting was off; flipped to
  `true` and auto-propagated to all 6 org repos.
* **go-sdk `Docs Site`** — `deploy` job died in 1s with 0 steps on
  the `v0.0.1-alpha.5` tag push because the `github-pages`
  environment's deployment-branch-policy was master-only. Added a
  `v*` tag policy alongside; the rerun succeeded.

### Install

```bash
# Native binaries (Homebrew + GH Release tarballs)
brew install ai-agent-assembly/homebrew-agent-assembly/aasm
curl -L https://github.com/ai-agent-assembly/agent-assembly/releases/download/v0.0.1-alpha.7/aasm-aarch64-apple-darwin.tar.gz | tar xz

# crates.io — first end-to-end validated publish of all 9 crates ever
cargo install aasm --version 0.0.1-alpha.7

# Container images
docker pull ghcr.io/ai-agent-assembly/aa-runtime:v0.0.1-alpha.7
docker pull ghcr.io/ai-agent-assembly/python:3.14-slim

# Language SDKs
pip install --pre agent-assembly==0.0.1a7
npm install @agent-assembly/sdk@0.0.1-alpha.7
go get github.com/ai-agent-assembly/go-sdk@v0.0.1-alpha.5
```

### Behaviour delta on the crates.io `aasm` binary

Unchanged from alpha-5 / alpha-6. The published `aasm` binary omits
the `aasm run <tool>` and `aasm tools` subcommands while the
dev-tool subsystem is being finished. Local source builds
(`cargo build -p aa-cli`) expose the full surface unchanged. See
`docs/src/compatibility.md` for the restoration recipe.

### Refs

* This tag's prep: `AAASM-2786`
* Predecessor: `AAASM-2767` (alpha-6)
* Recovery fix: `AAASM-2775` (PR #1021)
* Multi-layer chain: `AAASM-2346` → `AAASM-2463` → `AAASM-2775`
* Parent Story: `AAASM-1234` (F118 release-notes authoring)

---

## [0.0.1-alpha.6] — 2026-06-12 (pre-release)

> **Not for production use.** Sixth pre-release in the v0.0.1 dry-run
> series. Re-runs the full release pipeline with the two alpha-5
> recovery fixes (AAASM-2463 / PR #871) baked into master.

### Why a fresh bump rather than recovering alpha-5

alpha-5 published 5 of 6 channels (GH Release, Homebrew, npm, PyPI,
ghcr.io). crates.io ended up partially published: only `aa-core`,
`aa-proto`, and `aa-ebpf-common` landed at `0.0.1-alpha.5`. The
remaining 6 crates (`aa-ebpf`, `aa-runtime`, `aa-proxy`, `aa-sandbox`,
`aa-gateway`, `aa-cli`) were blocked because `cargo workspaces
publish` runs `cargo publish --verify` before upload, and
`aa-ebpf/build.rs` renames a staged `Cargo.toml.embedded` →
`Cargo.toml` inside the extracted-tarball build directory — cargo's
source-mutation guard refuses the publish.

`gh run rerun --failed` uses the workflow definition at the time of
the original tag push (pre-AAASM-2463 fix), so re-running cannot pick
up the post-merged improvement. Bumping to alpha-6 with a fresh tag
validates the entire release flow end-to-end with both fixes in place.

### Recovery fixes verified by this tag

* **AAASM-2463 commit 1 (PR #871)** — `release.yml` now passes
  `--no-verify` to `cargo workspaces publish` so the publish step
  does not trip on the `cargo publish --verify` source-mutation
  guard. The actual uploaded tarball is unchanged
  (`_embedded/aa-ebpf-probes/` keeps its `.embedded`-suffixed
  manifest); pre-tag CI already validates the workspace builds
  cleanly, so the per-crate verify step is redundant.
* **AAASM-2463 commit 2 (PR #871)** — removed the `smoke-test:` job
  from `release.yml`. The job was declared at the same `needs:`
  level as `publish-crates`, so it ran in parallel with the publish
  steps and raced both `cargo install aasm` and the homebrew tap
  formula merge. Removed for this cycle; re-introducing it correctly
  ordered (or as a separate `workflow_run`) is a future follow-up.

### Install

```bash
# Native binaries (Homebrew + GH Release tarballs)
brew install ai-agent-assembly/homebrew-agent-assembly/aasm
curl -L https://github.com/ai-agent-assembly/agent-assembly/releases/download/v0.0.1-alpha.6/aasm-aarch64-apple-darwin.tar.gz | tar xz

# crates.io — first end-to-end validated publish of all 9 crates post AAASM-2463
cargo install aasm --version 0.0.1-alpha.6

# Container images
docker pull ghcr.io/ai-agent-assembly/aa-runtime:v0.0.1-alpha.6
docker pull ghcr.io/ai-agent-assembly/python:3.14-slim

# Language SDKs
pip install --pre agent-assembly==0.0.1a6
npm install @agent-assembly/sdk@0.0.1-alpha.6
go get github.com/ai-agent-assembly/go-sdk@v0.0.1-alpha.6
```

### Behaviour delta on the crates.io `aasm` binary

Unchanged from alpha-5. The published `aasm` binary omits the
`aasm run <tool>` and `aasm tools` subcommands while the dev-tool
subsystem is being finished. Local source builds
(`cargo build -p aa-cli`) expose the full surface unchanged. See
`docs/src/compatibility.md` for the restoration recipe.

### Refs

* This tag's prep: `AAASM-2767`
* Predecessor: `AAASM-2461` (alpha-5)
* Recovery fixes: `AAASM-2463` (PR #871)
* Parent Story: `AAASM-1234` (F118 release-notes authoring)

---

## [0.0.1-alpha.5] — 2026-06-03 (pre-release)

> **Not for production use.** Fifth pre-release in the v0.0.1 dry-run
> series. Validates the entire release pipeline end-to-end with all the
> alpha-4 recovery fixes baked into master.

### Why a fresh bump rather than recovering alpha-4

alpha-4 published successfully to 5 of 6 channels (GH Release,
Homebrew, npm, PyPI, ghcr.io). Only crates.io is partially-published:
`aa-core` landed at `0.0.1-alpha.4`, the other 8 crates never
published because `cargo workspaces publish` tripped on dirty-tree
before AAASM-2346's `--allow-dirty` fix.

`gh run rerun --failed` uses the workflow definition at the time of
the original tag push (pre-2346 fix), so re-running cannot pick up
the post-merged improvements. Bumping to alpha-5 with a fresh tag
validates the entire release flow end-to-end with all fixes applied.

### Recovery fixes verified by this tag

* **AAASM-2346 (PR #846)** — `cargo workspaces publish` invocation in
  `release.yml` now passes `--allow-dirty` so the topological publish
  step does not fail on the transient working-tree dirtiness caused by
  the `.ci/strip-for-publish.sh` step that runs right before it.
* **AAASM-2455 (PR #848)** — `smoke-curl-installer` channel `pip`
  invocation pinned to avoid the newest pip surfacing a transient
  dependency-resolver bug on the smoke job. (Superseded by AAASM-2457
  which restructured the smoke matrix.)
* **AAASM-2456 (PR #849)** — New `docs/release/RUNBOOK.md` operator
  playbook plus `scripts/release-readiness.sh` (10-check pre-tag gate)
  and `release-status-aggregator` workflow job that posts a single
  per-channel verdict comment on each GH Release.
* **AAASM-2457 (PR #867)** — Smoke matrix restructured: SDK smoke jobs
  dropped from `release.yml` (each SDK repo owns its own publish-time
  smoke) and a new `cargo install aasm --version <tag>` smoke channel
  added. Net 6 → 6 smoke channels with sharper accountability.
* **AAASM-2459 (python-sdk PR #75)** — `release-python.yml` now syncs
  `pyproject.toml` `version` AND `agent_assembly/__init__.py`
  `__version__` to the dispatched tag via a shared composite action
  (`.github/actions/sync-version/`); previously only `pyproject.toml`
  was bumped, leaving `__version__` stuck on the previous alpha.
* **AAASM-2460 (python-sdk PR #76)** — Deleted broken upstream
  Chisanan232 personal bumper workflows that were duplicating
  release-time version sync and racing the new composite action.

### Companion fixes in SDK repos

* **node-sdk PR #67 (AAASM-2344)** — `package.json` `repository.url`
  lowercased to satisfy npm registry strict-mode validation that
  alpha-4's mixed-case URL had tripped.
* **python-sdk PR #74 (AAASM-2345)** — Multiple `release-python.yml`
  Stage-step bugs fixed (artifact name collision, missing env var
  hoist, wheel-build job ordering).

### Install

```bash
# Native binaries (Homebrew + GH Release tarballs)
brew install ai-agent-assembly/homebrew-agent-assembly/aasm
curl -L https://github.com/ai-agent-assembly/agent-assembly/releases/download/v0.0.1-alpha.5/aasm-aarch64-apple-darwin.tar.gz | tar xz

# crates.io — first end-to-end validated publish of all 9 crates
cargo install aasm --version 0.0.1-alpha.5

# Container images
docker pull ghcr.io/ai-agent-assembly/aa-runtime:v0.0.1-alpha.5
docker pull ghcr.io/ai-agent-assembly/python:3.14-slim

# Language SDKs
pip install --pre agent-assembly==0.0.1a5
npm install @agent-assembly/sdk@0.0.1-alpha.5
go get github.com/ai-agent-assembly/go-sdk@v0.0.1-alpha.5
```

### Behaviour delta on the crates.io `aasm` binary

Unchanged from alpha-4. The published `aasm` binary omits the
`aasm run <tool>` and `aasm tools` subcommands while the dev-tool
subsystem is being finished. Local source builds
(`cargo build -p aa-cli`) expose the full surface unchanged. See
`docs/src/compatibility.md` for the restoration recipe.

### Refs

* This tag's prep: `AAASM-2461`
* Predecessor: `AAASM-2343` (alpha-4)
* Parent Story: `AAASM-1234` (F118 release-notes authoring)

---

## [0.0.1-alpha.4] — 2026-06-02 (pre-release)

> **Not for production use.** Fourth pre-release in the v0.0.1 dry-run
> series. Verifies the three release-infra fixes that landed since alpha-3,
> the most significant being that `cargo install aasm` now works for the
> first time.

### Release-infra fixes verified by this tag

* **AAASM-2340 (PR #843)** — `cargo install aasm` works for the first
  time. The workspace is published to crates.io in topological order
  via [cargo-workspaces](https://github.com/pksunkara/cargo-workspaces).
  Nine crates publish: `aa-core`, `aa-proto`, `aa-runtime`,
  `aa-ebpf-common`, `aa-ebpf`, `aa-proxy`, `aa-sandbox`, `aa-gateway`,
  `aa-cli`. Sibling content needed by the binary is bundled into crate
  tarballs through `_embedded/` mirrors — the dashboard SPA
  (`aa-cli/_embedded/dashboard/dist/`), the gRPC proto contract
  (`aa-proto/_embedded/proto/`), and the BPF probe source
  (`aa-ebpf/_embedded/aa-ebpf-probes/`, compiled at install time when
  nightly + `bpfel-unknown-none` are present, otherwise graceful stubs).
  New `aasm sandbox run` / `aasm sandbox info` subcommands expose the
  WASI tool-execution sandbox (highlight ④ of the product spec) to OSS
  users. The dev-tool surface (`aasm run` / `aasm tools` + the three
  `aa-devtool*` crates) is held back from this alpha via a build-time
  strip script (`.ci/strip-for-publish.sh`) driven by
  `strip-for-publish:begin` / `:end` markers; sources remain in the
  repo and re-publish is a one-line workflow change once the subsystem
  ships.

* **AAASM-2339 (PR #841)** — `smoke-curl-installer` channel gated with
  `if: false` until `get.agent-assembly.io` is provisioned. Smoke
  matrix now runs 6 green channels per release. Wiring preserved so
  re-enabling at v0.1+ is one flag flip.

* **AAASM-2336 (PR #842 + node-sdk#66)** — `release.yml` gains a
  `notify-downstream` job that fires `repository_dispatch` (event-type
  `agent-assembly-release-published`) to BOTH node-sdk and python-sdk
  after the GH Release object is published. node-sdk's `release-node`
  listens for the dispatch and drops its retry-with-backoff workaround
  (AAASM-2328 superseded). python-sdk's listener (AAASM-2342 / PR
  python-sdk#73) lands in the same release cycle.

### CI performance work (AAASM-2340 follow-up)

* `aa-integration-tests/tests/common/cli.rs` adds an `aasm_command()`
  helper that honours `AASM_BIN_PATH`; CI workflows pre-build `aasm`
  once and export the path to nextest, skipping per-test `cargo run`
  overhead. Cut the Test job from ~60 min → ~9 min, Coverage from
  ~60 min+ → ~18 min, SonarCloud from failing → ~22 min SUCCESS,
  and both Integration tests jobs from 20-min timeout → ~10–15 min.

### Install

```bash
# NEW — works for the first time
cargo install aasm --version 0.0.1-alpha.4

# Existing channels (homebrew, docker, language SDKs)
brew install ai-agent-assembly/homebrew-agent-assembly/aasm
docker pull ghcr.io/ai-agent-assembly/aa-runtime:v0.0.1-alpha.4
pip install --pre agent-assembly==0.0.1a4
npm install @agent-assembly/sdk@0.0.1-alpha.4
go get github.com/ai-agent-assembly/go-sdk@v0.0.1-alpha.4
```

### Behaviour delta on the published `aasm` binary

The crates.io-published `aasm` binary omits the `aasm run <tool>` and
`aasm tools` subcommands while the dev-tool subsystem is being
finished. Local source builds (`cargo build -p aa-cli`) expose the
full surface unchanged. See `docs/src/compatibility.md` for the
restoration recipe.

### Refs

* Verify: `AAASM-2343` (this tag's prep) + the standing AAASM-2340 ACs
  (clean-machine `cargo install aasm` smoke test, publish-crates
  pipeline observed on this real tag)
* Predecessor: `AAASM-2312` (alpha-3)
* Companion: `AAASM-2342` (python-sdk repository_dispatch listener)

---

## [0.0.1-alpha.3] — 2026-06-01 (pre-release)

> **Not for production use.** Third pre-release in the v0.0.1 dry-run
> series. Verifies the 3 release-infra fixes that landed since alpha-2.

### Release-infra fixes verified by this tag

* **AAASM-2188 (PR #832)** — Docker matrix parallel cargo cache race
  (`File exists (os error 17)` when unpacking same crate concurrently).
  Fixed by per-Dockerfile cache `id` + `sharing=locked` on all 6
  language Dockerfiles.
* **AAASM-2189 (python-sdk#68)** — `Release Python SDK` maturin wheel
  builds missing protoc. Fixed by downloading official protoc 32.1
  binary in `before-script-linux` with SHA256 verification + retry.
* **AAASM-2190 (node-sdk#59)** — `release.yml` `pnpm publish` E402
  for scoped package. Fixed by adding `--access public`.

### Still unfixed (separately tracked, not blocking this dry-run)

* `Publish to crates.io` — AAASM-2094 deeper issue (internal crates
  not on crates.io). Architectural decision pending under AAASM-1200.
* `node-sdk release-node` cross-repo race (release not found).
* `smoke-test.yml` Docker pull uses old namespace.
* 6× AAASM-1253 smoke-test findings.

### Install

```bash
cargo install aasm --version 0.0.1-alpha.3
brew install ai-agent-assembly/homebrew-agent-assembly/aasm
docker pull ghcr.io/ai-agent-assembly/aa-runtime:v0.0.1-alpha.3
```

### Refs

* Verify: `AAASM-2316`
* Predecessor: `AAASM-2107` (alpha-2)

---

## [0.0.1-alpha.2] — 2026-05-28 (pre-release)

> **Not for production use.** Second pre-release in the v0.0.1 dry-run series.
> Continues exercising the release CD pipeline while verifying the 6
> release-infra fixes that landed since alpha-1.

### Release-infra fixes verified by this tag

* **AAASM-2093** — `docker.yml` language images now push to the correct
  `ghcr.io/ai-agent-assembly/` namespace (was `ghcr.io/agent-assembly/`,
  which caused `denied: not_found: owner not found`).
* **AAASM-2094** — `aa-cli/Cargo.toml` workspace path-deps now carry
  explicit `version` literals so `cargo publish -p aa-cli` passes
  manifest verification (the deeper crates.io dep-resolution issue is
  tracked separately; the publish job will still fail at that step).
* **AAASM-2095** — `release.yml` now sets `prerelease: true` on the
  GitHub Release object for SemVer pre-release tags (`-alpha.*`,
  `-rc.*`).
* **AAASM-2096** — F119 smoke-test now chains off `release.yml` via
  `workflow_call` instead of `release: published` (which was blocked
  by the GITHUB_TOKEN downstream-trigger restriction).
* **AAASM-2097** (node-sdk) — `pnpm publish` now derives the npm
  dist-tag from the SemVer pre-release identifier (`--tag alpha` for
  `-alpha.*`, `--tag rc` for `-rc.*`, etc.) instead of hardcoded
  `--tag alpha`.
* **AAASM-2098** (node-sdk) — `pnpm-lock.yaml` no longer drifts when
  the workspace version bumps; `optionalDependencies` use the
  `workspace:*` protocol.

### What remains unfixed (still expected to surface on alpha-2)

* **crates.io publish** — still fails at dep resolution (internal
  crates not on crates.io). Architectural decision under AAASM-1200.
* **F119 smoke-test channel jobs** — the 6 AAASM-1253 findings (PyPI
  name, curl endpoint, Docker tag scheme, Homebrew tap GA, smoke-test
  PyPI name, curl pipefail) are still pending.

### Install

```bash
cargo install aasm --version 0.0.1-alpha.2
brew install ai-agent-assembly/homebrew-agent-assembly/aasm  # version-pinned to alpha.2 via tap formula
docker pull ghcr.io/ai-agent-assembly/aa-runtime:v0.0.1-alpha.2
```

### Refs

* Verify ticket: `AAASM-2107` — alpha-2 cross-repo release verification
* Predecessor: `AAASM-1936` — alpha-1 release-pipeline verification

---

## [0.0.1-alpha.1] — 2026-05-25 (pre-release)

> **Not for production use.** This is the first pre-release of AI Agent Assembly,
> published to **dry-run the full v0.0.1 distribution pipeline** before cutting the
> v0.0.1 GA tag. Functional scope is identical to the upcoming v0.0.1 GA — this
> release does not add features beyond what GA will ship.

### Pre-release purpose

- Verify the cross-repo release workflows (`agent-assembly`, `python-sdk`,
  `node-sdk`, `go-sdk`) function end-to-end before cutting v0.0.1.
- Exercise the F119 smoke-test workflow (`.github/workflows/smoke-test.yml`)
  against real published artifacts.
- Surface any release-infrastructure bugs (Homebrew tap location, PyPI package
  name, curl installer endpoint, GHCR tag scheme, secret configuration) in a
  low-stakes channel before the GA release.

### Channel-specific dist-tag behaviour

Pre-release artifacts publish only under pre-release tags on each channel, so
unpinned `npm install` / `pip install` continue to resolve to the previous GA
version (or skip pre-releases entirely):

| Channel       | How to install the alpha-1 explicitly                         |
| ---           | ---                                                           |
| npm           | `npm install @agent-assembly/sdk@0.0.1-alpha.1` (or `@alpha`) |
| PyPI          | `pip install --pre agent-assembly-python==0.0.1a1`            |
| crates.io     | `cargo install aasm --version 0.0.1-alpha.1`                  |
| Docker (GHCR) | `docker pull ghcr.io/agent-assembly/python:0.0.1-alpha.1`     |
| Homebrew      | tap formula not auto-updated on pre-releases                  |

For the GA release scope, see the upcoming [0.0.1] entry, which will be authored
under AAASM-1247 once the alpha-1 dry-run passes and the GA tag is cut.

[0.0.1-alpha.1]: https://github.com/ai-agent-assembly/agent-assembly/releases/tag/v0.0.1-alpha.1
