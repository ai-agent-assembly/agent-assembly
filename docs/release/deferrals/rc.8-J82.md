# rc.8 deferral record: J82 (monotonic attenuation across a sub-agent process tree)

> **This record documents a deferral. It is not a PASS, not a waiver of any other journey, and not a
> release decision.** It does not change `docs/release/qa-signoff/v0.0.1-rc.8.md` or
> `docs/release/security-signoff/v0.0.1-rc.8.md`; both stay BLOCK until their own owners say otherwise.
> Nothing here tags, publishes or authorises a release.

Purpose: security delta finding GT-F2 (security sign-off, F3) says the J82 `release_blocking: false`
deferral in `qa/golden-journeys.yaml` has no durable record of its scope, risk and follow-up. This file
writes those down so the deferral can be confirmed with its real boundaries in view, and lists what is
still unknown. Confirming or rejecting it is the founder's decision.

## 1. What is deferred (scope)

- **Journey:** J82 (AAASM-6260), "Confirm monotonic capability attenuation across a sub-agent process
  tree", priority P1.
- **Deferred from:** the rc.8 **release-blocking set only** (`release_blocking: false`,
  `lifecycle_state: partial`). J82 stays in the registry, stays `partial`, and is reported as
  DEFERRED, never PASS.
- **Not deferred:** J83, J27 and J91 (registry `not_deferred`). A path in which attenuated child
  authority silently runs with broader authority remains a blocking defect regardless of this
  deferral (registry `blocking_defect_rule`).
- **Duration:** the registry text says it holds for every rc.8 candidate until the B3 kernel evidence
  gate and the Core ADR 038 section 29.1 tests exist. It is not tied to a candidate SHA.

## 2. What exists today (evidence, with its limits)

- AAASM-6273 (PRs #2875 and #2881, merged) implements a cross-process handoff for unmodified
  `aasm run` descendants: the tree-root supervisor holds each hop's `ParentAuthority` in memory, places a
  descendant by an inherited authority channel (fd 61), refuses a descendant that lost the channel and
  was reparented (`AA_GOVERNED_HOP`, `ParentHopMismatch`), and re-issues only equal-or-narrower leases
  through the `DelegationLedger`. Revoking the root refuses later admissions below it.
- Evidence: `aa-cli/tests/run_process_tree.rs` (real `aasm run` processes, real gateway,
  `--isolation none`, same uid; each refusal paired with a control; recorded mutations turn the intended
  tests red) and the `aa-isolation` attenuation and adversarial tests listed under `evidence:` in the
  registry entry.
- Core ADR 038 has an amendment ("AAASM-6273, ACCEPTED 2026-11-21") recording a founder decision to accept
  the handoff **without** the B3 gate in a narrower variant: the limits below are limits, never passes,
  and release material may say no more than "implemented for unmodified `aasm run` descendants,
  unconfined, with the limits above".

## 3. Risk: what is not provided

Not provided, and not to be claimed anywhere (release notes, docs, sign-offs):

1. **Containment of an adversarial agent.** A patched `aasm` can skip the lookup. A deliberate
   `env -u AA_GOVERNED_HOP` together with a closed channel and a reparent is not contained. A process
   started outside the tree (launchctl, systemd-run, cron, ssh), a different uid, and on Linux a
   third-party subreaper with a scrubbed marker are not contained.
2. **Pid-namespaced or VM-confined descendants:** not exercised.
3. **Core ADR 038 section 28 (registry write-protection)** and the **section 30 B3 kernel evidence gate**:
   unmet. The handoff is unconfined and same-uid.
4. **Roots that carry no lease** (an rc.7 compatibility residual): no supervisor, so nothing is
   attenuated.
5. The channel is not wired for confined isolation backends.

Practical reading: the handoff caps cooperating or accidentally-unaware descendants; it is not a
security boundary against an agent that is trying to escape its lease.

## 4. Follow-up and exit conditions

- Owner ticket: AAASM-6273 (gap owner for J82). The deferral ends when the B3 kernel evidence gate and
  the Core ADR 038 section 29.1 tests exist and J82 is re-run to a PASS, or when the founder rescinds it.
- Until then: J82 is reported DEFERRED with this record linked; the J82 tests (`run_process_tree`) must
  keep passing on every candidate as a regression guard (a failure there is to be treated as a potential
  blocking defect under the registry rule, not a deferral matter).
- A J82 rerun at the new rc.8 candidate is part of candidate revalidation (see the coordinator's candidate evidence
  ledger, which is kept outside the repository); a passing run proves the handoff did not regress, not that J82 is satisfied.

## 5. Provenance of the decision

| Record | What it is | Limit |
|---|---|---|
| Registry `deferral.decision` ("Founder-approved release-scope deferral") | Text in `qa/golden-journeys.yaml`, commit 215b6b8e5 | Committed under the repository owner's git identity (commit 215b6b8e5, 2026-11-01); the author field is not evidence of consent, and the security sign-off calls the text an agent-written record |
| Core ADR 038 amendment (ACCEPTED 2026-11-21) | Says the founder chose "Accept the narrower variant" in an interactive decision request in the implementing session; recorded "from that session" | Drafted and recorded by an AI coding agent; no founder-authored artifact in the repository |
| AAASM-6273 comment 29990 | Decision text recorded on the ticket (per the coordinator) | Not re-read for this record; Jira comment authorship cannot distinguish agent from founder |
| Founder chat 2027-01-02 (~19:00 Taipei), `FOUNDER-20270102-AASM-NCC-P0-01`, relayed by the coordinator and recorded outside the repository | Asks to "confirm and document the GT-F2/J82 deferral scope, risk and follow-up before applying it" and to flag material unknowns | Relayed and recorded by agents; this file is that documentation, and the founder has not yet confirmed its text |

So: the decision is consistently reported as the founder's, but every durable artifact was written by an
agent. This record does not upgrade that. The founder confirming this text (for example by an owner
record in the repository) is what would turn GT-F2 from a provenance gap into a confirmed deferral.

## 6. Material unknowns (flagged, not resolved)

1. Whether the founder's 2026-11-21 acceptance and the 2027-01-02 instruction both cover the exact
   limits in section 3 as written here. This record restates the limits from the registry and ADR; it
   has not been read back to the founder.
2. `run_process_tree` at `main` `c1f089d99` (includes #3014, not #3015): 17 of 17 passed
   (local nextest, debug profile, 2027-01-02; `cargo nextest run -p aa-cli --test run_process_tree`).
   That is a regression guard on the handoff at that commit, not evidence that J82 is satisfied, and
   it has not been run at the new candidate yet (NOT_VERIFIED there).
3. Linux behaviour of the handoff under a third-party subreaper and under pid namespaces is described
   in the registry as not contained or not exercised; how likely those launch shapes are for rc.8
   users is not measured.
4. Whether any public documentation or release-note draft already claims more than "implemented for
   unmodified `aasm run` descendants, unconfined, with the limits above" (a claim-inventory check has
   not been run for J82).
5. Interaction with the tenant-isolation and identity findings (SEC-A1, SEC-A2 in the F3 to L2 security
   delta review): leases are derived from a registry that is not write-protected (section 28), so a
   same-uid attacker or an over-privileged key could influence what is attenuated. Not analysed here.
6. Stale wording elsewhere contradicts the deferral: the registry's J82 `negative_control` text ends
   "the ADR amendment is not accepted", and the security sign-off's post-candidate note says the
   amendment is "PROPOSED ... not accepted by anyone", while Core ADR 038 itself records it ACCEPTED
   (narrower variant) on 2026-11-21. Which text is current is not settled here; the registry and
   sign-off wording should be reconciled in a follow-up.
7. Whether an Core ADR 038 amendment acceptance by an agent-recorded interactive decision satisfies the
   repository's own rule for founder exceptions; the QA sign-off (Waivers) says an exception object can
   be recorded only by a verified organization owner and none has been recorded for rc.8.

## 7. What this record does not do

- It does not set any sign-off verdict to PASS, and does not waive J82, GT-F2 or any other finding.
- It does not add an exception object (no verified owner has recorded one).
- It does not lower or remove any test. The J82 tests and the blocking-defect rule stay.
