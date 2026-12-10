# Policy YAML Reference

A complete reference for the governance policy document the gateway loads,
validates, and enforces. Every field below is grounded in the policy engine's
own types (`aa-gateway/src/policy/`) and the shared core
(`aa-core`). Validate any file locally before applying it:

```bash
aasm policy validate path/to/policy.yaml
```

Validation prints `Policy is valid: <path>` and exits `0` on success. Hard
constraint violations print `error: <field>: <message>` and exit `1`.
Unrecognised keys are **warnings**, not errors — the file still validates, but
the unknown key is ignored at runtime, so a typo'd field silently does nothing.
Treat warnings as bugs.

## Where a governed launch finds this file

A valid policy that nothing loads governs nothing. `aasm run` resolves exactly
**one** effective policy document before it launches a tool, and **refuses the
launch when it cannot** — an absent policy is not permission. "Nobody has said
what this agent may do" is a different fact from "this agent may do anything",
and only the second one is a decision an operator made
(`aa-cli/src/commands/run_policy.rs`).

This is the resolution `aasm run` performs for itself. It is **not** satisfied
by [`aasm policy apply`](cli/policy.md#aasm-policy-apply), which uploads a
document to the gateway's version history and writes nothing to the locations
below — a policy can be live on the gateway and still leave `aasm run`
unconfigured.

### Resolution order

The same order [`aasm gateway start`](cli/gateway.md) uses, so the two commands
agree about where your policy lives. The first location that **exists** is the
one used; a later location is never consulted to repair an earlier one.

| Order | Source | Notes |
|---|---|---|
| 1 | `--policy <FILE>` | When given, this is the *entire* search. Naming a file that does not exist is an operator error worth reporting, not a cue to fall back to an ambient policy you did not ask for. |
| 2 | `$AA_POLICY` | Skipped when unset or empty. |
| 3 | `~/.aasm/policy.yaml` | The usual place to install a personal policy. |
| 4 | `~/.aasm/policies/` | Directory — see below. |
| 5 | `/etc/aasm/policy.yaml` | Host-wide. |
| 6 | `/etc/aasm/policies/` | Directory — see below. |

**A directory does not resolve for `aasm run`.** The two directory entries are
the gateway's [multi-document cascade](operations/policy-cascade-loader.md).
`aasm run` renders one tool's managed settings and has no cascade merger, so it
reports the directory as a load failure rather than picking a file out of it and
calling that the effective policy. If you drive the gateway from a cascade, pass
`--policy <FILE>` to `aasm run`.

### The four states

Every resolution lands in exactly one of these. Two of them refuse.

| State | When | Launch |
|---|---|---|
| `enforced` | A document loaded and carries at least one tool rule. | Proceeds. |
| `permissive` | The document is an explicit allow-all artifact (below) — it restricts nothing at all. | Proceeds, and says so loudly. |
| `unconfigured` | Nothing was found at any searched location, **or** a document parsed cleanly but declares no tool rule. | **Refused.** |
| `load_failed` | An artifact was selected but could not be turned into a policy: unreadable, invalid YAML, failed validation, or a directory. | **Refused.** |

`unconfigured` and `load_failed` are kept apart on purpose. An operator whose
YAML has a typo has already made a decision about governance and needs to be
sent to *their file*; an operator with no policy at all needs to be sent to the
concept. Collapsing them would also make a corrupted policy indistinguishable
from an absent one in the audit trail.

Note that a document with a `budget:` or `network:` section but no `tools:`
entry is `unconfigured`, not partially enforced: only the `tools:` dimension
crosses into a dev-tool launch, because an adapter writes tool permissions into
the tool's own settings file and has nowhere to put a spend cap or an egress
allowlist. Those are enforced by the gateway and the proxy instead.

### The refusal, and what to do about it

Refusal happens *before* the tool is started and before the session is
registered — a tool already running under no policy cannot be retroactively
governed. It is not waived by `--observe` or `--enforcement-mode`: those choose
what happens to a decision, and there is no policy here to decide anything from.

```text
$ aasm run claude
policy=unconfigured — no policy artifact found; a governed launch is refused
error: refusing to launch ungoverned: no effective policy is configured, so this
session would run under no rules at all. An absent policy is not permission.

Searched, in order: $AA_POLICY, ~/.aasm/policy.yaml, ~/.aasm/policies/,
/etc/aasm/policy.yaml, /etc/aasm/policies/

Supply a policy, then re-run:
  aasm run --policy <FILE> <tool>
  AA_POLICY=<FILE> aasm run <tool>
  install one at ~/.aasm/policy.yaml (or /etc/aasm/policy.yaml)
Check it first with: aasm policy validate <FILE>
```

The `load_failed` refusal names the file and the reason instead, and points at
`aasm policy validate <that file>` — because a broken artifact was *selected* as
this session's policy, and guessing what it meant is not safe.

### Deliberately unrestricted: the allow-all artifact

Permissive execution is still available. It just has to be **said**:

```yaml
apiVersion: agent-assembly/v1
kind: Policy
metadata:
  name: allow-all
spec:
  tools:
    "*":
      allow: true
```

That is the whole shape of it — a wildcard tool rule, allowed, restricting
nothing on any other dimension. There is no `permissive: true` switch, and its
absence is the point: a switch is easy to set without reading what it turns off,
whereas writing the wildcard out is the smallest thing that is unambiguously
deliberate. It also validates through the same validator as every other policy
rather than through a bypass.

The `permissive` classification is conservative. A wildcard-allow `tools:`
section alongside a `network:` allowlist, a `budget:`, a `schedule:`, a
`capabilities:` block, or sensitive-data patterns is `enforced`, not
`permissive` — something is still being enforced, and labelling that permissive
would understate the governance in place.

### Reading the state from outside

The resolved state is surfaced three ways, using the same stable tokens
(`enforced` / `permissive` / `unconfigured` / `load_failed`):

- **A banner on `stderr`**, ahead of any tool output —
  `policy=enforced — 3 rule(s) from /Users/you/.aasm/policy.yaml`.
- **The `--dry-run` receipt**, which prints a `--- policy ---` section with
  `state`, `source` and `detail` for all four states — including the two that
  refuse. A preview exists to tell you what a live run would do, so it *warns*
  and completes rather than refusing — the warning that a live run with these
  flags would refuse to launch is the answer you ran the preview for.
- **`AA_POLICY_STATE` and `AA_POLICY_SOURCE`** in the launched tool's
  environment, so an SDK inside the tool or a log scraper can tell an enforced
  session from a deliberately permissive one without re-deriving it.
  `AA_POLICY_SOURCE` is absent when no artifact was found.

## Document formats

A policy may be written in either of two equivalent shapes.

### Envelope format (recommended)

A Kubernetes-style wrapper. `metadata.name` and `metadata.version` are surfaced
in tooling; the actual policy lives under `spec:`.

```yaml
apiVersion: agent-assembly/v1
kind: Policy
metadata:
  name: my-policy
  version: "1.0.0"
  description: Optional free text.
spec:
  budget:
    daily_limit_usd: 20.0
```

### Flat format

The same content with no wrapper — every section sits at the top level. There
is no `metadata`, so `name` and `version` are absent.

```yaml
version: "1.0"
budget:
  daily_limit_usd: 20.0
```

The validator auto-detects the format: if a top-level `spec:` key is present it
parses the envelope, otherwise it parses the flat form. The field tables below
describe the policy body (the content of `spec:`, or the whole document in flat
form).

## Top-level fields

| Field | Type | Default | Example |
|---|---|---|---|
| `version` | string | _(none)_ | `version: "1.0"` |
| `scope` | string | `global` | `scope: team:platform` |
| `approval_timeout_secs` | integer > 0 | `300` | `approval_timeout_secs: 600` |
| `network` | section | _(omitted → unrestricted)_ | see [network](#network) |
| `schedule` | section | _(omitted → always active)_ | see [schedule](#schedule) |
| `budget` | section | _(omitted → no cap)_ | see [budget](#budget) |
| `data` | section | _(omitted → no scan rules)_ | see [data](#data) |
| `tools` | map | _(empty)_ | see [tools](#tools) |
| `capabilities` | section | _(omitted)_ | see [capabilities](#capabilities) |
| `filesystem` | section | _(omitted → no path scope stated)_ | see [filesystem](#filesystem) |
| `syscalls` | section | _(omitted → no allowlist stated)_ | see [syscalls](#syscalls) |
| `approval` | section | _(omitted)_ | see [approval](#approval) |

`scope` accepts one of: `global`, `org:<id>`, `team:<id>`, `agent:<uuid>`, or
`tool:<name>`. The cascade evaluates policies in
`Global → Org → Team → Agent → Tool` order, most-restrictive-wins. An `agent:`
scope requires a valid hyphenated UUID; a `team:`/`org:`/`tool:` identifier must
not be empty. Any other shape is a validation error.

## Complete example policy

A single policy exercising every section. This validates cleanly.

```yaml
apiVersion: agent-assembly/v1
kind: Policy
metadata:
  name: complete-example
  version: "1.0.0"
  description: Demonstrates every policy section.
spec:
  scope: team:platform
  approval_timeout_secs: 300

  network:
    allowlist:
      - api.openai.com
      - "*.anthropic.com"

  schedule:
    active_hours:
      start: "09:00"
      end: "18:00"
      timezone: "Asia/Taipei"

  budget:
    daily_limit_usd: 25.0
    monthly_limit_usd: 500.0
    timezone: "Asia/Taipei"
    action_on_exceed: deny

  data:
    credential_action: redact_only
    sensitive_patterns:
      - "sk-[A-Za-z0-9]{20,}"

  capabilities:
    allow:
      - file_read
      - network_outbound
      - mcp_tool:git
    deny:
      - terminal_exec

  filesystem:
    read:
      allow:
        - /workspace
        - /usr/share/dict
    write:
      allow:
        - /workspace/build

  approval:
    timeout_seconds: 600
    escalation_role: org-admin

  tools:
    read_file:
      allow: true
      limit_per_hour: 120
    write_file:
      allow: true
      requires_approval_if: "path starts_with \"/etc\""
    shell:
      allow: false
```

## `network`

Controls outbound (egress) connections. Backed by `NetworkPolicy`.

| Field | Type | Default | Example |
|---|---|---|---|
| `allowlist` | list of glob strings | `[]` | `allowlist: ["api.openai.com"]` |

### Glob pattern semantics

The matcher (`aa_core::policy::is_host_allowed_by_egress_allowlist`) supports
exactly three pattern shapes:

| Pattern | Matches | Does **not** match |
|---|---|---|
| `api.openai.com` | exact host, case-insensitive | `chat.openai.com`, `openai.com` |
| `*.openai.com` | any sub-domain at any depth: `api.openai.com`, `a.b.openai.com` | the bare apex `openai.com`; attacker suffixes like `evilopenai.com` |
| `*` | every host (escape hatch) | — |

Matching is case-insensitive (DNS labels are case-insensitive per RFC 4343).
The leftmost-label wildcard `*.` requires at least one label before the suffix,
so `*.openai.com` deliberately excludes the bare `openai.com` — list both if you
need the apex too.

### Default behavior

- **No `network:` section** → egress is **unrestricted** (default-open). The
  caller's posture wins.
- **`network:` present but `allowlist` empty or omitted** → also unrestricted.
  An empty list means "no restriction", **not** "deny all". To deny by default,
  list only the hosts you trust — anything not matched is then denied.

An allowlist entry that is empty or whitespace-only is a validation error
(`network.allowlist[i]: allowlist entry must not be empty`).

## `tools`

Per-tool allow/deny, rate limiting, and approval gating. A map keyed by tool
name; each value is a `ToolPolicy`.

| Field | Type | Default | Example |
|---|---|---|---|
| `allow` | bool | `true` | `allow: false` |
| `limit_per_hour` | integer | _(unlimited)_ | `limit_per_hour: 10` |
| `requires_approval_if` | expression string | _(never)_ | `requires_approval_if: "path starts_with \"/etc\""` |

`allow` defaults to `true` when omitted, so a tool entry that only sets
`limit_per_hour` is still permitted.

### The `*` wildcard tool

A tool named `*` is the catch-all entry for any tool without its own named
rule. Pair `"*": { allow: false }` with explicit `allow: true` entries to get
deny-by-default behaviour (see the [Strict example](#strict)). Conversely
`"*": { allow: true }` is an explicit allow-everything default.

```yaml
tools:
  "*":
    allow: false      # deny every tool not named below
  read_file:
    allow: true       # ...except read_file
```

### `requires_approval_if` expression syntax

`requires_approval_if` holds a boolean expression evaluated against the
in-flight action. When it evaluates **true**, the action is routed to
human-in-the-loop approval instead of executing immediately. The expression is
parsed and **validated at load time** (`aa-gateway/src/policy/expr.rs`): an
empty expression, an unknown variable, or an unknown governance level (`L4`+) is
a hard validation error.

> **Fail-safe at runtime:** if the engine cannot evaluate an expression (parse
> error, malformed action), it returns **true** — approval required — never a
> silent allow.

#### Grammar

```text
expr       := clause (combinator clause)*
clause     := field op literal
combinator := AND | OR          # AND binds tighter than OR; no parentheses
```

`AND`/`OR` are uppercase. There are no parentheses in this version; an
expression is OR-groups of AND-connected clauses.

#### Operators

| Operator | Meaning | Operand types |
|---|---|---|
| `==` | equal | string, number, governance level, risk tier |
| `!=` | not equal | string, number, governance level, risk tier |
| `>` `>=` `<` `<=` | ordered comparison | number, governance level, risk tier, duration |
| `contains` | substring / membership | string |
| `starts_with` | prefix match | string |
| `in` | value in list | string against `["a", "b"]` |
| `not_in` | value not in list | string against `["a", "b"]` |

#### Literals

- **String**: double-quoted, e.g. `"/etc"`. Escapes: `\"` and `\\`.
- **Number**: integer or float, e.g. `10`, `1.5`.
- **List**: `["read", "write"]` — for `in` / `not_in`.
- **Governance level**: `L0`, `L1`, `L2`, `L3` (ordered). Any other `L<n>` is a
  validation error.
- **Risk tier**: `Low`, `Medium`, `High`, `Critical` (ordered).
- **Duration**: human-readable, digit-leading, e.g. `24h`, `30m`, `1h30m`
  (compared as seconds — `24h` == `86400`).

#### Operands (variables)

The variable on the left of each clause must be one of the names the evaluator
knows. Unknown names are rejected at load time (with a typo suggestion when
close). The recognised variables:

| Variable | Resolves against | Type |
|---|---|---|
| `tool` | the called tool's name | string |
| `path` | a file-access path | string |
| `url` | a network-request URL | string |
| `method` | a network-request HTTP method | string |
| `command` | a process-exec command line | string |
| `args.<key>[.<nested>]` | a JSON field inside a tool call's `args` body | string / number |
| `tool_result.<key>[.<nested>]` | a JSON field inside a tool result | string / number |
| `tool_result` | the entire serialised tool-result body | string (`contains`/`starts_with` only) |
| `governance_level` | the agent's governance level | level (`L0`–`L3`) |
| `agent.depth` | delegation depth | number |
| `agent.risk_tier` | the agent's risk tier | tier |
| `agent.age` | seconds since the agent registered | number / duration |
| `agent.parent_agent_id` | the agent's parent id | string |
| `agent.team_id` | the agent's team id | string |
| `agent.children_count` | number of direct children | number |
| `agent.is_root` | `1` when depth == 0, else `0` | number (`==`/`!=`) |
| `agent.is_leaf` | `1` when children_count == 0, else `0` | number (`==`/`!=`) |
| `team.active_agents` | running agents in the team | number |
| `team.parallel_agents` | alias of `team.active_agents` | number |
| `team.budget_remaining` | remaining monthly budget | number |
| `child.tool` | tool names across direct children | string |
| `child.risk_tier` | risk tier of a child being spawned | tier |
| `parent.risk_tier` | the parent agent's risk tier | tier |
| `source.team_id` | sending team of a message | string |
| `target.team_id` | recipient team of a message | string |
| `target.channel_id` | message channel id | string |

The `args.<key>` and `tool_result.<key>` forms walk a JSON pointer
(`args.path` → `/path`, `args.headers.authorization` →
`/headers/authorization`). They are **null-safe**: a non-matching action variant,
malformed JSON, or an unresolved pointer evaluates to **false** (no match), not
fail-safe-true.

#### Example expressions

Each of the following is a valid `requires_approval_if` value:

1. `"path starts_with \"/etc\""` — gate writes under `/etc`.
2. `"args.path contains \"/etc\""` — same idea, reading the path out of a tool
   call's JSON `args`.
3. `"command contains \"sudo\""` — gate any shell command invoking `sudo`.
4. `"url contains \"internal\""` — gate requests to internal hosts.
5. `"tool == \"delete_database\""` — gate one specific tool by name.
6. `"agent.depth > 1"` — gate actions from agents deeper than one delegation hop.
7. `"agent.children_count > 10"` — gate agents that have spawned many children.
8. `"governance_level >= L2"` — gate when the agent runs at L2 (Enforce) or above.
9. `"agent.risk_tier >= High"` — gate high- and critical-risk agents.
10. `"agent.age < 24h"` — gate brand-new agents (registered under a day ago).
11. `"method == \"DELETE\" OR method == \"PUT\""` — gate destructive HTTP verbs.
12. `"target.team_id in [\"finance\", \"security\"]"` — gate messages sent to
    sensitive teams.
13. `"tool_result contains \"sk-\""` — gate when the response body looks like it
    carries a secret.
14. `"command contains \"rm\" AND agent.is_root == 0"` — gate `rm` from non-root
    (delegated) agents only.

> **Divergence note.** Earlier drafts of this ticket used illustrative
> expressions such as `"call_count > 10"`. There is no `call_count` variable in
> the engine; per-tool rate limiting is expressed with the `limit_per_hour`
> field instead, and "how many children" is `agent.children_count`. Only the
> variables in the table above are accepted — anything else fails validation.

## `data`

Sensitive-data / credential handling. Backed by `DataPolicy`.

| Field | Type | Default | Example |
|---|---|---|---|
| `sensitive_patterns` | list of regex strings | `[]` | `sensitive_patterns: ["sk-[A-Za-z0-9]{20,}"]` |
| `credential_action` | enum | `redact_only` | `credential_action: block` |
| `locale_packs` | list of BCP-47 tags | `[]` | `locale_packs: ["zh-TW"]` |

### `credential_action` values

| Value | Behaviour |
|---|---|
| `block` | Refuse the action; the engine returns `Deny` (reason `credential detected`) and the payload never reaches upstream. |
| `redact_only` | **(default)** Scrub where the enforcing layer can, otherwise deny. The proxy substitutes `[REDACTED:<kind>]` for its built-in credential patterns; a layer that cannot apply the redaction denies the action instead of forwarding the original (see the per-layer table below). |
| `alert_only` | Forward the unmodified payload and raise an alert. A deliberate downgrade for low-risk, audit-only modes. |

`alert_and_redact` is also accepted: it alerts and forwards a redacted payload
(the gateway applies it as `redact_only` plus the alert). Any other value is a
validation error, and a policy that fails validation refuses the launch rather
than defaulting.

#### What "redact" means, and who can do it

`redact_only` means **scrub where the enforcing layer can, otherwise deny**. It
never means "forward the original payload when scrubbing is not possible". What
each layer actually does today (AAASM-4595):

| Enforcing layer | What it scrubs | When it cannot scrub |
|---|---|---|
| `aa-proxy` started by `aasm run` (LLM requests, requests to other decrypted hosts, plain HTTP) | Substitutes `[REDACTED:<kind>]` for matches of the proxy's **built-in credential patterns** in the request body. Not general payload redaction: a policy's custom `sensitive_patterns` and `locale_packs` are not known to the proxy. | A compressed `redact_only` body, an undecodable body, and a body whose scrubbed text **still re-scans as carrying a credential** (for example an API key plus a JWT, whose header and payload survive the scrub) are **denied** (HTTP 403, nothing dialled upstream). |
| `aa-proxy`, when the gateway answers `Redact` for an MCP request, an MCP response or a network egress check | Nothing: the proxy does not replay the gateway's redaction instructions. | **Denied** (JSON-RPC error / `502` / `403`), whatever the proxy's own `credential_action` is, including `alert_only`. |
| Python SDK, Node SDK, Go SDK (in-process, under `enforce`) | Nothing: no SDK receives redacted arguments from the runtime. | The tool call is **denied** before it runs. Outside `enforce` (observe mode) a deny is advisory and the tool runs with the original arguments. |
| `aa-gateway` | Returns the redacted text and `RedactInstructions` to a caller that can apply them. | Not applicable (it is the decider, not the enforcer). |

**Acceptance criteria by path (AAASM-4595, rc.8 decision).** The owner decision for
rc.8 is "scrub where the layer can, otherwise deny". It restates the AAASM-4595
criteria per path rather than as one blanket claim:

| Path | Criterion | Evidence |
|---|---|---|
| Proxy (`aa-proxy`, LLM request bodies and other decrypted hosts) | Supported redaction rules scrub the payload **before it is forwarded**; a body the proxy cannot scrub is denied, never forwarded. | `aa-proxy/tests/refusal_evidence.rs` (`credential_action_redact_only_forwards_a_scrubbed_body_never_the_original`, `credential_action_redact_only_denies_a_compressed_secret_instead_of_forwarding_it`) |
| Non-proxy SDK path (SDK, runtime socket, gateway) | When a `redact_only` decision cannot be safely applied to tool arguments, the **runtime denies the call before the SDK can execute the tool**. | `aa-integration-tests/tests/e2e_runtime_gateway_deny.rs` (real `aa-gateway` and `aa-runtime`) and `scripts/qa/j27-sdk-scrub-or-deny-lane.py` (real Python SDK wheel; the tool body's sentinel file is never written) |
| Forwarding **scrubbed** tool arguments through an SDK | **Deferred.** It needs the runtime's response to carry scrubbed arguments and each SDK to apply them, which is a separate public-contract change, not part of rc.8. | Not implemented, not claimed |

**Proxy limits that exist today.** On the proxy path the scrub uses the proxy's
built-in credential patterns only, so for LLM request bodies:

- an operator-defined `data.sensitive_patterns` regex is **not** applied: a value
  that only your custom pattern matches is forwarded;
- `data.locale_packs` recognizers are **not** applied: identifiers that only a
  locale pack recognizes are forwarded.

Putting a custom pattern or a locale pack under `redact_only` therefore does not make
the proxy scrub that value. The same settings do apply where the gateway evaluates the
payload (a tool call through the runtime, which denies on a finding).

Not implemented, and not claimed: scrubbing a tool's arguments or an MCP payload
**and forwarding the scrubbed result** through an SDK or through the proxy's
gateway-decided paths. Where the table says "denied", the policy author gets a
deny, not a scrubbed forward.

**A body containing a JWT is refused under `redact_only`.** A request body containing
a JWT is refused (403, not forwarded) under `redact_only`: the scrubber redacts the
signature only, and the surviving header and payload re-scan as a credential. AWS
keys and generic high-entropy tokens are scrubbed and forwarded. `alert_only` forwards
the original body, and `block` refuses. This over-blocks JWT-bearing requests by
default; whole-token JWT redaction in the shared scanner is the proper fix, is NOT in
this change, and is tracked separately.

**What the proxy scans.** Only the request **body**. The URL path and query and the
headers are forwarded verbatim (the audit record scrubs the request target, but only
for what it persists). The scanner reads the body as UTF-8 text (invalid bytes become
replacement characters), so a secret that a JSON string escape splits, or that is not
valid text, is not matched. A denied body is never scrubbed-and-forwarded anywhere.

**How the mode reaches the proxy.** `aasm run` exports the resolved policy's
`data.credential_action` to the dedicated proxy it spawns as
`AA_PROXY_CREDENTIAL_ACTION` (`alert_and_redact` becomes `redact_only`, the part
that protects the secret). A policy that states none runs `redact_only`, as
before. An ambient `AA_PROXY_CREDENTIAL_ACTION` no longer decides an `aasm run`
launch. A standalone `aasm proxy start` still reads the variable from its own
environment and knows nothing of a policy.

**Behaviour change for `alert_only`.** Before AAASM-4595 the proxy `aasm run`
spawned ignored the policy, so a policy saying `alert_only` ran the proxy as
`redact_only` (scrubbed or denied compressed bodies). It now follows the policy:
the proxy forwards the original body unchanged, which is the documented meaning
of `alert_only`. An `alert_only` policy does not override an independent deny: a
body the proxy cannot inspect (`br`, `zstd`, layered or malformed encodings), a
gateway `Deny`, and a gateway `Redact` the proxy cannot apply are still refused.
A `gzip`/`deflate` body whose decoded content carries a finding is inspectable, so
under `alert_only` it is forwarded as the **original compressed bytes**.

**What an SDK does with a gateway `Redact` (AAASM-6469).** An SDK never receives
one. Every SDK asks for a decision only through `aa-runtime`'s socket: `aa-sdk-client`
sends `CheckAction` to the runtime, registration is the only direct SDK-to-gateway
call, and the Node and Go gateway clients use `PolicyService` only for
`OpControlStream`. `aa-runtime` rewrites any gateway verdict that is not `Allow`,
`Deny` or `Pending` (so a `Redact`) to `Deny` before relaying it
(`normalize_gateway_decision`, AAASM-4020, called from `try_gateway_forward`: checked
in the `v0.0.1-rc.3` and `v0.0.1-rc.7` sources, and by `git grep` in `rc.4` to `rc.6`).
A `redact_only` secret in tool arguments therefore reaches the SDK as a deny, whatever
the SDK version. Whether the tool then does not run is the SDK's enforcement path: the
J27 lane exercises it end to end for the Python SDK's LangChain hook, and the Node and Go
SDKs are covered by the shared runtime-socket test and code reading, not by a real-SDK
run. An earlier version of this
page said a released SDK maps a `Redact` verdict onto a plain allow; that described
the SDK in isolation and does not happen with the runtime in the path.

The SDKs also deny a `Redact` themselves, as a second layer for a runtime that
relays one: Python SDK `d91840d` (PR #359), Node SDK `0627b0441` (PR #522), Go SDK
`2638a5b`. None is in a released tag: on 2026-11-14 the GitHub compare API reported
each commit as ahead of the newest tag (`v0.0.1-rc.7` for Python, excluding the stray
`v0.0.2` and `v0.0.2a1`; `v0.0.1-rc.6` for Node and Go). The runtime is the first
layer; the SDK layer is defence in depth, and the J27 lane checks each layer holds
without the other.

#### MCP responses through `aa-proxy`

When `aa-proxy` is configured with a gateway endpoint, it sends the **response**
body (after decoding `Content-Encoding`) of every recognised MCP exchange to the
gateway as a `ToolResult` action, so `sensitive_patterns`, `locale_packs` and
`tool_result.*` conditions apply to what the server returned. This covers
`tools/call` and every other JSON-RPC method (`resources/read`, `prompts/get`,
batches, and requests carrying an `Mcp-Session-Id` or `MCP-Protocol-Version`
header). For a `tools/call` the action's `tool_name` is the real tool name; for any
other exchange it is a label starting with `mcp-method:`: `mcp-method:<method>` with
the method restricted to `[A-Za-z0-9/_.-]` (other characters become `_`, at most 64
characters), or one of the reserved `mcp-method:#batch`, `mcp-method:#unknown`,
`mcp-method:#stream` (`#` cannot appear in a sanitised method, so a literal method
named `batch` is `mcp-method:batch`). A `tools/call` whose tool name starts with
`mcp-method:` is refused, so a label is never also a tool name. A JSON-RPC batch is
evaluated only under its `#batch` label, never per element, so a rule that targets a
method inside a batch does not match it. A JSON-looking request body the proxy cannot
parse at all (for example nested deeper than 128 levels) is `#unknown`, so its
response is still evaluated. The proxy's own scanner holds only the built-in patterns; it redacts those
itself and the gateway evaluates what would actually be sent.

Response-direction evaluation **always fails closed**. The proxy withholds the
response (HTTP `502`, body not forwarded) when the gateway answers `Deny`, answers
`Redact` (the proxy cannot apply the gateway's redaction, so it does not forward
the original), cannot be reached, errors or times out (10 s), or when the body
cannot be decoded or exceeds the inspection limit. If an endpoint is configured but
the proxy holds no live gateway connection, recognised responses are withheld
too. `AA_PROXY_MCP_FAIL_OPEN` does not change this: it governs only the
request-side `tools/call` check and proxy start-up without a gateway, and never
causes a failed response check to be forwarded. There is no response-side
fail-open setting.

Without a configured gateway endpoint (standalone mode) **no response scanning is
applied** to MCP responses. A `text/event-stream` response on an enforcing proxy is
judged **event by event** (each event is scanned and sent to the gateway as a
`ToolResult`; a denied or unjudgeable event ends the stream with a fixed JSON-RPC
error event, and nothing after it is forwarded), and plain-HTTP MCP is not covered. The `SecretAlert` the gateway raises for a response names the proxy's
synthetic identity (`aa-proxy`), not the agent.

**What the proxy decodes the way a lenient peer does** (so a value or a
`tools/call` hidden from a strict JSON parser is still judged):

- A UTF-8 BOM and invalid UTF-8 bytes are tolerated, and every JSON string escape
  (`\uXXXX`, `\/`, ...) is decoded by a linear lexical decoder that needs no
  successful parse: deeply nested, `NaN`, `1e400`, repeated-key and SSE
  `data:` framed bodies are covered. The raw and decoded texts are both scanned
  and, when they differ, both sent to the gateway (one request per distinct text).
- A `tools/call` request is denied (fail-closed) when its keys collide after
  Go-style case folding (ASCII case, U+017F, U+212A) or spell an envelope field
  inexactly, including collisions nested inside `arguments`; or when a repeated
  `method` key or an unparseable body carries a `tools/call` token.

**Encodings.** Peers disagree on how to decode a JSON body (Node honours the
declared charset, Python auto-detects UTF-16/32, httpx honours the declared
charset), so the proxy judges only bodies every peer reads identically. A request
is *JSON-typed* when any `Content-Type` value mentions `json` (a near-miss such as
`application/json5`, or a quoted parameter, counts: the Node MCP SDK accepts any
value merely containing `application/json`), an `Mcp-Session-Id` /
`MCP-Protocol-Version` header is present, or the body reads as a JSON document
under the encoding Python would detect. A JSON-typed request is denied unless it
has at most one `charset` parameter, that charset is absent, `utf-8`, or
ASCII-compatible (`us-ascii`, `iso-8859-1`, `latin1`, `windows-1252`) with a pure
7-bit body, and the body is UTF-8 (BOM allowed). **The charset rule applies to any
request that declares a charset, whatever its media type**, so a form or text POST
declaring `charset=utf-7` is denied too (negligible cost). Compatibility denials:
non-ASCII JSON declared ISO-8859-1/latin1/windows-1252; two `Content-Type` headers
on JSON; any POST declaring a non-allowlisted charset; `utf-7`, unknown charsets,
repeated charset parameters and UTF-16/32. Binary, multipart and form bodies
without a charset parameter are untouched. An MCP response is withheld under the same rules, applied
unconditionally, including `text/event-stream; charset=...`.

**Not covered:** peers that accept JSON5/JSONC (comments, single-quoted strings);
*inexact-case* argument keys with no collision (a Go struct binder or .NET binder
reading only `"PATH"` for a policy written against `path`) -- only collisions are
detected; a first-key-wins duplicate key inside `arguments` that is not a case
collision; and a secret split across separate `content[]` parts or string tokens.

`alert_only` is the exception that is not enforcement. The gateway records the
detection and raises an alert, then allows, so the matching content **continues
unchanged to the client**. It does not prevent disclosure and does not mask the
value. Use `block` or `redact_only` when the value must not reach the client.

### `sensitive_patterns` regex syntax

Each entry is a regular expression compiled by the Rust `regex` crate (RE2-style
— linear-time, no backtracking, no look-around or backreferences). An invalid
regex is a hard validation error
(`data.sensitive_patterns[i]: invalid regex: ...`). Backslashes must be escaped
for YAML, e.g. a US-SSN pattern is written `"\\b\\d{3}-\\d{2}-\\d{4}\\b"`.

### Built-in vs custom

The runtime ships a **built-in credential scanner** (`aa-security`) that always
runs, independent of `sensitive_patterns`. It is an Aho-Corasick literal matcher
covering common high-confidence secret prefixes, including:

- API keys: `sk-` (OpenAI), `sk-ant-` (Anthropic), `AKIA…` (AWS), GCP service
  accounts, Azure connection strings.
- Tokens: `ghp_` / `ghs_` (GitHub), `xoxb-` / `xoxp-` / `xoxa-` (Slack).
- Database URLs: `postgres://`, `mysql://`, `mongodb://`.
- Private keys: RSA, EC, OpenSSH, PKCS#8, PGP PEM blocks.
- PII: payment card numbers (Luhn-validated), email addresses, US Social
  Security numbers.
- High-entropy secrets: strings that match no known literal prefix but score
  above the entropy threshold — see `conformance/vectors/credential_detection/`
  for the exact corpus this is tuned against.

`sensitive_patterns` is the **custom** layer on top: your own regexes for
organisation-specific identifiers (employee IDs, internal hostnames, ticket
references) that the built-in set does not cover. It is not where to add SSNs
or emails — those are already built-in; a custom pattern for them would only
run redundantly alongside the scanner that already catches them.

### `locale_packs` — locale-specific deterministic recognizers

`locale_packs` turns on additional deterministic recognizers for a named
locale, on top of the always-on built-in scanner above. Currently one pack
ships:

| Tag | Adds |
|---|---|
| `zh-TW` | Taiwan National ID, new/old Alien Resident Certificate (ARC), business/tax identifier, mobile and landline phone numbers in local and `+886` form |

```yaml
data:
  locale_packs:
    - zh-TW
```

**Default is empty — opt in, not opt out.** The Taiwan business/tax-ID
checksum carries a measured false-positive residual (~22%) on the synchronous
enforcement path, so enabling it is a deliberate operator choice, not a
default every deployment inherits silently. An empty list adds no locale
recognizers and costs nothing extra per scan.

**An unrecognized tag fails closed, it does not skip.** A misspelled or
unsupported tag (e.g. `zh-tw` lowercase is accepted case-insensitively, but
`zh-CN` is not a recognized pack) denies every action the policy governs,
naming the unresolved tag in the reason, rather than silently scanning
without that pack. This is deliberate: a typo in this field must not degrade
into "detection ran, just not for what you configured" without anyone
noticing.

Semantic PII outside this table — person names, postal addresses, passport
numbers, health/insurance identifiers, and other contextual PII that needs
NLP/NER rather than a deterministic pattern — is **not supported** by any
locale pack today. It remains post-v1 under ADR 0032 D-1; no locale pack adds
it, and no built-in scanner class covers it.

### Performance notes

- The built-in scanner is **pre-compiled once** at construction; each scan pays
  **zero pattern-compilation cost** and runs in a single Aho-Corasick pass.
- Custom `sensitive_patterns` are compiled by the `regex` crate. Because that
  engine is backtracking-free, match time is **linear** in the input length —
  there is no catastrophic-backtracking risk. Still, keep the pattern list small
  and anchored where possible; each pattern is an independent scan over the
  payload.

## `budget`

Spend limits in **US dollars**. Backed by `BudgetPolicy`.

| Field | Type | Default | Example |
|---|---|---|---|
| `daily_limit_usd` | float > 0 | _(no cap)_ | `daily_limit_usd: 20.0` |
| `monthly_limit_usd` | float > 0, ≥ daily | _(no cap)_ | `monthly_limit_usd: 400.0` |
| `org_daily_limit_usd` | float > 0 | _(no cap)_ | `org_daily_limit_usd: 100.0` |
| `org_monthly_limit_usd` | float > 0, ≥ org daily | _(no cap)_ | `org_monthly_limit_usd: 2000.0` |
| `timezone` | IANA tz string | `UTC` | `timezone: "America/New_York"` |
| `action_on_exceed` | enum | `deny` | `action_on_exceed: suspend` |
| `window` | duration string | _(calendar day)_ | `window: "1h30m"` |

### Currency

All limits are USD. There is no currency selector — costs are computed from a
USD pricing table and compared against these USD caps.

### Per-agent vs global vs per-org

Spend is tracked per agent, and rolled up to team, org, and global totals.

- `daily_limit_usd` / `monthly_limit_usd` are the **global** caps (applied to
  the aggregate).
- `org_daily_limit_usd` / `org_monthly_limit_usd` add an **independent per-org**
  cap, enforced separately from the global cap. Either can trip first.

### Timezone & reset behaviour

`timezone` (an IANA name such as `Europe/London`) sets the boundary at which the
daily and monthly counters reset. It defaults to `UTC`. An unparseable name is a
validation error (`budget.timezone: '<x>' is not a valid IANA timezone name`).

- **Daily reset**: counters reset at local midnight in the configured timezone.
  Reset is **lazy** — it happens on the next spend event once the stored date is
  earlier than "today" in that timezone, so an idle agent's counter simply
  carries the old date until its next request.
- **Monthly reset**: triggers when the stored month differs from the current
  month in the configured timezone.
- **`window`** overrides the calendar-day rollover with a fixed rolling window
  (humantime duration, e.g. `5s`, `30m`, `1h`). Must be a positive duration.

### `action_on_exceed`

| Value | Behaviour |
|---|---|
| `deny` | **(default)** Deny individual over-budget requests but keep the agent active. |
| `suspend` | Suspend the agent entirely until the budget resets. |

Validation rules: every limit must be `> 0`; `monthly_limit_usd` must be
`≥ daily_limit_usd` (and the same for the org pair). Equal monthly/daily is
allowed; monthly without daily is allowed.

## `schedule`

Time-of-day gating. Backed by `SchedulePolicy` → `ActiveHours`.

| Field | Type | Default | Example |
|---|---|---|---|
| `active_hours.start` | `HH:MM` 24h | _(required if `active_hours` present)_ | `start: "09:00"` |
| `active_hours.end` | `HH:MM` 24h | _(required if `active_hours` present)_ | `end: "18:00"` |
| `active_hours.timezone` | IANA tz string | _(required if `active_hours` present)_ | `timezone: "Asia/Taipei"` |

When `active_hours` is set, the agent is permitted to run only inside the
`[start, end)` window in the given timezone. Omitting `schedule` entirely means
the agent is always active.

### Validation rules

- `start` and `end` must be **zero-padded** `HH:MM` (e.g. `09:00`, not `9:00`),
  hours `00–23`, minutes `00–59`.
- `start` must be **earlier than** `end` (string comparison on `HH:MM`). A
  window that wraps past midnight (e.g. `22:00`–`06:00`) is rejected — model
  overnight coverage as two policies or a single all-hours policy instead.
- All three fields are required once `active_hours` is present.

### IANA timezone strings

Use canonical IANA names: `UTC`, `America/New_York`, `Europe/London`,
`Asia/Taipei`, `Asia/Tokyo`, etc. Fixed offsets like `GMT+8` are **not** IANA
names and should be avoided.

### Multiple active windows

A single policy expresses **one** window. To grant several disjoint windows
(e.g. a morning and an afternoon block), apply multiple policies at different
scopes in the cascade, or widen to a single enclosing window.

### DST & timezone edge cases

Because the window is interpreted in a named IANA zone (not a fixed offset), it
follows daylight-saving transitions automatically — `09:00`–`18:00` stays
"9am to 6pm local" across the spring-forward and fall-back shifts. Two edge
cases are inherent to wall-clock time:

- **Spring forward** (clocks jump, e.g. `02:00`→`03:00`): a `start`/`end` that
  names the skipped hour refers to a wall-clock time that does not exist on that
  date. Prefer windows outside the local DST gap.
- **Fall back** (clocks repeat an hour): a time inside the repeated hour occurs
  twice. The window still opens and closes, but the repeated wall-clock hour is
  ambiguous. Avoid placing a boundary inside the local fall-back hour for
  predictable behaviour.

Keeping boundaries away from the very early-morning DST transition hours sidesteps
both cases.

## `capabilities`

Coarse-grained allow/deny of action categories. Backed by
`aa_core::CapabilitySet`. Merged across the scope cascade with
parent-deny-wins semantics.

| Field | Type | Default | Example |
|---|---|---|---|
| `allow` | list of capability strings | `[]` | `allow: ["file_read"]` |
| `deny` | list of capability strings | `[]` | `deny: ["terminal_exec"]` |

Recognised capability strings:

| String | Capability |
|---|---|
| `file_read` | read the filesystem |
| `file_write` | write (create / truncate / append) the filesystem |
| `file_delete` | delete / unlink files from the filesystem |
| `network_outbound` | outbound network |
| `network_inbound` | inbound network |
| `terminal_exec` | execute shell commands |
| `agent_spawn` | spawn child agents |
| `mcp_tool:<name>` | use a named MCP tool, e.g. `mcp_tool:git` |
| `model:<name>` | use a named model, e.g. `model:gpt-4o` |

An unknown capability string, or an `mcp_tool:` / `model:` with an empty name,
is a validation error.

`file_delete` is a distinct verb from `file_write`, so a policy can allow writes
while denying deletes (or the reverse). Two fail-closed rules apply:

- A `file_write` **allow** does **not** grant delete — a delete action is denied
  unless the policy explicitly allows `file_delete`.
- A `file_write` **deny** still blocks delete (defense in depth), so a policy
  that denies `file_write` to lock down all mutations keeps blocking deletes
  even if it never names `file_delete`.

To allow writes but forbid deletion:

```yaml
capabilities:
  allow:
    - file_read
    - file_write
  deny:
    - file_delete
```

## `filesystem`

Scopes filesystem access **by path**, where [`capabilities`](#capabilities) can
only allow or deny a verb outright. Backed by `FilesystemPolicy`. Added by
[AAASM-5751](https://lightning-dust-mite.atlassian.net/browse/AAASM-5751) and
recorded in the ADR 0035 amendment of the same ticket.

| Field | Type | Default | Example |
|---|---|---|---|
| `read.allow` | list of absolute paths | _(omitted → not stated)_ | `allow: ["/workspace"]` |
| `write.allow` | list of absolute paths | _(omitted → not stated)_ | `allow: ["/workspace/build"]` |

```yaml
filesystem:
  read:
    allow:
      - /workspace
      - /usr/share/dict
  write:
    allow:
      - /workspace/build
```

`write` covers create, rename, write **and** delete together — the policy
vocabulary does not separate those verbs, and neither does the execution
boundary they lower onto.

### Three states, and they are not the same

| Authored form | Meaning |
|---|---|
| The section or a verb key is **absent** | The operator stated nothing about paths for that verb. **This is not a grant** — whether the domain is otherwise restricted is decided by `capabilities`. |
| `allow:` is present and **non-empty** | Only those subtrees may be reached; everything else must be prevented. |
| `allow:` is present and **empty** (`allow: []`, or a verb key with no `allow:`) | A restriction is in force and permits nothing — the *most* restrictive posture available here. |

An empty `allow:` is deny-all, not "no restriction" — the same reading an empty
[`network.allowlist`](#network) gets.

### Path rules

- Paths must be **absolute**. A relative prefix has no machine-independent
  meaning and is a validation error.
- A path permits itself and **everything beneath it**. Matching is
  component-aware: `/workspace` permits `/workspace/src` but not
  `/workspace-other`.
- `..` components are **rejected**, not resolved. `/workspace/../etc` denotes
  `/etc`; a prefix that reads as workspace-scoped must not silently permit
  anything else. Write `/etc` if that is what you mean.
- Redundant entries are collapsed: `["/workspace", "/workspace/src"]` is
  `["/workspace"]`.
- A malformed entry fails the whole load rather than being dropped, so a typo
  cannot quietly widen or narrow the scope you wrote.

### Interaction with `capabilities`

A whole-domain denial **outranks** the path scope. A document that both denies
`file_read` and scopes `filesystem.read` prevents *all* reads — lowering the
narrower node would otherwise permit paths the same document forbids. The same
applies to an in-force `capabilities.allow` list that omits the verb.

### Cascade behaviour

Across the `Global → Org → Team → Agent → Tool` cascade the merge is
most-restrictive-wins: the effective scope is the **intersection** of every tier
that declares one, computed over subtrees. A Global tier permitting `/workspace`
and a Team tier permitting `/workspace/src` and `/tmp` merge to `/workspace/src`
alone — the narrower tier shrinks the broader one, and cannot add `/tmp`, which
Global never permitted.

A tier that declares no `filesystem:` section contributes nothing and cannot
widen a tier that does. Tiers whose scopes are **disjoint** intersect to empty,
which is deny-all.

### What a path scope still cannot express

Reported per domain by `aasm run --dry-run` rather than assumed:

- No globs, extensions or file modes — absolute directory prefixes only.
- No statement of what a symlink or bind mount out of a permitted prefix means;
  a backend resolves that.
- No separation of create / rename / write / delete.
- The sensitive-path defaults in the eBPF layer (`/etc`, `/root/.ssh`,
  `/var/run/secrets`) are that layer's own floor, **not** policy content, and
  are deliberately not re-derived as policy.

## `syscalls`

Names the kernel calls a workload may issue. Backed by `SyscallAllowlist`, the
canonical node added by
[AAASM-3624](https://lightning-dust-mite.atlassian.net/browse/AAASM-3624).
Reachable through a gateway-loaded document since
[AAASM-5753](https://lightning-dust-mite.atlassian.net/browse/AAASM-5753) —
before that the section was accepted by the standalone canonical parser and
rejected by the gateway validator as an unknown key, and the projection between
them discarded the node.

| Field | Type | Default | Example |
|---|---|---|---|
| `allow` | list of syscall names | _(omitted → not stated)_ | `allow: ["read", "write"]` |

```yaml
syscalls:
  allow:
    - read
    - write
    - close
    - exit_group
```

### The vocabulary is closed

Fifteen names, lowercase, matching the kernel's own: `read`, `write`, `close`,
`openat`, `fstat`, `lseek`, `mmap`, `munmap`, `brk`, `rt_sigaction`,
`rt_sigprocmask`, `exit`, `exit_group`, `clock_gettime`, `getrandom`.

A name outside that set **fails the load** and reports its index
(`syscalls.allow[1]`), rather than being dropped. Dropping it would shrink the
allowlist to a posture the operator did not write, and the set is small enough
that a rejected name has no plausible admissible reading. Duplicates are
collapsed, and ordering is normalized, so two spellings of one allowlist are one
policy.

Widening the vocabulary is a reviewable code change, not a policy edit. The
consequence is worth stating plainly: a call the list cannot name — `ptrace`,
`execve` — cannot be written into a policy in either direction, so this section
scopes what a workload may do without letting an author enumerate the calls that
most warrant attention. `aasm run --dry-run` reports that as a residual gap for
the domain rather than leaving it implied.

### Two states, and they are not the same

| Authored form | Meaning |
|---|---|
| The section is **absent** | The operator stated nothing about syscalls. **This is not a grant.** |
| `allow:` is present and **non-empty** | Only those calls are permitted; the rest must be prevented. |
| `allow:` is present and **empty** (`allow: []`, or `syscalls: {}`) | A restriction is in force and permits nothing — the *most* restrictive posture available here. |

An empty `allow:` is deny-all, not "no restriction" — the same reading an empty
[`filesystem.read.allow`](#filesystem) gets. The execution boundary reports the
two differently: an absent section lowers to no requirement and the coverage
token `not_stated`, while an empty one lowers to a whole-domain requirement.

### Where it is consumed

- The eBPF `SYSCALL_ALLOWLIST` map, compiled by the kernel lowering. That guard
  is **opt-in and asynchronous** — it terminates the process after the offending
  call rather than refusing it beforehand, so its claim level is *Detected* plus
  termination, not *Denied before execution*. ADR 0033 §5.1 records the limit.
- The `aa-isolation` execution boundary, which lowers a stated allowlist to
  enumerated `permit-only:` selectors for a launch backend to realize.

## `approval`

Per-policy overrides for the approval-escalation routing. Backed by
`ApprovalPolicy`. When omitted, team routing defaults apply.

| Field | Type | Default | Example |
|---|---|---|---|
| `timeout_seconds` | integer | _(team default)_ | `timeout_seconds: 600` |
| `escalation_role` | string | _(team default)_ | `escalation_role: org-admin` |

Note the distinction between the top-level `approval_timeout_secs` (the global
approval timeout for the document, default `300`) and the `approval.timeout_seconds`
override inside this section.

## Three complete example policies

These ship under `policy-examples/` and all pass `aasm policy validate`.

### Strict

Deny all unknown tools, $5/day budget, block all sensitive data. See
[`policy-examples/strict.yaml`](https://github.com/ai-agent-assembly/agent-assembly/blob/HEAD/policy-examples/strict.yaml).

```yaml
apiVersion: agent-assembly/v1
kind: Policy
metadata:
  name: strict
  version: "1.0.0"
  description: >
    Lock everything down. Deny all unknown tools, cap spend at $5/day,
    and block any payload that trips the sensitive-data scanner. Use this
    as the baseline for high-risk or untrusted agents.
spec:
  scope: global

  network:
    # Empty-but-present allowlist still allows any host (an empty list means
    # "no restriction"). To actually restrict egress, list the exact hosts.
    allowlist:
      - api.openai.com
      - api.anthropic.com

  budget:
    daily_limit_usd: 5.0
    monthly_limit_usd: 100.0
    timezone: "UTC"
    action_on_exceed: suspend

  data:
    # Block the payload outright when the scanner finds a credential.
    credential_action: block
    sensitive_patterns:
      - "sk-[A-Za-z0-9]{20,}"
      - "AKIA[0-9A-Z]{16}"
      - "-----BEGIN [A-Z ]*PRIVATE KEY-----"

  # Capability floor: deny the dangerous categories regardless of per-tool rules.
  capabilities:
    deny:
      - terminal_exec
      - file_write
      - network_inbound

  # Deny every tool that is not explicitly allowed below.
  tools:
    "*":
      allow: false
    read_file:
      allow: true
      limit_per_hour: 60
    http_get:
      allow: true
      limit_per_hour: 30
      requires_approval_if: "url contains \"internal\""
```

### Balanced

Allowlist common tools, $20/day budget, PII detection on (redact). See
[`policy-examples/balanced.yaml`](https://github.com/ai-agent-assembly/agent-assembly/blob/HEAD/policy-examples/balanced.yaml).

```yaml
apiVersion: agent-assembly/v1
kind: Policy
metadata:
  name: balanced
  version: "1.0.0"
  description: >
    A pragmatic default for trusted internal agents. Allowlist the common
    tools, cap spend at $20/day, and detect PII / credentials by redacting
    rather than blocking so workflows keep running.
spec:
  scope: global

  network:
    allowlist:
      - api.openai.com
      - "*.anthropic.com"
      - "*.slack.com"
      - api.github.com

  schedule:
    active_hours:
      start: "08:00"
      end: "20:00"
      timezone: "America/New_York"

  budget:
    daily_limit_usd: 20.0
    monthly_limit_usd: 400.0
    timezone: "America/New_York"
    action_on_exceed: deny

  data:
    # Redact-only: forward a scrubbed payload upstream instead of refusing it.
    credential_action: redact_only
    sensitive_patterns:
      # PII detection: US SSN and a generic email address.
      - "\\b\\d{3}-\\d{2}-\\d{4}\\b"
      - "\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}\\b"

  tools:
    read_file:
      allow: true
      limit_per_hour: 120
    http_get:
      allow: true
      limit_per_hour: 60
    web_search:
      allow: true
      limit_per_hour: 30
    write_file:
      allow: true
      requires_approval_if: "path starts_with \"/etc\" OR path contains \"..\""
    shell:
      allow: true
      limit_per_hour: 10
      requires_approval_if: "command contains \"rm\" OR command contains \"sudo\""
```

### Audit-only

Log everything, enforce nothing. See
[`policy-examples/audit-only.yaml`](https://github.com/ai-agent-assembly/agent-assembly/blob/HEAD/policy-examples/audit-only.yaml).

```yaml
apiVersion: agent-assembly/v1
kind: Policy
metadata:
  name: audit-only
  version: "1.0.0"
  description: >
    Observe everything, enforce nothing. Every tool is allowed and the
    sensitive-data scanner only raises an alert without modifying or blocking
    the payload. Use this to map an agent's behaviour before tightening rules.
spec:
  scope: global

  # No `network:` clause → egress is unrestricted (default-open).
  # No `budget:` clause → no spend cap is enforced.

  data:
    # alert_only: forward the unmodified payload and raise an alert side-effect.
    # Deliberate downgrade documented for low-risk, audit-only modes.
    credential_action: alert_only
    sensitive_patterns:
      - "sk-[A-Za-z0-9]{20,}"

  tools:
    # Wildcard allow: every tool is permitted; findings are logged, not enforced.
    "*":
      allow: true
```

## See also

- [L0–L3 Capability Matrix](governance/capability-matrix.md) — what each
  governance level can do.
- [Policy RBAC Role Matrix](policy-rbac.md) — who may mutate policy at each scope.
- [`aasm policy`](cli/policy.md) — the full policy command group
  (`validate`, `apply`, `simulate`, `history`, …).
