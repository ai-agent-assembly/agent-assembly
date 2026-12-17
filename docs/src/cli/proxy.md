# aasm proxy

Manage the `aa-proxy` sidecar — its lifecycle, the per-host CA trust, and log
tailing. The proxy intercepts outbound HTTPS via MitM and denies traffic that
fails policy, without agent code changes — one of the three enforcement
mechanisms.

## Synopsis

```text
aasm proxy <SUBCOMMAND> [OPTIONS]
```

| Subcommand | Purpose |
|---|---|
| [`start`](#aasm-proxy-start) | Spawn the proxy sidecar (background or foreground). |
| [`stop`](#aasm-proxy-stop) | Stop the running proxy. |
| [`status`](#aasm-proxy-status) | Show whether the proxy is running. |
| [`install-ca`](#aasm-proxy-install-ca) | Install the proxy CA into the OS trust store. |
| [`uninstall-ca`](#aasm-proxy-uninstall-ca) | Remove the proxy CA from the OS trust store. |
| [`logs`](#aasm-proxy-logs) | Tail the proxy log file. |
| [`revoke-credential`](#aasm-proxy-revoke-credential) | Revoke a brokered provider credential in the running proxy (Unix). |

---

## aasm proxy start

Spawn `aa-proxy` in the background (or foreground with `--no-detach`). The
binary is resolved from `$PATH`, then `~/.cargo/bin` — trusted, absolute
locations only. A cwd-relative `./target/release` fallback was deliberately
removed as a security fix (AAASM-4020): resolving relative to the current
working directory would let whoever controls where `aasm` runs substitute an
attacker-planted `aa-proxy`.

| Flag | Type | Default | Description |
|---|---|---|---|
| `--listen <LISTEN>` | string | `127.0.0.1:8899` (env `AA_PROXY_ADDR`) | Address the proxy listens on. **Must be loopback with a named port** — see below. |
| `--allow-remote-clients` | flag | off | State that a non-loopback `--listen` is intended. Does not currently permit one — see below. |
| `--gateway <GATEWAY>` | string | env `AA_GATEWAY_URL` | Gateway URL to forward policy decisions to. |
| `--ca-dir <CA_DIR>` | path | env `AA_CA_DIR` | Directory for CA certificate and key storage. |
| `--no-detach` | flag | off | Run in the foreground instead of daemonizing. |
| `--log-file <LOG_FILE>` | path | — | Redirect proxy stdout/stderr to this file (background mode only). |

```bash
aasm proxy start --listen 127.0.0.1:8899 --gateway http://localhost:50051
```

### The listen address must be loopback, and must name its port

`--listen` is checked before anything is spawned and before a state file is
written, so a refused start leaves nothing behind (AAASM-5348). Two addresses
that used to start a proxy no longer do:

* **A non-loopback address** — `0.0.0.0`, a LAN address, `[::]`. The proxy reads
  intercepted traffic under a CA this machine trusts and injects your provider
  credentials into forwarded requests, so anything that can reach the listener
  can do both.
* **Port `0`** — it asks the OS for any free port, but the recorded endpoint
  would still say `0`. The proxy would bind a real port that nothing can name:
  `aasm run` refuses a port-0 endpoint, `aasm proxy stop` could not reach the
  process, and the start would report failure while the proxy kept running.

Both previously succeeded and produced an endpoint `aasm run` would then refuse
to route a governed tool at — a proxy that worked for everything except the one
job it exists to do. `aasm proxy start` and `aasm run` now apply the same test,
so an address one accepts is an address the other trusts.

### `--allow-remote-clients` states intent, and still refuses

Intent is not authorization. A proxy reachable from other hosts also needs TLS
on its listener and client authentication — **`aa-proxy` implements neither**,
so the flag currently changes only which refusal you get:

```console
$ aasm proxy start --listen 0.0.0.0:8899 --allow-remote-clients
error: refusing to listen on 0.0.0.0:8899: --allow-remote-clients was given, but
a proxy reachable from other hosts also requires protection aa-proxy does not
implement: TLS on the proxy listener, client authentication and authorization.
Being reachable is not being trusted — without those, every host that can route
to 0.0.0.0:8899 is an authorized client of an interception endpoint that holds
CA material and provider credentials. Listen on a loopback address instead.
```

The flag exists rather than being omitted because a refusal that names the two
missing protections is more useful than one that says only "not supported", and
because the guard relaxes on its own once either protection is implemented. To
reach another machine's proxy today, forward the loopback port over SSH.

> **`AA_PROXY_ADDR` is not covered by this check.** The guard lives in
> `aasm proxy start`; running the `aa-proxy` binary directly with a non-loopback
> `AA_PROXY_ADDR` — which is what the container image and the self-hosting
> example do — still binds it. Tracked as AAASM-5370.

---

## aasm proxy stop

Stop the running proxy sidecar. Takes no flags.

```bash
aasm proxy stop
```

---

## aasm proxy status

Show whether the proxy sidecar is running (confirmed via a TCP connect probe).

| Flag | Type | Default | Description |
|---|---|---|---|
| `--json` | flag | off | Emit machine-readable JSON output. |

```bash
aasm proxy status --json
```

---

## aasm proxy install-ca

Install the proxy CA certificate into the OS trust store so intercepted TLS
connections validate.

| Flag | Type | Default | Description |
|---|---|---|---|
| `--ca-dir <CA_DIR>` | path | env `AA_CA_DIR` | Directory where the CA certificate and key are stored. |
| `--yes` | flag | off | Skip the confirmation prompt. |

```bash
aasm proxy install-ca --yes
```

---

## aasm proxy uninstall-ca

Remove the proxy CA certificate from the OS trust store. Same options as
`install-ca`.

| Flag | Type | Default | Description |
|---|---|---|---|
| `--ca-dir <CA_DIR>` | path | env `AA_CA_DIR` | Directory where the CA certificate and key are stored. |
| `--yes` | flag | off | Skip the confirmation prompt. |

```bash
aasm proxy uninstall-ca --yes
```

---

## aasm proxy logs

Tail the proxy log file, with optional level/time filtering.

| Flag | Type | Default | Description |
|---|---|---|---|
| `-f, --follow` | flag | off | Stream new log entries continuously (like `tail -f`). |
| `--lines <LINES>` | integer | `50` | Number of lines to show from the end of the log. |
| `--level <LEVEL>` | string | — | Filter to lines at or above this level: `error`, `warn`, `info`, `debug`. |
| `--since <DURATION>` | string | — | Show only entries since a relative duration (e.g. `5m`, `1h`, `30s`). |

```bash
aasm proxy logs --follow --level warn --since 10m
```

---

## aasm proxy revoke-credential

Revoke the provider credential the running proxy injects for a host. Every later request to that host is refused with `403` and a `credential_revoked` body instead of being forwarded, so the agent's own headers are never passed through in its place. The request that is already in flight when you revoke completes.

| Flag | Type | Default | Description |
|---|---|---|---|
| `--host <HOST>` | string | required | The host whose credential to revoke, for example `api.anthropic.com`. |
| `--socket <PATH>` | path | the proxy's control socket | Control socket of the running proxy. |
| `--agent <ID>` | string | — | Revoke in the proxy `aasm run` started for this registered agent id, instead of the standalone proxy. Revokes in every launch of that agent whose proxy still answers (not only the newest), and fails if any of them cannot be reached. Cannot be combined with `--socket`. |

```bash
aasm proxy revoke-credential --host api.anthropic.com
```

`aasm proxy start` gives the proxy a control socket and a durable revocation record beside its state file (`AA_PROXY_CONTROL_SOCKET`, `AA_PROXY_REVOCATIONS_FILE`). A revocation is written to that record, so restarting the proxy re-applies it before the proxy accepts a connection. A record that cannot be read, is writable by group or others, or has an invalid line stops the proxy from starting, because not knowing what was revoked must not read as nothing being revoked.

| Exit code | Meaning |
|---|---|
| `0` | Revoked (or already revoked) and written to the durable record. |
| `1` | Nothing was revoked: no credential is configured for the host, the request was refused, or the proxy could not be reached. |
| `3` | Revoked in the running proxy but **not** written to a durable record, so a restart can bring the credential back. |

What this does and does not do:

- It can only remove access. There is no command to install, rotate or read a credential, and nothing the command prints is derived from a secret.
- A host with no configured credential is reported and left alone, so a mistyped host does not start refusing traffic.
- The control socket is owner-only and refuses any peer that is not the proxy's own user, but it does not authenticate the operator: a process running as the same user can connect. Because the protocol can only remove access, a connecting process can only deny service. A second `aasm proxy start` is refused while a recorded proxy is still running, and `aa-proxy` will not replace a control socket that something still answers on. If the state directory is not private to this user, or the socket path would be too long for a Unix socket address, the control surface is unavailable: `aasm proxy start` refuses to start a proxy that would broker a provider credential (`AA_PROXY_PROVIDER_KEYS` set), because a credential that cannot be revoked while the proxy runs must not be started silently, and otherwise starts the proxy without it and says so.
- A per-launch proxy started by `aasm run` has a control socket inside its own private launch directory, reached with `--agent`. That proxy lives for one launch and is never restarted, so it keeps no durable record: revoking there exits `3` (revoked in the running proxy, memory only), which is accurate and expected. A later `aasm run` starts from whatever credentials it is given, so stop provisioning a credential to stop it reaching future launches. `--agent` finds sockets by directory name under the launch state directory, trusting only directories this user owns and nobody else can write, and revokes in every live one. That is not a defence against a process running as the same user: it can unlink the real `ctl.sock` and bind its own, which leaves the real proxy unreachable while the impostor answers "revoked". `--agent` and `--socket` do not verify who answers, because no launch record the agent cannot forge exists without a confined launch; under isolation `none`, revoking a per-launch proxy is best-effort against a hostile same-user agent. The default standalone form does verify: it requires the answering process to be the proxy recorded in the state file, and refuses without sending anything otherwise. Even that is bounded by the existing proxy trust model, which a same-user process that can forge the state file can still defeat. When the launch directory's socket path is too long for a Unix socket address (about 100 bytes), a launch that brokers a provider credential uses a short socket under `/tmp/aa-ctl-<uid>/` instead, named from the launch directory so `--agent` finds it again. That directory is created owner-only and checked on every use (a real directory, not a symlink, owned by this user, no group or other access); one that fails the check is refused, never adopted. A launch that brokers a credential is refused unless a working revoke path exists: after the proxy reports ready it must answer a ping as the very process `aasm` started, otherwise it is stopped and the launch fails. A launch that brokers no credential keeps the old behaviour (a control socket when the launch directory path fits, none otherwise, and no extra directory is created). If `aasm` is killed hard, a leftover fallback socket file can remain; discovery ignores it unless its launch directory exists.
- `aasm run` and `aasm proxy ...` take the operator's provider keys from `AA_PROXY_PROVIDER_KEYS`, overwrite the exec-time copy in their own process, remove the variable from the governed tool's and the proxy's environment, and hand the keys to `aa-proxy` once over its standard input. This keeps the keys out of `ps -Eww` and `/proc/<pid>/environ`, which any process of the same user can read. It does not stop a same-user process that attacks actively (a debugger where permitted, killing or replacing the proxy), it does not scrub other `aasm` commands, and an `aa-proxy` started directly still reads the environment variable (with a warning). A separate user or a sandbox backend is the real boundary.


---

## Which connections a governed proxy serves

The per-launch proxy that `aasm run` starts holds the launch's grant, so the gateway binds every check it sends to the agent the launch registered. Since AAASM-6496 it also checks, at accept and before it reads the request, **which process opened the connection**. This is the whole of what it checks:

> A process of the launch's process tree, owned by the proxy's own user, holds the client end of the connection.

The launch's process tree is the live processes that descend, through their current parent links, from the `aasm run` that started the proxy (`AA_PROXY_PARENT_PID`). The root is remembered with its start time, so a recycled pid is not taken for it. The client end is matched by direction (the connecting socket's local endpoint is the peer address, its foreign endpoint the proxy's), because the proxy is itself in the tree and holds the other end of every connection. A connection that fails the check gets a `403` with the body `{"error":"connection_origin_not_in_launch_tree"}` and an audit record, and never reaches a gateway check or a dial. The audit record's refusal rule tells a connection the check examined from one it could not examine: `connection_origin_not_in_launch_tree` (the connection is not shown to come from the launch tree: no process of the tree holds the client end, the peer is not on loopback, or the launch root has exited or its pid was recycled so the tree can no longer be built, in which case every later connection is refused this way), `connection_origin_check_capacity_exceeded` (too many checks were already running, so this connection was refused without being examined), `connection_origin_lookup_failed` (the process table or the connection's local address could not be read) and `connection_origin_check_unsupported` (the platform has no check, so every connection is refused). The `403` body is the same for all four; every one of them refuses (fails closed).

The audit record of an allowed request carries `agent_identity.origin`: `launch_process_tree` when its connection passed the check, `not_verified` when no check ran for it. `agent_identity.assurance` stays `bound`, and neither value means the caller's identity was verified.

What this does **not** establish:

- Code inside the tree passes. That includes any subprocess the agent starts, and a tree process that hands its connected socket to an outsider.
- A same-user process that can `ptrace` a tree process can connect from inside it.
- It says nothing about the grant. A process that obtains the grant can still call the gateway as the agent until the grant expires.
- It is checked once per connection, at accept.

Legitimate clients that are refused (the check fails closed):

- A daemonized or reparented descendant: after its parent exits, its parent is `init` or `launchd`, not the tree.
- A client in another network namespace or a VM, which reaches the proxy from a non-loopback address or a socket the proxy cannot see.
- A client that closes its socket before the lookup finishes, and a process the proxy cannot read (another user, a `hidepid` `/proc`).

A refused connection is answered `403` with the same body in every case, so the client learns only that it was refused. The audit record's `refusal_rule` says why. The first value means the connection was not shown to come from the launch tree; the other three mean the check could not examine the connection, and say nothing about where it came from:

| `refusal_rule` | Meaning |
|---|---|
| `connection_origin_not_in_launch_tree` | The connection is not shown to come from the launch tree (a non-member, a non-loopback peer, or a launch root that has exited or been recycled). |
| `connection_origin_check_capacity_exceeded` | The bound on concurrent checks (128) was reached, so the connection was refused without being examined. |
| `connection_origin_lookup_failed` | The process table or the connection's local address could not be read, so the connection was refused without being examined. |
| `connection_origin_check_unsupported` | The platform has no check, so every connection is refused. |

All four refuse; none widens what is claimed.

Linux reads `/proc/net/tcp` and `/proc/net/tcp6` and the descriptors of tree processes; macOS reads each tree process's socket descriptors through `libproc`. On any other platform a governed proxy refuses every connection. A governed proxy started with no `AA_PROXY_PARENT_PID` refuses to start. A proxy with no grant (standalone `aasm proxy start`) is unchanged: it has no tree, serves any local process, and records `not_verified`.
