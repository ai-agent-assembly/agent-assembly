# agent-assembly

**agent-assembly** is the open-source core of the AI Agent Assembly governance platform. It enforces policy on AI agents — what they may call, spend, and connect to — and records every decision it makes in a hash-chained, tamper-evident audit trail (unkeyed SHA-256, JSONL sink only, retention deletes rows — see [Audit](introduction/concepts.md#audit)).

This book is the contributor and operator reference for the core. If you build *with* a language SDK instead, read the per-SDK guides below.

New here? Start with the **[Introduction](introduction/)** — it explains what Agent Assembly is, the problem it solves, the core concepts, and the three enforcement mechanisms. Then move on to the [Quick Start](quick-start/requirements.md).

> **Other docs:** [Docs Hub](https://docs.agent-assembly.com/stable/) · [Python SDK](https://docs.agent-assembly.com/python-sdk/stable/) · [Node SDK](https://docs.agent-assembly.com/node-sdk/stable/) · [Go SDK](https://docs.agent-assembly.com/go-sdk/stable/)

## Run it locally

Point the gateway at a bundled reference policy and you have a governing daemon listening on `127.0.0.1:50051`:

```bash
git clone https://github.com/ai-agent-assembly/agent-assembly.git
cd agent-assembly
cargo run -p aa-gateway -- --policy policy-examples/low-risk.yaml
```

This is the gRPC gateway for SDK shims and `aa-proxy`; it does not serve the HTTP API, so `aasm status` reports `Health: unreachable` for it. From an installed release, start the HTTP API and dashboard with `aasm start`, check it with `aasm status`, and stop it with `aasm stop` (see [aasm start / stop](cli/start-stop.md)); policies are YAML.

From there, attach an SDK shim, the `aa-proxy` sidecar, or eBPF to start observing agent actions. The [Architecture](architecture/) chapter explains how those three mechanisms fit together.

## Where to go next

| You want to… | Read |
|---|---|
| Understand what this is and why | [Introduction](introduction/) |
| Get a gateway running quickly | [Quick Start](quick-start/requirements.md) |
| Look up an `aasm` command | [CLI Reference](cli/overview.md) |
| Follow a task end-to-end | [Usage Guide](usage-guide/overview.md) |
| Understand the threat model and defenses | [Security Model](security/overview.md) |
| See how the crates fit together | [Architecture](architecture/) |
| Check which SDK versions are compatible | [Compatibility matrix](compatibility.md) |
| Read the wire-protocol contract | [Protocol changelog](protocol/CHANGELOG.md) |
| See latency and build-time numbers | [Benchmarks — baseline](benchmarks/BASELINE.md) |

## Audience

This book targets contributors and operators of `agent-assembly`. SDK users (Python, TypeScript, Go) should refer to the per-SDK guides in the sibling repositories.

## See also

- [README](https://github.com/ai-agent-assembly/agent-assembly/blob/HEAD/README.md) — top-level project overview, prerequisites, quickstart
- [CONTRIBUTING](https://github.com/ai-agent-assembly/agent-assembly/blob/HEAD/CONTRIBUTING.md) — development workflow, branch naming, PR rules
- API reference — generate locally with `cargo doc --workspace --no-deps --open`

## Diagram rendering

This book renders Mermaid diagrams via the `mdbook-mermaid` preprocessor:

```mermaid
graph LR
    SDK[SDK shim] --> Gateway[aa-gateway]
    Proxy[aa-proxy] --> Gateway
    eBPF[aa-ebpf] --> Gateway
    Gateway --> Audit[(Audit log)]
```
