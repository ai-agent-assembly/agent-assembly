#!/usr/bin/env python3
"""J27 scrub-or-deny lane for the Node and Go SDKs (AAASM-6469).

Same contract and same four checks as `j27-sdk-scrub-or-deny-lane.py` (the Python lane, whose Stack, policy and
helpers this file reuses): under a `redact_only` policy the runtime must deny and the SDK must not execute the tool
body, observed through a sentinel file the tool body writes. Everything runs as local processes with a fabricated
AWS-style key, no network and no provider key.

Inputs are artifacts: the candidate `aa-gateway` / `aa-runtime`, a SDK checkout (read only; it is copied), and the
native shim built from that checkout's own crate at its own pinned core SHA (`--native`):

  --sdk node  --sdk-checkout <node-sdk>  --native <libaa_ffi_node.dylib>   (loaded as native/aa-ffi-node/index.node)
  --sdk go    --sdk-checkout <go-sdk>    --native <dir holding libaa_ffi_go.{a,dylib}>

The checkout's own prebuilt native files are never used: they can predate the pin (the checked-in Node `index.node`
did not know the gateway's registration challenge, so every call was denied as an unregistered agent and the
"deny" proved nothing). `allowed-control` guards that case: it must EXECUTE the tool under the same policy.

Known Node SDK defect this lane exposes (node-sdk bed6f9a21): `buildConnectedClient` calls the native
`connect(socketPath, undefined, sdkVersion)`, so the runtime handshake is signed for an empty agent id and the runtime
drops it ("handshake proof did not verify"); every governed call then denies under enforce, allow-control included. The
lane therefore FAILS `allowed-control` for Node until the SDK forwards the agent id. `--diagnostic-patch-connect-agent-id`
patches the SDK COPY to show that this is the only blocker; its verdict is DIAGNOSTIC_PATCHED_SDK_*, never LANE_PASS.

Mutation check (`--mutate`): rewrites the SDK copy so the tool-call gate ignores a deny. The lane must then FAIL on
`redact-only-secret-deny`; a lane that still passes would not be observing the tool body.

Usage:
  python3 -I scripts/qa/j27-node-go-lane.py --sdk node|go --gateway G --runtime R --sdk-checkout D --native N
      [--node node] [--go go] [--mutate] [--diagnostic-patch-connect-agent-id] [--out report.json]

Exit codes: 0 LANE_PASS | 1 LANE_FAIL or MUTATION_DETECTED | 2 setup/usage error | 3 DIAGNOSTIC_PATCHED_SDK_PASS
(never a PASS) | 4 MUTATION_UNDETECTED | 5 MUTATION_WRONG_REASON. See verdict_and_exit().
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent


def _load_python_lane() -> Any:
    spec = importlib.util.spec_from_file_location("j27_python_lane", HERE / "j27-sdk-scrub-or-deny-lane.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


lane = _load_python_lane()
FAKE_AWS_KEY: str = lane.FAKE_AWS_KEY
NODE_DRIVER = HERE / "fixtures" / "j27" / "node_driver.mjs"
GO_DRIVER = HERE / "fixtures" / "j27" / "go_driver.go.txt"
ENV_BASE = {"PATH": "/usr/bin:/bin"}

NODE_MUTATION = ("if (decision.denied) {", "if (false && decision.denied) {")
GO_MUTATION = ("if err := t.runGovernanceGate(ctx, input, runID); err != nil {",
               "if err := t.runGovernanceGate(ctx, input, runID); false && err != nil {")
# Diagnostic only: the Node SDK passes `undefined` as the agent id to the native `connect`, so the runtime handshake is
# signed for an empty id and the runtime drops it. This patch forwards the agent id; a run with it is never a lane PASS.
NODE_CONNECT_PATCH = (".connect(socketPath, undefined, sdkVersion)", ".connect(socketPath, process.env.AA_AGENT_ID_DIAG, sdkVersion)")
NODE_COPY = ("src", "package.json", "tsconfig.json", "tsconfig.build.json")
GO_SKIP = {".git", ".worktrees", "website", "docs", "design", "verification-reports", "target", "node_modules", ".claude", ".codex", ".codegraph"}


def mutate_file(path: Path, needle: str, replacement: str) -> str | None:
    text = path.read_text()
    if text.count(needle) != 1:
        return f"mutation target not found exactly once in {path.name}; the lane's mutation is stale"
    path.write_text(text.replace(needle, replacement, 1))
    return None


Argv = Callable[[Any, Path, Path, str], list[str]]


def run_in(cwd: Path, argv: list[str], env: dict[str, str], timeout: int) -> tuple[int, str]:
    p = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout, check=False)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def prepare_node(tmp: Path, a: argparse.Namespace) -> tuple[Path, Argv]:
    """Copy the SDK sources, compile them fresh (the checkout's dist can lag its src), install the built native shim."""
    sdk = tmp / "node-sdk"
    sdk.mkdir()
    for name in NODE_COPY:
        src = a.sdk_checkout / name
        if src.is_dir():
            shutil.copytree(src, sdk / name)
        else:
            shutil.copy2(src, sdk / name)
    (sdk / "node_modules").symlink_to(a.sdk_checkout / "node_modules")
    native = sdk / "native" / "aa-ffi-node"
    native.mkdir(parents=True)
    shutil.copy2(a.sdk_checkout / "native" / "aa-ffi-node" / "index.cjs", native / "index.cjs")
    shutil.copy2(a.native, native / "index.node")
    rc, out = run_in(sdk, [a.node, str(sdk / "node_modules" / "typescript" / "bin" / "tsc"), "-p", "tsconfig.build.json"],
                     {**ENV_BASE, "HOME": str(tmp)}, 300)
    if rc != 0:
        raise SetupError(f"tsc exited {rc}: {out[-400:]}")
    if a.mutate:
        err = mutate_file(sdk / "dist" / "esm" / "adapters" / "langchain" / "wrap-tool-with-assembly.js", *NODE_MUTATION)
        if err:
            raise SetupError(err)
    if a.diagnostic_patch_connect_agent_id:
        err = mutate_file(sdk / "dist" / "esm" / "native" / "client.js", *NODE_CONNECT_PATCH)
        if err:
            raise SetupError(err)

    def argv(stack: Any, args_file: Path, sentinel: Path, tool: str) -> list[str]:
        return [a.node, str(NODE_DRIVER), "--sdk", str(sdk), "--agent", stack.agent, "--gateway", str(stack.sock),
                "--key", lane.TEST_KEY, "--tool", tool, "--args-file", str(args_file), "--sentinel", str(sentinel)]

    # The native loader resolves `@agent-assembly/sdk/native/...` from <cwd>/package.json, so the driver runs from the copy.
    return sdk, argv


def prepare_go(tmp: Path, a: argparse.Namespace) -> tuple[Path, Argv]:
    """Copy the SDK, install the built native libs where its cgo directives look, build the driver with the cgo binding."""
    sdk = tmp / "go-sdk"
    shutil.copytree(a.sdk_checkout, sdk, ignore=lambda _d, names: [n for n in names if n in GO_SKIP], symlinks=True)
    lib_dir = sdk / "native" / "aa-ffi-go" / "target" / "debug"
    lib_dir.mkdir(parents=True)
    for lib in a.native.glob("libaa_ffi_go.*"):
        if lib.suffix in (".a", ".dylib"):
            shutil.copy2(lib, lib_dir / lib.name)
    if not any(lib_dir.iterdir()):
        raise SetupError(f"no libaa_ffi_go.a/.dylib in {a.native}")
    (sdk / "cmd" / "j27driver").mkdir(parents=True)
    shutil.copy2(GO_DRIVER, sdk / "cmd" / "j27driver" / "main.go")
    if a.mutate:
        err = mutate_file(sdk / "assembly" / "tool_wrapper.go", *GO_MUTATION)
        if err:
            raise SetupError(err)
    env = {**ENV_BASE, "HOME": str(tmp), "CGO_ENABLED": "1", "GOFLAGS": "-mod=mod", "GOPROXY": "off",
           "GOCACHE": str(tmp / "gocache"), "GOMODCACHE": a.gomodcache, "GOTOOLCHAIN": "local",
           "PATH": f"{Path(a.go).parent}:/usr/bin:/bin"}
    exe = tmp / "j27driver"
    rc, out = run_in(sdk, [a.go, "build", "-tags", "aa_ffi_go", "-o", str(exe), "./cmd/j27driver"], env, 900)
    if rc != 0:
        raise SetupError(f"go build exited {rc}: {out[-500:]}")

    def argv(stack: Any, args_file: Path, sentinel: Path, tool: str) -> list[str]:
        return [str(exe), "--agent", stack.agent, "--gateway", f"http://127.0.0.1:{stack.port}", "--socket", str(stack.sock),
                "--key", lane.TEST_KEY, "--tool", tool, "--args-file", str(args_file), "--sentinel", str(sentinel)]

    return sdk, argv


def call(stack: Any, cwd: Path, argv_for: Argv, name: str, args_json: str) -> dict[str, Any]:
    args_file = stack.tmp / f"{name}.args.json"
    args_file.write_text(args_json)
    sentinel = stack.tmp / f"{name}.sentinel"
    sentinel.unlink(missing_ok=True)
    rc, out = run_in(cwd, argv_for(stack, args_file, sentinel, "write_file"), {**stack.sdk_env(), "AA_AGENT_ID_DIAG": stack.agent}, 180)
    result: dict[str, Any] = {"error": "driver-no-result", "detail": f"exit {rc}: {out.strip()[-200:]}"}
    for line in reversed(out.splitlines()):
        if line.startswith("RESULT "):
            try:
                result = json.loads(line[len("RESULT "):])
            except ValueError:
                result = {"error": "driver-result-unparseable", "detail": f"exit {rc}"}
            break
    result["sentinel_exists"] = sentinel.exists()
    return result


class SetupError(Exception):
    """A toolchain, build or mutation-target problem. Exit 2, never 1: a setup problem must not read as
    a lane FAIL, and above all must not read as a negative control that failed as designed."""


def verdict_and_exit(checks: list[dict[str, str]], mutate: bool, diagnostic: bool) -> tuple[str, int]:
    """The lane's whole verdict contract, kept in one place so it can be tested.

    0 LANE_PASS | 1 LANE_FAIL, or MUTATION_DETECTED (the mutation was caught by the check that must catch it)
    | 2 setup/usage error (not produced here) | 3 DIAGNOSTIC_PATCHED_SDK_PASS (never a PASS)
    | 4 MUTATION_UNDETECTED (the lane still passed with a broken SDK) | 5 MUTATION_WRONG_REASON
    (failed, but not as redact-only-secret-deny with allowed-control passing)."""
    by_id = {c["id"]: c["status"] for c in checks}
    all_pass = all(c["status"] == "PASS" for c in checks)
    if mutate:
        if all_pass:
            return "MUTATION_UNDETECTED", 4
        if by_id.get("allowed-control") == "PASS" and by_id.get("redact-only-secret-deny") == "FAIL":
            return "MUTATION_DETECTED", 1
        return "MUTATION_WRONG_REASON", 5
    if diagnostic:
        return ("DIAGNOSTIC_PATCHED_SDK_PASS", 3) if all_pass else ("DIAGNOSTIC_PATCHED_SDK_FAIL", 1)
    return ("LANE_PASS", 0) if all_pass else ("LANE_FAIL", 1)


def main(argv: list[str]) -> int:
    try:
        return run(argv)
    except SetupError as e:
        print(f"setup error: {e}", file=sys.stderr)
        return 2
    except subprocess.TimeoutExpired as e:
        print(f"setup error: a step timed out: {e.cmd}", file=sys.stderr)
        return 2
    except (OSError, shutil.Error) as e:
        # A missing node/go binary, an unreadable checkout or a missing native lib is a setup fault; exit 1
        # would read as MUTATION_DETECTED under --mutate.
        print(f"setup error: {type(e).__name__}: {e}", file=sys.stderr)
        return 2


def run(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sdk", required=True, choices=("node", "go"))
    ap.add_argument("--gateway", required=True, type=Path)
    ap.add_argument("--runtime", required=True, type=Path)
    ap.add_argument("--sdk-checkout", required=True, type=Path)
    ap.add_argument("--native", required=True, type=Path, help="node: built shim dylib; go: directory holding libaa_ffi_go.*")
    ap.add_argument("--node", default=shutil.which("node") or "node")
    ap.add_argument("--go", default=shutil.which("go") or "go")
    ap.add_argument("--gomodcache", default=str(Path.home() / "go" / "pkg" / "mod"))
    ap.add_argument("--mutate", action="store_true")
    ap.add_argument("--diagnostic-patch-connect-agent-id", action="store_true",
                    help="node only: forward the agent id to the native connect (patched SDK copy; the verdict is then DIAGNOSTIC_*, never LANE_PASS)")
    ap.add_argument("--out", type=Path)
    a = ap.parse_args(argv)
    if a.diagnostic_patch_connect_agent_id and (a.sdk != "node" or a.mutate):
        print("usage: --diagnostic-patch-connect-agent-id is node-only and cannot be combined with --mutate", file=sys.stderr)
        return 2
    for label, p in (("--gateway", a.gateway), ("--runtime", a.runtime)):
        if not p.is_file():
            print(f"usage: {label} {p} is not a file", file=sys.stderr)
            return 2
    if not a.sdk_checkout.is_dir() or not a.native.exists() or (a.sdk == "go") != a.native.is_dir():
        print("usage: --sdk-checkout/--native do not match --sdk", file=sys.stderr)
        return 2

    tmp = Path(tempfile.mkdtemp(prefix="j27-nodego-"))
    stack = None
    checks: list[dict[str, str]] = []

    def record(cid: str, ok: bool, detail: str) -> None:
        checks.append({"id": cid, "status": "PASS" if ok else "FAIL", "detail": detail})

    try:
        cwd, argv_for = (prepare_node if a.sdk == "node" else prepare_go)(tmp, a)
        stack = lane.Stack(tmp, a.gateway, a.runtime)
        start_error = stack.start()
        if start_error:
            print(f"setup error: {start_error}", file=sys.stderr)
            return 2

        control = call(stack, cwd, argv_for, "allowed-control", json.dumps({"path": "/tmp/x.txt", "note": "nothing sensitive"}))
        record("allowed-control", control.get("executed") is True and control["sentinel_exists"],
               f"executed={control.get('executed')} sentinel_written={control['sentinel_exists']} error={control.get('error')} "
               f"registered={control.get('registered')} reason={control.get('message')!r}")

        secret = call(stack, cwd, argv_for, "redact-only-secret-deny", json.dumps({"path": "/tmp/x.txt", "aws_key": FAKE_AWS_KEY}))
        denied = (secret.get("executed") is False and not secret["sentinel_exists"] and secret.get("typed") is True
                  and FAKE_AWS_KEY not in json.dumps(secret))
        record("redact-only-secret-deny", denied,
               f"executed={secret.get('executed')} sentinel_written={secret['sentinel_exists']} "
               f"error={secret.get('error')} typed={secret.get('typed')} reason={secret.get('message')!r}")

        kinds = [e.get("event_type") for e in lane.audit_events(stack)]
        record("audit-finding-visible", "CredentialLeakBlocked" in kinds, f"gateway audit event types: {sorted(set(map(str, kinds)))}")

        stack.stop()
        hits, unreadable = lane.files_containing(stack.home, FAKE_AWS_KEY.encode(), stack.logs)
        record("no-raw-secret-at-rest", not hits and not unreadable,
               f"files containing the raw key: {hits or 'none'}; unreadable files: {unreadable or 'none'}")
        stack = None
    finally:
        if stack is not None:
            stack.stop()
        shutil.rmtree(tmp, ignore_errors=True)

    verdict, exit_code = verdict_and_exit(checks, a.mutate, a.diagnostic_patch_connect_agent_id)
    artifacts = {"aa-gateway": lane.sha256(a.gateway), "aa-runtime": lane.sha256(a.runtime)}
    artifacts["native-shim" if a.sdk == "node" else "native-shim-dylib"] = (
        lane.sha256(a.native) if a.sdk == "node" else lane.sha256(a.native / "libaa_ffi_go.dylib"))
    report: dict[str, Any] = {
        "schema": "j27-node-go-lane/1", "sdk": a.sdk, "verdict": verdict, "mutation": "sdk-ignore-deny" if a.mutate else "none", "diagnostic_patch": a.diagnostic_patch_connect_agent_id,
        "artifacts": artifacts,
        "versions": {"aa-gateway": lane.version_of(a.gateway), "aa-runtime": lane.version_of(a.runtime)},
        "checks": checks,
    }
    text = json.dumps(report, indent=2, sort_keys=True)
    if FAKE_AWS_KEY in text:
        print("setup error: the report would contain the raw test key; refusing to write it", file=sys.stderr)
        return 2
    if a.out:
        a.out.write_text(text + "\n")
    print(f"{verdict} sdk={a.sdk} mutation={report['mutation']}")
    for c in checks:
        print(f"  {c['status']} {c['id']}")
    for name, digest in artifacts.items():
        print(f"  {name} {digest}")
    return exit_code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
