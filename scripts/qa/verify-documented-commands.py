#!/usr/bin/env python3
"""Verify every documented shell command in the CLI quick-start docs and the
README's onboarding sections actually runs (AAASM-5888).

WHY THIS SHAPE
--------------
J21 ("Doc + command integrity — every documented command and internal link
works") claimed the full documented command matrix worked, but the
`verify-commands` CI job only ever ran 2 hand-picked commands (`cargo build`,
`cargo doc`) — nothing noticed when a doc gained a new command that no CI job
executed. A second hand-written list of `run:` steps would reproduce the same
failure mode with more steps.

Instead this script *extracts* every fenced `sh`/`bash`/`shell`/`console` code
block from the in-scope docs (see SOURCES below), classifies each one as
either EXECUTED (run here, with an assertion on its documented outcome) or
ALLOWLISTED (not run, with a reason string), and treats any block that is
**neither** as a hard failure. That "unclassified = fail" rule is the actual
fix: a newly-documented command that nobody has classified yet stops the
build instead of silently shipping unverified, which is exactly the gap this
ticket exists to close.

SCOPE
-----
- Sources: every `docs/src/quick-start/*.md` file (installation, first run,
  configuration, requirements) plus a fixed set of README.md headings that
  constitute its "Getting Started" material — the install/uninstall flow and
  the Quickstart / Docker Compose walkthroughs. The rest of the README
  (architecture, ecosystem, crate map, ...) is prose, not documented as
  something a reader is meant to invoke.
- Unit of classification is the **fenced code block** for `sh`/`bash`/`shell`
  blocks (the block is what a reader copies), and the individual `$ <cmd>`
  line for `console` transcript blocks (those are already delimited that way
  in the docs).
- Blocks containing a `<placeholder>` token are not literally runnable
  verbatim; they must be ALLOWLISTED, not EXECUTED.
- Commands that pipe a network download into a shell
  (`curl ... | sh`), invoke Homebrew, download a release tarball, or run
  `cosign verify-blob` are ALLOWLISTED, not executed — running an installer
  script or an external package manager against this CI job's environment is
  both a supply-chain risk or a repo security-rule violation (never pipe
  remote content into a shell) and, for the release-artifact commands,
  requires a published release to exist. `make dev-setup` / `make dev-verify`
  and `docker compose up` are likewise ALLOWLISTED — see the reasons attached
  to each entry below for specifics.
- A command that the docs *show failing* (`aasm status` before a control
  plane is up, `aasm agent list` / `aasm topology overview` with no
  registry) is still EXECUTED — the assertion is on the *documented* outcome
  (a specific non-zero exit and message), not on exit 0. Silently accepting
  any exit code would make the check vacuous.

Usage:
    python3 scripts/qa/verify-documented-commands.py --check-coverage
        Extract + classify every in-scope block; fail if any block is
        unclassified or if an ALLOWLIST/EXECUTORS entry no longer matches
        anything in the docs (stale entry). Does not run anything. Cheap;
        this is what to run locally.

    python3 scripts/qa/verify-documented-commands.py --run
        Coverage check, then actually execute every EXECUTORS entry in
        order. Builds `./target/debug/aasm` itself (`cargo build -p
        aa-cli`) and, on demand, `./target/debug/aa-gateway` (the separate
        binary `aasm gateway start` execs — built via `cargo build -p
        aa-gateway` if not already present). This is what CI runs, after
        the workflow's own `cargo build --workspace --exclude aa-ebpf`
        step, which normally makes both already-built.

    python3 scripts/qa/verify-documented-commands.py --selftest
        Proves the two load-bearing mechanisms in isolation, using inline
        fixtures rather than the real docs or a build: (a) collect_units() +
        check_coverage() report a fenced block with no matching
        ALLOWLIST/EXECUTORS entry as uncovered, and (b) run_executors()
        correctly collects and reports a failure raised by an executor
        function. This does not prove any *specific* real executor's
        assertion is correct against the live CLI — that is what --run
        against a real build proves. Fast, no build required.

Exit codes: 0 clean, 1 a block is unclassified / stale entry / execution
failed, 2 usage or I/O error.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

sys.path.insert(0, str(Path(__file__).resolve().parent))
import b1_candidate_common as _common  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]


def _debug_dir() -> Path:
    """Where `cargo build` puts debug binaries. Honors CARGO_TARGET_DIR so the
    script works on hosts (and in worktrees) that redirect cargo's output
    instead of assuming `<repo>/target`."""
    override = os.environ.get("CARGO_TARGET_DIR")
    base = Path(override) if override else REPO_ROOT / "target"
    return base / "debug"


# Every file under docs/src/quick-start/ is in scope, discovered by glob
# rather than a hardcoded list — a new file in that directory must be
# scanned automatically, not silently skipped until someone remembers to
# add it here (the exact "2 of many" failure mode this ticket exists to fix,
# one level up).
QUICK_START_DIR = "docs/src/quick-start"

# README.md headings (## or ###) whose content counts as "Getting Started"
# material. Everything outside these headings (Overview, Ecosystem, Crate
# Map, Project Status, Requirements, Supported platforms, Repository Layout,
# ...) is architecture/reference prose, not an onboarding walkthrough.
README_HEADINGS_IN_SCOPE = {
    "Install the CLI",
    "Install additional components",
    "Review-first install",
    "Homebrew (macOS / Linux)",
    "Uninstall",
    "Quickstart",
    "1. Clone the repository",
    "2. Bootstrap the development environment",
    "3. Verify the installation",
    "Running with Docker Compose",
}

# Runtime 2.0 reference pages scanned in addition to the quick-start glob and
# README sections (AAASM-6302): the isolation security page and the two CLI
# references for the governed-launch / receipt surface. Listed explicitly
# (not globbed) because their sibling pages cover unrelated commands.
EXTRA_SOURCE_FILES = [
    "docs/src/security/execution-isolation.md",
    "docs/src/cli/run.md",
    "docs/src/cli/receipt.md",
]

FENCE_LANGS = {"sh", "bash", "shell", "console", "zsh"}
PLACEHOLDER_RE = re.compile(r"<[a-zA-Z][a-zA-Z0-9_-]*>")
HEADING_RE = re.compile(r"^(#{1,6})\s+(.*?)\s*$")
DATA_TITLE_RE = re.compile(r'data-title="([^"]+)"')
# A fence may be indented (a code block nested under a numbered-list item, as
# in execution-isolation.md's Quickstart); an anchored-at-column-0 pattern
# silently skipped those blocks, so a documented command there was never even
# seen, let alone classified.
FENCE_START_RE = re.compile(r"^(>\s*)?(\s*)```(\S*)\s*$")
FENCE_END_RE = re.compile(r"^(>\s*)?\s*```\s*$")


@dataclass(frozen=True)
class Block:
    file: str
    heading: str
    lang: str
    text: str  # full block body, blockquote markers stripped

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.file, self.heading, self.text)

    @property
    def label(self) -> str:
        first_line = self.text.strip().splitlines()[0] if self.text.strip() else "(empty)"
        return f"{self.file} [{self.heading}] {self.lang!r}: {first_line[:70]}"


@dataclass(frozen=True)
class ConsoleCommand:
    file: str
    heading: str
    lang: str
    command: str
    output: str  # lines following the '$ ' line, up to the next '$ ' or block end

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.file, self.heading, f"$ {self.command}")

    @property
    def label(self) -> str:
        return f"{self.file} [{self.heading}] console: $ {self.command}"


Unit = Block | ConsoleCommand


def _strip_quote(line: str) -> str:
    if line.startswith("> "):
        return line[2:]
    if line == ">":
        return ""
    return line


def extract_blocks(file_rel: str) -> list[Unit]:
    return _extract_blocks_from_path(REPO_ROOT / file_rel, file_rel)


def _split_console(file_rel: str, heading: str, lang: str, body_lines: list[str]) -> list[ConsoleCommand]:
    out: list[ConsoleCommand] = []
    command: str | None = None
    output_lines: list[str] = []
    for line in body_lines:
        if line.startswith("$ "):
            if command is not None:
                out.append(ConsoleCommand(file_rel, heading, lang, command, "\n".join(output_lines)))
            command = line[2:]
            output_lines = []
        else:
            output_lines.append(line)
    if command is not None:
        out.append(ConsoleCommand(file_rel, heading, lang, command, "\n".join(output_lines)))
    return out


def _all_headings(file_rel: str) -> set[str]:
    """Every heading / data-title label extract_blocks() would attribute a
    block to in this file, whether or not that heading actually holds a
    fenced block — used to catch README_HEADINGS_IN_SCOPE going stale."""
    path = REPO_ROOT / file_rel
    headings: set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        m = HEADING_RE.match(raw)
        if m:
            headings.add(m.group(2))
        dt = DATA_TITLE_RE.search(raw)
        if dt:
            headings.add(dt.group(1))
    return headings


def collect_units() -> list[Unit]:
    units: list[Unit] = []

    quick_start_files = sorted(
        str(p.relative_to(REPO_ROOT)) for p in (REPO_ROOT / QUICK_START_DIR).glob("*.md")
    )
    if not quick_start_files:
        print(f"error: no *.md files found under {QUICK_START_DIR}/ — scan target is empty", file=sys.stderr)
        sys.exit(1)
    for f in quick_start_files:
        units.extend(extract_blocks(f))

    for f in EXTRA_SOURCE_FILES:
        units.extend(extract_blocks(f))

    # README_HEADINGS_IN_SCOPE names headings by exact string; if README.md
    # is restructured (a heading renamed, removed, or its level changed) a
    # stale entry here would silently stop scanning that section instead of
    # failing loudly — assert every configured heading still exists.
    readme_headings = _all_headings("README.md")
    missing = README_HEADINGS_IN_SCOPE - readme_headings
    if missing:
        print(
            "error: README_HEADINGS_IN_SCOPE names heading(s) no longer found in "
            f"README.md (renamed/removed?): {sorted(missing)}",
            file=sys.stderr,
        )
        sys.exit(1)

    for u in extract_blocks("README.md"):
        if u.heading in README_HEADINGS_IN_SCOPE:
            units.append(u)
    return units


# --------------------------------------------------------------------------
# Classification: every unit key below must correspond to something
# extract_units() actually finds in the docs (checked by --check-coverage),
# and every extracted unit must appear in exactly one of these two tables.
# --------------------------------------------------------------------------

ALLOWLIST: dict[tuple[str, str, str], str] = {
    # -- installation.md: network installer / package-manager / release-asset flows.
    ("docs/src/quick-start/installation.md", "Quick-install script",
     "curl -sSf https://agent-assembly.com/install.sh | sh"):
        "pipes a network download into a shell against a published GitHub "
        "release — forbidden in CI by this repo's own security rules "
        "(never pipe remote content into a shell), and needs a real release "
        "to exist.",
    ("docs/src/quick-start/installation.md", "Quick-install script",
     'export PATH="$HOME/.local/bin:$PATH"'):
        "a PATH hint fragment printed by the installer, not a standalone "
        "command with an outcome to assert.",
    ("docs/src/quick-start/installation.md", "Build from source",
     "cargo install --path aa-cli      # installs `aasm` into ~/.cargo/bin"):
        "`cargo install` builds in its own separate target directory, so it "
        "gets no benefit from the rust-cache / `cargo build --workspace` "
        "steps above — running it here would add a full, uncached release "
        "build to every docs-touching PR. The `cargo build -p aa-cli` step "
        "right above it already produces the binary every other executor "
        "in this file invokes directly.",
    ("docs/src/quick-start/installation.md", "Pin a version or change the install directory",
     "# Install a specific release tag (default: latest)\n"
     "curl -sSf https://agent-assembly.com/install.sh | AASM_VERSION=v0.0.1-rc.8 sh\n"
     "\n"
     "# Install to a custom directory\n"
     "curl -sSf https://agent-assembly.com/install.sh | AASM_INSTALL_DIR=/usr/local/bin sh"):
        "same curl | sh network-install pattern, pinned to a specific "
        "published release tag.",
    ("docs/src/quick-start/installation.md", "Supply-chain verification (checksum + cosign)",
     "curl -sSf https://agent-assembly.com/install.sh | AASM_REQUIRE_SIGNATURE=0 sh"):
        "same curl | sh network-install pattern.",
    ("docs/src/quick-start/installation.md", "Homebrew",
     "brew install ai-agent-assembly/tap/aasm"):
        "installs from the external Homebrew tap's published formula; "
        "requires a tagged release and Homebrew, neither guaranteed in the "
        "docs-governance runner.",
    ("docs/src/quick-start/installation.md", "Pre-built binaries",
     'VERSION=v0.0.1-rc.8\n'
     'ASSET=aasm-aarch64-apple-darwin.tar.gz   # adjust for your platform\n'
     'BASE="https://github.com/ai-agent-assembly/agent-assembly/releases/download/${VERSION}"\n\n'
     'curl -sSfL "${BASE}/${ASSET}"        -o "${ASSET}"\n'
     'curl -sSfL "${BASE}/SHA256SUMS"      -o SHA256SUMS\n\n'
     '# Verify the checksum (use sha256sum on Linux, shasum -a 256 on macOS)\n'
     'shasum -a 256 -c <(grep "${ASSET}" SHA256SUMS)\n\n'
     '# (Optional) Verify the cosign signature on the checksum file, bound to this exact tag\n'
     'curl -sSfL "${BASE}/SHA256SUMS.cosign.bundle" -o SHA256SUMS.cosign.bundle\n'
     'cosign verify-blob \\\n'
     '  --bundle SHA256SUMS.cosign.bundle \\\n'
     '  --certificate-identity "https://github.com/ai-agent-assembly/agent-assembly/.github/workflows/release.yml@refs/tags/${VERSION}" \\\n'
     "  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \\\n"
     '  SHA256SUMS\n\n'
     'tar -xzf "${ASSET}" aasm\n'
     'install -m755 aasm ~/.local/bin/aasm'):
        "downloads a pinned release tarball + cosign bundle from GitHub "
        "Releases and verifies them; needs a real published release matching "
        "the pinned VERSION and a macOS/aarch64 asset name.",
    # -- first-run.md
    ("docs/src/quick-start/first-run.md", "1. Start the gateway",
     "cargo run -p aa-gateway -- --policy policy-examples/low-risk.yaml"):
        "documented as an equivalent alternative to `aasm gateway start`, "
        "which this script already executes in the same job — running both "
        "would collide on the shared 127.0.0.1:50051 listener.",
    ("docs/src/quick-start/first-run.md", "4. Observe an agent",
     "cd examples/docker-compose\nAA_API_KEY=dev-local-key docker compose up"):
        "a long-running foreground Docker Compose stack that pulls external "
        "images and never exits on its own; out of scope for a command-smoke "
        "check.",
    ("docs/src/quick-start/first-run.md", "4. Observe an agent",
     "aasm agent list          # all registered agents\n"
     "aasm agent inspect <id>  # detail for one agent"):
        "contains a templated `<id>` placeholder — not literally runnable "
        "verbatim as a block; `aasm agent list` on its own is executed via "
        "the console transcript command below.",
    ("docs/src/quick-start/first-run.md", "5. View the topology",
     "aasm topology overview   # fleet-wide overview\n"
     "aasm topology tree <id>  # subtree rooted at an agent\n"
     "aasm topology stats      # aggregate statistics"):
        "contains a templated `<id>` placeholder — not literally runnable "
        "verbatim as a block; `aasm topology overview` on its own is "
        "executed via the console transcript command below.",
    # -- README.md: same network-install / package-manager / destructive-uninstall
    # patterns as installation.md, plus the sibling-repo dev workflow.
    ("README.md", "Install the CLI",
     "curl -fsSL https://agent-assembly.com/install.sh | sh"):
        "pipes a network download into a shell — forbidden in CI by this "
        "repo's own security rules; needs a published release.",
    ("README.md", "Install the CLI",
     "# Pin a specific version\n"
     "curl -sSf https://agent-assembly.com/install.sh | AASM_VERSION=v0.0.1-rc.8 sh\n\n"
     "# Custom install directory\n"
     "curl -sSf https://agent-assembly.com/install.sh | AASM_INSTALL_DIR=/usr/local/bin sh"):
        "same curl | sh network-install pattern, pinned to a release tag.",
    ("README.md", "Install additional components",
     "# CLI + local runtime\n"
     "curl -fsSL https://agent-assembly.com/install.sh | sh -s -- --components cli,runtime\n\n"
     "# Full local profile (cli + runtime + proxy)\n"
     "curl -fsSL https://agent-assembly.com/install.sh | sh -s -- --profile full"):
        "same curl | sh network-install pattern.",
    ("README.md", "Review-first install",
     "curl -fsSL https://agent-assembly.com/install.sh -o install.sh\n"
     "less install.sh\n"
     "sh install.sh --components cli,runtime"):
        "downloads and runs the same installer script from the network "
        "(reviewed via an interactive pager, not scriptable in CI either).",
    ("README.md", "Homebrew (macOS / Linux)",
     "brew install ai-agent-assembly/tap/aasm"):
        "installs from the external Homebrew tap; needs a tagged release "
        "and Homebrew.",
    ("README.md", "Homebrew (macOS / Linux)",
     "brew tap ai-agent-assembly/tap\n"
     "brew install aasm            # CLI only\n"
     "brew install aasm-runtime    # runtime (start with: brew services start aasm-runtime)"):
        "same external Homebrew tap dependency.",
    ("README.md", "Uninstall",
     "aasm uninstall                          # remove tools; preserve data\n"
     "aasm uninstall --components cli,runtime # remove only these components"):
        "destructive: would remove the CLI/state this same job's later "
        "steps depend on. Verifying it correctly needs an isolated, "
        "throwaway install — out of scope for this pass.",
    ("README.md", "Uninstall",
     "aasm uninstall --all --purge            # remove tools + config + state\n"
     "aasm uninstall --all --purge --dry-run  # show what would be removed"):
        "destructive (same reason as the plain `aasm uninstall` entry above).",
    ("README.md", "Uninstall",
     "curl -fsSL https://agent-assembly.com/install.sh | sh -s -- --uninstall"):
        "pipes a network download into a shell, and is also destructive.",
    ("README.md", "Uninstall",
     "brew uninstall aasm            # plus aasm-runtime / aasm-proxy if installed"):
        "external Homebrew tap dependency; also destructive.",
    ("README.md", "1. Clone the repository",
     "git clone https://github.com/ai-agent-assembly/agent-assembly.git\ncd agent-assembly"):
        "this CI job already runs inside a checkout of this repo; "
        "re-cloning it is redundant. The build-from-source step in "
        "installation.md exercises the compiled-artifact half of this flow.",
    ("README.md", "2. Bootstrap the development environment", "make dev-setup"):
        "clones three external sibling SDK repos (python-sdk, node-sdk, "
        "go-sdk) and installs their toolchains — depends on out-of-repo "
        "state and costs several minutes on every docs-touching PR. "
        "Tracked as a documented gap, not silently skipped.",
    ("README.md", "3. Verify the installation", "make dev-verify"):
        "depends on `make dev-setup`'s sibling-repo clones above; same "
        "documented gap.",
    ("README.md", "Running with Docker Compose",
     "# 1. Build the workspace (first time only)\n"
     "cargo build --workspace --exclude aa-ebpf\n"
     "\n"
     "# 2. Launch the sidecar + a stub agent container\n"
     "cd examples/docker-compose\n"
     "AA_API_KEY=dev-local-key docker compose up"):
        "one fenced block mixing a build step with a long-running Docker "
        "Compose stack that pulls external images and never exits on its "
        "own, so the block as a whole can't be executed; the build half is "
        "already exercised by the separate, pre-existing "
        "'cargo build --workspace --exclude aa-ebpf' check this workflow "
        "keeps.",
    ("README.md", "Running with Docker Compose",
     "# Listens on 127.0.0.1:50051 by default; SDK shims and aa-proxy connect over gRPC.\n"
     "cargo run -p aa-gateway -- --policy policy-examples/low-risk.yaml"):
        "same alternative-gateway-launch collision as first-run.md's "
        "identical command — would fight `aasm gateway start` for "
        "127.0.0.1:50051.",
    # -- Runtime 2.0 reference pages (AAASM-6302). Blocks whose documented
    # outcome depends on a Linux isolation backend, an interactive third-party
    # tool, or a receipt only a confined run can write are ALLOWLISTED, never
    # executed-and-passed on a host that cannot reproduce the documented
    # outcome. Their claims are checked by hand against the real host and
    # recorded in the AAASM-6302 PR, not by this script.
    ("docs/src/security/execution-isolation.md", "Backend absent or incompatible",
     "$ aasm run exec --isolation process -- python agent.py"):
        "the transcript shown is the Linux-host refusal (`no sandlock executable "
        "on PATH`). On macOS the same command refuses with a different reason "
        "(the sandlock backend confines Linux processes), and on a Linux host "
        "with a backend installed it launches. The output is host-specific, so "
        "executing it would assert a different thing on each runner.",
    ("docs/src/security/execution-isolation.md", "Quickstart: a governed, isolated launch",
     "$ aasm run exec --isolation process -- python agent.py"):
        "live isolated launch: succeeds only where a backend is installed "
        "(Linux + sandlock, or a configured macOS VM substrate); the Quickstart "
        "documents this as a Linux walkthrough. Not reproducible on a generic "
        "CI runner.",
    ("docs/src/cli/run.md", "Examples", "$ aasm run claude"):
        "launches the real, interactive Claude Code binary against a real "
        "provider account; there is no non-interactive outcome to assert.",
    ("docs/src/cli/run.md", "Examples",
     "$ aasm run exec --isolation auto -- python agent.py"):
        "live `auto` launch: the backend `auto` selects (or whether it refuses) "
        "depends on the host's installed backends and kernel, so there is no "
        "single documented outcome to assert across runners.",
    ("docs/src/cli/run.md", "Examples",
     "$ aasm run exec --isolation process -- python agent.py"):
        "live isolated launch: succeeds only where a backend is installed; see "
        "the identical block under execution-isolation.md.",
    ("docs/src/cli/receipt.md", "`verify` examples",
     "$ aasm receipt verify ~/.aasm/execution-receipts/1758912345-run-abc123.execution-receipt.json"):
        "needs a real receipt, which only a confined `aasm run` writes (the "
        "path is an illustrative placeholder). No confining backend is "
        "available on a generic runner, and a hand-built fixture would only "
        "prove the fixture. Verification behavior is covered by "
        "aa-cli/src/commands/execution_receipt unit tests.",
    ("docs/src/cli/receipt.md", "`verify` examples",
     "$ aasm receipt verify --json ./tampered-receipt.json"):
        "`./tampered-receipt.json` is an illustrative placeholder for a "
        "hand-edited receipt; there is no such file to verify.",
}


def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    kw.setdefault("capture_output", True)
    kw.setdefault("text", True)
    kw.setdefault("timeout", 30)
    return subprocess.run(cmd, **kw)  # noqa: S603 - fixed, non-shell argv


def _assert_in(haystack: str, needle: str, label: str) -> None:
    if needle not in haystack:
        raise AssertionError(f"{label}: expected {needle!r} in output, got:\n{haystack}")


# Each entry: key -> (description, func). func raises AssertionError/OSError on failure.
EXECUTORS: list[tuple[tuple[str, str, str], str, Callable[[], None]]] = []


def _executor(file: str, heading: str, text: str, description: str):
    def deco(fn: Callable[[], None]):
        EXECUTORS.append(((file, heading, text), description, fn))
        return fn

    return deco


@_executor(
    "docs/src/quick-start/installation.md", "Build from source",
    "git clone https://github.com/ai-agent-assembly/agent-assembly.git\n"
    "cd agent-assembly\n"
    "cargo build -p aa-cli            # produces ./target/debug/aasm\n"
    "cargo build -p aa-api --bin aa-api-server   # `aasm start` launches this; aa-cli alone does not build it",
    "build aasm and aa-api-server from source (clone/cd skipped: CI already runs "
    "inside a checkout of this repo); both binaries must exist afterwards, because "
    "`aasm start` needs the second (AAASM-6389)",
)
def _exec_build_aa_cli() -> None:
    r = _run(["cargo", "build", "-p", "aa-cli"], cwd=REPO_ROOT, timeout=1800)
    if r.returncode != 0:
        raise AssertionError(f"cargo build -p aa-cli failed:\n{r.stderr}")
    binary = _debug_dir() / "aasm"
    if not binary.exists():
        raise AssertionError(f"expected binary at {binary}, not found")
    r = _run(["cargo", "build", "-p", "aa-api", "--bin", "aa-api-server"], cwd=REPO_ROOT, timeout=1800)
    if r.returncode != 0:
        raise AssertionError(f"cargo build -p aa-api --bin aa-api-server failed:\n{r.stderr}")
    if not (_debug_dir() / "aa-api-server").exists():
        raise AssertionError("aa-api-server not produced by `cargo build -p aa-api --bin aa-api-server`")


def _ensure_binary_built(package: str, binary_name: str) -> Path:
    """`aasm gateway start` execs a separate `aa-gateway` binary that
    `cargo build -p aa-cli` does not produce (first-run.md: it looks in
    $PATH, ~/.cargo/bin, ./target/{debug,release}). In CI this only exists
    because the workflow's earlier `cargo build --workspace --exclude
    aa-ebpf` step already built it — an undeclared cross-step dependency
    otherwise. Build it here if it's missing, so --run is self-sufficient
    on its own (e.g. for local reproduction) rather than silently relying
    on that earlier step."""
    binary = _debug_dir() / binary_name
    if binary.exists():
        return binary
    r = _run(["cargo", "build", "-p", package], cwd=REPO_ROOT, timeout=1800)
    if r.returncode != 0:
        raise AssertionError(f"cargo build -p {package} failed:\n{r.stderr}")
    if not binary.exists():
        raise AssertionError(f"expected binary at {binary} after building -p {package}, not found")
    return binary


# Every executor runs under a throwaway HOME, never the operator's: several of
# the documented commands start, stop and signal real processes and write
# ~/.aasm and ~/.aa (pid files, contexts, logs), and running this script on a
# workstation must not stop the operator's own gateway or rewrite their config.
_THROWAWAY_HOMES: list[str] = []


def _new_home(tag: str) -> str:
    home = tempfile.mkdtemp(prefix=f"aaasm-docverify-{tag}-")
    _THROWAWAY_HOMES.append(home)
    return home


_DOC_HOME: list[str] = []


def _doc_home() -> str:
    """HOME shared by the plain `_aasm` executors (contexts persist across them
    on purpose: the configuration.md steps build on each other)."""
    if not _DOC_HOME:
        _DOC_HOME.append(_new_home("doc"))
    return _DOC_HOME[0]


_START_HOME: list[str] = []


def _start_home() -> str:
    """A second, separate HOME for the `aasm start` -> `status` -> `stop` steps:
    the configuration.md executors leave a default context (8080) in
    `_doc_home()`, and a named context correctly outranks the recorded address."""
    if not _START_HOME:
        _START_HOME.append(_new_home("start"))
    return _START_HOME[0]


def _executor_env(home: str, **extra: str) -> dict[str, str]:
    env = {
        **os.environ,
        "HOME": home,
        "PATH": f"{_debug_dir()}{os.pathsep}{os.environ.get('PATH', '')}",
    }
    env.update(extra)
    return env


def _cleanup_homes() -> None:
    import shutil

    # AASM_DOCVERIFY_KEEP_HOMES=1 retains the throwaway HOME roots: for an
    # environment that forbids deleting even a run's own scratch space, and so a
    # failed run can be inspected. Default behaviour (removal) is unchanged. The
    # roots are still unregistered so the process never reuses them.
    keep = os.environ.get("AASM_DOCVERIFY_KEEP_HOMES") == "1"
    while _THROWAWAY_HOMES:
        home = _THROWAWAY_HOMES.pop()
        if keep:
            print(f"RETAINED throwaway HOME: {home}")
        else:
            shutil.rmtree(home, ignore_errors=True)
    _DOC_HOME.clear()
    _START_HOME.clear()


def _aasm(*args: str, timeout: int = 15, home: str | None = None) -> subprocess.CompletedProcess:
    # `cargo install --path aa-cli` (the doc's own next step) triggers its own
    # uncached release build in a separate target dir — the rust-cache /
    # `cargo build --workspace` steps above buy it nothing, so it would add a
    # full cold release build to every docs-touching PR. Everything below
    # exercises the binary `cargo build -p aa-cli` already produced instead;
    # `cargo install` itself is ALLOWLISTED (see below) with that reasoning.
    binary = _debug_dir() / "aasm"
    return _run([str(binary), *args], cwd=REPO_ROOT, timeout=timeout, env=_executor_env(home or _doc_home()))


@_executor(
    "docs/src/quick-start/installation.md", "Verify the install",
    "$ aasm --version",
    "`aasm --version` exits 0 and prints a version string",
)
def _exec_aasm_version_flag() -> None:
    r = _aasm("--version")
    if r.returncode != 0:
        raise AssertionError(f"aasm --version failed:\n{r.stderr}")
    _assert_in(r.stdout, "aasm ", "aasm --version")


@_executor(
    "docs/src/quick-start/installation.md", "Verify the install",
    "$ aasm version",
    "`aasm version` reports cli/gateway/api, both unreachable before any gateway is started",
)
def _exec_aasm_version_table() -> None:
    r = _aasm("version")
    if r.returncode != 0:
        raise AssertionError(f"aasm version failed:\n{r.stderr}")
    for needle in ("cli", "gateway", "api", "unreachable"):
        _assert_in(r.stdout, needle, "aasm version")


@_executor(
    "docs/src/quick-start/installation.md", "Verify the install",
    "$ aasm --help",
    "`aasm --help` lists the documented subcommands",
)
def _exec_aasm_help() -> None:
    r = _aasm("--help")
    if r.returncode != 0:
        raise AssertionError(f"aasm --help failed:\n{r.stderr}")
    for needle in ("status", "topology", "gateway", "start", "version"):
        _assert_in(r.stdout, needle, "aasm --help")


@_executor(
    "docs/src/quick-start/configuration.md", "Named contexts (connection profiles)",
    "$ aasm context set local --api-url http://localhost:8080",
    "`aasm context set` creates the 'local' named context",
)
def _exec_context_set_local() -> None:
    r = _aasm("context", "set", "local", "--api-url", "http://localhost:8080")
    if r.returncode != 0:
        raise AssertionError(f"aasm context set local failed:\n{r.stderr}")
    _assert_in(r.stdout, "'local'", "aasm context set local")
    _assert_in(r.stdout, "saved", "aasm context set local")


@_executor(
    "docs/src/quick-start/configuration.md", "Named contexts (connection profiles)",
    "$ aasm context set production --api-url https://api.example.com --api-key secret123",
    "`aasm context set` creates the 'production' named context",
)
def _exec_context_set_production() -> None:
    r = _aasm("context", "set", "production", "--api-url", "https://api.example.com", "--api-key", "secret123")
    if r.returncode != 0:
        raise AssertionError(f"aasm context set production failed:\n{r.stderr}")
    _assert_in(r.stdout, "'production'", "aasm context set production")
    _assert_in(r.stdout, "saved", "aasm context set production")


@_executor(
    "docs/src/quick-start/configuration.md", "Named contexts (connection profiles)",
    "$ aasm context use local",
    "`aasm context use` switches the default context",
)
def _exec_context_use() -> None:
    r = _aasm("context", "use", "local")
    if r.returncode != 0:
        raise AssertionError(f"aasm context use local failed:\n{r.stderr}")
    _assert_in(r.stdout, "local", "aasm context use")


@_executor(
    "docs/src/quick-start/configuration.md", "Named contexts (connection profiles)",
    "$ aasm context list",
    "`aasm context list` shows both contexts with the default marked",
)
def _exec_context_list() -> None:
    r = _aasm("context", "list")
    if r.returncode != 0:
        raise AssertionError(f"aasm context list failed:\n{r.stderr}")
    _assert_in(r.stdout, "local", "aasm context list")
    _assert_in(r.stdout, "production", "aasm context list")


@_executor(
    "docs/src/quick-start/configuration.md", "Named contexts (connection profiles)",
    "aasm status                       # uses default context (local)\n"
    "aasm status --context production  # one-off against production\n"
    "aasm status --api-url http://localhost:9090   # ad-hoc URL, ignores contexts",
    "all three `aasm status` context-resolution variants run and fail closed "
    "(no control plane reachable on any of the three targets yet)",
)
def _exec_status_context_variants() -> None:
    # The default-context variant targets 127.0.0.1:8080 (the doc's own
    # scenario, and what this script's other steps also target), so its
    # exact "unreachable" wording is asserted. The other two resolve to
    # off-box hosts (api.example.com, an arbitrary local port) whose failure
    # mode (DNS, connection-refused, timeout) is not something these docs
    # promise a specific string for — only that the CLI fails closed rather
    # than reporting success.
    r = _aasm("status", timeout=15)
    if r.returncode == 0:
        raise AssertionError(f"aasm status unexpectedly succeeded:\n{r.stdout}")
    _assert_in(r.stdout + r.stderr, "unreachable", "aasm status")

    for args in (
        ["--context", "production"],
        ["--api-url", "http://localhost:9090"],
    ):
        r = _aasm("status", *args, timeout=15)
        if r.returncode == 0:
            raise AssertionError(f"aasm status {args} unexpectedly succeeded:\n{r.stdout}")


@_executor(
    "docs/src/quick-start/configuration.md", "Output format",
    "$ aasm version --output json",
    "`aasm version --output json` prints parseable JSON naming the cli component",
)
def _exec_version_json() -> None:
    r = _aasm("version", "--output", "json")
    if r.returncode != 0:
        raise AssertionError(f"aasm version --output json failed:\n{r.stderr}")
    data = json.loads(r.stdout)
    components = {row.get("component") for row in data}
    if "cli" not in components:
        raise AssertionError(f"expected a 'cli' component row, got: {data}")


@_executor(
    "docs/src/quick-start/configuration.md", "Validate it before you boot",
    "$ aasm config validate agent-assembly.toml.example",
    "`aasm config validate` accepts the shipped example config",
)
def _exec_config_validate() -> None:
    r = _aasm("config", "validate", "agent-assembly.toml.example")
    if r.returncode != 0:
        raise AssertionError(f"aasm config validate failed:\n{r.stderr}")
    _assert_in(r.stdout, "Config is valid", "aasm config validate")


@_executor(
    "docs/src/quick-start/first-run.md", "1. Start the gateway",
    "$ aasm gateway start --policy policy-examples/low-risk.yaml",
    "`aasm gateway start` boots the managed gateway on 127.0.0.1:50051",
)
def _exec_gateway_start() -> None:
    _ensure_binary_built("aa-gateway", "aa-gateway")
    r = _aasm("gateway", "start", "--policy", "policy-examples/low-risk.yaml", timeout=30)
    if r.returncode != 0:
        raise AssertionError(f"aasm gateway start failed:\n{r.stdout}\n{r.stderr}")
    _assert_in(r.stdout, "127.0.0.1:50051", "aasm gateway start")


@_executor(
    "docs/src/quick-start/first-run.md", "2. Confirm it is running",
    "$ aasm gateway status",
    "`aasm gateway status` reports running immediately after start "
    "(this single key covers both mentions of the identical command in this "
    "section — the doc's second mention is an illustrative not-running "
    "example, not a distinct command)",
)
def _exec_gateway_status_running() -> None:
    r = _aasm("gateway", "status")
    if r.returncode != 0:
        raise AssertionError(f"aasm gateway status failed:\n{r.stdout}\n{r.stderr}")
    # Plain "running" also matches the doc's own "Gateway: not running"
    # example — the substring assertion has to name the state, not a word
    # both states contain.
    _assert_in(r.stdout, "Gateway: running", "aasm gateway status")


@_executor(
    "docs/src/quick-start/first-run.md", "3. Check overall status",
    "$ aasm status",
    "`aasm status` fails closed: the gRPC gateway is up but nothing serves "
    "the HTTP API on 7391 yet, so it must still report unreachable (this "
    "single key also covers the doc's second `$ aasm status`, which "
    "`_exec_start_then_status` asserts against a real `aasm start`)",
)
def _exec_status_after_gateway_start() -> None:
    r = _aasm("status", timeout=15)
    if r.returncode == 0:
        raise AssertionError(f"aasm status unexpectedly succeeded:\n{r.stdout}")
    _assert_in(r.stdout + r.stderr, "unreachable", "aasm status")


def _free_port() -> int:
    import socket

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


_START_PORT: list[int] = []


def _answers_health(port: int) -> bool:
    """A real GET of the API's health signature (not a TCP probe, which would
    succeed against any other listener on the port)."""
    import urllib.request

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"http://127.0.0.1:{port}/api/v1/health", timeout=2) as resp:
            body = json.loads(resp.read())
    except (OSError, ValueError):
        return False
    return isinstance(body.get("status"), str) and isinstance(body.get("api_version"), str)


@_executor(
    "docs/src/quick-start/first-run.md", "3. Check overall status",
    "$ aasm start",
    "`aasm start` serves the HTTP API and a bare `aasm status` then follows it and "
    "reports it healthy (AAASM-6385: it used to query 8080). Runs on an ephemeral "
    "port under a throwaway HOME, so it can neither collide with nor stop an "
    "operator's own gateway; stopped again here so steps 4-5 see no reachable API",
)
def _exec_start_then_status() -> None:
    _ensure_binary_built("aa-api", "aa-api-server")
    port = _free_port()
    if _answers_health(port):  # defensive: the port was free a moment ago
        raise AssertionError(f"port {port} unexpectedly already serves an API; refusing to run")
    _START_PORT[:] = [port]
    home = _start_home()
    env = _executor_env(home)
    binary = str(_debug_dir() / "aasm")
    try:
        # Output goes to a file, not a pipe: the detached server inherits
        # `aasm start`'s stdout/stderr, so a captured pipe would never reach EOF
        # and `subprocess.run` would block until its timeout.
        with tempfile.TemporaryFile("w+") as out:
            r = subprocess.run(  # noqa: S603 - fixed argv
                [binary, "start", "--port", str(port)],
                cwd=REPO_ROOT, timeout=30, env=env, stdout=out, stderr=subprocess.STDOUT,
            )
            out.seek(0)
            started = out.read()
        if r.returncode != 0:
            raise AssertionError(f"aasm start failed:\n{started}")
        _assert_in(started, f"http://localhost:{port}", "aasm start")
        if not _answers_health(port):
            raise AssertionError(f"nothing on port {port} answers the API health signature:\n{started}")
        s = _run([binary, "status"], cwd=REPO_ROOT, timeout=15, env=env)
        if s.returncode != 0:
            raise AssertionError(f"aasm status after aasm start failed:\n{s.stdout}\n{s.stderr}")
        _assert_in(s.stdout, f"Gateway:   http://localhost:{port}", "aasm status")
        _assert_in(s.stdout, "Health:    \u2713 ok", "aasm status")
    finally:
        _stop_started_gateway(binary, env, home)


@_executor(
    "README.md", "Running with Docker Compose",
    "aasm start\naasm status\naasm stop",
    "the README's installed-release quickstart (AAASM-6515): `aasm start` serves the API, "
    "`aasm status` reports `Health: ok`, and `aasm stop` stops it so a following `aasm status` is "
    "no longer healthy. Ephemeral port (the README's bare `aasm start` would take 7391) under a "
    "throwaway HOME, so it can neither collide with nor stop an operator's own gateway",
)
def _exec_readme_start_status_stop() -> None:
    _ensure_binary_built("aa-api", "aa-api-server")
    port = _free_port()
    if _answers_health(port):
        raise AssertionError(f"port {port} unexpectedly already serves an API; refusing to run")
    home = _new_home("readme-start")
    env = _executor_env(home, NO_COLOR="1")
    binary = str(_debug_dir() / "aasm")
    try:
        rc, started = _start_cli(["start", "--port", str(port)], env)
        if rc != 0:
            raise AssertionError(f"aasm start failed:\n{started}")
        rc, status_out = _start_cli(["status"], env)
        if rc != 0:
            raise AssertionError(f"aasm status after aasm start failed:\n{status_out}")
        _assert_in(status_out, "Health:    \u2713 ok", "aasm status after start")
        rc, stopped = _start_cli(["stop"], env)
        if rc != 0:
            raise AssertionError(f"aasm stop failed:\n{stopped}")
        # The negative control: the same `aasm status` must stop reporting health once
        # the documented `aasm stop` has run, or the assertion above proves nothing.
        rc, after = _start_cli(["status", "--api-url", f"http://127.0.0.1:{port}"], env)
        if rc == 0 or "Health:    \u2713 ok" in after:
            raise AssertionError(f"aasm status still reports health after aasm stop (exit {rc}):\n{after}")
    finally:
        _stop_started_gateway(binary, env, home)


def _stop_started_gateway(binary: str, env: dict[str, str], home: str) -> None:
    _run([binary, "stop"], cwd=REPO_ROOT, timeout=30, env=env)
    # Belt and braces for a start that half-failed. The PID file is written by the
    # binary under test, so its PID is untrusted: kill_owned_daemon signals it only if
    # that process executes an image from the debug dir `aasm start` launched the
    # server from (per-PID proof, never a pattern match; pid<=1/self/parent refused).
    _common.kill_owned_daemon(Path(home) / ".aasm" / "gateway.pid", _debug_dir())


@_executor(
    "docs/src/quick-start/first-run.md", "1. Start the gateway",
    "cargo build -p aa-gateway",
    "`cargo build -p aa-gateway` produces the `aa-gateway` binary the gRPC steps "
    "need (a source build of aa-cli alone does not)",
)
def _exec_build_aa_gateway() -> None:
    binary = _ensure_binary_built("aa-gateway", "aa-gateway")
    if not binary.exists():
        raise AssertionError(f"{binary} missing after `cargo build -p aa-gateway`")


@_executor(
    "docs/src/quick-start/first-run.md", "3. Check overall status",
    "cargo build -p aa-api --bin aa-api-server",
    "`cargo build -p aa-api --bin aa-api-server` produces the server `aasm start` launches",
)
def _exec_build_aa_api_server() -> None:
    binary = _ensure_binary_built("aa-api", "aa-api-server")
    if not binary.exists():
        raise AssertionError(f"{binary} missing after `cargo build -p aa-api --bin aa-api-server`")


def _start_cli(args: list[str], env: dict[str, str]) -> tuple[int, str]:
    """Run `aasm <args>` with output to a file, never a pipe (see
    `_exec_start_then_status`), returning (exit code, output)."""
    with tempfile.TemporaryFile("w+") as out:
        r = subprocess.run(  # noqa: S603 - fixed argv
            [str(_debug_dir() / "aasm"), *args],
            cwd=REPO_ROOT, timeout=30, env=env, stdout=out, stderr=subprocess.STDOUT,
        )
        out.seek(0)
        return r.returncode, out.read()


@_executor(
    "docs/src/quick-start/first-run.md", "The admin API key",
    'export AASM_API_KEY="aa_$(openssl rand -hex 16)"\n'
    "aasm start\n"
    "aasm agent list",
    "starting with a self-chosen `aa_` + 32 hex key makes `aasm agent list` authenticate "
    "(ephemeral port, throwaway HOME; the key is generated here, never printed)",
)
def _exec_start_with_chosen_key() -> None:
    import secrets

    _ensure_binary_built("aa-api", "aa-api-server")
    port = _free_port()
    home = _start_home()
    key = "aa_" + secrets.token_hex(16)
    env = _executor_env(home, AASM_API_KEY=key)
    binary = str(_debug_dir() / "aasm")
    try:
        code, out = _start_cli(["start", "--port", str(port)], env)
        if code != 0:
            raise AssertionError(f"aasm start with a valid key failed:\n{out.replace(key, 'aa_<key>')}")
        listed = _run(
            [binary, "--api-url", f"http://127.0.0.1:{port}", "agent", "list"],
            cwd=REPO_ROOT, timeout=15, env=env,
        )
        if listed.returncode != 0:
            raise AssertionError(f"aasm agent list with the chosen key failed:\n{listed.stdout}{listed.stderr}".replace(key, "aa_<key>"))
        _assert_in(listed.stdout, "No agents found", "aasm agent list")
        # And without the key the same command is refused, as the page says.
        bare = _executor_env(home)
        bare.pop("AASM_API_KEY", None)
        refused = _run(
            [binary, "--api-url", f"http://127.0.0.1:{port}", "agent", "list"],
            cwd=REPO_ROOT, timeout=15, env=bare,
        )
        _assert_in(refused.stdout + refused.stderr, "authentication required", "aasm agent list without a key")
    finally:
        _stop_started_gateway(binary, env, home)


@_executor(
    "docs/src/quick-start/first-run.md", "The admin API key",
    "$ AASM_API_KEY=not-a-key aasm start",
    "a malformed key makes `aasm start` fail fast naming the key-format error from the "
    "server's log (ephemeral port, throwaway HOME)",
)
def _exec_start_with_bad_key() -> None:
    _ensure_binary_built("aa-api", "aa-api-server")
    home = _start_home()
    env = _executor_env(home, AASM_API_KEY="not-a-key")
    binary = str(_debug_dir() / "aasm")
    try:
        code, out = _start_cli(["start", "--port", str(_free_port())], env)
        if code == 0:
            raise AssertionError(f"aasm start with a malformed key unexpectedly succeeded:\n{out}")
        _assert_in(out, "exited before it was ready", "aasm start")
        _assert_in(out, "invalid AASM_API_KEY", "aasm start")
    finally:
        _stop_started_gateway(binary, env, home)


@_executor(
    "docs/src/quick-start/first-run.md", "4. Observe an agent",
    "$ aasm agent list",
    "`aasm agent list` fails closed with no reachable HTTP API",
)
def _exec_agent_list() -> None:
    r = _aasm("agent", "list", timeout=15)
    if r.returncode == 0:
        raise AssertionError(f"aasm agent list unexpectedly succeeded:\n{r.stdout}")


@_executor(
    "docs/src/quick-start/first-run.md", "5. View the topology",
    "$ aasm topology overview",
    "`aasm topology overview` prints the documented unreachable-registry message",
)
def _exec_topology_overview_message() -> None:
    r = _aasm("topology", "overview", timeout=15)
    if r.returncode == 0:
        raise AssertionError(f"aasm topology overview unexpectedly succeeded:\n{r.stdout}")
    _assert_in(r.stdout + r.stderr, "unreachable", "aasm topology overview")


@_executor(
    "docs/src/quick-start/first-run.md", "7. Stop the gateway",
    "aasm stop",
    "`aasm stop` is idempotent under the same throwaway HOME as the start step: it "
    "succeeds whether or not that server is running, removes the pid and address "
    "records, and the API it served is no longer reachable",
)
def _exec_stop() -> None:
    home = _start_home()
    r = _aasm("stop", timeout=30, home=home)
    if r.returncode != 0:
        raise AssertionError(f"aasm stop failed:\n{r.stdout}\n{r.stderr}")
    state = Path(home) / ".aasm"
    for name in ("gateway.pid", "gateway.url"):
        if (state / name).exists():
            raise AssertionError(f"{name} survived aasm stop")
    if _START_PORT and _answers_health(_START_PORT[0]):
        raise AssertionError(f"port {_START_PORT[0]} still serves the API after aasm stop")


@_executor(
    "docs/src/quick-start/first-run.md", "7. Stop the gateway",
    "aasm gateway stop",
    "`aasm gateway stop` shuts the managed gateway down cleanly",
)
def _exec_gateway_stop() -> None:
    r = _aasm("gateway", "stop", timeout=30)
    if r.returncode != 0:
        raise AssertionError(f"aasm gateway stop failed:\n{r.stdout}\n{r.stderr}")
    r2 = _aasm("gateway", "status")
    _assert_in(r2.stdout, "not running", "aasm gateway status after stop")


# -- Runtime 2.0 reference pages (AAASM-6302) ------------------------------
# Only the `--dry-run` blocks are executable on every host: the dry-run report
# is documented to print its `--- execution isolation ---` sections
# *unconditionally* (run.md "Dry-run output"), and to report a missing backend
# as a warning rather than stopping. The assertion is therefore on exit 0 and
# on those documented section headers, never on which backend was selected.

_DRY_RUN_SECTIONS = (
    "--- aasm run dry-run ---",
    "--- execution isolation ---",
    "--- execution isolation (machine-readable) ---",
    "--- launch command ---",
)


def _dry_run(*args: str) -> None:
    # The command is run exactly as the doc writes it. The only addition is
    # AA_POLICY (a documented policy source, run.md `--policy`), so a runner
    # with no ~/.aasm/policy.yaml previews a resolved policy instead of the
    # "unconfigured" warning. It is passed by environment, not as a flag,
    # because the documented argv ends in `-- <program> [args]` and anything
    # appended after that would be handed to the previewed program.
    policy = REPO_ROOT / "policy-examples" / "low-risk.yaml"
    env = _executor_env(_doc_home(), AA_POLICY=str(policy))
    r = _run([str(_debug_dir() / "aasm"), "run", *args], cwd=REPO_ROOT, timeout=60, env=env)
    if r.returncode != 0:
        raise AssertionError(f"aasm run {' '.join(args)} exited {r.returncode}:\n{r.stdout}\n{r.stderr}")
    for needle in _DRY_RUN_SECTIONS:
        _assert_in(r.stdout, needle, "aasm run --dry-run")


@_executor(
    "docs/src/cli/run.md", "Examples",
    '$ aasm run exec --dry-run -- python agent.py --task "summarize repo"',
    "`aasm run exec --dry-run` prints the full plan, including the unconditional "
    "execution-isolation sections, and exits 0 without launching anything",
)
def _exec_run_exec_dry_run() -> None:
    _dry_run("exec", "--dry-run", "--", "python", "agent.py", "--task", "summarize repo")


@_executor(
    "docs/src/cli/run.md", "Examples",
    "$ aasm run exec --isolation process --dry-run -- python agent.py",
    "`--isolation process --dry-run` previews (reporting an unavailable backend "
    "as a warning, not a refusal) and exits 0",
)
def _exec_run_isolation_process_dry_run_run_md() -> None:
    _dry_run("exec", "--isolation", "process", "--dry-run", "--", "python", "agent.py")


@_executor(
    "docs/src/security/execution-isolation.md", "Quickstart: a governed, isolated launch",
    "$ aasm run exec --isolation process --dry-run -- python agent.py",
    "Quickstart step 1: the same preview, exits 0 even where the backend is not installed",
)
def _exec_run_isolation_process_dry_run_quickstart() -> None:
    _dry_run("exec", "--isolation", "process", "--dry-run", "--", "python", "agent.py")


# --------------------------------------------------------------------------


def _index_by_key(entries) -> dict:
    idx: dict = {}
    for key, *_rest in entries:
        idx[key] = _rest
    return idx


def check_coverage(units: list[Unit], allowlist: dict, executors: list) -> list[str]:
    problems: list[str] = []
    exec_index = _index_by_key(executors)
    seen_keys = set()

    for u in units:
        k = u.key
        seen_keys.add(k)
        in_allow = k in allowlist
        in_exec = k in exec_index
        if in_allow and in_exec:
            problems.append(f"UNCOVERED (ambiguous): {u.label} is in BOTH the allowlist and executors")
        elif not in_allow and not in_exec:
            has_placeholder = PLACEHOLDER_RE.search(u.text if isinstance(u, Block) else u.command)
            hint = " (contains a <placeholder> — likely needs an ALLOWLIST entry)" if has_placeholder else ""
            problems.append(f"UNCOVERED: {u.label}{hint}")

    for k in allowlist:
        if k not in seen_keys:
            problems.append(f"STALE ALLOWLIST entry (no longer found in docs): {k[0]} [{k[1]}]: {k[2][:70]!r}")
    for k in exec_index:
        if k not in seen_keys:
            problems.append(f"STALE EXECUTORS entry (no longer found in docs): {k[0]} [{k[1]}]: {k[2][:70]!r}")

    return problems


def run_executors(executors: list) -> list[str]:
    try:
        return _run_executors(executors)
    finally:
        _cleanup_homes()


def _run_executors(executors: list) -> list[str]:
    failures: list[str] = []
    for key, description, fn in executors:
        try:
            fn()
            print(f"  OK   {key[0]} [{key[1]}]: {description}")
        except (AssertionError, OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
            failures.append(f"{key[0]} [{key[1]}] ({description}): {exc}")
            print(f"  FAIL {key[0]} [{key[1]}]: {description}\n       {exc}")
    return failures


# --------------------------------------------------------------------------
# Selftest: proves the detector fails in both directions, using inline
# fixtures rather than the real docs, so it stays fast and does not require
# a build.
# --------------------------------------------------------------------------


def selftest() -> int:
    ok = True

    # (a) an unclassified block must be reported uncovered.
    fixture_dir = Path(tempfile.mkdtemp(prefix="aaasm5888-selftest-"))
    fixture = fixture_dir / "fixture.md"
    fixture.write_text(
        "# Fixture\n\n## A heading\n\n```sh\necho this-command-has-no-entry-anywhere\n```\n",
        encoding="utf-8",
    )
    rel = str(fixture.relative_to(REPO_ROOT)) if fixture.is_relative_to(REPO_ROOT) else None
    # extract_blocks() takes a repo-relative path; use an absolute-path shim
    # so the fixture doesn't need to live under REPO_ROOT.
    units = _extract_blocks_from_path(fixture, "fixture.md")
    problems = check_coverage(units, {}, [])
    if not any("UNCOVERED" in p and "echo this-command-has-no-entry-anywhere" in p for p in problems):
        print("SELFTEST FAILED (a): an unclassified command was not reported as uncovered")
        ok = False
    else:
        print("SELFTEST (a) passed: unclassified command correctly reported uncovered")

    # (b) an EXECUTORS entry whose command fails must be reported as a failure.
    def _boom() -> None:
        r = _run(["false"])
        if r.returncode != 0:
            raise AssertionError("`false` exited non-zero, as expected of `false`")

    fake_executors = [(("fixture.md", "A heading", "deliberately-failing"), "selftest failure fixture", _boom)]
    failures = run_executors(fake_executors)
    if not failures:
        print("SELFTEST FAILED (b): a failing command was not reported as a failure")
        ok = False
    else:
        print("SELFTEST (b) passed: a failing command was correctly reported as a failure")

    # (c) a fence indented under a list item must be extracted. A column-0-only
    # fence pattern skipped these silently, hiding documented commands from the
    # gate altogether.
    indented = fixture_dir / "indented.md"
    indented.write_text(
        "# Fixture\n\n## Steps\n\n1. Do the thing:\n\n   ```console\n"
        "   $ aasm indented-fence-command --flag\n   ```\n",
        encoding="utf-8",
    )
    found = _extract_blocks_from_path(indented, "indented.md")
    if not any(getattr(u, "command", None) == "aasm indented-fence-command --flag" for u in found):
        print("SELFTEST FAILED (c): a fence indented under a list item was not extracted")
        ok = False
    else:
        print("SELFTEST (c) passed: an indented fence is extracted")

    # (d) executors never use the operator's real HOME.
    real = os.environ.get("HOME")
    sentinel = tempfile.mkdtemp(prefix="aaasm-sentinel-home-")
    os.environ["HOME"] = sentinel
    try:
        envs = [_executor_env(_doc_home()), _executor_env(_start_home())]
        homes = {e["HOME"] for e in envs}
        src = Path(__file__).read_text(encoding="utf-8")
        leaked = [t for t in ("expanduser", "Path.home(") if t in src.replace('"' + t + '"', "")]
        if sentinel in homes or len(homes) != 2 or leaked:
            print(f"SELFTEST FAILED (d): executors would touch the real HOME ({homes}, {leaked})")
            ok = False
        else:
            print("SELFTEST (d) passed: executors run under throwaway HOMEs, never the real one")
    finally:
        if real is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = real
        _cleanup_homes()

    # (e) every process an executor launches (other than cargo, which needs the
    # real toolchain HOME) carries a throwaway HOME. `subprocess.run` is patched,
    # so nothing is executed: each executor runs against a recorder and the
    # environment it passed is what is asserted. An executor that grew a raw
    # `_run([...])`/`subprocess.run` without `env=` would inherit the real HOME and
    # fail here.
    real_home = os.environ.get("HOME", "")
    recorded: list[tuple[list[str], dict | None]] = []
    real_run, real_ensure = subprocess.run, _ensure_binary_built

    def fake_run(cmd, *args, **kw):  # noqa: ANN001
        recorded.append((list(cmd), kw.get("env")))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    subprocess.run = fake_run  # type: ignore[assignment]
    globals()["_ensure_binary_built"] = lambda package, binary_name: _debug_dir() / binary_name
    try:
        for _key, _description, fn in EXECUTORS:
            try:
                fn()
            except (AssertionError, OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
                pass  # outputs are fake; only the launch environment is under test
        homes = set(_THROWAWAY_HOMES)
        bad = [
            (cmd[:3], (env or {}).get("HOME"))
            for cmd, env in recorded
            if cmd and Path(cmd[0]).name != "cargo" and ((env or {}).get("HOME") not in homes or (env or {}).get("HOME") == real_home)
        ]
        launched = [cmd for cmd, _ in recorded if cmd and Path(cmd[0]).name != "cargo"]
        if bad or not launched:
            print(f"SELFTEST FAILED (e): executor launches without a throwaway HOME: {bad} (launched {len(launched)})")
            ok = False
        else:
            print(f"SELFTEST (e) passed: all {len(launched)} executor launches carry a throwaway HOME")
    finally:
        subprocess.run = real_run  # type: ignore[assignment]
        globals()["_ensure_binary_built"] = real_ensure
        _cleanup_homes()

    return 0 if ok else 1


def _extract_blocks_from_path(path: Path, label: str) -> list[Unit]:
    # THE parser: extract_blocks() delegates here, so the selftest fixtures
    # (which need not live under REPO_ROOT) exercise the exact code path the
    # real docs go through, not a second copy that could drift from it.
    lines = path.read_text(encoding="utf-8").splitlines()
    units: list[Unit] = []
    heading = ""
    i = 0
    while i < len(lines):
        raw = lines[i]
        m = HEADING_RE.match(raw)
        if m:
            heading = m.group(2)
            i += 1
            continue
        dt = DATA_TITLE_RE.search(raw)
        if dt:
            heading = dt.group(1)

        fm = FENCE_START_RE.match(raw)
        if fm:
            lang = fm.group(3).lower()
            indent = len(fm.group(2))
            body_lines: list[str] = []
            i += 1
            while i < len(lines) and not FENCE_END_RE.match(lines[i]):
                body = _strip_quote(lines[i])
                lead = len(body) - len(body.lstrip(" "))
                body_lines.append(body[min(indent, lead):])
                i += 1
            i += 1  # consume closing fence
            if lang not in FENCE_LANGS:
                continue
            if lang == "console":
                units.extend(_split_console(label, heading, lang, body_lines))
            else:
                text = "\n".join(body_lines).strip("\n")
                if text.strip():
                    units.append(Block(label, heading, lang, text))
            continue
        i += 1
    return units


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check-coverage", action="store_true", help="classify only, no execution")
    group.add_argument("--run", action="store_true", help="classify, then execute EXECUTORS entries")
    group.add_argument("--list", action="store_true", help="print every extracted unit and its classification")
    group.add_argument("--selftest", action="store_true", help="prove the detector fails in both directions")
    args = parser.parse_args()

    if args.selftest:
        return selftest()

    units = collect_units()
    exec_index = _index_by_key(EXECUTORS)

    if args.list:
        for u in units:
            status = "EXECUTE" if u.key in exec_index else ("ALLOW" if u.key in ALLOWLIST else "UNCOVERED")
            print(f"[{status:9}] {u.label}")
        return 0

    problems = check_coverage(units, ALLOWLIST, EXECUTORS)
    if problems:
        print(f"{len(problems)} coverage problem(s):", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        return 1
    print(f"Coverage OK: {len(units)} documented command(s), "
          f"{len(exec_index)} executed, {len(ALLOWLIST)} allowlisted.")

    if args.run:
        failures = run_executors(EXECUTORS)
        if failures:
            print(f"\n{len(failures)} documented command(s) failed:", file=sys.stderr)
            for f in failures:
                print(f"  - {f}", file=sys.stderr)
            return 1
        print(f"\nAll {len(EXECUTORS)} executed commands passed.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
