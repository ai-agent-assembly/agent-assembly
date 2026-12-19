//! AAASM-6514: `aa-api-server` states its build identity in `--version` and
//! its startup log, like `aa-gateway` (AAASM-5984). Drives the real compiled
//! binary so a regression in the derive attribute or the startup log call
//! reddens this. The release b1 harness binds an installed binary to its
//! candidate commit through this banner.
//!
//! `env!("CARGO_BIN_EXE_aa-api-server")` makes cargo build the binary as a
//! dependency of this test target, so its existence needs no guard.

use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use aa_runtime::build_identity::{
    parse_version_banner, BuildIdentity, IdentitySource, BUILD_IDENTITY_SOURCE, BUILD_SHA, UNKNOWN_SHA,
};

const BIN: &str = env!("CARGO_BIN_EXE_aa-api-server");

/// A binary that unexpectedly starts serving would otherwise hang the suite
/// forever (the startup-log test relies on a malformed key failing fast), so
/// every invocation is bounded and killed on overrun.
const RUN_LIMIT: Duration = Duration::from_secs(60);

fn output_within_limit(mut cmd: Command) -> Output {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn aa-api-server");
    let started = Instant::now();
    loop {
        if child.try_wait().expect("poll aa-api-server").is_some() {
            return child.wait_with_output().expect("collect aa-api-server output");
        }
        if started.elapsed() > RUN_LIMIT {
            let _ = child.kill();
            let out = child.wait_with_output().expect("collect killed aa-api-server output");
            panic!(
                "aa-api-server did not exit within {RUN_LIMIT:?} (it must fail fast or exit); partial output:\n{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn version_output() -> String {
    // A key and bind address are set to prove `--version` does not need them,
    // and that it exits instead of starting a server.
    let mut cmd = Command::new(BIN);
    cmd.arg("--version")
        .env("AASM_API_KEY", "aa_test123")
        .env("AA_API_ADDR", "127.0.0.1:0");
    let out = output_within_limit(cmd);
    assert!(out.status.success(), "aa-api-server --version should exit 0");
    String::from_utf8(out.stdout).expect("--version output is UTF-8")
}

#[test]
fn version_output_states_the_compiled_build_identity() {
    let recovered = parse_version_banner(&version_output());
    assert_eq!(recovered.build_sha, BUILD_SHA);
    assert_eq!(recovered.sha_source, IdentitySource::from_wire(BUILD_IDENTITY_SOURCE));
}

/// A version-only assertion cannot tell a foreign build apart; the identity
/// assertion can. Constructs the foreign banner to prove the fixture bites.
#[test]
fn a_version_only_assertion_cannot_distinguish_a_foreign_build() {
    let real_output = version_output();
    let real = parse_version_banner(&real_output);

    let foreign_output = real_output.replacen(BUILD_SHA, &"f".repeat(BUILD_SHA.len().max(8)), 1);
    let foreign = parse_version_banner(&foreign_output);

    assert_eq!(real.core_version, foreign.core_version);
    assert_ne!(
        real.build_sha, foreign.build_sha,
        "the fixture must actually change the SHA"
    );
}

#[test]
fn version_output_never_reports_an_empty_sha_as_authoritative() {
    let recovered = parse_version_banner(&version_output());
    assert!(!recovered.build_sha.is_empty());
    if recovered.build_sha == UNKNOWN_SHA {
        assert_eq!(recovered.sha_source, IdentitySource::Absent);
    }
}

/// The startup identity line is logged before the key/bind checks, so a
/// malformed `AASM_API_KEY` (fail-fast, no port bound) still names the build.
#[test]
fn startup_log_states_the_build_identity() {
    let mut cmd = Command::new(BIN);
    cmd.env("RUST_LOG", "info")
        .env("AASM_API_KEY", "aa_test123")
        .env("AA_API_ADDR", "127.0.0.1:0");
    let out = output_within_limit(cmd);
    assert!(!out.status.success(), "malformed AASM_API_KEY should fail fast");

    // tracing's default writer is stdout; capture both rather than assume.
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains(BUILD_SHA) && combined.contains("aa-api-server starting"),
        "startup log should state the build identity; got:\n{combined}"
    );
}

#[test]
fn this_build_identity_matches_the_probed_binary() {
    let compiled = BuildIdentity::of_this_build();
    let probed = parse_version_banner(&version_output());
    assert_eq!(compiled.build_sha, probed.build_sha);
    assert_eq!(compiled.sha_source, probed.sha_source);
}

/// What the release b1 harness decides on: the SHA literally embedded in the
/// shipped binary file, independent of `--version` formatting.
#[test]
fn the_sha_is_embedded_in_the_binary_bytes() {
    let bytes = std::fs::read(BIN).expect("read aa-api-server binary");
    let needle = BUILD_SHA.as_bytes();
    let count = bytes.windows(needle.len()).filter(|w| *w == needle).count();
    assert!(count >= 1, "BUILD_SHA {BUILD_SHA} not found in the binary bytes");
}

/// The binary takes no arguments; an unknown one is refused instead of being
/// silently ignored while a server starts.
#[test]
fn unknown_argument_is_rejected_with_exit_2() {
    let mut cmd = Command::new(BIN);
    cmd.arg("--bogus").env("AA_API_ADDR", "127.0.0.1:0");
    let out = output_within_limit(cmd);
    assert_eq!(out.status.code(), Some(2));
}

/// In a git checkout the build must have recorded a real commit. Without this
/// a build that lost its identity (no `long_version`, or a build script that
/// stopped finding git) states "unknown" in both the banner and `BUILD_SHA`, and
/// the equality assertions above hold vacuously.
#[test]
fn a_build_from_a_git_checkout_states_a_real_commit_in_its_banner() {
    let workspace = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    if !workspace.join(".git").exists() {
        eprintln!("NOT_MEASURED: not a git checkout, so there is no commit to expect");
        return;
    }
    assert_ne!(BUILD_SHA, UNKNOWN_SHA, "a git checkout must embed its commit");
    assert!(
        BUILD_SHA.len() >= 7 && BUILD_SHA.chars().all(|c| c.is_ascii_hexdigit()),
        "BUILD_SHA should be a hex commit id, got {BUILD_SHA:?}"
    );
    assert!(
        version_output().contains(BUILD_SHA),
        "--version must print the compiled commit {BUILD_SHA}"
    );
}
