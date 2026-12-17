//! AAASM-6514: `aa-api-server` states its build identity in `--version` and
//! its startup log, like `aa-gateway` (AAASM-5984). Drives the real compiled
//! binary so a regression in the derive attribute or the startup log call
//! reddens this. The release b1 harness binds an installed binary to its
//! candidate commit through this banner.
//!
//! `env!("CARGO_BIN_EXE_aa-api-server")` makes cargo build the binary as a
//! dependency of this test target, so its existence needs no guard.

use std::process::Command;

use aa_runtime::build_identity::{
    parse_version_banner, BuildIdentity, IdentitySource, BUILD_IDENTITY_SOURCE, BUILD_SHA, UNKNOWN_SHA,
};

const BIN: &str = env!("CARGO_BIN_EXE_aa-api-server");

fn version_output() -> String {
    // A key and bind address are set to prove `--version` does not need them,
    // and that it exits instead of starting a server.
    let out = Command::new(BIN)
        .arg("--version")
        .env("AASM_API_KEY", "aa_test123")
        .env("AA_API_ADDR", "127.0.0.1:0")
        .output()
        .expect("run aa-api-server --version");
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
    let out = Command::new(BIN)
        .env("RUST_LOG", "info")
        .env("AASM_API_KEY", "aa_test123")
        .env("AA_API_ADDR", "127.0.0.1:0")
        .output()
        .expect("spawn aa-api-server");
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
    let out = Command::new(BIN)
        .arg("--bogus")
        .env("AA_API_ADDR", "127.0.0.1:0")
        .output()
        .expect("spawn aa-api-server");
    assert_eq!(out.status.code(), Some(2));
}
