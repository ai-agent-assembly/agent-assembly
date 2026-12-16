//! Where cargo put the build artefacts the proxy-trust harness launches.
//!
//! Kept free of the rest of the harness so one dedicated test binary
//! (`proxy_trust_target_dir.rs`) can include it by path and test it once,
//! rather than every binary that shares `proxy_trust_support` repeating it.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Resolve cargo's target directory.
///
/// Order: an explicit `CARGO_TARGET_DIR`, then the `target_directory` cargo
/// itself reports (which also honours `build.target-dir` from any
/// `.cargo/config.toml`, e.g. a machine-wide shared target), then
/// `<workspace>/target`. Guessing `<workspace>/target` alone looked for the
/// artefact where cargo had not built it whenever the directory was
/// redirected by configuration instead of the environment (AAASM-6504).
///
/// `cargo_metadata` is only consulted when the environment says nothing, and
/// returns cargo's raw `metadata` JSON (or `None` if it could not be run).
pub fn resolve(
    env_override: Option<OsString>,
    cargo_metadata: impl FnOnce() -> Option<Vec<u8>>,
    manifest_dir: &Path,
) -> PathBuf {
    if let Some(dir) = env_override.filter(|d| !d.is_empty()) {
        return PathBuf::from(dir);
    }
    if let Some(dir) = cargo_metadata().and_then(|json| target_directory(&json)) {
        return dir;
    }
    manifest_dir
        .parent()
        .expect("aa-integration-tests always has a workspace-root parent")
        .join("target")
}

fn target_directory(metadata_json: &[u8]) -> Option<PathBuf> {
    let value: serde_json::Value = serde_json::from_slice(metadata_json).ok()?;
    value.get("target_directory")?.as_str().map(PathBuf::from)
}

/// Run `cargo metadata` from the manifest directory. `--no-deps` keeps it
/// offline and cheap; `target_directory` does not depend on the dependency graph.
pub fn run_cargo_metadata(cargo: &str, manifest_dir: &Path) -> Option<Vec<u8>> {
    let out = std::process::Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .current_dir(manifest_dir)
        .output()
        .ok()?;
    out.status.success().then_some(out.stdout)
}
