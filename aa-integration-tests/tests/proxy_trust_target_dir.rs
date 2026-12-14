//! The proxy-trust harness must look for built artefacts where cargo put them
//! (AAASM-6504): `CARGO_TARGET_DIR`, else cargo's own answer, else `<ws>/target`.

#[path = "proxy_trust_support/target_dir.rs"]
mod target_dir;

use std::ffi::OsString;
use std::path::{Path, PathBuf};

const MANIFEST: &str = "/ws/aa-integration-tests";

#[test]
fn env_override_wins_without_asking_cargo() {
    let got = target_dir::resolve(
        Some(OsString::from("/custom/target")),
        || panic!("cargo must not be consulted when CARGO_TARGET_DIR is set"),
        Path::new(MANIFEST),
    );
    assert_eq!(got, PathBuf::from("/custom/target"));
}

#[test]
fn unset_env_uses_the_target_directory_cargo_reports() {
    let json = br#"{"packages":[],"target_directory":"/shared/target","workspace_root":"/ws"}"#;
    let got = target_dir::resolve(None, || Some(json.to_vec()), Path::new(MANIFEST));
    assert_eq!(got, PathBuf::from("/shared/target"));
}

#[test]
fn empty_env_is_treated_as_unset() {
    let json = br#"{"target_directory":"/shared/target"}"#;
    let got = target_dir::resolve(Some(OsString::new()), || Some(json.to_vec()), Path::new(MANIFEST));
    assert_eq!(got, PathBuf::from("/shared/target"));
}

#[test]
fn falls_back_to_workspace_target_when_cargo_cannot_answer() {
    assert_eq!(
        target_dir::resolve(None, || None, Path::new(MANIFEST)),
        PathBuf::from("/ws/target")
    );
    assert_eq!(
        target_dir::resolve(None, || Some(b"not json".to_vec()), Path::new(MANIFEST)),
        PathBuf::from("/ws/target")
    );
}

#[test]
fn real_cargo_reports_an_absolute_directory() {
    let json = target_dir::run_cargo_metadata(env!("CARGO"), Path::new(env!("CARGO_MANIFEST_DIR")))
        .expect("cargo metadata runs in this workspace");
    let got = target_dir::resolve(None, || Some(json), Path::new(env!("CARGO_MANIFEST_DIR")));
    assert!(got.is_absolute(), "{}", got.display());
}
