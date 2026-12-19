//! `aasm integrations recover` against a redirected managed root (AAASM-6498).
//!
//! Drives the compiled binary with the state directory and managed root pointed
//! into a temp directory, so no test can reach the real managed path or `sudo`.
//! Both scenarios finish before any elevation: the clean case has nothing to
//! undo, and the refused case never reaches the authority.

use std::path::Path;
use std::process::{Command, Output};

/// An owner that recorded the operation and is provably gone: a child that has
/// already exited and been reaped, with a start time. Recovery refuses a record
/// whose owner cannot be shown to be gone (AAASM-6505), so a fixture that wants
/// to reach the later "file matches neither recorded state" refusal must model a
/// dead owner, not the unprovable `owner_pid: 0` with no start time.
fn dead_owner_pid() -> u32 {
    let mut child = Command::new("true").spawn().expect("spawn `true`");
    let pid = child.id();
    child.wait().expect("reap child");
    pid
}

const DEAD_OWNER_STARTED: &str = "Thu Jan  1 00:00:00 1970";

fn aasm(state: &Path, managed_root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aasm"))
        .args(["integrations", "recover"])
        .args(args)
        .env("AASM_STATE_DIR", state)
        .env("AASM_CLAUDE_MANAGED_ROOT", managed_root)
        .env_remove("AASM_TEST_ELEVATION_HELPER")
        .output()
        .expect("spawn aasm")
}

fn work_dir(state: &Path) -> std::path::PathBuf {
    state
        .join("integrations")
        .join("claude-code")
        .join("managed")
        .join("managed")
}

#[test]
fn recover_with_nothing_interrupted_says_so_and_exits_zero() {
    let dir = tempfile::tempdir().expect("tempdir");
    let out = aasm(&dir.path().join("state"), &dir.path().join("ClaudeCode"), &[]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{text}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(text.contains("nothing_to_recover"), "{text}");
}

#[test]
fn recover_refuses_and_leaves_a_file_that_matches_neither_recorded_state() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state = dir.path().join("state");
    let root = dir.path().join("ClaudeCode");
    std::fs::create_dir_all(&root).unwrap();
    let target = root.join("managed-settings.json");
    let theirs = r#"{"owned":"by someone else"}"#;
    std::fs::write(&target, theirs).unwrap();

    let work = work_dir(&state);
    std::fs::create_dir_all(&work).unwrap();
    let intent = serde_json::json!({
        "operation": "install",
        "owner_pid": dead_owner_pid(),
        "owner_started": DEAD_OWNER_STARTED,
        "target": target,
        "pre_sha256": null,
        "backup": null,
        "intended_sha256": "00".repeat(32),
        "created_at_unix_secs": 0,
        "prior_record": null,
        "prior_backup": null,
    });
    std::fs::write(work.join("managed-settings.intent.json"), intent.to_string()).unwrap();

    let out = aasm(&state, &root, &[]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(9), "{stderr}");
    assert!(stderr.contains("someone else"), "{stderr}");
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        theirs,
        "the file must be left alone"
    );
    assert!(
        work.join("managed-settings.intent.json").exists(),
        "a refused recovery keeps its record so the refusal is repeatable"
    );
}

/// AAASM-6497: progress is versioned JSON lines on stderr and never on stdout,
/// so `--output json` stdout stays one parseable report.
#[test]
fn json_output_puts_progress_on_stderr_and_only_the_report_on_stdout() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state = dir.path().join("state");
    let root = dir.path().join("ClaudeCode");
    let out = Command::new(env!("CARGO_BIN_EXE_aasm"))
        .args(["--output", "json", "integrations", "recover"])
        .env("AASM_STATE_DIR", &state)
        .env("AASM_CLAUDE_MANAGED_ROOT", &root)
        .env_remove("AASM_TEST_ELEVATION_HELPER")
        .output()
        .expect("spawn aasm");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");

    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("stdout is one JSON document");
    assert_eq!(report["outcome"], "nothing_to_recover");

    let events: Vec<serde_json::Value> = stderr
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("stderr line is not JSON ({e}): {l}")))
        .collect();
    assert!(!events.is_empty(), "no progress was reported");
    for event in &events {
        assert_eq!(event["schema"], "aasm-progress/1", "{event}");
        assert!(event["stage"].is_string() && event["state"].is_string(), "{event}");
    }
    assert_eq!(events.last().unwrap()["state"], "completed");
}

/// Table output to a non-terminal stays exactly as quiet as before.
#[test]
fn table_output_to_a_pipe_reports_no_progress() {
    let dir = tempfile::tempdir().expect("tempdir");
    let out = aasm(&dir.path().join("state"), &dir.path().join("ClaudeCode"), &[]);
    assert!(out.stderr.is_empty(), "{}", String::from_utf8_lossy(&out.stderr));
}

/// AAASM-6506: a refused recovery under `--output json` leaves stderr parseable
/// line by line, ending in a `failure` line rather than a bare `error:`.
#[test]
fn json_output_reports_a_refused_recovery_as_a_versioned_json_line() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state = dir.path().join("state");
    let root = dir.path().join("ClaudeCode");
    std::fs::create_dir_all(&root).unwrap();
    let target = root.join("managed-settings.json");
    std::fs::write(&target, r#"{"owned":"by someone else"}"#).unwrap();
    let work = work_dir(&state);
    std::fs::create_dir_all(&work).unwrap();
    let intent = serde_json::json!({
        "operation": "install", "owner_pid": dead_owner_pid(), "owner_started": DEAD_OWNER_STARTED,
        "target": target,
        "pre_sha256": null, "backup": null, "intended_sha256": "00".repeat(32),
        "created_at_unix_secs": 0, "prior_record": null, "prior_backup": null,
    });
    std::fs::write(work.join("managed-settings.intent.json"), intent.to_string()).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_aasm"))
        .args(["--output", "json", "integrations", "recover"])
        .env("AASM_STATE_DIR", &state)
        .env("AASM_CLAUDE_MANAGED_ROOT", &root)
        .env_remove("AASM_TEST_ELEVATION_HELPER")
        .output()
        .expect("spawn aasm");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(9), "{stderr}");
    let events: Vec<serde_json::Value> = stderr
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("stderr line is not JSON ({e}): {l}")))
        .collect();
    let last = events.last().expect("events");
    assert_eq!(last["schema"], "aasm-progress/1");
    assert_eq!(last["stage"], "failure");
    assert_eq!(last["state"], "failed");
    assert_eq!(last["exit_code"], 9, "{last}");
    assert_eq!(last["exit_name"], "aborted", "{last}");
    assert!(last["outcome"].is_string(), "{last}");
    assert!(last["detail"].as_str().unwrap().contains("someone else"), "{last}");
    assert_eq!(
        events.iter().filter(|e| e["state"] == "failed").count(),
        1,
        "one failure must be reported once: {events:?}"
    );
}
