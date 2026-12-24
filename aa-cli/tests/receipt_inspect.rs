//! Tests for `aasm receipt inspect`/`list` (AAASM-6172): the Gate A/Gate B
//! refusal split (test set A/B), redaction (test set C), determinism (test
//! set D), and the `workspace.diff_digest` correctness fix (test set E).
//!
//! Fixture helpers (`build_body`, `sealed`, `SYNTHETIC_SECRET`) mirror
//! `receipt_verify.rs` exactly, rather than re-deriving them.
use std::io::Write as _;

use aa_cli::commands::execution_receipt::canonical::Digest;
use aa_cli::commands::execution_receipt::inspect::{inspect_report, list_report, InspectArgs, ListArgs};
use aa_cli::commands::execution_receipt::project::{body_for_run, ReceiptContext, TerminationInput};
use aa_cli::commands::execution_receipt::schema::{
    DegradedCondition, DegradedKind, ReceiptBody, ReceiptEnvelope, WorkspaceBinding, NOT_TRANSACTIONAL,
};
use aa_cli::commands::execution_receipt::store::ReceiptStore;
use aa_cli::commands::execution_receipt::text::{FieldName, ReceiptText};

use aa_core::attestation::ClaimTerm;
use aa_isolation::mock::MockBackend;
use aa_isolation::{
    CapabilityDomain, CredentialPosture, ExecutionSpec, IdentityRef, IsolationBackend, IsolationReport, SessionRef,
};
use aa_policy::resolve::{PolicyResolution, Unconfigured};

/// Synthetic literal matching `aa-core`'s own scanner fixture convention
/// (`aa-core/src/integration/fingerprint.rs`) — never a real credential shape.
const SYNTHETIC_SECRET: &str =
    "sk-ant-api03-AAASM6166SYNTHETICDONOTUSEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Mirrors `receipt_verify.rs::build_body`.
fn build_body(preventing: &[CapabilityDomain]) -> ReceiptBody {
    let session = SessionRef::new("test-session", "test-trace");
    let identity = IdentityRef::root("agent-1").with_team("team-1");
    let mut spec = ExecutionSpec::new("/usr/bin/true", identity).with_args(["--flag", SYNTHETIC_SECRET]);
    spec = spec.with_credentials(CredentialPosture {
        removed: vec!["ANTHROPIC_API_KEY".to_string()],
        delegated: Vec::new(),
        ambient_unremoved: Vec::new(),
    });

    let backend = MockBackend::preventing(preventing);
    let plan = backend
        .plan(&spec)
        .expect("mock backend never refuses an empty requirement set");
    let report = IsolationReport::from_plan(session.clone(), &plan);
    let prepared = backend
        .prepare(plan)
        .expect("mock prepare never fails for its own plan");
    let handle = backend
        .spawn(prepared)
        .expect("mock spawn never fails for its own prepared execution");
    let disposition = backend
        .wait_for_exit(&handle)
        .expect("mock wait_for_exit never fails for its own handle");
    let evidence = backend.evidence(&handle);
    let final_report = report.with_evidence(&evidence);

    let ctx = ReceiptContext {
        session: &session,
        spec: &spec,
        report: &final_report,
        evidence: &evidence,
        backend: &backend,
        policy: &PolicyResolution::Unconfigured(Unconfigured::NoSource {
            searched: vec!["policy.yaml".to_string()],
        }),
        started_at: std::time::SystemTime::now(),
        ended_at: std::time::SystemTime::now(),
        disposition: &disposition,
        termination: TerminationInput::SelfExited,
        workspace: None,
    };
    body_for_run(&ctx).expect("a mock-backend fixture never carries a float or a non-serializable value")
}

fn sealed(body: ReceiptBody) -> ReceiptEnvelope {
    ReceiptEnvelope::seal(body).expect("a receipt body built by this test file always canonicalizes")
}

fn write_envelope(dir: &std::path::Path, name: &str, envelope: &ReceiptEnvelope) -> std::path::PathBuf {
    let path = dir.join(name);
    let mut file = std::fs::File::create(&path).unwrap();
    file.write_all(serde_json::to_string(envelope).unwrap().as_bytes())
        .unwrap();
    path
}

/// Serializes every test that mutates the process-global `AASM_STATE_DIR`
/// env var (needed because `InspectArgs::run_id` resolves through
/// `ReceiptStore::default_location()`, which reads it) — this test binary
/// runs its `#[test]` functions in parallel threads by default, and an
/// unguarded env var is shared mutable state across all of them.
static ENV_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn inspect_args_for_path(path: std::path::PathBuf, json: bool) -> InspectArgs {
    InspectArgs {
        run_id: None,
        path: Some(path),
        json,
        re_evaluate: false,
    }
}

// ---------------------------------------------------------------------------
// A: refuse-to-render.
// ---------------------------------------------------------------------------

#[test]
fn a_missing_run_id_refuses_with_zero_body_fields() {
    let _guard = ENV_GUARD.lock().unwrap();
    let dir = tempfile::tempdir().unwrap();
    // SAFETY: serialized by `ENV_GUARD` against every other env-mutating
    // test in this binary; no other thread reads/writes this var concurrently.
    unsafe { std::env::set_var("AASM_STATE_DIR", dir.path()) };

    let args = InspectArgs {
        run_id: Some("does-not-exist".to_string()),
        path: None,
        json: false,
        re_evaluate: false,
    };
    let (code, output) = inspect_report(&args);
    assert_eq!(code, std::process::ExitCode::FAILURE);
    assert!(output.contains("no stored receipt matches run id"));
    assert!(!output.contains("[identity]"));

    unsafe { std::env::remove_var("AASM_STATE_DIR") };
}

#[test]
fn a_tampered_receipt_refuses_and_omits_the_backend_id() {
    let dir = tempfile::tempdir().unwrap();
    let mut envelope = sealed(build_body(&[CapabilityDomain::FilesystemWrite]));
    // Flip exit_code without recomputing the seal — a byte mutation, same
    // shape as receipt_verify.rs's own seal-mismatch tests.
    envelope.body.execution.exit_code = Some(0);
    let backend_id = envelope
        .body
        .backend
        .as_ref()
        .and_then(|b| b.id.as_str())
        .unwrap()
        .to_string();

    let path = write_envelope(dir.path(), "tampered.json", &envelope);
    let (code, output) = inspect_report(&inspect_args_for_path(path, false));

    assert_eq!(code, std::process::ExitCode::FAILURE);
    assert!(output.contains("seal does not match"));
    assert!(
        !output.contains(&backend_id),
        "a renderer that ignores the seal gate would leak the backend id: {output}"
    );
}

#[test]
fn truncated_json_refuses_as_corrupt_with_no_body() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("truncated.json");
    std::fs::write(&path, b"{\"schema\": \"aasm.ex").unwrap();

    let (code, output) = inspect_report(&inspect_args_for_path(path, false));
    assert_eq!(code, std::process::ExitCode::FAILURE);
    assert!(output.contains("corrupt"));
    assert!(!output.contains("[identity]"));
}

#[test]
fn an_unknown_schema_refuses_with_no_body_even_though_the_seal_holds() {
    let dir = tempfile::tempdir().unwrap();
    let mut envelope = sealed(build_body(&[]));
    // `schema` sits outside the seal digest — mutating it alone must not
    // break the seal, but it must still gate rendering.
    envelope.schema = "some.other.schema/9".to_string();
    let path = write_envelope(dir.path(), "unknown-schema.json", &envelope);

    let (code, output) = inspect_report(&inspect_args_for_path(path, false));
    assert_eq!(code, std::process::ExitCode::FAILURE);
    assert!(output.contains("does not read"));
    assert!(!output.contains("[identity]"));
}

#[test]
fn two_receipts_colliding_on_the_sanitized_run_id_suffix_refuse_naming_both_paths() {
    let _guard = ENV_GUARD.lock().unwrap();
    let dir = tempfile::tempdir().unwrap();
    // SAFETY: see `ENV_GUARD`'s doc comment.
    unsafe { std::env::set_var("AASM_STATE_DIR", dir.path()) };
    let store = ReceiptStore::default_location().unwrap();

    let mut body_a = build_body(&[]);
    body_a.run_id = "run:a".to_string();
    body_a.recorded_at_unix_secs = 1_700_000_000;
    let mut body_b = build_body(&[]);
    // Sanitizes to the identical suffix as "run:a" (':' -> '_').
    body_b.run_id = "run_a".to_string();
    body_b.recorded_at_unix_secs = 1_700_000_001;

    let path_a = store.write(&sealed(body_a)).unwrap();
    let path_b = store.write(&sealed(body_b)).unwrap();

    let args = InspectArgs {
        run_id: Some("run:a".to_string()),
        path: None,
        json: false,
        re_evaluate: false,
    };
    let (code, output) = inspect_report(&args);
    assert_eq!(code, std::process::ExitCode::FAILURE);
    assert!(output.contains(path_a.to_str().unwrap()));
    assert!(output.contains(path_b.to_str().unwrap()));
    assert!(!output.contains("[identity]"));

    unsafe { std::env::remove_var("AASM_STATE_DIR") };
}

// ---------------------------------------------------------------------------
// B: render-with-findings — proves Gate A and Gate B are two different gates.
// ---------------------------------------------------------------------------

#[test]
fn a_resealed_overclaim_renders_the_full_body_and_lists_the_finding() {
    let mut body = build_body(&[CapabilityDomain::FilesystemWrite]);
    let backend_id = body.backend.as_ref().and_then(|b| b.id.as_str()).unwrap().to_string();
    // Hand-raise one domain's claim to a prevention term on setup-only
    // evidence, then reseal — the seal will hold; the body should still
    // render in full, with the defect surfaced.
    body.domains[0].claim = ReceiptText::token(ClaimTerm::DeniedBeforeExecution.as_str());
    body.domains[0].evidence_basis = ReceiptText::token("setup_only");
    let envelope = sealed(body);

    let dir = tempfile::tempdir().unwrap();
    let path = write_envelope(dir.path(), "overclaim.json", &envelope);
    let (code, output) = inspect_report(&inspect_args_for_path(path, false));

    assert_eq!(code, std::process::ExitCode::FAILURE);
    assert!(
        output.contains(&backend_id),
        "Gate B must still render the full body: {output}"
    );
    assert!(
        output.contains("no decision record"),
        "Gate B must surface the PreventionWithoutDecision finding: {output}"
    );
}

// ---------------------------------------------------------------------------
// C: redaction.
// ---------------------------------------------------------------------------

#[test]
fn a_withheld_credential_shaped_field_never_appears_in_text_or_json_output() {
    let mut body = build_body(&[]);
    body.policy.source = Some(ReceiptText::screened(SYNTHETIC_SECRET));
    body.withheld_fields.push(FieldName::PolicySource);
    let envelope = sealed(body);

    let dir = tempfile::tempdir().unwrap();
    let path = write_envelope(dir.path(), "withheld.json", &envelope);

    let (code, text_output) = inspect_report(&inspect_args_for_path(path.clone(), false));
    assert_eq!(code, std::process::ExitCode::SUCCESS);
    assert!(!text_output.contains("AAASM6166SYNTHETIC"));
    assert!(text_output.contains("PolicySource"));

    let (code_json, json_output) = inspect_report(&inspect_args_for_path(path, true));
    assert_eq!(code_json, std::process::ExitCode::SUCCESS);
    assert!(!json_output.contains("AAASM6166SYNTHETIC"));
    // `FieldName` serializes `#[serde(rename_all = "snake_case")]` in JSON
    // (unlike the text renderer's `{:?}` Debug formatting), so the JSON
    // body's `withheld_fields` entry reads `policy_source`, not `PolicySource`.
    assert!(json_output.contains("policy_source"));
}

#[test]
fn falsification_control_a_benign_policy_source_does_appear_in_output() {
    let mut body = build_body(&[]);
    body.policy.source = Some(ReceiptText::screened("/etc/aasm/policy.yaml"));
    let envelope = sealed(body);

    let dir = tempfile::tempdir().unwrap();
    let path = write_envelope(dir.path(), "benign.json", &envelope);
    let (code, output) = inspect_report(&inspect_args_for_path(path, false));

    assert_eq!(code, std::process::ExitCode::SUCCESS);
    assert!(
        output.contains("/etc/aasm/policy.yaml"),
        "without this control, the withheld-field test could pass vacuously: {output}"
    );
}

// ---------------------------------------------------------------------------
// D: determinism.
// ---------------------------------------------------------------------------

#[test]
fn json_inspect_output_is_byte_identical_across_repeated_runs() {
    let envelope = sealed(build_body(&[CapabilityDomain::NetworkEgress]));
    let dir = tempfile::tempdir().unwrap();
    let path = write_envelope(dir.path(), "repeat.json", &envelope);

    let (_, first) = inspect_report(&inspect_args_for_path(path.clone(), true));
    let (_, second) = inspect_report(&inspect_args_for_path(path, true));
    assert_eq!(first, second);
}

#[test]
fn the_underlying_verification_is_identical_across_repeated_runs() {
    use aa_cli::commands::execution_receipt::verify::verify;
    let envelope = sealed(build_body(&[CapabilityDomain::NetworkEgress]));
    assert_eq!(verify(&envelope), verify(&envelope));
}

// ---------------------------------------------------------------------------
// E: workspace.diff_digest correctness.
// ---------------------------------------------------------------------------

#[test]
fn a_discarded_transaction_does_not_present_diff_digest_as_meaningful() {
    let mut body = build_body(&[]);
    // The exact constant: the digest of an empty change set, which is what
    // every non-committed transaction's `diff_digest` carries today.
    let empty_list_digest = Digest::of_canonical("[]");
    body.workspace = Some(WorkspaceBinding {
        committed: Some(false),
        diff_digest: Some(empty_list_digest.clone()),
        not_transactional: NOT_TRANSACTIONAL.iter().copied().map(ReceiptText::token).collect(),
        ..Default::default()
    });
    let envelope = sealed(body);

    let dir = tempfile::tempdir().unwrap();
    let path = write_envelope(dir.path(), "discarded.json", &envelope);
    let (_, text_output) = inspect_report(&inspect_args_for_path(path.clone(), false));
    assert!(
        !text_output.contains(&format!("diff_digest={empty_list_digest}")),
        "the constant digest must never render as an unqualified diff_digest value: {text_output}"
    );
    assert!(text_output.contains("not meaningful"));

    let (_, json_output) = inspect_report(&inspect_args_for_path(path, true));
    assert!(
        !json_output.contains(empty_list_digest.as_str()),
        "the constant digest must not leak into the JSON body either: {json_output}"
    );
    assert!(json_output.contains("not_meaningful"));
}

#[test]
fn a_committed_transaction_renders_all_digests_and_every_not_transactional_token() {
    let mut body = build_body(&[]);
    body.workspace = Some(WorkspaceBinding {
        base_digest: Some(Digest::of_canonical("\"base\"")),
        result_digest: Some(Digest::of_canonical("\"result\"")),
        diff_digest: Some(Digest::of_canonical("[[\"added\",\"src/new.txt\"]]")),
        committed: Some(true),
        added_count: 1,
        not_transactional: NOT_TRANSACTIONAL.iter().copied().map(ReceiptText::token).collect(),
        ..Default::default()
    });
    let envelope = sealed(body);

    let dir = tempfile::tempdir().unwrap();
    let path = write_envelope(dir.path(), "committed.json", &envelope);
    let (code, output) = inspect_report(&inspect_args_for_path(path, false));

    assert_eq!(code, std::process::ExitCode::SUCCESS);
    assert!(output.contains("base_digest=sha256:"));
    assert!(output.contains("result_digest=sha256:"));
    assert!(output.contains("diff_digest=sha256:"));
    for token in NOT_TRANSACTIONAL {
        assert!(
            output.contains(token),
            "inspect output is missing the non-transactional token `{token}`: {output}"
        );
    }
}

// ---------------------------------------------------------------------------
// F: a degraded-condition fixture renders without panicking, plus `list`.
// ---------------------------------------------------------------------------

#[test]
fn degraded_conditions_render_without_panicking() {
    let mut body = build_body(&[]);
    body.degraded.push(DegradedCondition {
        domain: None,
        kind: DegradedKind::FactUnavailable,
        detail: ReceiptText::token("example"),
    });
    let envelope = sealed(body);
    let dir = tempfile::tempdir().unwrap();
    let path = write_envelope(dir.path(), "degraded.json", &envelope);
    let (_, output) = inspect_report(&inspect_args_for_path(path, false));
    assert!(output.contains("[degraded]"));
}

#[test]
fn list_enumerates_without_verifying_and_respects_limit() {
    let _guard = ENV_GUARD.lock().unwrap();
    let dir = tempfile::tempdir().unwrap();
    // SAFETY: see `ENV_GUARD`'s doc comment.
    unsafe { std::env::set_var("AASM_STATE_DIR", dir.path()) };
    let store = ReceiptStore::default_location().unwrap();

    let mut body_a = build_body(&[]);
    body_a.run_id = "run-a".to_string();
    body_a.recorded_at_unix_secs = 1_700_000_000;
    let mut body_b = build_body(&[]);
    body_b.run_id = "run-b".to_string();
    body_b.recorded_at_unix_secs = 1_700_000_050;

    store.write(&sealed(body_a)).unwrap();
    store.write(&sealed(body_b)).unwrap();

    let (code, output) = list_report(&ListArgs {
        json: false,
        limit: None,
        ..Default::default()
    });
    assert_eq!(code, std::process::ExitCode::SUCCESS);
    assert!(output.contains("run-a"));
    assert!(output.contains("run-b"));

    let (_, limited) = list_report(&ListArgs {
        json: false,
        limit: Some(1),
        ..Default::default()
    });
    assert!(limited.contains("run-b"));
    assert!(!limited.contains("run-a"));

    unsafe { std::env::remove_var("AASM_STATE_DIR") };
}

// ---------------------------------------------------------------------------
// CLI surface (also exercised via assert_cmd, mirroring receipt_verify.rs).
// ---------------------------------------------------------------------------

#[test]
fn cli_receipt_inspect_reports_success_for_a_holding_clean_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("receipt.json");
    let envelope = sealed(build_body(&[]));
    let mut file = std::fs::File::create(&path).unwrap();
    file.write_all(serde_json::to_string(&envelope).unwrap().as_bytes())
        .unwrap();

    let mut cmd = assert_cmd::Command::cargo_bin("aasm").expect("aasm binary");
    cmd.args(["receipt", "inspect", "--path", path.to_str().unwrap()]);
    cmd.assert().success();
}

#[test]
fn cli_receipt_list_reports_success_on_an_empty_store() {
    let dir = tempfile::tempdir().unwrap();
    let mut cmd = assert_cmd::Command::cargo_bin("aasm").expect("aasm binary");
    cmd.env("AASM_STATE_DIR", dir.path());
    cmd.args(["receipt", "list"]);
    cmd.assert().success();
}

/// AAASM-6295: every other test in this file passes `re_evaluate: false` —
/// `--re-evaluate` itself was otherwise never exercised by any test in this
/// crate. Confirms the flag actually runs the replay taxonomy + the
/// deterministic seal/defect re-evaluation it documents
/// (`inspect.rs::REPLAY_TAXONOMY`/`render_re_evaluate`), not merely that it
/// parses as a CLI flag.
#[test]
fn cli_receipt_inspect_re_evaluate_prints_the_replay_taxonomy() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("receipt.json");
    let envelope = sealed(build_body(&[]));
    let mut file = std::fs::File::create(&path).unwrap();
    file.write_all(serde_json::to_string(&envelope).unwrap().as_bytes())
        .unwrap();

    let mut cmd = assert_cmd::Command::cargo_bin("aasm").expect("aasm binary");
    cmd.args(["receipt", "inspect", "--path", path.to_str().unwrap(), "--re-evaluate"]);
    let assert = cmd.assert().success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout).into_owned();
    assert!(
        stdout.contains("Deterministic re-evaluation") || stdout.contains("deterministic"),
        "--re-evaluate must print the replay taxonomy, not just the ordinary inspect body: {stdout}"
    );
}

/// JSON-mode companion: `inspect.rs::inspect_report`'s `--json` branch
/// nests a `re_evaluate` object in the report rather than printing prose —
/// confirms the machine-readable surface reaches the same code path.
#[test]
fn cli_receipt_inspect_re_evaluate_json_includes_a_re_evaluate_object() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("receipt.json");
    let envelope = sealed(build_body(&[]));
    let mut file = std::fs::File::create(&path).unwrap();
    file.write_all(serde_json::to_string(&envelope).unwrap().as_bytes())
        .unwrap();

    let mut cmd = assert_cmd::Command::cargo_bin("aasm").expect("aasm binary");
    cmd.args([
        "receipt",
        "inspect",
        "--path",
        path.to_str().unwrap(),
        "--re-evaluate",
        "--json",
    ]);
    let assert = cmd.assert().success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout).into_owned();
    let value: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(
        value.get("re_evaluate").is_some(),
        "--re-evaluate --json must include a re_evaluate object: {stdout}"
    );
}

// ---------------------------------------------------------------------------
// AAASM-6522 / J92 AC1: `list` identity filters, and populated list -> inspect.
// ---------------------------------------------------------------------------

/// Two synthetic, sealed receipts for two different asserted agents, written
/// through the real store into `dir`. No real run, policy or user data.
fn write_two_agent_receipts(store: &ReceiptStore) {
    let mut alpha = build_body(&[]);
    alpha.run_id = "run-alpha".to_string();
    alpha.recorded_at_unix_secs = 1_700_000_000;
    alpha.asserted_identity.agent_id = ReceiptText::screened("agent-alpha");
    let mut beta = build_body(&[]);
    beta.run_id = "run-beta".to_string();
    beta.recorded_at_unix_secs = 1_700_000_050;
    beta.asserted_identity.agent_id = ReceiptText::screened("agent-beta");
    store.write(&sealed(alpha)).unwrap();
    store.write(&sealed(beta)).unwrap();
}

fn list_json(args: &ListArgs) -> serde_json::Value {
    let (code, output) = list_report(args);
    assert_eq!(code, std::process::ExitCode::SUCCESS);
    serde_json::from_str(&output).expect("--json list output is valid JSON")
}

#[test]
fn list_agent_id_returns_exactly_the_matching_receipt_and_run_id_filters_by_filename() {
    let _guard = ENV_GUARD.lock().unwrap();
    let dir = tempfile::tempdir().unwrap();
    // SAFETY: see `ENV_GUARD`'s doc comment.
    unsafe { std::env::set_var("AASM_STATE_DIR", dir.path()) };
    let store = ReceiptStore::default_location().unwrap();
    write_two_agent_receipts(&store);

    // Control: with no filter both receipts are listed, so the filters below
    // are what narrows the set, not an absent receipt.
    let all = list_json(&ListArgs {
        json: true,
        ..Default::default()
    });
    assert_eq!(all["receipts"].as_array().unwrap().len(), 2);
    assert!(
        all.get("skipped_unreadable").is_none(),
        "unfiltered output is unchanged"
    );

    let alpha = list_json(&ListArgs {
        json: true,
        agent_id: Some("agent-alpha".to_string()),
        ..Default::default()
    });
    let alpha_receipts = alpha["receipts"].as_array().unwrap();
    assert_eq!(alpha_receipts.len(), 1);
    assert_eq!(alpha_receipts[0]["run_id"], "run-alpha");
    assert_eq!(alpha_receipts[0]["agent_id"], "agent-alpha");
    assert_eq!(alpha["skipped_unreadable"], 0);

    let by_run = list_json(&ListArgs {
        json: true,
        run_id: Some("run-beta".to_string()),
        ..Default::default()
    });
    let by_run_receipts = by_run["receipts"].as_array().unwrap();
    assert_eq!(by_run_receipts.len(), 1);
    assert_eq!(by_run_receipts[0]["run_id"], "run-beta");

    // Both filters AND together: beta's run with alpha's agent matches nothing.
    let none = list_json(&ListArgs {
        json: true,
        run_id: Some("run-beta".to_string()),
        agent_id: Some("agent-alpha".to_string()),
        ..Default::default()
    });
    assert!(none["receipts"].as_array().unwrap().is_empty());

    // `--limit` is applied after the filter: limit 1 on the matching agent
    // still returns that agent's receipt, not "the newest overall, if it matches".
    let limited = list_json(&ListArgs {
        json: true,
        agent_id: Some("agent-alpha".to_string()),
        limit: Some(1),
        ..Default::default()
    });
    assert_eq!(limited["receipts"][0]["run_id"], "run-alpha");

    let (_, text) = list_report(&ListArgs {
        agent_id: Some("agent-nobody".to_string()),
        ..Default::default()
    });
    assert_eq!(text, "(no stored receipts match)");

    unsafe { std::env::remove_var("AASM_STATE_DIR") };
}

#[test]
fn list_agent_id_counts_an_unreadable_receipt_file_instead_of_dropping_it_silently() {
    let _guard = ENV_GUARD.lock().unwrap();
    let dir = tempfile::tempdir().unwrap();
    // SAFETY: see `ENV_GUARD`'s doc comment.
    unsafe { std::env::set_var("AASM_STATE_DIR", dir.path()) };
    let store = ReceiptStore::default_location().unwrap();
    write_two_agent_receipts(&store);
    std::fs::write(
        dir.path()
            .join("execution-receipts")
            .join("1700000099-run-corrupt.execution-receipt.json"),
        "{ not a receipt",
    )
    .unwrap();

    let report = list_json(&ListArgs {
        json: true,
        agent_id: Some("agent-beta".to_string()),
        ..Default::default()
    });
    assert_eq!(report["receipts"].as_array().unwrap().len(), 1);
    assert_eq!(report["receipts"][0]["run_id"], "run-beta");
    assert_eq!(report["skipped_unreadable"], 1);

    unsafe { std::env::remove_var("AASM_STATE_DIR") };
}

/// Populated list -> inspect by run id through the real `aasm` binary, two
/// synthetic receipts, read-only and stable. This is the path 33503 recorded as
/// unproven: the earlier binary tests used `--path` or an empty store.
#[test]
fn binary_list_by_agent_then_inspect_by_run_id_resolves_the_same_receipt_read_only() {
    let _guard = ENV_GUARD.lock().unwrap();
    let dir = tempfile::tempdir().unwrap();
    // SAFETY: see `ENV_GUARD`'s doc comment.
    unsafe { std::env::set_var("AASM_STATE_DIR", dir.path()) };
    let store = ReceiptStore::default_location().unwrap();
    write_two_agent_receipts(&store);
    unsafe { std::env::remove_var("AASM_STATE_DIR") };

    let snapshot = |dir: &std::path::Path| -> Vec<(std::path::PathBuf, Vec<u8>)> {
        let mut files: Vec<_> = std::fs::read_dir(dir.join("execution-receipts"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .map(|p| {
                let bytes = std::fs::read(&p).unwrap();
                (p, bytes)
            })
            .collect();
        files.sort();
        files
    };
    let before = snapshot(dir.path());
    assert_eq!(before.len(), 2);

    let run = |args: &[&str]| -> assert_cmd::assert::Assert {
        let mut cmd = assert_cmd::Command::cargo_bin("aasm").expect("aasm binary");
        cmd.env("AASM_STATE_DIR", dir.path());
        cmd.args(args);
        cmd.assert().success()
    };

    let listed = run(&["receipt", "list", "--agent-id", "agent-beta", "--json"]);
    let listed_out = String::from_utf8_lossy(&listed.get_output().stdout).into_owned();
    let listed_json: serde_json::Value = serde_json::from_str(&listed_out).unwrap();
    let entries = listed_json["receipts"].as_array().unwrap();
    assert_eq!(entries.len(), 1, "exactly the matching receipt: {listed_out}");
    let run_id = entries[0]["run_id"].as_str().unwrap().to_string();
    assert_eq!(run_id, "run-beta");

    // Inspect that run id: the rendered receipt is beta's, not alpha's.
    let inspected = run(&["receipt", "inspect", &run_id]);
    let inspected_out = String::from_utf8_lossy(&inspected.get_output().stdout).into_owned();
    assert!(inspected_out.contains("agent_id=agent-beta"), "{inspected_out}");
    assert!(!inspected_out.contains("agent-alpha"), "{inspected_out}");

    // The other receipt is resolvable by its own run id and shows its own agent.
    let other = run(&["receipt", "inspect", "run-alpha"]);
    let other_out = String::from_utf8_lossy(&other.get_output().stdout).into_owned();
    assert!(other_out.contains("agent_id=agent-alpha"), "{other_out}");

    // Stable: the same list is byte-identical on a second run, and nothing on
    // disk changed across list and both inspects.
    let again = run(&["receipt", "list", "--agent-id", "agent-beta", "--json"]);
    assert_eq!(listed_out, String::from_utf8_lossy(&again.get_output().stdout));
    assert_eq!(before, snapshot(dir.path()));
}

// ---------------------------------------------------------------------------
// AAASM-6522 follow-up: the two list-filter cases the first patch left uncovered.
// Both are CHARACTERIZATIONS of what the code does today on synthetic fixtures.
// ---------------------------------------------------------------------------

/// Points `AASM_STATE_DIR` at one directory, then puts the process back exactly
/// as found: the prior `OsString` if the variable was set, absence if it was
/// not. Restoration is in `Drop`, so it also runs when a failed assertion
/// unwinds. Declare it AFTER the `ENV_GUARD` guard: locals drop in reverse
/// order, so the variable is restored while the lock is still held.
struct StateDirOverride {
    prior: Option<std::ffi::OsString>,
}

impl StateDirOverride {
    fn set(dir: &std::path::Path) -> Self {
        let prior = std::env::var_os("AASM_STATE_DIR");
        // SAFETY: callers hold `ENV_GUARD`; see its doc comment.
        unsafe { std::env::set_var("AASM_STATE_DIR", dir) };
        Self { prior }
    }
}

impl Drop for StateDirOverride {
    fn drop(&mut self) {
        // SAFETY: callers hold `ENV_GUARD` until after this drop; see its doc comment.
        match self.prior.take() {
            Some(prior) => unsafe { std::env::set_var("AASM_STATE_DIR", prior) },
            None => unsafe { std::env::remove_var("AASM_STATE_DIR") },
        }
    }
}

/// CHARACTERIZATION, not a stated contract. `list --run-id` matches the
/// filename's sanitized run-id suffix and opens no file (the doc comment on
/// `ListArgs::run_id` says so), so a receipt whose embedded `run_id` disagrees
/// with its filename is listed under the FILENAME's id, and `inspect <RUN_ID>`
/// resolves the same way yet renders the EMBEDDED body. Nothing in the docs or
/// the code states whether such a mismatch should be refused, flagged or
/// accepted; this pins current behavior so a later change is deliberate. The
/// seal does not cover the filename, so the seal still holds here.
///
/// The fixture directory is kept (`TempDir::keep`), so neither a pass nor a
/// failing unwind deletes it.
#[test]
fn list_run_id_selects_on_the_filename_not_the_embedded_run_id_characterization() {
    let _guard = ENV_GUARD.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let dir = tempfile::tempdir().unwrap().keep();
    let _state = StateDirOverride::set(&dir);
    let store = ReceiptStore::default_location().unwrap();

    let mut body = build_body(&[]);
    body.run_id = "run-embedded".to_string();
    body.recorded_at_unix_secs = 1_700_000_200;
    let written = store.write(&sealed(body)).unwrap();
    // Move the file to a name carrying a different run id (a rename inside the
    // fixture directory; nothing is deleted).
    let renamed = written.with_file_name("1700000200-run-filename.execution-receipt.json");
    std::fs::rename(&written, &renamed).unwrap();

    let by_filename = list_json(&ListArgs {
        json: true,
        run_id: Some("run-filename".to_string()),
        ..Default::default()
    });
    let listed = by_filename["receipts"].as_array().unwrap();
    assert_eq!(listed.len(), 1, "selected by the filename's run id");
    assert_eq!(listed[0]["run_id"], "run-filename", "the listed id is the filename's");

    let by_embedded = list_json(&ListArgs {
        json: true,
        run_id: Some("run-embedded".to_string()),
        ..Default::default()
    });
    assert!(
        by_embedded["receipts"].as_array().unwrap().is_empty(),
        "the embedded run id is never consulted by the filter"
    );

    let (code, rendered) = inspect_report(&InspectArgs {
        run_id: Some("run-filename".to_string()),
        path: None,
        json: false,
        re_evaluate: false,
    });
    // Exit status is SUCCESS exactly when the seal holds and `verify` reports no
    // defects (`render_report`); `verify` sees the envelope only, never the filename.
    assert_eq!(code, std::process::ExitCode::SUCCESS, "{rendered}");
    assert!(
        rendered.contains("run_id=run-embedded"),
        "inspect resolves by filename but renders the embedded body: {rendered}"
    );
}

/// Selection is not authenticity. `list --agent-id` filters on the claim a
/// receipt file carries and verifies no seal (documented on
/// `ListArgs::agent_id`), so a receipt whose claimed agent was changed after
/// sealing, leaving a seal that no longer matches, is still SELECTED, while
/// `inspect` refuses it and renders none of its body. Listing it says only
/// that the file asserts that agent; it does not say the receipt is intact or
/// that the agent is who it claims to be. Whether `list` should also flag a
/// non-matching seal is not specified anywhere; this pins the documented
/// "does not verify" behavior only.
///
/// The fixture directory is kept (`TempDir::keep`), so neither a pass nor a
/// failing unwind deletes it.
#[test]
fn list_agent_id_selects_on_the_asserted_claim_without_verifying_the_seal_characterization() {
    let _guard = ENV_GUARD.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let dir = tempfile::tempdir().unwrap().keep();
    let _state = StateDirOverride::set(&dir);
    let store = ReceiptStore::default_location().unwrap();
    write_two_agent_receipts(&store);

    let mut forged = build_body(&[]);
    forged.run_id = "run-spoof".to_string();
    forged.recorded_at_unix_secs = 1_700_000_100;
    forged.asserted_identity.agent_id = ReceiptText::screened("agent-alpha");
    let mut envelope = sealed(forged);
    // Change the claim AFTER sealing and do not reseal: the seal no longer
    // matches the body.
    envelope.body.asserted_identity.agent_id = ReceiptText::screened("agent-spoof");
    let path = write_envelope(
        &dir.join("execution-receipts"),
        "1700000100-run-spoof.execution-receipt.json",
        &envelope,
    );

    let listed = list_json(&ListArgs {
        json: true,
        agent_id: Some("agent-spoof".to_string()),
        ..Default::default()
    });
    let receipts = listed["receipts"].as_array().unwrap();
    assert_eq!(receipts.len(), 1, "selected on the claim alone");
    assert_eq!(receipts[0]["run_id"], "run-spoof");
    assert_eq!(receipts[0]["agent_id"], "agent-spoof");
    assert_eq!(listed["skipped_unreadable"], 0, "it parses, so it is not 'unreadable'");

    let (code, output) = inspect_report(&inspect_args_for_path(path, false));
    assert_eq!(code, std::process::ExitCode::FAILURE);
    assert!(output.contains("seal does not match"), "{output}");
    assert!(
        !output.contains("agent-spoof"),
        "the refusing gate must not render the claimed agent: {output}"
    );
}
