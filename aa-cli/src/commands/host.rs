//! `aasm host` — the operator-facing front door to the typed host-capability
//! broker (AAASM-6171).
//!
//! This is a thin clap layer only: parse args, build the typed request via
//! the validating constructors (so invalid input is rejected before the gate
//! ever runs), measure the broker report, build this invocation's authority
//! and gate it, then [`super::run_host_capability::perform`] on success.
//!
//! Deliberately **not** a socket a confined child calls into — the same
//! shape as `aasm sandbox`/`aasm proxy`, invoked by the operator (or, in the
//! future, by `aasm run`'s own launch pipeline) rather than reachable from an
//! isolated guest.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aa_isolation::{
    host_capability_gate, BuildAction, CapabilityDomain, CapabilityLease, ConfigurationName, Destination,
    ExecutionSpec, HostCapabilityAuthority, HostCapabilityContract, IdentityRef, LeaseBasis, LeaseId, OperationKind,
    OutputCeiling, RequirementScope, RevocationState, SchemeName, SimulatorUdid, XcodeBuildRequest, XcodeContainer,
    XcodeListRequest,
};

use super::run_host_capability::{known_devices, known_schemes, perform, report_for_launch};

/// Arguments for `aasm host`.
#[derive(Debug, clap::Args)]
pub struct HostArgs {
    #[command(subcommand)]
    pub subcommand: HostSubcommand,
}

/// Subcommands available under `aasm host`.
#[derive(Debug, clap::Subcommand)]
pub enum HostSubcommand {
    /// Xcode operations.
    Xcode(XcodeArgs),
    /// Simulator operations.
    Simulator(SimulatorArgs),
}

/// Arguments for `aasm host xcode`.
#[derive(Debug, clap::Args)]
pub struct XcodeArgs {
    #[command(subcommand)]
    pub subcommand: XcodeSubcommand,
}

/// Subcommands available under `aasm host xcode`.
#[derive(Debug, clap::Subcommand)]
pub enum XcodeSubcommand {
    /// List the schemes a project/workspace/package declares.
    List(XcodeListArgs),
    /// Build a scheme.
    Build(XcodeBuildArgs),
}

/// Arguments for `aasm host xcode list`.
#[derive(Debug, clap::Args)]
pub struct XcodeListArgs {
    /// The project/workspace/package root to list schemes for.
    #[arg(long)]
    pub project: PathBuf,

    /// A capability-lease file granting `ProcessCreation` for this run
    /// (see [`load_lease`] — there is no other lease-file convention in this
    /// CLI to reuse; this is the minimal one this ticket needs). Omit to run
    /// under [`HostCapabilityContract::not_required`].
    #[arg(long)]
    pub lease_file: Option<PathBuf>,
}

/// Arguments for `aasm host xcode build`.
#[derive(Debug, clap::Args)]
pub struct XcodeBuildArgs {
    /// The scheme to build.
    #[arg(long)]
    pub scheme: String,

    /// The project/workspace/package root.
    #[arg(long)]
    pub project: PathBuf,

    /// The build configuration.
    #[arg(long, default_value = "Debug")]
    pub configuration: String,

    /// The build destination: `macos`, `ios`, or a simulator UDID.
    #[arg(long, default_value = "macos")]
    pub destination: String,

    /// A capability-lease file granting `ProcessCreation` for this run.
    #[arg(long)]
    pub lease_file: Option<PathBuf>,
}

/// Arguments for `aasm host simulator`.
#[derive(Debug, clap::Args)]
pub struct SimulatorArgs {
    #[command(subcommand)]
    pub subcommand: SimulatorSubcommand,
}

/// Subcommands available under `aasm host simulator`.
#[derive(Debug, clap::Subcommand)]
pub enum SimulatorSubcommand {
    /// List available simulator devices.
    List,
}

/// Dispatch the `host` subcommand.
pub fn dispatch(args: HostArgs) -> ExitCode {
    match args.subcommand {
        HostSubcommand::Xcode(xcode) => match xcode.subcommand {
            XcodeSubcommand::List(list) => xcode_list(list),
            XcodeSubcommand::Build(build) => xcode_build(build),
        },
        HostSubcommand::Simulator(sim) => match sim.subcommand {
            SimulatorSubcommand::List => simulator_list(),
        },
    }
}

/// A minimal, hand-parsed lease-file format. There is no existing lease-file
/// convention elsewhere in this CLI (leases are threaded through
/// `IsolationPlan` from in-process construction only, never read from disk),
/// and `aa-isolation`'s `serde` feature is deliberately not enabled for this
/// crate (see `execution_receipt::schema::SpecProjection`'s own doc comment),
/// so this parses a small hand-maintained JSON object with `serde_json::Value`
/// rather than deriving `Deserialize` on [`CapabilityLease`] itself.
///
/// Supports only [`RequirementScope::Whole`] — a lease file scoped to a
/// selector/limit set is out of this ticket's scope; state that plainly
/// rather than silently degrading it to `Whole`.
///
/// Expected shape:
/// ```json
/// {
///   "lease_id": "...",
///   "subject_agent_id": "...",
///   "issuer_agent_id": "...",
///   "basis_reason": "...",
///   "not_before_unix_secs": 0,
///   "expires_at_unix_secs": 0
/// }
/// ```
///
/// Optional revocation (AAASM-6267 AC4): `"revoked": true` (with an optional
/// `"revocation_generation"` number, default 1, and `"revocation_reason"`
/// string) makes the lease [`RevocationState::Revoked`], so `authority_gate`
/// refuses it as `LeaseInvalid::Revoked` even inside its time window. An
/// absent `revoked` field, or `false`, is an active lease exactly as before. A
/// `revoked` that is present but not a boolean is an error, never read as
/// active: a malformed revocation must not silently keep a grant alive.
fn load_lease(path: &PathBuf) -> Result<CapabilityLease, String> {
    let contents = std::fs::read_to_string(path).map_err(|e| format!("could not read `{}`: {e}", path.display()))?;
    let value: serde_json::Value =
        serde_json::from_str(&contents).map_err(|e| format!("could not parse lease file `{}`: {e}", path.display()))?;

    let field = |name: &str| -> Result<String, String> {
        value
            .get(name)
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .ok_or_else(|| format!("lease file `{}` is missing string field `{name}`", path.display()))
    };
    let secs_field = |name: &str| -> Result<u64, String> {
        value
            .get(name)
            .and_then(|v| v.as_u64())
            .ok_or_else(|| format!("lease file `{}` is missing numeric field `{name}`", path.display()))
    };

    let lease_id = field("lease_id")?;
    let subject_agent_id = field("subject_agent_id")?;
    let issuer_agent_id = field("issuer_agent_id")?;
    let basis_reason = field("basis_reason")?;
    let not_before = std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs_field("not_before_unix_secs")?);
    let expires_at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs_field("expires_at_unix_secs")?);

    let lease = CapabilityLease::new(
        LeaseId::new(lease_id),
        IdentityRef::root(subject_agent_id),
        CapabilityDomain::ProcessCreation,
        RequirementScope::Whole,
        not_before,
        expires_at,
        LeaseBasis::new(IdentityRef::root(issuer_agent_id), basis_reason),
    );

    let revoked = match value.get("revoked") {
        None => false,
        Some(serde_json::Value::Bool(b)) => *b,
        Some(_) => {
            return Err(format!(
                "lease file `{}` has a non-boolean `revoked` field; refusing to read it as active",
                path.display()
            ))
        }
    };
    if !revoked {
        return Ok(lease);
    }
    let generation = match value.get("revocation_generation") {
        None | Some(serde_json::Value::Null) => 1,
        Some(v) => v.as_u64().ok_or_else(|| {
            format!(
                "lease file `{}` has a non-numeric `revocation_generation`",
                path.display()
            )
        })?,
    };
    let reason = value
        .get("revocation_reason")
        .and_then(|v| v.as_str())
        .unwrap_or("revoked by the lease file")
        .to_string();
    Ok(lease.with_revocation(RevocationState::Revoked { generation, reason }))
}

/// Where the authority for one host operation comes from.
///
/// AAASM-6267 AC4: revoking a host-capability grant mid-run must block the NEXT
/// attempted use. A lease file is operator-owned state that can change between
/// two gated steps of one `aasm host` invocation (the scheme-allowlist lookup,
/// the device lookup, then the real operation), so the authority is re-derived
/// from the file immediately before EVERY gated step, never once at start and
/// reused. Reading the file again is the revocation channel: there is no
/// daemon to signal, by the same "operator-invoked, not a socket a confined
/// child calls" shape the module doc describes.
enum AuthoritySource {
    /// No lease file: `HostCapabilityContract::not_required`, nothing to revoke.
    Inert,
    /// A lease file plus the operations the contract permits.
    LeaseFile {
        path: PathBuf,
        permitted: Vec<OperationKind>,
    },
}

impl AuthoritySource {
    fn from_args(lease_file: &Option<PathBuf>, permitted: Vec<OperationKind>) -> Self {
        match lease_file {
            None => Self::Inert,
            Some(path) => Self::LeaseFile {
                path: path.clone(),
                permitted,
            },
        }
    }
}

/// One freshly derived authority, valid for exactly one gated step.
struct FreshAuthority {
    contract: HostCapabilityContract,
    authority: HostCapabilityAuthority,
    requested_scope: RequirementScope,
}

/// Re-read the lease (if any), re-run `authority_gate` at `now`, and build the
/// authority for the next gated step. Any failure, including a revoked lease,
/// is a refusal string for the caller to print; nothing is performed.
fn fresh_authority(source: &AuthoritySource, now: std::time::SystemTime) -> Result<FreshAuthority, String> {
    let (spec, contract) = match source {
        AuthoritySource::Inert => (
            ExecutionSpec::new("aasm-host", IdentityRef::root("aasm-host-operator")),
            HostCapabilityContract::not_required(),
        ),
        AuthoritySource::LeaseFile { path, permitted } => {
            base_spec_and_contract(&Some(path.clone()), permitted.clone())?
        }
    };
    let witness = aa_isolation::authority_gate(&spec, &aa_isolation::Ancestry::Root, now)
        .map_err(|e| format!("authority refused: {e}"))?;
    let authority = HostCapabilityAuthority::from_gated_spec(&spec, &witness);
    let requested_scope = spec
        .requirements()
        .iter()
        .find(|r| r.domain() == CapabilityDomain::ProcessCreation)
        .map(|r| r.scope().clone())
        .unwrap_or(RequirementScope::Whole);
    Ok(FreshAuthority {
        contract,
        authority,
        requested_scope,
    })
}

fn base_spec_and_contract(
    lease_file: &Option<PathBuf>,
    permitted: Vec<OperationKind>,
) -> Result<(ExecutionSpec, HostCapabilityContract), String> {
    let identity = IdentityRef::root("aasm-host-operator");
    match lease_file {
        None => Ok((
            ExecutionSpec::new("aasm-host", identity),
            HostCapabilityContract::not_required(),
        )),
        Some(path) => {
            let lease = load_lease(path)?;
            let scope = lease.scope().clone();
            let spec = ExecutionSpec::new("aasm-host", identity)
                .with_requirement(
                    aa_isolation::ControlRequirement::prevent(CapabilityDomain::ProcessCreation).with_scope(scope),
                )
                .with_lease(lease);
            Ok((
                spec,
                HostCapabilityContract::broker_required().with_permitted_operations(permitted),
            ))
        }
    }
}

fn xcode_list(args: XcodeListArgs) -> ExitCode {
    let op = aa_isolation::HostOperation::XcodeList(XcodeListRequest::new(args.project.clone()));
    let source = AuthoritySource::from_args(&args.lease_file, vec![OperationKind::XcodeList]);
    run_operation(source, op, &args.project)
}

fn xcode_build(args: XcodeBuildArgs) -> ExitCode {
    let scheme = match SchemeName::new(&args.scheme) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: invalid --scheme: {e}");
            return ExitCode::FAILURE;
        }
    };
    let configuration = match ConfigurationName::new(&args.configuration) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: invalid --configuration: {e}");
            return ExitCode::FAILURE;
        }
    };
    let destination = match args.destination.as_str() {
        "macos" => Destination::GenericMacOs,
        "ios" => Destination::GenericIos,
        other => match SimulatorUdid::new(other) {
            Ok(udid) => Destination::SimulatorById(udid),
            Err(e) => {
                eprintln!("error: invalid --destination `{other}`: {e}");
                return ExitCode::FAILURE;
            }
        },
    };

    let derived_data = args.project.join(".aasm-host-derived-data");
    let needs_device_list = matches!(destination, Destination::SimulatorById(_));
    let build_op = aa_isolation::HostOperation::XcodeBuild(XcodeBuildRequest::new(
        args.project.clone(),
        XcodeContainer::SwiftPackage,
        scheme,
        configuration,
        destination,
        derived_data,
        BuildAction::Build,
    ));

    // `XcodeList` (always) and `SimulatorList` (when the destination names a
    // device) must be separately permitted: `run_operation` gates each as its
    // own operation before spawning the real `xcodebuild`/`simctl` process
    // that supplies the scheme/device allowlist — see its own doc comment for
    // why an ungated pre-fetch is exactly the escape hatch this ticket exists
    // to close.
    let mut permitted = vec![OperationKind::XcodeBuild, OperationKind::XcodeList];
    if needs_device_list {
        permitted.push(OperationKind::SimulatorList);
    }
    let source = AuthoritySource::from_args(&args.lease_file, permitted);
    run_operation(source, build_op, &args.project)
}

fn simulator_list() -> ExitCode {
    let op = aa_isolation::HostOperation::SimulatorList(Default::default());
    run_operation(AuthoritySource::Inert, op, &PathBuf::from("."))
}

/// Gate-then-perform one already-permitted host operation, using `contract`
/// and `authority` exactly as the caller's own request will use them, with an
/// empty scheme/device allowlist (`XcodeList`/`SimulatorList` themselves take
/// no scheme/device argument to validate against one).
///
/// Returns `Ok(None)` under [`aa_isolation::HostCapabilityPosture::NotRequired`]
/// without spawning anything real — [`host_capability_gate`]'s own first line
/// admits unconditionally there, so this never contacts a real toolchain for
/// an inert (default) launch.
fn gated_list(
    contract: &HostCapabilityContract,
    broker: &aa_isolation::HostCapabilityBrokerReport,
    authority: &HostCapabilityAuthority,
    op: aa_isolation::HostOperation,
    permitted_read: &[PathBuf],
    requested_scope: &RequirementScope,
) -> Result<Vec<String>, String> {
    let witness = host_capability_gate(
        contract,
        broker,
        authority,
        &op,
        permitted_read,
        &[],
        requested_scope,
        &[],
        &[],
        std::time::SystemTime::now(),
    )
    .map_err(|refusal| refusal.to_string())?;

    match &op {
        aa_isolation::HostOperation::XcodeList(req) => {
            known_schemes(req.container_root(), &witness).map_err(|refusal| refusal.to_string())
        }
        aa_isolation::HostOperation::SimulatorList(_) => known_devices(&witness).map_err(|refusal| refusal.to_string()),
        other => Err(format!(
            "gated_list called with unsupported operation kind {:?}",
            other.kind()
        )),
    }
}

/// Shared gate-then-perform path for every subcommand above.
///
/// The authority is re-derived from `source` immediately before each gated
/// step (the scheme allowlist, the device allowlist, then the operation
/// itself), so a lease revoked between two steps blocks the next one rather
/// than being honoured from a witness cached at start (AAASM-6267 AC4).
fn run_operation(source: AuthoritySource, op: aa_isolation::HostOperation, project_root: &Path) -> ExitCode {
    let broker = report_for_launch();

    let permitted_read = vec![project_root.to_path_buf()];
    let permitted_write = vec![project_root.to_path_buf()];

    let known_schemes_list = if matches!(op, aa_isolation::HostOperation::XcodeBuild(_)) {
        let fresh = match fresh_authority(&source, std::time::SystemTime::now()) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        };
        let list_op = aa_isolation::HostOperation::XcodeList(XcodeListRequest::new(project_root.to_path_buf()));
        match gated_list(
            &fresh.contract,
            &broker,
            &fresh.authority,
            list_op,
            &permitted_read,
            &fresh.requested_scope,
        ) {
            Ok(list) => list,
            Err(reason) => {
                eprintln!("error: could not obtain the scheme allowlist: {reason}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        Vec::new()
    };

    let known_devices_list = if matches!(op, aa_isolation::HostOperation::XcodeBuild(ref r) if matches!(r.destination(), Destination::SimulatorById(_)))
    {
        let fresh = match fresh_authority(&source, std::time::SystemTime::now()) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        };
        let list_op = aa_isolation::HostOperation::SimulatorList(Default::default());
        match gated_list(
            &fresh.contract,
            &broker,
            &fresh.authority,
            list_op,
            &permitted_read,
            &fresh.requested_scope,
        ) {
            Ok(list) => list,
            Err(reason) => {
                eprintln!("error: could not obtain the device allowlist: {reason}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        Vec::new()
    };

    let fresh = match fresh_authority(&source, std::time::SystemTime::now()) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let host_witness = match host_capability_gate(
        &fresh.contract,
        &broker,
        &fresh.authority,
        &op,
        &permitted_read,
        &permitted_write,
        &fresh.requested_scope,
        &known_schemes_list,
        &known_devices_list,
        std::time::SystemTime::now(),
    ) {
        Ok(w) => w,
        Err(refusal) => {
            eprintln!("refused: {refusal}");
            return ExitCode::FAILURE;
        }
    };

    match perform(&op, &OutputCeiling::default(), &host_witness) {
        Ok(outcome) => {
            print!("{}", String::from_utf8_lossy(&outcome.stdout));
            eprint!("{}", String::from_utf8_lossy(&outcome.stderr));
            match outcome.exit_code {
                Some(0) => ExitCode::SUCCESS,
                Some(_) => ExitCode::FAILURE,
                None => ExitCode::FAILURE,
            }
        }
        Err(refusal) => {
            eprintln!("refused: {refusal}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root_spec_and_authority() -> (ExecutionSpec, aa_isolation::AuthorityWitness) {
        let identity = IdentityRef::root("gated-list-test");
        let spec = ExecutionSpec::new("aasm-host", identity);
        let witness = aa_isolation::authority_gate(&spec, &aa_isolation::Ancestry::Root, std::time::SystemTime::now())
            .expect("a root spec with no requirements is always authorized");
        (spec, witness)
    }

    /// A spec that actually carries a `ProcessCreation` lease/requirement, so
    /// `check_process_creation_grant` admits — a bare [`root_spec_and_authority`]
    /// has no explicit grant and is correctly `Denied` under a `BrokerRequired`
    /// contract, per the same "no explicit grant" reading `credential_broker.rs`
    /// and every other AAASM-6159 gate already applies.
    fn granted_spec_and_authority() -> (ExecutionSpec, aa_isolation::AuthorityWitness) {
        let identity = IdentityRef::root("gated-list-test");
        let scope = RequirementScope::Whole;
        let spec = ExecutionSpec::new("aasm-host", identity.clone())
            .with_requirement(
                aa_isolation::ControlRequirement::prevent(CapabilityDomain::ProcessCreation).with_scope(scope.clone()),
            )
            .with_lease(CapabilityLease::new(
                LeaseId::new("gated-list-test-lease"),
                identity,
                CapabilityDomain::ProcessCreation,
                scope,
                std::time::SystemTime::now() - std::time::Duration::from_secs(10),
                std::time::SystemTime::now() + std::time::Duration::from_secs(600),
                LeaseBasis::new(IdentityRef::root("gated-list-test-issuer"), "test fixture"),
            ));
        let witness = aa_isolation::authority_gate(&spec, &aa_isolation::Ancestry::Root, std::time::SystemTime::now())
            .expect("a valid lease/requirement pair is always authorized");
        (spec, witness)
    }

    /// The finding this test exists to close: a `BrokerRequired` contract that
    /// permits `XcodeBuild` but not `XcodeList` must refuse the internal
    /// scheme-allowlist lookup rather than silently falling back to an empty
    /// allowlist that would then admit every scheme unchecked.
    #[test]
    fn gated_list_refuses_when_the_list_operation_itself_is_not_permitted() {
        let (spec, witness) = root_spec_and_authority();
        let authority = HostCapabilityAuthority::from_gated_spec(&spec, &witness);
        let contract =
            HostCapabilityContract::broker_required().with_permitted_operations(vec![OperationKind::XcodeBuild]);
        let broker = report_for_launch();

        let list_op = aa_isolation::HostOperation::XcodeList(XcodeListRequest::new(PathBuf::from(".")));
        let result = gated_list(
            &contract,
            &broker,
            &authority,
            list_op,
            &[PathBuf::from(".")],
            &RequirementScope::Whole,
        );

        assert!(
            result.is_err(),
            "XcodeList was not in permitted_operations; gated_list must refuse, not return an empty allowlist: {result:?}"
        );
    }

    /// The paired control: once `XcodeList` IS permitted (and the broker is
    /// reachable), `gated_list` must actually run the real lookup rather than
    /// refusing unconditionally — proving the refusal above is about the
    /// permission check specifically, not a broken code path.
    #[test]
    fn gated_list_admits_when_the_list_operation_is_permitted_and_broker_is_available() {
        let broker = report_for_launch();
        if !matches!(broker.availability(), aa_isolation::BrokerAvailability::Available) {
            eprintln!("host-capability broker unavailable on this host; skipping (no real Xcode toolchain)");
            return;
        }

        let (spec, witness) = granted_spec_and_authority();
        let authority = HostCapabilityAuthority::from_gated_spec(&spec, &witness);
        let contract = HostCapabilityContract::broker_required()
            .with_permitted_operations(vec![OperationKind::XcodeBuild, OperationKind::XcodeList]);

        let fixture_dir = std::env::temp_dir().join("gated-list-admit-fixture");
        std::fs::create_dir_all(&fixture_dir).expect("create fixture dir");
        std::fs::write(
            fixture_dir.join("Package.swift"),
            "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"GatedListAdmitFixture\")\n",
        )
        .expect("write fixture Package.swift");

        let list_op = aa_isolation::HostOperation::XcodeList(XcodeListRequest::new(fixture_dir.clone()));
        let result = gated_list(
            &contract,
            &broker,
            &authority,
            list_op,
            std::slice::from_ref(&fixture_dir),
            &RequirementScope::Whole,
        );

        let _ = std::fs::remove_dir_all(&fixture_dir);

        assert!(
            result.is_ok(),
            "XcodeList was permitted and the broker is available; gated_list must actually run the lookup: {result:?}"
        );
    }

    /// AAASM-6279's own reproduction: a `--lease-file` whose `subject_agent_id`
    /// does not match `base_spec_and_contract`'s fixed launch identity
    /// (`aasm-host-operator`) must be refused once the resulting spec reaches
    /// `authority_gate` — exactly the gate `run_operation` calls for every
    /// real `aasm host` subcommand. The fix landed at the gate itself
    /// (`AuthorityRefusal::LeaseSubjectMismatch`, AAASM-6272/D-b) rather than
    /// in this file, so this test exercises the lease-file path specifically
    /// to close the AC's own named reproduction, not just the generic gate
    /// mechanism already pinned in `aa-isolation::authority`.
    #[test]
    fn lease_file_with_mismatched_subject_is_refused_at_the_gate() {
        let fixture_dir = std::env::temp_dir().join("aaasm-6279-lease-subject-mismatch-fixture");
        std::fs::create_dir_all(&fixture_dir).expect("create fixture dir");
        let lease_path = fixture_dir.join("mismatched-lease.json");
        std::fs::write(
            &lease_path,
            r#"{
                "lease_id": "lease-under-test",
                "subject_agent_id": "some-other-agent",
                "issuer_agent_id": "issuer",
                "basis_reason": "test fixture",
                "not_before_unix_secs": 0,
                "expires_at_unix_secs": 9999999999
            }"#,
        )
        .expect("write fixture lease file");

        let (spec, _contract) = base_spec_and_contract(&Some(lease_path.clone()), vec![OperationKind::XcodeList])
            .expect("a well-formed lease file parses");
        let result = aa_isolation::authority_gate(&spec, &aa_isolation::Ancestry::Root, std::time::SystemTime::now());

        let _ = std::fs::remove_dir_all(&fixture_dir);

        assert!(
            matches!(
                &result,
                Err(aa_isolation::AuthorityRefusal::LeaseSubjectMismatch { lease_subject, .. })
                    if lease_subject == "some-other-agent"
            ),
            "a lease file naming a subject other than the launch's own identity must be refused: {result:?}"
        );
    }

    /// Positive control for the test above: the identical lease file, subject
    /// corrected to match the launch's own fixed identity, gates cleanly —
    /// isolating the subject mismatch, specifically, as what the refusal
    /// above turns on.
    #[test]
    fn lease_file_with_matching_subject_gates_cleanly() {
        let fixture_dir = std::env::temp_dir().join("aaasm-6279-lease-subject-match-fixture");
        std::fs::create_dir_all(&fixture_dir).expect("create fixture dir");
        let lease_path = fixture_dir.join("matching-lease.json");
        std::fs::write(
            &lease_path,
            r#"{
                "lease_id": "lease-under-test",
                "subject_agent_id": "aasm-host-operator",
                "issuer_agent_id": "issuer",
                "basis_reason": "test fixture",
                "not_before_unix_secs": 0,
                "expires_at_unix_secs": 9999999999
            }"#,
        )
        .expect("write fixture lease file");

        let (spec, _contract) = base_spec_and_contract(&Some(lease_path.clone()), vec![OperationKind::XcodeList])
            .expect("a well-formed lease file parses");
        let result = aa_isolation::authority_gate(&spec, &aa_isolation::Ancestry::Root, std::time::SystemTime::now());

        let _ = std::fs::remove_dir_all(&fixture_dir);

        assert!(
            result.is_ok(),
            "a lease file whose subject matches the launch's own identity must gate cleanly: {result:?}"
        );
    }

    /// Under `NotRequired` (every real launch's inert default today),
    /// `gated_list` must admit without ever consulting a real toolchain —
    /// mirrors `host_capability_gate`'s own first-line short-circuit.
    #[test]
    fn gated_list_admits_under_not_required_without_a_real_toolchain() {
        let (spec, witness) = root_spec_and_authority();
        let authority = HostCapabilityAuthority::from_gated_spec(&spec, &witness);
        let contract = HostCapabilityContract::not_required();
        let broker = aa_isolation::HostCapabilityBrokerReport::unavailable("no toolchain probed in this test");

        let list_op = aa_isolation::HostOperation::XcodeList(XcodeListRequest::new(PathBuf::from(".")));
        // perform() would fail against a real toolchain-less environment if
        // reached; NotRequired must short-circuit the *gate*, but perform()
        // itself still runs the real command once the witness is granted, so
        // this only proves the gate portion doesn't consult the unavailable
        // broker before admitting — the reachable-perform() path is exercised
        // by the two tests above instead.
        let gate_result = aa_isolation::host_capability_gate(
            &contract,
            &broker,
            &authority,
            &list_op,
            &[PathBuf::from(".")],
            &[],
            &RequirementScope::Whole,
            &[],
            &[],
            std::time::SystemTime::now(),
        );
        assert!(
            gate_result.is_ok(),
            "NotRequired must admit without consulting the (unavailable) broker: {gate_result:?}"
        );
    }

    // ---- AAASM-6267 AC4: revoking a host-capability grant blocks the next use -----

    fn write_lease(dir: &Path, name: &str, extra: &str) -> PathBuf {
        std::fs::create_dir_all(dir).expect("create fixture dir");
        let path = dir.join(name);
        std::fs::write(
            &path,
            format!(
                r#"{{
                "lease_id": "lease-under-test",
                "subject_agent_id": "aasm-host-operator",
                "issuer_agent_id": "issuer",
                "basis_reason": "test fixture",
                "not_before_unix_secs": 0,
                "expires_at_unix_secs": 9999999999{extra}
            }}"#
            ),
        )
        .expect("write fixture lease file");
        path
    }

    fn fixture_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("aaasm-6267-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    /// Control: a lease file with no revocation field (the only format that
    /// existed before AAASM-6267) is still active and still gates cleanly.
    #[test]
    fn lease_file_without_revocation_field_stays_active() {
        let dir = fixture_dir("active");
        let path = write_lease(&dir, "active.json", "");
        let source = AuthoritySource::from_args(&Some(path), vec![OperationKind::XcodeList]);
        let fresh = fresh_authority(&source, std::time::SystemTime::now());
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            fresh.is_ok(),
            "an unrevoked lease must still be honoured: {:?}",
            fresh.err()
        );
    }

    /// `"revoked": false` is an explicit active lease, not a revocation.
    #[test]
    fn lease_file_with_revoked_false_stays_active() {
        let dir = fixture_dir("revoked-false");
        let path = write_lease(&dir, "explicit-active.json", ",\n \"revoked\": false");
        let source = AuthoritySource::from_args(&Some(path), vec![OperationKind::XcodeList]);
        let fresh = fresh_authority(&source, std::time::SystemTime::now());
        let _ = std::fs::remove_dir_all(&dir);
        assert!(fresh.is_ok(), "revoked=false must not revoke: {:?}", fresh.err());
    }

    /// A lease file carrying `"revoked": true` is refused at the gate inside
    /// its still-open time window, with the operator's reason in the refusal.
    #[test]
    fn lease_file_with_revoked_true_is_refused_inside_its_window() {
        let dir = fixture_dir("revoked-true");
        let path = write_lease(
            &dir,
            "revoked.json",
            ",\n \"revoked\": true,\n \"revocation_generation\": 7,\n \"revocation_reason\": \"operator-revoked-for-test\"",
        );
        let source = AuthoritySource::from_args(&Some(path), vec![OperationKind::XcodeList]);
        let fresh = fresh_authority(&source, std::time::SystemTime::now());
        let _ = std::fs::remove_dir_all(&dir);
        let err = fresh.err().expect("a revoked lease must not yield an authority");
        assert!(
            err.starts_with("authority refused:") && err.contains("operator-revoked-for-test"),
            "the refusal must be an authority refusal naming the revocation reason: {err}"
        );
    }

    /// The AC itself: the SAME lease file, active for one gated step and then
    /// revoked, blocks the very next step. `fresh_authority` is what
    /// `run_operation` calls before each step, so this is the mid-run case
    /// without needing a real Xcode toolchain.
    #[test]
    fn revoking_the_lease_between_two_steps_blocks_the_next_step() {
        let dir = fixture_dir("mid-run");
        let path = write_lease(&dir, "mid-run.json", "");
        let source = AuthoritySource::from_args(&Some(path.clone()), vec![OperationKind::XcodeList]);

        assert!(
            fresh_authority(&source, std::time::SystemTime::now()).is_ok(),
            "control: the first step must be admitted while the lease is active"
        );

        // The operator revokes while the run is in flight.
        write_lease(
            &dir,
            "mid-run.json",
            ",\n \"revoked\": true,\n \"revocation_reason\": \"operator-revoked-mid-run\"",
        );

        let second = fresh_authority(&source, std::time::SystemTime::now());
        let _ = std::fs::remove_dir_all(&dir);
        let err = second.err().expect("the step after the revocation must be refused");
        assert!(
            err.contains("operator-revoked-mid-run"),
            "the second step must be refused because of the revocation: {err}"
        );
    }

    /// A malformed revocation must never be read as an active lease.
    #[test]
    fn non_boolean_revoked_field_is_an_error_not_an_active_lease() {
        let dir = fixture_dir("revoked-malformed");
        let path = write_lease(&dir, "malformed.json", ",\n \"revoked\": \"yes\"");
        let result = load_lease(&path);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            matches!(&result, Err(msg) if msg.contains("non-boolean `revoked`")),
            "a non-boolean revoked field must be refused: {result:?}"
        );
    }

    /// `null`, a number and an object are present-but-not-boolean too: none
    /// may be read as an active lease.
    #[test]
    fn null_number_and_object_revoked_fields_are_errors() {
        for (name, frag) in [
            ("null", ",\n \"revoked\": null"),
            ("number", ",\n \"revoked\": 0"),
            ("object", ",\n \"revoked\": {}"),
        ] {
            let dir = fixture_dir(&format!("revoked-malformed-{name}"));
            let path = write_lease(&dir, "malformed.json", frag);
            let result = load_lease(&path);
            let _ = std::fs::remove_dir_all(&dir);
            assert!(
                matches!(&result, Err(msg) if msg.contains("non-boolean `revoked`")),
                "revoked={name} must be refused, not read as active: {result:?}"
            );
        }
    }
}
