//! The endpoint-managed settings file, and the one privileged write that
//! installs it — AAASM-5298.
//!
//! # Why this module exists at all
//!
//! Everything else this integration does is reversible by the developer who ran
//! it, because everything else lives in files that developer already owns. The
//! macOS endpoint managed-settings file does not: it is root-owned, it sits
//! above every other settings scope in Claude Code's precedence order, and its
//! managed-only keys (`allowManagedPermissionRulesOnly`,
//! `permissions.disableBypassPermissionsMode`, `allowManagedMcpServersOnly`,
//! `allowManagedHooksOnly`) are the only levers that a user cannot turn off from
//! their own configuration. That is exactly why it is the only surface that can
//! carry a bypass-resistance claim, and exactly why writing it needs
//! administrator authorization.
//!
//! # The shape of the elevation, and what it is *not*
//!
//! The installer is unprivileged. It classifies the existing file, takes the
//! backup, stages the exact bytes, verifies the result, writes the record and
//! performs the rollback — all as the invoking user. The **only** elevated
//! operation is [`PrivilegedFileAuthority::install_file`]: place one
//! already-written file at one already-named path, owned by root. Nothing else
//! in the process is elevated, and there is no code path that runs the installer
//! — let alone `aasm` — as root.
//!
//! [`MacOsAdminAuthority`] additionally refuses any target that is not the
//! canonical [`MANAGED_SETTINGS_PATH`]. A caller that redirects the managed root
//! (as every test does) therefore cannot reach the real authorization prompt
//! even by accident: the redirect makes the write unprivileged by construction.
//!
//! # Consent is a security control, not a prompt
//!
//! [`ConsentDisclosure`] is built *before* authorization is requested and states,
//! in this order: the exact target path, why the privileged write is required,
//! the proposed content and its diff against what is there, any existing-file
//! conflict, and the backup and rollback behaviour. A user who cannot see the
//! diff cannot meaningfully authorize it, so [`ManagedSettingsInstaller::install`]
//! takes the disclosure — not the raw content — and refuses when the host has
//! changed underneath it since the disclosure was rendered.
//!
//! # Read-back is what separates a claim from evidence
//!
//! [`ManagedSettingsInstaller::install`] does not return success on the strength
//! of the authority reporting success. It re-reads the file, compares the bytes
//! to what was authorized, and checks ownership and permissions. A mismatch
//! rolls back and fails; it never produces an attestation, so it can never
//! produce `Host Enforced`.
//!
//! # What this module does *not* prove
//!
//! [`ManagedSettingsAttestation`] attests that the managed policy is installed
//! at the OS-managed path, owned by the expected principal, and not writable by
//! the invoking user. It does **not** measure whether Claude Code honours each
//! managed-only key at runtime — that needs a managed device and a real
//! privileged write, and remains the open half of AAASM-5298. Every user-facing
//! surface that reports this attestation has to say so.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aa_devtool_contract::{sha256_hex, AdapterError, ElevationPurpose, ProtectionProfile};

/// The directory macOS reserves for Claude Code's endpoint-managed settings.
///
/// Re-exported from `aa-core` (via `aa-devtool-contract`), not defined here
/// — `aa-runtime`'s DI-API project-root refusal needs to name this surface
/// in a published (devtool-less) build, which cannot depend on this crate
/// (`publish = false`, AAASM-2340). AAASM-5987.
pub use aa_devtool_contract::MANAGED_SETTINGS_DIR;

/// The managed settings file name.
pub const MANAGED_SETTINGS_FILE: &str = "managed-settings.json";

/// The canonical endpoint managed-settings path.
///
/// [`MacOsAdminAuthority`] will not elevate for any other target, so this
/// constant is a security boundary and not merely a default.
pub const MANAGED_SETTINGS_PATH: &str = "/Library/Application Support/ClaudeCode/managed-settings.json";

/// The keys Claude Code honours **only** when they arrive from the managed
/// surface, and ignores everywhere else.
///
/// These are the whole reason the privileged write exists. A managed document
/// that carries none of them is a settings file at a privileged path — an
/// elevation with no enforcement purpose — and
/// [`validate_managed_document`] refuses it.
///
/// An entry with a `.` names a key nested under a top-level object: Claude Code
/// documents `disableBypassPermissionsMode` under `permissions`, as the string
/// `"disable"`. A top-level boolean of that name is not a documented key; with
/// real Claude Code 2.1.328 under the QA helper on 2026-12-09 it did not block
/// `--permission-mode bypassPermissions`, tested as a single key and then in the
/// full documents (AAASM-6501).
pub const MANAGED_ONLY_KEYS: [&str; 4] = [
    "allowManagedHooksOnly",
    "allowManagedMcpServersOnly",
    "allowManagedPermissionRulesOnly",
    "permissions.disableBypassPermissionsMode",
];

/// Top-level keys this integration is willing to write to the managed surface.
///
/// A key allowlist rather than a denylist (the values of the keys that carry
/// permissions or MCP servers are additionally pinned by
/// [`validate_managed_document`]): the file is root-owned and
/// world-readable, and a key this build does not understand is a key this build
/// cannot promise is safe to put there.
const WRITABLE_KEYS: [&str; 8] = [
    "allowManagedHooksOnly",
    "allowManagedMcpServersOnly",
    "allowManagedPermissionRulesOnly",
    "allowedMcpServers",
    "disabledMcpjsonServers",
    "enabledMcpjsonServers",
    "permissionMode",
    "permissions",
];

/// Keys refused outright, whatever else the document contains.
///
/// `env` and `apiKeyHelper` are the two managed-settings keys that can carry
/// credential material, and the managed file is root-owned and readable by every
/// account on the machine. Writing a token there would turn a governance control
/// into a credential disclosure.
const FORBIDDEN_KEYS: [&str; 2] = ["apiKeyHelper", "env"];

/// The file name of the staged copy, inside Agent Assembly's own state.
const STAGED_FILE: &str = "managed-settings.staged.json";
/// The file name of the pre-install backup, inside Agent Assembly's own state.
const BACKUP_FILE: &str = "managed-settings.backup.json";
/// The file name of the install record, inside Agent Assembly's own state.
const RECORD_FILE: &str = "managed-settings.install.json";
/// The file name of the intent record, inside Agent Assembly's own state.
const INTENT_FILE: &str = "managed-settings.intent.json";

/// Why a privileged managed-settings operation could not complete.
///
/// Every variant is a *refusal*, not a downgrade: nothing here is recoverable by
/// proceeding with less, because proceeding with less would mean reporting an
/// enforcement level the host does not have.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ManagedSettingsError {
    /// Authorization was requested and refused, or the mechanism could not
    /// obtain it. Truthfully "Permission Required" — never a partial success.
    #[error("permission required: administrator authorization to write {path} was not granted ({detail})")]
    PermissionRequired {
        /// The target that was not written.
        path: String,
        /// What the authorization mechanism reported.
        detail: String,
    },
    /// No authorization mechanism exists on this host at all.
    #[error("unavailable: no administrator authorization mechanism is available on this host ({detail})")]
    AuthorizationUnavailable {
        /// Why none is available.
        detail: String,
    },
    /// There is no terminal to authorize on. Fails immediately rather than
    /// blocking a pipeline on a credential prompt nobody can answer.
    #[error("unavailable: administrator authorization needs an interactive terminal ({detail})")]
    NonInteractive {
        /// What was missing.
        detail: String,
    },
    /// A managed-settings file exists that Agent Assembly did not write.
    #[error("{path} already holds managed settings Agent Assembly did not write; {detail}")]
    ConflictingExistingFile {
        /// The conflicting file.
        path: String,
        /// What the user has to decide, in words they can act on.
        detail: String,
    },
    /// The file read back after the write is not the file that was authorized.
    #[error("the managed settings read back from {path} are not what was authorized: {detail}")]
    ReadBackMismatch {
        /// The target that was read back.
        path: String,
        /// Which check failed.
        detail: String,
    },
    /// The proposed document is not something this integration will write to a
    /// root-owned path.
    #[error("the proposed managed-settings document was refused: {detail}")]
    SchemaInvalid {
        /// Which rule it broke.
        detail: String,
    },
    /// The host changed between the disclosure the user reviewed and the write.
    #[error("what was disclosed is no longer what would be written: {detail}")]
    ConsentStale {
        /// What changed.
        detail: String,
    },
    /// Agent Assembly never installed managed settings on this host.
    ///
    /// Distinct from a failed verification: there is nothing to verify, which is
    /// what a host that simply did not opt in looks like.
    #[error("Agent Assembly has not installed managed settings at {path} on this host")]
    NothingInstalled {
        /// The surface that holds no Agent Assembly install.
        path: String,
    },
    /// An interrupted install or removal cannot be reconciled safely.
    ///
    /// The managed file matches neither the state before the interrupted
    /// operation nor the state it was heading for, so someone else changed it.
    /// Nothing was touched.
    #[error("cannot recover the interrupted operation on {path}: {detail}")]
    RecoveryRefused {
        /// The managed file, left alone.
        path: String,
        /// Exactly why.
        detail: String,
    },
    /// An unprivileged filesystem operation failed.
    #[error("{path}: {detail}")]
    Io {
        /// What was being touched.
        path: String,
        /// What went wrong.
        detail: String,
    },
}

impl ManagedSettingsError {
    /// The short, stable classification a status line reports.
    ///
    /// `Permission Required` and `Unavailable` are the two words the product
    /// promises never to soften into a success, so they are produced here rather
    /// than reconstructed from prose at each call site.
    pub fn summary(&self) -> &'static str {
        match self {
            Self::PermissionRequired { .. } => "Permission Required",
            Self::AuthorizationUnavailable { .. } | Self::NonInteractive { .. } => "Unavailable",
            Self::ConflictingExistingFile { .. } => "Conflicting managed settings",
            Self::NothingInstalled { .. } => "Not installed",
            Self::ReadBackMismatch { .. } => "Read-back verification failed",
            Self::SchemaInvalid { .. } => "Refused: invalid managed-settings document",
            Self::ConsentStale { .. } => "Refused: the host changed after the disclosure",
            Self::RecoveryRefused { .. } => "Recovery refused",
            Self::Io { .. } => "Failed",
        }
    }
}

fn io_error(path: &Path, e: &std::io::Error) -> ManagedSettingsError {
    ManagedSettingsError::Io {
        path: path.display().to_string(),
        detail: e.to_string(),
    }
}

/// Whether an authorization prompt can be raised at all, asked *before* one is.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Authorization {
    /// A prompt can be raised.
    Available,
    /// There is a mechanism, but no terminal to use it on.
    NonInteractive {
        /// What is missing.
        detail: String,
    },
    /// There is no mechanism on this host.
    Unavailable {
        /// Why not.
        detail: String,
    },
}

impl Authorization {
    /// Turn a pre-flight reading into the refusal it implies, or `Ok(())`.
    pub(crate) fn require(&self, path: &Path) -> Result<(), ManagedSettingsError> {
        match self {
            Self::Available => Ok(()),
            Self::NonInteractive { detail } => Err(ManagedSettingsError::NonInteractive { detail: detail.clone() }),
            Self::Unavailable { detail } => Err(ManagedSettingsError::AuthorizationUnavailable {
                detail: format!("{detail} (target {})", path.display()),
            }),
        }
    }
}

/// The elevation seam: one authorized file placement, and its reversal.
///
/// Deliberately not "run this command as root" and not "give me a privileged
/// process". The two operations take a target path and, for an install, a file
/// whose bytes were already written unprivileged — so the elevated code has no
/// content to interpret, no policy to evaluate and no branch a caller can steer.
pub trait PrivilegedFileAuthority: fmt::Debug + Send + Sync {
    /// How this authority obtains authorization, for the disclosure.
    fn mechanism(&self) -> &str;

    /// Whether a prompt could be raised. Must never raise one.
    fn availability(&self) -> Authorization;

    /// Place `staged` at `target`, owned by the administrator, replacing
    /// whatever is there atomically.
    fn install_file(&self, target: &Path, staged: &Path) -> Result<(), ManagedSettingsError>;

    /// As [`install_file`](Self::install_file), stating *why* the placement is
    /// requested so an authority that shows the operator what they are
    /// authorizing can say so (AAASM-6491). The default ignores it.
    fn install_file_for(
        &self,
        target: &Path,
        staged: &Path,
        _purpose: ElevationPurpose,
    ) -> Result<(), ManagedSettingsError> {
        self.install_file(target, staged)
    }

    /// Delete `target`. Must succeed when `target` is already absent.
    fn delete_file(&self, target: &Path) -> Result<(), ManagedSettingsError>;

    /// As [`delete_file`](Self::delete_file), but only if `target` still hashes
    /// to `expected_sha256` *when the privileged step runs*.
    ///
    /// The caller's own digest check happens unprivileged, and authorization can
    /// take minutes, so a file replaced meanwhile (MDM, root) would otherwise be
    /// deleted on the strength of a stale check. An authority that can pin the
    /// digest inside the privileged step overrides this; the default has no
    /// such step to pin and is only as good as [`delete_file`](Self::delete_file).
    fn delete_file_if_digest(&self, target: &Path, _expected_sha256: &str) -> Result<(), ManagedSettingsError> {
        self.delete_file(target)
    }

    /// As [`install_file_for`](Self::install_file_for), but only replacing a
    /// `target` that still hashes to `expected_current_sha256` when the
    /// privileged step runs (or is absent). See
    /// [`delete_file_if_digest`](Self::delete_file_if_digest).
    fn replace_file_if_digest(
        &self,
        target: &Path,
        staged: &Path,
        purpose: ElevationPurpose,
        _expected_current_sha256: &str,
    ) -> Result<(), ManagedSettingsError> {
        self.install_file_for(target, staged, purpose)
    }
}

/// How long the macOS authorization dialog may stay unanswered. Matches the
/// terminal path's client budget (`CLIENT_ELEVATION_BUDGET`, 8 minutes), which
/// is kept a minute inside the runtime's own cancel so the host is never changed
/// behind a record that says it was not (AAASM-6497).
#[cfg(target_os = "macos")]
const GUI_AUTHORIZATION_BUDGET: std::time::Duration = std::time::Duration::from_secs(8 * 60);

/// Run `command` to completion unless it outlives `budget`, in which case it is
/// killed and `Ok(None)` is returned. Only stderr is captured.
///
/// stderr is read on a thread so a descendant that keeps the pipe open cannot
/// hold the caller past the deadline.
// Used by the macOS-only `run`; the tests exercise it on every host.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn output_within(
    mut command: std::process::Command,
    budget: std::time::Duration,
) -> std::io::Result<Option<std::process::Output>> {
    use std::io::Read;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let (tx, rx) = std::sync::mpsc::channel();
    if let Some(mut stderr) = child.stderr.take() {
        std::thread::spawn(move || {
            let mut text = Vec::new();
            let _ = stderr.read_to_end(&mut text);
            let _ = tx.send(text);
        });
    }
    let deadline = Instant::now() + budget;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let stderr = rx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
    Ok(Some(std::process::Output {
        status,
        stdout: Vec::new(),
        stderr,
    }))
}

/// One `osascript … with administrator privileges` invocation per operation,
/// whose script is a single `/usr/bin/install` (or `/bin/rm`) against paths this
/// process chose. It refuses before spawning anything when the target is not
/// [`MANAGED_SETTINGS_PATH`], when there is no terminal, and on any non-macOS
/// host.
///
/// The target guard is what makes the whole test suite safe: every test injects
/// a temporary managed root, so every test's target fails the guard and no test
/// can reach an authorization prompt.
#[derive(Debug, Default, Clone, Copy)]
pub struct MacOsAdminAuthority;

impl MacOsAdminAuthority {
    /// Refuse before doing anything, for a target this authority will not
    /// elevate for.
    fn guard(&self, target: &Path) -> Result<(), ManagedSettingsError> {
        if target != Path::new(MANAGED_SETTINGS_PATH) {
            return Err(ManagedSettingsError::AuthorizationUnavailable {
                detail: format!(
                    "this authority elevates only for {MANAGED_SETTINGS_PATH}; {} is not that path",
                    target.display()
                ),
            });
        }
        self.availability().require(target)
    }

    /// The privileged script that places `staged` at `target`.
    ///
    /// `staged` sits in a directory the invoking user owns and the script only
    /// runs after the dialog is answered, which can be minutes later, so nothing
    /// about the file can be trusted at that point. Two things close that:
    ///
    /// * The bytes are checked here, at the privileged seam, to be a document
    ///   this build writes. Recovery and install both reach this function, so no
    ///   caller's own check is the only thing standing between a forged file and
    ///   a root placement.
    /// * Their digest is pinned into the script, which copies `staged` to a
    ///   root-owned temporary, hashes *that copy* and installs the copy, so a
    ///   swap of `staged` at any time after this call, including between the
    ///   hash and the install, cannot change what root places.
    fn install_script(
        dir: &Path,
        target: &Path,
        staged: &Path,
        expected_current_sha256: Option<&str>,
    ) -> Result<String, ManagedSettingsError> {
        let body = std::fs::read_to_string(staged).map_err(|e| io_error(staged, &e))?;
        if !is_own_document(&body) {
            return Err(ManagedSettingsError::AuthorizationUnavailable {
                detail: format!(
                    "{} is not, byte for byte, one of the documents this build writes, so it will not be \
                     placed as the administrator",
                    staged.display()
                ),
            });
        }
        let current_pin = expected_current_sha256
            .map(|digest| format!(" && {}", Self::target_pin(target, digest)))
            .unwrap_or_default();
        Ok(format!(
            "/bin/mkdir -p {dir} && {pinned}{current_pin} && /usr/bin/install -m 644 -o root -g wheel -- \"$t\" \
             {target}; rc=$?; /bin/rm -f \"$t\"; exit $rc",
            dir = Self::shell_quote(dir),
            pinned = Self::pinned_copy(staged, &sha256_hex(&body)),
            target = Self::shell_quote(target),
        ))
    }

    /// Shell test that succeeds when `target` is absent or hashes to `digest`,
    /// evaluated by the privileged shell itself so nothing can change between the
    /// check and the action that follows it in the same `&&` chain.
    fn target_pin(target: &Path, digest: &str) -> String {
        let quoted = Self::shell_quote(target);
        format!(
            "{{ [ ! -e {quoted} ] || [ \"$(/usr/bin/shasum -a 256 < {quoted} | /usr/bin/cut -d' ' -f1)\" = '{digest}' ]; }}"
        )
    }

    /// The privileged script that deletes `target` only if it still hashes to
    /// `digest`.
    fn delete_script(target: &Path, digest: &str) -> String {
        format!(
            "{} && /bin/rm -f -- {}",
            Self::target_pin(target, digest),
            Self::shell_quote(target)
        )
    }

    /// Shell that leaves a root-owned copy of `staged` in `$t` and succeeds only
    /// if that copy hashes to `digest`.
    fn pinned_copy(staged: &Path, digest: &str) -> String {
        format!(
            "t=$(/usr/bin/mktemp /tmp/aasm-managed.XXXXXX) && /bin/cp -- {staged} \"$t\" && \
             [ \"$(/usr/bin/shasum -a 256 < \"$t\" | /usr/bin/cut -d' ' -f1)\" = '{digest}' ]",
            staged = Self::shell_quote(staged),
        )
    }

    /// Single-quote a path for `/bin/sh`, so a path containing a space or a
    /// quote cannot become a second command.
    fn shell_quote(path: &Path) -> String {
        format!("'{}'", path.display().to_string().replace('\'', r"'\''"))
    }

    /// Escape a `/bin/sh` script for embedding in an AppleScript string
    /// literal.
    ///
    /// Gated to macOS because its only caller is the macOS `run`; on other
    /// hosts `run` refuses before building a script, so an ungated helper is
    /// dead code that `-D warnings` rejects on a Linux build.
    #[cfg(target_os = "macos")]
    fn applescript_quote(script: &str) -> String {
        format!("\"{}\"", script.replace('\\', r"\\").replace('"', "\\\""))
    }

    #[cfg(target_os = "macos")]
    fn run(&self, script: &str) -> Result<(), ManagedSettingsError> {
        let literal = Self::applescript_quote(script);
        let mut command = std::process::Command::new("/usr/bin/osascript");
        command
            .arg("-e")
            .arg(format!("do shell script {literal} with administrator privileges"));
        let output = output_within(command, GUI_AUTHORIZATION_BUDGET)
            .map_err(|e| ManagedSettingsError::AuthorizationUnavailable {
                detail: format!("the macOS authorization helper could not be started: {e}"),
            })?
            .ok_or_else(|| ManagedSettingsError::PermissionRequired {
                path: MANAGED_SETTINGS_PATH.to_string(),
                detail: format!(
                    "the macOS authorization dialog was not answered within {} minutes and was closed",
                    GUI_AUTHORIZATION_BUDGET.as_secs() / 60
                ),
            })?;
        if output.status.success() {
            return Ok(());
        }
        Err(ManagedSettingsError::PermissionRequired {
            path: MANAGED_SETTINGS_PATH.to_string(),
            detail: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        })
    }

    #[cfg(not(target_os = "macos"))]
    fn run(&self, _script: &str) -> Result<(), ManagedSettingsError> {
        Err(ManagedSettingsError::AuthorizationUnavailable {
            detail: "endpoint-managed settings are a macOS mechanism".to_string(),
        })
    }

    #[cfg(not(target_os = "macos"))]
    fn availability_impl(&self) -> Authorization {
        Authorization::Unavailable {
            detail: "endpoint-managed settings are a macOS mechanism".to_string(),
        }
    }

    // AAASM-6067/J79: this used to check `std::io::stdin().is_terminal()`,
    // which is wrong on two independent counts, discovered only when the
    // real end-to-end `aasm integrations install` path was exercised for
    // the first time (AAASM-5308 had been "unmeasured on every host,
    // including this project's own" precisely because nothing had). First,
    // `osascript … with administrator privileges` raises a native GUI
    // authorization dialog through Security/Authorization Services, which
    // needs a live GUI (Aqua) session for the invoking UID — not a
    // controlling terminal; empirically confirmed by running the exact
    // `osascript` invocation with all three of its own stdio streams
    // null'd and no controlling terminal at all, from a fully detached
    // background process, and the dialog still appeared. Second, this
    // check does not even run in the process with the user's terminal:
    // `aasm integrations install` plans client-side (where stdin genuinely
    // is a TTY) but applies server-side, inside the `aa-runtime` daemon
    // `aasm` itself auto-starts — and that daemon is deliberately started
    // with `Stdio::null()` on all three streams (`aa-cli/src/commands/
    // integrations/session.rs`'s `ProcessSpawner`), since it is meant to
    // outlive any single CLI invocation. So the old check refused every
    // real interactive install, unconditionally, on every host, forever —
    // not a flaky edge case, a guaranteed one, which is exactly why this
    // path had never been measured before.
    //
    // The replacement checks the real precondition instead: whether a GUI
    // session exists for this process's own UID at all (`launchctl print
    // gui/<uid>`, exit 0 iff one does) — true for a login/GUI session
    // regardless of which process or whether it holds a terminal, false
    // for a genuinely headless context (SSH with no Screen Sharing, most
    // CI runners) where raising a dialog could never succeed. This does
    // not weaken the security boundary: the real enforcement is
    // Authorization Services' own dialog at the moment `run()` below
    // actually invokes `osascript`, unconditionally on every install —
    // this is only the pre-flight signal for whether that call is even
    // worth attempting.
    //
    // Gated to macOS (mirroring `run`/`applescript_quote` above): its only
    // caller is the macOS `availability()`, and `gui_session_exists` below
    // is itself macOS-only, so an ungated body would be dead code that
    // `-D warnings` rejects on a Linux build.
    #[cfg(target_os = "macos")]
    fn availability_impl(&self) -> Authorization {
        let uid = unsafe { libc::getuid() };
        if !gui_session_exists(uid) {
            return Authorization::NonInteractive {
                detail: format!(
                    "no GUI session for uid {uid} (`launchctl print gui/{uid}` failed), so an \
                     administrator authorization dialog could not be raised"
                ),
            };
        }
        Authorization::Available
    }
}

impl PrivilegedFileAuthority for MacOsAdminAuthority {
    fn mechanism(&self) -> &str {
        "macOS administrator authorization (one authorized file placement; aasm itself never runs as root)"
    }

    fn availability(&self) -> Authorization {
        self.availability_impl()
    }

    fn install_file(&self, target: &Path, staged: &Path) -> Result<(), ManagedSettingsError> {
        self.guard(target)?;
        let dir = target.parent().unwrap_or(Path::new(MANAGED_SETTINGS_DIR));
        let script = Self::install_script(dir, target, staged, None)?;
        self.run(&script)
    }

    fn replace_file_if_digest(
        &self,
        target: &Path,
        staged: &Path,
        _purpose: ElevationPurpose,
        expected_current_sha256: &str,
    ) -> Result<(), ManagedSettingsError> {
        self.guard(target)?;
        let dir = target.parent().unwrap_or(Path::new(MANAGED_SETTINGS_DIR));
        let script = Self::install_script(dir, target, staged, Some(expected_current_sha256))?;
        self.run(&script)
    }

    fn delete_file(&self, target: &Path) -> Result<(), ManagedSettingsError> {
        self.guard(target)?;
        self.run(&format!("/bin/rm -f -- {}", Self::shell_quote(target)))
    }

    fn delete_file_if_digest(&self, target: &Path, expected_sha256: &str) -> Result<(), ManagedSettingsError> {
        self.guard(target)?;
        self.run(&Self::delete_script(target, expected_sha256))
    }
}

/// Whether `uid` has a live GUI (Aqua) session — the real precondition for
/// `osascript … with administrator privileges` to raise its dialog, not the
/// TTY-ness of any particular process's stdin (see [`MacOsAdminAuthority::
/// availability`]'s doc comment for why the two are not interchangeable).
/// `launchctl print gui/<uid>` exits `0` iff a GUI session for `uid` exists,
/// regardless of which process asks or whether it holds a terminal.
#[cfg(target_os = "macos")]
fn gui_session_exists(uid: u32) -> bool {
    std::process::Command::new("/bin/launchctl")
        .arg("print")
        .arg(format!("gui/{uid}"))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

/// What is already sitting at the managed path.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExistingManagedSettings {
    /// Nothing is there.
    Absent,
    /// The file matches the one Agent Assembly recorded installing.
    WrittenByAgentAssembly {
        /// Its digest.
        sha256: String,
    },
    /// A file is there that Agent Assembly did not write, or wrote and something
    /// else has since changed.
    Foreign {
        /// Its digest.
        sha256: String,
        /// Its top-level keys, so the disclosure can describe it without
        /// printing values that may not be ours to show.
        keys: Vec<String>,
    },
}

impl ExistingManagedSettings {
    /// Whether this is a conflict that needs a separate, explicit decision.
    pub fn is_conflict(&self) -> bool {
        matches!(self, Self::Foreign { .. })
    }

    /// The digest of what is there, when anything is.
    pub fn sha256(&self) -> Option<&str> {
        match self {
            Self::Absent => None,
            Self::WrittenByAgentAssembly { sha256 } | Self::Foreign { sha256, .. } => Some(sha256),
        }
    }
}

/// Everything a user must see before authorization is requested.
///
/// Field order is the disclosure order, and [`render`](Self::render) prints them
/// in it. Nothing here is optional presentation: an authorization granted
/// without the diff and the conflict in front of the user is not informed
/// consent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentDisclosure {
    /// The exact file that will be written.
    pub target: PathBuf,
    /// Why the write needs administrator authorization.
    pub reason: String,
    /// The exact bytes that will be placed there.
    pub proposed: String,
    /// Their digest, which the install re-checks.
    pub proposed_sha256: String,
    /// What is there now.
    pub existing: ExistingManagedSettings,
    /// A line-level diff of current against proposed.
    pub diff: Vec<String>,
    /// The conflict that blocks this install, when there is one.
    pub conflict: Option<String>,
    /// Where the pre-install backup goes, and what happens when there is no
    /// prior file.
    pub backup: String,
    /// How to reverse the install.
    pub rollback: String,
    /// How authorization will be obtained.
    pub mechanism: String,
    /// Whether it can be obtained at all, read before it is requested.
    pub authorization: Authorization,
}

impl ConsentDisclosure {
    /// Render the disclosure, in the order it must be read.
    pub fn render(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::new();
        let _ = writeln!(out, "administrator authorization is required for one file write");
        let _ = writeln!(out, "  target:      {}", self.target.display());
        let _ = writeln!(out, "  why:         {}", self.reason);
        let _ = writeln!(out, "  authorized:  {}", self.mechanism);
        let _ = writeln!(out, "  proposed content:");
        for line in self.proposed.lines() {
            let _ = writeln!(out, "    {line}");
        }
        let _ = writeln!(out, "  currently on this host:");
        match &self.existing {
            ExistingManagedSettings::Absent => {
                let _ = writeln!(out, "    (no managed-settings file)");
            }
            ExistingManagedSettings::WrittenByAgentAssembly { sha256 } => {
                let _ = writeln!(out, "    a file Agent Assembly installed (sha256:{sha256})");
            }
            ExistingManagedSettings::Foreign { sha256, keys } => {
                let _ = writeln!(
                    out,
                    "    a file Agent Assembly did not write (sha256:{sha256}), top-level keys: {}",
                    keys.join(", ")
                );
            }
        }
        let _ = writeln!(out, "  changes:");
        if self.diff.is_empty() {
            let _ = writeln!(out, "    (none — the file already holds exactly this content)");
        } else {
            for line in &self.diff {
                let _ = writeln!(out, "    {line}");
            }
        }
        if let Some(conflict) = &self.conflict {
            let _ = writeln!(out, "  conflict:    {conflict}");
        }
        let _ = writeln!(out, "  backup:      {}", self.backup);
        let _ = writeln!(out, "  rollback:    {}", self.rollback);
        match &self.authorization {
            Authorization::Available => {}
            Authorization::NonInteractive { detail } | Authorization::Unavailable { detail } => {
                let _ = writeln!(out, "  blocked:     {detail}");
            }
        }
        out
    }

    /// Whether this disclosure describes an install that can proceed.
    pub fn is_installable(&self) -> bool {
        self.conflict.is_none() && matches!(self.authorization, Authorization::Available)
    }
}

/// What was read back off the host after the privileged write.
///
/// This is the evidence a `Host Enforced` claim rests on. It records the facts
/// that were checked rather than a bare boolean, so a status line can say what
/// was verified instead of asserting that something was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedSettingsAttestation {
    /// The file that was read back.
    pub target: PathBuf,
    /// Its digest, as read back.
    pub sha256: String,
    /// Its owner, when the platform reports one.
    pub owner_uid: Option<u32>,
    /// Its permission bits, when the platform reports them.
    pub mode: Option<u32>,
    /// Which managed-only keys are actually in the installed document.
    pub managed_only_keys: Vec<String>,
    /// Whether anyone other than the owner can rewrite it.
    pub writable_by_others: bool,
}

impl ManagedSettingsAttestation {
    /// One line describing what was verified, for evidence detail.
    pub fn detail(&self) -> String {
        format!(
            "{} verified by read-back: sha256:{}, owner uid {}, mode {}, managed-only keys [{}]",
            self.target.display(),
            self.sha256,
            self.owner_uid.map_or_else(|| "unknown".to_string(), |u| u.to_string()),
            self.mode.map_or_else(|| "unknown".to_string(), |m| format!("{m:04o}")),
            self.managed_only_keys.join(", ")
        )
    }
}

/// What an install actually did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedInstallOutcome {
    /// The verified state of the file afterwards.
    pub attestation: ManagedSettingsAttestation,
    /// Whether the host changed. `false` means the file already held exactly
    /// this content and **no authorization was requested**.
    pub mutated: bool,
    /// Where the prior file was backed up, when there was one.
    pub backup: Option<PathBuf>,
}

/// What a rollback did.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ManagedRollbackOutcome {
    /// There was nothing installed to roll back.
    NothingToDo,
    /// A prior file was restored from the backup.
    Restored {
        /// Where it came from.
        backup: PathBuf,
    },
    /// There was no prior file, so the managed file was deleted.
    Removed,
}

/// The record Agent Assembly keeps of its own managed-settings install.
///
/// Kept in Agent Assembly's unprivileged state rather than as a marker key
/// inside the managed file: an unrecognised key in `managed-settings.json` makes
/// Claude Code warn, and a governance tool that provokes a warning in the tool it
/// governs has made the user's day worse for its own bookkeeping.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
struct InstallRecord {
    target: PathBuf,
    installed_sha256: String,
    /// `None` records "there was no file here before" — the case a rollback has
    /// to handle by deleting rather than restoring.
    backup: Option<PathBuf>,
    installed_at_unix_secs: u64,
}

/// What an interrupted operation was, and so which end states are safe.
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum IntentOperation {
    Install,
    Remove,
}

/// **Not authenticated.** The intent, the backup and the install record all live in
/// the invoking user's state directory, so none of them is authenticated against
/// a writer running as that same user (AAASM-6505): recovery re-checks the root-
/// owned file on disk and the authorization prompt is the last gate, but a
/// same-user process that forges all three can still drive a prompted restore.
///
/// Written durably *before* the first privileged mutation and deleted only after
/// the final read-back, so a crash anywhere between leaves a record that says
/// what was being attempted and what the host looked like before.
///
/// Without it a crash after the root-owned placement but before
/// [`InstallRecord`] left a managed file that nothing described, which
/// `rollback` could never remove.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
struct IntentRecord {
    operation: IntentOperation,
    owner_pid: u32,
    /// `ps` start time of the owner, so a recycled pid is not mistaken for it.
    owner_started: Option<String>,
    target: PathBuf,
    /// Digest of the target before the operation; `None` = there was no file.
    pre_sha256: Option<String>,
    backup: Option<PathBuf>,
    /// Digest of what the operation places; `None` for a removal that deletes.
    intended_sha256: Option<String>,
    created_at_unix_secs: u64,
    /// The backup contents as they were, so abandoning the operation puts the
    /// bookkeeping back too. (An older build also recorded the install record
    /// here; it is no longer read, and `serde` ignores it in an old file.)
    prior_backup: Option<String>,
}

/// What reconciling an interrupted operation did.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ManagedRecoveryOutcome {
    /// No interrupted operation was recorded.
    NothingToRecover,
    /// The host never left its prior state; only the record was cleared.
    Cleared,
    /// The operation had in fact completed; only the record was cleared.
    Completed,
    /// A half-done install was undone: prior bytes restored, or the file deleted
    /// when there was none.
    RolledBack,
    /// A half-done removal had already reached its end state; its bookkeeping
    /// was finished.
    RolledForward,
}

/// Installs, verifies and reverses the endpoint-managed settings file.
///
/// Unprivileged itself; holds one [`PrivilegedFileAuthority`] and calls it for
/// exactly one operation per install and one per rollback.
#[derive(Debug, Clone)]
pub struct ManagedSettingsInstaller {
    target: PathBuf,
    work_dir: PathBuf,
    authority: Arc<dyn PrivilegedFileAuthority>,
    expected_owner_uid: u32,
    /// Test seam: panic (simulating a crash with no cleanup) at this named step.
    #[cfg(test)]
    crash_at: Option<&'static str>,
    /// Test seam: stands in for `ps` when asking whether an operation's owner
    /// is still running.
    #[cfg(test)]
    owner_probe: Option<fn(u32) -> OwnerProbe>,
}

/// What asking the system about another process' liveness came back with.
#[derive(Debug, Clone, PartialEq, Eq)]
enum OwnerProbe {
    /// The process exists and started at this time (`ps` `lstart`).
    Running(String),
    /// `ps` ran and reports no such process.
    NotRunning,
    /// `ps` could not be run or gave an answer that is neither of the above. An
    /// unreadable answer is never evidence the owner is gone.
    Unreadable,
}

/// Holds the exclusive `flock` on the work directory; released when dropped,
/// which the kernel also does when the holding process dies.
#[derive(Debug)]
struct OperationLock {
    _dir: std::fs::File,
}

impl ManagedSettingsInstaller {
    /// An installer writing `target`, keeping its own state under `work_dir`,
    /// elevating through `authority`.
    pub fn new(
        target: impl Into<PathBuf>,
        work_dir: impl Into<PathBuf>,
        authority: Arc<dyn PrivilegedFileAuthority>,
    ) -> Self {
        Self {
            target: target.into(),
            work_dir: work_dir.into(),
            authority,
            expected_owner_uid: 0,
            #[cfg(test)]
            crash_at: None,
            #[cfg(test)]
            owner_probe: None,
        }
    }

    /// Expect a different owner than root.
    ///
    /// Production always expects uid 0. A test that redirects the managed root
    /// writes as the test user, so it names that uid instead — and the ownership
    /// check stays load-bearing in both cases rather than being switched off.
    #[must_use]
    pub fn expecting_owner_uid(mut self, uid: u32) -> Self {
        self.expected_owner_uid = uid;
        self
    }

    /// The file this installer writes.
    pub fn target(&self) -> &Path {
        &self.target
    }

    /// How authorization would be obtained, without requesting it.
    pub fn authorization(&self) -> Authorization {
        self.authority.availability()
    }

    fn staged_path(&self) -> PathBuf {
        self.work_dir.join(STAGED_FILE)
    }

    /// Where the file this install replaced is kept.
    pub fn backup_path(&self) -> PathBuf {
        self.work_dir.join(BACKUP_FILE)
    }

    fn record_path(&self) -> PathBuf {
        self.work_dir.join(RECORD_FILE)
    }

    fn intent_path(&self) -> PathBuf {
        self.work_dir.join(INTENT_FILE)
    }

    #[cfg(test)]
    fn crash_point(&self, step: &'static str) {
        if self.crash_at == Some(step) {
            panic!("simulated crash at {step}");
        }
    }

    #[cfg(not(test))]
    #[inline(always)]
    fn crash_point(&self, _step: &'static str) {}

    /// Take the exclusive operation lock, or refuse.
    ///
    /// The intent record is unauthenticated and a pid check can fail open, so
    /// whether another install, removal or recovery is in flight is decided by
    /// a kernel lock instead: an exclusive `flock` on the work directory
    /// itself, held for the whole operation and released by the kernel if the
    /// holder dies. Locking the directory rather than a file inside it keeps
    /// the state directory free of a permanent extra file that every "nothing
    /// left behind" check would have to know about. `create_dir` is true only
    /// for an install; every other operation on a host with no state directory
    /// has nothing in flight and returns `None` without creating one.
    fn lock_operations(&self, create_dir: bool) -> Result<Option<OperationLock>, ManagedSettingsError> {
        if create_dir {
            self.ensure_work_dir()?;
        } else if !self.work_dir.exists() {
            return Ok(None);
        }
        let refuse = |detail: String| ManagedSettingsError::RecoveryRefused {
            path: self.target.display().to_string(),
            detail,
        };
        let dir = std::fs::File::open(&self.work_dir).map_err(|e| {
            refuse(format!(
                "cannot open the state directory {} to lock it: {e}",
                self.work_dir.display()
            ))
        })?;
        match try_flock_exclusive(&dir) {
            Ok(true) => Ok(Some(OperationLock { _dir: dir })),
            Ok(false) => Err(refuse(format!(
                "another aasm process holds the operation lock on {}; wait for it to finish",
                self.work_dir.display()
            ))),
            Err(e) => Err(refuse(format!(
                "cannot take the operation lock on {}: {e}; nothing was changed",
                self.work_dir.display()
            ))),
        }
    }

    fn probe_owner(&self, pid: u32) -> OwnerProbe {
        #[cfg(test)]
        if let Some(probe) = self.owner_probe {
            return probe(pid);
        }
        probe_process(pid)
    }

    /// Whether the managed file now on disk is, byte for byte, one of the two
    /// documents this build writes, a regular file (no symlink followed) owned
    /// by the expected principal that nobody else can write.
    ///
    /// The intent record and backup live in a directory the invoking user can
    /// write, so they are hints about what to do, never authority to delete or
    /// overwrite a file. A privileged delete or restore is only ever applied to
    /// a document that is provably this build's own.
    fn on_disk_is_own_document(&self) -> bool {
        let Some(raw) = read_regular_no_follow(&self.target, self.expected_owner_uid) else {
            return false;
        };
        is_own_document(&raw)
    }

    fn read_intent(&self) -> Result<Option<IntentRecord>, ManagedSettingsError> {
        let path = self.intent_path();
        let raw = match std::fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io_error(&path, &e)),
        };
        serde_json::from_str(&raw)
            .map(Some)
            .map_err(|e| ManagedSettingsError::RecoveryRefused {
                path: self.target.display().to_string(),
                detail: format!(
                    "the intent record {} is unreadable ({e}); the managed file was left alone",
                    path.display()
                ),
            })
    }

    fn write_intent(&self, intent: &IntentRecord) -> Result<(), ManagedSettingsError> {
        let path = self.intent_path();
        let body = serde_json::to_string_pretty(intent).map_err(|e| ManagedSettingsError::Io {
            path: path.display().to_string(),
            detail: e.to_string(),
        })?;
        write_atomic(&path, body.as_bytes())
    }

    fn clear_intent(&self) {
        let _ = std::fs::remove_file(self.intent_path());
    }

    fn new_intent(
        &self,
        operation: IntentOperation,
        pre_sha256: Option<String>,
        backup: Option<PathBuf>,
        intended_sha256: Option<String>,
    ) -> IntentRecord {
        IntentRecord {
            operation,
            owner_pid: std::process::id(),
            owner_started: process_started(std::process::id()),
            target: self.target.clone(),
            pre_sha256,
            backup,
            intended_sha256,
            created_at_unix_secs: aa_devtool_contract::now_unix_secs(),
            prior_backup: std::fs::read_to_string(self.backup_path()).ok(),
        }
    }

    /// Create the work directory owner-only.
    ///
    /// The staged file is the bytes a privileged placement will copy, so no other
    /// account may be able to replace it between staging and placement. Mode
    /// 0700 on the directory is what makes the staged file's own mode moot.
    fn ensure_work_dir(&self) -> Result<(), ManagedSettingsError> {
        std::fs::create_dir_all(&self.work_dir).map_err(|e| io_error(&self.work_dir, &e))?;
        set_mode(&self.work_dir, 0o700)
    }

    fn read_record(&self) -> Option<InstallRecord> {
        let raw = std::fs::read_to_string(self.record_path()).ok()?;
        serde_json::from_str(&raw).ok()
    }

    fn write_record(&self, record: &InstallRecord) -> Result<(), ManagedSettingsError> {
        let path = self.record_path();
        self.ensure_work_dir()?;
        let body = serde_json::to_string_pretty(record).map_err(|e| ManagedSettingsError::Io {
            path: path.display().to_string(),
            detail: e.to_string(),
        })?;
        write_atomic(&path, body.as_bytes())
    }

    /// Read what is currently at the managed path, if anything.
    ///
    /// Reading needs no privilege: the managed file is world-readable by design.
    fn current(&self) -> Result<Option<String>, ManagedSettingsError> {
        match std::fs::read_to_string(&self.target) {
            Ok(raw) => Ok(Some(raw)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_error(&self.target, &e)),
        }
    }

    /// Classify what is at the managed path against Agent Assembly's own record.
    ///
    /// # Errors
    ///
    /// [`ManagedSettingsError::Io`] when the file exists and cannot be read.
    pub fn classify_existing(&self) -> Result<ExistingManagedSettings, ManagedSettingsError> {
        let Some(raw) = self.current()? else {
            return Ok(ExistingManagedSettings::Absent);
        };
        let sha256 = sha256_hex(&raw);
        let ours = self
            .read_record()
            .is_some_and(|record| record.target == self.target && record.installed_sha256 == sha256);
        if ours {
            return Ok(ExistingManagedSettings::WrittenByAgentAssembly { sha256 });
        }
        Ok(ExistingManagedSettings::Foreign {
            sha256,
            keys: top_level_keys(&raw),
        })
    }

    /// Build the disclosure a user must read before authorization is requested.
    ///
    /// # Errors
    ///
    /// [`ManagedSettingsError::SchemaInvalid`] when the proposed document is not
    /// one this integration will write to a root-owned path, and
    /// [`ManagedSettingsError::Io`] when the current file cannot be read.
    pub fn disclose(&self, proposed: &str) -> Result<ConsentDisclosure, ManagedSettingsError> {
        validate_managed_document(proposed)?;
        // `reconcile` may clear an intent whose recorded owner it cannot show is
        // alive. Without the lock a disclosure made beside a live install could
        // clear that install's own intent, so it refuses instead.
        let _lock = self.lock_operations(false)?;
        self.reconcile(false)?;
        let existing = self.classify_existing()?;
        let current = self.current()?.unwrap_or_default();

        // A conflict is a refusal to *merge over*, and deliberately not an
        // option this tool offers to override: the file may be MDM-deployed by
        // the user's own organisation, and silently replacing an administrator's
        // policy with ours is the one outcome nothing here can justify. The
        // separate explicit decision is the user's — move the file aside.
        let conflict = existing.is_conflict().then(|| {
            format!(
                "a managed-settings file Agent Assembly did not write is already installed. \
                 It may have been deployed by your organisation's device management. Agent Assembly \
                 will not replace it. Move {} aside yourself and re-run if you intend to replace it",
                self.target.display()
            )
        });

        Ok(ConsentDisclosure {
            target: self.target.clone(),
            reason: format!(
                "{} is owned by the administrator, and it is the only settings surface Claude Code \
                 treats as non-overridable. Writing it needs one authorized file placement; Agent \
                 Assembly itself never runs as root",
                self.target.display()
            ),
            proposed_sha256: sha256_hex(proposed),
            diff: line_diff(&current, proposed),
            proposed: proposed.to_string(),
            existing,
            conflict,
            backup: match self.current()? {
                Some(_) => format!(
                    "the file currently installed is copied to {} before anything is written",
                    self.backup_path().display()
                ),
                None => format!(
                    "there is no file to back up; removal will delete {} rather than restore anything",
                    self.target.display()
                ),
            },
            rollback: "`aasm integrations remove claude-code` restores the backed-up file, or deletes \
                       the managed file when there was none — and asks for authorization again"
                .to_string(),
            mechanism: self.authority.mechanism().to_string(),
            authorization: self.authority.availability(),
        })
    }

    /// Install the disclosed content, then read it back and verify it.
    ///
    /// The disclosure is the argument rather than the content because it carries
    /// the classification the user saw. If the host has changed since — the file
    /// appeared, or changed digest — this refuses rather than writing over
    /// something the user was never shown.
    ///
    /// # Errors
    ///
    /// Every variant of [`ManagedSettingsError`]. None of them is a partial
    /// success: an error here means nothing was installed, or what was installed
    /// was rolled back.
    pub fn install(&self, disclosure: &ConsentDisclosure) -> Result<ManagedInstallOutcome, ManagedSettingsError> {
        let _lock = self.lock_operations(true)?;
        self.install_locked(disclosure)
    }

    fn install_locked(&self, disclosure: &ConsentDisclosure) -> Result<ManagedInstallOutcome, ManagedSettingsError> {
        if disclosure.target != self.target {
            return Err(ManagedSettingsError::ConsentStale {
                detail: format!(
                    "the disclosure names {} and this installer writes {}",
                    disclosure.target.display(),
                    self.target.display()
                ),
            });
        }
        validate_managed_document(&disclosure.proposed)?;
        self.reconcile(true)?;
        if sha256_hex(&disclosure.proposed) != disclosure.proposed_sha256 {
            return Err(ManagedSettingsError::ConsentStale {
                detail: "the disclosed content does not match its own digest".to_string(),
            });
        }

        let existing = self.classify_existing()?;
        if existing != disclosure.existing {
            return Err(ManagedSettingsError::ConsentStale {
                detail: format!(
                    "{} changed after the disclosure was shown; re-run so the change is disclosed",
                    self.target.display()
                ),
            });
        }
        if let ExistingManagedSettings::Foreign { sha256, .. } = &existing {
            return Err(ManagedSettingsError::ConflictingExistingFile {
                path: self.target.display().to_string(),
                detail: format!(
                    "it hashes to sha256:{sha256}, which is not the file Agent Assembly recorded installing. \
                     Agent Assembly will not overwrite managed settings it did not write — move the file \
                     aside yourself and re-run if you intend to replace it"
                ),
            });
        }

        // Already exactly right: verify and return without requesting
        // authorization at all. Prompting for a write that would change nothing
        // is how a tool trains users to click through prompts.
        if existing.sha256() == Some(disclosure.proposed_sha256.as_str()) {
            let attestation = self.verify_read_back(&disclosure.proposed_sha256)?;
            return Ok(ManagedInstallOutcome {
                attestation,
                mutated: false,
                backup: self.read_record().and_then(|r| r.backup),
            });
        }

        // Pre-flight the authorization *before* touching anything, so a host
        // that cannot authorize fails without having taken a backup or staged a
        // file it will never install.
        self.authority.availability().require(&self.target)?;

        self.ensure_work_dir()?;
        let pre = self.current()?;
        self.write_intent(&self.new_intent(
            IntentOperation::Install,
            pre.as_deref().map(sha256_hex),
            pre.as_ref().map(|_| self.backup_path()),
            Some(disclosure.proposed_sha256.clone()),
        ))?;
        self.crash_point("after_intent");
        // What the backup path held before this attempt touched it, so a refused
        // authorization can put exactly that back (or remove what it created).
        let prior_backup_bytes = std::fs::read(self.backup_path()).ok();
        let backup = match self.current()? {
            Some(prior) => {
                let path = self.backup_path();
                write_atomic(&path, prior.as_bytes())?;
                Some(path)
            }
            None => {
                // A stale backup from an earlier install would make a rollback
                // restore a file that is not what this install displaced.
                let path = self.backup_path();
                if path.exists() {
                    std::fs::remove_file(&path).map_err(|e| io_error(&path, &e))?;
                }
                None
            }
        };

        let staged = self.staged_path();
        write_atomic(&staged, disclosure.proposed.as_bytes())?;
        set_mode(&staged, 0o644)?;
        self.crash_point("after_stage");

        if let Err(refused) = self
            .authority
            .install_file_for(&self.target, &staged, ElevationPurpose::PlaceReviewed)
        {
            // An error from the authority is not proof that nothing was placed:
            // a killed `sudo` or `osascript` can still finish the privileged
            // step. Look at the target before cleaning up. Only when it still
            // holds exactly what it held before is "nothing was placed" a fact;
            // otherwise the intent, the backup and the bookkeeping stay, so
            // `recover` reconciles the host from what is actually there.
            let _ = std::fs::remove_file(&staged);
            let unchanged = self
                .current()
                .is_ok_and(|now| now.as_deref().map(sha256_hex) == pre.as_deref().map(sha256_hex));
            if !unchanged {
                return Err(refused);
            }
            // Nothing was placed, so nothing this attempt created may outlive
            // it: the backup taken moments ago. Leaving
            // it behind on a denied or cancelled prompt made every refused
            // install litter the state directory with a copy of the document.
            // A backup an earlier install recorded is put back byte for byte.
            match prior_backup_bytes {
                Some(bytes) => {
                    let _ = write_atomic(&self.backup_path(), &bytes);
                }
                None => {
                    let _ = std::fs::remove_file(self.backup_path());
                }
            }
            self.clear_intent();
            return Err(refused);
        }
        self.crash_point("after_place");
        let _ = std::fs::remove_file(&staged);

        match self.verify_read_back(&disclosure.proposed_sha256) {
            Ok(attestation) => {
                self.crash_point("before_record");
                self.write_record(&InstallRecord {
                    target: self.target.clone(),
                    installed_sha256: disclosure.proposed_sha256.clone(),
                    backup: backup.clone(),
                    installed_at_unix_secs: aa_devtool_contract::now_unix_secs(),
                })?;
                self.crash_point("after_record");
                self.clear_intent();
                Ok(ManagedInstallOutcome {
                    attestation,
                    mutated: true,
                    backup,
                })
            }
            Err(mismatch) => {
                // Put the host back before reporting. A failed read-back that
                // left the file in place would be exactly the partial success
                // this path is not allowed to produce.
                let restore = match &backup {
                    Some(path) => std::fs::copy(path, &staged)
                        .ok()
                        .and_then(|_| {
                            self.authority
                                .install_file_for(&self.target, &staged, ElevationPurpose::RestoreBackup)
                                .ok()
                        })
                        .is_some(),
                    None => self.authority.delete_file(&self.target).is_ok(),
                };
                let _ = std::fs::remove_file(&staged);
                // Only a restore that worked retires the intent; otherwise it is
                // what lets `recover` finish the job.
                if restore {
                    self.clear_intent();
                }
                let detail = match (&mismatch, restore) {
                    (ManagedSettingsError::ReadBackMismatch { detail, .. }, true) => {
                        format!("{detail}; the previous state was restored")
                    }
                    (ManagedSettingsError::ReadBackMismatch { detail, .. }, false) => {
                        format!("{detail}; the previous state could NOT be restored — inspect the file by hand")
                    }
                    _ => return Err(mismatch),
                };
                Err(ManagedSettingsError::ReadBackMismatch {
                    path: self.target.display().to_string(),
                    detail,
                })
            }
        }
    }

    /// Read the managed file back and check it against `expected_sha256`,
    /// ownership and permissions.
    ///
    /// # Errors
    ///
    /// [`ManagedSettingsError::ReadBackMismatch`] for every failed check, so no
    /// caller can mistake a partial verification for a complete one.
    pub fn verify_read_back(&self, expected_sha256: &str) -> Result<ManagedSettingsAttestation, ManagedSettingsError> {
        let mismatch = |detail: String| ManagedSettingsError::ReadBackMismatch {
            path: self.target.display().to_string(),
            detail,
        };

        let Some(raw) = self.current()? else {
            return Err(mismatch("the file is not there".to_string()));
        };
        let sha256 = sha256_hex(&raw);
        if sha256 != expected_sha256 {
            return Err(mismatch(format!(
                "it hashes to sha256:{sha256}, not the authorized sha256:{expected_sha256}"
            )));
        }
        validate_managed_document(&raw).map_err(|e| mismatch(e.to_string()))?;

        let metadata = std::fs::metadata(&self.target).map_err(|e| io_error(&self.target, &e))?;
        let (owner_uid, mode) = owner_and_mode(&metadata);

        if let Some(uid) = owner_uid {
            if uid != self.expected_owner_uid {
                return Err(mismatch(format!(
                    "it is owned by uid {uid}, not the expected uid {}; a file the invoking user owns \
                     is a file the invoking user can rewrite",
                    self.expected_owner_uid
                )));
            }
        }
        let writable_by_others = mode.is_some_and(|m| m & 0o022 != 0);
        if writable_by_others {
            return Err(mismatch(format!(
                "its mode is {:04o}, which lets an account other than the owner rewrite it",
                mode.unwrap_or_default()
            )));
        }

        Ok(ManagedSettingsAttestation {
            target: self.target.clone(),
            sha256,
            owner_uid,
            mode,
            managed_only_keys: present_managed_only_keys(&raw),
            writable_by_others,
        })
    }

    /// Verify whatever this installer last recorded installing, for `status` and
    /// `verify`.
    ///
    /// # Errors
    ///
    /// As [`verify_read_back`](Self::verify_read_back); additionally
    /// [`ManagedSettingsError::NothingInstalled`] when nothing was ever
    /// installed, because an attestation about a file this integration did not
    /// install would attribute someone else's policy to Agent Assembly.
    pub fn verify_recorded(&self) -> Result<ManagedSettingsAttestation, ManagedSettingsError> {
        let _lock = self.lock_operations(false)?;
        self.reconcile(false)?;
        let record = self
            .read_record()
            .ok_or_else(|| ManagedSettingsError::NothingInstalled {
                path: self.target.display().to_string(),
            })?;
        self.verify_read_back(&record.installed_sha256)
    }

    /// Reverse the install: restore the backed-up file, or delete the managed
    /// file when there was none.
    ///
    /// Safe to call twice — removal recovery may.
    ///
    /// # Errors
    ///
    /// As the authority reports, plus
    /// [`ManagedSettingsError::ReadBackMismatch`] when the host does not end up
    /// in the state the rollback intended.
    pub fn rollback(&self) -> Result<ManagedRollbackOutcome, ManagedSettingsError> {
        let _lock = self.lock_operations(false)?;
        self.reconcile(true)?;
        let Some(record) = self.read_record() else {
            return Ok(ManagedRollbackOutcome::NothingToDo);
        };

        let pre = self.current()?;
        let restore_sha = match &record.backup {
            Some(backup) if backup.exists() => std::fs::read_to_string(backup).ok().map(|b| sha256_hex(&b)),
            _ => None,
        };
        self.write_intent(&self.new_intent(
            IntentOperation::Remove,
            pre.as_deref().map(sha256_hex),
            record.backup.clone(),
            restore_sha,
        ))?;
        self.crash_point("remove_after_intent");
        let result = self.rollback_recorded(&record);
        if result.is_err() && self.current()?.as_deref().map(sha256_hex) == pre.as_deref().map(sha256_hex) {
            // Nothing changed (refused authorization, say): do not leave an
            // intent behind for an operation that never started.
            self.clear_intent();
        }
        result
    }

    fn rollback_recorded(&self, record: &InstallRecord) -> Result<ManagedRollbackOutcome, ManagedSettingsError> {
        self.require_recorded_document_in_place(record)?;
        let outcome = match &record.backup {
            Some(backup) if backup.exists() => {
                let prior = std::fs::read_to_string(backup).map_err(|e| io_error(backup, &e))?;
                if self.current()?.as_deref() == Some(prior.as_str()) {
                    ManagedRollbackOutcome::Restored { backup: backup.clone() }
                } else {
                    self.authority.availability().require(&self.target)?;
                    let staged = self.staged_path();
                    self.ensure_work_dir()?;
                    write_atomic(&staged, prior.as_bytes())?;
                    set_mode(&staged, 0o644)?;
                    let placed = self.authority.replace_file_if_digest(
                        &self.target,
                        &staged,
                        ElevationPurpose::RestoreBackup,
                        &record.installed_sha256,
                    );
                    let _ = std::fs::remove_file(&staged);
                    placed?;
                    if self.current()?.as_deref() != Some(prior.as_str()) {
                        return Err(ManagedSettingsError::ReadBackMismatch {
                            path: self.target.display().to_string(),
                            detail: "the backed-up file was not what was there after the restore".to_string(),
                        });
                    }
                    ManagedRollbackOutcome::Restored { backup: backup.clone() }
                }
            }
            // The no-prior-file case: symmetric removal means the host goes back
            // to having no managed-settings file at all, not to holding an empty
            // one Agent Assembly invented.
            _ => {
                if self.current()?.is_some() {
                    self.authority.availability().require(&self.target)?;
                    self.authority
                        .delete_file_if_digest(&self.target, &record.installed_sha256)?;
                    if self.current()?.is_some() {
                        return Err(ManagedSettingsError::ReadBackMismatch {
                            path: self.target.display().to_string(),
                            detail: "the managed-settings file is still there after removal".to_string(),
                        });
                    }
                }
                ManagedRollbackOutcome::Removed
            }
        };

        self.crash_point("remove_after_mutation");
        self.finish_removal_bookkeeping()?;
        self.clear_intent();
        Ok(outcome)
    }

    /// Refuse a privileged delete or restore unless the managed file is still the
    /// one this install placed.
    ///
    /// The install record is an unauthenticated hint in user-writable state, and
    /// MDM may have replaced the file since install; deleting or restoring over
    /// it would remove content Agent Assembly never wrote. A file that is absent,
    /// or already holds the backed-up bytes (an interrupted removal that got as
    /// far as the restore), needs no privileged step and passes.
    fn require_recorded_document_in_place(&self, record: &InstallRecord) -> Result<(), ManagedSettingsError> {
        let Some(current) = self.current()? else {
            return Ok(());
        };
        let current_sha = sha256_hex(&current);
        if current_sha == record.installed_sha256 && self.on_disk_is_own_document() {
            return Ok(());
        }
        let already_restored = record
            .backup
            .as_ref()
            .and_then(|backup| std::fs::read_to_string(backup).ok())
            .is_some_and(|prior| prior == current);
        if already_restored {
            return Ok(());
        }
        if current_sha == record.installed_sha256 {
            // The file is what was installed, but this build cannot vouch for it
            // as one of its own documents: installed by another aasm version
            // whose document differs. The record is an unauthenticated hint, so
            // a digest match alone must not let root delete a file; refuse and
            // say how to finish by hand.
            return Err(ManagedSettingsError::RecoveryRefused {
                path: self.target.display().to_string(),
                detail: format!(
                    "the managed-settings file matches what was installed (sha256:{current_sha}) but is not one of \
                     the documents this aasm build writes, which usually means a different aasm version installed \
                     it; it was left alone. Remove it with the aasm version that installed it, or after checking \
                     it yourself with `sudo rm {}`",
                    self.target.display()
                ),
            });
        }
        Err(ManagedSettingsError::RecoveryRefused {
            path: self.target.display().to_string(),
            detail: format!(
                "the managed-settings file now there (sha256:{current_sha}) is not the document this install \
                 recorded (sha256:{}), so it is not provably Agent Assembly's; it was left alone and nothing \
                 was deleted or restored",
                record.installed_sha256
            ),
        })
    }

    fn finish_removal_bookkeeping(&self) -> Result<(), ManagedSettingsError> {
        for path in [self.record_path(), self.backup_path()] {
            if path.exists() {
                std::fs::remove_file(&path).map_err(|e| io_error(&path, &e))?;
            }
        }
        Ok(())
    }

    /// Reconcile an install or removal that was interrupted (a crash, a killed
    /// terminal, a reboot while `sudo` ran).
    ///
    /// Decided by what is *actually at the managed path*, never by assumption:
    ///
    /// * it holds what the interrupted install was placing, and no install
    ///   record vouches for it: undone — the backed-up bytes restored, or the
    ///   file deleted when there was none;
    /// * it still holds what it held before: the record is cleared;
    /// * it holds neither: another owner changed it, so it is **left alone** and
    ///   the refusal says why. Nothing this record did not describe is
    ///   overwritten or removed.
    ///
    /// Idempotent: a second call finds no intent and does nothing.
    ///
    /// # Errors
    ///
    /// [`ManagedSettingsError::RecoveryRefused`] as above, or while the
    /// interrupted operation's owner is still running; the authority's errors
    /// when an undo needs authorization that is not granted.
    pub fn recover(&self) -> Result<ManagedRecoveryOutcome, ManagedSettingsError> {
        let _lock = self.lock_operations(false)?;
        self.reconcile_outcome(true)
    }

    fn reconcile(&self, may_elevate: bool) -> Result<(), ManagedSettingsError> {
        self.reconcile_outcome(may_elevate).map(|_| ())
    }

    fn reconcile_outcome(&self, may_elevate: bool) -> Result<ManagedRecoveryOutcome, ManagedSettingsError> {
        let Some(intent) = self.read_intent()? else {
            return Ok(ManagedRecoveryOutcome::NothingToRecover);
        };
        let refuse = |detail: String| ManagedSettingsError::RecoveryRefused {
            path: self.target.display().to_string(),
            detail,
        };
        if intent.target != self.target {
            return Err(refuse(format!(
                "the intent record is for {}, not this installer's target",
                intent.target.display()
            )));
        }
        // The operation lock held by the caller already excludes any live
        // operation, in this process or another; this probe additionally
        // refuses an owner that is demonstrably still running, and refuses
        // when it cannot tell, rather than treating "unknown" as "dead". A
        // pid equal to our own is covered by the lock, not by `ps`.
        if intent.owner_pid != std::process::id() {
            match (self.probe_owner(intent.owner_pid), &intent.owner_started) {
                (OwnerProbe::Running(started), Some(recorded)) if &started == recorded => {
                    return Err(refuse(format!(
                        "process {} is still running the operation it recorded; wait for it to finish",
                        intent.owner_pid
                    )));
                }
                (OwnerProbe::Unreadable, Some(_)) => {
                    return Err(refuse(format!(
                        "cannot tell whether process {} (which recorded this operation) is still running, because \
                         `ps` could not be read; refusing rather than assuming it is gone",
                        intent.owner_pid
                    )));
                }
                // A record with no start time cannot prove the pid was reused,
                // and `process_started` legitimately yields none when `ps` was
                // unreadable at record time. A live process at that pid is
                // therefore treated as the owner, not as a stranger.
                (OwnerProbe::Running(_), None) | (OwnerProbe::Unreadable, None) => {
                    return Err(refuse(format!(
                        "process {} recorded this operation without a start time and cannot be shown to be gone; \
                         refusing rather than assuming it is not still running",
                        intent.owner_pid
                    )));
                }
                _ => {}
            }
        }

        let now = self.current()?.as_deref().map(sha256_hex);
        let describe = |d: &Option<String>| d.as_deref().map_or("no file".to_string(), |s| format!("sha256:{s}"));

        if now == intent.pre_sha256 {
            self.restore_bookkeeping(&intent)?;
            self.clear_intent();
            return Ok(ManagedRecoveryOutcome::Cleared);
        }
        if now != intent.intended_sha256 {
            return Err(refuse(format!(
                "the file is {}, which is neither what it was before the interrupted {} ({}) nor what that                  operation was writing ({}); it was changed by someone else and was left alone",
                describe(&now),
                match intent.operation {
                    IntentOperation::Install => "install",
                    IntentOperation::Remove => "removal",
                },
                describe(&intent.pre_sha256),
                describe(&intent.intended_sha256),
            )));
        }

        match intent.operation {
            IntentOperation::Remove => {
                self.finish_removal_bookkeeping()?;
                self.clear_intent();
                Ok(ManagedRecoveryOutcome::RolledForward)
            }
            IntentOperation::Install => {
                let vouched = self.read_record().is_some_and(|r| {
                    r.target == self.target && Some(&r.installed_sha256) == intent.intended_sha256.as_ref()
                });
                if vouched {
                    self.clear_intent();
                    return Ok(ManagedRecoveryOutcome::Completed);
                }
                if !may_elevate {
                    return Err(refuse(
                        "an install was interrupted after it placed the managed file; run `aasm integrations \
                         recover` to undo it"
                            .to_string(),
                    ));
                }
                self.undo_install(&intent)?;
                self.restore_bookkeeping(&intent)?;
                self.clear_intent();
                Ok(ManagedRecoveryOutcome::RolledBack)
            }
        }
    }

    /// Put the managed file back to what it was before an interrupted install.
    fn undo_install(&self, intent: &IntentRecord) -> Result<(), ManagedSettingsError> {
        // The intent and backup are unauthenticated hints. Whatever they say,
        // a privileged delete or restore is only applied to a file that is
        // provably this build's own document; a forged record that points at
        // an organisation's or MDM's file therefore cannot make root remove or
        // replace it.
        if !self.on_disk_is_own_document() {
            return Err(ManagedSettingsError::RecoveryRefused {
                path: self.target.display().to_string(),
                detail: "the file now there is not, byte for byte, one of the documents this build writes (or is \
                         not a root-owned regular file nobody else can write), so it is not provably Agent \
                         Assembly's; it was left alone and nothing was deleted or replaced"
                    .to_string(),
            });
        }
        // The own-document check above ran unprivileged and the operator can
        // take minutes to answer the prompt, so the privileged step is pinned to
        // the digest just checked: a file swapped in meanwhile (MDM, root) is
        // left alone instead of being deleted or replaced on a stale check.
        // Only an authority that overrides the `_if_digest` methods enforces the
        // pin: the macOS GUI authority inside its privileged shell, and the
        // terminal broker by sending the digest to the client, which re-checks
        // it after the operator has answered (AAASM-6518).
        let installed_sha256 =
            self.current()?
                .as_deref()
                .map(sha256_hex)
                .ok_or_else(|| ManagedSettingsError::RecoveryRefused {
                    path: self.target.display().to_string(),
                    detail: "the managed-settings file disappeared before it could be undone".to_string(),
                })?;
        self.authority.availability().require(&self.target)?;
        let mismatch = |detail: &str| ManagedSettingsError::ReadBackMismatch {
            path: self.target.display().to_string(),
            detail: detail.to_string(),
        };
        match &intent.pre_sha256 {
            Some(pre) => {
                let backup = intent
                    .backup
                    .as_ref()
                    .ok_or_else(|| ManagedSettingsError::RecoveryRefused {
                        path: self.target.display().to_string(),
                        detail: "the intent record names no backup to restore from".to_string(),
                    })?;
                // `backup` comes from the unauthenticated intent record, so it is
                // only a marker that a backup exists. The bytes are read from the
                // one place this build keeps it, never following a symlink and
                // never blocking on a FIFO.
                let backup_file = self.backup_path();
                let bytes =
                    read_user_regular_no_follow(&backup_file).ok_or_else(|| ManagedSettingsError::RecoveryRefused {
                        path: self.target.display().to_string(),
                        detail: format!(
                            "the backup {} is missing or is not a regular file; refusing to restore from it",
                            backup_file.display()
                        ),
                    })?;
                if &sha256_hex(&bytes) != pre {
                    return Err(ManagedSettingsError::RecoveryRefused {
                        path: self.target.display().to_string(),
                        detail: format!(
                            "the backup {} no longer matches the recorded pre-install digest; refusing to place it",
                            backup.display()
                        ),
                    });
                }
                // The backup is user-writable and `pre` comes from the equally
                // user-writable intent, so matching it proves nothing about who
                // wrote the bytes. A prior file is always this build's own —
                // install refuses to replace anyone else's — so anything else is
                // forged and root must not place it.
                if !is_own_document(&bytes) {
                    return Err(ManagedSettingsError::RecoveryRefused {
                        path: self.target.display().to_string(),
                        detail: format!(
                            "the backup {} is not, byte for byte, one of the documents this build writes; refusing \
                             to have it placed as root",
                            backup.display()
                        ),
                    });
                }
                self.ensure_work_dir()?;
                let staged = self.staged_path();
                write_atomic(&staged, bytes.as_bytes())?;
                set_mode(&staged, 0o644)?;
                let placed = self.authority.replace_file_if_digest(
                    &self.target,
                    &staged,
                    ElevationPurpose::RestoreBackup,
                    &installed_sha256,
                );
                let _ = std::fs::remove_file(&staged);
                placed?;
                if self.current()?.as_deref().map(sha256_hex).as_ref() != Some(pre) {
                    return Err(mismatch("the prior file was not what was there after the restore"));
                }
            }
            None => {
                self.authority.delete_file_if_digest(&self.target, &installed_sha256)?;
                if self.current()?.is_some() {
                    return Err(mismatch("the managed-settings file is still there after removal"));
                }
            }
        }
        Ok(())
    }

    /// Put the backup and staged copy back as the interrupted operation found
    /// them.
    ///
    /// The install record is deliberately *not* touched (AAASM-6505). It is only
    /// ever written after the read-back that ends a successful install, so on
    /// every recovery path the record on disk already is the one the interrupted
    /// operation found; copying the intent's `prior_record` over it added
    /// nothing a genuine crash needed. Dropping the copy is defense in depth:
    /// it closes only the path where *recovery itself* writes an install record
    /// on the strength of the intent. It is not an authentication boundary —
    /// the install record, the intent and the backup are all written by the
    /// invoking user, so a process running as that user can still write the
    /// install record directly (or forge all three) and recovery cannot tell.
    ///
    /// `prior_backup` is the one thing an install does rewrite, so it is
    /// restored, but only when it is one of this build's documents: a prior
    /// file is always ours (install refuses to replace anyone else's), so
    /// anything else is forged and is dropped rather than written.
    fn restore_bookkeeping(&self, intent: &IntentRecord) -> Result<(), ManagedSettingsError> {
        let _ = std::fs::remove_file(self.staged_path());
        self.ensure_work_dir()?;
        match &intent.prior_backup {
            Some(bytes) if is_own_document(bytes) => write_atomic(&self.backup_path(), bytes.as_bytes())?,
            _ => {
                let _ = std::fs::remove_file(self.backup_path());
            }
        }
        Ok(())
    }
}

/// Whether `body` is, byte for byte, a document this build writes.
fn is_own_document(body: &str) -> bool {
    [ProtectionProfile::Recommended, ProtectionProfile::Strict]
        .into_iter()
        .any(|profile| managed_settings_document(profile).is_ok_and(|doc| doc == body))
}

/// The managed-settings document one profile resolves to.
///
/// `ObserveOnly` has none, deliberately: a profile that applies no decision has
/// nothing to enforce, and elevating to install non-overridable enforcement keys
/// for it would be an elevation with no protective effect.
///
/// # Errors
///
/// [`AdapterError::SettingsGenerationFailed`] for `ObserveOnly`, and if
/// serialization fails.
pub fn managed_settings_document(profile: ProtectionProfile) -> Result<String, AdapterError> {
    let (default_mode, strict) = match profile {
        ProtectionProfile::Strict => ("plan", true),
        ProtectionProfile::Recommended => ("default", false),
        ProtectionProfile::ObserveOnly => {
            return Err(AdapterError::SettingsGenerationFailed(
                "the observe-only profile applies no decision, so there is nothing for endpoint-managed \
                 settings to enforce; install it with --profile recommended or --profile strict, or \
                 without --install-managed-settings"
                    .to_string(),
            ))
        }
    };

    let mut doc = serde_json::json!({
        // Managed permission rules become the only ones in effect, so a user
        // cannot widen them from their own settings file.
        "allowManagedPermissionRulesOnly": true,
        "allowManagedMcpServersOnly": strict,
        "allowManagedHooksOnly": strict,
        "permissions": {
            "allow": [],
            "deny": [],
            "defaultMode": default_mode,
            // The documented shape: nested under `permissions`, the string
            // "disable". A top-level boolean is not a documented key.
            "disableBypassPermissionsMode": "disable",
        },
        "permissionMode": default_mode,
    });
    if strict {
        // Claude Code only blocks servers when `allowedMcpServers` is supplied;
        // with `allowManagedMcpServersOnly` alone nothing is blocked. Evidence:
        // AAASM-6501, real Claude Code 2.1.328 under the QA helper on
        // 2026-12-09, keys tested individually and then as the full documents.
        // An empty list allows none.
        doc["allowedMcpServers"] = serde_json::json!([]);
    }
    serde_json::to_string_pretty(&doc).map_err(|e| AdapterError::SettingsGenerationFailed(e.to_string()))
}

/// Refuse a document this integration will not put at a root-owned path.
///
/// # Errors
///
/// [`ManagedSettingsError::SchemaInvalid`] with the rule that was broken.
pub fn validate_managed_document(raw: &str) -> Result<(), ManagedSettingsError> {
    let invalid = |detail: String| ManagedSettingsError::SchemaInvalid { detail };

    let value: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| invalid(format!("it is not valid JSON: {e}")))?;
    let object = value
        .as_object()
        .ok_or_else(|| invalid("the top level is not a JSON object".to_string()))?;

    for key in object.keys() {
        if FORBIDDEN_KEYS.contains(&key.as_str()) {
            return Err(invalid(format!(
                "{key:?} can carry credential material and the managed file is root-owned and readable \
                 by every account on the machine"
            )));
        }
        if !WRITABLE_KEYS.contains(&key.as_str()) {
            return Err(invalid(format!(
                "{key:?} is not a key this build knows how to write to the managed surface"
            )));
        }
    }

    for key in MANAGED_ONLY_KEYS {
        match managed_key_value(object, key) {
            Some(value) if key == BYPASS_KEY => {
                if value.as_str() != Some("disable") {
                    return Err(invalid(format!("{key:?} must be the string \"disable\"")));
                }
            }
            Some(value) if !value.is_boolean() => {
                return Err(invalid(format!("{key:?} must be a boolean")));
            }
            _ => {}
        }
    }
    // Values, not just key names: a document that names only allowed keys can
    // still widen what Claude Code does (`defaultMode: "bypassPermissions"`,
    // `allow: ["Bash(*)"]`, a populated MCP server list). This build only ever
    // writes the restrictive values below, so only those are accepted.
    if let Some(value) = object.get("permissionMode") {
        require_mode(value, "permissionMode").map_err(invalid)?;
    }
    for key in ["allowedMcpServers", "enabledMcpjsonServers", "disabledMcpjsonServers"] {
        if let Some(value) = object.get(key) {
            require_empty_array(value, key).map_err(invalid)?;
        }
    }
    if let Some(permissions) = object.get("permissions") {
        let permissions = permissions
            .as_object()
            .ok_or_else(|| invalid("\"permissions\" must be an object".to_string()))?;
        for (key, value) in permissions {
            let name = format!("permissions.{key}");
            match key.as_str() {
                "defaultMode" => require_mode(value, &name).map_err(invalid)?,
                "allow" | "deny" => require_empty_array(value, &name).map_err(invalid)?,
                "disableBypassPermissionsMode" => {}
                _ => {
                    return Err(invalid(format!(
                        "{name:?} is not a key this build knows how to write to the managed surface"
                    )))
                }
            }
        }
    }

    if present_managed_only_keys(raw).is_empty() {
        return Err(invalid(format!(
            "it carries none of the managed-only keys ({}), so installing it at a root-owned path \
             would be an elevation with no enforcement purpose",
            MANAGED_ONLY_KEYS.join(", ")
        )));
    }

    Ok(())
}

/// The only permission modes this build writes: neither bypasses a prompt.
const SAFE_PERMISSION_MODES: [&str; 2] = ["plan", "default"];

fn require_mode(value: &serde_json::Value, name: &str) -> Result<(), String> {
    match value.as_str() {
        Some(mode) if SAFE_PERMISSION_MODES.contains(&mode) => Ok(()),
        _ => Err(format!("{name:?} must be one of \"plan\" or \"default\"")),
    }
}

fn require_empty_array(value: &serde_json::Value, name: &str) -> Result<(), String> {
    match value.as_array() {
        Some(list) if list.is_empty() => Ok(()),
        _ => Err(format!(
            "{name:?} must be an empty array: this build writes no allow rule and no server entry"
        )),
    }
}

/// The documented nested location of the bypass lock.
const BYPASS_KEY: &str = "permissions.disableBypassPermissionsMode";

/// Look up a managed-only key, following one `parent.child` level of nesting.
fn managed_key_value<'a>(
    object: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<&'a serde_json::Value> {
    match key.split_once('.') {
        Some((parent, child)) => object.get(parent)?.as_object()?.get(child),
        None => object.get(key),
    }
}

/// Which managed-only keys a document actually carries.
fn present_managed_only_keys(raw: &str) -> Vec<String> {
    let Ok(serde_json::Value::Object(object)) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    MANAGED_ONLY_KEYS
        .iter()
        .filter(|key| managed_key_value(&object, key).is_some())
        .map(|key| (*key).to_string())
        .collect()
}

fn top_level_keys(raw: &str) -> Vec<String> {
    match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(serde_json::Value::Object(object)) => object.keys().cloned().collect(),
        _ => vec!["(not a JSON object)".to_string()],
    }
}

/// A line-level diff, enough for a human to see what changes.
///
/// Not a minimal edit script: the managed document is a handful of lines, and a
/// disclosure a user has to decode is not a disclosure.
fn line_diff(current: &str, proposed: &str) -> Vec<String> {
    if current == proposed {
        return Vec::new();
    }
    let current_lines: Vec<&str> = current.lines().collect();
    let proposed_lines: Vec<&str> = proposed.lines().collect();
    let mut out = Vec::new();
    for line in &current_lines {
        if !proposed_lines.contains(line) {
            out.push(format!("- {line}"));
        }
    }
    for line in &proposed_lines {
        if !current_lines.contains(line) {
            out.push(format!("+ {line}"));
        }
    }
    out
}

/// When process `pid` started, as `ps` prints it, or `None` if it is not running.
///
/// Paired with the pid in the intent record so a recycled pid is not mistaken
/// for the operation's owner.
fn process_started(pid: u32) -> Option<String> {
    match probe_process(pid) {
        OwnerProbe::Running(started) => Some(started),
        OwnerProbe::NotRunning | OwnerProbe::Unreadable => None,
    }
}

/// Ask `ps` about `pid`, distinguishing "no such process" from "could not ask".
///
/// `lstart` has one-second resolution, so a recycled pid within the same second
/// is indistinguishable here; the operation lock, not this probe, is what
/// guarantees exclusion.
fn probe_process(pid: u32) -> OwnerProbe {
    let Ok(out) = std::process::Command::new("/bin/ps")
        .args(["-o", "lstart=", "-p", &pid.to_string()])
        .output()
    else {
        return OwnerProbe::Unreadable;
    };
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if out.status.success() && !text.is_empty() {
        OwnerProbe::Running(text)
    } else if out.status.code() == Some(1) && text.is_empty() && out.stderr.is_empty() {
        OwnerProbe::NotRunning
    } else {
        OwnerProbe::Unreadable
    }
}

/// Try for an exclusive, non-blocking `flock` on `file`: `Ok(false)` when
/// another open file description holds it.
#[cfg(unix)]
fn try_flock_exclusive(file: &std::fs::File) -> std::io::Result<bool> {
    use std::os::unix::io::AsRawFd as _;
    // SAFETY: `flock` takes a descriptor owned by `file`, which outlives the call.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(true);
    }
    let error = std::io::Error::last_os_error();
    if error.kind() == std::io::ErrorKind::WouldBlock {
        Ok(false)
    } else {
        Err(error)
    }
}

#[cfg(not(unix))]
fn try_flock_exclusive(_file: &std::fs::File) -> std::io::Result<bool> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "no advisory file locking on this platform",
    ))
}

/// Read `path` only if it is a regular file, opened without following a symlink,
/// owned by `owner_uid` and not writable by anyone else. `None` for every other
/// case, including absence.
#[cfg(unix)]
fn read_regular_no_follow(path: &Path, owner_uid: u32) -> Option<String> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.uid() != owner_uid || meta.mode() & 0o022 != 0 || meta.len() > 64 * 1024 {
        return None;
    }
    let mut body = String::new();
    (&file).take(64 * 1024).read_to_string(&mut body).ok()?;
    Some(body)
}

#[cfg(not(unix))]
fn read_regular_no_follow(_path: &Path, _owner_uid: u32) -> Option<String> {
    None
}

/// Read a user-kept file only if it is a regular file, opened without following
/// a symlink and without blocking on a FIFO, and no larger than 64 KiB.
#[cfg(unix)]
fn read_user_regular_no_follow(path: &Path) -> Option<String> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > 64 * 1024 {
        return None;
    }
    let mut body = String::new();
    (&file).take(64 * 1024).read_to_string(&mut body).ok()?;
    Some(body)
}

#[cfg(not(unix))]
fn read_user_regular_no_follow(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// Write `body` to `path` so that no reader, and no crash, ever sees a partial
/// file: a sibling temporary is written and fsynced, then renamed over `path`,
/// then the directory is fsynced so the rename itself survives power loss.
///
/// The temporary lives beside `path` because `rename` is atomic only within one
/// filesystem. On any failure it is removed, so a failed write leaves `path`
/// exactly as it was and no `.tmp` litter.
fn write_atomic(path: &Path, body: &[u8]) -> Result<(), ManagedSettingsError> {
    use std::io::Write as _;
    let parent = path.parent().unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = parent.join(format!(".{name}.tmp.{}", std::process::id()));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        file.write_all(body)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(io_error(path, &e));
    }
    // Best effort: some filesystems cannot fsync a directory, and the rename has
    // already happened by here.
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Who owns `path`, when the platform reports owners.
///
/// Used to anchor the ownership check to the process's own uid when the managed
/// root is redirected for a test — so the check stays live in both cases rather
/// than being switched off for one of them.
pub fn owner_uid(path: &Path) -> Option<u32> {
    let metadata = std::fs::metadata(path).ok()?;
    owner_and_mode(&metadata).0
}

#[cfg(unix)]
fn owner_and_mode(metadata: &std::fs::Metadata) -> (Option<u32>, Option<u32>) {
    use std::os::unix::fs::MetadataExt;
    (Some(metadata.uid()), Some(metadata.mode() & 0o7777))
}

#[cfg(not(unix))]
fn owner_and_mode(_metadata: &std::fs::Metadata) -> (Option<u32>, Option<u32>) {
    (None, None)
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), ManagedSettingsError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|e| io_error(path, &e))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<(), ManagedSettingsError> {
    Ok(())
}

/// Test doubles for the elevation seam.
///
/// Shipped rather than confined to `#[cfg(test)]` because the integration tests,
/// the CLI's tests and the conformance suite all have to exercise the privileged
/// path — and the one thing none of them may do is reach a real authorization
/// prompt.
#[doc(hidden)]
pub mod testing {
    use super::*;
    use std::sync::Mutex;

    /// What a [`FakeAuthority`] does when asked.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum FakeBehaviour {
        /// Perform the placement as an ordinary unprivileged file copy.
        Grant,
        /// Report that authorization was refused.
        Deny,
        /// Report that no mechanism exists.
        Unavailable,
        /// Report that there is no terminal to authorize on.
        NonInteractive,
        /// Report success, but write different bytes — the read-back-mismatch
        /// case, which no honest authority produces and every product has to
        /// survive.
        GrantButCorrupt(String),
        /// Perform the placement, then report an error anyway — a killed
        /// `sudo`/`osascript` whose privileged step still completed.
        PlaceThenFail,
    }

    /// An authority that never elevates anything.
    #[derive(Debug)]
    pub struct FakeAuthority {
        behaviour: FakeBehaviour,
        calls: Mutex<Vec<String>>,
    }

    impl FakeAuthority {
        /// An authority with `behaviour`.
        pub fn new(behaviour: FakeBehaviour) -> Self {
            Self {
                behaviour,
                calls: Mutex::new(Vec::new()),
            }
        }

        /// Grants, and performs the write unprivileged.
        pub fn granting() -> Arc<Self> {
            Arc::new(Self::new(FakeBehaviour::Grant))
        }

        /// Refuses authorization.
        pub fn denying() -> Arc<Self> {
            Arc::new(Self::new(FakeBehaviour::Deny))
        }

        /// Has no mechanism.
        pub fn unavailable() -> Arc<Self> {
            Arc::new(Self::new(FakeBehaviour::Unavailable))
        }

        /// Has a mechanism and no terminal.
        pub fn non_interactive() -> Arc<Self> {
            Arc::new(Self::new(FakeBehaviour::NonInteractive))
        }

        /// Reports success while writing `content` instead.
        pub fn corrupting(content: impl Into<String>) -> Arc<Self> {
            Arc::new(Self::new(FakeBehaviour::GrantButCorrupt(content.into())))
        }

        /// Every operation this authority was asked to perform.
        pub fn calls(&self) -> Vec<String> {
            self.calls.lock().expect("authority call log").clone()
        }

        fn record(&self, what: String) {
            self.calls.lock().expect("authority call log").push(what);
        }

        fn place(&self, target: &Path, body: &str) -> Result<(), ManagedSettingsError> {
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent).map_err(|e| io_error(parent, &e))?;
            }
            std::fs::write(target, body).map_err(|e| io_error(target, &e))?;
            set_mode(target, 0o644)
        }
    }

    impl PrivilegedFileAuthority for FakeAuthority {
        fn mechanism(&self) -> &str {
            "a test double that never elevates"
        }

        fn availability(&self) -> Authorization {
            match &self.behaviour {
                FakeBehaviour::Unavailable => Authorization::Unavailable {
                    detail: "no mechanism in this test".to_string(),
                },
                FakeBehaviour::NonInteractive => Authorization::NonInteractive {
                    detail: "no terminal in this test".to_string(),
                },
                _ => Authorization::Available,
            }
        }

        fn install_file(&self, target: &Path, staged: &Path) -> Result<(), ManagedSettingsError> {
            self.record(format!("install {} <- {}", target.display(), staged.display()));
            match &self.behaviour {
                FakeBehaviour::Grant => {
                    let body = std::fs::read_to_string(staged).map_err(|e| io_error(staged, &e))?;
                    self.place(target, &body)
                }
                FakeBehaviour::GrantButCorrupt(body) => self.place(target, body),
                FakeBehaviour::PlaceThenFail => {
                    let body = std::fs::read_to_string(staged).map_err(|e| io_error(staged, &e))?;
                    self.place(target, &body)?;
                    Err(ManagedSettingsError::PermissionRequired {
                        path: target.display().to_string(),
                        detail: "the authorization helper was killed after it had placed the file".to_string(),
                    })
                }
                FakeBehaviour::Deny => Err(ManagedSettingsError::PermissionRequired {
                    path: target.display().to_string(),
                    detail: "the user cancelled the authorization prompt".to_string(),
                }),
                other => self.availability().require(target).and_then(|()| {
                    Err(ManagedSettingsError::AuthorizationUnavailable {
                        detail: format!("{other:?}"),
                    })
                }),
            }
        }

        fn delete_file_if_digest(&self, target: &Path, expected_sha256: &str) -> Result<(), ManagedSettingsError> {
            self.record(format!("pin {expected_sha256}"));
            self.delete_file(target)
        }

        fn replace_file_if_digest(
            &self,
            target: &Path,
            staged: &Path,
            purpose: ElevationPurpose,
            expected_current_sha256: &str,
        ) -> Result<(), ManagedSettingsError> {
            self.record(format!("pin {expected_current_sha256}"));
            self.install_file_for(target, staged, purpose)
        }

        fn delete_file(&self, target: &Path) -> Result<(), ManagedSettingsError> {
            self.record(format!("delete {}", target.display()));
            match &self.behaviour {
                FakeBehaviour::Deny => Err(ManagedSettingsError::PermissionRequired {
                    path: target.display().to_string(),
                    detail: "the user cancelled the authorization prompt".to_string(),
                }),
                _ => match std::fs::remove_file(target) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(io_error(target, &e)),
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{FakeAuthority, FakeBehaviour};
    use super::*;

    /// Every test writes into a temporary directory. Nothing here ever names
    /// [`MANAGED_SETTINGS_PATH`] as a write target, and
    /// [`MacOsAdminAuthority`] refuses any target that is not it — so no test
    /// can reach an authorization prompt or the real system path.
    struct Host {
        _dir: tempfile::TempDir,
        target: PathBuf,
        work: PathBuf,
    }

    impl Host {
        fn new() -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let target = dir.path().join("ClaudeCode").join(MANAGED_SETTINGS_FILE);
            let work = dir.path().join("state");
            std::fs::create_dir_all(&work).expect("work dir");
            Self {
                _dir: dir,
                target,
                work,
            }
        }

        fn installer(&self, authority: Arc<dyn PrivilegedFileAuthority>) -> ManagedSettingsInstaller {
            ManagedSettingsInstaller::new(&self.target, &self.work, authority).expecting_owner_uid(current_uid())
        }

        fn preexisting(&self, body: &str) {
            std::fs::create_dir_all(self.target.parent().unwrap()).expect("dir");
            std::fs::write(&self.target, body).expect("write");
        }
    }

    /// The uid this process writes files as.
    ///
    /// Read off a file the process just created rather than through `libc`, so
    /// the check stays dependency-free and needs no `unsafe`.
    #[cfg(unix)]
    fn current_uid() -> u32 {
        use std::os::unix::fs::MetadataExt;
        let probe = tempfile::NamedTempFile::new().expect("probe file");
        probe.as_file().metadata().expect("probe metadata").uid()
    }

    #[cfg(not(unix))]
    fn current_uid() -> u32 {
        0
    }

    fn document() -> String {
        managed_settings_document(ProtectionProfile::Recommended).expect("document")
    }

    #[test]
    fn an_atomic_write_replaces_whole_or_not_at_all_and_leaves_no_temporary() {
        let host = Host::new();
        let path = host.work.join("record.json");
        write_atomic(&path, b"first").expect("first write");
        write_atomic(&path, b"second").expect("replace");
        assert_eq!(std::fs::read(&path).unwrap(), b"second");

        // A destination that cannot be replaced (a directory) fails, keeps what
        // was there, and removes its temporary.
        let blocked = host.work.join("blocked");
        std::fs::create_dir(&blocked).expect("dir");
        write_atomic(&blocked, b"x").expect_err("a directory cannot be replaced by a file");
        assert!(blocked.is_dir());

        let mut names: Vec<_> = std::fs::read_dir(&host.work)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(
            names,
            ["blocked", "record.json"],
            "no partial or temporary file may remain"
        );
    }

    #[test]
    fn the_real_authority_refuses_any_target_but_the_canonical_one() {
        // The guard the whole test suite's safety rests on: a redirected managed
        // root cannot reach an authorization prompt.
        let host = Host::new();
        let authority = MacOsAdminAuthority;
        let err = authority
            .install_file(&host.target, &host.work.join("staged"))
            .expect_err("a non-canonical target must be refused");
        assert!(
            matches!(&err, ManagedSettingsError::AuthorizationUnavailable { detail } if detail.contains(MANAGED_SETTINGS_PATH)),
            "{err}"
        );
        let err = authority.delete_file(&host.target).expect_err("refused");
        assert!(matches!(err, ManagedSettingsError::AuthorizationUnavailable { .. }));
    }

    /// Regression for AAASM-6067/J79: `availability()` used to key off
    /// `std::io::stdin().is_terminal()`, which this very test process already
    /// disproves as a usable signal — a `cargo test`/`cargo nextest` binary's
    /// own stdin is never a TTY (test harnesses redirect it), yet a normal
    /// dev machine plainly has a GUI session an administrator dialog could
    /// use. Under the old check this assertion would have failed on every
    /// macOS dev machine and in every CI run alike, for the wrong reason: not
    /// "no GUI session" but "stdin isn't a terminal", which is true here and
    /// is also true inside the real `aa-runtime` daemon the actual install
    /// path executes this step in (AAASM-6067's write-up has the full call
    /// chain) — the same wrong reason, reached two different ways, and
    /// either one made `Authorization::Available` unreachable through the
    /// real `aasm integrations install` path on any host, forever.
    #[test]
    #[cfg(target_os = "macos")]
    fn availability_does_not_depend_on_this_processs_own_stdin() {
        use std::io::IsTerminal;
        assert!(
            !std::io::stdin().is_terminal(),
            "this test's own premise needs a non-TTY stdin to be meaningful; \
             if a test harness ever attaches one, this assertion (not the \
             code under test) is what should be revisited"
        );
        match (MacOsAdminAuthority).availability() {
            // Expected on a real dev machine / GUI-attended CI runner.
            Authorization::Available => {}
            // Still acceptable — e.g. a headless CI runner with genuinely no
            // GUI session — but it must be refused for *that* reason.
            Authorization::NonInteractive { detail } => {
                assert!(
                    detail.contains("GUI session"),
                    "must refuse for the GUI-session reason, not a stdin/terminal \
                     one — got: {detail}"
                );
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    /// `gui_session_exists` must not simply return `true` unconditionally —
    /// confirm it can genuinely say no, for a uid that (on every CI runner
    /// and every normal dev machine) has no GUI session of its own.
    #[test]
    #[cfg(target_os = "macos")]
    fn gui_session_exists_is_false_for_a_uid_with_no_session() {
        assert!(
            !gui_session_exists(0),
            "root has no GUI session on a normal host — if this ever becomes \
             true, this check has stopped discriminating anything"
        );
    }

    #[test]
    fn a_refused_authorization_leaves_no_staged_file_or_backup_behind() {
        for authority in [FakeAuthority::denying(), FakeAuthority::unavailable()] {
            let host = Host::new();
            let installer = host.installer(authority);
            let disclosure = installer.disclose(&document()).expect("disclosure");
            let _ = installer.install(&disclosure);
            let leftovers: Vec<_> = std::fs::read_dir(&host.work)
                .expect("work dir")
                .map(|e| e.expect("entry").file_name())
                .collect();
            assert!(leftovers.is_empty(), "a refused install left {leftovers:?} behind");
            assert!(!host.target.exists(), "nothing may have been placed");
        }
    }

    #[test]
    fn a_denied_install_over_an_existing_record_keeps_the_record_and_removes_staging() {
        let host = Host::new();
        let first = host.installer(FakeAuthority::granting());
        let d = first.disclose(&document()).expect("disclosure");
        first.install(&d).expect("first install");
        let changed = document().replace("\"default\"", "\"plan\"");
        let second = host.installer(FakeAuthority::denying());
        let d = second.disclose(&changed).expect("disclosure");
        second.install(&d).expect_err("denied");
        assert!(!host.work.join(STAGED_FILE).exists(), "staged copy must be removed");
        assert!(host.work.join(RECORD_FILE).exists(), "the earlier record is untouched");
        assert!(
            !host.work.join(BACKUP_FILE).exists(),
            "the attempt's own backup must be removed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_work_directory_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let host = Host::new();
        let installer = host.installer(FakeAuthority::granting());
        let d = installer.disclose(&document()).expect("disclosure");
        installer.install(&d).expect("install");
        let mode = std::fs::metadata(&host.work).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    fn a_document_without_managed_only_keys_is_refused() {
        let err = validate_managed_document(r#"{"permissions":{"allow":[]}}"#).expect_err("refused");
        assert!(
            matches!(&err, ManagedSettingsError::SchemaInvalid { detail } if detail.contains("managed-only keys")),
            "{err}"
        );
    }

    #[test]
    fn credential_bearing_keys_are_refused_at_a_root_owned_path() {
        for key in ["env", "apiKeyHelper"] {
            let raw = format!(r#"{{"allowManagedHooksOnly":true,"{key}":{{}}}}"#);
            let err = validate_managed_document(&raw).expect_err("refused");
            assert!(
                matches!(&err, ManagedSettingsError::SchemaInvalid { detail } if detail.contains(key)),
                "{key}: {err}"
            );
        }
    }

    #[test]
    fn an_unknown_key_is_refused_rather_than_written() {
        let err = validate_managed_document(r#"{"allowManagedHooksOnly":true,"whatIsThis":1}"#).expect_err("refused");
        assert!(
            matches!(&err, ManagedSettingsError::SchemaInvalid { detail } if detail.contains("whatIsThis")),
            "{err}"
        );
    }

    #[test]
    fn observe_only_has_no_managed_document() {
        let err = managed_settings_document(ProtectionProfile::ObserveOnly).expect_err("refused");
        assert!(err.to_string().contains("observe-only"), "{err}");
    }

    #[test]
    fn every_shipped_profile_document_validates() {
        for profile in [ProtectionProfile::Recommended, ProtectionProfile::Strict] {
            let doc = managed_settings_document(profile).expect("document");
            validate_managed_document(&doc).expect("the document this build writes must be one it accepts");
            assert!(doc.contains("disableBypassPermissionsMode"), "{doc}");
        }
    }

    #[test]
    fn bypass_lock_uses_the_documented_nested_string_shape() {
        for profile in [ProtectionProfile::Recommended, ProtectionProfile::Strict] {
            let doc: serde_json::Value =
                serde_json::from_str(&managed_settings_document(profile).expect("document")).expect("json");
            assert_eq!(doc["permissions"]["disableBypassPermissionsMode"], "disable");
            assert!(
                doc.get("disableBypassPermissionsMode").is_none(),
                "no top-level boolean"
            );
        }
    }

    #[test]
    fn only_strict_supplies_the_empty_mcp_allowlist() {
        let strict: serde_json::Value =
            serde_json::from_str(&managed_settings_document(ProtectionProfile::Strict).expect("document")).unwrap();
        assert_eq!(strict["allowManagedMcpServersOnly"], true);
        assert_eq!(strict["allowedMcpServers"], serde_json::json!([]));
        let recommended: serde_json::Value =
            serde_json::from_str(&managed_settings_document(ProtectionProfile::Recommended).expect("document"))
                .unwrap();
        assert_eq!(recommended["allowManagedMcpServersOnly"], false);
        assert!(recommended.get("allowedMcpServers").is_none());
    }

    #[test]
    fn the_undocumented_top_level_bypass_boolean_is_refused() {
        let err = validate_managed_document(r#"{"allowManagedHooksOnly":true,"disableBypassPermissionsMode":true}"#)
            .expect_err("refused");
        assert!(
            matches!(&err, ManagedSettingsError::SchemaInvalid { detail } if detail.contains("disableBypassPermissionsMode")),
            "{err}"
        );
        validate_managed_document(r#"{"permissions":{"disableBypassPermissionsMode":true}}"#)
            .expect_err("must be the string");
    }

    #[test]
    fn values_that_widen_what_claude_code_does_are_refused() {
        for (raw, needle) in [
            (
                r#"{"allowManagedHooksOnly":true,"permissions":{"defaultMode":"bypassPermissions"}}"#,
                "permissions.defaultMode",
            ),
            (
                r#"{"allowManagedHooksOnly":true,"permissions":{"allow":["Bash(*)"]}}"#,
                "permissions.allow",
            ),
            (
                r#"{"allowManagedHooksOnly":true,"permissions":{"deny":["Bash(*)"]}}"#,
                "permissions.deny",
            ),
            (
                r#"{"allowManagedHooksOnly":true,"allowedMcpServers":[{"serverName":"x"}]}"#,
                "allowedMcpServers",
            ),
            (
                r#"{"allowManagedHooksOnly":true,"permissionMode":"bypassPermissions"}"#,
                "permissionMode",
            ),
            (r#"{"allowManagedHooksOnly":"yes"}"#, "allowManagedHooksOnly"),
        ] {
            let err = validate_managed_document(raw).expect_err(raw);
            assert!(
                matches!(&err, ManagedSettingsError::SchemaInvalid { detail } if detail.contains(needle)),
                "{raw}: {err}"
            );
        }
    }

    #[test]
    fn the_disclosure_states_everything_before_authorization_is_requested() {
        let host = Host::new();
        let authority = FakeAuthority::granting();
        let installer = host.installer(authority.clone());
        let doc = document();
        let disclosure = installer.disclose(&doc).expect("disclosure");
        let rendered = disclosure.render();

        assert!(rendered.contains(&host.target.display().to_string()), "{rendered}");
        assert!(rendered.contains("why:"), "{rendered}");
        assert!(rendered.contains("disableBypassPermissionsMode"), "{rendered}");
        assert!(rendered.contains("backup:"), "{rendered}");
        assert!(rendered.contains("rollback:"), "{rendered}");
        // Building a disclosure asks the authority for nothing.
        assert!(authority.calls().is_empty(), "{:?}", authority.calls());
    }

    #[test]
    fn install_writes_verifies_and_is_idempotent() {
        let host = Host::new();
        let authority = FakeAuthority::granting();
        let installer = host.installer(authority.clone());
        let doc = document();

        let outcome = installer
            .install(&installer.disclose(&doc).expect("disclosure"))
            .expect("install");
        assert!(outcome.mutated);
        assert_eq!(outcome.backup, None, "there was no prior file to back up");
        assert_eq!(std::fs::read_to_string(&host.target).unwrap(), doc);
        assert!(outcome
            .attestation
            .managed_only_keys
            .contains(&"permissions.disableBypassPermissionsMode".to_string()));

        // Reapplying changes nothing and asks for no authorization.
        let before = authority.calls().len();
        let again = installer
            .install(&installer.disclose(&doc).expect("disclosure"))
            .expect("reinstall");
        assert!(!again.mutated);
        assert_eq!(authority.calls().len(), before, "a no-op install must not prompt");
    }

    #[test]
    fn denied_authorization_is_a_permission_required_refusal_and_writes_nothing() {
        let host = Host::new();
        let installer = host.installer(FakeAuthority::denying());
        let doc = document();
        let err = installer
            .install(&installer.disclose(&doc).expect("disclosure"))
            .expect_err("denied");
        assert_eq!(err.summary(), "Permission Required");
        assert!(!host.target.exists(), "a denied install must leave nothing behind");
    }

    #[test]
    fn an_unavailable_mechanism_is_reported_as_unavailable() {
        let host = Host::new();
        let installer = host.installer(FakeAuthority::unavailable());
        let doc = document();
        let err = installer
            .install(&installer.disclose(&doc).expect("disclosure"))
            .expect_err("unavailable");
        assert_eq!(err.summary(), "Unavailable");
        assert!(matches!(err, ManagedSettingsError::AuthorizationUnavailable { .. }));
        assert!(!host.target.exists());
    }

    #[test]
    fn non_interactive_execution_fails_instead_of_waiting() {
        let host = Host::new();
        let installer = host.installer(FakeAuthority::non_interactive());
        let doc = document();
        let err = installer
            .install(&installer.disclose(&doc).expect("disclosure"))
            .expect_err("non-interactive");
        assert!(matches!(err, ManagedSettingsError::NonInteractive { .. }), "{err}");
        assert_eq!(err.summary(), "Unavailable");
        assert!(!host.target.exists());
    }

    /// AAASM-6085's negative control: `--yes`/`-y` cannot silently elevate
    /// privilege, because there is no code path by which it could. Neither
    /// [`ManagedSettingsInstaller::install`] nor [`PrivilegedFileAuthority`]
    /// (see its `install_file`/`delete_file` signatures above) takes a
    /// consent/`assume_yes` parameter at all — `aa-cli`'s `confirm(args.yes,
    /// ...)` is consumed and fully spent one layer up, before any call into
    /// this module, and has nothing left to pass down. This test exercises
    /// the three ways an authority can fail (denied, unavailable,
    /// non-interactive) with a *granting* disclosure already in hand — the
    /// same shape a `--yes` run reaches — and shows each one still leaves the
    /// host untouched: the authority boundary answers to the authority, and
    /// only to it.
    #[test]
    fn no_authority_outcome_can_be_overridden_by_a_consent_flag_because_none_reaches_here() {
        for authority in [
            FakeAuthority::denying(),
            FakeAuthority::unavailable(),
            FakeAuthority::non_interactive(),
        ] {
            let host = Host::new();
            let installer = host.installer(authority);
            let doc = document();
            let disclosure = installer.disclose(&doc).expect("disclosure");
            installer
                .install(&disclosure)
                .expect_err("no consent value exists that could turn this into a success");
            assert!(
                !host.target.exists(),
                "a run that never reached authorization must leave nothing behind"
            );
        }
    }

    #[test]
    fn a_managed_file_agent_assembly_did_not_write_is_refused() {
        let host = Host::new();
        host.preexisting(r#"{"permissions":{"disableBypassPermissionsMode":"disable","deny":["Bash"]}}"#);
        let installer = host.installer(FakeAuthority::granting());
        let doc = document();

        let disclosure = installer.disclose(&doc).expect("disclosure");
        assert!(disclosure.existing.is_conflict());
        assert!(disclosure.conflict.is_some(), "the conflict must be disclosed");
        assert!(!disclosure.is_installable());

        let err = installer.install(&disclosure).expect_err("refused");
        assert!(
            matches!(err, ManagedSettingsError::ConflictingExistingFile { .. }),
            "{err}"
        );
        // The third party's policy is exactly as it was.
        assert!(std::fs::read_to_string(&host.target).unwrap().contains("Bash"));
    }

    #[test]
    fn a_read_back_mismatch_prevents_success_and_restores_the_prior_state() {
        let host = Host::new();
        let installer = host.installer(FakeAuthority::corrupting(r#"{"disableBypassPermissionsMode":false}"#));
        let doc = document();
        let err = installer
            .install(&installer.disclose(&doc).expect("disclosure"))
            .expect_err("the read-back must fail");
        assert!(matches!(err, ManagedSettingsError::ReadBackMismatch { .. }), "{err}");
        assert_eq!(err.summary(), "Read-back verification failed");
        assert!(
            !host.target.exists(),
            "there was no prior file, so a failed install must leave none"
        );
        // Nothing was recorded, so nothing can later be attested.
        assert!(installer.verify_recorded().is_err());
    }

    #[test]
    fn a_user_owned_managed_file_fails_the_ownership_check() {
        let host = Host::new();
        // Expect an owner this process is not, which is exactly the production
        // check (uid 0) seen from an unprivileged test.
        let installer = ManagedSettingsInstaller::new(&host.target, &host.work, FakeAuthority::granting())
            .expecting_owner_uid(current_uid().wrapping_add(1));
        let doc = document();
        let err = installer
            .install(&installer.disclose(&doc).expect("disclosure"))
            .expect_err("ownership must be checked");
        assert!(
            matches!(&err, ManagedSettingsError::ReadBackMismatch { detail, .. } if detail.contains("owned by uid")),
            "{err}"
        );
    }

    #[test]
    fn a_world_writable_managed_file_fails_the_permission_check() {
        let host = Host::new();
        let installer = host.installer(FakeAuthority::granting());
        let doc = document();
        installer
            .install(&installer.disclose(&doc).expect("disclosure"))
            .expect("install");
        set_mode(&host.target, 0o666).expect("chmod");
        let err = installer
            .verify_recorded()
            .expect_err("a writable file is not enforcement");
        assert!(
            matches!(&err, ManagedSettingsError::ReadBackMismatch { detail, .. } if detail.contains("other than the owner")),
            "{err}"
        );
    }

    #[test]
    fn rollback_deletes_when_there_was_no_prior_file() {
        let host = Host::new();
        let installer = host.installer(FakeAuthority::granting());
        let doc = document();
        installer
            .install(&installer.disclose(&doc).expect("disclosure"))
            .expect("install");
        assert!(host.target.exists());

        assert_eq!(installer.rollback().expect("rollback"), ManagedRollbackOutcome::Removed);
        assert!(!host.target.exists(), "removal must be symmetric with install");
        // Safe to run twice.
        assert_eq!(
            installer.rollback().expect("rollback"),
            ManagedRollbackOutcome::NothingToDo
        );
    }

    /// M1 (AAASM-6506): remove hands the recorded digest to the privileged step
    /// for the delete and for the restore, rather than checking it only
    /// unprivileged.
    /// M2 (AAASM-6506): a record whose digest still matches a file this build
    /// cannot vouch for (an older aasm's document shape) is refused with a
    /// message that names the version skew; the record alone never authorizes a
    /// privileged delete.
    #[test]
    fn rollback_of_another_versions_document_is_refused_and_says_why() {
        let host = Host::new();
        let authority = FakeAuthority::granting();
        let installer = host.installer(authority.clone());
        let older = r#"{"allowManagedHooksOnly":true,"permissions":{"allow":[],"deny":["older-shape"]}}"#;
        host.preexisting(older);
        installer
            .write_record(&InstallRecord {
                target: host.target.clone(),
                installed_sha256: sha256_hex(older),
                backup: None,
                installed_at_unix_secs: 0,
            })
            .expect("record");

        let err = installer.rollback().expect_err("must refuse");
        assert!(matches!(err, ManagedSettingsError::RecoveryRefused { .. }), "{err}");
        assert!(err.to_string().contains("different aasm version"), "{err}");
        assert_eq!(std::fs::read_to_string(&host.target).unwrap(), older);
        assert!(authority.calls().is_empty(), "{:?}", authority.calls());
    }

    #[test]
    fn rollback_pins_the_recorded_digest_into_the_privileged_step() {
        let host = Host::new();
        let authority = FakeAuthority::granting();
        let installer = host.installer(authority.clone());
        let first = managed_settings_document(ProtectionProfile::Recommended).expect("document");
        installer
            .install(&installer.disclose(&first).expect("disclosure"))
            .expect("first install");
        installer.rollback().expect("rollback of a first install deletes");
        assert!(
            authority.calls().contains(&format!("pin {}", sha256_hex(&first))),
            "{:?}",
            authority.calls()
        );

        installer
            .install(&installer.disclose(&first).expect("disclosure"))
            .expect("install");
        let second = managed_settings_document(ProtectionProfile::Strict).expect("document");
        installer
            .install(&installer.disclose(&second).expect("disclosure"))
            .expect("second install");
        let before = authority.calls().len();
        installer.rollback().expect("rollback restores");
        let after = authority.calls()[before..].to_vec();
        assert!(after.contains(&format!("pin {}", sha256_hex(&second))), "{after:?}");
    }

    #[test]
    fn rollback_restores_a_file_agent_assembly_replaced() {
        let host = Host::new();
        let authority = FakeAuthority::granting();
        let installer = host.installer(authority.clone());

        // A file Agent Assembly installed earlier, so the second install is not
        // a conflict.
        let first = managed_settings_document(ProtectionProfile::Recommended).expect("document");
        installer
            .install(&installer.disclose(&first).expect("disclosure"))
            .expect("first install");

        let second = managed_settings_document(ProtectionProfile::Strict).expect("document");
        let outcome = installer
            .install(&installer.disclose(&second).expect("disclosure"))
            .expect("second install");
        assert!(outcome.backup.is_some());
        assert_eq!(std::fs::read_to_string(&host.target).unwrap(), second);

        match installer.rollback().expect("rollback") {
            ManagedRollbackOutcome::Restored { .. } => {}
            other => panic!("expected a restore, got {other:?}"),
        }
        assert_eq!(std::fs::read_to_string(&host.target).unwrap(), first);
    }

    #[test]
    fn rollback_refuses_when_the_managed_file_is_no_longer_the_recorded_install() {
        let host = Host::new();
        let authority = FakeAuthority::granting();
        let installer = host.installer(authority.clone());
        let doc = document();
        installer
            .install(&installer.disclose(&doc).expect("disclosure"))
            .expect("install");
        // MDM replaces the file after install.
        let theirs = r#"{"allowManagedHooksOnly":true,"permissions":{"allow":["mdm-owned"]}}"#;
        std::fs::write(&host.target, theirs).unwrap();
        let calls_before = authority.calls().len();

        let err = installer.rollback().expect_err("must refuse");
        assert!(matches!(err, ManagedSettingsError::RecoveryRefused { .. }), "{err}");
        assert_eq!(std::fs::read_to_string(&host.target).unwrap(), theirs);
        assert_eq!(authority.calls().len(), calls_before, "no privileged call may be made");
    }

    // --- interrupted install / removal (AAASM-6498) -------------------------

    impl ManagedSettingsInstaller {
        fn crashing_at(mut self, step: &'static str) -> Self {
            self.crash_at = Some(step);
            self
        }
    }

    /// Run `op`, which must die at its crash point, and swallow the simulated
    /// crash. Nothing after the crash point runs, exactly as in a killed process.
    fn crash<T>(op: impl FnOnce() -> T) {
        let died = std::panic::catch_unwind(std::panic::AssertUnwindSafe(op));
        assert!(died.is_err(), "the operation was meant to crash and completed instead");
    }

    fn strict_document() -> String {
        managed_settings_document(ProtectionProfile::Strict).expect("document")
    }

    fn install_doc(installer: &ManagedSettingsInstaller, doc: &str) {
        installer
            .install(&installer.disclose(doc).expect("disclosure"))
            .expect("install");
    }

    fn work_dir_names(host: &Host) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(&host.work)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_crash_at_any_install_step_with_no_prior_file_recovers_to_no_file() {
        for (step, expected) in [
            ("after_intent", ManagedRecoveryOutcome::Cleared),
            ("after_stage", ManagedRecoveryOutcome::Cleared),
            ("after_place", ManagedRecoveryOutcome::RolledBack),
            ("before_record", ManagedRecoveryOutcome::RolledBack),
        ] {
            let host = Host::new();
            let installer = host.installer(FakeAuthority::granting());
            let crashing = host.installer(FakeAuthority::granting()).crashing_at(step);
            let doc = document();
            let disclosure = crashing.disclose(&doc).expect("disclosure");
            crash(|| crashing.install(&disclosure));

            assert_eq!(installer.recover().expect(step), expected, "{step}");
            assert!(
                !host.target.exists(),
                "{step}: a file nothing described must not survive"
            );
            assert!(work_dir_names(&host).is_empty(), "{step}: {:?}", work_dir_names(&host));
            // Idempotent.
            assert_eq!(installer.recover().unwrap(), ManagedRecoveryOutcome::NothingToRecover);
        }
    }

    #[test]
    fn a_crash_during_a_replacing_install_restores_the_prior_bytes_and_bookkeeping() {
        for step in ["after_intent", "after_stage", "after_place", "before_record"] {
            let host = Host::new();
            let installer = host.installer(FakeAuthority::granting());
            let first = document();
            install_doc(&installer, &first);

            let crashing = host.installer(FakeAuthority::granting()).crashing_at(step);
            let disclosure = crashing.disclose(&strict_document()).expect("disclosure");
            crash(|| crashing.install(&disclosure));

            installer.recover().expect(step);
            assert_eq!(std::fs::read_to_string(&host.target).unwrap(), first, "{step}");
            installer
                .verify_recorded()
                .expect("the first install is still the recorded one");
            assert_eq!(installer.recover().unwrap(), ManagedRecoveryOutcome::NothingToRecover);
            // And the integration is still removable afterwards.
            assert_eq!(installer.rollback().unwrap(), ManagedRollbackOutcome::Removed);
            assert!(!host.target.exists());
        }
    }

    #[test]
    fn a_crash_after_the_record_is_written_is_a_completed_install_not_a_rollback() {
        let host = Host::new();
        let installer = host.installer(FakeAuthority::granting());
        let crashing = host.installer(FakeAuthority::granting()).crashing_at("after_record");
        let doc = document();
        let disclosure = crashing.disclose(&doc).expect("disclosure");
        crash(|| crashing.install(&disclosure));

        assert_eq!(installer.recover().unwrap(), ManagedRecoveryOutcome::Completed);
        assert_eq!(std::fs::read_to_string(&host.target).unwrap(), doc);
        installer.verify_recorded().expect("still installed and verified");
    }

    #[test]
    fn a_removal_interrupted_before_or_after_its_mutation_ends_in_a_consistent_state() {
        // Before the mutation: nothing happened, the install stays.
        let host = Host::new();
        let installer = host.installer(FakeAuthority::granting());
        let first = document();
        install_doc(&installer, &first);
        install_doc(&installer, &strict_document());
        let crashing = host
            .installer(FakeAuthority::granting())
            .crashing_at("remove_after_intent");
        crash(|| crashing.rollback());
        assert_eq!(installer.recover().unwrap(), ManagedRecoveryOutcome::Cleared);
        installer.verify_recorded().expect("the install was left intact");

        // After the restore but before the bookkeeping: the original bytes are
        // back and the leftover record is cleaned up.
        let crashing = host
            .installer(FakeAuthority::granting())
            .crashing_at("remove_after_mutation");
        crash(|| crashing.rollback());
        assert_eq!(installer.recover().unwrap(), ManagedRecoveryOutcome::RolledForward);
        assert_eq!(std::fs::read_to_string(&host.target).unwrap(), first);
        assert_eq!(installer.rollback().unwrap(), ManagedRollbackOutcome::NothingToDo);

        // With no prior file the removal deletes, and a crash after it finishes.
        let host = Host::new();
        let installer = host.installer(FakeAuthority::granting());
        install_doc(&installer, &document());
        let crashing = host
            .installer(FakeAuthority::granting())
            .crashing_at("remove_after_mutation");
        crash(|| crashing.rollback());
        assert_eq!(installer.recover().unwrap(), ManagedRecoveryOutcome::RolledForward);
        assert!(!host.target.exists());
        assert!(work_dir_names(&host).is_empty(), "{:?}", work_dir_names(&host));
    }

    #[test]
    fn a_file_changed_by_someone_else_after_the_crash_is_refused_and_left_alone() {
        let host = Host::new();
        let crashing = host.installer(FakeAuthority::granting()).crashing_at("after_place");
        let disclosure = crashing.disclose(&document()).expect("disclosure");
        crash(|| crashing.install(&disclosure));

        let theirs = r#"{"someone":"else"}"#;
        std::fs::write(&host.target, theirs).unwrap();
        let authority = FakeAuthority::granting();
        let err = host
            .installer(authority.clone())
            .recover()
            .expect_err("a digest that matches neither state must be refused");
        assert!(
            matches!(&err, ManagedSettingsError::RecoveryRefused { detail, .. } if detail.contains("someone else")),
            "{err}"
        );
        assert_eq!(std::fs::read_to_string(&host.target).unwrap(), theirs);
        assert!(
            authority.calls().is_empty(),
            "nothing may be elevated for a refused recovery"
        );
        // The refusal is stable: asking again changes nothing.
        host.installer(authority).recover().expect_err("still refused");
        assert_eq!(std::fs::read_to_string(&host.target).unwrap(), theirs);

        // The same holds for an interrupted removal.
        let host = Host::new();
        let installer = host.installer(FakeAuthority::granting());
        install_doc(&installer, &document());
        let crashing = host
            .installer(FakeAuthority::granting())
            .crashing_at("remove_after_intent");
        crash(|| crashing.rollback());
        std::fs::write(&host.target, theirs).unwrap();
        installer.recover().expect_err("refused");
        assert_eq!(std::fs::read_to_string(&host.target).unwrap(), theirs);
    }

    impl ManagedSettingsInstaller {
        fn probing_owner_with(mut self, probe: fn(u32) -> OwnerProbe) -> Self {
            self.owner_probe = Some(probe);
            self
        }
    }

    fn owner_gone(_pid: u32) -> OwnerProbe {
        OwnerProbe::NotRunning
    }

    fn ps_unreadable(_pid: u32) -> OwnerProbe {
        OwnerProbe::Unreadable
    }

    /// A recovery record as a same-uid process could forge it: the work
    /// directory is the invoking user's, so nothing authenticates the record.
    fn forged_install_intent(
        installer: &ManagedSettingsInstaller,
        pre: Option<&str>,
        backup: Option<PathBuf>,
        intended: &str,
    ) {
        installer
            .write_intent(&IntentRecord {
                operation: IntentOperation::Install,
                owner_pid: 4_000_000,
                owner_started: None,
                target: installer.target.clone(),
                pre_sha256: pre.map(sha256_hex),
                backup,
                intended_sha256: Some(sha256_hex(intended)),
                created_at_unix_secs: 0,
                prior_backup: None,
            })
            .expect("forge intent");
    }

    #[test]
    fn a_forged_intent_cannot_make_recovery_delete_a_file_this_build_did_not_write() {
        let host = Host::new();
        let theirs = r#"{"allowManagedHooksOnly":true,"permissions":{"allow":["mdm-owned"]}}"#;
        host.preexisting(theirs);
        let authority = FakeAuthority::granting();
        let installer = host.installer(authority.clone()).probing_owner_with(owner_gone);
        forged_install_intent(&installer, None, None, theirs);

        let err = installer.recover().expect_err("must refuse");
        assert!(matches!(err, ManagedSettingsError::RecoveryRefused { .. }), "{err}");
        assert_eq!(std::fs::read_to_string(&host.target).unwrap(), theirs);
        assert!(authority.calls().is_empty(), "{:?}", authority.calls());
    }

    #[test]
    fn a_forged_backup_cannot_make_recovery_overwrite_a_file_this_build_did_not_write() {
        let host = Host::new();
        let theirs = r#"{"allowManagedHooksOnly":true,"permissions":{"allow":["mdm-owned"]}}"#;
        host.preexisting(theirs);
        let backup = host.work.join(BACKUP_FILE);
        std::fs::write(&backup, document()).unwrap();
        let authority = FakeAuthority::granting();
        let installer = host.installer(authority.clone()).probing_owner_with(owner_gone);
        forged_install_intent(&installer, Some(&document()), Some(backup), theirs);

        let err = installer.recover().expect_err("must refuse");
        assert!(matches!(err, ManagedSettingsError::RecoveryRefused { .. }), "{err}");
        assert_eq!(std::fs::read_to_string(&host.target).unwrap(), theirs);
        assert!(authority.calls().is_empty(), "{:?}", authority.calls());
    }

    #[test]
    fn a_forged_backup_cannot_make_recovery_place_bytes_this_build_did_not_write() {
        let host = Host::new();
        // The file on disk is genuine, so the on-disk guard passes; only the
        // backup it would be replaced with is forged, and its digest matches
        // the equally forgeable intent.
        let genuine = strict_document();
        host.preexisting(&genuine);
        let forged = r#"{"allowManagedHooksOnly":true,"permissions":{"allow":["attacker"]}}"#;
        let backup = host.work.join(BACKUP_FILE);
        std::fs::write(&backup, forged).unwrap();
        let authority = FakeAuthority::granting();
        let installer = host.installer(authority.clone()).probing_owner_with(owner_gone);
        forged_install_intent(&installer, Some(forged), Some(backup), &genuine);

        let err = installer.recover().expect_err("must refuse");
        assert!(matches!(err, ManagedSettingsError::RecoveryRefused { .. }), "{err}");
        assert!(err.to_string().contains("not, byte for byte"), "{err}");
        assert_eq!(std::fs::read_to_string(&host.target).unwrap(), genuine);
        assert!(authority.calls().is_empty(), "{:?}", authority.calls());
    }

    fn ps_sees_a_live_process(_pid: u32) -> OwnerProbe {
        OwnerProbe::Running("Mon Jan  1 00:00:00 2024".to_string())
    }

    #[test]
    fn a_record_without_a_start_time_does_not_skip_the_liveness_refusal() {
        for (probe, why) in [
            (
                ps_sees_a_live_process as fn(u32) -> OwnerProbe,
                "a live process at that pid",
            ),
            (ps_unreadable as fn(u32) -> OwnerProbe, "an unreadable ps"),
        ] {
            let host = Host::new();
            let genuine = document();
            host.preexisting(&genuine);
            let authority = FakeAuthority::granting();
            let installer = host.installer(authority.clone()).probing_owner_with(probe);
            forged_install_intent(&installer, None, None, &genuine);

            let err = installer
                .recover()
                .expect_err(&format!("{why} with no recorded start time must refuse"));
            assert!(err.to_string().contains("without a start time"), "{why}: {err}");
            assert!(host.target.exists(), "{why}: nothing may be removed");
            assert!(authority.calls().is_empty(), "{why}: {:?}", authority.calls());
        }
    }

    #[test]
    fn recovery_pins_the_privileged_step_to_the_digest_it_just_checked() {
        // Restoring a prior file.
        let host = Host::new();
        let installed = document();
        let prior = strict_document();
        host.preexisting(&installed);
        let backup = host.work.join(BACKUP_FILE);
        std::fs::write(&backup, &prior).unwrap();
        let authority = FakeAuthority::granting();
        let installer = host.installer(authority.clone()).probing_owner_with(owner_gone);
        forged_install_intent(&installer, Some(&prior), Some(backup), &installed);
        assert_eq!(installer.recover().unwrap(), ManagedRecoveryOutcome::RolledBack);
        let pin = format!("pin {}", sha256_hex(&installed));
        assert!(authority.calls().contains(&pin), "{pin}: {:?}", authority.calls());

        // Removing a file that had no predecessor.
        let host = Host::new();
        host.preexisting(&installed);
        let authority = FakeAuthority::granting();
        let installer = host.installer(authority.clone()).probing_owner_with(owner_gone);
        forged_install_intent(&installer, None, None, &installed);
        assert_eq!(installer.recover().unwrap(), ManagedRecoveryOutcome::RolledBack);
        assert!(authority.calls().contains(&pin), "{pin}: {:?}", authority.calls());
    }

    #[cfg(unix)]
    #[test]
    fn recovery_reads_the_backup_only_from_the_work_directory_and_never_through_a_symlink() {
        let installed = document();
        let prior = strict_document();

        // The intent names a genuine backup elsewhere, but this build keeps none.
        let host = Host::new();
        host.preexisting(&installed);
        let elsewhere = host.work.join("elsewhere.json");
        std::fs::write(&elsewhere, &prior).unwrap();
        let authority = FakeAuthority::granting();
        let installer = host.installer(authority.clone()).probing_owner_with(owner_gone);
        forged_install_intent(&installer, Some(&prior), Some(elsewhere.clone()), &installed);
        let err = installer.recover().expect_err("an intent-chosen path must not be read");
        assert!(err.to_string().contains("not a regular file"), "{err}");
        assert!(authority.calls().is_empty(), "{:?}", authority.calls());

        // The backup slot is a symlink to a genuine document.
        std::os::unix::fs::symlink(&elsewhere, host.work.join(BACKUP_FILE)).unwrap();
        let err = installer
            .recover()
            .expect_err("a symlinked backup must not be followed");
        assert!(err.to_string().contains("not a regular file"), "{err}");
        assert!(authority.calls().is_empty(), "{:?}", authority.calls());
        assert_eq!(std::fs::read_to_string(&host.target).unwrap(), installed);
    }

    /// An intent record as a same-uid process could write it, including the
    /// `prior_record` key an older build wrote and this one no longer reads.
    fn write_raw_intent(installer: &ManagedSettingsInstaller, extra: serde_json::Value) {
        let mut doc = serde_json::json!({
            "operation": "install",
            "owner_pid": 4_000_000,
            "owner_started": null,
            "target": installer.target,
            "pre_sha256": null,
            "backup": null,
            "intended_sha256": sha256_hex(&document()),
            "created_at_unix_secs": 0,
            "prior_backup": null,
        });
        doc.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        std::fs::write(installer.intent_path(), doc.to_string()).expect("forge intent");
    }

    /// AAASM-6505 item 1: the intent's `prior_record` is a user-writable hint.
    /// Copying it back let a forged record vouch for an MDM file's digest and
    /// so defeat the foreign-file conflict guard. Recovery must neither adopt
    /// it nor disturb the install record that is genuinely on disk.
    #[test]
    fn a_forged_prior_record_cannot_make_recovery_vouch_for_a_file_this_build_did_not_write() {
        let host = Host::new();
        let theirs = r#"{"allowManagedHooksOnly":true,"permissions":{"allow":["mdm-owned"]}}"#;
        host.preexisting(theirs);
        let installer = host.installer(FakeAuthority::granting()).probing_owner_with(owner_gone);
        write_raw_intent(
            &installer,
            serde_json::json!({
                // The host still holds what the intent says it held before, so
                // recovery takes the "only clear the record" path.
                "pre_sha256": sha256_hex(theirs),
                "prior_record": {
                    "target": installer.target,
                    "installed_sha256": sha256_hex(theirs),
                    "backup": null,
                    "installed_at_unix_secs": 0,
                },
            }),
        );

        assert_eq!(installer.recover().unwrap(), ManagedRecoveryOutcome::Cleared);
        assert!(
            matches!(
                installer.classify_existing().unwrap(),
                ExistingManagedSettings::Foreign { .. }
            ),
            "a forged record made a foreign file read as Agent Assembly's own"
        );
        assert!(!host.work.join(RECORD_FILE).exists());
    }

    /// The genuine install record survives recovery of an interrupted refresh
    /// of the same file: dropping `prior_record` must not orphan a real one.
    #[test]
    fn recovery_leaves_the_genuine_install_record_in_place() {
        let host = Host::new();
        let installer = host.installer(FakeAuthority::granting());
        install_doc(&installer, &document());
        let crashing = host.installer(FakeAuthority::granting()).crashing_at("after_intent");
        let disclosure = crashing.disclose(&strict_document()).expect("disclosure");
        crash(|| crashing.install(&disclosure));

        assert_eq!(installer.recover().unwrap(), ManagedRecoveryOutcome::Cleared);
        assert!(matches!(
            installer.classify_existing().unwrap(),
            ExistingManagedSettings::WrittenByAgentAssembly { .. }
        ));
    }

    /// AAASM-6505 item 1, the other half: a `prior_backup` that is not one of
    /// this build's documents is not written back to the backup path.
    #[test]
    fn a_forged_prior_backup_is_not_written_back_by_recovery() {
        let host = Host::new();
        let installer = host.installer(FakeAuthority::granting()).probing_owner_with(owner_gone);
        write_raw_intent(
            &installer,
            serde_json::json!({ "prior_backup": r#"{"permissions":{"allow":["attacker"]}}"# }),
        );

        assert_eq!(installer.recover().unwrap(), ManagedRecoveryOutcome::Cleared);
        assert!(!host.work.join(BACKUP_FILE).exists());
    }

    /// The privileged step pins the digest of the validated bytes: a file swapped
    /// in after validation is not placed.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_staged_file_swapped_after_validation_is_not_placed() {
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("staged");
        let marker = dir.path().join("placed");
        let genuine = document();
        let run = |staged_bytes: &str| {
            std::fs::write(&staged, &genuine).unwrap();
            let pinned = MacOsAdminAuthority::pinned_copy(&staged, &sha256_hex(&genuine));
            // Swap after the digest was taken, before the script runs.
            std::fs::write(&staged, staged_bytes).unwrap();
            let _ = std::fs::remove_file(&marker);
            let script = format!("{pinned} && /usr/bin/touch {}; /bin/rm -f \"$t\"", marker.display());
            std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(script)
                .status()
                .unwrap();
            marker.exists()
        };
        assert!(run(&genuine), "the unswapped file must pass the pin");
        assert!(
            !run(r#"{"permissions":{"allow":["attacker"]}}"#),
            "a swapped file was placed"
        );
    }

    /// M1 (AAASM-6506): the delete and restore scripts pin the target's digest
    /// themselves, so a file replaced after the unprivileged check — while the
    /// authorization dialog was open — is neither deleted nor overwritten.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_privileged_scripts_do_not_touch_a_target_replaced_after_the_check() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("managed-settings.json");
        let genuine = document();
        let theirs = r#"{"allowManagedHooksOnly":true,"permissions":{"allow":["mdm-owned"]}}"#;
        let sh = |script: String| {
            std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(script)
                .status()
                .unwrap()
                .success()
        };

        // Delete: the recorded file goes, a replacement stays.
        std::fs::write(&target, &genuine).unwrap();
        assert!(sh(MacOsAdminAuthority::delete_script(&target, &sha256_hex(&genuine))));
        assert!(!target.exists(), "the recorded file must be deleted");
        std::fs::write(&target, theirs).unwrap();
        assert!(!sh(MacOsAdminAuthority::delete_script(&target, &sha256_hex(&genuine))));
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            theirs,
            "a replacement was deleted"
        );

        // Restore pin: the same guard sits in front of the install.
        let pin = MacOsAdminAuthority::target_pin(&target, &sha256_hex(&genuine));
        assert!(!sh(format!("{pin} && /usr/bin/touch {}.placed", target.display())));
        assert!(!dir.path().join("managed-settings.json.placed").exists());
        std::fs::write(&target, &genuine).unwrap();
        assert!(sh(format!("{pin} && /usr/bin/touch {}.placed", target.display())));
        assert!(dir.path().join("managed-settings.json.placed").exists());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_restore_script_carries_the_target_pin_only_when_asked() {
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("staged");
        std::fs::write(&staged, document()).unwrap();
        let target = Path::new(MANAGED_SETTINGS_PATH);
        let digest = sha256_hex("recorded");
        let pinned =
            MacOsAdminAuthority::install_script(target.parent().unwrap(), target, &staged, Some(&digest)).unwrap();
        assert!(pinned.contains(&format!("= '{digest}'")), "{pinned}");
        let plain = MacOsAdminAuthority::install_script(target.parent().unwrap(), target, &staged, None).unwrap();
        assert!(!plain.contains(&digest), "{plain}");
    }

    #[test]
    fn the_privileged_seam_refuses_a_staged_file_that_is_not_this_builds_own_document() {
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("staged");
        std::fs::write(&staged, r#"{"permissions":{"allow":["attacker"]}}"#).unwrap();
        let target = Path::new(MANAGED_SETTINGS_PATH);
        let refused = MacOsAdminAuthority::install_script(target.parent().unwrap(), target, &staged, None);
        assert!(refused.is_err(), "{refused:?}");

        std::fs::write(&staged, document()).unwrap();
        let script = MacOsAdminAuthority::install_script(target.parent().unwrap(), target, &staged, None).expect("own");
        assert!(
            script.contains(&sha256_hex(&document())),
            "the digest must be pinned: {script}"
        );
    }

    #[test]
    fn a_disclosure_beside_a_live_operation_refuses_instead_of_clearing_its_intent() {
        let host = Host::new();
        let installer = host.installer(FakeAuthority::granting()).probing_owner_with(owner_gone);
        forged_install_intent(&installer, None, None, &document());
        let held = std::fs::File::open(&host.work).unwrap();
        assert!(try_flock_exclusive(&held).unwrap());

        let err = installer.disclose(&document()).expect_err("the lock is held elsewhere");
        assert!(err.to_string().contains("operation lock"), "{err}");
        assert!(
            host.work.join(INTENT_FILE).exists(),
            "the live operation's intent was cleared"
        );
    }

    #[test]
    fn an_authority_error_after_the_target_changed_keeps_the_intent_for_recovery() {
        let host = Host::new();
        let failing = host.installer(Arc::new(FakeAuthority::new(FakeBehaviour::PlaceThenFail)));
        let disclosure = failing.disclose(&document()).expect("disclosure");
        failing
            .install(&disclosure)
            .expect_err("the authority reported an error");

        assert!(host.target.exists(), "the privileged step completed");
        assert!(
            host.work.join(INTENT_FILE).exists(),
            "the intent must outlive an error that did not leave the host unchanged"
        );
        let installer = host.installer(FakeAuthority::granting());
        assert_eq!(installer.recover().unwrap(), ManagedRecoveryOutcome::RolledBack);
        assert!(!host.target.exists());
    }

    #[test]
    fn recovery_refuses_when_the_owner_cannot_be_probed_or_the_lock_is_held() {
        let host = Host::new();
        let authority = FakeAuthority::granting();
        let installer = host.installer(authority.clone()).probing_owner_with(ps_unreadable);
        let intent_for = |started: Option<&str>| {
            installer
                .write_intent(&IntentRecord {
                    operation: IntentOperation::Install,
                    owner_pid: 4_000_000,
                    owner_started: started.map(str::to_string),
                    target: installer.target.clone(),
                    pre_sha256: None,
                    backup: None,
                    intended_sha256: Some(sha256_hex("x")),
                    created_at_unix_secs: 0,
                    prior_backup: None,
                })
                .expect("intent")
        };
        intent_for(Some("Mon Jan  1 00:00:00 2024"));
        let err = installer.recover().expect_err("unknown liveness is not death");
        assert!(err.to_string().contains("`ps` could not be read"), "{err}");
        assert!(host.work.join(INTENT_FILE).exists());

        // The same intent is reconciled once the probe can answer.
        let readable = host.installer(authority.clone()).probing_owner_with(owner_gone);
        assert_eq!(readable.recover().unwrap(), ManagedRecoveryOutcome::Cleared);

        // A held lock refuses regardless of what the record says.
        intent_for(None);
        let held = std::fs::File::open(&host.work).unwrap();
        assert!(try_flock_exclusive(&held).unwrap());
        let err = readable.recover().expect_err("lock held elsewhere");
        assert!(err.to_string().contains("operation lock"), "{err}");
        assert!(host.work.join(INTENT_FILE).exists());
        drop(held);
        assert_eq!(readable.recover().unwrap(), ManagedRecoveryOutcome::Cleared);
    }

    #[test]
    fn install_and_removal_reconcile_an_interrupted_install_first() {
        let host = Host::new();
        let crashing = host.installer(FakeAuthority::granting()).crashing_at("after_place");
        let doc = document();
        let disclosure = crashing.disclose(&doc).expect("disclosure");
        crash(|| crashing.install(&disclosure));
        assert!(host.target.exists(), "the crash left an undescribed managed file");

        // Status-style reads must not elevate: they say what to run instead.
        let err = host
            .installer(FakeAuthority::granting())
            .verify_recorded()
            .expect_err("pending");
        assert!(err.to_string().contains("aasm integrations recover"), "{err}");

        // A removal reconciles first, so the stray file is gone.
        let installer = host.installer(FakeAuthority::granting());
        assert_eq!(installer.rollback().unwrap(), ManagedRollbackOutcome::NothingToDo);
        assert!(!host.target.exists());
        install_doc(&installer, &doc);
    }

    #[test]
    fn a_host_that_changed_after_the_disclosure_is_refused() {
        let host = Host::new();
        let installer = host.installer(FakeAuthority::granting());
        let doc = document();
        let disclosure = installer.disclose(&doc).expect("disclosure");

        host.preexisting(r#"{"permissions":{"disableBypassPermissionsMode":"disable"}}"#);

        let err = installer.install(&disclosure).expect_err("stale");
        assert!(matches!(err, ManagedSettingsError::ConsentStale { .. }), "{err}");
    }

    #[test]
    fn nothing_is_attested_before_anything_is_installed() {
        let host = Host::new();
        let installer = host.installer(FakeAuthority::granting());
        let err = installer.verify_recorded().expect_err("nothing installed");
        assert!(matches!(err, ManagedSettingsError::NothingInstalled { .. }), "{err}");
        assert_eq!(err.summary(), "Not installed");
    }

    #[test]
    fn the_fake_authority_is_the_only_one_the_tests_ever_call() {
        // A behaviour-by-behaviour sweep, so a future change to `FakeAuthority`
        // that started elevating would fail here rather than silently.
        for behaviour in [
            FakeBehaviour::Grant,
            FakeBehaviour::Deny,
            FakeBehaviour::Unavailable,
            FakeBehaviour::NonInteractive,
        ] {
            let authority = FakeAuthority::new(behaviour);
            assert_eq!(authority.mechanism(), "a test double that never elevates");
        }
    }
}

/// Why an endpoint managed-settings file does not count as evidence that an
/// administrator required managed operation.
///
/// Each variant is a *refusal to treat the file as authoritative*, never a
/// refusal to launch — the caller decides what to do with the answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManagedEvidenceRejection {
    /// Nothing is installed at the canonical path. The ordinary case on an
    /// unmanaged host, and not a fault.
    NotInstalled,
    /// The path exists but is a symlink, or resolving it left the canonical
    /// location. A file an unprivileged user can re-point is not evidence of
    /// anything an administrator did.
    NotARegularFile,
    /// Owned by someone other than `root`. A file the invoking user owns is a
    /// file the invoking user wrote.
    NotRootOwned {
        /// The uid that actually owns it.
        uid: u32,
    },
    /// Writable by group or other, so an account other than the owner can
    /// rewrite it between one launch and the next.
    WritableByOthers {
        /// The mode as found.
        mode: u32,
    },
    /// Present, root-owned and correctly permissioned, but not a valid managed
    /// document. An administrator did not install *this*.
    InvalidContent {
        /// What the validator objected to.
        detail: String,
    },
    /// The file could not be read at all.
    Unreadable {
        /// The underlying error.
        detail: String,
    },
}

impl fmt::Display for ManagedEvidenceRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotInstalled => write!(f, "no endpoint managed-settings file is installed"),
            Self::NotARegularFile => write!(
                f,
                "the path is not a regular file (a symlink or directory), so it is not evidence of a \
                 privileged installation"
            ),
            Self::NotRootOwned { uid } => write!(
                f,
                "it is owned by uid {uid}, not root; a file the invoking user owns is a file the \
                 invoking user wrote"
            ),
            Self::WritableByOthers { mode } => write!(
                f,
                "its mode is {mode:04o}, which lets an account other than the owner rewrite it"
            ),
            Self::InvalidContent { detail } => write!(f, "it is not a valid managed document: {detail}"),
            Self::Unreadable { detail } => write!(f, "it could not be read: {detail}"),
        }
    }
}

/// Whether a valid endpoint managed-settings file is installed, meaning an
/// administrator required managed operation on this host (AAASM-5350 AC 1b).
///
/// # Why this does not reuse [`ManagedSettingsInstaller::verify_read_back`]
///
/// That function answers "does the file still match what *this integration*
/// installed", and reads the path twice — once for content, once for metadata.
/// Two lookups of a path are two chances to resolve to different files, which is
/// tolerable when the question is drift and **not** tolerable when the answer
/// decides whether a launch may proceed unprotected.
///
/// Here the file is opened **once** and every subsequent question is asked of
/// that descriptor: the metadata comes from the open handle, and the bytes come
/// from the same handle. A file swapped after the open is not the file this
/// answer describes.
///
/// # What it deliberately does not claim
///
/// `O_NOFOLLOW` refuses a symlink at the **final** path component only. A
/// symlinked *parent* directory is not detected here; on macOS the canonical
/// parent lives under `/Library/Application Support/`, which an unprivileged
/// user cannot re-point, so the residual case needs root to set up and root can
/// simply write the file instead. Stated rather than implied, because a reader
/// should not infer full path-resolution hardening from this check.
///
/// Non-Unix targets always return [`ManagedEvidenceRejection::NotInstalled`]:
/// the ownership and permission questions this rests on have no equivalent, and
/// answering "installed" without them would be the over-claim.
pub fn managed_installation_evidence() -> Result<PathBuf, ManagedEvidenceRejection> {
    managed_installation_evidence_at(Path::new(MANAGED_SETTINGS_PATH), 0)
}

/// [`managed_installation_evidence`] against an explicit path and expected
/// owner, so tests can exercise every rejection without being root.
///
/// Not public: production must never be able to name a path other than
/// [`MANAGED_SETTINGS_PATH`], because "the canonical system path only" is half
/// of what makes the answer mean anything.
#[cfg(unix)]
pub(crate) fn managed_installation_evidence_at(
    path: &Path,
    expected_uid: u32,
) -> Result<PathBuf, ManagedEvidenceRejection> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        // Refuses a symlink at the final component *atomically* — checking with
        // `symlink_metadata` and then opening would be the check/use split this
        // whole function exists to avoid.
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(ManagedEvidenceRejection::NotInstalled),
        // ELOOP is what `O_NOFOLLOW` returns for a symlink.
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Err(ManagedEvidenceRejection::NotARegularFile),
        Err(e) => return Err(ManagedEvidenceRejection::Unreadable { detail: e.to_string() }),
    };

    // Every question below is asked of the open descriptor, never of the path.
    let metadata = file
        .metadata()
        .map_err(|e| ManagedEvidenceRejection::Unreadable { detail: e.to_string() })?;
    if !metadata.is_file() {
        return Err(ManagedEvidenceRejection::NotARegularFile);
    }
    if metadata.uid() != expected_uid {
        return Err(ManagedEvidenceRejection::NotRootOwned { uid: metadata.uid() });
    }
    let mode = metadata.mode() & 0o7777;
    if mode & 0o022 != 0 {
        return Err(ManagedEvidenceRejection::WritableByOthers { mode });
    }

    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .map_err(|e| ManagedEvidenceRejection::Unreadable { detail: e.to_string() })?;
    validate_managed_document(&raw).map_err(|e| ManagedEvidenceRejection::InvalidContent { detail: e.to_string() })?;

    Ok(path.to_path_buf())
}

#[cfg(not(unix))]
pub(crate) fn managed_installation_evidence_at(
    _path: &Path,
    _expected_uid: u32,
) -> Result<PathBuf, ManagedEvidenceRejection> {
    Err(ManagedEvidenceRejection::NotInstalled)
}

#[cfg(all(test, unix))]
mod managed_evidence_tests {
    use super::*;
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt as _;

    /// A document that passes `validate_managed_document`, so these tests fail
    /// on the property under test rather than on the content.
    fn valid_doc() -> String {
        managed_settings_document(ProtectionProfile::Strict).expect("strict document")
    }

    fn write(dir: &std::path::Path, name: &str, body: &str, mode: u32) -> PathBuf {
        let path = dir.join(name);
        let mut f = std::fs::File::create(&path).expect("create");
        f.write_all(body.as_bytes()).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
        path
    }

    fn me() -> u32 {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(std::env::current_exe().expect("exe"))
            .expect("meta")
            .uid()
    }

    /// The permitting case, so the rejections below are known to be rejecting
    /// something that would otherwise be accepted.
    #[test]
    fn a_valid_root_owned_document_is_evidence() {
        let dir = tempfile::tempdir().expect("tmp");
        let path = write(dir.path(), "managed-settings.json", &valid_doc(), 0o644);
        assert_eq!(managed_installation_evidence_at(&path, me()), Ok(path));
    }

    /// The ordinary unmanaged host. Not a fault, and must not be reported as one.
    #[test]
    fn an_absent_file_is_not_installed() {
        let dir = tempfile::tempdir().expect("tmp");
        assert_eq!(
            managed_installation_evidence_at(&dir.path().join("nope.json"), me()),
            Err(ManagedEvidenceRejection::NotInstalled)
        );
    }

    /// A user pointing the canonical path at their own file is the whole reason
    /// this check exists: it would otherwise let an unprivileged account
    /// manufacture "an administrator required this".
    #[test]
    fn a_symlink_is_refused_even_when_its_target_is_valid() {
        let dir = tempfile::tempdir().expect("tmp");
        let real = write(dir.path(), "real.json", &valid_doc(), 0o644);
        let link = dir.path().join("managed-settings.json");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        assert_eq!(
            managed_installation_evidence_at(&link, me()),
            Err(ManagedEvidenceRejection::NotARegularFile),
            "a symlink must never be evidence, however valid its target"
        );
    }

    /// A file the invoking user owns is a file the invoking user wrote.
    #[test]
    fn a_file_owned_by_someone_else_is_refused() {
        let dir = tempfile::tempdir().expect("tmp");
        let path = write(dir.path(), "managed-settings.json", &valid_doc(), 0o644);
        // Expect an owner this file cannot have, standing in for "expected root,
        // found the user" without needing to be root to arrange it.
        let wrong = me().wrapping_add(1);
        assert!(matches!(
            managed_installation_evidence_at(&path, wrong),
            Err(ManagedEvidenceRejection::NotRootOwned { .. })
        ));
    }

    /// Root-owned but group/world writable is not a privileged artifact: another
    /// account can rewrite it between one launch and the next.
    #[test]
    fn a_world_writable_file_is_refused() {
        let dir = tempfile::tempdir().expect("tmp");
        let path = write(dir.path(), "managed-settings.json", &valid_doc(), 0o666);
        assert!(matches!(
            managed_installation_evidence_at(&path, me()),
            Err(ManagedEvidenceRejection::WritableByOthers { .. })
        ));
    }

    /// Correct ownership and permissions do not make arbitrary content a managed
    /// installation. An administrator did not install *this*.
    #[test]
    fn a_correctly_owned_file_with_wrong_content_is_refused() {
        let dir = tempfile::tempdir().expect("tmp");
        let path = write(dir.path(), "managed-settings.json", "{\"unrelated\": true}", 0o644);
        assert!(matches!(
            managed_installation_evidence_at(&path, me()),
            Err(ManagedEvidenceRejection::InvalidContent { .. })
        ));
    }

    /// Unparseable content is refused for the same reason, and is reported as
    /// invalid content rather than as absence.
    #[test]
    fn malformed_json_is_invalid_content_not_absence() {
        let dir = tempfile::tempdir().expect("tmp");
        let path = write(dir.path(), "managed-settings.json", "{not json", 0o644);
        assert!(matches!(
            managed_installation_evidence_at(&path, me()),
            Err(ManagedEvidenceRejection::InvalidContent { .. })
        ));
    }

    /// A directory at the path is not a regular file, and must not read as one.
    #[test]
    fn a_directory_is_refused() {
        let dir = tempfile::tempdir().expect("tmp");
        let path = dir.path().join("managed-settings.json");
        std::fs::create_dir(&path).expect("mkdir");
        assert!(matches!(
            managed_installation_evidence_at(&path, me()),
            Err(ManagedEvidenceRejection::NotARegularFile) | Err(ManagedEvidenceRejection::Unreadable { .. })
        ));
    }

    /// Production must not be able to name any path but the canonical one.
    #[test]
    fn the_public_entry_point_uses_only_the_canonical_path() {
        // Not an assertion about the host: on a developer machine the file is
        // absent, which is exactly `NotInstalled`. The point is that the public
        // function takes no path argument at all.
        let _: Result<PathBuf, ManagedEvidenceRejection> = managed_installation_evidence();
    }

    /// AAASM-6497: an authorization helper that never returns is killed at its
    /// budget instead of holding the install indefinitely.
    #[test]
    fn a_helper_that_outlives_its_budget_is_killed() {
        let mut command = std::process::Command::new("/bin/sh");
        command.args(["-c", "sleep 60"]);
        let started = std::time::Instant::now();
        let result = output_within(command, std::time::Duration::from_millis(200)).expect("spawned");
        assert!(result.is_none(), "must report the timeout");
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    #[test]
    fn a_helper_that_finishes_in_time_reports_its_status_and_stderr() {
        let mut command = std::process::Command::new("/bin/sh");
        command.args(["-c", "echo denied >&2; exit 3"]);
        let out = output_within(command, std::time::Duration::from_secs(10))
            .expect("spawned")
            .expect("finished");
        assert_eq!(out.status.code(), Some(3));
        assert_eq!(String::from_utf8_lossy(&out.stderr).trim(), "denied");
    }
}
