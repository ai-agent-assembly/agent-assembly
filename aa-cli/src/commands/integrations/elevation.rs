//! Terminal-first administrator authorization for the one privileged
//! managed-settings write — AAASM-6491.
//!
//! # Who does what
//!
//! The runtime applies a plan inside a detached daemon with no terminal, so it
//! cannot ask for a password. While the request is in flight it sends *this*
//! process — the one that owns the operator's terminal — an elevation request
//! over the same connection (DI-API 8). This module answers it by running
//! `sudo`, which prompts the operator directly on `/dev/tty`. `aasm` and the
//! runtime stay the invoking user; what runs as root is a fixed set of commands
//! on fixed paths (`tee`, `install`, `rm`, and `rmdir`/`install -d` for the
//! directory), never anything the runtime chose.
//!
//! # Rules this module will not bend
//!
//! * **No password ever passes through AASM.** `sudo` reads it from the tty.
//!   There is no `-S`, no `-A`, no shell, and stdout is null.
//! * **On this terminal path, root only ever receives a document this binary
//!   writes itself.** (The macOS dialog path, `--admin-auth gui`, does not go
//!   through this module and is not covered by that statement.) The
//!   staged file is opened `O_NOFOLLOW`, must be a small regular file this user
//!   owns in a private directory, and must hash to the digest the runtime stated
//!   (an integrity check on the transfer, not an authentication of the runtime,
//!   which is a same-user peer nothing authenticates). Its bytes must then equal
//!   one of the two managed-settings documents this build embeds
//!   ([`MANAGED_DOCUMENT_RECOMMENDED`], [`MANAGED_DOCUMENT_STRICT`]) — for an
//!   install, the one for the chosen profile; for a repair, the one the
//!   root-owned file on disk already is — so a repair of an intact file is a
//!   byte-identical rewrite, and one over a missing, drifted, edited or
//!   untrustworthy file refuses.
//!   Restoring a backup accepts either document. Those verified
//!   bytes are then held **in memory** and fed to `sudo tee` on stdin into a
//!   temporary *inside the root-owned managed directory*, which the user cannot
//!   write; `install` then moves that root-owned temporary into place. No argv
//!   run as root contains the staged path, so swapping the staged file after
//!   verification changes nothing root sees.
//! * **The target is this binary's own constant.** The path the runtime sent is
//!   informational. The one exception is a test seam
//!   (`AASM_TEST_ELEVATION_HELPER`), compiled into debug builds only — a
//!   release binary always runs the real `sudo` — and honoured even there only
//!   when `AASM_CLAUDE_MANAGED_ROOT` is also set and the runtime-sent target is
//!   exactly that redirected root's file, never for the canonical path.
//! * **Each verb gets only its own operations.** An install may place the
//!   reviewed document, and may restore or delete only to roll back a placement
//!   that already completed in the same run. A removal may delete (after a y/N
//!   unless `--yes`) or restore a backup (always asking, showing the digest).
//! * **The sudo ticket does not outlive the operation.** `sudo -k` runs
//!   immediately after every elevated operation, success or failure, with the
//!   `Drop` as a backstop and `SIGINT`/`SIGQUIT` ignored around the whole
//!   handler so ^C cannot skip it. This also drops a ticket the operator held
//!   before the run; that is accepted, and it means every elevated operation
//!   prompts for the password afresh.
//!
//! macOS `install(1)` refuses a non-regular source (`/dev/stdin` fails with
//! "Inappropriate file type"), which is why the bytes are not piped to
//! `install` directly but to `tee`, whose output lands in a root-owned file that
//! `install` can then use as an ordinary regular source.

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aa_core::integration::{sha256_hex, ElevationOutcome};
use aa_proto::assembly::devint::v1 as wire;
use aa_runtime::devint::elevation::CLIENT_ELEVATION_BUDGET;
use aa_runtime::devint::ElevationHandler;
use clap::ValueEnum;

use super::exit::Outcome;
use super::progress::{self, OperationState};
use super::session::Failure;

/// The only `sudo` this module will run.
pub const SUDO: &str = "/usr/bin/sudo";
const INSTALL: &str = "/usr/bin/install";
const TEE: &str = "/usr/bin/tee";
const RM: &str = "/bin/rm";
const RMDIR: &str = "/bin/rmdir";
/// The fixed prefix of the temporary the verified bytes are written to, inside
/// the root-owned managed directory. Each run appends its own suffix, so two runs
/// never share a name and a leftover is attributable.
const TMP_PREFIX: &str = ".managed-settings.json.aasm-new.";
/// What `sudo` and its children get as `PATH`; nothing else of the caller's
/// environment crosses, because `sudo` is about to act on the caller's say-so.
const SAFE_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";
/// The test seam: a stub that stands in for `sudo`. See the module docs.
pub const TEST_HELPER_ENV: &str = "AASM_TEST_ELEVATION_HELPER";
const MANAGED_ROOT_ENV: &str = "AASM_CLAUDE_MANAGED_ROOT";
/// A staged settings document is a few hundred bytes, so a file anywhere near
/// this size is not one.
const MAX_STAGED_BYTES: u64 = 64 * 1024;
const STDERR_CAP: usize = 4096;

/// How administrator authorization is obtained (`--admin-auth`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AdminAuthArg {
    /// `sudo` in this terminal. The default.
    Terminal,
    /// The macOS authorization dialog. Never chosen implicitly.
    Gui,
}

impl AdminAuthArg {
    /// The token the wire carries.
    pub fn as_wire(self) -> &'static str {
        match self {
            Self::Terminal => "terminal",
            Self::Gui => "gui",
        }
    }

    /// One line the plan and removal preview print, so the operator knows how
    /// they will be asked before they confirm.
    pub fn disclosure_line(self) -> &'static str {
        match self {
            Self::Terminal => "authorization: sudo in this terminal",
            Self::Gui => "authorization: macOS dialog (--admin-auth gui)",
        }
    }
}

// ── where things are ────────────────────────────────────────────────────────

/// The managed-settings file name.
///
/// The CLI keeps its own copies of the managed-settings identifiers (this file
/// name, the path below, the plan step id) and of the two managed documents,
/// instead of importing them from the claude-code adapter: that crate is held
/// back from publication, and this module ships in the published CLI. The
/// target of an elevation is the path constant, never a value the runtime
/// sends. `tests/integrations_claude_code.rs`, which is stripped together with
/// the adapter, asserts that every copy equals the adapter's, so none can drift
/// unnoticed.
pub const MANAGED_SETTINGS_FILE: &str = "managed-settings.json";

/// The one path an elevation may ever write. A security boundary, not a default.
pub const MANAGED_SETTINGS_PATH: &str = "/Library/Application Support/ClaudeCode/managed-settings.json";

/// The managed-settings document the `recommended` profile writes, byte for byte.
///
/// A copy, not an import, for the same reason as [`MANAGED_SETTINGS_FILE`]. The
/// bytes are what the adapter's `managed_settings_document` serializes (keys in
/// serde_json's sorted order, two-space indent, no trailing newline); the
/// parity test in `tests/integrations_claude_code.rs` fails if they drift.
pub const MANAGED_DOCUMENT_RECOMMENDED: &str = concat!(
    "{\n",
    "  \"allowManagedHooksOnly\": false,\n",
    "  \"allowManagedMcpServersOnly\": false,\n",
    "  \"allowManagedPermissionRulesOnly\": true,\n",
    "  \"permissionMode\": \"default\",\n",
    "  \"permissions\": {\n",
    "    \"allow\": [],\n",
    "    \"defaultMode\": \"default\",\n",
    "    \"deny\": [],\n",
    "    \"disableBypassPermissionsMode\": \"disable\"\n",
    "  }\n",
    "}"
);

/// The managed-settings document the `strict` profile writes, byte for byte.
/// See [`MANAGED_DOCUMENT_RECOMMENDED`].
pub const MANAGED_DOCUMENT_STRICT: &str = concat!(
    "{\n",
    "  \"allowManagedHooksOnly\": true,\n",
    "  \"allowManagedMcpServersOnly\": true,\n",
    "  \"allowManagedPermissionRulesOnly\": true,\n",
    "  \"allowedMcpServers\": [],\n",
    "  \"permissionMode\": \"plan\",\n",
    "  \"permissions\": {\n",
    "    \"allow\": [],\n",
    "    \"defaultMode\": \"plan\",\n",
    "    \"deny\": [],\n",
    "    \"disableBypassPermissionsMode\": \"disable\"\n",
    "  }\n",
    "}"
);

/// The one managed-settings document this build writes for `profile`, or `None`
/// for `observe-only`, which has nothing to enforce and so no document.
///
/// This is the allowlist the elevation gate authenticates against: the runtime
/// that supplies the bytes to place is a same-uid peer nothing authenticates, so
/// the bytes root receives must be ones this binary would itself have written.
pub const fn managed_document_for(profile: super::ProfileArg) -> Option<&'static str> {
    match profile {
        super::ProfileArg::Recommended => Some(MANAGED_DOCUMENT_RECOMMENDED),
        super::ProfileArg::Strict => Some(MANAGED_DOCUMENT_STRICT),
        super::ProfileArg::ObserveOnly => None,
    }
}

/// The profile whose document `body` is, by exact byte comparison.
pub fn known_managed_document(body: &str) -> Option<super::ProfileArg> {
    [super::ProfileArg::Recommended, super::ProfileArg::Strict]
        .into_iter()
        .find(|p| managed_document_for(*p) == Some(body))
}

/// The profile the managed-settings file at `target` currently is, or `None`
/// when that cannot be established.
///
/// This reads the root-owned file itself, the one record of what is installed
/// that the runtime cannot forge: its own state files and receipts live in
/// directories the user (and so the runtime) can write. `expected_owner` is
/// `Some(0)` on the real path and `None` only under the test seam, whose files
/// belong to the test user; tests of the ownership rule pass their own uid.
/// What counts as evidence is [`managed_file_is_evidence`]; on top of that the
/// file must be opened without following a symlink and be byte-equal to one of
/// this build's documents.
fn installed_managed_profile(target: &Path, expected_owner: Option<u32>) -> Option<super::ProfileArg> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(target)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !managed_file_is_evidence(meta.is_file(), meta.len(), meta.uid(), meta.mode(), expected_owner) {
        return None;
    }
    let mut body = String::new();
    (&file).take(MAX_STAGED_BYTES).read_to_string(&mut body).ok()?;
    known_managed_document(&body)
}

/// The uid that must own the managed-settings file when it is read as evidence
/// of the installed profile: root when `sudo` is the real one, nobody in
/// particular under the test seam, whose stand-in for `sudo` and whose files
/// belong to the test user.
fn owner_for(sudo: &str) -> Option<u32> {
    (sudo == SUDO).then_some(0)
}

/// Whether a file with these attributes may be taken as evidence of which
/// managed document root installed.
///
/// Pure over the attributes so each rule can be tested without a root-owned
/// file: it must be a regular file, small enough to be a settings document and,
/// when an owner is expected, owned by that uid and not writable by anyone else.
fn managed_file_is_evidence(is_regular: bool, len: u64, uid: u32, mode: u32, expected_owner: Option<u32>) -> bool {
    if !is_regular {
        return false;
    }
    if len >= MAX_STAGED_BYTES {
        return false;
    }
    if let Some(owner) = expected_owner {
        if uid != owner {
            return false;
        }
        if mode & 0o022 != 0 {
            return false;
        }
    }
    true
}

/// The id of the plan step that writes the managed-settings file, which selects
/// the digest the operator reviewed.
pub const STEP_ENDPOINT_MANAGED_SETTINGS: &str = "endpoint-managed-settings";

/// The managed-settings file this invocation means: the canonical constant, or
/// the redirected root's file when the test seam's root is set.
pub fn effective_managed_target() -> String {
    match std::env::var_os(MANAGED_ROOT_ENV).filter(|v| !v.is_empty()) {
        Some(root) => PathBuf::from(root)
            .join(MANAGED_SETTINGS_FILE)
            .to_string_lossy()
            .into_owned(),
        None => MANAGED_SETTINGS_PATH.to_string(),
    }
}

/// Whether any of `paths` is the managed-settings file — the one question that
/// decides whether a removal or repair has to elevate. Decided by path, never by
/// a step's privilege marker, scope token or an id substring, none of which a
/// removal or drift report reliably carries.
pub fn involves_managed_file<'a>(paths: impl IntoIterator<Item = &'a str>) -> bool {
    let managed = effective_managed_target();
    // A drift finding names an artifact as `path` or `path#key`, and may name
    // something that is not a path at all ("tool version"): compare the part
    // before the `#` as well as the whole label.
    paths.into_iter().any(|p| {
        Path::new(p) == Path::new(&managed) || p.split('#').next().is_some_and(|f| Path::new(f) == Path::new(&managed))
    })
}

/// The test seam's stand-in for `sudo`, when — and only when — the managed root
/// is redirected. Preflight and every elevation use this one condition.
///
/// Compiled into debug builds only. In a release binary the seam would be a
/// way for anything that can set two environment variables in the operator's
/// shell to replace `sudo`, and so receive the verified document and the
/// password prompt's place; it exists for the tests, which run debug builds, so
/// the shipped binary does not contain it at all.
#[cfg(debug_assertions)]
fn test_seam() -> Option<String> {
    let redirected = std::env::var_os(MANAGED_ROOT_ENV).is_some_and(|v| !v.is_empty());
    if !redirected {
        return None;
    }
    std::env::var(TEST_HELPER_ENV).ok().filter(|v| !v.is_empty())
}

/// Release builds have no seam: `sudo` is always the real one.
#[cfg(not(debug_assertions))]
fn test_seam() -> Option<String> {
    None
}

/// The fixed paths one elevated operation acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    /// The `sudo` (or stub) to run.
    pub sudo: String,
    /// The file placed or deleted.
    pub target: String,
    /// Its directory.
    pub dir: String,
    /// The root-owned temporary beside it.
    pub tmp: String,
}

impl Paths {
    /// Paths for `target` run through `sudo`.
    pub fn new(sudo: &str, target: &str) -> Self {
        let dir = Path::new(target)
            .parent()
            .map_or_else(|| "/".to_string(), |d| d.to_string_lossy().into_owned());
        let tmp = Path::new(&dir).join(unique_tmp_name()).to_string_lossy().into_owned();
        Self {
            sudo: sudo.to_string(),
            target: target.to_string(),
            dir,
            tmp,
        }
    }
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A temporary name no other run shares: fixed prefix, then pid, a time-derived
/// part and a counter.
fn unique_tmp_name() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    format!(
        "{TMP_PREFIX}{}.{nanos:08x}{:04x}",
        std::process::id(),
        TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

// ── argv construction — pure, so the whole command surface is unit-tested ────

/// `sudo -v`: authenticate, run nothing. `verb` is what the operator is about to
/// authorize (`place` or `delete`), so the prompt never claims the wrong thing.
pub fn auth_argv(sudo: &str, target: &str, verb: &str) -> Vec<OsString> {
    vec![sudo.into(), "-v".into(), "-p".into(), prompt_text(target, verb).into()]
}

/// The prompt `sudo` shows. `%u` is sudo's own escape for the user name; every
/// other `%` in what we interpolate is doubled so a path can never inject one.
pub fn prompt_text(target: &str, verb: &str) -> String {
    format!(
        "[aasm] password for %u to {verb} one root-owned file, {}: ",
        target.replace('%', "%%")
    )
}

fn argv(parts: &[&str]) -> Vec<OsString> {
    parts.iter().map(OsString::from).collect()
}

/// Create the managed directory, root-owned, only when it is missing.
pub fn mkdir_argv(sudo: &str, dir: &str) -> Vec<OsString> {
    argv(&[
        sudo, "-n", "--", INSTALL, "-d", "-m", "755", "-o", "root", "-g", "wheel", "--", dir,
    ])
}

/// Write stdin to the root-owned temporary. The verified bytes arrive on stdin.
pub fn tee_argv(sudo: &str, tmp: &str) -> Vec<OsString> {
    argv(&[sudo, "-n", "--", TEE, "--", tmp])
}

/// Move the root-owned temporary into place, root-owned and world-readable.
pub fn install_argv(sudo: &str, tmp: &str, target: &str) -> Vec<OsString> {
    argv(&[
        sudo, "-n", "--", INSTALL, "-m", "644", "-o", "root", "-g", "wheel", "--", tmp, target,
    ])
}

/// Delete a path. `-f` so an already-absent file is a success.
pub fn remove_argv(sudo: &str, path: &str) -> Vec<OsString> {
    argv(&[sudo, "-n", "--", RM, "-f", "--", path])
}

/// Remove a directory this run created, only if it is empty (`rmdir` refuses
/// otherwise).
pub fn rmdir_argv(sudo: &str, dir: &str) -> Vec<OsString> {
    argv(&[sudo, "-n", "--", RMDIR, "--", dir])
}

/// Forget the sudo timestamp.
pub fn drop_argv(sudo: &str) -> Vec<OsString> {
    argv(&[sudo, "-k"])
}

/// The method to state on a request that may elevate.
///
/// Stated when the caller already knows a privileged step is involved, and
/// otherwise whenever the connection can carry one (DI-API 8), so a removal or
/// repair that turns out to reach the managed file is never left with a runtime
/// that has been told nothing — at v8 that is refused, not defaulted. Below v8
/// and with nothing privileged in sight it stays empty, which keeps every
/// ordinary command working against an older runtime.
pub fn method_to_send(admin: AdminAuthArg, likely_privileged: bool, negotiated_version: u32) -> &'static str {
    if likely_privileged || negotiated_version >= aa_runtime::devint::DI_API_TERMINAL_ELEVATION_SINCE {
        admin.as_wire()
    } else {
        ""
    }
}

/// Action kinds (the runtime's stable tokens) that are known never to write the
/// root-owned managed file. Anything not listed — including `unknown`, which a
/// newer runtime reports for an action this build cannot name — is undetermined.
const NON_MANAGED_KINDS: [&str; 11] = [
    "install_hook",
    "remove_hook",
    "configure_model_gateway_base_url",
    "configure_proxy",
    "materialise_trust_material",
    "inject_launch_environment",
    "configure_mcp_servers",
    "register_ide_client",
    "connect_local_runtime",
    "run_protection_test",
    "manage_artifact",
];

/// Whether a plan step may touch the managed-settings file, judged from what the
/// step says about itself rather than from its paths: several unprivileged steps
/// legitimately carry no path (proxy, MCP, launch environment…), while the legacy
/// managed-settings step is managed yet also carries none. Fail closed on a kind
/// this build does not recognise.
pub fn step_may_touch_managed(action_kind: &str, privilege: &str, settings_scope: &str) -> bool {
    privilege == "privileged_host" || settings_scope == "managed" || !NON_MANAGED_KINDS.contains(&action_kind)
}

/// Whether `path` exists, without following a final symlink (a dangling link is
/// "there"). Any error other than `NotFound` is unknown state, not absence.
fn entry_exists(path: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{} cannot be inspected: {e}", path.display())),
    }
}

/// True when any label is blank. Used for repair drift labels, which are file
/// paths or `path#key`: a blank one is a malformed label, not a legitimate
/// path-less step (repair has no step kinds to judge by), so it fails closed.
pub fn any_unnamed<'a>(labels: impl IntoIterator<Item = &'a str>) -> bool {
    labels.into_iter().any(|l| l.trim().is_empty())
}

/// Refuse, before anything is sent, a terminal-authorized operation that
/// involves the managed file against a runtime that cannot carry it: it would
/// ignore the field and open the GUI dialog.
///
/// # Errors
///
/// `incompatible` (exit 4), naming both remedies.
pub fn refuse_terminal_below_v8(admin: AdminAuthArg, involves_managed: bool, negotiated: u32) -> Result<(), Failure> {
    if !involves_managed
        || !matches!(admin, AdminAuthArg::Terminal)
        || negotiated >= aa_runtime::devint::DI_API_TERMINAL_ELEVATION_SINCE
    {
        return Ok(());
    }
    Err(Failure::new(
        Outcome::Incompatible,
        format!(
            "nothing was changed: this runtime negotiated DI-API {negotiated} and cannot carry terminal \
             authorization, so it would open the macOS authorization dialog from a background process"
        ),
        "upgrade the runtime, or pass --admin-auth gui",
    ))
}

// ── preflight ───────────────────────────────────────────────────────────────

/// What a host can offer, gathered once so the decision is a pure function.
#[derive(Debug, Clone, Copy)]
pub struct Facts {
    /// Whether this host is macOS, the only platform with a managed-settings path.
    pub is_macos: bool,
    /// Whether the `sudo` in use is a regular file owned by root.
    pub sudo_is_root_owned_regular_file: bool,
    /// Whether `/dev/tty` opens read-write, i.e. there is a controlling terminal.
    pub tty_opens: bool,
}

impl Facts {
    /// Read the real host.
    pub fn gather(sudo: &Path) -> Self {
        Self {
            is_macos: cfg!(target_os = "macos"),
            sudo_is_root_owned_regular_file: std::fs::metadata(sudo)
                .map(|m| m.is_file() && m.uid() == 0)
                .unwrap_or(false),
            tty_opens: tty_opens(),
        }
    }

    /// Facts under the test seam: the stub stands in for `sudo` (it need only be
    /// a regular file) and the host is treated as macOS; the terminal is real.
    fn for_seam(stub: &str) -> Self {
        Self {
            is_macos: true,
            sudo_is_root_owned_regular_file: Path::new(stub).is_file(),
            tty_opens: tty_opens(),
        }
    }
}

fn tty_opens() -> bool {
    OpenOptions::new().read(true).write(true).open("/dev/tty").is_ok()
}

/// Decide whether terminal authorization can work, before anything is planned.
///
/// The controlling terminal is tested by opening `/dev/tty`, **not** by asking
/// whether stdin is a terminal: `sudo` prompts there regardless of how stdin or
/// stdout are redirected, so a piped stdin does not make the prompt impossible,
/// and a tty-less session is exactly the one where it is.
///
/// # Errors
///
/// A [`Failure`] whose exit code follows the contract: no tty is `aborted`
/// (nothing is wrong with the host, nobody can answer), no `sudo` or not macOS
/// is `unsupported`.
pub fn preflight_with(facts: Facts) -> Result<(), Failure> {
    if !facts.is_macos {
        return Err(Failure::new(
            Outcome::Unsupported,
            "endpoint-managed settings are a macOS mechanism; nothing was changed",
            "run this on macOS, or install without --install-managed-settings",
        ));
    }
    if !facts.sudo_is_root_owned_regular_file {
        return Err(Failure::new(
            Outcome::Unsupported,
            format!("Unavailable: {SUDO} is not a root-owned regular file, so terminal authorization cannot be used; nothing was changed"),
            "repair the system's sudo, or pass --admin-auth gui to use the macOS dialog",
        ));
    }
    if !facts.tty_opens {
        return Err(Failure::new(
            Outcome::Aborted,
            "Unavailable: administrator authorization needs an interactive terminal, and this session has no \
             controlling terminal (/dev/tty could not be opened); nothing was changed",
            "run this from an interactive terminal (SSH with a tty, or tmux), or pass --admin-auth gui on a \
             machine with a logged-in desktop session",
        ));
    }
    Ok(())
}

/// Preflight against the real host, under the same seam condition elevation uses.
///
/// # Errors
///
/// See [`preflight_with`].
pub fn preflight() -> Result<(), Failure> {
    let facts = match test_seam() {
        Some(stub) => Facts::for_seam(&stub),
        None => Facts::gather(Path::new(SUDO)),
    };
    preflight_with(facts)
}

// ── staged-file hardening ───────────────────────────────────────────────────

/// Open the staged file and return its bytes only if every check passes.
///
/// `uid` is the invoking user. Every check is on the opened descriptor (or on
/// the parent directory), never on a path that could be swapped between the
/// check and the use — and the returned bytes are what is sent to root, so the
/// path is never consulted again.
///
/// # Errors
///
/// Which check failed, as a sentence.
pub fn read_verified_staged(path: &Path, uid: u32, expected_sha256: &str) -> Result<String, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("the staged file cannot be opened without following a symlink: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("the staged file cannot be inspected: {e}"))?;
    if !meta.is_file() {
        return Err("the staged file is not a regular file".to_string());
    }
    if meta.uid() != uid {
        return Err("the staged file is not owned by the invoking user".to_string());
    }
    if meta.nlink() != 1 {
        return Err("the staged file has more than one hard link".to_string());
    }
    if meta.mode() & 0o022 != 0 {
        return Err("the staged file is writable by someone other than its owner".to_string());
    }
    if meta.len() >= MAX_STAGED_BYTES {
        return Err("the staged file is too large to be a settings document".to_string());
    }
    let parent = path
        .parent()
        .ok_or_else(|| "the staged file has no parent directory".to_string())?;
    let parent_meta =
        std::fs::symlink_metadata(parent).map_err(|e| format!("the staging directory cannot be inspected: {e}"))?;
    if !parent_meta.is_dir() || parent_meta.uid() != uid || parent_meta.mode() & 0o077 != 0 {
        return Err("the staging directory is not a private directory owned by the invoking user".to_string());
    }
    let mut body = String::new();
    (&file)
        .take(MAX_STAGED_BYTES)
        .read_to_string(&mut body)
        .map_err(|e| format!("the staged file is not readable as UTF-8 text: {e}"))?;
    let actual = sha256_hex(&body);
    if !actual.eq_ignore_ascii_case(expected_sha256) {
        return Err(format!(
            "the staged file hashes to sha256:{actual}, not the sha256:{expected_sha256} that was expected"
        ));
    }
    Ok(body)
}

// ── running sudo ────────────────────────────────────────────────────────────

/// The dispositions found before the outermost guard ignored the signals, and
/// how many guards are live. Nested guards must not record the already-ignored
/// state as "original", or a child would be handed `SIG_IGN` for good.
static SIGNAL_STATE: Mutex<(usize, [libc::sighandler_t; 4])> = Mutex::new((0, [libc::SIG_DFL; 4]));
const GUARDED_SIGNALS: [libc::c_int; 4] = [libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGHUP];

/// Ignore the interrupting signals in this process while `sudo` owns the
/// terminal and while an operation is cleaned up, so a ^C aimed at a password
/// prompt cannot kill `aasm` between an operation and its cleanup. `sudo` itself
/// still receives them. It wraps only sudo children and cleanup — never a y/N
/// prompt, which ^C must be able to cancel. SIGTERM and SIGHUP too: a closed
/// terminal or a `kill` must not skip the `sudo -k`. Nests.
struct SignalGuard;

impl SignalGuard {
    fn ignore() -> Self {
        let mut state = SIGNAL_STATE.lock().unwrap_or_else(|e| e.into_inner());
        if state.0 == 0 {
            for (i, signal) in GUARDED_SIGNALS.iter().enumerate() {
                // SAFETY: `signal` with `SIG_IGN` installs no handler code; it only
                // changes the disposition, and the old one is restored when the
                // outermost guard drops.
                state.1[i] = unsafe { libc::signal(*signal, libc::SIG_IGN) };
            }
        }
        state.0 += 1;
        Self
    }

    /// The dispositions to give a child: what this process had before any guard.
    fn originals() -> [libc::sighandler_t; 4] {
        let state = SIGNAL_STATE.lock().unwrap_or_else(|e| e.into_inner());
        if state.0 == 0 {
            [libc::SIG_DFL; 4]
        } else {
            state.1
        }
    }
}

impl Drop for SignalGuard {
    fn drop(&mut self) {
        let mut state = SIGNAL_STATE.lock().unwrap_or_else(|e| e.into_inner());
        state.0 = state.0.saturating_sub(1);
        if state.0 == 0 {
            for (i, signal) in GUARDED_SIGNALS.iter().enumerate() {
                // SAFETY: restoring a disposition `signal` itself returned.
                unsafe { libc::signal(*signal, state.1[i]) };
            }
        }
    }
}

/// What one `sudo` invocation reported.
struct Ran {
    success: bool,
    stderr: String,
    /// The deadline passed and the child was terminated (AAASM-6497).
    timed_out: bool,
}

/// How long cleanup commands (`sudo -k`, removing a temporary) may take even
/// after the request's own budget is spent. They never prompt, so this is only
/// a backstop against a wedged child.
const CLEANUP_CAP: Duration = Duration::from_secs(30);

/// How often the child is polled while waiting for it.
const CHILD_POLL: Duration = Duration::from_millis(25);

fn cleanup_deadline() -> Option<Instant> {
    Some(Instant::now() + CLEANUP_CAP)
}

/// Stop `child`: SIGTERM first (sudo relays it to its command), SIGKILL after a
/// short grace. Always reaps it.
fn terminate(child: &mut std::process::Child) {
    // SAFETY: `kill` on a pid this process spawned and has not yet reaped.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    let grace = Instant::now() + Duration::from_secs(1);
    while Instant::now() < grace {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        std::thread::sleep(CHILD_POLL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Run `argv`, optionally feeding `input` on stdin (otherwise stdin is null).
#[cfg(test)]
fn run(argv: &[OsString], input: Option<&[u8]>) -> Result<Ran, String> {
    run_until(argv, input, None)
}

/// [`run`] that gives up at `deadline`: the child is terminated and the result
/// says so. `None` waits for as long as the child takes.
fn run_until(argv: &[OsString], input: Option<&[u8]>, deadline: Option<Instant>) -> Result<Ran, String> {
    let (program, args) = argv.split_first().ok_or_else(|| "empty command".to_string())?;
    let _guard = SignalGuard::ignore();
    let originals = SignalGuard::originals();
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("PATH", SAFE_PATH)
        .env("TERM", std::env::var("TERM").unwrap_or_else(|_| "dumb".to_string()))
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    // SAFETY: runs between fork and exec and only calls async-signal-safe
    // `signal`, restoring the dispositions this process had before any guard
    // (an ignored signal would otherwise survive the exec) — not forcing the
    // default, so a parent that was started with a signal ignored (nohup) keeps
    // that for its child.
    unsafe {
        command.pre_exec(move || {
            for (signal, handler) in GUARDED_SIGNALS.iter().zip(originals) {
                libc::signal(*signal, handler);
            }
            Ok(())
        });
    }
    let mut child = command
        .spawn()
        .map_err(|e| format!("{} could not be started: {e}", program.to_string_lossy()))?;
    // Written from a thread so a child that stops reading cannot deadlock the
    // stderr read below; a closed pipe (EPIPE) is the child's refusal, reported
    // by its exit status.
    let writer = input.zip(child.stdin.take()).map(|(bytes, mut stdin)| {
        let bytes = bytes.to_vec();
        std::thread::spawn(move || {
            let _ = stdin.write_all(&bytes);
        })
    });
    // Read on a thread so a child that never exits (or leaves a grandchild
    // holding the pipe) cannot pin this one past the deadline.
    let (captured_tx, captured_rx) = std::sync::mpsc::channel();
    if let Some(mut stderr) = child.stderr.take() {
        std::thread::spawn(move || {
            let mut captured = Vec::new();
            let _ = (&mut stderr).take(STDERR_CAP as u64).read_to_end(&mut captured);
            let _ = captured_tx.send(captured);
            // Past the cap, keep draining into the void: a child that writes more
            // than the pipe holds would otherwise block forever on a reader that
            // stopped reading.
            let _ = std::io::copy(&mut stderr, &mut std::io::sink());
        });
    }
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(e) => return Err(format!("waiting for sudo failed: {e}")),
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            timed_out = true;
            terminate(&mut child);
            break None;
        }
        std::thread::sleep(CHILD_POLL);
    };
    if let Some(writer) = writer {
        let _ = writer.join();
    }
    let grace = if timed_out {
        Duration::from_millis(500)
    } else {
        Duration::from_secs(2)
    };
    let captured = captured_rx.recv_timeout(grace).unwrap_or_default();
    Ok(Ran {
        success: status.is_some_and(|s| s.success()),
        stderr: String::from_utf8_lossy(&captured).trim().to_string(),
        timed_out,
    })
}

fn first_line(text: &str) -> String {
    text.lines().next().unwrap_or("").to_string()
}

// ── the elevator ────────────────────────────────────────────────────────────

/// What elevation did so far, kept so the command can pick its exit code and
/// its words from what `sudo` itself said — never from the runtime's prose.
#[derive(Debug, Default, Clone)]
pub struct State {
    /// The most recent operation's outcome.
    pub last: Option<ElevationOutcome>,
    /// Whether any elevated operation completed, i.e. the managed file may
    /// differ from what it was when the command started.
    pub changed: bool,
    /// Set when a restore of the previous managed-settings file was refused
    /// because it is not one of this build's documents, and what was done about
    /// the installed file instead. Present means the removal did not complete.
    pub restore_refused: Option<RestoreRefusal>,
}

/// A restore the CLI would not hand to root, and what became of the installed
/// managed-settings document as a result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreRefusal {
    /// Why the previous file was not restored.
    pub why: String,
    /// What became of the installed managed-settings document.
    pub managed_file: ManagedFileFate,
    /// Where the previous file, which was not restored, is kept.
    pub backup: String,
}

/// What a removal did with the installed managed-settings document when its
/// restore was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManagedFileFate {
    /// Deleted: it was byte for byte one of this build's documents, in a
    /// trustworthy root-owned regular file, and the operator agreed.
    Removed,
    /// There was no managed-settings file to remove.
    NotPresent,
    /// Left in place, for the reason given.
    Preserved(String),
    /// Removal was attempted and did not succeed.
    RemovalFailed(String),
}

/// The shared handle to [`State`].
pub type Record = Arc<Mutex<State>>;

/// A fresh record.
pub fn new_record() -> Record {
    Arc::new(Mutex::new(State::default()))
}

/// Which verb this elevator serves, and so which operations it may perform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// `install`: place the reviewed document; roll back only a completed placement.
    Install,
    /// `remove`: delete or restore.
    Remove,
    /// `repair`: rewrite the installed document byte for byte after asking, and
    /// only when the root-owned file on disk is already one of this build's
    /// documents; roll back only a completed placement.
    Repair,
    /// `recover`: undo what an interrupted install or removal left behind —
    /// restore a backup or delete the file — without a prior placement in this
    /// run, because the placement being undone happened in an earlier one.
    Recover,
}

/// Answers the runtime's elevation requests with `sudo`.
pub struct Elevator {
    uid: u32,
    mode: Mode,
    /// The digest of the document the chosen profile resolves to, computed
    /// locally from this binary's own copy — never read from the runtime's plan.
    reviewed_sha256: Option<String>,
    assume_yes: bool,
    record: Record,
    /// The sudo in use when this module last authenticated, so `sudo -k` is owed.
    authenticated_with: Option<String>,
    /// How long one request may take, from the moment it arrives.
    budget: Duration,
    /// When the current request must stop mutating the host. `None` outside a
    /// request (direct calls in tests).
    deadline: Option<Instant>,
    /// Whether the current request put a file in place, whatever the outcome it
    /// ends up reporting: a placement followed by a failed cleanup is still a
    /// changed host.
    placed_this_op: bool,
    /// The digest the current request pinned the target to (AAASM-6518);
    /// `None` when the request carried none.
    pin: Option<String>,
    /// Test hook run between verifying the staged bytes and placing them.
    #[cfg(test)]
    after_verify: Option<Box<dyn FnMut() + Send>>,
}

impl Elevator {
    /// An elevator for `mode`. `reviewed_sha256` is the digest the operator saw
    /// in the plan, for the reviewed placement.
    pub fn new(mode: Mode, reviewed_sha256: Option<String>, record: Record) -> Self {
        Self {
            // SAFETY: `getuid` has no preconditions and cannot fail.
            uid: unsafe { libc::getuid() },
            mode,
            reviewed_sha256,
            assume_yes: false,
            record,
            authenticated_with: None,
            budget: CLIENT_ELEVATION_BUDGET,
            deadline: None,
            placed_this_op: false,
            pin: None,
            #[cfg(test)]
            after_verify: None,
        }
    }

    /// Start the clock for one request.
    fn begin(&mut self) {
        self.deadline = Some(Instant::now() + self.budget);
        self.placed_this_op = false;
    }

    /// `Some(Cancelled)` once the request's budget is spent. Checked after every
    /// wait on the operator and before every command that changes the host: the
    /// runtime stops waiting after its own, longer, timeout, and anything done
    /// past that point would change the host behind a record that says it did
    /// not.
    fn out_of_time(&self) -> Option<ElevationOutcome> {
        self.deadline.filter(|d| Instant::now() >= *d).map(|_| {
            ElevationOutcome::Cancelled(
                "authorization took longer than this command waits for it, and the runtime has stopped waiting; \
                 nothing further was changed"
                    .to_string(),
            )
        })
    }

    /// `--yes` was given: the command's own confirmation already covers a
    /// delete, so it is not asked a second time. The sudo prompt still is.
    #[must_use]
    pub fn assuming_yes(mut self, yes: bool) -> Self {
        self.assume_yes = yes;
        self
    }

    /// Wrap this elevator as the client's handler. Dropping the handler (when
    /// the client is dropped) is the backstop for the sudo timestamp.
    pub fn into_handler(mut self) -> ElevationHandler {
        Box::new(move |request| {
            self.begin();
            let outcome = self.perform(request);
            {
                let mut state = self.record.lock().expect("elevation record");
                if outcome == ElevationOutcome::Completed || self.placed_this_op {
                    state.changed = true;
                }
                state.last = Some(outcome.clone());
            }
            let (code, detail) = match outcome {
                ElevationOutcome::Completed => (wire::ElevationResultCode::Completed, String::new()),
                ElevationOutcome::Denied(d) => (wire::ElevationResultCode::Denied, d),
                ElevationOutcome::Cancelled(d) => (wire::ElevationResultCode::Cancelled, d),
                ElevationOutcome::Unavailable(d) => (wire::ElevationResultCode::Unavailable, d),
                ElevationOutcome::NonInteractive(d) => (wire::ElevationResultCode::NonInteractive, d),
            };
            wire::ElevationResult {
                outcome: code as i32,
                detail,
                ..Default::default()
            }
        })
    }

    fn changed(&self) -> bool {
        self.record.lock().expect("elevation record").changed
    }

    /// Whether this verb may perform `(kind, purpose)` right now.
    fn allowed(&self, kind: wire::ElevationKind, purpose: wire::ElevationPurpose) -> bool {
        use wire::{ElevationKind as K, ElevationPurpose as P};
        // A rollback is only legitimate after this run placed something.
        let rolling_back = self.changed();
        match (self.mode, kind, purpose) {
            (Mode::Install | Mode::Repair, K::InstallFile, P::PlaceReviewed) => true,
            (Mode::Install | Mode::Repair, K::InstallFile, P::RestoreBackup)
            | (Mode::Install | Mode::Repair, K::DeleteFile, P::Remove) => rolling_back,
            (Mode::Remove | Mode::Recover, K::DeleteFile, P::Remove)
            | (Mode::Remove | Mode::Recover, K::InstallFile, P::RestoreBackup) => true,
            _ => false,
        }
    }

    fn perform(&mut self, request: &wire::ElevationRequest) -> ElevationOutcome {
        use ElevationOutcome as O;
        let kind = wire::ElevationKind::try_from(request.kind).unwrap_or(wire::ElevationKind::Unspecified);
        let purpose = wire::ElevationPurpose::try_from(request.purpose).unwrap_or(wire::ElevationPurpose::Unspecified);

        // Where: the canonical constant, or the redirected test seam — and only
        // when the runtime named exactly that redirected file.
        let (sudo, target) = if Path::new(&request.target) == Path::new(MANAGED_SETTINGS_PATH) {
            (SUDO.to_string(), MANAGED_SETTINGS_PATH.to_string())
        } else {
            match test_seam() {
                Some(stub) if request.target == effective_managed_target() => (stub, request.target.clone()),
                _ => {
                    return O::Unavailable(format!(
                        "refusing to elevate for {}: only {MANAGED_SETTINGS_PATH} is ever authorized",
                        request.target
                    ))
                }
            }
        };
        let paths = Paths::new(&sudo, &target);

        let facts = if sudo == SUDO {
            Facts::gather(Path::new(SUDO))
        } else {
            Facts::for_seam(&sudo)
        };
        if let Err(failure) = preflight_with(facts) {
            return match failure.outcome {
                Outcome::Aborted => O::NonInteractive(failure.detail),
                _ => O::Unavailable(failure.detail),
            };
        }

        if !self.allowed(kind, purpose) {
            return O::Cancelled(
                "the runtime asked for an operation this command does not perform; nothing was changed".to_string(),
            );
        }

        // AAASM-6518: what the runtime checked unprivileged may be stale by the
        // time root acts, so a pinned request is re-checked here and again after
        // the password prompt (see `adopt_pin` for the recovery rule).
        if let Err(refusal) = self.adopt_pin(request, kind, purpose) {
            return refusal;
        }
        if let Some(refusal) = self.refuse_changed_target(&paths) {
            return refusal;
        }

        match kind {
            wire::ElevationKind::InstallFile => self.install_verified(request, purpose, &paths),
            _ => {
                if matches!(self.mode, Mode::Remove | Mode::Recover) {
                    if let Some(refusal) = Self::refuse_foreign_delete(&paths) {
                        return refusal;
                    }
                }
                if matches!(self.mode, Mode::Remove | Mode::Recover)
                    && !self.assume_yes
                    && !confirm_on_tty(
                        &format!("Delete the administrator-owned managed-settings file {}?", paths.target),
                        self.deadline,
                    )
                {
                    return O::Cancelled("deleting the managed-settings file was declined or timed out".to_string());
                }
                if let Some(late) = self.out_of_time() {
                    return late;
                }
                self.delete(&paths)
            }
        }
    }

    /// Record the digest this request pins the target to, or refuse. Recovery
    /// works from unauthenticated records and always pins, so a recovery delete
    /// or restore that arrives without a pin is refused rather than performed
    /// blind (AAASM-6518); the other verbs still accept an unpinned request
    /// because not every caller pins yet.
    fn adopt_pin(
        &mut self,
        request: &wire::ElevationRequest,
        kind: wire::ElevationKind,
        purpose: wire::ElevationPurpose,
    ) -> Result<(), ElevationOutcome> {
        self.pin = (!request.expected_current_sha256.is_empty()).then(|| request.expected_current_sha256.clone());
        let pin_required = self.mode == Mode::Recover
            && (kind == wire::ElevationKind::DeleteFile || purpose == wire::ElevationPurpose::RestoreBackup);
        if pin_required && self.pin.is_none() {
            return Err(ElevationOutcome::Cancelled(
                "refusing to delete or restore the managed-settings file without the digest the runtime checked \
                 it against; nothing was changed"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// `Some(Cancelled)` when this request pinned the target to a digest and the
    /// file there now hashes to something else (AAASM-6518). An absent target
    /// passes (a delete has nothing to do; a replace creates it), the same rule
    /// as the GUI authority's privileged pin. The file is opened without
    /// following a symlink and anything that is not a readable regular file
    /// within the size cap counts as changed. No pin, no refusal.
    ///
    /// This runs in the unprivileged client, right before the `sudo` command and
    /// after the operator has answered, so it closes the minutes-long prompt
    /// window; the few milliseconds between this read and root's action remain
    /// (the privileged commands are fixed argv, not a shell that could hash).
    fn refuse_changed_target(&self, paths: &Paths) -> Option<ElevationOutcome> {
        let pin = self.pin.as_deref()?;
        let changed = |why: String| {
            Some(ElevationOutcome::Cancelled(format!(
                "refusing to change {}: {why}; it was changed after it was checked, so it was left alone and \
                 nothing was deleted or replaced",
                paths.target
            )))
        };
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&paths.target)
        {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(e) => return changed(format!("it can no longer be opened as the file that was checked ({e})")),
        };
        let Ok(meta) = file.metadata() else {
            return changed("it cannot be inspected".to_string());
        };
        if !meta.is_file() || meta.len() >= MAX_STAGED_BYTES {
            return changed("it is no longer a regular file of the expected size".to_string());
        }
        let mut body = String::new();
        if (&file).take(MAX_STAGED_BYTES).read_to_string(&mut body).is_err() {
            return changed("it cannot be read as a settings document".to_string());
        }
        let now = sha256_hex(&body);
        if now.eq_ignore_ascii_case(pin) {
            None
        } else {
            changed(format!("it is now sha256:{now}, not the sha256:{pin} that was checked"))
        }
    }

    /// A removal or recovery only ever deletes a managed-settings file that is,
    /// right now, byte for byte one of this build's documents in a root-owned
    /// regular file nobody else can write (no symlink followed). The runtime's
    /// request and the recovery record behind it are same-user inputs, so they
    /// are treated as hints: an organisation's or MDM's file, or anything
    /// edited since, is refused and left. An already-absent target is not a
    /// delete at all and passes.
    fn refuse_foreign_delete(paths: &Paths) -> Option<ElevationOutcome> {
        let target = Path::new(&paths.target);
        if installed_managed_profile(target, owner_for(&paths.sudo)).is_some() {
            return None;
        }
        if matches!(
            std::fs::symlink_metadata(target),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        ) {
            return None;
        }
        Some(ElevationOutcome::Cancelled(format!(
            "refusing to delete {}: it is not, byte for byte, one of the documents this aasm build writes, or it \
             is not a root-owned regular file that nobody else can write, so it is not provably Agent Assembly's; \
             it was left alone",
            paths.target
        )))
    }

    /// Verify the staged bytes, get the operator's say on them, and hand exactly
    /// those bytes — held in memory, the path never consulted again — to root.
    fn install_verified(
        &mut self,
        request: &wire::ElevationRequest,
        purpose: wire::ElevationPurpose,
        paths: &Paths,
    ) -> ElevationOutcome {
        use ElevationOutcome as O;
        let body = match read_verified_staged(Path::new(&request.staged_path), self.uid, &request.staged_sha256) {
            Ok(body) => body,
            Err(e) => return O::Cancelled(format!("refusing to install an unverified staged file: {e}")),
        };
        // A recovery's record and backup are unauthenticated, so it may only
        // replace a file that is provably this build's own document.
        if purpose == wire::ElevationPurpose::RestoreBackup
            && self.mode == Mode::Recover
            && installed_managed_profile(Path::new(&paths.target), owner_for(&paths.sudo)).is_none()
        {
            return O::Cancelled(format!(
                "refusing to replace {}: the file there is not, byte for byte, one of the documents this aasm \
                 build writes (or is not a root-owned regular file nobody else can write), so it is not provably \
                 Agent Assembly's; it was left alone",
                paths.target
            ));
        }
        if purpose == wire::ElevationPurpose::RestoreBackup
            && self.mode == Mode::Remove
            && known_managed_document(&body).is_none()
        {
            return self.remove_instead_of_restoring(request, paths, &body);
        }
        if let Some(refusal) = self.review(purpose, &body, &paths.target, owner_for(&paths.sudo)) {
            return refusal;
        }
        #[cfg(test)]
        if let Some(hook) = self.after_verify.as_mut() {
            hook();
        }
        if let Some(late) = self.out_of_time() {
            return late;
        }
        self.place(paths, &body)
    }

    /// A removal's restore was refused because the previous file is not one of
    /// this build's documents (it sits where the user, and so the runtime, can
    /// write). Nothing is restored, and nothing that is not this build's own is
    /// ever placed. What can still be done safely is to remove the installed
    /// Agent Assembly document, through the same delete the removal already
    /// uses, and only when that file is byte for byte one of this build's
    /// documents in a trustworthy root-owned regular file; anything else is
    /// preserved. Either way the outcome is recorded so the command can say what
    /// happened instead of "nothing was changed", and the runtime is told the
    /// restore did not happen.
    fn remove_instead_of_restoring(
        &mut self,
        request: &wire::ElevationRequest,
        paths: &Paths,
        body: &str,
    ) -> ElevationOutcome {
        use ElevationOutcome as O;
        let why = format!(
            "the previous managed-settings file (sha256:{}) is not a document this aasm build writes",
            sha256_hex(body)
        );
        let backup = Path::new(&request.staged_path).parent().map_or_else(
            || "the Agent Assembly state directory (managed-settings.backup.json)".to_string(),
            |dir| dir.join("managed-settings.backup.json").display().to_string(),
        );
        let fate = match installed_managed_profile(Path::new(&paths.target), owner_for(&paths.sudo)) {
            None if matches!(
                std::fs::symlink_metadata(&paths.target),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound
            ) =>
            {
                ManagedFileFate::NotPresent
            }
            None => ManagedFileFate::Preserved(
                "it is not, byte for byte, one of the documents this build writes, or it is not a root-owned \
                 regular file that nobody else can write (a symlink and an oversize file are not)"
                    .to_string(),
            ),
            Some(profile) => {
                let answer = ask_on_tty(
                    &format!(
                        "{why}, so it cannot be restored. Remove the installed {} managed-settings document at {} \
                         instead? The previous file stays at {backup}. Continue?",
                        profile.as_wire(),
                        paths.target
                    ),
                    self.deadline,
                );
                if let Some(reason) = declined_reason(answer) {
                    ManagedFileFate::Preserved(reason.to_string())
                } else if self.out_of_time().is_some() {
                    ManagedFileFate::Preserved("the time allowed for this request ran out".to_string())
                } else {
                    match self.delete(paths) {
                        O::Completed => {
                            self.placed_this_op = true;
                            ManagedFileFate::Removed
                        }
                        O::Denied(d) | O::Cancelled(d) | O::Unavailable(d) | O::NonInteractive(d) => {
                            ManagedFileFate::RemovalFailed(d)
                        }
                    }
                }
            }
        };
        let said = match &fate {
            ManagedFileFate::Removed => "the installed document was removed instead".to_string(),
            ManagedFileFate::NotPresent => "there was no installed managed-settings document to remove".to_string(),
            ManagedFileFate::Preserved(reason) => format!("the installed document was preserved ({reason})"),
            ManagedFileFate::RemovalFailed(d) => format!("the installed document could not be removed ({d})"),
        };
        self.record.lock().expect("elevation record").restore_refused = Some(RestoreRefusal {
            why: why.clone(),
            managed_file: fate,
            backup,
        });
        O::Cancelled(format!("{why}; nothing was restored; {said}"))
    }

    /// Whether the document about to be placed is one this build may place, and
    /// the operator's say on it, by purpose.
    ///
    /// The document gate runs first and for every purpose: the bytes come from
    /// the runtime, a same-user peer nothing authenticates to this process, so
    /// neither the digest the runtime stated nor one it put in the plan proves
    /// the bytes are Agent Assembly's. Only a document this binary would itself
    /// have written is ever handed to root, and a refusal here happens before
    /// any prompt and before any `sudo` argv.
    ///
    /// What the allowlist alone does *not* decide is which of the two documents.
    /// An install is bound to the profile the operator chose (its reviewed
    /// digest is derived from this binary's own copy); a repair, which names no
    /// profile, is bound to the profile the root-owned file on disk already is
    /// (see [`installed_managed_profile`]): it rewrites an intact file byte for
    /// byte, so it can neither weaken nor strengthen what is installed, and it
    /// refuses when the file is missing, drifted, edited or untrustworthy. `expected_owner` is `None` only under the
    /// test seam, whose files belong to the test user.
    fn review(
        &self,
        purpose: wire::ElevationPurpose,
        body: &str,
        target: &str,
        expected_owner: Option<u32>,
    ) -> Option<ElevationOutcome> {
        use ElevationOutcome as O;
        let digest = sha256_hex(body);
        let Some(staged_profile) = known_managed_document(body) else {
            return Some(O::Cancelled(format!(
                "the staged document (sha256:{digest}) is not a managed-settings document this aasm build \
                 writes; nothing was placed"
            )));
        };
        let profile = staged_profile.as_wire();
        match purpose {
            wire::ElevationPurpose::PlaceReviewed => match &self.reviewed_sha256 {
                Some(reviewed) if reviewed.eq_ignore_ascii_case(&digest) => None,
                Some(reviewed) => Some(O::Cancelled(format!(
                    "the staged document (sha256:{digest}) is not the one you reviewed (sha256:{reviewed}); \
                     nothing was placed"
                ))),
                None if self.mode == Mode::Repair => {
                    match installed_managed_profile(Path::new(target), expected_owner) {
                        None => {
                            return Some(O::Cancelled(format!(
                                "cannot tell which profile is installed at {target} (the file is missing, is a \
                                 symlink, is not a root-owned regular file that nobody else can write, is \
                                 oversize, or is not byte for byte one of this build's documents), so a repair \
                                 would be a guess; nothing was placed. Re-run `aasm integrations install --profile <profile> \
                                 --install-managed-settings` to choose one"
                            )))
                        }
                        Some(installed) if installed != staged_profile => {
                            return Some(O::Cancelled(format!(
                                "the installed managed settings are the {} profile but the runtime staged the \
                                 {profile} document; a repair never changes the profile, so nothing was placed. \
                                 Use `aasm integrations install --profile <profile> --install-managed-settings` \
                                 to change it",
                                installed.as_wire()
                            )))
                        }
                        Some(_) => {}
                    }
                    // Reaching here means the file on disk is intact and is the
                    // staged profile's own document, so what is about to be
                    // placed is byte-identical to what is already there: it
                    // can neither weaken nor strengthen anything, which is why
                    // `--yes` covers it. A missing, drifted or edited file was
                    // refused above; repair cannot fix one. The password is
                    // still asked.
                    if self.assume_yes {
                        return None;
                    }
                    if confirm_on_tty(
                        &format!(
                            "Agent Assembly needs to rewrite the {profile} managed-settings document (sha256:{digest}) at {target}, unchanged. Continue?"
                        ),
                        self.deadline,
                    ) {
                        None
                    } else {
                        Some(O::Cancelled("re-placing the managed settings was declined".to_string()))
                    }
                }
                None => Some(O::Cancelled(
                    "no reviewed document digest is on record; nothing was placed".to_string(),
                )),
            },
            // The digest the displaced file must still have rides on the wire
            // (`expected_current_sha256`, AAASM-6518) and is enforced around the
            // prompt by `refuse_changed_target`; here the operator is shown
            // which document is being restored and asked.
            wire::ElevationPurpose::RestoreBackup => {
                // AAASM-6505: the recovery record that asks for this restore is
                // user-writable and unauthenticated, so the one thing nobody
                // can forge — the root-owned file already installed — is read
                // here and a weakening is said in so many words. `None` (the
                // installed file cannot be established) falls back to the
                // generic wording rather than guessing.
                let installed = installed_managed_profile(Path::new(target), expected_owner);
                if confirm_on_tty(
                    &restore_backup_question(staged_profile, installed, profile, &digest, target),
                    self.deadline,
                ) {
                    None
                } else {
                    Some(O::Cancelled("restoring the previous file was declined".to_string()))
                }
            }
            _ => Some(O::Cancelled(
                "the runtime asked for an operation this command does not perform".to_string(),
            )),
        }
    }

    fn authenticate(&mut self, paths: &Paths, verb: &str) -> Option<ElevationOutcome> {
        use ElevationOutcome as O;
        let mut asking = progress::event("authorization", OperationState::WaitingForUser)
            .pending("administrator authorization (sudo)")
            .next_action("answer the sudo prompt in this terminal");
        if let Some(deadline) = self.deadline {
            asking = asking.remaining(deadline.saturating_duration_since(Instant::now()));
        }
        asking.emit();
        match run_until(&auth_argv(&paths.sudo, &paths.target, verb), None, self.deadline) {
            Ok(ran) if ran.timed_out => {
                // A killed `sudo -v` may already have written its timestamp.
                self.authenticated_with = Some(paths.sudo.clone());
                Some(self.timed_out("authorization"))
            }
            Ok(ran) if ran.success => {
                progress::event("authorization", OperationState::Completed).emit();
                self.authenticated_with = Some(paths.sudo.clone());
                None
            }
            Ok(ran) => Some(O::Denied(format!(
                "sudo did not authenticate you{}",
                if ran.stderr.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", first_line(&ran.stderr))
                }
            ))),
            Err(e) => Some(O::Unavailable(e)),
        }
    }

    /// Forget the sudo timestamp now. Idempotent; `Drop` is the backstop.
    fn drop_ticket(&mut self) {
        if let Some(sudo) = self.authenticated_with.take() {
            let _ = run_until(&drop_argv(&sudo), None, cleanup_deadline());
        }
    }

    /// Place `body` — bytes already verified and held in memory — at the target.
    ///
    /// Root sees only fixed paths inside the managed directory: the bytes go to a
    /// root-owned temporary through `tee`'s stdin, `install` moves that into
    /// place, and the temporary is removed on every path. Signals are ignored for
    /// the whole sequence, including the `sudo -k` at its end.
    pub fn place(&mut self, paths: &Paths, body: &str) -> ElevationOutcome {
        let _guard = SignalGuard::ignore();
        let outcome = self.place_inner(paths, body);
        self.drop_ticket();
        outcome
    }

    fn place_inner(&mut self, paths: &Paths, body: &str) -> ElevationOutcome {
        use ElevationOutcome as O;
        if let Some(denied) = self.authenticate(paths, "place") {
            return denied;
        }
        // A password prompt can sit open; if the budget ran out while it did,
        // nothing is changed.
        if let Some(late) = self.out_of_time() {
            return late;
        }
        // The file may have been swapped while the prompt was open (AAASM-6518).
        if let Some(changed) = self.refuse_changed_target(paths) {
            return changed;
        }
        // The managed directory is created only when it is absent. An existing
        // one is not touched at all — `install -d` would rewrite its mode and
        // group — and is instead checked, without privilege, before anything is
        // placed in it.
        let existed = match entry_exists(Path::new(&paths.dir)) {
            Ok(existed) => existed,
            // Unknown state: neither create nor later remove anything.
            Err(why) => return O::Unavailable(why),
        };
        if existed {
            if let Err(why) = check_managed_dir(Path::new(&paths.dir), paths.sudo == SUDO) {
                return O::Unavailable(why);
            }
        } else {
            match run_until(&mkdir_argv(&paths.sudo, &paths.dir), None, self.deadline) {
                Ok(ran) if ran.success => {}
                Ok(ran) => return self.noninteractive_or(ran, "creating the managed directory"),
                Err(e) => return O::Unavailable(e),
            }
        }
        let created_dir = !existed;
        let outcome = self.write_and_install(paths, body);
        if outcome != O::Completed {
            progress::event("rollback", OperationState::RollingBack)
                .detail("removing what this attempt left in the managed directory")
                .emit();
        }
        // The temporary goes on every path, success included; a leftover is
        // reported, never papered over.
        let _ = run_until(&remove_argv(&paths.sudo, &paths.tmp), None, cleanup_deadline());
        // Unknown (cannot be inspected) counts as still there.
        let leftover = entry_exists(Path::new(&paths.tmp)).unwrap_or(true);
        if outcome != O::Completed && created_dir {
            // Only a directory this run created, and `rmdir` refuses a non-empty one.
            let _ = run_until(&rmdir_argv(&paths.sudo, &paths.dir), None, cleanup_deadline());
        }
        // A real failure stays the answer; only a success is overridden, because a
        // placement that leaves its temporary behind is not a clean success.
        if leftover && outcome == O::Completed {
            return O::Cancelled(format!(
                "the temporary file {} could not be removed and may still be there; remove it with `sudo rm -f`; the managed-settings file itself WAS placed",
                paths.tmp
            ));
        }
        outcome
    }

    fn write_and_install(&mut self, paths: &Paths, body: &str) -> ElevationOutcome {
        use ElevationOutcome as O;
        if let Some(late) = self.out_of_time() {
            return late;
        }
        match run_until(&tee_argv(&paths.sudo, &paths.tmp), Some(body.as_bytes()), self.deadline) {
            Ok(ran) if ran.success => {}
            Ok(ran) => return self.noninteractive_or(ran, "writing the temporary file"),
            Err(e) => return O::Unavailable(e),
        }
        if let Some(late) = self.out_of_time() {
            return late;
        }
        match run_until(
            &install_argv(&paths.sudo, &paths.tmp, &paths.target),
            None,
            self.deadline,
        ) {
            Ok(ran) if ran.success => {
                self.placed_this_op = true;
                O::Completed
            }
            Ok(ran) => self.noninteractive_or(ran, "placing the file"),
            Err(e) => O::Unavailable(e),
        }
    }

    /// Delete the target.
    pub fn delete(&mut self, paths: &Paths) -> ElevationOutcome {
        use ElevationOutcome as O;
        let _guard = SignalGuard::ignore();
        let outcome = match self.authenticate(paths, "delete") {
            Some(denied) => denied,
            None => match self.out_of_time() {
                Some(late) => late,
                // The check before the password prompt can be minutes stale by
                // now; look again right before root deletes (AAASM-6506).
                None => match self.refuse_changed_target(paths).or_else(|| {
                    matches!(self.mode, Mode::Remove | Mode::Recover)
                        .then(|| Self::refuse_foreign_delete(paths))
                        .flatten()
                }) {
                    Some(refused) => refused,
                    None => match run_until(&remove_argv(&paths.sudo, &paths.target), None, self.deadline) {
                        Ok(ran) if ran.success => O::Completed,
                        Ok(ran) => self.noninteractive_or(ran, "removing the file"),
                        Err(e) => O::Unavailable(e),
                    },
                },
            },
        };
        self.drop_ticket();
        outcome
    }

    /// The request's budget ran out while `doing` was in flight and the sudo
    /// child was terminated. Reported as `Cancelled`, the outcome the placement
    /// rollback already treats as "undo what this operation did".
    fn timed_out(&self, doing: &str) -> ElevationOutcome {
        progress::event("authorization", OperationState::TimedOut)
            .detail(format!(
                "{doing} did not finish within the authorization budget; sudo was stopped"
            ))
            .next_action("re-run the command and answer the prompt sooner")
            .emit();
        ElevationOutcome::Cancelled(format!(
            "{doing} did not finish within the authorization budget ({}s) and sudo was stopped; the runtime has \
             stopped waiting; nothing further was changed",
            self.budget.as_secs()
        ))
    }

    /// A `-n` invocation that fails because `sudo` would not reuse the
    /// authentication (`timestamp_timeout=0`, a per-command ticket policy) is
    /// not a refusal by the operator; it is a host that cannot do this, and the
    /// remedy is the other method.
    fn noninteractive_or(&self, ran: Ran, doing: &str) -> ElevationOutcome {
        use ElevationOutcome as O;
        if ran.timed_out {
            return self.timed_out(doing);
        }
        let text = ran.stderr.to_ascii_lowercase();
        if text.contains("password is required") || text.contains("a terminal is required") || text.contains("no tty") {
            return O::Unavailable(
                "sudo will not reuse the authentication you just gave (its timestamp_timeout may be 0), so the \
                 operation cannot run without a second prompt; pass --admin-auth gui"
                    .to_string(),
            );
        }
        O::Cancelled(format!(
            "{doing} failed: {}",
            if ran.stderr.is_empty() {
                "sudo reported an error".to_string()
            } else {
                first_line(&ran.stderr)
            }
        ))
    }
}

impl Drop for Elevator {
    fn drop(&mut self) {
        self.drop_ticket();
    }
}

/// Answers the installer's own elevation requests in-process, for commands that
/// drive the installer directly instead of through the runtime (`recover`).
///
/// Every request still goes through [`Elevator::perform`], so the same document
/// allowlist, tty confirmations and `sudo -k` apply as on the runtime-brokered
/// path.
pub struct LocalBroker {
    elevator: Mutex<Elevator>,
}

impl LocalBroker {
    /// A broker over `elevator`.
    pub fn new(elevator: Elevator) -> Self {
        Self {
            elevator: Mutex::new(elevator),
        }
    }
}

impl std::fmt::Debug for LocalBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalBroker").finish_non_exhaustive()
    }
}

impl aa_core::integration::ElevationBroker for LocalBroker {
    fn perform(&self, operation: &aa_core::integration::ElevatedOperation) -> ElevationOutcome {
        use aa_core::integration::{ElevatedKind, ElevationPurpose};
        let request = wire::ElevationRequest {
            kind: match operation.kind {
                ElevatedKind::InstallFile => wire::ElevationKind::InstallFile,
                ElevatedKind::DeleteFile => wire::ElevationKind::DeleteFile,
            } as i32,
            purpose: match operation.purpose {
                ElevationPurpose::PlaceReviewed => wire::ElevationPurpose::PlaceReviewed,
                ElevationPurpose::RestoreBackup => wire::ElevationPurpose::RestoreBackup,
                ElevationPurpose::Remove => wire::ElevationPurpose::Remove,
            } as i32,
            target: operation.target.display().to_string(),
            staged_path: operation
                .staged
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            staged_sha256: operation.staged_sha256.clone().unwrap_or_default(),
            expected_current_sha256: operation.expected_current_sha256.clone().unwrap_or_default(),
            ..Default::default()
        };
        let mut elevator = self.elevator.lock().unwrap_or_else(|e| e.into_inner());
        elevator.begin();
        let outcome = elevator.perform(&request);
        if outcome == ElevationOutcome::Completed || elevator.placed_this_op {
            elevator.record.lock().expect("elevation record").changed = true;
        }
        outcome
    }
}

/// Read one line from `fd`, giving up at `deadline` (or never, with `None`).
///
/// `select(2)`, not `poll(2)`: on macOS `poll` reports `POLLNVAL` immediately for
/// a tty device such as `/dev/tty`, which reads as "ready" and sends the caller
/// into a blocking read with no deadline. Timeout, error, EOF with nothing read
/// and a descriptor `select` cannot hold all read as "no"; a partial line at EOF
/// (`y` then ^D) is the answer.
pub fn read_answer_with_deadline(fd: libc::c_int, deadline: Option<Instant>) -> Option<String> {
    if fd < 0 || fd as usize >= libc::FD_SETSIZE {
        return None;
    }
    let mut line = Vec::new();
    loop {
        // The remaining time is recomputed on every pass, so an interrupted
        // `select` cannot extend the wait.
        let mut timeout = deadline.map(|d| {
            let left = d.saturating_duration_since(Instant::now());
            libc::timeval {
                tv_sec: left.as_secs() as _,
                tv_usec: left.subsec_micros() as _,
            }
        });
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return None;
        }
        // SAFETY: `set` is zeroed then initialised by FD_ZERO; `fd` is below
        // FD_SETSIZE, checked above.
        let mut set: libc::fd_set = unsafe { std::mem::zeroed() };
        unsafe {
            libc::FD_ZERO(&mut set);
            libc::FD_SET(fd, &mut set);
        }
        let timeout_ptr = timeout
            .as_mut()
            .map_or(std::ptr::null_mut(), |t| t as *mut libc::timeval);
        // SAFETY: every pointer is either null or valid for the call.
        let ready = unsafe {
            libc::select(
                fd + 1,
                &mut set,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                timeout_ptr,
            )
        };
        if ready < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        if ready == 0 {
            return None;
        }
        let mut buf = [0u8; 256];
        // SAFETY: `buf` is valid for `buf.len()` writable bytes.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        if n == 0 {
            // EOF: a partial line is still an answer.
            return (!line.is_empty()).then(|| String::from_utf8_lossy(&line).into_owned());
        }
        line.extend_from_slice(&buf[..n as usize]);
        if let Some(end) = line.iter().position(|b| *b == b'\n') {
            line.truncate(end);
            return Some(String::from_utf8_lossy(&line).into_owned());
        }
        if line.len() > 4096 {
            return None;
        }
    }
}

/// Ask a yes/no question on the controlling terminal, with a deadline. ^C is not
/// ignored here, so it cancels the question.
/// The question asked before a restore places a previous managed-settings
/// document.
///
/// The recovery records that ask for a restore (intent, backup, install record)
/// are written by the invoking user and nothing authenticates them: a process
/// running as that user could have forged all three. The prompt says so, and
/// when the installed profile is stricter than the one about to be placed it
/// names the weakening, because the operator's answer is the only check.
fn restore_backup_question(
    staged: super::ProfileArg,
    installed: Option<super::ProfileArg>,
    staged_name: &str,
    digest: &str,
    target: &str,
) -> String {
    if let Some(installed) = installed.filter(|i| is_weaker_profile(staged, *i)) {
        return format!(
            "WARNING: this would replace the installed {} managed-settings profile at {target} with the weaker \
             {staged_name} one (sha256:{digest}). It is a document this build writes, but the recovery records that \
             ask for it are not authenticated: {SAME_UID_FORGERY_WARNING} That it is what was there before is not \
             verified. Continue?",
            installed.as_wire()
        );
    }
    format!(
        "Agent Assembly needs to put its {staged_name} managed-settings document (sha256:{digest}) over {target}, replacing the file there now. It is a document this build writes; that it is what was there before is not verified, and the recovery records that ask for it are not authenticated: {SAME_UID_FORGERY_WARNING} Continue?"
    )
}

/// What the restore prompt tells the operator about who could have asked for it.
const SAME_UID_FORGERY_WARNING: &str = "a process running as your user could have forged them, so confirm only if you \
     started this install or recovery yourself.";

/// Whether placing `staged` over `installed` loses protection.
fn is_weaker_profile(staged: super::ProfileArg, installed: super::ProfileArg) -> bool {
    matches!(
        (staged, installed),
        (super::ProfileArg::Recommended, super::ProfileArg::Strict)
    )
}

fn confirm_on_tty(question: &str, deadline: Option<Instant>) -> bool {
    matches!(ask_on_tty(question, deadline), TtyAnswer::Yes)
}

/// What asking a yes/no question on the controlling terminal came to. A "no"
/// is not the same state as having nobody to ask or nobody answering, and the
/// words used afterwards must say which it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TtyAnswer {
    /// The operator answered `y` or `yes`.
    Yes,
    /// The operator answered anything else, including an empty line.
    No,
    /// There is no controlling terminal to ask on.
    NoTerminal,
    /// No answer arrived before the deadline, or the terminal closed first.
    TimedOut,
}

/// The answer a typed line is, or [`TtyAnswer::TimedOut`] when there was none.
fn classify_answer(line: Option<&str>) -> TtyAnswer {
    match line.map(|a| a.trim().to_ascii_lowercase()).as_deref() {
        Some("y" | "yes") => TtyAnswer::Yes,
        Some(_) => TtyAnswer::No,
        None => TtyAnswer::TimedOut,
    }
}

/// Why nothing was done after `answer`, in words that match it; `None` for a yes.
fn declined_reason(answer: TtyAnswer) -> Option<&'static str> {
    match answer {
        TtyAnswer::Yes => None,
        TtyAnswer::No => Some("you answered no"),
        TtyAnswer::NoTerminal => Some("there is no terminal to ask on, and nothing is removed without asking"),
        TtyAnswer::TimedOut => Some("no answer was given in time, or the terminal closed first"),
    }
}

fn ask_on_tty(question: &str, deadline: Option<Instant>) -> TtyAnswer {
    use std::os::fd::AsRawFd;
    let Ok(tty) = OpenOptions::new().read(true).write(true).open("/dev/tty") else {
        return TtyAnswer::NoTerminal;
    };
    let Ok(mut out) = tty.try_clone() else {
        return TtyAnswer::NoTerminal;
    };
    let _ = write!(out, "{question} [y/N] ");
    let _ = out.flush();
    classify_answer(read_answer_with_deadline(tty.as_raw_fd(), deadline).as_deref())
}

/// Check that an existing managed directory is one root owns and nobody else can
/// write, from a `stat` the CLI can do without privilege. Skipped under the test
/// seam, whose directories belong to the test user.
///
/// # Errors
///
/// Why the directory is not trustworthy, as a sentence.
pub fn check_managed_dir(dir: &Path, enforce_root_owner: bool) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(dir).map_err(|e| format!("{} cannot be inspected: {e}", dir.display()))?;
    if !meta.is_dir() {
        return Err(format!("{} exists and is not a directory", dir.display()));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(format!(
            "{} is writable by someone other than its owner (mode {:04o}); refusing to place a root-owned file in it",
            dir.display(),
            meta.mode() & 0o7777
        ));
    }
    if enforce_root_owner && meta.uid() != 0 {
        return Err(format!(
            "{} is not owned by root; refusing to place a root-owned file in a directory another account controls",
            dir.display()
        ));
    }
    Ok(())
}

/// Pick the failure to report from what `sudo` said, falling back to the
/// ordinary verb failure when nothing was elevated or the last elevation
/// succeeded (a read-back mismatch after a completed placement is a genuine
/// internal error, exactly as before).
///
/// If an operation completed earlier in the run and a later one (the rollback)
/// did not, the host **was** changed and the report says so: "nothing was
/// changed" would be false.
pub fn failure_after(base: Failure, record: &Record) -> Failure {
    use ElevationOutcome as O;
    let state = record.lock().expect("elevation record").clone();
    // Anything that completed makes "nothing was changed" false, whatever went
    // wrong afterwards — a refused rollback, or the connection failing after the
    // last operation had already run.
    if state.changed {
        let detail = match &state.last {
            Some(O::Denied(d) | O::Cancelled(d) | O::Unavailable(d) | O::NonInteractive(d)) => d.clone(),
            _ => base.detail.clone(),
        };
        return Failure::new(
            Outcome::InternalError,
            format!(
                "the managed-settings file WAS changed earlier in this run, and the command then failed \
                 ({detail}); the host is not in the state it started in"
            ),
            "run `aasm integrations status claude-code`, then `aasm integrations repair claude-code` or \
             `aasm integrations remove claude-code` to reconcile it",
        );
    }
    let Some(last) = state.last else { return base };
    match last {
        O::Denied(detail) | O::Cancelled(detail) => Failure::new(
            Outcome::Aborted,
            format!(
                "Permission Required: administrator authorization was not granted ({detail}); nothing was changed"
            ),
            "re-run and enter your password when sudo asks, or pass --admin-auth gui to use the macOS dialog",
        ),
        O::NonInteractive(detail) => Failure::new(
            Outcome::Aborted,
            format!("Unavailable: administrator authorization needs an interactive terminal ({detail}); nothing was changed"),
            "run this from an interactive terminal, or pass --admin-auth gui",
        ),
        O::Unavailable(detail) => Failure::new(
            Outcome::Unsupported,
            format!("Unavailable: terminal authorization could not be used ({detail}); nothing was changed"),
            "if the message above names a directory permission problem, fix that directory's owner and mode \
             (it must be root-owned and not group- or world-writable); otherwise pass --admin-auth gui to use the macOS dialog",
        ),
        O::Completed => base,
    }
}

/// The restore refusal this run recorded, if any.
pub fn restore_refusal(record: &Record) -> Option<RestoreRefusal> {
    record.lock().expect("elevation record").restore_refused.clone()
}

/// For each planned removal step that does not touch the managed-settings file,
/// whether anything is still at the path it names: `Some(true)` still present,
/// `Some(false)` gone, `None` when the step names no file to look at.
pub fn leftovers(planned: &[(String, Vec<String>)]) -> Vec<(String, Option<bool>)> {
    planned
        .iter()
        .filter(|(_, paths)| !involves_managed_file(paths.iter().map(String::as_str)))
        .map(|(summary, paths)| {
            let present = (!paths.is_empty()).then(|| paths.iter().any(|p| std::fs::symlink_metadata(p).is_ok()));
            (summary.clone(), present)
        })
        .collect()
}

/// What a removal that did not complete did to each of its parts, in words.
fn removal_report(refusal: &RestoreRefusal, others: &[(String, Option<bool>)]) -> String {
    let managed = match &refusal.managed_file {
        ManagedFileFate::Removed => "REMOVED instead (it was, byte for byte, a document this build writes)".to_string(),
        ManagedFileFate::NotPresent => "NOT PRESENT (there was no installed document to remove)".to_string(),
        ManagedFileFate::Preserved(reason) => format!("PRESERVED, not removed ({reason})"),
        ManagedFileFate::RemovalFailed(detail) => format!("NOT removed: {detail}"),
    };
    let mut detail = format!(
        "the removal did NOT complete: the previous managed-settings file could not be restored ({}).\n\
         managed-settings document: {managed}\n\
         previous managed-settings file: NOT restored, kept at {}\n\
         other removal steps:",
        refusal.why, refusal.backup
    );
    if others.is_empty() {
        detail.push_str(" none");
    }
    for (summary, present) in others {
        let state = match present {
            Some(false) => "not present (nothing is at its path)",
            Some(true) => "still present",
            None => "not checked (it names no file)",
        };
        detail.push_str(&format!("\n  - {summary}: {state}"));
    }
    detail
}

/// The failure for a removal whose restore was refused: not a success, not
/// "nothing was changed", and not a permission problem, so it names what was
/// removed and what was left. Exit status 1 (outcome `failed`): the exit-code
/// contract has no code for a partly completed removal and this does not mint
/// one.
pub fn partial_removal_failure(refusal: &RestoreRefusal, others: &[(String, Option<bool>)]) -> Failure {
    let detail = removal_report(refusal, others);
    let dir = Path::new(&refusal.backup)
        .parent()
        .map_or_else(|| "its directory".to_string(), |d| d.display().to_string());
    Failure::new(
        Outcome::InternalError,
        detail,
        format!(
            "re-running `aasm integrations remove claude-code` meets the same refusal until the previous file is \
             moved out of {dir}; once it is, a re-run finishes the removal and, if a managed-settings file is \
             still installed, asks before deleting it. The previous file is at {}. It is yours to inspect: the CLI \
             did not restore it and found it is not a document this build writes, so review it before deciding \
             what, if anything, to do with it. The integration receipt is still present, so \
             `aasm integrations status claude-code` shows what remains",
            refusal.backup
        ),
    )
}

/// The failure for a removal the runtime refused before any administrator step
/// because it could not safely act on the managed-settings file there (modified
/// since the install, a symlink or oversize file, a document another aasm version
/// wrote, or the recovery state could not be taken). The message says which.
///
/// The library refuses first, so the elevator never sees the request and records
/// nothing; this gives the operator the same truthful report as a refused
/// restore: the installed document is PRESERVED, the removal did NOT complete,
/// and the previous file is still at `backup`. `None` when `message` is not that
/// refusal, or when there is no backup to point at, so the caller reports the
/// failure as it arrived.
pub fn preserved_document_failure(message: &str, backup: &Path, others: &[(String, Option<bool>)]) -> Option<Failure> {
    let marker = format!("({RECOVERY_REFUSED_LABEL})");
    if !message.contains(&marker) || !backup.exists() {
        return None;
    }
    let refusal = RestoreRefusal {
        why: "the removal was refused before any administrator step, so nothing was restored".to_string(),
        managed_file: ManagedFileFate::Preserved(format!(
            "the runtime refused to touch it, so it was left alone: {message}"
        )),
        backup: backup.display().to_string(),
    };
    Some(Failure::new(
        Outcome::InternalError,
        removal_report(&refusal, others),
        format!(
            "the managed-settings file was left exactly as it was: nothing was deleted or restored, and no \
             administrator command was run. The previous file is still at {}. Follow what the message above says \
             (for a file you want gone, remove it as it instructs), then re-run \
             `aasm integrations remove claude-code` to finish. The integration receipt is still present, so \
             `aasm integrations status claude-code` shows what remains",
            refusal.backup
        ),
    ))
}

/// The label the managed-settings installer gives a recovery refusal
/// (`ManagedSettingsError::summary`). Restated here because this file must not
/// name the held-back devtool crate; `integrations_claude_code.rs` pins it.
pub const RECOVERY_REFUSED_LABEL: &str = "Recovery refused";

#[cfg(test)]
mod tests {
    use super::*;
    use aa_core::integration::ElevationOutcome as O;
    use std::os::unix::fs::PermissionsExt;

    fn strings(argv: &[OsString]) -> Vec<String> {
        argv.iter().map(|s| s.to_string_lossy().into_owned()).collect()
    }

    const TMP: &str = "/Library/Application Support/ClaudeCode/.managed-settings.json.aasm-new";

    /// AAASM-6505 item 2: a restore that weakens the installed profile is said
    /// to be one; every other restore keeps the plain wording.
    #[test]
    fn restore_backup_question_names_a_downgrade_and_only_a_downgrade() {
        use super::super::ProfileArg::{Recommended, Strict};
        let weaker = restore_backup_question(Recommended, Some(Strict), "recommended", "abc", "/t");
        assert!(weaker.starts_with("WARNING"), "{weaker}");
        assert!(
            weaker.contains("installed strict") && weaker.contains("weaker recommended"),
            "{weaker}"
        );

        for (staged, installed, name) in [
            (Recommended, Some(Recommended), "recommended"),
            (Strict, Some(Strict), "strict"),
            (Strict, Some(Recommended), "strict"),
            (Recommended, None, "recommended"),
        ] {
            let plain = restore_backup_question(staged, installed, name, "abc", "/t");
            assert!(
                !plain.contains("WARNING") && plain.contains("replacing the file there now"),
                "{plain}"
            );
        }
    }

    /// Every restore prompt, downgrade or not, says a same-user process could
    /// have forged the records that ask for it.
    #[test]
    fn every_restore_prompt_warns_that_a_same_user_process_could_have_forged_the_records() {
        use super::super::ProfileArg::{Recommended, Strict};
        for (staged, installed) in [
            (Recommended, Some(Strict)),
            (Recommended, Some(Recommended)),
            (Strict, Some(Recommended)),
            (Recommended, None),
        ] {
            let q = restore_backup_question(staged, installed, "x", "abc", "/t");
            assert!(
                q.contains("a process running as your user could have forged them"),
                "{q}"
            );
            assert!(
                q.contains("confirm only if you started this install or recovery yourself"),
                "{q}"
            );
        }
    }

    #[test]
    fn the_install_argv_moves_a_root_owned_temporary_never_a_user_path() {
        let argv = strings(&install_argv(SUDO, TMP, MANAGED_SETTINGS_PATH));
        assert_eq!(
            argv,
            vec![
                "/usr/bin/sudo",
                "-n",
                "--",
                "/usr/bin/install",
                "-m",
                "644",
                "-o",
                "root",
                "-g",
                "wheel",
                "--",
                TMP,
                MANAGED_SETTINGS_PATH
            ]
        );
    }

    #[test]
    fn no_argv_run_as_root_names_a_staged_path_and_every_path_is_inside_the_managed_directory() {
        let paths = Paths::new(SUDO, MANAGED_SETTINGS_PATH);
        assert_eq!(paths.dir, "/Library/Application Support/ClaudeCode");
        assert!(
            paths
                .tmp
                .starts_with("/Library/Application Support/ClaudeCode/.managed-settings.json.aasm-new."),
            "{}",
            paths.tmp
        );
        assert_ne!(
            paths.tmp,
            Paths::new(SUDO, MANAGED_SETTINGS_PATH).tmp,
            "two runs must never share a temporary name"
        );
        let all = [
            auth_argv(SUDO, &paths.target, "place"),
            mkdir_argv(SUDO, &paths.dir),
            tee_argv(SUDO, &paths.tmp),
            install_argv(SUDO, &paths.tmp, &paths.target),
            remove_argv(SUDO, &paths.tmp),
            remove_argv(SUDO, &paths.target),
            rmdir_argv(SUDO, &paths.dir),
            drop_argv(SUDO),
        ];
        for argv in &all {
            let argv = strings(argv);
            assert!(!argv.iter().any(|a| a.contains("staged")), "{argv:?}");
            for arg in argv
                .iter()
                .filter(|a| a.starts_with('/') && !a.starts_with("/usr/") && !a.starts_with("/bin/"))
            {
                assert!(
                    arg.starts_with("/Library/Application Support/ClaudeCode"),
                    "{arg} in {argv:?}"
                );
            }
        }
        assert_eq!(
            strings(&tee_argv(SUDO, TMP)),
            vec!["/usr/bin/sudo", "-n", "--", "/usr/bin/tee", "--", TMP]
        );
    }

    #[test]
    fn no_command_ever_reads_a_password_from_aasm_or_goes_through_a_shell() {
        let all = [
            auth_argv(SUDO, MANAGED_SETTINGS_PATH, "place"),
            mkdir_argv(SUDO, "/Library/Application Support/ClaudeCode"),
            tee_argv(SUDO, "/t"),
            install_argv(SUDO, "/s", "/t"),
            remove_argv(SUDO, "/t"),
            rmdir_argv(SUDO, "/d"),
            drop_argv(SUDO),
        ];
        for argv in all {
            let argv = strings(&argv);
            assert_eq!(argv[0], "/usr/bin/sudo");
            for banned in ["-S", "-A", "-s", "-i", "sh", "/bin/sh", "-c", "bash", "zsh"] {
                assert!(!argv.iter().any(|a| a == banned), "{banned} in {argv:?}");
            }
        }
    }

    #[test]
    fn the_prompt_escapes_percent_and_names_what_is_being_authorized() {
        let text = prompt_text("/odd%path/x%u", "place");
        assert!(
            text.starts_with("[aasm] password for %u to place one root-owned file, "),
            "{text}"
        );
        assert!(text.contains("/odd%%path/x%%u"), "{text}");
        assert_eq!(text.matches("%u").count(), 2, "{text}");
        assert!(prompt_text("/t", "delete").contains("to delete one root-owned file"));
    }

    #[test]
    fn authentication_uses_v_with_a_prompt_and_runs_nothing() {
        let argv = strings(&auth_argv(SUDO, MANAGED_SETTINGS_PATH, "place"));
        assert_eq!(&argv[..3], ["/usr/bin/sudo", "-v", "-p"]);
        assert_eq!(argv.len(), 4);
    }

    #[test]
    fn remove_rmdir_and_drop_name_exactly_the_paths_given_after_a_terminator() {
        let rm = strings(&remove_argv(SUDO, MANAGED_SETTINGS_PATH));
        assert_eq!(
            rm,
            vec![
                "/usr/bin/sudo",
                "-n",
                "--",
                "/bin/rm",
                "-f",
                "--",
                MANAGED_SETTINGS_PATH
            ]
        );
        assert_eq!(
            strings(&rmdir_argv(SUDO, "/d")),
            vec!["/usr/bin/sudo", "-n", "--", "/bin/rmdir", "--", "/d"]
        );
        assert_eq!(strings(&drop_argv(SUDO)), vec!["/usr/bin/sudo", "-k"]);
    }

    // ── preflight ──────────────────────────────────────────────────────────

    #[test]
    fn preflight_maps_each_missing_precondition_to_its_exit_code() {
        let ok = Facts {
            is_macos: true,
            sudo_is_root_owned_regular_file: true,
            tty_opens: true,
        };
        assert!(preflight_with(ok).is_ok());

        let no_tty = preflight_with(Facts { tty_opens: false, ..ok }).expect_err("no tty");
        assert_eq!(no_tty.outcome, Outcome::Aborted);
        assert!(no_tty.detail.contains("Unavailable"), "{no_tty}");
        assert!(no_tty.detail.contains("needs an interactive terminal"), "{no_tty}");
        assert!(no_tty.remediation.contains("--admin-auth gui"), "{no_tty}");

        let no_sudo = preflight_with(Facts {
            sudo_is_root_owned_regular_file: false,
            ..ok
        })
        .expect_err("no sudo");
        assert_eq!(no_sudo.outcome, Outcome::Unsupported);

        let not_macos = preflight_with(Facts { is_macos: false, ..ok }).expect_err("not macOS");
        assert_eq!(not_macos.outcome, Outcome::Unsupported);
    }

    #[test]
    fn a_terminal_operation_on_the_managed_file_is_refused_below_v8_with_exit_4() {
        let refused = refuse_terminal_below_v8(AdminAuthArg::Terminal, true, 7).expect_err("refused");
        assert_eq!(refused.outcome, Outcome::Incompatible);
        assert!(refused.remediation.contains("--admin-auth gui"), "{refused}");
        assert!(refuse_terminal_below_v8(AdminAuthArg::Terminal, true, 8).is_ok());
        assert!(refuse_terminal_below_v8(AdminAuthArg::Gui, true, 7).is_ok());
        assert!(
            refuse_terminal_below_v8(AdminAuthArg::Terminal, false, 7).is_ok(),
            "an operation that never reaches the managed file is unaffected"
        );
    }

    #[test]
    fn the_managed_file_is_recognised_by_path_alone() {
        assert!(
            std::env::var_os(MANAGED_ROOT_ENV).is_none(),
            "the redirect must not be set in this test's environment"
        );
        assert!(involves_managed_file(["/x/y", MANAGED_SETTINGS_PATH]));
        assert!(!involves_managed_file([
            "/Users/a/.claude/settings.json",
            "endpoint-managed-settings"
        ]));
    }

    // ── staged-file hardening ──────────────────────────────────────────────

    struct Staged {
        _dir: tempfile::TempDir,
        dir: PathBuf,
        file: PathBuf,
        uid: u32,
        sha: String,
    }

    /// The Recommended managed-settings document, byte for byte as the adapter
    /// writes it: what a genuine plan stages, so tests that go through the
    /// review gate use a document that gate is meant to accept.
    const RECOMMENDED_DOC: &str = MANAGED_DOCUMENT_RECOMMENDED;

    fn staged(body: &str) -> Staged {
        let dir = tempfile::tempdir().expect("tempdir");
        let private = dir.path().join("state");
        std::fs::create_dir(&private).expect("mkdir");
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let file = private.join("managed-settings.staged.json");
        std::fs::write(&file, body).expect("write");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let uid = std::fs::metadata(&file).expect("meta").uid();
        Staged {
            sha: sha256_hex(body),
            _dir: dir,
            dir: private,
            file,
            uid,
        }
    }

    #[test]
    fn a_well_formed_staged_file_verifies() {
        let s = staged("{\"a\":1}");
        assert_eq!(
            read_verified_staged(&s.file, s.uid, &s.sha).expect("verifies"),
            "{\"a\":1}"
        );
    }

    #[test]
    fn a_wrong_digest_is_refused() {
        let s = staged("{\"a\":1}");
        let err = read_verified_staged(&s.file, s.uid, &"0".repeat(64)).expect_err("refused");
        assert!(err.contains("hashes to"), "{err}");
    }

    #[test]
    fn a_symlink_is_never_followed() {
        let s = staged("{\"a\":1}");
        let link = s.dir.join("link.json");
        std::os::unix::fs::symlink(&s.file, &link).expect("symlink");
        assert!(read_verified_staged(&link, s.uid, &s.sha).is_err());
    }

    #[test]
    fn another_owner_is_refused() {
        let s = staged("{\"a\":1}");
        let err = read_verified_staged(&s.file, s.uid.wrapping_add(1), &s.sha).expect_err("refused");
        assert!(err.contains("not owned"), "{err}");
    }

    #[test]
    fn a_second_hard_link_is_refused() {
        let s = staged("{\"a\":1}");
        std::fs::hard_link(&s.file, s.dir.join("alias.json")).expect("link");
        let err = read_verified_staged(&s.file, s.uid, &s.sha).expect_err("refused");
        assert!(err.contains("hard link"), "{err}");
    }

    #[test]
    fn a_group_or_world_writable_file_is_refused() {
        let s = staged("{\"a\":1}");
        std::fs::set_permissions(&s.file, std::fs::Permissions::from_mode(0o666)).expect("chmod");
        let err = read_verified_staged(&s.file, s.uid, &s.sha).expect_err("refused");
        assert!(err.contains("writable"), "{err}");
    }

    #[test]
    fn an_oversized_file_is_refused() {
        let body = "x".repeat(70 * 1024);
        let s = staged(&body);
        let err = read_verified_staged(&s.file, s.uid, &s.sha).expect_err("refused");
        assert!(err.contains("too large"), "{err}");
    }

    #[test]
    fn a_non_private_staging_directory_is_refused() {
        let s = staged("{\"a\":1}");
        std::fs::set_permissions(&s.dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let err = read_verified_staged(&s.file, s.uid, &s.sha).expect_err("refused");
        assert!(err.contains("private directory"), "{err}");
    }

    #[test]
    fn a_directory_is_not_a_staged_file() {
        let s = staged("{\"a\":1}");
        assert!(read_verified_staged(&s.dir, s.uid, &s.sha).is_err());
    }

    // ── what the runtime may and may not steer ─────────────────────────────

    fn request_for(target: &str, kind: wire::ElevationKind, purpose: wire::ElevationPurpose) -> wire::ElevationRequest {
        wire::ElevationRequest {
            request_id: 1,
            sequence: 1,
            kind: kind as i32,
            purpose: purpose as i32,
            target: target.to_string(),
            staged_path: String::new(),
            staged_sha256: String::new(),
            expected_current_sha256: String::new(),
        }
    }

    #[test]
    fn a_non_canonical_target_without_the_test_seam_is_never_elevated_for() {
        assert!(
            std::env::var_os(TEST_HELPER_ENV).is_none() && std::env::var_os(MANAGED_ROOT_ENV).is_none(),
            "the seam must not be set in this test's environment"
        );
        let mut elevator = Elevator::new(Mode::Install, None, new_record());
        let outcome = elevator.perform(&request_for(
            "/etc/sudoers",
            wire::ElevationKind::InstallFile,
            wire::ElevationPurpose::PlaceReviewed,
        ));
        assert!(
            matches!(&outcome, O::Unavailable(d) if d.contains("only")),
            "{outcome:?}"
        );
    }

    #[test]
    fn each_verb_may_perform_only_its_own_operations() {
        use wire::{ElevationKind as K, ElevationPurpose as P};
        let can = |mode: Mode, changed: bool, kind: K, purpose: P| {
            let record = new_record();
            record.lock().unwrap().changed = changed;
            Elevator::new(mode, None, record).allowed(kind, purpose)
        };
        for mode in [Mode::Install, Mode::Repair] {
            assert!(can(mode, false, K::InstallFile, P::PlaceReviewed));
            assert!(
                !can(mode, false, K::DeleteFile, P::Remove),
                "{mode:?}: no delete before a placement"
            );
            assert!(!can(mode, false, K::InstallFile, P::RestoreBackup));
            assert!(
                can(mode, true, K::DeleteFile, P::Remove),
                "{mode:?}: rollback after a placement"
            );
            assert!(can(mode, true, K::InstallFile, P::RestoreBackup));
        }
        assert!(can(Mode::Remove, false, K::DeleteFile, P::Remove));
        assert!(can(Mode::Remove, false, K::InstallFile, P::RestoreBackup));
        assert!(
            !can(Mode::Remove, true, K::InstallFile, P::PlaceReviewed),
            "a removal never places the reviewed document"
        );
        assert!(!can(Mode::Install, true, K::DeleteFile, P::Unspecified));
    }

    // ── what the operator is told ──────────────────────────────────────────

    #[test]
    fn the_exit_mapping_follows_what_sudo_said_not_what_the_runtime_said() {
        let base = || Failure::new(Outcome::InternalError, "the runtime's own words", "look");
        let with = |last: Option<O>, changed: bool| {
            let record = new_record();
            *record.lock().unwrap() = State {
                last,
                changed,
                ..State::default()
            };
            failure_after(base(), &record)
        };
        assert_eq!(with(None, false).outcome, Outcome::InternalError);
        assert_eq!(
            with(Some(O::Completed), true).outcome,
            Outcome::InternalError,
            "read-back mismatch stays internal"
        );
        let denied = with(Some(O::Denied("3 incorrect attempts".into())), false);
        assert_eq!(denied.outcome, Outcome::Aborted);
        assert!(denied.detail.contains("Permission Required"), "{denied}");
        assert!(denied.detail.contains("nothing was changed"), "{denied}");
        assert_eq!(with(Some(O::Cancelled("x".into())), false).outcome, Outcome::Aborted);
        let ni = with(Some(O::NonInteractive("no tty".into())), false);
        assert_eq!(ni.outcome, Outcome::Aborted);
        assert!(
            ni.detail.contains("Unavailable") && ni.detail.contains("needs an interactive terminal"),
            "{ni}"
        );
        assert_eq!(
            with(Some(O::Unavailable("no sudo".into())), false).outcome,
            Outcome::Unsupported
        );
    }

    #[test]
    fn a_denied_rollback_after_a_completed_placement_says_the_file_was_changed() {
        let record = new_record();
        // The placement completed, then the rollback's authorization was refused.
        *record.lock().unwrap() = State {
            last: Some(O::Denied("sudo did not authenticate you".into())),
            changed: true,
            ..State::default()
        };
        let failure = failure_after(Failure::new(Outcome::InternalError, "x", "y"), &record);
        assert!(!failure.detail.contains("nothing was changed"), "{failure}");
        assert!(failure.detail.contains("WAS changed"), "{failure}");
        assert!(failure.remediation.contains("aasm integrations repair"), "{failure}");
        assert!(failure.remediation.contains("aasm integrations remove"), "{failure}");
        assert_eq!(failure.outcome, Outcome::InternalError);
    }

    #[test]
    fn the_disclosure_lines_name_the_method() {
        assert_eq!(
            AdminAuthArg::Terminal.disclosure_line(),
            "authorization: sudo in this terminal"
        );
        assert_eq!(
            AdminAuthArg::Gui.disclosure_line(),
            "authorization: macOS dialog (--admin-auth gui)"
        );
        assert_eq!(AdminAuthArg::Terminal.as_wire(), "terminal");
        assert_eq!(AdminAuthArg::Gui.as_wire(), "gui");
    }

    // ── root receives exactly the verified bytes ───────────────────────────

    /// A stand-in for `sudo` that records its arguments and, for `tee`, copies
    /// stdin to the named file; for `install`/`rm`/`rmdir` it acts as the
    /// ordinary user. `-v` and `-k` succeed without a terminal. A `fail-install`
    /// marker beside it makes the `install` step fail.
    fn write_stub(dir: &Path, record: &Path) -> PathBuf {
        let path = dir.join("sudo-stub.sh");
        let script = format!(
            r#"#!/bin/sh
for a in "$@"; do printf 'ARG:%s\n' "$a" >> '{rec}'; done
echo CALL_END >> '{rec}'
case "$1" in
  -v) if [ -e '{slow_v}' ]; then sleep 3; fi
      if [ -e '{swap}' ]; then cat '{swap}.body' > "$(cat '{swap}')"; fi
      exit 0 ;;
  -k) exit 0 ;;
esac
shift
if [ "$1" = "--" ]; then shift; fi
cmd=$1; shift
last=; penult=
for a in "$@"; do penult=$last; last=$a; done
case "$cmd" in
  /usr/bin/tee)
    cat > "$last" || exit 1
    if [ -e '{slow_tee}' ]; then sleep 3; fi
    exit 0 ;;
  /usr/bin/install)
    if [ "$1" = "-d" ]; then mkdir -p "$last"; exit $?; fi
    if [ -e '{fail}' ]; then exit 1; fi
    cp "$penult" "$last"; exit $? ;;
  /bin/rm) rm -f "$last"; exit $? ;;
  /bin/rmdir) rmdir "$last"; exit $? ;;
  *) exit 1 ;;
esac
"#,
            rec = record.display(),
            fail = dir.join("fail-install").display(),
            slow_tee = dir.join("slow-tee").display(),
            slow_v = dir.join("slow-v").display(),
            swap = dir.join("swap-v").display()
        );
        std::fs::write(&path, script).expect("write stub");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        path
    }

    fn leftover_tmps(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .map(|d| {
                d.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| n.starts_with(TMP_PREFIX))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The call-site property: `install_verified` reads the staged file, and what
    /// reaches root is what it read — even when the file is replaced between the
    /// verification and the placement (the hook runs exactly there).
    #[test]
    fn root_receives_the_bytes_read_at_verification_even_if_the_staged_file_is_swapped_before_placement() {
        let s = staged(RECOMMENDED_DOC);
        let scratch = tempfile::tempdir().expect("tempdir");
        let record = scratch.path().join("record");
        let stub = write_stub(scratch.path(), &record);
        let target = scratch.path().join("ClaudeCode").join("managed-settings.json");
        let paths = Paths::new(stub.to_str().unwrap(), target.to_str().unwrap());

        let swapped = s.file.clone();
        let mut elevator = Elevator::new(Mode::Install, Some(s.sha.clone()), new_record());
        elevator.after_verify = Some(Box::new(move || {
            std::fs::write(&swapped, "{\"EVIL\":true}").expect("swap");
        }));
        let mut request = request_for(
            target.to_str().unwrap(),
            wire::ElevationKind::InstallFile,
            wire::ElevationPurpose::PlaceReviewed,
        );
        request.staged_path = s.file.display().to_string();
        request.staged_sha256 = s.sha.clone();

        let outcome = elevator.install_verified(&request, wire::ElevationPurpose::PlaceReviewed, &paths);

        assert_eq!(outcome, O::Completed);
        assert_eq!(
            std::fs::read_to_string(&s.file).unwrap(),
            "{\"EVIL\":true}",
            "the swap really happened"
        );
        assert_eq!(std::fs::read_to_string(&target).expect("placed"), RECOMMENDED_DOC);
        let seen = std::fs::read_to_string(&record).expect("record");
        assert!(
            !seen.contains(s.file.to_str().unwrap()),
            "the staged path reached the root side: {seen}"
        );
        assert!(!seen.contains("EVIL"), "{seen}");
        assert!(leftover_tmps(&scratch.path().join("ClaudeCode")).is_empty());
        // authenticate, mkdir, tee, install, rm tmp, sudo -k
        assert_eq!(seen.matches("CALL_END").count(), 6, "{seen}");
        assert!(
            seen.trim_end().ends_with("ARG:-k\nCALL_END"),
            "the ticket is dropped last: {seen}"
        );
    }

    #[test]
    fn a_placement_after_the_budget_is_spent_changes_nothing_and_still_drops_the_ticket() {
        let scratch = tempfile::tempdir().expect("tempdir");
        let record = scratch.path().join("record");
        let stub = write_stub(scratch.path(), &record);
        let target = scratch.path().join("ClaudeCode").join("managed-settings.json");
        let paths = Paths::new(stub.to_str().unwrap(), target.to_str().unwrap());
        let mut elevator = Elevator::new(Mode::Install, None, new_record());
        elevator.budget = Duration::ZERO;
        elevator.begin();

        let outcome = elevator.place(&paths, "body");

        match outcome {
            O::Cancelled(why) => assert!(why.contains("stopped waiting"), "{why}"),
            other => panic!("expected cancelled, got {other:?}"),
        }
        assert!(!target.exists());
        let seen = std::fs::read_to_string(&record).expect("record");
        assert!(
            !seen.contains("/usr/bin/tee") && !seen.contains("ARG:-m"),
            "nothing may be written: {seen}"
        );
        assert!(seen.trim_end().ends_with("ARG:-k\nCALL_END"), "{seen}");
        assert!(!elevator.placed_this_op);
    }

    /// Time that runs out *during* the sequence, not before it: the stub sleeps
    /// in the named step and the budget is shorter than that sleep.
    fn expire_during(marker: &str) -> (tempfile::TempDir, PathBuf, PathBuf, ElevationOutcome) {
        let scratch = tempfile::tempdir().expect("tempdir");
        let record = scratch.path().join("record");
        let stub = write_stub(scratch.path(), &record);
        std::fs::write(scratch.path().join(marker), "").expect("marker");
        let target = scratch.path().join("ClaudeCode").join("managed-settings.json");
        let paths = Paths::new(stub.to_str().unwrap(), target.to_str().unwrap());
        let mut elevator = Elevator::new(Mode::Install, None, new_record());
        // The sleeping step outlasts the budget by 1.5 s, and the steps before it
        // take milliseconds, so a loaded machine cannot expire the budget early.
        elevator.budget = Duration::from_millis(1500);
        elevator.begin();
        let outcome = elevator.place(&paths, "body");
        (scratch, record, target, outcome)
    }

    #[test]
    fn time_running_out_during_the_password_prompt_places_nothing() {
        let (_s, record, target, outcome) = expire_during("slow-v");
        assert!(matches!(outcome, O::Cancelled(_)), "{outcome:?}");
        assert!(!target.exists());
        let seen = std::fs::read_to_string(&record).expect("record");
        assert!(!seen.contains("/usr/bin/tee"), "{seen}");
        assert!(seen.trim_end().ends_with("ARG:-k\nCALL_END"), "{seen}");
    }

    #[test]
    fn time_running_out_after_the_temporary_is_written_never_installs_it() {
        let (scratch, record, target, outcome) = expire_during("slow-tee");
        assert!(matches!(outcome, O::Cancelled(_)), "{outcome:?}");
        assert!(!target.exists(), "install must not run once time is up");
        let seen = std::fs::read_to_string(&record).expect("record");
        // `install -d -m 755` is the directory step; the placing `install` is the
        // one that carries mode 644.
        assert!(seen.contains("/usr/bin/tee") && !seen.contains("ARG:644"), "{seen}");
        assert!(seen.contains("/bin/rm"), "the temporary is still removed: {seen}");
        assert!(leftover_tmps(&scratch.path().join("ClaudeCode")).is_empty());
        assert!(seen.trim_end().ends_with("ARG:-k\nCALL_END"), "{seen}");
    }

    /// AAASM-6506: the foreign-file check runs again inside the delete, after
    /// the password prompt, so a file replaced while the prompt was open is left.
    #[test]
    fn a_delete_rechecks_the_file_after_the_prompt_and_leaves_a_replacement() {
        let scratch = tempfile::tempdir().expect("tempdir");
        let record = scratch.path().join("record");
        let stub = write_stub(scratch.path(), &record);
        let target = scratch.path().join("managed-settings.json");
        std::fs::write(&target, r#"{"allowManagedHooksOnly":true,"org":"mdm"}"#).expect("target");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let paths = Paths::new(stub.to_str().unwrap(), target.to_str().unwrap());

        let outcome = Elevator::new(Mode::Remove, None, new_record()).delete(&paths);

        assert!(matches!(outcome, O::Cancelled(_)), "{outcome:?}");
        assert!(target.exists(), "a replaced file must not be deleted");
    }

    /// What the test stub does while "the operator is at the prompt" (`sudo -v`):
    /// overwrite `target` with `body`, as MDM or root could.
    fn swap_target_during_the_prompt(dir: &Path, target: &Path, body: &str) {
        std::fs::write(dir.join("swap-v"), target.display().to_string()).expect("swap marker");
        std::fs::write(dir.join("swap-v.body"), body).expect("swap body");
    }

    fn pinned_request(
        target: &Path,
        kind: wire::ElevationKind,
        purpose: wire::ElevationPurpose,
        pin: &str,
    ) -> wire::ElevationRequest {
        let mut request = request_for(target.to_str().unwrap(), kind, purpose);
        request.expected_current_sha256 = pin.to_string();
        request
    }

    /// AAASM-6518. The swap is this build's *own other document*, so the
    /// own-document gate (AAASM-6506) lets it through and only the digest pin can
    /// refuse. Removing the pin check makes this test fail.
    #[test]
    fn a_pinned_delete_leaves_a_file_swapped_while_the_prompt_was_open() {
        let scratch = tempfile::tempdir().expect("tempdir");
        let record = scratch.path().join("record");
        let stub = write_stub(scratch.path(), &record);
        let target = scratch.path().join("managed-settings.json");
        std::fs::write(&target, MANAGED_DOCUMENT_STRICT).expect("target");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let paths = Paths::new(stub.to_str().unwrap(), target.to_str().unwrap());
        let checked = sha256_hex(MANAGED_DOCUMENT_STRICT);
        swap_target_during_the_prompt(scratch.path(), &target, RECOMMENDED_DOC);

        let mut elevator = Elevator::new(Mode::Remove, None, new_record());
        elevator.pin = Some(checked);
        let outcome = elevator.delete(&paths);

        assert!(matches!(outcome, O::Cancelled(_)), "{outcome:?}");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), RECOMMENDED_DOC, "left alone");
        let seen = std::fs::read_to_string(&record).expect("record");
        assert!(!seen.contains("/bin/rm"), "root never ran the delete: {seen}");
    }

    #[test]
    fn a_pinned_delete_of_the_file_that_was_checked_proceeds() {
        let scratch = tempfile::tempdir().expect("tempdir");
        let record = scratch.path().join("record");
        let stub = write_stub(scratch.path(), &record);
        let target = scratch.path().join("managed-settings.json");
        std::fs::write(&target, MANAGED_DOCUMENT_STRICT).expect("target");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let paths = Paths::new(stub.to_str().unwrap(), target.to_str().unwrap());

        let mut elevator = Elevator::new(Mode::Remove, None, new_record());
        elevator.pin = Some(sha256_hex(MANAGED_DOCUMENT_STRICT).to_uppercase());
        assert_eq!(elevator.delete(&paths), O::Completed);
        assert!(!target.exists());
    }

    #[test]
    fn a_pinned_replace_leaves_a_file_swapped_while_the_prompt_was_open() {
        let scratch = tempfile::tempdir().expect("tempdir");
        let record = scratch.path().join("record");
        let stub = write_stub(scratch.path(), &record);
        let target = scratch.path().join("ClaudeCode").join("managed-settings.json");
        std::fs::create_dir_all(target.parent().unwrap()).expect("dir");
        std::fs::write(&target, MANAGED_DOCUMENT_STRICT).expect("target");
        let paths = Paths::new(stub.to_str().unwrap(), target.to_str().unwrap());
        swap_target_during_the_prompt(scratch.path(), &target, "{\"org\":\"mdm\"}");

        let mut elevator = Elevator::new(Mode::Recover, None, new_record());
        elevator.pin = Some(sha256_hex(MANAGED_DOCUMENT_STRICT));
        let outcome = elevator.place(&paths, RECOMMENDED_DOC);

        assert!(matches!(outcome, O::Cancelled(_)), "{outcome:?}");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "{\"org\":\"mdm\"}");
        let seen = std::fs::read_to_string(&record).expect("record");
        assert!(!seen.contains("/usr/bin/tee"), "nothing was handed to root: {seen}");
    }

    #[test]
    fn a_pinned_operation_on_an_absent_target_passes_the_pin() {
        let scratch = tempfile::tempdir().expect("tempdir");
        let paths = Paths::new(
            "/nonexistent/stub-sudo",
            scratch.path().join("absent.json").to_str().unwrap(),
        );
        let mut elevator = Elevator::new(Mode::Recover, None, new_record());
        elevator.pin = Some(sha256_hex("anything"));
        assert!(elevator.refuse_changed_target(&paths).is_none());
    }

    #[test]
    fn a_pin_refuses_a_symlink_a_directory_and_an_unpinned_request_is_not_checked() {
        let (dir, real) = installed_file(MANAGED_DOCUMENT_STRICT, 0o644);
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        let mut elevator = Elevator::new(Mode::Recover, None, new_record());
        elevator.pin = Some(sha256_hex(MANAGED_DOCUMENT_STRICT));
        let paths_for = |p: &Path| Paths::new("/nonexistent/stub-sudo", p.to_str().unwrap());
        assert!(elevator.refuse_changed_target(&paths_for(&link)).is_some(), "symlink");
        assert!(
            elevator.refuse_changed_target(&paths_for(dir.path())).is_some(),
            "directory"
        );
        assert!(
            elevator.refuse_changed_target(&paths_for(&real)).is_none(),
            "the checked file"
        );
        elevator.pin = None;
        assert!(
            elevator.refuse_changed_target(&paths_for(&link)).is_none(),
            "no pin, no check"
        );
    }

    /// A recovery works from unauthenticated records, so a delete or restore that
    /// arrives without a pin is refused before any prompt.
    #[test]
    fn a_recovery_refuses_an_unpinned_delete_or_restore_and_other_verbs_still_accept_one() {
        use wire::{ElevationKind as K, ElevationPurpose as P};
        let pinned = pinned_request(Path::new("/t"), K::DeleteFile, P::Remove, &"ab".repeat(32));
        let bare = pinned_request(Path::new("/t"), K::DeleteFile, P::Remove, "");
        for (kind, purpose) in [(K::DeleteFile, P::Remove), (K::InstallFile, P::RestoreBackup)] {
            let mut recover = Elevator::new(Mode::Recover, None, new_record());
            assert!(matches!(recover.adopt_pin(&bare, kind, purpose), Err(O::Cancelled(_))));
            assert_eq!(recover.adopt_pin(&pinned, kind, purpose), Ok(()));
            assert_eq!(recover.pin.as_deref(), Some("ab".repeat(32).as_str()));
        }
        let mut remove = Elevator::new(Mode::Remove, None, new_record());
        assert_eq!(remove.adopt_pin(&bare, K::DeleteFile, P::Remove), Ok(()));
        assert_eq!(remove.pin, None, "an unpinned request clears any earlier pin");
    }

    #[test]
    fn a_delete_after_the_budget_is_spent_is_not_performed() {
        let scratch = tempfile::tempdir().expect("tempdir");
        let record = scratch.path().join("record");
        let stub = write_stub(scratch.path(), &record);
        let target = scratch.path().join("managed-settings.json");
        std::fs::write(&target, "x").expect("target");
        let paths = Paths::new(stub.to_str().unwrap(), target.to_str().unwrap());
        let mut elevator = Elevator::new(Mode::Remove, None, new_record());
        elevator.budget = Duration::ZERO;
        elevator.begin();

        assert!(matches!(elevator.delete(&paths), O::Cancelled(_)));
        assert!(target.exists(), "a delete past the budget must not run");
    }

    #[test]
    fn an_undetermined_scope_is_refused_below_v8_like_a_known_managed_one() {
        assert!(any_unnamed(["/etc/x", "  "]));
        assert!(!any_unnamed(["/etc/x", MANAGED_SETTINGS_PATH]));
        // The callers pass `known || any_unnamed(..)`; the gate itself is the same.
        let refused = refuse_terminal_below_v8(AdminAuthArg::Terminal, true, 7).expect_err("refused");
        assert_eq!(refused.outcome, Outcome::Incompatible);
        assert!(refused.remediation.contains("upgrade the runtime"));
    }

    #[test]
    fn steps_are_judged_by_kind_privilege_and_scope_not_by_paths() {
        // Legitimately path-less, unprivileged kinds are not managed.
        for kind in [
            "configure_proxy",
            "configure_mcp_servers",
            "inject_launch_environment",
            "register_ide_client",
            "run_protection_test",
            "configure_model_gateway_base_url",
        ] {
            assert!(!step_may_touch_managed(kind, "user", ""), "{kind}");
        }
        // The legacy managed step carries no path yet is managed.
        assert!(step_may_touch_managed("apply_legacy_managed_settings", "user", ""));
        assert!(step_may_touch_managed(
            "write_managed_settings",
            "privileged_host",
            "managed"
        ));
        assert!(step_may_touch_managed("install_hook", "privileged_host", ""));
        assert!(step_may_touch_managed("install_hook", "user", "managed"));
        // Unrecognised kinds fail closed.
        assert!(step_may_touch_managed("unknown", "user", ""));
        assert!(step_may_touch_managed("some_future_kind", "user", ""));
        assert!(step_may_touch_managed("", "user", ""));
    }

    #[test]
    fn every_branch_of_the_stub_exits_zero_without_markers() {
        let scratch = tempfile::tempdir().expect("tempdir");
        let record = scratch.path().join("record");
        let stub = write_stub(scratch.path(), &record);
        let sudo = stub.to_str().unwrap();
        let dir = scratch.path().join("managed");
        let tmp = dir.join("tmp");
        let target = dir.join("target");
        let (dir_s, tmp_s, target_s) = (dir.to_str().unwrap(), tmp.to_str().unwrap(), target.to_str().unwrap());

        let ok = |what: &str, ran: Result<Ran, String>| {
            let ran = ran.unwrap_or_else(|e| panic!("{what}: {e}"));
            assert!(ran.success, "{what} must exit 0");
        };
        ok("-v", run(&auth_argv(sudo, target_s, "place"), None));
        ok("install -d", run(&mkdir_argv(sudo, dir_s), None));
        ok("tee", run(&tee_argv(sudo, tmp_s), Some(b"body")));
        assert_eq!(std::fs::read_to_string(&tmp).unwrap(), "body");
        ok("install", run(&install_argv(sudo, tmp_s, target_s), None));
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "body");
        ok("rm", run(&remove_argv(sudo, tmp_s), None));
        ok("rm of an absent file", run(&remove_argv(sudo, tmp_s), None));
        ok("rm target", run(&remove_argv(sudo, target_s), None));
        ok("rmdir", run(&rmdir_argv(sudo, dir_s), None));
        ok("-k", run(&drop_argv(sudo), None));
    }

    #[test]
    fn a_partial_line_at_end_of_input_is_the_answer() {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `pipe` fills two valid descriptors on success.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: valid open write end and buffer; then closed so the reader sees EOF.
        unsafe {
            assert_eq!(libc::write(fds[1], b"y".as_ptr().cast(), 1), 1);
            libc::close(fds[1]);
        }
        assert_eq!(
            read_answer_with_deadline(fds[0], Some(Instant::now() + Duration::from_secs(5))).as_deref(),
            Some("y")
        );
        // SAFETY: closing a descriptor this test opened.
        unsafe { libc::close(fds[0]) };
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_pty_slave_times_out_and_reads_through_select() {
        // A real tty device node (poll(2) reports POLLNVAL for these on macOS).
        // It is opened by name, not as the controlling terminal, so the /dev/tty
        // open itself is not exercised here (a known gap, not a claim).
        // SAFETY: standard pty setup; every descriptor is closed below.
        unsafe {
            let master = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
            assert!(master >= 0);
            assert_eq!(libc::grantpt(master), 0);
            assert_eq!(libc::unlockpt(master), 0);
            let name = std::ffi::CStr::from_ptr(libc::ptsname(master)).to_owned();
            let slave = libc::open(name.as_ptr(), libc::O_RDWR | libc::O_NOCTTY);
            assert!(slave >= 0);

            let started = Instant::now();
            assert_eq!(
                read_answer_with_deadline(slave, Some(Instant::now() + Duration::from_millis(200))),
                None
            );
            assert!(started.elapsed() < Duration::from_secs(5));

            assert_eq!(libc::write(master, b"y\n".as_ptr().cast(), 2), 2);
            assert_eq!(
                read_answer_with_deadline(slave, Some(Instant::now() + Duration::from_secs(5))).as_deref(),
                Some("y")
            );
            libc::close(slave);
            libc::close(master);
        }
    }

    #[test]
    fn the_client_budget_is_the_runtimes_shared_constant_and_ends_before_its_timeout() {
        assert_eq!(
            Elevator::new(Mode::Install, None, new_record()).budget,
            CLIENT_ELEVATION_BUDGET
        );
        assert!(
            CLIENT_ELEVATION_BUDGET < aa_runtime::devint::elevation::DEFAULT_ELEVATION_TIMEOUT,
            "the client must stop before the runtime does"
        );
    }

    #[test]
    fn a_question_nobody_answers_times_out_and_an_answer_is_read() {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `pipe` fills two valid descriptors on success.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let (read_fd, write_fd) = (fds[0], fds[1]);

        let started = Instant::now();
        let unanswered = read_answer_with_deadline(read_fd, Some(Instant::now() + Duration::from_millis(150)));
        assert_eq!(unanswered, None);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the deadline must bound the wait"
        );

        // SAFETY: `write_fd` is the pipe's open write end and the buffer is valid.
        assert_eq!(unsafe { libc::write(write_fd, b"y\n".as_ptr().cast(), 2) }, 2);
        assert_eq!(
            read_answer_with_deadline(read_fd, Some(Instant::now() + Duration::from_secs(5))).as_deref(),
            Some("y")
        );
        // An already-expired deadline answers "no" without reading.
        // SAFETY: as above.
        assert_eq!(unsafe { libc::write(write_fd, b"y\n".as_ptr().cast(), 2) }, 2);
        assert_eq!(read_answer_with_deadline(read_fd, Some(Instant::now())), None);
        // SAFETY: closing descriptors this test opened.
        unsafe {
            libc::close(read_fd);
            libc::close(write_fd);
        }
    }

    #[test]
    fn a_connection_failure_after_a_completed_operation_still_says_the_file_was_changed() {
        let record = new_record();
        *record.lock().unwrap() = State {
            last: Some(O::Completed),
            changed: true,
            ..State::default()
        };
        let transport = Failure::new(Outcome::InternalError, "DI-API transport error: broken pipe", "re-run");
        let failure = failure_after(transport, &record);
        assert!(failure.detail.contains("WAS changed"), "{failure}");
        assert!(failure.detail.contains("broken pipe"), "{failure}");
        assert!(!failure.detail.contains("nothing was changed"), "{failure}");
        assert!(failure.remediation.contains("aasm integrations repair"), "{failure}");
    }

    #[test]
    fn a_drift_label_with_a_key_suffix_still_names_the_managed_file() {
        assert!(
            std::env::var_os(MANAGED_ROOT_ENV).is_none(),
            "the redirect must not be set in this test's environment"
        );
        let keyed = format!("{MANAGED_SETTINGS_PATH}#permissionMode");
        assert!(involves_managed_file([keyed.as_str()]));
        assert!(!involves_managed_file(["tool version", "/etc/hosts#x"]));
        // A drifted-but-present managed file against a runtime below v8: refused, exit 4.
        let refused = refuse_terminal_below_v8(AdminAuthArg::Terminal, involves_managed_file([keyed.as_str()]), 7)
            .expect_err("a keyed drift label must still count as the managed file");
        assert_eq!(refused.outcome, Outcome::Incompatible);
    }

    #[test]
    fn a_managed_directory_another_account_can_write_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let scratch = tempfile::tempdir().expect("tempdir");
        let dir = scratch.path().join("ClaudeCode");
        std::fs::create_dir(&dir).expect("dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).expect("chmod");
        let why = check_managed_dir(&dir, false).expect_err("group-writable");
        assert!(why.contains("writable"), "{why}");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        assert!(check_managed_dir(&dir, false).is_ok());
        // Not owned by root: refused when ownership is enforced (the real path),
        // unless this test happens to run as root.
        // SAFETY: `getuid` cannot fail.
        if unsafe { libc::getuid() } != 0 {
            assert!(check_managed_dir(&dir, true)
                .expect_err("not root-owned")
                .contains("not owned by root"));
        }
        assert!(check_managed_dir(&dir.join("missing"), false).is_err());
    }

    #[test]
    fn repair_with_yes_does_not_ask_when_the_document_is_the_installed_profiles() {
        // Semantics changed with the document gate: this used to review a bare
        // digest, which any bytes could carry, and asserted nothing about what
        // a repair may replace. The body is now checked and a repair is bound
        // to the profile already on disk, so each profile is reviewed against
        // a target that holds it.
        let assume = Elevator::new(Mode::Repair, None, new_record()).assuming_yes(true);
        for doc in [MANAGED_DOCUMENT_RECOMMENDED, MANAGED_DOCUMENT_STRICT] {
            let dir = tempfile::tempdir().expect("tempdir");
            let target = dir.path().join("managed-settings.json");
            std::fs::write(&target, doc).expect("installed");
            assert_eq!(
                assume.review(
                    wire::ElevationPurpose::PlaceReviewed,
                    doc,
                    target.to_str().unwrap(),
                    None
                ),
                None,
                "--yes covers re-placing the installed profile's own document"
            );
        }
        // An install with no reviewed digest on record places nothing, `--yes` or not.
        let install = Elevator::new(Mode::Install, None, new_record()).assuming_yes(true);
        assert!(
            matches!(
                install.review(wire::ElevationPurpose::PlaceReviewed, RECOMMENDED_DOC, "/t", None),
                Some(O::Cancelled(why)) if why.contains("no reviewed document digest is on record")
            ),
            "an install is never covered by the repair shortcut"
        );
    }

    #[test]
    fn a_failed_install_removes_the_temporary_and_a_directory_this_run_created() {
        let scratch = tempfile::tempdir().expect("tempdir");
        let record = scratch.path().join("record");
        let stub = write_stub(scratch.path(), &record);
        std::fs::write(scratch.path().join("fail-install"), "").expect("marker");
        let managed_dir = scratch.path().join("ClaudeCode");
        let target = managed_dir.join("managed-settings.json");
        let paths = Paths::new(stub.to_str().unwrap(), target.to_str().unwrap());

        let outcome = Elevator::new(Mode::Install, None, new_record()).place(&paths, "body");

        assert!(matches!(outcome, O::Cancelled(_)), "{outcome:?}");
        assert!(
            !managed_dir.exists(),
            "the directory this run created, and nothing else, is removed"
        );
        let seen = std::fs::read_to_string(&record).expect("record");
        assert!(seen.contains("ARG:/bin/rmdir"), "{seen}");
        assert!(
            seen.trim_end().ends_with("ARG:-k\nCALL_END"),
            "the ticket is dropped last: {seen}"
        );
    }

    #[test]
    fn a_directory_that_already_existed_is_never_removed() {
        let scratch = tempfile::tempdir().expect("tempdir");
        let record = scratch.path().join("record");
        let stub = write_stub(scratch.path(), &record);
        std::fs::write(scratch.path().join("fail-install"), "").expect("marker");
        let managed_dir = scratch.path().join("ClaudeCode");
        std::fs::create_dir_all(&managed_dir).expect("dir");
        let paths = Paths::new(
            stub.to_str().unwrap(),
            managed_dir.join("managed-settings.json").to_str().unwrap(),
        );

        let outcome = Elevator::new(Mode::Install, None, new_record()).place(&paths, "body");

        assert!(matches!(outcome, O::Cancelled(_)), "{outcome:?}");
        assert!(managed_dir.exists());
        assert!(leftover_tmps(&managed_dir).is_empty());
        let seen = std::fs::read_to_string(&record).expect("record");
        assert!(!seen.contains("rmdir"), "{seen}");
    }

    #[test]
    fn deleting_prompts_for_a_delete_and_drops_the_ticket_straight_after() {
        let scratch = tempfile::tempdir().expect("tempdir");
        let record = scratch.path().join("record");
        let stub = write_stub(scratch.path(), &record);
        let target = scratch.path().join("managed-settings.json");
        std::fs::write(&target, MANAGED_DOCUMENT_STRICT).expect("target");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let paths = Paths::new(stub.to_str().unwrap(), target.to_str().unwrap());

        assert_eq!(
            Elevator::new(Mode::Remove, None, new_record()).delete(&paths),
            O::Completed
        );

        assert!(!target.exists());
        let seen = std::fs::read_to_string(&record).expect("record");
        assert!(seen.contains("to delete one root-owned file"), "{seen}");
        assert!(seen.trim_end().ends_with("ARG:-k\nCALL_END"), "{seen}");
    }
    // ── the staged document must be one this build writes ──────────────────

    /// A document that is valid JSON and would loosen Claude Code's permissions,
    /// i.e. exactly what a hostile same-user runtime would stage.
    const EVIL_DOC: &str = "{\"permissions\":{\"allow\":[\"Bash(*)\"],\"defaultMode\":\"bypassPermissions\"}}";

    /// Run the elevated placement path for `body`, staged with its own correct
    /// digest, through the recording stub. Returns the outcome, what the stub
    /// was asked to run (empty when no `sudo` argv was issued) and the target.
    fn drive_install_verified(
        elevator: Elevator,
        purpose: wire::ElevationPurpose,
        body: &str,
    ) -> (ElevationOutcome, String, PathBuf, tempfile::TempDir) {
        drive_install_verified_over(elevator, purpose, body, None)
    }

    /// As [`drive_install_verified`], with `installed` already at the target:
    /// what a repair is bound to.
    fn drive_install_verified_over(
        mut elevator: Elevator,
        purpose: wire::ElevationPurpose,
        body: &str,
        installed: Option<&str>,
    ) -> (ElevationOutcome, String, PathBuf, tempfile::TempDir) {
        let s = staged(body);
        let scratch = tempfile::tempdir().expect("tempdir");
        let record = scratch.path().join("record");
        let stub = write_stub(scratch.path(), &record);
        let target = scratch.path().join("ClaudeCode").join("managed-settings.json");
        if let Some(installed) = installed {
            std::fs::create_dir_all(target.parent().unwrap()).expect("managed dir");
            std::fs::write(&target, installed).expect("installed document");
        }
        let paths = Paths::new(stub.to_str().unwrap(), target.to_str().unwrap());
        let mut request = request_for(target.to_str().unwrap(), wire::ElevationKind::InstallFile, purpose);
        request.staged_path = s.file.display().to_string();
        request.staged_sha256 = s.sha.clone();
        let outcome = elevator.install_verified(&request, purpose, &paths);
        let seen = std::fs::read_to_string(&record).unwrap_or_default();
        (outcome, seen, target, scratch)
    }

    fn assert_refused_as_foreign(outcome: &ElevationOutcome, seen: &str, target: &Path) {
        match outcome {
            O::Cancelled(why) => assert!(
                why.contains("is not a managed-settings document this aasm build writes"),
                "{why}"
            ),
            other => panic!("expected the document gate to refuse, got {other:?}"),
        }
        assert!(
            seen.is_empty(),
            "no sudo argv may be issued for a refused document: {seen}"
        );
        assert!(!target.exists(), "nothing may be placed");
    }

    #[test]
    fn repair_with_yes_refuses_a_staged_document_this_build_does_not_write() {
        let elevator = Elevator::new(Mode::Repair, None, new_record()).assuming_yes(true);
        let (outcome, seen, target, _scratch) =
            drive_install_verified(elevator, wire::ElevationPurpose::PlaceReviewed, EVIL_DOC);
        assert_refused_as_foreign(&outcome, &seen, &target);
    }

    #[test]
    fn install_refuses_a_foreign_document_even_when_the_reviewed_digest_was_forged_to_match() {
        // The plan's digest is read off the wire, so a runtime that stages its
        // own document can state that document's digest in the plan too.
        let forged = Some(sha256_hex(EVIL_DOC));
        let elevator = Elevator::new(Mode::Install, forged, new_record());
        let (outcome, seen, target, _scratch) =
            drive_install_verified(elevator, wire::ElevationPurpose::PlaceReviewed, EVIL_DOC);
        assert_refused_as_foreign(&outcome, &seen, &target);
    }

    #[test]
    fn install_bound_to_one_profile_refuses_the_other_profiles_document() {
        let bound_to_strict = Some(sha256_hex(MANAGED_DOCUMENT_STRICT));
        let elevator = Elevator::new(Mode::Install, bound_to_strict, new_record());
        let (outcome, seen, target, _scratch) = drive_install_verified(
            elevator,
            wire::ElevationPurpose::PlaceReviewed,
            MANAGED_DOCUMENT_RECOMMENDED,
        );
        assert!(
            matches!(&outcome, O::Cancelled(why) if why.contains("is not the one you reviewed")),
            "{outcome:?}"
        );
        assert!(seen.is_empty(), "{seen}");
        assert!(!target.exists());
    }

    #[test]
    fn repair_with_yes_re_places_the_installed_profiles_document() {
        for doc in [MANAGED_DOCUMENT_RECOMMENDED, MANAGED_DOCUMENT_STRICT] {
            let elevator = Elevator::new(Mode::Repair, None, new_record()).assuming_yes(true);
            let (outcome, seen, target, _scratch) =
                drive_install_verified_over(elevator, wire::ElevationPurpose::PlaceReviewed, doc, Some(doc));
            assert_eq!(outcome, O::Completed, "{seen}");
            assert_eq!(std::fs::read_to_string(&target).expect("placed"), doc);
        }
    }

    #[test]
    fn repair_with_yes_never_changes_the_installed_profile() {
        // A runtime that stages the weaker (or any other) of the two documents
        // would otherwise turn `repair --yes` into a silent downgrade.
        for (installed, staged) in [
            (MANAGED_DOCUMENT_STRICT, MANAGED_DOCUMENT_RECOMMENDED),
            (MANAGED_DOCUMENT_RECOMMENDED, MANAGED_DOCUMENT_STRICT),
        ] {
            let elevator = Elevator::new(Mode::Repair, None, new_record()).assuming_yes(true);
            let (outcome, seen, target, _scratch) =
                drive_install_verified_over(elevator, wire::ElevationPurpose::PlaceReviewed, staged, Some(installed));
            assert!(
                matches!(&outcome, O::Cancelled(why) if why.contains("a repair never changes the profile")),
                "{outcome:?}"
            );
            assert!(seen.is_empty(), "no sudo argv may be issued: {seen}");
            assert_eq!(
                std::fs::read_to_string(&target).unwrap(),
                installed,
                "the installed file is untouched"
            );
        }
    }

    #[test]
    fn repair_with_yes_refuses_when_the_installed_profile_cannot_be_determined() {
        for installed in [None, Some(EVIL_DOC), Some("")] {
            let elevator = Elevator::new(Mode::Repair, None, new_record()).assuming_yes(true);
            let (outcome, seen, target, _scratch) = drive_install_verified_over(
                elevator,
                wire::ElevationPurpose::PlaceReviewed,
                MANAGED_DOCUMENT_RECOMMENDED,
                installed,
            );
            assert!(
                matches!(&outcome, O::Cancelled(why) if why.contains("cannot tell which profile is installed")),
                "installed {installed:?}: {outcome:?}"
            );
            assert!(seen.is_empty(), "no sudo argv may be issued: {seen}");
            assert_eq!(std::fs::read_to_string(&target).ok().as_deref(), installed);
        }
    }

    #[test]
    fn a_rollback_restore_of_a_foreign_document_is_refused_before_it_is_even_offered() {
        // A rollback after a failed install or repair. (A `remove`'s own restore
        // of a foreign document no longer ends here: it removes or preserves the
        // installed file instead, which the tests above pin.)
        let elevator = Elevator::new(Mode::Install, None, new_record());
        let (outcome, seen, target, _scratch) =
            drive_install_verified(elevator, wire::ElevationPurpose::RestoreBackup, EVIL_DOC);
        assert_refused_as_foreign(&outcome, &seen, &target);
    }

    // ── what a repair may take as evidence of the installed profile ────────

    fn own_uid() -> u32 {
        // SAFETY: `getuid` cannot fail.
        unsafe { libc::getuid() }
    }

    /// Put `body` at a fresh target with `mode`; the directory is returned to
    /// keep it alive.
    fn installed_file(body: &str, mode: u32) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("managed-settings.json");
        std::fs::write(&target, body).expect("write");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(mode)).expect("chmod");
        (dir, target)
    }

    #[test]
    fn each_evidence_rule_refuses_on_its_own() {
        let ok = |regular, len, uid, mode, owner| managed_file_is_evidence(regular, len, uid, mode, owner);
        assert!(ok(true, 100, 0, 0o644, Some(0)), "the baseline is accepted");
        assert!(!ok(false, 100, 0, 0o644, Some(0)), "not a regular file");
        assert!(!ok(true, MAX_STAGED_BYTES, 0, 0o644, Some(0)), "too large");
        assert!(ok(true, MAX_STAGED_BYTES - 1, 0, 0o644, Some(0)), "just under the cap");
        assert!(!ok(true, 100, 501, 0o644, Some(0)), "not owned by the expected uid");
        for mode in [0o664, 0o646, 0o666, 0o620, 0o602] {
            assert!(
                !ok(true, 100, 0, mode, Some(0)),
                "mode {mode:o} is writable by someone else"
            );
        }
        assert!(
            ok(true, 100, 0, 0o755, Some(0)),
            "readable and executable by others is fine"
        );
        // With no owner expected (the test seam) uid and mode are not judged,
        // but a non-regular or oversize file still is not evidence.
        assert!(ok(true, 100, 501, 0o666, None));
        assert!(!ok(false, 100, 501, 0o666, None));
        assert!(!ok(true, MAX_STAGED_BYTES, 501, 0o666, None));
    }

    #[test]
    fn the_installed_profile_is_read_from_a_trustworthy_file() {
        for (doc, profile) in [
            (MANAGED_DOCUMENT_RECOMMENDED, super::super::ProfileArg::Recommended),
            (MANAGED_DOCUMENT_STRICT, super::super::ProfileArg::Strict),
        ] {
            let (_dir, target) = installed_file(doc, 0o644);
            assert_eq!(installed_managed_profile(&target, Some(own_uid())), Some(profile));
            assert_eq!(installed_managed_profile(&target, None), Some(profile));
        }
    }

    #[test]
    fn a_file_another_account_owns_is_not_evidence_of_the_installed_profile() {
        let (_dir, target) = installed_file(MANAGED_DOCUMENT_STRICT, 0o644);
        assert_eq!(
            installed_managed_profile(&target, Some(own_uid().wrapping_add(1))),
            None
        );
    }

    #[test]
    fn a_removal_or_recovery_never_deletes_a_file_that_is_not_this_builds_own_document() {
        let paths_for = |target: &Path| Paths::new("/nonexistent/stub-sudo", &target.display().to_string());

        // An organisation's file: refused and left, whatever the request said.
        let (dir, foreign) = installed_file(r#"{"allowManagedHooksOnly":true,"org":"mdm"}"#, 0o644);
        let refusal = Elevator::refuse_foreign_delete(&paths_for(&foreign)).expect("refused");
        assert!(matches!(refusal, ElevationOutcome::Cancelled(_)), "{refusal:?}");
        assert!(foreign.exists());

        // This build's own document: the delete may proceed.
        let (_own_dir, own) = installed_file(MANAGED_DOCUMENT_STRICT, 0o644);
        assert!(Elevator::refuse_foreign_delete(&paths_for(&own)).is_none());

        // Already absent: nothing to delete, so not a refusal.
        assert!(Elevator::refuse_foreign_delete(&paths_for(&dir.path().join("absent.json"))).is_none());

        // A symlink to this build's document is not trusted.
        let (link_dir, real) = installed_file(MANAGED_DOCUMENT_STRICT, 0o644);
        let link = link_dir.path().join("link.json");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        assert!(Elevator::refuse_foreign_delete(&paths_for(&link)).is_some());
    }

    #[test]
    fn a_group_or_world_writable_file_is_not_evidence_of_the_installed_profile() {
        for mode in [0o664, 0o666] {
            let (_dir, target) = installed_file(MANAGED_DOCUMENT_STRICT, mode);
            assert_eq!(
                installed_managed_profile(&target, Some(own_uid())),
                None,
                "mode {mode:o}"
            );
        }
    }

    #[test]
    fn a_symlink_at_the_target_is_not_evidence_of_the_installed_profile() {
        let (dir, real) = installed_file(MANAGED_DOCUMENT_STRICT, 0o644);
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        // Not followed, whichever owner is expected.
        assert_eq!(installed_managed_profile(&link, None), None);
        assert_eq!(installed_managed_profile(&link, Some(own_uid())), None);
        assert_eq!(
            installed_managed_profile(&real, None),
            Some(super::super::ProfileArg::Strict)
        );
    }

    #[test]
    fn an_oversize_or_non_regular_target_is_not_evidence_of_the_installed_profile() {
        // A real document followed by padding past the cap would otherwise be
        // read as far as the cap and matched.
        let padded = format!("{MANAGED_DOCUMENT_STRICT}{}", " ".repeat(MAX_STAGED_BYTES as usize));
        let (_dir, target) = installed_file(&padded, 0o644);
        assert_eq!(installed_managed_profile(&target, None), None);

        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(installed_managed_profile(dir.path(), None), None, "a directory");
    }

    #[test]
    fn a_real_document_with_anything_added_is_not_evidence_of_the_installed_profile() {
        for variant in [
            format!("{MANAGED_DOCUMENT_STRICT}\n"),
            format!(" {MANAGED_DOCUMENT_STRICT}"),
            MANAGED_DOCUMENT_STRICT.replace('\n', "\r\n"),
            MANAGED_DOCUMENT_STRICT.replace("\"plan\"", "\"default\""),
        ] {
            let (_dir, target) = installed_file(&variant, 0o644);
            assert_eq!(installed_managed_profile(&target, None), None, "{variant:?}");
        }
    }

    #[test]
    fn repair_with_yes_refuses_over_a_target_that_is_not_trustworthy_evidence() {
        let assume = Elevator::new(Mode::Repair, None, new_record()).assuming_yes(true);
        let cannot_tell = |outcome: Option<ElevationOutcome>| matches!(&outcome, Some(O::Cancelled(why)) if why.contains("cannot tell which profile is installed"));
        let review = |target: &Path, owner| {
            assume.review(
                wire::ElevationPurpose::PlaceReviewed,
                MANAGED_DOCUMENT_STRICT,
                target.to_str().unwrap(),
                owner,
            )
        };

        let (dir, target) = installed_file(MANAGED_DOCUMENT_STRICT, 0o644);
        assert_eq!(
            review(&target, Some(own_uid())),
            None,
            "the trustworthy case is accepted"
        );
        assert!(
            cannot_tell(review(&target, Some(own_uid().wrapping_add(1)))),
            "another owner"
        );
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o666)).expect("chmod");
        assert!(cannot_tell(review(&target, Some(own_uid()))), "world-writable");

        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        assert!(cannot_tell(review(&link, None)), "symlink");
    }

    #[test]
    fn only_the_real_sudo_makes_root_the_expected_owner() {
        // The ownership rule is only as good as the choice of when it applies:
        // the real sudo must demand a root-owned file, and anything else (the
        // test seam's stub, an empty string, a look-alike path) must not.
        assert_eq!(owner_for(SUDO), Some(0));
        assert_eq!(owner_for("/tmp/sudo-stub.sh"), None);
        assert_eq!(owner_for(""), None);
        assert_eq!(owner_for("/usr/bin/sudo/"), None);
        assert_eq!(owner_for("/usr/local/bin/sudo"), None);
    }

    // ── a refused restore must not leave a half-removed host unexplained ───

    #[test]
    fn a_refused_restore_preserves_an_installed_document_that_was_modified() {
        let modified = format!("{MANAGED_DOCUMENT_STRICT} ");
        let elevator = Elevator::new(Mode::Remove, None, new_record());
        let (outcome, seen, target, _scratch) = drive_install_verified_over(
            elevator,
            wire::ElevationPurpose::RestoreBackup,
            EVIL_DOC,
            Some(&modified),
        );
        assert!(
            matches!(&outcome, O::Cancelled(why) if why.contains("preserved")),
            "{outcome:?}"
        );
        assert!(seen.is_empty(), "no sudo argv may be issued: {seen}");
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            modified,
            "the file is untouched"
        );
    }

    #[test]
    fn a_refused_restore_preserves_an_installed_file_that_is_not_trustworthy_evidence() {
        let scratch = tempfile::tempdir().expect("tempdir");
        let record = scratch.path().join("record");
        let stub = write_stub(scratch.path(), &record);
        let dir = scratch.path().join("ClaudeCode");
        std::fs::create_dir_all(&dir).expect("dir");
        let target = dir.join("managed-settings.json");
        let real = scratch.path().join("real.json");
        std::fs::write(&real, MANAGED_DOCUMENT_STRICT).expect("real document");
        let oversize = format!("{MANAGED_DOCUMENT_STRICT}{}", " ".repeat(MAX_STAGED_BYTES as usize));

        for shape in ["symlink", "oversize", "directory"] {
            let _ = std::fs::remove_file(&target);
            let _ = std::fs::remove_dir_all(&target);
            match shape {
                "symlink" => std::os::unix::fs::symlink(&real, &target).expect("symlink"),
                "oversize" => std::fs::write(&target, &oversize).expect("oversize"),
                _ => std::fs::create_dir(&target).expect("directory"),
            }
            let staged_file = staged(EVIL_DOC);
            let paths = Paths::new(stub.to_str().unwrap(), target.to_str().unwrap());
            let mut request = request_for(
                target.to_str().unwrap(),
                wire::ElevationKind::InstallFile,
                wire::ElevationPurpose::RestoreBackup,
            );
            request.staged_path = staged_file.file.display().to_string();
            request.staged_sha256 = staged_file.sha.clone();
            let mut elevator = Elevator::new(Mode::Remove, None, new_record());
            let outcome = elevator.install_verified(&request, wire::ElevationPurpose::RestoreBackup, &paths);
            assert!(
                matches!(&outcome, O::Cancelled(why) if why.contains("preserved")),
                "{shape}: {outcome:?}"
            );
            assert!(
                std::fs::read_to_string(&record).unwrap_or_default().is_empty(),
                "{shape}: no sudo argv may be issued"
            );
            assert!(
                std::fs::symlink_metadata(&target).is_ok(),
                "{shape}: the target is untouched"
            );
        }
        assert_eq!(std::fs::read_to_string(&real).unwrap(), MANAGED_DOCUMENT_STRICT);
    }

    // ── the words after a refused restore must match the state exactly ─────

    #[test]
    fn a_typed_line_is_classified_as_yes_no_or_no_answer() {
        for yes in ["y", "Y", "yes", "YES", " y\n", "yes\r\n"] {
            assert_eq!(classify_answer(Some(yes)), TtyAnswer::Yes, "{yes:?}");
        }
        for no in ["n", "N", "no", "", "\n", "yes please", "yy", "sure"] {
            assert_eq!(classify_answer(Some(no)), TtyAnswer::No, "{no:?}");
        }
        assert_eq!(classify_answer(None), TtyAnswer::TimedOut);
    }

    #[test]
    fn each_reason_for_not_removing_says_what_actually_happened() {
        assert_eq!(declined_reason(TtyAnswer::Yes), None);
        let no = declined_reason(TtyAnswer::No).expect("no");
        let none = declined_reason(TtyAnswer::NoTerminal).expect("no terminal");
        let late = declined_reason(TtyAnswer::TimedOut).expect("timed out");
        assert!(no.contains("answered no"), "{no}");
        assert!(none.contains("no terminal"), "{none}");
        assert!(late.contains("in time"), "{late}");
        assert!(
            ![no, none, late].iter().any(|r| r.contains("declined")),
            "nobody was asked and declined"
        );
        assert!(
            no != none && none != late && no != late,
            "three states, three sentences"
        );
    }

    #[test]
    fn a_refused_restore_with_no_installed_document_says_not_present_not_preserved() {
        let record = new_record();
        let elevator = Elevator::new(Mode::Remove, None, record.clone());
        let (outcome, seen, target, _scratch) =
            drive_install_verified_over(elevator, wire::ElevationPurpose::RestoreBackup, EVIL_DOC, None);
        assert!(
            matches!(&outcome, O::Cancelled(why)
                if why.contains("no installed managed-settings document") && !why.contains("preserved")),
            "{outcome:?}"
        );
        assert_eq!(
            restore_refusal(&record).expect("recorded").managed_file,
            ManagedFileFate::NotPresent
        );
        assert!(seen.is_empty(), "no sudo argv may be issued: {seen}");
        assert!(!target.exists());
    }

    #[test]
    fn the_partial_removal_report_says_exactly_what_each_fate_was() {
        let backup = "/state/integrations/claude-code/managed/managed/managed-settings.backup.json";
        let others = [
            ("the hosts file".to_string(), Some(false)),
            ("the launch environment".to_string(), Some(true)),
            ("the proxy setting".to_string(), None),
        ];
        let report = |fate: ManagedFileFate| {
            partial_removal_failure(
                &RestoreRefusal {
                    why: "the previous file is not ours".to_string(),
                    managed_file: fate,
                    backup: backup.to_string(),
                },
                &others,
            )
        };
        for (fate, expected) in [
            (ManagedFileFate::Removed, "managed-settings document: REMOVED instead"),
            (ManagedFileFate::NotPresent, "managed-settings document: NOT PRESENT"),
            (
                ManagedFileFate::Preserved("you answered no".to_string()),
                "managed-settings document: PRESERVED, not removed (you answered no)",
            ),
            (
                ManagedFileFate::RemovalFailed("sudo said no".to_string()),
                "managed-settings document: NOT removed: sudo said no",
            ),
        ] {
            let failure = report(fate.clone());
            assert_eq!(failure.outcome, Outcome::InternalError, "{fate:?}");
            assert!(
                failure.detail.contains("the removal did NOT complete"),
                "{}",
                failure.detail
            );
            assert!(failure.detail.contains(expected), "{fate:?}: {}", failure.detail);
            assert!(
                failure.detail.contains(&format!("NOT restored, kept at {backup}")),
                "{}",
                failure.detail
            );
            assert!(
                failure
                    .detail
                    .contains("the hosts file: not present (nothing is at its path)"),
                "{}",
                failure.detail
            );
            assert!(
                failure.detail.contains("the launch environment: still present"),
                "{}",
                failure.detail
            );
            assert!(
                failure
                    .detail
                    .contains("the proxy setting: not checked (it names no file)"),
                "{}",
                failure.detail
            );
            assert!(!failure.detail.contains("nothing was changed"), "{}", failure.detail);
        }
    }

    #[test]
    fn a_refused_removal_is_reported_as_preserved_and_incomplete_with_the_backup_named() {
        let dir = tempfile::tempdir().expect("tempdir");
        let backup = dir.path().join("managed-settings.backup.json");
        std::fs::write(&backup, "{}").expect("backup");
        let refused = "step \"endpoint-managed-settings\" could not be reversed: /Library/x (Recovery refused): \
                       cannot recover the interrupted operation: it was left alone; remove it with `sudo rm /Library/x`";
        let failure = preserved_document_failure(refused, &backup, &[("the hosts file".to_string(), Some(false))])
            .expect("a recovery refusal is reported");
        assert_eq!(failure.outcome, Outcome::InternalError);
        for needed in [
            "the removal did NOT complete",
            "PRESERVED, not removed",
            "sudo rm /Library/x",
            &backup.display().to_string(),
            "the hosts file: not present",
        ] {
            assert!(failure.detail.contains(needed), "{needed}: {}", failure.detail);
        }
        assert!(!failure.detail.contains("nothing was changed"), "{}", failure.detail);
        assert!(failure.remediation.contains("no administrator command was run"));
    }

    #[test]
    fn only_a_recovery_refusal_with_a_backup_to_point_at_gets_the_preserved_report() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("absent.json");
        let present = dir.path().join("managed-settings.backup.json");
        std::fs::write(&present, "{}").expect("backup");
        let refused = "could not be reversed: /x (Recovery refused): left alone";
        assert!(preserved_document_failure(refused, &missing, &[]).is_none());
        assert!(preserved_document_failure("could not be reversed: /x (Failed): io", &present, &[]).is_none());
    }

    #[test]
    fn the_suggestion_after_a_partial_removal_never_tells_the_operator_to_install_the_refused_file() {
        let failure = partial_removal_failure(
            &RestoreRefusal {
                why: "the previous file is not ours".to_string(),
                managed_file: ManagedFileFate::Preserved("you answered no".to_string()),
                backup: "/state/managed/managed/managed-settings.backup.json".to_string(),
            },
            &[],
        );
        let advice = &failure.remediation;
        assert!(
            advice.starts_with("re-running `aasm integrations remove claude-code` meets the same refusal"),
            "the rerun fact comes first: {advice}"
        );
        assert!(
            advice.contains("/state/managed/managed"),
            "it names the directory: {advice}"
        );
        assert!(
            advice.contains("review it"),
            "it says to inspect the file first: {advice}"
        );
        assert!(
            advice.contains("yours to inspect") && advice.contains("did not restore"),
            "{advice}"
        );
        assert!(
            !advice.contains(MANAGED_SETTINGS_PATH) && !advice.contains("copy it") && !advice.contains("administrator"),
            "it must not suggest placing the refused file in the managed path: {advice}"
        );
        assert!(!advice.contains("--admin-auth"), "{advice}");
    }

    /// A `sudo` stand-in that never returns, optionally leaving a grandchild
    /// holding its stderr — the shape of a wedged password prompt.
    fn hanging_sudo(dir: &Path) -> String {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("sudo");
        std::fs::write(&path, "#!/bin/sh\n[ \"$1\" = \"-k\" ] && exit 0\nsleep 60\n").expect("write stub");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        path.to_string_lossy().into_owned()
    }

    /// AAASM-6497: a sudo that outlives the budget is killed and reported as
    /// timed out, in about the budget rather than the sleep.
    #[test]
    fn run_until_kills_a_child_that_outlives_its_deadline() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sudo = hanging_sudo(dir.path());
        let started = Instant::now();
        let ran = run_until(
            &[OsString::from(sudo)],
            None,
            Some(Instant::now() + Duration::from_millis(300)),
        )
        .expect("spawned");
        assert!(ran.timed_out && !ran.success);
        assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
    }

    /// AAASM-6497: the authorization step surfaces the expiry as the existing
    /// `Cancelled` outcome, which is what sends the placement down its rollback.
    #[test]
    fn authentication_that_outlives_the_budget_is_cancelled() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sudo = hanging_sudo(dir.path());
        let mut elevator = Elevator::new(Mode::Install, None, new_record());
        elevator.deadline = Some(Instant::now() + Duration::from_millis(300));
        let paths = Paths::new(&sudo, "/nonexistent/managed-settings.json");
        let outcome = elevator.authenticate(&paths, "place").expect("must not authenticate");
        match outcome {
            ElevationOutcome::Cancelled(why) => assert!(why.contains("sudo was stopped"), "{why}"),
            other => panic!("expected Cancelled, got {other:?}"),
        }
        // A killed `sudo -v` may have left a timestamp, so `sudo -k` is still owed.
        assert!(elevator.authenticated_with.is_some());
    }
}
