//! How `aasm` handles the operator's brokered provider credentials
//! (`AA_PROXY_PROVIDER_KEYS`, AAASM-6395).
//!
//! An environment variable is readable by every process of the same user:
//! `ps -Eww` on macOS and `/proc/<pid>/environ` on Linux both return the bytes
//! the process was exec'd with, and a governed agent is such a process. Left
//! alone, the variable reached the proxy's environment, the supervisor's, and
//! the governed tool's own environment. For `aasm run` and `aasm proxy ...` this
//! module closes that passive disclosure in three steps:
//!
//! 1. [`capture_and_scrub`] copies the value into process memory and overwrites
//!    the exec-time bytes in place. `remove_var` alone is not enough: it only
//!    edits the `environ` pointer table, while `ps` and `/proc` read the
//!    original bytes.
//! 2. The proxy command is built without the variable ([`configure`]).
//! 3. The value reaches `aa-proxy` over its stdin, written once and closed
//!    ([`deliver`]), which other processes cannot passively read.
//!
//! What this does **not** do, and must not be described as doing: it does not
//! stop an active attacker of the same user. `aasm` still holds the value in
//! memory and stays debuggable, the proxy can be killed or replaced, and the
//! operator's own shell still exports the variable. Other `aasm` commands do not
//! scrub, so an exported variable stays visible to them and their children. The
//! boundary against all of that is a separate UID or a sandbox backend
//! (ADR 0038), not a file or a pipe.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use zeroize::{Zeroize, Zeroizing};

use aa_proxy::credentials::{
    parse_provider_keys, LaunchGrant, LAUNCH_GRANT_STDIN_CAPABILITY, LAUNCH_GRANT_STDIN_FLAG, MAX_PROVIDER_KEYS_BYTES,
    PROVIDER_KEYS_STDIN_CAPABILITY, PROVIDER_KEYS_STDIN_FLAG,
};

const VAR: &str = "AA_PROXY_PROVIDER_KEYS";

/// The organization registration key (`aa_sdk_client::config::REGISTRATION_KEY_ENV`,
/// AAASM-6463). The proxy never needs it, so it is removed from the proxy's environment:
/// a same-uid governed tool can read a long-lived sibling process's environment too.
/// Spelled out here because this module ships in the published crate.
const REGISTRATION_KEY_VAR: &str = "AA_REGISTRATION_KEY";

/// How long to wait for `aa-proxy --capabilities`. It only prints a line.
const CAPABILITY_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// The plaintext payload. Wiped when dropped, and never printed: a `{:?}` of a
/// value that holds keys must not be able to leak them into a log.
#[derive(Clone)]
struct Secret(Zeroizing<String>);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// What the environment held for [`VAR`] when it was captured.
#[derive(Debug, Clone)]
enum Captured {
    /// Unset, or blank (nothing but whitespace): no keys are configured.
    Unset,
    Keys(Secret),
    /// Set but not valid UTF-8. Treating this as unset would start a proxy with no
    /// credentials, so it is carried as a refusal instead.
    NotUtf8,
    /// The keys were written to the proxy and the plaintext was cleared
    /// (AAASM-6487). The launch still brokers credentials, so this is not
    /// [`Captured::Unset`]: a second proxy must be refused, never started
    /// without them. Only the host names stay, which are not secret and which
    /// the launch's credential report still prints.
    Delivered(Vec<String>),
}

impl Captured {
    fn from_os(value: Option<std::ffi::OsString>) -> Self {
        match value {
            None => Self::Unset,
            Some(v) => match v.into_string() {
                Ok(s) if s.trim().is_empty() => Self::Unset,
                Ok(s) => Self::Keys(Secret(Zeroizing::new(s))),
                Err(_) => Self::NotUtf8,
            },
        }
    }
}

/// The value captured by [`capture_and_scrub`]. Behind a lock so
/// [`erase_after_delivery`] can clear it once the proxy has its copy.
static CAPTURED: OnceLock<Mutex<Captured>> = OnceLock::new();

fn lock(slot: &Mutex<Captured>) -> MutexGuard<'_, Captured> {
    // A poisoned lock only means another thread panicked while holding it; the
    // value is still the single source of truth for what this launch brokers.
    slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn current() -> Captured {
    match CAPTURED.get() {
        Some(slot) => lock(slot).clone(),
        None => Captured::from_os(std::env::var_os(VAR)),
    }
}

/// Capture the provider keys from the process environment and destroy the
/// exec-time copy.
///
/// Must run before anything mutates the environment (`set_var`): the overwrite
/// relies on `environ` still pointing at the strings the kernel handed to this
/// process. Idempotent; later calls change nothing.
pub fn capture_and_scrub() {
    CAPTURED.get_or_init(|| Mutex::new(Captured::from_os(take_from_process_env())));
}

/// The provider keys for this launch, or `None` when none are configured.
///
/// After [`capture_and_scrub`] this is the captured value; otherwise (library
/// callers, tests) it reads the environment variable.
///
/// `None` once the keys were delivered and cleared ([`erase_after_delivery`]).
/// The returned copy wipes itself when dropped.
pub fn provider_keys() -> Option<Zeroizing<String>> {
    match current() {
        Captured::Keys(keys) => Some(keys.0.clone()),
        Captured::Unset | Captured::NotUtf8 | Captured::Delivered(_) => None,
    }
}

/// The host names of the keys that were delivered and cleared, or `None` when
/// nothing was cleared. Never a key.
pub fn delivered_hosts() -> Option<Vec<String>> {
    match current() {
        Captured::Delivered(hosts) => Some(hosts),
        _ => None,
    }
}

/// The lower-cased host of each well-formed `host=key` entry of `raw`; never a key.
///
/// Lives here, not in `run_credential_broker`: that module is inside the
/// `devtool` strip-for-publish fence, so a published `aa-cli` does not have it
/// and this module must not name it.
pub(crate) fn hosts_of(raw: &str) -> Vec<String> {
    raw.split(',')
        .filter_map(|entry| {
            let entry = entry.trim();
            if entry.is_empty() {
                return None;
            }
            match entry.split_once('=') {
                Some((host, key)) if !host.trim().is_empty() && !key.is_empty() => {
                    Some(host.trim().to_ascii_lowercase())
                }
                _ => None,
            }
        })
        .collect()
}

/// Clear the captured plaintext now that the proxy has its copy.
///
/// The `aasm` process has no further use for the keys, and without this it
/// kept them readable in its own memory until it exited (AAASM-6487, J84-01).
/// The wrapper is zeroized as it is dropped, and the state becomes
/// [`Captured::Delivered`], so a later delivery is refused instead of starting a
/// proxy with no credentials. Only the `capture_and_scrub` state is cleared; a
/// value read straight from the environment (library callers, tests) is the
/// caller's own variable and is not touched.
///
/// Best effort, and it does not claim more: bytes the allocator already
/// reallocated or paged out, the pipe's kernel buffer, and an active attacker of
/// the same user (ADR 0038) are outside what a wipe in this process can reach.
pub fn erase_after_delivery() {
    let Some(slot) = CAPTURED.get() else { return };
    let mut state = lock(slot);
    if let Captured::Keys(keys) = &*state {
        let hosts = hosts_of(keys.0.as_str());
        *state = Captured::Delivered(hosts);
    }
}

#[cfg(unix)]
fn take_from_process_env() -> Option<std::ffi::OsString> {
    take_named_from_process_env(VAR)
}

/// [`take_from_process_env`] for any variable: return its value and overwrite the
/// exec-time bytes in place, so `ps -Eww` and `/proc/<pid>/environ` no longer show it.
/// The registration key (AAASM-6463) needs the same treatment as the provider keys.
#[cfg(unix)]
pub fn take_named_from_process_env(var: &str) -> Option<std::ffi::OsString> {
    let value = std::env::var_os(var);
    overwrite_environ_value(var);
    std::env::remove_var(var);
    value
}

/// Overwrite, in place, the value bytes of every `NAME=value` entry of the kernel-provided
/// `environ` array (what `ps -Eww` and `/proc/<pid>/environ` read). Separate from the
/// `remove_var` that follows it so a test can observe the bytes while the entry is still live.
#[cfg(unix)]
fn overwrite_environ_value(var: &str) {
    use std::ffi::CStr;

    let prefix = format!("{var}=");
    // SAFETY: called from `main` before anything mutates the environment, so
    // `environ` is still the kernel-provided array of NUL-terminated strings, each
    // writable memory owned by this process. Only the bytes after `NAME=` of a
    // matching entry are overwritten with zeros, within the entry's own length,
    // and the borrowed slice is dropped before any write.
    unsafe {
        let mut cursor = environ_array();
        while !cursor.is_null() && !(*cursor).is_null() {
            let entry = *cursor;
            let len = {
                let bytes = CStr::from_ptr(entry).to_bytes();
                bytes.starts_with(prefix.as_bytes()).then_some(bytes.len())
            };
            if let Some(len) = len {
                for offset in prefix.len()..len {
                    std::ptr::write_volatile(entry.cast::<u8>().add(offset), 0);
                }
            }
            cursor = cursor.add(1);
        }
    }
}

#[cfg(target_os = "macos")]
unsafe fn environ_array() -> *mut *mut libc::c_char {
    *libc::_NSGetEnviron()
}

#[cfg(all(unix, not(target_os = "macos")))]
unsafe fn environ_array() -> *mut *mut libc::c_char {
    extern "C" {
        static mut environ: *mut *mut libc::c_char;
    }
    environ
}

#[cfg(not(unix))]
fn take_from_process_env() -> Option<std::ffi::OsString> {
    take_named_from_process_env(VAR)
}

#[cfg(not(unix))]
pub fn take_named_from_process_env(var: &str) -> Option<std::ffi::OsString> {
    let value = std::env::var_os(var);
    std::env::remove_var(var);
    value
}

/// Refuse a launch whose provider keys cannot be delivered, before anything is
/// spawned.
///
/// Refuses a value the proxy would refuse, a value that is not UTF-8, and a
/// proxy binary that cannot consume stdin delivery: such a binary would ignore
/// the payload and start with no credentials, forwarding the agent's own header.
///
/// # Errors
///
/// A sentence naming the problem (never any part of the value).
pub fn preflight(proxy_binary: &Path) -> Result<(), String> {
    preflight_with(proxy_binary, false)
}

/// [`preflight`] for a launch that also hands the proxy a launch grant
/// (`with_launch_grant`, AAASM-6261).
///
/// Such a launch is refused when the proxy binary does not advertise
/// [`LAUNCH_GRANT_STDIN_CAPABILITY`]: an older proxy would ignore the
/// credential and send every gateway check unattributed, which for a governed
/// launch is a silent downgrade rather than a refusal.
///
/// # Errors
///
/// A sentence naming the problem (never any part of a value).
pub fn preflight_with(proxy_binary: &Path, with_launch_grant: bool) -> Result<(), String> {
    if with_launch_grant && !probe_capability(proxy_binary, LAUNCH_GRANT_STDIN_CAPABILITY, CAPABILITY_PROBE_TIMEOUT) {
        return Err(format!(
            "{} cannot receive the launch's grant on stdin (it predates that delivery); \
             install the aa-proxy that matches this aasm",
            proxy_binary.display()
        ));
    }
    match current() {
        Captured::Unset => Ok(()),
        Captured::NotUtf8 => Err(format!("{VAR} is not valid UTF-8, so it cannot be delivered")),
        Captured::Delivered(_) => Err(format!(
            "{VAR} was already delivered to an earlier proxy and cleared; a second proxy cannot be started without it"
        )),
        Captured::Keys(raw) => {
            let raw = raw.0;
            if raw.len() > MAX_PROVIDER_KEYS_BYTES {
                return Err(format!(
                    "{VAR} is longer than the {MAX_PROVIDER_KEYS_BYTES}-byte limit the proxy accepts"
                ));
            }
            // The parse is only a validity check here, and its key bytes are plain
            // `Vec<u8>`: wipe them now instead of leaving a second copy to be freed
            // unwiped (AAASM-6487).
            let mut parsed = parse_provider_keys(&raw).map_err(|e| format!("{VAR} is not usable: {e}"))?;
            for (_, key) in &mut parsed {
                key.zeroize();
            }
            if probe_stdin_delivery(proxy_binary, CAPABILITY_PROBE_TIMEOUT) {
                Ok(())
            } else {
                Err(format!(
                    "{} cannot receive provider keys on stdin (it predates that delivery); \
                     install the aa-proxy that matches this aasm",
                    proxy_binary.display()
                ))
            }
        }
    }
}

/// Whether `binary --capabilities` reports stdin delivery, within `timeout`.
fn probe_stdin_delivery(binary: &Path, timeout: Duration) -> bool {
    probe_capability(binary, PROVIDER_KEYS_STDIN_CAPABILITY, timeout)
}

/// Whether `binary --capabilities` lists `capability` on a line of its own,
/// within `timeout`.
fn probe_capability(binary: &Path, capability: &str, timeout: Duration) -> bool {
    let Ok(mut child) = Command::new(binary)
        .arg("--capabilities")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(Some(_)) | Err(_) => return false,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    let mut out = String::new();
    child
        .stdout
        .take()
        .is_some_and(|s| s.take(4096).read_to_string(&mut out).is_ok())
        && out.lines().any(|l| l.trim() == capability)
}

/// Whether the proxy about to be spawned will be given keys on stdin.
pub fn delivering() -> bool {
    matches!(current(), Captured::Keys(_) | Captured::Delivered(_))
}

/// Set the provider-key wiring on a proxy `Command`.
///
/// The variable is always removed from the child's environment, and the stdin
/// flag is set or removed explicitly rather than inherited, so an ambient value
/// can never choose how the proxy loads its credentials. Call after any other
/// `stdin(...)` setting: a launch that delivers keys needs the pipe.
pub fn configure(cmd: &mut Command) {
    configure_with(cmd, false);
}

/// [`configure`] for a launch that also hands the proxy a launch grant.
///
/// The credential flag (a name, never a value) is set or removed explicitly for
/// the same reason the provider-key flag is. The token itself is never in the
/// `Command`: it travels in [`deliver_with`]'s stdin write, so it is not in the
/// proxy's environment or argv, in `ps`, or in a `--dry-run` dump.
pub fn configure_with(cmd: &mut Command, with_launch_grant: bool) {
    withhold_operator_credentials(cmd);
    if delivering() {
        cmd.env(PROVIDER_KEYS_STDIN_FLAG, "1");
    } else {
        cmd.env_remove(PROVIDER_KEYS_STDIN_FLAG);
    }
    if with_launch_grant {
        cmd.env(LAUNCH_GRANT_STDIN_FLAG, "1");
    } else {
        cmd.env_remove(LAUNCH_GRANT_STDIN_FLAG);
    }
    if delivering() || with_launch_grant {
        cmd.stdin(Stdio::piped());
    }
}

/// Remove the operator credentials that no daemon `aasm` starts may inherit from `cmd`'s
/// environment (SEC-B2, AAASM-6463): the organization registration key and the brokered provider
/// keys. A gateway, API server, runtime or proxy never needs either from its environment, and
/// each is a long-lived process whose environment a same-uid governed tool can read. Every launcher that spawns one calls this, so a new
/// credential is withheld everywhere by adding it here.
pub fn withhold_operator_credentials(cmd: &mut Command) {
    cmd.env_remove(REGISTRATION_KEY_VAR);
    // The provider keys are delivered to the proxy over stdin (see `deliver`), never through a
    // daemon's environment, so no launcher has a use for an exported copy either.
    cmd.env_remove(VAR);
}

/// Write the provider keys to the spawned proxy's stdin and close it.
///
/// A no-op when no keys are configured. The payload is bounded by
/// [`preflight`] below the pipe buffer, so this write cannot block on a reader
/// that has not started.
///
/// # Errors
///
/// The proxy has no stdin pipe or the write failed (for example the proxy
/// already exited); the caller must terminate the child and refuse the launch,
/// because a proxy without its keys would forward the agent's own credential
/// header unchanged.
pub fn deliver(child: &mut Child) -> std::io::Result<()> {
    deliver_with(child, None)
}

/// [`deliver`] with the launch's grant: its line first, then the
/// provider keys (when configured), then EOF.
///
/// A no-op when there is neither. The credential line and the keys together stay
/// below the pipe buffer, so the write cannot block on a reader that has not
/// started.
///
/// # Errors
///
/// As [`deliver`], plus a credential that cannot be framed. The caller must
/// terminate the child and refuse the launch: a governed proxy without its
/// credential would send every check unattributed.
pub fn deliver_with(child: &mut Child, credential: Option<&LaunchGrant>) -> std::io::Result<()> {
    if matches!(current(), Captured::Delivered(_)) {
        return Err(std::io::Error::other(
            "the provider keys were already delivered to an earlier proxy and cleared; \
             refusing to start another proxy without them",
        ));
    }
    let keys = provider_keys();
    if keys.is_none() && credential.is_none() {
        return Ok(());
    }
    let wrote = write_credentials(child, credential, keys.as_deref().map(String::as_str));
    // Clear on success and on failure alike: a failed delivery refuses the launch,
    // so the plaintext has no remaining use either way.
    if keys.is_some() {
        erase_after_delivery();
    }
    wrote
}

fn write_credentials(child: &mut Child, credential: Option<&LaunchGrant>, keys: Option<&str>) -> std::io::Result<()> {
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| std::io::Error::other("proxy stdin was not piped"))?;
    if let Some(credential) = credential {
        let line = credential
            .encode_line()
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        stdin.write_all(&line)?;
        stdin.write_all(b"\n")?;
    }
    if let Some(raw) = keys {
        stdin.write_all(raw.as_bytes())?;
    }
    stdin.flush()
    // `stdin` drops here, which closes the pipe and delivers EOF.
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// SEC-B2: the in-place scrub must zero the exec-time bytes that `ps -Eww` and
    /// `/proc/<pid>/environ` read, not only drop the variable from the pointer table.
    /// Observed while the entry is still live, so the result does not depend on what
    /// the allocator does with the buffer after `unsetenv`.
    #[test]
    #[cfg(unix)]
    fn overwrite_environ_value_zeroes_the_environment_bytes_in_place() {
        use std::ffi::CStr;
        let name = "AA_TEST_SCRUB_SEC_B2";
        let secret = "s3cr3t-value-that-must-not-linger";
        // SAFETY: process-private variable, set before any concurrent reader exists.
        unsafe { std::env::set_var(name, secret) };
        let prefix = format!("{name}=");
        let entry = unsafe {
            let mut cursor = environ_array();
            let mut found = std::ptr::null_mut::<libc::c_char>();
            while !cursor.is_null() && !(*cursor).is_null() {
                if CStr::from_ptr(*cursor).to_bytes().starts_with(prefix.as_bytes()) {
                    found = *cursor;
                }
                cursor = cursor.add(1);
            }
            found
        };
        assert!(!entry.is_null(), "the test variable must be in environ");
        let live = unsafe { CStr::from_ptr(entry).to_bytes().to_vec() };
        assert!(
            live.ends_with(secret.as_bytes()),
            "precondition: the value is there before the scrub"
        );

        overwrite_environ_value(name);

        // SAFETY: the entry was not removed, so its buffer is still live.
        let after = unsafe { std::slice::from_raw_parts(entry.cast::<u8>(), live.len()) }.to_vec();
        assert!(
            after[prefix.len()..].iter().all(|b| *b == 0),
            "the value bytes must be zeroed in place, got {after:?}"
        );
        std::env::remove_var(name);
    }

    #[test]
    #[cfg(unix)]
    fn take_named_returns_the_value_and_removes_the_variable() {
        let name = "AA_TEST_TAKE_SEC_B2";
        // SAFETY: process-private variable.
        unsafe { std::env::set_var(name, "abc") };
        assert_eq!(
            take_named_from_process_env(name).as_deref(),
            Some(std::ffi::OsStr::new("abc"))
        );
        assert!(std::env::var_os(name).is_none());
    }

    fn envs(cmd: &Command) -> Vec<(String, Option<String>)> {
        cmd.get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect()
    }

    /// A stub `aa-proxy` shell script that answers `--capabilities` with `body`.
    fn stub_proxy(dir: &Path, body: &str) -> std::path::PathBuf {
        let path = dir.join("aa-proxy-stub");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[test]
    fn with_keys_the_variable_is_removed_the_flag_set_and_no_value_is_in_the_command() {
        let _lock = crate::test_support::env_guard();
        std::env::set_var(VAR, "api.anthropic.com=sk-ant-QA6395-synth");
        let mut cmd = Command::new("true");
        configure(&mut cmd);
        std::env::remove_var(VAR);
        let envs = envs(&cmd);
        assert!(envs.contains(&(VAR.to_string(), None)), "{envs:?}");
        assert!(
            envs.contains(&(PROVIDER_KEYS_STDIN_FLAG.to_string(), Some("1".into()))),
            "{envs:?}"
        );
        assert!(
            !format!("{envs:?}{cmd:?}").contains("QA6395"),
            "the command carries the value"
        );
    }

    /// SEC-B2 sibling path: `aasm proxy start` run from a shell that exports the registration
    /// key must not hand it to the long-lived proxy process.
    #[test]
    fn the_registration_key_is_never_inherited_by_the_proxy() {
        let _lock = crate::test_support::env_guard();
        std::env::set_var(REGISTRATION_KEY_VAR, "aa_QA6463_proxy_inherit");
        for with_grant in [false, true] {
            let mut cmd = Command::new("true");
            configure_with(&mut cmd, with_grant);
            let envs = envs(&cmd);
            assert!(
                envs.contains(&(REGISTRATION_KEY_VAR.to_string(), None)),
                "grant={with_grant}: {envs:?}"
            );
            assert!(
                !format!("{envs:?}{cmd:?}").contains("QA6463"),
                "the command carries the value"
            );
        }
        std::env::remove_var(REGISTRATION_KEY_VAR);
    }

    #[test]
    fn without_keys_the_flag_is_removed_even_when_set_ambiently() {
        let _lock = crate::test_support::env_guard();
        std::env::remove_var(VAR);
        std::env::set_var(PROVIDER_KEYS_STDIN_FLAG, "1");
        let mut cmd = Command::new("true");
        configure(&mut cmd);
        std::env::remove_var(PROVIDER_KEYS_STDIN_FLAG);
        let envs = envs(&cmd);
        assert!(envs.contains(&(PROVIDER_KEYS_STDIN_FLAG.to_string(), None)), "{envs:?}");
        assert!(envs.contains(&(VAR.to_string(), None)), "{envs:?}");
    }

    #[test]
    fn a_real_child_receives_the_payload_on_stdin_and_not_in_its_environment() {
        let _lock = crate::test_support::env_guard();
        std::env::set_var(VAR, "api.anthropic.com=sk-ant-QA6395-synth");
        // The stub prints whether its own environment holds the value, then echoes stdin.
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "env | grep -c QA6395; cat"]).stdout(Stdio::piped());
        configure(&mut cmd);
        let mut child = cmd.spawn().expect("sh must spawn");
        deliver(&mut child).expect("write to a live child");
        std::env::remove_var(VAR);
        let out = child.wait_with_output().expect("wait");
        let text = String::from_utf8_lossy(&out.stdout);
        let mut lines = text.lines();
        assert_eq!(
            lines.next(),
            Some("0"),
            "the child's environment held the value: {text}"
        );
        assert_eq!(lines.next(), Some("api.anthropic.com=sk-ant-QA6395-synth"), "{text}");
    }

    fn launch_grant() -> LaunchGrant {
        LaunchGrant::new(
            String::new(),
            "team-a".into(),
            "did:key:agent-a".into(),
            "tok-QA6261-synth".into(),
        )
    }

    #[test]
    fn the_launch_grant_reaches_a_child_on_stdin_and_not_in_its_command_or_environment() {
        let _lock = crate::test_support::env_guard();
        std::env::remove_var(VAR);
        let cred = launch_grant();
        let mut cmd = Command::new("sh");
        // The quotes keep the marker out of the command line the assertion below inspects.
        cmd.args(["-c", "env | grep -c QA''6261; cat"]).stdout(Stdio::piped());
        configure_with(&mut cmd, true);
        let envs = envs(&cmd);
        assert!(
            envs.contains(&(LAUNCH_GRANT_STDIN_FLAG.to_string(), Some("1".into()))),
            "{envs:?}"
        );
        assert!(
            !format!("{envs:?}{cmd:?}").contains("QA6261"),
            "the command carries the token"
        );
        let mut child = cmd.spawn().expect("sh must spawn");
        deliver_with(&mut child, Some(&cred)).expect("write to a live child");
        let out = child.wait_with_output().expect("wait");
        let text = String::from_utf8_lossy(&out.stdout);
        let mut lines = text.lines();
        assert_eq!(
            lines.next(),
            Some("0"),
            "the child's environment held the token: {text}"
        );
        let line = lines.next().expect("the credential line");
        let back = LaunchGrant::parse_line(line).expect("the proxy-side parser reads what is delivered");
        assert_eq!(back.grant(), "tok-QA6261-synth");
        assert_eq!(back.proto_agent_id().agent_id, "did:key:agent-a");
    }

    #[test]
    fn a_proxy_that_predates_credential_delivery_is_refused_before_anything_is_spawned() {
        let _lock = crate::test_support::env_guard();
        std::env::remove_var(VAR);
        let dir = tempfile::tempdir().unwrap();
        let keys_only = stub_proxy(dir.path(), "echo provider-keys-stdin");
        // `stub_proxy` writes one fixed file name per directory.
        let other_dir = tempfile::tempdir().unwrap();
        let both = stub_proxy(other_dir.path(), "echo provider-keys-stdin; echo launch-grant-stdin");
        assert!(
            preflight_with(&keys_only, true).is_err(),
            "an old proxy would ignore the token"
        );
        assert!(preflight_with(&both, true).is_ok(), "positive control");
        assert!(
            preflight_with(&keys_only, false).is_ok(),
            "no credential, nothing to refuse"
        );
    }

    #[test]
    fn keys_with_no_stdin_pipe_are_a_delivery_error_not_a_silent_no_op() {
        let _lock = crate::test_support::env_guard();
        std::env::set_var(VAR, "api.x.com=sk-QA6395");
        let mut child = Command::new("true")
            .stdin(Stdio::null())
            .spawn()
            .expect("true must spawn");
        let outcome = deliver(&mut child);
        std::env::remove_var(VAR);
        child.wait().expect("exit");
        assert!(
            outcome.is_err(),
            "a proxy spawned without the pipe must not be treated as delivered"
        );
    }

    #[test]
    fn preflight_refuses_what_cannot_be_delivered_without_quoting_it() {
        let _lock = crate::test_support::env_guard();
        let dir = tempfile::tempdir().unwrap();
        let capable = stub_proxy(dir.path(), "echo provider-keys-stdin");

        std::env::set_var(VAR, "api.x.com=ok,SECRETMARK6395");
        let malformed = preflight(&capable);
        std::env::set_var(VAR, format!("h={}", "a".repeat(MAX_PROVIDER_KEYS_BYTES)));
        let oversize = preflight(&capable);
        std::env::set_var(VAR, "api.x.com=fine");
        let good = preflight(&capable);
        std::env::remove_var(VAR);

        let malformed = malformed.unwrap_err();
        assert!(!malformed.contains("SECRETMARK6395"), "{malformed}");
        assert!(oversize.is_err());
        assert!(good.is_ok(), "positive control: a capable proxy and a good payload");
        assert!(preflight(&capable).is_ok(), "unset is fine");
        std::env::set_var(VAR, "  ");
        assert!(
            preflight(&capable).is_ok(),
            "a blank value means no keys, as it always did"
        );
        std::env::remove_var(VAR);
    }

    #[cfg(unix)]
    #[test]
    fn a_value_that_is_not_utf8_refuses_the_launch_instead_of_vanishing() {
        use std::os::unix::ffi::OsStringExt;
        assert!(matches!(
            Captured::from_os(Some(std::ffi::OsString::from_vec(b"h=\xff\xfe".to_vec()))),
            Captured::NotUtf8
        ));
        let _lock = crate::test_support::env_guard();
        std::env::set_var(VAR, std::ffi::OsString::from_vec(b"h=\xff\xfe".to_vec()));
        let dir = tempfile::tempdir().unwrap();
        let outcome = preflight(&stub_proxy(dir.path(), "echo provider-keys-stdin"));
        let delivering_now = delivering();
        std::env::remove_var(VAR);
        assert!(
            outcome.is_err(),
            "fail-open: a non-UTF-8 value was treated as 'no keys'"
        );
        assert!(!delivering_now);
    }

    #[test]
    fn a_proxy_that_predates_stdin_delivery_is_refused_and_a_capable_one_is_not() {
        let _lock = crate::test_support::env_guard();
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var(VAR, "api.x.com=sk-QA6395");
        // An old aa-proxy rejects the unknown flag; one that is silent or wrong is also not capable.
        let old = preflight(&stub_proxy(dir.path(), "echo 'error: unexpected argument' >&2; exit 2"));
        let silent = preflight(&stub_proxy(dir.path(), "exit 0"));
        let missing = preflight(&dir.path().join("no-such-binary"));
        let capable = preflight(&stub_proxy(dir.path(), "echo provider-keys-stdin"));
        std::env::remove_var(VAR);
        assert!(old.is_err() && silent.is_err() && missing.is_err());
        assert!(capable.is_ok(), "positive control");
    }

    #[test]
    fn a_hung_capability_probe_is_bounded_and_not_capable() {
        let dir = tempfile::tempdir().unwrap();
        let hung = stub_proxy(dir.path(), "sleep 30");
        let started = Instant::now();
        assert!(!probe_stdin_delivery(&hung, Duration::from_millis(300)));
        assert!(started.elapsed() < Duration::from_secs(10), "the probe must give up");
    }

    /// Child half of [`the_exec_time_environment_is_overwritten_not_just_unset`]: run
    /// only when re-invoked by it, never as part of a normal run.
    #[test]
    #[ignore = "re-executed by the_exec_time_environment_is_overwritten_not_just_unset"]
    fn scrub_probe_child() {
        let mode = std::env::var("AASM_SCRUB_PROBE_MODE").unwrap_or_default();
        match mode.as_str() {
            "none" => {}
            "remove" => std::env::remove_var(VAR),
            "scrub" => capture_and_scrub(),
            other => panic!("unknown mode {other}"),
        }
        let pid = std::process::id().to_string();
        let seen = if cfg!(target_os = "macos") {
            let out = Command::new("ps").args(["-Eww", "-p", &pid]).output().unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        } else {
            String::from_utf8_lossy(&std::fs::read("/proc/self/environ").unwrap()).into_owned()
        };
        println!(
            "PROBE visible={} captured={}",
            seen.contains("QA6395SCRUB"),
            provider_keys().is_some()
        );
    }

    /// The claim that matters: what `ps -Eww` / `/proc/<pid>/environ` returns.
    /// Three arms so a pass cannot be an artifact of the probe: with nothing done
    /// the value is visible (the control), `remove_var` alone leaves it visible,
    /// and only the in-place overwrite hides it while the value is still held.
    #[test]
    fn the_exec_time_environment_is_overwritten_not_just_unset() {
        let run = |mode: &str| -> String {
            let out = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "commands::proxy::provider_keys::tests::scrub_probe_child",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(VAR, "api.anthropic.com=sk-ant-QA6395SCRUB")
                .env("AASM_SCRUB_PROBE_MODE", mode)
                .output()
                .expect("re-exec the test binary");
            // libtest prints `test <name> ... ` before the probe's own output, on one line.
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            stdout
                .lines()
                .find_map(|l| l.find("PROBE ").map(|at| l[at..].to_string()))
                .unwrap_or_else(|| panic!("{mode}: no probe line in: {stdout}"))
        };
        assert_eq!(
            run("none"),
            "PROBE visible=true captured=true",
            "control: the probe sees the value"
        );
        assert_eq!(
            run("remove"),
            "PROBE visible=true captured=false",
            "remove_var alone must not be mistaken for a scrub"
        );
        assert_eq!(
            run("scrub"),
            "PROBE visible=false captured=true",
            "capture_and_scrub must hide the value from ps/proc and still hold it"
        );
    }

    // AAASM-6487 (J84-01). The state is process-global, so each of these runs in
    // its own process under nextest, and each captures the variable the way
    // `main` does before it spawns anything.
    const SYNTH: &str = "api.anthropic.com=sk-ant-QA6487-synth,other.example=k2-QA6487";

    fn capture_synthetic_keys() {
        std::env::set_var(VAR, SYNTH);
        capture_and_scrub();
        assert!(
            delivering(),
            "the synthetic keys must be captured before the test starts"
        );
    }

    fn cat_child() -> Child {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "cat"]).stdout(Stdio::piped());
        configure(&mut cmd);
        cmd.spawn().expect("sh must spawn")
    }

    #[test]
    fn delivery_clears_the_plaintext_but_the_launch_still_counts_as_brokered() {
        let _lock = crate::test_support::env_guard();
        capture_synthetic_keys();
        assert!(
            provider_keys().is_some(),
            "control: the keys are readable before delivery"
        );

        let mut child = cat_child();
        deliver(&mut child).expect("write to a live child");

        let out = child.wait_with_output().expect("wait");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            SYNTH,
            "control: the proxy received the exact payload"
        );
        assert!(
            provider_keys().is_none(),
            "the supervisor still holds the plaintext after delivery"
        );
        assert!(
            delivering(),
            "a cleared launch must still count as brokered, or a later proxy would start without its keys"
        );
        assert_eq!(
            delivered_hosts(),
            Some(vec!["api.anthropic.com".to_string(), "other.example".to_string()]),
            "the host names stay for the credential report and nothing else does"
        );
    }

    #[test]
    fn a_second_delivery_is_refused_and_never_a_silent_no_op() {
        let _lock = crate::test_support::env_guard();
        capture_synthetic_keys();
        let mut first = cat_child();
        deliver(&mut first).expect("first delivery");
        drop(first.wait_with_output());

        let mut second = cat_child();
        let err = deliver(&mut second).expect_err("a second proxy must not start without its keys");
        assert!(!err.to_string().contains("sk-ant"), "the refusal quoted a key: {err}");
        let _ = second.kill();

        let refusal = preflight(Path::new("/nonexistent/aa-proxy")).expect_err("preflight must refuse too");
        assert!(refusal.contains("already delivered"), "{refusal}");
        assert!(!refusal.contains("sk-ant"), "{refusal}");
    }

    #[test]
    fn a_failed_delivery_clears_the_plaintext_as_well() {
        let _lock = crate::test_support::env_guard();
        capture_synthetic_keys();
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "cat"]).stdin(Stdio::null()).stdout(Stdio::null());
        let mut child = cmd.spawn().expect("sh must spawn");

        deliver(&mut child).expect_err("a child with no stdin pipe cannot be delivered to");
        let _ = child.kill();

        assert!(
            provider_keys().is_none(),
            "a refused launch left the plaintext in the supervisor"
        );
        assert!(delivering(), "the refused launch still brokered credentials");
    }

    #[test]
    fn formatting_a_captured_value_never_prints_the_keys() {
        let _lock = crate::test_support::env_guard();
        capture_synthetic_keys();
        let shown = format!("{:?}", current());
        assert!(!shown.contains("sk-ant-QA6487"), "Debug printed a key: {shown}");
        assert!(!shown.contains("k2-QA6487"), "Debug printed a key: {shown}");
    }
}
