//! Stage progress for `aasm integrations` (AAASM-6497).
//!
//! # Why this exists
//!
//! Between "here is the plan" and the final report, an install used to be
//! silent: a password prompt, a runtime start and a rollback all looked the same
//! as a hang. This module says which stage the command is in, what it is
//! waiting on, and — where the wait is bounded — how long is left.
//!
//! # Where it writes
//!
//! **Only stderr.** stdout stays the single final report (`--output json|yaml`
//! must remain parseable). With `--output table` events are one-line human text,
//! and only when stderr is a terminal, so scripts that capture stderr are
//! unchanged. With `--output json|yaml` they are versioned JSON lines
//! (`{"schema":"aasm-progress/1",…}`) so a harness can follow along.
//!
//! A non-interactive run that wants progress therefore asks for it with
//! `--output json`. `--output table` to a pipe stays silent on purpose
//! (ADR 0043 §5 requires the JSON-lines form to be *offered* for non-interactive
//! use, not forced on a table run): turning it on by default would change what a
//! script capturing a table run's stderr sees.
//!
//! No percentages are reported: nothing here knows how much work remains, and an
//! invented number is worse than none.

use std::io::{IsTerminal, Write};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::output::OutputFormat;

use super::exit::{ChangeOutcome, Outcome};

/// The `schema` value of every JSON progress line. Bump on a breaking change.
pub const SCHEMA: &str = "aasm-progress/1";

/// Where an operation is, in the words a script or a person can act on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationState {
    /// Working; nothing is needed from anyone.
    Running,
    /// Blocked on a person (a prompt, an administrator authorization).
    WaitingForUser,
    /// Blocked on something that is not a person (the runtime's socket).
    WaitingForResource,
    /// A step failed and is being tried again.
    Retrying,
    /// A bounded wait ran out. The operation did not complete.
    TimedOut,
    /// The stage failed.
    Failed,
    /// Undoing what the operation had already changed.
    RollingBack,
    /// The stage finished.
    Completed,
}

impl OperationState {
    /// The stable token used in JSON and in the human line.
    pub const fn as_str(self) -> &'static str {
        match self {
            OperationState::Running => "running",
            OperationState::WaitingForUser => "waiting_for_user",
            OperationState::WaitingForResource => "waiting_for_resource",
            OperationState::Retrying => "retrying",
            OperationState::TimedOut => "timed_out",
            OperationState::Failed => "failed",
            OperationState::RollingBack => "rolling_back",
            OperationState::Completed => "completed",
        }
    }
}

/// One progress event, built fluently and sent with [`Event::emit`].
#[derive(Debug, Clone)]
pub struct Event {
    stage: &'static str,
    state: OperationState,
    detail: Option<String>,
    remaining: Option<Duration>,
    pending: Option<String>,
    next_action: Option<String>,
    extra: Vec<(&'static str, Value)>,
}

/// Start an event for `stage` in `state`.
pub fn event(stage: &'static str, state: OperationState) -> Event {
    Event {
        stage,
        state,
        detail: None,
        remaining: None,
        pending: None,
        next_action: None,
        extra: Vec::new(),
    }
}

/// Print a failure on stderr as the one thing a reader of stderr in the current
/// mode can parse: a plain `error:` line normally, but under `--output
/// json|yaml`, where every other stderr line is a progress JSON line, a single
/// `failure` event of the same versioned schema.
///
/// Every failure goes through here, so every `failure` event carries the same
/// fields: `detail`, `outcome` (the change outcome the contract names), and the
/// exit code and name (AAASM-6506).
pub fn error(message: impl std::fmt::Display, outcome: Outcome) {
    if json_active() {
        event("failure", OperationState::Failed)
            .detail(message.to_string())
            .field("outcome", ChangeOutcome::of(outcome, false).as_str())
            .field("exit_code", outcome.code())
            .field("exit_name", outcome.as_str())
            .emit();
    } else {
        eprintln!("error: {message}");
    }
}

/// Whether stderr is currently carrying JSON progress lines.
pub fn json_active() -> bool {
    GLOBAL.get().is_some_and(|reporter| reporter.mode() == Mode::Json)
}

impl Event {
    /// A short free-text note.
    #[must_use]
    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// Time left before a bounded wait gives up.
    #[must_use]
    pub fn remaining(mut self, remaining: Duration) -> Self {
        self.remaining = Some(remaining);
        self
    }

    /// What the stage is waiting on.
    #[must_use]
    pub fn pending(mut self, pending: impl Into<String>) -> Self {
        self.pending = Some(pending.into());
        self
    }

    /// What the reader should do, when there is something to do.
    #[must_use]
    pub fn next_action(mut self, next_action: impl Into<String>) -> Self {
        self.next_action = Some(next_action.into());
        self
    }

    /// An additional machine-readable field (JSON mode only).
    #[must_use]
    pub fn field(mut self, key: &'static str, value: impl Into<Value>) -> Self {
        self.extra.push((key, value.into()));
        self
    }

    /// Send through the process-wide reporter; a no-op when none is installed.
    pub fn emit(self) {
        if let Some(reporter) = GLOBAL.get() {
            reporter.emit(&self);
        }
    }
}

/// How events are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Write nothing.
    Off,
    /// One human line per event.
    Human,
    /// One JSON object per line.
    Json,
}

/// Writes [`Event`]s to a sink, stamping elapsed time since it was created.
pub struct Reporter {
    mode: Mode,
    started: Instant,
    sink: Mutex<Box<dyn Write + Send>>,
}

impl Reporter {
    /// A reporter over an arbitrary sink (tests).
    pub fn new(mode: Mode, sink: Box<dyn Write + Send>) -> Self {
        Self {
            mode,
            started: Instant::now(),
            sink: Mutex::new(sink),
        }
    }

    /// The reporter `aasm` uses: stderr, in the mode the output format implies.
    pub fn for_stderr(output: OutputFormat) -> Self {
        let mode = match output {
            OutputFormat::Table if std::io::stderr().is_terminal() => Mode::Human,
            OutputFormat::Table => Mode::Off,
            OutputFormat::Json | OutputFormat::Yaml => Mode::Json,
        };
        Self::new(mode, Box::new(std::io::stderr()))
    }

    /// The mode in effect.
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// The JSON line for `event` (no trailing newline).
    pub fn json_line(&self, event: &Event) -> String {
        let mut line = Map::new();
        line.insert("schema".into(), json!(SCHEMA));
        line.insert("stage".into(), json!(event.stage));
        line.insert("state".into(), json!(event.state.as_str()));
        line.insert("elapsed_ms".into(), json!(self.started.elapsed().as_millis() as u64));
        if let Some(remaining) = event.remaining {
            line.insert("deadline_remaining_ms".into(), json!(remaining.as_millis() as u64));
        }
        if let Some(pending) = &event.pending {
            line.insert("pending".into(), json!(pending));
        }
        if let Some(next) = &event.next_action {
            line.insert("next_action".into(), json!(next));
        }
        if let Some(detail) = &event.detail {
            line.insert("detail".into(), json!(detail));
        }
        for (key, value) in &event.extra {
            line.insert((*key).into(), value.clone());
        }
        Value::Object(line).to_string()
    }

    /// The human line for `event` (no trailing newline).
    pub fn human_line(&self, event: &Event) -> String {
        let mut text = format!(
            "[{:>5.1}s] {}: {}",
            self.started.elapsed().as_secs_f64(),
            event.stage,
            event.state.as_str().replace('_', " ")
        );
        if let Some(detail) = &event.detail {
            text.push_str(" - ");
            text.push_str(detail);
        }
        if let Some(pending) = &event.pending {
            text.push_str(&format!(" (waiting on {pending})"));
        }
        if let Some(remaining) = event.remaining {
            text.push_str(&format!(" ({} left)", clock(remaining)));
        }
        if let Some(next) = &event.next_action {
            text.push_str(&format!(" -> {next}"));
        }
        text
    }

    /// Write `event` in the current mode. A write error is dropped: progress
    /// must never be the reason a command fails.
    pub fn emit(&self, event: &Event) {
        let line = match self.mode {
            Mode::Off => return,
            Mode::Human => self.human_line(event),
            Mode::Json => self.json_line(event),
        };
        if let Ok(mut sink) = self.sink.lock() {
            let _ = writeln!(sink, "{line}");
            let _ = sink.flush();
        }
    }
}

fn clock(d: Duration) -> String {
    let secs = d.as_secs();
    if secs >= 60 {
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else {
        format!("{secs}s")
    }
}

static GLOBAL: OnceLock<Reporter> = OnceLock::new();

/// Install the process-wide reporter. The first call wins; later ones are
/// ignored, which keeps the clock origin at the command's start.
pub fn install(reporter: Reporter) {
    let _ = GLOBAL.set(reporter);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn captured(mode: Mode, events: &[Event]) -> String {
        let capture = Capture::default();
        let reporter = Reporter::new(mode, Box::new(capture.clone()));
        for e in events {
            reporter.emit(e);
        }
        let bytes = capture.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn state_tokens_are_the_documented_vocabulary() {
        let all = [
            (OperationState::Running, "running"),
            (OperationState::WaitingForUser, "waiting_for_user"),
            (OperationState::WaitingForResource, "waiting_for_resource"),
            (OperationState::Retrying, "retrying"),
            (OperationState::TimedOut, "timed_out"),
            (OperationState::Failed, "failed"),
            (OperationState::RollingBack, "rolling_back"),
            (OperationState::Completed, "completed"),
        ];
        for (state, token) in all {
            assert_eq!(state.as_str(), token);
        }
    }

    #[test]
    fn a_json_line_carries_the_versioned_schema_and_only_what_was_set() {
        let out = captured(
            Mode::Json,
            &[event("authorization", OperationState::WaitingForUser)
                .remaining(Duration::from_millis(90_500))
                .pending("administrator authorization")
                .next_action("answer the sudo prompt")],
        );
        let line: Value = serde_json::from_str(out.trim_end()).expect("one JSON object");
        assert_eq!(line["schema"], "aasm-progress/1");
        assert_eq!(line["stage"], "authorization");
        assert_eq!(line["state"], "waiting_for_user");
        assert_eq!(line["deadline_remaining_ms"], 90_500);
        assert_eq!(line["pending"], "administrator authorization");
        assert_eq!(line["next_action"], "answer the sudo prompt");
        assert!(line["elapsed_ms"].is_u64());
        assert!(line.get("detail").is_none(), "unset fields are omitted: {line}");
        assert_eq!(out.matches('\n').count(), 1, "exactly one line per event");
    }

    #[test]
    fn an_extra_field_rides_the_versioned_line() {
        let out = captured(
            Mode::Json,
            &[event("failure", OperationState::Failed)
                .detail("it broke")
                .field("exit_code", 9)],
        );
        let line: Value = serde_json::from_str(out.trim_end()).expect("one JSON object");
        assert_eq!(line["schema"], "aasm-progress/1");
        assert_eq!(line["state"], "failed");
        assert_eq!(line["exit_code"], 9);
    }

    #[test]
    fn the_human_line_names_stage_state_pending_and_time_left() {
        let out = captured(
            Mode::Human,
            &[event("authorization", OperationState::WaitingForUser)
                .remaining(Duration::from_secs(125))
                .pending("administrator authorization")],
        );
        assert!(out.contains("authorization: waiting for user"), "{out}");
        assert!(out.contains("waiting on administrator authorization"), "{out}");
        assert!(out.contains("2m05s left"), "{out}");
    }

    #[test]
    fn off_mode_writes_nothing() {
        assert_eq!(captured(Mode::Off, &[event("plan", OperationState::Running)]), "");
    }

    #[test]
    fn table_output_to_a_non_terminal_is_silent_and_json_is_not() {
        // Test stderr is captured by the harness, so it is not a terminal.
        assert_eq!(Reporter::for_stderr(OutputFormat::Table).mode(), Mode::Off);
        assert_eq!(Reporter::for_stderr(OutputFormat::Json).mode(), Mode::Json);
        assert_eq!(Reporter::for_stderr(OutputFormat::Yaml).mode(), Mode::Json);
    }
}
